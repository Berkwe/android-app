/*
 * Copyright (c) 2020 Proton AG
 *
 * This file is part of ProtonVPN.
 *
 * ProtonVPN is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * ProtonVPN is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with ProtonVPN.  If not, see <https://www.gnu.org/licenses/>.
 */

package com.protonvpn.android.mcp

import android.net.VpnService
import android.os.Bundle
import android.util.Base64
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import com.protonvpn.android.appconfig.AppConfig
import com.protonvpn.android.auth.data.hasAccessToServer
import com.protonvpn.android.auth.usecase.CurrentUser
import com.protonvpn.android.models.config.TransmissionProtocol
import com.protonvpn.android.models.config.VpnProtocol
import com.protonvpn.android.models.vpn.usecase.GetSmartProtocols
import com.protonvpn.android.redesign.CountryId
import com.protonvpn.android.redesign.recents.data.SettingsOverrides
import com.protonvpn.android.redesign.recents.data.toData
import com.protonvpn.android.redesign.recents.usecases.GetIntentAvailability
import com.protonvpn.android.redesign.vpn.ConnectIntent
import com.protonvpn.android.redesign.vpn.ui.ConnectIntentAvailability
import com.protonvpn.android.servers.Server
import com.protonvpn.android.servers.ServerManager2
import com.protonvpn.android.settings.data.EffectiveCurrentUserSettings
import com.protonvpn.android.vpn.ConnectTrigger
import com.protonvpn.android.vpn.DisconnectTrigger
import com.protonvpn.android.vpn.ProtocolSelection
import com.protonvpn.android.vpn.VpnConnectionManager
import com.protonvpn.android.vpn.VpnStatusProviderUI
import dagger.hilt.android.AndroidEntryPoint
import java.io.BufferedReader
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.inject.Inject
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

@AndroidEntryPoint
class McpBridgeActivity : ComponentActivity() {
    @Inject lateinit var connection: VpnConnectionManager
    @Inject lateinit var vpnStatus: VpnStatusProviderUI
    @Inject lateinit var servers: ServerManager2
    @Inject lateinit var currentUser: CurrentUser
    @Inject lateinit var settings: EffectiveCurrentUserSettings
    @Inject lateinit var availability: GetIntentAvailability
    @Inject lateinit var smartProtocols: GetSmartProtocols
    @Inject lateinit var appConfig: AppConfig

    private var listener: ServerSocket? = null
    private var worker: Job? = null
    private lateinit var message: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        message = TextView(this).apply {
            text = "Allow a local MCP client to control this VPN until you stop the bridge or close this screen."
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
            addView(message)
            addView(Button(context).apply {
                text = "Enable local MCP control"
                setOnClickListener { startBridge() }
            })
            addView(Button(context).apply {
                text = "Stop MCP control"
                setOnClickListener { stopBridge() }
            })
        })
    }

    private fun startBridge() {
        if (listener != null) return
        val token = randomChallenge()
        val socket = ServerSocket()
        try {
            socket.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 38647), 4)
        } catch (_: IOException) {
            socket.close()
            message.text = "Cannot open the local MCP port."
            return
        }
        listener = socket
        message.text = "MCP local bridge is enabled. Pairing token (keep private):\n$token"
        worker = lifecycleScope.launch(Dispatchers.IO) {
            try {
                while (currentCoroutineContext().isActive) {
                    val client = socket.accept()
                    client.use {
                        try {
                            client.soTimeout = 2000
                            val challenge = randomChallenge()
                            val output = client.getOutputStream()
                            output.write((JSONObject().put("challenge", challenge).toString() + "\n").toByteArray())
                            val line = client.getInputStream().bufferedReader(Charsets.UTF_8).readRequest()
                            val payload = handle(line, token, challenge).toString()
                            val response = JSONObject().put("payload", payload)
                                .put("mac", authenticate(token, "response", challenge, payload))
                            output.write((response.toString() + "\n").toByteArray())
                        } catch (_: IOException) {
                            // A single disconnected or malformed client cannot stop the listener.
                        }
                    }
                }
            } catch (_: IOException) {
                // Closing the listener releases accept().
            } finally {
                socket.close()
                lifecycleScope.launch {
                    if (listener === socket) stopBridge()
                }
            }
        }
    }

    private fun stopBridge() {
        worker?.cancel()
        listener?.close()
        listener = null
        message.text = "MCP local bridge is off."
    }

    override fun onDestroy() {
        stopBridge()
        super.onDestroy()
    }

    private suspend fun handle(line: String, token: String, challenge: String): JSONObject = try {
        val envelope = JSONObject(line)
        val payload = envelope.getString("payload")
        val candidate = envelope.getString("mac")
        val expected = authenticate(token, "request", challenge, payload)
        if (!MessageDigest.isEqual(expected.toByteArray(), candidate.toByteArray())) {
            failure("unauthorized")
        } else {
            val request = JSONObject(payload)
            val data = withTimeout(7000) {
                withContext(Dispatchers.Main.immediate) {
                    dispatch(request.getString("action"), request.getJSONObject("args"))
                }
            }
            JSONObject().put("ok", true).put("data", data)
        }
    } catch (_: TimeoutCancellationException) {
        failure("request_timed_out")
    } catch (_: JSONException) {
        failure("invalid_request")
    } catch (error: RequestError) {
        failure(error.message ?: "invalid_request")
    } catch (error: CancellationException) {
        throw error
    } catch (_: Exception) {
        failure("internal_error")
    }

    private suspend fun dispatch(action: String, args: JSONObject): JSONObject = when (action) {
        "status" -> vpnStatus.uiStatus.value.let { status ->
            JSONObject().put("state", status.state.name.lowercase(Locale.ROOT))
                .put("server", status.server?.let(::serverData) ?: JSONObject.NULL)
                .put("protocol", status.connectionParams?.protocolSelection?.apiName ?: JSONObject.NULL)
        }
        "list_servers" -> listServers(args)
        "connect" -> connect(args)
        "disconnect" -> {
            connection.disconnect(DisconnectTrigger.QuickConnect("MCP"))
            JSONObject().put("accepted", true)
        }
        "settings" -> settings.effectiveSettings.first().let { effective ->
            JSONObject().put("protocol", effective.protocol.apiName).put(
                "split_tunneling", JSONObject()
                    .put("enabled", effective.splitTunneling.isEnabled)
                    .put("mode", effective.splitTunneling.mode.name.lowercase(Locale.ROOT))
            )
        }
        else -> throw RequestError("unknown_action")
    }

    private suspend fun listServers(args: JSONObject): JSONObject {
        val country = args.country() ?: throw RequestError("country_required")
        val limit = args.opt("limit") as? Int ?: throw RequestError("invalid_page")
        val offset = args.opt("offset") as? Int ?: throw RequestError("invalid_page")
        if (limit !in 1..100 || offset < 0) throw RequestError("invalid_page")
        val user = currentUser.vpnUser() ?: throw RequestError("sign_in_required")
        val matching = servers.getVpnExitCountry(country.countryCode, false)?.serverList.orEmpty()
            .filter { it.online && user.hasAccessToServer(it) }
            .sortedWith(compareBy({ it.load }, { it.serverId }))
        val page = matching.drop(offset).take(limit)
        val next = (offset + page.size).takeIf { page.isNotEmpty() && it < matching.size }
        return JSONObject().put("servers", JSONArray(page.map(::serverData)))
            .put("next_offset", next ?: JSONObject.NULL)
    }

    private suspend fun connect(args: JSONObject): JSONObject {
        val country = args.country()
        val serverId = args.optionalString("server_id")
        if (country != null && serverId != null) throw RequestError("choose_country_or_server")
        val user = currentUser.vpnUser() ?: throw RequestError("sign_in_required")
        val protocol = when (args.optionalString("protocol")) {
            null -> null
            "smart" -> ProtocolSelection.SMART
            "wireguard-udp" -> ProtocolSelection(VpnProtocol.WireGuard, TransmissionProtocol.UDP)
            "wireguard-tcp" -> ProtocolSelection(VpnProtocol.WireGuard, TransmissionProtocol.TCP)
            "stealth" -> ProtocolSelection.STEALTH
            else -> throw RequestError("invalid_protocol")
        }
        if (protocol != null && !protocol.isSupported(appConfig.getFeatureFlags())) {
            throw RequestError("protocol_unavailable")
        }
        val overrides = protocol?.let { SettingsOverrides(it.toData(), null, null, null, null, null) }
        val target = if (serverId != null) {
            val server = servers.getServerById(serverId) ?: throw RequestError("server_not_found")
            if (server.isGatewayServer || server.isSecureCoreServer || !server.online || !user.hasAccessToServer(server)) {
                throw RequestError("server_unavailable")
            }
            ConnectIntent.Server(server.serverId, CountryId(server.exitCountry), emptySet(), settingsOverrides = overrides)
        } else {
            ConnectIntent.Fastest.copy(country = country ?: CountryId.fastest, settingsOverrides = overrides)
        }
        val available = availability(target, user, settings.protocol.first(), smartProtocols())
        if (available != ConnectIntentAvailability.ONLINE) {
            throw RequestError("target_${available.name.lowercase(Locale.ROOT)}")
        }
        if (VpnService.prepare(this) != null) throw RequestError("vpn_permission_required")
        connection.connectInBackground(target, ConnectTrigger.QuickConnect("MCP"))
        return JSONObject().put("accepted", true)
    }

    private class RequestError(message: String) : Exception(message)

    private companion object {
        fun randomChallenge(): String = ByteArray(24).also(SecureRandom()::nextBytes)
            .let { Base64.encodeToString(it, Base64.NO_WRAP or Base64.NO_PADDING or Base64.URL_SAFE) }

        fun authenticate(token: String, direction: String, challenge: String, payload: String): String {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(token.toByteArray(), "HmacSHA256"))
            return mac.doFinal("$direction:$challenge:$payload".toByteArray())
                .joinToString("") { String.format(Locale.ROOT, "%02x", it.toInt() and 0xff) }
        }

        fun BufferedReader.readRequest(): String = buildString {
            val deadline = System.nanoTime() + 2_000_000_000L
            while (length < 4096 && System.nanoTime() < deadline) {
                val char = read()
                if (char == '\n'.code) return@buildString
                if (char == -1) throw IOException("incomplete request")
                append(char.toChar())
            }
            throw IOException("request limit exceeded")
        }

        fun JSONObject.optionalString(key: String): String? = if (!has(key)) null else
            (opt(key) as? String)?.takeIf { it.isNotBlank() && it.length <= 128 }
                ?: throw RequestError("invalid_$key")

        fun JSONObject.country(): CountryId? = optionalString("country")?.let {
            if (!it.matches(Regex("[A-Za-z]{2}"))) throw RequestError("invalid_country")
            CountryId(it)
        }

        fun failure(code: String) = JSONObject().put("ok", false).put("error", code)

        fun serverData(server: Server) = JSONObject().put("server_id", server.serverId)
            .put("name", server.serverName).put("country", server.exitCountry)
            .put("city", server.city ?: JSONObject.NULL).put("load", server.load.toDouble())
    }
}
