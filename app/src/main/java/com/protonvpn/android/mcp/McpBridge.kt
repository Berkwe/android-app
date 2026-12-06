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

import android.content.Context
import android.net.VpnService
import android.util.Base64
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
import com.protonvpn.android.settings.data.CurrentUserLocalSettingsManager
import com.protonvpn.android.settings.data.EffectiveCurrentUserSettings
import com.protonvpn.android.settings.data.SplitTunnelingMode
import com.protonvpn.android.vpn.ConnectTrigger
import com.protonvpn.android.vpn.DisconnectTrigger
import com.protonvpn.android.vpn.ProtocolSelection
import com.protonvpn.android.vpn.VpnConnectionManager
import com.protonvpn.android.vpn.VpnStateMonitor
import com.protonvpn.android.vpn.VpnStatusProviderUI
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.IOException
import java.security.SecureRandom
import java.util.Locale
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

@Singleton
class McpBridge @Inject constructor(
    @ApplicationContext private val context: Context,
    private val mainScope: CoroutineScope,
    private val connection: VpnConnectionManager,
    private val vpnStatus: VpnStatusProviderUI,
    vpnMonitor: VpnStateMonitor,
    private val servers: ServerManager2,
    private val currentUser: CurrentUser,
    private val settings: EffectiveCurrentUserSettings,
    private val localSettings: CurrentUserLocalSettingsManager,
    private val splitRules: McpSplitRules,
    private val availability: GetIntentAvailability,
    private val smartProtocols: GetSmartProtocols,
    private val appConfig: AppConfig,
) {
    sealed interface State {
        data object Off : State
        data object Starting : State
        data object Failed : State
        class Running(val port: Int, val token: String) : State
    }

    private class Session(val server: McpHttpServer) {
        var worker: Job? = null
    }

    private var session: Session? = null
    private val controls = Mutex()
    private val operations = McpOperationTracker(mainScope, vpnMonitor.status, vpnMonitor.onDisconnectedByUser)
    private val mutableState = MutableStateFlow<State>(State.Off)
    val state: StateFlow<State> = mutableState.asStateFlow()

    fun start(port: Int) {
        if (session != null || port !in 1024..65535) return
        val token = randomToken()
        val snapshots = vpnStatus.uiStatus.combine(operations.recent, ::statusData)
        val active = Session(McpHttpServer(port, token, ::handle, snapshots))
        session = active
        mutableState.value = State.Starting
        active.worker = mainScope.launch(Dispatchers.IO) {
            try {
                active.server.run {
                    mainScope.launch {
                        if (session === active) mutableState.value = State.Running(port, token)
                    }
                }
            } catch (_: IOException) {
                // Startup or accept failure is reflected in the state below.
            } finally {
                active.server.close()
                mainScope.launch {
                    if (session === active) {
                        session = null
                        mutableState.value = State.Failed
                    }
                }
            }
        }
    }

    fun stop() {
        val previous = session
        session = null
        previous?.worker?.cancel()
        previous?.server?.close()
        mutableState.value = State.Off
    }

    fun rotateToken(port: Int) {
        stop()
        start(port)
    }

    private suspend fun handle(action: String, args: JSONObject): JSONObject = try {
        val data = withTimeout(8000) {
            withContext(Dispatchers.Main.immediate) {
                if (action in MUTATIONS) controls.withLock { dispatch(action, args) }
                else dispatch(action, args)
            }
        }
        JSONObject().put("ok", true).put("data", data)
    } catch (_: TimeoutCancellationException) {
        failure("request_timed_out")
    } catch (_: JSONException) {
        failure("invalid_request")
    } catch (error: SplitRuleError) {
        failure(error.code)
    } catch (error: RequestError) {
        failure(error.message ?: "invalid_request")
    } catch (error: CancellationException) {
        throw error
    } catch (_: Exception) {
        failure("internal_error")
    }

    private suspend fun dispatch(action: String, args: JSONObject): JSONObject = when (action) {
        "status" -> statusData(vpnStatus.uiStatus.value, operations.recent.value)
        "get_operation" -> {
            val id = args.optionalString("operation_id") ?: throw RequestError("operation_id_required")
            operations.get(id)?.toJson() ?: throw RequestError("operation_not_found")
        }
        "list_servers" -> listServers(args)
        "list_countries" -> listCountries()
        "protocols" -> protocols()
        "set_protocol" -> setProtocol(args)
        "set_split_tunneling" -> setSplitTunneling(args)
        "list_split_rules" -> splitRules.list(args)
        "add_split_rules" -> splitRules.add(args)
        "remove_split_rules" -> splitRules.remove(args)
        "connect" -> connect(args)
        "disconnect" -> accepted(operations.submit(request = null) {
            connection.disconnect(DisconnectTrigger.QuickConnect("MCP"))
        })
        "settings" -> settings.effectiveSettings.first().let { effective ->
            JSONObject().put("protocol", effective.protocol.apiName).put(
                "split_tunneling", JSONObject()
                    .put("enabled", effective.splitTunneling.isEnabled)
                    .put("mode", effective.splitTunneling.mode.name.lowercase(Locale.ROOT))
                    .put("available", currentUser.vpnUser()?.isUserPlusOrAbove == true)
                    .put("app_count", effective.splitTunneling.currentModeApps().size)
                    .put("ip_count", effective.splitTunneling.currentModeIps().size)
            )
        }
        else -> throw RequestError("unknown_action")
    }

    private fun statusData(
        status: VpnStatusProviderUI.Status,
        recent: McpOperationTracker.Operation?,
    ): JSONObject =
        JSONObject().put("state", status.state.mcpName())
            .put("server", status.server?.let(::serverData) ?: JSONObject.NULL)
            .put("protocol", status.connectionParams?.protocolSelection?.apiName ?: JSONObject.NULL)
            .put("recent_operation", recent?.toJson() ?: JSONObject.NULL)

    private suspend fun listCountries(): JSONObject {
        val user = currentUser.vpnUser() ?: throw RequestError("sign_in_required")
        val countries = servers.getVpnCountries().mapNotNull { country ->
            val count = country.serverList.count { it.online && user.hasAccessToServer(it) }
            if (count == 0) null else JSONObject().put("country", CountryId(country.flag).countryCode)
                .put("name", country.countryName).put("server_count", count)
        }
        return JSONObject().put("countries", JSONArray(countries))
    }

    private suspend fun protocols(): JSONObject {
        val flags = appConfig.getFeatureFlags()
        val available = PROTOCOLS.filterValues { it.isSupported(flags) }.keys.toList()
        return JSONObject().put("available", JSONArray(available)).put("configured", settings.protocol.first().apiName)
    }

    private suspend fun setProtocol(args: JSONObject): JSONObject {
        currentUser.vpnUser() ?: throw RequestError("sign_in_required")
        val requested = args.optionalString("protocol") ?: throw RequestError("protocol_required")
        localSettings.updateProtocol(selectProtocol(requested))
        return JSONObject().put("saved", true).put("protocol", requested).put("applies_on_next_connection", true)
    }

    private suspend fun setSplitTunneling(args: JSONObject): JSONObject {
        val user = currentUser.vpnUser() ?: throw RequestError("sign_in_required")
        if (!user.isUserPlusOrAbove) throw RequestError("split_tunneling_unavailable_on_plan")
        val enabled = if (args.has("enabled")) args.opt("enabled") as? Boolean
            ?: throw RequestError("invalid_enabled") else null
        val mode = when (args.optionalString("mode")) {
            null -> null
            "include_only" -> SplitTunnelingMode.INCLUDE_ONLY
            "exclude_only" -> SplitTunnelingMode.EXCLUDE_ONLY
            else -> throw RequestError("invalid_mode")
        }
        if (enabled == null && mode == null) throw RequestError("no_changes_requested")
        localSettings.updateSplitTunnelSettings { old ->
            old.copy(isEnabled = enabled ?: old.isEnabled, mode = mode ?: old.mode)
        }
        return JSONObject().put("saved", true).put("applies_on_next_connection", true)
    }

    private suspend fun selectProtocol(name: String): ProtocolSelection {
        val protocol = PROTOCOLS[name] ?: throw RequestError("invalid_protocol")
        if (!protocol.isSupported(appConfig.getFeatureFlags())) throw RequestError("protocol_unavailable")
        return protocol
    }

    private suspend fun listServers(args: JSONObject): JSONObject {
        val country = args.country() ?: throw RequestError("country_required")
        val limit = if (args.has("limit")) args.opt("limit") as? Int ?: throw RequestError("invalid_page") else 30
        val offset = if (args.has("offset")) args.opt("offset") as? Int ?: throw RequestError("invalid_page") else 0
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
        val protocolName = args.optionalString("protocol")
        val protocol = protocolName?.let { selectProtocol(it) }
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
        if (VpnService.prepare(context) != null) throw RequestError("vpn_permission_required")
        val request = McpOperationTracker.ConnectRequest(country, serverId, protocolName, protocol)
        return accepted(operations.submit(request) {
            connection.connectInBackground(target, ConnectTrigger.QuickConnect("MCP"))
        })
    }

    private class RequestError(message: String) : Exception(message)

    private companion object {
        val MUTATIONS = setOf(
            "connect", "disconnect", "set_protocol", "set_split_tunneling", "add_split_rules", "remove_split_rules"
        )
        val PROTOCOLS = mapOf(
            "smart" to ProtocolSelection.SMART,
            "wireguard-udp" to ProtocolSelection(VpnProtocol.WireGuard, TransmissionProtocol.UDP),
            "wireguard-tcp" to ProtocolSelection(VpnProtocol.WireGuard, TransmissionProtocol.TCP),
            "stealth" to ProtocolSelection.STEALTH,
        )

        fun randomToken(): String = ByteArray(32).also(SecureRandom()::nextBytes)
            .let { Base64.encodeToString(it, Base64.NO_WRAP or Base64.NO_PADDING or Base64.URL_SAFE) }

        fun JSONObject.optionalString(key: String): String? = if (!has(key)) null else
            (opt(key) as? String)?.takeIf { it.isNotBlank() && it.length <= 128 }
                ?: throw RequestError("invalid_$key")

        fun JSONObject.country(): CountryId? = optionalString("country")?.let {
            if (!it.matches(Regex("[A-Za-z]{2}"))) throw RequestError("invalid_country")
            CountryId(it)
        }

        fun accepted(operationId: String) = JSONObject().put("accepted", true).put("operation_id", operationId)

        fun failure(code: String) = JSONObject().put("ok", false).put("error", code)

        fun serverData(server: Server) = JSONObject().put("server_id", server.serverId)
            .put("name", server.serverName).put("country", server.exitCountry)
            .put("city", server.city ?: JSONObject.NULL).put("load", server.load.toDouble())
    }
}
