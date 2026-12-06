/*
 * Copyright (c) 2026. Proton AG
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

import com.protonvpn.android.redesign.CountryId
import com.protonvpn.android.redesign.vpn.AnyConnectIntent
import com.protonvpn.android.redesign.vpn.ConnectIntent
import com.protonvpn.android.vpn.ProtocolSelection
import com.protonvpn.android.vpn.VpnState
import com.protonvpn.android.vpn.VpnStateMonitor
import java.util.Locale
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject

internal fun VpnState.mcpName(): String = when (this) {
    VpnState.Loading -> "loading"
    VpnState.Disabled -> "disabled"
    VpnState.ScanningPorts -> "scanning_ports"
    VpnState.CheckingAvailability -> "checking_availability"
    VpnState.WaitingForNetwork -> "waiting_for_network"
    VpnState.Connecting -> "connecting"
    VpnState.Reconnecting -> "reconnecting"
    is VpnState.Error -> "error"
    VpnState.Connected -> "connected"
    VpnState.Disconnecting -> "disconnecting"
}

// Mutations and lookups are confined to the bridge's main dispatcher. The resource flow reads
// immutable operation snapshots from any dispatcher.
internal class McpOperationTracker(
    private val scope: CoroutineScope,
    private val vpnStatus: StateFlow<VpnStateMonitor.Status>,
    private val disconnectedByUser: SharedFlow<Unit>,
) {
    data class ConnectRequest(
        val country: CountryId?,
        val serverId: String?,
        val protocolName: String?,
        val protocol: ProtocolSelection?,
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("country", country?.countryCode ?: JSONObject.NULL)
            .put("server_id", serverId ?: JSONObject.NULL)
            .put("protocol", protocolName ?: JSONObject.NULL)
    }

    data class Actual(
        val state: String,
        val serverId: String?,
        val country: String?,
        val protocol: String?,
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("state", state)
            .put("server_id", serverId ?: JSONObject.NULL)
            .put("country", country ?: JSONObject.NULL)
            .put("protocol", protocol ?: JSONObject.NULL)
    }

    data class Operation(
        val id: String,
        val request: ConnectRequest?,
        val actual: Actual,
        val status: String = "pending",
        val mismatches: List<String> = emptyList(),
        val vpnError: String? = null,
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("operation_id", id)
            .put("action", if (request != null) "connect" else "disconnect")
            .put("status", status)
            .put("requested", request?.toJson() ?: JSONObject.NULL)
            .put("actual", actual.toJson())
            .put("mismatches", JSONArray(mismatches))
            .put("vpn_error", vpnError ?: JSONObject.NULL)
    }

    private val history = LinkedHashMap<String, Operation>()
    private val mutableRecent = MutableStateFlow<Operation?>(null)
    val recent: StateFlow<Operation?> = mutableRecent.asStateFlow()
    private var observer: Job? = null

    fun get(id: String): Operation? = history[id]

    fun submit(request: ConnectRequest?, command: () -> Unit): String {
        val initial = vpnStatus.value
        val operation = Operation(UUID.randomUUID().toString(), request, initial.toActual())
        // Subscribe before dispatch: an already-disabled manager can emit its completion inline.
        val disconnectCompleted = MutableStateFlow(false)
        val completionObserver = if (request == null) scope.launch(start = CoroutineStart.UNDISPATCHED) {
            disconnectedByUser.first()
            disconnectCompleted.value = true
        } else null
        try {
            command()
        } catch (error: Exception) {
            completionObserver?.cancel()
            throw error
        }
        observer?.cancel()
        mutableRecent.value?.takeIf { it.status == "pending" }?.let { previous ->
            history[previous.id] = previous.copy(status = "superseded", actual = initial.toActual())
        }
        remember(operation)
        val job = scope.launch {
            val result = withTimeoutOrNull(OPERATION_TIMEOUT_MS) {
                val observations = if (request == null) {
                    vpnStatus.combine(disconnectCompleted) { status, completed ->
                        operation.copy(
                            actual = status.toActual(),
                            status = if (completed && status.state == VpnState.Disabled) "succeeded" else "pending",
                        )
                    }
                } else {
                    vpnStatus.map { evaluateConnect(operation, request, initial, it) }
                }
                observations.first { observed ->
                    (observed.status != "pending").also { terminal ->
                        if (!terminal) remember(observed)
                    }
                }
            }
            remember(result ?: operation.copy(status = "timed_out", actual = vpnStatus.value.toActual()))
        }
        job.invokeOnCompletion { completionObserver?.cancel() }
        observer = job
        return operation.id
    }

    private fun remember(operation: Operation) {
        history[operation.id] = operation
        if (history.size > MAX_OPERATIONS) history.remove(history.keys.first())
        mutableRecent.value = operation
    }

    private fun evaluateConnect(
        operation: Operation,
        request: ConnectRequest,
        initial: VpnStateMonitor.Status,
        status: VpnStateMonitor.Status,
    ): Operation {
        val actual = status.toActual()
        val observed = operation.copy(actual = actual)
        // The command is asynchronous. The previous tunnel or a stale error is not a result of
        // this request, even if it happens to match. Fresh fallback tunnels are judged on what
        // actually connected, not the ConnectIntent stored by the manager.
        val params = status.connectionParams ?: return observed
        if (params.uuid == initial.connectionParams?.uuid || status.connectIntent !is ConnectIntent) return observed
        return when (val state = status.state) {
            VpnState.Connected -> {
                val mismatches = buildList {
                    if (request.serverId != null && request.serverId != actual.serverId) add("server_id")
                    if (request.country != null && request.country.countryCode != actual.country) add("country")
                    if (request.protocol?.let { !it.isSmartProtocol() && it != params.protocolSelection } == true) {
                        add("protocol")
                    }
                }
                if (mismatches.isEmpty()) observed.copy(status = "succeeded")
                else observed.copy(status = "mismatch", mismatches = mismatches)
            }
            is VpnState.Error -> if (state.isFinal) {
                observed.copy(status = "failed", vpnError = state.type.name.lowercase(Locale.ROOT))
            } else observed
            else -> observed
        }
    }

    private fun VpnStateMonitor.Status.toActual(): Actual {
        // Use raw state to verify disconnect, but don't publish details of a Guest Hole server.
        val params = connectionParams?.takeUnless { connectIntent is AnyConnectIntent.GuestHole }
        return Actual(
            state.mcpName(),
            params?.server?.serverId,
            params?.server?.exitCountry?.let { CountryId(it).countryCode },
            params?.protocolSelection?.apiName,
        )
    }

    private companion object {
        const val MAX_OPERATIONS = 32
        const val OPERATION_TIMEOUT_MS = 60_000L
    }
}
