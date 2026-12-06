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

import java.io.IOException
import java.net.Socket
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

internal const val VPN_STATUS_URI = "protonvpn://status"
private const val LATEST_MCP_VERSION = "2025-11-25"
private const val BATCH_MCP_VERSION = "2025-03-26"
internal val MCP_VERSIONS = setOf(LATEST_MCP_VERSION, "2025-06-18", BATCH_MCP_VERSION)

internal class McpSession(val id: String, val version: String) {
    @Volatile var initialized = false
    val subscribed = MutableStateFlow(false)
    // Guarded by the server's lock.
    var lastUsed = System.nanoTime()
    var stream: Socket? = null
}

internal data class McpReply(val status: HttpStatus, val body: Any? = null, val sessionId: String? = null)

internal class McpProtocol(
    private val dispatch: suspend (String, JSONObject) -> JSONObject,
    private val status: Flow<JSONObject>,
) {
    suspend fun handle(
        body: String,
        declaredVersion: String?,
        session: McpSession?,
        createSession: (String) -> McpSession?,
    ): McpReply {
        val message = try {
            McpJsonReader(body).read()
        } catch (_: IOException) {
            return McpReply(HttpStatus.BAD_REQUEST, mcpError(null, -32700, "Parse error"))
        } catch (_: JSONException) {
            return McpReply(HttpStatus.BAD_REQUEST, mcpError(null, -32700, "Parse error"))
        }
        val version = session?.version ?: declaredVersion ?: BATCH_MCP_VERSION
        return when (message) {
            is JSONObject -> handleMessage(message, session, createSession)
            is JSONArray -> {
                if (version != BATCH_MCP_VERSION || message.length() !in 1..MAX_BATCH) return invalidRequest()
                val replies = JSONArray()
                for (index in 0 until message.length()) {
                    val item = message.optJSONObject(index)
                    val reply = if (item == null || item.opt("method") == "initialize") invalidRequest()
                    else handleMessage(item, session, createSession)
                    reply.body?.let { replies.put(it) }
                }
                if (replies.length() == 0) McpReply(HttpStatus.ACCEPTED) else McpReply(HttpStatus.OK, replies)
            }
            else -> invalidRequest()
        }
    }

    private suspend fun handleMessage(
        message: JSONObject,
        session: McpSession?,
        createSession: (String) -> McpSession?,
    ): McpReply {
        if (message.opt("jsonrpc") != "2.0") return invalidRequest()
        val hasId = message.has("id")
        val id = message.opt("id")
        if (hasId && id !is String && id !is Int && id !is Long) return invalidRequest()
        val method = message.opt("method") as? String
        if (method == null || method.isEmpty() || message.has("result") || message.has("error")) {
            // No server-originated requests are sent, so client response envelopes are not accepted.
            return invalidRequest()
        }
        val params = message.optJSONObject("params")
        if (!hasId) {
            if (message.has("params") && params == null) return McpReply(HttpStatus.BAD_REQUEST)
            if (method == "notifications/initialized") {
                if (session == null) return McpReply(HttpStatus.BAD_REQUEST)
                session.initialized = true
            }
            // Notifications never execute VPN tools and never receive a JSON-RPC result.
            return McpReply(HttpStatus.ACCEPTED)
        }
        if (message.has("params") && params == null) return rpcError(id, -32602, "Invalid params")
        val arguments = params ?: JSONObject()
        if (method == "initialize") {
            if (session != null) return rpcError(id, -32600, "Session already exists")
            return initialize(id, arguments, createSession)
        }
        if (method == "ping") return success(id, JSONObject())
        if (session == null || !session.initialized) {
            return McpReply(HttpStatus.BAD_REQUEST, mcpError(id, -32000, "MCP session is not initialized"))
        }
        return try {
            val result = when (method) {
                "tools/list" -> JSONObject().put("tools", JSONArray(TOOLS.map { it.metadata() }))
                "tools/call" -> callTool(arguments, session.version)
                "resources/list" -> JSONObject().put("resources", JSONArray().put(statusResource()))
                "resources/templates/list" -> JSONObject().put("resourceTemplates", JSONArray())
                "resources/read" -> readResource(arguments)
                "resources/subscribe", "resources/unsubscribe" -> {
                    checkUri(arguments)
                    session.subscribed.value = method == "resources/subscribe"
                    JSONObject()
                }
                else -> return rpcError(id, -32601, "Method not found")
            }
            success(id, result)
        } catch (error: RpcError) {
            rpcError(id, error.code, error.message)
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            rpcError(id, -32603, "Internal error")
        }
    }

    private fun initialize(
        id: Any?,
        params: JSONObject,
        createSession: (String) -> McpSession?,
    ): McpReply {
        val requested = params.opt("protocolVersion") as? String
        val client = params.optJSONObject("clientInfo")
        if (requested.isNullOrEmpty() || params.optJSONObject("capabilities") == null || client == null ||
            (client.opt("name") as? String).isNullOrBlank() || (client.opt("version") as? String).isNullOrBlank()
        ) return rpcError(id, -32602, "Invalid initialize params")
        val version = requested.takeIf { it in MCP_VERSIONS } ?: LATEST_MCP_VERSION
        val session = createSession(version)
            ?: return McpReply(HttpStatus.UNAVAILABLE, mcpError(id, -32000, "MCP session limit reached"))
        val result = JSONObject().put("protocolVersion", version)
            .put("capabilities", JSONObject().put("tools", JSONObject()).put(
                "resources", JSONObject().put("subscribe", true)
            ))
            .put("serverInfo", JSONObject().put("name", "protonvpn-android").put("version", "1.0.0"))
            .put("instructions", "VPN mutations change the phone's VPN connection or settings. " +
                "Use vpn_protocols and vpn_list_countries to discover supported values. " +
                "Protocol and split tunneling settings apply on the next connection without reconnecting.")
        return McpReply(HttpStatus.OK, mcpResult(id, result), session.id)
    }

    private suspend fun callTool(params: JSONObject, version: String): JSONObject {
        val name = params.opt("name") as? String ?: invalidParams()
        val tool = TOOLS_BY_NAME[name] ?: throw RpcError(-32602, "Unknown tool")
        val args = if (params.has("arguments")) params.optJSONObject("arguments") ?: invalidParams() else JSONObject()
        if (!tool.accepts(args)) return toolError("invalid_arguments", version)
        val payload = dispatch(tool.action, args)
        // Unwrap the bridge result; MCP already carries an execution-error indicator.
        return when (payload.opt("ok")) {
            true -> payload.optJSONObject("data")?.let { toolResult(it, version, isError = false) }
                ?: toolError("internal_error", version)
            false -> toolError(payload.opt("error") as? String ?: "internal_error", version)
            else -> toolError("internal_error", version)
        }
    }

    private fun toolError(code: String, version: String) =
        toolResult(JSONObject().put("error", code), version, isError = true)

    private fun toolResult(payload: JSONObject, version: String, isError: Boolean): JSONObject {
        val serialized = payload.toString()
        val tooLarge = serialized.length > MAX_TOOL_TEXT_CHARS
        val content = if (tooLarge) JSONObject().put("error", "result_too_large") else payload
        val text = if (tooLarge) content.toString() else serialized
        val result = JSONObject().put("isError", isError || tooLarge)
            .put("content", JSONArray().put(JSONObject().put("type", "text").put("text", text)))
        if (version != BATCH_MCP_VERSION) result.put("structuredContent", content)
        return result
    }

    private suspend fun readResource(params: JSONObject): JSONObject {
        checkUri(params)
        val snapshot = status.first().toString()
        if (snapshot.length > MAX_TOOL_TEXT_CHARS) throw RpcError(-32603, "Resource exceeds response limit")
        return JSONObject().put("contents", JSONArray().put(JSONObject().put("uri", VPN_STATUS_URI)
            .put("mimeType", "application/json").put("text", snapshot)))
    }

    private fun checkUri(params: JSONObject) {
        val uri = params.opt("uri") as? String ?: invalidParams()
        if (uri != VPN_STATUS_URI) throw RpcError(-32002, "Resource not found")
    }

    private fun statusResource() = JSONObject().put("uri", VPN_STATUS_URI).put("name", "vpn_status")
        .put("description", "Current Proton VPN connection status as JSON.").put("mimeType", "application/json")

    private fun success(id: Any?, result: JSONObject) = McpReply(HttpStatus.OK, mcpResult(id, result))
    private fun rpcError(id: Any?, code: Int, message: String) = McpReply(HttpStatus.OK, mcpError(id, code, message))
    private fun invalidRequest() = McpReply(HttpStatus.BAD_REQUEST, mcpError(null, -32600, "Invalid Request"))
    private fun invalidParams(): Nothing = throw RpcError(-32602, "Invalid params")

    private class RpcError(val code: Int, override val message: String) : Exception(message)

    private class Tool(
        val action: String,
        private val description: String,
        private val fields: Map<String, Field> = emptyMap(),
        private val required: Set<String> = emptySet(),
        private val mutates: Boolean = false,
        private val constraint: (JSONObject) -> Boolean = { true },
    ) {
        val name = "vpn_$action"

        fun accepts(args: JSONObject): Boolean = required.all(args::has) &&
            args.keys().asSequence().all { rawKey ->
                val key = rawKey as? String ?: return@all false
                fields[key]?.accepts(args.opt(key)) == true
            } && constraint(args)

        fun metadata(): JSONObject {
            val properties = JSONObject()
            for ((name, field) in fields) properties.put(name, field.schema)
            val input = JSONObject().put("type", "object").put("properties", properties)
                .put("additionalProperties", false)
            if (required.isNotEmpty()) input.put("required", JSONArray(required))
            return JSONObject().put("name", name).put("description", description).put("inputSchema", input)
                .put("annotations", JSONObject().put("readOnlyHint", !mutates))
        }
    }

    private class Field(val schema: JSONObject, val accepts: (Any?) -> Boolean)

    private companion object {
        const val MAX_BATCH = 8
        const val MAX_TOOL_TEXT_CHARS = 48000
        val COUNTRY_CODE = Regex("[A-Za-z]{2}")
        val COUNTRY = Field(JSONObject().put("type", "string").put("pattern", "^[A-Za-z]{2}$")
            .put("description", "Two-letter country code.")) { it is String && COUNTRY_CODE.matches(it) }
        val SERVER = Field(JSONObject().put("type", "string").put("minLength", 1).put("maxLength", 128)
            .put("description", "A server_id returned by vpn_list_servers.")) {
            it is String && it.isNotBlank() && it.length <= 128
        }
        val PROTOCOL = choices("Protocol from vpn_protocols.", "smart", "wireguard-udp", "wireguard-tcp", "stealth")
        val ENABLED = Field(JSONObject().put("type", "boolean").put("description", "Enable split tunneling.")) {
            it is Boolean
        }
        val MODE = choices("Which configured destinations use the VPN.", "include_only", "exclude_only")
        val RULE_KIND = choices("Application package or numerical IP address/CIDR.", "app", "ip")
        val RULES = Field(JSONObject().put("type", "array").put("minItems", 1).put("maxItems", 32)
            .put("items", JSONObject().put("type", "string").put("minLength", 1).put("maxLength", 255))) {
            it is JSONArray && it.length() in 1..32 && (0 until it.length()).all { index ->
                val value = it.opt(index)
                value is String && value.length in 1..255
            }
        }
        val SPLIT_RULE_FIELDS = mapOf("mode" to MODE, "kind" to RULE_KIND, "rules" to RULES)
        val SPLIT_RULE_REQUIRED = SPLIT_RULE_FIELDS.keys
        val OPERATION_ID = Field(JSONObject().put("type", "string").put("format", "uuid")
            .put("description", "Operation ID returned by connect or disconnect.")) {
            it is String && it.length == 36
        }
        val TOOLS = listOf(
            Tool("status", "Read current Proton VPN state and the latest MCP connection operation."),
            Tool("get_operation", "Read the progress and observed outcome of a connection operation.",
                mapOf("operation_id" to OPERATION_ID), required = setOf("operation_id")),
            Tool("settings", "Read the effective VPN protocol and split tunneling settings."),
            Tool("list_countries", "List countries with servers available on the signed-in plan."),
            Tool("protocols", "List available protocols and the configured protocol."),
            Tool("list_servers", "List available servers in a country. Use next_offset to fetch another page.",
                mapOf("country" to COUNTRY, "limit" to integer(1, 100, 30), "offset" to integer(0, Int.MAX_VALUE, 0)),
                required = setOf("country")),
            Tool("connect", "Connect to the fastest VPN server, a country, or a specific server. " +
                "Do not supply both country and server_id. Optional protocol applies only to this connection.",
                mapOf("country" to COUNTRY, "server_id" to SERVER, "protocol" to PROTOCOL), mutates = true) {
                !it.has("country") || !it.has("server_id")
            },
            Tool("disconnect", "Disconnect the current VPN connection.", mutates = true),
            Tool("set_protocol", "Save the default VPN protocol without reconnecting.",
                mapOf("protocol" to PROTOCOL), required = setOf("protocol"), mutates = true),
            Tool("list_split_rules", "List saved split-tunnel rules for a mode and kind, with pagination.",
                mapOf("mode" to MODE, "kind" to RULE_KIND, "limit" to integer(1, 50, 30),
                    "offset" to integer(0, Int.MAX_VALUE, 0)), required = setOf("mode", "kind")),
            Tool("add_split_rules", "Add application packages or numerical IP/CIDR rules without reconnecting.",
                SPLIT_RULE_FIELDS, required = SPLIT_RULE_REQUIRED, mutates = true),
            Tool("remove_split_rules", "Remove exact saved application or IP/CIDR rules without reconnecting.",
                SPLIT_RULE_FIELDS, required = SPLIT_RULE_REQUIRED, mutates = true),
            Tool("set_split_tunneling", "Save enabled and/or mode without reconnecting; app and IP lists are unchanged.",
                mapOf("enabled" to ENABLED, "mode" to MODE), mutates = true) { it.length() > 0 },
        )
        val TOOLS_BY_NAME = TOOLS.associateBy(Tool::name)

        fun integer(min: Int, max: Int, default: Int) = Field(JSONObject().put("type", "integer")
            .put("minimum", min).put("maximum", max).put("default", default)) { it is Int && it in min..max }

        fun choices(description: String, vararg values: String) = Field(JSONObject().put("type", "string")
            .put("description", description).put("enum", JSONArray(values.toList()))) { it is String && it in values }
    }
}

internal fun mcpError(id: Any?, code: Int, message: String): JSONObject = JSONObject().put("jsonrpc", "2.0")
    .put("id", id ?: JSONObject.NULL).put("error", JSONObject().put("code", code).put("message", message))

private fun mcpResult(id: Any?, result: JSONObject): JSONObject = JSONObject().put("jsonrpc", "2.0")
    .put("id", id ?: JSONObject.NULL).put("result", result)
