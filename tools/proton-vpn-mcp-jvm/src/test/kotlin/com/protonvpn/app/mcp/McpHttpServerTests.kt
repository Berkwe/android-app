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

package com.protonvpn.app.mcp

import com.protonvpn.android.mcp.McpHttpServer
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Locale
import java.util.concurrent.ConcurrentLinkedQueue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class McpHttpServerTests {

    @Test
    fun `initialize lists tools and dispatches a tool call over HTTP`() = withServer { endpoint, calls ->
        val init = endpoint.initialize()
        assertEquals(PROTOCOL_VERSION, init.getString("protocolVersion"))
        assertTrue(init.getJSONObject("capabilities").has("tools"))
        assertEquals("protonvpn-android", init.getJSONObject("serverInfo").getString("name"))

        val tools = endpoint.post("tools/list", id = 2).rpcResult(2).getJSONArray("tools")
        val definitions = (0 until tools.length()).map { tools.getJSONObject(it) }
        val toolNames = definitions.map { it.getString("name") }
        assertTrue("vpn_status not found in $toolNames", "vpn_status" in toolNames)
        val listServers = definitions.single { it.getString("name") == "vpn_list_servers" }
        assertEquals("object", listServers.getJSONObject("inputSchema").getString("type"))
        assertTrue("Discovery must not dispatch tools", calls.isEmpty())

        val result = endpoint.post(
            "tools/call",
            id = 3,
            params = toolCall(),
            origin = "http://$LOOPBACK:${endpoint.port}",
        ).rpcResult(3)
        assertFalse(result.getBoolean("isError"))
        val content = result.getJSONArray("content").getJSONObject(0)
        assertEquals("text", content.getString("type"))
        assertToolPayload(JSONObject(content.getString("text")))
        assertToolPayload(result.getJSONObject("structuredContent"))
        assertEquals(listOf(DispatchCall("list_servers", "CH", 2)), calls.toList())
    }

    @Test
    fun `missing or incorrect bearer cannot dispatch a tool`() = withServer { endpoint, calls ->
        endpoint.initialize()
        val missing = endpoint.post("tools/call", id = 2, params = toolCall(), authorization = null)
        assertEquals("Missing Authorization", 401, missing.status)
        assertTrue("Expected a Bearer challenge", missing.headers["www-authenticate"]?.startsWith("Bearer ") == true)

        val bad = endpoint.post("tools/call", id = 3, params = toolCall(), authorization = "Bearer wrong-token")
        assertEquals("Incorrect token", 401, bad.status)
        assertTrue(calls.isEmpty())
    }

    @Test
    fun `non-loopback Host is rejected even with a valid bearer`() = withServer { endpoint, calls ->
        endpoint.initialize()
        val response = endpoint.post(
            "tools/call",
            id = 2,
            params = toolCall(),
            host = "untrusted.example:${endpoint.port}",
        )
        assertEquals(403, response.status)
        assertTrue(calls.isEmpty())
    }

    @Test
    fun `untrusted Origin is rejected even with a valid bearer and loopback Host`() = withServer { endpoint, calls ->
        endpoint.initialize()
        val response = endpoint.post(
            "tools/call",
            id = 2,
            params = toolCall(),
            origin = "http://untrusted.example:${endpoint.port}",
        )
        assertEquals(403, response.status)
        assertTrue(calls.isEmpty())
    }

    @Test
    fun `subscribed clients receive a resource update over GET SSE`() = withServer { endpoint, calls ->
        val uri = "protonvpn://status"
        endpoint.initialize()
        endpoint.post("resources/subscribe", id = 2, params = JSONObject().put("uri", uri)).rpcResult(2)
        endpoint.subscribe { read ->
            // The StateFlow first emits the cached state; a second emission is a real update.
            assertEquals(uri, read().getJSONObject("params").getString("uri"))
            endpoint.status.value = JSONObject().put("state", "connected")
            val update = read()
            assertEquals("notifications/resources/updated", update.getString("method"))
            assertEquals(uri, update.getJSONObject("params").getString("uri"))
        }
        val contents = endpoint.post("resources/read", id = 3, params = JSONObject().put("uri", uri))
            .rpcResult(3).getJSONArray("contents")
        assertEquals("connected", JSONObject(contents.getJSONObject(0).getString("text")).getString("state"))
        assertTrue(calls.isEmpty())
    }

    @Test
    fun `subscription established after SSE opens invalidates current snapshot`() = withServer { endpoint, _ ->
        val uri = "protonvpn://status"
        endpoint.initialize()
        endpoint.subscribe { read ->
            endpoint.post("resources/subscribe", id = 2, params = JSONObject().put("uri", uri)).rpcResult(2)
            val update = read()
            assertEquals("notifications/resources/updated", update.getString("method"))
            assertEquals(uri, update.getJSONObject("params").getString("uri"))
        }
    }

    private fun assertToolPayload(payload: JSONObject) {
        assertEquals("CH", payload.getString("country"))
    }

    private fun withServer(block: (Endpoint, Collection<DispatchCall>) -> Unit) = runBlocking {
        val calls = ConcurrentLinkedQueue<DispatchCall>()
        // The server takes an explicit port. Ask the OS for an ephemeral port before starting it.
        val port = ServerSocket().use {
            it.bind(InetSocketAddress(LOOPBACK, 0))
            it.localPort
        }
        val status = MutableStateFlow(JSONObject().put("state", "disconnected"))
        val server = McpHttpServer(
            port,
            TOKEN,
            { action, args ->
                calls.add(DispatchCall(action, args.optString("country"), args.optInt("limit", -1)))
                JSONObject().put("ok", true).put("data", JSONObject().put("country", args.optString("country")))
            },
            status,
        )
        val ready = CompletableDeferred<Unit>()
        val worker = launch(Dispatchers.IO) { server.run { ready.complete(Unit) } }
        try {
            withTimeout(TIMEOUT_MS.toLong()) { ready.await() }
            block(Endpoint(port, status), calls)
        } finally {
            server.close()
            worker.cancel()
        }
    }

    private data class DispatchCall(val action: String, val country: String, val limit: Int)

    private class Endpoint(val port: Int, val status: MutableStateFlow<JSONObject>) {
        private var sessionId: String? = null
        private var protocolVersion: String? = null

        fun initialize(): JSONObject {
            val response = post(
                "initialize",
                id = 1,
                params = JSONObject()
                    .put("protocolVersion", PROTOCOL_VERSION)
                    .put("capabilities", JSONObject())
                    .put("clientInfo", JSONObject().put("name", "jvm-integration-test").put("version", "1")),
            )
            val result = response.rpcResult(1)
            sessionId = checkNotNull(response.headers["mcp-session-id"]) { "Missing Mcp-Session-Id" }
            protocolVersion = result.getString("protocolVersion")
            assertEquals(202, post("notifications/initialized").status)
            return result
        }

        fun subscribe(block: (() -> JSONObject) -> Unit) = Socket().use { socket ->
            socket.connect(InetSocketAddress(LOOPBACK, port), TIMEOUT_MS)
            socket.soTimeout = TIMEOUT_MS
            val request = "GET /mcp HTTP/1.1\r\nHost: $LOOPBACK:$port\r\n" +
                "Accept: text/event-stream\r\nAuthorization: Bearer $TOKEN\r\n" +
                "Mcp-Session-Id: ${checkNotNull(sessionId)}\r\n" +
                "MCP-Protocol-Version: ${checkNotNull(protocolVersion)}\r\n\r\n"
            socket.getOutputStream().apply { write(request.toByteArray(Charsets.US_ASCII)); flush() }
            socket.getInputStream().bufferedReader(Charsets.UTF_8).use { reader ->
                val response = checkNotNull(reader.readLine())
                assertEquals("200", response.split(' ', limit = 3)[1])
                block {
                    val line = generateSequence { reader.readLine() }.first { it.startsWith("data: ") }
                    JSONObject(line.removePrefix("data: "))
                }
            }
        }

        // Use a plain socket so the JVM HTTP client cannot rewrite the Host header or use a proxy.
        fun post(
            method: String,
            id: Int? = null,
            params: JSONObject = JSONObject(),
            authorization: String? = "Bearer $TOKEN",
            host: String = "$LOOPBACK:$port",
            origin: String? = null,
        ): Response {
            val body = JSONObject().put("jsonrpc", "2.0").put("method", method).put("params", params)
                .apply { if (id != null) put("id", id) }.toString().toByteArray(Charsets.UTF_8)
            val headers = buildString {
                append("POST /mcp HTTP/1.1\r\n")
                append("Host: $host\r\n")
                append("Connection: close\r\n")
                append("Accept: application/json, text/event-stream\r\n")
                append("Content-Type: application/json\r\n")
                append("Content-Length: ${body.size}\r\n")
                if (authorization != null) append("Authorization: $authorization\r\n")
                if (origin != null) append("Origin: $origin\r\n")
                sessionId?.let { append("Mcp-Session-Id: $it\r\n") }
                protocolVersion?.let { append("MCP-Protocol-Version: $it\r\n") }
                append("\r\n")
            }
            return Socket().use { socket ->
                socket.connect(InetSocketAddress(LOOPBACK, port), TIMEOUT_MS)
                socket.soTimeout = TIMEOUT_MS
                socket.getOutputStream().apply {
                    write(headers.toByteArray(Charsets.US_ASCII) + body)
                    flush()
                }
                socket.getInputStream().bufferedReader(Charsets.UTF_8).use { reader ->
                    val statusLine = checkNotNull(reader.readLine()) { "No HTTP response for $method" }
                    val status = statusLine.split(' ', limit = 3)[1].toInt()
                    val responseHeaders = buildMap {
                        while (true) {
                            val line = checkNotNull(reader.readLine()) { "Missing HTTP header terminator" }
                            if (line.isEmpty()) break
                            put(line.substringBefore(':').lowercase(Locale.ROOT), line.substringAfter(':').trim())
                        }
                    }
                    val responseBody = if (responseHeaders["content-length"] == "0") "" else reader.readText()
                    Response(status, responseHeaders, responseBody)
                }
            }
        }
    }

    private data class Response(val status: Int, val headers: Map<String, String>, val body: String) {
        fun rpcResult(id: Int): JSONObject {
            assertEquals(body, 200, status)
            assertEquals("application/json", headers["content-type"]?.substringBefore(';'))
            val envelope = JSONObject(body)
            assertEquals("2.0", envelope.getString("jsonrpc"))
            assertEquals(id, envelope.getInt("id"))
            assertFalse(body, envelope.has("error"))
            return envelope.getJSONObject("result")
        }
    }

    private companion object {
        const val LOOPBACK = "127.0.0.1"
        const val TOKEN = "jvm-test-token"
        const val PROTOCOL_VERSION = "2025-11-25"
        const val TIMEOUT_MS = 5_000

        fun toolCall(): JSONObject = JSONObject().put("name", "vpn_list_servers")
            .put("arguments", JSONObject().put("country", "CH").put("limit", 2))
    }
}
