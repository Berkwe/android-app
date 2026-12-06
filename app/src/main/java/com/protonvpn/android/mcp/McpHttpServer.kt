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

import java.io.BufferedInputStream
import java.io.Closeable
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject

/** Single-use, in-process HTTP/1.1 transport. No cleartext traffic leaves IPv4 loopback. */
class McpHttpServer(
    private val port: Int,
    token: String,
    dispatch: suspend (String, JSONObject) -> JSONObject,
    private val status: Flow<JSONObject>,
) : Closeable {
    private val tokenBytes = token.toByteArray(Charsets.US_ASCII)
    private val protocol = McpProtocol(dispatch, status)
    private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private val allowedHosts = setOf("127.0.0.1:$port", "localhost:$port")
    private val lock = Any()
    private val sockets = mutableSetOf<Socket>()
    private val sessions = mutableMapOf<String, McpSession>()
    private var listener: ServerSocket? = null
    private var closed = false
    private var openStreams = 0

    init {
        require(port in 1..65535)
        require(token.length in 1..256 && BEARER_TOKEN.matches(token))
    }

    suspend fun run(onReady: () -> Unit): Unit = withContext(Dispatchers.IO) {
        coroutineScope {
            ServerSocket().use { server ->
                synchronized(lock) {
                    if (closed) return@coroutineScope
                    check(listener == null) { "MCP server is already running" }
                    server.reuseAddress = true
                    server.soTimeout = IO_POLL_MS
                    server.bind(InetSocketAddress(loopback, port), MAX_CONNECTIONS)
                    listener = server
                }
                try {
                    onReady()
                    while (true) {
                        currentCoroutineContext().ensureActive()
                        val socket = try {
                            server.accept()
                        } catch (_: SocketTimeoutException) {
                            continue // Periodically observe cancellation even without traffic.
                        } catch (e: IOException) {
                            if (server.isClosed) break else throw e
                        }
                        val admitted = synchronized(lock) {
                            !closed && socket.inetAddress == loopback && sockets.size < MAX_CONNECTIONS &&
                                sockets.add(socket)
                        }
                        if (admitted) launch { serve(socket) } else socket.closeQuietly()
                    }
                } finally {
                    close() // Unblock socket reads/writes before the scope waits on children.
                    currentCoroutineContext().cancelChildren()
                }
            }
        }
    }

    override fun close() {
        val toClose = synchronized(lock) {
            if (closed) return
            closed = true
            listener.closeQuietly()
            listener = null
            sessions.clear()
            sockets.toList().also { sockets.clear() }
        }
        toClose.forEach { it.closeQuietly() }
    }

    private suspend fun serve(socket: Socket) = coroutineScope {
        // Socket SO_TIMEOUT covers reads only. Closing from another coroutine also bounds writes.
        val watchdog = launch(Dispatchers.Default) {
            delay(MAX_CONNECTION_MS)
            socket.closeQuietly()
        }
        try {
            socket.soTimeout = IO_POLL_MS
            socket.tcpNoDelay = true
            handle(BufferedInputStream(socket.getInputStream()), socket.getOutputStream(), socket)
        } catch (_: IOException) {
            // The peer disconnected or the socket was closed during shutdown.
        } finally {
            watchdog.cancel()
            socket.closeQuietly()
            synchronized(lock) { sockets.remove(socket) }
        }
    }

    private suspend fun handle(input: BufferedInputStream, output: OutputStream, socket: Socket) {
        val request = try {
            readRequest(input)
        } catch (error: HttpError) {
            output.respond(error.status)
            return
        }
        val headers = request.headers
        val origin = headers["origin"]
        if (origin != null && origin != "http://127.0.0.1:$port" && origin != "http://localhost:$port") {
            return output.respond(HttpStatus.FORBIDDEN)
        }
        val host = headers["host"] ?: return output.respond(HttpStatus.BAD_REQUEST)
        if (host.lowercase(Locale.ROOT) !in allowedHosts) return output.respond(HttpStatus.FORBIDDEN)
        if (!authorized(headers["authorization"])) {
            return output.respond(HttpStatus.UNAUTHORIZED, extra = "WWW-Authenticate: Bearer realm=\"protonvpn-mcp\"\r\n")
        }
        if (request.target != "/mcp") return output.respond(HttpStatus.NOT_FOUND)
        if (request.method !in METHODS) {
            return output.respond(HttpStatus.METHOD_NOT_ALLOWED, extra = "Allow: POST, GET, DELETE\r\n")
        }
        if (headers.containsKey("transfer-encoding")) return output.respond(HttpStatus.BAD_REQUEST)
        if (headers.containsKey("content-encoding")) return output.respond(HttpStatus.UNSUPPORTED_MEDIA)
        if (headers.containsKey("expect")) return output.respond(HttpStatus.EXPECTATION_FAILED)
        val declaredVersion = headers["mcp-protocol-version"]
        if (declaredVersion != null && declaredVersion !in MCP_VERSIONS) return output.respond(HttpStatus.BAD_REQUEST)
        val sessionId = headers["mcp-session-id"]
        val session = if (sessionId == null) null else {
            findSession(sessionId) ?: return output.respond(HttpStatus.NOT_FOUND)
        }
        if (session != null && declaredVersion != null && declaredVersion != session.version) {
            return output.respond(HttpStatus.BAD_REQUEST)
        }
        val length = headers["content-length"]?.let {
            if (it.isEmpty() || it.any { ch -> ch !in '0'..'9' }) return output.respond(HttpStatus.BAD_REQUEST)
            it.toIntOrNull() ?: return output.respond(HttpStatus.TOO_LARGE)
        }
        if (length != null && length > MAX_BODY_BYTES) return output.respond(HttpStatus.TOO_LARGE)
        if (request.method != "POST" && length != null && length != 0) return output.respond(HttpStatus.BAD_REQUEST)
        when (request.method) {
            "GET" -> {
                if (!accepts(headers["accept"], "text/event-stream")) return output.respond(HttpStatus.NOT_ACCEPTABLE)
                // Some SDKs open GET alongside the initialized notification, before POST completes.
                if (session == null) return output.respond(HttpStatus.BAD_REQUEST)
                val availability = openStream(session, socket)
                if (availability != HttpStatus.OK) return output.respond(availability)
                try {
                    stream(output, session)
                } finally {
                    synchronized(lock) {
                        session.stream = null
                        session.lastUsed = System.nanoTime()
                        openStreams--
                    }
                }
            }
            "DELETE" -> {
                if (session == null) return output.respond(HttpStatus.BAD_REQUEST)
                val streamSocket = synchronized(lock) { sessions.remove(session.id)?.stream }
                streamSocket.closeQuietly()
                output.respond(HttpStatus.NO_CONTENT)
            }
            "POST" -> {
                val accept = headers["accept"]
                if (!accepts(accept, "application/json") || !accepts(accept, "text/event-stream")) {
                    return output.respond(HttpStatus.NOT_ACCEPTABLE)
                }
                val contentType = headers["content-type"]
                if (contentType == null || !JSON_CONTENT_TYPE.matches(contentType)) {
                    return output.respond(HttpStatus.UNSUPPORTED_MEDIA)
                }
                if (length == null) return output.respond(HttpStatus.LENGTH_REQUIRED)
                val bytes = try {
                    readBody(input, length)
                } catch (error: HttpError) {
                    return output.respond(error.status)
                }
                val body = try {
                    Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
                } catch (_: CharacterCodingException) {
                    return output.respondJson(HttpStatus.BAD_REQUEST, mcpError(null, -32700, "Parse error"))
                }
                if (session != null && findSession(session.id) !== session) return output.respond(HttpStatus.NOT_FOUND)
                val reply = withTimeoutOrNull(MAX_RPC_MS) {
                    protocol.handle(body, declaredVersion, session, ::createSession)
                } ?: return output.respond(HttpStatus.GATEWAY_TIMEOUT)
                output.respondJson(reply.status, reply.body, reply.sessionId)
            }
        }
    }

    private fun authorized(header: String?): Boolean {
        if (header == null || !header.startsWith("Bearer ", ignoreCase = true)) return false
        val credential = header.substring(7).trimStart(' ')
        return credential.length <= 256 && BEARER_TOKEN.matches(credential) &&
            MessageDigest.isEqual(tokenBytes, credential.toByteArray(Charsets.US_ASCII))
    }

    private fun createSession(version: String): McpSession? = synchronized(lock) {
        expireSessions()
        if (closed || sessions.size >= MAX_SESSIONS) return null
        McpSession(UUID.randomUUID().toString(), version).also { sessions[it.id] = it }
    }

    private fun findSession(id: String): McpSession? = synchronized(lock) {
        expireSessions()
        sessions[id]?.also { it.lastUsed = System.nanoTime() }
    }

    // Caller holds lock. Active streams keep their sessions alive.
    private fun expireSessions() {
        val now = System.nanoTime()
        val entries = sessions.values.iterator()
        while (entries.hasNext()) {
            val session = entries.next()
            if (session.stream == null && now - session.lastUsed >= SESSION_IDLE_NS) entries.remove()
        }
    }

    private fun openStream(session: McpSession, socket: Socket): HttpStatus = synchronized(lock) {
        when {
            sessions[session.id] !== session -> HttpStatus.NOT_FOUND
            session.stream != null -> HttpStatus.CONFLICT
            openStreams >= MAX_STREAMS -> HttpStatus.UNAVAILABLE
            else -> {
                session.stream = socket
                openStreams++
                HttpStatus.OK
            }
        }
    }

    private suspend fun stream(output: OutputStream, session: McpSession) = coroutineScope {
        output.writeHead(HttpStatus.OK, "Content-Type: text/event-stream\r\n")
        output.sendSse("retry: $STREAM_RETRY_MS\n: connected\n\n")
        val updates = Channel<Unit>(Channel.CONFLATED)
        val watcher = launch {
            // A fresh stream can invalidate a subscribed cache, but there is no event replay.
            status.combine(session.subscribed) { snapshot, subscribed ->
                if (subscribed) snapshot.toString() else null
            }.distinctUntilChanged().conflate().collect {
                if (it != null) updates.trySend(Unit)
            }
        }
        try {
            withTimeoutOrNull(MAX_STREAM_MS) {
                while (true) {
                    val update = withTimeoutOrNull(HEARTBEAT_MS) { updates.receive() }
                    if (update == null) {
                        output.sendSse(": keepalive\n\n")
                    } else if (session.initialized && session.subscribed.value) {
                        output.sendSse("event: message\ndata: $STATUS_UPDATED\n\n")
                        delay(MIN_UPDATE_INTERVAL_MS)
                    }
                }
            }
            output.sendSse("retry: $STREAM_RETRY_MS\n\n")
        } finally {
            watcher.cancel()
        }
    }

    private data class Request(val method: String, val target: String, val headers: Map<String, String>)

    private fun readRequest(input: BufferedInputStream): Request {
        val deadline = deadline()
        val start = readLine(input, deadline).split(' ')
        if (start.size != 3 || !HEADER_NAME.matches(start[0]) || start[1].isEmpty() || start[2] != "HTTP/1.1") {
            throw HttpError(HttpStatus.BAD_REQUEST)
        }
        val headers = mutableMapOf<String, String>()
        var remaining = MAX_HEADER_BYTES - start.sumOf { it.length } - 4
        while (true) {
            val line = readLine(input, deadline)
            remaining -= line.length + 2
            if (remaining < 0) throw HttpError(HttpStatus.HEADERS_TOO_LARGE)
            if (line.isEmpty()) return Request(start[0], start[1], headers)
            if (headers.size >= MAX_HEADER_COUNT) throw HttpError(HttpStatus.HEADERS_TOO_LARGE)
            val colon = line.indexOf(':')
            if (colon <= 0) throw HttpError(HttpStatus.BAD_REQUEST)
            val name = line.substring(0, colon)
            if (!HEADER_NAME.matches(name)) throw HttpError(HttpStatus.BAD_REQUEST)
            val value = line.substring(colon + 1).trim(' ', '\t')
            if (headers.put(name.lowercase(Locale.ROOT), value) != null) throw HttpError(HttpStatus.BAD_REQUEST)
        }
    }

    private fun readLine(input: BufferedInputStream, deadline: Long): String {
        val line = StringBuilder()
        while (true) {
            when (val byte = timedRead(deadline, input::read)) {
                '\r'.code -> {
                    if (timedRead(deadline, input::read) != '\n'.code) throw HttpError(HttpStatus.BAD_REQUEST)
                    return line.toString()
                }
                -1 -> throw IOException("Incomplete HTTP headers")
                in 32..126, '\t'.code -> {
                    if (line.length >= MAX_LINE_BYTES) throw HttpError(HttpStatus.HEADERS_TOO_LARGE)
                    line.append(byte.toChar())
                }
                else -> throw HttpError(HttpStatus.BAD_REQUEST)
            }
        }
    }

    private fun readBody(input: BufferedInputStream, length: Int): ByteArray {
        val bytes = ByteArray(length)
        val deadline = deadline()
        var offset = 0
        while (offset < length) {
            val count = timedRead(deadline) { input.read(bytes, offset, length - offset) }
            if (count < 0) throw HttpError(HttpStatus.BAD_REQUEST)
            offset += count
        }
        return bytes
    }

    private inline fun timedRead(deadline: Long, read: () -> Int): Int {
        while (System.nanoTime() - deadline < 0) {
            try {
                return read()
            } catch (_: SocketTimeoutException) {
                // A single deadline covers all reads, including slow-drip clients.
            }
        }
        throw HttpError(HttpStatus.REQUEST_TIMEOUT)
    }

    private fun deadline() = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(MAX_READ_MS)

    private fun accepts(header: String?, media: String): Boolean {
        if (header == null) return false
        var bestSpecificity = 0
        var bestQuality = 0.0
        for (entry in header.split(',')) {
            val parts = entry.split(';')
            val specificity = when (parts[0].trim().lowercase(Locale.ROOT)) {
                media -> 3
                "${media.substringBefore('/')}/*" -> 2
                "*/*" -> 1
                else -> continue
            }
            val quality = parts.drop(1).firstOrNull { it.substringBefore('=').trim().equals("q", true) }
                ?.let { it.substringAfter('=', "").trim().toDoubleOrNull()?.takeIf { q -> q in 0.0..1.0 } ?: 0.0 }
                ?: 1.0
            if (specificity > bestSpecificity || (specificity == bestSpecificity && quality > bestQuality)) {
                bestSpecificity = specificity
                bestQuality = quality
            }
        }
        return bestQuality > 0.0
    }

    private fun OutputStream.respondJson(status: HttpStatus, body: Any?, sessionId: String? = null) {
        if (body == null) return respond(status)
        val bytes = body.toString().toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_OUTPUT_BYTES) return respond(HttpStatus.INTERNAL_ERROR)
        val sessionHeader = if (sessionId == null) "" else "Mcp-Session-Id: $sessionId\r\n"
        respond(status, bytes, "Content-Type: application/json\r\n$sessionHeader")
    }

    private fun OutputStream.respond(status: HttpStatus, bytes: ByteArray = byteArrayOf(), extra: String = "") {
        val length = if (status == HttpStatus.NO_CONTENT) "" else "Content-Length: ${bytes.size}\r\n"
        writeHead(status, length + extra)
        write(bytes)
        flush()
    }

    private fun OutputStream.writeHead(status: HttpStatus, headers: String) {
        val head = "HTTP/1.1 ${status.line}\r\nConnection: close\r\nCache-Control: no-store\r\n" +
            "X-Content-Type-Options: nosniff\r\n$headers\r\n"
        write(head.toByteArray(Charsets.US_ASCII))
    }

    private fun OutputStream.sendSse(text: String) {
        write(text.toByteArray(Charsets.UTF_8))
        flush()
    }

    private fun Closeable?.closeQuietly() {
        try {
            this?.close()
        } catch (_: IOException) {
            // Already closed.
        }
    }

    private class HttpError(val status: HttpStatus) : Exception()

    private companion object {
        val METHODS = setOf("POST", "GET", "DELETE")
        val HEADER_NAME = Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+")
        val BEARER_TOKEN = Regex("[A-Za-z0-9._~+/-]+=*")
        val JSON_CONTENT_TYPE = Regex("application/json(?: *; *charset *= *(?:utf-8|\"utf-8\"))?", RegexOption.IGNORE_CASE)
        val STATUS_UPDATED = JSONObject().put("jsonrpc", "2.0").put("method", "notifications/resources/updated")
            .put("params", JSONObject().put("uri", VPN_STATUS_URI)).toString()
        const val IO_POLL_MS = 1000
        const val MAX_READ_MS = 5000L
        const val MAX_RPC_MS = 12000L
        const val MAX_STREAM_MS = 60000L
        const val MAX_CONNECTION_MS = 75000L
        const val HEARTBEAT_MS = 10000L
        const val STREAM_RETRY_MS = 3000L
        const val MIN_UPDATE_INTERVAL_MS = 500L
        const val MAX_CONNECTIONS = 12
        const val MAX_STREAMS = 4
        const val MAX_SESSIONS = 32
        val SESSION_IDLE_NS = TimeUnit.MINUTES.toNanos(15)
        const val MAX_LINE_BYTES = 4096
        const val MAX_HEADER_BYTES = 16384
        const val MAX_HEADER_COUNT = 48
        const val MAX_BODY_BYTES = 32768
        const val MAX_OUTPUT_BYTES = 262144
    }
}

internal enum class HttpStatus(val line: String) {
    OK("200 OK"),
    ACCEPTED("202 Accepted"),
    NO_CONTENT("204 No Content"),
    BAD_REQUEST("400 Bad Request"),
    UNAUTHORIZED("401 Unauthorized"),
    FORBIDDEN("403 Forbidden"),
    NOT_FOUND("404 Not Found"),
    METHOD_NOT_ALLOWED("405 Method Not Allowed"),
    NOT_ACCEPTABLE("406 Not Acceptable"),
    REQUEST_TIMEOUT("408 Request Timeout"),
    CONFLICT("409 Conflict"),
    LENGTH_REQUIRED("411 Length Required"),
    TOO_LARGE("413 Content Too Large"),
    UNSUPPORTED_MEDIA("415 Unsupported Media Type"),
    EXPECTATION_FAILED("417 Expectation Failed"),
    HEADERS_TOO_LARGE("431 Request Header Fields Too Large"),
    INTERNAL_ERROR("500 Internal Server Error"),
    UNAVAILABLE("503 Service Unavailable"),
    GATEWAY_TIMEOUT("504 Gateway Timeout"),
}
