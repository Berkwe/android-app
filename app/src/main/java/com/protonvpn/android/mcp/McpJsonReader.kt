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
import org.json.JSONArray
import org.json.JSONObject

/** Strict JSON reader for an already size-bounded HTTP body. Android's JSONObject parser is lenient. */
internal class McpJsonReader(private val source: String) {
    private var position = 0

    fun read(): Any {
        val result = value(0)
        whitespace()
        if (position != source.length) malformed()
        return result
    }

    private fun value(depth: Int): Any {
        if (depth > MAX_DEPTH) malformed()
        whitespace()
        return when (peek()) {
            '{' -> objectValue(depth)
            '[' -> arrayValue(depth)
            '"' -> string()
            't' -> literal("true", true)
            'f' -> literal("false", false)
            'n' -> literal("null", JSONObject.NULL)
            '-', in '0'..'9' -> number()
            else -> malformed()
        }
    }

    private fun objectValue(depth: Int): JSONObject {
        expect('{')
        val result = JSONObject()
        whitespace()
        if (take('}')) return result
        do {
            whitespace()
            val name = string()
            if (result.has(name)) malformed()
            whitespace()
            expect(':')
            result.put(name, value(depth + 1))
            whitespace()
        } while (take(','))
        expect('}')
        return result
    }

    private fun arrayValue(depth: Int): JSONArray {
        expect('[')
        val result = JSONArray()
        whitespace()
        if (take(']')) return result
        do {
            result.put(value(depth + 1))
            whitespace()
        } while (take(','))
        expect(']')
        return result
    }

    private fun string(): String {
        expect('"')
        val result = StringBuilder()
        while (position < source.length) {
            when (val char = source[position++]) {
                '"' -> return result.toString().also(::checkSurrogates)
                '\\' -> result.append(escapedChar())
                in '\u0000'..'\u001f' -> malformed()
                else -> result.append(char)
            }
        }
        malformed()
    }

    private fun checkSurrogates(text: String) {
        var index = 0
        while (index < text.length) {
            val char = text[index++]
            if (char.isHighSurrogate()) {
                if (index == text.length || !text[index++].isLowSurrogate()) malformed()
            } else if (char.isLowSurrogate()) {
                malformed()
            }
        }
    }

    private fun escapedChar(): Char {
        if (position == source.length) malformed()
        return when (val escaped = source[position++]) {
            '"', '\\', '/' -> escaped
            'b' -> '\b'
            'f' -> '\u000c'
            'n' -> '\n'
            'r' -> '\r'
            't' -> '\t'
            'u' -> {
                if (source.length - position < 4) malformed()
                var code = 0
                repeat(4) {
                    val digit = when (val char = source[position++]) {
                        in '0'..'9' -> char - '0'
                        in 'a'..'f' -> char - 'a' + 10
                        in 'A'..'F' -> char - 'A' + 10
                        else -> malformed()
                    }
                    code = (code shl 4) or digit
                }
                code.toChar()
            }
            else -> malformed()
        }
    }

    private fun number(): Number {
        val start = position
        take('-')
        if (!take('0')) digits()
        if (take('.')) digits()
        if (take('e') || take('E')) {
            if (!take('+')) take('-')
            digits()
        }
        val text = source.substring(start, position)
        return text.toIntOrNull() ?: text.toLongOrNull() ?: text.toDoubleOrNull()?.takeIf { it.isFinite() } ?: malformed()
    }

    private fun digits() {
        if (peek() !in '0'..'9') malformed()
        while (peek() in '0'..'9') position++
    }

    private fun <T : Any> literal(word: String, value: T): T {
        if (!source.startsWith(word, position)) malformed()
        position += word.length
        return value
    }

    private fun whitespace() {
        while (true) {
            when (peek()) {
                ' ', '\t', '\n', '\r' -> position++
                else -> return
            }
        }
    }

    private fun peek(): Char = source.getOrElse(position) { '\u0000' }

    private fun take(char: Char): Boolean {
        if (peek() != char) return false
        position++
        return true
    }

    private fun expect(char: Char) {
        if (!take(char)) malformed()
    }

    private fun malformed(): Nothing = throw IOException("Invalid JSON")

    private companion object {
        const val MAX_DEPTH = 24
    }
}
