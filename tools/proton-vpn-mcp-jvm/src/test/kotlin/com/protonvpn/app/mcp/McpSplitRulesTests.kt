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

import com.protonvpn.android.mcp.MAX_PACKAGE_LENGTH
import com.protonvpn.android.mcp.SplitRuleError
import com.protonvpn.android.mcp.mergeSplitRules
import com.protonvpn.android.mcp.normalizeSplitIp
import com.protonvpn.android.mcp.normalizeSplitPackage
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class McpSplitRulesTests {
    @Test
    fun `package IDs use Android syntax and keep their case`() {
        assertEquals("com.example.Test_2", normalizeSplitPackage("com.example.Test_2"))
        assertEquals("android", normalizeSplitPackage("android"))
        val atLimit = "a." + "b".repeat(MAX_PACKAGE_LENGTH - 2)
        assertEquals(atLimit, normalizeSplitPackage(atLimit))
        listOf("", "com", "com..example", "com.1app", "com._app", "com.app-1", "com.é", " com.example", "$atLimit.x")
            .forEach { assertNull(normalizeSplitPackage(it), it) }
    }

    @Test
    fun `IP literals and CIDRs normalize to canonical hosts or networks`() {
        val cases = mapOf(
            "192.0.2.7/32" to "192.0.2.7",
            "192.0.2.7/24" to "192.0.2.0/24",
            "0.0.0.0/0" to "0.0.0.0/0",
            "2001:0DB8:0000:0000:0000:0000:0000:0001/128" to "2001:db8::1",
            "2001:DB8:0:1::1234/64" to "2001:db8:0:1::/64",
            "64:ff9b::192.0.2.7" to "64:ff9b::c000:207",
            "::/0" to "::/0",
        )
        cases.forEach { (input, expected) -> assertEquals(expected, normalizeSplitIp(input), input) }
    }

    @Test
    fun `reject nonnumeric ambiguous and invalid addresses`() {
        listOf(
            "example.com", "dead.beef", "https://192.0.2.7", "192.0.2.7:443", "[2001:db8::1]:443",
            "192.0.2", "3232235777", "0xc0000207", "192.0.002.7", "192.0.2.256", "192.0.2.*",
            "192.0.2.1-99", "192.0.2.7/255.255.255.0", "192.0.2.7/33", "192.0.2.7/+24", "192.0.2.7/024",
            "192.0.2.7/", "192.0.2.7/24/", " 192.0.2.7", "192.0.2.7\n", "127.0.0.1/32", "0.0.0.0",
            "2001:db8::1::2", "2001:db8::1/129", "2001:db8::1/-1", "fe80::1%eth0", "::1", "::",
            "::ffff:192.0.2.7", "::ffff:c000:207/128",
        ).forEach { assertNull(normalizeSplitIp(it), it) }
    }

    @Test
    fun `adds are ordered and idempotent without rewriting existing values`() {
        val existing = listOf("2001:0DB8::1/128", "192.0.2.7/32")
        val result = mergeSplitRules(
            existing, linkedSetOf("192.0.2.7", "198.51.100.0/24", "2001:db8::1", "203.0.113.1"),
            add = true, maxRules = 4, normalize = ::normalizeSplitIp,
        )
        assertEquals(existing + listOf("198.51.100.0/24", "203.0.113.1"), result)
    }

    @Test
    fun `removes only matching canonical keys including duplicate spellings`() {
        val existing = listOf("2001:0DB8::1/128", "192.0.2.7/32", "2001:db8::1", "192.0.2.0/24")
        val result = mergeSplitRules(
            existing, setOf("2001:db8::1", "192.0.2.7", "192.0.2.8"),
            add = false, maxRules = 1, normalize = ::normalizeSplitIp,
        )
        assertEquals(listOf("192.0.2.0/24"), result)
    }

    @Test
    fun `rejects an overflowing add but permits no-op adds to existing oversized settings`() {
        val existing = listOf("com.one", "com.two")
        val error = assertFailsWith<SplitRuleError> {
            mergeSplitRules(
                existing, setOf("com.three", "com.four"), add = true, maxRules = 3, normalize = ::normalizeSplitPackage,
            )
        }
        assertEquals("split_rule_limit_reached", error.code)
        assertEquals(existing, mergeSplitRules(existing, setOf("com.one"), true, 1, ::normalizeSplitPackage))
    }
}
