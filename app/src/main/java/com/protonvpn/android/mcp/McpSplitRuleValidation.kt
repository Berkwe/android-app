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

import inet.ipaddr.IPAddressString
import inet.ipaddr.IPAddressStringParameters

internal class SplitRuleError(val code: String) : Exception(code)

internal const val MAX_PACKAGE_LENGTH = 255
private const val MAX_IP_LENGTH = 49

internal fun mergeSplitRules(
    existing: List<String>,
    requested: Set<String>,
    add: Boolean,
    maxRules: Int,
    normalize: (String) -> String?,
): List<String> {
    if (!add) return existing.filterNot { (normalize(it) ?: it) in requested }
    val present = existing.mapTo(hashSetOf()) { normalize(it) ?: it }
    val added = requested.filterNot(present::contains)
    // An existing list written by the UI can already exceed the MCP cap. No-op adds and removals still work.
    if (added.isNotEmpty() && added.size > maxRules - existing.size) {
        throw SplitRuleError("split_rule_limit_reached")
    }
    return if (added.isEmpty()) existing else existing + added
}

private val packageNamePattern = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")

internal fun normalizeSplitPackage(value: String): String? = value.takeIf {
    it.length in 1..MAX_PACKAGE_LENGTH && (it == "android" || packageNamePattern.matches(it))
}

private val numericIpPattern = Regex("[0-9A-Fa-f:.]+")
private val decimalPart = Regex("0|[1-9][0-9]{0,2}")
private val strictIpParams = IPAddressStringParameters.Builder()
    .allowEmpty(false)
    .allowSingleSegment(false)
    .allowMask(false)
    .allowPrefix(false)
    .allow_inet_aton(false)
    .toParams()

internal fun normalizeSplitIp(value: String): String? {
    if (value.length !in 1..MAX_IP_LENGTH) return null
    val literal = value.substringBefore('/')
    if (!numericIpPattern.matches(literal) || (':' !in literal && '.' !in literal)) return null
    if ('.' in literal) {
        val octets = literal.substringAfterLast(':').split('.')
        if (octets.size != 4 || octets.any { !decimalPart.matches(it) || it.toInt() > 255 }) return null
    }
    // IPAddressString parses numeric addresses only; no resolver or interfaces are queried.
    val address = IPAddressString(literal, strictIpParams).address ?: return null
    if (address.isIPv6 && address.toIPv6()?.isIPv4Mapped == true) return null
    val bits = if (address.isIPv4) 32 else 128
    val prefixText = value.substringAfter('/', missingDelimiterValue = bits.toString())
    if (!decimalPart.matches(prefixText)) return null
    val prefix = prefixText.toInt()
    if (prefix !in 0..bits) return null
    if (prefix == bits) {
        // Unspecified hosts and loopback hosts are not routable here (also rejected by Proton's UI).
        return address.takeUnless { it.isZero || it.isLoopback }?.toCanonicalString()
    }
    if (address.isLoopback) return null
    return address.toPrefixBlock(prefix).toCanonicalString()
}
