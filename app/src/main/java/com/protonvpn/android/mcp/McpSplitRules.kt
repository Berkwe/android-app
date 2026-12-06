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

import com.protonvpn.android.auth.usecase.CurrentUser
import com.protonvpn.android.settings.data.CurrentUserLocalSettingsManager
import com.protonvpn.android.settings.data.SplitTunnelingMode
import com.protonvpn.android.settings.data.SplitTunnelingSettings
import javax.inject.Inject
import kotlinx.coroutines.flow.first
import org.json.JSONArray
import org.json.JSONObject

/** Edits saved split-tunnel rules without activating a mode or changing the live connection. */
class McpSplitRules @Inject constructor(
    private val currentUser: CurrentUser,
    private val localSettings: CurrentUserLocalSettingsManager,
) {
    suspend fun list(args: JSONObject): JSONObject {
        val user = requirePlus()
        args.checkKeys("mode", "kind", "limit", "offset")
        val mode = args.mode()
        val kind = args.kind()
        val limit = args.pageInt("limit", 30)
        val offset = args.pageInt("offset", 0)
        if (limit !in 1..MAX_PAGE_SIZE || offset < 0) throw SplitRuleError("invalid_page")

        val settings = localSettings.getRawUserSettingsStore(user).data.first().splitTunneling
        if (requirePlus().userId != user.userId) throw SplitRuleError("account_changed")
        val rules = settings.rules(mode, kind)
        val start = offset.coerceAtMost(rules.size)
        val end = start + minOf(limit, rules.size - start)
        return settings.metadata(mode, kind)
            .put("rules", JSONArray(rules.subList(start, end)))
            .put("total", rules.size)
            .put("next_offset", if (end < rules.size) end else JSONObject.NULL)
    }

    suspend fun add(args: JSONObject): JSONObject = edit(args, add = true)

    suspend fun remove(args: JSONObject): JSONObject = edit(args, add = false)

    private suspend fun edit(args: JSONObject, add: Boolean): JSONObject {
        val user = requirePlus()
        args.checkKeys("mode", "kind", "rules")
        val mode = args.mode()
        val kind = args.kind()
        val inputs = args.opt("rules") as? JSONArray ?: throw SplitRuleError("invalid_rules")
        if (inputs.length() !in 1..MAX_BATCH_SIZE) throw SplitRuleError("invalid_rules")
        val requested = buildSet {
            for (index in 0 until inputs.length()) {
                val input = inputs.opt(index) as? String ?: throw SplitRuleError(kind.invalidRuleError)
                this.add(kind.normalize(input) ?: throw SplitRuleError(kind.invalidRuleError))
            }
        }

        var changed = false
        // DataStore serializes this read-modify-write with both MCP and native settings writes.
        val updated = localSettings.getRawUserSettingsStore(user).updateData { current ->
            // The current Proton settings store is shared across accounts; recheck after queuing.
            if (requirePlus().userId != user.userId) throw SplitRuleError("account_changed")
            val settings = current.splitTunneling
            val before = settings.rules(mode, kind)
            val after = mergeSplitRules(before, requested, add, kind.maxRules, kind::normalize)
            changed = before != after
            if (changed) current.copy(splitTunneling = settings.withRules(mode, kind, after)) else current
        }.splitTunneling

        return updated.metadata(mode, kind)
            .put("saved", true)
            .put("changed", changed)
            .put("total", updated.rules(mode, kind).size)
            .put("applies_on_next_connection", true)
    }

    private suspend fun requirePlus() = (currentUser.vpnUser() ?: throw SplitRuleError("sign_in_required")).also {
        if (!it.isUserPlusOrAbove) throw SplitRuleError("split_tunneling_unavailable_on_plan")
    }

    companion object {
        const val MAX_BATCH_SIZE = 32
        const val MAX_PAGE_SIZE = 50
        const val MAX_APP_RULES = 256
        const val MAX_IP_RULES = 64
    }
}

private enum class RuleKind(val wireName: String, val maxRules: Int, val invalidRuleError: String) {
    APP("app", McpSplitRules.MAX_APP_RULES, "invalid_app_package"),
    IP("ip", McpSplitRules.MAX_IP_RULES, "invalid_ip_rule");

    fun normalize(value: String): String? = when (this) {
        APP -> normalizeSplitPackage(value)
        IP -> normalizeSplitIp(value)
    }
}

private fun JSONObject.checkKeys(vararg allowed: String) {
    if (keys().asSequence().any { it !in allowed }) throw SplitRuleError("invalid_request")
}

private fun JSONObject.pageInt(key: String, default: Int) = if (has(key)) {
    opt(key) as? Int ?: throw SplitRuleError("invalid_page")
} else default

private fun JSONObject.mode() = when (opt("mode")) {
    "include_only" -> SplitTunnelingMode.INCLUDE_ONLY
    "exclude_only" -> SplitTunnelingMode.EXCLUDE_ONLY
    else -> throw SplitRuleError("invalid_mode")
}

private fun JSONObject.kind() = when (opt("kind")) {
    "app" -> RuleKind.APP
    "ip" -> RuleKind.IP
    else -> throw SplitRuleError("invalid_kind")
}

private val SplitTunnelingMode.wireName: String
    get() = when (this) {
        SplitTunnelingMode.INCLUDE_ONLY -> "include_only"
        SplitTunnelingMode.EXCLUDE_ONLY -> "exclude_only"
    }

private fun SplitTunnelingSettings.metadata(requestedMode: SplitTunnelingMode, kind: RuleKind) = JSONObject()
    .put("mode", requestedMode.wireName)
    .put("kind", kind.wireName)
    .put("active_mode", mode.wireName)
    .put("enabled", isEnabled)

private fun SplitTunnelingSettings.rules(mode: SplitTunnelingMode, kind: RuleKind) = when (mode) {
    SplitTunnelingMode.INCLUDE_ONLY -> if (kind == RuleKind.APP) includedApps else includedIps
    SplitTunnelingMode.EXCLUDE_ONLY -> if (kind == RuleKind.APP) excludedApps else excludedIps
}

private fun SplitTunnelingSettings.withRules(mode: SplitTunnelingMode, kind: RuleKind, rules: List<String>) =
    when (mode) {
        SplitTunnelingMode.INCLUDE_ONLY -> if (kind == RuleKind.APP) copy(includedApps = rules) else copy(includedIps = rules)
        SplitTunnelingMode.EXCLUDE_ONLY -> if (kind == RuleKind.APP) copy(excludedApps = rules) else copy(excludedIps = rules)
    }
