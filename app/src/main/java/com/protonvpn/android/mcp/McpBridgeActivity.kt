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

import android.Manifest.permission.POST_NOTIFICATIONS
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.protonvpn.android.R
import com.protonvpn.android.base.ui.ProtonOutlinedButton
import com.protonvpn.android.base.ui.ProtonSolidButton
import com.protonvpn.android.base.ui.theme.VpnTheme
import com.protonvpn.android.base.ui.theme.enableEdgeToEdgeVpn
import com.protonvpn.android.notifications.isNotificationPermissionGranted
import com.protonvpn.android.redesign.base.ui.ProtonOutlinedTextField
import com.protonvpn.android.redesign.settings.ui.BasicSubSetting
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject
import kotlinx.coroutines.launch
import me.proton.core.compose.theme.ProtonTheme
import me.proton.core.compose.theme.defaultNorm
import me.proton.core.compose.theme.defaultSmallWeak

@AndroidEntryPoint
class McpBridgeActivity : ComponentActivity() {
    @Inject lateinit var bridge: McpBridge

    private val requestNotificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdgeVpn()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val preferences = getSharedPreferences("mcp_ui", MODE_PRIVATE)
        setContent {
            VpnTheme {
                val state by bridge.state.collectAsStateWithLifecycle()
                val active = state as? McpBridge.State.Running
                val busy = state == McpBridge.State.Starting
                var input by remember {
                    mutableStateOf(TextFieldValue(preferences.getInt("port", 38647).toString()))
                }
                val port = input.text.toIntOrNull()?.takeIf { it in 1024..65535 }
                val address = (active?.port ?: port)?.let { "http://127.0.0.1:$it/mcp" }
                val snackbar = remember { SnackbarHostState() }
                val scope = rememberCoroutineScope()
                val copied = stringResource(R.string.mcp_copied)
                fun showMessage(message: Int) {
                    scope.launch { snackbar.showSnackbar(getString(message)) }
                }
                fun serviceCommand(command: () -> Unit) {
                    try {
                        command()
                    } catch (_: IllegalStateException) {
                        showMessage(R.string.mcp_service_command_failed)
                    } catch (_: SecurityException) {
                        showMessage(R.string.mcp_service_command_failed)
                    }
                }
                fun openSystemSettings(intent: Intent) {
                    try {
                        startActivity(intent)
                    } catch (_: ActivityNotFoundException) {
                        showMessage(R.string.mcp_system_settings_unavailable)
                    } catch (_: SecurityException) {
                        showMessage(R.string.mcp_system_settings_unavailable)
                    }
                }
                fun copy(label: String, value: String, sensitive: Boolean = false) {
                    val item = ClipData.newPlainText(label, value)
                    if (sensitive) {
                        item.description.extras = PersistableBundle().apply {
                            putBoolean("android.content.extra.IS_SENSITIVE", true)
                        }
                    }
                    getSystemService(ClipboardManager::class.java)?.setPrimaryClip(item) ?: return
                    if (Build.VERSION.SDK_INT < 33) scope.launch { snackbar.showSnackbar(copied) }
                }
                BasicSubSetting(
                    title = stringResource(R.string.mcp_settings_title),
                    onClose = ::finish,
                    snackbarHostState = snackbar,
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        Text(stringResource(R.string.mcp_help), style = ProtonTheme.typography.defaultSmallWeak)
                        Text(
                            stringResource(when (state) {
                                McpBridge.State.Off -> R.string.mcp_off
                                McpBridge.State.Starting -> R.string.mcp_starting
                                McpBridge.State.Failed -> R.string.mcp_failed
                                is McpBridge.State.Running -> R.string.mcp_running
                            }),
                            style = ProtonTheme.typography.defaultNorm,
                        )
                        ProtonOutlinedTextField(
                            modifier = Modifier.fillMaxWidth(),
                            value = input,
                            onValueChange = { if (it.text.length <= 5 && it.text.all { c -> c in '0'..'9' }) input = it },
                            labelText = stringResource(R.string.mcp_port),
                            enabled = active == null && !busy,
                            isError = port == null,
                            errorText = stringResource(R.string.mcp_port_range),
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        )
                        ProtonSolidButton(
                            modifier = Modifier.fillMaxWidth(),
                            enabled = active != null || busy || port != null,
                            onClick = {
                                serviceCommand {
                                    if (active != null || busy) {
                                        McpForegroundService.stop(this@McpBridgeActivity)
                                    } else if (port != null) {
                                        preferences.edit().putInt("port", port).apply()
                                        McpForegroundService.start(this@McpBridgeActivity, port)
                                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                            !isNotificationPermissionGranted() &&
                                            !preferences.getBoolean("notification_permission_requested", false)
                                        ) {
                                            preferences.edit().putBoolean("notification_permission_requested", true).apply()
                                            requestNotificationPermission.launch(POST_NOTIFICATIONS)
                                        }
                                    }
                                }
                            },
                        ) { Text(stringResource(if (active != null || busy) R.string.mcp_stop else R.string.mcp_start)) }
                        Text(
                            stringResource(R.string.mcp_address, address ?: "—"),
                            style = ProtonTheme.typography.defaultNorm,
                        )
                        ProtonOutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            enabled = address != null,
                            onClick = { address?.let { copy(getString(R.string.mcp_copy_address), it) } },
                        ) { Text(stringResource(R.string.mcp_copy_address)) }
                        ProtonOutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            enabled = active != null,
                            onClick = { active?.let { copy(getString(R.string.mcp_copy_token), it.token, true) } },
                        ) { Text(stringResource(R.string.mcp_copy_token)) }
                        ProtonOutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            enabled = active != null,
                            onClick = {
                                active?.let { serviceCommand { McpForegroundService.rotateToken(this@McpBridgeActivity, it.port) } }
                            },
                        ) { Text(stringResource(R.string.mcp_rotate_token)) }
                        Text(stringResource(R.string.mcp_token_hint), style = ProtonTheme.typography.defaultSmallWeak)
                        Text(stringResource(R.string.mcp_notification_hint), style = ProtonTheme.typography.defaultSmallWeak)
                        ProtonOutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = { openSystemSettings(notificationSettingsIntent()) },
                        ) { Text(stringResource(R.string.mcp_notification_settings)) }
                        ProtonOutlinedButton(
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                openSystemSettings(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                            },
                        ) { Text(stringResource(R.string.mcp_battery_settings)) }
                    }
                }
            }
        }
    }

    private fun notificationSettingsIntent(): Intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
    } else {
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null))
    }
}
