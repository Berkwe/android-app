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

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.protonvpn.android.R
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

@AndroidEntryPoint
class McpForegroundService : Service() {
    @Inject lateinit var bridge: McpBridge

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var foreground = false
    private var lastStartId = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        when (intent?.action) {
            ACTION_START -> {
                val port = intent.getIntExtra(EXTRA_PORT, 0)
                val wasForeground = foreground
                if (!wasForeground) {
                    createNotificationChannel()
                    val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    } else {
                        0
                    }
                    // Promote before attempting to bind the local socket.
                    ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(), type)
                    foreground = true
                }
                if (port in 1024..65535) bridge.start(port)
                if (!wasForeground) {
                    scope.launch {
                        bridge.state.collect { state ->
                            if (state.isStopped()) stopSelfResult(lastStartId)
                        }
                    }
                }
            }
            ACTION_STOP -> {
                if (foreground) bridge.stop()
                stopSelfResult(startId)
            }
            ACTION_ROTATE_TOKEN -> {
                val state = bridge.state.value
                if (!foreground || state.isStopped()) {
                    stopSelfResult(startId)
                } else if (state is McpBridge.State.Running && state.port == intent.getIntExtra(EXTRA_PORT, 0)) {
                    bridge.rotateToken(state.port)
                }
            }
            else -> stopSelfResult(startId)
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        if (foreground) {
            // Preserve Failed so the settings screen can explain why the server is no longer running.
            when (bridge.state.value) {
                McpBridge.State.Starting, is McpBridge.State.Running -> bridge.stop()
                McpBridge.State.Off, McpBridge.State.Failed -> Unit
            }
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        }
        super.onDestroy()
    }

    private fun McpBridge.State.isStopped(): Boolean = this == McpBridge.State.Off || this == McpBridge.State.Failed

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.mcp_notification_title),
                NotificationManager.IMPORTANCE_LOW,
            ).apply { setShowBadge(false) }
            val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val openSettings = PendingIntent.getActivity(
            this,
            0,
            Intent(this, McpBridgeActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(this, 0, command(this, ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_status_information)
            .setContentTitle(getString(R.string.mcp_notification_title))
            .setContentText(getString(R.string.mcp_notification_text))
            .setContentIntent(openSettings)
            .addAction(0, getString(R.string.mcp_stop), stop)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "com.protonvpn.android.mcp"
        private const val NOTIFICATION_ID = 38647
        private const val ACTION_START = "com.protonvpn.android.mcp.START"
        private const val ACTION_STOP = "com.protonvpn.android.mcp.STOP"
        private const val ACTION_ROTATE_TOKEN = "com.protonvpn.android.mcp.ROTATE_TOKEN"
        private const val EXTRA_PORT = "com.protonvpn.android.mcp.PORT"

        private fun command(context: Context, action: String): Intent =
            Intent(context, McpForegroundService::class.java).setAction(action)

        fun start(context: Context, port: Int) {
            require(port in 1024..65535)
            ContextCompat.startForegroundService(context, command(context, ACTION_START).putExtra(EXTRA_PORT, port))
        }

        fun stop(context: Context) {
            context.startService(command(context, ACTION_STOP))
        }

        fun rotateToken(context: Context, port: Int) {
            context.startService(command(context, ACTION_ROTATE_TOKEN).putExtra(EXTRA_PORT, port))
        }
    }
}
