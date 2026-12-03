package com.localpass.app

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.content.ContextCompat

class LocalPassListenerService : Service() {
    private val runtime get() = (application as LocalPassApplication).runtime

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(LocalPassNotifications.SERVICE_ID, LocalPassNotifications.listener(this),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        runtime.setBackgroundListening(true)
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        runtime.setBackgroundListening(false)
        LocalPassNotifications.clearApproval(this)
        LocalPassNotifications.clearPendingSave(this)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        fun setEnabled(context: Context, enabled: Boolean) {
            val intent = Intent(context, LocalPassListenerService::class.java)
            if (enabled) ContextCompat.startForegroundService(context, intent) else context.stopService(intent)
        }
    }
}

internal object LocalPassNotifications {
    const val SERVICE_ID = 101
    private const val APPROVAL_ID = 102
    private const val PENDING_SAVE_ID = 103
    private const val LISTENER_CHANNEL = "localpass-listener"
    private const val APPROVAL_CHANNEL = "localpass-approval"
    private const val SAVE_CHANNEL = "localpass-save"

    fun listener(context: Context): Notification {
        manager(context).createNotificationChannel(
            NotificationChannel(LISTENER_CHANNEL, "LocalPass listener", NotificationManager.IMPORTANCE_LOW)
        )
        return base(context, LISTENER_CHANNEL)
            .setContentTitle("LocalPass is listening")
            .setOngoing(true)
            .build()
    }

    @SuppressLint("MissingPermission")
    fun showApproval(context: Context) {
        val manager = manager(context)
        if (!manager.areNotificationsEnabled()) return
        manager.createNotificationChannel(
            NotificationChannel(APPROVAL_CHANNEL, "Autofill approvals", NotificationManager.IMPORTANCE_HIGH)
        )
        val notification = base(context, APPROVAL_CHANNEL)
            .setContentTitle("Autofill approval requested")
            .setContentText("Open LocalPass to view the request.")
            .setAutoCancel(true)
            .build()
        manager.notify(APPROVAL_ID, notification)
    }

    fun clearApproval(context: Context) = manager(context).cancel(APPROVAL_ID)

    @SuppressLint("MissingPermission")
    fun showPendingSave(context: Context) {
        val manager = manager(context)
        if (!manager.areNotificationsEnabled()) return
        manager.createNotificationChannel(
            NotificationChannel(SAVE_CHANNEL, "Password save requests", NotificationManager.IMPORTANCE_HIGH)
        )
        val notification = base(context, SAVE_CHANNEL)
            .setContentTitle("Password save waiting")
            .setContentText("Open LocalPass to review.")
            .setAutoCancel(true)
            .build()
        manager.notify(PENDING_SAVE_ID, notification)
    }

    fun clearPendingSave(context: Context) = manager(context).cancel(PENDING_SAVE_ID)

    private fun base(context: Context, channel: String): Notification.Builder {
        val activity = Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val click = PendingIntent.getActivity(context, 0, activity, PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(context, channel)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setContentIntent(click)
    }

    private fun manager(context: Context): NotificationManager =
        context.getSystemService(NotificationManager::class.java)
}
