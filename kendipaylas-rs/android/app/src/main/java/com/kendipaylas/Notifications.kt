package com.kendipaylas

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build

/** Foreground servis bildirimi. Sessiz, düşük öncelikli (pil ve rahatsızlık için). */
object Notifications {
    private const val CHANNEL = "kendi_service"
    const val ACTION_STOP = "com.kendipaylas.STOP"

    private fun ensureChannel(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "KendiPaylaş", NotificationManager.IMPORTANCE_LOW))
        }
    }

    fun build(ctx: Context, title: String, text: String, service: Class<out Service>): Notification {
        ensureChannel(ctx)
        val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(ctx, 1, Intent(ctx, service).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, "Durdur", stop).build())
            .build()
    }

    /** minSdk 29 → tipli startForeground her zaman var. */
    fun startForeground(svc: Service, id: Int, n: Notification, type: Int) {
        svc.startForeground(id, n, type)
    }

    const val TYPE_CONNECTED_DEVICE = ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
    val TYPE_SPECIAL_USE: Int
        get() = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
}
