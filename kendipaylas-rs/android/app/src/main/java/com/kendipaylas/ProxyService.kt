package com.kendipaylas

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log

/**
 * PAYLAŞAN telefon. Foreground service; mantık Rust'ta (kendi-server).
 * Proxy SADECE hotspot arayüzünün IP'sine bind olur (0.0.0.0 değil).
 */
class ProxyService : Service() {
    private var gate: WakeGate? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == Notifications.ACTION_STOP) { stopSelf(); return START_NOT_STICKY }

        val addr = Hotspot.address(this)
        val text = addr?.let { "PAC: ${Hotspot.pacUrl(it.first)}" } ?: "Hotspot kapalı"
        Notifications.startForeground(this, 1,
            Notifications.build(this, "Paylaşım açık", text, ProxyService::class.java),
            Notifications.TYPE_CONNECTED_DEVICE)

        if (addr == null) { Log.w(TAG, "hotspot arayüzü bulunamadı"); stopSelf(); return START_NOT_STICKY }
        if (Native.isRunning()) return START_STICKY

        val (ip, prefix) = addr
        val g = WakeGate(this, Prefs(this).wakePolicy).also { it.start() }
        gate = g
        if (!Native.startServer(ip, Hotspot.PORT, ip, prefix, filesDir.absolutePath, g)) {
            Log.e(TAG, "sunucu başlatılamadı (port dolu olabilir)")
            stopSelf()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        Native.stop()
        gate?.stop()
        running = false
    }

    override fun onCreate() { running = true }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val TAG = "kendi"
        @Volatile var running = false
    }
}
