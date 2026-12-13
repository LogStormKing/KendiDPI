package com.kendipaylas

import android.content.Intent
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.util.Log
import java.net.InetAddress

/**
 * BAĞLANAN telefon. tun fd'yi Rust'a verir (kendi-client); paket işleme tamamen Rust'ta.
 *
 * - DNS: sadece fake-DNS (198.18.0.2). 1.1.1.1 yedeği YOK.
 * - tun adresi 198.18.0.1 (DNS adresinden farklı olmalı, yoksa çekirdek paketi tun'a vermez).
 * - Rotalar: Android 13+ excludeRoute, eskilerde 32 tamamlayıcı rota (Rust hesaplıyor).
 * - IPv6: ::/0 tünele → Rust hiçbir yere iletmez (kara delik).
 * - Always-on VPN: sistem intent'siz başlatır → paylaşan IP'si Prefs'ten okunur.
 */
class KendiVpnService : VpnService() {
    private var gate: WakeGate? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == Notifications.ACTION_STOP) { shutdown(); return START_NOT_STICKY }

        val server = intent?.getStringExtra(EXTRA_SERVER)?.also { Prefs(this).serverIp = it } ?: Prefs(this).serverIp
        Notifications.startForeground(this, 2,
            Notifications.build(this, "Bağlı", "Paylaşan: $server", KendiVpnService::class.java),
            Notifications.TYPE_SPECIAL_USE)
        if (server.isBlank()) { Log.w(TAG, "paylaşan IP'si yok"); shutdown(); return START_NOT_STICKY }
        if (Native.isRunning()) return START_STICKY

        val b = Builder()
            .setSession("KendiPaylaş")
            .setMtu(1500)
            .addAddress("198.18.0.1", 15)       // fake-DNS havuzuyla aynı aralık
            .addAddress("fd00:6b65:6e64::1", 64)
            .addDnsServer("198.18.0.2")         // TEK DNS: fake-DNS
            .addRoute("::", 0)                  // IPv6 kara delik
            .addDisallowedApplication(packageName) // kendi soketlerimiz (SOCKS) tünel dışı
            .setBlocking(false)                 // Rust non-blocking okur (polling yok)
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        // TODO: seçili uygulamalar modu → addAllowedApplication(...) (addDisallowed ile birlikte kullanılamaz)
        applyRoutes(b, server)

        val pfd = try { b.establish() } catch (e: Exception) { Log.e(TAG, "establish", e); null }
        if (pfd == null) { shutdown(); return START_NOT_STICKY }

        // Client'ta wake lock genelde gerekmez (veri gelince radyo zaten uyanır). Ölçümle karar ver.
        val g = WakeGate(this, WakeGate.Policy.NEVER)
        gate = g
        if (!Native.startClient(pfd.detachFd(), server, Hotspot.PORT, g)) shutdown()
        return START_STICKY
    }

    private fun applyRoutes(b: Builder, server: String) {
        val flat = Native.routePlan(server, Build.VERSION.SDK_INT)
        var i = 0
        var excluding = false
        while (i < flat.size) {
            if (flat[i] == -1) { excluding = true; i++; continue }
            val addr = "${flat[i]}.${flat[i + 1]}.${flat[i + 2]}.${flat[i + 3]}"
            val prefix = flat[i + 4]
            if (!excluding) b.addRoute(addr, prefix)
            else if (Build.VERSION.SDK_INT >= 33) b.excludeRoute(IpPrefix(InetAddress.getByName(addr), prefix))
            i += 5
        }
    }

    private fun shutdown() {
        Native.stop()
        gate?.stop()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() = shutdown() // kullanıcı başka VPN açtı ya da izni geri aldı

    override fun onCreate() { running = true }

    override fun onDestroy() {
        Native.stop()
        gate?.stop()
        running = false
    }

    companion object {
        private const val TAG = "kendi"
        const val EXTRA_SERVER = "server"
        @Volatile var running = false
    }
}
