package com.kendipaylas

import android.content.Context
import android.net.wifi.WifiManager
import android.os.PowerManager

/**
 * Wake lock + Wi-Fi lock'u SADECE aktif bağlantı varken tutar.
 * Eski Java: istemci yokken bile sürekli tutuyordu → en büyük pil kaybı.
 *
 * `policy` ölçüm için: ALWAYS (eski davranış) / ONLY_WHEN_ACTIVE (varsayılan) / NEVER.
 * Pil ölçümünde üçünü karşılaştır (adb shell dumpsys batterystats). Wake lock kaldırılınca
 * Doze'da bağlantı kopuyorsa ONLY_WHEN_ACTIVE'de kal.
 */
class WakeGate(ctx: Context, private val policy: Policy = Policy.ONLY_WHEN_ACTIVE) : Native.ActivityListener {
    enum class Policy { ALWAYS, ONLY_WHEN_ACTIVE, NEVER }

    private val wake = (ctx.getSystemService(Context.POWER_SERVICE) as PowerManager)
        .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "kendi:proxy").apply { setReferenceCounted(false) }

    @Suppress("DEPRECATION")
    private val wifi = (ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager)
        .createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "kendi:wifi").apply { setReferenceCounted(false) }

    fun start() { if (policy == Policy.ALWAYS) hold(true) }
    fun stop() = hold(false)

    override fun onActiveChanged(active: Boolean) {
        if (policy == Policy.ONLY_WHEN_ACTIVE) hold(active)
    }

    @Synchronized private fun hold(on: Boolean) {
        if (on) { if (!wake.isHeld) wake.acquire(); if (!wifi.isHeld) wifi.acquire() }
        else { if (wake.isHeld) wake.release(); if (wifi.isHeld) wifi.release() }
    }
}
