package com.kendipaylas

import android.content.Context

/** Küçük ayarlar. Always-on VPN sistem tarafından başlatıldığında da buradan okunur. */
class Prefs(ctx: Context) {
    private val p = ctx.getSharedPreferences("kendi", Context.MODE_PRIVATE)

    var serverIp: String
        get() = p.getString("server_ip", "") ?: ""
        set(v) = p.edit().putString("server_ip", v).apply()

    var wakePolicy: WakeGate.Policy
        get() = runCatching { WakeGate.Policy.valueOf(p.getString("wake", "")!!) }.getOrDefault(WakeGate.Policy.ONLY_WHEN_ACTIVE)
        set(v) = p.edit().putString("wake", v.name).apply()
}
