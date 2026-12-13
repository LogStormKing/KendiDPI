package com.kendipaylas

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import kotlin.concurrent.thread

/**
 * Ana ekran. Açılışta rolü kendisi anlar:
 *   1. Bu telefonun hotspot'u açık        → PAYLAŞ ekranı
 *   2. Wi-Fi ağ geçidi KendiPaylaş cevabı → BAĞLAN ekranı (paylaşan IP'si otomatik)
 *   3. Hiçbiri                            → iki büyük düğme: "İnternetimi paylaş" / "Bağlan"
 * "Rolü değiştir" ile her zaman elle geçilebilir.
 * İstatistik sadece ekran açıkken 2 sn'de bir okunur (arka planda polling yok).
 */
class MainActivity : Activity() {
    enum class Role { UNKNOWN, SHARE, CONNECT }

    private val ui = Handler(Looper.getMainLooper())
    private val prefs by lazy { Prefs(this) }
    private var role = Role.UNKNOWN

    private lateinit var status: TextView
    private lateinit var detectInfo: TextView
    private lateinit var chooser: LinearLayout
    private lateinit var shareSection: LinearLayout
    private lateinit var connectSection: LinearLayout
    private lateinit var switchBtn: Button
    private lateinit var serverField: EditText
    private lateinit var testOut: TextView
    private lateinit var shareBtn: Button
    private lateinit var connectBtn: Button
    private lateinit var wakeBtn: Button

    private val tick = object : Runnable {
        override fun run() { refresh(); ui.postDelayed(this, 2000) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(32, 32, 32, 32) }
        fun header(t: String) = TextView(this).apply { text = t; textSize = 20f; setPadding(0, 24, 0, 8) }
        fun section() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; visibility = View.GONE }

        root.addView(TextView(this).apply { text = "KendiPaylaş ${Native.version()}"; textSize = 22f })
        detectInfo = TextView(this).apply { textSize = 14f }
        root.addView(detectInfo)
        status = TextView(this).apply { textSize = 15f }
        root.addView(status)

        // --- Rol seçici (algılanamazsa) ---
        chooser = section()
        fun big(t: String, r: Role) = Button(this).apply {
            text = t; textSize = 20f; minHeight = 180
            setOnClickListener { setRole(r) }
        }
        chooser.addView(big("İnternetimi paylaş", Role.SHARE))
        chooser.addView(big("Bağlan", Role.CONNECT))
        root.addView(chooser)

        // --- Paylaş ---
        shareSection = section()
        shareSection.addView(header("Paylaş"))
        shareBtn = Button(this).apply { setOnClickListener { toggleShare() } }
        shareSection.addView(shareBtn)
        wakeBtn = Button(this).apply {
            setOnClickListener {
                val all = WakeGate.Policy.entries
                prefs.wakePolicy = all[(all.indexOf(prefs.wakePolicy) + 1) % all.size]
                refresh()
            }
        }
        shareSection.addView(wakeBtn)
        shareSection.addView(Button(this).apply {
            text = "Nasıl bağlanırım? (kılavuz)"
            setOnClickListener { startActivity(Intent(this@MainActivity, GuideActivity::class.java)) }
        })
        root.addView(shareSection)

        // --- Bağlan ---
        connectSection = section()
        connectSection.addView(header("Bağlan"))
        serverField = EditText(this).apply {
            hint = "Paylaşan IP (ör. 192.168.43.1)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setText(prefs.serverIp)
        }
        connectSection.addView(serverField)
        connectBtn = Button(this).apply { setOnClickListener { toggleConnect() } }
        connectSection.addView(connectBtn)
        connectSection.addView(Button(this).apply { text = "Bağlantıyı test et"; setOnClickListener { runTest() } })
        testOut = TextView(this).apply { textSize = 14f; setTextIsSelectable(true) }
        connectSection.addView(testOut)
        root.addView(connectSection)

        switchBtn = Button(this).apply {
            text = "Rolü değiştir"
            setOnClickListener { setRole(if (role == Role.SHARE) Role.CONNECT else Role.SHARE) }
        }
        root.addView(switchBtn)

        setContentView(ScrollView(this).apply { addView(root) })

        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        }
        detectRole()
    }

    override fun onResume() { super.onResume(); ui.post(tick) }
    override fun onPause() { super.onPause(); ui.removeCallbacks(tick) }

    /** Rolü algıla. Çalışan servis varsa o kazanır. Ağ yoklaması arka planda. */
    private fun detectRole() {
        when {
            ProxyService.running -> { setRole(Role.SHARE); return }
            KendiVpnService.running -> { setRole(Role.CONNECT); return }
        }
        detectInfo.text = "Algılanıyor…"
        thread(name = "kendi-detect") {
            val hotspot = Hotspot.address(this)
            val gw = if (hotspot == null) Hotspot.wifiGateway(this) else null
            val sig = gw?.let { Hotspot.probe(it) }
            runOnUiThread {
                when {
                    hotspot != null -> {
                        detectInfo.text = "Hotspot açık → bu telefon paylaşan."
                        setRole(Role.SHARE)
                    }
                    gw != null && sig != null -> {
                        detectInfo.text = "Paylaşan bulundu: $gw ($sig)"
                        serverField.setText(gw)
                        prefs.serverIp = gw
                        setRole(Role.CONNECT)
                    }
                    else -> {
                        detectInfo.text = if (gw != null) "Wi-Fi'dasın ama ağ geçidinde ($gw) KendiPaylaş yok. Ne yapmak istiyorsun?"
                                          else "Ne yapmak istiyorsun?"
                        if (gw != null && serverField.text.isBlank()) serverField.setText(gw)
                        setRole(Role.UNKNOWN)
                    }
                }
            }
        }
    }

    private fun setRole(r: Role) {
        role = r
        chooser.visibility = if (r == Role.UNKNOWN) View.VISIBLE else View.GONE
        shareSection.visibility = if (r == Role.SHARE) View.VISIBLE else View.GONE
        connectSection.visibility = if (r == Role.CONNECT) View.VISIBLE else View.GONE
        switchBtn.visibility = if (r == Role.UNKNOWN) View.GONE else View.VISIBLE
        switchBtn.text = if (r == Role.SHARE) "Rolü değiştir → Bağlan" else "Rolü değiştir → Paylaş"
        refresh()
    }

    private fun refresh() {
        val s = Native.stats()
        val mode = when {
            ProxyService.running -> "Paylaşılıyor (${Hotspot.address(this)?.first ?: "hotspot?"}:${Hotspot.PORT})"
            KendiVpnService.running -> "Bağlı: ${prefs.serverIp}"
            else -> "Kapalı"
        }
        status.text = "$mode\nAktif: ${s[0]}  Toplam: ${s[1]}\n↑ ${human(s[2])}  ↓ ${human(s[3])}"
        shareBtn.text = if (ProxyService.running) "Paylaşımı durdur" else "Paylaşımı başlat"
        connectBtn.text = if (KendiVpnService.running) "Bağlantıyı kes" else "Bağlan (VPN)"
        // Aynı anda ikisi çalışamaz (Rust tarafında tek motor var).
        shareBtn.isEnabled = !KendiVpnService.running
        connectBtn.isEnabled = !ProxyService.running
        wakeBtn.text = "Wake lock: " + when (prefs.wakePolicy) {
            WakeGate.Policy.ALWAYS -> "hep açık (eski davranış)"
            WakeGate.Policy.ONLY_WHEN_ACTIVE -> "sadece bağlantı varken"
            WakeGate.Policy.NEVER -> "kapalı"
        }
    }

    private fun toggleShare() {
        val i = Intent(this, ProxyService::class.java)
        if (ProxyService.running) stopService(i) else startForegroundService(i)
        ui.postDelayed({ refresh() }, 300)
    }

    private fun toggleConnect() {
        if (KendiVpnService.running) {
            startService(Intent(this, KendiVpnService::class.java).setAction(Notifications.ACTION_STOP))
        } else {
            prefs.serverIp = serverField.text.toString().trim()
            val ask = VpnService.prepare(this)
            if (ask != null) startActivityForResult(ask, REQ_VPN) else startVpn()
        }
        ui.postDelayed({ refresh() }, 300)
    }

    @Deprecated("basit tutmak için")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) startVpn()
    }

    private fun startVpn() {
        startForegroundService(Intent(this, KendiVpnService::class.java)
            .putExtra(KendiVpnService.EXTRA_SERVER, prefs.serverIp))
    }

    private fun runTest() {
        val ip = serverField.text.toString().trim()
        testOut.text = "Test ediliyor…"
        thread(name = "kendi-test") {
            val r = Native.testConnection(ip, Hotspot.PORT, "www.google.com")
            runOnUiThread { testOut.text = r }
        }
    }

    private fun human(b: Long): String = when {
        b >= 1L shl 30 -> "%.2f GB".format(b / (1L shl 30).toDouble())
        b >= 1L shl 20 -> "%.1f MB".format(b / (1L shl 20).toDouble())
        b >= 1L shl 10 -> "%.0f KB".format(b / 1024.0)
        else -> "$b B"
    }

    companion object { private const val REQ_VPN = 1 }
}
