package com.kendipaylas

import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import android.app.Activity
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter

/**
 * "Nasıl bağlanırım?" kılavuzu. Root yok: her cihaz proxy ayarını kendisi yapar.
 * İşletim sistemine göre başlıklar; dokununca açılır/kapanır, böylece ekran sade kalır.
 *
 * TODO: metinleri res/values/strings.xml'e taşı (çeviri için).
 */
class GuideActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val ip = Hotspot.address(this)?.first
        val pac = ip?.let { Hotspot.pacUrl(it) }
        val proxy = ip?.let { "$it:${Hotspot.PORT}" }

        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(32, 32, 32, 32) }

        root.addView(TextView(this).apply {
            textSize = 15f
            text = if (ip == null)
                "Hotspot kapalı görünüyor. Önce hotspot'u aç, sonra bu ekrana dön."
            else
                "Bağlanacak cihazda aşağıdaki adresi BİR KEZ gir.\n" +
                "PAC adresi: $pac\nProxy: $proxy"
        })

        // iOS: en çok gerekecek olan; açık başlasın, adres + kopyala + QR.
        root.addView(section("iPhone / iPad", expanded = true) {
            addView(text(
                "1. Hotspot'a bağlan.\n" +
                "2. Ayarlar → Wi-Fi → ağın yanındaki (i).\n" +
                "3. En altta Proxy'yi Yapılandır → Otomatik.\n" +
                "4. URL'ye PAC adresini yapıştır, Kaydet.\n\n" +
                "Bu ayar bu Wi-Fi ağı için kaydedilir; bir dahaki bağlanışta tekrar girmen gerekmez.\n\n" +
                "Not: Bu modda sadece web/uygulama trafiği proxy'den geçer. Oyun, sesli/görüntülü arama " +
                "ve bildirimler hotspot'tan doğrudan gidebilir (kotadan düşer). Tam koruma için " +
                "SOCKS5 destekli bir tünel uygulaması gerekir."
            ))
            if (pac != null) {
                addView(copyButton("PAC adresini kopyala", pac))
                qr(pac)?.let { bmp -> addView(ImageView(this@GuideActivity).apply { setImageBitmap(bmp) }) }
                addView(text("Başka bir cihazın kamerasıyla QR'ı okut → adres panoya gelir."))
            }
        })

        root.addView(section("Android") {
            addView(text(
                "En iyisi: bu uygulamayı o telefona da kur ve \"Bağlan (VPN)\" de. Tüm trafik tünelden geçer.\n\n" +
                "Uygulamasız: Ayarlar → Wi-Fi → ağa uzun bas → Ağı değiştir → Gelişmiş → " +
                "Proxy → Otomatik proxy yapılandırması (PAC) → PAC adresini gir.\n" +
                "(Menü adları üreticiye göre biraz değişir. Sadece tarayıcı ve bazı uygulamalar uyar.)"
            ))
            pac?.let { addView(copyButton("PAC adresini kopyala", it)) }
        })

        root.addView(section("Windows") {
            addView(text(
                "Ayarlar → Ağ ve İnternet → Proxy → \"Kurulum betiği kullan\" → Ayarla → " +
                "Betik adresine PAC adresini yaz → Kaydet."
            ))
        })

        root.addView(section("macOS") {
            addView(text(
                "Sistem Ayarları → Wi-Fi → ağın yanında Ayrıntılar → Proxy'ler → " +
                "\"Otomatik proxy yapılandırması\"nı aç → URL'ye PAC adresini yaz → Tamam."
            ))
        })

        root.addView(section("Linux") {
            addView(text(
                "GNOME: Ayarlar → Ağ → Ağ Vekil Sunucusu → Otomatik → Yapılandırma URL'si: PAC adresi.\n" +
                "KDE: Sistem Ayarları → Ağ → Proxy → Otomatik yapılandırma URL'si.\n" +
                "Terminal: curl -x socks5h://$proxy ..."
            ))
        })

        root.addView(section("Adres değişirse") {
            addView(text(
                "Bazı Android sürümleri hotspot IP'sini zaman zaman değiştirir. Bağlanan cihazda " +
                "internet giderse bu ekrandaki adres değişmiş olabilir; yenisini aynı yere gir."
            ))
        })

        setContentView(ScrollView(this).apply { addView(root) })
    }

    /** Başlık + dokununca açılıp kapanan gövde. */
    private fun section(title: String, expanded: Boolean = false, body: LinearLayout.() -> Unit): View {
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(16, 8, 0, 24)
            visibility = if (expanded) View.VISIBLE else View.GONE
            body()
        }
        val header = TextView(this).apply {
            textSize = 18f
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, 24, 0, 8)
            fun label() { text = (if (content.visibility == View.VISIBLE) "▾ " else "▸ ") + title }
            label()
            setOnClickListener {
                content.visibility = if (content.visibility == View.VISIBLE) View.GONE else View.VISIBLE
                label()
            }
        }
        return LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; addView(header); addView(content) }
    }

    private fun text(s: String) = TextView(this).apply { text = s; textSize = 15f; setTextIsSelectable(true) }

    private fun copyButton(label: String, value: String) = Button(this).apply {
        text = label
        setOnClickListener {
            val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("PAC", value))
            Toast.makeText(this@GuideActivity, "Kopyalandı", Toast.LENGTH_SHORT).show()
        }
    }

    /** zxing ile QR bitmap'i (internet/izin gerekmez). */
    private fun qr(value: String, size: Int = 600): Bitmap? = runCatching {
        val m = QRCodeWriter().encode(value, BarcodeFormat.QR_CODE, size, size)
        Bitmap.createBitmap(size, size, Bitmap.Config.RGB_565).apply {
            for (x in 0 until size) for (y in 0 until size) setPixel(x, y, if (m[x, y]) Color.BLACK else Color.WHITE)
        }
    }.getOrNull()
}
