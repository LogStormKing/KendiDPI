package com.burak.kendidpi;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.List;

/** Bağlanan cihazda yapılacaklar. Başlığa dokununca açılır. */
public final class KilavuzEkrani extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout k = Arayuz.sayfa(this);
        k.addView(Arayuz.kalin(this, "Cihazlar nasıl bağlanır?", 26));
        List<Ag.Hotspot> l = Uygulama.ben.ag.hotspotlar();
        if (l.isEmpty()) {
            k.addView(Arayuz.yazi(this, "Hotspot kapalı. Önce hotspot'u ve paylaşımı aç, sonra bu sayfaya dön: "
                    + "adres burada görünecek.", 16, R.color.soluk), Arayuz.alt(this, 8));
        } else {
            k.addView(Arayuz.yazi(this, "Cihazı önce hotspot'una bağla, sonra aşağıdaki adresi bir kez gir.", 16,
                    R.color.soluk), Arayuz.alt(this, 8));
            for (Ag.Hotspot h : l) k.addView(adresKarti(h, l.size() > 1), Arayuz.alt(this, 14));
        }
        String proxy = l.isEmpty() ? "adres:8080" : l.get(0).ip + ":8080";
        bolum(k, "Android telefon", true,
                "KendiDPI'ı o telefona da kur, Paylaşım sekmesinde \"Bağlan\"a dokun. Bütün uygulamalar bu telefondan geçer.\n\n"
                        + "Uygulama kurmadan: Wi-Fi ayarlarında ağın ayrıntılarını aç → Proxy → Otomatik yapılandırma → "
                        + "adresi gir. Bu yolda yalnız tarayıcı ve bazı uygulamalar geçer.");
        bolum(k, "iPhone / iPad", false,
                "1. Ayarlar → Wi-Fi → ağın yanındaki (i)\n2. En altta Proxy'yi Yapılandır → Otomatik\n"
                        + "3. Adresi URL alanına yapıştır → Kaydet\n\n"
                        + "Karekodu kamerayla okutursan adres ekrana gelir, kopyalayabilirsin.\n\n"
                        + "Oyunlar ve sesli aramalar bu ayarı kullanmaz, hotspot'tan doğrudan gider.");
        bolum(k, "Windows", false,
                "Ayarlar → Ağ ve internet → Proxy → Kurulum betiği kullan → Ayarla → adresi yaz → Kaydet.");
        bolum(k, "macOS", false,
                "Sistem Ayarları → Wi-Fi → Ayrıntılar → Proxy'ler → Otomatik proxy yapılandırması → adresi yaz → Tamam.");
        bolum(k, "Linux", false,
                "Ağ ayarlarında Vekil sunucu → Otomatik → adresi yaz.\nTerminalde: curl -x socks5h://" + proxy + " …");
        bolum(k, "Sonradan internet giderse", false,
                "Android hotspot adresini zaman zaman değiştirir. Bu sayfadaki adres değiştiyse cihaza yenisini gir.");
    }

    private View adresKarti(Ag.Hotspot h, boolean yoluYaz) {
        String pac = h.pac();
        LinearLayout l = Arayuz.kart(this);
        l.setGravity(Gravity.CENTER_HORIZONTAL);
        if (yoluYaz) l.addView(Arayuz.yazi(this, h.yol + " ile bağlananlar", 14, R.color.soluk));
        TextView t = Arayuz.kalin(this, pac, 17);
        t.setGravity(Gravity.CENTER);
        l.addView(t);
        LinearLayout.LayoutParams p = Arayuz.alt(this, 10);
        p.width = -2;
        l.addView(Arayuz.dugme(this, "Kopyala", true, () -> AnaEkran.kopyala(this, pac)), p);
        if (!h.yol.equals("Wi-Fi")) return l;     // karekod telefon ve tablet için
        ImageView q = new ImageView(this);
        q.setImageBitmap(karekod(pac));
        q.setContentDescription("Adresin karekodu");
        int kenar = Arayuz.dp(this, 200);
        LinearLayout.LayoutParams qp = Arayuz.boy(kenar, kenar, 0);
        qp.topMargin = Arayuz.dp(this, 14);
        l.addView(q, qp);
        return l;
    }

    /** Motorun ürettiği modülleri, çevresinde dört modül boşlukla, bulanıklaşmayacak büyüklükte çizer. */
    private static Bitmap karekod(String s) {
        byte[] m = Motor.qr(s);
        int n = (int) Math.round(Math.sqrt(m.length));
        int kat = 12;
        int kenar = (n + 8) * kat;
        int[] px = new int[kenar * kenar];
        for (int y = 0; y < kenar; y++) {
            for (int x = 0; x < kenar; x++) {
                int mx = x / kat - 4, my = y / kat - 4;
                boolean koyu = mx >= 0 && my >= 0 && mx < n && my < n && m[my * n + mx] == 1;
                px[y * kenar + x] = koyu ? Color.BLACK : Color.WHITE;
            }
        }
        return Bitmap.createBitmap(px, kenar, kenar, Bitmap.Config.ARGB_8888);
    }

    private void bolum(LinearLayout k, String baslik, boolean acik, String metin) {
        LinearLayout l = Arayuz.kart(this);
        TextView b = Arayuz.kalin(this, "", 17);
        b.setMinHeight(Arayuz.dp(this, 32));
        b.setGravity(Gravity.CENTER_VERTICAL);
        TextView m = Arayuz.yazi(this, metin, 15, R.color.soluk);
        m.setTextIsSelectable(true);
        Runnable yaz = () -> b.setText((m.getVisibility() == View.VISIBLE ? "▾  " : "▸  ") + baslik);
        m.setVisibility(acik ? View.VISIBLE : View.GONE);
        yaz.run();
        l.setOnClickListener(v -> {
            m.setVisibility(m.getVisibility() == View.VISIBLE ? View.GONE : View.VISIBLE);
            yaz.run();
        });
        l.addView(b);
        l.addView(m, Arayuz.alt(this, 6));
        k.addView(l, Arayuz.alt(this, 12));
    }
}
