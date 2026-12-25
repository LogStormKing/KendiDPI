package com.burak.kendidpi;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/** Ana ekran: "Engel aşma" ve "Paylaşım" sekmeleri. Sayaçlar yalnız ekran açıkken ve bir iş sürerken okunur. */
public final class AnaEkran extends Activity {
    private static final int VPN_ENGEL = 1;
    private static final int VPN_BAGLAN = 2;

    private final Ayarlar ayar = Uygulama.ben.ayarlar;
    private final TextView[] sekmeler = new TextView[2];
    private final LinearLayout[] sayfalar = new LinearLayout[2];
    private boolean gorunur;

    // Engel aşma
    private ImageView guc;
    private TextView durum, aciklama, sayac, uyari, sinaSonuc;
    private TextView sinaDugme;
    private LinearLayout ekler;

    // Paylaşım
    private TextView paylasDurum, paylasDugme, baglanDurum, baglanDugme, baglanSonuc;
    private EditText paylasanAlani;
    private LinearLayout adresler;
    private List<Ag.Hotspot> yazilanAdresler;

    private final Runnable saat = new Runnable() {
        @Override
        public void run() {
            Uygulama.ANA.removeCallbacks(this);
            if (!gorunur) return;
            yenile();
            if (TunelServisi.ben != null || PaylasimServisi.ben != null) Uygulama.ANA.postDelayed(this, 2000);
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout kok = Arayuz.sayfa(this);
        kok.addView(Arayuz.kalin(this, "KendiDPI", 28));
        kok.addView(sekmeCubugu(), Arayuz.alt(this, 14));
        kok.addView(sayfalar[0] = engelSayfasi(), Arayuz.alt(this, 14));
        kok.addView(sayfalar[1] = paylasimSayfasi(), Arayuz.alt(this, 14));
        TextView alt = Arayuz.yazi(this, "Sürüm " + Motor.surum(), 12, R.color.soluk);
        alt.setGravity(Gravity.CENTER);
        kok.addView(alt, Arayuz.alt(this, 18));
        sekme(ayar.sekme());
        if (Build.VERSION.SDK_INT >= 33 && b == null
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 0);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        gorunur = true;
        Uygulama.ekran = saat;
        Uygulama.ben.ag.dinle();
        if (PaylasimServisi.ben != null) PaylasimServisi.ben.yokla();
        paylasaniBul();
        saat.run();
    }

    @Override
    protected void onStop() {
        gorunur = false;
        Uygulama.ekran = null;
        Uygulama.ANA.removeCallbacks(saat);
        Uygulama.ben.ag.birak();
        super.onStop();
    }

    // ------------------------------------------------------------------ sekmeler

    private View sekmeCubugu() {
        LinearLayout l = Arayuz.yatay(this);
        l.setBackground(Arayuz.zemin(this, R.color.kart, 26));
        int p = Arayuz.dp(this, 4);
        l.setPadding(p, p, p, p);
        String[] ad = {"Engel aşma", "Paylaşım"};
        for (int i = 0; i < 2; i++) {
            int n = i;
            TextView t = Arayuz.kalin(this, ad[i], 15);
            t.setGravity(Gravity.CENTER);
            t.setMinHeight(Arayuz.dp(this, 46));
            t.setOnClickListener(v -> sekme(n));
            sekmeler[i] = t;
            l.addView(t, Arayuz.boy(0, -2, 1));
        }
        return l;
    }

    private void sekme(int s) {
        ayar.sekme(s);
        for (int i = 0; i < 2; i++) {
            boolean secili = i == s;
            sayfalar[i].setVisibility(secili ? View.VISIBLE : View.GONE);
            sekmeler[i].setSelected(secili);
            sekmeler[i].setTextColor(getColor(secili ? R.color.vurgu_ustu : R.color.soluk));
            sekmeler[i].setBackground(secili ? Arayuz.zemin(this, R.color.vurgu, 23) : null);
        }
    }

    // ------------------------------------------------------------------ engel aşma

    private LinearLayout engelSayfasi() {
        LinearLayout s = Arayuz.dikey(this);
        LinearLayout k = Arayuz.kart(this);
        k.setGravity(Gravity.CENTER_HORIZONTAL);
        guc = new ImageView(this);
        guc.setImageResource(R.drawable.guc);
        guc.setScaleType(ImageView.ScaleType.CENTER);
        guc.setOnClickListener(v -> engelDugmesi());
        int cap = Arayuz.dp(this, 124);
        LinearLayout.LayoutParams gp = Arayuz.boy(cap, cap, 0);
        gp.topMargin = Arayuz.dp(this, 10);
        k.addView(guc, gp);
        k.addView(durum = Arayuz.kalin(this, "", 22), ortali(16));
        k.addView(aciklama = Arayuz.yazi(this, "", 15, R.color.soluk), ortali(4));
        aciklama.setGravity(Gravity.CENTER);
        k.addView(sayac = Arayuz.yazi(this, "", 13, R.color.soluk), ortali(8));
        sayac.setGravity(Gravity.CENTER);
        sinaDugme = Arayuz.dugme(this, "Çalışıyor mu? Sına", false, this::siteyiSina);
        k.addView(sinaDugme, ortali(14));
        k.addView(sinaSonuc = Arayuz.yazi(this, "", 14, R.color.yazi), ortali(8));
        sinaSonuc.setGravity(Gravity.CENTER);
        s.addView(k);

        uyari = Arayuz.yazi(this, "", 14, R.color.uyari_yazi);
        uyari.setBackground(Arayuz.zemin(this, R.color.uyari_zemin, 16));
        int p = Arayuz.dp(this, 14);
        uyari.setPadding(p, p, p, p);
        s.addView(uyari, Arayuz.alt(this, 12));

        LinearLayout l = Arayuz.kart(this);
        l.addView(Arayuz.kalin(this, "Siteler", 18));
        l.addView(Arayuz.yazi(this, "Yalnız bunlar uygulamadan geçer, geri kalan her şey doğrudan gider.", 14, R.color.soluk), Arayuz.alt(this, 4));
        for (Map.Entry<String, String[]> e : ayar.hazir().entrySet()) l.addView(uygulamaSatiri(e.getKey()));
        l.addView(ekler = Arayuz.dikey(this));
        l.addView(eklemeSatiri(), Arayuz.alt(this, 10));
        s.addView(l, Arayuz.alt(this, 12));
        ekleriYaz();
        return s;
    }

    private LinearLayout.LayoutParams ortali(int ust) {
        LinearLayout.LayoutParams p = Arayuz.alt(this, ust);
        p.width = -2;
        return p;
    }

    private View uygulamaSatiri(String ad) {
        Switch d = new Switch(this);
        d.setText(ad);
        d.setTextSize(16);
        d.setTextColor(getColor(R.color.yazi));
        d.setMinHeight(Arayuz.dp(this, 52));
        d.setChecked(ayar.acikMi(ad));
        d.setOnCheckedChangeListener((v, acik) -> {
            ayar.ac(ad, acik);
            if (acik) tazele();
        });
        return d;
    }

    /**
     * Yeni eklenen sitenin gerçek adresi Android'in ve tarayıcının DNS belleğinde durabilir; tünel yeniden
     * kurulunca ikisi de belleği boşaltır. Art arda dokunuşlar birleştirilir.
     */
    private void tazele() {
        Uygulama.ANA.removeCallbacks(tunelTazele);
        Uygulama.ANA.postDelayed(tunelTazele, 1000);
    }

    private final Runnable tunelTazele = () -> {
        if (TunelServisi.engelAsiliyor()) vpnAc(VPN_ENGEL);
    };

    private void ekleriYaz() {
        ekler.removeAllViews();
        for (String d : ayar.ekler()) {
            LinearLayout r = Arayuz.yatay(this);
            r.setMinimumHeight(Arayuz.dp(this, 48));
            r.addView(Arayuz.yazi(this, d, 16, R.color.yazi), Arayuz.boy(0, -2, 1));
            TextView sil = Arayuz.yazi(this, "Sil", 15, R.color.kotu);
            sil.setGravity(Gravity.CENTER);
            sil.setMinWidth(Arayuz.dp(this, 56));
            sil.setMinHeight(Arayuz.dp(this, 48));
            sil.setContentDescription(d + " sil");
            sil.setOnClickListener(v -> {
                List<String> l = ayar.ekler();
                l.remove(d);
                ayar.ekler(l);
                ekleriYaz();
            });
            r.addView(sil);
            ekler.addView(r);
        }
    }

    private View eklemeSatiri() {
        LinearLayout r = Arayuz.yatay(this);
        EditText e = alan("Site ekle (ör. ornek.com)", EditorInfo.IME_ACTION_DONE);
        Runnable ekle = () -> {
            String d = Motor.duzelt(e.getText().toString());
            if (d == null) {
                e.setError("Geçerli bir site adresi yaz");
                return;
            }
            List<String> l = ayar.ekler();
            if (!l.contains(d)) {
                l.add(d);
                ayar.ekler(l);
                ekleriYaz();
                tazele();
            }
            e.setText("");
        };
        e.setOnEditorActionListener((v, i, k) -> {
            ekle.run();
            return true;
        });
        r.addView(e, Arayuz.boy(0, -2, 1));
        LinearLayout.LayoutParams p = Arayuz.boy(-2, -2, 0);
        p.leftMargin = Arayuz.dp(this, 8);
        r.addView(Arayuz.dugme(this, "Ekle", false, ekle), p);
        return r;
    }

    private EditText alan(String ipucu, int eylem) {
        EditText e = new EditText(this);
        e.setHint(ipucu);
        e.setHintTextColor(getColor(R.color.soluk));
        e.setTextColor(getColor(R.color.yazi));
        e.setTextSize(16);
        e.setSingleLine(true);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        e.setImeOptions(eylem);
        e.setMinHeight(Arayuz.dp(this, 48));
        return e;
    }

    private void engelDugmesi() {
        if (TunelServisi.engelAsiliyor()) {
            durdur(TunelServisi.class);
            return;
        }
        Runnable ac = () -> vpnAc(VPN_ENGEL);
        if (TunelServisi.paylasanaBagli()) {
            sor("Paylaşana bağlantı kapanacak",
                    "Android aynı anda tek VPN'e izin verir. Paylaşan telefon listedeki siteleri zaten engelsiz açar.", ac);
        } else {
            ac.run();
        }
    }

    /** Listedeki ilk siteyi telefonun kendi yolundan açar: DNS, tünel ve bölme hep birlikte sınanır. */
    private void siteyiSina() {
        String hepsi = ayar.siteler();
        if (hepsi.isEmpty()) {
            sinaSonuc.setText("Önce listeden bir site aç.");
            return;
        }
        String site = hepsi.split("\n")[0];
        sinaSonuc.setText(site + " deneniyor…");
        sinaDugme.setEnabled(false);
        arkada(() -> {
            long t = SystemClock.elapsedRealtime();
            String s;
            try {
                HttpURLConnection c = (HttpURLConnection) new URL("https://" + site + "/").openConnection();
                c.setConnectTimeout(12000);
                c.setReadTimeout(12000);
                c.setInstanceFollowRedirects(false);
                c.getResponseCode();
                c.disconnect();
                s = "✓ " + site + " açıldı (" + (SystemClock.elapsedRealtime() - t) + " ms)";
            } catch (Exception e) {
                s = "✗ " + site + " açılamadı. İnternetin açıksa biraz sonra yeniden dene.";
            }
            return s;
        }, s -> {
            sinaSonuc.setText(s);
            sinaDugme.setEnabled(true);
        });
    }

    // ------------------------------------------------------------------ paylaşım

    private LinearLayout paylasimSayfasi() {
        LinearLayout s = Arayuz.dikey(this);

        LinearLayout k = Arayuz.kart(this);
        k.addView(Arayuz.kalin(this, "İnternetimi paylaş", 18));
        k.addView(paylasDurum = Arayuz.yazi(this, "", 14, R.color.soluk), Arayuz.alt(this, 4));
        k.addView(adresler = Arayuz.dikey(this), Arayuz.alt(this, 6));
        k.addView(paylasDugme = Arayuz.dugme(this, "", true, this::paylasDugmesi), Arayuz.alt(this, 14));
        k.addView(Arayuz.dugme(this, "Cihazlar nasıl bağlanır?", false,
                () -> startActivity(new Intent(this, KilavuzEkrani.class))), Arayuz.alt(this, 8));
        s.addView(k);

        k = Arayuz.kart(this);
        k.addView(Arayuz.kalin(this, "Paylaşan telefona bağlan", 18));
        k.addView(baglanDurum = Arayuz.yazi(this, "", 14, R.color.soluk), Arayuz.alt(this, 4));
        k.addView(paylasanAlani = alan("Paylaşan telefonun adresi", EditorInfo.IME_ACTION_DONE), Arayuz.alt(this, 8));
        paylasanAlani.setText(ayar.paylasan());
        k.addView(baglanDugme = Arayuz.dugme(this, "", true, this::baglanDugmesi), Arayuz.alt(this, 10));
        k.addView(Arayuz.dugme(this, "Bağlantıyı sına", false, this::baglantiyiSina), Arayuz.alt(this, 8));
        k.addView(baglanSonuc = Arayuz.yazi(this, "", 14, R.color.yazi), Arayuz.alt(this, 8));
        baglanSonuc.setTextIsSelectable(true);
        s.addView(k, Arayuz.alt(this, 12));
        return s;
    }

    private void adresleriYaz(List<Ag.Hotspot> l) {
        if (l == yazilanAdresler) return;
        yazilanAdresler = l;
        adresler.removeAllViews();
        for (Ag.Hotspot h : l) {
            TextView t = Arayuz.kalin(this, h.pac(), 16);
            t.setMinHeight(Arayuz.dp(this, 48));
            t.setGravity(Gravity.CENTER_VERTICAL);
            t.setContentDescription(h.yol + " adresi " + h.pac() + ", kopyalamak için dokun");
            t.setOnClickListener(v -> kopyala(this, h.pac()));
            if (l.size() > 1) adresler.addView(Arayuz.yazi(this, h.yol + " ile bağlananlar", 13, R.color.soluk));
            adresler.addView(t);
        }
    }

    private void paylasDugmesi() {
        if (PaylasimServisi.ben != null) {
            durdur(PaylasimServisi.class);
            return;
        }
        if (Uygulama.ben.ag.hotspotlar().isEmpty()) {
            sor("Hotspot kapalı", "Paylaşım, hotspot açılınca kendiliğinden başlar. Hotspot ayarları açılsın mı?", () -> {
                paylas();
                hotspotAyarlari();
            });
        } else {
            paylas();
        }
    }

    private void paylas() {
        startForegroundService(new Intent(this, PaylasimServisi.class));
    }

    private void hotspotAyarlari() {
        try {
            startActivity(new Intent().setClassName("com.android.settings", "com.android.settings.TetherSettings"));
        } catch (RuntimeException e) {
            startActivity(new Intent(Settings.ACTION_WIRELESS_SETTINGS));
        }
    }

    /** Bağlı olunan Wi-Fi'ı açan telefonda paylaşım varsa adresi kendiliğinden yazılır. */
    private void paylasaniBul() {
        if (TunelServisi.paylasanaBagli()) return;
        Ag.Wifi w = Uygulama.ben.ag.wifi();
        if (w == null) return;
        arkada(() -> Motor.paylasimVarMi(w.gecit, w.ag.getNetworkHandle()), var -> {
            if (!var) return;
            paylasanAlani.setText(w.gecit);
            baglanSonuc.setText("✓ Paylaşan telefon bulundu.");
        });
    }

    private void baglanDugmesi() {
        if (TunelServisi.paylasanaBagli()) {
            durdur(TunelServisi.class);
            return;
        }
        String ip = paylasanAlani.getText().toString().trim();
        if (!ip.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            paylasanAlani.setError("Adres 192.168.43.1 gibi olmalı");
            return;
        }
        Ag.Wifi w = Uygulama.ben.ag.wifi();
        if (w == null) {
            baglanSonuc.setText("✗ Wi-Fi bağlı değil. Önce paylaşan telefonun hotspot'una bağlan.");
            return;
        }
        ayar.paylasan(ip);
        baglanSonuc.setText("Paylaşan telefona bakılıyor…");
        baglanDugme.setEnabled(false);
        arkada(() -> Motor.paylasimVarMi(ip, w.ag.getNetworkHandle()), var -> {
            baglanDugme.setEnabled(true);
            if (!var) {
                baglanSonuc.setText("✗ " + ip + " adresinde paylaşım yok. Öbür telefonda \"İnternetimi paylaş\" açık mı?");
                return;
            }
            baglanSonuc.setText("");
            if (TunelServisi.engelAsiliyor()) {
                sor("Engel aşma kapanacak", "Android aynı anda tek VPN'e izin verir. Listedeki siteleri paylaşan telefon "
                        + "kendi listesine göre engelsiz açar.", () -> vpnAc(VPN_BAGLAN));
            } else {
                vpnAc(VPN_BAGLAN);
            }
        });
    }

    private void baglantiyiSina() {
        String ip = paylasanAlani.getText().toString().trim();
        Ag.Wifi w = Uygulama.ben.ag.wifi();
        long ag = w == null ? 0 : w.ag.getNetworkHandle();
        baglanSonuc.setText("Sınanıyor…");
        arkada(() -> Motor.sina(ip, ag), baglanSonuc::setText);
    }

    // ------------------------------------------------------------------ ortak

    private void vpnAc(int is) {
        Intent izin = VpnService.prepare(this);
        if (izin != null) startActivityForResult(izin, is);
        else onActivityResult(is, RESULT_OK, null);
    }

    @Override
    protected void onActivityResult(int is, int sonuc, Intent d) {
        super.onActivityResult(is, sonuc, d);
        if (sonuc == RESULT_OK) {
            startForegroundService(new Intent(this, TunelServisi.class)
                    .setAction(is == VPN_BAGLAN ? TunelServisi.BAGLAN : TunelServisi.ENGEL_ASMA));
        } else {
            Toast.makeText(this, "VPN izni verilmedi", Toast.LENGTH_LONG).show();
        }
    }

    private void durdur(Class<?> servis) {
        startService(new Intent(this, servis).setAction(Bildirim.DURDUR));
    }

    private void sor(String baslik, String metin, Runnable evet) {
        new AlertDialog.Builder(this).setTitle(baslik).setMessage(metin)
                .setPositiveButton("Devam", (d, w) -> evet.run()).setNegativeButton("Vazgeç", null).show();
    }

    static void kopyala(Activity a, String s) {
        a.getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("adres", s));
        Toast.makeText(a, "Kopyalandı", Toast.LENGTH_SHORT).show();
    }

    private interface Is<T> {
        T yap();
    }

    private interface Al<T> {
        void al(T t);
    }

    private <T> void arkada(Is<T> is, Al<T> sonra) {
        new Thread(() -> {
            T t = is.yap();
            runOnUiThread(() -> {
                if (!isDestroyed()) sonra.al(t);
            });
        }, "is").start();
    }

    /** Aynı metni yeniden yazmak bile ekranı baştan çizdirir. */
    private static void yaz(TextView t, String s) {
        if (!s.contentEquals(t.getText())) t.setText(s);
    }

    private static boolean degisti(View v, Object durum) {
        if (durum.equals(v.getTag())) return false;
        v.setTag(durum);
        return true;
    }

    private void yenile() {
        boolean acik = TunelServisi.engelAsiliyor();
        if (degisti(guc, acik)) {
            GradientDrawable g = Arayuz.zemin(this, acik ? R.color.vurgu : R.color.zemin, 100);
            if (!acik) g.setStroke(Arayuz.dp(this, 2), getColor(R.color.cizgi));
            guc.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33888888), g, null));
            guc.setImageTintList(ColorStateList.valueOf(getColor(acik ? R.color.vurgu_ustu : R.color.vurgu)));
            guc.setContentDescription(acik ? "Engel aşmayı kapat" : "Engel aşmayı aç");
        }
        yaz(durum, acik ? "Açık" : "Kapalı");
        yaz(aciklama, acik ? "Listedeki siteler engelsiz açılıyor" : "Açmak için dokun");
        sinaDugme.setVisibility(acik ? View.VISIBLE : View.GONE);
        if (!acik) yaz(sinaSonuc, "");
        sinaSonuc.setVisibility(sinaSonuc.length() > 0 ? View.VISIBLE : View.GONE);
        long[] n = acik ? Motor.sayaclar(false) : null;
        sayac.setVisibility(n != null ? View.VISIBLE : View.GONE);
        if (n != null) {
            yaz(sayac, sure(TunelServisi.ben.baslangic) + " · " + n[Motor.BOLUNEN] + " bağlantı · ↓ "
                    + Arayuz.boyut(n[Motor.GELEN]) + "  ↑ " + Arayuz.boyut(n[Motor.GIDEN]));
        }
        uyarilar(acik, n);

        PaylasimServisi p = PaylasimServisi.ben;
        boolean dinliyor = p != null && !p.adresler.isEmpty();
        long[] m = dinliyor ? Motor.sayaclar(true) : null;
        yaz(paylasDurum, p == null
                ? PaylasimServisi.hata != null ? PaylasimServisi.hata
                : "Hotspot'una bağlanan cihazlar internete bu telefonun kendi bağlantısıyla çıkar."
                : !dinliyor ? "Hotspot bekleniyor. Açılınca paylaşım kendiliğinden başlar."
                : m == null ? "Açık" : m[Motor.ACIK] + " açık bağlantı · ↓ " + Arayuz.boyut(m[Motor.GELEN]) + "  ↑ "
                + Arayuz.boyut(m[Motor.GIDEN]));
        adresleriYaz(p == null ? Collections.emptyList() : p.adresler);
        yaz(paylasDugme, p != null ? "Paylaşımı durdur" : "Paylaşımı başlat");
        if (degisti(paylasDugme, p == null)) Arayuz.boya(paylasDugme, p == null);

        boolean bagli = TunelServisi.paylasanaBagli();
        long[] b = bagli ? Motor.sayaclar(false) : null;
        boolean kopuk = b != null && b[Motor.ULASILAMAYAN] >= 2;
        baglanDurum.setTextColor(getColor(kopuk ? R.color.kotu : R.color.soluk));
        yaz(baglanDurum, kopuk ? "Paylaşan telefona ulaşılamıyor. Orada paylaşım açık mı?"
                : b != null ? "Bağlı · " + sure(TunelServisi.ben.baslangic) + " · ↓ "
                + Arayuz.boyut(b[Motor.GELEN]) + "  ↑ " + Arayuz.boyut(b[Motor.GIDEN])
                : "Bu telefonun bütün trafiği, hotspot'unu açan telefondan geçer.");
        yaz(baglanDugme, bagli ? "Bağlantıyı kes" : "Bağlan");
        if (degisti(baglanDugme, !bagli)) Arayuz.boya(baglanDugme, !bagli);
        paylasanAlani.setEnabled(!bagli);
        if (TunelServisi.hata != null && ayar.sekme() == 1 && degisti(baglanSonuc, TunelServisi.hata)) {
            yaz(baglanSonuc, TunelServisi.hata);    // bir kez: sonraki sınamanın sonucunu ezmesin
        }
    }

    private void uyarilar(boolean acik, long[] n) {
        StringBuilder s = new StringBuilder();
        String ozel = Uygulama.ben.ag.ozelDns();
        if (ozel != null) {
            ekle(s, "Telefonda Özel DNS \"" + ozel + "\" ayarlı, bu yüzden engel aşılamaz. Ayarlar → Bağlantılar → Diğer "
                    + "bağlantı ayarları → Özel DNS → Otomatik ya da Kapalı seç.");
        }
        if (acik && TunelServisi.ben.isLockdownEnabled()) {
            ekle(s, "\"VPN'siz bağlantıları engelle\" açık: listede olmayan siteler açılmaz. VPN ayarlarından kapat.");
        }
        if (n != null && n[Motor.DOHSUZ] > 0) {
            ekle(s, "Şifreli DNS'e ulaşılamıyor; operatörün DNS'i kullanılıyor. Bazı siteler açılmayabilir.");
        }
        if (n != null && n[Motor.ACILAMAYAN] >= 3 && n[Motor.ACILAMAYAN] * 2 > n[Motor.BOLUNEN]) {
            ekle(s, "Bağlantıların çoğu açılamıyor. Hattaki engel bu yöntemlerle aşılamıyor olabilir.");
        }
        if (!acik && TunelServisi.hata != null) ekle(s, TunelServisi.hata);
        yaz(uyari, s.toString());
        uyari.setVisibility(s.length() > 0 ? View.VISIBLE : View.GONE);
    }

    private static void ekle(StringBuilder s, String m) {
        if (s.length() > 0) s.append("\n\n");
        s.append(m);
    }

    private static String sure(long baslangic) {
        long dk = (SystemClock.elapsedRealtime() - baslangic) / 60000;
        return dk < 1 ? "Az önce açıldı" : dk < 60 ? dk + " dk" : dk / 60 + " sa " + dk % 60 + " dk";
    }
}
