package com.burak.kendidpi;

import android.annotation.SuppressLint;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

import java.util.Collections;
import java.util.List;

/** Hotspot'a bağlanan cihazlar için vekil sunucu. Hotspot adresi değişirse sunucu yeni adrese taşınır. */
public final class PaylasimServisi extends Service {
    private static final int KIMLIK = 2;

    static PaylasimServisi ben;
    static String hata;

    /** Dinlenen adresler; hotspot kapalıysa boş. */
    List<Ag.Hotspot> adresler = Collections.emptyList();
    private String dinlenen = "";
    private PowerManager.WakeLock kilit;
    private final Runnable yokla = this::yokla;
    private final BroadcastReceiver hotspotDegisti = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            // Arayüz adresini haberden biraz sonra alır.
            for (int ms : new int[]{300, 2000, 5000}) Uygulama.ANA.postDelayed(yokla, ms);
        }
    };

    @Override
    @SuppressLint("UnspecifiedRegisterReceiverFlag")
    public void onCreate() {
        super.onCreate();
        ben = this;
        kilit = getSystemService(PowerManager.class).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "kendidpi:paylasim");
        kilit.setReferenceCounted(false);
        Uygulama.ben.ag.dinle();
        IntentFilter f = new IntentFilter("android.net.conn.TETHER_STATE_CHANGED");
        f.addAction("android.net.wifi.WIFI_AP_STATE_CHANGED");
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(hotspotDegisti, f, RECEIVER_EXPORTED);
        else registerReceiver(hotspotDegisti, f);
    }

    @Override
    public int onStartCommand(Intent i, int bayrak, int no) {
        if (i != null && Bildirim.DURDUR.equals(i.getAction())) {
            kapat(null);
            return START_NOT_STICKY;
        }
        hata = null;
        Bildirim.uyariyiSil(this, KIMLIK);
        bildir();
        yokla();
        return START_STICKY;
    }

    private void bildir() {
        boolean bos = adresler.isEmpty();
        Bildirim.onPlan(this, KIMLIK, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
                bos ? "Hotspot bekleniyor" : "İnternet paylaşılıyor",
                bos ? "Hotspot açılınca paylaşım başlar" : "Adres: " + adresler.get(0).ip + ":8080");
    }

    /** Hotspot adresleri değiştiyse sunucuyu oraya taşır. */
    void yokla() {
        if (ben != this) return;
        List<Ag.Hotspot> yeni = Uygulama.ben.ag.hotspotlar();
        StringBuilder s = new StringBuilder();
        for (Ag.Hotspot h : yeni) s.append(h.ip).append('/').append(h.onek).append('\n');
        if (s.toString().equals(dinlenen)) return;
        adresler = Collections.emptyList();
        dinlenen = "";
        Motor.paylasDurdur();
        uyanikTut(false);
        if (!yeni.isEmpty()) {
            String e = Motor.paylas(s.toString());
            if (e != null) {
                kapat(e);
                return;
            }
            adresler = yeni;
            dinlenen = s.toString();
        }
        bildir();
        Uygulama.haber();
    }

    /** Motor haber verir: yalnız veri akarken uyanık tutulur. Süre sınırı, haber kaybolursa diye. */
    synchronized void uyanikTut(boolean acik) {
        if (acik) kilit.acquire(60 * 60 * 1000L);
        else if (kilit.isHeld()) kilit.release();
    }

    void kapat(String neden) {
        hata = neden;
        if (neden != null) Bildirim.uyar(this, KIMLIK, neden);
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
        Uygulama.haber();
    }

    @Override
    public void onDestroy() {
        ben = null;
        Uygulama.ANA.removeCallbacks(yokla);
        unregisterReceiver(hotspotDegisti);
        Motor.paylasDurdur();
        uyanikTut(false);
        Uygulama.ben.ag.birak();
        Uygulama.haber();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent i) {
        return null;
    }
}
