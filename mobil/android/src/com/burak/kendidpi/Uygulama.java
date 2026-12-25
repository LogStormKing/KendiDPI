package com.burak.kendidpi;

import android.app.Application;
import android.content.Intent;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;

/** Süreç boyunca yaşayan parçalar ve motordan gelen haberler. */
public final class Uygulama extends Application implements Motor.Geri {
    static final Handler ANA = new Handler(Looper.getMainLooper());
    static Uygulama ben;

    /** Açık ekran buraya kendini yazar; durum değişince ana iş parçacığında çağrılır. */
    static Runnable ekran;

    Ayarlar ayarlar;
    Ag ag;
    private Doh doh;

    @Override
    public void onCreate() {
        super.onCreate();
        ben = this;
        ayarlar = new Ayarlar(this);
        doh = new Doh();
        ag = new Ag(this, doh);
        Motor.kur(getFilesDir().getPath(), this);
        Motor.siteler(ayarlar.siteler());
        ANA.post(this::kaldigiYerden);
    }

    /** Süreç ölmeden önce engel aşma açıktıysa yeniden açar. */
    private void kaldigiYerden() {
        if (!ayarlar.engelAcik() || TunelServisi.ben != null || VpnService.prepare(this) != null) return;
        try {
            startForegroundService(new Intent(this, TunelServisi.class));
        } catch (RuntimeException e) {
            haber();    // arka planda başlatmaya izin yok: uygulama açılınca yeniden denenir
        }
    }

    static void haber() {
        ANA.post(() -> {
            if (ekran != null) ekran.run();
        });
    }

    @Override
    public void doh(long id, byte[] soru) {
        doh.sor(id, soru);
    }

    @Override
    public void veriAkiyor(boolean acik) {
        PaylasimServisi s = PaylasimServisi.ben;
        if (s != null) s.uyanikTut(acik);
    }

    @Override
    public void durdu(int hangi, String neden) {
        ANA.post(() -> {
            if (hangi == Motor.TUNEL && TunelServisi.ben != null) TunelServisi.ben.kapat("Tünel durdu: " + neden);
            if (hangi == Motor.PAYLASIM && PaylasimServisi.ben != null) PaylasimServisi.ben.kapat("Paylaşım durdu: " + neden);
        });
    }
}
