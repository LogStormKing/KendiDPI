package com.burak.kendidpi;

import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.OsConstants;

/**
 * Telefonun tek VPN'i, iki işten biri için:
 *  - Engel aşma: tünele yalnız sahte adresler yönlenir, listede olmayan trafik buraya hiç gelmez.
 *  - Paylaşana bağlanma: bütün IPv4 paylaşan telefona gider; IPv6 hiç verilmez, Android anında reddeder.
 */
public final class TunelServisi extends VpnService {
    static final String ENGEL_ASMA = "com.burak.kendidpi.ENGEL_ASMA";
    static final String BAGLAN = "com.burak.kendidpi.BAGLAN";
    private static final int KIMLIK = 1;

    static TunelServisi ben;
    /** Son kapanmanın nedeni (kullanıcı kapattıysa null). */
    static String hata;

    boolean bagli;
    String paylasan;
    long baslangic;
    private boolean calisiyor;
    private ConnectivityManager.NetworkCallback wifiIzleyici;

    static boolean engelAsiliyor() {
        return ben != null && ben.calisiyor && !ben.bagli;
    }

    static boolean paylasanaBagli() {
        return ben != null && ben.calisiyor && ben.bagli;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        ben = this;
        Uygulama.ben.ag.dinle();
    }

    @Override
    public int onStartCommand(Intent i, int bayrak, int no) {
        String is = i == null ? null : i.getAction();
        if (Bildirim.DURDUR.equals(is)) {
            kapat(null);
            return START_NOT_STICKY;
        }
        hata = null;
        Bildirim.uyariyiSil(this, KIMLIK);
        durdur();
        bagli = BAGLAN.equals(is);      // sistem başlattıysa (her zaman açık VPN) engel aşma
        paylasan = Uygulama.ben.ayarlar.paylasan();
        Bildirim.onPlan(this, KIMLIK, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                bagli ? "Paylaşana bağlı" : "Engel aşma açık",
                bagli ? "İnternet " + paylasan + " üzerinden" : "Listedeki siteler engelsiz açılır");
        String h = bagli ? baglan() : engelAs();
        if (h != null) {
            kapat(h);
            return START_NOT_STICKY;
        }
        calisiyor = true;
        baslangic = SystemClock.elapsedRealtime();
        Uygulama.ben.ayarlar.engelAcik(!bagli);
        Uygulama.haber();
        // Paylaşana bağlantı kendiliğinden yeniden kurulmaz: o Wi-Fi artık olmayabilir.
        return bagli ? START_NOT_STICKY : START_STICKY;
    }

    private Builder tun() {
        return new Builder()
                .setSession("KendiDPI")
                .setMtu(9000)
                .addAddress("198.18.0.1", 32)
                .addDnsServer("198.18.0.2")
                .setBlocking(false)
                .setMetered(false);         // sayılı ağ mı, alttaki ağ belirler
    }

    private String engelAs() {
        ParcelFileDescriptor t = kur(tun().addRoute("198.18.0.0", 15).allowFamily(OsConstants.AF_INET6));
        return t == null ? IZIN_YOK : Motor.engelAsma(t.detachFd());
    }

    private String baglan() {
        Ag.Wifi w = Uygulama.ben.ag.wifi();
        if (w == null) return "Wi-Fi bağlı değil. Önce paylaşan telefonun hotspot'una bağlan.";
        ParcelFileDescriptor t = kur(tun().addRoute("0.0.0.0", 0).setUnderlyingNetworks(new Network[]{w.ag}));
        if (t == null) return IZIN_YOK;
        String h = Motor.baglan(t.detachFd(), paylasan, w.ag.getNetworkHandle());
        if (h == null) wifiyiIzle(w.ag);
        return h;
    }

    private static final String IZIN_YOK = "VPN izni yok ya da başka bir VPN \"her zaman açık\" ayarlı.";

    private static ParcelFileDescriptor kur(Builder b) {
        try {
            return b.establish();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Hotspot'tan çıkılınca tünel kapanır: yoksa telefon internetsiz kalırdı. */
    private void wifiyiIzle(Network ag) {
        wifiIzleyici = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onLost(Network n) {
                if (n.equals(ag)) kapat("Paylaşan telefonun Wi-Fi'ından çıkıldı, bağlantı kapatıldı.");
            }
        };
        NetworkRequest istek = new NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build();
        getSystemService(ConnectivityManager.class).registerNetworkCallback(istek, wifiIzleyici, Uygulama.ANA);
    }

    private void durdur() {
        calisiyor = false;
        if (wifiIzleyici != null) {
            getSystemService(ConnectivityManager.class).unregisterNetworkCallback(wifiIzleyici);
            wifiIzleyici = null;
        }
        Motor.tunelDurdur();
    }

    /** neden null ise kullanıcı kapattı; değilse hem ekranda hem bildirimde görünür. */
    void kapat(String neden) {
        durdur();
        Uygulama.ben.ayarlar.engelAcik(false);
        hata = neden;
        if (neden != null) Bildirim.uyar(this, KIMLIK, neden);
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
        Uygulama.haber();
    }

    /** Başka bir VPN açıldı ya da izin geri alındı. */
    @Override
    public void onRevoke() {
        kapat("Başka bir VPN açıldığı için kapandı.");
    }

    @Override
    public void onDestroy() {
        durdur();
        Uygulama.ben.ag.birak();
        ben = null;
        Uygulama.haber();
        super.onDestroy();
    }
}
