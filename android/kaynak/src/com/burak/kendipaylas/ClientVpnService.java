package com.burak.kendipaylas;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ProxyInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * Bağlanan telefon için tam tünel.
 * - Telefondaki tüm IPv4 TCP ve UDP trafiği sanal arayüze (tun) alınır ve TunRouter ile
 *   paylaşan telefondaki proxy'ye SOCKS5 üzerinden taşınır (TCP: CONNECT, UDP: UDP ASSOCIATE).
 *   Böylece proxy ayarını dinlemeyen uygulamalar, oyunlar ve sesli aramalar da paylaşan
 *   telefonun kendi bağlantısından çıkar; hiçbir şey hotspot'tan "paylaşım" olarak çıkmaz.
 * - Sistem proxy'si de ayarlanır (proxy'ye uyan uygulamalar doğrudan onu kullanır).
 * - Sadece paylaşan telefonun IP'si VPN dışında tutulur (proxy ve DNS ona gider).
 * - IPv6 engellenir (uygulamalar hemen IPv4'e düşer), ICMP (ping) taşınmaz.
 */
public class ClientVpnService extends VpnService {

    public static final String ACTION_CONNECT = "com.burak.kendipaylas.VPN_CONNECT";
    public static final String ACTION_DISCONNECT = "com.burak.kendipaylas.VPN_DISCONNECT";

    static final String PREFS = "ayarlar";

    private static volatile boolean running;
    private static volatile String target = "";
    private static volatile TunRouter router;
    private static volatile long startedAt;

    private ParcelFileDescriptor tun;
    private Thread readThread;

    public static boolean isRunning() {
        return running;
    }

    public static String getTarget() {
        return target;
    }

    /** Çalışan tünelin istatistikleri (kapalıysa null). */
    static TunRouter getRouter() {
        return router;
    }

    static long getStartedAt() {
        return startedAt;
    }

    static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREFS, MODE_PRIVATE);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_DISCONNECT.equals(action)) {
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        String host;
        int port;
        if (ACTION_CONNECT.equals(action)) {
            host = intent.getStringExtra("host");
            port = intent.getIntExtra("port", ProxyService.DEFAULT_PORT);
        } else {
            // Sistem tarafından başlatıldı (her zaman açık VPN) ya da yeniden başlatıldı:
            // son kullanılan adresi ayarlardan al.
            SharedPreferences p = prefs(this);
            host = p.getString("host", "");
            port = p.getInt("cport", ProxyService.DEFAULT_PORT);
            if (host.isEmpty()) {
                AppLog.add("VPN: kayıtlı paylaşan telefon adresi yok, uygulamadan bir kez bağlan");
                stopSelf();
                return START_NOT_STICKY;
            }
            AppLog.add("VPN sistem tarafından başlatıldı (" + host + ":" + port + ")");
        }
        shutdown();
        try {
            establish(host, port);
        } catch (Exception e) {
            AppLog.add("VPN kurulamadı: " + e.getMessage());
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        return START_STICKY;
    }

    private void establish(String host, int port) throws IOException {
        if (Build.VERSION.SDK_INT < 29) {
            throw new IOException("VPN modu Android 10+ gerektirir; Wi-Fi proxy ayarını elle yap");
        }
        InetAddress hostAddr = InetAddress.getByName(host);
        if (!(hostAddr instanceof Inet4Address)) throw new IOException("IPv4 adresi gir");

        Builder b = new Builder();
        b.setSession("KendiPaylaş → " + host + ":" + port);
        b.setMtu(1500);
        b.addAddress("10.111.222.2", 32);
        for (String[] r : complementRoutes(hostAddr.getAddress())) {
            b.addRoute(r[0], Integer.parseInt(r[1]));
        }
        // IPv6: adres/rota vermeden aileye izin ver = IPv6 trafiği VPN'e girer ama yönlendirilemez.
        // Hotspot'tan sızmaz, uygulamalar da beklemeden IPv4'e düşer.
        b.allowFamily(OsConstants.AF_INET6);
        // DNS: önce paylaşan telefon (VPN dışında tutuluyor), yedek olarak 1.1.1.1 (tünelden, UDP).
        b.addDnsServer(hostAddr);
        b.addDnsServer("1.1.1.1");
        b.setHttpProxy(ProxyInfo.buildDirectProxy(host, port));
        b.setBlocking(true);
        b.setMetered(false);
        try {
            // Kendi uygulamamız (bağlantı testi vb.) tünele girmesin.
            b.addDisallowedApplication(getPackageName());
        } catch (Exception ignored) {
        }

        tun = b.establish();
        if (tun == null) throw new IOException("VPN izni yok");

        final FileOutputStream tunOut = new FileOutputStream(tun.getFileDescriptor());
        final TunRouter r = new TunRouter(new InetSocketAddress(hostAddr, port),
                new TunRouter.PacketWriter() {
                    @Override
                    public void write(byte[] pkt) throws IOException {
                        synchronized (tunOut) {
                            tunOut.write(pkt);
                        }
                    }
                },
                new TunRouter.Protector() {
                    @Override
                    public void protect(Socket s) {
                        ClientVpnService.this.protect(s);
                    }

                    @Override
                    public void protect(DatagramSocket s) {
                        ClientVpnService.this.protect(s);
                    }
                },
                new TunRouter.Logger() {
                    @Override
                    public void log(String msg) {
                        AppLog.add(msg);
                    }
                });
        router = r;
        running = true;
        startedAt = System.currentTimeMillis();
        target = host + ":" + port;
        AppLog.add("VPN modu açık (tam tünel: TCP + UDP), proxy: " + target);

        final ParcelFileDescriptor fd = tun;
        readThread = new Thread(new Runnable() {
            @Override
            public void run() {
                byte[] buf = new byte[32767];
                try (FileInputStream in = new FileInputStream(fd.getFileDescriptor())) {
                    while (running) {
                        int n = in.read(buf);
                        if (n < 0) break;
                        if (n > 0) r.handle(buf, n);
                    }
                } catch (IOException ignored) {
                }
            }
        }, "vpn-oku");
        readThread.setDaemon(true);
        readThread.start();
    }

    /** 0.0.0.0/0 içinden tek bir /32 adresi çıkaran rota listesi (32 rota). */
    static String[][] complementRoutes(byte[] ip) {
        long x = ((ip[0] & 0xffL) << 24) | ((ip[1] & 0xffL) << 16) | ((ip[2] & 0xffL) << 8) | (ip[3] & 0xffL);
        String[][] out = new String[32][];
        for (int len = 1; len <= 32; len++) {
            long mask = (0xFFFFFFFFL << (32 - len)) & 0xFFFFFFFFL;
            long bit = 1L << (32 - len);
            long prefix = (x ^ bit) & mask;
            String addr = ((prefix >> 24) & 0xff) + "." + ((prefix >> 16) & 0xff) + "."
                    + ((prefix >> 8) & 0xff) + "." + (prefix & 0xff);
            out[len - 1] = new String[]{addr, String.valueOf(len)};
        }
        return out;
    }

    private void shutdown() {
        boolean was = running;
        running = false;
        target = "";
        TunRouter r = router;
        router = null;
        if (r != null) r.close();
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException ignored) {
            }
            tun = null;
        }
        if (readThread != null) {
            readThread.interrupt();
            readThread = null;
        }
        if (was) AppLog.add("VPN modu kapatıldı");
    }

    @Override
    public void onRevoke() {
        shutdown();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        shutdown();
        super.onDestroy();
    }
}
