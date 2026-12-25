package com.burak.kendidpi;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Proxy;
import java.net.URL;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.HttpsURLConnection;

/**
 * Şifreli DNS isteği (RFC 8484). TLS'i Android'in kendi kitaplığı yapar, bağlantı açık tutulup yeniden
 * kullanılır. Yalnız listedeki siteler sorulur; sonuçları motor önbelleğe alır.
 */
final class Doh {
    /** Adres olarak IP: sunucunun adını çözmek için yine DNS gerekmesin. Sertifikaları IP'yi kapsar. */
    private static final String[] SUNUCULAR = {"1.1.1.1", "1.0.0.1", "8.8.8.8"};
    private static final long CEZA_MS = 60_000;

    private final long[] kotu = new long[SUNUCULAR.length];
    private final ThreadPoolExecutor havuz =
            new ThreadPoolExecutor(3, 3, 15, TimeUnit.SECONDS, new LinkedBlockingQueue<>());

    Doh() {
        havuz.allowCoreThreadTimeOut(true);     // boştayken iş parçacığı kalmaz
    }

    void sor(long id, byte[] soru) {
        havuz.execute(() -> Motor.dohCevabi(id, coz(soru)));
    }

    /** Ağ değişti: önceki ağda cevap vermeyen sunucu yenisinde çalışabilir. */
    synchronized void sifirla() {
        for (int i = 0; i < kotu.length; i++) kotu[i] = 0;
    }

    private synchronized boolean atla(int i) {
        return kotu[i] > System.currentTimeMillis();
    }

    private synchronized void cezalandir(int i) {
        kotu[i] = System.currentTimeMillis() + CEZA_MS;
    }

    private byte[] coz(byte[] soru) {
        for (int i = 0; i < SUNUCULAR.length; i++) {
            if (atla(i)) continue;
            try {
                return iste(SUNUCULAR[i], soru);
            } catch (IOException | RuntimeException e) {
                cezalandir(i);
            }
        }
        return null;
    }

    private static byte[] iste(String sunucu, byte[] soru) throws IOException {
        HttpsURLConnection c = (HttpsURLConnection)
                new URL("https://" + sunucu + "/dns-query").openConnection(Proxy.NO_PROXY);
        c.setConnectTimeout(2500);
        c.setReadTimeout(2500);
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setFixedLengthStreamingMode(soru.length);
        c.setRequestProperty("Content-Type", "application/dns-message");
        c.setRequestProperty("Accept", "application/dns-message");
        try (OutputStream o = c.getOutputStream()) {
            o.write(soru);
        }
        if (c.getResponseCode() != 200) throw new IOException("HTTP " + c.getResponseCode());
        // Sonuna kadar okunan bağlantı havuza döner.
        try (InputStream in = c.getInputStream()) {
            ByteArrayOutputStream b = new ByteArrayOutputStream(512);
            byte[] t = new byte[2048];
            for (int n; (n = in.read(t)) > 0; ) {
                b.write(t, 0, n);
                if (b.size() > 65535) throw new IOException("cevap çok büyük");
            }
            return b.toByteArray();
        }
    }
}
