package com.burak.kendipaylas;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;

public class MainActivity extends Activity {

    private static final int REQ_VPN = 42;
    private static final int REQ_NOTIF = 43;

    private static final int BG = Color.parseColor("#101418");
    private static final int CARD = Color.parseColor("#1B2128");
    private static final int ACCENT = Color.parseColor("#1E88E5");
    private static final int GOOD = Color.parseColor("#43A047");
    private static final int BAD = Color.parseColor("#E53935");
    private static final int TEXT = Color.parseColor("#E8EAED");
    private static final int MUTED = Color.parseColor("#9AA0A6");

    private final Handler handler = new Handler(Looper.getMainLooper());

    private TextView serverStatus, serverAddr, serverStats, batteryHint;
    private Button serverBtn, batteryBtn;
    private EditText serverPort;

    private TextView clientStatus, clientStats, testResult;
    private Button testBtn;
    private volatile boolean testing;
    private EditText clientHost, clientPort;
    private Button clientBtn;

    private TextView logView;

    private final Runnable refresher = new Runnable() {
        @Override
        public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        setContentView(buildUi());
        SharedPreferences p = ClientVpnService.prefs(this);
        serverPort.setText(String.valueOf(p.getInt("sport", ProxyService.DEFAULT_PORT)));
        clientPort.setText(String.valueOf(p.getInt("cport", ProxyService.DEFAULT_PORT)));
        String gw = NetUtil.wifiGateway(this);
        String saved = p.getString("host", "");
        // Wi-Fi ağ geçidi bulunduysa o daha günceldir (hotspot adresi değişebilir).
        clientHost.setText(gw != null ? gw : saved);
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.post(refresher);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(refresher);
    }

    // ------------------------------------------------------------------ arayüz

    private View buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG);
        scroll.setFitsSystemWindows(true);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int p = dp(16);
        root.setPadding(p, p, p, p);
        scroll.addView(root);

        TextView title = text("KendiPaylaş", 24, TEXT);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);
        root.addView(text("Telefonun internetini, aynı yerel ağdaki başka bir telefona proxy / VPN "
                + "tüneli üzerinden aktarır.", 13, MUTED));

        // --- Paylaşan telefon
        LinearLayout s = card(root, "1 · Paylaşan telefon (interneti veren)");
        s.addView(text("Önce telefonun kendi hotspot'unu aç, sonra burada başlat.", 13, MUTED));
        serverStatus = text("", 15, TEXT);
        serverStatus.setTypeface(Typeface.DEFAULT_BOLD);
        s.addView(serverStatus);
        LinearLayout portRow = row(s);
        portRow.addView(text("Port:", 14, TEXT));
        serverPort = edit(String.valueOf(ProxyService.DEFAULT_PORT), InputType.TYPE_CLASS_NUMBER);
        portRow.addView(serverPort, new LinearLayout.LayoutParams(dp(110), -2));
        serverBtn = button("Başlat");
        serverBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                toggleServer();
            }
        });
        s.addView(serverBtn);
        serverAddr = text("", 14, TEXT);
        serverAddr.setTextIsSelectable(true);
        s.addView(serverAddr);
        serverStats = text("", 13, MUTED);
        s.addView(serverStats);
        batteryHint = text("", 13, MUTED);
        s.addView(batteryHint);
        batteryBtn = button("Pil kısıtlamasını kaldır");
        batteryBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                } catch (Exception e) {
                    toast("Ayar açılamadı");
                }
            }
        });
        s.addView(batteryBtn);

        // --- Bağlanan telefon
        LinearLayout c = card(root, "2 · Bağlanan telefon (interneti alan)");
        c.addView(text("Paylaşan telefonun hotspot'una bağlan. Adres genelde otomatik dolar.", 13, MUTED));
        clientStatus = text("", 15, TEXT);
        clientStatus.setTypeface(Typeface.DEFAULT_BOLD);
        c.addView(clientStatus);
        LinearLayout hostRow = row(c);
        hostRow.addView(text("Adres:", 14, TEXT));
        clientHost = edit("", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        clientHost.setHint("192.168.x.1");
        hostRow.addView(clientHost, new LinearLayout.LayoutParams(0, -2, 1f));
        LinearLayout cportRow = row(c);
        cportRow.addView(text("Port:", 14, TEXT));
        clientPort = edit(String.valueOf(ProxyService.DEFAULT_PORT), InputType.TYPE_CLASS_NUMBER);
        cportRow.addView(clientPort, new LinearLayout.LayoutParams(dp(110), -2));
        Button detect = button("Adresi bul");
        detect.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String gw = NetUtil.wifiGateway(MainActivity.this);
                if (gw != null) clientHost.setText(gw);
                else toast("Wi-Fi ağ geçidi bulunamadı. Hotspot'a bağlı mısın?");
            }
        });
        c.addView(detect);
        clientBtn = button("VPN modunda bağlan");
        clientBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                toggleClient();
            }
        });
        c.addView(clientBtn);
        clientStats = text("", 13, MUTED);
        c.addView(clientStats);
        testBtn = button("Bağlantıyı test et");
        tint(testBtn, Color.parseColor("#37474F"));
        testBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runTest();
            }
        });
        c.addView(testBtn);
        testResult = text("", 13, MUTED);
        testResult.setTextIsSelectable(true);
        c.addView(testResult);
        c.addView(text("VPN modu (tam tünel): Bu telefondaki tüm uygulamaların TCP ve UDP trafiği "
                + "paylaşan telefona taşınır ve oradan çıkar. Tarayıcı, YouTube, Instagram yanında "
                + "oyunlar, Discord / WhatsApp aramaları gibi UDP kullananlar da çalışır. "
                + "Ping (ICMP) taşınmaz; IPv6 kapatılır (uygulamalar IPv4 kullanır).\n"
                + "İki telefonda da uygulamanın bu sürümü olmalı; paylaşan telefon eskiyse sadece TCP çalışır. "
                + "'Bağlantıyı test et' bunu kontrol eder.\n\n"
                + "Her zaman açık VPN: Ayarlar → Ağ → VPN → KendiPaylaş → Her zaman açık. "
                + "Son bağlandığın adres kullanılır.\n\n"
                + "Elle ayar (VPN'siz): Wi-Fi ayarları → hotspot ağı → Proxy: Manuel → "
                + "sunucu adı = yukarıdaki adres, port = 8080. Bu durumda proxy'ye uymayan "
                + "uygulamalar tünelden geçmez, doğrudan bağlanır.\n\n"
                + "Bu telefonda 'Özel DNS' açıksa VPN modunda kapat veya 'Otomatik' yap.", 13, MUTED));
        Button wifi = button("Wi-Fi ayarlarını aç");
        wifi.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    startActivity(new Intent(Settings.ACTION_WIFI_SETTINGS));
                } catch (Exception e) {
                    toast("Ayar açılamadı");
                }
            }
        });
        c.addView(wifi);

        // --- Günlük
        LinearLayout l = card(root, "Günlük");
        logView = text("", 11, MUTED);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextIsSelectable(true);
        l.addView(logView);

        return scroll;
    }

    private void refresh() {
        // Sunucu
        ProxyServer s = ProxyService.getServer();
        boolean on = s != null && s.isRunning();
        serverStatus.setText(on ? "● Paylaşım açık" : "○ Paylaşım kapalı");
        serverStatus.setTextColor(on ? GOOD : MUTED);
        serverBtn.setText(on ? "Durdur" : "Başlat");
        tint(serverBtn, on ? BAD : ACCENT);
        serverPort.setEnabled(!on);
        int port = on ? s.getPort() : parsePort(serverPort, ProxyService.DEFAULT_PORT);
        StringBuilder sb = new StringBuilder();
        List<String[]> addrs = NetUtil.localAddresses();
        if (addrs.isEmpty()) {
            sb.append("Yerel ağ adresi yok. Hotspot açık mı?");
        } else {
            sb.append("Diğer telefona girilecek adres:\n");
            for (String[] a : addrs) {
                sb.append("  ").append(a[1]).append(" : ").append(port)
                        .append("   (").append(a[0]).append(")\n");
            }
        }
        serverAddr.setText(sb.toString().trim());
        if (on) {
            serverStats.setText("Aktif bağlantı: " + s.activeConnections.get()
                    + "   ·   Cihaz: " + s.clientCount()
                    + "\nİndirilen (istemcilere): " + ProxyServer.formatBytes(s.bytesToClients.get())
                    + "\nGönderilen (istemcilerden): " + ProxyServer.formatBytes(s.bytesFromClients.get())
                    + "\nToplam bağlantı: " + s.totalConnections.get()
                    + "   ·   Başarısız: " + s.failedConnections.get()
                    + "\nUDP oturumu: " + s.activeUdp.get() + " aktif / " + s.udpAssociations.get() + " toplam");
        } else {
            serverStats.setText("");
        }
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        boolean ignoring = pm.isIgnoringBatteryOptimizations(getPackageName());
        batteryHint.setText(ignoring ? "Pil kısıtlaması kapalı ✓"
                : "Ekran kapanınca kopmaması için: Pil kısıtlamasını kaldır → Tüm uygulamalar → "
                + "KendiPaylaş → Kısıtlanmamış.");
        batteryBtn.setVisibility(ignoring ? View.GONE : View.VISIBLE);

        // İstemci
        boolean vpn = ClientVpnService.isRunning();
        clientStatus.setText(vpn ? "● Bağlı: " + ClientVpnService.getTarget() : "○ Bağlı değil");
        clientStatus.setTextColor(vpn ? GOOD : MUTED);
        clientBtn.setText(vpn ? "Bağlantıyı kes" : "VPN modunda bağlan");
        tint(clientBtn, vpn ? BAD : ACCENT);
        clientHost.setEnabled(!vpn);
        clientPort.setEnabled(!vpn);
        TunRouter r = ClientVpnService.getRouter();
        if (vpn && r != null) {
            long secs = (System.currentTimeMillis() - ClientVpnService.getStartedAt()) / 1000;
            StringBuilder cs = new StringBuilder();
            cs.append("İndirilen: ").append(ProxyServer.formatBytes(r.bytesDown.get()))
                    .append("   ·   Gönderilen: ").append(ProxyServer.formatBytes(r.bytesUp.get()))
                    .append("\nAçık bağlantı: TCP ").append(r.tcpCount())
                    .append(" · UDP ").append(r.udpCount())
                    .append("   ·   Süre: ").append(secs / 3600).append(" sa ")
                    .append(secs / 60 % 60).append(" dk")
                    .append("\nToplam TCP: ").append(r.tcpTotal.get())
                    .append("   ·   Başarısız: ").append(r.tcpFailed.get());
            if (r.proxyFailStreak.get() >= 3) {
                cs.append("\n⚠ Paylaşan telefona ulaşılamıyor. Paylaşım açık mı, aynı hotspot'a bağlı mısın?");
                clientStatus.setTextColor(BAD);
            }
            if (!r.lastError.isEmpty()) cs.append("\nSon hata: ").append(r.lastError);
            clientStats.setText(cs.toString());
        } else {
            clientStats.setText("");
        }

        logView.setText(AppLog.dump());
    }

    // ------------------------------------------------------------------ eylemler

    private void toggleServer() {
        if (ProxyService.isRunning()) {
            startService(new Intent(this, ProxyService.class).setAction(ProxyService.ACTION_STOP));
            handler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    refresh();
                }
            }, 300);
            return;
        }
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
            // izin sonucu ne olursa olsun servisi başlat
        }
        int port = parsePort(serverPort, -1);
        if (port < 1024 || port > 65535) {
            toast("Port 1024–65535 arasında olmalı");
            return;
        }
        ClientVpnService.prefs(this).edit().putInt("sport", port).apply();
        Intent i = new Intent(this, ProxyService.class).setAction(ProxyService.ACTION_START).putExtra("port", port);
        try {
            startForegroundService(i);
        } catch (Exception e) {
            AppLog.add("Servis başlatılamadı: " + e.getMessage());
        }
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                refresh();
            }
        }, 500);
    }

    private void toggleClient() {
        if (ClientVpnService.isRunning()) {
            startService(new Intent(this, ClientVpnService.class).setAction(ClientVpnService.ACTION_DISCONNECT));
            return;
        }
        if (Build.VERSION.SDK_INT < 29) {
            toast("VPN modu Android 10+ ister. Wi-Fi proxy ayarını elle yap.");
            return;
        }
        String host = clientHost.getText().toString().trim();
        if (!host.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            toast("Geçerli bir IPv4 adresi gir (ör. 192.168.43.1)");
            return;
        }
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, REQ_VPN);
        } else {
            onActivityResult(REQ_VPN, RESULT_OK, null);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_VPN) return;
        if (resultCode != RESULT_OK) {
            toast("VPN izni verilmedi");
            return;
        }
        String host = clientHost.getText().toString().trim();
        int port = parsePort(clientPort, ProxyService.DEFAULT_PORT);
        ClientVpnService.prefs(this).edit().putString("host", host).putInt("cport", port).apply();
        startService(new Intent(this, ClientVpnService.class)
                .setAction(ClientVpnService.ACTION_CONNECT)
                .putExtra("host", host)
                .putExtra("port", port));
    }

    // ------------------------------------------------------------------ bağlantı testi

    private void runTest() {
        if (testing) return;
        final String host = clientHost.getText().toString().trim();
        final int port = parsePort(clientPort, ProxyService.DEFAULT_PORT);
        if (!host.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            toast("Geçerli bir IPv4 adresi gir (ör. 192.168.43.1)");
            return;
        }
        testing = true;
        testBtn.setEnabled(false);
        testResult.setTextColor(MUTED);
        testResult.setText("Test ediliyor…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final StringBuilder out = new StringBuilder();
                final boolean ok = connectionTest(host, port, out);
                handler.post(new Runnable() {
                    @Override
                    public void run() {
                        testing = false;
                        testBtn.setEnabled(true);
                        testResult.setText(out.toString().trim());
                        testResult.setTextColor(ok ? GOOD : BAD);
                    }
                });
            }
        }, "baglanti-testi").start();
    }

    /** Paylaşan telefonu adım adım dener; sonuç satırlarını out'a yazar. */
    static boolean connectionTest(String host, int port, StringBuilder out) {
        InetSocketAddress proxy = new InetSocketAddress(host, port);
        // 1) Proxy'ye ulaşılıyor mu, sürümü ne?
        String version = null;
        long t0 = System.currentTimeMillis();
        Socket s = new Socket();
        try {
            s.connect(proxy, 5000);
            s.setSoTimeout(5000);
            long ms = System.currentTimeMillis() - t0;
            OutputStream o = s.getOutputStream();
            o.write("GET / HTTP/1.0\r\n\r\n".getBytes("ISO-8859-1"));
            o.flush();
            InputStream in = s.getInputStream();
            byte[] b = new byte[4096];
            StringBuilder page = new StringBuilder();
            int n;
            while ((n = in.read(b)) > 0 && page.length() < 8192) page.append(new String(b, 0, n, "ISO-8859-1"));
            int i = page.indexOf("Surum: ");
            if (i >= 0) {
                int e = i + 7;
                while (e < page.length() && Character.isDigit(page.charAt(e))) e++;
                version = page.substring(i + 7, e);
            }
            out.append("✓ Paylaşan telefona ulaşıldı (").append(ms).append(" ms)\n");
        } catch (Exception e) {
            out.append("✗ Paylaşan telefona ulaşılamadı: ").append(e.getMessage()).append("\n")
                    .append("  · Paylaşan telefonda KendiPaylaş'ta 'Başlat'a bastın mı?\n")
                    .append("  · Bu telefon o telefonun hotspot'una bağlı mı? Adres ve port doğru mu?");
            return false;
        } finally {
            ProxyServer.closeQuietly(s);
        }
        boolean udpSupported = version != null && Integer.parseInt(version) >= 2;
        if (version == null) {
            out.append("⚠ Paylaşan telefondaki uygulama eski sürüm: sadece TCP çalışır (oyunlar, aramalar çalışmaz). "
                    + "O telefona da bu sürümü kur.\n");
        } else {
            out.append("✓ Paylaşan telefonun sürümü: ").append(version).append("\n");
        }
        // 2) Proxy üzerinden internete TCP
        boolean tcpOk = false;
        String tcpErr = "yanıt gelmedi";
        byte[][] ips = {{1, 1, 1, 1}, {8, 8, 8, 8}};
        String[] hosts = {"one.one.one.one", "dns.google"};
        for (int k = 0; k < ips.length && !tcpOk; k++) {               // biri takılırsa diğerini dene
            s = new Socket();
            try {
                t0 = System.currentTimeMillis();
                s.connect(proxy, 5000);
                s.setSoTimeout(8000);
                Socks5.connect(s, ips[k], 80);
                OutputStream o = s.getOutputStream();
                o.write(("HEAD / HTTP/1.1\r\nHost: " + hosts[k] + "\r\nConnection: close\r\n\r\n").getBytes("ISO-8859-1"));
                o.flush();
                tcpOk = s.getInputStream().read() >= 0;
                if (tcpOk) {
                    out.append("✓ İnternet (TCP) çalışıyor (").append(System.currentTimeMillis() - t0).append(" ms)\n");
                }
            } catch (Exception e) {
                tcpErr = e.getMessage();
            } finally {
                ProxyServer.closeQuietly(s);
            }
        }
        if (!tcpOk) {
            out.append("✗ İnternet (TCP): ").append(tcpErr)
                    .append("\n  · Paylaşan telefonun mobil verisi açık mı?\n");
        }
        // 3) Proxy üzerinden UDP (DNS sorgusu)
        if (udpSupported) {
            Socket ctrl = new Socket();
            java.net.DatagramSocket ds = null;
            try {
                t0 = System.currentTimeMillis();
                ctrl.connect(proxy, 5000);
                ctrl.setSoTimeout(5000);
                InetSocketAddress relay = Socks5.udpAssociate(ctrl);
                ds = new java.net.DatagramSocket();
                ds.setSoTimeout(4000);
                byte[] q = dnsQuery("google.com");
                byte[] w = Socks5.wrapUdp(Packet.ipFromBytes(new byte[]{8, 8, 8, 8}), 53, q, 0, q.length);
                byte[] rb = new byte[1500];
                java.net.DatagramPacket dp = new java.net.DatagramPacket(rb, rb.length);
                boolean got = false;
                for (int attempt = 0; attempt < 2 && !got; attempt++) {
                    ds.send(new java.net.DatagramPacket(w, w.length, relay));
                    try {
                        ds.receive(dp);
                        got = Socks5.unwrapUdp(rb, dp.getLength()) != null;
                    } catch (java.net.SocketTimeoutException ignored) {
                    }
                }
                out.append(got ? "✓ UDP (oyun / arama trafiği) çalışıyor (" + (System.currentTimeMillis() - t0) + " ms)\n"
                        : "✗ UDP: yanıt gelmedi (DNS 8.8.8.8)\n");
                tcpOk = tcpOk && got;
            } catch (Exception e) {
                out.append("✗ UDP: ").append(e.getMessage()).append("\n");
                tcpOk = false;
            } finally {
                ProxyServer.closeQuietly(ctrl);
                if (ds != null) ds.close();
            }
        }
        if (tcpOk && udpSupported) out.append("\nHer şey hazır. 'VPN modunda bağlan' ile başla.");
        return tcpOk && udpSupported;
    }

    private static byte[] dnsQuery(String name) {
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        int id = (int) (System.nanoTime() & 0xFFFF);
        byte[] head = {(byte) (id >> 8), (byte) id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        b.write(head, 0, head.length);
        for (String part : name.split("\\.")) {
            b.write(part.length());
            for (char ch : part.toCharArray()) b.write(ch);
        }
        b.write(0);
        b.write(0);
        b.write(1);          // A
        b.write(0);
        b.write(1);          // IN
        return b.toByteArray();
    }

    // ------------------------------------------------------------------ yardımcılar

    private int parsePort(EditText e, int def) {
        try {
            return Integer.parseInt(e.getText().toString().trim());
        } catch (NumberFormatException ex) {
            return def;
        }
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private TextView text(String s, int sp, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        t.setPadding(0, dp(4), 0, dp(4));
        return t;
    }

    private EditText edit(String s, int type) {
        EditText e = new EditText(this);
        e.setText(s);
        e.setInputType(type);
        e.setSingleLine(true);
        e.setTextColor(TEXT);
        e.setHintTextColor(MUTED);
        return e;
    }

    private Button button(String s) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        tint(b, ACCENT);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(6);
        b.setLayoutParams(lp);
        return b;
    }

    private void tint(Button b, int color) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(10));
        b.setBackground(d);
    }

    private LinearLayout row(LinearLayout parent) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setGravity(Gravity.CENTER_VERTICAL);
        parent.addView(r);
        return r;
    }

    private LinearLayout card(LinearLayout parent, String title) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        int p = dp(14);
        c.setPadding(p, p, p, p);
        GradientDrawable d = new GradientDrawable();
        d.setColor(CARD);
        d.setCornerRadius(dp(14));
        c.setBackground(d);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(14);
        parent.addView(c, lp);
        TextView t = text(title, 17, TEXT);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        c.addView(t);
        return c;
    }
}
