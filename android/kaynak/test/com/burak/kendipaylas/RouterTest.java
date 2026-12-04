package com.burak.kendipaylas;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Masaüstü uçtan uca test: sahte "uygulama" tun'a ham IPv4 paketleri yazar, TunRouter bunları
 * gerçek ProxyServer'a (SOCKS5) taşır, proxy de yerel test sunucularına bağlanır.
 *
 * Derle ve çalıştır: test_calistir.bat (ya da build betiğindeki adımlar)
 */
public class RouterTest {

    static final int APP_IP = Packet.ipFromBytes(new byte[]{10, 111, (byte) 222, 2});
    static final int LO = Packet.ipFromBytes(new byte[]{127, 0, 0, 1});
    static final long M32 = 0xFFFFFFFFL;

    // tun'dan "uygulamaya" giden paketler, uygulama portuna göre ayrılır
    static final ConcurrentHashMap<Integer, LinkedBlockingQueue<byte[]>> inbox = new ConcurrentHashMap<>();
    static final AtomicInteger badChecksums = new AtomicInteger();
    static TunRouter router;
    static int failures;

    static LinkedBlockingQueue<byte[]> box(int port) {
        LinkedBlockingQueue<byte[]> q = inbox.get(port);
        if (q == null) {
            inbox.putIfAbsent(port, new LinkedBlockingQueue<byte[]>());
            q = inbox.get(port);
        }
        return q;
    }

    public static void main(String[] args) throws Exception {
        ProxyServer.allowLoopbackTargets = true;
        ProxyServer proxy = new ProxyServer(freePort(), null);
        proxy.start();

        int httpPort = startHttpServer();
        int echoPort = startUdpEcho();

        router = new TunRouter(new InetSocketAddress("127.0.0.1", proxy.getPort()),
                new TunRouter.PacketWriter() {
                    @Override
                    public void write(byte[] pkt) {
                        if (!Packet.checksumsOk(pkt, pkt.length)) badChecksums.incrementAndGet();
                        Packet p = Packet.parse(pkt, pkt.length);
                        if (p != null) box(p.dstPort).offer(pkt);
                    }
                },
                new TunRouter.Protector() {
                    @Override
                    public void protect(Socket s) {
                    }

                    @Override
                    public void protect(DatagramSocket s) {
                    }
                }, null);

        test("Paket: oluştur / ayrıştır / sağlama toplamı", new Check() {
            public void run() throws Exception {
                byte[] d = "merhaba".getBytes("UTF-8");
                byte[] b = Packet.tcp(APP_IP, 40000, LO, 80, 123456789L, 42, Packet.SYN | Packet.ACK, 65535, 1460, d, 0, d.length);
                Packet p = Packet.parse(b, b.length);
                expect(p != null && p.seq == 123456789L && p.ack == 42 && p.mss == 1460, "alanlar");
                expect(p.payloadLen == d.length && Packet.checksumsOk(b, b.length), "yük / checksum");
                byte[] u = Packet.udp(APP_IP, 5353, LO, 53, d, 0, d.length);
                expect(Packet.checksumsOk(u, u.length) && Packet.parse(u, u.length).payloadLen == d.length, "udp");
            }
        });

        test("TCP: 2 MB indirme, kayıp segment yeniden gönderilir", new Check() {
            public void run() throws Exception {
                byte[] got = tcpFetch(41001, httpPort, "GET /buyuk", true, 65535);
                expect(Arrays.equals(got, bigBody()), "içerik aynı olmalı (" + got.length + " bayt geldi)");
            }
        });

        test("TCP: küçük pencere (4 KB) ile akış kontrolü", new Check() {
            public void run() throws Exception {
                byte[] got = tcpFetch(41002, httpPort, "GET /buyuk", false, 4096);
                expect(Arrays.equals(got, bigBody()), "içerik aynı olmalı");
            }
        });

        test("TCP: 8 paralel bağlantı", new Check() {
            public void run() throws Exception {
                final CountDownLatch done = new CountDownLatch(8);
                final AtomicInteger ok = new AtomicInteger();
                for (int i = 0; i < 8; i++) {
                    final int port = 42000 + i;
                    new Thread(new Runnable() {
                        public void run() {
                            try {
                                byte[] got = tcpFetch(port, httpPort, "GET /kucuk", false, 65535);
                                if (new String(got, "UTF-8").equals("merhaba dunya")) ok.incrementAndGet();
                            } catch (Exception e) {
                                System.out.println("    paralel hata: " + e);
                            }
                            done.countDown();
                        }
                    }).start();
                }
                expect(done.await(30, TimeUnit.SECONDS), "zaman aşımı");
                expect(ok.get() == 8, ok.get() + "/8 başarılı");
            }
        });

        test("TCP: uygulama veri yükler (1 MB yukarı)", new Check() {
            public void run() throws Exception {
                byte[] up = new byte[1024 * 1024];
                new Random(7).nextBytes(up);
                byte[] got = tcpUpload(43001, httpPort, up);
                expect(new String(got, "UTF-8").equals("alindi " + up.length), "yanıt: " + new String(got, "UTF-8"));
            }
        });

        test("TCP: kapalı hedef -> RST", new Check() {
            public void run() throws Exception {
                int closedPort = freePort();
                send(Packet.tcp(APP_IP, 44001, LO, closedPort, 5000, 0, Packet.SYN, 65535, 1460, null, 0, 0));
                Packet p = next(44001, 15000);
                expect(p != null && (p.flags & Packet.RST) != 0, "RST beklenirdi");
            }
        });

        test("TCP: tanınmayan bağlantıya RST", new Check() {
            public void run() throws Exception {
                send(Packet.tcp(APP_IP, 44002, LO, httpPort, 7000, 99, Packet.ACK, 65535, 0, null, 0, 0));
                Packet p = next(44002, 3000);
                expect(p != null && (p.flags & Packet.RST) != 0 && p.seq == 99, "RST seq=99 beklenirdi");
            }
        });

        test("UDP: yankı sunucusu (UDP ASSOCIATE üzerinden)", new Check() {
            public void run() throws Exception {
                for (int i = 0; i < 3; i++) {
                    byte[] d = ("selam " + i).getBytes("UTF-8");
                    send(Packet.udp(APP_IP, 45001, LO, echoPort, d, 0, d.length));
                    Packet p = next(45001, 10000);
                    expect(p != null && p.proto == Packet.PROTO_UDP, "UDP yanıtı gelmedi (" + i + ")");
                    String back = new String(p.buf, p.payloadOff, p.payloadLen, "UTF-8");
                    expect(back.equals("selam " + i) && p.srcIp == LO && p.srcPort == echoPort, "yanıt: " + back);
                }
                expect(router.udpCount() == 1, "tek UDP akışı olmalı: " + router.udpCount());
            }
        });

        test("Sağlama toplamları", new Check() {
            public void run() {
                expect(badChecksums.get() == 0, badChecksums.get() + " bozuk paket");
            }
        });

        test("Proxy yokken: RST ve hata mesajı", new Check() {
            public void run() throws Exception {
                final LinkedBlockingQueue<byte[]> q = new LinkedBlockingQueue<>();
                TunRouter dead = new TunRouter(new InetSocketAddress("127.0.0.1", freePort()),
                        new TunRouter.PacketWriter() {
                            public void write(byte[] pkt) {
                                q.offer(pkt);
                            }
                        }, new TunRouter.Protector() {
                    public void protect(Socket s) {
                    }

                    public void protect(DatagramSocket s) {
                    }
                }, null);
                byte[] syn = Packet.tcp(APP_IP, 46001, LO, httpPort, 1, 0, Packet.SYN, 65535, 1460, null, 0, 0);
                dead.handle(syn, syn.length);
                byte[] r = q.poll(10, TimeUnit.SECONDS);
                Packet p = r == null ? null : Packet.parse(r, r.length);
                expect(p != null && (p.flags & Packet.RST) != 0, "RST beklenirdi");
                expect(dead.proxyFailStreak.get() >= 1 && dead.lastError.contains("ulaşılamıyor"), dead.lastError);
                dead.close();
            }
        });

        System.out.println();
        System.out.println("Trafik: yukarı " + ProxyServer.formatBytes(router.bytesUp.get())
                + ", aşağı " + ProxyServer.formatBytes(router.bytesDown.get())
                + ", TCP toplam " + router.tcpTotal.get() + ", UDP oturumu " + proxy.udpAssociations.get());
        router.close();
        proxy.stop();
        System.out.println(failures == 0 ? "TÜM TESTLER GEÇTİ" : failures + " TEST BAŞARISIZ");
        System.exit(failures == 0 ? 0 : 1);
    }

    // ------------------------------------------------------------------ sahte uygulama TCP'si

    /** Basit TCP istemcisi: bağlan, istek gönder, yanıtın tamamını oku, kapat. */
    static byte[] tcpFetch(int myPort, int dstPort, String req, boolean dropOnce, int wnd) throws Exception {
        long iss = 100000L * myPort & M32;
        send(Packet.tcp(APP_IP, myPort, LO, dstPort, iss, 0, Packet.SYN, wnd, 1460, null, 0, 0));
        Packet sa = next(myPort, 15000);
        expect(sa != null && sa.flags == (Packet.SYN | Packet.ACK) && sa.ack == ((iss + 1) & M32), "SYN-ACK");
        expect(sa.mss == TunRouter.OUR_MSS, "MSS seçeneği");
        long rcv = (sa.seq + 1) & M32;
        long snd = (iss + 1) & M32;
        send(Packet.tcp(APP_IP, myPort, LO, dstPort, snd, rcv, Packet.ACK, wnd, 0, null, 0, 0));
        byte[] d = (req + "\n").getBytes("UTF-8");
        send(Packet.tcp(APP_IP, myPort, LO, dstPort, snd, rcv, Packet.ACK | Packet.PSH, wnd, 0, d, 0, d.length));
        snd = (snd + d.length) & M32;
        return readUntilFin(myPort, dstPort, snd, rcv, dropOnce, wnd);
    }

    static byte[] tcpUpload(int myPort, int dstPort, byte[] data) throws Exception {
        long iss = 777;
        send(Packet.tcp(APP_IP, myPort, LO, dstPort, iss, 0, Packet.SYN, 65535, 1460, null, 0, 0));
        Packet sa = next(myPort, 15000);
        expect(sa != null && (sa.flags & Packet.SYN) != 0, "SYN-ACK");
        long rcv = (sa.seq + 1) & M32;
        long snd = iss + 1;
        send(Packet.tcp(APP_IP, myPort, LO, dstPort, snd, rcv, Packet.ACK, 65535, 0, null, 0, 0));
        byte[] head = ("PUT " + data.length + "\n").getBytes("UTF-8");
        send(Packet.tcp(APP_IP, myPort, LO, dstPort, snd, rcv, Packet.ACK, 65535, 0, head, 0, head.length));
        snd += head.length;
        // veriyi gönder, router'ın ACK'ini ve penceresini bekleyerek
        long base = snd;
        int off = 0;
        long acked = snd;
        int wnd = 65535;
        long stallUntil = System.currentTimeMillis() + 30000;
        while (acked < base + data.length) {
            // gerçek TCP gibi: karşının penceresine uy
            while (off < data.length && (base + off) - acked < Math.min(60000, wnd)) {
                int n = Math.min(1460, data.length - off);
                send(Packet.tcp(APP_IP, myPort, LO, dstPort, (base + off) & M32, rcv, Packet.ACK, 65535, 0, data, off, n));
                off += n;
            }
            Packet p = next(myPort, 300);
            if (p == null) {                                 // zaman aşımı: onaylanmamıştan yeniden gönder
                expect(System.currentTimeMillis() < stallUntil, "yükleme ilerlemiyor (" + (acked - base) + " bayt)");
                off = (int) (acked - base);
                if (wnd == 0) wnd = 1460;                    // sıfır pencere yoklaması
                continue;
            }
            if ((p.flags & Packet.ACK) != 0) {
                long a = p.ack;
                if (a > acked) {
                    acked = a;
                    stallUntil = System.currentTimeMillis() + 30000;
                }
                wnd = p.window;
            }
            if (p.payloadLen > 0) {                          // erken yanıt gelirse
                expect(false, "yükleme bitmeden yanıt geldi");
            }
        }
        snd = (base + data.length) & M32;
        return readUntilFin(myPort, dstPort, snd, rcv, false, 65535);
    }

    static byte[] readUntilFin(int myPort, int dstPort, long snd, long rcv, boolean dropOnce, int wnd) throws Exception {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        boolean dropped = !dropOnce;
        long deadline = System.currentTimeMillis() + 60000;
        while (System.currentTimeMillis() < deadline) {
            Packet p = next(myPort, 15000);
            expect(p != null, "veri beklerken zaman aşımı (" + body.size() + " bayt)");
            expect((p.flags & Packet.RST) == 0, "beklenmedik RST");
            if (p.payloadLen > 0) {
                if (!dropped && body.size() > 100000) {      // bir segmenti "kaybet"
                    dropped = true;
                    continue;
                }
                if (p.seq == rcv) {
                    body.write(p.buf, p.payloadOff, p.payloadLen);
                    rcv = (rcv + p.payloadLen) & M32;
                }
                send(Packet.tcp(APP_IP, myPort, LO, dstPort, snd, rcv, Packet.ACK, wnd, 0, null, 0, 0));
            }
            if ((p.flags & Packet.FIN) != 0 && ((p.seq + p.payloadLen) & M32) == rcv) {
                rcv = (rcv + 1) & M32;
                send(Packet.tcp(APP_IP, myPort, LO, dstPort, snd, rcv, Packet.FIN | Packet.ACK, wnd, 0, null, 0, 0));
                Packet last = next(myPort, 5000);            // FIN'imizin ACK'i
                expect(last != null && (last.flags & Packet.ACK) != 0, "son ACK");
                return body.toByteArray();
            }
        }
        throw new AssertionError("FIN gelmedi");
    }

    static void send(byte[] pkt) {
        router.handle(pkt, pkt.length);
    }

    static Packet next(int port, long ms) throws InterruptedException {
        byte[] b = box(port).poll(ms, TimeUnit.MILLISECONDS);
        return b == null ? null : Packet.parse(b, b.length);
    }

    // ------------------------------------------------------------------ test sunucuları

    static byte[] big;

    static synchronized byte[] bigBody() {
        if (big == null) {
            big = new byte[2 * 1024 * 1024];
            new Random(42).nextBytes(big);
        }
        return big;
    }

    static int startHttpServer() throws Exception {
        final ServerSocket ss = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(new Runnable() {
            public void run() {
                while (true) {
                    try {
                        final Socket c = ss.accept();
                        new Thread(new Runnable() {
                            public void run() {
                                serve(c);
                            }
                        }).start();
                    } catch (Exception e) {
                        return;
                    }
                }
            }
        });
        t.setDaemon(true);
        t.start();
        return ss.getLocalPort();
    }

    static void serve(Socket c) {
        try {
            InputStream in = c.getInputStream();
            OutputStream out = c.getOutputStream();
            StringBuilder line = new StringBuilder();
            int ch;
            while ((ch = in.read()) >= 0 && ch != '\n') line.append((char) ch);
            String l = line.toString();
            if (l.equals("GET /buyuk")) {
                out.write(bigBody());
            } else if (l.startsWith("PUT ")) {
                int n = Integer.parseInt(l.substring(4).trim());
                byte[] b = new byte[n];
                new java.io.DataInputStream(in).readFully(b);
                byte[] exp = new byte[n];
                new Random(7).nextBytes(exp);
                out.write((Arrays.equals(b, exp) ? "alindi " + n : "BOZUK").getBytes("UTF-8"));
            } else {
                out.write("merhaba dunya".getBytes("UTF-8"));
            }
            out.flush();
            c.close();
        } catch (Exception ignored) {
        }
    }

    static int startUdpEcho() throws Exception {
        final DatagramSocket ds = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(new Runnable() {
            public void run() {
                byte[] b = new byte[2048];
                while (true) {
                    try {
                        DatagramPacket p = new DatagramPacket(b, b.length);
                        ds.receive(p);
                        ds.send(new DatagramPacket(b, p.getLength(), p.getSocketAddress()));
                    } catch (Exception e) {
                        return;
                    }
                }
            }
        });
        t.setDaemon(true);
        t.start();
        return ds.getLocalPort();
    }

    static int freePort() throws Exception {
        ServerSocket s = new ServerSocket(0);
        int p = s.getLocalPort();
        s.close();
        return p;
    }

    // ------------------------------------------------------------------ mini test çatısı

    interface Check {
        void run() throws Exception;
    }

    static void expect(boolean ok, String msg) {
        if (!ok) throw new AssertionError(msg);
    }

    static void test(String name, Check c) {
        long t0 = System.currentTimeMillis();
        try {
            c.run();
            System.out.println("[ OK ] " + name + "  (" + (System.currentTimeMillis() - t0) + " ms)");
        } catch (Throwable e) {
            failures++;
            System.out.println("[HATA] " + name + ": " + e);
        }
    }
}
