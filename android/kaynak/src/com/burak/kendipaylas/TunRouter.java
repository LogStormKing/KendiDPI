package com.burak.kendipaylas;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Tam tünel: VPN (tun) arayüzünden gelen IPv4 TCP ve UDP paketlerini paylaşan telefondaki
 * proxy'ye SOCKS5 ile taşır (TCP: CONNECT, UDP: UDP ASSOCIATE). Böylece proxy ayarını
 * dinlemeyen uygulamalar, oyunlar ve UDP trafiği de paylaşan telefonun kendi
 * bağlantısından çıkar.
 *
 * TCP tarafında uygulamanın karşısındaki uç gibi davranır (el sıkışma, ACK, pencere,
 * yeniden gönderme). Android'e bağımlı değildir; masaüstünde test edilebilir.
 */
final class TunRouter {

    interface PacketWriter {
        void write(byte[] packet) throws IOException;
    }

    interface Protector {
        void protect(Socket s);

        void protect(DatagramSocket s);
    }

    interface Logger {
        void log(String msg);
    }

    static final int OUR_MSS = 1460;
    private static final long M32 = 0xFFFFFFFFL;
    private static final int MAX_TO_REMOTE = 512 * 1024;     // uygulama -> proxy kuyruğu
    private static final int MAX_PENDING = 512 * 1024;       // proxy -> uygulama tamponu
    private static final int BASE_RTO = 400;
    private static final long TCP_IDLE_MS = 10 * 60 * 1000;
    private static final long UDP_IDLE_MS = 60 * 1000;

    final AtomicLong bytesUp = new AtomicLong();             // uygulamalardan internete
    final AtomicLong bytesDown = new AtomicLong();           // internetten uygulamalara
    final AtomicLong tcpTotal = new AtomicLong();
    final AtomicLong tcpFailed = new AtomicLong();
    final AtomicLong udpPackets = new AtomicLong();
    volatile String lastError = "";
    volatile long lastProxyOk;                                // son başarılı proxy bağlantısı (ms)
    final AtomicInteger proxyFailStreak = new AtomicInteger();

    private final InetSocketAddress proxy;
    private final PacketWriter out;
    private final Protector protector;
    private final Logger logger;
    private final ConcurrentHashMap<Long, Tcp> tcp = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Integer, Udp> udp = new ConcurrentHashMap<>();
    private final ExecutorService pool;
    private final ScheduledExecutorService timer;
    private final Random rnd = new Random();
    private volatile boolean closed;
    private long lastLog;

    TunRouter(InetSocketAddress proxy, PacketWriter out, Protector protector, Logger logger) {
        this.proxy = proxy;
        this.out = out;
        this.protector = protector;
        this.logger = logger;
        ThreadFactory tf = new ThreadFactory() {
            private final AtomicInteger n = new AtomicInteger();

            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "tun-" + n.incrementAndGet());
                t.setDaemon(true);
                return t;
            }
        };
        pool = Executors.newCachedThreadPool(tf);
        timer = Executors.newSingleThreadScheduledExecutor(tf);
        timer.scheduleWithFixedDelay(new Runnable() {
            @Override
            public void run() {
                tick();
            }
        }, 100, 100, TimeUnit.MILLISECONDS);
    }

    int tcpCount() {
        return tcp.size();
    }

    int udpCount() {
        return udp.size();
    }

    /** tun'dan okunan bir paketi işler. */
    void handle(byte[] buf, int len) {
        if (closed) return;
        Packet p = Packet.parse(buf, len);
        if (p == null) return;                               // IPv6, ICMP, parçalı: düşür
        try {
            if (p.proto == Packet.PROTO_TCP) onTcp(p);
            else onUdp(p);
        } catch (Exception e) {
            note("Paket işleme hatası: " + e);
        }
    }

    void close() {
        closed = true;
        for (Tcp t : tcp.values()) t.close(false);
        for (Udp u : udp.values()) u.close();
        tcp.clear();
        udp.clear();
        timer.shutdownNow();
        pool.shutdownNow();
    }

    private void note(String msg) {
        lastError = msg;
        long now = System.currentTimeMillis();
        if (logger != null && now - lastLog > 3000) {        // günlüğü boğma
            lastLog = now;
            logger.log(msg);
        }
    }

    private void emit(byte[] pkt) {
        try {
            out.write(pkt);
        } catch (IOException e) {
            if (!closed) note("tun yazma hatası: " + e.getMessage());
        }
    }

    private Socket openProxySocket() throws IOException {
        Socket s = new Socket();
        protector.protect(s);
        s.setTcpNoDelay(true);
        s.setKeepAlive(true);
        try {
            s.connect(proxy, 8000);
        } catch (IOException e) {
            ProxyServer.closeQuietly(s);
            proxyFailStreak.incrementAndGet();
            throw new IOException("Paylaşan telefona ulaşılamıyor (" + proxy + "): " + e.getMessage());
        }
        proxyFailStreak.set(0);
        lastProxyOk = System.currentTimeMillis();
        return s;
    }

    private void tick() {
        long now = System.currentTimeMillis();
        for (Tcp t : tcp.values()) {
            synchronized (t) {
                t.onTimer(now);
            }
        }
        for (Udp u : udp.values()) {
            if (now - u.lastActivity > UDP_IDLE_MS || (u.failed && now - u.lastActivity > 5000)) u.close();
        }
    }

    // ==================================================================== TCP

    private static long key(Packet p) {
        return ((long) p.srcPort << 48) | ((p.dstIp & M32) << 16) | p.dstPort;
    }

    private void onTcp(Packet p) {
        long k = key(p);
        Tcp t = tcp.get(k);
        if (t == null) {
            if ((p.flags & Packet.SYN) != 0 && (p.flags & Packet.ACK) == 0) {
                t = new Tcp(k, p);
                tcp.put(k, t);
                tcpTotal.incrementAndGet();
                final Tcp ft = t;
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        ft.connect();
                    }
                });
            } else if ((p.flags & Packet.RST) == 0) {
                // Tanımadığımız bağlantı (ör. VPN yeniden başladı): uygulama bırakıp yeniden denesin.
                long ackNo = (p.seq + p.payloadLen + ((p.flags & (Packet.SYN | Packet.FIN)) != 0 ? 1 : 0)) & M32;
                emit(Packet.tcp(p.dstIp, p.dstPort, p.srcIp, p.srcPort,
                        (p.flags & Packet.ACK) != 0 ? p.ack : 0, ackNo, Packet.RST | Packet.ACK, 0, 0, null, 0, 0));
            }
            return;
        }
        synchronized (t) {
            t.onPacket(p);
        }
    }

    private static final int CONNECTING = 0, SYN_RCVD = 1, ESTABLISHED = 2, CLOSED = 9;
    private static final byte[] EOF = new byte[0];

    private final class Tcp {
        final long key;
        final int appIp, appPort, remIp, remPort;
        int state = CONNECTING;
        long rcvNxt;                     // uygulamadan beklenen sıradaki bayt
        final long isn;
        long sndUna, sndNxt;             // bizim gönderdiklerimiz
        int appWnd, mss;
        Socket sock;
        // proxy -> uygulama: gönderilmiş ama onaylanmamış + henüz gönderilmemiş baytlar
        byte[] pend = new byte[16 * 1024];
        int pStart, pLen;
        boolean remoteEof, finSent, finAcked, appFin;
        long lastSend, lastActivity;
        int rto = BASE_RTO, retries;
        int lastAdvWnd = 65535;
        final LinkedBlockingQueue<byte[]> toRemote = new LinkedBlockingQueue<>();
        final AtomicInteger queued = new AtomicInteger();

        Tcp(long key, Packet syn) {
            this.key = key;
            appIp = syn.srcIp;
            appPort = syn.srcPort;
            remIp = syn.dstIp;
            remPort = syn.dstPort;
            rcvNxt = (syn.seq + 1) & M32;
            isn = rnd.nextInt() & M32;
            sndUna = sndNxt = isn;
            appWnd = syn.window;
            mss = Math.max(256, Math.min(syn.mss, OUR_MSS));
            lastActivity = System.currentTimeMillis();
        }

        String name() {
            return Packet.ipStr(remIp) + ":" + remPort;
        }

        int window() {
            return Math.max(0, Math.min(65535, MAX_TO_REMOTE - queued.get()));
        }

        void sendRaw(long seq, int flags, byte[] data, int off, int len, int mssOpt) {
            lastAdvWnd = window();
            emit(Packet.tcp(remIp, remPort, appIp, appPort, seq, rcvNxt, flags, lastAdvWnd, mssOpt,
                    data, off, len));
        }

        void sendAck() {
            sendRaw(sndNxt, Packet.ACK, null, 0, 0, 0);
        }

        // ---- proxy bağlantısı (havuz iş parçacığında)
        void connect() {
            Socket s = null;
            try {
                s = openProxySocket();
                s.setSoTimeout(15000);
                Socks5.connect(s, Packet.ipToBytes(remIp), remPort);
                s.setSoTimeout(0);
            } catch (IOException e) {
                ProxyServer.closeQuietly(s);
                tcpFailed.incrementAndGet();
                note("TCP " + name() + ": " + e.getMessage());
                synchronized (this) {
                    if (state != CLOSED) {
                        emit(Packet.tcp(remIp, remPort, appIp, appPort, 0, rcvNxt, Packet.RST | Packet.ACK,
                                0, 0, null, 0, 0));
                        close(false);
                    }
                }
                return;
            }
            final Socket fs = s;
            synchronized (this) {
                if (state == CLOSED) {
                    ProxyServer.closeQuietly(s);
                    return;
                }
                sock = s;
                state = SYN_RCVD;
                sendSynAck();
            }
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    writerLoop(fs);
                }
            });
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    readerLoop(fs);
                }
            });
        }

        void sendSynAck() {
            sendRaw(isn, Packet.SYN | Packet.ACK, null, 0, 0, OUR_MSS);
            sndNxt = (isn + 1) & M32;
            lastSend = System.currentTimeMillis();
        }

        // ---- uygulamadan gelen paket (kilit altında)
        void onPacket(Packet p) {
            lastActivity = System.currentTimeMillis();
            if ((p.flags & Packet.RST) != 0) {
                close(false);
                return;
            }
            if ((p.flags & Packet.SYN) != 0) {                // SYN tekrarı
                if (state == SYN_RCVD) sendSynAck();
                return;
            }
            if (state == CONNECTING || state == CLOSED) return;

            if ((p.flags & Packet.ACK) != 0) {
                if (state == SYN_RCVD) {
                    if (p.ack != ((isn + 1) & M32)) return;
                    state = ESTABLISHED;
                    sndUna = sndNxt = (isn + 1) & M32;
                    rto = BASE_RTO;
                    retries = 0;
                }
                long acked = (p.ack - sndUna) & M32;
                long inflight = (sndNxt - sndUna) & M32;
                if (acked > 0 && acked <= inflight) {
                    long data = acked;
                    if (finSent && p.ack == sndNxt) {
                        finAcked = true;
                        data--;
                    }
                    consume((int) Math.min(data, pLen));
                    sndUna = p.ack;
                    retries = 0;
                    rto = BASE_RTO;
                    lastSend = System.currentTimeMillis();
                    notifyAll();                              // okuyucu yer bekliyor olabilir
                }
                appWnd = p.window;
            }

            boolean needAck = false;
            if (p.payloadLen > 0) {
                needAck = true;
                if (p.seq == rcvNxt && !appFin) {
                    if (queued.get() + p.payloadLen <= MAX_TO_REMOTE) {
                        byte[] d = new byte[p.payloadLen];
                        System.arraycopy(p.buf, p.payloadOff, d, 0, p.payloadLen);
                        queued.addAndGet(d.length);
                        toRemote.offer(d);
                        rcvNxt = (rcvNxt + d.length) & M32;
                        bytesUp.addAndGet(d.length);
                    }                                         // kuyruk doluysa: onaylama, tekrar gönderir
                }
            }
            if ((p.flags & Packet.FIN) != 0 && !appFin
                    && ((p.seq + p.payloadLen) & M32) == rcvNxt) {
                appFin = true;
                rcvNxt = (rcvNxt + 1) & M32;
                toRemote.offer(EOF);
                needAck = true;
            }
            if (needAck) sendAck();
            trySend();
            if (appFin && finAcked) close(false);
        }

        // ---- proxy -> uygulama gönderimi (kilit altında)
        void trySend() {
            if (state != ESTABLISHED || finSent) return;
            long inflight = (sndNxt - sndUna) & M32;
            int offset = (int) inflight;
            boolean sent = false;
            while (offset < pLen) {
                int room = appWnd - offset;
                if (room <= 0) break;
                int n = Math.min(mss, Math.min(room, pLen - offset));
                sendRaw(sndNxt, Packet.ACK | Packet.PSH, pend, pStart + offset, n, 0);
                sndNxt = (sndNxt + n) & M32;
                offset += n;
                sent = true;
            }
            if (remoteEof && offset == pLen) {
                sendRaw(sndNxt, Packet.FIN | Packet.ACK, null, 0, 0, 0);
                sndNxt = (sndNxt + 1) & M32;
                finSent = true;
                sent = true;
            }
            if (sent && inflight == 0) lastSend = System.currentTimeMillis();
        }

        void onTimer(long now) {
            if (state == CLOSED) return;
            if (now - lastActivity > TCP_IDLE_MS) {
                reset();
                return;
            }
            if (state == SYN_RCVD && now - lastSend > rto) {
                if (++retries > 6) {
                    reset();
                    return;
                }
                rto = Math.min(rto * 2, 8000);
                sendSynAck();
                return;
            }
            if (state != ESTABLISHED) return;
            long inflight = (sndNxt - sndUna) & M32;
            if (inflight > 0 && now - lastSend > rto) {
                if (++retries > 12) {
                    reset();
                    return;
                }
                // geri dön ve onaylanmamış her şeyi yeniden gönder
                sndNxt = sndUna;
                finSent = false;
                rto = Math.min(rto * 2, 8000);
                lastSend = now;
                trySend();
            } else if (inflight == 0 && appWnd == 0 && pLen > 0 && now - lastSend > 1000) {
                // sıfır pencere: eski sıra numarasıyla boş ACK -> uygulama güncel pencereyi bildirir
                sendRaw((sndNxt - 1) & M32, Packet.ACK, null, 0, 0, 0);
                lastSend = now;
            }
        }

        // ---- tampon
        void append(byte[] b, int n) {
            if (pStart + pLen + n > pend.length) {
                if (pLen + n > pend.length) {
                    byte[] nb = new byte[Math.max(pend.length * 2, pLen + n)];
                    System.arraycopy(pend, pStart, nb, 0, pLen);
                    pend = nb;
                } else {
                    System.arraycopy(pend, pStart, pend, 0, pLen);
                }
                pStart = 0;
            }
            System.arraycopy(b, 0, pend, pStart + pLen, n);
            pLen += n;
        }

        void consume(int n) {
            pStart += n;
            pLen -= n;
            if (pLen == 0) pStart = 0;
        }

        // ---- iş parçacıkları
        void writerLoop(Socket s) {
            try {
                OutputStream o = s.getOutputStream();
                while (true) {
                    byte[] d = toRemote.take();
                    if (d == EOF) {
                        s.shutdownOutput();
                        return;
                    }
                    o.write(d);
                    int q = queued.addAndGet(-d.length);
                    synchronized (this) {
                        if (state == CLOSED) return;
                        // pencere epey açıldıysa uygulamaya haber ver
                        if (lastAdvWnd < 16384 && window() >= 32768) sendAck();
                    }
                    if (q < 0) queued.set(0);
                }
            } catch (InterruptedException ignored) {
            } catch (IOException e) {
                synchronized (this) {
                    if (state != CLOSED) reset();
                }
            }
        }

        void readerLoop(Socket s) {
            byte[] b = new byte[16 * 1024];
            try {
                InputStream in = s.getInputStream();
                while (true) {
                    int n = in.read(b);
                    synchronized (this) {
                        if (state == CLOSED) return;
                        if (n < 0) {
                            remoteEof = true;
                            trySend();
                            return;
                        }
                        while (pLen + n > MAX_PENDING && state != CLOSED) wait(1000);
                        if (state == CLOSED) return;
                        append(b, n);
                        bytesDown.addAndGet(n);
                        trySend();
                    }
                }
            } catch (InterruptedException ignored) {
            } catch (IOException e) {
                synchronized (this) {
                    if (state != CLOSED) reset();
                }
            }
        }

        void reset() {
            if (state == SYN_RCVD || state == ESTABLISHED) {
                emit(Packet.tcp(remIp, remPort, appIp, appPort, sndNxt, rcvNxt, Packet.RST | Packet.ACK,
                        0, 0, null, 0, 0));
            }
            close(false);
        }

        void close(boolean ignored) {
            if (state == CLOSED) return;
            state = CLOSED;
            tcp.remove(key, this);
            ProxyServer.closeQuietly(sock);
            toRemote.clear();
            toRemote.offer(EOF);
            synchronized (this) {
                notifyAll();
            }
        }
    }

    // ==================================================================== UDP

    private void onUdp(Packet p) {
        udpPackets.incrementAndGet();
        Udp u = udp.get(p.srcPort);
        if (u == null) {
            u = new Udp(p.srcIp, p.srcPort);
            Udp prev = udp.putIfAbsent(p.srcPort, u);
            if (prev != null) {
                u = prev;
            } else {
                final Udp fu = u;
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        fu.open();
                    }
                });
            }
        }
        u.send(p.dstIp, p.dstPort, p.buf, p.payloadOff, p.payloadLen);
    }

    private final class Udp {
        final int appIp, appPort;
        volatile long lastActivity = System.currentTimeMillis();
        volatile boolean ready, failed, done;
        Socket control;
        DatagramSocket ds;
        InetSocketAddress relay;
        final List<byte[]> waiting = new ArrayList<>();

        Udp(int appIp, int appPort) {
            this.appIp = appIp;
            this.appPort = appPort;
        }

        void send(int dstIp, int dstPort, byte[] b, int off, int len) {
            lastActivity = System.currentTimeMillis();
            byte[] w = Socks5.wrapUdp(dstIp, dstPort, b, off, len);
            synchronized (this) {
                if (failed || done) return;
                if (!ready) {
                    if (waiting.size() < 64) waiting.add(w);
                    return;
                }
            }
            transmit(w);
            bytesUp.addAndGet(len);
        }

        void transmit(byte[] w) {
            try {
                ds.send(new DatagramPacket(w, w.length, relay));
            } catch (IOException e) {
                note("UDP gönderilemedi: " + e.getMessage());
            }
        }

        void open() {
            try {
                control = openProxySocket();
                control.setSoTimeout(10000);
                relay = Socks5.udpAssociate(control);
                control.setSoTimeout(0);
                ds = new DatagramSocket();
                protector.protect(ds);
                ds.setSoTimeout(1000);
            } catch (IOException e) {
                note("UDP: " + e.getMessage());
                synchronized (this) {
                    failed = true;
                    waiting.clear();
                }
                ProxyServer.closeQuietly(control);
                if (ds != null) ds.close();
                return;
            }
            List<byte[]> flush;
            synchronized (this) {
                if (done) {
                    ProxyServer.closeQuietly(control);
                    ds.close();
                    return;
                }
                ready = true;
                flush = new ArrayList<>(waiting);
                waiting.clear();
            }
            for (byte[] w : flush) {
                transmit(w);
                bytesUp.addAndGet(w.length - 10);
            }
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    watchControl();
                }
            });
            receiveLoop();
        }

        /** Proxy kontrol bağlantısını kapatırsa akış biter. */
        void watchControl() {
            try {
                InputStream in = control.getInputStream();
                while (in.read() >= 0) {
                    // SOCKS5'te kontrol bağlantısından veri gelmez
                }
            } catch (IOException ignored) {
            }
            close();
        }

        void receiveLoop() {
            byte[] b = new byte[65535];
            DatagramPacket dp = new DatagramPacket(b, b.length);
            while (!done) {
                try {
                    dp.setLength(b.length);
                    ds.receive(dp);
                } catch (SocketTimeoutException e) {
                    continue;
                } catch (IOException e) {
                    break;
                }
                int[] h = Socks5.unwrapUdp(b, dp.getLength());
                if (h == null) continue;
                int n = dp.getLength() - h[2];
                lastActivity = System.currentTimeMillis();
                bytesDown.addAndGet(n);
                emit(Packet.udp(h[0], h[1], appIp, appPort, b, h[2], n));
            }
            close();
        }

        void close() {
            synchronized (this) {
                if (done) return;
                done = true;
            }
            udp.remove(appPort, this);
            ProxyServer.closeQuietly(control);
            if (ds != null) ds.close();
        }
    }
}
