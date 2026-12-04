package com.burak.kendipaylas;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.Charset;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Tek portta hem HTTP proxy (CONNECT + düz HTTP) hem SOCKS5 (CONNECT) sunan küçük proxy.
 * Hedef bağlantıları bu cihazın kendi soketlerinden açılır.
 *
 * Android'e bağımlı değildir; masaüstü Java ile de çalışır (test için).
 */
public class ProxyServer {

    public interface Logger {
        void log(String msg);
    }

    /** Durum sayfasında ve istemci testinde görünen protokol sürümü. */
    public static final String VERSION = "2";
    private static final Charset LATIN1 = Charset.forName("ISO-8859-1");
    private static final int CONNECT_TIMEOUT_MS = 15000;
    private static final int HEADER_TIMEOUT_MS = 30000;
    private static final int MAX_HEADER = 64 * 1024;
    private static final int BUF = 32 * 1024;

    public final AtomicLong bytesToClients = new AtomicLong();   // internetten gelen, istemcilere giden
    public final AtomicLong bytesFromClients = new AtomicLong(); // istemcilerden gelen, internete giden
    public final AtomicInteger activeConnections = new AtomicInteger();
    public final AtomicLong totalConnections = new AtomicLong();
    public final AtomicLong failedConnections = new AtomicLong();
    public final AtomicLong udpAssociations = new AtomicLong();     // toplam UDP oturumu
    public final AtomicInteger activeUdp = new AtomicInteger();
    /** Sadece masaüstü testleri için: 127.0.0.1 hedeflerine izin ver. */
    static volatile boolean allowLoopbackTargets = false;
    private final Set<String> seenClients = Collections.synchronizedSet(new HashSet<String>());

    private final int port;
    private final Logger logger;
    private volatile boolean running;
    private ServerSocket serverSocket;
    private ExecutorService pool;
    private final Set<Socket> openSockets = Collections.synchronizedSet(new HashSet<Socket>());

    public ProxyServer(int port, Logger logger) {
        this.port = port;
        this.logger = logger;
    }

    public int getPort() {
        return port;
    }

    public boolean isRunning() {
        return running;
    }

    public int clientCount() {
        return seenClients.size();
    }

    public synchronized void start() throws IOException {
        if (running) return;
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        ss.bind(new InetSocketAddress(port), 256);
        serverSocket = ss;
        pool = Executors.newCachedThreadPool();
        running = true;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                acceptLoop();
            }
        }, "proxy-accept");
        t.setDaemon(true);
        t.start();
        log("Proxy açıldı, port " + port);
    }

    public synchronized void stop() {
        if (!running) return;
        running = false;
        try {
            serverSocket.close();
        } catch (IOException ignored) {
        }
        synchronized (openSockets) {
            for (Socket s : openSockets) closeQuietly(s);
            openSockets.clear();
        }
        pool.shutdownNow();
        log("Proxy kapatıldı");
    }

    private void log(String s) {
        if (logger != null) logger.log(s);
    }

    private void acceptLoop() {
        while (running) {
            final Socket client;
            try {
                client = serverSocket.accept();
            } catch (IOException e) {
                if (running) log("accept hatası: " + e.getMessage());
                continue;
            }
            InetAddress from = client.getInetAddress();
            if (!isAllowedClient(from)) {
                log("Reddedildi (yerel ağ dışı): " + from.getHostAddress());
                closeQuietly(client);
                continue;
            }
            if (seenClients.add(from.getHostAddress())) {
                log("Yeni cihaz bağlandı: " + from.getHostAddress());
            }
            try {
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        handle(client);
                    }
                });
            } catch (Exception e) {
                closeQuietly(client);
            }
        }
    }

    /** Sadece hotspot / yerel ağdaki cihazlar. Operatör (CGNAT, 100.64/10) ya da internet tarafı reddedilir. */
    static boolean isAllowedClient(InetAddress a) {
        if (a.isLoopbackAddress() || a.isSiteLocalAddress() || a.isLinkLocalAddress()) return true;
        if (a instanceof Inet6Address) {
            byte[] b = a.getAddress();
            return (b[0] & 0xfe) == 0xfc; // fc00::/7 (ULA)
        }
        return false;
    }

    private void handle(Socket client) {
        activeConnections.incrementAndGet();
        totalConnections.incrementAndGet();
        openSockets.add(client);
        Socket remote = null;
        try {
            client.setTcpNoDelay(true);
            client.setKeepAlive(true);
            client.setSoTimeout(HEADER_TIMEOUT_MS);
            BufferedInputStream in = new BufferedInputStream(client.getInputStream(), BUF);
            in.mark(1);
            int first = in.read();
            if (first < 0) return;
            in.reset();
            if (first == 0x05) {
                remote = handleSocks5(client, in);
            } else {
                remote = handleHttp(client, in);
            }
            if (remote == null) return;
            openSockets.add(remote);
            client.setSoTimeout(0);
            relay(in, client, remote);
        } catch (Exception e) {
            // istemci kapattı vb. sessizce geç
        } finally {
            activeConnections.decrementAndGet();
            closeQuietly(client);
            closeQuietly(remote);
            openSockets.remove(client);
            if (remote != null) openSockets.remove(remote);
        }
    }

    // ------------------------------------------------------------------ SOCKS5

    private Socket handleSocks5(Socket client, InputStream rawIn) throws IOException {
        DataInputStream in = new DataInputStream(rawIn);
        OutputStream out = client.getOutputStream();
        int ver = in.readUnsignedByte();
        int nMethods = in.readUnsignedByte();
        byte[] methods = new byte[nMethods];
        in.readFully(methods);
        boolean noAuth = false;
        for (byte m : methods) if (m == 0x00) noAuth = true;
        if (ver != 5 || !noAuth) {
            out.write(new byte[]{0x05, (byte) 0xFF});
            out.flush();
            return null;
        }
        out.write(new byte[]{0x05, 0x00});
        out.flush();

        int v = in.readUnsignedByte();
        int cmd = in.readUnsignedByte();
        in.readUnsignedByte(); // RSV
        int atyp = in.readUnsignedByte();
        String host;
        if (atyp == 0x01) {
            byte[] a = new byte[4];
            in.readFully(a);
            host = InetAddress.getByAddress(a).getHostAddress();
        } else if (atyp == 0x03) {
            int len = in.readUnsignedByte();
            byte[] a = new byte[len];
            in.readFully(a);
            host = new String(a, LATIN1);
        } else if (atyp == 0x04) {
            byte[] a = new byte[16];
            in.readFully(a);
            host = InetAddress.getByAddress(a).getHostAddress();
        } else {
            socksReply(out, 0x08);
            return null;
        }
        int port = in.readUnsignedShort();
        if (v == 5 && cmd == 0x03) {
            handleUdpAssociate(client, rawIn);
            return null;
        }
        if (v != 5 || cmd != 0x01) {
            // CONNECT (TCP) ve UDP ASSOCIATE destekleniyor; BIND yok.
            socksReply(out, 0x07);
            return null;
        }
        Socket remote;
        try {
            remote = connectRemote(host, port);
        } catch (BlockedTargetException e) {
            socksReply(out, 0x02);
            return null;
        } catch (IOException e) {
            failedConnections.incrementAndGet();
            socksReply(out, 0x05);
            return null;
        }
        socksReply(out, 0x00);
        return remote;
    }

    private static void socksReply(OutputStream out, int code) throws IOException {
        out.write(new byte[]{0x05, (byte) code, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
        out.flush();
    }

    /**
     * SOCKS5 UDP ASSOCIATE. Bu telefonda bir UDP soketi açılır; istemciden gelen datagramlar
     * (SOCKS5 UDP başlığıyla) hedefe bu telefonun kendi bağlantısından gönderilir, yanıtlar
     * başlık eklenerek istemciye döner. Kontrol (TCP) bağlantısı kapanınca biter.
     */
    private void handleUdpAssociate(Socket client, InputStream ctrlIn) throws IOException {
        final InetAddress clientAddr = client.getInetAddress();
        final DatagramSocket ds = new DatagramSocket(0);
        udpAssociations.incrementAndGet();
        activeUdp.incrementAndGet();
        try {
            InetAddress local = client.getLocalAddress();
            byte[] la = local.getAddress();
            OutputStream out = client.getOutputStream();
            byte[] rep;
            if (la.length == 4) {
                rep = new byte[]{5, 0, 0, 1, la[0], la[1], la[2], la[3],
                        (byte) (ds.getLocalPort() >> 8), (byte) ds.getLocalPort()};
            } else {
                rep = new byte[22];
                rep[0] = 5;
                rep[3] = 4;
                System.arraycopy(la, 0, rep, 4, 16);
                rep[20] = (byte) (ds.getLocalPort() >> 8);
                rep[21] = (byte) ds.getLocalPort();
            }
            out.write(rep);
            out.flush();

            final Set<InetSocketAddress> contacted = Collections.synchronizedSet(new HashSet<InetSocketAddress>());
            final InetSocketAddress[] clientUdp = new InetSocketAddress[1];
            Thread relayThread = new Thread(new Runnable() {
                @Override
                public void run() {
                    udpRelayLoop(ds, clientAddr, clientUdp, contacted);
                }
            }, "proxy-udp");
            relayThread.setDaemon(true);
            relayThread.start();

            client.setSoTimeout(0);
            try {
                while (ctrlIn.read() >= 0) {
                    // kontrol bağlantısında veri beklenmez; kapanmasını bekle
                }
            } catch (IOException ignored) {
            }
        } finally {
            ds.close();
            activeUdp.decrementAndGet();
        }
    }

    private void udpRelayLoop(DatagramSocket ds, InetAddress clientAddr, InetSocketAddress[] clientUdp,
                              Set<InetSocketAddress> contacted) {
        byte[] buf = new byte[65535];
        DatagramPacket dp = new DatagramPacket(buf, buf.length);
        while (!ds.isClosed()) {
            try {
                dp.setLength(buf.length);
                ds.receive(dp);
                InetSocketAddress from = (InetSocketAddress) dp.getSocketAddress();
                boolean fromClient = clientUdp[0] != null ? from.equals(clientUdp[0])
                        : from.getAddress().equals(clientAddr);
                if (fromClient) {
                    // istemci -> internet
                    clientUdp[0] = from;
                    int n = dp.getLength();
                    if (n < 10 || buf[2] != 0) continue;             // parçalı datagram desteklenmez
                    int atyp = buf[3] & 0xFF;
                    InetAddress dst;
                    int off;
                    if (atyp == 1) {
                        dst = InetAddress.getByAddress(java.util.Arrays.copyOfRange(buf, 4, 8));
                        off = 8;
                    } else if (atyp == 4) {
                        if (n < 22) continue;
                        dst = InetAddress.getByAddress(java.util.Arrays.copyOfRange(buf, 4, 20));
                        off = 20;
                    } else if (atyp == 3) {
                        int l = buf[4] & 0xFF;
                        if (n < 7 + l) continue;
                        dst = InetAddress.getByName(new String(buf, 5, l, LATIN1));
                        off = 5 + l;
                    } else {
                        continue;
                    }
                    int port = ((buf[off] & 0xFF) << 8) | (buf[off + 1] & 0xFF);
                    off += 2;
                    if (port == 0 || (!allowLoopbackTargets
                            && (dst.isLoopbackAddress() || dst.isAnyLocalAddress()))) continue;
                    InetSocketAddress target = new InetSocketAddress(dst, port);
                    contacted.add(target);
                    ds.send(new DatagramPacket(buf, off, n - off, target));
                    bytesFromClients.addAndGet(n - off);
                } else if (clientUdp[0] != null && contacted.contains(from)) {
                    // internet -> istemci (sadece daha önce yazdığımız adreslerden)
                    byte[] a = from.getAddress().getAddress();
                    int hl = a.length == 4 ? 10 : 22;
                    byte[] w = new byte[hl + dp.getLength()];
                    w[3] = (byte) (a.length == 4 ? 1 : 4);
                    System.arraycopy(a, 0, w, 4, a.length);
                    w[hl - 2] = (byte) (from.getPort() >> 8);
                    w[hl - 1] = (byte) from.getPort();
                    System.arraycopy(buf, 0, w, hl, dp.getLength());
                    ds.send(new DatagramPacket(w, w.length, clientUdp[0]));
                    bytesToClients.addAndGet(dp.getLength());
                }
            } catch (IOException e) {
                if (ds.isClosed()) return;
            }
        }
    }

    // ------------------------------------------------------------------ HTTP

    private Socket handleHttp(Socket client, InputStream in) throws IOException {
        byte[] headerBytes = readHeader(in);
        if (headerBytes == null) return null;
        String header = new String(headerBytes, LATIN1);
        int lineEnd = header.indexOf("\r\n");
        if (lineEnd < 0) return null;
        String requestLine = header.substring(0, lineEnd);
        String[] parts = requestLine.split(" ");
        if (parts.length < 3) {
            sendSimple(client, 400, "Bad Request", "Geçersiz istek\n");
            return null;
        }
        String method = parts[0];
        String target = parts[1];
        String version = parts[2];

        if (method.equalsIgnoreCase("CONNECT")) {
            HostPort hp = HostPort.parse(target, 443);
            if (hp == null) {
                sendSimple(client, 400, "Bad Request", "Geçersiz hedef\n");
                return null;
            }
            Socket remote;
            try {
                remote = connectRemote(hp.host, hp.port);
            } catch (BlockedTargetException e) {
                sendSimple(client, 403, "Forbidden", "Bu hedefe izin yok\n");
                return null;
            } catch (IOException e) {
                failedConnections.incrementAndGet();
                sendSimple(client, 502, "Bad Gateway", "Bağlanılamadı: " + hp.host + ":" + hp.port + "\n");
                return null;
            }
            OutputStream out = client.getOutputStream();
            out.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(LATIN1));
            out.flush();
            return remote;
        }

        String lower = target.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://")) {
            // Proxy'ye doğrudan tarayıcıdan girildi: durum sayfası göster.
            String body = "KendiPaylas proxy calisiyor.\n"
                    + "Surum: " + VERSION + " (HTTP + SOCKS5, TCP + UDP)\n"
                    + "KendiPaylas uygulamasinda VPN modunda baglan; ya da Wi-Fi ayarlarinda proxy "
                    + "olarak bu adresi ve portu gir.\n"
                    + "Aktif baglanti: " + activeConnections.get() + "  UDP: " + activeUdp.get() + "\n";
            sendSimple(client, 200, "OK", body);
            return null;
        }

        // http://host[:port]/yol  ->  /yol
        String rest = target.substring(7);
        int slash = rest.indexOf('/');
        String authority = slash < 0 ? rest : rest.substring(0, slash);
        String path = slash < 0 ? "/" : rest.substring(slash);
        int at = authority.lastIndexOf('@');
        if (at >= 0) authority = authority.substring(at + 1);
        HostPort hp = HostPort.parse(authority, 80);
        if (hp == null) {
            sendSimple(client, 400, "Bad Request", "Geçersiz adres\n");
            return null;
        }

        StringBuilder sb = new StringBuilder();
        sb.append(method).append(' ').append(path).append(' ').append(version).append("\r\n");
        String[] lines = header.substring(lineEnd + 2).split("\r\n");
        for (String line : lines) {
            if (line.isEmpty()) continue;
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            if (name.equals("proxy-connection") || name.equals("proxy-authorization")
                    || name.equals("connection") || name.equals("keep-alive")) {
                continue;
            }
            sb.append(line).append("\r\n");
        }
        // Her bağlantıda tek istek: farklı sunuculara giden istekler karışmasın.
        sb.append("Connection: close\r\n\r\n");

        Socket remote;
        try {
            remote = connectRemote(hp.host, hp.port);
        } catch (BlockedTargetException e) {
            sendSimple(client, 403, "Forbidden", "Bu hedefe izin yok\n");
            return null;
        } catch (IOException e) {
            failedConnections.incrementAndGet();
            sendSimple(client, 502, "Bad Gateway", "Bağlanılamadı: " + hp.host + ":" + hp.port + "\n");
            return null;
        }
        byte[] req = sb.toString().getBytes(LATIN1);
        remote.getOutputStream().write(req);
        remote.getOutputStream().flush();
        bytesFromClients.addAndGet(req.length);
        return remote;
    }

    private static byte[] readHeader(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(1024);
        int state = 0; // \r\n\r\n arıyoruz
        while (buf.size() < MAX_HEADER) {
            int b = in.read();
            if (b < 0) return null;
            buf.write(b);
            if ((state == 0 || state == 2) && b == '\r') state++;
            else if ((state == 1 || state == 3) && b == '\n') state++;
            else state = (b == '\r') ? 1 : 0;
            if (state == 4) return buf.toByteArray();
        }
        return null;
    }

    private static void sendSimple(Socket s, int code, String reason, String body) {
        try {
            byte[] b = body.getBytes("UTF-8");
            String h = "HTTP/1.1 " + code + " " + reason + "\r\n"
                    + "Content-Type: text/plain; charset=utf-8\r\n"
                    + "Content-Length: " + b.length + "\r\n"
                    + "Connection: close\r\n\r\n";
            OutputStream out = s.getOutputStream();
            out.write(h.getBytes(LATIN1));
            out.write(b);
            out.flush();
        } catch (IOException ignored) {
        }
    }

    // ------------------------------------------------------------------ ortak

    static class BlockedTargetException extends IOException {
        BlockedTargetException(String m) {
            super(m);
        }
    }

    private Socket connectRemote(String host, int port) throws IOException {
        if (port <= 0 || port > 65535) throw new BlockedTargetException("port");
        InetAddress addr = InetAddress.getByName(host);
        // Telefonun kendi iç servislerine (localhost) erişimi kapat.
        if (!allowLoopbackTargets && (addr.isLoopbackAddress() || addr.isAnyLocalAddress())) {
            throw new BlockedTargetException("loopback");
        }
        Socket s = new Socket();
        try {
            s.setTcpNoDelay(true);
            s.setKeepAlive(true);
            s.connect(new InetSocketAddress(addr, port), CONNECT_TIMEOUT_MS);
        } catch (IOException e) {
            closeQuietly(s);
            throw e;
        }
        return s;
    }

    private void relay(final InputStream clientIn, final Socket client, final Socket remote) throws IOException {
        final InputStream remoteIn = remote.getInputStream();
        final Thread up = new Thread(new Runnable() {
            @Override
            public void run() {
                pump(clientIn, remote, bytesFromClients);
            }
        }, "proxy-up");
        up.setDaemon(true);
        up.start();
        pump(remoteIn, client, bytesToClients);
        try {
            up.join(30000);
        } catch (InterruptedException ignored) {
        }
        closeQuietly(client);
        closeQuietly(remote);
    }

    private static void pump(InputStream in, Socket outSock, AtomicLong counter) {
        byte[] buf = new byte[BUF];
        try {
            OutputStream out = outSock.getOutputStream();
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                counter.addAndGet(n);
            }
        } catch (IOException ignored) {
        } finally {
            try {
                outSock.shutdownOutput();
            } catch (IOException ignored) {
            }
        }
    }

    static void closeQuietly(Socket s) {
        if (s == null) return;
        try {
            s.close();
        } catch (IOException ignored) {
        }
    }

    static class HostPort {
        final String host;
        final int port;

        HostPort(String h, int p) {
            host = h;
            port = p;
        }

        static HostPort parse(String s, int defPort) {
            if (s == null || s.isEmpty()) return null;
            try {
                if (s.startsWith("[")) {
                    int end = s.indexOf(']');
                    if (end < 0) return null;
                    String h = s.substring(1, end);
                    int p = defPort;
                    if (s.length() > end + 2 && s.charAt(end + 1) == ':') {
                        p = Integer.parseInt(s.substring(end + 2));
                    }
                    return new HostPort(h, p);
                }
                int colon = s.lastIndexOf(':');
                if (colon > 0 && s.indexOf(':') == colon) {
                    return new HostPort(s.substring(0, colon), Integer.parseInt(s.substring(colon + 1)));
                }
                return new HostPort(s, defPort);
            } catch (NumberFormatException e) {
                return null;
            }
        }
    }

    /** Bayt sayısını okunur hale getirir. */
    public static String formatBytes(long b) {
        if (b < 1024) return b + " B";
        double v = b / 1024.0;
        String[] u = {"KB", "MB", "GB", "TB"};
        int i = 0;
        while (v >= 1024 && i < u.length - 1) {
            v /= 1024;
            i++;
        }
        return String.format(Locale.ROOT, "%.2f %s", v, u[i]);
    }

    /** Masaüstü testi: java ProxyServer 8080 */
    public static void main(String[] args) throws Exception {
        int p = args.length > 0 ? Integer.parseInt(args[0]) : 8080;
        ProxyServer s = new ProxyServer(p, new Logger() {
            @Override
            public void log(String msg) {
                System.out.println(msg);
            }
        });
        s.start();
        Thread.sleep(Long.MAX_VALUE);
    }
}
