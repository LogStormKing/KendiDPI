package com.burak.kendipaylas;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Paylaşan telefondaki proxy ile SOCKS5 konuşan küçük istemci (Android'e bağımlı değil). */
final class Socks5 {
    private Socks5() {
    }

    /** Hata kodu taşıyan istisna (SOCKS5 yanıt kodu). */
    static final class ReplyException extends IOException {
        final int code;

        ReplyException(int code) {
            super("SOCKS5 hata kodu " + code + " (" + describe(code) + ")");
            this.code = code;
        }
    }

    static String describe(int code) {
        switch (code) {
            case 1: return "genel hata";
            case 2: return "izin yok";
            case 3: return "ağ erişilemez";
            case 4: return "sunucu erişilemez";
            case 5: return "bağlantı reddedildi";
            case 6: return "zaman aşımı";
            case 7: return "komut desteklenmiyor (paylaşan telefondaki uygulama eski olabilir)";
            case 8: return "adres türü desteklenmiyor";
            default: return "?";
        }
    }

    /** Proxy'ye bağlanıp karşılama + CONNECT yapar. Dönen soket doğrudan hedefe bağlı gibidir. */
    static void connect(Socket s, byte[] dstIp, int dstPort) throws IOException {
        OutputStream out = s.getOutputStream();
        DataInputStream in = new DataInputStream(s.getInputStream());
        greet(out, in);
        out.write(request(0x01, dstIp, dstPort));
        out.flush();
        readReply(in);
    }

    /** UDP ASSOCIATE: dönen adres, UDP datagramlarının gönderileceği aktarıcı adresidir. */
    static InetSocketAddress udpAssociate(Socket s) throws IOException {
        OutputStream out = s.getOutputStream();
        DataInputStream in = new DataInputStream(s.getInputStream());
        greet(out, in);
        out.write(request(0x03, new byte[4], 0));
        out.flush();
        InetSocketAddress bnd = readReply(in);
        // 0.0.0.0 ya da (NAT arkasındaki proxy'nin bildirdiği) 127.x -> proxy'ye bağlandığımız adres
        InetAddress ba = bnd.getAddress();
        if (ba.isAnyLocalAddress() || (ba.isLoopbackAddress() && !s.getInetAddress().isLoopbackAddress())) {
            bnd = new InetSocketAddress(s.getInetAddress(), bnd.getPort());
        }
        return bnd;
    }

    private static void greet(OutputStream out, DataInputStream in) throws IOException {
        out.write(new byte[]{5, 1, 0});
        out.flush();
        int ver = in.readUnsignedByte();
        int method = in.readUnsignedByte();
        if (ver != 5 || method != 0) throw new IOException("Proxy SOCKS5 karşılamasını reddetti");
    }

    private static byte[] request(int cmd, byte[] ip, int port) {
        byte[] r = new byte[10];
        r[0] = 5;
        r[1] = (byte) cmd;
        r[3] = 1;                                            // IPv4
        System.arraycopy(ip, 0, r, 4, 4);
        r[8] = (byte) (port >> 8);
        r[9] = (byte) port;
        return r;
    }

    private static InetSocketAddress readReply(DataInputStream in) throws IOException {
        int ver = in.readUnsignedByte();
        int rep = in.readUnsignedByte();
        in.readUnsignedByte();
        int atyp = in.readUnsignedByte();
        byte[] addr;
        if (atyp == 1) addr = new byte[4];
        else if (atyp == 4) addr = new byte[16];
        else if (atyp == 3) addr = new byte[in.readUnsignedByte()];
        else throw new IOException("Geçersiz SOCKS5 yanıtı");
        in.readFully(addr);
        int port = in.readUnsignedShort();
        if (ver != 5) throw new IOException("Geçersiz SOCKS5 yanıtı");
        if (rep != 0) throw new ReplyException(rep);
        InetAddress a = atyp == 3 ? InetAddress.getByName(new String(addr, "ISO-8859-1"))
                : InetAddress.getByAddress(addr);
        return new InetSocketAddress(a, port);
    }

    /** UDP datagramının başına SOCKS5 UDP başlığı ekler (IPv4 hedef). */
    static byte[] wrapUdp(int dstIp, int dstPort, byte[] data, int off, int len) {
        byte[] b = new byte[10 + len];
        b[3] = 1;
        Packet.put32(b, 4, dstIp & 0xFFFFFFFFL);
        Packet.put16(b, 8, dstPort);
        System.arraycopy(data, off, b, 10, len);
        return b;
    }

    /**
     * SOCKS5 UDP başlığını çözer. Dönen dizi: {kaynakIp, kaynakPort, yükOfseti}; IPv4 değilse
     * ya da parçalıysa null.
     */
    static int[] unwrapUdp(byte[] b, int len) {
        if (len < 10 || b[2] != 0 || b[3] != 1) return null;
        return new int[]{Packet.s32(b, 4), Packet.u16(b, 8), 10};
    }

    static void readFully(InputStream in, byte[] b) throws IOException {
        new DataInputStream(in).readFully(b);
    }
}
