package com.burak.kendipaylas;

/**
 * IPv4 + TCP/UDP paketlerini ayrıştırma ve oluşturma (Android'e bağımlı değil).
 * Sadece tam tünelin ihtiyacı kadar: seçenekler okunur ama yazılmaz (SYN-ACK'teki MSS hariç).
 */
final class Packet {
    static final int PROTO_TCP = 6;
    static final int PROTO_UDP = 17;

    static final int FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10;

    // ---- ayrıştırılmış alanlar
    int proto;
    int srcIp, dstIp;               // IPv4 adresleri (big-endian int)
    int srcPort, dstPort;
    // TCP
    long seq, ack;
    int flags, window, mss;
    // yük
    byte[] buf;
    int payloadOff, payloadLen;

    private Packet() {
    }

    /** IPv4 TCP/UDP paketi değilse (ya da parçalıysa / bozuksa) null. */
    static Packet parse(byte[] b, int len) {
        if (len < 20 || (b[0] >> 4 & 0xF) != 4) return null;
        int ihl = (b[0] & 0xF) * 4;
        int total = u16(b, 2);
        if (ihl < 20 || total > len || total < ihl) return null;
        int frag = u16(b, 6);
        if ((frag & 0x3FFF) != 0) return null;          // MF bayrağı ya da ofset: parçalı paket
        Packet p = new Packet();
        p.proto = b[9] & 0xFF;
        p.srcIp = s32(b, 12);
        p.dstIp = s32(b, 16);
        p.buf = b;
        if (p.proto == PROTO_TCP) {
            if (total < ihl + 20) return null;
            int t = ihl;
            p.srcPort = u16(b, t);
            p.dstPort = u16(b, t + 2);
            p.seq = u32(b, t + 4);
            p.ack = u32(b, t + 8);
            int doff = (b[t + 12] >> 4 & 0xF) * 4;
            if (doff < 20 || ihl + doff > total) return null;
            p.flags = b[t + 13] & 0x3F;
            p.window = u16(b, t + 14);
            p.mss = 536;
            for (int o = t + 20; o < t + doff; ) {           // seçenekler: sadece MSS
                int kind = b[o] & 0xFF;
                if (kind == 0) break;
                if (kind == 1) { o++; continue; }
                if (o + 1 >= t + doff) break;
                int olen = b[o + 1] & 0xFF;
                if (olen < 2) break;
                if (kind == 2 && olen == 4) p.mss = u16(b, o + 2);
                o += olen;
            }
            p.payloadOff = ihl + doff;
            p.payloadLen = total - ihl - doff;
            return p;
        }
        if (p.proto == PROTO_UDP) {
            if (total < ihl + 8) return null;
            p.srcPort = u16(b, ihl);
            p.dstPort = u16(b, ihl + 2);
            int ulen = u16(b, ihl + 4);
            if (ulen < 8 || ihl + ulen > total) return null;
            p.payloadOff = ihl + 8;
            p.payloadLen = ulen - 8;
            return p;
        }
        return null;
    }

    // ------------------------------------------------------------------ oluşturma

    /** TCP paketi. mss > 0 ise MSS seçeneği eklenir (SYN-ACK için). */
    static byte[] tcp(int src, int srcPort, int dst, int dstPort, long seq, long ack, int flags,
                      int window, int mss, byte[] data, int off, int len) {
        int optLen = mss > 0 ? 4 : 0;
        int tcpLen = 20 + optLen + len;
        byte[] b = new byte[20 + tcpLen];
        ipHeader(b, PROTO_TCP, src, dst, b.length);
        int t = 20;
        put16(b, t, srcPort);
        put16(b, t + 2, dstPort);
        put32(b, t + 4, seq);
        put32(b, t + 8, ack);
        b[t + 12] = (byte) (((20 + optLen) / 4) << 4);
        b[t + 13] = (byte) flags;
        put16(b, t + 14, Math.max(0, Math.min(window, 65535)));
        if (mss > 0) {
            b[t + 20] = 2;
            b[t + 21] = 4;
            put16(b, t + 22, mss);
        }
        if (len > 0) System.arraycopy(data, off, b, t + 20 + optLen, len);
        put16(b, t + 16, transportChecksum(b, PROTO_TCP, src, dst, t, tcpLen));
        return b;
    }

    static byte[] udp(int src, int srcPort, int dst, int dstPort, byte[] data, int off, int len) {
        byte[] b = new byte[28 + len];
        ipHeader(b, PROTO_UDP, src, dst, b.length);
        put16(b, 20, srcPort);
        put16(b, 22, dstPort);
        put16(b, 24, 8 + len);
        System.arraycopy(data, off, b, 28, len);
        int c = transportChecksum(b, PROTO_UDP, src, dst, 20, 8 + len);
        put16(b, 26, c == 0 ? 0xFFFF : c);
        return b;
    }

    private static int ipId;

    private static void ipHeader(byte[] b, int proto, int src, int dst, int total) {
        b[0] = 0x45;
        put16(b, 2, total);
        int id;
        synchronized (Packet.class) {
            id = ipId = (ipId + 1) & 0xFFFF;
        }
        put16(b, 4, id);
        b[6] = 0x40;                                         // DF
        b[8] = 64;                                           // TTL
        b[9] = (byte) proto;
        put32(b, 12, src & 0xFFFFFFFFL);
        put32(b, 16, dst & 0xFFFFFFFFL);
        put16(b, 10, checksum(b, 0, 20, 0));
    }

    static int transportChecksum(byte[] b, int proto, int src, int dst, int off, int len) {
        long sum = 0;
        sum += (src >>> 16) + (src & 0xFFFF) + (dst >>> 16) + (dst & 0xFFFF);
        sum += proto + len;
        // checksum alanını 0 sayarak hesapla
        int csOff = off + (proto == PROTO_TCP ? 16 : 6);
        int save0 = b[csOff], save1 = b[csOff + 1];
        b[csOff] = 0;
        b[csOff + 1] = 0;
        int r = checksum(b, off, len, sum);
        b[csOff] = (byte) save0;
        b[csOff + 1] = (byte) save1;
        return r;
    }

    static int checksum(byte[] b, int off, int len, long initial) {
        long sum = initial;
        int i = off;
        for (; i + 1 < off + len; i += 2) sum += ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
        if (i < off + len) sum += (b[i] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }

    /** Oluşturulmuş / gelen paketin sağlama toplamları doğru mu (testler için). */
    static boolean checksumsOk(byte[] b, int len) {
        int ihl = (b[0] & 0xF) * 4;
        if (checksum(b, 0, ihl, 0) != 0) return false;
        int proto = b[9] & 0xFF;
        int total = u16(b, 2);
        long sum = 0;
        int src = s32(b, 12), dst = s32(b, 16);
        sum += (src >>> 16) + (src & 0xFFFF) + (dst >>> 16) + (dst & 0xFFFF) + proto + (total - ihl);
        return checksum(b, ihl, total - ihl, sum) == 0;
    }

    // ------------------------------------------------------------------ bayt yardımcıları

    static int u16(byte[] b, int o) {
        return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF);
    }

    static long u32(byte[] b, int o) {
        return ((long) (b[o] & 0xFF) << 24) | ((b[o + 1] & 0xFF) << 16) | ((b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF);
    }

    static int s32(byte[] b, int o) {
        return (int) u32(b, o);
    }

    static void put16(byte[] b, int o, int v) {
        b[o] = (byte) (v >> 8);
        b[o + 1] = (byte) v;
    }

    static void put32(byte[] b, int o, long v) {
        b[o] = (byte) (v >> 24);
        b[o + 1] = (byte) (v >> 16);
        b[o + 2] = (byte) (v >> 8);
        b[o + 3] = (byte) v;
    }

    static String ipStr(int ip) {
        return ((ip >>> 24) & 0xFF) + "." + ((ip >>> 16) & 0xFF) + "." + ((ip >>> 8) & 0xFF) + "." + (ip & 0xFF);
    }

    static int ipFromBytes(byte[] a) {
        return ((a[0] & 0xFF) << 24) | ((a[1] & 0xFF) << 16) | ((a[2] & 0xFF) << 8) | (a[3] & 0xFF);
    }

    static byte[] ipToBytes(int ip) {
        return new byte[]{(byte) (ip >>> 24), (byte) (ip >>> 16), (byte) (ip >>> 8), (byte) ip};
    }
}
