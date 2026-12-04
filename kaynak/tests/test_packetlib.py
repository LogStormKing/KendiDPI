"""
packetlib birim testleri. Yönetici yetkisi veya WinDivert gerektirmez.

Çalıştırma:
    python -m tests.test_packetlib
"""

import os
import ssl
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import packetlib as pl  # noqa: E402


# ---------------------------------------------------------------- yardımcılar

def real_client_hello(host: str) -> bytes:
    """Python'un gerçek TLS yığınıyla, host için gerçek bir ClientHello üretir."""
    ctx = ssl.create_default_context()
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=host)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def ipv4_tcp(payload: bytes, ttl=65, seq=1000, src="192.168.42.10", dst="162.159.135.232",
             dport=443) -> bytes:
    import ipaddress
    tcp = struct.pack("!HHIIBBHHH", 50000, dport, seq, 1, 5 << 4, 0x18, 64240, 0, 0)
    total = 20 + len(tcp) + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0x4000, ttl, 6, 0,
                     ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return bytes(pl.fix_checksums(bytearray(ip + tcp + payload)))


def ipv6_tcp(payload: bytes, hop=65, seq=5000, dst="2606:4700::6810:84e5") -> bytes:
    import ipaddress
    tcp = struct.pack("!HHIIBBHHH", 50001, 443, seq, 1, 5 << 4, 0x18, 64240, 0, 0)
    ip = struct.pack("!IHBB16s16s", 6 << 28, len(tcp) + len(payload), 6, hop,
                     ipaddress.IPv6Address("2a02:ff0::1").packed,
                     ipaddress.IPv6Address(dst).packed)
    return bytes(pl.fix_checksums(bytearray(ip + tcp + payload)))


def reassemble(pieces):
    """Parçaları seq'e göre sıralayıp yükü birleştirir."""
    segs = []
    for p in pieces:
        t = pl.parse_tcp(bytes(p))
        segs.append((t.seq, bytes(p[t.payload_offset:t.payload_offset + t.payload_len])))
    segs.sort()
    data = b""
    expected = segs[0][0]
    for seq, d in segs:
        assert seq == expected, f"seq boşluğu: {seq} != {expected}"
        data += d
        expected += len(d)
    return segs[0][0], data


# ---------------------------------------------------------------- testler

def test_sni_parsing():
    for host in ("discord.com", "gateway.discord.gg", "cdn.discordapp.com", "a" * 60 + ".com"):
        ch = real_client_hello(host)
        h = pl.parse_client_hello(ch)
        assert h.is_client_hello
        assert h.sni == host, (h.sni, host)
        assert ch[h.sni_offset:h.sni_offset + len(host)] == host.encode()


def test_sni_truncated():
    ch = real_client_hello("discord.com")
    h_full = pl.parse_client_hello(ch)
    # SNI'dan önce kes -> sni None, truncated
    cut = ch[: h_full.sni_offset - 6]
    h = pl.parse_client_hello(cut)
    assert h.is_client_hello and h.sni is None and h.truncated
    # İsmin ortasından kes -> ofset biliniyor
    cut2 = ch[: h_full.sni_offset + 3]
    h2 = pl.parse_client_hello(cut2)
    assert h2.is_client_hello and h2.sni_offset == h_full.sni_offset and h2.truncated


def test_not_hello():
    assert not pl.parse_client_hello(b"GET / HTTP/1.1\r\n").is_client_hello
    assert not pl.parse_client_hello(b"\x17\x03\x03\x00\x10" + b"x" * 16).is_client_hello
    assert not pl.parse_client_hello(b"").is_client_hello
    # Rastgele çöp çökmemeli
    import random
    rnd = random.Random(1)
    for _ in range(2000):
        junk = bytes([0x16, 0x03, 0x01]) + bytes(rnd.getrandbits(8) for _ in range(rnd.randint(3, 300)))
        junk = junk[:5] + b"\x01" + junk[6:] if len(junk) > 5 else junk
        pl.parse_client_hello(junk)


def test_domain_match():
    d = ["discord.com", "discord.gg"]
    assert pl.domain_matches("discord.com", d)
    assert pl.domain_matches("cdn.discord.com", d)
    assert pl.domain_matches("GATEWAY.DISCORD.GG.", d)
    assert not pl.domain_matches("notdiscord.com", d)
    assert not pl.domain_matches("discord.com.evil.net", d)


def _check_split(pkt, spec, expect_min_pieces=2):
    t = pl.parse_tcp(pkt)
    payload = pkt[t.payload_offset:t.payload_offset + t.payload_len]
    h = pl.parse_client_hello(payload)
    pos = pl.resolve_split_positions(spec, t.payload_len, h.sni_offset, len(h.sni or "xx"))
    pieces = pl.split_tcp_packet(pkt, pos)
    assert len(pieces) >= expect_min_pieces
    for p in pieces:
        assert pl.checksums_ok(bytes(p)), "checksum hatalı"
        ip = pl.parse_ip(bytes(p))
        assert ip.ttl == pl.parse_ip(pkt).ttl, "TTL değişmemeli"
        assert ip.total_len == len(p)
        assert pl.parse_tcp(bytes(p)).payload_len <= pl.MAX_SEGMENT_PAYLOAD
    seq0, data = reassemble(pieces)
    assert seq0 == t.seq and data == payload, "birleştirilmiş yük orijinalle aynı değil"
    # SNI hiçbir parçada tam olarak geçmemeli (midsni varsa)
    if "midsni" in spec and h.sni:
        for p in pieces:
            assert h.sni.encode() not in bytes(p), "SNI tek parçada kaldı"
    return pieces


def test_split_ipv4():
    pkt = ipv4_tcp(real_client_hello("discord.com"))
    assert pl.checksums_ok(pkt)
    pieces = _check_split(pkt, ["1", "midsni"], 3)
    ids = [struct.unpack_from("!H", bytes(p), 4)[0] for p in pieces]
    assert len(set(ids)) == len(ids), "IPv4 ID'leri farklı olmalı"


def test_split_ipv6():
    _check_split(ipv6_tcp(real_client_hello("gateway.discord.gg")), ["2", "midsni"], 3)


def test_split_large_hello():
    # Büyük (LSO) ClientHello: 3000 byte -> MTU sınırına göre de bölünmeli
    big = real_client_hello("discord.com")
    big = big[:3] + struct.pack("!H", len(big) - 5 + 2500) + big[5:] + b"\x00" * 2500
    _check_split(ipv4_tcp(big), ["1", "midsni"], 3)


def test_split_seq_wrap():
    pkt = ipv4_tcp(real_client_hello("discord.com"), seq=0xFFFFFFF0)
    t = pl.parse_tcp(pkt)
    pieces = pl.split_tcp_packet(pkt, [1, 100])
    seqs = [pl.parse_tcp(bytes(p)).seq for p in pieces]
    assert seqs[0] == 0xFFFFFFF0 and seqs[1] == (0xFFFFFFF0 + 1) & 0xFFFFFFFF
    assert seqs[2] == (0xFFFFFFF0 + 100) & 0xFFFFFFFF
    assert t.payload_len > 100


def test_set_ttl():
    p = ipv4_tcp(b"hello", ttl=128)
    q = pl.set_ttl(bytearray(p), 65)
    assert pl.parse_ip(bytes(q)).ttl == 65 and pl.checksums_ok(bytes(q))
    p6 = ipv6_tcp(b"hello", hop=64)
    q6 = pl.set_ttl(bytearray(p6), 65)
    assert pl.parse_ip(bytes(q6)).ttl == 65 and pl.checksums_ok(bytes(q6))


def test_local_destinations():
    assert pl.is_local_destination(ipv4_tcp(b"x", dst="192.168.42.129"))
    assert pl.is_local_destination(ipv4_tcp(b"x", dst="224.0.0.251"))
    assert pl.is_local_destination(ipv4_tcp(b"x", dst="255.255.255.255"))
    assert not pl.is_local_destination(ipv4_tcp(b"x", dst="1.1.1.1"))
    assert not pl.is_local_destination(ipv4_tcp(b"x", dst="100.64.1.1"))  # CGNAT = operatör
    assert pl.is_local_destination(ipv6_tcp(b"x", dst="fe80::1"))
    assert pl.is_local_destination(ipv6_tcp(b"x", dst="ff02::fb"))
    assert not pl.is_local_destination(ipv6_tcp(b"x", dst="2606:4700::1111"))
    # ICMPv6 Neighbor Solicitation global adrese de gitse dokunulmamalı
    import ipaddress
    icmp = bytes([135, 0, 0, 0]) + b"\x00" * 20
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, len(icmp), 58, 255,
                      ipaddress.IPv6Address("2a02::1").packed,
                      ipaddress.IPv6Address("2a02::2").packed) + icmp
    assert pl.is_local_destination(ip6)


def test_split_positions():
    assert pl.resolve_split_positions(["1", "midsni"], 500, 120, 11) == [1, 125]
    assert pl.resolve_split_positions(["1", "midsni"], 500, None, 2) == [1]
    assert pl.resolve_split_positions(["0", "999", "abc", ""], 500, None, 2) == []


def test_non_hello_untouched_by_split_without_positions():
    pkt = ipv4_tcp(b"data")
    assert pl.split_tcp_packet(pkt, []) == [bytearray(pkt)]


def _udp_query_pkt(v6=False):
    import ipaddress
    dns = pl.build_dns_query("updates.discord.com")
    udp = struct.pack("!HHHH", 51515, 53, 8 + len(dns), 0) + dns
    if v6:
        ip = struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 65,
                         ipaddress.IPv6Address("2a02::10").packed,
                         ipaddress.IPv6Address("2606:4700:4700::1111").packed)
    else:
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 7, 0, 65, 17, 0,
                         ipaddress.IPv4Address("192.168.42.10").packed,
                         ipaddress.IPv4Address("1.1.1.1").packed)
    return bytes(pl.fix_checksums(bytearray(ip + udp))), dns


def _fake_dns_answer(query, ips, ttl=300):
    ans = bytearray(query)
    ans[2:4] = b"\x81\x80"
    ans[6:8] = struct.pack("!H", len(ips))
    for ipstr in ips:
        import ipaddress
        ans += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + ipaddress.IPv4Address(ipstr).packed
    return bytes(ans)


def test_dns_reply_v4_v6():
    for v6 in (False, True):
        qpkt, dns = _udp_query_pkt(v6)
        u = pl.parse_udp(qpkt)
        assert u.dst_port == 53 and u.payload == dns
        answer = _fake_dns_answer(dns, ["162.159.135.232"])
        r = pl.build_udp_reply(qpkt, answer)
        assert pl.checksums_ok(bytes(r))
        ru = pl.parse_udp(bytes(r))
        assert ru.src_port == 53 and ru.dst_port == 51515
        assert ru.ip.src == u.ip.dst and ru.ip.dst == u.ip.src
        assert ru.payload == answer


def test_dns_helpers():
    q = pl.build_dns_query("discord.com", qid=0xBEEF)
    a = _fake_dns_answer(q, ["162.159.128.233", "162.159.135.232"], ttl=120)
    assert pl.parse_dns_a_records(a) == ["162.159.128.233", "162.159.135.232"]
    assert pl.dns_min_ttl(a) == 120
    assert pl.dns_min_ttl(q) == 60            # cevap yoksa varsayılan
    assert pl.dns_question_key(q) == q[2:]
    assert pl.parse_dns_a_records(b"\x00" * 5) == []


# ---------------------------------------------------------------- çalıştırıcı

def run_all(quiet=False):
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
        if not quiet:
            print(f"  geçti: {t.__name__}")
    if not quiet:
        print(f"\n{len(tests)} test geçti.")
    return len(tests)


if __name__ == "__main__":
    run_all()
