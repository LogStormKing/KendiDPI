"""
uret.py - Python sürümünden (kaynak/) "altın" test verileri üretir.

Rust testleri (crates/core/tests/*.rs) bu JSON'ları okur ve AYNI girdiye AYNI çıktıyı
üretmek zorundadır. Python davranışı değişirse bu betik yeniden çalıştırılır:

    python kendidpi-rs/crates/core/tests/fixtures/uret.py

Gerçek ClientHello'lar Python'un TLS yığınıyla üretildiği için her çalıştırmada baytlar
değişir (rastgele alanlar); beklenen çıktılar da onlarla birlikte yeniden hesaplanır.
"""

import json
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KAYNAK = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", "..", "kaynak"))
sys.path.insert(0, KAYNAK)

import packetlib as pl  # noqa: E402
from tests.test_packetlib import ipv4_tcp, ipv6_tcp, real_client_hello  # noqa: E402


def hx(b) -> str:
    return bytes(b).hex()


def hello_info(payload: bytes) -> dict:
    h = pl.parse_client_hello(payload)
    return {"is_client_hello": h.is_client_hello, "sni": h.sni, "sni_offset": h.sni_offset,
            "truncated": h.truncated}


def split_case(pkt: bytes, spec):
    t = pl.parse_tcp(pkt)
    payload = pkt[t.payload_offset:t.payload_offset + t.payload_len]
    h = pl.parse_client_hello(payload)
    pos = pl.resolve_split_positions(spec, t.payload_len, h.sni_offset, len(h.sni or "xx"))
    return {"packet": hx(pkt), "spec": spec, "positions": pos,
            "pieces": [hx(p) for p in pl.split_tcp_packet(pkt, pos)]}


def packet_fixtures() -> dict:
    rnd = random.Random(20261216)
    hellos = []
    for host in ("discord.com", "gateway.discord.gg", "cdn.discordapp.com", "a" * 60 + ".com",
                 "roblox.com"):
        ch = real_client_hello(host)
        full = pl.parse_client_hello(ch)
        cases = [{"payload": hx(ch), **hello_info(ch)}]
        for cut in (full.sni_offset - 6, full.sni_offset + 3, 6, 40, 80):   # kesik paketler
            cases.append({"payload": hx(ch[:cut]), **hello_info(ch[:cut])})
        hellos.append({"host": host, "cases": cases})

    # Rastgele çöp: Python ne diyorsa Rust da onu demeli (çökmeden)
    junk = []
    for _ in range(400):
        j = bytes([0x16, 0x03, 0x01]) + bytes(rnd.getrandbits(8) for _ in range(rnd.randint(3, 300)))
        j = j[:5] + b"\x01" + j[6:] if len(j) > 5 else j
        junk.append({"payload": hx(j), **hello_info(j)})
    # Gerçek ClientHello'nun bozulmuş hâlleri (bayt değiştirme / kesme)
    base = real_client_hello("discord.com")
    for _ in range(300):
        b = bytearray(base[:rnd.randint(6, len(base))])
        for _ in range(rnd.randint(0, 4)):
            b[rnd.randrange(5, len(b))] = rnd.getrandbits(8) if len(b) > 5 else 0
        junk.append({"payload": hx(b), **hello_info(bytes(b))})

    big = real_client_hello("discord.com")
    big = big[:3] + struct.pack("!H", len(big) - 5 + 2500) + big[5:] + b"\x00" * 2500
    splits = [
        split_case(ipv4_tcp(real_client_hello("discord.com")), ["1", "midsni"]),
        split_case(ipv4_tcp(real_client_hello("discord.com")), ["1", "sni"]),
        split_case(ipv4_tcp(real_client_hello("discord.com")), ["2", "40", "midsni"]),
        split_case(ipv6_tcp(real_client_hello("gateway.discord.gg")), ["2", "midsni"]),
        split_case(ipv4_tcp(big), ["1", "midsni"]),
        split_case(ipv4_tcp(real_client_hello("discord.com"), seq=0xFFFFFFF0), ["1", "100"]),
        split_case(ipv4_tcp(b"data"), []),
    ]

    positions = []
    for spec, plen, off, slen in ((["1", "midsni"], 500, 120, 11), (["1", "midsni"], 500, None, 2),
                                  (["0", "999", "abc", ""], 500, None, 2),
                                  ([" SNI ", "3", "3"], 500, 50, 1), (["midsni"], 52, 50, 10),
                                  (["-1", "+5", "1"], 10, None, 2)):
        positions.append({"spec": spec, "payload_len": plen, "sni_offset": off, "sni_len": slen,
                          "out": pl.resolve_split_positions(spec, plen, off, slen)})

    ttl = []
    for p in (ipv4_tcp(b"hello", ttl=128), ipv6_tcp(b"hello", hop=64), ipv4_tcp(b"", ttl=1)):
        ttl.append({"packet": hx(p), "ttl": 65, "out": hx(pl.set_ttl(bytearray(p), 65))})

    local = []
    for dst in ("192.168.42.129", "224.0.0.251", "255.255.255.255", "1.1.1.1", "100.64.1.1",
                "10.1.2.3", "172.31.0.1", "172.32.0.1", "169.254.1.1", "0.1.2.3", "8.8.8.8"):
        p = ipv4_tcp(b"x", dst=dst)
        local.append({"packet": hx(p), "local": pl.is_local_destination(p)})
    for dst in ("fe80::1", "ff02::fb", "2606:4700::1111", "::1", "fd00::5", "2a02::2"):
        p = ipv6_tcp(b"x", dst=dst)
        local.append({"packet": hx(p), "local": pl.is_local_destination(p)})
    import ipaddress
    for typ in (128, 133, 135, 137):
        icmp = bytes([typ, 0, 0, 0]) + b"\x00" * 20
        p = struct.pack("!IHBB16s16s", 6 << 28, len(icmp), 58, 255,
                        ipaddress.IPv6Address("2a02::1").packed,
                        ipaddress.IPv6Address("2a02::2").packed) + icmp
        local.append({"packet": hx(p), "local": pl.is_local_destination(p)})

    # Checksum: bozuk checksum'lı paketleri düzelt (TCP, UDP, ICMP, ICMPv6, IPv4 seçenekli)
    checks = []
    def bozuk(p):
        b = bytearray(p)
        for i in range(len(b)):
            if rnd.random() < 0.1:
                b[i] ^= 0x5A
        return b
    samples = [ipv4_tcp(b"hello"), ipv6_tcp(b"hello world!"), ipv4_tcp(b"odd")]
    udp = struct.pack("!HHHH", 1000, 53, 8 + 3, 0) + b"abc"
    samples.append(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                               bytes([10, 0, 0, 1]), bytes([1, 1, 1, 1])) + udp)
    icmp4 = bytes([8, 0, 0, 0, 0, 1, 0, 1]) + b"ping"
    samples.append(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp4), 1, 0, 64, 1, 0,
                               bytes([10, 0, 0, 1]), bytes([1, 1, 1, 1])) + icmp4)
    icmp6 = bytes([128, 0, 0, 0, 0, 1, 0, 1]) + b"ping6"
    samples.append(struct.pack("!IHBB16s16s", 6 << 28, len(icmp6), 58, 64,
                               ipaddress.IPv6Address("2a02::1").packed,
                               ipaddress.IPv6Address("2606:4700::1111").packed) + icmp6)
    for s in samples:
        b = bytearray(s)
        hdr = (b[0] & 0x0F) * 4 if b[0] >> 4 == 4 else 40
        for i in range(hdr, len(b)):              # başlık alanları sağlam kalsın, yük bozulsun
            if rnd.random() < 0.3:
                b[i] = rnd.getrandbits(8)
        checks.append({"packet": hx(b), "out": hx(pl.fix_checksums(bytearray(b)))})

    # Ayrıştırma: IP / TCP / UDP bilgileri
    parsed = []
    for p in [ipv4_tcp(b"hello"), ipv6_tcp(b"payload"), samples[3], samples[4], samples[5],
              b"\x45" + b"\x00" * 10, b"\x60" + b"\x00" * 30, b"\x10" * 40]:
        ip = pl.parse_ip(p)
        t = pl.parse_tcp(p)
        u = pl.parse_udp(p)
        parsed.append({
            "packet": hx(p),
            "ip": None if ip is None else {"version": ip.version, "header_len": ip.header_len,
                                           "proto": ip.proto, "src": ip.src, "dst": ip.dst,
                                           "ttl": ip.ttl, "total_len": ip.total_len},
            "tcp": None if t is None else {"offset": t.offset, "header_len": t.header_len,
                                           "src_port": t.src_port, "dst_port": t.dst_port,
                                           "seq": t.seq, "flags": t.flags,
                                           "payload_offset": t.payload_offset,
                                           "payload_len": t.payload_len},
            "udp": None if u is None else {"src_port": u.src_port, "dst_port": u.dst_port,
                                           "payload": hx(u.payload)},
        })

    # DNS
    from tests.test_packetlib import _fake_dns_answer, _udp_query_pkt
    dns = []
    for v6 in (False, True):
        qpkt, q = _udp_query_pkt(v6)
        ans = _fake_dns_answer(q, ["162.159.135.232", "162.159.128.233"], ttl=120)
        dns.append({"query_packet": hx(qpkt), "answer": hx(ans),
                    "reply": hx(pl.build_udp_reply(qpkt, ans))})
    msgs = []
    q = pl.build_dns_query("discord.com", qid=0xBEEF)
    for m in (q, _fake_dns_answer(q, ["162.159.128.233", "162.159.135.232"], ttl=120),
              _fake_dns_answer(q, ["1.2.3.4"], ttl=2), b"\x00" * 5, q[:20],
              _fake_dns_answer(pl.build_dns_query("a.b.c.example.org", qtype=28), ["9.9.9.9"], 7)):
        msgs.append({"msg": hx(m), "min_ttl": pl.dns_min_ttl(m), "a": pl.parse_dns_a_records(m),
                     "key": None if pl.dns_question_key(m) is None else hx(pl.dns_question_key(m))})
    queries = [{"name": n, "qtype": t, "qid": i, "out": hx(pl.build_dns_query(n, t, i))}
               for n, t, i in (("discord.com", 1, 0xBEEF), ("updates.discord.com.", 28, 1),
                               ("x.y", 1, 0x1234))]

    return {"hellos": hellos, "junk": junk, "splits": splits, "positions": positions,
            "set_ttl": ttl, "local": local, "checksums": checks, "parsed": parsed,
            "dns_replies": dns, "dns_msgs": msgs, "dns_queries": queries,
            "max_segment_payload": pl.MAX_SEGMENT_PAYLOAD}


def main():
    out = os.path.join(HERE, "packet.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(packet_fixtures(), f, ensure_ascii=False, indent=0)
    print(f"yazıldı: {out} ({os.path.getsize(out) // 1024} KB)")


if __name__ == "__main__":
    main()
