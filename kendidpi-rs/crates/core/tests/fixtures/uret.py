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


SAMPLE = """# başlık yorumu

# --- Discord ---
discord.com
discord.gg

# --- Kendi eklemelerin ---
roblox.com
"""


def siteler_fixtures() -> dict:
    import tempfile
    import siteler as s

    inputs = ["https://www.Roblox.com/games/123?x=1", "*.rbxcdn.com", "cdn.site.net:443",
              "http://user@site.org/a", "ekşi.com", "İstanbul.com.tr", "ÇAĞRI.net", "", "roblox",
              "1.2.3.4", "a..com", "-a.com", "has space.com", "  DISCORD.COM.  ", "www.x.com",
              "ftp://files.example.org:21/x", "a" * 64 + ".com", "a" * 63 + ".com",
              "sub_domain.com", "x.y.z.co.uk", "https://site.com\\path", "site.com#frag",
              "site.com:abc", "user:pass@host.io:8080", "*.*.wild.com", "a.b",
              "münchen.de", "xn--mnchen-3ya.de", "2a02::1", "[::1]:443", "localhost.",
              "1x.123", "123.com", "a-.com", "a.-b.com", "https://", "www.", "*."]
    normalize = [{"in": x, "out": s.normalize(x)} for x in inputs]
    hosts = ["apis.roblox.com", "roblox.com", "cdn.site.com.tr", "a.b.co.uk", "x.io",
             "WWW.Example.COM.", "com", "", "a.b.c.d.gen.tr", "s.k12.tr", "x.co.abc",
             "deep.x.com.tr", "t.co"]
    base = [{"in": h, "out": s.base_domain(h)} for h in hosts]
    find = [{"in": n, "out": s.find_preset(n)} for n in
            ("roblox", "X", " x (twitter) ", "yok", "discord", "INSTAGRAM", "x (")]
    seen = [["apis.roblox.com", 5], ["roblox.com", 1], ["c.rbxcdn.com", 2], ["b.rbxcdn.com", 2],
            ["a.site.com.tr", 3], ["site.com.tr", 3], ["z.com", 6]]
    group = [[b, t, subs] for b, t, subs in s.group_seen(dict((h, c) for h, c in seen))]

    # Dosya senaryoları: başlangıç metni + işlem dizisi -> her işlemin sonucu ve dosya metni
    scenarios = []
    def run(name, initial, ops):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "domains.txt")
        if initial is not None:
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(initial)
        steps = []
        for op in ops:
            if op[0] == "add":
                r = s.add_domains(p, op[1], section=op[2])
                res = [list(r[0]), list(r[1])]
            elif op[0] == "remove":
                res = s.remove_domains(p, op[1])
            elif op[0] == "status":
                res = [[k, v[0], v[1]] for k, v in s.preset_status(p).items()]
            elif op[0] == "sections":
                res = [[n, ds] for n, ds in s.read_sections(p)]
            elif op[0] == "export":
                out = os.path.join(d, "out.txt")
                n = s.export_sections(p, out, op[1])
                res = [n, open(out, encoding="utf-8").read()]
            elif op[0] == "import":
                src = os.path.join(d, "src.txt")
                with open(src, "w", encoding="utf-8", newline="") as f:
                    f.write(op[1])
                res = [[a, b, c] for a, b, c in s.import_file(p, src)]
            text = open(p, encoding="utf-8").read() if os.path.exists(p) else None
            steps.append({"op": op, "result": res, "text": text,
                          "domains": s.read_domains(p)})
        scenarios.append({"name": name, "initial": initial, "steps": steps})

    run("mevcut bölüme ekle", SAMPLE, [("add", ["site.com", "apis.roblox.com", "site.com"],
                                        s.CUSTOM_SECTION)])
    run("yeni ve ortadaki bölüm", SAMPLE, [("add", ["x.com", "twimg.com"], "X (Twitter)"),
                                           ("add", ["discord.media"], "Discord")])
    run("hazır liste", SAMPLE, [("add", s.PRESETS["Roblox"], "Roblox"), ("status",),
                                ("remove", s.PRESETS["Roblox"]), ("status",)])
    run("silme ve boş bölüm", SAMPLE, [("remove", ["roblox.com"]), ("remove", ["nothere.com"]),
                                       ("remove", ["discord.com", "discord.gg"])])
    run("dosya yok", None, [("add", ["site.com"], s.CUSTOM_SECTION), ("sections",)])
    run("BOM, CRLF, yorumlar", "\ufeff# yorum\r\nbaşsız.com\r\n*.wild.net.\r\n"
        "# --- A ---\r\nx.com # satır sonu yorumu\r\n\r\n\r\n# ---  ---\r\ny.com\r\n"
        "# --- Boş ---\r\n# sadece yorum\r\n",
        [("sections",), ("add", ["z.com"], "a"), ("add", ["q.com"], "Boş"),
         ("remove", ["x.com"]), ("export", None), ("export", ["Diğer"])])
    run("içe aktar", SAMPLE, [("import", "# --- Yeni #liste ---\nHTTPS://www.Yeni.com/x\n"
                                         "geçersiz\nroblox.com\n# --- Boş ---\n1.2.3.4\n"
                                         "kök.org\n"),
                              ("export", ["Yeni liste", "Discord"])])
    return {"normalize": normalize, "base_domain": base, "find_preset": find,
            "group_seen": {"in": seen, "out": group}, "scenarios": scenarios,
            "presets": [[k, v] for k, v in s.PRESETS.items()],
            "strategies": [list(x) for x in s.STRATEGIES]}


def fb(x):
    """float -> IEEE-754 bitleri (hex). JSON'daki ondalık gösterim Rust'ta farklı yuvarlanmasın."""
    return None if x is None else struct.pack(">d", x).hex()


def izleyici_fixtures() -> dict:
    """izleyici.py: GERÇEK Izleyici (ping=None, ag_gecidi=None) + GERÇEK durum_degerlendir ile
    senaryolar (her turdan sonraki durum, oluşan dosyaların baytları, rapor metinleri) ve
    yardımcıların (sure_metni, _Kova, _yuzde, _sayi) çıktıları."""
    import csv
    import datetime as dt
    import io
    import logging
    import shutil
    import tempfile
    import izleyici as I

    dpi_log = logging.getLogger("dpi")
    eski_disabled = dpi_log.disabled
    dpi_log.disabled = True              # konsola uyarı basılmasın; davranışı etkilemez

    TZ3 = dt.timezone(dt.timedelta(hours=3))
    TZ0 = dt.timezone(dt.timedelta(0))
    T0 = dt.datetime(2026, 12, 10, 20, 0, 0, tzinfo=TZ3)
    SIMDI = dt.datetime(2026, 12, 12, 9, 0)
    YOK = object()                       # "ağ geçidi yok" (None = ağ geçidi yanıtsız)

    def SN(n):
        return dt.timedelta(seconds=n)

    def G(a, b, c):
        return dt.date(a, b, c)

    def iso(t):
        return None if t is None else t.isoformat(timespec="seconds")

    IYI = [(30, 41), (32, 38), (29, 45), (35, 40), (31, 39), (33, 44), (30, 42)]

    def iyi(n):
        return [IYI[i % len(IYI)] for i in range(n)]

    def yok(n):
        return [(None, None)] * n

    senaryolar = []

    class Sc:
        def __init__(self, ad):
            I._onceki = (I.DURUM_NORMAL, None)        # her senaryo temiz kural durumuyla
            self.ad = ad
            self.d = tempfile.mkdtemp(prefix="kd_izl_fx_")
            self.izl = I.Izleyici(self.d, ping=None, ag_gecidi=None)
            self.adimlar = []

        def _durum(self, adim):
            adim.update({"durum": self.izl.durum, "olay_baslangic": iso(self.izl.olay_baslangic),
                         "son_uzunluk": len(self.izl._son),
                         "bekleyen": sum(len(v[1]) for v in self.izl._bekleyen.values())})
            self.adimlar.append(adim)

        def tur(self, zaman, sonuc, gecit=None):
            self.izl.tur_isle(zaman, {ip: (rtt, durum) for ip, rtt, durum in sonuc}, gecit)
            self._durum({"tur": {"zaman": iso(zaman), "sonuc": [list(x) for x in sonuc],
                                 "gecit": gecit}})

        def iki(self, zaman, a, b, gw=YOK):
            s = [("1.1.1.1", a, "ok" if a is not None else "zaman aşımı"),
                 ("8.8.8.8", b, "ok" if b is not None else "zaman aşımı")]
            gecit = None
            if gw is not YOK:
                gecit = "192.168.1.1"
                s.append((gecit, gw, "ok" if gw is not None else "zaman aşımı"))
            self.tur(zaman, s, gecit)

        def seri(self, bas, rtts, gw=YOK, aralik=2):
            t = bas
            for i, (a, b) in enumerate(rtts):
                self.iki(t, a, b, gw[i] if isinstance(gw, list) else gw)
                t += SN(aralik)
            return t

        def kapat(self, notu="program kapandı / izleyici durdu; dönem burada kesildi"):
            # Izleyici._dongu'nun finally bloğunun aynısı
            izl = self.izl
            son = izl._son[-1].zaman if izl._son else izl.saat()
            izl._olayi_kapat(son, notu)
            izl._bekleyenleri_yaz()
            self._durum({"kapat": notu})

        def temizlik(self, gun):
            self.izl._gunluk_temizlik(gun)
            self.adimlar.append({"temizlik": gun.isoformat()})

        def dosya(self, ad, veri: bytes):
            with open(os.path.join(self.d, ad), "wb") as f:
                f.write(veri)
            # Girdi dosyası UTF-8 metin olarak saklanır (JSON boyutu); sondaki "dosyalar" hex'tir.
            self.adimlar.append({"dosya": ad, "metin": veri.decode("utf-8")})

        def engelle(self, ad):          # aynı adda klasör: dosya açılamaz (Excel kilidi gibi)
            os.mkdir(os.path.join(self.d, ad))
            self.adimlar.append({"engelle": ad})

        def serbest(self, ad):
            os.rmdir(os.path.join(self.d, ad))
            self.adimlar.append({"serbest": ad})

        def rapor(self, bas, bit):
            metin = I.rapor_metni(self.d, bas, bit, simdi=SIMDI)
            self.adimlar.append({"rapor": {"bas": bas.isoformat(), "bit": bit.isoformat(),
                                           "simdi": SIMDI.isoformat()}, "metin": metin})

        def rapor_yaz(self, bas, bit):
            # rapor_yaz simdi almaz (now() kullanır): sabit saat için rapor_metni geçici sarılır
            asil = I.rapor_metni
            I.rapor_metni = lambda k, b, e, simdi=None: asil(k, b, e, simdi=SIMDI)
            try:
                yol, metin = I.rapor_yaz(self.d, bas, bit)
            finally:
                I.rapor_metni = asil
            self.adimlar.append({"rapor_yaz": {"bas": bas.isoformat(), "bit": bit.isoformat(),
                                               "simdi": SIMDI.isoformat()},
                                 "yol": os.path.basename(yol), "metin": metin})

        def bitir(self):
            dosyalar = {}
            for ad in sorted(os.listdir(self.d)):
                p = os.path.join(self.d, ad)
                if os.path.isfile(p):
                    with open(p, "rb") as f:
                        dosyalar[ad] = f.read().hex()
            senaryolar.append({"ad": self.ad, "adimlar": self.adimlar, "dosyalar": dosyalar})
            shutil.rmtree(self.d)

    G9, G10, G11, G12 = G(2026, 12, 9), G(2026, 12, 10), G(2026, 12, 11), G(2026, 12, 12)
    try:
        sc = Sc("normal")
        sc.seri(T0, iyi(20))
        sc.rapor(G10, G10)
        sc.rapor(G9, G11)
        sc.rapor(G(2026, 1, 1), G(2026, 1, 3))            # hiç veri yok
        sc.kapat()
        sc.bitir()

        sc = Sc("kısa kayıp")
        t = sc.seri(T0, iyi(10) + yok(2) + iyi(5) + [(None, 40)] * 3 + [(35, None)] * 2)
        sc.tur(t, [("1.1.1.1", None, "zaman aşımı")])     # tek hedefli tur
        t = sc.seri(t + SN(2), yok(1) + iyi(3))
        sc.tur(t, [("1.1.1.1", 30, "ok"), ("8.8.8.8", 31, "ok"), ("9.9.9.9", 12, "ok")])
        t = sc.seri(t + SN(2), yok(2) + iyi(10))
        sc.rapor(G10, G10)
        sc.kapat()
        sc.bitir()

        sc = Sc("tam kesinti")
        sc.seri(T0, iyi(10) + yok(6) + iyi(10) + yok(3) + iyi(2) + yok(5))
        sc.kapat()                                          # kesinti sürerken kapandı
        sc.rapor(G10, G10)
        sc.bitir()

        sc = Sc("yüksek gecikme")
        t = sc.seri(T0, iyi(20) + [(350, 400)] * 20 + iyi(15))
        sc.seri(t, [(250, 260), (None, None), (240, 900), (210, 205)] * 6 + iyi(16))
        sc.rapor(G10, G10)
        sc.rapor_yaz(G10, G10)
        sc.bitir()

        sc = Sc("titreme")
        t = sc.seri(T0, [(300, 300)] * 20 + [(180, 180)] * 20 + [(100, 100)] * 20)
        t = sc.seri(t, iyi(15) + [(None, None), (None, None), (30, 40)] * 10 + iyi(10))
        sc.seri(t, [(210, 190), (140, 160), (199, 201), (151, 149)] * 10 + iyi(15))
        sc.rapor(G10, G10)
        sc.bitir()

        sc = Sc("ağ geçitli")
        t = sc.seri(T0, iyi(5), gw=2)
        t = sc.seri(t, yok(5), gw=3)
        t = sc.seri(t, yok(4), gw=None)                    # ağ geçidi de yanıtsız
        t = sc.seri(t, iyi(5), gw=[1, 2, None, 4, 5])
        sc.tur(t, [("1.1.1.1", 30, "ok"), ("8.8.8.8", 31, "ok")], "8.8.8.8")  # geçit = hedef
        t += SN(2)
        sc.tur(t, [("1.1.1.1", None, 'hata "x", y'), ("8.8.8.8", None, "satır\nsonu"),
                   ("192.168.1.1", 3, "ok\r")], "192.168.1.1")   # CSV tırnaklama
        sc.seri(t + SN(2), iyi(3), gw=2)
        sc.rapor(G10, G10)
        sc.kapat()
        sc.bitir()

        sc = Sc("uyku")
        t = sc.seri(T0, iyi(5) + yok(4))
        t = sc.seri(t + SN(598), iyi(5))                   # 10 dk boşluk
        t = sc.seri(t, [(350, 400)] * 15)
        t = sc.seri(t + SN(9), [(350, 400)] * 3)           # 11 sn: seri kopar
        sc.seri(t + SN(8), [(350, 400)] * 12 + iyi(15))    # tam 10 sn: kopmaz
        sc.rapor(G10, G10)
        sc.bitir()

        sc = Sc("gün değişimi")
        t = sc.seri(dt.datetime(2026, 12, 10, 23, 59, 40, tzinfo=TZ3), iyi(6) + yok(4))
        sc.seri(t + SN(2), yok(2) + iyi(10))               # 23:59:58 -> 00:00:02
        sc.rapor(G10, G10)
        sc.rapor(G11, G11)
        sc.rapor(G10, G11)
        sc.rapor(G9, G12)
        sc.rapor_yaz(G10, G11)
        sc.bitir()

        sc = Sc("+00:00")
        sc.seri(dt.datetime(2026, 12, 10, 2, 59, 30, tzinfo=TZ0),
                iyi(5) + yok(4) + iyi(3) + [(320, 330)] * 12 + iyi(12))
        sc.rapor(G10, G10)
        sc.bitir()

        sc = Sc("saat dilimi değişimi")
        t = sc.seri(T0, iyi(5) + yok(3))
        t = sc.seri(t.astimezone(TZ0), yok(2) + iyi(5))     # aynı anlar, +00:00 ile
        sc.seri((t - SN(2)).astimezone(TZ3), iyi(2) + yok(3) + iyi(2))   # tekrar eden an
        sc.rapor(G10, G10)
        sc.bitir()

        sc = Sc("kilitli dosya")
        sc.engelle("ping_2026-12-10.csv")
        t = sc.seri(T0, iyi(3) + yok(4))
        sc.engelle("kesintiler_2026-12-10.csv")
        t = sc.seri(t, iyi(2))                             # kesinti kapanır, satırı bekler
        sc.serbest("ping_2026-12-10.csv")
        t = sc.seri(t, iyi(2))
        sc.serbest("kesintiler_2026-12-10.csv")
        sc.seri(t, iyi(1))
        sc.rapor(G10, G10)
        sc.bitir()

        # Elle yazılmış / bozuk dosyalar, temizlik, uzun listeler
        sc = Sc("elle yazılmış dosyalar")
        for ad in ("ping_2026-11-01.csv", "ping_2026-11-10.csv", "ping_2026-13-01.csv",
                   "ping_x.csv", "PING_2026-01-01.csv", "ping_0000-01-01.csv",
                   "kesintiler_2026-01-01.csv", "rapor_x.txt"):
            sc.dosya(ad, b"zaman\r\n")
        elle_ping = (
            "zaman,hedef,rtt_ms,durum,rol\n"
            "2026-12-09T05:00:00+03:00,1.1.1.1,25,ok,hedef\n"
            "2026-12-09T05:00:00+03:00,8.8.8.8,,zaman aşımı,hedef\n"
            "2026-12-09T05:00:00+03:00,10.0.0.1,3,ok,ağ geçidi\n"
            "\n"
            "2026-12-09 05:00:02,1.1.1.1,,ok,\n"
            "2026-12-09 05:00:02,8.8.8.8,,zaman aşımı,hedef\n"
            "2026-12-09 05:00:02,10.0.0.1,4,ok,ağ geçidi\n"
            "2026-12-09 05:00:04,8.8.8.8,abc,ok,hedef\n"
            "2026-12-09T05:00:06Z,1.1.1.1,\"31\",ok,hedef\n"
            "2026-12-09T05:00:06Z,8.8.8.8,33,\"a \"\"q\"\", b\",bilinmeyen\n"
            "bozuk,1.1.1.1,5,ok,hedef\n"
            "2026-12-09T23:59:59.5+00:00,1.1.1.1,999,ok\n"
            "2026-12-09T12:00,1.1.1.1, 44 ,ok,hedef\n"
            "2026-12-09,8.8.8.8,+7,ok,hedef\n"
            "2026-12-09T13:00:00+0300,1.1.1.1,1_000,ok,hedef\n"
            "2026-12-09T14:00:00+03,1.1.1.1,12,ok,hedef,fazla,alan\n"
            "2026-12-09T25:00:00,1.1.1.1,5,ok,hedef\n"
            "\"2026-12-09T15:00:00+03:00\",1.1.1.1,5,ok,ağ geçidi\n"
            "2026-12-09T15:00:00+03:00,8.8.8.8,6,ok,hedef\n"
            "2026-12-09T16:00:00+03:00,1.1.1.1,7,ok,\"hedef\ndevam\"\n"
            "2026-12-09T17:00:00+03:00,1.1.1.1,-5,ok,hedef\n"
            "2026-12-09T17:00:00.123456789+03:00,8.8.8.8,9,ok,hedef\n"
            "2026-12-09T18:00:00-05:30,8.8.8.8,11,ok,hedef\n"
            "2026-12-09T19:00:00+03:00,8.8.8.8,1__0,ok,hedef\n"
            "x\"y,1.1.1.1,2,ok,hedef\n"
            "2026-12-09T20:00:00+03:00,1.1.1.1,8,ok,\"ağ \"g\"eçidi\n"   # tırnaktan sonra harf
            "2026-12-09T20:00:00+03:00,8.8.8.8,9,ok,\"ağ geçidi")        # kapanmamış tırnak
        sc.dosya("ping_2026-12-09.csv", elle_ping.encode("utf-8"))

        rnd = random.Random(42)                    # 1000+ tur: binlik ayırıcı, tüm dilimler
        sat = ["zaman,hedef,rtt_ms,durum,rol"]
        b8 = dt.datetime(2026, 12, 8, 0, 0, 30, tzinfo=TZ3)
        for i in range(1100):
            ts = iso(b8 + dt.timedelta(minutes=i * 1.3))
            for ip in ("1.1.1.1", "8.8.8.8"):
                r = None if rnd.random() < 0.05 else rnd.choice([rnd.randint(10, 60),
                                                                 rnd.randint(60, 400)])
                sat.append(f"{ts},{ip},{'' if r is None else r},"
                           f"{'ok' if r is not None else 'zaman aşımı'},hedef")
            if i % 7 == 0:
                sat.append(f"{ts},192.168.1.1,{'' if i % 21 == 0 else rnd.randint(1, 5)},ok,ağ geçidi")
        sc.dosya("ping_2026-12-08.csv", ("\ufeff" + "".join(
            s + ("\r" if k % 13 == 5 else "\r\n") for k, s in enumerate(sat))).encode("utf-8"))

        rnd = random.Random(43)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(I.KESINTI_BASLIK)
        b9 = dt.datetime(2026, 12, 9, 0, 0, 0, tzinfo=TZ3)
        for i in range(305):
            bas = b9 + SN(rnd.randint(0, 86000))
            sure = rnd.randint(6, 400)
            b = bas if i % 5 else bas.astimezone(TZ0)
            w.writerow([iso(b), iso(b + SN(sure)), sure, I.sure_metni(sure), I.DURUM_KESINTI,
                        "" if i % 4 else "not, virgüllü"])
        for i, sure in enumerate([30, 30, 45, 45, 45, 60, 60, 90, 120, 120, 120, 120, 15, 15, 15,
                                  200, 200, 75, 75, 75, 75, 10, 10, 3600, 3725]):
            bas = b9 + SN(3000 + 997 * i)
            w.writerow([iso(bas), iso(bas + SN(sure)), sure, I.sure_metni(sure), I.DURUM_GECIKME, ""])
        w.writerow(["2026-12-09T01:00:00+03:00", "2026-12-09T01:00:10+03:00", "on", "", I.DURUM_KESINTI])
        w.writerow(["2026-12-09T01:00:00+03:00", "2026-12-09T01:00:10+03:00", 10, "", "bilinmeyen"])
        w.writerow(["2026-12-09T02:00:00+03:00", "2026-12-09T01:59:55+03:00", -5, "", I.DURUM_KESINTI])
        w.writerow(["2026-12-09T02:30:00+03:00", "2026-12-09T02:30:12+03:00", " 12 ", "",
                    I.DURUM_KESINTI, "boşluklu"])
        w.writerow(["2026-12-09T03:00:00+03:00", "2026-12-09T03:00:10+03:00", 10, "10 sn"])
        w.writerow(["2026-12-09T04:00:00+03:00", "2026-12-09T01:00:04+00:00", 4, "", I.DURUM_KESINTI, "b"])
        w.writerow(["2026-12-09T01:00:00+00:00", "2026-12-09T04:00:04+03:00", 4, "", I.DURUM_KESINTI, "a"])
        w.writerow(["x", "y"])
        sc.dosya("kesintiler_2026-12-09.csv", buf.getvalue().encode("utf-8"))
        sc.dosya("kesintiler_2026-12-10.csv", (
            "\ufeffbaslangic,bitis,sure_sn,sure,tur,not\r\n"
            "2026-12-10T19:00:00+03:00,2026-12-10T19:00:30+03:00,30,30 sn,tam kesinti,elle"
        ).encode("utf-8"))                         # sonda satır sonu yok: yeni satır bitişir
        sc.temizlik(G10)
        sc.temizlik(G10)
        sc.seri(T0, iyi(3) + yok(4) + iyi(2))
        sc.temizlik(G11)
        sc.rapor(G(2026, 12, 8), G10)
        sc.rapor(G9, G9)
        sc.rapor(G10, G10)
        sc.rapor_yaz(G(2026, 12, 8), G10)
        sc.bitir()

        # Yardımcılar
        sure = [x * 0.5 for x in range(0, 260)] + [
            0.4, 0.6, 59.4, 59.5, 60.5, 61.5, 3599.4, 3599.5, 3600.5, 3725, 3725.5, 86399.5,
            90061, 360000, -0.5, -1.5, -5, -3725, 1e9 + 0.5]
        sure_metni = [[fb(float(x)), I.sure_metni(x)] for x in sure]

        rnd = random.Random(7)
        PS = [0, 0.0005, 0.001, 0.0015, 0.0025, 0.5, 1, 10, 25, 33.3335, 50, 50.0005, 50.0015,
              50.0025, 66.6665, 75, 90, 95, 99, 99.9, 99.9995, 100, 100.0005, 101]
        kovalar = []
        for degerler, kayip in ((list(range(1, 101)), 1), ([5], 0), ([], 3), ([], 0),
                                ([10, 20], 0), ([1, 2, 3], 2), ([7] * 9 + [8], 0),
                                ([rnd.randint(1, 500) for _ in range(997)], 13),
                                ([rnd.randint(0, 3) for _ in range(40)], 0),
                                ([-5, 0, 3, 3, 1000000], 1), ([1, 2] * 1000, 7)):
            k = I._Kova()
            for v in degerler:
                k.ekle(v)
            for _ in range(kayip):
                k.ekle(None)
            kovalar.append({"degerler": degerler, "kayip": kayip,
                            "yuzdelik": [[fb(float(p)), k.yuzdelik(p)] for p in PS],
                            "ustu": [[e, fb(k.ustu_orani(e))] for e in (-10, 0, 3, 10, 100, 200, 499)],
                            "kayip_orani": fb(k.kayip_orani), "yanit": k.yanit, "toplam": k.toplam})

        xs = [k / n for n in range(1, 41) for k in range(0, n + 1)] + [
            0.125, 0.135, 0.005, 0.015, 0.025, 0.0125, 0.00125, 0.000125, 0.5, 1.0, 0.0, 0.9995,
            0.99995, 0.999995, 1 / 3, 2 / 3, 1 / 101, 6 / 12, 1e-9, 123.456]
        yuzde = [[fb(x), b, I._yuzde(x, b)] for x in xs for b in (0, 1, 2)]
        yuzde += [[None, b, I._yuzde(None, b)] for b in (0, 1, 2)]
        sayi = [[n, I._sayi(n)] for n in (0, 7, 999, 1000, 1001, 12345, 999999, 1000000,
                                         1234567890)]
        return {"senaryolar": senaryolar, "sure_metni": sure_metni, "kovalar": kovalar,
                "yuzde": yuzde, "sayi": sayi}
    finally:
        dpi_log.disabled = eski_disabled
        I._onceki = (I.DURUM_NORMAL, None)


def ag_fixtures() -> dict:
    """ag.py'nin saf kısmı: hotspot tahmini, netsh ayrıştırma, bayt biçimi, sayaç."""
    import ag
    ssids = [None, "", "  ", "Ev", "SUPERONLINE_1234", "Galaxy S24+ 1A2B", "iPhone'u (Ali)",
             "ANDROİD AP", "Redmi Note", "POCO X5", "moto g", "motog", "GM 8", "gm8", "GM X",
             "General Mobile", "TECNO SPARK", "Casper VIA", "honorable", "Pixel_7", "Vivo"]
    descs = [None, "", "Remote NDIS based Internet Sharing Device", "rndis", "RNDIS/Ethernet",
             "xrndis", "rndis_x", "rndis-x", "UsbNcm Host Device", "USB NCM", "Apple Mobile Device Ethernet",
             "Realtek USB GbE Family Controller", "Intel(R) Ethernet Connection I219-V"]
    gws = [None, "", "172.20.10.1", "172.20.10.15", "172.20.10.16", "192.168.43.1", "192.168.42.129",
           "192.168.44.1", "10.0.0.1", "fe80::1", "garbage", "192.168.43.256"]
    hot = []
    for g in gws:
        for sd in ssids:
            hot.append({"info": {"gw": g, "ssid": sd}, "marked": [], "unmarked": [],
                        "out": ag.hotspot_reason({"gw": g, "ssid": sd})})
    for d in descs:
        for g in ("10.0.0.1", "172.20.10.1"):
            hot.append({"info": {"gw": g, "ssid": "Ev", "desc": d}, "marked": [], "unmarked": [],
                        "out": ag.hotspot_reason({"gw": g, "ssid": "Ev", "desc": d})})
    for m, u in ((["Ev"], []), ([], ["Ev"]), (["Ev"], ["Ev"]), ([" Ev "], [])):
        for i in ({"gw": "172.20.10.1", "ssid": "Ev"}, {"gw": "10.0.0.1", "ssid": " Ev "},
                  {"gw": "10.0.0.1", "ssid": None}, {"gw": "1.1.1.1", "ssid": "Ev", "desc": "rndis"}):
            hot.append({"info": i, "marked": m, "unmarked": u, "out": ag.hotspot_reason(i, m, u)})
    texts = ["", "gw=\nif=\nrx=abc\ntx=-5", "  gw=1.2.3.4  \nrx= 12 \nSSID:a\nSSID : b",
             "BSSID : x\nSSID   :   Ad Soyad  \n", "SSID :\nSSID : son", "rx=1_000\ntx=+7"]
    net = [{"text": t, "out": ag.parse_netinfo(t)} for t in texts]
    fb = [[n, ag.fmt_bytes(n)] for n in (0, None, 1, 1023, 1024, 1536, 1535, 2560, 1024 ** 2 - 1,
                                         1024 ** 2, 1.25 * 1024 ** 2, 1024 ** 3 * 3, 1024 ** 4 * 5)]
    return {"hotspot": hot, "netinfo": net, "fmt_bytes": fb}


def guncelleme_fixtures() -> dict:
    """guncelleme.py'nin saf kısmı ve ayarlar.json yazım biçimi, site_testi.verdict."""
    import copy
    import itertools
    import guncelleme as gu
    import site_testi
    vers = ["v1.2", "1.2.0", "KendiDPI v1.10.3", "", "sürüm yok", "1", "1.2.3.4.5", "v2.0-beta",
            "1..2", "1.2.", ".5", "x10.20y", "007.08", "v1.3.0\n"]
    # 20+ haneli parça: Python sınırsız tam sayı, Rust u64::MAX (bilinçli fark, gerçekte olmaz)
    versions = [{"in": v, "out": list(gu.parse_version(v))} for v in vers]
    newer = [{"a": a, "b": b, "out": gu.is_newer(a, b)} for a, b in itertools.product(
        ["v1.3.0", "1.2", "1.10", "1.9", "1.2.0.1", ""], repeat=2)]
    DL = gu.DOWNLOAD_PREFIX + "v1.3.0/"
    SHA = "ab" * 32
    def rel(**over):
        d = {"tag_name": "v1.3.0", "draft": False, "prerelease": False,
             "html_url": "https://github.com/x/releases/tag/v1.3.0", "body": "  Yenilikler \n",
             "assets": [{"name": "KendiDPI.exe", "size": 5002, "browser_download_url": DL + "KendiDPI.exe",
                         "digest": "sha256:" + SHA.upper()},
                        {"name": "Ayarlayici.exe", "size": 1, "browser_download_url": DL + "Ayarlayici.exe"}]}
        d.update(over)
        return d
    cases = [rel(), rel(draft=True), rel(prerelease=1), rel(prerelease=0), rel(tag_name="son"),
             rel(tag_name=None), rel(tag_name=1.4), {}, None, [], rel(body="ş" * 2000), rel(body=None),
             rel(assets=None), rel(assets=[]), rel(html_url=None)]
    for mut in ("bad_url", "no_digest", "no_digest_sums", "weird_digest", "md5", "sums_bad_url",
                "size_str", "size_float", "dup", "sha256_case"):
        d = rel()
        a = d["assets"][0]
        if mut == "bad_url": a["browser_download_url"] = "https://kotu.example/KendiDPI.exe"
        if mut in ("no_digest", "no_digest_sums"): del a["digest"]
        if mut == "no_digest_sums": d["assets"].append({"name": "SHA256SUMS.txt", "browser_download_url": DL + "SHA256SUMS.txt"})
        if mut == "weird_digest": a["digest"] = "sha256:zzz"
        if mut == "md5": a["digest"] = "md5:" + SHA
        if mut == "sums_bad_url":
            del a["digest"]; d["assets"].append({"name": "SHA256SUMS.txt", "browser_download_url": "http://x/SHA256SUMS.txt"})
        if mut == "size_str": a["size"] = "77"
        if mut == "size_float": a["size"] = 12.9
        if mut == "dup": d["assets"].append(dict(a, size=9))
        if mut == "sha256_case": a["digest"] = "SHA256:" + SHA
        cases.append(d)
    releases = []
    for c in cases:
        s = gu.parse_release(copy.deepcopy(c))
        releases.append({"in": c, "out": None if s is None else s._asdict()})
    sums_texts = [f"{'a' * 64}  Ayarlayici.exe\n{SHA.upper()} *KendiDPI.exe\n", "bozuk satır\n",
                  f"  {SHA}\tdist/KendiDPI.exe  \r\n", f"{SHA}KendiDPI.exe", f"{SHA}0 KendiDPI.exe",
                  f"{SHA} C:\\x\\KendiDPI.exe", f"{SHA} *", f"{SHA}  KendiDPI.exe.bak\n{'c' * 64}  KendiDPI.exe"]
    sums = [{"in": t, "out": gu.parse_sums(t)} for t in sums_texts]
    s = gu.parse_release(rel())
    offer = []
    for local, skip, snooze, manual in itertools.product(["1.2", "1.3", "1.3.0", "v2"], ["", "1.3.0", "v1.3", "1.2.5"],
                                                         [0.0, 1000.0, 1060.0], [False, True]):
        offer.append({"local": local, "skip": skip, "snooze": snooze, "manual": manual,
                      "out": gu.should_offer(s, local, skip, snooze, 1000.0, manual)})
    verdicts = []
    for args in itertools.product([False, True], [False, True], [None, False, True], [None, False, True],
                                  [False, True], [None, "", "2,sni ters"]):
        verdicts.append({"in": list(args), "out": list(site_testi.verdict(*args))})
    return {"versions": versions, "newer": newer, "releases": releases, "sums": sums,
            "offer": offer, "verdicts": verdicts}


def ayarlar_fixtures() -> dict:
    import json as js
    import tempfile
    import ayarlar
    d = tempfile.mkdtemp()
    p = os.path.join(d, "ayarlar.json")
    cases = []
    # "[]" (nesne olmayan JSON) Python 1.3.0'da AttributeError ile çöküyor; Rust varsayılanları
    # kullanır (bilinçli fark), o yüzden burada yok.
    inputs = [None, "bozuk", js.dumps({"tray_on_close": "evet", "bilinmeyen": 1}),
              js.dumps({"update_snooze": 5, "update_check": 1, "izleyici": False, "usage": {"2026-01-01": 3}}),
              js.dumps({"update_snooze": 1734567890.5, "hotspot_ssids": ["A", "Ş"], "update_skip": "1.3.0"})]
    for raw in inputs:
        if os.path.exists(p): os.remove(p)
        if raw is not None:
            open(p, "w", encoding="utf-8").write(raw)
        s = ayarlar.Settings(p)
        s.add_usage(100, day="2026-12-01"); s.add_usage(50, day="2026-12-01"); s.add_usage(0, day="2026-12-02")
        s.mark_ssid("Telefon", True); s.mark_ssid("Ev", False); s.mark_ssid("Telefon", False); s.unmark_ssid("Ev")
        s.set("tray_on_close", False)
        cases.append({"in": raw, "data": s.data, "file": open(p, encoding="utf-8").read()})
    return {"cases": cases, "defaults": list(ayarlar.DEFAULTS.items()), "keep_days": ayarlar.KEEP_DAYS}


def main():
    for name, fn in (("guncelleme.json", guncelleme_fixtures), ("ayarlar.json", ayarlar_fixtures), ("ag.json", ag_fixtures), ("packet.json", packet_fixtures), ("siteler.json", siteler_fixtures),
                     ("izleyici.json", izleyici_fixtures)):
        out = os.path.join(HERE, name)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(fn(), f, ensure_ascii=False, indent=0)
        print(f"yazıldı: {out} ({os.path.getsize(out) // 1024} KB)")


if __name__ == "__main__":
    main()
