"""Yeni özelliklerin testleri: ağ / hotspot, ayarlar, dışa-içe aktarma, site başına
strateji, site testi kararları. Yönetici / ağ gerekmez.
Çalıştır:  python -m tests.test_ozellikler"""

import argparse
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ag  # noqa: E402
import ayarlar  # noqa: E402
import siteler  # noqa: E402
from tests.test_packetlib import ipv4_tcp, real_client_hello  # noqa: E402

NETSH_TR = """
gw=172.20.10.1
if=Wi-Fi
rx=1000
tx=200

Sistemde 1 arabirim var:

    Ad                     : Wi-Fi
    Açıklama               : MediaTek Wi-Fi 6E MT7922
    Durum                  : bağlı
    SSID                   : Ornek iPhone
    BSSID                  : aa:bb:cc:dd:ee:ff
    Sinyal                 : 90%
"""


def _tmpdir():
    return tempfile.mkdtemp(prefix="kd_test_")


# ---------------------------------------------------------------- ağ
def test_parse_netinfo():
    i = ag.parse_netinfo(NETSH_TR)
    assert i == {"gw": "172.20.10.1", "iface": "Wi-Fi", "rx": 1000, "tx": 200,
                 "ssid": "Ornek iPhone"}, i
    assert ag.parse_netinfo("") == {"gw": None, "iface": None, "rx": None, "tx": None,
                                    "ssid": None}


def test_hotspot_reason():
    base = {"gw": "192.168.1.1", "ssid": "SUPERONLINE_1234"}
    assert ag.hotspot_reason(base) is None
    assert ag.hotspot_reason({**base, "gw": "172.20.10.1"}) == "iPhone hotspot adresi"
    assert ag.hotspot_reason({**base, "gw": "192.168.43.1"}) == "Android hotspot adresi"
    assert ag.hotspot_reason({**base, "ssid": "Galaxy S24+ 1A2B"}) == "telefon adlı Wi-Fi"
    assert ag.hotspot_reason(base, marked=["SUPERONLINE_1234"]) == "işaretli ağ"
    # kullanıcı "hotspot değil" dediyse tahmin geçersiz
    assert ag.hotspot_reason({"gw": "172.20.10.1", "ssid": "Ev"}, unmarked=["Ev"]) is None
    assert ag.hotspot_reason({"gw": None, "ssid": None}) is None


def test_counter():
    c = ag.Counter()
    assert c.update({"iface": "Wi-Fi", "rx": 100, "tx": 10}) == 0
    assert c.update({"iface": "Wi-Fi", "rx": 600, "tx": 60}) == 550
    assert (c.rx, c.tx) == (500, 50)
    assert c.update({"iface": "Ethernet", "rx": 5, "tx": 5}) == 0      # bağdaştırıcı değişti
    assert c.update({"iface": "Ethernet", "rx": 1, "tx": 1}) == 0      # sayaç sıfırlandı
    assert c.update({"iface": None, "rx": None, "tx": None}) == 0
    assert ag.fmt_bytes(1536) == "2 KB" and ag.fmt_bytes(3 * 1024 ** 3) == "3.0 GB"


def test_usb_tethering():
    r = ag.hotspot_reason
    usb = {"gw": "10.0.0.1", "ssid": None}
    for desc in ("Remote NDIS based Internet Sharing Device",
                 "SAMSUNG Mobile USB Remote NDIS Network Device",
                 "UsbNcm Host Device",
                 "Apple Mobile Device Ethernet"):
        assert r({**usb, "desc": desc}) == "USB tethering", desc
    # telefon olmayan USB / kablolu bağdaştırıcılar hotspot sayılmaz
    for desc in ("Realtek USB GbE Family Controller", "Intel(R) Ethernet Connection I219-V",
                 "ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter", None):
        assert r({**usb, "desc": desc}) is None, desc
    assert r({"gw": "192.168.42.129", "ssid": None}) == "Android USB tethering adresi"
    # kullanıcı Wi-Fi'yi "hotspot değil" diye işaretlediyse açıklama da geçersiz
    assert r({"gw": "10.0.0.1", "ssid": "Ev", "desc": "Remote NDIS"}, unmarked=["Ev"]) is None


def test_ttl_alarm():
    s = ag.ttl_state
    assert s({"ipv4": 65, "ipv6": 65}, 65) is True
    assert s({"ipv4": 128, "ipv6": 65}, 65) is False
    assert s({"ipv4": 65, "ipv6": 128}, 65) is False
    assert s({"ipv4": 65, "ipv6": None}, 65) is True          # IPv6 yoksa IPv4'e bakılır
    assert s({"ipv4": None, "ipv6": None}, 65) is None
    d = ag.ttl_drifted
    assert d(True, False)                                       # 65 -> 128: alarm
    assert not d(None, False)                                   # ilk okuma: alarm yok
    assert not d(False, False) and not d(True, True) and not d(False, True)
    assert not d(True, None)                                    # okunamadı: alarm yok


def test_doh_failover():
    """İlk sunucu yanıt vermezse sonrakine geçilir ve sonraki sorgular doğrudan
    çalışan sunucuya gider."""
    import struct
    import dpi

    query = struct.pack("!HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0) + \
        b"\x07discord\x03com\x00" + struct.pack("!HH", 1, 1)
    answer = struct.pack("!HHHHHH", 0, 0x8180, 1, 1, 0, 0) + query[12:] + \
        b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([162, 159, 1, 1])
    calls = []

    class Resp:
        status = 200

        def read(self):
            return answer

    class Conn:
        def __init__(self, server):
            self.server = server

        def request(self, *a, **k):
            calls.append(self.server)
            if self.server == "olu":
                raise OSError("zaman aşımı")

        def getresponse(self):
            return Resp()

        def close(self):
            pass

    r = dpi.DohResolver(["olu", "canli"])
    r._conn = lambda server: (Conn(server), True)
    resp, cached = r.resolve(query)
    assert resp[:2] == query[:2] and not cached              # ID orijinal sorguyla aynı
    assert calls == ["olu", "canli"], calls                   # ölü sunucu bir kez denendi
    calls.clear()
    r.cache.clear()
    r.resolve(query)
    assert calls == ["canli"], calls                          # artık doğrudan çalışan
    assert r.resolve(query)[1] is True                        # önbellek


def test_windows_api_readers():
    """Gerçek sistemden okuma (sadece Windows; ağ / yönetici gerekmez)."""
    if sys.platform != "win32":
        return
    info = ag.read_netinfo()
    assert set(info) >= {"gw", "iface", "rx", "tx", "ssid"}, info
    hops = ag.read_hop_limits()
    assert all(isinstance(v, int) and 1 <= v <= 255 for v in hops.values()), hops
    names = ag.process_names()
    assert os.path.basename(sys.executable).lower() in names


# ---------------------------------------------------------------- ayarlar
def test_settings():
    d = _tmpdir()
    p = os.path.join(d, "ayarlar.json")
    s = ayarlar.Settings(p)
    assert s["tray_on_close"] is True and s["hotspot_ssids"] == []
    s.add_usage(100, day="2026-12-01")
    s.add_usage(50, day="2026-12-01")
    s.mark_ssid("Telefon", True)
    s.mark_ssid("Telefon", False)                     # diğer listeye geçer
    s.set("tray_on_close", False)
    s2 = ayarlar.Settings(p)
    assert s2["usage"] == {"2026-12-01": 150}
    assert s2["hotspot_ssids"] == [] and s2["not_hotspot_ssids"] == ["Telefon"]
    assert s2["tray_on_close"] is False
    # bozuk / yanlış tipli değerler varsayılana döner
    with open(p, "w", encoding="utf-8") as f:
        json.dump({"tray_on_close": "evet", "bilinmeyen": 1}, f)
    assert ayarlar.Settings(p)["tray_on_close"] is True
    for i in range(40):
        s2.add_usage(1, day=f"2026-01-{i + 1:02d}" if i < 31 else f"2026-02-{i - 30:02d}")
    assert len(s2["usage"]) == ayarlar.KEEP_DAYS


def test_task_xml():
    xml = ayarlar._TASK_XML.format(user="PC\\burak", cmd="C:\\KendiDPI\\KendiDPI.exe",
                                   args="--tepsi", wd="C:\\KendiDPI")
    assert "<DisallowStartIfOnBatteries>false" in xml and "HighestAvailable" in xml
    assert ayarlar._xml_escape('a&"<b>') == "a&amp;&quot;&lt;b&gt;"
    assert ayarlar.TASK_NAME != "KendiDPI"           # ayarlayıcı eski görevi bu adla siliyor


# ---------------------------------------------------------------- dışa / içe aktarma
def test_export_import():
    d = _tmpdir()
    src = os.path.join(d, "domains.txt")
    with open(src, "w", encoding="utf-8") as f:
        f.write("eski.com\n\n# --- Discord ---\ndiscord.com\n\n# --- Yeni Oyun ---\noyun.com\n"
                "cdn-oyun.net\n\n# --- Bos ---\n")
    assert siteler.read_sections(src) == [("Diğer", ["eski.com"]), ("Discord", ["discord.com"]),
                                          ("Yeni Oyun", ["oyun.com", "cdn-oyun.net"])]
    out = os.path.join(d, "paylas.txt")
    assert siteler.export_sections(src, out, names=["Yeni Oyun"]) == 2
    dst = os.path.join(d, "hedef.txt")
    with open(dst, "w", encoding="utf-8") as f:
        f.write("# --- Kendi eklemelerin ---\noyun.com\n")
    res = siteler.import_file(dst, out)
    assert res == [("Yeni Oyun", ["cdn-oyun.net"], ["oyun.com"])], res
    assert siteler.read_sections(dst)[-1] == ("Yeni Oyun", ["cdn-oyun.net"])
    # geçersiz satırlar atlanır
    bad = os.path.join(d, "bozuk.txt")
    with open(bad, "w", encoding="utf-8") as f:
        f.write("# --- X ---\nhttps://www.Site.com/a\nbu bir adres degil\n")
    assert siteler.import_file(dst, bad) == [("X", ["site.com"], [])]


# ---------------------------------------------------------------- strateji
def test_strategy_store():
    d = _tmpdir()
    st = siteler.StrategyStore(os.path.join(d, "stratejiler.json"))
    assert st.lookup("discord.com") is None
    st.set("discord.com", "2,sni", True)
    st.set("cdn.discord.com", "1,sni,midsni", True)
    assert st.lookup("gateway.discord.com") == ("2,sni", True)
    assert st.lookup("a.cdn.discord.com") == ("1,sni,midsni", True)     # en uzun eşleşme
    assert st.lookup("notdiscord.com") is None
    st.set("discord.com", None)
    assert st.lookup("gateway.discord.com") is None
    assert siteler.StrategyStore(os.path.join(d, "stratejiler.json")).lookup(
        "x.cdn.discord.com") == ("1,sni,midsni", True)


def _args(**kw):
    a = argparse.Namespace(all_domains=False, split_unknown=True, split="1,midsni",
                           disorder=False, verbose=False)
    a.__dict__.update(kw)
    return a


def test_process_hello_strategies():
    import dpi
    d = _tmpdir()
    old_store = dpi.STRATEGY_STORE
    dpi.STRATEGY_STORE = siteler.StrategyStore(os.path.join(d, "s.json"))
    try:
        pkt = ipv4_tcp(real_client_hello("gateway.discord.gg"))
        normal = dpi.process_hello(pkt, _args(), ["discord.gg"])
        assert len(normal) >= 2
        assert len(dpi.process_hello(pkt, _args(), ["roblox.com"])) == 1   # listede değil
        # kayıtlı strateji: ters sıra
        dpi.STRATEGY_STORE.set("discord.gg", "1,midsni", True)
        rev = dpi.process_hello(pkt, _args(), ["discord.gg"])
        assert rev == normal[::-1]
        # test geçersiz kılması: bölme yok / listede olmasa da böl
        dpi.OVERRIDES["gateway.discord.gg"] = "none"
        assert dpi.process_hello(pkt, _args(), ["discord.gg"]) == [pkt]
        dpi.OVERRIDES["gateway.discord.gg"] = ("1,midsni", False)
        assert dpi.process_hello(pkt, _args(), []) == normal
    finally:
        dpi.OVERRIDES.clear()
        dpi.STRATEGY_STORE = old_store


# ---------------------------------------------------------------- site testi
def test_verdict():
    from site_testi import verdict
    assert verdict(False, False, None, None, True, None)[0] == "noaddr"
    assert verdict(True, False, False, None, True, None)[0] == "ip"
    assert verdict(True, True, True, True, False, None)[0] == "open"
    assert "DNS de engelli" in verdict(True, True, True, True, False, None)[1]
    assert verdict(True, False, True, False, True, "2,sni ters") == \
        ("fixed", "DPI engeli, aşıldı (2,sni ters).")
    assert verdict(True, False, True, False, False, None)[0] == "dpi_off"
    assert verdict(True, False, True, False, True, None)[0] == "vpn"


def test_check_site_flow():
    """Ağ yerine sahte ölçümlerle check_site'ın adım sırası ve kaydı."""
    import site_testi as T
    d = _tmpdir()
    store = siteler.StrategyStore(os.path.join(d, "s.json"))
    calls = []
    saved = (T._resolve, T._system_ips, T._tcp, T._tls)
    T._resolve = lambda n: [] if n == "oyun.com" else ["1.2.3.4"]           # www'ye düşer
    T._system_ips = lambda n: ["195.175.254.2"]
    T._tcp = lambda ip: True

    def tls(host, ip, how):
        calls.append((host, how))
        return how == ("2,sni", True)
    T._tls = tls
    try:
        r = T.check_site("oyun.com", engine_running=True, store=store)
        assert r.host == "www.oyun.com" and r.dns_blocked and r.code == "fixed", r
        assert calls[0] == ("www.oyun.com", "none") and r.strategy == "2,sni ters"
        assert store.lookup("www.oyun.com") == ("2,sni", True)
        calls.clear()
        r = T.check_site("oyun.com", engine_running=False, store=store)
        assert r.code == "dpi_off" and calls == [("www.oyun.com", "none")]
    finally:
        T._resolve, T._system_ips, T._tcp, T._tls = saved


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"[ OK ] {t.__name__}")
    print(f"{len(tests)} test geçti.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
