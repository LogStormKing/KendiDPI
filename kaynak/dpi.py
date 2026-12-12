"""
dpi.py - Kendi DPI - DPI atlatma + TTL bekçisi aracı (Windows, WinDivert 2.x)

Üç parça birlikte çalışır:

  1) TTL BEKÇİSİ  (guard)
     Bilgisayardan dışarı çıkan ve TTL'i 65 OLMAYAN her paketi yakalar,
     TTL'i 65 yapar ve geri gönderir. Böylece netsh ayarını atlatan bir
     program olsa bile TTL'i farklı paket çıkmaz.
     netsh ayarı doğruysa bu bölüm neredeyse hiç paket görmez (CPU harcamaz).

  2) DPI ATLATMA  (dpi)
     Sadece HTTPS bağlantılarının İLK paketini (TLS ClientHello) yakalar.
     Engelli alan adlarına (domains.txt) giden ClientHello'yu birkaç TCP
     parçasına böler, istenirse ters sırada yollar. DÜŞÜK TTL'Lİ SAHTE PAKET
     KULLANMAZ - hotspot tespitine takılmamak için.

  3) DNS DÜZELTME  (dns)
     Türk Telekom düz DNS sorgularını (UDP 53) 1.1.1.1'e bile gitse ele
     geçirip engel sayfası IP'si döndürüyor. Bu bölüm tüm UDP 53 sorgularını
     yakalar, şifreli DNS (DoH: Cloudflare, olmazsa Google) ile çözer ve yanıtı programa
     geri verir. Discord uygulaması gibi Windows DNS'ini kullanmayan
     programlar için gerekli.

  4) QUIC ENGELİ  (quic)
     UDP 443 (QUIC / HTTP3) paketlerini düşürür. Tarayıcı ve Discord otomatik
     olarak TCP'ye geçer; TCP'de de 2. madde çalışır.

Kullanım (Yönetici olarak):
    python dpi.py                  -> hepsi açık
    python dpi.py --watch          -> sadece izle, hiçbir paketi değiştirme
    python dpi.py --no-dpi         -> sadece TTL bekçisi + QUIC engeli
    python dpi.py --all-domains    -> tüm HTTPS sitelerine bölme uygula
    python dpi.py selftest         -> kurulum ve bağlantı testleri
    python dpi.py ekle             -> uygulama / site ekleme menüsü
    python dpi.py ekle roblox site.com   -> hazır uygulama veya site ekle
    python dpi.py sil site.com     -> listeden çıkar
    python dpi.py liste            -> listeyi göster
domains.txt değişince çalışan araç yeni listeyi kendiliğinden kullanır.
Durdurmak için: Ctrl+C
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import ctypes
import http.client
import json
import logging
import logging.handlers
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request

import izleyici
import packetlib as pl
import siteler

VERSION = "1.2"
FROZEN = getattr(sys, "frozen", False)
# exe olarak paketlendiyse dosyalar (WinDivert, domains.txt, logs) exe'nin yanında aranır
HERE = os.path.dirname(sys.executable if FROZEN else os.path.abspath(__file__))
# Kaynak koddan (kaynak/dpi.py) çalıştırılıyorsa çalışma dosyaları ../KendiDPI içinde
if not os.path.exists(os.path.join(HERE, "WinDivert.dll")):
    _alt = os.path.normpath(os.path.join(HERE, "..", "KendiDPI"))
    if os.path.exists(os.path.join(_alt, "WinDivert.dll")):
        HERE = _alt
LOG_DIR = os.path.join(HERE, "logs")
DEFAULT_DOMAINS_FILE = os.path.join(HERE, "domains.txt")
# Bağlantı izleyici kayıtları: proje kökündeki loglar/ (KendiDPI\ klasörünün yanı).
# Proje dışına kurulduysa (ör. C:\KendiDPI) exe'nin yanındaki loglar/ kullanılır.
_KOK = os.path.dirname(HERE)
LOGLAR_DIR = (os.path.join(_KOK, "loglar") if os.path.isdir(os.path.join(_KOK, "kaynak"))
              else os.path.join(HERE, "loglar"))

log = logging.getLogger("dpi")

# ==========================================================================
# WinDivert 2.x ctypes sarmalayıcısı
# ==========================================================================

WINDIVERT_LAYER_NETWORK = 0
WINDIVERT_LAYER_NETWORK_FORWARD = 1
WINDIVERT_FLAG_SNIFF = 0x0001
WINDIVERT_FLAG_DROP = 0x0002
WINDIVERT_SHUTDOWN_BOTH = 0x3
ADDR_SIZE = 80          # sizeof(WINDIVERT_ADDRESS) WinDivert 2.x'te
MAX_PACKET = 0xFFFF

# Sık görülen hata kodlarının Türkçe açıklaması
WINDIVERT_ERRORS = {
    2: "WinDivert64.sys bulunamadı. WinDivert.dll ile aynı klasörde olmalı.",
    5: "Erişim reddedildi. Programı YÖNETİCİ olarak çalıştır (baslat.bat).",
    87: "Geçersiz filtre/parametre. WinDivert sürümü 2.x olmalı.",
    577: "Sürücü imzası doğrulanamadı (Güvenli Önyükleme / imza sorunu). "
         "WinDivert 2.2.x kullan.",
    654: "Daha önce farklı sürüm bir WinDivert sürücüsü yüklü (ör. eski GoodbyeDPI). "
         "Bilgisayarı yeniden başlat veya 'sc stop WinDivert' çalıştır.",
    1060: "WinDivert servisi yok/yüklenemedi.",
    1275: "Sürücü engellendi. Windows 'Bellek bütünlüğü' (Çekirdek yalıtımı) veya "
          "'Savunmasız sürücü engelleme listesi' WinDivert'i engelliyor olabilir.",
    1753: "Base Filtering Engine (BFE) servisi kapalı. 'sc start BFE' çalıştır.",
}


class WinDivertError(Exception):
    def __init__(self, func: str, code: int):
        self.code = code
        msg = WINDIVERT_ERRORS.get(code, "Bilinmeyen hata")
        super().__init__(f"{func} başarısız (hata {code}): {msg}")


class WinDivert:
    """WinDivert 2.x DLL'i için küçük sarmalayıcı."""

    _dll = None

    @classmethod
    def load(cls):
        if cls._dll is not None:
            return cls._dll
        if os.name != "nt":
            raise RuntimeError("Bu araç sadece Windows'ta çalışır.")
        dll_path = os.path.join(HERE, "WinDivert.dll")
        sys_path = os.path.join(HERE, "WinDivert64.sys")
        if not os.path.exists(dll_path):
            raise RuntimeError(
                f"WinDivert.dll bulunamadı: {dll_path}\n"
                "GoodbyeDPI klasöründeki x86_64 alt klasöründen WinDivert.dll ve "
                "WinDivert64.sys dosyalarını bu klasöre kopyala (README'ye bak).")
        if not os.path.exists(sys_path):
            raise RuntimeError(f"WinDivert64.sys bulunamadı: {sys_path}")
        try:
            os.add_dll_directory(HERE)
        except (AttributeError, OSError):
            pass
        dll = ctypes.WinDLL(dll_path, use_last_error=True)
        if not hasattr(dll, "WinDivertHelperCompileFilter"):
            raise RuntimeError("Bu WinDivert.dll 1.x sürümü. WinDivert 2.x gerekli "
                               "(güncel GoodbyeDPI içindeki DLL 2.2.x'tir).")

        H = ctypes.c_void_p
        dll.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
        dll.WinDivertOpen.restype = H
        dll.WinDivertRecv.argtypes = [H, ctypes.c_void_p, ctypes.c_uint,
                                      ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p]
        dll.WinDivertRecv.restype = ctypes.c_int
        dll.WinDivertSend.argtypes = [H, ctypes.c_void_p, ctypes.c_uint,
                                      ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p]
        dll.WinDivertSend.restype = ctypes.c_int
        dll.WinDivertShutdown.argtypes = [H, ctypes.c_int]
        dll.WinDivertShutdown.restype = ctypes.c_int
        dll.WinDivertClose.argtypes = [H]
        dll.WinDivertClose.restype = ctypes.c_int
        dll.WinDivertHelperCalcChecksums.argtypes = [ctypes.c_void_p, ctypes.c_uint,
                                                     ctypes.c_void_p, ctypes.c_uint64]
        dll.WinDivertHelperCalcChecksums.restype = ctypes.c_int
        dll.WinDivertHelperCompileFilter.argtypes = [
            ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint,
            ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_uint)]
        dll.WinDivertHelperCompileFilter.restype = ctypes.c_int
        cls._dll = dll
        return dll

    @classmethod
    def filter_ok(cls, flt: str, layer: int = WINDIVERT_LAYER_NETWORK):
        dll = cls.load()
        err = ctypes.c_char_p()
        pos = ctypes.c_uint()
        ok = dll.WinDivertHelperCompileFilter(flt.encode(), layer,
                                              None, 0, ctypes.byref(err), ctypes.byref(pos))
        return bool(ok), (err.value.decode(errors="replace") if err.value else ""), pos.value

    def __init__(self, flt: str, priority: int = 0, flags: int = 0,
                 layer: int = WINDIVERT_LAYER_NETWORK):
        self.dll = self.load()
        self.filter = flt
        self.layer = layer
        h = self.dll.WinDivertOpen(flt.encode(), layer, priority, flags)
        if h is None or h == ctypes.c_void_p(-1).value:
            raise WinDivertError("WinDivertOpen", ctypes.get_last_error())
        self.handle = h
        self.closed = False
        self._buf = ctypes.create_string_buffer(MAX_PACKET)
        self._len = ctypes.c_uint()

    def recv(self):
        """(paket_bytes, adres_buffer) döner; kapatıldıysa None."""
        addr = ctypes.create_string_buffer(ADDR_SIZE)
        ok = self.dll.WinDivertRecv(self.handle, self._buf, MAX_PACKET,
                                    ctypes.byref(self._len), addr)
        if not ok:
            if self.closed:
                return None
            code = ctypes.get_last_error()
            if code in (995, 232, 6):   # iptal / kapatıldı
                return None
            raise WinDivertError("WinDivertRecv", code)
        return self._buf.raw[: self._len.value], addr

    def send(self, pkt, addr):
        buf = ctypes.create_string_buffer(bytes(pkt), len(pkt))
        self.dll.WinDivertHelperCalcChecksums(buf, len(pkt), addr, 0)
        sent = ctypes.c_uint()
        if not self.dll.WinDivertSend(self.handle, buf, len(pkt), ctypes.byref(sent), addr):
            raise WinDivertError("WinDivertSend", ctypes.get_last_error())

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.dll.WinDivertShutdown(self.handle, WINDIVERT_SHUTDOWN_BOTH)
            finally:
                self.dll.WinDivertClose(self.handle)


# ==========================================================================
# İstatistikler
# ==========================================================================

class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.guard_fixed = 0
        self.guard_seen_bad = 0          # watch modunda
        self.guard_local_skipped = 0
        self.guard_by_ttl = collections.Counter()
        self.guard_by_target = collections.Counter()
        self.fwd_fixed = 0               # WSL / sanal makineden aktarılan, TTL'i düzeltilen
        self.fwd_seen = 0                # izleme modunda görülen aktarılan
        self.fwd_by_ttl = collections.Counter()
        self.dpi_hello = 0
        self.dpi_split = 0
        self.dpi_unknown_sni = 0
        self.dpi_by_domain = collections.Counter()
        self.dns_answered = 0
        self.dns_cached = 0
        self.dns_failed = 0
        self.errors = 0

    def reset(self):
        self.__init__()

    def snapshot(self) -> str:
        with self.lock:
            top_ttl = ", ".join(f"{t}:{c}" for t, c in self.guard_by_ttl.most_common(5)) or "-"
            top_dom = ", ".join(f"{d}:{c}" for d, c in self.dpi_by_domain.most_common(5)) or "-"
            return (f"[ÖZET] TTL düzeltilen: {self.guard_fixed} | TTL!=65 görülen (izleme): "
                    f"{self.guard_seen_bad} | yerel atlanan: {self.guard_local_skipped} | "
                    f"TTL dağılımı: {top_ttl}\n"
                    f"       Aktarılan (WSL/sanal makine) düzeltilen: {self.fwd_fixed} | "
                    f"görülen (izleme): {self.fwd_seen} | TTL dağılımı: "
                    f"{', '.join(f'{t}:{c}' for t, c in self.fwd_by_ttl.most_common(5)) or '-'}\n"
                    f"       ClientHello: {self.dpi_hello} | bölünen: {self.dpi_split} | "
                    f"SNI'sız bölünen: {self.dpi_unknown_sni} | alan adları: {top_dom}\n"
                    f"       DNS (DoH ile) yanıtlanan: {self.dns_answered} "
                    f"(önbellekten {self.dns_cached}) | DNS hatası: {self.dns_failed} | "
                    f"hata: {self.errors}")


STATS = Stats()

# ==========================================================================
# İşçiler
# ==========================================================================


def guard_worker(wd: WinDivert, ttl: int, watch: bool, stop: threading.Event,
                 forward: bool = False):
    """TTL'i 65 olmayan giden paketleri düzeltir (veya izleme modunda sadece kaydeder).
    forward=True: WSL / sanal makineden bilgisayar üzerinden aktarılan paketler."""
    logged = set()
    tag = "AKTARILAN " if forward else ""
    while not stop.is_set():
        try:
            r = wd.recv()
        except WinDivertError as e:
            log.error("Bekçi: %s", e)
            STATS.errors += 1
            continue
        if r is None:
            break
        pkt, addr = r
        ip = pl.parse_ip(pkt)
        if ip is None or pl.is_local_destination(pkt, ip):
            with STATS.lock:
                STATS.guard_local_skipped += 1
            if not watch:
                _safe_send(wd, pkt, addr)
            continue

        port = _dst_port(pkt, ip)
        key = (ip.ttl, ip.proto, port)
        with STATS.lock:
            if forward:
                STATS.fwd_by_ttl[ip.ttl] += 1
                if watch:
                    STATS.fwd_seen += 1
                else:
                    STATS.fwd_fixed += 1
            else:
                STATS.guard_by_ttl[ip.ttl] += 1
                STATS.guard_by_target[f"{ip.dst}:{port}"] += 1
                if watch:
                    STATS.guard_seen_bad += 1
                else:
                    STATS.guard_fixed += 1
        if key not in logged and len(logged) < 200:
            logged.add(key)
            log.warning("%s%s TTL=%d proto=%s -> %s:%s", tag,
                        "GÖRÜLDÜ (izleme)" if watch else "DÜZELTİLDİ",
                        ip.ttl, _proto_name(ip.proto), ip.dst, port)
        if not watch:
            _safe_send(wd, pl.set_ttl(bytearray(pkt), ttl), addr)


def dpi_worker(wd: WinDivert, args, domains, stop: threading.Event):
    """TLS ClientHello paketlerini engelli alan adları için böler."""
    while not stop.is_set():
        try:
            r = wd.recv()
        except WinDivertError as e:
            log.error("DPI: %s", e)
            STATS.errors += 1
            continue
        if r is None:
            break
        pkt, addr = r
        try:
            out = process_hello(pkt, args, domains.get())
        except Exception as e:                      # asla bağlantıyı düşürme
            log.exception("DPI işleme hatası: %s", e)
            STATS.errors += 1
            out = [pkt]
        for p in out:
            _safe_send(wd, p, addr)


# Site testi geçici olarak bir alan adının stratejisini belirler:
# {"host": "none"} = bölme yok, {"host": ("2,sni", True)} = bu stratejiyle böl.
OVERRIDES = {}
# Site testinin bulduğu, alan adı başına çalışan strateji (stratejiler.json)
STRATEGY_FILE = os.path.join(HERE, "stratejiler.json")
STRATEGY_STORE = siteler.StrategyStore(STRATEGY_FILE)


def process_hello(pkt: bytes, args, domains):
    """Paketi gerekirse bölerek gönderilecek paket listesini döner."""
    t = pl.parse_tcp(pkt)
    if t is None or t.payload_len == 0:
        return [pkt]
    payload = pkt[t.payload_offset:t.payload_offset + t.payload_len]
    hello = pl.parse_client_hello(payload)
    if not hello.is_client_hello:
        return [pkt]
    with STATS.lock:
        STATS.dpi_hello += 1

    split, disorder = args.split, args.disorder
    if hello.sni:
        ov = OVERRIDES.get(hello.sni.lower().rstrip("."))
        if ov == "none":
            return [pkt]
        if ov is not None:
            apply = True
            split, disorder = ov
        else:
            apply = args.all_domains or pl.domain_matches(hello.sni, domains)
            if apply:
                st = STRATEGY_STORE.lookup(hello.sni)
                if st:
                    split, disorder = st
    else:
        # SNI bu pakette yok (büyük ClientHello). Emin olamadığımız için böl.
        apply = args.split_unknown
    if not apply:
        return [pkt]

    sni_len = len(hello.sni) if hello.sni else 2
    positions = pl.resolve_split_positions(split.split(","), t.payload_len,
                                           hello.sni_offset, sni_len)
    if not positions:
        return [pkt]
    pieces = pl.split_tcp_packet(pkt, positions)
    if len(pieces) < 2:
        return [pkt]
    if disorder:
        pieces = pieces[::-1]
    with STATS.lock:
        STATS.dpi_split += 1
        if hello.sni:
            STATS.dpi_by_domain[hello.sni] += 1
        else:
            STATS.dpi_unknown_sni += 1
    if args.verbose:
        log.info("BÖLÜNDÜ %s -> %d parça (konumlar %s%s)", hello.sni or "<SNI yok>",
                 len(pieces), positions, ", ters sıra" if disorder else "")
    return pieces


# ==========================================================================
# DNS düzeltme (UDP 53 -> DoH)
# ==========================================================================

class DohResolver:
    """DNS mesajlarını DoH (RFC 8484) ile çözer; sunucular sırayla denenir, son başarılı
    olandan başlanır. Önbellekli, iş parçacığı güvenli."""

    def __init__(self, servers):
        self.servers = [s.strip() for s in servers if s.strip()]
        self.preferred = 0          # son başarılı sunucu; sorgular ondan başlar
        self.local = threading.local()
        self.cache = {}
        self.lock = threading.Lock()
        self.ctx = ssl.create_default_context()

    def _conn(self, server):
        """(bağlantı, yeni_mi). İş parçacığı başına tek açık bağlantı tutulur."""
        c = getattr(self.local, "conn", None)
        if c is None or getattr(self.local, "server", None) != server:
            c = http.client.HTTPSConnection(server, 443, timeout=5, context=self.ctx)
            self.local.conn, self.local.server = c, server
            return c, True
        return c, False

    def _order(self):
        """Sunucuları son başarılı olandan başlayarak sıralar."""
        p = self.preferred % len(self.servers)
        return self.servers[p:] + self.servers[:p]

    def resolve(self, query: bytes):
        """(yanıt_bytes, önbellekten_mi) döner; başarısızsa istisna fırlatır."""
        key = pl.dns_question_key(query)
        now = time.time()
        with self.lock:
            hit = self.cache.get(key)
            if hit and hit[0] > now:
                return query[:2] + hit[1][2:], True
        last = None
        for server in self._order():
            for _ in range(2):
                c, fresh = self._conn(server)
                try:
                    c.request("POST", "/dns-query", body=query, headers={
                        "content-type": "application/dns-message",
                        "accept": "application/dns-message"})
                    r = c.getresponse()
                    data = r.read()
                    if r.status != 200 or len(data) < 12:
                        raise OSError(f"DoH HTTP {r.status}")
                    resp = query[:2] + data[2:]          # ID'yi orijinal sorguyla eşle
                    ttl = min(pl.dns_min_ttl(resp), 600)
                    with self.lock:
                        if len(self.cache) > 5000:
                            self.cache.clear()
                        self.cache[key] = (now + ttl, resp)
                    if self.servers[self.preferred % len(self.servers)] != server:
                        log.info("DoH sunucusu değişti: %s", server)
                        self.preferred = self.servers.index(server)
                    return resp, False
                except Exception as e:
                    last = e
                    try:
                        c.close()
                    except Exception:
                        pass
                    self.local.conn = None
                    if fresh:
                        break       # yeni bağlantı da olmadı: sunucu yanıt vermiyor, sonrakine geç
                    # eski (kapanmış olabilecek) bağlantıydı: aynı sunucuya bir kez daha dene
        raise last or OSError("DoH başarısız")


def _inbound_addr(addr):
    """Giden paketin adresini 'gelen' olarak işaretlenmiş bir kopyaya çevirir."""
    raw = bytearray(addr.raw)
    flags = struct.unpack_from("<I", raw, 8)[0]
    flags &= ~(1 << 17)      # Outbound = 0
    flags &= ~(1 << 18)      # Loopback = 0
    struct.pack_into("<I", raw, 8, flags)
    return ctypes.create_string_buffer(bytes(raw), ADDR_SIZE)


def dns_worker(wd: WinDivert, resolver: DohResolver, stop: threading.Event):
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="doh")
    warned = [False]

    def answer(pkt, u, addr):
        try:
            resp, cached = resolver.resolve(u.payload)
        except Exception as e:
            with STATS.lock:
                STATS.dns_failed += 1
            if not warned[0]:
                warned[0] = True
                log.warning("DoH çözümleme başarısız (%s). Sorgu olduğu gibi gönderiliyor.", e)
            _safe_send(wd, pkt, addr)
            return
        reply = pl.build_udp_reply(pkt, resp)
        if reply is None:
            _safe_send(wd, pkt, addr)
            return
        with STATS.lock:
            STATS.dns_answered += 1
            if cached:
                STATS.dns_cached += 1
        _safe_send(wd, reply, _inbound_addr(addr))

    try:
        while not stop.is_set():
            try:
                r = wd.recv()
            except WinDivertError as e:
                log.error("DNS: %s", e)
                STATS.errors += 1
                continue
            if r is None:
                break
            pkt, addr = r
            u = pl.parse_udp(pkt)
            if u is None or len(u.payload) < 12:
                _safe_send(wd, pkt, addr)
                continue
            pool.submit(answer, pkt, u, addr)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _safe_send(wd: WinDivert, pkt, addr):
    try:
        wd.send(pkt, addr)
    except WinDivertError as e:
        STATS.errors += 1
        log.error("Gönderme hatası: %s", e)


def _dst_port(pkt: bytes, ip: pl.IPInfo):
    if ip.proto in (pl.PROTO_TCP, pl.PROTO_UDP) and len(pkt) >= ip.header_len + 4:
        return struct.unpack_from("!H", pkt, ip.header_len + 2)[0]
    return "-"


def _proto_name(p: int) -> str:
    return {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(p, str(p))


# ==========================================================================
# Sistem kontrolleri
# ==========================================================================

def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def system_hop_limits():
    """IPv4 ve IPv6 varsayılan TTL / hop limit değerlerini okur. Önce Windows API
    (süreç başlatmadan), olmazsa netsh'in 'Default Hop Limit' satırı."""
    try:
        import ag
        res = ag.read_hop_limits()
        if all(v for v in res.values()):
            return res
    except Exception:
        pass
    res = {}
    for fam in ("ipv4", "ipv6"):
        try:
            out = subprocess.run(["netsh", "int", fam, "show", "global"],
                                 capture_output=True, text=True, timeout=15,
                                 errors="replace").stdout or ""
            m = re.search(r"Default Hop Limit\s*:\s*(\d+)", out) or \
                re.search(r"(\d+)\s*hops", out)
            res[fam] = int(m.group(1)) if m else None
        except Exception:
            res[fam] = None
    return res


def set_system_hop_limits(ttl: int):
    for fam in ("ipv4", "ipv6"):
        subprocess.run(["netsh", "int", fam, "set", "glob", f"defaultcurhoplimit={ttl}"],
                       capture_output=True, text=True, timeout=15, errors="replace")


def load_domains(path: str):
    return siteler.read_domains(path)


class DomainList:
    """domains.txt'i tutar; dosya değişince (en fazla 2 sn'de bir bakar) yeniden okur.
    Böylece site eklemek için aracı yeniden başlatmak gerekmez."""

    def __init__(self, path: str):
        self.path = path
        self._mtime = self._stat()
        self.domains = load_domains(path)
        self._next_check = time.monotonic() + 2

    def _stat(self):
        try:
            return os.stat(self.path).st_mtime_ns
        except OSError:
            return None

    def get(self):
        now = time.monotonic()
        if now >= self._next_check:
            self._next_check = now + 2
            m = self._stat()
            if m != self._mtime:
                self._mtime = m
                try:
                    new = load_domains(self.path)
                except Exception as e:
                    log.warning("domains.txt okunamadı (%s), eski liste kullanılıyor.", e)
                else:
                    log.info("domains.txt değişti: %d alan adı yüklendi (yeniden başlatmaya "
                             "gerek yok).", len(new))
                    self.domains = new
        return self.domains


_LOGGING_READY = False


def setup_logging(verbose: bool, console: bool = True):
    global _LOGGING_READY
    if _LOGGING_READY:
        return
    _LOGGING_READY = True
    os.makedirs(LOG_DIR, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S")
    log.setLevel(logging.DEBUG if verbose else logging.INFO)
    if console and sys.stdout is not None:   # pythonw / arayüz modunda konsol yok
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        log.addHandler(sh)
    fh = logging.handlers.RotatingFileHandler(os.path.join(LOG_DIR, "dpi.log"),
                                              maxBytes=2_000_000, backupCount=3,
                                              encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
    log.addHandler(fh)


# ==========================================================================
# Filtreler
# ==========================================================================

def guard_filter(ttl: int) -> str:
    return (f"outbound and !loopback and "
            f"((ip and ip.TTL != {ttl}) or (ipv6 and ipv6.HopLimit != {ttl}))")


def forward_guard_filter(ttl: int) -> str:
    # Aktarma katmanında "outbound" alanı yok: buradaki her paket zaten dışarı aktarılıyor.
    return f"(ip and ip.TTL != {ttl}) or (ipv6 and ipv6.HopLimit != {ttl})"


DPI_FILTER_FAST = ("outbound and !loopback and tcp.DstPort == 443 and "
                   "tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and "
                   "tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01")
DPI_FILTER_SAFE = "outbound and !loopback and tcp.DstPort == 443 and tcp.PayloadLength > 5"
QUIC_FILTER = "outbound and !loopback and udp.DstPort == 443"
DNS_FILTER = "outbound and !loopback and udp.DstPort == 53"

# Öncelikler: yüksek sayı = önce görür. DPI'nin gönderdiği parçalar bekçiden
# de geçsin diye DPI daha yüksek öncelikte.
PRIO_DNS = 1100
PRIO_DPI = 1000
PRIO_QUIC = 900
PRIO_GUARD = 0


# ==========================================================================
# Ana çalışma
# ==========================================================================

_MUTEX = None


def single_instance() -> bool:
    """Aynı anda iki KendiDPI çalışmasın (paketler iki kez işlenmesin)."""
    global _MUTEX
    if os.name != "nt":
        return True
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        _MUTEX = k32.CreateMutexW(None, False, "Global\\KendiDPI")
        return ctypes.get_last_error() != 183          # ERROR_ALREADY_EXISTS
    except Exception:
        return True


class Engine:
    """Paket işçilerini başlatır / durdurur. Konsol (run) ve arayüz birlikte kullanır."""

    def __init__(self):
        self.handles = []
        self.threads = []
        self.stop_evt = None
        self.domains = None
        self.running = False

    def start(self, args) -> bool:
        """Başarılıysa True. Hataları log'a yazar."""
        if self.running:
            return True
        STATS.reset()
        log.info("Kendi DPI v%s başlıyor (TTL=%d, mod=%s)", VERSION, args.ttl,
                 "İZLEME" if args.watch else "AKTİF")
        if not is_admin():
            log.error("Yönetici yetkisi yok! 'Yönetici olarak çalıştır' ile aç.")
            return False

        hops = system_hop_limits()
        log.info("Sistem varsayılan TTL: IPv4=%s IPv6=%s", hops.get("ipv4"), hops.get("ipv6"))
        if (hops.get("ipv4") != args.ttl or hops.get("ipv6") != args.ttl):
            if args.watch:
                log.warning("Sistem TTL'i %d değil! İzleme modunda çok fazla paket görülecek.",
                            args.ttl)
            else:
                log.warning("Sistem TTL'i %d değil, netsh ile ayarlanıyor...", args.ttl)
                set_system_hop_limits(args.ttl)
                hops = system_hop_limits()
                log.info("Yeni değerler: IPv4=%s IPv6=%s", hops.get("ipv4"), hops.get("ipv6"))
                if hops.get("ipv4") != args.ttl:
                    log.warning("netsh ayarı tutmadı; bekçi tüm trafiği düzeltmek zorunda "
                                "kalacak (CPU kullanımı artar).")

        self.domains = DomainList(args.domains)
        log.info("%d engelli alan adı yüklendi (%s)", len(self.domains.domains),
                 os.path.basename(args.domains))

        try:
            WinDivert.load()
        except RuntimeError as e:
            log.error("%s", e)
            return False

        stop = self.stop_evt = threading.Event()
        handles, threads = self.handles, self.threads
        try:
            # 0) DNS düzeltme
            if not args.no_dns and not args.watch:
                wd = WinDivert(DNS_FILTER, PRIO_DNS)
                handles.append(wd)
                resolver = DohResolver(args.doh.split(","))
                threads.append(threading.Thread(target=dns_worker, args=(wd, resolver, stop),
                                                daemon=True, name="dns"))
                log.info("DNS düzeltme AÇIK (UDP 53 -> DoH %s)", args.doh)

            # 1) DPI
            if not args.no_dpi and not args.watch:
                flt = DPI_FILTER_FAST
                ok, err, _ = WinDivert.filter_ok(flt)
                if not ok:
                    log.warning("Hızlı filtre desteklenmiyor (%s), güvenli filtreye geçiliyor.", err)
                    flt = DPI_FILTER_SAFE
                wd = WinDivert(flt, PRIO_DPI)
                handles.append(wd)
                threads.append(threading.Thread(target=dpi_worker,
                                                args=(wd, args, self.domains, stop),
                                                daemon=True, name="dpi"))
                log.info("DPI atlatma AÇIK (bölme: %s%s)", args.split,
                         ", ters sıra" if args.disorder else "")

            # 2) QUIC
            if not args.no_quic_block and not args.watch:
                handles.append(WinDivert(QUIC_FILTER, PRIO_QUIC, WINDIVERT_FLAG_DROP))
                log.info("QUIC (UDP 443) engeli AÇIK")

            # 3) TTL bekçisi
            if not args.no_guard:
                flags = WINDIVERT_FLAG_SNIFF if args.watch else 0
                wd = WinDivert(guard_filter(args.ttl), PRIO_GUARD, flags)
                handles.append(wd)
                threads.append(threading.Thread(target=guard_worker,
                                                args=(wd, args.ttl, args.watch, stop),
                                                daemon=True, name="guard"))
                log.info("TTL bekçisi AÇIK (%s)", "sadece izleme" if args.watch else "düzeltme")

            # 4) WSL / sanal makine trafiği: bilgisayarın içinden "aktarılan" paketler
            #    yukarıdaki bekçiye görünmez; ayrı katmanda düzeltilir.
            if not args.no_guard and not args.no_forward_guard:
                ftl = args.forward_ttl or args.ttl
                flt = forward_guard_filter(ftl)
                ok, err, _ = WinDivert.filter_ok(flt, WINDIVERT_LAYER_NETWORK_FORWARD)
                if not ok:
                    log.warning("Aktarılan trafik bekçisi açılamadı (filtre: %s).", err)
                else:
                    try:
                        flags = WINDIVERT_FLAG_SNIFF if args.watch else 0
                        wd = WinDivert(flt, PRIO_GUARD, flags, WINDIVERT_LAYER_NETWORK_FORWARD)
                    except WinDivertError as e:
                        log.warning("Aktarılan trafik bekçisi açılamadı: %s", e)
                    else:
                        handles.append(wd)
                        threads.append(threading.Thread(
                            target=guard_worker, args=(wd, ftl, args.watch, stop, True),
                            daemon=True, name="guard-fwd"))
                        log.info("Aktarılan trafik bekçisi AÇIK (WSL / sanal makine, TTL %d, %s)",
                                 ftl, "sadece izleme" if args.watch else "düzeltme")
        except WinDivertError as e:
            log.error("%s", e)
            self._close_all()
            return False

        for th in threads:
            th.start()
        self.running = True
        return True

    def _close_all(self):
        if self.stop_evt:
            self.stop_evt.set()
        for h in self.handles:
            try:
                h.close()
            except Exception:
                pass
        for th in self.threads:
            if th.is_alive():
                th.join(timeout=3)
        self.handles, self.threads = [], []

    def stop(self):
        if not self.running:
            return
        log.info("Durduruluyor...")
        self._close_all()
        self.running = False
        log.info("%s", STATS.snapshot())
        log.info("Kapandı. Paketler artık normal yoldan gidiyor.")


def izleyici_acik(args) -> bool:
    """--no-izleyici verilmediyse ve ayarlar.json'da "izleyici": false değilse True."""
    if getattr(args, "no_izleyici", False):
        return False
    import ayarlar
    return bool(ayarlar.Settings(os.path.join(HERE, "ayarlar.json"))["izleyici"])


def izleyici_olustur(args) -> "izleyici.Izleyici":
    return izleyici.Izleyici(LOGLAR_DIR, ttl=args.ttl)


def run(args):
    setup_logging(args.verbose)
    if not single_instance():
        log.error("KendiDPI zaten çalışıyor (başka bir pencerede ya da gizli açık). "
                  "İkinci kez açmaya gerek yok.")
        return 3
    # İzleyici DPI'dan bağımsız: DPI açılamasa da ölçüm yapar, izleyici hatası DPI'ı durdurmaz
    izl = None
    if izleyici_acik(args):
        try:
            izl = izleyici_olustur(args)
            izl.baslat()
        except Exception as e:
            log.error("Bağlantı izleyici başlatılamadı: %s", e)
            izl = None
    eng = Engine()
    if not eng.start(args):
        if izl:
            izl.durdur()
        return 2
    log.info("Çalışıyor. Durdurmak için Ctrl+C. Log: %s", os.path.join(LOG_DIR, "dpi.log"))
    try:
        last = time.time()
        while True:
            time.sleep(1)
            if time.time() - last >= args.stats_every:
                last = time.time()
                log.info("%s", STATS.snapshot())
    except KeyboardInterrupt:
        pass
    finally:
        eng.stop()
        if izl:
            izl.durdur()
    return 0


def rapor(args) -> int:
    """KendiDPI.exe rapor [--baslangic YYYY-AA-GG] [--bitis YYYY-AA-GG]"""
    import datetime as dt
    try:
        bit = dt.date.fromisoformat(args.bitis) if args.bitis else dt.date.today()
        bas = (dt.date.fromisoformat(args.baslangic) if args.baslangic
               else bit - dt.timedelta(days=6))
    except ValueError:
        print("Tarih biçimi YYYY-AA-GG olmalı, örn: --baslangic 2026-12-01")
        return 1
    if bas > bit:
        bas, bit = bit, bas
    yol, metin = izleyici.rapor_yaz(LOGLAR_DIR, bas, bit)
    print(metin)
    print(f"Rapor kaydedildi: {yol}")
    return 0


# ==========================================================================
# Kendi kendini test
# ==========================================================================

def _tls_test(host: str, timeout: float = 8.0, ip: str = None):
    t0 = time.time()
    ctx = ssl.create_default_context()
    with socket.create_connection((ip or host, 443), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=host) as ss:
            ss.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            first = ss.recv(64).decode(errors="replace").split("\r\n")[0]
    return first, time.time() - t0


def _doh_resolve(name: str):
    req = urllib.request.Request(
        f"https://cloudflare-dns.com/dns-query?name={name}&type=A",
        headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=8) as r:
        data = json.load(r)
    return sorted(a["data"] for a in data.get("Answer", []) if a.get("type") == 1)


def selftest(args):
    print(f"=== Kendi DPI v{VERSION} - Kendi kendini test ===\n")
    results = []

    def item(name, ok, detail=""):
        mark = {True: "[ OK ]", False: "[HATA]", None: "[BİLGİ]"}[ok]
        print(f"{mark} {name}" + (f"\n        {detail}" if detail else ""))
        results.append(ok)

    item("Python sürümü", sys.version_info >= (3, 8) and struct.calcsize("P") == 8,
         f"{sys.version.split()[0]}, {struct.calcsize('P') * 8}-bit (64-bit Python 3.8+ gerekli)")
    if os.name != "nt":
        item("İşletim sistemi", False, "Bu araç sadece Windows'ta çalışır.")
        return 1
    admin = is_admin()
    item("Yönetici yetkisi", admin,
         "" if admin else "baslat.bat ile veya 'Yönetici olarak çalıştır' ile aç.")

    dll = os.path.exists(os.path.join(HERE, "WinDivert.dll"))
    sysf = os.path.exists(os.path.join(HERE, "WinDivert64.sys"))
    item("WinDivert dosyaları", dll and sysf,
         "" if dll and sysf else "WinDivert.dll ve WinDivert64.sys bu klasörde olmalı.")

    hops = system_hop_limits()
    ok = hops.get("ipv4") == args.ttl and hops.get("ipv6") == args.ttl
    item(f"Sistem TTL = {args.ttl}", ok,
         f"IPv4={hops.get('ipv4')} IPv6={hops.get('ipv6')}" +
         ("" if ok else "  -> 'python dpi.py' bunu otomatik düzeltir."))

    if admin and dll and sysf:
        try:
            WinDivert.load()
            for name, flt in (("Bekçi filtresi", guard_filter(args.ttl)),
                              ("DPI hızlı filtresi", DPI_FILTER_FAST),
                              ("QUIC filtresi", QUIC_FILTER)):
                good, err, pos = WinDivert.filter_ok(flt)
                item(name, good, "" if good else f"{err} (konum {pos})")
            good, err, pos = WinDivert.filter_ok(forward_guard_filter(args.forward_ttl or args.ttl),
                                                 WINDIVERT_LAYER_NETWORK_FORWARD)
            item("Aktarılan trafik (WSL) bekçi filtresi", good,
                 "" if good else f"{err} (konum {pos})")
            wd = WinDivert("false", 0, WINDIVERT_FLAG_SNIFF)
            wd.close()
            item("WinDivert sürücüsü yüklenebiliyor", True)
        except (RuntimeError, WinDivertError) as e:
            item("WinDivert sürücüsü yüklenebiliyor", False, str(e))

    # Paket mantığı (kendi içinde)
    try:
        import tests.test_packetlib as tp   # noqa
        tp.run_all(quiet=True)
        item("Paket işleme birim testleri", True)
    except Exception as e:
        item("Paket işleme birim testleri", False, repr(e))

    # DNS
    domains = load_domains(args.domains)
    item("Engelli alan adı listesi", len(domains) > 0, f"{len(domains)} alan adı")
    try:
        sys_ips = sorted({ai[4][0] for ai in socket.getaddrinfo("discord.com", 443, socket.AF_INET)})
    except Exception as e:
        sys_ips = []
        item("Sistem DNS: discord.com", False, repr(e))
    try:
        doh_ips = _doh_resolve("discord.com")
    except Exception as e:
        doh_ips = []
        item("DoH (Cloudflare) DNS sorgusu", None, f"yapılamadı: {e!r}")
    if sys_ips:
        if doh_ips and not set(sys_ips) & set(doh_ips):
            item("Sistem DNS: discord.com", False,
                 f"Sistem: {sys_ips} / Gerçek: {doh_ips}  -> DNS zehirlenmiş olabilir. "
                 "dns_doh_ac.bat çalıştır.")
        else:
            item("Sistem DNS: discord.com", True, f"{sys_ips}")

    # Düz DNS (UDP 53) operatör tarafından ele geçiriliyor mu?
    try:
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sk.settimeout(5)
        sk.sendto(pl.build_dns_query("discord.com", qid=0x4242), ("1.1.1.1", 53))
        plain_ips = sorted(pl.parse_dns_a_records(sk.recv(4096)))
        sk.close()
        if doh_ips and not set(plain_ips) & set(doh_ips):
            item("Düz DNS (UDP 53 -> 1.1.1.1): discord.com", False,
                 f"Cevap: {plain_ips}  -> Operatör düz DNS'i ele geçiriyor. baslat.bat "
                 "AÇIKKEN bu satır OK olmalı (DNS düzeltme). Kapalıyken HATA normal.")
        else:
            item("Düz DNS (UDP 53 -> 1.1.1.1): discord.com", True, f"{plain_ips}")
    except Exception as e:
        item("Düz DNS (UDP 53 -> 1.1.1.1): discord.com", False, repr(e))

    # Bağlantı testleri (sistem DNS'i ile)
    for host in ("www.google.com", "discord.com", "gateway.discord.gg"):
        try:
            first, dt = _tls_test(host)
            item(f"HTTPS bağlantısı: {host}", True, f"{first}  ({dt:.2f} sn)")
        except Exception as e:
            item(f"HTTPS bağlantısı: {host}", False,
                 f"{type(e).__name__}: {e}  -> DNS mi DPI mı? Aşağıdaki 'DPI testi' satırına bak.")

    # DPI testi: DNS'ten bağımsız, gerçek Discord IP'sine doğrudan bağlan.
    # Bu satır OK ise DPI atlatma çalışıyor; sorun sadece DNS'tedir.
    if doh_ips:
        try:
            first, dt = _tls_test("discord.com", ip=doh_ips[0])
            item(f"DPI testi (gerçek IP {doh_ips[0]})", True, f"{first}  ({dt:.2f} sn)")
        except Exception as e:
            item(f"DPI testi (gerçek IP {doh_ips[0]})", False,
                 f"{type(e).__name__}: {e}  -> dpi.py (baslat.bat) açık mı? Açıksa "
                 "README'deki --disorder / --split denemelerine geç.")

    # Çakışabilecek programlar
    try:
        tasks = subprocess.run(["tasklist"], capture_output=True, text=True, timeout=15,
                               errors="replace").stdout.lower()
        for proc, note in (("goodbyedpi.exe", "GoodbyeDPI açık: düşük TTL'li sahte paket "
                                              "gönderebilir, bu araçla birlikte KULLANMA."),
                           ("winws.exe", "zapret (winws) açık: çakışabilir.")):
            if proc in tasks:
                item(f"Çalışan program: {proc}", False, note)
    except Exception:
        pass

    fails = sum(1 for r in results if r is False)
    print(f"\nSonuç: {fails} hata." if fails else "\nSonuç: her şey yolunda görünüyor.")
    return 1 if fails else 0


# ==========================================================================

# ==========================================================================
# Uygulama / site ekleme (domains.txt yönetimi)
# ==========================================================================

LEARN_FILTER = DPI_FILTER_FAST
PRIO_LEARN = 2000            # DPI'den önce görsün (orijinal, bölünmemiş ClientHello)

# Öğrenme modunda varsayılan olarak seçilmeyecek, her uygulamanın kullandığı genel servisler
_COMMON_BASES = {
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com",
    "gvt2.com", "doubleclick.net", "googlesyndication.com", "google-analytics.com",
    "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "msn.com", "bing.com",
    "office.com", "office.net", "skype.com", "azure.com", "azureedge.net", "msedge.net",
    "cloudflare.com", "cloudflare-dns.com", "akamaihd.net", "akamaized.net", "akamai.net",
    "amazonaws.com", "cloudfront.net", "fastly.net", "mozilla.com", "mozilla.net",
    "mozilla.org", "firefox.com", "apple.com", "icloud.com", "digicert.com", "sentry.io",
    "nvidia.com", "github.com", "githubusercontent.com", "anthropic.com", "claude.ai",
}


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def _say_added(added, skipped) -> int:
    for d in added:
        print(f"  [+] {d}")
    for d in skipped:
        print(f"  [=] {d} (zaten listede)")
    return len(added)


def _saved_note():
    print("Kaydedildi. KendiDPI açıksa birkaç saniye içinde kendiliğinden uygular, "
          "yeniden başlatmaya gerek yok.")
    print("Uygulama zaten açıksa onu bir kez kapatıp aç (eski bağlantılar etkilenmez).")


def add_items(path: str, items) -> int:
    """'roblox', 'site.com', 'https://...' karışık listesini ekler. Hata sayısını döner."""
    errors = added = 0
    for item in items:
        preset = siteler.find_preset(item)
        if preset:
            print(f"{preset}:")
            added += _say_added(*siteler.add_domains(path, siteler.PRESETS[preset],
                                                     section=preset))
            continue
        d = siteler.normalize(item)
        if not d:
            print(f"  [!] '{item}' geçerli bir adres değil, atlandı.")
            errors += 1
            continue
        added += _say_added(*siteler.add_domains(path, [d]))
    if added:
        _saved_note()
    return errors


def remove_items(path: str, items) -> int:
    errors = 0
    for item in items:
        preset = siteler.find_preset(item)
        targets = siteler.PRESETS[preset] if preset else [siteler.normalize(item)]
        if not targets[0]:
            print(f"  [!] '{item}' geçerli bir adres değil.")
            errors += 1
            continue
        removed = siteler.remove_domains(path, targets)
        if removed:
            for d in removed:
                print(f"  [-] {d}")
        else:
            print(f"  [!] '{item}' listede yok.")
            errors += 1
    return errors


def show_list(path: str):
    with open(path, encoding="utf-8-sig") as f:
        lines = f.read().splitlines()
    section = None
    items = []
    for line in lines:
        st = line.strip()
        if st.startswith("# ---"):
            section = st.strip("#- ").strip()
            continue
        d = st.split("#", 1)[0].strip()
        if d:
            items.append((section or "Diğer", d))
    if not items:
        print("  Liste boş.")
        return
    cur = object()
    for sec, d in items:
        if sec != cur:
            print(f"\n  {sec}:")
            cur = sec
        print(f"    {d}")
    print(f"\n  Toplam {len(items)} alan adı  ({path})")


class Learner:
    """Giden HTTPS bağlantılarının alan adlarını (SNI) dinler; hiçbir paketi değiştirmez."""

    def __init__(self):
        self.seen = collections.Counter()
        self.lock = threading.Lock()
        self.wd = None
        self.th = None

    def start(self):
        """Hata olursa RuntimeError (Türkçe açıklamalı) fırlatır."""
        if not is_admin():
            raise RuntimeError("Öğrenme modu yönetici izni ister. KendiDPI'yi yönetici olarak aç.")
        try:
            WinDivert.load()
            ok, _, _ = WinDivert.filter_ok(LEARN_FILTER)
            self.wd = WinDivert(LEARN_FILTER if ok else DPI_FILTER_SAFE, PRIO_LEARN,
                                WINDIVERT_FLAG_SNIFF)
        except (RuntimeError, WinDivertError) as e:
            raise RuntimeError(f"Dinleme başlatılamadı: {e}")
        self.th = threading.Thread(target=self._loop, daemon=True, name="learn")
        self.th.start()

    def _loop(self):
        wd = self.wd
        while True:
            try:
                r = wd.recv()
            except WinDivertError:
                if wd.closed:
                    return
                continue
            if r is None:
                return
            pkt = r[0]
            t = pl.parse_tcp(pkt)
            if t is None or t.payload_len == 0:
                continue
            h = pl.parse_client_hello(pkt[t.payload_offset:t.payload_offset + t.payload_len])
            if h.is_client_hello and h.sni:
                with self.lock:
                    self.seen[h.sni.lower().rstrip(".")] += 1

    def snapshot(self):
        with self.lock:
            return dict(self.seen)

    def stop(self):
        if self.wd:
            self.wd.close()
        if self.th:
            self.th.join(timeout=2)


def learn_groups(hosts, existing):
    """Görülenleri gruplar: (yeni gruplar, zaten listede olan kökler). Gruplar:
    [(kök, sayı, [alt alanlar], genel_servis_mi)]"""
    groups = [g + (g[0] in _COMMON_BASES,) for g in siteler.group_seen(hosts)
              if not siteler.covered(g[0], existing)]
    already = sorted({siteler.base_domain(h) for h in hosts if siteler.covered(h, existing)})
    return groups, already


def learn(path: str) -> int:
    """Uygulamanın bağlandığı HTTPS alan adlarını dinleyip kullanıcıya seçtirir."""
    lr = Learner()
    try:
        lr.start()
    except RuntimeError as e:
        print(f"[!] {e}")
        return 2
    print("\nDinleniyor. Şimdi eklemek istediğin uygulamayı AÇ ve biraz kullan")
    print("(giriş yap, bir oyuna/sayfaya gir). Uygulama zaten açıksa kapatıp yeniden aç.")
    print("En iyi sonuç için KendiDPI açık olsun. Bitince buraya dönüp Enter'a bas.")
    _ask("\n[Enter] ile dinlemeyi bitir... ")
    lr.stop()
    hosts = lr.snapshot()
    groups, already = learn_groups(hosts, siteler.read_domains(path))
    if already:
        print("\nZaten listede olanlar: " + ", ".join(already))
    if not groups:
        print("\nYeni alan adı görülmedi. Uygulamayı dinleme sırasında açtığından emin ol.")
        print("Not: Bazı uygulamalar sadece UDP kullanır; onları bu yöntemle açmak mümkün değil.")
        return 0

    print("\nGörülen yeni alan adları (çok görülenden aza):")
    suggest = []
    for i, (base, count, subs, common) in enumerate(groups, 1):
        if not common:
            suggest.append(i)
        ex = ", ".join(subs[:3]) + (" ..." if len(subs) > 3 else "")
        print(f"  {i:2}) {base:<28} {count:>4} bağlantı   {'(genel servis) ' if common else ''}{ex}")
    print("\nEklemek istediklerinin numaralarını yaz (ör: 1 3 4).")
    print(f"  Enter = önerilenler ({' '.join(map(str, suggest)) or 'yok'}),  'h' = hepsi,  "
          "0 = hiçbiri")
    ans = _ask("Seçim: ").lower()
    if ans == "0":
        print("Hiçbir şey eklenmedi.")
        return 0
    if ans in ("h", "hepsi"):
        pick = list(range(1, len(groups) + 1))
    elif not ans:
        pick = suggest
    else:
        pick = [int(x) for x in re.findall(r"\d+", ans) if 1 <= int(x) <= len(groups)]
    if not pick:
        print("Hiçbir şey eklenmedi.")
        return 0
    name = _ask("Bu uygulamanın adı (bölüm başlığı için, boş = 'Kendi eklemelerin'): ")
    section = re.sub(r"[#\r\n]", "", name).strip() or siteler.CUSTOM_SECTION
    if _say_added(*siteler.add_domains(path, [groups[i - 1][0] for i in pick], section=section)):
        _saved_note()
    return 0


_NO_EXIT_PAUSE = False


def menu(path: str) -> int:
    global _NO_EXIT_PAUSE
    _NO_EXIT_PAUSE = True              # menüden "0" ile çıkınca ayrıca Enter bekleme
    while True:
        status = siteler.preset_status(path)
        print("\n========  Kendi DPI - Uygulama / Site Ekle  ========")
        print(f"Liste: {path}")
        print("  1) Hazır uygulama ekle / çıkar")
        print("  2) Site adresi yaz (ör: roblox.com veya https://site.com/sayfa)")
        print("  3) Uygulamayı öğret  (açarsın, bağlandığı adresleri kendisi bulur)")
        print("  4) Listeyi göster")
        print("  5) Listeden çıkar")
        print("  0) Çıkış")
        c = _ask("Seçim: ")
        if c in ("", "0", "q"):
            return 0
        if c == "1":
            names = list(siteler.PRESETS)
            for i, n in enumerate(names, 1):
                have, total = status[n]
                mark = ("[ekli]" if have == total else
                        f"[kısmen {have}/{total}]" if have else "")
                print(f"  {i}) {n:<14} {mark}")
            ans = _ask("Numara(lar) (ör: 2 3), çıkarmak için başına '-' (ör: -2): ")
            for tok in ans.split():
                neg = tok.startswith("-")
                if not tok.lstrip("-").isdigit() or not 1 <= int(tok.lstrip("-")) <= len(names):
                    print(f"  [!] '{tok}' geçersiz.")
                    continue
                n = names[int(tok.lstrip("-")) - 1]
                if neg:
                    print(f"{n} çıkarılıyor:")
                    remove_items(path, [n])
                else:
                    add_items(path, [n])
        elif c == "2":
            ans = _ask("Adres(ler), boşluk veya virgülle ayır: ")
            add_items(path, [x for x in re.split(r"[\s,]+", ans) if x])
        elif c == "3":
            learn(path)
        elif c == "4":
            show_list(path)
        elif c == "5":
            ans = _ask("Çıkarılacak alan adı(lar) veya uygulama adı: ")
            remove_items(path, [x for x in re.split(r"[\s,]+", ans) if x])
        else:
            print("  Geçersiz seçim.")


def manage(args) -> int:
    path = args.domains
    if args.command == "liste":
        show_list(path)
        return 0
    if args.command == "sil":
        if not args.items:
            print("Kullanım: KendiDPI.exe sil site.com [başka.com ...]")
            return 1
        return 1 if remove_items(path, args.items) else 0
    # ekle
    if not args.items:
        return menu(path)
    if [i.lower() for i in args.items] in (["ogren"], ["öğren"]):
        return learn(path)
    return 1 if add_items(path, args.items) else 0


def _fix_console():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def build_parser():
    ap = argparse.ArgumentParser(
        description="Kendi DPI atlatma + TTL bekçisi. Argümansız açılınca pencere gelir.")
    ap.add_argument("command", nargs="?", default="run",
                    choices=["run", "selftest", "ekle", "sil", "liste", "rapor"],
                    help="run (varsayılan), selftest, ekle [uygulama/site ... | ogren], "
                         "sil site, liste, rapor")
    ap.add_argument("items", nargs="*", help="ekle/sil için uygulama adları veya adresler")
    ap.add_argument("--ttl", type=int, default=65, help="hedef TTL (varsayılan 65)")
    ap.add_argument("--watch", action="store_true",
                    help="sadece izle: TTL'i 65 olmayan giden paketleri raporla, hiçbir şeyi değiştirme")
    ap.add_argument("--no-guard", action="store_true", help="TTL bekçisini kapat")
    ap.add_argument("--no-forward-guard", action="store_true",
                    help="WSL / sanal makineden aktarılan trafiğin TTL bekçisini kapat")
    ap.add_argument("--forward-ttl", type=int, default=0,
                    help="aktarılan paketlere yazılacak TTL (varsayılan --ttl). Windows "
                         "aktarırken TTL'i sonradan düşürüyorsa 66 dene (README)")
    ap.add_argument("--no-dpi", action="store_true", help="DPI atlatmayı kapat")
    ap.add_argument("--no-quic-block", action="store_true", help="QUIC (UDP 443) engelini kapat")
    ap.add_argument("--no-dns", action="store_true", help="DNS düzeltmeyi (UDP 53 -> DoH) kapat")
    ap.add_argument("--doh", default="1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4",
                    help="DoH sunucuları (IP veya ad), virgülle, sırayla denenir. Varsayılan "
                         "Cloudflare, yanıt vermezse Google")
    ap.add_argument("--all-domains", action="store_true",
                    help="listedekiler yerine TÜM HTTPS sitelerine bölme uygula")
    ap.add_argument("--no-split-unknown", dest="split_unknown", action="store_false",
                    help="SNI'ı görülemeyen ClientHello'ları bölme")
    ap.add_argument("--split", default="1,midsni",
                    help="bölme noktaları: sayı (byte), 'sni' veya 'midsni'. Örn: 1,midsni")
    ap.add_argument("--disorder", action="store_true", help="parçaları ters sırada gönder")
    ap.add_argument("--domains", default=DEFAULT_DOMAINS_FILE, help="alan adı listesi dosyası")
    ap.add_argument("--no-izleyici", action="store_true",
                    help="bağlantı izleyiciyi (ping kaydı, loglar/) bu çalıştırmada kapat")
    ap.add_argument("--baslangic", help="rapor: başlangıç günü YYYY-AA-GG (varsayılan: 7 gün önce)")
    ap.add_argument("--bitis", help="rapor: bitiş günü YYYY-AA-GG (varsayılan: bugün)")
    ap.add_argument("--stats-every", type=int, default=60, help="özet aralığı (sn)")
    ap.add_argument("-v", "--verbose", action="store_true", help="her bölmeyi logla")
    ap.add_argument("--hidden", action="store_true",
                    help="penceresiz çalış (kapatmak için: taskkill /F /IM KendiDPI.exe)")
    ap.add_argument("--konsol", action="store_true", help="pencere yerine konsolda çalış")
    ap.add_argument("--tepsi", action="store_true",
                    help="pencereyi göstermeden sistem tepsisinde başla (Windows açılışı için)")
    return ap


def main(argv=None):
    global _NO_EXIT_PAUSE
    import contextlib
    import io
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "--guncelle-uygula":
        # Güncellemede exe'nin geçici kopyası olarak çalışır: pencere / konsol açmaz.
        _NO_EXIT_PAUSE = True
        import guncelleme
        return guncelleme.apply_main(argv[1:])
    ap = build_parser()
    try:                                   # önce sessizce çözümle: pencere mi konsol mu?
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            args = ap.parse_args(argv)
    except SystemExit:
        args = None                        # hata / --help: konsolda gösterilecek
    gui = (os.name == "nt" and args is not None and args.command == "run"
           and "run" not in argv and not (args.watch or args.hidden or args.konsol))
    if not gui and not (args is not None and args.hidden):
        import gui_ortak
        gui_ortak.ensure_console()
    _fix_console()
    if args is None:
        args = ap.parse_args(argv)
    if args.hidden and os.name == "nt":
        try:
            hwnd = ctypes.windll.kernel32.GetConsoleWindow()
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 0)   # SW_HIDE
        except Exception:
            pass
    if args.forward_ttl and not (1 <= args.forward_ttl <= 255):
        ap.error("--forward-ttl 1..255 arasında olmalı")
    if not (1 <= args.ttl <= 255):
        ap.error("--ttl 1..255 arasında olmalı")
    if args.items and args.command not in ("ekle", "sil"):
        ap.error("fazla argüman: " + " ".join(args.items))
    if args.command == "selftest":
        return selftest(args)
    if args.command in ("ekle", "sil", "liste"):
        return manage(args)
    if args.command == "rapor":
        return rapor(args)
    if gui:
        _NO_EXIT_PAUSE = True
        import arayuz
        return arayuz.main(args)
    return run(args)


if __name__ == "__main__":
    _code = main()
    if (FROZEN and not _NO_EXIT_PAUSE and "--hidden" not in sys.argv
            and sys.stdin and sys.stdin.isatty()):
        try:
            input("\nKapatmak için Enter'a bas...")
        except Exception:
            pass
    sys.exit(_code)
