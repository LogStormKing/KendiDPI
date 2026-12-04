"""
site_testi.py - Listedeki bir sitenin neden açılmadığını bulur ve açan bölme
stratejisini kaydeder.

Adımlar (alan adı başına):
  1. Gerçek adres: şifreli DNS (DoH). Yoksa www.<alan> denenir; o da yoksa "adres yok".
  2. Sistem DNS'i Türk Telekom engel sayfasını mı veriyor?  -> DNS engeli
  3. Gerçek IP'nin 443 portuna TCP bağlantısı               -> olmazsa IP engeli
  4. HTTPS, bölmeden                                         -> açılıyorsa engel yok
  5. HTTPS, sırayla her stratejiyle (KendiDPI açıkken)       -> açanı kaydet
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

import dpi
import siteler

BLOCK_IPS = {"195.175.254.2", "2a01:358:4014:a00::3"}     # Türk Telekom engel sayfası
TIMEOUT = 6.0


@dataclass
class Result:
    domain: str
    host: str = ""                     # gerçekten denenen ad (alan ya da www.alan)
    ip: Optional[str] = None
    dns_blocked: bool = False
    tcp_ok: Optional[bool] = None
    plain_ok: Optional[bool] = None
    strategy: Optional[str] = None     # açan stratejinin adı
    tried: List[str] = field(default_factory=list)
    code: str = ""
    text: str = ""


def verdict(has_address: bool, dns_blocked: bool, tcp_ok, plain_ok, engine_running: bool,
            strategy: Optional[str]) -> Tuple[str, str]:
    """Ölçümlerden (kod, kısa açıklama). Saf fonksiyon, birim testli.
    Kodlar: noaddr, ip, open, fixed, dpi_off, vpn"""
    dns_note = " DNS de engelli (KendiDPI çözüyor)." if dns_blocked else ""
    if not has_address:
        return "noaddr", "Adresi yok (sadece alt alan adları kullanılıyor olabilir), test edilemedi."
    if tcp_ok is False:
        return "ip", "IP engeli: sunucuya hiç bağlanılamıyor. VPN gerekir." + dns_note
    if plain_ok:
        return "open", "Engel yok, bölmeden açılıyor." + dns_note
    if strategy:
        return "fixed", f"DPI engeli, aşıldı ({strategy})." + dns_note
    if not engine_running:
        return "dpi_off", "DPI engeli var. Başlat'a basıp tekrar test et." + dns_note
    return "vpn", "Hiçbir bölme yöntemi açamadı (IP / UDP engeli). VPN gerekir." + dns_note


def _resolve(name: str) -> List[str]:
    try:
        return dpi._doh_resolve(name)
    except Exception:
        return []


def _system_ips(name: str) -> List[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)})
    except Exception:
        return []


def _tcp(ip: str) -> bool:
    try:
        with socket.create_connection((ip, 443), timeout=TIMEOUT):
            return True
    except OSError:
        return False


def _tls(host: str, ip: str, how) -> bool:
    """how: "none" ya da (split, disorder). Sonuç: HTTP yanıtı geldi mi?"""
    key = host.lower()
    dpi.OVERRIDES[key] = how
    try:
        first, _ = dpi._tls_test(host, timeout=TIMEOUT, ip=ip)
        return first.startswith("HTTP/")
    except Exception:
        return False
    finally:
        dpi.OVERRIDES.pop(key, None)


def check_site(domain: str, engine_running: bool, store: siteler.StrategyStore = None,
               save: bool = True) -> Result:
    r = Result(domain=domain)
    host, ips = domain, _resolve(domain)
    if not ips:
        host, ips = "www." + domain, _resolve("www." + domain)
    r.host = host
    if ips:
        r.ip = ips[0]
        r.dns_blocked = bool(set(_system_ips(host)) & BLOCK_IPS)
        r.tcp_ok = _tcp(r.ip)
        if r.tcp_ok:
            r.plain_ok = _tls(host, r.ip, "none")
            if not r.plain_ok and engine_running:
                for name, split, disorder in siteler.STRATEGIES:
                    r.tried.append(name)
                    if _tls(host, r.ip, (split, disorder)):
                        r.strategy = name
                        if save and store is not None:
                            # varsayılan strateji açıyorsa kayda gerek yok
                            first = siteler.STRATEGIES[0]
                            if (split, disorder) == (first[1], first[2]):
                                store.set(domain, None)
                            else:
                                store.set(domain, split, disorder)
                        break
    r.code, r.text = verdict(bool(ips), r.dns_blocked, r.tcp_ok, r.plain_ok, engine_running,
                             r.strategy)
    return r
