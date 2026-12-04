"""
ag.py - Bağlı olunan ağı okur: varsayılan ağ geçidi, bağdaştırıcı, Wi-Fi adı (SSID),
gelen/giden bayt. Telefon hotspot'u mu, tahmin eder. Ağ değiştirmez, sadece okur.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
from typing import Dict, Optional

# Tek PowerShell çağrısında hepsi: her ~10 sn'de bir çalışır.
_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
if ($r) {
  $a = Get-NetAdapter -InterfaceIndex $r.ifIndex
  $s = Get-NetAdapterStatistics -Name $a.Name
  "gw=$($r.NextHop)"
  "if=$($a.Name)"
  "rx=$($s.ReceivedBytes)"
  "tx=$($s.SentBytes)"
}
netsh wlan show interfaces
"""

# Telefonların varsayılan hotspot adlarında geçen kelimeler
_PHONE_WORDS = re.compile(
    r"iphone|android|galaxy|samsung|redmi|xiaomi|poco|huawei|honor|oppo|realme|pixel|"
    r"oneplus|vivo|tecno|infinix|nokia|motorola|moto |general mobile|gm \d|reeder|casper",
    re.I)


def parse_netinfo(text: str) -> Dict[str, object]:
    """PowerShell + netsh çıktısını sözlüğe çevirir:
    {"gw": "172.20.10.1", "iface": "Wi-Fi", "rx": 123, "tx": 45, "ssid": "Ad"}"""
    info: Dict[str, object] = {"gw": None, "iface": None, "rx": None, "tx": None, "ssid": None}
    for line in text.splitlines():
        s = line.strip()
        for key, name in (("gw=", "gw"), ("if=", "iface")):
            if s.startswith(key) and s[len(key):]:
                info[name] = s[len(key):]
        for key in ("rx", "tx"):
            if s.startswith(key + "="):
                try:
                    info[key] = int(s[3:])
                except ValueError:
                    pass
        m = re.match(r"^SSID\s*:\s*(.+)$", s)          # "BSSID" satırı eşleşmez
        if m and info["ssid"] is None:
            info["ssid"] = m.group(1).strip()
    return info


def read_netinfo(timeout: float = 15) -> Dict[str, object]:
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS],
                             capture_output=True, text=True, timeout=timeout,
                             encoding="utf-8", errors="replace").stdout or ""
    except Exception:
        out = ""
    return parse_netinfo(out)


def hotspot_reason(info: Dict[str, object], marked=(), unmarked=()) -> Optional[str]:
    """Bu ağ telefon hotspot'u mu? Öyleyse kısa bir gerekçe, değilse None.
    Kullanıcının işaretlemesi tahminden önce gelir."""
    ssid = (info.get("ssid") or "").strip()
    if ssid and ssid in unmarked:
        return None
    if ssid and ssid in marked:
        return "işaretli ağ"
    gw = info.get("gw") or ""
    try:
        ip = ipaddress.ip_address(gw)
    except ValueError:
        ip = None
    if ip is not None:
        if ip in ipaddress.ip_network("172.20.10.0/28"):
            return "iPhone hotspot adresi"
        if ip in ipaddress.ip_network("192.168.43.0/24"):
            return "Android hotspot adresi"
    if ssid and _PHONE_WORDS.search(ssid):
        return "telefon adlı Wi-Fi"
    return None


def fmt_bytes(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


class Counter:
    """Bağdaştırıcı sayaçlarından aradaki farkı hesaplar. Bağdaştırıcı değişirse
    ya da sayaç sıfırlanırsa o ölçüm atlanır."""

    def __init__(self):
        self.last = None              # (iface, rx, tx)
        self.rx = 0
        self.tx = 0

    def update(self, info) -> int:
        """Yeni ölçüm ekler, bu aralıkta geçen toplam baytı döner."""
        iface, rx, tx = info.get("iface"), info.get("rx"), info.get("tx")
        if iface is None or rx is None or tx is None:
            self.last = None
            return 0
        delta = 0
        if self.last and self.last[0] == iface and rx >= self.last[1] and tx >= self.last[2]:
            drx, dtx = rx - self.last[1], tx - self.last[2]
            self.rx += drx
            self.tx += dtx
            delta = drx + dtx
        self.last = (iface, rx, tx)
        return delta
