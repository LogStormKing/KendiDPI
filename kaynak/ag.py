"""
ag.py - Bağlı olunan ağı okur: varsayılan ağ geçidi, bağdaştırıcı, Wi-Fi adı (SSID),
gelen/giden bayt. Telefon hotspot'u (Wi-Fi ya da USB tethering) mu, tahmin eder.
Ağ değiştirmez, sadece okur.

Okuma doğrudan Windows API'siyle yapılır (iphlpapi.dll, wlanapi.dll): her ~10 sn'de
bir powershell.exe / netsh başlatılmaz. API okuması bir sebeple başarısız olursa eski
PowerShell + netsh yoluna düşülür.

Aynı yolla sistemin varsayılan TTL'i (netsh yerine) ve çalışan süreçlerin adları
(tasklist yerine) da okunur.
"""

from __future__ import annotations

import ctypes
import ipaddress
import re
import subprocess
import sys
import uuid
from ctypes import wintypes as wt
from typing import Dict, List, Optional

# Telefonların varsayılan hotspot adlarında geçen kelimeler
_PHONE_WORDS = re.compile(
    r"iphone|android|galaxy|samsung|redmi|xiaomi|poco|huawei|honor|oppo|realme|pixel|"
    r"oneplus|vivo|tecno|infinix|nokia|motorola|moto |general mobile|gm \d|reeder|casper",
    re.I)

# Telefonun USB ile internet paylaşırken (USB tethering) bilgisayarda görünen bağdaştırıcı
# açıklamaları. Genel "USB Ethernet" (ör. Realtek USB GbE dönüştürücü) BİLEREK yok:
# o bir telefon değil, kablolu ağdır.
#   Android: "Remote NDIS based Internet Sharing Device", "SAMSUNG Mobile USB Remote NDIS
#            Network Device", yeni Android'lerde NCM: "UsbNcm Host Device"
#   iPhone:  "Apple Mobile Device Ethernet"
_USB_TETHER = re.compile(r"remote ndis|\brndis\b|usbncm|usb ncm|apple mobile device ethernet",
                         re.I)


# ---------------------------------------------------------------- eski yol (yedek)

# Tek PowerShell çağrısında hepsi. Sadece API okuması başarısız olursa kullanılır.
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


def _read_netinfo_ps(timeout: float = 15) -> Dict[str, object]:
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS],
                             capture_output=True, text=True, timeout=timeout,
                             encoding="utf-8", errors="replace").stdout or ""
    except Exception:
        out = ""
    return parse_netinfo(out)


# ---------------------------------------------------------------- Windows API yapıları

AF_INET, AF_INET6 = 2, 23
IF_TYPE_IEEE80211 = 71
IF_OPER_STATUS_UP = 1
ERROR_BUFFER_OVERFLOW = 111
GAA_FLAGS = 0x2 | 0x4 | 0x8 | 0x80     # SKIP_ANYCAST | SKIP_MULTICAST | SKIP_DNS | INCLUDE_GATEWAYS


class _SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class _GATEWAY(ctypes.Structure):
    pass


_GATEWAY._fields_ = [("Length", wt.ULONG), ("Reserved", wt.DWORD),
                     ("Next", ctypes.POINTER(_GATEWAY)), ("Address", _SOCKET_ADDRESS)]


class _ADAPTER(ctypes.Structure):
    """IP_ADAPTER_ADDRESSES_LH'nin Luid'e kadar olan kısmı (gerisi kullanılmıyor;
    yapı API'nin ayırdığı bellekten işaretçiyle okunduğu için eksik tanım güvenli)."""


_ADAPTER._fields_ = [
    ("Length", wt.ULONG), ("IfIndex", wt.DWORD),
    ("Next", ctypes.POINTER(_ADAPTER)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.c_void_p),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", wt.ULONG),
    ("Flags", wt.ULONG),
    ("Mtu", wt.ULONG),
    ("IfType", wt.ULONG),
    ("OperStatus", ctypes.c_int),
    ("Ipv6IfIndex", wt.ULONG),
    ("ZoneIndices", wt.ULONG * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_uint64),
    ("ReceiveLinkSpeed", ctypes.c_uint64),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", ctypes.POINTER(_GATEWAY)),
    ("Ipv4Metric", wt.ULONG),
    ("Ipv6Metric", wt.ULONG),
    ("Luid", ctypes.c_uint64),
]


class _MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wt.ULONG),
        ("InterfaceGuid", ctypes.c_ubyte * 16),
        ("Alias", ctypes.c_wchar * 257),
        ("Description", ctypes.c_wchar * 257),
        ("PhysicalAddressLength", wt.ULONG),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", wt.ULONG),
        ("Type", wt.ULONG),
        ("TunnelType", ctypes.c_int),
        ("MediaType", ctypes.c_int),
        ("PhysicalMediumType", ctypes.c_int),
        ("AccessType", ctypes.c_int),
        ("DirectionType", ctypes.c_int),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", ctypes.c_int),
        ("AdminStatus", ctypes.c_int),
        ("MediaConnectState", ctypes.c_int),
        ("NetworkGuid", ctypes.c_ubyte * 16),
        ("ConnectionType", ctypes.c_int),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


class _WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [("InterfaceGuid", ctypes.c_ubyte * 16),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", ctypes.c_int)]


class _WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", wt.DWORD), ("dwIndex", wt.DWORD),
                ("InterfaceInfo", _WLAN_INTERFACE_INFO * 1)]


class _WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    """Başı: durum, mod, profil adı, sonra WLAN_ASSOCIATION_ATTRIBUTES'in başındaki
    DOT11_SSID. Gerisi kullanılmıyor."""
    _fields_ = [("isState", ctypes.c_int),
                ("wlanConnectionMode", ctypes.c_int),
                ("strProfileName", ctypes.c_wchar * 256),
                ("uSSIDLength", wt.ULONG),
                ("ucSSID", ctypes.c_ubyte * 32)]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD),
                ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


_IS_WIN = sys.platform == "win32"
if _IS_WIN and ctypes.sizeof(ctypes.c_void_p) == 8:
    # Elle yazılmış düzenin Windows başlıklarıyla aynı olduğunu doğrula (x64).
    assert ctypes.sizeof(_MIB_IF_ROW2) == 1352, ctypes.sizeof(_MIB_IF_ROW2)
    assert _MIB_IF_ROW2.InOctets.offset == 1208 and _MIB_IF_ROW2.OutOctets.offset == 1280
    assert _WLAN_CONNECTION_ATTRIBUTES.uSSIDLength.offset == 520


def _guid_str(raw) -> str:
    """Bellekteki GUID baytlarını '{XXXXXXXX-...}' biçimine çevirir."""
    return "{" + str(uuid.UUID(bytes_le=bytes(raw))).upper() + "}"


def _sockaddr_ipv4(sa: _SOCKET_ADDRESS) -> Optional[str]:
    if not sa.lpSockaddr or sa.iSockaddrLength < 8:
        return None
    raw = ctypes.string_at(sa.lpSockaddr, 8)
    if int.from_bytes(raw[0:2], "little") != AF_INET:
        return None
    return str(ipaddress.IPv4Address(raw[4:8]))


# ---------------------------------------------------------------- API okumaları

def _adapters() -> List[dict]:
    """Çalışan (Up) ve IPv4 ağ geçidi olan bağdaştırıcılar."""
    iphlp = ctypes.WinDLL("iphlpapi")
    size = wt.ULONG(16 * 1024)
    for _ in range(4):
        buf = ctypes.create_string_buffer(size.value)
        rc = iphlp.GetAdaptersAddresses(AF_INET, GAA_FLAGS, None, buf, ctypes.byref(size))
        if rc != ERROR_BUFFER_OVERFLOW:
            break
    if rc != 0:
        raise OSError(f"GetAdaptersAddresses hata kodu {rc}")
    out = []
    p = ctypes.cast(buf, ctypes.POINTER(_ADAPTER))
    while p:
        a = p.contents
        gw = None
        g = a.FirstGatewayAddress
        while g and gw is None:
            ip = _sockaddr_ipv4(g.contents.Address)
            if ip and ip != "0.0.0.0":
                gw = ip
            g = g.contents.Next
        if a.OperStatus == IF_OPER_STATUS_UP and gw:
            out.append({"gw": gw, "iface": a.FriendlyName, "desc": a.Description,
                        "type": a.IfType, "metric": a.Ipv4Metric, "luid": a.Luid,
                        "guid": (a.AdapterName or b"").decode("ascii", "replace").upper()})
        p = a.Next
    return out


def _if_counters(luid: int):
    row = _MIB_IF_ROW2()
    row.InterfaceLuid = luid
    rc = ctypes.WinDLL("iphlpapi").GetIfEntry2(ctypes.byref(row))
    if rc != 0:
        return None, None
    return int(row.InOctets), int(row.OutOctets)


def _wifi_ssid(adapter_guid: str) -> Optional[str]:
    """Bağdaştırıcının bağlı olduğu Wi-Fi adı. Windows 11 24H2+ konum izni yoksa SSID'yi
    gizleyebilir; o zaman profil adına (genelde SSID ile aynı) düşülür."""
    try:
        wlan = ctypes.WinDLL("wlanapi")
    except OSError:
        return None                       # Wi-Fi hizmeti / kartı yok
    handle, ver = wt.HANDLE(), wt.DWORD()
    if wlan.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(handle)) != 0:
        return None
    try:
        plist = ctypes.POINTER(_WLAN_INTERFACE_INFO_LIST)()
        if wlan.WlanEnumInterfaces(handle, None, ctypes.byref(plist)) != 0:
            return None
        try:
            n = plist.contents.dwNumberOfItems
            items = ctypes.cast(ctypes.addressof(plist.contents.InterfaceInfo),
                                ctypes.POINTER(_WLAN_INTERFACE_INFO))
            for i in range(n):
                info = items[i]
                if _guid_str(info.InterfaceGuid) != adapter_guid:
                    continue
                size, data = wt.DWORD(), ctypes.c_void_p()
                guid = (ctypes.c_ubyte * 16)(*info.InterfaceGuid)
                # 7 = wlan_intf_opcode_current_connection
                if wlan.WlanQueryInterface(handle, ctypes.byref(guid), 7, None,
                                           ctypes.byref(size), ctypes.byref(data), None) != 0:
                    return None
                try:
                    attr = ctypes.cast(data, ctypes.POINTER(_WLAN_CONNECTION_ATTRIBUTES)).contents
                    n_ssid = min(attr.uSSIDLength, 32)
                    ssid = bytes(attr.ucSSID[:n_ssid]).decode("utf-8", "replace").strip()
                    return ssid or attr.strProfileName.strip() or None
                finally:
                    wlan.WlanFreeMemory(data)
        finally:
            wlan.WlanFreeMemory(plist)
    finally:
        wlan.WlanCloseHandle(handle, None)
    return None


def _read_netinfo_api() -> Dict[str, object]:
    info: Dict[str, object] = {"gw": None, "iface": None, "rx": None, "tx": None,
                               "ssid": None, "desc": None}
    adapters = _adapters()
    if not adapters:
        return info
    a = min(adapters, key=lambda x: x["metric"])       # en düşük metrik = varsayılan yol
    info.update(gw=a["gw"], iface=a["iface"], desc=a["desc"])
    info["rx"], info["tx"] = _if_counters(a["luid"])
    if a["type"] == IF_TYPE_IEEE80211:
        info["ssid"] = _wifi_ssid(a["guid"])
    return info


def read_netinfo(timeout: float = 15) -> Dict[str, object]:
    """{"gw", "iface", "rx", "tx", "ssid", "desc"} döner. Önce Windows API, olmazsa
    PowerShell."""
    if _IS_WIN:
        try:
            return _read_netinfo_api()
        except Exception:
            pass
    return _read_netinfo_ps(timeout)


def read_hop_limits() -> Dict[str, Optional[int]]:
    """Sistemin varsayılan TTL'i (IPv4) ve hop limit'i (IPv6), netsh çalıştırmadan.
    MIB_IPSTATS'in ikinci alanı dwDefaultTTL."""
    res: Dict[str, Optional[int]] = {}
    iphlp = ctypes.WinDLL("iphlpapi")
    for fam, af in (("ipv4", AF_INET), ("ipv6", AF_INET6)):
        stats = (wt.DWORD * 23)()
        rc = iphlp.GetIpStatisticsEx(ctypes.byref(stats), af)
        res[fam] = int(stats[1]) if rc == 0 else None
    return res


def process_names() -> List[str]:
    """Çalışan süreçlerin exe adları (küçük harf), tasklist çalıştırmadan."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)              # TH32CS_SNAPPROCESS
    if not snap or snap == wt.HANDLE(-1).value:
        raise OSError("CreateToolhelp32Snapshot başarısız")
    names = []
    try:
        e = _PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = k32.Process32FirstW(wt.HANDLE(snap), ctypes.byref(e))
        while ok:
            names.append(e.szExeFile.lower())
            ok = k32.Process32NextW(wt.HANDLE(snap), ctypes.byref(e))
    finally:
        k32.CloseHandle(wt.HANDLE(snap))
    return names


# ---------------------------------------------------------------- yorumlama

def hotspot_reason(info: Dict[str, object], marked=(), unmarked=()) -> Optional[str]:
    """Bu ağ telefon hotspot'u mu? Öyleyse kısa bir gerekçe, değilse None.
    Kullanıcının işaretlemesi tahminden önce gelir."""
    ssid = (info.get("ssid") or "").strip()
    if ssid and ssid in unmarked:
        return None
    if ssid and ssid in marked:
        return "işaretli ağ"
    if _USB_TETHER.search(info.get("desc") or ""):
        return "USB tethering"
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
        if ip in ipaddress.ip_network("192.168.42.0/24"):
            return "Android USB tethering adresi"
    if ssid and _PHONE_WORDS.search(ssid):
        return "telefon adlı Wi-Fi"
    return None


def ttl_state(hops: Dict[str, Optional[int]], ttl: int) -> Optional[bool]:
    """Sistem TTL'i hedefte mi? Okunamadıysa None (bilinmiyor)."""
    v4, v6 = hops.get("ipv4"), hops.get("ipv6")
    if v4 is None:
        return None
    return v4 == ttl and (v6 is None or v6 == ttl)


def ttl_drifted(prev: Optional[bool], now: Optional[bool]) -> bool:
    """Doğruyken bozulduysa True. İlk okuma ya da okunamayan ölçüm alarm üretmez:
    başlangıçta yanlış olan TTL'i zaten uyarı şeridi ve hotspot bildirimi gösterir."""
    return prev is True and now is False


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
