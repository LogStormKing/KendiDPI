"""
packetlib.py - İşletim sisteminden bağımsız paket işleme fonksiyonları.

Bu dosyada WinDivert'e bağlı hiçbir şey yok; bu sayede yönetici izni olmadan
test edilebilir (tests/test_packetlib.py).

Desteklenenler:
  * IPv4 / IPv6 başlık okuma, TTL / Hop Limit değiştirme
  * TCP / UDP / ICMP / ICMPv6 checksum hesaplama
  * TLS ClientHello içinden SNI (alan adı) okuma - eksik (parçalı) paketlerde de
  * TCP yükünü (payload) birden fazla segmente bölme
  * "Bu paket yerel ağa mı gidiyor?" kontrolü (TTL bekçisi için)
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58

# Bölünmüş parçaların her biri en fazla bu kadar TCP yükü taşır.
# (Windows büyük paketleri LSO ile tek parça verebilir; 1500 MTU'yu aşmamak için.)
MAX_SEGMENT_PAYLOAD = 1200


# --------------------------------------------------------------------------
# Yardımcılar
# --------------------------------------------------------------------------

def _ones_complement_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for (word,) in struct.iter_unpack("!H", data):
        total += word
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _checksum(data: bytes) -> int:
    return (~_ones_complement_sum(data)) & 0xFFFF


# --------------------------------------------------------------------------
# Paket ayrıştırma
# --------------------------------------------------------------------------

@dataclass
class IPInfo:
    version: int           # 4 veya 6
    header_len: int        # IP başlık uzunluğu (byte)
    proto: int             # üst katman protokolü (6=TCP, 17=UDP ...)
    src: str
    dst: str
    ttl: int               # IPv4 TTL veya IPv6 Hop Limit
    total_len: int         # paketin toplam uzunluğu (byte)


def parse_ip(pkt: bytes) -> Optional[IPInfo]:
    """IP başlığını okur. Tanınmayan / bozuk paket için None döner."""
    if len(pkt) < 20:
        return None
    version = pkt[0] >> 4
    if version == 4:
        ihl = (pkt[0] & 0x0F) * 4
        if ihl < 20 or len(pkt) < ihl:
            return None
        total_len = struct.unpack_from("!H", pkt, 2)[0]
        return IPInfo(
            version=4,
            header_len=ihl,
            proto=pkt[9],
            src=str(ipaddress.IPv4Address(pkt[12:16])),
            dst=str(ipaddress.IPv4Address(pkt[16:20])),
            ttl=pkt[8],
            total_len=total_len,
        )
    if version == 6:
        if len(pkt) < 40:
            return None
        payload_len = struct.unpack_from("!H", pkt, 4)[0]
        # Uzantı başlıklarını (extension headers) desteklemiyoruz;
        # next header TCP/UDP/ICMPv6 değilse proto'yu olduğu gibi bırakırız.
        return IPInfo(
            version=6,
            header_len=40,
            proto=pkt[6],
            src=str(ipaddress.IPv6Address(pkt[8:24])),
            dst=str(ipaddress.IPv6Address(pkt[24:40])),
            ttl=pkt[7],
            total_len=40 + payload_len,
        )
    return None


@dataclass
class TCPInfo:
    ip: IPInfo
    offset: int            # TCP başlığının paket içindeki başlangıcı
    header_len: int
    src_port: int
    dst_port: int
    seq: int
    flags: int
    payload_offset: int    # TCP yükünün paket içindeki başlangıcı
    payload_len: int


def parse_tcp(pkt: bytes) -> Optional[TCPInfo]:
    ip = parse_ip(pkt)
    if ip is None or ip.proto != PROTO_TCP:
        return None
    off = ip.header_len
    if len(pkt) < off + 20:
        return None
    hdr_len = (pkt[off + 12] >> 4) * 4
    if hdr_len < 20 or len(pkt) < off + hdr_len:
        return None
    src_port, dst_port, seq = struct.unpack_from("!HHI", pkt, off)
    end = min(ip.total_len, len(pkt))
    payload_offset = off + hdr_len
    return TCPInfo(
        ip=ip,
        offset=off,
        header_len=hdr_len,
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        flags=pkt[off + 13],
        payload_offset=payload_offset,
        payload_len=max(0, end - payload_offset),
    )


# --------------------------------------------------------------------------
# Checksum'lar
# --------------------------------------------------------------------------

def _pseudo_header(pkt: bytes, ip: IPInfo, l4_len: int) -> bytes:
    if ip.version == 4:
        return pkt[12:16] + pkt[16:20] + struct.pack("!BBH", 0, ip.proto, l4_len)
    return pkt[8:24] + pkt[24:40] + struct.pack("!IxxxB", l4_len, ip.proto)


def fix_checksums(pkt: bytearray) -> bytearray:
    """IPv4 başlık checksum'ını ve TCP/UDP/ICMP(v6) checksum'ını yeniden hesaplar."""
    ip = parse_ip(bytes(pkt))
    if ip is None:
        return pkt
    if ip.version == 4:
        pkt[10:12] = b"\x00\x00"
        struct.pack_into("!H", pkt, 10, _checksum(bytes(pkt[: ip.header_len])))
    off = ip.header_len
    end = min(ip.total_len, len(pkt))
    l4 = bytes(pkt[off:end])
    if ip.proto == PROTO_TCP and len(l4) >= 20:
        csum_pos = off + 16
        pkt[csum_pos:csum_pos + 2] = b"\x00\x00"
        l4 = bytes(pkt[off:end])
        c = _checksum(_pseudo_header(bytes(pkt), ip, len(l4)) + l4)
        struct.pack_into("!H", pkt, csum_pos, c)
    elif ip.proto == PROTO_UDP and len(l4) >= 8:
        csum_pos = off + 6
        pkt[csum_pos:csum_pos + 2] = b"\x00\x00"
        l4 = bytes(pkt[off:end])
        c = _checksum(_pseudo_header(bytes(pkt), ip, len(l4)) + l4) or 0xFFFF
        struct.pack_into("!H", pkt, csum_pos, c)
    elif ip.proto == PROTO_ICMP and ip.version == 4 and len(l4) >= 4:
        csum_pos = off + 2
        pkt[csum_pos:csum_pos + 2] = b"\x00\x00"
        struct.pack_into("!H", pkt, csum_pos, _checksum(bytes(pkt[off:end])))
    elif ip.proto == PROTO_ICMPV6 and ip.version == 6 and len(l4) >= 4:
        csum_pos = off + 2
        pkt[csum_pos:csum_pos + 2] = b"\x00\x00"
        l4 = bytes(pkt[off:end])
        struct.pack_into("!H", pkt, csum_pos,
                         _checksum(_pseudo_header(bytes(pkt), ip, len(l4)) + l4))
    return pkt


def checksums_ok(pkt: bytes) -> bool:
    """Testler için: paketin checksum'ları doğru mu?"""
    return bytes(fix_checksums(bytearray(pkt))) == bytes(pkt)


# --------------------------------------------------------------------------
# TTL bekçisi
# --------------------------------------------------------------------------

_LOCAL_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
)]
_LOCAL_V6 = [ipaddress.ip_network(n) for n in (
    "::1/128", "::/128", "fe80::/10", "fc00::/7", "ff00::/8",
)]

# IPv6 Neighbor Discovery mesajları (RS, RA, NS, NA, Redirect) hop limit 255
# olmak ZORUNDA; değiştirirsek IPv6 bozulur.
_ND_TYPES = {133, 134, 135, 136, 137}


def is_local_destination(pkt: bytes, ip: Optional[IPInfo] = None) -> bool:
    """Paket telefonun ötesine (operatöre) gitmiyorsa True.

    Yerel ağ, link-local, multicast, broadcast vb. paketlerin TTL'ine dokunmayız:
    bunlar operatöre ulaşmaz, bazılarının TTL'i protokol gereği sabittir.
    """
    ip = ip or parse_ip(pkt)
    if ip is None:
        return True
    addr = ipaddress.ip_address(ip.dst)
    nets = _LOCAL_V4 if ip.version == 4 else _LOCAL_V6
    if any(addr in n for n in nets):
        return True
    if ip.version == 6 and ip.proto == PROTO_ICMPV6 and len(pkt) > 40:
        if pkt[40] in _ND_TYPES:
            return True
    return False


def set_ttl(pkt: bytearray, ttl: int) -> bytearray:
    """IPv4 TTL / IPv6 Hop Limit değerini değiştirir, checksum'ı düzeltir."""
    v = pkt[0] >> 4
    if v == 4:
        pkt[8] = ttl
        ihl = (pkt[0] & 0x0F) * 4
        pkt[10:12] = b"\x00\x00"
        struct.pack_into("!H", pkt, 10, _checksum(bytes(pkt[:ihl])))
    elif v == 6:
        pkt[7] = ttl  # IPv6'da başlık checksum'ı yok; TCP/UDP checksum'ı hop limit'i içermez.
    return pkt


# --------------------------------------------------------------------------
# TLS ClientHello / SNI
# --------------------------------------------------------------------------

@dataclass
class HelloInfo:
    is_client_hello: bool
    sni: Optional[str]           # bulunamadıysa None
    sni_offset: Optional[int]    # SNI isminin TCP yükü içindeki başlangıcı
    truncated: bool              # ClientHello bu pakette bitmiyor mu?


def parse_client_hello(payload: bytes) -> HelloInfo:
    """TCP yükünün başındaki TLS ClientHello'dan SNI'ı çıkarır.

    ClientHello birden çok TCP paketine bölünmüş olabilir (ör. Chrome'un
    büyük post-quantum ClientHello'su). Bu durumda bu paketteki kısmı okuruz;
    SNI bu pakette değilse sni=None, truncated=True döner.
    """
    not_hello = HelloInfo(False, None, None, False)
    if len(payload) < 6 or payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
        return not_hello

    rec_len = struct.unpack_from("!H", payload, 3)[0]
    data_end = len(payload)
    truncated = data_end < 5 + rec_len

    p = 5 + 4          # TLS kayıt başlığı (5) + handshake başlığı (4)
    p += 2 + 32        # client_version + random

    def need(n: int) -> bool:
        return p + n <= data_end

    try:
        if not need(1):
            return HelloInfo(True, None, None, True)
        p += 1 + payload[p]                       # session_id
        if not need(2):
            return HelloInfo(True, None, None, True)
        p += 2 + struct.unpack_from("!H", payload, p)[0]   # cipher_suites
        if not need(1):
            return HelloInfo(True, None, None, True)
        p += 1 + payload[p]                       # compression_methods
        if not need(2):
            return HelloInfo(True, None, None, truncated)
        p += 2                                    # extensions_length
        while need(4):
            ext_type, ext_len = struct.unpack_from("!HH", payload, p)
            p += 4
            if ext_type == 0x0000:                # server_name
                # list_len(2) name_type(1) name_len(2) name
                if p + 5 > data_end:
                    return HelloInfo(True, None, None, True)
                name_len = struct.unpack_from("!H", payload, p + 3)[0]
                name_off = p + 5
                if name_off + name_len > data_end:
                    # İsim paket sınırında bölünmüş; ofset yine de işe yarar.
                    return HelloInfo(True, None, name_off, True)
                name = payload[name_off:name_off + name_len].decode("ascii", "replace")
                return HelloInfo(True, name.lower(), name_off, truncated)
            p += ext_len
        return HelloInfo(True, None, None, truncated or p < data_end)
    except (struct.error, IndexError):
        return HelloInfo(True, None, None, True)


def domain_matches(host: str, domains) -> bool:
    """host, listedeki bir alan adı veya onun alt alan adı mı?"""
    host = host.lower().rstrip(".")
    for d in domains:
        if host == d or host.endswith("." + d):
            return True
    return False


# --------------------------------------------------------------------------
# TCP bölme
# --------------------------------------------------------------------------

def resolve_split_positions(spec: List[str], payload_len: int,
                            sni_offset: Optional[int], sni_len: int) -> List[int]:
    """'1', '2', 'sni', 'midsni' gibi tanımları yük içindeki byte ofsetlerine çevirir."""
    out = set()
    for item in spec:
        item = item.strip().lower()
        if not item:
            continue
        if item in ("sni", "midsni"):
            if sni_offset is None:
                continue
            pos = sni_offset + (max(sni_len, 2) // 2 if item == "midsni" else 1)
        else:
            try:
                pos = int(item)
            except ValueError:
                continue
        if 0 < pos < payload_len:
            out.add(pos)
    return sorted(out)


def split_tcp_packet(pkt: bytes, positions: List[int],
                     max_payload: int = MAX_SEGMENT_PAYLOAD) -> List[bytearray]:
    """TCP paketini verilen yük ofsetlerinden bölerek birden çok paket üretir.

    Dönen paketler sıralıdır (seq artan), checksum'ları hesaplanmıştır.
    TTL ve diğer IP alanları orijinalden kopyalanır (yani TTL 65 ise 65 kalır).
    """
    t = parse_tcp(pkt)
    if t is None or t.payload_len == 0:
        return [bytearray(pkt)]
    payload = pkt[t.payload_offset:t.payload_offset + t.payload_len]
    headers = pkt[:t.payload_offset]

    cuts = [0] + [p for p in positions if 0 < p < len(payload)] + [len(payload)]
    pieces: List[Tuple[int, bytes]] = []
    for a, b in zip(cuts, cuts[1:]):
        # Çok büyük parçaları MTU'yu aşmasın diye ayrıca böl.
        while b - a > max_payload:
            pieces.append((a, payload[a:a + max_payload]))
            a += max_payload
        if b > a:
            pieces.append((a, payload[a:b]))

    out: List[bytearray] = []
    ip_id = struct.unpack_from("!H", pkt, 4)[0] if t.ip.version == 4 else 0
    for idx, (start, chunk) in enumerate(pieces):
        p = bytearray(headers) + bytearray(chunk)
        if t.ip.version == 4:
            struct.pack_into("!H", p, 2, len(p))
            struct.pack_into("!H", p, 4, (ip_id + idx) & 0xFFFF)
        else:
            struct.pack_into("!H", p, 4, len(p) - 40)
        struct.pack_into("!I", p, t.offset + 4, (t.seq + start) & 0xFFFFFFFF)
        out.append(fix_checksums(p))
    return out


# --------------------------------------------------------------------------
# DNS (UDP 53) yanıtı üretme
# --------------------------------------------------------------------------

@dataclass
class UDPInfo:
    ip: IPInfo
    src_port: int
    dst_port: int
    payload: bytes


def parse_udp(pkt: bytes) -> Optional[UDPInfo]:
    ip = parse_ip(pkt)
    if ip is None or ip.proto != PROTO_UDP:
        return None
    off = ip.header_len
    if len(pkt) < off + 8:
        return None
    sp, dp, ulen = struct.unpack_from("!HHH", pkt, off)
    end = min(off + ulen, len(pkt), ip.total_len)
    return UDPInfo(ip, sp, dp, bytes(pkt[off + 8:end]))


def build_udp_reply(query_pkt: bytes, payload: bytes) -> Optional[bytearray]:
    """Giden bir UDP paketine (ör. DNS sorgusu) karşılık gelen GELEN yanıt paketini üretir.

    Kaynak/hedef IP ve portlar yer değiştirir; checksum'lar hesaplanır.
    """
    u = parse_udp(query_pkt)
    if u is None:
        return None
    udp = struct.pack("!HHHH", u.dst_port, u.src_port, 8 + len(payload), 0) + payload
    if u.ip.version == 4:
        src = query_pkt[16:20]   # yanıtın kaynağı = sorgunun hedefi
        dst = query_pkt[12:16]
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0x4000, 64,
                          PROTO_UDP, 0, src, dst)
    else:
        src = query_pkt[24:40]
        dst = query_pkt[8:24]
        hdr = struct.pack("!IHBB16s16s", 6 << 28, len(udp), PROTO_UDP, 64, src, dst)
    return fix_checksums(bytearray(hdr + udp))


def dns_question_key(msg: bytes) -> Optional[bytes]:
    """DNS mesajının ID hariç kısmı (önbellek anahtarı)."""
    if len(msg) < 12:
        return None
    return msg[2:]


def dns_min_ttl(msg: bytes, default: int = 60) -> int:
    """DNS yanıtındaki cevap kayıtlarının en küçük TTL'i (önbellek süresi için)."""
    try:
        qd, an = struct.unpack_from("!HH", msg, 4)
        p = 12

        def skip_name(p):
            while True:
                n = msg[p]
                if n == 0:
                    return p + 1
                if n & 0xC0 == 0xC0:
                    return p + 2
                p += 1 + n

        for _ in range(qd):
            p = skip_name(p) + 4
        ttls = []
        for _ in range(an):
            p = skip_name(p)
            _t, _c, ttl, rdlen = struct.unpack_from("!HHIH", msg, p)
            ttls.append(ttl)
            p += 10 + rdlen
        return max(5, min(ttls)) if ttls else default
    except (struct.error, IndexError):
        return default


def build_dns_query(name: str, qtype: int = 1, qid: int = 0x1234) -> bytes:
    """Basit bir DNS sorgusu üretir (testler ve selftest için)."""
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack("!HH", qtype, 1)


def parse_dns_a_records(msg: bytes) -> List[str]:
    """DNS yanıtındaki A kayıtlarının IP'lerini döner."""
    out = []
    try:
        qd, an = struct.unpack_from("!HH", msg, 4)
        p = 12

        def skip_name(p):
            while True:
                n = msg[p]
                if n == 0:
                    return p + 1
                if n & 0xC0 == 0xC0:
                    return p + 2
                p += 1 + n

        for _ in range(qd):
            p = skip_name(p) + 4
        for _ in range(an):
            p = skip_name(p)
            t, _c, _ttl, rdlen = struct.unpack_from("!HHIH", msg, p)
            p += 10
            if t == 1 and rdlen == 4:
                out.append(str(ipaddress.IPv4Address(msg[p:p + 4])))
            p += rdlen
    except (struct.error, IndexError):
        pass
    return out
