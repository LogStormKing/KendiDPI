//! IP / TCP / UDP paket işleme.
//!
//! WinDivert'e bağlı hiçbir şey yok: yönetici izni olmadan test edilir.
//! Davranış Python sürümüyle bayt bayt aynıdır (tests/packet_golden.rs).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

/// Bölünmüş parçaların her biri en fazla bu kadar TCP yükü taşır (LSO paketleri 1500 MTU'yu
/// aşmasın diye).
pub const MAX_SEGMENT_PAYLOAD: usize = 1200;

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn put16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_be_bytes());
}

/// Birler tümleyeni toplamı, sonra tümleyen (RFC 1071).
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut total: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &byte in part.iter() {
            match odd.take() {
                None => odd = Some(byte),
                Some(hi) => {
                    total += u32::from(u16::from_be_bytes([hi, byte]));
                    total = (total & 0xFFFF) + (total >> 16);
                }
            }
        }
    }
    if let Some(hi) = odd {
        total += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while total >> 16 != 0 {
        total = (total & 0xFFFF) + (total >> 16);
    }
    !(total as u16)
}

// --------------------------------------------------------------------- ayrıştırma

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpInfo {
    /// 4 veya 6
    pub version: u8,
    /// IP başlık uzunluğu (bayt)
    pub header_len: usize,
    /// Üst katman protokolü (6=TCP, 17=UDP ...)
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    /// IPv4 TTL ya da IPv6 Hop Limit
    pub ttl: u8,
    /// Başlıkta yazan toplam uzunluk (bayt)
    pub total_len: usize,
}

/// IP başlığını okur. Tanınmayan / bozuk paket için `None`.
pub fn parse_ip(pkt: &[u8]) -> Option<IpInfo> {
    if pkt.len() < 20 {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            Some(IpInfo {
                version: 4,
                header_len: ihl,
                proto: pkt[9],
                src: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                dst: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                ttl: pkt[8],
                total_len: usize::from(be16(pkt, 2)),
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let v6 = |o: usize| {
                let mut a = [0u8; 16];
                a.copy_from_slice(&pkt[o..o + 16]);
                IpAddr::V6(Ipv6Addr::from(a))
            };
            // Uzantı başlıkları desteklenmez; next header olduğu gibi bırakılır.
            Some(IpInfo {
                version: 6,
                header_len: 40,
                proto: pkt[6],
                src: v6(8),
                dst: v6(24),
                ttl: pkt[7],
                total_len: 40 + usize::from(be16(pkt, 4)),
            })
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpInfo {
    pub ip: IpInfo,
    /// TCP başlığının paket içindeki başlangıcı
    pub offset: usize,
    pub header_len: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub flags: u8,
    /// TCP yükünün paket içindeki başlangıcı
    pub payload_offset: usize,
    pub payload_len: usize,
}

pub fn parse_tcp(pkt: &[u8]) -> Option<TcpInfo> {
    let ip = parse_ip(pkt)?;
    if ip.proto != PROTO_TCP {
        return None;
    }
    let off = ip.header_len;
    if pkt.len() < off + 20 {
        return None;
    }
    let hdr_len = usize::from(pkt[off + 12] >> 4) * 4;
    if hdr_len < 20 || pkt.len() < off + hdr_len {
        return None;
    }
    let end = ip.total_len.min(pkt.len());
    let payload_offset = off + hdr_len;
    Some(TcpInfo {
        offset: off,
        header_len: hdr_len,
        src_port: be16(pkt, off),
        dst_port: be16(pkt, off + 2),
        seq: be32(pkt, off + 4),
        flags: pkt[off + 13],
        payload_offset,
        payload_len: end.saturating_sub(payload_offset),
        ip,
    })
}

impl TcpInfo {
    pub fn payload<'a>(&self, pkt: &'a [u8]) -> &'a [u8] {
        &pkt[self.payload_offset..self.payload_offset + self.payload_len]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpInfo {
    pub ip: IpInfo,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

pub fn parse_udp(pkt: &[u8]) -> Option<UdpInfo> {
    let ip = parse_ip(pkt)?;
    if ip.proto != PROTO_UDP {
        return None;
    }
    let off = ip.header_len;
    if pkt.len() < off + 8 {
        return None;
    }
    let ulen = usize::from(be16(pkt, off + 4));
    let end = (off + ulen).min(pkt.len()).min(ip.total_len);
    let start = off + 8;
    let payload = if end > start { pkt[start..end].to_vec() } else { Vec::new() };
    Some(UdpInfo { src_port: be16(pkt, off), dst_port: be16(pkt, off + 2), payload, ip })
}

// --------------------------------------------------------------------- checksum'lar

fn pseudo_header(pkt: &[u8], ip: &IpInfo, l4_len: usize) -> Vec<u8> {
    let mut h = Vec::with_capacity(40);
    if ip.version == 4 {
        h.extend_from_slice(&pkt[12..20]);
        h.extend_from_slice(&[0, ip.proto]);
        h.extend_from_slice(&(l4_len as u16).to_be_bytes());
    } else {
        h.extend_from_slice(&pkt[8..40]);
        h.extend_from_slice(&(l4_len as u32).to_be_bytes());
        h.extend_from_slice(&[0, 0, 0, ip.proto]);
    }
    h
}

/// IPv4 başlık checksum'ını ve TCP/UDP/ICMP(v6) checksum'ını yeniden hesaplar.
pub fn fix_checksums(pkt: &mut [u8]) {
    let Some(ip) = parse_ip(pkt) else { return };
    if ip.version == 4 {
        put16(pkt, 10, 0);
        let c = checksum(&[&pkt[..ip.header_len]]);
        put16(pkt, 10, c);
    }
    let off = ip.header_len;
    let end = ip.total_len.min(pkt.len());
    let l4_len = end.saturating_sub(off);
    let (pos, pseudo) = match ip.proto {
        PROTO_TCP if l4_len >= 20 => (off + 16, true),
        PROTO_UDP if l4_len >= 8 => (off + 6, true),
        PROTO_ICMP if ip.version == 4 && l4_len >= 4 => (off + 2, false),
        PROTO_ICMPV6 if ip.version == 6 && l4_len >= 4 => (off + 2, true),
        _ => return,
    };
    put16(pkt, pos, 0);
    let mut c = if pseudo {
        let ph = pseudo_header(pkt, &ip, l4_len);
        checksum(&[&ph, &pkt[off..end]])
    } else {
        checksum(&[&pkt[off..end]])
    };
    if ip.proto == PROTO_UDP && c == 0 {
        c = 0xFFFF; // UDP'de 0 "checksum yok" demek
    }
    put16(pkt, pos, c);
}

/// Paketin checksum'ları doğru mu (testler için).
pub fn checksums_ok(pkt: &[u8]) -> bool {
    let mut copy = pkt.to_vec();
    fix_checksums(&mut copy);
    copy == pkt
}

// --------------------------------------------------------------------- TTL bekçisi

fn v4_in(a: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    (u32::from(a) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn v6_in(a: Ipv6Addr, net: u128, prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
    (u128::from(a) & mask) == (net & mask)
}

const LOCAL_V4: [([u8; 4], u32); 8] = [
    ([0, 0, 0, 0], 8), ([10, 0, 0, 0], 8), ([127, 0, 0, 0], 8), ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12), ([192, 168, 0, 0], 16), ([224, 0, 0, 0], 4), ([240, 0, 0, 0], 4),
];
const LOCAL_V6: [(u128, u32); 5] = [
    (1, 128),                                    // ::1
    (0, 128),                                    // ::
    (0xfe80 << 112, 10),                         // link-local
    (0xfc00 << 112, 7),                          // unique local
    (0xff00 << 112, 8),                          // multicast
];
/// IPv6 Neighbor Discovery (RS, RA, NS, NA, Redirect): hop limit 255 olmak ZORUNDA.
const ND_TYPES: [u8; 5] = [133, 134, 135, 136, 137];

/// Paket telefonun ötesine (operatöre) gitmiyorsa `true`: yerel ağ, link-local, multicast,
/// broadcast ve ND mesajlarının TTL'ine dokunulmaz.
pub fn is_local_destination(pkt: &[u8]) -> bool {
    let Some(ip) = parse_ip(pkt) else { return true };
    match ip.dst {
        IpAddr::V4(a) => LOCAL_V4.iter().any(|&(n, p)| v4_in(a, n, p)),
        IpAddr::V6(a) => {
            LOCAL_V6.iter().any(|&(n, p)| v6_in(a, n, p))
                || (ip.proto == PROTO_ICMPV6 && pkt.len() > 40 && ND_TYPES.contains(&pkt[40]))
        }
    }
}

/// IPv4 TTL / IPv6 Hop Limit'i değiştirir, IPv4 başlık checksum'ını düzeltir.
/// (IPv6'da başlık checksum'ı yok; TCP/UDP checksum'ı hop limit'i içermez.)
pub fn set_ttl(pkt: &mut [u8], ttl: u8) {
    if pkt.is_empty() {
        return;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => {
            pkt[8] = ttl;
            let ihl = (usize::from(pkt[0] & 0x0F) * 4).min(pkt.len());
            put16(pkt, 10, 0);
            let c = checksum(&[&pkt[..ihl]]);
            put16(pkt, 10, c);
        }
        6 if pkt.len() >= 8 => pkt[7] = ttl,
        _ => {}
    }
}

// --------------------------------------------------------------------- TCP bölme

/// TCP paketini verilen yük ofsetlerinden bölerek birden çok paket üretir. Parçalar seq
/// sırasıyla döner, checksum'ları hesaplanmıştır; TTL dahil IP alanları korunur. Ayrıca her
/// parça en fazla `max_payload` bayt yük taşır. `positions` artan sırada olmalıdır
/// (`resolve_split_positions` öyle verir).
pub fn split_tcp_packet(pkt: &[u8], positions: &[usize], max_payload: usize) -> Vec<Vec<u8>> {
    let Some(t) = parse_tcp(pkt) else { return vec![pkt.to_vec()] };
    if t.payload_len == 0 {
        return vec![pkt.to_vec()];
    }
    let payload = t.payload(pkt);
    let headers = &pkt[..t.payload_offset];
    let mut cuts = vec![0];
    cuts.extend(positions.iter().copied().filter(|&p| 0 < p && p < payload.len()));
    cuts.push(payload.len());

    let mut pieces: Vec<(usize, &[u8])> = Vec::new();
    for w in cuts.windows(2) {
        let (mut a, b) = (w[0], w[1]);
        while b > a && b - a > max_payload {
            pieces.push((a, &payload[a..a + max_payload]));
            a += max_payload;
        }
        if b > a {
            pieces.push((a, &payload[a..b]));
        }
    }

    let ip_id = if t.ip.version == 4 { be16(pkt, 4) } else { 0 };
    pieces
        .iter()
        .enumerate()
        .map(|(idx, &(start, chunk))| {
            let mut p = Vec::with_capacity(headers.len() + chunk.len());
            p.extend_from_slice(headers);
            p.extend_from_slice(chunk);
            let len = p.len();
            if t.ip.version == 4 {
                put16(&mut p, 2, len as u16);
                put16(&mut p, 4, ip_id.wrapping_add(idx as u16));
            } else {
                put16(&mut p, 4, (len - 40) as u16);
            }
            let seq = t.seq.wrapping_add(start as u32);
            p[t.offset + 4..t.offset + 8].copy_from_slice(&seq.to_be_bytes());
            fix_checksums(&mut p);
            p
        })
        .collect()
}

/// Bilerek düşük TTL ile yollanan yol keşfi paketi mi (`tracert`, `mtr`: ICMP echo, TTL 1-30)?
/// Bekçi bunlara dokunursa her adım hedefmiş gibi görünür ve `tracert` işe yaramaz.
pub fn is_path_probe(pkt: &[u8], ip: &IpInfo) -> bool {
    let echo = match (ip.version, ip.proto) {
        (4, PROTO_ICMP) => 8,
        (6, PROTO_ICMPV6) => 128,
        _ => return false,
    };
    ip.ttl <= 30 && pkt.get(ip.header_len) == Some(&echo)
}

/// Giden bir UDP paketine (ör. DNS sorgusu) karşılık gelen GELEN yanıt paketini üretir:
/// IP'ler ve portlar yer değiştirir, TTL 64, checksum'lar hesaplanır.
pub fn build_udp_reply(query_pkt: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let u = parse_udp(query_pkt)?;
    let udp_len = 8 + payload.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&u.dst_port.to_be_bytes());
    udp.extend_from_slice(&u.src_port.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut out = Vec::with_capacity(40 + udp_len);
    if u.ip.version == 4 {
        out.extend_from_slice(&[0x45, 0]);
        out.extend_from_slice(&((20 + udp_len) as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0x40, 0, 64, PROTO_UDP, 0, 0]);
        out.extend_from_slice(&query_pkt[16..20]); // yanıtın kaynağı = sorgunun hedefi
        out.extend_from_slice(&query_pkt[12..16]);
    } else {
        out.extend_from_slice(&(6u32 << 28).to_be_bytes());
        out.extend_from_slice(&(udp_len as u16).to_be_bytes());
        out.extend_from_slice(&[PROTO_UDP, 64]);
        out.extend_from_slice(&query_pkt[24..40]);
        out.extend_from_slice(&query_pkt[8..24]);
    }
    out.extend_from_slice(&udp);
    fix_checksums(&mut out);
    Some(out)
}
