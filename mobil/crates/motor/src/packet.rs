//! Ham IPv4 paketleri: okuma, adres değiştirme (sağlama toplamı farktan düzeltilir), küçük cevap paketleri.
//! Hiçbir işlev bozuk pakette çökmez.

use std::net::Ipv4Addr;

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

/// UDP cevabı yerinde kurulurken verinin başlayacağı yer (IP 20 + UDP 8).
pub const UDP_HEAD: usize = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ip4 {
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// IP başlığının boyu
    pub head: usize,
    /// Paketin toplam boyu
    pub len: usize,
}

fn be16(p: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([p[i], p[i + 1]])
}

fn ip_at(p: &[u8], i: usize) -> Ipv4Addr {
    Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3])
}

/// IPv4 değilse, bozuksa, parçalıysa ya da taşıma başlığı sığmıyorsa `None`.
pub fn parse(p: &[u8]) -> Option<Ip4> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let head = usize::from(p[0] & 0x0F) * 4;
    let len = usize::from(be16(p, 2));
    if head < 20 || len > p.len() || be16(p, 6) & 0x3FFF != 0 {
        return None;
    }
    let ip = Ip4 { proto: p[9], src: ip_at(p, 12), dst: ip_at(p, 16), head, len };
    let en_az = match ip.proto {
        TCP => 20,
        UDP => 8,
        _ => 0,
    };
    (len >= head + en_az).then_some(ip)
}

/// (kaynak port, hedef port). Yalnız `parse`'tan geçmiş TCP/UDP paketi için.
pub fn ports(p: &[u8], ip: &Ip4) -> (u16, u16) {
    (be16(p, ip.head), be16(p, ip.head + 2))
}

pub fn tcp_flags(p: &[u8], ip: &Ip4) -> u8 {
    p[ip.head + 13]
}

pub fn udp_payload<'a>(p: &'a [u8], ip: &Ip4) -> &'a [u8] {
    let ulen = usize::from(be16(p, ip.head + 4)).clamp(8, ip.len - ip.head);
    &p[ip.head + 8..ip.head + ulen]
}

// ------------------------------------------------------------- sağlama toplamı

fn sum(acc: u32, data: &[u8]) -> u32 {
    let (ciftler, kalan) = data.as_chunks::<2>();
    let mut s = acc;
    for w in ciftler {
        s += u32::from(u16::from_be_bytes(*w));
    }
    if let [son] = kalan {
        s += u32::from(*son) << 8;
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s > 0xFFFF {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s as u16
}

/// Değişen alanların farkıyla yeni toplam (RFC 1624): yükü baştan okumak gerekmez.
fn adjust(check: u16, old: &[u8], new: &[u8]) -> u16 {
    let mut s = u32::from(!check);
    for w in old.as_chunks::<2>().0 {
        s += u32::from(!u16::from_be_bytes(*w));
    }
    !fold(sum(s, new))
}

fn pseudo(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: usize) -> u32 {
    sum(sum(u32::from(proto) + len as u32, &src.octets()), &dst.octets())
}

/// TCP paketinin iki ucunu değiştirir.
pub fn rewrite_tcp(p: &mut [u8], ip: &Ip4, src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16)) {
    let mut yeni = [0u8; 12];
    yeni[..4].copy_from_slice(&src.0.octets());
    yeni[4..8].copy_from_slice(&dst.0.octets());
    yeni[8..10].copy_from_slice(&src.1.to_be_bytes());
    yeni[10..].copy_from_slice(&dst.1.to_be_bytes());
    let mut eski = [0u8; 12];
    eski[..8].copy_from_slice(&p[12..20]);
    eski[8..].copy_from_slice(&p[ip.head..ip.head + 4]);

    let c = adjust(be16(p, 10), &eski[..8], &yeni[..8]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    let t = ip.head + 16;
    let c = adjust(be16(p, t), &eski, &yeni);
    p[t..t + 2].copy_from_slice(&c.to_be_bytes());
    p[12..20].copy_from_slice(&yeni[..8]);
    p[ip.head..ip.head + 4].copy_from_slice(&yeni[8..]);
}

fn write_ip_head(b: &mut [u8], proto: u8, src: Ipv4Addr, dst: Ipv4Addr, total: usize) {
    b[..20].copy_from_slice(&[0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0x40, 0, 64, proto, 0, 0, 0, 0, 0, 0, 0,
                              0, 0, 0]);
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    let c = !fold(sum(0, &b[..20]));
    b[10..12].copy_from_slice(&c.to_be_bytes());
}

/// `b[28..28 + n]`'deki verinin önüne IP + UDP başlığını yazar; paketin boyunu döner.
pub fn finish_udp(b: &mut [u8], n: usize, src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16)) -> usize {
    let total = UDP_HEAD + n;
    write_ip_head(b, UDP, src.0, dst.0, total);
    b[20..22].copy_from_slice(&src.1.to_be_bytes());
    b[22..24].copy_from_slice(&dst.1.to_be_bytes());
    b[24..26].copy_from_slice(&((8 + n) as u16).to_be_bytes());
    b[26..28].fill(0);
    let c = !fold(sum(pseudo(src.0, dst.0, UDP, 8 + n), &b[20..total]));
    b[26..28].copy_from_slice(&if c == 0 { 0xFFFF } else { c }.to_be_bytes());
    total
}

pub fn udp(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), data: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; UDP_HEAD + data.len()];
    b[UDP_HEAD..].copy_from_slice(data);
    finish_udp(&mut b, data.len(), src, dst);
    b
}

/// Gelen TCP paketini reddeden RST. Paketin kendisi RST ise `None`.
pub fn tcp_reset(p: &[u8], ip: &Ip4) -> Option<[u8; 40]> {
    let t = &p[ip.head..ip.len];
    let flags = t[13];
    if flags & RST != 0 {
        return None;
    }
    let mut b = [0u8; 40];
    write_ip_head(&mut b, TCP, ip.dst, ip.src, 40);
    b[20..22].copy_from_slice(&t[2..4]);
    b[22..24].copy_from_slice(&t[..2]);
    b[32] = 0x50;
    if flags & ACK != 0 {
        b[24..28].copy_from_slice(&t[8..12]);
        b[33] = RST;
    } else {
        let veri = t.len().saturating_sub(usize::from(t[12] >> 4) * 4) as u32;
        let ek = veri + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        let seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]).wrapping_add(ek);
        b[28..32].copy_from_slice(&seq.to_be_bytes());
        b[33] = RST | ACK;
    }
    let c = !fold(sum(pseudo(ip.dst, ip.src, TCP, 20), &b[20..]));
    b[36..38].copy_from_slice(&c.to_be_bytes());
    Some(b)
}

/// "Port kapalı" (ICMP 3/3): uygulama zaman aşımını beklemeden vazgeçer.
pub fn port_unreachable(p: &[u8], ip: &Ip4) -> Vec<u8> {
    let alinti = &p[..(ip.head + 8).min(ip.len)];
    let mut b = vec![0u8; 28 + alinti.len()];
    let total = b.len();
    write_ip_head(&mut b, 1, ip.dst, ip.src, total);
    b[20] = 3;
    b[21] = 3;
    b[28..].copy_from_slice(alinti);
    let c = !fold(sum(0, &b[20..]));
    b[22..24].copy_from_slice(&c.to_be_bytes());
    b
}

/// Yeni bir akışın ilk paketi QUIC mi? (Uzun başlık, sürüm alanı dolu, en az 1200 bayt: RFC 9000 §14.1)
pub fn is_quic_initial(d: &[u8]) -> bool {
    d.len() >= 1200 && d[0] & 0xC0 == 0xC0 && d[1..5] != [0; 4]
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: (Ipv4Addr, u16) = (Ipv4Addr::new(198, 18, 0, 1), 40000);
    const B: (Ipv4Addr, u16) = (Ipv4Addr::new(198, 18, 1, 7), 443);

    fn tcp(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), flags: u8, data: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 40 + data.len()];
        let total = b.len();
        write_ip_head(&mut b, TCP, src.0, dst.0, total);
        b[20..22].copy_from_slice(&src.1.to_be_bytes());
        b[22..24].copy_from_slice(&dst.1.to_be_bytes());
        b[24..28].copy_from_slice(&1000u32.to_be_bytes());
        b[28..32].copy_from_slice(&2000u32.to_be_bytes());
        b[32] = 0x50;
        b[33] = flags;
        b[40..].copy_from_slice(data);
        let c = !fold(sum(pseudo(src.0, dst.0, TCP, 20 + data.len()), &b[20..]));
        b[36..38].copy_from_slice(&c.to_be_bytes());
        b
    }

    /// Alıcının gözüyle: IP ve taşıma toplamları doğru mu?
    fn saglam(p: &[u8]) -> bool {
        let ip = parse(p).unwrap();
        let tasima = match ip.proto {
            1 => sum(0, &p[ip.head..ip.len]),
            pr => sum(pseudo(ip.src, ip.dst, pr, ip.len - ip.head), &p[ip.head..ip.len]),
        };
        fold(sum(0, &p[..ip.head])) == 0xFFFF && fold(tasima) == 0xFFFF
    }

    #[test]
    fn tcp_adres_degisimi() {
        for data in [&b""[..], b"x", b"merhaba", &[0xFF; 1401]] {
            let mut p = tcp(A, B, ACK, data);
            assert!(saglam(&p));
            let ip = parse(&p).unwrap();
            let (c, d) = ((Ipv4Addr::new(198, 18, 0, 3), 10001), (Ipv4Addr::new(198, 18, 0, 1), 39999));
            rewrite_tcp(&mut p, &ip, c, d);
            let ip = parse(&p).unwrap();
            assert_eq!(((ip.src, ports(&p, &ip).0), (ip.dst, ports(&p, &ip).1)), (c, d));
            assert!(saglam(&p), "{} bayt", data.len());
            rewrite_tcp(&mut p, &ip, A, B);
            assert_eq!(p, tcp(A, B, ACK, data)); // geri çevirince aynı paket
        }
    }

    #[test]
    fn udp_kurma() {
        for data in [&b""[..], b"tek", b"cift"] {
            let p = udp(A, B, data);
            let ip = parse(&p).unwrap();
            assert!(saglam(&p));
            assert_eq!((udp_payload(&p, &ip), ports(&p, &ip)), (data, (A.1, B.1)));
        }
    }

    #[test]
    fn red_paketleri() {
        let p = tcp(A, B, SYN, b"");
        let ip = parse(&p).unwrap();
        let r = tcp_reset(&p, &ip).unwrap();
        assert!(saglam(&r));
        let rip = parse(&r).unwrap();
        assert_eq!((rip.src, rip.dst, ports(&r, &rip)), (B.0, A.0, (B.1, A.1)));
        assert_eq!(tcp_flags(&r, &rip), RST | ACK);
        assert_eq!(&r[28..32], &1001u32.to_be_bytes()); // SYN bir sıra numarası tutar
        assert!(tcp_reset(&r, &rip).is_none()); // RST'ye RST yok

        let p = tcp(A, B, ACK, b"veri");
        let r = tcp_reset(&p, &parse(&p).unwrap()).unwrap();
        assert_eq!((r[33], &r[24..28]), (RST, &2000u32.to_be_bytes()[..]));

        let p = udp(A, B, &[7; 100]);
        let r = port_unreachable(&p, &parse(&p).unwrap());
        assert!(saglam(&r));
        assert_eq!((r[20], r[21], &r[28..]), (3, 3, &p[..28]));
    }

    #[test]
    fn bozuk_paket_cokertmez() {
        let p = tcp(A, B, SYN, b"abc");
        for n in 0..p.len() {
            assert!(parse(&p[..n]).is_none());
        }
        let mut parca = p.clone();
        parca[6] = 0x20; // devamı var
        assert!(parse(&parca).is_none());
        let mut kisa = p.clone();
        kisa[0] = 0x44;
        assert!(parse(&kisa).is_none());
        let mut u = udp(A, B, b"abc");
        for uzunluk in [0u16, 7, 9, 4000] {
            u[24..26].copy_from_slice(&uzunluk.to_be_bytes());
            let ip = parse(&u).unwrap();
            assert!(udp_payload(&u, &ip).len() <= 3);
        }
    }

    #[test]
    fn quic_tanima() {
        let mut d = vec![0u8; 1200];
        d[0] = 0xC3;
        d[4] = 1;
        assert!(is_quic_initial(&d));
        assert!(!is_quic_initial(&d[..1199]));
        d[0] = 0x43; // kısa başlık
        assert!(!is_quic_initial(&d) && !is_quic_initial(&[]));
    }
}
