//! Python `kaynak/tests/test_packetlib.py` testlerinin karşılıkları (14 test).
//! Altın verilerden bağımsız: değişmezleri (invariant) kendileri denetler.

mod common;
use common::*;
use kendidpi_core::{dns, packet as pk, tls};
use std::net::Ipv6Addr;

const CF: [u8; 4] = [162, 159, 135, 232];

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

/// Gerçek (Python ssl'in ürettiği) ClientHello'lar altın veriden alınır.
fn real_client_hello(host: &str) -> Vec<u8> {
    let f = fixture("packet.json");
    let hello = f["hellos"].as_array().unwrap().iter().find(|x| x["host"] == host).unwrap();
    h(&hello["cases"][0]["payload"])
}

/// Parçaları seq sırasına göre birleştirir; boşluk varsa panikler.
fn reassemble(pieces: &[Vec<u8>]) -> (u32, Vec<u8>) {
    let mut segs: Vec<(u32, Vec<u8>)> = pieces
        .iter()
        .map(|p| {
            let t = pk::parse_tcp(p).unwrap();
            (t.seq, t.payload(p).to_vec())
        })
        .collect();
    segs.sort_by_key(|s| s.0.wrapping_sub(segs_first(pieces)));
    let mut data = Vec::new();
    let mut expected = segs[0].0;
    for (seq, d) in &segs {
        assert_eq!(*seq, expected, "seq boşluğu");
        data.extend_from_slice(d);
        expected = expected.wrapping_add(d.len() as u32);
    }
    (segs[0].0, data)
}

fn segs_first(pieces: &[Vec<u8>]) -> u32 {
    pk::parse_tcp(&pieces[0]).unwrap().seq
}

fn check_split(pkt: &[u8], spec: &[&str], expect_min: usize) -> Vec<Vec<u8>> {
    let t = pk::parse_tcp(pkt).unwrap();
    let payload = t.payload(pkt).to_vec();
    let hello = tls::parse_client_hello(&payload);
    let sni_len = hello.sni.as_deref().unwrap_or("xx").len();
    let pos = tls::resolve_split_positions(spec, t.payload_len, hello.sni_offset, sni_len);
    let pieces = pk::split_tcp_packet(pkt, &pos, pk::MAX_SEGMENT_PAYLOAD);
    assert!(pieces.len() >= expect_min, "{} parça", pieces.len());
    let ttl = pk::parse_ip(pkt).unwrap().ttl;
    for p in &pieces {
        assert!(pk::checksums_ok(p), "checksum hatalı");
        let ip = pk::parse_ip(p).unwrap();
        assert_eq!(ip.ttl, ttl, "TTL değişmemeli");
        assert_eq!(ip.total_len, p.len());
        assert!(pk::parse_tcp(p).unwrap().payload_len <= pk::MAX_SEGMENT_PAYLOAD);
    }
    let (seq0, data) = reassemble(&pieces);
    assert_eq!(seq0, t.seq);
    assert_eq!(data, payload, "birleştirilmiş yük orijinalle aynı değil");
    if spec.contains(&"midsni") {
        let sni = hello.sni.unwrap();
        for p in &pieces {
            assert!(!p.windows(sni.len()).any(|w| w == sni.as_bytes()), "SNI tek parçada kaldı");
        }
    }
    pieces
}

#[test]
fn sni_parsing() {
    for host in ["discord.com", "gateway.discord.gg", "cdn.discordapp.com", &format!("{}.com", "a".repeat(60))] {
        let ch = real_client_hello(host);
        let hl = tls::parse_client_hello(&ch);
        assert!(hl.is_client_hello);
        assert_eq!(hl.sni.as_deref(), Some(host));
        let off = hl.sni_offset.unwrap();
        assert_eq!(&ch[off..off + host.len()], host.as_bytes());
    }
}

#[test]
fn sni_truncated() {
    let ch = real_client_hello("discord.com");
    let off = tls::parse_client_hello(&ch).sni_offset.unwrap();
    let hl = tls::parse_client_hello(&ch[..off - 6]);
    assert!(hl.is_client_hello && hl.sni.is_none() && hl.truncated);
    let h2 = tls::parse_client_hello(&ch[..off + 3]);
    assert!(h2.is_client_hello && h2.sni_offset == Some(off) && h2.truncated);
}

#[test]
fn not_hello() {
    assert!(!tls::parse_client_hello(b"GET / HTTP/1.1\r\n").is_client_hello);
    let mut appdata = b"\x17\x03\x03\x00\x10".to_vec();
    appdata.extend_from_slice(&[b'x'; 16]);
    assert!(!tls::parse_client_hello(&appdata).is_client_hello);
    assert!(!tls::parse_client_hello(b"").is_client_hello);
    // Rastgele çöp çökmemeli (basit xorshift; Python'daki random.Random(1) yerine)
    let mut s: u64 = 1;
    let mut next = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    for _ in 0..20_000 {
        let n = 3 + (next() % 298) as usize;
        let mut j = vec![0x16, 0x03, 0x01];
        j.extend((0..n).map(|_| next() as u8));
        if j.len() > 5 {
            j[5] = 1;
        }
        tls::parse_client_hello(&j);
    }
}

#[test]
fn domain_match() {
    let d = ["discord.com", "discord.gg"];
    assert!(tls::domain_matches("discord.com", &d));
    assert!(tls::domain_matches("cdn.discord.com", &d));
    assert!(tls::domain_matches("GATEWAY.DISCORD.GG.", &d));
    assert!(!tls::domain_matches("notdiscord.com", &d));
    assert!(!tls::domain_matches("discord.com.evil.net", &d));
}

#[test]
fn split_ipv4() {
    let pkt = ipv4_tcp(&real_client_hello("discord.com"), 65, 1000, CF);
    assert!(pk::checksums_ok(&pkt));
    let pieces = check_split(&pkt, &["1", "midsni"], 3);
    let mut ids: Vec<u16> = pieces.iter().map(|p| u16::from_be_bytes([p[4], p[5]])).collect();
    let n = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), n, "IPv4 ID'leri farklı olmalı");
}

#[test]
fn split_ipv6() {
    let pkt = ipv6_tcp(&real_client_hello("gateway.discord.gg"), 65, 5000, v6("2606:4700::6810:84e5"));
    check_split(&pkt, &["2", "midsni"], 3);
}

#[test]
fn split_large_hello() {
    let mut big = real_client_hello("discord.com");
    let rec = (big.len() - 5 + 2500) as u16;
    big[3..5].copy_from_slice(&rec.to_be_bytes());
    big.extend(std::iter::repeat(0).take(2500));
    check_split(&ipv4_tcp(&big, 65, 1000, CF), &["1", "midsni"], 3);
}

#[test]
fn split_seq_wrap() {
    let pkt = ipv4_tcp(&real_client_hello("discord.com"), 65, 0xFFFF_FFF0, CF);
    assert!(pk::parse_tcp(&pkt).unwrap().payload_len > 100);
    let pieces = pk::split_tcp_packet(&pkt, &[1, 100], pk::MAX_SEGMENT_PAYLOAD);
    let seqs: Vec<u32> = pieces.iter().map(|p| pk::parse_tcp(p).unwrap().seq).collect();
    assert_eq!(seqs[..3], [0xFFFF_FFF0, 0xFFFF_FFF1, 0xFFFF_FFF0u32.wrapping_add(100)]);
    let (seq0, _) = reassemble(&pieces);
    assert_eq!(seq0, 0xFFFF_FFF0);
}

#[test]
fn set_ttl() {
    let mut p = ipv4_tcp(b"hello", 128, 1000, CF);
    pk::set_ttl(&mut p, 65);
    assert_eq!(pk::parse_ip(&p).unwrap().ttl, 65);
    assert!(pk::checksums_ok(&p));
    let mut p6 = ipv6_tcp(b"hello", 64, 5000, v6("2606:4700::6810:84e5"));
    pk::set_ttl(&mut p6, 65);
    assert_eq!(pk::parse_ip(&p6).unwrap().ttl, 65);
    assert!(pk::checksums_ok(&p6));
}

#[test]
fn local_destinations() {
    let v4 = |d: [u8; 4]| pk::is_local_destination(&ipv4_tcp(b"x", 65, 1000, d));
    assert!(v4([192, 168, 42, 129]));
    assert!(v4([224, 0, 0, 251]));
    assert!(v4([255, 255, 255, 255]));
    assert!(!v4([1, 1, 1, 1]));
    assert!(!v4([100, 64, 1, 1])); // CGNAT = operatör
    let six = |d: &str| pk::is_local_destination(&ipv6_tcp(b"x", 65, 5000, v6(d)));
    assert!(six("fe80::1"));
    assert!(six("ff02::fb"));
    assert!(!six("2606:4700::1111"));
    // ICMPv6 Neighbor Solicitation global adrese gitse de dokunulmamalı
    let mut icmp = vec![135, 0, 0, 0];
    icmp.extend_from_slice(&[0; 20]);
    let mut p = (6u32 << 28).to_be_bytes().to_vec();
    p.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    p.extend_from_slice(&[58, 255]);
    p.extend_from_slice(&v6("2a02::1").octets());
    p.extend_from_slice(&v6("2a02::2").octets());
    p.extend_from_slice(&icmp);
    assert!(pk::is_local_destination(&p));
}

#[test]
fn split_positions() {
    assert_eq!(tls::resolve_split_positions(&["1", "midsni"], 500, Some(120), 11), [1, 125]);
    assert_eq!(tls::resolve_split_positions(&["1", "midsni"], 500, None, 2), [1]);
    assert!(tls::resolve_split_positions(&["0", "999", "abc", ""], 500, None, 2).is_empty());
}

#[test]
fn non_hello_untouched_by_split_without_positions() {
    let pkt = ipv4_tcp(b"data", 65, 1000, CF);
    assert_eq!(pk::split_tcp_packet(&pkt, &[], pk::MAX_SEGMENT_PAYLOAD), vec![pkt]);
}

fn udp_query_pkt(v6_: bool) -> (Vec<u8>, Vec<u8>) {
    let q = dns::build_dns_query("updates.discord.com", 1, 0x1234);
    let mut udp = Vec::new();
    for v in [51515u16, 53, (8 + q.len()) as u16, 0] {
        udp.extend_from_slice(&v.to_be_bytes());
    }
    udp.extend_from_slice(&q);
    let mut p = if v6_ {
        let mut p = (6u32 << 28).to_be_bytes().to_vec();
        p.extend_from_slice(&(udp.len() as u16).to_be_bytes());
        p.extend_from_slice(&[17, 65]);
        p.extend_from_slice(&v6("2a02::10").octets());
        p.extend_from_slice(&v6("2606:4700:4700::1111").octets());
        p
    } else {
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 7, 0, 0, 65, 17, 0, 0, 192, 168, 42, 10, 1, 1, 1, 1]);
        p
    };
    p.extend_from_slice(&udp);
    pk::fix_checksums(&mut p);
    (p, q)
}

fn fake_dns_answer(query: &[u8], ips: &[[u8; 4]], ttl: u32) -> Vec<u8> {
    let mut a = query.to_vec();
    a[2..4].copy_from_slice(&[0x81, 0x80]);
    a[6..8].copy_from_slice(&(ips.len() as u16).to_be_bytes());
    for ip in ips {
        a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        a.extend_from_slice(&ttl.to_be_bytes());
        a.extend_from_slice(&[0, 4]);
        a.extend_from_slice(ip);
    }
    a
}

#[test]
fn dns_reply_v4_v6() {
    for is_v6 in [false, true] {
        let (qpkt, q) = udp_query_pkt(is_v6);
        let u = pk::parse_udp(&qpkt).unwrap();
        assert_eq!(u.dst_port, 53);
        assert_eq!(u.payload, q);
        let answer = fake_dns_answer(&q, &[CF], 300);
        let r = pk::build_udp_reply(&qpkt, &answer).unwrap();
        assert!(pk::checksums_ok(&r));
        let ru = pk::parse_udp(&r).unwrap();
        assert_eq!((ru.src_port, ru.dst_port), (53, 51515));
        assert_eq!((ru.ip.src, ru.ip.dst), (u.ip.dst, u.ip.src));
        assert_eq!(ru.payload, answer);
    }
}

#[test]
fn dns_helpers() {
    let q = dns::build_dns_query("discord.com", 1, 0xBEEF);
    let a = fake_dns_answer(&q, &[[162, 159, 128, 233], CF], 120);
    let ips: Vec<String> = dns::parse_dns_a_records(&a).iter().map(|x| x.to_string()).collect();
    assert_eq!(ips, ["162.159.128.233", "162.159.135.232"]);
    assert_eq!(dns::dns_min_ttl(&a, 60), 120);
    assert_eq!(dns::dns_min_ttl(&q, 60), 60); // cevap yoksa varsayılan
    assert_eq!(dns::dns_question_key(&q), Some(&q[2..]));
    assert!(dns::parse_dns_a_records(&[0; 5]).is_empty());
}
