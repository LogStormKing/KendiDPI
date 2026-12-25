//! `workers`, `system` ve `engine` için ağsız / yönetici yetkisi gerektirmeyen testler.
//!
//! Kapsam:
//! - Python `kaynak/tests/test_ozellikler.py::test_process_hello_strategies` birebir karşılığı
//! - `process_hello`: bölme konumları, strateji seçimi, alan adı eşleşmesi, liste dışı / bozuk /
//!   SNI'sız paketler, IPv4 & IPv6, sahte düşük TTL'li paket OLMADIĞI değişmezi
//! - WinDivert filtre dizeleri ve öncelik sabitlerinin Python ile bayt bayt
//!   birebir eşleşmesi
//! - `netsh` hop limit ayrıştırıcısı (İngilizce ve Türkçe çıktılar, bozuk/boş girdiler)
//! - `guard_process_packet`, `process_dns_packet`, `Stats`, `DomainList`, `izleyici_acik`
//! - `acquire_named_mutex` (`Local\` adıyla, yönetici izni olmadan)

use kendidpi_core::dns::build_dns_query;
use kendidpi_core::packet::{
    checksums_ok, fix_checksums, parse_ip, parse_tcp, parse_udp, MAX_SEGMENT_PAYLOAD,
};
use kendidpi_core::strategy::StrategyStore;
use kendidpi_core::tls::parse_client_hello;
use kendidpi_engine::doh::{DohResolver, Tasiyici, TasiyiciHata};
use kendidpi_engine::engine::{
    forward_guard_filter, guard_filter, izleyici_acik, Engine, DNS_FILTER, DPI_FILTER_FAST,
    DPI_FILTER_SAFE, LEARN_FILTER, PRIO_DNS, PRIO_DPI, PRIO_GUARD, PRIO_LEARN, PRIO_QUIC,
    QUIC_FILTER,
};
use kendidpi_engine::system::{acquire_named_mutex, parse_hop_limit};
use kendidpi_engine::workers::{
    guard_process_packet, process_dns_packet, process_hello, process_hello_detail, DnsOutcome,
    DomainList, DpiConfig, GuardAction, Stats, StrategyOverride, StrategyOverrides,
};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use tempfile::tempdir;

// ============================================================================ test paket yardımcıları

/// Gerçekçi bir TLS 1.2/1.3 ClientHello üretir (istenen SNI ile; `None` ise SNI uzantısı yok).
fn build_client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(host) = sni {
        let hb = host.as_bytes();
        let entry_len = 1 + 2 + hb.len();
        let data_len = 2 + entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
        exts.extend_from_slice(&(data_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
        exts.extend_from_slice(hb);
    }
    // supported_versions uzantısı (ek dolgu)
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // client_version
    body.extend_from_slice(&[0x42; 32]); // random
    body.push(32); // session_id length
    body.extend_from_slice(&[0x11; 32]); // session_id
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]); // cipher_suites
    body.extend_from_slice(&[0x01, 0x00]); // compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut out = Vec::with_capacity(5 + rec_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x01); // ClientHello
    out.extend_from_slice(&[
        ((hs_len >> 16) & 0xFF) as u8,
        ((hs_len >> 8) & 0xFF) as u8,
        (hs_len & 0xFF) as u8,
    ]);
    out.extend_from_slice(&body);
    out
}

fn ipv4_tcp(payload: &[u8], ttl: u8, seq: u32, dst: [u8; 4], dport: u16) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend_from_slice(&50000u16.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&1u32.to_be_bytes());
    tcp.extend_from_slice(&[5 << 4, 0x18]);
    tcp.extend_from_slice(&64240u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]);
    let total = (20 + tcp.len() + payload.len()) as u16;
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&[0x12, 0x34, 0x40, 0, ttl, 6, 0, 0, 192, 168, 42, 10]);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&tcp);
    p.extend_from_slice(payload);
    fix_checksums(&mut p);
    p
}

fn ipv6_tcp(payload: &[u8], hop: u8, seq: u32, dst: Ipv6Addr, dport: u16) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend_from_slice(&50001u16.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&1u32.to_be_bytes());
    tcp.extend_from_slice(&[5 << 4, 0x18]);
    tcp.extend_from_slice(&64240u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]);
    let mut p = (6u32 << 28).to_be_bytes().to_vec();
    p.extend_from_slice(&((tcp.len() + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[6, hop]);
    p.extend_from_slice(&"2a02:ff0::1".parse::<Ipv6Addr>().unwrap().octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&tcp);
    p.extend_from_slice(payload);
    fix_checksums(&mut p);
    p
}

fn ipv4_udp(payload: &[u8], ttl: u8, dst: [u8; 4], dport: u16) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(usize::from(udp_len));
    udp.extend_from_slice(&51515u16.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 7, 0, 0, ttl, 17, 0, 0, 192, 168, 42, 10]);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&udp);
    fix_checksums(&mut p);
    p
}

fn ipv6_udp(payload: &[u8], hop: u8, dst: Ipv6Addr, dport: u16) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(usize::from(udp_len));
    udp.extend_from_slice(&51515u16.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut p = (6u32 << 28).to_be_bytes().to_vec();
    p.extend_from_slice(&udp_len.to_be_bytes());
    p.extend_from_slice(&[17, hop]);
    p.extend_from_slice(&"2a02::10".parse::<Ipv6Addr>().unwrap().octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&udp);
    fix_checksums(&mut p);
    p
}

/// Parçaları `seq` sırasına göre birleştirir ve değişmezleri (orijinal TTL, geçerli checksum,
/// MTU sınırı, boşluksuz yeniden birleştirme) doğrular.
fn verify_and_reassemble(orig: &[u8], pieces: &[Vec<u8>]) -> Vec<u8> {
    let orig_ip = parse_ip(orig).unwrap();
    let orig_tcp = parse_tcp(orig).unwrap();
    let mut segs: Vec<(u32, Vec<u8>)> = Vec::with_capacity(pieces.len());
    for p in pieces {
        assert!(checksums_ok(p), "parça checksum'ı geçersiz");
        let ip = parse_ip(p).unwrap();
        // Kritik kural: sahte düşük TTL'li paket ASLA üretilmez.
        assert_eq!(ip.ttl, orig_ip.ttl, "parça TTL'i değişmemeli (sahte düşük TTL yok)");
        assert_eq!(ip.total_len, p.len());
        let tcp = parse_tcp(p).unwrap();
        assert!(tcp.payload_len <= MAX_SEGMENT_PAYLOAD);
        segs.push((tcp.seq, tcp.payload(p).to_vec()));
    }
    segs.sort_by_key(|(seq, _)| seq.wrapping_sub(orig_tcp.seq));
    let mut out = Vec::new();
    let mut expected = orig_tcp.seq;
    for (seq, chunk) in segs {
        assert_eq!(seq, expected, "TCP seq boşluğu veya çakışma");
        out.extend_from_slice(&chunk);
        expected = expected.wrapping_add(chunk.len() as u32);
    }
    assert_eq!(out, orig_tcp.payload(orig), "yeniden birleştirilen yük orijinalle aynı olmalı");
    out
}

// ============================================================================ process_hello testleri

/// Python `kaynak/tests/test_ozellikler.py::test_process_hello_strategies` birebir karşılığı.
#[test]
fn python_process_hello_strategies() {
    let dir = tempdir().unwrap();
    let mut store = StrategyStore::new(dir.path().join("s.json"));
    let cfg = DpiConfig::default();
    let pkt = ipv4_tcp(&build_client_hello(Some("gateway.discord.gg")), 65, 1000, [162, 159, 135, 232], 443);

    // 1) Listedeki alan adı: bölünür
    let normal = process_hello(&pkt, &cfg, &["discord.gg"], Some(&mut store), None);
    assert!(normal.len() >= 2, "en az 2 parça bekleniyordu, gelen: {}", normal.len());
    verify_and_reassemble(&pkt, &normal);

    // 2) Liste dışı alan adı: dokunulmaz
    let unlisted = process_hello(&pkt, &cfg, &["roblox.com"], Some(&mut store), None);
    assert_eq!(unlisted, vec![pkt.clone()]);

    // 3) Kayıtlı strateji (stratejiler.json): ters sıra
    store.set("discord.gg", Some("1,midsni"), true).unwrap();
    let rev = process_hello(&pkt, &cfg, &["discord.gg"], Some(&mut store), None);
    let mut expected_rev = normal.clone();
    expected_rev.reverse();
    assert_eq!(rev, expected_rev);
    verify_and_reassemble(&pkt, &rev);

    // 4) Geçersiz kılma ("none"): listede olsa bile bölünmez
    let mut ov = StrategyOverrides::new();
    ov.insert("gateway.discord.gg".to_string(), StrategyOverride::None);
    assert_eq!(
        process_hello(&pkt, &cfg, &["discord.gg"], Some(&mut store), Some(&ov)),
        vec![pkt.clone()]
    );

    // 5) Geçersiz kılma (özel strateji): listede olmasa bile bölünür
    ov.insert(
        "gateway.discord.gg".to_string(),
        StrategyOverride::Custom { split: "1,midsni".to_string(), disorder: false },
    );
    let empty: [&str; 0] = [];
    assert_eq!(
        process_hello(&pkt, &cfg, &empty, Some(&mut store), Some(&ov)),
        normal
    );
}

#[test]
fn process_hello_bolme_konumlari_ve_sni_kesimi() {
    let host = "discord.com";
    let ch = build_client_hello(Some(host));
    let hello = parse_client_hello(&ch);
    let sni_off = hello.sni_offset.unwrap();
    let pkt = ipv4_tcp(&ch, 65, 2000, [162, 159, 135, 232], 443);

    // "1,midsni" -> [1, sni_off + 11/2] = [1, sni_off + 5]
    let out = process_hello_detail(&pkt, &DpiConfig::default(), &["discord.com"], None, None, None);
    assert!(out.is_hello && out.split_applied);
    assert_eq!(out.sni.as_deref(), Some(host));
    assert_eq!(out.positions, vec![1, sni_off + host.len() / 2]);
    assert_eq!(out.packets.len(), 3);
    verify_and_reassemble(&pkt, &out.packets);
    // midsni ile tam SNI hiçbir parçada bütün halde geçmemeli
    for piece in &out.packets {
        assert!(!piece.windows(host.len()).any(|w| w == host.as_bytes()));
    }

    // "2,sni,midsni" ters sıra
    let cfg = DpiConfig {
        split: "2,sni,midsni".to_string(),
        disorder: true,
        ..DpiConfig::default()
    };
    let out2 = process_hello_detail(&pkt, &cfg, &["discord.com"], None, None, None);
    assert!(out2.split_applied && out2.disorder);
    assert_eq!(out2.positions, vec![2, sni_off + 1, sni_off + host.len() / 2]);
    assert_eq!(out2.packets.len(), 4);
    verify_and_reassemble(&pkt, &out2.packets);

    // Geçersiz / aralık dışı bölme konumları -> paket dokunulmaz
    let cfg_bad = DpiConfig { split: "0,99999,abc".to_string(), ..DpiConfig::default() };
    let out_bad = process_hello_detail(&pkt, &cfg_bad, &["discord.com"], None, None, None);
    assert!(out_bad.is_hello && !out_bad.split_applied);
    assert_eq!(out_bad.packets, vec![pkt]);
}

#[test]
fn process_hello_alan_adi_eslesmesi_ve_all_domains() {
    let pkt = ipv4_tcp(
        &build_client_hello(Some("CDN.DISCORD.COM.")),
        65,
        3000,
        [162, 159, 135, 232],
        443,
    );
    let cfg = DpiConfig::default();

    // Alt alan adı + büyük harf + sondaki nokta eşleşir
    assert!(process_hello(&pkt, &cfg, &["discord.com"], None, None).len() >= 2);
    // Kısmi son ek ("cord.com") veya benzer ad ("notdiscord.com") eşleşmez
    assert_eq!(process_hello(&pkt, &cfg, &["cord.com", "notdiscord.com"], None, None), vec![pkt.clone()]);

    // all_domains=true -> boş listede bile bölünür
    let cfg_all = DpiConfig { all_domains: true, ..DpiConfig::default() };
    let empty: [&str; 0] = [];
    let pieces = process_hello(&pkt, &cfg_all, &empty, None, None);
    assert!(pieces.len() >= 2);
    verify_and_reassemble(&pkt, &pieces);

    // En uzun eşleşen strateji kazanır (core::strategy::StrategyStore çağrılır)
    let dir = tempdir().unwrap();
    let mut store = StrategyStore::new(dir.path().join("stratejiler.json"));
    store.set("discord.com", Some("1"), false).unwrap();
    store.set("cdn.discord.com", Some("2,sni"), true).unwrap();
    let detail = process_hello_detail(&pkt, &cfg, &["discord.com"], Some(&mut store), None, None);
    assert!(detail.split_applied && detail.disorder);
    assert_eq!(detail.positions[0], 2);
    verify_and_reassemble(&pkt, &detail.packets);
}

#[test]
fn process_hello_snisiz_client_hello_ve_ipv6() {
    // SNI'sız (ör. ilk TCP segmentinde kesilmiş) ClientHello
    let ch_no_sni = build_client_hello(None);
    let pkt_v4 = ipv4_tcp(&ch_no_sni, 65, 4000, [162, 159, 135, 232], 443);

    // split_unknown = true (varsayılan): sayısal konum (1) ile bölünür
    let out_yes = process_hello_detail(&pkt_v4, &DpiConfig::default(), &["discord.com"], None, None, None);
    assert!(out_yes.is_hello && out_yes.split_applied && out_yes.sni.is_none());
    assert_eq!(out_yes.positions, vec![1]);
    verify_and_reassemble(&pkt_v4, &out_yes.packets);

    // split_unknown = false (--no-split-unknown): dokunulmaz
    let cfg_no = DpiConfig { split_unknown: false, ..DpiConfig::default() };
    let out_no = process_hello_detail(&pkt_v4, &cfg_no, &["discord.com"], None, None, None);
    assert!(out_no.is_hello && !out_no.split_applied);
    assert_eq!(out_no.packets, vec![pkt_v4]);

    // IPv6 ClientHello: HopLimit korunur, checksum geçerli, yeniden birleşir
    let ch6 = build_client_hello(Some("gateway.discord.gg"));
    let pkt_v6 = ipv6_tcp(&ch6, 65, 5000, "2606:4700::6810:84e5".parse().unwrap(), 443);
    let pieces_v6 = process_hello(&pkt_v6, &DpiConfig::default(), &["discord.gg"], None, None);
    assert!(pieces_v6.len() >= 3);
    verify_and_reassemble(&pkt_v6, &pieces_v6);
}

#[test]
fn process_hello_bozuk_ve_hello_olmayan_paketler_dokunulmaz() {
    let cfg = DpiConfig { all_domains: true, ..DpiConfig::default() };
    let doms = ["discord.com"];

    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x45, 0x00, 0x00],                              // kesik IP başlığı
        vec![0xFF; 64],                                      // geçersiz IP sürümü
        ipv4_tcp(b"", 65, 1, [1, 1, 1, 1], 443),             // boş TCP (SYN/ACK)
        ipv4_tcp(b"GET / HTTP/1.1\r\n\r\n", 65, 1, [1, 1, 1, 1], 443), // düz HTTP
        ipv4_tcp(b"\x17\x03\x03\x00\x05hello", 65, 1, [1, 1, 1, 1], 443), // TLS AppData
        ipv4_tcp(b"\x16\x03\x01\x00\x02\x02\x00", 65, 1, [1, 1, 1, 1], 443), // ServerHello
        ipv4_udp(b"\x16\x03\x01\x00\x10\x01xxxxxxxxxxxx", 65, [1, 1, 1, 1], 443), // UDP (TCP değil)
    ];

    for pkt in cases {
        let out = process_hello_detail(&pkt, &cfg, &doms, None, None, None);
        assert!(!out.is_hello, "ClientHello sayılmamalıydı");
        assert!(!out.split_applied);
        assert_eq!(out.packets, vec![pkt]);
    }
}

// ============================================================================ filtre ve öncelik testi

/// Filtre metinleri ve öncelikler Python sürümüyle (v1.3) bayt bayt aynı kalmalı.
#[test]
fn filtre_dizeleri_ve_oncelikler_python_ile_bayt_bayt_ayni() {
    assert_eq!(
        guard_filter(65),
        "outbound and !loopback and ((ip and ip.TTL != 65) or (ipv6 and ipv6.HopLimit != 65))"
    );
    assert_eq!(
        guard_filter(66),
        "outbound and !loopback and ((ip and ip.TTL != 66) or (ipv6 and ipv6.HopLimit != 66))"
    );
    assert_eq!(
        forward_guard_filter(65),
        "(ip and ip.TTL != 65) or (ipv6 and ipv6.HopLimit != 65)"
    );
    assert_eq!(
        forward_guard_filter(66),
        "(ip and ip.TTL != 66) or (ipv6 and ipv6.HopLimit != 66)"
    );
    assert_eq!(
        DPI_FILTER_FAST,
        "outbound and !loopback and tcp.DstPort == 443 and tcp.PayloadLength > 5 and \
         tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01"
    );
    assert_eq!(
        DPI_FILTER_SAFE,
        "outbound and !loopback and tcp.DstPort == 443 and tcp.PayloadLength > 5"
    );
    assert_eq!(QUIC_FILTER, "outbound and !loopback and udp.DstPort == 443");
    assert_eq!(DNS_FILTER, "outbound and !loopback and udp.DstPort == 53");
    assert_eq!(LEARN_FILTER, DPI_FILTER_FAST);

    assert_eq!(PRIO_LEARN, 2000);
    assert_eq!(PRIO_DNS, 1100);
    assert_eq!(PRIO_DPI, 1000);
    assert_eq!(PRIO_QUIC, 900);
    assert_eq!(PRIO_GUARD, 0);
}

// ============================================================================ netsh ayrıştırıcı testi

#[test]
fn netsh_hop_limit_ayristirma() {
    let en_ipv4 = "\
Querying active state...

IPv4 Global Parameters
----------------------------------------------
Default Hop Limit                   : 65 hops
Neighbor Cache Limit                : 256 entries per interface
Route Cache Limit                   : 128 entries per compartment
";
    assert_eq!(parse_hop_limit(en_ipv4), Some(65));

    let en_ipv6 = "\
Querying active state...

IPv6 Global Parameters
----------------------------------------------
Default Hop Limit                   : 128 hops
Neighbor Cache Limit                : 256 entries per interface
";
    assert_eq!(parse_hop_limit(en_ipv6), Some(128));

    // "hops" birimi olmadan yalnızca "Default Hop Limit : N"
    assert_eq!(parse_hop_limit("Default Hop Limit : 64\r\n"), Some(64));

    // Başlık farklıysa "(\d+)\s*hops" yedeği (Python'un ikinci regex'i)
    assert_eq!(parse_hop_limit("Varsayılan Sınır : 65 hops\n"), Some(65));
    assert_eq!(parse_hop_limit("limit: 70hops"), Some(70));

    // Türkçe Windows netsh çıktısı (düzgün UTF-8 ve OEM bozuk karakterli)
    let tr_utf8 = "\
Etkin durum sorgulanıyor...

IPv4 Genel Parametreleri
----------------------------------------------
Varsayılan Atlama Sınırı            : 65 atlama
Komşu Önbellek Sınırı               : arabirim başına 256 girdi
";
    assert_eq!(parse_hop_limit(tr_utf8), Some(65));

    let tr_oem = "Varsay\u{FFFD}lan Atlama S\u{FFFD}n\u{FFFD}r\u{FFFD}            : 128 atlama\r\n";
    assert_eq!(parse_hop_limit(tr_oem), Some(128));

    // Boş / alakasız / bozuk çıktılar -> None
    assert_eq!(parse_hop_limit(""), None);
    assert_eq!(parse_hop_limit("Neighbor Cache Limit : 256 entries"), None);
    assert_eq!(parse_hop_limit("Default Hop Limit : yok"), None);
}

// ============================================================================ guard, dns, stats, domain list, mutex

#[test]
fn guard_isleme_aktif_izleme_yerel_ve_forward() {
    let stats = Stats::new();

    // 1) Dış hedef IPv4 TTL=128 -> aktif modda 65'e düzeltilir
    let mut p = ipv4_tcp(b"hi", 128, 10, [1, 1, 1, 1], 443);
    let act = guard_process_packet(&mut p, 65, false, false, &stats);
    assert_eq!(
        act,
        GuardAction::Modified {
            orig_ttl: 128,
            proto: 6,
            dst: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            port: Some(443),
        }
    );
    assert_eq!(parse_ip(&p).unwrap().ttl, 65);
    assert!(checksums_ok(&p));
    assert_eq!(stats.guard_fixed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.guard_ttl_count(128), 1);

    // 2) Yerel hedef -> dokunulmaz, guard_local_skipped artar
    let mut local = ipv4_tcp(b"hi", 128, 10, [192, 168, 1, 1], 80);
    assert_eq!(guard_process_packet(&mut local, 65, false, false, &stats), GuardAction::PassUnchanged);
    assert_eq!(parse_ip(&local).unwrap().ttl, 128);
    assert_eq!(stats.guard_local_skipped.load(Ordering::Relaxed), 1);

    // 3) İzleme modu (--watch) -> TTL'e dokunulmaz, guard_seen_bad artar
    let mut watch_pkt = ipv6_tcp(b"hi", 64, 10, "2606:4700::1111".parse().unwrap(), 443);
    let act_w = guard_process_packet(&mut watch_pkt, 65, true, false, &stats);
    assert!(matches!(act_w, GuardAction::WatchObserved { orig_ttl: 64, .. }));
    assert_eq!(parse_ip(&watch_pkt).unwrap().ttl, 64);
    assert_eq!(stats.guard_seen_bad.load(Ordering::Relaxed), 1);

    // 4) Aktarılan (WSL/VM) trafik -> fwd sayaçları artar
    let mut fwd = ipv4_tcp(b"wsl", 63, 10, [8, 8, 8, 8], 443);
    let act_f = guard_process_packet(&mut fwd, 65, false, true, &stats);
    assert!(matches!(act_f, GuardAction::Modified { orig_ttl: 63, .. }));
    assert_eq!(parse_ip(&fwd).unwrap().ttl, 65);
    assert_eq!(stats.fwd_fixed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.fwd_ttl_count(63), 1);

    // 5) Bozuk paket -> çökmez, yerel/atlanan sayılır
    let mut junk = vec![0x00, 0x01, 0x02];
    assert_eq!(guard_process_packet(&mut junk, 65, false, false, &stats), GuardAction::PassUnchanged);
    assert_eq!(stats.guard_local_skipped.load(Ordering::Relaxed), 2);
}

struct SabitTasiyici(Result<Vec<u8>, &'static str>);

impl Tasiyici for SabitTasiyici {
    fn gonder(&self, _sunucu: &str, sorgu: &[u8]) -> Result<Vec<u8>, TasiyiciHata> {
        match &self.0 {
            Ok(ip_bytes) => {
                let mut a = Vec::with_capacity(sorgu.len() + 16);
                for v in [0u16, 0x8180, 1, 1, 0, 0] {
                    a.extend_from_slice(&v.to_be_bytes());
                }
                a.extend_from_slice(&sorgu[12..]);
                a.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
                a.extend_from_slice(ip_bytes);
                Ok(a)
            }
            Err(msg) => Err(TasiyiciHata::taze(io::Error::other(*msg))),
        }
    }
}

#[test]
fn dns_paketi_isleme_v4_v6_onbellek_ve_hata() {
    let q = build_dns_query("discord.com", 1, 0xBEEF);
    let resolver = DohResolver::tasiyici_ile(["1.1.1.1"], SabitTasiyici(Ok(vec![162, 159, 135, 232])));

    // IPv4: ilk çağrı önbelleksiz, ikinci çağrı önbellekten
    let pkt4 = ipv4_udp(&q, 65, [1, 1, 1, 1], 53);
    let DnsOutcome::Reply { packet: rep4, cached: c1 } = process_dns_packet(&pkt4, &resolver, true) else {
        panic!("IPv4 DNS yanıtı bekleniyordu");
    };
    assert!(!c1);
    assert!(checksums_ok(&rep4));
    let ru4 = parse_udp(&rep4).unwrap();
    assert_eq!((ru4.src_port, ru4.dst_port), (53, 51515));
    assert_eq!(&ru4.payload[..2], &[0xBE, 0xEF]);

    let DnsOutcome::Reply { cached: c2, .. } = process_dns_packet(&pkt4, &resolver, true) else {
        panic!("önbellek yanıtı bekleniyordu");
    };
    assert!(c2);

    // IPv6
    let pkt6 = ipv6_udp(&q, 65, "2606:4700:4700::1111".parse().unwrap(), 53);
    let DnsOutcome::Reply { packet: rep6, .. } = process_dns_packet(&pkt6, &resolver, true) else {
        panic!("IPv6 DNS yanıtı bekleniyordu");
    };
    assert!(checksums_ok(&rep6));
    assert_eq!(parse_udp(&rep6).unwrap().src_port, 53);

    // Kısa UDP yükü (< 12 bayt) -> passthrough (failed=false)
    let short_pkt = ipv4_udp(b"kisa", 65, [1, 1, 1, 1], 53);
    assert!(matches!(
        process_dns_packet(&short_pkt, &resolver, true),
        DnsOutcome::Passthrough { failed: false, .. }
    ));

    // DoH hatası -> passthrough (failed=true)
    let failing = DohResolver::tasiyici_ile(["1.1.1.1"], SabitTasiyici(Err("zaman aşımı")));
    assert!(matches!(
        process_dns_packet(&pkt4, &failing, true),
        DnsOutcome::Passthrough { failed: true, error: Some(_) }
    ));
}

#[test]
fn stats_ozet_ve_sifirlama() {
    let s = Stats::new();
    s.record_guard(false, false, 128);
    s.record_guard(true, true, 64);
    s.record_dpi_hello();
    s.record_dpi_split(Some("discord.com"));
    s.record_dpi_split(None);
    s.record_dns_answered(false);
    s.record_dns_answered(true);
    s.record_dns_failed();
    s.inc_errors();

    let snap = s.snapshot();
    assert!(snap.contains("TTL düzeltilen: 1"), "{snap}");
    assert!(snap.contains("TTL dağılımı: 128:1"), "{snap}");
    assert!(snap.contains("görülen (izleme): 1 | TTL dağılımı: 64:1"), "{snap}");
    assert!(snap.contains("ClientHello: 1 | bölünen: 2 | SNI'sız bölünen: 1 | alan adları: discord.com:1"), "{snap}");
    assert!(snap.contains("DNS (DoH ile) yanıtlanan: 2 (önbellekten 1) | DNS hatası: 1 | yerel: 0 | engellenen QUIC: 0 | hata: 1"), "{snap}");

    s.reset();
    let empty = s.snapshot();
    assert!(empty.contains("TTL düzeltilen: 0"), "{empty}");
    assert!(empty.contains("alan adları: -"), "{empty}");
}

#[test]
fn domain_list_yukleme_ve_izleyici_acik() {
    let dir = tempdir().unwrap();
    let dpath = dir.path().join("domains.txt");
    std::fs::write(&dpath, "discord.com\n").unwrap();
    let list = DomainList::new(&dpath);
    assert_eq!(*list.get(), vec!["discord.com".to_string()]);

    // Dosya silinince ve yeni içerikle tekrar yazılınca mtime değişir ve liste yenilenir
    std::fs::remove_file(&dpath).unwrap();
    assert!(list.reload_if_changed().is_empty());
    std::fs::write(&dpath, "roblox.com\ndiscord.gg\n").unwrap();
    assert_eq!(*list.reload_if_changed(), vec!["roblox.com".to_string(), "discord.gg".to_string()]);

    let ayar = dir.path().join("ayarlar.json");
    // Dosya yoksa varsayılan true, --no-izleyici ile false
    assert!(izleyici_acik(false, &ayar));
    assert!(!izleyici_acik(true, &ayar));
    std::fs::write(&ayar, r#"{"izleyici": false}"#).unwrap();
    assert!(!izleyici_acik(false, &ayar));

    // Engine başlangıç durumu (start() çağrılmadan)
    let mut eng = Engine::new();
    assert!(!eng.is_running());
    assert!(eng.monitor().is_none());
    eng.stop(); // çalışmıyorken güvenli no-op
    assert!(!eng.is_running());
}

#[test]
fn adli_mutex_ikinci_ornegi_engeller() {
    // `Local\` öneki yönetici yetkisi gerektirmez ve sistem genelini etkilemez.
    let name = format!("Local\\KendiDPI_Test_Mutex_{}", std::process::id());
    let g1 = acquire_named_mutex(&name).expect("ilk mutex alınmalıydı");
    assert!(acquire_named_mutex(&name).is_none(), "ikinci örnek engellenmeliydi");
    drop(g1);
    let g2 = acquire_named_mutex(&name).expect("bırakıldıktan sonra yeniden alınmalıydı");
    drop(g2);
}

// ============================================================================ v2 düzeltmeleri

use kendidpi_engine::engine::{DPI_FILTER_FORWARD, QUIC_FILTER_ILK};
use kendidpi_engine::windivert::{WinDivertDll, LAYER_NETWORK, LAYER_NETWORK_FORWARD};
use kendidpi_engine::winnet::AgDurumu;
use kendidpi_engine::workers::{dns_gecir, quic_engelle, DnsPolitika, IpHarita};
use std::time::{Duration, Instant};

/// `tracert` / `mtr`: bekçi TTL'i büyütürse her adım hedef gibi görünür.
#[test]
fn bekci_tracert_paketlerine_dokunmaz() {
    let icmp = |ttl: u8, tur: u8| {
        let mut p = vec![0x45, 0, 0, 28, 0, 1, 0, 0, ttl, 1, 0, 0, 192, 168, 1, 5, 8, 8, 8, 8, tur, 0, 0, 0, 0, 1, 0, 1];
        kendidpi_core::packet::fix_checksums(&mut p);
        p
    };
    let s = Stats::new();
    for ttl in [1, 5, 30] {
        let mut p = icmp(ttl, 8);
        assert_eq!(guard_process_packet(&mut p, 65, false, false, &s), GuardAction::PassUnchanged);
        assert_eq!(p[8], ttl);
    }
    // Normal ping ve düşük TTL'li TCP düzeltilmeye devam eder
    assert!(matches!(guard_process_packet(&mut icmp(128, 8), 65, false, false, &s), GuardAction::Modified { .. }));
    let mut tcp = ipv4_tcp(b"x", 5, 1, [8, 8, 8, 8], 443);
    assert!(matches!(guard_process_packet(&mut tcp, 65, false, false, &s), GuardAction::Modified { .. }));
}

/// SNI ikinci TCP parçasına kaymışsa siteye özel yöntem IP → ad haritasından bulunur.
#[test]
fn sni_gorunmuyorsa_ip_haritasi_kullanilir() {
    let d = tempdir().unwrap();
    let yol = d.path().join("stratejiler.json");
    std::fs::write(&yol, r#"{"discord.com": {"disorder": true, "split": "2,sni"}}"#).unwrap();
    let mut st = StrategyStore::new(&yol);
    let hello = build_client_hello(Some("discord.com"));
    let sni = parse_client_hello(&hello).sni_offset.unwrap();
    let pkt = ipv4_tcp(&hello[..sni], 65, 1000, [162, 159, 135, 232], 443);
    let cfg = DpiConfig { split_unknown: false, ..DpiConfig::default() };
    let doms = ["discord.com"];
    let ipucusuz = process_hello_detail(&pkt, &cfg, &doms, Some(&mut st), None, None);
    assert_eq!(ipucusuz.packets.len(), 1, "ad bilinmiyorsa ve split_unknown kapalıysa bölünmez");
    let ipuclu = process_hello_detail(&pkt, &cfg, &doms, Some(&mut st), None, Some("cdn.discord.com"));
    assert!(ipuclu.disorder && ipuclu.packets.len() == 2, "{:?}", ipuclu.positions);
    assert_eq!(verify_and_reassemble(&pkt, &ipuclu.packets), hello[..sni]);
}

#[test]
fn ip_haritasi() {
    let h = IpHarita::default();
    let (t, ip) = (Instant::now(), IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
    h.ekle("ornek.com", &[ip], t);
    h.ekle("cdn.discord.com", &[ip], t);
    h.ekle("baska.net", &[ip], t);
    assert_eq!(h.adlar(ip, t).len(), 3);
    assert_eq!(h.listedeki(ip, &["discord.com"], t).as_deref(), Some("cdn.discord.com"));
    assert!(h.adlar(ip, t + Duration::from_secs(7 * 3600)).is_empty(), "eski kayıt kullanılmaz");
    for i in 0..60_000u32 {
        h.ekle("x.com", &[IpAddr::V4(Ipv4Addr::from(i))], t);
    }
    assert!((0..60_000u32).filter(|i| !h.adlar(IpAddr::V4(Ipv4Addr::from(*i)), t).is_empty()).count() <= 20_000, "sınırsız büyümemeli");
}

#[test]
fn quic_yalniz_listedekilere() {
    let l = ["discord.com"];
    let a = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(quic_engelle(&a(&["www.discord.com"]), &l, false));
    assert!(quic_engelle(&a(&["google.com", "discord.com"]), &l, false));
    assert!(!quic_engelle(&a(&["google.com"]), &l, false));
    assert!(quic_engelle(&a(&[]), &l, false), "adı bilinmeyen adres TCP'ye düşürülür");
    assert!(quic_engelle(&a(&["google.com"]), &l, true));
}

#[test]
fn yerel_dns_sorgulari_doh_a_gitmez() {
    let q = |ad: &str| kendidpi_core::dns::build_dns_query(ad, 1, 7);
    let ag = AgDurumu { vpn_arayuzleri: vec![9], dns_ekleri: vec!["ofis.sirket.com.tr".into()] };
    let p = DnsPolitika { istisna: vec!["banka.com".into()], yedek: true };
    assert!(dns_gecir(&q("discord.com"), 9, &p, &ag), "VPN arayüzü");
    for ad in ["yazici", "nas.local", "git.ofis.sirket.com.tr", "www.banka.com"] {
        assert!(dns_gecir(&q(ad), 5, &p, &ag), "{ad}");
    }
    assert!(!dns_gecir(&q("discord.com"), 5, &p, &ag));
}

/// Filtreleri gerçek WinDivert derleyicisi kabul ediyor mu (yönetici izni gerekmez)?
#[test]
fn filtreler_derleniyor() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../KendiDPI");
    let dll = WinDivertDll::load_from_dir(&dir).expect("KendiDPI/WinDivert.dll");
    for (f, k) in [
        (guard_filter(65).as_str(), LAYER_NETWORK),
        (forward_guard_filter(65).as_str(), LAYER_NETWORK_FORWARD),
        (DPI_FILTER_FAST, LAYER_NETWORK),
        (DPI_FILTER_FORWARD, LAYER_NETWORK_FORWARD),
        (QUIC_FILTER, LAYER_NETWORK),
        (QUIC_FILTER_ILK, LAYER_NETWORK),
        (DNS_FILTER, LAYER_NETWORK),
    ] {
        let (ok, hata, konum) = dll.filter_ok(f, k).unwrap();
        assert!(ok, "{f}: {hata} (konum {konum})");
    }
}

/// Düzenleyici dosyayı kaydederken kilitli tutarsa liste sonra yine de yenilenmeli.
#[test]
fn kilitli_liste_sonra_okunur() {
    use std::os::windows::fs::OpenOptionsExt;
    let d = tempfile::tempdir().unwrap();
    let yol = d.path().join("domains.txt");
    std::fs::write(&yol, "a.com\n").unwrap();
    let l = DomainList::new(&yol);
    std::fs::write(&yol, "a.com\nb.com\n").unwrap();
    let yeni = std::fs::OpenOptions::new().write(true).open(&yol).unwrap();
    yeni.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5)).unwrap();
    drop(yeni);
    let kilit = std::fs::OpenOptions::new().read(true).share_mode(0).open(&yol).unwrap();
    assert_eq!(l.reload_if_changed().len(), 1, "okunamazken eski liste kalır");
    drop(kilit);
    assert_eq!(l.reload_if_changed().len(), 2, "kilit kalkınca yeni liste okunur");
    let kilit = std::fs::OpenOptions::new().read(true).share_mode(0).open(&yol).unwrap();
    let l = DomainList::new(&yol);
    assert_eq!(l.len(), 0);
    drop(kilit);
    assert_eq!(l.reload_if_changed().len(), 2, "açılışta kilitliyse de sonradan okunur");
}

struct YokTasiyici;

impl Tasiyici for YokTasiyici {
    fn gonder(&self, _sunucu: &str, sorgu: &[u8]) -> Result<Vec<u8>, TasiyiciHata> {
        let mut r = sorgu.to_vec();
        (r[2], r[3]) = (0x81, 0x83); // NXDOMAIN
        Ok(r)
    }
}

/// Modeme sorulan ve internette olmayan ad: düz DNS'e izin yoksa modeme (oradan operatöre) gitmez.
#[test]
fn olmayan_ad_duz_dns_kapaliyken_sizmaz() {
    let r = DohResolver::tasiyici_ile(["1.1.1.1"], YokTasiyici);
    let pkt = ipv4_udp(&build_dns_query("yazici-odasi.com", 1, 7), 65, [192, 168, 1, 1], 53);
    assert!(matches!(process_dns_packet(&pkt, &r, true), DnsOutcome::Passthrough { failed: false, .. }));
    assert!(matches!(process_dns_packet(&pkt, &r, false), DnsOutcome::Reply { .. }));
}
