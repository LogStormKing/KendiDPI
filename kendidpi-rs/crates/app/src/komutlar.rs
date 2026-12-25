//! Komut satırı alt komutları.

use crate::gunluk::{local_now, setup_logging, AppPaths};
use crate::secenekler::{virgullu, Args};
use crate::VERSION;
use chrono::{NaiveDate, TimeDelta};
use kendidpi_core::settings::Settings;
use kendidpi_core::{dns, domains, monitor, packet, tls, DEFAULT_TTL};
use kendidpi_engine::doh::DohResolver;
use kendidpi_engine::engine::{
    forward_guard_filter, guard_filter, izleyici_acik, Denetim, Engine, DPI_FILTER_FAST, QUIC_FILTER, QUIC_FILTER_ILK,
};
use kendidpi_engine::ogren::{self, Ogrenici};
use kendidpi_engine::windivert::{WinDivert, WinDivertDll, FLAG_SNIFF, LAYER_NETWORK, LAYER_NETWORK_FORWARD};
use kendidpi_engine::workers::{process_hello, DpiConfig};
use kendidpi_engine::{koruma, site_testi, system};
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

// ============================================================================ alt komutlar

pub fn cmd_run(args: &Args, paths: &AppPaths) -> u8 {
    setup_logging(&paths.log_dir, args.verbose, !args.hidden);
    if args.hidden {
        system::hide_console_window();
    }
    let Some(_instance_guard) = system::single_instance() else {
        log::error!(
            "KendiDPI zaten çalışıyor (başka bir pencerede ya da gizli açık). \
             İkinci kez açmaya gerek yok."
        );
        return 3;
    };

    let monitor_dir = if izleyici_acik(args.no_izleyici, &paths.here.join("ayarlar.json")) {
        Some(paths.loglar_dir.clone())
    } else {
        None
    };

    let mut cfg = args.motor_ayari(&Settings::load(paths.here.join("ayarlar.json")), paths);
    cfg.monitor_dir = monitor_dir;

    let mut engine = Engine::new();
    if !engine.start(&cfg) {
        return 2;
    }

    let stop = Arc::new(AtomicBool::new(false));
    if let Err(e) = system::install_ctrl_handler(Arc::clone(&stop)) {
        log::warn!("Ctrl+C işleyicisi kurulamadı: {e}");
    }

    log::info!(
        "Çalışıyor. Durdurmak için Ctrl+C. Log: {}",
        paths.log_dir.join("dpi.log").display()
    );

    let stats_interval = Duration::from_secs(args.stats_every.max(0) as u64);
    let mut last_stats = Instant::now();
    while !stop.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(200));
        if engine.denetle() == Denetim::Durdu {
            return 2;
        }
        if args.stats_every > 0 && last_stats.elapsed() >= stats_interval {
            last_stats = Instant::now();
            log::info!("{}", engine.stats().snapshot());
        }
    }

    engine.stop();
    0
}

fn parse_iso_date(s: &str) -> Option<NaiveDate> {
    if s.len() != 10 {
        return None;
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d").ok()
}

pub fn cmd_rapor(args: &Args, paths: &AppPaths) -> u8 {
    let now = local_now();
    let bit = match &args.bitis {
        Some(s) => match parse_iso_date(s) {
            Some(d) => d,
            None => {
                println!("Tarih biçimi YYYY-AA-GG olmalı, örn: --baslangic 2026-12-01");
                return 1;
            }
        },
        None => now.date(),
    };
    let bas = match &args.baslangic {
        Some(s) => match parse_iso_date(s) {
            Some(d) => d,
            None => {
                println!("Tarih biçimi YYYY-AA-GG olmalı, örn: --baslangic 2026-12-01");
                return 1;
            }
        },
        None => bit - TimeDelta::days(6),
    };
    let (bas, bit) = if bas > bit { (bit, bas) } else { (bas, bit) };
    match monitor::rapor_yaz(&paths.loglar_dir, bas, bit, now) {
        Ok((yol, metin)) => {
            println!("{metin}");
            println!("Rapor kaydedildi: {}", yol.display());
            0
        }
        Err(e) => {
            eprintln!("Rapor yazılamadı: {e}");
            1
        }
    }
}

/// `selftest` içindeki ağsız paket işleme öz denetimi.
fn packet_self_check() -> Result<(), String> {
    let mut ch = build_minimal_client_hello("discord.com");
    let hello = tls::parse_client_hello(&ch);
    if !hello.is_client_hello || hello.sni.as_deref() != Some("discord.com") {
        return Err("ClientHello SNI ayrıştırma başarısız".to_string());
    }
    let pkt = wrap_ipv4_tcp(&ch, 128, 1000, [162, 159, 135, 232]);
    if !packet::checksums_ok(&pkt) {
        return Err("IPv4/TCP checksum doğrulaması başarısız".to_string());
    }
    let mut ttl_pkt = pkt.clone();
    packet::set_ttl(&mut ttl_pkt, DEFAULT_TTL);
    if packet::parse_ip(&ttl_pkt).map(|i| i.ttl) != Some(DEFAULT_TTL)
        || !packet::checksums_ok(&ttl_pkt)
    {
        return Err("set_ttl başarısız".to_string());
    }
    let pieces = process_hello(&ttl_pkt, &DpiConfig::default(), &["discord.com"], None, None);
    if pieces.len() < 2 {
        return Err("process_hello bölme üretmedi".to_string());
    }
    for p in &pieces {
        if !packet::checksums_ok(p) {
            return Err("bölünmüş parça checksum hatalı".to_string());
        }
        if packet::parse_ip(p).map(|i| i.ttl) != Some(DEFAULT_TTL) {
            return Err("bölünmüş parça TTL'i değişmiş".to_string());
        }
    }
    ch.clear();
    let q = dns::build_dns_query("discord.com", 1, 0x4242);
    if dns::dns_question_key(&q) != Some(&q[2..]) {
        return Err("DNS soru anahtarı başarısız".to_string());
    }
    Ok(())
}

fn build_minimal_client_hello(host: &str) -> Vec<u8> {
    let host_b = host.as_bytes();
    let sni_entry_len = 1 + 2 + host_b.len();
    let sni_list_len = sni_entry_len;
    let sni_ext_data_len = 2 + sni_list_len;
    let exts_len = 4 + sni_ext_data_len;

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0xAB; 32]); // random
    body.push(0); // session_id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
    body.extend_from_slice(&[0x01, 0x00]); // compression
    body.extend_from_slice(&(exts_len as u16).to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // ext type SNI
    body.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    body.push(0); // host_name
    body.extend_from_slice(&(host_b.len() as u16).to_be_bytes());
    body.extend_from_slice(host_b);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut out = Vec::with_capacity(5 + rec_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x01); // ClientHello
    out.extend_from_slice(&[((hs_len >> 16) & 0xFF) as u8, ((hs_len >> 8) & 0xFF) as u8, (hs_len & 0xFF) as u8]);
    out.extend_from_slice(&body);
    out
}

fn wrap_ipv4_tcp(payload: &[u8], ttl: u8, seq: u32, dst: [u8; 4]) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend_from_slice(&50000u16.to_be_bytes());
    tcp.extend_from_slice(&443u16.to_be_bytes());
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
    packet::fix_checksums(&mut p);
    p
}

pub fn cmd_selftest(args: &Args, paths: &AppPaths) -> u8 {
    selftest(args, paths, baska_kopya_acik(), &mut |s| println!("{s}"))
}

/// Kurulum ve bağlantı testi; satırları `yaz`a verir (konsol ya da pencere). Hata yoksa 0.
pub fn selftest(args: &Args, paths: &AppPaths, motor_acik: bool, yaz: &mut dyn FnMut(&str)) -> u8 {
    let ayar = Settings::load(paths.here.join("ayarlar.json"));
    yaz(&format!("=== Kendi DPI v{VERSION} - Kendi kendini test ===\n"));
    let mut fails = 0usize;
    let mut item = |name: &str, ok: Option<bool>, detail: &str| {
        let mark = match ok {
            Some(true) => "[ OK ]",
            Some(false) => {
                fails += 1;
                "[HATA]"
            }
            None => "[BİLGİ]",
        };
        if detail.is_empty() {
            yaz(&format!("{mark} {name}"));
        } else {
            yaz(&format!("{mark} {name}\n        {detail}"));
        }
    };

    let is_64 = cfg!(target_pointer_width = "64");
    item(
        "Uygulama sürümü",
        Some(is_64),
        &format!("KendiDPI v{VERSION} (Rust, {}-bit)", usize::BITS),
    );

    let admin = system::is_admin();
    item(
        "Yönetici yetkisi",
        Some(admin),
        if admin { "" } else { "Programı sağ tıkla > 'Yönetici olarak çalıştır' ile aç." },
    );

    let dll_ok = paths.here.join("WinDivert.dll").exists();
    let sys_ok = paths.here.join("WinDivert64.sys").exists();
    item(
        "WinDivert dosyaları",
        Some(dll_ok && sys_ok),
        if dll_ok && sys_ok {
            ""
        } else {
            "WinDivert.dll ve WinDivert64.sys bu klasörde olmalı."
        },
    );

    let hops = system::system_hop_limits();
    let target = u32::from(args.ttl);
    let ttl_ok = hops.ipv4 == Some(target) && hops.ipv6 == Some(target);
    let ttl_detail = format!(
        "IPv4={} IPv6={}{}",
        hops.ipv4.map_or_else(|| "None".to_string(), |v| v.to_string()),
        hops.ipv6.map_or_else(|| "None".to_string(), |v| v.to_string()),
        if ttl_ok { "" } else { "  -> 'KendiDPI.exe run' bunu otomatik düzeltir." }
    );
    item(&format!("Sistem TTL = {}", args.ttl), Some(ttl_ok), &ttl_detail);

    if admin && dll_ok && sys_ok {
        match WinDivertDll::load_from_dir(&paths.here).map(Arc::new) {
            Ok(dll) => {
                let guard_flt = guard_filter(args.ttl);
                for (name, flt) in [
                    ("Bekçi filtresi", guard_flt.as_str()),
                    ("DPI hızlı filtresi", DPI_FILTER_FAST),
                    ("QUIC filtresi", QUIC_FILTER),
                    ("QUIC (liste) filtresi", QUIC_FILTER_ILK),
                ] {
                    match dll.filter_ok(flt, LAYER_NETWORK) {
                        Ok((good, err, pos)) => item(
                            name,
                            Some(good),
                            &if good { String::new() } else { format!("{err} (konum {pos})") },
                        ),
                        Err(e) => item(name, Some(false), &e.to_string()),
                    }
                }
                let fwd_ttl = if args.forward_ttl > 0 { args.forward_ttl } else { args.ttl };
                let fwd_flt = forward_guard_filter(fwd_ttl);
                match dll.filter_ok(&fwd_flt, LAYER_NETWORK_FORWARD) {
                    Ok((good, err, pos)) => item(
                        "Aktarılan trafik (WSL) bekçi filtresi",
                        Some(good),
                        &if good { String::new() } else { format!("{err} (konum {pos})") },
                    ),
                    Err(e) => item("Aktarılan trafik (WSL) bekçi filtresi", Some(false), &e.to_string()),
                }
                match WinDivert::open_with_dll(dll, "false", LAYER_NETWORK, 0, FLAG_SNIFF) {
                    Ok(wd) => {
                        let _ = wd.shutdown();
                        drop(wd);
                        item("WinDivert sürücüsü yüklenebiliyor", Some(true), "");
                    }
                    Err(e) => item("WinDivert sürücüsü yüklenebiliyor", Some(false), &e.to_string()),
                }
            }
            Err(e) => item("WinDivert sürücüsü yüklenebiliyor", Some(false), &e.to_string()),
        }
    }

    item(
        "Klasör koruması",
        if koruma::guvenli_mi(&paths.here) { Some(true) } else { None },
        &if koruma::guvenli_mi(&paths.here) {
            String::new()
        } else {
            format!("{} klasörüne yönetici olmayan programlar da yazabiliyor. Ayarlayıcı ile kurarsan korunur.", paths.here.display())
        },
    );

    match packet_self_check() {
        Ok(()) => item("Paket işleme birim testleri", Some(true), ""),
        Err(e) => item("Paket işleme birim testleri", Some(false), &e),
    }

    let dom_list = domains::read_domains(&args.domains).unwrap_or_default();
    item(
        "Engelli alan adı listesi",
        Some(!dom_list.is_empty()),
        &format!("{} alan adı", dom_list.len()),
    );

    // Sistem DNS: discord.com
    let sys_ips: BTreeSet<Ipv4Addr> = match ("discord.com", 443).to_socket_addrs() {
        Ok(addrs) => addrs
            .filter_map(|sa| match sa {
                SocketAddr::V4(v4) => Some(*v4.ip()),
                SocketAddr::V6(_) => None,
            })
            .collect(),
        Err(e) => {
            item("Sistem DNS: discord.com", Some(false), &e.to_string());
            BTreeSet::new()
        }
    };

    // DoH (Cloudflare / Google) DNS sorgusu
    let doh_ips: BTreeSet<Ipv4Addr> = match DohResolver::zaman_asimi_ile(
        args.doh_sunuculari(&ayar),
        Duration::from_secs(8),
    )
    .and_then(|r| {
        let q = dns::build_dns_query("discord.com", 1, 0x4242);
        r.resolve(&q)
    }) {
        Ok((resp, _)) => dns::parse_dns_a_records(&resp).into_iter().collect(),
        Err(e) => {
            item("DoH (Cloudflare) DNS sorgusu", None, &format!("yapılamadı: {e}"));
            BTreeSet::new()
        }
    };

    if !sys_ips.is_empty() {
        let sys_str = fmt_ip_set(&sys_ips);
        if !doh_ips.is_empty() && sys_ips.is_disjoint(&doh_ips) {
            item(
                "Sistem DNS: discord.com",
                Some(false),
                &format!(
                    "Sistem: {sys_str} / Gerçek: {}  -> DNS zehirlenmiş olabilir. \
                     Kendi DPI'yi başlat ya da Ayarlayıcı ile şifreli DNS'i aç.",
                    fmt_ip_set(&doh_ips)
                ),
            );
        } else {
            item("Sistem DNS: discord.com", Some(true), &sys_str);
        }
    }

    // Düz DNS (UDP 53 -> 1.1.1.1)
    let udp_res = site_testi::duz_dns("discord.com", Duration::from_secs(5)).map(|v| v.into_iter().collect::<BTreeSet<Ipv4Addr>>());
    match udp_res {
        Ok(plain_ips) => {
            let plain_str = fmt_ip_set(&plain_ips);
            if !doh_ips.is_empty() && plain_ips.is_disjoint(&doh_ips) {
                // Motor kapalıyken operatörün araya girmesi beklenen durumdur, hata değil
                item(
                    "Düz DNS (UDP 53 -> 1.1.1.1): discord.com",
                    if motor_acik { Some(false) } else { None },
                    &format!(
                        "Cevap: {plain_str}  -> Operatör düz DNS'i ele geçiriyor.{}",
                        if motor_acik { " Kendi DPI açıkken düzelmeliydi." } else { " Kendi DPI açılınca düzelir." }
                    ),
                );
            } else {
                item("Düz DNS (UDP 53 -> 1.1.1.1): discord.com", Some(true), &plain_str);
            }
        }
        Err(e) => item("Düz DNS (UDP 53 -> 1.1.1.1): discord.com", Some(false), &e.to_string()),
    }

    // Bağlantı testleri (sistem DNS'i ile)
    for host in ["www.google.com", "discord.com", "gateway.discord.gg"] {
        match system::tls_head_check(host, None, Duration::from_secs(8)) {
            Ok((first, dt)) => item(
                &format!("HTTPS bağlantısı: {host}"),
                Some(true),
                &format!("{first}  ({:.2} sn)", dt.as_secs_f64()),
            ),
            Err(e) => item(
                &format!("HTTPS bağlantısı: {host}"),
                Some(false),
                &format!(
                    "{e}  -> DNS mi DPI mı? Aşağıdaki 'DPI testi' satırına bak."
                ),
            ),
        }
    }

    // DPI testi: gerçek Discord IP'sine doğrudan bağlan
    if let Some(&first_ip) = doh_ips.iter().next() {
        match system::tls_head_check("discord.com", Some(first_ip), Duration::from_secs(8)) {
            Ok((first, dt)) => item(
                &format!("DPI testi (gerçek IP {first_ip})"),
                Some(true),
                &format!("{first}  ({:.2} sn)", dt.as_secs_f64()),
            ),
            Err(e) => item(
                &format!("DPI testi (gerçek IP {first_ip})"),
                Some(false),
                &format!(
                    "{e}  -> KendiDPI açık mı? Açıksa README'deki --disorder / --split denemelerine geç."
                ),
            ),
        }
    }

    // Çakışabilecek programlar
    for (exe, not) in system::cakisan_programlar() {
        item(&format!("Çalışan program: {exe}"), Some(false), not);
    }

    if fails > 0 {
        yaz(&format!("\nSonuç: {fails} hata."));
        1
    } else {
        yaz("\nSonuç: her şey yolunda görünüyor.");
        0
    }
}

fn fmt_ip_set(set: &BTreeSet<Ipv4Addr>) -> String {
    let inner: Vec<String> = set.iter().map(ToString::to_string).collect();
    format!("[{}]", inner.join(", "))
}

pub fn cmd_liste(path: &Path) -> u8 {
    let sections = domains::read_sections(path);
    if sections.is_empty() {
        println!("  Liste boş.");
        return 0;
    }
    let mut total = 0usize;
    for (sec, doms) in &sections {
        println!("\n  {sec}:");
        for d in doms {
            println!("    {d}");
            total += 1;
        }
    }
    println!("\n  Toplam {total} alan adı  ({})", path.display());
    0
}

fn say_added(added: &[String], skipped: &[String]) -> usize {
    for d in added {
        println!("  [+] {d}");
    }
    for d in skipped {
        println!("  [=] {d} (zaten listede)");
    }
    added.len()
}

pub fn cmd_ekle(path: &Path, items: &[String], dll_klasoru: &Path) -> u8 {
    if items.is_empty() {
        println!("Kullanım: KendiDPI.exe ekle <uygulama|site> [başka ...]");
        let hazir: Vec<&str> = domains::PRESETS.iter().map(|(n, _)| *n).collect();
        println!("Hazır uygulamalar: {}", hazir.join(", "));
        return 0;
    }
    if items.len() == 1 && matches!(items[0].to_lowercase().as_str(), "ogren" | "öğren") {
        return ogren_konsol(path, dll_klasoru);
    }
    let mut errors = 0usize;
    let mut total_added = 0usize;
    for item in items {
        if let Some(preset_name) = domains::find_preset(item) {
            if let Some(list) = domains::preset(preset_name) {
                println!("{preset_name}:");
                match domains::add_domains(path, list, preset_name) {
                    Ok((added, skipped)) => total_added += say_added(&added, &skipped),
                    Err(e) => {
                        eprintln!("  [!] Kaydedilemedi: {e}");
                        errors += 1;
                    }
                }
                continue;
            }
        }
        let Some(norm) = domains::normalize(item) else {
            println!("  [!] '{item}' geçerli bir adres değil, atlandı.");
            errors += 1;
            continue;
        };
        match domains::add_domains(path, &[norm], domains::CUSTOM_SECTION) {
            Ok((added, skipped)) => total_added += say_added(&added, &skipped),
            Err(e) => {
                eprintln!("  [!] Kaydedilemedi: {e}");
                errors += 1;
            }
        }
    }
    if total_added > 0 {
        println!(
            "Kaydedildi. KendiDPI açıksa birkaç saniye içinde kendiliğinden uygular, \
             yeniden başlatmaya gerek yok."
        );
        println!("Uygulama zaten açıksa onu bir kez kapatıp aç (eski bağlantılar etkilenmez).");
    }
    if errors > 0 { 1 } else { 0 }
}

pub fn cmd_sil(path: &Path, items: &[String]) -> u8 {
    if items.is_empty() {
        println!("Kullanım: KendiDPI.exe sil site.com [başka.com ...]");
        return 1;
    }
    let mut errors = 0usize;
    for item in items {
        let targets: Vec<String> = if let Some(preset_name) = domains::find_preset(item) {
            domains::preset(preset_name)
                .unwrap_or(&[])
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else if let Some(norm) = domains::normalize(item) {
            vec![norm]
        } else {
            println!("  [!] '{item}' geçerli bir adres değil.");
            errors += 1;
            continue;
        };
        match domains::remove_domains(path, &targets) {
            Ok(removed) if !removed.is_empty() => {
                for d in removed {
                    println!("  [-] {d}");
                }
            }
            Ok(_) => {
                println!("  [!] '{item}' listede yok.");
                errors += 1;
            }
            Err(e) => {
                eprintln!("  [!] Silinemedi: {e}");
                errors += 1;
            }
        }
    }
    if errors > 0 { 1 } else { 0 }
}


fn satir_oku(soru: &str) -> String {
    print!("{soru}");
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
    s.trim().to_string()
}

/// Uygulamanın bağlandığı alan adlarını dinleyip seçtirir.
fn ogren_konsol(path: &Path, dll_klasoru: &Path) -> u8 {
    let o = match Ogrenici::baslat(dll_klasoru) {
        Ok(o) => o,
        Err(e) => {
            println!("[!] {e}");
            return 2;
        }
    };
    println!("\nDinleniyor. Şimdi eklemek istediğin uygulamayı AÇ ve biraz kullan");
    println!("(giriş yap, bir oyuna/sayfaya gir). Uygulama zaten açıksa kapatıp yeniden aç.");
    satir_oku("\n[Enter] ile dinlemeyi bitir... ");
    let gorulen = o.gorulenler();
    drop(o);
    let (gruplar, zaten) = ogren::grupla(&gorulen, &domains::read_domains(path).unwrap_or_default());
    if !zaten.is_empty() {
        println!("\nZaten listede olanlar: {}", zaten.join(", "));
    }
    if gruplar.is_empty() {
        println!("\nYeni alan adı görülmedi. Uygulamayı dinleme sırasında açtığından emin ol.");
        return 0;
    }
    println!();
    for (i, g) in gruplar.iter().enumerate() {
        println!("  {:>2}) {}{}  ({})", i + 1, g.kok, if g.genel { "  [genel servis]" } else { "" }, g.ornekler.join(", "));
    }
    let secim = satir_oku("\nEklenecekler (ör. 1,3; boş: hiçbiri): ");
    let secilen: Vec<&str> = virgullu(&secim)
        .iter()
        .filter_map(|x| x.parse::<usize>().ok()?.checked_sub(1))
        .filter_map(|i| gruplar.get(i).map(|g| g.kok.as_str()))
        .collect();
    if secilen.is_empty() {
        return 0;
    }
    let ad = domains::clean_section_name(&satir_oku("Uygulama adı (boş: Kendi eklemelerin): "));
    match domains::add_domains(path, &secilen, if ad.is_empty() { domains::CUSTOM_SECTION } else { &ad }) {
        Ok((a, z)) => {
            say_added(&a, &z);
            0
        }
        Err(e) => {
            println!("[!] Kaydedilemedi: {e}");
            1
        }
    }
}

/// Başka bir KendiDPI (pencere ya da konsol) açık mı?
fn baska_kopya_acik() -> bool {
    system::single_instance().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secenekler::{parse_args, ParseResult};
    use std::fs;

    fn s(arr: &[&str]) -> Vec<String> {
        arr.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn paket_oz_denetimi_gecer() {
        packet_self_check().unwrap();
    }

    #[test]
    fn rapor_tarih_ayristirma() {
        assert_eq!(parse_iso_date("2026-12-01"), NaiveDate::from_ymd_opt(2026, 12, 1));
        assert_eq!(parse_iso_date("2026-1-1"), None);
        assert_eq!(parse_iso_date("gecersiz"), None);
    }

    #[test]
    fn rapor_ve_liste_ekle_sil_agsiz_calisir() {
        let dir = std::env::temp_dir().join(format!("kd_app_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dom = dir.join("domains.txt");
        let paths = AppPaths {
            here: dir.clone(),
            log_dir: dir.join("logs"),
            default_domains: dom.clone(),
            loglar_dir: dir.join("loglar"),
        };

        assert_eq!(cmd_ekle(&dom, &s(&["discord.com", "roblox"]), &dir), 0);
        assert_eq!(cmd_liste(&dom), 0);
        let loaded = domains::read_domains(&dom).unwrap();
        assert!(loaded.contains(&"discord.com".to_string()));
        assert!(loaded.contains(&"roblox.com".to_string()));

        assert_eq!(cmd_sil(&dom, &s(&["discord.com"])), 0);
        assert!(!domains::read_domains(&dom).unwrap().contains(&"discord.com".to_string()));

        let ParseResult::Ok(r_args) =
            parse_args(&s(&["rapor", "--baslangic", "2026-12-01", "--bitis", "2026-12-03"]), &dom)
        else {
            panic!("rapor argümanları ayrıştırılamadı");
        };
        assert_eq!(cmd_rapor(&r_args, &paths), 0);
        assert!(paths.loglar_dir.join("rapor_2026-12-01_2026-12-03.txt").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
