//! KendiDPI.exe (Aşama 2: konsol motoru, Aşama 4: arayüz ve tepsi).
//!
//! Python `kaynak/dpi.py` `build_parser`, `run`, `selftest`, `rapor`, `ekle`, `sil`, `liste`
//! alt komutlarının ve seçeneklerinin birebir karşılığıdır. İkili boyutunu küçük tutmak için
//! `clap` yerine elle yazılmış küçük bir argüman ayrıştırıcısı kullanır.
//!
//! Python'dan bilinçli farklar:
//! - Aşama 2'de henüz GUI/tepsi yoktur: argümansız çalıştırma veya `--tepsi` konsol modunda
//!   `run` olarak çalışır (Aşama 4'te arayüz eklenecek).
//! - `--guncelle-uygula` ve `ekle ogren` etkileşimli öğrenme/güncelleme akışları Aşama 3-4'e
//!   bırakılmıştır; verildiğinde açıklayıcı mesajla çıkar.
//! - `selftest` DoH doğrulaması harici JSON uç noktası yerine doğrudan motorun kendi
//!   `DohResolver` + `core::dns` (RFC 8484) yığınını kullanır.

use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use kendidpi_core::{dns, domains, monitor, packet, tls, DEFAULT_TTL};
use kendidpi_engine::doh::{DohResolver, VARSAYILAN_SUNUCULAR};
use kendidpi_engine::engine::{
    forward_guard_filter, guard_filter, izleyici_acik, Engine, EngineConfig, DPI_FILTER_FAST,
    QUIC_FILTER,
};
use kendidpi_engine::system;
use kendidpi_engine::windivert::{
    WinDivert, WinDivertDll, FLAG_SNIFF, LAYER_NETWORK, LAYER_NETWORK_FORWARD,
};
use kendidpi_engine::workers::{process_hello, DpiConfig};
use log::{Level, LevelFilter, Log, Metadata, Record};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const LOG_MAX_BYTES: u64 = 2_000_000;
const LOG_BACKUPS: usize = 3;

// ============================================================================ yollar

struct AppPaths {
    here: PathBuf,
    log_dir: PathBuf,
    default_domains: PathBuf,
    loglar_dir: PathBuf,
}

impl AppPaths {
    fn resolve() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));

        let mut here = exe_dir;
        if !here.join("WinDivert.dll").exists() {
            if let Some(parent) = here.parent() {
                let alt = parent.join("KendiDPI");
                if alt.join("WinDivert.dll").exists() {
                    here = alt;
                }
            }
        }
        let log_dir = here.join("logs");
        let default_domains = here.join("domains.txt");
        let loglar_dir = match here.parent() {
            Some(kok) if kok.join("kaynak").is_dir() => kok.join("loglar"),
            _ => here.join("loglar"),
        };
        Self { here, log_dir, default_domains, loglar_dir }
    }
}

// ============================================================================ yerel zaman & günlük

fn local_now() -> NaiveDateTime {
    let (y, m, d, h, mi, s) = system::local_datetime_parts();
    NaiveDate::from_ymd_opt(y, m, d)
        .and_then(|date| date.and_hms_opt(h, mi, s))
        .unwrap_or_else(|| NaiveDate::from_ymd_opt(1970, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap())
}

struct FileSink {
    path: PathBuf,
}

impl FileSink {
    fn write_line(&mut self, line: &str) {
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() >= LOG_MAX_BYTES {
                self.rotate();
            }
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = f.write_all(line.as_bytes());
        }
    }

    fn rotate(&self) {
        for i in (1..=LOG_BACKUPS).rev() {
            let dst = backup_path(&self.path, i);
            if i == LOG_BACKUPS {
                let _ = fs::remove_file(&dst);
            }
            let src = if i == 1 { self.path.clone() } else { backup_path(&self.path, i - 1) };
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
    }
}

fn backup_path(base: &Path, n: usize) -> PathBuf {
    let mut s = base.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

struct AppLogger {
    level: LevelFilter,
    console: bool,
    file: Mutex<FileSink>,
}

impl Log for AppLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= self.level
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let now = local_now();
        let lvl = match record.level() {
            Level::Error => "ERROR  ",
            Level::Warn => "WARNING",
            Level::Info => "INFO   ",
            Level::Debug => "DEBUG  ",
            Level::Trace => "TRACE  ",
        };
        if self.console {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{} {} {}", now.format("%H:%M:%S"), lvl, record.args());
        }
        let file_line = format!("{} {} {}\n", now.format("%Y-%m-%d %H:%M:%S"), lvl, record.args());
        self.file.lock().unwrap_or_else(|e| e.into_inner()).write_line(&file_line);
    }

    fn flush(&self) {
        let _ = io::stdout().flush();
    }
}

static LOGGER: OnceLock<AppLogger> = OnceLock::new();

fn setup_logging(log_dir: &Path, verbose: bool, console: bool) {
    if LOGGER.get().is_some() {
        return;
    }
    let _ = fs::create_dir_all(log_dir);
    let level = if verbose { LevelFilter::Debug } else { LevelFilter::Info };
    let logger = AppLogger {
        level,
        console,
        file: Mutex::new(FileSink { path: log_dir.join("dpi.log") }),
    };
    if LOGGER.set(logger).is_ok() {
        if let Some(l) = LOGGER.get() {
            let _ = log::set_logger(l);
            log::set_max_level(level);
        }
    }
}

// ============================================================================ CLI ayrıştırıcı

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Run,
    Selftest,
    Ekle,
    Sil,
    Liste,
    Rapor,
}

impl Command {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "run" => Some(Self::Run),
            "selftest" => Some(Self::Selftest),
            "ekle" => Some(Self::Ekle),
            "sil" => Some(Self::Sil),
            "liste" => Some(Self::Liste),
            "rapor" => Some(Self::Rapor),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    command: Command,
    items: Vec<String>,
    ttl: u8,
    watch: bool,
    no_guard: bool,
    no_forward_guard: bool,
    forward_ttl: u8,
    no_dpi: bool,
    no_quic_block: bool,
    no_dns: bool,
    doh: String,
    all_domains: bool,
    split_unknown: bool,
    split: String,
    disorder: bool,
    domains: PathBuf,
    no_izleyici: bool,
    baslangic: Option<String>,
    bitis: Option<String>,
    stats_every: i64,
    verbose: bool,
    hidden: bool,
    konsol: bool,
    tepsi: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum ParseResult {
    Ok(Args),
    Help,
    Version,
    UpdateApply(Vec<String>),
    Err(String),
}

fn parse_args(argv: &[String], default_domains: &Path) -> ParseResult {
    if argv.first().map(String::as_str) == Some("--guncelle-uygula") {
        return ParseResult::UpdateApply(argv[1..].to_vec());
    }

    let mut command: Option<Command> = None;
    let mut items: Vec<String> = Vec::new();
    let mut ttl_raw: i64 = i64::from(DEFAULT_TTL);
    let mut watch = false;
    let mut no_guard = false;
    let mut no_forward_guard = false;
    let mut forward_ttl_raw: i64 = 0;
    let mut no_dpi = false;
    let mut no_quic_block = false;
    let mut no_dns = false;
    let mut doh = VARSAYILAN_SUNUCULAR.join(",");
    let mut all_domains = false;
    let mut split_unknown = true;
    let mut split = "1,midsni".to_string();
    let mut disorder = false;
    let mut domains_path = default_domains.to_path_buf();
    let mut no_izleyici = false;
    let mut baslangic: Option<String> = None;
    let mut bitis: Option<String> = None;
    let mut stats_every: i64 = 60;
    let mut verbose = false;
    let mut hidden = false;
    let mut konsol = false;
    let mut tepsi = false;

    let mut i = 0;
    let mut positional_only = false;
    while i < argv.len() {
        let arg = &argv[i];
        i += 1;

        if !positional_only && arg == "--" {
            positional_only = true;
            continue;
        }

        if !positional_only && arg.starts_with('-') && arg != "-" {
            let (flag, inline_val) = match arg.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (arg.as_str(), None),
            };

            let mut take_val = |flag_name: &str| -> Result<String, String> {
                if let Some(v) = inline_val {
                    return Ok(v.to_string());
                }
                if i < argv.len() {
                    let v = argv[i].clone();
                    i += 1;
                    Ok(v)
                } else {
                    Err(format!("{flag_name} bir değer gerektirir"))
                }
            };

            let reject_inline = |flag_name: &str| -> Result<(), String> {
                if inline_val.is_some() {
                    Err(format!("{flag_name} değer almaz"))
                } else {
                    Ok(())
                }
            };

            match flag {
                "-h" | "--help" => return ParseResult::Help,
                "-V" | "--version" => return ParseResult::Version,
                "--watch" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    watch = true;
                }
                "--no-guard" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    no_guard = true;
                }
                "--no-forward-guard" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    no_forward_guard = true;
                }
                "--no-dpi" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    no_dpi = true;
                }
                "--no-quic-block" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    no_quic_block = true;
                }
                "--no-dns" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    no_dns = true;
                }
                "--all-domains" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    all_domains = true;
                }
                "--no-split-unknown" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    split_unknown = false;
                }
                "--disorder" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    disorder = true;
                }
                "--no-izleyici" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    no_izleyici = true;
                }
                "-v" | "--verbose" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    verbose = true;
                }
                "--hidden" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    hidden = true;
                }
                "--konsol" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    konsol = true;
                }
                "--tepsi" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    tepsi = true;
                }
                "--ttl" => {
                    let v = match take_val(flag) {
                        Ok(v) => v,
                        Err(e) => return ParseResult::Err(e),
                    };
                    match v.parse::<i64>() {
                        Ok(n) => ttl_raw = n,
                        Err(_) => return ParseResult::Err(format!("--ttl geçersiz sayı: {v}")),
                    }
                }
                "--forward-ttl" => {
                    let v = match take_val(flag) {
                        Ok(v) => v,
                        Err(e) => return ParseResult::Err(e),
                    };
                    match v.parse::<i64>() {
                        Ok(n) => forward_ttl_raw = n,
                        Err(_) => {
                            return ParseResult::Err(format!("--forward-ttl geçersiz sayı: {v}"));
                        }
                    }
                }
                "--stats-every" => {
                    let v = match take_val(flag) {
                        Ok(v) => v,
                        Err(e) => return ParseResult::Err(e),
                    };
                    match v.parse::<i64>() {
                        Ok(n) => stats_every = n,
                        Err(_) => {
                            return ParseResult::Err(format!("--stats-every geçersiz sayı: {v}"));
                        }
                    }
                }
                "--doh" => match take_val(flag) {
                    Ok(v) => doh = v,
                    Err(e) => return ParseResult::Err(e),
                },
                "--split" => match take_val(flag) {
                    Ok(v) => split = v,
                    Err(e) => return ParseResult::Err(e),
                },
                "--domains" => match take_val(flag) {
                    Ok(v) => domains_path = PathBuf::from(v),
                    Err(e) => return ParseResult::Err(e),
                },
                "--baslangic" => match take_val(flag) {
                    Ok(v) => baslangic = Some(v),
                    Err(e) => return ParseResult::Err(e),
                },
                "--bitis" => match take_val(flag) {
                    Ok(v) => bitis = Some(v),
                    Err(e) => return ParseResult::Err(e),
                },
                other => return ParseResult::Err(format!("bilinmeyen seçenek: {other}")),
            }
            continue;
        }

        if command.is_none() {
            match Command::parse(arg) {
                Some(cmd) => command = Some(cmd),
                None => {
                    return ParseResult::Err(format!(
                        "geçersiz komut: '{arg}' (seçenekler: run, selftest, ekle, sil, liste, rapor)"
                    ));
                }
            }
        } else {
            items.push(arg.clone());
        }
    }

    let command = command.unwrap_or(Command::Run);
    if forward_ttl_raw != 0 && !(1..=255).contains(&forward_ttl_raw) {
        return ParseResult::Err("--forward-ttl 1..255 arasında olmalı".to_string());
    }
    if !(1..=255).contains(&ttl_raw) {
        return ParseResult::Err("--ttl 1..255 arasında olmalı".to_string());
    }
    if !items.is_empty() && !matches!(command, Command::Ekle | Command::Sil) {
        return ParseResult::Err(format!("fazla argüman: {}", items.join(" ")));
    }

    ParseResult::Ok(Args {
        command,
        items,
        ttl: ttl_raw as u8,
        watch,
        no_guard,
        no_forward_guard,
        forward_ttl: forward_ttl_raw as u8,
        no_dpi,
        no_quic_block,
        no_dns,
        doh,
        all_domains,
        split_unknown,
        split,
        disorder,
        domains: domains_path,
        no_izleyici,
        baslangic,
        bitis,
        stats_every,
        verbose,
        hidden,
        konsol,
        tepsi,
    })
}

fn print_help() {
    println!(
        "Kullanım: KendiDPI.exe [KOMUT] [ÖĞELER...] [SEÇENEKLER]\n\n\
         Kendi DPI v{VERSION} - DPI atlatma + TTL bekçisi (konsol modu).\n\n\
         Komutlar:\n\
         \x20 run                   motoru başlat (varsayılan)\n\
         \x20 selftest              kurulum ve bağlantı testleri\n\
         \x20 ekle [uygulama/site]  hazır uygulama veya site ekle\n\
         \x20 sil <site...>         listeden çıkar\n\
         \x20 liste                 alan adı listesini göster\n\
         \x20 rapor                 bağlantı izleme raporu üret\n\n\
         Seçenekler:\n\
         \x20 --ttl <1..255>        hedef TTL (varsayılan 65)\n\
         \x20 --watch               sadece izle, paketleri değiştirme\n\
         \x20 --no-guard            TTL bekçisini kapat\n\
         \x20 --no-forward-guard    WSL / sanal makine aktarma bekçisini kapat\n\
         \x20 --forward-ttl <N>     aktarılan paket TTL'i (varsayılan --ttl)\n\
         \x20 --no-dpi              DPI atlatmayı kapat\n\
         \x20 --no-quic-block       QUIC (UDP 443) engelini kapat\n\
         \x20 --no-dns              DNS düzeltmeyi (UDP 53 -> DoH) kapat\n\
         \x20 --doh <sunucular>     virgülle ayrılmış DoH sunucuları\n\
         \x20 --all-domains         tüm HTTPS sitelerine bölme uygula\n\
         \x20 --no-split-unknown    SNI'sız ClientHello'ları bölme\n\
         \x20 --split <konumlar>    bölme noktaları (varsayılan 1,midsni)\n\
         \x20 --disorder            parçaları ters sırada gönder\n\
         \x20 --domains <dosya>     alan adı listesi dosyası\n\
         \x20 --no-izleyici         bağlantı izleyiciyi bu çalıştırmada kapat\n\
         \x20 --baslangic <tarih>   rapor başlangıç günü (YYYY-AA-GG)\n\
         \x20 --bitis <tarih>       rapor bitiş günü (YYYY-AA-GG)\n\
         \x20 --stats-every <sn>    özet aralığı (varsayılan 60)\n\
         \x20 -v, --verbose         her bölmeyi logla\n\
         \x20 --hidden              konsol penceresini gizle\n\
         \x20 --konsol              konsolda çalış\n\
         \x20 --tepsi               sistem tepsisi uyumluluk bayrağı (Aşama 4)\n\
         \x20 -h, --help            bu yardımı göster\n\
         \x20 -V, --version         sürümü göster"
    );
}

// ============================================================================ alt komutlar

fn cmd_run(args: &Args, paths: &AppPaths) -> u8 {
    setup_logging(&paths.log_dir, args.verbose, !args.hidden);
    if args.hidden {
        system::hide_console_window();
    }
    if args.tepsi {
        log::info!(
            "Not: Aşama 2 konsol sürümünde tepsi arayüzü henüz yok; konsol modunda çalışılıyor."
        );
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

    let mut cfg = EngineConfig::from_base_dir(&paths.here);
    cfg.ttl = args.ttl;
    cfg.watch = args.watch;
    cfg.no_guard = args.no_guard;
    cfg.no_forward_guard = args.no_forward_guard;
    cfg.forward_ttl = (args.forward_ttl > 0).then_some(args.forward_ttl);
    cfg.no_dpi = args.no_dpi;
    cfg.no_quic_block = args.no_quic_block;
    cfg.no_dns = args.no_dns;
    cfg.doh_servers = args
        .doh
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    cfg.all_domains = args.all_domains;
    cfg.split_unknown = args.split_unknown;
    cfg.split = args.split.clone();
    cfg.disorder = args.disorder;
    cfg.domains_path = args.domains.clone();
    cfg.dll_dir = Some(paths.here.clone());
    cfg.verbose = args.verbose;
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

fn cmd_rapor(args: &Args, paths: &AppPaths) -> u8 {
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

/// `selftest` içindeki ağsız paket işleme öz denetimi (Python: `test_packetlib.run_all`).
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

fn cmd_selftest(args: &Args, paths: &AppPaths) -> u8 {
    println!("=== Kendi DPI v{VERSION} - Kendi kendini test ===\n");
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
            println!("{mark} {name}");
        } else {
            println!("{mark} {name}\n        {detail}");
        }
    };

    let is_64 = cfg!(target_pointer_width = "64");
    item(
        "Uygulama sürümü",
        Some(is_64),
        &format!("KendiDPI v{VERSION} (Rust, {}-bit)", usize::BITS),
    );
    if !cfg!(windows) {
        item("İşletim sistemi", Some(false), "Bu araç sadece Windows'ta çalışır.");
        return 1;
    }

    let admin = system::is_admin();
    item(
        "Yönetici yetkisi",
        Some(admin),
        if admin { "" } else { "baslat.bat ile veya 'Yönetici olarak çalıştır' ile aç." },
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
        args.doh.split(',').map(str::trim).filter(|s| !s.is_empty()),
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
                     dns_doh_ac.bat çalıştır.",
                    fmt_ip_set(&doh_ips)
                ),
            );
        } else {
            item("Sistem DNS: discord.com", Some(true), &sys_str);
        }
    }

    // Düz DNS (UDP 53 -> 1.1.1.1)
    let udp_res: io::Result<BTreeSet<Ipv4Addr>> = (|| {
        let sk = UdpSocket::bind("0.0.0.0:0")?;
        sk.set_read_timeout(Some(Duration::from_secs(5)))?;
        let q = dns::build_dns_query("discord.com", 1, 0x4242);
        sk.send_to(&q, "1.1.1.1:53")?;
        let mut buf = [0u8; 4096];
        let (n, _) = sk.recv_from(&mut buf)?;
        Ok(dns::parse_dns_a_records(&buf[..n]).into_iter().collect())
    })();
    match udp_res {
        Ok(plain_ips) => {
            let plain_str = fmt_ip_set(&plain_ips);
            if !doh_ips.is_empty() && plain_ips.is_disjoint(&doh_ips) {
                item(
                    "Düz DNS (UDP 53 -> 1.1.1.1): discord.com",
                    Some(false),
                    &format!(
                        "Cevap: {plain_str}  -> Operatör düz DNS'i ele geçiriyor. baslat.bat \
                         AÇIKKEN bu satır OK olmalı (DNS düzeltme). Kapalıyken HATA normal."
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
    if let Ok(tasks) = system::running_tasklist_lower() {
        for (proc_name, note) in [
            (
                "goodbyedpi.exe",
                "GoodbyeDPI açık: düşük TTL'li sahte paket gönderebilir, bu araçla birlikte KULLANMA.",
            ),
            ("winws.exe", "zapret (winws) açık: çakışabilir."),
        ] {
            if tasks.contains(proc_name) {
                item(&format!("Çalışan program: {proc_name}"), Some(false), note);
            }
        }
    }

    if fails > 0 {
        println!("\nSonuç: {fails} hata.");
        1
    } else {
        println!("\nSonuç: her şey yolunda görünüyor.");
        0
    }
}

fn fmt_ip_set(set: &BTreeSet<Ipv4Addr>) -> String {
    let inner: Vec<String> = set.iter().map(ToString::to_string).collect();
    format!("[{}]", inner.join(", "))
}

fn cmd_liste(path: &Path) -> u8 {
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

fn cmd_ekle(path: &Path, items: &[String]) -> u8 {
    if items.is_empty() {
        println!("Kullanım: KendiDPI.exe ekle <uygulama|site> [başka ...]");
        println!("Hazır uygulamalar: Discord, Roblox, Instagram, X, Wattpad, Imgur");
        return 0;
    }
    if items.len() == 1 && matches!(items[0].to_lowercase().as_str(), "ogren" | "öğren") {
        println!("Öğrenme modu henüz Rust konsol sürümünde etkin değil (Aşama 4).");
        return 1;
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

fn cmd_sil(path: &Path, items: &[String]) -> u8 {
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

// ============================================================================ giriş noktası

fn main() -> ExitCode {
    system::setup_utf8_console();
    let paths = AppPaths::resolve();
    let argv: Vec<String> = std::env::args().skip(1).collect();

    let code = match parse_args(&argv, &paths.default_domains) {
        ParseResult::Help => {
            print_help();
            0
        }
        ParseResult::Version => {
            println!("Kendi DPI v{VERSION}");
            0
        }
        ParseResult::UpdateApply(_) => {
            eprintln!("Uygulama içi güncelleyici henüz Aşama 3'te eklenecektir.");
            2
        }
        ParseResult::Err(msg) => {
            eprintln!("hata: {msg}");
            eprintln!("Yardım için: KendiDPI.exe --help");
            2
        }
        ParseResult::Ok(args) => match args.command {
            Command::Run => cmd_run(&args, &paths),
            Command::Selftest => cmd_selftest(&args, &paths),
            Command::Rapor => cmd_rapor(&args, &paths),
            Command::Liste => cmd_liste(&args.domains),
            Command::Ekle => cmd_ekle(&args.domains, &args.items),
            Command::Sil => cmd_sil(&args.domains, &args.items),
        },
    };
    ExitCode::from(code)
}

// ============================================================================ CLI testleri

#[cfg(test)]
mod tests {
    use super::*;

    fn s(arr: &[&str]) -> Vec<String> {
        arr.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn varsayilan_argumanlar_python_ile_ayni() {
        let def = Path::new("domains.txt");
        let ParseResult::Ok(a) = parse_args(&[], def) else {
            panic!("varsayılan ayrıştırma başarısız");
        };
        assert_eq!(a.command, Command::Run);
        assert!(a.items.is_empty());
        assert_eq!(a.ttl, 65);
        assert!(!a.watch);
        assert!(!a.no_guard);
        assert!(!a.no_forward_guard);
        assert_eq!(a.forward_ttl, 0);
        assert!(!a.no_dpi);
        assert!(!a.no_quic_block);
        assert!(!a.no_dns);
        assert_eq!(a.doh, "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4");
        assert!(!a.all_domains);
        assert!(a.split_unknown);
        assert_eq!(a.split, "1,midsni");
        assert!(!a.disorder);
        assert_eq!(a.domains, def);
        assert!(!a.no_izleyici);
        assert_eq!(a.baslangic, None);
        assert_eq!(a.bitis, None);
        assert_eq!(a.stats_every, 60);
        assert!(!a.verbose);
        assert!(!a.hidden);
        assert!(!a.konsol);
        assert!(!a.tepsi);
    }

    #[test]
    fn tum_secenekler_ve_esittir_bicimi() {
        let argv = s(&[
            "run",
            "--ttl=66",
            "--watch",
            "--no-guard",
            "--no-forward-guard",
            "--forward-ttl",
            "67",
            "--no-dpi",
            "--no-quic-block",
            "--no-dns",
            "--doh=8.8.8.8",
            "--all-domains",
            "--no-split-unknown",
            "--split",
            "2,sni",
            "--disorder",
            "--domains=ozel.txt",
            "--no-izleyici",
            "--stats-every=15",
            "-v",
            "--hidden",
            "--konsol",
            "--tepsi",
        ]);
        let ParseResult::Ok(a) = parse_args(&argv, Path::new("domains.txt")) else {
            panic!("ayrıştırma başarısız");
        };
        assert_eq!(a.command, Command::Run);
        assert_eq!(a.ttl, 66);
        assert!(a.watch && a.no_guard && a.no_forward_guard);
        assert_eq!(a.forward_ttl, 67);
        assert!(a.no_dpi && a.no_quic_block && a.no_dns);
        assert_eq!(a.doh, "8.8.8.8");
        assert!(a.all_domains && !a.split_unknown && a.disorder);
        assert_eq!(a.split, "2,sni");
        assert_eq!(a.domains, PathBuf::from("ozel.txt"));
        assert!(a.no_izleyici && a.verbose && a.hidden && a.konsol && a.tepsi);
        assert_eq!(a.stats_every, 15);
    }

    #[test]
    fn alt_komutlar_ve_hatalar() {
        let def = Path::new("domains.txt");
        let ParseResult::Ok(r) = parse_args(
            &s(&["rapor", "--baslangic", "2026-12-01", "--bitis=2026-12-07"]),
            def,
        ) else {
            panic!("rapor ayrıştırılamadı");
        };
        assert_eq!(r.command, Command::Rapor);
        assert_eq!(r.baslangic.as_deref(), Some("2026-12-01"));
        assert_eq!(r.bitis.as_deref(), Some("2026-12-07"));

        let ParseResult::Ok(e) = parse_args(&s(&["ekle", "roblox", "site.com"]), def) else {
            panic!("ekle ayrıştırılamadı");
        };
        assert_eq!(e.command, Command::Ekle);
        assert_eq!(e.items, s(&["roblox", "site.com"]));

        assert_eq!(parse_args(&s(&["--help"]), def), ParseResult::Help);
        assert_eq!(
            parse_args(&s(&["--guncelle-uygula", "a", "b"]), def),
            ParseResult::UpdateApply(s(&["a", "b"]))
        );

        assert_eq!(
            parse_args(&s(&["--ttl", "0"]), def),
            ParseResult::Err("--ttl 1..255 arasında olmalı".to_string())
        );
        assert_eq!(
            parse_args(&s(&["--ttl", "256"]), def),
            ParseResult::Err("--ttl 1..255 arasında olmalı".to_string())
        );
        assert_eq!(
            parse_args(&s(&["--forward-ttl", "300"]), def),
            ParseResult::Err("--forward-ttl 1..255 arasında olmalı".to_string())
        );
        assert_eq!(
            parse_args(&s(&["run", "fazla"]), def),
            ParseResult::Err("fazla argüman: fazla".to_string())
        );
        assert!(matches!(parse_args(&s(&["--bilinmeyen"]), def), ParseResult::Err(_)));
        assert!(matches!(parse_args(&s(&["gecersizkomut"]), def), ParseResult::Err(_)));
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

        assert_eq!(cmd_ekle(&dom, &s(&["discord.com", "roblox"])), 0);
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
