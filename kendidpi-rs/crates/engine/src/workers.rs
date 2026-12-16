//! Paket işçileri ve istatistikler (Python: `kaynak/dpi.py` satır 230-414, 493-554, 601-633).
//!
//! - [`Stats`]: atomik sayaçlar ve özet biçimlendirme.
//! - [`guard_worker`]: TTL bekçisi (yerel ve WSL/sanal makine aktarılan trafiği).
//! - [`dpi_worker`] + saf [`process_hello`]: TLS ClientHello SNI'ye göre TCP bölme
//!   (sahte düşük TTL'li paket KESİNLİKLE üretilmez).
//! - [`quic_worker`]: QUIC (UDP 443) engeli (Engine Python'daki gibi çekirdek içi
//!   `FLAG_DROP` kullanır; bu işlev kullanıcı alanı düşürme döngüsü olarak da sunulur).
//! - [`dns_worker`] + saf [`process_dns_packet`]: UDP 53 sorgularını DoH üzerinden çözüp
//!   `core::packet::build_udp_reply` ile gelen paket olarak enjekte eder.
//!
//! Python'dan bilinçli farklar:
//! - Tek küresel `STATS` / `STRATEGY_STORE` / `OVERRIDES` yerine işçilere `Arc` ile geçirilir
//!   ve `process_hello` tamamen saf tutulur (paralel ve ağsız test edilebilir).
//! - `Stats`'ta skaler sayaçlar ve 0..255 TTL histogramları kilit gerektirmeyen `AtomicU64`'tür;
//!   yalnızca hedef ve alan adı haritaları `Mutex` kullanır.
//! - `dns_worker`'da kuyruk üst sınırı (512 paket) vardır; taşma olursa sorgu düşürülmez,
//!   doğrudan iletilir. Kapatma sonrasında geç dönen DoH yanıtları enjekte edilmez.

use crate::doh::{DohResolver, Tasiyici};
use crate::windivert::{Adres, WinDivert, MAX_PACKET};
use kendidpi_core::domains::read_domains;
use kendidpi_core::packet::{
    build_udp_reply, is_local_destination, parse_ip, parse_tcp, parse_udp, set_ttl,
    split_tcp_packet, IpInfo, MAX_SEGMENT_PAYLOAD, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP,
};
use kendidpi_core::strategy::StrategyStore;
use kendidpi_core::tls::{domain_matches, parse_client_hello, resolve_split_positions};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// `dns_worker` içindeki eşzamanlı DoH iş parçacığı sayısı (Python: `max_workers=8`).
pub const DOH_POOL_WORKERS: usize = 8;

/// `dns_worker` kuyruğunda bekleyebilecek en fazla sorgu sayısı.
const DNS_QUEUE_LIMIT: usize = 512;

/// `DomainList` dosya değişiklik denetim aralığı (Python: `2` sn).
const DOMAIN_RECHECK: Duration = Duration::from_secs(2);

/// Bekçi loglarında en fazla kaç farklı `(ttl, proto, port)` üçlüsü uyarı olarak basılır.
const GUARD_LOG_LIMIT: usize = 200;

// ============================================================================ Stats

/// Motor istatistikleri (Python: `Stats`, satır 230-268).
pub struct Stats {
    pub guard_fixed: AtomicU64,
    /// İzleme (`--watch`) modunda görülen TTL != hedef paket sayısı.
    pub guard_seen_bad: AtomicU64,
    pub guard_local_skipped: AtomicU64,
    guard_by_ttl: [AtomicU64; 256],
    guard_by_target: Mutex<HashMap<String, u64>>,
    /// WSL / sanal makineden aktarılan, TTL'i düzeltilen paketler.
    pub fwd_fixed: AtomicU64,
    /// İzleme modunda görülen aktarılan paketler.
    pub fwd_seen: AtomicU64,
    fwd_by_ttl: [AtomicU64; 256],
    pub dpi_hello: AtomicU64,
    pub dpi_split: AtomicU64,
    pub dpi_unknown_sni: AtomicU64,
    dpi_by_domain: Mutex<HashMap<String, u64>>,
    pub dns_answered: AtomicU64,
    pub dns_cached: AtomicU64,
    pub dns_failed: AtomicU64,
    pub errors: AtomicU64,
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

impl Stats {
    pub fn new() -> Self {
        Self {
            guard_fixed: AtomicU64::new(0),
            guard_seen_bad: AtomicU64::new(0),
            guard_local_skipped: AtomicU64::new(0),
            guard_by_ttl: std::array::from_fn(|_| AtomicU64::new(0)),
            guard_by_target: Mutex::new(HashMap::new()),
            fwd_fixed: AtomicU64::new(0),
            fwd_seen: AtomicU64::new(0),
            fwd_by_ttl: std::array::from_fn(|_| AtomicU64::new(0)),
            dpi_hello: AtomicU64::new(0),
            dpi_split: AtomicU64::new(0),
            dpi_unknown_sni: AtomicU64::new(0),
            dpi_by_domain: Mutex::new(HashMap::new()),
            dns_answered: AtomicU64::new(0),
            dns_cached: AtomicU64::new(0),
            dns_failed: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    /// Tüm sayaçları sıfırlar (Python: `Stats.reset`).
    pub fn reset(&self) {
        for c in [
            &self.guard_fixed,
            &self.guard_seen_bad,
            &self.guard_local_skipped,
            &self.fwd_fixed,
            &self.fwd_seen,
            &self.dpi_hello,
            &self.dpi_split,
            &self.dpi_unknown_sni,
            &self.dns_answered,
            &self.dns_cached,
            &self.dns_failed,
            &self.errors,
        ] {
            c.store(0, Ordering::Relaxed);
        }
        for c in &self.guard_by_ttl {
            c.store(0, Ordering::Relaxed);
        }
        for c in &self.fwd_by_ttl {
            c.store(0, Ordering::Relaxed);
        }
        self.guard_by_target.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.dpi_by_domain.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn inc_errors(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_guard_local_skipped(&self) {
        self.guard_local_skipped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_guard(&self, forward: bool, watch: bool, ttl: u8, dst: IpAddr, port: Option<u16>) {
        if forward {
            self.fwd_by_ttl[usize::from(ttl)].fetch_add(1, Ordering::Relaxed);
            if watch {
                self.fwd_seen.fetch_add(1, Ordering::Relaxed);
            } else {
                self.fwd_fixed.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.guard_by_ttl[usize::from(ttl)].fetch_add(1, Ordering::Relaxed);
            let target = match port {
                Some(p) => format!("{dst}:{p}"),
                None => format!("{dst}:-"),
            };
            *self
                .guard_by_target
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(target)
                .or_insert(0) += 1;
            if watch {
                self.guard_seen_bad.fetch_add(1, Ordering::Relaxed);
            } else {
                self.guard_fixed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_dpi_hello(&self) {
        self.dpi_hello.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_dpi_split(&self, sni: Option<&str>) {
        self.dpi_split.fetch_add(1, Ordering::Relaxed);
        match sni {
            Some(host) => {
                *self
                    .dpi_by_domain
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .entry(host.to_string())
                    .or_insert(0) += 1;
            }
            None => {
                self.dpi_unknown_sni.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_dns_answered(&self, cached: bool) {
        self.dns_answered.fetch_add(1, Ordering::Relaxed);
        if cached {
            self.dns_cached.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_dns_failed(&self) {
        self.dns_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Belirli bir TTL değeri için yerel bekçi sayacı.
    pub fn guard_ttl_count(&self, ttl: u8) -> u64 {
        self.guard_by_ttl[usize::from(ttl)].load(Ordering::Relaxed)
    }

    /// Belirli bir TTL değeri için aktarılan (WSL/VM) bekçi sayacı.
    pub fn fwd_ttl_count(&self, ttl: u8) -> u64 {
        self.fwd_by_ttl[usize::from(ttl)].load(Ordering::Relaxed)
    }

    /// En çok görülen ilk `limit` TTL'i `(ttl, sayı)` olarak döner.
    pub fn top_guard_ttls(&self, limit: usize) -> Vec<(u8, u64)> {
        top_u8_counts(&self.guard_by_ttl, limit)
    }

    /// En çok görülen ilk `limit` aktarılan TTL'i `(ttl, sayı)` olarak döner.
    pub fn top_fwd_ttls(&self, limit: usize) -> Vec<(u8, u64)> {
        top_u8_counts(&self.fwd_by_ttl, limit)
    }

    /// En çok bölünen ilk `limit` alan adını `(alan_adı, sayı)` olarak döner.
    pub fn top_domains(&self, limit: usize) -> Vec<(String, u64)> {
        let map = self.dpi_by_domain.lock().unwrap_or_else(|e| e.into_inner());
        let mut items: Vec<(String, u64)> = map.iter().map(|(k, &v)| (k.clone(), v)).collect();
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        items.truncate(limit);
        items
    }

    /// Python `Stats.snapshot()` çıktısıyla aynı biçimde özet metni üretir.
    pub fn snapshot(&self) -> String {
        let top_ttl = fmt_top_u8(&self.top_guard_ttls(5));
        let top_fwd = fmt_top_u8(&self.top_fwd_ttls(5));
        let top_dom = {
            let d = self.top_domains(5);
            if d.is_empty() {
                "-".to_string()
            } else {
                d.iter().map(|(k, c)| format!("{k}:{c}")).collect::<Vec<_>>().join(", ")
            }
        };
        format!(
            "[ÖZET] TTL düzeltilen: {} | TTL!=65 görülen (izleme): {} | yerel atlanan: {} | TTL dağılımı: {}\n\
             \x20      Aktarılan (WSL/sanal makine) düzeltilen: {} | görülen (izleme): {} | TTL dağılımı: {}\n\
             \x20      ClientHello: {} | bölünen: {} | SNI'sız bölünen: {} | alan adları: {}\n\
             \x20      DNS (DoH ile) yanıtlanan: {} (önbellekten {}) | DNS hatası: {} | hata: {}",
            self.guard_fixed.load(Ordering::Relaxed),
            self.guard_seen_bad.load(Ordering::Relaxed),
            self.guard_local_skipped.load(Ordering::Relaxed),
            top_ttl,
            self.fwd_fixed.load(Ordering::Relaxed),
            self.fwd_seen.load(Ordering::Relaxed),
            top_fwd,
            self.dpi_hello.load(Ordering::Relaxed),
            self.dpi_split.load(Ordering::Relaxed),
            self.dpi_unknown_sni.load(Ordering::Relaxed),
            top_dom,
            self.dns_answered.load(Ordering::Relaxed),
            self.dns_cached.load(Ordering::Relaxed),
            self.dns_failed.load(Ordering::Relaxed),
            self.errors.load(Ordering::Relaxed),
        )
    }
}

fn top_u8_counts(arr: &[AtomicU64; 256], limit: usize) -> Vec<(u8, u64)> {
    let mut v: Vec<(u8, u64)> = arr
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            let n = c.load(Ordering::Relaxed);
            (n > 0).then_some((i as u8, n))
        })
        .collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(limit);
    v
}

fn fmt_top_u8(items: &[(u8, u64)]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.iter().map(|(t, c)| format!("{t}:{c}")).collect::<Vec<_>>().join(", ")
    }
}

// ============================================================================ DomainList

struct DomainListState {
    mtime: Option<SystemTime>,
    domains: Arc<Vec<String>>,
    next_check: Instant,
}

/// `domains.txt`'i tutar; dosya değişince (en fazla 2 sn'de bir bakar) yeniden okur
/// (Python: `DomainList`, satır 601-633).
pub struct DomainList {
    path: PathBuf,
    state: Mutex<DomainListState>,
}

impl DomainList {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mtime = file_mtime(&path);
        let domains = match read_domains(&path) {
            Ok(d) => d,
            Err(e) => {
                log::warn!("domains.txt okunamadı ({e}), boş liste ile başlanıyor.");
                Vec::new()
            }
        };
        Self {
            path,
            state: Mutex::new(DomainListState {
                mtime,
                domains: Arc::new(domains),
                next_check: Instant::now() + DOMAIN_RECHECK,
            }),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Güncel alan adı listesini döner; son kontrolden bu yana 2 sn geçtiyse dosyaya bakar.
    pub fn get(&self) -> Arc<Vec<String>> {
        let now = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if now >= st.next_check {
            st.next_check = now + DOMAIN_RECHECK;
            self.reload_locked(&mut st);
        }
        Arc::clone(&st.domains)
    }

    /// 2 sn beklemeden dosyanın değişip değişmediğini kontrol eder (testler ve anlık yenileme).
    pub fn reload_if_changed(&self) -> Arc<Vec<String>> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.next_check = Instant::now() + DOMAIN_RECHECK;
        self.reload_locked(&mut st);
        Arc::clone(&st.domains)
    }

    fn reload_locked(&self, st: &mut DomainListState) {
        let m = file_mtime(&self.path);
        if m != st.mtime {
            st.mtime = m;
            match read_domains(&self.path) {
                Ok(new) => {
                    log::info!(
                        "domains.txt değişti: {} alan adı yüklendi (yeniden başlatmaya gerek yok).",
                        new.len()
                    );
                    st.domains = Arc::new(new);
                }
                Err(e) => {
                    log::warn!("domains.txt okunamadı ({e}), eski liste kullanılıyor.");
                }
            }
        }
    }
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

// ============================================================================ yardımcılar

/// IPv4/IPv6 paketindeki TCP veya UDP hedef portunu okur (Python: `_dst_port`).
pub fn dst_port(pkt: &[u8], ip: &IpInfo) -> Option<u16> {
    if (ip.proto == PROTO_TCP || ip.proto == PROTO_UDP) && pkt.len() >= ip.header_len + 4 {
        Some(u16::from_be_bytes([pkt[ip.header_len + 2], pkt[ip.header_len + 3]]))
    } else {
        None
    }
}

/// Protokol numarasını okunabilir ada çevirir (Python: `_proto_name`).
pub fn proto_name(p: u8) -> String {
    match p {
        PROTO_ICMP => "ICMP".to_string(),
        PROTO_TCP => "TCP".to_string(),
        PROTO_UDP => "UDP".to_string(),
        PROTO_ICMPV6 => "ICMPv6".to_string(),
        other => other.to_string(),
    }
}

/// Paketi WinDivert üzerinden gönderir; hata olursa (handle kapanmadıysa) loglar ve
/// `stats.errors` sayacını artırır (Python: `_safe_send`).
pub fn safe_send(wd: &WinDivert, pkt: &[u8], addr: &Adres, stats: &Stats) {
    if let Err(e) = wd.send(pkt, addr) {
        if !wd.is_closed() {
            stats.inc_errors();
            log::error!("Gönderme hatası: {e}");
        }
    }
}

// ============================================================================ guard_worker

/// [`guard_process_packet`] kararı (ağsız birim testler için).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardAction {
    /// Yerel veya ayrıştırılamayan paket; aktif modda olduğu gibi gönderilir.
    PassUnchanged,
    /// Hedef TTL yazıldı (aktif modda gönderilmeli).
    Modified { orig_ttl: u8, proto: u8, dst: IpAddr, port: Option<u16> },
    /// İzleme (`--watch`) modunda TTL sapması görüldü (paket gönderilmez).
    WatchObserved { orig_ttl: u8, proto: u8, dst: IpAddr, port: Option<u16> },
    /// İzleme modunda yerel/bozuk paket atlandı (paket gönderilmez).
    WatchSkipped,
}

/// TTL bekçisinin tek bir paket üzerindeki saf karar + dönüşüm adımı.
///
/// Aktif modda (`!watch`) yerel olmayan paketin TTL'ini yerinde `ttl` yapar (IPv4 başlık
/// checksum'ı `core::packet::set_ttl` ile güncellenir). İzleme modunda pakete dokunmaz.
pub fn guard_process_packet(
    pkt: &mut [u8],
    ttl: u8,
    watch: bool,
    forward: bool,
    stats: &Stats,
) -> GuardAction {
    let Some(ip) = parse_ip(pkt) else {
        stats.inc_guard_local_skipped();
        return if watch { GuardAction::WatchSkipped } else { GuardAction::PassUnchanged };
    };
    if is_local_destination(pkt) {
        stats.inc_guard_local_skipped();
        return if watch { GuardAction::WatchSkipped } else { GuardAction::PassUnchanged };
    }

    let port = dst_port(pkt, &ip);
    stats.record_guard(forward, watch, ip.ttl, ip.dst, port);
    if watch {
        GuardAction::WatchObserved { orig_ttl: ip.ttl, proto: ip.proto, dst: ip.dst, port }
    } else {
        set_ttl(pkt, ttl);
        GuardAction::Modified { orig_ttl: ip.ttl, proto: ip.proto, dst: ip.dst, port }
    }
}

/// TTL'i `ttl` olmayan giden paketleri düzeltir (veya izleme modunda yalnızca kaydeder).
/// `forward = true`: WSL / sanal makineden aktarılan paketler (Python: `guard_worker`).
pub fn guard_worker(
    wd: Arc<WinDivert>,
    ttl: u8,
    watch: bool,
    forward: bool,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
) {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut logged: HashSet<(u8, u8, Option<u16>)> = HashSet::new();
    let tag = if forward { "AKTARILAN " } else { "" };

    while !stop.load(Ordering::Acquire) {
        let (n, addr) = match wd.recv(&mut buf) {
            Ok((0, _)) => break,
            Ok(r) => r,
            Err(e) => {
                log::error!("Bekçi: {e}");
                stats.inc_errors();
                continue;
            }
        };
        let pkt = &mut buf[..n];
        match guard_process_packet(pkt, ttl, watch, forward, &stats) {
            GuardAction::PassUnchanged => safe_send(&wd, pkt, &addr, &stats),
            GuardAction::WatchSkipped => {}
            GuardAction::Modified { orig_ttl, proto, dst, port } => {
                log_guard_once(&mut logged, tag, false, orig_ttl, proto, dst, port);
                safe_send(&wd, pkt, &addr, &stats);
            }
            GuardAction::WatchObserved { orig_ttl, proto, dst, port } => {
                log_guard_once(&mut logged, tag, true, orig_ttl, proto, dst, port);
            }
        }
    }
}

fn log_guard_once(
    logged: &mut HashSet<(u8, u8, Option<u16>)>,
    tag: &str,
    watch: bool,
    orig_ttl: u8,
    proto: u8,
    dst: IpAddr,
    port: Option<u16>,
) {
    let key = (orig_ttl, proto, port);
    if !logged.contains(&key) && logged.len() < GUARD_LOG_LIMIT {
        logged.insert(key);
        let port_str = port.map_or_else(|| "-".to_string(), |p| p.to_string());
        log::warn!(
            "{}{} TTL={} proto={} -> {}:{}",
            tag,
            if watch { "GÖRÜLDÜ (izleme)" } else { "DÜZELTİLDİ" },
            orig_ttl,
            proto_name(proto),
            dst,
            port_str
        );
    }
}

// ============================================================================ dpi_worker + process_hello

/// `process_hello` ve `dpi_worker` ayarları (Python `args` karşılığı).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpiConfig {
    /// Bölme noktaları (`--split`, varsayılan `"1,midsni"`).
    pub split: String,
    /// Parçaları ters sırada gönder (`--disorder`, varsayılan `false`).
    pub disorder: bool,
    /// Liste yerine tüm HTTPS sitelerine bölme uygula (`--all-domains`).
    pub all_domains: bool,
    /// SNI'ı görülemeyen ClientHello'ları da böl (varsayılan `true`; `--no-split-unknown` kapatır).
    pub split_unknown: bool,
    /// Her bölmeyi logla (`-v` / `--verbose`).
    pub verbose: bool,
}

impl Default for DpiConfig {
    fn default() -> Self {
        Self {
            split: "1,midsni".to_string(),
            disorder: false,
            all_domains: false,
            split_unknown: true,
            verbose: false,
        }
    }
}

/// Site testi sırasında geçici olarak bir alan adına atanan strateji geçersiz kılması
/// (Python: `OVERRIDES`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrategyOverride {
    /// `"none"`: bu alan adına bölme uygulama.
    None,
    /// `(split, disorder)`: alan adı listesinde olmasa bile bu stratejiyle böl.
    Custom { split: String, disorder: bool },
}

/// Alan adı (küçük harf, sondaki nokta olmadan) → geçici strateji eşlemesi.
pub type StrategyOverrides = HashMap<String, StrategyOverride>;

/// [`process_hello_detail`] dönüşü: gönderilecek paketler ve istatistik/log üstverisi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloOutcome {
    pub packets: Vec<Vec<u8>>,
    pub is_hello: bool,
    pub split_applied: bool,
    pub sni: Option<String>,
    pub positions: Vec<usize>,
    pub disorder: bool,
}

/// Saf ClientHello işleme işlevi: paket + ayarlar + alan adları + isteğe bağlı strateji
/// deposu ve geçersiz kılmalar girer, gönderilecek paketler ve üstveri çıkar.
///
/// Kural: düşük TTL'li sahte paket ASLA üretilmez; tüm parçalar giriş paketinin TTL'ini
/// korur ve geçerli checksum taşır (`kendidpi_core::packet::split_tcp_packet`).
pub fn process_hello_detail<S: AsRef<str>>(
    pkt: &[u8],
    cfg: &DpiConfig,
    domains: &[S],
    strategies: Option<&mut StrategyStore>,
    overrides: Option<&StrategyOverrides>,
) -> HelloOutcome {
    let passthrough = |is_hello: bool, sni: Option<String>| HelloOutcome {
        packets: vec![pkt.to_vec()],
        is_hello,
        split_applied: false,
        sni,
        positions: Vec::new(),
        disorder: false,
    };

    let Some(t) = parse_tcp(pkt) else {
        return passthrough(false, None);
    };
    if t.payload_len == 0 {
        return passthrough(false, None);
    }
    let payload = t.payload(pkt);
    let hello = parse_client_hello(payload);
    if !hello.is_client_hello {
        return passthrough(false, None);
    }

    let mut split = cfg.split.clone();
    let mut disorder = cfg.disorder;
    let apply = if let Some(ref sni) = hello.sni {
        let key = sni.to_lowercase();
        let key = key.trim_end_matches('.');
        match overrides.and_then(|ov| ov.get(key)) {
            Some(StrategyOverride::None) => return passthrough(true, hello.sni),
            Some(StrategyOverride::Custom { split: s, disorder: d }) => {
                split = s.clone();
                disorder = *d;
                true
            }
            None => {
                let matched = cfg.all_domains || domain_matches(sni, domains);
                if matched {
                    if let Some(store) = strategies {
                        if let Some((s, d)) = store.lookup(sni) {
                            split = s;
                            disorder = d;
                        }
                    }
                }
                matched
            }
        }
    } else {
        // SNI bu pakette yok (büyük ClientHello). Emin olamadığımız için böl.
        cfg.split_unknown
    };

    if !apply {
        return passthrough(true, hello.sni);
    }

    let sni_len = hello.sni.as_deref().map_or(2, |s| s.chars().count());
    let spec: Vec<&str> = split.split(',').collect();
    let positions = resolve_split_positions(&spec, t.payload_len, hello.sni_offset, sni_len);
    if positions.is_empty() {
        return passthrough(true, hello.sni);
    }

    let mut pieces = split_tcp_packet(pkt, &positions, MAX_SEGMENT_PAYLOAD);
    if pieces.len() < 2 {
        return passthrough(true, hello.sni);
    }
    if disorder {
        pieces.reverse();
    }

    HelloOutcome {
        packets: pieces,
        is_hello: true,
        split_applied: true,
        sni: hello.sni,
        positions,
        disorder,
    }
}

/// Saf ClientHello bölme işlevi: gönderilecek paket listesini döner (Python: `process_hello`).
pub fn process_hello<S: AsRef<str>>(
    pkt: &[u8],
    cfg: &DpiConfig,
    domains: &[S],
    strategies: Option<&mut StrategyStore>,
    overrides: Option<&StrategyOverrides>,
) -> Vec<Vec<u8>> {
    process_hello_detail(pkt, cfg, domains, strategies, overrides).packets
}

/// TLS ClientHello paketlerini engelli alan adları için böler (Python: `dpi_worker`).
pub fn dpi_worker(
    wd: Arc<WinDivert>,
    cfg: DpiConfig,
    domains: Arc<DomainList>,
    strategies: Arc<Mutex<StrategyStore>>,
    overrides: Arc<Mutex<StrategyOverrides>>,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
) {
    let mut buf = vec![0u8; MAX_PACKET];

    while !stop.load(Ordering::Acquire) {
        let (n, addr) = match wd.recv(&mut buf) {
            Ok((0, _)) => break,
            Ok(r) => r,
            Err(e) => {
                log::error!("DPI: {e}");
                stats.inc_errors();
                continue;
            }
        };
        let pkt = &buf[..n];
        let domain_list = domains.get();
        let outcome = {
            let mut st = strategies.lock().unwrap_or_else(|e| e.into_inner());
            let ov = overrides.lock().unwrap_or_else(|e| e.into_inner());
            process_hello_detail(pkt, &cfg, &domain_list, Some(&mut st), Some(&ov))
        };

        if outcome.is_hello {
            stats.record_dpi_hello();
        }
        if outcome.split_applied {
            stats.record_dpi_split(outcome.sni.as_deref());
            if cfg.verbose {
                log::info!(
                    "BÖLÜNDÜ {} -> {} parça (konumlar {:?}{})",
                    outcome.sni.as_deref().unwrap_or("<SNI yok>"),
                    outcome.packets.len(),
                    outcome.positions,
                    if outcome.disorder { ", ters sıra" } else { "" }
                );
            }
        }
        for piece in &outcome.packets {
            safe_send(&wd, piece, &addr, &stats);
        }
    }
}

// ============================================================================ quic_worker

/// QUIC (UDP 443) engelleme işçisi.
///
/// Not: Python (`kaynak/dpi.py` satır 781-783) `QUIC_FILTER` handle'ını doğrudan
/// `WINDIVERT_FLAG_DROP` ile açar; bu durumda WinDivert eşleşen paketleri çekirdekte
/// düşürdüğü için `recv` çağrısı yapılmaz ve yalnızca handle açık tutulur. [`crate::engine::Engine`]
/// de Python ile birebir aynı şekilde `FLAG_DROP` kullanır.
///
/// Bu işlev, `FLAG_DROP` olmadan açılmış bir handle'da paketleri kullanıcı alanında okuyup
/// düşürmek (enjekte etmeden bırakmak) istenirse kullanılabilir; `recv` 0 bayt döndüğünde
/// veya `stop` ayarlandığında çıkar.
pub fn quic_worker(wd: Arc<WinDivert>, stop: Arc<AtomicBool>, stats: Arc<Stats>) {
    let mut buf = vec![0u8; MAX_PACKET];
    while !stop.load(Ordering::Acquire) {
        match wd.recv(&mut buf) {
            Ok((0, _)) => break,
            Ok(_) => {
                // Paket yeniden enjekte edilmeden düşürülür.
            }
            Err(e) => {
                if wd.is_closed() {
                    break;
                }
                log::error!("QUIC: {e}");
                stats.inc_errors();
            }
        }
    }
}

// ============================================================================ dns_worker

/// [`process_dns_packet`] sonucu.
#[derive(Debug)]
pub enum DnsOutcome {
    /// DoH çözümü başarılı; yanıt paketi `addr.gelen_yap()` ile enjekte edilmeli.
    Reply { packet: Vec<u8>, cached: bool },
    /// Paket DNS sorgusu değil ya da DoH başarısız; orijinal paket olduğu gibi gönderilmeli.
    Passthrough { failed: bool, error: Option<io::Error> },
}

/// Tek bir UDP 53 paketini DoH çözücüyle yanıtlar (ağsız birim testler için saf yardımcı).
pub fn process_dns_packet<T: Tasiyici>(pkt: &[u8], resolver: &DohResolver<T>) -> DnsOutcome {
    let Some(u) = parse_udp(pkt) else {
        return DnsOutcome::Passthrough { failed: false, error: None };
    };
    if u.payload.len() < 12 {
        return DnsOutcome::Passthrough { failed: false, error: None };
    }
    let (resp, cached) = match resolver.resolve(&u.payload) {
        Ok(r) => r,
        Err(e) => return DnsOutcome::Passthrough { failed: true, error: Some(e) },
    };
    match build_udp_reply(pkt, &resp) {
        Some(packet) => DnsOutcome::Reply { packet, cached },
        None => DnsOutcome::Passthrough { failed: false, error: None },
    }
}

struct DnsJob {
    pkt: Vec<u8>,
    addr: Adres,
}

struct DnsQueue {
    state: Mutex<(VecDeque<DnsJob>, bool)>,
    cv: Condvar,
}

impl DnsQueue {
    fn new() -> Self {
        Self { state: Mutex::new((VecDeque::new(), false)), cv: Condvar::new() }
    }

    /// Kuyruk doluysa ya da kapalıysa işi geri döndürür.
    fn push(&self, job: DnsJob) -> Result<(), DnsJob> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.1 || guard.0.len() >= DNS_QUEUE_LIMIT {
            return Err(job);
        }
        guard.0.push_back(job);
        self.cv.notify_one();
        Ok(())
    }

    fn pop(&self) -> Option<DnsJob> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(job) = guard.0.pop_front() {
                return Some(job);
            }
            if guard.1 {
                return None;
            }
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Bekleyen işleri iptal eder ve tüm havuz iş parçacıklarını uyandırıp çıkarır
    /// (Python: `pool.shutdown(wait=False, cancel_futures=True)`).
    fn close_and_cancel(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.clear();
        guard.1 = true;
        self.cv.notify_all();
    }
}

/// UDP 53 sorgularını yakalar, DoH ile çözer ve `core::packet::build_udp_reply` ile gelen
/// yanıt olarak enjekte eder (Python: `dns_worker`, satır 493-536).
pub fn dns_worker<T: Tasiyici + 'static>(
    wd: Arc<WinDivert>,
    resolver: Arc<DohResolver<T>>,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
) {
    let queue = Arc::new(DnsQueue::new());
    let warned = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::with_capacity(DOH_POOL_WORKERS);

    for i in 0..DOH_POOL_WORKERS {
        let q = Arc::clone(&queue);
        let wd_c = Arc::clone(&wd);
        let res_c = Arc::clone(&resolver);
        let stop_c = Arc::clone(&stop);
        let stats_c = Arc::clone(&stats);
        let warned_c = Arc::clone(&warned);
        let builder = thread::Builder::new().name(format!("doh-{i}"));
        if let Ok(handle) = builder.spawn(move || {
            while let Some(job) = q.pop() {
                if stop_c.load(Ordering::Acquire) || wd_c.is_closed() {
                    break;
                }
                match process_dns_packet(&job.pkt, &res_c) {
                    DnsOutcome::Reply { packet, cached } => {
                        if stop_c.load(Ordering::Acquire) || wd_c.is_closed() {
                            break;
                        }
                        stats_c.record_dns_answered(cached);
                        let inbound = job.addr.gelen_yap();
                        safe_send(&wd_c, &packet, &inbound, &stats_c);
                    }
                    DnsOutcome::Passthrough { failed, error } => {
                        if failed {
                            stats_c.record_dns_failed();
                            if !warned_c.swap(true, Ordering::AcqRel) {
                                let msg = error
                                    .map(|e| e.to_string())
                                    .unwrap_or_else(|| "bilinmeyen hata".to_string());
                                log::warn!(
                                    "DoH çözümleme başarısız ({msg}). Sorgu olduğu gibi gönderiliyor."
                                );
                            }
                        }
                        if !stop_c.load(Ordering::Acquire) && !wd_c.is_closed() {
                            safe_send(&wd_c, &job.pkt, &job.addr, &stats_c);
                        }
                    }
                }
            }
        }) {
            workers.push(handle);
        }
    }

    let mut buf = vec![0u8; MAX_PACKET];
    while !stop.load(Ordering::Acquire) {
        let (n, addr) = match wd.recv(&mut buf) {
            Ok((0, _)) => break,
            Ok(r) => r,
            Err(e) => {
                log::error!("DNS: {e}");
                stats.inc_errors();
                continue;
            }
        };
        let pkt = &buf[..n];
        let valid_dns = parse_udp(pkt).is_some_and(|u| u.payload.len() >= 12);
        if !valid_dns {
            safe_send(&wd, pkt, &addr, &stats);
            continue;
        }
        if let Err(job) = queue.push(DnsJob { pkt: pkt.to_vec(), addr }) {
            // Kuyruk dolu ya da kapandı: sorguyu düşürme, olduğu gibi gönder.
            safe_send(&wd, &job.pkt, &job.addr, &stats);
        }
    }

    // Bekleyen işleri iptal et ve boşta bekleyen havuz iş parçacıklarını hemen sonlandır.
    // Devam eden yavaş bir HTTP isteği varsa kapatmayı 5 sn bloklamamak için (Python'daki
    // `pool.shutdown(wait=False, cancel_futures=True)` gibi) burada join beklenmez.
    queue.close_and_cancel();
    drop(workers);
}
