//! Paket işçileri ve istatistikler.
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
//! Python sürümünden (v1.3) farklar:
//! - `tracert` / `mtr` paketlerine (ICMP echo, TTL 1-30) bekçi dokunmaz.
//! - Yerel adlar, VPN arayüzünden çıkan sorgular ve kullanıcının istisnaları DoH'a gitmez.
//! - DoH çalışmıyorsa her sorgu ayrı ayrı beklemez; durum arayüze bildirilir ve istenirse
//!   düz DNS'e düşmek yerine SERVFAIL döner.
//! - DNS yanıtlarından IP → ad haritası tutulur ([`IpHarita`]): SNI'ı görünmeyen büyük
//!   ClientHello'ya da siteye özel yöntem uygulanır, QUIC yalnız listedeki sitelere kapatılır.
//! - Üst üste hata veren işçi sonsuz döngüde kalmaz, çıkar; motor bunu fark edip yeniden başlar.

use crate::doh::{DohResolver, Tasiyici};
use crate::windivert::{Adres, WinDivert, MAX_PACKET};
use crate::winnet::AgDurumu;
use kendidpi_core::dns;
use kendidpi_core::domains::read_domains;
use kendidpi_core::packet::{
    build_udp_reply, is_local_destination, is_path_probe, parse_ip, parse_tcp, parse_udp, set_ttl,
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

/// `dns_worker` içindeki eşzamanlı DoH iş parçacığı sayısı.
pub const DOH_POOL_WORKERS: usize = 8;

/// `dns_worker` kuyruğunda bekleyebilecek en fazla sorgu sayısı.
const DNS_QUEUE_LIMIT: usize = 512;

/// VPN arayüzleri ve ağın DNS son ekleri bu aralıkla yeniden okunur.
const AG_YENILE: Duration = Duration::from_secs(10);

/// `DomainList` dosya değişiklik denetim aralığı.
const DOMAIN_RECHECK: Duration = Duration::from_secs(2);

/// Bekçi loglarında en fazla kaç farklı `(ttl, proto, port)` üçlüsü uyarı olarak basılır.
const GUARD_LOG_LIMIT: usize = 200;

// ============================================================================ Stats

/// Motor istatistikleri.
pub struct Stats {
    pub guard_fixed: AtomicU64,
    /// İzleme (`--watch`) modunda görülen TTL != hedef paket sayısı.
    pub guard_seen_bad: AtomicU64,
    pub guard_local_skipped: AtomicU64,
    guard_by_ttl: [AtomicU64; 256],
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
    /// Yerel ad / VPN / istisna olduğu için dokunulmadan geçirilen sorgular
    pub dns_local: AtomicU64,
    /// DoH şu an çalışmıyor (sorgular şifresiz gidiyor ya da reddediliyor)
    pub doh_down: AtomicBool,
    pub quic_blocked: AtomicU64,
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
            dns_local: AtomicU64::new(0),
            doh_down: AtomicBool::new(false),
            quic_blocked: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    /// Tüm sayaçları sıfırlar.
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
            &self.dns_local,
            &self.quic_blocked,
            &self.errors,
        ] {
            c.store(0, Ordering::Relaxed);
        }
        self.doh_down.store(false, Ordering::Relaxed);
        for c in &self.guard_by_ttl {
            c.store(0, Ordering::Relaxed);
        }
        for c in &self.fwd_by_ttl {
            c.store(0, Ordering::Relaxed);
        }
        self.dpi_by_domain.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn inc_errors(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_guard_local_skipped(&self) {
        self.guard_local_skipped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_guard(&self, forward: bool, watch: bool, ttl: u8) {
        if forward {
            self.fwd_by_ttl[usize::from(ttl)].fetch_add(1, Ordering::Relaxed);
            if watch {
                self.fwd_seen.fetch_add(1, Ordering::Relaxed);
            } else {
                self.fwd_fixed.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.guard_by_ttl[usize::from(ttl)].fetch_add(1, Ordering::Relaxed);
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
                let mut m = self.dpi_by_domain.lock().unwrap_or_else(|e| e.into_inner());
                // Günlerce açık kalan programda sınırsız büyümesin
                if m.len() < 10_000 || m.contains_key(host) {
                    *m.entry(host.to_string()).or_insert(0) += 1;
                }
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

    /// Günlüğe yazılan özet metni.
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
            "[ÖZET] TTL düzeltilen: {} | farklı TTL görülen (izleme): {} | yerel atlanan: {} | TTL dağılımı: {}\n\
             \x20      Aktarılan (WSL/sanal makine) düzeltilen: {} | görülen (izleme): {} | TTL dağılımı: {}\n\
             \x20      ClientHello: {} | bölünen: {} | SNI'sız bölünen: {} | alan adları: {}\n\
             \x20      DNS (DoH ile) yanıtlanan: {} (önbellekten {}) | DNS hatası: {} | yerel: {} | engellenen QUIC: {} | hata: {}",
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
            self.dns_local.load(Ordering::Relaxed),
            self.quic_blocked.load(Ordering::Relaxed),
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
    /// Okunabilen son halinin zamanı
    mtime: Option<SystemTime>,
    /// Okunamayan halinin zamanı (aynı uyarı iki saniyede bir yazılmasın)
    okunamayan: Option<Option<SystemTime>>,
    domains: Arc<Vec<String>>,
    next_check: Instant,
}

/// `domains.txt`'i tutar; dosya değişince (en fazla 2 sn'de bir bakar) yeniden okur
pub struct DomainList {
    path: PathBuf,
    state: Mutex<DomainListState>,
}

impl DomainList {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let m = file_mtime(&path);
        let (domains, mtime, okunamayan) = match read_domains(&path) {
            Ok(d) => (d, m, None),
            Err(e) => {
                log::warn!("domains.txt okunamadı ({e}), boş liste ile başlanıyor.");
                (Vec::new(), None, Some(m))
            }
        };
        Self {
            path,
            state: Mutex::new(DomainListState {
                mtime,
                okunamayan,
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
            match read_domains(&self.path) {
                Ok(new) => {
                    st.mtime = m;
                    st.okunamayan = None;
                    log::info!(
                        "domains.txt değişti: {} alan adı yüklendi (yeniden başlatmaya gerek yok).",
                        new.len()
                    );
                    st.domains = Arc::new(new);
                }
                // Düzenleyici ya da antivirüs dosyayı kısa süre kilitlemiş olabilir: sonra yine denenir
                Err(e) if st.okunamayan != Some(m) => {
                    st.okunamayan = Some(m);
                    log::warn!("domains.txt okunamadı ({e}), eski liste kullanılıyor.");
                }
                Err(_) => {}
            }
        }
    }
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

// ============================================================================ IP → ad haritası

/// Çözülen adların adresleri. Aynı IP'yi birçok site paylaşabildiği (CDN) için IP başına ad
/// listesi tutulur.
#[derive(Default)]
pub struct IpHarita {
    harita: Mutex<HashMap<IpAddr, Vec<(String, Instant)>>>,
}

impl IpHarita {
    /// Uygulamalar adresi TTL'den uzun süre kullanabildiği için kayıtlar uzun yaşar.
    const OMUR: Duration = Duration::from_secs(6 * 3600);
    const UST_SINIR: usize = 20_000;
    const IP_BASINA: usize = 32;

    pub fn ekle(&self, ad: &str, ipler: &[IpAddr], simdi: Instant) {
        let mut h = self.harita.lock().unwrap_or_else(|e| e.into_inner());
        if h.len() >= Self::UST_SINIR {
            h.retain(|_, v| v.iter().any(|(_, t)| simdi.duration_since(*t) < Self::OMUR / 6));
            if h.len() >= Self::UST_SINIR {
                h.clear();
            }
        }
        for ip in ipler {
            let v = h.entry(*ip).or_default();
            v.retain(|(a, t)| a != ad && simdi.duration_since(*t) < Self::OMUR);
            if v.len() >= Self::IP_BASINA {
                v.remove(0);
            }
            v.push((ad.to_string(), simdi));
        }
    }

    /// Bu adrese çözülmüş adlar (en yenisi sonda). Bilinmiyorsa boş.
    pub fn adlar(&self, ip: IpAddr, simdi: Instant) -> Vec<String> {
        let h = self.harita.lock().unwrap_or_else(|e| e.into_inner());
        h.get(&ip)
            .map(|v| v.iter().filter(|(_, t)| simdi.duration_since(*t) < Self::OMUR).map(|(a, _)| a.clone()).collect())
            .unwrap_or_default()
    }

    /// Bu adrese çözülmüş, listedeki en yeni ad.
    pub fn listedeki<S: AsRef<str>>(&self, ip: IpAddr, domains: &[S], simdi: Instant) -> Option<String> {
        self.adlar(ip, simdi).into_iter().rev().find(|a| domain_matches(a, domains))
    }
}

// ============================================================================ yardımcılar

/// `recv` üst üste hata verirse kısa bekler, sınır aşılınca işçinin çıkmasını ister. Python
/// sürümünde bu durumda döngü durmadan dönüp günlüğü dolduruyordu.
#[derive(Default)]
struct HataSerisi(u32);

impl HataSerisi {
    const SINIR: u32 = 20;

    /// `false` dönerse işçi çıkmalı.
    fn hata(&mut self, ad: &str, e: &io::Error, stats: &Stats) -> bool {
        self.0 += 1;
        stats.inc_errors();
        if self.0 == 1 || self.0 == Self::SINIR {
            log::error!("{ad}: {e}");
        }
        thread::sleep(Duration::from_millis(50));
        self.0 < Self::SINIR
    }

    fn sifirla(&mut self) {
        self.0 = 0;
    }
}

/// IPv4/IPv6 paketindeki TCP veya UDP hedef portunu okur.
pub fn dst_port(pkt: &[u8], ip: &IpInfo) -> Option<u16> {
    if (ip.proto == PROTO_TCP || ip.proto == PROTO_UDP) && pkt.len() >= ip.header_len + 4 {
        Some(u16::from_be_bytes([pkt[ip.header_len + 2], pkt[ip.header_len + 3]]))
    } else {
        None
    }
}

/// Protokol numarasını okunabilir ada çevirir.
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
/// `stats.errors` sayacını artırır.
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
    /// Yerel, ayrıştırılamayan ya da `tracert` paketi; aktif modda olduğu gibi gönderilir.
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
    if is_local_destination(pkt) || is_path_probe(pkt, &ip) {
        stats.inc_guard_local_skipped();
        return if watch { GuardAction::WatchSkipped } else { GuardAction::PassUnchanged };
    }

    let port = dst_port(pkt, &ip);
    stats.record_guard(forward, watch, ip.ttl);
    if watch {
        GuardAction::WatchObserved { orig_ttl: ip.ttl, proto: ip.proto, dst: ip.dst, port }
    } else {
        set_ttl(pkt, ttl);
        GuardAction::Modified { orig_ttl: ip.ttl, proto: ip.proto, dst: ip.dst, port }
    }
}

/// TTL'i `ttl` olmayan giden paketleri düzeltir (veya izleme modunda yalnızca kaydeder).
/// `forward = true`: WSL / sanal makineden aktarılan paketler.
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
    let mut hatalar = HataSerisi::default();
    let tag = if forward { "AKTARILAN " } else { "" };

    while !stop.load(Ordering::Acquire) {
        let (n, addr) = match wd.recv(&mut buf) {
            Ok((0, _)) => break,
            Ok(r) => {
                hatalar.sifirla();
                r
            }
            Err(e) => {
                if hatalar.hata("Bekçi", &e, &stats) {
                    continue;
                }
                break;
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

/// `process_hello` ve `dpi_worker` ayarları.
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
/// `ipucu`: hedef IP'ye çözülmüş, listedeki ad. SNI bu pakette görünmüyorsa (post-quantum
/// anahtar payı yüzünden ikinci pakete kaymışsa) siteye özel yöntem onunla bulunur.
///
/// Kural: düşük TTL'li sahte paket ASLA üretilmez; tüm parçalar giriş paketinin TTL'ini
/// korur ve geçerli checksum taşır (`kendidpi_core::packet::split_tcp_packet`).
pub fn process_hello_detail<S: AsRef<str>>(
    pkt: &[u8],
    cfg: &DpiConfig,
    domains: &[S],
    strategies: Option<&mut StrategyStore>,
    overrides: Option<&StrategyOverrides>,
    ipucu: Option<&str>,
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
    let ad = hello.sni.as_deref().or(ipucu);
    let apply = if let Some(sni) = ad {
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
                matched || (hello.sni.is_none() && cfg.split_unknown)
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
    let mut positions = resolve_split_positions(&spec, t.payload_len, hello.sni_offset, sni_len);
    if positions.is_empty() && hello.sni_offset.is_none() {
        // Yöntem yalnız SNI'a göre bölüyor ama SNI bu pakette yok: TLS başlığını böl.
        positions = resolve_split_positions(&["1"], t.payload_len, None, sni_len);
    }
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

/// Saf ClientHello bölme işlevi: gönderilecek paket listesini döner.
pub fn process_hello<S: AsRef<str>>(
    pkt: &[u8],
    cfg: &DpiConfig,
    domains: &[S],
    strategies: Option<&mut StrategyStore>,
    overrides: Option<&StrategyOverrides>,
) -> Vec<Vec<u8>> {
    process_hello_detail(pkt, cfg, domains, strategies, overrides, None).packets
}

/// TLS ClientHello paketlerini engelli alan adları için böler.
#[allow(clippy::too_many_arguments)]
pub fn dpi_worker(
    wd: Arc<WinDivert>,
    cfg: DpiConfig,
    domains: Arc<DomainList>,
    strategies: Arc<Mutex<StrategyStore>>,
    overrides: Arc<Mutex<StrategyOverrides>>,
    harita: Arc<IpHarita>,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
) {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut hatalar = HataSerisi::default();

    while !stop.load(Ordering::Acquire) {
        let (n, addr) = match wd.recv(&mut buf) {
            Ok((0, _)) => break,
            Ok(r) => {
                hatalar.sifirla();
                r
            }
            Err(e) => {
                if hatalar.hata("DPI", &e, &stats) {
                    continue;
                }
                break;
            }
        };
        let pkt = &buf[..n];
        let domain_list = domains.get();
        let outcome = {
            let mut st = strategies.lock().unwrap_or_else(|e| e.into_inner());
            let ov = overrides.lock().unwrap_or_else(|e| e.into_inner());
            let ipucu = parse_ip(pkt).and_then(|ip| harita.listedeki(ip.dst, &domain_list, Instant::now()));
            process_hello_detail(pkt, &cfg, &domain_list, Some(&mut st), Some(&ov), ipucu.as_deref())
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

/// QUIC (UDP 443) engelinin kapsamı.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuicModu {
    /// Listedeki siteler ve hangi siteye ait olduğu bilinmeyen adresler (varsayılan)
    #[default]
    Liste,
    /// UDP 443'ün tamamı
    Hepsi,
    Kapali,
}

impl QuicModu {
    pub fn coz(s: &str) -> Option<Self> {
        match s {
            "liste" => Some(Self::Liste),
            "hepsi" => Some(Self::Hepsi),
            "kapali" => Some(Self::Kapali),
            _ => None,
        }
    }

    pub fn ad(self) -> &'static str {
        match self {
            Self::Liste => "liste",
            Self::Hepsi => "hepsi",
            Self::Kapali => "kapali",
        }
    }
}

/// Yeni QUIC bağlantısı engellensin mi? `adlar`: hedef IP'ye çözülmüş adlar. Bilinmiyorsa
/// (tarayıcı kendi DoH'unu kullanıyorsa) engellenir: tarayıcı TCP'ye düşer, bölme orada çalışır.
pub fn quic_engelle<S: AsRef<str>>(adlar: &[String], domains: &[S], all_domains: bool) -> bool {
    all_domains || adlar.is_empty() || adlar.iter().any(|a| domain_matches(a, domains))
}

/// `QuicModu::Liste` işçisi: yalnız bağlantı açan (Initial) QUIC paketlerini görür, geçmesi
/// gerekenleri geri gönderir. `Hepsi` modunda işçi yoktur, WinDivert çekirdekte düşürür.
pub fn quic_worker(
    wd: Arc<WinDivert>,
    domains: Arc<DomainList>,
    all_domains: bool,
    harita: Arc<IpHarita>,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
) {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut hatalar = HataSerisi::default();
    while !stop.load(Ordering::Acquire) {
        let (n, addr) = match wd.recv(&mut buf) {
            Ok((0, _)) => break,
            Ok(r) => {
                hatalar.sifirla();
                r
            }
            Err(e) => {
                if hatalar.hata("QUIC", &e, &stats) {
                    continue;
                }
                break;
            }
        };
        let pkt = &buf[..n];
        let engel = parse_ip(pkt)
            .is_some_and(|ip| quic_engelle(&harita.adlar(ip.dst, Instant::now()), &domains.get(), all_domains));
        if engel {
            stats.quic_blocked.fetch_add(1, Ordering::Relaxed);
        } else {
            safe_send(&wd, pkt, &addr, &stats);
        }
    }
}

// ============================================================================ dns_worker

/// Hangi sorgular DoH'a gider, DoH çalışmazsa ne olur.
#[derive(Debug, Clone, Default)]
pub struct DnsPolitika {
    /// DoH'a gönderilmeyecek alan adları (alt alan adlarıyla)
    pub istisna: Vec<String>,
    /// DoH çalışmıyorsa sorguyu şifresiz gönder; `false` ise SERVFAIL döner
    pub yedek: bool,
}

/// Sorgu dokunulmadan geçirilsin mi: VPN arayüzünden çıkıyorsa (VPN'in kendi DNS'i) ya da ad
/// yalnız yerel ağda anlamlıysa. Python sürümü hepsini DoH'a gönderip iç adları bozuyordu.
pub fn dns_gecir(sorgu: &[u8], if_idx: u32, politika: &DnsPolitika, ag: &AgDurumu) -> bool {
    if ag.vpn_arayuzleri.contains(&if_idx) {
        return true;
    }
    let Some(ad) = dns::question_name(sorgu) else { return false };
    dns::is_local_name(&ad, &ag.dns_ekleri) || dns::is_local_name(&ad, &politika.istisna)
}

/// [`process_dns_packet`] sonucu.
#[derive(Debug)]
pub enum DnsOutcome {
    /// DoH çözümü başarılı; yanıt paketi `addr.gelen_yap()` ile enjekte edilmeli.
    Reply { packet: Vec<u8>, cached: bool },
    /// Paket DNS sorgusu değil ya da DoH başarısız; orijinal paket olduğu gibi gönderilmeli.
    Passthrough { failed: bool, error: Option<io::Error> },
}

/// Tek bir UDP 53 paketini DoH çözücüyle yanıtlar (ağsız birim testler için saf yardımcı).
/// `yedek`: düz DNS'e izin var mı?
pub fn process_dns_packet<T: Tasiyici>(pkt: &[u8], resolver: &DohResolver<T>, yedek: bool) -> DnsOutcome {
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
    // Ad internette yok ama soru yerel bir DNS sunucusuna sorulmuş (ofis, modem): o biliyor
    // olabilir, asıl sunucusuna gitsin. Düz DNS'e izin yoksa gitmez: modem adı operatöre sorardı.
    if yedek && dns::is_nxdomain(&resp) && is_local_destination(pkt) {
        return DnsOutcome::Passthrough { failed: false, error: None };
    }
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
    fn close_and_cancel(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.clear();
        guard.1 = true;
        self.cv.notify_all();
    }
}

/// UDP 53 sorgularını yakalar, DoH ile çözer ve `core::packet::build_udp_reply` ile gelen
/// yanıt olarak enjekte eder.
pub fn dns_worker<T: Tasiyici + 'static>(
    wd: Arc<WinDivert>,
    resolver: Arc<DohResolver<T>>,
    politika: DnsPolitika,
    harita: Arc<IpHarita>,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
) {
    let queue = Arc::new(DnsQueue::new());
    let yedek = politika.yedek;
    let mut workers = Vec::with_capacity(DOH_POOL_WORKERS);

    for i in 0..DOH_POOL_WORKERS {
        let q = Arc::clone(&queue);
        let wd_c = Arc::clone(&wd);
        let res_c = Arc::clone(&resolver);
        let stop_c = Arc::clone(&stop);
        let stats_c = Arc::clone(&stats);
        let harita_c = Arc::clone(&harita);
        let builder = thread::Builder::new().name(format!("doh-{i}"));
        if let Ok(handle) = builder.spawn(move || {
            while let Some(job) = q.pop() {
                if stop_c.load(Ordering::Acquire) || wd_c.is_closed() {
                    break;
                }
                match process_dns_packet(&job.pkt, &res_c, yedek) {
                    DnsOutcome::Reply { packet, cached } => {
                        if stop_c.load(Ordering::Acquire) || wd_c.is_closed() {
                            break;
                        }
                        stats_c.record_dns_answered(cached);
                        if !cached && stats_c.doh_down.swap(false, Ordering::AcqRel) {
                            log::info!("Şifreli DNS yeniden çalışıyor.");
                        }
                        if let Some(u) = parse_udp(&packet) {
                            if let Some(ad) = dns::question_name(&u.payload) {
                                harita_c.ekle(&ad, &dns::parse_dns_addresses(&u.payload), Instant::now());
                            }
                        }
                        let inbound = job.addr.gelen_yap();
                        safe_send(&wd_c, &packet, &inbound, &stats_c);
                    }
                    DnsOutcome::Passthrough { failed, error } => {
                        if failed {
                            stats_c.record_dns_failed();
                            if !stats_c.doh_down.swap(true, Ordering::AcqRel) {
                                let msg = error.map_or_else(|| "bilinmeyen hata".to_string(), |e| e.to_string());
                                log::warn!(
                                    "Şifreli DNS çalışmıyor ({msg}). {}",
                                    if yedek {
                                        "Sorgular ŞİFRESİZ gönderiliyor; düzelince kendiliğinden döner."
                                    } else {
                                        "Düz DNS'e izin verilmediği için adlar çözülmeyecek."
                                    }
                                );
                            }
                            if !yedek {
                                let red = parse_udp(&job.pkt)
                                    .and_then(|u| dns::servfail(&u.payload))
                                    .and_then(|r| build_udp_reply(&job.pkt, &r));
                                if let Some(p) = red {
                                    safe_send(&wd_c, &p, &job.addr.gelen_yap(), &stats_c);
                                }
                                continue;
                            }
                        } else {
                            stats_c.dns_local.fetch_add(1, Ordering::Relaxed);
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
    if workers.is_empty() {
        log::error!("DNS işçileri başlatılamadı.");
        return; // motor bunu görüp yeniden başlatır
    }

    let mut buf = vec![0u8; MAX_PACKET];
    let mut hatalar = HataSerisi::default();
    let mut ag = AgDurumu::oku();
    let mut ag_zamani = Instant::now();
    while !stop.load(Ordering::Acquire) {
        let (n, addr) = match wd.recv(&mut buf) {
            Ok((0, _)) => break,
            Ok(r) => {
                hatalar.sifirla();
                r
            }
            Err(e) => {
                if hatalar.hata("DNS", &e, &stats) {
                    continue;
                }
                break;
            }
        };
        let pkt = &buf[..n];
        // DNS sorgusu olmayan (ör. 53 numaralı portu kullanan VPN) olduğu gibi geçer
        let Some(u) = parse_udp(pkt).filter(|u| dns::sorgu_mu(&u.payload)) else {
            safe_send(&wd, pkt, &addr, &stats);
            continue;
        };
        if ag_zamani.elapsed() >= AG_YENILE {
            ag = AgDurumu::oku();
            ag_zamani = Instant::now();
        }
        if dns_gecir(&u.payload, addr.if_idx(), &politika, &ag) {
            stats.dns_local.fetch_add(1, Ordering::Relaxed);
            safe_send(&wd, pkt, &addr, &stats);
            continue;
        }
        if let Err(job) = queue.push(DnsJob { pkt: pkt.to_vec(), addr }) {
            // Kuyruk dolu ya da kapandı: düz DNS'e izin varsa olduğu gibi gönder, yoksa düşür
            // (uygulama az sonra yeniden sorar).
            if politika.yedek {
                safe_send(&wd, &job.pkt, &job.addr, &stats);
            }
        }
        if !stop.load(Ordering::Acquire) && workers.iter().any(|w| w.is_finished()) {
            log::error!("DNS işçilerinden biri beklenmedik şekilde durdu.");
            break; // motor bunu görüp yeniden başlatır
        }
    }

    // Bekleyen işleri iptal et ve boşta bekleyen havuz iş parçacıklarını hemen sonlandır.
    // Devam eden yavaş bir HTTP isteği varsa kapatmayı 5 sn bloklamamak için (Python'daki
    // `pool.shutdown(wait=False, cancel_futures=True)` gibi) burada join beklenmez.
    queue.close_and_cancel();
    drop(workers);
}
