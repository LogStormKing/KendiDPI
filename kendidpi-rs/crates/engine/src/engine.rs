//! DPI motoru, WinDivert filtreleri ve öncelikleri (Python: `kaynak/dpi.py` satır 657-684, 707-858).
//!
//! Filtre metinleri ve öncelik sabitleri Python sürümüyle bayt bayt aynıdır.
//!
//! Python'dan bilinçli farklar:
//! - Sistem TTL'i Python'daki gibi varsayılan olarak `stop()` sonrası da hedefte kalır: motor
//!   dursa bile hotspot gizli kalsın (Ayarlayıcı da kalıcı ayarlar). İstenirse
//!   `restore_ttl_on_stop` ile `start()`'ın değiştirdiği değer geri alınabilir.
//! - Aşama 2'de `core::monitor::Izleyici` isteğe bağlı olarak motora bağlanır ve `stop()`
//!   sırasında kapatılır; arka plan `IcmpSendEcho` ping döngüsü Aşama 3'te eklenecektir.
//! - İşçi thread'leri kapanırken `WinDivert::shutdown()` tüm handle'ları uyandırır ve
//!   `thread::JoinHandle::join()` ile bitmeleri beklenir; `WinDivertClose` yalnızca tüm
//!   `Arc<WinDivert>` referansları düştüğünde çalışır (use-after-close yarışı olmaz).

use crate::doh::{DohResolver, VARSAYILAN_SUNUCULAR};
use crate::system;
use crate::windivert::{
    WinDivert, FLAG_DROP, FLAG_SNIFF, LAYER_NETWORK, LAYER_NETWORK_FORWARD,
};
use crate::workers::{
    dns_worker, dpi_worker, guard_worker, DomainList, DpiConfig, Stats, StrategyOverrides,
};
use kendidpi_core::hotspot::HopLimits;
use kendidpi_core::monitor::{Izleyici, KAPANIS_NOTU};
use kendidpi_core::settings::Settings;
use kendidpi_core::strategy::StrategyStore;
use kendidpi_core::DEFAULT_TTL;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

// ============================================================================ filtreler ve öncelikler

/// Yerel makineden çıkıp TTL'i `ttl` olmayan paketlerin filtresi (Python: `guard_filter`).
pub fn guard_filter(ttl: u8) -> String {
    format!(
        "outbound and !loopback and ((ip and ip.TTL != {ttl}) or (ipv6 and ipv6.HopLimit != {ttl}))"
    )
}

/// WSL / sanal makine aktarma katmanı filtresi (Python: `forward_guard_filter`).
/// Aktarma katmanında `"outbound"` alanı yoktur.
pub fn forward_guard_filter(ttl: u8) -> String {
    format!("(ip and ip.TTL != {ttl}) or (ipv6 and ipv6.HopLimit != {ttl})")
}

/// Yalnızca TLS ClientHello paketlerini yakalayan hızlı DPI filtresi (Python: `DPI_FILTER_FAST`).
pub const DPI_FILTER_FAST: &str = "outbound and !loopback and tcp.DstPort == 443 and \
tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and \
tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01";

/// Hızlı filtre desteklenmezse düşülen güvenli DPI filtresi (Python: `DPI_FILTER_SAFE`).
pub const DPI_FILTER_SAFE: &str =
    "outbound and !loopback and tcp.DstPort == 443 and tcp.PayloadLength > 5";

/// QUIC (UDP 443) engelleme filtresi (Python: `QUIC_FILTER`).
pub const QUIC_FILTER: &str = "outbound and !loopback and udp.DstPort == 443";

/// Düz DNS (UDP 53) yakalama filtresi (Python: `DNS_FILTER`).
pub const DNS_FILTER: &str = "outbound and !loopback and udp.DstPort == 53";

/// Öğrenme modu filtresi (Python: `LEARN_FILTER`).
pub const LEARN_FILTER: &str = DPI_FILTER_FAST;

// Öncelikler: yüksek sayı = paketi önce görür. DPI'nin gönderdiği parçalar bekçiden de
// geçsin diye DPI daha yüksek öncelikte (Python: satır 680-683, 1075).
pub const PRIO_LEARN: i16 = 2000;
pub const PRIO_DNS: i16 = 1100;
pub const PRIO_DPI: i16 = 1000;
pub const PRIO_QUIC: i16 = 900;
pub const PRIO_GUARD: i16 = 0;

// ============================================================================ ayarlar

/// `--no-izleyici` verilmediyse ve `ayarlar.json` içinde `"izleyici": false` değilse `true`
/// (Python: `izleyici_acik`, satır 849-854).
pub fn izleyici_acik(no_izleyici: bool, settings_path: &Path) -> bool {
    if no_izleyici {
        return false;
    }
    Settings::load(settings_path).bool("izleyici")
}

/// [`Engine::start`] yapılandırması (Python `build_parser()` seçeneklerinin karşılığı).
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub ttl: u8,
    pub watch: bool,
    pub no_guard: bool,
    pub no_forward_guard: bool,
    /// `None` ise `ttl` kullanılır (`--forward-ttl 0` karşılığı).
    pub forward_ttl: Option<u8>,
    pub no_dpi: bool,
    pub no_quic_block: bool,
    pub no_dns: bool,
    pub doh_servers: Vec<String>,
    pub all_domains: bool,
    pub split_unknown: bool,
    pub split: String,
    pub disorder: bool,
    pub domains_path: PathBuf,
    pub strategy_path: PathBuf,
    /// `Some(klasor)` verilirse `WinDivert.dll` o klasörden yüklenir; `None` ise exe klasöründen.
    pub dll_dir: Option<PathBuf>,
    pub verbose: bool,
    /// İsteğe bağlı bağlantı izleyici (`core::monitor::Izleyici`) klasörü.
    pub monitor_dir: Option<PathBuf>,
    /// `start()` sistem TTL'ini değiştirdiyse `stop()` sırasında eski değere döndür. Varsayılan
    /// kapalı (Python gibi): açılırsa motor durunca hotspot paylaşımı fark edilebilir.
    pub restore_ttl_on_stop: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_TTL,
            watch: false,
            no_guard: false,
            no_forward_guard: false,
            forward_ttl: None,
            no_dpi: false,
            no_quic_block: false,
            no_dns: false,
            doh_servers: VARSAYILAN_SUNUCULAR.iter().map(|s| (*s).to_string()).collect(),
            all_domains: false,
            split_unknown: true,
            split: "1,midsni".to_string(),
            disorder: false,
            domains_path: PathBuf::from("domains.txt"),
            strategy_path: PathBuf::from("stratejiler.json"),
            dll_dir: None,
            verbose: false,
            monitor_dir: None,
            restore_ttl_on_stop: false,
        }
    }
}

impl EngineConfig {
    /// Verilen çalışma klasörüne göre varsayılan dosya yollarını (`domains.txt`,
    /// `stratejiler.json`) kurar.
    pub fn from_base_dir(dir: &Path) -> Self {
        Self {
            domains_path: dir.join("domains.txt"),
            strategy_path: dir.join("stratejiler.json"),
            ..Self::default()
        }
    }

    /// `DpiConfig` alt kümesini üretir.
    pub fn dpi_config(&self) -> DpiConfig {
        DpiConfig {
            split: self.split.clone(),
            disorder: self.disorder,
            all_domains: self.all_domains,
            split_unknown: self.split_unknown,
            verbose: self.verbose,
        }
    }
}

// ============================================================================ Engine

enum PendingTask {
    Dns {
        wd: Arc<WinDivert>,
        resolver: Arc<DohResolver>,
    },
    Dpi {
        wd: Arc<WinDivert>,
        cfg: DpiConfig,
        domains: Arc<DomainList>,
        strategies: Arc<Mutex<StrategyStore>>,
    },
    Guard {
        wd: Arc<WinDivert>,
        ttl: u8,
        watch: bool,
        forward: bool,
    },
}

/// Paket işçilerini başlatan / durduran ana motor (Python: `Engine`, satır 707-847).
pub struct Engine {
    handles: Vec<Arc<WinDivert>>,
    threads: Vec<JoinHandle<()>>,
    stop_flag: Arc<AtomicBool>,
    domains: Option<Arc<DomainList>>,
    stats: Arc<Stats>,
    overrides: Arc<Mutex<StrategyOverrides>>,
    saved_hops: Option<(HopLimits, u8)>,
    monitor: Option<Izleyici>,
    running: bool,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        Self {
            handles: Vec::new(),
            threads: Vec::new(),
            stop_flag: Arc::new(AtomicBool::new(false)),
            domains: None,
            stats: Arc::new(Stats::new()),
            overrides: Arc::new(Mutex::new(StrategyOverrides::new())),
            saved_hops: None,
            monitor: None,
            running: false,
        }
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn stats(&self) -> Arc<Stats> {
        Arc::clone(&self.stats)
    }

    pub fn overrides(&self) -> Arc<Mutex<StrategyOverrides>> {
        Arc::clone(&self.overrides)
    }

    pub fn domains(&self) -> Option<Arc<DomainList>> {
        self.domains.as_ref().map(Arc::clone)
    }

    pub fn monitor(&self) -> Option<&Izleyici> {
        self.monitor.as_ref()
    }

    pub fn monitor_mut(&mut self) -> Option<&mut Izleyici> {
        self.monitor.as_mut()
    }

    /// Motoru başlatır; başarılıysa `true`, hata olursa log'a yazıp `false` döner.
    pub fn start(&mut self, cfg: &EngineConfig) -> bool {
        if self.running {
            return true;
        }
        self.stats.reset();
        log::info!(
            "Kendi DPI v{} başlıyor (TTL={}, mod={})",
            env!("CARGO_PKG_VERSION"),
            cfg.ttl,
            if cfg.watch { "İZLEME" } else { "AKTİF" }
        );
        if !system::is_admin() {
            log::error!("Yönetici yetkisi yok! 'Yönetici olarak çalıştır' ile aç.");
            return false;
        }

        let mut hops = system::system_hop_limits();
        log::info!(
            "Sistem varsayılan TTL: IPv4={} IPv6={}",
            fmt_opt_u32(hops.ipv4),
            fmt_opt_u32(hops.ipv6)
        );
        let target = u32::from(cfg.ttl);
        if hops.ipv4 != Some(target) || hops.ipv6 != Some(target) {
            if cfg.watch {
                log::warn!(
                    "Sistem TTL'i {} değil! İzleme modunda çok fazla paket görülecek.",
                    cfg.ttl
                );
            } else {
                log::warn!("Sistem TTL'i {} değil, netsh ile ayarlanıyor...", cfg.ttl);
                if cfg.restore_ttl_on_stop {
                    self.saved_hops = Some((hops, cfg.ttl));
                }
                if let Err(e) = system::set_system_hop_limits(cfg.ttl) {
                    log::warn!("netsh ile sistem TTL ayarlanamadı: {e}");
                }
                hops = system::system_hop_limits();
                log::info!(
                    "Yeni değerler: IPv4={} IPv6={}",
                    fmt_opt_u32(hops.ipv4),
                    fmt_opt_u32(hops.ipv6)
                );
                if hops.ipv4 != Some(target) {
                    log::warn!(
                        "netsh ayarı tutmadı; bekçi tüm trafiği düzeltmek zorunda \
                         kalacak (CPU kullanımı artar)."
                    );
                }
            }
        }

        let domains = Arc::new(DomainList::new(&cfg.domains_path));
        let domains_name = cfg
            .domains_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| cfg.domains_path.display().to_string());
        log::info!("{} engelli alan adı yüklendi ({})", domains.len(), domains_name);
        self.domains = Some(Arc::clone(&domains));

        let dll = match &cfg.dll_dir {
            Some(dir) => crate::windivert::WinDivertDll::load_from_dir(dir).map(Arc::new),
            None => WinDivert::load(),
        };
        let dll = match dll {
            Ok(d) => d,
            Err(e) => {
                log::error!("{e}");
                self.restore_hops();
                return false;
            }
        };

        let mut opened_handles: Vec<Arc<WinDivert>> = Vec::new();
        let mut tasks: Vec<PendingTask> = Vec::new();

        let open_result: io::Result<()> = (|| {
            // 0) DNS düzeltme (UDP 53 -> DoH)
            if !cfg.no_dns && !cfg.watch {
                let wd = Arc::new(WinDivert::open_with_dll(
                    Arc::clone(&dll),
                    DNS_FILTER,
                    LAYER_NETWORK,
                    PRIO_DNS,
                    0,
                )?);
                let resolver = Arc::new(DohResolver::yeni(&cfg.doh_servers)?);
                opened_handles.push(Arc::clone(&wd));
                tasks.push(PendingTask::Dns { wd, resolver });
                log::info!("DNS düzeltme AÇIK (UDP 53 -> DoH {})", cfg.doh_servers.join(","));
            }

            // 1) DPI atlatma (SNI'ye göre ClientHello bölme; düşük TTL'li sahte paket YOK)
            if !cfg.no_dpi && !cfg.watch {
                let flt = match dll.filter_ok(DPI_FILTER_FAST, LAYER_NETWORK) {
                    Ok((true, _, _)) => DPI_FILTER_FAST,
                    Ok((false, err, _)) => {
                        log::warn!(
                            "Hızlı filtre desteklenmiyor ({err}), güvenli filtreye geçiliyor."
                        );
                        DPI_FILTER_SAFE
                    }
                    Err(e) => {
                        log::warn!(
                            "Hızlı filtre doğrulanamadı ({e}), güvenli filtreye geçiliyor."
                        );
                        DPI_FILTER_SAFE
                    }
                };
                let wd = Arc::new(WinDivert::open_with_dll(
                    Arc::clone(&dll),
                    flt,
                    LAYER_NETWORK,
                    PRIO_DPI,
                    0,
                )?);
                let strategies = Arc::new(Mutex::new(StrategyStore::new(&cfg.strategy_path)));
                opened_handles.push(Arc::clone(&wd));
                tasks.push(PendingTask::Dpi {
                    wd,
                    cfg: cfg.dpi_config(),
                    domains: Arc::clone(&domains),
                    strategies,
                });
                log::info!(
                    "DPI atlatma AÇIK (bölme: {}{})",
                    cfg.split,
                    if cfg.disorder { ", ters sıra" } else { "" }
                );
            }

            // 2) QUIC (UDP 443) engeli: Python'daki gibi çekirdek içi FLAG_DROP (işçi thread gerekmez)
            if !cfg.no_quic_block && !cfg.watch {
                let wd = Arc::new(WinDivert::open_with_dll(
                    Arc::clone(&dll),
                    QUIC_FILTER,
                    LAYER_NETWORK,
                    PRIO_QUIC,
                    FLAG_DROP,
                )?);
                opened_handles.push(wd);
                log::info!("QUIC (UDP 443) engeli AÇIK");
            }

            // 3) TTL bekçisi
            if !cfg.no_guard {
                let flags = if cfg.watch { FLAG_SNIFF } else { 0 };
                let wd = Arc::new(WinDivert::open_with_dll(
                    Arc::clone(&dll),
                    &guard_filter(cfg.ttl),
                    LAYER_NETWORK,
                    PRIO_GUARD,
                    flags,
                )?);
                opened_handles.push(Arc::clone(&wd));
                tasks.push(PendingTask::Guard {
                    wd,
                    ttl: cfg.ttl,
                    watch: cfg.watch,
                    forward: false,
                });
                log::info!(
                    "TTL bekçisi AÇIK ({})",
                    if cfg.watch { "sadece izleme" } else { "düzeltme" }
                );
            }

            // 4) WSL / sanal makine aktarılan trafik bekçisi (isteğe bağlı, hata verirse motor durmaz)
            if !cfg.no_guard && !cfg.no_forward_guard {
                let ftl = cfg.forward_ttl.unwrap_or(cfg.ttl);
                let flt = forward_guard_filter(ftl);
                match dll.filter_ok(&flt, LAYER_NETWORK_FORWARD) {
                    Ok((false, err, _)) => {
                        log::warn!("Aktarılan trafik bekçisi açılamadı (filtre: {err}).");
                    }
                    Err(e) => {
                        log::warn!("Aktarılan trafik bekçisi açılamadı: {e}");
                    }
                    Ok((true, _, _)) => {
                        let flags = if cfg.watch { FLAG_SNIFF } else { 0 };
                        match WinDivert::open_with_dll(
                            Arc::clone(&dll),
                            &flt,
                            LAYER_NETWORK_FORWARD,
                            PRIO_GUARD,
                            flags,
                        ) {
                            Err(e) => {
                                log::warn!("Aktarılan trafik bekçisi açılamadı: {e}");
                            }
                            Ok(wd) => {
                                let wd = Arc::new(wd);
                                opened_handles.push(Arc::clone(&wd));
                                tasks.push(PendingTask::Guard {
                                    wd,
                                    ttl: ftl,
                                    watch: cfg.watch,
                                    forward: true,
                                });
                                log::info!(
                                    "Aktarılan trafik bekçisi AÇIK (WSL / sanal makine, TTL {}, {})",
                                    ftl,
                                    if cfg.watch { "sadece izleme" } else { "düzeltme" }
                                );
                            }
                        }
                    }
                }
            }

            Ok(())
        })();

        if let Err(e) = open_result {
            log::error!("{e}");
            for h in &opened_handles {
                let _ = h.shutdown();
            }
            drop(opened_handles);
            self.restore_hops();
            return false;
        }

        // Tüm handle'lar başarıyla açıldı; şimdi işçi thread'lerini başlat.
        let stop = Arc::new(AtomicBool::new(false));
        self.stop_flag = Arc::clone(&stop);
        self.handles = opened_handles;

        for task in tasks {
            let stop_c = Arc::clone(&stop);
            let stats_c = Arc::clone(&self.stats);
            let spawn_res = match task {
                PendingTask::Dns { wd, resolver } => thread::Builder::new()
                    .name("dns".to_string())
                    .spawn(move || dns_worker(wd, resolver, stop_c, stats_c)),
                PendingTask::Dpi { wd, cfg: dpi_cfg, domains: doms, strategies } => {
                    let overrides_c = Arc::clone(&self.overrides);
                    thread::Builder::new().name("dpi".to_string()).spawn(move || {
                        dpi_worker(wd, dpi_cfg, doms, strategies, overrides_c, stop_c, stats_c);
                    })
                }
                PendingTask::Guard { wd, ttl, watch, forward } => {
                    let name = if forward { "guard-fwd" } else { "guard" };
                    thread::Builder::new().name(name.to_string()).spawn(move || {
                        guard_worker(wd, ttl, watch, forward, stop_c, stats_c);
                    })
                }
            };
            match spawn_res {
                Ok(jh) => self.threads.push(jh),
                Err(e) => {
                    log::error!("İşçi thread başlatılamadı: {e}");
                    self.close_all();
                    self.restore_hops();
                    return false;
                }
            }
        }

        // İsteğe bağlı izleyici (core::monitor::Izleyici) bağlantısı.
        // Not: Arka planda ICMP ping atan döngü Aşama 3'te eklenecek; burada izleyici
        // nesnesi hazırlanır ve `stop()` sırasında düzgünce kapatılır.
        if let Some(ref dir) = cfg.monitor_dir {
            self.monitor = Some(Izleyici::new(dir));
        }

        self.running = true;
        true
    }

    fn close_all(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        for h in &self.handles {
            let _ = h.shutdown();
        }
        for th in self.threads.drain(..) {
            let _ = th.join();
        }
        self.handles.clear();
    }

    fn restore_hops(&mut self) {
        if let Some((orig, applied)) = self.saved_hops.take() {
            log::info!(
                "Sistem TTL'i geri yükleniyor (IPv4={}, IPv6={})...",
                fmt_opt_u32(orig.ipv4),
                fmt_opt_u32(orig.ipv6)
            );
            system::restore_system_hop_limits(orig, applied);
        }
    }

    /// Tüm handle'ları kapatır, işçileri bekler, değiştirildiyse sistem TTL'ini geri yükler
    /// ve bağlıysa izleyiciyi kapatır (Python: `Engine.stop`, satır 839-847).
    pub fn stop(&mut self) {
        if !self.running {
            return;
        }
        log::info!("Durduruluyor...");
        self.close_all();
        self.restore_hops();
        if let Some(ref mut izl) = self.monitor {
            izl.kapat(KAPANIS_NOTU);
        }
        self.monitor = None;
        self.running = false;
        log::info!("{}", self.stats.snapshot());
        log::info!("Kapandı. Paketler artık normal yoldan gidiyor.");
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if self.running {
            self.stop();
        }
    }
}

fn fmt_opt_u32(v: Option<u32>) -> String {
    v.map_or_else(|| "None".to_string(), |n| n.to_string())
}
