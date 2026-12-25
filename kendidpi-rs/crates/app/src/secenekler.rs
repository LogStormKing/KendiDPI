//! Komut satırı ve motor ayarı.
//!
//! Komut satırı seçenekleri ayarlar.json'u geçersiz kılar; verilmeyenler ayarlardan okunur.
//! İkili boyutunu küçük tutmak için ayrıştırıcı elle yazılmıştır (`clap` yok).

use crate::gunluk::AppPaths;
use crate::VERSION;
use kendidpi_core::settings::Settings;
use kendidpi_core::DEFAULT_TTL;
use kendidpi_engine::doh::VARSAYILAN_SUNUCULAR;
use kendidpi_engine::engine::EngineConfig;
use kendidpi_engine::workers::{DnsPolitika, QuicModu};
use std::path::{Path, PathBuf};

/// `"a, b ,,c"` → `["a", "b", "c"]`
pub fn virgullu(s: &str) -> Vec<String> {
    s.split([',', ' ', ';']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
}

impl Args {
    /// Argümansız (ya da yalnız `--tepsi` ve motor seçenekleriyle) açılınca pencere gösterilir.
    pub fn pencereli(&self, argv: &[String]) -> bool {
        self.command == Command::Run && !argv.iter().any(|a| a == "run") && !(self.watch || self.hidden || self.konsol)
    }

    pub fn doh_sunuculari(&self, ayar: &Settings) -> Vec<String> {
        let v = virgullu(self.doh.as_deref().unwrap_or(ayar.str("doh")));
        if v.is_empty() {
            VARSAYILAN_SUNUCULAR.iter().map(|s| s.to_string()).collect()
        } else {
            v
        }
    }

    /// Komut satırı + ayarlar.json → motor ayarı. İzleyiciyi çağıran bağlar.
    pub fn motor_ayari(&self, ayar: &Settings, paths: &AppPaths) -> EngineConfig {
        let ftl = if self.forward_ttl > 0 { self.forward_ttl } else { u8::try_from(ayar.int("forward_ttl")).unwrap_or(0) };
        let mut istisna = ayar.strings("dns_istisna");
        istisna.extend(self.dns_istisna.iter().cloned());
        EngineConfig {
            ttl: self.ttl,
            watch: self.watch,
            no_guard: self.no_guard,
            no_forward_guard: self.no_forward_guard,
            forward_ttl: (ftl > 0).then_some(ftl),
            no_dpi: self.no_dpi,
            quic: self.quic.or_else(|| QuicModu::coz(ayar.str("quic"))).unwrap_or_default(),
            no_dns: self.no_dns || !ayar.bool("dns"),
            dns: DnsPolitika { istisna, yedek: ayar.bool("dns_yedek") && !self.no_dns_yedek },
            wsl_dpi: self.wsl_dpi || ayar.bool("wsl_dpi"),
            doh_servers: self.doh_sunuculari(ayar),
            all_domains: self.all_domains || ayar.bool("all_domains"),
            split_unknown: self.split_unknown,
            split: self.split.clone().unwrap_or_else(|| ayar.str("split").to_string()),
            disorder: self.disorder || ayar.bool("disorder"),
            domains_path: self.domains.clone(),
            dll_dir: Some(paths.here.clone()),
            verbose: self.verbose,
            monitor_ust_sinir: (ayar.int("izleyici_mb").max(1) as u64) << 20,
            ..EngineConfig::from_base_dir(&paths.here)
        }
    }
}

// ============================================================================ CLI ayrıştırıcı

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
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
pub struct Args {
    pub command: Command,
    pub items: Vec<String>,
    pub ttl: u8,
    pub watch: bool,
    pub no_guard: bool,
    pub no_forward_guard: bool,
    pub forward_ttl: u8,
    pub no_dpi: bool,
    /// Verilmediyse ayarlar.json geçerli
    pub quic: Option<QuicModu>,
    pub no_dns: bool,
    pub no_dns_yedek: bool,
    pub dns_istisna: Vec<String>,
    pub wsl_dpi: bool,
    pub doh: Option<String>,
    pub all_domains: bool,
    pub split_unknown: bool,
    pub split: Option<String>,
    pub disorder: bool,
    pub domains: PathBuf,
    pub no_izleyici: bool,
    pub baslangic: Option<String>,
    pub bitis: Option<String>,
    pub stats_every: i64,
    pub verbose: bool,
    pub hidden: bool,
    pub konsol: bool,
    pub tepsi: bool,
    /// Yeniden başlatmada ve açılış görevinde korunacak seçenekler (`--tepsi` hariç)
    pub ham: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // yalnız bir kez, açılışta oluşur
pub enum ParseResult {
    Ok(Args),
    Help,
    Version,
    UpdateApply(Vec<String>),
    Err(String),
}

pub fn parse_args(argv: &[String], default_domains: &Path) -> ParseResult {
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
    let mut quic: Option<QuicModu> = None;
    let mut no_dns = false;
    let mut no_dns_yedek = false;
    let mut dns_istisna: Vec<String> = Vec::new();
    let mut wsl_dpi = false;
    let mut doh: Option<String> = None;
    let mut all_domains = false;
    let mut split_unknown = true;
    let mut split: Option<String> = None;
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
                    quic = Some(QuicModu::Kapali);
                }
                "--no-dns-yedek" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    no_dns_yedek = true;
                }
                "--wsl-dpi" => {
                    if let Err(e) = reject_inline(flag) {
                        return ParseResult::Err(e);
                    }
                    wsl_dpi = true;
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
                "--quic" => match take_val(flag).map(|v| (QuicModu::coz(&v), v)) {
                    Ok((Some(m), _)) => quic = Some(m),
                    Ok((None, v)) => return ParseResult::Err(format!("--quic liste, hepsi ya da kapali olmalı: {v}")),
                    Err(e) => return ParseResult::Err(e),
                },
                "--dns-istisna" => match take_val(flag) {
                    Ok(v) => dns_istisna = virgullu(&v),
                    Err(e) => return ParseResult::Err(e),
                },
                "--doh" => match take_val(flag) {
                    Ok(v) => doh = Some(v),
                    Err(e) => return ParseResult::Err(e),
                },
                "--split" => match take_val(flag) {
                    Ok(v) => split = Some(v),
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
        quic,
        no_dns,
        no_dns_yedek,
        dns_istisna,
        wsl_dpi,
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
        ham: argv.iter().filter(|a| *a != "--tepsi" && Command::parse(a).is_none()).cloned().collect(),
    })
}

pub fn print_help() {
    println!(
        "Kullanım: KendiDPI.exe [KOMUT] [ÖĞELER...] [SEÇENEKLER]\n\n\
         Kendi DPI v{VERSION} - DPI atlatma + TTL bekçisi. Argümansız: pencere.\n\n\
         Komutlar:\n\
         \x20 run                   motoru konsolda başlat\n\
         \x20 selftest              kurulum ve bağlantı testleri\n\
         \x20 ekle [uygulama/site]  hazır uygulama veya site ekle ('ekle ogren': dinleyerek bul)\n\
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
         \x20 --quic <kapsam>       QUIC engeli: liste (varsayılan), hepsi, kapali\n\
         \x20 --no-quic-block       --quic kapali ile aynı\n\
         \x20 --no-dns              DNS düzeltmeyi (UDP 53 -> DoH) kapat\n\
         \x20 --no-dns-yedek        DoH çalışmazsa düz DNS'e düşme (adlar çözülmez)\n\
         \x20 --dns-istisna <a,b>   DoH'a gönderilmeyecek alan adları\n\
         \x20 --wsl-dpi             WSL / sanal makine bağlantılarını da böl\n\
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
         \x20 --konsol              pencere yerine konsolda çalış\n\
         \x20 --tepsi               pencere açmadan tepside başlat\n\
         \x20 -h, --help            bu yardımı göster\n\
         \x20 -V, --version         sürümü göster"
    );
}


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
        assert_eq!(a.quic, None);
        assert!(!a.no_dns);
        assert_eq!(a.doh, None);
        assert!(!a.all_domains);
        assert!(a.split_unknown);
        assert_eq!(a.split, None);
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
        assert!(a.no_dpi && a.quic == Some(QuicModu::Kapali) && a.no_dns);
        assert_eq!(a.doh.as_deref(), Some("8.8.8.8"));
        assert!(a.all_domains && !a.split_unknown && a.disorder);
        assert_eq!(a.split.as_deref(), Some("2,sni"));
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

    fn coz(a: &[&str]) -> Args {
        match parse_args(&s(a), Path::new("domains.txt")) {
            ParseResult::Ok(a) => a,
            h => panic!("{h:?}"),
        }
    }

    /// Komut satırı ayarları geçersiz kılar; verilmeyenler ayarlar.json'dan gelir.
    #[test]
    fn motor_ayari_birlesimi() {
        let d = tempfile::tempdir().unwrap();
        let y = AppPaths { here: d.path().into(), log_dir: d.path().join("logs"), default_domains: d.path().join("domains.txt"), loglar_dir: d.path().join("loglar") };
        let mut ayar = Settings::load(d.path().join("ayarlar.json"));
        let c = coz(&[]).motor_ayari(&ayar, &y);
        assert_eq!((c.quic, c.forward_ttl, c.no_dns, c.dns.yedek, c.split.as_str()), (QuicModu::Liste, None, false, true, "1,midsni"));
        assert_eq!(c.doh_servers.len(), 4);
        for (k, v) in [("quic", serde_json::json!("hepsi")), ("forward_ttl", serde_json::json!(66)), ("dns_yedek", serde_json::json!(false)), ("dns_istisna", serde_json::json!(["okul.edu.tr"])), ("doh", serde_json::json!("9.9.9.9"))] {
            ayar.set(k, v);
        }
        let c = coz(&[]).motor_ayari(&ayar, &y);
        assert_eq!((c.quic, c.forward_ttl, c.dns.yedek), (QuicModu::Hepsi, Some(66), false));
        assert_eq!((c.doh_servers, c.dns.istisna), (s(&["9.9.9.9"]), s(&["okul.edu.tr"])));
        let c = coz(&["--quic=kapali", "--forward-ttl", "70", "--doh", "1.1.1.1,8.8.8.8", "--dns-istisna=a.com"]).motor_ayari(&ayar, &y);
        assert_eq!((c.quic, c.forward_ttl, c.doh_servers.len()), (QuicModu::Kapali, Some(70), 2));
        assert_eq!(c.dns.istisna, s(&["okul.edu.tr", "a.com"]));
    }

    #[test]
    fn pencere_mi_konsol_mu_ve_korunan_secenekler() {
        for (a, pencere) in [(&[][..], true), (&["--tepsi"], true), (&["--forward-ttl", "66"], true), (&["run"], false), (&["--watch"], false), (&["--konsol"], false), (&["liste"], false)] {
            assert_eq!(coz(a).pencereli(&s(a)), pencere, "{a:?}");
        }
        assert_eq!(coz(&["--tepsi", "--forward-ttl", "66", "--no-dns"]).ham, s(&["--forward-ttl", "66", "--no-dns"]));
    }
}
