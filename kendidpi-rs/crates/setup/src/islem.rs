//! Ayarlayıcının işlemleri. Pencere de komut satırı da bunları çağırır.
//!
//! Her adım sonucunu denetler: bir şey yapılamadıysa "[HATA]" yazılır ve hata sayılır,
//! "[ OK ]" yalnız sonucu görülünce yazılır.

use crate::dns::{self, powershell, Yollar};
use crate::kurulum::{dosya_surumu, surum_coz, surum_metni, yerine_koy};
use kendidpi_core::hotspot::ttl_state;
use kendidpi_engine::doh::DohResolver;
use kendidpi_engine::system::{self, sistem_komutu};
use kendidpi_engine::{gorev, koruma, site_testi, winnet};
use kendidpi_ui::Ton;
use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub const TTL: u8 = 65;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const TEST_ALANI: &str = "discord.com";
const PROGRAM: &str = "KendiDPI.exe";

/// Kurulacak program (yayın aracı gömer). Geliştirme derlemesinde yoktur; yanındaki rastgele bir
/// KendiDPI.exe'yi yönetici olarak kurmamak için dışarıda aranmaz.
#[cfg(gomulu)]
const KENDIDPI: Option<&[u8]> = Some(include_bytes!(env!("KENDIDPI_EXE")));
#[cfg(not(gomulu))]
const KENDIDPI: Option<&[u8]> = None;

const WINDIVERT_DLL: &[u8] = include_bytes!("../../../../KendiDPI/WinDivert.dll");
const WINDIVERT_SYS: &[u8] = include_bytes!("../../../../KendiDPI/WinDivert64.sys");
const LISTE: &[u8] = include_bytes!("../../../../KendiDPI/domains.txt");
const TEST_BAT: &[u8] = include_bytes!("../../../../KendiDPI/Test.bat");
const IZLE_BAT: &[u8] = include_bytes!("../../../../KendiDPI/Izle.bat");
/// Python sürümünden kalanlar
const ESKILER: [&str; 13] = [
    "dpi.py", "packetlib.py", "siteler.py", "arayuz.py", "gui_ortak.py", "ag.py", "ayarlar.py", "izleyici.py",
    "guncelleme.py", "site_testi.py", "uygulama_ekle.bat", "baslat.bat", "dns_doh_ac.bat",
];

pub fn klasor() -> PathBuf {
    PathBuf::from(r"C:\KendiDPI")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eylem {
    Uygula,
    Ttl,
    Dns,
    Dpi,
    DpiKaldir,
    Durum,
    AyarGeriAl,
    GeriAl,
}

pub struct Tanim {
    pub eylem: Eylem,
    pub ad: &'static str,
    pub baslik: &'static str,
    pub aciklama: &'static str,
    pub onay: Option<&'static str>,
}

pub const EYLEMLER: [Tanim; 8] = [
    Tanim { eylem: Eylem::Uygula, ad: "uygula", baslik: "Önerilen ayarları uygula", aciklama: "TTL 65 + şifreli DNS. Kalıcıdır, bir kez yapman yeter.", onay: None },
    Tanim { eylem: Eylem::Ttl, ad: "ttl", baslik: "Sadece TTL 65", aciklama: "Giden paketlerin TTL'ini sabitler", onay: None },
    Tanim { eylem: Eylem::Dns, ad: "dns", baslik: "Sadece şifreli DNS", aciklama: "Cloudflare DoH, DNS engelini aşar. Eski DNS'in saklanır.", onay: None },
    Tanim { eylem: Eylem::Dpi, ad: "dpi", baslik: "DPI aracını kur / güncelle", aciklama: r"C:\KendiDPI + kısayollar. Eklediğin uygulamalar korunur.", onay: None },
    Tanim {
        eylem: Eylem::DpiKaldir, ad: "dpi-kaldir", baslik: "DPI aracını kaldır", aciklama: "TTL ve DNS ayarları kalır",
        onay: Some("DPI aracı kaldırılacak: C:\\KendiDPI klasörü, içindeki site listen, ayarların ve bağlantı kayıtların silinir.\n\nTTL ve DNS ayarları kalır.\n\nDevam?"),
    },
    Tanim { eylem: Eylem::Durum, ad: "durum", baslik: "Ayrıntılı test", aciklama: "DNS zehirli mi, ayarlar tuttu mu?", onay: None },
    Tanim {
        eylem: Eylem::AyarGeriAl, ad: "ayar-geri-al", baslik: "Sadece ayarları geri al", aciklama: "TTL 128, önceki DNS. Kendi DPI'ye dokunmaz",
        onay: Some("Sadece Windows ayarları geri alınacak:\n\n•  TTL 128 (Windows varsayılanı) olur, TTL normalleştirme kapanır\n•  DNS, değiştirmeden önceki haline döner\n\nDPI aracına (C:\\KendiDPI) dokunulmaz.\n\nDevam?"),
    },
    Tanim {
        eylem: Eylem::GeriAl, ad: "geri-al", baslik: "Her şeyi geri al", aciklama: "TTL 128, önceki DNS, DPI aracı silinir",
        onay: Some("Her şey geri alınacak:\n\n•  TTL 128 (Windows varsayılanı) olur, TTL normalleştirme kapanır\n•  DNS, değiştirmeden önceki haline döner\n•  DPI aracı, site listen, ayarların ve bağlantı kayıtların silinir\n\nDevam?"),
    },
];

/// Bir çalıştırmanın çıktısı ve hata sayısı.
pub struct Is<'a> {
    pub deneme: bool,
    /// Kurulu olandan eski bir sürümün kurulmasına izin verildi
    pub geri_surum: bool,
    pub hata: usize,
    yaz: &'a mut dyn FnMut(Ton, &str),
}

impl<'a> Is<'a> {
    pub fn yeni(deneme: bool, geri_surum: bool, yaz: &'a mut dyn FnMut(Ton, &str)) -> Self {
        Is { deneme, geri_surum, hata: 0, yaz }
    }

    fn baslik(&mut self, m: &str) {
        (self.yaz)(Ton::Soluk, "");
        (self.yaz)(Ton::Bilgi, m);
    }

    fn tamam(&mut self, m: impl AsRef<str>) {
        (self.yaz)(Ton::Iyi, &format!("  [ OK ]  {}", m.as_ref()));
    }

    fn kotu(&mut self, m: impl AsRef<str>) {
        self.hata += 1;
        (self.yaz)(Ton::Kotu, &format!("  [HATA]  {}", m.as_ref()));
    }

    fn uyari(&mut self, m: impl AsRef<str>) {
        (self.yaz)(Ton::Uyari, &format!("  [UYARI] {}", m.as_ref()));
    }

    fn bilgi(&mut self, m: impl AsRef<str>) {
        (self.yaz)(Ton::Soluk, &format!("  [BİLGİ] {}", m.as_ref()));
    }

    /// Deneme modundaysa ne yapılacağını yazıp `true` döner.
    fn yalniz_goster(&mut self, m: &str) -> bool {
        if self.deneme {
            (self.yaz)(Ton::Soluk, &format!("  (deneme) {m}"));
        }
        self.deneme
    }

    pub fn calistir(&mut self, e: Eylem) {
        match e {
            Eylem::Uygula => {
                self.ttl_yaz(TTL);
                self.dns_uygula();
            }
            Eylem::Ttl => self.ttl_yaz(TTL),
            Eylem::Dns => self.dns_uygula(),
            Eylem::Dpi => self.kur(),
            Eylem::DpiKaldir => self.kaldir(),
            Eylem::Durum => self.durum(),
            Eylem::AyarGeriAl => self.ayarlari_geri_al(),
            Eylem::GeriAl => {
                // Önce program: çalışırken TTL'i yeniden 65 yapardı
                if klasor().exists() || gorev::var_mi(gorev::GOREV) || gorev::var_mi(gorev::ESKI_GOREV) {
                    self.kaldir();
                }
                self.ayarlari_geri_al();
            }
        }
        if !self.deneme {
            match self.hata {
                0 => (self.yaz)(Ton::Iyi, "\nBitti."),
                n => (self.yaz)(Ton::Kotu, &format!("\nBitti, {n} hata var (yukarıda).")),
            }
        }
    }

    // ------------------------------------------------------------------ TTL
    fn ttl_yaz(&mut self, ttl: u8) {
        self.baslik(&format!("TTL {ttl} ayarlanıyor"));
        for aile in ["ipv4", "ipv6"] {
            if self.yalniz_goster(&format!("netsh int {aile} set global defaultcurhoplimit={ttl}")) {
                continue;
            }
            if let Err(e) = system::set_system_hop_limit_family(aile, ttl) {
                self.kotu(format!("{aile}: {e}"));
            }
        }
        if self.deneme {
            return;
        }
        let h = system::system_hop_limits();
        let y = |x: Option<u32>| x.map_or("?".into(), |x: u32| x.to_string());
        let m = format!("IPv4 {} / IPv6 {}", y(h.ipv4), y(h.ipv6));
        if ttl_state(h, u32::from(ttl)) == Some(true) {
            self.tamam(m);
        } else {
            self.kotu(format!("{m} (ikisi de {ttl} olmalıydı)"));
        }
    }

    // ------------------------------------------------------------------ DNS
    fn dns_uygula(&mut self) {
        self.baslik("Şifreli DNS (Cloudflare DoH) ayarlanıyor");
        if self.yalniz_goster("internete bağlı bağdaştırıcıların DNS'i saklanır, 1.1.1.1 / 1.0.0.1 (yalnız şifreli) yapılır") {
            return;
        }
        let l = match dns::uygula(&Yollar::default()) {
            Ok(l) => l,
            Err(e) => return self.kotu(format!("DNS ayarlanamadı: {e}")),
        };
        if l.iter().any(|s| s.tur == "DESTEKYOK") {
            self.kotu("Bu Windows sürümü şifreli DNS'i desteklemiyor (Windows 11 gerekir). DNS'e dokunulmadı.");
            return self.bilgi("Kendi DPI açıkken DNS zaten şifreli çözülür: DPI aracını kur.");
        }
        if l.is_empty() {
            return self.kotu("İnternete bağlı bağdaştırıcı bulunamadı. Bağlanıp yeniden dene.");
        }
        for s in l {
            if s.tur == "HATA" {
                self.kotu(format!("{}: {}", s.ad, s.metin));
            } else {
                let once = if s.metin.is_empty() { "otomatik" } else { &s.metin };
                self.tamam(format!("{} (önceki DNS: {once})", s.ad));
            }
        }
        self.bilgi("Telefonu sonradan USB ile bağlarsan (yeni bağdaştırıcı) bu adımı tekrar çalıştır.");
        sleep(Duration::from_secs(2));
        self.dns_testi();
    }

    fn dns_testi(&mut self) {
        self.baslik(&format!("DNS testi ({TEST_ALANI})"));
        let v4 = |l: Vec<std::net::Ipv4Addr>| l.into_iter().map(IpAddr::V4).collect::<BTreeSet<_>>();
        let gercek = DohResolver::varsayilan().and_then(|r| site_testi::doh(&r, TEST_ALANI)).map(v4);
        let gercek = gercek.unwrap_or_else(|e| {
            self.uyari(format!("Gerçek adres şifreli DNS ile alınamadı: {e}"));
            BTreeSet::new()
        });
        let yaz = |s: &BTreeSet<IpAddr>| s.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
        let sistem: BTreeSet<IpAddr> = site_testi::sistem_ipleri(TEST_ALANI).into_iter().filter(IpAddr::is_ipv4).collect();
        match cevabi_degerlendir(&sistem, &gercek) {
            Cevap::Yok => self.kotu("Sistem DNS'i hiç cevap vermedi."),
            Cevap::Engel => self.kotu(format!("Sistem DNS'i ZEHİRLİ, engel sayfasına yönlendiriyor: {}", yaz(&sistem))),
            Cevap::Farkli => self.uyari(format!("Sistem DNS'i farklı adres verdi: {} (şifreli DNS: {}). Zehirli olabilir.", yaz(&sistem), yaz(&gercek))),
            Cevap::Bilinmiyor => self.uyari(format!("Sistem DNS'i {} dedi; karşılaştıracak gerçek adres alınamadığı için doğrulanamadı.", yaz(&sistem))),
            Cevap::Dogru => self.tamam(format!("Sistem DNS'i doğru: {}", yaz(&sistem))),
        }
        let duz = site_testi::duz_dns(TEST_ALANI, Duration::from_secs(4)).map(v4).unwrap_or_default();
        match cevabi_degerlendir(&duz, &gercek) {
            Cevap::Yok => self.bilgi("Düz DNS (UDP 53) cevap vermedi."),
            Cevap::Engel | Cevap::Farkli => {
                self.uyari(format!("Operatör düz DNS'i ele geçiriyor: {}", yaz(&duz)));
                self.bilgi("Kendi DNS'ini kullanan uygulamalar (ör. Discord) için DPI aracı gerekir.");
            }
            Cevap::Bilinmiyor => self.bilgi(format!("Düz DNS (UDP 53) {} dedi, doğrulanamadı.", yaz(&duz))),
            Cevap::Dogru => self.tamam(format!("Düz DNS (UDP 53) temiz: {}", yaz(&duz))),
        }
    }

    // ------------------------------------------------------------------ kurulum
    /// Program çalışıyorsa kapatır. Önce düzgün kapanması istenir (TTL'i ve ayarları kendi
    /// toplar), olmazsa zorlanır.
    fn programi_kapat(&mut self) -> bool {
        // Süreç listesi okunamıyorsa açık sayılır: çalışan programın dosyaları değiştirilmesin
        let acik = || winnet::surecler().map_or(true, |l| l.iter().any(|(_, ad)| ad.eq_ignore_ascii_case(PROGRAM)));
        let bekle = |sn: u64| {
            let son = Instant::now() + Duration::from_secs(sn);
            while acik() && Instant::now() < son {
                sleep(Duration::from_millis(200));
            }
            !acik()
        };
        if !acik() {
            return true;
        }
        self.bilgi("Kendi DPI kapatılıyor...");
        let _ = sistem_komutu("taskkill.exe").args(["/IM", PROGRAM]).output();
        if bekle(8) {
            return true;
        }
        let _ = sistem_komutu("taskkill.exe").args(["/F", "/IM", PROGRAM]).output();
        if !bekle(5) {
            self.kotu("Kendi DPI kapatılamadı. Tepsi simgesi > Çıkış ile kapatıp yeniden dene.");
            return false;
        }
        true
    }

    /// Yüklü sürücüyü durdurur; başka bir program kullanıyorsa dokunmaz.
    fn surucuyu_durdur(&mut self) {
        let baska = system::cakisan_programlar();
        if let Some((ad, _)) = baska.first() {
            return self.uyari(format!("WinDivert sürücüsünü {ad} de kullanıyor, durdurulmadı."));
        }
        let _ = sistem_komutu("sc.exe").args(["stop", "WinDivert"]).output();
    }

    fn kur(&mut self) {
        let k = klasor();
        self.baslik(&format!("DPI aracı kuruluyor -> {}", k.display()));
        if self.yalniz_goster(&format!("{PROGRAM} kapatılır, klasöre yalnız yöneticilerin yazabileceği izin verilir, dosyalar kopyalanır, masaüstü ve Başlat menüsü kısayolu konur")) {
            return;
        }
        let Some(program) = KENDIDPI else {
            return self.kotu("Bu derlemede KendiDPI.exe yok. Yayınlanan Ayarlayici.exe'yi kullan.");
        };
        if let (Some(v), false) = (daha_yeni_kurulu(), self.geri_surum) {
            return self.kotu(format!("Kurulu sürüm (v{v}) bundan (v{VERSION}) daha yeni, kurulmadı. Yeni Ayarlayıcı'yı indir."));
        }
        if let Err(e) = gorev::sil(gorev::ESKI_GOREV) {
            self.uyari(format!("Eski otomatik başlatma görevi silinemedi: {e}"));
        }
        if !self.programi_kapat() {
            return;
        }
        if let Err(e) = koruma::kilitle(&k) {
            return self.kotu(format!("{} klasörü korunamadı, kurulmadı: {e}", k.display()));
        }
        let dosyalar: [(&str, &[u8]); 5] =
            [(PROGRAM, program), ("WinDivert.dll", WINDIVERT_DLL), ("WinDivert64.sys", WINDIVERT_SYS), ("Test.bat", TEST_BAT), ("Izle.bat", IZLE_BAT)];
        match yerine_koy(&k, &dosyalar, 20) {
            Ok(d) if d.is_empty() => self.tamam(format!("v{VERSION} zaten kurulu, dosyalar aynı.")),
            Ok(d) => {
                self.tamam(format!("Kopyalandı: {}", d.join(", ")));
                if d.iter().any(|a| a == "WinDivert64.sys") {
                    self.surucuyu_durdur(); // yeni sürücü bir sonraki açılışta yüklensin
                }
            }
            Err(e) => return self.kotu(format!("Dosyalar kopyalanamadı. {e}")),
        }
        let l = k.join("domains.txt");
        if l.exists() {
            self.bilgi("Mevcut site listesi korundu.");
        } else if let Err(e) = fs::write(&l, LISTE) {
            self.kotu(format!("Site listesi yazılamadı: {e}"));
        }
        for e in ESKILER {
            let _ = fs::remove_file(k.join(e));
        }
        for e in ["tests", "__pycache__"] {
            let _ = fs::remove_dir_all(k.join(e));
        }
        if !koruma::guvenli_mi(&k) {
            self.kotu(format!("{} klasörüne yönetici olmayan programlar da yazabiliyor.", k.display()));
        }
        match powershell(&kisayol_betigi(&k)) {
            Ok(_) => self.tamam("Kısayol: Masaüstü + Başlat menüsü -> \"Kendi DPI\""),
            Err(e) => self.kotu(format!("Kısayol oluşturulamadı ({e}). Elle aç: {}", k.join(PROGRAM).display())),
        }
        if self.hata == 0 {
            self.tamam("Kuruldu. Masaüstündeki \"Kendi DPI\" ile aç.");
            self.bilgi("Pencereyi kapatınca tepside çalışmaya devam eder; tamamen kapatmak için tepsi simgesi > Çıkış.");
            self.bilgi("Windows'la birlikte açılsın istersen: Kendi DPI > Ayarlar.");
            self.bilgi("GoodbyeDPI / zapret ile aynı anda kullanma.");
        }
    }

    fn kaldir(&mut self) {
        let k = klasor();
        self.baslik("DPI aracı kaldırılıyor");
        if self.yalniz_goster(&format!("{PROGRAM} kapatılır; otomatik başlatma görevleri, WinDivert sürücüsü, kısayollar ve {} silinir", k.display())) {
            return;
        }
        for g in [gorev::GOREV, gorev::ESKI_GOREV] {
            if let Err(e) = gorev::sil(g) {
                self.kotu(format!("Otomatik başlatma görevi silinemedi ({g}): {e}"));
            }
        }
        if !self.programi_kapat() {
            return;
        }
        self.surucuyu_durdur();
        if system::cakisan_programlar().is_empty() {
            let _ = sistem_komutu("sc.exe").args(["delete", "WinDivert"]).output();
        }
        if let Err(e) = powershell(KISAYOL_SIL) {
            self.uyari(format!("Kısayollar silinemedi: {e}"));
        }
        // Sürücünün boşalması birkaç saniye sürebilir
        for _ in 0..20 {
            match fs::remove_dir_all(&k) {
                Err(_) if k.exists() => sleep(Duration::from_millis(250)),
                _ => break,
            }
        }
        if k.exists() {
            self.kotu(format!("{} tam silinemedi: bir dosyası kullanımda. Bilgisayarı yeniden başlatıp tekrar dene.", k.display()));
        } else {
            self.tamam("DPI aracı kaldırıldı.");
        }
    }

    // ------------------------------------------------------------------ geri al / durum
    fn ayarlari_geri_al(&mut self) {
        if !self.deneme && winnet::surecler().is_ok_and(|l| l.iter().any(|(_, a)| a.eq_ignore_ascii_case(PROGRAM))) {
            self.uyari("Kendi DPI çalışıyor: açık kaldığı sürece TTL'i yeniden 65 yapar. Önce onu kapat.");
        }
        self.ttl_yaz(128);
        self.baslik("DNS önceki haline döndürülüyor");
        if self.yalniz_goster("Ayarlayıcı'nın değiştirdiği bağdaştırıcılar saklanan DNS'ine döner; başka DNS ayarına dokunulmaz") {
            return;
        }
        match dns::geri_al(&Yollar::default()) {
            Err(e) => self.kotu(format!("DNS geri alınamadı: {e}")),
            Ok(l) if l.is_empty() => self.bilgi("Ayarlayıcı'nın değiştirdiği bir DNS ayarı yok."),
            Ok(l) => {
                for s in l {
                    match s.tur.as_str() {
                        "TAMAM" => self.tamam(format!("{}: {}", s.ad, if s.metin.is_empty() { "otomatik" } else { &s.metin })),
                        "ATLA" => self.bilgi(format!("{}: {} elle girilmiş, dokunulmadı.", s.ad, s.metin)),
                        _ => self.kotu(format!("{}: {}", s.ad, s.metin)),
                    }
                }
            }
        }
    }

    fn durum(&mut self) {
        self.baslik("Durum");
        let h = system::system_hop_limits();
        let y = |x: Option<u32>| x.map_or("?".into(), |x: u32| x.to_string());
        let m = format!("TTL: IPv4 {} / IPv6 {} (hedef {TTL})", y(h.ipv4), y(h.ipv6));
        if ttl_state(h, u32::from(TTL)) == Some(true) { self.tamam(m) } else { self.uyari(m) }
        match dns::durum() {
            Err(e) => self.kotu(format!("DNS ayarı okunamadı: {e}")),
            Ok(l) => {
                for s in l {
                    match s.tur.as_str() {
                        "DESTEKYOK" => self.bilgi("Bu Windows sürümünün kendi şifreli DNS desteği yok."),
                        "SIFRELI" => self.tamam(format!("DNS {}: şifreli ({})", s.ad, s.metin)),
                        "KISMEN" => self.uyari(format!("DNS {}: sunucuların yalnız bir kısmı şifreli ({})", s.ad, s.metin)),
                        _ => self.bilgi(format!("DNS {}: şifresiz ({})", s.ad, s.metin)),
                    }
                }
            }
        }
        let k = klasor();
        if k.join(PROGRAM).exists() {
            let v = dosya_surumu(&k.join(PROGRAM)).map_or("?".into(), surum_metni);
            self.tamam(format!("DPI aracı kurulu: v{v}"));
            if !koruma::guvenli_mi(&k) {
                self.uyari(format!("{} klasörüne yönetici olmayan programlar da yazabiliyor. \"DPI aracını kur / güncelle\" düzeltir.", k.display()));
            }
        } else {
            self.bilgi("DPI aracı kurulu değil.");
        }
        for (_, m) in system::cakisan_programlar() {
            self.uyari(m);
        }
        self.dns_testi();
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Cevap {
    Yok,
    Engel,
    Farkli,
    /// Karşılaştıracak gerçek adres yok
    Bilinmiyor,
    Dogru,
}

fn cevabi_degerlendir(cevap: &BTreeSet<IpAddr>, gercek: &BTreeSet<IpAddr>) -> Cevap {
    if cevap.is_empty() {
        Cevap::Yok
    } else if site_testi::engel_sayfasi_mi(&cevap.iter().copied().collect::<Vec<_>>()) {
        Cevap::Engel
    } else if gercek.is_empty() {
        Cevap::Bilinmiyor
    } else if cevap.is_disjoint(gercek) {
        Cevap::Farkli
    } else {
        Cevap::Dogru
    }
}

/// Kurulu program bu Ayarlayıcı'nınkinden yeniyse sürümü.
pub fn daha_yeni_kurulu() -> Option<String> {
    let v = dosya_surumu(&klasor().join(PROGRAM))?;
    (v > surum_coz(VERSION)).then(|| surum_metni(v))
}

fn kisayol_betigi(k: &Path) -> String {
    let k = k.display();
    format!(
        r#"$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject WScript.Shell
# Ortak masaüstü: Ayarlayıcı başka bir yönetici hesabıyla açılmışsa kısayol onun masaüstüne gitmesin
foreach ($n in 'CommonDesktopDirectory', 'CommonPrograms') {{
  $p = [Environment]::GetFolderPath($n)
  $l = $shell.CreateShortcut((Join-Path $p 'Kendi DPI.lnk'))
  $l.TargetPath = '{k}\{PROGRAM}'
  $l.WorkingDirectory = '{k}'
  $l.Description = 'Kendi DPI'
  $l.Save()
}}
# Eski sürümler kullanıcının kendi masaüstüne koyuyordu: çift simge kalmasın
foreach ($n in 'Desktop', 'CommonPrograms') {{
  $p = [Environment]::GetFolderPath($n)
  if (-not $p) {{ continue }}
  Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath (Join-Path $p 'Kendi DPI Uygulama Ekle.lnk')
  if ($n -eq 'Desktop') {{ Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath (Join-Path $p 'Kendi DPI.lnk') }}
}}"#
    )
}

const KISAYOL_SIL: &str = r#"
$ErrorActionPreference = 'Stop'
foreach ($p in 'Desktop', 'CommonDesktopDirectory', 'CommonPrograms', 'Programs') {
  if (-not [Environment]::GetFolderPath($p)) { continue }
  foreach ($n in 'Kendi DPI.lnk', 'Kendi DPI Test.lnk', 'Kendi DPI Uygulama Ekle.lnk') {
    $f = Join-Path ([Environment]::GetFolderPath($p)) $n
    if (Test-Path -LiteralPath $f) { Remove-Item -Force -LiteralPath $f }
  }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    /// Deneme modu hiçbir şeyi değiştirmez ve hata saymaz.
    #[test]
    fn deneme_modu_yalniz_yazar() {
        let once = system::system_hop_limits();
        for t in &EYLEMLER {
            if t.eylem == Eylem::Durum {
                continue; // zaten yalnız okur, ağ ister
            }
            let mut l = Vec::new();
            let mut yaz = |_: Ton, m: &str| l.push(m.to_string());
            let mut is = Is::yeni(true, false, &mut yaz);
            is.calistir(t.eylem);
            assert_eq!(is.hata, 0, "{}", t.ad);
            assert!(l.iter().any(|m| m.contains("(deneme)")), "{}: {l:?}", t.ad);
            assert!(!l.iter().any(|m| m.contains("[ OK ]")), "{}: yapılmamış işe OK denmemeli", t.ad);
        }
        assert_eq!(system::system_hop_limits(), once);
    }

    #[test]
    fn dogrulanmayan_dns_dogru_sayilmaz() {
        let k = |l: &[&str]| l.iter().map(|s| s.parse().unwrap()).collect::<BTreeSet<IpAddr>>();
        let gercek = k(&["162.159.128.233", "162.159.135.232"]);
        for (cevap, g, b) in [
            (k(&[]), &gercek, Cevap::Yok),
            (k(&["162.159.135.232"]), &gercek, Cevap::Dogru),
            (k(&["203.0.113.5"]), &gercek, Cevap::Farkli),
            (k(&["203.0.113.5"]), &k(&[]), Cevap::Bilinmiyor),
            (k(&[]), &k(&[]), Cevap::Yok),
        ] {
            assert_eq!(cevabi_degerlendir(&cevap, g), b, "{cevap:?}");
        }
    }

    #[test]
    fn gomulu_surucu_bilinen_dosya() {
        // Motor yalnız özetini bildiği WinDivert dosyalarını yükler; kurulan da o olmalı
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("WinDivert.dll"), WINDIVERT_DLL).unwrap();
        fs::write(d.path().join("WinDivert64.sys"), WINDIVERT_SYS).unwrap();
        kendidpi_engine::windivert::WinDivertDll::load_from_dir(d.path()).map(|_| ()).unwrap();
    }

    #[test]
    fn kisayollar_olusur_ve_silinir() {
        let kok = std::env::temp_dir().join(format!("kendidpi_kisayol_{}", std::process::id()));
        let klasorler = ["Desktop", "CommonDesktopDirectory", "CommonPrograms", "Programs"];
        for k in klasorler {
            std::fs::create_dir_all(kok.join(k)).unwrap();
        }
        // Gerçek masaüstü ve Başlat menüsü yerine geçici klasörler
        let burada = |b: &str| {
            let mut b = b.to_string();
            for n in ["$n", "$p"] {
                b = b.replace(&format!("[Environment]::GetFolderPath({n})"), &format!("(Join-Path '{}' {n})", kok.display()));
            }
            assert!(!b.contains("GetFolderPath"), "gerçek klasöre dokunulmamalı");
            b
        };
        let var = || klasorler.map(|k| kok.join(k).join("Kendi DPI.lnk").exists());
        let kur = burada(&kisayol_betigi(&klasor()));
        // Temiz bilgisayar, sonra eski kısayolu olan
        let temiz = powershell(&kur).map_err(|e| e.to_string());
        let ilk = var();
        std::fs::write(kok.join("Desktop").join("Kendi DPI.lnk"), "eski").unwrap();
        let ikinci = powershell(&kur).map_err(|e| e.to_string());
        let sonra = var();
        let sil = powershell(&burada(KISAYOL_SIL)).map_err(|e| e.to_string());
        let son = var();
        let _ = std::fs::remove_dir_all(&kok);
        assert_eq!((temiz, ikinci, sil), (Ok(String::new()), Ok(String::new()), Ok(String::new())));
        assert_eq!((ilk, sonra, son), ([false, true, true, false], [false, true, true, false], [false; 4]));
    }
}
