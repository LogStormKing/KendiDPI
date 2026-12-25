//! Pencereden bağımsız çalışan kısım: motor, ağ / hotspot takibi, TTL alarmı, güncelleme.
//!
//! Pencere kapalıyken de (tepside) sürer. Pencere yalnız [`Durum`]'u okur ve [`Komut`] yollar;
//! ikisinden birindeki bir hata diğerini durdurmaz.

use crate::gunluk::AppPaths;
use crate::secenekler::Args;
use crate::tepsi::{Nokta, Tepsi};
use crate::{komutlar, VERSION};
use kendidpi_core::hotspot::{fmt_bytes, hotspot_reason, ttl_drifted, ttl_state, Counter, HopLimits, NetInfo};
use kendidpi_core::settings::Settings;
use kendidpi_core::strategy::StrategyStore;
use kendidpi_core::update::{is_newer, should_offer, Surum};
use kendidpi_core::monitor;
use kendidpi_engine::doh::DohResolver;
use kendidpi_engine::engine::{Denetim, Engine};
use kendidpi_engine::izleyici::IzleyiciDongusu;
use kendidpi_engine::site_testi::{self, Sonuc};
use kendidpi_engine::workers::{Stats, StrategyOverrides};
use kendidpi_engine::{gorev, guncelleyici, koruma, system, winnet};
use kendidpi_ui::egui;
use serde_json::json;
use std::collections::HashMap;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Motor {
    #[default]
    Kapali,
    Basliyor,
    Calisiyor,
    Duruyor,
}

/// Güncelleme şeridi.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum Yenilik {
    #[default]
    Yok,
    Var(Surum),
    /// Sürüm, yüzde
    Iniyor(Surum, u64),
    Hata(Surum, String),
    Kuruluyor(Surum),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Test {
    Suruyor,
    Bitti(Sonuc),
}

/// Pencerenin gösterdiği her şey.
#[derive(Clone, Default)]
pub struct Durum {
    pub motor: Motor,
    pub net: Option<NetInfo>,
    pub hotspot: Option<&'static str>,
    pub hops: Option<HopLimits>,
    pub cakisan: Vec<(&'static str, &'static str)>,
    pub rx: i64,
    pub tx: i64,
    /// Açılış görevi kurulu mu (`None`: okunuyor)
    pub acilista: Option<bool>,
    pub yenilik: Yenilik,
    pub denetim_metni: String,
    pub olcum: Option<(monitor::Durum, Option<u32>)>,
    pub testler: HashMap<String, Test>,
    pub test_suruyor: bool,
    pub oz_test_suruyor: bool,
    /// Bir kez gösterilecek hata kutusu
    pub hata: Option<String>,
    /// Kayıt sekmesine geç
    pub kayda_git: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Komut {
    Baslat,
    Durdur,
    Degistir,
    /// Ayarlar değişti: motor çalışıyorsa yeni ayarla yeniden başlat
    MotorAyari,
    IzleyiciAyari,
    AgYenile,
    CakisanlariKapat,
    GuncellemeDenetle,
    GuncellemeKur,
    Acilista(bool),
    SiteTesti(Vec<String>),
    OzTest,
    Rapor,
    Cik,
}

/// Ana iş parçacığına (pencereyi açan) istek.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ana {
    Goster,
    Cik,
}

pub struct Ortak {
    pub args: Args,
    pub yollar: AppPaths,
    pub ayar: Mutex<Settings>,
    pub durum: Mutex<Durum>,
    pub stats: Arc<Stats>,
    pub yontemler: Arc<Mutex<StrategyStore>>,
    zorla: Arc<Mutex<StrategyOverrides>>,
    pub tepsi: Mutex<Option<Tepsi>>,
    pub ctx: Mutex<Option<egui::Context>>,
    pub pencere: AtomicBool,
    pub cikiliyor: AtomicBool,
    komut: Mutex<Sender<Komut>>,
    ana: Mutex<Sender<Ana>>,
}

fn kilit<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn simdi() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

pub fn bugun() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

impl Ortak {
    pub fn ayar(&self) -> MutexGuard<'_, Settings> {
        kilit(&self.ayar)
    }

    pub fn durum(&self) -> MutexGuard<'_, Durum> {
        kilit(&self.durum)
    }

    pub fn gonder(&self, k: Komut) {
        let _ = kilit(&self.komut).send(k);
    }

    pub fn ana(&self, a: Ana) {
        if a == Ana::Cik {
            self.cikiliyor.store(true, Ordering::Release);
        }
        let _ = kilit(&self.ana).send(a);
        if let Some(c) = &*kilit(&self.ctx) {
            if a == Ana::Cik {
                c.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                c.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                c.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            c.request_repaint();
        }
    }

    pub fn ayar_yaz(&self, k: &str, v: serde_json::Value) {
        let mut a = self.ayar();
        a.set(k, v);
        if let Err(e) = a.save() {
            log::warn!("Ayarlar kaydedilemedi: {e}");
        }
    }

    pub fn bildir(&self, m: &str) {
        log::info!("{m}");
        if let Some(t) = &*kilit(&self.tepsi) {
            t.bildir(m);
        }
    }

    fn yenile(&self) {
        let (motor, hotspot) = {
            let d = self.durum();
            (d.motor, d.hotspot.is_some())
        };
        if let Some(t) = &*kilit(&self.tepsi) {
            let acik = motor == Motor::Calisiyor;
            let nokta = if acik { Nokta::Yesil } else if hotspot { Nokta::Turuncu } else { Nokta::Yok };
            let ipucu = format!("Kendi DPI: {}{}", if acik { "çalışıyor" } else { "kapalı" }, if hotspot { " · hotspot" } else { "" });
            t.guncelle(nokta, acik, ipucu);
        }
        if let Some(c) = &*kilit(&self.ctx) {
            c.request_repaint();
        }
    }

    /// Uzun işi arka planda çalıştırır; çökerse kayda yazılır, program sürer.
    fn arkada(self: &Arc<Self>, ad: &str, f: impl FnOnce(&Arc<Ortak>) + Send + 'static) {
        let o = Arc::clone(self);
        let ad2 = ad.to_string();
        let r = thread::Builder::new().name(ad.into()).spawn(move || {
            korumali(&ad2, || f(&o));
            o.yenile();
        });
        if let Err(e) = r {
            log::error!("{ad} başlatılamadı: {e}");
        }
    }
}

/// Panik programı düşürmesin: kayda yazılır.
fn korumali(ad: &str, f: impl FnOnce()) {
    if let Err(e) = catch_unwind(AssertUnwindSafe(f)) {
        let m = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()));
        log::error!("Beklenmeyen hata ({ad}): {}", m.unwrap_or_else(|| "?".into()));
    }
}

/// Hotspot'ta motor kapalıyken ne yapılacağı.
#[derive(Debug, PartialEq, Eq)]
enum HotspotKarari {
    Baslat,
    Uyar,
    Bekle,
}

/// `durdurulan`: kullanıcının elle durdurduğu ağ, `denenen`: başlatmanın başarısız olduğu ağ,
/// `uyarilan`: "koruma kapalı" bildirimi verilen ağ. Aynı ağda ısrar edilmez.
fn hotspot_karari(hotspot: bool, kapali: bool, kendiliginden: bool, ag: &Ag, durdurulan: &Option<Ag>, denenen: &Option<Ag>, uyarilan: &Option<Ag>) -> HotspotKarari {
    let ayni = |x: &Option<Ag>| x.as_ref() == Some(ag);
    if !hotspot || !kapali || ayni(durdurulan) {
        HotspotKarari::Bekle
    } else if kendiliginden {
        if ayni(denenen) { HotspotKarari::Bekle } else { HotspotKarari::Baslat }
    } else if ayni(uyarilan) {
        HotspotKarari::Bekle
    } else {
        HotspotKarari::Uyar
    }
}

/// Bir ağın kimliği: (Wi-Fi adı, ağ geçidi)
type Ag = (Option<String>, Option<String>);

struct Denetleyici {
    o: Arc<Ortak>,
    motor: Engine,
    izleyici: Option<IzleyiciDongusu>,
    sayac: Counter,
    ag: Option<Ag>,
    durdurulan: Option<Ag>,
    denenen: Option<Ag>,
    uyarilan: Option<Ag>,
    ttl_iyi: Option<bool>,
}

/// Denetleyiciyi başlatır: dönen iş parçacığı [`Komut::Cik`] ile biter.
pub fn baslat(
    args: Args,
    yollar: AppPaths,
    ana: Sender<Ana>,
) -> io::Result<(Arc<Ortak>, thread::JoinHandle<()>)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let motor = Engine::new();
    let o = Arc::new(Ortak {
        ayar: Mutex::new(Settings::load(yollar.here.join("ayarlar.json"))),
        durum: Mutex::new(Durum { denetim_metni: format!("Bu sürüm: v{VERSION}"), ..Durum::default() }),
        stats: motor.stats(),
        yontemler: Arc::new(Mutex::new(StrategyStore::new(yollar.here.join("stratejiler.json")))),
        zorla: motor.overrides(),
        tepsi: Mutex::new(None),
        ctx: Mutex::new(None),
        pencere: AtomicBool::new(false),
        cikiliyor: AtomicBool::new(false),
        komut: Mutex::new(tx),
        ana: Mutex::new(ana),
        args,
        yollar,
    });
    let d = Denetleyici {
        o: Arc::clone(&o),
        motor,
        izleyici: None,
        sayac: Counter::default(),
        ag: None,
        durdurulan: None,
        denenen: None,
        uyarilan: None,
        ttl_iyi: None,
    };
    let th = thread::Builder::new().name("denetleyici".into()).spawn(move || d.dongu(&rx))?;
    Ok((o, th))
}

impl Denetleyici {
    fn dongu(mut self, rx: &Receiver<Komut>) {
        self.izleyici_ayarla();
        self.o.arkada("acilis-gorevi", |o| {
            let _sira = ACILIS_KILIDI.lock().unwrap_or_else(|e| e.into_inner());
            if ACILIS_ISTEGI.load(Ordering::Acquire) == 0 {
                let var = gorev::var_mi(gorev::GOREV);
                o.durum().acilista = Some(var);
            }
        });
        if self.o.ayar().bool("start_on_open") {
            korumali("başlatma", || self.baslat_motor());
        }
        let t = Instant::now();
        let (mut ag, mut sistem) = (t, t);
        let mut guncelleme = t + Duration::from_secs(20);
        let mut kayit = t + Duration::from_secs(60);
        loop {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(Komut::Cik) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(k) => korumali("komut", || self.isle(k)),
                Err(RecvTimeoutError::Timeout) => {}
            }
            let t = Instant::now();
            korumali("denetim", || {
                self.motoru_denetle();
                if t >= ag {
                    ag = t + Duration::from_secs(10);
                    self.agi_oku();
                }
                if t >= sistem {
                    sistem = t + Duration::from_secs(15);
                    self.sistemi_oku();
                }
                if t >= guncelleme {
                    guncelleme = t + Duration::from_secs(12 * 3600);
                    if self.o.ayar().bool("update_check") {
                        guncelleme_denetle(&self.o, false);
                    }
                }
                if t >= kayit {
                    kayit = t + Duration::from_secs(60);
                    self.kaydet();
                }
            });
            self.o.durum().olcum = self.izleyici.as_ref().and_then(IzleyiciDongusu::son);
        }
        self.kaydet();
        self.motor.stop();
        self.izleyici = None;
    }

    fn kaydet(&self) {
        if let Err(e) = self.o.ayar().save() {
            log::warn!("Ayarlar kaydedilemedi: {e}");
        }
    }

    fn hal(&self, m: Motor) {
        self.o.durum().motor = m;
        self.o.yenile();
    }

    fn isle(&mut self, k: Komut) {
        match k {
            Komut::Baslat => self.baslat_motor(),
            Komut::Durdur => self.durdur_motor(),
            Komut::Degistir if self.motor.is_running() => self.durdur_motor(),
            Komut::Degistir => self.baslat_motor(),
            Komut::MotorAyari => {
                if self.motor.is_running() {
                    log::info!("Ayarlar değişti, motor yeniden başlatılıyor.");
                    self.hal(Motor::Duruyor);
                    self.motor.stop();
                    self.baslat_motor();
                }
            }
            Komut::IzleyiciAyari => self.izleyici_ayarla(),
            Komut::AgYenile => self.agi_oku(),
            Komut::CakisanlariKapat => self.cakisanlari_kapat(),
            Komut::GuncellemeDenetle => guncelleme_denetle(&self.o, true),
            Komut::GuncellemeKur => guncelleme_kur(&self.o),
            Komut::Acilista(ac) => {
                let istek = ACILIS_ISTEGI.fetch_add(1, Ordering::AcqRel) + 1;
                self.o.arkada("acilis-gorevi", move |o| acilista(o, ac, istek));
            }
            Komut::SiteTesti(l) => site_testi_baslat(&self.o, l),
            Komut::OzTest => oz_test(&self.o),
            Komut::Rapor => self.o.arkada("rapor", |o| {
                let t = chrono::Local::now().naive_local();
                match monitor::rapor_yaz(&o.yollar.loglar_dir, t.date() - chrono::TimeDelta::days(6), t.date(), t) {
                    Ok((yol, _)) => {
                        log::info!("Bağlantı raporu: {}", yol.display());
                        crate::ac(&yol);
                    }
                    Err(e) => log::error!("Rapor oluşturulamadı: {e}"),
                }
            }),
            Komut::Cik => {}
        }
    }

    fn baslat_motor(&mut self) {
        if self.motor.is_running() {
            return;
        }
        self.hal(Motor::Basliyor);
        let cfg = self.o.args.motor_ayari(&self.o.ayar(), &self.o.yollar);
        let ok = catch_unwind(AssertUnwindSafe(|| self.motor.start(&cfg))).unwrap_or(false);
        self.hal(if ok { Motor::Calisiyor } else { Motor::Kapali });
        self.sistemi_oku();
        if ok {
            self.o.durum().hata = None; // önceki denemenin hatası artık geçersiz
            return;
        }
        let neden = self.motor.son_hata().unwrap_or("Beklenmeyen hata").to_string();
        {
            // Pencere henüz açılmamışsa (program açılırken) açılınca gösterilir
            let mut d = self.o.durum();
            d.hata = Some(format!("Başlatılamadı: {neden}"));
            d.kayda_git = true;
        }
        self.o.yenile();
        if !self.o.pencere.load(Ordering::Acquire) {
            self.o.bildir(&format!("Kendi DPI başlatılamadı: {neden}"));
        }
    }

    fn durdur_motor(&mut self) {
        if self.motor.is_running() {
            self.durdurulan = self.ag.clone(); // bu ağda kendiliğinden yeniden başlatma
            self.hal(Motor::Duruyor);
            self.motor.stop();
        }
        self.hal(Motor::Kapali);
    }

    fn motoru_denetle(&mut self) {
        match self.motor.denetle() {
            Denetim::Kapali | Denetim::Saglikli => {}
            Denetim::YenidenBasladi => self.o.bildir("Motor beklenmedik şekilde durdu ve yeniden başlatıldı."),
            Denetim::Durdu => {
                self.hal(Motor::Kapali);
                let n = self.motor.son_hata().unwrap_or("").to_string();
                self.o.bildir(&format!("Koruma durdu: {n}"));
            }
        }
    }

    fn izleyici_ayarla(&mut self) {
        let (istenen, sinir) = {
            let a = self.o.ayar();
            (a.bool("izleyici") && !self.o.args.no_izleyici, (a.int("izleyici_mb").max(1) as u64) << 20)
        };
        self.izleyici = None; // çalışıyorsa durur
        if istenen {
            match IzleyiciDongusu::baslat(&self.o.yollar.loglar_dir, self.o.args.ttl, sinir) {
                Ok(i) => self.izleyici = Some(i),
                Err(e) => log::error!("Bağlantı izleyici başlatılamadı: {e}"),
            }
        }
        self.izleyici_duraklat();
    }

    fn izleyici_duraklat(&self) {
        let hotspot = self.o.durum().hotspot.is_some();
        let olcsun = self.o.ayar().bool("izleyici_hotspot");
        if let Some(i) = &self.izleyici {
            i.duraklat(hotspot && !olcsun);
        }
    }

    fn agi_oku(&mut self) {
        let net = match winnet::netinfo() {
            Ok(n) => n,
            Err(e) => {
                log::debug!("Ağ bilgisi okunamadı: {e}");
                return;
            }
        };
        let ag: Ag = (net.ssid.clone(), net.gw.clone());
        if self.ag.as_ref() != Some(&ag) {
            if self.ag.is_some() {
                log::info!("Ağ değişti: {}", net.ssid.as_ref().or(net.iface.as_ref()).map_or("yok", |s| s));
            }
            self.ag = Some(ag.clone());
            self.durdurulan = None;
            self.denenen = None;
            self.uyarilan = None;
        }
        let gecen = self.sayac.update(&net);
        let (hotspot, kendiliginden) = {
            let mut a = self.o.ayar();
            let h = hotspot_reason(&net, &a.strings("hotspot_ssids"), &a.strings("not_hotspot_ssids"));
            if h.is_some() {
                a.add_usage(gecen, &bugun());
            }
            (h, a.bool("auto_start_hotspot"))
        };
        let onceki = {
            let mut d = self.o.durum();
            d.net = Some(net);
            (d.rx, d.tx) = (self.sayac.rx, self.sayac.tx);
            std::mem::replace(&mut d.hotspot, hotspot)
        };
        if let (Some(h), None) = (hotspot, onceki) {
            log::info!("Telefon hotspot'u algılandı ({h}).");
        }
        let kapali = !self.motor.is_running();
        match hotspot_karari(hotspot.is_some(), kapali, kendiliginden, &ag, &self.durdurulan, &self.denenen, &self.uyarilan) {
            HotspotKarari::Baslat => {
                self.denenen = Some(ag);
                self.baslat_motor();
                if self.motor.is_running() {
                    self.o.bildir("Hotspot'a bağlandın, Kendi DPI başlatıldı.");
                }
            }
            HotspotKarari::Uyar => {
                self.uyarilan = Some(ag);
                self.o.bildir("Telefon hotspot'una bağlandın ama Kendi DPI kapalı: TTL normalleştirme çalışmıyor.");
            }
            HotspotKarari::Bekle => {}
        }
        self.izleyici_duraklat();
        self.o.yenile();
    }

    fn sistemi_oku(&mut self) {
        let ttl = self.o.args.ttl;
        let mut hops = system::system_hop_limits();
        let mut iyi = ttl_state(hops, u32::from(ttl));
        if ttl_drifted(self.ttl_iyi, iyi) {
            let v = hops.ipv4.unwrap_or(0);
            if self.motor.is_running() && !self.o.args.watch {
                match system::set_system_hop_limits(ttl) {
                    Ok(()) => self.o.bildir(&format!("Sistem TTL'i {v} olmuştu, yeniden {ttl} yapıldı.")),
                    Err(e) => self.o.bildir(&format!("Sistem TTL'i {v} oldu ve düzeltilemedi ({e}). Bekçi paketleri düzeltmeye devam ediyor.")),
                }
                // Yeniden bozulursa yine görülebilsin diye düzeltilmiş değer okunur
                hops = system::system_hop_limits();
                iyi = ttl_state(hops, u32::from(ttl));
            } else {
                self.o.bildir(&format!("Dikkat: sistem TTL'i {v} oldu ({ttl} olmalı). Kendi DPI'yi başlat ya da Ayarlayıcı'yı çalıştır."));
            }
        }
        if iyi.is_some() {
            self.ttl_iyi = iyi;
        }
        let cakisan = system::cakisan_programlar();
        let yeni = {
            let mut d = self.o.durum();
            let yeni: Vec<&str> = cakisan.iter().filter(|c| !d.cakisan.contains(c)).map(|c| c.0).collect();
            d.hops = Some(hops);
            d.cakisan = cakisan.clone();
            yeni.join(", ")
        };
        if !yeni.is_empty() {
            self.o.bildir(&format!("{yeni} çalışıyor ve Kendi DPI ile çakışıyor. Kapatmak için pencereyi aç."));
        }
        self.o.yenile();
    }

    fn cakisanlari_kapat(&mut self) {
        let calisiyordu = self.motor.is_running();
        if calisiyordu {
            self.hal(Motor::Duruyor);
            self.motor.stop();
            self.hal(Motor::Kapali);
        }
        for (exe, _) in system::cakisan_programlar() {
            let r = system::sistem_komutu("taskkill.exe").args(["/F", "/IM", exe]).output();
            match r {
                Ok(o) if o.status.success() => log::info!("{exe} kapatıldı."),
                _ => log::error!("{exe} kapatılamadı."),
            }
        }
        // Onların yüklediği sürücü (farklı sürüm olabilir) boşalsın; bizimki yeniden yüklenir
        let _ = system::sistem_komutu("sc.exe").args(["stop", "WinDivert"]).output();
        self.sistemi_oku();
        if calisiyordu {
            thread::sleep(Duration::from_millis(1000));
            self.baslat_motor();
        }
    }
}

// ============================================================================ arka plan işleri

/// Görev işlemleri ayrı iş parçacıklarında, sırası belirsiz çalışır. Kilit aynı anda tek işlem,
/// istek numarası da yalnız kullanıcının son seçiminin uygulanması içindir.
static ACILIS_KILIDI: Mutex<()> = Mutex::new(());
static ACILIS_ISTEGI: AtomicUsize = AtomicUsize::new(0);

fn acilista(o: &Arc<Ortak>, ac: bool, istek: usize) {
    let _sira = ACILIS_KILIDI.lock().unwrap_or_else(|e| e.into_inner());
    if ACILIS_ISTEGI.load(Ordering::Acquire) != istek {
        return; // kullanıcı bu arada yeniden değiştirdi
    }
    let r = if ac {
        std::env::current_exe().and_then(|exe| gorev::kur(&exe, &o.args.ham))
    } else {
        gorev::sil(gorev::GOREV)
    };
    let var = gorev::var_mi(gorev::GOREV);
    let mut d = o.durum();
    d.acilista = Some(var);
    match r {
        Ok(()) => log::info!("Windows açılışında başlatma {}.", if var { "açıldı" } else { "kapatıldı" }),
        Err(e) => d.hata = Some(format!("Windows açılışında başlatma ayarlanamadı:\n\n{e}")),
    }
}

fn guncelleme_denetle(o: &Arc<Ortak>, elle: bool) {
    if matches!(o.durum().yenilik, Yenilik::Iniyor(..) | Yenilik::Kuruluyor(_)) {
        return;
    }
    if elle {
        o.durum().denetim_metni = "Denetleniyor…".into();
        o.yenile();
    }
    o.arkada("guncelleme", move |o| {
        let s = match guncelleyici::denetle() {
            Ok(s) => s.filter(|s| is_newer(&s.version, VERSION)),
            Err(e) => {
                log::debug!("Güncelleme denetimi başarısız: {e}");
                if elle {
                    o.durum().denetim_metni = format!("Denetlenemedi: {e}");
                }
                return;
            }
        };
        let Some(s) = s else {
            o.durum().denetim_metni = format!("Güncel: v{VERSION} son sürüm.");
            return;
        };
        let goster = {
            let a = o.ayar();
            let sonra = a.get("update_snooze").as_f64().unwrap_or(0.0);
            should_offer(&s, VERSION, a.str("update_skip"), sonra, simdi(), elle)
        };
        let ilk = {
            let mut d = o.durum();
            if matches!(d.yenilik, Yenilik::Iniyor(..) | Yenilik::Kuruluyor(_)) {
                return; // denetim sürerken kullanıcı kurulumu başlattı
            }
            d.denetim_metni = format!("Yeni sürüm var: v{}", s.version);
            let ilk = goster && !matches!(&d.yenilik, Yenilik::Var(x) if x.version == s.version);
            if goster {
                d.yenilik = Yenilik::Var(s.clone());
            }
            ilk
        };
        if ilk && !o.pencere.load(Ordering::Acquire) {
            o.bildir(&format!("Kendi DPI v{} çıktı. Ayrıntı için pencereyi aç.", s.version));
        }
    });
}

/// "Sonra" (24 saat) ya da "bu sürümü atla".
pub fn guncellemeyi_ertele(o: &Ortak, atla: bool) {
    let (Yenilik::Var(s) | Yenilik::Hata(s, _)) = o.durum().yenilik.clone() else { return };
    if atla {
        o.ayar_yaz("update_skip", json!(s.version));
    } else {
        o.ayar_yaz("update_snooze", json!(simdi() + 86_400.0));
    }
    let mut d = o.durum();
    if matches!(&d.yenilik, Yenilik::Var(x) | Yenilik::Hata(x, _) if x.version == s.version) {
        d.yenilik = Yenilik::Yok;
    }
}

/// Güncellemeden sonra yeni sürümün komut satırı: pencere açıksa pencereli, değilse tepside açılır.
fn yeni_surum_secenekleri(ham: &[String], pencere: bool) -> Vec<String> {
    let mut s: Vec<String> = ham.iter().filter(|a| *a != "--tepsi").cloned().collect();
    if !pencere {
        s.push("--tepsi".into());
    }
    s
}

fn guncelleme_kur(o: &Arc<Ortak>) {
    let s = match &o.durum().yenilik {
        Yenilik::Var(s) | Yenilik::Hata(s, _) => s.clone(),
        _ => return,
    };
    o.durum().yenilik = Yenilik::Iniyor(s.clone(), 0);
    o.yenile();
    o.arkada("guncelleme", move |o| {
        let ilerleme = |inen: u64, toplam: u64| {
            let y = (inen * 100 / toplam.max(1)).min(100);
            let mut d = o.durum();
            if !matches!(d.yenilik, Yenilik::Iniyor(_, e) if e == y) {
                d.yenilik = Yenilik::Iniyor(s.clone(), y);
                drop(d);
                o.yenile();
            }
        };
        let mut r = Err(std::io::Error::other("Beklenmeyen hata"));
        korumali("güncelleme", || {
            r = guncelleyici::indir(&s, &o.yollar.here, ilerleme, || o.cikiliyor.load(Ordering::Acquire)).and_then(|i| {
                guncelleyici::degistiriciyi_baslat(&i, &yeni_surum_secenekleri(&o.args.ham, o.pencere.load(Ordering::Acquire)))
            });
        });
        match r {
            Ok(()) => {
                log::info!("v{} indirildi, imzası doğrulandı. Program yeniden başlatılıyor.", s.version);
                o.durum().yenilik = Yenilik::Kuruluyor(s);
                thread::sleep(Duration::from_millis(500));
                o.ana(Ana::Cik);
            }
            Err(e) => {
                log::warn!("Güncelleme yapılamadı: {e}");
                o.durum().yenilik = Yenilik::Hata(s, e.to_string());
            }
        }
    });
}

fn site_testi_baslat(o: &Arc<Ortak>, liste: Vec<String>) {
    {
        let mut d = o.durum();
        if d.test_suruyor || liste.is_empty() {
            return;
        }
        d.test_suruyor = true;
        for l in &liste {
            d.testler.insert(l.clone(), Test::Suruyor);
        }
    }
    let motor_acik = o.durum().motor == Motor::Calisiyor;
    log::info!("Site testi başladı: {} alan adı.", liste.len());
    o.arkada("site-testi", move |o| {
        let r = DohResolver::yeni(o.args.doh_sunuculari(&o.ayar()));
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                log::error!("Site testi yapılamadı: {e}");
                let mut d = o.durum();
                d.test_suruyor = false;
                d.testler.clear();
                return;
            }
        };
        let sira = AtomicUsize::new(0);
        thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    while let Some(l) = liste.get(sira.fetch_add(1, Ordering::Relaxed)) {
                        if o.cikiliyor.load(Ordering::Acquire) {
                            return;
                        }
                        let mut sonuc = Sonuc { alan: l.clone(), kod: "noaddr", metin: "Test yarıda kaldı.".into(), ..Default::default() };
                        korumali("site testi", || sonuc = site_testi::dene(l, &r, motor_acik, &o.zorla, &o.yontemler));
                        log::info!("Test {l}: {}", sonuc.metin);
                        o.durum().testler.insert(l.clone(), Test::Bitti(sonuc));
                        o.yenile();
                    }
                });
            }
        });
        let mut d = o.durum();
        d.test_suruyor = false;
        let sorunlu = d.testler.values().filter(|t| matches!(t, Test::Bitti(s) if !matches!(s.kod, "open" | "fixed" | "noaddr"))).count();
        log::info!("Site testi bitti: {sorunlu} sorunlu.");
    });
}

fn oz_test(o: &Arc<Ortak>) {
    {
        let mut d = o.durum();
        if d.oz_test_suruyor {
            return;
        }
        d.oz_test_suruyor = true;
        d.kayda_git = true;
    }
    o.arkada("oz-test", |o| {
        let acik = o.durum().motor == Motor::Calisiyor;
        korumali("öz test", || {
            komutlar::selftest(&o.args, &o.yollar, acik, &mut |s| {
                let seviye = if s.starts_with("[HATA]") { log::Level::Error } else { log::Level::Info };
                crate::gunluk::satir_ekle(seviye, s.to_string());
                o.yenile();
            });
        });
        o.durum().oz_test_suruyor = false;
    });
}

pub fn bayt(n: i64) -> String {
    fmt_bytes(n as f64)
}

/// Program `C:\KendiDPI`'den çalışıyorsa klasörü korumaya alır: v1.3'ten güncelleyenlerin
/// klasörüne yönetici olmayan programlar da yazabiliyordu.
pub fn klasoru_koru(yollar: &AppPaths) {
    let kurulu = yollar.here.to_string_lossy().eq_ignore_ascii_case(r"C:\KendiDPI");
    if !kurulu || !system::is_admin() || koruma::guvenli_mi(&yollar.here) {
        return;
    }
    match koruma::kilitle(&yollar.here) {
        Ok(()) => log::info!("Kurulum klasörü korumaya alındı: artık yalnız yöneticiler değiştirebilir."),
        Err(e) => log::warn!("Kurulum klasörü korunamadı: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guncellemeden_sonra_acilis() {
        let ham: Vec<String> = ["--tepsi", "--ttl", "64"].map(String::from).into();
        assert_eq!(yeni_surum_secenekleri(&ham, true), ["--ttl", "64"], "açık pencere tepside kaybolmamalı");
        assert_eq!(yeni_surum_secenekleri(&ham, false), ["--ttl", "64", "--tepsi"]);
    }

    #[test]
    fn hotspot_kararlari() {
        let ag: Ag = (Some("iPhone".into()), Some("172.20.10.1".into()));
        let (ayni, yok) = (Some(ag.clone()), None);
        let baska = Some((Some("Ev".into()), None));
        use HotspotKarari::*;
        for (hotspot, kapali, oto, durdurulan, denenen, uyarilan, beklenen) in [
            (false, true, true, &yok, &yok, &yok, Bekle),
            (true, false, true, &yok, &yok, &yok, Bekle),
            (true, true, true, &yok, &yok, &yok, Baslat),
            (true, true, true, &ayni, &yok, &yok, Bekle), // kullanıcı bu ağda durdurdu
            (true, true, true, &baska, &yok, &yok, Baslat),
            (true, true, true, &yok, &ayni, &yok, Bekle), // bu ağda başlatılamadı, ısrar etme
            (true, true, false, &yok, &yok, &yok, Uyar),
            (true, true, false, &yok, &yok, &ayni, Bekle), // bir kez uyarıldı
        ] {
            assert_eq!(hotspot_karari(hotspot, kapali, oto, &ag, durdurulan, denenen, uyarilan), beklenen);
        }
    }

    #[test]
    fn panik_programi_dusurmez() {
        let mut x = 0;
        korumali("deneme", || panic!("bilerek"));
        korumali("deneme", || x = 1);
        assert_eq!(x, 1);
    }
}
