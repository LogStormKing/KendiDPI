//! Bağlantı izleyici, işletim sisteminden bağımsız kısım: kesinti
//! tespit kuralı, tur işleme, CSV kayıtları, eski kayıt temizliği ve metin rapor.
//!
//! Ping thread'i (`_dongu`) ve gerçek ping (IcmpSendEcho / GetBestRoute) burada YOK; onlar
//! engine crate'inde bu modülün [`Izleyici::tur_isle`] / [`Izleyici::kapat`] fonksiyonlarını
//! çağıracak.
//!
//! Dosyalar Python sürümüyle bayt bayt aynıdır (`tests/fixtures/izleyici.json`):
//! ```text
//! ping_YYYY-MM-DD.csv        zaman,hedef,rtt_ms,durum,rol           (30 günden eskiler silinir)
//! kesintiler_YYYY-MM-DD.csv  baslangic,bitis,sure_sn,sure,tur,not   (silinmez)
//! rapor_<bas>_<bit>.txt      rapor_yaz çıktısı (UTF-8 BOM, \r\n)
//! ```
//! CSV'ler Python'un `csv.writer`'ı gibi yazılır: QUOTE_MINIMAL, satır sonu `\r\n`, UTF-8 BOM
//! yalnızca yeni oluşturulan dosyanın başında.

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, TimeDelta, Timelike};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

// ============================================================================ sabitler

pub const HEDEFLER: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
pub const HEDEF_ADLARI: [(&str, &str); 2] = [("1.1.1.1", "Cloudflare"), ("8.8.8.8", "Google")];
/// İki tur arası (sn).
pub const ARALIK_SN: f64 = 2.0;
pub const PING_ZAMAN_ASIMI_MS: u32 = 1500;
pub const AG_GECIDI_YENILE_SN: u64 = 60;
/// İki tur arası bundan uzunsa (uyku, donma) seri kopmuş sayılır.
pub const BOSLUK_SN: f64 = 10.0;
pub const PING_SAKLA_GUN: u32 = 30;
/// Kurala verilen en fazla tur (≈ 10 dk).
pub const PENCERE_UST_SINIR: usize = 300;

/// Tam kesinti: kaç ardışık turda İKİ hedef de yanıtsız olmalı.
pub const ARDISIK_TIMEOUT: usize = 3;
/// Bu RTT'nin üstü "yüksek" sayılır.
pub const GECIKME_ESIK_MS: u32 = 200;
/// Yüksek gecikmeden çıkış eşiği (titreme önler): `int(GECIKME_ESIK_MS * 0.75)`.
pub const GECIKME_CIKIS_MS: u32 = 150;
/// Yüksek gecikme için bakılacak son tur sayısı (15 tur ≈ 30 sn).
pub const PENCERE: usize = 15;

pub const ROL_HEDEF: &str = "hedef";
/// Modem / telefon: kurala girmez, raporda karşılaştırma için.
pub const ROL_GECIT: &str = "ağ geçidi";

pub const PING_BASLIK: [&str; 5] = ["zaman", "hedef", "rtt_ms", "durum", "rol"];
pub const KESINTI_BASLIK: [&str; 6] = ["baslangic", "bitis", "sure_sn", "sure", "tur", "not"];

/// Yazılamayan dosya için bellekte bekletilen en fazla satır (~1 gün).
pub const BEKLEYEN_UST_SINIR: usize = 200_000;
/// İzleyici durdurulurken açık dönemin kapanış notu.
pub const KAPANIS_NOTU: &str = "program kapandı / izleyici durdu; dönem burada kesildi";
pub const BOSLUK_NOTU: &str = "ölçüm kesildi (bilgisayar uykuda / program donmuş olabilir)";

/// Rapordaki saat dilimleri: 00-03, 03-06, ... 21-24.
pub const DILIMLER: [(u32, u32); 8] = [(0, 3), (3, 6), (6, 9), (9, 12), (12, 15), (15, 18), (18, 21), (21, 24)];

// ============================================================================ kural

/// Hattın durumu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Durum {
    Normal,
    Kesinti,
    Gecikme,
}

impl Durum {
    /// CSV'deki / rapordaki metin.
    pub fn metin(self) -> &'static str {
        match self {
            Durum::Normal => "normal",
            Durum::Kesinti => "tam kesinti",
            Durum::Gecikme => "yüksek gecikme",
        }
    }

    pub fn from_metin(s: &str) -> Option<Durum> {
        [Durum::Normal, Durum::Kesinti, Durum::Gecikme].into_iter().find(|d| d.metin() == s)
    }

    /// Konsol uyarısı için büyük harf (`str.upper()` Türkçe i'yi bozduğu için elle).
    fn buyuk(self) -> &'static str {
        match self {
            Durum::Normal => "NORMAL",
            Durum::Kesinti => "TAM KESİNTİ",
            Durum::Gecikme => "YÜKSEK GECİKME",
        }
    }
}

impl fmt::Display for Durum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.metin())
    }
}

/// Bir ölçüm turu: aynı anda internet hedeflerine atılan ping'ler.
///
/// `rtt`, izleyicinin hedefleri sırasıyladır (`None` = yanıt yok). Python'daki
/// `{ip: rtt for ip in hedefler if ip in sonuc}` gibi, turda sonucu olmayan hedef listeye
/// hiç girmez (o zaman indisler kayar; `hepsi_yanitsiz` / `en_iyi_rtt` Python'la aynı kalır).
#[derive(Clone, Debug, PartialEq)]
pub struct Olcum {
    pub zaman: DateTime<FixedOffset>,
    pub rtt: Vec<Option<u32>>,
}

impl Olcum {
    /// Hiçbir hedef yanıt vermediyse true (hat sorunu adayı). Boş liste için de true.
    pub fn hepsi_yanitsiz(&self) -> bool {
        self.rtt.iter().all(|r| r.is_none())
    }

    /// Yanıt veren hedeflerin en düşük RTT'si; hiçbiri yanıt vermediyse `None`.
    pub fn en_iyi_rtt(&self) -> Option<u32> {
        self.rtt.iter().flatten().min().copied()
    }
}

/// Kesinti tespit kuralı.
///
/// `son`: eskiden yeniye ölçümler (en fazla [`PENCERE_UST_SINIR`]). Seri uykudan dönünce /
/// donma sonrası sıfırlanır; son eleman az önce biten turdur. Dönüş `(durum, başlangıç)`;
/// başlangıç `None` ise bu turun zamanı kullanılır. `Err` dönerse ping kaydı sürer, yalnızca
/// kesinti tespiti durur (durum korunur, bir kez log'a yazılır).
pub trait Kural: Send {
    fn degerlendir(&mut self, son: &[Olcum]) -> Result<(Durum, Option<DateTime<FixedOffset>>), String>;
}

/// KendiDPI'ın kuralı: `durum_degerlendir` + `_gecikme`'nin birebir karşılığı.
///
/// Python'da önceki değerlendirme modül değişkeninde (`_onceki`) tutulur ve tüm izleyiciler
/// arasında paylaşılır; burada her kural nesnesinin kendi alanıdır.
#[derive(Clone, Debug)]
pub struct VarsayilanKural {
    /// (son durum, o turun zamanı)
    pub onceki: (Durum, Option<DateTime<FixedOffset>>),
}

impl Default for VarsayilanKural {
    fn default() -> Self {
        VarsayilanKural { onceki: (Durum::Normal, None) }
    }
}

impl Kural for VarsayilanKural {
    fn degerlendir(&mut self, son: &[Olcum]) -> Result<(Durum, Option<DateTime<FixedOffset>>), String> {
        let Some(sonuncu) = son.last() else {
            self.onceki = (Durum::Normal, None);
            return Ok((Durum::Normal, None));
        };
        // Önceki değerlendirme bu serinin bir önceki turunda mıydı? Değilse (uyku / donma
        // sonrası seri yeniden başladı) eski durum taşınmaz.
        let (mut onceki_durum, onceki_zaman) = self.onceki;
        if son.len() < 2 || Some(son[son.len() - 2].zaman) != onceki_zaman {
            onceki_durum = Durum::Normal;
        }
        // 1) Tam kesinti: sondaki yanıtsız seri yeterince uzun mu? Başlangıç = serinin ilk turu.
        let seri = son.iter().rev().take_while(|o| o.hepsi_yanitsiz()).count();
        let sonuc = if seri >= ARDISIK_TIMEOUT {
            (Durum::Kesinti, Some(son[son.len() - seri].zaman))
        } else {
            gecikme(son, onceki_durum)
        };
        self.onceki = (sonuc.0, Some(sonuncu.zaman));
        Ok(sonuc)
    }
}

/// Son [`PENCERE`] turun medyanına göre yüksek gecikme mi. Uzun kesinti serilerinin turları
/// (ARDISIK_TIMEOUT ve üstü) hesaba katılmaz; tek tük yanıtsız turlar en kötü değer sayılır.
fn gecikme(son: &[Olcum], onceki: Durum) -> (Durum, Option<DateTime<FixedOffset>>) {
    let pencere = &son[son.len().saturating_sub(PENCERE)..];
    let yanitsiz: Vec<bool> = pencere.iter().map(Olcum::hepsi_yanitsiz).collect();
    let mut ornek: Vec<f64> = Vec::new();
    let mut i = 0;
    while i < pencere.len() {
        if yanitsiz[i] {
            let mut j = i;
            while j < pencere.len() && yanitsiz[j] {
                j += 1;
            }
            if j - i < ARDISIK_TIMEOUT {
                ornek.extend(std::iter::repeat_n(f64::INFINITY, j - i));
            }
            i = j;
        } else {
            ornek.push(pencere[i].en_iyi_rtt().map_or(f64::INFINITY, f64::from));
            i += 1;
        }
    }
    if ornek.len() < PENCERE.div_ceil(2) {
        let d = if onceki == Durum::Gecikme { Durum::Gecikme } else { Durum::Normal };
        return (d, None);
    }
    ornek.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let n = ornek.len();
    let medyan = if n % 2 == 1 { ornek[n / 2] } else { (ornek[n / 2 - 1] + ornek[n / 2]) / 2.0 };
    let esik = if onceki == Durum::Gecikme { GECIKME_CIKIS_MS } else { GECIKME_ESIK_MS };
    if medyan > f64::from(esik) {
        let ilk_kotu = pencere
            .iter()
            .find(|o| o.en_iyi_rtt().is_none_or(|r| r > GECIKME_ESIK_MS))
            .map(|o| o.zaman);
        return (Durum::Gecikme, ilk_kotu);
    }
    (Durum::Normal, None)
}

// ============================================================================ yardımcılar

/// `3725` → `"1 sa 02 dk 05 sn"`. Python'daki `int(round(sn))` gibi yarımlar çifte yuvarlanır.
pub fn sure_metni(sn: f64) -> String {
    let sn = sn.round_ties_even() as i64;
    let (sa, kalan) = (sn.div_euclid(3600), sn.rem_euclid(3600)); // Python divmod
    let (dk, s) = (kalan / 60, kalan % 60);
    if sa != 0 {
        format!("{sa} sa {dk:02} dk {s:02} sn")
    } else if dk != 0 {
        format!("{dk} dk {s:02} sn")
    } else {
        format!("{s} sn")
    }
}

/// `isoformat(timespec="seconds")`: `2026-12-10T20:00:00+03:00`.
pub fn iso_metni(t: &DateTime<FixedOffset>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%:z").to_string()
}

fn tarih_metni(t: &NaiveDateTime) -> String {
    t.format("%d.%m.%Y %H:%M:%S").to_string()
}

/// `timedelta.total_seconds()`
fn saniye(d: TimeDelta) -> f64 {
    match d.num_microseconds() {
        Some(us) => us as f64 / 1e6,
        None => d.num_seconds() as f64,
    }
}

/// Python'daki `max(a, b)`: eşitse (aynı an, farklı saat dilimi olabilir) İLKİ döner.
fn max_ilk(a: DateTime<FixedOffset>, b: DateTime<FixedOffset>) -> DateTime<FixedOffset> {
    if b > a {
        b
    } else {
        a
    }
}

/// Python'daki `min(a, b)`: eşitse ilki döner.
fn min_ilk(a: DateTime<FixedOffset>, b: DateTime<FixedOffset>) -> DateTime<FixedOffset> {
    if b < a {
        b
    } else {
        a
    }
}

/// `ping_YYYY-MM-DD.csv` adındaki tarih.
/// Python'un `\d`'si Unicode rakamları da eşler; burada yalnız ASCII rakamlar (bilinçli).
fn ping_tarihi(ad: &str) -> Option<NaiveDate> {
    let t = ad.strip_prefix("ping_")?.strip_suffix(".csv")?.as_bytes();
    let bicim = t.len() == 10
        && t.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() });
    if !bicim {
        return None;
    }
    let sayi = |a: usize, b: usize| std::str::from_utf8(&t[a..b]).ok()?.parse::<u32>().ok();
    let yil = sayi(0, 4)?;
    if yil == 0 {
        return None; // Python'da yıl 1..9999
    }
    NaiveDate::from_ymd_opt(yil as i32, sayi(5, 7)?, sayi(8, 10)?)
}

/// `gun` günden eski `ping_*.csv` dosyalarını siler (kesinti dosyalarına dokunmaz).
/// Silinen dosya sayısını döner.
pub fn eski_pingleri_sil(klasor: impl AsRef<Path>, bugun: NaiveDate, gun: u32) -> usize {
    let Some(sinir) = bugun.checked_sub_signed(TimeDelta::days(i64::from(gun))) else {
        return 0;
    };
    let Ok(liste) = fs::read_dir(klasor.as_ref()) else {
        return 0;
    };
    let mut silinen = 0;
    for giris in liste.flatten() {
        let ad = giris.file_name();
        let Some(tarih) = ad.to_str().and_then(ping_tarihi) else {
            continue;
        };
        if tarih < sinir && fs::remove_file(giris.path()).is_ok() {
            silinen += 1;
        }
    }
    silinen
}

/// Ping kayıtlarının toplamı `ust_sinir` baytı aşıyorsa en eski günlerden başlayarak siler.
/// Bugünün dosyasına ve kesinti kayıtlarına dokunmaz. Silinen dosya sayısını döner.
pub fn ping_boyut_siniri(klasor: impl AsRef<Path>, bugun: NaiveDate, ust_sinir: u64) -> usize {
    let Ok(liste) = fs::read_dir(klasor.as_ref()) else { return 0 };
    let mut dosyalar: Vec<(NaiveDate, u64, PathBuf)> = liste
        .flatten()
        .filter_map(|g| Some((g.file_name().to_str().and_then(ping_tarihi)?, g.metadata().ok()?.len(), g.path())))
        .collect();
    dosyalar.sort();
    let mut toplam: u64 = dosyalar.iter().map(|d| d.1).sum();
    let mut silinen = 0;
    for (gun, boy, yol) in dosyalar {
        if toplam <= ust_sinir || gun >= bugun {
            break;
        }
        if fs::remove_file(&yol).is_ok() {
            toplam -= boy;
            silinen += 1;
        }
    }
    silinen
}

// ============================================================================ CSV

/// `csv.writer` (excel lehçesi, QUOTE_MINIMAL) ile bir satır: alanlar `,` ile, satır `\r\n`.
fn csv_satir<S: AsRef<str>>(out: &mut String, alanlar: &[S]) {
    for (i, a) in alanlar.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let a = a.as_ref();
        if a.contains([',', '"', '\r', '\n']) {
            out.push('"');
            out.push_str(&a.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(a);
        }
    }
    out.push_str("\r\n");
}

/// Satırları dosyanın sonuna ekler; dosya yoksa önce UTF-8 BOM + başlık (Excel Türkçe
/// karakterleri doğru göstersin). Var ama boşsa başlık yazılmaz (Python'la aynı).
fn dosyaya_ekle(klasor: &Path, yol: &Path, baslik: &[String], satirlar: &[Vec<String>]) -> io::Result<()> {
    fs::create_dir_all(klasor)?;
    let yeni = !yol.exists();
    let mut metin = String::new();
    if yeni {
        metin.push('\u{feff}');
        csv_satir(&mut metin, baslik);
    }
    for s in satirlar {
        csv_satir(&mut metin, s);
    }
    let mut f = fs::OpenOptions::new().append(true).create(true).open(yol)?;
    f.write_all(metin.as_bytes())
}

/// Python'un metin kipinde `newline=""` ile satır bölmesi: `\n`, `\r\n` ve tek `\r`
/// satır sonudur; satır sonları satırda kalır.
fn py_satirlar(metin: &str) -> Vec<&str> {
    let b = metin.as_bytes();
    let mut out = Vec::new();
    let mut bas = 0;
    let mut i = 0;
    while i < b.len() {
        let son = match b[i] {
            b'\n' => Some(i + 1),
            b'\r' if b.get(i + 1) == Some(&b'\n') => Some(i + 2),
            b'\r' => Some(i + 1),
            _ => None,
        };
        if let Some(s) = son {
            out.push(&metin[bas..s]);
            bas = s;
            i = s;
        } else {
            i += 1;
        }
    }
    if bas < b.len() {
        out.push(&metin[bas..]);
    }
    out
}

/// CPython `_csv.c` okuyucusunun (excel lehçesi, strict=False) durum makinesi.
fn csv_kayitlari(metin: &str) -> Vec<Vec<String>> {
    #[derive(Clone, Copy, PartialEq)]
    enum D {
        KayitBasi,
        AlanBasi,
        Alanda,
        Tirnakta,
        TirnakSonrasi,
        SatirSonu,
    }
    let mut kayitlar = Vec::new();
    let mut alanlar: Vec<String> = Vec::new();
    let mut alan = String::new();
    let mut d = D::KayitBasi;
    for satir in py_satirlar(metin) {
        // None = satır sonu (EOL)
        for c in satir.chars().map(Some).chain(std::iter::once(None)) {
            let satir_sonu = matches!(c, None | Some('\n') | Some('\r'));
            let bitir = |d: &mut D, alanlar: &mut Vec<String>, alan: &mut String| {
                alanlar.push(std::mem::take(alan));
                *d = if c.is_none() { D::KayitBasi } else { D::SatirSonu };
            };
            if d == D::KayitBasi {
                match c {
                    None => continue, // boş satır: [] döner
                    Some('\n') | Some('\r') => {
                        d = D::SatirSonu;
                        continue;
                    }
                    _ => d = D::AlanBasi,
                }
            }
            match d {
                D::KayitBasi => unreachable!(),
                D::AlanBasi => match c {
                    _ if satir_sonu => bitir(&mut d, &mut alanlar, &mut alan),
                    Some('"') => d = D::Tirnakta,
                    Some(',') => alanlar.push(String::new()),
                    Some(ch) => {
                        alan.push(ch);
                        d = D::Alanda;
                    }
                    None => unreachable!(),
                },
                D::Alanda => match c {
                    _ if satir_sonu => bitir(&mut d, &mut alanlar, &mut alan),
                    Some(',') => {
                        alanlar.push(std::mem::take(&mut alan));
                        d = D::AlanBasi;
                    }
                    Some(ch) => alan.push(ch),
                    None => unreachable!(),
                },
                D::Tirnakta => match c {
                    None => {}
                    Some('"') => d = D::TirnakSonrasi,
                    Some(ch) => alan.push(ch),
                },
                D::TirnakSonrasi => match c {
                    Some('"') => {
                        alan.push('"');
                        d = D::Tirnakta;
                    }
                    Some(',') => {
                        alanlar.push(std::mem::take(&mut alan));
                        d = D::AlanBasi;
                    }
                    _ if satir_sonu => bitir(&mut d, &mut alanlar, &mut alan),
                    Some(ch) => {
                        alan.push(ch);
                        d = D::Alanda;
                    }
                    None => unreachable!(),
                },
                // Satır bölme yüzünden \r / \n'den sonra satırda başka karakter gelmez;
                // Python burada hata verirdi.
                D::SatirSonu => {
                    if c.is_none() {
                        d = D::KayitBasi;
                    }
                }
            }
        }
        if d == D::KayitBasi {
            kayitlar.push(std::mem::take(&mut alanlar));
        }
    }
    if d != D::KayitBasi {
        // Dosya kapanmamış tırnak içinde bitti: kalan alan da kayda girer.
        alanlar.push(alan);
        kayitlar.push(alanlar);
    }
    kayitlar
}

/// `csv.DictReader` karşılığı: ilk kayıt başlık, boş kayıtlar atlanır.
struct CsvTablo {
    baslik: Vec<String>,
    satirlar: Vec<Vec<String>>,
}

impl CsvTablo {
    /// Dosya okunamazsa boş tablo.
    ///
    /// Bilinçli fark: Python bozuk UTF-8'de `UnicodeDecodeError` ile raporu tamamen
    /// düşürür; burada geçersiz baytlar U+FFFD olur.
    fn oku(yol: &Path) -> CsvTablo {
        let veri = fs::read(yol).unwrap_or_default();
        let metin = String::from_utf8_lossy(&veri);
        let metin = metin.strip_prefix('\u{feff}').unwrap_or(&metin); // utf-8-sig
        let mut kayitlar = csv_kayitlari(metin).into_iter();
        let baslik = kayitlar.next().unwrap_or_default();
        CsvTablo { baslik, satirlar: kayitlar.filter(|k| !k.is_empty()).collect() }
    }

    /// `satir.get(ad)`: sütun yoksa ya da satır kısaysa `None`. Aynı adlı iki sütunda
    /// sonuncusu geçerlidir (dict(zip(...)) gibi).
    fn al<'a>(&self, satir: &'a [String], ad: &str) -> Option<&'a str> {
        let j = self.baslik.iter().rposition(|b| b == ad)?;
        satir.get(j).map(String::as_str)
    }
}

// ============================================================================ izleyici

struct Bekleyen {
    yol: PathBuf,
    baslik: Vec<String>,
    satirlar: Vec<Vec<String>>,
}

/// Turları kaydeden ve kesinti dönemlerini izleyen nesne. Ping atmaz: turları dışarıdan
/// [`Izleyici::tur_isle`] ile alır.
pub struct Izleyici {
    pub klasor: PathBuf,
    pub hedefler: Vec<String>,
    pub durum: Durum,
    pub olay_baslangic: Option<DateTime<FixedOffset>>,
    kural: Box<dyn Kural>,
    son: VecDeque<Olcum>,
    bekleyen: Vec<Bekleyen>,
    uyarilan: HashSet<PathBuf>,
    kural_uyarildi: bool,
    temizlik_gunu: Option<NaiveDate>,
    /// Ping kayıtlarının toplam boyut sınırı (bayt)
    pub ust_sinir: u64,
}

impl Izleyici {
    /// Varsayılan hedefler ([`HEDEFLER`]) ve [`VarsayilanKural`] ile.
    pub fn new(klasor: impl Into<PathBuf>) -> Izleyici {
        let hedefler = HEDEFLER.iter().map(|s| s.to_string()).collect();
        Izleyici::with_kural(klasor, hedefler, Box::new(VarsayilanKural::default()))
    }

    pub fn with_kural(klasor: impl Into<PathBuf>, hedefler: Vec<String>, kural: Box<dyn Kural>) -> Izleyici {
        Izleyici {
            klasor: klasor.into(),
            hedefler,
            durum: Durum::Normal,
            olay_baslangic: None,
            kural,
            son: VecDeque::with_capacity(PENCERE_UST_SINIR),
            bekleyen: Vec::new(),
            uyarilan: HashSet::new(),
            kural_uyarildi: false,
            temizlik_gunu: None,
            ust_sinir: 100 << 20,
        }
    }

    /// Kesintisiz son ölçüm serisi (en fazla [`PENCERE_UST_SINIR`]).
    pub fn son(&self) -> &VecDeque<Olcum> {
        &self.son
    }

    /// Yazılamadığı için bellekte bekleyen toplam satır sayısı.
    pub fn bekleyen_satir(&self) -> usize {
        self.bekleyen.iter().map(|b| b.satirlar.len()).sum()
    }

    fn yol(&self, tur: &str, gun: NaiveDate) -> PathBuf {
        self.klasor.join(format!("{tur}_{}.csv", gun.format("%Y-%m-%d")))
    }

    /// Günde bir kez eski ping kayıtlarını siler. Silinen dosya sayısını döner.
    pub fn gunluk_temizlik(&mut self, bugun: NaiveDate) -> usize {
        if self.temizlik_gunu == Some(bugun) {
            return 0;
        }
        self.temizlik_gunu = Some(bugun);
        let n = eski_pingleri_sil(&self.klasor, bugun, PING_SAKLA_GUN);
        if n > 0 {
            log::info!("İzleyici: {PING_SAKLA_GUN} günden eski {n} ping kaydı silindi.");
        }
        let m = ping_boyut_siniri(&self.klasor, bugun, self.ust_sinir);
        if m > 0 {
            log::info!("İzleyici: ping kayıtları {} MB'ı aştı, en eski {m} gün silindi.", self.ust_sinir >> 20);
        }
        n + m
    }

    /// Bir turun sonuçlarını kaydeder ve kesinti durumunu günceller.
    ///
    /// `sonuc`: `(ip, rtt_ms, durum metni)`, CSV'ye bu sırayla yazılır (aynı IP iki kez
    /// olmamalı). `gecit`: bu turda ping atılan ağ geçidi (hedeflerden biri değilse rolü
    /// "ağ geçidi" olur ve kurala girmez).
    pub fn tur_isle(&mut self, zaman: DateTime<FixedOffset>, sonuc: &[(String, Option<u32>, String)], gecit: Option<&str>) {
        let ts = iso_metni(&zaman);
        let satirlar = sonuc
            .iter()
            .map(|(ip, rtt, durum)| {
                let rol = if gecit == Some(ip.as_str()) && !self.hedefler.contains(ip) { ROL_GECIT } else { ROL_HEDEF };
                vec![ts.clone(), ip.clone(), rtt.map_or_else(String::new, |r| r.to_string()), durum.clone(), rol.to_string()]
            })
            .collect();
        let yol = self.yol("ping", zaman.date_naive());
        self.yaz(yol, &PING_BASLIK, satirlar);

        // Seri koptuysa (uyku, donma) aradaki boşluk kesinti diye sayılmasın
        if let Some(onceki) = self.son.back().map(|o| o.zaman) {
            if saniye(zaman - onceki) > BOSLUK_SN {
                self.olayi_kapat(onceki, BOSLUK_NOTU);
                self.son.clear();
            }
        }
        let rtt = self
            .hedefler
            .iter()
            .filter_map(|h| sonuc.iter().find(|(ip, _, _)| ip == h).map(|(_, r, _)| *r))
            .collect();
        if self.son.len() >= PENCERE_UST_SINIR {
            self.son.pop_front();
        }
        self.son.push_back(Olcum { zaman, rtt });

        let (yeni, bas) = self.degerlendir();
        if yeni == self.durum {
            return;
        }
        let mut bas = bas.unwrap_or(zaman);
        if let Some(ilk) = self.son.front() {
            bas = max_ilk(bas, ilk.zaman);
        }
        if let Some(ob) = self.olay_baslangic {
            bas = max_ilk(bas, ob);
        }
        self.olayi_kapat(if yeni != Durum::Normal { min_ilk(zaman, bas) } else { zaman }, "");
        if yeni != Durum::Normal {
            self.durum = yeni;
            self.olay_baslangic = Some(bas);
            log::warn!("[İZLEYİCİ] {} BAŞLADI: {}", yeni.buyuk(), bas.format("%d.%m.%Y %H:%M:%S"));
        }
    }

    /// Kuralı çalıştırır. Hata verirse durum korunur (Python'daki "geçersiz değer" dalı
    /// burada yok: `Durum` zaten yalnız geçerli değerleri alır).
    fn degerlendir(&mut self) -> (Durum, Option<DateTime<FixedOffset>>) {
        match self.kural.degerlendir(self.son.make_contiguous()) {
            Ok(r) => r,
            Err(e) => {
                if !self.kural_uyarildi {
                    self.kural_uyarildi = true;
                    log::error!("durum_degerlendir hata verdi ({e}); ping kaydı sürüyor, kesinti tespiti duraklatıldı.");
                }
                (self.durum, None)
            }
        }
    }

    /// Açık dönem varsa `bitis` ile kapatıp kesintiler dosyasına yazar; durum normale döner.
    pub fn olayi_kapat(&mut self, bitis: DateTime<FixedOffset>, notu: &str) {
        let (durum, bas) = match (self.durum, self.olay_baslangic) {
            (Durum::Normal, _) | (_, None) => {
                self.durum = Durum::Normal;
                self.olay_baslangic = None;
                return;
            }
            (d, Some(b)) => (d, b),
        };
        let sure = saniye(bitis - bas).round_ties_even().max(0.0) as i64;
        let yol = self.yol("kesintiler", bas.date_naive());
        let satir = vec![
            iso_metni(&bas),
            iso_metni(&bitis),
            sure.to_string(),
            sure_metni(sure as f64),
            durum.metin().to_string(),
            notu.to_string(),
        ];
        self.yaz(yol, &KESINTI_BASLIK, vec![satir]);
        log::warn!(
            "[İZLEYİCİ] {} bitti: {} – {} ({}){}",
            durum.buyuk(),
            bas.format("%d.%m.%Y %H:%M:%S"),
            bitis.format("%H:%M:%S"),
            sure_metni(sure as f64),
            if notu.is_empty() { String::new() } else { format!(" [{notu}]") }
        );
        self.durum = Durum::Normal;
        self.olay_baslangic = None;
    }

    /// İzleyici dururken: açık dönemi son turun zamanında `notu` ile kapatır ve bekleyen
    /// satırları yazmayı son kez dener.
    pub fn kapat(&mut self, notu: &str) {
        match self.son.back().map(|o| o.zaman) {
            Some(son) => self.olayi_kapat(son, notu),
            // Hiç tur yoksa açık dönem de olamaz; Python burada saat() ile kapatmayı dener
            // ama durum zaten normaldir.
            None => {
                self.durum = Durum::Normal;
                self.olay_baslangic = None;
            }
        }
        self.bekleyenleri_yaz();
    }

    fn yaz(&mut self, yol: PathBuf, baslik: &[&str], satirlar: Vec<Vec<String>>) {
        match self.bekleyen.iter_mut().find(|b| b.yol == yol) {
            Some(b) => b.satirlar.extend(satirlar),
            None => self.bekleyen.push(Bekleyen {
                yol,
                baslik: baslik.iter().map(|s| s.to_string()).collect(),
                satirlar,
            }),
        }
        self.bekleyenleri_yaz();
    }

    /// Dosya Excel'de açıksa (kilitli) satırlar bellekte bekler, sonraki turda yazılır.
    pub fn bekleyenleri_yaz(&mut self) {
        let mut i = 0;
        while i < self.bekleyen.len() {
            let b = &mut self.bekleyen[i];
            match dosyaya_ekle(&self.klasor, &b.yol, &b.baslik, &b.satirlar) {
                Ok(()) => {
                    let b = self.bekleyen.remove(i);
                    self.uyarilan.remove(&b.yol);
                }
                Err(e) => {
                    if self.uyarilan.insert(b.yol.clone()) {
                        let ad = b.yol.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                        log::warn!(
                            "İzleyici: {ad} yazılamadı ({e}). Excel'de açıksa kapat; bekleyen satırlar sonra yazılacak."
                        );
                    }
                    if b.satirlar.len() > BEKLEYEN_UST_SINIR {
                        let fazla = b.satirlar.len() - BEKLEYEN_UST_SINIR;
                        b.satirlar.drain(..fazla);
                    }
                    i += 1;
                }
            }
        }
    }
}

// ============================================================================ rapor

/// Bir grubun ping istatistiği. RTT'ler tam sayı ms olduğu için histogramda tutulur.
/// (Anahtar `i64`: elle düzenlenmiş CSV'deki negatif değerler de Python'daki gibi sayılır.)
#[derive(Clone, Debug, Default)]
pub struct Kova {
    pub hist: BTreeMap<i64, u64>,
    pub toplam: u64,
    pub kayip: u64,
}

impl Kova {
    pub fn new() -> Kova {
        Kova::default()
    }

    pub fn ekle(&mut self, rtt: Option<i64>) {
        self.toplam += 1;
        match rtt {
            None => self.kayip += 1,
            Some(v) => *self.hist.entry(v).or_insert(0) += 1,
        }
    }

    pub fn yanit(&self) -> u64 {
        self.toplam - self.kayip
    }

    /// En yakın sıra yöntemi: değerlerin en az %p'si bu değere eşit ya da küçük.
    pub fn yuzdelik(&self, p: f64) -> Option<i64> {
        let n = i128::from(self.yanit());
        if n == 0 {
            return None;
        }
        let q = (p * 1000.0).round_ties_even() as i128;
        let sira = 1.max(-((-q * n).div_euclid(100_000))); // ceil(p/100 * n)
        let mut birikim: i128 = 0;
        for (&v, &c) in &self.hist {
            birikim += i128::from(c);
            if birikim >= sira {
                return Some(v);
            }
        }
        None
    }

    pub fn ustu_orani(&self, esik: i64) -> Option<f64> {
        let n = self.yanit();
        if n == 0 {
            return None;
        }
        let ust: u64 = self.hist.range(esik.saturating_add(1)..).map(|(_, c)| c).sum();
        Some(ust as f64 / n as f64)
    }

    pub fn kayip_orani(&self) -> Option<f64> {
        (self.toplam > 0).then_some(self.kayip as f64 / self.toplam as f64)
    }
}

/// `0.1234` → `"%12,3"`.
pub fn yuzde(x: Option<f64>, basamak: usize) -> String {
    match x {
        None => "-".to_string(),
        Some(x) => format!("%{:.*}", basamak, x * 100.0).replace('.', ","),
    }
}

/// `1234567` → `"1.234.567"`.
pub fn sayi(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    out
}

fn ms(v: Option<i64>) -> String {
    v.map_or_else(|| "-".to_string(), |v| format!("{v} ms"))
}

fn gunler(bas: NaiveDate, bit: NaiveDate) -> impl Iterator<Item = NaiveDate> {
    std::iter::successors(Some(bas), |g| g.succ_opt()).take_while(move |g| *g <= bit)
}

/// `datetime.fromisoformat` sonucu: yerel alanlar + (varsa) UTC farkı (sn).
#[derive(Clone, Copy, Debug)]
struct IsoZaman {
    yerel: NaiveDateTime,
    fark: Option<i32>,
}

impl IsoZaman {
    /// Sıralama anahtarı: saat dilimi olanlar UTC anına göre (Python'daki karşılaştırma).
    /// Bilinçli fark: Python saat dilimli ile dilimsiz zamanı sıralarken TypeError verip
    /// raporu düşürür; burada dilimsiz zaman olduğu gibi karşılaştırılır.
    fn an(&self) -> NaiveDateTime {
        match self.fark {
            Some(f) => self.yerel.checked_sub_signed(TimeDelta::seconds(i64::from(f))).unwrap_or(self.yerel),
            None => self.yerel,
        }
    }
}

fn rakamlar(b: &[u8], n: usize) -> Option<u32> {
    if b.len() < n || !b[..n].iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(b[..n].iter().fold(0, |a, &c| a * 10 + u32::from(c - b'0')))
}

/// `HH[:MM[:SS[.ffffff]]]` ya da `HH[MM[SS[.ffffff]]]` → (sa, dk, sn, mikrosn).
fn saat_oku(b: &[u8]) -> Option<(u32, u32, u32, u32)> {
    let sa = rakamlar(b, 2)?;
    let (mut dk, mut sn, mut us) = (0, 0, 0);
    let mut r = &b[2..];
    if !r.is_empty() {
        let ayrac = r[0] == b':';
        if ayrac {
            r = &r[1..];
        }
        dk = rakamlar(r, 2)?;
        r = &r[2..];
        if !r.is_empty() {
            if ayrac {
                if r[0] != b':' {
                    return None;
                }
                r = &r[1..];
            }
            sn = rakamlar(r, 2)?;
            r = &r[2..];
            if !r.is_empty() {
                if r[0] != b'.' && r[0] != b',' {
                    return None;
                }
                r = &r[1..];
                if r.is_empty() || !r.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                let n = r.len().min(6); // 6 haneden sonrası atılır
                us = rakamlar(r, n)? * 10u32.pow((6 - n) as u32);
            }
        }
    }
    (sa < 24 && dk < 60 && sn < 60).then_some((sa, dk, sn, us))
}

/// Python 3.11+ `datetime.fromisoformat`'ın yaygın biçimleri: `YYYY-MM-DD` / `YYYYMMDD`,
/// isteğe bağlı herhangi tek karakterlik ayırıcı + saat, `Z` / `±HH[:MM[:SS]]` / `±HHMM`.
/// Bilinçli fark: hafta tarihleri (`2026-W50-1`) ve Python'un kabul ettiği bazı bozuk
/// biçimler (ör. kesirden sonra çöp + saat dilimi) desteklenmez; o satırlar atlanır.
fn iso_oku(s: &str) -> Option<IsoZaman> {
    let b = s.as_bytes();
    let (y, m, d, i) = if b.len() >= 10 && b[4] == b'-' {
        if b[7] != b'-' {
            return None;
        }
        (rakamlar(b, 4)?, rakamlar(&b[5..], 2)?, rakamlar(&b[8..], 2)?, 10)
    } else {
        (rakamlar(b, 4)?, rakamlar(b.get(4..)?, 2)?, rakamlar(b.get(6..)?, 2)?, 8)
    };
    if y == 0 {
        return None;
    }
    let tarih = NaiveDate::from_ymd_opt(y as i32, m, d)?;
    if i == b.len() {
        return Some(IsoZaman { yerel: tarih.and_hms_opt(0, 0, 0)?, fark: None });
    }
    let ayirici = s[i..].chars().next()?.len_utf8();
    let t = &b[i + ayirici..];
    let tz = t.iter().position(|&c| c == b'Z' || c == b'+' || c == b'-').unwrap_or(t.len());
    let (sa, dk, sn, us) = saat_oku(&t[..tz])?;
    let fark = if tz == t.len() {
        None
    } else if t[tz] == b'Z' {
        if tz + 1 != t.len() {
            return None;
        }
        Some(0)
    } else {
        let isaret = if t[tz] == b'-' { -1 } else { 1 };
        let (h, mi, se, _) = saat_oku(&t[tz + 1..])?;
        Some(isaret * (h * 3600 + mi * 60 + se) as i32)
    };
    Some(IsoZaman { yerel: tarih.and_hms_micro_opt(sa, dk, sn, us)?, fark })
}

/// Python `int(str)`: baştaki / sondaki boşluk, isteğe bağlı işaret, rakamlar arasında tek
/// alt çizgi. (Unicode rakamlar ve i64 dışı sayılar desteklenmez.)
fn py_int(s: &str) -> Option<i64> {
    let t = s.trim();
    let (eksi, rak) = match t.as_bytes().first()? {
        b'-' => (true, &t[1..]),
        b'+' => (false, &t[1..]),
        _ => (false, t),
    };
    if rak.is_empty() || rak.starts_with('_') || rak.ends_with('_') || rak.contains("__") {
        return None;
    }
    let temiz: String = rak.chars().filter(|&c| c != '_').collect();
    if !temiz.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let v: i64 = temiz.parse().ok()?;
    Some(if eksi { -v } else { v })
}

struct Olay {
    bas: IsoZaman,
    bit: IsoZaman,
    sure: i64,
    tur: String,
    not: String,
}

/// Python'daki `(bas, bitis, sure, tur, not)` demeti karşılaştırması.
fn olay_sirasi(a: &Olay, b: &Olay) -> Ordering {
    a.bas
        .an()
        .cmp(&b.bas.an())
        .then_with(|| a.bit.an().cmp(&b.bit.an()))
        .then_with(|| a.sure.cmp(&b.sure))
        .then_with(|| a.tur.cmp(&b.tur))
        .then_with(|| a.not.cmp(&b.not))
}

/// `loglar/` içindeki CSV'lerden `[bas, bit]` aralığı için sade metin rapor üretir.
pub fn rapor_metni(klasor: impl AsRef<Path>, bas: NaiveDate, bit: NaiveDate, simdi: NaiveDateTime) -> String {
    let klasor = klasor.as_ref();
    let mut dilimler: Vec<Kova> = DILIMLER.iter().map(|_| Kova::new()).collect();
    let (mut genel, mut gecit) = (Kova::new(), Kova::new());
    let (mut tur_sayisi, mut tur_hepsi_yok, mut tur_gecitli, mut tur_gecit_var_net_yok) = (0u64, 0u64, 0u64, 0u64);
    let mut veri_yok_gunler = Vec::new();

    for gun in gunler(bas, bit) {
        let yol = klasor.join(format!("ping_{}.csv", gun.format("%Y-%m-%d")));
        if !yol.exists() {
            veri_yok_gunler.push(gun);
            continue;
        }
        let tablo = CsvTablo::oku(&yol);
        let mut tur_ts: Option<&str> = None;
        let mut tur: Vec<(&str, Option<i64>)> = Vec::new();
        // None: son turu kapat
        for satir in tablo.satirlar.iter().map(Some).chain(std::iter::once(None)) {
            let ts = satir.and_then(|s| tablo.al(s, "zaman"));
            if ts != tur_ts && !tur.is_empty() {
                tur_sayisi += 1;
                let net: Vec<Option<i64>> = tur.iter().filter(|(r, _)| *r == ROL_HEDEF).map(|x| x.1).collect();
                let gw: Vec<Option<i64>> = tur.iter().filter(|(r, _)| *r == ROL_GECIT).map(|x| x.1).collect();
                let net_yok = !net.is_empty() && net.iter().all(Option::is_none);
                tur_hepsi_yok += u64::from(net_yok);
                if !gw.is_empty() {
                    tur_gecitli += 1;
                    tur_gecit_var_net_yok += u64::from(net_yok && gw[0].is_some());
                }
                tur.clear();
            }
            let Some(satir) = satir else { break };
            tur_ts = ts;
            let Some(saat) = ts.and_then(iso_oku).map(|z| z.yerel.hour()) else {
                continue;
            };
            let rtt = match tablo.al(satir, "rtt_ms") {
                Some(r) if !r.is_empty() => match py_int(r) {
                    Some(v) => Some(v),
                    None => continue,
                },
                _ => None,
            };
            let rol = tablo.al(satir, "rol").filter(|r| !r.is_empty()).unwrap_or(ROL_HEDEF);
            tur.push((rol, rtt));
            if rol == ROL_GECIT {
                gecit.ekle(rtt);
            } else {
                genel.ekle(rtt);
                dilimler[(saat / 3) as usize].ekle(rtt);
            }
        }
    }

    let mut olaylar = Vec::new();
    for gun in gunler(bas, bit) {
        let tablo = CsvTablo::oku(&klasor.join(format!("kesintiler_{}.csv", gun.format("%Y-%m-%d"))));
        for satir in &tablo.satirlar {
            let al = |ad| tablo.al(satir, ad);
            // `tur` sütunu eksik satırlar Python'da da hiçbir listeye girmez.
            let (Some(b), Some(e), Some(s), Some(t)) = (
                al("baslangic").and_then(iso_oku),
                al("bitis").and_then(iso_oku),
                al("sure_sn").and_then(py_int),
                al("tur"),
            ) else {
                continue;
            };
            olaylar.push(Olay { bas: b, bit: e, sure: s, tur: t.to_string(), not: al("not").unwrap_or("").to_string() });
        }
    }
    olaylar.sort_by(olay_sirasi);

    // Bilinçli fark: bit < bas olursa Python sıfıra bölmeden ya da negatif gün sayısından
    // dolayı hata verir / anlamsız yazar; burada da anlamsızdır (çağıran bas <= bit vermeli).
    let gun_sayisi = (bit - bas).num_days() + 1;
    let kapsam_sn = tur_sayisi as f64 * ARALIK_SN;
    let mut s: Vec<String> = Vec::new();
    s.push("BAĞLANTI İZLEME RAPORU".into());
    s.push("=".repeat(72));
    s.push(format!("Dönem          : {} – {} ({gun_sayisi} gün)", bas.format("%d.%m.%Y"), bit.format("%d.%m.%Y")));
    s.push(format!("Rapor tarihi   : {}", simdi.format("%d.%m.%Y %H:%M")));
    let hedefler: Vec<String> = HEDEFLER
        .iter()
        .map(|ip| {
            let ad = HEDEF_ADLARI.iter().find(|(h, _)| h == ip).map_or(*ip, |(_, a)| *a);
            format!("{ip} ({ad})")
        })
        .collect();
    s.push(format!("Yöntem         : Her ~2 saniyede {} adreslerine ICMP ping.", hedefler.join(" ve ")));
    s.push("                 Kesinti yalnızca iki adres birden yanıt vermediğinde sayılır.".into());
    s.push(format!(
        "Ölçüm kapsamı  : {} ölçüm turu ≈ {} (dönemin {} kadarı)",
        sayi(tur_sayisi),
        sure_metni(kapsam_sn),
        yuzde(Some(kapsam_sn / (gun_sayisi * 86400) as f64), 0)
    ));
    if !veri_yok_gunler.is_empty() {
        let g: Vec<String> = veri_yok_gunler.iter().map(|g| g.format("%d.%m").to_string()).collect();
        s.push(format!("Verisi olmayan : {}", g.join(", ")));
    }
    s.push(String::new());

    s.push("KESİNTİLER".into());
    s.push("-".repeat(72));
    for (tur, etiket) in [(Durum::Kesinti, "Tam kesinti"), (Durum::Gecikme, "Yüksek gecikme")] {
        let bu: Vec<&Olay> = olaylar.iter().filter(|o| o.tur == tur.metin()).collect();
        let Some(&ilk) = bu.first() else {
            s.push(format!("  {etiket:<16}: kayıt yok"));
            continue;
        };
        let toplam: i64 = bu.iter().map(|o| o.sure).sum();
        // Python max(): eşitlikte İLK en büyük
        let en = bu.iter().fold(ilk, |en, o| if o.sure > en.sure { o } else { en });
        s.push(format!("  {etiket:<16}: {} kez, toplam {}", bu.len(), sure_metni(toplam as f64)));
        s.push(format!(
            "  {:<16}: {} – {} ({})",
            "  en uzunu",
            tarih_metni(&en.bas.yerel),
            en.bit.yerel.format("%H:%M:%S"),
            sure_metni(en.sure as f64)
        ));
    }
    s.push(String::new());

    s.push("PING (saat dilimine göre, iki hedefin tüm ölçümleri)".into());
    s.push("-".repeat(72));
    s.push(format!("  {:<8}{:>10}{:>9}{:>9}{:>9}{:>9}{:>9}", "Dilim", "Ölçüm", "Medyan", "%95", ">100ms", ">200ms", "Kayıp"));
    let satirlar = DILIMLER.iter().map(|(a, b)| format!("{a:02}-{b:02}")).zip(dilimler.iter());
    for (ad, k) in satirlar.chain(std::iter::once(("Toplam".to_string(), &genel))) {
        s.push(format!(
            "  {ad:<8}{:>10}{:>9}{:>9}{:>9}{:>9}{:>9}",
            sayi(k.toplam),
            ms(k.yuzdelik(50.0)),
            ms(k.yuzdelik(95.0)),
            yuzde(k.ustu_orani(100), 1),
            yuzde(k.ustu_orani(200), 1),
            yuzde(k.kayip_orani(), 2)
        ));
    }
    s.push("  Medyan, %95 ve >100/>200 ms oranları yanıt gelen ping'ler üzerinden;".into());
    s.push("  kayıp = yanıtsız ping / tüm ping.".into());
    if tur_sayisi > 0 {
        s.push(format!(
            "  İki hedefin birden yanıt vermediği tur: {} ({})",
            sayi(tur_hepsi_yok),
            yuzde(Some(tur_hepsi_yok as f64 / tur_sayisi as f64), 2)
        ));
    }
    s.push(String::new());

    if tur_gecitli > 0 {
        s.push("YEREL AĞ KARŞILAŞTIRMASI".into());
        s.push("-".repeat(72));
        s.push(format!(
            "  Ağ geçidi (modem / telefon) ping kaybı : {}   medyan {}",
            yuzde(gecit.kayip_orani(), 2),
            ms(gecit.yuzdelik(50.0))
        ));
        s.push(format!("  İnternet hedefleri ping kaybı          : {}", yuzde(genel.kayip_orani(), 2)));
        s.push(format!(
            "  İki internet hedefi yanıtsızken ağ geçidinin yanıt verdiği tur: {}",
            sayi(tur_gecit_var_net_yok)
        ));
        if tur_gecit_var_net_yok > 0 {
            s.push("  Bu turlarda bilgisayar ile modem / telefon arasındaki bağlantı çalışıyordu;".into());
            s.push("  kayıp yerel ağın ötesinde, operatör tarafında oluştu.".into());
        }
        s.push(String::new());
    }

    let kesintiler: Vec<&Olay> = olaylar.iter().filter(|o| o.tur == Durum::Kesinti.metin()).collect();
    if !kesintiler.is_empty() {
        s.push("TAM KESİNTİ LİSTESİ".into());
        s.push("-".repeat(72));
        for o in kesintiler.iter().take(300) {
            let not = if o.not.is_empty() { String::new() } else { format!("   ({})", o.not) };
            s.push(format!(
                "  {} – {}   {:>16}{not}",
                tarih_metni(&o.bas.yerel),
                o.bit.yerel.format("%H:%M:%S"),
                sure_metni(o.sure as f64)
            ));
        }
        if kesintiler.len() > 300 {
            s.push(format!("  ... ve {} kesinti daha (kesintiler_*.csv)", kesintiler.len() - 300));
        }
        s.push(String::new());
    }
    let mut gecikmeler: Vec<&Olay> = olaylar.iter().filter(|o| o.tur == Durum::Gecikme.metin()).collect();
    gecikmeler.sort_by_key(|o| std::cmp::Reverse(o.sure)); // kararlı sıralama, Python'daki gibi
    gecikmeler.truncate(20);
    if !gecikmeler.is_empty() {
        gecikmeler.sort_by(|a, b| olay_sirasi(a, b));
        s.push("EN UZUN YÜKSEK GECİKME DÖNEMLERİ".into());
        s.push("-".repeat(72));
        for o in &gecikmeler {
            s.push(format!(
                "  {} – {}   {:>16}",
                tarih_metni(&o.bas.yerel),
                o.bit.yerel.format("%H:%M:%S"),
                sure_metni(o.sure as f64)
            ));
        }
        s.push(String::new());
    }
    s.push("Ham kayıtlar: ping_YYYY-MM-DD.csv ve kesintiler_YYYY-MM-DD.csv (KendiDPI).".into());
    s.join("\n") + "\n"
}

/// Raporu `klasor/rapor_<bas>_<bit>.txt` dosyasına yazar (UTF-8 BOM + `\r\n`, Not Defteri
/// dostu). `(yol, metin)` döner. Python `now()` kullanır; burada saat dışarıdan verilir.
pub fn rapor_yaz(klasor: impl AsRef<Path>, bas: NaiveDate, bit: NaiveDate, simdi: NaiveDateTime) -> io::Result<(PathBuf, String)> {
    let klasor = klasor.as_ref();
    let metin = rapor_metni(klasor, bas, bit, simdi);
    fs::create_dir_all(klasor)?;
    let yol = klasor.join(format!("rapor_{}_{}.txt", bas.format("%Y-%m-%d"), bit.format("%Y-%m-%d")));
    let veri = format!("\u{feff}{}", metin.replace('\n', "\r\n"));
    fs::write(&yol, veri)?;
    Ok((yol, metin))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bekleyen_satirlar_sinirlanir() {
        let d = std::env::temp_dir().join(format!("kd_izl_sinir_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let yol = d.join("ping_2026-12-10.csv");
        fs::create_dir_all(&yol).unwrap(); // aynı adda klasör: dosya açılamaz
        let mut izl = Izleyici::new(&d);
        let satirlar: Vec<Vec<String>> = (0..BEKLEYEN_UST_SINIR + 5).map(|i| vec![i.to_string()]).collect();
        izl.yaz(yol.clone(), &PING_BASLIK, satirlar);
        assert_eq!(izl.bekleyen_satir(), BEKLEYEN_UST_SINIR);
        assert_eq!(izl.bekleyen[0].satirlar[0], ["5"]); // en eskiler atılır
        fs::remove_dir(&yol).unwrap();
        izl.bekleyenleri_yaz();
        assert_eq!(izl.bekleyen_satir(), 0);
        let metin = fs::read_to_string(&yol).unwrap();
        assert!(metin.starts_with("\u{feff}zaman,hedef,rtt_ms,durum,rol\r\n5\r\n6\r\n"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn csv_okuma_yazma() {
        let mut s = String::new();
        csv_satir(&mut s, &["a", "b,c", "d\"e", "f\ng", "h\r", ""]);
        assert_eq!(s, "a,\"b,c\",\"d\"\"e\",\"f\ng\",\"h\r\",\r\n");
        let k = csv_kayitlari(&(s.clone() + "\r\n" + "x,\"y\"z,\"q"));
        assert_eq!(k[0], ["a", "b,c", "d\"e", "f\ng", "h\r", ""]);
        assert!(k[1].is_empty());
        assert_eq!(k[2], ["x", "yz", "q"]);
    }

    #[test]
    fn iso_ve_int() {
        let z = iso_oku("2026-12-09T05:00:06Z").unwrap();
        assert_eq!((z.yerel.hour(), z.fark), (5, Some(0)));
        assert_eq!(iso_oku("2026-12-09T13:00:00+0300").unwrap().fark, Some(3 * 3600));
        assert_eq!(iso_oku("2026-12-09T18:00:00-05:30").unwrap().fark, Some(-(5 * 3600 + 1800)));
        assert_eq!(iso_oku("2026-12-09").unwrap().yerel.hour(), 0);
        assert!(iso_oku("2026-12-09T25:00:00").is_none());
        assert!(iso_oku("bozuk").is_none());
        assert_eq!(py_int(" +1_000 "), Some(1000));
        assert_eq!(py_int("1__0"), None);
        assert_eq!(py_int("-5"), Some(-5));
    }
}
