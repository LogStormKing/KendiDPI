//! Güncelleyici: denetle, indir, doğrula, değiştir. Kararlar `core::update`'te, imza
//! `core::imza`'dadır.
//!
//! 1. [`denetle`]: GitHub'daki son sürüme bakar.
//! 2. [`indir`]: exe'yi program klasöründeki `guncelleme\`'ye indirir (`%TEMP%` değil: oraya her
//!    program yazabilir). SHA-256 ve Ed25519 imzası tutmazsa siler.
//! 3. [`degistiriciyi_baslat`]: çalışan exe'nin kopyasını `--guncelle-uygula` ile başlatır.
//!    Kopya eski sürecin kapanmasını bekler, indirileni YENİDEN doğrular, değiştirir ve yeni
//!    sürümü aynı seçeneklerle açar. Yeni sürüm açılır açılmaz çökerse eskisini geri koyar.

use kendidpi_core::imza;
use kendidpi_core::update::{self, Surum};
use serde_json::Value;
use std::fs;
use std::io::{self, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

pub const UYGULA_BAYRAGI: &str = "--guncelle-uygula";
const UST_SINIR: u64 = 150 << 20;
const DETACHED: u32 = 0x8 | 0x200;

fn hata(m: impl Into<String>) -> io::Error {
    io::Error::other(m.into())
}

fn getir(url: &str, zaman_asimi: u64) -> io::Result<ureq::Response> {
    let tls = Arc::new(native_tls::TlsConnector::new().map_err(io::Error::other)?);
    let r = ureq::AgentBuilder::new()
        .tls_connector(tls)
        .https_only(true)
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(zaman_asimi))
        .build()
        .get(url)
        .set("User-Agent", "KendiDPI-guncelleyici")
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| hata(e.to_string()))?;
    if !github_mi(r.get_url()) {
        return Err(hata("Dosya beklenmeyen bir adresten geldi"));
    }
    Ok(r)
}

/// Yönlendirmeden sonra varılan adres HTTPS ve GitHub'a ait mi?
fn github_mi(url: &str) -> bool {
    let Some(kalan) = url.strip_prefix("https://") else { return false };
    let host = kalan.split(['/', '?', '#']).next().unwrap_or("").to_ascii_lowercase();
    host == "github.com" || host.ends_with(".github.com") || host.ends_with(".githubusercontent.com")
}

fn metin(url: &str, sinir: u64) -> io::Result<String> {
    let mut s = String::new();
    getir(url, 15)?.into_reader().take(sinir).read_to_string(&mut s)?;
    Ok(s)
}

/// Son sürüm; uygun dosya yoksa `None`.
pub fn denetle() -> io::Result<Option<Surum>> {
    let v: Value = serde_json::from_str(&metin(update::API_URL, 2 << 20)?).map_err(io::Error::other)?;
    Ok(update::parse_release(&v))
}

/// Uygulama içinden kurulabilir mi? Değilse kullanıcıya gösterilecek neden.
pub fn kurulabilir(s: &Surum) -> Result<(), &'static str> {
    if imza::gomulu_anahtar().is_none() {
        return Err("bu derlemede güncelleme anahtarı yok");
    }
    if s.imza_url.is_none() {
        return Err("bu sürüm imzalanmamış");
    }
    Ok(())
}

/// Doğrulanmış indirme.
#[derive(Debug, Clone)]
pub struct Indirilen {
    pub yol: PathBuf,
    pub surum: String,
    pub imza: String,
}

pub fn calisma_klasoru(program: &Path) -> PathBuf {
    program.join("guncelleme")
}

fn dogrula(veri: &[u8], surum: &str, imza_metni: &str) -> io::Result<()> {
    let k = imza::gomulu_anahtar().ok_or_else(|| hata("Güncelleme anahtarı yok"))?;
    dogrula_anahtarla(&k, veri, surum, imza_metni)
}

fn dogrula_anahtarla(k: &imza::VerifyingKey, veri: &[u8], surum: &str, imza_metni: &str) -> io::Result<()> {
    if !veri.starts_with(b"MZ") {
        return Err(hata("İndirilen dosya bir Windows programı değil"));
    }
    if !imza::dogrula(k, surum, &imza::sha256(veri), imza_metni) {
        return Err(hata("İmza doğrulanamadı: dosya bu projenin yayınladığı dosya değil. Güncelleme yapılmadı."));
    }
    Ok(())
}

/// Sürümü indirir ve doğrular. `ilerleme(inen, toplam)`; `iptal()` true dönerse vazgeçer.
pub fn indir(s: &Surum, program: &Path, ilerleme: impl Fn(u64, u64), iptal: impl Fn() -> bool) -> io::Result<Indirilen> {
    kurulabilir(s).map_err(|m| hata(format!("Kurulamaz: {m}")))?;
    let imza_metni = metin(s.imza_url.as_deref().unwrap_or(""), 4096)?.trim().to_string();
    let beklenen = match (&s.sha256, &s.sums_url) {
        (Some(h), _) => h.clone(),
        (None, Some(u)) => update::parse_sums(&metin(u, 64 << 10)?, update::ASSET)
            .ok_or_else(|| hata("Sürümün SHA-256 özeti bulunamadı"))?,
        _ => return Err(hata("Sürümün SHA-256 özeti yok")),
    };
    let r = getir(&s.url, 30)?;
    let toplam = r.header("Content-Length").and_then(|v| v.parse().ok()).unwrap_or(s.size);
    if toplam > UST_SINIR {
        return Err(hata("Dosya beklenenden büyük"));
    }
    let mut veri = Vec::with_capacity(toplam as usize);
    let mut oku = r.into_reader().take(UST_SINIR + 1);
    let mut buf = vec![0u8; 256 << 10];
    loop {
        if iptal() {
            return Err(hata("İptal edildi"));
        }
        let n = oku.read(&mut buf)?;
        if n == 0 {
            break;
        }
        veri.extend_from_slice(&buf[..n]);
        ilerleme(veri.len() as u64, toplam);
    }
    if veri.len() as u64 > UST_SINIR {
        return Err(hata("Dosya beklenenden büyük"));
    }
    let gelen = imza::sha256(&veri);
    if gelen != beklenen {
        return Err(hata(format!("SHA-256 eşleşmedi (beklenen {}…, gelen {}…). İndirme bozuk.", &beklenen[..12], &gelen[..12])));
    }
    dogrula(&veri, &s.version, &imza_metni)?;
    let klasor = calisma_klasoru(program);
    fs::create_dir_all(&klasor)?;
    let yol = klasor.join(format!("KendiDPI-{}.exe", s.version));
    fs::write(&yol, &veri)?;
    Ok(Indirilen { yol, surum: s.version.clone(), imza: imza_metni })
}

/// Değiştirici kopyayı başlatır. Dönünce program kapanmalı. `secenekler`: yeni sürümün
/// açılacağı komut satırı (kullanıcının `--ttl` gibi seçenekleri kaybolmasın).
pub fn degistiriciyi_baslat(i: &Indirilen, secenekler: &[String]) -> io::Result<()> {
    let ben = std::env::current_exe()?;
    let klasor = calisma_klasoru(ben.parent().ok_or_else(|| hata("Program klasörü bulunamadı"))?);
    fs::create_dir_all(&klasor)?;
    let kopya = klasor.join(format!("KendiDPI-degistirici-{}.exe", std::process::id()));
    fs::copy(&ben, &kopya)?;
    Command::new(&kopya)
        .arg(UYGULA_BAYRAGI)
        .arg(std::process::id().to_string())
        .arg(&i.yol)
        .arg(&ben)
        .arg(&i.surum)
        .arg(&i.imza)
        .args(secenekler)
        .current_dir(&klasor)
        .creation_flags(DETACHED)
        .spawn()?;
    Ok(())
}

/// `pid` kapanana kadar bekler; kapandıysa ya da zaten yoksa `true`.
fn kapanmasini_bekle(pid: u32, ms: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    // SAFETY: tanıtıcı kontrol edilir ve kapatılır.
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return true;
        }
        let r = WaitForSingleObject(h, ms);
        CloseHandle(h);
        r == 0
    }
}

fn ek(p: &Path, son: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(son);
    PathBuf::from(s)
}

/// Antivirüs dosyayı kısa süre kilitleyebilir: birkaç kez dener.
fn inatla<T>(deneme: u32, ara: Duration, mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut i = 0;
    loop {
        match f() {
            Err(_) if i + 1 < deneme => sleep(ara),
            r => return r,
        }
        i += 1;
    }
}

/// `hedef`i `veri` ile değiştirir, eskisini `hedef.old` olarak saklar. Bir adım olmazsa hedef
/// eski haliyle kalır.
fn dosyayi_degistir(hedef: &Path, veri: &[u8], deneme: u32, ara: Duration) -> io::Result<()> {
    let (eski, yeni) = (ek(hedef, ".old"), ek(hedef, ".new"));
    fs::write(&yeni, veri)?;
    let r = inatla(deneme, ara, || fs::rename(hedef, &eski)).and_then(|()| {
        inatla(deneme, ara, || fs::rename(&yeni, hedef)).inspect_err(|_| {
            let _ = inatla(deneme, ara, || fs::rename(&eski, hedef));
        })
    });
    if r.is_err() {
        let _ = fs::remove_file(&yeni);
    }
    r
}

/// Bozuk çıkan yeni sürümü `hedef.bozuk` yapıp `hedef.old`'u geri koyar. Yedek yoksa ya da bir
/// adım olmazsa `hedef` olduğu gibi kalır: klasör hiçbir durumda exe'siz kalmamalı.
fn geri_don(hedef: &Path, deneme: u32, ara: Duration) -> io::Result<()> {
    let (eski, bozuk) = (ek(hedef, ".old"), ek(hedef, ".bozuk"));
    if !eski.exists() {
        return Err(hata("önceki sürümün yedeği yok"));
    }
    inatla(deneme, ara, || {
        let _ = fs::remove_file(&bozuk);
        fs::rename(hedef, &bozuk)
    })?;
    inatla(deneme, ara, || fs::rename(&eski, hedef)).inspect_err(|_| {
        let _ = inatla(deneme, ara, || fs::rename(&bozuk, hedef));
    })
}

/// `hedef`i `veri` ile değiştirip açar, `izleme` süresince bekler. Yeni sürüm açılamaz ya da
/// hemen çökerse eskisine döner. Değişse de değişmese de program yeniden açılır.
fn degistir_ve_ac(
    hedef: &Path,
    veri: io::Result<Vec<u8>>,
    mut ac: impl FnMut() -> io::Result<Child>,
    yaz: &dyn Fn(&str),
    (deneme, ara, izleme): (u32, Duration, Duration),
) -> u8 {
    if let Err(e) = veri.and_then(|v| dosyayi_degistir(hedef, &v, deneme, ara)) {
        yaz(&format!("HATA, eski sürüm açılıyor: {e}"));
        if let Err(e) = ac() {
            yaz(&format!("açılamadı: {e}"));
        }
        return 1;
    }
    yaz("değiştirildi");
    let neden = match inatla(deneme, ara, &mut ac) {
        Err(e) => format!("yeni sürüm açılamadı ({e})"),
        Ok(mut p) => {
            let son = Instant::now() + izleme;
            loop {
                match p.try_wait() {
                    Ok(Some(kod)) if !kod.success() => break format!("yeni sürüm açılır açılmaz kapandı ({kod})"),
                    Ok(None) if Instant::now() < son => sleep(Duration::from_millis(100)),
                    _ => {
                        // Yeni sürüm ayakta (ya da kullanıcı kapattı): yedeğe gerek kalmadı
                        let _ = fs::remove_file(ek(hedef, ".old"));
                        return 0;
                    }
                }
            }
        }
    };
    yaz(&format!("{neden}, eskisine dönülüyor"));
    if let Err(e) = geri_don(hedef, deneme, ara) {
        yaz(&format!("geri dönülemedi: {e}"));
    }
    if let Err(e) = ac() {
        yaz(&format!("açılamadı: {e}"));
    }
    1
}

/// Değiştirici kopyanın girişi: `<pid> <yeni_exe> <hedef_exe> <sürüm> <imza> [seçenekler…]`.
///
/// Yönetici olarak çalıştığı için komut satırına güvenmez: yalnız kendisinin bulunduğu
/// `<program>\guncelleme\` klasörünün üstündeki exe'yi, yalnız imzalı ve daha yeni bir sürümle
/// değiştirir; başka bir yolu ne değiştirir ne çalıştırır.
pub fn uygula_main(argv: &[String]) -> u8 {
    let [pid, yeni, hedef, surum, imza_metni, secenekler @ ..] = argv else { return 2 };
    let Ok(pid) = pid.parse::<u32>() else { return 2 };
    let hedef = PathBuf::from(hedef);
    let ben = std::env::current_exe().unwrap_or_default();
    let Some(klasor) = ben.parent().and_then(Path::parent) else { return 2 };
    if hedef.parent() != Some(klasor) || ben.parent() != Some(calisma_klasoru(klasor).as_path()) {
        return 2;
    }
    let yaz = |m: &str| {
        let yol = calisma_klasoru(klasor).join("guncelleme.log");
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(yol) {
            let _ = writeln!(f, "{} {m}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"));
        }
    };
    yaz(&format!("başladı: v{surum} -> {}", hedef.display()));
    if !kapanmasini_bekle(pid, 60_000) {
        yaz("eski süreç 60 sn'de kapanmadı, vazgeçildi");
        return 1;
    }
    let veri = if update::is_newer(surum, env!("CARGO_PKG_VERSION")) {
        fs::read(yeni).and_then(|v| dogrula(&v, surum, imza_metni).map(|()| v))
    } else {
        Err(hata(format!("v{surum}, çalışan sürümden (v{}) yeni değil", env!("CARGO_PKG_VERSION"))))
    };
    let ac = || Command::new(&hedef).args(secenekler).current_dir(klasor).creation_flags(DETACHED).spawn();
    degistir_ve_ac(&hedef, veri, ac, &yaz, (20, Duration::from_millis(500), Duration::from_secs(10)))
}

/// Önceki güncellemeden kalanları siler (açılışta çağrılır). Değiştirici hâlâ çalışıyorsa (yeni
/// sürümün ayakta kalmasını bekliyordur) yedeğe dokunmaz: çökersek ona dönecek.
pub fn temizle(program: &Path) {
    let mut suruyor = false;
    // v1.3'ün kullandığı geçici klasör de dahil
    for k in [calisma_klasoru(program), std::env::temp_dir().join("kendidpi_guncelleme")] {
        for g in fs::read_dir(k).into_iter().flatten().flatten() {
            let ad = g.file_name().to_string_lossy().to_lowercase();
            if ad.starts_with("kendidpi-") && ad.ends_with(".exe") && fs::remove_file(g.path()).is_err() {
                suruyor |= ad.starts_with("kendidpi-degistirici-");
            }
        }
    }
    if !suruyor {
        for a in ["KendiDPI.exe.old", "KendiDPI.exe.new", "KendiDPI.exe.bozuk"] {
            let _ = fs::remove_file(program.join(a));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yalniz_github() {
        assert!(github_mi("https://github.com/x"));
        assert!(github_mi("https://release-assets.githubusercontent.com/a?b=c"));
        for k in ["http://github.com/x", "https://github.com.kotu.net/x", "https://kotu.net/github.com", "https://xgithub.com/"] {
            assert!(!github_mi(k), "{k}");
        }
    }

    #[test]
    fn degistirme_ve_geri_alma() {
        let d = tempfile::tempdir().unwrap();
        let h = d.path().join("KendiDPI.exe");
        fs::write(&h, "eski").unwrap();
        fs::write(ek(&h, ".old"), "daha eski").unwrap();
        dosyayi_degistir(&h, b"yeni", 2, Duration::ZERO).unwrap();
        assert_eq!((fs::read(&h).unwrap(), fs::read(ek(&h, ".old")).unwrap()), (b"yeni".to_vec(), b"eski".to_vec()));
        // Hedef kilitliyken (paylaşım izni olmadan açık) hiçbir şey değişmemeli
        use std::os::windows::fs::OpenOptionsExt;
        let kilit = fs::OpenOptions::new().read(true).share_mode(0).open(&h).unwrap();
        assert!(dosyayi_degistir(&h, b"daha yeni", 2, Duration::ZERO).is_err());
        drop(kilit);
        assert_eq!(fs::read(&h).unwrap(), b"yeni");
        assert!(!ek(&h, ".new").exists());
    }

    /// Yeni sürüm çökerse, açılamazsa ya da ayakta kalırsa diskte ne kalır?
    #[test]
    fn cokerse_eskisine_doner() {
        let cmd = |kod: u32| crate::system::sistem_komutu("cmd.exe").args(["/c", &format!("exit {kod}")]).spawn();
        let sure = (2, Duration::ZERO, Duration::from_secs(20));
        for (durum, kalan, yedek) in [("çöker", "eski", false), ("açılamaz", "eski", false), ("sağlam", "yeni", false), ("bozuk indirme", "eski", false)] {
            let d = tempfile::tempdir().unwrap();
            let h = d.path().join("KendiDPI.exe");
            fs::write(&h, "eski").unwrap();
            let veri = if durum == "bozuk indirme" { Err(hata("imza")) } else { Ok(b"yeni".to_vec()) };
            let mut acilan = Vec::new();
            let ac = || {
                let icerik = fs::read_to_string(&h).unwrap();
                acilan.push(icerik.clone());
                match (icerik.as_str(), durum) {
                    ("yeni", "çöker") => cmd(3),
                    ("yeni", "açılamaz") => Err(hata("engellendi")),
                    _ => cmd(0),
                }
            };
            degistir_ve_ac(&h, veri, ac, &|_| {}, sure);
            assert_eq!(fs::read_to_string(&h).unwrap(), kalan, "{durum}");
            assert_eq!(acilan.last().unwrap(), kalan, "{durum}: son açılan sürüm");
            assert_eq!(ek(&h, ".old").exists(), yedek, "{durum}");
        }
    }

    /// Yeni sürüm açılışta temizlik yapar; değiştirici onu hâlâ izliyorsa yedek kalmalı.
    #[test]
    fn izlenirken_yedek_silinmez() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = tempfile::tempdir().unwrap();
        let (h, g) = (d.path().join("KendiDPI.exe"), d.path().join("guncelleme"));
        fs::create_dir(&g).unwrap();
        fs::write(&h, "yeni").unwrap();
        fs::write(ek(&h, ".old"), "eski").unwrap();
        let degistirici = g.join("KendiDPI-degistirici-1.exe");
        fs::write(&degistirici, "x").unwrap();
        let calisiyor = fs::OpenOptions::new().read(true).share_mode(1).open(&degistirici).unwrap();
        temizle(d.path());
        assert!(ek(&h, ".old").exists(), "değiştirici çalışırken yedek silinmemeli");
        geri_don(&h, 1, Duration::ZERO).unwrap();
        assert_eq!(fs::read_to_string(&h).unwrap(), "eski");
        assert!(geri_don(&h, 1, Duration::ZERO).is_err());
        assert_eq!(fs::read_to_string(&h).unwrap(), "eski", "yedek yokken exe yerinden oynamaz");
        drop(calisiyor);
        temizle(d.path());
        assert!(!degistirici.exists() && !ek(&h, ".bozuk").exists());
    }

    /// Yönetici olarak çalışan değiştirici, komut satırında verilen başka bir programı açmamalı.
    #[test]
    fn baska_yol_calistirilmaz() {
        let d = tempfile::tempdir().unwrap();
        let iz = d.path().join("iz.txt");
        let cmd = crate::system::system32().join("cmd.exe").display().to_string();
        let a: Vec<String> = ["0", "", &cmd, "9.9.9", "", "/c", &format!("echo x>{}", iz.display())].map(String::from).into();
        assert_eq!(uygula_main(&a), 2);
        sleep(Duration::from_millis(400));
        assert!(!iz.exists());
    }

    #[test]
    fn sahte_exe_reddedilir() {
        let k = imza::SigningKey::from_bytes(&[3; 32]);
        let (exe, sahte) = (b"MZ gercek".as_slice(), b"MZ sahte".as_slice());
        let i = imza::imzala(&k, "2.1.0", &imza::sha256(exe));
        let v = k.verifying_key();
        assert!(dogrula_anahtarla(&v, exe, "2.1.0", &i).is_ok());
        assert!(dogrula_anahtarla(&v, sahte, "2.1.0", &i).is_err());
        assert!(dogrula_anahtarla(&v, exe, "2.2.0", &i).is_err(), "eski exe yeni sürüm diye sunulamaz");
        assert!(dogrula_anahtarla(&v, b"PK zip", "2.1.0", &imza::imzala(&k, "2.1.0", &imza::sha256(b"PK zip"))).is_err());
        assert_eq!(uygula_main(&["x".into()]), 2);
    }

    #[test]
    fn temizlik() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join("guncelleme")).unwrap();
        for a in ["KendiDPI.exe", "KendiDPI.exe.old", "guncelleme/KendiDPI-2.1.0.exe", "guncelleme/guncelleme.log", "domains.txt"] {
            fs::write(d.path().join(a), "x").unwrap();
        }
        temizle(d.path());
        for (a, kalir) in [("KendiDPI.exe", true), ("domains.txt", true), ("guncelleme/guncelleme.log", true), ("KendiDPI.exe.old", false), ("guncelleme/KendiDPI-2.1.0.exe", false)] {
            assert_eq!(d.path().join(a).exists(), kalir, "{a}");
        }
    }
}
