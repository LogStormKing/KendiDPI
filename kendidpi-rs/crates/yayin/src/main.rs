//! Derleme, imzalama ve yayınlama aracı.
//!
//! ```text
//! cargo run -p kendidpi-yayin -- anahtar-uret            güncelleme imza anahtarı (bir kez)
//! cargo run -p kendidpi-yayin -- derle                   testler + KendiDPI.exe + Ayarlayici.exe
//! cargo run -p kendidpi-yayin -- yayinla --notlar-dosya notlar.md            yalnız denetler
//! cargo run -p kendidpi-yayin -- yayinla --notlar-dosya notlar.md --yayinla  GitHub'da yayınlar
//! ```
//!
//! `--on-surum` eklenirse ön sürüm olur: sayfadan indirilir ama kurulu programlara güncelleme diye gösterilmez.
//! Denendikten sonra `gh release edit v<sürüm> --prerelease=false --latest` ile herkese açılır.

use kendidpi_core::imza::{self, SigningKey};
use kendidpi_core::update::{is_newer, parse_version, IMZA, REPO, SUMS};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const VERSION: &str = env!("CARGO_PKG_VERSION");
type Sonuc<T> = Result<T, String>;

struct Yollar {
    /// Depo kökü
    kok: PathBuf,
    /// kendidpi-rs/
    rs: PathBuf,
}

impl Yollar {
    fn bul() -> Self {
        let rs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let rs = rs.components().fold(PathBuf::new(), |mut p, c| {
            if c == std::path::Component::ParentDir { p.pop(); } else { p.push(c); }
            p
        });
        Yollar { kok: rs.parent().unwrap_or(&rs).to_path_buf(), rs }
    }
    fn program(&self) -> PathBuf {
        self.kok.join("KendiDPI/KendiDPI.exe")
    }
    fn ayarlayici(&self) -> PathBuf {
        self.kok.join("Ayarlayici.exe")
    }
    fn kayit(&self) -> PathBuf {
        self.rs.join("target/derleme.txt")
    }
    fn acik_anahtar(&self) -> PathBuf {
        self.rs.join("guncelleme_anahtari.pub")
    }
}

/// Gizli anahtar deponun dışında durur: yanlışlıkla GitHub'a gitmesin.
fn gizli_anahtar_yolu() -> Sonuc<PathBuf> {
    if let Ok(p) = std::env::var("KENDIDPI_IMZA_ANAHTARI") {
        return Ok(p.into());
    }
    let ev = std::env::var("USERPROFILE").map_err(|_| "USERPROFILE tanımlı değil")?;
    Ok(Path::new(&ev).join(".kendidpi").join("guncelleme_anahtari.gizli"))
}

fn gizli_anahtar() -> Sonuc<Option<SigningKey>> {
    let p = gizli_anahtar_yolu()?;
    let Ok(s) = fs::read_to_string(&p) else { return Ok(None) };
    let b = imza::hex_coz::<32>(&s).ok_or_else(|| format!("{} okunamadı (64 haneli hex olmalı)", p.display()))?;
    Ok(Some(SigningKey::from_bytes(&b)))
}

fn komut(dizin: &Path, ad: &str, args: &[&str]) -> Sonuc<String> {
    let o = Command::new(ad).args(args).current_dir(dizin).output().map_err(|e| format!("{ad} çalıştırılamadı: {e}"))?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
    } else {
        Err(format!("{ad} {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()))
    }
}

fn cargo(y: &Yollar, args: &[&str], ortam: &[(&str, &Path)]) -> Sonuc<()> {
    println!("> cargo {}", args.join(" "));
    let mut c = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.args(args).current_dir(&y.rs);
    for (k, v) in ortam {
        c.env(k, v);
    }
    match c.status() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("cargo {} başarısız ({s})", args.join(" "))),
        Err(e) => Err(format!("cargo çalıştırılamadı: {e}")),
    }
}

fn anahtar_uret(y: &Yollar) -> Sonuc<()> {
    let p = gizli_anahtar_yolu()?;
    if p.exists() {
        return Err(format!("{} zaten var. Üzerine yazılmaz: eski anahtar kaybolursa kurulu programlar yeni sürümleri kabul etmez.", p.display()));
    }
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    let k = SigningKey::from_bytes(&b);
    fs::create_dir_all(p.parent().ok_or("yol yok")?).map_err(|e| e.to_string())?;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&p).map_err(|e| e.to_string())?;
    f.write_all(imza::hex(&b).as_bytes()).map_err(|e| e.to_string())?;
    let acik = y.acik_anahtar();
    let eski = fs::read_to_string(&acik).unwrap_or_default();
    let yorum: String = eski.lines().filter(|l| l.starts_with('#')).map(|l| format!("{l}\n")).collect();
    fs::write(&acik, format!("{yorum}{}\n", imza::hex(k.verifying_key().as_bytes()))).map_err(|e| e.to_string())?;
    println!("Gizli anahtar: {}\n  Kimseyle paylaşma ve yedeğini al (ör. USB bellek). Kaybolursa kurulu programlar bir daha\n  kendiliğinden güncellenemez.\nAçık anahtar:  {}\n  Bunu commit'le, sonra yeniden derle.", p.display(), acik.display());
    Ok(())
}

/// Derlemenin hangi kaynaktan çıktığı: commit (ağaç kirliyse sonunda `+`) ve exe özetleri.
fn kaynak_kimligi(y: &Yollar) -> String {
    let c = komut(&y.kok, "git", &["rev-parse", "HEAD"]).unwrap_or_else(|_| "?".into());
    let kirli = komut(&y.kok, "git", &["status", "--porcelain", "--", "kendidpi-rs", "KendiDPI"]).map_or(true, |s| !s.is_empty());
    format!("{c}{}", if kirli { "+" } else { "" })
}

fn kopyala(a: &Path, b: &Path) -> Sonuc<()> {
    fs::copy(a, b).map(|_| ()).map_err(|e| format!("{} yazılamadı (program açık mı?): {e}", b.display()))
}

fn derle(y: &Yollar, testsiz: bool) -> Sonuc<()> {
    let kimlik = kaynak_kimligi(y);
    if !testsiz {
        cargo(y, &["test", "--workspace", "--quiet"], &[])?;
    }
    let cikti = y.rs.join("target/release");
    cargo(y, &["build", "--release", "-p", "kendidpi-app"], &[])?;
    let program = cikti.join("KendiDPI.exe");
    cargo(y, &["build", "--release", "-p", "kendidpi-setup"], &[("KENDIDPI_EXE", &program)])?;
    kopyala(&program, &y.program())?;
    kopyala(&cikti.join("Ayarlayici.exe"), &y.ayarlayici())?;
    let sha = |p: &Path| imza::sha256_dosya(p).map_err(|e| format!("{}: {e}", p.display()));
    let (a, b) = (sha(&y.program())?, sha(&y.ayarlayici())?);
    fs::write(y.kayit(), format!("{kimlik}\n{a}\n{b}\n")).map_err(|e| e.to_string())?;
    let imza_yolu = y.kok.join("KendiDPI").join(IMZA);
    match gizli_anahtar()? {
        Some(k) => {
            fs::write(&imza_yolu, imza::imzala(&k, VERSION, &a)).map_err(|e| e.to_string())?;
            println!("İmzalandı:  {}", imza_yolu.display());
        }
        None => {
            let _ = fs::remove_file(&imza_yolu); // eski derlemenin imzası kalmasın
            println!("İmza yok:   önce anahtar-uret (kurulu programlar imzasız sürümü kurmaz, yalnız haber verir)");
        }
    }
    for p in [y.program(), y.ayarlayici()] {
        let mb = fs::metadata(&p).map_or(0.0, |m| m.len() as f64 / 1048576.0);
        println!("Hazır:      {}  ({mb:.1} MB)", p.display());
    }
    Ok(())
}

fn icinde(buyuk: &[u8], kucuk: &[u8]) -> bool {
    let bas = &kucuk[..kucuk.len().min(4096)];
    !kucuk.is_empty() && buyuk.windows(bas.len()).enumerate().any(|(i, w)| w[0] == bas[0] && w == bas && buyuk[i..].starts_with(kucuk))
}

struct Denetim {
    sorunlar: Vec<String>,
    /// SHA256SUMS.txt içeriği
    ozetler: String,
    head: String,
}

fn denetle(y: &Yollar) -> Sonuc<Denetim> {
    let mut s = Vec::new();
    let head = komut(&y.kok, "git", &["rev-parse", "HEAD"])?;
    let (program, ayarlayici) = (fs::read(y.program()).unwrap_or_default(), fs::read(y.ayarlayici()).unwrap_or_default());
    let (a, b) = (imza::sha256(&program), imza::sha256(&ayarlayici));
    let kayit = fs::read_to_string(y.kayit()).unwrap_or_default();
    let k: Vec<&str> = kayit.lines().collect();
    if k.len() != 3 || k[1] != a || k[2] != b {
        s.push("exe'ler bu bilgisayardaki son \"derle\" çıktısı değil: yeniden derle".into());
    } else if k[0] != head {
        s.push(format!("exe'ler başka bir kaynaktan derlenmiş ({}): HEAD temizken yeniden derle", k[0]));
    }
    if !icinde(&ayarlayici, &program) {
        s.push("Ayarlayici.exe içindeki KendiDPI.exe güncel değil: yeniden derle".into());
    }
    let imza_metni = fs::read_to_string(y.kok.join("KendiDPI").join(IMZA)).unwrap_or_default();
    match fs::read_to_string(y.acik_anahtar()).ok().and_then(|m| imza::anahtar_oku(&m)) {
        None => s.push("imza anahtarı yok: önce anahtar-uret".into()),
        Some(k) if !imza::dogrula(&k, VERSION, &a, &imza_metni) => s.push(format!("{IMZA} yok ya da bu exe'nin değil: yeniden derle")),
        Some(_) => {}
    }
    match komut(&y.kok, "gh", &["release", "view", "-R", REPO, "--json", "tagName", "-q", ".tagName"]) {
        Ok(son) if !is_newer(VERSION, &son) => s.push(format!("v{VERSION}, GitHub'daki son sürümden ({son}) yeni değil: Cargo.toml'da version'ı artır")),
        Ok(son) => println!("GitHub'daki son sürüm: {son}"),
        Err(e) => s.push(format!("GitHub'daki son sürüm okunamadı: {e}")),
    }
    if !komut(&y.kok, "git", &["status", "--porcelain", "--untracked-files=no"])?.is_empty() {
        s.push("çalışma ağacında commit'lenmemiş değişiklik var".into());
    }
    if komut(&y.kok, "git", &["branch", "-r", "--contains", &head]).unwrap_or_default().is_empty() {
        s.push("HEAD GitHub'a gönderilmemiş (git push)".into());
    }
    Ok(Denetim { sorunlar: s, ozetler: format!("{a}  KendiDPI.exe\n{b}  Ayarlayici.exe\n"), head })
}

/// `--ad değer` seçeneği. Değer unutulmuşsa sonraki seçenek değer sanılmaz: `--notlar --yayinla`
/// notsuz bir sürüm yayınlardı.
fn deger(args: &[String], ad: &str) -> Result<Option<String>, String> {
    let Some(i) = args.iter().position(|a| a == ad) else { return Ok(None) };
    match args.get(i + 1) {
        Some(d) if !d.starts_with("--") => Ok(Some(d.clone())),
        _ => Err(format!("{ad} için değer verilmedi")),
    }
}

fn yayinla(y: &Yollar, args: &[String]) -> Sonuc<()> {
    let notlar = match (deger(args, "--notlar")?, deger(args, "--notlar-dosya")?) {
        (Some(n), None) => n,
        (None, Some(d)) => fs::read_to_string(&d).map_err(|e| format!("{d}: {e}"))?,
        _ => return Err("--notlar \"metin\" ya da --notlar-dosya <dosya> gerekir".into()),
    };
    let d = denetle(y)?;
    println!("Sürüm:  v{VERSION}\nCommit: {}\n{}", d.head, d.ozetler);
    if !d.sorunlar.is_empty() {
        return Err(format!("Yayınlanamaz:\n  - {}", d.sorunlar.join("\n  - ")));
    }
    if !args.iter().any(|a| a == "--yayinla") {
        println!("Denetimler tamam. Yayınlamak için aynı komutu --yayinla ile çalıştır.");
        return Ok(());
    }
    let hedef = y.rs.join("target");
    let (ozet, not) = (hedef.join(SUMS), hedef.join("notlar.md"));
    fs::write(&ozet, &d.ozetler).and_then(|()| fs::write(&not, notlar)).map_err(|e| e.to_string())?;
    let m = |p: PathBuf| p.display().to_string();
    let (tag, baslik) = (format!("v{VERSION}"), format!("Kendi DPI v{VERSION}"));
    let (not, exe, ayar, ozet, imza) =
        (m(not), m(y.program()), m(y.ayarlayici()), m(ozet), m(y.kok.join("KendiDPI").join(IMZA)));
    let mut a = vec!["release", "create", &tag, "-R", REPO, "--target", &d.head, "--title", &baslik, "--notes-file", &not];
    if args.iter().any(|a| a == "--on-surum") {
        a.push("--prerelease");
    }
    a.extend([&exe[..], &ayar, &ozet, &imza]);
    let out = komut(&y.kok, "gh", &a)?;
    println!("Yayınlandı: {out}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let y = Yollar::bul();
    debug_assert_eq!(parse_version(VERSION).len(), 3);
    let r = match args.first().map(String::as_str) {
        Some("anahtar-uret") => anahtar_uret(&y),
        Some("derle") => derle(&y, args.iter().any(|a| a == "--testsiz")),
        Some("yayinla") => yayinla(&y, &args[1..]),
        _ => Err("Kullanım: anahtar-uret | derle [--testsiz] | yayinla --notlar <metin> | --notlar-dosya <dosya> [--on-surum] [--yayinla]".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr(), "[HATA] {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unutulan_deger_yayinlamaz() {
        let a = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(deger(&a(&["--notlar", "düzeltmeler", "--yayinla"]), "--notlar"), Ok(Some("düzeltmeler".into())));
        assert_eq!(deger(&a(&["--yayinla"]), "--notlar"), Ok(None));
        for l in [&["--notlar", "--yayinla"][..], &["--yayinla", "--notlar"]] {
            assert!(deger(&a(l), "--notlar").is_err(), "{l:?}");
        }
    }

    #[test]
    fn yollar_depoyu_gosterir() {
        let y = Yollar::bul();
        assert!(y.rs.join("Cargo.toml").is_file(), "{}", y.rs.display());
        assert!(y.kok.join("KendiDPI/domains.txt").is_file());
        assert!(!gizli_anahtar_yolu().unwrap().starts_with(&y.kok), "gizli anahtar depoda durmamalı");
    }

    #[test]
    fn gomulu_exe_aranir() {
        let (a, b) = (vec![7u8; 9000], [vec![7u8; 100], vec![1, 2, 3], vec![9; 5000]].concat());
        assert!(icinde(&[a.clone(), b.clone(), a.clone()].concat(), &b));
        assert!(!icinde(&[a.clone(), b[..b.len() - 1].to_vec()].concat(), &b));
        assert!(!icinde(&a, &[]));
    }
}
