//! "Windows açılınca başlat": Görev Zamanlayıcı görevi. Görev en yüksek yetkiyle çalışır,
//! her açılışta UAC sormaz; bu yüzden yalnız korumalı klasördeki program için kurulur.

use crate::system::sistem_komutu;
use crate::koruma;
use std::io::{self, Write};
use std::path::Path;

pub const GOREV: &str = "KendiDPI_Oturum";
/// Çok eski sürümlerin görevi
pub const ESKI_GOREV: &str = "KendiDPI";

fn xml_kacir(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Windows komut satırı kuralına göre tırnaklar.
pub fn tirnakla(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut s = String::from("\"");
    let mut ters = 0;
    for c in a.chars() {
        match c {
            '\\' => ters += 1,
            '"' => {
                s.extend(std::iter::repeat_n('\\', ters + 1));
                ters = 0;
            }
            _ => ters = 0,
        }
        s.push(c);
    }
    s.extend(std::iter::repeat_n('\\', ters));
    s.push('"');
    s
}

pub fn gorev_xml(kullanici: &str, exe: &Path, secenekler: &[String]) -> String {
    let args: Vec<String> = std::iter::once("--tepsi".to_string())
        .chain(secenekler.iter().filter(|s| *s != "--tepsi").cloned())
        .map(|a| tirnakla(&a))
        .collect();
    let klasor = exe.parent().unwrap_or(exe).display().to_string();
    // Priority 5: normal öncelik. Varsayılan 7 "normalin altı"dır; paketler bu süreçten geçtiği
    // için yoğun işlemcide internet yavaşlardı.
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Kendi DPI - oturum açılınca tepside başlat</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{k}</UserId><Delay>PT10S</Delay></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{k}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>{args}</Arguments><WorkingDirectory>{klasor}</WorkingDirectory></Exec></Actions>
</Task>
"#,
        k = xml_kacir(kullanici),
        exe = xml_kacir(&exe.display().to_string()),
        args = xml_kacir(&args.join(" ")),
        klasor = xml_kacir(&klasor),
    )
}

fn schtasks(args: &[&str]) -> io::Result<()> {
    let r = sistem_komutu("schtasks.exe").args(args).output()?;
    if r.status.success() {
        return Ok(());
    }
    let m = kendidpi_core::metin::coz(if r.stderr.is_empty() { &r.stdout } else { &r.stderr });
    Err(io::Error::other(m.trim().to_string()))
}

pub fn var_mi(ad: &str) -> bool {
    // Sorgu yetki ya da hizmet hatasıyla da başarısız olur; dosyası duruyorsa görev vardır
    schtasks(&["/Query", "/TN", ad]).is_ok() || crate::system::system32().join("Tasks").join(ad).exists()
}

/// Görev varsa durdurup siler; yoksa bir şey yapmaz.
pub fn sil(ad: &str) -> io::Result<()> {
    if !var_mi(ad) {
        return Ok(());
    }
    schtasks(&["/Delete", "/F", "/TN", ad])
}

/// Görevi `exe` için kurar. Yönetici yetkisi gerekir.
pub fn kur(exe: &Path, secenekler: &[String]) -> io::Result<()> {
    let klasor = exe.parent().ok_or_else(|| io::Error::other("Program klasörü bulunamadı"))?;
    if !koruma::guvenli_mi(klasor) {
        return Err(io::Error::other(format!(
            "{} klasörüne yönetici olmayan programlar da yazabiliyor. Otomatik başlatma yönetici \
             izni sormadan çalıştığı için yalnız korumalı kurulumda açılabilir: Ayarlayıcı ile \
             \"DPI aracını kur\" seçeneğini kullan.",
            klasor.display()
        )));
    }
    let ort = |k: &str| std::env::var(k).unwrap_or_default();
    let kullanici = format!("{}\\{}", ort("USERDOMAIN"), ort("USERNAME"));
    let xml = gorev_xml(kullanici.trim_start_matches('\\'), exe, secenekler);
    // %TEMP% değil korumalı klasör: başka bir program dosyayı arada değiştiremesin
    let yol = klasor.join("gorev.xml.tmp");
    let utf16: Vec<u8> = std::iter::once(0xFEFFu16).chain(xml.encode_utf16()).flat_map(u16::to_le_bytes).collect();
    let _ = std::fs::remove_file(&yol);
    std::fs::OpenOptions::new().write(true).create_new(true).open(&yol)?.write_all(&utf16)?;
    let r = schtasks(&["/Create", "/F", "/TN", GOREV, "/XML", &yol.display().to_string()]);
    let _ = std::fs::remove_file(&yol);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_secenekleri_tasir() {
        let x = gorev_xml(r"PC\Ali & Veli", Path::new(r"C:\KendiDPI\KendiDPI.exe"), &["--forward-ttl".into(), "66".into(), "--domains".into(), r"D:\a b\d.txt".into()]);
        assert!(x.contains("<UserId>PC\\Ali &amp; Veli</UserId>"));
        assert!(x.contains(r"<Arguments>--tepsi --forward-ttl 66 --domains &quot;D:\a b\d.txt&quot;</Arguments>"), "{x}");
        assert!(x.contains("<Priority>5</Priority>") && x.contains(r"<WorkingDirectory>C:\KendiDPI</WorkingDirectory>"));
    }

    #[test]
    fn tirnaklama() {
        for (a, b) in [("a", "a"), ("", "\"\""), ("a b", "\"a b\""), (r"C:\a b\", r#""C:\a b\\""#), (r#"a"b"#, r#""a\"b""#)] {
            assert_eq!(tirnakla(a), b);
        }
    }

    #[test]
    fn korumasiz_klasorde_kurulmaz() {
        let d = tempfile::tempdir().unwrap();
        let e = kur(&d.path().join("KendiDPI.exe"), &[]).unwrap_err().to_string();
        assert!(e.contains("korumalı"), "{e}");
        assert!(sil("KendiDPI_yok_boyle_gorev").is_ok());
    }
}
