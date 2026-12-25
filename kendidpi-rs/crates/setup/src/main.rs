//! Ayarlayici.exe: TTL ve şifreli DNS ayarı, Kendi DPI'nin kurulumu ve kaldırılması.
//!
//! Argümansız pencere açılır. `--islem <ad>` tek işlem yapar (hata varsa çıkış kodu 1),
//! `--konsol` konsol menüsünü açar.

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod dns;
mod islem;
mod kurulum;
mod pencere;

use islem::{daha_yeni_kurulu, Is, Tanim, EYLEMLER, VERSION};
use kendidpi_engine::system;
use kendidpi_ui::{win, Ton};
use std::io::{self, Write};
use std::process::ExitCode;

#[derive(Debug, Default, PartialEq)]
struct Args {
    islem: Option<usize>,
    deneme: bool,
    evet: bool,
    konsol: bool,
    yardim: bool,
    surum: bool,
}

fn coz(argv: &[String]) -> Result<Args, String> {
    let mut a = Args::default();
    let mut i = argv.iter();
    while let Some(x) = i.next() {
        let (ad, mut ek) = match x.split_once('=') {
            Some((ad, v)) => (ad, Some(v.to_string())),
            None => (x.as_str(), None),
        };
        let mut deger = || ek.take().or_else(|| i.next().cloned()).ok_or_else(|| format!("{ad} bir değer ister"));
        match ad {
            "--islem" => {
                let v = deger()?;
                a.islem = Some(EYLEMLER.iter().position(|t| t.ad == v).ok_or_else(|| {
                    format!("Bilinmeyen işlem: {v}. Olanlar: {}", EYLEMLER.map(|t| t.ad).join(", "))
                })?);
            }
            // Eski komutlarla uyum
            "--sistem" if deger()? == "windows" => {}
            "--deneme" => a.deneme = true,
            "--evet" => a.evet = true,
            "--konsol" => a.konsol = true,
            "-h" | "--help" => a.yardim = true,
            "--version" => a.surum = true,
            _ => return Err(format!("Bilinmeyen seçenek: {x}")),
        }
    }
    Ok(a)
}

fn yardim() {
    println!("Kullanım: Ayarlayici.exe [--islem <işlem>] [--deneme] [--evet] [--konsol]\n\nArgümansız pencere açılır. İşlemler:");
    for t in &EYLEMLER {
        println!("  {:<14}{}", t.ad, t.aciklama);
    }
    println!("\n  --deneme   hiçbir şeyi değiştirme, ne yapılacağını göster\n  --evet     onay sorma\n  --konsol   pencere yerine konsol menüsü");
}

fn sor(m: &str) -> Option<String> {
    print!("{m}");
    let _ = io::stdout().flush();
    let mut s = String::new();
    match io::stdin().read_line(&mut s) {
        Ok(n) if n > 0 => Some(s.trim().to_lowercase()),
        _ => None,
    }
}

fn emin_misin(m: &str) -> bool {
    println!("\n{m}");
    matches!(sor("[e/h]: ").as_deref(), Some("e" | "evet"))
}

/// İşlemi konsolda çalıştırır; hata yoksa `true`.
fn calistir(t: &Tanim, a: &Args) -> bool {
    if let (Some(m), false) = (t.onay, a.evet || a.deneme) {
        if !emin_misin(m) {
            println!("Vazgeçildi.");
            return true;
        }
    }
    let mut geri_surum = a.evet;
    if t.eylem == islem::Eylem::Dpi && !a.evet && !a.deneme {
        if let Some(v) = daha_yeni_kurulu() {
            geri_surum = emin_misin(&format!("Kurulu sürüm (v{v}) bundan (v{VERSION}) daha yeni. Yine de eski sürüm kurulsun mu?"));
        }
    }
    let mut yaz = |_: Ton, m: &str| println!("{m}");
    let mut is = Is::yeni(a.deneme, geri_surum, &mut yaz);
    is.calistir(t.eylem);
    is.hata == 0
}

fn menu(a: &Args) -> bool {
    let mut iyi = true;
    loop {
        println!("\nNe yapmak istiyorsun?");
        for (i, t) in EYLEMLER.iter().enumerate() {
            println!("  {}) {:<28} {}", i + 1, t.baslik, t.aciklama);
        }
        println!("  0) Çıkış");
        match sor("Seçim: ").map(|s| s.parse::<usize>()) {
            None | Some(Ok(0)) => return iyi,
            Some(Ok(n)) if n <= EYLEMLER.len() => iyi &= calistir(&EYLEMLER[n - 1], a),
            _ => println!("Geçersiz seçim."),
        }
    }
}

fn main() -> ExitCode {
    win::dll_koru();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        return match pencere::ac() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                win::mesaj(pencere::BASLIK, &format!("Pencere açılamadı: {e}\n\nEkran kartı sürücüsü OpenGL 2 desteklemiyor olabilir. Konsoldan \"Ayarlayici.exe --konsol\" ile kullanabilirsin."), win::Tur::Hata);
                ExitCode::FAILURE
            }
        };
    }
    let yeni_konsol = system::konsol_ac();
    let iyi = match coz(&argv) {
        Err(e) => {
            eprintln!("hata: {e}");
            false
        }
        Ok(a) if a.yardim => {
            yardim();
            true
        }
        Ok(a) if a.surum => {
            println!("Kendi DPI Ayarlayıcı v{VERSION}");
            true
        }
        Ok(a) => {
            println!("=== Kendi DPI Ayarlayıcı v{VERSION} ===");
            let okuma = a.islem.is_some_and(|i| EYLEMLER[i].eylem == islem::Eylem::Durum);
            if a.deneme {
                println!("DENEME MODU: hiçbir şey değiştirilmeyecek.");
            }
            if !a.deneme && !okuma && !system::is_admin() {
                eprintln!("hata: yönetici yetkisi gerekir. Yönetici olarak açılmış bir konsolda çalıştır.");
                false
            } else {
                a.islem.map_or_else(|| menu(&a), |i| calistir(&EYLEMLER[i], &a))
            }
        }
    };
    if yeni_konsol {
        let _ = sor("\nKapatmak için Enter'a bas...");
    }
    if iyi { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argumanlar() {
        let c = |a: &[&str]| coz(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let a = c(&["--sistem", "windows", "--islem", "dpi", "--deneme"]).unwrap();
        assert_eq!((a.islem.map(|i| EYLEMLER[i].ad), a.deneme, a.evet), (Some("dpi"), true, false));
        assert_eq!(c(&["--islem=geri-al", "--evet"]).unwrap().islem.map(|i| EYLEMLER[i].ad), Some("geri-al"));
        for h in [&["--islem", "yok"][..], &["--islem"], &["--sistem", "linux"], &["--bilinmeyen"], &["dpi"]] {
            assert!(c(h).is_err(), "{h:?}");
        }
        // Python sürümünün işlem adları aynen geçerli
        assert_eq!(EYLEMLER.map(|t| t.ad), ["uygula", "ttl", "dns", "dpi", "dpi-kaldir", "durum", "ayar-geri-al", "geri-al"]);
    }
}
