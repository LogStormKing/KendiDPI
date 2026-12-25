//! KendiDPI.exe: pencere, tepsi ve komut satırı.
//!
//! - Argümansız: pencere açılır. `--tepsi`: pencere açmadan tepside başlar.
//! - Alt komutlar (`run`, `selftest`, `ekle`, `sil`, `liste`, `rapor`) konsolda çalışır.
//!
//! Pencere kapatılınca tamamen yok edilir, tepside yalnız motor kalır; tekrar istenince yeniden
//! kurulur.

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod denetleyici;
mod gunluk;
mod komutlar;
mod pencere;
mod secenekler;
mod tepsi;

use denetleyici::{Ana, Komut};
use gunluk::AppPaths;
use kendidpi_engine::{guncelleyici, system};
use kendidpi_ui::win;
use secenekler::{parse_args, print_help, Args, Command, ParseResult};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;
use windows_sys::Win32::System::Threading::{CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE};
use windows_sys::Win32::UI::Shell::ShellExecuteW;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BASLIK: &str = "Kendi DPI";
/// İkinci kopya ilkinin penceresini bununla açtırır (v1.3 ile aynı ad).
const GOSTER_OLAYI: &str = "Local\\KendiDPI_Goster";
pub const LOGO: &[u8] = include_bytes!("../../../logo/kendidpi.png");

/// Dosyayı, klasörü ya da web adresini varsayılan programda açar.
///
/// Program yönetici olarak çalıştığı için doğrudan açılsa tarayıcı da yönetici olurdu; üstelik
/// hangi programın açacağını yönetici olmayan programlar da değiştirebilir. Explorer'a verilen
/// istek, kullanıcının kendi yetkisiyle çalışan masaüstüne iletilir.
pub fn ac(yol: &Path) {
    if system::is_admin() {
        let explorer = system::system32().with_file_name("explorer.exe");
        if std::process::Command::new(explorer).arg(yol).spawn().is_ok() {
            return;
        }
    }
    let y = win::genis(&yol.to_string_lossy());
    // SAFETY: metinler NUL sonlu.
    unsafe { ShellExecuteW(ptr::null_mut(), win::genis("open").as_ptr(), y.as_ptr(), ptr::null(), ptr::null(), 1) };
}

fn ikinci_kopya(args: &Args) -> u8 {
    if args.tepsi {
        return 3;
    }
    // SAFETY: tanıtıcı denetlenir; süreç hemen biteceği için kapatılması gerekmez.
    let bildirildi = unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, win::genis(GOSTER_OLAYI).as_ptr());
        !h.is_null() && SetEvent(h) != 0
    };
    if !bildirildi {
        win::mesaj(BASLIK, "Kendi DPI zaten açık (konsolda ya da başka bir oturumda).", win::Tur::Bilgi);
    }
    3
}

fn pencereli(args: Args, yollar: AppPaths) -> u8 {
    let Some(_tek) = system::single_instance() else { return ikinci_kopya(&args) };
    // Hemen açılır: biz daha açılırken başlatılan ikinci kopya da pencereyi isteyebilsin
    // SAFETY: ad NUL sonlu; olay süreç boyunca açık kalır.
    let goster = unsafe { CreateEventW(ptr::null(), 0, 0, win::genis(GOSTER_OLAYI).as_ptr()) } as isize;
    gunluk::setup_logging(&yollar.log_dir, args.verbose, false);
    denetleyici::klasoru_koru(&yollar);
    guncelleyici::temizle(&yollar.here);

    let (tx, rx) = mpsc::channel();
    let tepside = args.tepsi;
    let (o, denetleyici) = match denetleyici::baslat(args, yollar, tx) {
        Ok(x) => x,
        Err(e) => {
            win::mesaj(BASLIK, &format!("Başlatılamadı: {e}"), win::Tur::Hata);
            return 1;
        }
    };

    let logo = kendidpi_ui::png(LOGO);
    let o2 = Arc::clone(&o);
    let t = tepsi::Tepsi::baslat((logo.rgba, logo.width as usize, logo.height as usize), move |i| match i {
        tepsi::Istek::Goster => o2.ana(Ana::Goster),
        tepsi::Istek::Degistir => o2.gonder(Komut::Degistir),
        tepsi::Istek::Cik => o2.ana(Ana::Cik),
        tepsi::Istek::OturumKapaniyor => {
            o2.gonder(Komut::Cik);
            std::thread::sleep(Duration::from_secs(3)); // Windows bizi bundan sonra sonlandırır
        }
    });
    let tepsi_var = t.is_some();
    if !tepsi_var {
        log::warn!("Tepsi simgesi açılamadı; pencere kapanınca program da kapanır.");
    }
    *o.tepsi.lock().unwrap_or_else(|e| e.into_inner()) = t;

    let o3 = Arc::clone(&o);
    std::thread::spawn(move || {
        // SAFETY: olay süreç boyunca açık kalır.
        unsafe {
            let h = goster as windows_sys::Win32::Foundation::HANDLE;
            while !h.is_null() && WaitForSingleObject(h, INFINITE) == 0 {
                o3.ana(Ana::Goster);
            }
        }
    });

    if !tepside || !tepsi_var {
        o.ana(Ana::Goster);
    }
    while let Ok(a) = rx.recv() {
        if a == Ana::Cik || o.cikiliyor.load(Ordering::Acquire) {
            break;
        }
        let r = pencere::ac(&o);
        while rx.try_recv().is_ok_and(|a| a == Ana::Goster) {} // pencere açıkken gelen "göster"ler
        if let Err(e) = r {
            log::error!("Pencere açılamadı: {e}");
            win::mesaj(BASLIK, &format!("Pencere açılamadı: {e}\n\nEkran kartı sürücüsü OpenGL 2 desteklemiyor olabilir. Kendi DPI tepside çalışmaya devam ediyor."), win::Tur::Hata);
            if !tepsi_var {
                break;
            }
            continue;
        }
        if o.cikiliyor.load(Ordering::Acquire) || !tepsi_var || !o.ayar().bool("tray_on_close") {
            break;
        }
        if !o.ayar().bool("tray_hint_shown") {
            o.ayar_yaz("tray_hint_shown", serde_json::json!(true));
            o.bildir("Kendi DPI arka planda çalışmaya devam ediyor. Tepsi simgesine tıklayarak açabilir, sağ tıklayıp Çıkış ile kapatabilirsin.");
        }
    }
    o.cikiliyor.store(true, Ordering::Release);
    o.gonder(Komut::Cik);
    let _ = denetleyici.join();
    if let Some(t) = &*o.tepsi.lock().unwrap_or_else(|e| e.into_inner()) {
        t.kapat();
    }
    0
}

fn main() -> ExitCode {
    win::dll_koru();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().is_some_and(|a| a == guncelleyici::UYGULA_BAYRAGI) {
        return ExitCode::from(guncelleyici::uygula_main(&argv[1..]));
    }
    let yollar = AppPaths::resolve();
    let sonuc = parse_args(&argv, &yollar.default_domains);
    let args = match sonuc {
        ParseResult::Ok(a) if a.pencereli(&argv) => return ExitCode::from(pencereli(a, yollar)),
        ParseResult::Ok(a) => Ok(a),
        ParseResult::Help => Err(None),
        ParseResult::Version => Err(Some(None)),
        ParseResult::Err(m) => Err(Some(Some(m))),
        ParseResult::UpdateApply(_) => return ExitCode::from(2),
    };
    let gizli = args.as_ref().is_ok_and(|a| a.hidden);
    let yeni_konsol = !gizli && system::konsol_ac();
    let kod = match args {
        Err(None) => {
            print_help();
            0
        }
        Err(Some(None)) => {
            println!("Kendi DPI v{VERSION}");
            0
        }
        Err(Some(Some(m))) => {
            eprintln!("hata: {m}\nYardım için: KendiDPI.exe --help");
            2
        }
        Ok(a) => match a.command {
            Command::Run => komutlar::cmd_run(&a, &yollar),
            Command::Selftest => komutlar::cmd_selftest(&a, &yollar),
            Command::Rapor => komutlar::cmd_rapor(&a, &yollar),
            Command::Liste => komutlar::cmd_liste(&a.domains),
            Command::Ekle => komutlar::cmd_ekle(&a.domains, &a.items, &yollar.here),
            Command::Sil => komutlar::cmd_sil(&a.domains, &a.items),
        },
    };
    if yeni_konsol {
        print!("\nKapatmak için Enter'a bas...");
        let _ = std::io::stdout().flush();
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    ExitCode::from(kod)
}
