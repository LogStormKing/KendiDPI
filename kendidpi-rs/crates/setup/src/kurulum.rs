//! Dosyaların yerine konması: ya hepsi değişir ya hiçbiri.

use std::fs;
use std::io;
use std::path::Path;
use std::time::Duration;
use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO};

/// Exe'nin dosya sürümü (Özellikler > Ayrıntılar).
pub fn dosya_surumu(yol: &Path) -> Option<[u16; 4]> {
    let ad = kendidpi_ui::win::genis(&yol.to_string_lossy());
    // SAFETY: tampon boyu API'den alınır; `p` tampon yaşadığı sürece okunur, boyu denetlenir.
    unsafe {
        let n = GetFileVersionInfoSizeW(ad.as_ptr(), std::ptr::null_mut());
        if n == 0 {
            return None;
        }
        let mut b = vec![0u8; n as usize];
        if GetFileVersionInfoW(ad.as_ptr(), 0, n, b.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let (mut p, mut boy) = (std::ptr::null_mut(), 0);
        if VerQueryValueW(b.as_ptr().cast(), kendidpi_ui::win::genis("\\").as_ptr(), &mut p, &mut boy) == 0
            || (boy as usize) < size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        let v = p.cast::<VS_FIXEDFILEINFO>().read_unaligned();
        let b = |x: u32| [(x >> 16) as u16, x as u16];
        let ([a, b1], [c, d]) = (b(v.dwFileVersionMS), b(v.dwFileVersionLS));
        Some([a, b1, c, d])
    }
}

pub fn surum_coz(s: &str) -> [u16; 4] {
    let mut v = [0; 4];
    for (h, p) in v.iter_mut().zip(s.split(['.', '-'])) {
        *h = p.parse().unwrap_or(0);
    }
    v
}

pub fn surum_metni(v: [u16; 4]) -> String {
    format!("{}.{}.{}", v[0], v[1], v[2])
}

fn dene(mut f: impl FnMut() -> io::Result<()>, kez: u32) -> io::Result<()> {
    let mut i = 0;
    loop {
        match f() {
            Err(_) if i < kez => std::thread::sleep(Duration::from_millis(250)),
            r => return r,
        }
        i += 1;
    }
}

/// `dosyalar`ı `klasor`e yazar; değişenlerin adını döndürür. Önce hepsi `.yeni` olarak yazılır,
/// sonra eskiler `.eski` yapılıp yenileri yerine geçer. Biri başarısız olursa eskiler geri gelir:
/// yarısı yeni yarısı eski bir kurulum kalmaz. Hata metni eski kurulumun durumunu da söyler.
pub fn yerine_koy(klasor: &Path, dosyalar: &[(&str, &[u8])], deneme: u32) -> io::Result<Vec<String>> {
    let degisen: Vec<_> = dosyalar.iter().filter(|(ad, v)| fs::read(klasor.join(ad)).map_or(true, |e| e != *v)).collect();
    let yol = |ad: &str, ek: &str| klasor.join(format!("{ad}{ek}"));
    let mut yapilan: Vec<(&str, bool)> = Vec::new(); // (dosya, önceden var mıydı)
    let r = (|| -> io::Result<()> {
        for (ad, v) in &degisen {
            fs::write(yol(ad, ".yeni"), v)?;
        }
        for (ad, _) in &degisen {
            let _ = fs::remove_file(yol(ad, ".eski"));
            let vardi = yol(ad, "").exists();
            if vardi {
                dene(|| fs::rename(yol(ad, ""), yol(ad, ".eski")), deneme)?;
            }
            yapilan.push((ad, vardi));
            dene(|| fs::rename(yol(ad, ".yeni"), yol(ad, "")), deneme)?;
        }
        Ok(())
    })();
    let r = r.map_err(|e| {
        let mut kalan = Vec::new();
        for (ad, vardi) in &yapilan {
            let g = if *vardi {
                dene(|| fs::rename(yol(ad, ".eski"), yol(ad, "")), deneme)
            } else {
                dene(|| fs::remove_file(yol(ad, "")).or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) }), deneme)
            };
            if g.is_err() {
                kalan.push(*ad);
            }
        }
        io::Error::other(if kalan.is_empty() {
            format!("Eski kurulum aynen duruyor. Neden: {e}")
        } else {
            format!("Şu dosyalar eski haline de döndürülemedi, kurulumu yeniden çalıştır: {}. Neden: {e}", kalan.join(", "))
        })
    });
    for (ad, _) in &degisen {
        let _ = fs::remove_file(yol(ad, ".yeni"));
        if r.is_ok() {
            // Yüklü sürücü dosyası silinemeyebilir; sonraki kurulumda silinir
            let _ = fs::remove_file(yol(ad, ".eski"));
        }
    }
    r.map(|()| degisen.iter().map(|(ad, _)| ad.to_string()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    fn liste(k: &Path) -> Vec<(String, String)> {
        let mut v: Vec<_> = fs::read_dir(k).unwrap().map(|e| e.unwrap()).map(|e| (e.file_name().to_string_lossy().into_owned(), fs::read_to_string(e.path()).unwrap())).collect();
        v.sort();
        v
    }

    #[test]
    fn ya_hepsi_ya_hicbiri() {
        let d = tempfile::tempdir().unwrap();
        let k = d.path();
        let v1: [(&str, &[u8]); 2] = [("a.exe", b"a1"), ("b.dll", b"b1")];
        assert_eq!(yerine_koy(k, &v1, 0).unwrap(), ["a.exe", "b.dll"]);
        assert_eq!(yerine_koy(k, &v1, 0).unwrap(), Vec::<String>::new(), "aynıysa yazılmaz");
        let v2: [(&str, &[u8]); 3] = [("c.sys", b"c2"), ("a.exe", b"a2"), ("b.dll", b"b2")];
        {
            // b.dll başka bir programca tutuluyor (silme/ad değiştirme paylaşımı yok)
            let _tut = fs::OpenOptions::new().read(true).share_mode(1).open(k.join("b.dll")).unwrap();
            assert!(yerine_koy(k, &v2, 1).is_err());
        }
        let s = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(liste(k), [s("a.exe", "a1"), s("b.dll", "b1")], "hiçbiri değişmemiş olmalı");
        {
            // Eski bir kurulumdan silinemeyen yedek kalmış: yeni konan dosya yine de geri alınmalı
            fs::write(k.join("c.sys.eski"), "bayat").unwrap();
            let kilitle = |a: &str| fs::OpenOptions::new().read(true).share_mode(1).open(k.join(a)).unwrap();
            let _tut = (kilitle("b.dll"), kilitle("c.sys.eski"));
            assert!(yerine_koy(k, &v2, 1).is_err());
        }
        assert_eq!(liste(k), [s("a.exe", "a1"), s("b.dll", "b1"), s("c.sys.eski", "bayat")]);
        assert_eq!(yerine_koy(k, &v2, 0).unwrap().len(), 3);
        assert_eq!(liste(k), [s("a.exe", "a2"), s("b.dll", "b2"), s("c.sys", "c2")]);
    }

    #[test]
    fn surum_okuma() {
        assert!(dosya_surumu(&kendidpi_engine::system::system32().join("netsh.exe")).unwrap()[0] >= 6);
        assert_eq!(dosya_surumu(Path::new("yok.exe")), None);
        assert!(surum_coz("2.0.1") > surum_coz("2.0.0") && surum_coz("1.3.0") < surum_coz("2.0.0"));
        assert_eq!(surum_metni(surum_coz("2.1.3")), "2.1.3");
    }
}
