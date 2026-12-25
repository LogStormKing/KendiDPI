//! Windows'un kendi kutuları, simgeleri ve DLL yükleme güvenliği.

use std::path::PathBuf;
use std::ptr;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject};
use windows_sys::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OPENFILENAMEW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, GetForegroundWindow, MessageBoxW, HICON, ICONINFO, IDYES, MB_ICONERROR, MB_ICONINFORMATION,
    MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_YESNO,
};

pub fn genis(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn windows_klasoru() -> PathBuf {
    let mut b = [0u16; 260];
    // SAFETY: tampon boyu doğru veriliyor.
    let n = unsafe { GetWindowsDirectoryW(b.as_mut_ptr(), b.len() as u32) } as usize;
    if n == 0 || n >= b.len() {
        return PathBuf::from(r"C:\Windows");
    }
    PathBuf::from(String::from_utf16_lossy(&b[..n]))
}

/// Pencere kitaplığının sonradan adıyla yüklediği DLL'leri baştan System32'den yükler: exe'nin
/// yanındaki aynı adlı bir dosya onların yerine geçemesin. `main`'in başında çağrılır.
pub fn dll_koru() {
    for ad in ["opengl32.dll", "dwmapi.dll", "uxtheme.dll", "comdlg32.dll", "shcore.dll"] {
        // SAFETY: ad NUL sonlu; dönen tanıtıcı süreç boyunca açık kalır.
        unsafe { LoadLibraryExW(genis(ad).as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tur {
    Bilgi,
    Uyari,
    Hata,
}

fn sahip() -> HWND {
    // SAFETY: parametresiz okuma. Öndeki pencere bizim değilse kutu sahipsiz açılır.
    unsafe {
        let h = GetForegroundWindow();
        let mut pid = 0;
        windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(h, &mut pid);
        if pid == std::process::id() { h } else { ptr::null_mut() }
    }
}

pub fn mesaj(baslik: &str, metin: &str, tur: Tur) {
    let s = match tur {
        Tur::Bilgi => MB_ICONINFORMATION,
        Tur::Uyari => MB_ICONWARNING,
        Tur::Hata => MB_ICONERROR,
    };
    // SAFETY: metinler NUL sonlu.
    unsafe { MessageBoxW(sahip(), genis(metin).as_ptr(), genis(baslik).as_ptr(), MB_OK | MB_SETFOREGROUND | s) };
}

/// Evet / Hayır sorar.
pub fn onay(baslik: &str, metin: &str) -> bool {
    // SAFETY: metinler NUL sonlu.
    unsafe { MessageBoxW(sahip(), genis(metin).as_ptr(), genis(baslik).as_ptr(), MB_YESNO | MB_SETFOREGROUND | MB_ICONWARNING) == IDYES }
}

/// Metin dosyası seçtirir. `kaydet`: yeni dosya adı sorar.
pub fn dosya_sec(baslik: &str, oneri: &str, kaydet: bool) -> Option<PathBuf> {
    let mut yol = [0u16; 1024];
    for (h, k) in yol.iter_mut().zip(oneri.encode_utf16().take(1000)) {
        *h = k;
    }
    let filtre = genis("Metin dosyası (*.txt)\0*.txt\0Hepsi\0*.*\0");
    let (baslik, ek) = (genis(baslik), genis("txt"));
    // SAFETY: yapı sıfırlanıp doldurulur; tüm tamponlar çağrı boyunca yaşar.
    unsafe {
        let mut o: OPENFILENAMEW = std::mem::zeroed();
        o.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        o.hwndOwner = sahip();
        o.lpstrFilter = filtre.as_ptr();
        o.lpstrFile = yol.as_mut_ptr();
        o.nMaxFile = yol.len() as u32;
        o.lpstrTitle = baslik.as_ptr();
        o.lpstrDefExt = ek.as_ptr();
        o.Flags = OFN_NOCHANGEDIR | OFN_HIDEREADONLY | if kaydet { OFN_OVERWRITEPROMPT } else { OFN_FILEMUSTEXIST };
        if (if kaydet { GetSaveFileNameW(&mut o) } else { GetOpenFileNameW(&mut o) }) == 0 {
            return None;
        }
    }
    let n = yol.iter().position(|c| *c == 0)?;
    Some(PathBuf::from(String::from_utf16_lossy(&yol[..n])))
}

/// RGBA görüntüyü `boy`x`boy` küçültür (alan ortalaması) ve istenirse sağ alta renkli nokta koyar.
pub fn kucult(rgba: &[u8], en: usize, boy_kaynak: usize, boy: usize, nokta: Option<[u8; 3]>) -> Vec<u8> {
    let mut out = vec![0u8; boy * boy * 4];
    if en == 0 || boy_kaynak == 0 || rgba.len() < en * boy_kaynak * 4 {
        return out;
    }
    for y in 0..boy {
        for x in 0..boy {
            let (x0, x1) = (x * en / boy, ((x + 1) * en).div_ceil(boy).min(en));
            let (y0, y1) = (y * boy_kaynak / boy, ((y + 1) * boy_kaynak).div_ceil(boy).min(boy_kaynak));
            let (mut t, mut n) = ([0u64; 4], 0u64);
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let p = &rgba[(sy * en + sx) * 4..][..4];
                    for i in 0..3 {
                        t[i] += u64::from(p[i]) * u64::from(p[3]);
                    }
                    t[3] += u64::from(p[3]);
                    n += 1;
                }
            }
            let o = &mut out[(y * boy + x) * 4..][..4];
            for i in 0..3 {
                o[i] = t[i].checked_div(t[3]).unwrap_or(0) as u8;
            }
            o[3] = t[3].checked_div(n).unwrap_or(0) as u8;
            if let Some(renk) = nokta {
                let (r, m) = (boy as f32 * 0.24, boy as f32 * 0.74);
                let u = ((x as f32 + 0.5 - m).powi(2) + (y as f32 + 0.5 - m).powi(2)).sqrt();
                if u <= r {
                    o[..3].copy_from_slice(if u <= r * 0.72 { &renk } else { &[255; 3] });
                    o[3] = 255;
                }
            }
        }
    }
    out
}

/// RGBA karesinden tepsi simgesi. Çağıran `DestroyIcon` ile bırakır.
pub fn hicon(rgba: &[u8], boy: usize) -> HICON {
    let bgra: Vec<u8> = rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[2], p[1], p[0], p[3]]).collect();
    let maske = vec![0u8; boy.div_ceil(16) * 2 * boy];
    // SAFETY: tamponlar belirtilen boyda; bitmap'ler simge oluşturulunca bırakılır.
    unsafe {
        let renk = CreateBitmap(boy as i32, boy as i32, 1, 32, bgra.as_ptr().cast());
        let m = CreateBitmap(boy as i32, boy as i32, 1, 1, maske.as_ptr().cast());
        let i = ICONINFO { fIcon: 1, xHotspot: 0, yHotspot: 0, hbmMask: m, hbmColor: renk };
        let h = CreateIconIndirect(&i);
        DeleteObject(renk);
        DeleteObject(m);
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kucultme_ve_nokta() {
        let kirmizi: Vec<u8> = [200, 0, 0, 255].repeat(64 * 64);
        let k = kucult(&kirmizi, 64, 64, 32, None);
        assert!(k.chunks(4).all(|p| p == [200, 0, 0, 255]));
        let n = kucult(&kirmizi, 64, 64, 32, Some([0, 255, 0]));
        assert_eq!(&n[(23 * 32 + 23) * 4..][..4], [0, 255, 0, 255]);
        assert_eq!(&n[..4], [200, 0, 0, 255]);
        assert!(!hicon(&n, 32).is_null());
        assert_eq!(kucult(&[], 0, 0, 4, None).len(), 64);
    }
}
