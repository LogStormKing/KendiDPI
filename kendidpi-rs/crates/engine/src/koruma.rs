//! Kurulum klasörünün izinleri.
//!
//! KendiDPI yönetici olarak çalışır ve klasöründen bir DLL ile bir çekirdek sürücüsü yükler.
//! `C:\` altında açılan klasörler ise varsayılan olarak her kullanıcıya yazma izni verir:
//! yönetici olmayan bir program exe'yi değiştirip bir sonraki açılışta yönetici olabilirdi.
//! Burada klasör yalnız yöneticilerin yazabileceği hale getirilir (herkes okuyabilir).

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, GENERIC_ALL, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::Security::{
    GetAce, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, UNPROTECTED_DACL_SECURITY_INFORMATION,
};

/// Sahip Yöneticiler; SYSTEM ve Yöneticiler tam yetkili, Kullanıcılar okur ve çalıştırır.
const KOK_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
/// Alt öğeler: kendi izni yok, hepsini klasörden devralır.
const ALT_SDDL: &str = "O:BAD:";

/// Yazma sayılan izinler: veri yazma / ekleme, silme, öznitelik, izin ve sahip değiştirme.
const YAZMA: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | GENERIC_WRITE | GENERIC_ALL;

/// Üst klasörde, içindekini silme / taşıma ya da izinleri değiştirme yetkisi
const UST: u32 = 0x40 | 0x4_0000 | 0x8_0000 | GENERIC_ALL;
const DELETE: u32 = 0x1_0000;

/// SYSTEM, Yöneticiler, TrustedInstaller
const GUVENILIR: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

fn genis(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain([0]).collect()
}

/// `LocalFree` ile bırakılan güvenlik tanımlayıcısı.
struct Tanim(PSECURITY_DESCRIPTOR);

impl Drop for Tanim {
    fn drop(&mut self) {
        // SAFETY: işaretçi API'nin LocalAlloc ile ayırdığı bellektir.
        unsafe { LocalFree(self.0) };
    }
}

/// # Safety
/// `sid` geçerli bir SID göstermeli.
unsafe fn sid_metni(sid: PSID) -> String {
    let mut p: *mut u16 = ptr::null_mut();
    if sid.is_null() || ConvertSidToStringSidW(sid, &mut p) == 0 {
        return "?".into();
    }
    let n = (0..).take_while(|i| *p.add(*i) != 0).count();
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
    LocalFree(p.cast());
    s
}

/// Yönetici olmayanların bu dosyayı / klasörü değiştirmesine yol açan durumlar. Boşsa güvenli.
pub fn sorunlar(yol: &Path) -> io::Result<Vec<String>> {
    yazabilenler(yol, YAZMA, true)
}

/// `maske`deki izinlerden birine sahip, güvenilir olmayan hesaplar. `miras`: yalnız içinde yeni
/// oluşturulacak dosyalara geçen izinler de sayılsın.
fn yazabilenler(yol: &Path, maske: u32, miras: bool) -> io::Result<Vec<String>> {
    let ad = genis(yol);
    let (mut sahip, mut dacl, mut sd): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) =
        (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
    // SAFETY: `ad` NUL sonlu; çıktılar `sd` içini gösterir, `sd` aşağıda bırakılır.
    unsafe {
        let rc = GetNamedSecurityInfoW(
            ad.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut sahip,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _sd = Tanim(sd);
        let mut out = Vec::new();
        let s = sid_metni(sahip);
        if !GUVENILIR.contains(&s.as_str()) {
            out.push(format!("sahip {s}"));
        }
        if dacl.is_null() {
            out.push("herkese tam yetki".into());
            return Ok(out);
        }
        for i in 0..u32::from((*dacl).AceCount) {
            let mut ace = ptr::null_mut();
            if GetAce(dacl, i, &mut ace) == 0 {
                continue;
            }
            let h = &*ace.cast::<ACE_HEADER>();
            // 0 izin, 9 koşullu izin; ikisinin de maske ve SID yeri aynı. 5 / 11 (nesne izinleri)
            // dosyalarda kullanılmaz.
            let yalniz_miras = u32::from(h.AceFlags) & INHERIT_ONLY_ACE != 0;
            if !matches!(h.AceType, 0 | 9) || (yalniz_miras && !miras) {
                continue;
            }
            let a = &*ace.cast::<ACCESS_ALLOWED_ACE>();
            if a.Mask & maske == 0 {
                continue;
            }
            let s = sid_metni(ptr::addr_of!(a.SidStart).cast_mut().cast());
            // CREATOR OWNER: dosyayı kim oluşturursa o; klasöre yalnız yöneticiler yazabiliyorsa odur
            if !GUVENILIR.contains(&s.as_str()) && !(yalniz_miras && s == "S-1-3-0") {
                out.push(format!("yazma izni {s}"));
            }
        }
        Ok(out)
    }
}

/// Klasör ve içindeki program dosyaları yalnız yöneticilerce değiştirilebilir mi? Üst klasörler
/// de denetlenir: onlardan birinin adını değiştirebilen, yerine kendi klasörünü koyabilir.
pub fn guvenli_mi(klasor: &Path) -> bool {
    let temiz = |p: &Path| !baglanti_mi(p) && sorunlar(p).is_ok_and(|s| s.is_empty());
    let ust_temiz = klasor.ancestors().skip(1).filter(|p| !p.as_os_str().is_empty()).all(|p| {
        let maske = if p.parent().is_some() { UST | DELETE } else { UST }; // sürücü kökü silinemez
        !baglanti_mi(p) && yazabilenler(p, maske, false).is_ok_and(|s| s.is_empty())
    });
    let calisan = |p: &Path| p.extension().is_some_and(|u| ["exe", "dll", "sys", "bat", "tmp"].iter().any(|x| u.eq_ignore_ascii_case(x)));
    ust_temiz
        && temiz(klasor)
        && std::fs::read_dir(klasor).is_ok_and(|l| l.flatten().map(|g| g.path()).filter(|p| calisan(p)).all(|p| temiz(&p)))
}

fn baglanti_mi(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & 0x400 != 0) // REPARSE_POINT
}

/// Açık dosya / klasör tanıtıcısı.
struct Tutamac(HANDLE);

impl Drop for Tutamac {
    fn drop(&mut self) {
        // SAFETY: tanıtıcı geçerli ve yalnız burada kapatılır.
        unsafe { CloseHandle(self.0) };
    }
}

/// İzin değiştirmek için açar; bağlantıysa gösterdiği yeri değil kendisini. Klasör, tanıtıcı
/// açık kaldığı sürece taşınamaz ve yerine başkası konamaz. İkinci değer: bağlantı mı?
fn ac(yol: &Path, sahip_de: bool) -> io::Result<(Tutamac, bool)> {
    let ad = genis(yol);
    // SAFETY: `ad` NUL sonlu; tanıtıcı denetlenir.
    unsafe {
        let h = CreateFileW(
            ad.as_ptr(),
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES | if sahip_de { WRITE_OWNER } else { 0 },
            FILE_SHARE_READ | FILE_SHARE_WRITE | if yol.is_dir() { 0 } else { FILE_SHARE_DELETE },
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let t = Tutamac(h);
        let mut b: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(h, &mut b) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((t, b.dwFileAttributes & 0x400 != 0))
    }
}

fn uygula(t: &Tutamac, sddl: &str, kok: bool, sahip_de: bool) -> io::Result<()> {
    let metin: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: işaretçiler geçerli; `sahip` ve `dacl` `sd` yaşadığı sürece kullanılır.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(metin.as_ptr(), 1, &mut sd, ptr::null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let _sd = Tanim(sd);
        let (mut dacl, mut sahip): (*mut ACL, PSID) = (ptr::null_mut(), ptr::null_mut());
        let (mut var, mut vars) = (0, 0);
        if GetSecurityDescriptorDacl(sd, &mut var, &mut dacl, &mut vars) == 0
            || GetSecurityDescriptorOwner(sd, &mut sahip, &mut vars) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut ne = DACL_SECURITY_INFORMATION
            | if kok { PROTECTED_DACL_SECURITY_INFORMATION } else { UNPROTECTED_DACL_SECURITY_INFORMATION };
        if sahip_de {
            ne |= OWNER_SECURITY_INFORMATION;
        }
        match SetSecurityInfo(t.0, SE_FILE_OBJECT, ne, sahip, ptr::null_mut(), dacl, ptr::null()) {
            0 => Ok(()),
            rc => Err(io::Error::from_raw_os_error(rc as i32)),
        }
    }
}

fn agaci_kilitle(klasor: &Path, sddl: &str, kok: bool, sahip_de: bool) -> io::Result<()> {
    let (t, baglanti) = ac(klasor, sahip_de)?;
    if baglanti {
        if kok {
            return Err(io::Error::other(format!("{} başka bir klasöre bağlantı; önce onu sil", klasor.display())));
        }
        // Klasörün içine konmuş bir bağlantı izlenirse başka yerlerin izni değişirdi.
        // Yalnız bağlantının kendisi silinir, gösterdiği yere dokunulmaz.
        drop(t);
        return std::fs::remove_file(klasor).or_else(|_| std::fs::remove_dir(klasor));
    }
    uygula(&t, sddl, kok, sahip_de)?;
    if klasor.is_dir() {
        for g in std::fs::read_dir(klasor)? {
            agaci_kilitle(&g?.path(), ALT_SDDL, false, sahip_de)?;
        }
    }
    Ok(())
}

/// Klasörü ve içindekileri yalnız yöneticilerin yazabileceği hale getirir. Klasör yoksa açar;
/// kendisi bir bağlantıysa (başka yeri gösteriyorsa) reddeder. Yönetici yetkisi gerekir.
pub fn kilitle(klasor: &Path) -> io::Result<()> {
    std::fs::create_dir_all(klasor)?;
    agaci_kilitle(klasor, KOK_SDDL, true, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERKES: &str = "O:BAD:P(A;OICI;FA;;;WD)";

    #[test]
    fn klasor_izinleri() {
        let d = tempfile::tempdir().unwrap();
        let k = d.path().join("KendiDPI");
        std::fs::create_dir_all(k.join("logs")).unwrap();
        std::fs::write(k.join("KendiDPI.exe"), "MZ").unwrap();
        assert!(!guvenli_mi(&k), "geçici klasöre kullanıcı yazabilir");
        let sys = crate::system::system32();
        assert_eq!(sorunlar(&sys).unwrap(), Vec::<String>::new(), "System32 güvenli görünmeli");
        assert_eq!(sorunlar(&sys.join("netsh.exe")).unwrap(), Vec::<String>::new());

        // Testte yönetici olunmayabilir: sahip değiştirmeden yalnız izinler
        agaci_kilitle(&k, KOK_SDDL, true, false).unwrap();
        for p in [k.clone(), k.join("KendiDPI.exe"), k.join("logs")] {
            let s = sorunlar(&p).unwrap();
            assert!(s.iter().all(|x| x.starts_with("sahip")), "{}: {s:?}", p.display());
        }
        if !crate::system::is_admin() {
            assert!(std::fs::write(k.join("KendiDPI.exe"), "sahte").is_err(), "artık yazılamamalı");
            assert!(std::fs::write(k.join("version.dll"), "sahte").is_err());
        }
        assert_eq!(std::fs::read(k.join("KendiDPI.exe")).unwrap(), b"MZ", "okunabilmeli");
        // Temizlenebilsin diye izinleri geri aç
        uygula(&ac(&k, false).unwrap().0, HERKES, true, false).unwrap();
    }

    /// Kendi izni temiz olsa da başkasının taşıyabileceği bir yerdeyse güvenli değildir.
    #[test]
    fn ust_klasor_ve_miras_da_sayilir() {
        let sys = crate::system::system32();
        assert!(guvenli_mi(&sys.join("drivers")), "Windows klasörleri güvenli");
        assert!(guvenli_mi(Path::new(r"C:\Program Files\Common Files")));
        let d = tempfile::tempdir().unwrap();
        assert!(!guvenli_mi(d.path()));
        let ust = |p: &Path| yazabilenler(p, UST | DELETE, false).unwrap().is_empty();
        assert!(!ust(d.path()), "kullanıcının klasörü üst klasör olarak da güvensiz");
        assert!(ust(&sys));
        // Yalnız içinde oluşacak dosyalara geçen yazma izni de sorundur
        let k = d.path().join("k");
        std::fs::create_dir(&k).unwrap();
        uygula(&ac(&k, false).unwrap().0, "O:BAD:P(A;OICI;FA;;;BA)(A;OIIO;FA;;;WD)(A;OICI;FA;;;OW)", true, false).unwrap();
        assert!(sorunlar(&k).unwrap().iter().any(|s| s == "yazma izni S-1-1-0"));
        uygula(&ac(&k, false).unwrap().0, HERKES, true, false).unwrap();
    }

    #[test]
    fn baglanti_izlenmez() {
        let d = tempfile::tempdir().unwrap();
        let (k, dis) = (d.path().join("k"), d.path().join("dis"));
        std::fs::create_dir_all(&k).unwrap();
        std::fs::create_dir_all(&dis).unwrap();
        std::fs::write(dis.join("a.txt"), "x").unwrap();
        let s = crate::system::sistem_komutu("cmd.exe").arg("/c").arg("mklink").arg("/J").arg(k.join("logs")).arg(&dis).output().unwrap();
        assert!(s.status.success());
        assert!(baglanti_mi(&k.join("logs")));
        let once = sorunlar(&dis).unwrap();
        assert!(kilitle(&k.join("logs")).is_err(), "bağlantı olan klasör kilitlenmez");
        // Yönetici olmayan testte bağlantı silinebilsin diye kök izni gevşek
        agaci_kilitle(&k, HERKES, true, false).unwrap();
        assert!(!k.join("logs").exists() && dis.join("a.txt").exists());
        assert_eq!(sorunlar(&dis).unwrap(), once);
    }
}
