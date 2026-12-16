//! Windows sistem yardımcıları (Python: `kaynak/dpi.py` satır 560-595, 690-705, 920-928, 1439-1445).
//!
//! - [`is_admin`]: `shell32!IsUserAnAdmin`
//! - [`parse_hop_limit`] + [`system_hop_limits`] / [`set_system_hop_limits`]: `netsh` ile
//!   IPv4/IPv6 varsayılan hop limit okuma ve yazma.
//! - [`single_instance`] / [`acquire_named_mutex`]: `Global\KendiDPI` adlı Windows mutex'i.
//! - Konsol yardımcıları: `SetConsoleCtrlHandler`, UTF-8 kod sayfası, `--hidden` gizleme,
//!   yerel saat (`GetLocalTime`) ve `selftest` TLS/tasklist yardımcıları.
//!
//! Python'dan bilinçli farklar:
//! - [`parse_hop_limit`] İngilizce `Default Hop Limit : N` ve `N hops` kalıplarına ek olarak
//!   Türkçe Windows `netsh` çıktısını (`Varsayılan Atlama Sınırı : N atlama`) da ayrıştırır.
//! - [`single_instance`] bir RAII [`InstanceGuard`] döner; süreç çıkarken (veya nesne
//!   bırakıldığında) mutex tanıtıcısı `CloseHandle` ile düzgünce kapatılır.
//! - `system_hop_limits` Aşama 2'de doğrudan `netsh` yolunu kullanır (Aşama 3'te `winnet.rs`
//!   eklenince önce `GetIpStatisticsEx` denenebilir).

use kendidpi_core::hotspot::HopLimits;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// İkinci örneği engellemek için kullanılan Windows adlı mutex adı (Python: `"Global\\KendiDPI"`).
pub const MUTEX_NAME: &str = "Global\\KendiDPI";

// ============================================================================ yönetici kontrolü

/// Mevcut süreç yönetici yetkisiyle mi çalışıyor? (Python: `is_admin`, satır 560-564).
#[cfg(windows)]
pub fn is_admin() -> bool {
    // SAFETY: `IsUserAnAdmin` parametre almaz ve işlem belirtecinin yönetici grubunda
    // olup olmadığını `BOOL` olarak döndürür.
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
pub fn is_admin() -> bool {
    false
}

// ============================================================================ netsh hop limits

/// `netsh int <ipv4|ipv6> show global` çıktısından varsayılan hop limit / TTL değerini
/// okuyan saf ayrıştırıcı (Python: `system_hop_limits`, satır 583-585).
///
/// Önce Python'daki iki İngilizce kalıbı dener:
/// 1. `Default Hop Limit\s*:\s*(\d+)`
/// 2. `(\d+)\s*hops`
/// Bunlar eşleşmezse Türkçe Windows çıktısı için `Atlama ... : (\d+)` ve `(\d+)\s*atlama`
/// kalıplarını dener.
pub fn parse_hop_limit(output: &str) -> Option<u32> {
    // 1) "Default Hop Limit\s*:\s*(\d+)"
    if let Some(v) = parse_after_label(output, "Default Hop Limit") {
        return Some(v);
    }
    // 2) "(\d+)\s*hops"
    if let Some(v) = parse_before_unit(output, "hops") {
        return Some(v);
    }
    // 3) Türkçe Windows: "Varsayılan Atlama Sınırı : 65 atlama" (OEM bozuk UTF-8 dahil)
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("atlama") {
            if let Some((_, rhs)) = line.split_once(':') {
                if let Some(v) = leading_u32(rhs) {
                    return Some(v);
                }
            }
        }
    }
    if let Some(v) = parse_before_unit(&output.to_ascii_lowercase(), "atlama") {
        return Some(v);
    }
    None
}

fn parse_after_label(text: &str, label: &str) -> Option<u32> {
    let mut rest = text;
    while let Some(idx) = rest.find(label) {
        let after = &rest[idx + label.len()..];
        let trimmed = after.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            if let Some(v) = leading_u32(after_colon) {
                return Some(v);
            }
        }
        rest = &rest[idx + label.len()..];
    }
    None
}

fn parse_before_unit(text: &str, unit: &str) -> Option<u32> {
    let mut offset = 0;
    while let Some(rel) = text[offset..].find(unit) {
        let pos = offset + rel;
        let before = text[..pos].trim_end();
        let digit_start = before
            .bytes()
            .rposition(|b| !b.is_ascii_digit())
            .map_or(0, |i| i + 1);
        let digits = &before[digit_start..];
        if !digits.is_empty() {
            if let Ok(v) = digits.parse::<u32>() {
                return Some(v);
            }
        }
        offset = pos + unit.len();
    }
    None
}

fn leading_u32(s: &str) -> Option<u32> {
    let t = s.trim_start();
    let end = t.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(t.len());
    if end == 0 {
        return None;
    }
    t[..end].parse::<u32>().ok()
}

fn read_netsh_hop_limit(family: &str) -> Option<u32> {
    let out = Command::new("netsh")
        .args(["int", family, "show", "global"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    parse_hop_limit(&text)
}

/// Sistemin IPv4 ve IPv6 varsayılan TTL / hop limit değerlerini `netsh` ile okur
/// (Python: `system_hop_limits`, satır 567-588).
pub fn system_hop_limits() -> HopLimits {
    HopLimits {
        ipv4: read_netsh_hop_limit("ipv4"),
        ipv6: read_netsh_hop_limit("ipv6"),
    }
}

/// Tek bir IP ailesinin (`"ipv4"` veya `"ipv6"`) varsayılan hop limitini `netsh` ile ayarlar.
///
/// Yönetici yetkisi gerektirir.
pub fn set_system_hop_limit_family(family: &str, ttl: u8) -> io::Result<()> {
    let arg = format!("defaultcurhoplimit={ttl}");
    let _ = Command::new("netsh")
        .args(["int", family, "set", "glob", &arg])
        .output()?;
    Ok(())
}

/// Hem IPv4 hem IPv6 için sistem varsayılan TTL / hop limitini `netsh` ile ayarlar
/// (Python: `set_system_hop_limits`, satır 591-594). Yönetici yetkisi gerektirir.
pub fn set_system_hop_limits(ttl: u8) -> io::Result<()> {
    let mut first_err: Option<io::Error> = None;
    for fam in ["ipv4", "ipv6"] {
        if let Err(e) = set_system_hop_limit_family(fam, ttl) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Önceden kaydedilmiş sistem hop limitlerini (değiştirilmiş aileler için) geri yükler.
pub fn restore_system_hop_limits(orig: HopLimits, applied_ttl: u8) {
    let applied = u32::from(applied_ttl);
    for (fam, val) in [("ipv4", orig.ipv4), ("ipv6", orig.ipv6)] {
        if let Some(old) = val {
            if old != applied && (1..=255).contains(&old) {
                if let Err(e) = set_system_hop_limit_family(fam, old as u8) {
                    log::warn!("Sistem {fam} TTL'i ({old}) geri yüklenemedi: {e}");
                }
            }
        }
    }
}

// ============================================================================ tek örnek (mutex)

/// Açık bir Windows adlı mutex tanıtıcısı; bırakıldığında (`Drop`) kapatılır.
#[derive(Debug)]
pub struct InstanceGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: `CreateMutexW` `bInitialOwner = 0` (sahiplik alınmadan) çağrılır; tanıtıcı yalnızca
// çekirdek nesnesini canlı tutmak için saklanır ve herhangi bir iş parçacığında `CloseHandle`
// ile kapatılabilir.
unsafe impl Send for InstanceGuard {}

#[cfg(windows)]
impl Drop for InstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle`, `CreateMutexW` tarafından döndürülen geçerli ve henüz
            // kapatılmamış bir çekirdek tanıtıcısıdır.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

/// Verilen adla Windows mutex'i oluşturur. Aynı adda bir mutex zaten varsa `None` döner.
///
/// Testlerde yönetici izni gerektirmeyen `"Local\\..."` adlarıyla doğrudan test edilebilir.
#[cfg(windows)]
pub fn acquire_named_mutex(name: &str) -> Option<InstanceGuard> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let wide: Vec<u16> = OsStr::new(name).encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` NUL sonlu geçerli bir UTF-16 dizesidir; güvenlik özniteliği NULL,
    // `bInitialOwner = 0` (FALSE).
    let handle = unsafe { CreateMutexW(ptr::null(), 0, wide.as_ptr()) };
    // SAFETY: `GetLastError` aynı iş parçacığındaki son Win32 çağrısının hata kodunu döner.
    let err = unsafe { GetLastError() };
    if handle.is_null() {
        // Python'daki davranışa paralel: `ERROR_ALREADY_EXISTS` (183) dışındaki beklenmeyen
        // hatalarda (ör. yükseltilmiş örneğe karşı yönetici olmayan süreçte ERROR_ACCESS_DENIED)
        // çağıranın yönetici kontrolüne ulaşabilmesi için fail-open davranılır.
        return Some(InstanceGuard { handle: ptr::null_mut() });
    }
    if err == ERROR_ALREADY_EXISTS {
        // SAFETY: `handle` geçerli bir tanıtıcıdır; ikinci örnek olduğumuz için hemen kapatılır.
        unsafe {
            CloseHandle(handle);
        }
        return None;
    }
    Some(InstanceGuard { handle })
}

#[cfg(not(windows))]
pub fn acquire_named_mutex(_name: &str) -> Option<InstanceGuard> {
    Some(InstanceGuard {})
}

/// Aynı anda iki KendiDPI çalışmasını engeller (`Global\KendiDPI` mutex'i).
/// Zaten çalışan başka bir örnek varsa `None` döner (Python: `single_instance`, satır 693-704).
pub fn single_instance() -> Option<InstanceGuard> {
    acquire_named_mutex(MUTEX_NAME)
}

// ============================================================================ konsol / Ctrl+C / saat

#[cfg(windows)]
mod ctrl_c {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use windows_sys::Win32::System::Console::{
        SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
    };

    static STOP_FLAG: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);
    static REGISTERED: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn handler(ctrl_type: u32) -> i32 {
        if matches!(ctrl_type, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT) {
            if let Ok(guard) = STOP_FLAG.try_lock() {
                if let Some(ref flag) = *guard {
                    flag.store(true, Ordering::Release);
                }
            }
            return 1; // TRUE: olay yakalandı, ana döngü düzgünce kapatacak
        }
        0
    }

    pub fn install(stop: Arc<AtomicBool>) -> io::Result<()> {
        *STOP_FLAG.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop);
        if !REGISTERED.swap(true, Ordering::AcqRel) {
            // SAFETY: `handler` geçerli `PHANDLER_ROUTINE` imzasındadır.
            let ok = unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
            if ok == 0 {
                REGISTERED.store(false, Ordering::Release);
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

/// Windows konsolunda Ctrl+C / Ctrl+Break / pencere kapatma olaylarını yakalar ve
/// `stop` bayrağını `true` yapar (`SetConsoleCtrlHandler`).
#[cfg(windows)]
pub fn install_ctrl_handler(stop: Arc<AtomicBool>) -> io::Result<()> {
    ctrl_c::install(stop)
}

#[cfg(not(windows))]
pub fn install_ctrl_handler(_stop: Arc<AtomicBool>) -> io::Result<()> {
    Ok(())
}

/// Windows konsol çıktısını UTF-8 (CP 65001) yapar (Türkçe karakterler için).
#[cfg(windows)]
pub fn setup_utf8_console() {
    // SAFETY: `SetConsoleOutputCP(65001)` yalnızca bu sürecin konsol çıktı kod sayfasını ayarlar.
    unsafe {
        let _ = windows_sys::Win32::System::Console::SetConsoleOutputCP(65001);
    }
}

#[cfg(not(windows))]
pub fn setup_utf8_console() {}

/// `--hidden` verildiğinde konsol penceresini gizler (Python: satır 1439-1445).
#[cfg(windows)]
pub fn hide_console_window() {
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};

    // SAFETY: `GetConsoleWindow` mevcut sürecin konsol HWND'sini veya NULL döner;
    // NULL değilse `ShowWindow(hwnd, SW_HIDE)` ile gizlenir.
    unsafe {
        let hwnd = GetConsoleWindow();
        if !hwnd.is_null() {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
    }
}

#[cfg(not(windows))]
pub fn hide_console_window() {}

/// Yerel tarih ve saati `(yıl, ay, gün, saat, dakika, saniye)` olarak döner.
#[cfg(windows)]
pub fn local_datetime_parts() -> (i32, u32, u32, u32, u32, u32) {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;

    let mut st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    // SAFETY: `st` geçerli bir `SYSTEMTIME` yığın değişkenidir.
    unsafe {
        GetLocalTime(&mut st);
    }
    (
        i32::from(st.wYear),
        u32::from(st.wMonth),
        u32::from(st.wDay),
        u32::from(st.wHour),
        u32::from(st.wMinute),
        u32::from(st.wSecond),
    )
}

#[cfg(not(windows))]
pub fn local_datetime_parts() -> (i32, u32, u32, u32, u32, u32) {
    (1970, 1, 1, 0, 0, 0)
}

// ============================================================================ selftest yardımcıları

/// Belirtilen sunucuya (veya doğrudan IP'ye, `host` SNI ile) TLS 443 üzerinden `HEAD /`
/// gönderip ilk yanıt satırını ve geçen süreyi döner (Python: `_tls_test`, satır 920-927).
pub fn tls_head_check(
    host: &str,
    ip: Option<Ipv4Addr>,
    timeout: Duration,
) -> io::Result<(String, Duration)> {
    let t0 = Instant::now();
    let addr: SocketAddr = match ip {
        Some(v4) => SocketAddr::from((v4, 443)),
        None => (host, 443)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "adres çözümlenemedi"))?,
    };
    let tcp = TcpStream::connect_timeout(&addr, timeout)?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let connector = native_tls::TlsConnector::new().map_err(io::Error::other)?;
    let mut tls = connector.connect(host, tcp).map_err(io::Error::other)?;
    let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes())?;
    let mut buf = [0u8; 64];
    let n = tls.read(&mut buf)?;
    let text = String::from_utf8_lossy(&buf[..n]);
    let first = text.split("\r\n").next().unwrap_or("").to_string();
    Ok((first, t0.elapsed()))
}

/// `tasklist` çıktısını küçük harf metin olarak döner (`selftest` çakışma kontrolü).
pub fn running_tasklist_lower() -> io::Result<String> {
    let out = Command::new("tasklist").output()?;
    Ok(String::from_utf8_lossy(&out.stdout).to_ascii_lowercase())
}
