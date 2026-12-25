//! WinDivert 2.x için ince FFI sarmalayıcısı.
//!
//! `WinDivert.dll` çalışma anında exe'nin bulunduğu klasörden `libloading` ile yüklenir;
//! DLL veya `WinDivert64.sys` eksikse ya da 1.x sürümü konulduysa Python'daki Türkçe hata
//! mesajları döndürülür.
//!
//! Python'dan bilinçli farklar:
//! - `WinDivert::open(filtre, katman, oncelik, bayraklar)` parametre sırası C API'sine
//!   (`WinDivertOpen`) göredir (Python'da `layer` sondaydı).
//! - `recv` kapatma/iptal durumunda (hata 995, 232, 6 veya `shutdown()` sonrası) Python'daki
//!   `None` yerine `std::io::Read` geleneğine uygun olarak `Ok((0, Adres::yeni()))` döner.
//! - `shutdown()` yalnızca `WinDivertShutdown` çağırır (idempotent); `WinDivertClose` ise
//!   yalnızca `Drop`'ta çağrılır. Böylece `Arc<WinDivert>` ile paylaşılan bir handle'da başka
//!   iş parçacığı `recv`/`send` içindeyken handle kapatılma (use-after-close) yarışı olmaz.

use libloading::Library;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

// ============================================================================ sabitler

/// Ağ katmanı (`WINDIVERT_LAYER_NETWORK`): yerel makineden çıkan/giren paketler.
pub const LAYER_NETWORK: u32 = 0;
/// Yönlendirme katmanı (`WINDIVERT_LAYER_NETWORK_FORWARD`): WSL / sanal makine gibi
/// aktarılan paketler.
pub const LAYER_NETWORK_FORWARD: u32 = 1;
/// Akış katmanı (`WINDIVERT_LAYER_FLOW`).
pub const LAYER_FLOW: u32 = 2;
/// Soket katmanı (`WINDIVERT_LAYER_SOCKET`).
pub const LAYER_SOCKET: u32 = 3;
/// Yansıtma katmanı (`WINDIVERT_LAYER_REFLECT`).
pub const LAYER_REFLECT: u32 = 4;

/// Yalnızca izle, paketi durdurma (`WINDIVERT_FLAG_SNIFF`).
pub const FLAG_SNIFF: u64 = 0x0001;
/// Eşleşen paketleri doğrudan düşür (`WINDIVERT_FLAG_DROP`).
pub const FLAG_DROP: u64 = 0x0002;
/// Yalnızca alma (`WINDIVERT_FLAG_RECV_ONLY`).
pub const FLAG_RECV_ONLY: u64 = 0x0004;
/// Yalnızca gönderme (`WINDIVERT_FLAG_SEND_ONLY`).
pub const FLAG_SEND_ONLY: u64 = 0x0008;
/// Sürücü yüklü değilse kurmaya çalışma (`WINDIVERT_FLAG_NO_INSTALL`).
pub const FLAG_NO_INSTALL: u64 = 0x0010;
/// Parçalanmış paketleri de yakala (`WINDIVERT_FLAG_FRAGMENTS`).
pub const FLAG_FRAGMENTS: u64 = 0x0020;

/// Yalnızca almayı kapat (`WINDIVERT_SHUTDOWN_RECV`).
pub const SHUTDOWN_RECV: u32 = 0x1;
/// Yalnızca göndermeyi kapat (`WINDIVERT_SHUTDOWN_SEND`).
pub const SHUTDOWN_SEND: u32 = 0x2;
/// Hem almayı hem göndermeyi kapat (`WINDIVERT_SHUTDOWN_BOTH`).
pub const SHUTDOWN_BOTH: u32 = 0x3;

/// `sizeof(WINDIVERT_ADDRESS)` (WinDivert 2.x).
pub const ADDR_SIZE: usize = 80;
/// Bir IP paketinin alabileceği en büyük uzunluk.
pub const MAX_PACKET: usize = 0xFFFF;

/// Sık görülen Windows / WinDivert hata kodlarının Türkçe açıklamaları.
pub const WINDIVERT_ERRORS: &[(u32, &str)] = &[
    (2, "WinDivert64.sys bulunamadı. WinDivert.dll ile aynı klasörde olmalı."),
    (5, "Erişim reddedildi. Programı YÖNETİCİ olarak çalıştır."),
    (87, "Geçersiz filtre/parametre. WinDivert sürümü 2.x olmalı."),
    (
        577,
        "Sürücü imzası doğrulanamadı (Güvenli Önyükleme / imza sorunu). WinDivert 2.2.x kullan.",
    ),
    (
        654,
        "Daha önce farklı sürüm bir WinDivert sürücüsü yüklü (ör. eski GoodbyeDPI). \
         Bilgisayarı yeniden başlat veya 'sc stop WinDivert' çalıştır.",
    ),
    (1060, "WinDivert servisi yok/yüklenemedi."),
    (
        1275,
        "Sürücü engellendi. Windows 'Bellek bütünlüğü' (Çekirdek yalıtımı) veya \
         'Savunmasız sürücü engelleme listesi' WinDivert'i engelliyor olabilir.",
    ),
    (1753, "Base Filtering Engine (BFE) servisi kapalı. 'sc start BFE' çalıştır."),
];

/// Verilen Windows hata kodu için Türkçe açıklama (bilinmiyorsa `"Bilinmeyen hata"`).
pub fn hata_mesaji(kod: u32) -> &'static str {
    WINDIVERT_ERRORS
        .iter()
        .find(|&&(k, _)| k == kod)
        .map_or("Bilinmeyen hata", |&(_, m)| m)
}

/// Bir WinDivert C çağrısının başarısız olması.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinDivertError {
    pub func: &'static str,
    pub code: u32,
}

impl WinDivertError {
    pub const fn new(func: &'static str, code: u32) -> Self {
        Self { func, code }
    }

    pub fn mesaj(&self) -> &'static str {
        hata_mesaji(self.code)
    }
}

impl fmt::Display for WinDivertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} başarısız (hata {}): {}", self.func, self.code, self.mesaj())
    }
}

impl std::error::Error for WinDivertError {}

impl From<WinDivertError> for io::Error {
    fn from(err: WinDivertError) -> Self {
        let kind = match err.code {
            2 => io::ErrorKind::NotFound,
            5 => io::ErrorKind::PermissionDenied,
            87 => io::ErrorKind::InvalidInput,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, err)
    }
}

// ============================================================================ WINDIVERT_ADDRESS

// Bayt 8..12 içindeki bit alanlarının maskeleri (WinDivert 2.x windivert.h, little-endian MSVC):
//   bit  0..=7 : UINT32 Layer:8        (katman: 0=NETWORK, 1=NETWORK_FORWARD, ...)
//   bit  8..=15: UINT32 Event:8        (olay türü)
//   bit 16     : UINT32 Sniffed:1      (kopyalandı mı, durdurulmadı mı)
//   bit 17     : UINT32 Outbound:1     (1=giden, 0=gelen)
//   bit 18     : UINT32 Loopback:1     (1=loopback)
//   bit 19     : UINT32 Impostor:1     (1=enjekte / impostor paket)
//   bit 20     : UINT32 IPv6:1         (1=IPv6, 0=IPv4)
//   bit 21     : UINT32 IPChecksum:1   (1=IPv4 başlık checksum'ı geçerli)
//   bit 22     : UINT32 TCPChecksum:1  (1=TCP checksum'ı geçerli)
//   bit 23     : UINT32 UDPChecksum:1  (1=UDP checksum'ı geçerli)
//   bit 24..=31: UINT32 Reserved1:8
const BIT_SNIFFED: u32 = 1 << 16;
const BIT_OUTBOUND: u32 = 1 << 17;
const BIT_LOOPBACK: u32 = 1 << 18;
const BIT_IMPOSTOR: u32 = 1 << 19;
const BIT_IPV6: u32 = 1 << 20;
const BIT_IP_CHECKSUM: u32 = 1 << 21;
const BIT_TCP_CHECKSUM: u32 = 1 << 22;
const BIT_UDP_CHECKSUM: u32 = 1 << 23;

/// WinDivert 2.x `WINDIVERT_ADDRESS` yapısı (80 bayt, 8 bayt hizalı).
///
/// Bellek düzeni (`windivert.h`, WinDivert 2.2 x86_64 Windows, little-endian):
/// - `0..8`   (`i64`): `Timestamp` (`QueryPerformanceCounter` saati)
/// - `8..12`  (`u32`): bit alanları (`Layer:8`, `Event:8`, `Sniffed:1`, `Outbound:1`,
///   `Loopback:1`, `Impostor:1`, `IPv6:1`, `IPChecksum:1`, `TCPChecksum:1`, `UDPChecksum:1`,
///   `Reserved1:8`)
/// - `12..16` (`u32`): `Reserved2`
/// - `16..80` (`[u8; 64]`): katman verisi birleşimi (`union`):
///   - `WINDIVERT_DATA_NETWORK` (`NETWORK` / `NETWORK_FORWARD` katmanları):
///     - `16..20` (`u32`): `IfIdx` (arayüz indeksi)
///     - `20..24` (`u32`): `SubIfIdx` (alt arayüz indeksi)
///   - kalan alan (`Reserved3[64]` sonuna kadar)
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adres {
    raw: [u8; ADDR_SIZE],
}

const _: () = assert!(std::mem::size_of::<Adres>() == ADDR_SIZE);
const _: () = assert!(std::mem::align_of::<Adres>() == 8);

impl Default for Adres {
    fn default() -> Self {
        Self::yeni()
    }
}

impl Adres {
    /// Sıfırlanmış 80 baytlık adres.
    pub const fn yeni() -> Self {
        Self { raw: [0; ADDR_SIZE] }
    }

    pub const fn from_bytes(raw: [u8; ADDR_SIZE]) -> Self {
        Self { raw }
    }

    pub const fn as_bytes(&self) -> &[u8; ADDR_SIZE] {
        &self.raw
    }

    pub fn as_bytes_mut(&mut self) -> &mut [u8; ADDR_SIZE] {
        &mut self.raw
    }

    fn flags_u32(&self) -> u32 {
        u32::from_le_bytes([self.raw[8], self.raw[9], self.raw[10], self.raw[11]])
    }

    fn set_flags_u32(&mut self, v: u32) {
        self.raw[8..12].copy_from_slice(&v.to_le_bytes());
    }

    fn bit(&self, mask: u32) -> bool {
        (self.flags_u32() & mask) != 0
    }

    fn set_bit(&mut self, mask: u32, val: bool) {
        let mut f = self.flags_u32();
        if val {
            f |= mask;
        } else {
            f &= !mask;
        }
        self.set_flags_u32(f);
    }

    /// `Timestamp` (bayt `0..8`, `i64`).
    pub fn timestamp(&self) -> i64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.raw[0..8]);
        i64::from_le_bytes(b)
    }

    pub fn set_timestamp(&mut self, ts: i64) {
        self.raw[0..8].copy_from_slice(&ts.to_le_bytes());
    }

    /// `Layer` (bayt 8, bit `0..=7`).
    pub fn layer(&self) -> u8 {
        self.raw[8]
    }

    pub fn set_layer(&mut self, layer: u8) {
        self.raw[8] = layer;
    }

    /// `Event` (bayt 9, bit `8..=15`).
    pub fn event(&self) -> u8 {
        self.raw[9]
    }

    pub fn set_event(&mut self, event: u8) {
        self.raw[9] = event;
    }

    /// `Sniffed` (bit 16).
    pub fn sniffed(&self) -> bool {
        self.bit(BIT_SNIFFED)
    }

    pub fn set_sniffed(&mut self, v: bool) {
        self.set_bit(BIT_SNIFFED, v);
    }

    /// `Outbound` (bit 17): `true` ise giden, `false` ise gelen paket.
    pub fn outbound(&self) -> bool {
        self.bit(BIT_OUTBOUND)
    }

    pub fn set_outbound(&mut self, v: bool) {
        self.set_bit(BIT_OUTBOUND, v);
    }

    /// `Loopback` (bit 18).
    pub fn loopback(&self) -> bool {
        self.bit(BIT_LOOPBACK)
    }

    pub fn set_loopback(&mut self, v: bool) {
        self.set_bit(BIT_LOOPBACK, v);
    }

    /// `Impostor` (bit 19).
    pub fn impostor(&self) -> bool {
        self.bit(BIT_IMPOSTOR)
    }

    pub fn set_impostor(&mut self, v: bool) {
        self.set_bit(BIT_IMPOSTOR, v);
    }

    /// `IPv6` (bit 20).
    pub fn ipv6(&self) -> bool {
        self.bit(BIT_IPV6)
    }

    pub fn set_ipv6(&mut self, v: bool) {
        self.set_bit(BIT_IPV6, v);
    }

    /// `IPChecksum` (bit 21).
    pub fn ip_checksum(&self) -> bool {
        self.bit(BIT_IP_CHECKSUM)
    }

    pub fn set_ip_checksum(&mut self, v: bool) {
        self.set_bit(BIT_IP_CHECKSUM, v);
    }

    /// `TCPChecksum` (bit 22).
    pub fn tcp_checksum(&self) -> bool {
        self.bit(BIT_TCP_CHECKSUM)
    }

    pub fn set_tcp_checksum(&mut self, v: bool) {
        self.set_bit(BIT_TCP_CHECKSUM, v);
    }

    /// `UDPChecksum` (bit 23).
    pub fn udp_checksum(&self) -> bool {
        self.bit(BIT_UDP_CHECKSUM)
    }

    pub fn set_udp_checksum(&mut self, v: bool) {
        self.set_bit(BIT_UDP_CHECKSUM, v);
    }

    /// `Network.IfIdx` (bayt `16..20`, `u32`).
    pub fn if_idx(&self) -> u32 {
        u32::from_le_bytes([self.raw[16], self.raw[17], self.raw[18], self.raw[19]])
    }

    pub fn set_if_idx(&mut self, v: u32) {
        self.raw[16..20].copy_from_slice(&v.to_le_bytes());
    }

    /// `Network.SubIfIdx` (bayt `20..24`, `u32`).
    pub fn sub_if_idx(&self) -> u32 {
        u32::from_le_bytes([self.raw[20], self.raw[21], self.raw[22], self.raw[23]])
    }

    pub fn set_sub_if_idx(&mut self, v: u32) {
        self.raw[20..24].copy_from_slice(&v.to_le_bytes());
    }

    /// Giden paketin adresini "gelen" olarak işaretlenmiş bir kopyaya çevirir
    /// (`Outbound = 0`, `Loopback = 0`; arayüz indeksleri ve diğer alanlar korunur).
    /// Python'daki `_inbound_addr`'in birebir karşılığıdır.
    pub fn gelen_yap(&self) -> Self {
        let mut kopya = *self;
        kopya.set_outbound(false);
        kopya.set_loopback(false);
        kopya
    }
}

// ============================================================================ DLL yükleme

type FnOpen = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> *mut c_void;
type FnRecv =
    unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut u32, *mut Adres) -> c_int;
type FnSend =
    unsafe extern "C" fn(*mut c_void, *const c_void, u32, *mut u32, *const Adres) -> c_int;
type FnShutdown = unsafe extern "C" fn(*mut c_void, u32) -> c_int;
type FnClose = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnCalcChecksums =
    unsafe extern "C" fn(*mut c_void, u32, *mut Adres, u64) -> c_int;
type FnCompileFilter = unsafe extern "C" fn(
    *const c_char,
    u32,
    *mut c_char,
    u32,
    *mut *const c_char,
    *mut u32,
) -> c_int;

/// Yüklenmiş `WinDivert.dll` ve çözümlenmiş C fonksiyon işaretçileri.
///
/// `_lib` alanı tüm fonksiyon işaretçilerinin yaşam süresini garanti eder; `WinDivert`
/// örnekleri bu yapıyı `Arc<WinDivertDll>` ile tutar.
pub struct WinDivertDll {
    // `_lib` her zaman bu yapı yaşadığı sürece bellekte kalır; böylece aşağıdaki
    // fonksiyon işaretçileri geçerliliğini yitirmez.
    _lib: Library,
    open: FnOpen,
    recv: FnRecv,
    send: FnSend,
    shutdown: FnShutdown,
    close: FnClose,
    calc_checksums: FnCalcChecksums,
    compile_filter: FnCompileFilter,
}

impl fmt::Debug for WinDivertDll {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinDivertDll").finish_non_exhaustive()
    }
}

fn sembol_al<T: Copy>(lib: &Library, ad: &[u8], ozel_hata: Option<&str>) -> io::Result<T> {
    // SAFETY: `lib` geçerli bir `WinDivert.dll` kütüphanesidir; aranan sembollerin C imzaları
    // `windivert.h` (2.x) ile birebir eşleşir ve dönen fonksiyon işaretçisi yalnızca `lib`'i
    // elinde tutan `WinDivertDll` yaşadığı sürece çağrılır.
    unsafe { lib.get::<T>(ad) }.map(|s| *s).map_err(|e| match ozel_hata {
        Some(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
        None => io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "WinDivert.dll içinde '{}' sembolü bulunamadı: {e}",
                String::from_utf8_lossy(ad).trim_end_matches('\0')
            ),
        ),
    })
}

/// Kabul edilen WinDivert dosyalarının SHA-256 özetleri: (DLL, sürücü). Yeni bir WinDivert
/// sürümüne geçerken resmî paketin özetleri buraya eklenir.
pub const BILINEN_DOSYALAR: &[(&str, &str)] = &[(
    "6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e",
    "e69b5ba3f0cd6cfb2983e442636e7f0b342b61b15264b0328317d4559c82cf50",
)];

/// Dosyalar yönetici yetkisiyle (sürücü ise çekirdekte) çalışır: programla gelenler değilse
/// yüklenmez.
fn dosyalari_dogrula(dll: &Path, sys: &Path) -> io::Result<()> {
    let ozet = |p: &Path| kendidpi_core::imza::sha256_dosya(p);
    let (d, s) = (ozet(dll)?, ozet(sys)?);
    if BILINEN_DOSYALAR.iter().any(|(a, b)| *a == d && *b == s) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "WinDivert dosyaları programla gelenler değil (bozulmuş ya da değiştirilmiş), yüklenmedi: {}\n\
             Ayarlayıcı ile \"DPI aracını kur\" seçeneğini yeniden çalıştır.",
            dll.parent().unwrap_or(dll).display()
        ),
    ))
}

impl WinDivertDll {
    /// Verilen klasördeki `WinDivert.dll` (ve yanındaki `WinDivert64.sys`) dosyalarını doğrular
    /// ve DLL'i yükler.
    pub fn load_from_dir(klasor: &Path) -> io::Result<Self> {
        if !cfg!(windows) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Bu araç sadece Windows'ta çalışır.",
            ));
        }
        let dll_yolu = klasor.join("WinDivert.dll");
        let sys_yolu = klasor.join("WinDivert64.sys");
        if !dll_yolu.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "WinDivert.dll bulunamadı: {}\n\
                     Program eksik kopyalanmış: Ayarlayıcı ile \"DPI aracını kur\" seçeneğini çalıştır.",
                    dll_yolu.display()
                ),
            ));
        }
        if !sys_yolu.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("WinDivert64.sys bulunamadı: {}", sys_yolu.display()),
            ));
        }
        dosyalari_dogrula(&dll_yolu, &sys_yolu)?;

        // SAFETY: `dll_yolu` uygulama klasöründeki `WinDivert.dll` dosyasıdır; Windows
        // `LoadLibraryW` ile yüklenir ve DLL'in `DllMain` başlatması işletim sistemi tarafından
        // yürütülür.
        let lib = unsafe { Library::new(&dll_yolu) }.map_err(|e| {
            io::Error::other(format!("WinDivert.dll yüklenemedi ({}): {e}", dll_yolu.display()))
        })?;

        // 1.x sürümü kontrolü Python'daki gibi `WinDivertHelperCompileFilter` üzerinden yapılır.
        let compile_filter: FnCompileFilter = sembol_al(
            &lib,
            b"WinDivertHelperCompileFilter\0",
            Some(
                "Bu WinDivert.dll 1.x sürümü. WinDivert 2.x gerekli \
                 (güncel GoodbyeDPI içindeki DLL 2.2.x'tir).",
            ),
        )?;
        let open: FnOpen = sembol_al(&lib, b"WinDivertOpen\0", None)?;
        let recv: FnRecv = sembol_al(&lib, b"WinDivertRecv\0", None)?;
        let send: FnSend = sembol_al(&lib, b"WinDivertSend\0", None)?;
        let shutdown: FnShutdown = sembol_al(&lib, b"WinDivertShutdown\0", None)?;
        let close: FnClose = sembol_al(&lib, b"WinDivertClose\0", None)?;
        let calc_checksums: FnCalcChecksums =
            sembol_al(&lib, b"WinDivertHelperCalcChecksums\0", None)?;

        Ok(Self {
            _lib: lib,
            open,
            recv,
            send,
            shutdown,
            close,
            calc_checksums,
            compile_filter,
        })
    }

    /// Çalışan exe'nin bulunduğu klasörü bulur ve oradan `WinDivert.dll`'i yükler.
    pub fn load_from_exe_dir() -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let klasor: PathBuf = exe
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "exe klasörü bulunamadı"))?
            .to_path_buf();
        Self::load_from_dir(&klasor)
    }

    /// Filtre sözdizimini `WinDivertHelperCompileFilter` ile doğrular
    pub fn filter_ok(&self, filtre: &str, katman: u32) -> io::Result<(bool, String, u32)> {
        let c_filtre = CString::new(filtre).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Filtre NUL baytı içeremez.")
        })?;
        let mut err_ptr: *const c_char = ptr::null();
        let mut pos: u32 = 0;
        // SAFETY: `c_filtre` NUL ile sonlanan geçerli bir C dizesidir; `object` NULL ve
        // `objLen` 0 geçilerek yalnızca doğrulama yapılır. `err_ptr` ve `pos` geçerli yığın
        // işaretçileridir.
        let ok = unsafe {
            (self.compile_filter)(c_filtre.as_ptr(), katman, ptr::null_mut(), 0, &mut err_ptr, &mut pos)
        };
        let err_str = if err_ptr.is_null() {
            String::new()
        } else {
            // SAFETY: WinDivert `errorStr` için DLL içinde statik, NUL ile sonlanan ASCII
            // dizesi döndürür; `_lib` hâlâ yüklüdür.
            unsafe { CStr::from_ptr(err_ptr) }.to_string_lossy().into_owned()
        };
        Ok((ok != 0, err_str, pos))
    }
}

static GLOBAL_DLL: OnceLock<Arc<WinDivertDll>> = OnceLock::new();
static GLOBAL_DLL_KILIT: Mutex<()> = Mutex::new(());

fn son_os_hatasi() -> u32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

// ============================================================================ WinDivert handle

/// Açık bir WinDivert 2.x oturumu (handle).
///
/// Birden çok iş parçacığı arasında `Arc<WinDivert>` ile güvenle paylaşılabilir: bir iş
/// parçacığı `recv` içinde beklerken diğerleri `send` veya `shutdown` çağırabilir. Handle
/// yalnızca son sahiplik bırakıldığında (`Drop`) kapatılır.
pub struct WinDivert {
    dll: Arc<WinDivertDll>,
    handle: *mut c_void,
    closed: AtomicBool,
}

// SAFETY: `WinDivertDll` yalnızca salt-okunur fonksiyon işaretçileri ve `Send + Sync` olan
// `libloading::Library` taşır. `handle` bir Windows çekirdek nesnesi tanıtıcısıdır; WinDivert
// 2.x API'si açık bir handle üzerinde eşzamanlı `WinDivertRecv`, `WinDivertSend` ve
// `WinDivertShutdown` çağrılarının iş parçacığı güvenli olduğunu belgeler. `WinDivertClose`
// yalnızca `&mut self` alan `Drop::drop` içinde çağrıldığı için kapatma yarışı oluşamaz.
unsafe impl Send for WinDivert {}
// SAFETY: Yukarıdaki gerekçeyle eşzamanlı paylaşımlı erişim (`&WinDivert`) güvenlidir.
unsafe impl Sync for WinDivert {}

impl fmt::Debug for WinDivert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinDivert")
            .field("handle", &self.handle)
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl WinDivert {
    /// Exe'nin klasöründen `WinDivert.dll`'i bir kez yükler ve önbellekte tutar.
    pub fn load() -> io::Result<Arc<WinDivertDll>> {
        if let Some(dll) = GLOBAL_DLL.get() {
            return Ok(Arc::clone(dll));
        }
        let _guard = GLOBAL_DLL_KILIT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(dll) = GLOBAL_DLL.get() {
            return Ok(Arc::clone(dll));
        }
        let dll = Arc::new(WinDivertDll::load_from_exe_dir()?);
        let _ = GLOBAL_DLL.set(Arc::clone(&dll));
        Ok(dll)
    }

    /// Filtrenin geçerli olup olmadığını kontrol eder (`WinDivertHelperCompileFilter`).
    pub fn filter_ok(filtre: &str, katman: u32) -> io::Result<(bool, String, u32)> {
        Self::load()?.filter_ok(filtre, katman)
    }

    /// Exe klasöründeki `WinDivert.dll` ile yeni bir WinDivert handle'ı açar.
    pub fn open(filtre: &str, katman: u32, oncelik: i16, bayraklar: u64) -> io::Result<Self> {
        let dll = Self::load()?;
        Self::open_with_dll(dll, filtre, katman, oncelik, bayraklar)
    }

    /// Önceden yüklenmiş bir `WinDivertDll` kullanarak handle açar.
    pub fn open_with_dll(
        dll: Arc<WinDivertDll>,
        filtre: &str,
        katman: u32,
        oncelik: i16,
        bayraklar: u64,
    ) -> io::Result<Self> {
        let c_filtre = CString::new(filtre).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Filtre NUL baytı içeremez.")
        })?;
        // SAFETY: `c_filtre` geçerli bir NUL sonlu C dizesidir; `dll.open` geçerli
        // `WinDivertOpen` işaretçisidir.
        let handle = unsafe { (dll.open)(c_filtre.as_ptr(), katman, oncelik, bayraklar) };
        let invalid = (-1isize) as *mut c_void;
        if handle.is_null() || handle == invalid {
            return Err(WinDivertError::new("WinDivertOpen", son_os_hatasi()).into());
        }
        Ok(Self { dll, handle, closed: AtomicBool::new(false) })
    }

    /// Bir sonraki paketi `buf` içine okur; `(okunan_bayt, adres)` döner.
    ///
    /// Handle `shutdown()` ile kapatıldıysa (hata 995 / 232 / 6 veya `closed == true`)
    /// hata yerine `Ok((0, Adres::yeni()))` döner.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Adres)> {
        let mut addr = Adres::yeni();
        let mut recv_len: u32 = 0;
        let cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `self.handle` açık bir WinDivert handle'ıdır (`Drop` henüz çalışmadı).
        // `buf` en az `cap` bayt yazılabilir bellek gösterir; `recv_len` ve `addr` geçerli,
        // uygun hizalanmış (8 bayt) yığın değişkenleridir.
        let ok = unsafe {
            (self.dll.recv)(
                self.handle,
                buf.as_mut_ptr().cast::<c_void>(),
                cap,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            if self.closed.load(Ordering::Acquire) {
                return Ok((0, Adres::yeni()));
            }
            let code = son_os_hatasi();
            if matches!(code, 995 | 232 | 6) {
                return Ok((0, Adres::yeni()));
            }
            return Err(WinDivertError::new("WinDivertRecv", code).into());
        }
        Ok((recv_len as usize, addr))
    }

    /// Paketin checksum'larını `WinDivertHelperCalcChecksums` ile güncelleyip enjekte eder.
    ///
    /// Çoğu paket (<= 2048 bayt) yığın tamponunda kopyalanır; daha büyük (LSO/jumbo)
    /// paketler için heap tamponu kullanılır.
    pub fn send(&self, pkt: &[u8], addr: &Adres) -> io::Result<usize> {
        let len = u32::try_from(pkt.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Paket boyutu u32 sınırını aşıyor."))?;
        let mut addr_kopya = *addr;
        let mut stack_buf = [0u8; 2048];
        let mut heap_buf: Vec<u8>;
        let buf: &mut [u8] = if pkt.len() <= stack_buf.len() {
            stack_buf[..pkt.len()].copy_from_slice(pkt);
            &mut stack_buf[..pkt.len()]
        } else {
            heap_buf = pkt.to_vec();
            &mut heap_buf
        };
        // SAFETY: `buf` `len` bayt uzunluğunda geçerli, yazılabilir bellektir; `addr_kopya`
        // 8 bayt hizalı 80 baytlık `WINDIVERT_ADDRESS` kopyasıdır.
        unsafe {
            (self.dll.calc_checksums)(
                buf.as_mut_ptr().cast::<c_void>(),
                len,
                &mut addr_kopya,
                0,
            );
        }
        let mut sent: u32 = 0;
        // SAFETY: `self.handle` açık bir WinDivert handle'ıdır; `buf` en az `len` bayt
        // okunabilir, `sent` ve `addr_kopya` geçerli yığın değişkenleridir.
        let ok = unsafe {
            (self.dll.send)(
                self.handle,
                buf.as_ptr().cast::<c_void>(),
                len,
                &mut sent,
                &addr_kopya,
            )
        };
        if ok == 0 {
            return Err(WinDivertError::new("WinDivertSend", son_os_hatasi()).into());
        }
        Ok(sent as usize)
    }

    /// Handle'ın alma ve gönderme kuyruklarını kapatır (`WINDIVERT_SHUTDOWN_BOTH`).
    ///
    /// Başka iş parçacığında `recv` içinde bekleyen çağrıyı uyandırır. Birden çok kez
    /// çağrılabilir; yalnızca ilk çağrı `WinDivertShutdown` yürütür.
    pub fn shutdown(&self) -> io::Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        // SAFETY: `self.handle` açık bir WinDivert handle'ıdır; `WinDivertShutdown` başka
        // iş parçacığından `WinDivertRecv` beklerken çağrılmak üzere tasarlanmıştır.
        let ok = unsafe { (self.dll.shutdown)(self.handle, SHUTDOWN_BOTH) };
        if ok == 0 {
            return Err(WinDivertError::new("WinDivertShutdown", son_os_hatasi()).into());
        }
        Ok(())
    }

    /// `shutdown()` çağrıldı mı?
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Drop for WinDivert {
    fn drop(&mut self) {
        let _ = self.shutdown();
        // SAFETY: `Drop::drop` `&mut self` ile çağrılır; bu handle'a başka hiçbir iş
        // parçacığından erişim kalmamıştır ve `self.dll` alanı bu gövdeden sonra düşer.
        unsafe {
            let _ = (self.dll.close)(self.handle);
        }
    }
}

// ============================================================================ birim testleri

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn adres_boyut_ve_hizalama() {
        assert_eq!(std::mem::size_of::<Adres>(), 80);
        assert_eq!(std::mem::align_of::<Adres>(), 8);
    }

    #[test]
    fn adres_bitleri_ve_indeksler() {
        let mut a = Adres::yeni();
        a.set_timestamp(0x0102_0304_0506_0708);
        a.set_layer(LAYER_NETWORK_FORWARD as u8);
        a.set_event(3);
        a.set_sniffed(true);
        a.set_outbound(true);
        a.set_loopback(true);
        a.set_impostor(true);
        a.set_ipv6(true);
        a.set_ip_checksum(true);
        a.set_tcp_checksum(true);
        a.set_udp_checksum(true);
        a.set_if_idx(12);
        a.set_sub_if_idx(34);

        assert_eq!(a.timestamp(), 0x0102_0304_0506_0708);
        assert_eq!(a.layer(), 1);
        assert_eq!(a.event(), 3);
        assert!(a.sniffed());
        assert!(a.outbound());
        assert!(a.loopback());
        assert!(a.impostor());
        assert!(a.ipv6());
        assert!(a.ip_checksum());
        assert!(a.tcp_checksum());
        assert!(a.udp_checksum());
        assert_eq!(a.if_idx(), 12);
        assert_eq!(a.sub_if_idx(), 34);

        // Ham baytlarda beklenen bit konumları (offset 8..12 little-endian u32)
        let raw = a.as_bytes();
        let flags = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        assert_eq!(flags & 0xFF, 1); // Layer (bit 0..=7)
        assert_eq!((flags >> 8) & 0xFF, 3); // Event (bit 8..=15)
        assert_eq!(flags & (1 << 16), 1 << 16); // Sniffed
        assert_eq!(flags & (1 << 17), 1 << 17); // Outbound
        assert_eq!(flags & (1 << 18), 1 << 18); // Loopback
        assert_eq!(flags & (1 << 19), 1 << 19); // Impostor
        assert_eq!(flags & (1 << 20), 1 << 20); // IPv6
        assert_eq!(flags & (1 << 21), 1 << 21); // IPChecksum
        assert_eq!(flags & (1 << 22), 1 << 22); // TCPChecksum
        assert_eq!(flags & (1 << 23), 1 << 23); // UDPChecksum
        assert_eq!(u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]), 12);
        assert_eq!(u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]), 34);

        // Tek tek sıfırlama diğer bitleri bozmamalı
        a.set_impostor(false);
        assert!(!a.impostor());
        assert!(a.outbound() && a.loopback() && a.ipv6());
    }

    #[test]
    fn gelen_yap_python_inbound_addr_ile_ayni() {
        let mut giden = Adres::yeni();
        giden.set_timestamp(987_654_321);
        giden.set_layer(0);
        giden.set_event(0);
        giden.set_outbound(true);
        giden.set_loopback(true);
        giden.set_impostor(true);
        giden.set_ipv6(true);
        giden.set_udp_checksum(true);
        giden.set_if_idx(7);
        giden.set_sub_if_idx(2);

        let gelen = giden.gelen_yap();
        assert!(!gelen.outbound());
        assert!(!gelen.loopback());
        // Diğer tüm alanlar aynen korunur
        assert_eq!(gelen.timestamp(), giden.timestamp());
        assert!(gelen.impostor());
        assert!(gelen.ipv6());
        assert!(gelen.udp_checksum());
        assert_eq!(gelen.if_idx(), 7);
        assert_eq!(gelen.sub_if_idx(), 2);

        // Python `_inbound_addr` formülüyle bayt bayt karşılaştırma
        let mut beklenen = *giden.as_bytes();
        let mut flags = u32::from_le_bytes([beklenen[8], beklenen[9], beklenen[10], beklenen[11]]);
        flags &= !(1 << 17);
        flags &= !(1 << 18);
        beklenen[8..12].copy_from_slice(&flags.to_le_bytes());
        assert_eq!(gelen.as_bytes(), &beklenen);
    }

    #[test]
    fn hata_mesaji_eslemesi() {
        for &(kod, beklenen) in WINDIVERT_ERRORS {
            assert_eq!(hata_mesaji(kod), beklenen);
        }
        assert!(hata_mesaji(2).contains("WinDivert64.sys"));
        assert!(hata_mesaji(5).contains("YÖNETİCİ"));
        assert!(hata_mesaji(654).contains("sc stop WinDivert"));
        assert!(hata_mesaji(1275).contains("Bellek bütünlüğü"));
        assert!(hata_mesaji(1753).contains("BFE"));
        assert_eq!(hata_mesaji(999_999), "Bilinmeyen hata");

        let e = WinDivertError::new("WinDivertOpen", 5);
        assert_eq!(
            e.to_string(),
            "WinDivertOpen başarısız (hata 5): Erişim reddedildi. Programı YÖNETİCİ olarak çalıştır."
        );
        let io_e: io::Error = e.clone().into();
        assert_eq!(io_e.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(io_e.to_string(), e.to_string());
        assert_eq!(io_e.get_ref().and_then(|r| r.downcast_ref::<WinDivertError>()), Some(&e));
    }

    #[test]
    fn dll_veya_sys_yokken_anlasilir_hata() {
        let bos = tempfile::tempdir().unwrap();
        let err = WinDivertDll::load_from_dir(bos.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let msg = err.to_string();
        assert!(msg.contains("WinDivert.dll bulunamadı"), "{msg}");
        assert!(msg.contains("Ayarlayıcı"), "{msg}");

        // DLL var, WinDivert64.sys yok
        fs::write(bos.path().join("WinDivert.dll"), b"sahte").unwrap();
        let err2 = WinDivertDll::load_from_dir(bos.path()).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::NotFound);
        assert!(err2.to_string().contains("WinDivert64.sys bulunamadı"), "{err2}");

        // İkisi de var ama programla gelenler değil: yönetici yetkisiyle yüklenmemeli
        fs::write(bos.path().join("WinDivert64.sys"), b"sahte").unwrap();
        let err3 = WinDivertDll::load_from_dir(bos.path()).unwrap_err();
        assert!(err3.to_string().contains("programla gelenler değil"), "{err3}");

        // Exe klasöründe (target/debug/...) DLL yokken `WinDivert::open` anlaşılır hata döner
        let err4 = WinDivert::open("true", LAYER_NETWORK, 0, 0).unwrap_err();
        assert_eq!(err4.kind(), io::ErrorKind::NotFound);
        assert!(err4.to_string().contains("WinDivert.dll bulunamadı"), "{err4}");
    }

    #[test]
    fn windivert_send_ve_sync_kontrolu() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<WinDivert>();
        assert_send_sync::<WinDivertDll>();
        assert_send_sync::<Adres>();
    }
}
