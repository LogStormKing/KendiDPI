//! Tepsi simgesi (Shell_NotifyIcon). Kendi iş parçacığında, kendi gizli penceresiyle çalışır.

use kendidpi_ui::win::{genis, hicon, kucult};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NIN_BALLOONUSERCLICK, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const WM_TEPSI: u32 = WM_APP + 1;
const WM_YENILE: u32 = WM_APP + 2;
const WM_BITIR: u32 = WM_APP + 3;

/// Tepsiden gelen istek.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Istek {
    Goster,
    Degistir,
    Cik,
    /// Windows oturumu kapanıyor
    OturumKapaniyor,
}

/// Simgenin sağ altındaki nokta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Nokta {
    #[default]
    Yok,
    Yesil,
    Turuncu,
}

#[derive(Default)]
struct Hal {
    nokta: Nokta,
    ipucu: String,
    calisiyor: bool,
    bildirim: Vec<String>,
}

struct Paylasim {
    hal: Mutex<Hal>,
    istek: Box<dyn Fn(Istek) + Send + Sync>,
    /// Simge resmi: (rgba, en, boy)
    resim: (Vec<u8>, usize, usize),
}

static PAYLASIM: OnceLock<Paylasim> = OnceLock::new();
/// Explorer yeniden başlayınca gelen ileti
static GOREV_CUBUGU: OnceLock<u32> = OnceLock::new();
/// Simge silindi: kuyrukta kalmış bir yenileme onu geri koymasın
static KAPANDI: AtomicBool = AtomicBool::new(false);

/// Çalışan tepsi simgesi.
pub struct Tepsi {
    hwnd: isize,
}

impl Tepsi {
    /// `istek` tepsinin iş parçacığında çağrılır, kısa sürmeli.
    pub fn baslat(resim: (Vec<u8>, usize, usize), istek: impl Fn(Istek) + Send + Sync + 'static) -> Option<Tepsi> {
        PAYLASIM.set(Paylasim { hal: Mutex::default(), istek: Box::new(istek), resim }).ok()?;
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new().name("tepsi".into()).spawn(move || dongu(&tx)).ok()?;
        rx.recv().ok().flatten().map(|hwnd| Tepsi { hwnd })
    }

    fn degistir(&self, f: impl FnOnce(&mut Hal)) {
        if let Some(p) = PAYLASIM.get() {
            f(&mut p.hal.lock().unwrap_or_else(|e| e.into_inner()));
        }
        // SAFETY: pencere kapandıysa PostMessage yalnız hata döner.
        unsafe { PostMessageW(self.hwnd as HWND, WM_YENILE, 0, 0) };
    }

    pub fn guncelle(&self, nokta: Nokta, calisiyor: bool, ipucu: String) {
        self.degistir(|h| {
            h.nokta = nokta;
            h.calisiyor = calisiyor;
            h.ipucu = ipucu;
        });
    }

    pub fn bildir(&self, metin: &str) {
        self.degistir(|h| h.bildirim.push(metin.to_string()));
    }

    pub fn kapat(&self) {
        // SAFETY: SendMessage iş bitene kadar bekler: süreç çıkmadan simge silinmiş olur.
        unsafe { SendMessageW(self.hwnd as HWND, WM_BITIR, 0, 0) };
    }
}

fn veri(hwnd: HWND) -> NOTIFYICONDATAW {
    // SAFETY: sıfırlanmış yapı geçerlidir.
    let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    d.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    d.hWnd = hwnd;
    d.uID = 1;
    d
}

fn yaz(hedef: &mut [u16], metin: &str) {
    let son = hedef.len() - 1;
    for (h, k) in hedef[..son].iter_mut().zip(metin.encode_utf16()) {
        *h = k;
    }
}

fn simgeyi_yaz(hwnd: HWND, ekle: bool) {
    let Some(p) = PAYLASIM.get() else { return };
    if KAPANDI.load(Ordering::Acquire) {
        return;
    }
    let (nokta, ipucu, bildirim) = {
        let mut h = p.hal.lock().unwrap_or_else(|e| e.into_inner());
        (h.nokta, h.ipucu.clone(), std::mem::take(&mut h.bildirim))
    };
    // SAFETY: yapı dolduruldu; simge Shell_NotifyIcon kopyaladıktan sonra bırakılır.
    unsafe {
        let boy = GetSystemMetrics(SM_CXSMICON).max(32) as usize;
        let renk = match nokta {
            Nokta::Yok => None,
            Nokta::Yesil => Some([12, 166, 120]),
            Nokta::Turuncu => Some([232, 89, 12]),
        };
        let ikon = hicon(&kucult(&p.resim.0, p.resim.1, p.resim.2, boy, renk), boy);
        let mut d = veri(hwnd);
        d.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        d.uCallbackMessage = WM_TEPSI;
        d.hIcon = ikon;
        yaz(&mut d.szTip, &ipucu);
        if ekle || Shell_NotifyIconW(NIM_MODIFY, &d) == 0 {
            Shell_NotifyIconW(NIM_ADD, &d);
        }
        DestroyIcon(ikon);
        for b in bildirim {
            let mut d = veri(hwnd);
            d.uFlags = NIF_INFO;
            d.dwInfoFlags = NIIF_INFO;
            yaz(&mut d.szInfoTitle, "Kendi DPI");
            yaz(&mut d.szInfo, &b);
            Shell_NotifyIconW(NIM_MODIFY, &d);
        }
    }
}

fn menu(hwnd: HWND) {
    let Some(p) = PAYLASIM.get() else { return };
    let calisiyor = p.hal.lock().unwrap_or_else(|e| e.into_inner()).calisiyor;
    // SAFETY: menü bu iş parçacığında açılıp yok edilir.
    let secim = unsafe {
        let m = CreatePopupMenu();
        for (id, ad) in [(1, "Göster"), (2, if calisiyor { "Durdur" } else { "Başlat" }), (0, ""), (3, "Çıkış")] {
            AppendMenuW(m, if id == 0 { MF_SEPARATOR } else { MF_STRING }, id, genis(ad).as_ptr());
        }
        SetMenuDefaultItem(m, 1, 0);
        let mut f = POINT { x: 0, y: 0 };
        GetCursorPos(&mut f);
        SetForegroundWindow(hwnd); // yoksa menü dışarı tıklayınca kapanmaz
        let s = TrackPopupMenu(m, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, f.x, f.y, 0, hwnd, ptr::null());
        PostMessageW(hwnd, WM_NULL, 0, 0); // yoksa ikinci sağ tıkta menü hemen kapanır (KB135788)
        DestroyMenu(m);
        s
    };
    match secim {
        1 => (p.istek)(Istek::Goster),
        2 => (p.istek)(Istek::Degistir),
        3 => (p.istek)(Istek::Cik),
        _ => {}
    }
}

unsafe extern "system" fn islem(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_TEPSI => {
            match l as u32 {
                WM_LBUTTONUP | NIN_BALLOONUSERCLICK => {
                    if let Some(p) = PAYLASIM.get() {
                        (p.istek)(Istek::Goster);
                    }
                }
                WM_RBUTTONUP => menu(hwnd),
                _ => {}
            }
            0
        }
        WM_YENILE => {
            simgeyi_yaz(hwnd, false);
            0
        }
        WM_BITIR => {
            KAPANDI.store(true, Ordering::Release);
            Shell_NotifyIconW(NIM_DELETE, &veri(hwnd));
            PostQuitMessage(0);
            0
        }
        // `taskkill` (zorlamadan) ve Ayarlayıcı bunu yollar: ayarları geri alıp düzgün kapan
        WM_CLOSE => {
            if let Some(p) = PAYLASIM.get() {
                (p.istek)(Istek::Cik);
            }
            0
        }
        WM_ENDSESSION if w != 0 => {
            if let Some(p) = PAYLASIM.get() {
                (p.istek)(Istek::OturumKapaniyor);
            }
            0
        }
        m if Some(&m) == GOREV_CUBUGU.get() => {
            simgeyi_yaz(hwnd, true);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w, l),
    }
}

fn dongu(tx: &mpsc::Sender<Option<isize>>) {
    // SAFETY: standart pencere sınıfı ve ileti döngüsü; metinler NUL sonlu ve çağrı boyunca yaşar.
    unsafe {
        let ad = genis("KendiDPI_Tepsi");
        let ornek = GetModuleHandleW(ptr::null());
        let mut s: WNDCLASSW = std::mem::zeroed();
        s.lpfnWndProc = Some(islem);
        s.hInstance = ornek;
        s.lpszClassName = ad.as_ptr();
        RegisterClassW(&s);
        let hwnd = CreateWindowExW(0, ad.as_ptr(), ad.as_ptr(), 0, 0, 0, 0, 0, ptr::null_mut(), ptr::null_mut(), ornek, ptr::null());
        if hwnd.is_null() {
            let _ = tx.send(None);
            return;
        }
        let m = RegisterWindowMessageW(genis("TaskbarCreated").as_ptr());
        let _ = GOREV_CUBUGU.set(m);
        // Program yönetici, Explorer değil: Windows bu iletiyi izin verilmezse iletmez.
        ChangeWindowMessageFilterEx(hwnd, m, MSGFLT_ALLOW, ptr::null_mut());
        simgeyi_yaz(hwnd, true);
        let _ = tx.send(Some(hwnd as isize));
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
