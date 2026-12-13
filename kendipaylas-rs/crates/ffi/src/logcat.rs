//! `tracing` loglarını Android logcat'e yollar (`adb logcat -s kendi`).
//! Android dışında stderr'e yazar. Ek bağımlılık yok: liblog'u doğrudan çağırıyoruz.

use std::sync::Once;

static INIT: Once = Once::new();

pub fn init() {
    INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
            .with_ansi(false)
            .without_time()
            .with_writer(|| Writer(Vec::new()))
            .try_init();
    });
}

struct Writer(Vec<u8>);

impl std::io::Write for Writer {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.0.is_empty() {
            return;
        }
        emit(String::from_utf8_lossy(&self.0).trim_end());
    }
}

#[cfg(target_os = "android")]
fn emit(msg: &str) {
    use std::ffi::CString;
    #[link(name = "log")]
    extern "C" {
        fn __android_log_write(
            prio: i32,
            tag: *const std::ffi::c_char,
            text: *const std::ffi::c_char,
        ) -> i32;
    }
    const INFO: i32 = 4;
    if let Ok(text) = CString::new(msg.replace('\0', "")) {
        // SAFETY: geçerli, NUL ile biten C dizeleri.
        unsafe { __android_log_write(INFO, c"kendi".as_ptr(), text.as_ptr()) };
    }
}

#[cfg(not(target_os = "android"))]
fn emit(msg: &str) {
    eprintln!("{msg}");
}
