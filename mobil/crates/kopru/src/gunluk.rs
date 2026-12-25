//! `log` → logcat (`adb logcat -s kendi`).

use std::ffi::{c_char, CString};

#[link(name = "log")]
extern "C" {
    fn __android_log_write(prio: i32, tag: *const c_char, text: *const c_char) -> i32;
}

struct Logcat;

impl log::Log for Logcat {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, r: &log::Record) {
        let onem = match r.level() {
            log::Level::Error => 6,
            log::Level::Warn => 5,
            log::Level::Info => 4,
            _ => 3,
        };
        if let Ok(m) = CString::new(r.args().to_string().replace('\0', "")) {
            // SAFETY: iki dizgi de NUL ile biter ve çağrı boyunca yaşar.
            unsafe { __android_log_write(onem, c"kendi".as_ptr(), m.as_ptr()) };
        }
    }

    fn flush(&self) {}
}

pub fn kur() {
    if log::set_logger(&Logcat).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
}
