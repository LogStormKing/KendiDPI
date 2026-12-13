//! Sayaçlar + "aktif bağlantı sayısı değişti" bildirimi.
//!
//! Pil için kritik: Android tarafı wake lock'u SADECE aktif bağlantı > 0 iken tutar.
//! Bu sayı Rust'ta tutulur, değişince `ActivityListener` çağrılır (Android'de JNI callback).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

/// Bağlantı sayısı 0↔1 geçişinde çağrılır (her bağlantıda değil → az JNI çağrısı).
pub trait ActivityListener: Send + Sync {
    fn on_active_changed(&self, active: bool);
}

#[derive(Default)]
pub struct Stats {
    active: AtomicUsize,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub total_conns: AtomicU64,
    listener: OnceLock<Arc<dyn ActivityListener>>,
}

impl Stats {
    pub fn set_listener(&self, l: Arc<dyn ActivityListener>) {
        let _ = self.listener.set(l);
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    /// Bağlantı başlarken çağır; dönen guard düşünce sayaç azalır.
    pub fn conn_guard(self: &Arc<Self>) -> ConnGuard {
        self.total_conns.fetch_add(1, Ordering::Relaxed);
        if self.active.fetch_add(1, Ordering::AcqRel) == 0 {
            self.notify(true);
        }
        ConnGuard(self.clone())
    }

    fn notify(&self, active: bool) {
        if let Some(l) = self.listener.get() {
            l.on_active_changed(active);
        }
    }
}

pub struct ConnGuard(Arc<Stats>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.notify(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Rec(Mutex<Vec<bool>>);
    impl ActivityListener for Rec {
        fn on_active_changed(&self, a: bool) {
            self.0.lock().unwrap().push(a);
        }
    }

    #[test]
    fn only_edges_notify() {
        let s = Arc::new(Stats::default());
        let rec = Arc::new(Rec(Mutex::new(vec![])));
        s.set_listener(rec.clone());
        let a = s.conn_guard();
        let b = s.conn_guard();
        drop(a);
        drop(b);
        assert_eq!(*rec.0.lock().unwrap(), vec![true, false]);
    }
}
