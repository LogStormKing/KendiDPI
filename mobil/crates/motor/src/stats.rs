//! Sayaçlar ve "veri akıyor / akmıyor" haberi.
//!
//! Paylaşan telefon uyanık tutma kilidini yalnız veri akarken tutar. Açık bağlantı sayısına bakmak yetmez:
//! bildirim bağlantıları saatlerce açık ama sessiz durur.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

/// Bu kadar süre hiç veri geçmezse "akmıyor" sayılır.
pub const QUIET: Duration = Duration::from_secs(5);

type Listener = Box<dyn Fn(bool) + Send + Sync>;

#[derive(Default)]
pub struct Stats {
    pub active: AtomicU64,
    pub total: AtomicU64,
    pub up: AtomicU64,
    pub down: AtomicU64,
    /// Bölünerek açılan TLS bağlantısı
    pub split: AtomicU64,
    pub dns: AtomicU64,
    /// Reddedilen QUIC akışı (uygulama TCP'ye döner)
    pub quic: AtomicU64,
    /// Hiçbir yöntemle açılamayan listedeki bağlantı
    pub failed: AtomicU64,
    /// Paylaşan telefona art arda kaç kez ulaşılamadı (ulaşılınca sıfırlanır)
    pub missed: Arc<AtomicU64>,
    flowing: AtomicBool,
    listener: Option<Listener>,
}

impl Stats {
    pub fn with_listener(l: impl Fn(bool) + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self { listener: Some(Box::new(l)), ..Default::default() })
    }

    pub fn conn(self: &Arc<Self>) -> ConnGuard {
        self.active.fetch_add(1, Relaxed);
        self.total.fetch_add(1, Relaxed);
        ConnGuard(self.clone())
    }

    pub fn add_up(self: &Arc<Self>, n: usize) {
        self.up.fetch_add(n as u64, Relaxed);
        self.touch();
    }

    pub fn add_down(self: &Arc<Self>, n: usize) {
        self.down.fetch_add(n as u64, Relaxed);
        self.touch();
    }

    fn touch(self: &Arc<Self>) {
        if self.listener.is_some() && !self.flowing.load(Relaxed) && !self.flowing.swap(true, Relaxed) {
            tokio::spawn(self.clone().watch());
        }
    }

    fn bytes(&self) -> u64 {
        self.up.load(Relaxed) + self.down.load(Relaxed)
    }

    /// Yalnız veri akarken yaşar; sessizlikte haber verip biter.
    async fn watch(self: Arc<Self>) {
        let Some(l) = &self.listener else { return };
        l(true);
        loop {
            let once = self.bytes();
            tokio::time::sleep(QUIET).await;
            // Tek iş parçacığı: buradan `store`a kadar araya veri giremez.
            if self.bytes() == once {
                self.flowing.store(false, Relaxed);
                l(false);
                return;
            }
        }
    }
}

pub struct ConnGuard(Arc<Stats>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[tokio::test(flavor = "current_thread")]
    async fn kilit_yalniz_veri_akarken() {
        tokio::time::pause();
        let olay = Arc::new(Mutex::new(Vec::new()));
        let o = olay.clone();
        let s = Stats::with_listener(move |a| o.lock().unwrap().push(a));
        let _acik_baglanti = s.conn();
        tokio::time::sleep(QUIET * 3).await;
        assert!(olay.lock().unwrap().is_empty()); // açık ama sessiz bağlantı kilit tutturmaz

        for _ in 0..4 {
            s.add_down(10);
            tokio::time::sleep(QUIET / 2).await;
        }
        assert_eq!(*olay.lock().unwrap(), [true]);
        tokio::time::sleep(QUIET * 3).await;
        assert_eq!(*olay.lock().unwrap(), [true, false]);
        s.add_up(1);
        tokio::time::sleep(QUIET * 3).await;
        assert_eq!(*olay.lock().unwrap(), [true, false, true, false]);
        assert_eq!((s.active.load(Relaxed), s.total.load(Relaxed)), (1, 1));
    }
}
