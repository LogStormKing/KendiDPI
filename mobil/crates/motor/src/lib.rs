//! kendi-motor: KendiDPI telefon uygulamasının bütün mantığı.
//!
//! İki bağımsız motor vardır, her biri tek iş parçacığında döner ve boşta hiç uyanmaz:
//! - `tunnel`: VpnService'in tun'u. Engel aşma (yalnız listedeki siteler) ya da paylaşana bağlanma (her şey).
//! - `server`: hotspot'a bağlanan cihazlar için SOCKS5 + HTTP vekil sunucu.

pub mod addr;
pub mod engine;
pub mod fakedns;
pub mod nat;
pub mod packet;
pub mod policy;
pub mod probe;
pub mod relay;
pub mod resolver;
pub mod serve;
pub mod server;
pub mod socks;
pub mod split;
pub mod stats;
#[cfg(unix)]
pub mod tunnel;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Bir görevdeki panik diğerlerini durdurmasın diye zehirli kilit de açılır.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// İki motorun ortak durumu.
#[derive(Default)]
pub struct Shared {
    domains: Mutex<Arc<[String]>>,
    pub resolver: resolver::Resolver,
    pub splitter: split::Splitter,
}

impl Shared {
    pub fn new(methods_file: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self { splitter: split::Splitter::new(methods_file), ..Default::default() })
    }

    /// Çalışırken de değişebilir; yeni bağlantılar yeni listeyi görür.
    pub fn set_domains(&self, d: Vec<String>) {
        *lock(&self.domains) = d.into();
    }

    pub fn is_listed(&self, host: &str) -> bool {
        let d = lock(&self.domains).clone();
        kendidpi_core::tls::domain_matches(host, &d)
    }
}
