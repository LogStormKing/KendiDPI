//! kendi-core — server ve client'ın ortak kullandığı, platformdan bağımsız parçalar.
//!
//! Burada async yok, soket yok. Sadece saf mantık → kolay test edilir.

pub mod addr;
pub mod config;
pub mod policy;
pub mod stats;

pub use addr::TargetAddr;

/// Sürüm; durum sayfası ve bağlantı testi bunu gösterir.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Varsayılan proxy portu (eski Java sürümüyle aynı).
pub const DEFAULT_PORT: u16 = 8080;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("geçersiz adres: {0}")]
    BadAddr(String),
    #[error("izin verilmeyen istemci/hedef: {0}")]
    Forbidden(String),
}
