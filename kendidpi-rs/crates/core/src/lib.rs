//! kendidpi-core: KendiDPI'nin işletim sistemine bağımsız mantığı.
//!
//! Yönetici izni, WinDivert ya da ağ gerektirmez; `cargo test` her makinede çalışır.
//! `tests/fixtures/` altındaki altın veriler eski Python sürümünden (v1.3.0) üretildi; dosya
//! biçimleri ve paket işleme onunla bayt bayt aynıdır.

pub mod dns;
pub mod domains;
pub mod hotspot;
pub mod imza;
pub mod metin;
pub mod monitor;
pub mod packet;
pub mod settings;
pub mod strategy;
pub mod tls;
pub mod update;

/// Hedef TTL'in varsayılanı.
pub const DEFAULT_TTL: u8 = 65;
