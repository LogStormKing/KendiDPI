//! kendidpi-core: KendiDPI'nin işletim sistemine bağımsız mantığı.
//!
//! Yönetici izni, WinDivert ya da ağ gerektirmez; `cargo test` her makinede çalışır.
//! Davranış Python sürümüyle (`kaynak/`) aynıdır: `tests/` altındaki altın veriler
//! Python'dan üretilir (`tests/fixtures/uret.py`).

pub mod dns;
pub mod domains;
pub mod hotspot;
pub mod monitor;
pub mod packet;
pub mod strategy;
pub mod tls;

/// Hedef TTL'in varsayılanı (Python: `--ttl 65`).
pub const DEFAULT_TTL: u8 = 65;
