//! kendidpi-engine: WinDivert motoru, DoH istemcisi ve Windows API'leri (Aşama 2-3).

pub mod doh;
pub mod engine;
pub mod system;
pub mod windivert;
pub mod workers;

pub use kendidpi_core::DEFAULT_TTL;
