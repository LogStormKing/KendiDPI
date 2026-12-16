//! kendidpi-core: KendiDPI'nin işletim sistemine bağımsız mantığı.
//!
//! Yönetici izni, WinDivert ya da ağ gerektirmez; `cargo test` her makinede çalışır.
//! Python sürümündeki (`kaynak/`) packetlib, siteler, site_testi, ag (karar kısmı),
//! izleyici (kural kısmı) ve guncelleme (saf kısım) buraya taşınacak (Aşama 1).

/// Hedef TTL'in varsayılanı (Python: `--ttl 65`).
pub const DEFAULT_TTL: u8 = 65;

#[cfg(test)]
mod tests {
    #[test]
    fn iskelet() {
        assert_eq!(super::DEFAULT_TTL, 65);
    }
}
