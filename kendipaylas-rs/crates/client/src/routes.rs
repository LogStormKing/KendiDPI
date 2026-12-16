//! VpnService rota planı: "paylaşanın IP'si HARİÇ tüm IPv4 tünele".
//!
//! - Android 13+ (API 33): `addRoute(0.0.0.0/0)` + `excludeRoute(paylaşan/32)` → basit.
//! - Daha eski: excludeRoute yok → 0.0.0.0/0'dan /32'yi çıkaran 32 tamamlayıcı rota.
//!
//! Kotlin bu planı JNI'dan alıp Builder'a uygular. IPv6: `::/0` tünele eklenir ama
//! hiçbir yere iletilmez (kara delik) → IPv6 sızıntısı olmaz.

use kendi_core::policy::Cidr4;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePlan {
    pub include: Vec<Cidr4>,
    pub exclude: Vec<Cidr4>,
}

pub const API_EXCLUDE_ROUTE: u32 = 33;

pub fn plan(server: Ipv4Addr, sdk_int: u32) -> RoutePlan {
    let all = Cidr4::new(Ipv4Addr::UNSPECIFIED, 0);
    let host = Cidr4::new(server, 32);
    if sdk_int >= API_EXCLUDE_ROUTE {
        RoutePlan {
            include: vec![all],
            exclude: vec![host],
        }
    } else {
        RoutePlan {
            include: complement_of_host(server),
            exclude: vec![],
        }
    }
}

/// 0.0.0.0/0 eksi tek bir /32 = her prefix uzunluğu için bir "kardeş" blok → 32 rota.
pub fn complement_of_host(ip: Ipv4Addr) -> Vec<Cidr4> {
    let x = u32::from(ip);
    (1..=32u8)
        .map(|prefix| {
            let bit = 1u32 << (32 - prefix);
            let mask = u32::MAX << (32 - prefix);
            Cidr4::new(Ipv4Addr::from((x ^ bit) & mask), prefix)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complement_covers_everything_but_host() {
        let ip = Ipv4Addr::new(192, 168, 43, 1);
        let rs = complement_of_host(ip);
        assert_eq!(rs.len(), 32);
        assert!(!rs.iter().any(|c| c.contains(ip)));
        for probe in ["1.1.1.1", "192.168.43.2", "192.168.43.0", "255.255.255.255"] {
            let p: Ipv4Addr = probe.parse().unwrap();
            assert_eq!(rs.iter().filter(|c| c.contains(p)).count(), 1, "{probe}");
        }
    }

    #[test]
    fn new_android_uses_exclude() {
        let p = plan(Ipv4Addr::new(10, 0, 0, 1), 34);
        assert_eq!(p.include.len(), 1);
        assert_eq!(p.exclude.len(), 1);
    }
}
