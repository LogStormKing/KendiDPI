//! Kim bağlanabilir, nereye bağlanabilir?
//!
//! - İstemci: sadece hotspot alt ağından (server bunu ayrıca arayüze bind ederek de sağlar).
//! - Hedef: localhost, CGNAT (100.64/10) ve link-local reddedilir → kimse proxy üzerinden
//!   paylaşan telefonun kendisine / operatörün iç ağına ulaşamaz.

use std::net::{IpAddr, Ipv4Addr};

/// Basit IPv4 CIDR. (Harici crate'e gerek yok.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr4 {
    pub net: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr4 {
    pub const fn new(net: Ipv4Addr, prefix: u8) -> Self {
        Self { net, prefix }
    }

    pub fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask()) == (u32::from(self.net) & self.mask())
    }
}

const CGNAT: Cidr4 = Cidr4::new(Ipv4Addr::new(100, 64, 0, 0), 10);

/// Proxy'nin bağlanmayı reddedeceği hedefler.
pub fn is_forbidden_target(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || CGNAT.contains(v4)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

/// İstemci izinli mi? `allowed` = hotspot alt ağı (ör. 192.168.43.0/24).
pub fn is_allowed_client(ip: IpAddr, allowed: &Cidr4) -> bool {
    match ip {
        IpAddr::V4(v4) => allowed.contains(v4),
        // IPv4-mapped v6 (::ffff:a.b.c.d) gelirse v4 gibi bak.
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| allowed.contains(v4)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden() {
        assert!(is_forbidden_target("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_target("100.100.1.1".parse().unwrap()));
        assert!(!is_forbidden_target("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn client() {
        let net = Cidr4::new(Ipv4Addr::new(192, 168, 43, 0), 24);
        assert!(is_allowed_client("192.168.43.7".parse().unwrap(), &net));
        assert!(!is_allowed_client("192.168.1.7".parse().unwrap(), &net));
    }
}
