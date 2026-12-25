//! Paylaşımda kim bağlanabilir, nereye bağlanabilir?

use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr4 {
    pub net: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr4 {
    pub const fn new(net: Ipv4Addr, prefix: u8) -> Self {
        Self { net, prefix }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix.min(32))).unwrap_or(0);
        u32::from(ip) & mask == u32::from(self.net) & mask
    }
}

fn forbidden4(ip: Ipv4Addr) -> bool {
    const CGNAT: Cidr4 = Cidr4::new(Ipv4Addr::new(100, 64, 0, 0), 10);
    const SAHTE: Cidr4 = Cidr4::new(Ipv4Addr::new(198, 18, 0, 0), 15); // tünelin sahte adresleri
    const SIFIR: Cidr4 = Cidr4::new(Ipv4Addr::UNSPECIFIED, 8);
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || SIFIR.contains(ip)
        || CGNAT.contains(ip)
        || SAHTE.contains(ip)
}

/// Paylaşım sunucusunun bağlanmayı reddettiği hedefler: paylaşan telefonun kendisi, yerel ağı ve
/// operatörün iç ağı. Ad çözüldükten SONRA bakılır, yoksa dışarıdaki bir ad iç IP'ye çözdürülebilir.
pub fn is_forbidden_target(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden4(v4),
        IpAddr::V6(v6) => {
            let bas = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || bas & 0xFE00 == 0xFC00 // fc00::/7 yerel
                || bas & 0xFFC0 == 0xFE80 // fe80::/10 bağlantı yereli
                || v6.to_ipv4_mapped().is_some_and(forbidden4)
        }
    }
}

/// İstemci hotspot alt ağından mı?
pub fn is_allowed_client(ip: IpAddr, allowed: &Cidr4) -> bool {
    match ip {
        IpAddr::V4(v4) => allowed.contains(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| allowed.contains(v4)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yasak_hedefler() {
        for ip in ["127.0.0.1", "0.0.0.0", "0.1.2.3", "10.0.0.1", "172.16.5.5", "192.168.43.1", "169.254.1.1",
                   "100.100.1.1", "198.18.1.5", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fd00::1",
                   "ff02::1", "::ffff:127.0.0.1", "::ffff:192.168.1.1"] {
            assert!(is_forbidden_target(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(!is_forbidden_target(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn istemci_alt_agi() {
        let ag = Cidr4::new(Ipv4Addr::new(192, 168, 43, 1), 24);
        assert!(is_allowed_client("192.168.43.7".parse().unwrap(), &ag));
        assert!(is_allowed_client("::ffff:192.168.43.7".parse().unwrap(), &ag));
        assert!(!is_allowed_client("192.168.1.7".parse().unwrap(), &ag));
        assert!(Cidr4::new(Ipv4Addr::UNSPECIFIED, 0).contains(Ipv4Addr::new(9, 9, 9, 9)));
        assert!(!Cidr4::new(Ipv4Addr::new(1, 2, 3, 4), 32).contains(Ipv4Addr::new(1, 2, 3, 5)));
    }
}
