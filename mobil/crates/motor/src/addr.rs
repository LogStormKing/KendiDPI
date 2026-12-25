//! "Nereye bağlanayım?" hedefi. Mümkün olduğunca IP değil ad taşınır: ad, bağlanacak tarafta çözülür.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(sa) => sa.port(),
            TargetAddr::Domain(_, p) => *p,
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            TargetAddr::Ip(_) => None,
            TargetAddr::Domain(h, _) => Some(h),
        }
    }

    /// `ad:port`, `1.2.3.4:port` ya da `[v6]:port`.
    pub fn parse(s: &str) -> Option<Self> {
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Some(TargetAddr::Ip(sa));
        }
        let (h, p) = s.rsplit_once(':')?;
        let port: u16 = p.parse().ok()?;
        Self::from_host(h, port)
    }

    pub fn from_host(h: &str, port: u16) -> Option<Self> {
        let h = h.trim_end_matches('.');
        if h.is_empty() || h.len() > 253 || h.contains(['[', ']', '/', ' ']) {
            return None;
        }
        Some(match h.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
            Err(_) => TargetAddr::Domain(h.to_ascii_lowercase(), port),
        })
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetAddr::Ip(sa) => write!(f, "{sa}"),
            TargetAddr::Domain(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ayristirma() {
        assert_eq!(TargetAddr::parse("Example.com.:443"), Some(TargetAddr::Domain("example.com".into(), 443)));
        assert!(matches!(TargetAddr::parse("1.2.3.4:80"), Some(TargetAddr::Ip(_))));
        assert!(matches!(TargetAddr::parse("[::1]:80"), Some(TargetAddr::Ip(_))));
        for bozuk in ["yok", ":80", "a:port", "a:99999", "[a:80", ""] {
            assert_eq!(TargetAddr::parse(bozuk), None, "{bozuk}");
        }
    }
}
