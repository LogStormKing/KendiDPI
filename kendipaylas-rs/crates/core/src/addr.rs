//! Proxy'ye "nereye bağlanayım" diye gelen hedef.
//!
//! Önemli karar: client tarafı mümkün olduğunca IP değil **hostname** gönderir
//! (fake-DNS sayesinde). DNS paylaşan tarafta çözülür → DNS sızıntısı yok.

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

    /// Hostname varsa onu döndürür (ClientHello bölme stratejisi host başına öğrenilir).
    pub fn host(&self) -> String {
        match self {
            TargetAddr::Ip(sa) => sa.ip().to_string(),
            TargetAddr::Domain(h, _) => h.clone(),
        }
    }

    /// "host:port" veya "[v6]:port" metnini ayrıştırır (HTTP CONNECT satırı için).
    pub fn parse_host_port(s: &str) -> Result<Self, crate::Error> {
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Ok(TargetAddr::Ip(sa));
        }
        let (h, p) = s
            .rsplit_once(':')
            .ok_or_else(|| crate::Error::BadAddr(s.into()))?;
        let port: u16 = p.parse().map_err(|_| crate::Error::BadAddr(s.into()))?;
        if h.is_empty() {
            return Err(crate::Error::BadAddr(s.into()));
        }
        match h.parse::<IpAddr>() {
            Ok(ip) => Ok(TargetAddr::Ip(SocketAddr::new(ip, port))),
            Err(_) => Ok(TargetAddr::Domain(h.to_ascii_lowercase(), port)),
        }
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
    fn parse() {
        assert_eq!(
            TargetAddr::parse_host_port("Example.com:443").unwrap(),
            TargetAddr::Domain("example.com".into(), 443)
        );
        assert!(matches!(
            TargetAddr::parse_host_port("1.2.3.4:80").unwrap(),
            TargetAddr::Ip(_)
        ));
        assert!(TargetAddr::parse_host_port("nope").is_err());
    }
}
