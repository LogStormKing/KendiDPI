//! DNS + hedefe bağlanma. Hostname'ler PAYLAŞAN tarafta çözülür (client fake-DNS kullanır).
//!
//! Küçük bir önbellek var: aynı siteye her bağlantıda yeniden sorgu atmamak = daha az
//! radyo uyanması = pil. Sistem çözücüsü (`lookup_host`) kullanılıyor; telefonun kendi
//! DNS ayarı (Özel DNS / DoH dahil) otomatik geçerli olur.

use kendi_core::{policy, TargetAddr};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

const CACHE_TTL: Duration = Duration::from_secs(120);
const CACHE_MAX: usize = 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub struct Resolver {
    cache: Mutex<HashMap<String, (Vec<std::net::IpAddr>, Instant)>>,
}

impl Resolver {
    /// Hedefi adres listesine çevirir. Yasak adresler (localhost, CGNAT...) ELENİR.
    /// Kontrol çözümden SONRA → DNS rebinding ile iç ağa ulaşılamaz.
    pub async fn resolve(&self, target: &TargetAddr) -> io::Result<Vec<SocketAddr>> {
        let all: Vec<SocketAddr> = match target {
            TargetAddr::Ip(sa) => vec![*sa],
            TargetAddr::Domain(h, p) => self
                .lookup(h)
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *p))
                .collect(),
        };
        let allowed: Vec<_> = all
            .into_iter()
            .filter(|sa| !policy::is_forbidden_target(sa.ip()))
            .collect();
        if allowed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("yasak ya da çözülemeyen hedef: {target}"),
            ));
        }
        Ok(allowed)
    }

    async fn lookup(&self, host: &str) -> io::Result<Vec<std::net::IpAddr>> {
        if let Some((ips, t)) = self.cache.lock().unwrap().get(host) {
            if t.elapsed() < CACHE_TTL {
                return Ok(ips.clone());
            }
        }
        let mut ips: Vec<_> = tokio::net::lookup_host((host, 0))
            .await?
            .map(|sa| sa.ip())
            .collect();
        // IPv4 önce: mobil ağlarda IPv6 çoğu zaman yok/yavaş.
        ips.sort_by_key(|ip| ip.is_ipv6());
        ips.dedup();
        let mut c = self.cache.lock().unwrap();
        if c.len() >= CACHE_MAX {
            c.retain(|_, (_, t)| t.elapsed() < CACHE_TTL);
            if c.len() >= CACHE_MAX {
                c.clear();
            }
        }
        c.insert(host.to_string(), (ips.clone(), Instant::now()));
        Ok(ips)
    }

    /// Çöz + ilk çalışan adrese bağlan.
    pub async fn connect(&self, target: &TargetAddr) -> io::Result<TcpStream> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "adres yok");
        for sa in self.resolve(target).await? {
            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(sa)).await {
                Ok(Ok(s)) => {
                    s.set_nodelay(true)?;
                    return Ok(s);
                }
                Ok(Err(e)) => last = e,
                Err(_) => {
                    last = io::Error::new(io::ErrorKind::TimedOut, format!("{sa} zaman aşımı"))
                }
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forbidden_targets_rejected() {
        let r = Resolver::default();
        let t = TargetAddr::parse_host_port("127.0.0.1:80").unwrap();
        assert_eq!(
            r.resolve(&t).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let t = TargetAddr::Domain("localhost".into(), 80);
        assert!(r.resolve(&t).await.is_err());
    }
}
