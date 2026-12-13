//! tun ↔ ipstack ↔ SOCKS5.
//!
//! TCP/IP yığınını SIFIRDAN YAZMIYORUZ: `ipstack` (Apache-2.0) ham IP paketlerini
//! TCP/UDP akışlarına çeviriyor. Biz her akışı paylaşana SOCKS5 ile bağlıyoruz:
//!
//! - TCP → hedef sahte IP ise ADI gönder (fake-DNS), değilse IP'yi. → `socks::connect`
//! - UDP → hedef DNS adresimiz ise (198.18.0.2:53) fake-DNS cevaplar.
//!         Diğer UDP → `socks::udp_associate` (oyun, QUIC, arama).
//! - IPv6 → atılır (kara delik). Uygulamalar IPv4'e düşer.
//!
//! Timer yok: paket gelmezse hiçbir şey uyanmaz.

use crate::{socks, Client};
use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream};
use kendi_core::TargetAddr;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub async fn run<D>(
    client: Arc<Client>,
    dev: D,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut cfg = IpStackConfig::default();
    cfg.mtu(client.config.mtu)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    cfg.udp_timeout(Duration::from_secs(60));
    let mut stack = IpStack::new(cfg, dev);
    tracing::info!("client çalışıyor, paylaşan: {}", client.proxy_addr());

    loop {
        let stream = tokio::select! {
            s = stack.accept() => match s {
                Ok(s) => s,
                Err(e) => return Err(std::io::Error::other(e.to_string())),
            },
            _ = shutdown.changed() => return Ok(()),
        };
        let c = client.clone();
        match stream {
            IpStackStream::Tcp(tcp) => {
                tokio::spawn(async move {
                    let dst = tcp.peer_addr();
                    if let Err(e) = handle_tcp(c, tcp).await {
                        tracing::debug!("tcp {dst}: {e}");
                    }
                });
            }
            IpStackStream::Udp(udp) => {
                tokio::spawn(async move {
                    let dst = udp.peer_addr();
                    if let Err(e) = handle_udp(c, udp).await {
                        tracing::debug!("udp {dst}: {e}");
                    }
                });
            }
            // ICMP vb.: desteklenmiyor (ping çalışmaz; trafiği etkilemez).
            _ => {}
        }
    }
}

/// Hedef adresi SOCKS hedefine çevirir. Sahte IP ise adı, değilse IP'yi kullanır.
/// IPv6 ya da bilinmeyen (süresi geçmiş) sahte IP → None (bağlantı reddedilir).
fn target_for(c: &Client, dst: SocketAddr) -> Option<TargetAddr> {
    match dst.ip() {
        IpAddr::V4(v4) if c.fake_dns.is_fake(v4) => c
            .fake_dns
            .lookup(v4)
            .map(|n| TargetAddr::Domain(n, dst.port())),
        IpAddr::V4(_) => Some(TargetAddr::Ip(dst)),
        IpAddr::V6(_) => None,
    }
}

async fn handle_tcp(c: Arc<Client>, mut tcp: IpStackTcpStream) -> std::io::Result<()> {
    let Some(target) = target_for(&c, tcp.peer_addr()) else {
        return Ok(()); // drop → ipstack RST gönderir
    };
    let _guard = c.stats.conn_guard();
    let mut up = socks::connect(c.proxy_addr(), &target).await?;
    let res = tokio::io::copy_bidirectional(&mut tcp, &mut up).await;
    if let Ok((a, b)) = res {
        c.stats.bytes_up.fetch_add(a, Ordering::Relaxed);
        c.stats.bytes_down.fetch_add(b, Ordering::Relaxed);
    }
    let _ = up.shutdown().await;
    let _ = tcp.shutdown().await;
    res.map(|_| ())
}

async fn handle_udp(c: Arc<Client>, mut udp: IpStackUdpStream) -> std::io::Result<()> {
    let dst = udp.peer_addr();
    let mut buf = vec![0u8; 64 * 1024];

    // 1) DNS → fake-DNS (ağa hiç çıkmaz).
    if dst.ip() == IpAddr::V4(c.config.dns_addr) && dst.port() == 53 {
        loop {
            let n = udp.read(&mut buf).await?; // ipstack udp_timeout sonunda hata → çık
            if n == 0 {
                return Ok(());
            }
            if let Some(r) = c.fake_dns.handle_query(&buf[..n]) {
                udp.write_all(&r).await?;
            }
        }
    }

    // 2) Diğer UDP → SOCKS5 UDP ASSOCIATE.
    let Some(target) = target_for(&c, dst) else {
        return Ok(());
    };
    let _guard = c.stats.conn_guard();
    let (mut ctrl, sock) = socks::udp_associate(c.proxy_addr()).await?;
    let mut rbuf = vec![0u8; 64 * 1024];
    let mut ctrl_buf = [0u8; 16];
    loop {
        tokio::select! {
            r = udp.read(&mut buf) => {
                let n = r?; // zaman aşımında hata döner → ilişki kapanır
                if n == 0 { return Ok(()); }
                sock.send(&socks::udp_wrap(&target, &buf[..n])?).await?;
                c.stats.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
            }
            r = sock.recv(&mut rbuf) => {
                let n = r?;
                if let Some(off) = socks::udp_payload_offset(&rbuf[..n]) {
                    udp.write_all(&rbuf[off..n]).await?;
                    c.stats.bytes_down.fetch_add((n - off) as u64, Ordering::Relaxed);
                }
            }
            r = ctrl.read(&mut ctrl_buf) => {
                if matches!(r, Ok(0) | Err(_)) { return Ok(()); }
            }
        }
    }
}
