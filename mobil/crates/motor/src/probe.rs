//! "Bağlantıyı sına": paylaşana erişim, paylaşan üzerinden TCP ve UDP. Sonuç ekranda gösterilen metindir.

use crate::addr::TargetAddr;
use crate::socks::{self, Dial};
use kendidpi_core::dns::{build_dns_query, parse_dns_addresses};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub async fn run(server: &Dial) -> String {
    let mut out = step("Paylaşan telefona erişim", ping(server)).await;
    if out.starts_with('✓') {
        out += &step("İnternet (TCP)", tcp(server)).await;
        out += &step("Oyun ve arama (UDP)", udp(server)).await;
    }
    out.trim_end().to_string()
}

async fn step(ad: &str, f: impl Future<Output = io::Result<()>>) -> String {
    let t = Instant::now();
    match tokio::time::timeout(Duration::from_secs(8), f).await {
        Ok(Ok(())) => format!("✓ {ad}: {} ms\n", t.elapsed().as_millis()),
        Ok(Err(e)) => format!("✗ {ad}: {}\n", explain(&e)),
        Err(_) => format!("✗ {ad}: cevap yok\n"),
    }
}

fn explain(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => "bağlantı reddedildi (paylaşım açık mı?)".into(),
        io::ErrorKind::TimedOut => "cevap yok".into(),
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable => "ağa ulaşılamıyor".into(),
        _ => e.to_string(),
    }
}

/// Karşıda KendiPaylaş/KendiDPI paylaşımı mı var? (en çok 3 sn: başka bir sunucu hiç kapatmayabilir)
pub async fn ping(server: &Dial) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(3), ask(server)).await?
}

async fn ask(server: &Dial) -> io::Result<()> {
    let mut s = server.tcp().await?;
    s.write_all(b"GET /ping HTTP/1.1\r\nHost: kendi\r\nConnection: close\r\n\r\n").await?;
    let mut b = Vec::new();
    s.take(4096).read_to_end(&mut b).await?;
    let govde = b.windows(4).position(|w| w == b"\r\n\r\n").map_or(&[][..], |i| &b[i + 4..]);
    if govde.trim_ascii_start().starts_with(b"kendipaylas") {
        Ok(())
    } else {
        Err(io::Error::other("bu adreste paylaşım yok"))
    }
}

async fn tcp(server: &Dial) -> io::Result<()> {
    socks::connect(server, &TargetAddr::Domain("www.google.com".into(), 443)).await.map(|_| ())
}

async fn udp(server: &Dial) -> io::Result<()> {
    let (_ctrl, s) = socks::udp_associate(server).await?;
    let mut q = vec![0, 0, 0];
    socks::put_addr(&mut q, &TargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 53))));
    q.extend_from_slice(&build_dns_query("www.google.com", 1, 0x4B50));
    s.send(&q).await?;
    let mut b = [0u8; 1500];
    let n = s.recv(&mut b).await?;
    match socks::udp_head(&b[..n]) {
        Some((_, off)) if !parse_dns_addresses(&b[off..n]).is_empty() => Ok(()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}
