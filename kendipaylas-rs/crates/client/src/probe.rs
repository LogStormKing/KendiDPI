//! Bağlantı testi (eski Java sürümündeki 3 adımlı test):
//!   1. Proxy'ye erişim + sürüm   (HTTP GET /ping)
//!   2. Proxy üzerinden TCP        (SOCKS5 CONNECT)
//!   3. Proxy üzerinden UDP        (SOCKS5 UDP ASSOCIATE ile DNS sorgusu)
//! Sonuç insan okunur Türkçe metin; Kotlin doğrudan ekranda gösterir.

use crate::socks;
use kendi_core::TargetAddr;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const STEP_TIMEOUT: Duration = Duration::from_secs(8);

pub async fn run(proxy: SocketAddr, tcp_host: &str) -> String {
    let mut out = String::new();
    out += &line("Paylaşana erişim", step(ping(proxy)).await);
    out += &line("TCP (proxy üzerinden)", step(tcp(proxy, tcp_host)).await);
    out += &line(
        "UDP (proxy üzerinden DNS)",
        step(udp(proxy, tcp_host)).await,
    );
    out
}

fn line(name: &str, r: Result<String, String>) -> String {
    match r {
        Ok(s) => format!("✓ {name}: {s}\n"),
        Err(e) => format!("✗ {name}: {e}\n"),
    }
}

async fn step<F: std::future::Future<Output = std::io::Result<String>>>(
    f: F,
) -> Result<String, String> {
    let t = Instant::now();
    match tokio::time::timeout(STEP_TIMEOUT, f).await {
        Ok(Ok(s)) => Ok(format!("{s} ({} ms)", t.elapsed().as_millis())),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("zaman aşımı".into()),
    }
}

async fn ping(proxy: SocketAddr) -> std::io::Result<String> {
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(b"GET /ping HTTP/1.1\r\nHost: kendi\r\nConnection: close\r\n\r\n")
        .await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await?;
    let txt = String::from_utf8_lossy(&buf);
    let body = txt
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or("")
        .trim()
        .to_string();
    if body.starts_with("kendipaylas") {
        Ok(body)
    } else {
        Err(std::io::Error::other("cevap KendiPaylaş değil"))
    }
}

async fn tcp(proxy: SocketAddr, host: &str) -> std::io::Result<String> {
    let _s = socks::connect(proxy, &TargetAddr::Domain(host.into(), 443)).await?;
    Ok(format!("{host}:443 bağlandı"))
}

async fn udp(proxy: SocketAddr, name: &str) -> std::io::Result<String> {
    let (_ctrl, sock) = socks::udp_associate(proxy).await?;
    let mut q = vec![0x4B, 0x50, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    let dns: SocketAddr = "1.1.1.1:53".parse().unwrap();
    sock.send(&socks::udp_wrap(&TargetAddr::Ip(dns), &q)?)
        .await?;
    let mut buf = [0u8; 1500];
    let n = sock.recv(&mut buf).await?;
    let off = socks::udp_payload_offset(&buf[..n])
        .ok_or_else(|| std::io::Error::other("bozuk UDP cevabı"))?;
    let r = &buf[off..n];
    if r.len() >= 8 && r[..2] == [0x4B, 0x50] && u16::from_be_bytes([r[6], r[7]]) > 0 {
        Ok(format!("{name} çözüldü"))
    } else {
        Err(std::io::Error::other("DNS cevabı boş"))
    }
}
