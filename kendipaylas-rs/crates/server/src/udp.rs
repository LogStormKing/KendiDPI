//! SOCKS5 UDP ASSOCIATE (RFC 1928 §7).
//!
//! İstemci önce TCP ile "UDP istiyorum" der; biz hotspot IP'sinde bir UDP portu açıp
//! adresini bildiririz. İstemci oraya `[RSV RSV FRAG ATYP ADDR PORT DATA]` gönderir,
//! biz başlığı söküp hedefe yollarız; dönen cevaba başlık ekleyip geri yollarız.
//! TCP kontrol bağlantısı kapanınca (ya da uzun süre trafik olmayınca) ilişki biter.

use crate::Server;
use kendi_core::TargetAddr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};

const IDLE: Duration = Duration::from_secs(120);
const MAX_DGRAM: usize = 64 * 1024;

/// UDP soketini açar; adresini döndürür (SOCKS cevabında BND.ADDR olarak gider).
pub async fn bind(srv: &Server) -> io::Result<(UdpSocket, UdpSocket)> {
    let inbound = UdpSocket::bind(SocketAddr::from((srv.config.bind_ip, 0))).await?;
    // Dışarı giden soket: sistemin varsayılan ağı (paylaşanda mobil veri).
    let outbound = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?;
    Ok((inbound, outbound))
}

pub async fn relay(
    srv: Arc<Server>,
    mut ctrl: TcpStream,
    peer: SocketAddr,
    inbound: UdpSocket,
    outbound: UdpSocket,
) -> io::Result<()> {
    let mut client_addr: Option<SocketAddr> = None;
    let mut in_buf = vec![0u8; MAX_DGRAM];
    let mut out_buf = vec![0u8; MAX_DGRAM];
    let mut out6_buf = vec![0u8; MAX_DGRAM];
    let mut ctrl_buf = [0u8; 64];
    // v6 hedef gelirse diye ayrı soket (gerekirse açılır).
    let mut outbound6: Option<UdpSocket> = None;

    loop {
        tokio::select! {
            r = ctrl.read(&mut ctrl_buf) => {
                // Kontrol bağlantısı kapandı → ilişki biter.
                if matches!(r, Ok(0) | Err(_)) { return Ok(()); }
            }
            r = tokio::time::timeout(IDLE, inbound.recv_from(&mut in_buf)) => {
                let (n, from) = match r { Ok(x) => x?, Err(_) => return Ok(()) };
                // Sadece bu TCP bağlantısını açan istemciden kabul et.
                if from.ip() != peer.ip() { continue; }
                client_addr = Some(from);
                let Some((target, off)) = parse_header(&in_buf[..n]) else { continue };
                let addrs = match srv.dns.resolve(&target).await { Ok(a) => a, Err(_) => continue };
                let dst = addrs[0];
                let payload = &in_buf[off..n];
                let sock = if dst.is_ipv6() {
                    if outbound6.is_none() {
                        outbound6 = UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))).await.ok();
                    }
                    match &outbound6 { Some(s) => s, None => continue }
                } else { &outbound };
                if sock.send_to(payload, dst).await.is_ok() {
                    srv.stats.bytes_up.fetch_add(payload.len() as u64, Ordering::Relaxed);
                }
            }
            r = outbound.recv_from(&mut out_buf) => {
                let (n, src) = r?;
                if let Some(c) = client_addr {
                    let pkt = wrap(src, &out_buf[..n]);
                    let _ = inbound.send_to(&pkt, c).await;
                    srv.stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
            r = async { match &outbound6 { Some(s) => s.recv_from(&mut out6_buf).await, None => std::future::pending().await } } => {
                let (n, src) = r?;
                if let Some(c) = client_addr {
                    let pkt = wrap(src, &out6_buf[..n]);
                    let _ = inbound.send_to(&pkt, c).await;
                    srv.stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
    }
}

/// `[RSV RSV FRAG ATYP ADDR PORT]` başlığını çözer → (hedef, veri başlangıcı).
/// Parçalı (FRAG != 0) paketler desteklenmez, atılır (pratikte kimse kullanmıyor).
pub fn parse_header(b: &[u8]) -> Option<(TargetAddr, usize)> {
    if b.len() < 4 || b[2] != 0 {
        return None;
    }
    match b[3] {
        0x01 if b.len() >= 10 => {
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            Some((
                TargetAddr::Ip(SocketAddr::from((ip, u16::from_be_bytes([b[8], b[9]])))),
                10,
            ))
        }
        0x04 if b.len() >= 22 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[4..20]);
            Some((
                TargetAddr::Ip(SocketAddr::from((
                    Ipv6Addr::from(a),
                    u16::from_be_bytes([b[20], b[21]]),
                ))),
                22,
            ))
        }
        0x03 if b.len() >= 5 => {
            let l = b[4] as usize;
            if b.len() < 5 + l + 2 {
                return None;
            }
            let name = std::str::from_utf8(&b[5..5 + l]).ok()?.to_ascii_lowercase();
            let port = u16::from_be_bytes([b[5 + l], b[6 + l]]);
            Some((TargetAddr::Domain(name, port), 7 + l))
        }
        _ => None,
    }
}

/// Cevabın başına SOCKS UDP başlığı ekler.
pub fn wrap(src: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(data.len() + 22);
    v.extend_from_slice(&[0, 0, 0]);
    match src.ip() {
        IpAddr::V4(ip) => {
            v.push(0x01);
            v.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            v.push(0x04);
            v.extend_from_slice(&ip.octets());
        }
    }
    v.extend_from_slice(&src.port().to_be_bytes());
    v.extend_from_slice(data);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let src: SocketAddr = "1.2.3.4:53".parse().unwrap();
        let pkt = wrap(src, b"hi");
        let (t, off) = parse_header(&pkt).unwrap();
        assert_eq!(t, TargetAddr::Ip(src));
        assert_eq!(&pkt[off..], b"hi");

        let mut d = vec![0, 0, 0, 3, 7];
        d.extend_from_slice(b"Ex.COM1");
        d.extend_from_slice(&443u16.to_be_bytes());
        d.extend_from_slice(b"x");
        let (t, off) = parse_header(&d).unwrap();
        assert_eq!(t, TargetAddr::Domain("ex.com1".into(), 443));
        assert_eq!(&d[off..], b"x");

        assert!(parse_header(&[0, 0, 1, 1, 0, 0, 0, 0, 0, 0]).is_none()); // FRAG != 0
    }
}
