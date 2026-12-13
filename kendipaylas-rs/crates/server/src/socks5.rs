//! SOCKS5 (RFC 1928). Kimlik doğrulama yok (sadece yerel ağ kabul ediliyor).
//!
//! - CONNECT       → TCP relay (çalışıyor)
//! - UDP ASSOCIATE → `udp.rs` (oyunlar, QUIC, sesli arama vb.)

use crate::{relay, udp, Server};
use kendi_core::TargetAddr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const REP_OK: u8 = 0x00;
const REP_FAIL: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_CMD_UNSUPPORTED: u8 = 0x07;

pub async fn handle(
    srv: Arc<Server>,
    mut sock: TcpStream,
    peer: SocketAddr,
) -> std::io::Result<()> {
    // 1) Selamlaşma: VER NMETHODS METHODS... → "no auth" seç.
    let mut hdr = [0u8; 2];
    sock.read_exact(&mut hdr).await?;
    let mut methods = vec![0u8; hdr[1] as usize];
    sock.read_exact(&mut methods).await?;
    sock.write_all(&[0x05, 0x00]).await?;

    // 2) İstek: VER CMD RSV ATYP ADDR PORT
    let mut req = [0u8; 4];
    sock.read_exact(&mut req).await?;
    let target = read_addr(&mut sock, req[3]).await?;

    match req[1] {
        CMD_CONNECT => {
            let out = match srv.dns.connect(&target).await {
                Ok(s) => s,
                Err(e) => {
                    let rep = if e.kind() == std::io::ErrorKind::PermissionDenied {
                        REP_NOT_ALLOWED
                    } else {
                        REP_FAIL
                    };
                    reply(&mut sock, rep).await?;
                    return Err(e);
                }
            };
            reply(&mut sock, REP_OK).await?;
            relay::tcp(srv, sock, out, &target, Vec::new()).await
        }
        CMD_UDP_ASSOCIATE => {
            let (inbound, outbound) = match udp::bind(&srv).await {
                Ok(x) => x,
                Err(e) => {
                    reply(&mut sock, REP_FAIL).await?;
                    return Err(e);
                }
            };
            reply_addr(&mut sock, REP_OK, inbound.local_addr()?).await?;
            udp::relay(srv, sock, peer, inbound, outbound).await
        }
        _ => reply(&mut sock, REP_CMD_UNSUPPORTED).await,
    }
}

async fn read_addr(sock: &mut TcpStream, atyp: u8) -> std::io::Result<TargetAddr> {
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "geçersiz ATYP");
    let t = match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            sock.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            TargetAddr::Ip(SocketAddr::from((ip, u16::from_be_bytes([b[4], b[5]]))))
        }
        0x03 => {
            let len = sock.read_u8().await? as usize;
            let mut name = vec![0u8; len];
            sock.read_exact(&mut name).await?;
            let port = sock.read_u16().await?;
            let name = String::from_utf8(name).map_err(|_| bad())?;
            TargetAddr::Domain(name.to_ascii_lowercase(), port)
        }
        0x04 => {
            let mut b = [0u8; 18];
            sock.read_exact(&mut b).await?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[..16]);
            TargetAddr::Ip(SocketAddr::from((
                Ipv6Addr::from(ip),
                u16::from_be_bytes([b[16], b[17]]),
            )))
        }
        _ => return Err(bad()),
    };
    Ok(t)
}

async fn reply(sock: &mut TcpStream, rep: u8) -> std::io::Result<()> {
    // BND.ADDR = 0.0.0.0:0 (çoğu istemci umursamaz).
    sock.write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}

/// UDP ASSOCIATE cevabı: istemci UDP paketlerini BU adrese yollayacak.
async fn reply_addr(sock: &mut TcpStream, rep: u8, addr: SocketAddr) -> std::io::Result<()> {
    let mut v = vec![0x05, rep, 0x00];
    match addr {
        SocketAddr::V4(a) => {
            v.push(0x01);
            v.extend_from_slice(&a.ip().octets());
        }
        SocketAddr::V6(a) => {
            v.push(0x04);
            v.extend_from_slice(&a.ip().octets());
        }
    }
    v.extend_from_slice(&addr.port().to_be_bytes());
    sock.write_all(&v).await
}
