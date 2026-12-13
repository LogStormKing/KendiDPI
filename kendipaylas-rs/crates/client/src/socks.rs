//! Paylaşan telefona SOCKS5 istemcisi (CONNECT + UDP ASSOCIATE).

use kendi_core::TargetAddr;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const TIMEOUT: Duration = Duration::from_secs(10);

async fn handshake(proxy: SocketAddr) -> io::Result<TcpStream> {
    let mut s = tokio::time::timeout(TIMEOUT, TcpStream::connect(proxy))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "paylaşana bağlanılamadı"))??;
    s.set_nodelay(true)?;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r != [0x05, 0x00] {
        return Err(io::Error::other("socks: kimlik doğrulama reddedildi"));
    }
    Ok(s)
}

/// SOCKS adres alanını yazar. Hedef hostname ise ATYP=0x03 ile ADI gönderir (DNS sunucuda çözülür).
pub fn encode_addr(out: &mut Vec<u8>, target: &TargetAddr) -> io::Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(a)) => {
            out.push(0x01);
            out.extend_from_slice(&a.ip().octets());
        }
        TargetAddr::Ip(SocketAddr::V6(a)) => {
            out.push(0x04);
            out.extend_from_slice(&a.ip().octets());
        }
        TargetAddr::Domain(h, _) => {
            let len = u8::try_from(h.len()).map_err(|_| io::Error::other("host çok uzun"))?;
            out.push(0x03);
            out.push(len);
            out.extend_from_slice(h.as_bytes());
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    Ok(())
}

/// Komut gönder, cevabı oku, BND adresini döndür.
async fn command(s: &mut TcpStream, cmd: u8, target: &TargetAddr) -> io::Result<SocketAddr> {
    let mut req = vec![0x05, cmd, 0x00];
    encode_addr(&mut req, target)?;
    s.write_all(&req).await?;

    let mut head = [0u8; 4];
    tokio::time::timeout(TIMEOUT, s.read_exact(&mut head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks cevabı gelmedi"))??;
    if head[1] != 0x00 {
        return Err(io::Error::new(
            if head[1] == 0x02 {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::ConnectionRefused
            },
            format!("socks: hata kodu {}", head[1]),
        ));
    }
    Ok(match head[3] {
        0x01 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
            SocketAddr::from((
                Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                u16::from_be_bytes([b[4], b[5]]),
            ))
        }
        0x04 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[..16]);
            SocketAddr::from((Ipv6Addr::from(ip), u16::from_be_bytes([b[16], b[17]])))
        }
        0x03 => {
            let l = s.read_u8().await? as usize;
            let mut b = vec![0u8; l + 2];
            s.read_exact(&mut b).await?;
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }
        _ => return Err(io::Error::other("socks: bilinmeyen ATYP")),
    })
}

/// SOCKS5 CONNECT.
pub async fn connect(proxy: SocketAddr, target: &TargetAddr) -> io::Result<TcpStream> {
    let mut s = handshake(proxy).await?;
    command(&mut s, 0x01, target).await?;
    Ok(s)
}

/// SOCKS5 UDP ASSOCIATE. Dönen TCP bağlantısı açık tutulmalı (kapanınca ilişki biter).
/// UDP soketi sunucunun relay adresine `connect` edilmiş olarak döner.
pub async fn udp_associate(proxy: SocketAddr) -> io::Result<(TcpStream, UdpSocket)> {
    let mut s = handshake(proxy).await?;
    let mut relay = command(
        &mut s,
        0x03,
        &TargetAddr::Ip(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
    )
    .await?;
    if relay.ip().is_unspecified() {
        relay.set_ip(proxy.ip());
    }
    let u = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?;
    u.connect(relay).await?;
    Ok((s, u))
}

/// UDP paketinin başına SOCKS başlığı ekler.
pub fn udp_wrap(target: &TargetAddr, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut v = Vec::with_capacity(data.len() + 262);
    v.extend_from_slice(&[0, 0, 0]);
    encode_addr(&mut v, target)?;
    v.extend_from_slice(data);
    Ok(v)
}

/// Gelen UDP paketinden SOCKS başlığını söker, verinin başladığı yeri döndürür.
pub fn udp_payload_offset(b: &[u8]) -> Option<usize> {
    if b.len() < 4 || b[2] != 0 {
        return None;
    }
    let off = match b[3] {
        0x01 => 10,
        0x04 => 22,
        0x03 => 7 + *b.get(4)? as usize,
        _ => return None,
    };
    (b.len() >= off).then_some(off)
}
