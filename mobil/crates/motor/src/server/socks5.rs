//! SOCKS5 sunucusu. Kimlik doğrulama yok: yalnız hotspot alt ağı kabul edilir.

use super::{udp, Server, REQUEST};
use crate::addr::TargetAddr;
use crate::serve::serve;
use crate::socks::{put_addr, read_addr, CONNECT, UDP_ASSOCIATE};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub async fn handle(srv: &Server, mut sock: TcpStream, peer: SocketAddr) -> io::Result<()> {
    let (cmd, target) = timeout(REQUEST, async {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).await?;
        let mut yontemler = vec![0u8; usize::from(h[1])];
        sock.read_exact(&mut yontemler).await?;
        if !yontemler.contains(&0) {
            sock.write_all(&[5, 0xFF]).await?;
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        sock.write_all(&[5, 0]).await?;
        let mut q = [0u8; 3];
        sock.read_exact(&mut q).await?;
        Ok::<_, io::Error>((q[1], read_addr(&mut sock).await?))
    })
    .await??;

    match cmd {
        CONNECT => {
            let listed = target.domain().is_some_and(|d| srv.shared.is_listed(d));
            match srv.shared.resolver.connect(&target, listed, srv.guard).await {
                Ok(up) => {
                    reply(&mut sock, 0, None).await?;
                    serve(&srv.shared, &srv.stats, sock, up, &target, Vec::new(), srv.guard).await
                }
                Err(e) => {
                    let kod = match e.kind() {
                        io::ErrorKind::PermissionDenied => 2,
                        io::ErrorKind::NotFound => 4,
                        _ => 5,
                    };
                    reply(&mut sock, kod, None).await?;
                    Err(e)
                }
            }
        }
        UDP_ASSOCIATE => {
            let (ic, dis) = udp::bind(srv).await?;
            reply(&mut sock, 0, Some(ic.local_addr()?)).await?;
            udp::relay(srv, sock, peer, ic, dis).await
        }
        _ => reply(&mut sock, 7, None).await,
    }
}

async fn reply(sock: &mut TcpStream, kod: u8, adr: Option<SocketAddr>) -> io::Result<()> {
    let mut v = vec![5, kod, 0];
    put_addr(&mut v, &TargetAddr::Ip(adr.unwrap_or((Ipv4Addr::UNSPECIFIED, 0).into())));
    sock.write_all(&v).await
}
