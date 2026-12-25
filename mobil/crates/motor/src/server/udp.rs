//! SOCKS5 UDP: oyun, sesli arama. Kontrol bağlantısı kapanınca ya da 2 dk sessizlikte biter.
//! Paketler ortak tamponda yerinde çevrilir; ilişki başına tampon ayrılmaz.

use super::Server;
use crate::addr::TargetAddr;
use crate::relay::with_buf;
use crate::socks::{put_udp_head, udp_head, MAX_HEAD};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{sleep_until, Instant};

const IDLE: Duration = Duration::from_secs(120);

pub async fn bind(srv: &Server) -> io::Result<(UdpSocket, UdpSocket)> {
    Ok((UdpSocket::bind((srv.ip, 0)).await?, UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?))
}

pub async fn relay(srv: &Server, mut ctrl: TcpStream, peer: SocketAddr, ic: UdpSocket, dis: UdpSocket) -> io::Result<()> {
    let mut istemci: Option<SocketAddr> = None;
    let mut dis6: Option<UdpSocket> = None;
    let mut son = Instant::now();
    let mut bos = [0u8; 16];
    let bekci = sleep_until(son + IDLE);
    tokio::pin!(bekci);
    loop {
        tokio::select! {
            r = ctrl.read(&mut bos) => {
                if matches!(r, Ok(0) | Err(_)) {
                    return Ok(());
                }
            }
            r = ic.readable() => {
                r?;
                // Çözülmesi gereken ad varsa paketi kopyalayıp dışarıda bekleriz.
                while let Some(p) = from_client(srv, &ic, &dis, dis6.as_ref(), peer, &mut istemci)? {
                    let (t, veri) = p;
                    let listed = t.domain().is_some_and(|d| srv.shared.is_listed(d));
                    let ips = match &t {
                        TargetAddr::Ip(a) => vec![a.ip()],
                        TargetAddr::Domain(h, _) => srv.shared.resolver.lookup(h, listed).await.unwrap_or_default(),
                    };
                    let Some(ip) = ips.into_iter().find(|ip| !srv.guard || !crate::policy::is_forbidden_target(*ip))
                    else { continue };
                    if ip.is_ipv6() && dis6.is_none() {
                        dis6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok();
                    }
                    if let Some(s) = if ip.is_ipv6() { dis6.as_ref() } else { Some(&dis) } {
                        let _ = s.send_to(&veri, (ip, t.port())).await;
                    }
                }
                son = Instant::now();
            }
            r = dis.readable() => {
                r?;
                to_client(srv, &dis, &ic, istemci);
                son = Instant::now();
            }
            r = async { match &dis6 { Some(s) => s.readable().await, None => std::future::pending().await } } => {
                r?;
                if let Some(s) = &dis6 {
                    to_client(srv, s, &ic, istemci);
                }
                son = Instant::now();
            }
            _ = &mut bekci => {
                if son.elapsed() >= IDLE {
                    return Ok(());
                }
                bekci.as_mut().reset(son + IDLE); // süre paket başına değil, dolunca tazelenir
            }
        }
    }
}

type Waiting = (TargetAddr, Vec<u8>);

/// Bekleyen bütün paketleri iletir. Adı henüz çözülmemiş ya da v6 soketi açılmamış paketi geri verir.
fn from_client(
    srv: &Server,
    ic: &UdpSocket,
    dis: &UdpSocket,
    dis6: Option<&UdpSocket>,
    peer: SocketAddr,
    istemci: &mut Option<SocketAddr>,
) -> io::Result<Option<Waiting>> {
    with_buf(|b| loop {
        let (n, kim) = match ic.try_recv_from(b) {
            Ok(x) => x,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        };
        if kim.ip() != peer.ip() {
            continue; // yalnız bu ilişkiyi açan cihaz
        }
        *istemci = Some(kim);
        let Some((t, bas)) = udp_head(&b[..n]) else { continue };
        let veri = &b[bas..n];
        srv.stats.add_up(veri.len());
        let TargetAddr::Ip(a) = &t else { return Ok(Some((t, veri.to_vec()))) };
        if srv.guard && crate::policy::is_forbidden_target(a.ip()) {
            continue;
        }
        match if a.is_ipv6() { dis6 } else { Some(dis) } {
            Some(s) => {
                let _ = s.try_send_to(veri, *a);
            }
            None => return Ok(Some((t, veri.to_vec()))),
        }
    })
}

fn to_client(srv: &Server, dis: &UdpSocket, ic: &UdpSocket, istemci: Option<SocketAddr>) {
    with_buf(|b| {
        while let Ok((n, src)) = dis.try_recv_from(&mut b[MAX_HEAD..]) {
            srv.stats.add_down(n);
            if let Some(c) = istemci {
                let bas = put_udp_head(b, src);
                let _ = ic.try_send_to(&b[bas..MAX_HEAD + n], c);
            }
        }
    });
}
