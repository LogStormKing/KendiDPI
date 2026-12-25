//! Paylaşım sunucusu: gerçek soketlerle SOCKS5, HTTP ve UDP.

use kendi_motor::addr::TargetAddr;
use kendi_motor::server::Server;
use kendi_motor::stats::Stats;
use kendi_motor::socks::Dial;
use kendi_motor::{probe, socks, Shared};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

async fn sunucu(guard: bool) -> (SocketAddr, Arc<Stats>, watch::Sender<bool>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (adr, stats, (tx, rx)) = (l.local_addr().unwrap(), Arc::new(Stats::default()), watch::channel(false));
    let s = Server { shared: Shared::new(None), stats: stats.clone(), ip: Ipv4Addr::LOCALHOST, prefix: 8, guard };
    tokio::spawn(s.run(l, rx));
    (adr, stats, tx)
}

/// Gelen her şeyi büyük harfle geri yollar.
async fn yanki() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while let Ok(n @ 1..) = s.read(&mut b).await {
                    s.write_all(&b[..n].to_ascii_uppercase()).await.unwrap();
                }
            });
        }
    });
    adr
}

async fn http(srv: SocketAddr, istek: &str) -> String {
    let mut s = TcpStream::connect(srv).await.unwrap();
    s.write_all(istek.as_bytes()).await.unwrap();
    let mut b = Vec::new();
    s.read_to_end(&mut b).await.unwrap();
    String::from_utf8(b).unwrap()
}

#[tokio::test]
async fn socks_ve_canli_sayac() {
    let (srv, stats, _t) = sunucu(false).await;
    let mut s = socks::connect(&Dial::new(srv), &TargetAddr::Ip(yanki().await)).await.unwrap();
    s.write_all(b"merhaba").await.unwrap();
    let mut b = [0u8; 7];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"MERHABA");
    // bağlantı hâlâ açıkken sayaçlar güncel
    assert_eq!((stats.up.load(Relaxed), stats.down.load(Relaxed), stats.active.load(Relaxed)), (7, 7, 1));
}

#[tokio::test]
async fn yasak_hedefler() {
    let (srv, _, _t) = sunucu(true).await;
    for h in ["127.0.0.1:80", "192.168.1.1:80", "10.0.0.1:22", "[::ffff:127.0.0.1]:80"] {
        let e = socks::connect(&Dial::new(srv), &TargetAddr::parse(h).unwrap()).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{h}");
        assert!(http(srv, &format!("CONNECT {h} HTTP/1.1\r\n\r\n")).await.starts_with("HTTP/1.1 403"), "{h}");
    }
}

#[tokio::test]
async fn http_yollari() {
    let (srv, _, _t) = sunucu(false).await;
    let hedef = yanki().await;
    assert!(probe::ping(&Dial::new(srv)).await.is_ok());
    assert!(probe::ping(&Dial::new(hedef)).await.is_err());
    assert!(http(srv, "GET /proxy.pac HTTP/1.1\r\n\r\n").await.contains("SOCKS5 127.0.0.1:8080"));
    assert!(http(srv, "GET /yok HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 404"));
    assert!(http(srv, "CONNECT bozuk HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 400"));

    // CONNECT ile birlikte gelen ilk veri kaybolmaz
    let mut s = TcpStream::connect(srv).await.unwrap();
    s.write_all(format!("CONNECT {hedef} HTTP/1.1\r\nHost: x\r\n\r\nilk").as_bytes()).await.unwrap();
    let mut b = vec![0u8; 42];
    s.read_exact(&mut b).await.unwrap();
    assert!(b.ends_with(b"\r\n\r\nILK"), "{}", String::from_utf8_lossy(&b));

    // düz HTTP: yol ve başlıklar yeniden yazılır, gövde aynen gider
    let mut s = TcpStream::connect(srv).await.unwrap();
    let istek = format!("POST http://{hedef}/a?b HTTP/1.1\r\nHost: {hedef}\r\nProxy-Connection: x\r\nContent-Length: 4\r\n\r\nveri");
    s.write_all(istek.as_bytes()).await.unwrap();
    let beklenen = format!("POST /A?B HTTP/1.1\r\nHOST: {hedef}\r\nCONTENT-LENGTH: 4\r\nCONNECTION: CLOSE\r\n\r\nVERI");
    let mut b = vec![0u8; beklenen.len()];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(String::from_utf8(b).unwrap(), beklenen);
}

#[tokio::test]
async fn sinirsiz_baslik_kabul_edilmez() {
    let (srv, _, _t) = sunucu(false).await;
    let mut s = TcpStream::connect(srv).await.unwrap();
    let mut giden = 0;
    // Satır sonu hiç gelmiyor: sunucu 16 KB civarında kapatmalı.
    while giden < 8 << 20 && s.write_all(&[b'A'; 4096]).await.is_ok() {
        giden += 4096;
        tokio::task::yield_now().await;
    }
    assert!(giden < 8 << 20);
}

#[tokio::test]
async fn udp_iliskisi() {
    let (srv, stats, _t) = sunucu(false).await;
    let hedef = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let adr = hedef.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 2048];
        while let Ok((n, kim)) = hedef.recv_from(&mut b).await {
            hedef.send_to(&b[..n].to_ascii_uppercase(), kim).await.unwrap();
        }
    });
    let (ctrl, u) = socks::udp_associate(&Dial::new(srv)).await.unwrap();
    for veri in [&b"bir"[..], b"iki", &[b'x'; 1400]] {
        let mut p = vec![0, 0, 0];
        socks::put_addr(&mut p, &TargetAddr::Ip(adr));
        p.extend_from_slice(veri);
        u.send(&p).await.unwrap();
        let mut b = [0u8; 2048];
        let n = u.recv(&mut b).await.unwrap();
        let (kimden, off) = socks::udp_head(&b[..n]).unwrap();
        assert_eq!((kimden, &b[off..n]), (TargetAddr::Ip(adr), &veri.to_ascii_uppercase()[..]));
    }
    assert_eq!(stats.active.load(Relaxed), 1);
    drop(ctrl); // kontrol bağlantısı kapanınca ilişki biter
    for _ in 0..200 {
        if stats.active.load(Relaxed) == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("UDP ilişkisi kapanmadı");
}
