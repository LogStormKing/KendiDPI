//! PAYLAŞAN telefon: hotspot'a bağlanan cihazlar için tek portta SOCKS5 + HTTP vekil sunucu.
//!
//! Trafik telefonun kendi soketlerinden çıkar, yönlendirilmez: paketin TTL'i düşmez.

mod http;
mod socks5;
mod udp;

use crate::policy::{self, Cidr4};
use crate::relay::reset;
use crate::stats::Stats;
use crate::Shared;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub const PORT: u16 = 8080;
/// İstemci isteğini bu sürede tamamlamazsa bağlantı kapatılır.
const REQUEST: Duration = Duration::from_secs(15);

pub struct Server {
    pub shared: Arc<Shared>,
    pub stats: Arc<Stats>,
    /// Hotspot arayüzünün adresi. Yalnız buradan dinlenir: mobil veri tarafından erişilemez.
    pub ip: Ipv4Addr,
    pub prefix: u8,
    /// Yasak hedef denetimi; yalnız testler kapatır.
    pub guard: bool,
}

impl Server {
    pub async fn run(self, listener: TcpListener, mut stop: watch::Receiver<bool>) -> io::Result<()> {
        let srv = Arc::new(self);
        let ag = Cidr4::new(srv.ip, srv.prefix);
        log::info!("paylaşım dinliyor: {}", listener.local_addr()?);
        loop {
            let r = tokio::select! {
                r = listener.accept() => r,
                _ = stop.changed() => return Ok(()),
            };
            let (sock, peer) = match r {
                Ok(x) => x,
                Err(e) => {
                    // Ör. dosya sınırı doldu: hemen yeniden denemek işlemciyi boşa döndürür.
                    log::warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            };
            if !policy::is_allowed_client(peer.ip(), &ag) {
                reset(sock);
                continue;
            }
            let srv = srv.clone();
            tokio::spawn(async move {
                let _sayac = srv.stats.conn();
                if let Err(e) = handle(&srv, sock, peer).await {
                    log::debug!("{peer}: {e}");
                }
            });
        }
    }
}

async fn handle(srv: &Server, sock: TcpStream, peer: SocketAddr) -> io::Result<()> {
    sock.set_nodelay(true)?;
    let mut ilk = [0u8; 1];
    if tokio::time::timeout(REQUEST, sock.peek(&mut ilk)).await?? == 0 {
        return Ok(());
    }
    match ilk[0] {
        5 => socks5::handle(srv, sock, peer).await,
        _ => http::handle(srv, sock).await,
    }
}
