//! Tek port, iki protokol. İlk baytı `peek` ile okuyup ayırt ediyoruz (eski Java ile aynı fikir).
//!
//! Bağlantı başına THREAD YOK: her bağlantı bir tokio görevi (birkaç KB bellek).

use crate::{http, socks5, Server};
use kendi_core::policy;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

pub async fn run(
    srv: Arc<Server>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    // Sadece hotspot arayüzünün IP'sine bind → mobil veri tarafından erişilemez.
    let addr = SocketAddr::from((srv.config.bind_ip, srv.config.port));
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("dinleniyor: {addr}");

    loop {
        tokio::select! {
            res = listener.accept() => {
                let (sock, peer) = match res {
                    Ok(x) => x,
                    Err(e) => { tracing::warn!("accept: {e}"); continue; }
                };
                // Çift kontrol: bind'a ek olarak alt ağ kontrolü.
                if !policy::is_allowed_client(peer.ip(), &srv.config.allowed_subnet) {
                    tracing::warn!("reddedildi (alt ağ dışı): {peer}");
                    continue;
                }
                let srv = srv.clone();
                tokio::spawn(async move {
                    let _guard = srv.stats.conn_guard(); // wake lock sayacı
                    if let Err(e) = handle(srv.clone(), sock, peer).await {
                        tracing::debug!("{peer}: {e}");
                    }
                });
            }
            _ = shutdown.changed() => {
                tracing::info!("kapanıyor");
                return Ok(());
            }
        }
    }
}

async fn handle(srv: Arc<Server>, sock: TcpStream, peer: SocketAddr) -> std::io::Result<()> {
    sock.set_nodelay(true)?;
    let mut first = [0u8; 1];
    if sock.peek(&mut first).await? == 0 {
        return Ok(());
    }
    match first[0] {
        0x05 => socks5::handle(srv, sock, peer).await,
        _ => http::handle(srv, sock, peer).await,
    }
}
