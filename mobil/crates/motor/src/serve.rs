//! Bir bağlantının hedefe taşınması: gerekiyorsa bölerek, sonra düz aktarım.
//! Tünel de paylaşım sunucusu da bunu kullanır.

use crate::addr::TargetAddr;
use crate::relay::{relay, reset, with_buf};
use crate::stats::Stats;
use crate::Shared;
use kendidpi_core::tls::parse_client_hello;
use std::io;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};

/// Yarım gelen ClientHello'nun kalanı için en çok bekleme.
const HELLO_REST: Duration = Duration::from_secs(1);

/// `early`: istemciden önceden okunmuş veri. `guard` için bkz. `Resolver::connect`.
pub async fn serve(
    shared: &Shared,
    stats: &Arc<Stats>,
    client: TcpStream,
    mut upstream: TcpStream,
    target: &TargetAddr,
    mut early: Vec<u8>,
    guard: bool,
) -> io::Result<()> {
    if early.is_empty() {
        // Önce sunucu konuşuyorsa (ör. SSH) bekletme.
        tokio::select! {
            biased;
            r = read_some(&client, &mut early) => r?,
            r = upstream.readable() => r?,
        }
    }
    if early.first() == Some(&0x16) {
        complete_hello(&client, &mut early).await?;
        let h = parse_client_hello(&early);
        let ad = h.sni.as_deref().or(target.domain());
        if let Some(ad) = ad.filter(|a| h.is_client_hello && shared.is_listed(a)) {
            stats.split.fetch_add(1, Relaxed);
            let yeniden = || shared.resolver.connect(target, true, guard);
            upstream = match shared.splitter.open(ad, &early, upstream, yeniden).await {
                Ok(s) => s,
                Err(e) => {
                    stats.failed.fetch_add(1, Relaxed);
                    reset(client);
                    return Err(e);
                }
            };
            stats.add_up(early.len());
            early.clear();
        }
    }
    if !early.is_empty() {
        upstream.write_all(&early).await?;
        stats.add_up(early.len());
    }
    drop(early);
    relay(client, upstream, stats).await
}

/// En az bir bayt gelene ya da bağlantı kapanana kadar bekler, eldekini ekler.
async fn read_some(s: &TcpStream, out: &mut Vec<u8>) -> io::Result<()> {
    loop {
        s.readable().await?;
        let r = with_buf(|b| {
            let n = s.try_read(b)?;
            out.extend_from_slice(&b[..n]);
            Ok(n)
        });
        match r {
            Err(e) if io::Error::kind(&e) == io::ErrorKind::WouldBlock => {}
            r => return r.map(|_| ()),
        }
    }
}

async fn complete_hello(s: &TcpStream, d: &mut Vec<u8>) -> io::Result<()> {
    let son = Instant::now() + HELLO_REST;
    loop {
        let gerek = match d.get(3..5) {
            Some(b) => 5 + usize::from(u16::from_be_bytes([b[0], b[1]])),
            None => 5,
        };
        let once = d.len();
        if once >= gerek || d.get(1).is_some_and(|&b| b != 3) {
            return Ok(());
        }
        match timeout_at(son, read_some(s, d)).await {
            Ok(r) => r?,
            Err(_) => return Ok(()),
        }
        if d.len() == once {
            return Ok(()); // istemci kapattı
        }
    }
}
