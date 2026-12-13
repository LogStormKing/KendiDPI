//! İki soket arası veri aktarımı.
//!
//! HTTPS (CONNECT) için: istemcinin ilk paketi ClientHello ise `split` ile parçalı yazılır,
//! sonra sunucunun İLK cevabı beklenir. Cevap gelmezse (bağlantı koptu / RST / zaman aşımı)
//! bu, DPI'ın bağlantıyı kestiği anlamına gelebilir → o host için sıradaki stratejiye geçilir.
//! Tarayıcı zaten yeniden dener; ikinci denemede yeni strateji kullanılır.

use crate::Server;
use kendi_core::TargetAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// ClientHello'ya cevap bekleme süresi. TLS sunucuları normalde milisaniyeler içinde cevap verir.
const HELLO_TIMEOUT: Duration = Duration::from_secs(8);

pub async fn tcp(
    srv: Arc<Server>,
    mut client: TcpStream,
    mut upstream: TcpStream,
    target: &TargetAddr,
    mut first: Vec<u8>,
) -> std::io::Result<()> {
    // `first`: HTTP katmanında okunmuş ama iletilmemiş baytlar. Yoksa ilk paketi şimdi oku.
    if first.is_empty() {
        first = vec![0u8; 16 * 1024];
        let n = client.read(&mut first).await?;
        if n == 0 {
            return Ok(());
        }
        first.truncate(n);
    }
    let host = target.host();
    let hello = srv.splitter.should_split(&first);
    srv.splitter
        .write_first(&mut upstream, &first, &host)
        .await?;
    srv.stats
        .bytes_up
        .fetch_add(first.len() as u64, Ordering::Relaxed);

    if hello {
        let mut resp = vec![0u8; 16 * 1024];
        match tokio::time::timeout(HELLO_TIMEOUT, upstream.read(&mut resp)).await {
            Ok(Ok(n)) if n > 0 => {
                client.write_all(&resp[..n]).await?;
                srv.stats.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
                srv.splitter.report_success(&host);
            }
            other => {
                tracing::info!(
                    "{host}: ClientHello cevapsız ({other:?}), sıradaki strateji denenecek"
                );
                srv.splitter.report_failure(&host);
                return Ok(());
            }
        }
    }
    drop(first);
    plain(srv, client, upstream).await
}

/// Düz iki yönlü kopya. tokio her yön için küçük bir tampon kullanır; boşta CPU harcamaz.
pub async fn plain(
    srv: Arc<Server>,
    mut client: TcpStream,
    mut upstream: TcpStream,
) -> std::io::Result<()> {
    let res = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    if let Ok((up, down)) = res {
        srv.stats.bytes_up.fetch_add(up, Ordering::Relaxed);
        srv.stats.bytes_down.fetch_add(down, Ordering::Relaxed);
    }
    let _ = upstream.shutdown().await;
    res.map(|_| ())
}
