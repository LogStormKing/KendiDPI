//! kendi-client — BAĞLANAN telefonda (ya da bilgisayarda) çalışan taraf.
//!
//! ```text
//! uygulamalar ─► tun (VpnService fd / Linux tun) ─► Rust (bu crate)
//!                                       │ ipstack: IP paketleri → TCP/UDP akışları (stack)
//!                                       ├─ UDP → 198.18.0.2:53 → fakedns: sahte IP ver, adı hatırla
//!                                       ├─ TCP    → socks: CONNECT ad:port (sahte IP'nin karşılığı)
//!                                       └─ UDP    → socks: UDP ASSOCIATE
//!                                                     │
//!                                              paylaşan telefonun proxy'si
//! ```
//! DNS: SADECE fake-DNS. Client hiçbir zaman 1.1.1.1'e doğrudan sormaz → sızıntı yok,
//! ve gerçek çözümleme paylaşan tarafta olur.

pub mod fakedns;
pub mod probe;
pub mod routes;
pub mod socks;
pub mod stack;
#[cfg(unix)]
pub mod tun;

use kendi_core::{config::ClientConfig, stats::Stats};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

pub struct Client {
    pub config: ClientConfig,
    pub stats: Arc<Stats>,
    pub fake_dns: fakedns::FakeDns,
}

impl Client {
    pub fn new(config: ClientConfig, stats: Arc<Stats>) -> Arc<Self> {
        Arc::new(Self {
            fake_dns: fakedns::FakeDns::new(config.fake_dns_pool),
            config,
            stats,
        })
    }

    pub fn proxy_addr(&self) -> SocketAddr {
        SocketAddr::from((self.config.server_ip, self.config.server_port))
    }

    /// tun cihazını ipstack'e bağlar ve akışları paylaşana yönlendirir.
    pub async fn run<D>(
        self: Arc<Self>,
        dev: D,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> std::io::Result<()>
    where
        D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        stack::run(self, dev, shutdown).await
    }
}
