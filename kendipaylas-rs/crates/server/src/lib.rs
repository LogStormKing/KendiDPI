//! kendi-server — PAYLAŞAN telefonda çalışan proxy.
//!
//! Akış:
//! ```text
//! istemci ──TCP──► listener (sadece hotspot IP'sine bind)
//!                    │ ilk bayta bak (peek)
//!                    ├─ 0x05  → socks5  (CONNECT / UDP ASSOCIATE → udp)
//!                    └─ harf → http    (CONNECT / düz GET / durum sayfası / proxy.pac)
//!                                   │
//!                         hedef çözümle (dns) ──► policy kontrolü
//!                                   │
//!                         relay: ilk paket ClientHello ise split ile parça parça yaz
//! ```
//! Trafik paylaşan telefonun KENDİ soketinden çıkar → TTL düşmez → operatör hotspot'u TTL'den görmez.

pub mod dns;
pub mod http;
pub mod listener;
pub mod pac;
pub mod relay;
pub mod socks5;
pub mod split;
pub mod udp;

use kendi_core::{config::ServerConfig, stats::Stats};
use std::sync::Arc;

/// Sunucunun paylaşılan durumu. Her bağlantı görevine `Arc` ile verilir.
pub struct Server {
    pub config: ServerConfig,
    pub stats: Arc<Stats>,
    pub dns: dns::Resolver,
    pub splitter: split::Splitter,
}

impl Server {
    pub fn new(config: ServerConfig, stats: Arc<Stats>) -> Arc<Self> {
        Arc::new(Self {
            splitter: split::Splitter::new(config.dpi_split, config.strategy_file.clone()),
            dns: dns::Resolver::default(),
            config,
            stats,
        })
    }

    /// Dinlemeye başla. `shutdown` tetiklenince temiz kapanır.
    /// current_thread runtime içinde çağrılmalı (bkz. ffi ve bin/main.rs).
    pub async fn run(
        self: Arc<Self>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        listener::run(self, shutdown).await
    }
}
