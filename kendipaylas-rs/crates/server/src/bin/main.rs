//! Masaüstü (PC) sunucu + test binary'si.
//!
//!   cargo run -p kendi-server                         # 127.0.0.1:8080, sadece bu bilgisayar
//!   cargo run -p kendi-server -- --bind 192.168.137.1 --subnet 192.168.137.0/24
//!                                                     # Windows mobil etkin nokta örneği
//!
//!   curl -x socks5h://127.0.0.1:8080 https://example.com
//!   curl -x http://127.0.0.1:8080   https://example.com
//!   curl -x http://127.0.0.1:8080   http://example.com
//!   curl http://127.0.0.1:8080/            (durum)
//!   curl http://127.0.0.1:8080/proxy.pac

use kendi_core::{config::ServerConfig, policy::Cidr4, stats::Stats};
use std::sync::Arc;

const USAGE: &str = "kullanım: kendi-server [--bind IP] [--port N] [--subnet A.B.C.D/N] [--no-split] [--strategies DOSYA]";

fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            std::process::exit(2);
        }
    };

    // current_thread: tek thread, olay tabanlı. Telefonda pil için bu seçildi.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let srv = kendi_server::Server::new(cfg, Arc::new(Stats::default()));
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(true);
        });
        srv.run(rx).await
    })
}

fn parse_args() -> Result<ServerConfig, String> {
    let mut cfg = ServerConfig::local_test();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().ok_or(format!("{a} bir değer bekliyor"));
        match a.as_str() {
            "--bind" => cfg.bind_ip = val()?.parse().map_err(|_| "geçersiz --bind")?,
            "--port" => cfg.port = val()?.parse().map_err(|_| "geçersiz --port")?,
            "--subnet" => {
                let v = val()?;
                let (ip, p) = v
                    .split_once('/')
                    .ok_or("--subnet A.B.C.D/N biçiminde olmalı")?;
                cfg.allowed_subnet = Cidr4::new(
                    ip.parse().map_err(|_| "geçersiz --subnet")?,
                    p.parse().map_err(|_| "geçersiz --subnet")?,
                );
            }
            "--no-split" => cfg.dpi_split = false,
            "--strategies" => cfg.strategy_file = Some(val()?.into()),
            "-h" | "--help" => return Err(String::new()),
            x => return Err(format!("bilinmeyen argüman: {x}")),
        }
    }
    Ok(cfg)
}
