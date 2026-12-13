//! Linux masaüstü istemci / test binary'si (root gerekir).
//!
//!   sudo kendi-client --server 192.168.43.1:8080 [--tun kendi0]
//!   kendi-client --server 192.168.43.1:8080 --test      (sadece bağlantı testi)
//!
//! tun arayüzünü açar; adres/rota/DNS ayarını `scripts/linux-client.sh` yapar.

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use kendi_core::{config::ClientConfig, stats::Stats};
    use std::sync::Arc;

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let mut cfg = ClientConfig::default();
    let mut tun_name = "kendi0".to_string();
    let mut test = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--test" {
            test = true;
            continue;
        }
        match (a.as_str(), args.next()) {
            ("--server", Some(v)) => {
                let sa: std::net::SocketAddrV4 = v
                    .parse()
                    .map_err(|_| std::io::Error::other("--server IP:PORT"))?;
                cfg.server_ip = *sa.ip();
                cfg.server_port = sa.port();
            }
            ("--tun", Some(v)) => tun_name = v,
            _ => {
                eprintln!("kullanım: kendi-client --server IP:PORT [--tun AD] [--test]");
                std::process::exit(2);
            }
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    if test {
        // Sadece bağlantı testi; tun açmaz, root gerekmez.
        let addr = std::net::SocketAddr::from((cfg.server_ip, cfg.server_port));
        let host = std::env::var("KENDI_TEST_HOST").unwrap_or_else(|_| "www.google.com".into());
        print!("{}", rt.block_on(kendi_client::probe::run(addr, &host)));
        return Ok(());
    }
    let fd = kendi_client::tun::open_linux_tun(&tun_name)?;
    rt.block_on(async move {
        // SAFETY: fd az önce açıldı, sahibi biziz.
        let dev = unsafe { kendi_client::tun::FdDevice::from_raw(fd)? };
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(true);
        });
        kendi_client::Client::new(cfg, Arc::new(Stats::default()))
            .run(dev, rx)
            .await
    })
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("kendi-client şimdilik sadece Linux'ta (Android'de JNI üzerinden çalışır).");
}
