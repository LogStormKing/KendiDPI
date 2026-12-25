//! Paylaşım sunucusunu bilgisayarda çalıştırır: emülatörde "paylaşana bağlan"ı denemek için
//! (emülatör bu bilgisayarı 10.0.2.2 ağ geçidi olarak görür).
//! `cargo run --example paylas -- [saniye]`

use kendi_motor::server::{Server, PORT};
use kendi_motor::{probe, socks::Dial, stats::Stats, Shared};
use std::sync::{atomic::Ordering::Relaxed, Arc};
use std::time::Duration;

struct Ekran;

impl log::Log for Ekran {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.target().starts_with("kendi")
    }

    fn log(&self, r: &log::Record) {
        if self.enabled(r.metadata()) {
            println!("{}", r.args());
        }
    }

    fn flush(&self) {}
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let _ = log::set_logger(&Ekran).map(|_| log::set_max_level(log::LevelFilter::Debug));
    let sn = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(120);
    let (_dur, stop) = tokio::sync::watch::channel(false);
    let stats = Arc::new(Stats::default());
    let ip = std::net::Ipv4Addr::LOCALHOST;
    let l = tokio::net::TcpListener::bind((ip, PORT)).await?;
    println!("dinleniyor {ip}:{PORT}, {sn} sn");
    let shared = Shared::new(None);
    shared.resolver.set_upstream(vec!["1.1.1.1:53".parse().unwrap()]);
    tokio::spawn(async move { println!("{}", probe::run(&Dial::new((ip, PORT).into())).await) });
    let s = Server { shared, stats: stats.clone(), ip, prefix: 8, guard: false };
    let _ = tokio::time::timeout(Duration::from_secs(sn), s.run(l, stop)).await;
    println!(
        "toplam {} · giden {} · gelen {} · quic {} · açılamayan {}",
        stats.total.load(Relaxed), stats.up.load(Relaxed), stats.down.load(Relaxed), stats.quic.load(Relaxed),
        stats.failed.load(Relaxed)
    );
    Ok(())
}
