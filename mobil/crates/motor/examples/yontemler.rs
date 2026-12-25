//! Hangi bölme yöntemi bu hatta çalışıyor?
//!   yontemler <gerçek-ip> <alan-adı> [tekrar]
//! 0x16/0x15 ile başlayan cevap: ClientHello sunucuya ulaştı. Kopma/sessizlik: engellendi.

use kendi_motor::split::{attempt, sample_hello, ORDER};
use std::time::Duration;
use tokio::net::TcpStream;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let tekrar = a.get(3).map_or(3, |x| x.parse().expect("sayı"));
    let hello = sample_hello(&a[2]);
    for m in ORDER {
        let mut sonuc = Vec::new();
        for _ in 0..tekrar {
            let s = match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((a[1].as_str(), 443))).await {
                Ok(Ok(s)) => s,
                e => {
                    sonuc.push(format!("bağlanamadı: {e:?}"));
                    continue;
                }
            };
            s.set_nodelay(true).unwrap();
            sonuc.push(match attempt(&s, m, &hello).await {
                Ok(b) => format!("ulaştı (0x{b:02x})"),
                Err(e) => format!("engellendi ({:?})", e.kind()),
            });
        }
        println!("{:<8} {}", format!("{m:?}"), sonuc.join(", "));
    }
}
