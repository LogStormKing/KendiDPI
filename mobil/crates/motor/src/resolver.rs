//! Ad çözme ve bağlanma.
//!
//! - Listedeki siteler: DoH (operatörün DNS'i engel sayfasının adresini verir). TLS'i Android yapar;
//!   motor yalnız soruyu verir, cevap `doh_answer` ile döner. Bu yüzden burada bekleyen iş parçacığı yok.
//! - Diğer adlar: ağın kendi DNS sunucusu, uygulama kapalıyken ne oluyorsa o.

use crate::addr::TargetAddr;
use crate::policy;
use kendidpi_core::dns::{build_dns_query, dns_min_ttl, parse_dns_addresses, question_name};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{oneshot, Notify};
use tokio::time::timeout;

const PLAIN_TIMEOUT: Duration = Duration::from_millis(1500);
/// Android tarafı kendi sürelerini uygular; bu yalnız cevap hiç gelmezse diye.
const DOH_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CACHE_MAX: usize = 1024;

/// DoH isteğini yola çıkaran taraf (Android'de Java). Beklemeden döner; cevap sonra gelir.
pub type AskDoh = Box<dyn Fn(u64, &[u8]) + Send + Sync>;

enum Entry {
    Ready(Vec<IpAddr>, Instant),
    /// Aynı adı soran başka biri var; bitince haber verir.
    Busy(Arc<Notify>),
}

#[derive(Default)]
pub struct Resolver {
    upstream: Mutex<Vec<SocketAddr>>,
    ask: OnceLock<AskDoh>,
    waiting: Mutex<HashMap<u64, oneshot::Sender<Vec<u8>>>>,
    next: AtomicU64,
    cache: Mutex<HashMap<String, Entry>>,
    /// DoH cevap vermediği için operatör DNS'ine düşen soru sayısı (arayüz uyarır)
    pub fallbacks: AtomicU64,
}

/// Soruyu soran görev yarıda kesilirse bekleyenler takılı kalmasın.
struct Claim<'a>(&'a Resolver, &'a str, Arc<Notify>);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut c = crate::lock(&self.0.cache);
        if matches!(c.get(self.1), Some(Entry::Busy(n)) if Arc::ptr_eq(n, &self.2)) {
            c.remove(self.1);
        }
        drop(c);
        self.2.notify_waiters();
    }
}

fn random_id() -> u16 {
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u16
}

/// Cevap bu soruya mı ait? (kimlik + soru; büyük/küçük harf farkı önemsiz)
fn belongs(q: &[u8], r: &[u8]) -> bool {
    r.len() >= 12 && r[..2] == q[..2] && r[2] & 0x80 != 0 && question_name(r) == question_name(q)
}

impl Resolver {
    pub fn set_doh(&self, ask: AskDoh) {
        let _ = self.ask.set(ask);
    }

    /// Ağ değişti: yeni DNS sunucuları; eski ağın cevapları unutulur.
    pub fn set_upstream(&self, s: Vec<SocketAddr>) {
        *crate::lock(&self.upstream) = s;
        crate::lock(&self.cache).retain(|_, e| matches!(e, Entry::Busy(_)));
    }

    pub fn doh_answer(&self, id: u64, answer: Option<Vec<u8>>) {
        // Cevap yoksa gönderen düşer, bekleyen hemen haber alır.
        if let (Some(tx), Some(a)) = (crate::lock(&self.waiting).remove(&id), answer) {
            let _ = tx.send(a);
        }
    }

    async fn doh(&self, q: &[u8]) -> Option<Vec<u8>> {
        let ask = self.ask.get()?;
        let id = self.next.fetch_add(1, Relaxed);
        let (tx, rx) = oneshot::channel();
        crate::lock(&self.waiting).insert(id, tx);
        // RFC 8484: önbellek dostu olsun diye kimlik 0
        let mut soru = q.to_vec();
        soru[..2].fill(0);
        ask(id, &soru);
        let r = timeout(DOH_TIMEOUT, rx).await;
        crate::lock(&self.waiting).remove(&id);
        let mut r = r.ok()?.ok()?;
        if !belongs(&soru, &r) || r[3] & 0x0F == 2 {
            return None;
        }
        r[..2].copy_from_slice(&q[..2]);
        Some(r)
    }

    async fn plain(&self, q: &[u8]) -> Option<Vec<u8>> {
        let sunucular = crate::lock(&self.upstream).clone();
        for s in sunucular.into_iter().take(3) {
            if let Ok(Ok(r)) = timeout(PLAIN_TIMEOUT, ask_udp(s, q)).await {
                return Some(r);
            }
        }
        None
    }

    /// Ham DNS sorusunu gerçek sunucuya sorar. `listed`: önce DoH, olmazsa ağın DNS'i; değilse tersi.
    pub async fn ask(&self, q: &[u8], listed: bool) -> Option<Vec<u8>> {
        if q.len() < 12 {
            return None;
        }
        if !listed {
            return match self.plain(q).await {
                Some(r) => Some(r),
                None => self.doh(q).await,
            };
        }
        match self.doh(q).await {
            Some(r) => Some(r),
            None => {
                self.fallbacks.fetch_add(1, Relaxed);
                self.plain(q).await
            }
        }
    }

    /// TCP'den gelen DNS sorusu (cevap UDP'ye sığmadığında).
    pub async fn ask_tcp(&self, q: &[u8], listed: bool) -> Option<Vec<u8>> {
        let ilk = crate::lock(&self.upstream).first().copied();
        if let (false, Some(s)) = (listed, ilk) {
            let r = timeout(CONNECT_TIMEOUT, async {
                let mut t = TcpStream::connect(s).await?;
                dns_exchange(&mut t, q).await
            });
            if let Ok(Ok(r)) = r.await {
                return Some(r);
            }
        }
        self.ask(q, listed).await
    }

    pub async fn lookup(&self, host: &str, listed: bool) -> io::Result<Vec<IpAddr>> {
        let claim = loop {
            let bekle = {
                let mut c = crate::lock(&self.cache);
                match c.get(host) {
                    Some(Entry::Ready(ips, t)) if *t > Instant::now() => return Ok(ips.clone()),
                    Some(Entry::Busy(n)) => n.clone().notified_owned(),
                    _ => {
                        if c.len() >= CACHE_MAX {
                            c.retain(|_, e| matches!(e, Entry::Busy(_)));
                        }
                        let n = Arc::new(Notify::new());
                        c.insert(host.to_string(), Entry::Busy(n.clone()));
                        break Claim(self, host, n);
                    }
                }
            };
            bekle.await;
        };
        // Mobil ağlarda IPv6 çoğu zaman yok ya da yavaş: önce A.
        for tur in [1, 28] {
            let Some(r) = self.ask(&build_dns_query(host, tur, random_id()), listed).await else { break };
            let ips = parse_dns_addresses(&r);
            if !ips.is_empty() {
                let omur = Duration::from_secs(u64::from(dns_min_ttl(&r, 60)).clamp(60, 3600));
                crate::lock(&self.cache).insert(host.to_string(), Entry::Ready(ips.clone(), Instant::now() + omur));
                drop(claim);
                return Ok(ips);
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, format!("{host} çözülemedi")))
    }

    /// Çözer ve ilk cevap veren adrese bağlanır. `guard`: iç ağ adresleri reddedilir (paylaşım).
    pub async fn connect(&self, t: &TargetAddr, listed: bool, guard: bool) -> io::Result<TcpStream> {
        let ips = match t {
            TargetAddr::Ip(sa) => vec![sa.ip()],
            TargetAddr::Domain(h, _) => self.lookup(h, listed).await?,
        };
        let mut hata = io::Error::new(io::ErrorKind::PermissionDenied, "yasak hedef");
        for ip in ips.into_iter().filter(|ip| !guard || !policy::is_forbidden_target(*ip)).take(3) {
            match timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, t.port()))).await {
                Ok(Ok(s)) => {
                    s.set_nodelay(true)?;
                    return Ok(s);
                }
                Ok(Err(e)) => hata = e,
                Err(_) => hata = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(hata)
    }
}

async fn ask_udp(server: SocketAddr, q: &[u8]) -> io::Result<Vec<u8>> {
    // Her soruya yeni soket: kaynak port tahmin edilemez.
    let s = UdpSocket::bind(unspecified(server)).await?;
    s.connect(server).await?;
    s.send(q).await?;
    let mut b = vec![0u8; 4096];
    loop {
        let n = s.recv(&mut b).await?;
        if belongs(q, &b[..n]) {
            b.truncate(n);
            return Ok(b);
        }
    }
}

/// Karşı ucun ailesinden "herhangi adres, herhangi port".
pub fn unspecified(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}

/// TCP üzerinden tek DNS sorusu (2 bayt uzunluk + mesaj).
pub async fn dns_exchange(t: &mut TcpStream, q: &[u8]) -> io::Result<Vec<u8>> {
    t.write_all(&[&(q.len() as u16).to_be_bytes(), q].concat()).await?;
    let mut r = vec![0u8; usize::from(t.read_u16().await?)];
    t.read_exact(&mut r).await?;
    if !belongs(q, &r) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cevap(q: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4]);
        r.extend_from_slice(&ip);
        r
    }

    /// Her soruya aynı IP'yi veren düz DNS sunucusu; soru sayısını da döner.
    async fn sahte_sunucu(ip: [u8; 4]) -> (SocketAddr, Arc<AtomicU64>) {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (adr, say) = (s.local_addr().unwrap(), Arc::new(AtomicU64::new(0)));
        let n = say.clone();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((len, kim)) = s.recv_from(&mut b).await {
                n.fetch_add(1, Relaxed);
                let _ = s.send_to(b"cop", kim).await; // ilgisiz veri yok sayılmalı
                let _ = s.send_to(&cevap(&b[..len], ip), kim).await;
            }
        });
        (adr, say)
    }

    fn doh_ile(ip: Option<[u8; 4]>) -> Arc<Resolver> {
        let r = Arc::new(Resolver::default());
        let zayif = Arc::downgrade(&r);
        r.set_doh(Box::new(move |id, q| {
            assert_eq!(q[..2], [0, 0]);
            let (r, a) = (zayif.upgrade().unwrap(), ip.map(|ip| cevap(q, ip)));
            tokio::spawn(async move { r.doh_answer(id, a) });
        }));
        r
    }

    #[tokio::test]
    async fn listedeki_dohtan_digeri_agdan() {
        let r = doh_ile(Some([9, 9, 9, 9]));
        let (adr, say) = sahte_sunucu([8, 8, 8, 8]).await;
        r.set_upstream(vec![adr]);
        let ip = |s: &str| vec![s.parse::<IpAddr>().unwrap()];
        assert_eq!(r.lookup("discord.com", true).await.unwrap(), ip("9.9.9.9"));
        assert_eq!(say.load(Relaxed), 0);
        assert_eq!(r.lookup("ornek.com", false).await.unwrap(), ip("8.8.8.8"));
        // aynı anda gelen sorular tek soruya iner, sonra önbellekten
        let (a, b, c) = tokio::join!(r.lookup("a.com", false), r.lookup("a.com", false), r.lookup("a.com", false));
        assert_eq!((a.unwrap(), b.unwrap(), c.unwrap()), (ip("8.8.8.8"), ip("8.8.8.8"), ip("8.8.8.8")));
        assert_eq!(say.load(Relaxed), 2);
        r.set_upstream(vec![adr]); // ağ değişti: yeniden sorulur
        r.lookup("a.com", false).await.unwrap();
        assert_eq!((say.load(Relaxed), r.fallbacks.load(Relaxed)), (3, 0));
    }

    #[tokio::test]
    async fn doh_yoksa_agin_dnsi() {
        let r = doh_ile(None);
        let (adr, _) = sahte_sunucu([8, 8, 8, 8]).await;
        r.set_upstream(vec![adr]);
        assert!(r.lookup("discord.com", true).await.is_ok());
        assert_eq!(r.fallbacks.load(Relaxed), 1);
        assert!(crate::lock(&r.waiting).is_empty());
        r.set_upstream(vec![]);
        assert!(r.lookup("discord.com", true).await.is_err());
        assert!(crate::lock(&r.cache).is_empty()); // başarısız soru takılı kalmaz
    }

    #[tokio::test]
    async fn yarida_kesilen_soru_bekleyeni_takmaz() {
        let r = Arc::new(Resolver::default());
        r.set_doh(Box::new(|_, _| {})); // cevap hiç gelmez
        let r2 = r.clone();
        let ilk = tokio::spawn(async move { r2.lookup("discord.com", true).await });
        tokio::task::yield_now().await;
        ilk.abort();
        let _ = ilk.await;
        assert!(crate::lock(&r.cache).is_empty());
    }

    #[tokio::test]
    async fn yasak_hedefe_baglanmaz() {
        let r = doh_ile(Some([127, 0, 0, 1]));
        for t in ["discord.com:80", "127.0.0.1:80", "192.168.1.1:80", "[::1]:80"] {
            let e = r.connect(&TargetAddr::parse(t).unwrap(), true, true).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{t}");
        }
    }
}
