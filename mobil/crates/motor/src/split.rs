//! Engel aşma: TLS ClientHello'yu parça parça göndermek. Root gerekmez.
//!
//! Tek yöntem her hatta çalışmaz; sırayla denenir. Sunucudan ilk bayt gelene kadar ClientHello bizde
//! durduğu için yeni bağlantıyla yeniden denemeyi uygulama fark etmez.

use kendidpi_core::domains::base_domain;
use kendidpi_core::tls::{parse_client_hello, resolve_split_positions};
use std::borrow::Cow;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tokio::net::TcpStream;

/// ClientHello'ya cevap bekleme süresi (yöntem başına).
const REPLY: Duration = Duration::from_secs(4);
const ALERT: u8 = 0x15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// İlk bayttan ve site adının ortasından üç TCP parçası
    Sni,
    /// Site adının ortasından iki ayrı TLS kaydı
    Record,
    /// Yalnız ilk bayttan
    First,
    /// Bölmeden
    Plain,
}

pub const ORDER: [Method; 4] = [Method::Sni, Method::Record, Method::First, Method::Plain];

/// Hangi sitede hangi yöntemin çalıştığı (kök alan adına göre, dosyada saklanır).
#[derive(Default)]
pub struct Splitter {
    file: Option<PathBuf>,
    learned: Mutex<HashMap<String, usize>>,
}

impl Splitter {
    pub fn new(file: Option<PathBuf>) -> Self {
        let learned = file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let (h, i) = l.split_once(' ')?;
                let i: usize = i.trim().parse().ok()?;
                (0 < i && i < ORDER.len()).then(|| (h.to_string(), i))
            })
            .collect();
        Self { file, learned: Mutex::new(learned) }
    }

    pub fn start(&self, host: &str) -> usize {
        crate::lock(&self.learned).get(&base_domain(host)).copied().unwrap_or(0)
    }

    fn learn(&self, host: &str, i: usize) {
        let mut g = crate::lock(&self.learned);
        if i == 0 {
            g.remove(&base_domain(host));
        } else {
            g.insert(base_domain(host), i);
        }
        let govde: String = g.iter().map(|(h, i)| format!("{h} {i}\n")).collect();
        drop(g);
        if let Some(f) = &self.file {
            if let Err(e) = std::fs::write(f, govde) {
                log::warn!("yöntem dosyası yazılamadı: {e}");
            }
        }
    }

    /// `hello`'yu `first` üzerinden, olmazsa yeni bağlantılardan sırayla dener. Dönen bağlantıda sunucunun
    /// cevabı okunmayı bekler.
    pub async fn open<F, Fut>(&self, host: &str, hello: &[u8], first: TcpStream, again: F) -> io::Result<TcpStream>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = io::Result<TcpStream>>,
    {
        let bas = self.start(host);
        let mut hazir = Some(first);
        let mut uyari = None;
        let mut hata = io::Error::from(io::ErrorKind::ConnectionReset);
        for k in (0..ORDER.len()).map(|i| (bas + i) % ORDER.len()) {
            let s = match hazir.take() {
                Some(s) => s,
                None => again().await?,
            };
            match attempt(&s, ORDER[k], hello).await {
                Ok(ALERT) => uyari = Some(s), // sunucu bu yazılışı sevmemiş olabilir
                Ok(_) => {
                    if k != bas {
                        log::info!("{host}: {:?} yöntemi çalıştı", ORDER[k]);
                        self.learn(host, k);
                    }
                    return Ok(s);
                }
                Err(e) => {
                    log::info!("{host}: {:?} cevap almadı ({e})", ORDER[k]);
                    hata = e;
                }
            }
        }
        uyari.ok_or(hata)
    }
}

/// Parçaları gönderir, cevabın ilk baytını okumadan bakar.
pub async fn attempt(s: &TcpStream, m: Method, hello: &[u8]) -> io::Result<u8> {
    write_pieces(s, &pieces(m, hello)).await?;
    let mut b = [0u8; 1];
    match tokio::time::timeout(REPLY, s.peek(&mut b)).await {
        Ok(Ok(0)) => Err(io::ErrorKind::UnexpectedEof.into()),
        Ok(Ok(_)) => Ok(b[0]),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// Ayrı ayrı gönderilecek parçalar. Alıcıda birleşince geçerli TLS akışı kalır.
pub fn pieces(m: Method, d: &[u8]) -> Vec<Cow<'_, [u8]>> {
    let h = parse_client_hello(d);
    let ad = h.sni.as_ref().map_or(0, |s| s.chars().count());
    let bol = |spec: &[&str]| {
        let mut out = Vec::new();
        let mut bas = 0;
        for p in resolve_split_positions(spec, d.len(), h.sni_offset, ad) {
            out.push(Cow::Borrowed(&d[bas..p]));
            bas = p;
        }
        out.push(Cow::Borrowed(&d[bas..]));
        out
    };
    match m {
        Method::Plain => bol(&[]),
        Method::First => bol(&["1"]),
        Method::Sni => bol(&["1", "midsni"]),
        Method::Record => {
            let son = d.get(3..5).map_or(0, |b| 5 + usize::from(u16::from_be_bytes([b[0], b[1]])));
            let orta = resolve_split_positions(&["midsni"], d.len(), h.sni_offset, ad);
            let Some(&orta) = orta.first().filter(|&&o| o > 5 && o < son && son <= d.len()) else {
                return bol(&["1"]);
            };
            let kayit = |b: &[u8]| [&d[..3], &(b.len() as u16).to_be_bytes(), b].concat();
            let mut ikinci = kayit(&d[orta..son]);
            ikinci.extend_from_slice(&d[son..]);
            vec![Cow::Owned(kayit(&d[5..orta])), Cow::Owned(ikinci)]
        }
    }
}

/// Her parça ayrı TCP segmenti olur. Linux'ta `MSG_EOR` çekirdeğin parçaları birleştirmesini yasaklar;
/// TCP_NODELAY tek başına yetmez (kuyruk doluyken "autocork" küçük yazmaları birleştirir).
async fn write_pieces(s: &TcpStream, parts: &[Cow<'_, [u8]>]) -> io::Result<()> {
    for p in parts {
        let mut p: &[u8] = p;
        while !p.is_empty() {
            s.writable().await?;
            match send_piece(s, p) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => p = &p[n..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_piece(s: &TcpStream, d: &[u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    s.try_io(tokio::io::Interest::WRITABLE, || {
        // SAFETY: geçerli fd ve `d` dilimi; çağrı boyunca ikisi de yaşar.
        let n = unsafe { libc::send(s.as_raw_fd(), d.as_ptr().cast(), d.len(), libc::MSG_EOR | libc::MSG_NOSIGNAL) };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn send_piece(s: &TcpStream, d: &[u8]) -> io::Result<usize> {
    s.try_write(d)
}

/// Testlerde ve bağlantı sınamasında kullanılan küçük, geçerli ClientHello.
pub fn sample_hello(host: &str) -> Vec<u8> {
    let ad = host.as_bytes();
    let b16 = |n: usize| (n as u16).to_be_bytes();
    let sni = [&[0, 0][..], &b16(ad.len() + 5), &b16(ad.len() + 3), &[0], &b16(ad.len()), ad].concat();
    let govde = [&[3, 3][..], &[7; 32], &[0, 0, 2, 0x13, 1, 1, 0], &b16(sni.len()), &sni].concat();
    let el = [&[1, 0][..], &b16(govde.len()), &govde].concat();
    [&[0x16, 3, 1][..], &b16(el.len()), &el].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parcalar() {
        let h = sample_hello("discord.com");
        assert_eq!(parse_client_hello(&h).sni.as_deref(), Some("discord.com"));
        for (m, n) in [(Method::Sni, 3), (Method::First, 2), (Method::Plain, 1)] {
            let p = pieces(m, &h);
            assert_eq!((p.len(), p.concat()), (n, h.clone()), "{m:?}");
        }
        for m in [Method::Sni, Method::Record] {
            assert!(pieces(m, &h).iter().all(|p| !p.windows(11).any(|w| w == b"discord.com")), "{m:?}");
        }
        // iki kaydın gövdeleri birleşince özgün gövde
        let mut kuyruklu = h.clone();
        kuyruklu.extend_from_slice(b"\x17\x03\x03\x00\x01x");
        let akis = pieces(Method::Record, &kuyruklu).concat();
        let (mut p, mut govde) = (0, Vec::new());
        for _ in 0..2 {
            let n = usize::from(u16::from_be_bytes([akis[p + 3], akis[p + 4]]));
            assert_eq!(akis[p], 0x16);
            govde.extend_from_slice(&akis[p + 5..p + 5 + n]);
            p += 5 + n;
        }
        assert_eq!((&govde[..], &akis[p..]), (&h[5..], &kuyruklu[h.len()..]));
    }

    #[test]
    fn yarim_ya_da_yabanci_veri_kaybolmaz() {
        let h = sample_hello("discord.com");
        for m in ORDER {
            for n in 1..h.len() {
                assert_eq!(pieces(m, &h[..n]).concat(), &h[..n], "{m:?} {n}");
            }
            assert_eq!(pieces(m, b"GET / HTTP/1.1").concat(), b"GET / HTTP/1.1");
        }
    }

    /// Adı bütün gören bağlantıyı koparan sahte "engel": ilk iki yöntem takılır.
    #[tokio::test]
    async fn kopunca_siradaki_yontem_denenir_ve_ogrenilir() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adr = l.local_addr().unwrap();
        tokio::spawn(async move {
            for i in 0..100 {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut b = vec![0u8; 4096];
                    if s.read(&mut b).await.is_ok() {
                        if i < 2 {
                            return crate::relay::reset(s);
                        }
                        let _ = s.write_all(b"\x16tamam").await;
                        let _ = s.read(&mut b).await;
                    }
                });
            }
        });
        let f = std::env::temp_dir().join(format!("kendi-yontem-{}", std::process::id()));
        let _ = std::fs::remove_file(&f);
        let sp = Splitter::new(Some(f.clone()));
        let h = sample_hello("cdn.discord.com");
        let ilk = TcpStream::connect(adr).await.unwrap();
        let mut s = sp.open("cdn.discord.com", &h, ilk, || TcpStream::connect(adr)).await.unwrap();
        let mut b = [0u8; 6];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"\x16tamam"); // cevap yutulmadı
        assert_eq!(sp.start("gateway.discord.com"), 2);
        let yeniden = Splitter::new(Some(f.clone()));
        assert_eq!((yeniden.start("discord.com"), yeniden.start("x.com")), (2, 0));
        std::fs::write(&f, "a.com 9\nb.com x\nbozuk\nc.com 1").unwrap();
        let b = Splitter::new(Some(f.clone()));
        assert_eq!((b.start("a.com"), b.start("b.com"), b.start("c.com")), (0, 0, 1));
        let _ = std::fs::remove_file(f);
    }

    #[tokio::test]
    async fn hepsi_kopunca_hata_doner() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                crate::relay::reset(s);
            }
        });
        let sp = Splitter::default();
        let ilk = TcpStream::connect(adr).await.unwrap();
        assert!(sp.open("discord.com", &sample_hello("discord.com"), ilk, || TcpStream::connect(adr)).await.is_err());
        assert_eq!(sp.start("discord.com"), 0);
    }
}
