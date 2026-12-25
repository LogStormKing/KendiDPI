//! SOCKS5 (RFC 1928): ortak adres biçimi ve paylaşan telefona bağlanan istemci.

use crate::addr::TargetAddr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use socket2::SockRef;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

pub const CONNECT: u8 = 1;
pub const UDP_ASSOCIATE: u8 = 3;
/// Adres alanının en uzun hali (ad) ve UDP başlığı için ayrılacak yer.
pub const MAX_HEAD: usize = 3 + 1 + 1 + 255 + 2;

const REACH: Duration = Duration::from_secs(5);
/// Paylaşan telefon hedefe bağlanmayı birkaç adreste deneyebilir.
const ANSWER: Duration = Duration::from_secs(20);

type Prepare = Arc<dyn Fn(SockRef<'_>) -> io::Result<()> + Send + Sync>;

/// Paylaşan telefonun adresi ve ona giden soketlerin hazırlığı. Android'de soket, hotspot'un Wi-Fi ağına
/// bağlanır: hotspot "internetsiz" sayılırsa varsayılan ağ mobil veri olur ve paylaşana ulaşılamazdı.
#[derive(Clone)]
pub struct Dial {
    pub server: SocketAddr,
    prepare: Option<Prepare>,
    /// Art arda ulaşılamayan deneme sayısı.
    pub(crate) missed: Arc<AtomicU64>,
}

impl Dial {
    pub fn new(server: SocketAddr) -> Self {
        Self { server, prepare: None, missed: Arc::default() }
    }

    pub fn prepared(server: SocketAddr, f: impl Fn(SockRef<'_>) -> io::Result<()> + Send + Sync + 'static) -> Self {
        Self { prepare: Some(Arc::new(f)), ..Self::new(server) }
    }

    fn apply(&self, s: SockRef<'_>) -> io::Result<()> {
        self.prepare.as_ref().map_or(Ok(()), |f| f(s))
    }

    pub async fn tcp(&self) -> io::Result<TcpStream> {
        let s = if self.server.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
        self.apply(SockRef::from(&s))?;
        let r = match tokio::time::timeout(REACH, s.connect(self.server)).await {
            Ok(r) => r,
            Err(e) => Err(e.into()),
        };
        match &r {
            Ok(s) => {
                self.missed.store(0, Relaxed);
                s.set_nodelay(true)?;
            }
            Err(_) => _ = self.missed.fetch_add(1, Relaxed),
        }
        r
    }

    async fn udp(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        let s = UdpSocket::bind(crate::resolver::unspecified(to)).await?;
        self.apply(SockRef::from(&s))?;
        s.connect(to).await?;
        Ok(s)
    }
}

pub fn put_addr(out: &mut Vec<u8>, t: &TargetAddr) {
    match t {
        TargetAddr::Ip(SocketAddr::V4(a)) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
        }
        TargetAddr::Ip(SocketAddr::V6(a)) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
        }
        TargetAddr::Domain(h, _) => {
            let h = &h.as_bytes()[..h.len().min(255)];
            out.push(3);
            out.push(h.len() as u8);
            out.extend_from_slice(h);
        }
    }
    out.extend_from_slice(&t.port().to_be_bytes());
}

/// ATYP'ten başlayan adres → (hedef, kullanılan bayt). Eksik ya da bozuksa `None`.
pub fn get_addr(b: &[u8]) -> Option<(TargetAddr, usize)> {
    let port = |i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]));
    match *b.first()? {
        1 => {
            let ip: [u8; 4] = b.get(1..5)?.try_into().ok()?;
            Some((TargetAddr::Ip((Ipv4Addr::from(ip), port(5)?).into()), 7))
        }
        4 => {
            let ip: [u8; 16] = b.get(1..17)?.try_into().ok()?;
            Some((TargetAddr::Ip((Ipv6Addr::from(ip), port(17)?).into()), 19))
        }
        3 => {
            let son = 2 + usize::from(*b.get(1)?);
            let ad = std::str::from_utf8(b.get(2..son)?).ok()?;
            Some((TargetAddr::from_host(ad, port(son)?)?, son + 2))
        }
        _ => None,
    }
}

/// UDP paketi: `[0 0 FRAG ATYP ADR PORT VERİ]` → (hedef, verinin başı). Parçalı paket desteklenmez.
pub fn udp_head(b: &[u8]) -> Option<(TargetAddr, usize)> {
    if *b.get(2)? != 0 {
        return None;
    }
    let (t, n) = get_addr(&b[3..])?;
    Some((t, 3 + n))
}

/// Cevabın başlığını `b[..MAX_HEAD]`'in sonuna, verinin hemen önüne yazar; paketin başladığı yeri döner.
pub fn put_udp_head(b: &mut [u8], src: SocketAddr) -> usize {
    let (tur, adr, n): (u8, [u8; 16], usize) = match src.ip() {
        IpAddr::V4(ip) => {
            let mut a = [0; 16];
            a[..4].copy_from_slice(&ip.octets());
            (1, a, 4)
        }
        IpAddr::V6(ip) => (4, ip.octets(), 16),
    };
    let bas = MAX_HEAD - (6 + n);
    b[bas..bas + 3].fill(0);
    b[bas + 3] = tur;
    b[bas + 4..bas + 4 + n].copy_from_slice(&adr[..n]);
    b[MAX_HEAD - 2..MAX_HEAD].copy_from_slice(&src.port().to_be_bytes());
    bas
}

pub async fn read_addr(s: &mut (impl AsyncRead + Unpin)) -> io::Result<TargetAddr> {
    let mut b = vec![0u8; 2];
    s.read_exact(&mut b).await?;
    let kalan = match b[0] {
        1 => 4 + 2 - 1,
        4 => 16 + 2 - 1,
        3 => usize::from(b[1]) + 2,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    b.resize(2 + kalan, 0);
    s.read_exact(&mut b[2..]).await?;
    get_addr(&b).map(|(t, _)| t).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Selamlaşma ve komut tek pakette gider: bağlantı başına bir gidiş dönüş kazanılır.
async fn command(dial: &Dial, cmd: u8, t: &TargetAddr) -> io::Result<(TcpStream, TargetAddr)> {
    let mut s = dial.tcp().await?;
    let mut q = vec![5, 1, 0, 5, cmd, 0];
    put_addr(&mut q, t);
    s.write_all(&q).await?;
    let adr = tokio::time::timeout(ANSWER, async {
        let mut r = [0u8; 5];
        s.read_exact(&mut r).await?;
        if r[..2] != [5, 0] {
            return Err(io::Error::other("paylaşan telefon beklenmeyen cevap verdi"));
        }
        match r[3] {
            0 => read_addr(&mut s).await,
            2 => Err(io::ErrorKind::PermissionDenied.into()),
            _ => Err(io::ErrorKind::ConnectionRefused.into()),
        }
    })
    .await??;
    Ok((s, adr))
}

pub async fn connect(dial: &Dial, t: &TargetAddr) -> io::Result<TcpStream> {
    Ok(command(dial, CONNECT, t).await?.0)
}

/// Dönen TCP bağlantısı açık kaldıkça UDP soketi geçerlidir.
pub async fn udp_associate(dial: &Dial) -> io::Result<(TcpStream, UdpSocket)> {
    let bos = TargetAddr::Ip((Ipv4Addr::UNSPECIFIED, 0).into());
    let (s, adr) = command(dial, UDP_ASSOCIATE, &bos).await?;
    let TargetAddr::Ip(mut adr) = adr else { return Err(io::ErrorKind::InvalidData.into()) };
    adr.set_ip(dial.server.ip()); // sunucu kendini başka bir adresle tanıyor olabilir
    Ok((s, dial.udp(adr).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn adres_gidis_donus() {
        for t in ["1.2.3.4:53", "[2606:4700::1]:443", "ornek.com:80"] {
            let t = TargetAddr::parse(t).unwrap();
            let mut b = Vec::new();
            put_addr(&mut b, &t);
            assert_eq!(get_addr(&b), Some((t.clone(), b.len())));
            assert_eq!(read_addr(&mut &b[..]).await.unwrap(), t);
            for n in 0..b.len() {
                assert_eq!(get_addr(&b[..n]), None);
                assert!(read_addr(&mut &b[..n]).await.is_err());
            }
            let u = [&[0, 0, 0][..], &b, b"veri"].concat();
            assert_eq!(udp_head(&u), Some((t, 3 + b.len())));
        }
        assert_eq!(udp_head(&[0, 0, 1, 1, 0, 0, 0, 0, 0, 0]), None); // parçalı
        assert_eq!(get_addr(&[3, 2, 0xFF, 0xFE, 0, 80]), None); // UTF-8 değil
    }

    #[test]
    fn cevap_basligi_verinin_onune() {
        for src in ["1.2.3.4:53", "[2606:4700::1]:443"] {
            let src: SocketAddr = src.parse().unwrap();
            let mut b = vec![0xEE; MAX_HEAD + 4];
            b[MAX_HEAD..].copy_from_slice(b"veri");
            let bas = put_udp_head(&mut b, src);
            let (t, off) = udp_head(&b[bas..]).unwrap();
            assert_eq!((t, &b[bas + off..]), (TargetAddr::Ip(src), &b"veri"[..]));
        }
    }

    #[tokio::test]
    async fn ulasilamayan_paylasan_sayilir() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adr = l.local_addr().unwrap();
        let acik = Dial::new(adr);
        let bos = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut kapali = Dial::new(bos.local_addr().unwrap());
        drop(bos);
        kapali.missed = acik.missed.clone();
        for n in 1..=2 {
            assert!(kapali.tcp().await.is_err());
            assert_eq!(acik.missed.load(Relaxed), n);
        }
        acik.tcp().await.unwrap();
        assert_eq!(acik.missed.load(Relaxed), 0);
    }
}
