//! Tünel motoru: VpnService'in tun'undan okur, TCP'yi çekirdeğe bağlatır (`nat`), DNS'i yerinde cevaplar.
//!
//! - `Mode::Unblock`: Android tünele yalnız sahte adresleri yönlendirir; buraya yalnız listedeki siteler düşer.
//! - `Mode::Connect`: bütün IPv4 buraya gelir ve paylaşan telefonun SOCKS5'ine gider.
//!
//! Zamanlayıcı ve yoklama yoktur: paket gelmezse iş parçacığı uyur.

use crate::addr::TargetAddr;
use crate::fakedns::{question, Answer, FakeDns, DNS_ADDR, PEER_ADDR, TUN_ADDR};
use crate::nat::{Flow, Nat};
use crate::packet::{self, Ip4};
use crate::relay::{relay, reset, with_buf};
use crate::resolver::{dns_exchange, unspecified};
use crate::serve::serve;
use crate::socks::{self, put_addr, udp_head, Dial};
use crate::stats::Stats;
use crate::{lock, Shared};
use kendidpi_core::dns::servfail;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::time::sleep_until;

/// Android'e bildirilen MTU: büyük paket, bayt başına daha az sistem çağrısı.
pub const MTU: usize = 9000;
/// Bir uyanışta en çok bu kadar paket işlenir, sonra bağlantı görevlerine sıra verilir.
const BURST: usize = 64;
const UDP_IDLE: Duration = Duration::from_secs(60);
/// Paylaşan üzerinden sorulan nadir DNS türleri (SRV, TXT...) için.
const PUBLIC_DNS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);

#[derive(Clone)]
pub enum Mode {
    Unblock,
    Connect(Dial),
}

/// UDP akışının anahtarı. Paylaşana bağlanırken yalnız uygulamanın portu (hedef sıfır): oyunlar aynı
/// soketten birçok adrese gönderir.
type UdpKey = (u16, Ipv4Addr, u16);
type Datagram = (Ipv4Addr, u16, Vec<u8>);

struct Tunnel {
    tun: AsyncFd<OwnedFd>,
    port: u16,
    mode: Mode,
    shared: Arc<Shared>,
    stats: Arc<Stats>,
    fake: FakeDns,
    nat: Mutex<Nat>,
    udp: Mutex<HashMap<UdpKey, mpsc::Sender<Datagram>>>,
}

/// `tun`'un sahibi bu işlevdir: hangi yoldan çıkılırsa çıkılsın kapanır, VPN arayüzü kalkar, internet kesilmez.
pub async fn run(
    tun: OwnedFd,
    mut mode: Mode,
    shared: Arc<Shared>,
    stats: Arc<Stats>,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    set_nonblocking(&tun)?;
    if let Mode::Connect(d) = &mut mode {
        d.missed = stats.missed.clone();
    }
    let listener = TcpListener::bind((TUN_ADDR, 0)).await?;
    // SAFETY: `OwnedFd` fd'nin tek sahibidir ve hep aynı fd'yi verir.
    let tun = unsafe { AsyncFd::register(tun) }.map_err(io::Error::from)?;
    let t = Arc::new(Tunnel {
        tun,
        port: listener.local_addr()?.port(),
        mode,
        shared,
        stats,
        fake: FakeDns::default(),
        nat: Mutex::default(),
        udp: Mutex::default(),
    });
    log::info!("tünel açık");
    tokio::select! {
        r = t.clone().accept_loop(listener) => r,
        r = t.packet_loop() => r,
        _ = stop.changed() => Ok(()),
    }
}

fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: geçerli fd üzerinde sıradan fcntl çağrıları.
    unsafe {
        let f = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if f < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, f | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn tun_read(fd: &OwnedFd, b: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `b` çağrı boyunca geçerli, yazılabilir bir dilim.
    let n = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

impl Tunnel {
    async fn packet_loop(self: &Arc<Self>) -> io::Result<()> {
        let mut b = vec![0u8; 65536];
        loop {
            let mut hazir = self.tun.readable().await?;
            for _ in 0..BURST {
                match hazir.try_io(|fd| tun_read(fd.get_ref(), &mut b)) {
                    Ok(Ok(0)) => return Err(io::Error::other("tun kapandı")),
                    Ok(Ok(n)) => self.packet(&mut b[..n]),
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                    Ok(Err(e)) => return Err(e),
                    Err(_) => break, // okunacak paket kalmadı
                }
            }
            tokio::task::yield_now().await;
        }
    }

    /// tun'a yazma beklemez; kuyruk doluysa paket düşer, TCP yeniden gönderir.
    fn send(&self, p: &[u8]) {
        // SAFETY: `p` geçerli bir dilim.
        let n = unsafe { libc::write(self.tun.get_ref().as_raw_fd(), p.as_ptr().cast(), p.len()) };
        if n < 0 {
            log::debug!("tun yazma: {}", io::Error::last_os_error());
        }
    }

    fn packet(self: &Arc<Self>, p: &mut [u8]) {
        let Some(ip) = packet::parse(p) else { return };
        if ip.src != TUN_ADDR {
            return;
        }
        match ip.proto {
            packet::TCP => self.tcp(p, &ip),
            packet::UDP => self.udp(p, &ip),
            _ => {}
        }
    }

    // ------------------------------------------------------------------ TCP

    fn tcp(&self, p: &mut [u8], ip: &Ip4) {
        let (sport, dport) = packet::ports(p, ip);
        if ip.dst == PEER_ADDR {
            // Bizim soketimizin cevabı → uygulamaya, asıl hedeften geliyormuş gibi
            let akis = if sport == self.port { lock(&self.nat).incoming(dport) } else { None };
            if let Some(f) = akis {
                packet::rewrite_tcp(p, ip, (f.dst, f.dport), (TUN_ADDR, f.sport));
                self.send(p);
            }
            return;
        }
        let flags = packet::tcp_flags(p, ip);
        let syn = flags & (packet::SYN | packet::ACK) == packet::SYN;
        let akis = Flow { sport, dst: ip.dst, dport };
        let n = if syn && !self.reachable(ip.dst, dport) {
            None
        } else {
            lock(&self.nat).outgoing(akis, syn, Instant::now())
        };
        match n {
            Some(n) => {
                packet::rewrite_tcp(p, ip, (PEER_ADDR, n), (TUN_ADDR, self.port));
                self.send(p);
            }
            None => {
                if let Some(r) = packet::tcp_reset(p, ip) {
                    self.send(&r);
                }
            }
        }
    }

    /// DNS adresinde yalnız 53 açık (853'ün anında reddi Android'i düz DNS'e döndürür).
    fn reachable(&self, dst: Ipv4Addr, dport: u16) -> bool {
        if dst == DNS_ADDR {
            return dport == 53;
        }
        self.fake.lookup(dst).is_some() || (matches!(self.mode, Mode::Connect(_)) && !FakeDns::is_fake(dst))
    }

    async fn accept_loop(self: Arc<Self>, l: TcpListener) -> io::Result<()> {
        loop {
            let (s, peer) = match l.accept().await {
                Ok(x) => x,
                Err(e) => {
                    log::warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            };
            let akis = match peer.ip() {
                IpAddr::V4(PEER_ADDR) => lock(&self.nat).accepted(peer.port()),
                _ => None,
            };
            let Some(f) = akis else {
                reset(s);
                continue;
            };
            let t = self.clone();
            tokio::spawn(async move {
                let _kapat = Closing(&t, peer.port());
                if let Err(e) = t.connection(s, f).await {
                    log::debug!("{}:{}: {e}", f.dst, f.dport);
                }
            });
        }
    }

    fn target(&self, dst: Ipv4Addr, port: u16) -> Option<TargetAddr> {
        match self.fake.lookup(dst) {
            Some(ad) => Some(TargetAddr::Domain(ad.to_string(), port)),
            None if FakeDns::is_fake(dst) => None,
            None => Some(TargetAddr::Ip((dst, port).into())),
        }
    }

    async fn connection(&self, s: TcpStream, f: Flow) -> io::Result<()> {
        s.set_nodelay(true)?;
        if f.dst == DNS_ADDR {
            return self.dns_tcp(s).await;
        }
        let Some(hedef) = self.target(f.dst, f.dport) else {
            reset(s);
            return Ok(());
        };
        let _sayac = self.stats.conn();
        let up = match &self.mode {
            Mode::Unblock => self.shared.resolver.connect(&hedef, true, false).await,
            Mode::Connect(srv) => socks::connect(srv, &hedef).await,
        };
        let up = match up {
            Ok(u) => u,
            Err(e) => {
                reset(s); // uygulama beklemeden hatayı görsün
                return Err(e);
            }
        };
        match &self.mode {
            Mode::Unblock => serve(&self.shared, &self.stats, s, up, &hedef, Vec::new(), false).await,
            Mode::Connect(_) => relay(s, up, &self.stats).await,
        }
    }

    // ------------------------------------------------------------------ DNS

    /// `Err(listede mi)`: gerçek sunucuya sorulmalı.
    fn dns_local(&self, q: &[u8]) -> Option<Result<Vec<u8>, bool>> {
        let (ad, tur, son) = question(q)?;
        self.stats.dns.fetch_add(1, Relaxed);
        let listed = self.shared.is_listed(&ad);
        if !listed && matches!(self.mode, Mode::Unblock) {
            return Some(Err(false));
        }
        Some(match self.fake.answer(q, &ad, tur, son) {
            Answer::Reply(r) => {
                if matches!(self.mode, Mode::Unblock) && tur == 1 {
                    self.prefetch(ad);
                }
                Ok(r)
            }
            Answer::Ask => Err(listed),
        })
    }

    /// Uygulama birazdan bağlanacak: gerçek adres o arada öğrenilsin.
    fn prefetch(&self, ad: String) {
        let sh = self.shared.clone();
        tokio::spawn(async move { sh.resolver.lookup(&ad, true).await.map(|_| ()) });
    }

    async fn dns_remote(&self, q: &[u8], listed: bool, tcp: bool) -> Option<Vec<u8>> {
        let r = match &self.mode {
            Mode::Unblock if tcp => self.shared.resolver.ask_tcp(q, listed).await,
            Mode::Unblock => self.shared.resolver.ask(q, listed).await,
            Mode::Connect(srv) => {
                let sor = async {
                    let mut t = socks::connect(srv, &TargetAddr::Ip(PUBLIC_DNS)).await?;
                    dns_exchange(&mut t, q).await
                };
                tokio::time::timeout(Duration::from_secs(8), sor).await.ok().and_then(Result::ok)
            }
        };
        r.or_else(|| servfail(q))
    }

    async fn dns_tcp(&self, mut s: TcpStream) -> io::Result<()> {
        loop {
            let Ok(n) = tokio::time::timeout(Duration::from_secs(10), s.read_u16()).await else { return Ok(()) };
            let mut q = vec![0u8; usize::from(n?)];
            s.read_exact(&mut q).await?;
            let r = match self.dns_local(&q) {
                Some(Ok(r)) => Some(r),
                Some(Err(listed)) => self.dns_remote(&q, listed, true).await,
                None => None,
            };
            let Some(r) = r else { return Ok(()) };
            s.write_all(&[&(r.len() as u16).to_be_bytes(), &r[..]].concat()).await?;
        }
    }

    // ------------------------------------------------------------------ UDP

    fn udp(self: &Arc<Self>, p: &[u8], ip: &Ip4) {
        let (sport, dport) = packet::ports(p, ip);
        let veri = packet::udp_payload(p, ip);
        if ip.dst == DNS_ADDR {
            if dport != 53 {
                return self.send(&packet::port_unreachable(p, ip));
            }
            match self.dns_local(veri) {
                Some(Ok(r)) => self.send(&packet::udp((DNS_ADDR, 53), (TUN_ADDR, sport), &r)),
                Some(Err(listed)) => {
                    let (t, q) = (self.clone(), veri.to_vec());
                    tokio::spawn(async move {
                        if let Some(r) = t.dns_remote(&q, listed, false).await {
                            t.send(&packet::udp((DNS_ADDR, 53), (TUN_ADDR, sport), &r));
                        }
                    });
                }
                None => {}
            }
            return;
        }
        if ip.dst.is_multicast() || ip.dst.is_broadcast() || ip.dst == PEER_ADDR {
            return;
        }
        let key = match &self.mode {
            Mode::Unblock => (sport, ip.dst, dport),
            Mode::Connect(_) => (sport, Ipv4Addr::UNSPECIFIED, 0),
        };
        let mut akislar = lock(&self.udp);
        let mut d = (ip.dst, dport, Vec::new());
        // QUIC'i reddet: uygulama TCP'ye döner. Engel aşmada bölme yalnız TCP'de çalışır; paylaşana
        // bağlanırken de paket paket iki telefondan geçmek ısıtır.
        let quic = dport == 443 && (matches!(self.mode, Mode::Unblock) || packet::is_quic_initial(veri));
        if quic {
            self.stats.quic.fetch_add(1, Relaxed);
        }
        if quic || self.target(ip.dst, dport).is_none() {
            return self.send(&packet::port_unreachable(p, ip));
        }
        if let Some(tx) = akislar.get(&key) {
            d.2 = veri.to_vec();
            match tx.try_send(d) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return, // dolu: UDP'de düşmek olağan
                Err(mpsc::error::TrySendError::Closed(geri)) => d = geri,
            }
        } else {
            d.2 = veri.to_vec();
        }
        let (tx, rx) = mpsc::channel(64);
        let _ = tx.try_send(d);
        akislar.insert(key, tx);
        drop(akislar);
        let t = self.clone();
        tokio::spawn(async move {
            let r = match &t.mode {
                Mode::Unblock => t.udp_direct(key, rx).await,
                Mode::Connect(srv) => t.udp_shared(srv, sport, rx).await,
            };
            if let Err(e) = r {
                log::debug!("udp {key:?}: {e}");
            }
            let mut a = lock(&t.udp);
            if a.get(&key).is_some_and(|tx| tx.is_closed()) {
                a.remove(&key);
            }
        });
    }

    /// Listedeki bir siteye QUIC dışı UDP.
    async fn udp_direct(&self, (sport, dst, dport): UdpKey, mut rx: mpsc::Receiver<Datagram>) -> io::Result<()> {
        let ad = self.fake.lookup(dst).ok_or(io::ErrorKind::NotFound)?;
        let ip = *self.shared.resolver.lookup(&ad, true).await?.first().ok_or(io::ErrorKind::NotFound)?;
        let s = UdpSocket::bind(unspecified((ip, dport).into())).await?;
        s.connect((ip, dport)).await?;
        let mut son = Instant::now();
        loop {
            tokio::select! {
                d = rx.recv() => {
                    let Some((_, _, veri)) = d else { return Ok(()) };
                    s.send(&veri).await?;
                    self.stats.add_up(veri.len());
                }
                r = s.ready(Interest::READABLE) => {
                    r?;
                    with_buf(|b| {
                        while let Ok(n) = s.try_recv(&mut b[packet::UDP_HEAD..]) {
                            self.stats.add_down(n);
                            let boy = packet::finish_udp(b, n, (dst, dport), (TUN_ADDR, sport));
                            self.send(&b[..boy]);
                        }
                    });
                }
                _ = sleep_until((son + UDP_IDLE).into()) => return Ok(()),
            }
            son = Instant::now();
        }
    }

    /// Uygulamanın bir UDP soketi ↔ paylaşan telefonda bir UDP ilişkisi.
    async fn udp_shared(&self, srv: &Dial, sport: u16, mut rx: mpsc::Receiver<Datagram>) -> io::Result<()> {
        let (mut ctrl, s) = socks::udp_associate(srv).await?;
        let mut geri = ReplyMap::default();
        let mut bos = [0u8; 16];
        let mut son = Instant::now();
        let mut paket = Vec::new();
        loop {
            tokio::select! {
                d = rx.recv() => {
                    let Some((dst, port, veri)) = d else { return Ok(()) };
                    let Some(hedef) = self.target(dst, port) else { continue };
                    if hedef.domain().is_some() {
                        geri.sent_to_name(dst, port);
                    }
                    paket.clear();
                    paket.extend_from_slice(&[0, 0, 0]);
                    put_addr(&mut paket, &hedef);
                    paket.extend_from_slice(&veri);
                    s.send(&paket).await?;
                    self.stats.add_up(veri.len());
                }
                r = s.ready(Interest::READABLE) => {
                    r?;
                    // Başlığı sökülen verinin önüne IP+UDP başlığı sığsın diye boşluk bırakılır.
                    with_buf(|b| {
                        while let Ok(n) = s.try_recv(&mut b[packet::UDP_HEAD..]) {
                            let Some((TargetAddr::Ip(SocketAddr::V4(src)), off)) =
                                udp_head(&b[packet::UDP_HEAD..packet::UDP_HEAD + n]) else { continue };
                            self.stats.add_down(n - off);
                            let src = geri.source(*src.ip(), src.port());
                            let boy = packet::finish_udp(&mut b[off..], n - off, src, (TUN_ADDR, sport));
                            self.send(&b[off..off + boy]);
                        }
                    });
                }
                r = ctrl.read(&mut bos) => {
                    if matches!(r, Ok(0) | Err(_)) {
                        return Ok(());
                    }
                    continue;
                }
                _ = sleep_until((son + UDP_IDLE).into()) => return Ok(()),
            }
            son = Instant::now();
        }
    }
}

/// Bağlantı görevi nasıl biterse bitsin NAT kaydı kapanır.
struct Closing<'a>(&'a Tunnel, u16);

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        lock(&self.0.nat).close(self.1, Instant::now());
    }
}

/// Paylaşan, cevabın GERÇEK adresini bildirir; uygulama ise sahte adresten cevap bekler.
#[derive(Default)]
struct ReplyMap {
    /// gerçek (adres, port) → sahte adres
    known: HashMap<(Ipv4Addr, u16), Ipv4Addr>,
    /// Ada gönderilmiş, cevabı henüz görülmemiş (sahte adres, port); en yenisi sonda
    unseen: Vec<(Ipv4Addr, u16)>,
}

impl ReplyMap {
    fn sent_to_name(&mut self, fake: Ipv4Addr, port: u16) {
        if !self.unseen.contains(&(fake, port)) && !self.known.iter().any(|(k, f)| *f == fake && k.1 == port) {
            self.unseen.push((fake, port));
        }
    }

    fn source(&mut self, ip: Ipv4Addr, port: u16) -> (Ipv4Addr, u16) {
        if let Some(f) = self.known.get(&(ip, port)) {
            return (*f, port);
        }
        match self.unseen.iter().rposition(|(_, p)| *p == port) {
            Some(i) => {
                let (fake, _) = self.unseen.remove(i);
                self.known.insert((ip, port), fake);
                (fake, port)
            }
            None => (ip, port), // ad kullanılmadan IP'ye gönderilmiş
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_cevabinin_kaynagi() {
        let (f1, f2) = (Ipv4Addr::new(198, 18, 1, 1), Ipv4Addr::new(198, 18, 1, 2));
        let (g1, g2, g3) = (Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), Ipv4Addr::new(3, 3, 3, 3));
        let mut m = ReplyMap::default();
        m.sent_to_name(f1, 3478);
        m.sent_to_name(f1, 3478);
        assert_eq!(m.source(g1, 3478), (f1, 3478));
        m.sent_to_name(f1, 3478); // cevabı bilinen ada yeniden gönderim yeni eşleme açmaz
        m.sent_to_name(f2, 3478);
        assert_eq!(m.source(g1, 3478), (f1, 3478));
        assert_eq!(m.source(g2, 3478), (f2, 3478));
        assert_eq!(m.source(g3, 3478), (g3, 3478)); // doğrudan IP
    }
}
