//! Gerçek tun ile uçtan uca test. Kendi ağ ad alanı gerekir (`mobil/tunel_testi.sh`), yoksa atlanır.
#![cfg(target_os = "linux")]

use kendi_motor::engine::Engine;
use kendi_motor::server::Server;
use kendi_motor::socks::Dial;
use kendi_motor::split::sample_hello;
use kendi_motor::stats::Stats;
use kendi_motor::tunnel::{self, Mode};
use kendi_motor::Shared;
use kendidpi_core::dns::{build_dns_query, parse_dns_a_records};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Dışarıdaki "gerçek site"nin adresi (lo'ya eklenir, dış ağ gerekmez).
const SITE: Ipv4Addr = Ipv4Addr::new(5, 5, 5, 5);
const DNS: &str = "198.18.0.2:53";
/// Sitenin son ClientHello'yu kaç TCP segmentinde aldığı
static SEGMENTS: AtomicU32 = AtomicU32::new(0);
static TEK: Mutex<()> = Mutex::new(());

fn ip(arg: &str) {
    let o = Command::new("ip").args(arg.split(' ')).output().unwrap();
    assert!(o.status.success(), "ip {arg}: {}", String::from_utf8_lossy(&o.stderr));
}

fn open_tun() -> OwnedFd {
    #[repr(C)]
    struct Req {
        name: [u8; 16],
        flags: libc::c_short,
        _pad: [u8; 22],
    }
    // SAFETY: standart TUNSETIFF çağrısı.
    let fd = unsafe {
        let fd = libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        assert!(fd >= 0);
        let mut r = Req { name: [0; 16], flags: (libc::IFF_TUN | libc::IFF_NO_PI) as _, _pad: [0; 22] };
        r.name[..2].copy_from_slice(b"t0");
        assert_eq!(libc::ioctl(fd, 0x4004_54ca, &mut r), 0);
        OwnedFd::from_raw_fd(fd)
    };
    ip("addr add 198.18.0.1/15 dev t0");
    ip(&format!("link set t0 mtu {} up", tunnel::MTU));
    fd
}

fn data_segs_in(s: &TcpStream) -> u32 {
    let mut b = [0u8; 256];
    let mut n = b.len() as libc::socklen_t;
    // SAFETY: tampon ve boyu doğru; çekirdek en çok `n` bayt yazar.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, b.as_mut_ptr().cast(), &mut n) };
    assert!(r == 0 && n >= 156);
    u32::from_ne_bytes(b[152..156].try_into().unwrap()) // tcpi_data_segs_in
}

/// Site: ClientHello'yu okur, `0x16` ile cevap verir; sonra 'D'/'U' + boy ile indirme/yükleme.
fn site(mut s: TcpStream) -> std::io::Result<()> {
    let mut h = [0u8; 5];
    s.read_exact(&mut h)?;
    let mut hepsi = h.to_vec();
    loop {
        let n = usize::from(u16::from_be_bytes([hepsi[hepsi.len() - 2], hepsi[hepsi.len() - 1]]));
        let mut b = vec![0u8; n];
        s.read_exact(&mut b)?;
        if b.windows(4).any(|w| w == b".com") || hepsi.len() > 5 {
            break;
        }
        hepsi.extend_from_slice(&b);
        let mut h = [0u8; 5];
        s.read_exact(&mut h)?;
        hepsi.extend_from_slice(&h);
    }
    SEGMENTS.store(data_segs_in(&s), Relaxed);
    s.write_all(&[0x16])?;
    let mut k = [0u8; 9];
    let mut b = vec![0u8; 256 * 1024];
    while s.read_exact(&mut k).is_ok() {
        let mut n = u64::from_be_bytes(k[1..].try_into().unwrap()) as usize;
        while n > 0 {
            let p = n.min(b.len());
            if k[0] == b'D' {
                let im = (n / b.len()) as u8;
                b[..p].fill(im);
                s.write_all(&b[..p])?;
            } else {
                s.read_exact(&mut b[..p])?;
            }
            n -= p;
        }
        if k[0] == b'U' {
            s.write_all(b"!")?;
        }
    }
    Ok(())
}

fn dns_reply(q: &[u8], ip: Ipv4Addr) -> Vec<u8> {
    let mut r = q.to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    r[7] = 1;
    r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4]);
    r.extend_from_slice(&ip.octets());
    r
}

/// Ad alanını hazırlar; ortam uygun değilse `false`.
fn hazir() -> bool {
    static ILK: OnceLock<bool> = OnceLock::new();
    *ILK.get_or_init(|| {
        if std::env::var_os("KENDI_TUN_TESTI").is_none() {
            eprintln!("atlandı: mobil/tunel_testi.sh ile çalıştırın");
            return false;
        }
        ip("link set lo up");
        ip("addr add 5.5.5.5/32 dev lo");
        let l = TcpListener::bind((SITE, 443)).unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || site(s));
            }
        });
        let u = UdpSocket::bind((SITE, 3478)).unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 2048];
            while let Ok((n, k)) = u.recv_from(&mut b) {
                u.send_to(&b[..n].to_ascii_uppercase(), k).unwrap();
            }
        });
        // "Ağın DNS'i": her ada sitenin adresi; ek olarak TCP
        let d = UdpSocket::bind("127.0.0.1:53").unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 2048];
            while let Ok((n, k)) = d.recv_from(&mut b) {
                d.send_to(&dns_reply(&b[..n], SITE), k).unwrap();
            }
        });
        let t = TcpListener::bind("127.0.0.1:53").unwrap();
        std::thread::spawn(move || {
            for mut s in t.incoming().flatten() {
                let mut n = [0u8; 2];
                s.read_exact(&mut n).unwrap();
                let mut q = vec![0u8; usize::from(u16::from_be_bytes(n))];
                s.read_exact(&mut q).unwrap();
                let r = dns_reply(&q, SITE);
                s.write_all(&[&(r.len() as u16).to_be_bytes(), &r[..]].concat()).unwrap();
            }
        });
        true
    })
}

fn ortak() -> Arc<Shared> {
    let sh = Shared::new(None);
    sh.set_domains(vec!["discord.com".into()]);
    sh.resolver.set_upstream(vec!["127.0.0.1:53".parse().unwrap()]);
    let zayif = Arc::downgrade(&sh);
    sh.resolver.set_doh(Box::new(move |id, q| {
        zayif.upgrade().unwrap().resolver.doh_answer(id, Some(dns_reply(q, SITE)));
    }));
    sh
}

fn tunel(mode: Mode, sh: &Arc<Shared>) -> Engine {
    let (tun, stats, sh) = (open_tun(), Arc::new(Stats::default()), sh.clone());
    let s2 = stats.clone();
    let e = Engine::spawn("tunel", stats, |n| panic!("motor durdu: {n}"), move |stop| tunnel::run(tun, mode, sh, s2, stop)).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    e
}

fn sor(ad: &str, tur: u16) -> Vec<u8> {
    let u = UdpSocket::bind("0.0.0.0:0").unwrap();
    u.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    u.connect(DNS).unwrap();
    let q = build_dns_query(ad, tur, 0x1234);
    u.send(&q).unwrap();
    let mut b = [0u8; 1500];
    let n = u.recv(&mut b).unwrap();
    assert_eq!(b[..2], q[..2]);
    b[..n].to_vec()
}

fn baglan(ad: &str, port: u16) -> TcpStream {
    let ip = parse_dns_a_records(&sor(ad, 1))[0];
    assert_eq!(ip.octets()[..2], [198, 18], "{ad} sahte adres almalı");
    let s = TcpStream::connect((ip, port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.set_nodelay(true).unwrap();
    s
}

fn el_sikis(ad: &str) -> TcpStream {
    let mut s = baglan(ad, 443);
    s.write_all(&sample_hello(ad)).unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).unwrap();
    assert_eq!(b[0], 0x16);
    s
}

fn aktar(s: &mut TcpStream, yon: u8, boy: usize) {
    s.write_all(&[&[yon][..], &(boy as u64).to_be_bytes()].concat()).unwrap();
    let mut b = vec![0u8; 256 * 1024];
    let mut n = boy;
    while n > 0 {
        let p = n.min(b.len());
        if yon == b'D' {
            s.read_exact(&mut b[..p]).unwrap();
            assert_eq!((b[0], b[p - 1]), ((n / b.len()) as u8, (n / b.len()) as u8));
        } else {
            s.write_all(&b[..p]).unwrap();
        }
        n -= p;
    }
    if yon == b'U' {
        s.read_exact(&mut b[..1]).unwrap();
    }
}

/// Motor iş parçacığının (işlemci süresi, kendiliğinden uyanma sayısı).
fn motor_yuku() -> (Duration, u64) {
    for t in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
        let oku = |f: &str| std::fs::read_to_string(t.path().join(f)).unwrap_or_default();
        if oku("comm").trim() == "tunel" {
            let ns: u64 = oku("schedstat").split(' ').next().unwrap().parse().unwrap();
            let d = oku("status");
            let v = d.lines().find_map(|l| l.strip_prefix("voluntary_ctxt_switches:")).unwrap();
            return (Duration::from_nanos(ns), v.trim().parse().unwrap());
        }
    }
    panic!("motor iş parçacığı yok");
}

fn olc(ad: &str, s: &mut TcpStream, yon: u8, boy: usize) {
    let (t, (c, _)) = (Instant::now(), motor_yuku());
    aktar(s, yon, boy);
    let (sure, cpu) = (t.elapsed().as_secs_f64(), (motor_yuku().0 - c).as_secs_f64());
    let mbit = boy as f64 * 8.0 / 1e6;
    println!("{ad}: {:.0} Mbit/s, motor {:.2} sn işlemci/GB → 50 Mbit/s akışta çekirdeğin %{:.2}'i",
             mbit / sure, cpu / (boy as f64 / 1e9), cpu / mbit * 50.0 * 100.0);
}

#[test]
fn engel_asma() {
    let _g = TEK.lock().unwrap_or_else(|e| e.into_inner());
    if !hazir() {
        return;
    }
    let sh = ortak();
    let e = tunel(Mode::Unblock, &sh);

    // DNS: listede olmayan ad gerçek cevabı alır, listedekinin IPv6'sı yok
    assert_eq!(parse_dns_a_records(&sor("ornek.org", 1)), [SITE]);
    assert_eq!(sor("cdn.discord.com", 28)[6..8], [0, 0]);
    let mut t = TcpStream::connect(DNS).unwrap(); // TCP'den DNS, aynı bağlantıda iki soru
    for (ad, sahte) in [("ornek.org", false), ("discord.com", true)] {
        let q = build_dns_query(ad, 1, 7);
        t.write_all(&[&(q.len() as u16).to_be_bytes(), &q[..]].concat()).unwrap();
        let mut n = [0u8; 2];
        t.read_exact(&mut n).unwrap();
        let mut r = vec![0u8; usize::from(u16::from_be_bytes(n))];
        t.read_exact(&mut r).unwrap();
        assert_eq!(parse_dns_a_records(&r)[0] != SITE, sahte);
    }
    // DoT yoklaması ve bilinmeyen sahte adres anında reddedilir
    for adr in ["198.18.0.2:853", "198.18.40.40:443"] {
        let t = Instant::now();
        assert_eq!(TcpStream::connect(adr).unwrap_err().kind(), ErrorKind::ConnectionRefused, "{adr}");
        assert!(t.elapsed() < Duration::from_millis(500));
    }

    // ClientHello üç ayrı segmentte çıkar
    for _ in 0..20 {
        drop(el_sikis("gateway.discord.com"));
        assert_eq!(SEGMENTS.load(Relaxed), 3);
    }
    assert_eq!(e.stats.split.load(Relaxed), 20);

    // QUIC anında reddedilir, diğer UDP geçer
    let ip = parse_dns_a_records(&sor("discord.com", 1))[0];
    let u = UdpSocket::bind("0.0.0.0:0").unwrap();
    u.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    u.connect((ip, 443)).unwrap();
    u.send(&[0xC0; 1200]).unwrap();
    assert_eq!(u.recv(&mut [0; 10]).unwrap_err().kind(), ErrorKind::ConnectionRefused);
    u.connect((ip, 3478)).unwrap();
    u.send(b"ses").unwrap();
    let mut b = [0u8; 10];
    assert_eq!(u.recv(&mut b).unwrap(), 3);
    assert_eq!(&b[..3], b"SES");

    // Boşta: açık bağlantı varken bile hiç uyanmaz
    let mut s = el_sikis("discord.com");
    std::thread::sleep(Duration::from_millis(300));
    let once = motor_yuku();
    std::thread::sleep(Duration::from_secs(3));
    let sonra = motor_yuku();
    assert_eq!(once.1, sonra.1, "motor boşta uyandı");

    olc("indirme", &mut s, b'D', 1 << 30);
    olc("yükleme", &mut s, b'U', 1 << 29);

    // Aynı anda çok bağlantı
    let is: Vec<_> = (0..200).map(|_| std::thread::spawn(|| aktar(&mut el_sikis("discord.com"), b'D', 300_000))).collect();
    is.into_iter().for_each(|i| i.join().unwrap());

    // Durunca arayüz kalkar: internet kara deliğe düşmez
    let t = Instant::now();
    drop(e);
    assert!(t.elapsed() < Duration::from_millis(500));
    assert!(!std::path::Path::new("/sys/class/net/t0").exists());
}

#[test]
fn paylasana_baglanma() {
    let _g = TEK.lock().unwrap_or_else(|e| e.into_inner());
    if !hazir() {
        return;
    }
    let paylasan = ortak();
    let srv: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let st = Arc::new(Stats::default());
    let (sh, s2) = (paylasan.clone(), st.clone());
    let _paylas = Engine::spawn("paylas", st.clone(), |n| panic!("{n}"), move |stop| async move {
        let l = tokio::net::TcpListener::bind(srv).await?;
        Server { shared: sh, stats: s2, ip: Ipv4Addr::LOCALHOST, prefix: 8, guard: true }.run(l, stop).await
    })
    .unwrap();
    // Bağlanan telefonun kendi DNS'i ve DoH'u yok: her şey paylaşandan geçmeli
    let e = tunel(Mode::Connect(Dial::new(srv)), &Shared::new(None));

    let mut s = el_sikis("ornek.com"); // listede değil: bölünmez
    assert_eq!(SEGMENTS.load(Relaxed), 1);
    drop(el_sikis("discord.com")); // listede: paylaşan telefonda bölünür
    assert_eq!((SEGMENTS.load(Relaxed), st.split.load(Relaxed)), (3, 1));

    // İki ayrı ada aynı soketten UDP: cevap doğru sahte adresten gelir
    let u = UdpSocket::bind("0.0.0.0:0").unwrap();
    u.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let hedef = SocketAddr::from((parse_dns_a_records(&sor("ses.ornek.org", 1))[0], 3478));
    let mut b = [0u8; 2000];
    for veri in [&b"bir"[..], b"iki", &[b'z'; 1500]] {
        u.send_to(veri, hedef).unwrap();
        let (n, kim) = u.recv_from(&mut b).unwrap();
        assert_eq!((kim, &b[..n]), (hedef, &veri.to_ascii_uppercase()[..]));
    }
    // QUIC başlangıcı reddedilir, 443'teki başka UDP reddedilmez
    let ip = parse_dns_a_records(&sor("ornek.org", 1))[0];
    u.connect((ip, 443)).unwrap();
    u.send(&[0xC1; 1200]).unwrap();
    assert_eq!(u.recv(&mut b).unwrap_err().kind(), ErrorKind::ConnectionRefused);
    assert_eq!(e.stats.quic.load(Relaxed), 1);

    olc("paylaşan üzerinden indirme", &mut s, b'D', 1 << 29);
}
