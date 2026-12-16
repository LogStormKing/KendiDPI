//! Fake-DNS: uygulama "example.com?" diye sorar, biz havuzdan sahte bir IP veririz
//! (ör. 198.18.0.5) ve "198.18.0.5 = example.com" diye hatırlarız. Uygulama o IP'ye
//! bağlanınca SOCKS5'e IP değil "example.com" göndeririz. Gerçek DNS paylaşanda çözülür.
//!
//! Tek DNS yolu bu. 1.1.1.1'e doğrudan yedek YOK (sızıntı + tünel dışı trafik olurdu).
//!
//! Cevaplar:
//! - A     → sahte IPv4
//! - AAAA  → boş (IPv6 kara delikte; uygulama IPv4'e düşer)
//! - diğer → boş NOERROR (HTTPS/SVCB, MX vb. — tarayıcılar bunlarsız da çalışır)

use kendi_core::policy::Cidr4;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

/// Sahte IP'lerin TTL'i. Kısa tutuyoruz: havuz dönüp aynı IP başka ada verilirse
/// uygulamaların eski kaydı çabuk unutması için.
const TTL_SECS: u32 = 60;
/// .0 ağ, .1 tun, .2 DNS → sahte IP'ler .3'ten başlar.
const FIRST_OFFSET: u32 = 3;

pub struct FakeDns {
    pool: Cidr4,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    next: u32,
    by_ip: HashMap<Ipv4Addr, String>,
    by_name: HashMap<String, Ipv4Addr>,
}

impl FakeDns {
    pub fn new(pool: Cidr4) -> Self {
        Self {
            pool,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Ad için sahte IP ver (aynı ada hep aynı IP).
    pub fn assign(&self, name: &str) -> Ipv4Addr {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut g = self.inner.lock().unwrap();
        if let Some(ip) = g.by_name.get(&name) {
            return *ip;
        }
        let usable = (1u32 << (32 - self.pool.prefix)) - FIRST_OFFSET - 1; // yayın adresini de atla
                                                                           // Havuz (131 bin adres) dolunca başa sarar, en eski eşleme silinir.
        let off = g.next % usable + FIRST_OFFSET;
        g.next = g.next.wrapping_add(1);
        let ip = Ipv4Addr::from(u32::from(self.pool.net) + off);
        if let Some(old) = g.by_ip.insert(ip, name.clone()) {
            g.by_name.remove(&old);
        }
        g.by_name.insert(name, ip);
        ip
    }

    /// Sahte IP → ad. Havuz dışı (gerçek) IP ise None → SOCKS5'e IP gönderilir.
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        self.inner.lock().unwrap().by_ip.get(&ip).cloned()
    }

    pub fn is_fake(&self, ip: Ipv4Addr) -> bool {
        self.pool.contains(ip)
    }

    /// DNS sorgu paketine cevap üretir. Bozuk paket → None (sessizce atılır).
    pub fn handle_query(&self, q: &[u8]) -> Option<Vec<u8>> {
        if q.len() < 12 || q[2] & 0x80 != 0 {
            return None; // çok kısa ya da zaten cevap
        }
        let qdcount = u16::from_be_bytes([q[4], q[5]]);
        if qdcount != 1 {
            return Some(error_reply(q, 4)); // NOTIMP
        }
        // Soru: etiketler + 0, sonra QTYPE(2) QCLASS(2)
        let mut p = 12;
        let mut labels = Vec::new();
        loop {
            let l = *q.get(p)? as usize;
            if l == 0 {
                p += 1;
                break;
            }
            if l & 0xC0 != 0 {
                return None; // sorguda sıkıştırma olmaz
            }
            labels.push(std::str::from_utf8(q.get(p + 1..p + 1 + l)?).ok()?);
            p += 1 + l;
        }
        let qtype = u16::from_be_bytes([*q.get(p)?, *q.get(p + 1)?]);
        let qend = p + 4;
        q.get(..qend)?;
        let name = labels.join(".");

        let mut r = Vec::with_capacity(qend + 16);
        r.extend_from_slice(&q[..2]); // ID
        r.extend_from_slice(&[0x81 | (q[2] & 0x01), 0x80]); // QR, RD kopyası, RA, NOERROR
        r.extend_from_slice(&[0, 1]); // QDCOUNT
        let answer = qtype == 1 && !name.is_empty();
        r.extend_from_slice(&[0, answer as u8, 0, 0, 0, 0]); // AN, NS, AR
        r.extend_from_slice(&q[12..qend]);
        if answer {
            let ip = self.assign(&name);
            r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]); // isim işaretçisi, A, IN
            r.extend_from_slice(&TTL_SECS.to_be_bytes());
            r.extend_from_slice(&[0, 4]);
            r.extend_from_slice(&ip.octets());
        }
        Some(r)
    }
}

fn error_reply(q: &[u8], rcode: u8) -> Vec<u8> {
    let mut r = q[..12].to_vec();
    r[2] = 0x81 | (q[2] & 0x01);
    r[3] = 0x80 | rcode;
    r[4..12].fill(0);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> FakeDns {
        FakeDns::new(Cidr4::new(Ipv4Addr::new(198, 18, 0, 0), 15))
    }

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    #[test]
    fn roundtrip() {
        let f = pool();
        let ip = f.assign("Example.com.");
        assert!(f.is_fake(ip));
        assert_eq!(ip, Ipv4Addr::new(198, 18, 0, 3));
        assert_eq!(f.assign("example.com"), ip);
        assert_eq!(f.lookup(ip).as_deref(), Some("example.com"));
    }

    #[test]
    fn answers_a_with_fake_ip() {
        let f = pool();
        let r = f.handle_query(&query("github.com", 1)).unwrap();
        assert_eq!(&r[..2], &[0xAB, 0xCD]);
        assert_eq!(r[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1); // 1 cevap
        let ip = Ipv4Addr::new(
            r[r.len() - 4],
            r[r.len() - 3],
            r[r.len() - 2],
            r[r.len() - 1],
        );
        assert_eq!(f.lookup(ip).as_deref(), Some("github.com"));
    }

    #[test]
    fn aaaa_is_empty() {
        let r = pool().handle_query(&query("github.com", 28)).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
    }

    #[test]
    fn garbage_ignored() {
        assert!(pool().handle_query(&[1, 2, 3]).is_none());
        // qdcount=1 ama soru yarım kalmış
        assert!(pool()
            .handle_query(&[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, b'a'])
            .is_none());
    }
}
