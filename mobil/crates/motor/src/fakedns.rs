//! Sahte DNS: uygulama `discord.com` sorar, `198.18.1.x` veririz ve kimin olduğunu hatırlarız.
//! Tünele yalnız bu aralık yönlendirildiği için diğer trafik bize hiç uğramaz.
//!
//! Cevaplar: A → sahte adres; AAAA ve HTTPS/SVCB → boş (uygulama IPv4 ve TCP'ye geçer); diğer türler
//! gerçek sunucuya sorulur.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

pub const TUN_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub const DNS_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
/// Adres değiştirirken kullanılan hayali karşı uç (bkz. `nat`).
pub const PEER_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 3);
const POOL: u32 = u32::from_be_bytes([198, 18, 1, 0]);
/// Dolunca en eski adres yeniden kullanılır.
const SIZE: u32 = 16_384;
/// Aynı ad hep aynı adresi alır; süre uzun tutulur ki uygulamalar her dakika yeniden sormasın.
const TTL: u32 = 300;

const A: u16 = 1;
const AAAA: u16 = 28;
const SVCB: u16 = 64;
const HTTPS: u16 = 65;

#[derive(Default)]
struct Inner {
    next: u32,
    names: Vec<Arc<str>>,
    by_name: HashMap<Arc<str>, u32>,
}

#[derive(Default)]
pub struct FakeDns {
    inner: Mutex<Inner>,
}

#[derive(Debug, PartialEq)]
pub enum Answer {
    Reply(Vec<u8>),
    /// Gerçek sunucuya sorulmalı.
    Ask,
}

impl FakeDns {
    pub fn assign(&self, name: &str) -> Ipv4Addr {
        let mut g = crate::lock(&self.inner);
        if let Some(&i) = g.by_name.get(name) {
            return Ipv4Addr::from(POOL + i);
        }
        let i = g.next;
        g.next = (i + 1) % SIZE;
        let name: Arc<str> = name.into();
        if let Some(yer) = g.names.get_mut(i as usize) {
            let eski = std::mem::replace(yer, name.clone());
            g.by_name.remove(&eski);
        } else {
            g.names.push(name.clone());
        }
        g.by_name.insert(name, i);
        Ipv4Addr::from(POOL + i)
    }

    pub fn is_fake(ip: Ipv4Addr) -> bool {
        (POOL..POOL + SIZE).contains(&u32::from(ip))
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<Arc<str>> {
        let i = u32::from(ip).checked_sub(POOL)?;
        crate::lock(&self.inner).names.get(i as usize).cloned()
    }

    /// `name`: sorudaki ad (bkz. `question`). Çağıran, adın sahte adres alacağına karar vermiştir.
    pub fn answer(&self, q: &[u8], name: &str, qtype: u16, qend: usize) -> Answer {
        if name.is_empty() || !matches!(qtype, A | AAAA | SVCB | HTTPS) {
            return Answer::Ask;
        }
        let a = qtype == A;
        let mut r = Vec::with_capacity(qend + 34);
        r.extend_from_slice(&q[..2]);
        r.extend_from_slice(&[0x80 | (q[2] & 0x01), 0x80, 0, 1, 0, a as u8, 0, !a as u8, 0, 0]);
        r.extend_from_slice(&q[12..qend]);
        r.extend_from_slice(&[0xC0, 0x0C, 0, if a { 1 } else { 6 }, 0, 1]);
        r.extend_from_slice(&TTL.to_be_bytes());
        if a {
            r.extend_from_slice(&[0, 4]);
            r.extend_from_slice(&self.assign(name).octets());
        } else {
            // SOA kaydı: "yok" cevabı da önbelleğe girsin, her bağlantıda yeniden sorulmasın.
            r.extend_from_slice(&[0, 22, 0, 0]);
            for v in [1, TTL, TTL, TTL, TTL] {
                r.extend_from_slice(&v.to_be_bytes());
            }
        }
        Answer::Reply(r)
    }
}

/// Sıradan, tek sorulu bir DNS sorgusundan (ad, tür, sorunun bittiği yer).
pub fn question(q: &[u8]) -> Option<(String, u16, usize)> {
    if !kendidpi_core::dns::sorgu_mu(q) {
        return None;
    }
    let name = kendidpi_core::dns::question_name(q)?;
    let mut p = 12;
    while *q.get(p)? != 0 {
        p += 1 + usize::from(q[p]);
    }
    let tur = q.get(p + 1..p + 5)?;
    Some((name, u16::from_be_bytes([tur[0], tur[1]]), p + 5))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kendidpi_core::dns::{build_dns_query, parse_dns_a_records};

    fn sor(f: &FakeDns, ad: &str, tur: u16) -> Answer {
        let q = build_dns_query(ad, tur, 0xABCD);
        let (n, t, end) = question(&q).unwrap();
        assert_eq!((t, end), (tur, q.len()));
        f.answer(&q, &n, t, end)
    }

    #[test]
    fn a_sorusu_sahte_adres_alir() {
        let f = FakeDns::default();
        let Answer::Reply(r) = sor(&f, "Discord.COM", 1) else { panic!() };
        assert_eq!((&r[..2], r[2], r[3]), (&[0xAB, 0xCD][..], 0x81, 0x80));
        let ip = parse_dns_a_records(&r)[0];
        assert!(FakeDns::is_fake(ip));
        assert_eq!(f.lookup(ip).as_deref(), Some("discord.com"));
        assert_eq!(f.assign("discord.com"), ip);
        assert_ne!(f.assign("discord.gg"), ip);
    }

    #[test]
    fn diger_turler() {
        let f = FakeDns::default();
        for t in [28, 64, 65] {
            let Answer::Reply(r) = sor(&f, "discord.com", t) else { panic!() };
            assert_eq!((&r[6..10], r[3] & 0x0F), (&[0, 0, 0, 1][..], 0)); // cevap yok, bir SOA
            assert_eq!(r.len(), 12 + 17 + 12 + 22);
        }
        for t in [15, 16, 33] {
            assert_eq!(sor(&f, "discord.com", t), Answer::Ask);
        }
    }

    #[test]
    fn halka_dolunca_en_eski_duser() {
        let f = FakeDns::default();
        let ilk = f.assign("ilk.com");
        for i in 0..SIZE - 1 {
            f.assign(&format!("{i}.com"));
        }
        assert_eq!(f.lookup(ilk).as_deref(), Some("ilk.com"));
        assert_eq!(f.assign("yeni.com"), ilk);
        assert_eq!(f.lookup(ilk).as_deref(), Some("yeni.com"));
        assert_ne!(f.assign("ilk.com"), ilk);
        assert_eq!(crate::lock(&f.inner).by_name.len(), SIZE as usize);
        assert!(!FakeDns::is_fake(DNS_ADDR) && !FakeDns::is_fake(PEER_ADDR));
        assert_eq!(f.lookup(DNS_ADDR), None);
    }

    #[test]
    fn bozuk_soru() {
        let q = build_dns_query("discord.com", 1, 1);
        for n in 0..q.len() {
            assert_eq!(question(&q[..n]), None, "{n}");
        }
        let mut iki = q.clone();
        iki[5] = 2;
        assert_eq!(question(&iki), None);
    }
}
