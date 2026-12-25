//! DNS mesajı yardımcıları.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// DNS mesajının ID hariç kısmı (önbellek anahtarı). 12 bayttan kısaysa `None`.
pub fn dns_question_key(msg: &[u8]) -> Option<&[u8]> {
    if msg.len() < 12 {
        None
    } else {
        Some(&msg[2..])
    }
}

fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(i)?, *b.get(i + 1)?, *b.get(i + 2)?, *b.get(i + 3)?]))
}

/// Ad alanını atlar (etiketler ya da sıkıştırma işaretçisi).
fn skip_name(msg: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let n = *msg.get(p)?;
        if n == 0 {
            return Some(p + 1);
        }
        if n & 0xC0 == 0xC0 {
            return Some(p + 2);
        }
        p += 1 + usize::from(n);
    }
}

/// Cevap kayıtlarını sırayla dolaşır: (tür, ttl, veri). Bozuk yerde durur; o ana kadar
/// okunanlar geçerlidir.
fn answers(msg: &[u8], mut f: impl FnMut(u16, u32, &[u8])) -> Option<()> {
    let qd = be16(msg, 4)?;
    let an = be16(msg, 6)?;
    let mut p = 12;
    for _ in 0..qd {
        p = skip_name(msg, p)? + 4;
    }
    for _ in 0..an {
        p = skip_name(msg, p)?;
        let typ = be16(msg, p)?;
        let ttl = be32(msg, p + 4)?;
        let rdlen = usize::from(be16(msg, p + 8)?);
        p += 10;
        let data = msg.get(p..(p + rdlen).min(msg.len())).unwrap_or(&[]);
        f(typ, ttl, data);
        p += rdlen;
    }
    Some(())
}

/// Cevap kayıtlarının en küçük TTL'i (en az 5); cevap yoksa ya da mesaj bozuksa `default`.
pub fn dns_min_ttl(msg: &[u8], default: u32) -> u32 {
    let mut ttls = Vec::new();
    match answers(msg, |_, ttl, _| ttls.push(ttl)) {
        Some(()) => ttls.into_iter().min().map_or(default, |m| m.max(5)),
        None => default,
    }
}

/// Cevaptaki A kayıtlarının IP'leri. Bozuk mesajda o ana kadar okunanlar döner.
pub fn parse_dns_a_records(msg: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let _ = answers(msg, |typ, _, data| {
        if typ == 1 && data.len() == 4 {
            out.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
    });
    out
}

/// Cevaptaki tüm adresler (A ve AAAA).
pub fn parse_dns_addresses(msg: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let _ = answers(msg, |typ, _, d| {
        if let (1, Ok(b)) = (typ, <[u8; 4]>::try_from(d)) {
            out.push(IpAddr::V4(Ipv4Addr::from(b)));
        } else if let (28, Ok(b)) = (typ, <[u8; 16]>::try_from(d)) {
            out.push(IpAddr::V6(Ipv6Addr::from(b)));
        }
    });
    out
}

/// İlk sorudaki ad (küçük harf, sondaki nokta yok). Bozuk ya da sıkıştırılmış adda `None`.
pub fn question_name(msg: &[u8]) -> Option<String> {
    if be16(msg, 4)? == 0 {
        return None;
    }
    let mut p = 12;
    let mut out = String::new();
    loop {
        let n = usize::from(*msg.get(p)?);
        if n == 0 {
            return Some(out);
        }
        if n > 63 {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(msg.get(p + 1..p + 1 + n)?).to_lowercase());
        p += 1 + n;
    }
}

/// Sıradan bir DNS sorgusu mu (yanıt, güncelleme ya da DNS olmayan bir veri değil)?
pub fn sorgu_mu(msg: &[u8]) -> bool {
    msg.len() >= 12 && msg[2] & 0xF8 == 0 && be16(msg, 4) == Some(1) && question_name(msg).is_some()
}

/// Yanıt "böyle bir ad yok" (NXDOMAIN) mu?
pub fn is_nxdomain(msg: &[u8]) -> bool {
    msg.len() >= 12 && msg[3] & 0x0F == 3
}

/// Sorguya SERVFAIL yanıtı (DoH çalışmıyorken düz DNS'e izin verilmiyorsa).
pub fn servfail(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut end = 12;
    for _ in 0..be16(query, 4)? {
        end = skip_name(query, end)? + 4;
    }
    let mut r = query.get(..end)?.to_vec();
    r[2] = 0x80 | (query[2] & 0x79); // QR=1; opcode ve RD korunur
    r[3] = 0x82; // RA=1, SERVFAIL
    r[6..12].fill(0);
    Some(r)
}

/// İnternette karşılığı olamayacak, yalnız yerel ağın bildiği adlar: tek parçalı adlar
/// (`yazici`), yerel uzantılar, özel IP'lerin ters kayıtları ve `ekler`dekiler (ağın kendi
/// DNS son eki, VPN alan adı, kullanıcının istisnaları). Bunlar DoH'a gönderilmez: hem
/// çözülemez hem de iç adlar dışarı sızar.
pub fn is_local_name<S: AsRef<str>>(name: &str, ekler: &[S]) -> bool {
    const YEREL: &[&str] = &[
        "local", "localhost", "localdomain", "lan", "home", "internal", "intranet", "corp", "private", "home.arpa",
        "10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa", "d.f.ip6.arpa",
        "c.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
    ];
    let name = name.trim_end_matches('.').to_lowercase();
    if name.is_empty() {
        return false; // kök sorgusu
    }
    if !name.contains('.') || crate::tls::domain_matches(&name, YEREL) {
        return true;
    }
    // 172.16.0.0/12
    if let Some(on) = name.strip_suffix(".172.in-addr.arpa") {
        if on.rsplit('.').next().and_then(|x| x.parse::<u8>().ok()).is_some_and(|x| (16..32).contains(&x)) {
            return true;
        }
    }
    ekler
        .iter()
        .map(|e| e.as_ref().trim().trim_matches('.').to_lowercase())
        .any(|e| !e.is_empty() && crate::tls::domain_matches(&name, &[e]))
}

/// Basit bir DNS sorgusu (selftest ve testler için).
pub fn build_dns_query(name: &str, qtype: u16, qid: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(18 + name.len());
    for v in [qid, 0x0100, 1, 0, 0, 0] {
        q.extend_from_slice(&v.to_be_bytes());
    }
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soru_adi_ve_servfail() {
        let q = build_dns_query("NAS.Ofis.Local", 1, 0x1234);
        assert_eq!(question_name(&q).as_deref(), Some("nas.ofis.local"));
        let r = servfail(&q).unwrap();
        assert_eq!((&r[..2], r[2] & 0x80, r[3] & 0x0F), (&q[..2], 0x80, 2));
        assert_eq!(question_name(&r), question_name(&q));
        // 53 numaralı porttan geçen her veri DNS sorgusu değildir
        assert!(sorgu_mu(&q) && !sorgu_mu(&r) && !sorgu_mu(&q[..11]));
        let wireguard = [&[1u8, 0, 0, 0][..], &[0x5a; 144]].concat();
        assert!(!sorgu_mu(&wireguard) && !sorgu_mu(&[0u8; 40]));
        for n in 0..q.len() {
            let _ = (question_name(&q[..n]), servfail(&q[..n])); // kesik mesaj çökertmez
        }
        let mut nx = r.clone();
        nx[3] = 0x83;
        assert!(is_nxdomain(&nx) && !is_nxdomain(&r));
    }

    #[test]
    fn yerel_adlar() {
        let ek = ["sirket.com.tr", ".vpn.ornek.net", ""];
        for y in ["yazici", "nas.ofis.local", "modem.lan", "1.1.168.192.in-addr.arpa", "5.0.20.172.in-addr.arpa",
                  "git.sirket.com.tr", "sirket.com.tr", "a.vpn.ornek.net", "router.home.arpa."] {
            assert!(is_local_name(y, &ek), "{y}");
        }
        for d in ["discord.com", "home.com", "1.1.1.1.in-addr.arpa", "5.0.40.172.in-addr.arpa", "baskasirket.com.tr", ""] {
            assert!(!is_local_name(d, &ek), "{d}");
        }
    }
}
