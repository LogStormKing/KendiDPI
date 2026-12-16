//! DNS mesajı yardımcıları (Python: `packetlib.py`).

use std::net::Ipv4Addr;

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
