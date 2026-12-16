//! TLS ClientHello / SNI ve bölme noktaları (Python: `packetlib.py`).

/// `parse_client_hello` sonucu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloInfo {
    pub is_client_hello: bool,
    /// Bulunamadıysa `None`. Küçük harfe çevrilmiş; ASCII olmayan baytlar U+FFFD olur.
    pub sni: Option<String>,
    /// SNI isminin TCP yükü içindeki başlangıcı
    pub sni_offset: Option<usize>,
    /// ClientHello bu pakette bitmiyor mu?
    pub truncated: bool,
}

impl HelloInfo {
    const NOT_HELLO: HelloInfo =
        HelloInfo { is_client_hello: false, sni: None, sni_offset: None, truncated: false };

    fn hello(sni: Option<String>, sni_offset: Option<usize>, truncated: bool) -> Self {
        HelloInfo { is_client_hello: true, sni, sni_offset, truncated }
    }
}

fn be16(b: &[u8], i: usize) -> usize {
    usize::from(u16::from_be_bytes([b[i], b[i + 1]]))
}

/// TCP yükünün başındaki TLS ClientHello'dan SNI'ı çıkarır.
///
/// ClientHello birden çok TCP paketine bölünmüş olabilir (ör. Chrome'un büyük post-quantum
/// ClientHello'su). O zaman bu paketteki kısım okunur; SNI burada değilse `sni = None`,
/// `truncated = true`. İsim paket sınırında bölünmüşse ofset yine verilir.
pub fn parse_client_hello(payload: &[u8]) -> HelloInfo {
    if payload.len() < 6 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
        return HelloInfo::NOT_HELLO;
    }
    let end = payload.len();
    let truncated = end < 5 + be16(payload, 3);
    let need = |p: usize, n: usize| p + n <= end;

    let mut p = 5 + 4 + 2 + 32; // kayıt başlığı + handshake başlığı + sürüm + random
    if !need(p, 1) {
        return HelloInfo::hello(None, None, true);
    }
    p += 1 + usize::from(payload[p]); // session_id
    if !need(p, 2) {
        return HelloInfo::hello(None, None, true);
    }
    p += 2 + be16(payload, p); // cipher_suites
    if !need(p, 1) {
        return HelloInfo::hello(None, None, true);
    }
    p += 1 + usize::from(payload[p]); // compression_methods
    if !need(p, 2) {
        return HelloInfo::hello(None, None, truncated);
    }
    p += 2; // extensions_length
    while need(p, 4) {
        let ext_type = be16(payload, p);
        let ext_len = be16(payload, p + 2);
        p += 4;
        if ext_type == 0x0000 {
            // server_name: list_len(2) name_type(1) name_len(2) name
            if p + 5 > end {
                return HelloInfo::hello(None, None, true);
            }
            let name_len = be16(payload, p + 3);
            let name_off = p + 5;
            if name_off + name_len > end {
                return HelloInfo::hello(None, Some(name_off), true);
            }
            let name: String = payload[name_off..name_off + name_len]
                .iter()
                .map(|&b| if b < 0x80 { char::from(b.to_ascii_lowercase()) } else { '\u{FFFD}' })
                .collect();
            return HelloInfo::hello(Some(name), Some(name_off), truncated);
        }
        p += ext_len;
    }
    HelloInfo::hello(None, None, truncated || p < end)
}

/// `host` listedeki bir alan adı ya da onun alt alan adı mı? (Liste küçük harf olmalı.)
pub fn domain_matches<S: AsRef<str>>(host: &str, domains: &[S]) -> bool {
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.');
    domains.iter().any(|d| {
        let d = d.as_ref();
        host == d
            || (host.len() > d.len()
                && host.ends_with(d)
                && host.as_bytes()[host.len() - d.len() - 1] == b'.')
    })
}

/// Python'un `int()`'i gibi: baştaki/sondaki boşluk, isteğe bağlı işaret, rakamlar ve
/// rakamlar arasında tek alt çizgi.
pub(crate) fn py_int(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, digits) = match s.as_bytes().first()? {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__")
    {
        return None;
    }
    let clean: String = digits.chars().filter(|&c| c != '_').collect();
    if !clean.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: i64 = clean.parse().ok()?;
    Some(if neg { -v } else { v })
}

/// `"1"`, `"2"`, `"sni"`, `"midsni"` gibi tanımları yük içindeki bayt ofsetlerine çevirir
/// (artan, tekrarsız; `0 < ofset < payload_len`).
pub fn resolve_split_positions<S: AsRef<str>>(
    spec: &[S],
    payload_len: usize,
    sni_offset: Option<usize>,
    sni_len: usize,
) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    for item in spec {
        let item = item.as_ref().trim().to_lowercase();
        if item.is_empty() {
            continue;
        }
        let pos: i64 = if item == "sni" || item == "midsni" {
            let Some(off) = sni_offset else { continue };
            let add = if item == "midsni" { sni_len.max(2) / 2 } else { 1 };
            (off + add) as i64
        } else {
            match py_int(&item) {
                Some(v) => v,
                None => continue,
            }
        };
        if pos > 0 && (pos as u64) < payload_len as u64 {
            out.push(pos as usize);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}
