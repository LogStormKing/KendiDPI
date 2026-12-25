//! Güncelleme kararları: sürüm karşılaştırma, GitHub
//! release yanıtını ayrıştırma, SHA256SUMS okuma, "kullanıcıya gösterilsin mi". İndirme ve dosya
//! değiştirme engine'dedir.

use serde_json::Value;

pub const REPO: &str = "LogStormKing/KendiDPI";
pub const API_URL: &str = "https://api.github.com/repos/LogStormKing/KendiDPI/releases/latest";
pub const ASSET: &str = "KendiDPI.exe";
pub const SUMS: &str = "SHA256SUMS.txt";
/// Ed25519 imzası (bkz. [`crate::imza`])
pub const IMZA: &str = "KendiDPI.exe.imza";
/// İndirme adresi bununla başlamalı (başka yerden gelen dosya reddedilir).
pub const DOWNLOAD_PREFIX: &str = "https://github.com/LogStormKing/KendiDPI/releases/download/";

/// Önerilebilecek bir sürüm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Surum {
    /// "1.3.0"
    pub version: String,
    /// "v1.3.0"
    pub tag: String,
    /// KendiDPI.exe indirme adresi
    pub url: String,
    pub size: u64,
    /// Asset digest'ten; yoksa SHA256SUMS.txt'den indirirken okunur
    pub sha256: Option<String>,
    pub sums_url: Option<String>,
    /// İmza dosyasının adresi; yoksa sürüm uygulama içinden kurulmaz
    pub imza_url: Option<String>,
    /// Sürüm notları (en fazla 1500 karakter)
    pub notes: String,
    /// Release sayfası
    pub page: String,
}

/// `"v1.2"` / `"1.2.0"` / `"KendiDPI v1.10.3"` → `[1, 2, 0]`: ilk sayı dizisi, en fazla 4 parça,
/// 3'e tamamlanmış. Sürüm yoksa `[0, 0, 0]`.
pub fn parse_version(text: &str) -> Vec<u64> {
    let b = text.as_bytes();
    let Some(start) = b.iter().position(u8::is_ascii_digit) else { return vec![0, 0, 0] };
    // (\d+(?:\.\d+)*): nokta ancak ardından rakam geliyorsa dahil
    let mut end = start;
    let rakam = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    while rakam(end) || (b.get(end) == Some(&b'.') && rakam(end + 1)) {
        end += 1;
    }
    let mut parts: Vec<u64> =
        text[start..end].split('.').take(4).map(|p| p.parse().unwrap_or(u64::MAX)).collect();
    while parts.len() < 3 {
        parts.push(0);
    }
    parts
}

pub fn is_newer(remote: &str, local: &str) -> bool {
    parse_version(remote) > parse_version(local)
}

/// Python'un doğruluk değeri (`bool(x)`).
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Python'daki `str(x or "")`.
fn py_str(v: Option<&Value>) -> String {
    if !truthy(v) {
        return String::new();
    }
    match v.unwrap() {
        Value::String(s) => s.clone(),
        Value::Bool(_) => "True".into(),
        other => other.to_string(),
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// GitHub `releases/latest` yanıtından KendiDPI.exe bilgisini çıkarır. Uygun dosya yoksa,
/// adres beklenmedikse, taslak / ön sürümse ya da doğrulanamıyorsa (özet de SHA256SUMS da
/// yoksa) `None`.
pub fn parse_release(data: &Value) -> Option<Surum> {
    let obj = data.as_object()?;
    if truthy(obj.get("draft")) || truthy(obj.get("prerelease")) {
        return None;
    }
    let tag = py_str(obj.get("tag_name"));
    let version = parse_version(&tag);
    if version == [0, 0, 0] {
        return None;
    }
    let assets: Vec<&serde_json::Map<String, Value>> = match obj.get("assets") {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_object).collect(),
        _ => Vec::new(),
    };
    // Aynı adlı iki dosya varsa sonuncusu geçerli (Python'daki sözlük gibi)
    let asset = |name: &str| assets.iter().rev().find(|a| a.get("name").and_then(Value::as_str) == Some(name));
    let exe = asset(ASSET)?;
    let url = py_str(exe.get("browser_download_url"));
    if !url.starts_with(DOWNLOAD_PREFIX) {
        return None;
    }
    let digest = py_str(exe.get("digest"));
    let sha256 = digest
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("sha256:"))
        .and_then(|_| digest.get(7..))
        .filter(|h| is_hex64(h))
        .map(str::to_ascii_lowercase);
    let adres = |ad: &str| {
        asset(ad).map(|s| py_str(s.get("browser_download_url"))).filter(|u| u.starts_with(DOWNLOAD_PREFIX))
    };
    let sums_url = adres(SUMS);
    let imza_url = adres(IMZA);
    if sha256.is_none() && sums_url.is_none() {
        return None;
    }
    let size = match exe.get("size") {
        Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    };
    let notes: String = py_str(obj.get("body")).trim().chars().take(1500).collect();
    Some(Surum {
        version: version.iter().map(u64::to_string).collect::<Vec<_>>().join("."),
        tag,
        url,
        size,
        sha256,
        sums_url,
        imza_url,
        notes,
        page: py_str(obj.get("html_url")),
    })
}

/// `sha256  KendiDPI.exe` satırlarından (sha256sum / certutil biçimi, `*` önekli de) `name`
/// dosyasının özetini bulur (küçük harf).
pub fn parse_sums(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        let l = line.trim_start();
        let (Some(hash), Some(rest)) = (l.get(..64), l.get(64..)) else { continue };
        if !is_hex64(hash) || !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let rest = rest.trim_start();
        let file = rest.strip_prefix('*').unwrap_or(rest).trim_end();
        let base = file.rsplit(['/', '\\']).next().unwrap_or("");
        if !file.is_empty() && base == name {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Kullanıcıya gösterilsin mi? Elle denetlemede "atla" ve "sonra" dikkate alınmaz.
pub fn should_offer(s: &Surum, local_version: &str, skipped: &str, snooze_until: f64, now: f64, manual: bool) -> bool {
    if !is_newer(&s.version, local_version) {
        return false;
    }
    if manual {
        return true;
    }
    if !skipped.is_empty() && parse_version(skipped) == parse_version(&s.version) {
        return false;
    }
    now >= snooze_until
}
