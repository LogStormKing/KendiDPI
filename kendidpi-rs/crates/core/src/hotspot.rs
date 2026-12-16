//! Ağ bilgisinin yorumlanması (Python: `ag.py`'nin saf kısmı): hotspot tahmini, USB tethering,
//! TTL sapma alarmı, bayt sayacı. Windows API okumaları engine'dedir.

use std::net::Ipv4Addr;

/// Varsayılan rotanın ağ bilgisi. Okunamayan alanlar `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetInfo {
    /// Ağ geçidi (ör. "172.20.10.1")
    pub gw: Option<String>,
    /// Bağdaştırıcı adı (ör. "Wi-Fi")
    pub iface: Option<String>,
    pub rx: Option<i64>,
    pub tx: Option<i64>,
    /// Wi-Fi ağ adı
    pub ssid: Option<String>,
    /// Bağdaştırıcı açıklaması (ör. "Remote NDIS based Internet Sharing Device")
    pub desc: Option<String>,
}

/// PowerShell + `netsh wlan show interfaces` çıktısını okur (API okuması başarısız olursa
/// kullanılan yedek yol).
pub fn parse_netinfo(text: &str) -> NetInfo {
    let mut info = NetInfo::default();
    for line in text.lines() {
        let s = line.trim();
        if let Some(v) = s.strip_prefix("gw=").filter(|v| !v.is_empty()) {
            info.gw = Some(v.to_string());
        }
        if let Some(v) = s.strip_prefix("if=").filter(|v| !v.is_empty()) {
            info.iface = Some(v.to_string());
        }
        if let Some(v) = s.strip_prefix("rx=").and_then(crate::tls::py_int) {
            info.rx = Some(v);
        }
        if let Some(v) = s.strip_prefix("tx=").and_then(crate::tls::py_int) {
            info.tx = Some(v);
        }
        // "^SSID\s*:\s*(.+)$" ("BSSID" satırı eşleşmez)
        if info.ssid.is_none() {
            if let Some(rest) = s.strip_prefix("SSID").map(str::trim_start) {
                if let Some(v) = rest.strip_prefix(':').map(str::trim) {
                    if !v.is_empty() {
                        info.ssid = Some(v.to_string());
                    }
                }
            }
        }
    }
    info
}

/// Telefonların varsayılan hotspot adlarında geçen kelimeler (küçük harf).
const PHONE_WORDS: &[&str] = &[
    "iphone", "android", "galaxy", "samsung", "redmi", "xiaomi", "poco", "huawei", "honor", "oppo",
    "realme", "pixel", "oneplus", "vivo", "tecno", "infinix", "nokia", "motorola", "moto ",
    "general mobile", "reeder", "casper",
];

/// Python `re.IGNORECASE` gibi harf katlama: `İ` ve `ı` da `i` ile, `ſ` de `s` ile eşleşir
/// (`to_lowercase` `İ`'yi iki karaktere çevirdiği için kullanılmaz).
fn fold(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'İ' | 'ı' => 'i',
            'ſ' => 's',
            '\u{212A}' => 'k', // Kelvin işareti
            _ => {
                let mut l = c.to_lowercase();
                match (l.next(), l.next()) {
                    (Some(x), None) => x,
                    _ => c,
                }
            }
        })
        .collect()
}

fn phone_named(ssid: &str) -> bool {
    let s = fold(ssid);
    PHONE_WORDS.iter().any(|w| s.contains(w))
        || s.match_indices("gm ").any(|(i, _)| s[i + 3..].chars().next().is_some_and(|c| c.is_numeric()))
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Telefonun USB ile internet paylaşırken bilgisayarda görünen bağdaştırıcı açıklamaları.
/// Genel "USB Ethernet" (ör. Realtek USB GbE dönüştürücü) BİLEREK yok: o kablolu ağdır.
fn usb_tether(desc: &str) -> bool {
    let d = fold(desc);
    if ["remote ndis", "usbncm", "usb ncm", "apple mobile device ethernet"].iter().any(|w| d.contains(w)) {
        return true;
    }
    d.match_indices("rndis").any(|(i, w)| {
        !d[..i].chars().next_back().is_some_and(is_word) && !d[i + w.len()..].chars().next().is_some_and(is_word)
    })
}

fn in_net(ip: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = u32::MAX << (32 - prefix);
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

/// Bu ağ telefon hotspot'u mu? Öyleyse kısa bir gerekçe. Kullanıcının işaretlemesi
/// (`marked` / `unmarked` SSID listeleri) tahminden önce gelir.
pub fn hotspot_reason<S: AsRef<str>>(info: &NetInfo, marked: &[S], unmarked: &[S]) -> Option<&'static str> {
    let ssid = info.ssid.as_deref().unwrap_or("").trim();
    let has = |l: &[S]| !ssid.is_empty() && l.iter().any(|x| x.as_ref() == ssid);
    if has(unmarked) {
        return None;
    }
    if has(marked) {
        return Some("işaretli ağ");
    }
    if usb_tether(info.desc.as_deref().unwrap_or("")) {
        return Some("USB tethering");
    }
    if let Some(Ok(ip)) = info.gw.as_deref().map(str::parse::<Ipv4Addr>) {
        if in_net(ip, [172, 20, 10, 0], 28) {
            return Some("iPhone hotspot adresi");
        }
        if in_net(ip, [192, 168, 43, 0], 24) {
            return Some("Android hotspot adresi");
        }
        if in_net(ip, [192, 168, 42, 0], 24) {
            return Some("Android USB tethering adresi");
        }
    }
    if !ssid.is_empty() && phone_named(ssid) {
        return Some("telefon adlı Wi-Fi");
    }
    None
}

/// Sistemin varsayılan hop limitleri (okunamayan `None`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HopLimits {
    pub ipv4: Option<u32>,
    pub ipv6: Option<u32>,
}

/// Sistem TTL'i hedefte mi? IPv4 okunamadıysa `None` (bilinmiyor); IPv6 yoksa IPv4'e bakılır.
pub fn ttl_state(hops: HopLimits, ttl: u32) -> Option<bool> {
    let v4 = hops.ipv4?;
    Some(v4 == ttl && hops.ipv6.map_or(true, |v6| v6 == ttl))
}

/// Doğruyken bozulduysa `true`. İlk okuma ya da okunamayan ölçüm alarm üretmez.
pub fn ttl_drifted(prev: Option<bool>, now: Option<bool>) -> bool {
    prev == Some(true) && now == Some(false)
}

/// 1536 → "2 KB", 3 GiB → "3.0 GB" (B ve KB tam sayı, MB ve GB bir ondalık).
pub fn fmt_bytes(n: f64) -> String {
    let mut n = n;
    for unit in ["B", "KB", "MB", "GB"] {
        if n < 1024.0 || unit == "GB" {
            return if unit == "B" || unit == "KB" { format!("{n:.0} {unit}") } else { format!("{n:.1} {unit}") };
        }
        n /= 1024.0;
    }
    unreachable!()
}

/// Bağdaştırıcı sayaçlarından aradaki farkı hesaplar. Bağdaştırıcı değişirse ya da sayaç
/// sıfırlanırsa o ölçüm atlanır.
#[derive(Debug, Clone, Default)]
pub struct Counter {
    last: Option<(String, i64, i64)>,
    pub rx: i64,
    pub tx: i64,
}

impl Counter {
    /// Yeni ölçüm ekler, bu aralıkta geçen toplam baytı döner.
    pub fn update(&mut self, info: &NetInfo) -> i64 {
        let (Some(iface), Some(rx), Some(tx)) = (&info.iface, info.rx, info.tx) else {
            self.last = None;
            return 0;
        };
        let mut delta = 0;
        if let Some((li, lrx, ltx)) = &self.last {
            if li == iface && rx >= *lrx && tx >= *ltx {
                let (drx, dtx) = (rx - lrx, tx - ltx);
                self.rx += drx;
                self.tx += dtx;
                delta = drx + dtx;
            }
        }
        self.last = Some((iface.clone(), rx, tx));
        delta
    }
}
