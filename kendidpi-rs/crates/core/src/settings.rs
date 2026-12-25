//! ayarlar.json. Biçim aynı: Python sürümü bu dosyayı okuyabilir,
//! bu da Python'un yazdığını.
//!
//! Python'dan bilinçli fark: bilinmeyen anahtarlar silinmez, olduğu gibi geri yazılır. Böylece
//! yeni bir sürümün eklediği ayar, eski sürüme dönüp gelince kaybolmaz.

use serde_json::{json, Map, Value};
use std::io;
use std::path::{Path, PathBuf};

/// Hotspot veri kullanımının saklandığı gün sayısı.
pub const KEEP_DAYS: usize = 31;

/// Varsayılan ayarlar (anahtar, değer), Python'daki `DEFAULTS` sırasıyla.
pub fn defaults() -> Vec<(&'static str, Value)> {
    vec![
        ("tray_on_close", json!(true)),       // kapatınca tepsiye küçül
        ("start_on_open", json!(true)),       // açılınca hemen başlat
        ("auto_start_hotspot", json!(true)),  // hotspot'a bağlanınca kapalıysa başlat
        ("hotspot_ssids", json!([])),         // kullanıcının "hotspot" dediği ağlar
        ("not_hotspot_ssids", json!([])),     // "hotspot değil" dediği ağlar
        ("usage", json!({})),                 // {"2026-12-04": bayt} hotspot'ta geçen veri
        ("tray_hint_shown", json!(false)),
        ("update_check", json!(true)),        // yeni sürümü kendiliğinden denetle
        ("update_skip", json!("")),           // "bu sürümü atla" denen sürüm
        ("update_snooze", json!(0.0)),        // "sonra" denince bu zamana kadar sorma (unix sn)
        ("izleyici", json!(true)),            // bağlantı izleyici (ping kaydı, loglar/)
        // --- 2.0 ile gelenler
        ("dns", json!(true)),                 // UDP 53 sorgularını DoH ile çöz
        ("dns_yedek", json!(true)),           // DoH çalışmazsa düz DNS'e izin ver
        ("doh", json!("")),                   // DoH sunucuları (virgülle); boş = varsayılan
        ("dns_istisna", json!([])),           // DoH'a gönderilmeyecek alan adları
        ("quic", json!("liste")),             // liste | hepsi | kapali
        ("forward_ttl", json!(0)),            // WSL / sanal makine TTL'i; 0 = hedef TTL
        ("wsl_dpi", json!(false)),            // WSL / sanal makine bağlantılarını da böl
        ("split", json!("1,midsni")),
        ("disorder", json!(false)),
        ("all_domains", json!(false)),
        ("izleyici_hotspot", json!(true)),    // hotspot'tayken de ping at
        ("izleyici_mb", json!(100)),          // ping kayıtlarının toplam boyut sınırı
    ]
}

/// 1.3'ün bildiği ayar sayısı. Sonrakiler dosyaya yalnız varsayılandan farklıysa yazılır:
/// dosya sade kalır, ileride değişen bir varsayılan eski kurulumlara da ulaşır.
const ESKI_AYARLAR: usize = 11;

/// Python'daki `type(v) is type(DEFAULTS[k])`: bool ile sayı, tam sayı ile ondalık ayrı türdür.
fn same_type(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.is_f64() == y.is_f64(),
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

pub struct Settings {
    path: PathBuf,
    data: Map<String, Value>,
    /// Bilinmeyen anahtarlar (geri yazılır)
    extra: Map<String, Value>,
}

impl Settings {
    /// Dosyayı okur; yoksa, bozuksa ya da bir değerin türü yanlışsa varsayılan kullanılır.
    pub fn load(path: impl Into<PathBuf>) -> Settings {
        let path = path.into();
        let mut data: Map<String, Value> = defaults().into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let mut extra = Map::new();
        let raw = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        if let Some(Value::Object(raw)) = raw {
            for (k, v) in raw {
                match data.get(&k) {
                    Some(d) if same_type(&v, d) => {
                        data.insert(k, v);
                    }
                    Some(_) => {}
                    None => {
                        extra.insert(k, v);
                    }
                }
            }
        }
        Settings { path, data, extra }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get(&self, k: &str) -> &Value {
        self.data.get(k).unwrap_or(&Value::Null)
    }

    pub fn bool(&self, k: &str) -> bool {
        self.get(k).as_bool().unwrap_or(false)
    }

    pub fn str(&self, k: &str) -> &str {
        self.get(k).as_str().unwrap_or("")
    }

    pub fn int(&self, k: &str) -> i64 {
        self.get(k).as_i64().unwrap_or(0)
    }

    pub fn strings(&self, k: &str) -> Vec<String> {
        self.get(k).as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
    }

    /// Değeri değiştirir (kaydetmez).
    pub fn set(&mut self, k: &str, v: Value) {
        self.data.insert(k.to_string(), v);
    }

    /// Python gibi `indent=1` ile, önce bilinen anahtarlar (varsayılan sırasıyla), sonra
    /// bilinmeyenler. Geçici dosyaya yazıp yerine taşır.
    pub fn save(&self) -> io::Result<()> {
        let mut out = String::from("{");
        let mut first = true;
        let known = defaults()
            .into_iter()
            .enumerate()
            .filter(|(i, (k, d))| *i < ESKI_AYARLAR || self.data[*k] != *d)
            .map(|(_, (k, _))| (k.to_string(), &self.data[k]));
        for (k, v) in known.chain(self.extra.iter().map(|(k, v)| (k.clone(), v))) {
            out.push_str(if first { "\n " } else { ",\n " });
            first = false;
            out.push_str(&serde_json::to_string(&k).map_err(io::Error::other)?);
            out.push_str(": ");
            out.push_str(&indent(v, 1)?);
        }
        out.push_str("\n}");
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".tmp");
        std::fs::write(&tmp, out)?;
        std::fs::rename(&tmp, &self.path)
    }

    /// `day` gününün hotspot veri kullanımına ekler; en yeni [`KEEP_DAYS`] gün tutulur.
    pub fn add_usage(&mut self, nbytes: i64, day: &str) {
        if nbytes <= 0 {
            return;
        }
        let Some(Value::Object(u)) = self.data.get_mut("usage") else { return };
        let old = u.get(day).and_then(Value::as_i64).unwrap_or(0);
        u.insert(day.to_string(), json!(old + nbytes));
        let mut keys: Vec<String> = u.keys().cloned().collect();
        keys.sort();
        let drop = keys.len().saturating_sub(KEEP_DAYS);
        for k in &keys[..drop] {
            u.remove(k);
        }
    }

    pub fn usage_on(&self, day: &str) -> i64 {
        self.get("usage").get(day).and_then(Value::as_i64).unwrap_or(0)
    }

    /// Ağı hotspot / değil olarak işaretler (diğer listeden çıkarır) ve kaydeder.
    pub fn mark_ssid(&mut self, ssid: &str, hotspot: bool) -> io::Result<()> {
        let (add, rem) = if hotspot { ("hotspot_ssids", "not_hotspot_ssids") } else { ("not_hotspot_ssids", "hotspot_ssids") };
        if let Some(Value::Array(a)) = self.data.get_mut(add) {
            if !a.iter().any(|x| x == ssid) {
                a.push(json!(ssid));
            }
        }
        if let Some(Value::Array(a)) = self.data.get_mut(rem) {
            if let Some(i) = a.iter().position(|x| x == ssid) {
                a.remove(i);
            }
        }
        self.save()
    }

    pub fn unmark_ssid(&mut self, ssid: &str) -> io::Result<()> {
        for k in ["hotspot_ssids", "not_hotspot_ssids"] {
            if let Some(Value::Array(a)) = self.data.get_mut(k) {
                if let Some(i) = a.iter().position(|x| x == ssid) {
                    a.remove(i);
                }
            }
        }
        self.save()
    }
}

/// Python `json.dumps(v, indent=1, ensure_ascii=False)` biçimi (iç içe değerler için).
fn indent(v: &Value, level: usize) -> io::Result<String> {
    let pad = " ".repeat(level);
    Ok(match v {
        Value::Array(a) if !a.is_empty() => {
            let items: io::Result<Vec<String>> = a.iter().map(|x| Ok(format!("{pad} {}", indent(x, level + 1)?))).collect();
            format!("[\n{}\n{pad}]", items?.join(",\n"))
        }
        Value::Object(o) if !o.is_empty() => {
            let items: io::Result<Vec<String>> = o
                .iter()
                .map(|(k, x)| Ok(format!("{pad} {}: {}", serde_json::to_string(k).map_err(io::Error::other)?, indent(x, level + 1)?)))
                .collect();
            format!("{{\n{}\n{pad}}}", items?.join(",\n"))
        }
        other => serde_json::to_string(other).map_err(io::Error::other)?,
    })
}
