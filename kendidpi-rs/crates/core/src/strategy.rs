//! Site başına bölme stratejisi (Python: `siteler.StrategyStore`): site testi bulur,
//! DPI motoru kullanır.
//!
//! stratejiler.json: `{"alan.com": {"disorder": true, "split": "2,sni"}}`. Yazılan biçim
//! Python'un `json.dump(indent=1, sort_keys=True, ensure_ascii=False)` çıktısıyla aynıdır.

use serde_json::{Map, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Bir stratejinin adı ve ayarı.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strategy {
    pub name: &'static str,
    /// Bölme noktaları (`--split` biçiminde)
    pub split: &'static str,
    /// Parçaları ters sırayla gönder
    pub disorder: bool,
}

/// Denenecek stratejiler; ilki varsayılandır.
pub const STRATEGIES: [Strategy; 4] = [
    Strategy { name: "1,midsni", split: "1,midsni", disorder: false },
    Strategy { name: "1,midsni ters", split: "1,midsni", disorder: true },
    Strategy { name: "2,sni ters", split: "2,sni", disorder: true },
    Strategy { name: "1,sni,midsni ters", split: "1,sni,midsni", disorder: true },
];

/// Dosya değişince (en fazla 2 sn'de bir) yeniden okunan strateji deposu.
pub struct StrategyStore {
    path: PathBuf,
    data: Map<String, Value>,
    mtime: Option<SystemTime>,
    next_check: Instant,
}

const RECHECK: Duration = Duration::from_secs(2);

impl StrategyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let mut s = StrategyStore {
            path: path.into(),
            data: Map::new(),
            mtime: None,
            next_check: Instant::now() + RECHECK,
        };
        s.reload(true);
        s
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn reload(&mut self, force: bool) {
        let Ok(m) = std::fs::metadata(&self.path).and_then(|m| m.modified()) else {
            self.data.clear();
            self.mtime = None;
            return;
        };
        if !force && Some(m) == self.mtime {
            return;
        }
        self.data = std::fs::read(&self.path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| match v {
                Value::Object(o) => Some(o),
                _ => None,
            })
            .map(|o| {
                o.into_iter()
                    .filter(|(_, v)| v.get("split").is_some_and(Value::is_string))
                    .map(|(k, v)| (k.to_lowercase(), v))
                    .collect()
            })
            .unwrap_or_default();
        self.mtime = Some(m);
    }

    /// `host` için kayıtlı strateji `(split, disorder)`; en uzun eşleşen alan adı kazanır.
    pub fn lookup(&mut self, host: &str) -> Option<(String, bool)> {
        let now = Instant::now();
        if now >= self.next_check {
            self.next_check = now + RECHECK;
            self.reload(false);
        }
        let host = host.to_lowercase();
        let host = host.trim_end_matches('.');
        let best = self
            .data
            .keys()
            .filter(|d| crate::tls::domain_matches(host, &[d.as_str()]))
            .max_by_key(|d| d.len())?;
        let v = &self.data[best];
        let disorder = match v.get("disorder") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_f64() != Some(0.0),
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Object(o)) => !o.is_empty(),
        };
        Some((v["split"].as_str()?.to_string(), disorder))
    }

    /// Kaydı yazar; `split = None` kaydı siler.
    pub fn set(&mut self, domain: &str, split: Option<&str>, disorder: bool) -> io::Result<()> {
        self.reload(false);
        let mut data = self.data.clone();
        let key = domain.to_lowercase();
        match split {
            None => {
                data.remove(&key);
            }
            Some(s) => {
                let mut e = Map::new();
                e.insert("disorder".into(), Value::Bool(disorder));
                e.insert("split".into(), Value::String(s.into()));
                data.insert(key, Value::Object(e));
            }
        }
        let mut buf = Vec::new();
        let fmt = serde_json::ser::PrettyFormatter::with_indent(b" ");
        let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
        serde::Serialize::serialize(&Value::Object(data), &mut ser).map_err(io::Error::other)?;
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".tmp");
        std::fs::write(&tmp, &buf)?;
        std::fs::rename(&tmp, &self.path)?;
        self.reload(true);
        Ok(())
    }
}

/// Site testi sonucu: `(kod, kısa açıklama)` (Python: `site_testi.verdict`).
/// Kodlar: `noaddr`, `ip`, `open`, `fixed`, `dpi_off`, `vpn`.
pub fn verdict(
    has_address: bool,
    dns_blocked: bool,
    tcp_ok: Option<bool>,
    plain_ok: Option<bool>,
    engine_running: bool,
    strategy: Option<&str>,
) -> (&'static str, String) {
    let dns = if dns_blocked { " DNS de engelli (KendiDPI çözüyor)." } else { "" };
    if !has_address {
        return ("noaddr", "Adresi yok (sadece alt alan adları kullanılıyor olabilir), test edilemedi.".into());
    }
    if tcp_ok == Some(false) {
        return ("ip", format!("IP engeli: sunucuya hiç bağlanılamıyor. VPN gerekir.{dns}"));
    }
    if plain_ok == Some(true) {
        return ("open", format!("Engel yok, bölmeden açılıyor.{dns}"));
    }
    if let Some(s) = strategy.filter(|s| !s.is_empty()) {
        return ("fixed", format!("DPI engeli, aşıldı ({s}).{dns}"));
    }
    if !engine_running {
        return ("dpi_off", format!("DPI engeli var. Başlat'a basıp tekrar test et.{dns}"));
    }
    ("vpn", format!("Hiçbir bölme yöntemi açamadı (IP / UDP engeli). VPN gerekir.{dns}"))
}
