//! DPI atlatma: TLS ClientHello'yu hedefe PARÇA PARÇA yazmak (byedpi tarzı).
//!
//! Neden proxy içinde? WinDivert/nfqueue/root gerekmez, her platformda çalışır.
//!
//! Tek strateji her yerde çalışmaz → yedekli liste + host başına öğrenme:
//!   1. `SniSplit`      : SNI'nin ortasından iki TCP parçasına böl (çoğu DPI için yeterli)
//!   2. `FixedSplit(1)` : ilk 1 bayttan sonra böl
//!   3. `TlsRecordSplit`: ClientHello'yu iki AYRI TLS kaydına böl + ayrı segmentler (daha agresif)
//!   4. `None`          : hiç bölme (bazı sunucular/ara kutular bölünmüş paketi sevmez)
//! Başarısızlık `relay.rs`'de tespit edilir (ClientHello'ya cevap gelmezse). Başarılı strateji
//! dosyaya yazılır (eski KendiDPI'daki stratejiler.json fikri), uygulama yeniden açılınca hatırlanır.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    None,
    FixedSplit(usize),
    SniSplit,
    TlsRecordSplit,
}

/// Denenme sırası (yedekler).
pub const FALLBACK_ORDER: &[Strategy] = &[
    Strategy::SniSplit,
    Strategy::FixedSplit(1),
    Strategy::TlsRecordSplit,
    Strategy::None,
];

pub struct Splitter {
    enabled: bool,
    file: Option<PathBuf>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// host → FALLBACK_ORDER indeksi. Listede olmayan host = 0.
    learned: HashMap<String, usize>,
    dirty: bool,
}

impl Splitter {
    pub fn new(enabled: bool, file: Option<PathBuf>) -> Self {
        let learned = file.as_ref().map(|f| load(f)).unwrap_or_default();
        Self {
            enabled,
            file,
            state: Mutex::new(State {
                learned,
                dirty: false,
            }),
        }
    }

    pub fn should_split(&self, data: &[u8]) -> bool {
        self.enabled && is_client_hello(data)
    }

    pub fn strategy_for(&self, host: &str) -> Strategy {
        let idx = self
            .state
            .lock()
            .unwrap()
            .learned
            .get(host)
            .copied()
            .unwrap_or(0);
        FALLBACK_ORDER[idx % FALLBACK_ORDER.len()]
    }

    /// Bu strateji bu host'ta başarısız oldu → bir sonrakine geç (sonuncudan sonra başa döner).
    pub fn report_failure(&self, host: &str) {
        let mut st = self.state.lock().unwrap();
        let e = st.learned.entry(host.to_string()).or_insert(0);
        *e = (*e + 1) % FALLBACK_ORDER.len();
        st.dirty = true;
    }

    /// Çalıştı → öğrenilen bir şey varsa diske yaz. (Başarısızlıkta değil başarıda yazıyoruz:
    /// böylece dosyada sadece DOĞRULANMIŞ stratejiler olur ve yazma sayısı az kalır.)
    pub fn report_success(&self, host: &str) {
        let mut st = self.state.lock().unwrap();
        if !st.dirty {
            return;
        }
        st.dirty = false;
        if let Some(f) = &self.file {
            let body: String = st
                .learned
                .iter()
                .filter(|(_, &i)| i != 0)
                .map(|(h, i)| format!("{h} {i}\n"))
                .collect();
            if let Err(e) = std::fs::write(f, body) {
                tracing::warn!("strateji dosyası yazılamadı: {e}");
            }
        }
        tracing::debug!(
            "{host}: strateji {:?} çalıştı",
            self.strategy_for_locked(&st, host)
        );
    }

    fn strategy_for_locked(&self, st: &State, host: &str) -> Strategy {
        FALLBACK_ORDER[st.learned.get(host).copied().unwrap_or(0) % FALLBACK_ORDER.len()]
    }

    pub async fn write_first(
        &self,
        out: &mut TcpStream,
        data: &[u8],
        host: &str,
    ) -> std::io::Result<()> {
        if !self.should_split(data) {
            return out.write_all(data).await;
        }
        let pieces = plan(self.strategy_for(host), data);
        let last = pieces.len() - 1;
        for (i, piece) in pieces.iter().enumerate() {
            out.write_all(piece).await?;
            if i != last {
                // nodelay açık; kısa bekleme parçaların ayrı TCP segmenti olarak gitmesini sağlar.
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        Ok(())
    }
}

fn load(f: &PathBuf) -> HashMap<String, usize> {
    std::fs::read_to_string(f)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (h, i) = l.split_once(' ')?;
            Some((h.to_string(), i.trim().parse().ok()?))
        })
        .collect()
}

/// TLS Handshake kaydı + ClientHello tipi mi?
pub fn is_client_hello(d: &[u8]) -> bool {
    d.len() > 5 && d[0] == 0x16 && d[1] == 0x03 && d[5] == 0x01
}

/// Veriyi stratejiye göre ayrı ayrı yazılacak parçalara ayırır (saf fonksiyon → test edilebilir).
/// Parçalar birleştirildiğinde sunucunun gördüğü TLS akışı geçerli kalır.
pub fn plan(strat: Strategy, data: &[u8]) -> Vec<Vec<u8>> {
    let tcp_split = |at: usize| {
        if at == 0 || at >= data.len() {
            vec![data.to_vec()]
        } else {
            vec![data[..at].to_vec(), data[at..].to_vec()]
        }
    };
    match strat {
        Strategy::None => vec![data.to_vec()],
        Strategy::FixedSplit(n) => tcp_split(n),
        Strategy::SniSplit => tcp_split(sni_mid(data).unwrap_or(1)),
        Strategy::TlsRecordSplit => {
            // Kaydın gövdesini SNI ortasından (yoksa 1. bayttan) iki kayda böl.
            let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
            if data.len() < 5 + rec_len || rec_len < 2 {
                return tcp_split(1);
            }
            let k = sni_mid(data)
                .map(|m| m - 5)
                .filter(|&k| k > 0 && k < rec_len)
                .unwrap_or(1);
            let body = &data[5..5 + rec_len];
            let rec = |b: &[u8]| {
                let mut v = vec![0x16, data[1], data[2]];
                v.extend_from_slice(&(b.len() as u16).to_be_bytes());
                v.extend_from_slice(b);
                v
            };
            let mut second = rec(&body[k..]);
            second.extend_from_slice(&data[5 + rec_len..]); // kayıttan sonra gelen veri varsa
            vec![rec(&body[..k]), second]
        }
    }
}

fn sni_mid(data: &[u8]) -> Option<usize> {
    find_sni(data).map(|(off, len)| off + len / 2)
}

/// ClientHello içinde SNI host adının (offset, uzunluk) değeri. Bulamazsa None.
pub fn find_sni(d: &[u8]) -> Option<(usize, usize)> {
    // record(5) + hs type(1) + len(3) + version(2) + random(32)
    let mut p = 5 + 4 + 2 + 32;
    let sid = *d.get(p)? as usize;
    p += 1 + sid;
    let cs = u16::from_be_bytes([*d.get(p)?, *d.get(p + 1)?]) as usize;
    p += 2 + cs;
    let cm = *d.get(p)? as usize;
    p += 1 + cm;
    let ext_total = u16::from_be_bytes([*d.get(p)?, *d.get(p + 1)?]) as usize;
    p += 2;
    let end = (p + ext_total).min(d.len());
    while p + 4 <= end {
        let typ = u16::from_be_bytes([d[p], d[p + 1]]);
        let len = u16::from_be_bytes([d[p + 2], d[p + 3]]) as usize;
        p += 4;
        if typ == 0x0000 {
            // server_name: list_len(2) type(1) name_len(2) name
            let name_len = u16::from_be_bytes([*d.get(p + 3)?, *d.get(p + 4)?]) as usize;
            if p + 5 + name_len > d.len() {
                return None;
            }
            return Some((p + 5, name_len));
        }
        p += len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal ama geçerli yapıda bir ClientHello (SNI = "example.com").
    fn hello() -> Vec<u8> {
        let name = b"example.com";
        let mut sni = vec![0x00, 0x00]; // ext type
        let list_len = 3 + name.len();
        sni.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
        sni.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);

        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session id
        hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        hs.extend_from_slice(&[0x01, 0x00]); // compression
        hs.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        hs.extend_from_slice(&sni);

        let mut msg = vec![0x01];
        msg.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&hs);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        rec.extend_from_slice(&msg);
        rec
    }

    #[test]
    fn finds_sni() {
        let h = hello();
        assert!(is_client_hello(&h));
        let (off, len) = find_sni(&h).unwrap();
        assert_eq!(&h[off..off + len], b"example.com");
    }

    #[test]
    fn tcp_splits_rejoin() {
        let h = hello();
        for s in [Strategy::SniSplit, Strategy::FixedSplit(1), Strategy::None] {
            assert_eq!(plan(s, &h).concat(), h, "{s:?}");
        }
        assert_eq!(plan(Strategy::SniSplit, &h).len(), 2);
    }

    #[test]
    fn record_split_is_valid_tls() {
        let h = hello();
        let parts = plan(Strategy::TlsRecordSplit, &h);
        assert_eq!(parts.len(), 2);
        // İki kaydın gövdeleri birleşince orijinal gövdeyi vermeli.
        let mut body = Vec::new();
        for p in &parts {
            assert_eq!(p[0], 0x16);
            let l = u16::from_be_bytes([p[3], p[4]]) as usize;
            assert_eq!(p.len(), 5 + l);
            body.extend_from_slice(&p[5..]);
        }
        assert_eq!(body, h[5..]);
        // SNI iki kayda bölünmüş olmalı → ilk kayıtta tam "example.com" yok.
        assert!(!parts[0].windows(11).any(|w| w == b"example.com"));
    }

    #[test]
    fn fallback_cycles_and_persists() {
        let dir = std::env::temp_dir().join(format!("kendi-split-{}", std::process::id()));
        let s = Splitter::new(true, Some(dir.clone()));
        assert_eq!(s.strategy_for("x"), Strategy::SniSplit);
        s.report_failure("x");
        assert_eq!(s.strategy_for("x"), Strategy::FixedSplit(1));
        s.report_success("x");
        let s2 = Splitter::new(true, Some(dir.clone()));
        assert_eq!(s2.strategy_for("x"), Strategy::FixedSplit(1));
        for _ in 0..3 {
            s2.report_failure("x");
        }
        assert_eq!(s2.strategy_for("x"), Strategy::SniSplit); // başa döndü
        let _ = std::fs::remove_file(dir);
    }
}
