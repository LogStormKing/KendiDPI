//! Öğrenme: giden HTTPS bağlantılarının alan adlarını (SNI) dinler, hiçbir paketi değiştirmez.

use crate::engine::{LEARN_FILTER, PRIO_LEARN};
use crate::system;
use crate::windivert::{WinDivert, WinDivertDll, FLAG_SNIFF, LAYER_NETWORK, MAX_PACKET};
use kendidpi_core::domains::{base_domain, covered, group_seen};
use kendidpi_core::{packet::parse_tcp, tls::parse_client_hello};
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

/// Neredeyse her uygulamanın bağlandığı genel servisler: listeye eklemek gerekmez.
const GENEL: &[&str] = &[
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "doubleclick.net",
    "googlesyndication.com", "google-analytics.com", "microsoft.com", "windows.com", "windowsupdate.com", "live.com",
    "msn.com", "bing.com", "office.com", "office.net", "skype.com", "azure.com", "azureedge.net", "msedge.net",
    "cloudflare.com", "cloudflare-dns.com", "akamaihd.net", "akamaized.net", "akamai.net", "amazonaws.com",
    "cloudfront.net", "fastly.net", "mozilla.com", "mozilla.net", "mozilla.org", "firefox.com", "apple.com",
    "icloud.com", "digicert.com", "sentry.io", "nvidia.com", "github.com", "githubusercontent.com",
];

/// Görülen bir kök alan adı.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grup {
    pub kok: String,
    pub sayi: u64,
    pub ornekler: Vec<String>,
    /// Google / Microsoft gibi genel servis
    pub genel: bool,
}

/// Görülenleri gruplar: (yeni gruplar, zaten listede olan kökler).
pub fn grupla(gorulen: &[(String, u64)], liste: &[String]) -> (Vec<Grup>, Vec<String>) {
    // Listedeki bir alt adın trafiği, kök adı "yeni" diye önermesin
    let acikta: Vec<_> = gorulen.iter().filter(|(h, _)| !covered(h, liste)).cloned().collect();
    let yeni = group_seen(&acikta)
        .into_iter()
        .filter(|(kok, _, _)| !covered(kok, liste))
        .map(|(kok, sayi, ornekler)| Grup { genel: GENEL.contains(&kok.as_str()), kok, sayi, ornekler })
        .collect();
    let zaten: BTreeSet<String> = gorulen.iter().filter(|(h, _)| covered(h, liste)).map(|(h, _)| base_domain(h)).collect();
    (yeni, zaten.into_iter().collect())
}

/// Çalışan dinleyici; bırakılınca durur.
pub struct Ogrenici {
    wd: Arc<WinDivert>,
    th: Option<JoinHandle<()>>,
    gorulen: Arc<Mutex<HashMap<String, u64>>>,
}

impl Ogrenici {
    pub fn baslat(dll_klasoru: &Path) -> io::Result<Self> {
        if !system::is_admin() {
            return Err(io::Error::other("Öğrenme modu yönetici izni ister. KendiDPI'yi yönetici olarak aç."));
        }
        let dll = Arc::new(WinDivertDll::load_from_dir(dll_klasoru)?);
        let wd = Arc::new(WinDivert::open_with_dll(dll, LEARN_FILTER, LAYER_NETWORK, PRIO_LEARN, FLAG_SNIFF)?);
        let gorulen = Arc::new(Mutex::new(HashMap::new()));
        let (w, g) = (Arc::clone(&wd), Arc::clone(&gorulen));
        let th = thread::Builder::new().name("ogren".into()).spawn(move || {
            let mut buf = vec![0u8; MAX_PACKET];
            while let Ok((n, _)) = w.recv(&mut buf) {
                if n == 0 {
                    break;
                }
                let Some(t) = parse_tcp(&buf[..n]) else { continue };
                if let Some(sni) = parse_client_hello(t.payload(&buf[..n])).sni {
                    let ad = sni.to_lowercase().trim_end_matches('.').to_string();
                    *g.lock().unwrap_or_else(|e| e.into_inner()).entry(ad).or_insert(0) += 1;
                }
            }
        })?;
        Ok(Self { wd, th: Some(th), gorulen })
    }

    pub fn gorulenler(&self) -> Vec<(String, u64)> {
        let g = self.gorulen.lock().unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<_> = g.iter().map(|(k, n)| (k.clone(), *n)).collect();
        v.sort();
        v
    }
}

impl Drop for Ogrenici {
    fn drop(&mut self) {
        let _ = self.wd.shutdown();
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gruplama() {
        let g = |h: &str, n| (h.to_string(), n);
        let (yeni, zaten) = grupla(
            &[g("cdn.ornek.com", 3), g("api.ornek.com", 1), g("fonts.googleapis.com", 9), g("cdn.discord.com", 2)],
            &["discord.com".to_string()],
        );
        assert_eq!(zaten, ["discord.com"]);
        let o = yeni.iter().find(|x| x.kok == "ornek.com").unwrap();
        assert!(o.sayi == 4 && !o.genel && o.ornekler.len() == 2);
        assert!(yeni.iter().any(|x| x.kok == "googleapis.com" && x.genel));
        let (yeni, zaten) = grupla(&[g("cdn.ornek.com", 3)], &["cdn.ornek.com".to_string()]);
        assert!(yeni.is_empty() && zaten == ["ornek.com"], "listedeki alt ad yeni sayılmaz");
    }
}
