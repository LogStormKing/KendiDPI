//! DNS-over-HTTPS (RFC 8484) istemcisi.
//!
//! Sunucular son başarılı olandan başlayarak sırayla denenir (yapışkan tercih), taze bağlantıda
//! başarısız olan sunucudan hemen sonrakine geçilir, eski keep-alive bağlantısı koptuysa aynı
//! sunucu taze bağlantıyla bir kez daha denenir. Yanıtlar `kendidpi_core::dns` ile önbelleklenir.
//!
//! Python'dan bilinçli farklar:
//! - Önbellek süresi `time.time()` (duvar saati) yerine monotonik `Instant` ile tutulur; saat
//!   geri alınsa bile kayıtlar bozulmaz. Bitiş zamanı ağ yanıtı döndükten sonra hesaplanır
//!   (böylece 5 sn'lik failover sonrası kısa TTL'li yanıt anında süresi dolmuş sayılmaz).
//! - Boş sunucu listesinde ya da 12 bayttan kısa sorguda Python'daki gibi `ZeroDivisionError` /
//!   `None` anahtarıyla önbellek kirlenmesi olmaz; doğrudan `InvalidInput` hatası döner.
//! - HTTP katmanı Python'daki `threading.local()` + `http.client` yerine `ureq 2` (`native-tls`
//!   / Windows Schannel) paylaşımlı keep-alive havuzunu kullanır (`max_idle_connections_per_host = 8`).

use kendidpi_core::dns::{dns_min_ttl, dns_question_key};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Python `--doh` varsayılan sunucu listesi: önce Cloudflare, olmazsa Google.
pub const VARSAYILAN_SUNUCULAR: [&str; 4] = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"];

/// Tek sunucu için bağlantı ve istek zaman aşımı.
pub const VARSAYILAN_ZAMAN_ASIMI: Duration = Duration::from_secs(3);

/// Bir sorgunun tüm sunuculara toplam harcayabileceği süre. Python sürümü 4 sunucu x 5 sn
/// bekliyordu; uygulamalar o süre dolmadan vazgeçiyordu.
pub const TOPLAM_SURE: Duration = Duration::from_secs(6);

/// Hiçbir sunucu yanıt vermediyse yeni denemeye kadar geçen süre.
pub const ARIZA_BEKLEME: Duration = Duration::from_secs(10);

/// Cevap kaydı yoksa veya okunamazsa kullanılan varsayılan TTL (sn) (`packetlib.dns_min_ttl`).
pub const VARSAYILAN_TTL: u32 = 60;

/// Önbellekte tutulacak en uzun TTL (sn) (Python: `min(pl.dns_min_ttl(resp), 600)`).
pub const MAKS_TTL: u32 = 600;

/// Önbellek bu boyutu aştığında temizlenir.
pub const ONBELLEK_SINIRI: usize = 5000;

const DOH_MIME: &str = "application/dns-message";
const MAKS_DNS_YANIT: u64 = 65_536;

// ============================================================================ taşıyıcı trait'i

/// DoH isteğinde taşıyıcının döndürdüğü hata.
#[derive(Debug)]
pub struct TasiyiciHata {
    pub hata: io::Error,
    /// Hata taze (yeni açılmış) bağlantıda mı oldu?
    ///
    /// - `true`: sunucu yanıt vermiyor kabul edilir; aynı sunucu tekrar denenmeden sonrakine geçilir.
    /// - `false`: eski (keep-alive) bağlantı kopmuş olabilir; çözücü aynı sunucuyu 1 kez daha dener.
    pub taze: bool,
}

impl TasiyiciHata {
    pub fn taze(hata: io::Error) -> Self {
        Self { hata, taze: true }
    }

    pub fn eski(hata: io::Error) -> Self {
        Self { hata, taze: false }
    }
}

/// Ağa çıkan HTTP/TLS taşıyıcısı.
///
/// Karar mantığı (`DohResolver`: sunucu sırası, yapışkan tercih, yeniden deneme ve önbellek)
/// bu trait arkasındadır; birim testlerinde sahte taşıyıcı verilebilir.
pub trait Tasiyici: Send + Sync {
    /// `sunucu`ya (`"1.1.1.1"`, `"dns.google"` vb.) `application/dns-message` POST isteği atar
    /// ve ham DNS yanıtını döner.
    fn gonder(&self, sunucu: &str, sorgu: &[u8]) -> Result<Vec<u8>, TasiyiciHata>;
}

// ============================================================================ ureq 2 + native-tls

/// `ureq 2` + `native-tls` (Windows'ta Schannel / sistem sertifika deposu) kullanan keep-alive
/// DoH taşıyıcısı.
pub struct UreqTasiyici {
    agent: ureq::Agent,
    /// En az bir kez başarılı keep-alive bağlantısı kurulmuş sunucular.
    /// `ureq 2` POST isteklerini kopuk havuz soketinde kendiliğinden yinelemediği için
    /// ilk hatada `taze: false` döndürüp `DohResolver`'ın taze bağlantıyla 1 kez daha
    /// denemesini sağlar.
    havuzda: Mutex<HashSet<String>>,
}

impl UreqTasiyici {
    /// Varsayılan zaman aşımı ile yeni taşıyıcı oluşturur.
    pub fn varsayilan() -> io::Result<Self> {
        Self::yeni(VARSAYILAN_ZAMAN_ASIMI)
    }

    /// Verilen zaman aşımı ile yeni taşıyıcı oluşturur.
    pub fn yeni(zaman_asimi: Duration) -> io::Result<Self> {
        let tls = Arc::new(native_tls::TlsConnector::new().map_err(io::Error::other)?);
        let agent = ureq::AgentBuilder::new()
            .tls_connector(tls)
            .https_only(true)
            .redirects(0)
            .max_idle_connections_per_host(8)
            .timeout_connect(zaman_asimi)
            .timeout_read(zaman_asimi)
            .timeout_write(zaman_asimi)
            .timeout(zaman_asimi)
            .build();
        Ok(Self { agent, havuzda: Mutex::new(HashSet::new()) })
    }

    fn havuza_ekle(&self, sunucu: &str) {
        let mut h = self.havuzda.lock().unwrap_or_else(|e| e.into_inner());
        if !h.contains(sunucu) {
            h.insert(sunucu.to_string());
        }
    }

    fn havuzdan_cikar(&self, sunucu: &str) -> bool {
        let mut h = self.havuzda.lock().unwrap_or_else(|e| e.into_inner());
        h.remove(sunucu)
    }
}

fn doh_url(sunucu: &str) -> String {
    if sunucu.contains(':') && !sunucu.starts_with('[') {
        format!("https://[{sunucu}]/dns-query")
    } else {
        format!("https://{sunucu}/dns-query")
    }
}

impl Tasiyici for UreqTasiyici {
    fn gonder(&self, sunucu: &str, sorgu: &[u8]) -> Result<Vec<u8>, TasiyiciHata> {
        let url = doh_url(sunucu);
        let resp = match self
            .agent
            .post(&url)
            .set("Content-Type", DOH_MIME)
            .set("Accept", DOH_MIME)
            .send_bytes(sorgu)
        {
            Ok(r) => r,
            Err(ureq::Error::Status(kod, _)) => {
                let havuzdaydi = self.havuzdan_cikar(sunucu);
                return Err(TasiyiciHata {
                    hata: io::Error::other(format!("DoH HTTP {kod}")),
                    taze: !havuzdaydi,
                });
            }
            Err(ureq::Error::Transport(t)) => {
                let havuzdaydi = self.havuzdan_cikar(sunucu);
                let yeni_baglanti_hatasi = matches!(
                    t.kind(),
                    ureq::ErrorKind::ConnectionFailed
                        | ureq::ErrorKind::Dns
                        | ureq::ErrorKind::InvalidUrl
                        | ureq::ErrorKind::UnknownScheme
                        | ureq::ErrorKind::InsecureRequestHttpsOnly
                        | ureq::ErrorKind::ProxyConnect
                        | ureq::ErrorKind::ProxyUnauthorized
                        | ureq::ErrorKind::InvalidProxyUrl
                );
                return Err(TasiyiciHata {
                    hata: io::Error::other(t.to_string()),
                    taze: yeni_baglanti_hatasi || !havuzdaydi,
                });
            }
        };

        let status = resp.status();
        let mut data = Vec::with_capacity(512);
        if let Err(e) = resp.into_reader().take(MAKS_DNS_YANIT).read_to_end(&mut data) {
            let havuzdaydi = self.havuzdan_cikar(sunucu);
            return Err(TasiyiciHata { hata: e, taze: !havuzdaydi });
        }
        if status != 200 || data.len() < 12 {
            let havuzdaydi = self.havuzdan_cikar(sunucu);
            return Err(TasiyiciHata {
                hata: io::Error::new(io::ErrorKind::InvalidData, format!("DoH HTTP {status}")),
                taze: !havuzdaydi,
            });
        }
        self.havuza_ekle(sunucu);
        Ok(data)
    }
}

// ============================================================================ DohResolver

struct OnbellekKaydi {
    bitis: Instant,
    yanit: Vec<u8>,
}

struct Durum {
    /// Tüm sunucular yanıtsız kaldıysa bu ana kadar yeniden denenmez
    ariza: Option<Instant>,
    /// Arıza süresi doldu, bir sorgu deneme yapıyor (diğerleri beklemez)
    deneniyor: bool,
    tercih: usize,
    onbellek: HashMap<Vec<u8>, OnbellekKaydi>,
}

/// DNS mesajlarını DoH (RFC 8484) ile çözer; sunucular sırayla denenir, son başarılı
/// olandan başlanır. Önbellekli ve iş parçacığı güvenlidir (`Send + Sync`).
pub struct DohResolver<T: Tasiyici = UreqTasiyici> {
    servers: Vec<String>,
    tasiyici: T,
    durum: Mutex<Durum>,
}

impl DohResolver<UreqTasiyici> {
    /// Varsayılan sunucu listesi (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`) ve varsayılan zaman
    /// aşımıyla yeni çözücü oluşturur.
    pub fn varsayilan() -> io::Result<Self> {
        Self::yeni(VARSAYILAN_SUNUCULAR)
    }

    /// Verilen sunucu listesi ve varsayılan zaman aşımıyla yeni çözücü oluşturur.
    pub fn yeni<I, S>(sunucular: I) -> io::Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::zaman_asimi_ile(sunucular, VARSAYILAN_ZAMAN_ASIMI)
    }

    /// Verilen sunucu listesi ve özel zaman aşımıyla yeni çözücü oluşturur.
    pub fn zaman_asimi_ile<I, S>(sunucular: I, zaman_asimi: Duration) -> io::Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let tasiyici = UreqTasiyici::yeni(zaman_asimi)?;
        Ok(Self::tasiyici_ile(sunucular, tasiyici))
    }
}

impl<T: Tasiyici> DohResolver<T> {
    /// Verilen sunucu listesi ve özel taşıyıcıyla (ör. testlerde sahte taşıyıcı) çözücü oluşturur.
    pub fn tasiyici_ile<I, S>(sunucular: I, tasiyici: T) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let servers: Vec<String> = sunucular
            .into_iter()
            .map(|s| s.as_ref().trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            servers,
            tasiyici,
            durum: Mutex::new(Durum { ariza: None, deneniyor: false, tercih: 0, onbellek: HashMap::new() }),
        }
    }

    /// Yapılandırılmış sunucu listesi.
    pub fn servers(&self) -> &[String] {
        &self.servers
    }

    /// Şu an ilk denenecek (son başarılı) sunucu.
    pub fn preferred_server(&self) -> Option<&str> {
        if self.servers.is_empty() {
            return None;
        }
        let d = self.durum.lock().unwrap_or_else(|e| e.into_inner());
        Some(&self.servers[d.tercih % self.servers.len()])
    }

    /// Önbelleği temizler.
    pub fn clear_cache(&self) {
        let mut d = self.durum.lock().unwrap_or_else(|e| e.into_inner());
        d.onbellek.clear();
    }

    /// Önbellekteki kayıt sayısı.
    pub fn cache_len(&self) -> usize {
        let d = self.durum.lock().unwrap_or_else(|e| e.into_inner());
        d.onbellek.len()
    }

    /// DNS sorgusunu çözer; `(yanıt_baytları, önbellekten_mi)` döner.
    pub fn resolve(&self, query: &[u8]) -> io::Result<(Vec<u8>, bool)> {
        self.resolve_with_clock(query, Instant::now)
    }

    /// Belirli bir `Instant` anına göre çözer (önbellek süresini beklemeden test etmek için).
    pub fn resolve_at(&self, query: &[u8], simdi: Instant) -> io::Result<(Vec<u8>, bool)> {
        self.resolve_with_clock(query, || simdi)
    }

    fn resolve_with_clock(
        &self,
        query: &[u8],
        mut saat: impl FnMut() -> Instant,
    ) -> io::Result<(Vec<u8>, bool)> {
        let Some(anahtar) = dns_question_key(query) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS sorgusu 12 bayttan kısa",
            ));
        };
        if self.servers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DoH sunucu listesi boş",
            ));
        }

        let simdi = saat();
        let baslangic = {
            let mut d = self.durum.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(kayit) = d.onbellek.get(anahtar) {
                if kayit.bitis > simdi {
                    let mut yanit = kayit.yanit.clone();
                    yanit[0] = query[0];
                    yanit[1] = query[1];
                    return Ok((yanit, true));
                }
            }
            if let Some(bitis) = d.ariza {
                if simdi < bitis || d.deneniyor {
                    return Err(io::Error::other("DoH sunucularına ulaşılamıyor"));
                }
                d.deneniyor = true;
            }
            d.tercih % self.servers.len()
        };
        let sonuc = self.sunuculari_dene(query, anahtar, baslangic, simdi, &mut saat);
        let mut d = self.durum.lock().unwrap_or_else(|e| e.into_inner());
        d.deneniyor = false;
        d.ariza = if sonuc.is_ok() { None } else { Some(saat() + ARIZA_BEKLEME) };
        sonuc.map(|y| (y, false))
    }

    fn sunuculari_dene(
        &self,
        query: &[u8],
        anahtar: &[u8],
        baslangic: usize,
        ilk: Instant,
        saat: &mut impl FnMut() -> Instant,
    ) -> io::Result<Vec<u8>> {
        let mut son_hata: Option<io::Error> = None;
        let n = self.servers.len();
        for adim in 0..n {
            if adim > 0 && saat().duration_since(ilk) >= TOPLAM_SURE {
                break;
            }
            let idx = (baslangic + adim) % n;
            let sunucu = &self.servers[idx];
            for _ in 0..2 {
                match self.tasiyici.gonder(sunucu, query) {
                    Ok(mut data) => {
                        if data.len() < 12 {
                            son_hata = Some(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "DoH yanıtı 12 bayttan kısa",
                            ));
                            break;
                        }
                        // ID'yi orijinal sorguyla eşle
                        data[0] = query[0];
                        data[1] = query[1];
                        let ttl = dns_min_ttl(&data, VARSAYILAN_TTL).min(MAKS_TTL);
                        let yazma_zamani = saat();
                        let mut d = self.durum.lock().unwrap_or_else(|e| e.into_inner());
                        if d.onbellek.len() > ONBELLEK_SINIRI {
                            d.onbellek.clear();
                        }
                        d.onbellek.insert(
                            anahtar.to_vec(),
                            OnbellekKaydi {
                                bitis: yazma_zamani + Duration::from_secs(u64::from(ttl)),
                                yanit: data.clone(),
                            },
                        );
                        let eski_tercih = d.tercih % n;
                        if self.servers[eski_tercih] != *sunucu {
                            log::info!("DoH sunucusu değişti: {}", sunucu);
                            d.tercih = idx;
                        }
                        return Ok(data);
                    }
                    Err(e) => {
                        son_hata = Some(e.hata);
                        if e.taze {
                            // Yeni bağlantı da olmadı: sunucu yanıt vermiyor, sonrakine geç.
                            break;
                        }
                        // Eski (kapanmış olabilecek) bağlantıydı: aynı sunucuya 1 kez daha dene.
                    }
                }
            }
        }
        Err(son_hata.unwrap_or_else(|| io::Error::other("DoH başarısız")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh_url_bicimleri() {
        assert_eq!(doh_url("1.1.1.1"), "https://1.1.1.1/dns-query");
        assert_eq!(doh_url("dns.google"), "https://dns.google/dns-query");
        assert_eq!(
            doh_url("2606:4700:4700::1111"),
            "https://[2606:4700:4700::1111]/dns-query"
        );
        assert_eq!(
            doh_url("[2606:4700:4700::1111]"),
            "https://[2606:4700:4700::1111]/dns-query"
        );
    }

    #[test]
    fn varsayilan_sunucular_python_ile_ayni() {
        assert_eq!(VARSAYILAN_SUNUCULAR, ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]);
    }
}
