//! `DohResolver` testleri: sahte taşıyıcıyla failover, yapışkan tercih, eski keep-alive
//! bağlantısı yinelemesi, önbellek (ID eşleme ve TTL sınırları) ve hata durumları.
//! Ağa çıkmaz, yönetici izni gerektirmez.

use kendidpi_core::dns::build_dns_query;
use kendidpi_engine::doh::{
    DohResolver, Tasiyici, TasiyiciHata, MAKS_TTL, ONBELLEK_SINIRI, VARSAYILAN_SUNUCULAR,
    VARSAYILAN_TTL,
};
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Basit DNS A yanıtı üretir (ID=0, QR=1, RD=1, RA=1).
fn sahte_dns_yaniti(sorgu: &[u8], ip: [u8; 4], ttl: u32) -> Vec<u8> {
    let mut a = Vec::with_capacity(sorgu.len() + 16);
    for v in [0u16, 0x8180, 1, 1, 0, 0] {
        a.extend_from_slice(&v.to_be_bytes());
    }
    a.extend_from_slice(&sorgu[12..]);
    // Sıkıştırma işaretçisi (0xc00c) + A(1) + IN(1) + TTL + RDLEN(4) + IP
    a.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
    a.extend_from_slice(&ttl.to_be_bytes());
    a.extend_from_slice(&[0, 4]);
    a.extend_from_slice(&ip);
    a
}

/// Cevap kaydı olmayan (ANCOUNT=0) geçerli bir DNS yanıtı.
fn bos_dns_yaniti(sorgu: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(sorgu.len());
    for v in [0u16, 0x8180, 1, 0, 0, 0] {
        a.extend_from_slice(&v.to_be_bytes());
    }
    a.extend_from_slice(&sorgu[12..]);
    a
}

/// Her çağrıyı kaydeden ve verilen kapatımla yanıt üreten sahte taşıyıcı.
struct SahteTasiyici<F> {
    cagrilar: Arc<Mutex<Vec<String>>>,
    isleyici: F,
}

impl<F> SahteTasiyici<F>
where
    F: Fn(&str, &[u8]) -> Result<Vec<u8>, TasiyiciHata> + Send + Sync,
{
    fn yeni(cagrilar: Arc<Mutex<Vec<String>>>, isleyici: F) -> Self {
        Self { cagrilar, isleyici }
    }
}

impl<F> Tasiyici for SahteTasiyici<F>
where
    F: Fn(&str, &[u8]) -> Result<Vec<u8>, TasiyiciHata> + Send + Sync,
{
    fn gonder(&self, sunucu: &str, sorgu: &[u8]) -> Result<Vec<u8>, TasiyiciHata> {
        self.cagrilar.lock().unwrap().push(sunucu.to_string());
        (self.isleyici)(sunucu, sorgu)
    }
}

// `log::info!("DoH sunucusu değişti: ...")` mesajlarını doğrulamak için hafif test kaydedicisi.
struct TestLog {
    satirlar: Mutex<Vec<String>>,
}

impl log::Log for TestLog {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        self.satirlar.lock().unwrap().push(format!("{}", record.args()));
    }
    fn flush(&self) {}
}

fn test_logu() -> &'static TestLog {
    static LOG: OnceLock<TestLog> = OnceLock::new();
    let l = LOG.get_or_init(|| TestLog { satirlar: Mutex::new(Vec::new()) });
    static KURULDU: OnceLock<()> = OnceLock::new();
    KURULDU.get_or_init(|| {
        let _ = log::set_logger(l);
        log::set_max_level(log::LevelFilter::Info);
    });
    l
}

/// Yanıt vermeyen sunucudan sıradakine geçiş.
#[test]
fn doh_failover() {
    let query = build_dns_query("discord.com", 1, 0xABCD);
    let answer = sahte_dns_yaniti(&query, [162, 159, 1, 1], 300);
    let cagrilar = Arc::new(Mutex::new(Vec::new()));

    let tasiyici = SahteTasiyici::yeni(Arc::clone(&cagrilar), move |sunucu, _| {
        if sunucu == "olu" {
            Err(TasiyiciHata::taze(io::Error::new(io::ErrorKind::TimedOut, "zaman aşımı")))
        } else {
            Ok(answer.clone())
        }
    });

    let r = DohResolver::tasiyici_ile(["olu", "canli"], tasiyici);
    let (resp, cached) = r.resolve(&query).unwrap();
    assert_eq!(&resp[..2], &query[..2]); // ID orijinal sorguyla aynı
    assert!(!cached);
    assert_eq!(*cagrilar.lock().unwrap(), vec!["olu", "canli"]); // ölü sunucu bir kez denendi
    assert_eq!(r.preferred_server(), Some("canli"));

    cagrilar.lock().unwrap().clear();
    r.clear_cache();
    let (resp2, cached2) = r.resolve(&query).unwrap();
    assert_eq!(&resp2[..2], &query[..2]);
    assert!(!cached2);
    assert_eq!(*cagrilar.lock().unwrap(), vec!["canli"]); // artık doğrudan çalışan sunucu

    // Önbellekten gelmeli, yeni ağ çağrısı yapılmamalı
    cagrilar.lock().unwrap().clear();
    let (resp3, cached3) = r.resolve(&query).unwrap();
    assert!(cached3);
    assert_eq!(&resp3[..2], &query[..2]);
    assert!(cagrilar.lock().unwrap().is_empty());
}

#[test]
fn doh_failover_log_ve_sira_sarmalama() {
    let logger = test_logu();
    let query = build_dns_query("discord.gg", 1, 0x1234);
    let answer = sahte_dns_yaniti(&query, [162, 159, 1, 2], 120);
    let cagrilar = Arc::new(Mutex::new(Vec::new()));
    let calisan = Arc::new(Mutex::new("s2"));

    let calisan_kopya = Arc::clone(&calisan);
    let answer_kopya = answer.clone();
    let tasiyici = SahteTasiyici::yeni(Arc::clone(&cagrilar), move |sunucu, _| {
        if sunucu == *calisan_kopya.lock().unwrap() {
            Ok(answer_kopya.clone())
        } else {
            Err(TasiyiciHata::taze(io::Error::other("kapalı")))
        }
    });

    let r = DohResolver::tasiyici_ile(["s0", "s1", "s2"], tasiyici);
    r.resolve(&query).unwrap();
    assert_eq!(*cagrilar.lock().unwrap(), vec!["s0", "s1", "s2"]);
    assert_eq!(r.preferred_server(), Some("s2"));
    assert!(
        logger.satirlar.lock().unwrap().iter().any(|m| m == "DoH sunucusu değişti: s2"),
        "failover log'u yazılmalı"
    );

    // Şimdi s2 bozulsun, s0 çalışsın: s2'den sonra başa sarıp s0'ı denemeli (s1'den önce)
    *calisan.lock().unwrap() = "s0";
    cagrilar.lock().unwrap().clear();
    r.clear_cache();
    r.resolve(&query).unwrap();
    assert_eq!(*cagrilar.lock().unwrap(), vec!["s2", "s0"]);
    assert_eq!(r.preferred_server(), Some("s0"));
    assert!(
        logger.satirlar.lock().unwrap().iter().any(|m| m == "DoH sunucusu değişti: s0"),
        "ikinci failover log'u yazılmalı"
    );
}

#[test]
fn eski_baglanti_kopunca_ayni_sunucu_bir_kez_daha_denenir() {
    let query = build_dns_query("roblox.com", 1, 0x4444);
    let answer = sahte_dns_yaniti(&query, [128, 116, 1, 1], 120);
    let cagrilar = Arc::new(Mutex::new(Vec::new()));
    let plan = Arc::new(Mutex::new(VecDeque::from([
        Err(TasiyiciHata::eski(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "keep-alive kapandı",
        ))),
        Ok(answer.clone()),
    ])));

    let plan_kopya = Arc::clone(&plan);
    let tasiyici = SahteTasiyici::yeni(Arc::clone(&cagrilar), move |_, _| {
        plan_kopya.lock().unwrap().pop_front().unwrap()
    });

    let r = DohResolver::tasiyici_ile(["birinci", "ikinci"], tasiyici);
    let (_, cached) = r.resolve(&query).unwrap();
    assert!(!cached);
    assert_eq!(*cagrilar.lock().unwrap(), vec!["birinci", "birinci"]);
    assert_eq!(r.preferred_server(), Some("birinci"));

    // Eski bağlantı koptu + taze deneme de başarısız: ikinci sunucuya geçmeli
    cagrilar.lock().unwrap().clear();
    r.clear_cache();
    *plan.lock().unwrap() = VecDeque::from([
        Err(TasiyiciHata::eski(io::Error::new(io::ErrorKind::UnexpectedEof, "eski"))),
        Err(TasiyiciHata::taze(io::Error::new(io::ErrorKind::TimedOut, "taze de öldü"))),
        Ok(answer),
    ]);
    r.resolve(&query).unwrap();
    assert_eq!(*cagrilar.lock().unwrap(), vec!["birinci", "birinci", "ikinci"]);
    assert_eq!(r.preferred_server(), Some("ikinci"));
}

#[test]
fn onbellek_id_esleme_ve_ttl_sinirlari() {
    let q1 = build_dns_query("discord.com", 1, 0x1111);
    let q2 = build_dns_query("discord.com", 1, 0x2222);
    let q_farkli = build_dns_query("roblox.com", 1, 0x3333);

    let cagrilar = Arc::new(Mutex::new(Vec::new()));
    let ttl_secimi = Arc::new(Mutex::new(Some(30u32)));
    let ttl_kopya = Arc::clone(&ttl_secimi);

    let tasiyici = SahteTasiyici::yeni(Arc::clone(&cagrilar), move |_, sorgu| {
        match *ttl_kopya.lock().unwrap() {
            Some(ttl) => Ok(sahte_dns_yaniti(sorgu, [162, 159, 135, 232], ttl)),
            None => Ok(bos_dns_yaniti(sorgu)),
        }
    });

    let r = DohResolver::tasiyici_ile(["1.1.1.1"], tasiyici);
    let t0 = Instant::now();

    // 1) Normal TTL = 30 sn
    let (r1, c1) = r.resolve_at(&q1, t0).unwrap();
    assert!(!c1);
    assert_eq!(&r1[..2], &[0x11, 0x11]);
    assert_eq!(r.cache_len(), 1);

    // Farklı QID ile aynı soru: önbellekten döner, ID yeni sorgunun ID'si olur
    let (r2, c2) = r.resolve_at(&q2, t0 + Duration::from_secs(29)).unwrap();
    assert!(c2);
    assert_eq!(&r2[..2], &[0x22, 0x22]);
    assert_eq!(&r2[2..], &r1[2..]);
    assert_eq!(cagrilar.lock().unwrap().len(), 1);

    // Farklı alan adı önbelleği paylaşmaz
    let (_, c_farkli) = r.resolve_at(&q_farkli, t0 + Duration::from_secs(5)).unwrap();
    assert!(!c_farkli);
    assert_eq!(r.cache_len(), 2);

    // 30 sn dolduğunda önbellek süresi bitmiş olmalı (`bitis > simdi` yanlış)
    let (_, c3) = r.resolve_at(&q1, t0 + Duration::from_secs(30)).unwrap();
    assert!(!c3);

    // 2) Çok küçük TTL (1 sn) core::dns::dns_min_ttl ile en az 5 sn'ye çıkarılır
    r.clear_cache();
    *ttl_secimi.lock().unwrap() = Some(1);
    let t1 = t0 + Duration::from_secs(100);
    assert!(!r.resolve_at(&q1, t1).unwrap().1);
    assert!(r.resolve_at(&q1, t1 + Duration::from_secs(4)).unwrap().1);
    assert!(!r.resolve_at(&q1, t1 + Duration::from_secs(5)).unwrap().1);

    // 3) Çok büyük TTL (86400 sn) MAKS_TTL (600 sn) ile sınırlandırılır
    r.clear_cache();
    *ttl_secimi.lock().unwrap() = Some(86_400);
    let t2 = t0 + Duration::from_secs(200);
    assert!(!r.resolve_at(&q1, t2).unwrap().1);
    assert!(r.resolve_at(&q1, t2 + Duration::from_secs(u64::from(MAKS_TTL) - 1)).unwrap().1);
    assert!(!r.resolve_at(&q1, t2 + Duration::from_secs(u64::from(MAKS_TTL))).unwrap().1);

    // 4) Cevap kaydı yoksa VARSAYILAN_TTL (60 sn) kullanılır
    r.clear_cache();
    *ttl_secimi.lock().unwrap() = None;
    let t3 = t0 + Duration::from_secs(1000);
    assert!(!r.resolve_at(&q1, t3).unwrap().1);
    assert!(
        r.resolve_at(&q1, t3 + Duration::from_secs(u64::from(VARSAYILAN_TTL) - 1))
            .unwrap()
            .1
    );
    assert!(!r.resolve_at(&q1, t3 + Duration::from_secs(u64::from(VARSAYILAN_TTL))).unwrap().1);
}

#[test]
fn hatali_girdiler_kisa_yanit_ve_tum_sunucular_olu() {
    let query = build_dns_query("discord.com", 1, 0x9999);
    let valid_answer = sahte_dns_yaniti(&query, [1, 2, 3, 4], 60);
    let cagrilar = Arc::new(Mutex::new(Vec::new()));

    // 1) Boş sunucu listesi: paniklemez, taşıyıcı çağrılmaz
    let r_bos = DohResolver::tasiyici_ile(
        ["", "   "],
        SahteTasiyici::yeni(Arc::clone(&cagrilar), |_, _| unreachable!()),
    );
    assert!(r_bos.servers().is_empty());
    assert_eq!(r_bos.preferred_server(), None);
    assert_eq!(r_bos.resolve(&query).unwrap_err().kind(), io::ErrorKind::InvalidInput);

    // 2) 12 bayttan kısa sorgu: taşıyıcı çağrılmaz
    let r_kisa = DohResolver::tasiyici_ile(
        [" 1.1.1.1 ", "", " 8.8.8.8 "],
        SahteTasiyici::yeni(Arc::clone(&cagrilar), move |sunucu, _| {
            if sunucu == "1.1.1.1" {
                Ok(vec![0, 1, 2]) // 12 bayttan kısa bozuk yanıt
            } else {
                Ok(valid_answer.clone())
            }
        }),
    );
    assert_eq!(r_kisa.servers(), &["1.1.1.1", "8.8.8.8"]);
    assert_eq!(r_kisa.resolve(&[0; 11]).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert!(cagrilar.lock().unwrap().is_empty());

    // 3) İlk sunucudan 12 bayttan kısa yanıt gelirse ikinciye geçilir
    let (resp, cached) = r_kisa.resolve(&query).unwrap();
    assert!(!cached);
    assert_eq!(&resp[..2], &[0x99, 0x99]);
    assert_eq!(*cagrilar.lock().unwrap(), vec!["1.1.1.1", "8.8.8.8"]);
    assert_eq!(r_kisa.preferred_server(), Some("8.8.8.8"));

    // 4) Tüm sunucular başarısız olursa son hata döner
    let r_olu = DohResolver::tasiyici_ile(
        ["a", "b"],
        SahteTasiyici::yeni(Arc::new(Mutex::new(Vec::new())), |sunucu, _| {
            Err(TasiyiciHata::taze(io::Error::other(format!("{sunucu} erişilemedi"))))
        }),
    );
    let err = r_olu.resolve(&query).unwrap_err();
    assert!(err.to_string().contains("b erişilemedi"), "{err}");
}

#[test]
fn onbellek_siniri_asinca_temizlenir() {
    let tasiyici = SahteTasiyici::yeni(Arc::new(Mutex::new(Vec::new())), |_, sorgu| {
        Ok(sahte_dns_yaniti(sorgu, [1, 1, 1, 1], 300))
    });
    let r = DohResolver::tasiyici_ile(["1.1.1.1"], tasiyici);
    let t0 = Instant::now();
    for i in 0..=ONBELLEK_SINIRI {
        let q = build_dns_query(&format!("s{i}.ornek.test"), 1, i as u16);
        assert!(!r.resolve_at(&q, t0).unwrap().1);
    }
    assert_eq!(r.cache_len(), ONBELLEK_SINIRI + 1);
    // ONBELLEK_SINIRI (5000) aşıldığı için bir sonraki yeni eklemede önbellek sıfırlanır
    let q_son = build_dns_query("tasma.ornek.test", 1, 0xFFFF);
    assert!(!r.resolve_at(&q_son, t0).unwrap().1);
    assert_eq!(r.cache_len(), 1);
}

#[test]
fn varsayilan_ureq_cozucu_ag_olmadan_olusturulur() {
    let r = DohResolver::varsayilan().unwrap();
    assert_eq!(r.servers(), &VARSAYILAN_SUNUCULAR);
    assert_eq!(r.preferred_server(), Some("1.1.1.1"));
}

/// Tüm sunucular ölüyken her sorgu zaman aşımlarını baştan beklememeli; süre dolunca yalnız
/// bir sorgu deneme yapmalı ve düzelince hemen normale dönmeli.
#[test]
fn tum_sunucular_oluyken_hizli_vazgecer_sonra_toparlar() {
    use kendidpi_engine::doh::ARIZA_BEKLEME;
    let cagrilar = Arc::new(Mutex::new(Vec::new()));
    let calisiyor = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = Arc::clone(&calisiyor);
    let t = SahteTasiyici::yeni(Arc::clone(&cagrilar), move |_, q| {
        if c.load(std::sync::atomic::Ordering::Relaxed) {
            Ok(sahte_dns_yaniti(q, [1, 2, 3, 4], 300))
        } else {
            Err(TasiyiciHata::taze(io::Error::new(io::ErrorKind::TimedOut, "zaman aşımı")))
        }
    });
    let r = DohResolver::tasiyici_ile(["a", "b"], t);
    let q = build_dns_query("discord.com", 1, 1);
    let t0 = Instant::now();
    assert!(r.resolve_at(&q, t0).is_err());
    let ilk = cagrilar.lock().unwrap().len();
    assert_eq!(ilk, 2);
    for i in 0..5 {
        assert!(r.resolve_at(&q, t0 + Duration::from_secs(i)).is_err());
    }
    assert_eq!(cagrilar.lock().unwrap().len(), ilk, "arıza süresinde sunucuya gidilmez");
    calisiyor.store(true, std::sync::atomic::Ordering::Relaxed);
    let sonra = t0 + ARIZA_BEKLEME + Duration::from_secs(1);
    assert!(r.resolve_at(&q, sonra).is_ok());
    assert!(r.resolve_at(&build_dns_query("x.com", 1, 2), sonra).is_ok());
}
