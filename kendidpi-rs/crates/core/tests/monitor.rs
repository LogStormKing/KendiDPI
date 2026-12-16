//! Python `izleyici.py` karşılığı: altın veriler (tests/fixtures/izleyici.json: gerçek Python
//! Izleyici + durum_degerlendir ile üretilmiş senaryolar) ve `kaynak/tests/test_izleyici.py`'deki
//! 12 testin karşılıkları (gerçek ping testi engine'e ait).

mod common;
use chrono::{DateTime, Duration, FixedOffset, NaiveDate, NaiveDateTime, TimeZone};
use common::*;
use kendidpi_core::monitor::{self as m, Durum, Izleyici, Kova, Kural, Olcum, VarsayilanKural};
use serde_json::Value;
use std::path::Path;

type Zaman = DateTime<FixedOffset>;

fn zaman(s: &str) -> Zaman {
    DateTime::parse_from_rfc3339(s).unwrap()
}

fn gun(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

fn f64_bits(v: &Value) -> Option<f64> {
    v.as_str().map(|s| f64::from_bits(u64::from_str_radix(s, 16).unwrap()))
}

fn bits(x: Option<f64>) -> Option<String> {
    x.map(|x| format!("{:016x}", x.to_bits()))
}

// ------------------------------------------------------------------ altın veriler

fn durumu_dogrula(izl: &Izleyici, adim: &Value, ne: &str) {
    assert_eq!(izl.durum.metin(), adim["durum"].as_str().unwrap(), "{ne}: durum");
    assert_eq!(izl.olay_baslangic.map(|t| m::iso_metni(&t)).as_deref(),
               adim["olay_baslangic"].as_str(), "{ne}: olay başlangıcı");
    assert_eq!(izl.son().len() as u64, adim["son_uzunluk"].as_u64().unwrap(), "{ne}: seri uzunluğu");
    assert_eq!(izl.bekleyen_satir() as u64, adim["bekleyen"].as_u64().unwrap(), "{ne}: bekleyen");
}

#[test]
fn altin_senaryolar() {
    let f = fixture("izleyici.json");
    let senaryolar = f["senaryolar"].as_array().unwrap();
    assert!(senaryolar.len() >= 10);
    for sc in senaryolar {
        let ad = sc["ad"].as_str().unwrap();
        let d = tempfile::tempdir().unwrap();
        let mut izl = Izleyici::new(d.path());
        for (i, a) in sc["adimlar"].as_array().unwrap().iter().enumerate() {
            let ne = format!("{ad} / adım {i}");
            if let Some(t) = a.get("tur") {
                let sonuc: Vec<(String, Option<u32>, String)> = t["sonuc"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| (x[0].as_str().unwrap().into(), x[1].as_u64().map(|v| v as u32),
                              x[2].as_str().unwrap().into()))
                    .collect();
                izl.tur_isle(zaman(t["zaman"].as_str().unwrap()), &sonuc, t["gecit"].as_str());
                durumu_dogrula(&izl, a, &ne);
            } else if let Some(notu) = a.get("kapat") {
                izl.kapat(notu.as_str().unwrap());
                durumu_dogrula(&izl, a, &ne);
            } else if let Some(g) = a.get("temizlik") {
                izl.gunluk_temizlik(gun(g.as_str().unwrap()));
            } else if let Some(dosya) = a.get("dosya") {
                std::fs::write(d.path().join(dosya.as_str().unwrap()), a["metin"].as_str().unwrap()).unwrap();
            } else if let Some(x) = a.get("engelle") {
                std::fs::create_dir(d.path().join(x.as_str().unwrap())).unwrap();
            } else if let Some(x) = a.get("serbest") {
                std::fs::remove_dir(d.path().join(x.as_str().unwrap())).unwrap();
            } else if let Some(r) = a.get("rapor").or_else(|| a.get("rapor_yaz")) {
                let (bas, bit) = (gun(r["bas"].as_str().unwrap()), gun(r["bit"].as_str().unwrap()));
                let simdi = NaiveDateTime::parse_from_str(r["simdi"].as_str().unwrap(), "%Y-%m-%dT%H:%M:%S").unwrap();
                let metin = if a.get("rapor").is_some() {
                    m::rapor_metni(d.path(), bas, bit, simdi)
                } else {
                    let (yol, metin) = m::rapor_yaz(d.path(), bas, bit, simdi).unwrap();
                    assert_eq!(yol.file_name().unwrap().to_str(), a["yol"].as_str(), "{ne}: rapor yolu");
                    metin
                };
                assert_eq!(metin, a["metin"].as_str().unwrap(), "{ne}: rapor metni");
            } else {
                panic!("{ne}: bilinmeyen adım {a}");
            }
        }
        // Oluşan dosyalar bayt bayt aynı olmalı
        let mut adlar: Vec<String> = std::fs::read_dir(d.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        adlar.sort();
        let beklenen = sc["dosyalar"].as_object().unwrap();
        assert_eq!(adlar, beklenen.keys().cloned().collect::<Vec<_>>(), "{ad}: dosya listesi");
        for (dosya, icerik) in beklenen {
            let gercek = std::fs::read(d.path().join(dosya)).unwrap();
            assert_eq!(hex(&gercek), icerik.as_str().unwrap(), "{ad}: {dosya} içeriği");
        }
    }
}

#[test]
fn altin_yardimcilar() {
    let f = fixture("izleyici.json");
    for c in f["sure_metni"].as_array().unwrap() {
        let x = f64_bits(&c[0]).unwrap();
        assert_eq!(m::sure_metni(x), c[1].as_str().unwrap(), "sure_metni({x})");
    }
    for c in f["yuzde"].as_array().unwrap() {
        let x = f64_bits(&c[0]);
        let b = c[1].as_u64().unwrap() as usize;
        assert_eq!(m::yuzde(x, b), c[2].as_str().unwrap(), "yuzde({x:?}, {b})");
    }
    for c in f["sayi"].as_array().unwrap() {
        assert_eq!(m::sayi(c[0].as_u64().unwrap()), c[1].as_str().unwrap());
    }
    for c in f["kovalar"].as_array().unwrap() {
        let mut k = Kova::new();
        for v in c["degerler"].as_array().unwrap() {
            k.ekle(Some(v.as_i64().unwrap()));
        }
        for _ in 0..c["kayip"].as_u64().unwrap() {
            k.ekle(None);
        }
        assert_eq!(k.yanit(), c["yanit"].as_u64().unwrap());
        assert_eq!(k.toplam, c["toplam"].as_u64().unwrap());
        assert_eq!(bits(k.kayip_orani()).as_deref(), c["kayip_orani"].as_str());
        for y in c["yuzdelik"].as_array().unwrap() {
            let p = f64_bits(&y[0]).unwrap();
            assert_eq!(k.yuzdelik(p), y[1].as_i64(), "yuzdelik({p})");
        }
        for u in c["ustu"].as_array().unwrap() {
            let e = u[0].as_i64().unwrap();
            assert_eq!(bits(k.ustu_orani(e)).as_deref(), u[1].as_str(), "ustu_orani({e})");
        }
    }
}

// ------------------------------------------------------------------ Python testleri

fn t0() -> Zaman {
    FixedOffset::east_opt(3 * 3600).unwrap().with_ymd_and_hms(2026, 12, 10, 20, 0, 0).unwrap()
}

/// Test kuralı: son 3 turda iki hedef de yanıtsızsa kesinti (başlangıç ilk yanıtsız tur),
/// son tur 300 ms üstüyse yüksek gecikme.
struct TestKurali;

impl Kural for TestKurali {
    fn degerlendir(&mut self, son: &[Olcum]) -> Result<(Durum, Option<Zaman>), String> {
        let n = son.len();
        if n >= 3 && son[n - 3..].iter().all(|o| o.hepsi_yanitsiz()) {
            return Ok((Durum::Kesinti, Some(son[n - 3].zaman)));
        }
        if son[n - 1].en_iyi_rtt().is_some_and(|r| r > 300) {
            return Ok((Durum::Gecikme, None));
        }
        Ok((Durum::Normal, None))
    }
}

struct BozukKural;

impl Kural for BozukKural {
    fn degerlendir(&mut self, _: &[Olcum]) -> Result<(Durum, Option<Zaman>), String> {
        Err("ZeroDivisionError".into())
    }
}

fn izleyici(d: &Path, kural: Box<dyn Kural>) -> Izleyici {
    Izleyici::with_kural(d, m::HEDEFLER.iter().map(|s| s.to_string()).collect(), kural)
}

fn tur(izl: &mut Izleyici, sn: i64, a: Option<u32>, b: Option<u32>, gw: Option<u32>) {
    let durum = |x: Option<u32>| if x.is_some() { "ok" } else { "zaman aşımı" }.to_string();
    let mut sonuc = vec![("1.1.1.1".to_string(), a, durum(a)), ("8.8.8.8".to_string(), b, durum(b))];
    if gw.is_some() {
        sonuc.push(("192.168.1.1".into(), gw, "ok".into()));
    }
    izl.tur_isle(t0() + Duration::seconds(sn), &sonuc, gw.map(|_| "192.168.1.1"));
}

/// Python'daki `_oku`: BOM'suz, satır satır, virgülle bölünmüş.
fn oku(yol: &Path) -> Vec<Vec<String>> {
    let s = std::fs::read_to_string(yol).unwrap();
    let s = s.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    s.lines().map(|l| l.split(',').map(String::from).collect()).collect()
}

#[test]
fn sure_metni() {
    assert_eq!(m::sure_metni(5.0), "5 sn");
    assert_eq!(m::sure_metni(65.0), "1 dk 05 sn");
    assert_eq!(m::sure_metni(3725.0), "1 sa 02 dk 05 sn");
}

#[test]
fn kova_yuzdelik() {
    let mut k = Kova::new();
    for v in 1..=100 {
        k.ekle(Some(v));
    }
    k.ekle(None);
    assert_eq!((k.yuzdelik(50.0), k.yuzdelik(95.0)), (Some(50), Some(95)));
    assert_eq!(k.ustu_orani(90), Some(0.10));
    assert!((k.kayip_orani().unwrap() - 1.0 / 101.0).abs() < 1e-9);
    assert_eq!(Kova::new().yuzdelik(50.0), None);
}

#[test]
fn kesinti_donemi() {
    let d = tempfile::tempdir().unwrap();
    let mut izl = izleyici(d.path(), Box::new(TestKurali));
    tur(&mut izl, 0, Some(30), Some(35), Some(2));
    tur(&mut izl, 2, None, None, Some(3)); // kesinti başlangıcı (geriye dönük)
    tur(&mut izl, 4, None, None, Some(3));
    assert_eq!(izl.durum, Durum::Normal);
    tur(&mut izl, 6, None, None, Some(3)); // 3. yanıtsız tur: kesinti ilan edilir
    assert_eq!(izl.durum, Durum::Kesinti);
    assert_eq!(izl.olay_baslangic, Some(t0() + Duration::seconds(2)));
    tur(&mut izl, 8, None, Some(40), None); // tek hedef yanıt verdi: kesinti biter
    assert_eq!(izl.durum, Durum::Normal);
    tur(&mut izl, 10, Some(500), Some(450), None); // gecikme
    tur(&mut izl, 12, Some(40), Some(41), None);

    let k = oku(&d.path().join("kesintiler_2026-12-10.csv"));
    assert_eq!(k[0], m::KESINTI_BASLIK);
    assert!(k[1][0].ends_with("20:00:02+03:00") && k[1][1].ends_with("20:00:08+03:00"));
    assert_eq!((k[1][2].as_str(), k[1][4].as_str()), ("6", "tam kesinti"));
    assert_eq!((k[2][4].as_str(), k[2][2].as_str()), ("yüksek gecikme", "2"));

    let p = oku(&d.path().join("ping_2026-12-10.csv"));
    assert_eq!(p[0], m::PING_BASLIK);
    assert_eq!(p.len(), 1 + 4 * 3 + 3 * 2); // 4 tur ağ geçidiyle, 3 tur geçitsiz
    assert_eq!(p[1][1..], ["1.1.1.1", "30", "ok", m::ROL_HEDEF]);
    assert_eq!(p[3][1..], ["192.168.1.1", "2", "ok", m::ROL_GECIT]);
    assert_eq!((p[4][2].as_str(), p[4][3].as_str()), ("", "zaman aşımı"));
}

#[test]
fn bosluk_olayi_kapatir() {
    let d = tempfile::tempdir().unwrap();
    let mut izl = izleyici(d.path(), Box::new(TestKurali));
    for sn in [0, 2, 4] {
        tur(&mut izl, sn, None, None, None);
    }
    assert_eq!(izl.durum, Durum::Kesinti);
    tur(&mut izl, 600, Some(30), Some(30), None); // uykudan dönüş: 10 dk boşluk
    let k = oku(&d.path().join("kesintiler_2026-12-10.csv"));
    assert!(k.len() == 2 && k[1][2] == "4" && k[1][5].contains("uyku"));
    assert_eq!(izl.durum, Durum::Normal);
    assert_eq!(izl.son().len(), 1);
}

#[test]
fn hatali_kural_ping_kaydini_durdurmaz() {
    let d = tempfile::tempdir().unwrap();
    let mut izl = izleyici(d.path(), Box::new(BozukKural));
    tur(&mut izl, 0, Some(30), Some(30), None);
    tur(&mut izl, 2, Some(30), Some(30), None);
    assert_eq!(oku(&d.path().join("ping_2026-12-10.csv")).len(), 5);
}

#[test]
fn eski_ping_temizligi() {
    let d = tempfile::tempdir().unwrap();
    for ad in ["ping_2026-11-09.csv", "ping_2026-11-10.csv", "ping_2026-12-10.csv",
               "kesintiler_2026-01-01.csv", "rapor_x.txt"] {
        std::fs::write(d.path().join(ad), "").unwrap();
    }
    assert_eq!(m::eski_pingleri_sil(d.path(), gun("2026-12-10"), m::PING_SAKLA_GUN), 1);
    let mut kalan: Vec<String> =
        std::fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    kalan.sort();
    assert_eq!(kalan, ["kesintiler_2026-01-01.csv", "ping_2026-11-10.csv", "ping_2026-12-10.csv", "rapor_x.txt"]);
}

#[test]
fn rapor() {
    let d = tempfile::tempdir().unwrap();
    let mut izl = izleyici(d.path(), Box::new(TestKurali));
    tur(&mut izl, 0, Some(50), Some(60), Some(2)); // 20:00 -> 18-21 dilimi
    tur(&mut izl, 2, Some(150), Some(250), Some(2));
    for sn in [4, 6, 8] {
        tur(&mut izl, sn, None, None, Some(2));
    }
    tur(&mut izl, 10, Some(40), Some(40), Some(2));
    let simdi = gun("2026-12-12").and_hms_opt(9, 0, 0).unwrap();
    let metin = m::rapor_metni(d.path(), gun("2026-12-10"), gun("2026-12-11"), simdi);
    assert!(metin.contains("Tam kesinti     : 1 kez, toplam 6 sn"), "{metin}");
    assert!(metin.contains("10.12.2026 20:00:04 – 20:00:10"));
    let satir = metin.lines().find(|s| s.trim().starts_with("18-21")).unwrap();
    // 12 ping, 6 yanıt (40,40,50,60,150,250): medyan 50, %95 250, >100 2/6, >200 1/6, kayıp 6/12
    assert_eq!(satir.split_whitespace().collect::<Vec<_>>(),
               ["18-21", "12", "50", "ms", "250", "ms", "%33,3", "%16,7", "%50,00"]);
    assert!(metin.contains("Verisi olmayan : 11.12"));
    assert!(metin.contains("İki hedefin birden yanıt vermediği tur: 3"));
    assert!(metin.contains("ağ geçidinin yanıt verdiği tur: 3"));
    let (yol, _) = m::rapor_yaz(d.path(), gun("2026-12-10"), gun("2026-12-10"), simdi).unwrap();
    assert_eq!(yol.file_name().unwrap(), "rapor_2026-12-10_2026-12-10.txt");
}

/// `[(a, b), ...]` turlarını izleyicinin yapacağı gibi sırayla gerçek kurala verir; her turdaki
/// `(durum, başlangıç saniyesi)` listesini döner.
fn seri(rtts: &[(Option<u32>, Option<u32>)]) -> Vec<(Durum, Option<i64>)> {
    let mut kural = VarsayilanKural::default();
    let mut son: Vec<Olcum> = Vec::new();
    rtts.iter()
        .enumerate()
        .map(|(i, &(a, b))| {
            son.push(Olcum { zaman: t0() + Duration::seconds(2 * i as i64), rtt: vec![a, b] });
            let pencere = &son[son.len().saturating_sub(m::PENCERE_UST_SINIR)..];
            let (d, bas) = kural.degerlendir(pencere).unwrap();
            (d, bas.map(|t| (t - t0()).num_seconds()))
        })
        .collect()
}

fn tekrar(x: (Option<u32>, Option<u32>), n: usize) -> Vec<(Option<u32>, Option<u32>)> {
    vec![x; n]
}

const IYI: (Option<u32>, Option<u32>) = (Some(30), Some(40));
const YOK: (Option<u32>, Option<u32>) = (None, None);
use Durum::{Gecikme as G, Kesinti as K, Normal as N};

fn durumlar(r: &[(Durum, Option<i64>)]) -> Vec<Durum> {
    r.iter().map(|x| x.0).collect()
}

#[test]
fn kural_tam_kesinti() {
    let r = seri(&[tekrar(IYI, 20), tekrar(YOK, 2), vec![IYI]].concat());
    assert!(durumlar(&r).iter().all(|&d| d == N)); // 2 kayıp tur kesinti değil
    let r = seri(&[tekrar(IYI, 20), tekrar(YOK, 5), vec![IYI]].concat());
    assert_eq!(durumlar(&r[20..]), [N, N, K, K, K, N]);
    assert_eq!(r[22].1, Some(40)); // başlangıç: ilk yanıtsız tur (20. tur)
    let r = seri(&[tekrar(IYI, 20), tekrar((None, Some(40)), 10)].concat()); // bir hedef yanıt veriyor
    assert!(durumlar(&r).iter().all(|&d| d == N));
}

#[test]
fn kural_yuksek_gecikme() {
    let r = seri(&[tekrar(IYI, 20), tekrar((Some(350), Some(400)), 20)].concat());
    let ds = durumlar(&r);
    assert!(ds[..20].iter().all(|&d| d == N));
    let ilk = ds.iter().position(|&d| d == G).unwrap();
    assert!(20 < ilk && ilk < 20 + m::PENCERE); // medyan dolunca, pencere dolmadan
    assert_eq!(r[ilk].1, Some(40)); // başlangıç: ilk yavaş tur
    let r = seri(&[tekrar(IYI, 20), vec![(Some(900), Some(900))], tekrar(IYI, 5)].concat());
    assert!(durumlar(&r).iter().all(|&d| d == N)); // tek sıçrama gecikme değil
    let r = seri(&[tekrar((Some(30), None), 10), tekrar((Some(300), Some(30)), 10)].concat());
    assert!(durumlar(&r).iter().all(|&d| d == N)); // en iyi hedef sayılır
}

#[test]
fn kural_titreme_ve_kesinti_sonrasi() {
    // 300 ms'de gecikmeye girer; 180 ms (giriş eşiğinin altı, çıkış eşiğinin üstü) çıkarmaz
    let r = seri(&[tekrar((Some(300), Some(300)), 20), tekrar((Some(180), Some(180)), 20)].concat());
    assert_eq!(r.last().unwrap().0, G);
    let r = seri(&[tekrar((Some(300), Some(300)), 20), tekrar((Some(100), Some(100)), 20)].concat());
    assert_eq!(r.last().unwrap().0, N);
    // uzun kesintiden sonra sahte "yüksek gecikme" oluşmaz
    let r = seri(&[tekrar(IYI, 20), tekrar(YOK, 10), tekrar(IYI, 15)].concat());
    assert!(durumlar(&r[30..]).iter().all(|&d| d == N));
    // tek tük kayıplar en kötü değer sayılır: yarıdan fazlası kayıpsa gecikme
    let mut v = tekrar(IYI, 15);
    for _ in 0..10 {
        v.extend([YOK, YOK, IYI]);
    }
    let r = seri(&v);
    assert!(durumlar(&r[15..]).contains(&G) && !durumlar(&r).contains(&K));
}

#[test]
fn kural_seri_kopunca_durum_tasinmaz() {
    let mut kural = VarsayilanKural { onceki: (G, Some(t0())) };
    let son = [Olcum { zaman: t0() + Duration::hours(1), rtt: vec![Some(180), Some(180)] }];
    assert_eq!(kural.degerlendir(&son).unwrap(), (N, None)); // 180 ms yeni seride normal
}

#[test]
fn kural_izleyici_ile() {
    let d = tempfile::tempdir().unwrap();
    let mut izl = Izleyici::new(d.path());
    for i in 0..10 {
        tur(&mut izl, 2 * i, Some(30), Some(40), None);
    }
    for i in 10..15 {
        tur(&mut izl, 2 * i, None, None, None);
    }
    assert_eq!(izl.durum, K);
    tur(&mut izl, 30, Some(30), Some(40), None);
    assert_eq!(izl.durum, N);
    let s = oku(&d.path().join("kesintiler_2026-12-10.csv"));
    assert!(s.len() == 2 && s[1][4] == "tam kesinti", "{s:?}");
    assert!(s[1][0].contains("T20:00:20") && s[1][2] == "10"); // ilk yanıtsız tur, 10 sn
}
