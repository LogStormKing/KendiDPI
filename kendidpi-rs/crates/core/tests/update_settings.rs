//! Python `guncelleme.py` (saf kısım), `ayarlar.Settings` ve `site_testi.verdict` karşılıkları:
//! altın veriler (guncelleme.json, ayarlar.json) ve test_guncelleme'nin 4 saf testi,
//! test_ozellikler'in test_settings ve test_verdict testleri.

mod common;
use common::*;
use kendidpi_core::settings::{self, Settings};
use kendidpi_core::strategy::verdict;
use kendidpi_core::update::{self as gu, Surum};
use serde_json::{json, Value};

fn surum_json(s: &Surum) -> Value {
    json!({"version": s.version, "tag": s.tag, "url": s.url, "size": s.size, "sha256": s.sha256,
           "sums_url": s.sums_url, "notes": s.notes, "page": s.page})
}

fn opt_bool(v: &Value) -> Option<bool> {
    v.as_bool()
}

#[test]
fn altin_guncelleme() {
    let f = fixture("guncelleme.json");
    for c in f["versions"].as_array().unwrap() {
        assert_eq!(json!(gu::parse_version(c["in"].as_str().unwrap())), c["out"], "{}", c["in"]);
    }
    for c in f["newer"].as_array().unwrap() {
        let (a, b) = (c["a"].as_str().unwrap(), c["b"].as_str().unwrap());
        assert_eq!(gu::is_newer(a, b), c["out"].as_bool().unwrap(), "{a} > {b}");
    }
    for c in f["releases"].as_array().unwrap() {
        let got = gu::parse_release(&c["in"]).map(|s| surum_json(&s)).unwrap_or(Value::Null);
        assert_eq!(got, c["out"], "{}", c["in"]);
    }
    for c in f["sums"].as_array().unwrap() {
        assert_eq!(gu::parse_sums(c["in"].as_str().unwrap(), gu::ASSET).as_deref(), c["out"].as_str(), "{}", c["in"]);
    }
    let s = gu::parse_release(&f["releases"][0]["in"]).unwrap();
    for c in f["offer"].as_array().unwrap() {
        let got = gu::should_offer(&s, c["local"].as_str().unwrap(), c["skip"].as_str().unwrap(),
                                   c["snooze"].as_f64().unwrap(), 1000.0, c["manual"].as_bool().unwrap());
        assert_eq!(got, c["out"].as_bool().unwrap(), "{c}");
    }
    for c in f["verdicts"].as_array().unwrap() {
        let a = &c["in"];
        let (code, text) = verdict(a[0].as_bool().unwrap(), a[1].as_bool().unwrap(), opt_bool(&a[2]),
                                   opt_bool(&a[3]), a[4].as_bool().unwrap(), a[5].as_str());
        assert_eq!(json!([code, text]), c["out"], "{a}");
    }
}

/// Python'daki işlem dizisinin aynısı.
fn islemler(s: &mut Settings) {
    s.add_usage(100, "2026-12-01");
    s.add_usage(50, "2026-12-01");
    s.add_usage(0, "2026-12-02");
    s.mark_ssid("Telefon", true).unwrap();
    s.mark_ssid("Ev", false).unwrap();
    s.mark_ssid("Telefon", false).unwrap();
    s.unmark_ssid("Ev").unwrap();
    s.set("tray_on_close", json!(false));
    s.save().unwrap();
}

#[test]
fn altin_ayarlar() {
    let f = fixture("ayarlar.json");
    let defaults: Vec<Value> = settings::defaults().into_iter().map(|(k, v)| json!([k, v])).collect();
    // Python 1.3'ün bildiği ayarlar aynı ad, sıra ve varsayılanla başta durur; 2.0'ınkiler sonra
    let eski = f["defaults"].as_array().unwrap();
    assert_eq!(&defaults[..eski.len()], &eski[..]);
    assert_eq!(settings::KEEP_DAYS as u64, f["keep_days"].as_u64().unwrap());
    for c in f["cases"].as_array().unwrap() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ayarlar.json");
        let raw = c["in"].as_str();
        if let Some(r) = raw {
            std::fs::write(&p, r).unwrap();
        }
        let mut s = Settings::load(&p);
        islemler(&mut s);
        let text = std::fs::read_to_string(&p).unwrap();
        let unknown = raw
            .and_then(|r| serde_json::from_str::<Value>(r).ok())
            .and_then(|v| v.as_object().cloned())
            .map(|o| o.into_iter().filter(|(k, _)| c["data"].get(k).is_none()).collect::<Vec<_>>())
            .unwrap_or_default();
        if unknown.is_empty() {
            assert_eq!(text, c["file"].as_str().unwrap(), "{raw:?}");
        } else {
            // Bilinçli fark: Python bilinmeyen anahtarı siler, Rust korur.
            let mut want = c["data"].as_object().unwrap().clone();
            want.extend(unknown);
            assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), Value::Object(want), "{raw:?}");
        }
    }
}

// ------------------------------------------------------------------ Python testleri

fn release() -> Value {
    let dl = format!("{}v1.3.0/", gu::DOWNLOAD_PREFIX);
    json!({
        "tag_name": "v1.3.0", "draft": false, "prerelease": false,
        "html_url": format!("https://github.com/{}/releases/tag/v1.3.0", gu::REPO),
        "body": "Yenilikler",
        "assets": [{"name": "KendiDPI.exe", "size": 5002, "browser_download_url": format!("{dl}KendiDPI.exe"),
                    "digest": format!("sha256:{}", "ab".repeat(32))},
                   {"name": "Ayarlayici.exe", "size": 1, "browser_download_url": format!("{dl}Ayarlayici.exe")}]
    })
}

#[test]
fn versions() {
    assert_eq!(gu::parse_version("v1.2"), [1, 2, 0]);
    assert_eq!(gu::parse_version("1.2.0"), [1, 2, 0]);
    assert_eq!(gu::parse_version("Kendi DPI v1.10.3"), [1, 10, 3]);
    assert_eq!(gu::parse_version(""), [0, 0, 0]);
    assert_eq!(gu::parse_version("sürüm yok"), [0, 0, 0]);
    assert!(gu::is_newer("v1.3.0", "1.2") && gu::is_newer("1.10", "1.9"));
    assert!(!gu::is_newer("v1.2.0", "1.2") && !gu::is_newer("1.1.9", "1.2"));
}

#[test]
fn parse_release() {
    let sha = "ab".repeat(32);
    let dl = format!("{}v1.3.0/", gu::DOWNLOAD_PREFIX);
    let s = gu::parse_release(&release()).unwrap();
    assert_eq!((s.version.as_str(), s.tag.as_str(), s.sha256.as_deref()), ("1.3.0", "v1.3.0", Some(sha.as_str())));
    assert_eq!((s.url, s.notes.as_str()), (format!("{dl}KendiDPI.exe"), "Yenilikler"));
    let with = |k: &str, v: Value| {
        let mut r = release();
        r[k] = v;
        gu::parse_release(&r)
    };
    assert!(with("draft", json!(true)).is_none());
    assert!(with("prerelease", json!(true)).is_none());
    assert!(with("tag_name", json!("son")).is_none());
    assert!(gu::parse_release(&json!({})).is_none() && gu::parse_release(&Value::Null).is_none());
    // başka bir yerden indirme adresi: reddedilir
    let mut bad = release();
    bad["assets"][0]["browser_download_url"] = json!("https://kotu.example/KendiDPI.exe");
    assert!(gu::parse_release(&bad).is_none());
    // özet yoksa ve SHA256SUMS da yoksa önerilmez
    let mut nod = release();
    nod["assets"][0].as_object_mut().unwrap().remove("digest");
    assert!(gu::parse_release(&nod).is_none());
    // özet yok ama SHA256SUMS.txt var: indirirken oradan okunur
    nod["assets"].as_array_mut().unwrap()
        .push(json!({"name": "SHA256SUMS.txt", "browser_download_url": format!("{dl}SHA256SUMS.txt")}));
    let s = gu::parse_release(&nod).unwrap();
    assert_eq!((s.sha256, s.sums_url), (None, Some(format!("{dl}SHA256SUMS.txt"))));
    // bozuk digest yok sayılır
    let mut weird = release();
    weird["assets"][0]["digest"] = json!("sha256:zzz");
    assert!(gu::parse_release(&weird).is_none());
}

#[test]
fn parse_sums() {
    let sha = "ab".repeat(32);
    let text = format!("{}  Ayarlayici.exe\n{} *KendiDPI.exe\n", "a".repeat(64), sha.to_uppercase());
    assert_eq!(gu::parse_sums(&text, gu::ASSET), Some(sha));
    assert_eq!(gu::parse_sums("bozuk satır\n", gu::ASSET), None);
}

#[test]
fn should_offer() {
    let s = gu::parse_release(&release()).unwrap();
    let now = 1000.0;
    assert!(gu::should_offer(&s, "1.2", "", 0.0, now, false));
    assert!(!gu::should_offer(&s, "1.3", "", 0.0, now, false)); // zaten güncel
    assert!(!gu::should_offer(&s, "1.2", "1.3.0", 0.0, now, false)); // atlandı
    assert!(gu::should_offer(&s, "1.2", "1.2.5", 0.0, now, false)); // başka sürüm atlanmıştı
    assert!(!gu::should_offer(&s, "1.2", "", now + 60.0, now, false)); // "sonra" süresi dolmadı
    assert!(gu::should_offer(&s, "1.2", "1.3.0", now + 60.0, now, true)); // elle denetleme
}

#[test]
fn settings_testi() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("ayarlar.json");
    let mut s = Settings::load(&p);
    assert!(s.bool("tray_on_close") && s.strings("hotspot_ssids").is_empty());
    s.add_usage(100, "2026-12-01");
    s.add_usage(50, "2026-12-01");
    s.mark_ssid("Telefon", true).unwrap();
    s.mark_ssid("Telefon", false).unwrap(); // diğer listeye geçer
    s.set("tray_on_close", json!(false));
    s.save().unwrap();
    let mut s2 = Settings::load(&p);
    assert_eq!(s2.get("usage"), &json!({"2026-12-01": 150}));
    assert!(s2.strings("hotspot_ssids").is_empty());
    assert_eq!(s2.strings("not_hotspot_ssids"), ["Telefon"]);
    assert!(!s2.bool("tray_on_close"));
    // bozuk / yanlış tipli değerler varsayılana döner; nesne olmayan JSON da (Python'da çöküyordu)
    std::fs::write(&p, r#"{"tray_on_close": "evet", "bilinmeyen": 1}"#).unwrap();
    assert!(Settings::load(&p).bool("tray_on_close"));
    std::fs::write(&p, "[]").unwrap();
    assert!(Settings::load(&p).bool("tray_on_close"));
    for i in 0..40 {
        let day = if i < 31 { format!("2026-01-{:02}", i + 1) } else { format!("2026-02-{:02}", i - 30) };
        s2.add_usage(1, &day);
    }
    assert_eq!(s2.get("usage").as_object().unwrap().len(), settings::KEEP_DAYS);
}

#[test]
fn verdict_testi() {
    assert_eq!(verdict(false, false, None, None, true, None).0, "noaddr");
    assert_eq!(verdict(true, false, Some(false), None, true, None).0, "ip");
    assert_eq!(verdict(true, true, Some(true), Some(true), false, None).0, "open");
    assert!(verdict(true, true, Some(true), Some(true), false, None).1.contains("DNS de engelli"));
    assert_eq!(verdict(true, false, Some(true), Some(false), true, Some("2,sni ters")),
               ("fixed", "DPI engeli, aşıldı (2,sni ters).".to_string()));
    assert_eq!(verdict(true, false, Some(true), Some(false), false, None).0, "dpi_off");
    assert_eq!(verdict(true, false, Some(true), Some(false), true, None).0, "vpn");
}

#[test]
fn yeni_ayarlar_yalniz_degisince_yazilir() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("ayarlar.json");
    let mut s = Settings::load(&p);
    s.save().unwrap();
    assert!(!std::fs::read_to_string(&p).unwrap().contains("quic"));
    s.set("quic", json!("hepsi"));
    s.set("dns_istisna", json!(["banka.com"]));
    s.save().unwrap();
    let mut s = Settings::load(&p);
    assert_eq!((s.str("quic"), s.strings("dns_istisna")), ("hepsi", vec!["banka.com".to_string()]));
    s.set("quic", json!("liste"));
    s.save().unwrap();
    assert!(!std::fs::read_to_string(&p).unwrap().contains("quic"));
}
