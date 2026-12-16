//! Python `siteler.py` karşılığı: altın veriler (tests/fixtures/siteler.json) ve
//! `kaynak/tests/test_siteler.py`'deki 8 testin karşılıkları, strateji deposu.

mod common;
use common::*;
use kendidpi_core::domains as s;
use kendidpi_core::strategy::{StrategyStore, STRATEGIES};
use serde_json::{json, Value};
use std::path::Path;

const SAMPLE: &str = "# başlık yorumu\n\n# --- Discord ---\ndiscord.com\ndiscord.gg\n\n\
                      # --- Kendi eklemelerin ---\nroblox.com\n";

fn tmp_with(text: Option<&str>) -> (tempfile::TempDir, std::path::PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("domains.txt");
    if let Some(t) = text {
        std::fs::write(&p, t).unwrap();
    }
    (d, p)
}

/// Python'un `open(p, encoding="utf-8").read()`'i gibi: \r\n ve \r → \n.
fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap().replace("\r\n", "\n").replace('\r', "\n")
}

// ------------------------------------------------------------------ altın veriler

#[test]
fn altin_normalize_base_find_group() {
    let f = fixture("siteler.json");
    for c in f["normalize"].as_array().unwrap() {
        let inp = c["in"].as_str().unwrap();
        assert_eq!(s::normalize(inp).as_deref(), c["out"].as_str(), "normalize({inp:?})");
    }
    for c in f["base_domain"].as_array().unwrap() {
        assert_eq!(s::base_domain(c["in"].as_str().unwrap()), c["out"].as_str().unwrap());
    }
    for c in f["find_preset"].as_array().unwrap() {
        assert_eq!(s::find_preset(c["in"].as_str().unwrap()), c["out"].as_str());
    }
    let seen: Vec<(String, u64)> = f["group_seen"]["in"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x[0].as_str().unwrap().to_string(), x[1].as_u64().unwrap()))
        .collect();
    let got: Vec<Value> =
        s::group_seen(&seen).into_iter().map(|(b, t, subs)| json!([b, t, subs])).collect();
    assert_eq!(Value::Array(got), f["group_seen"]["out"]);
}

#[test]
fn altin_hazir_listeler_ve_stratejiler() {
    let f = fixture("siteler.json");
    let presets: Vec<Value> = s::PRESETS.iter().map(|(k, v)| json!([k, v])).collect();
    assert_eq!(Value::Array(presets), f["presets"]);
    let strats: Vec<Value> =
        STRATEGIES.iter().map(|x| json!([x.name, x.split, x.disorder])).collect();
    assert_eq!(Value::Array(strats), f["strategies"]);
}

#[test]
fn altin_dosya_senaryolari() {
    let f = fixture("siteler.json");
    for sc in f["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        let (d, p) = tmp_with(sc["initial"].as_str());
        for (i, st) in sc["steps"].as_array().unwrap().iter().enumerate() {
            let op = &st["op"];
            let what = format!("{name} / adım {i} ({})", op[0]);
            let result = match op[0].as_str().unwrap() {
                "add" => {
                    let (a, k) = s::add_domains(&p, &strs(&op[1]), op[2].as_str().unwrap()).unwrap();
                    json!([a, k])
                }
                "remove" => json!(s::remove_domains(&p, &strs(&op[1])).unwrap()),
                "status" => Value::Array(
                    s::preset_status(&p).unwrap().into_iter().map(|(n, a, b)| json!([n, a, b])).collect(),
                ),
                "sections" => Value::Array(
                    s::read_sections(&p).into_iter().map(|(n, ds)| json!([n, ds])).collect(),
                ),
                "export" => {
                    let out = d.path().join("out.txt");
                    let names = op[1].as_array().map(|_| strs(&op[1]));
                    let n = s::export_sections(&p, &out, names.as_deref()).unwrap();
                    json!([n, read(&out)])
                }
                "import" => {
                    let src = d.path().join("src.txt");
                    std::fs::write(&src, op[1].as_str().unwrap()).unwrap();
                    Value::Array(
                        s::import_file(&p, &src).unwrap().into_iter().map(|(a, b, c)| json!([a, b, c])).collect(),
                    )
                }
                other => panic!("bilinmeyen işlem {other}"),
            };
            assert_eq!(result, st["result"], "{what}: sonuç");
            let text = p.exists().then(|| read(&p));
            assert_eq!(text.as_deref(), st["text"].as_str(), "{what}: dosya metni");
            assert_eq!(json!(s::read_domains(&p).unwrap()), st["domains"], "{what}: alan adları");
        }
    }
}

// ------------------------------------------------------------------ Python testleri

#[test]
fn normalize() {
    assert_eq!(s::normalize("https://www.Roblox.com/games/123?x=1").as_deref(), Some("roblox.com"));
    assert_eq!(s::normalize("*.rbxcdn.com").as_deref(), Some("rbxcdn.com"));
    assert_eq!(s::normalize("cdn.site.net:443").as_deref(), Some("cdn.site.net"));
    assert_eq!(s::normalize("http://user@site.org/a").as_deref(), Some("site.org"));
    assert!(s::normalize("ekşi.com").unwrap().starts_with("xn--"));
    for bad in ["", "roblox", "1.2.3.4", "a..com", "-a.com", "has space.com"] {
        assert_eq!(s::normalize(bad), None, "{bad}");
    }
}

#[test]
fn base_domain() {
    assert_eq!(s::base_domain("apis.roblox.com"), "roblox.com");
    assert_eq!(s::base_domain("roblox.com"), "roblox.com");
    assert_eq!(s::base_domain("cdn.site.com.tr"), "site.com.tr");
    assert_eq!(s::base_domain("a.b.co.uk"), "b.co.uk");
    assert_eq!(s::base_domain("x.io"), "x.io");
}

#[test]
fn add_into_existing_section() {
    let (_d, p) = tmp_with(Some(SAMPLE));
    let (added, skipped) =
        s::add_domains(&p, &["site.com", "apis.roblox.com", "site.com"], s::CUSTOM_SECTION).unwrap();
    assert_eq!((added, skipped), (vec!["site.com".to_string()], vec!["apis.roblox.com".to_string()]));
    let text = read(&p);
    let lines: Vec<&str> = text.lines().collect();
    let i = lines.iter().position(|l| *l == "# --- Kendi eklemelerin ---").unwrap();
    assert_eq!(lines[i + 1..i + 3], ["roblox.com", "site.com"]);
    assert_eq!(s::read_domains(&p).unwrap(), ["discord.com", "discord.gg", "roblox.com", "site.com"]);
}

#[test]
fn add_new_section_and_middle_section() {
    let (_d, p) = tmp_with(Some(SAMPLE));
    s::add_domains(&p, &["x.com", "twimg.com"], "X (Twitter)").unwrap();
    s::add_domains(&p, &["discord.media"], "Discord").unwrap();
    let text = read(&p);
    assert!(text.ends_with("# --- X (Twitter) ---\nx.com\ntwimg.com\n"));
    assert!(text.contains("discord.gg\ndiscord.media\n\n# --- Kendi"));
}

#[test]
fn add_preset_skips_existing() {
    let (_d, p) = tmp_with(Some(SAMPLE));
    let (added, skipped) = s::add_domains(&p, s::preset("Roblox").unwrap(), "Roblox").unwrap();
    assert!(skipped.contains(&"roblox.com".to_string()) && added.contains(&"rbxcdn.com".to_string()));
    let st = s::preset_status(&p).unwrap();
    let (_, have, total) = st.iter().find(|x| x.0 == "Roblox").unwrap();
    assert_eq!(have, total);
}

#[test]
fn remove_and_empty_section() {
    let (_d, p) = tmp_with(Some(SAMPLE));
    assert_eq!(s::remove_domains(&p, &["roblox.com"]).unwrap(), ["roblox.com"]);
    let text = read(&p);
    assert!(!text.contains("Kendi eklemelerin") && text.contains("discord.gg"));
    assert!(s::remove_domains(&p, &["nothere.com"]).unwrap().is_empty());
}

#[test]
fn missing_file_created() {
    let (_d, p) = tmp_with(None);
    let (added, _) = s::add_domains(&p, &["site.com"], s::CUSTOM_SECTION).unwrap();
    assert_eq!(added, ["site.com"]);
    assert_eq!(s::read_domains(&p).unwrap(), ["site.com"]);
}

#[test]
fn find_preset_and_group() {
    assert_eq!(s::find_preset("roblox"), Some("Roblox"));
    assert_eq!(s::find_preset("X"), Some("X (Twitter)"));
    assert_eq!(s::find_preset("yok"), None);
    let g = s::group_seen(&[
        ("apis.roblox.com".into(), 5),
        ("roblox.com".into(), 1),
        ("c.rbxcdn.com".into(), 2),
    ]);
    assert_eq!(g[0], ("roblox.com".into(), 6, vec!["apis.roblox.com".into(), "roblox.com".into()]));
    assert_eq!(g[1].0, "rbxcdn.com");
}

// ------------------------------------------------------------------ strateji deposu

#[test]
fn strateji_deposu() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("stratejiler.json");
    let mut st = StrategyStore::new(&p);
    assert_eq!(st.lookup("discord.com"), None);
    st.set("Discord.com", Some("2,sni"), true).unwrap();
    st.set("cdn.discord.com", Some("1,midsni"), false).unwrap();
    // Python'un json.dump(indent=1, sort_keys=True) çıktısıyla aynı biçim
    assert_eq!(
        read(&p),
        "{\n \"cdn.discord.com\": {\n  \"disorder\": false,\n  \"split\": \"1,midsni\"\n },\n \
         \"discord.com\": {\n  \"disorder\": true,\n  \"split\": \"2,sni\"\n }\n}"
    );
    assert_eq!(st.lookup("GATEWAY.discord.com."), Some(("2,sni".into(), true)));
    assert_eq!(st.lookup("a.cdn.discord.com"), Some(("1,midsni".into(), false))); // en uzun eşleşme
    assert_eq!(st.lookup("notdiscord.com"), None);
    st.set("cdn.discord.com", None, false).unwrap();
    assert_eq!(st.lookup("a.cdn.discord.com"), Some(("2,sni".into(), true)));

    // Bozuk kayıtlar atlanır; ek alanlar korunur; disorder Python'daki bool() gibi
    std::fs::write(&p, r#"{"A.com": {"split": "1", "disorder": 1, "not": "x"}, "b.com": {"split": 5}, "c.com": 3}"#)
        .unwrap();
    let mut st = StrategyStore::new(&p);
    assert_eq!(st.lookup("a.com"), Some(("1".into(), true)));
    assert_eq!(st.lookup("b.com"), None);
    st.set("d.com", Some("2"), false).unwrap();
    let v: Value = serde_json::from_str(&read(&p)).unwrap();
    assert_eq!(v, json!({"a.com": {"split": "1", "disorder": 1, "not": "x"},
                         "d.com": {"split": "2", "disorder": false}}));

    std::fs::write(&p, "bozuk json").unwrap();
    assert_eq!(StrategyStore::new(&p).lookup("a.com"), None);
}
