//! Python `ag.py`'nin saf kısmı: altın veriler (tests/fixtures/ag.json) ve
//! `test_ozellikler.py`'deki parse_netinfo, hotspot_reason, counter, usb_tethering, ttl_alarm.

mod common;
use common::*;
use kendidpi_core::hotspot::{self as ag, Counter, HopLimits, NetInfo};
use serde_json::{json, Value};

fn s(v: &Value) -> Option<String> {
    v.as_str().map(String::from)
}

fn info_json(i: &NetInfo) -> Value {
    json!({"gw": i.gw, "iface": i.iface, "rx": i.rx, "tx": i.tx, "ssid": i.ssid})
}

#[test]
fn altin_ag() {
    let f = fixture("ag.json");
    for c in f["hotspot"].as_array().unwrap() {
        let i = &c["info"];
        let info = NetInfo { gw: s(&i["gw"]), ssid: s(&i["ssid"]), desc: s(&i["desc"]), ..Default::default() };
        let got = ag::hotspot_reason(&info, &strs(&c["marked"]), &strs(&c["unmarked"]));
        assert_eq!(got, c["out"].as_str(), "{c}");
    }
    for c in f["netinfo"].as_array().unwrap() {
        assert_eq!(info_json(&ag::parse_netinfo(c["text"].as_str().unwrap())), c["out"], "{}", c["text"]);
    }
    for c in f["fmt_bytes"].as_array().unwrap() {
        assert_eq!(ag::fmt_bytes(c[0].as_f64().unwrap_or(0.0)), c[1].as_str().unwrap());
    }
}

const NETSH_TR: &str = "\ngw=172.20.10.1\nif=Wi-Fi\nrx=1000\ntx=200\n\nSistemde 1 arabirim var:\n\n\
    Ad                     : Wi-Fi\n    Açıklama               : MediaTek Wi-Fi 6E MT7922\n\
    Durum                  : bağlı\n    SSID                   : Ornek iPhone\n\
    BSSID                  : aa:bb:cc:dd:ee:ff\n    Sinyal                 : 90%\n";

fn net(gw: Option<&str>, ssid: Option<&str>, desc: Option<&str>) -> NetInfo {
    NetInfo { gw: gw.map(Into::into), ssid: ssid.map(Into::into), desc: desc.map(Into::into), ..Default::default() }
}

const YOK: &[&str] = &[];

#[test]
fn parse_netinfo() {
    let i = ag::parse_netinfo(NETSH_TR);
    assert_eq!(info_json(&i), json!({"gw": "172.20.10.1", "iface": "Wi-Fi", "rx": 1000, "tx": 200,
                                     "ssid": "Ornek iPhone"}));
    assert_eq!(ag::parse_netinfo(""), NetInfo::default());
}

#[test]
fn hotspot_reason() {
    let r = |gw, ssid| ag::hotspot_reason(&net(gw, ssid, None), YOK, YOK);
    assert_eq!(r(Some("192.168.1.1"), Some("SUPERONLINE_1234")), None);
    assert_eq!(r(Some("172.20.10.1"), Some("SUPERONLINE_1234")), Some("iPhone hotspot adresi"));
    assert_eq!(r(Some("192.168.43.1"), Some("SUPERONLINE_1234")), Some("Android hotspot adresi"));
    assert_eq!(r(Some("192.168.1.1"), Some("Galaxy S24+ 1A2B")), Some("telefon adlı Wi-Fi"));
    let base = net(Some("192.168.1.1"), Some("SUPERONLINE_1234"), None);
    assert_eq!(ag::hotspot_reason(&base, &["SUPERONLINE_1234"], YOK), Some("işaretli ağ"));
    // kullanıcı "hotspot değil" dediyse tahmin geçersiz
    assert_eq!(ag::hotspot_reason(&net(Some("172.20.10.1"), Some("Ev"), None), YOK, &["Ev"]), None);
    assert_eq!(r(None, None), None);
}

#[test]
fn counter() {
    let i = |iface: Option<&str>, rx: Option<i64>, tx: Option<i64>| NetInfo {
        iface: iface.map(Into::into), rx, tx, ..Default::default()
    };
    let mut c = Counter::default();
    assert_eq!(c.update(&i(Some("Wi-Fi"), Some(100), Some(10))), 0);
    assert_eq!(c.update(&i(Some("Wi-Fi"), Some(600), Some(60))), 550);
    assert_eq!((c.rx, c.tx), (500, 50));
    assert_eq!(c.update(&i(Some("Ethernet"), Some(5), Some(5))), 0); // bağdaştırıcı değişti
    assert_eq!(c.update(&i(Some("Ethernet"), Some(1), Some(1))), 0); // sayaç sıfırlandı
    assert_eq!(c.update(&i(None, None, None)), 0);
    assert_eq!(ag::fmt_bytes(1536.0), "2 KB");
    assert_eq!(ag::fmt_bytes(3.0 * 1024f64.powi(3)), "3.0 GB");
}

#[test]
fn usb_tethering() {
    let r = |desc| ag::hotspot_reason(&net(Some("10.0.0.1"), None, desc), YOK, YOK);
    for d in ["Remote NDIS based Internet Sharing Device", "SAMSUNG Mobile USB Remote NDIS Network Device",
              "UsbNcm Host Device", "Apple Mobile Device Ethernet"] {
        assert_eq!(r(Some(d)), Some("USB tethering"), "{d}");
    }
    // telefon olmayan USB / kablolu bağdaştırıcılar hotspot sayılmaz
    for d in [Some("Realtek USB GbE Family Controller"), Some("Intel(R) Ethernet Connection I219-V"),
              Some("ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter"), None] {
        assert_eq!(r(d), None, "{d:?}");
    }
    assert_eq!(ag::hotspot_reason(&net(Some("192.168.42.129"), None, None), YOK, YOK),
               Some("Android USB tethering adresi"));
    // kullanıcı Wi-Fi'yi "hotspot değil" diye işaretlediyse açıklama da geçersiz
    assert_eq!(ag::hotspot_reason(&net(Some("10.0.0.1"), Some("Ev"), Some("Remote NDIS")), YOK, &["Ev"]), None);
}

#[test]
fn ttl_alarm() {
    let h = |a, b| HopLimits { ipv4: a, ipv6: b };
    assert_eq!(ag::ttl_state(h(Some(65), Some(65)), 65), Some(true));
    assert_eq!(ag::ttl_state(h(Some(128), Some(65)), 65), Some(false));
    assert_eq!(ag::ttl_state(h(Some(65), Some(128)), 65), Some(false));
    assert_eq!(ag::ttl_state(h(Some(65), None), 65), Some(true)); // IPv6 yoksa IPv4'e bakılır
    assert_eq!(ag::ttl_state(h(None, None), 65), None);
    assert!(ag::ttl_drifted(Some(true), Some(false))); // 65 -> 128: alarm
    assert!(!ag::ttl_drifted(None, Some(false))); // ilk okuma: alarm yok
    assert!(!ag::ttl_drifted(Some(false), Some(false)) && !ag::ttl_drifted(Some(true), Some(true)));
    assert!(!ag::ttl_drifted(Some(false), Some(true)));
    assert!(!ag::ttl_drifted(Some(true), None)); // okunamadı: alarm yok
}
