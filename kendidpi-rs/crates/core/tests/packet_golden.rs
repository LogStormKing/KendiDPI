//! Altın veri testleri: Python (`kaynak/packetlib.py`) ne üretiyorsa Rust da bayt bayt aynısını
//! üretmeli. Veriler: tests/fixtures/packet.json (uret.py ile üretilir).

mod common;
use common::*;
use kendidpi_core::{dns, packet as pk, tls};
use serde_json::Value;

fn hello_matches(case: &Value, what: &str) {
    let payload = h(&case["payload"]);
    let got = tls::parse_client_hello(&payload);
    let want = tls::HelloInfo {
        is_client_hello: case["is_client_hello"].as_bool().unwrap(),
        sni: case["sni"].as_str().map(String::from),
        sni_offset: opt_usize(&case["sni_offset"]),
        truncated: case["truncated"].as_bool().unwrap(),
    };
    assert_eq!(got, want, "{what}: {}", hex(&payload));
}

#[test]
fn altin_client_hello() {
    let f = fixture("packet.json");
    for host in f["hellos"].as_array().unwrap() {
        for case in host["cases"].as_array().unwrap() {
            hello_matches(case, host["host"].as_str().unwrap());
        }
    }
}

#[test]
fn altin_bozuk_girdiler() {
    let f = fixture("packet.json");
    let junk = f["junk"].as_array().unwrap();
    assert!(junk.len() >= 700);
    for case in junk {
        hello_matches(case, "çöp");
    }
}

#[test]
fn altin_bolme() {
    let f = fixture("packet.json");
    let max = f["max_segment_payload"].as_u64().unwrap() as usize;
    assert_eq!(max, pk::MAX_SEGMENT_PAYLOAD);
    for case in f["splits"].as_array().unwrap() {
        let pkt = h(&case["packet"]);
        let t = pk::parse_tcp(&pkt).unwrap();
        let payload = t.payload(&pkt);
        let hello = tls::parse_client_hello(payload);
        let spec = strs(&case["spec"]);
        let sni_len = hello.sni.as_deref().unwrap_or("xx").chars().count();
        let pos = tls::resolve_split_positions(&spec, t.payload_len, hello.sni_offset, sni_len);
        let want_pos: Vec<usize> =
            case["positions"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as usize).collect();
        assert_eq!(pos, want_pos, "{spec:?}");
        let pieces: Vec<String> =
            pk::split_tcp_packet(&pkt, &pos, max).iter().map(|p| hex(p)).collect();
        assert_eq!(pieces, strs(&case["pieces"]), "{spec:?}");
    }
}

#[test]
fn altin_bolme_noktalari() {
    let f = fixture("packet.json");
    for c in f["positions"].as_array().unwrap() {
        let spec = strs(&c["spec"]);
        let got = tls::resolve_split_positions(
            &spec,
            c["payload_len"].as_u64().unwrap() as usize,
            opt_usize(&c["sni_offset"]),
            c["sni_len"].as_u64().unwrap() as usize,
        );
        let want: Vec<usize> =
            c["out"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as usize).collect();
        assert_eq!(got, want, "{spec:?}");
    }
}

#[test]
fn altin_ttl_yerel_checksum() {
    let f = fixture("packet.json");
    for c in f["set_ttl"].as_array().unwrap() {
        let mut p = h(&c["packet"]);
        pk::set_ttl(&mut p, c["ttl"].as_u64().unwrap() as u8);
        assert_eq!(hex(&p), c["out"].as_str().unwrap());
    }
    for c in f["local"].as_array().unwrap() {
        let p = h(&c["packet"]);
        let ip = pk::parse_ip(&p).unwrap();
        assert_eq!(pk::is_local_destination(&p), c["local"].as_bool().unwrap(), "{}", ip.dst);
    }
    for c in f["checksums"].as_array().unwrap() {
        let mut p = h(&c["packet"]);
        pk::fix_checksums(&mut p);
        assert_eq!(hex(&p), c["out"].as_str().unwrap());
        assert!(pk::checksums_ok(&p));
    }
}

#[test]
fn altin_ayristirma() {
    let f = fixture("packet.json");
    for c in f["parsed"].as_array().unwrap() {
        let p = h(&c["packet"]);
        let ip = pk::parse_ip(&p);
        assert_eq!(ip.is_none(), c["ip"].is_null(), "{}", c["packet"]);
        if let Some(ip) = ip {
            let w = &c["ip"];
            assert_eq!(u64::from(ip.version), w["version"].as_u64().unwrap());
            assert_eq!(ip.header_len as u64, w["header_len"].as_u64().unwrap());
            assert_eq!(u64::from(ip.proto), w["proto"].as_u64().unwrap());
            assert_eq!(ip.src.to_string(), w["src"].as_str().unwrap());
            assert_eq!(ip.dst.to_string(), w["dst"].as_str().unwrap());
            assert_eq!(u64::from(ip.ttl), w["ttl"].as_u64().unwrap());
            assert_eq!(ip.total_len as u64, w["total_len"].as_u64().unwrap());
        }
        let t = pk::parse_tcp(&p);
        assert_eq!(t.is_none(), c["tcp"].is_null());
        if let Some(t) = t {
            let w = &c["tcp"];
            for (got, key) in [
                (t.offset as u64, "offset"), (t.header_len as u64, "header_len"),
                (u64::from(t.src_port), "src_port"), (u64::from(t.dst_port), "dst_port"),
                (u64::from(t.seq), "seq"), (u64::from(t.flags), "flags"),
                (t.payload_offset as u64, "payload_offset"), (t.payload_len as u64, "payload_len"),
            ] {
                assert_eq!(got, w[key].as_u64().unwrap(), "{key}");
            }
        }
        let u = pk::parse_udp(&p);
        assert_eq!(u.is_none(), c["udp"].is_null());
        if let Some(u) = u {
            let w = &c["udp"];
            assert_eq!(u64::from(u.src_port), w["src_port"].as_u64().unwrap());
            assert_eq!(u64::from(u.dst_port), w["dst_port"].as_u64().unwrap());
            assert_eq!(hex(&u.payload), w["payload"].as_str().unwrap());
        }
    }
}

#[test]
fn altin_dns() {
    let f = fixture("packet.json");
    for c in f["dns_replies"].as_array().unwrap() {
        let r = pk::build_udp_reply(&h(&c["query_packet"]), &h(&c["answer"])).unwrap();
        assert_eq!(hex(&r), c["reply"].as_str().unwrap());
    }
    for c in f["dns_msgs"].as_array().unwrap() {
        let m = h(&c["msg"]);
        assert_eq!(u64::from(dns::dns_min_ttl(&m, 60)), c["min_ttl"].as_u64().unwrap());
        let a: Vec<String> = dns::parse_dns_a_records(&m).iter().map(|x| x.to_string()).collect();
        assert_eq!(a, strs(&c["a"]));
        assert_eq!(dns::dns_question_key(&m).map(hex), c["key"].as_str().map(String::from));
    }
    for c in f["dns_queries"].as_array().unwrap() {
        let q = dns::build_dns_query(
            c["name"].as_str().unwrap(),
            c["qtype"].as_u64().unwrap() as u16,
            c["qid"].as_u64().unwrap() as u16,
        );
        assert_eq!(hex(&q), c["out"].as_str().unwrap());
    }
}
