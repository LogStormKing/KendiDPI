//! Testler için ortak yardımcılar: altın verileri okuma, hex, test paketleri.
#![allow(dead_code)]

use serde_json::Value;

pub fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap()
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn h(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap())
}

pub fn opt_usize(v: &Value) -> Option<usize> {
    v.as_u64().map(|x| x as usize)
}

pub fn strs(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}

/// Python testlerindeki `ipv4_tcp` ile aynı paket.
pub fn ipv4_tcp(payload: &[u8], ttl: u8, seq: u32, dst: [u8; 4]) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&50000u16.to_be_bytes());
    tcp.extend_from_slice(&443u16.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&1u32.to_be_bytes());
    tcp.extend_from_slice(&[5 << 4, 0x18]);
    tcp.extend_from_slice(&64240u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]);
    let total = (20 + tcp.len() + payload.len()) as u16;
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&[0x12, 0x34, 0x40, 0, ttl, 6, 0, 0, 192, 168, 42, 10]);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&tcp);
    p.extend_from_slice(payload);
    kendidpi_core::packet::fix_checksums(&mut p);
    p
}

/// Python testlerindeki `ipv6_tcp` ile aynı paket.
pub fn ipv6_tcp(payload: &[u8], hop: u8, seq: u32, dst: std::net::Ipv6Addr) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&50001u16.to_be_bytes());
    tcp.extend_from_slice(&443u16.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&1u32.to_be_bytes());
    tcp.extend_from_slice(&[5 << 4, 0x18]);
    tcp.extend_from_slice(&64240u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]);
    let mut p = (6u32 << 28).to_be_bytes().to_vec();
    p.extend_from_slice(&((tcp.len() + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[6, hop]);
    p.extend_from_slice(&"2a02:ff0::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&tcp);
    p.extend_from_slice(payload);
    kendidpi_core::packet::fix_checksums(&mut p);
    p
}
