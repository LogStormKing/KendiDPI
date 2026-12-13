//! PAC dosyası: iPhone'da Wi-Fi → Proxy → Otomatik → `http://<paylaşan>:8080/proxy.pac`.
//! Yerel adresler doğrudan, gerisi proxy'den.
//!
//! Bilerek `dnsResolve()` KULLANMIYORUZ: o, iPhone'un DNS'i hotspot'tan doğrudan sormasına
//! yol açar (sızıntı). Sadece adres metnine bakıyoruz; çözümleme paylaşanda olur.

use std::net::Ipv4Addr;

pub fn render(ip: Ipv4Addr, port: u16) -> String {
    format!(
        r#"function FindProxyForURL(url, host) {{
  if (isPlainHostName(host) ||
      shExpMatch(host, "*.local") ||
      shExpMatch(host, "10.*") ||
      shExpMatch(host, "192.168.*") ||
      shExpMatch(host, "127.*"))
    return "DIRECT";
  return "SOCKS5 {ip}:{port}; SOCKS {ip}:{port}; PROXY {ip}:{port}";
}}
"#
    )
}
