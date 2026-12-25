//! Listedeki bir site neden açılmıyor? Engelin türünü bulur, açan bölme yöntemini kaydeder.

use crate::doh::DohResolver;
use crate::system::tls_head_check;
use crate::workers::{StrategyOverride, StrategyOverrides};
use kendidpi_core::dns::{build_dns_query, parse_dns_a_records};
use kendidpi_core::strategy::{verdict, StrategyStore, STRATEGIES};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Mutex;
use std::time::Duration;

/// Türk Telekom engel sayfası
const ENGEL_IP: [&str; 2] = ["195.175.254.2", "2a01:358:4014:a00::3"];
const SURE: Duration = Duration::from_secs(6);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sonuc {
    pub alan: String,
    /// `noaddr`, `dns`, `ip`, `open`, `fixed`, `dpi_off`, `vpn`
    pub kod: &'static str,
    pub metin: String,
    /// Açan yöntemin adı
    pub yontem: Option<&'static str>,
    pub dns_engelli: bool,
}

pub fn sistem_ipleri(ad: &str) -> Vec<IpAddr> {
    (ad, 443).to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default()
}

pub fn engel_sayfasi_mi(ipler: &[IpAddr]) -> bool {
    ipler.iter().any(|ip| ENGEL_IP.contains(&ip.to_string().as_str()))
}

/// `ad`ı 1.1.1.1'e şifresiz (UDP 53) sorar: operatörün araya girip girmediği böyle anlaşılır.
pub fn duz_dns(ad: &str, sure: Duration) -> std::io::Result<Vec<Ipv4Addr>> {
    let sk = UdpSocket::bind("0.0.0.0:0")?;
    sk.set_read_timeout(Some(sure))?;
    sk.connect("1.1.1.1:53")?;
    sk.send(&build_dns_query(ad, 1, 0x4242))?;
    let mut buf = [0u8; 4096];
    let n = sk.recv(&mut buf)?;
    Ok(parse_dns_a_records(&buf[..n]))
}

pub fn doh(r: &DohResolver, ad: &str) -> std::io::Result<Vec<Ipv4Addr>> {
    r.resolve(&build_dns_query(ad, 1, 0x4242)).map(|(m, _)| parse_dns_a_records(&m))
}

/// `yontem`i yalnız bu ad için geçici olarak zorlayıp HTTPS dener.
fn tls_dene(ad: &str, ip: Ipv4Addr, yontem: StrategyOverride, zorla: &Mutex<StrategyOverrides>) -> bool {
    let kilit = || zorla.lock().unwrap_or_else(|e| e.into_inner());
    kilit().insert(ad.to_lowercase(), yontem);
    let r = tls_head_check(ad, Some(ip), SURE);
    kilit().remove(&ad.to_lowercase());
    r.is_ok_and(|(ilk, _)| ilk.starts_with("HTTP/"))
}

/// Bağlanılabilen ilk adres (en çok iki adres denenir). HTTPS denemesi de bununla yapılmalı:
/// ilk adres kapalıysa site açıkken "açılmıyor" denirdi.
fn ilk_ulasilan(ipler: &[Ipv4Addr], baglan: impl Fn(Ipv4Addr) -> bool) -> Option<Ipv4Addr> {
    ipler.iter().take(2).copied().find(|ip| baglan(*ip))
}

/// Tek alan adını dener. Motor çalışıyorsa açan yöntem `kayit`a yazılır.
pub fn dene(alan: &str, r: &DohResolver, motor_acik: bool, zorla: &Mutex<StrategyOverrides>, kayit: &Mutex<StrategyStore>) -> Sonuc {
    let mut s = Sonuc { alan: alan.to_string(), ..Default::default() };
    let (mut ad, mut ipler) = (alan.to_string(), doh(r, alan));
    if matches!(&ipler, Ok(v) if v.is_empty()) {
        ad = format!("www.{alan}");
        ipler = doh(r, &ad);
    }
    let ipler = match ipler {
        Ok(v) => v,
        Err(e) => {
            // Python sürümü bunu "adresi yok" diye gösteriyordu
            s.kod = "dns";
            s.metin = format!("Şifreli DNS'e ulaşılamadı, adres bulunamadı ({e}). İnternet bağlantını denetle.");
            return s;
        }
    };
    let (mut tcp, mut duz) = (None, None);
    if !ipler.is_empty() {
        s.dns_engelli = engel_sayfasi_mi(&sistem_ipleri(&ad));
        let ulasilan = ilk_ulasilan(&ipler, |ip| TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), SURE).is_ok());
        tcp = Some(ulasilan.is_some());
        if let Some(ip) = ulasilan {
            let d = tls_dene(&ad, ip, StrategyOverride::None, zorla);
            duz = Some(d);
            if !d && motor_acik {
                for y in &STRATEGIES {
                    let o = StrategyOverride::Custom { split: y.split.to_string(), disorder: y.disorder };
                    if tls_dene(&ad, ip, o, zorla) {
                        s.yontem = Some(y.name);
                        // Varsayılan yöntem açıyorsa kayda gerek yok
                        let split = (y != &STRATEGIES[0]).then_some(y.split);
                        if let Err(e) = kayit.lock().unwrap_or_else(|e| e.into_inner()).set(alan, split, y.disorder) {
                            log::warn!("{alan}: yöntem kaydedilemedi: {e}");
                        }
                        break;
                    }
                }
            }
        }
    }
    (s.kod, s.metin) = verdict(!ipler.is_empty(), s.dns_engelli, tcp, duz, motor_acik, s.yontem);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulasilan_adres_denenir() {
        let ip = |n| Ipv4Addr::new(192, 0, 2, n);
        assert_eq!(ilk_ulasilan(&[ip(1), ip(2)], |i| i == ip(2)), Some(ip(2)));
        assert_eq!(ilk_ulasilan(&[ip(1), ip(2), ip(3)], |i| i == ip(3)), None);
        assert_eq!(ilk_ulasilan(&[], |_| true), None);
    }
}
