//! Ayarlar. Android'de Kotlin → JNI ile, PC'de komut satırından doldurulur.

use crate::policy::Cidr4;
use std::net::Ipv4Addr;

/// Wake lock politikası. Pil ölçümünde A/B karşılaştırma yapabilmek için ayar olarak duruyor.
/// Varsayılan `OnlyWhenActive`; `Always` eski Java davranışı (karşılaştırma için).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WakeLockPolicy {
    Always,
    #[default]
    OnlyWhenActive,
    Never,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Proxy SADECE bu adrese bind olur (hotspot arayüzünün IP'si). 0.0.0.0 KULLANMA:
    /// yoksa mobil veri arayüzünden de erişilebilir olur.
    pub bind_ip: Ipv4Addr,
    pub port: u16,
    /// İzinli istemci alt ağı (hotspot).
    pub allowed_subnet: Cidr4,
    /// ClientHello bölme açık mı?
    pub dpi_split: bool,
    /// Öğrenilen ClientHello bölme stratejileri burada saklanır (None = sadece bellekte).
    pub strategy_file: Option<std::path::PathBuf>,
    pub wake_lock: WakeLockPolicy,
}

impl ServerConfig {
    /// PC'de test için: localhost'a bind, sadece 127.0.0.0/8 istemci.
    pub fn local_test() -> Self {
        Self {
            bind_ip: Ipv4Addr::LOCALHOST,
            port: crate::DEFAULT_PORT,
            allowed_subnet: Cidr4::new(Ipv4Addr::new(127, 0, 0, 0), 8),
            dpi_split: true,
            strategy_file: None,
            wake_lock: WakeLockPolicy::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Paylaşan telefonun proxy adresi.
    pub server_ip: Ipv4Addr,
    pub server_port: u16,
    /// Fake-DNS havuzu. 198.18.0.0/15 = RFC 2544 test aralığı, gerçek trafikte kullanılmaz.
    /// tun arayüzü de bu aralıkta: .1 = tun adresi, .2 = DNS sunucusu, .3+ = sahte IP'ler.
    pub fake_dns_pool: Cidr4,
    /// tun arayüzünün kendi adresi (Kotlin `addAddress`).
    pub tun_addr: Ipv4Addr,
    /// Uygulamaların DNS sorduğu adres (Kotlin `addDnsServer`). tun adresinden FARKLI olmalı:
    /// yoksa çekirdek paketi tun'a değil kendine (lo) teslim eder.
    pub dns_addr: Ipv4Addr,
    /// Tünel MTU.
    pub mtu: u16,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_ip: Ipv4Addr::new(192, 168, 43, 1),
            server_port: crate::DEFAULT_PORT,
            fake_dns_pool: Cidr4::new(Ipv4Addr::new(198, 18, 0, 0), 15),
            tun_addr: Ipv4Addr::new(198, 18, 0, 1),
            dns_addr: Ipv4Addr::new(198, 18, 0, 2),
            mtu: 1500,
        }
    }
}
