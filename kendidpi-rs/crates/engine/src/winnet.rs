//! Windows ağ bilgisi: varsayılan bağdaştırıcı, Wi-Fi adı, sayaçlar, ping, süreç adları.
//! Yalnız okur, hiçbir ağ ayarını değiştirmez; `netsh` / `powershell` başlatmaz.

use kendidpi_core::hotspot::{HopLimits, NetInfo};
use std::ffi::c_void;
use std::io;
use std::net::Ipv4Addr;
use std::ptr;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::NetworkManagement::WiFi::{WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKET_ADDRESS};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_PROP_VIRTUAL: u32 = 53; // WireGuard / Wintun
const IF_TYPE_WIFI: u32 = 71;
const IF_TYPE_TUNNEL: u32 = 131;

/// Çalışan (Up) bir bağdaştırıcı.
#[derive(Debug, Clone, Default)]
pub struct Bagdastirici {
    pub index: u32,
    pub index6: u32,
    pub ad: String,
    pub aciklama: String,
    /// `{GUID}`
    pub guid: String,
    pub tur: u32,
    pub ag_gecidi: Option<Ipv4Addr>,
    pub metrik: u32,
    pub luid: u64,
    pub dns_eki: String,
}

/// NUL sonlu UTF-16 metni okur.
///
/// # Safety
/// `p` NULL ya da NUL sonlu geçerli bir UTF-16 dizesi olmalı.
unsafe fn genis(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// # Safety
/// `sa` API'nin doldurduğu geçerli bir adres olmalı.
unsafe fn ipv4(sa: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
    if sa.lpSockaddr.is_null() || (*sa.lpSockaddr).sa_family != AF_INET {
        return None;
    }
    let s = &*sa.lpSockaddr.cast::<SOCKADDR_IN>();
    Some(Ipv4Addr::from(s.sin_addr.S_un.S_addr.to_ne_bytes()))
}

/// Çalışan tüm bağdaştırıcılar.
pub fn bagdastiricilar() -> io::Result<Vec<Bagdastirici>> {
    const BAYRAKLAR: u32 = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut boy = 32 * 1024u32;
    let mut buf: Vec<u64> = Vec::new(); // yapı 8 bayta hizalı olmalı
    let mut rc = 0;
    for _ in 0..4 {
        buf.resize(boy.div_ceil(8) as usize, 0);
        // SAFETY: `buf` en az `boy` bayt ve 8 bayt hizalı.
        rc = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC), BAYRAKLAR, ptr::null(), buf.as_mut_ptr().cast(), &mut boy)
        };
        if rc != 111 {
            break; // ERROR_BUFFER_OVERFLOW değil
        }
    }
    if rc == 232 {
        return Ok(Vec::new()); // ERROR_NO_DATA: hiç bağdaştırıcı yok
    }
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let mut out = Vec::new();
    let mut p: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();
    // SAFETY: API bağlı listeyi `buf` içine kurdu; `buf` döngü boyunca yaşıyor.
    unsafe {
        while let Some(a) = p.as_ref() {
            p = a.Next;
            if a.OperStatus != IfOperStatusUp {
                continue;
            }
            let mut ag_gecidi = None;
            let mut g = a.FirstGatewayAddress;
            while let Some(x) = g.as_ref() {
                ag_gecidi = ipv4(&x.Address).filter(|ip| !ip.is_unspecified());
                if ag_gecidi.is_some() {
                    break;
                }
                g = x.Next;
            }
            out.push(Bagdastirici {
                index: a.Anonymous1.Anonymous.IfIndex,
                index6: a.Ipv6IfIndex,
                ad: genis(a.FriendlyName),
                aciklama: genis(a.Description),
                guid: if a.AdapterName.is_null() {
                    String::new()
                } else {
                    std::ffi::CStr::from_ptr(a.AdapterName.cast()).to_string_lossy().to_uppercase()
                },
                tur: a.IfType,
                ag_gecidi,
                metrik: a.Ipv4Metric,
                luid: a.Luid.Value,
                dns_eki: genis(a.DnsSuffix),
            });
        }
    }
    Ok(out)
}

/// VPN tüneli gibi görünen bağdaştırıcı mı? PPP hem VPN hem de doğrudan modem bağlantısı
/// (PPPoE) olabilir: yalnız altında ağ geçitli başka bir bağlantı varsa VPN sayılır.
fn vpn_mi(b: &Bagdastirici, digerinde_gecit: bool) -> bool {
    const ADLAR: &[&str] = &[
        "wireguard", "wintun", "tap-windows", "openvpn", "tailscale", "zerotier", "vpn", "anyconnect", "fortinet",
        "globalprotect", "pulse secure", "warp",
    ];
    let d = format!("{} {}", b.aciklama, b.ad).to_lowercase();
    ADLAR.iter().any(|a| d.contains(a)) || b.tur == IF_TYPE_PROP_VIRTUAL || (b.tur == IF_TYPE_PPP && digerinde_gecit)
}

/// DNS işçisinin bildiği ağ durumu.
#[derive(Debug, Clone, Default)]
pub struct AgDurumu {
    /// VPN bağdaştırıcılarının arayüz numaraları
    pub vpn_arayuzleri: Vec<u32>,
    /// Bağlı ağların DNS son ekleri (`sirket.local`)
    pub dns_ekleri: Vec<String>,
}

impl AgDurumu {
    pub fn cikar(liste: &[Bagdastirici]) -> AgDurumu {
        let mut d = AgDurumu::default();
        for (i, b) in liste.iter().enumerate() {
            if b.tur == IF_TYPE_TUNNEL {
                continue; // Teredo / 6to4
            }
            let diger = liste.iter().enumerate().any(|(j, x)| j != i && x.tur != IF_TYPE_PPP && x.ag_gecidi.is_some());
            if vpn_mi(b, diger) {
                d.vpn_arayuzleri.extend([b.index, b.index6].iter().filter(|n| **n != 0));
            }
            let ek = b.dns_eki.trim().trim_matches('.').to_lowercase();
            // Ağın "com" ya da "com.tr" gibi bir ek bildirip tüm siteleri DoH dışına çıkarması engellenir
            if ek.contains('.') && !kendidpi_core::domains::is_public_suffix(&ek) && !d.dns_ekleri.contains(&ek) {
                d.dns_ekleri.push(ek);
            }
        }
        d
    }

    pub fn oku() -> AgDurumu {
        match bagdastiricilar() {
            Ok(l) => Self::cikar(&l),
            Err(e) => {
                log::debug!("Ağ bağdaştırıcıları okunamadı: {e}");
                AgDurumu::default()
            }
        }
    }
}

/// Varsayılan bağlantının bilgisi (en düşük metrikli, ağ geçidi olan bağdaştırıcı).
pub fn netinfo() -> io::Result<NetInfo> {
    let Some(b) = bagdastiricilar()?.into_iter().filter(|b| b.ag_gecidi.is_some()).min_by_key(|b| b.metrik) else {
        return Ok(NetInfo::default());
    };
    let (rx, tx) = match sayaclar(b.luid) {
        Some((r, t)) => (Some(r), Some(t)),
        None => (None, None),
    };
    Ok(NetInfo {
        gw: b.ag_gecidi.map(|g| g.to_string()),
        iface: Some(b.ad),
        rx,
        tx,
        ssid: if b.tur == IF_TYPE_WIFI { wifi_adi(&b.guid) } else { None },
        desc: Some(b.aciklama),
    })
}

fn sayaclar(luid: u64) -> Option<(i64, i64)> {
    // SAFETY: sıfırlanmış MIB_IF_ROW2 geçerlidir; API yalnız Luid alanını okuyup gerisini doldurur.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceLuid.Value = luid;
        (GetIfEntry2(&mut row) == 0)
            .then(|| (row.InOctets.min(i64::MAX as u64) as i64, row.OutOctets.min(i64::MAX as u64) as i64))
    }
}

type WlanOpen = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
type WlanEnum = unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WLAN_INTERFACE_INFO_LIST) -> u32;
type WlanQuery = unsafe extern "system" fn(
    HANDLE,
    *const windows_sys::core::GUID,
    i32,
    *const c_void,
    *mut u32,
    *mut *mut c_void,
    *mut i32,
) -> u32;
type WlanFree = unsafe extern "system" fn(*const c_void);
type WlanClose = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;

/// Bağdaştırıcının bağlı olduğu Wi-Fi adı. Windows 11 24H2+ konum izni yoksa SSID'yi
/// gizleyebilir; o zaman profil adına (genelde SSID ile aynı) düşülür. `wlanapi.dll` çalışma
/// anında yüklenir: Wi-Fi bileşeni olmayan Windows'ta program yine açılsın.
fn wifi_adi(guid: &str) -> Option<String> {
    use libloading::os::windows::{Library, LOAD_LIBRARY_SEARCH_SYSTEM32};
    // SAFETY: sistem DLL'i; imzalar wlanapi.h ile aynı. Dönen bellek WlanFreeMemory ile bırakılır.
    unsafe {
        let dll = Library::load_with_flags("wlanapi.dll", LOAD_LIBRARY_SEARCH_SYSTEM32).ok()?;
        let ac = dll.get::<WlanOpen>(b"WlanOpenHandle\0").ok()?;
        let listele = dll.get::<WlanEnum>(b"WlanEnumInterfaces\0").ok()?;
        let sor = dll.get::<WlanQuery>(b"WlanQueryInterface\0").ok()?;
        let birak = dll.get::<WlanFree>(b"WlanFreeMemory\0").ok()?;
        let kapat = dll.get::<WlanClose>(b"WlanCloseHandle\0").ok()?;
        let (mut h, mut surum): (HANDLE, u32) = (ptr::null_mut(), 0);
        if ac(2, ptr::null(), &mut surum, &mut h) != 0 {
            return None;
        }
        let mut sonuc = None;
        let mut liste: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
        if listele(h, ptr::null(), &mut liste) == 0 && !liste.is_null() {
            let ilk = ptr::addr_of!((*liste).InterfaceInfo).cast::<windows_sys::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO>();
            for i in 0..(*liste).dwNumberOfItems as usize {
                let bilgi = &*ilk.add(i);
                if guid_metni(&bilgi.InterfaceGuid) != guid {
                    continue;
                }
                let (mut boy, mut veri): (u32, *mut c_void) = (0, ptr::null_mut());
                // 7 = wlan_intf_opcode_current_connection
                if sor(h, &bilgi.InterfaceGuid, 7, ptr::null(), &mut boy, &mut veri, ptr::null_mut()) == 0 && !veri.is_null() {
                    let a = &*veri.cast::<WLAN_CONNECTION_ATTRIBUTES>();
                    let s = &a.wlanAssociationAttributes.dot11Ssid;
                    let ssid = String::from_utf8_lossy(&s.ucSSID[..(s.uSSIDLength as usize).min(32)]).trim().to_string();
                    let son = a.strProfileName.iter().position(|c| *c == 0).unwrap_or(a.strProfileName.len());
                    let profil = String::from_utf16_lossy(&a.strProfileName[..son]).trim().to_string();
                    sonuc = Some(ssid).filter(|x| !x.is_empty()).or(Some(profil).filter(|x| !x.is_empty()));
                    birak(veri);
                }
                break;
            }
            birak(liste.cast());
        }
        kapat(h, ptr::null());
        sonuc
    }
}

fn guid_metni(g: &windows_sys::core::GUID) -> String {
    let d = g.data4;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

/// Windows'un DNS belleğini boşaltır. Koruma başlamadan önce öğrenilmiş engel sayfası adresi orada kalırsa site,
/// süresi dolana kadar açılmaz. Yönetici yetkisi ister; yetki yoksa Windows hata vermeden hiçbir şey yapmaz.
pub fn dns_bellegini_bosalt() -> bool {
    #[link(name = "dnsapi", kind = "raw-dylib")]
    extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }
    // SAFETY: parametresi yok, her iş parçacığından çağrılabilir.
    unsafe { DnsFlushResolverCache() != 0 }
}

/// Sistemin varsayılan TTL'i (IPv4) ve hop limiti (IPv6), `netsh` çalıştırmadan.
pub fn hop_limits() -> HopLimits {
    let oku = |aile: u16| {
        // SAFETY: yapı API tarafından doldurulur.
        unsafe {
            let mut s: MIB_IPSTATS_LH = std::mem::zeroed();
            (GetIpStatisticsEx(&mut s, u32::from(aile)) == 0).then_some(s.dwDefaultTTL)
        }
    };
    HopLimits { ipv4: oku(AF_INET), ipv6: oku(AF_INET6) }
}

/// Çalışan süreçler: (pid, exe adı küçük harf).
pub fn surecler() -> io::Result<Vec<(u32, String)>> {
    // SAFETY: anlık görüntü tanıtıcısı aşağıda kapatılır; `dwSize` doldurulmuş durumda.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut out = Vec::new();
        let mut ok = Process32FirstW(h, &mut e);
        while ok != 0 {
            let n = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
            out.push((e.th32ProcessID, String::from_utf16_lossy(&e.szExeFile[..n]).to_lowercase()));
            ok = Process32NextW(h, &mut e);
        }
        CloseHandle(h);
        Ok(out)
    }
}

/// `ping.exe` ile aynı 32 bayt.
const PING_VERISI: &[u8; 32] = b"abcdefghijklmnopqrstuvwabcdefghi";

/// Tek ping: `(gidiş-dönüş ms, durum)`. Yanıt yoksa süre `None`, durum açıklamadır.
pub fn icmp_ping(ip: Ipv4Addr, ttl: u8, zaman_asimi_ms: u32) -> (Option<u32>, String) {
    // SAFETY: yanıt arabelleği ICMP_ECHO_REPLY + veri + 8 bayttan büyük ve 8 bayt hizalı;
    // tanıtıcı her yolda kapatılır.
    unsafe {
        let h = IcmpCreateFile();
        if h == INVALID_HANDLE_VALUE {
            return (None, format!("hata {}", GetLastError()));
        }
        let secenek = IP_OPTION_INFORMATION { Ttl: ttl, Tos: 0, Flags: 0, OptionsSize: 0, OptionsData: ptr::null_mut() };
        let mut yanit = [0u64; 32];
        let n = IcmpSendEcho(
            h,
            u32::from_ne_bytes(ip.octets()),
            PING_VERISI.as_ptr().cast(),
            PING_VERISI.len() as u16,
            &secenek,
            yanit.as_mut_ptr().cast(),
            std::mem::size_of_val(&yanit) as u32,
            zaman_asimi_ms,
        );
        let hata = GetLastError();
        IcmpCloseHandle(h);
        if n == 0 {
            return (None, ip_durumu(hata));
        }
        let r = &*yanit.as_ptr().cast::<ICMP_ECHO_REPLY>();
        if r.Status != 0 {
            return (None, ip_durumu(r.Status));
        }
        (Some(r.RoundTripTime), "ok".to_string())
    }
}

fn ip_durumu(kod: u32) -> String {
    match kod {
        11002 => "ağ ulaşılamıyor".into(),
        11003 => "hedef ulaşılamıyor".into(),
        11010 => "zaman aşımı".into(),
        11013 => "TTL doldu".into(),
        11050 => "genel hata".into(),
        _ => format!("hata {kod}"),
    }
}

/// İnternete giden yolun ilk durağı (modem / telefon). Yoksa `None`.
pub fn varsayilan_ag_gecidi() -> Option<Ipv4Addr> {
    let hedef = Ipv4Addr::new(8, 8, 8, 8);
    // SAFETY: satır API tarafından doldurulur.
    let sonraki = unsafe {
        let mut r: MIB_IPFORWARDROW = std::mem::zeroed();
        if GetBestRoute(u32::from_ne_bytes(hedef.octets()), 0, &mut r) != 0 {
            return None;
        }
        Ipv4Addr::from(r.dwForwardNextHop.to_ne_bytes())
    };
    (!sonraki.is_unspecified() && sonraki != hedef).then_some(sonraki)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(index: u32, tur: u32, aciklama: &str, gecit: bool, ek: &str) -> Bagdastirici {
        Bagdastirici {
            index,
            tur,
            aciklama: aciklama.into(),
            ag_gecidi: gecit.then_some(Ipv4Addr::new(192, 168, 1, 1)),
            dns_eki: ek.into(),
            ..Default::default()
        }
    }

    #[test]
    fn vpn_ve_dns_ekleri() {
        let ev = b(5, 6, "Realtek PCIe GbE", true, "superonline.net");
        let d = AgDurumu::cikar(&[ev.clone(), b(9, 53, "WireGuard Tunnel", false, "ofis.sirket.com.tr"), b(7, 23, "Sirket", false, "")]);
        assert_eq!(d.vpn_arayuzleri, [9, 7]);
        assert_eq!(d.dns_ekleri, ["superonline.net", "ofis.sirket.com.tr"]);
        // Tek bağlantı PPPoE ise VPN değildir: DNS düzeltme çalışmaya devam etmeli
        assert!(AgDurumu::cikar(&[b(7, 23, "Genişbant Bağlantısı", true, "")]).vpn_arayuzleri.is_empty());
        // Ağ, genel bir uzantıyı yerelmiş gibi gösteremez
        assert!(AgDurumu::cikar(&[b(5, 6, "x", true, "com"), b(6, 6, "y", true, "com.tr")]).dns_ekleri.is_empty());
    }

    /// Gerçek API çağrıları (yalnız okuma): çökmemeli ve tutarlı olmalı.
    #[test]
    fn gercek_okumalar() {
        let l = bagdastiricilar().unwrap();
        assert!(l.iter().all(|b| b.index != 0 || b.index6 != 0));
        let i = netinfo().unwrap();
        if i.gw.is_some() {
            assert!(i.iface.is_some() && i.rx.is_some());
        }
        assert!(hop_limits().ipv4.is_some_and(|t| (1..=255).contains(&t)));
        let ben = std::process::id();
        assert!(surecler().unwrap().iter().any(|(p, ad)| *p == ben && ad.ends_with(".exe")));
        let (ms, durum) = icmp_ping(Ipv4Addr::LOCALHOST, 65, 1000);
        assert_eq!((ms.is_some(), durum.as_str()), (true, "ok"));
    }
}
