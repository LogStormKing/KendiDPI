//! Windows'un kendi şifreli DNS (DoH) ayarı.
//!
//! Değiştirmeden önce bağdaştırıcının elle girilmiş DNS'i `HKLM\SOFTWARE\KendiDPI\DnsYedek`'e
//! yazılır (orayı yalnız yöneticiler değiştirebilir), geri alınca aynen döner.

use kendidpi_engine::system::{sistem_komutu, system32};
use std::io::{self, Read};
use std::process::Stdio;
use std::time::{Duration, Instant};

/// Betiklerin çalıştığı kayıt defteri yolları (testler başka yol verir).
pub struct Yollar {
    pub yedek: String,
    pub tcpip: [String; 2],
}

impl Default for Yollar {
    fn default() -> Self {
        let t = |a: &str| format!(r"HKLM:\SYSTEM\CurrentControlSet\Services\{a}\Parameters\Interfaces");
        Yollar { yedek: r"HKLM:\SOFTWARE\KendiDPI\DnsYedek".into(), tcpip: [t("Tcpip"), t("Tcpip6")] }
    }
}

/// Betiğin yazdığı bir satır: `TÜR|bağdaştırıcı|metin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Satir {
    pub tur: String,
    pub ad: String,
    pub metin: String,
}

const ORTAK: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$bizim = @('1.1.1.1','1.0.0.1','2606:4700:4700::1111','2606:4700:4700::1001')
$dohYedek = "$yedek\Doh"
function Satir($tur, $ad, $metin) {
  $p = $ad, $metin | ForEach-Object { "$_" -replace '[\r\n|]+', ' ' }
  [Console]::Out.WriteLine("$tur|$($p[0])|$($p[1])")
}
# Elle girilmiş DNS sunucuları (otomatikse boş). $t: $t4 ya da $t6
function Sabit($t, $g) {
  $v = Get-ItemProperty -LiteralPath "$t\$g" -Name NameServer -ErrorAction SilentlyContinue
  if ($v) { $v.NameServer -split '[ ,]+' | Where-Object { $_ } }
}
function HepsiBizim($l) { $l.Count -gt 0 -and @($l | Where-Object { $bizim -notcontains $_ }).Count -eq 0 }
# v1.3 yedek almadan bu dördünü yazıyordu
function Dortlu($l) { $l.Count -eq 4 -and (HepsiBizim $l) }
function Yedek($g) {
  $v = Get-ItemProperty -LiteralPath $yedek -Name $g -ErrorAction SilentlyContinue
  if ($v) { $v.$g } else { $null }
}
"#;

const UYGULA: &str = r#"
if (-not (Get-Command Set-DnsClientDohServerAddress -ErrorAction SilentlyContinue)) { Satir 'DESTEKYOK' '' ''; exit }
foreach ($k in $yedek, $dohYedek) { if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force | Out-Null } }
$tpl = 'https://cloudflare-dns.com/dns-query'
foreach ($s in $bizim) {
  $once = Get-DnsClientDohServerAddress -ServerAddress $s -ErrorAction SilentlyContinue
  if (-not (Get-ItemProperty -LiteralPath $dohYedek -Name $s -ErrorAction SilentlyContinue)) {
    $v = if ($once) { "$($once.DohTemplate)|$($once.AllowFallbackToUdp)|$($once.AutoUpgrade)" } else { 'yok' }
    Set-ItemProperty -LiteralPath $dohYedek -Name $s -Value $v
  }
  $p = @{ ServerAddress = $s; DohTemplate = $tpl; AllowFallbackToUdp = $false; AutoUpgrade = $true }
  if ($once) { Set-DnsClientDohServerAddress @p | Out-Null } else { Add-DnsClientDohServerAddress @p | Out-Null }
}
# Yalnız internete çıkan bağdaştırıcılar: VPN ve sanal ağların DNS'ine dokunulmaz
$ids = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0', '::/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.NextHop -ne '::' } | ForEach-Object { $_.ifIndex })
foreach ($a in @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $ids -contains $_.ifIndex })) {
  try {
    $g = $a.InterfaceGuid
    $s4 = @(Sabit $t4 $g); $s6 = @(Sabit $t6 $g); $y = Yedek $g
    if ($null -ne $y -or -not (Dortlu ($s4 + $s6))) {
      # IPv4 ve IPv6 ayrı ayrı: bizim yazdığımız adresler saklananın yerine geçmez
      $e = @("$y" -split ',' | Where-Object { $_ })
      $e4 = @(if ($null -ne $y -and (HepsiBizim $s4)) { $e | Where-Object { $_ -notmatch ':' } } else { $s4 })
      $e6 = @(if ($null -ne $y -and (HepsiBizim $s6)) { $e | Where-Object { $_ -match ':' } } else { $s6 })
      Set-ItemProperty -LiteralPath $yedek -Name $g -Value (($e4 + $e6) -join ',')
    }
    try { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $bizim }
    catch { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $bizim[0..1] }  # IPv6 kapalıysa
    Satir 'TAMAM' $a.Name (($s4 + $s6) -join ', ')
  } catch { Satir 'HATA' $a.Name $_.Exception.Message }
}
try { Clear-DnsClientCache } catch { }
"#;

const GERI_AL: &str = r#"
$aktif = @{}
$olmadi = $false
foreach ($a in @(Get-NetAdapter -IncludeHidden)) { $aktif[$a.InterfaceGuid] = $a }
foreach ($k in @(Get-ChildItem -LiteralPath $t4)) {
  $g = $k.PSChildName
  $a = $aktif[$g]
  $ad = if ($a) { $a.Name } else { 'takılı olmayan bağdaştırıcı' }
  try {
    $s4 = @(Sabit $t4 $g); $s6 = @(Sabit $t6 $g); $y = Yedek $g
    $b4 = HepsiBizim $s4; $b6 = HepsiBizim $s6
    if (-not ($b4 -or $b6)) {   # DNS'i sonradan değiştirilmiş ya da hiç ayarlanmamış
      if ($null -ne $y) { Remove-ItemProperty -LiteralPath $yedek -Name $g }
      continue
    }
    if ($null -eq $y -and -not (Dortlu ($s4 + $s6))) { Satir 'ATLA' $ad (($s4 + $s6) -join ', '); continue }
    # Yalnız bizim yazdığımız aile eskiye döner; kullanıcının sonradan değiştirdiği kalır
    $e = @("$y" -split ',' | Where-Object { $_ })
    $e4 = @(if ($b4) { $e | Where-Object { $_ -notmatch ':' } } else { $s4 })
    $e6 = @(if ($b6) { $e | Where-Object { $_ -match ':' } } else { $s6 })
    try {
      if (-not $a) { throw 'takılı değil' }
      Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
      if ($e4) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $e4 }
      if ($e6) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $e6 }
    } catch {   # sökülmüş USB bağdaştırıcı ya da kapalı IPv6: açılınca bunlar okunur
      Set-ItemProperty -LiteralPath "$t4\$g" -Name NameServer -Value ($e4 -join ',')
      if (Test-Path -LiteralPath "$t6\$g") { Set-ItemProperty -LiteralPath "$t6\$g" -Name NameServer -Value ($e6 -join ',') }
    }
    foreach ($x in @($b4, $t4, $e4), @($b6, $t6, $e6)) {
      if ($x[0] -and (HepsiBizim @(Sabit $x[1] $g)) -and -not (HepsiBizim $x[2])) { throw 'DNS ayarı değişmedi' }
    }
    if ($null -ne $y) { Remove-ItemProperty -LiteralPath $yedek -Name $g }
    Satir 'TAMAM' $ad (($e4 + $e6) -join ', ')
  } catch { $olmadi = $true; Satir 'HATA' $ad $_.Exception.Message }
}
# Windows'un şifreli DNS listesi. Hâlâ bizim DNS'te kalan bağdaştırıcı varsa şifresi açılmasın
if (-not $olmadi -and (Test-Path -LiteralPath $dohYedek)) {
  try {
    foreach ($s in $bizim) {
      $v = (Get-ItemProperty -LiteralPath $dohYedek -Name $s -ErrorAction SilentlyContinue).$s
      if (-not $v) { continue }
      if ($v -eq 'yok') { Remove-DnsClientDohServerAddress -ServerAddress $s }
      else {
        $p = $v -split '\|'
        Set-DnsClientDohServerAddress -ServerAddress $s -DohTemplate $p[0] -AllowFallbackToUdp ($p[1] -eq 'True') -AutoUpgrade ($p[2] -eq 'True') | Out-Null
      }
    }
    Remove-Item -LiteralPath $dohYedek -Recurse
  } catch { Satir 'HATA' 'Şifreli DNS listesi' $_.Exception.Message }
}
try { Clear-DnsClientCache } catch { }
"#;

const DURUM: &str = r#"
$doh = @{}
if (Get-Command Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {
  foreach ($d in @(Get-DnsClientDohServerAddress)) { $doh[$d.ServerAddress] = $d.AutoUpgrade -and -not $d.AllowFallbackToUdp }
} else { Satir 'DESTEKYOK' '' '' }
$ids = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0', '::/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.NextHop -ne '::' } | ForEach-Object { $_.ifIndex })
foreach ($a in @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $ids -contains $_.ifIndex })) {
  $l = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ -notmatch '^fec0:' })
  $n = 0
  foreach ($s in $l) {
    # Windows Ayarlar'dan bağdaştırıcıya özel açılmış DoH (1: otomatik, 2: elle şablon)
    $aile = if ($s -match ':') { 'Doh6' } else { 'Doh' }
    $f = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$($a.InterfaceGuid)\DohInterfaceSettings\$aile\$s" -Name DohFlags -ErrorAction SilentlyContinue).DohFlags
    if ($doh[$s] -or $f -eq 1 -or $f -eq 2) { $n++ }
  }
  $tur = if ($l.Count -and $n -eq $l.Count) { 'SIFRELI' } elseif ($n) { 'KISMEN' } else { 'ACIK' }
  Satir $tur $a.Name ($l -join ', ')
}
"#;

fn betik(govde: &str, y: &Yollar) -> String {
    let t = |s: &str| s.replace('\'', "''");
    format!("$yedek = '{}'; $t4 = '{}'; $t6 = '{}'\n{ORTAK}\n{govde}", t(&y.yedek), t(&y.tcpip[0]), t(&y.tcpip[1]))
}

fn base64(veri: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(veri.len().div_ceil(3) * 4);
    for p in veri.chunks(3) {
        let n = u32::from(p[0]) << 16 | u32::from(*p.get(1).unwrap_or(&0)) << 8 | u32::from(*p.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= p.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

/// PowerShell betiği çalıştırır; stdout'u döndürür. Hatada nedenini verir.
pub fn powershell(betik: &str) -> io::Result<String> {
    // Yakalanmayan hatayı ve ilerleme çıktısını PowerShell stderr'e XML olarak yazar: ilki düz metin olarak
    // yazılır, ikincisi kapatılır. `exit 0` olmazsa sessizce geçilen son komut bile 1 koduyla çıkarır.
    let betik = format!(
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n$ProgressPreference = 'SilentlyContinue'\ntry {{\n{betik}\nexit 0\n}} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
    );
    let kod: Vec<u8> = betik.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut c = sistem_komutu(r"WindowsPowerShell\v1.0\powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text", "-EncodedCommand", &base64(&kod)])
        // Yalnız Windows'un kendi modülleri: kullanıcının belgelerindeki bir modül yönetici
        // yetkisiyle yüklenmesin
        .env("PSModulePath", system32().join(r"WindowsPowerShell\v1.0\Modules"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let oku = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = r.read_to_end(&mut v);
            String::from_utf8_lossy(&v).into_owned()
        })
    };
    let cikti = oku(Box::new(c.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?));
    let hata = oku(Box::new(c.stderr.take().ok_or(io::ErrorKind::BrokenPipe)?));
    let son = Instant::now() + Duration::from_secs(90);
    let durum = loop {
        if let Some(d) = c.try_wait()? {
            break d;
        }
        if Instant::now() > son {
            let _ = c.kill();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "PowerShell 90 saniyede bitmedi"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let (cikti, hata) = (cikti.join().unwrap_or_default(), hata.join().unwrap_or_default());
    if durum.success() {
        Ok(cikti)
    } else {
        let m = hata.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("bilinmeyen hata").to_string();
        Err(io::Error::other(format!("PowerShell: {m}")))
    }
}

pub fn satirlar(cikti: &str) -> Vec<Satir> {
    cikti
        .lines()
        .filter_map(|l| {
            let mut p = l.trim_end().splitn(3, '|');
            Some(Satir { tur: p.next()?.trim_start_matches('\u{feff}').into(), ad: p.next()?.into(), metin: p.next()?.into() })
        })
        .collect()
}

pub fn uygula(y: &Yollar) -> io::Result<Vec<Satir>> {
    powershell(&betik(UYGULA, y)).map(|s| satirlar(&s))
}

pub fn geri_al(y: &Yollar) -> io::Result<Vec<Satir>> {
    powershell(&betik(GERI_AL, y)).map(|s| satirlar(&s))
}

pub fn durum() -> io::Result<Vec<Satir>> {
    powershell(&betik(DURUM, &Yollar::default())).map(|s| satirlar(&s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_ve_satirlar() {
        for (a, b) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(a.as_bytes()), b);
        }
        let l = satirlar("\u{feff}TAMAM|Wi-Fi|1.1.1.1, 8.8.8.8\r\ngürültü\r\nHATA|Ethernet|a|b\r\n");
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].tur.as_str(), l[0].metin.as_str()), ("TAMAM", "1.1.1.1, 8.8.8.8"));
        assert_eq!(l[1].metin, "a|b");
    }

    /// Betikleri gerçek ağ ayarına dokunmadan, sahte komutlar ve geçici kayıt defteri
    /// anahtarlarıyla çalıştırır: uygula → geri al sonunda her bağdaştırıcı ilk haline dönmeli.
    #[test]
    fn uygula_ve_geri_al_ilk_hale_dondurur() {
        let kok = format!(r"HKCU:\Software\KendiDPI_Test_{}", std::process::id());
        let y = Yollar { yedek: format!(r"{kok}\Yedek"), tcpip: [format!(r"{kok}\t4"), format!(r"{kok}\t6")] };
        // A: elle DNS · B: otomatik · C: v1.3'ün yazdığı dörtlü (yedeksiz) · D: takılı değil
        // V: VPN (gerçek ağ geçidi yok) · K: kullanıcının kendi yazdığı 1.1.1.1
        // S: IPv6'sı kapalı, eski IPv6 DNS'i duruyor · M: sonradan yalnız IPv4 DNS'i değiştirilen
        let sahte = r#"
function Get-NetAdapter([switch]$IncludeHidden) {
  $n = 1
  foreach ($x in 'A','B','C','V','K','S','M') { [pscustomobject]@{ InterfaceGuid = "{$x}"; ifIndex = $n; Name = $x; Status = 'Up' }; $n++ }
}
function Get-NetRoute($DestinationPrefix) { foreach ($i in 1,2,3,5,6,7) { [pscustomobject]@{ NextHop = '192.168.1.1'; ifIndex = $i } }; [pscustomobject]@{ NextHop = '0.0.0.0'; ifIndex = 4 } }
$global:doh = @{ '1.1.1.1' = [pscustomobject]@{ DohTemplate = 'https://x/q'; AllowFallbackToUdp = $true; AutoUpgrade = $false } }
function Set-DnsClientDohServerAddress($ServerAddress, $DohTemplate, $AllowFallbackToUdp, $AutoUpgrade) {
  $global:doh[$ServerAddress] = [pscustomobject]@{ DohTemplate = $DohTemplate; AllowFallbackToUdp = $AllowFallbackToUdp; AutoUpgrade = $AutoUpgrade }
}
function Add-DnsClientDohServerAddress($ServerAddress, $DohTemplate, $AllowFallbackToUdp, $AutoUpgrade) { Set-DnsClientDohServerAddress @PSBoundParameters }
function Remove-DnsClientDohServerAddress($ServerAddress) { $global:doh.Remove($ServerAddress) }
function Get-DnsClientDohServerAddress($ServerAddress) { $global:doh[$ServerAddress] }
function Clear-DnsClientCache { throw 'Dnscache çalışmıyor' }
function DohDok($e) { Satir $e 'doh' ((@($global:doh.Keys | Sort-Object | ForEach-Object { $d = $global:doh[$_]; "$_ $($d.DohTemplate) $($d.AllowFallbackToUdp) $($d.AutoUpgrade)" })) -join ';') }
function Set-DnsClientServerAddress($InterfaceIndex, $ServerAddresses, [switch]$ResetServerAddresses) {
  $g = '{' + ('A','B','C','V','K','S','M')[$InterfaceIndex - 1] + '}'
  if ($ResetServerAddresses) { foreach ($t in $t4, $t6) { Set-ItemProperty -LiteralPath "$t\$g" -Name NameServer -Value '' }; return }
  $a4 = @($ServerAddresses | Where-Object { $_ -notmatch ':' }); $a6 = @($ServerAddresses | Where-Object { $_ -match ':' })
  if ($a6 -and $InterfaceIndex -eq 6) { throw 'IPv6 kapalı' }
  if ($a4) { Set-ItemProperty -LiteralPath "$t4\$g" -Name NameServer -Value ($a4 -join ',') }
  if ($a6) { Set-ItemProperty -LiteralPath "$t6\$g" -Name NameServer -Value ($a6 -join ',') }
}
function Dok($e) { foreach ($x in 'A','B','C','D','V','K','S','M') { Satir $e $x (@($t4, $t6 | ForEach-Object { (Get-ItemProperty "$_\{$x}" -ErrorAction SilentlyContinue).NameServer } | Where-Object { $_ }) -join ',') }; DohDok $e }
"#;
        let kur = r#"
foreach ($t in $t4, $t6) { foreach ($x in 'A','B','C','D','V','K','S','M') { New-Item "$t\{$x}" -Force | Out-Null } }
Set-ItemProperty "$t4\{A}" NameServer '10.0.0.53,10.0.0.54'; Set-ItemProperty "$t6\{A}" NameServer 'fd00::53'
foreach ($x in 'C','D') { Set-ItemProperty "$t4\{$x}" NameServer '1.1.1.1,1.0.0.1'; Set-ItemProperty "$t6\{$x}" NameServer '2606:4700:4700::1111,2606:4700:4700::1001' }
Set-ItemProperty "$t4\{V}" NameServer '10.8.0.1'; Set-ItemProperty "$t4\{K}" NameServer '1.1.1.1'
Set-ItemProperty "$t4\{S}" NameServer '9.9.9.9'; Set-ItemProperty "$t6\{S}" NameServer '2001:db8::8'
"#;
        let govde = format!("{sahte}\n{kur}\nDok 'ILK'\nfunction U {{ {UYGULA} }}\nfunction G {{ {GERI_AL} }}\nU\nDok 'ARA'\nU\nSet-ItemProperty \"$t4\\{{M}}\" NameServer '8.8.8.8'\nG\nDok 'SON'\nSatir 'YEDEK' '' @((Get-Item $yedek).Property).Count");
        let r = powershell(&betik(&govde, &y));
        let _ = powershell(&format!("Remove-Item -LiteralPath '{kok}' -Recurse -Force"));
        let l = satirlar(&r.unwrap());
        let al = |tur: &str, ad: &str| l.iter().find(|s| s.tur == tur && s.ad == ad).map(|s| s.metin.clone()).unwrap_or_else(|| panic!("{tur} {ad}: {l:#?}"));
        assert!(!l.iter().any(|s| s.tur == "HATA"), "{l:#?}");
        for x in ["A", "B", "C", "K"] {
            assert!(al("ARA", x).starts_with("1.1.1.1,1.0.0.1,2606:"), "{x}");
        }
        assert_eq!(al("ARA", "V"), "10.8.0.1", "VPN'e dokunulmamalı");
        for x in ["A", "B", "V", "K", "S", "doh"] {
            assert_eq!(al("SON", x), al("ILK", x), "{x} ilk haline dönmeli");
        }
        assert_eq!(al("ARA", "S"), "1.1.1.1,1.0.0.1,2001:db8::8");
        assert_eq!(al("SON", "M"), "8.8.8.8", "kullanıcının IPv4 DNS'i kalır, IPv6 otomatiğe döner");
        assert_eq!(al("ILK", "A"), "10.0.0.53,10.0.0.54,fd00::53");
        assert_eq!((al("SON", "C"), al("SON", "D")), (String::new(), String::new()), "v1.3'ten kalanlar otomatiğe döner");
        assert_eq!(al("YEDEK", ""), "0");
    }

    #[test]
    fn hata_nedeni_okunur() {
        assert_eq!(powershell("throw 'ağ yok: ğüşıöç'").unwrap_err().to_string(), "PowerShell: ağ yok: ğüşıöç");
        assert_eq!(powershell("[Console]::Out.WriteLine('ı|ş')").unwrap().trim(), "ı|ş");
        // Olmayan dosyayı sessizce silmek hata değildir, son komut olsa bile (v2.0.0'da kısayol bu yüzden "HATA" yazıyordu)
        let yok = std::env::temp_dir().join("kendidpi-boyle-bir-dosya-yok.lnk");
        let r = powershell(&format!("Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath '{}'", yok.display()));
        assert_eq!(r.map_err(|e| e.to_string()), Ok(String::new()));
        // Modül yüklenirken yazılan ilerleme çıktısı gerçek nedeni örtmez
        let r = powershell("[void](New-Object -ComObject WScript.Shell)\nRemove-Item -LiteralPath 'C:\\yok\\yok' -ErrorAction SilentlyContinue\nthrow 'asıl neden'");
        assert_eq!(r.unwrap_err().to_string(), "PowerShell: asıl neden");
    }

    /// Yalnız okur: bu bilgisayarda hatasız çalışmalı.
    #[test]
    fn durum_betigi_calisir() {
        let l = durum().unwrap();
        assert!(l.iter().all(|s| ["SIFRELI", "KISMEN", "ACIK", "DESTEKYOK"].contains(&s.tur.as_str())), "{l:?}");
    }
}
