# KendiDPI telefon uygulaması: tek uygulama, tek Rust motoru

Tarih: 25 Aralık 2026. Yerini aldığı tasarımlar: `2026-12-11-kendidpi-android-design.md` (Java + hev),
`kendipaylas-rs/README.md` (Kotlin + tokio taslağı).

## Amaç

Telefonda engel aşma ve hotspot'la internet paylaşma **tek uygulamada** olsun, motor Rust olsun ve
telefon ısınmasın.

**Başarı ölçüsü**
- Ekran kapalı ve kullanım yokken motor hiç uyanmaz (zamanlayıcı ve yoklama yok).
- Engel aşma açıkken listede olmayan trafik (video, oyun, indirme) motora hiç girmez.
- Discord yazı ve resimleri telefonda açılır; listede olmayan hiçbir uygulama bozulmaz.
- Motor durursa VPN kapanır; internet sessizce kesilmez.

**Kapsam dışı:** root gerektiren yöntemler (düşük TTL'li sahte paket, sırasız segment), IPv6 üzerinden bölme,
uygulama mağazası, eski KendiPaylaş 0.2'nin güncellenmesi.

## Kullanıcının kararları

- İki uygulama birleşecek: "Engel aşma" ve "Paylaşım" sekmeleri.
- Engel aşma açıkken **yalnız listedeki siteler** uygulamadan geçecek (25 Aralık).
- Deneme sürümü telefona kurulup ısınma ve pil ölçülecek; kurulu KendiPaylaş 0.2'ye dokunulmayacak.

## İncelemede bulunanlar

### Isı ve pil
| # | Yer | Sorun | Çözüm |
|---|---|---|---|
| 1 | KendiDPI (Java) | Telefonun bütün trafiği tun → C yığını → yerel SOCKS → Java → internet yolundan geçiyor | Tünele yalnız `198.18.0.0/15` ve DNS adresi yönlendirilir |
| 2 | KendiDPI (Java) | Bağlantı başına 2 iş parçacığı ve ~190 KB tampon | Tek iş parçacığı, bütün bağlantılar için tek 64 KB tampon |
| 3 | kendipaylas-rs `stats.rs`, `WakeGate` | Uyanık tutma kilidi "açık bağlantı var mı"ya bakıyor; bildirim bağlantıları hep açık olduğundan kilit hiç bırakılmıyor | Kilit yalnız **veri akarken** tutulur, 5 sn sessizlikte bırakılır |
| 4 | kendipaylas-rs `stack.rs` | Her DNS sorgusu 60 sn yaşayan bir görev ve 64 KB tampon açıyor | DNS paketi yerinde cevaplanır, bellek ayrılmaz |
| 5 | kendipaylas-rs `stack.rs` | QUIC (video) paket paket iki telefondan da geçiyor | QUIC anında reddedilir; uygulama TCP'ye döner, sistem çağrısı ~10 kat azalır |
| 6 | kendipaylas-rs `stack.rs`, `KendiVpnService` | IPv6 kara delik: her uygulama önce zaman aşımı bekliyor, yeniden gönderimler cihazı uyandırıyor | "Paylaşana bağlan"da IPv6 hiç verilmez, Android anında reddeder. Engel aşmada IPv6 doğrudan gider |
| 7 | kendipaylas-rs `relay.rs` | Yön başına 8 KB tampon: çok sayıda küçük okuma/yazma | 64 KB ortak tampon |
| 8 | `WakeGate` | Paylaşan telefonda işe yaramayan Wi-Fi kilidi | Kaldırıldı |
| 9 | `MainActivity` | Ekran açıkken 2 sn'de bir ana iş parçacığında ağ taraması | Ağ taraması yalnız değişince ve arka planda; ekran kapalıyken hiçbir şey |

### Hata ve güvenlik
| # | Yer | Sorun | Çözüm |
|---|---|---|---|
| 10 | `ffi/engine.rs` | "Zaten çalışıyor" durumunda tun fd'si kapatılmıyor: internet tamamen kesilir | fd'nin sahibi en baştan `OwnedFd`; her hata yolunda kapanır |
| 11 | `ffi` + servisler | Motor hatayla durursa Android'e haber gitmiyor, "Bağlı" yazmaya devam ediyor | `onStopped(neden)` geri çağrısı servisi kapatır, bildirim gösterir |
| 12 | `policy.rs` | Belgede "paylaşan telefonun kendisine ulaşılamaz" yazıyor ama özel adresler (192.168/16, 10/8, 172.16/12, `::ffff:127.0.0.1`, fe80::/10, fc00::/7) serbest | Hepsi yasak |
| 13 | `http.rs` | Satır sonu göndermeyen istemci sınırsız bellek harcatıyor; el sıkışmada zaman aşımı yok | 16 KB sınır ve 15 sn süre |
| 14 | `relay.rs` | Sayaçlar bağlantı bitince artıyor: indirme sürerken "0 B" | Anlık sayım |
| 15 | `relay.rs` | Engel yakalanınca bağlantı kopuyor, uygulama hata görüyor | ClientHello saklanır, uygulama fark etmeden sıradaki yöntemle yeniden denenir |
| 16 | `split.rs` | Her siteye bölme uygulanıyor; parçalar arası 2 ms bekleme, çekirdeğin parçaları birleştirmesini her zaman önlemiyor | Yalnız listedekiler; parça sınırı `MSG_EOR` ile kesinleşir |
| 17 | `dns.rs` | Listedeki siteler operatörün DNS'iyle çözülüyor: engel sayfasının IP'si gelir | Listedekiler DoH, diğerleri ağın kendi DNS'i |
| 18 | `ProxyService` | Hotspot kapanıp açılınca IP değişiyor, sunucu ölü adreste kalıyor | Hotspot değişimi izlenir, sunucu yeni adreste yeniden açılır |
| 19 | `KendiVpnService` | Paylaşan IP'si değişirse çalışırken yok sayılıyor | Yeni ayarla yeniden kurulur |
| 20 | `engine.rs` | Durdururken kilit tutuluyor ve engelleyen DNS iş parçacığı bekleniyor: ekran donabilir | Engelleyen çağrı yok; durdurma birkaç ms |
| 21 | `fakedns.rs` | 131 bin adres dolana kadar bellek büyüyor | 16 bin adreslik halka |
| 22 | `server` | `accept` hata verirse (ör. dosya sınırı) beklemeden yeniden deniyor, işlemciyi boşa döndürüyor | 500 ms bekleme |

Emülatör (Android 17) ve telefon denemesinde çıkanlar:

| # | Yer | Sorun | Çözüm |
|---|---|---|---|
| 23 | `Hotspot.kt` | Android 17 hotspot'u `LOCAL_NETWORK` diye ağ olarak kaydediyor; eski yöntem hotspot'u hiç bulamıyor | Bu özellikteki ağlar elenmez |
| 24 | paylaşım | USB ve Wi-Fi paylaşımı birlikte açıkken yalnız birinde dinleniyor | Her arayüzde ayrı dinlenir, sayaçlar ortak |
| 25 | tünel servisi | Süreç ölünce Android VPN servisini geri başlatmıyor | "Açıktı" bilgisi saklanır, uygulama açılınca devam eder |
| 26 | paylaşana bağlanma | Paylaşan telefon kaybolunca ekran "Bağlı" demeye devam ediyor | Art arda ulaşamama sayılır, ekranda yazılır |
| 27 | liste | Yeni eklenen site, DNS belleği yüzünden dakikalarca engelli kalıyor | Ekleyince tünel yeniden kurulur, bellek boşalır |
| 28 | ekran | Her 2 sn'de değişmeyen metin ve arka plan yeniden çiziliyor | Yalnız değişen yazılır (30 sn'de 0,43 sn → 0,03 sn işlemci) |

## Yaklaşımlar

1. **Yalnız listedeki siteler tünele (seçilen).** DNS cevabında listedeki adlara sahte adres verilir, yalnız o
   aralık tünele yönlenir. En serin yol. Eksisi: kendi DNS'ini kullanan uygulamada çalışmaz.
2. **Bütün trafik tünele.** Her durumda çalışır, her bayt uygulamadan geçtiği için ısıtır.

TCP yığını için iki yol vardı: kullanıcı alanında bir yığın (ipstack/smoltcp) ya da paketin adresini değiştirip
Linux çekirdeğinin kendi TCP'sine bağlatmak. İkincisi seçildi: yeniden iletim, pencere ve sıkışma denetimini çekirdek
yapar; bizde yalnız adres değiştirme ve sağlama toplamı düzeltmesi kalır.

## Yapı

```
mobil/
  crates/motor/   kendi-motor: bütün mantık (PC'de `cargo test`)
  crates/kopru/   libkendi.so: JNI
  android/        Java kabuğu: ekran, iki servis, DoH isteği (HttpsURLConnection)
  derle.ps1       Rust + Java → APK (Gradle yok)
```
Alan adı listesi, SNI ve DNS ayrıştırma `kendidpi-rs/crates/core`'dan gelir; tek kaynak.

### Tünel (engel aşma ve paylaşana bağlanma ortak)
- tun `198.18.0.1`, DNS `198.18.0.2`, sahte adresler `198.18.1.0`'dan başlayan 16 bin adreslik halka.
- TCP: SYN gelince `uygulama:port → sahte:port` çifti bir NAT portuna eşlenir, paket `198.18.0.2:N → 198.18.0.1:L`
  yapılıp tun'a geri yazılır; çekirdek onu bizim dinleyen soketimize bağlar.
- DNS: listedeki ad (paylaşana bağlanırken her ad) sahte adres alır; AAAA/HTTPS sorusuna boş cevap. Diğer adlar ağın kendi
  DNS'ine olduğu gibi iletilir; ikisi de cevap vermezse DoH.
- UDP: QUIC ve hedefi bilinmeyen paket ICMP ile reddedilir; kalanı akış başına bir soket.

### Bölme
Sıra: `1,midsni` TCP bölmesi → iki TLS kaydı → ilk bayttan bölme → bölmeden. Sunucudan ilk bayt gelene kadar kopma ya da
4 sn sessizlik olursa sıradaki denenir. Çalışan yöntem kök alan adı başına saklanır.

### Paylaşım
Tek portta (8080) SOCKS5 + HTTP + PAC, yalnız hotspot adresinde. Engel aşma ile aynı anda çalışabilir. "Paylaşana bağlan"
ile engel aşma aynı anda çalışamaz (Android tek VPN'e izin verir); biri açılınca diğeri kapanır.

### Android
Paket adı `com.burak.kendidpi`; deneme sürümü `com.burak.kendidpi.deneme` ve hata ayıklama imzası. minSdk 29,
targetSdk 35. Uyarılar: belirli sunucuya ayarlı Özel DNS, "VPN'siz bağlantıları engelle" açıkken.

## Benim verdiğim kararlar (düzeltilebilir)

- Yeni klasör `mobil/`; `kendipaylas-rs/` ve `android/` deneme bitene kadar yerinde kalır.
- Kabuk Java: bilgisayarda hazır, Kotlin kitaplığı ve Gradle gerekmiyor.
- DoH'un TLS'i Android'in kendi kitaplığından: motor ~1,5 MB küçük, sertifikalar sistemden.
- Listede olmayan adlar operatör DNS'inde kalır (uygulama kapalıyken ne oluyorsa o).

## Doğrulama

- PC: birim testleri; WSL'de gerçek tun ile uçtan uca test (NAT, DNS, bölmenin ayrı segment çıktığı).
- Emülatör: kurulum, izin, aç/kapa, ekranlar.
- Telefon: gerçek operatörde bölme, işlemci süresi, sıcaklık, akım.
