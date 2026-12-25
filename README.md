# Kendi DPI

Windows için ağ trafiği işleme aracı. WinDivert ile giden paketleri çekirdek seviyesinde yakalar ve:

- SNI tabanlı DPI (derin paket incelemesi) filtrelemesine karşı TLS ClientHello'yu TCP seviyesinde böler,
- düz DNS sorgularını DNS-over-HTTPS'e (Cloudflare, yanıt vermezse Google) yönlendirerek DNS zehirlemesini aşar,
- giden paketlerin TTL değerini tek bir değere normalleştirir.

Yanında bir kurulum aracı (`Ayarlayici`) ve Android için VpnService tabanlı bir
telefon uygulaması (`mobil/`) bulunur.

> **Durum:** Kişisel proje. Windows tarafı Rust (`kendidpi-rs/`), Android tarafında motor Rust, ekranlar Java (`mobil/`, Gradle'sız). v1.3.0'a kadarki Python sürümü git geçmişinde duruyor (`v1.3.0` etiketi). Rust sürümü v2.0.1, [Releases](../../releases)'ta **ön sürüm** olarak duruyor: yeterince denenene kadar kurulu v1.3.0'lara güncelleme olarak gösterilmez.

## Teknik özet

| Bileşen | Nasıl çalışıyor |
|---|---|
| **Paket yakalama** | WinDivert 2.x'e çalışma anında bağlanır; dosyaların SHA-256 özeti bilinen sürümle aynı değilse yüklemez. Filtreler yalnızca ilgili trafiği (TCP 443 ilk paketleri, UDP 53, giden IPv4/IPv6) kullanıcı alanına alır, kalan trafik çekirdekte kalır. |
| **DPI atlatma** | `domains.txt`'teki alan adlarına giden bağlantının ilk ClientHello paketi ayrıştırılır, SNI bulunur (ikinci pakete taşmış olsa da) ve paket TCP seviyesinde parçalara bölünür. Sıra numaraları ve sağlama toplamları yeniden hesaplanır. Düşük TTL'li sahte paket **kullanılmaz**. Site başına en iyi bölme yöntemi (normal, ters sıra, SNI'dan bölme…) otomatik test edilip saklanır. |
| **DNS düzeltme** | UDP 53 sorguları yakalanır, DoH ile çözülür; yanıt, adresleri ters çevrilmiş bir UDP paketi olarak gelen yöne enjekte edilir. Uygulamalar fark etmez. Yerel ağ, VPN ve şirket adları (`.local`, `.lan`, bağdaştırıcının DNS eki, senin eklediklerin) kendi DNS'ine bırakılır. |
| **TTL normalleştirme** | Giden ve Windows içinden aktarılan (WSL, Hyper-V, İnternet Bağlantı Paylaşımı) paketlerin TTL / Hop Limit değerini sabitler. |
| **QUIC engeli** | Yalnız listedeki sitelerin UDP 443'ü kapatılır, onlar bölmenin çalıştığı TCP'ye düşer. Diğer siteler HTTP/3 kullanmaya devam eder (Ayarlar'dan hepsine açılabilir ya da kapatılabilir). |
| **Kendini onarma** | Bir iş parçacığı ölürse motor yeniden başlatılır (10 dakikada en çok 3 kez), sonra durur ve haber verir. |
| **Paket kütüphanesi** | `kendidpi-rs/crates/core`: IPv4/IPv6/TCP/UDP başlık ayrıştırma, sağlama toplamı ve TLS ClientHello/SNI ayrıştırma. İşletim sisteminden bağımsız, birim testli. |
| **Android** | Engel aşmada tünele yalnız listedeki siteler girer (sahte DNS adresi verilir), diğer trafik doğrudan gider. Paylaşan telefonda HTTP + SOCKS5 proxy; bağlanan telefonda bütün IPv4 trafiği SOCKS5'e taşınır. Ayrıntı: [mobil/README.md](mobil/README.md). |

> GoodbyeDPI ve zapret ile **aynı anda** çalıştırma. İkisi de WinDivert kullanır ve çakışır. Pencere bunlardan biri çalışıyorsa uyarı gösterir.

## Kurulum

Hazır dosyalar (exe / apk) **[Releases](../../releases)** sayfasında.

1. `Ayarlayici.exe`'yi indir ve çalıştır (yönetici izni ister).
2. **DPI aracını kur** → `C:\KendiDPI`'ye kurulur, masaüstüne kısayol konur. Klasöre yalnız yöneticiler yazabilir.

Windows 10 ya da 11, 64 bit gerekir. Kaynaktan derlemek için aşağıdaki [Kaynaktan derleme](#kaynaktan-derleme-ve-testler) bölümüne bak.

## Klasör düzeni

```
├─ KendiDPI\             ← Çalışma klasörü (exe derlenince buraya gelir)
│   ├─ domains.txt       ← DPI atlatmanın uygulanacağı siteler (pencereden yönetilir)
│   ├─ WinDivert.dll, WinDivert64.sys   ← üçüncü taraf, bkz. THIRD_PARTY_NOTICES.md
│   ├─ Izle.bat          ← Sadece izleme modu (hiçbir şeyi değiştirmez)
│   └─ Test.bat          ← Kurulum ve bağlantı testi
├─ kendidpi-rs\          ← Rust kaynak kodu
│   ├─ crates\core      ← paket, TLS, DNS, liste, kurallar (işletim sisteminden bağımsız)
│   ├─ crates\engine    ← WinDivert, DoH, Windows ağ API'leri, izleyici, güncelleyici
│   ├─ crates\ui        ← iki programın ortak görünümü
│   ├─ crates\app       ← KendiDPI.exe
│   ├─ crates\setup     ← Ayarlayici.exe
│   └─ crates\yayin     ← derleme, imzalama ve yayın aracı
├─ mobil\                ← Telefon uygulaması (bkz. mobil/README.md)
└─ android\              ← Eski KendiPaylaş (Java), yerini mobil\ aldı
```

Çalışırken oluşan `ayarlar.json`, `stratejiler.json` ve `logs\` kişiseldir ve repoya girmez (`.gitignore`).

## Kendi DPI penceresi

Masaüstündeki **Kendi DPI** kısayolu ya da `KendiDPI\KendiDPI.exe`. Yönetici izni ister, açılınca kendiliğinden başlar.

**Pencereyi kapatınca tepsiye (saatin yanı) küçülür ve çalışmaya devam eder.** Tepsi ikonuna tıkla: pencere geri gelir. Sağ tık: Başlat / Durdur / **Çıkış**. İkondaki nokta yeşilse çalışıyor, turuncuysa hotspot'tasın ama kapalı. Kapatınca tamamen kapansın istersen Ayarlar'dan "Pencereyi kapatınca tepside çalışmaya devam et"i kapat. Program zaten açıkken kısayola tekrar tıklarsan açık olan pencere öne gelir.

- **Genel:** Başlat / Durdur ve altı kart:
  - **Hotspot koruması (TTL):** WSL / sanal makine trafiğinden kaç paket düzeltildiği de burada.
  - **Engelli siteler:** açılan bağlantı sayısı.
  - **Şifreli DNS:** çözülen sorgu sayısı. Sunuculara ulaşılamıyorsa kırmızı olur.
  - **Bağlantı:** telefon hotspot'unda mısın, hangi ağdasın.
  - **Veri:** pencere açıldığından beri inen / giden veri ve bugün hotspot'ta geçen toplam.
  - **Bağlantı kalitesi:** son gecikme ölçümü ya da süren kesinti.

  Hotspot'tayken koruma kapalıysa pencerenin üstünde turuncu uyarı çıkar. Pencere tepsideyken de bildirim gelir: hotspot'ta koruma kapalıysa, sistem TTL'i 65'ten başka bir değere dönerse (KendiDPI çalışıyorsa yeniden 65 yapar), motor beklenmedik şekilde durursa ve GoodbyeDPI / zapret açılırsa. Çakışma şeridindeki **Kapat** düğmesi, onay verirsen o programı kapatır ve WinDivert sürücüsünü boşaltır. **Bağlantıyı test et** düğmesi kurulumu ve DNS'i kontrol eder.
- **Uygulamalar:**
  - **Hazır uygulamalar:** Discord, Roblox, Instagram, X (Twitter), Wattpad, Imgur. Tıkla, eklensin; tekrar tıkla, çıkarılsın.
  - **Listedeki siteler:** Hangi uygulamanın hangi alan adlarıyla dahil olduğunu gösterir. İşaretleyip **Seçileni çıkar** ile silinir.
  - **Site adresi:** `site.com` ya da tarayıcıdan kopyaladığın tam adres (`https://www.site.com/sayfa`) → **Ekle**.
  - **Uygulamayı öğret…:** Hangi adresleri kullandığını bilmediğin uygulamalar için. *Dinlemeyi başlat*'a bas, uygulamayı aç ve biraz kullan. Görülen alan adları canlı listelenir; Google ve Microsoft gibi genel servisler işaretsiz gelir. *Seçilenleri ekle*'ye bas.
  - **Siteleri test et:** Seçili satırları (seçim yoksa hepsini) tek tek dener. Durum sütununda sonuç çıkar:
    - ✓ engel yok
    - ✓ açıldı (yöntem)
    - ✗ IP engeli · VPN gerekir
    - ✗ açılamadı · VPN gerekir

    Varsayılan bölme işe yaramazsa diğer yöntemleri (ters sıra, SNI'dan bölme …) dener. İşe yarayanı o site için `stratejiler.json`'a kaydeder ve bundan sonra hep onu kullanır ("⚙ kayıtlı yöntem"). DNS de engelliyse ayrıca belirtir. Program kapalıyken de test edilebilir ama o zaman sadece teşhis yapar.
  - **Dışa aktar… / İçe aktar…:** Listeyi (bölümleriyle) bir `.txt` dosyasına kaydet, başka bir bilgisayarda ya da arkadaşında içe aktar. Zaten olan adresler atlanır, geçersiz satırlar yok sayılır.
  - Değişiklikler **hemen** uygulanır, yeniden başlatmaya gerek yok. Eklediğin uygulama açıksa onu bir kez kapatıp aç.
- **Kayıt:** Canlı log ve test çıktısı.
- **Ayarlar:**
  - Program açılınca korumayı hemen başlat.
  - Telefon hotspot'una bağlanınca, kapalıysa kendiliğinden başlat. Elle durdurduysan aynı ağda tekrar başlatmaz.
  - Pencereyi kapatınca tepside çalışmaya devam et.
  - **Windows açılınca tepside başlat:** Görev Zamanlayıcı'ya `KendiDPI_Oturum` görevi ekler. En yüksek yetkiyle çalıştığı için her açılışta yönetici izni **sormaz**. Pilde de çalışır, verdiğin komut satırı seçeneklerini korur. Yalnız klasörü korunan kurulumda (`C:\KendiDPI`) açılabilir: başkasının değiştirebildiği bir exe izinsiz yönetici olarak başlamasın.
  - **Hotspot ağları:** telefonun USB ile paylaşımı (USB tethering: Android RNDIS / NCM, iPhone), iPhone (ağ geçidi `172.20.10.x`), eski Android (`192.168.43.x`, USB'de `192.168.42.x`) ve adında telefon markası geçen Wi-Fi'lar kendiliğinden hotspot sayılır. Yeni Android'ler rastgele adres kullanır. Senin hotspot'un tanınmıyorsa ona bağlıyken **Bu ağ hotspot**'a bas. Yanlış tanınıyorsa **Bu ağ hotspot değil**'e bas.
  - Son günlerde hotspot'ta geçen veri (31 gün saklanır). Sayaç Wi-Fi kartının sayacını okur: koruma durdurulmuş olsa da geçen veriyi sayar, ama KendiDPI açıkken (tepside olması yeter).

  - **Gelişmiş:** şifreli DNS (sunucular, düz DNS'e düşme izni, DoH'a gitmeyecek adlar), QUIC engelinin kapsamı, WSL / sanal makinede engel aşma (deneysel), bölme noktaları.

> Araç sadece HTTPS (TCP) bağlantılarını açar. Bir oyun UDP ile ya da IP adresinden engelleniyorsa site eklemek yetmez, VPN gerekir.

Komut satırı da çalışır (konsol penceresi açar): `KendiDPI.exe selftest`, `KendiDPI.exe ekle roblox site.com`, `KendiDPI.exe ekle ogren`, `KendiDPI.exe sil site.com`, `KendiDPI.exe liste`, `KendiDPI.exe rapor`, `KendiDPI.exe --konsol` (eski konsol modu), `--watch` (izleme). Diğer seçenekler (`--disorder`, `--split 2,sni`, `--all-domains`, `--no-dns`, `-v` …) pencereyle birlikte de kullanılabilir. Hepsi için: `KendiDPI.exe --help`. Komut satırında verilen seçenek `ayarlar.json`'daki değeri geçersiz kılar.

## Bağlantı izleyici (kesinti kaydı)

KendiDPI açık olduğu sürece, koruma açık da olsa kapalı da olsa, arka planda her ~2 saniyede 1.1.1.1 ve 8.8.8.8'e ping atar. Ayrıca bir thread olarak çalışır; hata verirse yalnızca izleyici durur, DPI atlatma çalışmaya devam eder. Varsa varsayılan ağ geçidine (modem / telefon) de ping atar. Bu sadece karşılaştırma içindir, kesinti kuralına girmez.

Kayıtlar programın yanındaki `loglar\` klasörüne gider (depodan çalışınca depo kökündekine). Günlük ping dosyası 100 MB'ı geçerse o gün için durur.
- `ping_YYYY-MM-DD.csv`: her ölçüm (zaman, hedef, rtt_ms, durum, rol). 30 günden eskiler silinir.
- `kesintiler_YYYY-MM-DD.csv`: başlangıç, bitiş, süre, tür (tam kesinti / yüksek gecikme). Silinmez.

Kural (`kendidpi-rs/crates/core/src/monitor.rs`):
- **Tam kesinti:** art arda 3 turda (≈6 sn) iki hedef de yanıt vermezse. Başlangıç ilk yanıtsız turdur; tek bir tur yanıt verince biter. Hedeflerden biri yanıt veriyorsa kesinti sayılmaz.
- **Yüksek gecikme:** son 15 turun (≈30 sn) medyanı 200 ms'yi geçerse. Tek tük yanıtsız turlar en kötü değer sayılır, uzun kesintinin turları sayılmaz. Bitmesi için medyanın 150 ms'nin altına inmesi gerekir (durumlar arasında gidip gelmesin diye). Tek bir sıçrama gecikme sayılmaz.

Hotspot'tayken ölçüm Ayarlar'dan kapatılabilir (günde yaklaşık 10 MB).

Kesinti başlayınca ve bitince Kayıt sekmesine (konsol modunda konsola) tek satır uyarı düşer.

Kapatmak için Ayarlar → "Bağlantı izleyici" kutusunun işaretini kaldır (`ayarlar.json` → `"izleyici": false`). Tek bir çalıştırmada kapatmak için `--no-izleyici` kullan.

Rapor: `KendiDPI.exe rapor --baslangic 2026-12-01 --bitis 2026-12-12`. Tarih verilmezse son 7 günü alır. Ayarlar sekmesindeki "Rapor (son 7 gün)" düğmesi de aynı raporu üretir. Çıktı `loglar\rapor_<başlangıç>_<bitiş>.txt` dosyasına yazılır.

## Güncelleme

KendiDPI açılıştan ~20 sn sonra ve sonra 12 saatte bir GitHub'daki son sürüme bakar (Ayarlar'dan kapatılabilir; **Güncellemeleri şimdi denetle** ile elle de bakılır). Yeni sürüm varsa pencerenin üstünde mavi bir şerit çıkar, pencere tepsideyse bildirim gelir:

- **Şimdi güncelle:** yeni `KendiDPI.exe` indirilir. Hem SHA-256 özeti hem de **Ed25519 imzası** denetlenir: imza, programa gömülü açık anahtarla ve sürüm numarasıyla eşleşmezse kurulmaz. Program birkaç saniye kapanır, exe değiştirilir ve yeni sürüm kendiliğinden açılır. Yeni sürüm hemen kapanırsa eskisi geri konur.
- **Sonra:** 24 saat sormaz. **Bu sürümü atla:** bu sürüm için bir daha sormaz.
- **Neler yeni?:** sürüm notlarını gösterir.

Sadece `KendiDPI.exe` değişir: `domains.txt`, ayarlar, öğrenilen stratejiler ve WinDivert dosyalarına dokunulmaz. Onay vermeden hiçbir şey indirilmez. İndirme ve değiştirme programın kendi klasöründe (`guncelleme\`) yapılır. İmza anahtarı olmayan bir derleme yeni sürümü yalnız haber verir.

## TTL ayarını doğrulama

`KendiDPI\Izle.bat` ile giden paketlerin TTL değerlerini canlı izleyebilirsin. Hepsi ayarlanan değerdeyse normalleştirme çalışıyor demektir.

### WSL / sanal makine (aktarılan trafik bekçisi)

WSL2 ve sanal makineler kendi TTL'leriyle (çoğu zaman 64) paket yollar. Windows bunları kendi içinden aktarır. Aktarılan trafik bekçisi bu paketleri yakalayıp TTL'i 65 yapar. **Bu bölüm yönetici yetkisi gerektirdiği için gerçek ortamda test edilmedi.** Kendin şöyle doğrula:

1. `KendiDPI\Izle.bat`'ı aç.
2. WSL'de büyük bir dosya indir (`curl -o /dev/null https://speed.cloudflare.com/__down?bytes=200000000`).
3. Izle penceresinde `AKTARILAN` ile başlayan satırlara bak: hangi TTL'lerle geldiğini gösterir.

**Belirsiz olan:** Windows aktarılan paketin TTL'ini bekçiden **önce mi sonra mı** 1 düşürüyor, bilinmiyor.
- Önce düşürüyorsa 65 doğru çıkar.
- Sonra düşürüyorsa paket telefona 64 olarak gider ve telefon 63 yapar. Bu durumda WSL'de indirirken hotspot hakkı yine azalır.

O zaman Ayarlar → Gelişmiş → "WSL / sanal makine TTL'i"ni 66 yap (ya da `--forward-ttl 66`). Bekçiyi tamamen kapatmak için: `--no-forward-guard`. Pencerede Genel → Hotspot koruması kartı "WSL/sanal makine için N paketi düzeltti" yazar.

## Sorun giderme

| Belirti | Çözüm |
|---|---|
| "zaten açık" | Başka bir pencerede (ya da `--hidden` ile gizli) bir kopyası açık. Var olan pencere öne getirilir. |
| `hata 5` | Yönetici olarak çalıştır. |
| `hata 577` / `1275` | Windows WinDivert sürücüsünü engelliyor. Windows Güvenliği → Cihaz güvenliği → Çekirdek yalıtımı ayarına ve antivirüs istisnalarına bak. |
| `hata 654` | Eski bir WinDivert yüklü (GoodbyeDPI). `sc stop WinDivert` çalıştır ya da bilgisayarı yeniden başlat. |
| Discord uygulaması açılmıyor ama tarayıcıda açılıyor | Araç açıkken `taskkill /f /im discord.exe` çalıştır, sonra Discord'u yeniden aç. |
| İş yerinin / okulun iç sitesi açılmıyor | Adını Ayarlar → Gelişmiş → "DoH'a gitmeyecek adlar"a ekle. |
| "WinDivert dosyası beklenen dosya değil" | `WinDivert.dll` / `WinDivert64.sys` değiştirilmiş. Ayarlayıcı ile yeniden kur. |
| "Pencere açılamadı" (OpenGL) | Ekran kartı sürücüsünü güncelle. Program tepside, `KendiDPI.exe --konsol` ise konsolda yine çalışır. |
| Bir site hâlâ açılmıyor | Önce **Uygulamayı öğret** ile eksik alan adı var mı bak. Sonra sırayla dene: `--disorder`, `--split 2,sni --disorder`, `--all-domains --disorder`. Hâlâ açılmıyorsa site IP veya UDP ile engelleniyordur ve VPN gerekir. |
| `Izle.bat`'ta TTL'i farklı paketler görünüyor | Pencerede turuncu GoodbyeDPI / zapret uyarısı var mı bak (düşük TTL'li paket yollarlar). WSL kullanıyorsan yukarıdaki WSL notuna bak (`--forward-ttl 66`). |
| Bir site test sonrası bozuldu | `KendiDPI\stratejiler.json`'dan o satırı sil (ya da dosyayı tamamen sil). Program kendini yeniden yükler. |
| Windows "bilinmeyen yayımcı" / antivirüs uyarısı | Aşağıdaki imzalama notuna bak. |
| İnternet tamamen gitti | Aracı kapat. Düzelmezse `sc stop WinDivert`. |

## Ayarlayici.exe

Tek dosya. İçinde KendiDPI, WinDivert ve domains.txt gömülü. Açınca pencere gelir. Üstte bu bilgisayarın durumu (TTL, DNS, DPI aracı kurulu mu, GoodbyeDPI / zapret çakışması var mı), altında işlemler:

- **Önerilen ayarları uygula:** TTL 65 + şifreli DNS. Kalıcıdır, bir kez yapman yeter. Windows'un kendi şifreli DNS'i Windows 11 ister; Windows 10'da DNS'e dokunulmaz, Kendi DPI açıkken zaten şifreli çözer.
- **Sadece TTL 65** / **Sadece şifreli DNS**
- **DPI aracını kur / güncelle:** `C:\KendiDPI`'ye kurar, masaüstüne "Kendi DPI" kısayolu koyar. Otomatik başlamaz. Klasör yalnız yöneticilerin yazabileceği hale getirilir. Dosyaların ya hepsi değişir ya hiçbiri; kurulu sürüm daha yeniyse sorar. **Mevcut `domains.txt` korunur**, eklediğin uygulamalar silinmez.
- **DPI aracını kaldır:** TTL ve DNS ayarlarına dokunmaz. Açılışta başlatma görevini de (`KendiDPI_Oturum`) siler. Site listen, ayarların ve kayıtların da silinir.
- **Ayrıntılı test:** DNS zehirli mi, ayarlar tuttu mu?
- **Sadece ayarları geri al:** TTL 128, DNS değiştirmeden önceki haline döner (elle girdiğin DNS saklanır). DPI aracına (Kendi DPI) dokunmaz.
- **Her şeyi geri al:** TTL 128, önceki DNS, DPI aracı silinir.

Konsol menüsü için: `Ayarlayici.exe --konsol`. Otomasyon için: `Ayarlayici.exe --islem uygula` (işlemler: uygula, ttl, dns, dpi, dpi-kaldir, durum, ayar-geri-al, geri-al; `--deneme` hiçbir şey değiştirmeden gösterir). Bir adım başarısız olursa çıkış kodu 1'dir.

## Kaynaktan derleme ve testler

Gerekenler: Rust stable 1.95+ (`x86_64-pc-windows-msvc`) ve Visual Studio Build Tools (C++).

```powershell
cd kendidpi-rs
cargo test --workspace                 # testler (yönetici gerekmez)
cargo run -p kendidpi-yayin -- derle   # testler + KendiDPI\KendiDPI.exe + Ayarlayici.exe
```

Derlemeden önce KendiDPI'yi kapat. `cargo run -p kendidpi-app` (geliştirme derlemesi) yönetici izni istemez: pencere denenebilir ama koruma başlamaz.

**Yeni sürüm yayınlama** (uygulamadaki güncelleyici bunu görür):

1. Yalnız bir kez: `cargo run -p kendidpi-yayin -- anahtar-uret`. Gizli anahtar `%USERPROFILE%\.kendidpi\` klasörüne yazılır, **yedeğini al**: kaybolursa kurulu programlar bir daha kendiliğinden güncellenemez. Açık anahtarı (`kendidpi-rs/guncelleme_anahtari.pub`) commit'le.
2. `kendidpi-rs/Cargo.toml`'da `version`'ı artır, commit'le, gönder (push), `derle`.
3. `cargo run -p kendidpi-yayin -- yayinla --notlar-dosya notlar.md` denetler; sorun yoksa aynı komutu `--yayinla` ile çalıştır. `--on-surum` eklersen kurulu programlara güncelleme olarak gösterilmez. exe'ler gönderilmiş HEAD'den derlenmemişse, imza tutmuyorsa ya da sürüm GitHub'dakinden yeni değilse yayınlamaz. Gereken: oturumu açık `gh` (GitHub CLI).

## İmzalama, SmartScreen ve antivirüs

Exe'ler kod imzalı **değil**:
- İlk açılışta Windows SmartScreen "Windows bilgisayarınızı korudu / bilinmeyen yayımcı" diyebilir: **Ek bilgi → Yine de çalıştır**.
- Bazı antivirüsler WinDivert'i (paket yakalama sürücüsü) kullanan programları şüpheli bulabilir. Bu, programın ne yaptığından (ağ paketlerini değiştirmek) kaynaklanan bir yanlış alarmdır. Gerekirse `KendiDPI` klasörünü antivirüs istisnalarına ekle.

Bu uyarıların kalıcı çözümü ücretli bir kod imzalama sertifikasıdır. Kaynak kod açık olduğu için exe'yi kendin de derleyebilirsin.

## Neden yok: TLS kayıt bölme

Bazı araçlar ClientHello'yu TCP yerine TLS kaydı seviyesinde ikiye böler. Bu araçta bilerek yapılmadı:
- Paket 5 bayt büyür. Bu yüzden bağlantının **geri kalanı boyunca** her paketin sıra/onay (seq/ack) numaraları yeniden yazılmalı (bağlantı takibi).
- Bu da 443'e giden **bütün** trafiğin kullanıcı alanından geçmesi demek: yavaşlık ve hata riski.
- Yönetici yetkisi olmadan test edilemiyor.

Şimdiki TCP bölme + site başına yöntem seçimi aynı işi bu riskler olmadan görüyor.

## Sorumluluk reddi

Bu proje eğitim ve kişisel kullanım amaçlıdır; ağ protokollerini, paket işlemeyi ve DPI'nin nasıl çalıştığını incelemek için yazılmıştır. Yazılım "olduğu gibi" sunulur, hiçbir garanti verilmez. Aracı kullanırken yürürlükteki mevzuata ve internet / mobil hat hizmet sağlayıcınızın abonelik sözleşmesine uymak **kullanıcının sorumluluğundadır**.

## Lisans

Projenin kendi kodu [MIT](LICENSE) lisanslıdır. WinDivert ve exe'lere gömülü diğer bileşenler kendi lisanslarıyla dağıtılır: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
