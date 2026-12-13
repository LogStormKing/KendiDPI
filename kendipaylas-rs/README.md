# kendipaylas-rs

KendiPaylaş'ın Rust ile yeniden yazımı. Mantık tamamen Rust'ta, Android'de ince bir Kotlin kabuğu var.

## Durum

| Parça | Durum | Nasıl test edildi |
|---|---|---|
| **server** (paylaşan) | ✅ çalışıyor | PC'de curl: SOCKS5 + HTTP CONNECT ile HTTPS, düz HTTP, UDP ASSOCIATE ile DNS, yasak hedefe 403 |
| **client** (bağlanan) | ✅ çalışıyor | Linux tun + ayrı ağ ad alanı, tam tünel: HTTPS, HTTP, fake-DNS, UDP, ~670 KB/s indirme |
| **ffi** (JNI) | ✅ derleniyor | Android hedefleri için `cargo check` (arm64 + armv7), JNI adları Kotlin'le eşleşiyor |
| **android** (Kotlin) | ⚠️ derleniyor, cihazda denenmedi | Kotlin kodu Android API'sine karşı derlendi; APK'yı senin makinende derlemek gerekiyor (NDK) |

Testler: `cargo test` (16 birim testi).

## Büyük resim

```
 ┌──────────── BAĞLANAN telefon ────────────┐          ┌──────────── PAYLAŞAN telefon ───────────┐
 │                                          │  hotspot │                                         │
 │ uygulamalar                              │  Wi-Fi   │  kendi-server (Rust)                    │
 │    │                                     │          │   ├─ socks5 / http  (tek port 8080)     │
 │    ▼                                     │          │   ├─ udp    (SOCKS5 UDP ASSOCIATE)      │
 │ VpnService (Kotlin) ─ tun fd ─►          │          │   ├─ dns    (ad burada çözülür, önbellek)│
 │   kendi-client (Rust)                    │ SOCKS5   │   ├─ split  (ClientHello'yu parçala)    │
 │    ├─ ipstack (IP paketi → TCP/UDP akışı)│─────────►│   └─ relay ──► internet (mobil veri)    │
 │    ├─ fakedns (ad → sahte IP → ad)       │          │                                         │
 │    └─ socks   (paylaşana bağlan)         │          │  ProxyService (Kotlin, foreground)      │
 └──────────────────────────────────────────┘          │   └─ WakeGate: wake lock sadece aktifken│
   iPhone / PC: uygulamasız, PAC adresiyle  ──────────►└─────────────────────────────────────────┘
```

Neden operatör görmüyor? Trafik paylaşan telefonun **kendi soketlerinden** çıkıyor. Hotspot'ta
yönlendirilen paketlerin TTL'i 1 düşer (64 → 63), bizimkiler düşmez. (TTL dışındaki sinyaller
için %100 garanti yok.)

## Klasörler

| Yer | Ne yapar | Hangi cihazda |
|---|---|---|
| `crates/core` | Ortak tipler: hedef adres, izin kuralları (`policy`), sayaçlar (`stats`), ayarlar (`config`). Async yok, saf mantık. | ikisi |
| `crates/server` | Proxy. `listener` ilk bayta bakıp `socks5` ya da `http`'ye yollar; `udp` UDP aktarır; `dns` çözer + önbellek; `relay` veri taşır; `split` ClientHello'yu böler; `pac` PAC dosyası. | paylaşan |
| `crates/client` | VPN motoru. `tun` fd okur/yazar; `stack` ipstack ile akışlara çevirir; `fakedns`; `socks` istemcisi; `routes` rota planı; `probe` bağlantı testi. | bağlanan |
| `crates/ffi` | JNI köprüsü → `libkendi.so`. Kotlin'in çağırdığı fonksiyonlar, `onActiveChanged` callback'i, logcat. | Android |
| `android/` | İnce Kotlin kabuğu: ana ekran, kılavuz, servisler, bildirimler, wake lock. Mantık yok. AndroidX yok (küçük APK). | Android |
| `scripts/` | Android derleme betikleri, Linux istemci betiği. | — |

Bağımlılık yönü tek: `core ← server, client ← ffi ← android`. Server ve client birbirini bilmez.

## Planda değiştirdiklerimiz (inceleme sonucu)

1. **DNS çakışması**: client'ta SADECE fake-DNS var. 1.1.1.1 yedeği yok (sızıntı olurdu). tun adresi `198.18.0.1`,
   DNS `198.18.0.2`, sahte IP'ler `198.18.0.3`'ten başlıyor. (DNS adresi tun adresiyle aynı olamaz, çekirdek paketi tun'a vermez.)
2. **Bind**: proxy `0.0.0.0`'a değil, sadece hotspot IP'sine bağlanır + alt ağ kontrolü.
3. **Wake lock**: sadece aktif bağlantı varken. Rust bağlantı sayısı 0↔1 geçince Kotlin'e haber verir.
   Ana ekrandaki "Wake lock" düğmesiyle `hep açık` (eski davranış) / `sadece bağlantı varken` / `kapalı` arasında geçiş → pil A/B ölçümü.
4. **ClientHello bölme yedekli**: `SniSplit → FixedSplit(1) → TlsRecordSplit → None`. Sunucu ClientHello'ya 8 sn
   içinde cevap vermezse o site için sıradakine geçer. Çalışan strateji `stratejiler.txt`'ye yazılır.
5. **Rotalar**: Android 13+ `excludeRoute`, eskilerde 32 tamamlayıcı rota.
6. **tokio `current_thread`**: tek thread, boşta hiç uyanmaz; timer/polling yok.
7. **PAC'te `dnsResolve()` yok**: o, iPhone'un DNS'i hotspot'tan doğrudan sormasına yol açardı.
8. **Root yok**: bağlanan cihazlar proxy ayarını kendisi yapar; uygulamadaki kılavuz anlatır (iOS bölümünde PAC adresi + kopyala + QR).

## Android APK derleme

Bir kez kur:
1. [Android Studio](https://developer.android.com/studio) → SDK Manager → SDK Tools → **NDK (Side by side)** işaretle.
2. `cargo install cargo-ndk`
3. `rustup target add aarch64-linux-android armv7-linux-androideabi`

Sonra:
- **Windows:** `powershell -ExecutionPolicy Bypass -File scripts\android-build.ps1`
- **macOS/Linux:** `scripts/android-build.sh`
- **ya da** `android/` klasörünü Android Studio'da aç → Run.

Betik önce eksik bir şey var mı kontrol eder, söyler. Rust kısmı Gradle'ın `preBuild` adımında otomatik derlenir.
APK: `android/app/build/outputs/apk/debug/app-debug.apk` → `adb install -r ...` ya da dosyayı telefona at.

Loglar: `adb logcat -s kendi`

## Uygulamayı kullanma

Uygulama açılınca **rolünü kendisi anlar**:
1. Bu telefonun hotspot'u açıksa → **Paylaş** ekranı.
2. Wi-Fi'a bağlıysa ağ geçidine `:8080/ping` diye sorar; "kendipaylas" cevabı gelirse → **Bağlan** ekranı, paylaşan IP'si otomatik dolu.
3. İkisi de değilse → iki büyük düğme: "İnternetimi paylaş" / "Bağlan".
"Rolü değiştir" düğmesiyle her zaman elle geçilebilir.

**Paylaşan telefon:** hotspot'u aç → "Paylaşımı başlat". Bildirimde PAC adresi görünür.
**Bağlanan Android:** hotspot'a bağlan → "Bağlan (VPN)". "Bağlantıyı test et" 3 adımı dener (erişim, TCP, UDP).
**iPhone / PC:** paylaşan telefonda "Nasıl bağlanırım?" ekranı.

## Bilgisayarda deneme (sadece Rust lazım)

```sh
cargo test
cargo run -p kendi-server                               # 127.0.0.1:8080, sadece bu bilgisayar
cargo run -p kendi-server -- --bind 192.168.137.1 --subnet 192.168.137.0/24   # PC hotspot'u paylaşırken

curl -x socks5h://127.0.0.1:8080 https://example.com    # SOCKS5
curl -x http://127.0.0.1:8080    https://example.com    # HTTP CONNECT
curl -x http://127.0.0.1:8080    http://example.com     # düz HTTP
curl http://127.0.0.1:8080/                             # durum sayfası
curl http://127.0.0.1:8080/proxy.pac                    # PAC

cargo run -p kendi-client -- --server 127.0.0.1:8080 --test   # bağlantı testi
```

### Linux'ta client (tam tünel, root)

```sh
cargo build --release
sudo scripts/linux-client.sh 192.168.43.1:8080
# DNS'i 198.18.0.2 yap (ör. resolvectl dns kendi0 198.18.0.2 && resolvectl domain kendi0 '~.')
```

## Bilinen sınırlar / sıradaki işler

- Cihazda henüz denenmedi: ilk APK'da sorun çıkarsa `adb logcat -s kendi` çıktısı yeter.
- ICMP (ping) tünelden geçmez. Diğer trafiği etkilemez.
- Düz HTTP'de her istek ayrı bağlantı (`Connection: close`). Trafiğin neredeyse tamamı HTTPS olduğu için önemsiz.
- Seçili uygulamalar modu (`addAllowedApplication`) yok, şimdilik tüm uygulamalar tünelde.
- Hotspot algılama: sistemin bildiği ağ arayüzleri (Wi-Fi istemci, mobil veri, VPN) elenir, kalan `ap*`/`swlan*`/`wlan*`/`softap*` arayüzü hotspot sayılır. Bazı üreticilerde ayar gerekebilir.
- Masaüstü istemciler: Windows (wintun) ve macOS (utun) yok. Linux var.
- Pil ölçümü: eski Java sürümüyle `adb shell dumpsys batterystats` karşılaştırması.

## Lisanslar

Bütün bağımlılıklar izin verici lisanslı (MIT / Apache-2.0 / BSD / Unlicense). Önemliler:
`ipstack` Apache-2.0, `tokio` MIT, `jni` MIT/Apache-2.0, `zxing` Apache-2.0.
