# KendiDPI telefon

Tek uygulamada iki iş, tek Rust motoru:

- **Engel aşma:** listedeki siteler (Discord, Roblox, …) açılır. Yalnız bu siteler uygulamadan geçer, geri kalan
  her şey doğrudan gider.
- **Paylaşım:** hotspot'a (Wi-Fi, USB, Bluetooth) bağlanan cihazlar internete telefonun kendi bağlantısıyla çıkar.
  Bağlanan Android telefonda aynı uygulamanın "Bağlan" düğmesi yeter; öbür cihazlara proxy adresi girilir.

Eski `android-dpi` (Java) ve `kendipaylas-rs` uygulamalarının yerini alır. Neden ve nasıl:
[tasarım](../docs/superpowers/specs/2026-12-25-kendidpi-mobil-design.md).

## Klasörler

| | |
|---|---|
| `crates/motor` | Motor: tünel, sahte DNS, ClientHello bölme, SOCKS5/HTTP sunucusu |
| `crates/kopru` | Java ile motor arasındaki JNI köprüsü (`libkendi.so`) |
| `android` | Ekranlar ve servisler (Java, kitaplıksız) |

## Derleme

Android SDK (build-tools, platform, NDK), Android Studio'nun JDK'sı ve Rust gerekir; Gradle gerekmez.

```powershell
rustup target add aarch64-linux-android
powershell -ExecutionPolicy Bypass -File mobil\derle.ps1
```

Çıktı `mobil\cikti\KendiDPI-<sürüm>-deneme.apk`: `com.burak.kendidpi.deneme` adıyla, hata ayıklama anahtarıyla
imzalı, kurulu asıl uygulamaya dokunmaz. `-Emulator` x86_64'ü de ekler. `-Yayin` asıl paket adıyla ve
kendi anahtarınla imzalar: dosyayı `KENDIDPI_KS` ortam değişkeninden alır, parolayı sorar.

## Test

```powershell
powershell -ExecutionPolicy Bypass -File mobil\test.ps1
```

Windows ve Linux (WSL) testlerini koşar; tünel testi gerçek bir tun arayüzü açar. İki yardımcı örnek:

- `cargo run --example yontemler -- <ip> <site>`: bu hatta hangi bölme yöntemi geçiyor?
- `cargo run --example paylas`: paylaşım sunucusunu bilgisayarda açar; emülatörde "Bağlan"ı denemek için.

## Bilinmesi gerekenler

- Kendi DNS'ini kullanan uygulamalarda engel aşılmaz: tarayıcının "Güvenli DNS"i kapalı, telefonun "Özel DNS"i
  Otomatik ya da Kapalı olmalı. Özel DNS için uygulama uyarır.
- Android aynı anda tek VPN'e izin verir: engel aşma ile "Bağlan" birlikte açılmaz. Engel aşma ile
  "İnternetimi paylaş" birlikte açılabilir.
- Android süreci öldürürse engel aşma, uygulama bir sonraki açılışta kendiliğinden devam eder. Hiç kesilmemesi
  için: Ayarlar → VPN → KendiDPI → "Her zaman açık VPN". Yanındaki "VPN'siz bağlantıları engelle" kapalı kalmalı,
  yoksa listede olmayan siteler açılmaz.
- Android 10 ve üstü.
