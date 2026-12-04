# KendiPaylaş (Android)

Bir telefonun internet bağlantısını, aynı yerel ağdaki başka bir telefona proxy / VPN tüneli üzerinden paylaşır.

**Nasıl çalışıyor:** Paylaşan telefonda 8080 portunda bir proxy açılır (HTTP + SOCKS5 aynı portta).
Diğer telefonun istekleri bu proxy'ye gelir, internete ise paylaşan telefonun kendi soketlerinden
çıkar. Bağlanan telefonda VpnService ile tam tünel kurulabilir.

## Kurulum

`KendiPaylas.apk` dosyasını [Releases](../../../releases) sayfasından indirip iki telefona da yükle (bilinmeyen kaynaklara izin vermen gerekir).

## Kullanım

**Paylaşan telefon:**
1. Hotspot'u aç.
2. KendiPaylaş → *Başlat*. Ekranda `192.168.x.1 : 8080` gibi bir adres çıkar.
3. İlk seferde *Pil kısıtlamasını kaldır* → KendiPaylaş → *Kısıtlanmamış* yap. Yoksa ekran kapanınca kopar.

**Bağlanan telefon:**
1. Paylaşan telefonun hotspot'una bağlan.
2. İki seçenek var:
   - **VPN modu (önerilen):** KendiPaylaş → adres otomatik dolar → *Bağlantıyı test et* → *VPN modunda bağlan*.
     Tam tünel: telefondaki **tüm uygulamaların TCP ve UDP trafiği** paylaşan telefona taşınır
     (oyunlar, sesli aramalar dahil).
   - **Elle:** Wi-Fi ayarları → hotspot ağı → Proxy: *Manuel* → sunucu = adres, port = 8080.
     Proxy ayarına uymayan uygulamalar tünelden geçmez, doğrudan bağlanır.
3. İstersen *Ayarlar → Ağ → VPN → KendiPaylaş → Her zaman açık* yap; son bağlandığın adresle
   telefon açılınca kendiliğinden bağlanır.
4. Bağlanan telefonda *Özel DNS* "kapalı" veya "otomatik" olmalı (VPN modunda).

## Test

1. Bağlanan telefonda *Bağlantıyı test et*: paylaşan telefona ulaşım, sürüm, internet (TCP) ve UDP
   ayrı ayrı denenir. (Elle: tarayıcıda `http://192.168.x.1:8080` → "KendiPaylas proxy calisiyor, Surum: 2".)
2. Birkaç yüz MB indir (ör. YouTube'da video).
3. Paylaşan telefondaki bildirimde aktarılan veri miktarının arttığını kontrol et.

## Sınırlar

- **İki telefonda da 0.2 sürümü olmalı.** Paylaşan telefon eski sürümse UDP çalışmaz (test bunu söyler).
- Ping (ICMP) taşınmaz; ping atan "internet var mı" kontrolleri yanılabilir. IPv6 kapatılır, her şey IPv4'ten gider.
- UDP gecikmesi Wi-Fi + paylaşan telefonun bağlantısı kadar; çok hassas oyunlarda biraz ek gecikme olabilir.
- Güvenlik: Sadece yerel ağdaki cihazlar bağlanabilir (192.168.x, 10.x, 172.16-31.x).
  Operatör tarafından (100.64.x) gelen bağlantılar reddedilir. Proxy şifresizdir; hotspot şifren güçlü olsun.

## Kaynaktan derleme

`kaynak/` klasöründe. Gradle kullanmıyor.

Gerekenler: Android Studio'nun SDK'sı + JDK.

```
powershell -ExecutionPolicy Bypass -File kaynak\build.ps1     # çıktı: KendiPaylas.apk (eskisi .apk.eski)
kaynak\test_calistir.bat                                      # tünel + proxy masaüstü testleri
```

İmzalama: ilk derlemede `imza/kendipaylas.jks` otomatik oluşturulur. Şifreyi `KENDIPAYLAS_KS_PASS`
ortam değişkeniyle ver. Bu dosyayı sakla ve yedekle (güncellemelerin eski sürümün üstüne kurulabilmesi
için aynı imza gerekir); `.gitignore`'da olduğu için repoya girmez.

Dosyalar:
- `ProxyServer.java` – proxy çekirdeği (Android'e bağımlı değil, PC'de `java` ile de test edilebilir)
- `ProxyService.java` – paylaşan telefonda arka planda çalışan servis + bildirim
- `ClientVpnService.java` – bağlanan telefondaki VPN (tun) servisi
- `TunRouter.java` – tam tünel: tun'dan gelen TCP/UDP paketlerini SOCKS5 ile proxy'ye taşır
  (kullanıcı alanında küçük bir TCP yığını: el sıkışma, pencere, yeniden gönderme)
- `Packet.java`, `Socks5.java` – IPv4/TCP/UDP paketleri ve SOCKS5 istemcisi
- `test/RouterTest.java` – sahte uygulama paketleriyle uçtan uca masaüstü testi
- `MainActivity.java` – arayüz
