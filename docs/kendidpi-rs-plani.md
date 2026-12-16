# KendiDPI → Rust geçiş planı

Durum: 2026-12-16. Plan onaylandı. Python sürümü v1.3.0 olarak yayında, 58 birim testi var.
Aşama 0 tamam: rustup (stable, MSVC) + VS Build Tools 2022 kurulu, `kendidpi-rs/` iskeleti derleniyor.

## 1. Amaç ve sınırlar

**Amaç:** Windows masaüstü KendiDPI'yi (`kaynak/`) Rust ile, aynı davranışı koruyarak yeniden yazmak.
- Tek, küçük, native exe. Hedef KendiDPI.exe < 8 MB (şu an 19 MB PyInstaller).
- PyInstaller kaynaklı antivirüs yanlış alarmlarının azalması.
- Hızlı açılış, düşük bellek ve boştayken sıfıra yakın CPU.

**Kapsam dışı:** `android/`, `android-dpi/`, `kendipaylas-rs/` (dokunulmaz), Linux betiği.
Düşük TTL'li sahte paket bu sürümde de YOK.

**Uyumluluk sözleşmesi (bozulmayacak):**
- Dosyalar aynı biçimde okunur ve yazılır: `domains.txt`, `stratejiler.json`, `ayarlar.json`
  (anahtarlar aynı), `loglar/ping_*.csv`, `kesintiler_*.csv`, `rapor_*.txt`.
- Komut satırı bayrakları aynı: `--ttl`, `--watch`, `--forward-ttl`, `--doh`, `--split`,
  `--disorder`, `--no-*`, `--tepsi`, `--konsol`, `--hidden`, `selftest|ekle|sil|liste|rapor`,
  `--guncelle-uygula`.
- Kurulum yeri (`C:\KendiDPI`), `KendiDPI_Oturum` görevi ve release dosya adları
  (`KendiDPI.exe`, `Ayarlayici.exe`, `SHA256SUMS.txt`) aynı.
- **Sonuç:** v1.3 kullanıcıları Rust sürümüne (v2.0) uygulama içi güncelleyiciyle, elle bir
  şey yapmadan geçer.

## 2. Klasör yapısı

```
kendidpi-rs/                      Cargo workspace (kendipaylas-rs'ten ayrı)
├─ Cargo.toml                     workspace + ortak profil (opt-level="s", lto, strip, panic=abort)
├─ crates/
│  ├─ core/        kendidpi-core  İŞLETİM SİSTEMİNE BAĞIMSIZ, yönetici gerekmez, her yerde test edilir
│  │   packet.rs     IPv4/IPv6/TCP/UDP ayrıştırma, checksum, set_ttl, TCP segment bölme
│  │   tls.rs        ClientHello, SNI, bölme noktaları (1, sni, midsni), ters sıra
│  │   dns.rs        soru anahtarı, min TTL, yanıt paketi kurma
│  │   domains.rs    domains.txt okuma/yazma (bölümler), eşleştirme, hazır uygulamalar (siteler.py)
│  │   strategy.rs   stratejiler.json, site testi kararları (site_testi.py)
│  │   hotspot.rs    hotspot_reason, USB tethering eşleşmesi, TTL sapma kararı
│  │   monitor.rs    izleyici kuralı (durum_degerlendir) + rapor istatistikleri
│  │   update.rs     sürüm karşılaştırma, release ayrıştırma, SHA256SUMS
│  │   settings.rs   ayarlar.json (serde, bilinmeyen anahtarlar korunur)
│  ├─ engine/      kendidpi-engine  Windows'a özgü
│  │   windivert.rs  WinDivert 2.x için ince FFI (mevcut WinDivert.dll / .sys kullanılır)
│  │   workers.rs    TTL bekçisi, forward bekçisi, SNI bölme, UDP53→DoH, QUIC düşürme
│  │   doh.rs        DoH istemcisi (sunucu sırası, yapışkan tercih, önbellek)
│  │   winnet.rs     GetAdaptersAddresses, GetIfEntry2, GetIpStatisticsEx, WLAN, toolhelp
│  │   monitor.rs    IcmpSendEcho ping thread'i + CSV yazımı
│  │   updater.rs    indirme, doğrulama, değiştirici kopya
│  └─ app/         KendiDPI.exe   CLI + arayüz + tepsi
│  └─ setup/       Ayarlayici.exe kurulum aracı (KendiDPI.exe + WinDivert gömülü)
└─ tests/fixtures/                Python'dan üretilmiş "altın" test verileri (bkz. Aşama 1)
```

`core`'daki TLS kodu ileride `kendipaylas-rs/crates/server/src/split.rs` ile birleştirilebilir.
Şimdilik oraya dokunulmaz, sadece fikirler örnek alınır.

## 3. Crate seçimleri

| İş | Seçim | Neden / alternatif |
|---|---|---|
| Windows API | `windows-sys` | Sıfır maliyetli, resmi. `windows` (daha yüksek seviye) gerekmez |
| WinDivert | Kendi ince FFI'ımız (~6 fonksiyon) + `libloading` | DLL yoksa ya da sürüm uymuyorsa (hata 654) anlaşılır mesaj verebilmek için. Alternatif: `windivert-sys` |
| Paket işleme | Kendi kodumuz (`core/packet.rs`) | Python'daki `packetlib` ile bire bir; `etherparse` gerekmez |
| DoH / güncelleme HTTP | `ureq` + `native-tls` (Windows'ta Schannel) | Küçük, senkron, sistem sertifika deposu. HTTP/2 yok (Quad9 yine dışarıda). Alternatif: WinHTTP (HTTP/2 var, daha çok kod) |
| JSON | `serde` + `serde_json` | |
| CLI | `clap` (derive) | Bayrakları Python'la aynı tutmak kolay |
| Arayüz | `eframe` / `egui` (glow) | Hafif (WebView yok), sekmeler ve tablolar kolay, boşta yeniden çizim yok. Alternatif: `native-windows-gui` (daha küçük, bakımı zayıf) |
| Tepsi ikonu | `tray-icon` | |
| Bildirim | `tauri-winrt-notification` | Windows toast. Risk: paketlenmemiş uygulamada AppUserModelID gerekir, olmazsa tepsi balonuna (Shell_NotifyIcon) düşülür |
| Exe kaynakları | `embed-resource` | Simge, sürüm bilgisi ve **requireAdministrator** manifesti |
| Hash | `sha2` | |
| Günlük | `log` + basit dosya yazıcısı | |

Tokio yok: WinDivert çağrıları zaten bloklayan çağrılar. Her handle için bir `std::thread`
açılıyor, Python'daki GIL sınırı da yok.

## 4. Aşamalar

Her aşama ayrı bir dalda ilerler, sonunda testler geçer ve commit atılır. Aşamalar sırayla yapılır.

**Aşama 0: Araç zinciri** (senin onayınla)
- `rustup` (stable, `x86_64-pc-windows-msvc`) ve Visual Studio Build Tools (MSVC linker) kurulumu.
- `kendidpi-rs/` iskeleti oluşturulur, `cargo test` boş geçer.

**Aşama 1: `core` + testlerin taşınması**
- Python testleri birebir taşınır: packetlib 14, siteler 8, özellikler 14, izleyici 13,
  güncelleme 9.
- **Farklı uygulamalı test:** Küçük bir Python betiği gerçek ClientHello'lar, IPv4/IPv6 paketleri,
  DNS sorguları ve bölme sonuçlarından JSON fixture'lar üretir. Rust testleri aynı girdiye aynı
  baytı üretmek zorundadır. "Eski ve yeni sürüm aynı mı?" sorusunun ölçütü budur.

**Aşama 2: Motor, konsol modunda**
- `KendiDPI.exe run --konsol` Python'daki `dpi.py run` ile aynı işi yapar: bekçi, forward bekçisi,
  bölme, DoH, QUIC, `--watch`, istatistik özeti, `selftest`.
- Doğrulama: yönetici olarak, senin hotspot'unda izleme modunda TTL dağılımı, Discord ve Roblox
  erişimi, `selftest` çıktısı Python sürümüyle yan yana karşılaştırılır.

**Aşama 3: Windows bilgisi, izleyici, güncelleyici**
- `winnet.rs`: Python'daki ag.py'nin API sürümünün karşılığı.
- İzleyici thread'i ve `rapor`.
- Güncelleyici ve `--guncelle-uygula`.

**Aşama 4: Arayüz ve tepsi**
- Sekmeler aynı: Genel (kartlar), Uygulamalar (Uygulamayı öğret, Siteleri test et, dışa/içe
  aktar), Kayıt, Ayarlar.
- Uyarı ve güncelleme şeritleri, tepsi menüsü, `--tepsi` ile başlama, tek örnek kuralı.

**Aşama 5: Ayarlayıcı**
- netsh ile TTL=65, Windows DoH, kurulum ve geri alma, Görev Zamanlayıcı.
- KendiDPI.exe, WinDivert ve domains.txt `include_bytes!` ile gömülür.

**Aşama 6: Yayın**
- v2.0.0 önce elle dağıtılan bir deneme sürümü olarak çıkar. Güncelleyici ön sürümleri
  göstermez, bu yüzden v1.3 kullanıcıları etkilenmez.
- Sorun çıkmazsa normal sürüm olur, v1.3 kullanıcıları otomatik geçer.
- `kaynak/` (Python), Rust kararlı olana kadar repoda kalır.

## 5. Yeni güvenlik özellikleri (önceki konuşmadaki düzeltilmiş hâlleriyle)

| İstek | Durum | Rust'ta |
|---|---|---|
| Çakışma kalkanı | v1.3'te var | aynısı |
| TTL sızıntı alarmı | v1.3'te var (sistem TTL sapması). `guard_fixed` artışı bilerek alarm sayılmaz | aynısı |
| USB tethering, PowerShell'siz algılama | v1.3'te var | aynısı |
| DoH yedekliliği | v1.3'te var (Cloudflare → Google) | aynısı |
| WSL forward TTL doğrulama | izleme modunda var | Genel sekmesinde forward TTL dağılımı görünür hâle gelir |
| Hotspot kill-switch | yok | İsteğe bağlı: koruma duraklatıldığında hotspot'ta giden trafiği tutan bir DROP handle'ı. Uygulama kapanınca etkisi kalmaz (WinDivert sınırı) |
| Hotspot'ta IPv6 engeli | yok | İsteğe bağlı anahtar. Bekçi IPv6 hop limit'i zaten düzeltiyor, ek güvenliği az |

## 6. Riskler

- **WinDivert ayrıntıları:** Adres yapısının düzeni, yeniden enjeksiyon ve gelen paket
  enjeksiyonu (DoH yanıtı). Aşama 2'de Python'la yan yana doğrulanacak.
- **Toast bildirimleri:** Paketlenmemiş uygulamada AUMID gerekiyor. Yedek olarak tepsi balonu var.
- **Antivirüs:** Rust exe'si de imzasız. Yanlış alarm azalır ama sıfırlanmaz. Asıl çözüm kod imzası.
- **Süre:** Toplam iş Python kodunun boyutuna (~6.400 satır) yakın. Aşama 1–2 en büyük parça.

## İlerleme notu (devir için)

Aşama 1 sürüyor, `kendidpi-rs` dalı (GitHub'a gönderilmedi). `cargo test -p kendidpi-core`: 33 test geçiyor.

Bitti:
- `core/packet.rs`, `tls.rs`, `dns.rs` (packetlib): 14 Python testi + altın veriler (`tests/packet.rs`, `tests/packet_golden.rs`).
- `core/domains.rs`, `strategy.rs` (siteler + StrategyStore): 8 test + dosya senaryoları (`tests/domains.rs`).
- Altın veri üreticisi: `crates/core/tests/fixtures/uret.py` (packet.json, siteler.json üretir).

Yarım (testsiz commit'li): `core/monitor.rs` yazıldı ve derleniyor, uret.py'de izleyici_fixtures() var, izleyici.json üretildi.
Eksik: tests/monitor.rs (test_izleyici'nin 12 testi + izleyici.json karşılaştırması) ve hataların düzeltilmesi.

Sırada:
1. `core/monitor.rs` (izleyici.py): Olcum, Durum enum, `Kural` trait + VarsayilanKural (durum_degerlendir +
   _gecikme, durum modül değişkeni yerine struct'ta), sure_metni (round half-even), Kova, Izleyici'nin tur_isle /
   olayi_kapat / CSV yazımı (BOM yalnız yeni dosyada, \r\n, QUOTE_MINIMAL), eski_pingleri_sil, rapor_metni,
   rapor_yaz (utf-8-sig, \r\n). Ping thread'i (_dongu) Aşama 3'te engine'e. chrono (default-features=false,
   features=["std"]) ve log eklenecek. uret.py'ye izleyici senaryosu eklenip CSV'ler ve rapor metni bayt bayt
   karşılaştırılacak. test_izleyici'deki 12 test (gercek_ping hariç) taşınacak.
2. `core/hotspot.rs` (ag.py: hotspot_reason, ttl_state, ttl_drifted, fmt_bytes, Counter, parse_netinfo) +
   test_ozellikler'in saf testleri.
3. `core/update.rs` (guncelleme.py saf kısmı: parse_version, is_newer, parse_release, parse_sums, should_offer)
   + test_guncelleme'nin saf testleri; `core/settings.rs` (ayarlar.py, bilinmeyen anahtarlar korunur);
   site_testi kararları (verdict).
4. Tümü geçince commit; kullanıcıya rapor ver, Aşama 2'ye onay iste.
