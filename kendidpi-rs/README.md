# kendidpi-rs

KendiDPI ve Ayarlayıcı'nın (Windows masaüstü) kaynak kodu. Kullanım: [`../README.md`](../README.md).
Python'dan geçiş planı ve kararlar: [`../docs/kendidpi-rs-plani.md`](../docs/kendidpi-rs-plani.md).

| Crate | Ne |
|---|---|
| `core` | İşletim sisteminden bağımsız mantık: paket, TLS, DNS, site listesi, kurallar, güncelleme imzası |
| `engine` | WinDivert, DoH, Windows ağ API'leri, izleyici, güncelleyici, klasör koruması |
| `ui` | İki programın ortak görünümü ve Windows iletişim kutuları |
| `app` | `KendiDPI.exe`: pencere, tepsi, komut satırı |
| `setup` | `Ayarlayici.exe`: TTL / DNS ayarı, kurulum, kaldırma |
| `yayin` | Derleme, imzalama ve yayın aracı (dağıtılmaz) |

Gerekenler: Rust stable 1.95+ (`x86_64-pc-windows-msvc`), Visual Studio Build Tools (C++).

```powershell
cargo test --workspace
cargo run -p kendidpi-app              # geliştirme derlemesi: yönetici istemez, koruma başlamaz
cargo run -p kendidpi-yayin -- derle   # ..\KendiDPI\KendiDPI.exe ve ..\Ayarlayici.exe
```

- `cargo build --release` ile tek başına derlenen `Ayarlayici.exe`'nin içinde KendiDPI.exe yoktur, kurulum
  yapmaz. Dağıtılacak dosyaları `derle` üretir.
- `core/tests/fixtures/*.json`: Python v1.3.0'ın aynı girdilere verdiği cevaplar. Rust aynısını
  üretmeli; dosyalar artık yeniden üretilmez.
