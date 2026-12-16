# kendidpi-rs

KendiDPI'nin (Windows masaüstü, `../kaynak/`) Rust ile yeniden yazımı. Plan ve aşamalar:
[`../docs/kendidpi-rs-plani.md`](../docs/kendidpi-rs-plani.md).

| Crate | Ne | Durum |
|---|---|---|
| `core` | OS'tan bağımsız mantık (paket, TLS, DNS, alan adları, kurallar) | iskelet |
| `engine` | WinDivert, DoH, Windows API, izleyici, güncelleyici | iskelet |
| `app` | `KendiDPI.exe`: CLI + arayüz + tepsi | iskelet |
| `setup` | `Ayarlayici.exe` | iskelet |

Gerekenler: Rust stable (`x86_64-pc-windows-msvc`), Visual Studio Build Tools (C++).

```powershell
cargo test
cargo build --release   # target\release\KendiDPI.exe, Ayarlayici.exe
```
