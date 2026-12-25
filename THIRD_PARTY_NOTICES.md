# Üçüncü taraf bileşenler

Bu projenin kendi kodu MIT lisanslıdır (`LICENSE`). Aşağıdaki bileşenler kendi lisanslarıyla dağıtılır.

## WinDivert 2.x

- Dosyalar: `KendiDPI/WinDivert.dll`, `KendiDPI/WinDivert64.sys` (değiştirilmeden, olduğu gibi)
- Kaynak: https://github.com/basil00/WinDivert
- Telif: Copyright (c) basil00
- Lisans: **GNU LGPL v3** veya **GNU GPL v2** (çift lisans, kullanıcının seçimine göre)
  - LGPL v3: https://www.gnu.org/licenses/lgpl-3.0.html
  - GPL v2: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

KendiDPI, WinDivert'e çalışma anında dinamik olarak bağlanır. WinDivert'in kaynak koduna yukarıdaki
adresten ulaşılabilir. Bu iki dosyayı kendi derlediğiniz bir WinDivert sürümüyle değiştirebilirsiniz:
güvenlik için dosyaların SHA-256 özeti denetlendiğinden, yeni özetleri
`kendidpi-rs/crates/engine/src/windivert.rs` içindeki `BILINEN_DOSYALAR` listesine ekleyip programı
yeniden derlemeniz gerekir.

## Derlenmiş exe'lere gömülü Rust paketleri

Releases'taki `KendiDPI.exe` ve `Ayarlayici.exe` aşağıdaki açık kaynak paketleri içerir. Sürümler
`kendidpi-rs/Cargo.lock`'ta, lisans metinleri her paketin https://crates.io sayfasındadır.

| Paketler | Lisans |
|---|---|
| egui, eframe, epaint, ureq, native-tls, serde, serde_json, chrono, sha2, log, windows-sys, png, url, idna ve bağımlılıkları | MIT ya da Apache-2.0 |
| winit, glutin, glow | Apache-2.0 (glow: MIT / Apache-2.0 / Zlib) |
| ed25519-dalek, curve25519-dalek, subtle | BSD-3-Clause (aşağıda) |
| ICU4X (`icu_*`, `zerovec`, `yoke` …) | Unicode-3.0 |
| libloading | ISC |
| moxcms, pxfm | BSD-3-Clause ya da Apache-2.0 |
| foldhash, zlib-rs | Zlib |
| `epaint_default_fonts` içindeki yazı tipleri (Ubuntu-Light, Noto Emoji, Hack, emoji-icon-font) | Ubuntu Font Licence 1.0, OFL-1.1, MIT |

## Telefon uygulaması (`mobil/`)

APK'daki `libkendi.so` yukarıdaki ortak paketlerin (`idna`, `chrono`, `serde_json`, `sha2`, `ed25519-dalek` ve
bağımlılıkları) yanında şunları içerir; sürümler `mobil/Cargo.lock`'ta:

| Paketler | Lisans |
|---|---|
| `tokio`, `tokio-macros`, `mio`, `bytes`, `combine`, `qrcodegen` | MIT |
| `jni`, `jni-sys`, `cesu8`, `socket2`, `libc`, `log`, `thiserror`, `cfg-if` | MIT veya Apache-2.0 |
| `pin-project-lite` | Apache-2.0 veya MIT |

### BSD-3-Clause bildirimi

- curve25519-dalek: Copyright (c) 2016-2021 isis agora lovecruft, Henry de Valence
- ed25519-dalek: Copyright (c) 2017-2019 isis agora lovecruft
- subtle: Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence; Copyright (c) 2016-2024 Isis Agora Lovecruft

Redistribution and use in source and binary forms, with or without modification, are permitted
provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions
   and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions
   and the following disclaimer in the documentation and/or other materials provided with the
   distribution.
3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse
   or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
