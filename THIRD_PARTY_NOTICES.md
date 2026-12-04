# Üçüncü taraf bileşenler

Bu projenin kendi kodu MIT lisanslıdır (`LICENSE`). Aşağıdaki bileşenler kendi lisanslarıyla dağıtılır.

## WinDivert 2.x

- Dosyalar: `KendiDPI/WinDivert.dll`, `KendiDPI/WinDivert64.sys` (değiştirilmeden, olduğu gibi)
- Kaynak: https://github.com/basil00/WinDivert
- Telif: Copyright (c) basil00
- Lisans: **GNU LGPL v3** veya **GNU GPL v2** (çift lisans, kullanıcının seçimine göre)
  - LGPL v3: https://www.gnu.org/licenses/lgpl-3.0.html
  - GPL v2: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

KendiDPI, WinDivert'e `ctypes` üzerinden dinamik olarak bağlanır. WinDivert'in kaynak koduna
yukarıdaki adresten ulaşılabilir. Bu iki dosyayı kendi derlediğiniz bir WinDivert sürümüyle
değiştirebilirsiniz.

## Derlenmiş exe'lere gömülü Python paketleri

Releases'taki `KendiDPI.exe` ve `Ayarlayici.exe` PyInstaller ile paketlenir ve şunları içerir:

| Paket | Lisans | Kaynak |
|---|---|---|
| Python | PSF License | https://www.python.org |
| PyInstaller (bootloader) | GPL v2 + bootloader istisnası | https://github.com/pyinstaller/pyinstaller |
| pystray | LGPL v3 | https://github.com/moses-palmer/pystray |
| Pillow | MIT-CMU (HPND) | https://github.com/python-pillow/Pillow |
