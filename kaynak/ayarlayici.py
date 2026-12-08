"""
ayarlayici.py - Kendi DPI ayarlayıcısı (Windows)

İşlemler:
  * TTL 65           : Bilgisayardan çıkan paketlerin TTL'i sabitlenir
                       (telefon üzerinden çıkınca 64 olur).
  * Şifreli DNS      : Türk Telekom'un DNS zehirlemesini aşar.
                       DoH (Cloudflare).
  * [Ek] DPI aracı   : KendiDPI'yi C:\\KendiDPI'ye kurar ve masaüstüne
                       "Kendi DPI" kısayolu koyar. Otomatik başlatma YOK, hep elle açılır.
                       (Discord vb. + DNS düzeltme + TTL bekçisi)
  * DPI'yi kaldır    : Sadece DPI aracını siler; TTL ve DNS ayarlarına dokunmaz.
  * Durum / test     : Ayarlar uygulanmış mı, DNS zehirli mi?
  * Ayarları geri al : Sadece TTL ve DNS'i eski haline döndürür; DPI aracına dokunmaz.
  * Geri al          : Her şeyi eski haline döndürür.

Komut satırı (test / otomasyon için):
  ayarlayici --islem uygula
  ayarlayici --islem durum
  ayarlayici --islem dpi --deneme   (hiçbir şey değiştirmeden ne yapacağını gösterir)
İşlemler: uygula, ttl, dns, dpi, dpi-kaldir, durum, ayar-geri-al, geri-al
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import json
import ntpath
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.request

VERSION = "1.2"
TTL = 65
FROZEN = getattr(sys, "frozen", False)
HERE = os.path.dirname(sys.executable if FROZEN else os.path.abspath(__file__))
BUNDLE = getattr(sys, "_MEIPASS", HERE)          # exe içine gömülü dosyalar

def find_src(name):
    """Dosyayı önce exe'nin içinde (gömülü), sonra exe/betiğin yanında arar."""
    for base in (BUNDLE, HERE, os.path.join(HERE, "..", "KendiDPI")):
        p = os.path.join(base, name)
        if os.path.exists(p):
            return p
    return None


BLOCK_IPS = {"195.175.254.2", "2a01:358:4014:a00::3"}   # Türk Telekom engel sayfası
TEST_HOST = "discord.com"

# Windows
WIN_DIR = r"C:\KendiDPI"
WIN_TASK = "KendiDPI"                  # eski sürümün otomatik başlatma görevi
WIN_LOGON_TASK = "KendiDPI_Oturum"      # yeni: "Windows açılınca tepside başlat" (KendiDPI ayarı)
WIN_DOH = ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]
DPI_FILES = ["dpi.py", "packetlib.py", "siteler.py", "arayuz.py", "gui_ortak.py", "domains.txt",
             "WinDivert.dll", "WinDivert64.sys"]


# ==========================================================================
# Çıktı ve komut çalıştırma
# ==========================================================================

def _fix_console():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def ok(msg):   print(f"  [ OK ]  {msg}")
def bad(msg):  print(f"  [HATA]  {msg}")
def info(msg): print(f"  [BİLGİ] {msg}")
def warn(msg): print(f"  [UYARI] {msg}")


def title(msg):
    print("\n" + msg + "\n" + "-" * len(msg))


class Runner:
    """Komutları ve dosya işlemlerini çalıştırır; deneme modunda sadece yazdırır."""

    def __init__(self, dry: bool):
        self.dry = dry

    def run(self, cmd, check=False, quiet=False, timeout=60):
        shown = cmd if isinstance(cmd, str) else " ".join(_q(c) for c in cmd)
        if self.dry:
            print(f"  (deneme) $ {shown}")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                               shell=isinstance(cmd, str), encoding="utf-8", errors="replace")
        except FileNotFoundError:
            r = subprocess.CompletedProcess(cmd, 127, "", "komut bulunamadı")
        except subprocess.TimeoutExpired:
            r = subprocess.CompletedProcess(cmd, 124, "", "zaman aşımı")
        if r.returncode != 0 and not quiet:
            err = (r.stderr or r.stdout or "").strip().splitlines()
            warn(f"Komut başarısız ({r.returncode}): {shown}" + (f"\n          {err[-1]}" if err else ""))
        if check and r.returncode != 0:
            raise RuntimeError(f"Komut başarısız: {shown}")
        return r

    def read(self, cmd, timeout=30) -> str:
        """Sadece okuma yapan komut: deneme modunda da gerçekten çalışır."""
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                  shell=isinstance(cmd, str), encoding="utf-8",
                                  errors="replace").stdout or ""
        except Exception:
            return ""

    def write(self, path, content):
        if self.dry:
            print(f"  (deneme) dosya yaz: {path}")
            for line in content.rstrip("\n").splitlines():
                print(f"           | {line}")
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)

    def remove(self, path):
        if self.dry:
            print(f"  (deneme) sil: {path}")
            return
        try:
            if os.path.isdir(path):
                shutil.rmtree(path)
            elif os.path.exists(path):
                os.remove(path)
        except OSError as e:
            warn(f"Silinemedi: {path} ({e})")

    def copy(self, src, dst):
        if self.dry:
            print(f"  (deneme) kopyala: {src} -> {dst}")
            return
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)


def _q(s: str) -> str:
    return f'"{s}"' if (" " in s and not s.startswith('"')) else s


# ==========================================================================
# Ortak DNS testi
# ==========================================================================

def doh_lookup(name: str):
    req = urllib.request.Request(f"https://cloudflare-dns.com/dns-query?name={name}&type=A",
                                 headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=8) as r:
        data = json.load(r)
    return sorted(a["data"] for a in data.get("Answer", []) if a.get("type") == 1)


def system_lookup(name: str):
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(name, 443, socket.AF_INET)})
    except OSError:
        return []


def _dns_query(name: str) -> bytes:
    q = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00\x00\x01\x00\x01"


def _dns_a(msg: bytes):
    out = []
    try:
        qd, an = struct.unpack_from("!HH", msg, 4)
        p = 12

        def skip(p):
            while True:
                n = msg[p]
                if n == 0:
                    return p + 1
                if n & 0xC0 == 0xC0:
                    return p + 2
                p += 1 + n
        for _ in range(qd):
            p = skip(p) + 4
        for _ in range(an):
            p = skip(p)
            t, _c, _ttl, ln = struct.unpack_from("!HHIH", msg, p)
            p += 10
            if t == 1 and ln == 4:
                out.append(socket.inet_ntoa(msg[p:p + 4]))
            p += ln
    except (struct.error, IndexError):
        pass
    return sorted(out)


def plain_udp_lookup(name: str, server="1.1.1.1"):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(4)
        s.sendto(_dns_query(name), (server, 53))
        data = s.recv(4096)
        s.close()
        return _dns_a(data)
    except OSError:
        return None


def dns_report():
    title("DNS testi (discord.com)")
    try:
        real = doh_lookup(TEST_HOST)
    except Exception as e:
        real = []
        warn(f"Gerçek adres DoH ile alınamadı: {e}")
    sysips = system_lookup(TEST_HOST)
    if not sysips:
        bad("Sistem DNS'i hiç cevap vermedi.")
    elif set(sysips) & BLOCK_IPS or (real and not set(sysips) & set(real)):
        bad(f"Sistem DNS'i ZEHİRLİ: {sysips}  (gerçek: {real or '?'})")
    else:
        ok(f"Sistem DNS'i doğru: {sysips}")
    plain = plain_udp_lookup(TEST_HOST)
    if not plain:
        info("Düz DNS (UDP 53 -> 1.1.1.1) cevap vermedi.")
    elif set(plain) & BLOCK_IPS or (real and not set(plain) & set(real)):
        msg = f"Düz DNS (UDP 53 -> 1.1.1.1) operatör tarafından ele geçiriliyor: {plain}"
        warn(msg + "\n          Kendi DNS'ini kullanan uygulamalar (ör. Discord) için "
                   "DPI aracının (ek seçenek) DNS düzeltmesi gerekir.")
    else:
        ok(f"Düz DNS (UDP 53) temiz: {plain}")


# ==========================================================================
# WINDOWS
# ==========================================================================

class Windows:
    name = "Windows"

    def __init__(self, r: Runner):
        self.r = r

    # ---------------- yardımcılar
    def ps(self, script: str, quiet=False):
        enc = base64.b64encode(script.encode("utf-16-le")).decode()
        if self.r.dry:
            print("  (deneme) PowerShell:")
            for line in script.strip().splitlines():
                print(f"           | {line}")
            return subprocess.CompletedProcess("", 0, "", "")
        return self.r.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                           "-EncodedCommand", enc], quiet=quiet, timeout=120)

    def hop_limits(self):
        res = {}
        for fam in ("ipv4", "ipv6"):
            out = self.r.read(["netsh", "int", fam, "show", "global"])
            m = re.search(r"Default Hop Limit\s*:\s*(\d+)", out) or re.search(r"(\d+)\s*hops", out)
            res[fam] = int(m.group(1)) if m else None
        return res

    # ---------------- TTL
    def apply_ttl(self):
        title(f"TTL {TTL} ayarlanıyor")
        for fam in ("ipv4", "ipv6"):
            self.r.run(["netsh", "int", fam, "set", "glob", f"defaultcurhoplimit={TTL}"])
        if not self.r.dry:
            h = self.hop_limits()
            (ok if h.get("ipv4") == TTL and h.get("ipv6") == TTL else bad)(
                f"IPv4={h.get('ipv4')} IPv6={h.get('ipv6')}")

    # ---------------- DNS
    def apply_dns(self):
        title("Şifreli DNS (DoH, Cloudflare) ayarlanıyor")
        servers = ",".join(f"'{s}'" for s in WIN_DOH)
        self.ps(f"""
$ErrorActionPreference = 'Continue'
$tpl = 'https://cloudflare-dns.com/dns-query'
foreach ($s in @({servers})) {{
  if (Get-DnsClientDohServerAddress -ServerAddress $s -ErrorAction SilentlyContinue) {{
    Set-DnsClientDohServerAddress -ServerAddress $s -DohTemplate $tpl -AllowFallbackToUdp $false -AutoUpgrade $true | Out-Null
  }} else {{
    Add-DnsClientDohServerAddress -ServerAddress $s -DohTemplate $tpl -AllowFallbackToUdp $false -AutoUpgrade $true | Out-Null
  }}
}}
Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {{
  Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @({servers})
  Write-Output ("  [ OK ]  " + $_.Name)
}}
Clear-DnsClientCache
""")
        info("Telefonu sonradan bağlarsan (yeni USB adaptörü) bu adımı tekrar çalıştır.")
        if not self.r.dry:
            time.sleep(2)
            dns_report()

    # ---------------- DPI
    def install_dpi(self):
        title(f"DPI aracı kuruluyor -> {WIN_DIR}")
        if find_src("KendiDPI.exe"):
            mode = "exe"
            sources = ["KendiDPI.exe", "domains.txt", "WinDivert.dll", "WinDivert64.sys"]
        else:
            mode = "python"
            sources = list(DPI_FILES)
        missing = [f for f in sources if not find_src(f)]
        if missing:
            bad("Eksik dosyalar: " + ", ".join(missing))
            info(f"Bu dosyalar ayarlayıcının yanında olmalı: {HERE}")
            if "WinDivert.dll" in missing:
                info("WinDivert dosyaları: GoodbyeDPI\\x86_64 klasöründen veya "
                     "github.com/basil00/WinDivert (2.2.2, x64).")
            return
        py = None
        if mode == "python":
            py = shutil.which("pythonw") or shutil.which("python")
            if not py:
                bad("Python bulunamadı. exe_yap.bat ile tek parça exe oluştur veya Python kur.")
                return

        # Çalışıyorsa durdur ki dosyalar güncellenebilsin.
        # Eski sürümlerin oluşturduğu otomatik başlatma görevi varsa onu da sil.
        self.r.run(["schtasks", "/End", "/TN", WIN_TASK], quiet=True)
        self.r.run(["schtasks", "/Delete", "/F", "/TN", WIN_TASK], quiet=True)
        self.r.run(["taskkill", "/F", "/IM", "KendiDPI.exe"], quiet=True)
        for f in sources:
            dst = ntpath.join(WIN_DIR, f)
            if f == "domains.txt" and os.path.isfile(dst):
                info("Mevcut domains.txt korundu (eklediğin uygulamalar silinmedi).")
                continue
            self.r.copy(find_src(f), dst)
        if mode == "python":
            for f in ("__init__.py", "test_packetlib.py"):
                src = find_src(os.path.join("tests", f))
                if src:
                    self.r.copy(src, ntpath.join(WIN_DIR, "tests", f))
        # Elle çalıştırma kısayolları
        py_console = (shutil.which("python") or "python") if mode == "python" else None
        run_cmd = (f'"{ntpath.join(WIN_DIR, "KendiDPI.exe")}"' if mode == "exe"
                   else f'"{py_console}" "{ntpath.join(WIN_DIR, "dpi.py")}"')
        self.r.write(ntpath.join(WIN_DIR, "test.bat"),
                     f"@echo off\r\n{run_cmd} selftest\r\npause\r\n")
        self.r.write(ntpath.join(WIN_DIR, "izle.bat"),
                     f"@echo off\r\n{run_cmd} --watch --stats-every 30\r\npause\r\n")
        self.r.remove(ntpath.join(WIN_DIR, "uygulama_ekle.bat"))     # eski sürümden kalmışsa

        # Otomatik başlatma yok: sadece masaüstü + Başlat menüsü kısayolu.
        if mode == "exe":
            target, arguments = ntpath.join(WIN_DIR, "KendiDPI.exe"), ""
        else:
            target, arguments = py_console, f'"{ntpath.join(WIN_DIR, "dpi.py")}"'
        self._make_shortcuts(target, arguments)
        ok("Kuruldu. Otomatik başlamaz; kullanmak istediğinde elle aç:")
        info('  Masaüstündeki "Kendi DPI" kısayolu (yönetici izni ister).')
        info("  Pencere açık kaldığı sürece çalışır, kapatınca durur.")
        info("Uygulama / site eklemek için: Kendi DPI penceresindeki 'Uygulamalar' sekmesi.")
        info(f"Test: {WIN_DIR}\\test.bat  |  Log: {WIN_DIR}\\logs\\dpi.log")
        info("GoodbyeDPI / zapret ile aynı anda kullanma.")

    def _make_shortcuts(self, target, arguments):
        def esc(s):
            return (s or "").replace("'", "''")
        r = self.ps(f"""
$shell = New-Object -ComObject WScript.Shell
$places = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonPrograms'))
foreach ($p in $places) {{
  $l = $shell.CreateShortcut((Join-Path $p 'Kendi DPI.lnk'))
  $l.TargetPath = '{esc(target)}'
  $l.Arguments = '{esc(arguments)}'
  $l.WorkingDirectory = '{esc(WIN_DIR)}'
  $l.Description = 'Kendi DPI - elle başlat'
  $l.Save()
}}
foreach ($p in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonPrograms'))) {{
  $old = Join-Path $p 'Kendi DPI Uygulama Ekle.lnk'     # eski sürümden kalmışsa
  if (Test-Path $old) {{ Remove-Item -Force $old }}
}}
""", quiet=True)
        if r.returncode == 0:
            ok('Kısayol oluşturuldu: Masaüstü + Başlat menüsü -> "Kendi DPI"')
        else:
            warn(f"Kısayol oluşturulamadı. Elle aç: {target} {arguments}".rstrip())

    def _remove_shortcuts(self):
        self.ps("""
foreach ($p in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonPrograms'),
                 [Environment]::GetFolderPath('Programs'))) {
  foreach ($n in 'Kendi DPI.lnk', 'Kendi DPI Test.lnk', 'Kendi DPI Uygulama Ekle.lnk') {
    $f = Join-Path $p $n
    if (Test-Path $f) { Remove-Item -Force $f }
  }
}
""", quiet=True)

    def dpi_status(self):
        installed = (os.path.isfile(ntpath.join(WIN_DIR, "KendiDPI.exe"))
                     or os.path.isfile(ntpath.join(WIN_DIR, "dpi.py")))
        tasks = self.r.read(["tasklist"]).lower()
        running = "kendidpi.exe" in tasks or bool(
            re.search(r"pythonw?\.exe", tasks) and installed and self._dpi_python_running())
        (ok if installed else info)(f"DPI aracı kurulu: {'evet' if installed else 'hayır'}")
        if installed:
            info(f"DPI aracı çalışıyor: {'evet' if running else 'hayır (elle başlat: masaüstündeki Kendi DPI)'}")
        if WIN_TASK in self.r.read(["schtasks", "/Query", "/TN", WIN_TASK]):
            warn("Eski otomatik başlatma görevi duruyor. DPI kurulumunu bir kez daha çalıştır, silinir.")
        for p in ("goodbyedpi.exe", "winws.exe"):
            if p in tasks:
                warn(f"{p} çalışıyor - KendiDPI ile çakışır, kapat.")

    def _dpi_python_running(self):
        out = self.r.read('wmic process where "name like \'python%\'" get commandline')
        return "dpi.py" in out

    def remove_dpi(self):
        title("DPI aracı kaldırılıyor")
        for task in (WIN_TASK, WIN_LOGON_TASK):
            self.r.run(["schtasks", "/End", "/TN", task], quiet=True)
            self.r.run(["schtasks", "/Delete", "/F", "/TN", task], quiet=True)
        self.r.run(["taskkill", "/F", "/IM", "KendiDPI.exe"], quiet=True)
        if not self.r.dry:
            time.sleep(1)
        self.r.run(["sc", "stop", "WinDivert"], quiet=True)
        self.r.run(["sc", "delete", "WinDivert"], quiet=True)
        self._remove_shortcuts()
        self.r.remove(WIN_DIR)
        ok("DPI aracı kaldırıldı.")

    # ---------------- durum / geri al
    def status(self):
        title("Durum (Windows)")
        h = self.hop_limits()
        (ok if h.get("ipv4") == TTL and h.get("ipv6") == TTL else bad)(
            f"TTL: IPv4={h.get('ipv4')} IPv6={h.get('ipv6')} (hedef {TTL})")
        out = self.r.read(["powershell", "-NoProfile", "-Command",
                           "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "
                           "$d=(Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses -join ','; "
                           "\"$($_.Name)=$d\" }"])
        for line in [l.strip() for l in out.splitlines() if "=" in l]:
            name, servers = line.split("=", 1)
            (ok if "1.1.1.1" in servers else info)(f"DNS {name}: {servers or '(otomatik)'}")
        self.dpi_status()
        dns_report()

    def undo_settings(self):
        """Sadece TTL ve DNS'i geri alır; DPI aracına (C:\\KendiDPI) dokunmaz."""
        title("Windows ayarları geri alınıyor")
        for fam in ("ipv4", "ipv6"):
            self.r.run(["netsh", "int", fam, "set", "glob", "defaultcurhoplimit=128"])
        ok("TTL Windows varsayılanına (128) döndü.")
        self.ps("""
Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {
  Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses
  Write-Output ("  [ OK ]  DNS otomatik: " + $_.Name)
}
Clear-DnsClientCache
""")

    def undo(self):
        self.undo_settings()
        if WIN_TASK in self.r.read(["schtasks", "/Query", "/TN", WIN_TASK]) or self.r.dry \
                or os.path.isdir(WIN_DIR):  # eski görev kalmışsa onu da temizle
            self.remove_dpi()


# ==========================================================================
# Yetki
# ==========================================================================

def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate():
    """Yönetici değilsek kendimizi yetkili olarak yeniden başlatırız."""
    args = sys.argv[1:] if FROZEN else [os.path.abspath(__file__)] + sys.argv[1:]
    params = " ".join(_q(a) for a in args)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    if rc <= 32:
        print("Yönetici izni verilmedi.")
        return 1
    return 0


# ==========================================================================
# Menü
# ==========================================================================

ACTIONS = {
    "1": ("uygula", "Önerilen ayarları uygula (TTL 65 + şifreli DNS)"),
    "2": ("ttl", "Sadece TTL 65"),
    "3": ("dns", "Sadece şifreli DNS"),
    "4": ("dpi", "[Ek] DPI aracını kur (Discord vb., elle başlatılır)"),
    "5": ("dpi-kaldir", "DPI aracını kaldır (TTL ve DNS kalır)"),
    "6": ("durum", "Durumu göster / test et"),
    "7": ("ayar-geri-al", "Sadece ayarları geri al (TTL, DNS; DPI aracı kalır)"),
    "8": ("geri-al", "Her şeyi geri al (TTL, DNS, DPI)"),
}


def do_action(target, action):
    if action == "uygula":
        target.apply_ttl()
        target.apply_dns()
    elif action == "ttl":
        target.apply_ttl()
    elif action == "dns":
        target.apply_dns()
    elif action == "dpi":
        target.install_dpi()
    elif action == "dpi-kaldir":
        target.remove_dpi()
    elif action == "durum":
        target.status()
    elif action == "ayar-geri-al":
        target.undo_settings()
    elif action == "geri-al":
        target.undo()


def ask(prompt, choices):
    while True:
        try:
            a = input(prompt).strip().lower()
        except EOFError:
            return None
        if a in choices:
            return a
        print("  Geçersiz seçim.")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv and os.name == "nt":                 # argümansız: pencere
        if not is_admin():
            return elevate()
        import ayarlayici_arayuz
        return ayarlayici_arayuz.main()
    try:
        import gui_ortak
        gui_ortak.ensure_console()
    except ImportError:
        pass
    _fix_console()
    ap = argparse.ArgumentParser(description="Kendi DPI ayarlayıcısı (argümansız: pencere)")
    ap.add_argument("--sistem", choices=["windows"], help=argparse.SUPPRESS)  # eski komutlarla uyum
    ap.add_argument("--islem", choices=[v[0] for v in ACTIONS.values()])
    ap.add_argument("--deneme", action="store_true",
                    help="hiçbir şeyi değiştirme, sadece ne yapılacağını göster")
    ap.add_argument("--evet", action="store_true", help="onay sorma")
    ap.add_argument("--konsol", action="store_true", help="pencere yerine konsol menüsü")
    args = ap.parse_args(argv)

    print(f"=== Kendi DPI Ayarlayıcı v{VERSION} ===")
    if os.name != "nt" and not args.deneme:
        bad(f"Bu araç sadece Windows'ta çalışır (bu bilgisayar: {platform.system()}). "
            "Sadece --deneme ile önizlenebilir.")
        return 1
    if not args.deneme and not is_admin():
        print("Yönetici yetkisi isteniyor...")
        return elevate()

    runner = Runner(args.deneme)
    target = Windows(runner)
    if args.deneme:
        info("DENEME MODU: hiçbir şey değiştirilmeyecek.")

    if args.islem:
        do_action(target, args.islem)
        return 0

    while True:
        print(f"\n[{target.name}] Ne yapmak istiyorsun?")
        for k, (act, label) in ACTIONS.items():
            print(f"  {k}) {label}")
        print("  0) Çıkış")
        a = ask("Seçim: ", set(ACTIONS) | {"0"})
        if a in (None, "0"):
            break
        action = ACTIONS[a][0]
        if action == "dpi-kaldir" and not args.evet:
            if ask("DPI aracı silinecek (TTL/DNS kalır). Emin misin? [e/h]: ", {"e", "h"}) != "e":
                continue
        if action == "ayar-geri-al" and not args.evet:
            if ask("TTL ve DNS geri alınacak (DPI aracı kalır). Emin misin? [e/h]: ",
                   {"e", "h"}) != "e":
                continue
        if action == "geri-al" and not args.evet:
            if ask("Tüm ayarlar geri alınacak. Emin misin? [e/h]: ", {"e", "h"}) != "e":
                continue
        try:
            do_action(target, action)
        except Exception as e:
            bad(f"Beklenmeyen hata: {e!r}")
    return 0


if __name__ == "__main__":
    code = main()
    if os.name == "nt" and FROZEN and sys.stdin and sys.stdin.isatty():
        input("\nKapatmak için Enter'a bas...")
    sys.exit(code)
