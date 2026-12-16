"""
guncelleme.py - Yeni sürüm denetimi ve isteğe bağlı güncelleme.

Akış:
  1) denetle(): GitHub'daki son sürüme (releases/latest) bakar. Taslak ve ön sürümler
     bu uç noktada görünmez. Sürüm etiketi (v1.3.0) çalışan sürümden yeniyse bilgi döner.
  2) indir(): KendiDPI.exe'yi geçici klasöre indirir. SHA-256'sı GitHub'ın dosya için
     verdiği özetle (asset "digest") ya da release'teki SHA256SUMS.txt ile eşleşmezse
     dosya silinir ve güncelleme yapılmaz. Özet yoksa da yapılmaz.
  3) baslat_uygulama(): Çalışan exe'nin geçici bir KOPYASINI "--guncelle-uygula" ile
     başlatır ve programın kapanmasını ister. Kopya, eski süreç kapanınca KendiDPI.exe'yi
     yenisiyle değiştirir (eskisini .old olarak saklar, olmazsa geri koyar) ve yeni
     sürümü açar. Değiştirme işini yeni indirilen değil, şu an çalışan (bilinen) kod yapar.
  4) temizle(): Bir sonraki açılışta .old dosyasını ve geçici klasörü siler.

Hiçbir şey kullanıcı "Şimdi güncelle" demeden indirilmez ya da kurulmaz. Yalnızca
KendiDPI.exe değişir: domains.txt, ayarlar, stratejiler ve WinDivert dosyalarına dokunulmaz.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from typing import Callable, Dict, NamedTuple, Optional, Tuple

REPO = "LogStormKing/KendiDPI"
API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
ASSET = "KendiDPI.exe"
SUMS = "SHA256SUMS.txt"
# İndirme adresi yalnızca bu önekle başlayabilir (GitHub oradan kendi CDN'ine yönlendirir).
DOWNLOAD_PREFIX = f"https://github.com/{REPO}/releases/download/"
MAX_SIZE = 150 * 1024 * 1024
USER_AGENT = "KendiDPI-guncelleyici"
TMP_DIR = os.path.join(tempfile.gettempdir(), "kendidpi_guncelleme")
APPLY_FLAG = "--guncelle-uygula"


class Surum(NamedTuple):
    version: str            # "1.3.0"
    tag: str                # "v1.3.0"
    url: str                # KendiDPI.exe indirme adresi
    size: int
    sha256: Optional[str]   # asset digest'ten; yoksa SHA256SUMS.txt'den indirirken okunur
    sums_url: Optional[str]
    notes: str              # sürüm notları (kısa)
    page: str               # release sayfası


# ---------------------------------------------------------------- saf yardımcılar

def parse_version(text: str) -> Tuple[int, ...]:
    """'v1.2' / '1.2.0' / 'KendiDPI v1.10.3' -> (1, 2, 0) biçiminde, 3 haneye tamamlanmış.
    Sürüm bulunamazsa (0, 0, 0)."""
    m = re.search(r"(\d+(?:\.\d+)*)", text or "")
    if not m:
        return (0, 0, 0)
    parts = tuple(int(p) for p in m.group(1).split("."))[:4]
    return parts + (0,) * (3 - len(parts)) if len(parts) < 3 else parts


def is_newer(remote: str, local: str) -> bool:
    return parse_version(remote) > parse_version(local)


def parse_release(data: dict) -> Optional[Surum]:
    """GitHub releases/latest yanıtından KendiDPI.exe bilgisini çıkarır. Uygun dosya
    yoksa, adres beklenmedikse ya da taslak/ön sürümse None."""
    if not isinstance(data, dict) or data.get("draft") or data.get("prerelease"):
        return None
    tag = str(data.get("tag_name") or "")
    if parse_version(tag) == (0, 0, 0):
        return None
    assets = {a.get("name"): a for a in data.get("assets") or [] if isinstance(a, dict)}
    exe = assets.get(ASSET)
    if not exe:
        return None
    url = str(exe.get("browser_download_url") or "")
    if not url.startswith(DOWNLOAD_PREFIX):
        return None
    sha = None
    digest = str(exe.get("digest") or "")
    if digest.lower().startswith("sha256:") and re.fullmatch(r"[0-9a-fA-F]{64}", digest[7:]):
        sha = digest[7:].lower()
    sums = assets.get(SUMS)
    sums_url = str(sums.get("browser_download_url") or "") if sums else ""
    if not sums_url.startswith(DOWNLOAD_PREFIX):
        sums_url = None
    if sha is None and sums_url is None:
        return None                     # doğrulanamayan sürüm önerilmez
    notes = (data.get("body") or "").strip()
    return Surum(version=".".join(map(str, parse_version(tag))), tag=tag, url=url,
                 size=int(exe.get("size") or 0), sha256=sha, sums_url=sums_url,
                 notes=notes[:1500], page=str(data.get("html_url") or ""))


def parse_sums(text: str, name: str = ASSET) -> Optional[str]:
    """'sha256  KendiDPI.exe' satırlarından (sha256sum / certutil biçimi) özeti bulur."""
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$", line)
        if m and os.path.basename(m.group(2)) == name:
            return m.group(1).lower()
    return None


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def should_offer(s: Surum, local_version: str, skipped: str, snooze_until: float,
                 now: float, manual: bool = False) -> bool:
    """Kullanıcıya gösterilsin mi? Elle denetlemede "atla" / "sonra" dikkate alınmaz."""
    if not is_newer(s.version, local_version):
        return False
    if manual:
        return True
    if skipped and parse_version(skipped) == parse_version(s.version):
        return False
    return now >= snooze_until


# ---------------------------------------------------------------- ağ

def _get(url: str, timeout: float = 15):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/vnd.github+json"})
    return urllib.request.urlopen(req, timeout=timeout)


def denetle(timeout: float = 15) -> Optional[Surum]:
    """Son sürümü okur. Ağ hatasında istisna fırlatır; uygun sürüm yoksa None."""
    with _get(API_URL, timeout) as r:
        data = json.loads(r.read(2 * 1024 * 1024).decode("utf-8"))
    return parse_release(data)


def _final_host_ok(resp) -> bool:
    """Yönlendirmeden sonra varılan adres HTTPS ve GitHub'a ait mi."""
    u = urllib.parse.urlparse(resp.geturl())
    host = (u.hostname or "").lower()
    return u.scheme == "https" and (host == "github.com" or host.endswith(".github.com")
                                    or host.endswith(".githubusercontent.com"))


def indir(s: Surum, progress: Callable[[int, int], None] = None,
          cancelled: Callable[[], bool] = lambda: False) -> str:
    """KendiDPI.exe'yi indirir ve doğrular; doğrulanmış dosyanın yolunu döner.
    Herhangi bir sorunda dosyayı siler ve istisna fırlatır."""
    expected = s.sha256
    if expected is None and s.sums_url:
        with _get(s.sums_url) as r:
            if not _final_host_ok(r):
                raise OSError("SHA256SUMS beklenmeyen bir adresten geldi")
            expected = parse_sums(r.read(64 * 1024).decode("utf-8", "replace"))
    if not expected:
        raise OSError("Sürümün SHA-256 özeti bulunamadı, güncelleme yapılmadı")
    os.makedirs(TMP_DIR, exist_ok=True)
    path = os.path.join(TMP_DIR, f"KendiDPI-{s.version}.exe")
    part = path + ".part"
    try:
        with _get(s.url, timeout=30) as r, open(part, "wb") as f:
            if not _final_host_ok(r):
                raise OSError("Dosya beklenmeyen bir adresten geldi")
            total = int(r.headers.get("Content-Length") or s.size or 0)
            if total > MAX_SIZE:
                raise OSError("Dosya beklenenden büyük")
            done = 0
            while True:
                if cancelled():
                    raise OSError("İptal edildi")
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                done += len(chunk)
                if done > MAX_SIZE:
                    raise OSError("Dosya beklenenden büyük")
                f.write(chunk)
                if progress:
                    progress(done, total)
        with open(part, "rb") as f:
            if f.read(2) != b"MZ":
                raise OSError("İndirilen dosya bir Windows programı değil")
        got = sha256_file(part)
        if got != expected:
            raise OSError(f"SHA-256 eşleşmedi (beklenen {expected[:12]}…, gelen {got[:12]}…). "
                          "Dosya bozuk ya da değiştirilmiş; güncelleme yapılmadı.")
        os.replace(part, path)
        return path
    except BaseException:
        for p in (part, path):
            try:
                os.remove(p)
            except OSError:
                pass
        raise


# ---------------------------------------------------------------- uygulama

def baslat_uygulama(new_exe: str, target: str = None) -> None:
    """Çalışan exe'nin kopyasını değiştirici olarak başlatır. Dönünce program kapanmalı."""
    if not getattr(sys, "frozen", False):
        raise OSError("Kaynaktan çalışıyor: güncelleme yalnızca derlenmiş KendiDPI.exe'de yapılır")
    target = target or sys.executable
    os.makedirs(TMP_DIR, exist_ok=True)
    helper = os.path.join(TMP_DIR, f"KendiDPI-degistirici-{os.getpid()}.exe")
    shutil.copy2(sys.executable, helper)
    subprocess.Popen([helper, APPLY_FLAG, str(os.getpid()), new_exe, target],
                     cwd=TMP_DIR, close_fds=True,
                     creationflags=0x00000008 | 0x00000200)   # DETACHED | NEW_PROCESS_GROUP


def _wait_pid(pid: int, timeout: float) -> bool:
    """pid kapanana kadar bekler. Kapandıysa (ya da zaten yoksa) True."""
    if os.name != "nt":
        end = time.time() + timeout
        while time.time() < end:
            try:
                os.kill(pid, 0)
            except OSError:
                return True
            time.sleep(0.2)
        return False
    import ctypes
    k32 = ctypes.WinDLL("kernel32")
    k32.OpenProcess.restype = ctypes.c_void_p
    h = k32.OpenProcess(0x00100000, False, pid)              # SYNCHRONIZE
    if not h:
        return True
    try:
        return k32.WaitForSingleObject(ctypes.c_void_p(h), int(timeout * 1000)) == 0
    finally:
        k32.CloseHandle(ctypes.c_void_p(h))


def replace_file(target: str, new: str, tries: int = 20, delay: float = 0.5) -> None:
    """target'ı new ile değiştirir; eskisini target.old olarak saklar. Bir adım olmazsa
    eskisini geri koyar ve istisna fırlatır (antivirüs dosyayı kısa süre kilitleyebilir,
    o yüzden birkaç kez denenir)."""
    old = target + ".old"
    last = None
    for _ in range(tries):
        try:
            if os.path.exists(old):
                os.remove(old)
            os.replace(target, old)
            break
        except OSError as e:
            last = e
            time.sleep(delay)
    else:
        raise OSError(f"Eski dosya kenara alınamadı: {last}")
    try:
        shutil.copy2(new, target + ".new")
        os.replace(target + ".new", target)
    except OSError:
        try:
            if os.path.exists(target + ".new"):
                os.remove(target + ".new")
            os.replace(old, target)
        except OSError:
            pass
        raise


def _log(msg: str) -> None:
    try:
        os.makedirs(TMP_DIR, exist_ok=True)
        with open(os.path.join(TMP_DIR, "guncelleme.log"), "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def apply_main(argv) -> int:
    """Değiştirici kopyanın giriş noktası: <eski_pid> <yeni_exe> <hedef_exe>."""
    try:
        pid, new, target = int(argv[0]), argv[1], argv[2]
    except (IndexError, ValueError):
        return 2
    _log(f"başladı: pid={pid} yeni={new} hedef={target}")
    if not _wait_pid(pid, 60):
        _log("eski süreç 60 sn'de kapanmadı, vazgeçildi")
        return 1
    time.sleep(0.5)
    ok = True
    try:
        replace_file(target, new)
        _log("değiştirildi")
    except OSError as e:
        ok = False
        _log(f"HATA: {e}")
    # Başarılı olsun olmasın programı yeniden aç: kullanıcı programsız kalmasın.
    try:
        subprocess.Popen([target], cwd=os.path.dirname(target), close_fds=True,
                         creationflags=0x00000008)
    except OSError as e:
        _log(f"yeniden açılamadı: {e}")
    return 0 if ok else 1


def temizle(target: str = None) -> None:
    """Önceki güncellemeden kalanları siler (açılışta çağrılır, hata vermez)."""
    target = target or (sys.executable if getattr(sys, "frozen", False) else None)
    if target:
        try:
            os.remove(target + ".old")
        except OSError:
            pass
    if os.path.isdir(TMP_DIR):
        for name in os.listdir(TMP_DIR):
            if name.endswith(".exe") or name.endswith(".part"):
                try:
                    os.remove(os.path.join(TMP_DIR, name))
                except OSError:
                    pass                  # o an çalışan değiştirici: sonraki açılışta
