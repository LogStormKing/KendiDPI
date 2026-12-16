"""
yayinla.py - Derlenmiş exe'leri GitHub'da yeni sürüm (release) olarak yayınlar.
Uygulamadaki güncelleyici bu sürümleri görür.

Önce exe_yap.bat ile derle, değişiklikleri commit'le ve GitHub'a gönder (push). Sonra:

    python yayinla.py --notlar "Neler değişti..."             (sadece kontrol, yayınlamaz)
    python yayinla.py --notlar-dosya notlar.md --yayinla        (yayınlar)

Kontroller (biri tutmazsa yayınlamaz):
  * dpi.VERSION, surum_kendidpi.txt ve KendiDPI.exe'nin içindeki sürüm aynı mı?
    (Aynı değilse kullanıcılar her açılışta "yeni sürüm var" görür: sonsuz güncelleme.)
  * Sürüm GitHub'daki son sürümden yeni mi?
  * Çalışma ağacı temiz mi, HEAD GitHub'a gönderilmiş mi? (Etiket bu commit'e konur.)
  * exe'ler kaynak kodundan yeni mi? (Eski derlemeyi yayınlamamak için.)
Gerekenler: gh (GitHub CLI, oturum açık), git.
"""

from __future__ import annotations

import argparse
import ctypes
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import guncelleme  # noqa: E402

REPO = guncelleme.REPO
ASSETS = [os.path.join(ROOT, "KendiDPI", "KendiDPI.exe"), os.path.join(ROOT, "Ayarlayici.exe")]


def run(cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       cwd=ROOT)
    if check and r.returncode != 0:
        raise SystemExit(f"[HATA] {' '.join(cmd)}\n{r.stderr.strip()}")
    return r.stdout.strip()


def source_version() -> str:
    text = open(os.path.join(HERE, "dpi.py"), encoding="utf-8").read()
    m = re.search(r'^VERSION\s*=\s*"([^"]+)"', text, re.M)
    if not m:
        raise SystemExit("[HATA] dpi.py içinde VERSION bulunamadı")
    return m.group(1)


def versionfile_version() -> str:
    text = open(os.path.join(HERE, "surum_kendidpi.txt"), encoding="utf-8").read()
    m = re.search(r"StringStruct\('FileVersion',\s*'([^']+)'\)", text)
    return m.group(1) if m else ""


def exe_version(path: str) -> str:
    """exe'nin gömülü dosya sürümü (Özellikler > Ayrıntılar)."""
    ver = ctypes.WinDLL("version")
    size = ver.GetFileVersionInfoSizeW(path, None)
    if not size:
        return ""
    buf = ctypes.create_string_buffer(size)
    if not ver.GetFileVersionInfoW(path, 0, size, buf):
        return ""
    p, n = ctypes.c_void_p(), ctypes.c_uint()
    if not ver.VerQueryValueW(buf, "\\", ctypes.byref(p), ctypes.byref(n)):
        return ""
    ffi = (ctypes.c_uint32 * 13).from_address(p.value)    # VS_FIXEDFILEINFO
    ms, ls = ffi[2], ffi[3]
    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}"


def main() -> int:
    ap = argparse.ArgumentParser(description="KendiDPI sürümünü GitHub'da yayınlar.")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--notlar", help="sürüm notları (metin)")
    g.add_argument("--notlar-dosya", help="sürüm notları dosyası (Markdown)")
    ap.add_argument("--yayinla", action="store_true",
                    help="gerçekten yayınla (yoksa sadece kontrol eder)")
    args = ap.parse_args()

    v = ".".join(map(str, guncelleme.parse_version(source_version())))
    tag = f"v{v}"
    problems = []

    if guncelleme.parse_version(versionfile_version()) != guncelleme.parse_version(v):
        problems.append(f"surum_kendidpi.txt sürümü ({versionfile_version()}) dpi.VERSION "
                        f"({v}) ile aynı değil")
    for a in ASSETS:
        if not os.path.isfile(a):
            problems.append(f"{os.path.relpath(a, ROOT)} yok: önce exe_yap.bat")
    exe = ASSETS[0]
    if os.path.isfile(exe):
        ev = exe_version(exe)
        if guncelleme.parse_version(ev) != guncelleme.parse_version(v):
            problems.append(f"KendiDPI.exe içindeki sürüm {ev or '?'}, beklenen {v}: "
                            "exe_yap.bat ile yeniden derle")
        newest_src = max(os.path.getmtime(p) for p in glob.glob(os.path.join(HERE, "*.py")))
        if os.path.getmtime(exe) < newest_src:
            problems.append("KendiDPI.exe kaynak koddan eski: exe_yap.bat ile yeniden derle")

    latest = run(["gh", "release", "view", "-R", REPO, "--json", "tagName", "-q", ".tagName"],
                 check=False)
    if latest and not guncelleme.is_newer(v, latest):
        problems.append(f"{tag}, GitHub'daki son sürümden ({latest}) yeni değil: dpi.VERSION "
                        "ve surum_kendidpi.txt'yi artır")
    if run(["git", "status", "--porcelain", "--untracked-files=no"]):
        problems.append("çalışma ağacında commit'lenmemiş değişiklik var")
    head = run(["git", "rev-parse", "HEAD"])
    if not run(["git", "branch", "-r", "--contains", head], check=False):
        problems.append("HEAD GitHub'a gönderilmemiş (git push)")

    print(f"Sürüm:       {tag}   (GitHub'daki son: {latest or 'yok'})")
    print(f"Commit:      {head[:10]}")
    sums = []
    for a in ASSETS:
        if os.path.isfile(a):
            h = guncelleme.sha256_file(a)
            sums.append(f"{h}  {os.path.basename(a)}")
            print(f"Dosya:       {os.path.relpath(a, ROOT)}  {os.path.getsize(a) / 2**20:.1f} MB  "
                  f"sha256 {h[:16]}…")
    if problems:
        print("\nYayınlanamaz:")
        for p in problems:
            print("  - " + p)
        return 1
    if not args.yayinla:
        print("\nKontroller tamam. Yayınlamak için aynı komutu --yayinla ile çalıştır.")
        return 0

    with tempfile.TemporaryDirectory() as d:
        sums_path = os.path.join(d, guncelleme.SUMS)
        with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(sums) + "\n")
        notes = args.notlar_dosya
        if args.notlar is not None:
            notes = os.path.join(d, "notlar.md")
            with open(notes, "w", encoding="utf-8") as f:
                f.write(args.notlar)
        out = run(["gh", "release", "create", tag, "-R", REPO, "--target", head,
                   "--title", f"Kendi DPI {tag}", "--notes-file", notes,
                   *ASSETS, sums_path])
    print(f"\nYayınlandı: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
