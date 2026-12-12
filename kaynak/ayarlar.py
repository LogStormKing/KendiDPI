"""
ayarlar.py - KendiDPI ayarları (ayarlar.json, exe'nin yanında) ve Windows açılışında
UAC sormadan başlatma görevi.
"""

from __future__ import annotations

import copy
import datetime
import json
import os
import subprocess
import sys
import tempfile
import threading

DEFAULTS = {
    "tray_on_close": True,          # kapatınca tepsiye küçül
    "start_on_open": True,          # açılınca hemen başlat
    "auto_start_hotspot": True,     # hotspot'a bağlanınca kapalıysa başlat
    "hotspot_ssids": [],            # kullanıcının "hotspot" dediği ağlar
    "not_hotspot_ssids": [],        # "hotspot değil" dediği ağlar
    "usage": {},                    # {"2026-12-04": bayt} hotspot'ta geçen veri
    "tray_hint_shown": False,
    "update_check": True,           # yeni sürümü kendiliğinden denetle
    "update_skip": "",              # "bu sürümü atla" denen sürüm
    "update_snooze": 0.0,           # "sonra" denince bu zamana kadar sorma (unix sn)
    "izleyici": True,               # bağlantı izleyici (ping kaydı, loglar/)
}
KEEP_DAYS = 31


class Settings:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.data = copy.deepcopy(DEFAULTS)
        try:
            with open(path, encoding="utf-8") as f:
                raw = json.load(f)
            for k, v in raw.items():
                if k in DEFAULTS and type(v) is type(DEFAULTS[k]):
                    self.data[k] = v
        except (OSError, ValueError):
            pass

    def __getitem__(self, k):
        with self.lock:
            return copy.deepcopy(self.data[k])

    def set(self, k, v, save=True):
        with self.lock:
            self.data[k] = v
        if save:
            self.save()

    def save(self):
        with self.lock:
            text = json.dumps(self.data, ensure_ascii=False, indent=1)
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(tmp, self.path)
        except OSError:
            pass

    # --- hotspot verisi
    def add_usage(self, nbytes: int, day: str = None):
        if nbytes <= 0:
            return
        day = day or datetime.date.today().isoformat()
        with self.lock:
            u = self.data["usage"]
            u[day] = int(u.get(day, 0)) + int(nbytes)
            for old in sorted(u)[:-KEEP_DAYS]:
                del u[old]

    def usage_today(self) -> int:
        with self.lock:
            return int(self.data["usage"].get(datetime.date.today().isoformat(), 0))

    def mark_ssid(self, ssid: str, hotspot: bool):
        """Ağı hotspot / değil olarak işaretler (diğer listeden çıkarır)."""
        add, rem = ("hotspot_ssids", "not_hotspot_ssids") if hotspot else \
            ("not_hotspot_ssids", "hotspot_ssids")
        with self.lock:
            if ssid not in self.data[add]:
                self.data[add].append(ssid)
            if ssid in self.data[rem]:
                self.data[rem].remove(ssid)
        self.save()

    def unmark_ssid(self, ssid: str):
        with self.lock:
            for k in ("hotspot_ssids", "not_hotspot_ssids"):
                if ssid in self.data[k]:
                    self.data[k].remove(ssid)
        self.save()


# --------------------------------------------------------------------------
# Windows açılışında başlatma (Görev Zamanlayıcı, en yüksek yetki -> UAC sormaz)
# --------------------------------------------------------------------------

TASK_NAME = "KendiDPI_Oturum"     # eski sürümün "KendiDPI" görevinden farklı olmalı

_TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Kendi DPI - oturum açılınca tepside başlat</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId><Delay>PT10S</Delay></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{cmd}</Command><Arguments>{args}</Arguments><WorkingDirectory>{wd}</WorkingDirectory></Exec></Actions>
</Task>
"""


def _xml_escape(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def launch_command():
    """(program, argümanlar, çalışma klasörü): exe ise kendisi, kaynaksa pythonw dpi.py."""
    if getattr(sys, "frozen", False):
        return sys.executable, "--tepsi", os.path.dirname(sys.executable)
    py = sys.executable
    w = os.path.join(os.path.dirname(py), "pythonw.exe")
    if os.path.exists(w):
        py = w
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dpi.py")
    return py, f'"{src}" --tepsi', os.path.dirname(src)


def _out(r) -> str:
    """schtasks çıktısı konsol kod sayfasında (Türkçe Windows'ta cp857) gelir."""
    raw = (r.stderr or r.stdout or b"")
    for enc in ("oem", "utf-8"):
        try:
            return raw.decode(enc).strip()
        except (LookupError, UnicodeDecodeError):
            pass
    return raw.decode("latin-1", "replace").strip()


def autostart_enabled() -> bool:
    try:
        r = subprocess.run(["schtasks", "/Query", "/TN", TASK_NAME], capture_output=True,
                           timeout=15)
        return r.returncode == 0
    except Exception:
        return False


def set_autostart(enabled: bool):
    """(başarılı mı, mesaj). Yönetici yetkisi gerekir."""
    try:
        if not enabled:
            r = subprocess.run(["schtasks", "/Delete", "/F", "/TN", TASK_NAME],
                               capture_output=True, timeout=15)
            return (r.returncode == 0 or not autostart_enabled()), _out(r)
        user = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}".lstrip("\\")
        cmd, args, wd = launch_command()
        xml = _TASK_XML.format(user=_xml_escape(user), cmd=_xml_escape(cmd),
                               args=_xml_escape(args), wd=_xml_escape(wd))
        fd, path = tempfile.mkstemp(suffix=".xml")
        with os.fdopen(fd, "w", encoding="utf-16") as f:
            f.write(xml)
        try:
            r = subprocess.run(["schtasks", "/Create", "/F", "/TN", TASK_NAME, "/XML", path],
                               capture_output=True, timeout=15)
        finally:
            os.remove(path)
        return r.returncode == 0, _out(r)
    except Exception as e:
        return False, repr(e)
