"""
siteler.py - domains.txt yönetimi: hazır uygulama listeleri, adres -> alan adı
çevirme, ekleme / silme. Ağ veya yönetici yetkisi gerektirmez (test edilebilir).
"""

from __future__ import annotations

import os
import re
from typing import Dict, Iterable, List, Tuple

# Hazır uygulamalar: ad -> alan adları. Alt alan adları otomatik kapsanır.
# Listede olmayan bir uygulama için menüdeki "öğren" seçeneğini kullan.
PRESETS: Dict[str, List[str]] = {
    "Discord": ["discord.com", "discord.gg", "discord.media", "discord.new", "discord.gift",
                "discord.gifts", "discord.dev", "discord.co", "discord.app", "discordapp.com",
                "discordapp.net", "discordcdn.com", "discordstatus.com",
                "discord-activities.com", "discordsays.com", "discordactivities.com",
                "dis.gd"],
    "Roblox": ["roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"],
    "Instagram": ["instagram.com", "cdninstagram.com", "ig.me"],
    "X (Twitter)": ["x.com", "twitter.com", "twimg.com", "t.co"],
    "Wattpad": ["wattpad.com"],
    "Imgur": ["imgur.com"],
}

CUSTOM_SECTION = "Kendi eklemelerin"

# İkinci seviye uzantılar: "site.com.tr" gibi adreslerde kök alan adı 3 parçalı olur.
_SECOND_LEVEL = {"com", "net", "org", "gov", "edu", "co", "gen", "biz", "info", "web",
                 "k12", "av", "bel", "pol", "tv", "ac", "or", "ne", "go"}

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def normalize(text: str):
    """Kullanıcının yazdığı adresi alan adına çevirir; geçersizse None.

    'https://www.Roblox.com/games/123' -> 'roblox.com'
    '*.rbxcdn.com' -> 'rbxcdn.com',  'cdn.site.net:443' -> 'cdn.site.net'
    """
    s = (text or "").strip().lower()
    if not s:
        return None
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)        # https://
    s = re.split(r"[/?#\\]", s, maxsplit=1)[0]          # yol
    s = s.rsplit("@", 1)[-1]                             # kullanici@
    s = re.sub(r":\d+$", "", s)                          # :443
    s = s.strip(".").lstrip("*.")
    if s.startswith("www."):
        s = s[4:]
    try:
        s = s.encode("idna").decode("ascii")             # türkçe karakterli alan adları
    except UnicodeError:
        return None
    labels = s.split(".")
    if len(labels) < 2 or not all(_LABEL.match(p) for p in labels):
        return None
    if labels[-1].isdigit():                             # IP adresi: SNI'da olmaz
        return None
    return s


def base_domain(host: str) -> str:
    """'apis.roblox.com' -> 'roblox.com',  'cdn.site.com.tr' -> 'site.com.tr'."""
    p = host.lower().rstrip(".").split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in _SECOND_LEVEL:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def covered(host: str, domains: Iterable[str]) -> bool:
    """host listedeki bir alan adı veya onun alt alan adı mı?"""
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def read_domains(path: str) -> List[str]:
    out = []
    if os.path.exists(path):
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                d = line.split("#", 1)[0].strip().lower()
                if d:
                    out.append(d.lstrip("*.").rstrip("."))
    return out


def _read_lines(path: str) -> List[str]:
    if not os.path.exists(path):
        return ["# DPI atlatmanın uygulanacağı alan adları. Her satıra bir alan adı.",
                "# Alt alan adları otomatik dahildir. '#' ile başlayan satırlar yorumdur.",
                ""]
    with open(path, encoding="utf-8-sig") as f:
        return f.read().splitlines()


def _write_lines(path: str, lines: List[str]):
    while lines and not lines[-1].strip():
        lines.pop()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)


def _header(section: str) -> str:
    return f"# --- {section} ---"


def add_domains(path: str, domains: Iterable[str], section: str = CUSTOM_SECTION
                ) -> Tuple[List[str], List[str]]:
    """Alan adlarını ilgili bölümün sonuna ekler.

    (eklenenler, zaten_kapsananlar) döner. Zaten listede olan veya listedeki bir
    alan adının alt alanı olanlar eklenmez.
    """
    existing = read_domains(path)
    added, skipped = [], []
    for d in domains:
        if d in added or d in skipped:
            continue
        if covered(d, existing + added):
            skipped.append(d)
        else:
            added.append(d)
    if not added:
        return added, skipped

    lines = _read_lines(path)
    head = _header(section)
    idx = next((i for i, l in enumerate(lines) if l.strip().lower() == head.lower()), None)
    if idx is None:
        while lines and not lines[-1].strip():
            lines.pop()
        lines += ["", head] + added
    else:
        # bölümün sonu: bir sonraki "# ---" başlığından önceki son dolu satır
        end = idx + 1
        while end < len(lines) and not lines[end].strip().startswith("# ---"):
            end += 1
        ins = end
        while ins > idx + 1 and not lines[ins - 1].strip():
            ins -= 1
        lines[ins:ins] = added
    _write_lines(path, lines)
    return added, skipped


def remove_domains(path: str, domains: Iterable[str]) -> List[str]:
    """Verilen alan adlarını (ve alt alanlarını) siler. Silinenleri döner.
    İçi boşalan bölüm başlıkları da silinir."""
    targets = [d.lower() for d in domains]
    lines = _read_lines(path)
    removed, kept = [], []
    for line in lines:
        d = line.split("#", 1)[0].strip().lower().lstrip("*.").rstrip(".")
        if d and covered(d, targets):
            removed.append(d)
        else:
            kept.append(line)
    if removed:
        _write_lines(path, _drop_empty_sections(kept))
    return removed


def _drop_empty_sections(lines: List[str]) -> List[str]:
    out = []
    i = 0
    while i < len(lines):
        if lines[i].strip().startswith("# ---"):
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith("# ---"):
                j += 1
            body = lines[i + 1:j]
            if any(l.split("#", 1)[0].strip() for l in body):
                out += lines[i:j]
            else:
                while out and not out[-1].strip():
                    out.pop()
                out.append("")
            i = j
        else:
            out.append(lines[i])
            i += 1
    return out


def preset_status(path: str) -> Dict[str, Tuple[int, int]]:
    """Her hazır uygulama için (listede olan, toplam) alan adı sayısı."""
    existing = read_domains(path)
    return {name: (sum(covered(d, existing) for d in ds), len(ds))
            for name, ds in PRESETS.items()}


def find_preset(name: str):
    n = name.strip().lower()
    for k in PRESETS:
        if k.lower() == n or k.lower().split()[0] == n:
            return k
    return None


def group_seen(hosts: Dict[str, int]) -> List[Tuple[str, int, List[str]]]:
    """Görülen SNI'ları kök alan adına göre gruplar: [(kök, toplam, [alt alanlar])],
    çok görülenden aza."""
    groups: Dict[str, Dict[str, int]] = {}
    for h, c in hosts.items():
        groups.setdefault(base_domain(h), {})[h] = c
    out = [(b, sum(sub.values()), sorted(sub, key=lambda x: -sub[x]))
           for b, sub in groups.items()]
    out.sort(key=lambda x: (-x[1], x[0]))
    return out


# --------------------------------------------------------------------------
# Bölümler, dışa / içe aktarma
# --------------------------------------------------------------------------

def read_sections(path: str) -> List[Tuple[str, List[str]]]:
    """domains.txt'i [(bölüm adı, [alan adları])] olarak okur. Boş bölümler atlanır."""
    out: List[Tuple[str, List[str]]] = []
    cur = None
    try:
        with open(path, encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
    except OSError:
        return out
    for line in lines:
        st = line.strip()
        if st.startswith("# ---"):
            cur = (st.strip("#- ").strip() or "Diğer", [])
            out.append(cur)
            continue
        d = st.split("#", 1)[0].strip().lower()
        if d:
            if cur is None:
                cur = ("Diğer", [])
                out.append(cur)
            cur[1].append(d.lstrip("*.").rstrip("."))
    return [s for s in out if s[1]]


def export_sections(path: str, out_path: str, names=None) -> int:
    """Seçili bölümleri (names=None ise hepsini) domains.txt biçiminde out_path'e yazar.
    Yazılan alan adı sayısını döner."""
    secs = [s for s in read_sections(path) if names is None or s[0] in names]
    lines = ["# Kendi DPI uygulama listesi. Kendi DPI > Uygulamalar > İçe aktar ile eklenir.", ""]
    n = 0
    for name, doms in secs:
        lines += [_header(name)] + doms + [""]
        n += len(doms)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines).rstrip("\n") + "\n")
    return n


def import_file(path: str, src: str) -> List[Tuple[str, List[str], List[str]]]:
    """src dosyasındaki bölümleri path'e ekler. [(bölüm, eklenenler, atlananlar)] döner.
    Geçersiz satırlar sessizce atlanır."""
    result = []
    for name, doms in read_sections(src):
        valid = [d for d in (normalize(x) for x in doms) if d]
        if not valid:
            continue
        section = re.sub(r"[#\r\n]", "", name).strip() or CUSTOM_SECTION
        added, skipped = add_domains(path, valid, section=section)
        result.append((section, added, skipped))
    return result


# --------------------------------------------------------------------------
# Site başına bölme stratejisi (site testi bulur, DPI kullanır)
# --------------------------------------------------------------------------

# (ad, bölme noktaları, ters sıra). İlki varsayılan stratejidir.
STRATEGIES = [
    ("1,midsni", "1,midsni", False),
    ("1,midsni ters", "1,midsni", True),
    ("2,sni ters", "2,sni", True),
    ("1,sni,midsni ters", "1,sni,midsni", True),
]


class StrategyStore:
    """stratejiler.json: {"alan.com": {"split": "2,sni", "disorder": true}}.
    Dosya değişince (en fazla 2 sn'de bir) yeniden okunur."""

    def __init__(self, path: str):
        self.path = path
        self.data: Dict[str, dict] = {}
        self._mtime = None
        self._next = 0.0
        self._reload()

    def _reload(self):
        import json
        try:
            m = os.stat(self.path).st_mtime_ns
        except OSError:
            self.data, self._mtime = {}, None
            return
        if m == self._mtime:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                raw = json.load(f)
            self.data = {k.lower(): v for k, v in raw.items()
                         if isinstance(v, dict) and isinstance(v.get("split"), str)}
        except (OSError, ValueError):
            self.data = {}
        self._mtime = m

    def lookup(self, host: str):
        """host için kayıtlı strateji (split, disorder) ya da None. En uzun eşleşme kazanır."""
        import time
        now = time.monotonic()
        if now >= self._next:
            self._next = now + 2
            self._reload()
        host = host.lower().rstrip(".")
        best = None
        for d, v in self.data.items():
            if (host == d or host.endswith("." + d)) and (best is None or len(d) > len(best)):
                best = d
        if best is None:
            return None
        v = self.data[best]
        return v["split"], bool(v.get("disorder"))

    def set(self, domain: str, split, disorder: bool = False):
        """split=None ise kaydı siler."""
        import json
        self._reload()
        data = dict(self.data)
        if split is None:
            data.pop(domain.lower(), None)
        else:
            data[domain.lower()] = {"split": split, "disorder": bool(disorder)}
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
        os.replace(tmp, self.path)
        self._mtime = None
        self._reload()
