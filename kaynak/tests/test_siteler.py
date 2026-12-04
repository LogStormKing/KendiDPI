"""siteler.py testleri (yönetici / ağ gerekmez).  Çalıştır:  python -m tests.test_siteler"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import siteler as s  # noqa: E402

SAMPLE = """# başlık yorumu

# --- Discord ---
discord.com
discord.gg

# --- Kendi eklemelerin ---
roblox.com
"""


def _tmp(text=SAMPLE):
    fd, p = tempfile.mkstemp(suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return p


def test_normalize():
    assert s.normalize("https://www.Roblox.com/games/123?x=1") == "roblox.com"
    assert s.normalize("*.rbxcdn.com") == "rbxcdn.com"
    assert s.normalize("cdn.site.net:443") == "cdn.site.net"
    assert s.normalize("http://user@site.org/a") == "site.org"
    assert s.normalize("ekşi.com") == "xn--ek-tma.com" or s.normalize("ekşi.com").startswith("xn--")
    for bad in ("", "roblox", "1.2.3.4", "a..com", "-a.com", "has space.com"):
        assert s.normalize(bad) is None, bad


def test_base_domain():
    assert s.base_domain("apis.roblox.com") == "roblox.com"
    assert s.base_domain("roblox.com") == "roblox.com"
    assert s.base_domain("cdn.site.com.tr") == "site.com.tr"
    assert s.base_domain("a.b.co.uk") == "b.co.uk"
    assert s.base_domain("x.io") == "x.io"


def test_add_into_existing_section():
    p = _tmp()
    try:
        added, skipped = s.add_domains(p, ["site.com", "apis.roblox.com", "site.com"])
        assert added == ["site.com"] and skipped == ["apis.roblox.com"]
        lines = open(p, encoding="utf-8").read().splitlines()
        i = lines.index("# --- Kendi eklemelerin ---")
        assert lines[i + 1:i + 3] == ["roblox.com", "site.com"]
        assert s.read_domains(p) == ["discord.com", "discord.gg", "roblox.com", "site.com"]
    finally:
        os.remove(p)


def test_add_new_section_and_middle_section():
    p = _tmp()
    try:
        s.add_domains(p, ["x.com", "twimg.com"], section="X (Twitter)")
        s.add_domains(p, ["discord.media"], section="Discord")
        text = open(p, encoding="utf-8").read()
        assert text.endswith("# --- X (Twitter) ---\nx.com\ntwimg.com\n")
        assert "discord.gg\ndiscord.media\n\n# --- Kendi" in text
    finally:
        os.remove(p)


def test_add_preset_skips_existing():
    p = _tmp()
    try:
        added, skipped = s.add_domains(p, s.PRESETS["Roblox"], section="Roblox")
        assert "roblox.com" in skipped and "rbxcdn.com" in added
        have, total = s.preset_status(p)["Roblox"]
        assert have == total
    finally:
        os.remove(p)


def test_remove_and_empty_section():
    p = _tmp()
    try:
        assert s.remove_domains(p, ["roblox.com"]) == ["roblox.com"]
        text = open(p, encoding="utf-8").read()
        assert "Kendi eklemelerin" not in text and "discord.gg" in text
        assert s.remove_domains(p, ["nothere.com"]) == []
    finally:
        os.remove(p)


def test_missing_file_created():
    d = tempfile.mkdtemp()
    p = os.path.join(d, "domains.txt")
    try:
        added, _ = s.add_domains(p, ["site.com"])
        assert added == ["site.com"] and s.read_domains(p) == ["site.com"]
    finally:
        os.remove(p)
        os.rmdir(d)


def test_find_preset_and_group():
    assert s.find_preset("roblox") == "Roblox"
    assert s.find_preset("X") == "X (Twitter)"
    assert s.find_preset("yok") is None
    g = s.group_seen({"apis.roblox.com": 5, "roblox.com": 1, "c.rbxcdn.com": 2})
    assert g[0] == ("roblox.com", 6, ["apis.roblox.com", "roblox.com"])
    assert g[1][0] == "rbxcdn.com"


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"[ OK ] {t.__name__}")
    print(f"{len(tests)} test geçti.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
