"""Güncelleyici testleri. Ağ / yönetici gerekmez (GitHub yanıtları taklit edilir).
Çalıştır:  python -m tests.test_guncelleme"""

import hashlib
import io
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import guncelleme as gu  # noqa: E402

DL = gu.DOWNLOAD_PREFIX + "v1.3.0/"
EXE = b"MZ" + b"\x90" * 5000
EXE_SHA = hashlib.sha256(EXE).hexdigest()


def _release(**over):
    data = {
        "tag_name": "v1.3.0", "draft": False, "prerelease": False,
        "html_url": f"https://github.com/{gu.REPO}/releases/tag/v1.3.0",
        "body": "Yenilikler",
        "assets": [{"name": "KendiDPI.exe", "size": len(EXE),
                    "browser_download_url": DL + "KendiDPI.exe",
                    "digest": "sha256:" + EXE_SHA},
                   {"name": "Ayarlayici.exe", "size": 1,
                    "browser_download_url": DL + "Ayarlayici.exe"}],
    }
    data.update(over)
    return data


def test_versions():
    p = gu.parse_version
    assert p("v1.2") == (1, 2, 0) and p("1.2.0") == (1, 2, 0) and p("Kendi DPI v1.10.3") == (1, 10, 3)
    assert p("") == (0, 0, 0) and p("sürüm yok") == (0, 0, 0)
    assert gu.is_newer("v1.3.0", "1.2") and gu.is_newer("1.10", "1.9")
    assert not gu.is_newer("v1.2.0", "1.2") and not gu.is_newer("1.1.9", "1.2")


def test_parse_release():
    s = gu.parse_release(_release())
    assert s.version == "1.3.0" and s.tag == "v1.3.0" and s.sha256 == EXE_SHA
    assert s.url == DL + "KendiDPI.exe" and s.notes == "Yenilikler"
    assert gu.parse_release(_release(draft=True)) is None
    assert gu.parse_release(_release(prerelease=True)) is None
    assert gu.parse_release(_release(tag_name="son")) is None
    assert gu.parse_release({}) is None and gu.parse_release(None) is None
    # başka bir yerden indirme adresi: reddedilir
    bad = _release()
    bad["assets"][0]["browser_download_url"] = "https://kotu.example/KendiDPI.exe"
    assert gu.parse_release(bad) is None
    # özet yoksa ve SHA256SUMS da yoksa önerilmez
    nod = _release()
    del nod["assets"][0]["digest"]
    assert gu.parse_release(nod) is None
    # özet yok ama SHA256SUMS.txt var: indirirken oradan okunur
    nod["assets"].append({"name": "SHA256SUMS.txt", "browser_download_url": DL + "SHA256SUMS.txt"})
    s = gu.parse_release(nod)
    assert s.sha256 is None and s.sums_url == DL + "SHA256SUMS.txt"
    # bozuk digest yok sayılır
    weird = _release()
    weird["assets"][0]["digest"] = "sha256:zzz"
    assert gu.parse_release(weird) is None


def test_parse_sums():
    text = f"{'a' * 64}  Ayarlayici.exe\n{EXE_SHA.upper()} *KendiDPI.exe\n"
    assert gu.parse_sums(text) == EXE_SHA
    assert gu.parse_sums("bozuk satır\n") is None


def test_should_offer():
    s = gu.parse_release(_release())
    now = 1000.0
    assert gu.should_offer(s, "1.2", "", 0.0, now)
    assert not gu.should_offer(s, "1.3", "", 0.0, now)                  # zaten güncel
    assert not gu.should_offer(s, "1.2", "1.3.0", 0.0, now)             # atlandı
    assert gu.should_offer(s, "1.2", "1.2.5", 0.0, now)                 # başka sürüm atlanmıştı
    assert not gu.should_offer(s, "1.2", "", now + 60, now)             # "sonra" süresi dolmadı
    assert gu.should_offer(s, "1.2", "1.3.0", now + 60, now, manual=True)   # elle denetleme


class _Resp(io.BytesIO):
    def __init__(self, body, url):
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body))}
        self._url = url

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def _with_fake_download(body, final_url="https://objects.githubusercontent.com/x", sums=None):
    saved, saved_tmp = gu._get, gu.TMP_DIR
    gu.TMP_DIR = tempfile.mkdtemp(prefix="kd_upd_")

    def fake_get(url, timeout=15):
        if url.endswith("SHA256SUMS.txt"):
            return _Resp(sums.encode(), final_url)
        return _Resp(body, final_url)
    gu._get = fake_get
    return saved, saved_tmp


def _restore(saved):
    gu._get, gu.TMP_DIR = saved


def test_download_verified():
    s = gu.parse_release(_release())
    saved = _with_fake_download(EXE)
    try:
        seen = []
        path = gu.indir(s, progress=lambda d, t: seen.append((d, t)))
        assert open(path, "rb").read() == EXE and seen[-1] == (len(EXE), len(EXE))
        assert not os.path.exists(path + ".part")
    finally:
        _restore(saved)


def test_download_rejects_bad_files():
    s = gu.parse_release(_release())
    cases = [
        (b"MZ" + b"\x00" * 5000, "https://objects.githubusercontent.com/x", "SHA-256"),  # farklı içerik
        (b"<html>hata</html>", "https://objects.githubusercontent.com/x", "Windows"),   # exe değil
        (EXE, "https://kotu.example/x", "beklenmeyen"),                                 # yönlendirme
        (EXE, "http://objects.githubusercontent.com/x", "beklenmeyen"),                 # HTTPS değil
    ]
    for body, final, word in cases:
        saved = _with_fake_download(body, final)
        try:
            try:
                gu.indir(s)
                raise AssertionError(f"kabul edilmemeliydi: {word}")
            except OSError as e:
                assert word in str(e), (word, e)
            assert os.listdir(gu.TMP_DIR) == [], os.listdir(gu.TMP_DIR)          # artık dosya yok
        finally:
            _restore(saved)


def test_download_with_sums_file():
    nod = _release()
    del nod["assets"][0]["digest"]
    nod["assets"].append({"name": "SHA256SUMS.txt", "browser_download_url": DL + "SHA256SUMS.txt"})
    s = gu.parse_release(nod)
    saved = _with_fake_download(EXE, sums=f"{EXE_SHA}  KendiDPI.exe\n")
    try:
        assert open(gu.indir(s), "rb").read() == EXE
    finally:
        _restore(saved)


def test_replace_file():
    d = tempfile.mkdtemp(prefix="kd_rep_")
    target, new = os.path.join(d, "KendiDPI.exe"), os.path.join(d, "yeni.exe")
    open(target, "wb").write(b"eski")
    open(new, "wb").write(b"yeni")
    gu.replace_file(target, new)
    assert open(target, "rb").read() == b"yeni" and open(target + ".old", "rb").read() == b"eski"
    # yeni dosya yoksa: eskisi geri konur
    open(target, "wb").write(b"calisan")
    try:
        gu.replace_file(target, os.path.join(d, "yok.exe"), tries=1)
        raise AssertionError("hata vermeliydi")
    except OSError:
        pass
    assert open(target, "rb").read() == b"calisan" and not os.path.exists(target + ".new")
    gu.temizle(target)
    assert not os.path.exists(target + ".old")


def test_apply_waits_for_old_process():
    d = tempfile.mkdtemp(prefix="kd_app_")
    target, new = os.path.join(d, "KendiDPI.exe"), os.path.join(d, "yeni.exe")
    open(target, "wb").write(b"eski")
    open(new, "wb").write(b"yeni")
    old = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1.5)"])
    launched = []
    saved_popen, saved_tmp = gu.subprocess.Popen, gu.TMP_DIR
    gu.TMP_DIR = d

    class FakePopen:
        def __init__(self, cmd, **k):
            launched.append(cmd)
    gu.subprocess.Popen = FakePopen
    try:
        t = time.time()
        assert gu.apply_main([str(old.pid), new, target]) == 0
        assert time.time() - t >= 1.0, "eski süreç kapanmadan değiştirildi"
        assert open(target, "rb").read() == b"yeni"
        assert launched == [[target]]                                   # yeni sürüm açıldı
        assert "değiştirildi" in open(os.path.join(d, "guncelleme.log"), encoding="utf-8").read()
        assert gu.apply_main(["bozuk"]) == 2
    finally:
        gu.subprocess.Popen, gu.TMP_DIR = saved_popen, saved_tmp
        old.wait()


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"[ OK ] {t.__name__}")
    print(f"{len(tests)} test geçti.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
