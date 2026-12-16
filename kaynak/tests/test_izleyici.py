"""Bağlantı izleyici testleri: kayıt, kesinti dönemleri, temizlik, rapor hesapları.
Ağ / yönetici gerekmez (yalnızca Windows'ta 127.0.0.1'e tek bir gerçek ping atılır).
Çalıştır:  python -m tests.test_izleyici"""

import datetime as dt
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import izleyici as I  # noqa: E402

TZ = dt.timezone(dt.timedelta(hours=3))
T0 = dt.datetime(2026, 12, 10, 20, 0, 0, tzinfo=TZ)


def _tmpdir():
    return tempfile.mkdtemp(prefix="kd_izl_")


def _kural(son):
    """Test için basit kural: son 3 turda iki hedef de yanıtsızsa kesinti (başlangıç
    ilk yanıtsız tur), son tur 300 ms üstüyse yüksek gecikme."""
    if len(son) >= 3 and all(o.hepsi_yanitsiz for o in son[-3:]):
        return I.DURUM_KESINTI, son[-3].zaman
    if son[-1].en_iyi_rtt is not None and son[-1].en_iyi_rtt > 300:
        return I.DURUM_GECIKME
    return I.DURUM_NORMAL


def _oku(yol):
    with open(yol, encoding="utf-8-sig") as f:
        return [s.rstrip("\n").split(",") for s in f]


def _izleyici(d):
    return I.Izleyici(d, ping=None, ag_gecidi=None)


def _tur(izl, sn, a, b, gw=None):
    sonuc = {"1.1.1.1": (a, "ok" if a is not None else "zaman aşımı"),
             "8.8.8.8": (b, "ok" if b is not None else "zaman aşımı")}
    if gw is not None:
        sonuc["192.168.1.1"] = (gw, "ok")
    izl.tur_isle(T0 + dt.timedelta(seconds=sn), sonuc, "192.168.1.1" if gw is not None else None)


def test_sure_metni():
    assert I.sure_metni(5) == "5 sn"
    assert I.sure_metni(65) == "1 dk 05 sn"
    assert I.sure_metni(3725) == "1 sa 02 dk 05 sn"


def test_kova_yuzdelik():
    k = I._Kova()
    for v in range(1, 101):
        k.ekle(v)
    k.ekle(None)
    assert k.yuzdelik(50) == 50 and k.yuzdelik(95) == 95
    assert k.ustu_orani(90) == 0.10
    assert abs(k.kayip_orani - 1 / 101) < 1e-9
    assert I._Kova().yuzdelik(50) is None


def test_kesinti_donemi():
    eski = I.durum_degerlendir
    I.durum_degerlendir = _kural
    try:
        d = _tmpdir()
        izl = _izleyici(d)
        _tur(izl, 0, 30, 35, gw=2)
        _tur(izl, 2, None, None, gw=3)        # kesinti başlangıcı (geriye dönük)
        _tur(izl, 4, None, None, gw=3)
        assert izl.durum == I.DURUM_NORMAL
        _tur(izl, 6, None, None, gw=3)        # 3. yanıtsız tur: kesinti ilan edilir
        assert izl.durum == I.DURUM_KESINTI
        assert izl.olay_baslangic == T0 + dt.timedelta(seconds=2)
        _tur(izl, 8, None, 40)                # tek hedef yanıt verdi: kesinti biter
        assert izl.durum == I.DURUM_NORMAL
        _tur(izl, 10, 500, 450)               # gecikme
        _tur(izl, 12, 40, 41)

        k = _oku(os.path.join(d, "kesintiler_2026-12-10.csv"))
        assert k[0] == I.KESINTI_BASLIK
        assert k[1][0].endswith("20:00:02+03:00") and k[1][1].endswith("20:00:08+03:00")
        assert k[1][2] == "6" and k[1][4] == I.DURUM_KESINTI
        assert k[2][4] == I.DURUM_GECIKME and k[2][2] == "2"

        p = _oku(os.path.join(d, "ping_2026-12-10.csv"))
        assert p[0] == I.PING_BASLIK
        assert len(p) == 1 + 4 * 3 + 3 * 2     # 4 tur ağ geçidiyle, 3 tur geçitsiz
        assert p[1][1:] == ["1.1.1.1", "30", "ok", I.ROL_HEDEF]
        assert p[3][1:] == ["192.168.1.1", "2", "ok", I.ROL_GECIT]
        assert p[4][2] == "" and p[4][3] == "zaman aşımı"
    finally:
        I.durum_degerlendir = eski


def test_bosluk_olayi_kapatir():
    eski = I.durum_degerlendir
    I.durum_degerlendir = _kural
    try:
        d = _tmpdir()
        izl = _izleyici(d)
        for sn in (0, 2, 4):
            _tur(izl, sn, None, None)
        assert izl.durum == I.DURUM_KESINTI
        _tur(izl, 600, 30, 30)                # uykudan dönüş: 10 dk boşluk
        k = _oku(os.path.join(d, "kesintiler_2026-12-10.csv"))
        assert len(k) == 2 and k[1][2] == "4" and "uyku" in k[1][5]
        assert izl.durum == I.DURUM_NORMAL and len(izl._son) == 1
    finally:
        I.durum_degerlendir = eski


def test_hatali_kural_ping_kaydini_durdurmaz():
    eski = I.durum_degerlendir

    def bozuk(son):
        raise ZeroDivisionError

    I.durum_degerlendir = bozuk
    import logging
    logging.getLogger("dpi").disabled = True
    try:
        d = _tmpdir()
        izl = _izleyici(d)
        _tur(izl, 0, 30, 30)
        _tur(izl, 2, 30, 30)
        assert len(_oku(os.path.join(d, "ping_2026-12-10.csv"))) == 5
    finally:
        I.durum_degerlendir = eski
        logging.getLogger("dpi").disabled = False


def test_eski_ping_temizligi():
    d = _tmpdir()
    for ad in ("ping_2026-11-09.csv", "ping_2026-11-10.csv", "ping_2026-12-10.csv",
               "kesintiler_2026-01-01.csv", "rapor_x.txt"):
        open(os.path.join(d, ad), "w").close()
    assert I.eski_pingleri_sil(d, dt.date(2026, 12, 10)) == 1
    assert sorted(os.listdir(d)) == ["kesintiler_2026-01-01.csv", "ping_2026-11-10.csv",
                                     "ping_2026-12-10.csv", "rapor_x.txt"]


def test_rapor():
    eski = I.durum_degerlendir
    I.durum_degerlendir = _kural
    try:
        d = _tmpdir()
        izl = _izleyici(d)
        _tur(izl, 0, 50, 60, gw=2)            # 20:00 -> 18-21 dilimi
        _tur(izl, 2, 150, 250, gw=2)
        _tur(izl, 4, None, None, gw=2)
        _tur(izl, 6, None, None, gw=2)
        _tur(izl, 8, None, None, gw=2)
        _tur(izl, 10, 40, 40, gw=2)
        metin = I.rapor_metni(d, dt.date(2026, 12, 10), dt.date(2026, 12, 11),
                              simdi=dt.datetime(2026, 12, 12, 9, 0))
    finally:
        I.durum_degerlendir = eski
    assert "Tam kesinti     : 1 kez, toplam 6 sn" in metin
    assert "10.12.2026 20:00:04 – 20:00:10" in metin
    satir = next(s for s in metin.splitlines() if s.strip().startswith("18-21"))
    # 12 ping, 6 yanıt (40,40,50,60,150,250): medyan 50, %95 250, >100 2/6, >200 1/6, kayıp 6/12
    assert satir.split() == ["18-21", "12", "50", "ms", "250", "ms", "%33,3", "%16,7", "%50,00"]
    assert "Verisi olmayan : 11.12" in metin
    assert "İki hedefin birden yanıt vermediği tur: 3" in metin
    assert "ağ geçidinin yanıt verdiği tur: 3" in metin
    yol, _ = I.rapor_yaz(d, dt.date(2026, 12, 10), dt.date(2026, 12, 10))
    assert os.path.basename(yol) == "rapor_2026-12-10_2026-12-10.txt"


def _seri(rtts):
    """[(a, b), ...] turlarını izleyicinin yapacağı gibi sırayla kurala verir; her turdaki
    (durum, başlangıç_saniyesi) listesini döner."""
    I._onceki = (I.DURUM_NORMAL, None)
    son, out = [], []
    for i, (a, b) in enumerate(rtts):
        son.append(I.Olcum(T0 + dt.timedelta(seconds=2 * i), {"1.1.1.1": a, "8.8.8.8": b}))
        r = I.durum_degerlendir(son[-I.PENCERE_UST_SINIR:])
        durum, bas = r if isinstance(r, tuple) else (r, None)
        out.append((durum, None if bas is None else int((bas - T0).total_seconds())))
    return out


N, K, G = I.DURUM_NORMAL, I.DURUM_KESINTI, I.DURUM_GECIKME


def test_kural_tam_kesinti():
    iyi = [(30, 40)] * 20
    r = _seri(iyi + [(None, None)] * 2 + [(30, 40)])
    assert all(d == N for d, _ in r)                         # 2 kayıp tur kesinti değil
    r = _seri(iyi + [(None, None)] * 5 + [(30, 40)])
    assert [d for d, _ in r[20:]] == [N, N, K, K, K, N]
    assert r[22][1] == 40                                    # başlangıç: ilk yanıtsız tur (20. tur)
    r = _seri(iyi + [(None, 40)] * 10)                       # bir hedef yanıt veriyor: hat ayakta
    assert all(d == N for d, _ in r)


def test_kural_yuksek_gecikme():
    r = _seri([(30, 40)] * 20 + [(350, 400)] * 20)
    durumlar = [d for d, _ in r]
    assert G in durumlar and durumlar[:20] == [N] * 20
    ilk = durumlar.index(G)
    assert 20 < ilk < 20 + I.PENCERE                         # medyan dolunca, pencere dolmadan
    assert r[ilk][1] == 40                                   # başlangıç: ilk yavaş tur
    r = _seri([(30, 40)] * 20 + [(900, 900)] + [(30, 40)] * 5)
    assert all(d == N for d, _ in r)                         # tek sıçrama gecikme değil
    r = _seri([(30, None)] * 10 + [(300, 30)] * 10)          # en iyi hedef sayılır
    assert all(d == N for d, _ in r)


def test_kural_titreme_ve_kesinti_sonrasi():
    # 300 ms'de gecikmeye girer; 180 ms (giriş eşiğinin altı, çıkış eşiğinin üstü) çıkarmaz
    r = _seri([(300, 300)] * 20 + [(180, 180)] * 20)
    assert r[-1][0] == G
    r = _seri([(300, 300)] * 20 + [(100, 100)] * 20)
    assert r[-1][0] == N
    # uzun kesintiden sonra sahte "yüksek gecikme" oluşmaz
    r = _seri([(30, 40)] * 20 + [(None, None)] * 10 + [(30, 40)] * 15)
    assert [d for d, _ in r[30:]] == [N] * 15
    # tek tük kayıplar en kötü değer sayılır: yarıdan fazlası kayıpsa gecikme
    r = _seri([(30, 40)] * 15 + [(None, None), (None, None), (30, 40)] * 10)
    assert G in [d for d, _ in r[15:]] and K not in [d for d, _ in r]


def test_kural_seri_kopunca_durum_tasinmaz():
    I._onceki = (I.DURUM_GECIKME, T0)
    son = [I.Olcum(T0 + dt.timedelta(hours=1), {"1.1.1.1": 180, "8.8.8.8": 180})]
    assert I.durum_degerlendir(son) == (N, None)             # 180 ms yeni seride normal


def test_kural_izleyici_ile():
    """Gerçek kural izleyicinin içinde: kesinti dönemi dosyaya yazılır."""
    d = _tmpdir()
    izl = _izleyici(d)
    I._onceki = (I.DURUM_NORMAL, None)
    for i in range(10):
        _tur(izl, 2 * i, 30, 40)
    for i in range(10, 15):
        _tur(izl, 2 * i, None, None)
    assert izl.durum == K
    _tur(izl, 30, 30, 40)
    assert izl.durum == N
    satirlar = _oku(os.path.join(d, "kesintiler_2026-12-10.csv"))
    assert len(satirlar) == 2 and satirlar[1][4] == K, satirlar
    assert "T20:00:20" in satirlar[1][0] and satirlar[1][2] == "10"   # ilk yanıtsız tur, 10 sn


def test_gercek_ping():
    if os.name != "nt":
        return
    rtt, durum = I.icmp_ping("127.0.0.1", 65, 1000)
    assert durum == "ok" and rtt is not None and rtt < 100, (rtt, durum)


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"izleyici: {len(tests)} test geçti")
    return 0


if __name__ == "__main__":
    sys.exit(main())
