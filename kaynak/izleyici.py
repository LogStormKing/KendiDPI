"""
izleyici.py - Bağlantı izleyici. Her ~2 saniyede 1.1.1.1 ve 8.8.8.8'e ping (ICMP echo)
atar, sonuçları günlük CSV'lere yazar, kesinti / yüksek gecikme dönemlerini kaydeder ve
şikâyete eklenebilecek sade bir .txt rapor üretir.

DPI atlatmadan tamamen bağımsızdır: kendi thread'inde çalışır, WinDivert kullanmaz,
bir hata olursa yalnızca kendisi durur.

Ping, Windows'un IcmpSendEcho API'siyle (iphlpapi.dll) atılır: ping.exe çıktısı okunmaz
(Türkçe / İngilizce fark etmez), yönetici yetkisi ya da ek kütüphane gerekmez.

WinDivert ile ilişkisi:
  * Gelen yanıtlar hiçbir filtreye takılmaz (bütün filtreler "outbound").
  * Giden istekler yalnızca TTL bekçisinin filtresine (TTL != 65) takılabilirdi; istekler
    KendiDPI'ın hedef TTL'iyle gönderildiği için bekçi onları hiç görmez, ölçüme gecikme
    eklenmez.

Kayıtlar (loglar/ klasörü):
  ping_YYYY-MM-DD.csv        her ölçüm (30 günden eskiler silinir)
  kesintiler_YYYY-MM-DD.csv  kesinti / yüksek gecikme dönemleri (silinmez)
  rapor_*.txt                "KendiDPI.exe rapor" çıktısı
"""

from __future__ import annotations

import collections
import csv
import ctypes
import datetime as dt
import glob
import logging
import os
import re
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple

log = logging.getLogger("dpi")

HEDEFLER = ("1.1.1.1", "8.8.8.8")
HEDEF_ADLARI = {"1.1.1.1": "Cloudflare", "8.8.8.8": "Google"}
ARALIK_SN = 2.0
PING_ZAMAN_ASIMI_MS = 1500
AG_GECIDI_YENILE_SN = 60
BOSLUK_SN = 10              # iki tur arası bundan uzunsa (uyku, donma) seri kopmuş sayılır
PING_SAKLA_GUN = 30
PENCERE_UST_SINIR = 300     # durum_degerlendir'e verilen en fazla tur (≈ 10 dk)

DURUM_NORMAL = "normal"
DURUM_KESINTI = "tam kesinti"
DURUM_GECIKME = "yüksek gecikme"
DURUMLAR = (DURUM_NORMAL, DURUM_KESINTI, DURUM_GECIKME)
# str.upper() Türkçe i'yi "I" yapar; konsol uyarısı için elle yazıldı
_BUYUK = {DURUM_KESINTI: "TAM KESİNTİ", DURUM_GECIKME: "YÜKSEK GECİKME"}

ROL_HEDEF = "hedef"
ROL_GECIT = "ağ geçidi"     # modem / telefon: kurala girmez, raporda karşılaştırma için

PING_BASLIK = ["zaman", "hedef", "rtt_ms", "durum", "rol"]
KESINTI_BASLIK = ["baslangic", "bitis", "sure_sn", "sure", "tur", "not"]


# ==========================================================================
# Kesinti tespit kuralı
# ==========================================================================

class Olcum(NamedTuple):
    """Bir ölçüm turu: aynı anda iki internet hedefine atılan ping'ler."""
    zaman: dt.datetime
    rtt: Dict[str, Optional[int]]       # {"1.1.1.1": 34, "8.8.8.8": None}  None = yanıt yok

    @property
    def hepsi_yanitsiz(self) -> bool:
        """İki hedef de yanıt vermediyse True (hat sorunu adayı)."""
        return all(v is None for v in self.rtt.values())

    @property
    def en_iyi_rtt(self) -> Optional[int]:
        """Yanıt veren hedeflerin en düşük RTT'si; hiçbiri yanıt vermediyse None."""
        ok = [v for v in self.rtt.values() if v is not None]
        return min(ok) if ok else None


# Kural parametreleri (durum_degerlendir kullanır).
ARDISIK_TIMEOUT = 3      # tam kesinti: kaç ardışık turda İKİ hedef de yanıtsız olmalı
GECIKME_ESIK_MS = 200    # bu RTT'nin üstü "yüksek" sayılır
PENCERE = 15             # yüksek gecikme için bakılacak son tur sayısı (15 tur ≈ 30 sn)


def durum_degerlendir(son_olcumler: List[Olcum]):
    """Son ölçümlere bakıp hattın şu anki durumunu söyler.

    son_olcumler: eskiden yeniye Olcum listesi (en fazla PENCERE_UST_SINIR tur). Liste
        bilgisayar uykudan dönünce / program donunca sıfırlanır, yani hep kesintisiz bir
        ölçüm serisidir. Son eleman = az önce biten tur.

    Dönüş: DURUM_NORMAL, DURUM_KESINTI ya da DURUM_GECIKME.
        İstersen (durum, baslangic_zamani) da döndürebilirsin: örneğin kesintiyi 3
        ardışık timeout'tan sonra ilan ediyorsan gerçek başlangıç ilk timeout'tur:
            return DURUM_KESINTI, son_olcumler[-ARDISIK_TIMEOUT].zaman
        Tek değer döndürürsen başlangıç = bu turun zamanı.

    İzleyici durum DEĞİŞİNCE kaydı kendisi açar / kapatır ve konsola yazar; burada
    yalnızca "şu an ne durumdayız" sorusunu cevapla. Hata fırlatırsan ping kaydı sürer,
    sadece kesinti tespiti durur (log'a yazılır).

    Düşünmen gerekenler:
      * ARDISIK_TIMEOUT küçükse tek tük kayıp paketler "kesinti" olur; büyükse kısa
        kesintiler kaçar. 2 sn aralıkla 3 tur ≈ 6 sn.
      * Yüksek gecikmede tek bir sıçrama mı, yoksa pencerenin çoğunluğu / medyanı mı?
        Medyan anlık sıçramalara dayanıklıdır; Olcum.en_iyi_rtt hedeflerden birindeki
        sorunu eler.
      * Kesinti ile gecikme aynı anda tutarsa kesinti öncelikli olmalı.
      * Yanıtsız turlar (rtt None) gecikme hesabına nasıl girecek?
      * Durumlar arasında gidip gelmeyi (titreme) önlemek için çıkış eşiği girişten
        biraz farklı olabilir; o zaman önceki durumu bilmen gerekir (modül düzeyinde
        bir değişkende tutabilirsin).
    """
    global _onceki
    if not son_olcumler:
        _onceki = (DURUM_NORMAL, None)
        return DURUM_NORMAL
    # Önceki değerlendirme bu serinin bir önceki turunda mıydı? Değilse (uyku / donma sonrası
    # seri yeniden başladı) eski durum taşınmaz.
    onceki_durum, onceki_zaman = _onceki
    if len(son_olcumler) < 2 or son_olcumler[-2].zaman != onceki_zaman:
        onceki_durum = DURUM_NORMAL

    # 1) Tam kesinti: sondaki yanıtsız seri yeterince uzun mu? Başlangıç = serinin ilk turu.
    seri = 0
    for o in reversed(son_olcumler):
        if not o.hepsi_yanitsiz:
            break
        seri += 1
    if seri >= ARDISIK_TIMEOUT:
        sonuc = (DURUM_KESINTI, son_olcumler[-seri].zaman)
    else:
        sonuc = _gecikme(son_olcumler, onceki_durum)
    _onceki = (sonuc[0], son_olcumler[-1].zaman)
    return sonuc


GECIKME_CIKIS_MS = int(GECIKME_ESIK_MS * 0.75)   # yüksek gecikmeden çıkış eşiği (titreme önler)
_onceki = (DURUM_NORMAL, None)                    # (son durum, o turun zamanı)


def _gecikme(son_olcumler: List[Olcum], onceki_durum: str):
    """Son PENCERE turun medyanına göre yüksek gecikme mi. Uzun kesinti serilerinin turları
    (ARDISIK_TIMEOUT ve üstü) hesaba katılmaz: kesinti bitince sahte gecikme dönemi
    oluşmasın. Tek tük yanıtsız turlar en kötü değer sayılır: kayıp paket, yavaş paketten
    iyi değildir."""
    pencere = son_olcumler[-PENCERE:]
    yanitsiz = [o.hepsi_yanitsiz for o in pencere]
    ornek = []
    i = 0
    while i < len(pencere):
        if yanitsiz[i]:
            j = i
            while j < len(pencere) and yanitsiz[j]:
                j += 1
            if j - i < ARDISIK_TIMEOUT:
                ornek.extend([float("inf")] * (j - i))
            i = j
        else:
            ornek.append(pencere[i].en_iyi_rtt)
            i += 1
    if len(ornek) < (PENCERE + 1) // 2:
        return (onceki_durum if onceki_durum == DURUM_GECIKME else DURUM_NORMAL), None
    ornek.sort()
    n = len(ornek)
    medyan = ornek[n // 2] if n % 2 else (ornek[n // 2 - 1] + ornek[n // 2]) / 2
    esik = GECIKME_CIKIS_MS if onceki_durum == DURUM_GECIKME else GECIKME_ESIK_MS
    if medyan > esik:
        ilk_kotu = next((o.zaman for o in pencere
                         if o.en_iyi_rtt is None or o.en_iyi_rtt > GECIKME_ESIK_MS), None)
        return DURUM_GECIKME, ilk_kotu
    return DURUM_NORMAL, None


# ==========================================================================
# Ping (IcmpSendEcho) ve ağ geçidi (GetBestRoute)
# ==========================================================================

class _IpSecenek(ctypes.Structure):          # IP_OPTION_INFORMATION
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


class _EchoYanit(ctypes.Structure):          # ICMP_ECHO_REPLY
    _fields_ = [("Address", ctypes.c_ulong), ("Status", ctypes.c_ulong),
                ("RoundTripTime", ctypes.c_ulong), ("DataSize", ctypes.c_ushort),
                ("Reserved", ctypes.c_ushort), ("Data", ctypes.c_void_p),
                ("Options", _IpSecenek)]


# IcmpSendEcho durum kodları (ipexport.h)
_IP_DURUMLARI = {11002: "ağ ulaşılamıyor", 11003: "hedef ulaşılamıyor",
                 11010: "zaman aşımı", 11013: "TTL doldu", 11050: "genel hata"}
_PING_VERISI = b"abcdefghijklmnopqrstuvwabcdefghi"     # ping.exe ile aynı 32 bayt
_GECERSIZ = ctypes.c_void_p(-1).value
_dll = None


def _iphlpapi():
    global _dll
    if _dll is None:
        d = ctypes.WinDLL("iphlpapi", use_last_error=True)
        d.IcmpCreateFile.restype = ctypes.c_void_p
        d.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
        d.IcmpSendEcho.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p,
                                   ctypes.c_ushort, ctypes.POINTER(_IpSecenek),
                                   ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
        d.IcmpSendEcho.restype = ctypes.c_ulong
        d.GetBestRoute.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p]
        d.GetBestRoute.restype = ctypes.c_ulong
        _dll = d
    return _dll


def _ip_sayi(ip: str) -> int:
    """'1.2.3.4' -> IPAddr (bellekte ağ bayt sırası)."""
    return struct.unpack("=I", socket.inet_aton(ip))[0]


def icmp_ping(ip: str, ttl: int = 65,
              zaman_asimi_ms: int = PING_ZAMAN_ASIMI_MS) -> Tuple[Optional[int], str]:
    """Tek ping. (rtt_ms, durum) döner; yanıt yoksa rtt None, durum hata açıklaması."""
    d = _iphlpapi()
    h = d.IcmpCreateFile()
    if not h or h == _GECERSIZ:
        return None, f"hata {ctypes.get_last_error()}"
    try:
        veri = ctypes.create_string_buffer(_PING_VERISI, len(_PING_VERISI))
        secenek = _IpSecenek(Ttl=ttl)
        boy = ctypes.sizeof(_EchoYanit) + len(_PING_VERISI) + 8 + 64
        yanit = ctypes.create_string_buffer(boy)
        n = d.IcmpSendEcho(h, _ip_sayi(ip), veri, len(_PING_VERISI), ctypes.byref(secenek),
                           yanit, boy, zaman_asimi_ms)
        if n == 0:
            kod = ctypes.get_last_error()
            return None, _IP_DURUMLARI.get(kod, f"hata {kod}")
        r = _EchoYanit.from_buffer(yanit)
        if r.Status != 0:
            return None, _IP_DURUMLARI.get(r.Status, f"hata {r.Status}")
        return int(r.RoundTripTime), "ok"
    finally:
        d.IcmpCloseHandle(h)


def varsayilan_ag_gecidi(hedef: str = "8.8.8.8") -> Optional[str]:
    """İnternete giden yolun ilk durağı (modem / telefon hotspot'u). Yoksa None."""
    satir = (ctypes.c_ulong * 14)()                     # MIB_IPFORWARDROW
    if _iphlpapi().GetBestRoute(_ip_sayi(hedef), 0, satir) != 0:
        return None
    sonraki = satir[3]                                  # dwForwardNextHop
    if not sonraki:
        return None
    ip = socket.inet_ntoa(struct.pack("=I", sonraki))
    return None if ip in ("0.0.0.0", hedef) else ip


# ==========================================================================
# Yardımcılar
# ==========================================================================

def sure_metni(sn: float) -> str:
    """3725 -> '1 sa 02 dk 05 sn'"""
    sn = int(round(sn))
    sa, kalan = divmod(sn, 3600)
    dk, s = divmod(kalan, 60)
    if sa:
        return f"{sa} sa {dk:02d} dk {s:02d} sn"
    if dk:
        return f"{dk} dk {s:02d} sn"
    return f"{s} sn"


def eski_pingleri_sil(klasor: str, bugun: dt.date, gun: int = PING_SAKLA_GUN) -> int:
    """`gun` günden eski ping_*.csv dosyalarını siler (kesinti dosyalarına dokunmaz)."""
    sinir = bugun - dt.timedelta(days=gun)
    silinen = 0
    for yol in glob.glob(os.path.join(klasor, "ping_*.csv")):
        m = re.fullmatch(r"ping_(\d{4}-\d{2}-\d{2})\.csv", os.path.basename(yol))
        if not m:
            continue
        try:
            if dt.date.fromisoformat(m.group(1)) < sinir:
                os.remove(yol)
                silinen += 1
        except (ValueError, OSError):
            pass
    return silinen


# ==========================================================================
# İzleyici
# ==========================================================================

PingFn = Callable[[str, int], Tuple[Optional[int], str]]


class Izleyici:
    """Arka planda ölçüm yapan thread. baslat() / durdur() istenildiği kadar çağrılabilir.

    ping, ag_gecidi ve saat dışarıdan verilebilir (testler ağa çıkmadan çalışsın diye).
    """

    def __init__(self, klasor: str, ttl: int = 65, hedefler=HEDEFLER,
                 ping: PingFn = icmp_ping,
                 ag_gecidi: Optional[Callable[[], Optional[str]]] = varsayilan_ag_gecidi,
                 saat: Callable[[], dt.datetime] = None):
        self.klasor = klasor
        self.ttl = ttl
        self.hedefler = tuple(hedefler)
        self.ping = ping
        self.ag_gecidi = ag_gecidi
        self.saat = saat or (lambda: dt.datetime.now().astimezone().replace(microsecond=0))
        self.durum = DURUM_NORMAL
        self.olay_baslangic: Optional[dt.datetime] = None
        self._son: collections.deque = collections.deque(maxlen=PENCERE_UST_SINIR)
        self._bekleyen: Dict[str, Tuple[List[str], List[list]]] = {}
        self._uyarilan = set()
        self._kural_uyarildi = False
        self._gecit = None
        self._gecit_zaman = -1e9
        self._temizlik_gunu = None
        self._stop = threading.Event()
        self._th: Optional[threading.Thread] = None

    # ------------------------------------------------------------ yaşam döngüsü
    @property
    def calisiyor(self) -> bool:
        return self._th is not None and self._th.is_alive()

    def baslat(self):
        if self.calisiyor:
            return
        self._stop.clear()
        self._th = threading.Thread(target=self._dongu, daemon=True, name="izleyici")
        self._th.start()
        log.info("Bağlantı izleyici AÇIK (%s, her %g sn) -> %s", " + ".join(self.hedefler),
                 ARALIK_SN, self.klasor)

    def durdur(self):
        if not self.calisiyor:
            return
        self._stop.set()
        self._th.join(timeout=PING_ZAMAN_ASIMI_MS / 1000 + 3)
        self._th = None
        log.info("Bağlantı izleyici kapandı.")

    def _dongu(self):
        try:
            with ThreadPoolExecutor(max_workers=len(self.hedefler) + 1,
                                    thread_name_prefix="izleyici-ping") as havuz:
                sonraki = time.monotonic()
                while not self._stop.is_set():
                    simdi = self.saat()
                    self._gunluk_temizlik(simdi.date())
                    gecit = self._gecit_al()
                    ipler = list(self.hedefler)
                    if gecit and gecit not in ipler:
                        ipler.append(gecit)
                    sonuc = dict(zip(ipler, havuz.map(self._guvenli_ping, ipler)))
                    self.tur_isle(simdi, sonuc, gecit)
                    sonraki += ARALIK_SN
                    bekle = sonraki - time.monotonic()
                    if bekle < 0:                       # geride kaldık: yetişmeye çalışma
                        sonraki, bekle = time.monotonic(), 0
                    self._stop.wait(bekle)
        except Exception:
            log.exception("Bağlantı izleyici hata verip durdu (DPI atlatma etkilenmedi).")
        finally:
            try:
                son = self._son[-1].zaman if self._son else self.saat()
                self._olayi_kapat(son, "program kapandı / izleyici durdu; dönem burada kesildi")
                self._bekleyenleri_yaz()
            except Exception:
                pass

    def _guvenli_ping(self, ip: str) -> Tuple[Optional[int], str]:
        try:
            return self.ping(ip, self.ttl)
        except Exception as e:
            return None, f"hata {e.__class__.__name__}"

    def _gecit_al(self) -> Optional[str]:
        if self.ag_gecidi is None:
            return None
        t = time.monotonic()
        if t - self._gecit_zaman >= AG_GECIDI_YENILE_SN:
            self._gecit_zaman = t
            try:
                self._gecit = self.ag_gecidi()
            except Exception:
                self._gecit = None
        return self._gecit

    def _gunluk_temizlik(self, bugun: dt.date):
        if self._temizlik_gunu == bugun:
            return
        self._temizlik_gunu = bugun
        n = eski_pingleri_sil(self.klasor, bugun)
        if n:
            log.info("İzleyici: %d günden eski %d ping kaydı silindi.", PING_SAKLA_GUN, n)

    # ------------------------------------------------------------ tur işleme
    def tur_isle(self, zaman: dt.datetime, sonuc: Dict[str, Tuple[Optional[int], str]],
                 gecit: Optional[str] = None):
        """Bir turun sonuçlarını kaydeder ve kesinti durumunu günceller."""
        ts = zaman.isoformat(timespec="seconds")
        satirlar = [[ts, ip, "" if rtt is None else rtt, durum,
                     ROL_GECIT if ip == gecit and ip not in self.hedefler else ROL_HEDEF]
                    for ip, (rtt, durum) in sonuc.items()]
        self._yaz(self._yol("ping", zaman.date()), PING_BASLIK, satirlar)

        # Seri koptuysa (uyku, donma) aradaki boşluk kesinti diye sayılmasın
        if self._son and (zaman - self._son[-1].zaman).total_seconds() > BOSLUK_SN:
            self._olayi_kapat(self._son[-1].zaman,
                              "ölçüm kesildi (bilgisayar uykuda / program donmuş olabilir)")
            self._son.clear()
        self._son.append(Olcum(zaman, {ip: sonuc[ip][0] for ip in self.hedefler
                                       if ip in sonuc}))

        yeni, bas = self._degerlendir()
        if yeni == self.durum:
            return
        bas = bas or zaman
        if self._son:
            bas = max(bas, self._son[0].zaman)
        if self.olay_baslangic is not None:
            bas = max(bas, self.olay_baslangic)
        self._olayi_kapat(min(zaman, bas) if yeni != DURUM_NORMAL else zaman)
        if yeni != DURUM_NORMAL:
            self.durum, self.olay_baslangic = yeni, bas
            log.warning("[İZLEYİCİ] %s BAŞLADI: %s", _BUYUK[yeni],
                        bas.strftime("%d.%m.%Y %H:%M:%S"))

    def _degerlendir(self) -> Tuple[str, Optional[dt.datetime]]:
        try:
            r = durum_degerlendir(list(self._son))
        except Exception:
            if not self._kural_uyarildi:
                self._kural_uyarildi = True
                log.exception("durum_degerlendir hata verdi; ping kaydı sürüyor, kesinti "
                              "tespiti duraklatıldı.")
            return self.durum, None
        bas = None
        if isinstance(r, tuple):
            r, bas = r
        if r not in DURUMLAR:
            if not self._kural_uyarildi:
                self._kural_uyarildi = True
                log.error("durum_degerlendir geçersiz değer döndürdü: %r", r)
            return self.durum, None
        return r, bas

    def _olayi_kapat(self, bitis: dt.datetime, notu: str = ""):
        if self.durum == DURUM_NORMAL or self.olay_baslangic is None:
            self.durum, self.olay_baslangic = DURUM_NORMAL, None
            return
        bas = self.olay_baslangic
        sure = max(0, int(round((bitis - bas).total_seconds())))
        self._yaz(self._yol("kesintiler", bas.date()), KESINTI_BASLIK,
                  [[bas.isoformat(timespec="seconds"), bitis.isoformat(timespec="seconds"),
                    sure, sure_metni(sure), self.durum, notu]])
        log.warning("[İZLEYİCİ] %s bitti: %s – %s (%s)%s", _BUYUK[self.durum],
                    bas.strftime("%d.%m.%Y %H:%M:%S"), bitis.strftime("%H:%M:%S"),
                    sure_metni(sure), f" [{notu}]" if notu else "")
        self.durum, self.olay_baslangic = DURUM_NORMAL, None

    # ------------------------------------------------------------ dosyalar
    def _yol(self, tur: str, gun: dt.date) -> str:
        return os.path.join(self.klasor, f"{tur}_{gun.isoformat()}.csv")

    def _yaz(self, yol: str, baslik: List[str], satirlar: List[list]):
        self._bekleyen.setdefault(yol, (baslik, []))[1].extend(satirlar)
        self._bekleyenleri_yaz()

    def _bekleyenleri_yaz(self):
        """Dosya Excel'de açıksa (kilitli) satırlar bellekte bekler, sonraki turda yazılır."""
        for yol in list(self._bekleyen):
            baslik, satirlar = self._bekleyen[yol]
            try:
                os.makedirs(self.klasor, exist_ok=True)
                yeni = not os.path.exists(yol)
                # utf-8-sig: Excel Türkçe karakterleri doğru göstersin (BOM sadece başta)
                with open(yol, "a", newline="", encoding="utf-8-sig" if yeni else "utf-8") as f:
                    w = csv.writer(f)
                    if yeni:
                        w.writerow(baslik)
                    w.writerows(satirlar)
            except OSError as e:
                if yol not in self._uyarilan:
                    self._uyarilan.add(yol)
                    log.warning("İzleyici: %s yazılamadı (%s). Excel'de açıksa kapat; "
                                "bekleyen satırlar sonra yazılacak.", os.path.basename(yol),
                                e.strerror or e)
                if len(satirlar) > 200_000:             # ~1 gün; bellek şişmesin
                    del satirlar[:-200_000]
                continue
            del self._bekleyen[yol]
            self._uyarilan.discard(yol)


# ==========================================================================
# Rapor
# ==========================================================================

DILIMLER = [(s, s + 3) for s in range(0, 24, 3)]       # 00-03, 03-06, ... 21-24


class _Kova:
    """Bir grubun ping istatistiği. RTT'ler tam sayı ms olduğu için histogramda tutulur:
    30 günlük veri (milyonlarca satır) bile az bellekle işlenir, yüzdelikler kesin çıkar."""

    def __init__(self):
        self.hist = collections.Counter()
        self.toplam = 0
        self.kayip = 0

    def ekle(self, rtt: Optional[int]):
        self.toplam += 1
        if rtt is None:
            self.kayip += 1
        else:
            self.hist[rtt] += 1

    @property
    def yanit(self) -> int:
        return self.toplam - self.kayip

    def yuzdelik(self, p: float) -> Optional[int]:
        """En yakın sıra yöntemi: değerlerin en az %p'si bu değere eşit ya da küçük."""
        n = self.yanit
        if not n:
            return None
        sira = max(1, -(-int(round(p * 1000)) * n // 100_000))   # ceil(p/100 * n)
        birikim = 0
        for v in sorted(self.hist):
            birikim += self.hist[v]
            if birikim >= sira:
                return v
        return None

    def ustu_orani(self, esik: int) -> Optional[float]:
        n = self.yanit
        if not n:
            return None
        return sum(c for v, c in self.hist.items() if v > esik) / n

    @property
    def kayip_orani(self) -> Optional[float]:
        return self.kayip / self.toplam if self.toplam else None


def _yuzde(x: Optional[float], basamak: int = 1) -> str:
    if x is None:
        return "-"
    return f"%{x * 100:.{basamak}f}".replace(".", ",")


def _sayi(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def _ms(v: Optional[int]) -> str:
    return "-" if v is None else f"{v} ms"


def _tarih(t: dt.datetime) -> str:
    return t.strftime("%d.%m.%Y %H:%M:%S")


def _gunler(bas: dt.date, bit: dt.date):
    g = bas
    while g <= bit:
        yield g
        g += dt.timedelta(days=1)


def _csv_oku(yol: str):
    try:
        with open(yol, newline="", encoding="utf-8-sig") as f:
            yield from csv.DictReader(f)
    except OSError:
        return


def rapor_metni(klasor: str, bas: dt.date, bit: dt.date, simdi: dt.datetime = None) -> str:
    """loglar/ içindeki CSV'lerden [bas, bit] aralığı için sade metin rapor üretir."""
    simdi = simdi or dt.datetime.now()
    dilimler = [_Kova() for _ in DILIMLER]
    genel, gecit = _Kova(), _Kova()
    tur_sayisi = tur_hepsi_yok = tur_gecitli = tur_gecit_var_net_yok = 0
    veri_yok_gunler = []

    for gun in _gunler(bas, bit):
        yol = os.path.join(klasor, f"ping_{gun.isoformat()}.csv")
        if not os.path.exists(yol):
            veri_yok_gunler.append(gun)
            continue
        tur_ts, tur = None, []
        for satir in list(_csv_oku(yol)) + [None]:          # None: son turu kapat
            ts = satir and satir.get("zaman")
            if ts != tur_ts and tur:
                tur_sayisi += 1
                net = [r for rol, r in tur if rol == ROL_HEDEF]
                gw = [r for rol, r in tur if rol == ROL_GECIT]
                net_yok = bool(net) and all(r is None for r in net)
                tur_hepsi_yok += net_yok
                if gw:
                    tur_gecitli += 1
                    tur_gecit_var_net_yok += net_yok and gw[0] is not None
                tur = []
            if satir is None:
                break
            tur_ts = ts
            try:
                saat = dt.datetime.fromisoformat(ts).hour
                rtt = int(satir["rtt_ms"]) if satir.get("rtt_ms") else None
            except (TypeError, ValueError):
                continue
            rol = satir.get("rol") or ROL_HEDEF
            tur.append((rol, rtt))
            if rol == ROL_GECIT:
                gecit.ekle(rtt)
            else:
                genel.ekle(rtt)
                dilimler[saat // 3].ekle(rtt)

    olaylar = []
    for gun in _gunler(bas, bit):
        for satir in _csv_oku(os.path.join(klasor, f"kesintiler_{gun.isoformat()}.csv")):
            try:
                olaylar.append((dt.datetime.fromisoformat(satir["baslangic"]),
                                dt.datetime.fromisoformat(satir["bitis"]),
                                int(satir["sure_sn"]), satir["tur"], satir.get("not") or ""))
            except (KeyError, TypeError, ValueError):
                continue
    olaylar.sort()

    gun_sayisi = (bit - bas).days + 1
    kapsam_sn = tur_sayisi * ARALIK_SN
    s = []
    s.append("BAĞLANTI İZLEME RAPORU")
    s.append("=" * 72)
    s.append(f"Dönem          : {bas:%d.%m.%Y} – {bit:%d.%m.%Y} ({gun_sayisi} gün)")
    s.append(f"Rapor tarihi   : {simdi:%d.%m.%Y %H:%M}")
    s.append("Yöntem         : Her ~2 saniyede " + " ve ".join(
        f"{ip} ({HEDEF_ADLARI.get(ip, ip)})" for ip in HEDEFLER) + " adreslerine ICMP ping.")
    s.append("                 Kesinti yalnızca iki adres birden yanıt vermediğinde sayılır.")
    s.append(f"Ölçüm kapsamı  : {_sayi(tur_sayisi)} ölçüm turu ≈ {sure_metni(kapsam_sn)} "
             f"(dönemin {_yuzde(kapsam_sn / (gun_sayisi * 86400), 0)} kadarı)")
    if veri_yok_gunler:
        s.append("Verisi olmayan : " + ", ".join(f"{g:%d.%m}" for g in veri_yok_gunler))
    s.append("")

    s.append("KESİNTİLER")
    s.append("-" * 72)
    for tur in (DURUM_KESINTI, DURUM_GECIKME):
        bu = [o for o in olaylar if o[3] == tur]
        etiket = tur.capitalize()
        if not bu:
            s.append(f"  {etiket:<16}: kayıt yok")
            continue
        toplam = sum(o[2] for o in bu)
        en = max(bu, key=lambda o: o[2])
        s.append(f"  {etiket:<16}: {len(bu)} kez, toplam {sure_metni(toplam)}")
        s.append(f"  {'  en uzunu':<16}: {_tarih(en[0])} – {en[1]:%H:%M:%S} "
                 f"({sure_metni(en[2])})")
    s.append("")

    s.append("PING (saat dilimine göre, iki hedefin tüm ölçümleri)")
    s.append("-" * 72)
    s.append(f"  {'Dilim':<8}{'Ölçüm':>10}{'Medyan':>9}{'%95':>9}{'>100ms':>9}{'>200ms':>9}"
             f"{'Kayıp':>9}")
    for (a, b), k in list(zip(DILIMLER, dilimler)) + [((None, None), genel)]:
        ad = "Toplam" if a is None else f"{a:02d}-{b:02d}"
        s.append(f"  {ad:<8}{_sayi(k.toplam):>10}{_ms(k.yuzdelik(50)):>9}"
                 f"{_ms(k.yuzdelik(95)):>9}{_yuzde(k.ustu_orani(100)):>9}"
                 f"{_yuzde(k.ustu_orani(200)):>9}{_yuzde(k.kayip_orani, 2):>9}")
    s.append("  Medyan, %95 ve >100/>200 ms oranları yanıt gelen ping'ler üzerinden;")
    s.append("  kayıp = yanıtsız ping / tüm ping.")
    if tur_sayisi:
        s.append(f"  İki hedefin birden yanıt vermediği tur: {_sayi(tur_hepsi_yok)} "
                 f"({_yuzde(tur_hepsi_yok / tur_sayisi, 2)})")
    s.append("")

    if tur_gecitli:
        s.append("YEREL AĞ KARŞILAŞTIRMASI")
        s.append("-" * 72)
        s.append(f"  Ağ geçidi (modem / telefon) ping kaybı : {_yuzde(gecit.kayip_orani, 2)}"
                 f"   medyan {_ms(gecit.yuzdelik(50))}")
        s.append(f"  İnternet hedefleri ping kaybı          : {_yuzde(genel.kayip_orani, 2)}")
        s.append(f"  İki internet hedefi yanıtsızken ağ geçidinin yanıt verdiği tur: "
                 f"{_sayi(tur_gecit_var_net_yok)}")
        if tur_gecit_var_net_yok:
            s.append("  Bu turlarda bilgisayar ile modem / telefon arasındaki bağlantı "
                     "çalışıyordu;")
            s.append("  kayıp yerel ağın ötesinde, operatör tarafında oluştu.")
        s.append("")

    kesintiler = [o for o in olaylar if o[3] == DURUM_KESINTI]
    if kesintiler:
        s.append("TAM KESİNTİ LİSTESİ")
        s.append("-" * 72)
        for o in kesintiler[:300]:
            s.append(f"  {_tarih(o[0])} – {o[1]:%H:%M:%S}   {sure_metni(o[2]):>16}"
                     f"{'   (' + o[4] + ')' if o[4] else ''}")
        if len(kesintiler) > 300:
            s.append(f"  ... ve {len(kesintiler) - 300} kesinti daha (kesintiler_*.csv)")
        s.append("")
    gecikmeler = sorted((o for o in olaylar if o[3] == DURUM_GECIKME),
                        key=lambda o: -o[2])[:20]
    if gecikmeler:
        s.append("EN UZUN YÜKSEK GECİKME DÖNEMLERİ")
        s.append("-" * 72)
        for o in sorted(gecikmeler):
            s.append(f"  {_tarih(o[0])} – {o[1]:%H:%M:%S}   {sure_metni(o[2]):>16}")
        s.append("")
    s.append("Ham kayıtlar: ping_YYYY-MM-DD.csv ve kesintiler_YYYY-MM-DD.csv (KendiDPI).")
    return "\n".join(s) + "\n"


def rapor_yaz(klasor: str, bas: dt.date, bit: dt.date) -> Tuple[str, str]:
    """Raporu loglar/rapor_<bas>_<bit>.txt dosyasına yazar. (yol, metin) döner."""
    metin = rapor_metni(klasor, bas, bit)
    os.makedirs(klasor, exist_ok=True)
    yol = os.path.join(klasor, f"rapor_{bas.isoformat()}_{bit.isoformat()}.txt")
    with open(yol, "w", encoding="utf-8-sig", newline="\r\n") as f:   # Not Defteri dostu
        f.write(metin)
    return yol, metin
