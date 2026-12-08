"""
ayarlayici_arayuz.py - Kendi DPI Ayarlayıcı penceresi (Windows).

Üstte bu bilgisayarın durumu (TTL, DNS, DPI aracı, çakışan programlar), ortada
işlemler, altta yapılanların kaydı. İşlemler ayarlayici.py'deki kodun aynısını çalıştırır.
"""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk

import ayarlayici as A
import gui_ortak as g

TITLE = "Kendi DPI Ayarlayıcı"

ACTIONS = [
    # (işlem, başlık, açıklama, stil)
    ("ttl", "Sadece TTL 65", "Giden paketlerin TTL'ini sabitler", "TButton"),
    ("dns", "Sadece şifreli DNS", "Cloudflare DoH, DNS engelini aşar", "TButton"),
    ("dpi", "DPI aracını kur / güncelle", "C:\\KendiDPI + masaüstü kısayolu. "
                                         "Eklediğin uygulamalar korunur.", "TButton"),
    ("dpi-kaldir", "DPI aracını kaldır", "TTL ve DNS ayarları kalır", "TButton"),
    ("durum", "Ayrıntılı test", "DNS zehirli mi, ayarlar tuttu mu?", "TButton"),
    ("ayar-geri-al", "Sadece ayarları geri al", "TTL 128, otomatik DNS. Kendi DPI'ye dokunmaz",
     "Danger.TButton"),
    ("geri-al", "Her şeyi geri al", "TTL 128, otomatik DNS, DPI aracı silinir",
     "Danger.TButton"),
]
COLS = 4
CONFIRM = {
    "ayar-geri-al": "Sadece Windows ayarları geri alınacak:\n\n•  TTL 128 (Windows varsayılanı) "
                    "olacak, TTL normalleştirme kapanır\n•  DNS otomatiğe döner\n\n"
                    "DPI aracına (C:\\KendiDPI) dokunulmaz.\n\nDevam?",
    "dpi-kaldir": "DPI aracı (C:\\KendiDPI) silinecek. TTL ve DNS ayarları kalacak.\n\nDevam?",
    "geri-al": "Tüm ayarlar geri alınacak:\n\n•  TTL 128 (Windows varsayılanı) olacak, "
               "TTL normalleştirme kapanır\n•  DNS otomatiğe döner\n"
               "•  DPI aracı silinir\n\nDevam?",
}


class SetupApp:
    def __init__(self):
        g.hide_child_consoles()
        self.q = queue.Queue()
        self.busy = False
        self.target = A.Windows(A.Runner(False))
        self.root = g.setup_root(TITLE, "ayarlayici", size=(920, 720), minsize=(800, 620))
        self._build()
        self.root.after(150, self._poll)
        self.refresh()

    def _build(self):
        _, right = g.header(self.root, "ayarlayici", "Kendi DPI Ayarlayıcı",
                            f"Bu bilgisayarın hotspot ve DNS ayarları  ·  v{A.VERSION}")
        self.refresh_btn = ttk.Button(right, text="↻  Yenile", command=self.refresh)
        self.refresh_btn.pack()

        body = ttk.Frame(self.root, padding=(20, 16))
        body.pack(fill="both", expand=True)

        cards = ttk.Frame(body)
        cards.pack(fill="x")
        self.c_ttl = g.Card(cards, "TTL (hotspot)")
        self.c_dns = g.Card(cards, "DNS")
        self.c_dpi = g.Card(cards, "DPI aracı")
        self.c_conf = g.Card(cards, "Çakışma")
        for i, c in enumerate((self.c_ttl, self.c_dns, self.c_dpi, self.c_conf)):
            c.detail.configure(wraplength=g.px(185))
            c.outer.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else g.px(10), 0))
            cards.columnconfigure(i, weight=1, uniform="c")

        # önerilen
        rec = tk.Frame(body, bg="#D0DDFB")
        rec.pack(fill="x", pady=(g.px(16), 0))
        inner = tk.Frame(rec, bg="#EDF2FF", padx=g.px(16), pady=g.px(12))
        inner.pack(fill="both", padx=1, pady=1)
        txt = tk.Frame(inner, bg="#EDF2FF")
        txt.pack(side="left", fill="x", expand=True)
        tk.Label(txt, text="Önerilen ayarları uygula", bg="#EDF2FF", fg=g.TEXT,
                 font=(g.FONT, 12, "bold")).pack(anchor="w")
        tk.Label(txt, text="TTL 65 + şifreli DNS. Bilgisayarda kalıcıdır, bir kez yapman yeter.",
                 bg="#EDF2FF", fg=g.MUTED, font=(g.FONT, 9)).pack(anchor="w")
        self.btns = []
        b = ttk.Button(inner, text="Uygula", style="Big.Accent.TButton",
                       command=lambda: self.do("uygula"))
        b.pack(side="right")
        self.btns.append(b)

        grid = ttk.Frame(body)
        grid.pack(fill="x", pady=(g.px(12), 0))
        for i, (act, label, desc, style) in enumerate(ACTIONS):
            cell = ttk.Frame(grid)
            cell.grid(row=i // COLS, column=i % COLS, sticky="nsew",
                      padx=(0 if i % COLS == 0 else g.px(10), 0), pady=(0, g.px(10)))
            grid.columnconfigure(i % COLS, weight=1, uniform="a")
            b = ttk.Button(cell, text=label, style=style, command=lambda a=act: self.do(a))
            b.pack(fill="x")
            ttk.Label(cell, text=desc, style="Muted.TLabel", wraplength=g.px(185),
                      justify="left").pack(anchor="w", pady=(g.px(3), 0))
            self.btns.append(b)

        head = ttk.Frame(body)
        head.pack(fill="x", pady=(g.px(4), g.px(6)))
        ttk.Label(head, text="Kayıt", style="H2.TLabel").pack(side="left")
        self.busy_lbl = ttk.Label(head, text="", style="Muted.TLabel")
        self.busy_lbl.pack(side="left", padx=8)
        wrap, self.logt = g.log_text(body, height=8)
        wrap.pack(fill="both", expand=True)
        g.append_log(self.logt, "[BİLGİ] Hazır. Bir işlem seç.\n")

    # ------------------------------------------------------------------
    def _poll(self):
        chunks = []
        try:
            while True:
                chunks.append(self.q.get_nowait())
        except queue.Empty:
            pass
        if chunks:
            g.append_log(self.logt, "".join(chunks))
        self.root.after(150, self._poll)

    def _set_busy(self, busy, text=""):
        self.busy = busy
        for b in self.btns + [self.refresh_btn]:
            b.configure(state="disabled" if busy else "normal")
        self.busy_lbl.configure(text=text)
        self.root.configure(cursor="watch" if busy else "")

    def do(self, act):
        if self.busy:
            return
        if act in CONFIRM and not messagebox.askyesno(TITLE, CONFIRM[act], parent=self.root,
                                                      icon="warning"):
            return
        label = {a: l for a, l, *_ in ACTIONS}.get(act, "Önerilen ayarlar")
        self._set_busy(True, f"{label}: çalışıyor…")

        def work():
            old = sys.stdout
            sys.stdout = g.QueueWriter(self.q)
            try:
                print(f"\n=== {label} ===")
                A.do_action(self.target, act)
            except Exception as e:
                print(f"  [HATA]  Beklenmeyen hata: {e!r}")
            finally:
                sys.stdout = old
            self.root.after(0, lambda: (self._set_busy(False), self.refresh()))
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------------
    def refresh(self):
        for c in (self.c_ttl, self.c_dns, self.c_dpi, self.c_conf):
            c.set("…", "Kontrol ediliyor")
        threading.Thread(target=self._gather, daemon=True).start()

    def _gather(self):
        t = self.target
        st = {"hops": t.hop_limits()}
        out = t.r.read(["powershell", "-NoProfile", "-Command",
                        "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "
                        "$d=(Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex "
                        "-AddressFamily IPv4).ServerAddresses -join ','; "
                        "\"$($_.Name)=$d\" }"])
        st["dns"] = [l.strip().split("=", 1) for l in out.splitlines()
                     if "=" in l and not l.strip().lower().startswith(("vethernet", "loopback"))]
        tasks = t.r.read(["tasklist", "/fo", "csv", "/nh"]).lower()
        st["installed"] = os.path.isfile(os.path.join(A.WIN_DIR, "KendiDPI.exe")) or \
            os.path.isfile(os.path.join(A.WIN_DIR, "dpi.py"))
        st["running"] = "kendidpi.exe" in tasks
        conf = [n for n, exe in (("GoodbyeDPI", "goodbyedpi.exe"), ("zapret", "winws.exe"))
                if exe in tasks]
        svc = t.r.read(["sc", "query", "GoodbyeDPI"])
        if "GoodbyeDPI" not in conf and "STATE" in svc:
            conf.append("GoodbyeDPI hizmeti (kurulu)")
        st["conf"] = conf
        self.root.after(0, lambda: self._show(st))

    def _show(self, st):
        v4, v6 = st["hops"].get("ipv4"), st["hops"].get("ipv6")
        if v4 == A.TTL and v6 == A.TTL:
            self.c_ttl.set(f"{A.TTL}  ✓", "TTL normalleştirme etkin.", "ok")
        else:
            self.c_ttl.set(f"{v4} / {v6}", f"{A.TTL} olmalı. 'Uygula'ya bas.",
                           "bad")

        dns = st["dns"]
        if not dns:
            self.c_dns.set("Bağlantı yok", "Aktif ağ bağdaştırıcısı bulunamadı.", "warn")
        elif all("1.1.1.1" in srv for _, srv in dns):
            self.c_dns.set("Şifreli  ✓", "Cloudflare (" + ", ".join(n for n, _ in dns) + ")", "ok")
        else:
            other = ", ".join(f"{n}: {srv or 'otomatik'}" for n, srv in dns)
            self.c_dns.set("Operatör", other + ". KendiDPI açıkken yine şifreli çözülür.", "warn")

        if st["installed"]:
            self.c_dpi.set("Kurulu" + ("  ·  açık" if st["running"] else ""),
                           "Masaüstündeki 'Kendi DPI' ile aç." if not st["running"] else
                           "Çalışıyor.", "ok" if st["running"] else "info")
        else:
            self.c_dpi.set("Kurulu değil", "Discord / Roblox gibi engelli uygulamalar için kur.",
                           "muted")

        if st["conf"]:
            self.c_conf.set("Var!", ", ".join(st["conf"]) + ". Düşük TTL'li paket yollar, "
                            "TTL ayarıyla çakışır. Kapat / kaldır.", "bad")
        else:
            self.c_conf.set("Yok  ✓", "GoodbyeDPI / zapret çalışmıyor.", "ok")

    def run(self):
        self.root.mainloop()


def main() -> int:
    SetupApp().run()
    return 0
