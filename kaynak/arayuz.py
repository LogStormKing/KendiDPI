"""
arayuz.py - Kendi DPI penceresi.

  * Başlat / Durdur, canlı durum kartları (hotspot koruması, açılan bağlantılar, DNS)
  * Uygulamalar: hazır uygulamaları tek tıkla aç/kapat, listedeki tüm siteleri gör,
    adres ekle / çıkar, "öğret" ile uygulamanın adreslerini otomatik bul
  * Kayıt: canlı log ve kendi kendini test
"""

from __future__ import annotations

import logging
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from tkinter import messagebox, ttk

import ag
import ayarlar
import dpi
import gui_ortak as g
import guncelleme
import site_testi
import siteler

try:                                   # tepsi ikonu (yoksa kapatınca program kapanır)
    import pystray
    from PIL import Image, ImageDraw
except Exception:                      # pragma: no cover
    pystray = None

SHOW_EVENT = "Local\\KendiDPI_Goster"     # ikinci kopya ilkinin penceresini açtırır

WINDOW_TITLE = "Kendi DPI"

# Kendi DPI ile çakışan programlar: (görünen ad, exe). İkisi de düşük TTL'li sahte paket
# yollar ve kendi WinDivert sürücüsünü yükler.
CONFLICTS = (("GoodbyeDPI", "goodbyedpi.exe"), ("zapret", "winws.exe"))


class QueueLogHandler(logging.Handler):
    def __init__(self, q):
        super().__init__()
        self.q = q
        self.setFormatter(logging.Formatter("%(asctime)s  %(message)s", "%H:%M:%S"))

    def emit(self, record):
        try:
            msg = self.format(record)
            if record.levelno >= logging.ERROR:
                msg = msg.replace("  ", "  [HATA] ", 1)
            elif record.levelno >= logging.WARNING:
                msg = msg.replace("  ", "  [UYARI] ", 1)
            self.q.put(msg + "\n")
        except Exception:
            pass


class App:
    def __init__(self, args):
        self.args = args
        self.path = args.domains
        self.engine = dpi.Engine()
        self.busy = False
        self.logq = queue.Queue()
        self.hops = {}
        self.conflicts = []
        self._ttl_ok = None                    # son okunan sistem TTL'i hedefte miydi
        self._warned_off_key = None            # "hotspot'ta koruma kapalı" bildirilen ağ
        self.upd = None                        # gösterilen yeni sürüm (guncelleme.Surum)
        self._update_busy = False
        self._domains_mtime = None
        self.uiq = queue.Queue()               # başka thread'lerden arayüze iş
        self.settings = ayarlar.Settings(os.path.join(dpi.HERE, "ayarlar.json"))
        self.net = {}
        self.net_key = None
        self.hotspot = None                    # hotspot gerekçesi ya da None
        self.counter = ag.Counter()
        self.manual_stop_key = None            # kullanıcı bu ağda elle durdurdu
        self.auto_failed_key = None
        self._net_polls = 0
        self.test_results = {}                 # alan adı -> (kod, kısa, uzun)
        self.testing = False
        self.tray = None
        self._quitting = False
        self._show_evt = _create_show_event()

        dpi.setup_logging(args.verbose, console=False)
        dpi.log.addHandler(QueueLogHandler(self.logq))
        # Bağlantı izleyici: korumadan bağımsız, program açık olduğu sürece ölçer
        self.izleyici = dpi.izleyici_olustur(args)
        self.izleyici_izinli = not args.no_izleyici
        if self.izleyici_izinli and self.settings["izleyici"]:
            self._izleyici_ac()

        self.root = g.setup_root(WINDOW_TITLE, "kendidpi", size=(960, 700))
        if args.tepsi:
            self.root.withdraw()
        self._build()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(200, self._poll_log)
        self.root.after(1000, self._poll_stats)
        self.root.after(100, self._watch_domains)
        self._bg(self._refresh_system, every=15000)
        self._bg(self._poll_net, every=10000)
        self._bg(guncelleme.temizle)               # önceki güncellemeden kalanlar
        self.root.after(20000, self._update_auto)
        self._start_tray()
        if self.settings["start_on_open"]:
            self.root.after(300, self.start)

    # ------------------------------------------------------------------ yapı
    def _build(self):
        _, right = g.header(self.root, "kendidpi", "Kendi DPI",
                            "DPI atlatma, şifreli DNS ve TTL normalleştirme")
        self.pill = tk.Label(right, text="●  Kapalı", bg="#F1F3F5", fg=g.MUTED,
                             font=(g.FONT, 10, "bold"), padx=12, pady=5)
        self.pill.pack(side="left", padx=(0, 12))
        self.btn = ttk.Button(right, text="Başlat", style="Big.Accent.TButton",
                              command=self.toggle)
        self.btn.pack(side="left")

        self.banner = tk.Label(self.root, text="", bg="#FFF4E6", fg=g.ORANGE, anchor="w",
                               font=(g.FONT, 10, "bold"), padx=20, pady=8)
        self.banner.bind("<Button-1>", self._stop_conflicts)

        # Yeni sürüm şeridi (yalnızca güncelleme varsa görünür)
        ubg = "#E7F5FF"
        self.upd_bar = tk.Frame(self.root, bg=ubg, padx=20, pady=6)
        self.upd_lbl = tk.Label(self.upd_bar, text="", bg=ubg, fg=g.TEXT, anchor="w",
                                font=(g.FONT, 10, "bold"))
        self.upd_lbl.pack(side="left", fill="x", expand=True)
        self.upd_btns = []
        for text, cmd, style in reversed((
                ("Şimdi güncelle", self._update_now, "Accent.TButton"),
                ("Neler yeni?", self._update_notes, "TButton"),
                ("Sonra", self._update_later, "TButton"),
                ("Bu sürümü atla", self._update_skip, "TButton"))):
            b = ttk.Button(self.upd_bar, text=text, command=cmd, style=style)
            b.pack(side="right", padx=(6, 0))
            self.upd_btns.append(b)

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True)
        self._build_overview()
        self._build_apps()
        self._build_log()
        self._build_settings()

    def _tab(self, title):
        f = ttk.Frame(self.nb, padding=(20, 16))
        self.nb.add(f, text=title)
        return f

    def _build_overview(self):
        f = self._tab("Genel")
        grid = ttk.Frame(f)
        grid.pack(fill="x")
        self.c_ttl = g.Card(grid, "Hotspot koruması")
        self.c_dpi = g.Card(grid, "Engelli siteler")
        self.c_dns = g.Card(grid, "Şifreli DNS")
        self.c_net = g.Card(grid, "Bağlantı")
        self.c_data = g.Card(grid, "Veri")
        for i, c in enumerate((self.c_ttl, self.c_dpi, self.c_dns)):
            c.outer.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 12, 0))
            grid.columnconfigure(i, weight=1, uniform="c")
        for i, c in enumerate((self.c_net, self.c_data)):
            c.outer.grid(row=1, column=i, sticky="nsew", padx=(0 if i == 0 else 12, 0),
                         pady=(12, 0))

        info = ttk.Frame(f)
        info.pack(fill="x", pady=(18, 0))
        ttk.Label(info, text="Nasıl çalışır?", style="H2.TLabel").pack(anchor="w")
        for line in (
            "•  Bilgisayardan çıkan her paketin TTL'i 65 yapılır, telefon bunu 64'e düşürür: "
            "böylece paylaşılan bağlantıda tüm trafik aynı TTL ile çıkar.",
            "•  Listedeki uygulamaların (Discord, Roblox …) bağlantısı parçalara bölünür, "
            "böylece engel devreye girmez. Düşük TTL'li sahte paket kullanılmaz.",
            "•  DNS sorguları şifreli (Cloudflare) çözülür, operatörün yönlendirmesi atlanır.",
            "•  WSL / sanal makine trafiği de ayrıca düzeltilir. Telefon hotspot'una bağlanınca "
            "kapalıysa kendiliğinden başlar.",
            "•  Pencereyi kapatınca tepside çalışmaya devam eder. Tamamen kapatmak için tepsi "
            "ikonu > Çıkış (Ayarlar sekmesinden değiştirilebilir).",
        ):
            ttk.Label(info, text=line, style="Muted.TLabel", wraplength=g.px(860),
                      justify="left").pack(anchor="w", pady=2)

        row = ttk.Frame(f)
        row.pack(fill="x", pady=(18, 0))
        ttk.Button(row, text="Bağlantıyı test et", command=self.selftest).pack(side="left")
        ttk.Button(row, text="Uygulama ekle…",
                   command=lambda: self.nb.select(1)).pack(side="left", padx=8)

    def _build_apps(self):
        f = self._tab("Uygulamalar")

        top = tk.Frame(f, bg=g.BORDER)
        top.pack(fill="x")
        box = ttk.Frame(top, style="Card.TFrame", padding=(16, 12))
        box.pack(fill="x", padx=1, pady=1)
        ttk.Label(box, text="HAZIR UYGULAMALAR  ·  tıkla: ekle / çıkar",
                  style="CardH.TLabel").pack(anchor="w")
        chips = ttk.Frame(box, style="Card.TFrame")
        chips.pack(anchor="w", pady=(g.px(8), 0))
        self.chips = {}
        for name in siteler.PRESETS:
            c = g.Chip(chips, name, command=lambda n=name: self.toggle_preset(n))
            c.w.pack(side="left", padx=(0, g.px(8)))
            self.chips[name] = c

        mid = ttk.Frame(f)
        mid.pack(fill="both", expand=True, pady=(14, 0))
        head = ttk.Frame(mid)
        head.pack(fill="x")
        ttk.Label(head, text="Listedeki siteler", style="H2.TLabel").pack(side="left")
        self.count_lbl = ttk.Label(head, text="", style="Muted.TLabel")
        self.count_lbl.pack(side="left", padx=8)
        ttk.Button(head, text="Seçileni çıkar", style="Danger.TButton",
                   command=self.remove_selected).pack(side="right")
        ttk.Button(head, text="İçe aktar…", command=self.import_list).pack(side="right", padx=8)
        ttk.Button(head, text="Dışa aktar…", command=self.export_list).pack(side="right")
        self.test_btn = ttk.Button(head, text="Siteleri test et", command=self.test_sites)
        self.test_btn.pack(side="right", padx=8)

        tw = tk.Frame(mid, bg=g.BORDER)
        tw.pack(fill="both", expand=True, pady=(8, 0))
        self.tree = ttk.Treeview(tw, columns=("n",), show="tree headings", selectmode="extended")
        self.tree.heading("#0", text="Uygulama / alan adı", anchor="w")
        self.tree.heading("n", text="Durum  (Siteleri test et ile)", anchor="w")
        self.tree.column("#0", width=g.px(300), stretch=True)
        self.tree.column("n", width=g.px(330), stretch=True, anchor="w")
        sb = ttk.Scrollbar(tw, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y", pady=1, padx=(0, 1))
        self.tree.pack(fill="both", expand=True, padx=(1, 0), pady=1)
        self.tree.tag_configure("sec", font=(g.FONT, 10, "bold"))
        self.tree.tag_configure("ok", foreground=g.GREEN)
        self.tree.tag_configure("bad", foreground=g.RED)
        self.tree.tag_configure("warn", foreground=g.ORANGE)
        self.tree.tag_configure("muted", foreground=g.MUTED)
        self.tree.bind("<Delete>", lambda e: self.remove_selected())

        bot = ttk.Frame(f)
        bot.pack(fill="x", pady=(12, 0))
        self.entry = ttk.Entry(bot, font=(g.FONT, 10))
        self.entry.pack(side="left", fill="x", expand=True)
        self._placeholder(self.entry, "Site adresi: roblox.com veya https://site.com/sayfa")
        self.entry.bind("<Return>", lambda e: self.add_entry())
        ttk.Button(bot, text="Ekle", command=self.add_entry).pack(side="left", padx=8)
        ttk.Button(bot, text="Uygulamayı öğret…", style="Accent.TButton",
                   command=self.open_learn).pack(side="left")
        ttk.Label(f, text="Değişiklikler hemen uygulanır. Eklediğin uygulama açıksa onu bir kez "
                          "kapatıp aç. Test, seçili satırları (seçim yoksa hepsini) dener ve "
                          "açan yöntemi o site için hatırlar.",
                  style="Muted.TLabel", wraplength=g.px(900)).pack(anchor="w", pady=(8, 0))

    def _build_log(self):
        f = self._tab("Kayıt")
        wrap, self.logt = g.log_text(f, height=12)
        wrap.pack(fill="both", expand=True)
        row = ttk.Frame(f)
        row.pack(fill="x", pady=(10, 0))
        ttk.Button(row, text="Bağlantıyı test et", command=self.selftest).pack(side="left")
        ttk.Button(row, text="Log klasörünü aç",
                   command=lambda: os.startfile(dpi.LOG_DIR)).pack(side="left", padx=8)
        ttk.Button(row, text="Temizle", command=self._clear_log).pack(side="left")

    def _placeholder(self, e, text):
        e.insert(0, text)
        e.configure(foreground=g.MUTED)
        e._ph = text

        def fin(_):
            if e.get() == e._ph and str(e.cget("foreground")) == g.MUTED:
                e.delete(0, "end")
                e.configure(foreground=g.TEXT)

        def fout(_):
            if not e.get():
                e.insert(0, e._ph)
                e.configure(foreground=g.MUTED)
        e.bind("<FocusIn>", fin)
        e.bind("<FocusOut>", fout)

    # ------------------------------------------------------------ yardımcı
    def _bg(self, fn, every=None):
        def runner():
            if self._quitting:
                return
            try:
                fn()
            except Exception as e:
                dpi.log.debug("arka plan işi hatası: %r", e)
            finally:
                if every and not self._quitting:
                    self.uiq.put(lambda: self.root.after(every, lambda: self._bg(fn, every)))
        threading.Thread(target=runner, daemon=True).start()

    def _poll_log(self):
        chunks = []
        try:
            while True:
                chunks.append(self.logq.get_nowait())
        except queue.Empty:
            pass
        if chunks:
            g.append_log(self.logt, "".join(chunks))
        try:
            while True:
                self.uiq.get_nowait()()
        except queue.Empty:
            pass
        if self._show_evt:
            try:
                import ctypes
                if ctypes.windll.kernel32.WaitForSingleObject(
                        ctypes.c_void_p(self._show_evt), 0) == 0:
                    self.show()
            except Exception:
                pass
        if not self._quitting:
            self.root.after(200, self._poll_log)

    def _clear_log(self):
        self.logt.configure(state="normal")
        self.logt.delete("1.0", "end")
        self.logt.configure(state="disabled")

    # ------------------------------------------------------------ çalıştır
    def toggle(self):
        if self.busy:
            return
        (self.stop if self.engine.running else self.start)()

    def start(self):
        if self.busy or self.engine.running:
            return
        self.busy = True
        self._set_state("starting")

        def work():
            ok = self.engine.start(self.args)
            self.root.after(0, lambda: self._started(ok))
        threading.Thread(target=work, daemon=True).start()

    def _started(self, ok):
        self.busy = False
        self._set_state("on" if ok else "off")
        self._bg(self._refresh_system)
        if not ok and getattr(self, "_auto_starting", False):
            self.auto_failed_key = self.net_key       # aynı ağda tekrar tekrar deneme
        self._auto_starting = False
        if not ok and self.root.state() == "withdrawn":
            self._notify("Kendi DPI başlatılamadı. Ayrıntı için pencereyi aç.")
            return
        if not ok:
            self.nb.select(2)
            msg = ("Başlatılamadı. Ayrıntı 'Kayıt' sekmesinde.\n\n"
                   + ("Yönetici izni gerekiyor: programı sağ tık > Yönetici olarak çalıştır."
                      if not dpi.is_admin() else
                      "GoodbyeDPI / zapret açıksa kapatıp tekrar dene."))
            messagebox.showerror(WINDOW_TITLE, msg, parent=self.root)

    def stop(self, manual=True):
        if self.busy or not self.engine.running:
            return
        if manual:
            self.manual_stop_key = self.net_key      # bu ağda kendiliğinden yeniden başlatma
        self.busy = True
        self._set_state("stopping")

        def work():
            self.engine.stop()
            self.root.after(0, lambda: (setattr(self, "busy", False), self._set_state("off")))
        threading.Thread(target=work, daemon=True).start()

    def _set_state(self, st):
        text, bg, fg = {
            "on": ("●  Çalışıyor", "#E6FCF5", g.GREEN),
            "off": ("●  Kapalı", "#F1F3F5", g.MUTED),
            "starting": ("●  Başlatılıyor…", "#EDF2FF", g.ACCENT),
            "stopping": ("●  Durduruluyor…", "#EDF2FF", g.ACCENT),
        }[st]
        self.pill.configure(text=text, bg=bg, fg=fg)
        running = st == "on"
        self.btn.configure(text="Durdur" if running else "Başlat",
                           style="Stop.TButton" if running else "Big.Accent.TButton",
                           state="disabled" if st in ("starting", "stopping") else "normal")
        self._update_cards()
        self._update_tray()

    def on_close(self):
        if self.tray is not None and self.settings["tray_on_close"]:
            self.hide()
            return
        self.quit()

    def quit(self):
        if self._quitting:
            return
        self._quitting = True
        self.settings.save()
        if self.engine.running:
            self.pill.configure(text="●  Kapatılıyor…")
            self.root.update_idletasks()
            self.engine.stop()
        self.izleyici.durdur()
        if self.tray is not None:
            try:
                self.tray.stop()
            except Exception:
                pass
        self.root.destroy()

    def hide(self):
        self.root.withdraw()
        if not self.settings["tray_hint_shown"]:
            self.settings.set("tray_hint_shown", True)
            self._notify("Kendi DPI arka planda çalışmaya devam ediyor. Tepsi ikonuna "
                         "tıklayarak açabilir, sağ tıklayıp Çıkış ile kapatabilirsin.")

    def show(self):
        self.root.deiconify()
        self.root.state("normal")
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.after(200, lambda: self.root.attributes("-topmost", False))
        self.root.focus_force()

    # ------------------------------------------------------------ tepsi
    def _tray_image(self):
        try:
            img = Image.open(os.path.join(g.ASSETS, "kendidpi.png")).convert("RGBA")
            img = img.resize((64, 64), Image.LANCZOS)
        except Exception:
            img = Image.new("RGBA", (64, 64), (47, 111, 237, 255))
        color = None
        if self.engine.running:
            color = (12, 166, 120, 255)
        elif self.hotspot:
            color = (232, 89, 12, 255)
        if color:
            d = ImageDraw.Draw(img)
            d.ellipse((38, 38, 63, 63), fill=(255, 255, 255, 255))
            d.ellipse((42, 42, 59, 59), fill=color)
        return img

    def _tray_title(self):
        st = "çalışıyor" if self.engine.running else "kapalı"
        extra = " · hotspot" if self.hotspot else ""
        return f"Kendi DPI: {st}{extra}"

    def _start_tray(self):
        if pystray is None:
            return
        M = pystray.MenuItem
        menu = pystray.Menu(
            M("Göster", lambda *_: self.uiq.put(self.show), default=True),
            M(lambda item: "Durdur" if self.engine.running else "Başlat",
              lambda *_: self.uiq.put(self.toggle)),
            pystray.Menu.SEPARATOR,
            M("Çıkış", lambda *_: self.uiq.put(self.quit)))
        try:
            self.tray = pystray.Icon("KendiDPI", self._tray_image(), self._tray_title(), menu)
            threading.Thread(target=self.tray.run, daemon=True, name="tray").start()
        except Exception as e:
            self.tray = None
            dpi.log.warning("Tepsi ikonu açılamadı: %s", e)

    def _update_tray(self):
        if self.tray is None:
            return
        try:
            self.tray.icon = self._tray_image()
            self.tray.title = self._tray_title()
            self.tray.update_menu()
        except Exception:
            pass

    def _notify(self, msg):
        if self.tray is not None:
            try:
                self.tray.notify(msg, "Kendi DPI")
                return
            except Exception:
                pass
        dpi.log.info("%s", msg)

    # ------------------------------------------------------------ ağ / hotspot
    def _poll_net(self):
        info = ag.read_netinfo()
        self.uiq.put(lambda: self._on_net(info))

    def _on_net(self, info):
        s = self.settings
        self.net = info
        key = (info.get("ssid"), info.get("gw"))
        if key != self.net_key:
            if self.net_key is not None:
                dpi.log.info("Ağ değişti: %s", info.get("ssid") or info.get("iface") or "yok")
            self.net_key = key
            self.manual_stop_key = None
            self.auto_failed_key = None
        was = self.hotspot
        self.hotspot = ag.hotspot_reason(info, s["hotspot_ssids"], s["not_hotspot_ssids"])
        delta = self.counter.update(info)
        if self.hotspot:
            s.add_usage(delta)
        self._net_polls += 1
        if self._net_polls % 6 == 0:
            s.save()
        if self.hotspot and not was:
            dpi.log.info("Telefon hotspot'u algılandı (%s).", self.hotspot)
        if (self.hotspot and s["auto_start_hotspot"] and not self.engine.running
                and not self.busy and self.manual_stop_key != key
                and self.auto_failed_key != key):
            dpi.log.info("Hotspot'a bağlanıldı, Kendi DPI başlatılıyor.")
            self._auto_starting = True
            self.start()
            if self.root.state() == "withdrawn":
                self._notify("Hotspot'a bağlandın, Kendi DPI başlatıldı.")
        elif (self.hotspot and not s["auto_start_hotspot"] and not self.engine.running
              and not self.busy and self.manual_stop_key != key
              and self._warned_off_key != key):
            # Kendiliğinden başlatma kapalı: koruma olmadan hotspot'tayız, bir kez uyar.
            self._warned_off_key = key
            self._notify(f"Telefon hotspot'una bağlandın ({self.hotspot}) ama Kendi DPI "
                         "kapalı: TTL normalleştirme çalışmıyor.")
        if self.hotspot != was:
            self._update_tray()
        self._update_cards()
        self._update_settings_net()

    # ------------------------------------------------------------ güncelleme
    UPDATE_EVERY_MS = 12 * 3600 * 1000

    def _update_auto(self):
        if self.settings["update_check"]:
            self._update_check(manual=False)
        self.root.after(self.UPDATE_EVERY_MS, self._update_auto)

    def _update_check(self, manual=False):
        if self._update_busy:
            return
        self._update_busy = True
        if manual:
            self.upd_status.configure(text="Denetleniyor…")

        def work():
            try:
                s, err = guncelleme.denetle(), None
            except Exception as e:
                s, err = None, e
            self.uiq.put(lambda: self._on_update_checked(s, err, manual))
        threading.Thread(target=work, daemon=True, name="guncelleme").start()

    def _on_update_checked(self, s, err, manual):
        self._update_busy = False
        if err is not None:
            dpi.log.debug("güncelleme denetimi başarısız: %r", err)
            if manual:
                self.upd_status.configure(text=f"Denetlenemedi (internet / GitHub): {err}")
            return
        if s is None or not guncelleme.is_newer(s.version, dpi.VERSION):
            if manual:
                self.upd_status.configure(text=f"Güncel: v{dpi.VERSION} son sürüm.")
            return
        if manual:
            self.upd_status.configure(text=f"Yeni sürüm var: v{s.version}")
        if not guncelleme.should_offer(s, dpi.VERSION, self.settings["update_skip"],
                                       self.settings["update_snooze"], time.time(), manual):
            return
        first = self.upd is None or self.upd.version != s.version
        self.upd = s
        dpi.log.info("Yeni sürüm var: v%s (bu sürüm v%s).", s.version, dpi.VERSION)
        self.upd_lbl.configure(text=f"Yeni sürüm hazır: Kendi DPI v{s.version}  (şu an "
                                    f"v{dpi.VERSION}). Güncellerken program birkaç saniye "
                                    "kapanıp yeniden açılır.")
        if not self.upd_bar.winfo_ismapped():
            self.upd_bar.pack(fill="x", before=self.nb)
        if first and self.root.state() == "withdrawn":
            self._notify(f"Kendi DPI v{s.version} hazır. Güncellemek için pencereyi aç.")

    def _hide_update_bar(self):
        if self.upd_bar.winfo_ismapped():
            self.upd_bar.pack_forget()

    def _update_later(self):
        self.settings.set("update_snooze", time.time() + 24 * 3600)
        self._hide_update_bar()

    def _update_skip(self):
        if self.upd:
            self.settings.set("update_skip", self.upd.version)
        self._hide_update_bar()

    def _update_notes(self):
        s = self.upd
        if s is None:
            return
        notes = s.notes or "Sürüm notu yazılmamış."
        if messagebox.askyesno(WINDOW_TITLE, f"Kendi DPI v{s.version}\n\n{notes[:1200]}\n\n"
                               "Sürüm sayfası tarayıcıda açılsın mı?", parent=self.root):
            webbrowser.open(s.page)

    def _update_now(self):
        s = self.upd
        if s is None or self._update_busy:
            return
        if not dpi.FROZEN:
            messagebox.showinfo(WINDOW_TITLE, "Program kaynak koddan çalışıyor. Güncellemek "
                                "için depoda 'git pull' yap. Sürüm sayfası açılıyor.",
                                parent=self.root)
            webbrowser.open(s.page)
            return
        self._update_busy = True
        for b in self.upd_btns:
            b.state(["disabled"])

        def progress(done, total):
            pct = f"%{done * 100 // total}" if total else ag.fmt_bytes(done)
            self.uiq.put(lambda: self.upd_lbl.configure(
                text=f"Kendi DPI v{s.version} indiriliyor… {pct}"))

        def work():
            try:
                path = guncelleme.indir(s, progress, lambda: self._quitting)
                guncelleme.baslat_uygulama(path)
                err = None
            except Exception as e:
                err = e
            self.uiq.put(lambda: self._on_update_ready(s, err))
        threading.Thread(target=work, daemon=True, name="guncelleme").start()

    def _on_update_ready(self, s, err):
        if err is None:
            dpi.log.info("v%s indirildi, SHA-256 doğrulandı. Program yeniden başlatılıyor.",
                         s.version)
            self.upd_lbl.configure(text=f"v{s.version} kuruluyor, program yeniden açılacak…")
            self.root.after(300, self.quit)
            return
        self._update_busy = False
        for b in self.upd_btns:
            b.state(["!disabled"])
        dpi.log.warning("Güncelleme yapılamadı: %s", err)
        self.upd_lbl.configure(text=f"Güncelleme yapılamadı: {err}")
        if self.root.state() == "withdrawn":
            self._notify(f"Güncelleme yapılamadı: {err}")

    # ------------------------------------------------------------ ayarlar sekmesi
    def _build_settings(self):
        f = self._tab("Ayarlar")
        top = tk.Frame(f, bg=g.BORDER)
        top.pack(fill="x")
        box = ttk.Frame(top, style="Card.TFrame", padding=(16, 12))
        box.pack(fill="x", padx=1, pady=1)
        ttk.Label(box, text="ÇALIŞMA", style="CardH.TLabel").pack(anchor="w", pady=(0, 6))
        self.set_vars = {}
        for key, text in (
            ("start_on_open", "Program açılınca korumayı hemen başlat"),
            ("auto_start_hotspot", "Telefon hotspot'una bağlanınca, kapalıysa kendiliğinden başlat"),
            ("tray_on_close", "Pencereyi kapatınca tepsiye küçült (arka planda çalışmaya devam "
                              "etsin)"),
            ("update_check", "Yeni sürümleri kendiliğinden denetle (günde iki kez, GitHub'dan; "
                             "kurmadan önce sorar)"),
        ):
            v = tk.BooleanVar(value=self.settings[key])
            ttk.Checkbutton(box, text=text, variable=v,
                            command=lambda k=key, v=v: self.settings.set(k, v.get())
                            ).pack(anchor="w", pady=2)
            self.set_vars[key] = v
        if pystray is None:
            self.set_vars["tray_on_close"].set(False)
        self.auto_var = tk.BooleanVar(value=False)
        self.auto_cb = ttk.Checkbutton(
            box, text="Windows açılınca tepside başlat (her seferinde yönetici izni sormaz)",
            variable=self.auto_var, command=self.toggle_autostart)
        self.auto_cb.pack(anchor="w", pady=2)
        self.izl_var = tk.BooleanVar(value=self.izleyici.calisiyor)
        izl_row = ttk.Frame(box, style="Card.TFrame")
        izl_row.pack(anchor="w", fill="x", pady=2)
        ttk.Checkbutton(izl_row, text="Bağlantı izleyici: 1.1.1.1 ve 8.8.8.8'e ping atıp kesintileri "
                                      "kaydet (loglar klasörü)",
                        variable=self.izl_var, command=self.toggle_izleyici).pack(side="left")
        ttk.Button(izl_row, text="Rapor (son 7 gün)", command=self.izleyici_raporu).pack(
            side="right")
        self._bg(lambda: (lambda on: self.uiq.put(lambda: self.auto_var.set(on)))(
            ayarlar.autostart_enabled()))
        urow = ttk.Frame(box, style="Card.TFrame")
        urow.pack(anchor="w", pady=(8, 0))
        ttk.Button(urow, text="Güncellemeleri şimdi denetle",
                   command=lambda: self._update_check(manual=True)).pack(side="left")
        self.upd_status = ttk.Label(urow, text=f"Bu sürüm: v{dpi.VERSION}", style="Card.TLabel")
        self.upd_status.pack(side="left", padx=10)

        top2 = tk.Frame(f, bg=g.BORDER)
        top2.pack(fill="x", pady=(14, 0))
        box2 = ttk.Frame(top2, style="Card.TFrame", padding=(16, 12))
        box2.pack(fill="x", padx=1, pady=1)
        ttk.Label(box2, text="HOTSPOT AĞLARI", style="CardH.TLabel").pack(anchor="w")
        self.net_lbl = ttk.Label(box2, text="Ağ okunuyor…", style="Card.TLabel",
                                 wraplength=g.px(860), justify="left")
        self.net_lbl.pack(anchor="w", pady=(6, 0))
        row = ttk.Frame(box2, style="Card.TFrame")
        row.pack(anchor="w", pady=(8, 0))
        ttk.Button(row, text="Bu ağ hotspot", command=lambda: self.mark_net(True)).pack(
            side="left")
        ttk.Button(row, text="Bu ağ hotspot değil", command=lambda: self.mark_net(False)).pack(
            side="left", padx=8)
        ttk.Button(row, text="Seçili işareti kaldır", command=self.unmark_net).pack(side="left")
        self.marks = tk.Listbox(box2, height=4, relief="flat", bg=g.BG, fg=g.TEXT,
                                font=(g.FONT, 10), highlightthickness=0, activestyle="none",
                                selectbackground="#DBE4FF", selectforeground=g.TEXT)
        self.marks.pack(fill="x", pady=(8, 0))
        ttk.Label(box2, text="Telefonun USB paylaşımı (USB tethering), iPhone (172.20.10.x), eski "
                             "Android (192.168.43.x) ve adı telefon markası geçen Wi-Fi'lar "
                             "kendiliğinden hotspot sayılır. Yanlışsa buradan düzelt.", style="CardMuted.TLabel",
                  wraplength=g.px(860)).pack(anchor="w", pady=(6, 0))

        self.usage_lbl = ttk.Label(f, text="", style="Muted.TLabel", justify="left")
        self.usage_lbl.pack(anchor="w", pady=(12, 0))
        self._update_settings_net()

    def _update_settings_net(self):
        if not hasattr(self, "net_lbl"):
            return
        n = self.net
        if n:
            name = n.get("ssid") or n.get("iface") or "bağlantı yok"
            hs = (f"Hotspot  ✓  ({self.hotspot})" if self.hotspot else "Hotspot değil")
            self.net_lbl.configure(text=f"Şu anki ağ: {name}   ·   ağ geçidi {n.get('gw') or '-'}"
                                        f"   ·   {hs}")
        self.marks.delete(0, "end")
        for ssid in self.settings["hotspot_ssids"]:
            self.marks.insert("end", f"✓  {ssid}   (hotspot)")
        for ssid in self.settings["not_hotspot_ssids"]:
            self.marks.insert("end", f"✗  {ssid}   (hotspot değil)")
        days = sorted(self.settings["usage"].items())[-7:]
        if days:
            self.usage_lbl.configure(text="Hotspot'ta geçen veri (son günler):   " + "   ".join(
                f"{d[5:]}: {ag.fmt_bytes(b)}" for d, b in days))

    def mark_net(self, hotspot):
        ssid = self.net.get("ssid")
        if not ssid:
            messagebox.showinfo(WINDOW_TITLE, "Şu an bir Wi-Fi ağına bağlı görünmüyorsun.",
                                parent=self.root)
            return
        self.settings.mark_ssid(ssid, hotspot)
        self.uiq.put(lambda: self._on_net(self.net))

    def unmark_net(self):
        sel = self.marks.curselection()
        if not sel:
            return
        ssid = self.marks.get(sel[0])[3:].rsplit("   (", 1)[0]
        self.settings.unmark_ssid(ssid)
        self.uiq.put(lambda: self._on_net(self.net))

    # ------------------------------------------------------------ izleyici
    def _izleyici_ac(self):
        try:
            self.izleyici.baslat()
        except Exception as e:                  # izleyici hatası korumayı etkilemesin
            dpi.log.error("Bağlantı izleyici başlatılamadı: %s", e)

    def toggle_izleyici(self):
        want = self.izl_var.get()
        self.settings.set("izleyici", want)
        if want:
            if not self.izleyici_izinli:
                dpi.log.info("--no-izleyici ile açıldı; ayar kaydedildi ama bu çalıştırmada "
                             "izleyici kapalı.")
                self.izl_var.set(False)
                return
            self._izleyici_ac()
        else:
            self._bg(self.izleyici.durdur)

    def izleyici_raporu(self):
        def work():
            import datetime as dt
            bit = dt.date.today()
            try:
                yol, _ = dpi.izleyici.rapor_yaz(dpi.LOGLAR_DIR, bit - dt.timedelta(days=6), bit)
            except Exception as e:
                dpi.log.error("Rapor oluşturulamadı: %s", e)
                return
            dpi.log.info("Bağlantı raporu: %s", yol)
            os.startfile(yol)
        self._bg(work)

    def toggle_autostart(self):
        want = self.auto_var.get()
        self.auto_cb.configure(state="disabled")

        def work():
            ok, msg = ayarlar.set_autostart(want)
            now = ayarlar.autostart_enabled()

            def done():
                self.auto_cb.configure(state="normal")
                self.auto_var.set(now)
                if not ok:
                    messagebox.showerror(WINDOW_TITLE, "Görev oluşturulamadı:\n\n" + (msg or "?"),
                                         parent=self.root)
                else:
                    dpi.log.info("Windows açılışında başlatma %s.", "açıldı" if now else "kapatıldı")
            self.uiq.put(done)
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ site testi
    _SHORT = {"noaddr": ("–  adres yok, test edilemedi", "muted"),
              "ip": ("✗  IP engeli · VPN gerekir", "bad"),
              "open": ("✓  engel yok", "ok"),
              "fixed": ("✓  açıldı", "ok"),
              "dpi_off": ("!  DPI engeli · Başlat'a bas", "warn"),
              "vpn": ("✗  açılamadı · VPN gerekir", "bad")}

    def _domain_status(self, d):
        r = self.test_results.get(d)
        if r == "testing":
            return "…  test ediliyor", "muted"
        if r:
            label, tag = self._SHORT[r.code]
            if r.code == "fixed":
                label += f" ({r.strategy})"
            if r.dns_blocked:
                label += " · DNS engeli"
            return label, tag
        st = dpi.STRATEGY_STORE.lookup(d)
        if st:
            return f"⚙  kayıtlı yöntem: {st[0]}{' ters' if st[1] else ''}", "muted"
        return "", None

    def _selected_domains(self):
        out = []
        for i in self.tree.selection():
            kids = self.tree.get_children(i)
            out += [self.tree.item(k, "text") for k in kids] if kids else [self.tree.item(i, "text")]
        return list(dict.fromkeys(out))

    def test_sites(self):
        if self.testing:
            return
        targets = self._selected_domains() or siteler.read_domains(self.path)
        if not targets:
            return
        if not self.engine.running and not messagebox.askyesno(
                WINDOW_TITLE, "Kendi DPI kapalı. Test sadece engel olup olmadığını gösterir, "
                              "açan yöntemi bulamaz.\n\nYine de test edilsin mi?",
                parent=self.root):
            return
        self.testing = True
        self.test_btn.configure(state="disabled", text="Test ediliyor…")
        for d in targets:
            self.test_results[d] = "testing"
        self.refresh_apps()
        running = self.engine.running
        dpi.log.info("Site testi başladı: %d alan adı.", len(targets))

        def one(d):
            try:
                r = site_testi.check_site(d, running, dpi.STRATEGY_STORE)
            except Exception as e:
                r = site_testi.Result(domain=d, code="noaddr", text=f"Test hatası: {e!r}")
            self.uiq.put(lambda: self._test_done(r))

        def work():
            import concurrent.futures as cf
            with cf.ThreadPoolExecutor(max_workers=4) as ex:
                list(ex.map(one, targets))
            self.uiq.put(self._tests_finished)
        threading.Thread(target=work, daemon=True).start()

    def _test_done(self, r):
        self.test_results[r.domain] = r
        level = {"ok": "", "bad": "[HATA] ", "warn": "[UYARI] ", "muted": ""}[self._SHORT[r.code][1]]
        dpi.log.info("Test %s: %s%s", r.domain, level, r.text)
        self.refresh_apps()

    def _tests_finished(self):
        self.testing = False
        self.test_btn.configure(state="normal", text="Siteleri test et")
        res = [r for r in self.test_results.values() if r != "testing"]
        bad = sum(1 for r in res if r.code in ("ip", "vpn", "dpi_off"))
        dpi.log.info("Site testi bitti: %d sorunlu.", bad)

    # ------------------------------------------------------------ dışa / içe aktar
    def export_list(self):
        from tkinter import filedialog
        names = [self.tree.item(i, "text") for i in self.tree.selection()
                 if self.tree.get_children(i)] or None
        out = filedialog.asksaveasfilename(
            parent=self.root, title="Listeyi dışa aktar", defaultextension=".txt",
            initialfile=("kendidpi_" + names[0].replace(" ", "_") if names and len(names) == 1
                         else "kendidpi_liste") + ".txt",
            filetypes=[("Metin dosyası", "*.txt")])
        if not out:
            return
        n = siteler.export_sections(self.path, out, names)
        messagebox.showinfo(WINDOW_TITLE, f"{n} alan adı kaydedildi:\n{out}\n\n"
                            + ("Seçili bölümler" if names else "Tüm liste")
                            + " aktarıldı. Arkadaşın Kendi DPI > Uygulamalar > İçe aktar ile "
                              "ekleyebilir.", parent=self.root)

    def import_list(self):
        from tkinter import filedialog
        src = filedialog.askopenfilename(parent=self.root, title="Liste içe aktar",
                                         filetypes=[("Metin dosyası", "*.txt"), ("Hepsi", "*.*")])
        if not src:
            return
        try:
            res = siteler.import_file(self.path, src)
        except OSError as e:
            messagebox.showerror(WINDOW_TITLE, f"Okunamadı: {e}", parent=self.root)
            return
        if not res:
            messagebox.showwarning(WINDOW_TITLE, "Dosyada geçerli alan adı bulunamadı.",
                                   parent=self.root)
            return
        lines = [f"{sec}: {len(a)} eklendi" + (f", {len(sk)} zaten vardı" if sk else "")
                 for sec, a, sk in res]
        self._note("İçe aktarıldı: " + "; ".join(lines))
        self._domains_mtime = None
        messagebox.showinfo(WINDOW_TITLE, "\n".join(lines), parent=self.root)

    # ------------------------------------------------------------ durum
    def _refresh_system(self):
        """Arka planda: sistem TTL'i ve çakışan programlar."""
        hops = dpi.system_hop_limits()
        try:
            procs = set(ag.process_names())
        except Exception:
            try:
                procs = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True,
                                       timeout=10).stdout.decode("latin-1").lower()
            except Exception:
                procs = ""
        conflicts = [n for n, exe in CONFLICTS if exe in procs]
        self.uiq.put(lambda: self._on_system(hops, conflicts))

    def _on_system(self, hops, conflicts):
        ttl = self.args.ttl
        now = ag.ttl_state(hops, ttl)
        if ag.ttl_drifted(self._ttl_ok, now):
            v4, v6 = hops.get("ipv4"), hops.get("ipv6")
            dpi.log.warning("Sistem TTL'i %s/%s oldu (%d olmalı): Windows ya da başka bir "
                            "program değiştirdi.", v4, v6, ttl)
            if self.engine.running and not self.args.watch:
                # Motor açılışta da aynısını yapar; açıkken bozulursa yeniden uygula.
                self._notify(f"Sistem TTL'i {v4}'e döndü. Bekçi paketleri düzeltiyor, "
                             f"ayar yeniden {ttl} yapılıyor.")
                self._bg(lambda: (dpi.set_system_hop_limits(ttl), self._refresh_system()))
            else:
                self._notify(f"Dikkat: sistem TTL'i {v4}/{v6} oldu ({ttl} olmalı). "
                             "Hotspot'ta paylaşım olarak sayılabilir. Kendi DPI'yi başlat "
                             "ya da Ayarlayıcı'yı çalıştır.")
        if now is not None:
            self._ttl_ok = now
        new = [c for c in conflicts if c not in self.conflicts]
        if new:
            self._notify(f"{', '.join(new)} çalışıyor ve Kendi DPI ile çakışıyor. Kapatmak "
                         "için pencerenin üstündeki turuncu uyarıya tıkla.")
        self.hops, self.conflicts = hops, conflicts
        self._update_cards()

    def _stop_conflicts(self, _event=None):
        """Uyarı şeridine tıklanınca: onay alıp çakışan programları kapatır ve onların
        bıraktığı (sürümü farklı olabilecek) WinDivert sürücüsünü boşaltır."""
        if not self.conflicts:
            return
        names = ", ".join(self.conflicts)
        if not messagebox.askyesno(
                WINDOW_TITLE,
                f"{names} kapatılsın mı?\n\nProgram sonlandırılır ve yüklediği WinDivert "
                "sürücüsü durdurulur. Kendi DPI çalışıyorsa yeniden başlatılır. Bu program "
                "bir Windows hizmeti olarak kuruluysa bilgisayar açılışında yine başlar; "
                "kalıcı kaldırmak için kendi kaldırma betiğini kullan.",
                parent=self.root):
            return
        if self.busy:
            return
        exes = [exe for n, exe in CONFLICTS if n in self.conflicts]
        was_running = self.engine.running
        self.busy = True
        if was_running:
            self._set_state("stopping")

        def work():
            for exe in exes:
                subprocess.run(["taskkill", "/F", "/IM", exe], capture_output=True, timeout=15)
            if was_running:
                self.engine.stop()
            # Sürücü, açık tutamak kalmayınca durdurulabilir; bir sonraki açılışta
            # Kendi DPI kendi sürümünü yükler.
            subprocess.run(["sc", "stop", "WinDivert"], capture_output=True, timeout=15)
            dpi.log.info("Çakışan programlar kapatıldı: %s", names)
            self.uiq.put(lambda: self._after_conflicts(was_running))
        threading.Thread(target=work, daemon=True).start()

    def _after_conflicts(self, was_running):
        self.busy = False
        self._set_state("off")
        self._bg(self._refresh_system)
        if was_running:
            self.root.after(1500, self.start)

    def _poll_stats(self):
        self._update_cards()
        self.root.after(1000, self._poll_stats)

    def _update_cards(self):
        s = dpi.STATS
        running = self.engine.running
        ttl = self.args.ttl
        v4, v6 = self.hops.get("ipv4"), self.hops.get("ipv6")
        msg = None
        if self.conflicts:
            msg = (f"⚠  {', '.join(self.conflicts)} çalışıyor! Düşük TTL'li paket yolladığı için "
                   "TTL ayarıyla çakışır. Kapatmak için buraya tıkla.")
        elif self.hotspot and not running and not self.busy:
            msg = ("⚠  Telefon hotspot'una bağlısın ama Kendi DPI kapalı: TTL "
                   "normalleştirme çalışmıyor. Başlat'a bas.")
        if msg:
            self.banner.configure(text=msg, cursor="hand2" if self.conflicts else "")
            if not self.banner.winfo_ismapped():
                self.banner.pack(fill="x", before=self.nb)
        elif self.banner.winfo_ismapped():
            self.banner.pack_forget()

        n = self.net
        if not n:
            self.c_net.set("…", "Ağ okunuyor")
        elif not n.get("iface"):
            self.c_net.set("Bağlantı yok", "İnternete bağlı bir bağdaştırıcı yok.", "muted")
        elif self.hotspot:
            self.c_net.set("Telefon hotspot'u", f"{n.get('ssid') or n.get('iface')} · "
                           f"{self.hotspot}", "ok" if running else "bad")
        else:
            self.c_net.set("Normal ağ", f"{n.get('ssid') or n.get('iface')} · hotspot değil. "
                           "Yanlışsa: Ayarlar > Bu ağ hotspot.", "muted")
        c = self.counter
        self.c_data.set(f"↓ {ag.fmt_bytes(c.rx)}   ↑ {ag.fmt_bytes(c.tx)}",
                        f"Pencere açıldığından beri. Hotspot'ta bugün: "
                        f"{ag.fmt_bytes(self.settings.usage_today())}.", "info")

        if not self.hops:
            self.c_ttl.set("…", "Kontrol ediliyor")
        elif v4 == ttl and v6 == ttl and not self.conflicts:
            extra = (f"Bekçi {s.guard_fixed} paketi, WSL/sanal makine için {s.fwd_fixed} "
                     f"paketi düzeltti." if running else "Sistem ayarı doğru. Bekçi kapalı.")
            self.c_ttl.set("Açık", f"TTL {ttl} (IPv4 {v4} / IPv6 {v6}). {extra}",
                           "ok" if running else "info")
        elif running:
            self.c_ttl.set("Bekçi düzeltiyor", f"Sistem TTL'i {v4}/{v6}, bekçi her paketi "
                           f"{ttl} yapıyor ({s.guard_fixed} paket).", "warn")
        else:
            self.c_ttl.set("Risk var", f"Sistem TTL'i {v4}/{v6} ({ttl} olmalı). "
                           "Başlat'a bas ya da Ayarlayıcı'yı çalıştır.", "bad")

        n = len(self.engine.domains.domains) if self.engine.domains else \
            len(siteler.read_domains(self.path))
        if running:
            self.c_dpi.set(f"{s.dpi_split} bağlantı açıldı",
                           f"Listede {n} alan adı. {s.dpi_hello} HTTPS bağlantısı görüldü.", "ok")
        else:
            self.c_dpi.set("Kapalı", f"Listede {n} alan adı.", "muted")

        if running and not self.args.no_dns:
            st = "ok" if s.dns_failed == 0 or s.dns_answered > s.dns_failed * 5 else "warn"
            self.c_dns.set(f"{s.dns_answered} sorgu",
                           f"Önbellekten {s.dns_cached}, başarısız {s.dns_failed}.", st)
        else:
            self.c_dns.set("Kapalı", "Program çalışırken açılır.", "muted")

    # ------------------------------------------------------------ uygulamalar
    def _watch_domains(self):
        try:
            m = os.stat(self.path).st_mtime_ns
        except OSError:
            m = None
        if m != self._domains_mtime:
            self._domains_mtime = m
            self.refresh_apps()
        self.root.after(1500, self._watch_domains)

    def refresh_apps(self):
        status = siteler.preset_status(self.path)
        for name, (have, total) in status.items():
            self.chips[name].set(have == total,
                                 name if have in (0, total) else f"{name} ({have}/{total})")

        opened = {self.tree.item(i, "text") for i in self.tree.get_children()
                  if self.tree.item(i, "open")}
        self.tree.delete(*self.tree.get_children())
        sections = _read_sections(self.path)
        total = 0
        for sec, doms in sections:
            pid = self.tree.insert("", "end", text=sec, values=(f"{len(doms)} alan adı",),
                                   open=sec in opened or len(sections) <= 3, tags=("sec",))
            for d in doms:
                label, tag = self._domain_status(d)
                self.tree.insert(pid, "end", text=d, values=(label,), tags=(tag,) if tag else ())
            total += len(doms)
        self.count_lbl.configure(text=f"{total} alan adı, alt alan adları otomatik dahil")
        self._update_cards()

    def toggle_preset(self, name):
        if not self.chips[name].on:
            siteler.add_domains(self.path, siteler.PRESETS[name], section=name)
            self._note(f"{name} eklendi.")
        else:
            if not messagebox.askyesno(WINDOW_TITLE, f"{name} listeden çıkarılsın mı?\n\n"
                                       + ", ".join(siteler.PRESETS[name]), parent=self.root):
                return
            siteler.remove_domains(self.path, siteler.PRESETS[name])
            self._note(f"{name} çıkarıldı.")
        self._domains_mtime = None

    def add_entry(self):
        raw = self.entry.get()
        if raw == getattr(self.entry, "_ph", None):
            return
        items = [x for x in raw.replace(",", " ").split() if x]
        bad, added, dup = [], [], []
        for it in items:
            d = siteler.normalize(it)
            if not d:
                bad.append(it)
                continue
            a, sk = siteler.add_domains(self.path, [d])
            added += a
            dup += sk
        if bad:
            messagebox.showwarning(WINDOW_TITLE, "Geçerli adres değil:\n" + "\n".join(bad),
                                   parent=self.root)
        if added:
            self._note("Eklendi: " + ", ".join(added))
        if dup:
            self._note("Zaten listede: " + ", ".join(dup))
        if not bad:
            self.entry.delete(0, "end")
        self._domains_mtime = None

    def remove_selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(WINDOW_TITLE, "Önce listeden bir uygulama ya da alan adı seç.",
                                parent=self.root)
            return
        targets = []
        for i in sel:
            kids = self.tree.get_children(i)
            targets += [self.tree.item(k, "text") for k in kids] if kids else \
                [self.tree.item(i, "text")]
        targets = list(dict.fromkeys(targets))
        shown = ", ".join(targets[:8]) + (" …" if len(targets) > 8 else "")
        if messagebox.askyesno(WINDOW_TITLE, f"{len(targets)} alan adı çıkarılsın mı?\n\n{shown}",
                               parent=self.root):
            siteler.remove_domains(self.path, targets)
            self._note("Çıkarıldı: " + shown)
            self._domains_mtime = None

    def _note(self, msg):
        dpi.log.info("Liste: %s", msg)

    def open_learn(self):
        LearnDialog(self)

    # ------------------------------------------------------------ test
    def selftest(self):
        if getattr(self, "_testing", False):
            return
        self._testing = True
        self.nb.select(2)

        def work():
            old = sys.stdout
            sys.stdout = g.QueueWriter(self.logq)
            try:
                print()
                dpi.selftest(self.args)
            except Exception as e:
                print(f"[HATA] Test yarıda kaldı: {e!r}")
            finally:
                sys.stdout = old
                self._testing = False
        threading.Thread(target=work, daemon=True).start()

    def run(self):
        self.root.mainloop()


_read_sections = siteler.read_sections


def _create_show_event():
    """İkinci kopyanın "pencereyi göster" sinyali için olay nesnesi."""
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.CreateEventW.restype = ctypes.c_void_p
        return k32.CreateEventW(None, False, False, SHOW_EVENT)
    except Exception:
        return None


def _signal_show_event() -> bool:
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.OpenEventW.restype = ctypes.c_void_p
        h = k32.OpenEventW(0x0002, False, SHOW_EVENT)          # EVENT_MODIFY_STATE
        if not h:
            return False
        ok = k32.SetEvent(ctypes.c_void_p(h))
        k32.CloseHandle(ctypes.c_void_p(h))
        return bool(ok)
    except Exception:
        return False


class LearnDialog:
    """Uygulamanın bağlandığı alan adlarını canlı gösterir, seçilenleri ekler."""

    def __init__(self, app: App):
        self.app = app
        self.learner = None
        self.checked = {}
        self.w = w = tk.Toplevel(app.root)
        w.title("Uygulamayı öğret")
        w.configure(bg=g.BG)
        w.geometry(f"{g.px(720)}x{g.px(560)}")
        w.minsize(g.px(620), g.px(480))
        w.transient(app.root)
        w.grab_set()
        w.protocol("WM_DELETE_WINDOW", self.close)

        f = ttk.Frame(w, padding=18)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="Uygulamayı öğret", style="H2.TLabel").pack(anchor="w")
        steps = ("1. 'Dinlemeyi başlat'a bas.\n"
                 "2. Eklemek istediğin uygulamayı aç ve biraz kullan (giriş yap, bir oyuna / "
                 "sayfaya gir). Zaten açıksa kapatıp yeniden aç.\n"
                 "3. Görünen alan adlarından istediklerini işaretle, 'Seçilenleri ekle'ye bas.")
        ttk.Label(f, text=steps, style="Muted.TLabel", justify="left",
                  wraplength=g.px(660)).pack(anchor="w", pady=(4, 10))

        row = ttk.Frame(f)
        row.pack(fill="x")
        self.listen_btn = ttk.Button(row, text="Dinlemeyi başlat", style="Accent.TButton",
                                     command=self.toggle)
        self.listen_btn.pack(side="left")
        self.status = ttk.Label(row, text="", style="Muted.TLabel")
        self.status.pack(side="left", padx=10)

        tw = tk.Frame(f, bg=g.BORDER)
        tw.pack(fill="both", expand=True, pady=(12, 0))
        self.tree = ttk.Treeview(tw, columns=("c", "n", "ex"), show="headings",
                                 selectmode="none")
        for col, txt, wd, anc in (("c", "", 40, "center"), ("n", "Alan adı", 200, "w"),
                                  ("ex", "Görülen adresler", 330, "w")):
            self.tree.heading(col, text=txt, anchor=anc)
            self.tree.column(col, width=g.px(wd), anchor=anc, stretch=col == "ex")
        sb = ttk.Scrollbar(tw, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y", pady=1, padx=(0, 1))
        self.tree.pack(fill="both", expand=True, padx=(1, 0), pady=1)
        self.tree.tag_configure("common", foreground=g.MUTED)
        self.tree.bind("<Button-1>", self.on_click)

        bot = ttk.Frame(f)
        bot.pack(fill="x", pady=(12, 0))
        ttk.Label(bot, text="Uygulama adı:").pack(side="left")
        self.name = ttk.Entry(bot, width=24)
        self.name.pack(side="left", padx=8)
        ttk.Button(bot, text="İptal", command=self.close).pack(side="right")
        self.add_btn = ttk.Button(bot, text="Seçilenleri ekle", style="Accent.TButton",
                                  command=self.add, state="disabled")
        self.add_btn.pack(side="right", padx=8)
        ttk.Label(f, text="Gri olanlar Google / Microsoft gibi her uygulamanın kullandığı genel "
                          "servisler; genelde eklemeye gerek yok.",
                  style="Muted.TLabel").pack(anchor="w", pady=(8, 0))
        if not app.engine.running:
            self.status.configure(text="İpucu: en iyi sonuç için önce ana pencerede Başlat'a bas.")

    def toggle(self):
        if self.learner:
            self.stop()
            return
        self.learner = dpi.Learner()
        try:
            self.learner.start()
        except RuntimeError as e:
            self.learner = None
            messagebox.showerror("Uygulamayı öğret", str(e), parent=self.w)
            return
        self.listen_btn.configure(text="Dinlemeyi durdur", style="Stop.TButton")
        self.status.configure(text="● Dinleniyor… şimdi uygulamayı aç.", foreground=g.GREEN)
        self.tick()

    def stop(self):
        if self.learner:
            self.learner.stop()
            self.refresh()
            self.learner = None
        self.listen_btn.configure(text="Tekrar dinle", style="Accent.TButton")
        self.status.configure(text="Dinleme durdu.", foreground=g.MUTED)

    def tick(self):
        if not self.learner:
            return
        self.refresh()
        self.w.after(1000, self.tick)

    def refresh(self):
        hosts = self.learner.snapshot() if self.learner else {}
        groups, already = dpi.learn_groups(hosts, siteler.read_domains(self.app.path))
        self.tree.delete(*self.tree.get_children())
        for base, count, subs, common in groups:
            if base not in self.checked:
                self.checked[base] = not common
            ex = ", ".join(subs[:3]) + (" …" if len(subs) > 3 else "")
            self.tree.insert("", "end", iid=base, tags=("common",) if common else (),
                             values=("☑" if self.checked[base] else "☐", base, ex))
        if already and self.learner:
            self.status.configure(
                text=f"● Dinleniyor…  (zaten listede: {', '.join(already[:4])})")
        self.add_btn.configure(state="normal" if any(
            self.checked.get(b) for b, *_ in groups) else "disabled")

    def on_click(self, e):
        iid = self.tree.identify_row(e.y)
        if not iid:
            return
        self.checked[iid] = not self.checked.get(iid)
        vals = list(self.tree.item(iid, "values"))
        vals[0] = "☑" if self.checked[iid] else "☐"
        self.tree.item(iid, values=vals)
        self.add_btn.configure(state="normal" if any(
            self.checked.get(i) for i in self.tree.get_children()) else "disabled")

    def add(self):
        pick = [i for i in self.tree.get_children() if self.checked.get(i)]
        if not pick:
            return
        sec = self.name.get().replace("#", "").strip() or siteler.CUSTOM_SECTION
        added, _ = siteler.add_domains(self.app.path, pick, section=sec)
        self.app._note(f"{sec}: " + (", ".join(added) or "yeni alan adı yok"))
        self.app._domains_mtime = None
        self.close()
        messagebox.showinfo(WINDOW_TITLE, f"{len(added)} alan adı eklendi ({sec}).\n\n"
                            "Uygulamayı bir kez kapatıp açman yeterli.", parent=self.app.root)

    def close(self):
        if self.learner:
            self.learner.stop()
            self.learner = None
        self.w.grab_release()
        self.w.destroy()


def main(args) -> int:
    g.hide_child_consoles()
    if not dpi.single_instance():
        if args.tepsi or _signal_show_event():
            return 3
        if not g.focus_existing_window(WINDOW_TITLE):
            import tkinter.messagebox as mb
            r = tk.Tk()
            r.withdraw()
            mb.showinfo(WINDOW_TITLE, "Kendi DPI zaten açık (başka bir pencerede ya da gizli).")
            r.destroy()
        return 3
    App(args).run()
    return 0
