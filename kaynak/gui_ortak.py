"""
gui_ortak.py - KendiDPI ve Ayarlayıcı arayüzlerinin ortak parçaları:
renkler / tema, logo, kart bileşeni, konsolsuz (pencereli) exe yardımcıları.
"""

from __future__ import annotations

import ctypes
import os
import queue
import subprocess
import sys

FROZEN = getattr(sys, "frozen", False)
_SRC = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(getattr(sys, "_MEIPASS", _SRC), "logo")

# Renkler
BG = "#F4F6FA"
CARD = "#FFFFFF"
BORDER = "#E3E7EE"
TEXT = "#1F2937"
MUTED = "#6B7280"
ACCENT = "#2F6FED"
ACCENT_DARK = "#2152C4"
GREEN = "#0CA678"
RED = "#E03131"
ORANGE = "#E8590C"
FONT = "Segoe UI"
SCALE = 1.0          # ekran ölçekleme (%150 -> 1.5), setup_root ayarlar


def px(n: float) -> int:
    """96 DPI'ye göre verilen piksel değerini ekran ölçeğine çevirir."""
    return int(round(n * SCALE))


# --------------------------------------------------------------------------
# Konsolsuz exe yardımcıları
# --------------------------------------------------------------------------

def has_console() -> bool:
    if os.name != "nt":
        return sys.stdout is not None
    return bool(ctypes.windll.kernel32.GetConsoleWindow())


def ensure_console():
    """Pencereli (konsolsuz) exe komut satırı modunda çalışıyorsa bir konsol açar
    ve print / input'u ona bağlar."""
    # Pencereli exe'de sys.stdout None olur; konsoldan / yönlendirmeyle çalışıyorsa dokunma.
    if os.name != "nt" or sys.stdout is not None:
        return
    k32 = ctypes.windll.kernel32
    if not k32.AttachConsole(-1):          # cmd'den çalıştırıldıysa onun penceresi
        k32.AllocConsole()
    try:
        k32.SetConsoleOutputCP(65001)
        k32.SetConsoleCP(65001)
    except Exception:
        pass
    sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
    sys.stderr = sys.stdout
    sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")


def hide_child_consoles():
    """Arayüz modunda netsh / powershell gibi alt komutlar siyah pencere açmasın."""
    if os.name != "nt":
        return
    orig = subprocess.Popen.__init__
    if getattr(orig, "_kendi", False):
        return

    def init(self, *a, **kw):
        kw["creationflags"] = kw.get("creationflags", 0) | 0x08000000   # CREATE_NO_WINDOW
        orig(self, *a, **kw)
    init._kendi = True
    subprocess.Popen.__init__ = init


def dpi_aware():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def focus_existing_window(title: str) -> bool:
    try:
        u32 = ctypes.windll.user32
        hwnd = u32.FindWindowW(None, title)
        if hwnd:
            u32.ShowWindow(hwnd, 9)          # SW_RESTORE
            u32.SetForegroundWindow(hwnd)
            return True
    except Exception:
        pass
    return False


def set_app_id(app_id: str):
    """Görev çubuğunda python simgesi yerine bizim logomuz görünsün."""
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


class QueueWriter:
    """print çıktısını arayüze taşımak için sys.stdout yerine geçer."""

    def __init__(self, q: "queue.Queue"):
        self.q = q

    def write(self, s):
        if s:
            self.q.put(s)
        return len(s)

    def flush(self):
        pass

    def isatty(self):
        return False


# --------------------------------------------------------------------------
# Tema ve bileşenler (tkinter sadece burada, ihtiyaç olunca yüklenir)
# --------------------------------------------------------------------------

def setup_root(title: str, icon: str, size=(900, 640), minsize=(780, 560)):
    import tkinter as tk
    from tkinter import ttk

    dpi_aware()
    set_app_id(f"KendiDPI.{icon}")
    global SCALE
    root = tk.Tk()
    SCALE = max(1.0, root.winfo_fpixels("1i") / 96.0)
    root.title(title)
    root.configure(bg=BG)
    root.geometry(f"{px(size[0])}x{px(size[1])}")
    root.minsize(px(minsize[0]), px(minsize[1]))
    try:
        root.iconbitmap(default=os.path.join(ASSETS, icon + ".ico"))
    except Exception:
        pass

    st = ttk.Style(root)
    st.theme_use("clam")
    st.configure(".", background=BG, foreground=TEXT, font=(FONT, 10),
                 bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER,
                 troughcolor=BG, focuscolor=ACCENT)
    st.configure("TFrame", background=BG)
    st.configure("Card.TFrame", background=CARD)
    st.configure("TLabel", background=BG, foreground=TEXT)
    st.configure("Card.TLabel", background=CARD)
    st.configure("Muted.TLabel", background=BG, foreground=MUTED, font=(FONT, 9))
    st.configure("CardMuted.TLabel", background=CARD, foreground=MUTED, font=(FONT, 9))
    st.configure("Title.TLabel", background=CARD, font=(FONT, 16, "bold"))
    st.configure("Sub.TLabel", background=CARD, foreground=MUTED, font=(FONT, 10))
    st.configure("H2.TLabel", background=BG, font=(FONT, 11, "bold"))
    st.configure("CardH.TLabel", background=CARD, foreground=MUTED, font=(FONT, 9, "bold"))
    st.configure("Big.TLabel", background=CARD, font=(FONT, 15, "bold"))

    st.configure("TButton", padding=(px(14), px(6)), background=CARD, relief="solid",
                 borderwidth=1, bordercolor="#D5DBE5", font=(FONT, 10))
    st.map("TButton", background=[("active", "#EDF2FF"), ("disabled", BG)],
           foreground=[("disabled", "#A0A7B4")])
    st.configure("Accent.TButton", background=ACCENT, foreground="white", bordercolor=ACCENT,
                 font=(FONT, 10, "bold"))
    st.map("Accent.TButton", background=[("active", ACCENT_DARK), ("disabled", "#9DB7F2")],
           foreground=[("disabled", "white")])
    st.configure("Big.Accent.TButton", padding=(px(26), px(9)), font=(FONT, 11, "bold"))
    st.configure("Stop.TButton", background="#FFF0F0", foreground=RED, bordercolor="#FFC9C9",
                 padding=(px(26), px(9)), font=(FONT, 11, "bold"))
    st.map("Stop.TButton", background=[("active", "#FFE3E3"), ("disabled", BG)])
    st.configure("Danger.TButton", foreground=RED)

    st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(16, 8, 16, 0))
    st.configure("TNotebook.Tab", padding=(px(18), px(8)), background=BG, foreground=MUTED,
                 font=(FONT, 10, "bold"), borderwidth=0)
    st.map("TNotebook.Tab", background=[("selected", BG), ("active", "#E9EDF5")],
           foreground=[("selected", ACCENT)], expand=[("selected", (0, 0, 0, 0))],
           padding=[("selected", (px(18), px(8)))])

    st.configure("Treeview", background=CARD, fieldbackground=CARD, rowheight=px(30),
                 bordercolor=BORDER, font=(FONT, 10))
    st.configure("Treeview.Heading", background=BG, foreground=MUTED, relief="flat",
                 font=(FONT, 9, "bold"))
    st.map("Treeview", background=[("selected", "#DBE4FF")], foreground=[("selected", TEXT)])
    st.configure("TEntry", padding=7, fieldbackground=CARD)
    st.configure("TCheckbutton", background=CARD, font=(FONT, 10))
    st.map("TCheckbutton", background=[("active", CARD)])
    st.configure("Vertical.TScrollbar", background=BG, arrowcolor=MUTED, bordercolor=BG)
    return root


def load_logo(root, icon: str, size: int):
    import tkinter as tk
    path = os.path.join(ASSETS, icon + ".png")
    try:
        img = tk.PhotoImage(master=root, file=path)
        f = max(1, round(img.width() / size))
        return img.subsample(f, f) if f > 1 else img
    except Exception:
        return None


def header(root, icon: str, title: str, subtitle: str):
    """Logolu üst şerit. Sağ tarafa bileşen eklemek için (frame, right_frame) döner."""
    import tkinter as tk
    from tkinter import ttk

    bar = ttk.Frame(root, style="Card.TFrame", padding=(20, 14))
    bar.pack(fill="x")
    logo = load_logo(root, icon, 64)
    if logo:
        lbl = ttk.Label(bar, image=logo, style="Card.TLabel")
        lbl.image = logo
        lbl.pack(side="left", padx=(0, 14))
    txt = ttk.Frame(bar, style="Card.TFrame")
    txt.pack(side="left")
    ttk.Label(txt, text=title, style="Title.TLabel").pack(anchor="w")
    ttk.Label(txt, text=subtitle, style="Sub.TLabel").pack(anchor="w")
    right = ttk.Frame(bar, style="Card.TFrame")
    right.pack(side="right")
    tk.Frame(root, height=1, bg=BORDER).pack(fill="x")
    return bar, right


class Card:
    """Başlık + büyük değer + açıklama satırı olan bilgi kartı."""

    def __init__(self, parent, heading: str):
        import tkinter as tk
        from tkinter import ttk
        self.outer = tk.Frame(parent, bg=BORDER)
        inner = ttk.Frame(self.outer, style="Card.TFrame", padding=(16, 12))
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        self.dot = tk.Label(inner, text="●", bg=CARD, fg=MUTED, font=(FONT, 10))
        self.dot.grid(row=0, column=0, sticky="w")
        ttk.Label(inner, text=heading.upper(), style="CardH.TLabel").grid(
            row=0, column=1, sticky="w", padx=(4, 0))
        self.value = ttk.Label(inner, text="…", style="Big.TLabel")
        self.value.grid(row=1, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self.detail = ttk.Label(inner, text="", style="CardMuted.TLabel", wraplength=px(250),
                                justify="left")
        self.detail.grid(row=2, column=0, columnspan=2, sticky="w")
        inner.columnconfigure(1, weight=1)

    def set(self, value: str, detail: str = "", state: str = "muted"):
        color = {"ok": GREEN, "bad": RED, "warn": ORANGE, "muted": MUTED, "info": ACCENT}[state]
        self.dot.configure(fg=color)
        self.value.configure(text=value)
        self.detail.configure(text=detail)


def log_text(parent, height=10):
    """Renkli satır etiketleri olan salt okunur metin alanı + kaydırma çubuğu."""
    import tkinter as tk
    from tkinter import ttk
    wrap = tk.Frame(parent, bg=BORDER)
    t = tk.Text(wrap, height=height, bg=CARD, fg=TEXT, relief="flat", wrap="word",
                font=("Cascadia Mono", 9) if _font_exists("Cascadia Mono") else ("Consolas", 9),
                padx=10, pady=8, state="disabled", borderwidth=0, highlightthickness=0)
    sb = ttk.Scrollbar(wrap, orient="vertical", command=t.yview)
    t.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y", padx=(0, 1), pady=1)
    t.pack(side="left", fill="both", expand=True, padx=(1, 0), pady=1)
    t.tag_configure("ok", foreground=GREEN)
    t.tag_configure("bad", foreground=RED)
    t.tag_configure("warn", foreground=ORANGE)
    t.tag_configure("muted", foreground=MUTED)
    t.tag_configure("head", font=(FONT, 10, "bold"))
    return wrap, t


def _font_exists(name):
    try:
        import tkinter.font as tkf
        return name in tkf.families()
    except Exception:
        return False


def append_log(t, text: str, max_lines=3000):
    """Metni satır satır uygun renkle ekler."""
    t.configure(state="normal")
    for line in text.splitlines(keepends=True):
        low = line.lower()
        tag = ("bad" if ("[hata]" in low or " error " in low or "başarısız" in low) else
               "warn" if ("[uyarı]" in low or " warning " in low) else
               "ok" if "[ ok ]" in low else
               "muted" if "[bilgi]" in low else None)
        if line.startswith("===") or (line.strip() and set(line.strip()) == {"-"}):
            tag = "head"
        t.insert("end", line, tag or ())
    lines = int(t.index("end-1c").split(".")[0])
    if lines > max_lines:
        t.delete("1.0", f"{lines - max_lines}.0")
    t.see("end")
    t.configure(state="disabled")


class Chip:
    """Tıklanınca açılıp kapanan etiket (hazır uygulamalar için)."""

    def __init__(self, parent, text, command):
        import tkinter as tk
        self.text = text
        self.on = False
        self.command = command
        self.w = tk.Label(parent, text=text, font=(FONT, 10, "bold"), cursor="hand2",
                          padx=px(14), pady=px(6), bd=0, highlightthickness=1)
        self.w.bind("<Button-1>", lambda e: self.command())
        self.w.bind("<Enter>", lambda e: self._paint(hover=True))
        self.w.bind("<Leave>", lambda e: self._paint())
        self._paint()

    def set(self, on: bool, label: str = None):
        self.on = on
        if label is not None:
            self.text = label
        self._paint()

    def _paint(self, hover=False):
        if self.on:
            bg, fg, br = ("#D0EBFF" if hover else "#E7F5FF"), ACCENT_DARK, "#A5D8FF"
            txt = "✓  " + self.text
        else:
            bg, fg, br = ("#EEF1F6" if hover else "#F8F9FB"), MUTED, BORDER
            txt = "+  " + self.text
        self.w.configure(text=txt, bg=bg, fg=fg, highlightbackground=br, highlightcolor=br)
