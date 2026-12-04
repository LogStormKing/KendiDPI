"""
logo_yap.py - Kendi DPI ve Ayarlayıcı logolarını çizer (Pillow gerekir).
Çıktılar bu klasöre: kendidpi.ico/.png, ayarlayici.ico/.png
Çalıştır:  python logo\\logo_yap.py
"""

import math
import os

from PIL import Image, ImageDraw, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
S = 1024                     # çizim çözünürlüğü (sonra küçültülür -> yumuşak kenar)
TOP = (47, 111, 237)         # mavi
BOTTOM = (19, 184, 166)      # turkuaz
INK = (33, 82, 196)          # simge içi koyu mavi
WHITE = (255, 255, 255, 255)


def background():
    grad = Image.new("RGBA", (S, S))
    px = grad.load()
    for y in range(S):
        for x in range(S):
            t = min(1.0, max(0.0, (x * 0.35 + y * 0.65) / S))
            px[x, y] = tuple(int(TOP[i] + (BOTTOM[i] - TOP[i]) * t) for i in range(3)) + (255,)
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle((40, 40, S - 40, S - 40), radius=230, fill=255)
    out = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # hafif gölge
    sh = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(sh).rounded_rectangle((40, 60, S - 40, S - 22), radius=230, fill=(0, 0, 0, 70))
    out.alpha_composite(sh.filter(ImageFilter.GaussianBlur(18)))
    out.paste(grad, (0, 0), mask)
    return out


def shield_points(cx, top, w, h, n=90):
    """Üstü hafif kavisli, alt ucu sivri kalkan."""
    pts = []
    half = w / 2
    # üst kenar (hafif içe kavis)
    for i in range(n + 1):
        t = i / n
        x = cx - half + w * t
        y = top + 30 * (1 - math.sin(math.pi * t))
        pts.append((x, y))
    # sağ kenar -> uç
    for i in range(1, n + 1):
        t = i / n
        x = cx + half * (1 - t ** 2.2)
        y = top + 30 + (h - 30) * (t ** 0.9)
        pts.append((x, y))
    # uç -> sol kenar
    for i in range(1, n):
        t = 1 - i / n
        x = cx - half * (1 - t ** 2.2)
        y = top + 30 + (h - 30) * (t ** 0.9)
        pts.append((x, y))
    return pts


def kendidpi():
    img = background()
    d = ImageDraw.Draw(img)
    cx = S / 2
    d.polygon(shield_points(cx, 205, 520, 620), fill=WHITE)
    # hotspot / wifi simgesi
    cy = 640
    for r, wdt in ((255, 52), (172, 52), (92, 52)):
        d.arc((cx - r, cy - r, cx + r, cy + r), start=225, end=315, fill=INK, width=wdt)
    d.ellipse((cx - 34, cy - 34, cx + 34, cy + 34), fill=INK)
    return img


def gear(d, cx, cy, r_out, r_in, teeth, fill):
    pts = []
    steps = teeth * 4
    for i in range(steps):
        a = 2 * math.pi * i / steps
        rr = r_out if (i % 4) in (0, 1) else r_in
        a2 = a + (math.pi / steps) * (0.35 if (i % 4) in (1, 3) else -0.35)
        pts.append((cx + rr * math.cos(a2), cy + rr * math.sin(a2)))
    d.polygon(pts, fill=fill)


def ayarlayici():
    img = background()
    d = ImageDraw.Draw(img)
    cx = cy = S / 2
    gear(d, cx, cy, 330, 262, 8, WHITE)
    d.ellipse((cx - 262, cy - 262, cx + 262, cy + 262), fill=WHITE)
    # ortada küçük kalkan
    d.polygon(shield_points(cx, cy - 150, 230, 290), fill=INK)
    return img


def save(img, name):
    big = img.resize((256, 256), Image.LANCZOS)
    big.save(os.path.join(HERE, name + ".png"))
    img.resize((512, 512), Image.LANCZOS).save(os.path.join(HERE, name + "_512.png"))
    big.save(os.path.join(HERE, name + ".ico"),
             sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (40, 40), (48, 48), (64, 64),
                    (128, 128), (256, 256)])


if __name__ == "__main__":
    save(kendidpi(), "kendidpi")
    save(ayarlayici(), "ayarlayici")
    print("Logolar oluşturuldu:", HERE)
