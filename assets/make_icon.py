# Original icon: a mint network hub with four connected devices on a dark teal tile.
import math, sys
from PIL import Image, ImageDraw
S = 1024 * 4  # supersample
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
pad, r = int(S * 0.06), int(S * 0.2)
# vertical gradient tile (BG -> SURFACE from style.rs)
top, bot = (34, 58, 64), (13, 25, 30)
grad = Image.new("RGBA", (S, S))
gd = ImageDraw.Draw(grad)
for y in range(S):
    t = y / S
    gd.line([(0, y), (S, y)], fill=tuple(int(top[i] + (bot[i] - top[i]) * t) for i in range(3)) + (255,))
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle([pad, pad, S - pad, S - pad], r, fill=255)
img.paste(grad, (0, 0), mask)
d.rounded_rectangle([pad, pad, S - pad, S - pad], r, outline=(46, 74, 80, 255), width=int(S * 0.012))
mint, dim = (113, 221, 193, 255), (60, 140, 125, 255)
c = S / 2
ring = S * 0.27
w = int(S * 0.035)
pts = [(c + ring * math.cos(a), c + ring * math.sin(a)) for a in [math.radians(x) for x in (-135, -45, 45, 135)]]
for p in pts:
    d.line([(c, c), p], fill=dim, width=w)
# outer ring segment linking devices
d.ellipse([c - ring, c - ring, c + ring, c + ring], outline=(46, 90, 90, 255), width=int(w * 0.6))
for x, y in pts:
    s = S * 0.075
    d.rounded_rectangle([x - s, y - s, x + s, y + s], int(s * 0.35), fill=(24, 43, 48, 255), outline=mint, width=w)
hub = S * 0.13
d.ellipse([c - hub, c - hub, c + hub, c + hub], fill=mint)
inner = hub * 0.42
d.ellipse([c - inner, c - inner, c + inner, c + inner], fill=(13, 25, 30, 255))
out = sys.argv[1]
big = img.resize((1024, 1024), Image.LANCZOS)
big.save(out + "/icon.png")
big.save(out + "/icon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
