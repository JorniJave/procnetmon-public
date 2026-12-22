"""Create electron/build/icon.ico from assets/procnetmon-icon.jpg if missing."""
from __future__ import annotations

from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
JPG = ROOT / "assets" / "procnetmon-icon.jpg"
OUT = ROOT / "electron" / "build"
OUT.mkdir(parents=True, exist_ok=True)

img = Image.open(JPG).convert("RGBA")
w, h = img.size
s = min(w, h)
img = img.crop(((w - s) // 2, (h - s) // 2, (w + s) // 2, (h + s) // 2))
img.resize((512, 512), Image.Resampling.LANCZOS).save(OUT / "icon.png")
sizes = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
icons = [img.resize(sz, Image.Resampling.LANCZOS) for sz in sizes]
icons[-1].save(OUT / "icon.ico", format="ICO", sizes=sizes)
(OUT.parent / "renderer").mkdir(exist_ok=True)
img.resize((128, 128), Image.Resampling.LANCZOS).save(OUT.parent / "renderer" / "icon.png")
print("icon ok")
