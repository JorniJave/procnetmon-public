"""Make app icon corners transparent (rounded rect mask)."""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1] / "electron"


def fix_icon(src: Path, dst: Path, radius_ratio: float = 0.22) -> Image.Image:
    im = Image.open(src).convert("RGBA")
    w, h = im.size
    r = max(1, int(min(w, h) * radius_ratio))
    scale = 4
    big = Image.new("L", (w * scale, h * scale), 0)
    ImageDraw.Draw(big).rounded_rectangle(
        (0, 0, w * scale - 1, h * scale - 1),
        radius=r * scale,
        fill=255,
    )
    mask = big.resize((w, h), Image.Resampling.LANCZOS)
    out = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    out.paste(im, (0, 0), mask)
    # Clear any residual near-white outside the soft edge
    px = out.load()
    for y in range(h):
        for x in range(w):
            rr, gg, bb, aa = px[x, y]
            m = mask.getpixel((x, y))
            if m < 12 or (m < 48 and rr > 235 and gg > 235 and bb > 235):
                px[x, y] = (0, 0, 0, 0)
    dst.parent.mkdir(parents=True, exist_ok=True)
    out.save(dst, "PNG")
    print(f"wrote {dst} {out.mode} {out.size}")
    return out


def main() -> None:
    src = ROOT / "renderer" / "icon.png"
    fixed = fix_icon(src, src)
    fix_icon(src, ROOT / "build" / "icon.png")
    sizes = [16, 24, 32, 48, 64, 128, 256]
    icons = [fixed.resize((s, s), Image.Resampling.LANCZOS) for s in sizes]
    ico_path = ROOT / "build" / "icon.ico"
    icons[0].save(
        ico_path,
        format="ICO",
        sizes=[(i.width, i.height) for i in icons],
        append_images=icons[1:],
    )
    print(f"wrote {ico_path}")


if __name__ == "__main__":
    main()
