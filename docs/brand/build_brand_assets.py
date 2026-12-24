"""Generate Mantra-X brand assets with Pillow.

Draws a shield with an "X" on a dark rounded square, then emits:
  docs/brand/icon.png, icon.ico, installer-banner.bmp (164x314),
  installer-small.bmp (55x58), and copies sizes into desktop/tauri/icons/.
Run with the project venv: .venv\\Scripts\\python.exe docs\\brand\\build_brand_assets.py
"""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "brand"
TEAL = (45, 212, 191)
DARK = (15, 23, 42)
SIZE = 1024


def draw(size: int) -> Image.Image:
    s = size
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, s - 1, s - 1], radius=s // 6, fill=DARK + (255,))
    # shield outline
    pad = s // 8
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=s // 10, outline=TEAL + (255,), width=max(4, s // 64))
    # bold X
    t = max(6, s // 14)
    m = s * 0.30
    d.line([m, m, s - m, s - m], fill=TEAL + (255,), width=t)
    d.line([s - m, m, m, s - m], fill=TEAL + (255,), width=t)
    try:
        font = ImageFont.load_default(size=s // 5)
    except TypeError:
        font = ImageFont.load_default()
    d.text((s // 2, s * 0.77), "MX", fill=(226, 232, 240, 255), font=font, anchor="mm")
    return img


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    icons = ROOT / "desktop" / "tauri" / "icons"
    icons.mkdir(parents=True, exist_ok=True)
    master = draw(SIZE)
    master.save(OUT / "icon.png")
    master.save(OUT / "icon.ico", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    master.save(icons / "icon.ico", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    for name, size in [("32x32.png", 32), ("128x128.png", 128), ("128x128@2x.png", 256), ("icon.png", 512)]:
        master.resize((size, size), Image.LANCZOS).save(icons / name)
    banner = Image.new("RGB", (164, 314), DARK)
    banner.paste(master.resize((140, 140), Image.LANCZOS), (12, 24), master.resize((140, 140), Image.LANCZOS))
    banner.save(OUT / "installer-banner.bmp")
    small = master.resize((55, 58), Image.LANCZOS).convert("RGB")
    small.save(OUT / "installer-small.bmp")
    print(f"brand assets written to {OUT} and {icons}")


if __name__ == "__main__":
    main()
