"""Generate Mantra-X brand assets with Pillow from the Gemini logo originals.

Originals (docs/brand/mantra-icon-dark.png, mantra-icon-light.png,
mantra-wordmark.png) contain the shield-X emblem plus text and a small
Gemini sparkle in the corner. This script:
  - crops the emblem tile from the dark icon (excludes text + sparkle)
  - emits icon.png / icon.ico (docs/brand + desktop/tauri/icons sizes)
  - emits Inno wizard BMPs at exact sizes (164x314 banner, 55x58 small)
    using the wordmark for the banner
Run: .venv\\Scripts\\python.exe docs\\brand\\build_brand_assets.py
"""
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "brand"
ICONS = ROOT / "desktop" / "tauri" / "icons"
DARK_BG = (13, 22, 38)


def crop_emblem() -> Image.Image:
    src = Image.open(OUT / "mantra-icon-dark.png").convert("RGB")
    w, h = src.size
    # Emblem tile sits centered; crop a square around it (text below and the
    # sparkle at bottom-right fall outside this box).
    box = (int(w * 0.29), int(h * 0.29), int(w * 0.71), int(h * 0.71))
    emblem = src.crop(box)
    return emblem.resize((1024, 1024), Image.LANCZOS)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    ICONS.mkdir(parents=True, exist_ok=True)
    master = crop_emblem()
    master.save(OUT / "icon.png")
    sizes = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    master.save(OUT / "icon.ico", sizes=sizes)
    master.save(ICONS / "icon.ico", sizes=sizes)
    for name, size in [("32x32.png", 32), ("128x128.png", 128), ("128x128@2x.png", 256), ("icon.png", 512)]:
        master.resize((size, size), Image.LANCZOS).save(ICONS / name)

    # Wizard banner: wordmark center-band cropped into 164x314.
    wm = Image.open(OUT / "mantra-wordmark.png").convert("RGB")
    w, h = wm.size
    band = wm.crop((int(w * 0.16), int(h * 0.28), int(w * 0.84), int(h * 0.72)))
    banner = Image.new("RGB", (164, 314), DARK_BG)
    band.thumbnail((150, 150), Image.LANCZOS)
    banner.paste(band, ((164 - band.width) // 2, (314 - band.height) // 2))
    banner.save(OUT / "installer-banner.bmp")

    small = master.resize((55, 58), Image.LANCZOS).convert("RGB")
    small.save(OUT / "installer-small.bmp")
    print(f"brand assets rebuilt from Gemini originals in {OUT}")


if __name__ == "__main__":
    main()
