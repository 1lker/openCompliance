"""Convert the README screenshots in docs/images into WebP files for the website.

Full screenshots keep their 16:10 frame; the "detail" crops leave out the sidebar so the
part a section talks about stays readable at half the page width.
Run from the repository root: python3 website/scripts/images.py
"""
from pathlib import Path

from PIL import Image

SOURCE = Path("docs/images")
TARGET = Path("website/assets/images")
FULL_WIDTHS = (1440, 2880)
# name: (left, top, right, bottom) in CSS pixels of the 1440x900 screenshot
CROPS = {
    "home": (380, 15, 1320, 620),
    "evidence": (380, 130, 1320, 730),
    "controls": (380, 15, 1320, 545),
    "frameworks": (380, 15, 1320, 600),
}

TARGET.mkdir(parents=True, exist_ok=True)


def save(image, name):
    out = TARGET / f"{name}.webp"
    image.save(out, "WEBP", quality=82, method=6)
    print(out, image.size, out.stat().st_size)


# Only the screenshots the website shows; docs/images holds other README art too.
SCREENS = ("home", "evidence", "controls", "frameworks")

for png in (SOURCE / f"{name}.png" for name in SCREENS):
    image = Image.open(png).convert("RGB")
    scale = image.width / 1440
    for width in FULL_WIDTHS:
        height = round(image.height * width / image.width)
        resized = image if image.width == width else image.resize((width, height), Image.LANCZOS)
        save(resized, f"{png.stem}-{width}")
    if png.stem in CROPS:
        box = tuple(round(v * scale) for v in CROPS[png.stem])
        crop = image.crop(box)
        save(crop, f"{png.stem}-detail-{crop.width}")
        half = crop.resize((crop.width // 2, crop.height // 2), Image.LANCZOS)
        save(half, f"{png.stem}-detail-{half.width}")
