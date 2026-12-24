"""Convert the README screenshots in docs/images into WebP files for the website.

The home screen keeps its full width; the "detail" crops leave out the sidebar so the
part a guide talks about stays readable at half the page width.
Run from the repository root: python3 website/scripts/images.py
"""
from pathlib import Path

from PIL import Image

SOURCE = Path("docs/images")
TARGET = Path("website/assets/images")
FULL_WIDTHS = (1440, 2880)
# The part of the home screen the page shows, in CSS pixels. It ends between two rows of every column and above the
# setup checklist's connector count, which counts People joins and so differs from the number the page gives.
HOME_HEIGHT = 766
# name: (left, top, right, bottom) in CSS pixels of the 1440x900 screenshot
CROPS = {
    "controls": (258, 58, 1434, 721),
    "frameworks": (258, 58, 1434, 790),
}
# Every crop is saved 940 CSS pixels wide (and at twice that), whatever width its box has.
DETAIL_WIDTH = 940

TARGET.mkdir(parents=True, exist_ok=True)


def save(image, name):
    out = TARGET / f"{name}.webp"
    image.save(out, "WEBP", quality=82, method=6)
    print(out, image.size, out.stat().st_size)


# The home screen in both appearances, for the landing page.
for name in ("home", "home-dark"):
    image = Image.open(SOURCE / f"{name}.png").convert("RGB")
    image = image.crop((0, 0, image.width, round(HOME_HEIGHT * image.width / 1440)))
    for width in FULL_WIDTHS:
        height = round(image.height * width / image.width)
        save(image if image.width == width else image.resize((width, height), Image.LANCZOS), f"{name}-{width}")

# The same screen on a phone: the first panel of the README's phone strip, which
# scripts/capture-readme-images.mjs lays out with this gap and size.
PHONE_GAP, PHONE_WIDTH, PHONE_HEIGHT = 30, 360, 780
for source, name in (("phone-light", "phone-home"), ("phone-dark", "phone-home-dark")):
    strip = Image.open(SOURCE / f"{source}.png").convert("RGB")
    scale = strip.height / (PHONE_HEIGHT + 2 * PHONE_GAP)
    left = round(PHONE_GAP * scale)
    panel = strip.crop((left, left, left + round(PHONE_WIDTH * scale), left + round(PHONE_HEIGHT * scale)))
    save(panel, f"{name}-{PHONE_WIDTH * 2}")

# Crops for the guides.
for name, css_box in CROPS.items():
    image = Image.open(SOURCE / f"{name}.png").convert("RGB")
    scale = image.width / 1440
    crop = image.crop(tuple(round(v * scale) for v in css_box))
    for width in (DETAIL_WIDTH * 2, DETAIL_WIDTH):
        height = round(crop.height * width / crop.width)
        save(crop if crop.width == width else crop.resize((width, height), Image.LANCZOS), f"{name}-detail-{width}")

# /favicon.ico, which some crawlers and older browsers ask for without reading the page.
ICON = Path("website/public/icon-512.png")
FAVICON_SIZES = [(16, 16), (32, 32), (48, 48)]
Image.open(ICON).save(ICON.with_name("favicon.ico"), sizes=FAVICON_SIZES)
