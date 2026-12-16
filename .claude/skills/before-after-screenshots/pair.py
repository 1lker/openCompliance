"""Put before-<page>-<w>.png and after-<page>-<w>.png side by side as pair-<page>-<w>.png.

Usage: python3 pair.py <shots dir> <out dir>
Each side is scaled to 900 px wide (450 px for widths under 600), before on the left, after on the right,
with a 4 px grey gap. Needs Pillow (pip install pillow).
"""
import pathlib
import re
import sys

from PIL import Image

shots, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
for before in sorted(shots.glob("before-*.png")):
    after = before.with_name("after-" + before.name[len("before-"):])
    if not after.exists():
        print("no after for", before.name)
        continue
    width = int(re.search(r"-(\d+)\.png$", before.name).group(1))
    side = 450 if width < 600 else 900
    sides = []
    for path in (before, after):
        image = Image.open(path).convert("RGB")
        sides.append(image.resize((side, round(image.height * side / image.width))))
    height = min(image.height for image in sides)
    pair = Image.new("RGB", (side * 2 + 4, height), (200, 200, 200))
    pair.paste(sides[0].crop((0, 0, side, height)), (0, 0))
    pair.paste(sides[1].crop((0, 0, side, height)), (side + 4, 0))
    target = out / ("pair-" + before.name[len("before-"):])
    pair.save(target, optimize=True)
    print(target, pair.size)
