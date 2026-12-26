"""Draws the AgentTrace icon: assets/icon.png (512) and assets/icon.ico (16 to 256), plus a preview sheet.

The geometry is the same as assets/icon.svg. Each size is drawn 8 times larger and then reduced, so the edges are
smooth. 16 and 24 pixels get a simpler drawing (shield, lens, handle and one dot), because thin lines vanish there.
Needs Pillow, which is not part of the project environment (see docs\\DEPENDENCIES.md): run it in a separate
environment. The drawn files are kept in assets\\, and the build uses them.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image, ImageDraw

ASSETS = Path(__file__).resolve().parents[1] / "assets"
SIZES = [16, 24, 32, 48, 64, 128, 256]
NAVY, PANEL, CYAN, LIGHT = (15, 27, 51, 255), (22, 38, 74, 255), (34, 211, 238, 255), (103, 232, 249, 255)
SCALE = 8


def bezier(p0, p1, p2, p3, steps=40):
    """Points of a cubic Bezier curve."""
    return [
        tuple((1 - t) ** 3 * a + 3 * (1 - t) ** 2 * t * b + 3 * (1 - t) * t**2 * c + t**3 * d for a, b, c, d in zip(p0, p1, p2, p3, strict=True))
        for t in (i / steps for i in range(steps + 1))
    ]


def shield(inset: float) -> list[tuple[float, float]]:
    """The outline of the shield in 512 units, moved inwards by "inset"."""
    top, side, bottom = 36 + inset, 76 + inset, 476 - inset * 1.4
    right = 512 - side
    return [
        (256, top),
        (right, 100 + inset * 0.4),
        (right, 232),
        *bezier((right, 232), (right, 350 - inset * 0.3), (360 - inset * 0.3, 432 - inset), (256, bottom)),
        *bezier((256, bottom), (152 + inset * 0.3, 432 - inset), (side, 350 - inset * 0.3), (side, 232))[1:],
        (side, 100 + inset * 0.4),
    ]


def draw(size: int) -> Image.Image:
    """Draw the icon at one size."""
    big = size * SCALE
    k = big / 512
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    pen = ImageDraw.Draw(image)

    zoom = 1.14 if size <= 32 else 1.0  # small icons use more of their square

    def at(x, y):
        return (256 + (x - 256) * zoom) * k, (262 + (y - 262) * zoom) * k

    def xy(points):
        return [at(x, y) for x, y in points]

    def circle(cx, cy, r, **style):
        x, y = at(cx, cy)
        pen.ellipse([x - r * k * zoom, y - r * k * zoom, x + r * k * zoom, y + r * k * zoom], **style)

    simple = size <= 24
    outline = 34 if simple else 20
    pen.polygon(xy(shield(0)), fill=CYAN)
    pen.polygon(xy(shield(outline)), fill=NAVY)
    if not simple:
        pen.polygon(xy(shield(34)), fill=PANEL)
    handle = 64 if simple else 40
    pen.line(xy([(304, 300), (376, 372)]), fill=CYAN, width=round(handle * k * zoom))
    circle(376, 372, handle / 2, fill=CYAN)
    circle(304, 300, handle / 2, fill=CYAN)
    ring = 44 if simple else 28
    radius = 104 if simple else 96
    circle(236, 232, radius + ring / 2, fill=CYAN)
    circle(236, 232, radius - ring / 2, fill=NAVY)
    if simple:
        circle(236, 232, 34, fill=LIGHT)
    else:
        for end in ((236, 178), (190, 260), (282, 260)):
            pen.line(xy([(236, 232), end]), fill=LIGHT, width=round(10 * k * zoom))
        for cx, cy in ((236, 176), (188, 262), (284, 262)):
            circle(cx, cy, 12, fill=LIGHT)
        circle(236, 232, 24, fill=CYAN)
    return image.resize((size, size), Image.Resampling.LANCZOS)


def preview(images: dict[int, Image.Image]) -> Image.Image:
    """16, 32 and 256 at their real size on a dark and a light stripe, and 16 and 32 enlarged so each pixel shows."""
    sheet = Image.new("RGBA", (760, 600), (255, 255, 255, 255))
    pen = ImageDraw.Draw(sheet)
    pen.rectangle([0, 0, 760, 300], fill=(32, 33, 36, 255))
    x = 20
    for size in (16, 32, 256):
        for top in (20, 320):
            sheet.alpha_composite(images[size], (x, top))
        x += size + 30
    for size, left in ((16, 420), (32, 590)):
        big = images[size].resize((size * 8 if size == 16 else size * 5,) * 2, Image.Resampling.NEAREST)
        sheet.alpha_composite(big, (left, 20))
        sheet.alpha_composite(big, (left, 320))
    return sheet


def main() -> int:
    ASSETS.mkdir(exist_ok=True)
    images = {size: draw(size) for size in [*SIZES, 512]}
    images[512].save(ASSETS / "icon.png")
    largest = images[256]
    largest.save(ASSETS / "icon.ico", format="ICO", sizes=[(s, s) for s in SIZES], append_images=[images[s] for s in SIZES if s != 256])
    preview(images).save(ASSETS / "icon_preview.png")
    with Image.open(ASSETS / "icon.ico") as ico:
        print("icon.ico sizes:", sorted(ico.info.get("sizes", [])))
    print("written:", *(ASSETS / n for n in ("icon.png", "icon.ico", "icon_preview.png")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
