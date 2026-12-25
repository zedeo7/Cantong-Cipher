#!/usr/bin/env python3
"""Generate CTZIP's original multi-size Windows icon (no third-party artwork).

Requires Pillow. Run from argoseal/cmd/ctzip:
    python assets/generate_icon.py
"""

from pathlib import Path

from PIL import Image, ImageDraw


SIZES = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
TEAL = (14, 116, 144, 255)   # #0e7490, the UI accent color
WHITE = (255, 255, 255, 255)
SCALE = 4
S = 256 * SCALE


def px(value):
    return int(round(value * SCALE))


def draw_icon():
    image = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    # Rounded deep-teal tile. The transparent corners keep a clean edge in
    # Explorer's small icon sizes and on both light and dark backgrounds.
    draw.rounded_rectangle((px(6), px(6), px(250), px(250)), radius=px(52), fill=TEAL)

    # Open "C" drawn geometrically (no font/asset dependency). The opening
    # faces right and the three shrinking bars inside suggest compression.
    draw.arc((px(52), px(52), px(204), px(204)), start=42, end=318, fill=WHITE, width=px(28))
    for y, half in ((101, 43), (128, 34), (155, 25)):
        draw.rounded_rectangle(
            (px(128 - half), px(y - 6), px(128 + half), px(y + 6)),
            radius=px(6),
            fill=WHITE,
        )
    return image


def main():
    out = Path(__file__).resolve().parent / "ctzip.ico"
    master = draw_icon().resize((256, 256), Image.Resampling.LANCZOS)
    master.save(out, format="ICO", sizes=SIZES)

    check = Image.open(out)
    present = sorted(check.ico.sizes())
    if present != sorted(SIZES):
        raise SystemExit(f"unexpected ICO sizes: {present}")
    print(f"wrote {out} ({out.stat().st_size} bytes), sizes={present}")


if __name__ == "__main__":
    main()
