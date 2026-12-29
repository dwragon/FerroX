"""Regenerate assets/icon.png (requires Pillow). Run from the repository root."""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter


SIZE = 1024
OUTPUT = Path(__file__).resolve().parent.parent / "assets" / "icon.png"


def vertical_gradient(top, bottom):
    image = Image.new("RGBA", (SIZE, SIZE))
    pixels = image.load()
    for y in range(SIZE):
        t = y / (SIZE - 1)
        color = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3)) + (255,)
        for x in range(SIZE):
            pixels[x, y] = color
    return image


def rounded_mask(inset, radius):
    mask = Image.new("L", (SIZE, SIZE), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (inset, inset, SIZE - inset - 1, SIZE - inset - 1), radius=radius, fill=255
    )
    return mask


def main():
    canvas = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))

    # Soft violet glow behind the tile.
    glow = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse((120, 60, 904, 820), fill=(189, 147, 249, 65))
    glow = glow.filter(ImageFilter.GaussianBlur(120))
    canvas.alpha_composite(glow)

    tile = vertical_gradient((48, 38, 76), (22, 23, 33))
    canvas.paste(tile, (0, 0), rounded_mask(36, 220))

    draw = ImageDraw.Draw(canvas)
    draw.rounded_rectangle((36, 36, SIZE - 37, SIZE - 37), radius=220, outline=(98, 114, 164, 210), width=10)

    # Tiny circuit-like dots, deliberately subtle and original.
    for x in range(150, 880, 96):
        for y in (122, 902):
            draw.ellipse((x - 5, y - 5, x + 5, y + 5), fill=(189, 147, 249, 95))

    # Terminal prompt: a violet chevron and a cyan underscore.
    purple = (189, 147, 249)
    cyan = (139, 233, 253)
    draw.line([(292, 300), (492, 500), (292, 700)], fill=purple, width=92, joint="curve")
    draw.ellipse((262, 270, 322, 330), fill=purple)
    draw.ellipse((462, 470, 522, 530), fill=purple)
    draw.ellipse((262, 670, 322, 730), fill=purple)
    draw.rounded_rectangle((548, 644, 784, 720), radius=38, fill=cyan)
    draw.ellipse((590, 650, 724, 714), fill=cyan)

    # A small prompt block in the top-right suggests a terminal cursor.
    draw.rounded_rectangle((702, 220, 774, 316), radius=22, fill=(248, 248, 242, 230))

    icon = canvas.resize((512, 512), Image.LANCZOS)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    icon.save(OUTPUT, optimize=True)
    print(f"wrote {OUTPUT} ({OUTPUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
