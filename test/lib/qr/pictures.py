from __future__ import annotations

import base64
import io
import math
import random

from typing import TYPE_CHECKING

import PIL.Image

from PIL import ImageChops, ImageDraw, ImageFilter, ImageFont, ImageOps
from PIL.Image import Resampling, Transform

if TYPE_CHECKING:
    from PIL.Image import Image

BLACK, WHITE = 0, 255

SMALL = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAG8AAJ8sfAARQUQAgCYAAIA0AACOADgAAFUAAD/F/gALMRI'
    'Am4QKADAB9AAR60gAwH+dQD/IvACAlEYBHwxBQLI+agBRd5NAgBi4AB9B/gBAVwLyP0YW50ZISUAAAAASUVORK5CYII='
)

MEDIUM = (
    'iVBORw0KGgoAAAANSUhEUgAAACUAAAAlAQAAAADt5R2uAAAA6UlEQVR42gHeACH/AAEQHMQAAH0bSRXwAEVNAV0QAgDdTjgAAgDSCzgAAH1nAfXw'
    'AQFUAP+sAP+0Au/4ATG3wNYCA8cx/De3AOngmA8oA78i4ifEAnmnDQjAAgsGjs84ANgeVAz4BAJ3BfEQAsIUlyPIAKMWHscIA9Clw+xAA1r2JWmd'
    'AD3ys2jAAJ/4EoYoACie1iPYAJs0MtzIAXgw+NEPAQIUZA3BAPhg0EYYBM7r2xlCAlIH9eHQAP8YmtcYBAK9GL4gA32XFMABBMg1GJkoAgAta92I'
    'AgAKmhv4AH1LAUzIAQFyPbvVeYNRlcZefUEAAAAASUVORK5CYII='
)

LARGE = (
    'iVBORw0KGgoAAAANSUhEUgAAAD0AAAA9AQAAAAA2GVxEAAACMElEQVR42gElAtr9AAHi+ttqDuQAAnx9tfsj4sHwAsiR/9oLYSAgAgBSZfPJXZAA'
    'AgBC1Z0a2DgAA1ujHxWDHOa6AQFUAAAAAP+sAP/L/NdsM7/4AAR+L6ADrCKoAM8F2Rl7FjxIBM40L/4SUy1qAv3nlhPRDlVwBOcauaUDzRfWACoN'
    '+EJqCrj4Aw9Z9kz3pQsVA1iX2MG2zQ8lA++cJNA6VXY0AyHOBgEgc+WMAeGp2iL/2+7yAkkHuEIns004AvOx+/OXeWwQAZPqbDBi2+LAATUCEd5n'
    '3GnOAqoBTjLR/hnAAAUCX7ZBjgPYA/3zF68dmq+wAURjDQ7bQ79hA9zccMiw2C0dAOAOF7BjrCAQADd77Fd+B/dIATU+8bHwW/XrAGcPGdcsEod4'
    'BBlIPskXYIT4BOa3lDNdSyToA+pe+cS790SsAnkjThnyvwYAAFzAF6jhrisYAXrrQ6/L8KVBA9yO6gTMyQ24ALvsYR6bVbLoAdhCFXm7SbXnAB6X'
    '3FZuD+7IARg3H5UKY+j4AMo/GcuoEJfgANToF7jBjgAQBAdf0TbdFiPnAsExQokRkSfIAjb7zBnyv/uAAKjkk6jhrisYAGcfLlcjEje4Alrr1i76'
    'T5EIA7ctQafA1/w7AA2+F6BDjEAIAP9z7EduD6c4AAEPVlUNcAUwAH2JCbc4EIdgAwe7ShXlXoYIAgDfIbgSOZHQAEUsNKYEYN7wA1sRmP4Zt0+Q'
    'AQEY/qQoxY9JIEvnyUGQBUQAAAAASUVORK5CYII='
)

OTHER = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAG8AAJ8sfAARQUQAgCYAAIA0AAAfQ3wAAFUAAD/F/gALMRI'
    'AmtwKAHw9+kE+yYTAxeaNQD/IvACAlEYAX0R6gLIGagBRf4tAgCi4AB9Z/gBATwrHUAaa8HjVPkAAAAASUVORK5CYII='
)

INNER = (
    'iVBORw0KGgoAAAANSUhEUgAAABUAAAAVAQAAAACBbJg7AAAAX0lEQVR42gFUAKv/AAG8AAJ8EfAARRUQAgCIAAIAUAACOBDgAAFUAAL+4/gCERrg'
    'Abbe3AE8B/0D+ZLpAzIoMQH/Z/oCAvvgAH0OeAMHOkMCAC6IAUUACwI43hgAAW8g9IQYNAkMqT4AAAAASUVORK5CYII='
)

OUTER = (
    'iVBORw0KGgoAAAANSUhEUgAAAC0AAAAtAQAAAAASYd83AAABRklEQVR42gE7AcT+AAFUNt30AAJ8DErnOfADB1zmTiBCAgANtxr4AAIAuPxVIAAC'
    'OP3n57jgAQFUAAD/rAD/LAcRB/gBGRXiZ/H4AFf2YSIrAACdvu87v/AAqnAKEQE4AEzk2/dvMAHnDc1hCEYD6elGs4n7ACOSShEDIAChAXv3aHgE'
    'UupWKwlVAInXbzu68AIWwhvWR0gE8ZSs7enQBAcw96sFSQI++84ZjgAA93QnERdgAUDW6nf5CAIP6CSrsAgBsAY4zfo7AO54AJEEOATfFNUi3DsA'
    'PizEIiLQANCZ7ru1MAAqgkCRAOADpMQldPMRBOECbyv+IgH0u79N+jsDDSbp9Gm6AyEaOscf3AD/LNciNxAEAv6WGWrLAH0EJxEHYAMHcqJvIdgE'
    'AEgiqxXhAyPlry0+AQQ4uxYA8TYBASuroAgxpiB4e1Cd9SsAAAAASUVORK5CYII='
)


def modules(code: str) -> Image:
    return PIL.Image.open(io.BytesIO(base64.b64decode(code))).convert('L')


def drawn(code: str, scale: int, margin: int = 4) -> Image:
    return _enlarged(ImageOps.expand(modules(code), margin, WHITE), scale)


def _enlarged(image: Image, scale: int) -> Image:
    return image.resize((image.width * scale, image.height * scale), Resampling.NEAREST)


def _transformed(image: Image, across: tuple[float, float, float], down: tuple[float, float, float], depth: tuple[float, float]):
    width, height = image.size
    a, b, c = across
    d, e, f = down
    g, h = depth
    return image.transform(image.size, Transform.PERSPECTIVE, (
        a, b * width / height, c * width, d * height / width, e, f * height, g / width, h / height
    ), Resampling.BICUBIC, fillcolor=WHITE)


def _noise(size: tuple[int, int], deviation: float) -> Image:
    rng = random.Random(1)
    count = size[0] * size[1]
    return PIL.Image.frombytes('L', size, bytes(
        min(255, max(0, round(rng.gauss(128, deviation)))) for _ in range(count)
    ))


def noise(side: int) -> Image:
    return _noise((side, side), 90)


def plain(code: str) -> Image:
    return drawn(code, 3)


def resized(code: str) -> Image:
    image = drawn(code, 8)
    side = round(image.width * 0.43)
    return image.resize((side, side), Resampling.BICUBIC)


def compressed(code: str) -> Image:
    stream = io.BytesIO()
    drawn(code, 4).convert('RGB').save(stream, 'JPEG', quality=20)
    return PIL.Image.open(stream)


def turned_by_a_quarter(code: str) -> Image:
    return drawn(code, 3).transpose(PIL.Image.Transpose.ROTATE_90)


def turned_a_little(code: str) -> Image:
    return drawn(code, 5).rotate(7, Resampling.BICUBIC, expand=True, fillcolor=WHITE)


def turned_by_any_angle(code: str) -> Image:
    return drawn(code, 5).rotate(143, Resampling.BICUBIC, expand=True, fillcolor=WHITE)


def inverted(code: str) -> Image:
    return ImageOps.invert(drawn(code, 3))


def mirrored(code: str) -> Image:
    return ImageOps.mirror(drawn(code, 3))


def transparent(code: str) -> Image:
    return clear_except(ImageOps.invert(drawn(code, 4)), BLACK)


def clear_except(mask: Image, shade: int) -> Image:
    image = PIL.Image.new('RGBA', mask.size, (0, 0, 0, 0))
    image.paste((shade, shade, shade, 255), (0, 0), mask)
    return image


def coloured(code: str) -> Image:
    return ImageOps.colorize(drawn(code, 3), (230, 110, 0), (255, 244, 200))


def low_in_contrast(code: str) -> Image:
    return with_shades(drawn(code, 4), 110, 145)


def with_shades(image: Image, dark: int, light: int) -> Image:
    return image.point([dark] * 128 + [light] * 128)


def with_a_logo(code: str) -> Image:
    image = drawn(code, 6).convert('RGB')
    side = round(image.width * 0.1)
    left = (image.width - side) // 2
    pen = ImageDraw.Draw(image)
    pen.rectangle((left, left, left + side, left + side), fill='white')
    pen.ellipse((left + side // 8, left + side // 8, left + side * 7 // 8, left + side * 7 // 8), fill=(20, 90, 200))
    return image


def _finder_corners(size: int) -> list[tuple[int, int]]:
    return [(0, 0), (size - 7, 0), (0, size - 7)]


def with_dots_for_modules(code: str) -> Image:
    scale, margin, gap = 8, 4, 0.7
    grid = modules(code)
    image = PIL.Image.new('L', ((grid.width + 2 * margin) * scale, (grid.width + 2 * margin) * scale), WHITE)
    pen = ImageDraw.Draw(image)
    for y in range(grid.height):
        for x in range(grid.width):
            if grid.getpixel((x, y)):
                continue
            left, top = (x + margin) * scale, (y + margin) * scale
            if any(a <= x < a + 7 and b <= y < b + 7 for a, b in _finder_corners(grid.width)):
                pen.rectangle((left, top, left + scale - 1, top + scale - 1), fill=BLACK)
            else:
                pen.ellipse((left + gap, top + gap, left + scale - 1 - gap, top + scale - 1 - gap), fill=BLACK)
    return image


def with_round_finders(code: str) -> Image:
    scale, margin = 7, 4
    image = drawn(code, scale, margin)
    pen = ImageDraw.Draw(image)
    for x, y in _finder_corners(modules(code).width):
        left, top = (x + margin) * scale, (y + margin) * scale
        pen.rectangle((left, top, left + 7 * scale - 1, top + 7 * scale - 1), fill=WHITE)
        for inset, fill in ((0, BLACK), (1, WHITE), (2, BLACK)):
            near, far = inset * scale, (7 - inset) * scale - 1
            pen.rounded_rectangle(
                (left + near, top + near, left + far, top + far), 2 * scale * (7 - 2 * inset) / 7, fill=fill)
    return image


def on_a_page_of_text(code: str) -> Image:
    big = drawn(code, 4)
    image = text_page(big.width + 420, big.height + 360)
    image.paste(big, (250, 170))
    return image


def text_page(width: int, height: int) -> Image:
    image = PIL.Image.new('L', (width, height), WHITE)
    pen = ImageDraw.Draw(image)
    font = ImageFont.load_default(16)
    words = 'Please scan the code below with your mobile device to keep your mailbox active '.split()
    for line, top in enumerate(range(10, height, 30)):
        pen.text((10, top), ' '.join(words[(line * 5 + k) % len(words)] for k in range(width // 40)), fill=BLACK, font=font)
    return image


def seen_from_the_side(code: str) -> Image:
    return _transformed(drawn(code, 6, 8), (1.0, 0.06, -0.04), (0.05, 1.0, -0.04), (0.1, -0.06))


def photographed(code: str) -> Image:
    image = seen_from_the_side(code).rotate(-9, Resampling.BICUBIC, expand=True, fillcolor=WHITE)
    light = PIL.Image.linear_gradient('L').resize(image.size).point([110 + v * 145 // 255 for v in range(256)])
    image = ImageChops.multiply(with_shades_between(image, 30, 230), light)
    image = image.filter(ImageFilter.GaussianBlur(1))
    return ImageChops.add(image, _noise(image.size, 14), 1, -128)


def with_shades_between(image: Image, dark: int, light: int) -> Image:
    return image.point([dark + v * (light - dark) // 255 for v in range(256)])


def with_streaks(code: str) -> Image:
    image = drawn(code, 6)
    side = image.width
    pen = ImageDraw.Draw(image)
    pen.line((0, side * 0.21, side, side * 0.21), fill=BLACK, width=2)
    pen.line((side * 0.62, 0, side * 0.62, side), fill=WHITE, width=3)
    pen.line((side * 0.1, side * 0.9, side * 0.8, side * 0.3), fill=BLACK, width=2)
    return image


def with_smudged_finders(code: str) -> Image:
    scale, margin = 6, 4
    image = drawn(code, scale, margin)
    pen = ImageDraw.Draw(image)
    for (x, y), column, row, fill in zip(_finder_corners(modules(code).width), (1.5, 3.6, 5.5), (4.0, 1.4, 5.0), (BLACK, WHITE, BLACK)):
        left, top, radius = (x + margin + column) * scale, (y + margin + row) * scale, 0.7 * scale
        pen.ellipse((left - radius, top - radius, left + radius, top + radius), fill=fill)
    return image


def with_speckles(code: str) -> Image:
    rng = random.Random(1)
    image = drawn(code, 5)
    for _ in range(image.width * image.height // 50):
        place = rng.randrange(image.width), rng.randrange(image.height)
        image.putpixel(place, BLACK if image.getpixel(place) else WHITE)
    return image


def slanted(code: str) -> Image:
    return _transformed(drawn(code, 6, 20), (1.0, 0.35, -0.175), (0.35, 1.0, -0.175), (0.0, 0.0))


def on_bent_paper(code: str) -> Image:
    image = drawn(code, 6, 6)
    side, step, depth = image.width, 12, 7

    def bent(x: int, y: int) -> tuple[float, float]:
        return x + depth * math.sin(math.pi * y / side) ** 2, y + depth * math.sin(math.pi * x / side) ** 2

    ends = [*range(0, side, step), side]
    return image.transform(image.size, Transform.MESH, [
        ((left, top, right, bottom), (*bent(left, top), *bent(left, bottom), *bent(right, bottom), *bent(right, top)))
        for left, right in zip(ends, ends[1:])
        for top, bottom in zip(ends, ends[1:])
    ], Resampling.BICUBIC, fillcolor=WHITE)


def in_shade_beside_a_bright_light(code: str, dark: int = 20, light: int = 60, margin: int = 4) -> Image:
    image = with_shades(drawn(code, 4), dark, light)
    sheet = PIL.Image.new('L', (image.width * 3, image.height * 3), light)
    sheet.paste(image, (image.width, image.height))
    edge = image.width * 2 - (4 - margin) * 4
    ImageDraw.Draw(sheet).rectangle((edge, 0, sheet.width, sheet.height), fill=WHITE)
    return sheet.filter(ImageFilter.GaussianBlur(1))


def side_by_side(*images: Image) -> Image:
    gap = 20
    sheet = PIL.Image.new('L', (sum(image.width + gap for image in images), max(image.height for image in images)), WHITE)
    left = 0
    for image in images:
        sheet.paste(image, (left, 0))
        left += image.width + gap
    return sheet


def nested(outer: str, inner: str) -> Image:
    image = drawn(outer, 9)
    small = drawn(inner, 2, 2)
    left = (image.width - small.width) // 2
    image.paste(small, (left, left))
    return image


def crossed_out(code: str) -> Image:
    image = drawn(code, 4)
    side = image.width
    ImageDraw.Draw(image).line((side * 0.42, side * 0.42, side * 0.9, side * 0.9), fill=BLACK, width=side // 5)
    return image


def among_crossed_out_codes(code: str, others: str, columns: int, rows: int) -> Image:
    good, bad = drawn(code, 4), crossed_out(others)
    side = max(good.width, bad.width)
    sheet = PIL.Image.new('L', (columns * side, rows * side), WHITE)
    for k in range(columns * rows):
        sheet.paste(good if k == columns * rows // 2 else bad, (k % columns * side, k // columns * side))
    return sheet


def wall_of_finders(code: str, columns: int, rows: int) -> Image:
    scale, pitch = 3, 30
    finder = _enlarged(modules(code).crop((0, 0, 7, 7)), scale)
    sheet = PIL.Image.new('L', (columns * pitch + 12, rows * pitch + 12), WHITE)
    for row in range(rows):
        for column in range(columns):
            sheet.paste(finder, (column * pitch + 9, row * pitch + 9))
    return sheet


def busy_scene(width: int, height: int) -> Image:
    image = PIL.Image.effect_mandelbrot((width, height), (-2, -1.2, 1, 1.2), 100)
    image = ImageChops.multiply(image, PIL.Image.linear_gradient('L').resize((width, height)))
    return ImageChops.add(image.filter(ImageFilter.GaussianBlur(1)), _noise((width, height), 12), 1, -128)
