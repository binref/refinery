"""
Turns a picture into shades of grey, and these into dark and light. A dark/light picture is an image
in mode `L` that is 1 where the picture is dark and 0 elsewhere.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Iterator, cast

if TYPE_CHECKING:
    from PIL.Image import Image

_CONTRAST = 32
"""
The least difference between the darkest and the lightest grey in a window for which the window
is taken to hold both shades.
"""

_SMALL_AREAS = 1000
"""
The number of blocks along the longer side of a picture for the threshold from small areas.
"""

_SMALL_REACH = 4
"""
How many blocks to each side the threshold from small areas looks for the darkest and the lightest.
"""

_EVEN_AREA_MARGIN = 2
"""
How many shades of grey the threshold from small areas is lowered, so that an even area is light.
"""

_BLOCKS = 4, 8, 16
"""
The widths in pixels of the blocks in which a dark/light picture is also read.
"""

_ONES = [0] + [1] * 255
_WHITE = [0] + [255] * 255
_MOST = [0] * 128 + [1] * 128


def shades_of(image: Image) -> Iterator[Image]:
    """
    The picture in shades of grey. It is given in more than one way if each may show another code.
    """
    if image.mode.startswith(('I', 'F')):
        yield from _shades_of_wide_range(image.convert('F'))
    elif image.mode in ('RGBA', 'LA', 'PA', 'La', 'RGBa') or 'transparency' in image.info:
        yield from _shades_with_alpha(_with_alpha(image))
    else:
        yield image.convert('L')


def _shades_of_wide_range(image: Image) -> Iterator[Image]:
    """
    A picture with more than 8 bits per pixel, scaled by the range that it uses. One odd value is
    enough to make that range so wide that nothing else shows, so the picture is also given with
    every value cut off that 8 bits do not hold.
    """
    low, high = cast('tuple[float, float]', image.getextrema())
    scale = 255 / ((high - low) or 1)
    yield image.point(lambda value: value * scale - low * scale).convert('L')
    if not 0 <= low <= high <= 255:
        yield image.convert('L')


def _with_alpha(image: Image) -> Image:
    """
    The picture in mode `RGBA`. The transparency of a malformed file is ignored if it stands for no
    colour of the picture.
    """
    image.load()
    try:
        return image.convert('RGBA')
    except (TypeError, ValueError):
        image = image.copy()
        image.info.pop('transparency', None)
        return image.convert('RGBA')


def _shades_with_alpha(image: Image) -> Iterator[Image]:
    """
    A picture with transparent parts on a white and on a black background, because a code may be
    drawn in either colour with nothing around it. If the parts that are too clear to stand out from
    these hold more than one shade, then the picture is also given without its transparency.
    """
    from PIL.Image import new
    shades, alpha = image.convert('L'), image.getchannel('A')
    if alpha.getextrema()[0] == 255:
        yield shades
        return
    for shade in (255, 0):
        background = new('RGBA', image.size, (shade, shade, shade, 255))
        background.alpha_composite(image)
        yield background.convert('L')
    clear = alpha.point([255] * _CONTRAST + [0] * (256 - _CONTRAST))
    if sum(count > 0 for count in shades.histogram(clear)) > 1:
        yield shades


def _extremes(image: Image, reach: int) -> tuple[Image, Image]:
    """
    The darkest and the lightest grey within `reach` pixels of each pixel along both axes. A window
    along one axis grows by taking the extreme of itself and of the window next to it, so that its
    width doubles with each step.
    """
    from PIL import ImageChops, ImageOps
    width = 2 * reach + 1
    extremes: list[Image] = []
    for pick, fill in ((ImageChops.darker, 255), (ImageChops.lighter, 0)):
        extreme = ImageOps.expand(image, reach, fill)
        for vertical in (False, True):
            span = 1
            while span < width:
                shift = min(span, width - span)
                right, bottom = extreme.size
                if vertical:
                    extreme = pick(extreme.crop((0, 0, right, bottom - shift)), extreme.crop((0, shift, right, bottom)))
                else:
                    extreme = pick(extreme.crop((0, 0, right - shift, bottom)), extreme.crop((shift, 0, right, bottom)))
                span += shift
        extremes.append(extreme)
    return extremes[0], extremes[1]


def binarize(gray: Image) -> Image:
    """
    A pixel is dark when it is darker than its threshold. Where a near window around it holds both
    shades, the threshold lies midway between the darkest and the lightest grey in the window; their
    mean would lean toward the shade that fills most of the window, so that next to a wide light
    area, a light pixel that a blur has darkened a little would read as dark. Where the near window
    holds one shade only, the threshold is three parts the mean of the near window and one part the
    mean of a window four times as wide. The far mean keeps both shades in the threshold there, as
    in the dark center of a finder pattern that is drawn with large modules. The threshold changes
    only over the width of a window, so it is found for blocks a quarter of the near radius wide
    and interpolated between them.
    """
    from PIL import ImageChops, ImageFilter
    from PIL.Image import Resampling, composite
    radius = max(3, max(gray.size) // 16)
    block = max(1, radius // 4)
    blocks = gray.reduce(block)
    reach = radius // block
    near_mean = blocks.filter(ImageFilter.BoxBlur(reach))
    far_mean = blocks.filter(ImageFilter.BoxBlur(reach * 4))
    darkest, lightest = _extremes(blocks, reach)
    threshold = composite(
        ImageChops.add(darkest, lightest, scale=2.0),
        ImageChops.blend(near_mean, far_mean, 0.25),
        ImageChops.subtract(lightest, darkest).point([0] * _CONTRAST + [255] * (256 - _CONTRAST)),
    )
    if block > 1:
        threshold = threshold.resize(gray.size, Resampling.BILINEAR)
    return ImageChops.subtract(threshold, gray).point(_ONES)


def binarize_by_small_areas(gray: Image) -> Image:
    """
    A pixel is dark when it is darker than midway between the darkest and the lightest area within
    a few modules of a small code. This reads a code in the shade beside a bright light, where the
    window of `binarize` holds the light as well.
    """
    from PIL import ImageChops, ImageFilter
    from PIL.Image import Resampling
    block = max(2, max(gray.size) // _SMALL_AREAS)
    darkest, lightest = _extremes(gray.reduce(block), _SMALL_REACH)
    middle = ImageChops.add(darkest, lightest, 2).filter(ImageFilter.BoxBlur(3))
    middle = middle.point([max(0, shade - _EVEN_AREA_MARGIN) for shade in range(256)])
    threshold = middle.resize(gray.size, Resampling.BILINEAR)
    return ImageChops.subtract(threshold, gray).point(_ONES)


def smoothed(dark: Image) -> Image:
    """
    Each pixel of a dark/light picture becomes what most of the nine pixels around it are. This is
    how a picture reads after a median filter has removed its noise, as long as the threshold
    changes slowly.
    """
    from PIL import ImageFilter
    return dark.point(_WHITE).filter(ImageFilter.BoxBlur(1)).point(_MOST)


def in_blocks(dark: Image) -> Iterator[tuple[int, Image]]:
    """
    Smaller dark/light pictures in which each pixel is what most pixels of a block are, each with the
    width of its blocks. In modules that are larger than the blocks, this removes noise that is too
    coarse for `smoothed`, and it closes the gaps between the dots that a printer draws.
    """
    shares, last = dark.point(_WHITE), 1
    for side in _BLOCKS:
        shares, last = shares.reduce(side // last), side
        yield side, shares.point(_MOST)


def enlarged(blocks: Image, side: int, size: tuple[int, int]) -> Image:
    """
    The picture of this size in which each block is what its pixel in the smaller picture is.
    """
    from PIL.Image import Resampling
    width, height = blocks.size
    return blocks.resize((width * side, height * side), Resampling.NEAREST).crop((0, 0, *size))


def rows_of(dark: Image) -> list[bytes]:
    pixels, width = dark.tobytes(), dark.width
    return [pixels[k:k + width] for k in range(0, len(pixels), width)]
