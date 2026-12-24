from __future__ import annotations

import math

from operator import getitem, itemgetter
from statistics import median
from typing import TYPE_CHECKING, Iterator, NamedTuple, Sequence

from refinery.lib.qr.tables import ALIGNMENT_POSITIONS, version_size

if TYPE_CHECKING:
    from PIL.Image import Image

BinaryImage = Sequence[Sequence[int]]

_FINDER_PROFILE = (1, 1, 3, 1, 1)
"""
The widths in modules of the five runs along a line through the center of a finder pattern.
"""

_ALIGNMENT_PROFILE = (1, 1, 1)
"""
The widths in modules of the light run, the dark center and the light run along a line through the
center of an alignment pattern. The dark runs outside them are not part of the profile, because no
separator keeps them apart from dark modules next to the pattern.
"""


class FinderPattern(NamedTuple):
    x: float
    y: float
    estimated_module_size: float


class QRGrid(NamedTuple):
    modules: list[list[bool]]
    version: int
    size: int


_CONTRAST = 32
"""
The least difference between the darkest and the lightest grey in a window for which the window
is taken to hold both shades.
"""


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


def _binarize(image: Image) -> list[bytes]:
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
    gray = image.convert('L')
    width, height = gray.size
    radius = max(3, max(width, height) // 16)
    block = max(1, radius // 4)
    blocks = gray.reduce(block)
    reach = radius // block
    near_mean = blocks.filter(ImageFilter.BoxBlur(reach))
    far_mean = blocks.filter(ImageFilter.BoxBlur(reach * 4))
    darkest, lightest = _extremes(blocks, reach)
    threshold = composite(
        ImageChops.add(darkest, lightest, scale=2.0),
        ImageChops.blend(near_mean, far_mean, 0.25),
        ImageChops.subtract(lightest, darkest).point([255 if difference >= _CONTRAST else 0 for difference in range(256)]),
    )
    if block > 1:
        threshold = threshold.resize(gray.size, Resampling.BILINEAR)
    dark = ImageChops.subtract(threshold, gray).point(lambda shortfall: 1 if shortfall else 0)
    pixels = dark.tobytes()
    return [pixels[y * width:(y + 1) * width] for y in range(height)]


def _check_ratio(counts: list[int], profile: tuple[int, ...] = _FINDER_PROFILE) -> bool:
    total = sum(counts)
    units = sum(profile)
    if total < units:
        return False
    module = total / units
    tolerance = module * 0.7
    for count, share in zip(counts, profile):
        if abs(count - share * module) >= share * tolerance:
            return False
    return True


def _scan_line_for_patterns(
    line: Sequence[int], fixed_coord: float, is_horizontal: bool
) -> list[FinderPattern]:
    pixels = bytes(line)
    edges: list[int] = []
    color = 1
    position = pixels.find(color)
    while position >= 0:
        edges.append(position)
        color ^= 1
        position = pixels.find(color, position)
    edges.append(len(pixels))
    candidates: list[FinderPattern] = []
    for start in range(0, len(edges) - 5, 2):
        counts = [edges[run + 1] - edges[run] for run in range(start, start + 5)]
        if not _check_ratio(counts):
            continue
        center = edges[start + 2] + counts[2] / 2
        module_size = (edges[start + 5] - edges[start]) / 7.0
        if is_horizontal:
            candidates.append(FinderPattern(center, fixed_coord, module_size))
        else:
            candidates.append(FinderPattern(fixed_coord, center, module_size))
    return candidates


def _boundaries(line: bytes, position: int, forward: bool) -> list[int]:
    """
    The positions where the runs of `line` end when going forward from `position`, or where they
    begin when going backward from it. The first is `position` itself, and the last is the end of
    the line in that direction.
    """
    found = [position]
    if forward:
        while position < len(line):
            end = line.find(line[position] ^ 1, position)
            position = len(line) if end < 0 else end
            found.append(position)
    else:
        while position > 0:
            position = line.rfind(line[position - 1] ^ 1, 0, position - 1) + 1
            found.append(position)
    return found


def _sides(boundaries: list[int], center: int, noise: float) -> list[tuple[int, int, int]]:
    """
    The ways to read the three runs of a pattern from its center outward, given the `boundaries` of
    the runs on one side of the center: the positions where the center run, the run next to it and
    the outer run end. The center run ends at the boundary at index `center` or beyond. A run takes
    in the run beyond it as noise, together with the run after that, when that run is at most
    `noise` pixels long and another run follows it.
    """
    count = len(boundaries)

    def extensions(index: int) -> list[int]:
        reached = [index]
        while index + 2 < count and abs(boundaries[index + 1] - boundaries[index]) <= noise:
            index += 2
            reached.append(index)
        return reached

    return [
        (boundaries[inner], boundaries[middle], boundaries[outer])
        for inner in extensions(center) if inner < count
        for middle in extensions(inner + 1) if middle < count
        for outer in extensions(middle + 1) if outer < count
    ]


def _readings(line: bytes, start: int, noise: float) -> list[list[int]]:
    """
    Reads the five runs of a pattern profile around the dark run that holds the pixel at `start`
    in `line`, in every way that noise allows. Noise is a run of at most `noise` pixels within one
    of the five runs; it counts as part of the run around it. Each reading takes in a different
    choice of such runs, so that the profile decides which of them are noise: a light ring broken by
    dark pixels into short pieces must not be read as part of the center. The two outer runs end at
    their first pixel of the other color that is not noise, because the pixels beyond them are not
    part of the pattern; they may be cut off by the end of the line. Each reading is the list of the
    six positions where the five runs begin and end.
    """
    color = line[start]
    first = line.rfind(color ^ 1, 0, start) + 1
    end = line.find(color ^ 1, start)
    if first == 0 or end < 0:
        return []
    center = 0 if color else 1
    if not color and end - first > noise:
        return []
    behind = _sides(_boundaries(line, first, False), center, noise)
    beyond = _sides(_boundaries(line, end, True), center, noise)
    return [
        [outset, back, lo, hi, ahead, overshoot]
        for lo, back, outset in behind
        for hi, ahead, overshoot in beyond
    ]


def _misfit(counts: list[int], module: float, profile: tuple[int, ...]) -> float:
    return sum(abs(count - share * module) for count, share in zip(counts, profile))


def _cross_check(
    line: bytes, start: int, expected_count: int, profile: tuple[int, ...] = _FINDER_PROFILE,
) -> list[int] | None:
    """
    Reads the five runs of a pattern along `line` through the pixel at `start`. A thin run and
    noise look the same, so the runs are read exactly and with runs of at most a third of a module
    removed. Of the readings whose middle runs match the `profile` of a pattern and are together
    `expected_count` pixels wide, the one closest to the ideal proportions gives the six positions
    where its five runs begin and end.
    """
    module = expected_count / sum(profile)
    skip = (5 - len(profile)) // 2
    best: list[int] | None = None
    best_misfit = 0.0
    for edges in _readings(line, start, module / 3):
        counts = [end - begin for begin, end in zip(edges, edges[1:])][skip:5 - skip]
        if not _check_ratio(counts, profile) or abs(sum(counts) - expected_count) > expected_count * 0.5:
            continue
        misfit = _misfit(counts, module, profile)
        if best is None or misfit < best_misfit:
            best = edges
            best_misfit = misfit
    return best


def _reach(expected_count: int) -> int:
    """
    A profile that is wider than one and a half times the expected width fails the size check, so
    reading further than this along a line from its start pixel cannot change the result.
    """
    return int(expected_count * 1.5) + 2


def _horizontal_line(
    matrix: BinaryImage, cx: int, cy: int, expected_count: int,
) -> tuple[bytes, int]:
    """
    The pixels of row `cy` that a check through column `cx` can depend on, and the index of the
    pixel at column `cx` among them.
    """
    reach = _reach(expected_count)
    first = max(0, cx + 1 - reach)
    return bytes(matrix[cy][first:cx + 1 + reach]), cx - first


def _vertical_line(
    matrix: BinaryImage, cx: int, cy: int, expected_count: int,
) -> tuple[bytes, int]:
    """
    The pixels of column `cx` that a check through row `cy` can depend on, and the index of the
    pixel at row `cy` among them.
    """
    reach = _reach(expected_count)
    first = max(0, cy + 1 - reach)
    return bytes(map(itemgetter(cx), matrix[first:cy + 1 + reach])), cy - first


def _cross_check_vertical(
    matrix: BinaryImage, cx: int, cy: int, expected_count: int, profile: tuple[int, ...] = _FINDER_PROFILE,
) -> float:
    line, start = _vertical_line(matrix, cx, cy, expected_count)
    edges = _cross_check(line, start, expected_count, profile)
    return -1 if edges is None else cy - start + (edges[2] + edges[3]) / 2


def _cross_check_horizontal(
    matrix: BinaryImage, cx: int, cy: int, expected_count: int, profile: tuple[int, ...] = _FINDER_PROFILE,
) -> float:
    line, start = _horizontal_line(matrix, cx, cy, expected_count)
    edges = _cross_check(line, start, expected_count, profile)
    return -1 if edges is None else cx - start + (edges[2] + edges[3]) / 2


def _cross_check_diagonal(
    matrix: BinaryImage, cx: int, cy: int, expected_count: int,
) -> bool:
    reach = _reach(expected_count)
    lowest = max(-cx, -cy, 1 - reach)
    highest = min(len(matrix[0]) - cx, len(matrix) - cy, 1 + reach)
    rows = matrix[cy + lowest:cy + highest]
    line = bytes(map(getitem, rows, range(cx + lowest, cx + highest)))
    return _cross_check(line, -lowest, expected_count) is not None


def _crossing(values: bytes, at: int, level: float, low: int, high: int) -> float:
    """
    The position near the edge at `at` where the grey `values` along a line cross `level`,
    interpolated between the centers of the two pixels on either side of the crossing. Only pairs
    of pixels between `low` and `high` count, so that the edge at the far side of a thin run is not
    taken for this one. Without such a pair next to the edge, the edge stays where it is.
    """
    for index in (at, at - 1, at + 1):
        if low < index < high:
            before = values[index - 1] - level
            after = values[index] - level
            if before * after <= 0 and before != after:
                return index - 0.5 + before / (before - after)
    return float(at)


def _center_between_edges(values: bytes, edges: list[int]) -> float:
    """
    The middle of the center square of a pattern along a line, where each of its two edges lies
    halfway between the grey level of the square and the grey level of the light run next to it.
    `values` are the grey values along the line, from the first pixel of the outer run before the
    square to the last pixel of the outer run after it, and `edges` are the six positions where the
    runs begin and end, counted from the first of these pixels.
    """
    _, ring, first, end, outer, _ = edges
    dark = median(values[first:end])
    before = (median(values[ring:first]) + dark) / 2
    after = (median(values[end:outer]) + dark) / 2
    return (_crossing(values, first, before, ring, end) + _crossing(values, end, after, first, outer)) / 2


def _lines_through_center(center: float, width: float, size: int) -> range:
    """
    The rows or columns whose middle lies within half of `width` pixels of `center`.
    """
    first = math.floor(center - width / 2 - 0.5) + 1
    last = math.ceil(center + width / 2 - 0.5) - 1
    return range(max(0, first), min(size, last + 1))


def _refine_center(
    matrix: BinaryImage,
    gray: Image,
    x: float,
    y: float,
    module: float,
    profile: tuple[int, ...],
) -> tuple[float, float]:
    """
    Binary runs place the center of a pattern with the given `profile` only to the whole pixel. On
    rows and columns about a third of a module apart through its center square, this locates the
    edges of the square in the grey values, and moves the center to the median of the middles
    between those edges. Every such line crosses the whole profile, and the median over all of them
    keeps a line that noise has misread from moving the center, even where modules are only a few
    pixels wide.
    """
    expected = int(module * sum(profile) + 0.5)
    square = module * profile[len(profile) // 2]
    stride = max(1, int(module / 3))
    cx = int(x)
    cy = int(y)
    xs: list[float] = []
    ys: list[float] = []
    for row in _lines_through_center(y, square, len(matrix))[::stride]:
        line, start = _horizontal_line(matrix, cx, row, expected)
        if (edges := _cross_check(line, start, expected, profile)) is not None:
            left = cx - start + edges[0]
            values = gray.crop((left, row, left + edges[5] - edges[0], row + 1)).tobytes()
            xs.append(left + _center_between_edges(values, [edge - edges[0] for edge in edges]))
    for column in _lines_through_center(x, square, len(matrix[0]))[::stride]:
        line, start = _vertical_line(matrix, column, cy, expected)
        if (edges := _cross_check(line, start, expected, profile)) is not None:
            top = cy - start + edges[0]
            values = gray.crop((column, top, column + 1, top + edges[5] - edges[0])).tobytes()
            ys.append(top + _center_between_edges(values, [edge - edges[0] for edge in edges]))
    return median(xs) if xs else x, median(ys) if ys else y


def _refine(matrix: BinaryImage, gray: Image, finder: FinderPattern) -> FinderPattern:
    module = finder.estimated_module_size
    x, y = _refine_center(matrix, gray, finder.x, finder.y, module, _FINDER_PROFILE)
    return FinderPattern(x, y, module)


def _find_finder_patterns(matrix: BinaryImage) -> list[FinderPattern]:
    height = len(matrix)
    width = len(matrix[0]) if height else 0
    candidates: list[FinderPattern] = []
    for y in range(height):
        raw = _scan_line_for_patterns(matrix[y], y + 0.5, True)
        for fp in raw:
            cx = int(fp.x)
            cy = int(fp.y)
            if cx < 0 or cx >= width or cy < 0 or cy >= height:
                continue
            expected = int(fp.estimated_module_size * 7 + 0.5)
            vy = _cross_check_vertical(matrix, cx, cy, expected)
            if vy < 0:
                continue
            hx = _cross_check_horizontal(matrix, cx, int(vy), expected)
            if hx < 0:
                continue
            if not _cross_check_diagonal(matrix, int(hx), int(vy), expected):
                continue
            candidates.append(FinderPattern(
                hx, vy, fp.estimated_module_size))
    return _cluster_candidates(candidates)


def _same_pattern(candidate: FinderPattern, representative: FinderPattern) -> bool:
    """
    Whether a candidate belongs to the same finder pattern as a representative of earlier ones: it
    lies within one of its modules of the representative along both axes, and its module size
    differs from that of the representative by at most one pixel or by at most that module size.
    """
    module = candidate.estimated_module_size
    if abs(candidate.x - representative.x) > module or abs(candidate.y - representative.y) > module:
        return False
    difference = abs(module - representative.estimated_module_size)
    return difference <= 1 or difference <= representative.estimated_module_size


def _cluster_candidates(
    candidates: list[FinderPattern],
) -> list[FinderPattern]:
    if not candidates:
        return []
    groups: list[list[FinderPattern]] = []
    for c in candidates:
        merged = False
        for g in groups:
            if _same_pattern(c, g[0]):
                g.append(c)
                merged = True
                break
        if not merged:
            groups.append([c])
    strong = [g for g in groups if len(g) >= 2]
    chosen = strong if len(strong) >= 3 else groups
    result: list[FinderPattern] = []
    for g in chosen:
        avg_x = sum(p.x for p in g) / len(g)
        avg_y = sum(p.y for p in g) / len(g)
        avg_ms = sum(p.estimated_module_size for p in g) / len(g)
        result.append(FinderPattern(avg_x, avg_y, avg_ms))
    return result


def _distance(a: FinderPattern, b: FinderPattern) -> float:
    return math.hypot(a.x - b.x, a.y - b.y)


def _cross_product_sign(
    o: FinderPattern, a: FinderPattern, b: FinderPattern,
) -> float:
    return (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x)


def _order_finders(
    finders: list[FinderPattern],
) -> tuple[FinderPattern, FinderPattern, FinderPattern]:
    d01 = _distance(finders[0], finders[1])
    d02 = _distance(finders[0], finders[2])
    d12 = _distance(finders[1], finders[2])
    if d01 >= d02 and d01 >= d12:
        top_left = finders[2]
        a, b = finders[0], finders[1]
    elif d02 >= d01 and d02 >= d12:
        top_left = finders[1]
        a, b = finders[0], finders[2]
    else:
        top_left = finders[0]
        a, b = finders[1], finders[2]
    if _cross_product_sign(top_left, a, b) > 0:
        top_right, bottom_left = a, b
    else:
        top_right, bottom_left = b, a
    return top_left, top_right, bottom_left


def _estimate_version(
    top_left: FinderPattern,
    top_right: FinderPattern,
    bottom_left: FinderPattern,
) -> int:
    d_top = _distance(top_left, top_right)
    d_left = _distance(top_left, bottom_left)
    avg_module = (
        top_left.estimated_module_size
        + top_right.estimated_module_size
        + bottom_left.estimated_module_size
    ) / 3.0
    modules = ((d_top + d_left) / 2.0) / avg_module + 7
    version = round((modules - 17) / 4)
    return max(1, min(40, version))


def _perspective_transform(
    src: list[tuple[float, float]],
    dst: list[tuple[float, float]],
) -> list[float]:
    ax, ay = src[0]
    bx, by = src[1]
    cx, cy = src[2]
    dx, dy = src[3]
    ax2, ay2 = dst[0]
    bx2, by2 = dst[1]
    cx2, cy2 = dst[2]
    dx2, dy2 = dst[3]
    rows: list[list[float]] = [
        [ax, ay, 1, 0, 0, 0, -ax2 * ax, -ax2 * ay, ax2],
        [0, 0, 0, ax, ay, 1, -ay2 * ax, -ay2 * ay, ay2],
        [bx, by, 1, 0, 0, 0, -bx2 * bx, -bx2 * by, bx2],
        [0, 0, 0, bx, by, 1, -by2 * bx, -by2 * by, by2],
        [cx, cy, 1, 0, 0, 0, -cx2 * cx, -cx2 * cy, cx2],
        [0, 0, 0, cx, cy, 1, -cy2 * cx, -cy2 * cy, cy2],
        [dx, dy, 1, 0, 0, 0, -dx2 * dx, -dx2 * dy, dx2],
        [0, 0, 0, dx, dy, 1, -dy2 * dx, -dy2 * dy, dy2],
    ]
    for col in range(8):
        max_row = col
        for row in range(col + 1, 8):
            if abs(rows[row][col]) > abs(rows[max_row][col]):
                max_row = row
        rows[col], rows[max_row] = rows[max_row], rows[col]
        pivot = rows[col][col]
        if abs(pivot) < 1e-10:
            continue
        for j in range(col, 9):
            rows[col][j] /= pivot
        for row in range(8):
            if row == col:
                continue
            factor = rows[row][col]
            for j in range(col, 9):
                rows[row][j] -= factor * rows[col][j]
    return [rows[i][8] for i in range(8)]


def _transform_point(
    coeffs: list[float], x: float, y: float,
) -> tuple[float, float]:
    a, b, c, d, e, f, g, h = coeffs
    denom = g * x + h * y + 1.0
    if abs(denom) < 1e-10:
        denom = 1e-10
    px = (a * x + b * y + c) / denom
    py = (d * x + e * y + f) / denom
    return px, py


def _last_alignment_center(version: int) -> float | None:
    """
    The row and column in modules of the center of the alignment pattern closest to the bottom right
    corner, which lies on the diagonal of the code; codes of version 1 have no alignment pattern.
    """
    positions = ALIGNMENT_POSITIONS[version]
    return positions[-1] + 0.5 if positions else None


def _rings(x: int, y: int, radius: int) -> Iterator[tuple[int, int]]:
    """
    The pixels around the pixel at `x` and `y`, ring by ring outward, up to `radius` pixels away.
    """
    yield x, y
    for distance in range(1, radius + 1):
        for offset in range(-distance, distance):
            yield x + offset, y - distance
            yield x + distance, y + offset
            yield x - offset, y + distance
            yield x - distance, y - offset


def _find_alignment_pattern(
    matrix: BinaryImage,
    gray: Image,
    top_left: FinderPattern,
    top_right: FinderPattern,
    bottom_left: FinderPattern,
    version: int,
) -> tuple[float, float] | None:
    """
    The center of the alignment pattern closest to the bottom right corner. The search begins at the
    pixel where the finder patterns place that center and widens ring by ring up to five modules.
    The first pixel that looks like the center of an alignment pattern and whose runs match its
    profile across both axes gives the center, which is then refined like that of a finder pattern.
    """
    if (center := _last_alignment_center(version)) is None:
        return None
    module = (
        top_left.estimated_module_size
        + top_right.estimated_module_size
        + bottom_left.estimated_module_size
    ) / 3.0
    coeffs = _finder_transform(top_left, top_right, bottom_left, version_size(version))
    px, py = _transform_point(coeffs, center, center)
    height = len(matrix)
    width = len(matrix[0])
    expected = int(module * sum(_ALIGNMENT_PROFILE) + 0.5)
    for x, y in _rings(math.floor(px), math.floor(py), int(module * 5)):
        if not (0 <= y < height and 0 <= x < width and matrix[y][x]):
            continue
        if not _check_alignment_at(matrix, x, y, module):
            continue
        if (vy := _cross_check_vertical(matrix, x, y, expected, _ALIGNMENT_PROFILE)) < 0:
            continue
        if (hx := _cross_check_horizontal(matrix, x, int(vy), expected, _ALIGNMENT_PROFILE)) < 0:
            continue
        return _refine_center(matrix, gray, hx, vy, module, _ALIGNMENT_PROFILE)
    return None


def _check_alignment_at(
    matrix: BinaryImage, cx: int, cy: int, module_size: float = 1.0,
) -> bool:
    """
    Whether the pixel at `cx` and `cy` looks like the center of an alignment pattern: of the pixels
    that hold the middles of the 25 modules around its middle, those of the center and of the outer
    ring are dark and those in the middles of the sides of the inner ring are light. The corners of
    the inner ring are not read, because five of the eight modules around each are dark, so that a
    blur darkens them the most.
    """
    height = len(matrix)
    width = len(matrix[0])
    module = max(1.0, module_size)
    offsets = {step: math.floor(0.5 + step * module) for step in range(-2, 3)}
    for dx in range(-2, 3):
        for dy in range(-2, 3):
            nx, ny = cx + offsets[dx], cy + offsets[dy]
            if nx < 0 or nx >= width or ny < 0 or ny >= height:
                return False
            is_dark = matrix[ny][nx]
            if dx == 0 and dy == 0:
                if not is_dark:
                    return False
            elif abs(dx) == 2 or abs(dy) == 2:
                if not is_dark:
                    return False
            elif abs(dx) + abs(dy) == 1:
                if is_dark:
                    return False
    return True


def _finder_transform(
    top_left: FinderPattern,
    top_right: FinderPattern,
    bottom_left: FinderPattern,
    size: int,
) -> list[float]:
    """
    The transform from module coordinates to pixels that maps the centers of the three finder
    patterns of a code with `size` modules per side to their places in the image, completing them
    to a parallelogram.
    """
    src = [
        (top_left.x, top_left.y),
        (top_right.x, top_right.y),
        (bottom_left.x, bottom_left.y),
        (top_right.x + bottom_left.x - top_left.x, top_right.y + bottom_left.y - top_left.y),
    ]
    dst = [
        (3.5, 3.5),
        (size - 3.5, 3.5),
        (3.5, size - 3.5),
        (size - 3.5, size - 3.5),
    ]
    return _perspective_transform(dst, src)


def _sample_module(matrix: BinaryImage, coeffs: list[float], row: int, col: int) -> bool:
    px, py = _transform_point(coeffs, col + 0.5, row + 0.5)
    ix = int(px)
    iy = int(py)
    return 0 <= iy < len(matrix) and 0 <= ix < len(matrix[0]) and bool(matrix[iy][ix])


def _timing_errors(matrix: BinaryImage, coeffs: list[float], size: int) -> float:
    """
    The share of the modules of the two timing patterns that do not alternate between dark and
    light when the code is sampled with `coeffs` as a code with `size` modules per side.
    """
    span = range(8, size - 8)
    errors = 0
    for index in span:
        dark = index % 2 == 0
        errors += _sample_module(matrix, coeffs, 6, index) != dark
        errors += _sample_module(matrix, coeffs, index, 6) != dark
    return errors / (2 * len(span))


def _choose_version(
    matrix: BinaryImage,
    top_left: FinderPattern,
    top_right: FinderPattern,
    bottom_left: FinderPattern,
) -> int:
    """
    The version estimated from the distances between the finder patterns depends on their module
    size, which binary runs measure a few percent off on blurred images. The timing patterns
    decide between that estimate and the versions next to it.
    """
    estimate = _estimate_version(top_left, top_right, bottom_left)

    def timing_errors(version: int) -> float:
        size = version_size(version)
        coeffs = _finder_transform(top_left, top_right, bottom_left, size)
        return _timing_errors(matrix, coeffs, size)

    neighbors = [version for version in (estimate - 1, estimate + 1) if 1 <= version <= 40]
    return min([estimate, *neighbors], key=timing_errors)


_SUBSTEPS = 5
"""
The number of points per module and axis at which `_read_modules` can read a module.
"""


def _read_modules(matrix: list[bytes], coeffs: list[float], size: int, module: float) -> list[list[bool]]:
    """
    Reads each of the `size` by `size` modules that `coeffs` place in `matrix` as the majority of
    its pixels at those points of a five by five grid over it whose pixels lie wholly inside the
    module, which is `module` pixels wide. A single pixel can be noise, and the pixels at the edges
    of a module share their grey with the modules next to it.
    """
    from PIL import ImageFilter
    from PIL.Image import Resampling, Transform, frombytes
    height = len(matrix)
    width = len(matrix[0])
    dark = frombytes('L', (width, height), b''.join(matrix)).point(lambda value: 255 if value else 0)
    steps = _SUBSTEPS
    a, b, c, d, e, f, g, h = coeffs
    points = dark.transform(
        (size * steps, size * steps),
        Transform.PERSPECTIVE,
        (a / steps, b / steps, c, d / steps, e / steps, f, g / steps, h / steps),
        Resampling.NEAREST,
        fillcolor=0,
    )
    reach = steps * (0.5 - 0.5 / module)
    half = steps // 2
    weights = [
        int(abs(dx) <= reach and abs(dy) <= reach)
        for dy in range(-half, half + 1)
        for dx in range(-half, half + 1)
    ]
    if (count := sum(weights)) > 1:
        points = points.filter(ImageFilter.Kernel((steps, steps), weights, count))
    votes = points.resize((size, size), Resampling.NEAREST).tobytes()
    return [[votes[row * size + col] > 127 for col in range(size)] for row in range(size)]


def _sample_grid(
    matrix: list[bytes],
    top_left: FinderPattern,
    top_right: FinderPattern,
    bottom_left: FinderPattern,
    version: int,
    alignment: tuple[float, float] | None = None,
) -> QRGrid:
    """
    Reads the modules of a code of the given `version` at the places where the three finder
    patterns put them. With the center of the `alignment` pattern closest to the bottom right
    corner, that center takes the place of the fourth corner the finder patterns can only infer.
    """
    size = version_size(version)
    coeffs = _finder_transform(top_left, top_right, bottom_left, size)
    if alignment is not None and (center := _last_alignment_center(version)) is not None:
        src = [
            (top_left.x, top_left.y),
            (top_right.x, top_right.y),
            (bottom_left.x, bottom_left.y),
            alignment,
        ]
        dst = [
            (3.5, 3.5),
            (size - 3.5, 3.5),
            (3.5, size - 3.5),
            (center, center),
        ]
        coeffs = _perspective_transform(dst, src)
    module = (
        top_left.estimated_module_size
        + top_right.estimated_module_size
        + bottom_left.estimated_module_size
    ) / 3.0
    return QRGrid(_read_modules(matrix, coeffs, size, module), version, size)


def locate_qr_codes(image: Image) -> list[QRGrid]:
    gray = image.convert('L')
    matrix = _binarize(gray)
    finders = _find_finder_patterns(matrix)
    if len(finders) < 3:
        return []
    finders = [_refine(matrix, gray, finder) for finder in finders]
    results: list[QRGrid] = []
    triplets = _select_triplets(finders)
    for triplet in triplets:
        top_left, top_right, bottom_left = _order_finders(triplet)
        version = _choose_version(matrix, top_left, top_right, bottom_left)
        try:
            alignment = _find_alignment_pattern(matrix, gray, top_left, top_right, bottom_left, version)
            grid = _sample_grid(matrix, top_left, top_right, bottom_left, version, alignment)
            results.append(grid)
        except Exception:
            continue
    return results


def _select_triplets(
    finders: list[FinderPattern],
) -> list[list[FinderPattern]]:
    if len(finders) == 3:
        return [finders]
    scored: list[tuple[float, list[FinderPattern]]] = []
    n = len(finders)
    for i in range(n):
        for j in range(i + 1, n):
            for k in range(j + 1, n):
                three = [finders[i], finders[j], finders[k]]
                d01 = _distance(three[0], three[1])
                d02 = _distance(three[0], three[2])
                d12 = _distance(three[1], three[2])
                sides = sorted([d01, d02, d12])
                if sides[0] < 1:
                    continue
                ratio = sides[2] / sides[0]
                if ratio > 2.0:
                    continue
                sizes = [f.estimated_module_size for f in three]
                avg_size = sum(sizes) / 3.0
                if avg_size < 0.1:
                    continue
                size_var = sum(
                    (s - avg_size) ** 2 for s in sizes) / avg_size ** 2
                angle_score = abs(ratio - math.sqrt(2))
                score = size_var * 10 + angle_score
                scored.append((score, three))
    scored.sort(key=lambda x: x[0])
    result: list[list[FinderPattern]] = []
    used: set[int] = set()
    for _, triplet in scored:
        ids = set()
        for f in triplet:
            for idx, existing in enumerate(finders):
                if f is existing:
                    ids.add(idx)
        if ids & used:
            continue
        result.append(triplet)
        used |= ids
    if not result and len(finders) >= 3:
        result.append(finders[:3])
    return result
