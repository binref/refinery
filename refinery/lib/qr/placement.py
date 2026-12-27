"""
Offers guesses where the modules of a code lie, given three finder patterns, and reads the modules
of such a guess. What to guess first and when to stop is up to `refinery.lib.qr.reader`.
"""
from __future__ import annotations

import abc
import functools
import itertools
import math
import operator
import re

from bisect import bisect_right
from typing import TYPE_CHECKING, Callable, NamedTuple

from refinery.lib.qr.decode import bits_of
from refinery.lib.qr.grouping import Corners
from refinery.lib.qr.tables import (
    ALIGNMENT_POSITIONS,
    FINDER_SIZE,
    TIMING_LINE,
    fixed_modules,
    size_version,
    version_size,
)

if TYPE_CHECKING:
    from PIL.Image import Image, Resampling

Weights = tuple[float, float, float]

UPRIGHT: Weights = (1.0, 1.0, 1.0)
"""
The weights of the three finders of a code that is seen straight from the front.
"""

_FINDER_CENTER = FINDER_SIZE / 2
"""
The distance of the center of a finder pattern from the sides of the code, in modules.
"""

_LARGEST_VERSION = max(ALIGNMENT_POSITIONS)

_LEAST_WARPED_VERSION = 7
"""
The smallest version with more than one alignment pattern.
"""

_VERSION_REACH = 0.12
"""
How far the size of a code may be from the estimate, as a share of the estimate.
"""

_VERSIONS_KEPT = 2
"""
How many sizes of a code are offered for the same three finders.
"""

_POINTS = 5
"""
How many points along each axis are read from a module.
"""

_AREA = 15
"""
The width in modules of the area in which an alignment pattern is looked for.
"""

_PHASES = 4
"""
How many steps per module the search for an alignment pattern takes along each axis.
"""

_ALIGNMENT_WEIGHTS = [
    1 if max(abs(row), abs(column)) != 1 else -2 for row in range(-2, 3) for column in range(-2, 3)
]
"""
What a dark module adds to the score of an alignment pattern around the middle one. The 17 dark ones
add up to 17, and the 8 light ones to -16.
"""

_ALIGNMENT_SCALE = 34
"""
The sum of all weights in which dark is 255 is divided by this, so a perfect score is 255.
"""

_ALIGNMENT_LEAST = 185
"""
The least score of a place that may be an alignment pattern. A place without one scores 128.
"""

_ALIGNMENT_CLEAR = 215
"""
The least score of an alignment pattern that moves the modules around it.
"""

_ALIGNMENT_CERTAIN = 240
"""
The score from which on an alignment pattern is not looked for elsewhere.
"""

_ALIGNMENT_TIE = 6
"""
Places next to the best one are averaged with it if they score at most this much less.
"""

_FIT_LEAST = 0.7
"""
The share of spots in the fixed modules that must be right before a placement is worth a fit.
"""

_FIT_SHIFTS = (0.0, -0.3, 0.3)
"""
The spots in each fixed module that a fit compares, as distances from its center in modules.
"""

_EDGE = 64
"""
How many pixels beyond the edge of a picture have the shade of the nearest one in it.
"""

_HIGH_SCORES = re.compile(b'[%c-\xFF]' % _ALIGNMENT_LEAST)

_AREA_PLACES = [
    (
        column % _AREA + (column // _AREA + 0.5) / _PHASES,
        row % _AREA + (row // _AREA + 0.5) / _PHASES,
    ) if 2 <= column % _AREA < _AREA - 2 and 2 <= row % _AREA < _AREA - 2 else None
    for row in range(_AREA * _PHASES)
    for column in range(_AREA * _PHASES)
]
"""
The column and the row in modules that each pixel of the tiled scores in `_alignment_patterns`
stands for, or nothing where the pattern would reach over the edge of a tile.
"""

_ANY_SHADE = bytes([0] + [1] * 255)
_MOST_OF_MODULE = bytes([0] * 128 + [1] * 128)
_MOST_OF_MIDDLE = bytes([0] * 46 + [1] * 210)
"""
The mean over the 25 points of a module is at least 51 if five of the nine in its middle are dark.
"""


def with_repeated_edges(gray: Image, count: int = _EDGE) -> Image:
    """
    The picture with its outermost pixels repeated `count` times on every side.
    """
    from PIL.Image import new
    across, down = (
        ((0, 1, 0, count), (0, side, count, side), (side - 1, side, side + count, count)) for side in gray.size
    )
    result = new('L', (gray.width + 2 * count, gray.height + 2 * count))
    for left, right, x, width in across:
        for top, bottom, y, height in down:
            result.paste(gray.crop((left, top, right, bottom)).resize((width, height)), (x, y))
    return result


class Layout(abc.ABC):
    """
    Where each module of a code lies in a picture.
    """
    corners: Corners
    size: int

    @abc.abstractmethod
    def at(self, column: float, row: float) -> tuple[float, float]:
        """
        The point of the picture that lies this many modules from the corner of the code.
        """

    @abc.abstractmethod
    def _straightened(self, image: Image, resample: Resampling, edge: int = 0) -> Image:
        """
        The code alone, seen from the front, with `_POINTS` pixels per module. The image may have an
        `edge` around the picture.
        """

    def sampled(self, dark: Image, middles: bool) -> bytes:
        """
        The modules as one byte each: what most points of the module are, or, for `middles`, most of
        the nine in its middle. The outer points are left out as well when modules are too small.
        The dark parts of the picture must be 255.
        """
        from PIL import ImageChops
        from PIL.Image import Resampling
        size = self.size
        points = self._straightened(dark, Resampling.NEAREST)
        module = max(1.0, sum(finder.module for finder in self.corners) / 3)
        reach = 1 if middles else int(_POINTS * (0.5 - 0.5 / module))
        if reach == 0:
            return points.resize((size, size), Resampling.NEAREST).tobytes().translate(_MOST_OF_MODULE)
        if reach == 1:
            points = ImageChops.darker(points, _middles(size))
        enough = _MOST_OF_MIDDLE if reach == 1 else _MOST_OF_MODULE
        return points.reduce(_POINTS).tobytes().translate(enough)

    def shaded(self, gray: Image, sharpen: bool) -> bytes:
        """
        The modules as one byte each, by their mean shade: dark when it is nearer to the darkest
        than to the lightest module around. With `sharpen`, what a blur took from the modules
        next to each one is given back first. Paper beside the code counts as being as light as the
        lightest module nearby. The picture must have repeated edges, so that a module that the edge
        cuts keeps its shade.
        """
        from PIL import ImageChops, ImageFilter
        means = self._mean_shades(gray)
        if sharpen:
            framed = with_repeated_edges(means.filter(ImageFilter.MaxFilter(5)), 1)
            framed.paste(means, (1, 1))
            framed = framed.filter(ImageFilter.Kernel((3, 3), [-1, -3, -1, -3, 32, -3, -1, -3, -1], 16))
            means = framed.crop((1, 1, self.size + 1, self.size + 1))
        darkest = means.filter(ImageFilter.MinFilter(5))
        lightest = means.filter(ImageFilter.MaxFilter(5))
        middle = ImageChops.add(darkest, lightest, 2)
        return ImageChops.subtract(middle, means).tobytes().translate(_ANY_SHADE)

    def _mean_shades(self, gray: Image) -> Image:
        from PIL import ImageFilter
        from PIL.Image import Resampling
        if self._means is None:
            points = self._straightened(gray, Resampling.BILINEAR, _EDGE)
            points = points.filter(ImageFilter.Kernel((3, 3), [1] * 9, 9))
            self._means = points.resize((self.size, self.size), Resampling.NEAREST)
        return self._means

    _means: Image | None = None


@functools.lru_cache(maxsize=16)
def _middles(size: int) -> Image:
    """
    White at the nine points in the middle of each module.
    """
    from PIL.Image import frombytes
    row = b'\0\xFF\xFF\xFF\0' * size
    edge = bytes(len(row))
    return frombytes('L', (size * _POINTS, size * _POINTS), (edge + row * 3 + edge) * size)


class Placement(Layout):
    """
    The modules lie on a plane that is given by the centers of the three finder patterns with a
    weight each. The weight is the denominator of the projection at that center, and equal weights
    place the code as a parallelogram. The best agreement of any grid that was read here with the
    modules that every code has is kept to tell which placements are worth more work.
    """

    def __init__(self, corners: Corners, size: int, weights: Weights = UPRIGHT):
        a, b, c = corners
        u, v, w = weights
        self.corners = corners
        self.size = size
        self.best_agreement = 0.0
        span = size - FINDER_SIZE
        start = _FINDER_CENTER / span
        self.rows = [
            ((q - p) / span, (r - p) / span, p - (q - p) * start - (r - p) * start)
            for p, q, r in ((a.x * u, b.x * v, c.x * w), (a.y * u, b.y * v, c.y * w), (u, v, w))
        ]
        self.valid = self.rows[2][2] > 1e-6

    @functools.cached_property
    def coefficients(self) -> tuple[float, float, float, float, float, float, float, float]:
        """
        The projection from modules to the picture as Pillow expects it.
        """
        (a, b, c), (d, e, f), (g, h, i) = self.rows
        return a / i, b / i, c / i, d / i, e / i, f / i, g / i, h / i

    def at(self, column: float, row: float) -> tuple[float, float]:
        (a, b, c), (d, e, f), (g, h, i) = self.rows
        w = g * column + h * row + i
        return (a * column + b * row + c) / w, (d * column + e * row + f) / w

    def through(self, x: float, y: float, module: float) -> Placement | None:
        """
        The placement with the same finders that puts the point `module` rows and columns from the
        corner at the given place.
        """
        a, b, c = self.corners
        det = (b.x - a.x) * (c.y - a.y) - (c.x - a.x) * (b.y - a.y)
        if not det:
            return None
        q = ((x - a.x) * (c.y - a.y) - (c.x - a.x) * (y - a.y)) / det
        r = ((b.x - a.x) * (y - a.y) - (x - a.x) * (b.y - a.y)) / det
        s = (module - _FINDER_CENTER) / (self.size - FINDER_SIZE)
        weights = (1 - q - r) / (1 - 2 * s), q / s, r / s
        if min(weights) <= 0:
            return None
        placed = Placement(self.corners, self.size, weights)
        return placed if placed.valid else None

    def covers(self, x: float, y: float) -> bool:
        """
        Whether a point of the picture lies on the code.
        """
        corners, (left, top, right, bottom) = self._outline
        if not (left <= x <= right and top <= y <= bottom):
            return False
        sides = {
            (b[0] - a[0]) * (y - a[1]) > (b[1] - a[1]) * (x - a[0])
            for a, b in zip(corners, corners[1:] + corners[:1])
        }
        return len(sides) == 1

    @functools.cached_property
    def _outline(self) -> tuple[list[tuple[float, float]], tuple[float, float, float, float]]:
        """
        The corners of the code, and the box around them.
        """
        size = self.size
        corners = [self.at(column, row) for column, row in ((0, 0), (size, 0), (size, size), (0, size))]
        across, down = zip(*corners)
        return corners, (min(across), min(down), max(across), max(down))

    def _straightened(self, image: Image, resample: Resampling, edge: int = 0) -> Image:
        from PIL.Image import Transform
        a, b, c, d, e, f, g, h = self.coefficients
        side = (self.size * _POINTS, self.size * _POINTS)
        plane = (
            (a + edge * g) / _POINTS,
            (b + edge * h) / _POINTS,
            c + edge,
            (d + edge * g) / _POINTS,
            (e + edge * h) / _POINTS,
            f + edge,
        )
        if g == h == 0:
            return image.transform(side, Transform.AFFINE, plane, resample, fillcolor=0)
        return image.transform(side, Transform.PERSPECTIVE, (*plane, g / _POINTS, h / _POINTS), resample, fillcolor=0)


def _tolerance(count: int) -> float:
    """
    The share of wrong ones among `count` timing modules from which on a placement is given up:
    a placement that is wrong gets half of them wrong on average.
    """
    return 0.3 + 0.5 / math.sqrt(count)


def _timing_rows(
    dark: Image,
    corner: Weights,
    other: Weights,
    third: Weights,
    sizes: range,
) -> bytes:
    """
    The modules between two finder patterns that alternate, one row for each of the sizes. The
    finder patterns are given as products with their weight, followed by the weight. The place in
    the picture is a quotient of two functions that are linear in the number of the module and in
    the size, so one projection finds all rows.
    """
    from PIL.Image import Resampling, Transform
    span = sizes[0] - FINDER_SIZE
    first = FINDER_SIZE + 1 - _FINDER_CENTER
    aside = TIMING_LINE + 0.5 - _FINDER_CENTER
    (a, b, c), (d, e, f), (g, h, i) = (
        (q - p, 4 * p, p * (span - 2) + first * (q - p) + aside * (r - p))
        for p, q, r in zip(corner, other, third)
    )
    if i <= 0:
        return b''
    side = _timing_count(sizes[-1]), len(sizes)
    plane = a / i, b / i, c / i, d / i, e / i, f / i, g / i, h / i
    return dark.transform(side, Transform.PERSPECTIVE, plane, Resampling.NEAREST, fillcolor=0).tobytes()


def _timing_count(size: int) -> int:
    return size - 2 * (FINDER_SIZE + 1)


def _timing_errors(dark: Image, corners: Corners, sizes: range, weights: Weights) -> list[float]:
    """
    The share of timing modules that are wrong for each of the sizes, or 1 if it is above the
    tolerance.
    """
    shared, right, below = ((f.x * w, f.y * w, w) for f, w in zip(corners, weights))
    across = _timing_rows(dark, shared, right, below, sizes)
    down = _timing_rows(dark, shared, below, right, sizes)
    result = []
    width = _timing_count(sizes[-1])
    for k, size in enumerate(sizes):
        count = _timing_count(size)
        errors = 0
        for seen in (across, down):
            line = seen[k * width:k * width + count]
            errors += line[::2].count(0) + count // 2 - line[1::2].count(0)
        count *= 2
        result.append(errors / count if errors < count * _tolerance(count) else 1.0)
    return result


def _of_likely_sizes(dark: Image, corners: Corners, weights: Weights, timed: bool) -> list[Placement]:
    """
    Placements for the sizes of a code whose timing patterns show, the best first, or, if they are
    not `timed`, for the one size that agrees best with the finders.
    """
    a, b, c = corners
    area = abs((b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x))
    module = (a.module * b.module * c.module) ** (1 / 3)
    estimate = (math.sqrt(area) / module - version_size(0) + FINDER_SIZE) / 4
    reach = max(1.0, _VERSION_REACH * (estimate + 4))
    first = max(1, math.floor(estimate - reach))
    last = min(_LARGEST_VERSION, math.ceil(estimate + reach))
    sizes = [
        size for size in map(version_size, range(first, last + 1))
        if Placement(corners, size, weights).valid
    ]
    if not sizes:
        return []
    sizes = range(sizes[0], sizes[-1] + 1, 4)

    def distance(size: int) -> float:
        return abs((size - version_size(0)) / 4 - estimate)

    if not timed:
        return [Placement(corners, min(sizes, key=distance), weights)]
    ranked = sorted(
        (errors, distance(size), size)
        for size, errors in zip(sizes, _timing_errors(dark, corners, sizes, weights))
        if errors < 1
    )
    return [Placement(corners, size, weights) for _, _, size in ranked[:_VERSIONS_KEPT]]


def placements(dark: Image, corners: Corners, tilted: bool = False, timed: bool = True) -> list[Placement]:
    """
    Where a code with these finders may lie, the best guess first. If `tilted` is set, the sizes of
    the finders tell which of them is farther away. Only sizes whose timing patterns show are offered,
    unless `timed` is off. The dark parts of the picture must be 255.
    """
    weights = UPRIGHT
    if tilted:
        nearest, right, below = ((f.module / corners.shared.module) ** (-2 / 3) for f in corners)
        weights = nearest, right, below
    result = []
    for place in _of_likely_sizes(dark, corners, weights, timed):
        if (better := _aligned(dark, place)) is not None:
            result.append(better)
        result.append(place)
    return result


class _Match(NamedTuple):
    """
    A place that looks like an alignment pattern: its score, and its distance from the corner of
    the code in modules.
    """
    score: float
    column: float
    row: float


def _alignment_patterns(
    dark: Image,
    place: Placement,
    column: float,
    row: float,
    shift: tuple[float, float] = (0.0, 0.0),
) -> list[_Match]:
    """
    Where the straightened area around a module looks like an alignment pattern by area. The area is
    moved in the picture by `shift`. It is read with `_PHASES` pixels per module, and then cut into
    tiles which each hold every pixel of the same phase, so that one filter compares all places.
    """
    from PIL import ImageFilter
    from PIL.Image import Resampling, Transform, frombytes
    left, top = column - _AREA / 2, row - _AREA / 2
    (a, b, c), (d, e, f), (g, h, i) = place.rows
    a, b, c = a + shift[0] * g, b + shift[0] * h, c + shift[0] * i
    d, e, f = d + shift[1] * g, e + shift[1] * h, f + shift[1] * i
    z = g * left + h * top + i
    if z <= 0:
        return []
    s = 1 / _PHASES
    side = _AREA * _PHASES
    plane = (
        a * s / z,
        b * s / z,
        (a * left + b * top + c) / z,
        d * s / z,
        e * s / z,
        (d * left + e * top + f) / z,
        g * s / z,
        h * s / z,
    )
    area = dark.transform((side, side), Transform.PERSPECTIVE, plane, Resampling.BILINEAR, fillcolor=0)
    pixels = area.filter(ImageFilter.BoxBlur(1)).tobytes()
    tiles = frombytes('L', (side, side), b''.join([
        pixels[line * side + across:(line + 1) * side:_PHASES]
        for down in range(_PHASES)
        for line in range(down, side, _PHASES)
        for across in range(_PHASES)
    ]))
    scores = tiles.filter(ImageFilter.Kernel((5, 5), _ALIGNMENT_WEIGHTS, _ALIGNMENT_SCALE, 128)).tobytes()
    return [
        _Match(scores[match.start()], left + at[0], top + at[1])
        for match in _HIGH_SCORES.finditer(scores)
        if (at := _AREA_PLACES[match.start()]) is not None
    ]


def _nearest_alignment_pattern(matches: list[_Match], column: float, row: float, pull: float) -> _Match | None:
    """
    The best match, where being a module away from the given place costs `pull` points of the score.
    """
    if not matches:
        return None
    _, best = max((m.score - pull * max(abs(m.column - column), abs(m.row - row)), m) for m in matches)
    near = [
        m for m in matches
        if m.score >= best.score - _ALIGNMENT_TIE
        and max(abs(m.column - best.column), abs(m.row - best.row)) < 1
    ]
    return _Match(best.score, sum(m.column for m in near) / len(near), sum(m.row for m in near) / len(near))


def _aligned(dark: Image, place: Placement) -> Placement | None:
    """
    The placement that puts the last alignment pattern where the straightened image matches it
    best by area.
    """
    if not (centers := ALIGNMENT_POSITIONS[size_version(place.size)]):
        return None
    center = centers[-1] + 0.5
    match = _nearest_alignment_pattern(_alignment_patterns(dark, place, center, center), center, center, 2)
    if match is None:
        return None
    return place.through(*place.at(match.column, match.row), center)


class Warp(Layout):
    """
    A placement whose modules are moved so that each alignment pattern lies where it was found. A
    pattern is looked for from where its neighbours were found, and modules between the patterns
    are moved by the mean of the four around them.
    """
    def __init__(self, dark: Image, place: Placement):
        self.place = place
        self.corners = place.corners
        self.size = place.size
        self._lines = [center + 0.5 for center in ALIGNMENT_POSITIONS[size_version(place.size)]]
        last = len(self._lines) - 1
        self._moved = {(0, 0): (0.0, 0.0), (last, 0): (0.0, 0.0), (0, last): (0.0, 0.0)}
        self.searched = (last + 1) ** 2
        self.wanted = self.searched - len(self._moved)
        self.found = 0
        for i, j in sorted(itertools.product(range(last + 1), repeat=2), key=sum):
            if (i, j) not in self._moved:
                self._moved[i, j] = self._search(dark, i, j)

    def _guesses(self, i: int, j: int) -> list[tuple[float, float]]:
        """
        How far the alignment pattern in this column and row of patterns may have moved, given how
        far its neighbours have moved.
        """
        moved = self._moved
        guesses = []
        if i and j:
            (a, b), (c, d), (e, f) = moved[i - 1, j], moved[i, j - 1], moved[i - 1, j - 1]
            guesses.append((a + c - e, b + d - f))
        for before, second in (((i - 1, j), (i - 2, j)), ((i, j - 1), (i, j - 2))):
            if second in moved:
                (a, b), (c, d) = moved[before], moved[second]
                guesses.append((2 * a - c, 2 * b - d))
        guesses.extend(moved[before] for before in ((i - 1, j), (i, j - 1)) if before in moved)
        return guesses[:3]

    def _search(self, dark: Image, i: int, j: int) -> tuple[float, float]:
        column, row = self._lines[i], self._lines[j]
        guesses = self._guesses(i, j)
        u, v = self.place.at(column, row)
        best = None
        score = _ALIGNMENT_CLEAR - 1
        for shift in guesses:
            matches = _alignment_patterns(dark, self.place, column, row, shift)
            match = _nearest_alignment_pattern(matches, column, row, 8)
            if match is None or match.score <= score:
                continue
            x, y = self.place.at(match.column, match.row)
            best = x + shift[0] - u, y + shift[1] - v
            if match.score >= _ALIGNMENT_CERTAIN:
                break
            score = match.score + 5
        if best is None:
            return guesses[0]
        self.found += 1
        return best

    def at(self, column: float, row: float) -> tuple[float, float]:
        lines = self._lines
        moved = self._moved
        i = min(max(bisect_right(lines, column) - 1, 0), len(lines) - 2)
        j = min(max(bisect_right(lines, row) - 1, 0), len(lines) - 2)
        u = (column - lines[i]) / (lines[i + 1] - lines[i])
        v = (row - lines[j]) / (lines[j + 1] - lines[j])
        x, y = self.place.at(column, row)
        for share, (dx, dy) in (
            ((1 - u) * (1 - v), moved[i, j]),
            (u * (1 - v), moved[i + 1, j]),
            ((1 - u) * v, moved[i, j + 1]),
            (u * v, moved[i + 1, j + 1]),
        ):
            x += share * dx
            y += share * dy
        return x, y

    def _straightened(self, image: Image, resample: Resampling, edge: int = 0) -> Image:
        from PIL.Image import Transform
        lines = [*range(0, self.size, 6), self.size]
        nodes = {(u, v): (x + edge, y + edge) for u in lines for v in lines for x, y in (self.at(u, v),)}
        mesh = [
            (
                (left * _POINTS, top * _POINTS, right * _POINTS, bottom * _POINTS),
                (*nodes[left, top], *nodes[left, bottom], *nodes[right, bottom], *nodes[right, top]),
            )
            for left, right in zip(lines, lines[1:])
            for top, bottom in zip(lines, lines[1:])
        ]
        side = self.size * _POINTS
        return image.transform((side, side), Transform.MESH, mesh, resample, fillcolor=0)


def can_warp(place: Placement) -> bool:
    """
    Whether a code has more alignment patterns than the last one.
    """
    return size_version(place.size) >= _LEAST_WARPED_VERSION


class _FixedModules(NamedTuple):
    """
    A function that picks the modules from a grid that are the same in every code of its size, a
    number with one binary digit for the shade of each, and how many there are.
    """
    pick: Callable[[bytes], tuple[int, ...]]
    shades: int
    total: int


@functools.lru_cache(maxsize=40)
def _fixed(size: int) -> _FixedModules:
    modules = list(fixed_modules(size))
    return _FixedModules(
        operator.itemgetter(*(row * size + column for row, column, _ in modules)),
        bits_of(dark for _, _, dark in modules),
        len(modules),
    )


def agreement(grid: bytes, size: int) -> float:
    """
    The share of the modules that are the same in every code of this size which the grid has right.
    """
    fixed = _fixed(size)
    return 1 - (bits_of(fixed.pick(grid)) ^ fixed.shades).bit_count() / fixed.total


def _matching_spots(dark: Image, place: Placement, least: int = 0) -> int:
    """
    How many of three spots in each of the modules that are the same in every code of this size are
    right, or 0 if they are not more than `least`.
    """
    from PIL.Image import Resampling, Transform
    size = place.size
    a, b, c, d, e, f, g, h = place.coefficients
    fixed = _fixed(size)
    left = len(_FIT_SHIFTS) * fixed.total - least
    for shift in _FIT_SHIFTS:
        w = 1 + shift * (g + h)
        plane = (
            a / w,
            b / w,
            (c + shift * (a + b)) / w,
            d / w,
            e / w,
            (f + shift * (d + e)) / w,
            g / w,
            h / w,
        )
        seen = dark.transform((size, size), Transform.PERSPECTIVE, plane, Resampling.NEAREST, fillcolor=0)
        left -= (bits_of(fixed.pick(seen.tobytes())) ^ fixed.shades).bit_count()
        if left <= 0:
            return 0
    return left + least


def nearly_fits(dark: Image, place: Placement) -> bool:
    """
    Whether enough of the fixed modules show for `fitted` to have a chance, but not all of them.
    """
    count = len(_FIT_SHIFTS) * _fixed(place.size).total
    return _FIT_LEAST * count <= _matching_spots(dark, place) < count


def fitted(dark: Image, place: Placement) -> Placement | None:
    """
    The placement near the given one that agrees best with the modules that are the same in every
    code of this size, or nothing if none is better. The three finders and the point opposite of the
    shared one are moved in turn, in steps that get smaller.
    """
    best = first = _matching_spots(dark, place)
    module = place.corners.shared.module
    far = place.size - _FINDER_CENTER
    points = [(finder.x, finder.y) for finder in place.corners]
    points.append(place.at(far, far))
    for step in (0.4, 0.2, 0.1):
        reach = step * module
        for k in range(len(points)):
            for dx, dy in ((reach, 0), (-reach, 0), (0, reach), (0, -reach)):
                moved = points.copy()
                moved[k] = points[k][0] + dx, points[k][1] + dy
                corners = Corners(
                    *(finder._replace(x=x, y=y) for finder, (x, y) in zip(place.corners, moved))
                )
                trial = Placement(corners, place.size).through(*moved[-1], far)
                if trial is not None and (value := _matching_spots(dark, trial, best)) > best:
                    best, place, points = value, trial, moved
    return place if best > first else None
