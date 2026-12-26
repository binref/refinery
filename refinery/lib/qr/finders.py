"""
Finds the finder patterns of codes in a picture. Lines across the picture show where five runs of
pixels have the widths of a finder pattern, and the area around such a place decides whether it is
one and where its center lies.
"""
from __future__ import annotations

import enum
import functools
import heapq
import itertools
import math
import operator

from bisect import bisect_left, bisect_right, insort
from typing import TYPE_CHECKING, Callable, Iterable, Iterator, NamedTuple

from refinery.lib.qr.binarize import rows_of
from refinery.lib.qr.tables import FINDER_SIZE

if TYPE_CHECKING:
    from PIL.Image import Image

STRONG_SUPPORT = 0.34
"""
The least share of the lines through the inner square of a pattern that must cross it cleanly for
the pattern to be trusted.
"""

_FAINT_SUPPORT = 0.12
"""
The least share of clean lines along one axis if those along the other axis make up for it.
"""

_SLANT = 4.5
"""
How many times as wide as high a slanted finder pattern may appear, or the other way around.
"""

_SKEW = 1.6
"""
How many times as wide as high a finder pattern may appear that is not slanted.
"""

_LEAST_WIDTH = 7
"""
The width in pixels of the smallest finder pattern, with one pixel per module.
"""

_WEAK_KEPT = 2000
"""
How many crossings with less than `STRONG_SUPPORT` are kept, the best ones first.
"""

_LOOKS = 240
"""
How many places are looked at when only a limited number of finders is wanted.
"""

_GRID = 21
"""
The width in cells of the grid that the area around a finder pattern is reduced to.
"""

_LEAST_SPAN = 3
"""
The least difference in shades of grey between the dark and the light parts of a finder pattern.
"""

_FIRST_LOOK_SCORE = 0.5
"""
The least likeness to a finder pattern, from 0 to 1, for the first look at an area.
"""

_SECOND_LOOK_SCORE = 0.6
"""
The least likeness to a finder pattern, from 0 to 1, after the area was centred.
"""

_FALLING_SHADES = bytes(range(255, -1, -1))


class Finder(NamedTuple):
    """
    The center of a finder pattern, the width of its modules, all in pixels, and the share of lines
    that crossed it cleanly.
    """
    x: float
    y: float
    module: float
    support: float


class Crossing(NamedTuple):
    """
    The middle and the width of a pattern that lines along one axis crossed, and the share of the
    lines through its inner square that crossed it cleanly.
    """
    x: float
    y: float
    width: float
    support: float


class Seed(NamedTuple):
    """
    A place where a finder pattern may be. The tuples sort by the support first.
    """
    support: float
    x: float
    y: float
    width: float
    height: float


def _patterns_in_line(pixels: bytes) -> tuple[list[tuple[float, int]], list[tuple[float, int]]]:
    """
    The places where five runs in a row have the proportions of a finder pattern, as the middle of
    the third run and the width of all five; those that begin with a dark run, and those that begin
    with a light one.
    """
    edges = []
    add = edges.append
    find = pixels.find
    position = find(1)
    while position >= 0:
        add(position)
        if (position := find(0, position)) < 0:
            break
        add(position)
        position = find(1, position)
    if len(edges) < 5:
        return [], []
    add(len(pixels))
    found = [
        (k, (c + d) / 2, total)
        for k, a, b, c, d, e, f in zip(itertools.count(), edges, edges[1:], edges[2:], edges[3:], edges[4:], edges[5:])
        if (least := 3 * (total := f - a)) < 70 * (b - a) < (most := 17 * total)
        and least < 70 * (c - b) < most
        and least < 70 * (e - d) < most
        and least < 70 * (f - e) < most
        and 3 * least < 70 * (d - c) < 3 * most
        and total >= _LEAST_WIDTH
    ]
    return [(x, n) for k, x, n in found if not k & 1], [(x, n) for k, x, n in found if k & 1]


class _Group:
    """
    Crossings of one pattern by lines next to each other.
    """
    __slots__ = 'place', 'line', 'width', 'count', 'places', 'lines', 'widths', 'until'

    def __init__(self, place: float, line: int, width: int, until: float):
        self.place = place
        self.line = line
        self.width = width
        self.count = 1
        self.places = place
        self.lines = line
        self.widths = width
        self.until = until

    def add(self, place: float, line: int, width: int, until: float):
        self.place = place
        self.line = line
        self.width = width
        self.count += 1
        self.places += place
        self.lines += line
        self.widths += width
        self.until = until


_place_of = operator.attrgetter('place')
_support_of = operator.attrgetter('support')


class _Crossings:
    """
    The crossings of the same pattern by neighbouring lines as one: the mean place along the lines,
    the mean line, the mean width, and the share of the lines through the inner square that crossed
    cleanly. The first two change places if the lines are `turned`. Crossings with less support than
    `least` are dropped.
    """
    def __init__(self, turned: bool, least: float):
        self.turned = turned
        self.least = least
        self._strong: list[Crossing] = []
        self._weak: list[Crossing] = []
        self._live: list[_Group] = []

    def _finish(self, group: _Group):
        count = group.count
        support = count * count * FINDER_SIZE / max(count, 3 * group.widths)
        if support < self.least:
            return
        x, y = group.places / count, group.lines / count + 0.5
        if self.turned:
            x, y = y, x
        crossing = Crossing(x, y, group.widths / count, support)
        if support >= STRONG_SUPPORT:
            self._strong.append(crossing)
            return
        self._weak.append(crossing)
        if len(self._weak) >= 2 * _WEAK_KEPT:
            self._weak.sort(key=_support_of, reverse=True)
            del self._weak[_WEAK_KEPT:]

    def add(self, line: int, hits: list[tuple[float, int]]):
        live = []
        for group in self._live:
            if group.until >= line:
                live.append(group)
            else:
                self._finish(group)
        live.sort(key=_place_of)
        places = [group.place for group in live]
        fresh = []
        for x, width in hits:
            reach, close = (width / 7, width / 5) if width > 10 else (1.5, 2)
            until = line + (width / 3.5 if width > 7 else 2)
            first = bisect_left(places, x - reach)
            for k in range(first, bisect_right(places, x + reach, first)):
                group = live[k]
                if group.line != line and -close <= group.width - width <= close:
                    group.add(x, line, width, until)
                    break
            else:
                fresh.append(_Group(x, line, width, until))
        self._live = live + fresh

    def all(self) -> list[Crossing]:
        for group in self._live:
            self._finish(group)
        self._live.clear()
        return self._strong + self._weak


def crossings(dark: Image, turned: bool = False, least: float = 0.0) -> tuple[list[Crossing], list[Crossing]]:
    """
    Where the rows of a dark/light picture cross finder patterns, for dark patterns on light ground
    and for light patterns on dark ground. To follow the columns of a picture, pass it transposed
    and set `turned`.
    """
    both = _Crossings(turned, least), _Crossings(turned, least)
    last = None
    found = [], []
    for line, row in enumerate(rows_of(dark)):
        if row != last:
            found = _patterns_in_line(row)
            last = row
        for shade, hits in zip(both, found):
            if hits:
                shade.add(line, hits)
    return both[0].all(), both[1].all()


class _Ring(NamedTuple):
    """
    The cells of the grid within a range of distances from its center: a function that picks them,
    their number, and the places of their columns and rows as seen from the center.
    """
    pick: Callable[[bytes], tuple[int, ...]]
    cells: int
    columns: list[float]
    rows: list[float]


def _ring(least: float, most: float) -> _Ring:
    """
    The cells between two distances from the center, which are given in modules.
    """
    middle = (_GRID - 1) / 2
    cells = [
        (row * _GRID + column, column - middle, row - middle)
        for row in range(_GRID)
        for column in range(_GRID)
        if least <= FINDER_SIZE / _GRID * math.hypot(column - middle, row - middle) <= most
    ]
    return _Ring(
        operator.itemgetter(*(k for k, _, _ in cells)),
        len(cells),
        [column for _, column, _ in cells],
        [row for _, _, row in cells],
    )


class _Shape(NamedTuple):
    """
    The parts of a finder pattern that are the same at any rotation: the disc inside of the dark
    square, the ring inside of the light one, and the disc that holds the whole dark square.
    """
    dark: _Ring
    light: _Ring
    core: _Ring


_SHAPES = [
    _Shape(_ring(0, 1.5 * scale), _ring(2.05 * scale, 2.55 * scale), _ring(0, 2.3 * scale))
    for scale in (1.0, 0.85, 0.72)
]


def _look(gray: Image, x: float, y: float, width: float, height: float) -> tuple[float, float, float] | None:
    """
    How much the area around a point looks like the dark square and the light ring of a finder
    pattern at any rotation, and the centre of mass of the dark square.
    """
    from PIL.Image import Resampling, Transform
    left, top, right, bottom = x - width / 2, y - height / 2, x + width / 2, y + height / 2
    if left >= 0 and top >= 0 and right <= gray.width and bottom <= gray.height:
        cells = gray.resize((_GRID, _GRID), Resampling.BOX, (left, top, right, bottom)).tobytes()
    else:
        cells = gray.transform((_GRID, _GRID), Transform.AFFINE, (
            width / _GRID, 0, left, 0, height / _GRID, top), Resampling.BILINEAR, fillcolor=255).tobytes()
    order = sorted(cells)
    dark, light = order[len(order) // 8], order[-len(order) // 8]
    if (span := light - dark) < _LEAST_SPAN:
        return None
    darkness = cells.translate(bytes((span,)) * dark + _FALLING_SHADES[255 - span:255] + bytes(256 - light))
    score = 0.0
    core = _SHAPES[0].core
    for shape in _SHAPES:
        inner = sum(shape.dark.pick(darkness)) / (span * shape.dark.cells)
        outer = sum(shape.light.pick(darkness)) / (span * shape.light.cells)
        if (value := min(inner, 1 - outer)) > score:
            score, core = value, shape.core
    if score < _FIRST_LOOK_SCORE:
        return None
    weights = core.pick(darkness)
    mass = sum(weights)
    dx = sum(map(operator.mul, weights, core.columns)) / mass
    dy = sum(map(operator.mul, weights, core.rows)) / mass
    return score, x + dx * width / _GRID, y + dy * height / _GRID


def settle(gray: Image, seed: Seed) -> Finder | None:
    """
    The dark finder pattern at this place, if the area there looks like one.
    """
    if (first := _look(gray, seed.x, seed.y, seed.width, seed.height)) is None:
        return None
    if (again := _look(gray, first[1], first[2], seed.width, seed.height)) is None:
        return None
    score, x, y = again
    if score < _SECOND_LOOK_SCORE:
        return None
    return Finder(x, y, math.sqrt(seed.width * seed.height) / FINDER_SIZE, seed.support)


class Evidence(enum.Enum):
    """
    What must speak for a finder pattern before its area is looked at.
    """
    CROSSED = enum.auto()
    """
    Rows and columns cross in its middle.
    """
    SLANTED = enum.auto()
    """
    Rows and columns cross in its middle, but one of them may be wider or crossed less cleanly.
    """
    ANY = enum.auto()
    """
    Rows or columns alone are enough.
    """


class FinderSearch:
    """
    The dark finder patterns of one picture, given what its rows and its columns crossed.
    """
    def __init__(self, gray: Image, rows: list[Crossing], columns: list[Crossing]):
        self.gray = gray
        self.rows = rows
        self.columns = columns
        self._settled: dict[tuple[float, float, float, float], Finder | None] = {}

    @functools.cached_property
    def _crossed(self) -> list[Seed]:
        return sorted(self._pairs(STRONG_SUPPORT, _SKEW), reverse=True)

    @functools.cached_property
    def _slanted(self) -> list[Seed]:
        return sorted(self._pairs(_FAINT_SUPPORT, _SLANT, slanted=True), reverse=True)

    @functools.cached_property
    def _single(self) -> list[Seed]:
        return sorted((
            Seed(min(1.0, crossing.support) / 2, crossing.x, crossing.y, crossing.width, crossing.width)
            for crossing in itertools.chain(self.rows, self.columns)
        ), reverse=True)

    def _seeds(self, evidence: Evidence) -> Iterable[Seed]:
        if evidence is Evidence.CROSSED:
            return self._crossed
        if evidence is Evidence.SLANTED:
            return self._slanted
        return heapq.merge(self._crossed, self._single, reverse=True)

    def _pairs(self, least: float, skew: float, slanted: bool = False) -> Iterator[Seed]:
        """
        Rows and columns that cross in the middle of the same pattern. The share of lines that
        cross cleanly counts both ways together, because a slant that lowers one raises the other.
        """
        columns = sorted(column for column in self.columns if column.support >= least)
        places = [column.x for column in columns]
        for row in self.rows:
            if row.support < least:
                continue
            reach = max(1.5, row.width * 0.28)
            for k in range(bisect_left(places, row.x - reach), bisect_right(places, row.x + reach)):
                column = columns[k]
                width, height = row.width, column.width
                if not slanted:
                    width = height = (width + height) / 2
                if (
                    abs(column.y - row.y) <= max(1.5, height * 3 / 14)
                    and abs(column.x - row.x) <= max(1.5, width * 3 / 14)
                    and max(row.width, column.width) <= skew * min(row.width, column.width)
                    and (support := math.sqrt(row.support * column.support)) >= STRONG_SUPPORT
                ):
                    yield Seed(min(1.0, support), row.x, column.y, row.width, column.width)

    def finders(
        self,
        evidence: Evidence,
        skip: Callable[[float, float], bool],
        limit: int | None = None,
    ) -> list[Finder]:
        """
        The finder patterns that this evidence speaks for, the best first, except for those at the
        places to `skip`.
        """
        return self._distinct(self._seeds(evidence), skip, limit)

    def any_finder(self, skip: Callable[[float, float], bool]) -> bool:
        """
        Whether there is any finder pattern that is not at a place to `skip`.
        """
        return any(self._distinct(seeds, skip, 1) for seeds in (self._single, self._slanted))

    def _distinct(
        self,
        seeds: Iterable[Seed],
        skip: Callable[[float, float], bool],
        limit: int | None,
    ) -> list[Finder]:
        found: list[Finder] = []
        places: list[tuple[float, Finder]] = []
        looks = 0
        for seed in seeds:
            if limit is not None and (len(found) >= limit or looks >= _LOOKS):
                break
            x, y = seed.x, seed.y
            size = math.sqrt(seed.width * seed.height) / FINDER_SIZE
            near = range(bisect_left(places, (x - 3 * size,)), bisect_right(places, (x + 3 * size,)))
            if any(
                math.hypot(other.x - x, other.y - y) < 2 * other.module
                and size < 1.5 * other.module
                and other.module < 1.5 * size
                for _, other in map(places.__getitem__, near)
            ):
                continue
            if skip(x, y):
                continue
            looks += 1
            if (key := seed[1:]) not in self._settled:
                self._settled[key] = settle(self.gray, seed)
            if (finder := self._settled[key]) is not None:
                finder = finder._replace(support=seed.support)
                found.append(finder)
                insort(places, (finder.x, finder))
        return found
