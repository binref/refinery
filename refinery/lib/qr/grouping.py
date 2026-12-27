"""
Decides which three finder patterns may be the corners of one code.
"""
from __future__ import annotations

import itertools
import math

from bisect import insort
from typing import TYPE_CHECKING, Iterable, Iterator, NamedTuple

from refinery.lib.qr.finders import Finder, Seed, settle
from refinery.lib.qr.tables import FINDER_SIZE

if TYPE_CHECKING:
    from PIL.Image import Image

_BEST = 12
"""
Among this many finders with the most support, every three are combined.
"""

_NEAR = 10
"""
How many of its nearest neighbours of similar size each finder is combined with.
"""

_IMPLYING = 8
"""
Among this many finders, every two are asked where the third would be.
"""

_NEAR_SIZE_RATIO = 1.7
"""
How many times as large as a finder its nearest neighbours may be, or the other way around. Among
codes of different size, a wider range would let finders of other codes take the places of its own.
"""

_SIZE_RATIO = 2.4
"""
How many times as large as another finder of the same code a finder may appear.
"""

_IMPLYING_SIZE_RATIO = 1.5
"""
How many times as large as the other a finder may be if the two are to imply a third.
"""

_LEAST_SIDE = 1.2
"""
The least distance between two finders of a code, in widths of a finder.
"""

_IMPLYING_LEAST_SIDE = 1.4
"""
The least distance between two finders that are to imply a third, in widths of a finder.
"""


class Corners(NamedTuple):
    """
    The finder in the corner that two sides of a code share, and those at the ends of these sides.
    """
    shared: Finder
    right: Finder
    below: Finder


class _Shape(NamedTuple):
    """
    How far the sides of a code may be from those of a square: how many times as long as the other
    one side may be, and the least sine of the angle between them.
    """
    ratio: float
    sine: float


_UPRIGHT = _Shape(1.7, 0.87)
_SKEWED = _Shape(2.6, 0.55)


def _neighbours(finders: list[Finder]) -> Iterator[tuple[Finder, Finder, Finder]]:
    """
    Every three finders of which two are among the nearest of similar size to the third. The search
    for neighbours stops at the first that is too far along one axis, so that its cost is linear for
    finders that are spread over a picture.
    """
    seen = set()
    best = sorted(range(len(finders)), key=lambda k: -finders[k].support)[:_BEST]
    for key in itertools.combinations(sorted(best), 3):
        seen.add(key)
        i, j, k = key
        yield finders[i], finders[j], finders[k]
    if len(finders) <= len(best):
        return
    order = sorted(range(len(finders)), key=lambda k: finders[k].x)
    for at, i in enumerate(order):
        finder = finders[i]
        near: list[tuple[float, int]] = []
        for way in (range(at - 1, -1, -1), range(at + 1, len(order))):
            for n in way:
                other = finders[order[n]]
                dx = abs(other.x - finder.x)
                if len(near) == _NEAR and dx > near[-1][0]:
                    break
                if other.module < _NEAR_SIZE_RATIO * finder.module and finder.module < _NEAR_SIZE_RATIO * other.module:
                    insort(near, (math.hypot(dx, other.y - finder.y), order[n]))
                    del near[_NEAR:]
        for (_, j), (_, k) in itertools.combinations(near, 2):
            key = tuple(sorted((i, j, k)))
            if key not in seen:
                seen.add(key)
                a, b, c = key
                yield finders[a], finders[b], finders[c]


def _corners(three: tuple[Finder, Finder, Finder], shape: _Shape) -> Iterator[tuple[float, Corners]]:
    """
    The orders in which three finders may be the corners of a code, with a penalty that grows with
    the distance from a square. The area of a finder follows from its extent along both axes and
    from the directions of the sides of the code, which are the directions of its own sides.
    """
    sizes = [finder.module for finder in three]
    smallest, largest = min(sizes), max(sizes)
    if largest > _SIZE_RATIO * smallest:
        return
    support = sum(finder.support for finder in three)
    for k in range(3):
        shared, right, below = three[k], three[k - 2], three[k - 1]
        ax, ay = right.x - shared.x, right.y - shared.y
        bx, by = below.x - shared.x, below.y - shared.y
        if (cross := ax * by - ay * bx) < 0:
            right, below, ax, ay, bx, by, cross = below, right, bx, by, ax, ay, -cross
        a, b = math.hypot(ax, ay), math.hypot(bx, by)
        if (
            min(a, b) < _LEAST_SIDE * FINDER_SIZE * smallest
            or max(a, b) > shape.ratio * min(a, b)
            or cross < shape.sine * a * b
        ):
            continue
        across, down = (ax, ay), (bx, by)
        if abs(ax * by) <= abs(bx * ay):
            across, down = down, across
        slant = math.sqrt(1 - across[1] / across[0] * down[0] / down[1])
        penalty = math.log(largest / smallest) + abs(math.log(a / b)) + abs(ax * bx + ay * by) / (a * b)
        yield penalty - support / 2, Corners(
            shared._replace(module=shared.module / slant),
            right._replace(module=right.module / slant),
            below._replace(module=below.module / slant),
        )


def groups(finders: list[Finder], skewed: bool = False) -> list[Corners]:
    """
    Every three finders in each order in which they may be the corners of a code, the least skewed
    first.
    """
    shape = _SKEWED if skewed else _UPRIGHT
    found = [entry for three in _neighbours(finders) for entry in _corners(three, shape)]
    found.sort(key=lambda entry: entry[0])
    return [corners for _, corners in found]


def implied_groups(gray: Image, finders: list[Finder]) -> Iterable[Corners]:
    """
    The groups that two finders form with a third that they imply, where the area there looks like
    a finder.
    """
    for p, q in itertools.combinations(finders[:_IMPLYING], 2):
        if max(p.module, q.module) > _IMPLYING_SIZE_RATIO * min(p.module, q.module):
            continue
        dx, dy = q.x - p.x, q.y - p.y
        width = FINDER_SIZE * math.sqrt(p.module * q.module)
        if math.hypot(dx, dy) < _IMPLYING_LEAST_SIDE * width:
            continue
        for ex, ey in ((-dy, dx), (dy, -dx)):
            for x, y in (
                (p.x + ex, p.y + ey),
                (q.x + ex, q.y + ey),
                ((p.x + q.x + ex) / 2, (p.y + q.y + ey) / 2),
            ):
                if (third := settle(gray, Seed(0, x, y, width, width))) is not None:
                    yield from groups([p, q, third])
