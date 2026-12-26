"""
Reads the codes in a picture. The other modules of this package offer guesses where a code may lie,
and the decoder judges each of them: a wrong guess fails its error correction. This module is the
only one that knows in which order guesses are made, how many, and which codes were decoded.

The following rules keep one kind of guess from getting in the way of another:

- Every kind of guess has its own limit, and it is made for all candidates before a more costly kind
  is made for any.
- A decoded code rules out its own three finders, but not the area that it covers: a code may lie
  inside of another one. In that area, only the cheapest kind of guess is made.
- The search goes on while there is a finder that no decoded code explains.
- Only a grid that was not a code is remembered, so that two copies of one code are both read.
"""
from __future__ import annotations

import enum
import functools
import itertools
import math

from bisect import bisect_left, bisect_right
from typing import TYPE_CHECKING, Callable, Iterable, Iterator, NamedTuple

from refinery.lib.qr.binarize import binarize, binarize_by_small_areas, shades_of, smoothed
from refinery.lib.qr.decode import Series, decode_modules, mirror_image
from refinery.lib.qr.finders import (
    STRONG_SUPPORT,
    Crossing,
    Evidence,
    Finder,
    FinderSearch,
    crossings,
)
from refinery.lib.qr.grouping import Corners, groups, implied_groups
from refinery.lib.qr.placement import (
    Placement,
    Warp,
    agreement,
    can_warp,
    fitted,
    nearly_fits,
    placements,
)
from refinery.lib.qr.tables import size_version, version_size

if TYPE_CHECKING:
    from PIL.Image import Image

_WEAK_FINDERS = 24
"""
How many finders are combined that only rows or only columns speak for.
"""

_SLANTED_FINDERS = 48
"""
How many slanted finders are combined.
"""

_LEAST_AGREEMENT = 0.6
"""
The share of the modules that every code has which a grid must have right to be decoded.
"""

_GOOD_AGREEMENT = 0.75
"""
The share of the modules that every code has which a placement must have right before its modules are
read by shade.
"""

_WORTHY = 2
"""
How many placements of the same three finders are worth the costly kinds of guesses.
"""

_GROUPS = 20000
"""
How many groups of three finders in a row may fail before a kind of guess is given up.
"""

_FINDER_REACH = 40
"""
How far apart along one axis, in pixels, two places may be that are the same finder.
"""

_WARP_COST = 1000
"""
What looking for one alignment pattern costs, in modules read.
"""

_FIT_COST = 8_333
"""
What a fit costs, in modules read.
"""


class Code(NamedTuple):
    """
    A decoded code. The modules are given row by row, dark ones as `True`. For a code that is one of
    a series, `series` is its place in it. If the code holds text of an unknown kind, then `unknown`
    is the number of that kind, and `payload` is the text before it.
    """
    payload: bytes
    modules: list[list[bool]]
    version: int
    series: Series | None = None
    unknown: int | None = None

    @property
    def size(self) -> int:
        return version_size(self.version)


class _Guess(enum.Enum):
    """
    The kinds of guesses, from the cheapest to the most costly.
    """
    PLAIN = enum.auto()
    """
    The code is seen from the front, or its last alignment pattern shows how it is tilted.
    """
    TILTED = enum.auto()
    """
    The sizes of the finders show how the code is tilted, and modules are read in their middle.
    """
    SHADED = enum.auto()
    """
    Modules are read by their shade.
    """
    WARPED = enum.auto()
    """
    All alignment patterns show how the paper is bent.
    """
    FITTED = enum.auto()
    """
    The finders and the last corner are moved until the modules that every code has show best.
    """

    @property
    def limit(self) -> int:
        """
        How many modules may be read without success before this kind of guess is given up.
        """
        return 1_000_000 if self is _Guess.PLAIN else 500_000


class _Candidate(NamedTuple):
    corners: Corners
    places: list[Placement]


class _Progress:
    """
    What was decoded in a picture and what was tried, shared by all readings of the picture.
    """
    def __init__(self):
        self.codes: list[Code] = []
        self.failed: set[int] = set()
        self.left = {guess: guess.limit for guess in _Guess}
        self._places: list[Placement] = []
        self._finders: list[Finder] = []
        self._compared: dict[tuple[float, float], int | None] = {}

    def add(self, code: Code, place: Placement):
        self.codes.append(code)
        self._places.append(place)
        self._finders.extend(place.corners)
        self._finders.sort()

    def used(self, x: float, y: float) -> bool:
        """
        Whether this is a finder of a decoded code.
        """
        finders = self._finders
        first = bisect_left(finders, (x - _FINDER_REACH,))
        for k in range(first, bisect_right(finders, (x + _FINDER_REACH,))):
            finder = finders[k]
            if math.hypot(finder.x - x, finder.y - y) < 3 * finder.module:
                return True
        return False

    def covered(self, x: float, y: float) -> bool:
        """
        Whether this place lies on a decoded code. Each place is compared with each code only once.
        """
        if (compared := self._compared.get((x, y), 0)) is None:
            return True
        for place in itertools.islice(self._places, compared, None):
            if place.covers(x, y):
                self._compared[x, y] = None
                return True
        self._compared[x, y] = len(self._places)
        return False

    def explained(self, x: float, y: float) -> bool:
        return self.used(x, y) or self.covered(x, y)


class _Reading:
    """
    The codes of one colour in one dark/light picture: dark ones on light ground, or, if `light` is
    set, light ones on dark ground.
    """

    def __init__(
        self,
        gray: Image,
        dark: Image,
        rows: list[Crossing],
        columns: list[Crossing],
        light: bool,
        progress: _Progress,
    ):
        from PIL import ImageOps
        self._gray = ImageOps.invert(gray) if light else gray
        self._ones = dark
        self._light = light
        self._progress = progress
        self._search = FinderSearch(self._gray, rows, columns)
        self._known: set[frozenset[tuple[float, float]]] = set()
        self._finders = self._search.finders(Evidence.CROSSED, progress.used)

    @property
    def empty(self) -> bool:
        return not self._search.rows and not self._search.columns

    @functools.cached_property
    def _dark(self) -> Image:
        """
        This is 255 where the picture has the colour of the dark modules.
        """
        return self._ones.point([255] + [0] * 255 if self._light else [0] + [255] * 255)

    def unexplained(self) -> bool:
        """
        Whether there is a finder that belongs to none of the decoded codes.
        """
        explained = self._progress.explained
        if any(not explained(finder.x, finder.y) for finder in self._finders):
            return True
        return self._search.any_finder(explained)

    def read(self):
        """
        Reads codes from finders that rows and columns cross, and from two of these and a third that
        they imply.
        """
        used, explained = self._progress.used, self._progress.explained
        self._read(groups([finder for finder in self._finders if not used(finder.x, finder.y)]))
        if left := [finder for finder in self._finders if not explained(finder.x, finder.y)]:
            self._read(implied_groups(self._gray, left))

    def read_slanted(self):
        finders = self._search.finders(Evidence.SLANTED, self._progress.explained, _SLANTED_FINDERS)
        self._read(groups(finders, skewed=True))

    def read_weak(self):
        self._read(groups(self._search.finders(Evidence.ANY, self._progress.explained, _WEAK_FINDERS)))

    def _read(self, candidates: Iterable[Corners]):
        work = []
        for corners in candidates:
            key = frozenset((round(finder.x, 1), round(finder.y, 1)) for finder in corners)
            if key not in self._known:
                self._known.add(key)
                work.append(_Candidate(corners, []))
        self._progress.left[_Guess.PLAIN] = _Guess.PLAIN.limit
        for guess, attempt in (
            (_Guess.PLAIN, self._plain),
            (_Guess.TILTED, self._tilted),
            (_Guess.SHADED, self._shaded),
            (_Guess.WARPED, self._warped),
            (_Guess.FITTED, self._fitted),
        ):
            work = self._try(guess, attempt, work)

    def _try(
        self,
        guess: _Guess,
        attempt: Callable[[_Candidate], bool],
        candidates: list[_Candidate],
    ) -> list[_Candidate]:
        """
        Makes one kind of guess for all candidates and returns those for which it failed. A decoded
        code renews the limit.
        """
        progress = self._progress
        skip = progress.used if guess is _Guess.PLAIN else progress.explained
        failed = []
        tries = 0
        for candidate in candidates:
            if any(skip(finder.x, finder.y) for finder in candidate.corners):
                continue
            if progress.left[guess] <= 0 or tries > _GROUPS:
                break
            tries += 1
            if attempt(candidate):
                progress.left[guess] = guess.limit
                tries = 0
            else:
                failed.append(candidate)
        return failed

    def _decodes(self, guess: _Guess, place: Placement, grid: bytes) -> bool:
        progress = self._progress
        progress.left[guess] -= len(grid)
        share = agreement(grid, place.size)
        place.best_agreement = max(place.best_agreement, share)
        if share < _LEAST_AGREEMENT or (key := hash(grid)) in progress.failed:
            return False
        if (code := _decoded(grid, place.size)) is None:
            progress.failed.add(key)
            return False
        progress.add(code, place)
        return True

    def _any_decodes(self, guess: _Guess, places: Iterable[Placement], middles: bool) -> bool:
        return any(self._decodes(guess, place, place.sampled(self._dark, middles)) for place in places)

    def _plain(self, candidate: _Candidate) -> bool:
        candidate.places.extend(placements(self._dark, candidate.corners))
        return self._any_decodes(_Guess.PLAIN, candidate.places, False)

    def _tilted(self, candidate: _Candidate) -> bool:
        guess = _Guess.TILTED
        if self._any_decodes(guess, candidate.places, True):
            return True
        tilted = placements(self._dark, candidate.corners, tilted=True)
        candidate.places.extend(tilted)
        return self._any_decodes(guess, tilted, False) or self._any_decodes(guess, tilted, True)

    def _shaded(self, candidate: _Candidate) -> bool:
        likely = [
            place for place in self._worthy(candidate)
            if place.best_agreement >= _GOOD_AGREEMENT
        ]
        return any(
            self._decodes(_Guess.SHADED, place, place.shaded(self._gray, sharpen))
            for sharpen in (False, True)
            for place in likely
        )

    def _warped(self, candidate: _Candidate) -> bool:
        guess = _Guess.WARPED
        left = self._progress.left
        for place in self._worthy(candidate):
            if left[guess] <= 0:
                break
            if not can_warp(place):
                continue
            warp = Warp(self._dark, place)
            left[guess] -= _WARP_COST * warp.searched
            if warp.found * 2 < warp.wanted:
                continue
            if self._decodes(guess, place, warp.sampled(self._dark, False)):
                return True
            if any(self._decodes(guess, place, warp.shaded(self._gray, sharpen)) for sharpen in (False, True)):
                return True
        return False

    def _fitted(self, candidate: _Candidate) -> bool:
        guess = _Guess.FITTED
        left = self._progress.left
        for place in candidate.places:
            if left[guess] <= 0:
                break
            if not nearly_fits(self._dark, place):
                continue
            left[guess] -= _FIT_COST
            if (better := fitted(self._dark, place)) is None:
                continue
            if self._any_decodes(guess, [better], False) or self._any_decodes(guess, [better], True):
                return True
        return False

    @staticmethod
    def _worthy(candidate: _Candidate) -> list[Placement]:
        return sorted(candidate.places, key=lambda place: -place.best_agreement)[:_WORTHY]


def _decoded(grid: bytes, size: int) -> Code | None:
    for mirrored in (False, True):
        try:
            content = decode_modules(grid, size, mirrored)
        except ValueError:
            continue
        if content.payload or content.unknown is not None:
            upright = mirror_image(grid, size) if mirrored else grid
            modules = [[module > 0 for module in upright[k:k + size]] for k in range(0, len(upright), size)]
            return Code(content.payload, modules, size_version(size), content.series, content.unknown)
    return None


def _transposed(image: Image) -> Image:
    from PIL.Image import Transpose
    return image.transpose(Transpose.TRANSPOSE)


def _first_readings(gray: Image, dark: Image, progress: _Progress) -> Iterator[_Reading]:
    """
    The dark and the light patterns of a picture, from every row and every column.
    """
    rows = crossings(dark)
    columns = crossings(_transposed(dark), turned=True)
    for light in (False, True):
        yield _Reading(gray, dark, rows[light], columns[light], light, progress)


def _further_readings(gray: Image, dark: Image, progress: _Progress) -> Iterator[_Reading]:
    """
    The patterns of another dark/light picture of the same picture. Only those are of use that rows
    and columns cross, so columns are read only near a pattern that rows have crossed.
    """
    from PIL import ImageChops
    rows = crossings(dark, least=STRONG_SUPPORT)
    if not any(rows):
        return
    near = ImageChops.multiply(dark, _surroundings(itertools.chain(*rows), dark.size))
    columns = crossings(_transposed(near), turned=True, least=STRONG_SUPPORT)
    for light in (False, True):
        yield _Reading(gray, dark, rows[light], columns[light], light, progress)


def _surroundings(rows: Iterable[Crossing], size: tuple[int, int]) -> Image:
    """
    A picture that is white near the patterns that rows have crossed.
    """
    from PIL import ImageDraw
    from PIL.Image import new
    mask = new('L', size)
    draw = ImageDraw.Draw(mask)
    for x, y, width, _ in rows:
        draw.rectangle((x - width, y - 1.5 * width, x + width, y + 1.5 * width), 255)
    return mask


def _read_all(readings: Iterable[_Reading]) -> list[_Reading]:
    """
    Reads each before the next one is made, because what is decoded saves work for the next.
    """
    done = []
    for reading in readings:
        reading.read()
        done.append(reading)
    return done


def _read_picture(gray: Image, progress: _Progress):
    from PIL import ImageChops
    before = len(progress.codes)
    dark = binarize(gray)
    readings = _read_all(_first_readings(gray, dark, progress))
    if all(reading.empty for reading in readings):
        return

    def read_smoothed():
        _read_all(_further_readings(gray, smoothed(dark), progress))

    def read_by_small_areas():
        other = binarize_by_small_areas(gray)
        if ImageChops.difference(other, dark).getbbox() is not None:
            _read_all(_further_readings(gray, other, progress))

    def read_slanted():
        for reading in readings:
            reading.read_slanted()

    def read_weak():
        for reading in readings:
            reading.read_weak()

    for step in (read_smoothed, read_by_small_areas, read_slanted, read_weak):
        if len(progress.codes) > before and not any(reading.unexplained() for reading in readings):
            return
        step()


def codes(image: Image) -> list[Code]:
    """
    All codes in a picture in the order in which they are found.
    """
    progress = _Progress()
    for gray in shades_of(image):
        _read_picture(gray, progress)
    return progress.codes
