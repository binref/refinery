from __future__ import annotations

import enum
import itertools

from typing import Callable


class ECLevel(enum.IntEnum):
    """
    The levels of error correction, with the numbers that the format information has for them.
    """
    M = 0
    L = 1
    H = 2
    Q = 3


class Mode(enum.IntEnum):
    """
    The numbers that announce how the bits after them are to be read.
    """
    END = 0b0000
    NUMERIC = 0b0001
    ALPHANUMERIC = 0b0010
    SERIES = 0b0011
    BYTE = 0b0100
    PRODUCT_DATA = 0b0101
    CHARACTER_SET = 0b0111
    KANJI = 0b1000
    INDUSTRY = 0b1001
    HANZI = 0b1101


def version_size(version: int) -> int:
    return 4 * version + 17


def size_version(size: int) -> int:
    return (size - 17) // 4


FINDER_SIZE = 7
"""
The width of a finder pattern in modules.
"""

TIMING_LINE = 6
"""
The row and the column whose modules alternate between two finder patterns.
"""


def format_places(size: int) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """
    The row and the column of each module in both copies of the format information, the most
    significant bit first.
    """
    before = [k for k in range(9) if k != TIMING_LINE]
    first = [(8, k) for k in before] + [(k, 8) for k in reversed(before[:-1])]
    second = [(size - 1 - k, 8) for k in range(7)] + [(8, size - 8 + k) for k in range(8)]
    return first, second


def function_modules(size: int) -> dict[tuple[int, int], bool | None]:
    """
    The row and the column of each module that holds no data, and whether it is dark. This is `None`
    for those that say which version and which format a code has.
    """
    modules: dict[tuple[int, int], bool | None] = {}
    version, last = size_version(size), size - 1

    def square(row: int, column: int, reach: int, *light: int):
        for r in range(max(0, row - reach), min(last, row + reach) + 1):
            for c in range(max(0, column - reach), min(last, column + reach) + 1):
                modules[r, c] = max(abs(r - row), abs(c - column)) not in light

    for row, column in ((3, 3), (3, last - 3), (last - 3, 3)):
        square(row, column, 4, 2, 4)
    for place in itertools.product(ALIGNMENT_POSITIONS[version], repeat=2):
        if place not in modules:
            square(*place, 2, 1)
    for k in range(size):
        modules.setdefault((TIMING_LINE, k), k % 2 == 0)
        modules.setdefault((k, TIMING_LINE), k % 2 == 0)
    for places in format_places(size):
        modules.update(dict.fromkeys(places))
    modules[size - 8, 8] = True
    if version >= 7:
        for k in range(18):
            across, down = divmod(k, 3)
            modules[across, size - 11 + down] = modules[size - 11 + down, across] = None
    return modules


ALIGNMENT_POSITIONS: dict[int, list[int]] = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
    11: [6, 30, 54],
    12: [6, 32, 58],
    13: [6, 34, 62],
    14: [6, 26, 46, 66],
    15: [6, 26, 48, 70],
    16: [6, 26, 50, 74],
    17: [6, 30, 54, 78],
    18: [6, 30, 56, 82],
    19: [6, 30, 58, 86],
    20: [6, 34, 62, 90],
    21: [6, 28, 50, 72, 94],
    22: [6, 26, 50, 74, 98],
    23: [6, 30, 54, 78, 102],
    24: [6, 28, 54, 80, 106],
    25: [6, 32, 58, 84, 110],
    26: [6, 30, 58, 86, 114],
    27: [6, 34, 62, 90, 118],
    28: [6, 26, 50, 74, 98, 122],
    29: [6, 30, 54, 78, 102, 126],
    30: [6, 26, 52, 78, 104, 130],
    31: [6, 30, 56, 82, 108, 134],
    32: [6, 34, 60, 86, 112, 138],
    33: [6, 30, 58, 86, 114, 142],
    34: [6, 34, 62, 90, 118, 146],
    35: [6, 30, 54, 78, 102, 126, 150],
    36: [6, 24, 50, 76, 102, 128, 154],
    37: [6, 28, 54, 80, 106, 132, 158],
    38: [6, 32, 58, 84, 110, 136, 162],
    39: [6, 26, 54, 82, 110, 138, 166],
    40: [6, 30, 58, 86, 114, 142, 170],
}

EC_BLOCKS: dict[int, tuple[tuple[int, int], ...]] = {
     1: (( 1, 10), ( 1, 7), ( 1, 17), ( 1, 13)),  # noqa
     2: (( 1, 16), ( 1, 10), ( 1, 28), ( 1, 22)),  # noqa
     3: (( 1, 26), ( 1, 15), ( 2, 22), ( 2, 18)),  # noqa
     4: (( 2, 18), ( 1, 20), ( 4, 16), ( 2, 26)),  # noqa
     5: (( 2, 24), ( 1, 26), ( 4, 22), ( 4, 18)),  # noqa
     6: (( 4, 16), ( 2, 18), ( 4, 28), ( 4, 24)),  # noqa
     7: (( 4, 18), ( 2, 20), ( 5, 26), ( 6, 18)),  # noqa
     8: (( 4, 22), ( 2, 24), ( 6, 26), ( 6, 22)),  # noqa
     9: (( 5, 22), ( 2, 30), ( 8, 24), ( 8, 20)),  # noqa
    10: (( 5, 26), ( 4, 18), ( 8, 28), ( 8, 24)),  # noqa
    11: (( 5, 30), ( 4, 20), (11, 24), ( 8, 28)),  # noqa
    12: (( 8, 22), ( 4, 24), (11, 28), (10, 26)),  # noqa
    13: (( 9, 22), ( 4, 26), (16, 22), (12, 24)),  # noqa
    14: (( 9, 24), ( 4, 30), (16, 24), (16, 20)),  # noqa
    15: ((10, 24), ( 6, 22), (18, 24), (12, 30)),  # noqa
    16: ((10, 28), ( 6, 24), (16, 30), (17, 24)),  # noqa
    17: ((11, 28), ( 6, 28), (19, 28), (16, 28)),  # noqa
    18: ((13, 26), ( 6, 30), (21, 28), (18, 28)),  # noqa
    19: ((14, 26), ( 7, 28), (25, 26), (21, 26)),  # noqa
    20: ((16, 26), ( 8, 28), (25, 28), (20, 30)),  # noqa
    21: ((17, 26), ( 8, 28), (25, 30), (23, 28)),  # noqa
    22: ((17, 28), ( 9, 28), (34, 24), (23, 30)),  # noqa
    23: ((18, 28), ( 9, 30), (30, 30), (25, 30)),  # noqa
    24: ((20, 28), (10, 30), (32, 30), (27, 30)),  # noqa
    25: ((21, 28), (12, 26), (35, 30), (29, 30)),  # noqa
    26: ((23, 28), (12, 28), (37, 30), (34, 28)),  # noqa
    27: ((25, 28), (12, 30), (40, 30), (34, 30)),  # noqa
    28: ((26, 28), (13, 30), (42, 30), (35, 30)),  # noqa
    29: ((28, 28), (14, 30), (45, 30), (38, 30)),  # noqa
    30: ((29, 28), (15, 30), (48, 30), (40, 30)),  # noqa
    31: ((31, 28), (16, 30), (51, 30), (43, 30)),  # noqa
    32: ((33, 28), (17, 30), (54, 30), (45, 30)),  # noqa
    33: ((35, 28), (18, 30), (57, 30), (48, 30)),  # noqa
    34: ((37, 28), (19, 30), (60, 30), (51, 30)),  # noqa
    35: ((38, 28), (19, 30), (63, 30), (53, 30)),  # noqa
    36: ((40, 28), (20, 30), (66, 30), (56, 30)),  # noqa
    37: ((43, 28), (21, 30), (70, 30), (59, 30)),  # noqa
    38: ((45, 28), (22, 30), (74, 30), (62, 30)),  # noqa
    39: ((47, 28), (24, 30), (77, 30), (65, 30)),  # noqa
    40: ((49, 28), (25, 30), (81, 30), (68, 30)),  # noqa
}
"""
The number of blocks and the number of correction codewords in each of them, for the levels of each
version in the order of `ECLevel`. All codewords of a code are divided evenly among its blocks, and
if some are left, the last blocks have one more.
"""

EC_RESERVED = {(1, ECLevel.L): 3, (1, ECLevel.M): 2, (2, ECLevel.L): 2}
"""
How many correction codewords of the smallest codes must not be used for correction, because they
are to detect one that went wrong. The specification also keeps one back for 1-Q, 1-H and 3-L. That
changes nothing, because their number is odd there and correcting one codeword takes two.
"""

FORMAT_INFO_STRINGS: list[int] = [
    0x5412, 0x5125, 0x5E7C, 0x5B4B, 0x45F9, 0x40CE, 0x4F97, 0x4AA0,
    0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976,
    0x1689, 0x13BE, 0x1CE7, 0x19D0, 0x0762, 0x0255, 0x0D0C, 0x083B,
    0x355F, 0x3068, 0x3F31, 0x3A06, 0x24B4, 0x2183, 0x2EDA, 0x2BED,
]

MASK_FUNCTIONS: list[Callable[[int, int], bool]] = [
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
    lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
]

ALPHANUMERIC_CHARSET = B'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'

_CHAR_COUNT_BITS: dict[int, tuple[int, int, int]] = {
    Mode.NUMERIC      : (10, 12, 14),
    Mode.ALPHANUMERIC : (9, 11, 13),
    Mode.BYTE         : (8, 16, 16),
    Mode.KANJI        : (8, 10, 12),
    Mode.HANZI        : (8, 10, 12),
}


def char_count_bits(mode: int, version: int) -> int:
    return _CHAR_COUNT_BITS[mode][(version > 9) + (version > 26)]
