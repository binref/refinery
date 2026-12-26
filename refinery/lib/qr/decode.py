from __future__ import annotations

import functools
import operator

from typing import Callable, Iterable, NamedTuple

from refinery.lib.qr.correct import rs_correct
from refinery.lib.qr.tables import (
    ALIGNMENT_POSITIONS,
    ALPHANUMERIC_CHARSET,
    EC_PARAMETERS,
    FORMAT_INFO_STRINGS,
    MASK_FUNCTIONS,
    TIMING_LINE,
    VERSION_INFO_STRINGS,
    ECLevel,
    char_count_bits,
    finder_corners,
    size_version,
    version_size,
)

_BINARY_DIGITS = bytes([ord('0')] + [ord('1')] * 255)


class Series(NamedTuple):
    """
    The place of a code among the codes of a series that hold one message together. The first code
    is `part` 1, and all codes of a series have the same `identifier`.
    """
    part: int
    parts: int
    identifier: int


class Content(NamedTuple):
    """
    What the codewords of a code say. If the code holds a kind of text that is not known, then
    `payload` is the text before it, and `unknown` is the number of that kind.
    """
    payload: bytes
    series: Series | None = None
    unknown: int | None = None


def _hamming_distance(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def bits_of(modules: Iterable[int]) -> int:
    """
    A number with one binary digit for each module, which is 1 if the module is dark.
    """
    return int(bytes(modules).translate(_BINARY_DIGITS), 2)


@functools.lru_cache(maxsize=40)
def _format_places(size: int) -> list[Callable[[bytes], tuple[int, ...]]]:
    """
    For both copies of the format information, a function that picks its modules from a grid, the
    most significant bit first.
    """
    first = [
        *((8, k) for k in range(6)),
        (8, 7),
        (8, 8),
        (7, 8),
        *((k, 8) for k in reversed(range(6))),
    ]
    second = [
        *((size - 1 - k, 8) for k in range(7)),
        *((8, size - 8 + k) for k in range(8)),
    ]
    return [operator.itemgetter(*(row * size + column for row, column in copy)) for copy in (first, second)]


@functools.lru_cache(maxsize=1024)
def _nearest_format(bits: int) -> tuple[ECLevel, int] | None:
    distance, best = min((_hamming_distance(bits, known), k) for k, known in enumerate(FORMAT_INFO_STRINGS))
    if distance > 3:
        return None
    return ECLevel([1, 0, 3, 2][best >> 3]), best & 0x07


def _format_info(grid: bytes, size: int) -> tuple[ECLevel, int]:
    for pick in _format_places(size):
        if (known := _nearest_format(bits_of(pick(grid)))) is not None:
            return known
    raise ValueError('unable to read format information')


def _flat(modules: list[list[bool]]) -> bytes:
    return b''.join(map(bytes, modules))


def read_format_info(modules: list[list[bool]]) -> tuple[ECLevel, int]:
    return _format_info(_flat(modules), len(modules))


def read_version_info(modules: list[list[bool]], size: int) -> int:
    version_from_size = size_version(size)
    if version_from_size < 7:
        return version_from_size

    bits1 = 0
    for i in range(6):
        for j in range(3):
            if modules[i][size - 11 + j]:
                bits1 |= 1 << (i * 3 + j)

    bits2 = 0
    for j in range(6):
        for i in range(3):
            if modules[size - 11 + i][j]:
                bits2 |= 1 << (j * 3 + i)

    for bits in (bits1, bits2):
        best_version = -1
        best_dist = 18
        for ver, code in VERSION_INFO_STRINGS.items():
            dist = _hamming_distance(bits, code)
            if dist < best_dist:
                best_dist = dist
                best_version = ver
        if best_dist <= 3 and best_version >= 7:
            return best_version

    return version_from_size


def _build_function_pattern_mask(
    version: int, size: int,
) -> list[list[bool]]:
    mask = [[False] * size for _ in range(size)]
    for top, left in finder_corners(size):
        for r in range(max(0, top - 1), min(size, top + 8)):
            for c in range(max(0, left - 1), min(size, left + 8)):
                mask[r][c] = True
    for i in range(size):
        mask[6][i] = True
        mask[i][6] = True
    mask[size - 8][8] = True
    for i in range(9):
        mask[8][i] = True
        mask[i][8] = True
    for i in range(8):
        mask[8][size - 8 + i] = True
        mask[size - 8 + i][8] = True
    if version >= 2:
        positions = ALIGNMENT_POSITIONS[version]
        for r in positions:
            for c in positions:
                if mask[r - 2][c - 2] or mask[r - 2][c + 2]:
                    continue
                if mask[r + 2][c - 2] or mask[r + 2][c + 2]:
                    continue
                for dr in range(-2, 3):
                    for dc in range(-2, 3):
                        mask[r + dr][c + dc] = True
    if version >= 7:
        for i in range(6):
            for j in range(3):
                mask[i][size - 11 + j] = True
                mask[size - 11 + j][i] = True
    return mask


class _ReadingOrder(NamedTuple):
    """
    The row and the column of each data module in reading order, a function that picks them from a
    grid, and one that picks them from the mirror image of a grid.
    """
    places: list[tuple[int, int]]
    straight: Callable[[bytes], tuple[int, ...]]
    mirrored: Callable[[bytes], tuple[int, ...]]


@functools.lru_cache(maxsize=16)
def _reading_order(size: int) -> _ReadingOrder:
    function_mask = _build_function_pattern_mask(size_version(size), size)
    places = []
    for right in range(size - 1, 0, -2):
        going_up = ((size - 1 - right) // 2) % 2 == 0
        if right <= TIMING_LINE:
            right -= 1
        for row in range(size - 1, -1, -1) if going_up else range(size):
            for column in (right, right - 1):
                if not function_mask[row][column]:
                    places.append((row, column))
    del places[len(places) // 8 * 8:]
    return _ReadingOrder(
        places,
        operator.itemgetter(*(row * size + column for row, column in places)),
        operator.itemgetter(*(column * size + row for row, column in places)),
    )


@functools.lru_cache(maxsize=64)
def _mask_bits(size: int, mask_pattern: int) -> int:
    masked = MASK_FUNCTIONS[mask_pattern]
    return bits_of(masked(row, column) for row, column in _reading_order(size).places)


def _deinterleave_blocks(
    data: bytearray, version: int, ec_level: ECLevel,
) -> list[bytearray]:
    params = EC_PARAMETERS[(version, ec_level)]
    blocks: list[bytearray] = []
    g1_total = params.group1_data_cw + params.ec_per_block
    g2_total = params.group2_data_cw + params.ec_per_block
    for _ in range(params.group1_blocks):
        blocks.append(bytearray(g1_total))
    for _ in range(params.group2_blocks):
        blocks.append(bytearray(g2_total))
    total_blocks = params.group1_blocks + params.group2_blocks
    max_data_cw = max(
        params.group1_data_cw,
        params.group2_data_cw if params.group2_blocks else 0,
    )
    idx = 0
    for i in range(max_data_cw):
        for b in range(total_blocks):
            data_cw = (
                params.group1_data_cw if b < params.group1_blocks
                else params.group2_data_cw
            )
            if i < data_cw:
                if idx < len(data):
                    blocks[b][i] = data[idx]
                idx += 1
    for i in range(params.ec_per_block):
        for b in range(total_blocks):
            data_cw = (
                params.group1_data_cw if b < params.group1_blocks
                else params.group2_data_cw
            )
            if idx < len(data):
                blocks[b][data_cw + i] = data[idx]
            idx += 1
    return blocks


def _error_correct_blocks(
    blocks: list[bytearray],
    version: int,
    ec_level: ECLevel,
) -> bytearray:
    params = EC_PARAMETERS[(version, ec_level)]
    corrected = bytearray()
    for block in blocks:
        corrected.extend(rs_correct(block, params.ec_per_block, params.correctable_errors))
    return corrected


class _BitStream:
    def __init__(self, data: bytearray):
        self._data = data
        self._pos = 0

    def read(self, n: int) -> int:
        result = 0
        for _ in range(n):
            byte_idx = self._pos >> 3
            bit_idx = 7 - (self._pos & 7)
            if byte_idx < len(self._data):
                if self._data[byte_idx] & (1 << bit_idx):
                    result = (result << 1) | 1
                else:
                    result <<= 1
            else:
                result <<= 1
            self._pos += 1
        return result

    @property
    def remaining(self) -> int:
        return max(0, len(self._data) * 8 - self._pos)


def _parse_bitstream(data: bytearray, version: int) -> Content:
    stream = _BitStream(data)
    result = bytearray()
    series = None
    unknown = None
    product_data = False
    while stream.remaining >= 4:
        mode = stream.read(4)
        if mode == 0:
            break
        elif mode == 0b0001:
            _decode_numeric(stream, version, result)
        elif mode == 0b0010:
            text = bytearray()
            _decode_alphanumeric(stream, version, text)
            result.extend(_with_separators(text) if product_data else text)
        elif mode == 0b0011:
            series = Series(stream.read(4) + 1, stream.read(4) + 1, stream.read(8))
        elif mode == 0b0100:
            _decode_byte(stream, version, result)
        elif mode == 0b0101:
            product_data = True
        elif mode == 0b0111:
            _decode_eci(stream)
        elif mode == 0b1000:
            _decode_kanji(stream, version, result)
        elif mode == 0b1001:
            product_data = True
            _decode_industry(stream, result)
        elif mode == 0b1101:
            _decode_hanzi(stream, version, result)
        else:
            unknown = mode
            break
    return Content(bytes(result), series, unknown)


def _with_separators(text: bytearray) -> bytes:
    """
    Alphanumeric product data with the separator of its fields, which is written as a percent sign.
    A percent sign that belongs to the text is written twice.
    """
    return b'%'.join(part.replace(b'%', b'\x1D') for part in text.split(b'%%'))


def _decode_industry(stream: _BitStream, result: bytearray) -> None:
    """
    The industry that defines the format of product data: two digits, or the code of a letter plus
    100.
    """
    value = stream.read(8)
    result.extend(B'%02d' % value if value < 100 else bytes((value - 100,)))


def _decode_numeric(
    stream: _BitStream, version: int, result: bytearray,
) -> None:
    count = stream.read(char_count_bits('numeric', version))
    while count >= 3:
        triplet = stream.read(10)
        result.extend(F'{triplet:03d}'.encode('ascii'))
        count -= 3
    if count == 2:
        pair = stream.read(7)
        result.extend(F'{pair:02d}'.encode('ascii'))
    elif count == 1:
        digit = stream.read(4)
        result.extend(F'{digit:01d}'.encode('ascii'))


def _decode_alphanumeric(
    stream: _BitStream, version: int, result: bytearray,
) -> None:
    count = stream.read(char_count_bits('alphanumeric', version))
    charset = ALPHANUMERIC_CHARSET
    while count >= 2:
        pair = stream.read(11)
        c1, c2 = divmod(pair, 45)
        if c1 >= len(charset):
            return
        result.append(ord(charset[c1]))
        result.append(ord(charset[c2]))
        count -= 2
    if count == 1:
        val = stream.read(6)
        if val >= len(charset):
            return
        result.append(ord(charset[val]))


def _decode_byte(
    stream: _BitStream, version: int, result: bytearray,
) -> None:
    count = stream.read(char_count_bits('byte', version))
    for _ in range(count):
        result.append(stream.read(8))


def _decode_kanji(
    stream: _BitStream, version: int, result: bytearray,
) -> None:
    count = stream.read(char_count_bits('kanji', version))
    for _ in range(count):
        val = stream.read(13)
        high = val // 0xC0
        low = val % 0xC0
        code = (high << 8) | low
        if code <= 0x1F3F:
            code += 0x8140
        else:
            code += 0xC140
        result.extend(code.to_bytes(2, 'big'))


def _decode_hanzi(
    stream: _BitStream, version: int, result: bytearray,
) -> None:
    """
    Chinese characters as GB2312. The number before their count names the character set, and GB2312
    is the only one that is defined.
    """
    stream.read(4)
    for _ in range(stream.read(char_count_bits('kanji', version))):
        high, low = divmod(stream.read(13), 0x60)
        if low >= 94:
            return
        result.append(high + (0xA1 if high < 0x0A else 0xA6))
        result.append(low + 0xA1)


def _decode_eci(stream: _BitStream) -> None:
    first = stream.read(8)
    if first & 0x80 == 0:
        pass
    elif first & 0xC0 == 0x80:
        stream.read(8)
    elif first & 0xE0 == 0xC0:
        stream.read(16)


def decode_modules(grid: bytes, size: int, mirrored: bool = False) -> Content:
    """
    The content of a code with `size` modules per side, given as one byte per module, row by row,
    where every value but zero is a dark module. If `mirrored` is set, rows and columns change
    places. A `ValueError` is raised if the grid is not a code.
    """
    version = size_version(size)
    if version not in ALIGNMENT_POSITIONS or version_size(version) != size:
        raise ValueError('unsupported QR module grid size')
    upright = mirror_image(grid, size) if mirrored else grid
    ec_level, mask_pattern = _format_info(upright, size)
    order = _reading_order(size)
    pick = order.mirrored if mirrored else order.straight
    bits = bits_of(pick(grid)) ^ _mask_bits(size, mask_pattern)
    codewords = bytearray(bits.to_bytes(len(order.places) // 8, 'big'))
    blocks = _deinterleave_blocks(codewords, version, ec_level)
    return _parse_bitstream(_error_correct_blocks(blocks, version, ec_level), version)


def mirror_image(grid: bytes, size: int) -> bytes:
    return b''.join([grid[k::size] for k in range(size)])


def decode_qr_grid(modules: list[list[bool]], version: int) -> bytes:
    """
    The payload of a code given as rows of modules. The number of rows decides which version the
    code has, so a different `version` is ignored.
    """
    return decode_modules(_flat(modules), len(modules)).payload
