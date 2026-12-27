from __future__ import annotations

import functools
import operator

from typing import Callable, Iterable, NamedTuple

from refinery.lib.qr.correct import rs_correct
from refinery.lib.qr.tables import (
    ALPHANUMERIC_CHARSET,
    EC_BLOCKS,
    EC_RESERVED,
    FORMAT_INFO_STRINGS,
    MASK_FUNCTIONS,
    TIMING_LINE,
    ECLevel,
    Mode,
    char_count_bits,
    format_places,
    function_modules,
    size_version,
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


class Code(NamedTuple):
    """
    A decoded code. The modules are given row by row, dark ones as `True`. For a code that is one of
    a series, `series` is its place in it. If the code holds text of an unknown kind, then `unknown`
    is the number of that kind, and `payload` is the text before it. `missing` is the number of
    characters that the code announces but `payload` lacks, because their numbers are out of range
    or the data ends before them.
    """
    payload: bytes
    modules: list[list[bool]]
    series: Series | None = None
    unknown: int | None = None
    missing: int = 0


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
    return [operator.itemgetter(*(row * size + column for row, column in copy)) for copy in format_places(size)]


@functools.lru_cache(maxsize=1024)
def _nearest_format(bits: int) -> tuple[ECLevel, int] | None:
    distance, best = min(((bits ^ known).bit_count(), k) for k, known in enumerate(FORMAT_INFO_STRINGS))
    if distance > 3:
        return None
    return ECLevel(best >> 3), best & 0x07


def _format_info(grid: bytes, size: int) -> tuple[ECLevel, int]:
    for pick in _format_places(size):
        if (known := _nearest_format(bits_of(pick(grid)))) is not None:
            return known
    raise ValueError('unable to read format information')


class _ReadingOrder(NamedTuple):
    """
    Where in a grid each data module is, in reading order, and a function that picks them.
    """
    places: list[int]
    pick: Callable[[bytes], tuple[int, ...]]


@functools.lru_cache(maxsize=16)
def _reading_order(size: int) -> _ReadingOrder:
    reserved = function_modules(size)
    places = []
    for right in range(size - 1, 0, -2):
        going_up = ((size - 1 - right) // 2) % 2 == 0
        if right <= TIMING_LINE:
            right -= 1
        for row in range(size - 1, -1, -1) if going_up else range(size):
            for column in (right, right - 1):
                if (row, column) not in reserved:
                    places.append(row * size + column)
    del places[len(places) // 8 * 8:]
    return _ReadingOrder(places, operator.itemgetter(*places))


@functools.lru_cache(maxsize=64)
def _mask_bits(size: int, mask_pattern: int) -> int:
    masked = MASK_FUNCTIONS[mask_pattern]
    return bits_of(masked(*divmod(place, size)) for place in _reading_order(size).places)


def _corrected(codewords: bytes, version: int, level: ECLevel) -> bytes:
    """
    The data of all blocks. The codewords of the blocks take turns: first those with data, where
    some blocks may have one more at the end, and then those for error correction.
    """
    count, extra = EC_BLOCKS[version][level]
    capacity = (extra - EC_RESERVED.get((version, level), 0)) // 2
    end = len(codewords) - count * extra
    longer = end % count
    result = bytearray()
    for k in range(count):
        block = bytearray(codewords[k:end - longer:count])
        if k >= count - longer:
            block.append(codewords[end - count + k])
        block.extend(codewords[end + k::count])
        result.extend(rs_correct(block, extra, capacity))
    return bytes(result)


class _BitStream:
    """
    Reads numbers of any width. All bits after the last one are zero.
    """
    def __init__(self, data: bytes):
        self._bits = int.from_bytes(data, 'big')
        self.remaining = 8 * len(data)

    def read(self, count: int) -> int:
        self.remaining -= count
        bits = self._bits >> self.remaining if self.remaining > 0 else self._bits << -self.remaining
        return bits & (1 << count) - 1


def _parse_bitstream(data: bytes, version: int) -> tuple[bytes, Series | None, int | None, int]:
    stream = _BitStream(data)
    result = bytearray()
    series = None
    unknown = None
    missing = 0
    product_data = False
    while stream.remaining >= 4:
        mode = stream.read(4)
        if mode == Mode.END:
            break
        elif mode == Mode.SERIES:
            series = Series(stream.read(4) + 1, stream.read(4) + 1, stream.read(8))
        elif mode == Mode.PRODUCT_DATA:
            product_data = True
        elif mode == Mode.CHARACTER_SET:
            _decode_eci(stream)
        elif mode == Mode.INDUSTRY:
            product_data = True
            _decode_industry(stream, result)
        elif (kind := _KINDS.get(mode)) is None:
            unknown = mode
            break
        else:
            stream.read(kind.subset)
            text = bytearray()
            missing += _read_text(stream, kind, stream.read(char_count_bits(mode, version)), text)
            separated = product_data and mode == Mode.ALPHANUMERIC
            result.extend(_with_separators(text) if separated else text)
    return bytes(result), series, unknown, missing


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


class _Kind(NamedTuple):
    """
    A kind of text. Its characters are written in groups, where a group of `k` characters is a
    number of `bits[k - 1]` bits. The characters of a group are given by `text`, which has no result
    if the number is out of range. Before the count of the characters, `subset` bits name a set of
    characters; where there are such bits, only one set is defined.
    """
    bits: tuple[int, ...]
    text: Callable[[int, int], bytes | None]
    subset: int = 0


def _digits(number: int, count: int) -> bytes | None:
    return B'%0*d' % (count, number) if number < 10 ** count else None


def _letters(number: int, count: int) -> bytes | None:
    base = len(ALPHANUMERIC_CHARSET)
    if number >= base ** count:
        return None
    return bytes(ALPHANUMERIC_CHARSET[k] for k in divmod(number, base)[-count:])


def _byte(number: int, count: int) -> bytes:
    return bytes((number,))


def _kanji(number: int, count: int) -> bytes:
    """
    A Japanese character as Shift JIS.
    """
    high, low = divmod(number, 0xC0)
    return bytes((high + (0x81 if high < 0x1F else 0xC1), low + 0x40))


def _hanzi(number: int, count: int) -> bytes | None:
    """
    A Chinese character as GB2312.
    """
    high, low = divmod(number, 0x60)
    if low >= 94:
        return None
    return bytes((high + (0xA1 if high < 0x0A else 0xA6), low + 0xA1))


_KINDS: dict[int, _Kind] = {
    Mode.NUMERIC      : _Kind((4, 7, 10), _digits),
    Mode.ALPHANUMERIC : _Kind((6, 11), _letters),
    Mode.BYTE         : _Kind((8,), _byte),
    Mode.KANJI        : _Kind((13,), _kanji),
    Mode.HANZI        : _Kind((13,), _hanzi, 4),
}


def _read_text(stream: _BitStream, kind: _Kind, count: int, text: bytearray) -> int:
    """
    Reads this many characters and returns how many of them are missing from the text: those of
    groups whose number is out of range, and those that the data ends before. A group that the data
    ends within uses up the bits that are left, so that they are not read as anything else.
    """
    missing = 0
    while count > 0:
        size = min(count, len(kind.bits))
        bits = kind.bits[size - 1]
        if stream.remaining < bits:
            stream.read(bits)
            return missing + count
        count -= size
        if (group := kind.text(stream.read(bits), size)) is None:
            missing += size
        else:
            text.extend(group)
    return missing


def _decode_eci(stream: _BitStream) -> None:
    first = stream.read(8)
    if first & 0x80 == 0:
        pass
    elif first & 0xC0 == 0x80:
        stream.read(8)
    elif first & 0xE0 == 0xC0:
        stream.read(16)


def decode(grid: bytes, size: int) -> Code | None:
    """
    The code with these modules, given as one byte per module, row by row, where every value but
    zero is a dark module. It may be seen in a mirror. If the grid is not a code or holds nothing,
    there is no result.
    """
    version = size_version(size)
    order = _reading_order(size)
    rows = [grid[k:k + size] for k in range(0, len(grid), size)]
    for upright in (rows, [grid[k::size] for k in range(size)]):
        modules = b''.join(upright)
        try:
            level, mask = _format_info(modules, size)
            bits = bits_of(order.pick(modules)) ^ _mask_bits(size, mask)
            data = _corrected(bits.to_bytes(len(order.places) // 8, 'big'), version, level)
        except ValueError:
            continue
        payload, series, unknown, missing = _parse_bitstream(data, version)
        if payload or unknown is not None or missing:
            shown = [[module > 0 for module in row] for row in upright]
            return Code(payload, shown, series, unknown, missing)
    return None
