from __future__ import annotations

import base64
import io
import tracemalloc
import unittest

from typing import TYPE_CHECKING

import refinery.lib.qr as qrlib

from ... import TestBase, lines_executed
from .. import TestUnitBase

if TYPE_CHECKING:
    from PIL.Image import Image

_NUMERIC_V1_M = (
    'iVBORw0KGgoAAAANSUhEUgAAABcAAAAXAQAAAADIUekNAAAAZ0lEQVR4nAFcAKP/Af8A/wCAwgIC'
    'PtD4AaII4AIA/AACAEQAAb4INALC5AgA/5/+Ar/lyAIjzcQA6NpCAKPwzgL1cEQA/4vOAIDFOgI+'
    'OTwC5PfIAaIu/gIAEcQCHO/EBMIbKAH/AP/I4iZGkMDu4QAAAABJRU5ErkJggg=='
)

_ALPHANUM_V1_L = (
    'iVBORw0KGgoAAAANSUhEUgAAABcAAAAXAQAAAADIUekNAAAAZ0lEQVR4nAFcAKP/Af8A/wCA2gIC'
    'Ptz4AuQokAIA2AACACwAAL6K+gLCIAgA/+P+AIIZVgJpECwCqw7YAdEOnwDsN+4A/6DSAYAKAAI+'
    'VtwBogkbAgAAiAIA6lAEHAErBMIV/wH/AP8DTR//FUsC2QAAAABJRU5ErkJggg=='
)

_BYTE_V1_Q = (
    'iVBORw0KGgoAAAANSUhEUgAAABcAAAAXAQAAAADIUekNAAAAZ0lEQVR4nAFcAKP/Af8A/wCAggIE'
    'PvT4AuQwkAIA6AACAAwAAL7q+gLCwAgA/+f+AN4B8gHrutkC458IAvEvRALXKUgA/4TaAYAa3AC+'
    'xQoC5AowAgAM9AIAI3QBvtH/AsJmyAH/AP/RICYKs29tzwAAAABJRU5ErkJggg=='
)

_BYTE_V1_H = (
    'iVBORw0KGgoAAAANSUhEUgAAABcAAAAXAQAAAADIUekNAAAAZ0lEQVR4nAFcAKP/Af8A/wCAigIE'
    'PhD4AuQgkAIAxAACADQAAL7W+gLC1AgA/9v+BOnC/wHzRzgAgrhCAgPb9AIX/BwA/6PaAoEsuAC+'
    'ivYBogTsAgA45AIA2/QEHAasAsIoTAH/AP+gZCU8/1ZEnwAAAABJRU5ErkJggg=='
)

_BYTE_V7_M = (
    'iVBORw0KGgoAAAANSUhEUgAAAC8AAAAvAQAAAABbXK4BAAABVElEQVR4nAFJAbb+Af8AAAAA/wCA'
    '9i842gIAvuMQ9bb6AaL058iRtAIAE2JlPAAEAOR37XUAAb7iAxOIvALCCgf0bAgA/5EDljv+AKDw'
    'qALqDgD/9U69GS4BjCDwpyM8AOccYs5q3gCS/el023IA7VbRPpX2BPHsBkbLuQCxQv0KaPYBli+C'
    'Zt7jAP2a/NY8EgHC8u3BYTsCF5DmUKngAPg7qB3IIgHrz9EouDcCl/8P5Wf8AmHZ2SABFACQE5g3'
    'mAYCC/HKT84ABENXLBr+uAGn58MUIucEFwo02aAHAhHTu8aODALX33zZB0QCLcOWgwfYBMUOjhYI'
    'FwHjMrbtLMoEF1ML7DPrBMmc2Ae80wGy6jRWEtYB/7ORRRMjAoEr5y2f7AI+u8Hg+dwE5O7FlZZa'
    'AgAAotMT+AQAE5tZ4pwEHBZwCPqsAsLAUSa3FAH/AAAAAP9tP5CalbkRxgAAAABJRU5ErkJggg=='
)

_DAMAGED_NUMERIC_V1_M = (
    'iVBORw0KGgoAAAANSUhEUgAAABcAAAAXAQAAAADIUekNAAAAZ0lEQVR4nAFcAKP/Af8A/wCAwgIC'
    'PtD4AaII4AIA/AACAEQAAb4INALC5AgA/5/+Ar/lyAIjzcQA6MZCAKPszgL1jEQA/4vOAIDFOgI+'
    'OTwC5PfIAaIu/gIAEcQCHO/EBMIbKAH/AP/IyiZK+4fQUwAAAABJRU5ErkJggg=='
)


def _png(b64: str):
    from PIL import Image
    return Image.open(io.BytesIO(base64.b64decode(b64)))


def _invert_modules(b64: str, left: int, top: int, right: int, bottom: int):
    from PIL import ImageOps
    image = _png(b64).convert('L')
    quiet_zone = 1
    box = (left + quiet_zone, top + quiet_zone, right + quiet_zone, bottom + quiet_zone)
    image.paste(ImageOps.invert(image.crop(box)), box)
    return image


def _damage_codewords_of_a_version_1_code(b64: str, count: int):
    return _invert_modules(b64, 21 - 2 * count, 9, 21, 13)


def _enlarged_with_inverted_pixels(b64: str, scale: int, *pixels: tuple[int, int]):
    from PIL import Image, ImageOps
    base = _png(b64).convert('L')
    image = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
    for x, y in pixels:
        box = (x, y, x + 1, y + 1)
        image.paste(ImageOps.invert(image.crop(box)), box)
    return image


def _enlarged_with_stripes_across_the_light_ring_of_a_finder(b64: str, scale: int, stripes: int):
    from PIL import Image
    base = _png(b64).convert('L')
    image = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
    quiet_zone = 1
    left = (quiet_zone + 1) * scale
    right = (quiet_zone + 6) * scale
    for bar in (quiet_zone + 1, quiet_zone + 5):
        for stripe in range(stripes):
            row = bar * scale + 2 * stripe + 1
            image.paste(0, (left, row, right, row + 1))
    return image


def _enlarged_with_stripes_above_a_finder_and_a_long_light_run_below_it(b64: str, scale: int, stripes: int):
    from PIL import Image
    base = _png(b64).convert('L')
    image = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
    quiet_zone = 1
    left = (quiet_zone + 1) * scale
    right = (quiet_zone + 6) * scale
    for stripe in range(stripes):
        row = (quiet_zone + 1) * scale + 2 * stripe + 1
        image.paste(0, (left, row, right, row + 1))
    ring = (quiet_zone + 6) * scale
    image.paste(255, (left, ring, right, ring + scale))
    image.paste(0, (left, ring + scale + scale // 2, right, ring + 2 * scale))
    return image


def _enlarged_with_a_light_line_across_the_top_of_a_finder(b64: str, scale: int, offset: int, height: int):
    from PIL import Image
    base = _png(b64).convert('L')
    image = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
    quiet_zone = 1
    row = quiet_zone * scale + offset
    image.paste(255, (quiet_zone * scale, row, (quiet_zone + 7) * scale, row + height))
    return image


def _enlarged_with_a_light_line_down_a_finder(b64: str, scale: int, offset: int, width: int):
    from PIL import Image
    base = _png(b64).convert('L')
    image = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
    quiet_zone = 1
    column = quiet_zone * scale + offset
    image.paste(255, (column, quiet_zone * scale, column + width, (quiet_zone + 7) * scale))
    return image


def _enlarged_with_a_filled_box(b64: str, scale: int, shade: int, left: int, top: int, width: int, height: int):
    from PIL import Image
    base = _png(b64).convert('L')
    image = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
    image.paste(shade, (left, top, left + width, top + height))
    return image


def _enlarged_with_light_stripes_along_both_edges_of_the_center_of_a_finder(b64: str, scale: int, stripes: int):
    from PIL import Image
    base = _png(b64).convert('L')
    image = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
    quiet_zone = 1
    first = (quiet_zone + 2) * scale
    stop = (quiet_zone + 5) * scale
    for stripe in range(stripes):
        for row in (first + 2 * stripe + 1, stop - 2 - 2 * stripe):
            image.paste(255, (first, row, stop, row + 1))
    return image


def _enlarged_with_stripes_in_both_light_rings_of_a_finder_and_a_long_light_run_below_it(b64: str, scale: int, stripes: int):
    from PIL import Image
    base = _png(b64).convert('L')
    image = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
    quiet_zone = 1
    left = (quiet_zone + 1) * scale
    right = (quiet_zone + 6) * scale
    for stripe in range(stripes):
        for ring in (quiet_zone + 1, quiet_zone + 5):
            row = ring * scale + 2 * stripe + 1
            image.paste(0, (left, row, right, row + 1))
    ring = (quiet_zone + 6) * scale
    image.paste(255, (left, ring, right, ring + scale))
    image.paste(0, (left, ring + scale + scale // 2, right, ring + 2 * scale))
    return image


def _enlarged_with_a_dark_line_across_the_code_and_its_bottom_right_corner_pulled(
    b64: str, scale: int, row: int, height: int, pull: int
):
    from PIL import Image
    base = _png(b64).convert('L')
    image = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
    width, side = image.size
    image.paste(0, (0, row, width, row + height))
    corners = (0, 0, 0, side, width + pull, side + pull, width, 0)
    return image.transform(image.size, Image.Transform.QUAD, corners, Image.Resampling.BILINEAR, fillcolor=255)


def _modules_drawn_in(b64: str) -> list[list[bool]]:
    image = _png(b64).convert('L')
    quiet_zone = 1
    size = image.width - 2 * quiet_zone
    pixels = image.tobytes()
    return [
        [pixels[(row + quiet_zone) * image.width + column + quiet_zone] < 128 for column in range(size)]
        for row in range(size)
    ]


def _rs_encode(data: list[int], nsym: int) -> list[int]:
    from refinery.lib.qr.correct import gf_mul, gf_pow
    gen = [1]
    for i in range(nsym):
        new = [1, gf_pow(2, i)]
        result = [0] * (len(gen) + len(new) - 1)
        for a_i, a in enumerate(gen):
            for b_i, b in enumerate(new):
                result[a_i + b_i] ^= gf_mul(a, b)
        gen = result
    msg = list(data) + [0] * nsym
    for i in range(len(data)):
        coeff = msg[i]
        if coeff != 0:
            for j in range(1, len(gen)):
                msg[i + j] ^= gf_mul(gen[j], coeff)
    return msg[len(data):]


def _build_synthetic_qr(
    version: int,
    ec_level: int,
    mask_pattern: int,
    data_bits: list[int],
) -> list[list[bool]]:
    from refinery.lib.qr.tables import (
        EC_PARAMETERS,
        ECLevel,
        FORMAT_INFO_STRINGS,
        MASK_FUNCTIONS,
        version_size,
    )
    from refinery.lib.qr.decode import _build_function_pattern_mask

    size = version_size(version)
    params = EC_PARAMETERS[(version, ec_level)]
    data_cw = params.group1_data_cw

    if len(data_bits) + 4 <= data_cw * 8:
        data_bits = data_bits + [0, 0, 0, 0]
    while len(data_bits) % 8 != 0:
        data_bits.append(0)

    data_bytes: list[int] = []
    for i in range(0, len(data_bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(data_bits) and data_bits[i + j]:
                byte |= 1 << (7 - j)
        data_bytes.append(byte)
    pad = [0xEC, 0x11]
    while len(data_bytes) < data_cw:
        data_bytes.append(pad[len(data_bytes) % 2])
    data_bytes = data_bytes[:data_cw]

    ec_bytes = _rs_encode(data_bytes, params.ec_per_block)
    full_block = data_bytes + ec_bytes

    func_mask = _build_function_pattern_mask(version, size)
    modules = [[False] * size for _ in range(size)]

    def write_finder(r0: int, c0: int):
        for r in range(7):
            for c in range(7):
                dark = (
                    r == 0 or r == 6 or c == 0 or c == 6
                    or (2 <= r <= 4 and 2 <= c <= 4)
                )
                modules[r0 + r][c0 + c] = dark

    write_finder(0, 0)
    write_finder(0, size - 7)
    write_finder(size - 7, 0)

    for i in range(8, size - 8):
        modules[6][i] = (i % 2 == 0)
        modules[i][6] = (i % 2 == 0)
    modules[size - 8][8] = True

    bits: list[bool] = []
    for byte in full_block:
        for bit_pos in range(7, -1, -1):
            bits.append(bool(byte & (1 << bit_pos)))

    bit_idx = 0
    col = size - 1
    while col >= 0:
        if col == 6:
            col -= 1
        going_up = ((size - 1 - col) // 2) % 2 == 0
        rows = range(size - 1, -1, -1) if going_up else range(size)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if c < 0:
                    continue
                if not func_mask[row][c]:
                    if bit_idx < len(bits):
                        modules[row][c] = bits[bit_idx]
                    bit_idx += 1
        col -= 2

    mask_fn = MASK_FUNCTIONS[mask_pattern]
    for r in range(size):
        for c in range(size):
            if not func_mask[r][c] and mask_fn(r, c):
                modules[r][c] = not modules[r][c]

    ec_to_raw = {
        ECLevel.M: 0,
        ECLevel.L: 1,
        ECLevel.H: 2,
        ECLevel.Q: 3,
    }
    fmt_idx = (ec_to_raw[ec_level] << 3) | mask_pattern
    fmt_bits = FORMAT_INFO_STRINGS[fmt_idx]

    for i in range(6):
        modules[8][i] = bool(fmt_bits & (1 << (14 - i)))
    modules[8][7] = bool(fmt_bits & (1 << 8))
    modules[8][8] = bool(fmt_bits & (1 << 7))
    modules[7][8] = bool(fmt_bits & (1 << 6))
    for i in range(6):
        modules[5 - i][8] = bool(fmt_bits & (1 << (5 - i)))

    for i in range(7):
        modules[size - 1 - i][8] = bool(fmt_bits & (1 << (14 - i)))
    for i in range(8):
        modules[8][size - 8 + i] = bool(fmt_bits & (1 << (7 - i)))

    return modules


def _picture_of(modules: list[list[bool]]) -> Image:
    from PIL import Image, ImageOps
    size = len(modules)
    image = Image.frombytes('L', (size, size), bytes(0 if dark else 255 for row in modules for dark in row))
    image = ImageOps.expand(image, 4, 255)
    return image.resize((image.width * 6, image.height * 6), Image.Resampling.NEAREST)


def _picture_of_bits(bits: list[int]) -> bytes:
    from refinery.lib.qr.tables import ECLevel
    stream = io.BytesIO()
    _picture_of(_build_synthetic_qr(1, ECLevel.L, 0, bits)).save(stream, 'PNG')
    return stream.getvalue()


def _encode_text(text: bytes) -> list[int]:
    return _encode_bits(0b0100, (len(text), 8), *((byte, 8) for byte in text))


def _encode_alphanumeric(text: str) -> list[int]:
    from refinery.lib.qr.tables import ALPHANUMERIC_CHARSET
    values = [ALPHANUMERIC_CHARSET.index(letter) for letter in text]
    pairs = [(high * 45 + low, 11) for high, low in zip(values[::2], values[1::2])]
    if len(values) % 2:
        pairs.append((values[-1], 6))
    return _encode_bits(0b0010, (len(text), 9), *pairs)


def _encode_bits(mode: int, *values: tuple[int, int]) -> list[int]:
    bits: list[int] = []
    for val, width in [(mode, 4)] + list(values):
        for bp in range(width - 1, -1, -1):
            bits.append((val >> bp) & 1)
    return bits


class TestQRDecoder(TestUnitBase):

    def test_real_world_qr_code_phishing(self):
        data = self.download_sample(
            '6bc6d99524b46def23295d8a52c8973651338053d142386fd5d4e9c25501c071')
        test = (
            data
            | self.ldu('xt', 'word/media/image2.png')
            | self.load()
            | self.ldu('urlfix')
            | str
        )
        self.assertEqual(
            test, 'https:''//''tolviaes''.''ru''.''com/MdsopLs/')

    def test_every_image_of_one_run_is_decoded(self):
        images = [base64.b64decode(_BYTE_V7_M), base64.b64decode(_NUMERIC_V1_M)]
        self.assertEqual(images | self.load() | [], [b'A' * 120, b'01234567890123'])

    def test_codes_of_a_series_carry_their_part_the_number_of_parts_and_the_series_id(self):
        images = [
            _picture_of_bits(_encode_bits(0b0011, (part - 1, 4), (2 - 1, 4), (0x55, 8)) + _encode_text(text))
            for part, text in ((2, b'world'), (1, b'hello'))
        ]
        chunks = images | self.load() | []
        self.assertEqual(
            [(bytes(chunk), chunk['part'], chunk['parts'], chunk['series']) for chunk in chunks],
            [(b'world', 2, 2, 0x55), (b'hello', 1, 2, 0x55)])

    def test_a_code_that_belongs_to_no_series_carries_no_part_number(self):
        chunk, = [base64.b64decode(_NUMERIC_V1_M)] | self.load() | []
        self.assertNotIn('part', chunk.meta.keys())

    def test_a_code_that_holds_only_text_of_an_unknown_kind_gives_no_output_but_a_warning(self):
        data = _picture_of_bits(_encode_bits(0b1111, (0xAA, 8)))
        with self.load_logged() as (unit, messages):
            self.assertEqual(list(unit.process(data)), [])
        self.assertTrue(any('incomplete' in message for message in messages), messages)

    def test_text_of_an_unknown_kind_ends_the_payload_with_a_warning(self):
        data = _picture_of_bits(_encode_text(b'known') + _encode_bits(0b1111, (0xAA, 8)))
        with self.load_logged() as (unit, messages):
            self.assertEqual([bytes(payload) for payload in unit.process(data)], [b'known'])
        self.assertTrue(any('incomplete' in message for message in messages), messages)


class TestQRLibrary(unittest.TestCase):

    def _decode_png(self, b64: str) -> list[bytes]:
        return qrlib.load(_png(b64))

    def test_numeric_mode(self):
        results = self._decode_png(_NUMERIC_V1_M)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], b'01234567890123')

    def test_alphanumeric_mode(self):
        results = self._decode_png(_ALPHANUM_V1_L)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], b'HELLO WORLD')

    def test_ec_level_q(self):
        results = self._decode_png(_BYTE_V1_Q)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], b'binary\x00\xff')

    def test_ec_level_h(self):
        results = self._decode_png(_BYTE_V1_H)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], b'test')

    def test_large_version_multi_block(self):
        results = self._decode_png(_BYTE_V7_M)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], b'A' * 120)

    def test_error_correction(self):
        results = self._decode_png(_DAMAGED_NUMERIC_V1_M)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0], b'01234567890123')

    def test_no_qr_found(self):
        from PIL import Image
        img = Image.new('L', (50, 50), 255)
        self.assertEqual(qrlib.load(img), [])

    def test_kanji_mode(self):
        from refinery.lib.qr.tables import ECLevel
        from refinery.lib.qr.decode import decode_qr_grid
        bits = _encode_bits(
            0b1000,
            (1, 8),
            (1, 13),
        )
        modules = _build_synthetic_qr(1, ECLevel.L, 0, bits)
        result = decode_qr_grid(modules, 1)
        self.assertEqual(result, b'\x81\x41')

    def test_kanji_mode_high_range(self):
        from refinery.lib.qr.tables import ECLevel
        from refinery.lib.qr.decode import decode_qr_grid
        val = 0x1F40
        bits = _encode_bits(0b1000, (1, 8), (val, 13))
        modules = _build_synthetic_qr(1, ECLevel.L, 0, bits)
        result = decode_qr_grid(modules, 1)
        high = val // 0xC0
        low = val % 0xC0
        code = (high << 8) | low
        code += 0xC140
        self.assertEqual(result, code.to_bytes(2, 'big'))

    def test_eci_single_byte(self):
        from refinery.lib.qr.tables import ECLevel
        from refinery.lib.qr.decode import decode_qr_grid
        bits = _encode_bits(0b0111, (26, 8))
        bits += _encode_bits(0b0100, (4, 8))
        for byte in b'test':
            bits += _encode_bits(0, (byte, 8))[4:]
        modules = _build_synthetic_qr(1, ECLevel.L, 0, bits)
        result = decode_qr_grid(modules, 1)
        self.assertEqual(result, b'test')

    def test_eci_two_byte(self):
        from refinery.lib.qr.tables import ECLevel
        from refinery.lib.qr.decode import decode_qr_grid
        bits = _encode_bits(0b0111, (0x83, 8), (0x84, 8))
        bits += _encode_bits(0b0100, (2, 8))
        for byte in b'hi':
            bits += _encode_bits(0, (byte, 8))[4:]
        modules = _build_synthetic_qr(1, ECLevel.L, 0, bits)
        result = decode_qr_grid(modules, 1)
        self.assertEqual(result, b'hi')

    def test_eci_three_byte(self):
        from refinery.lib.qr.tables import ECLevel
        from refinery.lib.qr.decode import decode_qr_grid
        bits = _encode_bits(0b0111, (0xC0, 8), (0x00, 8), (0x01, 8))
        bits += _encode_bits(0b0100, (2, 8))
        for byte in b'ab':
            bits += _encode_bits(0, (byte, 8))[4:]
        modules = _build_synthetic_qr(1, ECLevel.L, 0, bits)
        result = decode_qr_grid(modules, 1)
        self.assertEqual(result, b'ab')

    def test_decode_exception_is_skipped(self):
        from PIL import Image
        img = Image.new('L', (50, 50), 0)
        self.assertEqual(qrlib.load(img), [])

    def test_rs_correct_no_errors(self):
        from refinery.lib.qr.correct import rs_correct
        data = [0x40, 0x44, 0x56, 0x56, 0xF0, 0xEC, 0x11, 0xEC, 0x11]
        nsym = 7
        ec = _rs_encode(data, nsym)
        block = bytearray(data + ec)
        corrected = rs_correct(block, nsym)
        self.assertEqual(list(corrected), data)

    def test_rs_correct_with_errors(self):
        from refinery.lib.qr.correct import rs_correct
        data = [0x40, 0x44, 0x56, 0x56, 0xF0, 0xEC, 0x11, 0xEC, 0x11]
        nsym = 7
        block = bytearray(data + _rs_encode(data, nsym))
        block[0] ^= 0xFF
        block[3] ^= 0x42
        self.assertEqual(list(rs_correct(block, nsym)), data)

    def test_rs_uncorrectable_raises(self):
        from refinery.lib.qr.correct import rs_correct
        data = [0x10, 0x20, 0x30, 0x40]
        nsym = 4
        ec = _rs_encode(data, nsym)
        block = bytearray(data + ec)
        for i in range(len(block)):
            block[i] ^= 0xFF
        with self.assertRaises(ValueError):
            rs_correct(block, nsym)

    def test_gf_edge_cases(self):
        from refinery.lib.qr.correct import gf_mul, gf_div, gf_pow
        self.assertEqual(gf_mul(0, 123), 0)
        self.assertEqual(gf_mul(123, 0), 0)
        self.assertEqual(gf_div(0, 123), 0)
        with self.assertRaises(ZeroDivisionError):
            gf_div(1, 0)
        self.assertEqual(gf_pow(0, 5), 0)

    def test_hamming_distance(self):
        from refinery.lib.qr.decode import _hamming_distance
        self.assertEqual(_hamming_distance(0, 0), 0)
        self.assertEqual(_hamming_distance(0xFF, 0x00), 8)
        self.assertEqual(_hamming_distance(0b1010, 0b0101), 4)

    def test_version_info_large(self):
        from refinery.lib.qr.decode import read_version_info
        from refinery.lib.qr.tables import version_size
        size = version_size(7)
        modules = [[False] * size for _ in range(size)]
        version = read_version_info(modules, size)
        self.assertGreaterEqual(version, 1)

    def test_char_count_bits_groups(self):
        from refinery.lib.qr.tables import char_count_bits
        self.assertEqual(char_count_bits('numeric', 1), 10)
        self.assertEqual(char_count_bits('numeric', 9), 10)
        self.assertEqual(char_count_bits('numeric', 10), 12)
        self.assertEqual(char_count_bits('numeric', 26), 12)
        self.assertEqual(char_count_bits('numeric', 27), 14)
        self.assertEqual(char_count_bits('numeric', 40), 14)

    def test_gf_poly_mul(self):
        from refinery.lib.qr.correct import gf_poly_mul
        self.assertEqual(gf_poly_mul([1], [1]), [1])
        self.assertEqual(gf_poly_mul([1, 0], [1, 0]), [1, 0, 0])
        result = gf_poly_mul([1, 2], [1, 3])
        self.assertEqual(len(result), 3)
        self.assertEqual(result[0], 1)

    def test_gf_poly_eval(self):
        from refinery.lib.qr.correct import gf_poly_eval
        self.assertEqual(gf_poly_eval([0], 5), 0)
        self.assertEqual(gf_poly_eval([1, 0], 5), 5)
        self.assertEqual(gf_poly_eval([1], 0), 1)

    def test_rs_find_errors_positions(self):
        from refinery.lib.qr.correct import rs_find_errors, gf_pow
        # A single-error locator polynomial: (1 + alpha^i * x)
        # For position n-1-0 = n-1 with n=16: alpha^(n-1) = alpha^15
        n = 16
        pos = 5
        alpha_i = gf_pow(2, n - 1 - pos)
        locator = [1, alpha_i]
        positions = rs_find_errors(locator, n)
        self.assertEqual(positions, [pos])

    def test_rs_find_errors_no_roots(self):
        from refinery.lib.qr.correct import rs_find_errors
        with self.assertRaises(ValueError):
            rs_find_errors([1, 1, 1], 8)

    def test_rs_correct_single_error(self):
        from refinery.lib.qr.correct import rs_correct
        data = [0x40, 0x44, 0x56, 0x56, 0xF0, 0xEC, 0x11, 0xEC, 0x11]
        nsym = 7
        block = bytearray(data + _rs_encode(data, nsym))
        block[4] ^= 0x33
        self.assertEqual(list(rs_correct(block, nsym)), data)

    def test_numeric_single_remainder(self):
        from refinery.lib.qr.tables import ECLevel
        from refinery.lib.qr.decode import decode_qr_grid
        bits = _encode_bits(0b0001, (4, 10))
        for triplet in ['012']:
            val = int(triplet)
            for bp in range(9, -1, -1):
                bits.append((val >> bp) & 1)
        val = 3
        for bp in range(3, -1, -1):
            bits.append((val >> bp) & 1)
        modules = _build_synthetic_qr(1, ECLevel.L, 0, bits)
        result = decode_qr_grid(modules, 1)
        self.assertEqual(result, b'0123')

    def test_unknown_mode_skipped(self):
        from refinery.lib.qr.tables import ECLevel
        from refinery.lib.qr.decode import decode_qr_grid
        bits = _encode_bits(0b0100, (2, 8))
        for byte in b'AB':
            bits += _encode_bits(0, (byte, 8))[4:]
        bits += [1, 1, 1, 1]
        modules = _build_synthetic_qr(1, ECLevel.L, 0, bits)
        result = decode_qr_grid(modules, 1)
        self.assertEqual(result, b'AB')

    def test_chinese_text_is_returned_as_gb2312(self):
        text = '\u4e2d\u6587\u4e8c\u7ef4\u7801'
        values = []
        for high, low in zip(*[iter(text.encode('gb2312'))] * 2):
            values.append(((high - (0xA1 if high < 0xB0 else 0xA6)) * 0x60 + low - 0xA1, 13))
        data = _picture_of_bits(_encode_bits(0b1101, (1, 4), (len(text), 8), *values))
        self.assertEqual(qrlib.load(self._opened(data)), [text.encode('gb2312')])

    def test_a_percent_sign_separates_the_fields_of_product_data_in_alphanumeric_text(self):
        data = _picture_of_bits(_encode_bits(0b0101) + _encode_alphanumeric('10AB%21C%%D'))
        self.assertEqual(qrlib.load(self._opened(data)), [b'10AB\x1D21C%D'])

    def test_a_percent_sign_in_plain_bytes_of_product_data_stays(self):
        data = _picture_of_bits(_encode_bits(0b0101) + _encode_text(b'10AB%21'))
        self.assertEqual(qrlib.load(self._opened(data)), [b'10AB%21'])

    def test_a_percent_sign_in_alphanumeric_text_without_product_data_stays(self):
        data = _picture_of_bits(_encode_alphanumeric('50%%OFF%'))
        self.assertEqual(qrlib.load(self._opened(data)), [b'50%%OFF%'])

    def test_the_industry_indicator_comes_before_the_payload(self):
        for value, indicator in ((37, b'37'), (5, b'05'), (ord('a') + 100, b'a')):
            with self.subTest(indicator=indicator):
                data = _picture_of_bits(_encode_bits(0b1001, (value, 8)) + _encode_text(b'hello'))
                self.assertEqual(qrlib.load(self._opened(data)), [indicator + b'hello'])

    @staticmethod
    def _opened(data: bytes) -> Image:
        from PIL import Image
        return Image.open(io.BytesIO(data))

    def test_format_info_unreadable(self):
        from refinery.lib.qr.decode import read_format_info
        from refinery.lib.qr.tables import version_size
        size = version_size(1)
        modules = [[True] * size for _ in range(size)]
        with self.assertRaises(ValueError):
            read_format_info(modules)

    def test_binarize_small_image(self):
        from PIL import Image
        from refinery.lib.qr.binarize import binarize, rows_of
        img = Image.new('L', (20, 20), 128)
        result = rows_of(binarize(img))
        self.assertEqual(len(result), 20)
        self.assertEqual(len(result[0]), 20)

    def test_binarize_even_block_size(self):
        from PIL import Image
        from refinery.lib.qr.binarize import binarize, rows_of
        img = Image.new('L', (64, 64), 200)
        result = rows_of(binarize(img))
        self.assertEqual(len(result), 64)

    def test_version_mismatch_decode(self):
        from refinery.lib.qr.tables import ECLevel
        from refinery.lib.qr.decode import decode_qr_grid
        bits = _encode_bits(0b0100, (2, 8))
        for byte in b'AB':
            bits += _encode_bits(0, (byte, 8))[4:]
        modules = _build_synthetic_qr(1, ECLevel.L, 0, bits)
        result = decode_qr_grid(modules, 2)
        self.assertIsInstance(result, bytes)

    def test_deinterleave_group2(self):
        from refinery.lib.qr.decode import _deinterleave_blocks
        from refinery.lib.qr.tables import ECLevel
        blocks = _deinterleave_blocks(bytearray(196), 7, ECLevel.Q)
        self.assertEqual(len(blocks), 6)

    def test_error_correction_recovers_flipped_data_modules(self):
        from refinery.lib.qr.decode import (
            decode_qr_grid, _build_function_pattern_mask)
        from refinery.lib.qr.reader import codes
        grids = codes(_png(_NUMERIC_V1_M))
        self.assertEqual(len(grids), 1)
        grid = grids[0]
        function_mask = _build_function_pattern_mask(grid.version, grid.size)
        modules = [row[:] for row in grid.modules]
        flips = 0
        for r in range(grid.size):
            for c in range(grid.size):
                if not function_mask[r][c]:
                    modules[r][c] = not modules[r][c]
                    flips += 1
                    if flips >= 4:
                        break
            if flips >= 4:
                break
        self.assertEqual(
            decode_qr_grid(modules, grid.version), b'01234567890123')

    def test_version_info_misread_overridden_by_grid(self):
        from refinery.lib.qr.decode import decode_qr_grid, read_version_info
        from refinery.lib.qr.reader import codes
        from refinery.lib.qr.tables import VERSION_INFO_STRINGS
        grids = codes(_png(_BYTE_V7_M))
        self.assertEqual(len(grids), 1)
        grid = grids[0]
        size = grid.size
        modules = [row[:] for row in grid.modules]
        code = VERSION_INFO_STRINGS[8]
        for i in range(6):
            for j in range(3):
                modules[i][size - 11 + j] = bool(code & (1 << (i * 3 + j)))
        for i in range(3):
            for j in range(6):
                modules[size - 11 + i][j] = bool(code & (1 << (j * 3 + i)))
        self.assertEqual(read_version_info(modules, size), 8)
        self.assertEqual(decode_qr_grid(modules, grid.version), b'A' * 120)

    def test_decode_high_resolution_with_alignment(self):
        from PIL import Image
        base = _png(_BYTE_V7_M).convert('L')
        big = base.resize((base.width * 8, base.height * 8), Image.NEAREST)
        self.assertEqual(qrlib.load(big), [b'A' * 120])

    def test_version_1_codes_drawn_with_large_modules_decode_to_their_payloads(self):
        from PIL import Image
        codes = [
            (_NUMERIC_V1_M, b'01234567890123'),
            (_ALPHANUM_V1_L, b'HELLO WORLD'),
            (_BYTE_V1_Q, b'binary\x00\xff'),
            (_BYTE_V1_H, b'test'),
        ]
        for code, payload in codes:
            base = _png(code).convert('L')
            for scale in (3, 6, 10):
                with self.subTest(payload=payload, scale=scale):
                    big = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
                    self.assertEqual(qrlib.load(big), [payload])

    def test_a_code_with_one_light_pixel_at_the_centre_of_a_finder_drawn_with_3_pixel_modules_still_decodes(self):
        from PIL import Image
        base = _png(_NUMERIC_V1_M).convert('L')
        for column, row in ((4, 4), (18, 4), (4, 18)):
            with self.subTest(column=column, row=row):
                big = base.resize((base.width * 3, base.height * 3), Image.Resampling.NEAREST)
                big.putpixel((column * 3 + 1, row * 3 + 1), 255)
                self.assertEqual(qrlib.load(big), [b'01234567890123'])

    def test_a_code_with_a_hole_of_up_to_a_third_of_a_module_at_the_centre_of_a_finder_still_decodes(self):
        from PIL import Image
        base = _png(_NUMERIC_V1_M).convert('L')
        for scale, side in ((4, 1), (6, 2), (9, 3), (10, 3)):
            for column, row in ((4, 4), (18, 4), (4, 18)):
                with self.subTest(scale=scale, side=side, column=column, row=row):
                    big = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
                    left = column * scale + (scale - side) // 2
                    top = row * scale + (scale - side) // 2
                    big.paste(255, (left, top, left + side, top + side))
                    self.assertEqual(qrlib.load(big), [b'01234567890123'])

    def test_codes_enlarged_two_and_a_half_times_with_bilinear_interpolation_decode_to_their_payloads(self):
        from PIL import Image
        for code, payload in ((_ALPHANUM_V1_L, b'HELLO WORLD'), (_DAMAGED_NUMERIC_V1_M, b'01234567890123')):
            with self.subTest(payload=payload):
                base = _png(code).convert('L')
                big = base.resize((base.width * 5 // 2, base.height * 5 // 2), Image.Resampling.BILINEAR)
                self.assertEqual(qrlib.load(big), [payload])

    def test_enlarged_image_decodes_to_the_same_payload_in_few_traced_bytes_per_pixel(self):
        from PIL import Image
        base = _png(_BYTE_V7_M).convert('L')
        self.assertEqual(qrlib.load(base), [b'A' * 120])
        big = base.resize((base.width * 20, base.height * 20), Image.Resampling.NEAREST)
        tracemalloc.start()
        try:
            payloads = qrlib.load(big)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(payloads, [b'A' * 120])
        self.assertLess(peak / (big.width * big.height), 8)

    def test_a_code_with_more_damaged_codewords_than_its_error_correction_codewords_can_repair_is_refused(self):
        for level, code, count in (('L', _ALPHANUM_V1_L, 4), ('M', _NUMERIC_V1_M, 6)):
            with self.subTest(level=level, count=count):
                self.assertEqual(qrlib.load(_damage_codewords_of_a_version_1_code(code, count)), [])

    def test_version_1_codes_are_refused_with_one_damaged_codeword_more_than_the_specification_lets_them_correct(self):
        for level, code, count in (('L', _ALPHANUM_V1_L, 3), ('M', _NUMERIC_V1_M, 5)):
            with self.subTest(level=level, count=count):
                self.assertEqual(qrlib.load(_damage_codewords_of_a_version_1_code(code, count)), [])

    def test_version_1_codes_are_corrected_up_to_the_number_of_damaged_codewords_the_specification_allows(self):
        codes = [
            (_ALPHANUM_V1_L, 2, b'HELLO WORLD'),
            (_NUMERIC_V1_M, 4, b'01234567890123'),
            (_BYTE_V1_Q, 6, b'binary\x00\xff'),
        ]
        for code, count, payload in codes:
            with self.subTest(payload=payload, count=count):
                self.assertEqual(qrlib.load(_damage_codewords_of_a_version_1_code(code, count)), [payload])

    def test_a_version_7_code_enlarged_by_whole_factors_is_sampled_exactly_as_drawn(self):
        from PIL import Image
        from refinery.lib.qr.reader import codes
        base = _png(_BYTE_V7_M).convert('L')
        drawn = _modules_drawn_in(_BYTE_V7_M)
        for scale in (1, 2, 3, 5, 8):
            with self.subTest(scale=scale):
                big = base.resize((base.width * scale, base.height * scale), Image.Resampling.NEAREST)
                self.assertEqual([grid.modules for grid in codes(big)], [drawn])

    def test_a_version_7_code_enlarged_with_interpolation_is_sampled_exactly_as_drawn(self):
        from PIL import Image
        from refinery.lib.qr.reader import codes
        base = _png(_BYTE_V7_M).convert('L')
        drawn = _modules_drawn_in(_BYTE_V7_M)
        for method in (Image.Resampling.BILINEAR, Image.Resampling.BICUBIC, Image.Resampling.LANCZOS):
            for factor in (3.0, 4.0, 5.0):
                with self.subTest(method=method.name, factor=factor):
                    side = int(base.width * factor)
                    big = base.resize((side, side), method)
                    self.assertEqual([grid.modules for grid in codes(big)], [drawn])

    def test_a_finder_whose_light_ring_is_broken_by_two_dark_pixels_on_its_diagonal_is_found(self):
        image = _enlarged_with_inverted_pixels(_NUMERIC_V1_M, 10, (162, 22), (166, 26))
        self.assertEqual(qrlib.load(image), [b'01234567890123'])

    def test_a_finder_with_inverted_pixels_in_its_outer_ring_and_at_its_center_edge_on_its_center_row_is_found(self):
        image = _enlarged_with_inverted_pixels(_BYTE_V7_M, 4, (6, 18), (12, 18))
        self.assertEqual(qrlib.load(image), [b'A' * 120])

    def test_a_code_enlarged_by_3_2_with_bilinear_interpolation_decodes(self):
        from PIL import Image
        base = _png(_ALPHANUM_V1_L).convert('L')
        side = int(base.width * 3.2)
        self.assertEqual(qrlib.load(base.resize((side, side), Image.Resampling.BILINEAR)), [b'HELLO WORLD'])

    def test_a_code_with_inverted_pixels_at_the_centers_of_three_modules_in_three_codewords_decodes(self):
        image = _enlarged_with_inverted_pixels(_ALPHANUM_V1_L, 3, (64, 31), (58, 31), (52, 31))
        self.assertEqual(qrlib.load(image), [b'HELLO WORLD'])

    def test_codes_enlarged_twice_with_interpolation_decode_to_their_payloads(self):
        from PIL import Image
        codes = [
            (_NUMERIC_V1_M, b'01234567890123'),
            (_ALPHANUM_V1_L, b'HELLO WORLD'),
            (_BYTE_V1_Q, b'binary\x00\xff'),
            (_BYTE_V1_H, b'test'),
            (_BYTE_V7_M, b'A' * 120),
        ]
        for method in (Image.Resampling.BILINEAR, Image.Resampling.BICUBIC, Image.Resampling.LANCZOS):
            for code, payload in codes:
                with self.subTest(method=method.name, payload=payload[:14]):
                    base = _png(code).convert('L')
                    self.assertEqual(qrlib.load(base.resize((base.width * 2, base.height * 2), method)), [payload])

    def test_a_version_7_code_enlarged_by_2_85_with_bilinear_interpolation_decodes(self):
        from PIL import Image
        base = _png(_BYTE_V7_M).convert('L')
        side = int(base.width * 2.85)
        self.assertEqual(qrlib.load(base.resize((side, side), Image.Resampling.BILINEAR)), [b'A' * 120])

    def test_a_code_with_2_pixel_modules_and_an_inverted_pixel_in_a_finder_center_is_sampled_exactly_as_drawn(self):
        from refinery.lib.qr.reader import codes
        image = _enlarged_with_inverted_pixels(_NUMERIC_V1_M, 2, (8, 8))
        self.assertEqual([grid.modules for grid in codes(image)], [_modules_drawn_in(_NUMERIC_V1_M)])

    def test_alphanumeric_out_of_range_is_safe(self):
        from refinery.lib.qr.tables import ECLevel
        from refinery.lib.qr.decode import decode_qr_grid
        bits = _encode_bits(0b0010, (2, 9))
        for bp in range(10, -1, -1):
            bits.append((2025 >> bp) & 1)
        modules = _build_synthetic_qr(1, ECLevel.L, 0, bits)
        self.assertEqual(decode_qr_grid(modules, 1), b'')


class TestQRLibraryWork(TestBase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        qrlib.load(_enlarged_with_stripes_across_the_light_ring_of_a_finder(_NUMERIC_V1_M, 81, 1))

    def test_a_code_whose_finder_ring_is_crossed_by_pixel_wide_stripes_decodes(self):
        image = _enlarged_with_stripes_across_the_light_ring_of_a_finder(_NUMERIC_V1_M, 12, 6)
        self.assertEqual(qrlib.load(image), [b'01234567890123'])

    def test_a_code_whose_finder_has_a_light_line_two_pixels_high_across_its_dark_outer_ring_decodes(self):
        image = _enlarged_with_a_light_line_across_the_top_of_a_finder(_NUMERIC_V1_M, 5, 2, 2)
        self.assertEqual(qrlib.load(image), [b'01234567890123'])

    def test_a_code_whose_finder_has_a_light_line_two_pixels_high_across_the_top_of_its_center_decodes(self):
        image = _enlarged_with_a_light_line_across_the_top_of_a_finder(_NUMERIC_V1_M, 4, 9, 2)
        self.assertEqual(qrlib.load(image), [b'01234567890123'])

    def test_a_code_whose_finder_has_a_light_line_two_pixels_wide_down_the_left_of_its_center_decodes(self):
        image = _enlarged_with_a_light_line_down_a_finder(_NUMERIC_V1_M, 6, 15, 2)
        self.assertEqual(qrlib.load(image), [b'01234567890123'])

    def test_a_code_whose_finder_has_a_light_line_two_pixels_wide_from_its_top_edge_into_its_center_decodes(self):
        image = _enlarged_with_a_filled_box(_NUMERIC_V1_M, 7, 255, 35, 7, 2, 32)
        self.assertEqual(qrlib.load(image), [b'01234567890123'])

    def test_a_code_with_a_dark_line_down_the_light_ring_of_its_last_alignment_pattern_is_sampled_exactly_as_drawn(self):
        from refinery.lib.qr.reader import codes
        image = _enlarged_with_a_filled_box(_BYTE_V7_M, 5, 0, 201, 185, 2, 25)
        self.assertEqual([grid.modules for grid in codes(image)], [_modules_drawn_in(_BYTE_V7_M)])

    def test_a_perspective_code_whose_last_alignment_pattern_is_crossed_by_a_dark_line_two_pixels_high_decodes(self):
        image = _enlarged_with_a_dark_line_across_the_code_and_its_bottom_right_corner_pulled(_BYTE_V7_M, 5, 201, 2, 6)
        self.assertEqual(qrlib.load(image), [b'A' * 120])

    def test_the_work_of_locating_a_code_grows_linearly_with_the_pixel_wide_stripes_across_a_finder_ring(self):
        from refinery.lib.qr.reader import codes
        drawn = _modules_drawn_in(_NUMERIC_V1_M)

        def work(stripes: int) -> int:
            image = _enlarged_with_stripes_across_the_light_ring_of_a_finder(_NUMERIC_V1_M, 81, stripes)
            grids: list = []
            count = lines_executed(lambda: grids.extend(codes(image)))
            self.assertEqual([grid.modules for grid in grids], [drawn])
            return count
        self.assertWorkGrowsLinearly(work, 4)

    def test_the_work_of_locating_grows_linearly_with_stripes_above_a_finder_with_a_long_light_run_below_it(self):
        from refinery.lib.qr.reader import codes

        def work(stripes: int) -> int:
            image = _enlarged_with_stripes_above_a_finder_and_a_long_light_run_below_it(_NUMERIC_V1_M, 27, stripes)
            grids: list = []
            count = lines_executed(lambda: grids.extend(codes(image)))
            self.assertEqual([grid.payload for grid in grids], [b'01234567890123'])
            return count
        self.assertWorkGrowsLinearly(work, 2)

    def test_the_work_of_locating_a_code_grows_linearly_with_light_stripes_along_both_edges_of_a_finder_center(self):
        from refinery.lib.qr.reader import codes
        drawn = _modules_drawn_in(_NUMERIC_V1_M)

        def work(stripes: int) -> int:
            image = _enlarged_with_light_stripes_along_both_edges_of_the_center_of_a_finder(_NUMERIC_V1_M, 27, stripes)
            grids: list = []
            count = lines_executed(lambda: grids.extend(codes(image)))
            self.assertEqual([grid.modules for grid in grids], [drawn])
            return count
        self.assertWorkGrowsLinearly(work, 2)

    def test_the_work_of_locating_grows_linearly_with_stripes_in_both_light_rings_of_a_finder_with_a_long_light_run_below(self):
        from refinery.lib.qr.reader import codes

        def work(stripes: int) -> int:
            image = _enlarged_with_stripes_in_both_light_rings_of_a_finder_and_a_long_light_run_below_it(_NUMERIC_V1_M, 40, stripes)
            grids: list = []
            count = lines_executed(lambda: grids.extend(codes(image)))
            self.assertEqual([grid.payload for grid in grids], [b'01234567890123'])
            return count
        self.assertWorkGrowsLinearly(work, 2)
