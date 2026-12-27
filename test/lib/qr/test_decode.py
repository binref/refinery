from __future__ import annotations

from refinery.lib.qr import load
from refinery.lib.qr.reader import codes

from ... import TestBase
from . import pictures


class TestKindsOfText(TestBase):

    def test_text_of_every_kind_length_and_correction_level_is_read(self):
        for name, code, payload in (
            ('digits', pictures.DIGITS, b'01234567890123'),
            ('one digit after a group of three', pictures.FOUR_DIGITS, b'0123'),
            ('digits in version 9', pictures.DIGITS_V9, b'0123456789' * 4),
            ('digits in version 10', pictures.DIGITS_V10, b'0123456789' * 4),
            ('digits in version 26', pictures.DIGITS_V26, b'0123456789' * 4),
            ('digits in version 27', pictures.DIGITS_V27, b'0123456789' * 4),
            ('letters', pictures.LETTERS, b'HELLO WORLD'),
            ('letters in version 10', pictures.LETTERS_V10, b'HELLO WORLD ' * 4),
            ('letters in version 30', pictures.LETTERS_V30, b'HELLO WORLD ' * 4),
            ('bytes at level Q', pictures.BYTES, b'binary\x00\xFF'),
            ('bytes at level H', pictures.WORD, b'test'),
            ('bytes in several blocks', pictures.LONG, b'A' * 120),
            ('Japanese in version 10', pictures.KANJI_V10, b'\x93\xFA\x96\x7B\x8C\xEA' * 4),
            ('character set 26', pictures.ECI_26, b'test'),
            ('character set 899', pictures.ECI_899, b'test'),
            ('character set 16384', pictures.ECI_16384, b'test'),
        ):
            with self.subTest(name):
                self.assertEqual(load(pictures.plain(code)), [payload])

    def test_rare_japanese_characters_are_returned_as_shift_jis(self):
        self.assertEqual(load(pictures.plain(pictures.RARE_KANJI)), [b'\xE0\x40\x9F\xF7'])

    def test_a_percent_sign_separates_the_fields_of_product_data_in_alphanumeric_text(self):
        self.assertEqual(load(pictures.plain(pictures.PRODUCT)), [b'10AB\x1D21C%D'])

    def test_a_percent_sign_in_plain_bytes_of_product_data_stays(self):
        self.assertEqual(load(pictures.plain(pictures.PRODUCT_BYTES)), [b'10ab%21'])

    def test_a_percent_sign_in_alphanumeric_text_without_product_data_stays(self):
        self.assertEqual(load(pictures.plain(pictures.PERCENT_SIGNS)), [b'50%%OFF%'])

    def test_the_industry_indicator_comes_before_the_payload(self):
        for code, payload in (
            (pictures.INDUSTRY_37, b'37hello'),
            (pictures.INDUSTRY_05, b'05hello'),
            (pictures.INDUSTRY_A, b'ahello'),
        ):
            with self.subTest(payload=payload):
                self.assertEqual(load(pictures.plain(code)), [payload])


class TestMissingCharacters(TestBase):

    def _read(self, code: str) -> list[tuple[bytes, int]]:
        return [(found.payload, found.missing) for found in codes(pictures.plain(code))]

    def test_characters_whose_number_is_out_of_range_are_left_out_of_the_payload_and_counted(self):
        for name, code, payload, missing in (
            ('pair of letters before bytes', pictures.PAIR_OF_LETTERS_OUT_OF_RANGE, b'okABCDEFGHIJKLMNOPabcdefgh', 2),
            ('last letter', pictures.LAST_LETTER_OUT_OF_RANGE, b'okABCDEFGHIJKLMNOPQR', 1),
            ('three digits before bytes', pictures.THREE_DIGITS_OUT_OF_RANGE, b'ok123456789012345abcdefghi', 3),
            ('last two digits', pictures.LAST_TWO_DIGITS_OUT_OF_RANGE, b'ok123456789012345678', 2),
            ('last digit', pictures.LAST_DIGIT_OUT_OF_RANGE, b'ok123456789012345678', 1),
        ):
            with self.subTest(name):
                self.assertEqual(self._read(code), [(payload, missing)])

    def test_characters_that_a_code_announces_beyond_the_end_of_its_data_are_counted(self):
        self.assertEqual(self._read(pictures.COUNT_BEYOND_THE_END), [(b'32 characters fill this code up.', 24)])

    def test_a_group_of_characters_that_the_data_ends_within_is_missing_and_read_as_nothing_else(self):
        picture = pictures.plain(pictures.END_WITHIN_A_GROUP_OF_DIGITS)
        self.assertEqual(
            [(found.payload, found.series, found.unknown, found.missing) for found in codes(picture)],
            [(b'0123456789' * 7 + b'01234', None, None, 3)],
        )

    def test_nothing_is_read_from_a_code_whose_only_characters_are_out_of_range(self):
        self.assertEqual(load(pictures.plain(pictures.DAMAGED_LETTERS)), [])


class TestErrorCorrection(TestBase):

    def test_version_1_codes_are_corrected_up_to_the_number_of_damaged_codewords_the_specification_allows(self):
        for code, count, payload in (
            (pictures.LETTERS, 2, b'HELLO WORLD'),
            (pictures.DIGITS, 4, b'01234567890123'),
            (pictures.BYTES, 6, b'binary\x00\xFF'),
        ):
            with self.subTest(payload=payload, count=count):
                self.assertEqual(load(pictures.with_damaged_codewords(code, count)), [payload])

    def test_version_1_codes_with_more_damaged_codewords_than_the_specification_allows_are_refused(self):
        for level, code, counts in (('L', pictures.LETTERS, (3, 4)), ('M', pictures.DIGITS, (5, 6))):
            for count in counts:
                with self.subTest(level=level, count=count):
                    self.assertEqual(load(pictures.with_damaged_codewords(code, count)), [])
