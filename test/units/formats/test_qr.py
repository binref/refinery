from __future__ import annotations

from ...lib.qr import pictures
from .. import TestUnitBase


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
        images = [pictures.png(pictures.LONG), pictures.png(pictures.DIGITS)]
        self.assertEqual(images | self.load() | [], [b'A' * 120, b'01234567890123'])

    def test_codes_of_a_series_carry_their_part_the_number_of_parts_and_the_series_id(self):
        images = [pictures.png(pictures.SERIES_2), pictures.png(pictures.SERIES_1)]
        chunks = images | self.load() | []
        self.assertEqual(
            [(bytes(chunk), chunk['part'], chunk['parts'], chunk['series']) for chunk in chunks],
            [(b'world', 2, 2, 0x55), (b'hello', 1, 2, 0x55)])

    def test_a_code_that_belongs_to_no_series_carries_no_part_number(self):
        chunk, = [pictures.png(pictures.DIGITS)] | self.load() | []
        self.assertNotIn('part', chunk.meta.keys())

    def test_a_code_that_holds_only_text_of_an_unknown_kind_gives_no_output_but_a_warning(self):
        data = pictures.png(pictures.UNKNOWN)
        with self.load_logged() as (unit, messages):
            self.assertEqual(list(unit.process(data)), [])
        self.assertTrue(any('incomplete' in message for message in messages), messages)

    def test_text_of_an_unknown_kind_ends_the_payload_with_a_warning(self):
        data = pictures.png(pictures.UNKNOWN_AFTER_TEXT)
        with self.load_logged() as (unit, messages):
            self.assertEqual([bytes(payload) for payload in unit.process(data)], [b'known'])
        self.assertTrue(any('incomplete' in message for message in messages), messages)

    def test_characters_that_cannot_be_read_are_left_out_with_a_warning_that_counts_them(self):
        data = pictures.png(pictures.THREE_DIGITS_OUT_OF_RANGE)
        with self.load_logged() as (unit, messages):
            self.assertEqual([bytes(payload) for payload in unit.process(data)], [b'ok123456789012345abcdefghi'])
        self.assertTrue(any('3 of its characters could not be read' in message for message in messages), messages)

    def test_a_code_whose_only_characters_cannot_be_read_gives_no_output_but_a_warning(self):
        data = pictures.png(pictures.DAMAGED_LETTERS)
        with self.load_logged() as (unit, messages):
            self.assertEqual(list(unit.process(data)), [])
        self.assertTrue(any('2 of its characters could not be read' in message for message in messages), messages)
