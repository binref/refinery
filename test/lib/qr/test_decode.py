from __future__ import annotations

from refinery.lib.qr import load

from ... import TestBase
from . import pictures


class TestKindsOfText(TestBase):

    def test_rare_japanese_characters_are_returned_as_shift_jis(self):
        self.assertEqual(load(pictures.plain(pictures.RARE_KANJI)), [b'\xE0\x40\x9F\xF7'])
