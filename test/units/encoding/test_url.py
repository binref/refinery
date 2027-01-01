from .. import TestUnitBase


class TestURLDecoder(TestUnitBase):

    def test_plus_decoding(self):
        unit = self.load(plus=True)
        self.assertEqual(b'1+%2B+2+=+%33' | +unit | bytes, b'1 + 2 = 3')
        self.assertEqual(b'1 + 2 = 3' | -unit | bytes, b'1+%2B+2+%3D+3')

    def test_reverse_escapes_punctuation_outside_the_documented_set(self):
        data = B'a<b>c{d}|e^f`g[h]i:j;k=l?m@n'
        goal = B'a%3Cb%3Ec%7Bd%7D%7Ce%5Ef%60g%5Bh%5Di%3Aj%3Bk%3Dl%3Fm%40n'
        self.assertEqual(data | -self.load() | bytes, goal)

    def test_reverse_keeps_the_documented_symbols(self):
        data = B'a_b.c-d~e\\f/g'
        self.assertEqual(data | -self.load() | bytes, data)

    def test_hex(self):
        unit = self.load(hex=True)
        self.assertEqual(b'123' | -unit | bytes, b'%31%32%33')
