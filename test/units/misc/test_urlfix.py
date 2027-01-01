from .. import TestUnitBase


class TestURLFixer(TestUnitBase):

    def test_01(self):
        self.assertEqual(
            b'HTtP://exAmpLE.COM/path/to/script.php?arg=1' | self.load() | str,
            r'http://example.com/path/to/script.php')

    def test_02(self):
        self.assertEqual(
            b'GOPHER://exAmpLE.COM/path/to/script.php?arg=1#fragmento' | self.load() | str,
            r'gopher://example.com/path/to/script.php')

    def test_query_values_are_not_decoded_twice(self):
        self.assertEqual(
            b'http://host/a?x=%2525' | self.load(keep=1) | str,
            'http://host/a?x=%2525',
        )
