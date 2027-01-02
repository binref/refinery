from ... import TestUnitBase


class TestPBKDF1(TestUnitBase):

    def test_real_world_01(self):
        data = B'Onions'
        wish = bytes.fromhex('BD24EA73978A41E76B0E204A74DC57E8')
        unit = self.load(16, B'SALTYEGG')
        self.assertEqual(unit(data), wish)

    def test_non_ascii_password_is_hashed_as_given(self):
        wish = bytes.fromhex('65d368325a4572a12cdae0e75f436d77')
        unit = self.load(16, B'saltsalt', 2)
        self.assertEqual(unit(B'p\xc3\xa4ss'), wish)

    def test_password_with_characters_outside_latin1_is_hashed_as_given(self):
        import hashlib
        password = 'p\u20acss'.encode('utf8')
        wish = hashlib.sha1(hashlib.sha1(password + B'saltsalt').digest()).digest()[:16]
        unit = self.load(16, B'saltsalt', 2)
        self.assertEqual(unit(password), wish)
