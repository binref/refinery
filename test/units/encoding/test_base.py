from refinery import b64, b85, map
from .. import TestUnitBase


class TestBaseUnit(TestUnitBase):

    def test_base64_01(self):
        unit = self.load('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/')
        data = self.generate_random_buffer(200)
        self.assertEqual(bytes(data | -self.ldu('b64') | unit), data)

    def test_base64_02(self):
        alphabet = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
        shuffled = b'tu1grak3IXc2p/yfY4mqMQbZEOD7Nhl9G06eB+RFCALi8jW5ToKJVwSdPvsUHznx'
        unit = self.load(shuffled)
        data = self.generate_random_buffer(200)
        self.assertEqual(bytes(data | -b64 | map(alphabet, shuffled) | unit), data)

    def test_base85_01(self):
        unit = self.load('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~')
        data = self.generate_random_buffer(200)
        self.assertEqual(bytes(data | -b85 | unit), data)

    def test_base85_02(self):
        alphabet = b'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~'
        shuffled = b'HD+>Wg&c;Rp}_N!a|1i#5IC<mG=(wOlZ2~?8`s*PXyToSveQ@$96Lru%t7zUkq{3BYA40M)E-jdKJhbxVfF^n'
        unit = self.load(shuffled)
        data = self.generate_random_buffer(200)
        self.assertEqual(bytes(data | -b85 | map(alphabet, shuffled) | unit), data)

    def test_against_b32(self):
        from refinery import b32
        base = self.load('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')
        for k in (4, 8, 12, 50, 117):
            b = self.generate_random_buffer(k)
            self.assertEqual(b | -base | b32 | bytes, b)
            self.assertEqual(b | -b32 | base | bytes, b)

    def test_against_b64(self):
        from refinery import b64
        alphabet = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
        base = self.load(alphabet)
        for k in (4, 8, 12, 50, 117):
            b = self.generate_random_buffer(k)
            self.assertEqual(b | -base | b64 | bytes, b)
            self.assertEqual(b | -b64 | base | bytes, b)

    def test_strict_base64_decodes_unpadded_input(self):
        self.assertEqual(B'QUJD' | self.load(64, strict_digits=True) | bytes, B'ABC')
        self.assertEqual(B'QUI' | self.load(64, strict_digits=True) | bytes, B'AB')
        self.assertEqual(B'QQ' | self.load(64, strict_digits=True) | bytes, B'A')

    def test_strict_digits_rejects_letters_outside_a_custom_alphabet(self):
        for alphabet, valid, invalid in (
            ('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', B'--__', B'++//'),
            ('0123456789ABCDEFGHIJKLMNOPQRSTUV', B'91IMOR3F', B'91IMOR3Z'),
            ('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.-:+=^!/*?&<>()[]{}@%$#', B'....:', B'~~~~~'),
        ):
            with self.subTest(base=len(alphabet)):
                unit = self.load(alphabet, strict_digits=True)
                self.assertEqual(valid | unit | bytes, valid | self.load(alphabet) | bytes)
                with self.assertRaises(ValueError):
                    invalid | unit | None

    def test_strict_digits_accepts_padding(self):
        self.assertEqual(B'QUI=' | self.load(64, strict_digits=True) | bytes, B'AB')
        self.assertEqual(B'CPNG====' | self.load(32, strict_digits=True) | bytes, B'fo')
