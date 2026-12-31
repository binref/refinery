from ... import TestUnitBase
from refinery.lib.thirdparty.xxhash import xxhash


class TestXXHash(TestUnitBase):

    def test_xxh32_16byte_block(self):
        self.assertEqual(xxhash(b"SetFilePointerEx", seed=1).intdigest(), 0xED2585C8)

    def test_xxh32_longer(self):
        d = xxhash(B'The binary refinery refines the finest binaries.', 12).intdigest()
        self.assertEqual(d, 0x122C6A34)

    def test_unit_emits_binary_xxh32_digest_by_default(self):
        self.assertEqual(b'abc' | self.ldu('xxh') | bytes, bytes.fromhex('32d153ff'))

    def test_unit_emits_hex_xxh32_digest_with_text_switch(self):
        self.assertEqual(b'abc' | self.ldu('xxh', '-t') | str, '32d153ff')

    def test_reps_option_equals_hashing_the_digest_again(self):
        twice = b'abc' | self.ldu('xxh') | self.ldu('xxh') | bytes
        self.assertEqual(b'abc' | self.ldu('xxh', '-r', '2') | bytes, twice)
