
from .. import TestUnitBase


class TestDnASM(TestUnitBase):

    def test_asm(self):
        dnasm = self.load('-IAX', '-c2')
        data = bytes.fromhex('666665')
        result = dnasm(data).decode('utf-8')
        self.assertEqual(['not', 'not'], result.splitlines())

    def test_meta_variable_that_only_starts_like_a_token_label_is_ignored(self):
        pipeline = self.ldu('emit', 'H:666665') [ self.ldu('put', 'tex', 'boom') | self.load('-IAX', '-c2') ]
        self.assertEqual([b'not', b'not'], pipeline | [])
