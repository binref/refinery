import bz2
import io

from refinery.lib.thirdparty.pyflate import BZip2File
from .. import TestBase

INSTALLERS_WITH_EVERY_METHOD = 'bf777a9a51cbea4b27b97c9dd81076e68aceb22edb535fdd0c16321d5ac2f6f8'


class TestBZip2File(TestBase):

    def test_a_block_longer_than_the_declared_block_size_is_refused_as_libbzip2_refuses_it(self):
        stream = bytearray(bz2.compress(self.download_sample(INSTALLERS_WITH_EVERY_METHOD), 9))
        stream[3:4] = B'1'
        with self.assertRaises(OSError):
            bz2.decompress(stream)
        with self.assertRaises(RuntimeError):
            BZip2File(io.BytesIO(stream), nsis=False).read()
