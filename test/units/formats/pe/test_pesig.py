import struct

from ... import TestUnitBase


class TestPESig(TestUnitBase):

    SIGNED_PE64 = '2178989d216d0d62d354076e7fb172b6450695613bc971495e14a21a2d6a7603'

    def test_certificate_table_beyond_the_end_of_the_file_is_rejected(self):
        data = bytearray(self.download_sample(self.SIGNED_PE64))
        optional_header = struct.unpack_from('<I', data, 0x3C)[0] + 0x18
        security_directory = optional_header + 0x70 + 4 * 8
        struct.pack_into('<I', data, security_directory, len(data))
        with self.assertRaises(ValueError):
            self.load().process(data)
