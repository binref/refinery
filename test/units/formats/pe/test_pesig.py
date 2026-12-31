from ... import TestUnitBase


class TestPESig(TestUnitBase):

    SIGNED_PE64 = '2178989d216d0d62d354076e7fb172b6450695613bc971495e14a21a2d6a7603'

    def test_pe_cut_off_before_its_data_directories_is_rejected(self):
        data = bytearray(self.download_sample(self.SIGNED_PE64))
        del data[0x1B8:]
        with self.assertRaises(ValueError):
            self.load().process(data)
