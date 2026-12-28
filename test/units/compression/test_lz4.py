from .. import TestUnitBase


class TestLZ4(TestUnitBase):

    def test_decompress_kevin(self):
        unit = self.load()
        data = bytes.fromhex(
            '04224D186440A729000000F60C4B6576696E277320676F7420746865206D6167'
            '6963202D20616E641000032000604B6576696E2E000000003FAB8D14'
        )
        self.assertEqual(
            b"Kevin's got the magic - and the magic's got Kevin.",
            unit(data)
        )

    def test_frame_with_content_size(self):
        data = bytes.fromhex(
            '04224D1868403300000000000000811C000000FF0242494E4152592052454649'
            '4E455259212011000A50455259212000000000'
        )
        self.assertEqual(data | self.load() | bytes, B'BINARY REFINERY! ' * 3)

    def test_frame_with_block_checksum(self):
        data = bytes.fromhex(
            '04224D187040AD1C000000FF0242494E41525920524546494E45525921201100'
            '0A504552592120CBC3D95900000000'
        )
        self.assertEqual(data | self.load() | bytes, B'BINARY REFINERY! ' * 3)

    def test_frame_without_optional_fields(self):
        data = bytes.fromhex(
            '04224D186040821C000000FF0242494E41525920524546494E45525921201100'
            '0A50455259212000000000'
        )
        self.assertEqual(data | self.load() | bytes, B'BINARY REFINERY! ' * 3)
