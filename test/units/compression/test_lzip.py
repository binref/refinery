import json
import hashlib

from refinery.lib.loader import load_pipeline as L
from refinery.units.formats.pe import get_pe_size
from .. import TestUnitBase


class TestLZIP(TestUnitBase):

    def test_zenpak(self):
        data = self.download_sample('f690f484c1883571a8bbf19313025a1264d3e10f570380f7aca3cc92135e1d2e')
        pipe = L(
            'push [| rex yara:68(....)83E2FC68(....)E8 | struct x{len:L}4x{addr:L}x | pop |'
            ' vsnip addr-0x100:len+0x100 | serpent -r snip[:8]:x::0x100 | lzip ]')
        test = data | pipe | bytearray
        self.assertEqual(hashlib.sha256(test).hexdigest(),
            '42513efaf2e49f841875e386416075dca54f98bf187fd415217c5fd9f9f157b3')
        meta = test | self.ldu('pemeta') | json.loads
        self.assertEqual(meta['TimeStamp']['Linker'], '2022-05-04 12:29:18')
        self.assertEqual(meta['TimeStamp']['Export'], '2106-02-07 06:28:15')
        self.assertEqual(get_pe_size(test), 542208)

    def test_wrong_checksum_still_returns_the_data(self):
        data = self.download_sample('f690f484c1883571a8bbf19313025a1264d3e10f570380f7aca3cc92135e1d2e')
        pipe = L(
            'push [| rex yara:68(....)83E2FC68(....)E8 | struct x{len:L}4x{addr:L}x | pop |'
            ' vsnip addr-0x100:len+0x100 | serpent -r snip[:8]:x::0x100 ]')
        stream = data | pipe | bytearray
        member_size = int.from_bytes(stream[0x399B0:0x399B8], 'little')
        stream[member_size - 20] ^= 0xFF
        test = stream | self.load() | bytearray
        self.assertEqual(
            hashlib.sha256(test).hexdigest(),
            '42513efaf2e49f841875e386416075dca54f98bf187fd415217c5fd9f9f157b3',
        )
