from .. import TestUnitBase

import pytest

from refinery.units import RefineryPartialResult

PLAINTEXT_OF_TWO_CHUNKS = ''.join(
    F'line {k:04d} of the quick brown fox jumps over the lazy dog\n' for k in range(90)
).encode()

RTL_COMPRESSED_TWO_CHUNKS = bytes.fromhex(
    'FCB1406C696E652030000020006F66207468652071007569636B2062726F00776E20666F78206A00756D7073206F7665'
    '027202786C617A792064A86F670A05E0313570323570AA33353834353835351C36351C2A37351C38351C39340E3130AB'
    '350E758E31758E31758E31758EAA31758E31758E31758E313F47ED3380313F471307323F4714073F47FF14073F471407'
    '3F4714073F4714073F47FF14073F4714073F4714073F4714073F47FD1307333F4714073F4714073F471407FF3F471407'
    '3F4714073F4714079F233F803B21823D80339F238F038F033030FE339F238F038F0380039F238F038F03F83030349F23'
    '8F038F0380039F23FF8F038F0380039F238F038F0380039F23FF8F038F0380039F238F038F0380039F23FF8F038F0380'
    '039F238F038F0380039F23FF8F038F0380039F238F038F0380039F23E38F038F033030359F238F038F03FF80039F238F'
    '038F0380039F238F038F03FF80039F238F038F0380039F238F038F03FF80039F238F038F0380039F238F038F03FF8003'
    '9F238F038F0380039F238F038F038F80039F238F038F033030369F23FF8F038F0380039F238F038F0380039F23FF8F03'
    '8F0380039F238F038F0380039F23FF8F038F0380039F238F038F0380039F23FF8F038F0380039F238F038F0380039F23'
    '3F8F038F0380039F238F038F033030FE379F238F038F0380039F238F03820375B000617A7920646F670A006C696E6520'
    '3030370032206F66207468650020717569636B206200726F776E20666F7800206A756D7073206FA876657202786C0DE0'
    '333570AA34353835353836353837351C4A38351C39341C3830351C31AB350E758E38758E38758E38758EAA38758E3875'
    '8E38758E386E8E'
)


@pytest.mark.cythonized
class TestLZNT1(TestUnitBase):

    def test_roundtrip(self):
        unit = self.load()
        data = b'ABCABCABCABCABCABCABCABCABCABC' * 10
        compressed = data | -unit | bytes
        self.assertEqual(unit(compressed), data)

    def test_roundtrip_short_data(self):
        unit = self.load()
        data = b'Hello World'
        compressed = data | -unit | bytes
        self.assertEqual(unit(compressed), data)

    def test_uncompressed_chunk(self):
        unit = self.load()
        data = self.generate_random_buffer(100)
        compressed = data | -unit | bytes
        decompressed = unit(compressed)
        self.assertEqual(decompressed, data)

    def test_custom_chunk_size(self):
        unit = self.load(chunk_size=0x800)
        data = b'AAAA' * 200
        compressed = data | -unit | bytes
        decompressed = self.load()(compressed)
        self.assertEqual(decompressed, data)

    def test_stream_from_the_windows_compression_api(self):
        self.assertEqual(RTL_COMPRESSED_TWO_CHUNKS | self.load() | bytes, PLAINTEXT_OF_TWO_CHUNKS)

    def test_truncated_last_chunk_yields_partial_result_with_the_first_chunk(self):
        with self.assertRaises(RefineryPartialResult) as context:
            self.load()(RTL_COMPRESSED_TWO_CHUNKS[:-50])
        self.assertEqual(context.exception.partial, PLAINTEXT_OF_TWO_CHUNKS[:0x1000])
