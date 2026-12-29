import pytest

from refinery.lib.seven.deflate import replay

from ... import TestBase


@pytest.mark.cythonized
class TestReplay(TestBase):

    def test_match_that_begins_after_two_gib_of_output_repeats_the_bytes_before_it(self):
        size = 0x80000010
        output = bytearray(size + 0x10)
        # The bytes removed here keep their memory, so the replay does not copy the whole output.
        del output[size:]
        output[-4:] = B'ABCD'
        replay(output, 4, 6)
        self.assertEqual(output[size - 4:], B'ABCDABCDAB')
