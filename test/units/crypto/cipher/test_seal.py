from ... import TestUnitBase


class TestSEAL(TestUnitBase):

    def test_stateful_mode_continues_the_key_stream_across_chunks(self):
        data = bytes(3000)
        whole = data | self.load_pipeline('seal H:67452301EFCDAB8998BADCFE10325476C3D2E1F0') | bytes
        split = data | self.load_pipeline('chop 5 [| seal -s H:67452301EFCDAB8998BADCFE10325476C3D2E1F0 ]') | bytes
        self.assertEqual(split, whole)
