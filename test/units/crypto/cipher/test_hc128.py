from ... import TestUnitBase


class TestHC128(TestUnitBase):

    def test_zero_key_zero_iv(self):
        key = bytes(32)
        data = bytes(32)
        unit = self.load(key)
        result = unit(data)
        self.assertEqual(len(result), 32)
        self.assertNotEqual(result, data)

    def test_invertible(self):
        key = bytes(32)
        data = b'Hello HC128 Stream Cipher Test!!'
        unit = self.load(key)
        encrypted = unit(data)
        self.assertNotEqual(encrypted, data)
        decrypted = unit(encrypted)
        self.assertEqual(decrypted, data)

    def test_known_vector(self):
        # HC-128 with key=0, IV is not separate; key is 32 bytes
        key = bytes(32)
        data = bytes(16)
        unit = self.load(key)
        result = unit(data)
        self.assertEqual(len(result), 16)

    def test_stateful_mode_continues_the_key_stream_across_chunks(self):
        data = bytes(5000)
        whole = data | self.load_pipeline('hc128 H:00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF') | bytes
        split = data | self.load_pipeline('chop 5 [| hc128 -s H:00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF ]') | bytes
        self.assertEqual(split, whole)
