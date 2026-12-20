import base64

from ... import TestUnitBase

_PW_ZHE_1_UNDER_KEY_1_TO_16 = (
    b'76492d1116743f0423413b16050a5345MgB8AFUATwB2AG4ASAAyADEAZwBJADkAawBkADIAcQB4ADYAQwAxACsAawBG'
    b'AFEAPQA9AHwAYgBlAGYAMAA3ADcANAA4ADUAZgAxAGIAOABlAGUANQAyADIANwBhAGYAMAA0AGMAYQAwADIAOQA1ADMAYgBhAA=='
)


class TestSecStr(TestUnitBase):

    def test_a_password_outside_latin_1_is_decrypted_to_utf8(self):
        unit = self.load(bytes(range(1, 17)))
        self.assertEqual(_PW_ZHE_1_UNDER_KEY_1_TO_16 | unit | bytes, 'PwЖ1'.encode('utf8'))

    def test_a_utf8_password_is_encrypted_as_powershell_encrypts_it(self):
        unit = self.load(bytes(range(1, 17)), iv=bytes.fromhex('50ebe71f6d6023d91ddaac7a0b5fa415'))
        self.assertEqual('PwЖ1'.encode('utf8') | -unit | bytes, _PW_ZHE_1_UNDER_KEY_1_TO_16)

    def test_roundtrip_default_key(self):
        unit = self.load()
        plaintext = b'MySecretPassword'
        self.assertEqual(plaintext | -unit | unit | bytes, plaintext)

    def test_roundtrip_custom_key(self):
        key = bytes(range(1, 17))
        unit = self.load(key)
        plaintext = b'TestPassword123'
        self.assertEqual(plaintext | -unit | unit | bytes, plaintext)

    def test_bytes_that_are_not_utf8_survive_encryption_and_decryption(self):
        unit = self.load()
        data = bytes(range(0x100))
        self.assertEqual(data | -unit | unit | bytes, data)

    def test_output_is_base64(self):
        unit = self.load()
        encrypted = b'test' | -unit | bytes
        try:
            base64.b64decode(encrypted)
        except Exception:
            self.fail('secstr output is not valid base64')

    def test_handles_valid_header(self):
        from refinery.units.crypto.cipher.secstr import secstr
        unit = self.load()
        encrypted = b'hello' | -unit | bytes
        self.assertTrue(secstr.handles(encrypted))

    def test_handles_rejects_invalid(self):
        from refinery.units.crypto.cipher.secstr import secstr
        self.assertFalse(secstr.handles(b'not a secure string'))
