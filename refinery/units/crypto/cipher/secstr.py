from __future__ import annotations

import base64

from Cryptodome.Cipher import AES
from Cryptodome.Random import urandom
from Cryptodome.Util.Padding import pad, unpad

from refinery.lib.securestring import HEADER, VERSION, export_fields
from refinery.lib.types import Param, buf
from refinery.units import Arg, Unit


class secstr(Unit):
    """
    Implements the AES-based encryption scheme used by the PowerShell commands
    `ConvertFrom-SecureString` and `ConvertTo-SecureString`. The protected string is output as
    UTF-8 text, and the input is read as UTF-8 text when encrypting. Bytes that are not UTF-8 are
    protected as the surrogates Python escapes them to, so any input decrypts back to itself.
    """

    @classmethod
    def handles(cls, data) -> bool | None:
        try:
            raw = base64.b64decode(data[:64])
        except Exception:
            return None
        if raw[:len(HEADER)] == HEADER:
            return True

    def __init__(
        self, key: Param[buf, Arg(
            help='Secure string encryption 16-byte AES key; the default are the bytes from 1 to 16.'
        )] = bytes(range(1, 17)),
        iv: Param[buf, Arg('-i', help='Optionally specify an IV to use for encryption.')] = B''
    ):
        super().__init__(key=key, iv=iv)

    @property
    def key(self):
        key = self.args.key
        if len(key) not in (0x10, 0x18, 0x20):
            raise ValueError('The encryption key has to be 16 bytes long.')
        return key

    @property
    def iv(self):
        iv = self.args.iv
        if iv and len(iv) != 0x10:
            raise ValueError('The IV has to be 16 bytes long.')
        return iv

    def reverse(self, data):
        ivec = self.iv or urandom(0x10)
        if len(ivec) != 0x10:
            raise ValueError(self._IVERR)
        cipher = AES.new(self.key, AES.MODE_CBC, ivec)
        data = data.decode(self.codec, 'surrogateescape').encode('utf-16LE', 'surrogatepass')
        data = cipher.encrypt(pad(data, block_size=0x10))
        data = base64.b16encode(data).lower().decode('ascii')
        ivec = base64.b64encode(ivec).decode('ascii')
        data = '|'.join((VERSION, ivec, data)).encode('utf-16LE')
        return base64.b64encode(HEADER + data)

    def process(self, data):
        head, ivec, data = export_fields(data)
        self.log_info('head:', head.hex())
        self.log_info('ivec:', ivec.hex())
        if len(data) % 0x10 != 0:
            self.log_info('data not block-aligned, padding with zeros')
            data += B'\0' * (0x10 - len(data) % 0x10)
        cipher = AES.new(self.key, AES.MODE_CBC, ivec)
        data = cipher.decrypt(data)
        try:
            data = unpad(data, block_size=0x10)
        except Exception:
            self.log_warn('decrypted data does not have PKCS7 padding')
        try:
            return data.decode('utf-16LE', 'surrogatepass').encode(self.codec, 'surrogateescape')
        except UnicodeError:
            self.log_warn('result is not a padded unicode string, key is likely wrong')
            return data
