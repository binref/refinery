"""
The text `ConvertFrom-SecureString` writes for a SecureString it encrypts under a key, and which
`ConvertTo-SecureString -Key` reads back. The `refinery.secstr` unit reads and writes it, and the
PowerShell deobfuscator decrypts it where a script holds both the text and the key.

The text is a fixed header followed by the Base64 encoding of the UTF-16LE text

    2|<IV in Base64>|<ciphertext in hex>

where the ciphertext is the AES-CBC encryption, with PKCS#7 padding, of the UTF-16LE code units of
the protected string. The header is written as 32 hexadecimal digits; these are Base64 digits as
well, so the whole text decodes at once, and the header then reads as `HEADER`. The unit reads any
text that splits into the three fields; `decrypt` reads only the form the cmdlet writes.
"""
from __future__ import annotations

import base64
import re

from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import unpad

HEADER = base64.b64decode('76492d1116743f0423413b16050a5345')
"""
The hexadecimal digits `ConvertFrom-SecureString` writes first, read as the Base64 they also are.
"""

VERSION = '2'
"""
The version `ConvertFrom-SecureString` writes after the header.
"""

_BASE64_TEXT = re.compile('[0-9A-Za-z+/]*={0,2}')


def export_fields(data: bytes | bytearray | memoryview) -> tuple[bytes, bytes, bytes]:
    """
    The three fields of an exported SecureString, each decoded: the header with the version that
    follows it, the IV and the ciphertext. Raises `ValueError` where the text does not split into
    three fields or a field does not decode.
    """
    head, iv, ciphertext = base64.b64decode(data).split(b'|\0')
    return (
        head,
        base64.b64decode(iv.decode('utf-16le')),
        base64.b16decode(ciphertext.decode('utf-16le'), casefold=True),
    )


def decrypt(text: str, key: bytes | bytearray | memoryview) -> str:
    """
    The string `ConvertTo-SecureString -Key` reads from the exported `text` under `key`, as the
    UTF-16 code units it holds: a code unit that is half of no surrogate pair stays in the result
    as that lone surrogate. Raises `ValueError` where the cmdlet fails to read the text, which a
    wrong key does by the padding it leaves, and wherever the text is not in the form
    `ConvertFrom-SecureString` writes, since this does not claim to read any other the way the
    cmdlet does.
    """
    if not _BASE64_TEXT.fullmatch(text):
        raise ValueError('the text is not Base64')
    head, iv, ciphertext = export_fields(text.encode('ascii'))
    if head != HEADER + VERSION.encode('utf-16le'):
        raise ValueError('the text does not begin with the header and version of an export')
    plain = unpad(AES.new(bytes(key), AES.MODE_CBC, iv).decrypt(ciphertext), AES.block_size)
    if len(plain) % 2:
        raise ValueError('the plaintext is not a sequence of UTF-16 code units')
    return plain.decode('utf-16le', 'surrogatepass')
