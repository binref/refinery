"""
The encodings a string array may hold its strings in, and what each decodes to.
"""
from __future__ import annotations

import base64
import enum

from refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic import EvaluationError
from refinery.lib.scripts.js.utf16 import to_code_units

B64_ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/='
_B64_STANDARD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/='
_B64_TRANSLATE = str.maketrans(B64_ALPHABET, _B64_STANDARD)


class Encoding(enum.Enum):
    NONE = 'none'
    B64 = 'base64'
    RC4 = 'rc4'


def decode_string(raw: str, encoding: Encoding, key: str | None = None) -> str:
    """
    Decode a raw string from the array according to the encoding mode. For RC4, a key must be
    supplied. Raises `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError`
    when decoding is not possible.
    """
    if encoding == Encoding.NONE:
        return raw
    try:
        if encoding == Encoding.B64:
            return _decode_base64(raw)
        if encoding == Encoding.RC4:
            if not key:
                raise EvaluationError
            return _decrypt_rc4(raw, key)
    except ValueError:
        raise EvaluationError


def _custom_b64decode(s: str) -> bytes:
    """
    Decode a string using the obfuscator's custom base64 alphabet (lowercase letters first), which
    writes no padding. An accessor reads `=` as one more letter, so a string holding it raises
    `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError`.
    """
    if '=' in s:
        raise EvaluationError
    translated = s.translate(_B64_TRANSLATE)
    pad = len(translated) % 4
    if pad:
        translated += '=' * (4 - pad)
    return base64.b64decode(translated)


def _decode_base64(s: str) -> str:
    """
    Decode a base64-encoded string as produced by the obfuscator. The result holds one UTF-16 code
    unit to a character, as every JavaScript string does, so a character above the basic plane is
    its surrogate pair.
    """
    return to_code_units(_custom_b64decode(s).decode('utf-8'))


def _decrypt_rc4(s: str, key: str) -> str:
    """
    Base64-decode, UTF-8-decode, then RC4-decrypt a string using the given key. The obfuscator's
    RC4 operates on Unicode character codes (after UTF-8 decode), not raw bytes, because its
    inline atob uses `decodeURIComponent` which interprets the base64 output as UTF-8.
    """
    data = _decode_base64(s)
    sbox = list(range(256))
    j = 0
    for i in range(256):
        j = (j + sbox[i] + ord(key[i % len(key)])) % 256
        sbox[i], sbox[j] = sbox[j], sbox[i]
    i = j = 0
    out: list[str] = []
    for ch in data:
        i = (i + 1) % 256
        j = (j + sbox[i]) % 256
        sbox[i], sbox[j] = sbox[j], sbox[i]
        out.append(chr(ord(ch) ^ sbox[(sbox[i] + sbox[j]) % 256]))
    return ''.join(out)
