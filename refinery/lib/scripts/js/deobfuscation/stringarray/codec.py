"""
The encodings a string array may hold its strings in, and what each decodes to.
"""
from __future__ import annotations

import base64
import enum

from typing import NamedTuple

from refinery.lib.scripts.js.deobfuscation.interpreter import forgiving_base64_decode
from refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic import EvaluationError
from refinery.lib.scripts.js.utf16 import to_code_units

B64_ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/='
B64_STANDARD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/='
_B64_TRANSLATE = str.maketrans(B64_ALPHABET, B64_STANDARD)


class Encoding(enum.Enum):
    NONE = 'none'
    B64 = 'base64'
    RC4 = 'rc4'


class Base64(NamedTuple):
    """
    How an accessor reads base64: the *alphabet* it reads the letters by, and whether it takes the
    padding off the end of a string first (*padded*). One that does not reads `=` as one more
    letter.
    """
    alphabet: str
    padded: bool


OWN_BASE64 = Base64(B64_ALPHABET, False)

OWN_BASE64_PADDED = Base64(B64_ALPHABET, True)

HOST_BASE64 = Base64(B64_STANDARD, True)


def decode_string(raw: str, encoding: Encoding, key: str | None = None, form: Base64 = OWN_BASE64) -> str:
    """
    Decode a raw string from the array according to the encoding mode, reading its base64 as *form*
    says. For RC4, a key must be supplied. Raises
    `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError` when decoding is
    not possible.
    """
    if encoding == Encoding.NONE:
        return raw
    try:
        if encoding == Encoding.B64:
            return _decode_base64(raw, form)
        if encoding == Encoding.RC4:
            if not key:
                raise EvaluationError
            return _decrypt_rc4(raw, key, form)
    except ValueError:
        raise EvaluationError


def _b64decode(s: str, form: Base64) -> bytes:
    """
    The bytes the base64 string *s* spells where it is read as *form* says. A string holding `=`
    anywhere the accessor does not take it off raises
    `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError`, and so does one
    the `atob` of a host throws on, where the accessor reads it through that
    (`refinery.lib.scripts.js.deobfuscation.interpreter.forgiving_base64_decode`).
    """
    if form == HOST_BASE64:
        if (decoded := forgiving_base64_decode(s)) is None:
            raise EvaluationError
        return decoded.encode('latin-1')
    if form.padded:
        s = s.rstrip('=')
    if '=' in s:
        raise EvaluationError
    if form.alphabet == B64_ALPHABET:
        s = s.translate(_B64_TRANSLATE)
    if pad := len(s) % 4:
        s += '=' * (4 - pad)
    return base64.b64decode(s)


def _decode_base64(s: str, form: Base64) -> str:
    """
    Decode a base64-encoded string as produced by the obfuscator. The result holds one UTF-16 code
    unit to a character, as every JavaScript string does, so a character above the basic plane is
    its surrogate pair.
    """
    return to_code_units(_b64decode(s, form).decode('utf-8'))


def _decrypt_rc4(s: str, key: str, form: Base64) -> str:
    """
    Base64-decode, UTF-8-decode, then RC4-decrypt a string using the given key. The obfuscator's
    RC4 operates on Unicode character codes (after UTF-8 decode), not raw bytes, because its
    inline atob uses `decodeURIComponent` which interprets the base64 output as UTF-8.
    """
    data = _decode_base64(s, form)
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
