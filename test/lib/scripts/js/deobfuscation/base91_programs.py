from __future__ import annotations

from test.lib.scripts.js.text import a_program

ALPHABET = '0,Fz)`Q(lH=j5gK[i8~mJt_b&qr/fW^Y2]?#|@.!$cLZ9BN>A1o7ye+D%IM}O6;pV:P*E3CRnxXSh{wvaTUuk4G"s<d'

#: Under `ALPHABET`, 'fOg=r' is 'push', 'lrCD^' is 'Fizz' and '#ZlH' is 'log'.
TABLE = '["aa","bb","cc","dd","ee","ff","gg","hh","ii","jj","fOg=r","lrCD^","#ZlH"]'


OTHER_TABLE = '["a","b","c","d","e","f","g","h","i","j","lrCD^","#ZlH","fOg=r"]'


#: `TextDecoder` drops a leading byte order mark.
TEXT_DECODER = 'function bufferToString(b) { return new TextDecoder()["decode"](new Uint8Array(b)); }'


HEAD = a_program(
    F"""
    var cache = {{}};
    var table = {TABLE};
    {TEXT_DECODER}
    """
)


def decoder_body(alphabet: str = ALPHABET) -> str:
    alphabet = alphabet.replace('"', '\\"')
    return (
        F'var alpha = "{alphabet}"; var raw = "" + (str || ""); var len = raw.length; var ret = []; '
        'var b = 0, n = 0, v = -1; for (var i = 0; i < len; i++) { var p = alpha.indexOf(raw[i]); '
        'if (p === -1) continue; if (v < 0) { v = p; } else { v += p * 91; b |= v << n; '
        'n += (v & 8191) > 88 ? 13 : 14; do { ret.push(b & 0xff); b >>= 8; n -= 8; } while (n > 7); '
        'v = -1; } } if (v > -1) { ret.push((b | v << n) & 0xff); } return bufferToString(ret);'
    )


def decoder(name: str, alphabet: str = ALPHABET) -> str:
    return F'function {name}(str) {{ {decoder_body(alphabet)} }}'


def accessor_body(cache: str, decode: str, table: str = 'table') -> str:
    return (
        F'if (typeof {cache}[index] === "undefined") {{ return {cache}[index] = {decode}({table}[index]); }} '
        F'return {cache}[index];'
    )


def accessor(name: str, cache: str, decode: str, table: str = 'table') -> str:
    return F'function {name}(index) {{ {accessor_body(cache, decode, table)} }}'


#: Holds the encodings of `TABLE`: 'push' at 2, 'Fizz' at 9 and 'log' at 16.
TEXT = 'XXfOg=rYYlrCD^ZZ#ZlHWW'

GLOBAL_BUFFER = (
    'var __globalObject = globalThis; var __TextDecoder = __globalObject["TextDecoder"];'
    ' var __Uint8Array = __globalObject["Uint8Array"]; function bufferToString(buffer) {'
    ' if (typeof __TextDecoder !== "undefined" && __TextDecoder) {'
    ' return new __TextDecoder()["decode"](new __Uint8Array(buffer)); }'
    ' return String.fromCharCode.apply(null, buffer); }'
)

SLICED = a_program(F"""
    var strs = "{TEXT}";
    {GLOBAL_BUFFER}
""")

SWAPPED = ALPHABET.translate(str.maketrans({'f': 'r', 'r': 'f'}))

DEFAULTED_HEAD = a_program(F"""
    var cache = [], table = {TABLE};
    {GLOBAL_BUFFER}
""")


def defaulted(
    name: str,
    decode: str,
    cache: str = 'cache',
    table: str = 'table',
    order: str = 'w012345',
) -> str:
    """
    An accessor declared as *name* that defaults its decoder to *decode* and its cache to *cache*,
    then runs the statements *order* names: `w` for the branch that decodes and a digit for one of
    the six decoys.
    """
    decoys = [
        F'if (z == x) {{ return y[{cache}[z]] = {name}(x, y); }}',
        F'if (y) {{ [b, y] = [a(b), x || z]; return {name}(x, b, z); }}',
        F'if (z && a !== {decode}) {{ {name} = {decode}; return {name}(x, -1, z, a, b); }}',
        F'if (a === {name}) {{ {decode} = y; return {decode}(z); }}',
        F'if (a === undefined) {{ {name} = b; }}',
        F'if (z == a) {{ return y ? x[b[y]] : {cache}[x]'
        F' || (z = b[x] || a, {cache}[x] = z({table}[x])); }}',
    ]
    decodes = F'if (x !== y) {{ return b[x] || (b[x] = a({table}[x])); }}'
    body = [
        F'if (typeof a === "undefined") {{ a = {decode}; }}',
        F'if (typeof b === "undefined") {{ b = {cache}; }}',
    ]
    body.extend(decodes if key == 'w' else decoys[int(key)] for key in order)
    return F'var {name} = (x, y, z, a, b) => {{ {" ".join(body)} }};'


def slicing(name: str, decode: str, table: str = 'strs') -> str:
    return F'function {name}(start, length) {{ return {decode}({table}.slice(start, start + length)); }}'
