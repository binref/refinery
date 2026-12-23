"""
Values of primitive ASN.1 elements. Types whose values carry meaning beyond their text keep it:
`ObjectId` is identified by its dotted form and shown by its name, `Time` keeps its tag and the
moment it names, and `BitString` keeps its count of unused bits. A value whose encoding is
malformed is `Invalid`: its bytes and the `refinery.lib.asn1.tree.Problem` with them.
"""
from __future__ import annotations

import codecs
import re

from datetime import datetime, timedelta, timezone, tzinfo
from typing import Iterator

from refinery.lib.asn1.schema import BIT_STRING, GEN_TIME, OCTET_STRING, STRING_TYPES, UTC_TIME
from refinery.lib.asn1.tree import Node, Problem

MAX_ARC_BYTES = 20
"""
The most bytes that one arc of an OBJECT IDENTIFIER may have.
"""

REAL_MANTISSA_BITS = 64
"""
The number of leading bits of the mantissa of a binary REAL that its value is computed from. The
lowest of them is set when any bit after them is, so that the value rounds as the whole mantissa.
"""

STRING_ENCODINGS = {
    12: 'utf-8',
    18: 'ascii',
    19: 'ascii',
    20: 'latin-1',
    22: 'ascii',
    23: 'ascii',
    24: 'ascii',
    25: 'latin-1',
    26: 'ascii',
    27: 'latin-1',
    28: 'utf-32-be',
    30: 'utf-16-be',
}

OID_NAMES = {
    '2.5.4.3'                    : 'commonName',
    '2.5.4.4'                    : 'surname',
    '2.5.4.5'                    : 'serialNumber',
    '2.5.4.6'                    : 'countryName',
    '2.5.4.7'                    : 'localityName',
    '2.5.4.8'                    : 'stateOrProvinceName',
    '2.5.4.9'                    : 'streetAddress',
    '2.5.4.10'                   : 'organizationName',
    '2.5.4.11'                   : 'organizationalUnitName',
    '2.5.4.12'                   : 'title',
    '2.5.4.17'                   : 'postalCode',
    '2.5.4.42'                   : 'givenName',
    '2.5.4.43'                   : 'initials',
    '2.5.4.46'                   : 'dnQualifier',
    '2.5.4.65'                   : 'pseudonym',
    '2.5.29.14'                  : 'subjectKeyIdentifier',
    '2.5.29.15'                  : 'keyUsage',
    '2.5.29.17'                  : 'subjectAltName',
    '2.5.29.18'                  : 'issuerAltName',
    '2.5.29.19'                  : 'basicConstraints',
    '2.5.29.20'                  : 'cRLNumber',
    '2.5.29.21'                  : 'cRLReason',
    '2.5.29.31'                  : 'cRLDistributionPoints',
    '2.5.29.32'                  : 'certificatePolicies',
    '2.5.29.33'                  : 'policyMappings',
    '2.5.29.35'                  : 'authorityKeyIdentifier',
    '2.5.29.36'                  : 'policyConstraints',
    '2.5.29.37'                  : 'extKeyUsage',
    '2.5.29.46'                  : 'freshestCRL',
    '2.5.29.54'                  : 'inhibitAnyPolicy',
    '1.3.6.1.5.5.7.1.1'          : 'authorityInfoAccess',
    '1.3.6.1.5.5.7.1.11'         : 'subjectInfoAccess',
    '1.3.6.1.5.5.7.48.1'         : 'ocsp',
    '1.3.6.1.5.5.7.48.2'         : 'caIssuers',
    '1.3.6.1.5.5.7.3.1'          : 'serverAuth',
    '1.3.6.1.5.5.7.3.2'          : 'clientAuth',
    '1.3.6.1.5.5.7.3.3'          : 'codeSigning',
    '1.3.6.1.5.5.7.3.4'          : 'emailProtection',
    '1.3.6.1.5.5.7.3.8'          : 'timeStamping',
    '1.3.6.1.5.5.7.3.9'          : 'ocspSigning',
    '1.2.840.113549.1.1.1'       : 'rsaEncryption',
    '1.2.840.113549.1.1.5'       : 'sha1WithRSAEncryption',
    '1.2.840.113549.1.1.7'       : 'rsaOAEP',
    '1.2.840.113549.1.1.8'       : 'mgf1',
    '1.2.840.113549.1.1.10'      : 'rsaPSS',
    '1.2.840.113549.1.1.11'      : 'sha256WithRSAEncryption',
    '1.2.840.113549.1.1.12'      : 'sha384WithRSAEncryption',
    '1.2.840.113549.1.1.13'      : 'sha512WithRSAEncryption',
    '1.2.840.113549.1.1.14'      : 'sha224WithRSAEncryption',
    '1.2.840.10045.2.1'          : 'ecPublicKey',
    '1.2.840.10045.4.3.1'        : 'ecdsaWithSHA224',
    '1.2.840.10045.4.3.2'        : 'ecdsaWithSHA256',
    '1.2.840.10045.4.3.3'        : 'ecdsaWithSHA384',
    '1.2.840.10045.4.3.4'        : 'ecdsaWithSHA512',
    '1.3.101.110'                : 'x25519',
    '1.3.101.111'                : 'x448',
    '1.3.101.112'                : 'ed25519',
    '1.3.101.113'                : 'ed448',
    '1.2.840.10045.3.1.7'        : 'secp256r1',
    '1.3.132.0.34'               : 'secp384r1',
    '1.3.132.0.35'               : 'secp521r1',
    '1.3.132.0.10'               : 'secp256k1',
    '1.3.14.3.2.26'              : 'sha1',
    '2.16.840.1.101.3.4.2.1'     : 'sha256',
    '2.16.840.1.101.3.4.2.2'     : 'sha384',
    '2.16.840.1.101.3.4.2.3'     : 'sha512',
    '2.16.840.1.101.3.4.2.4'     : 'sha224',
    '2.16.840.1.101.3.4.2.6'     : 'sha512-256',
    '2.16.840.1.101.3.4.2.8'     : 'sha3-256',
    '2.16.840.1.101.3.4.2.9'     : 'sha3-384',
    '2.16.840.1.101.3.4.2.10'    : 'sha3-512',
    '1.2.840.113549.1.7.1'       : 'data',
    '1.2.840.113549.1.7.2'       : 'signedData',
    '1.2.840.113549.1.7.3'       : 'envelopedData',
    '1.2.840.113549.1.7.5'       : 'digestedData',
    '1.2.840.113549.1.7.6'       : 'encryptedData',
    '1.2.840.113549.1.9.1'       : 'emailAddress',
    '1.2.840.113549.1.9.2'       : 'unstructuredName',
    '1.2.840.113549.1.9.3'       : 'contentType',
    '1.2.840.113549.1.9.4'       : 'messageDigest',
    '1.2.840.113549.1.9.5'       : 'signingTime',
    '1.2.840.113549.1.9.6'       : 'counterSignature',
    '1.2.840.113549.1.9.14'      : 'extensionRequest',
    '1.2.840.113549.1.9.15'      : 'smimeCapabilities',
    '1.2.840.113549.1.9.20'      : 'friendlyName',
    '1.2.840.113549.1.9.21'      : 'localKeyId',
    '1.2.840.113549.1.9.22.1'    : 'x509Certificate',
    '1.2.840.113549.1.9.22.2'    : 'sdsiCertificate',
    '1.2.840.113549.1.9.23.1'    : 'x509CRL',
    '1.2.840.113549.1.5.12'      : 'PBKDF2',
    '1.2.840.113549.1.5.13'      : 'PBES2',
    '1.2.840.113549.1.12.1.3'    : 'pbeWithSHAAnd3KeyTripleDES',
    '1.2.840.113549.1.12.1.6'    : 'pbeWithSHAAnd40BitRC2',
    '1.2.840.113549.1.12.10.1.1' : 'keyBag',
    '1.2.840.113549.1.12.10.1.2' : 'pkcs8ShroudedKeyBag',
    '1.2.840.113549.1.12.10.1.3' : 'certBag',
    '1.2.840.113549.1.12.10.1.4' : 'crlBag',
    '1.2.840.113549.1.12.10.1.5' : 'secretBag',
    '1.2.840.113549.1.12.10.1.6' : 'safeContentsBag',
    '2.16.840.1.101.3.4.1.2'     : 'aes128-CBC',
    '2.16.840.1.101.3.4.1.6'     : 'aes128-GCM',
    '2.16.840.1.101.3.4.1.22'    : 'aes192-CBC',
    '2.16.840.1.101.3.4.1.26'    : 'aes192-GCM',
    '2.16.840.1.101.3.4.1.42'    : 'aes256-CBC',
    '2.16.840.1.101.3.4.1.46'    : 'aes256-GCM',
    '1.2.840.113549.1.9.16.1.4'  : 'tstInfo',
    '1.2.840.113549.1.9.16.2.12' : 'signingCertificate',
    '1.2.840.113549.1.9.16.2.14' : 'timeStampToken',
    '0.9.2342.19200300.100.1.1'  : 'uid',
    '0.9.2342.19200300.100.1.25' : 'domainComponent',
    '1.3.6.1.4.1.311.20.2.3'     : 'userPrincipalName',
    '1.3.6.1.4.1.311.60.2.1.3'   : 'jurisdictionCountry',
    '1.3.6.1.4.1.311.2.1.12'     : 'spcSpOpusInfo',
    '1.3.6.1.4.1.311.2.4.1'      : 'microsoftNestedSignature',
    '1.3.6.1.5.5.7.48.1.1'       : 'ocspBasic',
    '1.3.6.1.5.5.7.48.1.2'       : 'ocspNonce',
    '1.2.840.113549.2.7'         : 'hmacWithSHA1',
    '1.2.840.113549.2.9'         : 'hmacWithSHA256',
    '1.2.840.113549.2.10'        : 'hmacWithSHA384',
    '1.2.840.113549.2.11'        : 'hmacWithSHA512',
}


class ObjectId(str):
    """
    An OBJECT IDENTIFIER: the text is its dotted form, `name` is how it is shown.
    """
    __slots__ = ()

    @property
    def name(self) -> str:
        return OID_NAMES.get(self, str(self))


class Time(str):
    """
    A UTCTime or GeneralizedTime: the text is as encoded, `tag` is the universal tag number it was
    encoded with, and `moment` is the point in time it names by X.680, or `None` if its text names
    none. A GeneralizedTime without a zone is a local time and has a moment without a time zone.
    """
    tag: int
    moment: datetime | None

    def __new__(cls, text: str, tag: int):
        self = super().__new__(cls, text)
        self.tag = tag
        self.moment = _moment(text, tag)
        return self

    def __reduce__(self) -> tuple[type[Time], tuple[str, int]]:
        return type(self), (str(self), self.tag)

    def isoformat(self) -> str:
        """
        The moment in ISO 8601 form, or the text if it names no moment.
        """
        if (moment := self.moment) is None:
            return str(self)
        return moment.isoformat(sep=' ')


class BitString:
    """
    A BIT STRING: its bytes and the number of unused bits at the end of the last one.
    """
    __slots__ = 'data', 'unused'

    def __init__(self, data: memoryview | bytes | bytearray, unused: int):
        self.data = data
        self.unused = unused

    @property
    def bits(self) -> str:
        """
        Each bit of the string as the character 0 or 1.
        """
        text = ''.join(F'{byte:08b}' for byte in self.data)
        return text[:len(text) - self.unused]


class Invalid:
    """
    A value whose encoding is malformed: its bytes and what is wrong with them.
    """
    __slots__ = 'data', 'problem'

    def __init__(self, data: memoryview | bytes | bytearray, problem: Problem):
        self.data = data
        self.problem = problem

    def __repr__(self):
        return F'<invalid: {self.problem.value}: {bytes(self.data).hex()}>'


Value = None | bool | int | float | str | ObjectId | Time | BitString | memoryview | Invalid


def problem_of(value: object) -> Problem | None:
    """
    What is wrong with the value, if anything.
    """
    if type(value) is Invalid:
        return value.problem
    if type(value) is Time and value.moment is None:
        return Problem.MALFORMED_TIME
    return None


_UTC_TIME = re.compile(r'(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?(Z|[+-]\d{4})', re.ASCII)
_GEN_TIME = re.compile(r'(\d{4})(\d\d)(\d\d)(\d\d)(?:(\d\d)(\d\d)?)?(?:[.,](\d+))?(Z|[+-]\d\d(?:\d\d)?)?', re.ASCII)


def _zone(zone: str | None) -> tzinfo | None:
    if zone is None:
        return None
    if zone == 'Z':
        return timezone.utc
    minutes = int(zone[3:5] or 0)
    if minutes >= 60:
        raise ValueError(zone)
    offset = timedelta(hours=int(zone[1:3]), minutes=minutes)
    return timezone(-offset if zone[0] == '-' else offset)


def _moment(text: str, tag: int) -> datetime | None:
    try:
        if tag == UTC_TIME:
            if (match := _UTC_TIME.fullmatch(text)) is None:
                return None
            year = int(match[1])
            year += 2000 if year < 50 else 1900
            return datetime(
                year,
                int(match[2]),
                int(match[3]),
                int(match[4]),
                int(match[5]),
                int(match[6] or 0),
                tzinfo=_zone(match[7]),
            )
        if (match := _GEN_TIME.fullmatch(text)) is None:
            return None
        moment = datetime(
            int(match[1]),
            int(match[2]),
            int(match[3]),
            int(match[4]),
            int(match[5] or 0),
            int(match[6] or 0),
            tzinfo=_zone(match[8]),
        )
        if fraction := match[7]:
            unit = 1 if match[6] else 60 if match[5] else 3600
            moment += timedelta(microseconds=int(fraction[:12].ljust(12, '0')) * unit // 1_000_000)
        return moment
    except (ValueError, OverflowError):
        return None


def _arcs(contents: memoryview) -> list[int] | None:
    arcs: list[int] = []
    arc = 0
    run = 0
    for byte in contents:
        if run == 0 and byte == 0x80:
            return None
        run += 1
        if run > MAX_ARC_BYTES:
            return None
        arc = arc << 7 | byte & 0x7F
        if not byte & 0x80:
            arcs.append(arc)
            arc = 0
            run = 0
    if run or not arcs:
        return None
    return arcs


def _real(contents: memoryview) -> float:
    if not contents:
        return 0.0
    first = contents[0]
    if first == 0x40:
        return float('inf')
    if first == 0x41:
        return float('-inf')
    if first == 0x42:
        return float('nan')
    if first == 0x43:
        return -0.0
    if first & 0x80:
        sign = -1 if first & 0x40 else 1
        base = (2, 8, 16, 2)[first >> 4 & 3]
        scale = first >> 2 & 3
        form = first & 3
        index = 1
        if form < 3:
            size = form + 1
        elif index < len(contents):
            size = contents[index]
            index += 1
        else:
            return 0.0
        exponent = int.from_bytes(contents[index:index + size], 'big', signed=True)
        index += size
        mantissa = int.from_bytes(contents[index:], 'big', signed=False)
        if mantissa == 0:
            return sign * 0.0
        shift = scale + exponent * (base.bit_length() - 1)
        if (excess := mantissa.bit_length() - REAL_MANTISSA_BITS) > 0:
            rest = mantissa & ((1 << excess) - 1)
            mantissa = mantissa >> excess | int(rest != 0)
            shift += excess
        if shift > 1100:
            return sign * float('inf')
        if shift < -1100 - REAL_MANTISSA_BITS:
            return sign * 0.0
        try:
            if shift < 0:
                return sign * (mantissa / (1 << -shift))
            return sign * float(mantissa << shift)
        except OverflowError:
            return sign * float('inf')
    try:
        return float(codecs.decode(contents[1:], 'ascii').replace(',', '.'))
    except (ValueError, UnicodeDecodeError):
        return 0.0


def decode(number: int, contents: memoryview) -> Value:
    """
    The value of primitive contents read as the universal type with the given tag number.
    """
    size = len(contents)
    if number == 1:
        if size != 1:
            return Invalid(contents, Problem.BOOLEAN_SIZE)
        return contents[0] != 0
    if number == 2 or number == 10:
        if not size:
            return Invalid(contents, Problem.EMPTY_INTEGER)
        return int.from_bytes(contents, 'big', signed=True)
    if number == 3:
        if not size or contents[0] > 7 or contents[0] and size == 1:
            return Invalid(contents, Problem.BAD_BIT_STRING)
        return BitString(contents[1:], contents[0])
    if number == 4:
        return contents
    if number == 5:
        return None if not size else Invalid(contents, Problem.NULL_CONTENTS)
    if number == 6:
        if (arcs := _arcs(contents)) is None:
            return Invalid(contents, Problem.BAD_OID)
        first = arcs[0]
        arcs[:1] = (0, first) if first < 40 else (1, first - 40) if first < 80 else (2, first - 80)
        return ObjectId('.'.join(map(str, arcs)))
    if number == 9:
        return _real(contents)
    if number == 13:
        if (arcs := _arcs(contents)) is None:
            return Invalid(contents, Problem.BAD_OID)
        return '.'.join(map(str, arcs))
    if (encoding := STRING_ENCODINGS.get(number)) is None:
        return contents
    try:
        text = codecs.decode(contents, encoding)
    except UnicodeDecodeError:
        return Invalid(contents, Problem.UNDECODABLE)
    if number == UTC_TIME or number == GEN_TIME:
        return Time(text, number)
    return text


def pieces(node: Node) -> Iterator[Node]:
    """
    The pieces of a constructed string in the order of their contents, a constructed piece before
    its own pieces.
    """
    stack = list(reversed(node.children or ()))
    while stack:
        piece = stack.pop()
        yield piece
        if piece.children is not None:
            stack.extend(reversed(piece.children))


def joined(view: memoryview, node: Node, number: int) -> memoryview | Invalid:
    """
    The contents of a constructed string of the universal type with the given tag number: the
    contents of its pieces joined, or `Invalid` when a piece is damaged or of another type.
    """
    piece_number = BIT_STRING if number == BIT_STRING else OCTET_STRING
    whole = view[node.body:node.stop]
    result = bytearray()
    unused = 0
    for piece in pieces(node):
        if piece.problem is not None:
            return Invalid(whole, piece.problem)
        if piece.tag_class != 0 or piece.number != piece_number:
            return Invalid(whole, Problem.BAD_PIECE)
        if piece.children is not None:
            continue
        contents = view[piece.body:piece.stop]
        if piece_number == BIT_STRING:
            if unused or not contents:
                return Invalid(whole, Problem.BAD_BIT_STRING)
            unused = contents[0]
            contents = contents[1:]
        result.extend(contents)
    if piece_number == BIT_STRING:
        result[:0] = bytes((unused,))
    return memoryview(result)


def value(view: memoryview, node: Node, number: int | None = None) -> Value:
    """
    The value of an element of the input, read as the universal type with the given tag number or
    with its own: an element whose bytes are damaged is `Invalid`, and a constructed string is the
    contents of its pieces joined.
    """
    kind = node.number if number is None else number
    if node.problem is not None:
        return Invalid(view[node.body:node.stop], node.problem)
    if node.children is None:
        return decode(kind, view[node.body:node.stop])
    if kind not in STRING_TYPES:
        return Invalid(view[node.body:node.stop], Problem.CONSTRUCTED_PRIMITIVE)
    contents = joined(view, node, kind)
    if isinstance(contents, Invalid):
        return contents
    return decode(kind, contents)
