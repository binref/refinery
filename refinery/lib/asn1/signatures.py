"""
Verifies the signers of a CMS SignedData (RFC 5652, PKCS#7) from the bytes of the message alone.
`SignedMessage.read` decodes a message once, and `SignedMessage.check` verifies one signer when
asked: its signature over its signed attributes or over the content, the content type and the
digest of the content that its signed attributes name, its timestamp, and that its certificate was
valid when it signed. The timestamp of a signer is the first value of the first PKCS#9
counter-signature or RFC 3161 timestamp token among its unsigned attributes; its signer is verified
by the same rules, and it must stamp the signature value of the signer. A verdict keeps every time
the signature carries, read as far as its bytes allow, whatever the checks say. Nothing tells
whether a trusted authority issued the certificates, and the content of a detached signature is
not part of the message. Keys beyond the limits that OpenSSL verifies are not used.
"""
from __future__ import annotations

import enum

from datetime import datetime
from types import ModuleType
from typing import Callable, NamedTuple

from Cryptodome.Hash import MD5, SHA1, SHA224, SHA256, SHA384, SHA512
from Cryptodome.PublicKey import DSA, ECC, RSA
from Cryptodome.Signature import DSS, pss

from refinery.lib.asn1.defs import SignedContentInfo
from refinery.lib.asn1.reader import Items, Record, decode, is_damaged
from refinery.lib.asn1.schema import Choice
from refinery.lib.asn1.tree import damaged
from refinery.lib.asn1.values import BitString, ObjectId, Time

MAX_RSA_MODULUS_BITS = 16384
"""
The largest RSA modulus that is used, in bits.
"""
MAX_RSA_EXPONENT_BITS = 64
"""
The largest RSA public exponent that is used with a modulus of more than
`MAX_RSA_SMALL_MODULUS_BITS`, in bits.
"""
MAX_RSA_SMALL_MODULUS_BITS = 3072
"""
The largest RSA modulus whose public exponent may be of any size below the modulus, in bits.
"""
MAX_DSA_PRIME_BITS = 10000
"""
The largest DSA prime that is used, in bits.
"""
DSA_SUBPRIME_BITS = (160, 224, 256)
"""
The sizes of a DSA subprime that are used, in bits.
"""


class Check(enum.Enum):
    """
    What is checked of a signer.
    """
    CONTENT_TYPE = 'content type'
    CONTENT_DIGEST = 'content digest'
    SIGNATURE = 'signature'
    TIMESTAMP = 'timestamp'
    VALIDITY = 'validity'


class Failure(enum.Enum):
    """
    Why a check of a signer failed.
    """
    MALFORMED = 'malformed'
    ALGORITHM_UNSUPPORTED = 'algorithm unsupported'
    ALGORITHMS_INCONSISTENT = 'algorithms inconsistent'
    KEY_TOO_LARGE = 'key too large'
    CONTENT_TYPE_MISMATCH = 'content type mismatch'
    CONTENT_DIGEST_MISSING = 'content digest missing'
    CONTENT_DIGEST_MISMATCH = 'content digest mismatch'
    CONTENT_MISSING = 'content missing'
    CERTIFICATE_MISSING = 'certificate missing'
    SIGNATURE_INVALID = 'signature invalid'
    TIMESTAMP_INVALID = 'timestamp invalid'
    OUTSIDE_VALIDITY = 'outside validity'
    TIME_MALFORMED = 'time malformed'


class Role(enum.Enum):
    """
    What a signer signs: the content of a message, the signature value of another signer as a
    PKCS#9 counter-signature, or a time and the digest of a signature value as the signer of an
    RFC 3161 timestamp token.
    """
    SIGNER = 'signer'
    COUNTER_SIGNATURE = 'PKCS#9 counter-signature'
    TOKEN = 'RFC 3161 timestamp token'


class Timestamp(NamedTuple):
    """
    The timestamp of a signer: how it was made, the verdict on its signer, `None` when it cannot be
    read, and whether it stamps the signature value of the signer. A counter-signature stamps the
    value it is the counter-signature of, and its content digest says whether that value is
    unchanged; a token stamps the value whose digest it names.
    """
    role: Role
    verdict: Verdict | None
    bound: bool


class Verdict(NamedTuple):
    """
    The verdict on a signer: its role, its decoded value, its certificate if the message holds it,
    the outcome of each check that applies to it (`None` when it passed), the time that the signer
    names, read as far as its bytes allow, and its timestamp. The time of a signer of a message or
    of a counter-signature is its own signing time; that of the signer of a token is the time of
    the token.
    """
    role: Role
    signer: object
    certificate: Record | None
    outcomes: dict[Check, Failure | None]
    time: object
    timestamp: Timestamp | None

    @property
    def verified(self) -> bool:
        """
        Whether the signature was checked and every check that applies passed.
        """
        outcomes = self.outcomes
        return Check.SIGNATURE in outcomes and all(failure is None for failure in outcomes.values())

    @property
    def failures(self) -> dict[Check, Failure]:
        """
        The checks that failed and why.
        """
        return {check: failure for check, failure in self.outcomes.items() if failure is not None}

    @property
    def signing_time(self) -> object:
        """
        When the signer signed, as the signature tells it: the time of its timestamp when that
        names one, else its own time. The certificate of the signer is checked at this time.
        """
        return _signing_time(self.time, self.timestamp)


class _Oid(enum.StrEnum):
    CONTENT_TYPE = '1.2.840.113549.1.9.3'
    MESSAGE_DIGEST = '1.2.840.113549.1.9.4'
    SIGNING_TIME = '1.2.840.113549.1.9.5'
    COUNTER_SIGNATURE = '1.2.840.113549.1.9.6'
    TOKEN = '1.2.840.113549.1.9.16.2.14'
    MICROSOFT_TOKEN = '1.3.6.1.4.1.311.3.3.1'
    TST_INFO = '1.2.840.113549.1.9.16.1.4'
    MGF1 = '1.2.840.113549.1.1.8'
    SHA1 = '1.3.14.3.2.26'
    SUBJECT_KEY_IDENTIFIER = '2.5.29.14'
    RSA = '1.2.840.113549.1.1.1'
    RSA_PSS = '1.2.840.113549.1.1.10'
    EC = '1.2.840.10045.2.1'
    DSA = '1.2.840.10040.4.1'


class _Digest(NamedTuple):
    module: ModuleType
    prefixes: tuple[bytes, ...]


def _digest(module: ModuleType, identifier: str) -> _Digest:
    """
    A digest and the starts of the DER encodings of a DigestInfo of one of its values, before the
    value: with NULL parameters and without parameters.
    """
    oid = bytes.fromhex(identifier)
    size = module.digest_size
    prefixes = []
    for parameters in (B'\x05\x00', B''):
        algorithm = bytearray((0x06, len(oid)))
        algorithm.extend(oid)
        algorithm.extend(parameters)
        prefix = bytearray((0x30, 4 + len(algorithm) + size, 0x30, len(algorithm)))
        prefix.extend(algorithm)
        prefix.extend((0x04, size))
        prefixes.append(bytes(prefix))
    return _Digest(module, tuple(prefixes))


_DIGESTS = {
    '1.2.840.113549.2.5'     : _digest(MD5, '2a864886f70d0205'),
    '1.3.14.3.2.26'          : _digest(SHA1, '2b0e03021a'),
    '2.16.840.1.101.3.4.2.4' : _digest(SHA224, '608648016503040204'),
    '2.16.840.1.101.3.4.2.1' : _digest(SHA256, '608648016503040201'),
    '2.16.840.1.101.3.4.2.2' : _digest(SHA384, '608648016503040202'),
    '2.16.840.1.101.3.4.2.3' : _digest(SHA512, '608648016503040203'),
}


class _Scheme(enum.Enum):
    PKCS1 = 'RSA PKCS#1 v1.5'
    PSS = 'RSASSA-PSS'
    ECDSA = 'ECDSA'
    DSA = 'DSA'


_SIGNATURE_ALGORITHMS: dict[str, tuple[_Scheme, str | None]] = {
    '1.2.840.113549.1.1.1'   : (_Scheme.PKCS1, None),
    '1.2.840.113549.1.1.4'   : (_Scheme.PKCS1, '1.2.840.113549.2.5'),
    '1.2.840.113549.1.1.5'   : (_Scheme.PKCS1, '1.3.14.3.2.26'),
    '1.3.14.3.2.29'          : (_Scheme.PKCS1, '1.3.14.3.2.26'),
    '1.2.840.113549.1.1.14'  : (_Scheme.PKCS1, '2.16.840.1.101.3.4.2.4'),
    '1.2.840.113549.1.1.11'  : (_Scheme.PKCS1, '2.16.840.1.101.3.4.2.1'),
    '1.2.840.113549.1.1.12'  : (_Scheme.PKCS1, '2.16.840.1.101.3.4.2.2'),
    '1.2.840.113549.1.1.13'  : (_Scheme.PKCS1, '2.16.840.1.101.3.4.2.3'),
    '1.2.840.113549.1.1.10'  : (_Scheme.PSS, None),
    '1.2.840.10045.2.1'      : (_Scheme.ECDSA, None),
    '1.2.840.10045.4.1'      : (_Scheme.ECDSA, '1.3.14.3.2.26'),
    '1.2.840.10045.4.3.1'    : (_Scheme.ECDSA, '2.16.840.1.101.3.4.2.4'),
    '1.2.840.10045.4.3.2'    : (_Scheme.ECDSA, '2.16.840.1.101.3.4.2.1'),
    '1.2.840.10045.4.3.3'    : (_Scheme.ECDSA, '2.16.840.1.101.3.4.2.2'),
    '1.2.840.10045.4.3.4'    : (_Scheme.ECDSA, '2.16.840.1.101.3.4.2.3'),
    '1.2.840.10040.4.1'      : (_Scheme.DSA, None),
    '1.2.840.10040.4.3'      : (_Scheme.DSA, '1.3.14.3.2.26'),
    '2.16.840.1.101.3.4.3.1' : (_Scheme.DSA, '2.16.840.1.101.3.4.2.4'),
    '2.16.840.1.101.3.4.3.2' : (_Scheme.DSA, '2.16.840.1.101.3.4.2.1'),
}
"""
The signature scheme of each signature algorithm, and the digest that the algorithm names.
"""

_KEY_ALGORITHMS: dict[_Scheme, frozenset[str]] = {
    _Scheme.PKCS1 : frozenset({_Oid.RSA}),
    _Scheme.PSS   : frozenset({_Oid.RSA, _Oid.RSA_PSS}),
    _Scheme.ECDSA : frozenset({_Oid.EC}),
    _Scheme.DSA   : frozenset({_Oid.DSA}),
}
"""
The algorithms of the keys that each signature scheme verifies with.
"""

_CURVES = {
    '1.2.840.10045.3.1.1' : 'P-192',
    '1.3.132.0.33'        : 'P-224',
    '1.2.840.10045.3.1.7' : 'P-256',
    '1.3.132.0.34'        : 'P-384',
    '1.3.132.0.35'        : 'P-521',
}

_SIGNED_FIELDS = (
    'sid',
    'digestAlgorithm',
    'signedAttrs',
    'signatureAlgorithm',
    'signature',
)
"""
The fields of a signer that its signature check reads.
"""


class _Refused(Exception):
    def __init__(self, failure: Failure):
        super().__init__(failure.value)
        self.failure = failure


class _Certificates(NamedTuple):
    """
    The certificates of a message, the first of them for each issuer and serial number and for each
    key identifier, and the certificates of the enclosing message, which are looked up after them.
    """
    records: list[Record]
    by_issuer: dict[tuple[bytes, int], Record]
    by_key: dict[bytes, Record]
    enclosing: _Certificates | None


class _Content(NamedTuple):
    """
    The content that a signer signs: its type, its bytes or `None` when they are not in the
    message, and why they cannot be read.
    """
    type: str | None
    octets: memoryview | None
    failure: Failure | None


class _Attribute(NamedTuple):
    type: str
    values: Items


def _encoding(item: object) -> memoryview | None:
    """
    The bytes of the element that a record or list was decoded from, unless it is damaged.
    """
    if not isinstance(item, (Record, Items)) or is_damaged(item) or damaged(node := item.node):
        return None
    return item.view[node.start:node.end]


def _octets(record: Record, name: str) -> memoryview | None:
    """
    The bytes that the value of a field encodes, or `None` when it has no element or a damaged one.
    """
    try:
        octets = record.octets(name)
    except KeyError:
        return None
    return octets if isinstance(octets, memoryview) else None


def _sound(record: Record, name: str) -> bool:
    """
    Whether a field is absent where its schema allows it, or its value and its element are not
    damaged.
    """
    if name not in record:
        schema = record.schema
        fields = schema.alternatives if isinstance(schema, Choice) else schema.fields
        return any(field.name == name and field.optional for field in fields)
    if is_damaged(record[name]):
        return False
    return (node := record.element(name)) is None or not damaged(node)


def _algorithm(item: object) -> tuple[str, object]:
    if not isinstance(item, Record) or type(oid := item.get('algorithm')) is not ObjectId:
        raise _Refused(Failure.MALFORMED)
    return str(oid), item.get('parameters')


def _moment(time: object) -> datetime | None:
    """
    The moment of a well-formed time that names its time zone.
    """
    if isinstance(time, Time) and (moment := time.moment) is not None and moment.tzinfo is not None:
        return moment
    return None


def _signing_time(time: object, timestamp: Timestamp | None) -> object:
    if timestamp is not None and (stamp := timestamp.verdict) is not None and stamp.time is not None:
        return stamp.time
    return time


def _key_identifier(tbs: Record) -> memoryview | None:
    extensions = tbs.get('extensions')
    for extension in extensions if isinstance(extensions, Items) else ():
        if isinstance(extension, Record) and extension.get('extnID') == _Oid.SUBJECT_KEY_IDENTIFIER:
            if isinstance(value := extension.get('extnValue'), memoryview):
                return value
    return None


def _certificates(signed_data: Record | None) -> _Certificates:
    result = _Certificates([], {}, {}, None)
    items = signed_data.get('certificates') if signed_data is not None else None
    for item in items if isinstance(items, Items) else ():
        if not isinstance(item, Record) or not isinstance(tbs := item.get('tbsCertificate'), Record):
            continue
        result.records.append(item)
        serial = tbs.get('serialNumber')
        if (issuer := _encoding(tbs.get('issuer'))) is not None and type(serial) is int:
            result.by_issuer.setdefault((bytes(issuer), serial), item)
        if (key := _key_identifier(tbs)) is not None:
            result.by_key.setdefault(bytes(key), item)
    return result


def _signer_certificate(certificates: _Certificates, signer: Record | None) -> Record | None:
    """
    The certificate that the identifier of the signer names: by issuer and serial number, compared
    byte for byte, or by key identifier.
    """
    sid = signer.get('sid') if signer is not None else None
    if not isinstance(sid, Record):
        return None
    if 'subjectKeyIdentifier' in sid:
        if not isinstance(wanted := sid['subjectKeyIdentifier'], memoryview):
            return None
        key = bytes(wanted)
        table: _Certificates | None = certificates
        while table is not None:
            if (found := table.by_key.get(key)) is not None:
                return found
            table = table.enclosing
        return None
    issuer = _encoding(sid.get('issuer'))
    serial = sid.get('serialNumber')
    if issuer is None or type(serial) is not int:
        return None
    named = bytes(issuer), serial
    table = certificates
    while table is not None:
        if (found := table.by_issuer.get(named)) is not None:
            return found
        table = table.enclosing
    return None


def _validity(certificate: Record, moment: datetime) -> Failure | None:
    tbs = certificate.get('tbsCertificate')
    validity = tbs.get('validity') if isinstance(tbs, Record) else None
    if not isinstance(validity, Record):
        return Failure.MALFORMED
    start = _moment(validity.get('notBefore'))
    end = _moment(validity.get('notAfter'))
    if start is None or end is None:
        return Failure.MALFORMED
    return None if start <= moment <= end else Failure.OUTSIDE_VALIDITY


def _own_time(signer: Record | None) -> object:
    """
    The first value of the first signing time among the signed attributes of the signer, as far
    as its bytes allow, or `None`.
    """
    attributes = signer.get('signedAttrs') if signer is not None else None
    for attribute in attributes if isinstance(attributes, Items) else ():
        if not isinstance(attribute, Record) or attribute.get('attrType') != _Oid.SIGNING_TIME:
            continue
        values = attribute.get('attrValues')
        for value in values if isinstance(values, Items) else ():
            if value is not None:
                return value
    return None


def _attributes(items: Items) -> list[_Attribute]:
    result: list[_Attribute] = []
    for attribute in items:
        if not isinstance(attribute, Record):
            raise _Refused(Failure.MALFORMED)
        kind = attribute.get('attrType')
        values = attribute.get('attrValues')
        if type(kind) is not ObjectId or not isinstance(values, Items):
            raise _Refused(Failure.MALFORMED)
        result.append(_Attribute(str(kind), values))
    return result


def _single(attributes: list[_Attribute], kind: str) -> object:
    """
    The value of the attribute of the given type when there is one such attribute with one value.
    """
    found = [attribute.values for attribute in attributes if attribute.type == kind]
    if len(found) != 1 or len(found[0]) != 1:
        return None
    return found[0][0]


def _rsa_numbers(key: object) -> tuple[int, int]:
    if not isinstance(key, Items) or len(key) != 2:
        raise _Refused(Failure.MALFORMED)
    n, e = key
    if type(n) is not int or type(e) is not int:
        raise _Refused(Failure.MALFORMED)
    size = n.bit_length()
    if size > MAX_RSA_MODULUS_BITS or size > MAX_RSA_SMALL_MODULUS_BITS and e.bit_length() > MAX_RSA_EXPONENT_BITS:
        raise _Refused(Failure.KEY_TOO_LARGE)
    if n < 3 or not 1 < e < n:
        raise _Refused(Failure.MALFORMED)
    return n, e


def _dsa_key(key: object, parameters: object) -> DSA.DsaKey:
    if type(key) is not int or not isinstance(parameters, Record):
        raise _Refused(Failure.MALFORMED)
    p = parameters.get('p')
    q = parameters.get('q')
    g = parameters.get('g')
    if type(p) is not int or type(q) is not int or type(g) is not int:
        raise _Refused(Failure.MALFORMED)
    if p.bit_length() > MAX_DSA_PRIME_BITS or q.bit_length() > max(DSA_SUBPRIME_BITS):
        raise _Refused(Failure.KEY_TOO_LARGE)
    if q.bit_length() not in DSA_SUBPRIME_BITS:
        raise _Refused(Failure.ALGORITHM_UNSUPPORTED)
    if not 1 < g < p or not 1 < key < p:
        raise _Refused(Failure.MALFORMED)
    return DSA.construct((key, g, p, q), consistency_check=False)


def _ec_key(key: object, parameters: object) -> ECC.EccKey:
    if type(parameters) is not ObjectId or (curve := _CURVES.get(parameters)) is None:
        raise _Refused(Failure.ALGORITHM_UNSUPPORTED)
    if not isinstance(key, BitString) or key.unused:
        raise _Refused(Failure.MALFORMED)
    try:
        return ECC.import_key(bytes(key.data), curve_name=curve)
    except (ValueError, IndexError, TypeError):
        raise _Refused(Failure.MALFORMED)


def _pss_digests(parameters: object) -> tuple[str, str, int]:
    """
    The digest, the digest of the mask generation and the length of the salt of RSASSA-PSS.
    """
    if parameters is None:
        return _Oid.SHA1, _Oid.SHA1, 20
    if not isinstance(parameters, Record):
        raise _Refused(Failure.MALFORMED)
    digest = _Oid.SHA1
    mask = _Oid.SHA1
    if 'hashAlgorithm' in parameters:
        digest, _ = _algorithm(parameters['hashAlgorithm'])
    if 'maskGenAlgorithm' in parameters:
        generator, inner = _algorithm(parameters['maskGenAlgorithm'])
        if generator != _Oid.MGF1:
            raise _Refused(Failure.ALGORITHM_UNSUPPORTED)
        mask, _ = _algorithm(inner)
    salt = parameters.get('saltLength')
    if type(salt) is not int or salt < 0:
        raise _Refused(Failure.MALFORMED)
    if parameters.get('trailerField') != 1 or digest not in _DIGESTS or mask not in _DIGESTS:
        raise _Refused(Failure.ALGORITHM_UNSUPPORTED)
    return digest, mask, salt


def _mask(digest: _Digest) -> Callable[[bytes, int, object], bytes]:
    """
    MGF1 with the digest, as the RSASSA-PSS verifier calls it.
    """
    def mask(seed: bytes, length: int, _: object = None) -> bytes:
        return pss.MGF1(seed, length, digest.module.new())
    return mask


def _padded(encoded: bytes, prefix: bytes, value: bytes) -> bool:
    """
    Whether an RSA PKCS#1 v1.5 encoded message holds the prefix and the value after its padding.
    """
    start = len(encoded) - len(prefix) - len(value)
    return (
        start >= 11
        and encoded[0] == 0
        and encoded[1] == 1
        and encoded.count(0xFF, 2, start - 1) == start - 3
        and encoded[start - 1] == 0
        and encoded[start:start + len(prefix)] == prefix
        and encoded[start + len(prefix):] == value
    )


def _pkcs1(key: tuple[int, int], digest: _Digest, value: bytes, signature: memoryview, bare: bool) -> Failure | None:
    """
    Verifies an RSA PKCS#1 v1.5 signature with one exponentiation. The digest is accepted in a
    DigestInfo with NULL parameters or without parameters, and bare where `bare` is set.
    """
    n, e = key
    size = (n.bit_length() + 7) // 8
    if len(signature) != size or (number := int.from_bytes(signature, 'big')) >= n:
        return Failure.SIGNATURE_INVALID
    encoded = pow(number, e, n).to_bytes(size, 'big')
    for prefix in (*digest.prefixes, B'') if bare else digest.prefixes:
        if _padded(encoded, prefix, value):
            return None
    return Failure.SIGNATURE_INVALID


def _verify(signer: Record, certificate: Record, digest_name: str, message: tuple[bytes | memoryview, ...], bare: bool) -> Failure | None:
    algorithm, parameters = _algorithm(signer.get('signatureAlgorithm'))
    if (known := _SIGNATURE_ALGORITHMS.get(algorithm)) is None:
        raise _Refused(Failure.ALGORITHM_UNSUPPORTED)
    scheme, implied = known
    if implied is not None and implied != digest_name:
        raise _Refused(Failure.ALGORITHMS_INCONSISTENT)
    tbs = certificate.get('tbsCertificate')
    spki = tbs.get('subjectPublicKeyInfo') if isinstance(tbs, Record) else None
    if not isinstance(spki, Record) or is_damaged(spki) or damaged(spki.node):
        raise _Refused(Failure.MALFORMED)
    key_algorithm, key_parameters = _algorithm(spki.get('algorithm'))
    if key_algorithm not in _KEY_ALGORITHMS[scheme]:
        raise _Refused(Failure.ALGORITHMS_INCONSISTENT)
    if (signature := _octets(signer, 'signature')) is None:
        raise _Refused(Failure.MALFORMED)
    key = spki.get('subjectPublicKey')
    digest = _DIGESTS[digest_name]
    hashed = digest.module.new()
    for chunk in message:
        hashed.update(chunk)
    if scheme is _Scheme.PKCS1:
        return _pkcs1(_rsa_numbers(key), digest, hashed.digest(), signature, bare)
    try:
        if scheme is _Scheme.PSS:
            hashing, masking, salt = _pss_digests(parameters)
            if hashing != digest_name:
                raise _Refused(Failure.ALGORITHMS_INCONSISTENT)
            rsa = RSA.construct(_rsa_numbers(key), consistency_check=False)
            verifier = pss.new(rsa, mask_func=_mask(_DIGESTS[masking]), salt_bytes=salt)
        elif scheme is _Scheme.DSA:
            verifier = DSS.new(_dsa_key(key, key_parameters), 'deterministic-rfc6979', 'der')
        else:
            verifier = DSS.new(_ec_key(key, key_parameters), 'deterministic-rfc6979', 'der')
    except (ValueError, TypeError, IndexError):
        raise _Refused(Failure.MALFORMED)
    try:
        verifier.verify(hashed, bytes(signature))
    except (ValueError, TypeError):
        return Failure.SIGNATURE_INVALID
    return None


def _check_signature(
    signer: Record | None,
    role: Role,
    certificate: Record | None,
    content: _Content,
    outcomes: dict[Check, Failure | None],
):
    """
    Checks the signature of the signer and, when it signs attributes, the content type and the
    content digest that they name; the outcomes are added to `outcomes`.
    """
    if signer is None or not all(_sound(signer, name) for name in _SIGNED_FIELDS):
        outcomes[Check.SIGNATURE] = Failure.MALFORMED
        return
    try:
        digest_name, _ = _algorithm(signer.get('digestAlgorithm'))
        if (digest := _DIGESTS.get(digest_name)) is None:
            raise _Refused(Failure.ALGORITHM_UNSUPPORTED)
        attributes = signer.get('signedAttrs')
        if attributes is None:
            if content.octets is None:
                raise _Refused(content.failure or Failure.CONTENT_MISSING)
            message: tuple[bytes | memoryview, ...] = (content.octets,)
        elif not isinstance(attributes, Items):
            raise _Refused(Failure.MALFORMED)
        else:
            signed = _attributes(attributes)
            if role is not Role.COUNTER_SIGNATURE:
                if content.type is None:
                    outcomes[Check.CONTENT_TYPE] = Failure.MALFORMED
                elif _single(signed, _Oid.CONTENT_TYPE) != content.type:
                    outcomes[Check.CONTENT_TYPE] = Failure.CONTENT_TYPE_MISMATCH
                else:
                    outcomes[Check.CONTENT_TYPE] = None
            if not isinstance(named := _single(signed, _Oid.MESSAGE_DIGEST), memoryview):
                outcomes[Check.CONTENT_DIGEST] = Failure.CONTENT_DIGEST_MISSING
            elif content.failure is not None:
                outcomes[Check.CONTENT_DIGEST] = content.failure
            elif content.octets is not None:
                matches = digest.module.new(content.octets).digest() == named
                outcomes[Check.CONTENT_DIGEST] = None if matches else Failure.CONTENT_DIGEST_MISMATCH
            node = attributes.node
            message = (B'\x31', attributes.view[node.start + 1:node.end])
        if certificate is None:
            raise _Refused(Failure.CERTIFICATE_MISSING)
        outcomes[Check.SIGNATURE] = _verify(signer, certificate, digest_name, message, role is Role.COUNTER_SIGNATURE)
    except _Refused as refused:
        outcomes[Check.SIGNATURE] = refused.failure


def _verdict(
    signer: object,
    role: Role,
    certificates: _Certificates,
    content: _Content,
    time: object = None,
    sole: bool = True,
) -> Verdict:
    """
    The verdict on a signer. The time of a token is given; other signers name their own. The
    signer of a token must be its `sole` signer; otherwise it is malformed, whatever its signature.
    """
    record = signer if isinstance(signer, Record) else None
    outcomes: dict[Check, Failure | None] = {}
    if role is not Role.TOKEN:
        time = _own_time(record)
    timestamp = None
    if role is Role.SIGNER and record is not None:
        if (timestamp := _timestamp(record, certificates)) is not None:
            outcomes[Check.TIMESTAMP] = None if _stamps(timestamp) else Failure.TIMESTAMP_INVALID
    certificate = _signer_certificate(certificates, record)
    if sole:
        _check_signature(record, role, certificate, content, outcomes)
    else:
        outcomes[Check.SIGNATURE] = Failure.MALFORMED
    signing_time = _signing_time(time, timestamp)
    if signing_time is not None:
        if (moment := _moment(signing_time)) is None:
            if signing_time is time:
                outcomes[Check.VALIDITY] = Failure.TIME_MALFORMED
        elif certificate is not None:
            outcomes[Check.VALIDITY] = _validity(certificate, moment)
    return Verdict(role, signer, certificate, outcomes, time, timestamp)


def _stamps(timestamp: Timestamp) -> bool:
    """
    Whether a timestamp stamps the signature value of its signer with a time, and its signer is
    verified.
    """
    verdict = timestamp.verdict
    return timestamp.bound and verdict is not None and verdict.verified and verdict.time is not None


def _counter_signature(value: object, signature: memoryview | None, certificates: _Certificates) -> Timestamp:
    content = _Content(None, signature, None if signature is not None else Failure.MALFORMED)
    verdict = _verdict(value, Role.COUNTER_SIGNATURE, certificates, content)
    return Timestamp(Role.COUNTER_SIGNATURE, verdict, signature is not None)


def _token(value: object, signature: memoryview | None, certificates: _Certificates) -> Timestamp:
    token = SignedMessage(value)
    info = token.encapsulated
    if token.content_type != _Oid.TST_INFO or not isinstance(info, Record):
        return Timestamp(Role.TOKEN, None, False)
    signer = token.signers[0] if token.signers else None
    verdict = _verdict(
        signer,
        Role.TOKEN,
        token._certificates._replace(enclosing=certificates),
        token._content,
        info.get('genTime'),
        len(token.signers) == 1,
    )
    bound = False
    imprint = info.get('messageImprint')
    if signature is not None and isinstance(imprint, Record) and not is_damaged(imprint):
        try:
            name, _ = _algorithm(imprint.get('hashAlgorithm'))
        except _Refused:
            name = None
        digested = imprint.get('hashedMessage')
        if (digest := _DIGESTS.get(name or '')) is not None and isinstance(digested, memoryview):
            bound = digest.module.new(signature).digest() == digested
    return Timestamp(Role.TOKEN, verdict, bound)


def _timestamp(signer: Record, certificates: _Certificates) -> Timestamp | None:
    """
    The timestamp of the signer: the first value of the first counter-signature or token among its
    unsigned attributes.
    """
    unsigned = signer.get('unsignedAttrs')
    for attribute in unsigned if isinstance(unsigned, Items) else ():
        if not isinstance(attribute, Record) or type(kind := attribute.get('attrType')) is not ObjectId:
            continue
        if kind == _Oid.COUNTER_SIGNATURE:
            role = Role.COUNTER_SIGNATURE
        elif kind == _Oid.TOKEN or kind == _Oid.MICROSOFT_TOKEN:
            role = Role.TOKEN
        else:
            continue
        values = attribute.get('attrValues')
        if not isinstance(values, Items) or not values:
            return Timestamp(role, None, False)
        signature = _octets(signer, 'signature')
        if role is Role.COUNTER_SIGNATURE:
            return _counter_signature(values[0], signature, certificates)
        return _token(values[0], signature, certificates)
    return None


class SignedMessage:
    """
    A decoded CMS ContentInfo whose content is read as SignedData: the record, the type of the
    encapsulated content, its bytes (`None` when they are not in the message or cannot be read),
    its decoded value, the signers and the certificates. An element of the encapsulated content
    that fits none of its fields makes the content unreadable, not detached. Nothing is verified
    until `SignedMessage.check` is asked.
    """
    __slots__ = (
        'record',
        'content_type',
        'content',
        'encapsulated',
        'signers',
        '_content',
        '_certificates',
    )

    def __init__(self, record: object):
        self.record = record if isinstance(record, Record) else None
        signed_data = self.record.get('content') if self.record is not None else None
        if not isinstance(signed_data, Record):
            signed_data = None
        info = signed_data.get('encapContentInfo') if signed_data is not None else None
        if not isinstance(info, Record):
            info = None
        content_type = info.get('eContentType') if info is not None else None
        self.content_type = str(content_type) if type(content_type) is ObjectId else None
        self.content: memoryview | None = None
        self.encapsulated: object = None
        failure = None
        if info is not None and 'eContent' in info:
            self.encapsulated = info['eContent']
            if (octets := _octets(info, 'eContent')) is None:
                failure = Failure.MALFORMED
            self.content = octets
        elif info is not None and '...' in info:
            failure = Failure.MALFORMED
        signers = signed_data.get('signerInfos') if signed_data is not None else None
        self.signers: list[object] = list(signers) if isinstance(signers, Items) else []
        self._content = _Content(self.content_type, self.content, failure)
        self._certificates = _certificates(signed_data)

    @classmethod
    def read(cls, data: bytes | bytearray | memoryview) -> SignedMessage:
        """
        Decodes a ContentInfo, with its content read as SignedData whatever its type.
        """
        return cls(decode(data, SignedContentInfo).value)

    @property
    def certificates(self) -> list[Record]:
        """
        The certificates of the message.
        """
        return list(self._certificates.records)

    def certificate(self, index: int) -> Record | None:
        """
        The certificate of the signer with the given index, if the message holds it.
        """
        signer = self.signers[index]
        return _signer_certificate(self._certificates, signer if isinstance(signer, Record) else None)

    def check(self, index: int = 0) -> Verdict:
        """
        Verifies the signer with the given index.
        """
        return _verdict(self.signers[index], Role.SIGNER, self._certificates, self._content)
