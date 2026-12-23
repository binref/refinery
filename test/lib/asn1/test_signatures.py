from __future__ import annotations

from datetime import datetime, timezone

from Cryptodome.Util.asn1 import DerBitString, DerObjectId, DerSequence, DerSetOf

from refinery.lib.asn1 import reader, signatures, tree, values
from refinery.lib.asn1.signatures import Check, Failure, Role, SignedMessage, Verdict

from . import ECDSA_SIGNER_TOKEN, NO_ATTRIBUTES, THREE_SIGNERS
from ... import TestBase, lines_executed
from ...units.formats import test_pkcs7
from ...units.formats.test_pkcs7 import _chain, _spliced
from ...units.pattern import test_carve_der

SIGNATURE1 = bytes(test_pkcs7.TestPKCS7.SIGNATURE1)

STORE_SIGNATURES = {
    '036476b2885f54c3ec2268c9d5309c662c2e11fb6fde5bc800ecfcea197fd16d': (Role.COUNTER_SIGNATURE, '130206221102Z'),
    '2178989d216d0d62d354076e7fb172b6450695613bc971495e14a21a2d6a7603': (Role.TOKEN, '20200303084247Z'),
    '426ace19debaba6f262dcd3ce429dc8fc0b233f3fa02262375c4641d9f466709': (Role.COUNTER_SIGNATURE, '190603210755Z'),
    '480ca9086fd1999975c1c060a36c57a746f87e51681417d8c8b89648796f78ca': (Role.COUNTER_SIGNATURE, '131211205913Z'),
    '70f6f67ca03d4eb687e1980caf2e4b3e39b1f888624ffc93d2ac988b010e9d75': (Role.COUNTER_SIGNATURE, '110817104537Z'),
    '7fa4aeffba01ad34ed2fa4b77d3dee11fd881075f37a5b840e15ec86bef320ab': (Role.COUNTER_SIGNATURE, '210128165736Z'),
    '9271acdc528deb7d971f742c94d772b1f408b5db00ae949f79221a3545f41314': (Role.COUNTER_SIGNATURE, '180124081507Z'),
    'c6bb166294257e53d0d4b9ef6fe362c8cbacef5ec2bd26f98c6d7043284dec73': (Role.TOKEN, '20240915191228Z'),
    'cdbc92e0d280e54a66c347b0178d0b34a9ee8fc6c241ebfeb48bdcb31ddd774c': (Role.TOKEN, '20220930065708Z'),
    'ce1cd24a782932e1c28c030da741a21729a3c5930d8358079b0f91747dd0d832': (Role.COUNTER_SIGNATURE, '130518173943Z'),
    'dcbbae5a1c61dbbbb7dcd6dc5dd1eb1169f5329958d38b58c3fd9384081c9b78': (Role.TOKEN, '20210408115400.949Z'),
    'e58d7a6fe9d80d757458a5ebc7c8bddd345b355c2bce06fd86d083b5d0ee8384': (Role.COUNTER_SIGNATURE, '170518135639Z'),
}

THREE_SIGNERS_TIME = datetime(2026, 12, 23, 14, 51, 7, tzinfo=timezone.utc)
ECDSA_SIGNER_TOKEN_TIME = datetime(2026, 12, 23, 18, 15, 38, tzinfo=timezone.utc)

_SIGNERS = [1, 0, 4]
_CERTIFICATES = [1, 0, 3]
_ENCAPSULATED_CONTENT = [1, 0, 2, 1]
_SIGNATURE1_SIGNER = [1, 0, 4, 0]
_SIGNATURE1_COUNTER_SIGNATURE_VALUES = [1, 0, 4, 0, 6, 0, 1]
_SIGNATURE1_TIMESTAMP_CERTIFICATE = 0
_SIGNATURE1_SIGNER_CERTIFICATE = 2
_THREE_SIGNERS_ECDSA = 0
_THREE_SIGNERS_DSA = 1
_THREE_SIGNERS_DSA_CERTIFICATE = 2


def _changed(data: bytes, old: bytes, new: bytes) -> bytes:
    assert data.count(old) == 1 and len(old) == len(new)
    return data.replace(old, new)


def _replaced(data: bytes, path: list[int], contents: bytes) -> bytes:
    node = _chain(data, path)[-1]
    assert node.stop - node.body == len(contents)
    return data[:node.body] + contents + data[node.stop:]


def _with_element(data: bytes, path: list[int], element: bytes) -> bytes:
    node = _chain(data, path)[-1]
    return _spliced(data, path[:-1], node.start, node.end, element)


def _with_token(data: bytes, signer: int) -> bytes:
    path = [*_SIGNERS, signer]
    node = _chain(data, path)[-1]
    attribute = DerSequence([DerObjectId('1.2.840.113549.1.9.16.2.14'), DerSetOf({ECDSA_SIGNER_TOKEN})]).encode()
    return _spliced(data, path, node.stop, node.stop, DerSetOf({attribute}, implicit=1).encode())


def _with_rsa_key(data: bytes, certificate: int, modulus: int, exponent: int) -> bytes:
    key = DerBitString(DerSequence([modulus, exponent]).encode()).encode()
    return _with_element(data, [*_CERTIFICATES, certificate, 0, 6, 1], key)


def _with_dsa_domain(data: bytes, certificate: int, p: int, q: int, g: int) -> bytes:
    return _with_element(data, [*_CERTIFICATES, certificate, 0, 6, 0, 1], DerSequence([p, q, g]).encode())


def _signing_time(verdict: Verdict) -> str | None:
    time = verdict.signing_time
    return None if time is None else str(time)


def _subject(certificate: reader.Record | None) -> str:
    assert certificate is not None
    for name in certificate['tbsCertificate']['subject']:
        if name['type'] == '2.5.4.3':
            return name['value']
    raise LookupError('the certificate names no subject')


class TestSignatures(TestBase):

    def _store_signature(self, sha256: str) -> bytes:
        return bytes(self.ldu('pesig')(self.download_sample(sha256)))

    def test_the_signer_of_each_signed_program_at_hand_is_verified_with_the_time_of_its_timestamp(self):
        for sha256, (role, time) in STORE_SIGNATURES.items():
            with self.subTest(sha256):
                verdict = SignedMessage.read(self._store_signature(sha256)).check(0)
                self.assertEqual(verdict.failures, {})
                self.assertTrue(verdict.verified)
                assert verdict.timestamp is not None and verdict.timestamp.verdict is not None
                self.assertEqual((verdict.timestamp.role, str(verdict.timestamp.verdict.time)), (role, time))
                self.assertTrue(verdict.timestamp.verdict.verified)

    def test_each_signer_of_a_message_with_three_signature_schemes_is_verified_by_its_key_identifier(self):
        message = SignedMessage.read(THREE_SIGNERS)
        self.assertEqual(len(message.signers), 3)
        for index, subject in enumerate(('ecdsa-signer', 'dsa-signer', 'pss-signer')):
            with self.subTest(subject):
                verdict = message.check(index)
                self.assertEqual(verdict.failures, {})
                self.assertTrue(verdict.verified)
                self.assertEqual(_subject(verdict.certificate), subject)
                self.assertEqual(_subject(message.certificate(index)), subject)
                self.assertIsNone(verdict.timestamp)
                self.assertEqual(getattr(verdict.time, 'moment', None), THREE_SIGNERS_TIME)
        self.assertEqual(sorted(_subject(certificate) for certificate in message.certificates), [
            'dsa-signer',
            'ecdsa-signer',
            'pss-signer',
        ])

    def test_a_signer_without_signed_attributes_is_verified_over_the_content(self):
        verdict = SignedMessage.read(NO_ATTRIBUTES).check(0)
        self.assertEqual(verdict.failures, {})
        self.assertTrue(verdict.verified)
        self.assertIsNone(verdict.time)
        self.assertIsNone(verdict.timestamp)

    def test_the_signers_of_a_ber_timestamp_token_and_of_a_streamed_message_are_verified(self):
        for data, time in (
            (bytes(test_pkcs7.TestPKCS7.TIMESTAMP_TOKEN_BER), datetime(2026, 12, 22, 11, 48, 44, tzinfo=timezone.utc)),
            (bytes(test_carve_der.TestCarveDER.STREAMED_CMS), datetime(2026, 12, 22, 11, 48, 9, tzinfo=timezone.utc)),
        ):
            with self.subTest(time):
                verdict = SignedMessage.read(data).check(0)
                self.assertEqual(verdict.failures, {})
                self.assertTrue(verdict.verified)
                self.assertEqual(getattr(verdict.time, 'moment', None), time)

    def test_a_timestamp_token_on_an_ecdsa_signer_is_verified_with_its_time_and_the_own_time_is_kept(self):
        verdict = SignedMessage.read(_with_token(THREE_SIGNERS, _THREE_SIGNERS_ECDSA)).check(_THREE_SIGNERS_ECDSA)
        self.assertEqual(verdict.failures, {})
        self.assertTrue(verdict.verified)
        stamp = verdict.timestamp
        assert stamp is not None and stamp.verdict is not None
        self.assertEqual(stamp.role, Role.TOKEN)
        self.assertTrue(stamp.bound)
        self.assertTrue(stamp.verdict.verified)
        self.assertEqual(getattr(stamp.verdict.time, 'moment', None), ECDSA_SIGNER_TOKEN_TIME)
        self.assertEqual(getattr(verdict.signing_time, 'moment', None), ECDSA_SIGNER_TOKEN_TIME)
        self.assertEqual(getattr(verdict.time, 'moment', None), THREE_SIGNERS_TIME)

    def test_a_timestamp_token_that_stamps_another_signature_is_not_bound_and_its_time_is_kept(self):
        verdict = SignedMessage.read(_with_token(THREE_SIGNERS, _THREE_SIGNERS_DSA)).check(_THREE_SIGNERS_DSA)
        self.assertEqual(verdict.failures, {Check.TIMESTAMP: Failure.TIMESTAMP_INVALID})
        stamp = verdict.timestamp
        assert stamp is not None and stamp.verdict is not None
        self.assertFalse(stamp.bound)
        self.assertTrue(stamp.verdict.verified)
        self.assertEqual(getattr(verdict.signing_time, 'moment', None), ECDSA_SIGNER_TOKEN_TIME)

    def test_a_forged_counter_signature_time_is_kept_and_the_counter_signature_fails(self):
        verdict = SignedMessage.read(_changed(SIGNATURE1, b'210128165736Z', b'220128165736Z')).check(0)
        self.assertEqual(_signing_time(verdict), '220128165736Z')
        self.assertEqual(verdict.failures, {
            Check.TIMESTAMP: Failure.TIMESTAMP_INVALID,
            Check.VALIDITY: Failure.OUTSIDE_VALIDITY,
        })
        assert verdict.timestamp is not None and verdict.timestamp.verdict is not None
        self.assertEqual(verdict.timestamp.verdict.failures, {Check.SIGNATURE: Failure.SIGNATURE_INVALID})

    def test_a_forged_token_time_is_kept_and_the_token_digest_fails(self):
        data = _changed(_with_token(THREE_SIGNERS, _THREE_SIGNERS_ECDSA), b'20261223181538Z', b'20261223181539Z')
        verdict = SignedMessage.read(data).check(_THREE_SIGNERS_ECDSA)
        self.assertEqual(_signing_time(verdict), '20261223181539Z')
        self.assertEqual(verdict.failures, {Check.TIMESTAMP: Failure.TIMESTAMP_INVALID})
        assert verdict.timestamp is not None and verdict.timestamp.verdict is not None
        self.assertEqual(verdict.timestamp.verdict.failures, {Check.CONTENT_DIGEST: Failure.CONTENT_DIGEST_MISMATCH})

    def test_a_changed_signature_value_fails_the_signer_and_its_counter_signature(self):
        signature = _chain(SIGNATURE1, [*_SIGNATURE1_SIGNER, 5])[-1]
        data = bytearray(SIGNATURE1)
        data[signature.body + 7] ^= 0x01
        verdict = SignedMessage.read(bytes(data)).check(0)
        self.assertEqual(_signing_time(verdict), '210128165736Z')
        self.assertEqual(verdict.failures, {
            Check.SIGNATURE: Failure.SIGNATURE_INVALID,
            Check.TIMESTAMP: Failure.TIMESTAMP_INVALID,
        })
        assert verdict.timestamp is not None and verdict.timestamp.verdict is not None
        self.assertEqual(verdict.timestamp.verdict.failures, {Check.CONTENT_DIGEST: Failure.CONTENT_DIGEST_MISMATCH})

    def test_a_signature_algorithm_whose_digest_is_not_the_signer_digest_is_inconsistent(self):
        sha256_with_rsa = bytes.fromhex('2a864886f70d01010b')
        data = _replaced(SIGNATURE1, [*_SIGNATURE1_SIGNER, 4, 0], sha256_with_rsa)
        verdict = SignedMessage.read(data).check(0)
        self.assertEqual(verdict.failures, {Check.SIGNATURE: Failure.ALGORITHMS_INCONSISTENT})
        self.assertEqual(_signing_time(verdict), '210128165736Z')

    def test_a_content_type_other_than_the_signed_one_is_a_mismatch(self):
        content_type = _chain(SIGNATURE1, [1, 0, 2, 0])[-1]
        data = bytearray(SIGNATURE1)
        data[content_type.stop - 1] ^= 0x01
        verdict = SignedMessage.read(bytes(data)).check(0)
        self.assertEqual(verdict.failures, {Check.CONTENT_TYPE: Failure.CONTENT_TYPE_MISMATCH})
        self.assertEqual(_signing_time(verdict), '210128165736Z')

    def test_a_time_outside_the_validity_of_the_certificate_of_its_signer_is_flagged(self):
        timestamp_certificate_from_february = _replaced(
            SIGNATURE1, [*_CERTIFICATES, _SIGNATURE1_TIMESTAMP_CERTIFICATE, 0, 4, 0], b'210201000000Z')
        verdict = SignedMessage.read(timestamp_certificate_from_february).check(0)
        self.assertEqual(verdict.failures, {Check.TIMESTAMP: Failure.TIMESTAMP_INVALID})
        assert verdict.timestamp is not None and verdict.timestamp.verdict is not None
        self.assertEqual(verdict.timestamp.verdict.failures, {Check.VALIDITY: Failure.OUTSIDE_VALIDITY})
        signer_certificate_until_2020 = _replaced(
            SIGNATURE1, [*_CERTIFICATES, _SIGNATURE1_SIGNER_CERTIFICATE, 0, 4, 1], b'200728120000Z')
        verdict = SignedMessage.read(signer_certificate_until_2020).check(0)
        self.assertEqual(verdict.failures, {Check.VALIDITY: Failure.OUTSIDE_VALIDITY})
        self.assertEqual(_signing_time(verdict), '210128165736Z')

    def test_a_second_counter_signature_value_is_not_read(self):
        path = _SIGNATURE1_COUNTER_SIGNATURE_VALUES
        first = _chain(SIGNATURE1, [*path, 0])[-1]
        data = _spliced(SIGNATURE1, path, first.end, first.end, SIGNATURE1[first.start:first.end])
        verdict = SignedMessage.read(data).check(0)
        self.assertEqual(verdict.failures, {})
        self.assertTrue(verdict.verified)
        self.assertEqual(_signing_time(verdict), '210128165736Z')

    def test_a_signer_named_by_a_key_identifier_of_no_certificate_has_no_certificate_and_keeps_its_time(self):
        sid = _chain(SIGNATURE1, [*_SIGNATURE1_SIGNER, 1])[-1]
        data = _spliced(SIGNATURE1, _SIGNATURE1_SIGNER, sid.start, sid.end, bytes.fromhex('8014' + '11' * 20))
        verdict = SignedMessage.read(data).check(0)
        self.assertIsNone(verdict.certificate)
        self.assertEqual(verdict.failures, {Check.SIGNATURE: Failure.CERTIFICATE_MISSING})
        self.assertEqual(_signing_time(verdict), '210128165736Z')

    def test_a_signer_whose_identifier_fits_no_field_is_malformed_and_keeps_its_time(self):
        sid = _chain(SIGNATURE1, [*_SIGNATURE1_SIGNER, 1])[-1]
        data = _spliced(SIGNATURE1, _SIGNATURE1_SIGNER, sid.start, sid.end, bytes.fromhex('020105'))
        verdict = SignedMessage.read(data).check(0)
        self.assertEqual(verdict.failures, {Check.SIGNATURE: Failure.MALFORMED})
        self.assertEqual(_signing_time(verdict), '210128165736Z')

    def test_a_content_that_fits_no_field_is_malformed_and_not_detached(self):
        for content in (bytes.fromhex('a000'), bytes.fromhex('8000')):
            with self.subTest(content.hex()):
                verdict = SignedMessage.read(_with_element(SIGNATURE1, _ENCAPSULATED_CONTENT, content)).check(0)
                self.assertEqual(verdict.failures, {Check.CONTENT_DIGEST: Failure.MALFORMED})
                self.assertEqual(_signing_time(verdict), '210128165736Z')

    def test_keys_beyond_the_limits_of_openssl_are_not_used(self):
        for name, data, signer in (
            (
                'RSA modulus of 16,385 bits',
                _with_rsa_key(SIGNATURE1, _SIGNATURE1_SIGNER_CERTIFICATE, 1 << 16384 | 1, 65537),
                0,
            ),
            (
                'RSA modulus of 4,096 bits with an exponent of 65 bits',
                _with_rsa_key(SIGNATURE1, _SIGNATURE1_SIGNER_CERTIFICATE, 1 << 4095 | 1, 1 << 64 | 1),
                0,
            ),
            (
                'DSA prime of 10,001 bits',
                _with_dsa_domain(THREE_SIGNERS, _THREE_SIGNERS_DSA_CERTIFICATE, 1 << 10000 | 1, 1 << 255 | 1, 2),
                _THREE_SIGNERS_DSA,
            ),
            (
                'DSA subprime of 257 bits',
                _with_dsa_domain(THREE_SIGNERS, _THREE_SIGNERS_DSA_CERTIFICATE, 1 << 2047 | 1, 1 << 256 | 1, 2),
                _THREE_SIGNERS_DSA,
            ),
        ):
            with self.subTest(name):
                verdict = SignedMessage.read(data).check(signer)
                self.assertEqual(verdict.outcomes[Check.SIGNATURE], Failure.KEY_TOO_LARGE)

    def test_damaged_copies_of_signed_messages_raise_nothing_and_verify_no_other_time(self):
        for data in (_with_token(THREE_SIGNERS, _THREE_SIGNERS_ECDSA), NO_ATTRIBUTES):
            message = SignedMessage.read(data)
            times = {_signing_time(message.check(index)) for index in range(len(message.signers))}
            copies = []
            for offset in range(0, len(data), 101):
                flipped = bytearray(data)
                flipped[offset] ^= 0x01
                copies.append(bytes(flipped))
                copies.append(data[:offset])
            for copy in copies:
                damaged = SignedMessage.read(copy)
                for index in range(len(damaged.signers)):
                    verdict = damaged.check(index)
                    if verdict.verified and (time := _signing_time(verdict)) is not None:
                        self.assertIn(time, times)

    def test_the_work_of_checking_a_signer_does_not_grow_with_signers_nobody_asks_for(self):
        signers = _chain(THREE_SIGNERS, _SIGNERS)[-1]
        dsa = _chain(THREE_SIGNERS, [*_SIGNERS, _THREE_SIGNERS_DSA])[-1]

        def work(count: int) -> int:
            insert = THREE_SIGNERS[dsa.start:dsa.end] * count
            message = SignedMessage.read(_spliced(THREE_SIGNERS, _SIGNERS, signers.stop, signers.stop, insert))
            return lines_executed(lambda: message.check(_THREE_SIGNERS_ECDSA), signatures, reader, tree, values)
        self.assertWorkDoesNotGrow(work, 8)

    def test_the_work_of_checking_a_signer_does_not_grow_with_counter_signature_values_nobody_asks_for(self):
        path = _SIGNATURE1_COUNTER_SIGNATURE_VALUES
        first = _chain(SIGNATURE1, [*path, 0])[-1]

        def work(count: int) -> int:
            insert = SIGNATURE1[first.start:first.end] * count
            message = SignedMessage.read(_spliced(SIGNATURE1, path, first.end, first.end, insert))
            return lines_executed(lambda: message.check(0), signatures, reader, tree, values)
        self.assertWorkDoesNotGrow(work, 8)
