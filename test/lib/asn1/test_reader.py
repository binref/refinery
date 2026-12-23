from __future__ import annotations

import hashlib

from refinery.lib.asn1 import reader, tree, values
from refinery.lib.asn1.compiler import compile_asn1
from refinery.lib.asn1.defs import ContentInfo, SignedContentInfo
from refinery.lib.asn1.reader import decode, decode_element, plain
from refinery.lib.asn1.schema import (
    ANY,
    BIT_STRING,
    BOOLEAN,
    INTEGER,
    OCTET_STRING,
    OID,
    ASN1SchemaMismatch,
    Choice,
    Contains,
    F,
    Seq,
    SeqOf,
    SetOf,
    declare,
)
from refinery.lib.asn1.tree import Budget, Problem, parse
from refinery.lib.asn1.values import Invalid

from . import ECDSA_SIGNER_TOKEN, THREE_SIGNERS
from ... import TestBase, lines_executed
from ...units.formats import test_pkcs7

_LISTS = compile_asn1("""
    Test DEFINITIONS ::= BEGIN
        E ::= SEQUENCE { a NULL, b NULL OPTIONAL }
        L ::= SEQUENCE OF E
        R ::= SEQUENCE { first SEQUENCE { x INTEGER }, second SEQUENCE { y BOOLEAN } }
    END
""")

_DECLARED_VALUES = Seq(F('type', OID), F('values', SetOf(ANY)))
declare(_DECLARED_VALUES, 'values', {'1.2': INTEGER, '1.3': SeqOf(OID), '1.4': _LISTS['E']}, 'type')

_DECLARED_VALUE = Seq(F('type', OID), F('value', ANY, explicit=0))
declare(_DECLARED_VALUE, 'value', {'1.2': INTEGER, '1.3': Contains(INTEGER)}, 'type')

_DECLARED_CONTENTS = Seq(F('a', OCTET_STRING))
declare(_DECLARED_CONTENTS, 'a', ANY)


def _decode(hex_input: str, schema, strict: bool = False):
    return decode(bytes.fromhex(hex_input), schema, strict=strict)


def _problems(decoding) -> list[tuple[int, Problem, str]]:
    return [(issue.offset, issue.problem, issue.detail) for issue in decoding.problems()]


def _record(data: bytes, schema) -> reader.Record:
    record = decode(data, schema).value
    assert isinstance(record, reader.Record)
    return record


def _octets(record: reader.Record, name: str) -> memoryview:
    octets = record.octets(name)
    assert isinstance(octets, memoryview)
    return octets


def _message_digest(signer: reader.Record) -> bytes:
    for attribute in signer['signedAttrs']:
        if attribute['attrType'] == '1.2.840.113549.1.9.4':
            return bytes(attribute['attrValues'][0])
    raise LookupError('the signer has no message digest')


class TestReader(TestBase):

    def test_an_element_that_fits_no_field_is_kept_under_three_dots(self):
        decoding = _decode('3009020101160141 0101ff'.replace(' ', ''), Seq(F('a', INTEGER), F('b', BOOLEAN)))
        self.assertEqual(plain(decoding.value), {'a': 1, 'b': True, '...': ['A']})
        self.assertEqual(_problems(decoding), [(5, Problem.UNEXPECTED_ELEMENT, '')])

    def test_a_field_without_its_element_is_absent_and_reported_missing(self):
        schema = Seq(F('a', INTEGER), F('b', BOOLEAN), F('c', INTEGER))
        decoding = _decode('3006020101020102', schema)
        self.assertEqual(plain(decoding.value), {'a': 1, 'c': 2})
        self.assertEqual(_problems(decoding), [(0, Problem.FIELD_MISSING, 'b')])

    def test_a_key_never_holds_an_element_of_another_type(self):
        decoding = _decode('30030101ff', Seq(F('a', INTEGER)))
        self.assertEqual(plain(decoding.value), {'...': [True]})
        self.assertEqual(
            sorted(_problems(decoding), key=str),
            sorted([(0, Problem.FIELD_MISSING, 'a'), (2, Problem.UNEXPECTED_ELEMENT, '')], key=str),
        )

    def test_a_missing_record_does_not_shift_the_record_after_it(self):
        decoding = _decode('300530030101ff', _LISTS['R'])
        self.assertEqual(plain(decoding.value), {'second': {'y': True}})
        self.assertEqual(_problems(decoding), [(0, Problem.FIELD_MISSING, 'first')])

    def test_a_malformed_value_stays_under_its_key_as_its_bytes_and_is_reported(self):
        decoding = _decode('30040102ff00', Seq(F('a', BOOLEAN)))
        value = decoding.value
        assert isinstance(value, dict)
        self.assertIsInstance(value['a'], Invalid)
        self.assertEqual(plain(value), {'a': b'\xff\x00'})
        self.assertEqual(_problems(decoding), [(2, Problem.BOOLEAN_SIZE, '')])

    def test_contents_are_never_decoded_as_der_without_a_declaration(self):
        decoding = _decode('300704053003020101', Seq(F('d', OCTET_STRING)))
        self.assertEqual(plain(decoding.value), {'d': bytes.fromhex('3003020101')})
        self.assertEqual(plain(_decode('04053003020101', ANY).value), bytes.fromhex('3003020101'))

    def test_the_raw_form_keeps_every_level_of_nesting(self):
        self.assertEqual(plain(_decode('3003020101', ANY).value), [1])
        self.assertEqual(plain(_decode('300730053003020101', ANY).value), [[[1]]])

    def test_the_raw_form_shows_a_bit_string_with_unused_bits_as_its_bits(self):
        self.assertEqual(plain(_decode('03020780', ANY).value), '1')
        self.assertEqual(plain(_decode('03020080', ANY).value), b'\x80')

    def test_strict_decoding_raises_at_the_first_problem(self):
        schema = Seq(F('a', INTEGER), F('b', BOOLEAN))
        for hex_input in (
            '3009020101160141 0101ff'.replace(' ', ''),
            '3003020101',
            '30070201010102ff00',
            '30050201010101',
        ):
            with self.subTest(hex_input):
                with self.assertRaises(ASN1SchemaMismatch):
                    _decode(hex_input, schema, strict=True)

    def test_strict_decoding_of_input_that_fits(self):
        decoding = _decode('30060201010101ff', Seq(F('a', INTEGER), F('b', BOOLEAN)), strict=True)
        self.assertEqual(plain(decoding.value), {'a': 1, 'b': True})
        self.assertEqual(decoding.problems(), [])

    def test_an_element_whose_length_is_one_byte_too_long_is_ended_after_its_last_whole_part(self):
        decoding = _decode('300c300305003002050030020500', _LISTS['L'])
        self.assertEqual(plain(decoding.value), [{'a': None}, {'a': None}, {'a': None}])
        self.assertEqual(_problems(decoding), [(2, Problem.LENGTH_CONFLICT, '')])

    def test_an_element_whose_length_is_one_byte_too_short_is_read_whole(self):
        decoding = _decode('300e3003050005003002050030020500', _LISTS['L'])
        self.assertEqual(plain(decoding.value), [{'a': None, 'b': None}, {'a': None}, {'a': None}])
        self.assertEqual(_problems(decoding), [(2, Problem.LENGTH_CONFLICT, '')])

    def test_elements_with_intact_lengths_are_not_reported(self):
        decoding = _decode('300c300205003002050030020500', _LISTS['L'])
        self.assertEqual(plain(decoding.value), [{'a': None}, {'a': None}, {'a': None}])
        self.assertEqual(decoding.problems(), [])

    def test_the_work_of_reading_a_list_whose_every_element_is_too_long_grows_linearly(self):
        def work(count: int) -> int:
            body = bytes.fromhex('3003050030') * count
            data = bytes.fromhex('3083') + len(body).to_bytes(3, 'big') + body
            return lines_executed(lambda: decode(data, _LISTS['L']), reader, tree, values)
        self.assertWorkGrowsLinearly(work, 200)

    def test_the_work_of_reading_a_list_whose_every_element_is_too_short_grows_linearly(self):
        def work(count: int) -> int:
            body = bytes.fromhex('30010500') * count
            data = bytes.fromhex('3083') + len(body).to_bytes(3, 'big') + body
            return lines_executed(lambda: decode(data, _LISTS['L']), reader, tree, values)
        self.assertWorkGrowsLinearly(work, 200)

    def test_the_work_of_reading_a_list_whose_every_element_is_too_short_by_an_indefinite_part_grows_linearly(self):
        def work(count: int) -> int:
            body = bytes.fromhex('3003050030 800409000000') * count
            data = bytes.fromhex('3083') + len(body).to_bytes(3, 'big') + body
            return lines_executed(lambda: decode(data, _LISTS['L']), reader, tree, values)
        self.assertWorkGrowsLinearly(work, 50)

    def test_an_alternative_that_a_tag_of_its_own_tells_apart_shows_under_its_name(self):
        schema = Seq(F('c', Choice(F('a', INTEGER, implicit=0), F('b', INTEGER, implicit=1))))
        self.assertEqual(plain(_decode('3003 810105', schema).value), {'c': {'b': 5}})

    def test_an_alternative_that_its_universal_type_tells_apart_shows_as_its_value(self):
        schema = Seq(F('c', Choice(F('n', INTEGER), F('s', OCTET_STRING))))
        self.assertEqual(plain(_decode('3003 020105', schema).value), {'c': 5})

    def test_a_damaged_value_of_a_named_alternative_marks_its_record_damaged(self):
        schema = Seq(F('c', Choice(F('a', Seq(F('x', INTEGER)), implicit=0))))
        decoding = _decode('3007 a005 020101 0500', schema)
        self.assertEqual(plain(decoding.value), {'c': {'a': {'x': 1, '...': [None]}}})
        assert isinstance(decoding.value, reader.Record)
        self.assertTrue(decoding.value.damaged)

    def test_the_node_budget_counts_the_elements_of_an_input_and_of_its_declared_contents_together(self):
        view = memoryview(bytes.fromhex('300a 0408 3006 0500 0500 0500'))
        budget = Budget(5)
        node = parse(view, budget=budget)
        assert node is not None
        decoding = decode_element(view, node, _DECLARED_CONTENTS, budget=budget)
        self.assertEqual(plain(decoding.value), {'a': [None, None, bytes.fromhex('0500')]})
        self.assertEqual(_problems(decoding), [(10, Problem.BUDGET, '')])

    def test_a_primitive_element_where_an_implicitly_tagged_list_is_expected_is_its_bytes_with_a_problem(self):
        decoding = _decode('3005 8003 02012a', Seq(F('a', SetOf(INTEGER), implicit=0)))
        self.assertEqual(plain(decoding.value), {'a': bytes.fromhex('02012a')})
        self.assertEqual(_problems(decoding), [(2, Problem.PRIMITIVE_CONSTRUCTED, '')])

    def test_a_primitive_element_where_an_implicitly_tagged_record_is_expected_is_its_bytes_with_a_problem(self):
        decoding = _decode('3005 8003 02012a', Seq(F('a', Seq(F('x', INTEGER)), implicit=0)))
        self.assertEqual(plain(decoding.value), {'a': bytes.fromhex('02012a')})
        self.assertEqual(_problems(decoding), [(2, Problem.PRIMITIVE_CONSTRUCTED, '')])

    def test_strict_decoding_raises_at_a_primitive_element_where_an_implicitly_tagged_list_is_expected(self):
        with self.assertRaises(ASN1SchemaMismatch):
            _decode('3005 8003 02012a', Seq(F('a', SetOf(INTEGER), implicit=0)), strict=True)

    def test_elements_after_the_first_inside_an_explicit_tag_are_kept_under_three_dots(self):
        decoding = _decode('300b 020101 a006 020105 020107', Seq(F('a', INTEGER), F('b', INTEGER, explicit=0)))
        self.assertEqual(plain(decoding.value), {'a': 1, 'b': 5, '...': [7]})
        self.assertEqual(_problems(decoding), [(5, Problem.EXPLICIT_COUNT, '')])

    def test_strict_decoding_raises_at_an_explicit_tag_around_two_elements_of_declared_contents(self):
        with self.assertRaises(ASN1SchemaMismatch):
            _decode('300b 06012a a006 020105 020107', _DECLARED_VALUE, strict=True)

    def test_elements_excluded_from_a_list_inside_declared_values_are_kept_under_three_dots(self):
        decoding = _decode('300f 06012b 310a 3008 06012b 0c03414243', _DECLARED_VALUES)
        self.assertEqual(plain(decoding.value), {'type': '1.3', 'values': [['1.3']], '...': ['ABC']})
        self.assertEqual(_problems(decoding), [(12, Problem.ELEMENT_OF_ANOTHER_TYPE, '')])

    def test_a_field_with_a_default_whose_element_is_of_another_type_is_absent(self):
        decoding = _decode('3008 a003 0101ff 020105', Seq(F('v', INTEGER, explicit=0, default=0), F('n', INTEGER)))
        self.assertEqual(plain(decoding.value), {'n': 5, '...': [{'tag': 'context-0', 'value': [True]}]})
        self.assertEqual(_problems(decoding), [(2, Problem.ELEMENT_OF_ANOTHER_TYPE, '')])

    def test_an_element_of_a_declared_list_whose_length_is_one_byte_too_short_is_read_whole(self):
        decoding = _decode('3013 06012c 310e 3003050005003002050030020500', _DECLARED_VALUES)
        self.assertEqual(plain(decoding.value), {'type': '1.4', 'values': [{'a': None, 'b': None}, {'a': None}, {'a': None}]})
        self.assertEqual(_problems(decoding), [(7, Problem.LENGTH_CONFLICT, '')])

    def test_an_element_inside_an_explicit_tag_whose_length_is_one_byte_too_short_is_read_whole(self):
        decoding = _decode('3008 a006 300305000500', Seq(F('w', _LISTS['E'], explicit=0)))
        self.assertEqual(plain(decoding.value), {'w': {'a': None, 'b': None}})
        self.assertEqual(_problems(decoding), [(4, Problem.LENGTH_CONFLICT, '')])

    def test_declared_contents_whose_element_is_damaged_inside_are_decoded_as_far_as_their_bytes_go(self):
        decoding = _decode('300a 0408 3006 020101 020205', _DECLARED_CONTENTS)
        self.assertEqual(plain(decoding.value), {'a': [1, bytes.fromhex('05')]})
        self.assertEqual(_problems(decoding), [(9, Problem.CUT, '')])

    def test_the_problem_of_an_explicit_tag_around_declared_contents_is_reported(self):
        decoding = _decode('3008 06012a a004 020105', _DECLARED_VALUE)
        self.assertEqual(plain(decoding.value), {'type': '1.2', 'value': 5})
        self.assertEqual(_problems(decoding), [(5, Problem.CUT, '')])

    def test_an_element_that_is_no_octet_string_where_declared_contents_need_one_is_reported(self):
        decoding = _decode('3008 06012b a003 020105', _DECLARED_VALUE)
        self.assertEqual(plain(decoding.value), {'type': '1.3', 'value': 5})
        self.assertEqual(_problems(decoding), [(7, Problem.ELEMENT_OF_ANOTHER_TYPE, '')])

    def test_the_problem_of_a_declared_list_is_reported(self):
        decoding = _decode('3008 06012a 3104 020105', _DECLARED_VALUES)
        self.assertEqual(plain(decoding.value), {'type': '1.2', 'values': [5]})
        self.assertEqual(_problems(decoding), [(5, Problem.CUT, '')])

    def test_problems_inside_joined_contents_are_reported_at_their_offsets_in_the_input(self):
        decoding = _decode('300a 2408 04023002 04020600', _DECLARED_CONTENTS)
        self.assertEqual(plain(decoding.value), {'a': [b'']})
        self.assertEqual(_problems(decoding), [(10, Problem.BAD_OID, '')])

    def test_a_malformed_time_inside_a_ber_timestamp_token_is_reported_at_its_offset_in_the_input(self):
        data = bytearray(test_pkcs7.TestPKCS7.TIMESTAMP_TOKEN_BER)
        offset = data.index(bytes.fromhex('180f') + b'20261222114838Z')
        data[offset + 6] = ord('9')
        self.assertEqual(_problems(decode(bytes(data), ContentInfo)), [(offset, Problem.MALFORMED_TIME, '')])

    def test_each_problem_of_an_element_kept_under_three_dots_is_reported_once(self):
        rows = [
            (
                '3007 3005 020101 8089',
                Seq(F('a', SeqOf(INTEGER))),
                [(7, Problem.ELEMENT_OF_ANOTHER_TYPE, ''), (7, Problem.LENGTH_TOO_LONG, '')],
            ),
            (
                '3007 a006 0403414243',
                Seq(F('a', INTEGER, explicit=0)),
                [(0, Problem.FIELD_MISSING, 'a'), (2, Problem.CUT, ''), (2, Problem.ELEMENT_OF_ANOTHER_TYPE, '')],
            ),
            (
                '3007 020101 0102ff00',
                Seq(F('a', INTEGER)),
                [(5, Problem.BOOLEAN_SIZE, ''), (5, Problem.UNEXPECTED_ELEMENT, '')],
            ),
        ]
        for hex_input, schema, problems in rows:
            with self.subTest(hex_input):
                self.assertEqual(sorted(_problems(_decode(hex_input, schema)), key=str), sorted(problems, key=str))

    def test_contents_read_as_declared_bits_and_as_declared_octets_are_read_by_each_type(self):
        bits = Seq(F('a', BIT_STRING, implicit=0))
        declare(bits, 'a', ANY)
        octets = Seq(F('a', OCTET_STRING, implicit=0))
        declare(octets, 'a', ANY)
        view = memoryview(bytes.fromhex('3008 8006 00 3003020105'))
        node = parse(view)
        assert node is not None
        self.assertEqual(plain(decode_element(view, node, bits).value), {'a': [5]})
        decoding = decode_element(view, node, octets)
        self.assertEqual(plain(decoding.value), {'a': bytes.fromhex('003003020105')})
        self.assertEqual(_problems(decoding), [(2, Problem.NOT_ONE_ELEMENT, '')])

    def test_the_bytes_of_a_signature_value_decoded_as_ecdsa_are_the_bytes_a_timestamp_token_stamped(self):
        signer, = (
            signer for signer in _record(THREE_SIGNERS, SignedContentInfo)['content']['signerInfos']
            if signer['signatureAlgorithm']['algorithm'] == '1.2.840.10045.4.3.2'
        )
        token = _record(ECDSA_SIGNER_TOKEN, ContentInfo)['content']
        imprint = token['encapContentInfo']['eContent']['messageImprint']['hashedMessage']
        self.assertIsInstance(signer['signature'], reader.Record)
        self.assertEqual(hashlib.sha256(_octets(signer, 'signature')).digest(), imprint)

    def test_the_bytes_of_the_contents_inside_a_ber_timestamp_token_are_the_bytes_its_signer_digested(self):
        token = _record(test_pkcs7.TestPKCS7.TIMESTAMP_TOKEN_BER, ContentInfo)['content']
        self.assertIsInstance(token['encapContentInfo']['eContent'], reader.Record)
        self.assertEqual(
            hashlib.sha256(_octets(token['encapContentInfo'], 'eContent')).digest(),
            _message_digest(token['signerInfos'][0]),
        )

    def test_the_bytes_of_the_contents_of_an_authenticode_signature_are_the_bytes_its_signer_digested(self):
        signed = _record(test_pkcs7.TestPKCS7.SIGNATURE1, SignedContentInfo)['content']
        self.assertIsInstance(signed['encapContentInfo']['eContent'], reader.Record)
        self.assertEqual(
            hashlib.sha1(_octets(signed['encapContentInfo'], 'eContent')).digest(),
            _message_digest(signed['signerInfos'][0]),
        )

    def test_the_bytes_of_a_damaged_element_are_invalid(self):
        octets = _record(bytes.fromhex('3004 0403 4142'), Seq(F('a', OCTET_STRING))).octets('a')
        assert isinstance(octets, Invalid)
        self.assertEqual((bytes(octets.data), octets.problem), (b'AB', Problem.CUT))

    def test_a_field_without_an_element_has_no_bytes(self):
        record = _record(bytes.fromhex('3000'), Seq(F('a', OCTET_STRING, optional=True)))
        with self.assertRaises(KeyError):
            record.octets('a')
