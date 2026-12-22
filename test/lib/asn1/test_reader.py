from __future__ import annotations

from refinery.lib.asn1 import reader, tree, values
from refinery.lib.asn1.compiler import compile_asn1
from refinery.lib.asn1.reader import decode, plain
from refinery.lib.asn1.schema import ANY, BOOLEAN, INTEGER, OCTET_STRING, ASN1SchemaMismatch, F, Seq
from refinery.lib.asn1.tree import Problem
from refinery.lib.asn1.values import Invalid

from ... import TestBase, lines_executed

_LISTS = compile_asn1("""
    Test DEFINITIONS ::= BEGIN
        E ::= SEQUENCE { a NULL, b NULL OPTIONAL }
        L ::= SEQUENCE OF E
        R ::= SEQUENCE { first SEQUENCE { x INTEGER }, second SEQUENCE { y BOOLEAN } }
    END
""")


def _decode(hex_input: str, schema, strict: bool = False):
    return decode(bytes.fromhex(hex_input), schema, strict=strict)


def _problems(decoding) -> list[tuple[int, Problem, str]]:
    return [(issue.offset, issue.problem, issue.detail) for issue in decoding.problems()]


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
