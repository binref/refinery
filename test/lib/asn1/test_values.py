from __future__ import annotations

import copy
import pickle

from typing import TypeVar

from refinery.lib.asn1 import values
from refinery.lib.asn1.schema import GEN_TIME, UTC_TIME
from refinery.lib.asn1.tree import Problem, parse
from refinery.lib.asn1.values import BitString, Invalid, ObjectId, Time, problem_of, value

from ... import TestBase, backlog, lines_executed

_T = TypeVar('_T')


def _value(hex_input: str):
    view = memoryview(bytes.fromhex(hex_input))
    node = parse(view)
    assert node is not None
    return value(view, node)


def _typed(hex_input: str, kind: type[_T]) -> _T:
    result = _value(hex_input)
    assert isinstance(result, kind), F'{result!r} is not {kind.__name__}'
    return result


class TestValues(TestBase):

    def assertInvalid(self, result, data: str, problem: Problem):
        self.assertIsInstance(result, Invalid)
        assert isinstance(result, Invalid)
        self.assertEqual(bytes(result.data), bytes.fromhex(data))
        self.assertIs(result.problem, problem)
        self.assertIs(problem_of(result), problem)

    def test_a_boolean_is_one_byte_that_is_true_when_not_zero(self):
        self.assertIs(_value('010100'), False)
        self.assertIs(_value('0101ff'), True)
        self.assertIs(_value('010101'), True)

    def test_a_boolean_of_other_than_one_byte_is_its_bytes_with_a_problem(self):
        self.assertInvalid(_value('0102ff00'), 'ff00', Problem.BOOLEAN_SIZE)
        self.assertInvalid(_value('0100'), '', Problem.BOOLEAN_SIZE)

    def test_integers_are_twos_complement(self):
        self.assertEqual(_value('02012a'), 42)
        self.assertEqual(_value('0201ff'), -1)
        self.assertEqual(_value('02020100'), 256)
        self.assertEqual(_value('020200ff'), 255)
        self.assertEqual(_value('0a0102'), 2)

    def test_an_empty_integer_is_a_problem(self):
        self.assertInvalid(_value('0200'), '', Problem.EMPTY_INTEGER)
        self.assertInvalid(_value('0a00'), '', Problem.EMPTY_INTEGER)

    def test_null_is_empty(self):
        self.assertIsNone(_value('0500'))
        self.assertInvalid(_value('050100'), '00', Problem.NULL_CONTENTS)

    def test_an_object_identifier_is_identified_by_its_dotted_form_and_shown_by_its_name(self):
        oid = _typed('06092a864886f70d01010b', ObjectId)
        self.assertEqual(oid, '1.2.840.113549.1.1.11')
        self.assertEqual(oid.name, 'sha256WithRSAEncryption')

    def test_an_object_identifier_with_a_large_second_arc(self):
        oid = _typed('0603883703', ObjectId)
        self.assertEqual(oid, '2.999.3')
        self.assertEqual(oid.name, '2.999.3')

    def test_names_of_object_identifiers_follow_the_standards_that_define_them(self):
        self.assertEqual(ObjectId('1.2.840.113549.1.1.8').name, 'mgf1')
        self.assertEqual(ObjectId('1.2.840.113549.1.9.16.1.4').name, 'tstInfo')
        self.assertEqual(ObjectId('1.2.840.113549.1.9.16.2.14').name, 'timeStampToken')

    def test_malformed_object_identifiers_are_their_bytes_with_a_problem(self):
        rows = {
            'empty'               : '',
            'last arc unfinished' : '2a86',
            'arc led by 80'       : '2a8001',
            'arc of 21 bytes'     : '2a' + '81' * 20 + '01',
        }
        for name, contents in rows.items():
            with self.subTest(name):
                encoded = F'06{len(contents) // 2:02x}{contents}'
                self.assertInvalid(_value(encoded), contents, Problem.BAD_OID)

    def test_an_arc_of_twenty_bytes_is_read(self):
        oid = _value('06152a' + '81' * 19 + '01')
        self.assertEqual(oid, F'1.2.{sum(1 << (7 * k) for k in range(20))}')

    def test_an_arc_of_four_kilobytes_is_a_problem(self):
        contents = '2a' + '81' * 4095 + '01'
        self.assertInvalid(_value(F'06821001{contents}'), contents, Problem.BAD_OID)

    def test_the_work_of_reading_an_arc_does_not_grow_beyond_the_arc_bound(self):
        def work(count: int) -> int:
            view = memoryview(bytes.fromhex('0682') + (count + 2).to_bytes(2, 'big') + bytes.fromhex('2a' + '81' * count + '01'))
            node = parse(view)
            assert node is not None
            return lines_executed(lambda: value(view, node), values)
        self.assertWorkDoesNotGrow(work, 100)

    def test_a_relative_object_identifier(self):
        self.assertEqual(_value('0d03550403'), '85.4.3')

    def test_a_binary_real_is_its_value_whatever_the_length_of_its_mantissa(self):
        rows = [
            ('09818d 81fc18 01' + '00' * 136 + '01', (2 ** 1096 + 1) / 2 ** 1000),
            ('09819a 81fb82 01' + '00' * 149 + '01', (2 ** 1200 + 1) / 2 ** 1150),
        ]
        for encoded, expected in rows:
            with self.subTest(expected):
                self.assertEqual(_value(encoded), expected)

    @backlog
    def test_a_real_that_the_standard_does_not_spell_is_invalid(self):
        for encoded in ('090603315f303030', '090403696e66', '090144', '09028305'):
            with self.subTest(encoded):
                self.assertIsInstance(_value(encoded), Invalid)

    def test_a_bit_string_keeps_its_unused_bits(self):
        result = _typed('0307040a3b5f291cd0', BitString)
        self.assertEqual(bytes(result.data), bytes.fromhex('0a3b5f291cd0'))
        self.assertEqual(result.unused, 4)
        self.assertEqual(result.bits, F'{0x0A3B5F291CD:044b}')

    def test_a_bit_string_shows_each_of_its_bits(self):
        self.assertEqual(_typed('03020780', BitString).bits, '1')
        self.assertEqual(_typed('03020080', BitString).bits, '10000000')

    def test_a_constructed_bit_string_joins_its_pieces(self):
        result = _typed('23800303000a3b0305045f291cd00000', BitString)
        self.assertEqual(bytes(result.data), bytes.fromhex('0a3b5f291cd0'))
        self.assertEqual(result.unused, 4)

    def test_malformed_bit_strings_are_their_bytes_with_a_problem(self):
        rows = {
            'no initial byte'                  : '0300',
            'more than seven unused bits'      : '03020800',
            'unused bits without any data'     : '030103',
        }
        for name, encoded in rows.items():
            with self.subTest(name):
                self.assertInvalid(_value(encoded), encoded[4:], Problem.BAD_BIT_STRING)

    def test_an_octet_string_is_its_bytes(self):
        self.assertEqual(bytes(_typed('040568656c6c6f', memoryview)), b'hello')

    def test_a_constructed_octet_string_joins_its_pieces(self):
        self.assertEqual(bytes(_typed('2480040241420401430000', memoryview)), b'ABC')
        self.assertEqual(bytes(_typed('2480248004014100000401420000', memoryview)), b'AB')

    def test_a_constructed_string_with_a_piece_of_another_type_is_a_problem(self):
        result = _value('24800201410000')
        self.assertIsInstance(result, Invalid)
        self.assertIs(problem_of(result), Problem.BAD_PIECE)

    def test_strings_decode_by_their_type(self):
        rows = {
            '0c0474657374'     : 'test',
            '13024142'         : 'AB',
            '16026869'         : 'hi',
            '1401e9'           : '\xe9',
            '1e0400410042'     : 'AB',
            '1c0400000041'     : 'A',
        }
        for encoded, text in rows.items():
            with self.subTest(encoded):
                self.assertEqual(_value(encoded), text)

    def test_a_string_its_encoding_cannot_decode_is_its_bytes_with_a_problem(self):
        self.assertInvalid(_value('1301e9'), 'e9', Problem.UNDECODABLE)
        self.assertInvalid(_value('1e03004100'), '004100', Problem.UNDECODABLE)
        self.assertInvalid(_value('0c01ff'), 'ff', Problem.UNDECODABLE)

    def test_a_primitive_cut_at_the_end_of_its_parent_is_its_bytes_with_a_problem(self):
        view = memoryview(bytes.fromhex('300402050102'))
        root = parse(view)
        assert root is not None and root.children
        self.assertInvalid(value(view, root.children[0]), '0102', Problem.CUT)

    def test_a_time_keeps_its_tag(self):
        utc = _typed('170d3231303130313132303030305a', Time)
        gen = _typed('180f32303231303130313132303030305a', Time)
        self.assertEqual((utc, utc.tag), ('210101120000Z', UTC_TIME))
        self.assertEqual((gen, gen.tag), ('20210101120000Z', GEN_TIME))
        self.assertEqual(utc.moment, gen.moment)

    def test_a_copy_of_a_time_has_its_text_tag_and_moment(self):
        time = _typed('170d3231303132383136353733365a', Time)
        copies = [copy.copy(time), copy.deepcopy(time)]
        copies.extend(pickle.loads(pickle.dumps(time, protocol)) for protocol in range(pickle.HIGHEST_PROTOCOL + 1))
        for duplicate in copies:
            self.assertEqual((duplicate, duplicate.tag, duplicate.moment), (time, UTC_TIME, time.moment))

    def test_utc_times_as_the_standard_writes_them(self):
        self.assertEqual(Time('8201021200Z', UTC_TIME).isoformat(), '1982-01-02 12:00:00+00:00')
        self.assertEqual(Time('8201020700-0500', UTC_TIME).isoformat(), '1982-01-02 07:00:00-05:00')
        self.assertEqual(Time('210101120000Z', UTC_TIME).isoformat(), '2021-01-01 12:00:00+00:00')
        self.assertEqual(Time('2301011200Z', UTC_TIME).isoformat(), '2023-01-01 12:00:00+00:00')

    def test_utc_time_years_from_fifty_are_of_the_twentieth_century(self):
        self.assertEqual(Time('500101000000Z', UTC_TIME).isoformat(), '1950-01-01 00:00:00+00:00')
        self.assertEqual(Time('491231235959Z', UTC_TIME).isoformat(), '2049-12-31 23:59:59+00:00')

    def test_a_utc_time_without_a_zone_is_malformed(self):
        time = Time('8201021200', UTC_TIME)
        self.assertIsNone(time.moment)
        self.assertEqual(time.isoformat(), '8201021200')
        self.assertIs(problem_of(time), Problem.MALFORMED_TIME)

    def test_generalized_times_as_the_standard_writes_them(self):
        self.assertEqual(Time('19851106210627.3', GEN_TIME).isoformat(), '1985-11-06 21:06:27.300000')
        self.assertEqual(Time('19851106210627.3Z', GEN_TIME).isoformat(), '1985-11-06 21:06:27.300000+00:00')
        self.assertEqual(Time('19851106210627.3-0500', GEN_TIME).isoformat(), '1985-11-06 21:06:27.300000-05:00')
        self.assertEqual(Time('20210101120000Z', GEN_TIME).isoformat(), '2021-01-01 12:00:00+00:00')
        self.assertEqual(Time('20230101120000.123Z', GEN_TIME).isoformat(), '2023-01-01 12:00:00.123000+00:00')
        self.assertEqual(Time('20230101120000+0500', GEN_TIME).isoformat(), '2023-01-01 12:00:00+05:00')

    def test_a_generalized_time_without_seconds_or_minutes(self):
        self.assertEqual(Time('202301011230Z', GEN_TIME).isoformat(), '2023-01-01 12:30:00+00:00')
        self.assertEqual(Time('2023010112Z', GEN_TIME).isoformat(), '2023-01-01 12:00:00+00:00')
        self.assertEqual(Time('2023010112+05', GEN_TIME).isoformat(), '2023-01-01 12:00:00+05:00')

    def test_a_fraction_of_a_generalized_time_applies_to_its_last_component(self):
        self.assertEqual(Time('2023010112.5Z', GEN_TIME).isoformat(), '2023-01-01 12:30:00+00:00')
        self.assertEqual(Time('202301011230.25Z', GEN_TIME).isoformat(), '2023-01-01 12:30:15+00:00')
        self.assertEqual(Time('20230101123015,5Z', GEN_TIME).isoformat(), '2023-01-01 12:30:15.500000+00:00')

    def test_times_that_name_no_moment_keep_their_text(self):
        for text in (
            'not-a-valid-time',
            '20230101120000+9900',
            '20230101120000-2400',
            '20230101120000+0560',
            '20231301120000Z',
        ):
            with self.subTest(text):
                time = Time(text, GEN_TIME)
                self.assertEqual(time.isoformat(), text)
                self.assertIs(problem_of(time), Problem.MALFORMED_TIME)
