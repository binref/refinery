from __future__ import annotations

import os
import pathlib
import signal
import subprocess
import sys
import time
import unittest

from collections import OrderedDict
from datetime import date, datetime, timezone
from enum import Enum, IntEnum
from inspect import cleandoc
from math import cos, exp, inf, nan
from typing import Any
from uuid import UUID, uuid4

import pytest

import refinery

from refinery.lib import json
from refinery.lib.frame import Chunk
from refinery.lib.id import Fmt, get_text_format

from .. import TestBase

HALF_PAIR = chr(0xD800)
HALF_PAIR_ESCAPE = chr(0x5C) + 'ud800'
PROJECT_ROOT = pathlib.Path(refinery.__file__).parents[1]


class E(int, Enum):
    VALUE = 1


class Color(Enum):
    RED = 7


class Level(IntEnum):
    HIGH = 3


class Word(str, Enum):
    TEXT = 'text'


class Text(str):
    pass


class Number(float):
    pass


class Pair:
    def __init__(self, a, b):
        self.a = a
        self.b = b


def pair_as_dictionary(o):
    if isinstance(o, Pair):
        return {'a': o.a, 'b': o.b}
    return json.bytes_as_string(o)


class JSONTestBase(TestBase):

    @staticmethod
    def writers():
        return {
            'default'  : json.dumps,
            'built-in' : json.builtin_dumps,
        }

    @staticmethod
    def readers():
        return {
            'default'  : json.loads,
            'built-in' : json.builtin_loads,
        }

    def assertWritten(self, value, expected: str, tojson=None, pretty=False):
        for library, write in self.writers().items():
            with self.subTest(library=library):
                self.assertEqual(write(value, pretty=pretty, tojson=tojson).decode('utf8'), expected)

    def assertRead(self, data, expected):
        for library, read in self.readers().items():
            with self.subTest(library=library):
                self.assertEqual(read(data), expected)

    def output_of_python(self, program: str) -> list[str]:
        result = subprocess.run(
            [sys.executable, '-c', program],
            capture_output=True,
            text=True,
            cwd=PROJECT_ROOT,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.splitlines()


class TestJSONLibrary(JSONTestBase):

    def test_fast_json_library_is_available(self):
        self.assertIsNot(json.dumps, json.builtin_dumps)
        self.assertIsNot(json.loads, json.builtin_loads)

    def test_built_in_library_is_used_when_jiter_is_missing_or_cannot_write(self):
        for name, module in {
            'missing'      : 'None',
            'cannot write' : 'types.SimpleNamespace(from_json=None)',
        }.items():
            with self.subTest(jiter=name):
                self.assertEqual(self.output_of_python(cleandoc(F"""
                    import sys
                    import types
                    sys.modules['jiter'] = {module}
                    from refinery.lib import json
                    print(json.dumps is json.builtin_dumps)
                    print(json.loads is json.builtin_loads)
                    print(json.dumps(json.loads(b'[1, 2.5, null]'), pretty=False))
                """)), ['True', 'True', "b'[1,2.5,null]'"])

    def test_built_in_library_is_used_when_jiter_panics(self):
        self.assertEqual(self.output_of_python(cleandoc("""
            import sys
            import types

            panic = type('PanicException', (BaseException,), {'__module__': 'pyo3_runtime'})

            def fail(*args, **kwargs):
                raise panic

            sys.modules['jiter'] = types.SimpleNamespace(from_json=fail, to_json=fail)
            from refinery.lib import json
            print(json.dumps is json.builtin_dumps)
            print(json.dumps(json.loads(b'[1, 2.5, null]'), pretty=False))
        """)), ['False', "b'[1,2.5,null]'"])


class TestJSONReading(JSONTestBase):

    def test_every_kind_of_buffer_and_text_is_read(self):
        text = '{"key": [1, -2.5, true, false, null, "\xE4\xF6"]}'
        data = text.encode('utf8')
        for kind in (bytes, bytearray, memoryview, Chunk):
            with self.subTest(kind=kind.__name__):
                self.assertRead(kind(data), {'key': [1, -2.5, True, False, None, '\xE4\xF6']})
        self.assertRead(text, {'key': [1, -2.5, True, False, None, '\xE4\xF6']})

    def test_a_list_of_integers_is_refused(self):
        brackets: Any = [0x5B, 0x5D]
        for library, read in self.readers().items():
            with self.subTest(library=library), self.assertRaises(TypeError):
                read(brackets)

    def test_byte_order_mark_and_wide_encodings_are_read(self):
        for codec in (
            'utf-8-sig',
            'utf-16',
            'utf-16-le',
            'utf-16-be',
            'utf-32',
        ):
            with self.subTest(codec=codec):
                self.assertRead('{"k": "\xE4"}'.encode(codec), {'k': '\xE4'})

    def test_half_a_surrogate_pair_is_read(self):
        self.assertRead(F'["{HALF_PAIR_ESCAPE}"]'.encode('utf8'), [HALF_PAIR])

    def test_numbers_beyond_64_bits_and_special_numbers_are_read(self):
        self.assertRead(B'[18446744073709551616, -340282366920938463463374607431768211456]', [2 ** 64, -2 ** 128])
        self.assertRead(B'[Infinity, -Infinity, 1e999]', [inf, -inf, inf])
        for library, read in self.readers().items():
            with self.subTest(library=library):
                self.assertEqual(repr(read(B'NaN')), 'nan')

    def test_the_last_of_two_equal_keys_is_read(self):
        self.assertRead(B'{"a": 1, "b": 2, "a": 3}', {'a': 3, 'b': 2})

    def test_damaged_documents_raise_a_decoding_error(self):
        for data in (
            B'',
            B'[1,',
            B'[1,]',
            B'{"a":1,}',
            B"{'a':1}",
            B'{1:2}',
            B'[01]',
            B'nul',
            B'[1] x',
            B'"\x01"',
            B'"\\x"',
        ):
            for library, read in self.readers().items():
                with self.subTest(data=data, library=library), self.assertRaises(json.pyjson.JSONDecodeError):
                    read(data)

    def test_invalid_utf8_raises_a_unicode_error(self):
        for library, read in self.readers().items():
            with self.subTest(library=library), self.assertRaises(UnicodeDecodeError):
                read(B'["\xFF"]')


@pytest.mark.cythonized
class TestJSONWriting(JSONTestBase):

    def test_default_vs_builtin_01(self):
        now = datetime.now()
        utc = datetime.now(timezone.utc)
        uid = uuid4()
        foo = self.generate_random_buffer(10)

        def test_data():
            return {
                b'key1': [
                    {
                        'a': now,
                        'b': uid,
                        'c': cos(12),
                        'e': exp(1),
                    },
                    {
                        'a': utc,
                        'b': uid,
                        'c': 1.3,
                        'e': None,
                    }
                ],
                'key2': {
                    'foo': foo,
                    'bar': bytearray(B'Hello World!'),
                    'baz': memoryview(B'The binary refinery refines the finest binaries.'),
                    'wut': True,
                },
                True: now.date(),
                False: now.time(),
                uid: E.VALUE
            }

        for converter in (
            json.bytes_as_array,
            json.bytes_as_string,
        ):
            for pretty in (True, False):
                self.assertEqual(
                    json.dumps(test_data(), pretty=pretty, tojson=converter),
                    json.builtin_dumps(test_data(), pretty=pretty, tojson=converter),
                )

    def test_default_vs_builtin_02(self):
        now = datetime.now()
        utc = datetime.now(timezone.utc)
        uid = uuid4()

        def test_data():
            return {
                uid: 569493374326423423723463737777473821332347344463,
                b'key1': [
                    {
                        'a': now,
                        'b': uid,
                        'c': cos(12),
                        'e': exp(1),
                    },
                    {
                        'a': utc,
                        'b': uid,
                        'c': 1.3,
                        'e': None,
                    }
                ],
            }

        for pretty in (True, False):
            dumped = json.dumps(test_data(), pretty=pretty)
            self.assertEqual(dumped, json.builtin_dumps(
                test_data(), pretty=pretty, tojson=json.standard_conversions))
            self.assertEqual(get_text_format(dumped), Fmt.JSON)

    def test_pretty_output_is_indented_by_two_spaces(self):
        self.assertWritten({'a': [1, {'b': None}], 'c': [], 'd': {}, 'e': ()}, cleandoc("""
            {
              "a": [
                1,
                {
                  "b": null
                }
              ],
              "c": [],
              "d": {},
              "e": []
            }
        """), pretty=True)

    def test_text_is_written_as_utf8_and_control_characters_are_escaped(self):
        self.assertWritten(['\xE4', '"', '/', '\n', '\x00', '\x7F'], '["\xE4","\\"","/","\\n","\\u0000","\x7F"]')

    def test_text_with_half_a_surrogate_pair_is_written_as_an_escape(self):
        self.assertWritten([HALF_PAIR], F'["{HALF_PAIR_ESCAPE}"]')
        self.assertWritten({HALF_PAIR: '\\'}, F'{{"{HALF_PAIR_ESCAPE}":"\\\\"}}')

    @unittest.skipIf(json.dumps is json.builtin_dumps, 'the fast JSON library is not available')
    def test_decimals_are_spelled_the_shortest_way_by_the_fast_library(self):
        self.assertEqual(
            json.dumps([1e-10, 1.5e-9, 1e-8, 1e-7, 1e-6, 1e-5, 1.5e-5, 1e-4, 1e-3], pretty=False),
            B'[1e-10,1.5e-9,1e-8,1e-7,1e-6,0.00001,0.000015,0.0001,0.001]',
        )

    def test_decimals_are_spelled_the_python_way_by_the_built_in_library(self):
        self.assertEqual(
            json.builtin_dumps([1e-10, 1.5e-9, 1e-8, 1e-7, 1e-6, 1e-5, 1.5e-5, 1e-4, 1e-3], pretty=False),
            B'[1e-10,1.5e-09,1e-08,1e-07,1e-06,1e-05,1.5e-05,0.0001,0.001]',
        )

    def test_larger_decimals_are_spelled_the_same_by_both_libraries(self):
        self.assertWritten(
            [0.1, -0.0, 1.0, 1e15, 1e16, 1e22, -1.5e300],
            '[0.1,-0.0,1.0,1000000000000000.0,1e+16,1e+22,-1.5e+300]',
        )

    def test_special_numbers_keep_their_names(self):
        self.assertWritten([nan, inf, -inf], '[NaN,Infinity,-Infinity]')

    def test_integers_beyond_64_bits_become_hexadecimal_text(self):
        self.assertWritten(
            [2 ** 64 - 1, 2 ** 64, 1 - 2 ** 64, -2 ** 64],
            '[18446744073709551615,"0x10000000000000000",-18446744073709551615,"-0x10000000000000000"]',
        )

    def test_integers_beyond_64_bits_become_text_on_every_level(self):
        self.assertWritten(
            [(2 ** 70,), {2 ** 70}, {3: {4: 2 ** 70}}, Pair(2 ** 70, [2 ** 70])],
            '[["0x400000000000000000"],["0x400000000000000000"],{"3":{"4":"0x400000000000000000"}},'
            '{"a":"0x400000000000000000","b":["0x400000000000000000"]}]',
            tojson=pair_as_dictionary,
        )

    def test_keys_that_are_not_text_keep_their_position(self):
        self.assertWritten({3: 'a', 'b': 'c', None: 'd'}, '{"3":"a","b":"c","None":"d"}')

    def test_keys_that_are_spelled_the_same_are_both_written(self):
        self.assertWritten({1: 'x', '1': 'y'}, '{"1":"x","1":"y"}')
        self.assertWritten({'1': 'y', 1: 'x'}, '{"1":"y","1":"x"}')

    def test_keys_that_are_not_text_are_spelled_the_same_on_every_level(self):
        self.assertWritten({None: 0, True: 1, b'k': 2}, '{"None":0,"True":1,"b\'k\'":2}')
        self.assertWritten({3: {None: 0, True: 1, b'k': 2}}, '{"3":{"None":0,"True":1,"b\'k\'":2}}')
        self.assertWritten([({None: 0, True: 1, b'k': 2},)], '[[{"None":0,"True":1,"b\'k\'":2}]]')
        self.assertWritten(
            Pair({None: 0}, [{b'k': 2}]), '{"a":{"None":0},"b":[{"b\'k\'":2}]}', tojson=pair_as_dictionary)

    def test_dates_and_enumerations_as_keys(self):
        self.assertWritten({
            datetime(2026, 1, 2, 3, 4, 5): 1,
            date(2026, 1, 2): 2,
            Color.RED: 3,
            Level.HIGH: 4,
            Word.TEXT: 5,
        }, '{"2026-01-02 03:04:05":1,"2026-01-02":2,"RED":3,"HIGH":4,"text":5}')

    def test_standard_conversions(self):
        moment = datetime(2026, 1, 2, 3, 4, 5, 678901)
        self.assertWritten([
            moment,
            moment.replace(tzinfo=timezone.utc),
            moment.date(),
            moment.time(),
            UUID('00112233-4455-6677-8899-aabbccddeeff'),
            Color.RED,
            (1, 2),
            {3},
            frozenset((4,)),
        ], (
            '["2026-01-02 03:04:05","2026-01-02 03:04:05+00:00","2026-01-02","03:04:05",'
            '"00112233-4455-6677-8899-aabbccddeeff","RED",[1,2],[3],[4]]'
        ))

    def test_byte_strings_as_arrays(self):
        self.assertWritten(
            {'a': B'\0\xFF', 'b': [B'', bytearray(B'\x80')], 'c': (memoryview(B'\x01'),)},
            '{"a":[0,255],"b":[[],[128]],"c":[[1]]}',
            tojson=json.bytes_as_array,
        )

    def test_byte_strings_as_text(self):
        self.assertWritten(
            {'a': B'"\xFF', 'b': [B'', bytearray(B'\x80')], 'c': (memoryview(B'\x01'),)},
            '{"a":"\\"\xFF","b":["","\x80"],"c":["\\u0001"]}',
            tojson=json.bytes_as_string,
        )

    def test_a_single_value_is_written(self):
        self.assertWritten(B'abc', '"abc"', tojson=json.bytes_as_string)
        self.assertWritten(2 ** 70, '"0x400000000000000000"')
        self.assertWritten(None, 'null')

    def test_values_without_a_conversion_are_refused(self):
        for value in (object(), B'x', [B'x'], {'a': (1, B'x')}, {'a': {'b': object()}}):
            for library, write in self.writers().items():
                with self.subTest(value=repr(value), library=library), self.assertRaises(TypeError):
                    write(value)

    def test_subclasses_of_basic_types_are_written_like_the_basic_type(self):
        moved = OrderedDict(a=1, b=2, c=3)
        moved.move_to_end('a')
        self.assertWritten(
            [E.VALUE, Level.HIGH, Word.TEXT, Text('t'), Number(1.5), {Text('k'): Text('v')}, moved],
            '[1,3,"text","t",1.5,{"k":"v"},{"b":2,"c":3,"a":1}]',
        )

    def test_a_container_that_occurs_twice_is_written_twice(self):
        shared = [2 ** 70]
        self.assertWritten(
            [shared, shared, (shared, {'a': shared})],
            '[["0x400000000000000000"],["0x400000000000000000"],'
            '[["0x400000000000000000"],{"a":["0x400000000000000000"]}]]',
        )

    def test_writing_leaves_the_data_of_the_caller_unchanged(self):
        def test_data():
            return {
                3: [2 ** 70, {None: B'x', 'k': (B'y', {1})}],
                'a': {True: [B'z'], 'b': [2 ** 70] * 20},
            }
        for library, write in self.writers().items():
            with self.subTest(library=library):
                value = test_data()
                write(value, tojson=json.bytes_as_string)
                self.assertEqual(repr(value), repr(test_data()))


@pytest.mark.cythonized
class TestJSONLimits(JSONTestBase):

    _PREAMBLE = cleandoc("""
        from refinery.lib import json

        writers = (json.dumps, json.builtin_dumps)
        readers = (json.loads, json.builtin_loads)

        def nested(levels, wrap):
            value = 1
            for _ in range(levels):
                value = wrap(value)
            return value

        def outcome(function, *args, **kwargs):
            try:
                function(*args, **kwargs)
            except Exception as error:
                return type(error).__name__
            else:
                return 'accepted'
    """)

    def output_of_limit_test(self, program: str) -> list[str]:
        return self.output_of_python(F'{self._PREAMBLE}\n{cleandoc(program)}')

    def test_900_levels_are_written_and_read(self):
        self.assertEqual(self.output_of_limit_test("""
            brackets = b'[' * 900 + b'1' + b']' * 900
            braces = b'{"a":' * 900 + b'1' + b'}' * 900
            for write in writers:
                print(write(nested(900, lambda v: [v]), pretty=False) == brackets)
                print(write(nested(900, lambda v: (v,)), pretty=False) == brackets)
                print(write(nested(900, lambda v: {'a': v}), pretty=False) == braces)
                for read in readers:
                    for text in (brackets, braces):
                        print(write(read(text), pretty=False) == text)
                        print(write(read(write(read(text), pretty=True)), pretty=False) == text)
        """), ['True'] * 22)

    def test_100000_levels_are_refused_with_a_recursion_error(self):
        self.assertEqual(self.output_of_limit_test("""
            for write in writers:
                print(outcome(write, nested(100000, lambda v: [v])))
                print(outcome(write, nested(100000, lambda v: (v,))))
                print(outcome(write, nested(100000, lambda v: {'a': v})))
                print(outcome(write, object(), tojson=lambda o: object()))
                print(outcome(write, object(), tojson=lambda o: [object()]))
            for read in readers:
                print(outcome(read, b'[' * 100000 + b']' * 100000))
                print(outcome(read, b'{"a":' * 100000 + b'1' + b'}' * 100000))
        """), ['RecursionError'] * 14)

    def test_data_that_contains_itself_is_refused_with_a_value_error(self):
        self.assertEqual(self.output_of_limit_test("""
            a = [1]
            a.append(a)
            b = {}
            b['b'] = b
            c = []
            c.append(({'c': c},))
            d = [2 ** 70, *range(100)]
            d.append(d)
            for write in writers:
                for value in (a, b, c, d):
                    print(outcome(write, value))
                print(outcome(write, object(), tojson=lambda o: o))
                print(outcome(write, object(), tojson=lambda o: {'o': [o]}))
        """), ['ValueError'] * 12)

    def test_an_interrupt_stops_a_write_that_would_not_end(self):
        program = cleandoc("""
            import signal
            from refinery.lib import json

            value = [1]
            for _ in range(100):
                value = [value, {'a': value}]
            signal.signal(getattr(signal, 'SIGBREAK', signal.SIGINT), signal.default_int_handler)
            try:
                print('ready', flush=True)
                json.dumps(value)
            except KeyboardInterrupt:
                print('interrupted', flush=True)
        """)
        if os.name == 'nt':
            flags = subprocess.CREATE_NEW_PROCESS_GROUP
            interrupt = signal.CTRL_BREAK_EVENT
        else:
            flags = 0
            interrupt = signal.SIGINT
        with subprocess.Popen(
            [sys.executable, '-c', program],
            stdout=subprocess.PIPE,
            text=True,
            cwd=PROJECT_ROOT,
            creationflags=flags,
        ) as child:
            assert child.stdout
            try:
                self.assertEqual(child.stdout.readline().strip(), 'ready')
                time.sleep(0.5)
                self.assertIsNone(child.poll())
                child.send_signal(interrupt)
                output, _ = child.communicate(timeout=20)
            finally:
                child.kill()
        self.assertEqual(output.strip(), 'interrupted')
