import struct

from .. import TestUnitBase
from ... import backlog


class TestStructParser(TestUnitBase):

    def test_parse_simple_int(self):
        data = struct.pack('<I', 0x12345678)
        unit = self.load('I', '{#}')
        result = next(data | unit)
        self.assertEqual(bytes(result), data)

    def test_parse_named_fields(self):
        name_bytes = b'hello'
        data = struct.pack('<I', 42) + name_bytes + b'\x00'
        unit = self.load('I{name:a}', '{name}')
        result = next(data | unit)
        self.assertEqual(bytes(result), name_bytes)

    def test_parse_two_ints(self):
        data = struct.pack('<II', 0xDEADBEEF, 0xCAFEBABE)
        unit = self.load('II')
        result = list(data | unit)
        self.assertEqual(len(result), 1)

    def test_parse_multi_mode(self):
        data = struct.pack('<HHH', 1, 2, 3)
        unit = self.load('H', multi=True)
        result = list(data | unit)
        self.assertEqual(len(result), 3)

    def test_parse_null_terminated_string(self):
        data = b'hello\x00rest'
        unit = self.load('{name:a}', '{name}')
        result = next(data | unit)
        self.assertEqual(bytes(result), b'hello')

    def test_expression_in_output_does_not_store_symbols_as_variables(self):
        chunks = B'\x01\x02' | self.load('{a:B}{b:B}', '{a}', '{b+1}') | []
        self.assertListEqual([bytes(c) for c in chunks], [B'1', B'3'])
        for chunk in chunks:
            self.assertNotIn('a', chunk.meta)
            self.assertNotIn('#', chunk.meta)

    def test_variables_inside_an_output_expression_are_not_included(self):
        for output, remaining in {
            '{a}'          : {'b', 'type'},
            '{b+1}'        : {'a', 'type'},
            '{a+b}'        : {'type'},
            '{b+1:03d}'    : {'a', 'type'},
            '{type+1}'     : {'a', 'b'},
            '{max(a,type)}': {'b'},
        }.items():
            with self.subTest(output=output):
                chunk, = B'\x01\x02\x03' | self.load('{a:B}{b:B}{type:B}', output) | []
                self.assertSetEqual({'a', 'b', 'type'}.intersection(chunk.meta.keys()), remaining)

    @backlog
    def test_variable_given_to_a_handler_in_the_output_is_not_included(self):
        chunk, = B'\x01abc' | self.load('{k:B}{d:3}', '{d:xor[k]}') | []
        self.assertNotIn('k', chunk.meta.keys())
