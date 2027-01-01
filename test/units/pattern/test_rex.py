from .. import TestUnitBase
from refinery.lib.loader import load_pipeline as L


class TestRex(TestUnitBase):

    def test_uniqueness(self):
        unit = self.load('.', unique=True)
        data = B'HELLO WORLD'
        self.assertEqual(B'HELO WRD', B''.join(unit.process(data)))

    def test_empty_groups_in_expression(self):
        unit = self.load(r'(?P<foo>x.*?)?bar', '{foo}')
        self.assertSetEqual(B'bar and xbazbar' | unit | {str}, {'', 'xbaz'})

    def test_optional_group_index_transform(self):
        unit = self.load(r'a(b)?c', '{1}')
        self.assertSetEqual(B'ac and abc' | unit | {str}, {'b'})

    def test_skip_internal_groups(self):
        unit = self.load(r'((??intarray))#((??integer))', '{1}', '{2}')
        test = '12,1,9,13,36#6' | unit | [str]
        self.assertListEqual(test, ['12,1,9,13,36', '6'])

    def test_nested_substitution_expressions(self):
        unit = self.load(
            R'((?:[A-F0-9]{2})+)-((?:[A-F0-9]{2})+)-(\d+)',
            R'{1:hex:aes[H:{2:h:xor[{3}]:!h}]:trim[-r,00]}'
        )
        msg = B'Too much technology, in too little time.'
        aeskey = self.generate_random_buffer(16)
        hex_op = self.ldu('hex')
        xor_op = self.ldu('xor', '0x4D')
        aes_op = self.ldu('aes', '-R', 'H:' + hex_op.reverse(aeskey).upper().decode('UTF8'))
        data = aes_op(msg)
        data = B'%s-%s-%d' % (hex_op.reverse(data), hex_op.reverse(xor_op(aeskey)), 0x4D)
        result = unit(data)
        self.assertEqual(msg, result)

    def test_real_world_01(self):
        data = (
            B'domain/www.google.com\n'
            B'domain/www.yahoo.com\n'
            B'domain/ns1.dns.com'
        )
        unit = self.load('-M', R'^domain\/(.*)$', '{1}')
        self.assertEqual(unit(data), data.replace(B'domain/', B''))

    def test_generic_parameters_01(self):
        unit = self.load('X+', take=2, longest=True)
        data = B'\n'.join(B'X' * k for k in [12, 1, 7, 17, 3])
        self.assertEqual(unit(data), B'\n'.join([
            B'X' * 12,
            B'X' * 17
        ]))

    def test_generic_parameters_02(self):
        unit = self.load('X+', take=2,)
        data = B'\n'.join(B'X' * k for k in [12, 1, 7, 17, 3])
        self.assertEqual(unit(data), B'\n'.join([
            B'X' * 12,
            B'X' * 1
        ]))

    def test_duplicate_by_default(self):
        unit = self.load('.', squeeze=True)
        tests = [
            B'XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX',
            B'C\0R\0N\x0AC\0DE',
            self.generate_random_text(300),
            self.generate_random_buffer(300),
        ]
        for test in tests:
            result = unit(test)
            self.assertEqual(result, test)

    def test_multiple_outputs(self):
        data = b'AXBXC'
        unit = self.load('(.)X(.)X(.)', '1{1}', '2{2}', '3{3}', '[]')
        self.assertEqual(unit(data), B''.join((B'1A', B'2B', B'3C')))

    def test_auto_batch(self):
        pl = L(R'emit Foo12Bar336 | rex (\\w+?)(\\d+) {2} {1} [[| pop k:eval | pf {k:x}{} ]]')
        self.assertEqual(pl(), B'cFoo150Bar')

    def test_input_forward(self):
        data = B'HELLO WORLD'
        unit = self.load('L', '{.}')
        test = data | unit | [bytes]
        self.assertEqual(test, [data, data, data])

    def test_reports_the_span_of_each_match(self):
        results = b'..AB..AB..' | self.load('AB') | []
        self.assertListEqual([(r['start'], r['end']) for r in results], [(2, 4), (6, 8)])

    def test_reports_the_doubled_span_of_a_utf16_match(self):
        """
        A UTF-16 match is found in the decoded copy of the input, so both ends of the reported span
        have to be scaled back to the encoded input. The needle is preceded by other characters
        within the same UTF-16 run so that a missing factor on either end changes the result.
        """
        data = b'....' + 'xyAB'.encode('utf-16le') + b'....'
        result, = data | self.load('AB', unicode=True) | []
        self.assertEqual(bytes(result), b'AB')
        self.assertEqual((result['start'], result['end']), (8, 12))

    def test_groups_inside_an_output_expression_are_not_included(self):
        for output, remaining in {
            '{x}'     : {'y'},
            '{x+y}'   : set(),
            '{len(x)}': {'y'},
        }.items():
            with self.subTest(output=output):
                chunk, = B'7-8' | self.load('(?P<x>.)-(?P<y>.)', output) | []
                self.assertSetEqual({'x', 'y'}.intersection(chunk.meta.keys()), remaining)

    def test_groups_inside_an_output_expression_are_converted_to_text_without_quotes(self):
        for output, goal in {
            '{str(x)}'       : '7',
            '{str(x)+str(y)}': '78',
            '{x.string}'     : '7',
        }.items():
            with self.subTest(output=output):
                self.assertEqual(B'7-8' | self.load('(?P<x>.)-(?P<y>.)', output) | str, goal)

    def test_group_without_match_formats_as_empty_string(self):
        self.assertListEqual(B'ac and abc' | self.load(R'a(b)?c', 'x{1}') | [str], ['x', 'xb'])
        self.assertListEqual(B'ab' | self.load(R'(a)|(b)', '[{1}{2}]') | [str], ['[a]', '[b]'])
