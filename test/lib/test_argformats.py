import os

from argparse import ArgumentTypeError
from unittest.mock import patch

from refinery.lib import argformats
from refinery.lib.tools import entropy
from refinery.lib.types import InfiniteIterable

from .. import TestBase, backlog


class TestArgumentFormats(TestBase):

    def test_hex_number_arg(self):
        self.assertEqual(argformats.number('045FAD'), 0x45FAD)
        self.assertEqual(argformats.number('45FADH'), 0x45FAD)

    def test_msvc_01(self):
        self.assertEqual(
            argformats.multibin('itob[1]:take[:16]:rand:msvc'),
            bytes.fromhex('26 27 F6 85 97 15 AD 1D D2 94 DD C4 76 19 39 31')
        )

    def test_msvc_02(self):
        pl = self.load_pipeline('emit rep[32]:H:00 [| put s 0xF23CA2 | xor -B2 rand[s]:msvc ]')
        self.assertEqual(pl(),
            bytes.fromhex('500BC53065647A48899EE4D7F07166A7643AB3EC9F4343A64DF5C45B4CC4D9B2'))

    def test_empty_value_passed_to_itob(self):
        self.assertEqual(argformats.multibin('itob:take[:0]:foo'), b'')

    def test_itob_byte_width(self):
        self.assertEqual(argformats.multibin('itob[1]:eval:(0x00,0x12,0x3412)'), b'\0\x12\x12')

    def test_yara_regular_expression_lowercase(self):
        self.assertEqual(argformats.DelayedRegexpArgument('yara:deefaced')(), BR'\xde\xef\xac\xed')

    def test_regular_expression_that_evaluates_to_integer_is_rejected(self):
        with self.assertRaises(ArgumentTypeError):
            argformats.regexp('e:5')

    def test_no_yara_in_other_handlers(self):
        self.assertEqual(argformats.DelayedArgument('yara:??')(), B'yara:??')

    def test_reduce_sum_of_odd_numbers(self):
        for k in range(1, 56):
            result = int(argformats.DelayedArgument(F'bigint[-R]:be:reduce[S+B]:range:1:{k * 2}:2')(), 0)
            self.assertEqual(result, k ** 2, F'Failed for {k}.')

    def test_skip_first_character_of_cyclic_key(self):
        key = argformats.DelayedArgument('take[1:16]:cycle:KITTY')()
        self.assertEqual(key, B'ITTYKITTYKITTYK')

    def test_take_negative_bounds(self):
        self.assertEqual(argformats.DelayedArgument('take[-2:]:KITTY')(), B'TY')
        self.assertEqual(argformats.DelayedArgument('take[::-1]:KITTY')(), B'YTTIK')

    def test_with_seed(self):
        key = argformats.DelayedBinaryArgument('snip[:2]:snip[1:]', seed=B'FOO')()
        self.assertEqual(key, B'OO')

    def test_itob(self):
        data = argformats.DelayedArgument('itob:range:0x1337:0x133A')()
        self.assertEqual(data, bytes.fromhex('371338133913'))

    def test_range_can_use_variables(self):
        pipeline = self.ldu('put', 't', 0x30) [ self.ldu('xor', 'range:t:t+6') ] # noqa
        self.assertEqual(pipeline(bytearray(10)), B'0123450123')

    def test_take_can_use_variables(self):
        pipeline = self.ldu('put', 't', 0x30) [ self.ldu('emit', 'take[:t]:cycle:A') ] # noqa
        self.assertEqual(pipeline(), B'A' * 0x30)

    def test_range_can_be_infinite(self):
        pipeline = self.ldu('put', 't', 0x30) [ self.ldu('xor', 'range:t:') ] # noqa
        self.assertEqual(pipeline(bytearray(10)), B'0123456789')

    def test_infinite_sequences_are_marked(self):
        for expression in (
            'inc:eval:0x30',
            'dec:eval:0x30',
            'range:0x30:',
            'take[1:]:cycle:KITTY',
            'rand:msvc',
        ):
            value = argformats.DelayedArgument(expression)(B'')
            self.assertIsInstance(value, InfiniteIterable, expression)
        for expression in (
            'range:1:5',
            'take[1:5]:cycle:KITTY',
        ):
            value = argformats.DelayedArgument(expression)(B'')
            self.assertNotIsInstance(value, InfiniteIterable, expression)

    def test_slices_can_be_variables(self):
        pipeline = self.ldu('put', 'rg', '2:') [ self.ldu('snip', 'rg') ] # noqa
        self.assertEqual(pipeline(b'FOOBAR'), B'OBAR')

    def test_inc(self):
        result = argformats.DelayedArgument('take[:5]:inc[8]:e:0x30')(B'')
        self.assertEqual(result, b'01234')

    def test_le(self):
        with self.assertRaises(ArgumentTypeError):
            argformats.multibin('le:0x5D000111')
        self.assertEqual(
            argformats.multibin('le:e:0x5D000111'),
            b'\x11\x01\x00\x5D')

    def test_slice_objects_with_handlers(self):
        L = self.load_pipeline
        p = L('emit h:01000000 | put a [| snip le:var:a ]')
        self.assertEqual(p(), B'\0')

    def test_slice_objects_with_handlers_eat_regression(self):
        L = self.load_pipeline
        p = L('emit h:01000000 | put a [| snip le:eat:a ]')
        d = next(p)
        self.assertNotIn('a', d.meta)

    def test_variable_arg_regression_1(self):
        L = self.load_pipeline
        p = L('emit Helloooo | put s 4 [| terminate rep[var:s]:o ]')
        d = next(p)
        self.assertEqual(d, B'Hell')

    def test_variable_arg_regression_2(self):
        L = self.load_pipeline
        p = L('emit Helloooo | put s 4 [| terminate -Bs o ]')
        d = next(p)
        self.assertEqual(d, B'Hell')

    def test_eat_removes_variable(self):
        L = self.load_pipeline
        p = L('emit Bar [| put k Foo | cca eat:k | iff k | ccp var:k ]')
        with self.assertRaises(ArgumentTypeError):
            p()

    def test_meta_variables_named_like_helpers_of_the_argument_parser_are_read_from_the_chunk(self):
        for name in ('cache', 'one', 'reduce'):
            with self.subTest(name=name):
                pl = self.load_pipeline(F'emit ABC [| put {name} 7 | xor e:{name} ]')
                self.assertEqual(pl(), B'FED')

    def test_an_option_type_belongs_to_the_module_that_builds_it(self):
        self.assertEqual(argformats.OptionFactory({'A': 1}).__module__, argformats.__name__)

    def test_environment_handler(self):
        import os
        os.environ['test'] = 'foo'
        L = self.load_pipeline
        pl = L('emit env:test')
        self.assertEqual(pl(), b'foo')

    def test_pos_01(self):
        L = self.load_pipeline
        pl = L('emit "Hello World" [| put k pos:or | pf {k} ]')
        self.assertEqual(pl(), b'7')

    def test_integer_nonempty(self):
        self.assertEqual(argformats.multibin('le:e:0'), b'\0')
        self.assertEqual(argformats.multibin('be:e:0'), b'\0')

    def test_path_parts(self):
        self.assertEqual(argformats.multibin('pd[:3]:/a/very/deep/path/to/some/file.exe'), b'to/some/file.exe')
        self.assertEqual(argformats.multibin('pd[3:]:/a/very/deep/path/to/some/file.exe'), b'/a/very/deep/path')

    def test_path_name(self):
        self.assertEqual(argformats.multibin('pn:/a/very/deep/path/to/some/file.exe'), b'/a/very/deep/path/to/some/file')
        self.assertEqual(argformats.multibin('pb:pn:/a/very/deep/path/to/some/file.exe'), b'file')
        self.assertEqual(argformats.multibin('pb:/a/very/deep/path/to/some/file.exe'), b'file.exe')

    def test_path_extension(self):
        self.assertEqual(argformats.multibin('px:/a/very/deep/path/to/some/file.exe'), b'exe')

    def test_read_handler(self):
        import os
        import os.path
        import tempfile

        try:
            with tempfile.NamedTemporaryFile(delete=False) as ntf:
                name = os.path.abspath(ntf.name)
                ntf.write(B'binary refinery')
            self.assertEqual(argformats.multibin(F'read[6]:{name}'), b'binary')
            self.assertEqual(argformats.multibin(F'read[0:6]:{name}'), b'binary')
            self.assertEqual(argformats.multibin(F'read[7:]:{name}'), b'refinery')
            self.assertEqual(argformats.multibin(F'read[7:20]:{name}'), b'refinery')
            self.assertEqual(argformats.multibin(F'read[7:3]:{name}'), b'ref')
        finally:
            try:
                os.unlink(name)
            except Exception:
                pass

    def test_prng(self):
        import random

        try:
            randbytes = random.randbytes
        except AttributeError:
            def randbytes(n):
                return bytes(random.randint(0, 0xFF) for _ in range(n))
        finally:
            random.seed(0x1337)

        goal = randbytes(2000)
        test = argformats.multibin('prng[0x1337]:2000')
        self.assertEqual(goal, test)

    def test_rng(self):
        test = argformats.multibin('rng:200000')
        self.assertGreaterEqual(entropy(test), 0.99)

    def test_hex_handler(self):
        self.assertEqual(argformats.multibin('h:DEADBEEF'), bytes.fromhex('DEADBEEF'))

    def test_string_handler(self):
        self.assertEqual(argformats.multibin('s:hello'), b'hello')

    def test_unicode_handler(self):
        self.assertEqual(argformats.multibin('u:A'), b'A\x00')

    def test_cycle_handler(self):
        self.assertEqual(argformats.multibin('take[:8]:cycle:ABC'), b'ABCABCAB')

    def test_url_encode(self):
        self.assertEqual(argformats.multibin('q:hello%20world'), b'hello world')

    def test_base64_handler(self):
        self.assertEqual(argformats.multibin('b64:SGVsbG8='), b'Hello')

    def test_be_int_to_bytes(self):
        self.assertEqual(
            argformats.multibin('be:e:0x5D000111'),
            b'\x5D\x00\x01\x11')

    def test_be_bytes_to_int_via_reduce(self):
        result = argformats.DelayedArgument('be:h:DEADBEEF')()
        self.assertEqual(result, 0xDEADBEEF)

    def test_be_with_size(self):
        self.assertEqual(
            argformats.multibin('be[4]:e:0xFF'),
            b'\x00\x00\x00\xFF')

    def test_q_with_special_chars(self):
        self.assertEqual(
            argformats.multibin('q:foo%2Fbar%3Dbaz'),
            b'foo/bar=baz')

    def test_q_with_plus_not_decoded(self):
        self.assertEqual(
            argformats.multibin('q:foo+bar'),
            b'foo+bar')

    def test_q_with_percent_hex_bytes(self):
        self.assertEqual(
            argformats.multibin('q:%DE%AD%BE%EF'),
            bytes.fromhex('DEADBEEF'))

    def test_btoi_default_size(self):
        result = argformats.DelayedArgument('reduce[S+B]:btoi:h:01000000020000000300000004000000')()
        self.assertEqual(result, 1 + 2 + 3 + 4)

    def test_btoi_explicit_size(self):
        result = argformats.DelayedArgument('reduce[S+B]:btoi[2]:h:0100FF00')()
        self.assertEqual(result, 0x01 + 0xFF)

    def test_eval_tuple_expression(self):
        result = argformats.multibin('itob:eval:(1,2,3)')
        self.assertEqual(result, b'\x01\x02\x03')

    def test_eval_list_expression(self):
        result = argformats.multibin('itob:eval:[4,5,6]')
        self.assertEqual(result, b'\x04\x05\x06')

    def test_eval_arithmetic_expression(self):
        result = argformats.multibin('itob:eval:(0x10+1,0x20+2,0x30+3)')
        self.assertEqual(result, bytes([0x11, 0x22, 0x33]))

    def test_cycle_single_byte(self):
        self.assertEqual(
            argformats.multibin('take[:5]:cycle:X'),
            b'XXXXX')

    def test_cycle_longer_pattern(self):
        self.assertEqual(
            argformats.multibin('take[:10]:cycle:ABCD'),
            b'ABCDABCDAB')

    def test_cycle_with_hex_input(self):
        self.assertEqual(
            argformats.multibin('take[:6]:cycle:h:FF00'),
            bytes.fromhex('FF00FF00FF00'))

    def test_dec_handler(self):
        result = argformats.DelayedArgument('take[:5]:dec[8]:e:0x30')(B'')
        self.assertEqual(result, bytes([0x30, 0x2F, 0x2E, 0x2D, 0x2C]))

    def test_latin1_handler(self):
        self.assertEqual(argformats.multibin('a:caf\xe9'), b'caf\xe9')

    def test_bang_h_hex_encode(self):
        self.assertEqual(
            argformats.multibin('!h:h:DEADBEEF'),
            b'DEADBEEF')

    def test_reversed_name_that_is_no_unit_is_read_as_text(self):
        self.assertEqual(argformats.multibin('!nosuchunit:abc'), b'!nosuchunit:abc')

    def test_a_unit_and_its_reverse_stay_distinct_handlers_within_one_process(self):
        results = [argformats.multibin(e) for e in ['!b64:foo', 'b64:Zm9v', '!b64:foo']]
        self.assertEqual(results, [b'Zm9v', b'foo', b'Zm9v'])

    @backlog
    def test_a_unit_handler_whose_argument_reads_the_environment_uses_the_value_it_has_when_parsed(self):
        expression = 'xor[env:REFINERY_TEST_UNIT_HANDLER_KEY]:AAAA'
        with patch.dict(os.environ, {'REFINERY_TEST_UNIT_HANDLER_KEY': 'A'}):
            first = argformats.multibin(expression)
        with patch.dict(os.environ, {'REFINERY_TEST_UNIT_HANDLER_KEY': 'B'}):
            second = argformats.multibin(expression)
        self.assertEqual([first, second], [B'\0\0\0\0', B'\3\3\3\3'])

    def test_option_factory_distinguishes_values_and_case_sensitivity(self):
        strict = argformats.OptionFactory({'CBC': 2, 'ECB': 1})
        shifted = argformats.OptionFactory({'CBC': 99, 'ECB': 1})
        folded = argformats.OptionFactory({'CBC': 2, 'ECB': 1}, ignorecase=True)
        self.assertIsNot(strict, shifted)
        self.assertIsNot(strict, folded)
        self.assertEqual(strict('CBC').value, 2)
        self.assertEqual(shifted('CBC').value, 99)
        self.assertEqual(folded('cbc').value, 2)
