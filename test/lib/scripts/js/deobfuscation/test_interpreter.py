from __future__ import annotations

import inspect
import json
import tracemalloc

from typing import NamedTuple

from test import backlog, opportunity
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import before_and_after, each_program_still_prints
from test.lib.scripts.js.node.oracle import behavior, code_units, completion_values, host_behavior, requires_node
from test.lib.scripts.js.run import folded

from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.deobfuscation.evaluator import JsFunctionEvaluator
from refinery.lib.scripts.js.deobfuscation.interpreter import (
    InterpreterError,
    JsInterpreter,
    registered_builtin,
)
from refinery.lib.scripts.js.model import JsFunctionDeclaration
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser


class _InNode(TestJsDeobfuscator):

    def _evaluate_in_node(self, source: str) -> str:
        return self._run_transformer(
            source,
            JsFunctionEvaluator,
            DeobfuscationOptions(environment=HostEnvironment.node),
        )

    def _fold_in_node(self, expression: str) -> str:
        return self._evaluate_in_node(F'function f() {{ return {expression}; }} var x = f();')


class TestInterpreterValueSemantics(TestJsDeobfuscator):

    def test_add_array_operands_concatenate(self):
        self.assertEqual("var x = '12';", self._fold('[1] + [2]'))

    def test_add_empty_arrays_concatenate(self):
        self.assertEqual("var x = '';", self._fold('[] + []'))

    def test_add_nested_array_operands_concatenate(self):
        self.assertEqual("var x = '1,23';", self._fold('[1, 2] + [3]'))

    def test_add_array_and_number_concatenate(self):
        self.assertEqual("var x = '12';", self._fold('[1] + 2'))

    def test_unary_minus_on_zero_coercion_is_negative_zero(self):
        source = inspect.cleandoc(
            """
            function f() {
                var a = false;
                return -a;
            }
            var x = f();
            """
        )
        self.assertEqual('var x = -0;', self._evaluate(source))

    def test_compound_assignment_reads_target_before_evaluating_rhs(self):
        self.assertEqual(
            'var r = 15;',
            self._evaluate('var r = (function(v) { v += (v = 10); return v; })(5);'))

    def test_add_object_operand_concatenates_object_tag(self):
        self.assertEqual("var x = '[object Object]1';", self._fold('({ a: 1 }) + 1'))

    def test_relational_array_and_string_compare_as_strings(self):
        self.assertEqual('var x = true;', self._fold("[false] <= 'op7'"))

    def test_relational_array_ge_string_compares_as_strings(self):
        self.assertEqual('var x = true;', self._fold("['ef', true] >= 'cd'"))

    def test_compound_add_array_operand_concatenates(self):
        source = inspect.cleandoc(
            """
            function f() {
                var s = [1];
                s += [2];
                return s;
            }
            var x = f();
            """
        )
        self.assertEqual("var x = '12';", self._evaluate(source))

    def test_interleaved_empty_statement_in_function_body(self):
        source = inspect.cleandoc(
            """
            function f() {
                ;
                return 'ab'.charAt(1);
            }
            SINK(f());
            """
        )
        self.assertEqual("SINK('b');", self._evaluate(source))

    def test_consecutive_empty_statements_in_function_body(self):
        source = inspect.cleandoc(
            """
            function f() {
                var a = 'ab';;
                return a.charAt(1);
            }
            SINK(f());
            """
        )
        self.assertEqual("SINK('b');", self._evaluate(source))

    def test_concise_arrow_irreducible_tail_substitutes_whole_expression(self):
        self.assertIn(
            self._evaluate(inspect.cleandoc("""
                const f = v => !(v instanceof Array);
                SINK(f('mn'));
            """)),
            ("SINK(!('mn' instanceof Array));", 'SINK(true);'),
        )

    @opportunity
    def test_a_primitive_is_no_instance_of_a_constructor(self):
        self.assertEqual('var x = false;', self._fold("'mn' instanceof Array"))

    def test_strict_equal_distinct_arrays_is_false(self):
        self.assertEqual('var x = false;', self._fold('[1] === [1]'))

    def test_strict_not_equal_distinct_objects_is_true(self):
        self.assertEqual('var x = true;', self._fold('({}) !== ({})'))

    def test_loose_equal_distinct_objects_is_false(self):
        self.assertEqual('var x = false;', self._fold('({}) == ({})'))

    def test_loose_equal_distinct_arrays_is_false(self):
        self.assertEqual('var x = false;', self._fold('[1] == [1]'))

    def test_strict_equal_same_array_reference_is_true(self):
        source = inspect.cleandoc(
            """
            function f() {
                var a = [1];
                return a === a;
            }
            var x = f();
            """
        )
        self.assertEqual('var x = true;', self._evaluate(source))

    def test_includes_uses_reference_equality_for_arrays(self):
        self.assertEqual('var x = false;', self._fold('[[1]].includes([1])'))

    def test_pow_negative_base_fractional_exponent_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold('(-8) ** 0.5'))

    def test_math_pow_zero_base_negative_exponent_is_infinity(self):
        self.assertEqual('var x = 1e999;', self._fold('Math.pow(0, -1)'))

    def test_pow_negative_base_integer_exponent(self):
        self.assertEqual('var x = -8;', self._fold('(-2) ** 3'))

    def test_pow_overflowing_magnitude_is_infinity(self):
        self.assertEqual('var x = 1e999;', self._fold('2 ** 1024'))

    def test_pow_overflowing_negative_magnitude_is_negative_infinity(self):
        self.assertEqual('var x = -1e999;', self._fold('(-10) ** 999'))

    def test_pow_one_to_infinity_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold('1 ** Infinity'))

    def test_math_pow_one_to_infinity_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold('Math.pow(1, Infinity)'))

    def test_pow_the_engine_approximates_is_not_folded(self):
        """
        Node computes `16677181699666570` for `9 ** 17`, where the nearest double to the power is
        `16677181699666568`: the language leaves the last digit to the engine, so no value is
        written for it, nor for the square root of two.
        """
        for expression in ['9 ** 17', "'9' ** '17'", 'Math.pow(9, 17)', '2 ** 0.5']:
            with self.subTest(expression=expression):
                source = inspect.cleandoc(F"""
                    function f() {{
                      return {expression};
                    }}
                    var x = f();
                """)
                self.assertIn(self._evaluate(source), (source, F'var x = {expression};'))

    def test_pow_of_integers_that_is_a_double_is_folded(self):
        self.assertEqual('var x = 1024;', self._fold('2 ** 10'))
        self.assertEqual('var x = 1024;', self._fold("'2' ** '10'"))
        self.assertEqual('var x = 1024;', self._fold('Math.pow(2, 10)'))

    def test_pow_of_two_under_a_negative_exponent_is_folded(self):
        self.assertEqual('var x = 0.5;', self._fold('2 ** -1'))
        self.assertEqual('var x = 0.00390625;', self._fold('Math.pow(2, -8)'))
        self.assertEqual('var x = 2;', self._fold('0.5 ** -1'))

    def test_undefined_plus_number_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold('undefined + 1'))

    def test_null_plus_number_coerces_to_zero(self):
        self.assertEqual('var x = 1;', self._fold('null + 1'))

    def test_typeof_null_is_object(self):
        self.assertEqual("var x = 'object';", self._fold('typeof null'))

    def test_typeof_builtin_function_folds_to_function(self):
        self.assertEqual("var x = 'function';", self._fold('typeof parseInt'))
        self.assertEqual("var x = 'function';", self._fold('typeof encodeURIComponent'))

    def test_typeof_namespace_object_folds_to_object(self):
        self.assertEqual("var x = 'object';", self._fold('typeof Math'))

    def test_typeof_shadowed_global_in_dead_zone_is_not_folded(self):
        """
        `typeof` of a `let` binding in its temporal dead zone throws a `ReferenceError`; it does not
        read the global `Math`.
        """
        source = inspect.cleandoc(
            """
            function f() {
                var r = typeof Math;
                let Math = 5;
                return r;
            }
            var x = f();
            """
        )
        self.assertEqual(self._run_transformers(source), self._evaluate(source))

    def test_string_of_null_is_null(self):
        self.assertEqual("var x = 'null';", self._fold('String(null)'))

    def test_strict_equal_null_vs_undefined_is_false(self):
        self.assertEqual('var x = false;', self._fold('null === undefined'))

    def test_nullish_coalescing_on_null(self):
        self.assertEqual('var x = 5;', self._fold('null ?? 5'))

    def test_nullish_coalescing_keeps_zero(self):
        self.assertEqual('var x = 0;', self._fold('0 ?? 5'))

    def test_loose_equal_string_and_number(self):
        self.assertEqual('var x = true;', self._fold("'5' == 5"))

    def test_loose_equal_zero_and_false(self):
        self.assertEqual('var x = true;', self._fold('0 == false'))

    def test_loose_equal_null_and_undefined(self):
        self.assertEqual('var x = true;', self._fold('null == undefined'))

    def test_loose_equal_null_and_zero_is_false(self):
        self.assertEqual('var x = false;', self._fold('null == 0'))

    def test_loose_equal_empty_string_and_zero(self):
        self.assertEqual('var x = true;', self._fold("'' == 0"))

    def test_loose_equal_array_and_number(self):
        self.assertEqual('var x = true;', self._fold('[1] == 1'))

    def test_loose_not_equal_numbers(self):
        self.assertEqual('var x = true;', self._fold('1 != 2'))

    def test_array_tostring_renders_null_as_empty(self):
        self.assertEqual("var x = '1,,2';", self._fold('[1, null, 2].toString()'))

    def test_array_join_null_separator(self):
        self.assertEqual("var x = '1null2';", self._fold('[1, 2].join(null)'))

    def test_array_join_undefined_separator_defaults_to_comma(self):
        self.assertEqual("var x = '1,2';", self._fold('[1, 2].join(undefined)'))

    def test_json_parse_null_is_object(self):
        self.assertEqual("var x = 'object';", self._fold("typeof JSON.parse('null')"))

    @requires_node
    def test_json_parse_calls_its_reviver_function(self):
        source = inspect.cleandoc("""
            function f() { return JSON.parse('[1]', function (k, v) { return 7; }); }
            console.log(f());
        """)
        self.assertEqual(before_and_after(source), (('7\n', None), ('7\n', None)))

    def test_json_parse_with_a_reviver_that_is_no_function_is_folded(self):
        """
        `JSON.parse` ignores a reviver that is not callable.
        """
        self.assertEqual('var x = [1];', self._fold("JSON.parse('[1]', 5)"))

    def test_number_to_string_hex(self):
        self.assertEqual("var x = 'ff';", self._fold('(255).toString(16)'))

    def test_number_to_string_radix_36(self):
        self.assertEqual("var x = 'z';", self._fold('(35).toString(36)'))

    def test_number_to_string_negative_hex(self):
        self.assertEqual("var x = '-ff';", self._fold('(-255).toString(16)'))

    def test_number_to_string_default_radix(self):
        self.assertEqual("var x = '255';", self._fold('(255).toString()'))

    def test_number_to_string_radix_out_of_range_throws(self):
        source = inspect.cleandoc(
            """
            function f() {
                try {
                    return (5).toString(40);
                } catch (e) {
                    return e.name;
                }
            }
            var x = f();
            """
        )
        self.assertEqual("var x = 'RangeError';", self._evaluate(source))

    def test_number_string_small_magnitude_exponential(self):
        self.assertEqual("var x = '1e-7';", self._fold('String(1e-7)'))

    def test_number_string_large_magnitude_exponential(self):
        self.assertEqual("var x = '1e+21';", self._fold('String(1e21)'))

    def test_number_string_exponent_has_no_leading_zero(self):
        self.assertEqual("var x = '1e-8';", self._fold('String(1e-8)'))

    def test_number_of_signed_hex_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold("Number('-0x1F')"))

    def test_var_redeclaration_without_initializer_preserves_binding(self):
        source = inspect.cleandoc(
            """
            function f(k) {
                var k;
                return k;
            }
            var x = f('KEY');
            """
        )
        self.assertEqual("var x = 'KEY';", self._evaluate(source))

    def test_division_by_negative_zero_is_negative_infinity(self):
        self.assertEqual('var x = -1e999;', self._fold('1 / -0'))

    def test_division_of_negative_by_negative_zero_is_positive_infinity(self):
        self.assertEqual('var x = 1e999;', self._fold('-1 / -0'))

    def test_math_round_negative_zero_observable_through_division(self):
        self.assertEqual('var x = -1e999;', self._fold('1 / Math.round(-0.4)'))

    def test_math_round_largest_value_below_half_rounds_down(self):
        self.assertEqual('var x = 0;', self._fold('Math.round(0.49999999999999994)'))

    def test_math_max_selects_positive_over_negative_zero(self):
        self.assertEqual('var x = 1e999;', self._fold('1 / Math.max(-0, 0)'))

    def test_math_min_selects_negative_over_positive_zero(self):
        self.assertEqual('var x = -1e999;', self._fold('1 / Math.min(-0, 0)'))

    def test_math_max_keeps_negative_zero_when_all_operands_negative_zero(self):
        self.assertEqual('var x = -1e999;', self._fold('1 / Math.max(-0, -0)'))

    def test_math_abs_of_no_argument_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold('Math.abs()'))

    def test_math_sqrt_of_no_argument_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold('Math.sqrt()'))

    def test_math_sign_of_no_argument_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold('Math.sign()'))

    def test_math_floor_of_no_argument_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold('Math.floor()'))

    def test_math_log_of_no_argument_is_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold('Math.log()'))


class TestABufferConvertsToTheTextItsBytesDecodeTo(_InNode):

    def test_a_buffer_concatenated_with_a_string_is_its_text(self):
        self.assertEqual(
            "var x = 'hello';", self._fold_in_node("Buffer.from('aGVsbG8=', 'base64') + ''")
        )

    @requires_node
    def test_each_conversion_folds_to_the_value_node_computes(self):
        expressions = [
            "Buffer.from('aGVsbG8=', 'base64') + ''",
            "Buffer.from([0xe2, 0x82, 0xac, 0xff, 0x41, 0xe2, 0x82]) + ''",
            "Buffer.from([0xc0, 0xaf, 0xed, 0xa0, 0x80, 0xf4, 0x90, 0x80, 0x80]) + ''",
            "Buffer.from([0xef, 0xbb, 0xbf, 0x41]) + ''",
            "String(Buffer.from('ab'))",
            '`${Buffer.from([0xf0, 0x9f, 0x98, 0x80])}`',
            "[Buffer.from('ab'), Buffer.from('c')].join()",
            "Buffer.from('5') - 0",
            "Buffer.from('b') > 'a,'",
            "Buffer.from('ab') == 'ab'",
            "Buffer.from([0xff, 0x41]).toString('utf8')",
        ]
        folded_text = [self._fold_in_node(expression) for expression in expressions]
        self.assertEqual([], [text for text in folded_text if not text.startswith('var x = ')])
        self.assertEqual(
            code_units(expressions),
            code_units([text.removeprefix('var x = ').removesuffix(';') for text in folded_text]),
        )


@requires_node
class TestABufferMethodTakenFromUint8ArrayRunsTheReplacementTheProgramInstalls(TestJsDeobfuscator):

    def test_under_either_model(self):
        rows = [
            (
                'Uint8Array.prototype.join = function () { return \'X\'; };'
                ' function f() { return Buffer.from(\'ab\').join(\'-\'); } console.log(f());'
            ),
            (
                'Uint8Array.prototype.valueOf = function () { return \'X\'; };'
                ' function f() { return Buffer.from(\'ab\') + \'\'; } console.log(f());'
            ),
            (
                'Uint8Array.prototype[Symbol.iterator] = function* () { yield \'X\'; };'
                ' function f() { var s = \'\'; for (var b of Buffer.from(\'a\')) { s += b; } return s; } console.log(f());'
            ),
        ]
        self.assertEqual(
            {(source, strict): host_behavior(folded(source, strict=strict)) for source in rows for strict in (False, True)},
            {(source, strict): host_behavior(source) for source in rows for strict in (False, True)},
        )


@requires_node
class TestABufferAnArrayHoldsIsOneElementOfWhatFlatGives(TestJsDeobfuscator):

    def test_under_either_model(self):
        source = 'function f() { return [Buffer.from(\'ab\')].flat().length; } console.log(f());'
        self.assertEqual(
            {strict: host_behavior(folded(source, strict=strict)) for strict in (False, True)},
            {strict: host_behavior(source) for strict in (False, True)},
        )


@requires_node
class TestABufferConcatenatedOntoAnArrayIsOneElementOfIt(TestJsDeobfuscator):

    def test_under_either_model(self):
        source = 'function f() { return [1].concat(Buffer.from(\'ab\')).length; } console.log(f());'
        self.assertEqual(
            {strict: host_behavior(folded(source, strict=strict)) for strict in (False, True)},
            {strict: host_behavior(source) for strict in (False, True)},
        )


class TestAnArrayFlattenedThatHoldsItselfRefusesOnlyItsFold(TestJsDeobfuscator):

    def test_under_either_model(self):
        source = 'function f() { var a = [1]; a.push(a); return a.flat(Infinity).length; } console.log(f(), \'a\' + \'b\');'
        output = 'function f() {\n  var a = [1];\n  a.push(a);\n  return a.flat(Infinity).length;\n}\nconsole.log(f(), \'ab\');'
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: output, True: output},
        )


class TestABufferDecodesOnlyTheBytesFromItsStartToItsEnd(_InNode):

    def test_the_examples_of_the_node_documentation(self):
        fold = self._fold_in_node
        alphabet = "Buffer.from('abcdefghijklmnopqrstuvwxyz')"
        self.assertEqual("var x = 'abcde';", fold(F"{alphabet}.toString('utf8', 0, 5)"))
        accented = "Buffer.from('tést')"
        self.assertEqual("var x = 'té';", fold(F"{accented}.toString('utf8', 0, 3)"))
        self.assertEqual("var x = 'té';", fold(F"{accented}.toString(undefined, 0, 3)"))

    @requires_node
    def test_each_window_folds_to_the_value_node_computes(self):
        expressions = [
            "Buffer.from('hello').toString('hex', 1, 3)",
            "Buffer.from('hello').toString('base64', 2)",
            "Buffer.from('hello').toString('utf8', 3, 1)",
            "Buffer.from('hello').toString('utf8', -2, 9)",
            "Buffer.from('hello').toString('utf8', 1.9, '4')",
            "Buffer.from('hello').toString('utf8', 0 / 0)",
            "Buffer.from('hello').toString('utf8', 1, 0 / 0)",
            "Buffer.from('hello').toString('latin1', null, 2)",
            "Buffer.from([0xe2, 0x82, 0xac]).toString('utf8', 1)",
        ]
        folded_text = [self._fold_in_node(expression) for expression in expressions]
        self.assertEqual([], [text for text in folded_text if not text.startswith('var x = ')])
        self.assertEqual(
            code_units(expressions),
            code_units([text.removeprefix('var x = ').removesuffix(';') for text in folded_text]),
        )


class TestABufferIsReadAsTheBytesNodeHoldsInIt(_InNode):

    def _folds_each_to_the_value_node_computes(self, expressions: list[str]):
        folded_text = [self._fold_in_node(expression) for expression in expressions]
        self.assertEqual([], [text for text in folded_text if not text.startswith('var x = ')])
        self.assertEqual(
            code_units(expressions),
            code_units([text.removeprefix('var x = ').removesuffix(';') for text in folded_text]),
        )

    @requires_node
    def test_a_search_for_a_string_a_byte_or_a_buffer_from_each_offset(self):
        self._folds_each_to_the_value_node_computes([
            "Buffer.from('abcabc').indexOf('c')",
            "Buffer.from('abcabc').indexOf('c', 3)",
            "Buffer.from('abcabc').indexOf('c', -2)",
            "Buffer.from('abcabc').indexOf('c', -100)",
            "Buffer.from('abcabc').indexOf('c', 100)",
            "Buffer.from('abcabc').indexOf('c', 0 / 0)",
            "Buffer.from('abcabc').indexOf('c', null)",
            "Buffer.from('abcabc').indexOf(98)",
            "Buffer.from('abcabc').indexOf(354)",
            "Buffer.from('abcabc').indexOf(-158)",
            "Buffer.from('abcabc').indexOf(98.7)",
            "Buffer.from('abcabc').indexOf(-1)",
            "Buffer.from('abcabc').indexOf(Buffer.from('bc'))",
            "Buffer.from('abcabc').indexOf('cab', 3)",
            "Buffer.from('abcabc').lastIndexOf('c')",
            "Buffer.from('abcabc').lastIndexOf('c', 4)",
            "Buffer.from('abcabc').lastIndexOf('c', -2)",
            "Buffer.from('abcabc').lastIndexOf('c', -100)",
            "Buffer.from('abcabc').lastIndexOf('c', 100)",
            "Buffer.from('abcabc').lastIndexOf('c', null)",
            "Buffer.from('abcabc').lastIndexOf('bc', 4)",
            "Buffer.from('abcabc').lastIndexOf('bc', 5)",
            "Buffer.from('abcabc').lastIndexOf(355)",
            "Buffer.from('abcabc').includes('ca')",
            "Buffer.from('abcabc').includes('x')",
            "Buffer.from('abcabc').includes(99)",
            "Buffer.from('abcabc').includes('c', 6)",
            "Buffer.from('abcabc').includes('a', -3)",
            "Buffer.from('aGVsbG8=', 'base64').includes('ell')",
        ])

    @requires_node
    def test_a_map_keeps_each_result_as_the_byte_it_converts_to(self):
        self._folds_each_to_the_value_node_computes([
            'Buffer.from([200, 2]).map(function (x) { return x * 2; }).join()',
            'Buffer.from([1, 2]).map(function (x) { return x - 3; }).join()',
            'Buffer.from([1, 2]).map(function (x) { return x + 0.7; }).join()',
            "Buffer.from([1]).map(function () { return 'a'; }).join()",
            'Buffer.from([1, 2, 3]).filter(function (x) { return x > 1; }).join()',
        ])

    @requires_node
    def test_the_methods_an_array_and_a_buffer_answer_alike(self):
        self._folds_each_to_the_value_node_computes([
            "Buffer.from('abcdef').slice(1, 3).toString()",
            "Buffer.from('abcdef').slice(-2).toString()",
            "Buffer.from('abcdef').slice(1.5, 3.2).toString()",
            "Buffer.from('abcdef').at(-1)",
            "Buffer.from('abc').join('-')",
            "Buffer.from('abc').reverse().toString()",
        ])

    def test_a_store_writes_the_byte_it_converts_to_and_nothing_past_the_end(self):
        source = inspect.cleandoc(
            """
            function f() {
              var c = Buffer.from('abc');
              c[0] = 300;
              c[1] = -1;
              c[2] = 1.9;
              c[5] = 7;
              var d = Buffer.from('abc');
              d[0] = 'x';
              d[1] = '66';
              return c.join() + ' ' + c.length + ' ' + d.join();
            }
            """
        )
        function = JsParser(source).parse().body[0]
        assert isinstance(function, JsFunctionDeclaration)
        self.assertEqual('44,255,1 3 0,66,99', JsInterpreter().execute(function, []))

    @requires_node
    def test_a_fill_prints_what_node_prints(self):
        each_program_still_prints(self, {'console.log(Buffer.from("abc").fill("x").toString());': 'xxx\n'})

    def test_a_method_an_array_has_and_a_buffer_lacks_is_not_called_on_a_buffer(self):
        for call in ('b.push(1)', 'b.concat([1])', 'b.flat()', 'b.splice(0, 1)', 'b.shift()'):
            with self.subTest(call=call):
                source = inspect.cleandoc(
                    F"""
                    function f() {{
                      var b = Buffer.from('ab');
                      {call};
                      return b.length;
                    }}
                    var x = f();
                    """
                )
                self.assertEqual(source, self._evaluate_in_node(source))


class TestInterpreterMethodValueSemantics(_InNode):

    _METHOD_READS = [
        "typeof 'abc'.charAt",
        "typeof 'abc'.toUpperCase",
        "typeof 'abc'.split",
        "typeof 'abc'.normalize",
        'typeof [1, 2].sort',
        "typeof 'abc'.hasOwnProperty",
        'typeof [1, 2].map',
        'typeof [1, 2].constructor',
        'typeof ({ a: 1 }).toString',
    ]

    def _declines(self, expression: str):
        source = inspect.cleandoc(F"""
            function f() {{
              return {expression};
            }}
            var x = f();
        """)
        self.assertEqual(source, self._evaluate(source))

    def _declines_or_answers_function(self, expression: str):
        source = inspect.cleandoc(F"""
            function f() {{
              return {expression};
            }}
            var x = f();
        """)
        self.assertIn(self._evaluate(source), (source, "var x = 'function';"))

    def test_string_method_read_is_not_invoked(self):
        self._declines_or_answers_function("typeof 'abc'.charAt")

    def test_string_transform_method_read_is_not_invoked(self):
        self._declines_or_answers_function("typeof 'abc'.toUpperCase")

    def test_string_split_read_is_not_invoked(self):
        self._declines_or_answers_function("typeof 'abc'.split")

    def test_unimplemented_string_method_read_is_not_absent(self):
        self._declines_or_answers_function("typeof 'abc'.normalize")

    def test_unimplemented_array_method_read_is_not_absent(self):
        self._declines_or_answers_function('typeof [1, 2].sort')

    def test_inherited_object_method_read_is_not_absent(self):
        self._declines_or_answers_function("typeof 'abc'.hasOwnProperty")

    def test_array_hof_read_is_not_absent(self):
        self._declines_or_answers_function('typeof [1, 2].map')

    def test_constructor_read_is_not_absent(self):
        self._declines_or_answers_function('typeof [1, 2].constructor')

    def test_object_prototype_read_on_plain_object_is_not_absent(self):
        self._declines_or_answers_function('typeof ({ a: 1 }).toString')

    @opportunity
    def test_the_type_of_each_method_read_folds_to_function(self):
        for expression in self._METHOD_READS:
            with self.subTest(expression=expression):
                self.assertEqual("var x = 'function';", self._fold(expression))

    def test_absent_member_still_reads_as_undefined(self):
        source = inspect.cleandoc(
            """
            function f() {
                return typeof 'abc'.nosuchmember;
            }
            var x = f();
            """
        )
        self.assertEqual("var x = 'undefined';", self._evaluate(source))

    def test_buffer_member_is_never_provably_absent(self):
        source = inspect.cleandoc(
            """
            function f() {
              var b = Buffer.from('aa', 'hex');
              return typeof b.readUInt8;
            }
            var x = f();
            """
        )
        self.assertEqual(source, self._evaluate(source))

    def test_buffer_length_still_folds(self):
        source = inspect.cleandoc(
            """
            function f() {
                var b = Buffer.from('aabb', 'hex');
                return b.length;
            }
            var x = f();
            """
        )
        self.assertEqual('var x = 2;', self._evaluate_in_node(source))

    def test_string_length_is_not_callable(self):
        self._declines("'hello'.length()")

    def test_array_length_is_not_callable(self):
        self._declines('[1, 2].length()')

    def test_length_read_still_folds(self):
        source = inspect.cleandoc(
            """
            function f() {
                return 'abc'.charAt(0).length;
            }
            var x = f();
            """
        )
        self.assertEqual('var x = 1;', self._evaluate(source))

    def test_non_canonical_index_key_is_undefined(self):
        source = inspect.cleandoc(
            """
            function f() {
                return typeof 'abc'['+1'];
            }
            var x = f();
            """
        )
        self.assertEqual("var x = 'undefined';", self._evaluate(source))

    def test_canonical_index_key_still_folds(self):
        source = inspect.cleandoc(
            """
            function f() {
                return 'abc'['1'];
            }
            var x = f();
            """
        )
        self.assertEqual("var x = 'b';", self._evaluate(source))

    def test_astral_split_by_code_unit(self):
        source = inspect.cleandoc(
            """
            function f() {
                return '\U0001F600x'.split('').length;
            }
            var x = f();
            """
        )
        self.assertEqual('var x = 3;', self._evaluate(source))


class TestInterpreterInOperator(TestJsDeobfuscator):

    def _in(self, expression: str, expected: str):
        source = inspect.cleandoc(F"""
            function f() {{
              return {expression};
            }}
            var x = f();
        """)
        self.assertEqual(F'var x = {expected};', self._evaluate(source))

    def test_data_property_is_present(self):
        self._in("'length' in [1, 2]", 'true')

    def test_implemented_method_is_present(self):
        self._in("'join' in [1, 2]", 'true')

    def test_unimplemented_method_is_present(self):
        self._in("'sort' in [1, 2]", 'true')

    def test_inherited_object_method_is_present(self):
        self._in("'hasOwnProperty' in [1, 2]", 'true')

    def test_absent_name_is_missing(self):
        self._in("'nosuch' in [1, 2]", 'false')

    def test_index_in_range_is_present(self):
        self._in("'0' in [1, 2]", 'true')

    def test_index_out_of_range_is_missing(self):
        self._in("'2' in [1, 2]", 'false')

    def test_non_canonical_index_is_missing(self):
        self._in("'+1' in [1, 2]", 'false')

    def test_leading_zero_index_is_missing(self):
        self._in("'01' in [1, 2]", 'false')

    def test_own_property_of_object_is_present(self):
        self._in("'a' in { a: 1 }", 'true')

    def test_inherited_property_of_object_is_present(self):
        self._in("'toString' in { a: 1 }", 'true')

    def test_absent_property_of_object_is_missing(self):
        self._in("'nosuch' in { a: 1 }", 'false')


class TestInterpreterProtoKeySemantics(TestJsDeobfuscator):
    """
    An object literal entry `__proto__: value`, quoted or not, sets the prototype and creates no own
    property; a computed `['__proto__']` key and the shorthand `{__proto__}` create an ordinary own
    property.
    """

    _INSTALLING_A_PROTOTYPE = {
        '  return Object.keys({ __proto__: { x: 1 } }).length;': '0',
        "  return Object.keys({ '__proto__': { x: 1 } }).length;": '0',
        '  return Object.keys({ __proto__: 1 }).length;': '0',
        '  return Object.keys({ __proto__: null }).length;': '0',
        '  var o = { __proto__: { x: 1 } };\n  return o.x;': '1',
        '  return Object.keys({ a: 1, __proto__: { x: 1 } }).length;': '1',
        "  var o = {};\n  o['__proto__'] = { x: 1 };\n  return o.x;": '1',
        '  var o = {};\n  o.__proto__ = { x: 1 };\n  return o.x;': '1',
    }

    def _declines_or_folds(self, body: str, expected: str):
        source = F'function f() {{\n{body}\n}}\nvar x = f();'
        self.assertIn(self._evaluate(source), (source, F'var x = {expected};'))

    def _folds(self, body: str, expected: str):
        source = F'function f() {{\n{body}\n}}\nvar x = f();'
        self.assertEqual(F'var x = {expected};', self._evaluate(source))

    def test_bare_proto_literal_declines_or_counts_no_own_key(self):
        self._declines_or_folds('  return Object.keys({ __proto__: { x: 1 } }).length;', '0')

    def test_quoted_proto_literal_declines_or_counts_no_own_key(self):
        self._declines_or_folds("  return Object.keys({ '__proto__': { x: 1 } }).length;", '0')

    def test_bare_proto_literal_with_primitive_declines_or_counts_no_own_key(self):
        self._declines_or_folds('  return Object.keys({ __proto__: 1 }).length;', '0')

    def test_bare_proto_literal_with_null_declines_or_counts_no_own_key(self):
        self._declines_or_folds('  return Object.keys({ __proto__: null }).length;', '0')

    def test_member_read_through_proto_literal_declines_or_reads_the_inherited_member(self):
        self._declines_or_folds('  var o = { __proto__: { x: 1 } };\n  return o.x;', '1')

    def test_proto_key_alongside_other_keys_declines_or_counts_only_the_other_key(self):
        self._declines_or_folds('  return Object.keys({ a: 1, __proto__: { x: 1 } }).length;', '1')

    def test_computed_proto_literal_folds(self):
        self._folds("  return Object.keys({ ['__proto__']: { x: 1 } }).length;", '1')

    def test_computed_proto_literal_is_not_inherited(self):
        self._folds("  var o = { ['__proto__']: { x: 1 } };\n  return o.x === undefined;", 'true')

    def test_shorthand_proto_is_an_ordinary_property(self):
        self._folds('  var __proto__ = 7;\n  return Object.keys({ __proto__ }).length;', '1')

    def test_proto_assignment_to_plain_object_declines_or_reads_the_inherited_member(self):
        self._declines_or_folds("  var o = {};\n  o['__proto__'] = { x: 1 };\n  return o.x;", '1')

    def test_proto_dot_assignment_to_plain_object_declines_or_reads_the_inherited_member(self):
        self._declines_or_folds('  var o = {};\n  o.__proto__ = { x: 1 };\n  return o.x;', '1')

    @opportunity
    def test_an_installed_prototype_folds_to_what_it_gives(self):
        for body, expected in self._INSTALLING_A_PROTOTYPE.items():
            with self.subTest(body=body):
                self._folds(body, expected)

    def test_proto_assignment_over_own_proto_property_folds(self):
        """
        An own `__proto__` data property shadows the inherited accessor, so the write lands in it
        instead of setting the prototype.
        """
        self._folds(
            "  var o = { ['__proto__']: 1 };\n"
            "  o['__proto__'] = 2;\n"
            "  return o['__proto__'];",
            '2',
        )

    def test_ordinary_assignment_still_folds(self):
        self._folds("  var o = {};\n  o['a'] = 1;\n  return o['a'];", '1')

    def test_json_parsed_proto_key_is_an_own_property(self):
        self._folds(
            '  return Object.keys(JSON.parse(\'{"__proto__":{"x":1}}\')).length;',
            '1',
        )

    def test_ordinary_prototype_member_name_as_key_folds(self):
        self._folds('  return Object.keys({ constructor: 1 }).length;', '1')


class TestInterpreterThrowSemantics(_InNode):

    def test_unsupported_expression_in_try_does_not_run_catch(self):
        source = inspect.cleandoc(
            """
            function f() {
              try {
                var y = new Date();
                return 'A';
              } catch (e) {
                return 'B';
              }
            }
            var r = f();
            """
        )
        self.assertIn(self._evaluate(source), (source, "var r = 'A';"))

    @opportunity
    def test_a_construction_that_cannot_throw_inside_a_try_folds_to_the_value_the_try_returns(self):
        source = inspect.cleandoc(
            """
            function f() {
              try {
                var y = new Date();
                return 'A';
              } catch (e) {
                return 'B';
              }
            }
            var r = f();
            """
        )
        self.assertEqual("var r = 'A';", self._evaluate(source))

    def test_null_property_access_throws_caught(self):
        source = inspect.cleandoc(
            """
            function f() {
                try {
                    return null.x;
                } catch (e) {
                    return 'caught';
                }
            }
            var r = f();
            """
        )
        self.assertEqual("var r = 'caught';", self._evaluate(source))

    def test_for_of_null_throws_caught(self):
        source = inspect.cleandoc(
            """
            function f() {
                try {
                    for (const x of null) {}
                    return 'no';
                } catch (e) {
                    return 'caught';
                }
            }
            var r = f();
            """
        )
        self.assertEqual("var r = 'caught';", self._evaluate(source))

    def test_range_error_name_available_in_catch(self):
        source = inspect.cleandoc(
            """
            function f() {
                try {
                    return 'x'.repeat(-1);
                } catch (e) {
                    return e.name;
                }
            }
            var r = f();
            """
        )
        self.assertEqual("var r = 'RangeError';", self._evaluate(source))

    def test_array_length_range_error_is_catchable_in_node(self):
        source = inspect.cleandoc(
            """
            function f() {
                var a = [1, 2, 3];
                try {
                    a['length'] = NaN;
                    return 'no throw';
                } catch (e) {
                    return e.name + ': ' + e.message;
                }
            }
            var r = f();
            """
        )
        self.assertEqual(
            "var r = 'RangeError: Invalid array length';", self._evaluate_in_node(source)
        )

    @backlog
    def test_array_length_range_error_message_is_not_folded_where_the_engine_is_unknown(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a = [1, 2, 3];
              try {
                a['length'] = NaN;
                return 'no throw';
              } catch (e) {
                return e.name + ': ' + e.message;
              }
            }
            var r = f();
            """
        )
        self.assertEqual(source, self._evaluate(source))

    def test_uncaught_runtime_throw_is_not_folded(self):
        source = inspect.cleandoc(
            """
            function f() {
              return null.x;
            }
            var r = f();
            """
        )
        self.assertEqual(source, self._evaluate(source))

    def test_optional_member_on_null_is_undefined(self):
        self.assertEqual('var x = void 0;', self._fold('null?.b'))

    def test_optional_call_on_null_is_undefined(self):
        self.assertEqual('var x = void 0;', self._fold('null?.b()'))

    def test_finally_runs_on_propagating_runtime_throw(self):
        source = inspect.cleandoc(
            """
            function f() {
                var log = '';
                try {
                    try {
                        null.x;
                    } finally {
                        log = 'fin';
                    }
                } catch (e) {
                    return log;
                }
            }
            var r = f();
            """
        )
        self.assertEqual("var r = 'fin';", self._evaluate(source))


class TestInterpreterCompoundAssignment(TestJsDeobfuscator):

    def _target(self, body: str) -> str:
        return self._evaluate(inspect.cleandoc(F"""
            function f() {{ {body} }}
            var r = f();
        """))

    def test_modulo_assign_infinite_dividend_is_nan(self):
        self.assertEqual('var r = 0 / 0;', self._target('var t = Infinity; t %= 5; return t;'))

    def test_modulo_assign_infinite_divisor_keeps_dividend(self):
        self.assertEqual('var r = 5;', self._target('var t = 5; t %= Infinity; return t;'))

    def test_modulo_assign_by_zero_is_nan(self):
        self.assertEqual('var r = 0 / 0;', self._target('var t = 5; t %= 0; return t;'))

    def test_divide_assign_by_zero_is_infinity(self):
        self.assertEqual('var r = 1e999;', self._target('var t = 5; t /= 0; return t;'))

    def test_divide_assign_by_negative_zero_is_negative_infinity(self):
        self.assertEqual('var r = -1e999;', self._target('var t = 5; t /= -0; return t;'))

    def test_multiply_assign_preserves_negative_zero(self):
        self.assertEqual('var r = -0;', self._target('var t = 0; t *= -5; return t;'))

    def test_exponent_assign(self):
        self.assertEqual('var r = 1024;', self._target('var t = 2; t **= 10; return t;'))

    def test_unsigned_shift_assign_on_negative(self):
        self.assertEqual('var r = 15;', self._target('var t = -1; t >>>= 28; return t;'))

    def test_logical_or_assign_replaces_falsy(self):
        self.assertEqual('var r = 7;', self._target('var t = 0; t ||= 7; return t;'))

    def test_logical_and_assign_replaces_truthy(self):
        self.assertEqual('var r = 7;', self._target('var t = 3; t &&= 7; return t;'))

    def test_nullish_assign_replaces_undefined(self):
        self.assertEqual('var r = 7;', self._target('var t; t ??= 7; return t;'))

    def test_nullish_assign_keeps_zero(self):
        self.assertEqual('var r = 0;', self._target('var t = 0; t ??= 7; return t;'))

    def test_logical_assign_does_not_evaluate_right_side_when_short_circuiting(self):
        self.assertEqual('var r = 0;', self._target('var n = 0; var t = 3; t ||= (n += 1); return n;'))

    def test_logical_assign_evaluates_right_side_when_not_short_circuiting(self):
        self.assertEqual('var r = 1;', self._target('var n = 0; var t = 0; t ||= (n += 1); return n;'))

    def test_logical_assign_on_member_does_not_write_when_short_circuiting(self):
        self.assertEqual('var r = 7;', self._target('var o = { k: 7 }; o.k ||= 9; return o.k;'))

    def test_logical_assign_on_length_does_not_relength_when_short_circuiting(self):
        self.assertEqual(
            "var r = '1,2,3|3';",
            self._target('var a = [1, 2, 3]; a.length ||= 9; return a[0] + "," + a[1] + "," + a[2] + "|" + a.length;'))

    def test_logical_assign_on_length_writes_when_not_short_circuiting(self):
        self.assertEqual(
            "var r = '1,2|2';",
            self._target(
                'var a = [1, 2, 3]; a.length &&= 2;'
                ' return a[0] + "," + a[1] + "|" + a.length;'
            ),
        )

    def test_bitwise_assign_on_array_element(self):
        self.assertEqual('var r = 18;', self._target('var a = [17]; a[0] ^= 3; return a[0];'))

    def test_bitwise_assign_on_computed_element(self):
        self.assertEqual('var r = 18;', self._target('var a = [17]; var i = 0; a[i] ^= 3; return a[i];'))

    def test_bitwise_assign_on_object_property(self):
        self.assertEqual('var r = 18;', self._target('var o = { k: 17 }; o.k ^= 3; return o.k;'))

    def test_shift_assign_on_array_element(self):
        self.assertEqual('var r = 136;', self._target('var a = [17]; a[0] <<= 3; return a[0];'))

    def test_divide_assign_on_array_element(self):
        self.assertEqual('var r = 8.5;', self._target('var a = [17]; a[0] /= 2; return a[0];'))

    def test_exponent_assign_on_object_property(self):
        self.assertEqual('var r = 4913;', self._target('var o = { k: 17 }; o.k **= 3; return o.k;'))

    def test_increment_on_array_element(self):
        self.assertEqual('var r = 18;', self._target('var a = [17]; a[0]++; return a[0];'))

    def test_prefix_increment_on_array_element_yields_new_value(self):
        self.assertEqual('var r = 18;', self._target('var a = [17]; return ++a[0];'))

    def test_postfix_increment_on_array_element_yields_old_value(self):
        self.assertEqual('var r = 17;', self._target('var a = [17]; return a[0]++;'))

    def test_decrement_on_object_property(self):
        self.assertEqual('var r = 16;', self._target('var o = { k: 17 }; o.k--; return o.k;'))

    def test_increment_on_computed_element_evaluates_index_once(self):
        source = 'var a = [17, 20]; var i = 0; a[i++]++; return a[0] * 100 + i;'
        self.assertEqual('var r = 1801;', self._target(source))

    def test_compound_assign_on_computed_element_evaluates_index_once(self):
        source = 'var a = [10, 20]; var i = 0; a[i++] += 1; return a[0] * 100 + i;'
        self.assertEqual('var r = 1101;', self._target(source))

    def test_length_compound_assign_truncates(self):
        self.assertEqual(
            'var r = 3;',
            self._target('var a = [1, 2, 3, 4, 5]; a.length -= 2; return a.length;'))

    def test_length_decrement_truncates(self):
        self.assertEqual(
            'var r = 2;',
            self._target('var a = [1, 2, 3]; a.length--; return a.length;'))

    def test_length_compound_assign_to_fraction_is_refused(self):
        """
        Setting the `length` of an array to `1.5` throws a `RangeError`.
        """
        source = inspect.cleandoc(
            """
            function f() {
              var a = [1, 2, 3];
              a.length /= 2;
              return a.length;
            }
            var r = f();
            """
        )
        self.assertEqual(source, self._evaluate(source))

    def test_length_compound_assign_below_zero_is_refused(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a = [1];
              a.length -= 5;
              return a.length;
            }
            var r = f();
            """
        )
        self.assertEqual(source, self._evaluate(source))


class TestInterpreterNumericCoercion(TestJsDeobfuscator):

    def test_a_string_that_names_negative_zero_coerces_to_negative_zero(self):
        self.assertEqual('var x = -0;', self._fold("Number('-0')"))
        self.assertEqual('var x = -0;', self._fold("+'-0'"))
        self.assertEqual('var x = -0;', self._fold("parseInt('-0')"))
        self.assertEqual('var x = -1e999;', self._fold("1 / Number('-0')"))

    def test_non_ascii_decimal_digits_coerce_to_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold(R"Number('\u0661\u0662\u0663')"))
        self.assertEqual('var x = 0 / 0;', self._fold(R"Number('\uFF11\uFF12\uFF13')"))
        self.assertEqual('var x = 0 / 0;', self._fold(R"Number('\u0967\u0968\u0969')"))
        self.assertEqual('var x = 0 / 0;', self._fold(R"+'\u0661\u0662\u0663'"))

    def test_padding_python_strips_and_javascript_does_not_coerces_to_nan(self):
        self.assertEqual('var x = 0 / 0;', self._fold(R"Number('\u001C5')"))
        self.assertEqual('var x = 0 / 0;', self._fold(R"Number('\u001D5')"))
        self.assertEqual('var x = 0 / 0;', self._fold(R"Number('\u001E5')"))
        self.assertEqual('var x = 0 / 0;', self._fold(R"Number('\u001F5')"))
        self.assertEqual('var x = 0 / 0;', self._fold(R"+'\u001C5'"))
        self.assertEqual('var x = 0 / 0;', self._fold(R"parseInt('\u001C5')"))

    def test_the_byte_order_mark_pads_a_number_the_way_a_space_does(self):
        self.assertEqual('var x = 5;', self._fold(R"Number('\uFEFF5')"))
        self.assertEqual('var x = 5;', self._fold(R"Number('5\uFEFF')"))
        self.assertEqual('var x = 5;', self._fold(R"+'\uFEFF5'"))
        self.assertEqual('var x = 5;', self._fold(R"parseInt('\uFEFF5')"))

    def test_parse_int_reads_its_radix_through_the_signed_32_bit_wrap(self):
        """
        `2 ** 32` wraps to a radix of `0`, which `parseInt` reads as no radix and so as ten.
        """
        self.assertEqual('var x = 16;', self._fold("parseInt('10', 2 ** 32 + 16)"))
        self.assertEqual('var x = 10;', self._fold("parseInt('10', 2 ** 32)"))
        self.assertEqual('var x = 255;', self._fold("parseInt('ff', -(2 ** 32) + 16)"))


class TestAstralStringCodePointIterationAndCodeUnitIndexing(TestJsDeobfuscator):

    def test_array_from_sees_one_element(self):
        self.assertEqual('var x = 1;', self._fold("Array.from('\U0001F600').length"))

    def test_for_of_iterates_once(self):
        source = inspect.cleandoc(
            """
            function f() {
                var n = 0;
                for (const c of '\U0001F600') n = n + 1;
                return n;
            }
            var x = f();
            """
        )
        self.assertEqual('var x = 1;', self._evaluate(source))

    def test_the_iterated_element_is_the_whole_character(self):
        self.assertEqual(
            'var x = true;',
            self._fold("Array.from('\U0001F600')[0] === '\U0001F600'"),
        )

    def test_length_counts_two_code_units(self):
        self.assertEqual('var x = 2;', self._fold("'\U0001F600'.length"))

    def test_char_code_at_reads_the_high_surrogate(self):
        self.assertEqual('var x = 55357;', self._fold("'\U0001F600'.charCodeAt(0)"))

    def test_char_code_at_reads_the_low_surrogate(self):
        self.assertEqual('var x = 56832;', self._fold("'\U0001F600'.charCodeAt(1)"))

    def test_indexing_splits_into_the_two_code_units(self):
        self.assertEqual(
            'var x = true;',
            self._fold("('\U0001F600'[0] + '\U0001F600'[1]) === '\U0001F600'"),
        )

    def test_from_char_code_rebuilds_the_character_from_its_code_units(self):
        self.assertEqual(
            'var x = true;',
            self._fold(
                "String.fromCharCode('\U0001F600'.charCodeAt(0), '\U0001F600'.charCodeAt(1)) "
                "=== '\U0001F600'"
            ),
        )

_SWITCH_DEFAULT_LAST = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1: log += 'A'; break;
        case 2: log += 'B'; break;
        default: log += 'D';
      }
      return log;
    }
""")

_SWITCH_DEFAULT_ABSENT = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1: log += 'A'; break;
        case 2: log += 'B'; break;
      }
      return log;
    }
""")

_SWITCH_DEFAULT_FIRST = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        default: log += 'D'; break;
        case 1: log += 'A'; break;
        case 2: log += 'B'; break;
      }
      return log;
    }
""")

_SWITCH_DEFAULT_FIRST_OPEN = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        default: log += 'D';
        case 1: log += 'A'; break;
        case 2: log += 'B'; break;
      }
      return log;
    }
""")

_SWITCH_DEFAULT_BETWEEN = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case (log += 'a', 1): log += 'A';
        case (log += 'b', 2): log += 'B'; break;
        default: log += 'D'; break;
        case (log += 'c', 3): log += 'C'; break;
      }
      return log;
    }
""")

_SWITCH_DEFAULT_BETWEEN_OPEN = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1: log += 'A';
        default: log += 'D';
        case 2: log += 'B';
      }
      return log;
    }
""")

_SWITCH_DEFAULT_WITHOUT_A_BODY = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1: log += 'A'; break;
        default:
        case 2: log += 'B'; break;
        case 3: log += 'C'; break;
      }
      return log;
    }
""")

_SWITCH_DEFAULT_ALONE = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        default: log += 'D';
      }
      return log;
    }
""")

_SWITCH_WITHOUT_CLAUSES = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
      }
      return log;
    }
""")

_SWITCH_TRACED_TESTS = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case (log += 'a', 1): log += 'A'; break;
        case (log += 'b', 2): log += 'B'; break;
        case (log += 'c', 3): log += 'C'; break;
      }
      return log;
    }
""")

_SWITCH_TRACED_BEHIND_DEFAULT = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        default: log += 'D'; break;
        case (log += 'a', 1): log += 'A'; break;
        case (log += 'b', 2): log += 'B'; break;
      }
      return log;
    }
""")

_SWITCH_TRACED_DISCRIMINANT = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (log += 'x', x) {
        case (log += 'a', 1): log += 'A'; break;
        case (log += 'b', 2): log += 'B'; break;
      }
      return log;
    }
""")

_SWITCH_THROWING_LAST_TEST = inspect.cleandoc("""
    function f(x) {
      try {
        switch (x) {
          case 1: return 'A';
          case null.missing: return 'B';
        }
      } catch (e) {
        return e.name;
      }
      return 'Z';
    }
""")

_SWITCH_THROWING_TEST_BEHIND_DEFAULT = inspect.cleandoc("""
    function f(x) {
      try {
        switch (x) {
          case 1: return 'A';
          default: return 'D';
          case null.missing: return 'B';
        }
      } catch (e) {
        return e.name;
      }
    }
""")

_SWITCH_THROWING_DISCRIMINANT = inspect.cleandoc("""
    function f(x) {
      var log = '';
      try {
        switch (null.missing) {
          case (log += 'a', 1): log += 'A'; break;
          default: log += 'D';
        }
      } catch (e) {
        log += e.name;
      }
      return log;
    }
""")

_SWITCH_OVER_EVERY_KIND_OF_CASE = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1: log += 'n'; break;
        case '1': log += 's'; break;
        case true: log += 'b'; break;
        case null: log += 'z'; break;
        case undefined: log += 'u'; break;
        case NaN: log += 'q'; break;
        case 0: log += 'o'; break;
        default: log += 'D';
      }
      return log;
    }
""")

_SWITCH_OVER_AN_OBJECT = inspect.cleandoc("""
    function f() {
      var log = '';
      var o = { valueOf: function () { return 1; } };
      var p = { valueOf: function () { return 1; } };
      switch (o) {
        case 1: log += 'v'; break;
        case p: log += 'P'; break;
        case o: log += 'O'; break;
        default: log += 'D';
      }
      return log;
    }
""")

_SWITCH_WITH_EQUAL_TESTS = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1: log += 'A'; break;
        case 1: log += 'B'; break;
        default: log += 'D';
      }
      return log;
    }
""")

_SWITCH_WITHOUT_CLAUSE_BODIES = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1:
        case 2:
        case 3: log += 'L'; break;
        default: log += 'D';
      }
      return log;
    }
""")

_SWITCH_WITHOUT_BREAKS = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1: log += 'A';
        case 2: log += 'B';
        case 3: log += 'C';
      }
      return log;
    }
""")

_SWITCH_WITH_RETURNS = inspect.cleandoc("""
    function f(x) {
      switch (x) {
        case 1: return 'A';
        case 2: return 'B';
      }
      return 'Z';
    }
""")

_SWITCH_INSIDE_A_LOOP = inspect.cleandoc("""
    function f() {
      var log = '';
      for (var i = 0; i < 3; i++) {
        switch (i) {
          case 1: log += 'A'; break;
          default: log += 'd';
        }
        log += i;
      }
      return log;
    }
""")

_SWITCH_WITH_A_CONTINUE = inspect.cleandoc("""
    function f() {
      var log = '';
      for (var i = 0; i < 3; i++) {
        switch (i) {
          case 1: continue;
          default: log += 'd';
        }
        log += i;
      }
      return log;
    }
""")

_SWITCH_INSIDE_A_CLAUSE = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1:
          switch (x) {
            case 1: log += 'i'; break;
          }
          log += 'A';
        case 2: log += 'B'; break;
        default: log += 'D';
      }
      return log;
    }
""")

_SWITCH_WITH_A_STATEMENT_BEHIND_IT = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1: log += 'A'; break;
        default: log += 'D';
      }
      log += '!';
      return log;
    }
""")

_SWITCH_DECLARING_IN_A_CLAUSE = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        case 1: var v = 'v'; let l = 'l'; log += v + l;
        case 2: log += typeof v;
      }
      return log;
    }
""")

_SWITCH_WITH_TESTS_THAT_WRITE = inspect.cleandoc("""
    function f(x) {
      var log = '';
      var k = 0;
      switch (x) {
        case (k = 1, x = 99, 0): log += 'A'; break;
        case k: log += 'B'; break;
        case 99: log += 'C'; break;
        default: log += 'D';
      }
      return log;
    }
""")

_SWITCH_WITH_COMPUTED_TESTS = inspect.cleandoc("""
    function f(x) {
      var bump = function (v) { return v + 1; };
      switch (x) {
        case bump(0): return 'A';
        case bump(1): return 'B';
        default: return 'D';
      }
    }
""")

_SWITCH_OVER_STRINGS = inspect.cleandoc("""
    function f(x) {
      switch (x) {
        case 'a': return 'alpha';
        case 'b': return 'beta';
        default: return 'other';
      }
    }
""")

_SWITCH_THROWING_IN_A_CLAUSE_BODY = inspect.cleandoc("""
    function f(x) {
      try {
        switch (x) {
          case 1: throw 'boom';
          default: return 'D';
        }
      } catch (e) {
        return e;
      }
    }
""")

_SWITCH_WITH_TWO_DEFAULTS = inspect.cleandoc("""
    function f(x) {
      var log = '';
      switch (x) {
        default:
          log += 'D';
        case 1:
          log += 'A';
          break;
        default:
          log += 'E';
      }
      return log;
    }
""")

_EVERY_KIND_OF_DISCRIMINANT = {
    '1'      : 'n',
    "'1'"    : 's',
    'true'   : 'b',
    'null'   : 'z',
    'void 0' : 'u',
    ''       : 'u',
    '0 / 0'  : 'D',
    '-0'     : 'o',
    'false'  : 'D',
    "'0'"    : 'D',
    '[]'     : 'D',
}


class _SwitchProbe(NamedTuple):
    source: str
    answers: dict[str, str]


class _SwitchRun(NamedTuple):
    label: str
    source: str
    argument: str
    result: str


_SWITCH_PROBES: dict[str, _SwitchProbe] = {
    'default_written_last': _SwitchProbe(
        _SWITCH_DEFAULT_LAST, {'1': 'A', '2': 'B', '9': 'D'}
    ),
    'no_default_at_all': _SwitchProbe(
        _SWITCH_DEFAULT_ABSENT, {'1': 'A', '9': ''}
    ),
    'default_written_first': _SwitchProbe(
        _SWITCH_DEFAULT_FIRST, {'2': 'B', '9': 'D'}
    ),
    'default_written_first_without_a_break': _SwitchProbe(
        _SWITCH_DEFAULT_FIRST_OPEN, {'2': 'B', '9': 'DA'}
    ),
    'default_written_between_the_cases': _SwitchProbe(
        _SWITCH_DEFAULT_BETWEEN,
        {'1': 'aAB', '2': 'abB', '3': 'abcC', '9': 'abcD', '0 / 0': 'abcD'},
    ),
    'default_written_between_cases_without_breaks': _SwitchProbe(
        _SWITCH_DEFAULT_BETWEEN_OPEN, {'1': 'ADB', '2': 'B', '9': 'DB'}
    ),
    'default_written_without_a_body': _SwitchProbe(
        _SWITCH_DEFAULT_WITHOUT_A_BODY, {'1': 'A', '3': 'C', '9': 'B'}
    ),
    'default_is_the_only_clause': _SwitchProbe(
        _SWITCH_DEFAULT_ALONE, {'1': 'D'}
    ),
    'no_clauses_at_all': _SwitchProbe(
        _SWITCH_WITHOUT_CLAUSES, {'1': ''}
    ),
    'tests_that_record_being_evaluated': _SwitchProbe(
        _SWITCH_TRACED_TESTS, {'1': 'aA', '2': 'abB', '9': 'abc'}
    ),
    'tests_recorded_behind_a_leading_default': _SwitchProbe(
        _SWITCH_TRACED_BEHIND_DEFAULT, {'2': 'abB', '9': 'abD'}
    ),
    'a_discriminant_that_records_being_evaluated': _SwitchProbe(
        _SWITCH_TRACED_DISCRIMINANT, {'2': 'xabB', '9': 'xab'}
    ),
    'a_throwing_test_written_last': _SwitchProbe(
        _SWITCH_THROWING_LAST_TEST, {'1': 'A', '2': 'TypeError', '9': 'TypeError'}
    ),
    'a_throwing_test_written_behind_the_default': _SwitchProbe(
        _SWITCH_THROWING_TEST_BEHIND_DEFAULT, {'1': 'A', '9': 'TypeError'}
    ),
    'a_throwing_discriminant': _SwitchProbe(
        _SWITCH_THROWING_DISCRIMINANT, {'1': 'TypeError'}
    ),
    'a_case_for_every_kind_of_value': _SwitchProbe(
        _SWITCH_OVER_EVERY_KIND_OF_CASE, _EVERY_KIND_OF_DISCRIMINANT
    ),
    'an_object_discriminant': _SwitchProbe(
        _SWITCH_OVER_AN_OBJECT, {'': 'O'}
    ),
    'two_cases_with_the_same_test': _SwitchProbe(
        _SWITCH_WITH_EQUAL_TESTS, {'1': 'A'}
    ),
    'cases_written_without_bodies': _SwitchProbe(
        _SWITCH_WITHOUT_CLAUSE_BODIES, {'1': 'L', '2': 'L', '3': 'L', '9': 'D'}
    ),
    'cases_written_without_breaks': _SwitchProbe(
        _SWITCH_WITHOUT_BREAKS, {'1': 'ABC', '3': 'C', '9': ''}
    ),
    'cases_that_return': _SwitchProbe(
        _SWITCH_WITH_RETURNS, {'2': 'B', '3': 'Z'}
    ),
    'a_switch_inside_a_loop': _SwitchProbe(
        _SWITCH_INSIDE_A_LOOP, {'': 'd0A1d2'}
    ),
    'a_continue_inside_a_clause': _SwitchProbe(
        _SWITCH_WITH_A_CONTINUE, {'': 'd0d2'}
    ),
    'a_switch_inside_a_clause': _SwitchProbe(
        _SWITCH_INSIDE_A_CLAUSE, {'1': 'iAB'}
    ),
    'a_statement_written_behind_the_switch': _SwitchProbe(
        _SWITCH_WITH_A_STATEMENT_BEHIND_IT, {'1': 'A!', '9': 'D!'}
    ),
    'declarations_written_inside_a_clause': _SwitchProbe(
        _SWITCH_DECLARING_IN_A_CLAUSE, {'1': 'vlstring', '2': 'undefined'}
    ),
    'tests_that_write_what_a_later_test_reads': _SwitchProbe(
        _SWITCH_WITH_TESTS_THAT_WRITE, {'1': 'B', '9': 'D'}
    ),
    'tests_that_are_computed': _SwitchProbe(
        _SWITCH_WITH_COMPUTED_TESTS, {'1': 'A', '2': 'B', '9': 'D'}
    ),
    'a_dispatch_over_strings': _SwitchProbe(
        _SWITCH_OVER_STRINGS, {"'a'": 'alpha', "'b'": 'beta', "'z'": 'other'}
    ),
    'a_throw_inside_a_clause_body': _SwitchProbe(
        _SWITCH_THROWING_IN_A_CLAUSE_BODY, {'1': 'boom', '9': 'D'}
    ),
}


def _switch_runs() -> list[_SwitchRun]:
    return [
        _SwitchRun(F'{name}({argument})', probe.source, argument, result)
        for name, probe in _SWITCH_PROBES.items()
        for argument, result in probe.answers.items()
    ]


class TestInterpreterSwitchStatement(TestJsDeobfuscator):
    """
    A `switch` evaluates its case tests in the order they are written, including those written
    behind `default`, and takes `default` only once every test has missed.
    """

    def test_switch_folds_to_what_the_clauses_it_runs_produce(self):
        for run in _switch_runs():
            with self.subTest(run.label):
                self.assertEqual(
                    F"var x = '{run.result}';",
                    self._evaluate(F'{run.source}\nvar x = f({run.argument});'),
                )

    @requires_node
    def test_node_produces_every_pinned_switch_result(self):
        runs = _switch_runs()
        values = completion_values([F'{run.source}\nf({run.argument});' for run in runs])
        self.assertEqual(
            {run.label: json.dumps(run.result) for run in runs},
            dict(zip([run.label for run in runs], values)),
        )

    def test_a_switch_with_two_default_clauses_folds_to_nothing(self):
        source = F'{_SWITCH_WITH_TWO_DEFAULTS}\nvar x = f(9);'
        self.assertEqual(source, self._evaluate(source))

    @requires_node
    def test_node_refuses_a_switch_with_two_default_clauses(self):
        self.assertEqual(
            ['throw SyntaxError'],
            completion_values([F'{_SWITCH_WITH_TWO_DEFAULTS}\nf(9);']),
        )


class TestAStringDenotingNothingIsIrreducible(TestJsDeobfuscator):

    def test_a_join_reading_a_string_that_denotes_nothing_is_left_standing(self):
        source = inspect.cleandoc(
            F"""
            function f() {{
              return ["a", "{chr(92)}xZZ"].join("-");
            }}
            var x = f();
            """
        )
        self.assertEqual(source, self._evaluate(source))

    def test_a_well_formed_join_beside_it_still_folds(self):
        self.assertEqual("var x = 'a-b';", self._fold('["a", "b"].join("-")'))


class TestInterpreterTrustVerdictBoundaries(TestJsDeobfuscator):

    @requires_node
    def test_a_catch_binding_below_a_folded_call_still_refuses_the_shadowed_method_call(self):
        source = inspect.cleandoc(
            """
            function f() {
              var out = Math.floor(1.5);
              try {
                throw { floor: function () { return 9; } };
              } catch (Math) {
                out += Math.floor(2.5);
              }
              return out;
            }
            var x = f();
            console.log(x);
            """
        )
        self.assertEqual(('10\n', None), behavior(source))
        self.assertEqual(('10\n', None), behavior(folded(source, strict=False)))

    def test_a_static_object_method_call_folds_every_time_it_is_asked(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a = Math.floor(1.5);
              var b = Math.floor(2.5);
              return a + b;
            }
            var x = f();
            """
        )
        self.assertEqual('var x = 3;', self._evaluate(source))


A_MATCH_REPLACED_BY_WHAT_A_FUNCTION_RETURNS = {
    inspect.cleandoc("""
        function fn() { return "X"; }
        function f() { return "abc".replace("b", fn); }
        console.log(f());
    """): 'aXc\n',
    inspect.cleandoc("""
        function f() { return "abab".replaceAll("b", () => "X"); }
        console.log(f());
    """): 'aXaX\n',
    inspect.cleandoc("""
        function f() { return "abc".replace("b", function (m) { return m.toUpperCase(); }); }
        console.log(f());
    """): 'aBc\n',
}


@requires_node
class TestAReplacementFunctionIsCalledRatherThanConverted(TestJsDeobfuscator):

    def test_each_program_prints_what_the_function_returns(self):
        each_program_still_prints(self, A_MATCH_REPLACED_BY_WHAT_A_FUNCTION_RETURNS)


def _deobfuscated_by_either_model(source: str) -> dict[bool, str]:
    return {strict: folded(source, strict=strict) for strict in (False, True)}


class TestABuiltInRefusesAStringLongerThanAnyTheEngineFoldsBeforeBuildingIt(TestJsDeobfuscator):

    def test_repeat_and_either_pad(self):
        rows = {
            'repeat': ('x', 'repeat', [40000000.0]),
            'padStart': ('x', 'padStart', [40000000.0]),
            'padEnd': ('x', 'padEnd', [40000000.0, 'ab']),
        }
        answers = {}
        for label, (receiver, method, arguments) in rows.items():
            builtin = registered_builtin((str, method), HostEnvironment.universal)
            assert builtin is not None
            tracemalloc.start()
            try:
                try:
                    builtin.function(receiver, arguments)
                except InterpreterError:
                    refused = True
                else:
                    refused = False
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            answers[label] = (refused, peak < 10_000_000)
        self.assertEqual(answers, {label: (True, True) for label in rows})

    def test_a_join_and_either_replace_built_from_shorter_strings(self):
        long = 'x' * 999_999
        rows = {
            'join': (list, ['a'] * 30, 'join', [long]),
            'replace': (str, 'x' * 5000, 'replace', ['x', "$'" * 5000]),
            'replaceAll': (str, 'a' * 30, 'replaceAll', ['a', long]),
        }
        answers = {}
        for label, (kind, receiver, method, arguments) in rows.items():
            builtin = registered_builtin((kind, method), HostEnvironment.universal)
            assert builtin is not None
            tracemalloc.start()
            try:
                try:
                    builtin.function(receiver, arguments)
                except InterpreterError:
                    refused = True
                else:
                    refused = False
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            answers[label] = (refused, peak < 10_000_000)
        self.assertEqual(answers, {label: (True, True) for label in rows})

    def test_a_text_that_is_too_long_in_code_units_but_not_in_code_points(self):
        builtin = registered_builtin((str, 'toUpperCase'), HostEnvironment.universal)
        assert builtin is not None
        deseret_small_long_i = chr(0xD801) + chr(0xDC28)
        with self.assertRaises(InterpreterError):
            builtin.function(deseret_small_long_i * 600_000, [])


class TestAFoldOfAProgramSpellingMoreTextThanAFoldBuildsElsewhere(TestJsDeobfuscator):

    def test_a_text_joined_from_the_literals_of_the_program_is_built(self):
        half = 'x' * 600_000
        source = F"var a = '{half}'; var b = '{half}'; console.log((a + b).length);"
        self.assertEqual(folded(source).splitlines()[-1], 'console.log(1200000);')


@requires_node
class TestAConversionOfAnArrayToATextLongerThanAFoldBuildsIsNoFold(TestJsDeobfuscator):

    def test_each_program_still_prints(self):
        each_program_still_prints(self, {
            "console.log(function () { var s = 'x'.repeat(999999); return +[s, s]; }());": 'NaN\n',
            "console.log(function () { var s = 'x'.repeat(999999); var o = {}; return o[[s, s]]; }());": 'undefined\n',
        })


@requires_node
class TestAFoldOfAValueThatHoldsItselfEnds(TestJsDeobfuscator):

    def test_each_program_still_prints(self):
        each_program_still_prints(self, {
            'var a = function () { var a = [0]; a[0] = a; return a; }(); console.log(a[0] === a);': 'true\n',
            'var o = function () { var o = {}; o.s = o; return o; }(); console.log(o.s === o);': 'true\n',
        })


@requires_node
class TestABuiltInIsFoldedToWhatTheEngineAnswers(TestJsDeobfuscator):

    def test_a_replacement_not_handed_is_the_word_undefined(self):
        rows = (
            "console.log('abc'.replace('a'));",
            "console.log('abc'.replaceAll('a'));",
        )
        self.assertEqual(
            {
                source: {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()}
                for source in rows
            },
            {source: {strict: behavior(source) for strict in (False, True)} for source in rows},
        )

    def test_a_string_the_engine_answers_without_a_range_error_is_not_folded_to_one(self):
        rows = (
            "function f() { try { return ''.repeat(2 ** 40) + 'ok'; } catch (e) { return e.name; } } console.log(f());",
            "function f() { try { return 'abc'.padStart(1e9, ''); } catch (e) { return e.name; } } console.log(f());",
            "function f() { try { return 'abc'.padEnd(Infinity, ''); } catch (e) { return e.name; } } console.log(f());",
            "function f() { try { return ''.repeat(Infinity) + 'ok'; } catch (e) { return e.name; } } console.log(f());",
        )
        self.assertEqual(
            {
                source: {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()}
                for source in rows
            },
            {source: {strict: behavior(source) for strict in (False, True)} for source in rows},
        )

    def test_a_fill_not_handed_is_a_space(self):
        rows = (
            "console.log('abc'.padStart(6, void 0));",
            "console.log('abc'.padEnd(6, void 0));",
        )
        self.assertEqual(
            {
                source: {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()}
                for source in rows
            },
            {source: {strict: behavior(source) for strict in (False, True)} for source in rows},
        )

    def test_an_integer_of_two_to_the_53_or_more_in_a_radix_no_power_of_two_prints_what_the_engine_prints(self):
        source = 'console.log((1e21).toString(36));'
        self.assertEqual(
            {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()},
            {strict: behavior(source) for strict in (False, True)},
        )

    def test_an_integer_of_two_to_the_53_or_more_in_a_radix_that_is_a_power_of_two_is_folded(self):
        self.assertEqual(
            _deobfuscated_by_either_model('console.log((2 ** 60).toString(16));'),
            {strict: "console.log('1000000000000000');" for strict in (False, True)},
        )


@requires_node
class TestAPositionCountedFromTheEndIsReadAsTheEngineReadsIt(TestJsDeobfuscator):

    def test_a_search_a_fill_and_a_substring_starting_before_the_end(self):
        rows = (
            'console.log([3, 1, 2, 3].indexOf(3, -1));',
            'console.log([1, 2, 3].fill(0, -1).join());',
            "console.log('abc'.substr(-5, 2));",
        )
        self.assertEqual(
            {
                source: {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()}
                for source in rows
            },
            {source: {strict: behavior(source) for strict in (False, True)} for source in rows},
        )


@requires_node
class TestAnArgumentPassedAsUndefinedIsReadAsTheEngineReadsIt(TestJsDeobfuscator):

    def test_an_end_a_length_a_depth_and_a_limit_passed_as_undefined(self):
        rows = (
            'console.log("abcdef".slice(1, undefined));',
            'console.log([1, 2, 3, 4].slice(2, undefined).join());',
            'console.log("abcdef".substring(2, undefined));',
            'console.log("abcdef".substr(2, undefined));',
            'console.log([1, 2, 3].fill(0, 1, undefined).join());',
            'console.log("abc".endsWith("c", undefined));',
            'console.log([[1], [2, [3]]].flat(undefined).length);',
            'console.log("abc".split(undefined, 4294967296).length);',
        )
        self.assertEqual(
            {
                source: {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()}
                for source in rows
            },
            {source: {strict: behavior(source) for strict in (False, True)} for source in rows},
        )

    def test_a_helper_slicing_up_to_an_end_its_caller_leaves_out(self):
        source = 'function f(s, a, b) { return s.slice(a, b); } console.log(f("abcdef", 2));'
        self.assertEqual(
            {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()},
            {strict: behavior(source) for strict in (False, True)},
        )

    def test_a_fill_value_left_out(self):
        rows = (
            'console.log(Array(3).fill().map(function (_, i) { return i; }).join());',
            'console.log([1, 2, 3].fill().join());',
        )
        self.assertEqual(
            {
                source: {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()}
                for source in rows
            },
            {source: {strict: behavior(source) for strict in (False, True)} for source in rows},
        )


@requires_node
class TestAFinallyBlockLeavingEarlyAnswersForNoBlockTheInterpreterDidNotRun(TestJsDeobfuscator):

    def test_a_return_from_finally_after_a_block_the_interpreter_cannot_run_to_its_end(self):
        rows = (
            'function k(s) { var r = "x"; try { r = s.replace(/a/g, "b"); } finally { return r; } }'
            ' console.log(k("aaa"));',
            'function k(s) { var r = "x"; try { throw 1; } catch (e) { r = s.replace(/a/g, "b"); }'
            ' finally { return r; } } console.log(k("aaa"));',
            'function k() { var i = 0; try { while (i < 200000) i++; } finally { return i; } }'
            ' console.log(k());',
        )
        self.assertEqual(
            {
                source: {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()}
                for source in rows
            },
            {source: {strict: behavior(source) for strict in (False, True)} for source in rows},
        )


@requires_node
class TestACatchClauseDestructuringTheThrownValueReadsTheNamesItBinds(TestJsDeobfuscator):

    def test_a_name_the_pattern_binds_is_not_read_from_the_function_around_it(self):
        rows = (
            'function k() { var a = 1; try { throw { a: 5 }; } catch ({ a }) { return a; } }'
            ' console.log(k());',
            'function k() { var a = 1; try { throw [5]; } catch ([a]) { return a; } }'
            ' console.log(k());',
        )
        self.assertEqual(
            {
                source: {strict: behavior(output) for strict, output in _deobfuscated_by_either_model(source).items()}
                for source in rows
            },
            {source: {strict: behavior(source) for strict in (False, True)} for source in rows},
        )
