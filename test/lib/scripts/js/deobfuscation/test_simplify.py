from __future__ import annotations

import inspect

from typing import Callable

from test import TestBase, lines_executed, opportunity, skipped_without_pin, todo
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.deobfuscation.test_evaluator import (
    a_function_between_two_edited_ones,
    editing_the_function_around_and_the_one_two_units_deep,
)
from test.lib.scripts.js.differential import each_program_still_prints
from test.lib.scripts.js.node.oracle import behavior, code_units, requires_node
from test.lib.scripts.js.printing import body_replaced, declarator_named, function_named, top_statement_replaced
from test.lib.scripts.js.run import deobfuscate_with_only, folded_expression, lines_of_a_later_run
from test.lib.scripts.keptcheck import KeptAnalysisTest, checks

from refinery.lib.scripts import Expression, Transformer, set_child, set_child_list, tree_version
from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.deobfuscation.constants import JsConstantInlining
from refinery.lib.scripts.js.deobfuscation.helpers import MAX_RESULT_ARRAY_LEN, is_literal
from refinery.lib.scripts.js.deobfuscation import simplify
from refinery.lib.scripts.js.deobfuscation.simplify import JsSimplifications
from refinery.lib.scripts.js.model import (
    JsCallExpression,
    JsClassDeclaration,
    JsExpressionStatement,
    JsFunctionExpression,
    JsIdentifier,
    JsScript,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

_ASTRAL = chr(0x1F600)

_SPANNING = F"'a{_ASTRAL}b'"
"""
A JavaScript string literal whose middle character is above the basic multilingual plane. It is
four code units long and JavaScript indexes it as `a`, a high surrogate, a low surrogate, `b`,
while Python sees three code points, so every offset past the middle character differs by one.
"""


class TestBasicSimplifications(TestJsDeobfuscator):

    def test_string_concat_simple(self):
        self.assertEqual("'ab';", self._simplify("'a' + 'b';"))

    def test_string_concat_nested(self):
        self.assertEqual("'abc';", self._simplify("'a' + 'b' + 'c';"))

    def test_arithmetic_add(self):
        self.assertEqual('5;', self._simplify('2 + 3;'))

    def test_arithmetic_multiply(self):
        self.assertEqual('20;', self._simplify('10 * 2;'))

    def test_arithmetic_subtract(self):
        self.assertEqual('7;', self._simplify('10 - 3;'))

    def test_arithmetic_power(self):
        self.assertEqual('8;', self._simplify('2 ** 3;'))

    def test_arithmetic_modulo(self):
        self.assertEqual('1;', self._simplify('10 % 3;'))

    def test_arithmetic_bitwise_or(self):
        self.assertEqual('7;', self._simplify('5 | 3;'))

    def test_arithmetic_bitwise_and(self):
        self.assertEqual('1;', self._simplify('5 & 3;'))

    def test_arithmetic_bitwise_xor(self):
        self.assertEqual('6;', self._simplify('5 ^ 3;'))

    def test_arithmetic_left_shift(self):
        self.assertEqual('8;', self._simplify('1 << 3;'))

    def test_arithmetic_right_shift(self):
        self.assertEqual('2;', self._simplify('8 >> 2;'))

    def test_arithmetic_unsigned_right_shift(self):
        self.assertEqual('4294967295;', self._simplify('(-1) >>> 0;'))

    def test_string_of_negative_infinity(self):
        self.assertEqual(
            "console.log('-Infinity');", self._simplify('console.log(String(-Infinity));'))

    def test_arithmetic_division_by_zero(self):
        self.assertEqual('1e999;', self._simplify('1 / 0;'))

    def test_arithmetic_zero_divided_by_zero_unchanged(self):
        self.assertEqual('0 / 0;', self._simplify('0 / 0;'))

    def test_tuple_all_literals(self):
        self.assertEqual("'c';", self._simplify("'a', 'b', 'c';"))

    def test_tuple_side_effect_free(self):
        self.assertEqual(inspect.cleandoc("""
            var x = 0;
            'c';
        """), self._simplify(inspect.cleandoc("""
            var x = 0;
            'a', x, 'c';
        """)))

    def test_tuple_with_side_effect(self):
        self.assertEqual("f(), 'c';", self._simplify("'a', f(), 'c';"))

    def test_array_indexing(self):
        self.assertEqual('"b";', self._simplify('["a", "b", "c"][1];'))

    def test_array_indexing_first(self):
        self.assertEqual('"x";', self._simplify('["x", "y"][0];'))

    def test_bracket_to_dot(self):
        self.assertEqual('obj.prop;', self._simplify('obj["prop"];'))

    def test_bracket_non_identifier_unchanged(self):
        self.assertEqual('obj["a-b"];', self._simplify('obj["a-b"];'))

    def test_bracket_reserved_word_to_dot(self):
        self.assertEqual('obj.class;', self._simplify('obj["class"];'))
        self.assertEqual('Array.from(x);', self._simplify('Array["from"](x);'))

    def test_computed_property_key_to_identifier(self):
        self.assertEqual('({ a: 1 });', self._simplify('({ ["a"]: 1 });'))

    def test_computed_getter_key_to_identifier(self):
        self.assertEqual('({ get a() {} });', self._simplify('({ get ["a"]() {} });'))

    def test_computed_setter_key_to_identifier(self):
        self.assertEqual('({ set a(v) {} });', self._simplify('({ set ["a"](v) {} });'))

    def test_computed_accessor_proto_key_to_identifier(self):
        self.assertEqual('({ get __proto__() {} });', self._simplify('({ get ["__proto__"]() {} });'))

    def test_computed_property_non_identifier_left_alone_or_written_as_a_string_key(self):
        self.assertIn(
            self._simplify('({ ["a-b"]: 1 });'),
            (
                '({ ["a-b"]: 1 });',
                '({ "a-b": 1 });',
            ),
        )

    @opportunity
    def test_computed_property_non_identifier_written_as_a_string_key(self):
        self.assertEqual('({ "a-b": 1 });', self._simplify('({ ["a-b"]: 1 });'))

    def test_computed_property_proto_unchanged(self):
        self.assertEqual('({ ["__proto__"]: 1 });', self._simplify('({ ["__proto__"]: 1 });'))

    def test_computed_property_reserved_key_to_identifier(self):
        self.assertEqual('({ class: 1 });', self._simplify('({ ["class"]: 1 });'))

    def test_computed_method_reserved_key_to_identifier(self):
        self.assertEqual('({ return() {} });', self._simplify('({ ["return"]() {} });'))

    def test_paren_unwrap_string(self):
        self.assertEqual('"hello";', self._simplify('("hello");'))

    def test_paren_unwrap_number(self):
        self.assertEqual('42;', self._simplify('(42);'))

    def test_unary_not_zero(self):
        self.assertEqual('true;', self._simplify('!0;'))

    def test_unary_not_one(self):
        self.assertEqual('false;', self._simplify('!1;'))

    def test_typeof_string(self):
        self.assertEqual("'string';", self._simplify('typeof "x";'))

    def test_typeof_number(self):
        self.assertEqual("'number';", self._simplify('typeof 42;'))

    def test_typeof_boolean(self):
        self.assertEqual("'boolean';", self._simplify('typeof true;'))

    def test_unary_negate(self):
        self.assertEqual('-5;', self._simplify('-(5);'))

    def test_unary_plus(self):
        self.assertEqual('5;', self._simplify('+(5);'))

    def test_non_constant_unchanged(self):
        self.assertEqual('a + b;', self._simplify('a + b;'))

    def test_non_constant_member_unchanged(self):
        self.assertEqual('a[b];', self._simplify('a[b];'))

    def test_combined_deobfuscation(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x = 'hello';
                var y = 1;
                """
            ),
            self._simplify('var x = "hel" + "lo"; var y = [1, 2, 3][0];'),
        )

    def test_unescape_hex_space(self):
        self.assertEqual("'hello world';", self._simplify("'hello\\x20world';"))

    def test_unescape_hex_mixed(self):
        self.assertEqual("'AB\\nC';", self._simplify("'A\\x42\\x0a\\x43';"))

    def test_unescape_unicode_short(self):
        self.assertEqual("'Hi';", self._simplify("'\\u0048\\u0069';"))

    def test_unescape_unicode_full(self):
        self.assertEqual("'Hello';", self._simplify("'\\u0048\\u0065\\u006c\\u006c\\u006f';"))

    def test_unescape_unicode_non_ascii(self):
        self.assertEqual("'你好';", self._simplify("'\\u4f60\\u597d';"))

    def test_unescape_preserves_quote(self):
        self.assertEqual("'don\\'t';", self._simplify("'don\\x27t';"))

    def test_unescape_preserves_backslash(self):
        self.assertEqual("'back\\\\slash';", self._simplify("'back\\x5cslash';"))

    def test_split_pipe_to_array(self):
        self.assertEqual("['a', 'b', 'c'];", self._simplify("'a|b|c'['split']('|');"))

    def test_split_dash_separator(self):
        self.assertEqual("['x', 'y'];", self._simplify("'x-y'['split']('-');"))

    def test_split_dot_notation(self):
        self.assertEqual("['a', 'b'];", self._simplify("'a|b'.split('|');"))

    def test_string_slice(self):
        self.assertEqual("'el';", self._simplify("'hello'.slice(1, 3);"))

    def test_string_char_at(self):
        self.assertEqual("'h';", self._simplify("'hello'.charAt(0);"))

    def test_string_to_lower_case(self):
        self.assertEqual("'hello';", self._simplify("'HELLO'.toLowerCase();"))

    def test_string_repeat(self):
        self.assertEqual("'abcabc';", self._simplify("'abc'.repeat(2);"))

    def test_string_replace(self):
        self.assertEqual(
            "'hello there';", self._simplify("'hello world'.replace('world', 'there');"),
        )

    def test_string_substring(self):
        self.assertEqual("'ell';", self._simplify("'hello'.substring(1, 4);"))

    def test_array_index_of(self):
        self.assertEqual("1;", self._simplify("['a', 'b', 'c'].indexOf('b');"))

    def test_array_slice(self):
        self.assertEqual("['b', 'c'];", self._simplify("['a', 'b', 'c'].slice(1);"))

    def test_atob(self):
        self.assertEqual("'Hello';", self._simplify("atob('SGVsbG8=');"))

    def test_btoa(self):
        self.assertEqual("'SGVsbG8=';", self._simplify("btoa('Hello');"))

    def test_unescape(self):
        self.assertEqual("'Hello';", self._simplify("unescape('%48%65%6C%6C%6F');"))

    def test_number_conversion(self):
        self.assertEqual("42;", self._simplify("Number('42');"))

    def test_json_parse_string(self):
        self.assertEqual("'hello';", self._simplify("JSON.parse('\"hello\"');"))

    def test_json_parse_array(self):
        self.assertEqual("[1, 2, 3];", self._simplify("JSON.parse('[1, 2, 3]');"))

    def test_json_parse_object(self):
        self.assertEqual("({ 'a': 1 });", self._simplify("JSON.parse('{\"a\": 1}');"))

    def test_no_fold_variable_receiver(self):
        self.assertEqual("x.slice(1);", self._simplify("x.slice(1);"))

    def test_no_fold_variable_arg(self):
        self.assertEqual("atob(x);", self._simplify("atob(x);"))

    def test_no_fold_unknown_method(self):
        self.assertEqual("'hello'.unknownMethod();", self._simplify("'hello'.unknownMethod();"))

    def test_no_fold_length_as_callable(self):
        self.assertEqual("'hello'.length();", self._simplify("'hello'.length();"))

    def test_no_fold_void_with_side_effect(self):
        self.assertEqual("atob(void f());", self._simplify("atob(void f());"))

    def test_array_index_of_boolean_strict(self):
        self.assertEqual("-1;", self._simplify("[1, 2].indexOf(true);"))

    def test_array_includes_boolean_strict(self):
        self.assertEqual("false;", self._simplify("[1].includes(true);"))

    def test_string_replace_dollar_match(self):
        self.assertEqual("'[a]bc';", self._simplify("'abc'.replace('a', '[$&]');"))

    def test_string_replace_dollar_escape(self):
        self.assertEqual("'$bc';", self._simplify("'abc'.replace('a', '$$');"))

    def test_math_max_with_nan_string(self):
        self.assertEqual("0 / 0;", self._simplify("Math.max(5, 'abc');"))

    def test_number_empty_array(self):
        self.assertEqual("0;", self._simplify("Number([]);"))

    def test_number_single_element_array(self):
        self.assertEqual("5;", self._simplify("Number([5]);"))

    def test_number_underscore_string_is_nan(self):
        self.assertEqual("0 / 0;", self._simplify("Number('1_000');"))

    def test_no_fold_json_parse_infinity(self):
        self.assertEqual("JSON.parse('Infinity');", self._simplify("JSON.parse('Infinity');"))


class TestDeadCodeElimination(TestJsDeobfuscator):

    def test_ternary_true(self):
        self.assertEqual(
            "var x = 'a';",
            self._simplify("var x = true ? 'a' : 'b';"),
        )

    def test_ternary_false(self):
        self.assertEqual(
            "var x = 'b';",
            self._simplify("var x = false ? 'a' : 'b';"),
        )


class TestExtendedOperatorFolding(TestJsDeobfuscator):

    def test_strict_equality_true(self):
        self.assertEqual('true;', self._simplify("'abc' === 'abc';"))

    def test_strict_equality_false(self):
        self.assertEqual('false;', self._simplify("'abc' === 'xyz';"))

    def test_strict_inequality(self):
        self.assertEqual('true;', self._simplify("'abc' !== 'xyz';"))

    def test_number_strict_equality(self):
        self.assertEqual('true;', self._simplify('42 === 42;'))

    def test_less_than_numbers(self):
        self.assertEqual('true;', self._simplify('3 < 5;'))

    def test_greater_equal_numbers(self):
        self.assertEqual('true;', self._simplify('5 >= 5;'))

    def test_less_than_strings(self):
        self.assertEqual('true;', self._simplify("'abc' < 'abd';"))

    def test_greater_than_numbers_false(self):
        self.assertEqual('false;', self._simplify('3 > 5;'))

    def test_less_equal_numbers(self):
        self.assertEqual('false;', self._simplify('7 <= 3;'))

    def test_loose_equality_same_type(self):
        self.assertEqual('true;', self._simplify('42 == 42;'))

    def test_loose_inequality_same_type(self):
        self.assertEqual('true;', self._simplify("'a' != 'b';"))

    def test_null_equality(self):
        self.assertEqual('true;', self._simplify('null == null;'))

    def test_logical_and_truthy_left(self):
        self.assertEqual("'world';", self._simplify("'hello' && 'world';"))

    def test_logical_and_falsy_left(self):
        self.assertEqual('0;', self._simplify("0 && 'world';"))

    def test_logical_or_truthy_left(self):
        self.assertEqual("'hello';", self._simplify("'hello' || 'world';"))

    def test_logical_or_falsy_left(self):
        self.assertEqual("'fallback';", self._simplify("'' || 'fallback';"))

    def test_nullish_coalescing_null(self):
        self.assertEqual("'default';", self._simplify("null ?? 'default';"))

    def test_nullish_coalescing_value(self):
        self.assertEqual('42;', self._simplify("42 ?? 'default';"))

    def test_bitwise_not_zero(self):
        self.assertEqual('-1;', self._simplify('~0;'))

    def test_bitwise_not_negative_one(self):
        self.assertEqual('0;', self._simplify('~(-1);'))

    def test_logical_not_true(self):
        self.assertEqual('false;', self._simplify('!true;'))

    def test_logical_not_false(self):
        self.assertEqual('true;', self._simplify('!false;'))

    def test_logical_not_null(self):
        self.assertEqual('true;', self._simplify('!null;'))

    def test_logical_not_empty_string(self):
        self.assertEqual('true;', self._simplify("!'';"))

    def test_logical_not_nonempty_string(self):
        self.assertEqual('false;', self._simplify("!'hello';"))

    def test_logical_not_undefined(self):
        self.assertEqual('true;', self._simplify('!undefined;'))

    def test_logical_not_empty_array(self):
        self.assertEqual('false;', self._simplify('![];'))

    def test_double_bang_array(self):
        self.assertEqual('true;', self._simplify('!![];'))

    def test_parseint_fold(self):
        self.assertEqual('3379;', self._simplify("parseInt('3379kkQfix');"))

    def test_parseint_no_leading_digits_folds_to_the_not_a_number_it_names(self):
        self.assertEqual('0 / 0;', self._simplify("parseInt('abc');"))

    def test_parseint_hex_radix_folded(self):
        self.assertEqual('255;', self._simplify("parseInt('0xFF', 16);"))

    def test_parseint_binary_radix(self):
        self.assertEqual('2;', self._simplify("parseInt('10', 2);"))

    def test_parseint_unknown_radix_preserved(self):
        self.assertEqual("parseInt('ff', radix);", self._simplify("parseInt('ff', radix);"))

    def test_from_char_code_direct(self):
        self.assertEqual("'GET';", self._simplify('String.fromCharCode(71, 69, 84);'))

    def test_nullish_coalescing_undefined(self):
        self.assertEqual("'default';", self._simplify("undefined ?? 'default';"))

    def test_logical_and_undefined(self):
        self.assertEqual('undefined;', self._simplify("undefined && 'world';"))

    def test_logical_or_undefined(self):
        self.assertEqual("'fallback';", self._simplify("undefined || 'fallback';"))


class TestImmediatelyInvokedFunctionInlining(TestJsDeobfuscator):

    def test_iife_inline_comparison(self):
        self.assertEqual(
            'console.log(false);',
            self._deobfuscate("console.log((function(a, b) { return a === b; })('x', 'y'));"),
        )

    def test_iife_inline_nested(self):
        source = (
            "if ((function(a, b) { return a !== b; })('VpDUG', 'ULVFR'))"
            " { live(); } else { dead(); }"
        )
        self.assertEqual('live();', self._deobfuscate(source))

    def test_iife_inline_member_access_arg(self):
        source = "var r = (function(a, b) { return a < b; })(x, y.length);"
        self.assertEqual('var r = x < y.length;', self._simplify(source))

    def test_iife_inline_computed_member_arg(self):
        source = "var r = (function(a, b) { return a <= b; })(arr[0], x);"
        self.assertEqual('var r = arr[0] <= x;', self._simplify(source))

    def test_iife_inline_leaves_param_named_property_key(self):
        source = 'var r = (function(a, b) { return b.a; })(1, obj);'
        self.assertEqual('var r = obj.a;', self._simplify(source))

    def test_iife_inline_substitutes_computed_property(self):
        source = 'var r = (function(a, b) { return b[a]; })(0, arr);'
        self.assertEqual('var r = arr[0];', self._simplify(source))

    def test_iife_returning_shadowing_function_keeps_inner_parameter(self):
        source = 'var r = (function(a) { return function(a) { return a; }; })(5);'
        self.assertEqual(inspect.cleandoc("""
            var r = function(a) {
              return a;
            };
        """), self._simplify(source))

    def test_iife_inlines_bare_parameter_return(self):
        source = 'var r = (function(a) { return a; })(7);'
        self.assertEqual('var r = 7;', self._simplify(source))

    def test_iife_declaring_strict_mode_in_strict_code_is_inlined(self):
        source = "'use strict'; var r = function (a, b) { 'use strict'; return a + b; }(1, 2); console.log(r);"
        self.assertEqual("'use strict';\nconsole.log(3);", self._deobfuscate(source))

    @requires_node
    def test_iife_argument_a_body_operation_writes_is_read_where_the_call_read_it(self):
        rows = {
            a_program("""
                var x = 1;
                var o = [function () { x = 2; return 0; }];
                console.log(function (a, b) { return b[0]() + a; }(x, o));
                """): '1\n',
            a_program("""
                var x = 1;
                var o = [function () { x = 2; }];
                console.log(function (a, b) { b[0](); return a; }(x, o));
                """): '1\n',
        }
        each_program_still_prints(self, rows)

    def test_iife_argument_a_function_may_write_is_inlined_into_a_literal_read_before_any_code_runs(self):
        source = 'var x = 1; function g() { x = 2; } console.log(function (a) { return [a, 1]; }(x));'
        self.assertEqual(self._simplify(source), inspect.cleandoc("""
            var x = 1;
            function g() {
              x = 2;
            }
            console.log([x, 1]);
        """))

    def test_iife_argument_an_imported_name_stays_where_the_body_runs_code_before_reading_it(self):
        source = "import { n, inc } from './m'; console.log(function (a, b) { return b() + a; }(n, inc));"
        options = DeobfuscationOptions(execution=ExecutionModel.module)
        self.assertEqual(self._run_transformer(source, JsSimplifications, options), inspect.cleandoc("""
            import { n, inc } from './m';
            console.log(function(a, b) {
              return b() + a;
            }(n, inc));
        """))

    def test_iife_argument_whose_read_may_throw_stays_where_the_body_runs_code_before_reading_it(self):
        source = 'console.log(function (a, b) { return b() + a; }(x, f)); let x = 1; function f() { return 1; }'
        self.assertEqual(self._simplify(source), inspect.cleandoc("""
            console.log(function(a, b) {
              return b() + a;
            }(x, f));
            let x = 1;
            function f() {
              return 1;
            }
        """))

    @requires_node
    def test_iife_argument_read_past_a_short_circuit_is_read_where_the_call_read_it(self):
        each_program_still_prints(self, {
            a_program("""
                var x = 1;
                console.log(function (a, b) { return b() && a; }(x, function () { x = 2; return 1; }));
                """): '1\n',
        })

    def test_iife_inline_member_arg_landing_as_callee_is_neutralized(self):
        source = (
            'var o = { f: function () { return this === o; } };'
            ' console.log(function (a) { return a; }(o.f)());'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var o = { f: function() {
                  return this === o;
                } };
                console.log((0, o.f)());
                """
            ),
            self._simplify(source),
        )

    def test_iife_object_shorthand_substitutes_value_not_property_name(self):
        source = 'var r = (function(a) { return {a}; })(7);'
        self.assertEqual('var r = { a: 7 };', self._simplify(source))

    def test_iife_object_shorthand_substitutes_value_with_nested_scope(self):
        source = 'var r = (function(a) { return [{a}, function() { return a; }]; })(7);'
        self.assertEqual(
            inspect.cleandoc("""
                var r = [{ a: 7 }, function() {
                  return 7;
                }];
            """), self._simplify(source))

    def test_iife_not_inlined_when_parameter_is_assigned(self):
        self.assertEqual(
            inspect.cleandoc("""
                (function(v) {
                  return v = 1;
                })(2);
            """),
            self._simplify('(function (v) { return (v = 1); })(2);'))

    def test_iife_not_inlined_when_parameter_is_compound_assigned(self):
        self.assertEqual(
            inspect.cleandoc("""
                (function(v) {
                  return v += 1;
                })(2);
            """),
            self._simplify('(function (v) { return (v += 1); })(2);'))

    def test_iife_inlined_when_parameter_only_read(self):
        self.assertEqual('2 + 1;', self._simplify('(function (v) { return (v + 1); })(2);'))

    def test_iife_preserves_conditional_effectful_arg(self):
        source = inspect.cleandoc(
            """
            var r = (function(a, b) {
              return a || b;
            })(x, y.z);
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_iife_preserves_reordered_effectful_args(self):
        source = inspect.cleandoc(
            """
            var r = (function(a, b) {
              return b + a;
            })(x.y, z.w);
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_pure_call_argument_used_twice_not_duplicated(self):
        """
        Substituting `p()` for both reads of `x` would call `p` twice, and a call may return a new
        object each time.
        """
        source = inspect.cleandoc(
            """
            function p() {
              return 1;
            }
            var r = (function(x) {
              return x + x;
            })(p());
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_iife_does_not_duplicate_array_argument_used_twice(self):
        source = inspect.cleandoc(
            """
            var r = (function(a) {
              return a === a;
            })([1]);
            """
        )
        self.assertEqual(source, self._simplify(source))


class TestDeadCodeLiteralConditions(TestJsDeobfuscator):

    def test_ternary_zero(self):
        self.assertEqual("var x = 'b';", self._simplify("var x = 0 ? 'a' : 'b';"))

    def test_ternary_nonempty_string(self):
        self.assertEqual("var x = 'a';", self._simplify("var x = 'yes' ? 'a' : 'b';"))

    def test_ternary_undefined(self):
        self.assertEqual("var x = 'b';", self._simplify("var x = undefined ? 'a' : 'b';"))


class TestRegressionBugs(TestJsDeobfuscator):

    def test_bitwise_ops_use_signed_32bit(self):
        cases = [
            ('0xFFFFFFFF | 0', '-1'),
            ('0x80000000 | 0', '-2147483648'),
            ('0x80000000 ^ 0', '-2147483648'),
            ('       1 << 31', '-2147483648'),
        ]
        for expr, expected in cases:
            source = F'var x = {expr};'
            self.assertEqual(
                self._simplify(source),
                F'var x = {expected};',
                F'{expr} should fold to {expected}',
            )

    def test_modulo_uses_truncated_remainder(self):
        self.assertEqual('var x = -1;', self._simplify('var x = (-7) % 3;'))

    def test_split_empty_separator(self):
        self.assertEqual(
            self._simplify('var x = "hello".split("");'),
            "var x = ['h', 'e', 'l', 'l', 'o'];",
        )

    def test_void_0_not_replaced_with_undefined(self):
        source = inspect.cleandoc(
            """
            function f(undefined) {
              return void 0 === undefined;
            }
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_split_empty_sep_emoticon(self):
        self.assertEqual(
            self._simplify("var x = '\U0001f600'.split('');"),
            "var x = ['\\uD83D', '\\uDE00'];",
        )

    def test_negative_zero_literal(self):
        self.assertEqual('var x = -0;', self._simplify('var x = -(0);'))

    def test_zero_times_negative_is_negative_zero(self):
        self.assertEqual('-0;', self._simplify('0 * -5;'))

    def test_negative_times_zero_is_negative_zero(self):
        self.assertEqual('-0;', self._simplify('-3 * 0;'))

    def test_like_signed_zero_product_is_positive_zero(self):
        self.assertEqual('0;', self._simplify('-0 * -5;'))

    def test_positive_zero_product_is_unsigned(self):
        self.assertEqual('0;', self._simplify('0 * 5;'))


class TestParenthesizedExpressionStripping(TestJsDeobfuscator):

    def test_iife_parens_preserved(self):
        source = inspect.cleandoc(
            """
            (function() {
              var x = 1;
              console.log(x);
            })();
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_bare_identifier_parens_stripped(self):
        self.assertEqual('var x = y;', self._simplify('var x = (y);'))


class TestParenthesisPreservation(TestJsDeobfuscator):

    def test_paren_preserved_when_inner_has_lower_precedence(self):
        self.assertEqual('var x = (a | b) & c;', self._simplify('var x = (a | b) & c;'))

    def test_paren_preserved_when_inner_is_ternary_inside_binop(self):
        self.assertEqual(
            'var x = (a ? b : c) + d;',
            self._simplify('var x = (a ? b : c) + d;'),
        )

    def test_paren_dropped_when_inner_has_higher_precedence(self):
        self.assertEqual('var x = a + b * c;', self._simplify('var x = a + (b * c);'))

    def test_paren_dropped_around_primary(self):
        self.assertEqual('var x = a + b;', self._simplify('var x = (a) + (b);'))

    def test_paren_preserved_for_right_side_of_same_precedence(self):
        self.assertEqual('var x = a - (b - c);', self._simplify('var x = a - (b - c);'))

    def test_paren_dropped_for_left_side_of_same_precedence(self):
        self.assertEqual('var x = a - b - c;', self._simplify('var x = (a - b) - c;'))

    def test_paren_preserved_for_conditional_as_ternary_test(self):
        self.assertEqual(
            'var x = (a ? b : c) ? d : e;',
            self._simplify('var x = (a ? b : c) ? d : e;'),
        )

    def test_paren_preserved_for_assignment_as_ternary_test(self):
        self.assertEqual(
            'var x = (a = b) ? c : d;',
            self._simplify('var x = (a = b) ? c : d;'),
        )

    def test_paren_preserved_for_numeric_literal_member_object(self):
        self.assertEqual(
            'var x = (5).toString();',
            self._simplify('var x = (5).toString();'),
        )

    def test_paren_dropped_for_numeric_literal_computed_member(self):
        self.assertEqual('var x = 5[k];', self._simplify('var x = (5)[k];'))

    def test_paren_preserved_for_nested_negation(self):
        self.assertEqual('var x = -(-a);', self._simplify('var x = -(-a);'))

    def test_paren_preserved_for_nested_unary_plus(self):
        self.assertEqual('var x = +(+a);', self._simplify('var x = +(+a);'))

    def test_paren_dropped_for_double_logical_not(self):
        self.assertEqual('var x = !!a;', self._simplify('var x = !(!a);'))

    def test_paren_preserved_for_unary_base_of_exponentiation(self):
        self.assertEqual('var x = (-a) ** b;', self._simplify('var x = (-a) ** b;'))

    def test_paren_preserved_for_call_as_new_callee(self):
        self.assertEqual('var x = new (f())();', self._simplify('var x = new (f())();'))

    def test_paren_preserved_for_logical_as_new_callee(self):
        self.assertEqual('var x = new (a || b)();', self._simplify('var x = new (a || b)();'))

    def test_paren_preserved_for_call_in_new_callee_spine(self):
        self.assertEqual('var x = new (a().b)();', self._simplify('var x = new (a().b)();'))

    def test_paren_dropped_for_member_chain_new_callee(self):
        self.assertEqual('var x = new a.b.c();', self._simplify('var x = new (a.b.c)();'))

    def test_paren_preserved_for_operator_tag_of_tagged_template(self):
        self.assertEqual('var r = (a + b)`x`;', self._simplify('var r = (a + b)`x`;'))

    def test_paren_dropped_for_member_tag_of_tagged_template(self):
        self.assertEqual('var r = a.b`x`;', self._simplify('var r = (a.b)`x`;'))

    def test_paren_preserved_for_operator_class_super(self):
        self.assertEqual(
            'var C = class extends (a + b) {};',
            self._simplify('var C = class extends (a + b) {};'),
        )

    def test_paren_dropped_for_member_class_super(self):
        self.assertEqual(
            'var C = class extends a.b {};',
            self._simplify('var C = class extends (a.b) {};'),
        )

    def test_paren_preserved_for_nullish_under_logical_or(self):
        self.assertEqual('var x = (a ?? b) || c;', self._simplify('var x = (a ?? b) || c;'))

    def test_paren_preserved_for_logical_or_under_nullish(self):
        self.assertEqual('var x = (a || b) ?? c;', self._simplify('var x = (a || b) ?? c;'))

    def test_paren_preserved_for_logical_and_under_nullish(self):
        self.assertEqual('var x = a ?? (b && c);', self._simplify('var x = a ?? (b && c);'))

    def test_paren_dropped_for_nullish_chain(self):
        self.assertEqual('var x = a ?? b ?? c;', self._simplify('var x = (a ?? b) ?? c;'))

    def test_paren_preserved_for_optional_chain_member_object(self):
        self.assertEqual('var x = (a?.b).c;', self._simplify('var x = (a?.b).c;'))

    def test_paren_preserved_for_optional_chain_call_callee(self):
        self.assertEqual('var x = (a?.b)();', self._simplify('var x = (a?.b)();'))

    def test_paren_preserved_for_optional_chain_new_callee(self):
        self.assertEqual('new (a?.b)();', self._simplify('new (a?.b)();'))

    def test_paren_dropped_for_plain_member_chain(self):
        self.assertEqual('var x = a.b.c;', self._simplify('var x = (a.b).c;'))

    def test_paren_preserved_for_prefix_update_as_exponent_left_operand(self):
        self.assertEqual('var x = (++a) ** 2;', self._simplify('var x = (++a) ** 2;'))

    def test_paren_preserved_for_await_as_exponent_left_operand(self):
        source = inspect.cleandoc("""
            async function f() {
              var x = (await a) ** 2;
            }
        """)
        self.assertEqual(source, self._simplify(source))

    def test_paren_preserved_for_destructuring_assignment_statement(self):
        self.assertEqual('({ a } = obj);', self._simplify('({ a } = obj);'))

    def test_paren_preserved_for_prefix_update_in_member_object(self):
        self.assertEqual('(++a).foo;', self._simplify('(++a).foo;'))

    def test_paren_preserved_for_postfix_update_in_member_object(self):
        self.assertEqual('(a++).foo;', self._simplify('(a++).foo;'))

    def test_paren_preserved_for_postfix_update_as_call_callee(self):
        self.assertEqual('(a++)();', self._simplify('(a++)();'))

    def test_paren_preserved_for_optional_tagged_template_as_member_object(self):
        self.assertEqual('var x = (a?.b`s`).c;', self._simplify('var x = (a?.b`s`).c;'))

    def test_paren_preserved_for_optional_chain_as_tagged_template_tag(self):
        self.assertEqual('var x = (a?.b)`s`;', self._simplify('var x = (a?.b)`s`;'))

    def test_paren_dropped_for_plain_tagged_template_as_member_object(self):
        self.assertEqual('var x = a.b`s`.c;', self._simplify('var x = (a.b`s`).c;'))

    def test_paren_preserved_for_sequence_in_conditional_consequent(self):
        self.assertEqual(
            'var x = a ? (f(), g()) : d;',
            self._simplify('var x = a ? (f(), g()) : d;'),
        )

    def test_paren_preserved_for_arrow_in_binary_left(self):
        self.assertEqual('var x = (() => y) + b;', self._simplify('var x = (() => y) + b;'))

    def test_paren_preserved_for_assignment_in_binary_right(self):
        self.assertEqual('var x = a + (b = c);', self._simplify('var x = a + (b = c);'))

    def test_paren_preserved_for_destructuring_assignment_arrow_body(self):
        self.assertEqual('var f = () => ({ a } = obj);', self._simplify('var f = () => ({ a } = obj);'))


class TestGlobalAliasStripping(TestJsDeobfuscator):

    def test_free_name_alias_member_not_stripped(self):
        self.assertEqual('y = globalThis.X;', self._simplify('y = globalThis.X;'))

    def test_guaranteed_global_alias_member_stripped(self):
        self.assertEqual('y = String;', self._simplify('y = globalThis.String;'))

    def test_implicit_global_alias_member_stripped_after_dominating_write(self):
        source = inspect.cleandoc(
            """
            X = 5;
            y = globalThis.X;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                X = 5;
                y = X;
                """
            ),
            self._simplify(source),
        )

    def test_implicit_global_alias_member_not_stripped_before_its_write(self):
        source = inspect.cleandoc(
            """
            f(globalThis.X);
            X = 5;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_implicit_global_alias_member_stripped_inside_a_function_called_after_the_write(self):
        source = inspect.cleandoc(
            """
            X = 5;
            function f() {
              return globalThis.X;
            }
            console.log(f());
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                X = 5;
                function f() {
                  return X;
                }
                console.log(f());
                """
            ),
            self._simplify(source),
        )

    def test_implicit_global_alias_member_stripped_after_a_member_spelled_write(self):
        source = inspect.cleandoc(
            """
            globalThis.X = 5;
            y = globalThis.X;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                globalThis.X = 5;
                y = X;
                """
            ),
            self._simplify(source),
        )

    def test_implicit_global_alias_member_not_stripped_where_a_delete_addresses_the_name(self):
        for spelling in ['delete globalThis.X;', 'delete X;']:
            source = inspect.cleandoc(F"""
                X = 5;
                {spelling}
                y = globalThis.X;
            """)
            with self.subTest(spelling=spelling):
                self.assertEqual(source, self._simplify(source))

    def test_implicit_global_alias_member_not_stripped_where_a_computed_delete_hides_its_base(self):
        source = inspect.cleandoc(
            """
            X = 5;
            delete someObj[k];
            y = globalThis.X;
            """
        )
        self.assertEqual(source, self._simplify(source))
        control = inspect.cleandoc(
            """
            var o = {};
            X = 5;
            delete o[k];
            y = globalThis.X;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var o = {};
                X = 5;
                delete o[k];
                y = X;
                """
            ),
            self._simplify(control),
        )

    def test_implicit_global_alias_member_stripped_after_a_destructuring_write(self):
        source = inspect.cleandoc(
            """
            [X] = [5];
            y = globalThis.X;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                [X] = [5];
                y = X;
                """
            ),
            self._simplify(source),
        )

    def test_implicit_global_alias_member_not_stripped_inside_a_host_entrypoint(self):
        source = inspect.cleandoc(
            """
            var c = 0;
            function f() {
              return globalThis.X;
            }
            if (c) {
              X = 1;
              console.log(f());
            }
            """
        )
        self.assertEqual(
            source,
            self._run_transformer(
                source, JsSimplifications, options=DeobfuscationOptions(entrypoints=('f',))),
        )

    def test_implicit_global_alias_member_not_stripped_where_the_global_object_is_handed_out(self):
        source = inspect.cleandoc(
            """
            function d(o) {
              delete o.X;
            }
            X = 5;
            d(globalThis);
            y = globalThis.X;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_implicit_global_alias_member_not_stripped_where_the_write_is_strict(self):
        source = inspect.cleandoc(
            """
            function s() {
              'use strict';
              X = 5;
            }
            s();
            y = globalThis.X;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_implicit_global_alias_member_not_stripped_under_a_reflection_surface(self):
        source = inspect.cleandoc(
            """
            X = 5;
            eval(c);
            y = globalThis.X;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_implicit_global_alias_member_not_stripped_after_another_realms_write(self):
        source = inspect.cleandoc(
            """
            top.X = 5;
            y = globalThis.X;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_implicit_global_alias_member_after_a_write_through_frames_left_alone_or_stripped(self):
        source = inspect.cleandoc(
            """
            frames.X = 5;
            y = globalThis.X;
            """
        )
        self.assertIn(
            self._simplify(source),
            (
                source,
                inspect.cleandoc(
                    """
                    frames.X = 5;
                    y = X;
                    """
                ),
            ),
        )

    def test_implicit_global_alias_member_not_stripped_after_a_conditional_write(self):
        source = inspect.cleandoc(
            """
            cond && (X = 5);
            y = globalThis.X;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_implicit_global_alias_member_not_stripped_after_a_write_an_empty_finally_returns_past(
        self
    ):
        source = inspect.cleandoc(
            """
            function w() {
              if (cond) {
                X = 5;
                return;
              }
              try {
                g();
              } finally {}
            }
            w();
            y = globalThis.X;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_global_alias_preserved_when_locally_shadowed(self):
        source = inspect.cleandoc(
            """
            function f() {
              var X = 1;
              return globalThis.X;
            }
            """
        )
        self.assertEqual(source, self._simplify(source))

    @opportunity
    def test_global_alias_of_a_script_var_stripped(self):
        source = inspect.cleandoc(
            """
            var X = 1;
            y = globalThis.X;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var X = 1;
                y = X;
                """
            ),
            self._simplify(source),
        )

    def test_host_global_alias_member_not_stripped(self):
        self.assertEqual('y = window.console;', self._simplify('y = window.console;'))

    def test_global_object_existence_guard_folded(self):
        self.assertEqual('var g = globalThis;', self._simplify('var g = globalThis || {};'))

    def test_intrinsic_existence_guard_folded(self):
        self.assertEqual('var s = String;', self._simplify('var s = String || String;'))

    def test_host_alias_existence_guard_not_folded(self):
        self.assertEqual('var g = window || {};', self._simplify('var g = window || {};'))

    def test_falsy_global_existence_guard_answers_from_the_value_not_the_existence(self):
        self.assertEqual('var s = 5;', self._simplify('var s = NaN || 5;'))

    def test_local_global_object_alias_member_stripped(self):
        source = inspect.cleandoc(
            """
            var g = globalThis || {};
            var s = g.String;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var g = globalThis;
                var s = String;
                """
            ),
            self._simplify(source),
        )

    def test_local_global_object_alias_member_before_establishment_not_stripped(self):
        source = inspect.cleandoc(
            """
            var s = g.String;
            var g = globalThis || {};
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var s = g.String;
                var g = globalThis;
                """
            ),
            self._simplify(source),
        )

    def test_local_global_object_alias_member_not_stripped_where_code_built_from_text_may_store_the_name(self):
        source = inspect.cleandoc(
            """
            var e = globalThis;
            Function(payload)();
            console.log(e.String.fromCharCode(72, 105));
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_local_global_object_alias_member_not_stripped_where_a_store_through_it_under_a_computed_key_may_rebind_it(self):
        source = inspect.cleandoc(
            """
            var e = globalThis;
            e[name] = value;
            console.log(e.String.fromCharCode(72, 105));
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_local_global_object_alias_member_not_stripped_where_a_store_on_the_global_object_may_rebind_it(self):
        source = inspect.cleandoc(
            """
            var g = globalThis;
            globalThis[k] = 1;
            console.log(typeof g.String);
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_local_global_object_alias_member_stripped_in_a_function_called_after_the_alias_is_set(self):
        source = inspect.cleandoc(
            """
            var g = globalThis;
            function f() {
              return typeof g.String;
            }
            console.log(f());
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var g = globalThis;
                function f() {
                  return 'function';
                }
                console.log(f());
                """
            ),
            self._simplify(source),
        )

    def test_local_global_object_alias_member_not_stripped_in_a_function_called_before_the_alias_is_set(self):
        source = inspect.cleandoc(
            """
            function f() {
              return typeof g.String;
            }
            console.log(f());
            var g = globalThis;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_in_operator_folds_absent_key_for_established_empty_object(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            var a = 'x' in obj;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var obj = {};
                var a = false;
                """
            ),
            self._simplify(source),
        )

    def test_in_operator_folds_present_key_for_store_before_read(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            obj.x = 1;
            var a = 'x' in obj;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var obj = {};
                obj.x = 1;
                var a = true;
                """
            ),
            self._simplify(source),
        )

    def test_in_operator_not_folded_before_object_initializer_runs(self):
        source = inspect.cleandoc(
            """
            var a = 'x' in obj;
            var obj = {};
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_in_operator_before_a_later_store_left_alone_or_folded_to_false(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            var a = 'x' in obj;
            obj.x = 1;
            """
        )
        self.assertIn(
            self._simplify(source),
            (
                source,
                inspect.cleandoc(
                    """
                    var obj = {};
                    var a = false;
                    obj.x = 1;
                    """
                ),
            ),
        )

    @opportunity
    def test_in_operator_before_a_later_store_folded_to_false(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            var a = 'x' in obj;
            obj.x = 1;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var obj = {};
                var a = false;
                obj.x = 1;
                """
            ),
            self._simplify(source),
        )

    def test_in_operator_after_a_key_deleted_before_read_left_alone_or_folded_to_false(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            obj.x = 1;
            delete obj.x;
            var a = 'x' in obj;
            """
        )
        self.assertIn(
            self._simplify(source),
            (
                source,
                inspect.cleandoc(
                    """
                    var obj = {};
                    obj.x = 1;
                    delete obj.x;
                    var a = false;
                    """
                ),
            ),
        )

    @opportunity
    def test_in_operator_after_a_key_deleted_before_read_folded_to_false(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            obj.x = 1;
            delete obj.x;
            var a = 'x' in obj;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var obj = {};
                obj.x = 1;
                delete obj.x;
                var a = false;
                """
            ),
            self._simplify(source),
        )

    def test_in_operator_finds_no_prototype_on_an_arrow_or_an_async_function(self):
        for function in ('() => 1', 'async function() {}'):
            with self.subTest(function=function):
                self.assertEqual(
                    F'var f = {function};\nvar a = false;',
                    self._simplify(F"var f = {function}; var a = 'prototype' in f;"),
                )

    def test_in_operator_finds_a_prototype_on_a_generator_function(self):
        self.assertEqual(
            'var f = function*() {};\nvar a = true;',
            self._simplify("var f = function*() {}; var a = 'prototype' in f;"),
        )

    def test_in_operator_finds_a_length_on_an_arrow_function(self):
        self.assertEqual(
            'var f = () => 1;\nvar a = true;',
            self._simplify("var f = () => 1; var a = 'length' in f;"),
        )

    def test_delete_of_a_key_no_other_read_spells_is_dropped_where_another_read_is_under_a_number(self):
        source = inspect.cleandoc(
            """
            function f() {
              var o = { a: 1, 1: 2 };
              delete o.a;
              return o[1];
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var o = { a: 1, 1: 2 };
                  true;
                  return o[1];
                }
                """
            ),
            self._simplify(source),
        )

    def test_delete_of_an_element_an_array_method_reads_is_kept(self):
        for call in [
            'a.at(1)',
            'a.includes(2)',
            'a.indexOf(2)',
            "a.join('-')",
            'a.lastIndexOf(2)',
            'a.slice(0)',
        ]:
            source = inspect.cleandoc(
                F"""
                var a = [1, 2, 3];
                delete a['1'];
                console.log({call});
                """
            )
            with self.subTest(call=call):
                self.assertEqual(source, self._simplify(source))

    def test_delete_of_the_length_of_an_array_answers_false_in_sloppy_code(self):
        source = inspect.cleandoc(
            """
            var a = [1, 2, 3];
            console.log(delete a.length);
            """
        )
        self.assertEqual(
            self._simplify(source),
            inspect.cleandoc(
                """
                var a = [1, 2, 3];
                console.log(false);
                """
            ),
        )

    def test_delete_of_the_length_of_an_array_is_kept_in_strict_code(self):
        source = inspect.cleandoc(
            """
            'use strict';
            var a = [1, 2, 3];
            console.log(delete a.length);
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_delete_of_a_key_a_getter_reads_through_this_is_kept(self):
        source = inspect.cleandoc(
            """
            var o = {
              x: 1,
              get y() {
                return this.x;
              }
            };
            delete o['x'];
            console.log(o.y);
            """
        )
        self.assertIn('delete o.x;', self._simplify(source))

    def test_global_alias_preserved_when_shadowed_by_param(self):
        source = inspect.cleandoc(
            """
            function f(X) {
              return globalThis.X;
            }
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_global_alias_preserved_when_shadowed_by_catch_param(self):
        source = inspect.cleandoc(
            """
            try {
              f();
            } catch (X) {
              y = globalThis.X;
            }
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_global_alias_preserved_when_shadowed_by_destructuring(self):
        source = inspect.cleandoc(
            """
            function f() {
              var { X } = obj;
              return globalThis.X;
            }
            """
        )
        self.assertEqual(source, self._simplify(source))

    @opportunity
    def test_global_alias_of_a_script_var_bound_by_destructuring_stripped(self):
        source = inspect.cleandoc(
            """
            var { X } = obj;
            y = globalThis.X;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var { X } = obj;
                y = X;
                """
            ),
            self._simplify(source),
        )

    def test_global_alias_preserved_when_shadowed_by_class(self):
        source = inspect.cleandoc(
            """
            class X {}
            y = globalThis.X;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_shadowed_base_via_param_not_stripped(self):
        source = inspect.cleandoc(
            """
            function f(self) {
              return self.foo;
            }
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_shadowed_base_via_var_not_stripped(self):
        source = inspect.cleandoc(
            """
            var self = obj;
            y = self.foo;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_const_aliased_base_not_stripped(self):
        source = inspect.cleandoc(
            """
            const w = window;
            y = w.foo;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_free_name_alias_member_in_argument_not_stripped(self):
        self.assertEqual('f(globalThis.X);', self._simplify('f(globalThis.X);'))

    def test_global_alias_not_stripped_from_call_callee(self):
        self.assertEqual('window.foo();', self._simplify('window.foo();'))

    def test_alias_eval_callee_not_de_indirected(self):
        self.assertEqual("window.eval('x');", self._simplify("window.eval('x');"))


class TestMembershipOverAWrittenPrototypeChain(TestJsDeobfuscator):

    def test_absent_key_over_a_function_folds_to_false_only_while_its_chain_lacks_it(self):
        untouched = inspect.cleandoc(
            """
            function g() {}
            var a = 'zz' in g;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function g() {}
                var a = false;
                """
            ),
            self._simplify(untouched),
        )
        written = inspect.cleandoc(
            """
            Object.prototype.zz = 'X';
            function g() {}
            var a = 'zz' in g;
            """
        )
        self.assertIn(
            self._simplify(written),
            (
                written,
                inspect.cleandoc(
                    """
                    Object.prototype.zz = 'X';
                    function g() {}
                    var a = true;
                    """
                ),
            ),
        )

    def test_absent_key_over_a_class_folds_to_false_only_while_its_chain_lacks_it(self):
        untouched = inspect.cleandoc(
            """
            class C {}
            var a = 'zz' in C;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                class C {}
                var a = false;
                """
            ),
            self._simplify(untouched),
        )
        written = inspect.cleandoc(
            """
            Object.prototype.zz = 'X';
            class C {}
            var a = 'zz' in C;
            """
        )
        self.assertIn(
            self._simplify(written),
            (
                written,
                inspect.cleandoc(
                    """
                    Object.prototype.zz = 'X';
                    class C {}
                    var a = true;
                    """
                ),
            ),
        )

    def test_absent_key_over_an_object_literal_folds_to_false_only_while_its_chain_lacks_it(self):
        untouched = inspect.cleandoc(
            """
            var obj = {};
            var a = 'zz' in obj;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var obj = {};
                var a = false;
                """
            ),
            self._simplify(untouched),
        )
        written = inspect.cleandoc(
            """
            Object.prototype.zz = 'X';
            var obj = {};
            var a = 'zz' in obj;
            """
        )
        self.assertIn(
            self._simplify(written),
            (
                written,
                inspect.cleandoc(
                    """
                    Object.prototype.zz = 'X';
                    var obj = {};
                    var a = true;
                    """
                ),
            ),
        )

    def test_absent_key_over_an_object_literal_folds_past_a_write_to_another_chain(self):
        source = inspect.cleandoc(
            """
            Array.prototype.qq = 'X';
            var obj = {};
            var a = 'zz' in obj;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                Array.prototype.qq = 'X';
                var obj = {};
                var a = false;
                """
            ),
            self._simplify(source),
        )


A_KEY_AN_OBJECT_GAINS_OTHERWISE = {
    a_program("""
        var o = {};
        function init(t) { t.k = 1; }
        init(o);
        console.log("k" in o);
        """): 'true\n',
    a_program("""
        var o = {};
        Object.assign(o, { k: 1 });
        console.log("k" in o);
        """): 'true\n',
    a_program("""
        var o = {};
        var p = o;
        p.k = 1;
        console.log("k" in o);
        """): 'true\n',
    a_program("""
        var o = {};
        o.set = function () { this.k = 1; };
        o.set();
        console.log("k" in o);
        """): 'true\n',
    a_program("""
        function o() {}
        function init(t) { t.k = 1; }
        init(o);
        console.log("k" in o);
        """): 'true\n',
    a_program("""
        function f() { var o = {}; Object.defineProperty(o, "k", { value: 1 }); return "k" in o; }
        console.log(f());
        """): 'true\n',
    a_program("""
        var o = {};
        for (o.k in { a: 1 }) ;
        console.log("k" in o);
        """): 'true\n',
    a_program("""
        var o = {};
        o.k++;
        console.log("k" in o);
        """): 'true\n',
    a_program("""
        var o = {};
        [o.k] = [1];
        console.log("k" in o);
        """): 'true\n',
    a_program("""
        var o = {};
        o.k &&= 1;
        console.log("k" in o);
        """): 'false\n',
    a_program("""
        function g() { var o = {}; o.k &&= 1; return "k" in o; }
        console.log(g());
        """): 'false\n',
}


class TestMembershipOverAnObjectGainingAKeyOtherwiseIsLeftStanding(TestJsDeobfuscator):

    @requires_node
    def test_node_prints_the_same_about_each_key_gained_otherwise(self):
        each_program_still_prints(self, A_KEY_AN_OBJECT_GAINS_OTHERWISE)

    def test_an_absent_key_folds_over_reads_and_other_tests(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            var a = 'x' in obj;
            var b = 'y' in obj;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var obj = {};
                var a = false;
                var b = false;
                """
            ),
            self._simplify(source),
        )

    def test_an_absent_key_is_not_folded_for_an_object_handed_to_a_call(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            init(obj);
            var a = 'x' in obj;
            """
        )
        self.assertEqual(source, self._simplify(source))

    def test_a_key_stored_under_a_number_is_present_once_the_store_has_run(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            obj[1] = 2;
            var a = '1' in obj;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var obj = {};
                obj[1] = 2;
                var a = true;
                """
            ),
            self._simplify(source),
        )


A_PROTOTYPE_AN_OBJECT_REPLACES_OR_HANDS_OUT = {
    a_program("""
        var o = {};
        o.__proto__ = null;
        console.log("toString" in o);
        """): 'false\n',
    a_program("""
        var o = {};
        Object.setPrototypeOf(o, null);
        console.log("toString" in o);
        """): 'false\n',
    a_program("""
        function f() { var o = {}; o.__proto__.k = 1; return "k" in o; }
        console.log(f());
        """): 'true\n',
    a_program("""
        function f(k) { var o = {}; o[k].z = 1; return "z" in o; }
        console.log(f("__proto__"));
        """): 'true\n',
}


class TestMembershipOverAReplacedOrHandedOutPrototypeIsLeftStanding(TestJsDeobfuscator):

    @requires_node
    def test_node_prints_the_same_about_each_prototype_replaced_or_handed_out(self):
        each_program_still_prints(self, A_PROTOTYPE_AN_OBJECT_REPLACES_OR_HANDS_OUT)

    def test_an_inherited_key_after_a_null_prototype_left_alone_or_folded_to_false(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            obj.__proto__ = null;
            var a = 'toString' in obj;
            """
        )
        self.assertIn(
            self._simplify(source),
            (
                source,
                inspect.cleandoc(
                    """
                    var obj = {};
                    obj.__proto__ = null;
                    var a = false;
                    """
                ),
            ),
        )

    def test_a_key_written_into_the_prototype_of_an_object_left_alone_or_folded_to_true(self):
        source = inspect.cleandoc(
            """
            var obj = {};
            obj.__proto__.x = 1;
            var a = 'x' in obj;
            """
        )
        self.assertIn(
            self._simplify(source),
            (
                source,
                inspect.cleandoc(
                    """
                    var obj = {};
                    obj.__proto__.x = 1;
                    var a = true;
                    """
                ),
            ),
        )


class TestCalleeSequencePreserved(TestJsDeobfuscator):

    def test_sequence_folded_in_statement_position(self):
        self.assertEqual('x;', self._simplify('(0, x);'))

    def test_sequence_callee_not_collapsed_for_indirect_eval(self):
        self.assertEqual("(0, eval)('x');", self._simplify("(0, eval)('x');"))

    def test_sequence_callee_not_collapsed_for_method_receiver(self):
        self.assertEqual('(0, o.m)();', self._simplify('(0, o.m)();'))

    def test_sequence_callee_collapsed_for_plain_identifier(self):
        self.assertEqual('f(x);', self._simplify('(0, f)(x);'))

    def test_sequence_callee_not_collapsed_for_a_name_in_a_with_body(self):
        """
        In a `with` body, a bare call `f()` that finds `f` on the object passes that object as
        `this`; `(0, f)()` passes none.
        """
        self.assertEqual(inspect.cleandoc("""
            with (o) {
              (0, f)();
            }
        """), self._simplify('with (o) { (0, f)(); }'))
        self.assertEqual(
            inspect.cleandoc("""
                with (o) {
                  g(function() {
                    (0, f)();
                  });
                }
            """),
            self._simplify('with (o) { g(function () { (0, f)(); }); }'),
        )

    def test_an_inlined_callee_in_a_with_body_is_reached_without_a_receiver(self):
        self.assertEqual(
            inspect.cleandoc("""
                with (o) {
                  (0, f)();
                }
            """),
            self._simplify('with (o) { (function (g) { return g; })(f)(); }'),
        )

    def test_sequence_callee_collapsed_for_a_name_in_a_with_object(self):
        self.assertEqual('with (f()) {}', self._simplify('with ((0, f)()) {}'))

    @requires_node
    def test_node_agrees_on_the_receiver_of_a_name_called_in_a_with_body(self):
        for source in [
            'var o = { f: function () { return this === o; } }; with (o) { console.log((0, f)()); }',
            'var o = { f: function () { return this === o; } }; with (o) { console.log((1 ? f : 0)()); }',
            'var o = { f: function () { return this === o; } }; with (o) { console.log((0 || f)()); }',
            'var o = { f: function () { return this === o; } }; with (o) { console.log((0, f)`x`); }',
            'var o = { f: function () { return this === o; } }; with (o) { console.log((function (g) { return g; })(f)()); }',
        ]:
            with self.subTest(source=source):
                self.assertEqual(
                    (behavior(source), behavior(self._simplify(source))),
                    (('false\n', None), ('false\n', None)),
                )


@requires_node
class TestASequenceOperandThatMayThrowIsKept(TestJsDeobfuscator):

    def test_a_throwing_operand_is_kept_at_the_head_of_a_statement(self):
        self.assertEqual(
            behavior(self._simplify('missing, console.log(1);')),
            ('', 'ReferenceError'),
        )

    def test_a_throwing_operand_is_kept_inside_a_call_argument(self):
        self.assertEqual(
            behavior(self._simplify('console.log((missing, 1));')),
            ('', 'ReferenceError'),
        )

    def test_a_resolved_operand_is_still_dropped(self):
        self.assertEqual(
            inspect.cleandoc("""
                var x = 1;
                console.log(1);
            """),
            self._simplify(inspect.cleandoc("""
                var x = 1;
                x, console.log(1);
            """)),
        )


class TestAnAllocationDiscardedForItsShapeKeepsWhatBuildingItThrows(TestJsDeobfuscator):

    def test_a_typeof_over_a_throwing_allocation_is_left_standing(self):
        self.assertEqual(
            'console.log(typeof [zzz]);', self._simplify('console.log(typeof [zzz]);'))
        self.assertEqual(
            'console.log(!{ p: zzz });', self._simplify('console.log(!{p: zzz});'))

    def test_a_branch_a_throwing_allocation_picks_keeps_the_allocation(self):
        self.assertEqual(
            'console.log(({ p: zzz }, 1));', self._simplify('console.log({p: zzz} ? 1 : 2);'))
        self.assertEqual(
            'console.log(([zzz], 1));', self._simplify('console.log([zzz] ? 1 : 2);'))

    def test_an_allocation_nothing_in_which_throws_is_still_discarded_for_its_shape(self):
        self.assertEqual("console.log('object');", self._simplify('console.log(typeof {p: 1});'))
        self.assertEqual('console.log(false);', self._simplify('console.log(!{p: 1});'))
        self.assertEqual(
            "console.log('object');", self._simplify('console.log(typeof [undefined, NaN]);'))
        self.assertEqual(
            "console.log('object');", self._simplify('console.log(typeof [function () {}]);'))
        self.assertEqual(
            inspect.cleandoc("""
                var a = 1, b = 2;
                console.log('object');
            """),
            self._simplify(inspect.cleandoc("""
                var a = 1, b = 2;
                console.log(typeof [a, b]);
            """)))

    @requires_node
    def test_node_refuses_each_throwing_allocation_before_and_after(self):
        for source in [
            'console.log(typeof [zzz]);',
            'console.log(!{p: zzz});',
            'console.log({p: zzz} ? 1 : 2);',
            'console.log([zzz] ? 1 : 2);',
        ]:
            with self.subTest(source=source):
                self.assertEqual(
                    (behavior(source), behavior(self._simplify(source))),
                    (('', 'ReferenceError'), ('', 'ReferenceError')),
                )


class TestConcatReassociation(TestJsDeobfuscator):

    def test_literal_tail_merged_after_identifier(self):
        self.assertEqual(
            "f(x + '/Finder.app');",
            self._simplify("f(x + '/Fi' + 'nde' + 'r.ap' + 'p');"),
        )

    def test_literal_run_merged_between_identifiers(self):
        self.assertEqual(
            "f('p' + x + 'ab' + y + 'cd');",
            self._simplify("f('p' + x + 'a' + 'b' + y + 'c' + 'd');"),
        )

    def test_empty_string_joins_dropped(self):
        self.assertEqual(
            "f(x + 'ab');",
            self._simplify("f(x + 'a' + '' + 'b');"),
        )

    def test_call_result_receiver_merged(self):
        self.assertEqual(
            "f(g() + 'ab');",
            self._simplify("f(g() + 'a' + 'b');"),
        )

    def test_number_appended_to_string_merged(self):
        self.assertEqual(
            "f(x + 'a1');",
            self._simplify("f(x + 'a' + 1);"),
        )

    def test_numeric_pair_not_merged(self):
        self.assertEqual('f(x + 1 + 2);', self._simplify('f(x + 1 + 2);'))

    def test_number_before_string_not_merged(self):
        self.assertEqual("f(x + 1 + 'b');", self._simplify("f(x + 1 + 'b');"))

    def test_leading_literal_pair_still_folded_wholly(self):
        self.assertEqual("f('ab' + x);", self._simplify("f('a' + 'b' + x);"))

    def test_parenthesized_right_operand_not_reassociated(self):
        self.assertEqual("f(x + 'ab');", self._simplify("f(x + ('a' + 'b'));"))

    def test_subtraction_not_reassociated(self):
        self.assertEqual("f(x - 'a' - 'b');", self._simplify("f(x - 'a' - 'b');"))

    def test_multiplication_inner_not_reassociated(self):
        self.assertEqual("f(x * '1' + '2');", self._simplify("f(x * '1' + '2');"))

    def test_array_tail_not_merged_where_the_program_replaces_join(self):
        source = inspect.cleandoc(
            """
            Array.prototype.join = function () { return 'J'; };
            f(x + 'a' + [1, 2]);
            """
        )
        self.assertEqual(JsSynthesizer().convert(JsParser(source).parse()), self._simplify(source))

    @opportunity
    def test_array_tail_merged_as_the_text_join_gives(self):
        self.assertEqual("f(x + 'a1,2');", self._simplify("f(x + 'a' + [1, 2]);"))

    def test_imprecise_integer_tail_merged_as_the_double_it_denotes(self):
        self.assertEqual(
            "f(x + 'a9007199254740992');",
            self._simplify("f(x + 'a' + 9007199254740993);"),
        )

    def test_representable_integer_tail_merged(self):
        self.assertEqual(
            "f(x + 'a9007199254740992');",
            self._simplify("f(x + 'a' + 9007199254740992);"),
        )

    def test_template_literal_left_alone_or_merged(self):
        self.assertIn(
            self._simplify("f(x + `a` + 'b');"),
            (
                "f(x + `a` + 'b');",
                "f(x + 'ab');",
            ),
        )

    @opportunity
    def test_template_literal_without_substitutions_merged(self):
        self.assertEqual("f(x + 'ab');", self._simplify("f(x + `a` + 'b');"))


class TestGlobalValueNameOperands(TestJsDeobfuscator):

    def test_the_same_operands_spelled_without_a_name_are_folded(self):
        self.assertEqual('1e999;', self._simplify('1e999 + 1;'))
        self.assertEqual('0;', self._simplify('1 / 1e999;'))
        self.assertEqual("f(x + 'aundefined');", self._simplify("f(x + 'a' + void 0);"))
        self.assertEqual("f(x + 'aNaN');", self._simplify("f(x + 'a' + (0 / 0));"))

    def test_arithmetic_reading_a_global_value_name_is_folded(self):
        self.assertEqual('1e999;', self._simplify('Infinity + 1;'))
        self.assertEqual('0;', self._simplify('1 / Infinity;'))

    def test_a_global_value_name_concatenated_onto_a_string_is_merged(self):
        self.assertEqual("f(x + 'aundefined');", self._simplify("f(x + 'a' + undefined);"))
        self.assertEqual("f(x + 'aNaN');", self._simplify("f(x + 'a' + NaN);"))
        self.assertEqual("f(x + 'aInfinity');", self._simplify("f(x + 'a' + Infinity);"))


_PRIMITIVE_OPERANDS = (
    '0',
    '-0',
    '1',
    '-2.5',
    '0x10',
    '2147483648',
    '-2147483649',
    '1e21',
    '1e999',
    '0 / 0',
    '5e-324',
    "''",
    "' '",
    "'0'",
    "'0x10'",
    "'-0x10'",
    "' 12 '",
    "'1e3'",
    "'Infinity'",
    "'1_0'",
    "'abc'",
    "'b'",
    "'\\ud83d\\ude00'",
    'true',
    'false',
    'null',
    'void 0',
    'undefined',
    'NaN',
    'Infinity',
    "-'0x10'",
    "+'1'",
    '!0',
    'typeof 1',
)

_BINARY_OPERATORS = (
    '+',
    '-',
    '*',
    '/',
    '%',
    '**',
    '|',
    '&',
    '^',
    '<<',
    '>>',
    '>>>',
    '<',
    '>',
    '<=',
    '>=',
    '==',
    '!=',
    '===',
    '!==',
)


def _sunk(printed: str) -> list[Expression]:
    arguments = []
    for statement in JsParser(printed).parse().body:
        assert isinstance(statement, JsExpressionStatement)
        call = statement.expression
        assert isinstance(call, JsCallExpression)
        arguments.append(call.arguments[0])
    return arguments


@requires_node
class TestABinaryOperatorOverTwoPrimitivesIsFoldedToTheValueNodeComputes(TestJsDeobfuscator):

    @skipped_without_pin
    def test_each_operator_folds_to_the_value_node_computes(self):
        for operator in _BINARY_OPERATORS:
            expressions = [F'({a}) {operator} ({b})' for a in _PRIMITIVE_OPERANDS for b in _PRIMITIVE_OPERANDS]
            results = _sunk(self._simplify(''.join(F'SINK({e});\n' for e in expressions)))
            standing = [e for e, result in zip(expressions, results) if not is_literal(result)]
            with self.subTest(operator=operator):
                self.assertEqual(
                    code_units(expressions),
                    code_units([JsSynthesizer().convert(result) for result in results]),
                )
                if operator != '**':
                    self.assertEqual([], standing)


class TestAPowerTheEngineApproximatesIsNotFolded(TestJsDeobfuscator):
    """
    The language leaves the value of most powers to the engine, and engines differ in the last
    digit: for `9 ** 17`, whose nearest double is `16677181699666568`, Node 22 computes that double
    and Node 24 computes `16677181699666570`.
    """

    def test_a_power_the_engine_approximates_stays(self):
        for source in ['f(9 ** 17);', "f('9' ** '17');", 'f(Math.pow(9, 17));', 'f(2 ** 0.5);']:
            with self.subTest(source=source):
                self.assertEqual(source, self._simplify(source))

    def test_a_power_that_is_a_double_is_folded(self):
        self.assertEqual('f(1024);', self._simplify('f(2 ** 10);'))
        self.assertEqual('f(1024);', self._simplify("f('2' ** '10');"))
        self.assertEqual('f(1024);', self._simplify('f(Math.pow(2, 10));'))

    def test_a_power_of_two_under_a_negative_exponent_is_folded(self):
        self.assertEqual('f(0.5);', self._simplify('f(2 ** -1);'))
        self.assertEqual('f(0.00390625);', self._simplify('f(Math.pow(2, -8));'))
        self.assertEqual('f(2);', self._simplify('f(0.5 ** -1);'))

    def test_any_other_base_under_a_negative_exponent_stays(self):
        self.assertEqual('f(10 ** -2);', self._simplify('f(10 ** -2);'))
        self.assertEqual('f(3 ** -1);', self._simplify('f(3 ** -1);'))

    @requires_node
    def test_each_power_has_after_the_simplification_the_value_node_computes(self):
        expressions = [
            '9 ** 17',
            "'9' ** '17'",
            'Math.pow(9, 17)',
            '2 ** 0.5',
            '2 ** 10',
            "'2' ** '10'",
            'Math.pow(2, 10)',
            '2 ** -1',
            'Math.pow(2, -8)',
            '0.5 ** -1',
            '10 ** -2',
            '3 ** -1',
        ]
        results = _sunk(self._simplify(''.join(F'SINK({e});\n' for e in expressions)))
        self.assertEqual(
            code_units(expressions),
            code_units([JsSynthesizer().convert(result) for result in results]),
        )

    @requires_node
    def test_node_computes_each_power_of_two_under_a_negative_exponent_as_folded(self):
        self.assertEqual(
            ['0.5', '0.00390625', '2'],
            code_units(['2 ** -1', 'Math.pow(2, -8)', '0.5 ** -1']),
        )


class TestTypeofAGuaranteedGlobalIsFolded(TestJsDeobfuscator):

    def test_a_pristine_guaranteed_global_folds_to_its_type_string(self):
        self.assertEqual("'object';", self._simplify('typeof globalThis;'))
        self.assertEqual("'function';", self._simplify('typeof Object;'))
        self.assertEqual("'object';", self._simplify('typeof Math;'))
        self.assertEqual("'object';", self._simplify('typeof JSON;'))
        self.assertEqual("'function';", self._simplify('typeof Array;'))
        self.assertEqual("'undefined';", self._simplify('typeof undefined;'))

    def test_a_host_conditional_or_withheld_name_is_left_standing(self):
        for name in ('window', 'self', 'global', 'top', 'frames', 'SharedArrayBuffer', 'Atomics'):
            with self.subTest(name=name):
                self.assertEqual(F'typeof {name};', self._simplify(F'typeof {name};'))

    def test_a_host_conditional_typeof_folds_under_a_pin(self):
        pinned = DeobfuscationOptions(environment=HostEnvironment.node)
        self.assertEqual("'function';", self._run_transformer('typeof Buffer;', JsSimplifications, pinned))
        self.assertEqual("'undefined';", self._run_transformer('typeof window;', JsSimplifications, pinned))
        browser = DeobfuscationOptions(environment=HostEnvironment.browser)
        self.assertEqual("'undefined';", self._run_transformer('typeof Buffer;', JsSimplifications, browser))
        self.assertEqual("'object';", self._run_transformer('typeof window;', JsSimplifications, browser))

    def test_a_reassigned_or_shadowed_global_is_left_standing(self):
        self.assertEqual(inspect.cleandoc("""
            Object = 5;
            typeof Object;
        """), self._simplify(inspect.cleandoc("""
            Object = 5;
            typeof Object;
        """)))
        self.assertEqual(
            inspect.cleandoc("""
                function f(Object) {
                  return typeof Object;
                }
            """),
            self._simplify('function f(Object) { return typeof Object; }'),
        )


class TestStringMethodsIndexInUtf16CodeUnits(TestJsDeobfuscator):

    def test_char_at_returns_one_code_unit(self):
        self.assertEqual(
            (
                folded_expression(F'{_SPANNING}.charAt(1)'),
                folded_expression(F'{_SPANNING}.charAt(2)'),
            ),
            (R"'\uD83D'", R"'\uDE00'"),
        )

    def test_at_indexes_code_units_from_either_end(self):
        self.assertEqual(
            (
                folded_expression(F'{_SPANNING}.at(1)'),
                folded_expression(F'{_SPANNING}.at(-2)'),
            ),
            (R"'\uD83D'", R"'\uDE00'"),
        )

    def test_substring_cuts_between_code_units(self):
        self.assertEqual(
            (
                folded_expression(F'{_SPANNING}.substring(1, 2)'),
                folded_expression(F'{_SPANNING}.substring(2)'),
            ),
            (R"'\uD83D'", R"'\uDE00b'"),
        )

    def test_index_of_reports_a_code_unit_offset(self):
        self.assertEqual(
            (
                folded_expression(F"{_SPANNING}.indexOf('b')"),
                folded_expression(F"{_SPANNING}.indexOf('b', 3)"),
            ),
            ('3', '3'),
        )

    def test_last_index_of_reports_a_code_unit_offset(self):
        self.assertEqual(folded_expression(F"{_SPANNING}.lastIndexOf('b')"), '3')

    def test_includes_takes_a_code_unit_position(self):
        self.assertEqual(folded_expression(F"{_SPANNING}.includes('b', 3)"), 'true')

    def test_starts_with_takes_a_code_unit_position(self):
        self.assertEqual(folded_expression(F"{_SPANNING}.startsWith('b', 3)"), 'true')

    def test_ends_with_takes_a_code_unit_end_position(self):
        self.assertEqual(
            folded_expression(F"{_SPANNING}.endsWith('{_ASTRAL}', 3)"),
            'true',
        )

    def test_slice_cuts_between_code_units(self):
        self.assertEqual(
            (
                folded_expression(F'{_SPANNING}.slice(1, 3)'),
                folded_expression(F'{_SPANNING}.slice(2)'),
                folded_expression(F'{_SPANNING}.slice(-2)'),
            ),
            (F"'{_ASTRAL}'", R"'\uDE00b'", R"'\uDE00b'"),
        )

    def test_substr_counts_its_length_in_code_units(self):
        self.assertEqual(
            (
                folded_expression(F'{_SPANNING}.substr(1, 2)'),
                folded_expression(F'{_SPANNING}.substr(2, 1)'),
            ),
            (F"'{_ASTRAL}'", R"'\uDE00'"),
        )

    def test_pad_start_measures_the_target_length_in_code_units(self):
        self.assertEqual(
            folded_expression(F"{_SPANNING}.padStart(6, '-')"),
            F"'--a{_ASTRAL}b'",
        )

    def test_pad_end_measures_the_target_length_in_code_units(self):
        self.assertEqual(
            folded_expression(F"{_SPANNING}.padEnd(6, '-')"),
            F"'a{_ASTRAL}b--'",
        )


class TestARespellingMovesTheTreeVersion(TestBase):
    """
    `'use strict'` spelled with an escape in it does not make code strict, so respelling a string
    literal can change what the program means, and the tree version has to advance with it.
    """

    def test_respelling_an_escaped_string_literal_advances_the_counter(self):
        script = JsParser("SINK('\\x61');").parse()
        before = tree_version(script)
        JsSimplifications().visit(script)
        self.assertEqual("SINK('a');", JsSynthesizer().convert(script))
        self.assertGreater(tree_version(script), before)


class TestAFoldWritesNoListLongerThanTheCap(TestJsDeobfuscator):

    @staticmethod
    def _programs(count: int) -> tuple[str, ...]:
        words = '|'.join(F'w{index:04}' for index in range(count))
        letters = 'a' * count
        return (
            F'var t = "{words}".split("|"); f(t);',
            F'var c = "{letters}".split(""); f(c);',
            F'var c = Array.from("{letters}"); f(c);',
        )

    def test_a_list_as_long_as_the_cap_is_written(self):
        for source in self._programs(MAX_RESULT_ARRAY_LEN):
            with self.subTest(source=source[-24:]):
                self.assertIn(' = [', self._simplify(source))

    def test_a_list_longer_than_the_cap_is_not_written(self):
        for source in self._programs(MAX_RESULT_ARRAY_LEN + 1):
            with self.subTest(source=source[-24:]):
                self.assertEqual(self._simplify(source), JsSynthesizer().convert(JsParser(source).parse()))


class TestFoldingTheItemsOfAListCostsTheirNumber(TestBase):

    @staticmethod
    def _work(count: int) -> int:
        items = ', '.join('String.fromCharCode(120, 121)' for _ in range(count))
        script = JsParser(F'f([{items}]);').parse()
        return lines_executed(lambda: JsSimplifications().visit(script))

    def test_the_work_grows_linearly_with_the_number_of_folded_items(self):
        self.assertWorkGrowsLinearly(self._work, 100)


class TestFoldingKeysOfCallsToConstructorCostsTheirNumber(TestBase):

    @staticmethod
    def _work(count: int) -> int:
        calls = ''.join(F'h{k}[["constructor"][0]](c);' for k in range(count))
        source = F'var seen = "constructor"; var c = location.hash; {calls} console.log(String.fromCharCode(65));'
        script = JsParser(source).parse()
        return lines_executed(lambda: JsSimplifications().visit(script))

    @todo
    def test_the_work_grows_linearly_with_the_number_of_folded_keys(self):
        self.assertWorkGrowsLinearly(self._work, 16)


class TestAReadStandingAloneAtTheTopAfterAStatementTheSameRunFoldsToAString(TestJsDeobfuscator):

    def test_it_is_left_where_written_as_a_string_it_would_continue_the_prologue(self):
        self.assertEqual("'ab';\n'abc'[0];\nuse(1);", self._simplify("'a' + 'b'; 'abc'[0]; use(1);"))


_PATCHING_TRIM = "('String.prototype.trim = function () { return 1; }')()"


class TestACallOfABuiltInAfterCodeBuiltFromTextThatPatchesIt(TestJsDeobfuscator):

    def test_it_stays_in_a_function_declared_after_the_patch(self):
        source = (
            F"function outer() {{ ''[['constructor'][0]][['constructor'][0]]{_PATCHING_TRIM};"
            " function inner() { return ' a '.trim(); } return inner(); } console.log(outer());"
        )
        self.assertIn("return ' a '.trim();", self._simplify(source))

    @staticmethod
    def _in_a_run(source: str, *transformers: type[Transformer]) -> str:
        ast = JsParser(source).parse()
        deobfuscate_with_only(ast, *transformers, options=DeobfuscationOptions())
        return JsSynthesizer().convert(ast)

    def test_it_stays_in_a_function_declared_before_the_patch(self):
        source = (
            "function inner() { return ' a '.trim(); }"
            F" ''[['constructor'][0]][['constructor'][0]]{_PATCHING_TRIM}; console.log(inner());"
        )
        self.assertIn("return ' a '.trim();", self._in_a_run(source, JsSimplifications))

    def test_it_stays_where_the_patch_reads_its_key_through_a_name(self):
        source = (
            F"var c = ['con', 'structor'].join(''); ''[c][c]{_PATCHING_TRIM};"
            " function inner() { return ' a '.trim(); } console.log(inner());"
        )
        self.assertIn("return ' a '.trim();", self._in_a_run(source, JsSimplifications, JsConstantInlining))


class TestAFunctionCalledOnTheSpotAsTheCalleeOfACall(KeptAnalysisTest):

    def test_it_is_inlined_where_its_body_returns_the_parameter_called(self):
        ast = JsParser(
            'function outer() { function inner(g) { return (function (a) { return a; })(g)(); } return inner; }'
            ' console.log(outer());'
        ).parse()
        deobfuscate_with_only(ast, JsSimplifications)
        self.assertIn('return g();', JsSynthesizer().convert(ast))


def _top_statements_inserted(ast: JsScript, index: int, source: str) -> None:
    statements = list(ast.body)
    statements[index:index] = JsParser(source).parse().body
    set_child_list(ast, 'body', statements)


def _the_function_expression_of(ast: JsScript) -> JsFunctionExpression:
    return next(node for node in ast.walk() if isinstance(node, JsFunctionExpression))


def _the_class_body_emptied(ast: JsScript) -> None:
    declaration = next(node for node in ast.walk() if isinstance(node, JsClassDeclaration))
    assert isinstance(declaration, JsClassDeclaration) and declaration.body is not None
    set_child_list(declaration.body, 'body', [])


_SMALL = 'var small = function () { var y = f(); return y; };'


def _making_small_return_zero(ast: JsScript) -> Callable[[], None]:
    small = declarator_named(ast, 'small').init
    assert isinstance(small, JsFunctionExpression)
    return lambda: body_replaced(small, 'var y = g(); return 0;')


def _unfoldable(size: int) -> str:
    return ' '.join(F'use(a{k} + b{k}, !c{k}, typeof d{k});' for k in range(size))


def _reading_built_ins(size: int) -> str:
    return ' '.join(F'use(String.fromCharCode(x{k}), Math.max(y{k}, 1), "ab".charAt(z{k}));' for k in range(size))


class TestALaterRunOfTheSimplificationsAfterAnEdit(TestBase):

    def _assertLeavesWhatARunFromScratchLeaves(self, source: str, edit: Callable[[JsScript], None]):
        ast = JsParser(source).parse()
        deobfuscate_with_only(ast, JsSimplifications)
        edit(ast)
        edited = JsSynthesizer().convert(ast)
        deobfuscate_with_only(ast, JsSimplifications)
        fresh = deobfuscate_with_only(JsParser(edited).parse(), JsSimplifications)
        self.assertNotEqual(JsSynthesizer().convert(ast), edited)
        self.assertEqual(JsSynthesizer().convert(ast), JsSynthesizer().convert(fresh))

    def test_a_read_through_the_global_object_folds_once_a_function_elsewhere_writes_the_name(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function main() { w(); return globalThis.g0; } function w() { return 0; } console.log(main());',
            lambda ast: body_replaced(function_named(ast, 'w'), 'globalThis.g0 = 8;'),
        )

    def test_a_membership_folds_once_a_function_elsewhere_stops_storing_the_key(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'var o = {}; function s() { o.k = 1; } function main() { return "k" in o; } s(); console.log(main());',
            lambda ast: body_replaced(function_named(ast, 's'), 'return 0;'),
        )

    def test_a_deletion_folds_once_a_function_nested_beside_it_stops_reading_the_key(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function main() { var o = {k: 1, j: 2}; function r() { return o.k; } delete o.k; return [r, o.j]; }'
            ' console.log(main());',
            lambda ast: body_replaced(function_named(ast, 'r'), 'return o.j;'),
        )

    def test_a_read_off_an_alias_folds_once_the_alias_comes_to_hold_the_global_object(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'var g = h(); console.log(typeof g.String);',
            lambda ast: set_child(declarator_named(ast, 'g'), 'init', JsIdentifier(name='globalThis')),
        )

    def test_a_read_standing_alone_at_the_top_folds_once_a_statement_put_before_it_ends_the_prologue(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            "'abc'[0]; use(1);",
            lambda ast: _top_statements_inserted(ast, 0, 'use(0);'),
        )

    def test_a_function_called_on_the_spot_is_inlined_once_its_body_comes_to_return_a_parameter(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function main() { return (function (a) { use(a); return a; })(1); } console.log(main());',
            lambda ast: body_replaced(_the_function_expression_of(ast), 'return a;'),
        )

    def test_a_membership_folds_once_another_pass_empties_the_class_it_asks_about(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            "class C { static m() { return 1; } } function main() { return 'x' in C; } console.log(main());",
            _the_class_body_emptied,
        )

    def _assertSparesNothingOfAnInliningThatAFoldInTheFunctionCalledOnTheSpotLets(self, inner: str):
        with checks():
            self._assertLeavesWhatARunFromScratchLeaves(
                F'var g = h(); function outer() {{ return (function (a) {{ {inner} }})(1); }} console.log(outer());',
                lambda ast: set_child(declarator_named(ast, 'g'), 'init', JsIdentifier(name='globalThis')),
            )

    def test_a_function_called_on_the_spot_is_inlined_once_a_fold_in_its_body_lets_it_be(self):
        self._assertSparesNothingOfAnInliningThatAFoldInTheFunctionCalledOnTheSpotLets(
            'return [a, typeof g.String];'
        )

    def test_a_function_called_on_the_spot_is_inlined_once_a_fold_in_a_function_it_returns_lets_it_be(self):
        self._assertSparesNothingOfAnInliningThatAFoldInTheFunctionCalledOnTheSpotLets(
            'return function () { return typeof g.String; };'
        )

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_unfoldable(size)} }}; big(); {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsSimplifications,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_a_later_run_nothing_for_a_function_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_unfoldable(size)} }}; big(); use(0);',
                lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1 + 1);'),
                JsSimplifications,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_the_function_around_it_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_unfoldable(size)} {_SMALL} return small(); }}; console.log(big());',
                _making_small_return_zero,
                JsSimplifications,
                simplify,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_called_on_the_spot_costs_the_pass_itself_nothing_for_the_function_around_it(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_unfoldable(size)} (function () {{ {_SMALL} console.log(small()); }})(); }};'
                ' big();',
                _making_small_return_zero,
                JsSimplifications,
                simplify,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_and_in_one_nested_two_units_deep_costs_the_pass_itself_nothing_for_the_function_between(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                a_function_between_two_edited_ones(size),
                editing_the_function_around_and_the_one_two_units_deep,
                JsSimplifications,
                simplify,
            )

        self.assertWorkDoesNotGrow(work, 10)


class TestACallOfTheSimplificationsWhereTheProgramStoresOnTheGlobalObjectUnderAComputedKey(TestBase):

    @staticmethod
    def _call(source: str) -> int:
        with checks(on=False):
            ast = JsParser(source).parse()
            return lines_executed(lambda: deobfuscate_with_only(ast, JsSimplifications), simplify)

    @todo
    @skipped_without_pin
    def test_the_store_costs_the_pass_nothing_for_a_function_with_nothing_to_fold_however_large(self):
        def work(size: int) -> int:
            program = F'var big = function () {{ {_reading_built_ins(size)} }}; big(); {_SMALL} console.log(small());'
            return self._call(F'globalThis[key()] = 1; {program}') - self._call(program)

        self.assertWorkDoesNotGrow(work, 10)


A_FUNCTION_STORED_THROUGH_A_NAME_IN_PARENTHESES = {
    'var f; (f) = function () {}; console.log(JSON.stringify(f.name));': '""\n',
    'var C; (C) = class {}; console.log(JSON.stringify(C.name));': '""\n',
    'var g; (g) = () => 0; console.log(JSON.stringify(g.name));': '""\n',
    'var a; [(a) = function () {}] = []; console.log(JSON.stringify(a.name));': '""\n',
    'var h; h = function () {}; console.log(JSON.stringify(h.name));': '"h"\n',
}


@requires_node
class TestAFunctionStoredThroughANameInParenthesesGetsNoName(TestBase):

    def test_each_program_still_prints_what_it_prints(self):
        each_program_still_prints(self, A_FUNCTION_STORED_THROUGH_A_NAME_IN_PARENTHESES)
