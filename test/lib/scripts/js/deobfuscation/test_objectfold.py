from __future__ import annotations

import functools
import inspect

from typing import Callable

from test import TestBase, fastest_processor_time, opportunity, skipped_without_pin
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import (
    EVERY_MODULE_READING,
    FileProgram,
    Reading,
    before_and_after,
    each_program_still_prints,
    each_reading_still_prints,
    node_prints_what_each_row_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import host_behavior, requires_node
from test.lib.scripts.js.printing import body_replaced, declarator_named, function_named, top_statement_replaced
from test.lib.scripts.js.run import (
    A_SMALL_FUNCTION,
    a_later_run_and_one_from_scratch,
    folded,
    lines_of_a_later_run,
    making_small_return_zero,
)

from refinery.lib.scripts import _remove_from_parent
from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.deobfuscation import objectfold
from refinery.lib.scripts.js.deobfuscation.objectfold import JsObjectFold
from refinery.lib.scripts.js.model import JsScript
from refinery.lib.scripts.js.options import DeobfuscationOptions


class TestObjectFold(TestJsDeobfuscator):

    def test_string_property_inlined(self):
        self.assertEqual(
            "x('hello');",
            self._objectfold("var o = {'k': 'hello'}; x(o['k']);"),
        )

    def test_function_wrapper_inlined(self):
        self.assertEqual(
            'var r = 1 + 2;',
            self._objectfold("var o = {'f': function(a, b) { return a + b; }}; var r = o['f'](1, 2);"),
        )

    def test_side_effecting_property_value_keeps_its_call(self):
        source = inspect.cleandoc(
            """
            var o = { a: 1, b: f() };
            console.log(o.a);
            """
        )
        read_folded = inspect.cleandoc(
            """
            var o = { a: 1, b: f() };
            console.log(1);
            """
        )
        object_dropped = inspect.cleandoc(
            """
            f();
            console.log(1);
            """
        )
        self.assertIn(self._objectfold(source), (source, read_folded, object_dropped))

    def test_object_member_mutated_through_with_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { p: 1 };
            with (q) {
              o.p = 2;
            }
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_global_alias_member_read_keeps_object_and_is_not_folded(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var o = { p: 1 };
                SINK(1);
                dump(globalThis.o.p);
                """
            ),
            self._objectfold('var o = { p: 1 }; SINK(o.p); dump(globalThis.o.p);'),
        )

    def test_object_folded_when_with_does_not_name_it(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                with (q) {
                  z = 2;
                }
                SINK(1);
                """
            ),
            self._objectfold('var o = { p: 1 }; with (q) { z = 2; } SINK(o.p);'),
        )

    def test_local_object_in_function_with_direct_eval_not_folded(self):
        source = inspect.cleandoc(
            """
            function f(s) {
              var o = { p: 1 };
              eval(s);
              SINK(o.p);
            }
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_script_scope_object_folds_past_a_direct_eval_of_code_that_cannot_name_it(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                eval("x");
                SINK(1);
                """
            ),
            self._objectfold('var o = { p: 1 }; eval("x"); SINK(o.p);'),
        )

    def test_script_scope_object_not_folded_past_a_direct_eval_of_unread_code(self):
        source = inspect.cleandoc(
            """
            var o = { p: 1 };
            eval(s);
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_script_scope_object_not_folded_past_a_direct_eval_naming_a_holder_of_the_global_object(self):
        source = inspect.cleandoc(
            """
            var G = this;
            var k = 'o';
            var o = { p: 1 };
            eval('G[k].p = 2');
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_script_scope_object_not_folded_past_a_direct_eval_handing_back_the_global_object(self):
        source = inspect.cleandoc(
            """
            var o = { p: 1 };
            var g = eval('this');
            g[K].p = 2;
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_script_scope_object_not_folded_past_a_function_built_through_the_global_object(self):
        source = inspect.cleandoc(
            """
            var o = { p: 1 };
            window.Function('a', 'o.p = a')(2);
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_the_trusting_model_keeps_an_object_past_a_direct_eval_reading_the_global_object_under_a_runtime_key(self):
        source = inspect.cleandoc(
            """
            var k = 'o';
            var o = { p: 1 };
            eval('this[k].p = 2');
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._run_transformer(source, JsObjectFold, DeobfuscationOptions(trust_eval=True)))

    def test_object_value_reassigned_through_with_not_folded(self):
        source = inspect.cleandoc(
            """
            var x = 1;
            var o = { p: x };
            with (q) {
              x = 2;
            }
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_object_value_reassignable_by_direct_eval_not_folded(self):
        source = inspect.cleandoc(
            """
            function outer(s) {
              var x = 1;
              function poke() {
                eval(s);
              }
              function inner() {
                var o = { p: x };
                poke();
                SINK(o.p);
              }
              inner();
            }
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_object_value_binding_not_named_by_with_still_folds(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x = 1;
                with (q) {
                  z = 2;
                }
                SINK(x);
                """
            ),
            self._objectfold('var x = 1; var o = { p: x }; with (q) { z = 2; } SINK(o.p);'),
        )

    def test_object_read_through_with_folds_resolved_access_but_keeps_declaration(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var o = { p: 1 };
                with (q) {
                  y = o.p;
                }
                SINK(1);
                """
            ),
            self._objectfold('var o = { p: 1 }; with (q) { y = o.p; } SINK(o.p);'),
        )

    def test_an_object_that_sets_an_unknown_prototype_is_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { __proto__: base, a: 1 };
            SINK(o.__proto__);
            SINK(o.a);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_this_method_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { 'k': 'AB', 'f': function(i) {
              return this.k.charAt(i);
            } };
            var r = o['f'](0);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_super_method_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { m() {
              return super.toString();
            } };
            SINK(o.m());
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_async_method_call_keeps_async_wrapper(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var p = async function() {
                  return 1;
                }();
                """
            ),
            self._objectfold('var o = { async m() { return 1; } }; var p = o.m();'),
        )

    def test_generator_method_call_keeps_generator_wrapper(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var p = function*() {
                  return 1;
                }();
                """
            ),
            self._objectfold('var o = { *m() { return 1; } }; var p = o.m();'),
        )

    def test_method_forwarding_eval_into_a_callee_stays_indirect(self):
        self.assertEqual(
            inspect.cleandoc('''
                function f() {
                  return (0, eval)('code');
                }
            '''),
            self._objectfold('''function f() { var o = { m: function (x) { return x; } }; return o.m(eval)('code'); }'''),
        )

    def test_method_forwarding_eval_into_a_read_stays_bare(self):
        self.assertEqual(
            'function f() {\n  return typeof eval;\n}',
            self._objectfold('function f() { var o = { m: function (x) { return x; } }; return typeof o.m(eval); }'),
        )

    def test_a_script_scope_object_is_not_folded_past_an_eval_handed_on(self):
        source = inspect.cleandoc('''
            var o = { m: function(x) {
              return x;
            } };
            o.m(eval)('code');
        ''')
        self.assertEqual(source, self._objectfold(source))

    def test_an_object_a_direct_eval_in_its_method_reads_through_this_is_kept(self):
        source = inspect.cleandoc('''
            var o = { p: 1, m: function() {
              return eval('this.p');
            } };
            SINK(o.m());
        ''')
        self.assertEqual(source, self._objectfold(source))

    def test_script_scope_object_folds_past_code_of_the_global_scope_that_cannot_name_it(self):
        for code in (
            '''(0, eval)('x');''',
            '''window.eval('x');''',
            '''setTimeout('tick()', 10);''',
            '''Function('a', 'return a')(2);''',
            '''new Function('a', 'return a');''',
        ):
            with self.subTest(code=code):
                self.assertEqual(F'{code}\nSINK(1);', self._objectfold(F'var o = {{ p: 1 }};\n{code}\nSINK(o.p);'))

    def test_script_scope_object_not_folded_where_code_from_a_text_hands_the_file_a_code_runner(self):
        for runner, call in (
            ('var t = setTimeout; t', '''run()('o.p = 2', 0);'''),
            ('require', '''run()('vm').runInThisContext('o.p = 2');'''),
        ):
            with self.subTest(runner=runner):
                source = inspect.cleandoc(F'''
                    function run() {{
                      return (0, eval)('{runner}');
                    }}
                    var o = {{ p: 1 }};
                    {call}
                    SINK(o.p);
                ''')
                self.assertEqual(source, self._objectfold(source))

    def test_script_scope_object_not_folded_past_code_of_the_global_scope_that_may_name_it(self):
        for code in (
            '''(0, eval)('o.p = 2');''',
            '''setTimeout('o.p = 2', 0);''',
            '''Function('o', 'return o')(2);''',
            '''setTimeout(T, 0);''',
            '''eval('caller');''',
        ):
            with self.subTest(code=code):
                source = F'var o = {{ p: 1 }};\n{code}\nSINK(o.p);'
                self.assertEqual(source, self._objectfold(source))

    def test_regex_valued_property_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { p: /abc/ };
            SINK(o.p === o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_this_in_nested_function_still_folds(self):
        source = inspect.cleandoc(
            """
            var o = {'f': function(a) { return g(a, function() { return this.x; }); }};
            var r = o['f'](1);
            """
        )
        result = self._objectfold(source)
        self.assertEqual(
            inspect.cleandoc(
                """
                var r = function(a) {
                  return g(a, function() {
                    return this.x;
                  });
                }(1);
                """
            ),
            result,
        )

    def test_this_in_nested_arrow_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { 'k': 'AB', 'f': function(i) {
              return (() => this.k.charAt(i))();
            } };
            var r = o['f'](0);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_arrow_property_using_this_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { 'f': () => this.x };
            function h() {
              return o['f']();
            }
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_class_super_class_using_this_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { 'f': function() {
              return class extends this.Base {};
            } };
            var r = o['f']();
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_class_computed_key_using_this_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { 'k': 'm', 'f': function() {
              return class {
                [this.k]() {}
              };
            } };
            var r = o['f']();
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_class_method_body_this_still_folds(self):
        source = inspect.cleandoc(
            """
            var o = {'f': function() { return class { m() { return this.x; } }; }};
            var r = o['f']();
            """
        )
        result = self._objectfold(source)
        self.assertEqual(
            inspect.cleandoc(
                """
                var r = function() {
                  return class {
                    m() {
                      return this.x;
                    }
                  };
                }();
                """
            ),
            result,
        )

    def test_arrow_value_folded_into_callee_is_parenthesized(self):
        source = "var o = {'f': () => g()}; var r = o['f']();"
        self.assertEqual(self._objectfold(source), 'var r = (() => g())();')

    def test_mutated_object_unchanged(self):
        source = inspect.cleandoc(
            """
            var o = { 'k': 'hello' };
            o = other;
            x(o['k']);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_non_literal_key_unchanged(self):
        source = inspect.cleandoc(
            """
            var o = { [expr]: 'hello' };
            x(o[expr]);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_multiple_properties(self):
        source = inspect.cleandoc(
            """
            var o = {'a': 'hello', 'b': ', ', 'c': function(x, y) { return x + y; }};
            var r = o['c'](o['a'], o['b']);
            """
        )
        self.assertEqual(
            "var r = 'hello' + ', ';",
            self._objectfold(source),
        )

    def test_object_with_method_kind_skipped(self):
        self.assertEqual("'hello';", self._objectfold("var o = {'k': 'hello'}; o.k;"))

    def test_generated_medium_object_fold(self):
        result = self._objectfold(
            r"function classify(_0xc9c876){var _0x159b71={'QUMXw':function(_0x794a00,_0x30c617){return _0x794a00<_"
            r"0x30c617;},'smFRR':function(_0x56d1ff,_0x5094f9){return _0x56d1ff>_0x5094f9;},'KVVfA':'positive','nQ"
            r"fTZ':function(_0x50e61b,_0x19cfc3){return _0x50e61b<_0x19cfc3;},'YFNps':'negative','uvdVt':'zero'};v"
            r"ar _0xc3dbcf=[];for(var _0x254ae8=0x0;_0x159b71['QUMXw'](_0x254ae8,_0xc9c876['length']);_0x254ae8++)"
            r"{var _0xe54f7c=_0xc9c876[_0x254ae8];if(_0x159b71['smFRR'](_0xe54f7c,0x0)){_0xc3dbcf['push'](_0x159b7"
            r"1['KVVfA']);}else if(_0x159b71['nQfTZ'](_0xe54f7c,0x0)){_0xc3dbcf['push'](_0x159b71['YFNps']);}else{"
            r"_0xc3dbcf['push'](_0x159b71['uvdVt']);}}var _0x51ec37=_0xc3dbcf['length'];return{'items':_0xc3dbcf,'"
            r"total':_0x51ec37};}"
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function classify(_0xc9c876) {
                  var _0xc3dbcf = [];
                  for (var _0x254ae8 = 0x0; _0x254ae8 < _0xc9c876['length']; _0x254ae8++) {
                    var _0xe54f7c = _0xc9c876[_0x254ae8];
                    if (_0xe54f7c > 0x0) {
                      _0xc3dbcf['push']('positive');
                    } else {
                      if (_0xe54f7c < 0x0) {
                        _0xc3dbcf['push']('negative');
                      } else {
                        _0xc3dbcf['push']('zero');
                      }
                    }
                  }
                  var _0x51ec37 = _0xc3dbcf['length'];
                  return { 'items': _0xc3dbcf, 'total': _0x51ec37 };
                }
                """
            ),
            result,
        )

    def test_multi_declarator(self):
        source = "var x = 1, o = {'k': 'hello'}, y = 2; z(o['k']);"
        self.assertEqual(
            inspect.cleandoc(
                """
                var x = 1, y = 2;
                z('hello');
                """
            ),
            self._objectfold(source),
        )

    def test_partial_key_coverage(self):
        source = "var o = {'a': 'hello', 'b': 'world'}; x(o['a']); y(o['missing']);"
        self.assertEqual(
            inspect.cleandoc(
                """
                x('hello');
                y(void 0);
                """
            ),
            self._objectfold(source),
        )

    def test_absent_non_inherited_key_folds_to_undefined(self):
        self.assertEqual('SINK(void 0);', self._objectfold('var o = { a: 1 }; SINK(o.b);'))

    def test_inherited_member_access_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { a: 1 };
            SINK(o.toString());
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_self_referential_object_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { a: 1, f: function() {
              return o.a;
            } };
            SINK(o.f());
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_mutable_variable_property_value_not_folded(self):
        source = inspect.cleandoc(
            """
            function f(x) {
              var o = { p: x };
              x = 99;
              return o.p;
            }
            SINK(f(1));
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_global_alias_member_write_value_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { p: g };
            globalThis.g = 99;
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_global_alias_computed_member_write_value_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { p: g };
            globalThis['g'] = 99;
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_window_alias_member_write_value_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { p: g };
            window.g = 99;
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_free_global_property_value_still_folded(self):
        self.assertEqual(
            'SINK(encodeURIComponent);',
            self._objectfold('var o = { e: encodeURIComponent }; SINK(o.e);'),
        )

    def test_local_alias_member_write_does_not_block_fold(self):
        source = inspect.cleandoc(
            """
            function f() {
              var window = {};
              var o = { p: g };
              window.g = 99;
              return o.p;
            }
            """
        )
        expected = inspect.cleandoc(
            """
            function f() {
              var window = {};
              window.g = 99;
              return g;
            }
            """
        )
        self.assertEqual(expected, self._objectfold(source))

    def test_coercion_of_mutated_container_not_folded(self):
        source = inspect.cleandoc(
            """
            var arr = [1, 2];
            var o = { p: arr + '' };
            arr.push(9);
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_unary_coercion_of_mutated_container_not_folded(self):
        source = inspect.cleandoc(
            """
            var arr = [1, 2];
            var o = { p: +arr };
            arr.push(9);
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_coercion_of_container_mutated_by_callee_not_folded(self):
        source = inspect.cleandoc(
            """
            function m(z) {
              z.push(9);
            }
            var arr = [1, 2];
            var o = { p: arr + '' };
            m(arr);
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_primitive_coercion_still_folded(self):
        expected = inspect.cleandoc(
            """
            var x = 5;
            SINK(x + '');
            """
        )
        self.assertEqual(expected, self._objectfold("var x = 5; var o = { p: x + '' }; SINK(o.p);"))

    def test_identity_read_of_mutated_container_still_folded(self):
        source = inspect.cleandoc(
            """
            var arr = [1, 2];
            var o = { p: arr };
            arr.push(9);
            SINK(o.p);
            """
        )
        expected = inspect.cleandoc(
            """
            var arr = [1, 2];
            arr.push(9);
            SINK(arr);
            """
        )
        self.assertEqual(expected, self._objectfold(source))

    def test_coercion_of_unmutated_container_still_folded(self):
        source = inspect.cleandoc(
            """
            var arr = [1, 2];
            var o = { p: arr + '' };
            SINK(o.p);
            """
        )
        expected = inspect.cleandoc(
            """
            var arr = [1, 2];
            SINK(arr + '');
            """
        )
        self.assertEqual(expected, self._objectfold(source))

    def test_nested_property_method_mutation_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { arr: [1, 2] };
            o.arr.unshift(9);
            SINK(o.arr[0]);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_object_escaping_to_nested_mutating_callee_not_folded(self):
        source = inspect.cleandoc(
            """
            function mut(x) {
              x.arr.unshift(9);
            }
            var o = { arr: [1, 2] };
            mut(o);
            SINK(o.arr[0]);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_property_reading_mutated_array_element_not_folded(self):
        source = inspect.cleandoc(
            """
            var arr = [1, 2];
            var o = { p: arr[0] };
            arr[0] = 99;
            SINK(o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_identity_compared_container_property_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { arr: [1, 2] };
            SINK(o.arr === o.arr);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_function_valued_property_read_by_identity_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { f: function() {
              return 1;
            } };
            SINK(o.f === o.f);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_parenthesized_function_property_read_by_identity_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { f: (function() {
              return 1;
            }) };
            SINK(o.f === o.f);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_parenthesized_function_property_call_inlined(self):
        self.assertEqual(
            'SINK(2 + 1);',
            self._objectfold('var o = { f: (function(a) { return a + 1; }) }; SINK(o.f(2));'),
        )

    def test_fresh_array_returning_call_value_not_folded(self):
        source = inspect.cleandoc(
            """
            function mk(v) {
              return [v];
            }
            var inp = get();
            var o = { p: mk(inp) };
            SINK(o.p === o.p);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_fresh_object_returning_call_value_not_folded(self):
        source = inspect.cleandoc(
            """
            function mk(v) {
              return { v: v };
            }
            var inp = get();
            var o = { p: mk(inp) };
            var a = o.p;
            a.x = 1;
            SINK(o.p.x);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_value_folded_into_shadowing_scope_not_folded(self):
        source = inspect.cleandoc(
            """
            function A() {
              const n = 'OUTER';
              var o = { p: n };
              return function B(n) {
                return o.p;
              };
            }
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_value_reading_arguments_folded_into_nested_function_not_folded(self):
        source = inspect.cleandoc(
            """
            function A() {
              var o = { p: arguments };
              return function B() {
                return o.p;
              };
            }
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_aliased_container_property_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { arr: [1, 2] };
            var b = o.arr;
            b.unshift(9);
            SINK(o.arr[0]);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_argument_escaped_container_property_not_folded(self):
        source = inspect.cleandoc(
            """
            function mut(a) {
              a.unshift(9);
            }
            var o = { arr: [1, 2] };
            mut(o.arr);
            SINK(o.arr[0]);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_dynamic_key_preserves_object(self):
        source = "var o = {'a': 'hello', 'b': 'world'}; x(o['a']); y(o[z]);"
        self.assertEqual(
            inspect.cleandoc(
                """
                var o = { 'a': 'hello', 'b': 'world' };
                x('hello');
                y(o[z]);
                """
            ),
            self._objectfold(source),
        )

    def test_shadowing_inner_binding_not_folded(self):
        source = inspect.cleandoc(
            """
            function W() {
              var o = { p: 1 };
              g(o.p);
              function inner() {
                var o = { p: 2 };
                f(o);
                g(o.p);
              }
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function W() {
                  g(1);
                  function inner() {
                    var o = { p: 2 };
                    f(o);
                    g(o.p);
                  }
                }
                """
            ),
            self._objectfold(source),
        )

    def test_benign_alias_keeps_declaration(self):
        source = "var o = {k: 'X'}; var b = o; SINK(o.k); SINK(b.k);"
        self.assertEqual(
            inspect.cleandoc(
                """
                var o = { k: 'X' };
                var b = o;
                SINK('X');
                SINK(b.k);
                """
            ),
            self._objectfold(source),
        )

    def test_for_of_member_target_unchanged(self):
        source = inspect.cleandoc(
            """
            var o = { k: 1 };
            for (o.k of xs) {}
            SINK(o.k);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_destructuring_member_target_unchanged(self):
        source = inspect.cleandoc(
            """
            var o = { k: 1 };
            [o.k] = [9];
            SINK(o.k);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_destructuring_default_member_target_unchanged(self):
        source = inspect.cleandoc(
            """
            var o = { k: 1 };
            [o.k = 9] = xs;
            SINK(o.k);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_contextual_keyword_as_parameter(self):
        source = "var o = {'f': function(as, at) { return as < at; }}; var r = o['f'](x, 3);"
        self.assertEqual('var r = x < 3;', self._objectfold(source))

    def test_parenthesized_member_write_unchanged(self):
        source = inspect.cleandoc(
            """
            var o = { k: 1 };
            (o.k) = 9;
            SINK(o.k);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_parenthesized_rebind_unchanged(self):
        source = inspect.cleandoc(
            """
            var o = { k: 1 };
            (o) = newobj;
            SINK(o.k);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_var_redeclaration_unchanged(self):
        source = inspect.cleandoc(
            """
            var o = { k: 1 };
            SINK(o.k);
            var o = other;
            SINK(o.k);
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_chained_object_properties_fold_consistently(self):
        source = 'var a = {x: 7}; var b = {y: a.x}; SINK(a.x); SINK(b.y);'
        self.assertEqual(inspect.cleandoc("""
            SINK(7);
            SINK(7);
        """), self._objectfold(source))


class TestRegressions(TestJsDeobfuscator):

    def test_objectfold_var_in_nested_block_not_removed(self):
        source = inspect.cleandoc(
            """
            function f() {
              if (true) {
                var o = { 'k': 'hello' };
                x(o['k']);
              }
              return o['k'];
            }
            """
        )
        self.assertEqual(source, self._objectfold(source))


class TestRegressionBugs(TestJsDeobfuscator):

    def test_objectfold_no_inline_sideeffect_argument(self):
        source = inspect.cleandoc(
            """
            var o = {fn: function(a) { return a + a; }};
            o.fn(g());
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                (function(a) {
                  return a + a;
                }(g()));
                """
            ),
            self._objectfold(source),
        )

    def test_objectfold_getter_not_folded(self):
        source = inspect.cleandoc(
            """
            var o = { get x() {
              return 1;
            } };
            o.x;
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_property_reading_lexical_in_dead_zone_not_folded(self):
        source = inspect.cleandoc(
            """
            function f() {
              var o = { p: x };
              let x = 5;
              return o.p;
            }
            """
        )
        self.assertEqual(source, self._objectfold(source))

    def test_property_reading_lexical_established_first_still_folds(self):
        source = inspect.cleandoc(
            """
            function f() {
              let x = 5;
              var o = { p: x };
              return o.p;
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  let x = 5;
                  return x;
                }
                """
            ),
            self._objectfold(source),
        )

    def test_deferred_read_of_lexical_in_nested_function_still_folds(self):
        source = inspect.cleandoc(
            """
            function f() {
              var o = { p: function () { return x; } };
              let x = 5;
              return o.p();
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  let x = 5;
                  return function() {
                    return x;
                  }();
                }
                """
            ),
            self._objectfold(source),
        )


AN_ARGUMENT_WHOSE_EFFECT_THE_FOLD_OWES = {
    'function g() { SIDE = 1; return 2; }'
    ' var o = { m: function (a) { return 7; } };'
    ' console.log(o.m(g()));'
    ' console.log(SIDE);': '7\n1\n',
    "var LOG = '';"
    " function p() { LOG += 'p'; return 1; }"
    " function q() { LOG += 'q'; return 2; }"
    ' var o = { m: function (a, b) { return b + a; } };'
    ' console.log(o.m(p(), q()), LOG);': '3 pq\n',
    "var LOG = '';"
    " function p() { LOG += 'p'; return 0; }"
    " function q() { LOG += 'q'; return 2; }"
    ' var o = { m: function (a, b) { return a ? b : 5; } };'
    ' console.log(o.m(p(), q()), LOG);': '5 pq\n',
    "var LOG = '';"
    " function g() { LOG += 'g'; return 5; }"
    ' var o = { m: function (a, a) { return a; } };'
    ' console.log(o.m(g(), 1), LOG);': '1 g\n',
    'var x = 1;'
    ' var o = { m: function (a, b) { return b + a; } };'
    ' console.log(o.m(x, x = 5));': '6\n',
    'var x = 1;'
    ' var o = { m: function (a, b) { return a + b + a; } };'
    ' console.log(o.m(x, x = 5));': '7\n',
    "var LOG = '';"
    " function e() { LOG += 'e'; return 'x'; }"
    ' var o = { m: function (a, b) { return a?.[b]; } };'
    ' console.log(o.m(null, e()), LOG);': 'undefined e\n',
    "var LOG = '';"
    " function f() { LOG += 'f'; return 1; }"
    " function g() { LOG += 'g'; return 2; }"
    ' var o = { m: function (a, b) { return a() + b; } };'
    ' console.log(o.m(f, g()), LOG);': '3 gf\n',
    'function g() { SIDE = 1; return 2; }'
    ' var o = { m: function (a) { return a + 7; } };'
    ' console.log(o.m(g()));'
    ' console.log(SIDE);': '9\n1\n',
    "var LOG = '';"
    " function p() { LOG += 'p'; return 1; }"
    " function q() { LOG += 'q'; return 2; }"
    ' var o = { m: function (a, b) { return a + b; } };'
    ' console.log(o.m(p(), q()), LOG);': '3 pq\n',
    "var LOG = '';"
    " function eff() { LOG += 'e'; return 5; }"
    ' var obj = { key: 1 };'
    ' var o = { m: function (a, k, b) { return a[k] ||= b; } };'
    " console.log(o.m(obj, 'key', eff()), LOG);": '1 e\n',
    'var x = 1;'
    ' var o = { m: function (a) { return () => a; } };'
    ' var f = o.m(x); x = 2;'
    ' console.log(f());': '1\n',
    'function p() { return 1; }'
    ' function q() { return 2; }'
    ' var o = { m: function (a, b) { return b + a; } };'
    ' console.log(o.m(p(), q()));': '3\n',
}


class TestAFoldedCallRunsItsArgumentsAsWritten(TestJsDeobfuscator):

    def test_an_argument_the_body_never_reads_still_runs(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log(function(a) {
                  return 7;
                }(g()));
                """
            ),
            self._objectfold('var o = { m: function (a) { return 7; } }; console.log(o.m(g()));'),
        )

    def test_a_pair_the_body_reads_backwards_runs_in_written_order(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log(function(a, b) {
                  return b + a;
                }(p(), q()));
                """
            ),
            self._objectfold(
                'var o = { m: function (a, b) { return b + a; } }; console.log(o.m(p(), q()));'
            ),
        )

    def test_an_argument_the_body_reads_conditionally_still_runs(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log(function(a, b) {
                  return a ? b : 5;
                }(p(), q()));
                """
            ),
            self._objectfold(
                'var o = { m: function (a, b) { return a ? b : 5; } }; console.log(o.m(p(), q()));'
            ),
        )

    def test_an_argument_read_once_in_order_is_substituted(self):
        self.assertEqual(
            'console.log(g() + 7);',
            self._objectfold(
                'var o = { m: function (a) { return a + 7; } }; console.log(o.m(g()));'
            ),
        )

    def test_a_pair_read_in_declaration_order_is_substituted(self):
        self.assertEqual(
            'console.log(p() + q());',
            self._objectfold(
                'var o = { m: function (a, b) { return a + b; } }; console.log(o.m(p(), q()));'
            ),
        )

    def test_a_duplicate_parameter_keeps_the_dropped_argument(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log(function(a, a) {
                  return a;
                }(g(), 1));
                """
            ),
            self._objectfold(
                'var o = { m: function (a, a) { return a; } }; console.log(o.m(g(), 1));'
            ),
        )

    def test_a_read_is_not_moved_across_the_write_beside_it(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x = 1;
                console.log(function(a, b) {
                  return b + a;
                }(x, x = 5));
                """
            ),
            self._objectfold(
                'var x = 1; var o = { m: function (a, b) { return b + a; } };'
                ' console.log(o.m(x, x = 5));'
            ),
        )

    def test_a_read_is_not_duplicated_around_the_write_beside_it(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x = 1;
                console.log(function(a, b) {
                  return a + b + a;
                }(x, x = 5));
                """
            ),
            self._objectfold(
                'var x = 1; var o = { m: function (a, b) { return a + b + a; } };'
                ' console.log(o.m(x, x = 5));'
            ),
        )

    def test_an_argument_behind_an_optional_chain_still_runs(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log(function(a, b) {
                  return a?.[b];
                }(null, e()));
                """
            ),
            self._objectfold(
                'var o = { m: function (a, b) { return a?.[b]; } }; console.log(o.m(null, e()));'
            ),
        )

    def test_an_argument_is_not_moved_after_a_call_the_body_makes(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log(function(a, b) {
                  return a() + b;
                }(f, g()));
                """
            ),
            self._objectfold(
                'var o = { m: function (a, b) { return a() + b; } }; console.log(o.m(f, g()));'
            ),
        )

    def test_a_pair_read_in_order_by_a_computed_member_is_substituted(self):
        self.assertEqual(
            'console.log(x()[y()]);',
            self._objectfold(
                'var o = { m: function (a, b) { return a[b]; } }; console.log(o.m(x(), y()));'
            ),
        )

    def test_an_effectful_argument_behind_a_logical_assignment_still_runs(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log(function(a, k, b) {
                  return a[k] ||= b;
                }(obj, 'key', eff()));
                """
            ),
            self._objectfold(
                "var o = { m: function (a, k, b) { return a[k] ||= b; } };"
                " console.log(o.m(obj, 'key', eff()));"
            ),
        )

    def test_two_pure_calls_are_reordered_into_the_body(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function p() {
                  return 1;
                }
                function q() {
                  return 2;
                }
                console.log(q() + p());
                """
            ),
            self._objectfold(
                'function p() { return 1; } function q() { return 2; }'
                ' var o = { m: function (a, b) { return b + a; } }; console.log(o.m(p(), q()));'
            ),
        )


class TestAnArgumentReadUnderANestedScopeIsNotSubstituted(TestJsDeobfuscator):

    def test_an_identifier_read_inside_a_returned_arrow_is_not_substituted(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(a) {
                  return () => a;
                }(x);
                """
            ),
            self._objectfold(
                'var o = { m: function (a) { return () => a; } }; var f = o.m(x);'
            ),
        )

    def test_a_fresh_literal_read_inside_a_returned_arrow_is_not_substituted(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(a) {
                  return () => a;
                }([1, 2]);
                """
            ),
            self._objectfold(
                'var o = { m: function (a) { return () => a; } }; var f = o.m([1, 2]);'
            ),
        )

    def test_a_constant_literal_read_inside_a_returned_arrow_is_substituted(self):
        self.assertEqual(
            'var f = () => 5;',
            self._objectfold(
                'var o = { m: function (a) { return () => a; } }; var f = o.m(5);'
            ),
        )


class TestAFoldedFunctionKeepsItsIdentity(TestJsDeobfuscator):

    def test_a_function_naming_itself_is_not_cloned_per_site(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var o = { m: function f() {
                  return f;
                } };
                console.log(o.m() === o.m());
                """
            ),
            self._objectfold(
                'var o = { m: function f() { return f; } }; console.log(o.m() === o.m());'
            ),
        )

    def test_a_function_reading_its_callee_is_not_cloned_per_site(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var o = { m: function() {
                  return arguments.callee;
                } };
                console.log(o.m() === o.m());
                """
            ),
            self._objectfold(
                'var o = { m: function () { return arguments.callee; } };'
                ' console.log(o.m() === o.m());'
            ),
        )


@requires_node
class TestNodePrintsTheSameAboutArgumentsTheFoldOwes(TestJsDeobfuscator):

    def test_each_argument_runs_once_and_in_the_order_it_is_written(self):
        each_program_still_prints(self, AN_ARGUMENT_WHOSE_EFFECT_THE_FOLD_OWES)


A_FOLD_THAT_CHANGES_WHAT_ANOTHER_OBJECT_MEANS = {
    'var B = {f: function (p) { return p + 1; }};'
    ' var C = {y: 2};'
    ' console.log(B.f(C.y));': '3\n',
    'function main(n) {'
    ' var H = {add: function (a, b) { return a + b; }, neg: function (a) { return -a; }};'
    ' var K = {base: 40, step: 2};'
    ' return H.add(K.base, H.neg(K.step)) + n; }'
    ' console.log(main(0));': '38\n',
    'function decode(s) {'
    ' var U = {xor: function (a, b) { return a ^ b; }};'
    ' var T = {key: 7};'
    ' var out = "";'
    ' for (var i = 0; i < s.length; i++) { out += String.fromCharCode(U.xor(s.charCodeAt(i), T.key)); }'
    ' return out; }'
    ' console.log(decode("abc"));': 'fed\n',
    'var A = {o: Object};'
    ' var q = A.o;'
    ' q.prototype.k = 1;'
    ' var B = {x: 1};'
    ' console.log(B.k);': '1\n',
    'var A = {f: function (p) { return p; }};'
    ' var q = A.f(Object);'
    ' q.prototype.k = 1;'
    ' var B = {x: 1};'
    ' console.log(B.k);': '1\n',
    'var A = {k: "x"};'
    ' var B = {m: A.k};'
    ' console.log(B.m);': 'x\n',
    'var B = {x: 1};'
    ' function f() { var A = {b: B}; return A.b.x; }'
    ' console.log(f(), B.x);': '1 1\n',
}


A_FOLD_NAMING_THE_GLOBAL_OBJECT = inspect.cleandoc(
    """
    var A = {g: globalThis};
    var w = A.g;
    var C = {x: 1};
    w.C = {x: 5};
    console.log(C.x);
    """
)


@requires_node
class TestNodePrintsTheSameWhereOneFoldChangesAnotherObject(TestJsDeobfuscator):

    def test_each_program_prints_what_it_printed(self):
        each_program_still_prints(self, A_FOLD_THAT_CHANGES_WHAT_ANOTHER_OBJECT_MEANS)

    def test_an_object_replaced_through_a_folded_name_of_the_global_object(self):
        self.assertEqual(
            before_and_after(A_FOLD_NAMING_THE_GLOBAL_OBJECT, Reading.SCRIPT),
            (('5\n', None), ('5\n', None)),
        )


A_COPY_THE_MODELS_READ_WHERE_IT_LANDS = {
    'var A = {o: Object};'
    ' Object.defineProperty(A.o.prototype, "k", {value: 1});'
    ' var B = {x: 1};'
    ' console.log(B.k);': '1\n',
    'function f() {'
    ' var A = {o: Object};'
    ' Object.defineProperty(A.o.prototype, "k", {value: 1});'
    ' var B = {x: 1};'
    ' return B.k; }'
    ' console.log(f());': '1\n',
    'var A = {f: function (p) { return p; }};'
    ' A.f(Object).prototype.k = 1;'
    ' var B = {x: 1};'
    ' console.log(B.k);': '1\n',
    'function f(p) {'
    ' var A = {o: Object};'
    ' arguments[0] = A.o;'
    ' p.prototype.k = 1;'
    ' var B = {x: 1};'
    ' return B.k; }'
    ' console.log(f(0));': '1\n',
    'var A = {k: "defineProperty"};'
    ' var B = {x: 1};'
    ' Object[A.k](Object.prototype, "k", {value: 1});'
    ' console.log(B.k);': '1\n',
    'var A = {f: function () { var a = arguments; a[0].x = 5; return 1; }};'
    ' var C = {x: 1};'
    ' console.log(A.f(C), C.x);': '1 5\n',
}


A_COPY_OF_THE_GLOBAL_OBJECT_OR_OF_A_GLOBAL_NAME = {
    'var A = {g: globalThis};'
    ' var C = {x: 1};'
    ' console.log(A.g.C.x);'
    ' console.log(C.x);': '1\n1\n',
    'var A = {g: globalThis};'
    ' var C = {x: 1};'
    ' Object.defineProperty(A.g, "C", {value: {x: 5}});'
    ' console.log(C.x);': '5\n',
    'var D = {g: globalThis};'
    ' var C = {x: 1};'
    ' function out(g) { g.C = {x: 5}; }'
    ' out(D.g);'
    ' console.log(C.x);': '5\n',
    'var A = {k: "C"};'
    ' var C = {x: 1};'
    ' globalThis[A.k] = {x: 5};'
    ' console.log(C.x);': '5\n',
    'var A = {k: "eval"};'
    ' function G() { return this; }'
    ' var B = {x: 1};'
    ' G()[A.k]("Object.prototype.k = 1");'
    ' console.log(B.k);': '1\n',
}


A_FOLD_DROPPING_THE_ONE_READ_OF_A_THROWING_VALUE = (
    'var A = {f: function () { return B.x; }, c: 2};'
    ' var B = {x: g, y: 1};'
    ' console.log(A.c);'
    ' console.log(B.y);',
    'var A = {f: function (cb) { return 1; }};'
    ' var B = {x: g, y: 2};'
    ' console.log(A.f(function () { return B.x; }));'
    ' console.log(B.y);',
)

#: Calling `eval` through a property is an indirect `eval`, which reads the global scope; a direct
#: `eval` reads the scope of the function it is written in, not that of its caller.
A_CALLED_VALUE_THAT_EVALUATES_CODE = {
    'var A = {e: eval};'
    ' function f() { var x = "local"; return A.e("typeof x"); }'
    ' console.log(f());': 'undefined\n',
    'var A = {f: function (p) { return eval(p); }};'
    ' function main(s) { var x = "local"; return A.f(s); }'
    ' var x = "global";'
    ' console.log(main("x"));': 'global\n',
}


A_KEY_AN_OBJECT_READS_AFTER_ITS_OWN_COPY_INSTALLED_IT = {
    'var A = {k: "eval", c: "Object.prototype.q = 1"};'
    ' function G() { return this; }'
    ' G()[A.k](A.c);'
    ' console.log(A.q);': '1\n',
    'var A = {k: "eval"};'
    ' G()[A.k]("Object.prototype.q = 1");'
    ' function G() { return this; }'
    ' console.log(A.q);': '1\n',
    'var A = {k: "defineProperty"};'
    ' Object[A.k](Object.prototype, "q", {value: 1});'
    ' console.log(A.q);': '1\n',
}


A_VALUE_READING_A_GLOBAL_A_COPIED_KEY_CREATES = {
    'var g = 1;'
    ' function main() {'
    ' var A = {k: "zz", h: () => { with ({}) { return zz; } }};'
    ' function r() { return A.h(); }'
    ' globalThis[A.k] = 2;'
    ' return r(); }'
    ' console.log(main());': '2\n',
    'var g = 1;'
    ' function main() {'
    ' var A = {k: "zz", h: () => { with ({}) { return zz; } }};'
    ' function r(zz) { return A.h(); }'
    ' globalThis[A.k] = 2;'
    ' return r(); }'
    ' console.log(main());': '2\n',
}


A_READ_OF_AN_OBJECT_HANDED_TO_ITS_OWN_INLINED_CALL = {
    'var O = {f: function (a) { return a + 1; }};'
    ' console.log(O.f(O.q));': 'NaN\n',
    'var O = {f: function (a, b) { return a + b; }, s: "x"};'
    ' console.log(O.f(O.s, O.f(O.q, 2)));': 'xNaN\n',
    'function m() {'
    ' var O = {f: function (a) { return typeof a; }, s: 5};'
    ' console.log(O.f(O.toString), O.s); }'
    ' m();': 'function 5\n',
    'var O = {f: function (a) { return a; }};'
    ' console.log(O.f(function () { return O.q; })());': 'undefined\n',
}


A_VALUE_NO_ACCESS_READS_THAT_RUNS_A_CONVERSION = {
    'var p = {toString: function () { console.log("conv"); return "c"; }};'
    ' var H = {s: p + "", n: 2};'
    ' console.log(H.n);': 'conv\n2\n',
    'class C { valueOf() { console.log("conv"); return 1; } }'
    ' var c = new C();'
    ' var H = {s: c + 1, n: 2};'
    ' console.log(H.n);': 'conv\n2\n',
}


AN_INSTALL_NAMED_BY_WHAT_AN_INLINED_CALL_ANSWERS = {
    'var A = {k: function () { return "defineProperty"; }};'
    ' Object[A.k()](Object.prototype, "q", {value: 1});'
    ' var B = {y: 1};'
    ' console.log(B.q);': '1\n',
    'var A = {k: function () { return "eval"; }};'
    ' function G() { return this; }'
    ' G()[A.k()]("Object.prototype.q = 1");'
    ' var B = {y: 1};'
    ' console.log(B.q);': '1\n',
}


@requires_node
class TestNodePrintsTheSameWhereACopyLandsWhereTheModelsReadIt(TestJsDeobfuscator):

    def test_each_program_prints_what_it_printed(self):
        each_program_still_prints(self, A_COPY_THE_MODELS_READ_WHERE_IT_LANDS)

    def test_each_program_prints_what_it_printed_in_a_host(self):
        rows = A_COPY_OF_THE_GLOBAL_OBJECT_OR_OF_A_GLOBAL_NAME
        self.assertEqual(
            {source: before_and_after(source, Reading.SCRIPT) for source in rows},
            {source: ((prints, None), (prints, None)) for source, prints in rows.items()},
        )

    def test_a_throwing_value_whose_one_read_a_fold_removed_still_throws(self):
        rows = A_FOLD_DROPPING_THE_ONE_READ_OF_A_THROWING_VALUE
        self.assertEqual(
            {source: before_and_after(source) for source in rows},
            {source: (('', 'ReferenceError'), ('', 'ReferenceError')) for source in rows},
        )

    def test_a_called_value_evaluates_code_in_the_scope_it_did(self):
        each_program_still_prints(self, A_CALLED_VALUE_THAT_EVALUATES_CODE)

    def test_an_object_reads_a_key_its_own_copy_installed(self):
        each_program_still_prints(self, A_KEY_AN_OBJECT_READS_AFTER_ITS_OWN_COPY_INSTALLED_IT, Reading.SCRIPT.read)

    def test_a_value_reads_the_global_a_copied_key_created(self):
        each_program_still_prints(self, A_VALUE_READING_A_GLOBAL_A_COPIED_KEY_CREATES, Reading.SCRIPT.read)

    def test_a_read_of_the_object_handed_to_its_own_inlined_call_still_reads_the_object(self):
        each_program_still_prints(self, A_READ_OF_AN_OBJECT_HANDED_TO_ITS_OWN_INLINED_CALL)

    def test_a_value_no_access_reads_still_runs_its_conversion(self):
        each_program_still_prints(self, A_VALUE_NO_ACCESS_READS_THAT_RUNS_A_CONVERSION)

    def test_an_object_reads_a_key_an_install_named_by_an_inlined_call_installed(self):
        each_program_still_prints(self, AN_INSTALL_NAMED_BY_WHAT_AN_INLINED_CALL_ANSWERS, Reading.SCRIPT.read)


class TestObjectFoldingCostsWhatAConcatenationIsLong(TestJsDeobfuscator):

    @skipped_without_pin
    def test_four_hundred_copied_pieces_of_one_concatenation_fold_within_a_second(self):
        pieces = ', '.join(F'p{k}: "c{k}"' for k in range(400))
        chain = ' + '.join(F'O.p{k}' for k in range(400))
        source = F'function f() {{ var O = {{{pieces}}}; return {chain}; }} f();'
        self.assertLess(fastest_processor_time(functools.partial(self._objectfold, source) for _ in range(3)), 1.0)
        self.assertNotIn('O.', self._objectfold(source))

A_METHOD_CALLED_ON_AN_OBJECT_LITERAL = {
    'an object handed back by valueOf and written': FileProgram(
        a_program("""
            var o = { a: 1, f: function () { return 2; } }; o.valueOf().a = 5; console.log(o.a, o.f());
            """),
        prints('5 2'),
        prints('5 2'),
        HostEnvironment.node,
    ),
    'an own method called on the object': FileProgram(
        a_program("""
            var o = { a: 1, f: function (x) { return x + 1; } }; console.log(o.f(o.a));
            """),
        prints('2'),
        prints('2'),
        HostEnvironment.node,
    ),
    'a getter defined through an inherited method': FileProgram(
        a_program("""
            var o = { a: 1 }; o.__defineGetter__("a", function () { return 9; }); console.log(o.a);
            """),
        prints('9'),
        prints('9'),
        HostEnvironment.node,
    ),
}


@requires_node
class TestAMethodCalledOnAnObjectLiteralStillPrintsWhatItPrints(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_row_pins(self, A_METHOD_CALLED_ON_AN_OBJECT_LITERAL)

    def test_each_program_still_prints_what_it_prints(self):
        each_reading_still_prints(self, A_METHOD_CALLED_ON_AN_OBJECT_LITERAL, (Reading.COMMONJS, Reading.MODULE))


AN_ACCESSOR_INSTALLED_ON_A_NAMESPACE_OBJECT = {
    a_program("""
        var o = {};
        o.__defineGetter__("x", function () { return 9; });
        console.log(o.x);
    """): '9\n',

    a_program("""
        var p = {};
        p.__defineSetter__("y", function (v) { console.log("set", v); });
        p.y = 5;
    """): 'set 5\n',

    a_program("""
        var q = {};
        var k = "z";
        q.__defineGetter__(k, function () { return 3; });
        console.log(q[k]);
    """): '3\n',
}


A_COPY_THAT_SHOWS_THE_MODELS_A_FACT = {
    'var P = Object.prototype; function p() { var O = {a: P, n: 1}; var t = O.a; t.q = 5; return O.n; }'
    ' function q() { p(); var B = {y: 1}; return B.q; } console.log(q());': '5\n',
    'var w = globalThis; var C = {x: 1}; function p() { var O = {a: w, n: 1}; Object.assign(O.a, {C: {x: 5}}); return O.n; }'
    ' p(); console.log(C.x);': '5\n',
    'function f() { var O = {a: function () { FREE = 1; }, n: 1}; O.a(); return O.n; }'
    ' function g() { var P = {b: FREE, m: 2}; return P.b; } f(); console.log(g());': '1\n',
    'var C = {x: 1}; var w = globalThis; function f() { var O = {a: w, n: 1}; return ("C" in O.a) + O.n; }'
    ' console.log(f(), C.x);': '2 1\n',
    'var C = {x: 1}; var w = globalThis; function f() { var O = {a: w, n: 0}; var s = 0;'
    ' for (var k in O.a) { if (k === "C") s++; } return s + O.n; } console.log(f(), C.x);': '1 1\n',
    'var C = {x: 1}; var w = globalThis; function f() { var c = {...w}; return "C" in c; } console.log(f(), C.x);': 'true 1\n',
    'var C = {x: 1}; function f() { var t = globalThis.globalThis; t.C = {x: 5}; } f(); console.log(C.x);': '5\n',
}


@requires_node
class TestACopyThatShowsTheModelsAFactStillPrintsWhatItPrints(TestBase):

    def test_each_program_still_prints_what_it_prints(self):
        each_program_still_prints(self, A_COPY_THAT_SHOWS_THE_MODELS_A_FACT, Reading.SCRIPT.read)


A_PROTOTYPE_INSTALLED_ON_THROUGH_A_CALL_OF_A_COMMA = {
    'var B = {y: 1}; (0, Object.defineProperty)(Object.prototype, "k", {value: 1}); console.log(B.k);': '1\n',
    'var B = {y: 1}; (0, Object.defineProperties)(Object.prototype, {k: {value: 1}}); console.log(B.k);': '1\n',
    a_program("""
        var A = {get: function (x, y) { return x[y]; }};
        A.get(Object, "defineProperty")(Object.prototype, "k", {value: 1});
        var B = {y: 1};
        console.log(B.k);
    """): '1\n',
}


@requires_node
class TestAPrototypeInstalledOnThroughACallOfACommaIsStillRead(TestBase):

    def test_each_program_still_prints_what_it_prints(self):
        each_program_still_prints(self, A_PROTOTYPE_INSTALLED_ON_THROUGH_A_CALL_OF_A_COMMA)


A_PROTOTYPE_WRITTEN_WHERE_NO_NAME_LEADS = {
    'function w(o) { o.k = 1; } w(Object.prototype); var B = {y: 1}; console.log(B.k);': '1\n',
    'var d = Object.defineProperty; d(Object.prototype, "k", {value: 1}); var B = {y: 1}; console.log(B.k);': '1\n',
    'Object.assign(Object.prototype, {k: 1}); var B = {y: 1}; console.log(B.k);': '1\n',
    'var c; (c || Object.defineProperty)(Object.prototype, "k", {value: 1}); var B = {y: 1}; console.log(B.k);': '1\n',
    'var c = 1; (c ? Object.defineProperty : 0)(Object.prototype, "k", {value: 1}); var B = {y: 1}; console.log(B.k);': '1\n',
    'Object.defineProperty(...[Object.prototype, "k", {value: 1}]); var B = {y: 1}; console.log(B.k);': '1\n',
    'var o = {k: 1}; try { (0, o.__defineGetter__)("k", function () { return 2; }); } catch (e) {} console.log(o.k);': '1\n',
}


@requires_node
class TestAPrototypeWrittenWhereNoNameLeadsIsStillRead(TestBase):

    def test_each_program_still_prints_what_it_prints(self):
        each_program_still_prints(self, A_PROTOTYPE_WRITTEN_WHERE_NO_NAME_LEADS)


@requires_node
class TestAnObjectCodeRunFromATextAPropertyHoldsReadsIsKept(TestBase):

    def test_the_suspecting_model_keeps_an_object_a_packed_body_reads(self):
        rows = {
            'a packed body whose text a property holds': (
                "var t = { x: 5 }; var o = { body: 'return a + t.x' }; console.log(t.x);"
                " var g = new Function('a', o.body); console.log(g(1));"
            ),
            'a packed body whose text an element holds': (
                "var p = ['return a + t.x']; var t = { x: 5 }; console.log(t.x);"
                " var g = new Function('a', p[0]); console.log(g(1));"
            ),
        }
        self.assertEqual(
            {label: host_behavior(folded(source, strict=True)) for label, source in rows.items()},
            {label: host_behavior(source) for label, source in rows.items()},
        )

    def test_a_property_an_indirect_eval_writes_is_read_after_it(self):
        source = "var t = { x: 5 }; var o = { body: 't.x = 9' }; console.log(t.x); (0, eval)(o.body); console.log(t.x);"
        self.assertEqual(
            [host_behavior(folded(source, strict=strict)) for strict in (False, True)],
            [host_behavior(source)] * 2,
        )


A_METHOD_A_NAME_HOLDS_READING_ITS_RECEIVER = {
    'a store through the receiver': (
        'var x = 1; function f() { this.x = 2; } var o = { f: f }; o.f(); console.log(x, o.x);'
    ),
    'the receiver returned': (
        'function f() { return this; } var o = { f: f }; console.log(o.f() === o);'
    ),
    'a name given a function expression': (
        'var x = 1; var g = function () { this.x = 2; }; var o = { m: g }; o.m(); console.log(x, o.x);'
    ),
    'a name an unknown value is given': (
        'var x = 1; function w(h) { var o = { m: h }; o.m(); return o; }'
        ' console.log(w(function () { this.x = 2; }).x, x);'
    ),
    'a member read of a method of another object': (
        'var a = { b: function () { return this; } }; var o = { m: a.b }; console.log(o.m() === o);'
    ),
    'one of two names': (
        'function f() { return this; } var g = 0; var o = { m: g || f }; console.log(o.m() === o);'
    ),
    'a name given no value': (
        'var g; var o = { m: g }; try { o.m(); } catch (e) { console.log(e.message); }'
    ),
    'a call under a key only the run knows': (
        'function f() { return this; } var o = { f: f, s: \'a\' };'
        ' var k = process.argv.length > 99 ? \'s\' : \'f\'; console.log(o[k]() === o, o.s);'
    ),
    'a store through the receiver of a call under a key only the run knows': (
        'function f() { this.s = \'b\'; } var o = { f: f, s: \'a\' };'
        ' var k = process.argv.length > 99 ? \'s\' : \'f\'; o[k](); console.log(o.s);'
    ),
}


@requires_node
class TestAMethodANameHoldsIsCalledOnItsObject(TestBase):

    def test_either_model_prints_what_the_program_prints(self):
        rows = A_METHOD_A_NAME_HOLDS_READING_ITS_RECEIVER
        self.assertEqual(
            {
                (label, strict): host_behavior(folded(source, strict=strict))
                for label, source in rows.items() for strict in (False, True)
            },
            {
                (label, strict): host_behavior(source)
                for label, source in rows.items() for strict in (False, True)
            },
        )

    def test_the_suspecting_model_keeps_the_receiver_of_a_method_reading_it_through_a_direct_eval(self):
        for source in (
            'function f(s) { return eval(s); } function w() { var o = { f: f }; return o.f(\'this\') === o; }'
            ' console.log(w());',
            'function w() { var o = { m: function (s) { return eval(s); }, k: \'x\' };'
            ' return [o.m(\'this\') === o, o.k]; } console.log(w());',
        ):
            with self.subTest(source):
                self.assertEqual(host_behavior(folded(source, strict=True)), host_behavior(source))


class TestAMethodReadingNoReceiverStillFolds(TestBase):

    def test_an_object_holding_a_named_function_that_reads_no_receiver_still_folds(self):
        for source in (
            'function g(a) { return a + 1; } var o = { g: g }; console.log(o.g(1));',
            'function g(a) { return a + 1; } var p = { q: g }; var o = { m: p.q }; console.log(o.m(1));',
        ):
            with self.subTest(source):
                self.assertEqual(
                    {strict: folded(source, strict=strict) for strict in (False, True)},
                    {False: 'console.log(2);', True: 'console.log(2);'},
                )

    def test_an_object_holding_an_arrow_still_folds(self):
        source = 'var g = () => 7; var o = { m: g, s: \'x\' }; console.log(o.m(), o.s);'
        expected = 'console.log(7, \'x\');'
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: expected, True: expected},
        )

    @opportunity
    def test_an_object_holding_a_built_in_that_reads_no_receiver_still_folds(self):
        source = 'var o = { f: String.fromCharCode, s: \'abc\' }; console.log(o.f(65), o.s);'
        expected = 'console.log(\'A\', \'abc\');'
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: expected, True: expected},
        )


@requires_node
class TestAnAccessorInstalledOnANamespaceObjectIsStillRead(TestBase):

    def test_the_read_and_write_an_accessor_installed_on_the_namespace_answers(self):
        each_program_still_prints(self, AN_ACCESSOR_INSTALLED_ON_A_NAMESPACE_OBJECT)

    def test_a_getter_installed_through_define_property_still_answers_the_read(self):
        source = a_program("""
            var p = {};
            Object.defineProperty(p, "y", { get: function () { return 7; } });
            console.log(p.y);
        """)
        self.assertEqual(before_and_after(source), (prints('7'), prints('7')))


A_FUNCTION_CALLED_FROM_CODE_OF_ANOTHER_MODE = {
    'a sloppy method storing ahead of its return, called from strict code': FileProgram(
        a_program("""
            var p = Object.freeze([]);
            var o = { m: function (a) { a[0] = 1; return 5; } };
            (function () { 'use strict'; try { console.log(o.m(p)); } catch (e) { console.log(e.name); } })();
            """),
        prints('5'),
        prints('TypeError'),
    ),
    'a sloppy method that is no wrapper, called from strict code': FileProgram(
        a_program("""
            var p = Object.freeze([]);
            var o = { m: function (a) { var z = 5; a[0] = 1; return z; } };
            (function () { 'use strict'; try { console.log(o.m(p)); } catch (e) { console.log(e.name); } })();
            """),
        prints('5'),
        prints('TypeError'),
    ),
    'a sloppy method returning a store, called from strict code': FileProgram(
        a_program("""
            var p = Object.freeze([]);
            var o = { m: function (a) { return a[0] = 1; } };
            (function () { 'use strict'; try { console.log(o.m(p)); } catch (e) { console.log(e.name); } })();
            """),
        prints('1'),
        prints('TypeError'),
    ),
    'a strict function called where it is written, in sloppy code': FileProgram(
        a_program("""
            var p = Object.freeze([]);
            try { console.log(function (o) { 'use strict'; return o[0] = 1; }(p)); } catch (e) { console.log(e.name); }
            """),
        prints('TypeError'),
        prints('TypeError'),
    ),
}


@requires_node
class TestAFunctionRunsInItsOwnModeWhereverItIsMoved(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_row_pins(self, A_FUNCTION_CALLED_FROM_CODE_OF_ANOTHER_MODE)

    def test_each_program_still_prints_what_it_prints(self):
        each_reading_still_prints(self, A_FUNCTION_CALLED_FROM_CODE_OF_ANOTHER_MODE, EVERY_MODULE_READING)


def _objects_written_after_their_literal(size: int) -> str:
    return ' '.join(F'var o{k} = {{a: {k}}}; o{k}.b = 0; use(o{k}.a);' for k in range(size))


def _functions_called(size: int) -> str:
    return ' '.join(F'function g{k}(a) {{ return a + {k}; }} use(g{k}(1));' for k in range(size))


def _the_declaration_of_x_in_h_removed(ast: JsScript) -> None:
    declaration = declarator_named(function_named(ast, 'H'), 'x').parent
    assert declaration is not None
    _remove_from_parent(declaration)


class TestALaterRunOfTheFoldAfterAnEdit(TestBase):

    def _assertLeavesWhatARunFromScratchLeaves(self, source: str, edit: Callable[[JsScript], None]):
        edited, later, fresh = a_later_run_and_one_from_scratch(source, edit, JsObjectFold)
        self.assertNotEqual(later, edited)
        self.assertEqual(later, fresh)

    def test_an_object_is_folded_once_a_function_stops_writing_a_key_of_it(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'var o = {a: 1}; function f() { o.b = 2; } console.log(o.a, f);',
            lambda ast: body_replaced(function_named(ast, 'f'), 'return 0;'),
        )

    def test_an_object_of_a_function_is_folded_once_a_function_nested_in_it_stops_writing_a_key_of_it(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function main() { var o = {a: 1}; function h() { o.b = 2; } h(); return o.a; } console.log(main());',
            lambda ast: body_replaced(function_named(ast, 'h'), 'return 0;'),
        )

    def test_an_object_is_folded_once_a_function_stops_storing_into_the_name_holding_it(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'var o = {a: 1}; function f() { o = 0; } console.log(o.a, f);',
            lambda ast: body_replaced(function_named(ast, 'f'), 'return 0;'),
        )

    def test_an_object_is_folded_once_a_function_around_the_one_reading_it_stops_declaring_a_name_its_value_reads(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function F() { var x = 1; var o = {a: x}; function H() { var x = 2;'
            ' function G() { return o.a; } return G(); } return H(); } console.log(F());',
            _the_declaration_of_x_in_h_removed,
        )

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_objects_written_after_their_literal(size)} }}; big();'
                F' {A_SMALL_FUNCTION} console.log(small());',
                making_small_return_zero,
                JsObjectFold,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_the_function_around_it_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_objects_written_after_their_literal(size)} {A_SMALL_FUNCTION}'
                F' return small(); }}; console.log(big());',
                making_small_return_zero,
                JsObjectFold,
                objectfold,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_a_later_run_nothing_for_a_function_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_objects_written_after_their_literal(size)} }}; big(); use(0);',
                lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1);'),
                JsObjectFold,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_holding_no_object(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_functions_called(size)} }}; big(); {A_SMALL_FUNCTION} console.log(small());',
                making_small_return_zero,
                JsObjectFold,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_an_object_the_function_around_it_calls_and_keeps(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ var o = {{f: function f(a) {{ return f; }}}}; use(o.f(1));'
                F' {_functions_called(size)} {A_SMALL_FUNCTION} return small(); }}; console.log(big());',
                making_small_return_zero,
                JsObjectFold,
                objectfold,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @opportunity
    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_an_object_kept_while_other_functions_call_it(self):
        def work(size: int) -> int:
            calls = ' '.join(F'function h{k}() {{ return o.f({k}); }} use(h{k}());' for k in range(size))
            return lines_of_a_later_run(
                F'var o = {{f: function f(a) {{ return f; }}}}; var big = function () {{ {calls} }}; big();'
                F' {A_SMALL_FUNCTION} console.log(small());',
                making_small_return_zero,
                JsObjectFold,
            )

        self.assertWorkDoesNotGrow(work, 10)
