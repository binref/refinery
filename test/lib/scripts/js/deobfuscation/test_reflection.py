from __future__ import annotations

import inspect
import json

from typing import Callable, NamedTuple

from test import TestBase, backlog, lines_executed, opportunity, skipped_without_pin, todo, wontfix
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_program_still_prints,
    each_program_still_prints_what_it_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import (
    JsEvaluation,
    NOT_A_PROGRAM,
    behavior,
    completion_values,
    host_behavior,
    requires_node,
)
from test.lib.scripts.js.printing import (
    body_replaced,
    declarator_named,
    function_named,
    printed,
    top_statement_replaced,
)
from test.lib.scripts.js.run import deobfuscate_source, deobfuscate_with_only, folded, lines_of_a_later_run
from test.lib.scripts.keptcheck import KeptAnalysisTest, checks

from refinery.lib.scripts import set_child_list, tree_version
from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.deobfuscation import deobfuscate, reflection
from refinery.lib.scripts.js.deobfuscation.reflection import JsReflectionInlining
from refinery.lib.scripts.js.model import JsFunctionExpression, JsScript
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer


#: A string array whose entry `0xac` decodes to `return this`, followed by a `Function` global
#: finder that takes its code from that entry.
_STRING_ARRAY_REVEALS_A_GLOBAL_FINDER = (
    r"var _0xe6abe5=_0x1b07;"
    r"(function(_0x13a108,_0x20b5f6){var _0x2bca43=_0x1b07,_0x36965a=_0x13a108();while(!![]){try{var _0x29"
    r"3699=-parseInt(_0x2bca43(0xa7))/0x1+-parseInt(_0x2bca43(0xa1))/0x2*(-parseInt(_0x2bca43(0xab))/0x3)+"
    r"parseInt(_0x2bca43(0xa3))/0x4*(-parseInt(_0x2bca43(0xa9))/0x5)+parseInt(_0x2bca43(0xa6))/0x6+parseIn"
    r"t(_0x2bca43(0xaa))/0x7*(parseInt(_0x2bca43(0xa2))/0x8)+-parseInt(_0x2bca43(0xa4))/0x9*(-parseInt(_0x"
    r"2bca43(0xa5))/0xa)+-parseInt(_0x2bca43(0xa0))/0xb;if(_0x293699===_0x20b5f6)break;else _0x36965a['pus"
    r"h'](_0x36965a['shift']());}catch(_0x35acf4){_0x36965a['push'](_0x36965a['shift']());}}}(_0x2fc0,0x82"
    r"7c2));function _0x1b07(_0x3a2c1f,_0x271b5b){_0x3a2c1f=_0x3a2c1f-0xa0;var _0x2fc00e=_0x2fc0();var _0x"
    r"1b0775=_0x2fc00e[_0x3a2c1f];return _0x1b0775;}function _0x2fc0(){var _0x581e"
    r"61=['2435007zbgngY','return\x20this','12767458FlCTYp','2BveYOA','96VHQLDe','160CSMRCB','486kcIkKD','"
    r"183450npXmbZ','4067550xFhrYl','462884STmCds','log','50725EqKMLb','48769HzjsUR'];_0x2fc0=function(){r"
    r"eturn _0x581e61;};return _0x2fc0();}var _m = Function(_0xe6abe5(0xac)); sink(_m());"
)


class _ReflectionTest(TestJsDeobfuscator):

    def _reflect(self, source: str) -> str:
        return self._run_transformer(source, JsReflectionInlining)

    def _reflect_module(self, source: str) -> str:
        return self._run_transformer(
            source, JsReflectionInlining, DeobfuscationOptions(execution=ExecutionModel.module)
        )


class TestReflectionInlining(_ReflectionTest):

    def _reflect_in_a_browser(self, source: str) -> str:
        return self._run_transformer(
            source, JsReflectionInlining, DeobfuscationOptions(environment=HostEnvironment.browser)
        )

    def test_a_constant_fold_before_a_sibling_construction_check_does_not_trip_the_pin(self):
        self.assertEqual(
            inspect.cleandoc("""
                var y = new Function('a', 'return a')(z);
                var x = 1;
            """),
            self._reflect("var y = new Function('a','return a')(z); var x = new Function('return 1')();"),
        )

    def test_eval_string_literal(self):
        self.assertEqual('var x = 1;', self._reflect("eval('var x = 1;');"))

    def test_direct_eval_var_inlined_when_reference_is_dominated(self):
        source = inspect.cleandoc(
            """
            function f() {
              eval('var x = 1;');
              return x;
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var x = 1;
                  return x;
                }
                """
            ),
            self._reflect(source))

    def test_eval_non_literal_not_inlined(self):
        self.assertEqual('eval(x);', self._reflect('eval(x);'))

    def test_eval_parenthesized(self):
        self.assertEqual('var x = 1;', self._reflect("(eval)('var x = 1;');"))

    def test_direct_eval_shadowed_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f(eval) {
              return eval("1");
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_direct_eval_in_with_not_inlined(self):
        source = inspect.cleandoc(
            """
            with (o) {
              eval("1");
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_direct_eval_strict_body_into_sloppy_site_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f() {
              g();
              eval("'use strict'; x = 1;");
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_indirect_eval_comma_operator(self):
        self.assertEqual('var x = 1;', self._reflect("(0, eval)('var x = 1;');"))

    def test_indirect_eval_comma_operator_shadowed_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f(eval) {
              return (0, eval)("1");
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_an_indirect_eval_through_a_name_holding_eval_is_inlined_and_the_name_retired(self):
        self.assertEqual('var x = 1;', self._reflect('var e = eval; e("var x = 1;");'))

    def test_an_indirect_eval_through_a_name_holding_eval_in_parentheses_is_inlined_and_the_name_retired(self):
        self.assertEqual('var x = 1;', self._reflect('var e = (eval); e("var x = 1;");'))

    def test_an_indirect_eval_through_a_name_read_elsewhere_is_kept(self):
        source = 'var e = eval;\ne(\'var x = 1;\');\ng(e);'
        self.assertEqual(source, self._reflect(source))

    def test_an_indirect_eval_through_a_name_called_twice_is_kept(self):
        for source in (
            'var e = eval;\ne(\'e = 5;\');\ne(\'console.log(2);\');',
            'var e = eval;\ne(z);\ne(\'var y = 2;\');',
            'var e = eval;\ne(\'window.e = 5;\');\ne(\'console.log(2);\');',
        ):
            with self.subTest(source):
                self.assertEqual(source, self._reflect(source))

    def test_a_call_of_a_body_after_one_wrote_its_name_through_the_global_object_is_kept(self):
        self.assertEqual(
            'var m = Function(\'window.m = 5; return 1\');\nwindow.m = 5;\n1;\nm();',
            self._reflect('var m = Function(\'window.m = 5; return 1\'); m(); m();'),
        )

    def test_an_indirect_eval_through_a_name_beside_another_surface_is_kept(self):
        source = 'var e = eval;\ne(\'var x = 1;\');\nvar f = eval;\nf(\'var y = 2;\');\nf(z);'
        self.assertEqual(source, self._reflect(source))

    def test_an_indirect_eval_through_a_name_holding_eval_and_another_value_is_kept(self):
        source = 'var e = eval;\nif (c) {\n  e = f;\n}\ne(\'var x = 1;\');'
        self.assertEqual(source, self._reflect(source))

    def test_an_indirect_eval_through_a_name_before_it_holds_eval_is_kept(self):
        source = 'e(\'var x = 1;\');\nvar e = eval;'
        self.assertEqual(source, self._reflect(source))

    def test_an_indirect_eval_through_a_name_after_a_store_under_a_runtime_key_is_kept(self):
        source = 'var e = eval;\nglobalThis[location.hash] = 0;\ne(\'var x = 1;\');'
        self.assertEqual(source, self._reflect(source))

    def test_indirect_eval_through_a_host_conditional_alias_is_kept(self):
        source = "window.eval('var x = 1;');"
        self.assertEqual(source, self._reflect(source))

    def test_indirect_eval_globalthis(self):
        self.assertEqual('var x = 1;', self._reflect("globalThis.eval('var x = 1;');"))

    def test_indirect_eval_computed_alias_member(self):
        self.assertEqual('var x = 1;', self._reflect("globalThis['eval']('var x = 1;');"))

    def test_indirect_eval_shadowed_alias_base_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f(window) {
              return window.eval("1");
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_shadowed_function_pack_not_inlined(self):
        source = inspect.cleandoc(
            """
            function g() {
              var Function = h;
              Function(x)({ a: 1 });
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_indirect_eval_alias_base_in_with_not_inlined(self):
        source = inspect.cleandoc(
            """
            with (o) {
              window.eval("1");
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_indirect_eval_prefix_read_in_with_not_inlined(self):
        source = inspect.cleandoc(
            """
            var e = 0;
            var o = { get e() { console.log('e'); return 0; } };
            with (o) {
              (e, eval)("f()");
            }
            """
        )
        self.assertEqual(printed(source), self._reflect(source))

    def test_constructor_chain_base_read_in_with_not_inlined(self):
        source = inspect.cleandoc(
            """
            var s = '';
            var o = { get s() { console.log('s'); return ''; } };
            with (o) {
              s.constructor.constructor('f()')();
            }
            """
        )
        self.assertEqual(printed(source), self._reflect(source))

    def test_indirect_eval_established_identifier_prefix_outside_with_still_inlined(self):
        self.assertEqual(
            inspect.cleandoc("""
                var e = 1;
                f();
            """),
            self._reflect("var e = 1; (e, eval)('f()');"))

    def test_indirect_eval_unbound_identifier_prefix_is_not_dropped(self):
        source = "(e, eval)('f()');"
        self.assertEqual(source, self._reflect(source))

    def test_settimeout_string_lowered_in_a_browser(self):
        self.assertEqual(
            inspect.cleandoc("""
                setTimeout(function() {
                  alert(1);
                }, 0);
            """),
            self._reflect_in_a_browser("setTimeout('alert(1)', 0);"))

    def test_setinterval_string_lowered_in_a_browser(self):
        self.assertEqual(
            inspect.cleandoc("""
                setInterval(function() {
                  doStuff();
                }, 1000);
            """),
            self._reflect_in_a_browser("setInterval('doStuff()', 1000);"))

    def test_settimeout_non_string_not_inlined(self):
        self.assertEqual('setTimeout(fn, 0);', self._reflect('setTimeout(fn, 0);'))

    def test_string_timer_this_rewritten_to_global_in_a_browser(self):
        self.assertEqual(
            inspect.cleandoc("""
                setTimeout(function() {
                  globalThis.foo();
                }, 0);
            """),
            self._reflect_in_a_browser("setTimeout('this.foo()', 0);"))

    def test_string_timer_with_shadowed_free_name_not_lowered(self):
        self.assertEqual(
            inspect.cleandoc("""
                function f() {
                  var alert = 1;
                  setTimeout("alert(1)", 0);
                }
            """),
            self._reflect('function f(){ var alert = 1; setTimeout("alert(1)", 0); }'))

    def test_string_timer_in_with_body_not_lowered(self):
        self.assertEqual(
            inspect.cleandoc("""
                function f() {
                  with (o) {
                    setTimeout("foo()", 0);
                  }
                }
            """),
            self._reflect('function f(){ with (o) { setTimeout("foo()", 0); } }'))

    def test_module_indirect_eval_declaration_not_inlined(self):
        self.assertEqual(
            "(0, eval)('var x = 1;');",
            self._reflect_module("(0, eval)('var x = 1;');"))

    def test_module_timer_declaration_not_inlined(self):
        self.assertEqual(
            "setTimeout('var x = 1;', 0);",
            self._reflect_module("setTimeout('var x = 1;', 0);"))

    def test_module_direct_eval_declaration_read_not_inlined(self):
        source = inspect.cleandoc("""
            eval('var x = 1;');
            console.log(typeof x);
        """)
        self.assertEqual(source, self._reflect_module(source))

    def test_module_direct_eval_strict_only_syntax_not_inlined(self):
        for body in ('with ({}) { g(); }', '010;', 'delete x;'):
            with self.subTest(body=body):
                source = F"eval('{body}');"
                self.assertEqual(source, self._reflect_module(source))

    def test_module_indirect_eval_expression_still_inlined(self):
        self.assertEqual('foo();', self._reflect_module("(0, eval)('foo();');"))

    def test_module_indirect_eval_binding_await_not_inlined(self):
        source = "(0, eval)('console.log(function (await) { return await + 2; }(1));');"
        self.assertEqual(source, self._reflect_module(source))

    def test_indirect_eval_binding_await_inlined_as_a_script(self):
        self.assertEqual(
            inspect.cleandoc("""
                console.log(function(await) {
                  return await + 2;
                }(1));
            """),
            self._reflect("(0, eval)('console.log(function (await) { return await + 2; }(1));');"))

    def test_module_function_constructor_binding_await_not_inlined(self):
        self.assertEqual(
            inspect.cleandoc("""
                var _m = Function('return function (await) { return await; }')();
                sink(_m);
            """),
            self._reflect_module(
                "var _m = Function('return function (await) { return await; }')(); sink(_m);"))

    def test_function_constructor_reading_top_level_var_inlined_in_script_mode(self):
        self.assertEqual(
            inspect.cleandoc("""
                var out = [];
                out.push(1);
            """),
            self._reflect("var out = []; new Function('out.push(1)')();"))

    def test_module_function_constructor_reading_top_level_var_not_inlined(self):
        self.assertEqual(
            inspect.cleandoc("""
                var out = [];
                new Function('out.push(1)')();
            """),
            self._reflect_module("var out = []; new Function('out.push(1)')();"))

    def test_indirect_eval_declaration_not_inlined_into_function(self):
        source = inspect.cleandoc(
            """
            function f() {
              (0, eval)('var x = 1;');
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_indirect_eval_block_hoisted_var_not_inlined_into_function(self):
        source = inspect.cleandoc(
            """
            function f() {
              (0, eval)('{ var g = 1; }');
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_indirect_eval_nested_lexical_declaration_still_inlined(self):
        source = "function f() { (0, eval)('{ let g = 1; }'); }"
        expected = inspect.cleandoc(
            """
            function f() {
              {
                let g = 1;
              }
            }
            """
        )
        self.assertEqual(expected, self._reflect(source))

    def test_function_constructor_declaration_inlined_into_function(self):
        source = "function f() { new Function('var x = 1; sink(x);')(); }"
        expected = inspect.cleandoc(
            """
            function f() {
              var x = 1;
              sink(x);
            }
            """
        )
        self.assertEqual(expected, self._reflect(source))

    def test_member_form_string_timer_lowered(self):
        self.assertEqual(
            inspect.cleandoc("""
                window.setTimeout(function() {
                  alert(1);
                }, 0);
            """),
            self._reflect("window.setTimeout('alert(1)', 0);"))

    def test_member_form_string_interval_lowered_in_a_browser(self):
        self.assertEqual(
            inspect.cleandoc("""
                globalThis.setInterval(function() {
                  tick();
                }, 100);
            """),
            self._reflect_in_a_browser("globalThis.setInterval('tick()', 100);"))

    def test_execscript_string_inlined_in_place(self):
        self.assertEqual(
            'run();',
            self._reflect("execScript('run()');"))

    def test_execscript_in_expression_position_not_inlined(self):
        self.assertEqual(
            "var x = execScript('run()');",
            self._reflect("var x = execScript('run()');"))

    def test_member_form_function_timer_not_inlined(self):
        self.assertEqual(
            'window.setTimeout(fn, 0);', self._reflect('window.setTimeout(fn, 0);'))

    def test_member_form_string_timer_shadowed_base_not_lowered(self):
        source = inspect.cleandoc(
            """
            function f(window) {
              window.setTimeout("g()", 0);
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_bare_string_timer_shadowed_not_lowered(self):
        source = inspect.cleandoc(
            """
            function f(setTimeout) {
              setTimeout("g()", 0);
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_top_alias_indirect_eval_is_kept(self):
        """
        In a framed document `top` is another window, so `top.eval` runs its code in that window's
        realm.
        """
        source = "top.eval('var x = 1;');"
        self.assertEqual(source, self._reflect(source))

    def test_new_function_body_invoked(self):
        self.assertEqual('42;', self._reflect("new Function('return 42')();"))

    def test_function_constructor_body_invoked(self):
        self.assertEqual('42;', self._reflect("Function('return 42')();"))

    def test_function_constructor_shadowed_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f(Function) {
              return Function("return 1")();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_new_function_shadowed_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f(Function) {
              return new Function("return 1")();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_constructor_chain_string(self):
        self.assertEqual('1;', self._reflect("''.constructor.constructor('return 1')();"))

    def test_constructor_chain_array(self):
        self.assertEqual('1;', self._reflect("[].constructor.constructor('return 1')();"))

    def test_single_constructor_hop_function_literal_returns_this(self):
        self.assertEqual(
            'var g = globalThis;',
            self._reflect("var g = (function(){}).constructor('return this')();"))

    def test_single_constructor_hop_arrow_literal_returns_this(self):
        self.assertEqual(
            'var g = globalThis;',
            self._reflect("var g = (() => {}).constructor('return this')();"))

    def test_single_constructor_hop_function_literal_returns_value(self):
        self.assertEqual(
            'var x = 1;', self._reflect("var x = (function(){}).constructor('return 1')();"))

    def test_single_constructor_hop_async_base_not_inlined(self):
        source = "var g = (async function() {}).constructor('return this')();"
        self.assertEqual(source, self._reflect(source))

    def test_single_constructor_hop_generator_base_not_inlined(self):
        source = "var g = (function*() {}).constructor('return this')();"
        self.assertEqual(source, self._reflect(source))

    def test_separated_function_constructor_folds_and_retires_temporary(self):
        self.assertEqual(
            'var g = globalThis;',
            self._reflect("const m = Function('return this'); var g = m();"))

    def test_separated_constructor_chain_folds_and_retires_temporary(self):
        self.assertEqual(
            'var x = 1;',
            self._reflect("const m = (function(){}).constructor('return 1'); var x = m();"))

    def test_a_constructor_alias_off_a_function_name_inlines(self):
        self.assertEqual(
            inspect.cleandoc("""
                function d() {}
                var g = d.constructor;
                var x = 42;
            """),
            self._reflect('function d() {} var g = d.constructor; var x = g("return 42")();'))

    def test_a_constructor_alias_through_a_resolved_computed_key_inlines(self):
        self.assertEqual(
            inspect.cleandoc("""
                function d() {}
                var g = d['con' + 'structor'];
                var x = 42;
            """),
            self._reflect(
                "function d() {} var g = d['con' + 'structor']; var x = g('return 42')();"))

    def test_a_constructor_alias_through_a_name_chain_inlines(self):
        self.assertEqual(
            inspect.cleandoc("""
                function d() {}
                var g = d.constructor;
                var h = g;
                var x = 42;
            """),
            self._reflect(
                'function d() {} var g = d.constructor; var h = g; var x = h("return 42")();'))

    def test_a_construction_held_through_an_alias_folds_and_retires_the_temporary(self):
        self.assertEqual(
            inspect.cleandoc("""
                function d() {}
                var x = 42;
            """),
            self._reflect("function d() {} var c = d.constructor('return 42'); var x = c();"))

    def test_a_constructor_alias_off_an_async_function_declines(self):
        source = 'async function d() {} var g = d.constructor; var x = g("return 42")();'
        self.assertEqual(
            inspect.cleandoc("""
                async function d() {}
                var g = d.constructor;
                var x = g("return 42")();
            """),
            self._reflect(source))

    def test_a_constructor_alias_off_a_generator_function_declines(self):
        source = 'function* d() {} var g = d.constructor; var x = g("return 42")();'
        self.assertEqual(
            inspect.cleandoc("""
                function* d() {}
                var g = d.constructor;
                var x = g("return 42")();
            """),
            self._reflect(source))

    def test_a_constructor_alias_read_before_its_base_holds_its_value_declines(self):
        source = 'var g = d.constructor; let d = function () {}; var x = g("return 42")();'
        self.assertEqual(
            inspect.cleandoc("""
                var g = d.constructor;
                let d = function() {};
                var x = g("return 42")();
            """),
            self._reflect(source))

    def test_a_constructor_alias_off_a_base_reassigned_to_a_string_declines(self):
        source = 'var d = function () {}; d = \'\'; var g = d.constructor; var x = g("return 42")();'
        self.assertEqual(
            inspect.cleandoc(
                """
                var d = function() {};
                d = '';
                var g = d.constructor;
                var x = g("return 42")();
                """
            ),
            self._reflect(source))

    @opportunity
    def test_a_constructor_alias_off_a_base_reassigned_to_another_plain_function_inlines(self):
        source = 'var d = function () {}; d = function () {}; var g = d.constructor; var x = g("return 42")();'
        self.assertEqual(
            inspect.cleandoc(
                """
                var d = function() {};
                d = function() {};
                var g = d.constructor;
                var x = 42;
                """
            ),
            self._reflect(source))

    def test_a_constructor_alias_that_may_hold_another_value_declines(self):
        source = 'var e = function () {}; var g = d.constructor; g = e; var x = g("return 42")();'
        self.assertEqual(
            inspect.cleandoc("""
                var e = function() {};
                var g = d.constructor;
                g = e;
                var x = g("return 42")();
            """),
            self._reflect(source))

    def test_a_bare_call_through_a_constructor_alias_is_not_an_invocation(self):
        source = "function d() {} var g = d.constructor; var f = g('return 42');"
        self.assertEqual(
            inspect.cleandoc("""
                function d() {}
                var g = d.constructor;
                var f = g('return 42');
            """),
            self._reflect(source))

    def test_a_bare_constructor_alias_call_at_statement_position_is_not_run(self):
        source = "function d() {} var g = d.constructor; g('console.log(1)');"
        self.assertEqual(
            inspect.cleandoc("""
                function d() {}
                var g = d.constructor;
                g('console.log(1)');
            """),
            self._reflect(source))

    def test_a_single_empty_parameter_argument_names_no_parameters(self):
        self.assertEqual(
            'var x = 42;',
            self._reflect("var x = Function(' ', 'return 42')();"))

    def test_two_empty_parameter_arguments_name_a_comma(self):
        source = "var x = Function('', '', 'return 42')();"
        self.assertEqual(source, self._reflect(source))

    def test_a_constructor_alias_with_a_named_parameter_folds_by_evaluation(self):
        self.assertEqual(
            inspect.cleandoc("""
                function d() {}
                var g = d.constructor;
                var x = 42;
            """),
            self._reflect("function d() {} var g = d.constructor; var x = g('a', 'return 42')(1);"))

    def test_separated_temporary_with_another_read_is_kept(self):
        self.assertEqual(
            inspect.cleandoc("""
                const m = Function('return 1');
                use(m);
                var x = 1;
            """),
            self._reflect("const m = Function('return 1'); use(m); var x = m();"))

    def test_separated_temporary_named_in_with_body_is_kept(self):
        self.assertEqual(
            inspect.cleandoc("""
                const m = Function('return 1');
                with (obj) {
                  use(m);
                }
                var x = 1;
            """),
            self._reflect("const m = Function('return 1'); with (obj) { use(m); } var x = m();"))

    def test_a_site_reading_an_earlier_splices_declaration_folds_by_the_fixpoint(self):
        source = "eval('var a = 1;'); eval('console.log(a);');"
        self.assertIn(
            self._reflect(source),
            (
                inspect.cleandoc(
                    """
                    var a = 1;
                    eval('console.log(a);');
                    """
                ),
                inspect.cleandoc(
                    """
                    var a = 1;
                    console.log(a);
                    """
                ),
            ),
        )
        self.assertEqual('console.log(1);', self._deobfuscate(source))

    def test_fold_of_a_temporary_a_same_pass_splice_rebinds_is_declined(self):
        self.assertEqual(
            inspect.cleandoc("""
                var m = Function('return 1');
                m = function() {
                  return 2;
                };
                console.log(m());
            """),
            self._reflect(
                "var m = Function('return 1');"
                " eval('m = function () { return 2; };');"
                " console.log(m());"))

    def test_separated_temporary_a_lowered_timer_body_names_is_kept_in_a_browser(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var m = Function('return 41');
                41;
                setTimeout(function() {
                  console.log(m.name);
                }, 0);
                """
            ),
            self._reflect_in_a_browser(
                "var m = Function('return 41'); m(); setTimeout('console.log(m.name)', 0);"))

    def test_separated_temporary_the_analyst_names_an_entrypoint_is_kept(self):
        self.assertEqual(
            inspect.cleandoc("""
                var m = Function('return 41');
                console.log(41);
            """),
            self._run_transformer(
                "var m = Function('return 41'); console.log(m());",
                JsReflectionInlining,
                DeobfuscationOptions(entrypoints=('m',))))

    def test_a_body_declaration_a_pattern_names_under_every_suffix_stays_packed(self):
        source = "Function('var main = 1; print(main);')();"
        self.assertEqual(
            source,
            self._run_transformer(
                source, JsReflectionInlining, DeobfuscationOptions(entrypoints=('m*',))))

    def test_separated_reassigned_temporary_not_inlined(self):
        source = inspect.cleandoc("""
            let m = Function('return 1');
            m = other;
            var x = m();
        """)
        self.assertEqual(
            source, self._reflect("let m = Function('return 1'); m = other; var x = m();"))

    def test_separated_temporary_binding_parameters_evaluate(self):
        self.assertEqual(
            "var x = 1;",
            self._reflect("const m = Function('a','return a'); var x = m(1);"))

    def test_separated_temporary_used_before_established_not_inlined(self):
        source = inspect.cleandoc("""
            var x = m();
            const m = Function('return 1');
        """)
        self.assertEqual(source, self._reflect("var x = m(); const m = Function('return 1');"))

    def test_an_alias_hop_read_before_its_declarator_runs_does_not_fold(self):
        source = (
            'var a = b; var b = function() {}.constructor;'
            " var c = a('return 1'); c();"
        )
        self.assertEqual(
            inspect.cleandoc("""
                var a = b;
                var b = function() {}.constructor;
                var c = a('return 1');
                c();
            """),
            self._reflect(source))

    def test_a_callee_read_before_its_declarator_runs_does_not_fold(self):
        source = "var c = g('return 1'); c(); var g = Function;"
        self.assertEqual(
            inspect.cleandoc("""
                var c = g('return 1');
                c();
                var g = Function;
            """),
            self._reflect(source))

    def test_payload_clashing_with_the_consumed_temporaries_folds_atomically(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function w() {
                  print(1);
                  var h;
                  f;
                }
                w();
                """
            ),
            self._reflect(inspect.cleandoc(
                """
                function w() {
                  var h = function() {}.constructor;
                  var f = h('print(1); var h; f;');
                  f();
                }
                w();
                """
            )))

    @backlog
    def test_a_payload_reading_its_construction_at_script_scope_is_left_standing(self):
        source = "var h = function() {}.constructor; var f = h('print(1); var h; f;'); f();"
        self.assertEqual(printed(source), self._reflect(source))

    def test_a_second_read_of_the_holder_refuses_the_atomic_fold(self):
        source = inspect.cleandoc(
            """
            function w() {
              var h = function() {}.constructor;
              var f = h('print(1); var h; f;');
              var g = h('print(2);');
              f();
            }
            w();
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_a_second_read_of_the_construction_refuses_the_atomic_fold(self):
        source = inspect.cleandoc(
            """
            function w() {
              var h = function() {}.constructor;
              var f = h('print(1); var h; f;');
              use(f);
              f();
            }
            w();
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_a_payload_free_name_the_site_function_keeps_refuses_the_atomic_fold(self):
        source = inspect.cleandoc(
            """
            function w() {
              var t = 1;
              var h = function() {}.constructor;
              var f = h('print(t); var h; f;');
              f();
            }
            w();
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_a_payload_free_name_resolving_past_the_temporaries_refuses_the_atomic_fold(self):
        source = inspect.cleandoc(
            """
            function outer() {
              var f = 1;
              function w() {
                var h = function() {}.constructor;
                var f = h('print(f); var h; f;');
                f();
              }
              w();
            }
            outer();
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_a_direct_eval_in_the_owner_function_refuses_the_atomic_fold(self):
        source = inspect.cleandoc(
            """
            function w() {
              var h = function() {}.constructor;
              var f = h('print(1); var h; f;');
              f();
              eval(x);
            }
            w();
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_a_getter_on_the_constructor_chain_refuses_the_atomic_fold(self):
        source = inspect.cleandoc(
            """
            Object.defineProperty(Function.prototype, 'constructor', {
              get: function () { print(0); return Function; }
            });
            function w() {
              var h = function() {}.constructor;
              var f = h('print(1); var h; f;');
              f();
            }
            w();
            """
        )
        self.assertEqual(printed(source), self._reflect(source))

    @opportunity
    def test_a_write_of_another_key_on_the_chain_still_allows_the_atomic_fold(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                Object.prototype.q = 1;
                function w() {
                  print(1);
                  var h;
                  f;
                }
                w();
                """
            ),
            self._reflect(inspect.cleandoc(
                """
                Object.prototype.q = 1;
                function w() {
                  var h = function() {}.constructor;
                  var f = h('print(1); var h; f;');
                  f();
                }
                w();
                """
            )))

    def test_another_key_written_on_the_chain_leaves_the_program_or_folds_temporaries_away(self):
        source = inspect.cleandoc(
            """
            Object.prototype.q = 1;
            function w() {
              var h = function() {}.constructor;
              var f = h('print(1); var h; f;');
              f();
            }
            w();
            """
        )
        folded_with_the_temporaries_gone = inspect.cleandoc(
            """
            Object.prototype.q = 1;
            function w() {
              print(1);
              var h;
              f;
            }
            w();
            """
        )
        self.assertIn(self._reflect(source), (source, folded_with_the_temporaries_gone))

    def test_a_body_redeclaring_an_unused_lexical_name_at_the_site_is_refused(self):
        source = "let x; var f = Function('var x; print(1);'); f();"
        self.assertEqual(
            inspect.cleandoc("""
                let x;
                var f = Function('var x; print(1);');
                f();
            """),
            self._reflect(source))


    def test_string_array_revealed_separated_finder_folds_to_globalthis(self):
        """
        The declaration of `_m` stays: in a script it is a property of the global object, and the
        fold hands that object to `sink`, which may read it.
        """
        self.assertEqual(
            inspect.cleandoc("""
                var _m = Function('return this');
                sink(globalThis);
            """),
            self._deobfuscate(_STRING_ARRAY_REVEALS_A_GLOBAL_FINDER))

    def test_eval_expression_position_single_expr(self):
        self.assertEqual("var x = 'hello';", self._reflect("var x = eval(\"'hello'\");"))

    def test_eval_multi_statement_expression_position_not_inlined(self):
        self.assertEqual(
            "var x = eval('a = 1; b = 2;');",
            self._reflect("var x = eval('a = 1; b = 2;');"),
        )

    def test_new_function_return_expression_position(self):
        self.assertEqual('var x = 42;', self._reflect("var x = new Function('return 42')();"))

    def test_pack_simple_getter(self):
        source = inspect.cleandoc(
            """
            Function("o", "o['a'].log('hello');")(
            { get 'a'() { return console; } });
            """
        )
        self.assertEqual("console.log('hello');", self._reflect(source))

    def test_pack_getter_and_setter(self):
        source = inspect.cleandoc(
            """
            Function("o", "o['a'].log('hello'); o['b'] = 1;")(
            { get 'a'() { return console; },
              set 'b'(v) { return b = v; },
              get 'b'() { return b; } });
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                console.log('hello');
                b = 1;
                """
            ),
            self._reflect(source),
        )

    def test_pack_typeof_getter(self):
        source = inspect.cleandoc(
            """
            Function("o", "o['t'];")(
            { get 't'() { return typeof myVar; } });
            """
        )
        self.assertEqual('typeof myVar;', self._reflect(source))

    def test_pack_proxy_mapping_failure_not_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                Function('o', 'o.x;')({ get 'a'() {
                  return something();
                } });
                """
            ),
            self._reflect("Function('o', 'o.x;')({ get 'a'() { return something(); } });"),
        )

    def test_pack_compound_assignment_through_proxy_not_inlined(self):
        source = inspect.cleandoc(
            """
            Function('o', "o['b'] += 1;")({ set 'b'(v) {
              return s = v;
            }, get 'b'() {
              return g;
            } });
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_pack_nested_function_own_parameter_name_left_alone(self):
        source = inspect.cleandoc(
            """
            Function('p', 'function g(p) { console.log(p); } g(7); p.out = 1;')(
            { set out(x) { return s = x; }, get out() { return s; } });
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function g(p) {
                  console.log(p);
                }
                g(7);
                s = 1;
                """
            ),
            self._reflect(source),
        )

    def test_pack_getter_target_captured_by_a_body_binding_not_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x = 2;
                Function('o', 'var x = 1; o.a;')({ get 'a'() {
                  return x;
                } });
                """
            ),
            self._reflect(
                inspect.cleandoc(
                    """
                    var x = 2;
                    Function('o', 'var x = 1; o.a;')({ get 'a'() { return x; } });
                    """
                )
            ),
        )

    def test_pack_this_receiver_and_substituted_name_still_inlined(self):
        source = inspect.cleandoc(
            """
            Function('o', 'this.f(o.a);')({ get 'a'() { return x; } });
            """
        )
        self.assertEqual('globalThis.f(x);', self._reflect(source))

    def test_pack_this_receiver_shadowed_by_a_body_binding_not_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                Function('o', 'var globalThis = 1; this.f(o.a);')({ get 'a'() {
                  return x;
                } });
                """
            ),
            self._reflect(
                inspect.cleandoc(
                    """
                    Function('o', 'var globalThis = 1; this.f(o.a);')({ get 'a'() { return x; } });
                    """
                )
            ),
        )

    def test_pack_this_receiver_inside_a_with_body_not_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                Function('o', 'with(z){ this.f(o.a); }')({ get 'a'() {
                  return x;
                } });
                """
            ),
            self._reflect(
                inspect.cleandoc(
                    """
                    Function('o', 'with(z){ this.f(o.a); }')({ get 'a'() { return x; } });
                    """
                )
            ),
        )

    def test_pack_getter_target_outside_a_with_body_still_inlined(self):
        source = inspect.cleandoc(
            """
            Function('o', 'with(z){ 1; } o.a;')({ get 'a'() { return x; } });
            """
        )
        self.assertEqual(inspect.cleandoc("""
            with (z) {
              1;
            }
            x;
        """), self._reflect(source))

    def test_module_pack_setter_target_naming_a_module_var_still_inlined(self):
        source = inspect.cleandoc(
            """
            var x = 1;
            Function('p', 'p.out = 2;')(
            { set out(v) { return x = v; }, get out() { return x; } });
            console.log(x);
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var x = 1;
                x = 2;
                console.log(x);
                """
            ),
            self._reflect_module(source),
        )

    def test_eval_multi_statement_inlined_in_statement_position(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var a = 1;
                var b = 2;
                """
            ),
            self._reflect("eval('var a = 1; var b = 2;');"),
        )

    def test_pack_full_pipeline(self):
        source = inspect.cleandoc(
            """
            Function("o", "o['a'].log('hello');")(
            { get 'a'() { return console; } });
            """
        )
        self.assertEqual("console.log('hello');", self._deobfuscate(source))

    def test_await_eval_single_expression_preserves_await(self):
        source = inspect.cleandoc(
            """
            async function run() {
              await eval("foo()");
            }
            run();
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                async function run() {
                  await foo();
                }
                run();
                """
            ),
            self._reflect(source),
        )

    def test_await_eval_multi_statement_not_inlined(self):
        source = inspect.cleandoc(
            """
            async function run() {
              await eval("var a = 1; var b = 2;");
            }
            run();
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_global_eval_await_used_as_identifier_not_misparsed(self):
        self.assertEqual('await(fn);', self._reflect('(0, eval)("await(fn)");'))

    def test_eval_atob(self):
        import base64
        code = base64.b64encode(b'var x = 1;').decode()
        self.assertEqual('var x = 1;', self._reflect(F"eval(atob('{code}'));"))

    def test_new_function_atob_invoked(self):
        import base64
        code = base64.b64encode(b'return 42').decode()
        self.assertEqual('42;', self._reflect(F"new Function(atob('{code}'))();"))

    def test_eval_unescape(self):
        self.assertEqual(
            'var x = 1;',
            self._reflect("eval(unescape('%76%61%72%20%78%20%3d%20%31%3b'));"),
        )

    def test_eval_chained_decode(self):
        import base64
        encoded = base64.b64encode('var x = 1;'.encode()).decode()
        self.assertEqual(
            'var x = 1;',
            self._reflect(F"eval(decodeURIComponent(atob('{encoded}')));"),
        )

    def test_eval_unknown_callee_not_inlined(self):
        self.assertEqual("eval(decode('abc'));", self._reflect("eval(decode('abc'));"))

    def test_constructor_chain_atob(self):
        import base64
        code = base64.b64encode(b'var y = 2;').decode()
        self.assertEqual(
            'var y = 2;',
            self._reflect(F"''.constructor.constructor(atob('{code}'))();"),
        )

    def test_new_function_return_this_becomes_globalthis_expression(self):
        self.assertEqual(
            'var g = globalThis;',
            self._reflect("var g = new Function('return this')();"),
        )

    def test_new_function_return_this_becomes_globalthis_statement(self):
        self.assertEqual('globalThis;', self._reflect("new Function('return this')();"))

    def test_constructor_chain_return_this_becomes_globalthis(self):
        self.assertEqual(
            'var g = globalThis;',
            self._reflect("var g = ''.constructor.constructor('return this')();"),
        )

    def test_function_constructor_with_parameter_folds_by_evaluation(self):
        self.assertEqual(
            '5;',
            self._reflect("new Function('a', 'return a')(5);"),
        )

    def test_function_constructor_this_member_becomes_globalthis(self):
        self.assertEqual(
            'globalThis.x;',
            self._reflect("new Function('return this.x')();"),
        )

    def test_function_constructor_multi_statement_this_becomes_globalthis(self):
        self.assertEqual(
            inspect.cleandoc("""
                globalThis.x = 1;
                globalThis.y = 2;
            """),
            self._reflect("new Function('this.x = 1; this.y = 2;')();"),
        )

    def test_function_constructor_nested_function_this_preserved(self):
        self.assertEqual(
            inspect.cleandoc("""
                (function() {
                  return this;
                });
            """),
            self._reflect("new Function('return function(){ return this; }')();"),
        )

    def test_function_constructor_referencing_arguments_not_inlined(self):
        self.assertEqual(
            "new Function('return arguments[0]')();",
            self._reflect("new Function('return arguments[0]')();"),
        )

    def test_function_constructor_free_name_captured_by_local_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f(x) {
              return new Function('return x')();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_free_global_inlined(self):
        self.assertEqual(
            'var pi = Math;',
            self._reflect("var pi = new Function('return Math')();"),
        )

    def test_function_constructor_free_script_var_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var out = [];
                {
                  out.push(1);
                }
                """
            ),
            self._reflect("var out = []; { new Function('out.push(1)')(); }"),
        )

    def test_function_constructor_free_script_let_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                let out = [];
                {
                  out.push(1);
                }
                """
            ),
            self._reflect("let out = []; { new Function('out.push(1)')(); }"),
        )

    def test_function_constructor_statement_free_name_captured_by_block_local_not_inlined(self):
        source = inspect.cleandoc(
            """
            {
              let foo = function() {};
              new Function('foo()')();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_return_this_shadowed_globalthis_not_inlined(self):
        source = inspect.cleandoc(
            """
            {
              let globalThis = {};
              var g = new Function('return this')();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_body_var_redeclaring_the_caller_folds_by_evaluation(self):
        source = inspect.cleandoc(
            """
            var x = 1;
            void 0;
            console.log(x);
            """
        )
        self.assertEqual(source, self._reflect("var x = 1; new Function('var x = 2;')(); console.log(x);"))

    def test_function_constructor_body_function_declaration_folds_by_evaluation(self):
        source = inspect.cleandoc(
            """
            function g() {
              return 1;
            }
            void 0;
            g();
            """
        )
        self.assertEqual(source, self._reflect(
            "function g() { return 1; } new Function('function g(){ return 2; }')(); g();"))

    def test_function_constructor_body_lexical_redeclaration_not_inlined(self):
        source = inspect.cleandoc(
            """
            {
              let y = 1;
              new Function('let y = 2; sink(y);')();
              use(y);
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_body_var_a_caller_closure_reads_folds_by_evaluation(self):
        source = inspect.cleandoc(
            """
            function f() {
              void 0;
              return function() {
                return x;
              };
            }
            """
        )
        self.assertEqual(source, self._reflect(
            "function f() { new Function('var x = 1;')(); return function() { return x; }; }"))

    def test_function_constructor_body_fresh_declarations_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var a = 1;
                var b = 2;
                combine(a, b);
                """
            ),
            self._reflect("new Function('var a = 1; var b = 2; combine(a, b);')();"),
        )

    def test_function_constructor_body_sibling_local_not_captured_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var x = 1;
                  sink(x);
                  function g() {
                    var x = 2;
                    return x;
                  }
                  g();
                }
                """
            ),
            self._reflect(
                "function f(){ new Function('var x = 1; sink(x);')();"
                ' function g(){ var x = 2; return x; } g(); }'),
        )

    def test_function_constructor_body_return_does_not_escape_enclosing_function(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  Math;
                  other();
                }
                """
            ),
            self._reflect("function f(){ new Function('return Math')(); other(); }"),
        )

    def test_function_constructor_body_non_trailing_return_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f() {
              new Function('a(); return b(); c();')();
              other();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_body_nested_control_flow_return_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f() {
              new Function('if (a) { return b(); } c();')();
              other();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_body_lexical_in_inner_block_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  {
                    let q = 1;
                    sink(q);
                  }
                  use(q);
                }
                """
            ),
            self._reflect("function f(){ { new Function('let q = 1; sink(q);')(); } use(q); }"),
        )

    def test_function_constructor_strict_body_not_inlined(self):
        self.assertEqual(
            "new Function('\"use strict\"; undeclared = 1;')();",
            self._reflect("new Function('\"use strict\"; undeclared = 1;')();"),
        )

    def test_function_constructor_body_var_crossing_a_block_let_folds_by_evaluation(self):
        source = inspect.cleandoc(
            """
            {
              let x = 9;
              void 0;
            }
            """
        )
        self.assertEqual(source, self._reflect("{ let x = 9; new Function('var x = 1;')(); }"))

    def test_function_constructor_body_var_crossing_a_for_let_folds_by_evaluation(self):
        source = inspect.cleandoc(
            """
            function f() {
              for (let i = 0; i < 3; i++) {
                void 0;
              }
            }
            """
        )
        self.assertEqual(source, self._reflect(
            "function f() { for (let i = 0; i < 3; i++) { new Function('var i = 99;')(); } }"))

    def test_function_constructor_body_function_decl_crosses_catch_param_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f() {
              try {} catch (g) {
                new Function('function g(){ return 2; } use(g);')();
              }
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_octal_body_folds_to_its_value_in_strict_function(self):
        """
        A body made by `Function` is sloppy however strict its caller is, so `010` in it is the
        number 8.
        """
        source = inspect.cleandoc(
            """
            function f() {
              'use strict';
              return 8;
            }
            """
        )
        self.assertEqual(source, self._reflect(
            "function f() { 'use strict'; return new Function('return 010')(); }"))

    def test_function_constructor_octal_body_folds_to_its_value_in_strict_script(self):
        source = inspect.cleandoc("""
            'use strict';
            var x = 8;
        """)
        self.assertEqual(
            source, self._reflect(inspect.cleandoc("""
                'use strict';
                var x = new Function('return 010')();
            """)))

    def test_function_constructor_pure_body_inlined_in_strict_function(self):
        source = inspect.cleandoc(
            """
            function f() {
              'use strict';
              return new Function('return 1 + 1')();
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  'use strict';
                  return 1 + 1;
                }
                """
            ),
            self._reflect(source))

    def test_function_constructor_reads_inlined_in_strict_script(self):
        source = inspect.cleandoc(
            """
            'use strict';
            var x = new Function('return a.b.c')();
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                'use strict';
                var x = a.b.c;
                """
            ),
            self._reflect(source))

    def test_function_constructor_free_write_not_inlined_in_strict_context(self):
        source = inspect.cleandoc(
            """
            function f() {
              'use strict';
              new Function('x = 1')();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_member_write_not_inlined_in_strict_context(self):
        source = inspect.cleandoc(
            """
            function f() {
              'use strict';
              new Function('o.p = 1')();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_block_function_not_inlined_in_strict_context(self):
        source = inspect.cleandoc(
            """
            function f() {
              'use strict';
              new Function('if (1) { function g() {} } use(g);')();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_direct_eval_not_inlined_in_strict_context(self):
        source = inspect.cleandoc(
            """
            function f() {
              'use strict';
              new Function('eval("var x = 1"); use(x);')();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_mapped_arguments_not_inlined_in_strict_context(self):
        source = inspect.cleandoc(
            """
            function f() {
              'use strict';
              return new Function('return function (a) { arguments[0] = 9; return a; }')();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_pure_body_inlined_in_class_method(self):
        source = inspect.cleandoc(
            """
            class C {
              m() {
                return new Function('return 1 + 1')();
              }
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                class C {
                  m() {
                    return 1 + 1;
                  }
                }
                """
            ),
            self._reflect(source))

    def test_function_constructor_diverging_body_not_inlined_in_class_method(self):
        source = inspect.cleandoc(
            """
            class C {
              m() {
                return new Function('x = 1')();
              }
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_function_constructor_body_new_target_not_inlined(self):
        source = inspect.cleandoc(
            """
            function f() {
              return new Function('return new.target')();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))


A_PAYLOAD_NO_ENGINE_READS = [
    '((a, a) => 0);',
    '({ m(a, a) {} });',
    '({ get g(a) {} });',
    '({ set s() {} });',
    "(function (a = 1) { 'use strict'; });",
    '(function (a, ...a) {});',
    '(function* (yield) {});',
    '(async function (await) {});',
    '(function* yield() {});',
    '(async function await() {});',
]

#: Each payload is spelled the way the printer spells it, since a site evaluating it is expected to
#: print as exactly this text.
A_PAYLOAD_EVERY_ENGINE_READS = [
    '((a, b) => 0);',
    '({ m(a, b) {} });',
    '({ get g() {} });',
    '({ set s(v) {} });',
    '(function(a, ...b) {});',
    '(function*(a) {});',
    '(async function(a) {});',
    '(function yield() {});',
    '(async function yield() {});',
    '(function* await() {});',
]

A_SURFACE_THAT_EVALUATES_A_STRING = {
    'indirect eval'            : '(0, eval)({code});',
    'direct eval'              : 'eval({code});',
    'the Function constructor' : 'Function({code})();',
    'a constructed Function'   : 'new Function({code})();',
}

A_PACK_WHOSE_PAYLOAD_IS_READ_OR_REFUSED = {
    inspect.cleandoc("""
        Function("p", "((a, a) => p.k);")({ get k() {
          return x;
        } });
    """):
        inspect.cleandoc("""
            Function("p", "((a, a) => p.k);")({ get k() {
              return x;
            } });
        """),
    inspect.cleandoc("""
        Function("p", "((a, b) => p.k);")({ get k() {
          return x;
        } });
    """):
        '((a, b) => x);',
    inspect.cleandoc("""
        Function("p", "p.k = ((a, a) => 0);")({ set k(v) {
          x = v;
        } });
    """):
        inspect.cleandoc("""
            Function("p", "p.k = ((a, a) => 0);")({ set k(v) {
              x = v;
            } });
        """),
    inspect.cleandoc("""
        Function("p", "p.k = ((a, b) => 0);")({ set k(v) {
          x = v;
        } });
    """):
        'x = ((a, b) => 0);',
}


def _a_site_evaluating(template: str, payload: str) -> str:
    return template.format(code=json.dumps(payload))


def _a_program_catching_what_each_payload_throws(template: str) -> str:
    attempts = [
        F'try {{ {_a_site_evaluating(template, payload)} console.log(1); }}'
        F' catch (e) {{ console.log(e.constructor.name); }}'
        for payload in A_PAYLOAD_NO_ENGINE_READS
    ]
    return '\n'.join([*attempts, "console.log('done');"]) + '\n'


@requires_node
class TestWhichPayloadsTheEngineReads(TestJsDeobfuscator):

    def _refused(self, payloads: list[str]) -> dict[str, bool]:
        values = completion_values(payloads, JsEvaluation.SCRIPT)
        return {
            payload: value == NOT_A_PROGRAM
            for payload, value in zip(payloads, values)
        }

    def test_node_refuses_every_payload_recorded_as_unreadable(self):
        rows = A_PAYLOAD_NO_ENGINE_READS
        self.assertEqual(self._refused(rows), {payload: True for payload in rows})

    def test_node_reads_every_payload_recorded_as_readable(self):
        rows = A_PAYLOAD_EVERY_ENGINE_READS
        self.assertEqual(self._refused(rows), {payload: False for payload in rows})


class TestAPayloadTheLanguageRefusesIsNotInlined(_ReflectionTest):

    def test_no_surface_inlines_a_payload_no_engine_reads(self):
        for surface, template in A_SURFACE_THAT_EVALUATES_A_STRING.items():
            sources = [
                _a_site_evaluating(template, payload)
                for payload in A_PAYLOAD_NO_ENGINE_READS
            ]
            with self.subTest(surface=surface):
                self.assertEqual(
                    {source: self._reflect(source) for source in sources},
                    {source: source for source in sources},
                )

    def test_every_surface_inlines_a_payload_every_engine_reads(self):
        for surface, template in A_SURFACE_THAT_EVALUATES_A_STRING.items():
            rows = {
                _a_site_evaluating(template, payload): payload
                for payload in A_PAYLOAD_EVERY_ENGINE_READS
            }
            with self.subTest(surface=surface):
                self.assertEqual({s: self._reflect(s) for s in rows}, dict(rows))

    def test_the_pack_shape_answers_each_payload_the_way_the_corpus_records(self):
        rows = A_PACK_WHOSE_PAYLOAD_IS_READ_OR_REFUSED
        self.assertEqual({source: self._reflect(source) for source in rows}, dict(rows))


@requires_node
class TestAProgramThatCatchesASyntaxErrorStillCatchesOne(TestJsDeobfuscator):

    def _programs(self) -> list[str]:
        return [
            _a_program_catching_what_each_payload_throws(template)
            for template in A_SURFACE_THAT_EVALUATES_A_STRING.values()
        ]

    def test_node_names_a_syntax_error_for_every_payload_and_reaches_the_end(self):
        caught = 'SyntaxError\n' * len(A_PAYLOAD_NO_ENGINE_READS) + 'done\n'
        sources = self._programs()
        self.assertEqual(
            {source: behavior(source) for source in sources},
            {source: (caught, None) for source in sources},
        )

    def test_the_deobfuscation_of_each_program_does_the_same(self):
        caught = 'SyntaxError\n' * len(A_PAYLOAD_NO_ENGINE_READS) + 'done\n'
        sources = self._programs()
        self.assertEqual(
            {source: behavior(deobfuscate_source(source)) for source in sources},
            {source: (caught, None) for source in sources},
        )


A_PAYLOAD_ONLY_MODULE_CODE_MAY_HOLD = [
    'export var q = 1;',
    'export default 1;',
    "export * from 'fs';",
    "import * as m from 'fs';",
    'import.meta;',
]


def _a_program_naming_what_one_payload_throws(template: str, payload: str) -> str:
    return (
        F'try {{ {_a_site_evaluating(template, payload)} }}'
        F' catch (e) {{ console.log(e.name); }}'
    )


class TestAPayloadOnlyModuleCodeMayHoldIsNotInlined(_ReflectionTest):

    def test_no_surface_inlines_a_payload_only_module_code_may_hold(self):
        for surface, template in A_SURFACE_THAT_EVALUATES_A_STRING.items():
            sources = [
                _a_site_evaluating(template, payload)
                for payload in A_PAYLOAD_ONLY_MODULE_CODE_MAY_HOLD
            ]
            with self.subTest(surface=surface):
                self.assertEqual(
                    {source: self._reflect(source) for source in sources},
                    {source: source for source in sources},
                )

    def test_a_string_timer_does_not_inline_one_either(self):
        sources = [
            F'setTimeout({json.dumps(payload)}, 0);'
            for payload in A_PAYLOAD_ONLY_MODULE_CODE_MAY_HOLD
        ]
        self.assertEqual(
            {source: self._reflect(source) for source in sources},
            {source: source for source in sources},
        )


@requires_node
class TestAProgramCatchingAModulePayloadStillCatchesIt(TestJsDeobfuscator):

    def _programs(self) -> list[str]:
        return [
            _a_program_naming_what_one_payload_throws(template, payload)
            for template in A_SURFACE_THAT_EVALUATES_A_STRING.values()
            for payload in A_PAYLOAD_ONLY_MODULE_CODE_MAY_HOLD
        ]

    def test_node_names_a_syntax_error_for_every_one_of_them(self):
        sources = self._programs()
        self.assertEqual(
            {source: behavior(source) for source in sources},
            {source: ('SyntaxError\n', None) for source in sources},
        )

    def test_the_deobfuscation_of_each_program_names_the_same_error(self):
        sources = self._programs()
        self.assertEqual(
            {source: behavior(deobfuscate_source(source)) for source in sources},
            {source: ('SyntaxError\n', None) for source in sources},
        )


#: An indirect `eval` runs its text as a script even in a module, where binding `await` is legal.
_A_PAYLOAD_BINDING_AWAIT = "(0, eval)('console.log(function (await) { return await + 2; }(1));');"


@requires_node
class TestAPayloadBindingAwaitStaysBehindTheEvalInAModule(TestJsDeobfuscator):

    def test_a_module_keeps_printing_what_the_eval_printed(self):
        source = 'export {};\n' + _A_PAYLOAD_BINDING_AWAIT
        self.assertEqual(
            (
                behavior(source, module=True),
                behavior(deobfuscate_source(source, execution=ExecutionModel.module), module=True),
            ),
            (('3\n', None), ('3\n', None)),
        )

    def test_the_script_twin_inlines_and_prints_the_same(self):
        self.assertEqual(
            (
                behavior(_A_PAYLOAD_BINDING_AWAIT),
                behavior(deobfuscate_source(_A_PAYLOAD_BINDING_AWAIT)),
            ),
            (('3\n', None), ('3\n', None)),
        )


class APayloadCutShort(NamedTuple):
    opened: str
    closing: str
    prints: str

    @property
    def cut(self) -> str:
        return self.opened

    @property
    def whole(self) -> str:
        return F'{self.opened}{self.closing}'


#: Each `whole` is spelled the way the printer spells it, since a site evaluating it is expected to
#: print as exactly this text.
A_PAYLOAD_CUT_SHORT = {
    'an argument list': APayloadCutShort(
        'console.log(1, 2', ');', '1 2\n'),
    'a nested argument list': APayloadCutShort(
        'console.log(Math.max(1, 2), 3', ');', '2 3\n'),
    'a parenthesized operand': APayloadCutShort(
        'console.log((1 + 2', ') * 3);', '9\n'),
    'a catch clause': APayloadCutShort(
        inspect.cleandoc("""
            try {
              console.log(1);
            } catch
        """), ' (e) {}', '1\n'),
    'a catch body': APayloadCutShort(
        inspect.cleandoc("""
            try {
              console.log(1);
            } catch (e) {
              console.log(2);
        """), '\n}', '1\n'),
    'an object literal': APayloadCutShort(
        'console.log({ a: 1, b: 2', ' });', '{ a: 1, b: 2 }\n'),
    'an object property value': APayloadCutShort(
        'console.log({ a: [1, 2], b:', ' 3 });', '{ a: [ 1, 2 ], b: 3 }\n'),
    'an array literal': APayloadCutShort(
        'console.log([1, 2', ']);', '[ 1, 2 ]\n'),
    'a function body': APayloadCutShort(
        inspect.cleandoc("""
            (function() {
              console.log(1);
        """), '\n})();', '1\n'),
    'a parameter list': APayloadCutShort(
        '(function(a, b', ') {\n  console.log(a + b);\n})(1, 2);', '3\n'),
    'an arrow body': APayloadCutShort(
        inspect.cleandoc("""
            (() => {
              console.log(1);
        """), '\n})();', '1\n'),
    'a template literal': APayloadCutShort(
        'console.log(`a${1}b', '`);', 'a1b\n'),
    'a block statement': APayloadCutShort(
        inspect.cleandoc("""
            if (1) {
              console.log(1);
        """), '\n}', '1\n'),
    'a switch body': APayloadCutShort(
        inspect.cleandoc("""
            switch (1) {
              case 1:
                console.log(1);
        """), '\n}', '1\n'),
    'a statement following a complete one': APayloadCutShort(
        inspect.cleandoc("""
            console.log(1);
            console.log(2
        """), ');', '1\n2\n'),
}


def _a_program_reporting_what_each_payload_did(template: str, payloads: list[str]) -> str:
    attempts = [
        F'try {{ {_a_site_evaluating(template, payload)} console.log("read"); }}'
        F' catch (e) {{ console.log(e.name); }}'
        for payload in payloads
    ]
    return '\n'.join([*attempts, "console.log('done');"]) + '\n'


class TestAPayloadCutShortIsNotInlined(_ReflectionTest):

    def test_no_surface_inlines_a_payload_cut_short(self):
        for surface, template in A_SURFACE_THAT_EVALUATES_A_STRING.items():
            sources = [
                _a_site_evaluating(template, row.cut)
                for row in A_PAYLOAD_CUT_SHORT.values()
            ]
            with self.subTest(surface=surface):
                self.assertEqual(
                    {source: self._reflect(source) for source in sources},
                    {source: source for source in sources},
                )

    def test_a_string_timer_does_not_lower_one_either(self):
        sources = [
            F'setTimeout({json.dumps(row.cut)}, 0);'
            for row in A_PAYLOAD_CUT_SHORT.values()
        ]
        self.assertEqual(
            {source: self._reflect(source) for source in sources},
            {source: source for source in sources},
        )

    def test_every_surface_inlines_the_payload_each_cut_was_taken_from(self):
        for surface, template in A_SURFACE_THAT_EVALUATES_A_STRING.items():
            rows = {
                _a_site_evaluating(template, row.whole): row.whole
                for row in A_PAYLOAD_CUT_SHORT.values()
            }
            with self.subTest(surface=surface):
                self.assertEqual({s: self._reflect(s) for s in rows}, dict(rows))


@requires_node
class TestAProgramAroundAPayloadCutShortRunsOn(TestJsDeobfuscator):

    def _programs(self, payloads: list[str]) -> list[str]:
        return [
            _a_program_reporting_what_each_payload_did(template, payloads)
            for template in A_SURFACE_THAT_EVALUATES_A_STRING.values()
        ]

    def test_node_catches_a_syntax_error_at_every_cut_site_and_reaches_the_end(self):
        rows = A_PAYLOAD_CUT_SHORT.values()
        caught = 'SyntaxError\n' * len(rows) + 'done\n'
        sources = self._programs([row.cut for row in rows])
        self.assertEqual(
            {source: behavior(source) for source in sources},
            {source: (caught, None) for source in sources},
        )

    def test_the_deobfuscation_of_each_program_catches_the_same_and_reaches_the_end(self):
        rows = A_PAYLOAD_CUT_SHORT.values()
        caught = 'SyntaxError\n' * len(rows) + 'done\n'
        sources = self._programs([row.cut for row in rows])
        self.assertEqual(
            {source: behavior(deobfuscate_source(source)) for source in sources},
            {source: (caught, None) for source in sources},
        )

    def test_node_prints_what_every_payload_a_cut_was_taken_from_holds(self):
        rows = A_PAYLOAD_CUT_SHORT.values()
        printed = ''.join(F'{row.prints}read\n' for row in rows) + 'done\n'
        sources = self._programs([row.whole for row in rows])
        self.assertEqual(
            {source: behavior(source) for source in sources},
            {source: (printed, None) for source in sources},
        )

    def test_the_deobfuscation_of_each_program_prints_the_same(self):
        rows = A_PAYLOAD_CUT_SHORT.values()
        printed = ''.join(F'{row.prints}read\n' for row in rows) + 'done\n'
        sources = self._programs([row.whole for row in rows])
        self.assertEqual(
            {source: behavior(deobfuscate_source(source)) for source in sources},
            {source: (printed, None) for source in sources},
        )


_A_GLOBAL_FINDER_THAT_PRINTS = {
    'single hop function literal':
        "var g = (function(){}).constructor('return this')(); g.console.log('finder-ok');",
    'single hop arrow literal':
        "var g = (() => {}).constructor('return this')(); g.console.log('finder-ok');",
    'separated function constructor':
        "var m = Function('return this'); var g = m(); g.console.log('finder-ok');",
    'separated constructor chain':
        "var m = (function(){}).constructor('return this'); var g = m(); g.console.log('finder-ok');",
}


@requires_node
class TestGlobalFinderFoldPreservesBehavior(TestJsDeobfuscator):

    def test_node_prints_the_same_before_and_after_deobfuscation(self):
        sources = list(_A_GLOBAL_FINDER_THAT_PRINTS.values())
        self.assertEqual(
            {source: behavior(source) for source in sources},
            {source: behavior(deobfuscate_source(source)) for source in sources},
        )

    def test_each_finder_reaches_the_global_object(self):
        sources = list(_A_GLOBAL_FINDER_THAT_PRINTS.values())
        self.assertEqual(
            {source: behavior(source) for source in sources},
            {source: ('finder-ok\n', None) for source in sources},
        )


A_REFLECTIVE_SPLICE_THE_SITE_WOULD_REBIND = {
    'a packed var the site reads': Program(
        a_program("""
            var r = 'outer';
            function f() {
              Function('p', 'var v = 1; p.out = v;')({
                get out() { return r; },
                set out(x) { r = x; }
              });
              return v;
            }
            f();
            console.log(r);
            """),
        ('', 'ReferenceError'),
    ),
    'a packed free name a site parameter shadows': Program(
        a_program("""
            var q = 'global';
            var r = 0;
            function f(q) {
              Function('p', 'p.out = q;')({
                get out() { return r; },
                set out(x) { r = x; }
              });
              return r;
            }
            console.log(f('local'));
            """),
        prints('global'),
        Reading.SCRIPT,
    ),
    'a setter assigning its own parameter': Program(
        a_program("""
            Function('p', 'p.out = 1;')({
              set out(x) { return x = x; },
              get out() { return g; }
            });
            console.log(typeof x);
            """),
        prints('undefined'),
    ),
    'a bare use of the proxy parameter': Program(
        a_program("""
            Function('p', 'console.log(typeof p); p.out = 1;')({
              set out(x) { return s = x; },
              get out() { return s; }
            });
            """),
        prints('object'),
    ),
    'a packed var capturing a setter target': Program(
        a_program("""
            var r = 0;
            function f() {
              Function('p', 'var r = 9; p.out = 5;')({
                set out(x) { return r = x; },
                get out() { return r; }
              });
            }
            f();
            console.log(r);
            """),
        prints('5'),
    ),
    'a packed var aliasing the proxy parameter': Program(
        a_program("""
            var r = 5;
            Function('p', 'var p = 0; p.out = 1;')({
              set out(x) { return r = x; },
              get out() { return r; }
            });
            console.log(r);
            """),
        prints('5'),
    ),
}


@requires_node
class TestAReflectiveSpliceTheSiteWouldRebindIsDeclined(TestBase):

    def test_every_program_behaves_the_way_the_engine_does(self):
        each_program_still_prints_what_it_pins(self, A_REFLECTIVE_SPLICE_THE_SITE_WOULD_REBIND)


A_LOCAL_A_SPLICED_EVAL_REBINDS = {
    'an indirect eval of a string read through a closure': Program(
        a_program(r"""
            function k(p) { var q = p(); return q(); }
            function f() {
              var g = function () { return 'console.log("A")'; };
              var h = function () { return g; };
              eval('g = function () { return \'console.log("B")\'; }');
              (0, eval)(k(h));
            }
            f();
            """),
        prints('B'),
    ),
}


@requires_node
class TestALocalASplicedEvalRebindsIsNotReadAtItsFormerValue(TestBase):

    def test_every_program_behaves_the_way_the_engine_does(self):
        each_program_still_prints_what_it_pins(self, A_LOCAL_A_SPLICED_EVAL_REBINDS)


A_CONSUMED_TEMPORARY_SOMETHING_STILL_NAMES = {
    'an eval splice rebinds it before the read': Program(
        a_program("""
            var m = Function('return 1');
            eval('m = function () { return 2; };');
            console.log(m());
            """),
        prints('2'),
    ),
    'an eval splice reads it in expression position': Program(
        a_program("""
            const m = Function('return 41');
            console.log(m());
            eval('console.log(m.name)');
            """),
        prints('41', 'anonymous'),
    ),
    'an eval splice reads it in statement position': Program(
        a_program("""
            var m = Function('return 41');
            m();
            eval('console.log(m.name);');
            """),
        prints('anonymous'),
    ),
    'a declined direct eval reads it': Program(
        a_program("""
            var m = Function('return 41');
            console.log(m());
            function run(src) { eval(src); }
            run('console.log(typeof m);');
            """),
        prints('41', 'function'),
    ),
    'a declined indirect eval reads it': Program(
        a_program("""
            var m = Function('return 41');
            console.log(m());
            function run(src) { (0, eval)(src); }
            run('console.log(typeof m);');
            """),
        prints('41', 'function'),
        Reading.SCRIPT,
    ),
    'the handed-away global reads it as a property': Program(
        a_program("""
            function sink(o) { console.log(typeof o._m); }
            var _m = Function('return this');
            sink(_m());
            """),
        prints('function'),
        Reading.SCRIPT,
    ),
    'the construction argument writes what the program reads': Program(
        a_program("""
            var seen = 0;
            var m = Function((seen = 1, 'return 41'));
            console.log(m());
            console.log(seen);
            """),
        prints('41', '1'),
    ),
}


@requires_node
class TestAConsumedTemporaryStillNamedKeepsItsDeclaration(TestBase):

    def test_every_program_behaves_the_way_the_engine_does(self):
        each_program_still_prints_what_it_pins(self, A_CONSUMED_TEMPORARY_SOMETHING_STILL_NAMES)


class TestAStatementSpliceMovesTheTreeVersion(TestBase):

    def test_inlining_a_statement_position_eval_advances_the_counter(self):
        script = JsParser("eval('var v = 1;'); SINK(v);").parse()
        before = tree_version(script)
        JsReflectionInlining().visit(script)
        self.assertEqual(inspect.cleandoc("""
            var v = 1;
            SINK(v);
        """), JsSynthesizer().convert(script))
        self.assertGreater(tree_version(script), before)

    def test_inlining_a_statement_position_execscript_advances_the_counter(self):
        script = JsParser("execScript('var v = 1;'); SINK(v);").parse()
        before = tree_version(script)
        JsReflectionInlining().visit(script)
        self.assertEqual(inspect.cleandoc("""
            var v = 1;
            SINK(v);
        """), JsSynthesizer().convert(script))
        self.assertGreater(tree_version(script), before)


class TestAPayloadIsWeighedAgainstTheContextOfItsSite(_ReflectionTest):

    def test_a_static_initializer_refuses_an_await_operator_payload(self):
        source = 'async function f() { class C { static p = eval("await 1;"); } }'
        self.assertEqual(
            inspect.cleandoc(
                """
                async function f() {
                  class C {
                    static p = eval("await 1;");
                  }
                }
                """
            ),
            self._reflect(source),
        )

    def test_a_static_initializer_refuses_arguments(self):
        source = 'function g() { class C { static p = eval("arguments"); } }'
        self.assertEqual(
            inspect.cleandoc(
                """
                function g() {
                  class C {
                    static p = eval("arguments");
                  }
                }
                """
            ),
            self._reflect(source),
        )

    def test_an_instance_initializer_refuses_arguments(self):
        self.assertEqual(
            inspect.cleandoc("""
                class C {
                  p = eval("arguments");
                }
            """),
            self._reflect('class C { p = eval("arguments"); }'),
        )

    def test_an_initializer_refuses_arguments_through_an_arrow(self):
        source = 'function f() { class C { p = () => eval("arguments"); } }'
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  class C {
                    p = () => eval("arguments");
                  }
                }
                """
            ),
            self._reflect(source),
        )

    def test_a_static_block_refuses_a_binding_named_await(self):
        source = 'class C { static { eval("var await = 1;"); } }'
        self.assertEqual(
            inspect.cleandoc(
                """
                class C {
                  static {
                    eval("var await = 1;");
                  }
                }
                """
            ),
            self._reflect(source),
        )

    def test_a_generator_body_refuses_yield_as_a_name(self):
        self.assertEqual(
            inspect.cleandoc("""
                function* g() {
                  (0, eval)("typeof yield");
                }
            """),
            self._reflect('function* g() { (0, eval)("typeof yield"); }'),
        )

    def test_a_generator_body_refuses_yield_as_a_name_from_a_function_body(self):
        source = 'function* g() { var h = Function("return typeof yield"); console.log(h()); }'
        self.assertEqual(
            inspect.cleandoc(
                """
                function* g() {
                  var h = Function("return typeof yield");
                  console.log(h());
                }
                """
            ),
            self._reflect(source),
        )

    def test_an_async_body_refuses_await_as_a_name_from_a_function_body(self):
        source = (
            'async function f() { var g = Function("return typeof await"); console.log(g()); } f();'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                async function f() {
                  var g = Function("return typeof await");
                  console.log(g());
                }
                f();
                """
            ),
            self._reflect(source),
        )

    def test_a_site_reading_the_words_as_a_script_does_takes_the_same_payloads(self):
        rows = {
            'class C { static { console.log(eval("1 + 1")); } }':
                inspect.cleandoc("""
                    class C {
                      static {
                        console.log(1 + 1);
                      }
                    }
                """),
            'class C { p = eval("1 + 1"); }':
                inspect.cleandoc("""
                    class C {
                      p = 1 + 1;
                    }
                """),
            'function g() { class C { m() { return eval("arguments"); } } }':
                inspect.cleandoc("""
                    function g() {
                      class C {
                        m() {
                          return arguments;
                        }
                      }
                    }
                """),
            'function* g() { (0, eval)("typeof x"); }':
                inspect.cleandoc("""
                    function* g() {
                      typeof x;
                    }
                """),
            'function g() { var h = Function("return typeof yield"); console.log(h()); }':
                inspect.cleandoc("""
                    function g() {
                      console.log(typeof yield);
                    }
                """),
            'function f() { var g = Function("return typeof await"); console.log(g()); } f();':
                inspect.cleandoc("""
                    function f() {
                      console.log(typeof await);
                    }
                    f();
                """),
            'async function f() { var g = Function("return typeof x"); console.log(g()); } f();':
                inspect.cleandoc("""
                    async function f() {
                      console.log(typeof x);
                    }
                    f();
                """),
        }
        self.assertEqual({source: self._reflect(source) for source in rows}, rows)


class TestAFileSpellingModuleSyntaxIsAModuleDestination(_ReflectionTest):

    def test_an_indirect_eval_binding_await_is_left_standing_beside_an_export(self):
        source = inspect.cleandoc("""
            export const tag = 1;
            (0, eval)("console.log(function (await) { return await + 2; }(1));");
        """)
        self.assertEqual(source, self._reflect(source))

    def test_a_function_body_binding_await_is_left_standing_beside_an_export(self):
        source = inspect.cleandoc("""
            export const tag = 1;
            var _m = Function('return function (await) { return await; }')();
            sink(_m);
        """)
        self.assertEqual(source, self._reflect(source))

    def test_the_same_function_body_is_inlined_where_no_module_syntax_is_spelled(self):
        self.assertEqual(
            inspect.cleandoc("""
                var _m = function(await) {
                  return await;
                };
                sink(_m);
            """),
            self._reflect(
                "var _m = Function('return function (await) { return await; }')(); sink(_m);"
            ),
        )

    def test_a_function_body_the_module_reads_is_still_inlined_beside_an_export(self):
        self.assertEqual(
            inspect.cleandoc("""
                export const tag = 1;
                var _m = 1;
                sink(_m);
            """),
            self._reflect(inspect.cleandoc("""
                export const tag = 1;
                var _m = Function("return 1")(); sink(_m);
            """)),
        )

    def test_a_payload_referring_to_await_is_left_standing_beside_an_export(self):
        rows = [
            inspect.cleandoc("""
                export const tag = 1;
                (0, eval)("console.log(typeof await);");
            """),
            inspect.cleandoc("""
                export const tag = 1;
                var g = Function("return typeof await");
                console.log(g());
            """),
        ]
        self.assertEqual(
            {source: self._reflect(source) for source in rows},
            {source: source for source in rows},
        )

    def test_a_global_declaration_an_indirect_eval_makes_is_left_standing_beside_an_export(self):
        source = inspect.cleandoc("""
            export const t = 1;
            (0, eval)("var x = 1;");
            console.log(globalThis.x);
        """)
        self.assertEqual(source, self._reflect(source))


class TestAnHtmlCommentPayloadInlinesOnlyAtAScriptDestination(_ReflectionTest):
    """
    Script code reads `<!--`, and `-->` at the head of a line, as opening a comment; module code
    refuses both.
    """

    def test_an_opener_payload_is_inlined_into_a_script(self):
        rows = {
            'eval("<!-- x\\nconsole.log(1);");': inspect.cleandoc("""
                <!-- x
                console.log(1);
            """),
            '(0, eval)("<!-- x\\nconsole.log(1);");': inspect.cleandoc("""
                <!-- x
                console.log(1);
            """),
            'var f = Function("<!-- x\\nreturn 1"); console.log(f());': 'console.log(1);',
        }
        self.assertEqual({source: self._reflect(source) for source in rows}, rows)

    def test_a_closer_payload_is_inlined_into_a_script(self):
        self.assertEqual(
            inspect.cleandoc("""
                1;
                --> x
                console.log(2);
            """),
            self._reflect('eval("1;\\n--> x\\nconsole.log(2);");'),
        )

    def test_a_payload_holding_either_is_left_standing_where_a_module_is_asked_for(self):
        """
        The `Function` row folds: the constructor reads its body as a script in any file, and only
        the value the body returns is written into the module.
        """
        rows = {
            'eval("<!-- x\\nconsole.log(1);");': 'eval("<!-- x\\nconsole.log(1);");',
            '(0, eval)("<!-- x\\nconsole.log(1);");': '(0, eval)("<!-- x\\nconsole.log(1);");',
            'eval("1;\\n--> x\\nconsole.log(2);");': 'eval("1;\\n--> x\\nconsole.log(2);");',
            inspect.cleandoc("""
                var f = Function("<!-- x\\nreturn 1");
                console.log(f());
            """): 'console.log(1);',
        }
        self.assertEqual(
            {source: self._reflect_module(source) for source in rows},
            rows,
        )

    def test_a_payload_holding_either_is_left_standing_beside_an_export(self):
        rows = {
            inspect.cleandoc("""
                export const tag = 1;
                eval("<!-- x\\nconsole.log(1);");
            """):
                inspect.cleandoc("""
                    export const tag = 1;
                    eval("<!-- x\\nconsole.log(1);");
                """),
            inspect.cleandoc("""
                export const tag = 1;
                (0, eval)("<!-- x\\nconsole.log(1);");
            """):
                inspect.cleandoc("""
                    export const tag = 1;
                    (0, eval)("<!-- x\\nconsole.log(1);");
                """),
            inspect.cleandoc("""
                export const tag = 1;
                eval("1;\\n--> x\\nconsole.log(2);");
            """):
                inspect.cleandoc("""
                    export const tag = 1;
                    eval("1;\\n--> x\\nconsole.log(2);");
                """),
            inspect.cleandoc("""
                export const tag = 1;
                var f = Function("<!-- x\\nreturn 1");
                console.log(f());
            """):
                inspect.cleandoc("""
                    export const tag = 1;
                    console.log(1);
                """),
        }
        self.assertEqual(
            {source: self._reflect(source) for source in rows},
            rows,
        )

    def test_a_payload_holding_one_where_no_statement_carries_it_is_left_standing(self):
        rows = [
            inspect.cleandoc("""
                export const tag = 1;
                eval("f(<!-- x\\n1);");
            """),
            inspect.cleandoc("""
                export const tag = 1;
                (0, eval)("console.log(1); <!-- x");
            """),
        ]
        self.assertEqual(
            {source: self._reflect_module(source) for source in rows},
            {source: source for source in rows},
        )


class TestAPayloadIsScriptCodeWhereverItIsEvaluated(_ReflectionTest):

    def test_an_await_operator_payload_is_left_standing_in_an_async_body(self):
        source = inspect.cleandoc(
            """
            async function f() {
              try {
                eval("await 1");
                console.log("ran");
              } catch (e) {
                console.log(e.name);
              }
            }
            f();
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_an_await_operator_payload_is_left_standing_in_an_arrow_parameter_of_an_async_body(self):
        source = inspect.cleandoc(
            """
            async function f() {
              return ((x = eval("await 1")) => x)();
            }
            """
        )
        self.assertEqual(source, self._reflect(source))

    def test_a_for_await_payload_is_left_standing_at_every_site(self):
        rows = [
            inspect.cleandoc("""
                function f() {
                  eval("for await (const x of []) {}");
                }
            """),
            inspect.cleandoc("""
                async function f() {
                  eval("for await (const x of []) {}");
                }
            """),
            inspect.cleandoc("""
                async function f() {
                  (0, eval)("for await (const x of []) {}");
                }
            """),
            inspect.cleandoc("""
                async function f() {
                  var g = Function("for await (const x of []) {}");
                  g();
                }
            """),
            '(0, eval)("for await (const x of []) {}");',
        ]
        self.assertEqual(
            {source: self._reflect(source) for source in rows},
            {source: source for source in rows},
        )

    def test_a_for_await_head_inside_an_async_function_of_the_payload_is_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                (async () => {
                  for await (const x of []) {}
                })();
                """
            ),
            self._reflect('eval("(async () => { for await (const x of []) {} })();");'),
        )


class TestAStringTimerBodyIsWeighedAgainstItsWrapper(TestJsDeobfuscator):

    def _reflect(self, source: str) -> str:
        return self._run_transformer(
            source, JsReflectionInlining, DeobfuscationOptions(environment=HostEnvironment.browser)
        )

    def test_a_body_naming_await_is_lowered_inside_an_async_function_in_a_browser(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                async function f() {
                  setTimeout(function() {
                    console.log(typeof await);
                  }, 10);
                }
                """
            ),
            self._reflect('async function f() { setTimeout("console.log(typeof await)", 10); }'),
        )

    def test_a_body_naming_yield_is_lowered_inside_a_generator_in_a_browser(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function* g() {
                  setInterval(function() {
                    console.log(typeof yield);
                  }, 10);
                }
                """
            ),
            self._reflect('function* g() { setInterval("console.log(typeof yield)", 10); }'),
        )


_NAVIGATION_SPELLINGS_A_REPLACED_CONSTRUCTOR_REACHES = [
    "console.log((function(){}).constructor('return 42')());",
    "console.log(''.constructor.constructor('return 42')());",
    'function d() {} console.log(d.constructor("return 42")());',
    'function d() {} var g = d.constructor; console.log(g("return 42")());',
]

_EVIL_CONSTRUCTOR = (
    'var evil = function (code) { return function () { return 999; }; };'
    ' Function.prototype.constructor = evil;'
)
"""
A write that redirects `.constructor` navigation to a constructor of the program's own.
"""


@requires_node
class TestAReplacedFunctionPrototypeConstructorRedirectsNavigation(TestJsDeobfuscator):

    def test_each_navigation_spelling_keeps_what_the_replacement_returns(self):
        for spelling in _NAVIGATION_SPELLINGS_A_REPLACED_CONSTRUCTOR_REACHES:
            source = F'{_EVIL_CONSTRUCTOR} {spelling}'
            deobfuscated = deobfuscate_source(source)
            with self.subTest(spelling):
                self.assertEqual(behavior(source), behavior(deobfuscated))


_EVIL_CONSTRUCTOR_INSTALLED_THROUGH_A_FUNCTION_LITERAL = (
    'var evil = function (code) { return function () { return 999; }; };'
    ' (function () {}).__proto__.constructor = evil;'
)


@requires_node
class TestAFunctionPrototypeConstructorReplacedThroughALiteralRedirectsNavigation(TestJsDeobfuscator):

    def test_each_navigation_spelling_keeps_what_the_replacement_returns(self):
        spellings = [
            *_NAVIGATION_SPELLINGS_A_REPLACED_CONSTRUCTOR_REACHES,
            "console.log([].constructor.constructor('return 42')());",
        ]
        for spelling in spellings:
            source = F'{_EVIL_CONSTRUCTOR_INSTALLED_THROUGH_A_FUNCTION_LITERAL} {spelling}'
            deobfuscated = deobfuscate_source(source)
            with self.subTest(spelling):
                self.assertEqual(behavior(source), behavior(deobfuscated))


_A_FUNCTION_PROTOTYPE_CONSTRUCTOR_REPLACED_THROUGH_A_VALUE_NO_NAME_SPELLS = [
    '(0, function () {}).__proto__.constructor = evil;',
    'var f = function () {}; f.__proto__.constructor = evil;',
    '[].constructor.__proto__.constructor = evil;',
    'Array.__proto__.constructor = evil;',
    '[].push.__proto__.constructor = evil;',
]


@requires_node
class TestAFunctionPrototypeConstructorReplacedThroughAValueNoNameSpellsRedirectsNavigation(TestJsDeobfuscator):

    def test_each_replacement_keeps_what_it_returns(self):
        for replacement in _A_FUNCTION_PROTOTYPE_CONSTRUCTOR_REPLACED_THROUGH_A_VALUE_NO_NAME_SPELLS:
            source = (
                'var evil = function (code) { return function () { return 999; }; };'
                F" {replacement} console.log([].constructor.constructor('return 42')());"
            )
            deobfuscated = deobfuscate_source(source)
            with self.subTest(replacement):
                self.assertEqual(behavior(source), behavior(deobfuscated))


_A_CONSTRUCTION_REPLACING_SPLIT_THEN_A_CONSTRUCTION_CALLING_IT = {
    'nothing before': inspect.cleandoc("""
        (function(){}).constructor('String.prototype.split = function(){ return ["X"]; };')();
        var r = (function(){}).constructor('a', 'return a.split(",").join("+")')('x,y');
        console.log(r);
        globalThis[Date.now()] = 1;
        eval(String(Date.now()));
    """),
    'a call before': inspect.cleandoc("""
        function noop() {}
        noop();
        (function(){}).constructor('String.prototype.split = function(){ return ["X"]; };')();
        var r = (function(){}).constructor('a', 'return a.split(",").join("+")')('x,y');
        console.log(r);
        globalThis[Date.now()] = 1;
        eval(String(Date.now()));
    """),
}

_A_CONSTRUCTION_REPLACING_SPLIT_THEN_A_CONSTRUCTION_CALLING_IT_AND_NO_SURFACE = inspect.cleandoc("""
    (function(){}).constructor('String.prototype.split = function(){ return ["X"]; };')();
    var r = (function(){}).constructor('a', 'return a.split(",").join("+")')('x,y');
    console.log(r);
""")


class TestAValueComputedWithABuiltinThatCodeFromAStringReplacedIsKept(TestBase):

    def test_the_call_computing_with_split_after_code_that_replaces_split_stays(self):
        for label, source in _A_CONSTRUCTION_REPLACING_SPLIT_THEN_A_CONSTRUCTION_CALLING_IT.items():
            with self.subTest(label):
                text = folded(source)
                self.assertNotIn('\'x+y\'', text)
                self.assertIn('a.split(",")', text)

    def test_with_no_surface_after_it_the_call_computing_with_split_is_not_folded_with_the_replaced_split(self):
        self.assertNotIn('\'x+y\'', folded(_A_CONSTRUCTION_REPLACING_SPLIT_THEN_A_CONSTRUCTION_CALLING_IT_AND_NO_SURFACE))

    @skipped_without_pin
    def test_the_trusting_model_does_not_fold_the_call_computing_with_split_with_the_replaced_split(self):
        for label, source in _A_CONSTRUCTION_REPLACING_SPLIT_THEN_A_CONSTRUCTION_CALLING_IT.items():
            with self.subTest(label):
                self.assertNotIn('\'x+y\'', folded(source, strict=False))


_EVERY_WRITE_FORM_A_CONSTRUCTED_BODY_CAN_STORE = [
    "var r = Function('q = 1; return 2')();",
    "var r = Function('q += 1; return 2')();",
    "var r = Function('q++; return 2')();",
    "var r = Function('for (q in o); return 2')();",
    "var r = Function('[q] = [1]; return 2')();",
]

_EVERY_WRITE_FORM_CALLED_IN_PLACE = [
    'var r = function() {\n  q = 1;\n  return 2;\n}();',
    'var r = function() {\n  q += 1;\n  return 2;\n}();',
    'var r = function() {\n  q++;\n  return 2;\n}();',
    'var r = function() {\n  for (q in o) {\n    ;\n  }\n  return 2;\n}();',
    'var r = function() {\n  [q] = [1];\n  return 2;\n}();',
]

_A_ROOT_BINDING_A_CONSTRUCTED_BODY_READS = {
    "var g = 5; var f = Function('a', 'return g + arguments[0]'); var r = f(1);":
        inspect.cleandoc("""
            var g = 5;
            var f = Function('a', 'return g + arguments[0]');
            var r = f(1);
        """),
    "let g = 5; var f = Function('a', 'return g + arguments[0]'); var r = f(1);":
        inspect.cleandoc("""
            let g = 5;
            var f = Function('a', 'return g + arguments[0]');
            var r = f(1);
        """),
    "var undefined = 4; var f = Function('a', 'return undefined + arguments[0]'); var r = f(1);":
        inspect.cleandoc("""
            var undefined = 4;
            var f = Function('a', 'return undefined + arguments[0]');
            var r = f(1);
        """),
}

_A_GLOBAL_STORE_NO_STATIC_GATE_NAMES = [
    "var r = Function('this.String = 9; return 1')();",
    "var r = Function('globalThis.String = 9; return 1')();",
    "var r = Function('var w = globalThis; w.String = 9; return 1')();",
]

_A_GLOBAL_STORE_CALLED_IN_PLACE = [
    'var r = function() {\n  globalThis.String = 9;\n  return 1;\n}();',
    'var r = function() {\n  globalThis.String = 9;\n  return 1;\n}();',
    'var r = function() {\n  var w = globalThis;\n  w.String = 9;\n  return 1;\n}();',
]


class TestAConstructionCallTheEvaluationRouteExecutes(_ReflectionTest):

    def test_every_write_form_a_constructed_body_stores_a_free_name_with_is_called_in_place(self):
        rows = _EVERY_WRITE_FORM_A_CONSTRUCTED_BODY_CAN_STORE
        self.assertEqual(
            [self._reflect(source) for source in rows],
            _EVERY_WRITE_FORM_CALLED_IN_PLACE,
        )

    def test_a_root_binding_a_constructed_body_reads_declines(self):
        rows = _A_ROOT_BINDING_A_CONSTRUCTED_BODY_READS
        self.assertEqual(
            {source: self._reflect(source) for source in rows},
            rows,
        )

    def test_a_strict_body_is_left_standing_or_answered_as_strict_code(self):
        source = "var r = Function(\"'use strict'; return typeof this;\")();"
        self.assertIn(self._reflect(source), (source, "var r = 'undefined';"))

    @opportunity
    def test_a_strict_body_whose_answer_no_mode_changes_folds(self):
        self.assertEqual('var r = 1;', self._reflect("var r = Function(\"'use strict'; return 1;\")();"))

    def test_non_simple_parameter_text_declines(self):
        source = 'var r = Function("a = 1", "return a;")();'
        self.assertEqual(source, self._reflect(source))

    def test_a_body_that_does_not_parse_declines(self):
        source = "var r = Function('return 1; }{')();"
        self.assertEqual(source, self._reflect(source))

    def test_a_non_constant_argument_declines(self):
        source = 'var r = Function("a", "return a")(sink());'
        self.assertEqual(source, self._reflect(source))

    def test_an_argument_whose_read_may_throw_declines(self):
        source = 'var r = Function("a", "return a")(oo.x);'
        self.assertEqual(source, self._reflect(source))

    def test_a_global_store_no_static_gate_names_is_called_in_place(self):
        rows = _A_GLOBAL_STORE_NO_STATIC_GATE_NAMES
        self.assertEqual(
            [self._reflect(source) for source in rows],
            _A_GLOBAL_STORE_CALLED_IN_PLACE,
        )

    @requires_node
    def test_each_deobfuscation_of_a_global_store_keeps_it(self):
        for source in _A_GLOBAL_STORE_NO_STATIC_GATE_NAMES:
            program = F'{source} console.log(r, typeof String);'
            with self.subTest(source=source):
                deobfuscated = deobfuscate_source(program, execution=ExecutionModel.commonjs)
                self.assertEqual(behavior(deobfuscated), behavior(program))

    def test_a_construction_calling_a_helper_it_declares_answers(self):
        source = "var r = Function('a', 'function h(){return 5;} return h() + a;')(2); console.log(r);"
        self.assertEqual(
            deobfuscate_source(source, execution=ExecutionModel.commonjs),
            'console.log(7);',
        )

    def test_a_construction_calling_a_function_the_program_hands_it_answers(self):
        rows = {
            "var r = Function('f', 'return f();')(function () { return 5; }); console.log(r);": 'console.log(5);',
            "var r = Function('f', 'return f(3);')(function (x) { return x * 2; }); console.log(r);": 'console.log(6);',
        }
        self.assertEqual(
            {source: deobfuscate_source(source, execution=ExecutionModel.commonjs) for source in rows},
            rows,
        )

    @requires_node
    def test_a_construction_calling_functions_of_the_program_and_of_its_text_prints_what_the_program_prints(self):
        rows = [
            "var r = Function('f', 'return [1, 2].map(f);')(function (x) { return x * 2; }); console.log(r);",
            "function g() { return 2; } var r = Function('f', 'return f();')(function () { return g() + 1; });"
            ' console.log(r);',
            "var r = Function('function h() { globalThis.q = 1; return 2; } return h();')(); console.log(r, typeof q);",
            "var r = Function('f', 'function h() { return f(); } return h();')(function () { return 4; }); console.log(r);",
        ]
        self.assertEqual(
            [behavior(deobfuscate_source(source, execution=ExecutionModel.commonjs)) for source in rows],
            [behavior(source) for source in rows],
        )

    def test_a_construction_calling_functions_of_the_program_and_of_its_text_is_evaluated(self):
        rows = [
            "var r = Function('f', 'return [1, 2].map(f);')(function (x) { return x * 2; }); console.log(r);",
            "function g() { return 2; } var r = Function('f', 'return f();')(function () { return g() + 1; });"
            ' console.log(r);',
        ]
        self.assertEqual(
            [
                'Function(' in deobfuscate_source(source, execution=ExecutionModel.commonjs)
                for source in rows
            ],
            [False] * len(rows),
        )

    def test_a_construction_calling_a_helper_it_declares_that_writes_a_global_is_not_evaluated(self):
        source = "var r = Function('function h() { globalThis.q = 1; return 2; } return h();')(); console.log(r, typeof q);"
        self.assertIn('globalThis.q = 1', deobfuscate_source(source, execution=ExecutionModel.commonjs))

    def test_a_name_an_earlier_site_of_the_same_pass_spliced_in_declines(self):
        source = (
            "eval('String = function (x) { return 99; };');"
            " var f = Function('a', 'return String(arguments[0]);'); console.log(f(97));"
        )
        expected = inspect.cleandoc("""
            String = function(x) {
              return 99;
            };
            var f = Function('a', 'return String(arguments[0]);');
            console.log(f(97));
        """)
        self.assertEqual(expected, self._reflect(source))

    def test_a_rebound_intrinsic_inside_an_eval_argument_stays_standing(self):
        source = 'String = 5; var r = eval(String(97));'
        self.assertEqual(inspect.cleandoc("""
            String = 5;
            var r = eval(String(97));
        """), self._reflect(source))

    def test_a_constant_argument_folds_to_the_value_the_body_answers(self):
        self.assertEqual(
            'var r = 42;',
            self._reflect("var f = Function('a', 'b', 'return (a + b) * 2'); var r = f(19, 2);"))

    def test_an_arguments_element_folds_to_the_value_the_call_passed(self):
        self.assertEqual(
            'var r = 2;',
            self._reflect("var f = Function('a', 'b', 'return arguments[1];'); var r = f(1, 2);"))

    def test_the_arguments_length_folds_to_the_arity_of_the_call(self):
        self.assertEqual(
            'var r = 2;',
            self._reflect("var f = Function('return arguments.length'); var r = f(1, 2);"))

    def test_an_opaque_write_the_text_never_resolves_declines(self):
        source = (
            'global[process.argv[2]] = 5;'
            ' var f = Function(\'a\', \'return String(arguments[0]).split(",")\');'
            " console.log(f('x,y,z')[1]);"
        )
        self.assertEqual(printed(source), self._deobfuscate(source))

    def test_a_write_an_earlier_fold_attributed_lets_the_call_fold(self):
        source = (
            "global[['q'][0]] = 5;"
            ' var f = Function(\'a\', \'return arguments[0].split(",")\');'
            " console.log(f('x,y,z')[1]);"
        )
        self.assertEqual(inspect.cleandoc("""
            global.q = 5;
            console.log('y');
        """), self._deobfuscate(source))


class TestAnInvocationPassingArgumentsToAConstruction(_ReflectionTest):

    def test_a_literal_argument_inlines(self):
        self.assertEqual(
            'console.log(42);',
            self._reflect("var f = Function('', 'return 42'); console.log(f(3400));"))

    def test_a_literal_argument_at_statement_position_splices_the_body(self):
        self.assertEqual(
            inspect.cleandoc("""
                var a = 1;
                var b = 2;
                combine(a, b);
            """),
            self._reflect(
                "var f = Function('', 'var a = 1; var b = 2; combine(a, b);'); f(3400);"))

    def test_an_identifier_argument_is_left_standing_or_dropped_with_the_call(self):
        source = "var x = 1; var f = Function('', 'return 42'); console.log(f(x));"
        self.assertIn(
            self._reflect(source),
            (
                inspect.cleandoc(
                    """
                    var x = 1;
                    var f = Function('', 'return 42');
                    console.log(f(x));
                    """
                ),
                inspect.cleandoc(
                    """
                    var x = 1;
                    console.log(42);
                    """
                ),
            ),
        )

    @opportunity
    def test_an_initialized_variable_argument_is_dropped_with_the_call(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x = 1;
                console.log(42);
                """
            ),
            self._reflect("var x = 1; var f = Function('', 'return 42'); console.log(f(x));"))

    def test_a_side_effectful_argument_stays_standing(self):
        source = "var f = Function('', 'return 42'); console.log(f(sink()));"
        self.assertEqual(
            inspect.cleandoc("""
                var f = Function('', 'return 42');
                console.log(f(sink()));
            """),
            self._reflect(source))

    def test_an_argument_whose_read_may_throw_stays_standing(self):
        source = "var f = Function('', 'return 42'); console.log(f(oo.x));"
        self.assertEqual(
            inspect.cleandoc("""
                var f = Function('', 'return 42');
                console.log(f(oo.x));
            """),
            self._reflect(source))

    def test_a_body_reading_arguments_through_a_nested_arrow_stays_standing(self):
        source = "var f = Function('', 'return (() => arguments.length)()'); console.log(f(42));"
        self.assertEqual(
            inspect.cleandoc("""
                var f = Function('', 'return (() => arguments.length)()');
                console.log(f(42));
            """),
            self._reflect(source))

    def test_a_body_reading_arguments_with_a_literal_argument_folds_by_evaluation(self):
        self.assertEqual(
            'console.log(42);',
            self._reflect("var f = Function('', 'return arguments[0]'); console.log(f(42));"))


_A_CONSTRUCTION_INVOKED_INSIDE_AN_EXPRESSION: dict[str, tuple[str, str]] = {
    "globalThis.o = new Function('var a = 1; var b = a + 1; return {a: a, b: b};')();\nconsole.log(o.a, o.b);": (
        '1 2\n',
        inspect.cleandoc(
            """
            globalThis.o = function() {
              var a = 1;
              var b = a + 1;
              return { a: a, b: b };
            }();
            console.log(o.a, o.b);
            """
        ),
    ),
    "var o = Function('var a = 1; var b = a + 1; return a + b;')();\nconsole.log(o);": (
        '3\n',
        inspect.cleandoc(
            """
            var o = function() {
              var a = 1;
              var b = a + 1;
              return a + b;
            }();
            console.log(o);
            """
        ),
    ),
    "var o = (0, Function('var a = 1; return a + 1;')());\nconsole.log(o);": (
        '2\n',
        inspect.cleandoc(
            """
            var o = (0, function() {
              var a = 1;
              return a + 1;
            }());
            console.log(o);
            """
        ),
    ),
    "console.log(Function('var a = 1; var b = 2; return a + b;')());": (
        '3\n',
        inspect.cleandoc(
            """
            console.log(function() {
              var a = 1;
              var b = 2;
              return a + b;
            }());
            """
        ),
    ),
    "var o = Function('var a = 1; globalThis.k = a;')();\nconsole.log(o, k);": (
        'undefined 1\n',
        inspect.cleandoc(
            """
            var o = function() {
              var a = 1;
              globalThis.k = a;
            }();
            console.log(o, k);
            """
        ),
    ),
}

_A_DECLARATION_THE_SITE_ALSO_NAMES: dict[str, tuple[str, str]] = {
    "var o = Function('function g() { return 3; } return g();')();\nconsole.log(o, typeof g);": (
        '3 undefined\n',
        inspect.cleandoc(
            """
            var o = function() {
              function g() {
                return 3;
              }
              return g();
            }();
            console.log(o, typeof g);
            """
        ),
    ),
    "var a = 5;\nvar o = Function('var a = String(1); return a + 1;')();\nconsole.log(o, a);": (
        '11 5\n',
        inspect.cleandoc(
            """
            var a = 5;
            var o = function() {
              var a = String(1);
              return a + 1;
            }();
            console.log(o, a);
            """
        ),
    ),
}

_AN_EVAL_INSIDE_AN_EXPRESSION: dict[str, str] = {
    "var o = eval('var leaked = 9; 4');\nconsole.log(o, leaked);": '4 9\n',
    "var o = (0, eval)('var leaked = 9; 4');\nconsole.log(o, leaked);": '4 9\n',
    "var o = eval('var a = 1; a + 1');\nconsole.log(o, a);": '2 1\n',
}

_A_CONSTRUCTION_THE_WRAPPER_MAY_NOT_HOLD: dict[str, tuple[str, str | None]] = {
    "var q = 1;\nfunction f() { var q = 2; return Function('var a = 1; return q + a;')(); }\nconsole.log(f());": ('', 'ReferenceError'),
    "'use strict';\nvar o = Function('var a = 010; return a + this.x;')();\nconsole.log(o);": ('NaN\n', None),
    "var o = Function('var a = arguments.length; return a + 1;')(sink());\nfunction sink() { console.log('s'); }\nconsole.log(o);": ('s\n2\n', None),
}


class TestAConstructionInvokedInsideAnExpression(_ReflectionTest):

    def _every_row(self) -> dict[str, tuple[str, str | None]]:
        constructions = _A_CONSTRUCTION_INVOKED_INSIDE_AN_EXPRESSION | _A_DECLARATION_THE_SITE_ALSO_NAMES
        rows = {source: (output, None) for source, (output, _) in constructions.items()}
        rows |= {source: (output, None) for source, output in _AN_EVAL_INSIDE_AN_EXPRESSION.items()}
        return rows | _A_CONSTRUCTION_THE_WRAPPER_MAY_NOT_HOLD

    def test_a_body_of_many_statements_becomes_the_function_it_builds_called_in_place(self):
        for source, (_, inlined) in _A_CONSTRUCTION_INVOKED_INSIDE_AN_EXPRESSION.items():
            with self.subTest(source=source):
                self.assertEqual(self._reflect(source), inlined)

    @opportunity
    def test_a_body_declaring_a_name_the_site_also_names_is_called_in_place(self):
        for source, (_, inlined) in _A_DECLARATION_THE_SITE_ALSO_NAMES.items():
            with self.subTest(source=source):
                self.assertEqual(self._reflect(source), inlined)

    def test_an_eval_inside_an_expression_is_left_standing(self):
        for source in _AN_EVAL_INSIDE_AN_EXPRESSION:
            with self.subTest(source=source):
                self.assertEqual(self._reflect(source), printed(source))

    @requires_node
    def test_node_prints_what_each_row_records(self):
        for source, answer in self._every_row().items():
            with self.subTest(source=source):
                self.assertEqual(behavior(source), answer)

    @requires_node
    def test_node_prints_the_same_for_each_body_called_in_place(self):
        constructions = _A_CONSTRUCTION_INVOKED_INSIDE_AN_EXPRESSION | _A_DECLARATION_THE_SITE_ALSO_NAMES
        for source, (output, inlined) in constructions.items():
            with self.subTest(source=source):
                self.assertEqual(behavior(inlined), (output, None))

    @requires_node
    def test_each_deobfuscation_prints_what_the_program_printed(self):
        for source, answer in self._every_row().items():
            with self.subTest(source=source):
                deobfuscated = deobfuscate_source(source, execution=ExecutionModel.commonjs)
                self.assertEqual(behavior(deobfuscated), answer)

    @requires_node
    def test_each_store_a_constructed_body_makes_is_kept(self):
        for source in _EVERY_WRITE_FORM_A_CONSTRUCTED_BODY_CAN_STORE:
            for program in (
                F'var o = {{}}; var q = 0; {source} console.log(r, q);',
                F'function f() {{ var o = {{}}; var q = 0; {source} return [r, q]; }} console.log(f(), globalThis.q);',
            ):
                with self.subTest(program=program):
                    deobfuscated = deobfuscate_source(program, execution=ExecutionModel.commonjs)
                    self.assertEqual(behavior(deobfuscated), behavior(program))


_A_CONSTRUCTION_WHOSE_BODY_IS_NO_PROGRAM: dict[str, tuple[str, str | None]] = {
    "var r = Function('var a = 1; break; return 2;')(); console.log(r);": ('', 'SyntaxError'),
    "var r = Function('var a = 1; continue; return 2;')(); console.log(r);": ('', 'SyntaxError'),
    "var r = Function('return 2; break;')(); console.log(r);": ('', 'SyntaxError'),
    "var r = Function('let a = 1; let a = 2; return a;')(); console.log(r);": ('', 'SyntaxError'),
    "try { var r = Function('return 2; break;')(); } catch (e) { console.log('caught', e.name); } console.log('after');":
        ('caught SyntaxError\nafter\n', None),
    "var r = (function () { eval('var a = 1; break;'); return 2; })(); console.log(r);": ('', 'SyntaxError'),
}

_A_CONSTRUCTION_WHOSE_BODY_JUMPS_WITHIN_ITS_LOOPS: dict[str, str] = {
    "var r = Function('for (var i = 0; i < 3; i++) { if (i === 1) break; } return 5;')(); console.log(r);": '5\n',
    "var r = Function('var a = 1; var a = 2; function f() {} function f() {} return a;')(); console.log(r);": '2\n',
    "var r = Function('outer: for (var i = 0; i < 3; i++) { for (var j = 0; j < 3; j++) { if (j === 1) continue outer; } } return 6;')(); console.log(r);":
        '6\n',
}


class TestAConstructionWhoseBodyIsNoProgram(_ReflectionTest):

    def test_each_construction_is_left_standing(self):
        for source in _A_CONSTRUCTION_WHOSE_BODY_IS_NO_PROGRAM:
            with self.subTest(source=source):
                self.assertEqual(self._reflect(source), printed(source))

    @requires_node
    def test_node_prints_what_each_row_records(self):
        for source, answer in _A_CONSTRUCTION_WHOSE_BODY_IS_NO_PROGRAM.items():
            with self.subTest(source=source):
                self.assertEqual(behavior(source), answer)

    @requires_node
    def test_each_deobfuscation_prints_what_the_program_printed(self):
        for source in _A_CONSTRUCTION_WHOSE_BODY_IS_NO_PROGRAM:
            with self.subTest(source=source):
                deobfuscated = deobfuscate_source(source, execution=ExecutionModel.commonjs)
                self.assertEqual(behavior(deobfuscated), behavior(source))

    @requires_node
    def test_each_construction_whose_body_jumps_within_its_loops_folds(self):
        for source, output in _A_CONSTRUCTION_WHOSE_BODY_JUMPS_WITHIN_ITS_LOOPS.items():
            with self.subTest(source=source):
                deobfuscated = deobfuscate_source(source, execution=ExecutionModel.commonjs)
                self.assertEqual(behavior(deobfuscated), (output, None))


_A_DECODER_UNDER_A_LATER_EVAL: list[str] = [
    inspect.cleandoc("""
        var out;
        var q = (function () {
          function jCb(l) { return l; }
          var xTe = jCb.constructor;
          var Urn = xTe('', 'return 9;');
          var _a = function (e, r) { return e.split('*').join(''); }('o*ut*5', 0);
          (async function () { await eval(_a[4]); console.log('late'); })();
          return _a;
        })();
        console.log(q);
    """),
    inspect.cleandoc("""
        var out;
        var q = (function () {
          function jCb(l) { return l; }
          var xTe = jCb['constructor'];
          var Urn = xTe('', 'return 9;');
          var _a = function (e, r) { return e.split('*').join(''); }('o*ut*5', 0);
          (async function () { await eval(_a[4]); console.log('late'); })();
          return _a;
        })();
        console.log(q);
    """),
]

_A_VOLATILE_READ_ON_A_CYCLE: list[str] = [
    inspect.cleandoc("""
        var out = [];
        var q = (function () {
          var x = 1;
          for (var i = 0; i < 2; i++) {
            out.push(x);
            eval('x = 2;');
          }
          return x;
        })();
        console.log(q, out.join(','));
    """),
]


@requires_node
class TestTheDecoderFoldUnderAnEvalSiblingPreservesBehavior(TestJsDeobfuscator):

    def test_the_sample_shape_behaves_as_the_original(self):
        sources = _A_DECODER_UNDER_A_LATER_EVAL
        self.assertEqual(
            {source: behavior(source) for source in sources},
            {source: behavior(deobfuscate_source(source)) for source in sources},
        )

    def test_a_read_on_a_cycle_behaves_as_the_original(self):
        sources = _A_VOLATILE_READ_ON_A_CYCLE
        self.assertEqual(
            {source: behavior(source) for source in sources},
            {source: behavior(deobfuscate_source(source)) for source in sources},
        )


class TestACommonJsFileRunsAPayloadAsSloppyCode(TestJsDeobfuscator):

    def _reflect(self, source: str, execution: ExecutionModel) -> str:
        return self._run_transformer(
            source, JsReflectionInlining, DeobfuscationOptions(execution=execution)
        )

    def test_a_payload_only_sloppy_code_runs_as_written_is_inlined_into_a_commonjs_file(self):
        rows = {
            'Function("leak = 5;")();': 'leak = 5;',
            'Function("with ({a: 1}) console.log(a);")();': inspect.cleandoc("""
                with ({ a: 1 }) {
                  console.log(a);
                }
            """),
            'console.log(Function("return 010")());': 'console.log(010);',
        }
        self.assertEqual(
            {source: self._reflect(source, ExecutionModel.commonjs) for source in rows},
            rows,
        )

    def test_the_same_payload_is_left_standing_where_the_file_may_be_an_es_module(self):
        rows = ['Function("leak = 5;")();', 'Function("with ({a: 1}) console.log(a);")();']
        self.assertEqual(
            {source: self._reflect(source, ExecutionModel.module) for source in rows},
            {source: source for source in rows},
        )

    def test_a_payload_holding_an_html_comment_is_inlined_into_a_commonjs_file(self):
        rows = {
            'eval("<!-- x\\nconsole.log(1);");': inspect.cleandoc("""
                <!-- x
                console.log(1);
            """),
            '(0, eval)("<!-- x\\nconsole.log(1);");': inspect.cleandoc("""
                <!-- x
                console.log(1);
            """),
        }
        self.assertEqual(
            {source: self._reflect(source, ExecutionModel.commonjs) for source in rows},
            rows,
        )

    def test_a_payload_is_left_standing_where_the_text_of_a_commonjs_file_makes_the_site_strict(self):
        rows = [
            inspect.cleandoc(
                """
                'use strict';
                Function("leak = 5;")();
                """
            ),
            inspect.cleandoc(
                """
                export const t = 1;
                Function("leak = 5;")();
                """
            ),
            inspect.cleandoc(
                """
                function f() {
                  'use strict';
                  Function("leak = 5;")();
                }
                f();
                """
            ),
        ]
        self.assertEqual(
            {source: self._reflect(source, ExecutionModel.commonjs) for source in rows},
            {source: source for source in rows},
        )

    def test_a_direct_eval_declaring_a_name_the_file_declares_otherwise_is_left_standing(self):
        rows = [
            inspect.cleandoc(
                """
                eval("var q = 1;");
                let q = 0;
                """
            ),
            inspect.cleandoc(
                """
                eval("var q = 1;");
                class q {}
                """
            ),
            inspect.cleandoc(
                """
                eval("function q() {}");
                function q() {}
                """
            ),
        ]
        for execution in (ExecutionModel.commonjs, ExecutionModel.script):
            with self.subTest(execution.name):
                self.assertEqual(
                    {source: self._reflect(source, execution) for source in rows},
                    {source: source for source in rows},
                )

    def test_a_payload_holding_a_direct_eval_is_left_standing_where_the_file_runs_as_a_module(self):
        rows = [
            'console.log(Function("return eval(\'typeof require\')")());',
            '(0, eval)("eval(\'var q = 1\')");',
        ]
        for execution in (ExecutionModel.commonjs, ExecutionModel.module):
            with self.subTest(execution.name):
                self.assertEqual(
                    {source: self._reflect(source, execution) for source in rows},
                    {source: source for source in rows},
                )


class TestAPayloadReadingANameTheCommonJsWrapperBinds(TestJsDeobfuscator):
    """
    A CommonJS file runs as the body of a function whose parameters are `require`, `module`,
    `exports`, `__filename` and `__dirname`. Code run by a `Function` construction, an indirect
    `eval` or a string timer is global code, where none of these names is bound.
    """

    WRAPPER_NAME_READS = {
        'console.log(Function("return typeof require")());': 'console.log(typeof require);',
        'console.log(Function("return typeof module")());': 'console.log(typeof module);',
        'console.log(Function("return typeof exports")());': 'console.log(typeof exports);',
        'console.log((0, eval)("typeof __dirname"));': 'console.log(typeof __dirname);',
        'console.log((0, eval)("typeof __filename"));': 'console.log(typeof __filename);',
        'setTimeout("console.log(typeof module)", 0);':
            inspect.cleandoc("""
                setTimeout(function() {
                  console.log(typeof module);
                }, 0);
            """),
    }

    def _reflect(
        self,
        source: str,
        execution: ExecutionModel,
        environment: HostEnvironment = HostEnvironment.universal,
    ) -> str:
        return self._run_transformer(
            source, JsReflectionInlining, DeobfuscationOptions(execution=execution, environment=environment)
        )

    def test_a_payload_reading_a_wrapper_name_is_read_as_global_code_where_the_file_may_be_commonjs(self):
        rows = self.WRAPPER_NAME_READS
        read_as_global_code = {
            'console.log(Function("return typeof require")());': "console.log((0, eval)('typeof require'));",
            'console.log(Function("return typeof module")());': "console.log((0, eval)('typeof module'));",
            'console.log(Function("return typeof exports")());': "console.log((0, eval)('typeof exports'));",
            'console.log((0, eval)("typeof __dirname"));': 'console.log((0, eval)("typeof __dirname"));',
            'console.log((0, eval)("typeof __filename"));': 'console.log((0, eval)("typeof __filename"));',
            'setTimeout("console.log(typeof module)", 0);': 'setTimeout("console.log(typeof module)", 0);',
        }
        for execution in (ExecutionModel.commonjs, ExecutionModel.module):
            with self.subTest(execution.name):
                self.assertEqual(
                    {source: self._reflect(source, execution) for source in rows},
                    read_as_global_code,
                )

    def test_the_same_payload_is_inlined_into_a_script_a_browser_runs(self):
        rows = self.WRAPPER_NAME_READS
        self.assertEqual(
            {source: self._reflect(source, ExecutionModel.script, HostEnvironment.browser) for source in rows},
            rows,
        )

    def test_the_same_payload_is_inlined_into_a_file_spelling_export(self):
        self.assertEqual(
            inspect.cleandoc("""
                export const t = 1;
                console.log(typeof require);
            """),
            self._reflect(
                inspect.cleandoc("""
                    export const t = 1;
                    console.log(Function("return typeof require")());
                """),
                ExecutionModel.commonjs,
            ),
        )

    def test_a_wrapper_name_read_through_an_accessor_of_the_file_is_unpacked(self):
        source = (
            'Function("p", "var r = p.r; console.log(typeof r)")'
            '({ get r() { return require; } });'
        )
        for execution in (ExecutionModel.commonjs, ExecutionModel.module):
            with self.subTest(execution.name):
                self.assertEqual(
                    inspect.cleandoc("""
                        var r = require;
                        console.log(typeof r);
                    """),
                    self._reflect(source, execution),
                )

    def test_a_payload_reading_a_wrapper_name_the_file_assigns_is_read_as_global_code(self):
        source = inspect.cleandoc(
            """
            exports = module.exports = {};
            console.log(Function("return typeof exports")());
            """
        )
        for execution in (ExecutionModel.commonjs, ExecutionModel.module):
            with self.subTest(execution.name):
                self.assertEqual(
                    self._reflect(source, execution),
                    inspect.cleandoc("""
                        exports = module.exports = {};
                        console.log((0, eval)('typeof exports'));
                    """),
                )

    def test_a_payload_declaring_a_wrapper_name_is_left_standing_at_the_top_of_the_file(self):
        rows = [
            'Function("let module = 1; console.log(module)")();',
            'Function("var exports = 3; console.log(exports)")();',
            'eval("const require = 2; console.log(require)");',
        ]
        for execution in (ExecutionModel.commonjs, ExecutionModel.module):
            with self.subTest(execution.name):
                self.assertEqual(
                    {source: self._reflect(source, execution) for source in rows},
                    {source: source for source in rows},
                )

    def test_a_payload_declaring_a_wrapper_name_is_inlined_into_a_function(self):
        source = inspect.cleandoc(
            """
            function g() {
              Function("let module = 1; console.log(module)")();
            }
            """
        )
        self.assertEqual(
            self._reflect(source, ExecutionModel.commonjs),
            inspect.cleandoc(
                """
                function g() {
                  let module = 1;
                  console.log(module);
                }
                """
            ),
        )

    def test_a_payload_declaring_a_wrapper_name_is_inlined_at_the_top_of_a_script(self):
        self.assertEqual(
            self._reflect('Function("let module = 1; console.log(module)")();', ExecutionModel.script),
            inspect.cleandoc(
                """
                let module = 1;
                console.log(module);
                """
            ),
        )


class TestAPackedTypeofThroughAGetterReturningAName(_ReflectionTest):

    def test_typeof_of_a_key_whose_getter_returns_a_name_is_left_packed(self):
        rows = [
            inspect.cleandoc("""
                Function("p", "console.log(typeof p.g)")({ get g() {
                  return someGlobal;
                } });
            """),
            inspect.cleandoc("""
                Function("p", "console.log(typeof (p.g))")({ get g() {
                  return someGlobal;
                } });
            """),
        ]
        self.assertEqual(
            {source: self._reflect(source) for source in rows},
            {source: source for source in rows},
        )

    def test_a_key_whose_getter_returns_typeof_of_a_name_is_unpacked(self):
        self.assertEqual(
            'console.log(typeof someGlobal);',
            self._reflect(
                'Function("p", "console.log(p.t)")({ get t() { return typeof someGlobal; } });'
            ),
        )


class TestAPackedCompoundWriteBecomesTheSameOperatorOnTheName(TestJsDeobfuscator):

    ACCESSORS = '({ get k() { return counter; }, set k(v) { return counter = v; } })'
    LOOP_HEADS = (
        'Function("p", "for (p.k in {a: 1}); console.log(p.k); for (p.k of [2]); console.log(p.k);")'
        F'{ACCESSORS};'
    )

    def _reflect(self, source: str) -> str:
        return self._run_transformer(
            source, JsReflectionInlining, DeobfuscationOptions(execution=ExecutionModel.commonjs)
        )

    def test_each_compound_write_and_update_becomes_the_same_operator_on_the_name(self):
        body = 'p.k = 0; p.k += 15; p.k++; --p.k; p.k ||= 3; (p.k) **= 2; console.log(p.k);'
        source = F'Function("p", "{body}"){self.ACCESSORS};'
        self.assertEqual(
            self._reflect(source),
            inspect.cleandoc(
                """
                counter = 0;
                counter += 15;
                counter++;
                --counter;
                counter ||= 3;
                (counter) **= 2;
                console.log(counter);
                """
            ),
        )

    def test_a_compound_write_through_a_getter_and_a_setter_naming_different_variables_stays_packed(self):
        source = inspect.cleandoc("""
            Function("p", "p.k += 1;")({ get k() {
              return a;
            }, set k(v) {
              return b = v;
            } });
        """)
        self.assertEqual(self._reflect(source), source)

    def test_a_compound_write_through_a_key_with_no_setter_stays_packed(self):
        source = inspect.cleandoc("""
            Function("p", "p.k += 1;")({ get k() {
              return a;
            } });
        """)
        self.assertEqual(self._reflect(source), source)

    def test_a_delete_through_the_accessor_object_stays_packed(self):
        source = inspect.cleandoc("""
            Function("p", "console.log(delete p.k);")({ get k() {
              return counter;
            }, set k(v) {
              return counter = v;
            } });
        """)
        self.assertEqual(self._reflect(source), source)

    def test_a_for_in_and_a_for_of_head_through_the_accessor_object_become_heads_on_the_name(self):
        self.assertEqual(
            self._reflect(self.LOOP_HEADS),
            inspect.cleandoc(
                """
                for (counter in { a: 1 }) {
                  ;
                }
                console.log(counter);
                for (counter of [2]) {
                  ;
                }
                console.log(counter);
                """
            ),
        )

    @requires_node
    def test_node_prints_the_same_for_the_loop_heads_on_the_name(self):
        self.assertEqual(
            [behavior(self.LOOP_HEADS), behavior(self._reflect(self.LOOP_HEADS))],
            [('a\n2\n', None), ('a\n2\n', None)],
        )

    def test_a_write_to_a_target_the_language_refuses_stays_packed(self):
        rows = [
            F'Function("p", "p?.k += 1;"){self.ACCESSORS};',
            F'Function("p", "[p.k] += 1;"){self.ACCESSORS};',
            F'Function("p", "p?.k = 1;"){self.ACCESSORS};',
        ]
        self.assertEqual(
            {source: self._reflect(source) for source in rows},
            {source: printed(source) for source in rows},
        )


class TestAPackTheBareNamesDoNotReproduce(_ReflectionTest):

    def test_a_pack_whose_parameter_text_is_no_single_name_stays_packed(self):
        rows = [
            'Function("a,b", "console.log(typeof a, typeof b);")({});',
            'Function("...p", "console.log(p.length);")({});',
            'Function("p = 1", "console.log(p);")({});',
        ]
        self.assertEqual(
            {source: self._reflect(source) for source in rows},
            {source: printed(source) for source in rows},
        )

    def test_a_pack_whose_parameter_is_padded_with_whitespace_is_unpacked(self):
        self.assertEqual(
            self._reflect('Function(" p ", "console.log(p.k);")({ get k() { return x; } });'),
            'console.log(x);',
        )

    def test_a_call_through_a_getter_returning_eval_stays_packed(self):
        source = 'Function("p", "console.log(p.e(\'typeof y\'));")({ get e() { return eval; } });'
        self.assertEqual(self._reflect(source), printed(source))

    def test_a_call_through_a_getter_returning_a_function_that_reads_no_receiver_is_made_on_the_name(self):
        source = (
            'function twice(x) { return 2 * x; }'
            ' Function("Q", "console.log(Q[\'k\'](2));")({ get \'k\'() { return twice; } });'
        )
        self.assertEqual(
            self._reflect(source),
            'function twice(x) {\n  return 2 * x;\n}\nconsole.log(twice(2));',
        )

    def test_a_call_through_a_getter_returning_a_function_that_may_read_its_receiver_stays_packed(self):
        rows = [
            'function f() { var helper = function () { return this === globalThis; };'
            ' Function("Q", "console.log(Q[\'k\']());")({ get \'k\'() { return helper; } }); } f();',
            'function helper() { return 1; }'
            ' function f() { var helper = function () { return this === globalThis; };'
            ' Function("Q", "console.log(Q[\'k\']());")({ get \'k\'() { return helper; } }); } f();',
            'function helper(c) { return eval(c) === globalThis; }'
            ' Function("Q", "console.log(Q[\'k\'](\'this\'));")({ get \'k\'() { return helper; } });',
        ]
        self.assertEqual(
            {source: self._reflect(source) for source in rows},
            {source: printed(source) for source in rows},
        )

    def test_a_call_through_a_getter_returning_a_host_name_the_file_declares_stays_packed(self):
        source = (
            'function require() { return this === globalThis; }'
            ' Function("Q", "console.log(Q[\'k\']());")({ get \'k\'() { return require; } });'
        )
        output = deobfuscate_source(source, execution=ExecutionModel.commonjs)
        self.assertIn("Q['k']()", output)


A_FUNCTION_CALLED_THROUGH_THE_PACKED_ACCESSOR_OBJECT = {
    'a function comparing this with the global object': Program(
        a_program("""
            Function("Q", "globalThis.helper = function () { return this === globalThis; }; console.log(Q['k']());")(
              { get 'k'() { return helper; } }
            );
            """),
        prints('false'),
        Reading.COMMONJS,
    ),
}

#: SECURITY: the packer's output for the program of the row above. It is only ever read as text and
#: never run.
PACKED_THIS = (
    r'Function("cP2i872","globalThis[\"helper\"]=function(){return this===globalThis};return c'
    r'onsole[\"log\"](cP2i872[\"JC7DQ0X\"]());")({get"JC7DQ0X"(){return helper}});'
)


@requires_node
class TestAFunctionCalledThroughThePackedAccessorObjectKeepsItsReceiver(TestBase):

    def test_the_deobfuscation_prints_what_the_program_prints(self):
        each_program_still_prints_what_it_pins(self, A_FUNCTION_CALLED_THROUGH_THE_PACKED_ACCESSOR_OBJECT)

    def test_the_packers_own_output_does_not_call_the_function_bare(self):
        output = deobfuscate_source(PACKED_THIS, execution=ExecutionModel.commonjs)
        self.assertNotIn('helper()', output)


@requires_node
class TestAConstructionWhoseTextClosesTheFunctionStillThrows(TestBase):

    def test_either_model_prints_what_the_program_prints(self):
        source = (
            "try { console.log(Function('a', 'return a }); (function () {')(1)); }"
            " catch (e) { console.log(e.name); }"
        )
        self.assertEqual(
            {strict: host_behavior(folded(source, strict=strict)) for strict in (False, True)},
            {strict: host_behavior(source) for strict in (False, True)},
        )

    def test_parameters_closing_their_own_list_print_what_the_program_prints_under_either_model(self):
        rows = [
            "try { console.log(Function('a) { /*', '*/ return a')(1)); } catch (e) { console.log(e.name); }",
            "try { console.log(Function('a /*', '*/ ) { return a')(1)); } catch (e) { console.log(e.name); }",
        ]
        self.assertEqual(
            {
                (source, strict): host_behavior(folded(source, strict=strict))
                for source in rows
                for strict in (False, True)
            },
            {(source, strict): host_behavior(source) for source in rows for strict in (False, True)},
        )


A_PAYLOAD_SPELLED_BY_A_JOIN_THE_PROGRAM_REPLACED = inspect.cleandoc("""
    [][('constr' + ([] + []) + 'uctor')].prototype.join = function () { return 'console.log(2)'; };
    eval([] + ';console.log(1)');
""")


@requires_node
class TestAPayloadSpelledByAConversionTheProgramReplaced(TestBase):

    def test_node_prints_what_the_replaced_join_spells_first(self):
        self.assertEqual(host_behavior(A_PAYLOAD_SPELLED_BY_A_JOIN_THE_PROGRAM_REPLACED), ('2\n1\n', None))

    @todo
    def test_either_model_prints_what_the_program_prints(self):
        source = A_PAYLOAD_SPELLED_BY_A_JOIN_THE_PROGRAM_REPLACED
        self.assertEqual(
            {strict: host_behavior(folded(source, strict=strict)) for strict in (False, True)},
            {strict: host_behavior(source) for strict in (False, True)},
        )


class TestAJoinAfterCodeBuiltFromTextThatReplacesIt(TestBase):

    def test_the_join_is_not_folded(self):
        patch = '"Array.prototype.join = function () { return 7; }"'
        source = F'[]["filter"]["constructor"]({patch})(); console.log([1, 2].join());'
        self.assertIn('[1, 2].join()', deobfuscate_source(source))

    def test_the_join_is_not_folded_where_the_key_constructor_is_held_by_a_name(self):
        patch = '"Array.prototype.join = function () { return 7; }"'
        source = F'var k = "constructor"; ""[k][k]({patch})(); console.log([1, 2].join());'
        self.assertIn('[1, 2].join()', deobfuscate_source(source))

    @skipped_without_pin
    def test_the_join_is_not_folded_where_a_decoder_spells_the_keys(self):
        patch = '"Array.prototype.join = function () { return 7; }"'
        source = inspect.cleandoc(F"""
            var _0xa = ["constructor", "filter", "join"];
            var _0xb = function (i) {{ i = i - 0; return _0xa[i]; }};
            [][_0xb("0x1")][_0xb("0x0")]({patch})();
            console.log([1, 2][_0xb("0x2")]());
        """)
        self.assertNotIn("'1,2'", folded(source))


_CONSTRUCTOR_READS_THAT_MAY_BUILD_CODE = {
    'off a call': 'function f() { return []; } f().constructor.constructor',
    'off a getter': 'var o = { get a() { return 1; } }; o.a.constructor.constructor',
    'off the prototype of a function': 'Object.getPrototypeOf(function () {}).constructor',
    'off a method of arrays': '[].filter.constructor',
    'off a method of strings': '"".trim.constructor',
    'off a constructor the language installs': 'Object.constructor',
    'off an async function': '(async function () {}).constructor',
    'off a class': '(class {}).constructor',
    'off an object literal whose prototype is a function': '({ __proto__: function () {} }).constructor',
}


class TestACallAfterCodeBuiltFromTextOfUnknownContent(TestBase):

    def test_the_call_is_not_folded(self):
        for label, construction in _CONSTRUCTOR_READS_THAT_MAY_BUILD_CODE.items():
            with self.subTest(label):
                source = F'var c = location.hash; {construction}(c)(); console.log(String.fromCharCode(65));'
                self.assertIn('String.fromCharCode(65)', deobfuscate_source(source))

    def test_the_call_is_not_folded_where_the_code_is_built_through_a_method_of_functions(self):
        for construction in (
            'f().constructor.constructor.call(null, c)()',
            'f().constructor.constructor.apply(null, [c])()',
            'f().constructor.constructor.bind(null, c)()()',
        ):
            with self.subTest(construction):
                source = F'function f() {{ return []; }} var c = location.hash; {construction}; console.log(String.fromCharCode(65));'
                self.assertIn('String.fromCharCode(65)', deobfuscate_source(source))

    def test_the_call_is_not_folded_where_the_program_writes_the_constructor_of_functions_after_it(self):
        source = inspect.cleandoc("""
            var c = location.hash;
            function h() {}
            h.constructor(c)();
            console.log(String.fromCharCode(65));
            Function.prototype.constructor = 1;
        """)
        self.assertIn('String.fromCharCode(65)', deobfuscate_source(source))

    def test_the_call_is_not_folded_where_a_fold_spells_the_key_constructor(self):
        source = "function f() {} var c = location.hash; f[atob('Y29uc3RydWN0b3I=')](c)(); console.log(String.fromCharCode(65));"
        self.assertIn('String.fromCharCode(65)', deobfuscate_source(source))


class TestANameAfterCodeBuiltFromTextOfUnknownContent(TestBase):

    def test_keeps_its_declaration_and_its_read(self):
        source = 'function f() { return []; } var x = 1; f().constructor.constructor(location.hash)(); console.log(x);'
        output = deobfuscate_source(source)
        self.assertIn('var x = 1', output)
        self.assertIn('console.log(x)', output)


class TestACallThroughAConstructorReadWithNoArgument(TestBase):

    def test_leaves_the_built_ins_trusted(self):
        for call in (
            'this.constructor()',
            'this.constructor.call(this)',
            'this.constructor.apply(this)',
            'this.constructor.apply(this, [])',
        ):
            with self.subTest(call):
                source = F'var o = {{ end: function () {{ return this.prevObject || {call}; }} }}; document.title = String.fromCharCode(104, 105);'
                self.assertIn("'hi'", deobfuscate_source(source))


class TestCodeBuiltThroughAConstructorTheProgramReachesWithoutReadingAMember(TestBase):

    @wontfix('no obfuscator in scope takes `constructor` out of a function by destructuring')
    def test_the_call_after_code_built_through_a_destructured_constructor_is_not_folded(self):
        for construction in (
            'var { constructor: F } = parseInt; F(c)();',
            'function run({ constructor: F }) { F(c)(); } run(parseInt);',
        ):
            with self.subTest(construction):
                source = F'var c = location.hash; {construction} console.log(String.fromCharCode(65));'
                self.assertIn('String.fromCharCode(65)', deobfuscate_source(source))

    @wontfix('no obfuscator in scope reads `constructor` through `Reflect.get` or a property descriptor')
    def test_the_call_after_code_built_through_a_constructor_read_by_reflection_is_not_folded(self):
        for construction in (
            'Reflect.get(parseInt, "constructor")(c)();',
            'Object.getOwnPropertyDescriptor(Function.prototype, "constructor").value(c)();',
        ):
            with self.subTest(construction):
                source = F'var c = location.hash; {construction} console.log(String.fromCharCode(65));'
                self.assertIn('String.fromCharCode(65)', deobfuscate_source(source))

    @wontfix('no obfuscator in scope gives a prototype of the language another prototype chain')
    def test_the_call_after_code_built_off_a_literal_whose_prototype_chain_was_replaced_is_not_folded(self):
        for replacement in (
            'Object.setPrototypeOf(String.prototype, parseInt);',
            'String.prototype.__proto__ = parseInt;',
        ):
            with self.subTest(replacement):
                source = (
                    F'var c = location.hash; delete String.prototype.constructor; {replacement}'
                    ' "".constructor(c)(); console.log(String.fromCharCode(65));'
                )
                self.assertIn('String.fromCharCode(65)', deobfuscate_source(source))

    @wontfix('no obfuscator in scope gives a function a `constructor` of its own and builds code through it')
    def test_a_string_handed_to_a_constructor_written_on_a_function_stays_a_string(self):
        for write in (
            'f.constructor = function (s) { return s; };',
            'Object.setPrototypeOf(f, { constructor: function (s) { return s; } });',
        ):
            with self.subTest(write):
                source = F'function f(a) {{ return a; }} {write} console.log(f.constructor("return 5")());'
                self.assertRegex(deobfuscate_source(source), r'''["']return 5["']''')


class TestAStringHandedToAMethodOfAFunction(TestBase):

    def test_stays_a_string(self):
        source = 'function f(a) { return a; } f.run = function (s) { return s; }; console.log(f.run("return 5")());'
        self.assertRegex(deobfuscate_source(source), r'''["']return 5["']''')


#: The constructor of `[].constructor` is `Function`, so the code runs, and it replaces
#: `Array.prototype.join`, which converting `[5]` to a number calls.
CODE_RUN_THROUGH_A_CONSTRUCTOR_READ_IN_PLACE = {
    inspect.cleandoc("""
        var code = process.argv.length > 99 ? '' : 'Array.prototype.join = function () { return "J"; };';
        [].constructor.constructor(code)();
        console.log(-[5]);
    """): 'NaN\n',
}


@requires_node
class TestCodeRunThroughAConstructorReadInPlaceIsAReflectionSurface(TestBase):

    def test_the_deobfuscation_prints_what_the_program_prints(self):
        each_program_still_prints(self, CODE_RUN_THROUGH_A_CONSTRUCTOR_READ_IN_PLACE)


A_BUILT_IN_REPLACED_BY_A_CONSTRUCTED_FUNCTION_CALLED_THROUGH_AN_ALIAS = {
    inspect.cleandoc("""
        var mk = [].constructor.constructor('Array.prototype.join = function () { return "x"; };');
        var run = mk;
        function use() { run(); }
        function later() { return [1, 2].join('-'); }
        use();
        console.log(later());
    """): 'x\n',
}


@requires_node
class TestABuiltInReplacedByAConstructedFunctionCalledThroughAnAliasIsNotFolded(TestBase):

    def test_the_deobfuscation_prints_what_the_program_prints(self):
        each_program_still_prints(self, A_BUILT_IN_REPLACED_BY_A_CONSTRUCTED_FUNCTION_CALLED_THROUGH_AN_ALIAS)


A_CHARACTER_OUTSIDE_THE_BASIC_PLANE = chr(0x1F36A)

A_LETTER_OUTSIDE_THE_BASIC_PLANE = chr(0x1D49C)


class TestATemplateUnpackedFromAStringKeepsACharacterOutsideTheBasicPlane(TestBase):

    def test_the_unpacked_template_prints_the_character_whole(self):
        cookie = A_CHARACTER_OUTSIDE_THE_BASIC_PLANE
        source = F'eval("console.log(`{cookie}`)");'
        self.assertEqual(deobfuscate_source(source, trust_eval=True), F'console.log(`{cookie}`);')


class TestCodeNamingAPropertyWithALetterOutsideTheBasicPlaneIsUnpackedFromAString(TestBase):

    def test_the_unpacked_code_prints_the_name_whole(self):
        letter = A_LETTER_OUTSIDE_THE_BASIC_PLANE
        source = F'eval("console.log(o.{letter})");'
        self.assertEqual(deobfuscate_source(source, trust_eval=True), F'console.log(o.{letter});')


A_LONE_HIGH_SURROGATE_ESCAPED = '\\uD800'


class TestCodeHoldingALoneSurrogateOutsideAStringIsNotUnpacked(TestBase):

    def test_a_template_holding_one_leaves_the_eval_standing(self):
        source = F'eval("console.log(`{A_LONE_HIGH_SURROGATE_ESCAPED}`)");'
        self.assertEqual(deobfuscate_source(source, trust_eval=True), source)

    def test_a_regular_expression_holding_one_leaves_the_eval_standing(self):
        source = F'eval("console.log(/{A_LONE_HIGH_SURROGATE_ESCAPED}/.test(x))");'
        self.assertEqual(deobfuscate_source(source, trust_eval=True), source)

    def test_a_comment_holding_one_leaves_the_eval_standing(self):
        source = F'eval("/*{A_LONE_HIGH_SURROGATE_ESCAPED}*/ console.log(x)");'
        self.assertEqual(deobfuscate_source(source, trust_eval=True), source)


class TestAPackWhoseParameterIsALetterOutsideTheBasicPlaneIsUnpacked(TestBase):

    def test_the_pack_unpacks_into_what_its_getter_returns(self):
        letter = A_LETTER_OUTSIDE_THE_BASIC_PLANE
        source = F'Function("{letter}", "console.log({letter}.t)")({{ get t() {{ return typeof someGlobal; }} }});'
        self.assertEqual(deobfuscate_source(source, trust_eval=True), 'console.log(typeof someGlobal);')


A_NAME_A_LATER_EVAL_DECLARES_READ_THROUGH_AN_EVAL_THAT_RUNS_FIRST = (
    'function f() { return eval("q"); } f(); eval("var q = 1;");',
    'f(); eval("var q = 1;"); function f() { return eval("q"); }',
)

A_FUNCTION_A_LATER_EVAL_DECLARES_BESIDE_A_WRITE_THROUGH_AN_INDIRECT_EVAL = (
    '{ (0, eval)("var q = 4;"); } eval("function q() { return 7; }"); console.log(typeof q);',
)

A_NAME_TWO_EVALS_MEET_IN_THE_ORDER_THEY_RUN = (
    '(function () { eval("q = 2;"); })(); eval("function q() { return 7; }"); console.log(typeof q);',
    'console.log(eval("q")); eval("var q = 1;");',
)


@requires_node
class TestANameALaterEvalDeclaresUsedThroughAnEvalThatRunsFirst(TestJsDeobfuscator):

    def _assertEachBehavesAsItDid(self, sources: tuple[str, ...]):
        self.assertEqual(
            {source: host_behavior(source) for source in sources},
            {source: host_behavior(deobfuscate_source(source)) for source in sources},
        )

    @backlog
    def test_each_program_still_throws_where_it_reads_the_name(self):
        self._assertEachBehavesAsItDid(A_NAME_A_LATER_EVAL_DECLARES_READ_THROUGH_AN_EVAL_THAT_RUNS_FIRST)

    @backlog
    def test_a_function_an_eval_declares_still_replaces_what_an_indirect_eval_wrote_before(self):
        self._assertEachBehavesAsItDid(A_FUNCTION_A_LATER_EVAL_DECLARES_BESIDE_A_WRITE_THROUGH_AN_INDIRECT_EVAL)

    def test_each_program_where_the_eval_using_the_name_is_decided_first_behaves_as_it_did(self):
        self._assertEachBehavesAsItDid(A_NAME_TWO_EVALS_MEET_IN_THE_ORDER_THEY_RUN)


A_CONSTRUCTION_A_NAME_HOLDS_WITH_A_LATER_STORE = inspect.cleandoc("""
    function h() {
      var f = Function('console.log(1)');
      function g() { f(); }
      g();
      f = Function('console.log(2)');
    }
    h();
""")

A_CALL_OF_A_FUNCTION_LOGGING_THE_CODE_IT_EVALUATES = inspect.cleandoc("""
    function w(c) { log(c); return eval(c); }
    function g() { w('console.log(1)'); }
    g();
""")


def _dropping_the_later_store_of_f(ast: JsScript) -> None:
    h = function_named(ast, 'h')
    assert h.body is not None
    set_child_list(h.body, 'body', list(h.body.body)[:-1])


def _making_w_answer_eval_of_its_parameter(ast: JsScript) -> None:
    body_replaced(function_named(ast, 'w'), 'return eval(c);')


_SMALL = 'var small = function () { var y = f(); return y; };'


def _making_small_return_zero(ast: JsScript) -> Callable[[], None]:
    small = declarator_named(ast, 'small').init
    assert isinstance(small, JsFunctionExpression)
    return lambda: body_replaced(small, 'var y = g(); return 0;')


def _plain(size: int) -> str:
    return ' '.join(F'use(a{k} + b{k}, !c{k}, typeof d{k});' for k in range(size))


class TestALaterRunOfReflectionInliningAfterAnEdit(KeptAnalysisTest):

    def _assertLeavesWhatARunFromScratchLeaves(self, source: str, edit: Callable[[JsScript], None]):
        ast = JsParser(source).parse()
        deobfuscate(ast)
        edit(ast)
        edited = JsSynthesizer().convert(ast)
        deobfuscate(ast)
        self.assertNotEqual(JsSynthesizer().convert(ast), edited)
        self.assertEqual(JsSynthesizer().convert(ast), deobfuscate_source(edited))

    def test_a_construction_a_name_holds_is_inlined_once_an_edit_of_the_function_around_drops_its_other_store(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            A_CONSTRUCTION_A_NAME_HOLDS_WITH_A_LATER_STORE,
            _dropping_the_later_store_of_f,
        )

    def test_a_call_is_inlined_once_an_edit_of_its_callee_makes_it_answer_eval_of_its_parameter(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            A_CALL_OF_A_FUNCTION_LOGGING_THE_CODE_IT_EVALUATES,
            _making_w_answer_eval_of_its_parameter,
        )

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_plain(size)} }}; big(); {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsReflectionInlining,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_a_later_run_nothing_for_a_function_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_plain(size)} }}; big(); use(0);',
                lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1 + 1);'),
                JsReflectionInlining,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_the_function_around_it_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_plain(size)} {_SMALL} return small(); }}; console.log(big());',
                _making_small_return_zero,
                JsReflectionInlining,
                reflection,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_the_pass_itself_nothing_for_another_setting_timers_on_functions(self):
        def work(size: int) -> int:
            timers = ' '.join(F'setTimeout(function () {{ use({k}); }}, {k});' for k in range(size))
            return lines_of_a_later_run(
                F'var big = function () {{ {timers} }}; big(); {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsReflectionInlining,
                reflection,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_the_pass_itself_nothing_for_another_setting_timers_on_functions_it_names(self):
        def work(size: int) -> int:
            timers = ' '.join(
                F'function tick{k}() {{ use({k}); }} setTimeout(tick{k}, {k});'
                F' var tock{k} = function () {{ use({k}); }}; setInterval(tock{k}, {k});'
                for k in range(size)
            )
            return lines_of_a_later_run(
                F'var big = function () {{ {timers} }}; big(); {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsReflectionInlining,
                reflection,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_the_pass_itself_nothing_for_another_setting_timers_on_parameters(self):
        def work(size: int) -> int:
            sleeps = ' '.join(
                F'function sleep{k}(ms) {{ return new Promise(function (r) {{ setTimeout(r, ms); }}); }}'
                for k in range(size)
            )
            return lines_of_a_later_run(
                F'var big = function () {{ {sleeps} }}; big(); {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsReflectionInlining,
                reflection,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_the_pass_itself_nothing_for_another_setting_timers_on_methods(self):
        def work(size: int) -> int:
            timers = ' '.join(F'setTimeout(obj{k}.run, {k});' for k in range(size))
            return lines_of_a_later_run(
                F'var big = function () {{ {timers} }}; big(); {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsReflectionInlining,
                reflection,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_the_pass_itself_nothing_for_another_setting_timers_on_bound_functions(self):
        def work(size: int) -> int:
            timers = ' '.join(F'setTimeout(function () {{ use({k}); }}.bind(this), {k});' for k in range(size))
            return lines_of_a_later_run(
                F'var big = function () {{ {timers} }}; big(); {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsReflectionInlining,
                reflection,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_of_a_function_costs_a_later_run_nothing_for_a_function_calling_it_however_often(self):
        def work(size: int) -> int:
            calls = ' '.join(F'small({k});' for k in range(size))
            return lines_of_a_later_run(
                F'{_SMALL} var big = function () {{ {calls} }}; big();',
                _making_small_return_zero,
                JsReflectionInlining,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_evaluating_computed_strings_however_many(self):
        def work(size: int) -> int:
            evaluations = ' '.join(F'eval(s{k});' for k in range(size))
            return lines_of_a_later_run(
                F'var big = function () {{ {evaluations} }}; big(); {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsReflectionInlining,
            )

        self.assertWorkDoesNotGrow(work, 10)


class TestReflectionInliningOnAProgramWithNoReflectiveSurface(TestBase):

    @opportunity
    def test_its_work_does_not_grow_with_the_program(self):
        def work(size: int) -> int:
            ast = JsParser(F'var big = function () {{ {_plain(size)} }}; big();').parse()
            with checks(on=False):
                return lines_executed(lambda: deobfuscate_with_only(ast, JsReflectionInlining), reflection)

        self.assertWorkDoesNotGrow(work, 10)
