from __future__ import annotations

import inspect

from test import TestBase, backlog, opportunity, skipped_without_batching, wontfix
from test.lib.scripts import a_program
from test.lib.scripts.guard import guarding
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    before_and_after,
    each_program_still_prints,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import requires_node

from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.deobfuscation.globalfinder import JsGlobalFinderInlining
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer


A_FINDER_FALLING_BACK_ON_ITS_THIS_IN_AN_ES_MODULE = {
    'a global finder returning this from a function called bare': Program(
        a_program("""
            function g() { var r; try { r = window; } catch (e) {} return r || this; }
            console.log(g() === globalThis);
            """),
        prints('false'),
        Reading.ES_MODULE,
    ),
}


@requires_node
class TestAFinderFallingBackOnWhatIsNoGlobalObjectIsKept(TestBase):

    def test_a_finder_falling_back_on_its_this_in_an_es_module_behaves_as_pinned(self):
        each_program_still_prints_what_it_pins(self, A_FINDER_FALLING_BACK_ON_ITS_THIS_IN_AN_ES_MODULE)

    def test_node_prints_what_the_es_module_finder_pins(self):
        node_prints_what_each_program_pins(self, A_FINDER_FALLING_BACK_ON_ITS_THIS_IN_AN_ES_MODULE)


class TestGlobalFinderInlining(TestJsDeobfuscator):

    def _find(self, source: str) -> str:
        return self._run_transformer(source, JsGlobalFinderInlining)

    def _find_in(self, source: str, environment: HostEnvironment) -> str:
        options = DeobfuscationOptions(environment=environment)
        return self._run_transformer(source, JsGlobalFinderInlining, options)

    def test_finder_call_becomes_globalthis(self):
        self.assertEqual(self._find('function g() { return globalThis; } g();'), inspect.cleandoc(
            '''
            function g() {
              return globalThis;
            }
            globalThis;
            '''
        ))

    def test_every_finder_call_becomes_globalthis_reading_each_model_for_its_own_tree(self):
        with guarding():
            output = self._find('function g() { return globalThis; } g(); g();')
        self.assertEqual(output, inspect.cleandoc(
            '''
            function g() {
              return globalThis;
            }
            globalThis;
            globalThis;
            '''
        ))

    def test_a_finder_called_through_parentheses_becomes_globalthis(self):
        self.assertEqual(self._find('function g() { return globalThis; } (g)();'), inspect.cleandoc(
            '''
            function g() {
              return globalThis;
            }
            globalThis;
            '''
        ))

    def test_a_function_returning_a_finder_call_is_a_finder_in_the_same_run(self):
        source = 'function g() { return globalThis; } function h() { return g(); } h().alert(1);'
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g() {
              return globalThis;
            }
            function h() {
              return globalThis;
            }
            globalThis.alert(1);
            '''
        ))

    def test_a_call_of_a_finder_declared_in_a_block_that_always_runs_becomes_globalthis_after_the_block(self):
        sources = (
            '{ function g() { return globalThis; } } var x = g();',
            'try { function g() { return globalThis; } } catch (e) {} var x = g();',
        )
        for source in sources:
            with self.subTest(source):
                self.assertEqual(
                    self._find(source),
                    JsSynthesizer().convert(JsParser(source.replace('var x = g();', 'var x = globalThis;')).parse()),
                )

    @skipped_without_batching
    def test_the_calls_of_two_finders_become_globalthis_where_the_first_one_is_handed_to_a_call(self):
        source = inspect.cleandoc(
            '''
            function f1() { return globalThis; }
            function f2() { return globalThis; }
            var a = f1();
            var b = f2();
            use(a, b);
            '''
        )
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function f1() {
              return globalThis;
            }
            function f2() {
              return globalThis;
            }
            var a = globalThis;
            var b = globalThis;
            use(a, b);
            '''
        ))

    def test_short_circuit_chain_result_assignment_becomes_globalthis(self):
        source = 'function g() { return globalThis || global || window; } var x = g();'
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g() {
              return globalThis || global || window;
            }
            var x = globalThis;
            '''
        ))

    def test_bare_host_alias_finder_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g() {
              return window;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_pinned_node_host_substitutes_a_bare_global_finder(self):
        self.assertEqual(self._find_in(
            'function g() { return global; } g();', HostEnvironment.node), inspect.cleandoc(
            '''
            function g() {
              return global;
            }
            globalThis;
            '''
        ))
        self.assertEqual(
            self._find_in('function g() { return window; } g();', HostEnvironment.node),
            inspect.cleandoc("""
                function g() {
                  return window;
                }
                g();
            """),
        )

    def test_a_pinned_browser_host_substitutes_a_same_realm_alias_finder(self):
        for alias in ('window', 'self'):
            with self.subTest(alias=alias):
                self.assertEqual(self._find_in(
                    F'function g() {{ return {alias}; }} g();', HostEnvironment.browser),
                    inspect.cleandoc(F"""
                        function g() {{
                          return {alias};
                        }}
                        globalThis;
                    """),
                )

    def test_a_pinned_browser_host_keeps_a_cross_realm_alias_finder(self):
        self.assertEqual(
            self._find_in('function g() { return top; } g();', HostEnvironment.browser),
            inspect.cleandoc(
                '''
                function g() {
                  return top;
                }
                g();
                '''
            ),
        )

    @opportunity
    def test_a_pinned_browser_host_substitutes_a_frames_finder(self):
        self.assertEqual(
            self._find_in('function g() { return frames; } g();', HostEnvironment.browser),
            inspect.cleandoc(
                '''
                function g() {
                  return frames;
                }
                globalThis;
                '''
            ),
        )

    def test_host_read_before_the_anchor_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g() {
              window.bar;
              return globalThis;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_trapped_host_thunks_are_recognized(self):
        source = (
            'function g() {'
            ' var a = [function () { return globalThis; }, function () { return global; },'
            ' function () { return window; }];'
            ' for (var i = 0; i < a.length; i++) { try { return a[i](); } catch (e) {} }'
            ' } g();'
        )
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g() {
              var a = [function() {
                return globalThis;
              }, function() {
                return global;
              }, function() {
                return window;
              }];
              for (var i = 0; i < a.length; i++) {
                try {
                  return a[i]();
                } catch (e) {}
              }
            }
            globalThis;
            '''
        ))

    def test_higher_order_array_of_closures_is_recognized(self):
        source = (
            'function g() { var a = [function () { return globalThis; }];'
            ' var r = a[0](); return r; } g();'
        )
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g() {
              var a = [function() {
                return globalThis;
              }];
              var r = a[0]();
              return r;
            }
            globalThis;
            '''
        ))

    def test_or_this_fallback_is_recognized(self):
        source = 'function g() { var r; try { r = window; } catch (e) {} return r || this; } g();'
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g() {
              var r;
              try {
                r = window;
              } catch (e) {}
              return r || this;
            }
            globalThis;
            '''
        ))

    def test_an_and_answering_its_right_side_is_not_the_global_object_its_left_side_is(self):
        source = inspect.cleandoc(
            '''
            function g() {
              return globalThis && 5;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_an_and_whose_left_side_is_falsy_is_not_the_global_object(self):
        source = inspect.cleandoc(
            '''
            function g() {
              return 0 && globalThis;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_nullish_fallback_after_a_falsy_value_is_not_the_global_object(self):
        source = inspect.cleandoc(
            '''
            function g() {
              return 0 ?? globalThis;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_nullish_fallback_after_a_choice_that_may_be_false_is_not_the_global_object(self):
        source = inspect.cleandoc(
            '''
            function g() {
              var r;
              try {
                r = window;
              } catch (e) {}
              return (r ? r : false) ?? globalThis;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_fallback_after_a_choice_spelling_no_value_as_void_becomes_globalthis(self):
        self.assertEqual(
            self._find(
                'function g() { var r; try { r = window; } catch (e) {} return (r ? r : void 0) || globalThis; } g();'
            ),
            inspect.cleandoc(
                '''
                function g() {
                  var r;
                  try {
                    r = window;
                  } catch (e) {}
                  return (r ? r : void 0) || globalThis;
                }
                globalThis;
                '''
            ),
        )

    def test_a_choice_of_which_one_value_is_no_global_object_is_not_the_global_object(self):
        source = inspect.cleandoc(
            '''
            function g() {
              return typeof window === 'object' ? globalThis : 5;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    @wontfix('a shape made up for a review: no finder stores another value over the global object it found')
    def test_a_local_a_later_store_gives_another_value_is_not_the_global_object(self):
        source = inspect.cleandoc(
            '''
            function g() {
              var r = globalThis;
              var c = 1;
              if (c) r = 5;
              return r;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_finder_called_as_a_method_is_left_as_written(self):
        source = inspect.cleandoc(
            '''
            var NS = {};
            NS.f = function() {
              var r;
              try {
                r = window;
              } catch (e) {}
              return r || this;
            };
            NS.f();
            '''
        )
        self.assertEqual(source, self._find(source))

    @requires_node
    def test_a_method_called_finder_whose_primary_lookup_threw_returns_its_receiver(self):
        source = inspect.cleandoc(
            '''
            var NS = {};
            NS.f = function () { var r; try { r = window; } catch (e) {} return r || this; };
            console.log(NS.f() === NS);
            '''
        )
        self.assertEqual(before_and_after(source), (('true\n', None), ('true\n', None)))

    @backlog
    @requires_node
    def test_a_finder_whose_statement_ahead_of_the_return_throws_still_throws(self):
        rows = (
            'function g(o) { return o.k, globalThis; }',
            'function g(o) { o.k; return globalThis; }',
        )
        call = 'try { console.log(g() === globalThis); } catch (e) { console.log(e.name); }'
        self.assertEqual(
            {finder: before_and_after(F'{finder}\n{call}') for finder in rows},
            {finder: (('TypeError\n', None), ('TypeError\n', None)) for finder in rows},
        )

    def test_non_finder_returning_constant_is_unchanged(self):
        source = inspect.cleandoc(
            '''
            function g() {
              return 1;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_external_call_keeps_function_opaque(self):
        source = inspect.cleandoc(
            '''
            function g() {
              console.log(1);
              return globalThis;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_function_writing_a_global_is_not_a_finder(self):
        source = inspect.cleandoc(
            '''
            function g() {
              leaked = 1;
              return globalThis;
            }
            function r() {
              return leaked;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_call_whose_argument_has_an_effect_keeps_the_effect(self):
        source = inspect.cleandoc(
            '''
            function g() {
              return globalThis;
            }
            g(console.log(1));
            '''
        )
        self.assertIn(self._find(source), (
            source,
            inspect.cleandoc(
                '''
                function g() {
                  return globalThis;
                }
                console.log(1), globalThis;
                '''
            ),
        ))

    def test_shadowed_globalthis_declines_substitution(self):
        source = inspect.cleandoc(
            '''
            function g() {
              return globalThis;
            }
            function h() {
              var globalThis;
              return g();
            }
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_returning_a_parameter_is_not_a_finder(self):
        source = inspect.cleandoc(
            '''
            function g(o) {
              var x = globalThis;
              return o;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_reassigned_finder_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function finder() {
              return globalThis;
            }
            finder = function() {
              console.log("side effect");
              return globalThis;
            };
            var g = finder();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_premature_call_to_declarator_finder_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            var g = finder();
            var finder = function() {
              return globalThis;
            };
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_redeclared_finder_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function finder() {
              return globalThis;
            }
            function finder() {
              return window;
            }
            finder();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_canonical_umd_getglobal_if_chain_folds_its_call(self):
        source = (
            "function getGlobal() {"
            " if (typeof globalThis !== 'undefined') { return globalThis; }"
            " if (typeof self !== 'undefined') { return self; }"
            " if (typeof window !== 'undefined') { return window; }"
            " if (typeof global !== 'undefined') { return global; }"
            " throw new Error('no global'); }"
            " var g = getGlobal(); console.log(g);"
        )
        self.assertEqual(self._deobfuscate(source), inspect.cleandoc(
            '''
            function getGlobal() {
              return globalThis;
            }
            var g = globalThis;
            console.log(g);
            '''
        ))

    def test_canonical_umd_getglobal_short_circuit_form_folds(self):
        source = (
            "function getGlobal() {"
            " return (typeof globalThis !== 'undefined' && globalThis) ||"
            " (typeof self !== 'undefined' && self) ||"
            " (typeof global !== 'undefined' && global) || this; }"
            " var g = getGlobal(); console.log(g);"
        )
        self.assertEqual(self._deobfuscate(source), inspect.cleandoc(
            '''
            function getGlobal() {
              return globalThis;
            }
            var g = globalThis;
            console.log(g);
            '''
        ))

    def test_a_thunk_reading_an_outer_const_in_its_dead_zone_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g() {
              var r = (function() {
                c;
                return globalThis;
              })();
              const c = 1;
              return r;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_thunk_reading_an_established_outer_const_is_substituted(self):
        source = (
            'function g() {'
            ' const c = 1;'
            ' var r = (function () { c; return globalThis; })();'
            ' return r; } g();'
        )
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g() {
              const c = 1;
              var r = (function() {
                c;
                return globalThis;
              })();
              return r;
            }
            globalThis;
            '''
        ))

    def test_a_local_proven_to_hold_the_global_short_circuits_a_host_alias(self):
        source = 'function g() { var t = globalThis; return t || window; } g();'
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g() {
              var t = globalThis;
              return t || window;
            }
            globalThis;
            '''
        ))

    def test_a_local_not_holding_the_global_does_not_short_circuit_a_host_alias(self):
        source = inspect.cleandoc(
            '''
            function g() {
              var t = null;
              return t || global;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_read_in_the_finder_bodys_own_dead_zone_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g() {
              var r = c;
              const c = globalThis;
              return r;
            }
            var x = g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_read_past_the_finder_bodys_own_declaration_is_substituted(self):
        source = 'function g() { const c = globalThis; var r = c; return r; } var x = g();'
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g() {
              const c = globalThis;
              var r = c;
              return r;
            }
            var x = globalThis;
            '''
        ))

    def test_a_closure_reading_its_own_dead_zone_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g() {
              return (function() {
                var x = c;
                const c = globalThis;
                return c;
              })();
            }
            var y = g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_captured_read_reached_before_its_declaration_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g() {
              var u = G + 1;
              return globalThis;
            }
            g();
            const G = 5;
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_captured_read_past_its_declaration_is_substituted(self):
        source = 'const G = 5; function g() { var u = G + 1; return globalThis; } g();'
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            const G = 5;
            function g() {
              var u = G + 1;
              return globalThis;
            }
            globalThis;
            '''
        ))

    def test_a_parameter_default_reading_a_host_alias_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g(a = window) {
              return globalThis;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_parameter_the_body_ignores_does_not_block_substitution(self):
        source = 'function g(a) { return globalThis; } g();'
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g(a) {
              return globalThis;
            }
            globalThis;
            '''
        ))

    def test_a_destructuring_default_reading_a_host_alias_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g() {
              var [a = window] = [];
              return globalThis;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_catch_handler_reading_a_host_alias_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g() {
              try {
                null.x;
                return globalThis;
              } catch (e) {
                return window;
              }
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_handler_reading_a_host_alias_that_never_runs_does_not_block_substitution(self):
        for finder in (
            'function g() { var r; try { r = globalThis; } catch (e) { r = window; } return r; }',
            'function g() { let r; try { r = globalThis; } catch (e) { r = window; } return r; }',
            'function g() { try { return globalThis; } catch (e) { return window; } }',
        ):
            with self.subTest(finder):
                self.assertEqual(self._find(F'{finder} g();'), self._run_transformers(F'{finder} globalThis;'))

    def test_a_handler_reading_a_host_alias_that_a_throwing_store_reaches_is_not_substituted(self):
        for finder in (
            'function g() { const r = 0; try { r = globalThis; } catch (e) { return window; } return globalThis; }',
            'function g() { try { r = globalThis; } catch (e) { return window; } let r = globalThis; return r; }',
        ):
            with self.subTest(finder):
                self.assertEqual(self._find(F'{finder} g();'), self._run_transformers(F'{finder} g();'))

    @requires_node
    def test_a_function_that_gets_the_global_object_only_in_a_handler_that_never_runs_keeps_its_answer(self):
        each_program_still_prints(self, {
            F"var o = {{name: 'mine'}}; {function} var r = g(); console.log(r === globalThis, r && r.name);": output
            for function, output in {
                'function g() { var r; try { r = o; } catch (e) { r = window; } return r; }': 'false mine\n',
                'function g() { var r; try { r = o; } catch (e) { r = globalThis; } return r; }': 'false mine\n',
                'function g() { try { o; } catch (e) { return window; } }': 'false undefined\n',
            }.items()
        })

    def test_a_catch_parameter_default_reading_a_host_alias_is_not_substituted(self):
        source = inspect.cleandoc(
            '''
            function g() {
              try {
                throw 0;
              } catch ({ e = window }) {}
              return globalThis;
            }
            g();
            '''
        )
        self.assertEqual(source, self._find(source))

    def test_a_call_before_a_var_stores_into_the_catch_parameter_is_no_finder(self):
        source = inspect.cleandoc(
            '''
            function g() { return 0; }
            function finder() {
              var t = typeof globalThis;
              try { throw [g]; }
              catch (b) {
                var r = b[0]();
                var b = [function () { return globalThis; }];
                return r;
              }
            }
            console.log(typeof finder());
            '''
        )
        self.assertEqual(self._find(source), inspect.cleandoc(
            '''
            function g() {
              return 0;
            }
            function finder() {
              var t = typeof globalThis;
              try {
                throw [g];
              } catch (b) {
                var r = b[0]();
                var b = [function() {
                  return globalThis;
                }];
                return r;
              }
            }
            console.log(typeof finder());
            '''
        ))
