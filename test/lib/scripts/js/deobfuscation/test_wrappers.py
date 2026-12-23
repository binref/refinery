from __future__ import annotations

import inspect

from test import TestBase
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.node.oracle import Behavior, host_behavior, requires_node
from test.lib.scripts.js.run import folded

from refinery.lib.scripts.js.deobfuscation.unused import JsUnusedCodeRemoval
from refinery.lib.scripts.js.deobfuscation.wrappers import JsCallWrapperInliner
from refinery.lib.scripts.js.parser import JsParser

A_CHAIN_OF_WRAPPERS = (
    'function target(a) { return a; }'
    'function inner(x, y) { return target(y - -5); }'
    'function outer(a, b, c) { return inner(a, c - -10); }'
)


class TestCallWrapperInliner(TestJsDeobfuscator):

    def test_wrappers_sharing_a_name_are_each_inlined_at_their_own_calls(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  function w(a) {
                    return g(a, 1);
                  }
                  return g(2, 1);
                }
                function h() {
                  function w(a) {
                    return g(a, 3);
                  }
                  return g(4, 3);
                }
                """
            ),
            self._run_transformer(
                inspect.cleandoc(
                    """
                    function f() {
                      function w(a) { return g(a, 1); }
                      return w(2);
                    }
                    function h() {
                      function w(a) { return g(a, 3); }
                      return w(4);
                    }
                    """
                ),
                JsCallWrapperInliner,
            ),
        )

    def test_a_wrapper_a_store_under_a_runtime_key_may_replace_before_the_call_is_not_inlined(self):
        source = inspect.cleandoc(
            """
            function w(a) {
              return t(a);
            }
            var k = location.hash;
            globalThis[k] = function() {};
            w(1);
            """
        )
        self.assertEqual(source, self._run_transformer(source, JsCallWrapperInliner))

    def test_a_wrapper_a_store_under_a_runtime_key_may_replace_only_after_the_call_is_inlined(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function w(a) {
                  return t(a);
                }
                t(1);
                var k = location.hash;
                globalThis[k] = function() {};
                """
            ),
            self._run_transformer(
                inspect.cleandoc(
                    """
                    function w(a) {
                      return t(a);
                    }
                    w(1);
                    var k = location.hash;
                    globalThis[k] = function() {};
                    """
                ),
                JsCallWrapperInliner,
            ),
        )

    def test_a_wrapper_called_where_a_store_under_a_runtime_key_may_run_before_another_call_of_it_is_kept(self):
        for source in (
            'function w(a) { return t(a); } for (var i = 0; i < 2; i++) { w(i); globalThis[location.hash] = 0; }',
            'function w(a) { return t(a); } function g() { w(1); globalThis[location.hash] = 0; } g(); g();',
            'function w(a) { return t(a); } for (var i = 0; i < 2; i++) { (function () { w(i); })(); globalThis[location.hash] = 0; }',
            'function w(a) { return t(a); } do { w(1); } while (globalThis[location.hash] = 1);',
            'function w(a) { return t(a); } var h = (function () { w(1); return arguments.callee; })();'
            ' globalThis[location.hash] = 0; h();',
            'function w(a) { return t(a); } (function f() { w(1); setTimeout(f, 10); })(); globalThis[location.hash] = 0;',
        ):
            with self.subTest(source):
                self.assertEqual(self._run_transformer(source, JsCallWrapperInliner), self._run_transformers(source))

    def test_a_wrapper_called_in_a_branch_or_a_try_before_a_store_under_a_runtime_key_is_inlined(self):
        for opening, closing in (('if (x) {', '}'), ('try {', '} catch (e) {}')):
            with self.subTest(opening):
                self.assertEqual(
                    self._run_transformer(
                        F'function w(a) {{ return t(a); }} {opening} t(1); {closing} globalThis[location.hash] = 0;',
                        JsCallWrapperInliner,
                    ),
                    self._run_transformer(
                        F'function w(a) {{ return t(a); }} {opening} w(1); {closing} globalThis[location.hash] = 0;',
                        JsCallWrapperInliner,
                    ),
                )

    def test_a_wrapper_called_in_a_loop_before_a_store_under_a_runtime_key_is_inlined(self):
        self.assertEqual(
            self._run_transformer(
                'function w(a) { return t(a); } for (var i = 0; i < 2; i++) t(i); globalThis[location.hash] = 0;',
                JsCallWrapperInliner,
            ),
            self._run_transformer(
                'function w(a) { return t(a); } for (var i = 0; i < 2; i++) w(i); globalThis[location.hash] = 0;',
                JsCallWrapperInliner,
            ),
        )

    def test_self_forwarding_wrapper_not_inlined(self):
        ast = JsParser('function W(a) { return W(a); } W(1);').parse()
        t = JsCallWrapperInliner()
        t.visit(ast)
        self.assertFalse(t.changed)

    def test_mutually_forwarding_wrappers_not_inlined(self):
        ast = JsParser('function W(a) { return V(a); } function V(a) { return W(a); } W(1);').parse()
        t = JsCallWrapperInliner()
        t.visit(ast)
        self.assertFalse(t.changed)

    def test_simple_wrapper_inlining(self):
        source = (
            "function target(a, b) { return a + b; }"
            "function wrapper(x, y, z, w) { return target(w - -10, y); }"
            "var result = wrapper(1, 2, 3, 4);"
            "console.log(result);"
        )
        self.assertEqual(
            self._run_transformers(source, JsCallWrapperInliner, JsUnusedCodeRemoval),
            inspect.cleandoc(
                """
                function target(a, b) {
                  return a + b;
                }
                var result = target(4 - -10, 2);
                console.log(result);
                """
            ),
        )

    def test_pure_call_argument_does_not_block_inlining(self):
        source = (
            "function target(a) { return a + 1; }"
            "function wrapper(x) { return target(x); }"
            "var r = wrapper(String.fromCharCode(65));"
            "console.log(r);"
        )
        self.assertEqual(
            self._run_transformers(source, JsCallWrapperInliner, JsUnusedCodeRemoval),
            inspect.cleandoc(
                """
                function target(a) {
                  return a + 1;
                }
                var r = target(String.fromCharCode(65));
                console.log(r);
                """
            ),
        )

    def test_redeclared_wrapper_is_not_inlined(self):
        source = (
            "function v() { return 1; }"
            "function v() { SINK.push('x'); return 2; }"
            "SINK.push(v());"
        )
        self.assertEqual(
            self._run_transformer(source, JsCallWrapperInliner),
            inspect.cleandoc(
                """
                function v() {
                  return 1;
                }
                function v() {
                  SINK.push('x');
                  return 2;
                }
                SINK.push(v());
                """
            ),
        )

    def test_wrapper_preserves_non_wrapper_functions(self):
        source = (
            "function real(x) { console.log(x); return x * 2; }"
            "real(5);"
        )
        self.assertEqual(
            self._run_transformer(source, JsCallWrapperInliner),
            inspect.cleandoc(
                """
                function real(x) {
                  console.log(x);
                  return x * 2;
                }
                real(5);
                """
            ),
        )

    def test_one_visit_inlines_the_outer_wrapper_of_a_chain_or_the_whole_chain(self):
        self.assertIn(
            self._run_transformers(
                F'{A_CHAIN_OF_WRAPPERS}var r = outer(1, 2, 3);console.log(r);',
                JsCallWrapperInliner,
                JsUnusedCodeRemoval,
            ),
            (
                inspect.cleandoc(
                    """
                    function target(a) {
                      return a;
                    }
                    function inner(x, y) {
                      return target(y - -5);
                    }
                    var r = inner(1, 3 - -10);
                    console.log(r);
                    """
                ),
                inspect.cleandoc(
                    """
                    function target(a) {
                      return a;
                    }
                    var r = target(3 - -10 - -5);
                    console.log(r);
                    """
                ),
            ),
        )

    def test_a_chain_of_wrappers_deobfuscates_to_the_value_it_computes(self):
        source = F'{A_CHAIN_OF_WRAPPERS}console.log(outer(1, 2, 3));'
        self.assertEqual(self._deobfuscate_iterative(source), 'console.log(18);')

    def test_wrapper_assigning_parameter_not_inlined(self):
        source = inspect.cleandoc(
            """
            function w(p) {
              return g(p = 5);
            }
            w(7);
            """
        )
        self.assertEqual(source, self._run_transformer(source, JsCallWrapperInliner))

    def test_wrapper_updating_parameter_not_inlined(self):
        source = inspect.cleandoc(
            """
            function w(p) {
              return g(p++);
            }
            w(7);
            """
        )
        self.assertEqual(source, self._run_transformer(source, JsCallWrapperInliner))

    def test_wrapper_deleting_parameter_not_inlined(self):
        source = inspect.cleandoc(
            """
            function w(p) {
              return g(delete p);
            }
            w(7);
            """
        )
        self.assertEqual(source, self._run_transformer(source, JsCallWrapperInliner))


class TestAnArgumentBoundToEvalStaysAnIndirectCall(TestJsDeobfuscator):

    def test_a_text_handed_to_eval_through_a_wrapper_naming_another_name_still_folds(self):
        source = 'function w(cb, s) { return cb(s); } var k = 1; w(eval, \'k = 2\'); console.log(k);'
        self.assertEqual({strict: folded(source, strict=strict) for strict in (False, True)}, {False: 'console.log(2);', True: 'console.log(2);'})

    def test_an_argument_bound_to_eval_is_inlined_as_an_indirect_call(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function w(cb, s) {
                  return cb(s);
                }
                function f() {
                  var loc = 7;
                  try {
                    return (0, eval)('loc');
                  } catch (e) {
                    return e.constructor.name;
                  }
                }
                console.log(f());
                """
            ),
            self._run_transformer(
                'function w(cb, s) { return cb(s); }'
                ' function f(){ var loc = 7;'
                " try { return w(eval, 'loc'); } catch (e) { return e.constructor.name; } }"
                ' console.log(f());',
                JsCallWrapperInliner,
            ),
        )

    def test_the_wrapper_is_removed_once_nothing_calls_it(self):
        source = (
            'function w(cb, s) { return cb(s); }'
            ' function f(){ var loc = 7;'
            ' try { return w(eval, "loc"); } catch (e) { return e.constructor.name; } }'
            ' console.log(f());'
        )
        expected = inspect.cleandoc(
            """
            function f() {
              try {
                return loc;
              } catch (e) {
                return e.constructor.name;
              }
            }
            console.log(f());
            """
        )
        self.assertEqual({strict: folded(source, strict=strict) for strict in (False, True)}, {False: expected, True: expected})

    def test_a_function_nothing_calls_is_removed_once_an_eval_called_under_another_name_is_unpacked(self):
        source = 'function unused() { return 2; } var e = eval; e("console.log(1)");'
        expected = 'console.log(1);'
        self.assertEqual({strict: folded(source, strict=strict) for strict in (False, True)}, {False: expected, True: expected})


class TestAWrapperAroundADirectEvalStays(TestJsDeobfuscator):

    def test_a_direct_eval_reads_the_scope_of_the_wrapper_and_not_that_of_the_caller(self):
        source = (
            'function w(code) { return eval(code); }'
            ' var x = 1;'
            " function f() { var x = 2; return w('x'); }"
            ' console.log(f());'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function w(code) {
                  return eval(code);
                }
                var x = 1;
                function f() {
                  var x = 2;
                  return w('x');
                }
                console.log(f());
                """
            ),
            self._run_transformer(source, JsCallWrapperInliner),
        )


class TestAWrapperArgumentIsNotDuplicated(TestJsDeobfuscator):

    def test_a_fresh_value_read_twice_by_the_body_is_not_inlined(self):
        source = (
            'function h(x, y) { return x === y; }'
            ' function w(a) { return h(a, a); }'
            ' console.log(w([]));'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function h(x, y) {
                  return x === y;
                }
                function w(a) {
                  return h(a, a);
                }
                console.log(w([]));
                """
            ),
            self._run_transformer(source, JsCallWrapperInliner),
        )

    def test_an_identifier_read_twice_by_the_body_is_inlined(self):
        source = (
            'function h(x, y) { return x === y; }'
            ' function w(a) { return h(a, a); }'
            ' console.log(w(u));'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function h(x, y) {
                  return x === y;
                }
                console.log(h(u, u));
                """
            ),
            self._run_transformers(source, JsCallWrapperInliner, JsUnusedCodeRemoval),
        )


class TestAForwardedCalleeIsNotCaptured(TestJsDeobfuscator):

    def test_a_call_site_shadowing_the_forwarded_name_is_left_alone(self):
        source = (
            'function w(a) { return h(a); }'
            " function h(a) { return 'outer ' + a; }"
            " function t() { var h = function (a) { return 'inner ' + a; }; return w(5); }"
            ' console.log(t());'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function w(a) {
                  return h(a);
                }
                function h(a) {
                  return 'outer ' + a;
                }
                function t() {
                  var h = function(a) {
                    return 'inner ' + a;
                  };
                  return w(5);
                }
                console.log(t());
                """
            ),
            self._run_transformer(source, JsCallWrapperInliner),
        )


class TestAWrapperArgumentUnderANestedScopeIsNotInlined(TestJsDeobfuscator):

    def test_an_identifier_captured_by_a_returned_arrow_is_not_inlined(self):
        source = (
            'function w(a) { return h(() => a); }'
            ' function h(cb) { return cb; }'
            ' var x = 1; var f = w(x); x = 2; console.log(f());'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function w(a) {
                  return h(() => a);
                }
                function h(cb) {
                  return cb;
                }
                var x = 1;
                var f = w(x);
                x = 2;
                console.log(f());
                """
            ),
            self._run_transformer(source, JsCallWrapperInliner),
        )

    def test_a_literal_captured_by_a_returned_arrow_is_inlined(self):
        source = (
            'function w(a) { return h(() => a); }'
            ' function h(cb) { return cb; }'
            ' console.log(w(5)());'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function h(cb) {
                  return cb;
                }
                console.log(h(() => 5)());
                """
            ),
            self._run_transformers(source, JsCallWrapperInliner, JsUnusedCodeRemoval),
        )


class TestAConstantWrapperMayCallThroughALiteral(TestJsDeobfuscator):

    def test_a_closed_call_body_with_no_name_to_capture_is_inlined(self):
        source = 'function k() { return (1)(); } try { k(); } catch (e) { console.log(e.name); }'
        self.assertEqual(
            inspect.cleandoc(
                """
                try {
                  (1)();
                } catch (e) {
                  console.log(e.name);
                }
                """
            ),
            self._run_transformers(source, JsCallWrapperInliner, JsUnusedCodeRemoval),
        )


def _behavior_where_a_host_calls_run_and_onload(source: str) -> Behavior:
    return host_behavior(source, calls=('run',), handlers=('onload',))


@requires_node
class TestAWrapperIsKeptWhereCodeOutsideTheTextCallsIt(TestBase):

    def test_the_deobfuscation_behaves_as_the_program_does_under_either_model(self):
        rows = {
            'an entrypoint the analyst names': (
                inspect.cleandoc("""
                    function run() { return 'x'; }
                    console.log(run());
                """),
                ('run',),
            ),
            'the onload handler of a window': (
                inspect.cleandoc("""
                    function onload() { return 'x'; }
                    console.log(onload());
                """),
                (),
            ),
        }
        self.assertEqual(
            {
                (label, strict): _behavior_where_a_host_calls_run_and_onload(
                    folded(source, strict=strict, entrypoints=entrypoints)
                )
                for label, (source, entrypoints) in rows.items()
                for strict in (False, True)
            },
            {
                (label, strict): _behavior_where_a_host_calls_run_and_onload(source)
                for label, (source, _) in rows.items()
                for strict in (False, True)
            },
        )
