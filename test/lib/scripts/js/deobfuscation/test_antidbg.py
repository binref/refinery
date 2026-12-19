from __future__ import annotations

import inspect

from test import TestBase, opportunity
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_program_still_prints_what_it_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import behavior, requires_node

from refinery.lib.scripts.js.deobfuscation.antidbg import JsRemoveSelfDefending


class TestAntiDebug(TestJsDeobfuscator):

    _DEFENSE_CODE = (
        "var a = (function() {"
        "  var b = true;"
        "  return function(c, d) {"
        "    var e = b ? function() {"
        "      if (d) { var f = d.apply(c, arguments); return d = null, f; }"
        "    } : function() {};"
        "    return b = false, e;"
        "  };"
        "}()), g = a(this, function() {"
        "  return g.toString().search('(((.+)+)+)+$')"
        "    .toString().constructor(g).search('(((.+)+)+)+$');"
        "});"
    )

    def test_remove_self_defending_redos(self):
        source = self._DEFENSE_CODE + (
            "g();"
            "console.log('hello');"
        )
        self.assertEqual(self._deobfuscate(source), "console.log('hello');")

    def test_a_call_through_a_name_that_may_hold_the_global_object_is_not_excised(self):
        source = self._DEFENSE_CODE + (
            "var w = { g: function() { console.log('own'); } };"
            "if (Math.random() > 2) { w = globalThis; }"
            "w.g();"
            "g();"
            "console.log('hello');"
        )
        self.assertIn('w.g();', self._run_transformer(source, JsRemoveSelfDefending))

    def test_preserves_code_without_redos(self):
        source = inspect.cleandoc(
            """
            var x = 1;
            console.log(x);
            """
        )
        self.assertEqual(source, self._run_transformer(source, JsRemoveSelfDefending))

    _REFERENCED_FACTORY = _DEFENSE_CODE + (
        "g();"
        "var other = a;"
        "console.log(typeof other);"
    )

    def test_redos_factory_preserved_when_referenced(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var a = (function() {
                  var b = true;
                  return function(c, d) {
                    var e = b ? function() {
                      if (d) {
                        var f = d.apply(c, arguments);
                        return d = null, f;
                      }
                    } : function() {};
                    return b = false, e;
                  };
                }());
                var other = a;
                console.log(typeof other);
                """
            ),
            self._run_transformer(self._REFERENCED_FACTORY, JsRemoveSelfDefending),
        )

    def test_a_guard_declared_under_a_catch_parameter_of_its_name_stays(self):
        source = inspect.cleandoc(
            """
            function f() {
              try { throw 0; } catch (b) { var b = g('x(((.+)+)+)+$x'); }
              b();
            }
            f();
            console.log('survived');
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  try {
                    throw 0;
                  } catch (b) {
                    var b = g('x(((.+)+)+)+$x');
                  }
                  b();
                }
                f();
                console.log('survived');
                """
            ),
            self._run_transformer(source, JsRemoveSelfDefending),
        )

    @requires_node
    def test_redos_factory_preserved_when_referenced_preserves_behaviour(self):
        source = self._REFERENCED_FACTORY
        self.assertEqual(
            behavior(source),
            behavior(self._run_transformer(source, JsRemoveSelfDefending)),
        )

    _SAME_NAME_FACTORY = (
        'var fac = function() { return function() {}; };'
        " var g = fac('(((.+)+)+)+$');"
        ' g();'
        ' function other() { var fac = 7; return fac; }'
        ' console.log(other());'
    )

    def test_factory_removed_despite_same_name_in_other_scope(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function other() {
                  var fac = 7;
                  return fac;
                }
                console.log(other());
                """
            ),
            self._run_transformer(self._SAME_NAME_FACTORY, JsRemoveSelfDefending),
        )

    @requires_node
    def test_factory_removed_despite_same_name_in_other_scope_preserves_behaviour(self):
        source = self._SAME_NAME_FACTORY
        self.assertEqual(
            behavior(source),
            behavior(self._run_transformer(source, JsRemoveSelfDefending)),
        )

    def test_redos_guard_invoked_as_return_sequence_operand_is_removed_whole(self):
        source = A_REDOS_GUARD_EMISSION['the guard is invoked as a return sequence operand'].text
        self.assertEqual(
            inspect.cleandoc(
                """
                var total = 0;
                function add(n) {
                  return total += n, total;
                }
                add(1);
                add(2);
                console.log(total);
                """
            ),
            self._run_transformer(source, JsRemoveSelfDefending),
        )

    def test_redos_guard_whose_result_is_read_is_preserved_whole(self):
        source = A_REDOS_GUARD_EMISSION['the guard result is read'].text
        self.assertEqual(
            self._run_transformers(source),
            self._run_transformer(source, JsRemoveSelfDefending),
        )


class TestRemoveSelfDefendingStructural(TestJsDeobfuscator):

    _FACTORY = (
        "var a = (function() {"
        "  var b = true;"
        "  return function(c, d) {"
        "    var e = b ? function() {"
        "      if (d) { var f = d.apply(c, arguments); return d = null, f; }"
        "    } : function() {};"
        "    return b = false, e;"
        "  };"
        "}());"
    )

    def test_console_disable_payload_immediate_guard_is_removed(self):
        source = (
            self._FACTORY
            + "a(this, function() { console.log = function() {}; })();"
            + " console.log('done');"
        )
        self.assertEqual(
            "console.log('done');",
            self._run_transformer(source, JsRemoveSelfDefending),
        )

    def test_source_regexp_payload_iife_wrapped_guard_is_removed(self):
        source = (
            self._FACTORY
            + "(function() { a(this, function() {"
            + " return new RegExp('function *\\\\( *\\\\)').test('x'); })(); })();"
            + " console.log('done');"
        )
        self.assertEqual(
            "console.log('done');",
            self._run_transformer(source, JsRemoveSelfDefending),
        )

    def test_iife_wrapped_guard_as_sequence_operand_removes_only_guard(self):
        source = (
            self._FACTORY
            + "(function() { a(this, function() { console.error = null; })(); })(),"
            + " setInterval(function() {}, 1000);"
            + " console.log('main');"
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                setInterval(function() {}, 1000);
                console.log('main');
                """
            ),
            self._run_transformer(source, JsRemoveSelfDefending),
        )

    def test_stored_guard_as_sequence_operand_removes_only_guard(self):
        source = (
            self._FACTORY
            + "var g = a(this, function() { console.warn = 0; });"
            + " g(), console.log('main');"
        )
        self.assertEqual(
            "console.log('main');",
            self._run_transformer(source, JsRemoveSelfDefending),
        )

    def test_stored_result_only_read_is_not_removed(self):
        source = (
            self._FACTORY
            + "var g = a(this, function() { console.log = function() {}; return 42; });"
            + " console.log(g);"
        )
        self.assertEqual(
            self._run_transformers(source),
            self._run_transformer(source, JsRemoveSelfDefending),
        )

    def test_unmarked_payload_guard_is_not_removed(self):
        source = (
            self._FACTORY
            + "a(this, function() { setup(); })();"
            + " console.log('done');"
        )
        self.assertEqual(
            self._run_transformers(source),
            self._run_transformer(source, JsRemoveSelfDefending),
        )

    def test_console_reading_payload_guard_is_not_removed(self):
        source = (
            self._FACTORY
            + "a(this, function() { console.log('probe'); })();"
            + " console.log('done');"
        )
        self.assertEqual(
            self._run_transformers(source),
            self._run_transformer(source, JsRemoveSelfDefending),
        )

    def test_empty_payload_guard_is_left_alone_or_removed_whole(self):
        source = self._FACTORY + "a(this, function() {})();"
        self.assertIn(
            self._run_transformer(source, JsRemoveSelfDefending),
            (self._run_transformers(source), ''),
        )

    @opportunity
    def test_empty_payload_guard_leaves_nothing(self):
        self.assertEqual(self._deobfuscate(self._FACTORY + "a(this, function() {})();"), '')

    def test_a_guard_whose_call_answers_a_value_the_program_reads_stays_and_the_deobfuscation_ends(self):
        source = (
            self._FACTORY
            + 'var r = a(this, function() { console.log = function() {}; })();'
            + " console.log('done', r);"
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var a = function() {
                  var b = true;
                  return function(c, d) {
                    var e = b ? function() {
                      if (d) {
                        var f = d.apply(c, arguments);
                        d = null;
                        return f;
                      }
                    } : function() {};
                    b = false;
                    return e;
                  };
                }();
                var r = a(this, function() {
                  console.log = function() {};
                })();
                console.log('done', r);
                """
            ),
            self._deobfuscate(source),
        )

    def test_stored_guard_self_referencing_payload_is_removed(self):
        source = (
            self._FACTORY
            + "var g = a(this, function() { console.log = g; });"
            + " g(); console.log('main');"
        )
        self.assertEqual(
            "console.log('main');",
            self._run_transformer(source, JsRemoveSelfDefending),
        )


A_BENIGN_RUN_ONCE_WRAPPER = {
    'the conditional tests the payload parameter': Program(
        a_program("""
            var once = function (context, fn) {
              var run = fn
                ? function () { var r = fn.apply(context, arguments); fn = null; return r; }
                : function () {};
              return run;
            };
            var boot = once(this, function () { console.log('ran'); });
            boot();
            """),
        prints('ran'),
        Reading.SCRIPT,
    ),
    'the flag is a closure variable and the payload is benign': Program(
        a_program("""
            var once = function () {
              var live = true;
              return function (context, fn) {
                var run = live
                  ? function () { var r = fn.apply(context, arguments); fn = null; return r; }
                  : function () {};
                return live = false, run;
              };
            }();
            var boot = once(this, function () { console.log('ran'); });
            boot();
            """),
        prints('ran'),
        Reading.SCRIPT,
    ),
}


@requires_node
class TestABenignRunOnceWrapperKeepsRunning(TestBase):

    def test_every_program_behaves_the_way_the_host_does(self):
        each_program_still_prints_what_it_pins(self, A_BENIGN_RUN_ONCE_WRAPPER)


#: Programs spelling the ReDoS-marked guard, mapped to what an engine prints for them. Each payload
#: matches the guard's pattern against a one-character string only, so the original finishes.
A_REDOS_GUARD_EMISSION = {
    'the guard is invoked as a return sequence operand': Program(
        a_program("""
            var total = 0;
            function add(n) {
              var a = (function () {
                var b = true;
                return function (c, d) {
                  var e = b ? function () {
                    if (d) { var f = d.apply(c, arguments); return d = null, f; }
                  } : function () {};
                  return b = false, e;
                };
              }());
              var g = a(this, function () {
                return g.toString().length + 'x'.search('(((.+)+)+)+$');
              });
              return g(), total += n, total;
            }
            add(1);
            add(2);
            console.log(total);
            """),
        prints('3'),
    ),
    'the guard result is read': Program(
        a_program("""
            var a = (function () {
              var b = true;
              return function (c, d) {
                var e = b ? function () {
                  if (d) { var f = d.apply(c, arguments); return d = null, f; }
                } : function () {};
                return b = false, e;
              };
            }());
            var g = a(this, function () {
              return g.toString().length + 'x'.search('(((.+)+)+)+$');
            });
            var r = g();
            console.log(typeof r);
            """),
        prints('number'),
    ),
}


@requires_node
class TestARedosGuardRemovalLeavesARunningProgram(TestBase):

    def test_every_program_behaves_the_way_the_engine_does(self):
        each_program_still_prints_what_it_pins(self, A_REDOS_GUARD_EMISSION)
