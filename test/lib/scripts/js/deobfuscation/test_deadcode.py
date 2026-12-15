from __future__ import annotations

import inspect

from typing import Callable, Iterable

from test import TestBase, opportunity, skipped_without_pin
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_completion_value_still_holds,
    each_program_still_prints,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.printing import body_replaced, function_named, top_statement_replaced, value_set
from test.lib.scripts.js.run import (
    A_SMALL_FUNCTION,
    a_later_run_and_one_from_scratch,
    deobfuscate_for_node,
    deobfuscate_source,
    lines_of_a_later_run,
    making_small_return_zero,
)

from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.deobfuscation import deadcode
from refinery.lib.scripts.js.deobfuscation.deadcode import JsDeadCodeElimination
from refinery.lib.scripts.js.model import (
    JsBlockStatement,
    JsCallExpression,
    JsExpressionStatement,
    JsNumericLiteral,
    JsScript,
    JsStaticBlock,
)
from refinery.lib.scripts.js.parser import JsParser


class TestDeadCodeElimination(TestJsDeobfuscator):

    def test_if_true_keeps_consequent(self):
        self.assertEqual('x();', self._deadcode('if (true) { x(); } else { y(); }'))

    def test_if_false_keeps_alternate(self):
        self.assertEqual('y();', self._deadcode('if (false) { x(); } else { y(); }'))

    def test_if_false_no_else_removed(self):
        self.assertEqual('', self._deadcode('if (false) { x(); }'))

    def test_if_true_splices_block(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var a = 1;
                var b = 2;
                var c = 3;
                var d = 4;
                """
            ),
            self._deadcode('var a = 1; if (true) { var b = 2; var c = 3; } var d = 4;'),
        )


class TestDeadCodeLiteralConditions(TestJsDeobfuscator):

    def test_if_zero_eliminates_consequent(self):
        self.assertEqual('live();', self._deadcode('if (0) { dead(); } else { live(); }'))

    def test_if_empty_string_eliminates_consequent(self):
        self.assertEqual('live();', self._deadcode('if ("") { dead(); } else { live(); }'))

    def test_if_null_eliminates_consequent(self):
        self.assertEqual('live();', self._deadcode('if (null) { dead(); } else { live(); }'))

    def test_if_nonzero_keeps_consequent(self):
        self.assertEqual('live();', self._deadcode('if (1) { live(); } else { dead(); }'))

    def test_if_nonempty_string_keeps_consequent(self):
        self.assertEqual('live();', self._deadcode("if ('x') { live(); } else { dead(); }"))

    def test_if_zero_no_else_removed(self):
        self.assertEqual('', self._deadcode('if (0) { dead(); }'))

    def test_if_undefined_eliminates_consequent(self):
        self.assertEqual(
            'live();',
            self._deadcode('if (undefined) { dead(); } else { live(); }'),
        )


class TestEffectfulConstantCondition(TestJsDeobfuscator):

    def test_effectful_array_test_kept_when_branches_empty(self):
        self.assertEqual(
            '[v6(), false];',
            self._deadcode('if ([v6(), false]) {} else {}'),
        )

    def test_effectful_array_test_kept_before_consequent(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                [v6()];
                keep();
                """
            ),
            self._deadcode('if ([v6()]) { keep(); }'),
        )

    def test_pure_array_test_dropped(self):
        self.assertEqual('a();', self._deadcode('if ([1, 2]) { a(); } else { b(); }'))

    def test_pure_call_array_test_dropped(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function p() {
                  return 1;
                }
                a();
                """
            ),
            self._deadcode('function p() { return 1; } if ([p(), false]) { a(); } else { b(); }'),
        )


class TestRegressions(TestJsDeobfuscator):

    def test_dead_code_spliced_parent_pointers(self):
        ast = JsParser('if (true) { var a = 1; var b = 2; }').parse()
        t = JsDeadCodeElimination()
        t.visit(ast)
        self.assertTrue(t.changed)
        for stmt in ast.body:
            self.assertIs(stmt.parent, ast)


class TestRegressionBugs(TestJsDeobfuscator):

    def test_deadcode_block_scoped_declarations_not_leaked(self):
        result = self._deadcode(
            'if (true) { let x = 1; f(x); } let x = 2;'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                {
                  let x = 1;
                  f(x);
                }
                let x = 2;
                """
            ),
            result,
        )


class TestAConditionalWriteInAKeptTestKeepsALaterBranch(TestJsDeobfuscator):

    def test_an_assignment_in_a_nested_block(self):
        source = inspect.cleandoc(
            """
            function main(c) {
              var o;
              if (c) {
                if ([o = {}, f()]) { A(); }
              }
              if (o) { X(); } else { Y(); }
            }
            SINK(main);
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function main(c) {
                  var o;
                  if (c) {
                    [o = {}, f()];
                    A();
                  }
                  if (o) {
                    X();
                  } else {
                    Y();
                  }
                }
                SINK(main);
                """
            ),
            self._deadcode(source),
        )

    def test_an_assignment_in_a_loop_body(self):
        source = inspect.cleandoc(
            """
            function main(n) {
              var o;
              while (n--) {
                if ([o = {}]) { A(); }
              }
              if (o) { X(); } else { Y(); }
            }
            SINK(main);
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function main(n) {
                  var o;
                  while (n--) {
                    [o = {}];
                    A();
                  }
                  if (o) {
                    X();
                  } else {
                    Y();
                  }
                }
                SINK(main);
                """
            ),
            self._deadcode(source),
        )

    def test_an_assignment_at_script_scope(self):
        source = inspect.cleandoc(
            """
            var o;
            if (c) {
              if ({ k: o = {} }) { A(); }
            }
            if (o) { X(); } else { Y(); }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var o;
                if (c) {
                  ({ k: o = {} });
                  A();
                }
                if (o) {
                  X();
                } else {
                  Y();
                }
                """
            ),
            self._deadcode(source),
        )


class TestALocalContainerBindingIsTruthyWhereEstablished(TestJsDeobfuscator):

    @staticmethod
    def _deadcode(source: str, *, trust_eval: bool = False) -> str:
        from refinery.lib.scripts.js.options import DeobfuscationOptions
        ast = JsParser(source).parse()
        for _ in range(10):
            transform = JsDeadCodeElimination()
            transform.options = DeobfuscationOptions(trust_eval=trust_eval)
            transform.visit(ast)
            if not transform.changed:
                break
        from refinery.lib.scripts.js.synth import JsSynthesizer
        return JsSynthesizer().convert(ast)

    def test_a_guard_on_an_established_array_folds(self):
        self.assertEqual(
            inspect.cleandoc("""
                function f() {
                  var a = ['x'];
                  SINK('kept');
                }
            """),
            self._deadcode(
                'function f() { var a = [\'x\']; if (!a) { return; } SINK(\'kept\'); }'),
        )

    def test_an_empty_array_is_truthy(self):
        self.assertEqual(
            inspect.cleandoc("""
                function f() {
                  var a = [];
                  y();
                }
            """),
            self._deadcode('function f() { var a = []; if (!a) { x(); } else { y(); } }'),
        )

    def test_a_read_before_the_initializer_runs_is_not_answered_by_the_allocation(self):
        source = inspect.cleandoc(
            """
            function f() {
              if (!a) {
                return;
              }
              var a = ['x'];
              SINK('kept');
            }
            """
        )
        self.assertIn(
            self._deadcode(source),
            (
                source,
                inspect.cleandoc(
                    """
                    function f() {
                      return;
                      var a;
                    }
                    """
                ),
                inspect.cleandoc(
                    """
                    function f() {
                      return;
                    }
                    """
                ),
                'function f() {}',
            ),
        )

    @opportunity
    def test_a_read_before_the_initializer_runs_takes_the_branch_of_undefined(self):
        source = inspect.cleandoc(
            """
            function f() {
              if (!a) {
                return;
              }
              var a = ['x'];
              SINK('kept');
            }
            """
        )
        self.assertIn(
            self._deadcode(source),
            (
                inspect.cleandoc(
                    """
                    function f() {
                      return;
                      var a;
                    }
                    """
                ),
                inspect.cleandoc(
                    """
                    function f() {
                      return;
                    }
                    """
                ),
                'function f() {}',
            ),
        )

    def test_a_binding_reassigned_to_an_unknown_value_is_kept(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a = ['x'];
              a = SINK();
              if (!a) {
                return;
              }
              SINK('kept');
            }
            """
        )
        self.assertEqual(source, self._deadcode(source))

    @opportunity
    def test_a_binding_reassigned_to_another_array_folds(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a = ['x'];
              a = [];
              if (!a) {
                return;
              }
              SINK('kept');
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var a = ['x'];
                  a = [];
                  SINK('kept');
                }
                """
            ),
            self._deadcode(source),
        )

    def test_a_cross_function_guard_on_an_established_array_folds(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var a = ['x'];
                SINK(function() {
                  SINK('kept');
                });
                """
            ),
            self._deadcode(
                inspect.cleandoc(
                    """
                    var a = ['x'];
                    SINK(function() {
                      if (!a) {
                        return;
                      }
                      SINK('kept');
                    });
                    """
                )
            ),
        )

    def test_a_cross_function_guard_under_an_eval_folds_only_with_trust(self):
        script = inspect.cleandoc(
            """
            function f() {
              var a = ['x'];
              SINK(function() {
                if (!a) {
                  return;
                }
                SINK('kept');
              });
              eval(input);
            }
            """
        )
        self.assertEqual(script, self._deadcode(script))
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var a = ['x'];
                  SINK(function() {
                    SINK('kept');
                  });
                  eval(input);
                }
                """
            ),
            self._deadcode(script, trust_eval=True),
        )

    def test_a_script_scope_guard_under_an_opaque_global_write_is_kept(self):
        source = inspect.cleandoc(
            """
            var a = ['x'];
            globalThis[k] = 0;
            if (!a) {
              X();
            } else {
              Y();
            }
            """
        )
        self.assertEqual(source, self._deadcode(source))
        self.assertEqual(source, self._deadcode(source, trust_eval=True))

    def test_a_script_scope_guard_under_an_indirect_eval_is_kept(self):
        source = inspect.cleandoc(
            """
            var a = ['x'];
            window.eval(payload);
            if (!a) {
              X();
            } else {
              Y();
            }
            """
        )
        self.assertEqual(source, self._deadcode(source))
        self.assertEqual(source, self._deadcode(source, trust_eval=True))

    def test_a_computed_eval_key_destructuring_can_rebind_a_global_guard(self):
        source = inspect.cleandoc(
            """
            var a = ['x'];
            const { ['eval']: e } = globalThis;
            e(payload);
            if (!a) {
              X();
            } else {
              Y();
            }
            """
        )
        self.assertEqual(source, self._deadcode(source))
        self.assertEqual(source, self._deadcode(source, trust_eval=True))

    def test_a_computed_variable_key_destructuring_can_rebind_a_global_guard(self):
        source = inspect.cleandoc(
            """
            var a = ['x'];
            const { [k]: e } = globalThis;
            e(payload);
            if (!a) {
              X();
            } else {
              Y();
            }
            """
        )
        self.assertEqual(source, self._deadcode(source))
        self.assertEqual(source, self._deadcode(source, trust_eval=True))

    def test_an_alias_read_under_a_dynamic_key_can_rebind_a_global_guard(self):
        source = inspect.cleandoc(
            """
            var g = globalThis;
            var a = ['x'];
            g[k](payload);
            if (!a) {
              X();
            } else {
              Y();
            }
            """
        )
        self.assertEqual(source, self._deadcode(source))
        self.assertEqual(source, self._deadcode(source, trust_eval=True))

    def test_an_alias_read_under_a_dynamic_key_keeps_the_guard_through_the_pipeline(self):
        source = inspect.cleandoc(
            """
            var g = globalThis;
            g.use;
            var a = ['x'];
            g[k](payload);
            if (!a) {
              X();
            } else {
              Y();
            }
            """
        )
        self.assertEqual(source, deobfuscate_source(source))


NEVER_RUNS: dict[str, Program] = {
    'a call behind a return': Program(
        a_program("""
            function f(n) { console.log('in', n); return n + 1; console.log('never'); }
            console.log(f(1));
            """),
        prints('in 1', '2'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a let behind a return that a closure reads': Program(
        a_program("""
            function f() { const g = () => typeof x; return g; let x = 1; }
            try { console.log(f()()); } catch (e) { console.log(e.name); }
            """),
        prints('ReferenceError'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a var behind a return that a closure reads': Program(
        a_program("""
            var y = 'outer';
            function f() { const g = () => y; return g; var y = 1; }
            console.log(f()());
            """),
        prints('undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a function declared behind a return': Program(
        a_program("""
            function f() { return g(); function g() { return 'g'; } }
            console.log(f());
            """),
        prints('g'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a function declared in a block behind a return, read before': Program(
        a_program("""
            function f() { const read = () => typeof h; return read; { function h() {} } }
            console.log(f()());
            """),
        prints('undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a var in a nested block behind a throw': Program(
        a_program("""
            var z = 'outer';
            function f(n) { const g = () => z; if (n) { return g; } throw g; { var z = 2; } }
            console.log(f(1)());
            try { f(0); } catch (e) { console.log(e()); }
            """),
        prints('undefined', 'undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'statements behind a break in a loop and in a switch': Program(
        a_program("""
            for (let i = 0; i < 3; i++) { if (i === 1) { console.log('skip'); continue; console.log('never'); } console.log(i); }
            switch (2) { case 2: { console.log('two'); break; console.log('never'); } }
            outer: { console.log('in'); break outer; console.log('never'); }
            """),
        prints('0', 'skip', '2', 'two', 'in'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a class declared behind a return that a closure reads': Program(
        a_program("""
            function f() { const g = () => typeof C; return g; class C {} }
            try { console.log(f()()); } catch (e) { console.log(e.name); }
            """),
        prints('ReferenceError'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a labeled function behind a return in sloppy code': Program(
        a_program("""
            function f() { return typeof k; L: function k() {} }
            console.log(f());
            """),
        prints('function'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a statement behind a return at the top of a CommonJS file': Program(
        a_program("""
            console.log('top');
            return;
            console.log('never');
            """),
        prints('top'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a var storing nothing behind a return': Program(
        a_program("""
            var w = 'outer';
            function f() { const g = () => w; return g; var w; }
            console.log(f()());
            """),
        prints('undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind an if and else that both return': Program(
        a_program("""
            function f(c) { if (c) { return 1; } else { return 2; } console.log('never'); }
            console.log(f(true), f(false));
            """),
        prints('1 2'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind a return in a switch case': Program(
        a_program("""
            function f(c) {
              switch (c) {
                case 1: console.log('one'); return 1; console.log('never');
                case 2: console.log('two');
              }
              return 0;
            }
            console.log(f(1), f(2), f(3));
            """),
        prints('one', 'two', '1 0 0'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a var behind a return in a switch case that a closure reads': Program(
        a_program("""
            var v = 'outer';
            function f(c) {
              const g = () => v;
              switch (c) { case 1: return g; var v = 1; }
              return g;
            }
            console.log(f(1)(), f(2)());
            """),
        prints('undefined undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind a yield': Program(
        a_program("""
            function* g() { yield 1; console.log('after yield'); return 2; console.log('never'); }
            console.log([...g()]);
            """),
        prints('after yield', '[ 1 ]'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind an await': Program(
        a_program("""
            async function f() { await null; console.log('after await'); return 1; console.log('never'); }
            f().then(v => console.log('done', v));
            """),
        prints('after await', 'done 1'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a finally behind a return, and a call behind the try': Program(
        a_program("""
            function f() {
              try { return 1; } finally { console.log('finally'); }
              console.log('never');
            }
            console.log(f());
            """),
        prints('finally', '1'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a finally whose return overrides the one of the try': Program(
        a_program("""
            function f() {
              try { return 1; console.log('never 1'); } finally { console.log('finally'); return 2; console.log('never 2'); }
              console.log('never 3');
            }
            console.log(f());
            """),
        prints('finally', '2'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind a try whose block throws into a catch': Program(
        a_program("""
            function f() {
              try { throw new Error('x'); console.log('never'); } catch (e) { console.log('caught', e.message); }
              console.log('after try');
              return 0;
            }
            console.log(f());
            """),
        prints('caught x', 'after try', '0'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind an inner loop that always continues the outer one, which may run no iteration': Program(
        a_program("""
            function f(n) {
              var out = [];
              outer: for (var i = 0; i < 2; i++) {
                for (var j = 0; j < n; j++) { out.push(i + ':' + j); continue outer; out.push('never'); }
                out.push('inner ran no iteration ' + i);
              }
              return out;
            }
            console.log(f(0), f(1));
            """),
        prints("[ 'inner ran no iteration 0', 'inner ran no iteration 1' ] [ '0:0', '1:0' ]"),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind a do-while left by a break': Program(
        a_program("""
            function f() { do { console.log('body'); break; console.log('never'); } while (true); console.log('after'); }
            f();
            """),
        prints('body', 'after'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind a loop without a test that is left only by a return': Program(
        a_program("""
            function f(n) { var i = 0; while (true) { if (i++ > n) { return i; } } console.log('never'); }
            console.log(f(2));
            """),
        prints('4'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'cases behind a returning case, with a default between them': Program(
        a_program("""
            function f(x) {
              var out = [];
              switch (x) {
                case 1: out.push('one'); return out; out.push('never');
                default: out.push('default');
                case 2: out.push('two'); break; out.push('never');
                case 3: out.push('three');
              }
              return out;
            }
            console.log(f(1), f(2), f(3), f(4));
            """),
        prints("[ 'one' ] [ 'two' ] [ 'three' ] [ 'default', 'two' ]"),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind a return inside a with': Program(
        a_program("""
            function f(o) { with (o) { console.log(a); return a; } console.log('never'); }
            console.log(f({ a: 7 }));
            """),
        prints('7', '7'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind a for-in left by a break': Program(
        a_program("""
            function f(o) { for (var k in o) { console.log(k); break; console.log('never'); } console.log('after'); }
            f({ a: 1, b: 2 }); f({});
            """),
        prints('a', 'after', 'after'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind a labeled block left by a break': Program(
        a_program("""
            function f(c) { L: { if (c) break L; console.log('in block'); } console.log('after block'); }
            f(true); f(false);
            """),
        prints('after block', 'in block', 'after block'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a call behind an if whose constant test the same run decides, inside a block that never runs': Program(
        a_program("""
            function f() {
              if (true) { console.log('kept'); return 1; console.log('never 1'); }
              { if (false) { console.log('never 2'); } else { var v = 3; } console.log('never 3'); }
              return v;
            }
            console.log(f());
            """),
        prints('kept', '1'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a var behind a return inside an if the same run lifts, read by a closure': Program(
        a_program("""
            function f() {
              var g = function () { return typeof w; };
              if (1) { return g(); var w = 1; }
              return 'never';
            }
            console.log(f());
            """),
        prints('undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'code behind an if the same run lifts whose block ends in a return, and a function declared behind': Program(
        a_program("""
            function f() {
              if (true) { console.log('lifted'); return h(); }
              console.log('runs on entry tree only in the graph');
              function h() { return 'hoisted'; }
            }
            console.log(f());
            """),
        prints('lifted', 'hoisted'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a class static block whose code stands behind a throw caught by its own try': Program(
        a_program("""
            class A {
              static { try { throw 1; console.log('never'); } catch (e) { console.log('static caught', e); } console.log('static after'); }
            }
            console.log(typeof A);
            """),
        prints('static caught 1', 'static after', 'function'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a getter run by a read inside a try whose catch must stay': Program(
        a_program("""
            var o = { get p() { throw new Error('getter'); } };
            function f() { try { o.p; console.log('never reached at run time'); } catch (e) { console.log('caught', e.message); } }
            f();
            """),
        prints('caught getter'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'an empty try whose catch never runs and whose finally does': Program(
        a_program("""
            function f() { try { } catch (e) { console.log('never'); } finally { console.log('finally'); } return 1; }
            console.log(f());
            """),
        prints('finally', '1'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a switch every case of which returns, a default among them, and code behind it': Program(
        a_program("""
            function f(x) { switch (x) { case 1: return 'a'; default: return 'd'; case 2: return 'b'; } console.log('never'); }
            console.log(f(1), f(2), f(3));
            """),
        prints('a b d'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a statement behind a return at the top of a CommonJS file, declaring a var a function reads': Program(
        a_program("""
            function f() { return typeof q; }
            console.log(f());
            return;
            var q = 1;
            console.log('never');
            """),
        prints('undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a var in a labeled block behind a return that a closure reads': Program(
        a_program("""
            var x = 'outer';
            function f() { const g = () => x; return g; L: { var x = 1; } }
            console.log(f()());
            """),
        prints('undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a function in a nested block behind a break, read through Annex B before': Program(
        a_program("""
            function f() {
              const r = [];
              for (let i = 0; i < 2; i++) { r.push(typeof h); if (i >= 0) { break; { function h() {} } } }
              return r.join() + ' ' + typeof h;
            }
            console.log(f());
            """),
        prints('undefined undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a var behind a continue in a for-in head': Program(
        a_program("""
            var k = 'outer';
            function f() { const g = () => k; for (const z of [1]) { continue; for (var k in { a: 1 }) {} } return g(); }
            console.log(f());
            """),
        prints('undefined'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a class behind a throw inside a try, read by the catch': Program(
        a_program("""
            function f() {
              try { const g = () => typeof C; throw g; class C {} }
              catch (e) { try { return e(); } catch (x) { return x.name; } }
            }
            console.log(f());
            """),
        prints('ReferenceError'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'statements behind a break of a labeled block in a switch case block': Program(
        a_program("""
            function f(n) {
              switch (n) {
                case 1: {
                  L: { console.log('in'); break L; console.log('never'); }
                  console.log('out'); break; console.log('never');
                }
              }
              return n;
            }
            console.log(f(1));
            """),
        prints('in', 'out', '1'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a finally behind a try and a catch that both leave': Program(
        a_program("""
            function f(x) {
              try { return x.y; } catch (e) { return null; } finally { console.log('cleanup'); }
            }
            console.log(f({ y: 1 }), f(null));
            """),
        prints('cleanup', 'cleanup', '1 null'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a finally whose break overrides the returns of its try and catch': Program(
        a_program("""
            function f() {
              L: { try { return 1; } catch (e) { return 2; } finally { break L; } }
              console.log('after');
              return 3;
            }
            console.log(f());
            """),
        prints('after', '3'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
    'a continue naming the outer of two labels of a loop': Program(
        a_program("""
            function f(n) {
              var i = 0;
              a: b: do { i++; if (i < n) continue a; return 'early'; } while (i < 3);
              return 'after';
            }
            console.log(f(5), f(1));
            """),
        prints('after early'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
}

#: What never runs is gone, but a declaration scoped to its list stays, and a `var` stays for the
#: names a removed statement declares.
NEVER_RUNS_DEOBFUSCATED: dict[str, str] = {
    'a call behind a return': inspect.cleandoc(
        """
            function f(n) {
              console.log('in', n);
              return n + 1;
            }
            console.log(f(1));
        """
    ),
    'a let behind a return that a closure reads': inspect.cleandoc(
        """
            function f() {
              const g = () => typeof x;
              return g;
              let x = 1;
            }
            try {
              console.log(f()());
            } catch (e) {
              console.log(e.name);
            }
        """
    ),
    'a var behind a return that a closure reads': inspect.cleandoc(
        """
            function f() {
              const g = () => y;
              return g;
              var y;
            }
            console.log(f()());
        """
    ),
    'a function declared behind a return': inspect.cleandoc(
        """
            console.log('g');
        """
    ),
    'a function declared in a block behind a return, read before': inspect.cleandoc(
        """
            function f() {
              const read = () => typeof h;
              return read;
              var h;
            }
            console.log(f()());
        """
    ),
    'a var in a nested block behind a throw': inspect.cleandoc(
        """
            function f(n) {
              const g = () => z;
              if (n) {
                return g;
              }
              throw g;
              var z;
            }
            console.log(f(1)());
            try {
              f(0);
            } catch (e) {
              console.log(e());
            }
        """
    ),
    'statements behind a break in a loop and in a switch': inspect.cleandoc(
        """
            for (let i = 0; i < 3; i++) {
              if (i === 1) {
                console.log('skip');
                continue;
              }
              console.log(i);
            }
            switch (2) {
              case 2:
                {
                  console.log('two');
                  break;
                }
            }
            outer: {
              console.log('in');
              break outer;
            }
        """
    ),
    'a class declared behind a return that a closure reads': inspect.cleandoc(
        """
            function f() {
              const g = () => typeof C;
              return g;
              class C {}
            }
            try {
              console.log(f()());
            } catch (e) {
              console.log(e.name);
            }
        """
    ),
    'a labeled function behind a return in sloppy code': inspect.cleandoc(
        """
            console.log('function');
        """
    ),
    'a statement behind a return at the top of a CommonJS file': inspect.cleandoc(
        """
            console.log('top');
            return;
        """
    ),
    'a var storing nothing behind a return': inspect.cleandoc(
        """
            function f() {
              const g = () => w;
              return g;
              var w;
            }
            console.log(f()());
        """
    ),
    'a call behind an if and else that both return': inspect.cleandoc(
        """
            console.log(1, 2);
        """
    ),
    'a call behind a return in a switch case': inspect.cleandoc(
        """
            function f(c) {
              switch (c) {
                case 1:
                  console.log('one');
                  return 1;
                case 2:
                  console.log('two');
              }
              return 0;
            }
            console.log(f(1), f(2), f(3));
        """
    ),
    'a var behind a return in a switch case that a closure reads': inspect.cleandoc(
        """
            function f(c) {
              const g = () => v;
              switch (c) {
                case 1:
                  return g;
                  var v;
              }
              return g;
            }
            console.log(f(1)(), f(2)());
        """
    ),
    'a call behind a yield': inspect.cleandoc(
        """
            function* g() {
              yield 1;
              console.log('after yield');
              return 2;
            }
            console.log([...g()]);
        """
    ),
    'a call behind an await': inspect.cleandoc(
        """
            async function f() {
              await null;
              console.log('after await');
              return 1;
            }
            f().then(v => console.log('done', v));
        """
    ),
    'a finally behind a return, and a call behind the try': inspect.cleandoc(
        """
            function f() {
              try {
                return 1;
              } finally {
                console.log('finally');
              }
            }
            console.log(f());
        """
    ),
    'a finally whose return overrides the one of the try': inspect.cleandoc(
        """
            function f() {
              try {
                return 1;
              } finally {
                console.log('finally');
                return 2;
              }
            }
            console.log(f());
        """
    ),
    'a call behind a try whose block throws into a catch': inspect.cleandoc(
        """
            function f() {
              try {
                throw new Error('x');
              } catch (e) {
                console.log('caught', e.message);
              }
              console.log('after try');
              return 0;
            }
            console.log(f());
        """
    ),
    'a call behind an inner loop that always continues the outer one, which may run no iteration': inspect.cleandoc(
        """
            function f(n) {
              var out = [];
              outer: for (var i = 0; i < 2; i++) {
                for (var j; 0 < n; j++) {
                  out.push(i + ':0');
                  continue outer;
                }
                out.push('inner ran no iteration ' + i);
              }
              return out;
            }
            console.log(f(0), f(1));
        """
    ),
    'a call behind a do-while left by a break': inspect.cleandoc(
        """
            do {
              console.log('body');
              break;
            } while (true);
            console.log('after');
        """
    ),
    'a call behind a loop without a test that is left only by a return': inspect.cleandoc(
        """
            function f(n) {
              var i = 0;
              while (true) {
                if (i++ > n) {
                  return i;
                }
              }
            }
            console.log(f(2));
        """
    ),
    'cases behind a returning case, with a default between them': inspect.cleandoc(
        """
            console.log(['one'], ['two'], ['three'], ['default', 'two']);
        """
    ),
    'a call behind a return inside a with': inspect.cleandoc(
        """
            function f(o) {
              with (o) {
                console.log(a);
                return a;
              }
            }
            console.log(f({ a: 7 }));
        """
    ),
    'a call behind a for-in left by a break': inspect.cleandoc(
        """
            function f(o) {
              for (var k in o) {
                console.log(k);
                break;
              }
              console.log('after');
            }
            f({ a: 1, b: 2 });
            f({});
        """
    ),
    'a call behind a labeled block left by a break': inspect.cleandoc(
        """
            function f(c) {
              L: {
                if (c) {
                  break L;
                }
                console.log('in block');
              }
              console.log('after block');
            }
            f(true);
            f(false);
        """
    ),
    'a call behind an if whose constant test the same run decides, inside a block that never runs': inspect.cleandoc(
        """
            function f() {
              console.log('kept');
              return 1;
            }
            console.log(f());
        """
    ),
    'a var behind a return inside an if the same run lifts, read by a closure': inspect.cleandoc(
        """
            function f() {
              var g = function() {
                return typeof w;
              };
              return g();
              var w;
            }
            console.log(f());
        """
    ),
    'code behind an if the same run lifts whose block ends in a return, and a function declared behind': inspect.cleandoc(
        """
            function f() {
              console.log('lifted');
              return 'hoisted';
            }
            console.log(f());
        """
    ),
    'a class static block whose code stands behind a throw caught by its own try': inspect.cleandoc(
        """
            class A {
              static {
                try {
                  throw 1;
                  console.log('never');
                } catch (e) {
                  console.log('static caught', e);
                }
                console.log('static after');
              }
            }
            console.log(typeof A);
        """
    ),
    'a getter run by a read inside a try whose catch must stay': inspect.cleandoc(
        """
            var o = { get p() {
              throw new Error('getter');
            } };
            try {
              o.p;
              console.log('never reached at run time');
            } catch (e) {
              console.log('caught', e.message);
            }
        """
    ),
    'an empty try whose catch never runs and whose finally does': inspect.cleandoc(
        """
            function f() {
              try {} catch (e) {} finally {
                console.log('finally');
              }
              return 1;
            }
            console.log(f());
        """
    ),
    'a switch every case of which returns, a default among them, and code behind it': inspect.cleandoc(
        """
            console.log('a', 'b', 'd');
        """
    ),
    'a statement behind a return at the top of a CommonJS file, declaring a var a function reads': inspect.cleandoc(
        """
            function f() {
              return typeof q;
            }
            console.log(f());
            return;
            var q;
        """
    ),
    'a var in a labeled block behind a return that a closure reads': inspect.cleandoc(
        """
            function f() {
              const g = () => x;
              return g;
              var x;
            }
            console.log(f()());
        """
    ),
    'a function in a nested block behind a break, read through Annex B before': inspect.cleandoc(
        """
            console.log('undefined undefined');
        """
    ),
    'a var behind a continue in a for-in head': inspect.cleandoc(
        """
            function f() {
              const g = () => k;
              for (const z of [1]) {
                continue;
                var k;
              }
              return g();
            }
            console.log(f());
        """
    ),
    'a class behind a throw inside a try, read by the catch': inspect.cleandoc(
        """
            function f() {
              try {
                const g = () => typeof C;
                throw g;
                class C {}
              } catch (e) {
                try {
                  return e();
                } catch (x) {
                  return x.name;
                }
              }
            }
            console.log(f());
        """
    ),
    'statements behind a break of a labeled block in a switch case block': inspect.cleandoc(
        """
            function f(n) {
              switch (n) {
                case 1:
                  {
                    L: {
                      console.log('in');
                      break L;
                    }
                    console.log('out');
                    break;
                  }
              }
              return n;
            }
            console.log(f(1));
        """
    ),
    'a finally behind a try and a catch that both leave': inspect.cleandoc(
        """
            function f(x) {
              try {
                return x.y;
              } catch (e) {
                return null;
              } finally {
                console.log('cleanup');
              }
            }
            console.log(f({ y: 1 }), f(null));
        """
    ),
    'a finally whose break overrides the returns of its try and catch': inspect.cleandoc(
        """
            function f() {
              L: {
                try {
                  return 1;
                } catch (e) {
                  return 2;
                } finally {
                  break L;
                }
              }
              console.log('after');
              return 3;
            }
            console.log(f());
        """
    ),
    'a continue naming the outer of two labels of a loop': inspect.cleandoc(
        """
            function f(n) {
              var i = 0;
              a: b: do {
                i++;
                if (i < n) {
                  continue a;
                }
                return 'early';
              } while (i < 3);
              return 'after';
            }
            console.log(f(5), f(1));
        """
    ),
}


NEVER_RUNS_BEHIND_A_STATEMENT_THAT_NEVER_COMPLETES = (
    'a finally behind a return, and a call behind the try',
    'a call behind a loop without a test that is left only by a return',
)

NEVER_RUNS_WITHOUT_THE_CONSTRUCT_LEFT_DOING_NOTHING: dict[str, str] = {
    'statements behind a break in a loop and in a switch': inspect.cleandoc(
        """
            for (let i = 0; i < 3; i++) {
              if (i === 1) {
                console.log('skip');
                continue;
              }
              console.log(i);
            }
            console.log('two');
            console.log('in');
        """
    ),
    'a statement behind a return at the top of a CommonJS file': inspect.cleandoc(
        """
            console.log('top');
        """
    ),
    'a call behind a do-while left by a break': inspect.cleandoc(
        """
            console.log('body');
            console.log('after');
        """
    ),
    'an empty try whose catch never runs and whose finally does': inspect.cleandoc(
        """
            function f() {
              console.log('finally');
              return 1;
            }
            console.log(f());
        """
    ),
}


@requires_node
class TestAStatementThatNeverRunsGoesWithoutAChangeInBehavior(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, NEVER_RUNS)

    def test_each_program_still_prints_it_after_the_deobfuscation(self):
        each_program_still_prints_what_it_pins(self, NEVER_RUNS)


class TestAStatementThatNeverRunsGoes(TestBase):

    def _assert_what_never_runs_is_gone(self, labels: Iterable[str]):
        for label in labels:
            expected = NEVER_RUNS_DEOBFUSCATED[label]
            cleaner = NEVER_RUNS_WITHOUT_THE_CONSTRUCT_LEFT_DOING_NOTHING.get(label, expected)
            with self.subTest(label=label):
                self.assertIn(deobfuscate_for_node(NEVER_RUNS[label].text), (expected, cleaner))

    def test_what_never_runs_behind_a_jump_is_gone_from_each_program(self):
        never_completing = NEVER_RUNS_BEHIND_A_STATEMENT_THAT_NEVER_COMPLETES
        self._assert_what_never_runs_is_gone(
            label for label in NEVER_RUNS if label not in never_completing
        )

    @opportunity
    def test_what_never_runs_behind_a_statement_that_never_completes_is_gone(self):
        self._assert_what_never_runs_is_gone(NEVER_RUNS_BEHIND_A_STATEMENT_THAT_NEVER_COMPLETES)

    @opportunity
    def test_a_construct_left_doing_nothing_goes_as_well(self):
        for label, clean in NEVER_RUNS_WITHOUT_THE_CONSTRUCT_LEFT_DOING_NOTHING.items():
            with self.subTest(label=label):
                self.assertEqual(deobfuscate_for_node(NEVER_RUNS[label].text), clean)


class TestWhatNeverRunsButIsNotCodeThatRunsStays(TestJsDeobfuscator):

    def test_the_imports_and_exports_of_a_module_behind_a_throw_stay(self):
        source = inspect.cleandoc(
            """
            throw new Error('stop');
            import './side-effect.js';
            export function f() {
              return 1;
            }
            export var v = 2;
            """
        )
        without_the_initializer = inspect.cleandoc(
            """
            throw new Error('stop');
            import './side-effect.js';
            export function f() {
              return 1;
            }
            export var v;
            """
        )
        self.assertIn(self._deadcode(source), (source, without_the_initializer))

    @opportunity
    def test_the_initializer_of_an_export_behind_a_throw_goes(self):
        source = inspect.cleandoc(
            """
            throw new Error('stop');
            export var v = 2;
            """
        )
        self.assertEqual(
            self._deadcode(source),
            inspect.cleandoc(
                """
                throw new Error('stop');
                export var v;
                """
            ),
        )

    def test_source_the_parser_could_not_read_behind_a_return_stays(self):
        source = inspect.cleandoc(
            """
            function f() {
              return g;
              using r = open();
            }
            """
        )
        self.assertEqual(self._deadcode(source), source)


class TestALaterRunOfDeadCodeEliminationAfterAnEdit(TestBase):

    def _assertLeavesWhatARunFromScratchLeaves(self, source: str, edit: Callable[[JsScript], None]):
        edited, later, fresh = a_later_run_and_one_from_scratch(source, edit, JsDeadCodeElimination)
        self.assertNotEqual(later, edited)
        self.assertEqual(later, fresh)

    def test_a_branch_goes_once_another_function_stops_writing_the_name_its_test_reads(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'var K = {}; function g() { K = 0; } function f() { if (K) { use(1); } else { use(2); } } f(); g();',
            lambda ast: body_replaced(function_named(ast, 'g'), 'use(0);'),
        )


def _branches_on_a_parameter(size: int) -> str:
    branches = ' '.join(F'if (a) {{ use({k}); }}' for k in range(size))
    return F'{branches} return 0; let z = 1;'


def _the_number_the_first_statement_of(holder: JsBlockStatement | JsStaticBlock) -> Callable[[], None]:
    statement = holder.body[0]
    assert isinstance(statement, JsExpressionStatement) and isinstance(statement.expression, JsCallExpression)
    number = statement.expression.arguments[0]
    assert isinstance(number, JsNumericLiteral)
    return lambda: value_set(number, 'value', 7.0)


def _the_first_number_in_function_f(ast: JsScript) -> Callable[[], None]:
    body = function_named(ast, 'F').body
    assert body is not None
    return _the_number_the_first_statement_of(body)


def _the_first_number_in_the_static_block(ast: JsScript) -> Callable[[], None]:
    return _the_number_the_first_statement_of(next(node for node in ast.walk() if isinstance(node, JsStaticBlock)))


class TestTheWorkOfALaterRunOfDeadCodeElimination(TestBase):

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function (a) {{ {_branches_on_a_parameter(size)} }}; big(0);'
                F' {A_SMALL_FUNCTION} console.log(small());',
                making_small_return_zero,
                JsDeadCodeElimination,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_the_function_around_it_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function (a) {{ {A_SMALL_FUNCTION} use(small()); {_branches_on_a_parameter(size)} }};'
                F' console.log(big(0));',
                making_small_return_zero,
                JsDeadCodeElimination,
                deadcode,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_a_later_run_nothing_for_a_function_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function (a) {{ {_branches_on_a_parameter(size)} }}; big(0); use(0);',
                lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1);'),
                JsDeadCodeElimination,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_a_static_block_in_it_however_large(self):
        def work(size: int) -> int:
            branches = ' '.join(F'if (a) {{ use({k}); }}' for k in range(size))
            return lines_of_a_later_run(
                F'function F(a) {{ use(100); class A {{ static {{ {branches} }} }} return A; }} F(0);',
                _the_first_number_in_function_f,
                JsDeadCodeElimination,
                deadcode,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @opportunity
    @skipped_without_pin
    def test_an_edit_in_a_static_block_costs_the_pass_itself_nothing_for_the_function_around_it_however_large(self):
        def work(size: int) -> int:
            branches = ' '.join(F'if (a) {{ use({k}); }}' for k in range(size))
            return lines_of_a_later_run(
                F'function F(a) {{ {branches} class A {{ static {{ use(100); }} }} return A; }} F(0);',
                _the_first_number_in_the_static_block,
                JsDeadCodeElimination,
                deadcode,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @opportunity
    @skipped_without_pin
    def test_an_edit_at_the_top_costs_the_pass_itself_nothing_for_the_statements_at_the_top_no_edit_touched(self):
        def work(size: int) -> int:
            statements = ' '.join(F'use({k});' for k in range(size))
            return lines_of_a_later_run(
                F'var a = g(); use(-1); {statements}',
                lambda ast: lambda: top_statement_replaced(ast, 1, 'use(-2);'),
                JsDeadCodeElimination,
                deadcode,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @opportunity
    @skipped_without_pin
    def test_an_edit_at_the_top_costs_the_pass_itself_nothing_for_a_block_at_the_top_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            branches = ' '.join(F'if (a) {{ use({k}); }}' for k in range(size))
            return lines_of_a_later_run(
                F'var a = g(); if (b) {{ {branches} }} use(0);',
                lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1);'),
                JsDeadCodeElimination,
                deadcode,
            )

        self.assertWorkDoesNotGrow(work, 10)


class TestDeadCodeInAStaticBlock(TestJsDeobfuscator):

    @opportunity
    def test_a_branch_standing_directly_in_a_static_block_goes(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                class A {
                  static {
                    use(2);
                  }
                }
                """
            ),
            self._deadcode('class A { static { if (false) { use(1); } use(2); } }'),
        )

    @opportunity
    def test_a_statement_of_a_static_block_behind_a_throw_goes(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                class A {
                  static {
                    throw 1;
                  }
                }
                """
            ),
            self._deadcode('class A { static { throw 1; use(0); } }'),
        )


A_FUNCTION_DECLARED_IN_THE_BODY_OF_A_LOOP_WHOSE_HEAD_DECLARES_ITS_NAME = {
    'for (let g = 0; g < 1; g++) { if (false) { function g() {} } } console.log(typeof g);':
        'undefined\n',
    'for (const g of [1]) { if (false) { function g() {} } } console.log(typeof g);':
        'undefined\n',
    'for (let g in { a: 1 }) { if (false) { function g() {} } } console.log(typeof g);':
        'undefined\n',
    'for (let g = 0; g < 1; g++) { continue; { function g() {} } } console.log(typeof g);':
        'undefined\n',
}


@requires_node
class TestAFunctionDeclaredInTheBodyOfALoopWhoseHeadDeclaresItsName(TestBase):

    def test_each_program_still_prints_what_it_printed(self):
        each_program_still_prints(
            self,
            A_FUNCTION_DECLARED_IN_THE_BODY_OF_A_LOOP_WHOSE_HEAD_DECLARES_ITS_NAME,
            Reading.SCRIPT.read,
        )


A_COMPLETION_AN_IF_SUPPLIES = (
    '7; if (false) { 5; }',
    '7; if (true) {}',
    '7; if (0) { 5; } else { var x; }',
)


@requires_node
class TestAnIfAtTheCompletionOfAScriptKeepsTheValueTheScriptCompletesWith(TestBase):

    def test_each_script_still_completes_with_its_value(self):
        each_completion_value_still_holds(self, A_COMPLETION_AN_IF_SUPPLIES)
