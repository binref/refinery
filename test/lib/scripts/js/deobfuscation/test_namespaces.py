from __future__ import annotations

import inspect

from typing import Callable

from test import TestBase, backlog, lines_executed, opportunity, skipped_without_pin, todo
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts import a_program
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    before_and_after,
    each_program_still_prints,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import behavior, requires_node
from test.lib.scripts.js.printing import body_replaced, function_named, printed, top_statement_replaced
from test.lib.scripts.js.run import (
    A_SMALL_FUNCTION,
    a_later_run_and_one_from_scratch,
    folded,
    lines_of_a_later_run,
    making_small_return_zero,
)

from refinery.lib import scripts
from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.deobfuscation import helpers, namespaces
from refinery.lib.scripts.js.deobfuscation.namespaces import JsNamespaceFlattening
from refinery.lib.scripts.js.model import JsScript
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

A_READ_INSIDE_A_FUNCTION_BINDING_THE_NAMESPACES_NAME = {
    'an outer namespace a bare read keeps': (
        'var A = {}; function f() { var M = {}; M.A = function () { return 1; };'
        ' function h(M) { A.X = 5; } h(0); return M.A(); } function g() { return A.X; }'
        ' A.X = 0; var before = g(); f(); var after = g(); try { use(A); } catch (e) {}'
        ' console.log(before, after);'
    ),
    'an outer namespace the batch flattens': (
        'var A = {}; function f() { var M = {}; M.A = function () { return 1; };'
        ' function h(M) { A.X = 5; } h(0); return M.A(); } function g() { return A.X; }'
        ' A.X = 0; var before = g(); f(); var after = g(); console.log(before, after);'
    ),
}

A_PROPERTY_READ_BELOW_A_BINDING_OF_ITS_OWN_NAME = {
    'nested var': (
        'var NS = {}; NS.p = 2; function f() { var p = 1; return NS.p; } console.log(f());'
    ),
    'nested parameter': (
        'var NS = {}; NS.p = 2; function f(p) { return NS.p; } console.log(f(1));'
    ),
    'inner namespace': (
        'var NS = {}; NS.p = 2;'
        ' function f() { var NS2 = {}; NS2.p = 1; return NS.p; } console.log(f());'
    ),
}

A_KEY_A_BARE_NAME_CANNOT_CARRY = [
    'function f(q) { var NS = {}; NS["foo-bar"] = q; return NS["foo-bar"]; }'
    ' console.log(f(Math.random() < 2 ? 1 : 0));',
    'function f(q) { var NS = {}; NS.if = q; return NS.if + 1; }'
    ' console.log(f(Math.random() < 2 ? 1 : 0));',
    'function f(q) { var NS = {}; NS.default = function () { return q; }; return NS.default(); }'
    ' console.log(f(Math.random() < 2 ? 1 : 0));',
    'function f(o) { var NS = {}; NS.x = 1; with (o) { console.log(NS.x); } } f({ x: 2 });',
    'function f(s) { var NS = {}; NS.x = 1; eval(s); console.log(NS.x); } f("x = 2");',
    'var NS = {}; NS.k = 1; function inner(s) { eval(s); return NS.k; } NS.k = 2;'
    ' console.log(inner("var k = 3"));',
]


A_NAMESPACE_MADE_WHERE_NOT_EVERY_ACCESS_REACHES_IT = {
    'made in a loop': (
        'function f(n) { var NS, seen = []; for (var i = 0; i < n; i++) {'
        ' NS = {}; seen.push(NS.a); NS.a = i; } return seen.join(); } console.log(f(3));'
    ),
    'read before it is made': (
        'function f() { var NS; function g() { return NS.a; }'
        ' try { g(); } catch (e) { console.log(e.name); } NS = {}; NS.a = 1; return g(); }'
        ' console.log(f());'
    ),
    'made twice': (
        'function f() { var NS; NS = {}; NS.a = 1; var g = function () { return NS.a; };'
        ' NS = {}; return g(); } console.log(f());'
    ),
    'made by a nested function': (
        'function f() { var NS; function make() { NS = {}; } make(); NS.a = 1; make(); return NS.a; }'
        ' console.log(f());'
    ),
}


class _FlatteningTest(TestJsDeobfuscator):

    def _flatten(self, source: str) -> str:
        return self._run_transformer(source, JsNamespaceFlattening)


class TestNamespaceFlattening(_FlatteningTest):

    def _flatten_one_plan_at_a_time(self, source: str) -> str:
        ast = JsParser(source).parse()
        instance = JsNamespaceFlattening()
        instance.options = None
        instance.batching = False
        instance.visit(ast)
        return JsSynthesizer().convert(ast)

    def test_basic_namespace_flatten(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x, y;
                x = 1;
                y = x + 2;
                """
            ),
            self._flatten('var NS = {}; NS.x = 1; NS.y = NS.x + 2;'),
        )

    def test_computed_string_access(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x, y;
                x = 1;
                y = x;
                """
            ),
            self._flatten('var NS = {}; NS["x"] = 1; NS["y"] = NS["x"];'),
        )

    def test_reject_bare_reference(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var NS = {};
                NS.x = 1;
                f(NS);
                """
            ),
            self._flatten('var NS = {}; NS.x = 1; f(NS);'),
        )

    def test_reject_computed_dynamic_key(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var NS = {};
                NS[key] = 1;
                """
            ),
            self._flatten('var NS = {}; NS[key] = 1;'),
        )

    def test_conflict_skips_conflicting_property(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var y;
                var NS = {};
                NS.x = 1;
                y = 2;
                var x = 10;
                """
            ),
            self._flatten('var NS = {}; NS.x = 1; NS.y = 2; var x = 10;'),
        )

    def test_shadowing_nested_function_untouched(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var a;
                a = 1;
                function f() {
                  var NS;
                  return NS.b;
                }
                """
            ),
            self._flatten('var NS = {}; NS.a = 1; function f() { var NS; return NS.b; }'),
        )

    def test_non_shadowing_nested_function_rewritten(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x;
                x = 1;
                function f() {
                  return x;
                }
                """
            ),
            self._flatten('var NS = {}; NS.x = 1; function f() { return NS.x; }'),
        )

    def test_block_scoped_shadow_does_not_block_flatten(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x;
                x = 1;
                {
                  let x = 9;
                  log(x);
                }
                log(x);
                """
            ),
            self._flatten('var NS = {}; NS.x = 1; { let x = 9; log(x); } log(NS.x);'),
        )

    def test_destructured_param_shadow_does_not_block_flatten(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x;
                x = 1;
                function g([x]) {
                  return x;
                }
                log(x + g([2]));
                """
            ),
            self._flatten('var NS = {}; NS.x = 1; function g([x]) { return x; } log(NS.x + g([2]));'),
        )

    def test_catch_param_shadow_does_not_block_flatten(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var x;
                x = 1;
                try {
                  h();
                } catch (x) {
                  log(x);
                }
                log(x);
                """
            ),
            self._flatten('var NS = {}; NS.x = 1; try { h(); } catch (x) { log(x); } log(NS.x);'),
        )

    def test_function_hoisted_when_assignment_precedes_every_use(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function greet() {
                  return 42;
                }
                foo(greet);
                """
            ),
            self._flatten('var NS = {}; NS.greet = function () { return 42; }; foo(NS.greet);'),
        )

    def test_function_kept_in_place_when_a_use_can_run_before_assignment(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var greet;
                function early() {
                  return greet;
                }
                var probe = early();
                greet = function() {
                  return 42;
                };
                """
            ),
            self._flatten(
                'var NS = {}; function early() { return NS.greet; } var probe = early();'
                ' NS.greet = function () { return 42; };'),
        )

    def test_computed_read_before_assignment_keeps_function_in_place(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var greet;
                function early() {
                  return greet;
                }
                var probe = early();
                greet = function() {
                  return 42;
                };
                """
            ),
            self._flatten(
                'var NS = {}; function early() { return NS["greet"]; } var probe = early();'
                ' NS.greet = function () { return 42; };'),
        )

    def test_object_property_init_kept_in_place(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var config;
                config = {};
                config.x = 1;
                """
            ),
            self._flatten('var NS = {}; NS.config = {}; NS.config.x = 1;'),
        )

    def test_named_function_expression_kept_in_place(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f;
                f = function fact(n) {
                  return n;
                };
                foo(f);
                """
            ),
            self._flatten('var NS = {}; NS.f = function fact(n) { return n; }; foo(NS.f);'),
        )

    def test_deleted_property_blocks_flattening(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var NS = {};
                NS.x = 1;
                delete NS.x;
                """
            ),
            self._flatten('var NS = {}; NS.x = 1; delete NS.x;'),
        )

    def test_a_namespace_whose_method_reads_it_through_this_stays_whole(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var NS = {};
                NS.x = 5;
                NS.f = function() {
                  return this.x;
                };
                log(NS.f());
                """
            ),
            self._flatten('var NS = {}; NS.x = 5; NS.f = function () { return this.x; }; log(NS.f());'),
        )

    @requires_node
    def test_a_method_reading_its_namespace_through_this_still_reads_it(self):
        for source in [
            'var NS = {}; NS.x = 5; NS.f = function () { return this.x; }; console.log(NS.f());',
            'var NS = {}; NS.x = 5; NS.f = function () { return (() => this.x)(); }; console.log(NS.f());',
            'var NS = {}; NS.x = 5; NS.f = function () { return this; }; console.log(NS.f().x);',
            'var NS = {}; NS.x = 5; NS.g = function () { return this.x; }; NS.f = NS.g; console.log(NS.f());',
        ]:
            with self.subTest(source):
                self.assertEqual(behavior(self._flatten(source)), ('5\n', None))
                self.assertEqual(before_and_after(source), (('5\n', None), ('5\n', None)))

    @requires_node
    def test_a_method_stored_other_than_by_a_plain_assignment_still_reads_its_namespace(self):
        for store in [
            '[NS.f] = [function () { return this.x; }];',
            '({ a: NS.f } = { a: function () { return this.x; } });',
            'for (NS.f of [function () { return this.x; }]);',
            '(NS.f) = function () { return this.x; };',
        ]:
            source = (
                '(function () { var NS = {}; NS.x = 5; NS.f = function () { return 1; };'
                F' {store} console.log(NS.f()); }})();'
            )
            with self.subTest(store):
                self.assertEqual(behavior(self._flatten(source)), ('5\n', None))
                self.assertEqual(before_and_after(source), (('5\n', None), ('5\n', None)))

    def test_this_method_called_through_sequence_in_a_function_is_flattened(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function main() {
                  function f() {
                    return this.x;
                  }
                  var x;
                  x = 5;
                  log((0, f)());
                }
                """
            ),
            self._flatten(
                'function main() { var NS = {}; NS.x = 5; NS.f = function () { return this.x; };'
                ' log((0, NS.f)()); }'
            ),
        )

    def test_this_method_called_through_alias_in_a_function_is_flattened(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function main() {
                  function f() {
                    return this.x;
                  }
                  var x;
                  x = 5;
                  var g = f;
                  log(g());
                }
                """
            ),
            self._flatten(
                'function main() { var NS = {}; NS.x = 5; NS.f = function () { return this.x; };'
                ' var g = NS.f; log(g()); }'
            ),
        )

    @requires_node
    def test_a_this_method_called_detached_at_the_top_level_still_reads_the_global_object(self):
        for call in [
            'console.log((0, NS.f)());',
            'var g = NS.f; console.log(g());',
        ]:
            source = F'var NS = {{}}; NS.x = 5; NS.f = function () {{ return this.x; }}; {call}'
            with self.subTest(call):
                self.assertEqual(before_and_after(source, Reading.SCRIPT), (prints('undefined'), prints('undefined')))

    def test_this_free_method_receiver_called_is_flattened(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  return 1;
                }
                log(f());
                """
            ),
            self._flatten('var NS = {}; NS.f = function () { return 1; }; log(NS.f());'),
        )

    def test_this_method_called_through_parentheses_kept_on_namespace(self):
        source = 'var NS = {}; NS.f = function () { return this.x; }; log((NS.f)());'
        self.assertEqual(self._run_transformers(source), self._flatten(source))

    def test_this_method_constructed_with_new_is_flattened(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  return this;
                }
                new f();
                """
            ),
            self._flatten('var NS = {}; NS.f = function () { return this; }; new NS.f();'),
        )

    def test_opaque_value_receiver_called_kept_on_namespace(self):
        source = 'var NS = {}; NS.f = impl(); NS.f();'
        self.assertEqual(self._run_transformers(source), self._flatten(source))

    def test_the_declarations_a_flattening_writes_stand_behind_the_directive(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function f(a) {
                  'use strict';
                  var p;
                  p = a;
                  return p;
                }
                f(1);
                """
            ),
            self._flatten(
                inspect.cleandoc("""
                    function f(a) { 'use strict'; var NS = {}; NS.p = a; return NS.p; }
                    f(1);
                """)),
        )

    def test_the_same_declarations_stand_behind_a_scripts_directive(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                'use strict';
                var p;
                p = 1;
                console.log(p);
                """
            ),
            self._flatten(inspect.cleandoc("""
                'use strict';
                var NS = {};
                NS.p = 1;
                console.log(NS.p);
            """)),
        )

    def test_property_held_back_when_member_object_reads_the_name(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var k = { y: 7 };
                function f() {
                  var NS = {};
                  NS.k = 1;
                  return k.y;
                }
                """
            ),
            self._flatten(
                'var k = {y: 7}; function f() { var NS = {}; NS.k = 1; return k.y; }'),
        )

    def test_hoist_held_back_when_declaration_name_captures_the_bodies_free_name(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var NS = {};
                NS.g = function() {
                  return g.y;
                };
                foo(NS.g);
                """
            ),
            self._flatten('var NS = {}; NS.g = function () { return g.y; }; foo(NS.g);'),
        )

    def test_two_declarators_of_one_namespace_name_are_left_alone(self):
        source = (
            'var NS = {}; NS.g = function () { return 42; };'
            ' var NS = {}; NS.g = function () { return 7; }; foo(NS.g);'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var NS = {};
                NS.g = function() {
                  return 42;
                };
                var NS = {};
                NS.g = function() {
                  return 7;
                };
                foo(NS.g);
                """
            ),
            self._flatten(source),
        )
        self.assertEqual(self._flatten(source), self._flatten_one_plan_at_a_time(source))

    def test_a_batch_holds_back_a_key_an_earlier_plan_emits(self):
        source = (
            'var A = {}; var B = {}; A.k = 1; A.j = 2; B.k = 3; B.m = 4;'
            ' log(A.k + A.j + B.k + B.m);'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var m;
                var j, k;
                var B = {};
                k = 1;
                j = 2;
                B.k = 3;
                m = 4;
                log(k + j + B.k + m);
                """
            ),
            self._flatten(source),
        )
        self.assertEqual(self._flatten(source), self._flatten_one_plan_at_a_time(source))

    @opportunity
    def test_a_namespace_declared_with_properties_flattens_like_an_empty_one(self):
        self.assertEqual(
            'SINK(1, 6);',
            self._deobfuscate('var X = {a: 1}; X.Y = [5, 6]; SINK(X.a, X.Y[1]);'),
        )

    def test_a_namespace_declared_bare_and_made_once_in_a_block_flattens(self):
        source = inspect.cleandoc(
            """
            function f(c) {
              var NS;
              if (c) {
                NS = {};
                NS.a = c;
                NS.g = function () { return NS.a + 1; };
                return NS.g();
              }
              return 0;
            }
            console.log(f(process.argv[2] ? 0 : 5));
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f(c) {
                  var a, g;
                  if (c) {
                    a = c;
                    g = function() {
                      return a + 1;
                    };
                    return g();
                  }
                  return 0;
                }
                console.log(f(process.argv[2] ? 0 : 5));
                """
            ),
            self._flatten(source),
        )
        self.assertEqual(self._flatten(source), self._flatten_one_plan_at_a_time(source))

    def test_a_namespace_made_where_not_every_access_reaches_it_stays(self):
        for label, source in A_NAMESPACE_MADE_WHERE_NOT_EVERY_ACCESS_REACHES_IT.items():
            with self.subTest(label):
                self.assertEqual(self._flatten(source), JsSynthesizer().convert(JsParser(source).parse()))

    @requires_node
    def test_a_namespace_made_where_not_every_access_reaches_it_still_prints_it(self):
        for label, source in A_NAMESPACE_MADE_WHERE_NOT_EVERY_ACCESS_REACHES_IT.items():
            with self.subTest(label):
                self.assertEqual(behavior(source), behavior(self._flatten(source)))
                self.assertEqual(*before_and_after(source))

    def test_a_namespace_whose_object_a_labelled_statement_makes_stays_or_flattens_dropping_the_label(self):
        source = (
            "'use strict'; function f(c) { var NS; made: NS = {}; NS.a = c + 1; return NS.a; }"
            ' console.log(f(1));'
        )
        flattened = inspect.cleandoc(
            """
            'use strict';
            function f(c) {
              var a;
              a = c + 1;
              return a;
            }
            console.log(f(1));
            """
        )
        self.assertIn(self._flatten(source), (JsSynthesizer().convert(JsParser(source).parse()), flattened))

    def test_two_namespaces_declared_in_one_statement_flatten_together(self):
        source = 'var A = {}, B = {}; A.x = 1; B.y = 2; log(A.x + B.y);'
        self.assertEqual(
            inspect.cleandoc(
                """
                var y;
                var x;
                x = 1;
                y = 2;
                log(x + y);
                """
            ),
            self._flatten(source),
        )
        self.assertEqual(self._flatten(source), self._flatten_one_plan_at_a_time(source))

    def test_two_namespaces_declared_in_one_statement_hoist_together(self):
        source = (
            'var A = {}, B = {}; A.f = function () { return 1; };'
            ' B.g = function () { return 2; }; log(A.f() + B.g());'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function g() {
                  return 2;
                }
                function f() {
                  return 1;
                }
                log(f() + g());
                """
            ),
            self._flatten(source),
        )
        self.assertEqual(self._flatten(source), self._flatten_one_plan_at_a_time(source))

    def test_two_hoists_in_one_batch_splice_by_statement_not_position(self):
        source = (
            'var A = {}; var B = {}; A.f = function () { return 1; };'
            ' B.g = function () { return 2; }; foo(A.f, B.g);'
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function g() {
                  return 2;
                }
                function f() {
                  return 1;
                }
                foo(f, g);
                """
            ),
            self._flatten(source),
        )
        self.assertEqual(self._flatten(source), self._flatten_one_plan_at_a_time(source))

    def test_a_read_below_a_binding_of_its_name_flattens_the_same_way_one_plan_at_a_time(self):
        for source in [
            *A_READ_INSIDE_A_FUNCTION_BINDING_THE_NAMESPACES_NAME.values(),
            *A_PROPERTY_READ_BELOW_A_BINDING_OF_ITS_OWN_NAME.values(),
        ]:
            with self.subTest(source):
                self.assertEqual(self._flatten(source), self._flatten_one_plan_at_a_time(source))

    @requires_node
    def test_a_read_below_a_binding_of_its_name_still_reads_the_namespace(self):
        for source in [
            *A_READ_INSIDE_A_FUNCTION_BINDING_THE_NAMESPACES_NAME.values(),
            *A_PROPERTY_READ_BELOW_A_BINDING_OF_ITS_OWN_NAME.values(),
        ]:
            with self.subTest(source):
                self.assertEqual(behavior(source), behavior(self._flatten(source)))
                self.assertEqual(*before_and_after(source))

    @requires_node
    def test_a_key_a_bare_name_cannot_carry_still_prints_what_it_printed(self):
        for source in A_KEY_A_BARE_NAME_CANNOT_CARRY:
            with self.subTest(source):
                self.assertEqual(behavior(source), behavior(self._flatten(source)))
                self.assertEqual(*before_and_after(source))

    def test_a_key_a_pattern_names_under_every_suffix_stays_on_the_namespace(self):
        source = inspect.cleandoc("""
            var cfg = {};
            cfg.main = 1;
            print(cfg.main);
        """)
        self.assertEqual(
            source,
            self._run_transformer(
                source, JsNamespaceFlattening, DeobfuscationOptions(entrypoints=('m*',))))


A_FLATTENED_NAMESPACE_BESIDE_A_PROPERTY_OF_THE_SAME_NAME = {
    inspect.cleandoc(
        """
        var o = JSON.parse('{"q":9}');
        var NS = {};
        NS.q = 1;
        console.log(NS.q, o['q']);
        """
    ): inspect.cleandoc(
        """
        var q;
        var o = JSON.parse('{"q":9}');
        q = 1;
        console.log(q, o['q']);
        """
    ),
    inspect.cleandoc(
        """
        class C { ['q']() { return 'm'; } }
        var NS = {};
        NS.q = 1;
        console.log(NS.q, new C()['q']());
        """
    ): inspect.cleandoc(
        """
        var q;
        class C { ['q']() { return 'm'; } }
        q = 1;
        console.log(q, new C()['q']());
        """
    ),
}


class TestRenamingAVariableLeavesASameNamedPropertyAlone(_FlatteningTest):

    def test_a_property_of_another_receiver_is_not_renamed_with_the_namespace(self):
        rows = A_FLATTENED_NAMESPACE_BESIDE_A_PROPERTY_OF_THE_SAME_NAME
        self.assertEqual(
            {source: printed(expected) for source, expected in rows.items()},
            {source: self._flatten(source) for source in rows},
        )

    @requires_node
    def test_each_flattened_program_prints_what_the_program_printed(self):
        rows = A_FLATTENED_NAMESPACE_BESIDE_A_PROPERTY_OF_THE_SAME_NAME
        self.assertEqual(
            {source: behavior(source) for source in rows},
            {source: behavior(self._flatten(source)) for source in rows},
        )


A_FUNCTION_OF_A_NAMESPACE_CONVERTED_TO_ITS_TEXT = {
    'an anonymous function': Program(
        a_program("""
            var NS = {};
            NS.W = function (a) { return a + 1; };
            function f() { var g = [NS.W]; return String(g[0]); }
            console.log(f());
            """),
        prints('function (a) { return a + 1; }'),
    ),
    'a function named like the key': Program(
        a_program("""
            var NS = {};
            NS.W = function W(a) { return a + 1; };
            function f() { var g = [NS.W]; return String(g[0]); }
            console.log(f());
            """),
        prints('function W(a) { return a + 1; }'),
    ),
}


class TestAFunctionAFlattenedNamespaceDeclaresKeepsItsText(_FlatteningTest):

    def test_the_flattening_declares_each_function_under_its_key(self):
        rows = A_FUNCTION_OF_A_NAMESPACE_CONVERTED_TO_ITS_TEXT
        declared = printed(
            """
            function W(a) {
              return a + 1;
            }
            function f() {
              var g = [W];
              return String(g[0]);
            }
            console.log(f());
            """
        )
        self.assertEqual(
            {label: declared for label in rows},
            {label: self._flatten(program.text) for label, program in rows.items()},
        )

    @requires_node
    def test_each_program_still_prints_the_text_it_was_written_with(self):
        each_program_still_prints_what_it_pins(self, A_FUNCTION_OF_A_NAMESPACE_CONVERTED_TO_ITS_TEXT)

    @requires_node
    def test_node_prints_what_each_program_pins(self):
        node_prints_what_each_program_pins(self, A_FUNCTION_OF_A_NAMESPACE_CONVERTED_TO_ITS_TEXT)


AN_INNER_FUNCTION_DECLARED_UNDER_THE_NAME_OF_A_NAMESPACE = {
    'in a nested function': (
        'var N = {}; N.a = 1; function f() { function N() {} N.a = 2; return N.a; }'
        ' console.log(f(), N.a);'
    ),
    'in a block of a nested function': (
        'var N = {}; N.a = 1; function f() { if (true) { function N() {} N.a = 2; } }'
        ' f(); console.log(N.a);'
    ),
    'in a nested function after its use': (
        'var N = {}; N.a = 1; function f() { N.a = 2; return N.a; function N() {} }'
        ' console.log(f(), N.a);'
    ),
    'in a block of a strict nested function': (
        'var N = {}; N.a = 1; function f() { "use strict"; N.a = 3;'
        ' if (true) { function N() {} N.a = 2; } } f(); console.log(N.a);'
    ),
}


@requires_node
class TestAnInnerFunctionDeclaredUnderTheNameOfANamespace(_FlatteningTest):

    def _assertTheFlatteningPrintsWhatTheProgramPrints(self, label: str):
        source = AN_INNER_FUNCTION_DECLARED_UNDER_THE_NAME_OF_A_NAMESPACE[label]
        self.assertEqual(behavior(self._flatten(source)), behavior(source))

    def test_a_write_to_an_inner_function_of_a_nested_function_stays_a_write_to_it(self):
        self._assertTheFlatteningPrintsWhatTheProgramPrints('in a nested function')

    def test_a_write_to_an_inner_function_of_a_block_stays_a_write_to_it(self):
        self._assertTheFlatteningPrintsWhatTheProgramPrints('in a block of a nested function')

    def test_a_write_to_an_inner_function_declared_after_its_use_stays_a_write_to_it(self):
        self._assertTheFlatteningPrintsWhatTheProgramPrints('in a nested function after its use')

    def test_a_write_beside_a_block_function_of_strict_code_stays_a_write_to_the_namespace(self):
        self._assertTheFlatteningPrintsWhatTheProgramPrints('in a block of a strict nested function')


A_NAMESPACE_DECLARED_AGAIN_IN_ITS_SCOPE = {
    'by a function in a block of a function': (
        'function main() { var N = {}; N.a = 1; { function N() {} } return N.a; }'
        ' console.log(main());'
    ),
    'by a function in a block of the file': (
        'var N = {}; N.a = 1; { function N() {} } console.log(N.a);'
    ),
    'by a function in a branch': (
        'function main() { var N = {}; N.a = 1; if (true) { function N() {} } return N.a; }'
        ' console.log(main());'
    ),
    'by a function in a case': (
        'function main() { var N = {}; N.a = 1; switch (1) { case 1: function N() {} } return N.a; }'
        ' console.log(main());'
    ),
    'by a parameter read through the arguments': (
        'function main(N) { var N = {}; N.a = 1; return arguments[0].a; } console.log(main({}));'
    ),
}


@requires_node
class TestANamespaceDeclaredAgainInItsScope(_FlatteningTest):

    def test_the_flattening_prints_what_each_program_prints(self):
        for label, source in A_NAMESPACE_DECLARED_AGAIN_IN_ITS_SCOPE.items():
            with self.subTest(label):
                self.assertEqual(behavior(self._flatten(source)), behavior(source))


A_KEY_NAMED_LIKE_WHAT_AN_IMPORT_DECLARES = {
    'a named import': 'import { k } from "m"; var NS = {}; NS.k = 1; console.log(NS.k);',
    'a renamed import': 'import { j as k } from "m"; var NS = {}; NS.k = 1; console.log(NS.k);',
    'a default import and a function': (
        'import k from "m"; var NS = {}; NS.k = function () { return 1; }; console.log(NS.k());'
    ),
    'a namespace import and a key written in a loop': (
        'import * as k from "m"; var NS = {}; for (var i = 0; i < 3; i++) NS.k = i; console.log(NS.k);'
    ),
}

A_KEY_NAMED_LIKE_A_NAME_COMMONJS_HANDS_THE_FILE = {
    'require': 'var NS = {}; if (!NS.require) { NS.require = 5; } console.log(NS.require);',
    'module': 'var NS = {}; console.log(typeof NS.module); NS.module = 1;',
    'exports': 'var NS = {}; console.log(typeof NS.exports); NS.exports = 1;',
}


class TestAKeyNamedLikeABindingItsScopeHoldsStaysOnTheNamespace(_FlatteningTest):

    def test_a_key_named_like_what_an_import_declares(self):
        for label, source in A_KEY_NAMED_LIKE_WHAT_AN_IMPORT_DECLARES.items():
            with self.subTest(label):
                self.assertEqual(self._flatten(source), printed(source))

    def test_a_key_named_like_a_name_commonjs_hands_the_file(self):
        options = DeobfuscationOptions(execution=ExecutionModel.commonjs)
        for label, source in A_KEY_NAMED_LIKE_A_NAME_COMMONJS_HANDS_THE_FILE.items():
            with self.subTest(label):
                self.assertEqual(self._run_transformer(source, JsNamespaceFlattening, options), printed(source))


A_KEY_NAMED_LIKE_A_GLOBAL_THE_PROGRAM_STORES_INTO_THROUGH_THE_GLOBAL_OBJECT = {
    'through globalThis': 'globalThis.g = 5; var NS = {}; NS.g = 1; console.log(NS.g, globalThis.g);',
    'through window': 'window.g = 5; var NS = {}; NS.g = 1; console.log(NS.g, window.g);',
    'in a function called later': (
        'function f() { globalThis.g = 5; } var NS = {}; NS.g = 1; f(); console.log(NS.g, globalThis.g);'
    ),
}


class TestAKeyNamedLikeAGlobalTheProgramStoresIntoThroughTheGlobalObject(_FlatteningTest):

    def test_the_key_stays_on_the_namespace_at_the_top_of_a_script(self):
        for label, source in A_KEY_NAMED_LIKE_A_GLOBAL_THE_PROGRAM_STORES_INTO_THROUGH_THE_GLOBAL_OBJECT.items():
            with self.subTest(label):
                self.assertEqual(self._flatten(source), printed(source))

    def test_the_key_is_flattened_where_the_file_keeps_its_top_level_declarations_to_itself(self):
        source = A_KEY_NAMED_LIKE_A_GLOBAL_THE_PROGRAM_STORES_INTO_THROUGH_THE_GLOBAL_OBJECT['through globalThis']
        for execution in (ExecutionModel.commonjs, ExecutionModel.module):
            with self.subTest(execution.name):
                self.assertEqual(
                    self._run_transformer(source, JsNamespaceFlattening, DeobfuscationOptions(execution=execution)),
                    printed('var g; globalThis.g = 5; g = 1; console.log(g, globalThis.g);'),
                )


A_KEY_NAMED_LIKE_A_GLOBAL_THE_SCRIPT_READS_THROUGH_THE_GLOBAL_OBJECT = {
    'through globalThis': Program(
        a_program("""
            var NS = {};
            NS.g = 1;
            console.log(NS.g, typeof globalThis.g);
            """),
        prints('1 undefined'),
        Reading.SCRIPT,
    ),
    'through the this of the script': Program(
        a_program("""
            var NS = {};
            NS.g = function () { return 1; };
            console.log(NS.g(), typeof this.g);
            """),
        prints('1 undefined'),
        Reading.SCRIPT,
    ),
    'through the this of a function called bare': Program(
        a_program("""
            var NS = {};
            NS.g = 1;
            function f() { return typeof this.g; }
            console.log(NS.g, f());
            """),
        prints('1 undefined'),
        Reading.SCRIPT,
    ),
    'through a destructuring': Program(
        a_program("""
            var NS = {};
            NS.g = [Date.now()];
            NS.g.push(1);
            var { g: q } = globalThis;
            console.log(NS.g.length, typeof q);
            """),
        prints('2 undefined'),
        Reading.SCRIPT,
    ),
    'a namespace the object is asked whether it holds': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            console.log(App.name);
            console.log(globalThis.hasOwnProperty('App'));
            """),
        prints('x', 'true'),
        Reading.SCRIPT,
    ),
    'a namespace Reflect asks the object about': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            console.log(App.name);
            console.log(Reflect.has(globalThis, 'App'));
            """),
        prints('x', 'true'),
        Reading.SCRIPT,
    ),
    'a namespace a borrowed hasOwnProperty asks the object about': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            console.log(App.name);
            console.log(Object.prototype.hasOwnProperty.call(globalThis, 'App'));
            """),
        prints('x', 'true'),
        Reading.SCRIPT,
    ),
    'a namespace the object is asked about under a computed key': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            var k = ['A', 'pp'].join('');
            console.log(App.name);
            console.log(globalThis.hasOwnProperty(k));
            """),
        prints('x', 'true'),
        Reading.SCRIPT,
    ),
    'a namespace the object is asked whether it enumerates': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            console.log(App.name);
            console.log(globalThis.propertyIsEnumerable('App'));
            """),
        prints('x', 'true'),
        Reading.SCRIPT,
    ),
    'a key the object is asked about under a computed key': Program(
        a_program("""
            var NS = {};
            NS.g = 1;
            var k = ['g'].join('');
            console.log(NS.g, globalThis.hasOwnProperty(k));
            """),
        prints('1 false'),
        Reading.SCRIPT,
    ),
}


@requires_node
class TestAKeyNamedLikeAGlobalTheScriptReadsThroughTheGlobalObjectStaysOnTheNamespace(TestBase):

    def test_a_host_prints_what_each_program_pins(self):
        rows = A_KEY_NAMED_LIKE_A_GLOBAL_THE_SCRIPT_READS_THROUGH_THE_GLOBAL_OBJECT
        node_prints_what_each_program_pins(self, rows)

    def test_each_program_still_prints_what_it_pins(self):
        rows = A_KEY_NAMED_LIKE_A_GLOBAL_THE_SCRIPT_READS_THROUGH_THE_GLOBAL_OBJECT
        each_program_still_prints_what_it_pins(self, rows)

    def test_the_key_stays_on_the_namespace(self):
        rows = A_KEY_NAMED_LIKE_A_GLOBAL_THE_SCRIPT_READS_THROUGH_THE_GLOBAL_OBJECT
        self.assertIn('NS.g', folded(rows['through globalThis'].text))


class TestAKeyNamedLikeTheFunctionHoldingTheNamespace(_FlatteningTest):

    def test_a_key_named_like_the_function_declaration_holding_the_namespace_is_flattened(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function a() {
                  var a, b;
                  a = 1;
                  b = 2;
                  return a + b;
                }
                console.log(a());
                """
            ),
            self._flatten('function a() { var NS = {}; NS.a = 1; NS.b = 2; return NS.a + NS.b; } console.log(a());'),
        )

    def test_a_key_named_like_the_function_expression_holding_the_namespace_is_flattened(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var h = function a() {
                  var a;
                  a = 1;
                  return a;
                };
                console.log(h());
                """
            ),
            self._flatten('var h = function a() { var NS = {}; NS.a = 1; return NS.a; }; console.log(h());'),
        )

    def test_a_key_named_like_the_function_holding_the_namespace_stays_where_that_function_reads_its_name(self):
        source = 'function a() { var NS = {}; NS.a = 1; return [NS.a, a.name]; } console.log(a());'
        self.assertEqual(self._flatten(source), printed(source))


A_KEY_READ_WHERE_A_BLOCK_FUNCTION_OF_A_NESTED_FUNCTION_MAY_HOLD_THE_NAME = (
    'function main() { var N = {}; N.a = 1; function g() { { function N() {} } return N.a; } return g(); }'
    ' console.log(main());'
)


class TestAKeyReadWhereTheNameMayHoldAnotherValue(_FlatteningTest):

    def test_a_key_read_where_a_block_function_may_hold_the_name_in_a_file_that_may_be_commonjs_stays(self):
        source = A_KEY_READ_WHERE_A_BLOCK_FUNCTION_OF_A_NESTED_FUNCTION_MAY_HOLD_THE_NAME
        options = DeobfuscationOptions(execution=ExecutionModel.module)
        self.assertEqual(self._run_transformer(source, JsNamespaceFlattening, options), printed(source))


A_NAMESPACE_WHOSE_PROTOTYPE_THE_PROGRAM_SETS = {
    'to an object literal': (
        'function main() { var NS = {}; NS.__proto__ = { a: 5 }; return NS.a; } console.log(main());'
    ),
    'to an object handed in': (
        'function main(P) { var NS = {}; NS.__proto__ = P; return NS.a; } console.log(main({ a: 5 }));'
    ),
    'under a key spelled as a string': (
        'function main() { var NS = {}; NS["__proto__"] = { a: 5 }; return NS.a; } console.log(main());'
    ),
    'to an object whose setter takes a store': (
        'function main() { var L = []; var NS = {}; NS.__proto__ = { set a(v) { L.push(v); } }; NS.a = 1;'
        ' return L.length + ":" + NS.a; } console.log(main());'
    ),
    'at the top of a script': (
        'var NS = {}; NS.__proto__ = { a: 5 }; console.log(NS.a);'
    ),
}


@requires_node
class TestANamespaceWhosePrototypeTheProgramSets(_FlatteningTest):

    def test_the_flattening_prints_what_each_program_prints(self):
        for label, source in A_NAMESPACE_WHOSE_PROTOTYPE_THE_PROGRAM_SETS.items():
            with self.subTest(label):
                self.assertEqual(behavior(self._flatten(source)), behavior(source))


class TestAScopeDeclaringManyEmptyObjects(TestBase):

    @staticmethod
    def _work(statements: str, count: int) -> int:
        root = JsParser('\n'.join(statements.format(k=k) for k in range(count))).parse()
        return lines_executed(lambda: JsNamespaceFlattening().visit(root), namespaces, helpers)

    def test_the_work_of_the_pass_itself_grows_linearly_with_the_objects_each_handed_to_a_call(self):
        statements = 'var N{k} = {{}}; N{k}.a = {k}; console.log(N{k});'
        self.assertWorkGrowsLinearly(lambda count: self._work(statements, count), 50)

    @backlog
    def test_the_work_of_the_pass_itself_grows_linearly_with_the_namespaces_it_flattens(self):
        statements = 'var N{k} = {{}}; N{k}.a{k} = {k}; console.log(N{k}.a{k});'
        self.assertWorkGrowsLinearly(lambda count: self._work(statements, count), 25)

    def test_the_work_of_the_flattening_grows_linearly_with_the_accesses_of_one_namespace(self):
        def work(count: int) -> int:
            accesses = ' '.join(F'NS.a{k} = {k}; console.log(NS.a{k});' for k in range(count))
            root = JsParser(F'var NS = {{}}; function f() {{ {accesses} }} f();').parse()
            return lines_executed(lambda: JsNamespaceFlattening().visit(root), namespaces, helpers, scripts)

        self.assertWorkGrowsLinearly(work, 50)


A_NAMESPACE_ALSO_READ_THROUGH_THE_GLOBAL_OBJECT = {
    'a namespace read through the object': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            console.log(App.name);
            console.log(globalThis.App.name);
            """),
        prints('x', 'x'),
        Reading.SCRIPT,
    ),
    'a namespace read through a computed key of the object': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            console.log(App.name);
            console.log(globalThis['App'].name);
            """),
        prints('x', 'x'),
        Reading.SCRIPT,
    ),
    'a namespace read through this': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            console.log(App.name);
            console.log(this.App.name);
            """),
        prints('x', 'x'),
        Reading.SCRIPT,
    ),
    'a namespace read through the window, read for a browser': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            console.log(App.name);
            console.log(window.App.name);
            """),
        prints('x', 'x', 'onload=undefined'),
        Reading.WINDOW,
        HostEnvironment.browser,
    ),
}


@requires_node
class TestANamespaceAlsoReadThroughTheGlobalObjectIsKept(TestBase):

    def test_each_program_still_prints_what_it_pins(self):
        each_program_still_prints_what_it_pins(self, A_NAMESPACE_ALSO_READ_THROUGH_THE_GLOBAL_OBJECT)


A_NAMESPACE_PROPERTY_NAMED_LIKE_A_PARAMETER = {
    a_program("""
        function f(a) { var NS = {}; NS.a = 1; return arguments[0]; }
        console.log(f(5));
        """): '5\n',
}


@requires_node
class TestAFlattenedNamespaceLeavesTheArgumentsAlone(TestBase):

    def test_the_argument_is_read_back(self):
        each_program_still_prints(self, A_NAMESPACE_PROPERTY_NAMED_LIKE_A_PARAMETER)


def _namespaces_handed_whole_to_a_call(size: int) -> str:
    return ' '.join(F'var N{k} = {{}}; N{k}.a = {k}; use(N{k});' for k in range(size))


class TestALaterRunOfTheFlatteningAfterAnEdit(TestBase):

    def _assertLeavesWhatARunFromScratchLeaves(self, source: str, edit: Callable[[JsScript], None]):
        edited, later, fresh = a_later_run_and_one_from_scratch(source, edit, JsNamespaceFlattening)
        self.assertNotEqual(later, edited)
        self.assertEqual(later, fresh)

    def test_a_namespace_is_flattened_once_a_function_stops_handing_it_whole_to_a_call(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'var NS = {}; NS.a = 1; function f() { use(NS); } console.log(NS.a, f);',
            lambda ast: body_replaced(function_named(ast, 'f'), 'use(0);'),
        )

    def test_a_namespace_of_a_function_is_flattened_once_a_function_nested_in_it_stops_handing_it_whole_to_a_call(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function main() { var NS = {}; NS.a = 1; function h() { use(NS); } h(); return NS.a; } console.log(main());',
            lambda ast: body_replaced(function_named(ast, 'h'), 'use(0);'),
        )

    def test_a_key_is_flattened_once_a_function_stops_reading_a_name_spelled_like_it(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'var NS = {}; NS.a = 1; function f() { return a; } console.log(NS.a, f);',
            lambda ast: body_replaced(function_named(ast, 'f'), 'return 0;'),
        )

    def test_a_key_is_flattened_once_the_function_reading_it_stops_binding_a_name_spelled_like_it(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function main() { var NS = {}; NS.a = 1; function h() { var a = 2; return NS.a; } return h(); } console.log(main());',
            lambda ast: body_replaced(function_named(ast, 'h'), 'return NS.a;'),
        )

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_namespaces_handed_whole_to_a_call(size)} }}; big(); {A_SMALL_FUNCTION} console.log(small());',
                making_small_return_zero,
                JsNamespaceFlattening,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_the_function_around_it_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_namespaces_handed_whole_to_a_call(size)} {A_SMALL_FUNCTION}'
                F' return small(); }}; console.log(big());',
                making_small_return_zero,
                JsNamespaceFlattening,
                namespaces,
                helpers,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_a_later_run_nothing_for_a_function_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_namespaces_handed_whole_to_a_call(size)} }}; big(); use(0);',
                lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1);'),
                JsNamespaceFlattening,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @opportunity
    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_a_namespace_kept_around_it_for_a_name_its_key_takes(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ var NS = {{}}; NS.a = 1; var a = 0; use(NS.a, a);'
                F' {_namespaces_handed_whole_to_a_call(size)} {A_SMALL_FUNCTION} return small(); }}; console.log(big());',
                making_small_return_zero,
                JsNamespaceFlattening,
                namespaces,
                helpers,
            )

        self.assertWorkDoesNotGrow(work, 10)


A_NAMESPACE_A_LIBRARY_MAY_HAVE_STORED_BEFORE_THE_FILE = a_program("""
    var NS = NS || {};
    function f(v) { rr = v; NS.go(); return rr; }
    console.log(f(1));
    """)


class TestANameStaysWhereTheFileCallsANamespaceALibraryMayHaveStored(TestBase):

    def test_the_name_stays_where_it_is_stored(self):
        self.assertIn('rr = v', folded(A_NAMESPACE_A_LIBRARY_MAY_HAVE_STORED_BEFORE_THE_FILE))

    def test_the_name_stays_where_the_namespace_is_read_before_the_file_stores_it_in_any_way(self):
        call = ' function f(v) { rr = v; NS.go(); return rr; } console.log(f(1));'
        rows = [
            'NS = NS || {};',
            'window.NS = window.NS || {};',
            'var NS; NS = NS || {};',
            'var NS; if (!NS) NS = {};',
            'var NS = (function () { return NS || {}; })();',
            'var a = window.NS || {}; var NS = a;',
            'NS.go(); var NS = {};',
        ]
        self.assertEqual(
            {source: 'rr = v' in folded(source + call) for source in rows},
            {source: True for source in rows},
        )


A_NAMESPACE_CODE_THE_FILE_CANNOT_READ_REACHES_IN_A_SCRIPT = {
    'through an indirect eval': Program(
        a_program("""
            var App = {};
            App.v = 3;
            console.log((0, eval)(process.argv[2] || 'App.v'));
            """),
        prints('3'),
        Reading.SCRIPT,
    ),
    'through the Function constructor': Program(
        a_program("""
            var App = {};
            App.v = 3;
            console.log(Function(process.argv[2] || 'return App.v')());
            """),
        prints('3'),
        Reading.SCRIPT,
    ),
    'through a key of the global object the program picks at runtime': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            var k = ['App'][0];
            console.log(App.name);
            console.log(this[k].name);
            """),
        prints('x', 'x'),
        Reading.SCRIPT,
    ),
    'replaced through a store on the global object under a key the program picks at runtime': Program(
        a_program("""
            var App = {};
            App.v = 1;
            var k = ['App'][0];
            this[k] = { v: 2 };
            console.log(App.v);
            """),
        prints('2'),
        Reading.SCRIPT,
    ),
}


@requires_node
class TestANamespaceCodeTheFileCannotReadReachesStaysWhole(TestBase):

    def test_a_host_prints_what_each_program_pins(self):
        rows = A_NAMESPACE_CODE_THE_FILE_CANNOT_READ_REACHES_IN_A_SCRIPT
        node_prints_what_each_program_pins(self, rows)

    def test_each_program_still_prints_what_it_pins(self):
        rows = A_NAMESPACE_CODE_THE_FILE_CANNOT_READ_REACHES_IN_A_SCRIPT
        each_program_still_prints_what_it_pins(self, rows)


@requires_node
class TestANamespaceReadsAKeyCodeHandedTheObjectConstructorGaveEveryObject(TestBase):

    @todo
    def test_under_either_model(self):
        source = 'function w(O) { O.prototype.z = 9; } w(Object); var NS = {}; NS.a = 1; NS.b = 2; console.log(NS.a, NS.b, NS.z);'
        self.assertEqual(
            {strict: behavior(folded(source, strict=strict)) for strict in (False, True)},
            {strict: behavior(source) for strict in (False, True)},
        )

    @todo
    def test_under_either_model_where_the_code_is_handed_the_prototype_through_no_name(self):
        source = inspect.cleandoc('''
            function w(P) { P.z = 9; }
            function f() { return {}; }
            w(f().__proto__);
            function main() { var NS = {}; NS.a = process.argv.length; NS.b = 2; console.log(NS.a, NS.b, NS.z); }
            main();
        ''')
        self.assertEqual(
            {strict: behavior(folded(source, strict=strict)) for strict in (False, True)},
            {strict: behavior(source) for strict in (False, True)},
        )
