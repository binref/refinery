from __future__ import annotations

import functools
import inspect
import threading

from typing import Callable
from unittest import mock

import pytest

from test import (
    TestBase,
    fastest_processor_time,
    lines_executed,
    opportunity,
    processor_time_ratio,
    skipped_without_pin,
    wontfix,
)
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import (
    before_and_after,
    each_program_still_prints,
    prints,
    what_each_deobfuscated_script_pins,
    what_each_deobfuscated_script_prints,
    what_each_script_pins,
    what_each_script_prints,
)
from test.lib.scripts.js.node.oracle import JsEvaluation, behavior, completion_values, host_behavior, requires_node
from test.lib.scripts.js.printing import body_replaced, declarator_named, function_named, printed, value_set
from test.lib.scripts.js.run import deobfuscate_with_only, folded, lines_of_a_later_run
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import Node, mutation_epoch
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.deobfuscation import helpers, unused
from refinery.lib.scripts.js.deobfuscation.simplify import JsSimplifications
from refinery.lib.scripts.js.deobfuscation.unused import (
    JsUnusedCodeRemoval,
    _destructuring_target_safe,
)
from refinery.lib.scripts.js.model import (
    JsAssignmentExpression,
    JsFunctionExpression,
    JsNumericLiteral,
    JsScript,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.modelcache import ModelCacheBase


class TestUnusedCodeRemoval(TestJsDeobfuscator):

    def _remove_unused(self, source: str) -> str:
        return self._run_transformer(source, JsUnusedCodeRemoval)

    def test_binding_used_only_in_class_decorator_preserved(self):
        source = inspect.cleandoc(
            """
            var deco = function(x) {
              return x;
            };
            @deco class C {}
            new C();
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_pseudo_global_read_through_alias_not_relocated(self):
        source = inspect.cleandoc(
            """
            var g;
            function f() {
              g = 5;
              return globalThis.g;
            }
            console.log(f());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_dead_global_data_property_read_removed(self):
        source = inspect.cleandoc(
            """
            var d = globalThis.TextDecoder;
            console.log(1);
            """
        )
        self.assertEqual('console.log(1);', self._remove_unused(source))

    def test_dead_non_data_property_global_read_preserved(self):
        source = inspect.cleandoc(
            """
            var d = globalThis.location;
            console.log(1);
            """
        )
        without_the_binding = inspect.cleandoc(
            """
            globalThis.location;
            console.log(1);
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_binding))

    def test_dead_strict_function_caller_read_preserved(self):
        """
        Reading `caller` off a strict-mode function throws a `TypeError`.
        """
        source = inspect.cleandoc(
            """
            var x = function() {
              'use strict';
            }.caller;
            console.log(1);
            """
        )
        without_the_binding = inspect.cleandoc(
            """
            (function() {
              'use strict';
            }.caller);
            console.log(1);
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_binding))

    def test_dead_strict_function_computed_caller_read_preserved(self):
        source = inspect.cleandoc(
            """
            var x = function() {
              'use strict';
            }['caller'];
            console.log(1);
            """
        )
        without_the_binding = inspect.cleandoc(
            """
            (function() {
              'use strict';
            }['caller']);
            console.log(1);
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_binding))

    def test_dead_global_alias_data_property_read_removed(self):
        source = inspect.cleandoc(
            """
            var g = globalThis || {};
            var d = g.TextDecoder;
            console.log(1);
            """
        )
        self.assertEqual('console.log(1);', self._remove_unused(source))

    def test_dead_global_alias_read_before_establishment_preserved(self):
        source = inspect.cleandoc(
            """
            var d = g.TextDecoder;
            var g = globalThis || {};
            console.log(1);
            """
        )
        without_the_binding = inspect.cleandoc(
            """
            g.TextDecoder;
            var g = globalThis || {};
            console.log(1);
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_binding))

    def test_dead_global_alias_read_in_a_function_called_after_establishment_removed(self):
        source = inspect.cleandoc(
            """
            var g = globalThis || {};
            function f() {
              var d = g.TextDecoder;
              return 1;
            }
            console.log(f());
            """
        )
        self.assertNotIn('TextDecoder', self._remove_unused(source))

    def test_dead_global_alias_read_in_a_function_called_before_establishment_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var d = g.TextDecoder;
              return 1;
            }
            console.log(f());
            var g = globalThis || {};
            """
        )
        self.assertIn('g.TextDecoder', self._remove_unused(source))

    def test_a_read_ending_the_directive_prologue_goes_only_after_the_literal_behind_it(self):
        """
        Deleting the read alone would move the `'use strict'` behind it into the Directive Prologue
        and make the script strict.
        """
        source = inspect.cleandoc(
            """
            'abc'[0];
            'use strict';
            if (x) {
              console.log(1);
            }
            """
        )
        without_the_literal = inspect.cleandoc(
            """
            'abc'[0];
            if (x) {
              console.log(1);
            }
            """
        )
        without_either = inspect.cleandoc(
            """
            if (x) {
              console.log(1);
            }
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_literal, without_either))

    @opportunity
    def test_a_read_ending_the_directive_prologue_goes_with_the_literal_behind_it(self):
        source = inspect.cleandoc(
            """
            'abc'[0];
            'use strict';
            if (x) {
              console.log(1);
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                if (x) {
                  console.log(1);
                }
                """
            ),
            self._deobfuscate(source),
        )

    def test_a_read_ending_the_directive_prologue_goes_once_the_literal_has(self):
        source = inspect.cleandoc(
            """
            'abc'[0];
            'hello';
            console.log(1);
            """
        )
        self.assertEqual('console.log(1);', self._remove_unused(source))

    def test_a_dead_in_expression_with_a_primitive_right_operand_is_kept(self):
        source = inspect.cleandoc(
            """
            'a' in 'b';
            console.log(1);
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_a_dead_instanceof_expression_with_a_non_callable_right_operand_is_kept(self):
        source = inspect.cleandoc(
            """
            var x = 3;
            x instanceof 5;
            console.log(x);
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_the_read_a_breaking_block_leaves_as_the_script_value_is_kept_on_request(self):
        """
        The labeled block completes through `break L` with an empty value, so the read `x` before it
        is what the program completes with: an `eval` of the file returns `1`.
        """
        source = inspect.cleandoc(
            """
            var x = 1;
            x;
            L: {
              break L;
              99;
            }
            """
        )
        options = DeobfuscationOptions(preserve_script_return=True)
        self.assertEqual(source, self._run_transformer(source, JsUnusedCodeRemoval, options))

    @opportunity
    def test_a_read_the_script_ends_on_goes_where_the_script_value_is_not_kept(self):
        source = inspect.cleandoc(
            """
            var x = 1;
            SINK(x);
            x;
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var x = 1;
                SINK(x);
                """
            ),
            self._remove_unused(source),
        )

    def test_block_scoped_var_read_outside_block_preserved(self):
        source = inspect.cleandoc(
            """
            function f(cond) {
                if (cond) {
                    var a;
                    a = 1;
                }
                return a;
            }
            console.log(f(true));
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f(cond) {
                  if (cond) {
                    var a;
                    a = 1;
                  }
                  return a;
                }
                console.log(f(true));
                """
            ),
            self._remove_unused(source),
        )

    def test_aliased_object_mutated_through_alias_is_kept(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a = { p0: 1 };
              var b = a;
              b.p0 = 2;
              return a.p0;
            }
            console.log(f());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_object_mutated_by_callee_is_kept(self):
        source = inspect.cleandoc(
            """
            function m(x) {
              x.p0 = 9;
            }
            function f() {
              var a = { p0: 1 };
              m(a);
              return a.p0;
            }
            console.log(f());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_aliased_array_mutated_through_alias_is_kept(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a = [1, 2];
              var b = a;
              b[0] = 9;
              return a[0];
            }
            console.log(f());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_local_dead_declaration_removed(self):
        source = inspect.cleandoc(
            """
            function f() {
                var dead = 1;
                return 2;
            }
            console.log(f());
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  return 2;
                }
                console.log(f());
                """
            ),
            self._remove_unused(source),
        )

    def test_script_scope_vars_localized_into_their_function(self):
        source = inspect.cleandoc(
            """
            var acc, i, push, dead;
            dead = 1;
            function build(n) {
                acc = [];
                for (i = 1; i <= n; i++) {
                    acc.push(i);
                }
                return acc;
            }
            console.log(build(20));
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function build(n) {
                  var acc, i;
                  acc = [];
                  for (i = 1; i <= n; i++) {
                    acc.push(i);
                  }
                  return acc;
                }
                console.log(build(20));
                """
            ),
            self._remove_unused(source),
        )

    def test_without_pins_script_scope_vars_are_localized_after_an_earlier_stage_of_the_sweep_edited_the_tree(self):
        source = inspect.cleandoc(
            """
            var a, b;
            ;
            function f() {
              a = 1;
              b = 2;
              return a + b;
            }
            console.log(f());
            """
        )
        with mock.patch.object(ModelCacheBase, 'holding', False):
            localized = self._remove_unused(source)
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var a, b;
                  a = 1;
                  b = 2;
                  return a + b;
                }
                console.log(f());
                """
            ),
            localized,
        )

    def test_script_scope_var_read_before_write_is_not_localized(self):
        source = inspect.cleandoc(
            """
            var counter;
            function next() {
              counter = counter + 1;
              return counter;
            }
            console.log(next(), next());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_script_scope_var_seen_through_an_in_test_not_localized(self):
        source = inspect.cleandoc(
            """
            var q;
            function f() {
              q = 2;
              return 'q' in globalThis;
            }
            console.log(f());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_dead_initializer_stripped_when_overwritten_before_read(self):
        source = 'function f() { var x = 1; x = 2; return x; }'
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var x;
                  x = 2;
                  return x;
                }
                """
            ),
            self._remove_unused(source),
        )

    def test_a_dead_store_to_a_var_repeating_a_parameter_with_a_default_goes(self):
        source = 'function g(f = 1, x) { var f; f = 5; return x; } var t = [g]; console.log(t[0](1, 2));'
        self.assertEqual(
            inspect.cleandoc(
                """
                function g(f = 1, x) {
                  return x;
                }
                var t = [g];
                console.log(t[0](1, 2));
                """
            ),
            self._remove_unused(source),
        )

    def test_dead_pure_call_initializer_stripped(self):
        source = 'function f() { var x = String.fromCharCode(65); x = pick(); return x; }'
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var x;
                  x = pick();
                  return x;
                }
                """
            ),
            self._remove_unused(source),
        )

    def test_dead_pure_call_assignment_removed(self):
        source = 'function f() { var x; x = String.fromCharCode(65); x = read(); return x; }'
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var x;
                  x = read();
                  return x;
                }
                """
            ),
            self._remove_unused(source),
        )

    def test_dead_store_with_effectful_rhs_kept_as_bare_expression(self):
        source = 'function f() { var x; x = sideEffect(); x = 2; return x; }'
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  var x;
                  sideEffect();
                  x = 2;
                  return x;
                }
                """
            ),
            self._remove_unused(source),
        )

    def test_dead_store_calling_a_dead_zone_reader_keeps_its_call(self):
        source = inspect.cleandoc(
            """
            function f() { return q; }
            var dead = f();
            let q = 1;
            console.log(2);
            """
        )
        without_the_store = inspect.cleandoc(
            """
            function f() { return q; }
            f();
            let q = 1;
            console.log(2);
            """
        )
        self.assertIn(
            self._remove_unused(source),
            (self._run_transformers(source), self._run_transformers(without_the_store)),
        )

    def test_dead_store_calling_an_established_reader_is_removed(self):
        source = a_program("""
            function f() { return q; }
            let q = 1;
            var dead = f();
            console.log(2);
        """)
        self.assertEqual('console.log(2);', self._remove_unused(source))

    def test_dead_store_calling_a_generator_dead_zone_reader_is_removed(self):
        source = a_program("""
            function* gen() { return q; }
            var dead = gen();
            let q = 1;
            console.log(2);
        """)
        self.assertEqual('console.log(2);', self._remove_unused(source))

    def test_dead_store_calling_a_reader_of_its_own_dead_zone_local_is_removed(self):
        source = a_program("""
            function f() { let x = 1; return x; }
            var dead = f();
            console.log(2);
        """)
        self.assertEqual('console.log(2);', self._remove_unused(source))

    def test_dead_store_calling_a_reader_of_its_own_dead_zone_from_within_keeps_its_call(self):
        source = inspect.cleandoc(
            """
            function f() {
              var d = c;
              let c;
              return d;
            }
            var x = f();
            console.log(2);
            """
        )
        without_the_store = inspect.cleandoc(
            """
            function f() {
              var d = c;
              let c;
              return d;
            }
            f();
            console.log(2);
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_store))

    def test_dead_store_calling_a_reader_of_an_owned_class_dead_zone_keeps_its_call(self):
        source = inspect.cleandoc(
            """
            function f() {
              var d = C;
              class C {}
              return d;
            }
            var x = f();
            console.log(2);
            """
        )
        without_the_store = inspect.cleandoc(
            """
            function f() {
              var d = C;
              class C {}
              return d;
            }
            f();
            console.log(2);
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_store))

    def test_dead_store_calling_a_nested_reader_of_its_own_dead_zone_keeps_its_call(self):
        source = inspect.cleandoc(
            """
            function f() {
              function inner() {
                return c;
              }
              var d = inner();
              let c = 1;
              return d;
            }
            var x = f();
            console.log(2);
            """
        )
        without_the_store = inspect.cleandoc(
            """
            function f() {
              function inner() {
                return c;
              }
              var d = inner();
              let c = 1;
              return d;
            }
            f();
            console.log(2);
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_store))

    def test_store_to_captured_binding_is_kept(self):
        source = inspect.cleandoc(
            """
            function f() {
              var x = 1;
              x = 2;
              return function() {
                return x;
              };
            }
            """
        )
        without_the_dead_initializer = inspect.cleandoc(
            """
            function f() {
              var x;
              x = 2;
              return function() {
                return x;
              };
            }
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_dead_initializer))

    @opportunity
    def test_a_dead_initializer_of_a_captured_binding_goes(self):
        source = inspect.cleandoc(
            """
            function f() {
              var x = 1;
              x = 2;
              return function() {
                return x;
              };
            }
            """
        )
        expected = inspect.cleandoc(
            """
            function f() {
              var x;
              x = 2;
              return function() {
                return x;
              };
            }
            """
        )
        self.assertEqual(expected, self._remove_unused(source))

    def test_conditionally_overwritten_store_is_kept(self):
        source = inspect.cleandoc(
            """
            function f(c) {
              var x = 1;
              if (c) {
                x = 2;
              }
              return x;
            }
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_dead_global_removed_without_reflection_surface(self):
        source = inspect.cleandoc(
            """
            var deadGlobal = 1;
            console.log(2);
            """
        )
        self.assertEqual('console.log(2);', self._remove_unused(source))

    def test_global_alias_compound_read_preserves_prior_write(self):
        source = inspect.cleandoc(
            """
            globalThis.X = 1;
            globalThis.X += 2;
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_global_alias_member_read_preserves_declared_global(self):
        source = inspect.cleandoc(
            """
            var g = 7;
            console.log(globalThis.g);
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_reflection_surface_preserves_dead_init_global(self):
        source = inspect.cleandoc(
            """
            var deadGlobal = 1;
            eval('deadGlobal');
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_indirect_comma_eval_preserves_dead_init_global(self):
        source = inspect.cleandoc(
            """
            var deadGlobal = 1;
            (0, eval)('deadGlobal');
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_computed_literal_eval_preserves_dead_init_global(self):
        source = inspect.cleandoc(
            """
            var deadGlobal = 1;
            window['eval']('deadGlobal');
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_escaping_constructor_read_preserves_dead_init_global(self):
        source = inspect.cleandoc(
            """
            var deadGlobal = 1;
            var F = (function() {}).constructor;
            F('deadGlobal')();
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_invoked_constructor_read_still_removes_dead_init_global(self):
        source = inspect.cleandoc(
            """
            var deadGlobal = 1;
            console.log(''.__proto__.constructor.name);
            """
        )
        self.assertEqual(
            "console.log(''.__proto__.constructor.name);",
            self._remove_unused(source),
        )

    def test_eval_alias_preserves_dead_init_global(self):
        source = inspect.cleandoc(
            """
            var deadGlobal = 1;
            var e = eval;
            e('deadGlobal');
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_shadowed_eval_still_removes_dead_global(self):
        source = inspect.cleandoc(
            """
            function eval() {
              return 0;
            }
            var deadGlobal = 1;
            console.log(eval());
            """
        )
        expected = inspect.cleandoc(
            """
            function eval() {
              return 0;
            }
            console.log(eval());
            """
        )
        self.assertEqual(expected, self._remove_unused(source))

    def test_strip_globals_keeps_reflection_reachable_global(self):
        source = inspect.cleandoc(
            """
            var deadGlobal = 1;
            eval('deadGlobal');
            """
        )
        ast = JsParser(source).parse()
        JsUnusedCodeRemoval().visit(ast)
        self.assertEqual(source, JsSynthesizer().convert(ast))

    def test_reflection_surface_preserves_dead_split_global(self):
        source = inspect.cleandoc(
            """
            var x;
            x = 1;
            eval('x');
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_reflection_surface_preserves_dead_function(self):
        source = inspect.cleandoc(
            """
            function dead() {
              return 1;
            }
            eval('dead()');
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_function_local_read_only_by_in_function_eval_is_kept(self):
        source = inspect.cleandoc(
            """
            function f() {
              var x;
              x = 7;
              eval('x');
            }
            f();
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_function_local_const_read_only_by_in_function_eval_is_kept(self):
        source = inspect.cleandoc(
            """
            function f() {
              const x = 5;
              eval('x');
            }
            f();
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_nested_function_read_only_by_in_function_eval_is_kept(self):
        source = inspect.cleandoc(
            """
            function f() {
              function g() {
                return 1;
              }
              eval('g()');
            }
            f();
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_destructured_local_read_only_by_in_function_eval_is_kept(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a;
              [a] = [1];
              eval('a');
            }
            f();
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    @staticmethod
    def _destructuring_parts(source: str):
        ast = JsParser(source).parse()
        assign = next(n for n in ast.walk_in_order() if isinstance(n, JsAssignmentExpression))
        return assign.left, assign.right

    def test_destructuring_array_literal_source_is_safe(self):
        left, right = self._destructuring_parts('[a] = [1];')
        self.assertTrue(_destructuring_target_safe(left, right))

    def test_destructuring_non_array_source_is_unsafe(self):
        left, right = self._destructuring_parts('[a] = xs;')
        self.assertFalse(_destructuring_target_safe(left, right))

    def test_destructuring_object_proto_method_source_is_safe(self):
        left, right = self._destructuring_parts('({k: a} = {__proto__(){}});')
        self.assertTrue(_destructuring_target_safe(left, right))

    def test_destructuring_object_proto_shorthand_source_is_safe(self):
        left, right = self._destructuring_parts('({k: a} = {__proto__});')
        self.assertTrue(_destructuring_target_safe(left, right))

    def test_destructuring_object_proto_colon_source_is_unsafe(self):
        left, right = self._destructuring_parts('({k: a} = {__proto__: p});')
        self.assertFalse(_destructuring_target_safe(left, right))

    def test_destructuring_object_getter_source_is_unsafe(self):
        left, right = self._destructuring_parts('({k: a} = {get k(){}});')
        self.assertFalse(_destructuring_target_safe(left, right))

    @opportunity
    def test_destructuring_object_getter_at_a_key_the_pattern_does_not_read_is_safe(self):
        left, right = self._destructuring_parts('({k: a} = {get x(){}});')
        self.assertTrue(_destructuring_target_safe(left, right))

    def test_destructuring_object_spread_source_is_unsafe(self):
        left, right = self._destructuring_parts('({k: a} = {...o});')
        self.assertFalse(_destructuring_target_safe(left, right))

    def test_function_local_read_in_a_with_block_is_kept(self):
        source = inspect.cleandoc(
            """
            function f(o) {
              var x;
              x = 7;
              with (o) {
                x;
              }
            }
            f({});
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_no_reflection_still_removes_dead_split_global(self):
        source = inspect.cleandoc(
            """
            var x;
            x = 1;
            console.log(2);
            """
        )
        self.assertEqual('console.log(2);', self._remove_unused(source))

    def test_no_init_var_captured_by_closure_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var x;
              return function() {
                return x;
              };
            }
            console.log(f()());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_dead_function_local_var_not_kept_by_shadowing_closure(self):
        source = inspect.cleandoc(
            """
            function f() {
              var x;
              return function(x) {
                return x;
              };
            }
            console.log(f()(9));
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  return function(x) {
                    return x;
                  };
                }
                console.log(f()(9));
                """
            ),
            self._remove_unused(source),
        )

    def test_assigned_var_captured_by_closure_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var x;
              x = 5;
              return function() {
                return x;
              };
            }
            console.log(f()());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_block_assigned_var_captured_by_closure_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var x;
              if (cond) {
                x = 5;
              }
              return function() {
                return x;
              };
            }
            console.log(f()(), cond);
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_strip_globals_keeps_global_read_by_closure(self):
        source = inspect.cleandoc(
            """
            var h;
            function uses() {
              return h;
            }
            console.log(uses());
            """
        )
        ast = JsParser(source).parse()
        JsUnusedCodeRemoval().visit(ast)
        self.assertEqual(source, JsSynthesizer().convert(ast))

    def test_bare_dead_declaration_reports_change(self):
        source = inspect.cleandoc(
            """
            function f() {
              var unused;
              return 1;
            }
            console.log(f());
            """
        )
        ast = JsParser(source).parse()
        transformer = JsUnusedCodeRemoval()
        transformer.visit(ast)
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  return 1;
                }
                console.log(f());
                """
            ),
            JsSynthesizer().convert(ast),
        )
        self.assertTrue(transformer.changed)

    def test_closure_assignment_to_captured_var_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var x = 0;
              var setter = function() {
                x = 2;
              };
              setter();
              return x;
            }
            console.log(f());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_computed_key_initializer_side_effect_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var x = { [g()]: 1 };
              return 7;
            }
            console.log(f());
            """
        )
        without_the_binding = inspect.cleandoc(
            """
            function f() {
              ({ [g()]: 1 });
              return 7;
            }
            console.log(f());
            """
        )
        self.assertIn(self._remove_unused(source), (source, without_the_binding))

    def _remove_unused_unwrapped(self, source: str) -> str:
        """
        Runs the simplifications first, as the deobfuscation does, so that a statement-level
        object-pattern assignment reaches unused-code removal without the parentheses it must be
        written in.
        """
        return self._run_transformers(source, JsSimplifications, JsUnusedCodeRemoval)

    def test_uncalled_function_removed(self):
        source = inspect.cleandoc(
            """
            function alive() { return 1; }
            function dead() { return 2; }
            console.log(alive());
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                function alive() {
                  return 1;
                }
                console.log(alive());
                """
            ),
        )

    def test_dead_destructuring_removed(self):
        source = inspect.cleandoc(
            """
            function f() {
                var a, b;
                [a, b] = [1, 2];
                return 3;
            }
            console.log(f());
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                function f() {
                  return 3;
                }
                console.log(f());
                """
            ),
        )

    def test_dead_destructuring_with_side_effect_rhs_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
                var a, b;
                [a, b] = effect();
                return 3;
            }
            console.log(f());
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                function f() {
                  var a, b;
                  [a, b] = effect();
                  return 3;
                }
                console.log(f());
                """
            ),
        )

    def test_dead_destructuring_non_iterable_rhs_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a, b;
              [a, b] = 5;
              return 3;
            }
            console.log(f());
            """
        )
        self.assertEqual(self._remove_unused(source), source)

    def test_destructuring_a_compound_assignment_reads_is_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a;
              [a] = [1];
              a += 1;
              return a;
            }
            console.log(f());
            """
        )
        self.assertEqual(self._remove_unused(source), source)

    def test_dead_destructuring_beside_a_compound_assignment_never_strands_its_target(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a, b;
              [a, b] = [1, 2];
              a += 1;
              return 3;
            }
            console.log(f());
            """
        )
        without_the_destructuring = inspect.cleandoc(
            """
            function f() {
              var a;
              a += 1;
              return 3;
            }
            console.log(f());
            """
        )
        without_either = inspect.cleandoc(
            """
            function f() {
              return 3;
            }
            console.log(f());
            """
        )
        self.assertIn(
            self._remove_unused(source),
            (source, without_the_destructuring, without_either),
        )

    @opportunity
    def test_destructuring_read_only_by_a_dead_compound_assignment_goes_with_it(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a, b;
              [a, b] = [1, 2];
              a += 1;
              return 3;
            }
            console.log(f());
            """
        )
        self.assertEqual('console.log(3);', self._deobfuscate(source))

    def test_dead_destructuring_beside_a_for_of_never_strands_the_loop_target(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a, b;
              [a, b] = [1, 2];
              for (a of [7, 8]) {}
              return 3;
            }
            console.log(f());
            """
        )
        without_the_destructuring = inspect.cleandoc(
            """
            function f() {
              var a;
              for (a of [7, 8]) {}
              return 3;
            }
            console.log(f());
            """
        )
        without_either = inspect.cleandoc(
            """
            function f() {
              return 3;
            }
            console.log(f());
            """
        )
        self.assertIn(
            self._remove_unused(source),
            (source, without_the_destructuring, without_either),
        )

    @opportunity
    def test_dead_destructuring_beside_a_for_of_goes_with_the_loop(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a, b;
              [a, b] = [1, 2];
              for (a of [7, 8]) {}
              return 3;
            }
            console.log(f());
            """
        )
        self.assertEqual('console.log(3);', self._deobfuscate(source))

    def test_dead_destructuring_in_block_read_outside_preserved(self):
        source = inspect.cleandoc(
            """
            function f(cond) {
              if (cond) {
                var a;
                [a] = [1];
              }
              return a;
            }
            console.log(f(true));
            """
        )
        self.assertEqual(self._remove_unused(source), source)

    def test_dead_destructuring_in_block_with_surviving_outer_write_keeps_declarator(self):
        source = inspect.cleandoc(
            """
            function f(g, cond) {
              if (cond) {
                var a;
                [a] = [1];
              }
              [a] = [g()];
            }
            console.log(f());
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                function f(g, cond) {
                  if (cond) {
                    var a;
                  }
                  [a] = [g()];
                }
                console.log(f());
                """
            ),
        )

    def test_dead_destructuring_target_written_by_surviving_sibling_keeps_declarator(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a, b;
              [a] = [1];
              [a, b] = [2, 3];
              return b;
            }
            console.log(f());
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                function f() {
                  var a, b;
                  [a, b] = [2, 3];
                  return b;
                }
                console.log(f());
                """
            ),
        )

    def test_dead_destructuring_object_getter_rhs_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a;
              ({x: a} = {get x() { return g(); }});
              return 3;
            }
            console.log(f());
            """
        )
        self.assertEqual(self._remove_unused_unwrapped(source), self._simplify(source))

    def test_dead_destructuring_object_computed_key_rhs_preserved(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a;
              ({x: a} = {[g()]: 1});
              return 3;
            }
            console.log(f());
            """
        )
        self.assertEqual(self._remove_unused_unwrapped(source), self._simplify(source))

    def test_dead_destructuring_plain_object_removed(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a;
              ({x: a} = {x: 1});
              return 3;
            }
            console.log(f());
            """
        )
        self.assertEqual(
            self._remove_unused_unwrapped(source),
            inspect.cleandoc(
                """
                function f() {
                  return 3;
                }
                console.log(f());
                """
            ),
        )

    def test_dead_destructuring_target_read_by_computed_key_preserved(self):
        source = inspect.cleandoc(
            """
            function f(obj) {
              var a, b;
              [a] = ['k'];
              ({[a]: b} = obj);
              return b;
            }
            console.log(f({k: 42}));
            """
        )
        self.assertEqual(self._remove_unused_unwrapped(source), self._simplify(source))

    def test_dead_destructuring_object_proto_rhs_preserved(self):
        source = inspect.cleandoc(
            """
            function f(p) {
              var a;
              ({y: a} = {__proto__: p});
              return 3;
            }
            console.log(f({}));
            """
        )
        self.assertEqual(self._remove_unused_unwrapped(source), self._simplify(source))

    def test_dead_destructuring_object_proto_method_rhs_removed(self):
        source = inspect.cleandoc(
            """
            function f() {
              var a;
              ({y: a} = {__proto__() {}});
              return 3;
            }
            console.log(f());
            """
        )
        self.assertEqual(
            self._remove_unused_unwrapped(source),
            inspect.cleandoc(
                """
                function f() {
                  return 3;
                }
                console.log(f());
                """
            ),
        )

    def test_transitive_reachability(self):
        source = inspect.cleandoc(
            """
            function helper() { return 42; }
            function main() { return helper(); }
            function orphan() { return 99; }
            console.log(main());
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function helper() {
                  return 42;
                }
                function main() {
                  return helper();
                }
                console.log(main());
                """
            ),
            self._remove_unused(source),
        )

    def test_identifier_as_value_makes_reachable(self):
        source = inspect.cleandoc(
            """
            function callback() { return 1; }
            function unused() { return 2; }
            var x = callback;
            console.log(x());
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function callback() {
                  return 1;
                }
                var x = callback;
                console.log(x());
                """
            ),
            self._remove_unused(source),
        )

    def test_all_functions_unreachable_keeps_them(self):
        source = inspect.cleandoc(
            """
            function a() { return 1; }
            function b() { return 2; }
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                function a() {
                  return 1;
                }
                function b() {
                  return 2;
                }
                """
            ),
        )

    def test_nested_dead_code_in_block(self):
        source = inspect.cleandoc(
            """
            function main(n) {
              if (n > 0) {
                function dead_inside() { return "sha256"; }
                return n * 2;
              }
              return 0;
            }
            console.log(main(5));
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function main(n) {
                  if (n > 0) {
                    return n * 2;
                  }
                  return 0;
                }
                console.log(main(5));
                """
            ),
            self._remove_unused(source),
        )

    def test_dead_assignment_removed(self):
        source = inspect.cleandoc(
            """
            var x;
            x = {};
            console.log("hello");
            """
        )
        self.assertEqual(self._remove_unused(source), 'console.log("hello");')

    def test_cascading_dead_variables(self):
        source = inspect.cleandoc(
            """
            var alpha, beta, gamma;
            alpha = {};
            beta = alpha.foo;
            gamma = alpha.bar || beta;
            console.log("live");
            """
        )
        self.assertEqual(self._remove_unused(source), 'console.log("live");')

    def test_shadowed_param_does_not_prevent_removal(self):
        source = inspect.cleandoc(
            """
            var x;
            x = 42;
            function foo(x) { return x + 1; }
            console.log(foo(10));
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function foo(x) {
                  return x + 1;
                }
                console.log(foo(10));
                """
            ),
            self._remove_unused(source),
        )

    def test_live_variable_preserved(self):
        source = inspect.cleandoc(
            """
            var x;
            x = 42;
            console.log(x);
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                var x;
                x = 42;
                console.log(x);
                """
            ),
        )

    def test_side_effect_rhs_preserved(self):
        source = inspect.cleandoc(
            """
            var x;
            x = sideEffect();
            console.log("done");
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                sideEffect();
                console.log("done");
                """
            ),
            self._remove_unused(source),
        )

    def test_forin_target_var_not_removed(self):
        source = inspect.cleandoc(
            """
            var x;
            for (x in obj) { console.log(x); }
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                var x;
                for (x in obj) {
                  console.log(x);
                }
                """
            ),
        )

    def test_forof_target_var_not_removed(self):
        source = inspect.cleandoc(
            """
            var x;
            for (x of arr) { console.log(x); }
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                var x;
                for (x of arr) {
                  console.log(x);
                }
                """
            ),
        )


class TestRegressionBugs(TestJsDeobfuscator):

    def test_dead_variable_preserves_external_property_access(self):
        source = inspect.cleandoc(
            """
            var x;
            x = externalObj.prop;
            """
        )
        result = self._run_transformer(source, JsUnusedCodeRemoval)
        self.assertEqual(result, 'externalObj.prop;')

    def test_delete_expression_not_removed(self):
        source = inspect.cleandoc(
            """
            var o = [1];
            delete o[0];
            console.log(o[0]);
            """
        )
        result = self._run_transformer(source, JsUnusedCodeRemoval)
        self.assertEqual(source, result)

    @opportunity
    def test_a_delete_of_a_declared_variable_goes(self):
        source = inspect.cleandoc(
            """
            var x = 1;
            delete x;
            console.log('done');
            """
        )
        self.assertEqual("console.log('done');", self._run_transformer(source, JsUnusedCodeRemoval))

    def test_dead_binding_from_pure_call_removed(self):
        source = inspect.cleandoc(
            """
            function makeTag() {
              return "[x]";
            }
            var unused = makeTag();
            keep("y");
            """
        )
        self.assertEqual('keep("y");', self._run_transformer(source, JsUnusedCodeRemoval))

    def test_dead_binding_from_established_const_call_removed(self):
        source = inspect.cleandoc(
            """
            const makeTag = () => "[x]";
            var unused = makeTag();
            keep("y");
            """
        )
        self.assertEqual('keep("y");', self._run_transformer(source, JsUnusedCodeRemoval))

    def test_dead_binding_from_impure_call_keeps_the_call(self):
        source = inspect.cleandoc(
            """
            function sink() {
              notify();
              return 2;
            }
            var unused = sink();
            keep("y");
            """
        )
        without_the_binding = inspect.cleandoc(
            """
            function sink() {
              notify();
              return 2;
            }
            sink();
            keep("y");
            """
        )
        without_the_binding_or_the_return = inspect.cleandoc(
            """
            function sink() {
              notify();
            }
            sink();
            keep("y");
            """
        )
        self.assertIn(
            self._run_transformer(source, JsUnusedCodeRemoval),
            (source, without_the_binding, without_the_binding_or_the_return),
        )

    @opportunity
    def test_dead_binding_from_an_effectful_initializer_leaves_the_initializer(self):
        source = inspect.cleandoc(
            """
            var unused = notify();
            keep("y");
            """
        )
        result = self._run_transformer(source, JsUnusedCodeRemoval)
        self.assertEqual(
            inspect.cleandoc(
                """
                notify();
                keep("y");
                """
            ),
            result,
        )

    def test_dead_binding_from_pure_inline_iife_removed(self):
        source = inspect.cleandoc(
            """
            var unused = function () {
              return [].slice;
            }();
            keep("y");
            """
        )
        self.assertEqual('keep("y");', self._run_transformer(source, JsUnusedCodeRemoval))

    def test_dead_binding_from_intrinsic_static_read_removed(self):
        source = inspect.cleandoc(
            """
            var unused = String.fromCodePoint;
            keep("y");
            """
        )
        self.assertEqual('keep("y");', self._run_transformer(source, JsUnusedCodeRemoval))

    def test_dead_binding_from_decoder_factory_iife_removed(self):
        source = inspect.cleandoc(
            """
            var unused = function (...A3LWTls) {
              A3LWTls.length = 0;
              A3LWTls.b = new Array(128);
              A3LWTls.d = [];
              return function (w) { return A3LWTls.d; };
            }();
            keep("y");
            """
        )
        self.assertEqual('keep("y");', self._run_transformer(source, JsUnusedCodeRemoval))

    def test_bare_decoder_factory_iife_removed_with_dead_sibling(self):
        source = inspect.cleandoc(
            """
            var dead;
            dead = 1;
            (function (...A3LWTls) {
              A3LWTls.length = 0;
              A3LWTls.d = [];
              return function (w) { return A3LWTls.d; };
            }());
            keep("y");
            """
        )
        self.assertEqual('keep("y");', self._run_transformer(source, JsUnusedCodeRemoval))

    def test_impure_orphan_function_kept_when_dead_store_preserves_call(self):
        source = inspect.cleandoc(
            """
            var SINK = [];
            function leak() { SINK.push("x"); }
            var dead;
            dead = leak();
            console.log(SINK.join(","));
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var SINK = [];
                function leak() {
                  SINK.push("x");
                }
                leak();
                console.log(SINK.join(","));
                """
            ),
            self._run_transformer(source, JsUnusedCodeRemoval),
        )


class TestHostEntrypoints(TestJsDeobfuscator):

    def _remove_unused(self, source: str, *entrypoints: str) -> str:
        return self._run_transformer(
            source,
            JsUnusedCodeRemoval,
            DeobfuscationOptions(entrypoints=entrypoints),
        )

    def test_unreferenced_function_removed_when_no_entrypoint_is_named(self):
        source = inspect.cleandoc(
            """
            var config = 'x';
            function run() {
              return config;
            }
            console.log(1);
            """
        )
        self.assertEqual('console.log(1);', self._remove_unused(source))

    def test_named_entrypoint_survives(self):
        source = inspect.cleandoc(
            """
            var config = 'x';
            function run() {
              return config;
            }
            console.log(1);
            """
        )
        self.assertEqual(source, self._remove_unused(source, 'run'))

    def test_named_entrypoint_keeps_the_functions_it_calls(self):
        source = inspect.cleandoc(
            """
            function helper() {
              return 7;
            }
            function run() {
              return helper();
            }
            console.log(1);
            """
        )
        self.assertEqual(source, self._remove_unused(source, 'run'))

    def test_unnamed_function_still_removed_beside_an_entrypoint(self):
        source = inspect.cleandoc(
            """
            function junk() {
              return 2;
            }
            function run() {
              return 1;
            }
            console.log(1);
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function run() {
                  return 1;
                }
                console.log(1);
                """
            ),
            self._remove_unused(source, 'run'),
        )

    def test_non_matching_pattern_changes_nothing(self):
        source = inspect.cleandoc(
            """
            function run() {
              return 1;
            }
            console.log(1);
            """
        )
        self.assertEqual('console.log(1);', self._remove_unused(source, 'doGet'))

    def test_wildcard_selects_a_family_of_handlers(self):
        source = inspect.cleandoc(
            """
            function OnStart() {
              return 1;
            }
            function OnStop() {
              return 2;
            }
            function junk() {
              return 3;
            }
            console.log(1);
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function OnStart() {
                  return 1;
                }
                function OnStop() {
                  return 2;
                }
                console.log(1);
                """
            ),
            self._remove_unused(source, 'On*'),
        )

    def test_single_asterisk_keeps_every_top_level_function(self):
        source = inspect.cleandoc(
            """
            function a() {
              return 1;
            }
            function b() {
              return 2;
            }
            console.log(1);
            """
        )
        self.assertEqual(source, self._remove_unused(source, '*'))

    def test_pattern_matching_is_case_sensitive(self):
        source = inspect.cleandoc(
            """
            function Run() {
              return 1;
            }
            console.log(1);
            """
        )
        self.assertEqual('console.log(1);', self._remove_unused(source, 'run'))

    def test_nested_function_sharing_the_name_is_not_protected(self):
        source = inspect.cleandoc(
            """
            function outer() {
              function run() {
                return 1;
              }
              return 2;
            }
            console.log(outer());
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function outer() {
                  return 2;
                }
                console.log(outer());
                """
            ),
            self._remove_unused(source, 'run'),
        )

    def test_entrypoints_protect_nothing_under_the_module_model(self):
        source = inspect.cleandoc(
            """
            var config = 'x';
            function run() {
              return config;
            }
            console.log(1);
            """
        )
        self.assertEqual(
            'console.log(1);',
            self._run_transformer(
                source,
                JsUnusedCodeRemoval,
                DeobfuscationOptions(execution=ExecutionModel.module, entrypoints=('run',)),
            ),
        )

    def test_entrypoint_referenced_only_by_a_property_write_survives(self):
        source = inspect.cleandoc(
            """
            function run() {
              return 1;
            }
            run.version = 2;
            console.log(1);
            """
        )
        self.assertEqual(source, self._remove_unused(source, 'run'))

    def test_entrypoint_held_by_a_let_declarator_survives(self):
        """
        A top-level `let` of a script is not a property of the global object, but later scripts and
        the event handler attributes of the page look names up in the scope it binds, so a host can
        call the function it holds by name.
        """
        source = inspect.cleandoc(
            """
            let run = function() {
              return 1;
            };
            console.log(1);
            """
        )
        self.assertEqual(source, self._remove_unused(source, 'run'))

    def test_entrypoint_held_by_a_var_declarator_survives(self):
        source = inspect.cleandoc(
            """
            var run = function() {
              return 1;
            };
            console.log(1);
            """
        )
        self.assertEqual(source, self._remove_unused(source, 'run'))

    def test_entrypoint_var_store_survives(self):
        source = inspect.cleandoc(
            """
            var run;
            run = function() {
              return 1;
            };
            console.log(1);
            """
        )
        self.assertEqual(source, self._remove_unused(source, 'run'))

    def test_a_relocated_declaration_is_written_behind_the_directive(self):
        source = inspect.cleandoc(
            """
            var t;
            function f(n) {
              'use strict';
              t = n * 2;
              console.log(t);
            }
            f(3);
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f(n) {
                  'use strict';
                  var t;
                  t = n * 2;
                  console.log(t);
                }
                f(3);
                """
            ),
            self._remove_unused(source),
        )

    def test_a_directive_is_not_swept_with_the_binding_beside_it(self):
        source = inspect.cleandoc(
            """
            function f(a) {
              'use strict';
              var q;
              q = a;
              return 1;
            }
            console.log(f(1));
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f(a) {
                  'use strict';
                  return 1;
                }
                console.log(f(1));
                """
            ),
            self._remove_unused(source),
        )

    def test_a_string_that_declares_no_mode_is_swept_with_it(self):
        source = inspect.cleandoc(
            """
            function f(a) {
              'use loose';
              var q;
              q = a;
              return 1;
            }
            console.log(f(1));
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f(a) {
                  return 1;
                }
                console.log(f(1));
                """
            ),
            self._remove_unused(source),
        )

    def test_a_dead_write_in_an_unbraced_branch_body_reports_a_change_only_when_it_goes(self):
        programs = [
            inspect.cleandoc(
                """
                if (Math.random() > 2) globalThis.x = 1;
                console.log(3);
                """
            ),
            inspect.cleandoc(
                """
                var y;
                if (Math.random() > 2) y = 1;
                console.log(3);
                """
            ),
            inspect.cleandoc(
                """
                var a, b;
                if (Math.random() > 2) [a, b] = [1, 2];
                console.log(3);
                """
            ),
        ]
        for source in programs:
            with self.subTest(source=source):
                ast = JsParser(source).parse()
                transformer = JsUnusedCodeRemoval()
                sweep = threading.Thread(target=transformer.visit, args=(ast,), daemon=True)
                sweep.start()
                sweep.join(60)
                # A change reported for a write the tree kept starts the sweep over without end.
                self.assertFalse(sweep.is_alive())
                rewritten = JsSynthesizer().convert(ast) != printed(source)
                self.assertEqual(transformer.changed, rewritten)

    def test_a_declaration_stays_while_its_write_stays_in_an_unbraced_branch_body(self):
        programs_and_their_text_without_the_write = [
            (
                inspect.cleandoc(
                    """
                    var y;
                    if (Math.random() > 2) y = 1;
                    console.log(3);
                    """
                ),
                inspect.cleandoc(
                    """
                    if (Math.random() > 2) {}
                    console.log(3);
                    """
                ),
            ),
            (
                inspect.cleandoc(
                    """
                    var a, b;
                    if (Math.random() > 2) [a, b] = [1, 2];
                    console.log(3);
                    """
                ),
                inspect.cleandoc(
                    """
                    if (Math.random() > 2) {}
                    console.log(3);
                    """
                ),
            ),
            (
                inspect.cleandoc(
                    """
                    'use strict';
                    var y;
                    if (Math.random() < 2) y = 1;
                    console.log(3);
                    """
                ),
                inspect.cleandoc(
                    """
                    'use strict';
                    if (Math.random() < 2) {}
                    console.log(3);
                    """
                ),
            ),
            (
                inspect.cleandoc(
                    """
                    function f() {
                      var location;
                      if (Math.random() < 2) location = 'http://x.test/';
                      return 3;
                    }
                    console.log(f());
                    """
                ),
                inspect.cleandoc(
                    """
                    function f() {
                      if (Math.random() < 2) {}
                      return 3;
                    }
                    console.log(f());
                    """
                ),
            ),
        ]
        for source, without_the_write in programs_and_their_text_without_the_write:
            with self.subTest(source=source):
                self.assertIn(self._remove_unused(source), (printed(source), without_the_write))

    @opportunity
    def test_a_dead_write_in_an_unbraced_branch_body_goes(self):
        programs = [
            inspect.cleandoc("""
                var y;
                if (Math.random() > 2) y = 1;
                console.log(3);
            """),
            inspect.cleandoc("""
                var a, b;
                if (Math.random() > 2) [a, b] = [1, 2];
                console.log(3);
            """),
        ]
        self.assertEqual(
            {source: self._deobfuscate(source) for source in programs},
            {source: 'console.log(3);' for source in programs},
        )

    def test_a_write_read_back_through_a_bracket_spelling_is_kept(self):
        source = inspect.cleandoc("""
            globalThis.x = 1;
            console.log(globalThis['x']);
        """)
        self.assertEqual(source, self._remove_unused(source))


A_SLOPPY_REGION_ASSIGNING_TO_NO_BINDING: dict[str, str] = {
    'function f(b) { var q = b + 1; undeclared_e = 1; return q; } console.log(f(2));':
        'console.log(3);',
    'undeclared_f = 1; console.log(3);': 'console.log(3);',
}

A_STRICT_REGION_ASSIGNING_TO_A_NAME_IT_DECLARES: dict[str, str] = {
    "'use strict'; var declared_g; declared_g = 1; console.log(3);":
        inspect.cleandoc("""
            'use strict';
            console.log(3);
        """),
}


class TestAWriteSloppyCodeAnswersIsADeadStore(TestJsDeobfuscator):

    def test_the_write_is_removed_where_nothing_makes_the_region_strict(self):
        rows = A_SLOPPY_REGION_ASSIGNING_TO_NO_BINDING
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)

    def test_the_write_is_removed_where_the_strict_region_declares_the_name(self):
        rows = A_STRICT_REGION_ASSIGNING_TO_A_NAME_IT_DECLARES
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)


@requires_node
class TestNodePrintsTheSameOnceTheDeadStoreIsGone(TestJsDeobfuscator):

    def test_each_program_prints_what_it_printed_before_the_removal(self):
        rows = {
            **A_SLOPPY_REGION_ASSIGNING_TO_NO_BINDING,
            **A_STRICT_REGION_ASSIGNING_TO_A_NAME_IT_DECLARES,
        }
        self.assertEqual(
            {source: behavior(self._deobfuscate(source)) for source in rows},
            {source: behavior(source) for source in rows},
        )


def _a_property_written_on_a_local_object(name: str) -> str:
    return inspect.cleandoc(
        F"""
        var {name} = {{}};
        {name}.x = 1;
        console.log(JSON.stringify({name}));
        """
    )


A_PROPERTY_WRITTEN_ON_AN_OBJECT_A_LOCAL_NAME_HOLDS: dict[str, str] = {
    source: source
    for source in map(_a_property_written_on_a_local_object, [
        'globalThis',
        'global',
        'window',
        'self',
        'top',
        'frames',
        'obj',
    ])
}

A_GLOBAL_PROPERTY_WRITE_NOTHING_READS: dict[str, str] = {
    inspect.cleandoc("""
        globalThis.q = 1;
        console.log(3);
    """): 'console.log(3);',
    inspect.cleandoc("""
        globalThis.x = 1;
        if (typeof window !== 'undefined') {
          console.log(3);
        }
    """):
        inspect.cleandoc("""
            if (typeof window !== 'undefined') {
              console.log(3);
            }
        """),
}


@requires_node
class TestNodePrintsTheSameAboutAFunctionATaggedTemplateCalls(TestJsDeobfuscator):

    def test_the_write_of_a_tag_a_call_runs_still_prints(self):
        source = 'var x = 0; function t(s) { x = 1; } function g() { t`a`; } g(); console.log(x);'
        self.assertEqual(behavior(source), ('1\n', None))
        self.assertEqual(behavior(self._deobfuscate(source)), behavior(source))


class TestAPropertyWriteThroughAShadowedGlobalAliasSurvives(TestJsDeobfuscator):

    def test_the_write_is_kept_where_a_declaration_binds_the_alias_name(self):
        rows = A_PROPERTY_WRITTEN_ON_AN_OBJECT_A_LOCAL_NAME_HOLDS
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)

    def test_the_write_is_removed_where_no_declaration_binds_the_alias(self):
        rows = A_GLOBAL_PROPERTY_WRITE_NOTHING_READS
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)


@requires_node
class TestNodePrintsTheSameAboutTheObjectALocalAliasNameHolds(TestJsDeobfuscator):

    def test_each_object_program_prints_the_property_to_begin_with(self):
        rows = A_PROPERTY_WRITTEN_ON_AN_OBJECT_A_LOCAL_NAME_HOLDS
        self.assertEqual(
            {source: behavior(source) for source in rows},
            {source: ('{"x":1}\n', None) for source in rows},
        )

    def test_each_program_prints_what_it_printed_before(self):
        rows = {
            **A_PROPERTY_WRITTEN_ON_AN_OBJECT_A_LOCAL_NAME_HOLDS,
            **A_GLOBAL_PROPERTY_WRITE_NOTHING_READS,
        }
        self.assertEqual(
            {source: behavior(self._deobfuscate(source)) for source in rows},
            {source: behavior(source) for source in rows},
        )


A_GLOBAL_PROPERTY_WRITE_AN_UNSPELLED_READ_OBSERVES: dict[str, str] = {
    source: source
    for source in [
        inspect.cleandoc(
            """
            globalThis.x = 1;
            console.log(Object.keys(globalThis).includes('x'));
            """
        ),
        inspect.cleandoc(
            """
            globalThis.x = 1;
            for (var k in globalThis) {
              console.log(k);
            }
            """
        ),
        inspect.cleandoc(
            """
            window.cfg = 1;
            (function(w) {
              console.log(w.cfg);
            })(window);
            """
        ),
        inspect.cleandoc("""
            globalThis.x = 1;
            dump(this);
        """),
    ]
}

A_DEAD_GLOBAL_PROPERTY_WRITE_THROUGH_A_CERTAIN_BASE: dict[str, str] = {
    inspect.cleandoc("""
        globalThis.q = 1;
        console.log(3);
    """): 'console.log(3);',
}

A_DEAD_GLOBAL_PROPERTY_WRITE_THROUGH_A_HOST_CONDITIONAL_BASE: dict[str, str] = {
    source: source
    for source in [
        inspect.cleandoc("""
            window.q = 1;
            console.log(3);
        """),
        inspect.cleandoc("""
            self.q = 1;
            console.log(3);
        """),
        inspect.cleandoc("""
            global.q = 1;
            console.log(3);
        """),
    ]
}

A_DEAD_PROPERTY_WRITE_ON_ANOTHER_REALMS_GLOBAL: dict[str, str] = {
    source: source
    for source in [
        inspect.cleandoc("""
            top.q = 1;
            console.log(3);
        """),
        inspect.cleandoc("""
            frames.q = 1;
            console.log(3);
        """),
    ]
}


class TestAGlobalPropertyWriteSurvivesWhereTheGlobalObjectEscapes(TestJsDeobfuscator):

    def test_the_write_is_kept_where_a_position_reads_the_object_whole(self):
        rows = A_GLOBAL_PROPERTY_WRITE_AN_UNSPELLED_READ_OBSERVES
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)

    def test_the_write_is_removed_through_a_base_that_resolves(self):
        rows = A_DEAD_GLOBAL_PROPERTY_WRITE_THROUGH_A_CERTAIN_BASE
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)

    def test_the_write_is_kept_through_a_host_conditional_base(self):
        rows = A_DEAD_GLOBAL_PROPERTY_WRITE_THROUGH_A_HOST_CONDITIONAL_BASE
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)

    def test_the_write_is_kept_under_a_spelling_of_another_realms_global(self):
        rows = A_DEAD_PROPERTY_WRITE_ON_ANOTHER_REALMS_GLOBAL
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)


class TestALexicalBindingThatStopsABlockFunctionEscapingIsKept(TestJsDeobfuscator):

    def _remove_unused(self, source: str) -> str:
        return self._run_transformer(source, JsUnusedCodeRemoval)

    @requires_node
    def test_the_name_the_suppressing_binding_keeps_from_escaping_stays_unbound(self):
        """
        The `let f` keeps Annex B from copying the inner `function f` into a `var` of `outer`, so
        `typeof f` finds no binding and the program prints `undefined`; without the `let` it prints
        `function`.
        """
        source = inspect.cleandoc(
            """
            function outer() {
              { let f = 1; { function f() { return 2; } } }
              console.log(typeof f);
            }
            outer();
            """
        )
        self.assertEqual(behavior(self._remove_unused(source)), ('undefined\n', None))

    def test_a_binding_no_block_function_shares_a_name_with_is_still_removed(self):
        source = inspect.cleandoc(
            """
            function outer() {
              { let d = 1; { function g() { return 2; } } }
              console.log(typeof g);
            }
            outer();
            """
        )
        expected = inspect.cleandoc(
            """
            function outer() {
              {
                {
                  function g() {
                    return 2;
                  }
                }
              }
              console.log(typeof g);
            }
            outer();
            """
        )
        self.assertEqual(self._remove_unused(source), expected)


A_BLOCK_FUNCTION_CALLED_FROM_OUTSIDE_ITS_BLOCK = {
    '{ let q = 1; function h() { return q; } } console.log(h());': '1\n',
    inspect.cleandoc("""
        function f() { { let q = 2; function h() { return q; } } return h(); }
        console.log(f());
    """): '2\n',
    'if (true) { let q = 3; function h() { return q; } } console.log(h());': '3\n',
    '{ let q = 4; function h() { return q; } } { console.log(h()); }': '4\n',
    inspect.cleandoc("""
        function f() { { function g() {} g.x = 1; } return g.x; }
        console.log(f());
    """): '1\n',
    inspect.cleandoc("""
        function f() { { function h() { return 7; } h.x = 1; } return h() + h.x; }
        console.log(f());
    """): '8\n',
}


@requires_node
class TestNodePrintsTheSameAboutABlockFunctionCalledFromOutsideItsBlock(TestJsDeobfuscator):

    def test_the_call_outside_the_block_still_prints_what_it_printed(self):
        each_program_still_prints(self, A_BLOCK_FUNCTION_CALLED_FROM_OUTSIDE_ITS_BLOCK)


@requires_node
class TestNodePrintsTheSameWhereAMemberOfTheGlobalObjectReadsAGlobalProperty(TestBase):

    def test_a_key_the_text_spells_keeps_the_write_of_its_property_under_either_model(self):
        rows = [
            'globalThis.ab = 1; console.log(globalThis[`ab`]);',
            'globalThis.ab = 1; function f() { return globalThis[`ab`]; } console.log(f(), f());',
            'globalThis.null = 1; console.log(globalThis[null]);',
        ]
        self.assertEqual(
            {
                (source, strict): behavior(folded(source, strict=strict))
                for source in rows
                for strict in (False, True)
            },
            {(source, strict): behavior(source) for source in rows for strict in (False, True)},
        )

    def test_a_global_object_a_property_of_it_hands_back_keeps_every_write_under_either_model(self):
        rows = [
            'globalThis.k = 1; var g = globalThis.valueOf(); console.log(g.k);',
            'globalThis.k = 1; var g = globalThis.globalThis; console.log(g.k);',
            "globalThis.x = 5; console.log(globalThis.hasOwnProperty(process.argv.length > 99 ? 'y' : 'x'));",
        ]
        self.assertEqual(
            {
                (source, strict): behavior(folded(source, strict=strict))
                for source in rows
                for strict in (False, True)
            },
            {(source, strict): behavior(source) for source in rows for strict in (False, True)},
        )

    def test_a_method_every_object_inherits_reading_a_property_of_its_own_keeps_the_write_under_either_model(self):
        rows = [
            "globalThis.toString = function () { return 'mine'; }; console.log(globalThis.toLocaleString());",
            "globalThis.toString = function () { return 'mine'; }; console.log(this.toLocaleString());",
        ]
        self.assertEqual(
            {
                (source, strict): behavior(folded(source, strict=strict))
                for source in rows
                for strict in (False, True)
            },
            {(source, strict): behavior(source) for source in rows for strict in (False, True)},
        )


@requires_node
class TestNodePrintsTheSameWhereTheGlobalObjectEscapes(TestJsDeobfuscator):

    def test_each_program_prints_what_it_printed_before(self):
        rows = {
            **A_GLOBAL_PROPERTY_WRITE_AN_UNSPELLED_READ_OBSERVES,
            **A_DEAD_PROPERTY_WRITE_ON_ANOTHER_REALMS_GLOBAL,
            **A_DEAD_GLOBAL_PROPERTY_WRITE_THROUGH_A_CERTAIN_BASE,
        }
        self.assertEqual(
            {source: behavior(self._deobfuscate(source)) for source in rows},
            {source: behavior(source) for source in rows},
        )


A_KEPT_READ_OF_A_NAME_NOTHING_BINDS: dict[str, str] = {
    a_program("""
        function f() { let v = zzz; }
        f();
        console.log(1);
    """):
        inspect.cleandoc("""
            let v = zzz;
            console.log(1);
        """),
    a_program("""
        function f() { var v = zzz; }
        f();
        console.log(1);
    """):
        inspect.cleandoc("""
            var v = zzz;
            console.log(1);
        """),
    a_program("""
        y = a;
        console.log(1);
    """): inspect.cleandoc("""
        a;
        console.log(1);
    """),
    a_program("""
        var o = { p: g };
        console.log(1);
    """): inspect.cleandoc("""
        var o = { p: g };
        console.log(1);
    """),
    a_program("""
        y = N();
        N = function () {};
        console.log(1);
    """):
        inspect.cleandoc("""
            N();
            N = function() {};
            console.log(1);
        """),
}

A_KEPT_READ_A_TRY_CATCHES: dict[str, str] = {
    a_program("""
        try {
          var x = missing;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            try {
              var x = missing;
            } catch (e) {
              console.log(2);
            }
            console.log(3);
        """),
    a_program("""
        try {
          let v = missing;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            try {
              let v = missing;
            } catch (e) {
              console.log(2);
            }
            console.log(3);
        """),
    a_program("""
        try {
          y = missing;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            try {
              missing;
            } catch (e) {
              console.log(2);
            }
            console.log(3);
        """),
    a_program("""
        try {
          var o = { p: missing };
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            try {
              var o = { p: missing };
            } catch (e) {
              console.log(2);
            }
            console.log(3);
        """),
    a_program("""
        try {
          throw 1;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            try {
              throw 1;
            } catch (e) {
              console.log(2);
            }
            console.log(3);
        """),
    a_program("""
        try {
          null.p;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            try {
              null.p;
            } catch (e) {
              console.log(2);
            }
            console.log(3);
        """),
}

A_KEPT_CALL_WHOSE_BODY_CANNOT_RETURN: dict[str, str] = {
    source: source.rstrip('\n')
    for source in [
        a_program("""
            function f() {
              var x = missing;
              return 7;
            }
            console.log(f());
        """),
        a_program("""
            function f() {
              var x = { p: missing };
              return 7;
            }
            console.log(f());
        """),
        a_program("""
            var f = () => {
              var x = missing;
              return 7;
            };
            console.log(f());
        """),
        a_program("""
            function f() {
              missing;
              return 7;
            }
            console.log(f());
        """),
        a_program("""
            function f() {
              return missing;
            }
            console.log(f());
        """),
    ]
}

AN_ESTABLISHED_STORE_STILL_REDUCES: dict[str, str] = {
    a_program("""
        X = 5;
        y = X;
        console.log(1);
    """): 'console.log(1);',
    a_program("""
        function f() {
          var x = 1;
          return 7;
        }
        console.log(f());
    """): 'console.log(7);',
    a_program("""
        try {
          var x = 1;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """): 'console.log(3);',
    a_program("""
        N = function () {};
        y = N();
        console.log(1);
    """): 'console.log(1);',
    a_program("""
        function N() {}
        y = N();
        console.log(1);
    """): 'console.log(1);',
}

THE_CLEAN_TEXT_AROUND_WHAT_MAY_THROW: dict[str, str] = {
    a_program("""
        function f() { let v = zzz; }
        f();
        console.log(1);
    """):
        inspect.cleandoc("""
            zzz;
            console.log(1);
        """),
    a_program("""
        function f() { var v = zzz; }
        f();
        console.log(1);
    """):
        inspect.cleandoc("""
            zzz;
            console.log(1);
        """),
    a_program("""
        var o = { p: g };
        console.log(1);
    """):
        inspect.cleandoc("""
            g;
            console.log(1);
        """),
    a_program("""
        y = N();
        N = function () {};
        console.log(1);
    """):
        inspect.cleandoc("""
            N();
            console.log(1);
        """),
    a_program("""
        try {
          var x = missing;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            try {
              missing;
            } catch (e) {
              console.log(2);
            }
            console.log(3);
        """),
    a_program("""
        try {
          let v = missing;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            try {
              missing;
            } catch (e) {
              console.log(2);
            }
            console.log(3);
        """),
    a_program("""
        try {
          var o = { p: missing };
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            try {
              missing;
            } catch (e) {
              console.log(2);
            }
            console.log(3);
        """),
    a_program("""
        try {
          throw 1;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            console.log(2);
            console.log(3);
        """),
    a_program("""
        try {
          null.p;
        } catch (e) {
          console.log(2);
        }
        console.log(3);
    """):
        inspect.cleandoc("""
            console.log(2);
            console.log(3);
        """),
    a_program("""
        function f() {
          var x = missing;
          return 7;
        }
        console.log(f());
    """):
        inspect.cleandoc("""
            function f() {
              missing;
              return 7;
            }
            console.log(f());
        """),
    a_program("""
        function f() {
          var x = { p: missing };
          return 7;
        }
        console.log(f());
    """):
        inspect.cleandoc("""
            function f() {
              missing;
              return 7;
            }
            console.log(f());
        """),
    a_program("""
        var f = () => {
          var x = missing;
          return 7;
        };
        console.log(f());
    """):
        inspect.cleandoc("""
            var f = () => {
              missing;
              return 7;
            };
            console.log(f());
        """),
    'if ([zzz]) console.log(1);\n':
        inspect.cleandoc("""
            zzz;
            console.log(1);
        """),
    a_program("""
        var o = { p: zzz, q: 1 };
        console.log(o.q);
    """):
        inspect.cleandoc("""
            zzz;
            console.log(1);
        """),
    a_program("""
        var r = [1, zzz][0];
        console.log(r);
    """):
        inspect.cleandoc("""
            zzz;
            console.log(1);
        """),
}


def _each_reads_as_kept_or_clean(test: TestJsDeobfuscator, rows: dict[str, str]):
    for source, kept in rows.items():
        clean = THE_CLEAN_TEXT_AROUND_WHAT_MAY_THROW.get(source, kept)
        with test.subTest(source=source):
            test.assertIn(test._deobfuscate(source), (kept, clean))


class TestAReadOfANameNothingBindsIsKept(TestJsDeobfuscator):

    def test_the_read_survives_where_its_expression_is_discarded(self):
        _each_reads_as_kept_or_clean(self, A_KEPT_READ_OF_A_NAME_NOTHING_BINDS)

    def test_the_read_survives_inside_a_try_so_the_catch_still_runs(self):
        _each_reads_as_kept_or_clean(self, A_KEPT_READ_A_TRY_CATCHES)

    def test_a_call_whose_body_cannot_return_is_not_replaced_by_its_value(self):
        _each_reads_as_kept_or_clean(self, A_KEPT_CALL_WHOSE_BODY_CANNOT_RETURN)

    @opportunity
    def test_what_nothing_reads_around_what_may_throw_goes(self):
        for source, clean in THE_CLEAN_TEXT_AROUND_WHAT_MAY_THROW.items():
            with self.subTest(source=source):
                self.assertEqual(self._deobfuscate(source), clean)

    def test_a_store_the_model_vouches_for_still_reduces(self):
        rows = AN_ESTABLISHED_STORE_STILL_REDUCES
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)


@requires_node
class TestNodePrintsTheSameAboutAReadOfANameNothingBinds(TestJsDeobfuscator):

    def test_each_free_reading_program_still_refuses_to_run(self):
        rows = {
            **A_KEPT_READ_OF_A_NAME_NOTHING_BINDS,
            **A_KEPT_CALL_WHOSE_BODY_CANNOT_RETURN,
        }
        self.assertEqual(
            {source: behavior(source) for source in rows},
            {source: ('', 'ReferenceError') for source in rows},
        )

    def test_each_program_behaves_as_it_did_before(self):
        rows = {
            **A_KEPT_READ_OF_A_NAME_NOTHING_BINDS,
            **A_KEPT_READ_A_TRY_CATCHES,
            **A_KEPT_CALL_WHOSE_BODY_CANNOT_RETURN,
            **AN_ESTABLISHED_STORE_STILL_REDUCES,
        }
        self.assertEqual(
            {source: behavior(self._deobfuscate(source)) for source in rows},
            {source: behavior(source) for source in rows},
        )


A_KEPT_READ_A_DISCARDING_CONTEXT_FOLDS_AROUND: dict[str, str] = {
    'if ([zzz]) console.log(1);\n': inspect.cleandoc("""
        [zzz];
        console.log(1);
    """),
    a_program("""
        var o = { p: zzz, q: 1 };
        console.log(o.q);
    """):
        inspect.cleandoc("""
            var o = { p: zzz, q: 1 };
            console.log(1);
        """),
    'console.log(function (a, b) { return a; }(7, zzz));\n':
        inspect.cleandoc("""
            console.log(function(a, b) {
              return a;
            }(7, zzz));
        """),
    a_program("""
        function w(a, b) {
          return a;
        }
        console.log(w(7, zzz));
    """):
        inspect.cleandoc("""
            function w(a, b) {
              return a;
            }
            console.log(w(7, zzz));
        """),
    a_program("""
        var r = [1, zzz][0];
        console.log(r);
    """): inspect.cleandoc("""
        var r = [1, zzz][0];
        console.log(r);
    """),
}

A_KEPT_READ_UNDER_TYPEOF_STILL_THROWS: dict[str, str] = {
    a_program("""
        try {
          console.log(function (a) { return typeof a; }(u));
        } catch (e) {
          console.log('caught');
        }
    """):
        inspect.cleandoc("""
            try {
              console.log(function(a) {
                return typeof a;
              }(u));
            } catch (e) {
              console.log('caught');
            }
        """),
}

A_TYPEOF_OF_AN_ESTABLISHED_ARGUMENT_FOLDS: dict[str, str] = {
    a_program("""
        var u = 1;
        try {
          console.log(function (a) { return typeof a; }(u));
        } catch (e) {
          console.log('caught');
        }
    """):
        inspect.cleandoc("""
            try {
              console.log('number');
            } catch (e) {
              console.log('caught');
            }
        """),
}


class TestAReadOfANameNothingBindsSurvivesEveryDiscardingContext(TestJsDeobfuscator):

    def test_the_read_survives_where_a_context_folds_around_it(self):
        _each_reads_as_kept_or_clean(self, A_KEPT_READ_A_DISCARDING_CONTEXT_FOLDS_AROUND)

    def test_a_may_throw_argument_is_not_moved_under_typeof(self):
        rows = A_KEPT_READ_UNDER_TYPEOF_STILL_THROWS
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)

    def test_an_established_argument_under_typeof_still_folds(self):
        rows = A_TYPEOF_OF_AN_ESTABLISHED_ARGUMENT_FOLDS
        self.assertEqual({source: self._deobfuscate(source) for source in rows}, rows)


@requires_node
class TestNodePrintsTheSameAcrossEveryDiscardingContext(TestJsDeobfuscator):

    def test_each_discarded_reading_program_still_refuses_to_run(self):
        rows = A_KEPT_READ_A_DISCARDING_CONTEXT_FOLDS_AROUND
        self.assertEqual(
            {source: behavior(source) for source in rows},
            {source: ('', 'ReferenceError') for source in rows},
        )

    def test_each_program_behaves_as_it_did_before(self):
        rows = {
            **A_KEPT_READ_A_DISCARDING_CONTEXT_FOLDS_AROUND,
            **A_KEPT_READ_UNDER_TYPEOF_STILL_THROWS,
            **A_TYPEOF_OF_AN_ESTABLISHED_ARGUMENT_FOLDS,
        }
        self.assertEqual(
            {source: behavior(self._deobfuscate(source)) for source in rows},
            {source: behavior(source) for source in rows},
        )


class TestATypedLocalMemberReadIsRemovableUnderTrust(TestJsDeobfuscator):

    @staticmethod
    def _remove_unused(source: str, *, trust_eval: bool = False) -> str:
        ast = JsParser(source).parse()
        for _ in range(10):
            transform = JsUnusedCodeRemoval()
            transform.options = DeobfuscationOptions(trust_eval=trust_eval)
            transform.visit(ast)
            if not transform.changed:
                break
        return JsSynthesizer().convert(ast)

    def test_a_dead_constructor_read_off_a_function_is_removed_under_trust(self):
        self.assertEqual(
            inspect.cleandoc("""
                function f() {
                  return 1;
                }
            """),
            self._remove_unused(
                'function f() { return 1; } var x = f.constructor;', trust_eval=True),
        )

    @opportunity
    def test_a_dead_constructor_read_off_a_function_is_removed_without_trust(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  return 1;
                }
                """
            ),
            self._remove_unused('function f() { return 1; } var x = f.constructor;'),
        )

    def test_a_read_before_the_value_is_established_is_kept_under_trust(self):
        self.assertIn(
            self._remove_unused(
                'var x = f.constructor; var f = function () { return 1; };', trust_eval=True),
            (
                inspect.cleandoc("""
                    var x = f.constructor;
                    var f = function() {
                      return 1;
                    };
                """),
                inspect.cleandoc("""
                    f.constructor;
                    var f = function() {
                      return 1;
                    };
                """),
            ),
        )

    def test_an_accessor_installed_through_an_alias_is_kept_under_trust(self):
        source = inspect.cleandoc(
            """
            function f() {
              return 1;
            }
            var g = f;
            Object.defineProperty(g, 'constructor', { get: function () { return SINK(); } });
            var x = f.constructor;
            """
        )
        without_the_binding = inspect.cleandoc(
            """
            function f() {
              return 1;
            }
            var g = f;
            Object.defineProperty(g, 'constructor', { get: function () { return SINK(); } });
            f.constructor;
            """
        )
        self.assertIn(
            self._remove_unused(source, trust_eval=True),
            (printed(source), printed(without_the_binding)),
        )

    @opportunity
    def test_a_plain_value_written_through_an_alias_keeps_no_read_under_trust(self):
        source = inspect.cleandoc(
            """
            function f() {
              return 1;
            }
            var g = f;
            g.constructor = 5;
            var x = f.constructor;
            """
        )
        with_the_write = inspect.cleandoc(
            """
            function f() {
              return 1;
            }
            var g = f;
            g.constructor = 5;
            """
        )
        only_the_function = inspect.cleandoc(
            """
            function f() {
              return 1;
            }
            """
        )
        self.assertIn(
            self._remove_unused(source, trust_eval=True),
            (with_the_write, only_the_function, ''),
        )

    def test_a_poisoned_key_off_a_function_is_kept_under_trust(self):
        self.assertIn(
            self._remove_unused('function f() { return 1; } var x = f.caller;', trust_eval=True),
            (
                inspect.cleandoc("""
                    function f() {
                      return 1;
                    }
                    var x = f.caller;
                """),
                inspect.cleandoc("""
                    function f() {
                      return 1;
                    }
                    f.caller;
                """),
            ),
        )

    def test_a_read_under_a_surviving_surface_is_kept_under_trust(self):
        source = inspect.cleandoc(
            """
            var e = eval;
            e(input);
            function f() {
              return 1;
            }
            var x = f.constructor;
            """
        )
        without_the_binding = inspect.cleandoc(
            """
            var e = eval;
            e(input);
            function f() {
              return 1;
            }
            f.constructor;
            """
        )
        self.assertIn(self._remove_unused(source, trust_eval=True), (source, without_the_binding))


class TestARedundantGlobalMemberStoreIsRemoved(TestJsDeobfuscator):

    @staticmethod
    def _remove_unused(source: str) -> str:
        ast = JsParser(source).parse()
        for _ in range(10):
            transform = JsUnusedCodeRemoval()
            transform.visit(ast)
            if not transform.changed:
                break
        return JsSynthesizer().convert(ast)

    def test_the_interleaved_duplicate_stores_dedupe(self):
        self.assertEqual(
            inspect.cleandoc("""
                global.r = require;
                global.m = module;
            """),
            self._remove_unused(
                'global.r = require; global.m = module; global.r = require; global.m = module;'),
        )

    def test_a_counting_setter_keeps_every_store_firing(self):
        source = inspect.cleandoc(
            """
            Object.defineProperty(globalThis, 'r', { set: function () {
              SINK();
            } });
            global.r = require;
            global.r = require;
            """
        )
        self.assertEqual(printed(source), self._remove_unused(source))

    def test_a_reflective_surface_keeps_the_stores(self):
        source = inspect.cleandoc(
            """
            eval(input);
            global.r = require;
            global.r = require;
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    @opportunity
    def test_a_reflective_surface_behind_the_stores_keeps_no_duplicate(self):
        source = inspect.cleandoc(
            """
            global.r = require;
            global.r = require;
            eval(input);
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                global.r = require;
                eval(input);
                """
            ),
            self._remove_unused(source),
        )

    def test_a_statement_between_the_stores_keeps_them(self):
        source = inspect.cleandoc("""
            global.r = require;
            SINK();
            global.r = require;
        """)
        self.assertEqual(source, self._remove_unused(source))

    def test_a_different_value_stored_between_keeps_the_last(self):
        source = inspect.cleandoc("""
            global.r = require;
            global.r = module;
            global.r = require;
        """)
        self.assertEqual(source, self._remove_unused(source))

    def test_a_free_global_value_rewritten_between_the_stores_keeps_the_last(self):
        source = inspect.cleandoc("""
            global.r = x;
            global.x = spoof;
            global.r = x;
        """)
        self.assertEqual(source, self._remove_unused(source))

    def test_an_inherited_prototype_setter_keeps_the_stores(self):
        source = inspect.cleandoc(
            """
            Object.defineProperty(Object.prototype, 'r', { set: function () {
              SINK();
            } });
            global.r = require;
            global.r = require;
            """
        )
        self.assertEqual(printed(source), self._remove_unused(source))

    def test_a_setter_installed_through_the_global_proto_keeps_the_stores(self):
        source = inspect.cleandoc(
            """
            globalThis.__proto__ = { set r(v) {
              SINK();
            } };
            global.r = require;
            global.r = require;
            """
        )
        self.assertEqual(printed(source), self._remove_unused(source))

    def test_two_undecodable_string_literals_are_not_deduped(self):
        source = inspect.cleandoc("""
            global.r = "\\xZZ";
            global.r = "\\xYY";
        """)
        self.assertEqual(source, self._remove_unused(source))

    def test_a_duplicate_read_through_a_base_the_host_may_lack_is_kept(self):
        source = inspect.cleandoc("""
            globalThis.r = require;
            window.r = require;
            SINK(r);
        """)
        self.assertEqual(source, self._remove_unused(source))


class TestADestructuredImplicitGlobalIsReadByTheWholeScript(TestJsDeobfuscator):

    def test_a_read_outside_the_function_keeps_the_assignment(self):
        source = inspect.cleandoc(
            """
            function f() {
              [a] = [1];
            }
            f();
            console.log(a);
            """
        )
        self.assertEqual(source, self._run_transformer(source, JsUnusedCodeRemoval))

    def test_an_assignment_nothing_reads_still_goes(self):
        source = inspect.cleandoc(
            """
            function f() {
              [a] = [1];
            }
            f();
            """
        )
        self.assertNotIn('[a]', self._run_transformer(source, JsUnusedCodeRemoval))


class TestADiscardedCompletionValueIsRemoved(TestJsDeobfuscator):

    @staticmethod
    def _remove_unused(source: str, options: DeobfuscationOptions | None = None) -> str:
        ast = JsParser(source).parse()
        for _ in range(10):
            transform = JsUnusedCodeRemoval()
            transform.options = options
            transform.visit(ast)
            if not transform.changed:
                break
        return JsSynthesizer().convert(ast)

    def test_a_discarded_iife_completion_value_goes(self):
        self.assertEqual(
            inspect.cleandoc("""
                (function() {
                  SINK();
                })();
                SINK();
            """),
            self._remove_unused('(function() { SINK(); return 5042; })(); SINK();'),
        )

    def test_a_completion_value_someone_reads_stays(self):
        source = inspect.cleandoc("""
            var x = (function() {
              return 5042;
            })();
            SINK(x);
        """)
        self.assertEqual(source, self._remove_unused(source))

    def test_an_entrypoint_keeps_its_completion_value(self):
        source = inspect.cleandoc(
            """
            function f() {
              SINK();
              return 5042;
            }
            f();
            """
        )
        options = DeobfuscationOptions(entrypoints=('f',))
        self.assertEqual(source, self._remove_unused(source, options))

    @opportunity
    def test_a_top_level_function_no_host_calls_gives_up_its_completion_value(self):
        source = inspect.cleandoc(
            """
            function f() {
              SINK();
              return 5042;
            }
            f();
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                function f() {
                  SINK();
                }
                f();
                """
            ),
            self._remove_unused(source),
        )

    def test_a_return_of_a_local_no_call_reads_goes(self):
        source = inspect.cleandoc(
            """
            (function() {
              var r = x;
              return r;
            })();
            """
        )
        without_the_return = inspect.cleandoc(
            """
            (function() {
              var r = x;
            })();
            """
        )
        without_the_return_or_the_binding = inspect.cleandoc(
            """
            (function() {
              x;
            })();
            """
        )
        self.assertIn(
            self._remove_unused(source),
            (without_the_return, without_the_return_or_the_binding),
        )


class TestLivenessIsHeldFromTheStartOfASweep(TestJsDeobfuscator):

    def test_liveness_first_read_after_a_removed_store(self):
        self.assertEqual(
            inspect.cleandoc("""
                globalThis.r = 1;
                SINK(r);
            """),
            self._run_transformer(
                'globalThis.r = 1; globalThis.r = 1; SINK(r);', JsUnusedCodeRemoval
            ),
        )


class TestAStandAloneEmptyStatementIsRemoved(TestJsDeobfuscator):

    @staticmethod
    def _remove_unused(source: str) -> str:
        ast = JsParser(source).parse()
        for _ in range(10):
            transform = JsUnusedCodeRemoval()
            transform.visit(ast)
            if not transform.changed:
                break
        return JsSynthesizer().convert(ast)

    def test_an_empty_statement_in_a_body_goes(self):
        self.assertEqual(inspect.cleandoc("""
            a();
            b();
        """), self._remove_unused(inspect.cleandoc("""
            a();
            ;
            b();
        """)))

    def test_an_empty_statement_in_a_nested_block_goes(self):
        self.assertEqual(
            inspect.cleandoc("""
                if (x) {
                  a();
                }
            """),
            self._remove_unused(inspect.cleandoc("""
                if (x) {
                  a();
                  ;
                }
            """)),
        )

    def test_an_empty_statement_as_a_branch_body_leaves_the_branch(self):
        self.assertIn(
            self._remove_unused(inspect.cleandoc("""
                if (x);
                a();
            """)),
            (inspect.cleandoc("""
                if (x) {
                  ;
                }
                a();
            """), inspect.cleandoc("""
                if (x) {}
                a();
            """)),
        )

    @opportunity
    def test_an_empty_statement_as_a_branch_body_goes(self):
        self.assertEqual(self._remove_unused(inspect.cleandoc("""
            if (x);
            a();
        """)), inspect.cleandoc("""
            if (x) {}
            a();
        """))

    def test_an_empty_statement_braced_into_a_block_goes(self):
        self.assertEqual(
            inspect.cleandoc("""
                if (x) {}
                a();
            """),
            self._remove_unused(inspect.cleandoc("""
                if (x) {
                  ;
                }
                a();
            """)),
        )


class TestADebuggerStatementInAListIsRemoved(TestJsDeobfuscator):

    @staticmethod
    def _remove_unused(source: str) -> str:
        ast = JsParser(source).parse()
        for _ in range(10):
            transform = JsUnusedCodeRemoval()
            transform.visit(ast)
            if not transform.changed:
                break
        return JsSynthesizer().convert(ast)

    def test_a_debugger_statement_in_a_body_goes(self):
        self.assertEqual(self._remove_unused(inspect.cleandoc("""
            a();
            debugger;
            b();
        """)), inspect.cleandoc("""
            a();
            b();
        """))

    def test_a_debugger_statement_in_a_nested_block_goes(self):
        self.assertEqual(
            self._remove_unused(inspect.cleandoc("""
                if (x) {
                  a();
                  debugger;
                }
            """)),
            inspect.cleandoc("""
                if (x) {
                  a();
                }
            """),
        )

    def test_a_debugger_statement_as_a_branch_body_leaves_the_branch(self):
        self.assertIn(
            self._remove_unused(inspect.cleandoc("""
                if (x) debugger;
                a();
            """)),
            (inspect.cleandoc("""
                if (x) {
                  debugger;
                }
                a();
            """), inspect.cleandoc("""
                if (x) {}
                a();
            """)),
        )

    @opportunity
    def test_a_debugger_statement_as_a_branch_body_goes(self):
        self.assertEqual(self._remove_unused(inspect.cleandoc("""
            if (x) debugger;
            a();
        """)), inspect.cleandoc("""
            if (x) {}
            a();
        """))

    def test_a_labeled_debugger_statement_stays_or_goes_with_its_label(self):
        source = inspect.cleandoc("""
            L: debugger;
            a();
        """)
        self.assertIn(self._remove_unused(source), (source, 'a();'))

    @opportunity
    def test_a_labeled_debugger_statement_goes_with_its_label(self):
        self.assertEqual(self._remove_unused(inspect.cleandoc("""
            L: debugger;
            a();
        """)), 'a();')


A_DEBUGGER_STATEMENT = {
    inspect.cleandoc("""
        function f(x) {
          debugger;
          if (x) {
            debugger;
            x++;
          }
          return x;
        }
        console.log(f(1));
    """): '2\n',
    inspect.cleandoc("""
        console.log(eval('1; debugger;'));
        console.log(eval('debugger;'));
        console.log(eval('2; if (true) { debugger; }'));
    """): '1\nundefined\nundefined\n',
    inspect.cleandoc("""
        function f(x) {
          L: debugger;
          if (x) debugger; else x = 3;
          return x;
        }
        console.log(f(0), f(1));
    """): '3 1\n',
    inspect.cleandoc("""
        function f(k) {
          switch (k) {
            case 1:
              debugger;
              return 'one';
            default:
              debugger;
          }
          return 'other';
        }
        console.log(f(1), f(2));
    """): 'one other\n',
}


@requires_node
class TestNodePrintsTheSameAboutADebuggerStatement(TestJsDeobfuscator):

    def test_a_program_holding_debugger_statements_still_prints_the_same(self):
        each_program_still_prints(self, A_DEBUGGER_STATEMENT)


class TestAFunctionNothingReachesGoesFromAListOfNothingButFunctions(TestJsDeobfuscator):

    @staticmethod
    def _remove_unused(source: str, options: DeobfuscationOptions | None = None) -> str:
        ast = JsParser(source).parse()
        for _ in range(10):
            transform = JsUnusedCodeRemoval()
            transform.options = options
            transform.visit(ast)
            if not transform.changed:
                break
        return JsSynthesizer().convert(ast)

    def test_the_functions_of_a_function_body_of_nothing_but_functions_go(self):
        source = inspect.cleandoc(
            """
            function outer() { function a() { return 1; } function b() { return a(); } }
            console.log(outer());
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                function outer() {}
                console.log(outer());
                """
            ),
        )

    def test_a_function_in_the_block_of_a_loop_goes(self):
        source = inspect.cleandoc(
            """
            function f(c) { if (c) { while (true) { function dead() { return 1; } } } return c; }
            console.log(f(0));
            """
        )
        expected = inspect.cleandoc(
            """
            function f(c) {
              if (c) {
                while (true) {}
              }
              return c;
            }
            console.log(f(0));
            """
        )
        self.assertEqual(self._remove_unused(source), expected)

    def test_a_function_in_a_block_of_a_function_goes(self):
        source = inspect.cleandoc(
            """
            function f() { { function g() {} } }
            console.log(f());
            """
        )
        self.assertEqual(
            self._remove_unused(source),
            inspect.cleandoc(
                """
                function f() {}
                console.log(f());
                """
            ),
        )

    def test_a_file_of_nothing_but_functions_keeps_them(self):
        source = inspect.cleandoc("""
            function a() {
              return 1;
            }
            function b() {
              return a();
            }
        """)
        self.assertEqual(self._remove_unused(source), source)

    def test_a_block_function_a_script_may_take_for_its_value_is_kept_where_that_value_is(self):
        source = inspect.cleandoc("""
            1;
            {
              function g() {}
            }
        """)
        options = DeobfuscationOptions(preserve_script_return=True)
        self.assertEqual(self._remove_unused(source, options), source)

    @opportunity
    def test_a_block_function_the_script_ends_with_goes_where_its_value_is_not_kept(self):
        source = inspect.cleandoc(
            """
            SINK();
            {
              function g() {}
            }
            """
        )
        self.assertEqual(self._remove_unused(source), 'SINK();')

    def test_a_block_function_whose_body_alone_is_strict_is_kept_as_well(self):
        source = inspect.cleandoc(
            """
            1;
            {
              function g() {
                'use strict';
              }
            }
            """
        )
        options = DeobfuscationOptions(preserve_script_return=True)
        self.assertEqual(self._remove_unused(source, options), source)

    def test_a_block_function_followed_by_the_value_of_the_script_goes(self):
        options = DeobfuscationOptions(preserve_script_return=True)
        self.assertEqual(self._remove_unused(inspect.cleandoc("""
            { function g() {} }
            1;
        """), options), '1;')

    def test_a_strict_block_function_goes_where_the_script_ends_with_it(self):
        source = inspect.cleandoc("""
            'use strict';
            1;
            { function g() {} }
        """)
        options = DeobfuscationOptions(preserve_script_return=True)
        self.assertEqual(self._remove_unused(source, options), inspect.cleandoc("""
            'use strict';
            1;
        """))


@requires_node
class TestNodeTakesASloppyBlockFunctionForTheValueOfAScript(TestBase):

    def test_a_block_function_is_the_value_of_the_script_whether_or_not_its_body_is_strict(self):
        programs = [
            inspect.cleandoc(
                """
                1;
                {
                  function g() {}
                }
                """
            ),
            inspect.cleandoc(
                """
                1;
                {
                  function g() {
                    'use strict';
                  }
                }
                """
            ),
        ]
        self.assertEqual(completion_values(programs, JsEvaluation.SCRIPT), ['function', 'function'])


A_LIST_OF_NOTHING_BUT_FUNCTIONS = {
    inspect.cleandoc("""
        if (Math.random() < 2) {
          function f() { return 1; }
        }
        console.log(f());
    """): '1\n',
    inspect.cleandoc("""
        function g() {
          {
            function f() { return 'via eval'; }
          }
          return eval('f()');
        }
        console.log(g());
    """): 'via eval\n',
    inspect.cleandoc("""
        function outer() {
          function a() { return 1; }
          function b() { return a(); }
        }
        console.log(outer(), typeof outer);
    """): 'undefined function\n',
    inspect.cleandoc("""
        function f(x) {
          if (Math.random() > 2) {
            while (true) {
              function dead() { return window.location; }
            }
          }
          return x + 1;
        }
        console.log(f(1));
    """): '2\n',
    inspect.cleandoc("""
        'use strict';
        {
          function f() { return 1; }
        }
        console.log(typeof f);
    """): 'undefined\n',
    inspect.cleandoc("""
        function g(k) {
          switch (k) {
            case 0:
              function f() { return 'f'; }
            case 1:
              return typeof f === 'function' ? f() : 'none';
          }
        }
        console.log(g(1), g(0));
    """): 'f f\n',
    inspect.cleandoc("""
        var o = {};
        function g() {
          with (o) {
            {
              function f() { return 'with'; }
            }
            return f();
          }
        }
        console.log(g());
    """): 'with\n',
    inspect.cleandoc("""
        {
          function f() { return 'exported'; }
        }
        module.exports = f;
        console.log(module.exports());
    """): 'exported\n',
    inspect.cleandoc("""
        function outer() {
          function a() { return 'a'; }
          function b() { return a(); }
        }
        Object.defineProperty(globalThis, 'peek', { get() { return outer.toString().length > 0; } });
        console.log(peek);
    """): 'true\n',
    inspect.cleandoc("""
        function g() {
          {
            function a() { return b(); }
            function b() { return 'b'; }
          }
          return a();
        }
        console.log(g());
    """): 'b\n',
    inspect.cleandoc("""
        function g(x) {
          {
            function* gen() { yield 1; }
          }
          return x * 2;
        }
        console.log(g(2));
    """): '4\n',
    inspect.cleandoc("""
        class C {
          static {
            {
              function f() { return 1; }
            }
            C.v = typeof f;
          }
        }
        console.log(C.v);
    """): 'undefined\n',
    inspect.cleandoc("""
        var r = eval("'a'; if (true) { function g() {} }");
        console.log(typeof r);
    """): 'undefined\n',
}


@requires_node
class TestNodePrintsTheSameAboutAListOfNothingButFunctions(TestJsDeobfuscator):

    def test_a_program_reaching_a_function_from_outside_its_list_still_prints_the_same(self):
        each_program_still_prints(self, A_LIST_OF_NOTHING_BUT_FUNCTIONS)


class TestAFunctionAnotherFunctionReadsIsKept(TestJsDeobfuscator):

    def _remove_unused(self, source: str) -> str:
        return self._run_transformer(source, JsUnusedCodeRemoval)

    def test_two_functions_only_each_other_read_are_removed(self):
        source = inspect.cleandoc(
            """
            function W(a) {
              return V.extra;
            }
            W.extra = 1;
            function V(a) {
              return W.extra;
            }
            V.extra = 2;
            console.log(3);
            """
        )
        self.assertEqual('console.log(3);', self._remove_unused(source))

    def test_a_function_only_a_removed_property_write_holds_is_removed(self):
        source = inspect.cleandoc(
            """
            function W(a) {
              return a + 1;
            }
            W.handler = g;
            function g() {
              return W.extra;
            }
            W.extra = 5;
            console.log(7);
            """
        )
        self.assertEqual('console.log(7);', self._remove_unused(source))

    def test_a_function_whose_property_another_function_reads_is_kept(self):
        source = inspect.cleandoc(
            """
            function W(a) {
              return a + 1;
            }
            W.extra = 1;
            function f() {
              return W.extra;
            }
            console.log(f());
            """
        )
        self.assertEqual(source, self._remove_unused(source))

    def test_a_function_only_its_property_writes_reference_is_removed(self):
        source = inspect.cleandoc(
            """
            function W(a) {
              return a + 1;
            }
            W.extra = 1;
            console.log(2);
            """
        )
        self.assertEqual('console.log(2);', self._remove_unused(source))


A_WRITE_TO_A_FUNCTION_NOTHING_READS_WITH_AN_EFFECT = {
    inspect.cleandoc("""
        function f() {}
        f.x = console.log(1);
    """): '1\n',
    inspect.cleandoc("""
        function f() {}
        f[console.log(2)] = 1;
    """): '2\n',
}


class TestAWriteToAFunctionNothingReadsKeepsItsEffect(TestJsDeobfuscator):

    def _remove_unused(self, source: str) -> str:
        return self._run_transformer(source, JsUnusedCodeRemoval)

    def test_the_effect_of_the_write_is_kept(self):
        value_source = inspect.cleandoc(
            """
            function f() {}
            f.x = console.log(1);
            """
        )
        key_source = inspect.cleandoc(
            """
            function f() {}
            f[console.log(2)] = 1;
            """
        )
        self.assertIn(self._remove_unused(value_source), (value_source, 'console.log(1);'))
        self.assertEqual(self._remove_unused(key_source), key_source)

    @opportunity
    def test_a_write_whose_value_has_an_effect_leaves_only_the_effect(self):
        source = inspect.cleandoc(
            """
            function f() {}
            f.x = console.log(1);
            """
        )
        self.assertEqual('console.log(1);', self._remove_unused(source))

    def test_writes_without_an_effect_are_removed_with_the_function(self):
        source = inspect.cleandoc(
            """
            function f() {}
            f.x = 1;
            f.y = function () {
              return 2;
            };
            console.log(3);
            """
        )
        self.assertEqual('console.log(3);', self._remove_unused(source))


@requires_node
class TestNodePrintsTheSameAboutAWriteToAFunctionNothingReads(TestJsDeobfuscator):

    def test_each_deobfuscation_prints_what_the_program_prints(self):
        for source, output in A_WRITE_TO_A_FUNCTION_NOTHING_READS_WITH_AN_EFFECT.items():
            for strict in (False, True):
                with self.subTest(source=source, strict=strict):
                    deobfuscated = folded(source, strict=strict)
                    self.assertEqual(
                        (behavior(source), behavior(deobfuscated)),
                        ((output, None), (output, None)),
                    )


A_FUNCTION_ANOTHER_FUNCTION_READS = {
    inspect.cleandoc("""
        function W(a) { return a + 1; }
        W.extra = 1;
        function f() { return W(1) + W.extra; }
        console.log(f());
    """): '3\n',
    inspect.cleandoc("""
        function W(a) { return a + 1; }
        W.extra = 2;
        function g() { return W.extra; }
        function f() { return g() * 3; }
        console.log(f());
    """): '6\n',
}


@requires_node
class TestNodePrintsTheSameAboutAFunctionAnotherFunctionReads(TestJsDeobfuscator):

    def test_the_function_reading_the_property_still_prints_it(self):
        each_program_still_prints(self, A_FUNCTION_ANOTHER_FUNCTION_READS)


A_FOR_LOOP_TESTING_A_NAME = {
    inspect.cleandoc("""
        function f(m) { var n = 0; for (var go = true; go; ) { n++; if (n > m) go = false; } return n; }
        console.log(f(Math.random() < 2 ? 2 : 3));
    """): '3\n',
    inspect.cleandoc("""
        function f(m) { var n = 0, go; for (go = 1; go; n++) { if (n > m) go = 0; } return n; }
        console.log(f(Math.random() < 2 ? 2 : 3));
    """): '4\n',
    inspect.cleandoc("""
        function f(m) { var n = 0, go = m; for (; go; ) { n++; go = 0; } return n; }
        console.log(f(Math.random() < 2 ? 1 : 0));
    """): '1\n',
    inspect.cleandoc("""
        function f(k) { var n = 0, i; for (i = k; i; ) { n++; i = 0; } return n; }
        console.log(f(Math.random() < 2 ? 1 : 0));
    """): '1\n',
}


@requires_node
class TestNodePrintsTheSameAboutAForLoopTestingAName(TestJsDeobfuscator):

    def test_a_loop_testing_a_name_still_prints_the_same(self):
        each_program_still_prints(self, A_FOR_LOOP_TESTING_A_NAME)


class TestAStoreAForLoopTestsByNameIsKept(TestJsDeobfuscator):

    def test_the_loop_still_tests_the_name_its_body_clears(self):
        source = inspect.cleandoc(
            """
            function f(k) {
              var n = 0, i;
              for (i = k; i; ) {
                n++;
                i = 0;
              }
              return n;
            }
            """
        )
        self.assertEqual(source, self._run_transformer(source, JsUnusedCodeRemoval))


A_STORE_IN_THE_SUBJECT_OF_A_LOOP = {
    inspect.cleandoc("""
        function f(arr) { var x = 0; for (var k of (x = 1, arr)) { console.log(x); x = 2; } }
        f([0, 0]);
    """): '1\n2\n',
    inspect.cleandoc("""
        function f(o) { var x = 0; for (var k in (x = 1, o)) { console.log(x); x = 2; } }
        f({ a: 1, b: 2 });
    """): '1\n2\n',
    inspect.cleandoc("""
        var x;
        function f(arr) { for (var k of (x = 1, arr)) { console.log(x); x = 2; } }
        f([0, 0]);
    """): '1\n2\n',
}


@requires_node
class TestNodePrintsTheSameAboutAStoreInTheSubjectOfALoop(TestJsDeobfuscator):

    def test_the_next_iteration_still_prints_the_store_of_the_body(self):
        each_program_still_prints(self, A_STORE_IN_THE_SUBJECT_OF_A_LOOP)


class TestALoopReadingOnlyItsOwnConstantIsUnused(TestJsDeobfuscator):

    def test_a_call_of_a_function_whose_loop_only_reads_its_constant_is_removed(self):
        source = inspect.cleandoc(
            """
            function g(o) { for (const k in o) { k; } }
            g({ a: 1 });
            console.log(1);
            """
        )
        self.assertEqual('console.log(1);', self._run_transformer(source, JsUnusedCodeRemoval))


A_STORE_A_STATEMENT_MAY_SKIP = {
    inspect.cleandoc("""
        function f(y) { var x = 1; y ||= (x = 2); return x; }
        console.log(f(Math.random() < 2 ? 1 : 0));
    """): '1\n',
    inspect.cleandoc("""
        function f(y) { var x = 1; y &&= (x = 2); return x; }
        console.log(f(Math.random() < 2 ? 0 : 1));
    """): '1\n',
    inspect.cleandoc("""
        function f(y) { var x = 1; y ??= (x = 2); return x; }
        console.log(f(Math.random() < 2 ? 1 : null));
    """): '1\n',
    inspect.cleandoc("""
        function f(y) { var x = 1; y && (x = 2); return x; }
        console.log(f(Math.random() < 2 ? 0 : 1));
    """): '1\n',
    inspect.cleandoc("""
        function f(o) { var x = 1; o?.g(x = 2); return x; }
        console.log(f(Math.random() < 2 ? null : {}));
    """): '1\n',
    inspect.cleandoc("""
        function f(o) { var x = 1; o?.[x = 2]; return x; }
        console.log(f(Math.random() < 2 ? null : {}));
    """): '1\n',
    inspect.cleandoc("""
        function f(o) { var x = 1; o?.a.b(x = 2); return x; }
        console.log(f(Math.random() < 2 ? null : {}));
    """): '1\n',
    inspect.cleandoc("""
        function f(o) { var x = 1; o?.()(x = 2); return x; }
        console.log(f(Math.random() < 2 ? null : function () { return function () {}; }));
    """): '1\n',
    inspect.cleandoc("""
        function f(v) { var x = 1; switch (v) { case 0: break; case (x = 2): break; } return x; }
        console.log(f(Math.random() < 2 ? 0 : 1));
    """): '1\n',
    inspect.cleandoc("""
        function f(o) { var x = 1, a; ({ a = (x = 2) } = o); return x; }
        console.log(f(Math.random() < 2 ? { a: 3 } : {}));
    """): '1\n',
    inspect.cleandoc("""
        function f() { var x = 1; class A { y = (x = 2); } return x; }
        console.log(f());
    """): '1\n',
    inspect.cleandoc("""
        function f() { var x = 1; class A { static y = (x = 2); } return x; }
        console.log(f());
    """): '2\n',
    inspect.cleandoc("""
        var x;
        function f(y) { y ||= (x = 2); return x; }
        console.log(f(0), f(1));
    """): '2 2\n',
    inspect.cleandoc("""
        var x;
        function f(o) { o?.g(x = 2); return x; }
        console.log(f({ g() {} }), f(null));
    """): '2 2\n',
    inspect.cleandoc("""
        var x;
        function f(v) { switch (v) { case 0: break; case (x = 2): break; } return x; }
        console.log(f(1), f(0));
    """): '2 2\n',
}


@requires_node
class TestNodePrintsTheSameAboutAStoreAStatementMaySkip(TestJsDeobfuscator):

    def test_the_earlier_store_still_prints_where_the_later_one_is_skipped(self):
        each_program_still_prints(self, A_STORE_A_STATEMENT_MAY_SKIP)


A_LIVE_VAR_BESIDE_A_DEAD_BINDING_OF_ITS_NAME = {
    'a catch parameter stored an object, the var read': (
        a_program("""
            function f() {
              var b;
              try { throw 0; } catch (b) { b = {}; }
              console.log(b);
            }
            f();
        """),
        prints('undefined'),
    ),
    'a block let stored an object, the var read': (
        a_program("""
            function f() {
              var b;
              { let b; b = {}; }
              console.log(b);
            }
            f();
        """),
        prints('undefined'),
    ),
    'a catch parameter stored a call, the type of the var read': (
        a_program("""
            function g() { return 1; }
            function f() {
              var b;
              try { throw 0; } catch (b) { b = g(); }
              console.log(typeof b);
            }
            f();
        """),
        prints('undefined'),
    ),
    'a catch parameter stored an object, the type of the var read': (
        a_program("""
            function f() {
              var b;
              try { throw 0; } catch (b) { b = {}; }
              console.log(typeof b);
            }
            f();
        """),
        prints('undefined'),
    ),
    'a catch parameter at the top stored an object, the type of the var read': (
        a_program("""
            var b;
            try { throw 0; } catch (b) { b = {}; }
            console.log(typeof b);
        """),
        prints('undefined'),
    ),
    'a block let stored an object, the type of the var read': (
        a_program("""
            function f() {
              var b;
              { let b; b = {}; }
              console.log(typeof b);
            }
            f();
        """),
        prints('undefined'),
    ),
    'the var of a nested function stored an object, the type of the outer var read': (
        a_program("""
            function f() {
              var b;
              function h() { var b; b = {}; }
              h();
              console.log(typeof b);
            }
            f();
        """),
        prints('undefined'),
    ),
}


@requires_node
class TestALiveVarKeepsItsDeclarationBesideADeadBindingOfItsName(TestBase):

    def test_node_prints_what_each_program_pins(self):
        rows = A_LIVE_VAR_BESIDE_A_DEAD_BINDING_OF_ITS_NAME
        self.assertEqual(what_each_script_prints(rows), what_each_script_pins(rows))

    def test_the_deobfuscation_prints_what_the_program_does(self):
        rows = A_LIVE_VAR_BESIDE_A_DEAD_BINDING_OF_ITS_NAME
        self.assertEqual(what_each_deobfuscated_script_prints(rows), what_each_deobfuscated_script_pins(rows))


A_VAR_READ_NOWHERE_STORED_WHERE_ITS_SCOPE_DOES_NOT_RUN = {
    'a static field': (
        a_program("""
            function f() {
              var x;
              class C { static y = (x = 5); }
              x = undefined;
              return [void 0, C.y];
            }
            console.log(f());
        """),
        prints('[ undefined, 5 ]'),
    ),
    'a static block': (
        a_program("""
            function f() {
              var x;
              class C { static { x = 5; } }
              return C;
            }
            console.log(typeof f());
        """),
        prints('function'),
    ),
    'an instance field': (
        a_program("""
            function f() {
              var x;
              class C { y = (x = 5); }
              return new C().y;
            }
            console.log(f());
        """),
        prints('5'),
    ),
}


@requires_node
class TestAVarReadNowhereKeepsItsDeclarationWhileAStoreOfItStands(TestBase):

    def test_node_prints_what_each_program_pins(self):
        rows = A_VAR_READ_NOWHERE_STORED_WHERE_ITS_SCOPE_DOES_NOT_RUN
        self.assertEqual(what_each_script_prints(rows), what_each_script_pins(rows))

    def test_the_deobfuscation_prints_what_the_program_does(self):
        rows = A_VAR_READ_NOWHERE_STORED_WHERE_ITS_SCOPE_DOES_NOT_RUN
        self.assertEqual(what_each_deobfuscated_script_prints(rows), what_each_deobfuscated_script_pins(rows))


class TestDeadDeclarationsInOneBodyLeaveItInOneEdit(TestJsDeobfuscator):

    @staticmethod
    def _edits_and_output(count: int) -> tuple[int, str]:
        lines = ['(function () {']
        lines.extend(F'var t{i}; SINK({i});' for i in range(count))
        lines.append('})();')
        ast = JsParser('\n'.join(lines)).parse()
        before = mutation_epoch()
        JsUnusedCodeRemoval().visit(ast)
        return mutation_epoch() - before, JsSynthesizer().convert(ast)

    def test_sixteen_dead_declarations_cost_as_many_edits_as_two(self):
        few_edits, few_output = self._edits_and_output(2)
        many_edits, many_output = self._edits_and_output(16)
        self.assertNotIn('var', few_output)
        self.assertNotIn('var', many_output)
        self.assertEqual(few_edits, many_edits)


@pytest.mark.exhaustive
class TestUnusedCodeRemovalTakesTimeThatGrowsWithTheProgram(TestJsDeobfuscator):

    @staticmethod
    def _cost_ratio(small: str, large: str) -> tuple[float, str]:
        small_asts = [JsParser(small).parse() for _ in range(3)]
        large_asts = [JsParser(large).parse() for _ in range(3)]
        large_time = fastest_processor_time(functools.partial(JsUnusedCodeRemoval().visit, ast) for ast in large_asts)
        small_time = fastest_processor_time(functools.partial(JsUnusedCodeRemoval().visit, ast) for ast in small_asts)
        return processor_time_ratio(large_time, small_time), JsSynthesizer().convert(large_asts[0])

    def test_live_stores_to_two_reused_names_are_kept_in_time_that_grows_with_the_program(self):
        def source(count: int) -> str:
            lines = ['var o = {};', 'var a, b;']
            lines.extend(F'a = "p{i}"; b = a; o[b] = {i};' for i in range(count))
            lines.append('console.log(o);')
            return '\n'.join(lines)

        small, large = source(1000), source(8000)
        ratio, output = self._cost_ratio(small, large)
        self.assertEqual(output, JsSynthesizer().convert(JsParser(large).parse()))
        self.assertLess(ratio, 2 * len(large) / len(small))

    def test_dead_stores_between_calls_are_removed_in_time_that_grows_with_the_function(self):
        def source(count: int) -> str:
            lines = ['(function () {', 'var x;']
            lines.extend(F'SINK({i}); x = {i};' for i in range(count))
            lines.append('})();')
            return '\n'.join(lines)

        small, large = source(1000), source(8000)
        ratio, output = self._cost_ratio(small, large)
        calls = ''.join(F'  SINK({i});\n' for i in range(8000))
        self.assertEqual(output, F'(function() {{\n{calls}}})();')
        self.assertLess(ratio, 2 * len(large) / len(small))


class TestABodyDeclaringManyFunctions(TestBase):

    @staticmethod
    def _work(statements: str, count: int) -> int:
        root = JsParser('\n'.join(statements.format(k=k) for k in range(count))).parse()
        return lines_executed(lambda: JsUnusedCodeRemoval().visit(root), unused, helpers)

    def test_the_work_of_the_pass_itself_grows_linearly_with_the_functions_each_called_by_one_statement(self):
        statements = 'function f{k}() {{ return {k}; }} console.log(f{k}());'
        self.assertWorkGrowsLinearly(functools.partial(self._work, statements), 50)

    def test_the_work_of_the_pass_itself_grows_linearly_with_the_functions_each_only_written_to_by_one_statement(self):
        statements = 'function f{k}() {{ return {k}; }} f{k}.tag = {k}; console.log({k});'
        self.assertWorkGrowsLinearly(functools.partial(self._work, statements), 50)


class TestFunctionDeclarationsNestedInEachOther(TestBase):

    @staticmethod
    def _work(depth: int) -> int:
        opening = ''.join(F'function f{k}() {{ ' for k in range(depth))
        closing = ''.join(F'}} f{k}(); ' for k in reversed(range(depth)))
        root = JsParser(opening + closing).parse()
        return lines_executed(lambda: JsUnusedCodeRemoval().visit(root), unused, helpers)

    @wontfix(
        'real programs nest function declarations a few levels deep, where walking each body once '
        'for every function around it costs a small factor'
    )
    def test_the_work_of_the_pass_itself_grows_linearly_with_the_depth_its_functions_nest_to(self):
        self.assertWorkGrowsLinearly(self._work, 25)


def _first_function_expression(ast: JsScript) -> JsFunctionExpression:
    return next(node for node in ast.walk() if isinstance(node, JsFunctionExpression))


_SMALL = 'var small = function () { var y = 1; y = y + 1; return y; };'


def _making_small_return_zero(ast: JsScript) -> Callable[[], None]:
    small = declarator_named(ast, 'small').init
    assert isinstance(small, JsFunctionExpression)
    return lambda: body_replaced(small, 'var y = 1; return 0;')


def _calling_its_own_function(k: int) -> str:
    return F'function f{k}() {{ return use({k}); }} f{k}();'


def _literal_of(ast: JsScript, name: str) -> Node:
    literal = declarator_named(ast, name).init
    assert isinstance(literal, JsNumericLiteral)
    return literal


class TestALaterRunOfTheRemovalAfterAnEdit(TestBase):

    def _assertLeavesWhatARunFromScratchLeaves(self, source: str, edit: Callable[[JsScript], None]):
        ast = JsParser(source).parse()
        deobfuscate_with_only(ast, JsUnusedCodeRemoval)
        edit(ast)
        edited = JsSynthesizer().convert(ast)
        deobfuscate_with_only(ast, JsUnusedCodeRemoval)
        fresh = deobfuscate_with_only(JsParser(edited).parse(), JsUnusedCodeRemoval)
        self.assertNotEqual(JsSynthesizer().convert(ast), edited)
        self.assertEqual(JsSynthesizer().convert(ast), JsSynthesizer().convert(fresh))

    def test_a_top_level_function_is_removed_once_its_last_caller_stops_calling_it(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function g() { return 1; } function h() { return g(); } console.log(h());',
            lambda ast: body_replaced(function_named(ast, 'h'), 'return 2;'),
        )

    def test_a_script_variable_moves_into_the_one_function_left_reading_it_once_another_stops(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'var x; function f() { x = 1; return x; } function h() { return x; }'
            ' console.log(f(), h());',
            lambda ast: body_replaced(function_named(ast, 'h'), 'return 2;'),
        )

    def test_a_local_is_removed_once_the_function_nested_in_its_function_stops_reading_it(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function f() { var y = 1; function g() { return y; } return g() + 1; }'
            ' console.log(f());',
            lambda ast: body_replaced(function_named(ast, 'g'), 'return 0;'),
        )

    def test_a_return_goes_once_every_call_of_its_function_comes_to_throw_its_value_away(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            "(function () { function f() { console.log('f'); var t = 2; return t; }"
            ' function h() { var v = f(); console.log(v); } h(); })();',
            lambda ast: body_replaced(function_named(ast, 'h'), 'f(); console.log(1);'),
        )

    def test_a_repeated_store_on_the_global_object_goes_once_the_object_is_pristine(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function k() { window.r = 1; window.r = 1; }'
            ' function f() { window[String(Math.random())] = 1; }'
            ' f(); k(); console.log(r);',
            lambda ast: body_replaced(function_named(ast, 'f'), ''),
        )

    def test_a_function_declared_in_a_function_is_removed_once_a_method_inside_stops_spelling_its_name(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function outer() { function g() { return 1; }'
            ' var o = { m: function () { var p = { g: 2 }; return p.g; } }; return o; }'
            ' console.log(outer());',
            lambda ast: body_replaced(_first_function_expression(ast), 'return 2;'),
        )

    def test_a_top_level_function_is_removed_once_a_method_stops_spelling_its_name(self):
        self._assertLeavesWhatARunFromScratchLeaves(
            'function g() { return 1; }'
            ' var o = { m: function () { var p = { g: 2 }; return p.g; } }; console.log(o);',
            lambda ast: body_replaced(_first_function_expression(ast), 'return 2;'),
        )

    @staticmethod
    def _big(size: int) -> str:
        body = ' '.join(F'var x{k} = {k}; x{k} = x{k} + 1; use(x{k});' for k in range(size))
        return (
            'function shown() { console.log(0); } shown();'
            F' var big = function () {{ {body} }}; big();'
        )

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'{self._big(size)} {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsUnusedCodeRemoval,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_a_later_run_nothing_for_a_function_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'{self._big(size)} var flag = 1; console.log(flag);',
                lambda ast: functools.partial(value_set, _literal_of(ast, 'flag'), 'value', 2.0),
                JsUnusedCodeRemoval,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @opportunity
    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_the_functions_beside_it_in_a_function_however_many(self):
        def work(count: int) -> int:
            others = ' '.join(_calling_its_own_function(k) for k in range(count))
            return lines_of_a_later_run(
                F'(function () {{ {others} {_SMALL} console.log(small()); }})();',
                _making_small_return_zero,
                JsUnusedCodeRemoval,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @pytest.mark.exhaustive
    @skipped_without_pin
    def test_an_edit_in_a_function_nested_in_another_costs_a_later_run_work_linear_in_the_blocks_of_the_other(self):
        def work(count: int) -> int:
            blocks = ' '.join(
                F'if (use({k})) {{ var a{k} = use({k}); use(a{k}); }}' for k in range(count)
            )
            return lines_of_a_later_run(
                F'function outer() {{ {blocks} {_SMALL} return small(); }} console.log(outer());',
                _making_small_return_zero,
                JsUnusedCodeRemoval,
            )

        self.assertWorkGrowsLinearly(work, 100)

    @opportunity
    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_the_functions_beside_it_however_many(self):
        def work(count: int) -> int:
            others = ' '.join(_calling_its_own_function(k) for k in range(count))
            return lines_of_a_later_run(
                F'{others} {_SMALL} console.log(small());',
                _making_small_return_zero,
                JsUnusedCodeRemoval,
            )

        self.assertWorkDoesNotGrow(work, 10)


class TestADeadReadThroughANameHoldingTheGlobalObject(KeptAnalysisTest):

    @staticmethod
    def _removed(source: str) -> str:
        return JsSynthesizer().convert(deobfuscate_with_only(JsParser(source).parse(), JsUnusedCodeRemoval))

    def test_it_goes_where_a_loop_reads_the_name_the_code_before_the_loop_sets(self):
        self.assertEqual(
            'while (h()) {\n  console.log(1);\n}',
            self._removed('var g = globalThis; while (h()) { var s = g.Math; console.log(1); }'),
        )

    def test_it_stays_where_a_function_called_before_the_name_is_set_reads_it(self):
        self.assertIn(
            'g.Math',
            self._removed('function f() { var s = g.Math; return 1; } console.log(f()); var g = globalThis;'),
        )


A_CALL_THROUGH_A_NAME_A_STORE_UNDER_A_RUNTIME_KEY_MAY_REPLACE_FIRST = {
    'the name the call reads': (
        "var n = 0; function g() {} globalThis[process.argv.length > 99 ? 'z' : 'g'] = function () { n = 1; };"
        ' g(); console.log(n);'
    ),
    'a name the callee reads': (
        "var n = 0; function g() {} function f() { g(); } globalThis[process.argv.length > 99 ? 'z' : 'g'] ="
        ' function () { n = 1; }; f(); console.log(n);'
    ),
}

A_CALL_THROUGH_A_NAME_A_TEXT_NOTHING_DECIDES_MAY_REPLACE_FIRST = {
    'an async callee reading the name once it resumed': (
        'var n = 0; var g = function () {}; async function f() { await 0; g(); } f();'
        " eval(process.argv.slice(99) + 'g = function () { n = 1; }');"
        ' setTimeout(function () { console.log(n); }, 0);'
    ),
    'a callee a function calls': (
        "var n = 0; var g = function () {}; eval(process.argv.slice(99) + 'g = function () { n = 1; }');"
        ' (function () { var t; function f() { g(); } t = f(); return 1; })(); console.log(n);'
    ),
}


@requires_node
class TestACallThroughANameCodeItCannotReadMayReplaceFirstStays(TestBase):

    def test_a_store_under_a_runtime_key_under_either_model(self):
        for label, source in A_CALL_THROUGH_A_NAME_A_STORE_UNDER_A_RUNTIME_KEY_MAY_REPLACE_FIRST.items():
            with self.subTest(label):
                self.assertEqual(
                    {strict: host_behavior(folded(source, strict=strict)) for strict in (False, True)},
                    {strict: host_behavior(source) for strict in (False, True)},
                )

    def test_a_text_nothing_decides_under_the_suspecting_model(self):
        for label, source in A_CALL_THROUGH_A_NAME_A_TEXT_NOTHING_DECIDES_MAY_REPLACE_FIRST.items():
            with self.subTest(label):
                self.assertEqual(host_behavior(folded(source, strict=True)), host_behavior(source))


A_DEAD_ASSIGNMENT_TO_A_DEAD_ZONE_READER = {
    a_program("""
        function f() { return this && q; }
        var x;
        x = f();
        let q = 1;
        console.log(2);
    """): ('', 'ReferenceError'),
    a_program("""
        function f() { return this && q; }
        var x;
        x = [f()];
        let q = 1;
        console.log(2);
    """): ('', 'ReferenceError'),
    a_program("""
        function g() { return this && q; }
        function f() { return g(); }
        var x;
        x = f();
        let q = 1;
        console.log(2);
    """): ('', 'ReferenceError'),
}


@requires_node
class TestADeadAssignmentToADeadZoneReaderStillThrows(TestBase):

    def test_a_dead_assignment_call_to_a_dead_zone_reader_still_throws(self):
        rows = A_DEAD_ASSIGNMENT_TO_A_DEAD_ZONE_READER
        self.assertEqual(
            {source: before_and_after(source) for source in rows},
            {source: (answer, answer) for source, answer in rows.items()},
        )


@requires_node
class TestTheSuspectingModelKeepsACallOfAFunctionCallingANameATextNothingDecidesMayReplace(TestBase):

    def test_a_call_with_an_effect_stays(self):
        source = (
            'var n = 0; var g = function () {}; function f() { g(); }'
            " eval(process.argv.slice(99) + 'g = function () { n = 1; }'); f(); console.log(n);"
        )
        self.assertEqual(host_behavior(folded(source)), host_behavior(source))


class TestACallThroughANameCodeItCannotReadMayReplaceOnlyLaterFolds(TestBase):

    def test_a_decoder_called_before_a_trailing_eval_of_an_alias_folds_under_either_model(self):
        source = (
            "var e = eval; function dec(s) { return s.split('').reverse().join(''); }"
            " console.log(dec('cba')); e(process.argv.slice(99) + '');"
        )
        expected = printed(
            """
            var e = eval;
            function dec(s) {
              return s.split('').reverse().join('');
            }
            console.log('abc');
            e(process.argv.slice(99) + '');
            """
        )
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: expected, True: expected},
        )
