from __future__ import annotations

import inspect

from unittest import mock

from test import TestBase, lines_executed
from test.lib.scripts import a_program
from test.lib.scripts.guard import guarding
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_program_still_prints,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import behavior, requires_node
from test.lib.scripts.js.run import deobfuscate_source

from refinery.lib.scripts.js.deobfuscation.restunpack import JsRestArrayUnpacking
from refinery.lib.scripts.js.options import ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.modelcache import ModelCacheBase


class _UnpackingTest(TestJsDeobfuscator):

    def _demask(self, source: str) -> str:
        return self._run_transformer(source, JsRestArrayUnpacking)


def _masked_functions(count: int) -> str:
    return '\n'.join(
        F'var C{k} = function (...m{k}) {{ m{k}.length = 1; this.capacity = m{k}[0]; this.length = 0; }};'
        F' SINK(new C{k}({k}));'
        for k in range(count)
    )


class TestUnpackingEveryMaskedFunction(TestBase):

    def test_every_masked_function_is_unpacked_reading_each_model_for_its_own_tree(self):
        root = JsParser(_masked_functions(2)).parse()
        with guarding():
            JsRestArrayUnpacking().visit(root)
        self.assertNotIn('...', JsSynthesizer().convert(root))

    def test_the_work_grows_linearly_with_the_masked_functions_and_leaves_no_rest_parameter(self):
        def work(count: int) -> int:
            root = JsParser(_masked_functions(count)).parse()
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                done = lines_executed(lambda: JsRestArrayUnpacking().visit(root))
            self.assertNotIn('...', JsSynthesizer().convert(root))
            return done

        self.assertWorkGrowsLinearly(work, 5)


class TestVariableDemasking(_UnpackingTest):

    def test_simple_two_params(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(p0, p1) {
                  return p0 + p1;
                };
                """
            ),
            self._demask('var f = function(...s) { s.length = 2; return s[0] + s[1]; }'),
        )

    def test_simple_zero_params_with_locals(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function() {
                  var v0;
                  v0 = 10;
                  return v0;
                };
                """
            ),
            self._demask('var f = function(...s) { s.length = 0; s.a = 10; return s.a; }'),
        )

    def test_simple_negative_keys(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(p0) {
                  var v0;
                  v0 = p0 + 1;
                  return v0;
                };
                """
            ),
            self._demask(
                'var f = function(...s) { s.length = 1; s[-42] = s[0] + 1; return s[-42]; }'
            ),
        )

    def test_a_stack_an_object_holds_is_not_the_rest_parameter(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var NS = {};
                NS.fn = function(...r) {
                  NS.F.stk.length = 1;
                  return NS.F.stk[0] * 2;
                };
                """
            ),
            self._demask(
                'var NS = {}; NS.fn = function(...r) { NS.F.stk.length = 1; return NS.F.stk[0] * 2; }'
            ),
        )

    def test_skips_unresolvable_access(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(...s) {
                  s.length = 1;
                  return s[x];
                };
                """
            ),
            self._demask('var f = function(...s) { s.length = 1; return s[x]; }'),
        )

    def test_skips_rest_param_aliased(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(...s) {
                  s.length = 1;
                  foo(s);
                  return s[0];
                };
                """
            ),
            self._demask('var f = function(...s) { s.length = 1; foo(s); return s[0]; }'),
        )

    def test_nested_function_unpacked_in_own_scope(self):
        source = inspect.cleandoc(
            """
            var outer = function(...s) {
              s.length = 1;
              s.x = function(...t) { t.length = 0; t.a = 5; return t.a; };
              return s[0] + s.x();
            }
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var outer = function(p0) {
                  var v0;
                  v0 = function() {
                    var v0;
                    v0 = 5;
                    return v0;
                  };
                  return p0 + v0();
                };
                """
            ),
            self._demask(source),
        )

    def test_a_nested_function_reading_the_rest_array_around_it_reads_the_outer_parameter_after_both_are_unpacked(self):
        source = inspect.cleandoc(
            """
            var outer = function(...s) {
              s.length = 1;
              s.x = function(...t) { t.length = 1; t.a = t[0] + s[0]; return t.a; };
              return s.x(2);
            };
            """
        )
        self.assertEqual(
            inspect.cleandoc(
                """
                var outer = function(p1) {
                  var v1;
                  v1 = function(...[p0]) {
                    var v0;
                    v0 = p0 + p1;
                    return v0;
                  };
                  return v1(2);
                };
                """
            ),
            self._demask(source),
        )

    def test_frame_qualified_missing_accesses_skipped(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(...r) {
                  A.B.C.length = 2;
                  return A.X.C[0];
                };
                """
            ),
            self._demask('var f = function(...r) { A.B.C.length = 2; return A.X.C[0]; }'),
        )

    def test_unpacks_a_rest_array_a_closure_reads(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(p0) {
                  var g = function() {
                    return p0 + 1;
                  };
                  return p0 + g();
                };
                """
            ),
            self._demask('var f = function(...s) { s.length = 1; var g = function() { return s[0] + 1; }; return s[0] + g(); }'),
        )

    def test_keeps_a_rest_array_a_closure_reads_before_the_truncation(self):
        source = inspect.cleandoc(
            """
            var f = function(...s) {
              var g = function() {
                return s[1];
              };
              var early = g();
              s.length = 1;
              return early + s[0];
            };
            """
        )
        self.assertEqual(source, self._demask(source))

    def test_keeps_a_rest_array_a_var_declares_again(self):
        source = inspect.cleandoc(
            """
            var f = function(...s) {
              s.length = 1;
              var a = s[0];
              var s = [9];
              return a + s[0];
            };
            """
        )
        self.assertEqual(source, self._demask(source))

    def test_keeps_a_rest_array_with_a_deleted_slot(self):
        source = inspect.cleandoc(
            """
            var f = function(...s) {
              s.length = 0;
              s[0] = 1;
              delete s[0];
              return s[0];
            };
            """
        )
        self.assertEqual(source, self._demask(source))

    def test_keeps_a_rest_array_whose_inherited_method_is_called(self):
        source = inspect.cleandoc(
            """
            var f = function(...s) {
              s.length = 0;
              s[0] = 7;
              s.push(8);
              return s[1];
            };
            """
        )
        self.assertEqual(source, self._demask(source))

    def test_keeps_a_rest_array_whose_length_is_read_through_a_computed_key(self):
        source = inspect.cleandoc(
            """
            var f = function(...s) {
              s.length = 1;
              return s[0] + s["length"];
            };
            """
        )
        self.assertEqual(source, self._demask(source))

    def test_keeps_a_rest_array_whose_parameter_slot_is_called_with_it_as_receiver(self):
        source = inspect.cleandoc(
            """
            var f = function(...s) {
              s.length = 1;
              return s[0]();
            };
            """
        )
        self.assertEqual(source, self._demask(source))

    def test_unpacks_a_local_slot_called_with_the_array_as_receiver_that_holds_a_function_reading_none(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function() {
                  var v0;
                  v0 = function() {
                    return 1;
                  };
                  return v0();
                };
                """
            ),
            self._demask('var f = function(...s) { s.length = 0; s[3] = function() { return 1; }; return s[3](); }'),
        )

    def test_keeps_a_rest_array_whose_local_slot_called_with_it_as_receiver_holds_a_function_reading_it(self):
        source = inspect.cleandoc(
            """
            var f = function(...s) {
              s.length = 0;
              s[3] = function() {
                return this.length;
              };
              return s[3]();
            };
            """
        )
        self.assertEqual(source, self._demask(source))

    def test_skips_rest_param_named_by_eval(self):
        source = inspect.cleandoc(
            """
            var f = function(...s) {
              s.length = 1;
              eval("s[2] = 9");
              return s[0];
            };
            """
        )
        self.assertEqual(source, self._demask(source))

    _REST_LENGTH_BEFORE_AN_UNRELATED_ONE = inspect.cleandoc(
        """
        var f = function(...s) {
          s.length = LENGTH;
          NS.F.stk.length = 1;
          return NS.F.stk[0] + s[0];
        };
        """
    )
    """
    A rest array whose own truncation is written first and an unrelated chain whose length is
    written after it, with the count the pass reads left open. The second statement is a truncation
    of a shape this pass does accept, so it is what a match that gives up on the first one lands on.
    """

    def _rest_length_before_an_unrelated_one(self, length: str) -> str:
        return self._REST_LENGTH_BEFORE_AN_UNRELATED_ONE.replace('LENGTH', length)

    def test_binds_the_first_length_written_to_the_rest_array(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(p0, p1) {
                  NS.F.stk.length = 1;
                  return NS.F.stk[0] + p0;
                };
                """
            ),
            self._demask(self._rest_length_before_an_unrelated_one('2')),
        )

    def test_skips_oversized_truncation_without_binding_a_later_length_assignment(self):
        source = self._rest_length_before_an_unrelated_one('1000000')
        self.assertEqual(source, self._demask(source))

    def test_skips_negative_truncation_without_binding_a_later_length_assignment(self):
        source = self._rest_length_before_an_unrelated_one('-1')
        self.assertEqual(source, self._demask(source))

    def test_skips_fractional_truncation_without_binding_a_later_length_assignment(self):
        source = self._rest_length_before_an_unrelated_one('1.5')
        self.assertEqual(source, self._demask(source))

    def test_skips_unreadable_truncation_without_binding_a_later_length_assignment(self):
        source = self._rest_length_before_an_unrelated_one('n')
        self.assertEqual(source, self._demask(source))

    def test_skips_oversized_frame_truncation_without_binding_a_later_length_assignment(self):
        source = inspect.cleandoc(
            """
            var g = function(...r) {
              NS.F.stk.length = 1000000;
              OT.G.buf.length = 1;
              return OT.G.buf[0];
            };
            """
        )
        self.assertEqual(source, self._demask(source))


class TestStackKeysThatOnlyLookLikeIndices(_UnpackingTest):

    def test_an_arabic_indic_digit_names_a_property_and_not_a_parameter(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(p0, p1, p2) {
                  var v0;
                  v0 = 9;
                  return p2 + v0;
                };
                """
            ),
            self._demask(
                'var f = function(...s) {'
                " s.length = 3; s['٢'] = 9; return s[2] + s['٢']; };"
            ),
        )

    def test_a_superscript_two_names_a_property_and_does_not_end_the_pass(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(p0) {
                  var v0;
                  v0 = 9;
                  return p0 + v0;
                };
                """
            ),
            self._demask(
                'var f = function(...s) {'
                " s.length = 1; s['²'] = 9; return s[0] + s['²']; };"
            ),
        )

    def test_a_leading_zero_names_a_property_and_not_the_index_its_digits_spell(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(p0, p1) {
                  var v0;
                  v0 = 9;
                  return p1 + v0;
                };
                """
            ),
            self._demask(
                'var f = function(...s) {'
                " s.length = 2; s['01'] = 9; return s[1] + s['01']; };"
            ),
        )


#: A sloppy program whose rest parameter would become a list of plain names, mapped to that rewrite,
#: to the rest pattern the pass writes instead, to what Node prints for the program and to what it
#: prints for the rewrite. The `arguments` object of a function with a rest parameter holds a copy
#: of the call's arguments, while that of a sloppy function with plain names aliases its parameters,
#: so a write under one name is read back under the other.
_A_REWRITE_THE_ARGUMENTS_OBJECT_WOULD_OBSERVE: dict[str, tuple[str, str, str, str]] = {
    'function f(...s) { s.length = 1; s[0] = 9; return arguments[0]; } console.log(f(3));': (
        'function f(p0) { p0 = 9; return arguments[0]; } console.log(f(3));',
        inspect.cleandoc(
            """
            function f(...[p0]) {
              p0 = 9;
              return arguments[0];
            }
            console.log(f(3));
            """
        ),
        '3\n',
        '9\n',
    ),
    'function f(...s) { s.length = 1; arguments[0] = 9; return s[0]; } console.log(f(3));': (
        'function f(p0) { arguments[0] = 9; return p0; } console.log(f(3));',
        inspect.cleandoc(
            """
            function f(...[p0]) {
              arguments[0] = 9;
              return p0;
            }
            console.log(f(3));
            """
        ),
        '3\n',
        '9\n',
    ),
    'function f(...s) { s.length = 2; s[1] = 9; return arguments[1]; } console.log(f(3, 4));': (
        'function f(p0, p1) { p1 = 9; return arguments[1]; } console.log(f(3, 4));',
        inspect.cleandoc(
            """
            function f(...[p0, p1]) {
              p1 = 9;
              return arguments[1];
            }
            console.log(f(3, 4));
            """
        ),
        '4\n',
        '9\n',
    ),
    'function f(...s) { s.length = 1; var b = arguments; s[0] = 9; return b[0]; }'
    ' console.log(f(3));': (
        'function f(p0) { var b = arguments; p0 = 9; return b[0]; } console.log(f(3));',
        inspect.cleandoc(
            """
            function f(...[p0]) {
              var b = arguments;
              p0 = 9;
              return b[0];
            }
            console.log(f(3));
            """
        ),
        '3\n',
        '9\n',
    ),
    'function g(x) { return x[0]; }'
    ' function f(...s) { s.length = 1; s[0] = 9; return g(arguments); } console.log(f(3));': (
        'function g(x) { return x[0]; }'
        ' function f(p0) { p0 = 9; return g(arguments); } console.log(f(3));',
        inspect.cleandoc(
            """
            function g(x) {
              return x[0];
            }
            function f(...[p0]) {
              p0 = 9;
              return g(arguments);
            }
            console.log(f(3));
            """
        ),
        '3\n',
        '9\n',
    ),
    'function f(...s) { s.length = 1; s[0] = 9; return [...arguments][0]; } console.log(f(3));': (
        'function f(p0) { p0 = 9; return [...arguments][0]; } console.log(f(3));',
        inspect.cleandoc(
            """
            function f(...[p0]) {
              p0 = 9;
              return [...arguments][0];
            }
            console.log(f(3));
            """
        ),
        '3\n',
        '9\n',
    ),
    'function f(...s) { s.length = 1; s[0] = 9; return (() => arguments[0])(); }'
    ' console.log(f(3));': (
        'function f(p0) { p0 = 9; return (() => arguments[0])(); } console.log(f(3));',
        inspect.cleandoc(
            """
            function f(...[p0]) {
              p0 = 9;
              return (() => arguments[0])();
            }
            console.log(f(3));
            """
        ),
        '3\n',
        '9\n',
    ),
}

#: In each function no element of an `arguments` object can alias a parameter: the function is
#: strict, reads no `arguments` object of its own, or is left with no parameter.
_A_REST_ARRAY_THE_PASS_UNPACKS: dict[str, tuple[str, str]] = {
    "'use strict';"
    ' function f(...s) { s.length = 1; s[0] = 9; return arguments[0] + s[0]; }'
    ' console.log(f(3));': (
        inspect.cleandoc(
            """
            'use strict';
            function f(p0) {
              p0 = 9;
              return arguments[0] + p0;
            }
            console.log(f(3));
            """
        ),
        '12\n',
    ),
    "function o() { 'use strict';"
    ' function f(...s) { s.length = 1; s[0] = 9; return arguments[0] + s[0]; }'
    ' return f(3); } console.log(o());': (
        inspect.cleandoc(
            """
            function o() {
              'use strict';
              function f(p0) {
                p0 = 9;
                return arguments[0] + p0;
              }
              return f(3);
            }
            console.log(o());
            """
        ),
        '12\n',
    ),
    'class C { m(...s) { s.length = 1; s[0] = 9; return arguments[0] + s[0]; } }'
    ' console.log(new C().m(3));': (
        inspect.cleandoc(
            """
            class C {
              m(...[p0]) {
                p0 = 9;
                return arguments[0] + p0;
              }
            }
            console.log(new C().m(3));
            """
        ),
        '12\n',
    ),
    'function f(...s) { s.length = 1; s[0] = 9;'
    ' return (function () { return arguments[0]; })(7) + s[0]; } console.log(f(3));': (
        inspect.cleandoc(
            """
            function f(p0) {
              p0 = 9;
              return (function() {
                return arguments[0];
              })(7) + p0;
            }
            console.log(f(3));
            """
        ),
        '16\n',
    ),
    'function f(...s) { s.length = 0; s.a = arguments[0]; return s.a; } console.log(f(3));': (
        inspect.cleandoc(
            """
            function f() {
              var v0;
              v0 = arguments[0];
              return v0;
            }
            console.log(f(3));
            """
        ),
        '3\n',
    ),
    'function f(...s) { s.length = 1; var argumentsx = [7]; s[0] = 9;'
    ' return argumentsx[0] + s[0]; } console.log(f(3));': (
        inspect.cleandoc(
            """
            function f(p0) {
              var argumentsx = [7];
              p0 = 9;
              return argumentsx[0] + p0;
            }
            console.log(f(3));
            """
        ),
        '16\n',
    ),
    'function f(...s) { s.length = 2; return s[0] + s[1]; } console.log(f(3, 4));': (
        inspect.cleandoc(
            """
            function f(p0, p1) {
              return p0 + p1;
            }
            console.log(f(3, 4));
            """
        ),
        '7\n',
    ),
    'function f(...s) { s.length = 2; s.t = s[0] * s[1]; return s.t; } console.log(f(3, 4));': (
        inspect.cleandoc(
            """
            function f(p0, p1) {
              var v0;
              v0 = p0 * p1;
              return v0;
            }
            console.log(f(3, 4));
            """
        ),
        '12\n',
    ),
}


class TestARestParameterTheArgumentsObjectWouldObserve(_UnpackingTest):

    def test_the_pass_keeps_the_names_inside_a_rest_pattern(self):
        rows = _A_REWRITE_THE_ARGUMENTS_OBJECT_WOULD_OBSERVE
        self.assertEqual(
            {source: self._demask(source) for source in rows},
            {source: written for source, (_, written, _, _) in rows.items()},
        )

    @requires_node
    def test_node_reads_the_plain_names_differently_and_the_rest_pattern_alike(self):
        rows = _A_REWRITE_THE_ARGUMENTS_OBJECT_WOULD_OBSERVE
        self.assertEqual(
            {
                source: (behavior(source), behavior(plain), behavior(self._demask(source)))
                for source, (plain, _, _, _) in rows.items()
            },
            {
                source: ((kept, None), (changed, None), (kept, None))
                for source, (_, _, kept, changed) in rows.items()
            },
        )


class TestARestArrayThePassUnpacks(_UnpackingTest):

    def test_the_rest_parameter_becomes_the_named_list_the_row_records(self):
        rows = _A_REST_ARRAY_THE_PASS_UNPACKS
        self.assertEqual(
            {source: self._demask(source) for source in rows},
            {source: unpacked for source, (unpacked, _) in rows.items()},
        )

    @requires_node
    def test_node_prints_the_same_before_and_after_the_unpacking(self):
        rows = _A_REST_ARRAY_THE_PASS_UNPACKS
        self.assertEqual(
            {
                source: (behavior(source), behavior(self._demask(source)))
                for source in rows
            },
            {
                source: ((printed, None), (printed, None))
                for source, (_, printed) in rows.items()
            },
        )


class TestABodyThatOpensWithADirective(_UnpackingTest):
    """
    A body under a rest parameter may not open with `'use strict'`, so the program the pass is given
    is a `SyntaxError`, and only the unpacked function can tell Node which mode it runs in.
    """

    A_BODY_DECLARING_STRICT_MODE = inspect.cleandoc("""
        var f = function (...s) { 'use strict'; s.length = 1; s.a = 1; leaked = s.a; return s[0] + s.a; };
        try { console.log(f(1)); } catch (e) { console.log(e.name); }
    """)

    def test_the_directive_still_opens_the_unpacked_body(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(p0) {
                  'use asm';
                  var v0;
                  v0 = 10;
                  return p0 + v0;
                };
                """
            ),
            self._demask(
                "var f = function (...s) { 'use asm'; s.length = 1; s.a = 10; return s[0] + s.a; };"
            ),
        )

    def test_the_unpacked_function_declares_the_mode_the_directive_declares(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                var f = function(p0) {
                  'use strict';
                  var v0;
                  v0 = 1;
                  leaked = v0;
                  return p0 + v0;
                };
                try {
                  console.log(f(1));
                } catch (e) {
                  console.log(e.name);
                }
                """
            ),
            self._demask(self.A_BODY_DECLARING_STRICT_MODE),
        )

    @requires_node
    def test_node_runs_the_unpacked_function_strict(self):
        self.assertEqual(
            ('ReferenceError\n', None),
            behavior(self._demask(self.A_BODY_DECLARING_STRICT_MODE)),
        )


_A_REST_ARRAY_NAMED_BEYOND_ITS_OWN_BODY = {
    a_program("""
        function f(...m) { m.length = 0; m[3] = function () { return m[4]; }; m[4] = "v"; return m[3](); }
        console.log(f());
    """): 'v\n',
    a_program("""
        function f(...m) { m.length = 1; var set = function (x) { m[0] = x; }; set(m[0] + 1); return m[0]; }
        console.log(f(4));
    """): '5\n',
    a_program("""
        function f(...m) { m.length = 0; m[0] = 1; delete m[0]; return m[0]; }
        console.log(f());
    """): 'undefined\n',
    a_program("""
        function f(...a) { a.length = 0; a[0] = 1; var g = function (a) { return a[0]; }; return g([5]) + a[0]; }
        console.log(f());
    """): '6\n',
    a_program("""
        function f(...a) { a.length = 0; a[0] = 1; return function () { return eval("a[0]"); }(); }
        console.log(f());
    """): '1\n',
    a_program("""
        function f(...a) { a.length = 0; a[0] = 1; var o = { a: [7] }; with (o) { return a[0]; } }
        console.log(f());
    """): '7\n',
    a_program("""
        function f(...m) { m.length = 1; return function () { return m[0]; }; }
        var x = f(1), y = f(2);
        console.log(x(), y());
    """): '1 2\n',
    a_program("""
        function f(...m) { m.length = 0; m[1] = 2; var g = function () { var v0 = 9; return v0 + m[1]; }; return g(); }
        console.log(f());
    """): '11\n',
    a_program("""
        function f(...m) { m.length = 0; m[0] = 7; var g = function () { return m["length"]; }; return g(); }
        console.log(f());
    """): '1\n',
    a_program("""
        function f(...m) { m.length = 0; m[0] = 7; m.push(8); return m[1]; }
        console.log(f());
    """): '8\n',
    a_program("""
        function f(...m) { m.length = 0; m[0] = 7; var g = function () { m.push(8); }; g(); return m[1]; }
        console.log(f());
    """): '8\n',
    a_program("""
        function f(...m) { m.length = 0; m[0] = 7; m[1] = 8; var g = function () { return m.join("-"); }; return g(); }
        console.log(f());
    """): '7-8\n',
    a_program("""
        function run(...m) { m.length = 1; var call = function () { return m[0](); }; return call(); }
        console.log(run(function () { return Array.isArray(this); }));
    """): 'true\n',
    a_program("""
        function run(...m) { m.length = 1; return m[0](); }
        console.log(run(function () { return Array.isArray(this); }));
    """): 'true\n',
    a_program("""
        function f(...m) { var g = function () { return m[1]; }; var early = g(); m.length = 1; return early + m[0]; }
        console.log(f("a", "b"));
    """): 'ba\n',
    a_program("""
        function f(...m) { var early = g(); m.length = 1; return early + m[0]; function g() { return m[1]; } }
        console.log(f("a", "b"));
    """): 'ba\n',
    a_program("""
        function f(...m) { var early = m[1]; m.length = 1; return early + m[0]; }
        console.log(f("a", "b"));
    """): 'ba\n',
    a_program("""
        function f(...m) { m.length = 1; var a = m[0]; var m = [9]; return a + m[0]; }
        console.log(f(1));
    """): '10\n',
}


@requires_node
class TestARestArrayNamedBeyondItsOwnBody(_UnpackingTest):

    def test_node_prints_the_same_before_and_after_the_unpacking(self):
        rows = _A_REST_ARRAY_NAMED_BEYOND_ITS_OWN_BODY
        self.assertEqual(
            {source: (behavior(source), behavior(self._demask(source))) for source in rows},
            {source: ((printed, None), (printed, None)) for source, printed in rows.items()},
        )


_A_REST_ARRAY_AN_OBJECT_HOLDS = {
    a_program("""
        function h(o) { o.k[0] = 10; }
        function f(...r) { var j = {}; j["k"] = r; j.k.length = 2; h(j); return j.k[0] + j.k[1]; }
        console.log(f(1, 2));
    """): '12\n',
    a_program("""
        function f(...r) {
          var j = {}; j["k"] = r; j.k.length = 2; console.log(j.k.join()); return j.k[0] + j.k[1];
        }
        console.log(f(1, 2, 3));
    """): '1,2\n3\n',
    a_program("""
        function h(o, i) { return o.k[i]; }
        function f(...r) { var j = {}; j["k"] = r; j.k.length = 2; return h(j, 1) + j.k[0]; }
        console.log(f(1, 2));
    """): '3\n',
}


class TestARestArrayAnObjectHoldsIsNotTheRestParameter(_UnpackingTest):

    def test_a_truncation_written_on_an_object_holding_the_rest_array_is_left_alone(self):
        source = inspect.cleandoc(
            """
            var f = function(...r) {
              var j = {};
              j.k = r;
              j.k.length = 2;
              return j.k[0] + j.k[1];
            };
            """
        )
        self.assertEqual(source, self._demask(source))

    @requires_node
    def test_node_prints_the_same_before_and_after_the_deobfuscation(self):
        rows = _A_REST_ARRAY_AN_OBJECT_HOLDS
        deobfuscated = {
            source: deobfuscate_source(source, execution=ExecutionModel.commonjs) for source in rows
        }
        self.assertEqual(
            {source: (behavior(source), behavior(deobfuscated[source])) for source in rows},
            {source: ((printed, None), (printed, None)) for source, printed in rows.items()},
        )


A_STACK_REACHED_THROUGH_A_QUALIFIED_NAME = {
    a_program("""
        var NS = { F: {} };
        function f(...r) { NS.F.stk.length = 1; return NS.F.stk[0] * 2; }
        NS.F.stk = [5];
        console.log(f());
    """): '10\n',

    a_program("""
        var NS = { F: { stk: [5] } };
        function f(...r) { NS.F.stk.length = 1; return NS.F.stk[0] * 2; }
        console.log(f(3));
    """): '10\n',

    a_program("""
        var NS = { stk: [5] };
        function f(...r) { NS.stk.length = 1; return NS.stk[0] * 2; }
        console.log(f(3));
    """): '10\n',

    a_program("""
        var NS = { F: { stk: [5, 7] } };
        function f(...r) { NS.F.stk.length = 2; return NS.F.stk[0] + NS.F.stk[1]; }
        console.log(f());
    """): '12\n',

    a_program("""
        var NS = { F: { stk: [5] } };
        function f(...r) { NS.F.stk.length = 1; return NS.F.stk[0] * 2; }
        console.log(f() + f());
    """): '20\n',

    a_program("""
        var NS = { F: { stk: [5] } };
        function f(...r) { NS.F.stk.length = 1; NS.F.stk[0] = NS.F.stk[0] + 1; }
        f();
        console.log(NS.F.stk[0]);
    """): '6\n',
}


A_QUALIFIED_STACK_KEY_THAT_NAMES_NO_PARAMETER = {
    a_program("""
        'use strict';
        var NS = { F: { stk: [] } };
        function f(...r) { NS.F.stk.length = 0; NS.F.stk.a = 3; return NS.F.stk.a; }
        console.log(f());
    """): '3\n',

    a_program("""
        'use strict';
        var NS = { F: { stk: [] } };
        function f(...r) { NS.F.stk.length = 0; NS.F.stk['zz'] = 3; return NS.F.stk['zz']; }
        console.log(f());
    """): '3\n',

    a_program("""
        'use strict';
        var NS = { F: { stk: [] } };
        function f(...r) { NS.F.stk.length = 0; NS.F.stk[-1] = 3; return NS.F.stk[-1]; }
        console.log(f());
    """): '3\n',

    a_program("""
        'use strict';
        var NS = { F: { stk: [] } };
        function f(...r) { NS.F.stk.length = 0; NS.F.stk['01'] = 3; return NS.F.stk['01']; }
        console.log(f());
    """): '3\n',

    a_program("""
        'use strict';
        var NS = { stk: [] };
        function f(...r) { NS.stk.length = 0; NS.stk.a = 3; return NS.stk.a; }
        console.log(f());
    """): '3\n',

    a_program("""
        'use strict';
        var NS = { F: { stk: [] } };
        function f(...r) { NS.F.stk.length = 0; NS.F.stk.a = 3; NS.F.stk.b = 4; return NS.F.stk.a * NS.F.stk.b; }
        console.log(f());
    """): '12\n',

    a_program("""
        'use strict';
        var NS = { F: { stk: [4] } };
        function f(...r) { NS.F.stk.length = 1; NS.F.stk.a = 3; return NS.F.stk[0] + NS.F.stk.a; }
        console.log(f(4));
    """): '7\n',

    a_program("""
        var NS = { F: { stk: [] } };
        function f(...r) { NS.F.stk.length = 0; NS.F.stk.a = 3; return NS.F.stk.a; }
        var before = Object.getOwnPropertyNames(globalThis).length;
        f();
        console.log(Object.getOwnPropertyNames(globalThis).length - before);
    """): '0\n',

    a_program("""
        var NS = { stk: [] };
        function f(...r) { NS.stk.length = 0; NS.stk.a = 3; return NS.stk.a; }
        var before = Object.getOwnPropertyNames(globalThis).length;
        f();
        console.log(Object.getOwnPropertyNames(globalThis).length - before);
    """): '0\n',
}


A_REST_ARRAY_READ_THROUGH_A_CHAIN_OF_MEMBERS = {
    'the rest array stored on a local object': Program(
        a_program("""
            var f = function (...a) {
              var s = { k: a };
              s.k.length = 2;
              return s.k[1](s.k[0]);
            };
            console.log(f(1, function () { return this.length; }));
            """),
        prints('2'),
        Reading.COMMONJS,
    ),
    'an array of another object': Program(
        a_program("""
            var s = { k: [] };
            var f = function (...a) {
              s.k.length = 2;
              return s.k[1](s.k[0]);
            };
            s.k[1] = function (x) { return x; };
            console.log(f(5, 6));
            """),
        prints('undefined'),
        Reading.COMMONJS,
    ),
}


@requires_node
class TestAStackHangingOffAnObjectIsNotTheArgumentsOfACall(TestBase):

    def test_the_elements_the_object_holds_survive_the_unpacking(self):
        each_program_still_prints(self, A_STACK_REACHED_THROUGH_A_QUALIFIED_NAME)


@requires_node
class TestAKeyOfAStackHangingOffAnObjectStaysAKeyOfTheStack(TestBase):

    def test_each_program_still_prints_what_it_prints(self):
        each_program_still_prints(self, A_QUALIFIED_STACK_KEY_THAT_NAMES_NO_PARAMETER)


@requires_node
class TestARestArrayIsUnpackedOnlyFromItsOwnName(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, A_REST_ARRAY_READ_THROUGH_A_CHAIN_OF_MEMBERS)

    def test_the_deobfuscation_prints_what_the_program_prints(self):
        each_program_still_prints_what_it_pins(self, A_REST_ARRAY_READ_THROUGH_A_CHAIN_OF_MEMBERS)


A_REST_ARRAY_UNPACKED_IN_A_FUNCTION_WHOSE_LENGTH_IS_READ = {
    'a rest array the masking writes': Program(
        a_program("""
            function add(...s) { s.length = 2; return s[0] + s[1]; }
            console.log(add.length, add(1, 2));
            """),
        prints('0 3'),
        Reading.COMMONJS,
    ),
    'a method of an object literal': Program(
        a_program("""
            var o = { m(...s) { s.length = 2; return s[0] * s[1]; } };
            console.log(o.m.length, o.m(3, 4));
            """),
        prints('0 12'),
        Reading.COMMONJS,
    ),
    'a function handed to a call': Program(
        a_program("""
            function arity(f) { return f.length; }
            console.log(arity(function (...s) { s.length = 1; return s[0]; }));
            """),
        prints('0'),
        Reading.COMMONJS,
    ),
    'a program replacing the iteration of arrays': Program(
        a_program("""
            Array.prototype[Symbol.iterator] = function* () { yield 42; };
            function add(...s) { s.length = 2; return s[0] + s[1]; }
            console.log(add.length, add(1, 2));
            """),
        prints('0 3'),
        Reading.COMMONJS,
    ),
}


A_REST_ARRAY_UNPACKED_IN_A_FUNCTION_READING_THE_CALLEE_OF_ITS_ARGUMENTS = {
    'no parameter left': Program(
        a_program("""
            function f(...s) {
              s.length = 0;
              try { arguments.callee; return 'read'; } catch (e) { return 'threw'; }
            }
            console.log(f());
            """),
        prints('threw'),
        Reading.COMMONJS,
    ),
    'one parameter left': Program(
        a_program("""
            function f(...s) {
              s.length = 1;
              try { arguments.callee; return s[0]; } catch (e) { return 'threw'; }
            }
            console.log(f(1));
            """),
        prints('threw'),
        Reading.COMMONJS,
    ),
}


@requires_node
class TestARestArrayUnpackedInAFunctionWhoseLengthIsReadKeepsTheLength(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, A_REST_ARRAY_UNPACKED_IN_A_FUNCTION_WHOSE_LENGTH_IS_READ)

    def test_the_deobfuscation_prints_what_the_program_prints(self):
        each_program_still_prints_what_it_pins(self, A_REST_ARRAY_UNPACKED_IN_A_FUNCTION_WHOSE_LENGTH_IS_READ)


@requires_node
class TestARestArrayUnpackedInAFunctionReadingTheCalleeOfItsArguments(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, A_REST_ARRAY_UNPACKED_IN_A_FUNCTION_READING_THE_CALLEE_OF_ITS_ARGUMENTS)

    def test_the_deobfuscation_prints_what_the_program_prints(self):
        each_program_still_prints_what_it_pins(self, A_REST_ARRAY_UNPACKED_IN_A_FUNCTION_READING_THE_CALLEE_OF_ITS_ARGUMENTS)


class TestANestedRestArrayUnpackedBeforeItsHolder(TestBase):

    def test_the_deobfuscation_gives_the_function_only_called_its_plain_parameter(self):
        source = inspect.cleandoc(
            """
            var outer = function(...s) {
              s.length = 1;
              s.x = function(...t) { t.length = 1; t.a = t[0] + s[0]; return t.a; };
              return s.x(2);
            };
            console.log(outer(1));
            """
        )
        self.assertNotIn('...', deobfuscate_source(source))
