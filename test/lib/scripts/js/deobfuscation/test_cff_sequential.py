from __future__ import annotations

import inspect

from unittest import mock

from test import TestBase, lines_executed, opportunity, skipped_without_pin, wontfix
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import Reading, each_program_still_prints
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.printing import body_replaced, function_named, top_statement_replaced
from test.lib.scripts.js.run import (
    A_SMALL_FUNCTION,
    a_later_run_and_one_from_scratch,
    lines_of_a_later_run,
    making_small_return_zero,
)

from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.deobfuscation.cff import JsControlFlowUnflattening, sequential
from refinery.lib.scripts.js.deobfuscation.cff.sequential import _strip_trailing_flow
from refinery.lib.scripts.js.model import (
    JsBreakStatement,
    JsContinueStatement,
    JsExpressionStatement,
    JsIdentifier,
    JsSwitchStatement,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.modelcache import ModelCacheBase


class TestControlFlowUnflattening(TestJsDeobfuscator):

    def test_simple_sequence(self):
        source = inspect.cleandoc(
            """
            var _order = '1|0|2'['split']('|');
            var _idx = 0;
            while (true) {
              switch (_order[_idx++]) {
                case '0': var b = 2; continue;
                case '1': var a = 1; continue;
                case '2': var c = 3; continue;
              }
              break;
            }
            """
        )
        result = self._run_transformer(source, JsControlFlowUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            var a = 1;
            var b = 2;
            var c = 3;
            """
        ))

    def test_array_literal_order(self):
        source = inspect.cleandoc(
            """
            var _order = ['1', '0', '2'];
            var _idx = 0;
            while (true) {
              switch (_order[_idx++]) {
                case '0': var b = 2; continue;
                case '1': var a = 1; continue;
                case '2': var c = 3; continue;
              }
              break;
            }
            """
        )
        result = self._run_transformer(source, JsControlFlowUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            var a = 1;
            var b = 2;
            var c = 3;
            """
        ))

    def test_combined_order_counter_declaration(self):
        source = inspect.cleandoc(
            """
            var _order = ['1', '0', '2'], _idx = 0;
            while (true) {
              switch (_order[_idx++]) {
                case '0': var b = 2; continue;
                case '1': var a = 1; continue;
                case '2': var c = 3; continue;
              }
              break;
            }
            """
        )
        result = self._run_transformer(source, JsControlFlowUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            var a = 1;
            var b = 2;
            var c = 3;
            """
        ))

    def test_combined_declaration_preserves_sibling(self):
        source = inspect.cleandoc(
            """
            var keep = 9, _order = ['1', '0'], _idx = 0;
            while (true) {
              switch (_order[_idx++]) {
                case '0': var b = 2; continue;
                case '1': var a = 1; continue;
              }
              break;
            }
            """
        )
        result = self._run_transformer(source, JsControlFlowUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            var keep = 9;
            var a = 1;
            var b = 2;
            """
        ))

    _AN_ORDER_READ_ELSEWHERE = inspect.cleandoc(
        """
        var _order = ['1', '0'], n = _order.length, _idx = 0;
        while (true) {
          switch (_order[_idx++]) {
            case '0':
              var b = 2;
              continue;
            case '1':
              var a = 1;
              continue;
          }
          break;
        }
        """
    )

    _AN_ORDER_READ_ELSEWHERE_UNFLATTENED = inspect.cleandoc(
        """
        var _order = ['1', '0'], n = _order.length;
        var a = 1;
        var b = 2;
        """
    )

    def test_an_order_read_elsewhere_is_left_alone_or_kept_for_its_reader(self):
        source = self._AN_ORDER_READ_ELSEWHERE
        self.assertIn(
            self._run_transformer(source, JsControlFlowUnflattening),
            (source, self._AN_ORDER_READ_ELSEWHERE_UNFLATTENED),
        )

    @opportunity
    def test_an_order_read_elsewhere_is_unflattened_and_kept_for_its_reader(self):
        self.assertEqual(
            self._run_transformer(self._AN_ORDER_READ_ELSEWHERE, JsControlFlowUnflattening),
            self._AN_ORDER_READ_ELSEWHERE_UNFLATTENED,
        )

    _A_COUNTER_READ_IN_A_CASE = inspect.cleandoc(
        """
        var _order = ['1', '0'], _idx = 0;
        while (true) {
          switch (_order[_idx++]) {
            case '0':
              var b = 2;
              continue;
            case '1':
              var a = _idx;
              continue;
          }
          break;
        }
        """
    )

    _A_COUNTER_READ_IN_A_CASE_UNFLATTENED = inspect.cleandoc(
        """
        var a = 1;
        var b = 2;
        """
    )

    def test_a_counter_read_in_a_case_is_left_alone_or_read_as_its_value_there(self):
        source = self._A_COUNTER_READ_IN_A_CASE
        self.assertIn(
            self._run_transformer(source, JsControlFlowUnflattening),
            (source, self._A_COUNTER_READ_IN_A_CASE_UNFLATTENED),
        )

    @opportunity
    def test_a_counter_read_in_a_case_is_unflattened_to_its_value_there(self):
        self.assertEqual(
            self._run_transformer(self._A_COUNTER_READ_IN_A_CASE, JsControlFlowUnflattening),
            self._A_COUNTER_READ_IN_A_CASE_UNFLATTENED,
        )

    def test_a_counter_read_after_the_loop_is_left_alone_or_holds_its_last_value(self):
        source = inspect.cleandoc(
            """
            var _order = ['1', '0'], _idx = 0;
            while (true) {
              switch (_order[_idx++]) {
                case '0':
                  var b = 2;
                  continue;
                case '1':
                  var a = 1;
                  continue;
              }
              break;
            }
            sink(_order, _idx);
            """
        )
        unflattened = inspect.cleandoc(
            """
            var _order = ['1', '0'], _idx = 3;
            var a = 1;
            var b = 2;
            sink(_order, _idx);
            """
        )
        self.assertIn(self._deobfuscate_iterative(source), (source, unflattened))

    def test_generated_simple_greet(self):
        result = self._deobfuscate(
            r"function greet(_0x605f93){var _0x4f2511={'RnggP':'0|2|4|1|3','RhaFq':'Hello','PcFhw':function(_0x1e0"
            r"1f8,_0x18ebb9){return _0x1e01f8+_0x18ebb9;}};var _0x33ede6=_0x4f2511['RnggP']['split']('|');var _0x4"
            r"9a67e=0x0;while(!![]){switch(_0x33ede6[_0x49a67e++]){case'0':var _0x19c4d7=_0x4f2511['RhaFq'];contin"
            r"ue;case'1':var _0x1f1f34='!';continue;case'2':var _0x5960d3=',\x20';continue;case'3':return _0x4f251"
            r"1['PcFhw'](_0x5957de,_0x1f1f34);case'4':var _0x5957de=_0x4f2511['PcFhw'](_0x4f2511['PcFhw'](_0x19c4d"
            r"7,_0x5960d3),_0x605f93);continue;}break;}}"
        )
        self.assertEqual(result, inspect.cleandoc(
            """
            function greet(_0x605f93) {
              return 'Hello, ' + _0x605f93 + '!';
            }
            """
        ))

    def test_preserved_inner_control_flow(self):
        source = inspect.cleandoc(
            """
            var _o = '1|0'['split']('|');
            var _i = 0;
            while (true) {
              switch (_o[_i++]) {
                case '0': if (x) { a(); } else { b(); } continue;
                case '1': var v = 1; continue;
              }
              break;
            }
            """
        )
        result = self._run_transformer(source, JsControlFlowUnflattening)
        self.assertEqual(result, inspect.cleandoc(
            """
            var v = 1;
            if (x) {
              a();
            } else {
              b();
            }
            """
        ))

    def test_no_match_leaves_unchanged(self):
        source = inspect.cleandoc(
            """
            var x = 0;
            while (x < 10) {
              switch (x) {
                case 0:
                  x = 1;
                  break;
                case 1:
                  x = 2;
                  break;
              }
            }
            """
        )
        self.assertEqual(source, self._deobfuscate(source))

    def test_an_order_cut_by_a_method_other_than_split_is_folded_and_not_read_as_split(self):
        source = inspect.cleandoc(
            """
            var _order = '1|0|2'['slice']('|');
            var _idx = 0;
            while (true) {
              switch (_order[_idx++]) {
                case '0': var b = 2; continue;
                case '1': var a = 1; continue;
                case '2': var c = 3; continue;
              }
              break;
            }
            """
        )
        result = self._deobfuscate(source)
        self.assertNotIn("['slice']", result)
        self.assertNotIn(
            inspect.cleandoc(
                """
                var a = 1;
                var b = 2;
                var c = 3;
                """
            ),
            result,
        )

    def test_an_order_cut_by_a_method_other_than_split_keeps_its_loop_or_sets_only_a(self):
        source = inspect.cleandoc(
            """
            var _order = '1|0|2'['slice']('|');
            var _idx = 0;
            while (true) {
              switch (_order[_idx++]) {
                case '0': var b = 2; continue;
                case '1': var a = 1; continue;
                case '2': var c = 3; continue;
              }
              break;
            }
            console.log(a, b, c);
            """
        )
        self.assertIn(
            self._deobfuscate(source),
            (
                inspect.cleandoc(
                    """
                    var _order = '1|0|2';
                    var _idx = 0;
                    while (true) {
                      switch (_order[_idx++]) {
                        case '0':
                          var b = 2;
                          continue;
                        case '1':
                          var a = 1;
                          continue;
                        case '2':
                          var c = 3;
                          continue;
                      }
                      break;
                    }
                    console.log(a, b, c);
                    """
                ),
                inspect.cleandoc(
                    """
                    var b;
                    var c;
                    console.log(1, b, c);
                    """
                ),
            ),
        )


class TestRegressionBugs(TestJsDeobfuscator):

    def test_cff_preserves_labeled_break(self):
        dummy = JsExpressionStatement()
        unlabeled = JsBreakStatement(label=None)
        labeled = JsBreakStatement(label=JsIdentifier(name='outer'))
        labeled_cont = JsContinueStatement(label=JsIdentifier(name='outer'))
        self.assertEqual(len(_strip_trailing_flow([dummy, unlabeled])), 1)
        self.assertEqual(len(_strip_trailing_flow([dummy, labeled])), 2,
            'labeled break must not be stripped')
        self.assertEqual(len(_strip_trailing_flow([dummy, labeled_cont])), 2,
            'labeled continue must not be stripped')


class TestUnflatteningManyFunctions(TestBase):

    @staticmethod
    def _functions(count: int) -> str:
        return '\n'.join(
            inspect.cleandoc(F"""
                function f{m}() {{
                  var _0x1 = '1|0|2'['split']('|');
                  var _0x2 = 0;
                  while (true) {{
                    switch (_0x1[_0x2++]) {{
                      case '0': console.log({m}, 0); continue;
                      case '1': console.log({m}, 1); continue;
                      case '2': console.log({m}, 2); continue;
                    }}
                    break;
                  }}
                }}
            """)
            for m in range(count)
        )

    def test_functions_each_holding_a_flattened_switch_are_unflattened_with_work_growing_linearly_with_them(self):
        def work(count: int) -> int:
            ast = JsParser(self._functions(count)).parse()
            transformer = JsControlFlowUnflattening()
            transformer.models = ModelCache(ast)
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                lines = lines_executed(lambda: transformer.visit(ast))
            self.assertFalse(any(isinstance(node, JsSwitchStatement) for node in ast.walk()))
            return lines

        self.assertWorkGrowsLinearly(work, 8)


class TestALaterRunOfControlFlowUnflatteningAfterAnEdit(TestBase):

    def test_a_dispatcher_is_recovered_once_a_nested_function_stops_reading_its_order(self):
        edited, later, fresh = a_later_run_and_one_from_scratch(
            "function f() { var o = '1|0'.split('|'), i = 0; function peek() { return o; }"
            " while (true) { switch (o[i++]) { case '0': use(0); continue; case '1': use(1); continue; } break; }"
            ' return peek; } f();',
            lambda ast: body_replaced(function_named(ast, 'peek'), 'return 0;'),
            JsControlFlowUnflattening,
        )
        self.assertNotEqual(later, edited)
        self.assertEqual(later, fresh)


def _dispatchers_reading_their_order(size: int) -> str:
    return ' '.join(
        F"var o{k} = '1|0'.split('|'), i{k} = 0;"
        F" while (true) {{ switch (o{k}[i{k}++]) {{ case '0': use(o{k}); continue; case '1': continue; }} break; }}"
        for k in range(size)
    )


class TestTheWorkOfALaterRunOfControlFlowUnflattening(TestBase):

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_dispatchers_reading_their_order(size)} }}; big();'
                F' {A_SMALL_FUNCTION} console.log(small());',
                making_small_return_zero,
                JsControlFlowUnflattening,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_the_function_around_it_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {A_SMALL_FUNCTION} use(small()); {_dispatchers_reading_their_order(size)} }};'
                F' big();',
                making_small_return_zero,
                JsControlFlowUnflattening,
                sequential,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_a_later_run_nothing_for_a_function_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_dispatchers_reading_their_order(size)} }}; big(); use(0);',
                lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1);'),
                JsControlFlowUnflattening,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @opportunity
    @skipped_without_pin
    def test_an_edit_at_the_top_costs_the_pass_itself_nothing_for_the_dispatchers_at_the_top_no_edit_touched(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var a = g(); use(-1); {_dispatchers_reading_their_order(size)}',
                lambda ast: lambda: top_statement_replaced(ast, 1, 'use(-2);'),
                JsControlFlowUnflattening,
                sequential,
            )

        self.assertWorkDoesNotGrow(work, 10)


class TestADispatcherInAStaticBlock(TestJsDeobfuscator):

    @opportunity
    def test_a_dispatcher_standing_directly_in_a_static_block_is_recovered(self):
        self.assertEqual(
            inspect.cleandoc(
                """
                class A {
                  static {
                    use(1);
                    use(0);
                  }
                }
                """
            ),
            self._run_transformer(
                "class A { static { var o = '1|0'.split('|'), i = 0;"
                " while (true) { switch (o[i++]) { case '0': use(0); continue; case '1': use(1); continue; } break; } } }",
                JsControlFlowUnflattening,
            ),
        )


A_NAME_OF_THE_DISPATCHER_READ_THROUGH_A_WITH_BODY = {
    inspect.cleandoc("""
        function f(obj) {
          var o = '1|0'.split('|'), i = 0;
          with (obj) { console.log(o.length); }
          while (true) {
            switch (o[i++]) { case '0': console.log(0); continue; case '1': console.log(1); continue; }
            break;
          }
        }
        f({});
    """):
        '2\n1\n0\n',
}

A_CASE_DECLARING_A_NAME_OF_THE_SWITCH = {
    inspect.cleandoc("""
        function f(q) {
          var o = '0|1'.split('|'), i = 0;
          while (true) {
            switch (o[i++]) { case '0': let q = 1; console.log(q); continue; case '1': continue; }
            break;
          }
          return q;
        }
        console.log(f(5));
    """):
        '1\n5\n',
}

A_CASE_THAT_DOES_NOT_END_IN_A_BARE_CONTINUE = {
    inspect.cleandoc("""
        var o = '0|1'.split('|'), i = 0;
        while (true) {
          switch (o[i++]) { case '0': console.log('a'); case '1': console.log('b'); continue; }
          break;
        }
    """):
        'a\nb\nb\n',
    inspect.cleandoc("""
        var o = '1|0'.split('|'), i = 0;
        while (true) {
          switch (o[i++]) { case '0': console.log('a'); continue; case '1': console.log('b'); break; }
          break;
        }
    """):
        'b\n',
    inspect.cleandoc("""
        var x = true, o = '0|1'.split('|'), i = 0;
        while (true) {
          switch (o[i++]) {
            case '0': if (x) { continue; } console.log('a'); continue;
            case '1': console.log('b'); continue;
          }
          break;
        }
    """):
        'b\n',
}

AN_ORDER_NAMING_A_CASE_TWICE = {
    inspect.cleandoc("""
        function f() {
          var n = 0, o = '0|1|0'.split('|'), i = 0;
          while (true) {
            switch (o[i++]) { case '0': n = n + 1; continue; case '1': console.log(n); continue; }
            break;
          }
          return n;
        }
        console.log(f());
    """):
        '1\n2\n',
}

A_COUNTER_A_FUNCTION_DECLARED_IN_A_BLOCK_OVERWRITES = {
    inspect.cleandoc("""
        function f() {
          var o = '1|0'.split('|'), i = 0;
          { function i() {} }
          while (true) {
            switch (o[i++]) { case '0': console.log(0); continue; case '1': console.log(1); continue; }
            break;
          }
        }
        f();
        console.log('done');
    """):
        'done\n',
}


@requires_node
class TestADispatcherTheObfuscationDoesNotWriteStillPrintsWhatItPrinted(TestBase):

    @wontfix('the obfuscation names the order and the counter afresh; the code it wraps reads neither')
    def test_a_name_of_the_dispatcher_read_through_a_with_body(self):
        each_program_still_prints(self, A_NAME_OF_THE_DISPATCHER_READ_THROUGH_A_WITH_BODY, Reading.SCRIPT.read)

    @wontfix('the obfuscation flattens no block declaring a `let`, a `const` or a class')
    def test_a_case_declaring_a_name_of_the_switch(self):
        each_program_still_prints(self, A_CASE_DECLARING_A_NAME_OF_THE_SWITCH, Reading.SCRIPT.read)

    @wontfix('the obfuscation ends every case with a `continue` and flattens no block that jumps')
    def test_a_case_that_does_not_end_in_a_bare_continue(self):
        each_program_still_prints(self, A_CASE_THAT_DOES_NOT_END_IN_A_BARE_CONTINUE, Reading.SCRIPT.read)

    @wontfix('the order the obfuscation writes names each case once')
    def test_an_order_naming_a_case_twice(self):
        each_program_still_prints(self, AN_ORDER_NAMING_A_CASE_TWICE, Reading.SCRIPT.read)

    @wontfix('the obfuscation names the counter afresh; no function of the code it wraps has its name')
    def test_a_counter_a_function_declared_in_a_block_overwrites(self):
        each_program_still_prints(self, A_COUNTER_A_FUNCTION_DECLARED_IN_A_BLOCK_OVERWRITES, Reading.SCRIPT.read)
