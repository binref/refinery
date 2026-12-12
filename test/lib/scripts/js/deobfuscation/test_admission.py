from __future__ import annotations

from test import TestBase, lines_executed

from refinery.lib.scripts import _clone_node
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.deobfuscation.admission import CallAdmission
from refinery.lib.scripts.js.model import JsCallExpression, JsIdentifier
from refinery.lib.scripts.js.parser import JsParser


class TestCallAdmission(TestBase):

    @staticmethod
    def _admission(source: str, name: str) -> tuple[CallAdmission, JsCallExpression]:
        script = JsParser(source).parse()
        call = next(
            node for node in script.walk_in_order()
            if isinstance(node, JsCallExpression)
            and isinstance(node.callee, JsIdentifier)
            and node.callee.name == name
        )
        return CallAdmission(ModelCache(script), script), call

    @classmethod
    def _work_of_admitting(cls, source: str, name: str) -> int:
        def admitting():
            admission, call = cls._admission(source, name)
            admission.callee(call)
        return lines_executed(admitting)

    def test_a_call_of_a_function_computing_from_its_arguments_is_admitted(self):
        admission, call = self._admission('function add(a, b) { return a + b; } SINK(add(1, 2));', 'add')
        callee = admission.callee(call)
        assert callee is not None
        self.assertEqual(admission.interpreter_at(call).execute(callee, [1.0, 2.0]), 3.0)

    def test_a_call_of_a_function_writing_a_global_is_refused(self):
        admission, call = self._admission('function f(a) { g = a; return a; } SINK(f(1));', 'f')
        self.assertIsNone(admission.callee(call))

    def test_a_call_after_its_function_is_assigned_is_admitted(self):
        admission, call = self._admission('var f = function (a) { return a; }; SINK(f(1));', 'f')
        self.assertIsNotNone(admission.callee(call))

    def test_a_call_before_its_function_is_assigned_is_refused(self):
        admission, call = self._admission('SINK(f(1)); var f = function (a) { return a; };', 'f')
        self.assertIsNone(admission.callee(call))

    def test_a_call_of_a_function_reading_a_table_nothing_changes_is_admitted(self):
        admission, call = self._admission(
            'var T = [1, 2]; function g(i) { return T[i]; } SINK(g(0));', 'g')
        self.assertIsNotNone(admission.callee(call))

    def test_a_call_of_a_function_reading_a_table_the_program_changes_is_refused(self):
        admission, call = self._admission(
            'var T = [1, 2]; function g(i) { return T[i]; } T.push(3); SINK(g(0));', 'g')
        self.assertIsNone(admission.callee(call))

    def test_a_call_of_the_head_of_a_chain_of_1200_functions_is_admitted(self):
        links = ' '.join(F'function f{k}(x) {{ return f{k + 1}(x) + 1; }}' for k in range(1200))
        admission, call = self._admission(F'{links} function f1200(x) {{ return x; }} SINK(f0(1));', 'f0')
        self.assertIsNotNone(admission.callee(call))

    def test_functions_of_a_cycle_one_of_which_needs_another_only_in_a_lookup_case_are_admitted(self):
        source = (
            'function r(x) { switch (x) { case 1: return p(x); } return glob + x; }'
            ' function p(x) { switch (x) { case 1: return r(x); case 2: return m(x); } }'
            ' function m(x) { return p(1) + x; }'
            ' SINK(r(1), p(1), m(1));'
        )
        admitted = set()
        for name in ('r', 'p', 'm'):
            admission, call = self._admission(source, name)
            if admission.callee(call) is not None:
                admitted.add(name)
        self.assertEqual(admitted, {'p', 'm'})

    def test_the_work_of_admitting_calls_of_a_dispatcher_grows_linearly_with_its_handlers(self):
        def work(handlers: int) -> int:
            cases = ' '.join(F'case {k}: return on{k}(node);' for k in range(handlers))
            parts = [F'function visit(node) {{ switch (node[0]) {{ {cases} default: return node[1]; }} }}']
            parts.extend(
                F'function on{k}(node) {{ return visit(node[1]) + visit(node[2]) * {k + 1}; }}' for k in range(handlers))
            parts.append('SINK(on0([0, [1, 2], 3]));')
            return self._work_of_admitting(' '.join(parts), 'on0')

        self.assertWorkGrowsLinearly(work, 20)

    def test_the_work_of_admitting_a_call_into_a_ladder_of_calls_closing_into_a_cycle_grows_linearly_with_its_rungs(self):
        def work(rungs: int) -> int:
            parts = []
            for k in range(rungs):
                target = F'f{k + 1}' if k + 1 < rungs else 'f0'
                parts.append(F'function f{k}(x) {{ if (x < 1) return {k}; return g{k}(x - 1) + h{k}(x - 1); }}')
                parts.append(F'function g{k}(x) {{ return {target}(x); }}')
                parts.append(F'function h{k}(x) {{ return {target}(x) + 1; }}')
            parts.append('SINK(f0(3));')
            return self._work_of_admitting(' '.join(parts), 'f0')

        self.assertWorkGrowsLinearly(work, 8)

    def test_trust_is_answered_at_a_call_in_the_tree(self):
        admission, call = self._admission('function add(a, b) { return a + b; } SINK(add(1, 2));', 'add')
        self.assertIsNotNone(admission.trust_at(call))

    def test_no_trust_question_is_answered_about_a_copy_outside_the_tree(self):
        admission, call = self._admission('function add(a, b) { return a + b; } SINK(add(1, 2));', 'add')
        self.assertIsNone(admission.trust_at(_clone_node(call)))
