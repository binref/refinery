"""
Whether the semantic model finds that no call passes a parameter. What the deobfuscation does with a
parameter no call passes is tested with the passes that remove it.
"""
from __future__ import annotations

from test import TestBase, opportunity

from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.model import (
    JsAssignmentPattern,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
)
from refinery.lib.scripts.js.parser import JsParser

A_PROGRAM_CALLING_OR_READING_A_PROPERTY_OF_FUNCTION = (
    'new Function("return this")(); function f(a, p) {} f.call(null, 1);',
    'Function.prototype.toString.call(g); function f(a, p) {} f.call(null, 1);',
)


class TestTheModelAnswersWhetherACallPassesAParameter(TestBase):

    @staticmethod
    def _never_passed(source: str, trusting: bool = False) -> dict[str, bool]:
        model = build_semantic_model(JsParser(source).parse(), trust_eval=trusting)
        function = next(node for node in model.root.walk() if isinstance(node, JsFunctionDeclaration))
        answers = {}
        for parameter in function.params:
            if isinstance(parameter, JsAssignmentPattern):
                parameter = parameter.left
            assert isinstance(parameter, JsIdentifier)
            binding = model.binding_of(parameter)
            assert binding is not None
            answers[parameter.name] = model.parameter_never_passed(binding)
        return answers

    def test_a_parameter_after_the_arguments_of_every_call_is_never_passed(self):
        self.assertEqual(self._never_passed('function f(a, p) {} f(1); f(2);'), {'a': False, 'p': True})

    def test_a_parameter_with_a_default_is_never_passed_alike(self):
        self.assertEqual(self._never_passed('function f(a, p = 1) {} f(1);'), {'a': False, 'p': True})

    def test_a_call_passing_the_parameter_passes_it(self):
        self.assertEqual(self._never_passed('function f(a, p) {} f(1); f(1, 2);'), {'a': False, 'p': False})

    def test_a_spread_at_or_before_the_position_may_pass_it(self):
        for source in ('function f(a, p) {} f(...xs);', 'function f(a, p) {} f(1, ...xs);'):
            with self.subTest(source=source):
                self.assertEqual(self._never_passed(source), {'a': False, 'p': False})

    def test_a_function_handed_on_has_calls_the_text_does_not_show(self):
        self.assertEqual(self._never_passed('function f(a, p) {} f(1); g(f);'), {'a': False, 'p': False})

    def test_a_function_nothing_calls_passes_nothing_the_answer_could_rest_on(self):
        self.assertEqual(self._never_passed('function f(a, p) {}'), {'a': False, 'p': False})

    def test_a_call_through_call_or_apply_passes_what_follows_the_receiver(self):
        for source in (
            'function f(a, p) {} f.call(null, 1);',
            'function f(a, p) {} f.apply(null, [1]);',
            'function f(a, p) {} f.call(null, 1); f.apply(null);',
        ):
            with self.subTest(source=source):
                self.assertEqual(self._never_passed(source), {'a': False, 'p': True})

    def test_apply_of_a_list_not_written_out_or_a_spread_receiver_may_pass_any_parameter(self):
        for source in (
            'function f(a, p) {} f.apply(null, xs);',
            'function f(a, p) {} f.apply(null, [1, , 2]);',
            'function f(a, p) {} f.call(...xs);',
        ):
            with self.subTest(source=source):
                self.assertEqual(self._never_passed(source), {'a': False, 'p': False})

    def test_a_call_the_program_may_have_replaced_shows_no_call(self):
        for source in (
            'Object.getPrototypeOf(function () {}).call = g; function f(a, p) {} f.call(null, 1);',
            'Function.prototype.call = g; function f(a, p) {} f.call(null, 1);',
            'var F = Function; F.prototype.apply = g; function f(a, p) {} f.apply(null, [1]);',
        ):
            for trusting in (False, True):
                with self.subTest(source=source, trusting=trusting):
                    self.assertEqual(self._never_passed(source, trusting), {'a': False, 'p': False})

    def test_calling_or_reading_a_property_of_function_shows_the_call_to_the_trusting_model(self):
        for source in A_PROGRAM_CALLING_OR_READING_A_PROPERTY_OF_FUNCTION:
            with self.subTest(source=source):
                self.assertEqual(self._never_passed(source, True), {'a': False, 'p': True})

    @opportunity
    def test_calling_or_reading_a_property_of_function_shows_the_call_to_the_suspecting_model(self):
        for source in A_PROGRAM_CALLING_OR_READING_A_PROPERTY_OF_FUNCTION:
            with self.subTest(source=source):
                self.assertEqual(self._never_passed(source, False), {'a': False, 'p': True})


class TestTheModelAnswersWhetherACallThroughATablePassesAParameter(TestBase):

    @staticmethod
    def _never_passed(source: str) -> bool:
        model = build_semantic_model(JsParser(source).parse())
        entry = next(
            node for node in model.root.walk()
            if isinstance(node, JsFunctionExpression) and node.params
        )
        parameter = entry.params[0]
        assert isinstance(parameter, JsIdentifier)
        binding = model.binding_of(parameter)
        assert binding is not None
        return model.parameter_never_passed(binding)

    def test_an_entry_no_call_through_its_table_passes_an_argument_to_is_never_passed(self):
        for source in (
            'var t; t = {f: function (p) {}}; function d(k) { return t[k](); } d("f");',
            'var t = {f: function (p) {}}; function d(k) { return t[k].apply(this); } d("f");',
            'var t = {f: function (p) {}}; t.f(); t["f"].call(null);',
            'var t = {f: function (p) {}, g: () => this}; t.f(); if (t) t.g();',
            'function d(k, t) { t = {f: function (p) {}}; return t[k](); } d("f", 1);',
        ):
            with self.subTest(source=source):
                self.assertTrue(self._never_passed(source))

    def test_an_entry_a_call_through_its_table_may_pass_an_argument_to_is_passed(self):
        for source in (
            'var t = {f: function (p) {}}; function d(k, v) { return t[k](v); } d("f");',
            'var t = {f: function (p) {}}; function d(k, v) { return t[k].apply(null, v); } d("f", [1]);',
            'var t = {f: function (p) {}}; function d(k, v) { return t[k].call(null, v); } d("f");',
            'var t = {f: function (p) {}}; t.f(); new t.f(1);',
        ):
            with self.subTest(source=source):
                self.assertFalse(self._never_passed(source))

    def test_an_entry_called_under_a_key_only_the_run_knows_is_never_passed_only_where_such_a_key_is_taken_for_its_own(self):
        source = 'var t = {f: function (p) {}}; function d(k) { return t[k](); } d(input());'
        model = build_semantic_model(JsParser(source).parse())
        entry = next(node for node in model.root.walk() if isinstance(node, JsFunctionExpression))
        parameter = entry.params[0]
        assert isinstance(parameter, JsIdentifier)
        binding = model.binding_of(parameter)
        assert binding is not None
        self.assertEqual(
            (model.parameter_never_passed(binding), model.parameter_never_passed(binding, own_keys=True)),
            (False, True),
        )

    def test_an_entry_of_a_table_that_may_be_handed_on_has_calls_the_text_does_not_show(self):
        for source in (
            'var t = {f: function (p) {}}; t.f(); g(t);',
            'var t = {f: function (p) {}}; t.f(); var h = t.f; g(h);',
            'var t = {f: function (p) {}}; t.f(); g(t.valueOf());',
            'var t = {f: function (p) {}, g: function () { return this; }}; t.f(); h(t.g());',
            'var t = {f: function (p) {}, g() { return super.valueOf(); }}; t.f(); h(t.g());',
            'var t = {f: function (p) {}, get g() { return this; }}; t.f(); h(t.g);',
            'var t = {f: function (p) {}, ...o}; t.f();',
            'var t = {f: function (p) {}, g: h}; t.f();',
        ):
            with self.subTest(source=source):
                self.assertFalse(self._never_passed(source))

    @opportunity
    def test_an_entry_of_a_table_no_code_can_hand_on_with_an_argument_is_never_passed(self):
        for source in (
            'var t = {f: function (p) {}}; t.f(); var h = t.f;',
            'var t = {f: function (p) {}}; t.f(); t.f.x = 1;',
            'var t = {f: function (p) {}}; t.f(); t.valueOf();',
            'var t = {f: function (p) {}, g: function () { return this; }}; t.f();',
            'var t = {f: function (p) {}, g() { return super.valueOf(); }}; t.f();',
            'var t = {f: function (p) {}, get g() { return 1; }}; t.f();',
            'g({f: function (p) {}}.f());',
            'var t = {f: function (p) {}}; function d(k, v) { return t[k].apply(null, v); } d("f", []);',
        ):
            with self.subTest(source=source):
                self.assertTrue(self._never_passed(source))
