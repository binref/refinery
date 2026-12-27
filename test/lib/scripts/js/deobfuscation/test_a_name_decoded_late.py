"""
SECURITY: every program in this module is written by hand and benign; never add one taken from a
sample.
"""
from __future__ import annotations

import unittest.mock

from test import TestBase, lines_executed, todo
from test.lib.scripts.js.node.oracle import STRING_TIMERS, Behavior, host_behavior, requires_node
from test.lib.scripts.js.run import folded
from test.lib.scripts.keptcheck import checks

from refinery.lib.scripts import Expression, _replace_in_parent
from refinery.lib.scripts.js import deobfuscation
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.keys import KeyReveals
from refinery.lib.scripts.js.model import (
    JsCallExpression,
    JsExpressionStatement,
    JsIdentifier,
    JsMemberExpression,
    JsNumericLiteral,
    JsScript,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.pipeline import DeobfuscationLimit

_EITHER_MODEL = (False, True)

_REVERSE = "function d(s) { return s.split('').reverse().join(''); }"

_TIMER = "globalThis[d('tuoemiTtes')]"


def _printing_later(*names: str) -> str:
    return F'setTimeout(function () {{ console.log({", ".join(names)}); }}, 5); {_REVERSE}'


def _a_late_timer(number: int) -> str:
    return (
        F"var k{number} = 1; var n{number} = {{}}; n{number}.drain = 'k{number} = 2';"
        F' var s{number} = {_TIMER}; s{number}(n{number}.drain, 0);'
    )


def _late_timers(count: int) -> str:
    timers = ' '.join(_a_late_timer(number) for number in range(count))
    return F'{timers} {_printing_later(*(F"k{number}" for number in range(count)))}'


_THREE_TIMERS_DECODED_IN_DIFFERENT_WAYS = (
    "var c0 = 'k0 = 2'; function f0() {} var k0 = 1; var s1 = globalThis[d(d('setTimeout'))]; s1(1 ? c0 : f0, 0);"
    " var k2 = 1; function c2() { return 'k2 = 2'; } var z2 = globalThis[['setT', 'imeout'].join('')];"
    ' var s2 = z2; s2(c2(), 0);'
    F" var k3 = 1; var z3 = {_TIMER}; var s3 = z3; s3(['k3 = 2', 'k3 = 3'][0], 0);"
)

_A_TEXT_RUN_BY_A_LATE_TIMER = F"var k = 1; var s = {_TIMER}; s('k = 2', 0); {_printing_later('k')}"

_LATE_TIMERS = {
    'one timer handed a text written into an object': _late_timers(1),
    'two timers handed a text written into an object': _late_timers(2),
    'three timers handed a text written into an object': _late_timers(3),
    'six timers handed a text written into an object': _late_timers(6),
    'three timers decoded in different ways, of which one is read': (
        F'{_THREE_TIMERS_DECODED_IN_DIFFERENT_WAYS} {_printing_later("k0")}'
    ),
    'three timers decoded in different ways, all of which are read': (
        F'{_THREE_TIMERS_DECODED_IN_DIFFERENT_WAYS} {_printing_later("k0", "k2", "k3")}'
    ),
    'a timer handed a text': _A_TEXT_RUN_BY_A_LATE_TIMER,
    'a timer handed a name that holds a text': (
        F"var k = 1; var c = 'k = 2'; var s = {_TIMER}; s(c, 0); {_printing_later('k')}"
    ),
    'a timer handed a text behind a comma': (
        F"var k = 1; var c = 'k = 2'; var s = {_TIMER}; s((0, c), 0); {_printing_later('k')}"
    ),
    'a timer called where it is read, handed a text': (
        F"var k = 1; {_TIMER}('k = 2', 0); {_printing_later('k')}"
    ),
    'a timer handed a function': (
        F'var k = 1; var s = {_TIMER}; s(function () {{ k = 2; }}, 0); {_printing_later("k")}'
    ),
    'a timer handed the name of a function': (
        F'var k = 1; function f() {{ k = 2; }} var s = {_TIMER}; s(f, 0); {_printing_later("k")}'
    ),
}

_A_TEXT_PUSHED_INTO_AN_ARRAY = (
    F"var k = 1; var t = []; t.push('k = 2'); var s = {_TIMER}; s(t[0], 0); {_printing_later('k')}"
)

_TIMERS_NO_NAME_SHOWS = {
    'a timer read out of an object under a decoded key': (
        F"var k = 1; var s = {{a: setTimeout}}[d('a')]; s('k = 2', 0); {_printing_later('k')}"
    ),
    'a timer read out of an array under a decoded key': (
        F"var k = 1; var s = [console.log, setTimeout][d('1')]; s('k = 2', 0); {_printing_later('k')}"
    ),
    'a timer read off the global object read out of an array': (
        F"var k = 1; var s = [globalThis][0][d('tuoemiTtes')]; s('k = 2', 0); {_printing_later('k')}"
    ),
}

_TIMERS_RUN_BY_A_METHOD = {
    'call': F"var k = 1; setTimeout.call(null, 'k = 2', 0); {_printing_later('k')}",
    'apply': F"var k = 1; setTimeout.apply(null, ['k = 2', 0]); {_printing_later('k')}",
    'bind': F"var k = 1; setTimeout.bind(null, 'k = 2', 0)(); {_printing_later('k')}",
}

_A_TEXT_LOOKED_UP_IN_AN_ARRAY = (
    "function A() { var a = ['k = 2', 'x']; A = function () { return a; }; return A(); }"
    ' function D(i, j) { var a = A(); D = function (i, j) { i = i - 5; return a[i]; }; return D(i, j); }'
)

_PRINTING_K_LATER = 'setTimeout(function () { console.log(k); }, 5);'

_TEXTS_DECODED_AFTER_THE_NAME_HOLDING_THEIR_TIMER_IS_INLINED = {
    'a text looked up where it is handed on': (
        F'var k = 1; {_A_TEXT_LOOKED_UP_IN_AN_ARRAY} var s = setTimeout; s(D(5), 0); {_PRINTING_K_LATER}'
    ),
    'a text looked up into a name': (
        F'var k = 1; {_A_TEXT_LOOKED_UP_IN_AN_ARRAY} var s = setTimeout; var c = D(5); s(c, 0); {_PRINTING_K_LATER}'
    ),
    'a text looked up into an object': (
        F'var k = 1; {_A_TEXT_LOOKED_UP_IN_AN_ARRAY} var s = setTimeout; var n = {{}}; n.drain = D(5);'
        F' s(n.drain, 0); {_PRINTING_K_LATER}'
    ),
    'a text looked up for a timer behind a comma': (
        F'var k = 1; {_A_TEXT_LOOKED_UP_IN_AN_ARRAY} var s = setTimeout; (0, s)(D(5), 0); {_PRINTING_K_LATER}'
    ),
}

#: Programs that hand a function to the global function whose name the program decodes.
_HANDED_A_FUNCTION = {
    'held by a name': (
        F"function f() {{ console.log(1); }} var r = globalThis[d('%s')]; r(f, 0); {_REVERSE}",
        'tuoemiTtes',
        'tuoemiTraelc',
    ),
    'called where it is read': (
        "function A() { var a = ['%s', 'x']; A = function () { return a; }; return A(); }"
        ' function D(i, k) { var a = A(); D = function (i, k) { i = i - 5; return a[i]; }; return D(i, k); }'
        ' function f() { console.log(1); } window[D(5)](f, 0);',
        'setTimeout',
        'clearTimeout',
    ),
}


def _expression(text: str) -> Expression:
    statement = JsParser(text).parse().body[0]
    assert isinstance(statement, JsExpressionStatement) and statement.expression is not None
    return statement.expression


def _spell_the_decoded_key(ast: JsScript):
    call = next(
        node for node in ast.walk()
        if isinstance(node, JsCallExpression) and isinstance(node.callee, JsIdentifier) and node.callee.name == 'd'
    )
    _replace_in_parent(call, _expression("'eval'"))


def _write_the_global_object_for_the_element(ast: JsScript):
    element = next(
        node for node in ast.walk()
        if isinstance(node, JsMemberExpression) and isinstance(node.property, JsNumericLiteral)
    )
    _replace_in_parent(element, _expression('globalThis'))


def _work_of(program: str) -> int:
    folded(program, strict=False)
    with checks(on=False):
        return lines_executed(lambda: folded(program, strict=False))


def _work_of_the_last_look(callee: str, calls: int) -> int:
    stores = ''.join(F"if (q) x = 'k = {number}';" for number in range(calls))
    called = ''.join(F'{callee}(x, {number});' for number in range(calls))
    source = F'var k = 1; var x; function h() {{}} var s = o.s; {stores} {called} s = setTimeout;'
    cache = ModelCache(JsParser(source).parse(), DeobfuscationOptions(trust_eval=True), None, None, KeyReveals())
    with checks(on=False):
        assert cache.model is not None
        return lines_executed(cache.look_at_the_assumed_keys)


class TestANameDecodedLate(TestBase):

    def _behaves(self, rows: dict[str, str], models: tuple[bool, ...]):
        def table(run) -> dict[tuple[str, bool], Behavior]:
            return {
                (label, strict): host_behavior(run(source, strict), prelude=STRING_TIMERS)
                for label, source in rows.items()
                for strict in models
            }
        self.assertEqual(
            table(lambda source, strict: folded(source, strict=strict)),
            table(lambda source, _: source),
        )

    @requires_node
    def test_a_program_whose_timers_are_decoded_late_still_prints_what_it_printed(self):
        self._behaves(_LATE_TIMERS, _EITHER_MODEL)

    @requires_node
    def test_a_text_pushed_into_an_array_that_a_late_timer_runs_is_kept_by_the_suspecting_model(self):
        self._behaves({'a text pushed into an array': _A_TEXT_PUSHED_INTO_AN_ARRAY}, (True,))

    @requires_node
    def test_a_text_decoded_after_the_name_holding_its_timer_was_inlined_still_runs(self):
        self._behaves(_TEXTS_DECODED_AFTER_THE_NAME_HOLDING_THEIR_TIMER_IS_INLINED, _EITHER_MODEL)

    @todo
    @requires_node
    def test_a_timer_that_no_name_shows_still_runs_its_text(self):
        self._behaves(_TIMERS_NO_NAME_SHOWS, _EITHER_MODEL)

    @todo
    @requires_node
    def test_a_timer_run_by_a_method_of_it_still_runs_its_text(self):
        self._behaves(_TIMERS_RUN_BY_A_METHOD, _EITHER_MODEL)

    def test_a_key_decoded_after_the_object_it_is_read_off_was_rewritten_is_noticed(self):
        ast = JsParser("[globalThis][0][d('lave')]('g()'); function g() {} function d(s) { return s; }").parse()
        keys = KeyReveals()
        cache = ModelCache(ast, None, None, None, keys)
        self.assertIsNotNone(cache.model)
        _write_the_global_object_for_the_element(ast)
        self.assertIsNotNone(cache.model)
        _spell_the_decoded_key(ast)
        cache.look_at_the_assumed_keys()
        self.assertTrue(keys.revealed)

    def test_a_key_decoded_in_a_second_call_over_the_same_tree_is_noticed(self):
        ast = JsParser("w[d('lave')]('g()'); function g() {} function d(s) { return s; }").parse()
        ModelCache(ast, None, None, None, KeyReveals()).look_at_the_assumed_keys()
        keys = KeyReveals()
        cache = ModelCache(ast, None, None, None, keys)
        _spell_the_decoded_key(ast)
        cache.look_at_the_assumed_keys()
        self.assertTrue(keys.revealed)

    def test_a_call_that_still_learns_names_in_its_last_run_does_not_return_as_if_it_were_done(self):
        for strict in _EITHER_MODEL:
            with self.subTest(strict=strict), unittest.mock.patch.object(deobfuscation, '_RUNS', 1):
                with self.assertRaises(DeobfuscationLimit):
                    deobfuscation.deobfuscate(JsParser(_A_TEXT_RUN_BY_A_LATE_TIMER).parse(), trust_eval=not strict)

    def test_a_tree_left_by_a_last_run_that_still_learned_names_is_refused_by_the_next_call(self):
        for strict in _EITHER_MODEL:
            with self.subTest(strict=strict):
                ast = JsParser(_A_TEXT_RUN_BY_A_LATE_TIMER).parse()
                with unittest.mock.patch.object(deobfuscation, '_RUNS', 1):
                    with self.assertRaises(DeobfuscationLimit):
                        deobfuscation.deobfuscate(ast, trust_eval=not strict)
                with self.assertRaises(DeobfuscationLimit):
                    deobfuscation.deobfuscate(ast, trust_eval=not strict)

    def test_a_late_timer_handed_a_function_costs_what_any_other_late_function_does(self):
        for label, (program, timer, other) in _HANDED_A_FUNCTION.items():
            with self.subTest(label):
                self.assertLess(_work_of(program % timer), 1.05 * _work_of(program % other))

    def test_the_last_look_at_what_was_assumed_grows_with_the_calls(self):
        for label, callee in {'a function': 'h', 'a name that may hold a timer': 's'}.items():
            with self.subTest(label):
                self.assertLess(_work_of_the_last_look(callee, 200), 2.5 * _work_of_the_last_look(callee, 100))
