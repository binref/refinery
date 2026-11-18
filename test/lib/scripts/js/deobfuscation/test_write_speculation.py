"""
A value read off a built-in and handed to code the deobfuscation cannot read may write that
built-in, which blocks every fold that reads one. The deobfuscation then runs a second time,
assuming such a hand-off writes nothing, and keeps that run only where no write it finds disproves
the assumption.

SECURITY: every program here is written out by the module itself and Node runs only those. Nothing
from `samples` may ever be handed to the engine.
"""
from __future__ import annotations

import inspect

from test import TestBase
from test.lib.scripts.js.node.oracle import behavior, requires_node
from test.lib.scripts.js.run import folded

from refinery.lib.scripts.js.deobfuscation import deobfuscate
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.pipeline import PipelineObserver

_K = "('constr' + ([] + []) + 'uctor')"

_A_HAND_OFF_A_FOLD_READS_AWAY: dict[str, tuple[str, str]] = {
    "console.log([][(false + [])[0] + 'oo']);": (
        'undefined\n',
        'console.log(void 0);',
    ),
    "console.log(false + [], [][(false + [])[0] + 'oo']);": (
        'false undefined\n',
        "console.log('false', void 0);",
    ),
}

_A_WRITE_THE_ASSUMPTION_WOULD_HIDE: dict[str, tuple[str, str]] = {
    F'function show(t) {{ console.log(t, [].x); }} [][{_K}].prototype.x = 5; show(1); show(2);': ('1 5\n2 5\n', '[].x'),
    F'for (var i = 0; i < 2; i++) {{ console.log(i, [].x); [][{_K}].prototype.x = 5; }}': ('0 undefined\n1 5\n', '[].x'),
    F'var o = {{h: function (A) {{ A.prototype.x = 5; }}}}; o.h([][{_K}]); console.log(1, [].x);': ('1 5\n', '[].x'),
    "[][('__pro' + ([] + []) + 'to__')].x = 5; console.log(1, [].x);": ('1 5\n', '[].x'),
    F'for (var n = 0; n < 9; n++) {{ if ([].x === 5) break; [][{_K}].prototype.x = 5; }} console.log(n);': ('1\n', '[].x'),
    F"for (;;) {{ if ([].x === 5) break; [][{_K}].prototype.x = 5; }} console.log('done');": ('done\n', '[].x'),
    "[][[] + '__proto__'].x = 5; console.log([].x);": ('5\n', '[].x'),
    "var p = [][[] + '__proto__']; p.x = 5; console.log([].x);": ('5\n', '[].x'),
    "var P = Object.getPrototypeOf([]); (P['pus' + 'ah'[1]])(5); console.log([][0]);": ('5\n', '[][0]'),
}

_A_RESULT_THAT_STILL_HANDS_A_BUILT_IN_ON: dict[str, tuple[str, str]] = {
    inspect.cleandoc("""
        var h = {};
        var k = Math.random() < 2 ? 'a' : 'b';
        h[k] = function (o) { o.x = 5; };
        h[k]([].__proto__);
        console.log([].x, [].at.name);
    """): ('5 at\n', '[].x'),
    '[].at.constructor("return function (f) { f.__proto__.x = 5; }")()([]); console.log([].x);': ('5\n', '[].x'),
}

_A_HAND_OFF_NO_EXECUTION_REACHES: dict[str, tuple[str, str]] = {
    "var k = 'x'; if ([].x === void 0) { console.log(1, [].at.name); } else { h([][k]); }": (
        '1 at\n',
        "console.log(1, 'at');",
    ),
}

A_SPLICE_THE_KEPT_RUN_DECODES_THAT_HANDS_A_BUILT_IN_ON: dict[str, tuple[str, str]] = {
    inspect.cleandoc("""
        console.log([][(false + [])[0] + 'oo']);
        var p = ['console.log([][(true + [])[0] + "oo"]);', 'x'];
        eval(p[[][(false + [])[0] + 'oo'] === void 0 ? 0 : 1]);
    """): (
        'undefined\nundefined\n',
        'console.log(void 0);\nconsole.log(void 0);',
    ),
    inspect.cleandoc("""
        var p = ['var q = ["console.log(\\'PAYLOAD\\')", "x"]; eval(q[+([][(true + [])[0] + "oo"] !== void 0)]);', 'console.log(2);'];
        var k = (false + [])[0] === 'f' ? 0 : 1;
        console.log([][(false + [])[0] + 'oo']);
        eval(p[k]);
    """): (
        'undefined\nPAYLOAD\n',
        "console.log(void 0);\nconsole.log('PAYLOAD');",
    ),
}

_EVERY_MODE = [
    (True, 'universal'),
    (False, 'universal'),
    (False, 'node'),
]


class TestTheSecondRunDecodesWhatTheHandOffBlocked(TestBase):

    def test_each_deobfuscation_writes_the_folded_text(self):
        rows = _A_HAND_OFF_A_FOLD_READS_AWAY | _A_HAND_OFF_NO_EXECUTION_REACHES
        for source, (_, folded_text) in rows.items():
            for strict, environment in _EVERY_MODE:
                with self.subTest(source=source, strict=strict, environment=environment):
                    self.assertEqual(folded(source, strict=strict, environment=environment), folded_text)

    @requires_node
    def test_node_prints_the_same_for_the_program_and_for_the_folded_text(self):
        rows = _A_HAND_OFF_A_FOLD_READS_AWAY | _A_HAND_OFF_NO_EXECUTION_REACHES
        for source, (prints, folded_text) in rows.items():
            with self.subTest(source=source):
                self.assertEqual((behavior(source), behavior(folded_text)), ((prints, None), (prints, None)))


class TestTheSecondRunKeepsNoFoldTheWriteDisproves(TestBase):

    def test_each_deobfuscation_leaves_standing_the_read_the_write_decides(self):
        rows = _A_WRITE_THE_ASSUMPTION_WOULD_HIDE | _A_RESULT_THAT_STILL_HANDS_A_BUILT_IN_ON
        for source, (_, read) in rows.items():
            for strict, environment in _EVERY_MODE:
                with self.subTest(source=source, strict=strict, environment=environment):
                    self.assertIn(read, folded(source, strict=strict, environment=environment))

    @requires_node
    def test_node_prints_what_each_row_records(self):
        rows = _A_WRITE_THE_ASSUMPTION_WOULD_HIDE | _A_RESULT_THAT_STILL_HANDS_A_BUILT_IN_ON
        for source, (prints, _) in rows.items():
            with self.subTest(source=source):
                self.assertEqual(behavior(source), (prints, None))

    @requires_node
    def test_each_deobfuscation_of_a_write_the_assumption_would_hide_prints_it_too(self):
        for source, (prints, _) in _A_WRITE_THE_ASSUMPTION_WOULD_HIDE.items():
            for strict, environment in _EVERY_MODE:
                with self.subTest(source=source, strict=strict, environment=environment):
                    self.assertEqual(behavior(folded(source, strict=strict, environment=environment)), (prints, None))

    @requires_node
    def test_each_deobfuscation_of_a_result_still_handing_a_built_in_on_prints_it_too(self):
        for source, (prints, _) in _A_RESULT_THAT_STILL_HANDS_A_BUILT_IN_ON.items():
            for strict, environment in _EVERY_MODE:
                with self.subTest(source=source, strict=strict, environment=environment):
                    self.assertEqual(behavior(folded(source, strict=strict, environment=environment)), (prints, None))


class TestASpliceTheKeptRunDecodesIsReadUnderTheAssumptionAgain(TestBase):

    def test_the_trusting_deobfuscation_writes_the_folded_text(self):
        rows = A_SPLICE_THE_KEPT_RUN_DECODES_THAT_HANDS_A_BUILT_IN_ON
        for source, (_, folded_text) in rows.items():
            for environment in ('universal', 'node'):
                with self.subTest(source=source, environment=environment):
                    self.assertEqual(folded(source, strict=False, environment=environment), folded_text)

    @requires_node
    def test_node_prints_the_same_for_the_program_and_for_the_folded_text(self):
        rows = A_SPLICE_THE_KEPT_RUN_DECODES_THAT_HANDS_A_BUILT_IN_ON
        for source, (prints, folded_text) in rows.items():
            with self.subTest(source=source):
                self.assertEqual((behavior(source), behavior(folded_text)), ((prints, None), (prints, None)))


class _PassCounter(PipelineObserver):

    def __init__(self):
        self.passes = 0

    def before(self, group: str, transformer: type, ast) -> None:
        self.passes += 1

    def fork(self) -> PipelineObserver:
        return self


class TestASecondRunNoFoldCanUseIsNotRun(TestBase):

    @staticmethod
    def _passes(source: str) -> int:
        counter = _PassCounter()
        deobfuscate(JsParser(source).parse(), observer=counter)
        return counter.passes

    def test_a_hand_off_no_fold_can_decide_costs_no_passes(self):
        head = "var k = Math.random() < 2 ? 'a' : 'b';"
        self.assertEqual(self._passes(F'{head} h([][k]);'), self._passes(F'{head} h([]);'))
