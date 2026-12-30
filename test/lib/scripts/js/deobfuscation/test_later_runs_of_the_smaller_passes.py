from __future__ import annotations

from types import ModuleType
from typing import Callable, NamedTuple

import pytest

from test import TestBase, skipped_without_pin
from test.lib.scripts.js.printing import top_statement_replaced
from test.lib.scripts.js.run import A_SMALL_FUNCTION, lines_of_a_later_run, making_small_return_zero

from refinery.lib.scripts import Transformer
from refinery.lib.scripts.js.deobfuscation import (
    antidbg,
    argwrap,
    b91strings,
    chosennames,
    debugtrap,
    flatfunctions,
    globalfinder,
    iifeaccessor,
    lzstrings,
    modulemap,
    paramcopy,
    parameters,
    restunpack,
    scramble,
    selfchecks,
    singleuse,
    stringarray,
    unpassed,
    unshuffle,
    wordcodes,
    wrappers,
)
from refinery.lib.scripts.js.deobfuscation.stringarray import arithmetic, codec, kits, rotation, templates

_MODULES_BESIDE = {
    stringarray: (arithmetic, codec, kits, rotation, templates, chosennames),
    antidbg: (chosennames,),
    debugtrap: (chosennames,),
}


class _Declined(NamedTuple):
    transformer: type[Transformer]
    module: ModuleType
    code: Callable[[int], str]

    @property
    def modules(self) -> tuple[ModuleType, ...]:
        return self.module, *_MODULES_BESIDE.get(self.module, ())


_DECLINED_BY_THE_FINDER = _Declined(
    globalfinder.JsGlobalFinderInlining,
    globalfinder,
    lambda k: F'function g{k}() {{ return {k}; }} g{k}();',
)

_DECLINED = (
    _Declined(
        paramcopy.JsParameterCopyCoalescing,
        paramcopy,
        lambda k: F'function p{k}(a_1) {{ var a; a = a_1; return a_1; }} p{k}(1);',
    ),
    _Declined(
        argwrap.JsAssignmentsAsFunctionArgs,
        argwrap,
        lambda k: F'function n{k}() {{ return {k}; }} n{k}();',
    ),
    _Declined(
        stringarray.JsStringArrayResolver,
        stringarray,
        lambda k: F'function s{k}() {{ var x = ["a", "b"]; return x; }} s{k}();',
    ),
    _DECLINED_BY_THE_FINDER,
    _Declined(
        globalfinder.JsGlobalFinderInlining,
        globalfinder,
        lambda k: F'function g{k}() {{ return window.location; }} g{k}();',
    ),
    _Declined(
        wrappers.JsCallWrapperInliner,
        wrappers,
        lambda k: F'function w{k}(a) {{ return t(a); }} w{k}(f());',
    ),
    _Declined(
        lzstrings.JsLZStringDecoder,
        lzstrings,
        lambda k: F'L{k}.decompressFromUTF16("x");',
    ),
    _Declined(
        flatfunctions.JsFunctionUnflattening,
        flatfunctions,
        lambda k: F'function F{k}(x) {{ return G{k}(x); }} F{k}(1);',
    ),
    _Declined(
        flatfunctions.JsFunctionUnflattening,
        flatfunctions,
        lambda k: F'function F{k}() {{ return f{k}.apply(this, arguments); }} F{k}();',
    ),
    _Declined(
        selfchecks.JsSelfCheckFolding,
        selfchecks,
        lambda k: F'function c{k}(x) {{ if (x === 5) {{ use(x); }} }} c{k}(1);',
    ),
    _Declined(
        selfchecks.JsSelfCheckFolding,
        selfchecks,
        lambda k: F'function c{k}(a) {{ a.splice(1, 1); setTimeout(a, 0); }} c{k}([]);',
    ),
    _Declined(
        antidbg.JsRemoveSelfDefending,
        antidbg,
        lambda k: F'h{k}(this, function () {{ return {k}; }});',
    ),
    _Declined(
        debugtrap.JsRemoveDebuggerTrap,
        debugtrap,
        lambda k: F'function t{k}(r) {{ function p(c) {{ use(c); p(++c); }} try {{ p(r); }} catch (e) {{}} }} t{k}({k});',
    ),
    _Declined(
        unshuffle.JsArrayUnshuffle,
        unshuffle,
        lambda k: F'r{k}([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 3);',
    ),
    _Declined(
        b91strings.JsBase91StringDecoder,
        b91strings,
        lambda k: F'function d{k}(s) {{ return s; }} d{k}(1);',
    ),
    _Declined(
        restunpack.JsRestArrayUnpacking,
        restunpack,
        lambda k: F'function q{k}(...s) {{ s.length = 1; return s; }} q{k}(1);',
    ),
    _Declined(
        unpassed.JsUnpassedParameters,
        unpassed,
        lambda k: F'function u{k}(a, b) {{ if (!b) {{ b = function () {{}}; }} return a(b); }} u{k}(use, use);',
    ),
    _Declined(
        iifeaccessor.JsIIFEAccessorPromoter,
        iifeaccessor,
        lambda k: F'var i{k} = function () {{ return {k}; }}();',
    ),
    _Declined(
        modulemap.JsModuleMapUnwrapper,
        modulemap,
        lambda k: F'var m{k} = {{ k: {k} }}; use(m{k});',
    ),
    _Declined(
        b91strings.JsBase91AccessorDecoys,
        b91strings,
        lambda k: F'var e{k} = function (a, b) {{ return a + b; }}; e{k}(1, 2);',
    ),
    _Declined(
        parameters.JsRestPatternParameters,
        parameters,
        lambda k: F'function v{k}(...[a, b]) {{ return a + b; }} use(v{k}.length);',
    ),
    _Declined(
        singleuse.JsSingleUseFunctionInliner,
        singleuse,
        lambda k: F'function o{k}() {{ use({k}); }} o{k}(); o{k}();',
    ),
    _Declined(
        scramble.JsScrambleStringDecoder,
        scramble,
        lambda k: F'class K{k} {{ decode(x) {{ return x; }} }} use(new K{k}());',
    ),
    _Declined(
        wordcodes.JsWordCodeDecoder,
        wordcodes,
        lambda k: F"(function (p, a, c, k, e, d) {{ return p; }})('{k}', 62, 1, ['w'], 0, {{}});",
    ),
)


def _declined(row: _Declined, size: int) -> str:
    return ' '.join(row.code(k) for k in range(size))


@pytest.mark.exhaustive
class TestALaterRunOfEachSmallerPass(TestBase):

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_it_nothing_for_another_function_however_large(self):
        for row in _DECLINED:
            with self.subTest(row.transformer.__name__, code=row.code(0)):
                self.assertWorkDoesNotGrow(
                    lambda size: lines_of_a_later_run(
                        F'var big = function () {{ {_declined(row, size)} }}; big(); {A_SMALL_FUNCTION} console.log(small());',
                        making_small_return_zero,
                        row.transformer,
                    ),
                    10,
                )

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_the_pass_itself_nothing_for_the_statements_at_the_top(self):
        for row in _DECLINED:
            with self.subTest(row.transformer.__name__, code=row.code(0)):
                self.assertWorkDoesNotGrow(
                    lambda size: lines_of_a_later_run(
                        F'{_declined(row, size)} {A_SMALL_FUNCTION} console.log(small());',
                        making_small_return_zero,
                        row.transformer,
                        *row.modules,
                    ),
                    10,
                )

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_the_pass_itself_nothing_for_the_function_around_it(self):
        for row in _DECLINED:
            with self.subTest(row.transformer.__name__, code=row.code(0)):
                self.assertWorkDoesNotGrow(
                    lambda size: lines_of_a_later_run(
                        F'var big = function () {{ {A_SMALL_FUNCTION} {_declined(row, size)} }}; big();',
                        making_small_return_zero,
                        row.transformer,
                        *row.modules,
                    ),
                    10,
                )

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_it_nothing_for_a_function_no_edit_touched_however_large(self):
        for row in _DECLINED:
            with self.subTest(row.transformer.__name__, code=row.code(0)):
                self.assertWorkDoesNotGrow(
                    lambda size: lines_of_a_later_run(
                        F'var big = function () {{ {_declined(row, size)} }}; big(); use(0);',
                        lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1);'),
                        row.transformer,
                    ),
                    10,
                )


class TestALaterRunOfGlobalFinderInlining(TestBase):

    @skipped_without_pin
    def test_an_edit_in_a_function_costs_it_nothing_for_the_other_calls_of_the_function_calling_it(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {A_SMALL_FUNCTION} use(small()); {_declined(_DECLINED_BY_THE_FINDER, size)} }}; big();',
                making_small_return_zero,
                globalfinder.JsGlobalFinderInlining,
                globalfinder,
            )

        self.assertWorkDoesNotGrow(work, 10)
