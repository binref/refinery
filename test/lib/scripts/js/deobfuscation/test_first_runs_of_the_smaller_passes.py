from __future__ import annotations

import inspect

from types import ModuleType
from typing import Callable

import pytest

from test import TestBase, skipped_without_batching
from test.lib.scripts.js.deobfuscation.base91_programs import HEAD, accessor, decoder
from test.lib.scripts.js.deobfuscation.selfcheck_programs import DOUBLE, DOUBLE_42, NEW_HELPERS
from test.lib.scripts.js.run import lines_of_a_first_run

from refinery.lib.scripts import Transformer
from refinery.lib.scripts.js.deobfuscation import argwrap, b91strings, globalfinder, modulemap, selfchecks, unshuffle

_ROTATION = 'function rot(arr, n) { for (var i = 0; i < n; i++) arr.push(arr.shift()); return arr; }'

_ROTATED = '["b", "c", "d", "e", "f", "g", "h", "i", "j", "a"]'


def _first_runs(program: Callable[[int], str], transformer: type[Transformer], *modules: ModuleType) -> Callable[[int], int]:
    return lambda count: lines_of_a_first_run(program(count), transformer, *modules)


def _guarded_function(k: int) -> str:
    return inspect.cleandoc(
        F"""
        function c{k}() {{
          {DOUBLE}
          function guarded() {{
            var h = guarded.memo || (guarded.memo = hashOf(double, 42));
            if (h === {DOUBLE_42}) {{ return double(...arguments); }} else {{ console.log("tampered"); }}
          }}
          return guarded({k});
        }}
        console.log(c{k}());
        """
    )


def _guarded_functions(count: int) -> str:
    return '\n'.join((NEW_HELPERS, *(_guarded_function(k) for k in range(count))))


def _wrappers_among_other_functions(count: int) -> str:
    return ' '.join(
        F'function w{k}() {{ w{k} = function () {{}}; }} w{k}(a{k} = {k}); function f{k}(x) {{ return x + {k}; }} g(a{k}, f{k});'
        for k in range(count)
    )


def _decoders_among_other_functions(count: int) -> str:
    return HEAD + ' '.join(
        F'function inner{k}() {{ var cache{k} = {{}}; {decoder(F"dec{k}")} {accessor(F"acc{k}", F"cache{k}", F"dec{k}")}'
        F' console[acc{k}(12)]({k}); }} inner{k}();'
        for k in range(count)
    )


def _rotations_among_other_functions(count: int) -> str:
    return _ROTATION + ' '.join(F'function f{k}() {{ return rot({_ROTATED}, 9); }} use(f{k}());' for k in range(count))


def _a_function_that_is_no_finder_and_as_many_callers(count: int) -> str:
    statements = ' '.join(F'u.v{k};' for k in range(count))
    callers = ' '.join(F'function c{k}() {{ return g(); }} use(c{k}());' for k in range(count))
    return F'function g() {{ {statements} return window; }} {callers}'


def _a_strict_program_of_maps(count: int) -> str:
    maps = ' '.join(F'function f{k}() {{ var m{k} = {{ k: "x{k}" }}; return m{k}; }} use(f{k}());' for k in range(count))
    return F'"use strict"; {maps}'


class TestAFirstRunOfEachSmallerPass(TestBase):

    def test_self_check_folding_grows_linearly_with_the_guarded_functions(self):
        self.assertWorkGrowsLinearly(_first_runs(_guarded_functions, selfchecks.JsSelfCheckFolding), 8)

    @skipped_without_batching
    def test_assignments_as_arguments_grow_linearly_with_the_wrappers_among_as_many_other_functions(self):
        self.assertWorkGrowsLinearly(_first_runs(_wrappers_among_other_functions, argwrap.JsAssignmentsAsFunctionArgs), 32)

    @pytest.mark.exhaustive
    def test_base91_strings_grow_linearly_with_the_decoders_among_as_many_other_functions(self):
        self.assertWorkGrowsLinearly(_first_runs(_decoders_among_other_functions, b91strings.JsBase91StringDecoder), 8)

    def test_array_unshuffle_grows_linearly_with_the_rotations_among_as_many_other_functions(self):
        self.assertWorkGrowsLinearly(_first_runs(_rotations_among_other_functions, unshuffle.JsArrayUnshuffle), 16)

    def test_global_finder_inlining_grows_linearly_with_a_function_that_is_no_finder_and_its_callers(self):
        self.assertWorkGrowsLinearly(
            _first_runs(_a_function_that_is_no_finder_and_as_many_callers, globalfinder.JsGlobalFinderInlining),
            32,
        )

    def test_module_map_unwrapping_costs_itself_nothing_for_a_strict_program(self):
        self.assertWorkDoesNotGrow(_first_runs(_a_strict_program_of_maps, modulemap.JsModuleMapUnwrapper, modulemap), 8)
