from __future__ import annotations

import pytest

from test import TestBase, lines_executed
from test.lib.scripts import guard
from test.lib.scripts.guard import HeldModelRead, guarding
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import set_value
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.model import JsIdentifier, JsScript
from refinery.lib.scripts.js.parser import JsParser


def _parse() -> JsScript:
    return JsParser('var a = 1; function f() { return a; } f();').parse()


def _rename_the_call(ast: JsScript) -> None:
    callee = [node for node in ast.walk_in_order() if isinstance(node, JsIdentifier) and node.name == 'f'][-1]
    set_value(callee, 'name', 'g')


class TestAModelIsReadOnlyForTheTreeItDescribes(KeptAnalysisTest):

    def test_a_model_read_after_an_edit_outside_a_pin_is_refused(self):
        with guarding():
            ast = _parse()
            model = ModelCache(ast).model
            _rename_the_call(ast)
            with self.assertRaises(HeldModelRead):
                model.root_scope

    def test_a_scope_read_after_an_edit_outside_a_pin_is_refused(self):
        with guarding():
            ast = _parse()
            scope = ModelCache(ast).model.root_scope
            _rename_the_call(ast)
            with self.assertRaises(HeldModelRead):
                scope.bindings

    def test_a_model_read_inside_the_pin_it_was_built_in_is_answered(self):
        with guarding():
            ast = _parse()
            cache = ModelCache(ast)
            with cache.pinned():
                model = cache.model
                _rename_the_call(ast)
                self.assertIn('f', model.root_scope.bindings)

    def test_a_model_a_second_cache_over_the_tree_served_is_answered_inside_a_pin_of_the_first(self):
        with guarding():
            ast = _parse()
            cache = ModelCache(ast)
            cache.model
            ModelCache(ast).model
            with cache.pinned():
                model = cache.model
                _rename_the_call(ast)
                self.assertIn('f', model.root_scope.bindings)

    def test_a_model_read_after_an_edit_through_a_second_cache_outside_its_pin_is_refused(self):
        with guarding():
            ast = _parse()
            cache = ModelCache(ast)
            other = ModelCache(ast)
            model = other.model
            self.assertIs(cache.model, model)
            with other.pinned():
                _rename_the_call(ast)
            with self.assertRaises(HeldModelRead):
                model.root_scope

    def test_a_derived_model_built_before_a_renewal_is_refused_after_it(self):
        with guarding():
            ast = _parse()
            cache = ModelCache(ast)
            with cache.pinned():
                flow = cache.control_flow
                _rename_the_call(ast)
                cache.renew()
                with self.assertRaises(HeldModelRead):
                    flow.graphs

    def test_a_derived_model_taken_before_an_edit_is_refused_after_the_cache_serves_it_again(self):
        with guarding():
            ast = _parse()
            cache = ModelCache(ast)
            effects = cache.effects
            writes = cache.intrinsic_writes
            _rename_the_call(ast)
            cache.effects
            cache.intrinsic_writes
            with self.assertRaises(HeldModelRead):
                effects.summary_of
            with self.assertRaises(HeldModelRead):
                writes.names

    def test_a_model_the_cache_serves_after_an_edit_is_answered(self):
        with guarding():
            ast = _parse()
            cache = ModelCache(ast)
            cache.model
            _rename_the_call(ast)
            self.assertIn('f', cache.model.root_scope.bindings)

    def test_a_model_built_outside_a_cache_is_answered_after_an_edit(self):
        with guarding():
            ast = _parse()
            model = build_semantic_model(ast)
            _rename_the_call(ast)
            self.assertIn('f', model.root_scope.bindings)


class TestServingAModelUnderTheCheck(KeptAnalysisTest):

    def test_stamping_a_model_served_runs_no_line_of_refinery_for_each_of_its_scopes(self):
        def work(count: int) -> int:
            with guarding():
                cache = ModelCache(JsParser(' '.join(F'function f{k}() {{ return {k}; }}' for k in range(count))).parse())
                model = cache.model
                return lines_executed(lambda: guard._stamp(cache, 'model', model))

        self.assertWorkDoesNotGrow(work, 10)


class TestAnOutdatedModelIsRefusedWhereTheRunAsksForIt(TestBase):

    @pytest.fixture(autouse=True)
    def _take_the_options_of_the_run(self, pytestconfig):
        self.refusing = pytestconfig.getoption('extent') != 'regular' or pytestconfig.getoption('--check-kept')

    def test_a_model_read_after_an_edit_is_refused_in_an_exhaustive_and_an_expensive_run_only(self):
        ast = _parse()
        model = ModelCache(ast).model
        _rename_the_call(ast)
        try:
            model.root_scope
        except HeldModelRead:
            refused = True
        else:
            refused = False
        self.assertEqual(refused, self.refusing)
