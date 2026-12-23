from __future__ import annotations

import gc
import weakref

from typing import Callable, TypeVar
from unittest import mock

from test import lines_executed, opportunity
from test.lib.scripts.js.sitecheck import UnreportedSitesChange
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import Node, set_child, set_child_list
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.changes import ModelChange, RecordChange, TamperingChange, TamperingFact, Unknown
from refinery.lib.scripts.js.analysis.intrinsics import SpeculationRefuted
from refinery.lib.scripts.js.analysis.tampering import TamperingModel, _Gathered
from refinery.lib.scripts.js.model import (
    JsBlockStatement,
    JsCallExpression,
    JsClassDeclaration,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsNumericLiteral,
    JsObjectPattern,
    JsReturnStatement,
    JsScript,
    JsStaticBlock,
    JsVariableDeclarator,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.modelcache import KeptResultDisagrees, ModelCacheBase

_N = TypeVar('_N', bound=Node)


def _parse(source: str) -> JsScript:
    return JsParser(source).parse()


def _zero() -> JsNumericLiteral:
    return JsNumericLiteral(value=0, raw='0')


def _function(root: Node, name: str) -> JsFunctionDeclaration:
    for node in root.walk():
        if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name:
            return node
    raise LookupError(name)


def _body(function: JsFunctionDeclaration) -> JsBlockStatement:
    if (body := function.body) is None:
        raise LookupError('body')
    return body


def _call_of(root: Node, callee: str) -> JsCallExpression:
    for node in root.walk():
        if isinstance(node, JsCallExpression) and isinstance(node.callee, JsIdentifier) and node.callee.name == callee:
            return node
    raise LookupError(callee)


def _declarator(root: Node, name: str) -> JsVariableDeclarator:
    for node in root.walk():
        if isinstance(node, JsVariableDeclarator) and isinstance(node.id, JsIdentifier) and node.id.name == name:
            return node
    raise LookupError(name)


def _the_join(root: Node) -> JsCallExpression:
    for node in root.walk():
        if (
            isinstance(node, JsCallExpression)
            and isinstance(node.callee, JsMemberExpression)
            and isinstance(node.callee.property, JsIdentifier)
            and node.callee.property.name == 'join'
        ):
            return node
    raise LookupError('join')


def _first(root: Node, kind: type[_N]) -> _N:
    for node in root.walk():
        if isinstance(node, kind):
            return node
    raise LookupError(kind.__name__)


def _expression(source: str) -> Node:
    statement = _parse(source).body[0]
    assert isinstance(statement, JsExpressionStatement) and statement.expression is not None
    return statement.expression


def _calls(root: Node) -> list[Node]:
    return [node for node in root.walk_in_order() if isinstance(node, JsCallExpression)]


def _find_the_sites(cache: ModelCache) -> None:
    with cache.pinned():
        cache.warm('_tampering')


def _fresh(cache: ModelCache) -> TamperingModel:
    return TamperingModel(cache.model, cache.effects, cache.dominance, cache.cycles, cache.described)


def _every_answer(cache: ModelCache, tampering: TamperingModel) -> list[bool]:
    return [tampering.builtins_intact_at(call) for call in _calls(cache.model.root)]


class TestKeptSitesAnswerAsOnesFoundFromScratch(KeptAnalysisTest):

    def _assertFollows(self, source: str, edit: Callable[[JsScript], object], before: bool, after: bool):
        ast = _parse(source)
        cache = ModelCache(ast)
        _find_the_sites(cache)
        self.assertEqual(cache.builtins_intact_at(_the_join(ast)), before)
        edit(ast)
        _find_the_sites(cache)
        self.assertEqual(_every_answer(cache, cache.tampering), _every_answer(cache, _fresh(cache)))
        self.assertEqual(cache.builtins_intact_at(_the_join(ast)), after)

    def _assertFollowsInsideATrial(self, source: str, edit: Callable[[JsScript], object], before: bool, after: bool):
        ast = _parse(source)
        cache = ModelCache(ast)
        _find_the_sites(cache)
        with cache.trial():
            edit(ast)
            _find_the_sites(cache)
            self.assertEqual(_every_answer(cache, cache.tampering), _every_answer(cache, _fresh(cache)))
            self.assertEqual(cache.builtins_intact_at(_the_join(ast)), after)
        _find_the_sites(cache)
        self.assertEqual(_every_answer(cache, cache.tampering), _every_answer(cache, _fresh(cache)))
        self.assertEqual(cache.builtins_intact_at(_the_join(ast)), before)

    def test_the_check_refuses_kept_sites_whose_count_of_distinct_sites_drifted(self):
        ast = _parse('function k(x) { return 0; } function f() { k(globalThis); } function g() { return 1; } f(); g();')
        cache = ModelCache(ast)
        _find_the_sites(cache)
        cache.tampering._state.gathered.distinct += 1
        set_child_list(_body(_function(ast, 'g')), 'body', list(_parse('return 2;').body))
        with self.assertRaisesRegex(KeptResultDisagrees, '_tampering'):
            cache.tampering

    def test_a_call_handing_over_the_global_object_that_stops_handing_it_over(self):
        self._assertFollows(
            'function k(x) { return 0; } function f() { k(globalThis); } f(); console.log([1, 2].join());',
            lambda ast: set_child_list(_call_of(_function(ast, 'f'), 'k'), 'arguments', [_zero()]),
            before=False,
            after=True,
        )

    def test_a_call_handing_over_the_global_object_put_in_a_function_that_held_no_site(self):
        self._assertFollows(
            'function k(x) { return 0; } function f() { return 1; } f(); console.log([1, 2].join());',
            lambda ast: set_child_list(_body(_function(ast, 'f')), 'body', list(_parse('k(globalThis); return 1;').body)),
            before=True,
            after=False,
        )

    def test_a_call_in_another_function_whose_argument_comes_to_name_the_global_object(self):
        self._assertFollows(
            'var o = {}; function k(x) { return 0; } function f() { k(o); } f(); console.log([1, 2].join());',
            lambda ast: set_child(_declarator(ast, 'o'), 'init', JsIdentifier(name='globalThis')),
            before=True,
            after=False,
        )

    def test_an_eval_put_in_a_function_called_before_the_point(self):
        self._assertFollows(
            'function f(s) { return s; } f(""); console.log([1, 2].join());',
            lambda ast: set_child_list(_body(_function(ast, 'f')), 'body', list(_parse('eval(s);').body)),
            before=True,
            after=False,
        )

    def test_a_call_in_another_function_whose_callee_comes_to_hold_the_function_constructor(self):
        self._assertFollows(
            'var F = Object; function f() { return F("return 1"); } f(); console.log([1, 2].join());',
            lambda ast: set_child(_declarator(ast, 'F'), 'init', JsIdentifier(name='Function')),
            before=True,
            after=False,
        )

    def test_a_call_in_another_function_whose_callee_stops_holding_the_function_constructor(self):
        self._assertFollows(
            'var F = Function; function f() { return F("return 1"); } f(); console.log([1, 2].join());',
            lambda ast: set_child(_declarator(ast, 'F'), 'init', JsIdentifier(name='Object')),
            before=False,
            after=True,
        )

    def test_a_function_built_from_text_that_another_function_stops_calling(self):
        self._assertFollows(
            'var h = Function("return 1"); function f() { h(); } f(); console.log([1, 2].join());',
            lambda ast: set_child_list(_body(_function(ast, 'f')), 'body', []),
            before=False,
            after=True,
        )

    def test_a_call_with_a_key_no_text_spells_that_comes_to_spell_one(self):
        self._assertFollows(
            'var o = {}; function f(k) { return o[k](); } f("a"); console.log([1, 2].join());',
            lambda ast: set_child(_first(_function(ast, 'f'), JsCallExpression), 'callee', _expression('o.a')),
            before=False,
            after=True,
        )

    def test_a_call_in_the_computed_key_of_a_field_that_stops_handing_over_the_global_object(self):
        self._assertFollows(
            'function k(x) { return 0; } class C { [k(globalThis)] = 1; } console.log([1, 2].join());',
            lambda ast: set_child_list(_call_of(ast, 'k'), 'arguments', [_zero()]),
            before=False,
            after=True,
        )

    def test_a_call_in_a_static_block_that_stops_handing_over_the_global_object(self):
        self._assertFollows(
            'function k(x) { return 0; } class C { static { k(globalThis); } } console.log([1, 2].join());',
            lambda ast: set_child_list(_call_of(_first(ast, JsStaticBlock), 'k'), 'arguments', [_zero()]),
            before=False,
            after=True,
        )

    def test_a_call_in_a_nested_function_that_stops_handing_over_the_global_object(self):
        self._assertFollows(
            'function k(x) { return 0; } function outer() { function inner() { k(globalThis); } inner(); }'
            ' outer(); console.log([1, 2].join());',
            lambda ast: set_child_list(_call_of(_function(ast, 'inner'), 'k'), 'arguments', [_zero()]),
            before=False,
            after=True,
        )

    def test_a_call_of_a_function_built_from_text_that_comes_to_run_in_a_function_called_after_the_point(self):
        def edit(ast: JsScript):
            outer = _first(ast, JsFunctionExpression).body
            assert isinstance(outer, JsBlockStatement)
            statement = _call_of(ast, 'h').parent
            set_child_list(outer, 'body', [node for node in outer.body if node is not statement])
            set_child_list(_body(_function(ast, 'later')), 'body', [statement])

        self._assertFollows(
            '(function () { var h = Function("return 1"); h(); function later() {}'
            ' console.log([1, 2].join()); later(); })();',
            edit,
            before=False,
            after=True,
        )

    def test_a_field_whose_initializer_stops_handing_over_the_global_object(self):
        self._assertFollows(
            'function k(x) { return 0; } class C { y = k(globalThis); } new C(); console.log([1, 2].join());',
            lambda ast: set_child_list(_call_of(ast, 'k'), 'arguments', [_zero()]),
            before=False,
            after=True,
        )

    def test_a_top_level_call_that_stops_handing_over_the_global_object_beside_a_top_level_site_after_the_point(self):
        self._assertFollows(
            'var o = {}; function k(x) { return 0; } k(globalThis); console.log([1, 2].join()); o[n]();',
            lambda ast: set_child_list(_call_of(ast, 'k'), 'arguments', [_zero()]),
            before=False,
            after=True,
        )

    def test_a_static_block_whose_class_comes_to_be_declared_in_a_function_called_after_the_point(self):
        def edit(ast: JsScript):
            statement = _first(ast, JsClassDeclaration)
            set_child_list(ast, 'body', [node for node in ast.body if node is not statement])
            set_child_list(_body(_function(ast, 'later')), 'body', [statement])

        self._assertFollows(
            'function k(x) { return 0; } function later() {} class C { static { k(globalThis); } }'
            ' console.log([1, 2].join()); later();',
            edit,
            before=False,
            after=True,
        )

    def test_a_destructuring_of_the_global_object_that_comes_to_take_out_the_function_constructor(self):
        def edit(ast: JsScript):
            pattern = _first(ast, JsObjectPattern)
            taken = _first(_parse('const {eval, Function} = globalThis;'), JsObjectPattern).properties[1]
            set_child_list(pattern, 'properties', [*pattern.properties, taken])

        self._assertFollows(
            '(function () { const {eval} = globalThis; function later() { eval("1"); }'
            ' function caller() { Function("x")(); } caller(); console.log([1, 2].join()); later(); })();',
            edit,
            before=False,
            after=False,
        )

    def test_a_call_handing_over_the_global_object_that_stops_inside_a_trial_and_its_undo(self):
        self._assertFollowsInsideATrial(
            'function k(x) { return 0; } function f() { k(globalThis); } f(); console.log([1, 2].join());',
            lambda ast: set_child_list(_call_of(_function(ast, 'f'), 'k'), 'arguments', [_zero()]),
            before=False,
            after=True,
        )


class TestTheFactsOfTheSitesAreReported(KeptAnalysisTest):

    def test_a_finding_after_an_update_whose_report_does_not_name_that_the_sites_changed_fails(self):
        ast = _parse('function k(x) { return 0; } function f() { k(globalThis); k(globalThis); } function g() { return 1; } f(); g();')
        cache = ModelCache(ast)
        _find_the_sites(cache)
        with mock.patch.object(_Gathered, '_move', lambda self, site, times: None):
            set_child_list(_body(_function(ast, 'g')), 'body', list(_parse('k(globalThis); return 1;').body))
            with self.assertRaises(UnreportedSitesChange):
                _find_the_sites(cache)

    def test_an_edit_after_which_a_site_is_reached_less_often_reports_no_change_of_the_sites(self):
        ast = _parse('function f() { var h = Function("a"); h = Function("b"); h(); } f(); console.log([1, 2].join());')
        reads = frozenset({ModelChange, RecordChange, TamperingChange})
        cache = ModelCache(ast)
        before = cache.standing(reads, reads)
        body = _body(_function(ast, 'f'))
        set_child_list(body, 'body', [body.body[0], body.body[2]])
        after = cache.standing(reads, reads)
        self.assertNotIn(TamperingFact.SITES, before.until(after).known(TamperingChange).facts)

    def test_a_tree_whose_sites_the_check_took_is_freed_once_nothing_holds_it(self):
        def checked() -> weakref.ref[JsScript]:
            ast = _parse('function k(x) { return 0; } function f() { k(globalThis); } function g() { return 1; } f(); g();')
            cache = ModelCache(ast)
            _find_the_sites(cache)
            set_child_list(_body(_function(ast, 'g')), 'body', list(_parse('k(globalThis); return 1;').body))
            _find_the_sites(cache)
            return weakref.ref(ast)

        tree = checked()
        gc.collect()
        self.assertIsNone(tree())


class TestAReaderOfTheSitesStandsOnlyWhereItReadsWhatChanged(KeptAnalysisTest):

    def test_a_reader_standing_while_the_run_assumes_does_not_read_that_the_sites_stayed_where_a_site_came(self):
        ast = _parse(
            'function k(x) { return 0; } function f() { return [1, 2].join(); } function u() { return 5; }'
            ' u(); console.log(f()); function w(o) { return o; } w(Object.prototype);'
        )
        reads = frozenset({ModelChange, RecordChange, TamperingChange})
        cache = ModelCache(ast)
        join = _the_join(ast)
        self.assertTrue(cache.builtins_intact_at(join))
        before = cache.standing(reads, reads)
        with cache.speculating():
            set_child_list(_body(_function(ast, 'u')), 'body', list(_parse('k(globalThis); return 5;').body))
            cache.effects
            cache.tampering.at_most_once(join)
            between = cache.standing(reads, reads)
            read = [before.until(between).of(TamperingChange)]
            self.assertFalse(cache.builtins_intact_at(join))
            after = cache.standing(reads, reads)
            read.append(between.until(after).of(TamperingChange))
        self.assertTrue(any(isinstance(report, Unknown) or TamperingFact.SITES in report.facts for report in read))

    def test_a_reader_asking_the_sites_while_the_run_assumes_ends_no_assumption(self):
        ast = _parse(
            'var p = [].constructor; function f() { p.x = 1; var o = {}; o.__proto__[k()] = 1; }'
            ' function g() { Object.prototype.a = 1; } function h() { return 0; }'
        )
        reads = frozenset({ModelChange, RecordChange, TamperingChange})
        cache = ModelCache(ast)
        assuming: list[bool] = []
        with self.assertRaises(SpeculationRefuted):
            with cache.speculating():
                cache.intrinsic_writes
                set_child_list(_body(_function(ast, 'h')), 'body', list(_parse('Object.prototype.b = 1; return 0;').body))
                cache.standing(reads, reads)
                assuming.append(cache.assuming)
        self.assertEqual(assuming, [True])


class TestTheCostOfKeepingTheSites(KeptAnalysisTest):

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(ModelCacheBase, 'check_reuse', False)
        patch.start()
        self.addCleanup(patch.stop)

    @classmethod
    def _work_after_editing_small(cls, source: str) -> int:
        def edit(ast: JsScript):
            returned = next(node for node in _function(ast, 'small').walk() if isinstance(node, JsReturnStatement))
            set_child(returned, 'argument', _zero())

        return cls._work_after(source, edit)

    @staticmethod
    def _work_after(source: str, edit: Callable[[JsScript], object]) -> int:
        ast = _parse(source)
        cache = ModelCache(ast)
        _find_the_sites(cache)
        edit(ast)
        cache.model
        cache.control_flow
        cache.binding_records
        cache.effects
        cache.dominance
        cache.cycles
        return lines_executed(lambda: cache.tampering)

    def test_two_parses_of_one_program_cost_answering_at_a_point_the_same(self):
        others = ' '.join(F'function f{index}() {{ k(globalThis); }}' for index in range(24))
        calls = ' '.join(F'f{index}();' for index in range(24))
        source = (
            F'function k(x) {{ return 0; }} function g() {{ k(globalThis); }} {others}'
            F' g(); console.log([1, 2].join()); {calls}'
        )

        def work() -> int:
            ast = _parse(source)
            cache = ModelCache(ast)
            _find_the_sites(cache)
            return lines_executed(lambda: cache.builtins_intact_at(_the_join(ast)))

        self.assertEqual(len({work() for _ in range(6)}), 1)

    def test_two_parses_of_one_program_cost_finding_the_sites_the_same_after_an_edit_every_part_reads(self):
        statements = ' '.join(F'o[n{index}](a);' for index in range(60))
        source = F'var g = 1; var o = {{}}; {statements} console.log([1, 2].join());'

        def work() -> int:
            return self._work_after(source, lambda ast: set_child(_declarator(ast, 'g'), 'init', JsIdentifier(name='globalThis')))

        self.assertEqual(len({work() for _ in range(6)}), 1)

    def test_an_edit_in_one_top_level_statement_costs_finding_the_sites_nothing_for_the_others_however_many(self):
        def work(count: int) -> int:
            others = ' '.join(F'k(globalThis); o[n{index}]();' for index in range(count))
            return self._work_after(
                F'var o = {{}}; function k(x) {{ return 0; }} {others} use(1); console.log([1, 2].join());',
                lambda ast: set_child_list(_call_of(ast, 'use'), 'arguments', [_zero()]),
            )

        self.assertWorkDoesNotGrow(work, 10)

    def test_an_edit_in_one_top_level_statement_costs_finding_the_sites_nothing_for_the_places_code_may_run_in_the_others(self):
        def work(count: int) -> int:
            others = ' '.join(F'eval(s{index}); setTimeout(s{index}); use(window[k{index}]);' for index in range(count))
            return self._work_after(
                F'{others} f(1); console.log([1, 2].join());',
                lambda ast: set_child_list(_call_of(ast, 'f'), 'arguments', [_zero()]),
            )

        self.assertWorkDoesNotGrow(work, 10)

    def test_an_edit_in_a_statement_where_code_may_run_costs_finding_the_sites_nothing_for_the_places_in_the_others(self):
        def work(count: int) -> int:
            others = ' '.join(F'eval(s{index});' for index in range(count))
            return self._work_after(
                F'eval(s); {others} console.log([1, 2].join());',
                lambda ast: set_child_list(_call_of(ast, 'eval'), 'arguments', [JsIdentifier(name='t')]),
            )

        self.assertWorkDoesNotGrow(work, 10)

    def test_an_edit_in_one_function_costs_finding_the_sites_nothing_for_the_places_code_may_run_in_another(self):
        def work(count: int) -> int:
            body = ' '.join(F'eval(s{index}); setTimeout(s{index}); use(window[k{index}]);' for index in range(count))
            return self._work_after_editing_small(
                F'function big() {{ {body} }} function small() {{ return use(1); }} big(); small();'
                ' console.log([1, 2].join());'
            )

        self.assertWorkDoesNotGrow(work, 10)

    def test_an_edit_in_one_function_costs_finding_the_sites_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            body = ' '.join(F'k(globalThis); use(o.a{index}); o[n{index}]();' for index in range(size))
            return self._work_after_editing_small(
                F'var o = {{}}; function k(x) {{ return 0; }} function big() {{ {body} }}'
                ' function small() { return use(1); } big(); small(); console.log([1, 2].join());'
            )

        self.assertWorkDoesNotGrow(work, 10)

    @opportunity
    def test_an_edit_in_one_function_costs_asking_whether_a_point_at_the_end_of_a_chain_of_calls_runs_once_nothing_for_the_chain(self):
        def work(length: int) -> int:
            chain = ' '.join(F'function f{index}() {{ return f{index - 1}(); }}' for index in range(1, length + 1))
            ast = _parse(F'function f0() {{ return [1, 2].join(); }} {chain} f{length}(); function small() {{ return use(1); }} small();')
            cache = ModelCache(ast)
            _find_the_sites(cache)
            point = _the_join(ast)
            cache.tampering.at_most_once(point)
            returned = next(node for node in _function(ast, 'small').walk() if isinstance(node, JsReturnStatement))
            set_child(returned, 'argument', _zero())
            for slot in ('model', 'control_flow', 'binding_records', 'effects', 'dominance', 'cycles', 'tampering'):
                getattr(cache, slot)
            return lines_executed(lambda: cache.tampering.at_most_once(point))

        self.assertWorkDoesNotGrow(work, 10)

    def test_an_edit_in_one_function_costs_finding_the_sites_nothing_for_other_functions_however_many(self):
        def work(count: int) -> int:
            others = ' '.join(F'function f{index}() {{ k(globalThis); return o[n{index}](); }} f{index}();' for index in range(count))
            return self._work_after_editing_small(
                F'var o = {{}}; function k(x) {{ return 0; }} {others}'
                ' function small() { return use(1); } small(); console.log([1, 2].join());'
            )

        self.assertWorkDoesNotGrow(work, 10)
