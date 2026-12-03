from __future__ import annotations

import gc
import weakref

from typing import Callable, TypeVar
from unittest import mock

from test import lines_executed
from test.lib.scripts import guard
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import Node, _remove_from_parent, set_child, set_child_list
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.liveness import LivenessModel, build_liveness
from refinery.lib.scripts.js.analysis.model import Binding
from refinery.lib.scripts.js.model import (
    JsBlockStatement,
    JsCallExpression,
    JsCatchClause,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsNumericLiteral,
    JsPropertyDefinition,
    JsReturnStatement,
    JsScript,
    JsStaticBlock,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWithStatement,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.modelcache import ModelCacheBase


_N = TypeVar('_N', bound=Node)


def _parse(source: str) -> JsScript:
    return JsParser(source).parse()


def _first(root: Node, kind: type[_N]) -> _N:
    for node in root.walk():
        if isinstance(node, kind):
            return node
    raise LookupError(kind.__name__)


def _statement_calling(root: Node, callee: str) -> JsExpressionStatement:
    for node in root.walk():
        if (
            isinstance(node, JsExpressionStatement)
            and isinstance(call := node.expression, JsCallExpression)
            and isinstance(call.callee, JsIdentifier)
            and call.callee.name == callee
        ):
            return node
    raise LookupError(callee)


def _function(root: Node, name: str) -> JsFunctionDeclaration:
    for node in root.walk():
        if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name:
            return node
    raise LookupError(name)


def _replace_the_with_by_its_body(root: JsScript) -> None:
    statement = _first(root, JsWithStatement)
    block = statement.body
    holder = statement.parent
    if block is None or not isinstance(holder, (JsScript, JsBlockStatement)):
        raise LookupError('with')
    set_child(statement, 'body', None)
    set_child_list(holder, 'body', [block if node is statement else node for node in holder.body])


def _body(function: JsFunctionDeclaration) -> JsBlockStatement:
    if (body := function.body) is None:
        raise LookupError('body')
    return body


def _declared(root: Node, name: str) -> JsIdentifier:
    for node in root.walk():
        if isinstance(node, JsVariableDeclarator) and isinstance(node.id, JsIdentifier) and node.id.name == name:
            return node.id
    raise LookupError(name)


def _returned(function: JsFunctionDeclaration) -> JsReturnStatement:
    for node in function.walk():
        if isinstance(node, JsReturnStatement):
            return node
    raise LookupError('return')


def _call(function: JsFunctionDeclaration, callee: str) -> JsCallExpression:
    for node in function.walk():
        if isinstance(node, JsCallExpression) and isinstance(node.callee, JsIdentifier) and node.callee.name == callee:
            return node
    raise LookupError(callee)


def _zero() -> JsNumericLiteral:
    return JsNumericLiteral(value=0, raw='0')


def _script_binding(cache: ModelCache, name: str) -> Binding:
    return cache.model.root_scope.bindings[name]


def _solve_every_graph(cache: ModelCache) -> None:
    with cache.pinned():
        cache.warm('_liveness')


def _every_answer(cache: ModelCache, liveness: LivenessModel) -> dict[tuple[str, int, int], object]:
    model = cache.model
    functions = list(cache.control_flow.owners())
    bindings: dict[int, Binding] = {}
    answers: dict[tuple[str, int, int], object] = {}
    for node in model.root.walk():
        if not isinstance(node, JsIdentifier):
            continue
        for binding in (model.binding_of(node), model.resolve(node) if model.knows(node) else None):
            if binding is not None:
                bindings[id(binding)] = binding
        answers['dead', id(node), 0] = liveness.is_dead_store(node)
        around = liveness.live_around(node)
        answers['around', id(node), 0] = None if around is None else frozenset(map(id, around))
    for binding in bindings.values():
        owner = liveness.pseudo_local_owner(binding)
        answers['owner', id(binding), 0] = None if owner is None else id(owner)
        for function in functions:
            answers['entry', id(binding), id(function)] = liveness.is_dead_on_entry(binding, function)
    return answers


class TestKeptLivenessFollowsWhatItsAnswersRead(KeptAnalysisTest):

    def test_a_store_read_later_stays_live_where_the_closure_reading_its_variable_stops_reading_it(self):
        ast = _parse('function f() { var x = 1; use(x); x = 2; function g() { return x; } return g(); } f();')
        cache = ModelCache(ast)
        _solve_every_graph(cache)
        store = _declared(ast, 'x')
        self.assertFalse(cache.liveness.is_dead_store(store))
        set_child(_returned(_function(ast, 'g')), 'argument', _zero())
        _solve_every_graph(cache)
        self.assertFalse(cache.liveness.is_dead_store(store))

    def test_a_store_nothing_reads_turns_dead_where_the_closure_reading_its_variable_stops_reading_it(self):
        ast = _parse('function f() { var x = 1; x = 2; function g() { return x; } return g() + x; } f();')
        cache = ModelCache(ast)
        _solve_every_graph(cache)
        store = _declared(ast, 'x')
        self.assertFalse(cache.liveness.is_dead_store(store))
        set_child(_returned(_function(ast, 'g')), 'argument', _zero())
        _solve_every_graph(cache)
        self.assertTrue(cache.liveness.is_dead_store(store))

    def test_a_script_variable_read_on_entry_stays_live_on_entry_where_it_becomes_one_functions_own(self):
        ast = _parse('var v; function f() { use(v); v = 1; } function h() { use(v); } f(); h();')
        cache = ModelCache(ast)
        _solve_every_graph(cache)
        f = _function(ast, 'f')
        self.assertFalse(cache.liveness.is_dead_on_entry(_script_binding(cache, 'v'), f))
        set_child_list(_call(_function(ast, 'h'), 'use'), 'arguments', [_zero()])
        _solve_every_graph(cache)
        binding = _script_binding(cache, 'v')
        self.assertIs(cache.liveness.pseudo_local_owner(binding), f)
        self.assertFalse(cache.liveness.is_dead_on_entry(binding, f))

    def test_a_script_variable_written_on_entry_turns_dead_on_entry_where_it_becomes_one_functions_own(self):
        ast = _parse('var v; function f() { v = 1; use(v); } function h() { use(v); } f(); h();')
        cache = ModelCache(ast)
        _solve_every_graph(cache)
        f = _function(ast, 'f')
        self.assertFalse(cache.liveness.is_dead_on_entry(_script_binding(cache, 'v'), f))
        set_child_list(_call(_function(ast, 'h'), 'use'), 'arguments', [_zero()])
        _solve_every_graph(cache)
        self.assertTrue(cache.liveness.is_dead_on_entry(_script_binding(cache, 'v'), f))

    def test_a_name_read_on_entry_stays_live_on_entry_where_the_declaration_around_its_function_goes(self):
        ast = _parse('function outer() { var t; function inner() { use(t); t = 1; } inner(); } outer();')
        cache = ModelCache(ast)
        _solve_every_graph(cache)
        inner = _function(ast, 'inner')
        declaration = next(node for node in _function(ast, 'outer').walk() if isinstance(node, JsVariableDeclaration))
        _remove_from_parent(declaration)
        _solve_every_graph(cache)
        binding = _script_binding(cache, 't')
        self.assertIs(cache.liveness.pseudo_local_owner(binding), inner)
        self.assertFalse(cache.liveness.is_dead_on_entry(binding, inner))

    def test_a_name_read_on_entry_stays_live_on_entry_where_the_with_around_its_function_goes(self):
        ast = _parse('function outer(o) { with (o) { (function inner() { use(t); t = 1; })(); } } outer({});')
        cache = ModelCache(ast)
        _solve_every_graph(cache)
        _replace_the_with_by_its_body(ast)
        _solve_every_graph(cache)
        inner = _first(ast, JsFunctionExpression)
        binding = _script_binding(cache, 't')
        self.assertIs(cache.liveness.pseudo_local_owner(binding), inner)
        self.assertFalse(cache.liveness.is_dead_on_entry(binding, inner))


class TestKeptLivenessAnswersAsOneBuiltFromScratch(KeptAnalysisTest):

    def _assertKeptAnswersAsFresh(self, cache: ModelCache):
        kept = _every_answer(cache, cache.liveness)
        fresh = _every_answer(cache, build_liveness(cache.model, cache.control_flow, cache.binding_records))
        self.assertEqual({key: (kept[key], fresh[key]) for key in kept if kept[key] != fresh[key]}, {})

    def _assertFollows(self, source: str, edit: Callable[[JsScript], object]):
        ast = _parse(source)
        cache = ModelCache(ast)
        _solve_every_graph(cache)
        edit(ast)
        _solve_every_graph(cache)
        self._assertKeptAnswersAsFresh(cache)

    def _assertFollowsInsideATrial(self, source: str, edit: Callable[[JsScript], object]):
        ast = _parse(source)
        cache = ModelCache(ast)
        _solve_every_graph(cache)
        with cache.trial():
            edit(ast)
            _solve_every_graph(cache)
            self._assertKeptAnswersAsFresh(cache)
        _solve_every_graph(cache)
        self._assertKeptAnswersAsFresh(cache)

    def test_answers_follow_a_closure_that_stops_reading_a_local_inside_a_trial_and_its_undo(self):
        self._assertFollowsInsideATrial(
            'function f() { var x = 1; x = 2; function g() { use(x); } g(); return 0; } f();',
            lambda ast: set_child_list(_call(_function(ast, 'g'), 'use'), 'arguments', [_zero()]),
        )

    def test_answers_follow_a_with_replaced_by_its_body_inside_a_trial_and_its_undo(self):
        self._assertFollowsInsideATrial(
            'function outer(o) { with (o) { (function inner() { use(t); t = 1; })(); } } outer({});',
            _replace_the_with_by_its_body,
        )

    def test_answers_follow_a_script_variable_that_becomes_one_functions_inside_a_trial_and_its_undo(self):
        self._assertFollowsInsideATrial(
            'var v; function f() { v = 1; use(v); } function h() { use(v); } f(); h();',
            lambda ast: set_child_list(_call(_function(ast, 'h'), 'use'), 'arguments', [_zero()]),
        )

    def test_answers_follow_a_direct_eval_that_goes_from_the_function_around(self):
        self._assertFollows(
            "function outer(s) { eval(s); function inner() { use(t); t = 1; } inner(); } outer('');",
            lambda ast: _remove_from_parent(_statement_calling(ast, 'eval')),
        )

    def test_answers_follow_a_direct_eval_that_goes_from_the_top(self):
        self._assertFollows(
            'eval(s); var v; function f() { use(v); v = 1; } f();',
            lambda ast: _remove_from_parent(_statement_calling(ast, 'eval')),
        )

    def test_answers_follow_the_object_of_a_with_around_a_function_replaced(self):
        self._assertFollows(
            'function outer(o) { with (o) { (function inner() { use(t); t = 1; })(); } } outer({});',
            lambda ast: set_child(_first(ast, JsWithStatement), 'object', _zero()),
        )

    def test_answers_follow_a_with_around_a_function_stored_in_a_variable_replaced_by_its_body(self):
        self._assertFollows(
            'function outer(o) { with (o) { var inner = function () { use(t); t = 1; }; inner(); } } outer({});',
            _replace_the_with_by_its_body,
        )

    def test_answers_follow_a_with_at_the_top_replaced_by_its_body(self):
        self._assertFollows(
            'with (o) { var inner = function () { use(t); t = 1; }; } inner();',
            _replace_the_with_by_its_body,
        )

    def test_answers_follow_a_with_around_a_function_holding_a_static_block_replaced_by_its_body(self):
        self._assertFollows(
            'function outer(o) { with (o) { (function inner() { class C { static { use(t); t = 1; } } })(); } } outer({});',
            _replace_the_with_by_its_body,
        )

    def test_answers_follow_a_static_block_that_stops_reading_a_local(self):
        self._assertFollows(
            'function f() { var x = 1; use(x); x = 2; class C { static { use(x); } } return 0; } f();',
            lambda ast: set_child_list(_first(_first(ast, JsStaticBlock), JsCallExpression), 'arguments', [_zero()]),
        )

    def test_answers_follow_a_declaration_around_a_static_block_that_goes(self):
        self._assertFollows(
            'function outer() { var t; function f() { class C { static { use(t); t = 1; } } } f(); } outer();',
            lambda ast: _remove_from_parent(_first(_function(ast, 'outer'), JsVariableDeclaration)),
        )

    def test_answers_follow_a_field_initializer_that_stops_reading_a_local(self):
        self._assertFollows(
            'function f() { var x = 1; x = 2; class C { y = x; } return new C(); } f();',
            lambda ast: set_child(_first(ast, JsPropertyDefinition), 'value', _zero()),
        )

    def test_answers_follow_a_function_expression_that_loses_its_name(self):
        self._assertFollows(
            'var g; (function g() { use(g); g = 1; })();',
            lambda ast: set_child(_first(ast, JsFunctionExpression), 'id', None),
        )

    def test_answers_follow_a_nested_function_declaration_renamed(self):
        self._assertFollows(
            'function outer() { function t() {} function inner() { use(t); t = 1; } inner(); } outer();',
            lambda ast: set_child(_function(ast, 't'), 'id', JsIdentifier(name='w')),
        )

    def test_answers_follow_a_function_declared_in_a_block_that_goes(self):
        self._assertFollows(
            'function outer() { { function t() {} } function inner() { use(t); t = 1; } inner(); } outer();',
            lambda ast: _remove_from_parent(_function(ast, 't')),
        )

    def test_answers_follow_a_catch_parameter_around_a_function_that_goes(self):
        def edit(ast: JsScript):
            outer = _function(ast, 'outer')
            statement = _first(_first(outer, JsCatchClause), JsExpressionStatement)
            set_child_list(_body(outer), 'body', [statement])

        self._assertFollows(
            'function outer() { try { throw 1; } catch (t) { (function inner() { use(t); t = 1; })(); } } outer();',
            edit,
        )

    def test_answers_follow_a_let_around_a_function_that_goes(self):
        self._assertFollows(
            'function outer() { let t = 0; { (function inner() { use(t); t = 1; })(); } } outer();',
            lambda ast: _remove_from_parent(_first(_function(ast, 'outer'), JsVariableDeclaration)),
        )

    def test_answers_follow_the_initializer_of_a_script_variable_that_goes(self):
        self._assertFollows(
            'var v = 1; function f() { use(v); v = 2; } f();',
            lambda ast: set_child(_first(ast, JsVariableDeclarator), 'init', None),
        )

    def test_answers_follow_the_store_of_an_implicit_global_in_another_function_that_goes(self):
        self._assertFollows(
            'function f() { use(q); q = 1; } function g() { q = 2; } f(); g();',
            lambda ast: set_child_list(_body(_function(ast, 'g')), 'body', []),
        )

    def test_answers_follow_a_parameter_default_holding_a_closure_that_goes(self):
        self._assertFollows(
            'function f(a = () => x) { var x = 1; x = 2; return x; } f();',
            lambda ast: set_child_list(_function(ast, 'f'), 'params', [JsIdentifier(name='a')]),
        )

    def test_answers_follow_a_cache_serving_other_graphs_of_the_same_tree_where_pins_hold_nothing(self):
        ast = _parse('function f() { var x = 1; x = 2; return x; } f();')
        pinning = ModelCache(ast)
        pinning.control_flow
        with mock.patch.object(ModelCacheBase, 'holding', False), pinning.pinned():
            set_child(_returned(_function(ast, 'f')), 'argument', _zero())
            first = ModelCache(ast)
            _every_answer(first, first.liveness)
            self._assertKeptAnswersAsFresh(ModelCache(ast))


class TestALivenessAskedOnceTheTreeMoved(KeptAnalysisTest):

    def test_it_refuses_where_the_model_it_reads_was_brought_up_to_date_without_its_function(self):
        ast = _parse('function f() { var x = 1; x = 2; return x; } function g() { return 0; } f(); g();')
        cache = ModelCache(ast)
        liveness = cache.liveness
        if (graph := cache.control_flow.graph_of(_function(ast, 'f'))) is None:
            raise LookupError('f')
        entry = graph.entry
        _remove_from_parent(_function(ast, 'f'))
        ModelCache(ast).model
        with guard.exempting(), self.assertRaisesRegex(RuntimeError, 'after the tree moved'):
            liveness.live_in(entry)


class TestTheCostOfKeepingLiveness(KeptAnalysisTest):

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(ModelCacheBase, 'check_reuse', False)
        patch.start()
        self.addCleanup(patch.stop)

    def test_an_edit_in_one_function_costs_liveness_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            body = ' '.join(F'var x{k} = {k}; x{k} = x{k} + 1; use(x{k});' for k in range(size))
            ast = _parse(F'function big() {{ {body} }} function small() {{ var y = 1; y = 2; return y; }} big(); small();')
            cache = ModelCache(ast)
            _solve_every_graph(cache)
            set_child(_returned(_function(ast, 'small')), 'argument', _zero())
            cache.control_flow
            cache.binding_records
            return lines_executed(lambda: cache.liveness.solve_every_graph())

        self.assertWorkDoesNotGrow(work, 10)

    def test_an_edit_in_one_function_costs_liveness_nothing_for_other_functions_however_many(self):
        def work(count: int) -> int:
            others = ' '.join(F'function f{k}() {{ var x = {k}; x = x + 1; return x; }} f{k}();' for k in range(count))
            ast = _parse(F'{others} function small() {{ var y = 1; y = 2; return y; }} small();')
            cache = ModelCache(ast)
            _solve_every_graph(cache)
            set_child(_returned(_function(ast, 'small')), 'argument', _zero())
            cache.control_flow
            cache.binding_records
            return lines_executed(lambda: cache.liveness.solve_every_graph())

        self.assertWorkDoesNotGrow(work, 10)

    def test_an_edit_at_the_top_costs_liveness_nothing_however_much_code_stands_at_the_top(self):
        def work(count: int) -> int:
            top = ' '.join(F'var v{k} = {k}; v{k} = v{k} + 1; use(v{k});' for k in range(count))
            ast = _parse(F'{top} var w = 1; w = 2; use(w);')
            cache = ModelCache(ast)
            _solve_every_graph(cache)
            calls = [node for node in ast.walk_in_order() if isinstance(node, JsCallExpression)]
            set_child_list(calls[-1], 'arguments', [_zero()])
            cache.control_flow
            cache.binding_records
            return lines_executed(lambda: cache.liveness.solve_every_graph())

        self.assertWorkDoesNotGrow(work, 10)

    def test_liveness_keeps_nothing_of_the_graph_of_a_function_once_an_edit_built_it_again(self):
        ast = _parse('function f() { var x = 1; x = 2; return x; } function g() { return 0; } f(); g();')
        cache = ModelCache(ast)
        _solve_every_graph(cache)
        graph = weakref.ref(cache.control_flow.graph_of(_function(ast, 'f')))
        set_child(_returned(_function(ast, 'f')), 'argument', _zero())
        _solve_every_graph(cache)
        gc.collect()
        self.assertIsNone(graph())
