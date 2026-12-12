from __future__ import annotations

import gc
import weakref

from typing import Callable
from unittest import mock

from test import TestBase, lines_executed, opportunity
from test.lib.scripts.keptcheck import KeptAnalysisTest
from test.lib.scripts.writecheck import TreeWrittenDirectly

from refinery.lib.scripts import (
    Node,
    Transformer,
    _remove_from_parent,
    reattach,
    set_child,
    set_child_list,
    set_value,
)
from refinery.lib.scripts.analysis import cycles, dominance
from refinery.lib.scripts.analysis.cfg import (
    CfgBuilder,
    CfgNode,
    ControlFlowGraph,
    ControlFlowModel,
    Projection,
    flood,
)
from refinery.lib.scripts.analysis.cycles import CycleModel, nodes_on_a_cycle
from refinery.lib.scripts.analysis.dominance import DominanceTree, DominatorModel
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.cfg import (
    JsControlFlowModel,
    build_cfg,
    build_control_flow_model,
    control_flow_models_agree,
)
from refinery.lib.scripts.js.analysis.evaluation import owns_a_run
from refinery.lib.scripts.js.deobfuscation.unused import JsUnusedCodeRemoval
from refinery.lib.scripts.js.model import (
    JsArrowFunctionExpression,
    JsBlockStatement,
    JsCallExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsNumericLiteral,
    JsPropertyDefinition,
    JsReturnStatement,
    JsScript,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.modelcache import ModelCacheBase


def _parse(source: str) -> JsScript:
    return JsParser(source).parse()


def _function(root: Node, name: str) -> JsFunctionDeclaration | JsFunctionExpression:
    for node in root.walk():
        if isinstance(node, (JsFunctionDeclaration, JsFunctionExpression)) and node.id is not None and node.id.name == name:
            return node
    raise LookupError(name)


def _call_named(root: Node, name: str) -> JsCallExpression:
    for node in root.walk():
        if isinstance(node, JsCallExpression) and isinstance(node.callee, JsIdentifier) and node.callee.name == name:
            return node
    raise LookupError(name)


def _rename_call(root: Node, name: str, new_name: str) -> None:
    callee = _call_named(root, name).callee
    assert callee is not None
    set_value(callee, 'name', new_name)


def _statement(source: str) -> Node:
    return _parse(source).body[0]


def _prepend(owner: JsScript | JsFunctionDeclaration | JsFunctionExpression, source: str) -> None:
    holder = owner if isinstance(owner, JsScript) else owner.body
    assert holder is not None
    set_child_list(holder, 'body', [_statement(source), *holder.body])


def _control_flow(root: JsScript) -> JsControlFlowModel:
    model = ModelCache(root).control_flow
    assert isinstance(model, JsControlFlowModel)
    return model


def _owners(model: JsControlFlowModel) -> list[int]:
    return [id(graph.owner) for graph in model.graphs.values()]


def _owners_in_source_order(root: JsScript) -> list[int]:
    return [id(root), *(id(node) for node in root.walk_in_order() if owns_a_run(node))]


def _field(root: Node) -> JsPropertyDefinition:
    return next(node for node in root.walk() if isinstance(node, JsPropertyDefinition))


def _arrow() -> JsArrowFunctionExpression:
    return JsArrowFunctionExpression(params=[], body=JsNumericLiteral(value=1, raw='1'))


class _AnnounceARawRename(Transformer):

    def visit_JsIdentifier(self, node: JsIdentifier):
        if node.name == 'a':
            node.name = 'z'
            self.mark_changed()


class _RenameAndAnnounceTwice(Transformer):

    def visit_JsIdentifier(self, node: JsIdentifier):
        if node.name == 'b':
            set_value(node, 'name', 'z')
            self.mark_changed()
            self.mark_changed()


class TestKeptControlFlow(KeptAnalysisTest):

    def test_an_edit_inside_one_function_keeps_the_graph_of_every_other_one(self):
        ast = _parse('function f() { a(); } function g() { b(); } c();')
        before = _control_flow(ast)
        f = before.graph_of(_function(ast, 'f'))
        script = before.graph_of(ast)
        g = before.graph_of(_function(ast, 'g'))
        _rename_call(ast, 'b', 'z')
        after = _control_flow(ast)
        self.assertIs(after.graph_of(_function(ast, 'f')), f)
        self.assertIs(after.graph_of(ast), script)
        self.assertIsNot(after.graph_of(_function(ast, 'g')), g)

    def test_a_removed_function_loses_its_graph_and_its_statements_their_place(self):
        ast = _parse('function f() { a(); } function g() { b(); }')
        before = _control_flow(ast)
        removed = _function(ast, 'g')
        statement = _call_named(ast, 'b').parent
        assert statement is not None
        self.assertIsNotNone(before.node_of(statement))
        _remove_from_parent(removed)
        after = _control_flow(ast)
        self.assertIsNone(after.graph_of(removed))
        self.assertIsNone(after.node_of(statement))

    def test_an_inserted_function_gets_a_graph(self):
        ast = _parse('function f() { a(); }')
        _control_flow(ast)
        inserted = _statement('function h() { c(); }')
        set_child_list(ast, 'body', [*ast.body, inserted])
        after = _control_flow(ast)
        statement = _call_named(ast, 'c').parent
        assert statement is not None
        self.assertIsNotNone(after.graph_of(inserted))
        self.assertIsNotNone(after.node_of(statement))

    def test_the_graphs_come_in_the_order_of_a_build_from_scratch(self):
        source = (
            "class C { [function k() { return 'x'; }()] = 1; }"
            ' function p(a = function d() { return 1; }) { return a; }'
            ' function q() { r(); }'
        )
        edits: dict[str, Callable[[JsScript], None]] = {
            'in a function in a computed key' : lambda ast: _prepend(_function(ast, 'k'), 's();'),
            'in a function in a default'      : lambda ast: _prepend(_function(ast, 'd'), 'function e() { t(); }'),
            'a function inserted at the top'  : lambda ast: _prepend(ast, 'function n() { u(); }'),
            'in the last function'            : lambda ast: _rename_call(ast, 'r', 'v'),
            'the initializer of the field'    : lambda ast: set_child(_field(ast), 'value', _arrow()),
        }
        for name, edit in edits.items():
            with self.subTest(name):
                ast = _parse(source)
                _control_flow(ast)
                edit(ast)
                self.assertEqual(_owners(_control_flow(ast)), _owners_in_source_order(ast))

    def test_a_new_cache_over_the_same_tree_starts_from_the_kept_graphs(self):
        ast = _parse('function f() { a(); } b();')
        before = _control_flow(ast)
        self.assertIs(_control_flow(ast), before)

    def test_a_graph_keeps_what_it_stands_for_alive(self):
        ast = _parse('function f() { a(); } b();')
        before = _control_flow(ast)
        statement = _call_named(ast, 'a').parent
        assert statement is not None
        self.assertIsNotNone(before.node_of(statement))
        alive = weakref.ref(statement)
        _remove_from_parent(statement)
        del statement
        gc.collect()
        self.assertIsNotNone(alive())


class TestMovedCode(KeptAnalysisTest):

    _SOURCE = 'var x = function y() { a(); }; b();'

    def _moved(self, move: Callable[[JsScript, JsFunctionExpression], None]) -> tuple[bool, JsControlFlowModel, JsScript]:
        ast = _parse(self._SOURCE)
        function = _function(ast, 'y')
        assert isinstance(function, JsFunctionExpression)
        before = _control_flow(ast).graph_of(function)
        move(ast, function)
        after = _control_flow(ast)
        return after.graph_of(function) is before, after, ast

    def test_a_function_moved_without_an_edit_keeps_its_graph(self):
        def move(ast: JsScript, function: JsFunctionExpression) -> None:
            assert function.parent is not None
            set_child(function.parent, 'init', None)
            set_child_list(ast, 'body', [*ast.body, JsExpressionStatement(expression=function)])

        kept, after, ast = self._moved(move)
        self.assertTrue(kept)
        self.assertTrue(control_flow_models_agree(after, build_control_flow_model(ast)))

    def test_an_edited_function_gets_a_new_graph_however_it_was_moved(self):
        def edit(function: JsFunctionExpression) -> None:
            body = function.body
            assert body is not None
            set_child_list(body, 'body', [*body.body, _statement('c();')])

        def take_out_edit_put_back(ast: JsScript, function: JsFunctionExpression) -> None:
            assert function.parent is not None
            set_child(function.parent, 'init', None)
            edit(function)
            set_child_list(ast, 'body', [*ast.body, JsExpressionStatement(expression=function)])

        def adopt_edit_install(ast: JsScript, function: JsFunctionExpression) -> None:
            declarator = function.parent
            assert declarator is not None
            call = JsCallExpression(callee=function, arguments=[])
            edit(function)
            set_child(declarator, 'init', call)

        def edit_then_wrap(ast: JsScript, function: JsFunctionExpression) -> None:
            declarator = function.parent
            assert declarator is not None
            edit(function)
            set_child(declarator, 'init', JsCallExpression(callee=function, arguments=[]))

        def edit_then_place_in_a_new_function(ast: JsScript, function: JsFunctionExpression) -> None:
            declarator = function.parent
            assert declarator is not None
            edit(function)
            wrapper = JsFunctionExpression(body=JsBlockStatement(body=[JsReturnStatement(argument=function)]))
            set_child(declarator, 'init', JsCallExpression(callee=wrapper, arguments=[]))

        for move in (take_out_edit_put_back, adopt_edit_install, edit_then_wrap, edit_then_place_in_a_new_function):
            with self.subTest(move.__name__):
                kept, after, ast = self._moved(move)
                self.assertFalse(kept)
                self.assertTrue(control_flow_models_agree(after, build_control_flow_model(ast)))


class TestEditsUnderANodeTheTreeDoesNotHoldYet(KeptAnalysisTest):

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(ModelCacheBase, 'check_reuse', False)
        patch.start()
        self.addCleanup(patch.stop)

    def test_an_edit_read_past_before_the_tree_holds_the_code_again_still_counts_once_it_does(self):
        def a_new_cache(cache: ModelCache, ast: JsScript) -> ModelCache:
            cache = ModelCache(ast)
            cache.control_flow
            return cache

        def an_edit_in_another_function(cache: ModelCache, ast: JsScript) -> ModelCache:
            _rename_call(ast, 'b', 'z')
            cache.control_flow
            return cache

        def install(ast: JsScript, holder: Node, call: JsCallExpression) -> None:
            set_child(holder, 'init', call)

        def give_back(ast: JsScript, holder: Node, call: JsCallExpression) -> None:
            reattach(ast)

        for read in (a_new_cache, an_edit_in_another_function):
            for finish in (install, give_back):
                with self.subTest(read=read.__name__, finish=finish.__name__):
                    ast = _parse('var x = function y() { a(); }; var g = function f() { b(); };')
                    cache = ModelCache(ast)
                    cache.control_flow
                    function = _function(ast, 'y')
                    assert isinstance(function, JsFunctionExpression)
                    holder = function.parent
                    assert holder is not None
                    call = JsCallExpression(callee=function, arguments=[])
                    _prepend(function, 'c();')
                    cache = read(cache, ast)
                    finish(ast, holder, call)
                    self.assertTrue(control_flow_models_agree(cache.control_flow, build_control_flow_model(ast)))

    def test_an_edit_in_code_a_new_node_took_is_charged_to_the_function_the_tree_holds_it_in(self):
        ast = _parse('function f() { a(); } g();')
        cache = ModelCache(ast)
        cache.control_flow
        function = _function(ast, 'f')
        _prepend(function, 'c();')
        JsFunctionExpression(params=[], body=function.body)
        self.assertTrue(control_flow_models_agree(cache.control_flow, build_control_flow_model(ast)))


class TestOwnersMadeAtTheEditedNode(KeptAnalysisTest):

    def test_the_owners_are_those_of_a_build_from_scratch(self):
        cases = {
            'a static field made an instance field': (
                'class C { static x = () => 1; }', lambda field: set_value(field, 'is_static', False)
            ),
            'an initializer given to a field': (
                'class C { x; }', lambda field: set_child(field, 'value', _arrow())
            ),
            'an instance field made static': (
                'class C { x = () => 1; }', lambda field: set_value(field, 'is_static', True)
            ),
            'an initializer removed': (
                'class C { x = () => 1; }', lambda field: set_child(field, 'value', None)
            ),
            'an initializer given inside a function': (
                'function f() { class C { x; } }', lambda field: set_child(field, 'value', _arrow())
            ),
        }
        for name, (source, edit) in cases.items():
            with self.subTest(name):
                ast = _parse(source)
                _control_flow(ast)
                edit(_field(ast))
                after = _control_flow(ast)
                self.assertEqual(_owners(after), _owners_in_source_order(ast))
                self.assertTrue(control_flow_models_agree(after, build_control_flow_model(ast)))


class TestDrops(KeptAnalysisTest):

    def test_a_pass_writing_a_field_of_the_program_directly_is_refused_where_it_writes(self):
        ast = _parse('function f() { a(); } function g() { b(); }')
        cache = ModelCache(ast)
        cache.control_flow
        announcing = _AnnounceARawRename()
        announcing.models = cache
        with self.assertRaises(TreeWrittenDirectly):
            announcing.visit(ast)

    def test_removing_a_dead_destructuring_assignment_does_no_work_for_a_function_it_did_not_edit(self):
        def work(size: int) -> int:
            body = ' '.join(F'a{k}(); if (b{k}) c{k}();' for k in range(size))
            ast = _parse(F'function h() {{ var x, y; [x, y] = [1, 2]; }} function g() {{ {body} }} h(); g();')
            cache = ModelCache(ast)
            cache.control_flow
            removal = JsUnusedCodeRemoval()
            removal.models = cache
            removal.visit(ast)
            self.assertNotIn('x', JsSynthesizer().convert(ast))
            _prepend(ast, 'd();')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.control_flow)

        self.assertEqual(work(50), work(100))

    def test_entering_and_leaving_the_speculation_keeps_every_graph(self):
        ast = _parse('function f() { a(); } b();')
        cache = ModelCache(ast)
        before = cache.control_flow
        with cache.speculating():
            self.assertIs(cache.control_flow, before)
        self.assertIs(cache.control_flow, before)


class TestTheCostOfKeepingGraphs(KeptAnalysisTest):

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(ModelCacheBase, 'check_reuse', False)
        patch.start()
        self.addCleanup(patch.stop)

    @staticmethod
    def _functions(count: int) -> JsScript:
        return _parse(' '.join(F'function f{k}() {{ a{k}(); }}' for k in range(count)))

    def test_one_edit_builds_only_the_graph_of_the_edited_function(self):
        def built(count: int) -> tuple[int, int, int]:
            ast = self._functions(count)
            cache = ModelCache(ast)
            cache.control_flow
            _rename_call(ast, F'a{count // 2}', 'z')
            graphs: list[int] = []
            build = CfgBuilder.build

            def counted(builder: CfgBuilder):
                graph = build(builder)
                graphs.append(len(graph.nodes))
                return graph

            with mock.patch.object(CfgBuilder, 'build', counted):
                model = cache.control_flow
            edited = model.graph_of(_function(ast, F'f{count // 2}'))
            assert edited is not None
            return len(graphs), sum(graphs), len(edited.nodes)

        for count in (10, 40):
            with self.subTest(count=count):
                graphs, nodes, edited = built(count)
                self.assertEqual(graphs, 1)
                self.assertEqual(nodes, edited)

    def test_a_pass_announcing_its_one_edit_twice_does_no_work_for_a_function_it_did_not_edit(self):
        def work(size: int) -> int:
            body = ' '.join(F'x{k}(); if (y{k}) z{k}();' for k in range(size))
            ast = _parse(F'function f() {{ {body} }} function g() {{ b(); }} f(); g();')
            cache = ModelCache(ast)
            cache.control_flow
            announcing = _RenameAndAnnounceTwice()
            announcing.models = cache
            announcing.visit(ast)
            return lines_executed(lambda: cache.control_flow)

        self.assertEqual(work(50), work(100))

    def test_the_work_besides_the_edited_graph_grows_linearly_with_the_functions(self):
        def work(count: int) -> int:
            ast = self._functions(count)
            cache = ModelCache(ast)
            cache.control_flow
            _rename_call(ast, F'a{count // 2}', 'z')
            return lines_executed(lambda: cache.control_flow)

        self.assertWorkGrowsLinearly(work, 100)

    @opportunity
    def test_the_work_besides_the_edited_graph_does_not_grow_with_the_functions_no_edit_touched(self):
        def work(count: int) -> int:
            ast = self._functions(count)
            cache = ModelCache(ast)
            cache.control_flow
            _rename_call(ast, F'a{count // 2}', 'z')
            return lines_executed(lambda: cache.control_flow)

        self.assertWorkDoesNotGrow(work, 100)


class TestFactsKeptWithTheirGraph(KeptAnalysisTest):

    _SOURCE = 'function f() { while (a()) { b(); } } function g() { c(); }'

    def _ask_twice_across_an_edit(self, ask: Callable[[ControlFlowModel, ControlFlowGraph, CfgNode], object]) -> None:
        ast = _parse(self._SOURCE)
        cache = ModelCache(ast)
        flow = cache.control_flow
        graph = flow.graph_of(_function(ast, 'f'))
        assert graph is not None
        node = flow.node_of(_call_named(ast, 'b').parent or ast)
        assert node is not None
        ask(flow, graph, node)
        _rename_call(ast, 'c', 'z')
        kept = cache.control_flow
        self.assertIsNot(kept, flow)
        self.assertIs(kept.graph_of(_function(ast, 'f')), graph)
        ask(kept, graph, node)

    def test_the_dominance_tree_of_a_kept_graph_is_built_once(self):
        with mock.patch.object(dominance, 'DominanceTree', wraps=DominanceTree) as built:
            self._ask_twice_across_an_edit(
                lambda flow, graph, node: DominatorModel(flow).tree_of(graph, Projection.MAY)
            )
        self.assertEqual(built.call_count, 1)

    def test_the_nodes_the_entry_of_a_kept_graph_reaches_are_found_once(self):
        with mock.patch.object(dominance, 'flood', wraps=flood) as flooded:
            self._ask_twice_across_an_edit(
                lambda flow, graph, node: DominatorModel(flow).reached_from_entry(graph, Projection.MAY)
            )
        self.assertEqual(flooded.call_count, 1)

    def test_the_nodes_on_a_cycle_of_a_kept_graph_are_found_once(self):
        with mock.patch.object(cycles, 'nodes_on_a_cycle', wraps=nodes_on_a_cycle) as found:
            self._ask_twice_across_an_edit(
                lambda flow, graph, node: self.assertTrue(CycleModel(flow).on_a_cycle(graph, node))
            )
        self.assertEqual(found.call_count, 1)


class TestFrozenGraphs(TestBase):

    def test_the_edges_of_a_built_graph_cannot_be_changed(self):
        ast = _parse('function f() { if (a) b(); }')
        graph = build_cfg(_function(ast, 'f'))
        for node in graph.nodes:
            for edges in (node.successors, node.predecessors):
                with self.assertRaises(AttributeError):
                    getattr(edges, 'append')(graph.exit)
