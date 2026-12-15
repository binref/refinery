from __future__ import annotations

from test import TestBase

from refinery.lib.scripts.analysis.cfg import ElementLocator
from refinery.lib.scripts.js.analysis.cfg import ControlFlowGraph, build_cfg, build_control_flow, build_control_flow_model
from refinery.lib.scripts.js.analysis.evaluation import evaluated_later
from refinery.lib.scripts.js.model import (
    JsBreakStatement,
    JsCallExpression,
    JsCatchClause,
    JsContinueStatement,
    JsDoWhileStatement,
    JsExpressionStatement,
    JsForInStatement,
    JsForOfStatement,
    JsForStatement,
    JsFunctionDeclaration,
    JsIdentifier,
    JsIfStatement,
    JsPropertyDefinition,
    JsReturnStatement,
    JsScript,
    JsWhileStatement,
)
from refinery.lib.scripts.js.parser import JsParser

_CORPUS = [
    'a; b; c;',
    'if (x) { a; } else { b; } c;',
    'if (x) a;',
    'while (x) { a; b; }',
    'do { a; } while (x); b;',
    'for (var i = 0; i < n; i++) { a; }',
    'for (;;) { a; if (x) break; }',
    'for (k in obj) { a; }',
    'for (var v of items) { a; }',
    'switch (x) { case 1: a; break; case 2: b; default: c; }',
    'try { a; } catch (e) { b; } finally { c; }',
    'try { a; } finally { b; }',
    'try { try { a; } catch ({ p }) {} } catch (q) { b; }',
    'outer: for (;;) { inner: for (;;) { continue outer; break inner; } }',
    'function f() { a; return b; } g();',
    'while (x) { if (y) continue; a; }',
    'label: { a; if (x) break label; b; }',
    'return; dead;',
    'throw e; dead;',
    'with (o) { a; }',
]


class TestControlFlowGraph(TestBase):

    @staticmethod
    def _cfg(source: str):
        ast = JsParser(source).parse()
        return ast, build_cfg(ast)

    @staticmethod
    def _first(ast, kind):
        return next(n for n in ast.walk_in_order() if isinstance(n, kind))

    @staticmethod
    def _reachable(cfg: ControlFlowGraph):
        seen: set[int] = set()
        stack = [cfg.entry]
        while stack:
            node = stack.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            stack.extend(node.successors)
        return seen

    @staticmethod
    def _handlers_reachable_from(cfg: ControlFlowGraph, start):
        seen: set[int] = set()
        stack = [start]
        while stack:
            node = stack.pop()
            for successor in node.successors:
                if not cfg.is_exceptional(node, successor):
                    continue
                if id(successor) in seen:
                    continue
                seen.add(id(successor))
                stack.append(successor)
        return seen

    @staticmethod
    def _forward_from(start):
        seen: set[int] = set()
        stack = [start]
        while stack:
            node = stack.pop()
            for successor in node.successors:
                if id(successor) not in seen:
                    seen.add(id(successor))
                    stack.append(successor)
        return seen

    def _assert_consistent(self, cfg: ControlFlowGraph):
        identities = {id(node) for node in cfg.nodes}
        for node in cfg.nodes:
            for successor in node.successors:
                self.assertIn(id(successor), identities)
                self.assertIn(node, successor.predecessors)
            for predecessor in node.predecessors:
                self.assertIn(id(predecessor), identities)
                self.assertIn(node, predecessor.successors)

    def test_every_graph_is_internally_consistent(self):
        for source in _CORPUS:
            ast = JsParser(source).parse()
            for cfg in build_control_flow(ast).values():
                self._assert_consistent(cfg)

    def test_entry_has_no_predecessors_and_exit_no_successors(self):
        for source in _CORPUS:
            _, cfg = self._cfg(source)
            self.assertSequenceEqual(cfg.entry.predecessors, [])
            self.assertSequenceEqual(cfg.exit.successors, [])

    def test_sequential_statements_form_a_chain(self):
        ast, cfg = self._cfg('a; b;')
        a, b = (n for n in ast.walk_in_order() if isinstance(n, JsExpressionStatement))
        na, nb = cfg.node_of(a), cfg.node_of(b)
        assert na is not None and nb is not None
        self.assertIn(na, cfg.entry.successors)
        self.assertIn(nb, na.successors)
        self.assertIn(cfg.exit, nb.successors)

    def test_if_else_branches_rejoin(self):
        ast, cfg = self._cfg('if (x) { a; } else { b; } c;')
        node = cfg.node_of(self._first(ast, JsIfStatement))
        a, b, c = (n for n in ast.walk_in_order() if isinstance(n, JsExpressionStatement))
        assert node is not None
        succ = {id(s) for s in node.successors}
        self.assertEqual(succ, {id(cfg.node_of(a)), id(cfg.node_of(b))})
        self.assertIn(cfg.node_of(c), cfg.node_of(a).successors)
        self.assertIn(cfg.node_of(c), cfg.node_of(b).successors)

    def test_if_without_else_falls_through(self):
        ast, cfg = self._cfg('if (x) a; b;')
        node = cfg.node_of(self._first(ast, JsIfStatement))
        a, b = (n for n in ast.walk_in_order() if isinstance(n, JsExpressionStatement))
        assert node is not None
        self.assertIn(cfg.node_of(a), node.successors)
        self.assertIn(cfg.node_of(b), node.successors)
        self.assertIn(cfg.node_of(b), cfg.node_of(a).successors)

    def test_while_loop_has_back_edge(self):
        ast, cfg = self._cfg('while (x) { a; }')
        head = cfg.node_of(self._first(ast, JsWhileStatement))
        body = cfg.node_of(self._first(ast, JsExpressionStatement))
        assert head is not None and body is not None
        self.assertIn(body, head.successors)
        self.assertIn(head, body.successors)
        self.assertIn(cfg.exit, head.successors)

    def test_a_for_of_subject_is_evaluated_once_before_the_head(self):
        ast, cfg = self._cfg('for (var v of items) { a; } b;')
        loop = self._first(ast, JsForOfStatement)
        subject, head, target = cfg.node_of(loop.right), cfg.node_of(loop), cfg.node_of(loop.left)
        assert subject is not None and head is not None and target is not None
        self.assertSequenceEqual(subject.successors, [head])
        self.assertNotIn(id(subject), self._forward_from(head))

    def test_a_for_in_target_lies_between_the_head_and_the_body(self):
        ast, cfg = self._cfg('for (k in obj) { a; } b;')
        loop = self._first(ast, JsForInStatement)
        a, b = (n for n in ast.walk_in_order() if isinstance(n, JsExpressionStatement))
        head, target = cfg.node_of(loop), cfg.node_of(loop.left)
        body, after = cfg.node_of(a), cfg.node_of(b)
        assert head is not None and target is not None and body is not None and after is not None
        self.assertSequenceEqual(target.predecessors, [head])
        self.assertSequenceEqual(target.successors, [body])
        self.assertIn(after, head.successors)
        self.assertNotIn(after, target.successors)
        self.assertIn(head, body.successors)

    def test_a_continue_in_a_for_of_body_returns_to_the_head(self):
        ast, cfg = self._cfg('for (var v of items) { continue; }')
        head = cfg.node_of(self._first(ast, JsForOfStatement))
        cont = cfg.node_of(self._first(ast, JsContinueStatement))
        assert head is not None and cont is not None
        self.assertSequenceEqual(cont.successors, [head])

    def test_break_leaves_the_loop(self):
        ast, cfg = self._cfg('while (x) { break; } a;')
        head = cfg.node_of(self._first(ast, JsWhileStatement))
        brk = cfg.node_of(self._first(ast, JsBreakStatement))
        after = cfg.node_of(self._first(ast, JsExpressionStatement))
        assert head is not None and brk is not None and after is not None
        self.assertIn(after, brk.successors)
        self.assertNotIn(head, brk.successors)

    def test_continue_returns_to_loop_head(self):
        ast, cfg = self._cfg('while (x) { continue; }')
        head = cfg.node_of(self._first(ast, JsWhileStatement))
        cont = cfg.node_of(self._first(ast, JsContinueStatement))
        assert head is not None and cont is not None
        self.assertSequenceEqual(cont.successors, [head])

    def test_code_after_return_is_unreachable(self):
        ast, cfg = self._cfg('return; dead;')
        ret = cfg.node_of(self._first(ast, JsReturnStatement))
        dead = cfg.node_of(self._first(ast, JsExpressionStatement))
        assert ret is not None and dead is not None
        self.assertIn(cfg.exit, ret.successors)
        self.assertSequenceEqual(dead.predecessors, [])
        self.assertNotIn(id(dead), self._reachable(cfg))

    def test_try_block_has_exceptional_edge_to_handler(self):
        ast, cfg = self._cfg('try { a; } catch (e) { b; }')
        a = cfg.node_of(self._first(ast, JsExpressionStatement))
        handler = cfg.node_of(self._first(ast, JsCatchClause))
        assert a is not None and handler is not None
        self.assertIn(handler, a.successors)

    def test_exceptional_edge_is_distinguished_from_normal_flow(self):
        ast, cfg = self._cfg('try { a; } catch (e) { b; } c;')
        a, _, c = (n for n in ast.walk_in_order() if isinstance(n, JsExpressionStatement))
        handler = cfg.node_of(self._first(ast, JsCatchClause))
        na, nc = cfg.node_of(a), cfg.node_of(c)
        assert na is not None and nc is not None and handler is not None
        self.assertTrue(cfg.is_exceptional(na, handler))
        self.assertFalse(cfg.is_exceptional(na, nc))

    def test_do_while_body_starting_with_try_loops_to_guarded_statement(self):
        ast, cfg = self._cfg('do { try { a; } catch (e) {} } while (x);')
        test = cfg.node_of(self._first(ast, JsDoWhileStatement))
        guarded = cfg.node_of(self._first(ast, JsExpressionStatement))
        handler = cfg.node_of(self._first(ast, JsCatchClause))
        assert test is not None and guarded is not None and handler is not None
        self.assertIn(guarded, test.successors)
        self.assertNotIn(handler, test.successors)

    def test_for_without_test_body_starting_with_try_stays_on_the_cycle(self):
        ast, cfg = self._cfg('for (;;) { try { a; } catch (e) {} }')
        guarded = cfg.node_of(self._first(ast, JsExpressionStatement))
        assert guarded is not None
        self.assertIn(id(guarded), self._forward_from(guarded))

    def test_named_or_omitted_catch_parameter_keeps_a_throw_inside_its_construct(self):
        for source in [
            'try { try { t; } catch (e) {} } catch (r) { u; }',
            'try { try { t; } catch {} } catch (r) { u; }',
        ]:
            with self.subTest(source):
                ast, cfg = self._cfg(source)
                inner, outer = (n for n in ast.walk_in_order() if isinstance(n, JsCatchClause))
                guarded = cfg.node_of(self._first(ast, JsExpressionStatement))
                inner_handler, outer_handler = cfg.node_of(inner), cfg.node_of(outer)
                assert guarded is not None
                assert inner_handler is not None and outer_handler is not None
                self.assertEqual(
                    self._handlers_reachable_from(cfg, guarded), {id(inner_handler)}
                )

    def test_destructuring_catch_parameter_passes_a_throw_to_the_enclosing_handler(self):
        """
        Binding a pattern parameter destructures the caught value, and destructuring a thrown `null`
        throws; that throw escapes the clause to the enclosing handler.
        """
        for source in [
            'try { try { t; } catch ({ p }) {} } catch (r) { u; }',
            'try { try { t; } catch ([p]) {} } catch (r) { u; }',
        ]:
            with self.subTest(source):
                ast, cfg = self._cfg(source)
                inner, outer = (n for n in ast.walk_in_order() if isinstance(n, JsCatchClause))
                guarded = cfg.node_of(self._first(ast, JsExpressionStatement))
                inner_handler, outer_handler = cfg.node_of(inner), cfg.node_of(outer)
                assert guarded is not None
                assert inner_handler is not None and outer_handler is not None
                self.assertEqual(
                    self._handlers_reachable_from(cfg, guarded),
                    {id(inner_handler), id(outer_handler)},
                )

    def test_nested_function_has_its_own_graph(self):
        ast = JsParser('function f() { a; return b; } g();').parse()
        graphs = build_control_flow(ast)
        func = self._first(ast, JsFunctionDeclaration)
        self.assertIn(id(func), graphs)
        script = graphs[id(ast)]
        body_stmt = func.body.body[0]
        self.assertIsNone(script.node_of(body_stmt))
        self.assertIsNotNone(graphs[id(func)].node_of(body_stmt))

    def test_a_finally_runs_behind_a_block_and_a_catch_that_both_leave(self):
        for source in [
            'try { return a; } catch (e) { return b; } finally { c; }',
            'try { throw a; } catch (e) { throw b; } finally { c; }',
            'for (;;) { try { break; } catch (e) { continue; } finally { c; } }',
        ]:
            with self.subTest(source):
                ast, cfg = self._cfg(source)
                cleanup = cfg.node_of(self._first(ast, JsExpressionStatement))
                assert cleanup is not None
                self.assertIn(id(cleanup), self._reachable(cfg))

    def test_a_jump_reaches_the_finally_it_leaves(self):
        for source, kind in [
            ('function f() { try { return a; } finally { c; } }', JsReturnStatement),
            ('for (;;) { try { break; } finally { c; } }', JsBreakStatement),
            ('for (;;) { try { continue; } finally { c; } }', JsContinueStatement),
        ]:
            with self.subTest(source):
                ast = JsParser(source).parse()
                cleanup = self._first(ast, JsExpressionStatement)
                jump = self._first(ast, kind)
                cfg = next(graph for graph in build_control_flow(ast).values() if graph.node_of(jump) is not None)
                start = cfg.node_of(jump)
                assert start is not None
                reached: set[int] = set()
                pending = list(start.successors)
                while pending:
                    node = pending.pop()
                    if id(node) not in reached:
                        reached.add(id(node))
                        pending.extend(node.successors)
                self.assertIn(id(cfg.node_of(cleanup)), reached)

    def test_a_break_through_a_finally_arrives_after_the_loop_only_once_the_finally_ran(self):
        ast, cfg = self._cfg('for (;;) { try { break; } finally { c; } } d;')
        cleanup, after = (n for n in ast.walk_in_order() if isinstance(n, JsExpressionStatement))
        jump = cfg.node_of(self._first(ast, JsBreakStatement))
        finished = cfg.node_of(cleanup)
        arrived = cfg.node_of(after)
        assert jump is not None and finished is not None and arrived is not None
        reached: set[int] = set()
        pending = [jump]
        while pending:
            for successor in pending.pop().successors:
                if successor is not finished and id(successor) not in reached:
                    reached.add(id(successor))
                    pending.append(successor)
        self.assertNotIn(id(arrived), reached)
        self.assertIn(id(arrived), self._forward_from(jump))

    def test_a_finally_that_continues_replaces_the_break_it_was_entered_with(self):
        ast, cfg = self._cfg('for (;;) { try { break; } finally { continue; } } d;')
        after = cfg.node_of(self._first(ast, JsExpressionStatement))
        assert after is not None
        self.assertNotIn(id(after), self._reachable(cfg))

    def test_a_continue_naming_the_outer_of_two_labels_of_a_loop_continues_it(self):
        ast, cfg = self._cfg('a: b: do { continue a; } while (x); y;')
        after = cfg.node_of(self._first(ast, JsExpressionStatement))
        assert after is not None
        self.assertIn(id(after), self._reachable(cfg))


class TestTheLookupOfAStatementStopsAtTheBodyItIsWrittenIn(TestBase):

    def _is_placed_in_the_script(self, source: str) -> bool:
        root = JsParser(source).parse()
        loop = next(node for node in root.walk() if isinstance(node, JsForStatement))
        place = ElementLocator(build_control_flow(root), evaluated_later).locate(loop)
        return place is not None and place[0].owner is root

    def test_a_loop_in_a_function_expression_is_not_placed_in_the_script(self):
        self.assertFalse(self._is_placed_in_the_script('var f = function () { for (;;) { a; } };'))

    def test_a_loop_in_a_declared_function_is_not_placed_in_the_script(self):
        self.assertFalse(self._is_placed_in_the_script('function f() { for (;;) { a; } }'))


class TestTheInitializerOfAFieldIsLocatedInAGraphOfItsOwn(TestBase):

    @staticmethod
    def _place_of(source: str, name: str):
        root = JsParser(source).parse()
        read = next(node for node in root.walk() if isinstance(node, JsIdentifier) and node.name == name)
        located = ElementLocator(build_control_flow(root), evaluated_later).locate(read)
        assert located is not None
        graph, node = located
        return root, read, graph.owner, node.element

    def test_a_computed_key_is_located_at_the_class_statement(self):
        root, _, owner, element = self._place_of('class A { [k] = v; }', 'k')
        self.assertIs(owner, root)
        self.assertIs(element, root.body[0])

    def test_an_initializer_is_located_in_the_graph_of_its_field(self):
        _, read, owner, element = self._place_of('class A { [k] = v; }', 'v')
        self.assertIsInstance(owner, JsPropertyDefinition)
        self.assertIs(owner, read.parent)
        self.assertIs(element, read)

    def test_the_initializer_of_a_static_field_is_located_at_the_class_statement(self):
        root, _, owner, element = self._place_of('class A { static [k] = v; }', 'v')
        self.assertIs(owner, root)
        self.assertIs(element, root.body[0])


def _the_graph_around_the_call_of_use(source: str) -> tuple[ControlFlowGraph | None, JsScript]:
    root = JsParser(source).parse()
    statement = next(
        node for node in root.walk()
        if isinstance(node, JsExpressionStatement)
        and isinstance(call := node.expression, JsCallExpression)
        and isinstance(call.callee, JsIdentifier)
        and call.callee.name == 'use'
    )
    return build_control_flow_model(root).graph_around(statement), root


class TestTheGraphAroundAStatement(TestBase):

    def test_no_graph_is_around_a_statement_of_a_static_block_wherever_its_class_stands(self):
        for source in (
            'class A { static { use(1); } }',
            'function F() { class A { static { use(1); } } return A; }',
            "function F() { class A { [(class { static { use(1); } }, 'k')] = 1; } return A; }",
        ):
            with self.subTest(source=source):
                self.assertIsNone(_the_graph_around_the_call_of_use(source)[0])

    def test_the_graph_around_a_statement_of_a_function_is_the_one_of_that_function(self):
        graph, root = _the_graph_around_the_call_of_use('function F() { if (x) { use(1); } }')
        function = root.body[0]
        self.assertIsNotNone(graph)
        assert graph is not None
        self.assertIs(graph.owner, function)

    def test_the_graph_around_a_statement_at_the_top_is_the_one_of_the_script(self):
        graph, root = _the_graph_around_the_call_of_use('if (x) { use(1); }')
        self.assertIsNotNone(graph)
        assert graph is not None
        self.assertIs(graph.owner, root)
