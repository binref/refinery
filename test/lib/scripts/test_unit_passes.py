from __future__ import annotations

import contextlib
import inspect
import sys

from typing import Generator

from test import TestBase

from refinery.lib.scripts import Node, Transformer, _remove_from_parent, set_body, set_value
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS, RUN_UNITS
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsArrowFunctionExpression,
    JsBlockStatement,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsIdentifier,
    JsScript,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.unitpass import Reach

_EVERY_KIND_OF_UNIT = inspect.cleandoc('''
    var top = 1;
    function outer(a) {
        function inner() { return a; }
        var arrow = (x) => x + inner();
        class K {
            field = function () { return 1; };
            [key()] = 2;
            static s = () => 3;
            static { top = 3; }
            method() { return this.field; }
        }
        return new K();
    }
    ({ get p() { return 1; }, m() { return (function named() {})(); } });
    console.log(outer(top));
''')


def _parsed(source: str) -> JsScript:
    return JsParser(source).parse()


def _printed(node: Node) -> str:
    return JsSynthesizer().convert(node)


def _named(root: Node, name: str) -> JsFunctionDeclaration:
    return next(node for node in root.walk() if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name)


def _unit_of(node: Node) -> Node:
    cursor = node
    while cursor.parent is not None and not MODEL_UNITS.is_unit(cursor):
        cursor = cursor.parent
    return cursor


@contextlib.contextmanager
def _at_the_default_recursion_limit() -> Generator[None, None, None]:
    before = sys.getrecursionlimit()
    sys.setrecursionlimit(1000)
    try:
        yield
    finally:
        sys.setrecursionlimit(before)


class _Recording(UnitTransformer):

    def __init__(self):
        super().__init__()
        self.seen: list[tuple[Node, list[Node]]] = []

    def look(self, program: Node, unit: Node) -> None:
        self.seen.append((unit, []))
        super().look(program, unit)

    def look_at_program(self, program: Node) -> None:
        self.seen[-1][1].append(program)

    def generic_visit(self, node: Node):
        self.seen[-1][1].append(node)
        return super().generic_visit(node)

    @property
    def looked_at(self) -> list[Node]:
        return [unit for unit, _ in self.seen]


class _RecordingFunctionDeclarations(_Recording):

    looks_at = (JsFunctionDeclaration,)


class _RecordingThroughADispatchOfItsOwn(_Recording):

    def visit(self, node: Node) -> Node | None:
        kind = type(node)
        handler = self._dispatch.get(kind)
        if handler is None:
            handler = self._dispatch[kind] = getattr(self, F'visit_{kind.__name__}', self.generic_visit)
        return handler(node)


class _RecordingTheVisits(UnitTransformer):

    walks = True

    def __init__(self):
        super().__init__()
        self.visited: list[Node] = []

    def generic_visit(self, node: Node):
        self.visited.append(node)
        return super().generic_visit(node)


class _RecordingAWalkOfTheWholeProgram(Transformer):

    def __init__(self):
        super().__init__()
        self.visited: list[Node] = []

    def generic_visit(self, node: Node):
        self.visited.append(node)
        return super().generic_visit(node)


class _RenamingA(UnitTransformer):

    def visit_JsIdentifier(self, node: JsIdentifier):
        if node.name == 'a':
            set_value(node, 'name', 'b')
            self.mark_changed()
        return None


class TestTheLooksOfASweep(TestBase):

    def _swept(self, pass_type: type[_Recording], source: str = _EVERY_KIND_OF_UNIT) -> tuple[JsScript, _Recording]:
        ast = _parsed(source)
        swept = pass_type()
        swept.visit(ast)
        return ast, swept

    def test_visit_every_node_below_the_program_once_and_the_program_in_the_look_at_the_program(self):
        ast, swept = self._swept(_Recording)
        visits = [id(node) for _, nodes in swept.seen for node in nodes if node is not ast]
        self.assertEqual(sorted(visits), sorted(id(node) for node in ast.walk() if node is not ast))
        self.assertEqual([unit for unit, nodes in swept.seen if ast in nodes], [ast])

    def test_visit_in_each_look_only_the_nodes_whose_nearest_unit_is_the_one_looked_at(self):
        for pass_type in (_Recording, _RecordingThroughADispatchOfItsOwn):
            with self.subTest(pass_type.__name__):
                ast, swept = self._swept(pass_type)
                strays = [
                    (type(unit).__name__, type(node).__name__)
                    for unit, nodes in swept.seen for node in nodes
                    if node is not ast and _unit_of(node) is not unit
                ]
                self.assertEqual(strays, [])

    def test_visit_the_name_of_a_function_declaration_in_the_look_at_that_function(self):
        ast, swept = self._swept(_Recording)
        inner = _named(ast, 'inner')
        self.assertEqual([unit for unit, nodes in swept.seen if inner.id in nodes], [inner])

    def test_come_in_source_order_each_after_the_units_nested_in_it(self):
        ast, swept = self._swept(_Recording, 'var top = 1; function outer() { function inner() {} var arrow = () => 1; } console.log(top);')
        declaration, outer, call = ast.body
        arrow = next(node for node in ast.walk() if isinstance(node, JsArrowFunctionExpression))
        self.assertEqual(swept.looked_at, [declaration, _named(ast, 'inner'), arrow, outer, call, ast])

    def test_of_a_pass_naming_the_kinds_of_unit_it_looks_at_come_only_at_units_of_those_kinds(self):
        source = 'var top = 1; function outer() { function inner() {} var arrow = () => 1; } console.log(top);'
        ast, swept = self._swept(_RecordingFunctionDeclarations, source)
        self.assertEqual(swept.looked_at, [_named(ast, 'inner'), _named(ast, 'outer')])

    def test_of_a_pass_that_walks_visit_the_nodes_in_the_order_one_walk_of_the_whole_program_visits_them(self):
        ast = _parsed(_EVERY_KIND_OF_UNIT)
        walk = _RecordingAWalkOfTheWholeProgram()
        walk.visit(ast)
        swept = _RecordingTheVisits()
        swept.visit(ast)
        self.assertEqual(
            [id(node) for node in swept.visited],
            [id(node) for node in walk.visited if node is not ast],
        )

    def test_install_a_node_a_look_returns_in_place_of_the_root_of_its_unit(self):
        class _Replacing(UnitTransformer):
            def visit_JsArrowFunctionExpression(self, node: JsArrowFunctionExpression):
                return JsIdentifier(name='replaced')

            def visit_JsExpressionStatement(self, node: JsExpressionStatement):
                if node.parent is not None and node.parent.is_program:
                    return _parsed('log();').body[0]
                return None

        ast = _parsed('function f() { var arrow = () => 1; } console.log(1);')
        replacing = _Replacing()
        replacing.visit(ast)
        self.assertTrue(replacing.changed)
        self.assertEqual(_printed(ast), _printed(_parsed('function f() { var arrow = replaced; } log();')))

    def test_skip_a_unit_an_earlier_look_of_the_sweep_removed(self):
        class _RemovingGone(_Recording):
            def visit_JsExpressionStatement(self, node: JsExpressionStatement):
                program = node.parent
                if isinstance(program, JsScript) and _printed(node).startswith('remove'):
                    set_body(program, [statement for statement in program.body if _printed(statement).find('gone') < 0])
                    self.mark_changed()
                return None

        ast, swept = self._swept(_RemovingGone, 'remove(); function gone() { function inside() {} } function kept() {}')
        self.assertEqual([type(unit).__name__ for unit in swept.looked_at], ['JsExpressionStatement', 'JsFunctionDeclaration', 'JsScript'])
        self.assertEqual(swept.looked_at[1], _named(ast, 'kept'))

    def test_walk_an_expression_nested_400_deep_at_the_default_recursion_limit(self):
        sum_of_names = ' + '.join(['a'] * 400)
        ast = _parsed(F'function f() {{ return {sum_of_names}; }}')
        with _at_the_default_recursion_limit():
            _RenamingA().visit(ast)
        self.assertNotIn('a', _printed(ast).replace('return', ''))

    def test_visit_each_node_of_a_unit_once_where_its_look_visits_a_program_parsed_apart(self):
        class _VisitingAProgramParsedApart(UnitTransformer):
            def __init__(self):
                super().__init__()
                self.visited: list[str] = []

            def visit_JsIdentifier(self, node: JsIdentifier):
                self.visited.append(node.name)
                return None

            def visit_JsExpressionStatement(self, node: JsExpressionStatement):
                if isinstance(node.expression, JsIdentifier) and node.expression.name == 'trigger':
                    self.visit(_parsed('snippet;'))
                return self.generic_visit(node)

        visiting = _VisitingAProgramParsedApart()
        visiting.visit(_parsed('function outer() { trigger; function inner() { deep; } } other;'))
        self.assertEqual(sorted(visiting.visited), ['deep', 'inner', 'other', 'outer', 'snippet', 'trigger'])

    def test_of_a_pass_that_walks_visit_each_node_of_a_unit_once_where_its_look_visits_a_program_parsed_apart(self):
        class _WalkingIntoAProgramParsedApart(UnitTransformer):
            walks = True

            def __init__(self):
                super().__init__()
                self.visited: list[str] = []

            def visit_JsIdentifier(self, node: JsIdentifier):
                self.visited.append(node.name)
                return None

            def visit_JsExpressionStatement(self, node: JsExpressionStatement):
                if isinstance(node.expression, JsIdentifier) and node.expression.name == 'trigger':
                    self.visit(_parsed('snippet;'))
                return self.generic_visit(node)

        walking = _WalkingIntoAProgramParsedApart()
        walking.visit(_parsed('function outer() { trigger; function inner() { deep; } } other;'))
        self.assertEqual(sorted(walking.visited), ['deep', 'inner', 'other', 'outer', 'snippet', 'trigger'])

    def test_taken_in_two_stages_run_the_first_on_every_unit_before_the_second_on_any(self):
        class _InTwoStages(UnitTransformer):
            def __init__(self):
                super().__init__()
                self.stages: list[tuple[int, Node]] = []

            def run(self, program: Node) -> None:
                due = list(self.due(program))
                for stage in (1, 2):
                    for unit in due:
                        with self.looking(unit):
                            self.stages.append((stage, unit))

        ast = _parsed('function f() { function g() {} } h();')
        staged = _InTwoStages()
        staged.visit(ast)
        units = [unit for _, unit in staged.stages[:len(staged.stages) // 2]]
        self.assertEqual(staged.stages, [*((1, unit) for unit in units), *((2, unit) for unit in units)])
        self.assertEqual(len(units), 4)


class TestAUnitPassCalledOnAPartOfATree(TestBase):

    def test_rewrites_the_function_it_is_called_on_and_no_other(self):
        ast = _parsed('function f() { a; function n() { a; } } function g() { a; }')
        _RenamingA().visit(_named(ast, 'f'))
        self.assertEqual(_printed(ast), _printed(_parsed('function f() { b; function n() { b; } } function g() { a; }')))

    def test_rewrites_a_block_that_stands_in_no_program(self):
        block = _parsed('{ a; function n() { a; } }').body[0]
        assert isinstance(block, JsBlockStatement)
        _remove_from_parent(block)
        _RenamingA().visit(block)
        self.assertEqual(_printed(block), _printed(_parsed('{ b; function n() { b; } }').body[0]))


class TestTheDeclarationOfAUnitPass(TestBase):

    def test_naming_a_kind_of_fact_no_unit_is_found_by_is_refused_where_the_pass_is_defined(self):
        with self.assertRaises(TypeError):
            class _AskingWhereReferencesStand(UnitTransformer):
                asks = True
                kinds = frozenset({ReadKind.REFERENCES})

    def test_naming_kinds_of_fact_and_that_it_asks_no_analysis_is_refused_where_the_pass_is_defined(self):
        with self.assertRaises(TypeError):
            class _AskingNothingOfValues(UnitTransformer):
                kinds = frozenset({ReadKind.VALUES})

    def test_naming_the_units_of_another_rule_than_the_semantic_model_is_refused_where_the_pass_is_defined(self):
        with self.assertRaises(TypeError):
            class _LookingAtRuns(UnitTransformer):
                units = RUN_UNITS

    def test_leaving_nested_units_to_their_own_looks_while_reading_none_is_refused_where_the_pass_is_defined(self):
        with self.assertRaises(TypeError):
            class _StoppingAtFunctionsItNeverReads(UnitTransformer):
                nested_stops = FUNCTION_NODES

    def test_leaving_to_their_own_looks_a_kind_no_nested_unit_can_be_is_refused_where_the_pass_is_defined(self):
        with self.assertRaises(TypeError):
            class _StoppingAtBlocks(UnitTransformer):
                reach = Reach.NESTED
                nested_stops = (JsBlockStatement,)

    def test_naming_the_kinds_of_unit_it_looks_at_while_it_walks_is_refused_where_the_pass_is_defined(self):
        with self.assertRaises(TypeError):
            class _WalkingToFunctionDeclarationsOnly(UnitTransformer):
                walks = True
                looks_at = (JsFunctionDeclaration,)

    def test_reading_nested_units_down_to_the_functions_is_accepted(self):
        try:
            class _ReadingItsScope(UnitTransformer):
                reach = Reach.NESTED
                nested_stops = FUNCTION_NODES
        except TypeError as error:
            self.fail(F'the declaration was refused: {error}')

    def test_naming_kinds_of_fact_units_are_found_by_is_accepted(self):
        class _AskingValues(UnitTransformer):
            asks = True
            kinds = frozenset({ReadKind.VALUES, ReadKind.RESOLUTION})

        self.assertEqual(_AskingValues.kinds, {ReadKind.VALUES, ReadKind.RESOLUTION})
