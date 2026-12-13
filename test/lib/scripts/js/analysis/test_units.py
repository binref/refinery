from __future__ import annotations

import inspect

from typing import Callable

from test import TestBase, lines_executed

from refinery.lib.scripts import (
    Node,
    _remove_from_parent,
    _replace_in_parent,
    set_child,
    set_child_list,
    set_value,
    tree_version,
)
from refinery.lib.scripts.analysis.units import UnitTree, UnitUpdate, reached_units
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS, RUN_UNITS
from refinery.lib.scripts.js.model import (
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsBlockStatement,
    JsClassDeclaration,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsParenthesizedExpression,
    JsPropertyDefinition,
    JsReturnStatement,
    JsScript,
    JsStaticBlock,
    JsStringLiteral,
    JsVariableDeclaration,
    JsWithStatement,
)
from refinery.lib.scripts.js.parser import JsParser


def _parse(source: str) -> JsScript:
    return JsParser(source).parse()


def _statement(source: str) -> Node:
    return _parse(source).body[0]


def _named(root: Node, name: str) -> JsFunctionDeclaration | JsFunctionExpression | JsClassDeclaration:
    for node in root.walk():
        if (
            isinstance(node, (JsFunctionDeclaration, JsFunctionExpression, JsClassDeclaration))
            and node.id is not None
            and node.id.name == name
        ):
            return node
    raise LookupError(name)


def _identifier(root: Node, name: str) -> JsIdentifier:
    for node in root.walk():
        if isinstance(node, JsIdentifier) and node.name == name:
            return node
    raise LookupError(name)


def _body(root: Node, name: str) -> JsBlockStatement:
    body = getattr(_named(root, name), 'body')
    assert isinstance(body, JsBlockStatement)
    return body


def _prepend(body: JsBlockStatement, statement: Node) -> None:
    set_child_list(body, 'body', [statement, *body.body])


def _parentheses_taken_off(ast: JsScript) -> None:
    parentheses = next(node for node in ast.walk() if isinstance(node, JsParenthesizedExpression))
    assert parentheses.expression is not None
    _replace_in_parent(parentheses, parentheses.expression)


def _return_turned_into_an_expression_statement(ast: JsScript) -> None:
    returned = _body(ast, 'f').body[0]
    statement = _statement('0;')
    assert isinstance(returned, JsReturnStatement) and isinstance(statement, JsExpressionStatement)
    set_child(statement, 'expression', returned.argument)
    _replace_in_parent(returned, statement)


def _statement_replaced_by_a_var_holding_its_function(ast: JsScript) -> None:
    statement = ast.body[0]
    declaration = _statement('var x = 0;')
    assert isinstance(statement, JsExpressionStatement) and isinstance(declaration, JsVariableDeclaration)
    assignment = statement.expression
    assert isinstance(assignment, JsAssignmentExpression)
    set_child(declaration.declarations[0], 'init', assignment.right)
    _replace_in_parent(statement, declaration)


A_ROOT_GIVEN_ANOTHER_HOLDER: dict[str, tuple[str, Callable[[JsScript], None]]] = {
    'parentheses taken off': (
        'var y = (function g() { return 1; });',
        _parentheses_taken_off,
    ),
    'a return turned into an expression statement': (
        'function f() { return function g() { return 1; }; }',
        _return_turned_into_an_expression_statement,
    ),
    'a statement at the top replaced by a var holding its function': (
        'x = function g() { return 1; };',
        _statement_replaced_by_a_var_holding_its_function,
    ),
}


class TestTheUnitsOfAProgram(TestBase):

    @staticmethod
    def _kinds_nested_in_a_function(source: str) -> list[type[Node]]:
        units = UnitTree.of(_parse(F'function w() {{ {source} }}'), MODEL_UNITS).units
        return [type(unit) for unit in units[2:]]

    def test_every_kind_of_closure_home_is_a_unit(self):
        cases: dict[str, tuple[str, list[type[Node]]]] = {
            'a function declaration'              : ('function g() {}', [JsFunctionDeclaration]),
            'a function expression'               : ('(function () {});', [JsFunctionExpression]),
            'an arrow function'                   : ('() => 1;', [JsArrowFunctionExpression]),
            'a method'                            : ('({ m() {} });', [JsFunctionExpression]),
            'an accessor'                         : ('({ get p() { return 1; } });', [JsFunctionExpression]),
            'a class method'                      : ('class C { m() {} }', [JsFunctionExpression]),
            'a static block'                      : ('class C { static { a(); } }', [JsStaticBlock]),
            'the initializer of a field'          : ('class C { i = a; }', [JsPropertyDefinition]),
            'a function in a parameter default'   : ('function g(p = () => 1) {}', [JsFunctionDeclaration, JsArrowFunctionExpression]),
        }
        for name, (source, kinds) in cases.items():
            with self.subTest(name):
                self.assertEqual(self._kinds_nested_in_a_function(source), kinds)

    def test_a_field_whose_initializer_runs_with_its_class_is_no_unit(self):
        cases: dict[str, tuple[str, list[type[Node]]]] = {
            'a static field'                      : ('class C { static s = a; }', []),
            'a field without an initializer'      : ('class C { i; }', []),
            'a function in a static field'        : ('class C { static s = () => a; }', [JsArrowFunctionExpression]),
        }
        for name, (source, kinds) in cases.items():
            with self.subTest(name):
                self.assertEqual(self._kinds_nested_in_a_function(source), kinds)

    def test_every_top_level_statement_is_a_unit_and_a_function_declared_there_is_one_unit(self):
        ast = _parse('a(); function f() { function g() {} } var v = () => 1;')
        call, function, declaration = ast.body
        arrow = next(node for node in ast.walk() if isinstance(node, JsArrowFunctionExpression))
        units = UnitTree.of(ast, MODEL_UNITS)
        self.assertEqual(list(units.units), [ast, call, function, _named(ast, 'g'), declaration, arrow])
        self.assertEqual(units.nested_in(ast), (call, function, declaration))
        self.assertEqual(units.nested_in(function), (_named(ast, 'g'),))


class TestWhatAnEditReaches(TestBase):

    def _reach(self, ast: JsScript, edit: Callable[[], object]) -> UnitUpdate:
        units = UnitTree.of(ast, MODEL_UNITS)
        since = tree_version(ast)
        edit()
        update = reached_units(units, since)
        self.assertTrue(update.units.same_as(UnitTree.of(ast, MODEL_UNITS)))
        return update

    def test_an_edit_inside_a_body_reaches_the_function_of_the_body(self):
        ast = _parse('function w() { function f() { a(); } function g() { b(); } }')
        update = self._reach(ast, lambda: set_value(_identifier(ast, 'b'), 'name', 'z'))
        self.assertEqual(update.reached, (_named(ast, 'g'),))
        self.assertEqual(update.new, ())
        self.assertEqual(update.dropped, ())

    def test_an_edit_in_an_initializer_reaches_the_field_unless_it_is_static(self):
        ast = _parse('function w() { class C { i = a; static s = b; } }')
        field = next(node for node in ast.walk() if isinstance(node, JsPropertyDefinition) and not node.is_static)
        with self.subTest('not static'):
            self.assertEqual(self._reach(ast, lambda: set_value(_identifier(ast, 'a'), 'name', 'z')).reached, (field,))
        with self.subTest('static'):
            self.assertEqual(self._reach(ast, lambda: set_value(_identifier(ast, 'b'), 'name', 'z')).reached, (_named(ast, 'w'),))

    def test_an_edit_of_the_name_of_a_declared_function_reaches_the_unit_around_the_function(self):
        ast = _parse('function w() { function g() { b(); } }')
        update = self._reach(ast, lambda: set_value(_identifier(ast, 'g'), 'name', 'h'))
        self.assertEqual(update.reached, (_named(ast, 'w'),))

    def test_an_edit_at_the_root_of_a_unit_reaches_the_unit_and_the_unit_around_it(self):
        ast = _parse('function w() { function g() { b(); } }')
        g = _named(ast, 'g')
        update = self._reach(ast, lambda: set_child(g, 'id', JsIdentifier(name='h')))
        self.assertEqual(update.reached, (_named(ast, 'w'), g))

    def test_an_edit_in_a_computed_key_reaches_the_unit_around_the_field(self):
        ast = _parse('function w() { class C { [k()] = function () { a(); }; } }')
        update = self._reach(ast, lambda: set_value(_identifier(ast, 'k'), 'name', 'j'))
        self.assertEqual(update.reached, (_named(ast, 'w'),))

    def test_an_edit_of_the_heritage_of_a_class_reaches_the_unit_around_the_class(self):
        ast = _parse('function w() { class A extends B { m() { a(); } } }')
        update = self._reach(ast, lambda: set_child(_named(ast, 'A'), 'super_class', JsIdentifier(name='D')))
        self.assertEqual(update.reached, (_named(ast, 'w'),))

    def test_a_function_inserted_is_new_and_reaches_the_unit_it_is_inserted_in(self):
        ast = _parse('function w() { a(); }')
        inserted = _statement('function g() { b(); }')
        update = self._reach(ast, lambda: _prepend(_body(ast, 'w'), inserted))
        self.assertEqual(update.reached, (_named(ast, 'w'),))
        self.assertEqual(update.new, (inserted,))
        self.assertEqual(update.dropped, ())

    def test_a_statement_inserted_at_the_top_is_new_and_reaches_the_program(self):
        ast = _parse('a(); b();')
        inserted = _statement('c();')
        update = self._reach(ast, lambda: set_child_list(ast, 'body', [ast.body[0], inserted, ast.body[1]]))
        self.assertEqual(update.reached, (ast,))
        self.assertEqual(update.new, (inserted,))

    def test_a_function_removed_is_dropped_and_reaches_the_unit_it_stood_in(self):
        ast = _parse('function w() { function g() { b(); } a(); }')
        g = _named(ast, 'g')
        update = self._reach(ast, lambda: _remove_from_parent(g))
        self.assertEqual(update.reached, (_named(ast, 'w'),))
        self.assertEqual(update.new, ())
        self.assertEqual(update.dropped, (g,))

    def test_a_function_removed_is_dropped_with_the_functions_in_it(self):
        ast = _parse('function w() { function g() { function h() { c(); } } a(); }')
        g = _named(ast, 'g')
        h = _named(ast, 'h')
        update = self._reach(ast, lambda: _remove_from_parent(g))
        self.assertEqual(set(update.dropped), {g, h})
        self.assertEqual(update.new, ())

    def test_a_function_moved_out_of_a_function_that_is_removed_is_nested_where_it_now_stands(self):
        ast = _parse('function f() { function g() { b(); } } function h() { c(); }')
        f = _named(ast, 'f')
        g = _named(ast, 'g')
        h = _named(ast, 'h')

        def move() -> None:
            set_child_list(_body(ast, 'f'), 'body', [])
            _prepend(_body(ast, 'h'), g)
            _remove_from_parent(f)

        update = self._reach(ast, move)
        self.assertEqual(update.dropped, (f,))
        self.assertEqual(update.units.nested_in(h), (g,))
        self.assertEqual(update.new, ())

    def test_a_function_moved_into_another_is_nested_there_and_not_reached(self):
        ast = _parse('function f() { function g() { b(); } } function h() { c(); }')
        f = _named(ast, 'f')
        g = _named(ast, 'g')
        h = _named(ast, 'h')

        def move() -> None:
            set_child_list(_body(ast, 'f'), 'body', [])
            _prepend(_body(ast, 'h'), g)

        update = self._reach(ast, move)
        self.assertEqual(update.reached, (f, h))
        self.assertEqual(update.units.nested_in(h), (g,))
        self.assertEqual(update.new, ())
        self.assertEqual(update.dropped, ())

    def test_a_function_moved_to_the_top_is_a_top_level_statement_and_not_reached(self):
        ast = _parse('function f() { function g() { b(); } } c();')
        f, call = ast.body
        g = _named(ast, 'g')

        def move() -> None:
            set_child_list(_body(ast, 'f'), 'body', [])
            set_child_list(ast, 'body', [g, f, call])

        update = self._reach(ast, move)
        self.assertEqual(update.reached, (ast, f))
        self.assertEqual(update.units.nested_in(ast), (g, f, call))
        self.assertEqual(update.new, ())
        self.assertEqual(update.dropped, ())

    def test_a_body_wrapped_in_a_new_statement_reaches_its_function_alone(self):
        ast = _parse('function w() { a(); function g() { b(); } }')
        g = _named(ast, 'g')

        def wrap() -> None:
            body = _body(ast, 'w')
            statements = list(body.body)
            wrapper = _statement('with (o) {}')
            assert isinstance(wrapper, JsWithStatement) and isinstance(wrapper.body, JsBlockStatement)
            set_child_list(body, 'body', [])
            set_child_list(wrapper.body, 'body', statements)
            set_child_list(body, 'body', [wrapper])

        update = self._reach(ast, wrap)
        self.assertEqual(update.reached, (_named(ast, 'w'),))
        self.assertEqual(update.units.nested_in(_named(ast, 'w')), (g,))
        self.assertEqual(update.new, ())

    def test_a_directive_added_to_a_function_reaches_that_function_and_not_the_functions_in_it(self):
        ast = _parse('function w() { function g() { b(); } }')
        update = self._reach(ast, lambda: _prepend(_body(ast, 'w'), _statement("'use strict';")))
        self.assertEqual(update.reached, (_named(ast, 'w'),))
        self.assertEqual(update.new, ())

    def test_a_function_whose_root_an_edit_gives_another_holder_is_held_by_another_node_and_not_reached(self):
        for label, (source, edit) in A_ROOT_GIVEN_ANOTHER_HOLDER.items():
            with self.subTest(label):
                ast = _parse(source)
                g = _named(ast, 'g')
                update = self._reach(ast, lambda: edit(ast))
                self.assertEqual(update.reheld, (g,))
                self.assertNotIn(g, update.reached)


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


class TestTheKindsOfUnit(TestBase):

    def test_every_unit_nested_in_another_unit_is_of_a_kind_the_rule_names(self):
        for name, rule in (('model', MODEL_UNITS), ('run', RUN_UNITS)):
            with self.subTest(name):
                ast = _parse(_EVERY_KIND_OF_UNIT)
                units = UnitTree.of(ast, rule)
                nested = [unit for unit in units.units if units.holding(unit) not in (None, ast)]
                self.assertTrue(nested)
                self.assertEqual([unit for unit in nested if type(unit) not in rule.nested_kinds], [])


class TestWhereAUnitStands(TestBase):

    def _assert_each_unit_stands_where_the_unit_around_it_lists_it(self, units: UnitTree) -> None:
        for unit in units.units[1:]:
            holder = units.holding(unit)
            assert holder is not None
            self.assertIs(units.nested_in(holder)[units.position(unit)], unit)

    def test_each_unit_of_a_tree_stands_where_the_unit_around_it_lists_it(self):
        self._assert_each_unit_stands_where_the_unit_around_it_lists_it(UnitTree.of(_parse(_EVERY_KIND_OF_UNIT), MODEL_UNITS))

    def test_each_unit_stands_where_the_unit_around_it_lists_it_after_units_are_inserted_moved_and_removed(self):
        ast = _parse('function f() { function g() { b(); } function k() {} } function h() { c(); } d();')
        units = UnitTree.of(ast, MODEL_UNITS)
        since = tree_version(ast)
        f_body = _body(ast, 'f')
        g, k = f_body.body
        set_child_list(f_body, 'body', [k])
        _prepend(_body(ast, 'h'), g)
        _prepend(_body(ast, 'h'), _statement('function fresh() {}'))
        set_child_list(ast, 'body', [_statement('e();'), *ast.body])
        _remove_from_parent(k)
        update = reached_units(units, since)
        self.assertTrue(update.units.same_as(UnitTree.of(ast, MODEL_UNITS)))
        self._assert_each_unit_stands_where_the_unit_around_it_lists_it(update.units)


class TestTheOrderOfLooks(TestBase):

    def test_the_units_come_each_after_the_units_nested_in_it_and_in_source_order_beside_each_other(self):
        ast = _parse('var top = 1; function outer() { function inner() {} var arrow = () => 1; } console.log(top);')
        declaration, outer, call = ast.body
        arrow = next(node for node in ast.walk() if isinstance(node, JsArrowFunctionExpression))
        units = UnitTree.of(ast, MODEL_UNITS)
        self.assertEqual(units.in_look_order(), [declaration, _named(ast, 'inner'), arrow, outer, call, ast])

    def test_some_units_come_in_the_order_they_take_among_every_unit(self):
        units = UnitTree.of(_parse(_EVERY_KIND_OF_UNIT), MODEL_UNITS)
        every = units.in_look_order()
        for start in range(len(every)):
            for step in (1, 2, 3, 5):
                some = every[start::step]
                with self.subTest(start=start, step=step):
                    self.assertEqual(units.in_look_order(reversed(some)), some)

    def test_putting_one_or_two_units_in_order_costs_work_that_does_not_grow_with_the_units_beside_them(self):
        def work(count: int, due: int) -> int:
            ast = _parse(' '.join(F'function f{index}() {{ function g{index}() {{}} }}' for index in range(count)))
            units = UnitTree.of(ast, MODEL_UNITS)
            some = [_named(ast, F'g{index}') for index in range(due)]
            return lines_executed(lambda: units.in_look_order(some))

        for due in (1, 2):
            with self.subTest(due=due):
                self.assertWorkDoesNotGrow(lambda count: work(count, due), 50)


class TestTheWorkOfFindingWhatAnEditReached(TestBase):

    def test_edits_throughout_one_long_expression_cost_work_growing_linearly_with_them(self):
        def work(count: int) -> int:
            terms = ' + '.join(F'"s{index}"' if index % 3 == 0 else F'a{index % 7}' for index in range(count))
            ast = _parse(F'console.log({terms});')
            units = UnitTree.of(ast, MODEL_UNITS)
            since = tree_version(ast)
            for literal in [node for node in ast.walk() if isinstance(node, JsStringLiteral)]:
                set_value(literal, 'value', F'{literal.value}x')
            return lines_executed(lambda: reached_units(units, since))

        self.assertWorkGrowsLinearly(work, 250)
