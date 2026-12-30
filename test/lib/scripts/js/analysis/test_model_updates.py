from __future__ import annotations

import gc
import inspect
import tracemalloc
import weakref

from dataclasses import dataclass
from typing import Callable
from unittest import mock

import pytest

from test import TestBase, backlog, lines_executed, skipped_without_pin, todo, wontfix
from test.lib.scripts.guard import HeldModelRead
from test.lib.scripts.js.analysis.test_units import A_ROOT_GIVEN_ANOTHER_HOLDER
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import (
    EditJournal,
    Node,
    _remove_from_parent,
    _replace_in_parent,
    set_child,
    set_child_list,
    set_value,
)
from refinery.lib.scripts.js.analysis import assembly
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.changes import ModelChange, ProgramFact, Published
from refinery.lib.scripts.js.analysis.environment import FileKind, HostEnvironment
from refinery.lib.scripts.js.analysis.model import Binding, BindingKind, GlobalInstalls, ScopeKind, SemanticModel
from refinery.lib.scripts.js.model import (
    JsArrowFunctionExpression,
    JsAssignmentPattern,
    JsBinaryExpression,
    JsBlockStatement,
    JsCallExpression,
    JsConditionalExpression,
    JsErrorNode,
    JsForOfStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsLabeledStatement,
    JsMemberExpression,
    JsNumericLiteral,
    JsObjectExpression,
    JsParenthesizedExpression,
    JsRestElement,
    JsScript,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWithStatement,
    strip_parens,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.modelcache import ChangeSet, ForeignPin, Input, KeptSlot, ModelCacheBase


def _parse(source: str) -> JsScript:
    return JsParser(inspect.cleandoc(source)).parse()


def _statement(source: str) -> Node:
    return JsParser(source).parse().body[0]


def _function(root: Node, name: str) -> JsFunctionDeclaration | JsFunctionExpression:
    for node in root.walk():
        if isinstance(node, (JsFunctionDeclaration, JsFunctionExpression)) and node.id is not None and node.id.name == name:
            return node
    raise LookupError(name)


def _body(root: Node, name: str) -> JsBlockStatement:
    body = _function(root, name).body
    assert body is not None
    return body


def _prepend(body: JsBlockStatement | JsScript, source: str) -> None:
    set_child_list(body, 'body', [_statement(source), *body.body])


def _append(body: JsBlockStatement | JsScript, source: str) -> None:
    set_child_list(body, 'body', [*body.body, _statement(source)])


def _names(root: Node, name: str) -> list[JsIdentifier]:
    return [node for node in root.walk_in_order() if isinstance(node, JsIdentifier) and node.name == name]


def _declarator(root: Node, name: str) -> JsVariableDeclarator:
    for node in root.walk():
        if isinstance(node, JsVariableDeclarator) and isinstance(node.id, JsIdentifier) and node.id.name == name:
            return node
    raise LookupError(name)


def _members_on(root: Node, name: str) -> list[JsMemberExpression]:
    return [
        node for node in root.walk_in_order()
        if isinstance(node, JsMemberExpression) and isinstance(node.object, JsIdentifier) and node.object.name == name
    ]


def _key_of(member: JsMemberExpression) -> Node:
    assert member.property is not None
    return member.property


def _members_on_a_conditional(root: Node) -> list[JsMemberExpression]:
    return [
        node for node in root.walk_in_order()
        if isinstance(node, JsMemberExpression) and isinstance(strip_parens(node.object), JsConditionalExpression)
    ]


def _the_conditional(root: Node) -> JsConditionalExpression:
    return next(node for node in root.walk_in_order() if isinstance(node, JsConditionalExpression))


def _updated(source: str, edit: Callable[[JsScript], object], cache: Callable[[JsScript], ModelCache] = ModelCache) -> SemanticModel:
    ast = _parse(source)
    models = cache(ast)
    models.model
    edit(ast)
    return models.model


def _top(model: SemanticModel, name: str) -> Binding | None:
    return model.root_scope.bindings.get(name)


def _bound(model: SemanticModel, name: str) -> Binding:
    binding = _top(model, name)
    assert binding is not None
    return binding


def _declared_by_function(model: SemanticModel, name: str) -> Binding:
    identifier = _function(model.root, name).id
    assert identifier is not None
    binding = model.binding_of(identifier)
    assert binding is not None
    return binding


def _declared(model: SemanticModel, name: str) -> Binding:
    binding = model.binding_of(_names(model.root, name)[0])
    assert binding is not None
    return binding


def _declared_at(model: SemanticModel, node: JsIdentifier) -> Binding:
    binding = model.binding_of(node)
    assert binding is not None
    return binding


def _resolved(model: SemanticModel, node: JsIdentifier) -> Binding:
    binding = model.resolve(node)
    assert binding is not None
    return binding


def _parts_reported(model: SemanticModel, binding: Binding) -> Published:
    return model.change.published_bindings.get(binding, Published(0))


def _move_g_to_the_end_of_k(ast: JsScript) -> None:
    g = _function(ast, 'g')
    set_child_list(_body(ast, 'f'), 'body', [])
    set_child_list(_body(ast, 'k'), 'body', [*_body(ast, 'k').body, g])


@dataclass(frozen=True)
class _Seen:
    model: SemanticModel
    report: ModelChange
    read: tuple[ModelChange, ...]


def _see(models: ModelCache) -> _Seen:
    model = models.model
    return _Seen(model, model.change, ())


def _see_again(seen: _Seen, changes: ChangeSet) -> _Seen:
    models = changes.models
    assert isinstance(models, ModelCache)
    model = models.model
    return _Seen(model, model.change, (*seen.read, seen.report.since()))


def _seen_over_the_same_model(kept: _Seen, fresh: _Seen) -> bool:
    return kept.model is fresh.model


def _over_the_model(models: ModelCache) -> tuple[object, ...]:
    return (models.model,)


class _SeeingCache(ModelCache):

    _SLOTS = (*ModelCache._SLOTS, '_seen')
    _KEPT = {
        **ModelCache._KEPT,
        '_seen': KeptSlot(
            frozenset({Input.TREE, Input.OPTIONS}),
            _see_again,
            _seen_over_the_same_model,
            bases=_over_the_model,
        ),
    }
    _seen: _Seen | None

    @property
    def seen(self) -> _Seen:
        return self._derived('_seen', lambda: _see(self))


def _read_since(ast: JsScript) -> ModelChange:
    read = _SeeingCache(ast).seen.read
    assert len(read) == 1
    return read[0]


class TestAKeptModelFollowsAnEdit(KeptAnalysisTest):

    def test_removing_a_var_of_a_function_s_name_makes_the_name_the_function_s(self):
        source = '''
            var f;
            function f() {}
        '''
        model = _updated(source, lambda ast: _remove_from_parent(ast.body[0]))
        self.assertIs(_bound(model, 'f').kind, BindingKind.FUNCTION)

    def test_a_block_function_s_name_declares_its_block_binding_after_an_edit_in_the_block(self):
        source = '''
            function w() {
              { function g() { return 1; } a(); }
              return g();
            }
        '''
        model = _updated(source, lambda ast: set_value(_names(ast, 'a')[0], 'name', 'b'))
        self.assertIs(_declared_by_function(model, 'g').scope.kind, ScopeKind.BLOCK)

    def test_a_var_of_a_wrapper_parameter_added_and_removed_settles_whether_the_name_may_be_absent(self):
        ast = _parse('module.exports = 1;')
        options = DeobfuscationOptions(execution=ExecutionModel.module)
        cache = ModelCache(ast, options)
        self.assertTrue(_bound(cache.model, 'module').may_be_absent)
        _prepend(ast, 'var module;')
        self.assertFalse(_bound(cache.model, 'module').may_be_absent)
        _remove_from_parent(ast.body[0])
        self.assertTrue(_bound(cache.model, 'module').may_be_absent)

    def test_a_var_of_a_wrapper_parameter_put_in_place_of_the_function_reading_it_settles_the_name(self):
        ast = _parse('''
            function f() { return module.exports; }
            f();
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.module))
        cache.model
        set_child_list(ast, 'body', [_statement('var module = {};'), ast.body[1]])
        self.assertFalse(_bound(cache.model, 'module').may_be_absent)

    def test_two_statements_at_the_top_declaring_one_var_swapped_list_its_declarations_in_their_new_order(self):
        ast = _parse('''
            var x = 1;
            function f() { return x; }
            var x = 2;
        ''')
        cache = ModelCache(ast)
        cache.model
        first, function, last = ast.body
        set_child_list(ast, 'body', [last, function, first])
        self.assertEqual(list(_bound(cache.model, 'x').declarations), _names(ast, 'x')[::2])

    def test_a_let_of_arguments_added_at_the_top_of_a_commonjs_file_and_removed_again_settles_what_binds_the_name(self):
        ast = _parse('function f() { return 1; }')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs))
        self.assertTrue(_bound(cache.model, 'arguments').supplied_by_host)
        _prepend(ast, 'let arguments = 1;')
        self.assertIs(_bound(cache.model, 'arguments').kind, BindingKind.LET)
        self.assertFalse(_bound(cache.model, 'arguments').supplied_by_host)
        _remove_from_parent(ast.body[0])
        self.assertIs(_bound(cache.model, 'arguments').kind, BindingKind.ARGUMENTS)
        self.assertTrue(_bound(cache.model, 'arguments').supplied_by_host)

    def test_a_function_named_arguments_in_a_block_put_in_place_of_the_branch_holding_it_is_copied_into_the_wrapper_s(self):
        source = '''
            if (1) { function arguments() {} }
            console.log(arguments[0]);
        '''
        model = _updated(
            source,
            lambda ast: set_child_list(ast, 'body', [getattr(ast.body[0], 'consequent'), ast.body[1]]),
            lambda ast: ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs)),
        )
        copy, = _bound(model, 'arguments').copies_received
        self.assertIs(copy.block, _declared_by_function(model, 'arguments'))

    def test_a_free_write_added_before_the_first_write_of_another_global_lists_the_globals_in_their_new_order(self):
        source = '''
            function f() { b = 1; }
            function g() { a = 1; }
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'f'), 'a = 2;'))
        self.assertEqual([name for name in model.root_scope.bindings if name in 'ab'], ['a', 'b'])

    def test_a_function_removed_from_the_top_leaves_its_name_to_no_binding(self):
        model = _updated('''
            function f() { return 1; }
            function g() { return f; }
        ''', lambda ast: _remove_from_parent(ast.body[0]))
        self.assertIsNone(_top(model, 'f'))
        self.assertIsNone(model.resolve(_names(model.root, 'f')[0]))

    def test_block_functions_of_a_function_and_of_one_nested_in_it_keep_their_copies_after_an_edit_elsewhere(self):
        source = '''
            function f() { { function a() {} } function g() { { function b() {} } return b; } return a; }
            function h() { return 1; }
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'h'), '1;'))
        for name, home in (('a', 'f'), ('b', 'g')):
            with self.subTest(name):
                copy, = _declared_by_function(model, name).copies_made
                self.assertIs(copy.var.scope.node, _function(model.root, home))

    def test_a_directive_added_to_a_function_stops_the_copy_of_a_block_function_in_it(self):
        model = _updated(
            'function f() { { function g() {} } return g; }',
            lambda ast: _prepend(_body(ast, 'f'), "'use strict';"),
        )
        block = _declared_by_function(model, 'g')
        self.assertEqual(list(block.copies_made), [])

    def test_a_directive_added_to_a_function_unmaps_the_arguments_of_a_function_in_it(self):
        model = _updated(
            'function f() { function h(b) { return arguments[0]; } return h(1); } f();',
            lambda ast: _prepend(_body(ast, 'f'), "'use strict';"),
        )
        parameter = model.binding_of(_names(model.root, 'b')[0])
        assert parameter is not None
        self.assertEqual(list(parameter.reads), [])

    def test_a_directive_added_to_a_block_function_s_own_body_keeps_its_copy(self):
        model = _updated(
            'function f() { { function g() {} } return g; }',
            lambda ast: _prepend(_body(ast, 'g'), "'use strict';"),
        )
        block = _declared_by_function(model, 'g')
        self.assertEqual(len(block.copies_made), 1)

    def test_a_let_added_at_the_top_stops_the_copy_of_a_block_function_of_its_name_elsewhere(self):
        source = '''
            { function g() {} }
            g;
        '''
        model = _updated(source, lambda ast: _prepend(ast, 'let g = 1;'))
        self.assertIs(_bound(model, 'g').kind, BindingKind.LET)
        block = _declared_by_function(model, 'g')
        self.assertEqual(list(block.copies_made), [])

    def test_a_let_removed_at_the_top_leaves_a_function_of_its_name_to_the_function_declaring_it(self):
        source = '''
            let g = 1;
            function f() { function g() { return 2; } return g(); }
            f();
        '''
        model = _updated(source, lambda ast: _remove_from_parent(ast.body[0]))
        self.assertIsNone(_top(model, 'g'))
        self.assertIs(_declared_by_function(model, 'g').scope.node, _function(model.root, 'f'))

    def test_a_function_taken_out_of_a_label_at_the_top_is_declared_at_the_top(self):
        def unwrap(ast: JsScript) -> None:
            labeled = ast.body[0]
            assert isinstance(labeled, JsLabeledStatement) and labeled.body is not None
            set_child_list(ast, 'body', [labeled.body, *ast.body[1:]])

        source = '''
            L: function f() { return 1; }
            f();
        '''
        model = _updated(source, unwrap)
        self.assertIs(_declared_by_function(model, 'f'), _bound(model, 'f'))

    def test_a_function_at_the_top_put_under_a_label_is_declared_at_the_top(self):
        def wrap(ast: JsScript) -> None:
            labeled = JsLabeledStatement(label=JsIdentifier(name='L'), body=ast.body[0])
            set_child_list(ast, 'body', [labeled, *ast.body[1:]])

        source = '''
            function f() { return 1; }
            f();
        '''
        model = _updated(source, wrap)
        self.assertIs(_declared_by_function(model, 'f'), _bound(model, 'f'))

    def test_a_var_under_a_catch_of_its_name_stores_into_the_catch_after_a_function_of_the_name_goes(self):
        source = '''
            if (0) function e() {}
            try { throw 0; } catch (e) { var e = 1; }
            window.k = e;
        '''
        model = _updated(source, lambda ast: _remove_from_parent(ast.body[0]))
        self.assertTrue(model.stores_elsewhere(_names(model.root, 'e')[1]))

    def test_a_read_inserted_between_two_functions_keeps_the_reads_in_source_order(self):
        source = '''
            var x = 1;
            function a() { x; }
            function b() {}
            function c() { x; }
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'b'), 'x;'))
        self.assertEqual(list(_bound(model, 'x').reads), _names(model.root, 'x')[1:])

    def test_handing_the_global_object_to_a_call_in_a_function_reaches_every_script_binding(self):
        source = '''
            var a = 1;
            function f() { return 2; }
            f();
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'f'), 'k(globalThis);'))
        self.assertTrue(_bound(model, 'a').reachable_through_a_handed_object)

    def test_a_var_added_to_a_function_is_what_a_function_in_it_reads(self):
        model = _updated(
            'function f() { function g() { return x; } return g; }',
            lambda ast: _prepend(_body(ast, 'f'), 'var x = 1;'),
        )
        self.assertIs(_resolved(model, _names(model.root, 'x')[-1]).scope.kind, ScopeKind.FUNCTION)

    def test_removing_the_only_write_of_a_free_name_removes_its_global(self):
        source = '''
            function f() { y = 1; }
            f();
            y;
        '''
        model = _updated(source, lambda ast: set_child_list(_body(ast, 'f'), 'body', []))
        self.assertIsNone(_top(model, 'y'))

    def test_a_free_name_written_in_one_function_is_the_global_another_function_reads(self):
        source = '''
            function f() { return z; }
            function g() {}
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'g'), 'z = 1;'))
        self.assertIs(model.resolve(_names(model.root, 'z')[0]), _top(model, 'z'))

    def test_a_name_that_no_longer_holds_the_global_object_reads_no_global_through_a_member(self):
        def edit(ast: JsScript) -> None:
            declarator = _names(ast, 'w')[0].parent
            assert declarator is not None
            set_child(declarator, 'init', JsObjectExpression())

        source = '''
            var q = 1;
            var w = window;
            function f() { return w.q; }
        '''
        model = _updated(source, edit)
        self.assertEqual([read for read in _bound(model, 'q').reads if isinstance(read, JsMemberExpression)], [])

    def test_a_name_assigned_the_global_object_without_a_declaration_later_reads_a_global_through_a_member(self):
        def edit(ast: JsScript) -> None:
            assignment = _names(ast, 'w')[0].parent
            assert assignment is not None
            set_child(assignment, 'right', JsIdentifier(name='globalThis'))

        source = '''
            var q = 1;
            w = {};
            function f() { return w.q; }
        '''
        model = _updated(source, edit)
        self.assertEqual(len([read for read in _bound(model, 'q').reads if isinstance(read, JsMemberExpression)]), 1)

    def test_a_spelling_the_file_later_gives_the_global_object_through_it_passes_the_object_on(self):
        source = '''
            var q = 1;
            var w = window || {};
            function f() { return w.q; }
        '''
        model = _updated(source, lambda ast: _prepend(ast, 'globalThis.window = globalThis;'))
        self.assertEqual(len([read for read in _bound(model, 'q').reads if isinstance(read, JsMemberExpression)]), 1)

    def test_a_spelling_the_file_no_longer_gives_the_global_object_through_it_passes_no_object_on(self):
        def edit(ast: JsScript) -> None:
            member = _names(ast, 'window')[0].parent
            assert member is not None and member.parent is not None
            set_child(member.parent, 'right', JsObjectExpression())

        source = '''
            globalThis.window = globalThis;
            var q = 1;
            var w = window || {};
            function f() { return w.q; }
        '''
        model = _updated(source, edit)
        self.assertEqual([read for read in _bound(model, 'q').reads if isinstance(read, JsMemberExpression)], [])

    def test_a_function_moved_to_the_top_is_declared_at_the_top(self):
        def move(ast: JsScript) -> None:
            g = _function(ast, 'g')
            set_child_list(_body(ast, 'f'), 'body', [])
            set_child_list(ast, 'body', [g, *ast.body])

        source = '''
            function f() { function g() { return x; } }
            var x;
        '''
        model = _updated(source, move)
        self.assertIs(_bound(model, 'g').kind, BindingKind.FUNCTION)

    def test_a_function_moved_into_another_is_declared_there(self):
        def move(ast: JsScript) -> None:
            g = _function(ast, 'g')
            set_child_list(_body(ast, 'f'), 'body', [])
            set_child_list(_body(ast, 'h'), 'body', [g, *_body(ast, 'h').body])

        source = '''
            function f() { function g() {} }
            function h() { return g; }
        '''
        model = _updated(source, move)
        self.assertIs(_resolved(model, _names(model.root, 'g')[-1]).scope.node, _function(model.root, 'h'))

    def test_a_body_wrapped_in_a_with_makes_the_reads_in_it_dynamic(self):
        def wrap(ast: JsScript) -> None:
            body = _body(ast, 'f')
            statements = list(body.body)
            wrapper = _statement('with (o) {}')
            set_child_list(body, 'body', [])
            set_child_list(getattr(wrapper, 'body'), 'body', statements)
            set_child_list(body, 'body', [wrapper])

        source = '''
            var x = 1;
            function f() { return x; }
        '''
        model = _updated(source, wrap)
        self.assertIsNone(model.resolve(_names(model.root, 'x')[-1]))

    def test_an_edit_in_a_static_block_and_in_a_field_initializer_is_followed(self):
        source = '''
            var q, r;
            class C { static { var s = q; } x = q; }
        '''
        model = _updated(source, lambda ast: [set_value(name, 'name', 'r') for name in _names(ast, 'q')[1:]])
        self.assertEqual(len(_bound(model, 'r').reads), 2)
        self.assertEqual(list(_bound(model, 'q').reads), [])

    def test_a_direct_eval_written_into_a_nested_function_reaches_the_locals_around_it(self):
        source = 'function outer() { var a = 1; function inner(s) { return s; } return inner; }'
        model = _updated(source, lambda ast: _prepend(_body(ast, 'inner'), 'eval(s);'))
        local = model.binding_of(_names(model.root, 'a')[0])
        assert local is not None
        self.assertTrue(model.local_reachable_by_direct_eval(local))

    def test_an_import_added_and_removed_lets_another_module_run_and_then_not(self):
        ast = _parse('export var a = 1;')
        cache = ModelCache(ast)
        self.assertFalse(cache.model.module_may_be_reentered())
        _prepend(ast, "import 'x';")
        self.assertTrue(cache.model.module_may_be_reentered())
        _remove_from_parent(ast.body[0])
        self.assertFalse(cache.model.module_may_be_reentered())

    def test_removing_the_with_that_wrote_a_function_ends_the_hand_over_of_the_global_object(self):
        source = '''
            function a(o) { return 1; }
            with (x) { a = 2; }
            a(globalThis);
        '''
        model = _updated(source, lambda ast: _remove_from_parent(ast.body[1]))
        self.assertFalse(model.has_opaque_global_write())

    def test_a_catch_parameter_given_the_global_object_stays_its_holder_after_an_edit_elsewhere(self):
        source = '''
            try { throw 0; } catch (G) { var G = globalThis; console.log(G.q); }
            f();
        '''
        model = _updated(source, lambda ast: set_value(_names(ast, 'f')[0], 'name', 'h'))
        self.assertTrue(model.names_the_global_object(_names(model.root, 'G')[-1]))

    def test_a_name_given_what_a_function_returns_stops_holding_the_global_object_where_its_return_changes(self):
        source = '''
            function f() { return a; }
            var a = globalThis;
            var b = {};
            var g = f();
            console.log(g.q);
        '''
        model = _updated(source, lambda ast: set_value(_names(ast, 'a')[0], 'name', 'b'))
        self.assertFalse(model.may_hold_the_global_object(_names(model.root, 'g')[-1]))

    def test_a_name_given_what_a_function_returns_holds_the_global_object_where_its_return_comes_to_give_it(self):
        source = '''
            function f() { return a; }
            var a = {};
            var b = globalThis;
            var g = f();
            console.log(g.q);
        '''
        model = _updated(source, lambda ast: set_value(_names(ast, 'a')[0], 'name', 'b'))
        self.assertTrue(model.may_hold_the_global_object(_names(model.root, 'g')[-1]))

    def test_a_name_given_what_a_call_of_a_name_returns_holds_the_global_object_where_the_name_comes_to_run_a_function_returning_it(self):
        source = '''
            function f() { return {}; }
            function h() { return globalThis; }
            var g = f();
            console.log(g.q);
        '''
        model = _updated(source, lambda ast: set_value(_names(ast, 'f')[1], 'name', 'h'))
        self.assertTrue(model.may_hold_the_global_object(_names(model.root, 'g')[-1]))

    def test_a_name_given_what_a_call_of_a_name_returns_holds_the_global_object_where_a_store_through_the_object_comes_to_name_it(self):
        source = '''
            function G() { return {}; }
            var g = G();
            g.q = 1;
            globalThis.H = function () { return this; };
        '''
        model = _updated(source, lambda ast: set_value(_key_of(_members_on(ast, 'globalThis')[0]), 'name', 'G'))
        self.assertTrue(model.may_hold_the_global_object(_names(model.root, 'g')[-1]))

    def test_a_function_removed_from_the_top_together_with_the_directive_above_it_leaves_its_name_to_no_binding(self):
        model = _updated('''
            'use strict';
            function f() { return 1; }
            var b = 2;
        ''', lambda ast: set_child_list(ast, 'body', [ast.body[2]]))
        self.assertIsNone(_top(model, 'f'))

    def test_a_function_replaced_at_the_top_by_a_directive_leaves_its_name_to_no_binding(self):
        model = _updated('''
            function f() { return 1; }
            var b = 2;
        ''', lambda ast: set_child_list(ast, 'body', [_statement('"use strict";'), ast.body[1]]))
        self.assertIsNone(_top(model, 'f'))

    def test_one_of_two_vars_of_a_name_removed_together_with_the_directive_above_them_leaves_the_other(self):
        model = _updated('''
            'use strict';
            var a = 1;
            var a = 2;
        ''', lambda ast: set_child_list(ast, 'body', [ast.body[2]]))
        self.assertEqual(list(_bound(model, 'a').declarations), _names(model.root, 'a'))

    def test_a_function_whose_read_was_renamed_in_place_and_which_is_then_removed_leaves_the_var_of_the_old_name(self):
        ast = _parse('''
            var a = 1;
            function u() { return a; }
            function v() { var a = 2; return a; }
        ''')
        cache = ModelCache(ast)
        cache.model
        set_value(_names(_function(ast, 'u'), 'a')[0], 'name', 'b')
        cache.model
        _remove_from_parent(_function(ast, 'u'))
        _remove_from_parent(_function(ast, 'v'))
        self.assertEqual(list(_bound(cache.model, 'a').declarations), _names(ast, 'a'))

    def test_a_function_moved_from_the_top_into_another_and_removed_is_held_by_the_model_no_longer(self):
        ast = _parse('''
            function f() { return 1; }
            function h() { return 2; }
        ''')
        cache = ModelCache(ast)
        cache.model
        f, h = ast.body
        set_child_list(ast, 'body', [h])
        set_child_list(_body(ast, 'h'), 'body', [f, *_body(ast, 'h').body])
        cache.model
        _remove_from_parent(f)
        cache.model
        _prepend(_body(ast, 'h'), 'q;')
        cache.model
        removed = weakref.ref(f)
        del f
        gc.collect()
        self.assertIsNone(removed())

    def test_a_name_written_through_the_global_object_is_a_global_once_its_var_is_removed(self):
        model = _updated('''
            var g;
            globalThis.g = 2;
            h(g);
        ''', lambda ast: _remove_from_parent(ast.body[0]))
        self.assertIs(_bound(model, 'g').kind, BindingKind.IMPLICIT_GLOBAL)
        self.assertIs(model.resolve(_names(model.root, 'g')[-1]), _bound(model, 'g'))

    def test_a_write_through_window_judged_after_window_was_stored_on_the_global_object_creates_its_global(self):
        cases = {
            'added': ('globalThis.window = 1;', lambda ast: _append(ast, 'window.g = 1;')),
            'edited': (
                'globalThis.window = 1; function f() { window.g = 1; }',
                lambda ast: _prepend(_body(ast, 'f'), 'q;'),
            ),
        }
        for how, (source, edit) in cases.items():
            with self.subTest(how):
                self.assertIs(_bound(_updated(source, edit), 'g').kind, BindingKind.IMPLICIT_GLOBAL)

    def test_a_write_through_window_creates_its_global_once_the_free_write_of_window_is_removed(self):
        model = _updated('''
            window = {};
            window.g = 1;
        ''', lambda ast: _remove_from_parent(ast.body[0]))
        self.assertIs(_bound(model, 'g').kind, BindingKind.IMPLICIT_GLOBAL)

    def test_a_commonjs_file_emptied_and_given_code_again_declares_the_wrapper_s_names_in_the_scope_of_the_script(self):
        ast = _parse('x = 1;')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs))
        cache.model
        _remove_from_parent(ast.body[0])
        cache.model
        _append(ast, 'module.exports = exports;')
        model = cache.model
        for name in ('module', 'exports'):
            with self.subTest(name):
                self.assertIs(_bound(model, name).scope, model.root_scope)

    def test_a_function_moved_into_a_later_function_lists_the_reads_of_a_function_in_it_in_their_new_order(self):
        model = _updated('''
            var x;
            function f() { function g() { function h() { return x; } } }
            function k() { function m() { return x; } }
        ''', _move_g_to_the_end_of_k)
        self.assertEqual(list(_bound(model, 'x').reads), _names(model.root, 'x')[1:])

    def test_a_function_expression_moved_past_a_read_lists_the_reads_in_their_new_order(self):
        def inline(ast: JsScript) -> None:
            source = _declarator(ast, 'decode')
            function = source.init
            set_child(source, 'init', None)
            set_child(_declarator(ast, 'use'), 'init', function)
            _remove_from_parent(ast.body[1])

        model = _updated('''
            var g = 0;
            var decode = function () { return g; };
            function z() { return g; }
            var use = decode;
        ''', inline)
        self.assertEqual(list(_bound(model, 'g').reads), _names(model.root, 'g')[1:])

    def test_a_function_moved_into_a_later_function_keeps_the_copies_of_the_block_functions_in_it(self):
        model = _updated('''
            function f() { function g() { function h() { { function p() {} } return p; } } }
            function k() { function m() { { function q() {} } return q; } }
        ''', _move_g_to_the_end_of_k)
        for name, home in (('p', 'h'), ('q', 'm')):
            with self.subTest(name):
                copy, = _declared_by_function(model, name).copies_made
                self.assertIs(copy.var.scope.node, _function(model.root, home))

    def test_a_function_moved_into_a_later_function_lists_the_reflection_surfaces_of_a_function_in_it_in_their_new_order(self):
        model = _updated('''
            function f() { function g() { function h() { return eval; } } }
            function k() { function m() { return eval; } }
        ''', _move_g_to_the_end_of_k)
        self.assertEqual(model.opaque_reflection_sites(), _names(model.root, 'eval'))

    def test_two_functions_writing_free_names_swapped_list_the_globals_in_their_new_order(self):
        def swap(ast: JsScript) -> None:
            body = _body(ast, 'f')
            set_child_list(body, 'body', body.body[::-1])

        model = _updated('''
            function f() {
              function g() { a = 1; }
              function h() { b = 1; }
            }
        ''', swap)
        self.assertEqual([name for name in model.root_scope.bindings if name in 'ab'], ['b', 'a'])

    def test_a_function_writing_a_free_name_moved_into_a_later_function_lists_the_globals_in_their_new_order(self):
        model = _updated('''
            function f() { function g() { a = 1; } }
            function k() { function h() { b = 1; } }
        ''', _move_g_to_the_end_of_k)
        self.assertEqual([name for name in model.root_scope.bindings if name in 'ab'], ['b', 'a'])

    def test_a_free_write_removed_beside_a_write_through_the_global_object_lists_the_globals_in_their_new_order(self):
        model = _updated('''
            a = 1;
            b = 1;
            globalThis.a = 2;
        ''', lambda ast: _remove_from_parent(ast.body[0]))
        self.assertEqual([name for name in model.root_scope.bindings if name in 'ab'], ['b', 'a'])


class TestAReferenceOfACodeNoEditReachedResolvesAfterAnEditElsewhere(KeptAnalysisTest):

    def test_a_var_removed_from_the_enclosing_function_leaves_the_name_to_the_script(self):
        source = '''
            var x = 0;
            function outer() { var x = 5; function inner() { return x; } return inner(); }
        '''
        model = _updated(source, lambda ast: _remove_from_parent(_body(ast, 'outer').body[0]))
        self.assertIs(_resolved(model, _names(model.root, 'x')[-1]), _top(model, 'x'))

    def test_a_var_added_at_the_top_is_what_a_function_reading_a_free_name_reads(self):
        model = _updated('function f() { return y; }', lambda ast: _prepend(ast, 'var y = 1;'))
        self.assertIs(_resolved(model, _names(model.root, 'y')[-1]), _top(model, 'y'))

    def test_a_var_of_a_name_the_host_passes_is_what_a_function_reads(self):
        ast = _parse('function f() { return module.exports; }')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs))
        cache.model
        _prepend(ast, 'var module = {exports: 1};')
        model = cache.model
        self.assertIs(model.binding_of(_names(ast, 'module')[0]), model.resolve(_names(ast, 'module')[-1]))

    def test_a_block_put_around_a_block_declaring_a_function_gives_its_let_to_the_function(self):
        def edit(ast: JsScript) -> None:
            body = _body(ast, 'outer')
            inner = body.body[0]
            wrapper = _statement('{ let q = 2; }')
            assert isinstance(wrapper, JsBlockStatement)
            set_child_list(body, 'body', [wrapper])
            set_child_list(wrapper, 'body', [*wrapper.body, inner])

        source = '''
            var q = 1;
            function outer() { { function inner() { return q; } inner(); } }
        '''
        model = _updated(source, edit)
        self.assertIs(_resolved(model, _names(model.root, 'q')[-1]).kind, BindingKind.LET)

    def test_a_parameter_added_to_the_enclosing_function_is_what_a_function_in_it_reads(self):
        def edit(ast: JsScript) -> None:
            outer = _function(ast, 'outer')
            set_child_list(outer, 'params', [*outer.params, JsIdentifier(name='p')])

        source = '''
            var p = 1;
            function outer() { return function inner() { return p; }; }
        '''
        model = _updated(source, edit)
        self.assertIs(_resolved(model, _names(model.root, 'p')[-1]).kind, BindingKind.PARAM)

    def test_a_let_added_to_a_function_is_what_the_field_of_a_class_in_it_reads(self):
        source = '''
            let k = 1;
            function outer() { class A { v = k; } return new A().v; }
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'outer'), 'let k = 2;'))
        self.assertIs(_resolved(model, _names(model.root, 'k')[-1]).scope.kind, ScopeKind.FUNCTION)

    def test_a_var_added_at_the_top_is_what_an_export_list_and_a_function_read(self):
        ast = _parse('''
            function f() { return a; }
            export { a };
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.module))
        cache.model
        _prepend(ast, 'var a = 1;')
        model = cache.model
        binding = _top(model, 'a')
        self.assertIsNotNone(binding)
        self.assertIs(model.resolve(_names(ast, 'a')[1]), binding)

    def test_a_let_added_to_the_enclosing_function_is_what_a_reader_of_a_block_function_name_reads(self):
        source = '''
            function outer() { function reader() { return typeof f; } { function f() {} } return reader(); }
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'outer'), 'let f = 1;'))
        self.assertIs(_resolved(model, _names(model.root, 'f')[1]).kind, BindingKind.LET)

    def test_two_functions_reading_one_name_swapped_in_place_list_the_reads_in_their_new_order(self):
        def edit(ast: JsScript) -> None:
            body = _body(ast, 'outer')
            items = list(body.body)
            items[0], items[1] = items[1], items[0]
            set_child_list(body, 'body', items)

        source = '''
            var shared = 1;
            function outer() { function a() { return shared + 1; } function b() { return shared + 2; } return a() + b(); }
        '''
        model = _updated(source, edit)
        self.assertEqual(list(_bound(model, 'shared').reads), _names(model.root, 'shared')[1:])

    def test_a_var_removed_from_the_function_around_a_with_leaves_the_read_in_the_with_to_the_script(self):
        source = '''
            var x = 1;
            function f() { var x = 2; function g(o) { with (o) { return x; } } return g; }
        '''
        model = _updated(source, lambda ast: _remove_from_parent(_body(ast, 'f').body[0]))
        self.assertIn(_names(model.root, 'x')[-1], _bound(model, 'x').dynamic_refs)

    def test_a_var_added_to_the_function_around_a_with_is_what_the_read_in_the_with_may_reach(self):
        source = '''
            var x = 1;
            function f() { function g(o) { with (o) { return x; } } return g; }
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'f'), 'var x = 2;'))
        top, var, read = _names(model.root, 'x')
        self.assertIn(read, _declared_at(model, var).dynamic_refs)
        self.assertNotIn(read, _declared_at(model, top).dynamic_refs)

    def test_a_var_added_around_a_function_whose_block_function_may_not_be_copied_is_what_its_reader_may_reach(self):
        source = '''
            function f() {
              function h(c) {
                if (c) { function g() {} }
                return function () { return g; };
              }
              return h;
            }
        '''
        model = _updated(
            source,
            lambda ast: _prepend(_body(ast, 'f'), 'var g = 1;'),
            lambda ast: ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.module)),
        )
        names = _names(model.root, 'g')
        self.assertIn(names[-1], _declared_at(model, names[0]).dynamic_refs)

    def test_a_call_of_a_helper_added_to_a_function_around_another_calling_it_lists_the_calls_in_source_order(self):
        source = '''
            function s() {}
            function f() { s(); function g() { s(); } s(); }
            function k() { s(); }
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'f'), 's();'))
        self.assertEqual(list(_bound(model, 's').reads), _names(model.root, 's')[1:])

    def test_a_call_of_a_helper_removed_after_a_function_calling_it_lists_the_calls_in_source_order(self):
        source = '''
            function s() {}
            function f() { s(); function g() { s(); } s(); s(); }
            function k() { s(); }
        '''
        model = _updated(source, lambda ast: _remove_from_parent(_body(ast, 'f').body[2]))
        self.assertEqual(list(_bound(model, 's').reads), _names(model.root, 's')[1:])


class TestWhatCodeNoEditReachedGivesTheProgramAfterAnEditElsewhere(KeptAnalysisTest):

    def test_a_write_through_window_keeps_its_global_after_window_is_stored_on_the_global_object_before_or_after_it(self):
        edits = {
            'before': lambda ast: _prepend(ast, 'globalThis.window = 1;'),
            'after': lambda ast: _append(ast, 'globalThis.window = 1;'),
        }
        for where, edit in edits.items():
            with self.subTest(where):
                self.assertIs(_bound(_updated('window.g = 1;', edit), 'g').kind, BindingKind.IMPLICIT_GLOBAL)

    def test_a_write_through_window_creates_no_global_once_a_function_elsewhere_assigns_window(self):
        source = '''
            function a() {}
            function b() { window.g = 1; }
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'a'), 'window = {};'))
        self.assertIsNone(_top(model, 'g'))

    def test_a_write_through_the_global_object_in_a_function_writes_a_var_added_at_the_top(self):
        model = _updated('function f() { globalThis.g = 1; }', lambda ast: _prepend(ast, 'var g;'))
        self.assertIs(_bound(model, 'g').kind, BindingKind.VAR)
        self.assertEqual(list(_bound(model, 'g').writes), _members_on(model.root, 'globalThis'))

    def test_a_read_through_the_global_object_in_a_function_reads_a_var_added_at_the_top(self):
        model = _updated('function f() { return globalThis.v; }', lambda ast: _prepend(ast, 'var v = 1;'))
        self.assertEqual(list(_bound(model, 'v').reads), _members_on(model.root, 'globalThis'))

    def test_two_functions_reading_a_global_through_the_global_object_swapped_list_the_reads_in_their_new_order(self):
        source = '''
            var v = 1;
            function a() { return globalThis.v + 1; }
            function b() { return globalThis.v + 2; }
        '''
        model = _updated(source, lambda ast: set_child_list(ast, 'body', [ast.body[0], ast.body[2], ast.body[1]]))
        self.assertEqual(list(_bound(model, 'v').reads), _members_on(model.root, 'globalThis'))

    def test_a_name_another_function_copies_the_global_object_into_reads_globals_through_it(self):
        source = '''
            var g = 1;
            var G, H;
            function f() { H = G; }
            function k() { return H.g; }
        '''
        model = _updated(source, lambda ast: _prepend(ast, 'G = globalThis;'))
        self.assertEqual(list(_bound(model, 'g').reads), _members_on(model.root, 'H'))

    def test_an_arrow_reading_arguments_reads_a_parameter_added_to_the_function_around_it(self):
        def edit(ast: JsScript) -> None:
            outer = _function(ast, 'f')
            set_child_list(outer, 'params', [*outer.params, JsIdentifier(name='b')])

        model = _updated('function f(a) { return () => arguments[1]; }', edit)
        added = _function(model.root, 'f').params[1]
        assert isinstance(added, JsIdentifier)
        binding = model.binding_of(added)
        assert binding is not None
        self.assertEqual(list(binding.reads), _members_on(model.root, 'arguments'))

    def test_a_function_and_an_arrow_in_it_reading_its_arguments_keep_their_reads_in_order_after_an_edit_in_the_arrow(self):
        def edit(ast: JsScript) -> None:
            arrow = next(node for node in ast.walk() if isinstance(node, JsArrowFunctionExpression))
            assert isinstance(arrow.body, JsBlockStatement)
            _prepend(arrow.body, 't();')

        model = _updated('''
            function f(a) {
              var b = arguments[0];
              var h = () => { return arguments[0]; };
              return [b, h];
            }
        ''', edit)
        parameter = _function(model.root, 'f').params[0]
        assert isinstance(parameter, JsIdentifier)
        self.assertEqual(list(_declared_at(model, parameter).reads), _members_on(model.root, 'arguments'))

    def test_unreadable_text_at_the_top_stays_a_surface_after_an_edit_beside_a_surface_in_a_function(self):
        model = _updated(
            'function f() { t(); setTimeout("x()", 1); }\n#!@ ^^^ ;',
            lambda ast: _remove_from_parent(_body(ast, 'f').body[0]),
        )
        timer = next(node for node in model.root.walk() if isinstance(node, JsCallExpression))
        unread = [node for node in model.root.body if isinstance(node, JsErrorNode)]
        self.assertEqual(model.opaque_reflection_sites(), [timer, *unread])

    def test_handing_the_global_object_to_a_function_that_starts_reading_it_reaches_every_script_binding(self):
        def edit(ast: JsScript) -> None:
            read = _statement('o.x;')
            set_child(_body(ast, 'f').body[0], 'argument', getattr(read, 'expression'))

        source = '''
            var v = 1;
            function f(o) { return 1; }
            function g() { f(globalThis); }
        '''
        model = _updated(source, edit)
        self.assertTrue(_bound(model, 'v').reachable_through_a_handed_object)

    def test_a_var_added_at_the_top_is_reached_through_a_hand_over_of_the_global_object_in_a_function(self):
        source = '''
            function f(o) { return o.x; }
            function g() { f(globalThis); }
        '''
        model = _updated(source, lambda ast: _prepend(ast, 'var v = 1;'))
        self.assertTrue(_bound(model, 'v').reachable_through_a_handed_object)

    def test_a_call_handed_the_global_object_whose_callee_reads_nothing_of_it_reaches_no_binding_after_an_edit_elsewhere(self):
        source = '''
            function reader(o) { return o.x; }
            function quiet(o) { return 1; }
            reader(globalThis);
            quiet(globalThis);
            function other() {}
        '''
        model = _updated(source, lambda ast: _prepend(_body(ast, 'other'), '1;'))
        self.assertEqual(list(_bound(model, 'other').reads), _names(model.root, 'globalThis')[:1])

    def test_two_hand_overs_of_the_global_object_swapped_list_the_reads_of_a_script_binding_in_their_new_order(self):
        ast = _parse('''
            var v = 1;
            function f() { h(window); }
            function g() { h(globalThis); }
        ''')
        cache = ModelCache(ast)
        cache.model
        declaration, f, g = ast.body
        set_child_list(ast, 'body', [declaration, g, f])
        model = cache.model
        self.assertEqual(list(_bound(model, 'v').reads), [*_names(ast, 'globalThis'), *_names(ast, 'window')])

    def test_a_for_in_over_the_global_object_in_a_function_sees_a_var_added_at_the_top(self):
        model = _updated('function f() { for (var k in globalThis) {} }', lambda ast: _prepend(ast, 'var v = 1;'))
        self.assertEqual(list(_bound(model, 'v').reads), _names(model.root, 'globalThis'))

    def test_the_copy_of_a_block_function_is_read_once_a_function_elsewhere_reads_its_var(self):
        source = '''
            { function g() {} }
            function h() { return 1; }
        '''
        model = _updated(source, lambda ast: set_child(_body(ast, 'h').body[0], 'argument', JsIdentifier(name='g')))
        copy, = _bound(model, 'g').copies_received
        self.assertEqual(list(copy.block.reads), [copy.declaration])

    def test_a_delete_of_a_host_global_through_top_withholds_nothing_once_a_function_elsewhere_assigns_top(self):
        ast = _parse('''
            function f() { delete top.Buffer; }
            function g() { return Buffer; }
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(environment=HostEnvironment.node))
        self.assertTrue(cache.model.read_may_throw(_names(ast, 'Buffer')[-1]))
        _prepend(_body(ast, 'g'), 'top = {};')
        self.assertFalse(cache.model.read_may_throw(_names(ast, 'Buffer')[-1]))

    def test_an_export_list_exports_a_var_added_at_the_top(self):
        ast = _parse('''
            function f() { return a; }
            export { a };
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.module))
        cache.model
        _prepend(ast, 'var a = 1;')
        self.assertTrue(_bound(cache.model, 'a').exported)

    def test_a_read_under_a_runtime_key_through_a_name_given_the_global_object_elsewhere_is_a_reflection_surface(self):
        source = '''
            var g = {};
            function f(k) { return g[k]; }
        '''
        model = _updated(source, lambda ast: set_child(_declarator(ast, 'g'), 'init', JsIdentifier(name='globalThis')))
        self.assertEqual(model.opaque_reflection_sites(), _members_on(model.root, 'g'))

    def test_a_read_of_eval_in_a_function_is_no_reflection_surface_once_a_var_of_its_name_is_added_at_the_top(self):
        model = _updated('function f() { return eval; }', lambda ast: _prepend(ast, 'var eval;'))
        self.assertFalse(model.has_reflection_surface())

    def test_a_write_under_a_runtime_key_through_a_name_given_the_global_object_elsewhere_is_an_opaque_global_write(self):
        source = '''
            var g = {};
            function f(k) { g[k] = 1; }
        '''
        model = _updated(source, lambda ast: set_child(_declarator(ast, 'g'), 'init', JsIdentifier(name='globalThis')))
        self.assertEqual(model.opaque_global_write_sites(), _members_on(model.root, 'g'))

    def test_a_runtime_key_write_through_a_conditional_naming_a_name_given_the_global_object_elsewhere_is_an_opaque_global_write(self):
        source = '''
            var g = {};
            function f(k, c) { (c ? {} : g)[k] = 1; }
        '''
        model = _updated(source, lambda ast: set_child(_declarator(ast, 'g'), 'init', JsIdentifier(name='globalThis')))
        self.assertEqual(model.opaque_global_write_sites(), _members_on_a_conditional(model.root))

    def test_a_write_under_a_runtime_key_through_a_conditional_is_an_opaque_global_write_once_a_branch_becomes_the_global_object(self):
        source = 'function f(k, c) { (c ? {} : [])[k] = 1; }'
        model = _updated(source, lambda ast: set_child(_the_conditional(ast), 'consequent', JsIdentifier(name='globalThis')))
        self.assertEqual(model.opaque_global_write_sites(), _members_on_a_conditional(model.root))

    def test_a_runtime_key_write_through_a_name_given_a_conditional_is_an_opaque_global_write_once_a_branch_becomes_the_global_object(self):
        source = '''
            var g = c ? {} : [];
            function f(k) { g[k] = 1; }
        '''
        model = _updated(source, lambda ast: set_child(_the_conditional(ast), 'consequent', JsIdentifier(name='globalThis')))
        self.assertEqual(model.opaque_global_write_sites(), _members_on(model.root, 'g'))

    def test_a_write_under_a_runtime_key_through_a_conditional_is_no_opaque_global_write_once_its_global_branch_is_replaced(self):
        ast = _parse('function f(k, c) { (c ? globalThis : [])[k] = 1; }')
        cache = ModelCache(ast)
        self.assertEqual(cache.model.opaque_global_write_sites(), _members_on_a_conditional(ast))
        set_child(_the_conditional(ast), 'consequent', JsObjectExpression())
        self.assertEqual(cache.model.opaque_global_write_sites(), [])

    def test_writes_under_a_runtime_key_through_the_global_object_in_two_functions_swapped_are_listed_in_their_new_order(self):
        source = '''
            function a(k) { globalThis[k] = 1; }
            function b(k) { globalThis[k] = 2; }
        '''
        model = _updated(source, lambda ast: set_child_list(ast, 'body', [ast.body[1], ast.body[0]]))
        self.assertEqual(model.opaque_global_write_sites(), _members_on(model.root, 'globalThis'))

    def test_a_read_of_caller_in_a_function_reads_no_caller_once_a_var_of_its_name_is_added_at_the_top(self):
        model = _updated('function f() { return caller; }', lambda ast: _prepend(ast, 'var caller;'))
        self.assertFalse(model.spells_caller())

    def test_a_read_of_the_prototype_of_function_in_a_function_reaches_no_dispatch_surface_once_a_var_of_the_name_is_added(self):
        ast = _parse('function f() { return Function.prototype; }')
        cache = ModelCache(ast, DeobfuscationOptions(trust_eval=True))
        self.assertFalse(cache.model.intrinsic_dispatch_trusted())
        _prepend(ast, 'var Function;')
        self.assertTrue(cache.model.intrinsic_dispatch_trusted())

    def test_function_destructured_out_of_a_name_given_the_global_object_elsewhere_reaches_the_dispatch_surface(self):
        ast = _parse('''
            var g = {};
            function f() { const { Function: F } = g; return F; }
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(trust_eval=True))
        self.assertTrue(cache.model.intrinsic_dispatch_trusted())
        set_child(_declarator(ast, 'g'), 'init', JsIdentifier(name='globalThis'))
        self.assertFalse(cache.model.intrinsic_dispatch_trusted())

    def test_a_call_of_require_in_a_function_loads_no_code_once_a_function_elsewhere_assigns_require(self):
        ast = _parse('''
            function f() { return require('./a'); }
            function g() {}
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs))
        self.assertEqual(len(cache.model.code_load_sites()), 1)
        _prepend(_body(ast, 'g'), 'require = function () {};')
        self.assertEqual(cache.model.code_load_sites(), [])

    def test_a_call_through_a_name_loads_code_once_an_edit_elsewhere_gives_the_name_require(self):
        ast = _parse('''
            var r = q;
            function f() { return r('./a'); }
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs))
        self.assertEqual(cache.model.code_load_sites(), [])
        set_child(_declarator(ast, 'r'), 'init', JsIdentifier(name='require'))
        self.assertEqual(len(cache.model.code_load_sites()), 1)

    def test_a_call_through_a_name_holding_require_loads_code_once_the_last_other_store_into_it_goes(self):
        ast = _parse('''
            var r = require;
            function g() { r = 0; }
            function f() { return r('./a'); }
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs))
        self.assertEqual(cache.model.code_load_sites(), [])
        _remove_from_parent(_body(ast, 'g').body[0])
        self.assertEqual(len(cache.model.code_load_sites()), 1)

    def test_an_indirect_eval_of_a_wrapper_name_is_a_reflection_surface_once_a_function_elsewhere_reads_the_global_object_it_is_given(self):
        def edit(ast: JsScript) -> None:
            read = _statement('o.x;')
            set_child(_body(ast, 'g').body[0], 'argument', getattr(read, 'expression'))

        ast = _parse('''
            function f() { return (0, eval)('module'); }
            function g(o) { return 1; }
            function h() { g(globalThis); }
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs))
        self.assertFalse(cache.model.has_reflection_surface())
        edit(ast)
        self.assertTrue(cache.model.has_reflection_surface())

    def test_removing_a_function_removes_what_it_gave_the_facts_of_the_program(self):
        facts: dict[str, tuple[str, Callable[[SemanticModel], bool]]] = {
            'reflection': ('return eval;', SemanticModel.has_reflection_surface),
            'opaque global write': ('globalThis[k] = 1;', SemanticModel.has_opaque_global_write),
            'caller': ('return k.caller;', SemanticModel.spells_caller),
            'escaping constructor': ('return k.constructor;', SemanticModel.constructors_may_escape),
            'hidden construction': ('return new.target;', SemanticModel.constructions_may_be_hidden),
            'dispatch surface': ('return Object.getPrototypeOf(k);', lambda model: not model.intrinsic_dispatch_trusted()),
            'trusted root written': ('Math.floor = k;', SemanticModel.writes_a_trusted_root),
            'install': ('Object.defineProperty(k, "b", {});', lambda model: not model.installs_in_code().pristine),
        }
        for name, (body, fact) in facts.items():
            with self.subTest(name):
                ast = _parse(F'function f(k) {{ {body} }} function g() {{}}')
                cache = ModelCache(ast)
                self.assertTrue(fact(cache.model))
                _remove_from_parent(ast.body[0])
                self.assertFalse(fact(cache.model))

    def test_an_installer_called_in_another_function_installs_under_its_key_beside_the_others(self):
        ast = _parse('''
            var o = {};
            function a() { Object.defineProperty(o, "a", {}); }
            function h() {}
        ''')
        cache = ModelCache(ast)
        self.assertEqual(cache.model.installs_in_code(), GlobalInstalls(False, frozenset({'a'})))
        _prepend(_body(ast, 'h'), 'Object.defineProperty(o, "b", {});')
        self.assertEqual(cache.model.installs_in_code(), GlobalInstalls(False, frozenset({'a', 'b'})))

    def test_a_built_in_assigned_in_another_function_writes_a_trusted_root(self):
        ast = _parse('''
            function h() {}
            function k() { return Math.floor(1.5); }
        ''')
        cache = ModelCache(ast)
        self.assertFalse(cache.model.writes_a_trusted_root())
        _prepend(_body(ast, 'h'), 'Math.floor = function () { return 7; };')
        self.assertTrue(cache.model.writes_a_trusted_root())

    def test_a_write_of_proto_through_a_name_another_function_gives_the_global_object_installs_under_every_key(self):
        ast = _parse('''
            var g = {};
            function z() { g.__proto__ = null; }
            function h() {}
        ''')
        cache = ModelCache(ast)
        self.assertEqual(cache.model.installs_in_code(), GlobalInstalls(True, frozenset()))
        _prepend(_body(ast, 'h'), 'g = globalThis;')
        self.assertEqual(cache.model.installs_in_code(), GlobalInstalls(False, None))

    def test_a_statement_added_at_the_top_beside_functions_and_removed_again_settles_whether_only_functions_are_declared(self):
        ast = _parse('function a() {} function b() {}')
        cache = ModelCache(ast)
        self.assertTrue(cache.model.declares_only_functions())
        _append(ast, 'x = 1;')
        self.assertFalse(cache.model.declares_only_functions())
        _remove_from_parent(ast.body[-1])
        self.assertTrue(cache.model.declares_only_functions())


class TestAKeptModelIsComparedWithAFreshOne(TestBase):

    def test_models_built_for_different_entry_points_do_not_agree(self):
        ast = _parse('function run() { return 1; }')
        declared, undeclared = (assembly.build_semantic_model(ast, entrypoints=names) for names in [('run',), ()])
        self.assertFalse(assembly.semantic_models_agree(declared, undeclared))


class TestWhatAnUpdateReports(KeptAnalysisTest):

    def test_it_names_the_units_it_built_again_and_those_it_made_and_dropped(self):
        ast = _parse('''
            function f() { function inner() {} return 1; }
            function g() { return 2; }
        ''')
        cache = ModelCache(ast)
        cache.model
        inner = _function(ast, 'inner')
        body = _body(ast, 'f')
        set_child_list(body, 'body', [_statement('function fresh() {}'), *body.body[1:]])
        report = cache.model.change
        self.assertEqual(report.rebuilt_units, {_function(ast, 'f')})
        self.assertEqual(report.new_units, {_function(ast, 'fresh')})
        self.assertEqual(report.dropped_units, {inner})

    def test_it_names_the_unit_nearest_above_an_edit_in_a_body_as_one_listing_its_units_again(self):
        ast = _parse('function f() { function inner() {} return 1; } function g() { return 2; }')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'f'), 'function fresh() {}')
        self.assertEqual(cache.model.change.relisted_units, {_function(ast, 'f')})

    def test_it_names_a_function_whose_name_was_edited_as_one_listing_its_units_again(self):
        ast = _parse('function w() { function g() { b(); } function k() { c(); } }')
        cache = ModelCache(ast)
        cache.model
        g = _function(ast, 'g')
        assert g.id is not None
        set_value(g.id, 'name', 'h')
        report = cache.model.change
        self.assertEqual(report.relisted_units, {g})
        self.assertEqual(report.rebuilt_units, {_function(ast, 'w')})

    def test_it_names_a_function_whose_root_an_edit_gives_another_holder_as_held_by_another_node_and_does_not_build_it_again(self):
        for label, (source, edit) in A_ROOT_GIVEN_ANOTHER_HOLDER.items():
            with self.subTest(label):
                ast = _parse(source)
                cache = ModelCache(ast)
                cache.model
                g = _function(ast, 'g')
                edit(ast)
                report = cache.model.change
                self.assertEqual(report.reheld_units, {g})
                self.assertNotIn(g, report.rebuilt_units)

    def test_it_names_the_bindings_it_made_and_dropped_and_the_scopes_whose_names_changed(self):
        ast = _parse('''
            function f() { var x = 1; return x; }
            function g() { var z = 1; return z; }
        ''')
        cache = ModelCache(ast)
        x = _declared(cache.model, 'x')
        scope = x.scope
        set_child_list(_body(ast, 'f'), 'body', [_statement('var y = 1;')])
        model = cache.model
        report = model.change
        self.assertEqual(report.new_bindings, {_declared(model, 'y')})
        self.assertEqual(report.dropped_bindings, {x})
        self.assertEqual(report.renamed_scopes, {scope})

    def test_it_names_a_binding_whose_reads_changed_as_published_again(self):
        ast = _parse('''
            var a = 1;
            function f() { return 1; }
        ''')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'f'), 'a;')
        model = cache.model
        self.assertIn(_bound(model, 'a'), model.change.published_bindings)

    def test_it_does_not_name_a_binding_whose_published_state_did_not_change(self):
        ast = _parse('''
            var a = 1;
            function f() { return a; }
            function g() { var b = 2; { function h() {} } return b; }
        ''')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'g'), 'g;')
        model = cache.model
        published = model.change.published_bindings
        self.assertIn(_bound(model, 'g'), published)
        self.assertNotIn(_bound(model, 'a'), published)
        self.assertNotIn(_declared(model, 'b'), published)
        self.assertNotIn(_declared_by_function(model, 'h'), published)

    def test_an_added_read_of_a_variable_read_elsewhere_reports_its_reads_and_nothing_else(self):
        ast = _parse('''
            var a = 1;
            function f() { return 1; }
            function g() { return a; }
        ''')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'f'), 'a;')
        model = cache.model
        self.assertEqual(model.change.published_bindings, {_bound(model, 'a'): Published.READS})
        self.assertEqual(model.change.facts, frozenset())

    def test_the_first_read_of_a_variable_reports_that_it_is_read_at_all(self):
        ast = _parse('''
            var a = 1;
            function f() { return 1; }
        ''')
        cache = ModelCache(ast)
        cache.model
        _append(ast, 'a;')
        model = cache.model
        self.assertEqual(_parts_reported(model, _bound(model, 'a')), Published.READS | Published.READ_AT_ALL)

    def test_an_added_assignment_reports_the_writes_of_the_variable_and_what_they_store(self):
        ast = _parse('''
            var a = 1;
            function f() { return 1; }
            function g() { return a; }
        ''')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'f'), 'a = 2;')
        model = cache.model
        self.assertEqual(_parts_reported(model, _bound(model, 'a')), Published.WRITES | Published.STORED)

    def test_an_added_var_reports_the_declarations_of_the_variable_and_what_they_store(self):
        ast = _parse('function f() { var a = 1; return a; }')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'f'), 'var a = 2;')
        model = cache.model
        self.assertEqual(_parts_reported(model, _declared(model, 'a')), Published.DECLARED | Published.STORED)

    def test_an_added_direct_eval_reports_the_eval_sites_of_the_program(self):
        ast = _parse('function f(x) { return x; }')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'f'), 'eval(x);')
        self.assertIn(ProgramFact.DIRECT_EVAL_SITES, cache.model.change.facts)

    def test_an_installer_called_or_a_built_in_assigned_in_a_function_reports_what_the_code_installs_or_writes(self):
        for statement, fact in (
            ('Object.defineProperty(o, "b", {});', ProgramFact.INSTALLS),
            ('Math.floor = f;', ProgramFact.TRUSTED_ROOTS_WRITTEN),
        ):
            with self.subTest(fact.name):
                ast = _parse('var o = {}; function h() {} function k() {}')
                cache = ModelCache(ast)
                cache.model
                _prepend(_body(ast, 'h'), statement)
                self.assertIn(fact, cache.model.change.facts)

    def test_it_names_a_unit_whose_names_it_looked_up_again_without_building_it(self):
        ast = _parse('''
            function w() {
              function g() { return f; }
              return g;
            }
        ''')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'w'), 'var f;')
        self.assertEqual(cache.model.change.relooked_units, {_function(ast, 'g')})

    def test_it_names_a_unit_reading_a_name_through_the_global_object_once_a_write_elsewhere_makes_the_script_bind_it(self):
        ast = _parse('''
            function w() { return 0; }
            function g() { return globalThis.x; }
        ''')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'w'), 'globalThis.x = 1;')
        self.assertIn(_function(ast, 'g'), cache.model.change.relooked_units)

    def test_a_statement_put_before_the_prologue_builds_again_the_statement_that_ended_it(self):
        ast = _parse('''
            'abc';
            f();
            h();
        ''')
        cache = ModelCache(ast)
        cache.model
        ended = ast.body[1]
        _prepend(ast, 'g();')
        self.assertIn(ended, cache.model.change.rebuilt_units)

    def test_a_statement_written_as_a_string_at_the_top_builds_again_the_statement_that_comes_to_end_the_prologue(self):
        ast = _parse('''
            g();
            f();
            h();
        ''')
        cache = ModelCache(ast)
        cache.model
        ending = ast.body[1]
        set_child_list(ast, 'body', [_statement("'abc';"), *ast.body[1:]])
        self.assertIn(ending, cache.model.change.rebuilt_units)

    def test_an_added_import_of_a_module_that_runs_code_reports_that_the_file_imports_code(self):
        ast = _parse('f();')
        cache = ModelCache(ast)
        cache.model
        _prepend(ast, "import './setup.js';")
        self.assertIn(ProgramFact.IMPORTS_CODE, cache.model.change.facts)

    def test_an_edit_inside_a_function_reports_nothing_of_its_name(self):
        ast = _parse('''
            function s() { return 1; }
            function r() { return s(); }
        ''')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 's'), 't;')
        model = cache.model
        self.assertNotIn(_bound(model, 's'), model.change.published_bindings)

    @wontfix('no pass makes a parameter a rest parameter, or the other way round, and keeps its name')
    def test_a_parameter_made_a_rest_parameter_reports_what_declares_it(self):
        ast = _parse('function f(p) { return p; }')
        cache = ModelCache(ast)
        cache.model
        function = _function(ast, 'f')
        parameter, = function.params
        set_child_list(function, 'params', [JsRestElement(argument=parameter)])
        model = cache.model
        self.assertIn(Published.DECLARED, _parts_reported(model, _declared(model, 'p')))


class TestWhatAnUpdateReportsOfWhatAWriteStores(KeptAnalysisTest):

    _ASSIGNED_IN_ONE_FUNCTION = '''
        var y;
        function g() { t(); y = f(1 + 2); }
        function r() { return y; }
    '''

    def test_a_statement_removed_beside_an_assignment_reports_nothing_of_the_variable_assigned(self):
        ast = _parse(self._ASSIGNED_IN_ONE_FUNCTION)
        cache = ModelCache(ast)
        cache.model
        _remove_from_parent(_body(ast, 'g').body[0])
        model = cache.model
        self.assertNotIn(_bound(model, 'y'), model.change.published_bindings)

    def test_a_constant_folded_inside_an_assigned_value_reports_what_the_assignment_stores(self):
        ast = _parse(self._ASSIGNED_IN_ONE_FUNCTION)
        cache = ModelCache(ast)
        cache.model
        addition = next(node for node in ast.walk() if isinstance(node, JsBinaryExpression))
        _replace_in_parent(addition, JsNumericLiteral(value=3, raw='3'))
        model = cache.model
        self.assertIn(Published.STORED, _parts_reported(model, _bound(model, 'y')))

    def test_a_var_added_beside_an_assignment_that_a_name_in_its_value_resolves_to_reports_what_it_stores(self):
        ast = _parse(self._ASSIGNED_IN_ONE_FUNCTION)
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'g'), 'var f;')
        model = cache.model
        self.assertIn(Published.STORED, _parts_reported(model, _bound(model, 'y')))

    def test_a_var_added_around_the_function_of_an_assignment_that_a_name_in_its_value_resolves_to_reports_what_it_stores(self):
        ast = _parse('''
            var y;
            function w() {
              function g() { y = f(1 + 2); }
              return g;
            }
            function r() { return y; }
        ''')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'w'), 'var f;')
        model = cache.model
        self.assertIn(Published.STORED, _parts_reported(model, _bound(model, 'y')))

    def test_a_default_removed_from_a_parameter_reports_what_the_parameter_holds(self):
        ast = _parse('function g(p = 1, q = 2) { return p + q; }')
        cache = ModelCache(ast)
        cache.model
        function = _function(ast, 'g')
        pattern, other = function.params
        assert isinstance(pattern, JsAssignmentPattern) and pattern.left is not None
        set_child_list(function, 'params', [pattern.left, other])
        model = cache.model
        self.assertIn(Published.STORED, _parts_reported(model, _declared(model, 'p')))

    def test_a_loop_built_anew_around_its_target_reports_what_the_target_holds(self):
        ast = _parse('''
            var x;
            function g(a, b) { for (x of a) {} }
            function r() { return x; }
        ''')
        cache = ModelCache(ast)
        cache.model
        loop = next(node for node in ast.walk() if isinstance(node, JsForOfStatement))
        _replace_in_parent(loop, JsForOfStatement(left=loop.left, right=JsIdentifier(name='b'), body=JsBlockStatement()))
        model = cache.model
        self.assertIn(Published.STORED, _parts_reported(model, _bound(model, 'x')))

    def test_a_name_replaced_by_its_value_in_a_write_through_arguments_reports_what_the_parameter_holds(self):
        ast = _parse('''
            function g(p) {
              var A = 1;
              arguments[0] = A;
              return p;
            }
        ''')
        cache = ModelCache(ast)
        cache.model
        _replace_in_parent(_names(ast, 'A')[1], JsNumericLiteral(value=1, raw='1'))
        model = cache.model
        self.assertIn(Published.STORED, _parts_reported(model, _declared(model, 'p')))

    def test_a_function_moved_out_of_a_with_statement_reports_what_a_declaration_in_it_stores(self):
        ast = _parse('''
            var m = Math;
            with (o) {
              var f = function () { var x = m; return x; };
            }
        ''')
        cache = ModelCache(ast)
        cache.model
        declaration, statement = ast.body
        assert isinstance(statement, JsWithStatement) and isinstance(statement.body, JsBlockStatement)
        moved, = statement.body.body
        set_child_list(statement.body, 'body', [])
        set_child_list(ast, 'body', [declaration, moved, statement])
        model = cache.model
        self.assertIn(Published.STORED, _parts_reported(model, _declared(model, 'x')))

    @backlog
    def test_another_array_iterated_by_a_loop_declaring_its_target_reports_what_the_target_holds(self):
        ast = _parse('function g(a, b) { t(); for (var x of a) {} return x; }')
        cache = ModelCache(ast)
        cache.model
        _replace_in_parent(_names(ast, 'a')[-1], JsIdentifier(name='b'))
        model = cache.model
        self.assertIn(Published.STORED, _parts_reported(model, _declared(model, 'x')))

    @wontfix('no pass moves a declaration into a loop head without changing what the head wrote')
    def test_a_declaration_moved_into_a_loop_head_reports_what_its_variable_holds(self):
        ast = _parse('''
            function g(list) {
              var x;
              for (y of list) {}
              return x;
            }
        ''')
        cache = ModelCache(ast)
        cache.model
        body = _body(ast, 'g')
        declaration, loop = body.body[0], body.body[1]
        assert isinstance(declaration, JsVariableDeclaration) and isinstance(loop, JsForOfStatement)
        set_child_list(body, 'body', list(body.body[1:]))
        set_child(loop, 'left', declaration)
        model = cache.model
        self.assertIn(Published.STORED, _parts_reported(model, _declared(model, 'x')))


class TestWhatADerivedModelReadsOfTheUpdates(KeptAnalysisTest):

    def test_one_update_after_two_reads_the_units_each_built_again(self):
        ast = _parse('''
            function f() { return 1; }
            function g() { return 2; }
            function h() { return 3; }
        ''')
        _SeeingCache(ast).seen
        _prepend(_body(ast, 'f'), 'f;')
        ModelCache(ast).model
        _prepend(_body(ast, 'g'), 'g;')
        ModelCache(ast).model
        self.assertEqual(_read_since(ast).rebuilt_units, {_function(ast, 'f'), _function(ast, 'g')})

    def test_one_update_after_two_reads_the_units_each_listed_again_but_the_one_the_second_dropped(self):
        ast = _parse('''
            function f() { function inner() { return 0; } return 1; }
            function g() { return 2; }
        ''')
        _SeeingCache(ast).seen
        inner = _function(ast, 'inner')
        _prepend(_body(ast, 'inner'), 'inner;')
        ModelCache(ast).model
        _prepend(_body(ast, 'g'), 'g;')
        ModelCache(ast).model
        _remove_from_parent(inner)
        ModelCache(ast).model
        self.assertEqual(_read_since(ast).relisted_units, {_function(ast, 'f'), _function(ast, 'g')})

    def test_a_binding_one_update_made_and_the_next_dropped_is_neither_made_nor_dropped(self):
        ast = _parse('function f() { return 1; }')
        _SeeingCache(ast).seen
        set_child_list(_body(ast, 'f'), 'body', [_statement('var y = 1;')])
        y = _declared(ModelCache(ast).model, 'y')
        set_child_list(_body(ast, 'f'), 'body', [_statement('return 1;')])
        ModelCache(ast).model
        read = _read_since(ast)
        self.assertNotIn(y, read.new_bindings)
        self.assertNotIn(y, read.dropped_bindings)

    def test_a_binding_dropped_and_one_of_its_name_made_later_are_two_bindings(self):
        ast = _parse('function f() { var y = 1; }')
        old = _declared(_SeeingCache(ast).seen.model, 'y')
        set_child_list(_body(ast, 'f'), 'body', [_statement('return 1;')])
        ModelCache(ast).model
        set_child_list(_body(ast, 'f'), 'body', [_statement('var y = 2;')])
        new = _declared(ModelCache(ast).model, 'y')
        read = _read_since(ast)
        self.assertIsNot(new, old)
        self.assertIn(old, read.dropped_bindings)
        self.assertIn(new, read.new_bindings)

    def test_a_unit_one_update_dropped_and_the_next_put_back_is_built_again(self):
        ast = _parse('function f() { function inner() {} return 1; }')
        _SeeingCache(ast).seen
        body = _body(ast, 'f')
        inner = body.body[0]
        set_child_list(body, 'body', list(body.body[1:]))
        ModelCache(ast).model
        set_child_list(body, 'body', [inner, *body.body])
        ModelCache(ast).model
        read = _read_since(ast)
        self.assertIn(inner, read.rebuilt_units)
        self.assertNotIn(inner, read.new_units)
        self.assertNotIn(inner, read.dropped_units)

    def test_what_two_updates_changed_of_one_variable_is_read_as_one_report(self):
        ast = _parse('''
            var a = 1;
            function f() { return 1; }
            function g() { return 2; }
        ''')
        _SeeingCache(ast).seen
        _prepend(_body(ast, 'f'), 'a;')
        ModelCache(ast).model
        _prepend(_body(ast, 'g'), 'a = 2;')
        a = _bound(ModelCache(ast).model, 'a')
        changed = Published.READS | Published.READ_AT_ALL | Published.REACHED | Published.WRITES | Published.STORED
        self.assertEqual(_read_since(ast).published_bindings, {a: changed})

    def test_reading_what_many_updates_changed_costs_work_growing_linearly_with_what_they_name(self):
        def work(count: int) -> int:
            model = assembly.build_semantic_model(_parse(' '.join(F'var a{index};' for index in range(count))))
            first = ModelChange()
            reports = [ModelChange(published_bindings={binding: Published.READS}) for binding in model.root_scope.bindings.values()]
            for earlier, later in zip([first, *reports], reports):
                earlier.later = later
            return lines_executed(first.since)

        self.assertWorkGrowsLinearly(work, 250)

    def test_a_report_is_freed_once_no_derived_model_reads_from_one_before_it(self):
        ast = _parse('function f() { return 1; }')
        _SeeingCache(ast).seen
        _prepend(_body(ast, 'f'), 'f;')
        report = weakref.ref(ModelCache(ast).model.change)
        _prepend(_body(ast, 'f'), 'f;')
        ModelCache(ast).model
        gc.collect()
        self.assertIsNotNone(report())
        _SeeingCache(ast).seen
        gc.collect()
        self.assertIsNone(report())

    def test_one_over_a_model_built_from_scratch_reads_no_report_of_the_model_before(self):
        ast = _parse('''
            var a = 1;
            var b = 2;
        ''')
        _SeeingCache(ast).seen
        _remove_from_parent(ast.body[0])
        with mock.patch.object(assembly.ModelAssembler, 'assemble', side_effect=RuntimeError('forced')):
            with self.assertRaises(RuntimeError):
                ModelCache(ast).model
        seen = _SeeingCache(ast).seen
        self.assertIs(seen.model, ModelCache(ast).model)
        self.assertEqual(seen.read, ())


class TestTheKeysAKeptModelsAnswersAssumed(KeptAnalysisTest):

    def test_a_key_an_effect_answer_assumed_is_none_of_the_names_it_looked_for_stays_so_after_an_edit_elsewhere(self):
        ast = _parse('''
            function f(k) { return f[k]; }
            function g() { return 0; }
            console.log(f('x'), g());
        ''')
        cache = ModelCache(ast)
        cache.effects
        key = next(node.property for node in ast.walk() if isinstance(node, JsMemberExpression) and node.computed)
        assert key is not None
        self.assertTrue(cache.model.assumed_keys.revealed_by(key, 'caller'))
        _prepend(_body(ast, 'g'), 'console.log(1);')
        self.assertTrue(cache.model.assumed_keys.revealed_by(key, 'caller'))


class TestTheWorkOfAnUpdate(KeptAnalysisTest):

    @pytest.mark.exhaustive
    def test_an_edit_in_each_function_nested_in_one_wrapper_costs_work_growing_linearly_with_them(self):
        def work(count: int) -> int:
            functions = ' '.join(F'function f{index}() {{ a; }}' for index in range(count))
            ast = _parse(F'(function () {{ {functions} }})();')
            cache = ModelCache(ast)
            cache.model
            for name in _names(ast, 'a'):
                set_value(name, 'name', 'b')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertWorkGrowsLinearly(work, 500)

    def test_an_edit_in_each_function_handed_to_one_call_at_the_top_costs_work_growing_linearly_with_them(self):
        def work(count: int) -> int:
            functions = ', '.join('function () { a; }' for _ in range(count))
            ast = _parse(F'load([{functions}]);')
            cache = ModelCache(ast)
            cache.model
            for name in _names(ast, 'a'):
                set_value(name, 'name', 'b')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertWorkGrowsLinearly(work, 50)

    def test_an_edit_inside_one_of_many_functions_costs_at_most_twenty_five_lines_for_each_other_function(self):
        def work(count: int) -> int:
            ast = _parse(' '.join(F'function f{index}() {{ a{index}(); }}' for index in range(count)))
            cache = ModelCache(ast)
            cache.model
            set_value(_names(ast, F'a{count // 2}')[0], 'name', 'z')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertLess(work(400) - work(100), 25 * 300)

    def test_an_edit_inside_one_of_many_functions_whose_return_a_name_is_given_costs_at_most_25_lines_per_other_function(self):
        def work(count: int) -> int:
            ast = _parse(' '.join(
                F'function f{index}() {{ a{index}(); return r{index}; }} var v{index} = f{index}();'
                for index in range(count)
            ))
            cache = ModelCache(ast)
            cache.model
            set_value(_names(ast, F'a{count // 2}')[0], 'name', 'z')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertLess(work(400) - work(100), 25 * 300)

    def test_an_edit_inside_one_of_many_functions_storing_their_receiver_costs_at_most_25_lines_per_other_function(self):
        def work(count: int) -> int:
            ast = _parse(' '.join(
                F'function f{index}() {{ a{index}(); var r = this; use(r); }} f{index}();'
                for index in range(count)
            ))
            cache = ModelCache(ast)
            cache.model
            set_value(_names(ast, F'a{count // 2}')[0], 'name', 'z')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertLess(work(400) - work(100), 25 * 300)

    @todo
    def test_an_edit_inside_one_of_many_functions_handing_the_global_object_to_a_call_costs_at_most_25_lines_per_other_function(self):
        def work(count: int) -> int:
            ast = _parse(' '.join(F'function f{index}() {{ a{index}(); h(window); }}' for index in range(count)))
            cache = ModelCache(ast)
            cache.model
            set_value(_names(ast, F'a{count // 2}')[0], 'name', 'z')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertLess(work(200) - work(50), 25 * 150)

    def test_an_edit_inside_one_of_many_functions_handing_the_global_object_to_one_function_costs_work_growing_linearly_with_them(self):
        def work(count: int) -> int:
            calls = ' '.join(F'function f{index}() {{ a{index}(); h(window); }}' for index in range(count))
            ast = _parse(F'function h(o) {{ return o.x; }} {calls}')
            cache = ModelCache(ast)
            cache.model
            set_value(_names(ast, F'a{count // 2}')[0], 'name', 'z')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertWorkGrowsLinearly(work, 50)

    @pytest.mark.exhaustive
    @backlog
    def test_the_memory_of_a_model_handing_the_global_object_from_each_of_many_called_functions_grows_linearly_with_them(self):
        def memory(count: int) -> int:
            ast = _parse(' '.join(F'function f{index}() {{ h(window); }} f{index}();' for index in range(count)))
            tracemalloc.start()
            try:
                assembly.build_semantic_model(ast)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            return peak

        self.assertWorkGrowsLinearly(memory, 200)

    def test_a_parameter_named_like_the_reads_of_many_closures_added_beside_one_costs_at_most_25_lines_per_other_closure(self):
        def work(count: int) -> int:
            ast = _parse(' '.join(F'function f{index}(e) {{ return function () {{ return e; }}; }}' for index in range(count)))
            cache = ModelCache(ast)
            cache.model
            _prepend(_body(ast, F'f{count // 2}'), 'function z(e) {}')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertLess(work(400) - work(100), 25 * 300)

    def test_a_call_removed_in_one_of_many_functions_calling_one_helper_costs_at_most_25_lines_per_other_function(self):
        def work(count: int) -> int:
            calls = ' '.join(F's({index});' for index in range(10))
            functions = ' '.join(F'function f{index}() {{ {calls} }}' for index in range(count))
            ast = _parse(F'function s(k) {{ return k; }} {functions}')
            cache = ModelCache(ast)
            cache.model
            _remove_from_parent(_body(ast, F'f{count // 2}').body[0])
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertLess(work(400) - work(100), 25 * 300)

    def test_an_edit_inside_one_of_many_functions_calling_require_costs_at_most_25_lines_per_other_function(self):
        def work(count: int) -> int:
            ast = _parse(' '.join(F"function f{index}() {{ require('m{index}'); }}" for index in range(count)))
            cache = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs))
            cache.model
            _prepend(_body(ast, F'f{count // 2}'), 'q;')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertLess(work(400) - work(100), 25 * 300)

    def test_an_edit_giving_the_root_of_a_function_another_holder_costs_work_that_does_not_grow_with_the_function(self):
        def work(size: int) -> int:
            statements = ' '.join(F'var v{k} = input({k}); use(v{k}.m(v{k}));' for k in range(size))
            ast = _parse(F'var y = (function g() {{ {statements} }}); use(y);')
            cache = ModelCache(ast)
            cache.model
            parentheses = next(node for node in ast.walk() if isinstance(node, JsParenthesizedExpression))
            assert parentheses.expression is not None
            _replace_in_parent(parentheses, parentheses.expression)
            with mock.patch.object(ModelCacheBase, 'check_reuse', False):
                return lines_executed(lambda: cache.model)

        self.assertWorkDoesNotGrow(work, 20)


class TestTheWorkOfTheBuild(TestBase):

    def test_a_chain_of_stores_into_names_costs_work_growing_linearly_with_its_length(self):
        def work(count: int) -> int:
            ast = _parse(' = '.join(F'a{index}' for index in range(count)) + ' = 0;')
            return lines_executed(lambda: assembly.build_semantic_model(ast))

        self.assertWorkGrowsLinearly(work, 100)

    def test_a_chain_of_stores_of_the_global_object_into_declared_names_costs_work_growing_linearly_with_its_length(self):
        def work(count: int) -> int:
            names = [F'a{index}' for index in range(count)]
            declarations = ', '.join(names)
            chain = ' = '.join(names)
            ast = _parse(F'var {declarations}; {chain} = globalThis;')
            return lines_executed(lambda: assembly.build_semantic_model(ast))

        self.assertWorkGrowsLinearly(work, 100)

    @wontfix('a call argument written as a chain of hundreds of `||` operands is a shape made up for a review')
    def test_an_argument_written_as_a_chain_of_ors_costs_work_growing_linearly_with_its_length(self):
        def work(count: int) -> int:
            chain = ' || '.join(F'a{index}' for index in range(count))
            ast = _parse(F'f({chain});')
            return lines_executed(lambda: assembly.build_semantic_model(ast))

        self.assertWorkGrowsLinearly(work, 100)


class TestWhatAKeptModelHandsOut(KeptAnalysisTest):

    def test_the_reads_a_pass_held_across_an_update_are_the_ones_it_took(self):
        ast = _parse('''
            var a = 1;
            function f() { return a; }
            f();
        ''')
        cache = ModelCache(ast)
        held = _bound(cache.model, 'a').reads
        _prepend(_body(ast, 'f'), 'a;')
        self.assertEqual(len(_bound(cache.model, 'a').reads), 2)
        self.assertEqual(len(held), 1)

    def test_a_binding_read_again_through_the_cache_after_an_edit_describes_the_tree_as_it_stands(self):
        ast = _parse('''
            var a = 1;
            var b = a;
            function f() { return b; }
        ''')
        cache = ModelCache(ast)
        cache.model
        _prepend(_body(ast, 'f'), 'b;')
        self.assertEqual(len(_bound(cache.model, 'b').reads), 2)

    def test_a_scope_held_across_an_edit_that_removed_its_node_is_refused(self):
        ast = _parse('function f() { { let x = 1; } }')
        cache = ModelCache(ast)
        block = cache.model.scope_of(_names(ast, 'x')[0])
        assert block is not None
        set_child_list(_body(ast, 'f'), 'body', [])
        cache.model
        with self.assertRaises(HeldModelRead):
            block.bindings

    def test_an_undone_edit_leaves_the_model_as_it_was(self):
        ast = _parse('''
            var a = 1;
            function f() { return a; }
        ''')
        cache = ModelCache(ast)
        cache.model
        with EditJournal() as journal:
            _prepend(_body(ast, 'f'), 'var a = 2;')
            self.assertIs(_resolved(cache.model, _names(ast, 'a')[-1]).scope.kind, ScopeKind.FUNCTION)
        journal.undo()
        self.assertIs(_resolved(cache.model, _names(ast, 'a')[-1]).scope.kind, ScopeKind.SCRIPT)

    @skipped_without_pin
    def test_a_second_cache_is_refused_the_model_the_first_holds_under_its_pin(self):
        ast = _parse('var a = 1;')
        first = ModelCache(ast)
        with first.pinned():
            first.model
            _prepend(ast, 'var b = 2;')
            with self.assertRaises(ForeignPin):
                ModelCache(ast).model

    def test_a_cache_with_another_host_has_its_own_model(self):
        ast = _parse('Buffer;')
        read = _names(ast, 'Buffer')[0]
        self.assertTrue(ModelCache(ast).model.read_may_throw(read))
        options = DeobfuscationOptions(environment=HostEnvironment.node)
        self.assertFalse(ModelCache(ast, options).model.read_may_throw(read))
        self.assertTrue(ModelCache(ast).model.read_may_throw(read))

    def test_a_block_that_holds_nothing_reads_models_of_the_tree_as_it_stands(self):
        ast = _parse('''
            var a = 1;
            var b = 2;
        ''')
        cache = ModelCache(ast)
        with mock.patch.object(ModelCacheBase, 'holding', False):
            with cache.pinned():
                held = cache.model
                _remove_from_parent(ast.body[0])
                self.assertIsNone(_top(cache.model, 'a'))
                self.assertIsNotNone(_top(held, 'a'))
        self.assertIsNone(_top(cache.model, 'a'))

    def test_a_model_a_block_that_holds_nothing_took_keeps_its_answers_when_another_cache_reads(self):
        ast = _parse('''
            var a = 1;
            var b = 2;
        ''')
        first = ModelCache(ast)
        with mock.patch.object(ModelCacheBase, 'holding', False):
            with first.pinned():
                taken = first.model
                _remove_from_parent(ast.body[0])
                self.assertIsNone(_top(ModelCache(ast).model, 'a'))
                self.assertIsNotNone(_top(taken, 'a'))

    def test_a_model_held_under_a_pin_answers_the_facts_of_the_program_for_the_tree_it_was_built_from(self):
        facts: dict[str, tuple[Callable[[JsScript], None], Callable[[SemanticModel], bool], bool]] = {
            'reflection': (
                lambda ast: _prepend(_body(ast, 'f'), 'eval(s);'),
                SemanticModel.has_reflection_surface,
                False,
            ),
            'opaque global write': (
                lambda ast: _prepend(_body(ast, 'f'), 'globalThis[s] = 1;'),
                SemanticModel.has_opaque_global_write,
                False,
            ),
            'caller': (
                lambda ast: _prepend(_body(ast, 'f'), 's.caller;'),
                SemanticModel.spells_caller,
                False,
            ),
            'escaping constructor': (
                lambda ast: _prepend(_body(ast, 'f'), 's.constructor;'),
                SemanticModel.constructors_may_escape,
                False,
            ),
            'hidden construction': (
                lambda ast: _prepend(_body(ast, 'f'), 'new s.constructor();'),
                SemanticModel.constructions_may_be_hidden,
                False,
            ),
            'dispatch trusted': (
                lambda ast: _prepend(_body(ast, 'f'), 'Object.getPrototypeOf(s);'),
                SemanticModel.intrinsic_dispatch_trusted,
                True,
            ),
            'only functions': (
                lambda ast: _append(ast, 'x = 1;'),
                SemanticModel.declares_only_functions,
                True,
            ),
        }
        for name, (edit, fact, built) in facts.items():
            with self.subTest(name):
                ast = _parse('function f(s) { return 1; }')
                cache = ModelCache(ast)
                with cache.pinned():
                    held = cache.model
                    edit(ast)
                    self.assertIs(fact(held), built)

    def test_an_update_that_raises_leaves_a_model_built_from_scratch_for_the_next_read(self):
        ast = _parse('''
            var a = 1;
            var b = 2;
        ''')
        cache = ModelCache(ast)
        cache.model
        _remove_from_parent(ast.body[0])
        with mock.patch.object(assembly.ModelAssembler, 'assemble', side_effect=RuntimeError('forced')):
            with self.assertRaises(RuntimeError):
                ModelCache(ast).model
        self.assertEqual(set(ModelCache(ast).model.root_scope.bindings), {'b'})

    def test_a_cache_over_a_file_of_another_kind_has_its_own_model(self):
        ast = _parse('module.exports = 1;')
        script = ModelCache(ast).model
        self.assertIsNone(_top(script, 'module'))
        commonjs = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs)).model
        self.assertIs(commonjs.file_kind, FileKind.commonjs)
        self.assertIsNotNone(_top(commonjs, 'module'))
