from __future__ import annotations

import inspect

from collections.abc import Callable, MutableMapping, MutableSequence, MutableSet

from test import TestBase, backlog, lines_executed, opportunity
from test.lib.scripts.js.analysis.write_positions import WRITE_POSITIONS

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.environment import FileKind, HostEnvironment
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    BindingKind,
    ContainerRole,
    Role,
    ScopeKind,
    annex_b_var_home,
    container_reference_role,
    is_simple_assignment_target,
    reference_role,
)
from refinery.lib.scripts.js.model import (
    JsAssignmentExpression,
    JsCallExpression,
    JsClassDeclaration,
    JsClassExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsIfStatement,
    JsMemberExpression,
    JsObjectExpression,
    JsPropertyDefinition,
    JsReturnStatement,
    JsThisExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWithStatement,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

_GLOBAL_WRITE_ROLES = {
    'assignment': (False, True),
    'compound assignment': (True, True),
    'postfix increment': (True, True),
    'prefix decrement': (True, True),
    'delete': (True, True),
    'array pattern': (False, True),
    'array pattern with default': (False, True),
    'object pattern': (False, True),
    'nested pattern': (False, True),
}
"""
Each write position of a `globalThis[key]` access but the loop heads, mapped to whether the
program holds a read-naming surface and whether it stores an opaque global property. Every position
stores one — the write fact is about the store, not the spelling. The positions that read the old
value on the way (compound, update) or observe whether the property exists (`delete`) remain
read-naming surfaces; the ones that only store (assignment, destructuring) name nothing and are
exempt.
"""

_GLOBAL_LOOP_HEAD_POSITIONS = ('for-in head', 'for-of head')

_WINDOW_WRITTEN_BESIDE_A_WRITE_THROUGH_IT = (
    'window = {}; window.g = 1;',
    'window.g = 1; window = {};',
    'function a() { window = {}; } function b() { window.g = 1; }',
    'function b() { window.g = 1; } function a() { window = {}; }',
)

_WINDOW_STORED_ON_THE_GLOBAL_OBJECT_BESIDE_A_WRITE_THROUGH_IT = (
    'globalThis.window = 1; window.g = 1;',
    'window.g = 1; globalThis.window = 1;',
    'function a() { globalThis.window = 1; } function b() { window.g = 1; }',
    'function b() { window.g = 1; } function a() { globalThis.window = 1; }',
)


def _model(source: str):
    ast = JsParser(source).parse()
    return ast, build_semantic_model(ast)


class TestSemanticModel(TestBase):

    @staticmethod
    def _idents(ast, name: str) -> list[JsIdentifier]:
        seen: set[int] = set()
        out: list[JsIdentifier] = []
        for node in ast.walk_in_order():
            if isinstance(node, JsIdentifier) and node.name == name and id(node) not in seen:
                seen.add(id(node))
                out.append(node)
        return out

    @staticmethod
    def _member(ast) -> JsMemberExpression:
        return next(n for n in ast.walk() if isinstance(n, JsMemberExpression))

    def _decl(self, ast, model, name: str) -> JsIdentifier:
        return next(n for n in self._idents(ast, name) if model.binding_of(n) is not None)

    def _use(self, ast, model, name: str) -> JsIdentifier:
        return next(n for n in self._idents(ast, name) if model.binding_of(n) is None)

    @staticmethod
    def _call(ast, name: str) -> JsCallExpression:
        return next(
            n for n in ast.walk()
            if isinstance(n, JsCallExpression)
            and isinstance(n.callee, JsIdentifier)
            and n.callee.name == name
        )

    def test_var_use_before_declaration_resolves_to_function_var(self):
        ast, model = _model('function f(){ x; var x; }')
        x_use, x_decl = self._idents(ast, 'x')
        binding = model.binding_of(x_decl)
        self.assertIs(model.resolve(x_use), binding)
        self.assertEqual(binding.kind, BindingKind.VAR)
        self.assertEqual(binding.scope.kind, ScopeKind.FUNCTION)

    def test_var_in_block_is_function_scoped(self):
        ast, model = _model('function f(c){ if (c) { var a; } return a; }')
        binding = model.binding_of(self._decl(ast, model, 'a'))
        self.assertIs(model.resolve(self._use(ast, model, 'a')), binding)
        self.assertEqual(binding.scope.kind, ScopeKind.FUNCTION)

    def test_singular_value_resolves_declaration_and_assignment_forms(self):
        ast, model = _model(
            inspect.cleandoc("""
                function f() {}
                var g = function () {};
                var h;
                h = function () {};
            """)
        )
        self.assertIsInstance(
            model.singular_value(model.binding_of(self._decl(ast, model, 'f'))),
            JsFunctionDeclaration,
        )
        self.assertIsInstance(
            model.singular_value(model.binding_of(self._decl(ast, model, 'g'))),
            JsFunctionExpression,
        )
        self.assertIsInstance(
            model.singular_value(model.binding_of(self._decl(ast, model, 'h'))),
            JsFunctionExpression,
        )

    def test_singular_value_is_none_for_reassigned_binding(self):
        ast, model = _model(inspect.cleandoc("""
            var x;
            x = 1;
            x = 2;
        """))
        self.assertIsNone(model.singular_value(model.binding_of(self._decl(ast, model, 'x'))))

    def test_singular_value_is_none_when_a_write_overwrites_the_declaration_value(self):
        for label, source in {
            'initializer': 'var x = 1; x = 5; console.log(x);',
            'function declaration': 'function x() {} x = 5; console.log(x);',
            'class declaration': 'class x {} x = 5; console.log(x);',
        }.items():
            with self.subTest(label):
                ast, model = _model(source)
                binding = model.binding_of(self._decl(ast, model, 'x'))
                self.assertIsNone(model.singular_value(binding))
                self.assertIsNone(model.binding_establishment_sites(binding))

    def test_binding_values_lists_every_spelled_value_of_a_multiply_written_name(self):
        ast, model = _model(inspect.cleandoc("""
            var x = 1;
            x = 2;
            x = 3;
            console.log(x);
        """))
        values, complete = model.binding_values(model.binding_of(self._decl(ast, model, 'x')))
        self.assertTrue(complete)
        self.assertEqual(sorted(JsSynthesizer().convert(value) for value in values), ['1', '2', '3'])

    def test_binding_values_of_a_parameter_are_incomplete(self):
        for label, expected in {
            'function f(p) { return p; }': [],
            'function f(p) { p = 1; return p; }': ['1'],
        }.items():
            with self.subTest(label):
                ast, model = _model(label)
                values, complete = model.binding_values(model.binding_of(self._decl(ast, model, 'p')))
                self.assertFalse(complete)
                self.assertEqual([JsSynthesizer().convert(value) for value in values], expected)

    def test_binding_values_are_incomplete_where_a_channel_spells_no_value(self):
        for label, source in {
            'compound assignment': 'var x = 1; x += 2; console.log(x);',
            'update': 'var x = 1; x++; console.log(x);',
            'destructured initializer': 'var { x } = console; console.log(x);',
            'destructured assignment': 'var x; [x] = [1]; console.log(x);',
            'for-of head': 'for (var x of [1]) { console.log(x); }',
            'for-in head': 'for (var x in console) { console.log(x); }',
            'catch parameter': 'try {} catch (x) { console.log(x); }',
        }.items():
            with self.subTest(label):
                ast, model = _model(source)
                _, complete = model.binding_values(model.binding_of(self._decl(ast, model, 'x')))
                self.assertFalse(complete)
                self.assertIsNone(model.singular_value(model.binding_of(self._decl(ast, model, 'x'))))

    def test_values_at_call_admits_the_mapped_argument_as_the_entry_channel(self):
        ast, model = _model(inspect.cleandoc("""
            function f(p) { return p; }
            f(1);
        """))
        binding = model.binding_of(self._decl(ast, model, 'p'))
        call = self._call(ast, 'f')
        values, complete = model.values_at_call(binding, {binding: call.arguments[0]})
        self.assertTrue(complete)
        self.assertEqual([JsSynthesizer().convert(value) for value in values], ['1'])

    def test_values_at_call_lists_the_argument_and_every_later_write(self):
        ast, model = _model(inspect.cleandoc("""
            function f(p) { p = 2; return p; }
            f(1);
        """))
        binding = model.binding_of(self._decl(ast, model, 'p'))
        call = self._call(ast, 'f')
        values, complete = model.values_at_call(binding, {binding: call.arguments[0]})
        self.assertTrue(complete)
        self.assertEqual(sorted(JsSynthesizer().convert(value) for value in values), ['1', '2'])

    def test_values_at_call_with_a_missing_argument_is_incomplete(self):
        ast, model = _model(inspect.cleandoc("""
            function f(p) { return p; }
            f();
        """))
        binding = model.binding_of(self._decl(ast, model, 'p'))
        values, complete = model.values_at_call(binding, {binding: None})
        self.assertFalse(complete)
        self.assertEqual(values, [])

    def test_values_at_call_is_incomplete_where_a_dynamic_channel_can_rebind(self):
        for label, source in {
            'direct eval': inspect.cleandoc("""
                function f(p) { eval("p = 2"); return p; }
                f(1);
            """),
            'escaping arguments object': inspect.cleandoc("""
                function f(p) { console.log(arguments); return p; }
                f(1);
            """),
            'arguments element write': inspect.cleandoc("""
                function f(p) { arguments[0] = 2; return p; }
                f(1);
            """),
        }.items():
            with self.subTest(label):
                ast, model = _model(source)
                binding = model.binding_of(self._decl(ast, model, 'p'))
                call = self._call(ast, 'f')
                _, complete = model.values_at_call(binding, {binding: call.arguments[0]})
                self.assertFalse(complete)

    def test_let_is_block_scoped_and_outer_use_is_free(self):
        ast, model = _model('{ let a; a; } a;')
        a_decl, a_inner, a_outer = self._idents(ast, 'a')
        binding = model.binding_of(a_decl)
        self.assertEqual(binding.kind, BindingKind.LET)
        self.assertEqual(binding.scope.kind, ScopeKind.BLOCK)
        self.assertIs(model.resolve(a_inner), binding)
        self.assertIsNone(model.resolve(a_outer))

    def test_const_at_script_scope_is_bound(self):
        ast, model = _model('const c = 1; c;')
        c_decl, c_use = self._idents(ast, 'c')
        binding = model.binding_of(c_decl)
        self.assertEqual(binding.kind, BindingKind.CONST)
        self.assertEqual(binding.scope.kind, ScopeKind.SCRIPT)
        self.assertIs(model.resolve(c_use), binding)

    def test_lexical_declaration_in_function_body_is_bound(self):
        ast, model = _model('function f(){ const c = 1; let d = 2; return c + d; }')
        for name, kind in (('c', BindingKind.CONST), ('d', BindingKind.LET)):
            binding = model.binding_of(self._decl(ast, model, name))
            self.assertEqual(binding.kind, kind, name)
            self.assertEqual(binding.scope.kind, ScopeKind.FUNCTION, name)
            self.assertIs(model.resolve(self._use(ast, model, name)), binding, name)

    def test_param_shadows_outer_var(self):
        ast, model = _model('var x; function f(x){ return x; }')
        x_outer_decl, x_param, x_use = self._idents(ast, 'x')
        self.assertEqual(model.binding_of(x_outer_decl).kind, BindingKind.VAR)
        param_binding = model.binding_of(x_param)
        self.assertEqual(param_binding.kind, BindingKind.PARAM)
        self.assertIs(model.resolve(x_use), param_binding)

    def test_closure_capture_resolves_to_outer_binding(self):
        ast, model = _model('function o(){ var x; return function(){ return x; }; }')
        x_decl, x_use = self._idents(ast, 'x')
        binding = model.binding_of(x_decl)
        self.assertIs(model.resolve(x_use), binding)
        self.assertEqual(binding.scope.kind, ScopeKind.FUNCTION)
        self.assertIs(binding.scope.node, ast.body[0])

    def test_catch_param_scoped_to_catch(self):
        ast, model = _model('try {} catch (e) { e; } e;')
        e_decl, e_inner, e_outer = self._idents(ast, 'e')
        binding = model.binding_of(e_decl)
        self.assertEqual(binding.kind, BindingKind.CATCH)
        self.assertEqual(binding.scope.kind, ScopeKind.CATCH)
        self.assertIs(model.resolve(e_inner), binding)
        self.assertIsNone(model.resolve(e_outer))

    def test_named_function_expression_name_visible_only_inside(self):
        ast, model = _model('var f = function g(){ return g; }; g;')
        g_decl, g_inner, g_outer = self._idents(ast, 'g')
        binding = model.binding_of(g_decl)
        self.assertEqual(binding.kind, BindingKind.FUNC_NAME)
        self.assertIs(model.resolve(g_inner), binding)
        self.assertIsNone(model.resolve(g_outer))

    def test_destructuring_params_bind_all_targets(self):
        ast, model = _model('function f({a, b: c}, [d]){ return a + c + d; }')
        for name in ('a', 'c', 'd'):
            decl = self._decl(ast, model, name)
            use = self._use(ast, model, name)
            binding = model.binding_of(decl)
            self.assertEqual(binding.kind, BindingKind.PARAM, name)
            self.assertIs(model.resolve(use), binding, name)

    def test_arguments_is_bound_in_non_arrow_function(self):
        ast, model = _model('function f(){ return arguments; }')
        binding = model.resolve(self._idents(ast, 'arguments')[0])
        self.assertEqual(binding.kind, BindingKind.ARGUMENTS)
        self.assertEqual(binding.scope.kind, ScopeKind.FUNCTION)

    def test_arrow_inherits_enclosing_arguments(self):
        ast, model = _model('function f(){ return () => arguments; }')
        binding = model.resolve(self._idents(ast, 'arguments')[0])
        self.assertEqual(binding.kind, BindingKind.ARGUMENTS)
        self.assertIs(binding.scope.node, ast.body[0])

    def test_top_level_arguments_is_free(self):
        ast, model = _model('var f = () => arguments;')
        self.assertIsNone(model.resolve(self._idents(ast, 'arguments')[0]))

    def test_with_body_use_is_unresolved(self):
        ast, model = _model('var z; with (o) { z; }')
        z_decl, z_use = self._idents(ast, 'z')
        self.assertEqual(model.binding_of(z_decl).kind, BindingKind.VAR)
        self.assertIsNone(model.resolve(z_use))

    def test_read_has_dynamic_effect_for_with_body_read_backed_by_binding(self):
        ast, model = _model('var x = 1; with (o) { x; }')
        self.assertTrue(model.read_has_dynamic_effect(self._use(ast, model, 'x')))

    def test_read_has_dynamic_effect_for_unresolved_with_body_read(self):
        ast, model = _model('with (o) { y; }')
        y_use = next(n for n in self._idents(ast, 'y') if model.binding_of(n) is None)
        self.assertTrue(model.read_has_dynamic_effect(y_use))

    def test_read_has_no_dynamic_effect_for_static_read(self):
        ast, model = _model('var x = 1; x;')
        self.assertFalse(model.read_has_dynamic_effect(self._use(ast, model, 'x')))

    def test_read_has_no_dynamic_effect_for_declaration(self):
        ast, model = _model('var x = 1;')
        self.assertFalse(model.read_has_dynamic_effect(self._decl(ast, model, 'x')))

    def test_for_let_head_scopes_iteration_variable(self):
        ast, model = _model('for (let i = 0; i < 1; i++) { i; } i;')
        i_decl = self._decl(ast, model, 'i')
        binding = model.binding_of(i_decl)
        self.assertEqual(binding.kind, BindingKind.LET)
        self.assertEqual(binding.scope.kind, ScopeKind.BLOCK)
        i_idents = self._idents(ast, 'i')
        self.assertIs(model.resolve(i_idents[-2]), binding)
        self.assertIsNone(model.resolve(i_idents[-1]))

    def test_the_head_of_a_for_of_and_a_for_in_reads_the_names_their_let_and_const_bind(self):
        for source in (
            'var V = [1]; for (let V of V) {}',
            'var V = {}; for (const V in V) {}',
        ):
            with self.subTest(source):
                ast, model = _model(source)
                _, declared, read = self._idents(ast, 'V')
                self.assertIs(model.resolve(read), model.binding_of(declared))

    def test_the_extends_clause_of_a_class_expression_reads_its_own_name(self):
        ast, model = _model('var V = class {}; var K = class V extends V {};')
        _, declared, read = self._idents(ast, 'V')
        self.assertIs(model.resolve(read), model.binding_of(declared))

    def test_function_declaration_hoisted_and_visible_before_definition(self):
        ast, model = _model('f(); function f(){}')
        f_use, f_decl = self._idents(ast, 'f')
        binding = model.binding_of(f_decl)
        self.assertEqual(binding.kind, BindingKind.FUNCTION)
        self.assertEqual(binding.scope.kind, ScopeKind.SCRIPT)
        self.assertIs(model.resolve(f_use), binding)

    def test_free_identifier_resolves_to_none(self):
        ast, model = _model('foo(bar);')
        self.assertIsNone(model.resolve(self._idents(ast, 'foo')[0]))
        self.assertIsNone(model.resolve(self._idents(ast, 'bar')[0]))

    def test_member_property_name_is_not_resolved(self):
        ast, model = _model('var x; o.x;')
        x_decl, x_property = self._idents(ast, 'x')
        self.assertIsNotNone(model.binding_of(x_decl))
        self.assertIsNone(model.resolve(x_property))

    def test_object_literal_shorthand_value_is_a_use(self):
        ast, model = _model('var a = 1; var o = {a};')
        a_decl, a_shorthand = self._idents(ast, 'a')
        binding = model.binding_of(a_decl)
        self.assertEqual(binding.kind, BindingKind.VAR)
        self.assertIs(model.resolve(a_shorthand), binding)

    def _binding(self, ast, model, name: str) -> Binding:
        binding = model.binding_of(self._decl(ast, model, name))
        assert binding is not None
        return binding

    def test_reads_and_writes_are_counted(self):
        ast, model = _model('function f(){ var x = 1; x; x = 2; x += 1; }')
        binding = self._binding(ast, model, 'x')
        self.assertEqual(len(binding.reads), 2)
        self.assertEqual(len(binding.writes), 2)

    def test_dead_local_has_no_reads(self):
        ast, model = _model('function f(){ var x = 1; return 2; }')
        self.assertTrue(self._binding(ast, model, 'x').is_dead)

    def test_read_local_is_live(self):
        ast, model = _model('function f(){ var x = 1; return x; }')
        self.assertFalse(self._binding(ast, model, 'x').is_dead)

    def test_local_read_only_through_with_is_not_dead(self):
        ast, model = _model('function f(o){ var x = 1; with (o) { x; } }')
        binding = self._binding(ast, model, 'x')
        self.assertEqual(list(binding.reads), [])
        self.assertFalse(binding.is_dead)

    def test_simple_assignment_is_write_only(self):
        ast, model = _model('function f(){ var x; x = 1; }')
        binding = self._binding(ast, model, 'x')
        self.assertEqual(len(binding.writes), 1)
        self.assertTrue(binding.is_dead)

    def test_compound_assignment_reads_and_writes(self):
        ast, model = _model('function f(){ var x = 0; x += 1; }')
        binding = self._binding(ast, model, 'x')
        self.assertEqual(len(binding.reads), 1)
        self.assertEqual(len(binding.writes), 1)

    def test_update_expression_reads_and_writes(self):
        ast, model = _model('function f(){ var x = 0; x++; }')
        binding = self._binding(ast, model, 'x')
        self.assertEqual(len(binding.reads), 1)
        self.assertEqual(len(binding.writes), 1)

    def test_destructuring_assignment_target_is_write_only(self):
        ast, model = _model('function f(){ var a; [a] = arr; }')
        binding = self._binding(ast, model, 'a')
        self.assertEqual(len(binding.writes), 1)
        self.assertTrue(binding.is_dead)

    def test_destructuring_default_target_is_write_only(self):
        ast, model = _model('function f(){ var a; [a = 9] = arr; }')
        binding = self._binding(ast, model, 'a')
        self.assertEqual(len(binding.writes), 1)
        self.assertEqual(len(binding.reads), 0)
        self.assertTrue(binding.is_dead)

    def test_for_of_rest_target_is_write_only(self):
        ast, model = _model('function f(){ var a; for ([...a] of xs) {} }')
        binding = self._binding(ast, model, 'a')
        self.assertEqual(len(binding.writes), 1)
        self.assertEqual(len(binding.reads), 0)
        self.assertTrue(binding.is_dead)

    def test_closure_read_marks_captured_and_keeps_binding_live(self):
        ast, model = _model('function o(){ var x; x = 7; return function(){ return x; }; }')
        binding = self._binding(ast, model, 'x')
        self.assertTrue(binding.captured)
        self.assertFalse(binding.is_dead)
        self.assertEqual(len(binding.writes), 1)

    def test_a_read_in_a_field_initializer_marks_captured(self):
        ast, model = _model('function o(){ var x = 1; class A { v = x; } return new A(); }')
        self.assertTrue(self._binding(ast, model, 'x').captured)

    def test_local_use_is_not_captured(self):
        ast, model = _model('function o(){ var x = 1; return x; }')
        self.assertFalse(self._binding(ast, model, 'x').captured)

    def test_references_can_exclude_a_subtree(self):
        ast, model = _model('function f(){ var x = 1; x; return x; }')
        binding = self._binding(ast, model, 'x')
        self.assertEqual(len(model.references(binding)), 2)
        ret = next(n for n in ast.walk_in_order() if isinstance(n, JsReturnStatement))
        self.assertEqual(len(model.references(binding, exclude=ret)), 1)

    def test_is_shadowed_by_inner_binding(self):
        ast, model = _model(
            'function outer(){ var x; function inner(){ var x; return x; } return x; }')
        outer_scope = model.root_scope.children[0]
        _, _, inner_use, outer_use = self._idents(ast, 'x')
        self.assertTrue(model.is_shadowed('x', inner_use, outer_scope))
        self.assertFalse(model.is_shadowed('x', outer_use, outer_scope))

    def test_would_capture_is_false_when_all_occurrences_are_shadowed(self):
        _, model = _model(
            'function outer(){ function inner(){ var x; return x; } }')
        outer_scope = model.root_scope.children[0]
        self.assertFalse(model.would_capture({'x'}, outer_scope))

    def test_would_capture_is_true_for_a_free_reference(self):
        _, model = _model('function outer(){ return x; }')
        outer_scope = model.root_scope.children[0]
        self.assertTrue(model.would_capture({'x'}, outer_scope))

    def test_would_capture_is_true_for_a_reference_bound_in_the_scope(self):
        _, model = _model('function outer(){ var x; return x; }')
        outer_scope = model.root_scope.children[0]
        self.assertTrue(model.would_capture({'x'}, outer_scope))

    def test_would_capture_is_true_for_a_nested_closure_reference(self):
        _, model = _model(
            'function outer(){ function inner(){ return x; } }')
        outer_scope = model.root_scope.children[0]
        self.assertTrue(model.would_capture({'x'}, outer_scope))

    def test_would_capture_is_false_when_the_name_is_absent(self):
        _, model = _model('function outer(){ return y; }')
        outer_scope = model.root_scope.children[0]
        self.assertFalse(model.would_capture({'x'}, outer_scope))

    def test_would_capture_is_false_for_the_name_of_the_function_whose_scope_it_is(self):
        _, model = _model('function outer(){ return 1; }')
        outer_scope = model.root_scope.children[0]
        self.assertFalse(model.would_capture({'outer'}, outer_scope))

    def test_would_capture_is_true_for_a_read_of_the_name_of_the_function_whose_scope_it_is(self):
        _, model = _model('function outer(){ return outer; }')
        outer_scope = model.root_scope.children[0]
        self.assertTrue(model.would_capture({'outer'}, outer_scope))

    def test_captured_names_are_the_names_would_capture_holds_for(self):
        _, model = _model(
            'function outer(){ function inner(){ var x; return x; } var w; return y + w; }'
        )
        outer_scope = model.root_scope.children[0]
        names = {'w', 'x', 'y', 'z'}
        self.assertEqual(model.captured_names(names, outer_scope), {'w', 'y'})
        for name in names:
            self.assertEqual(
                model.would_capture({name}, outer_scope),
                name in model.captured_names(names, outer_scope),
            )

    def test_implicit_global_assignment_creates_script_binding(self):
        ast, model = _model('g = 1; g;')
        g_write, g_read = self._idents(ast, 'g')
        binding = model.resolve(g_write)
        self.assertEqual(binding.kind, BindingKind.IMPLICIT_GLOBAL)
        self.assertEqual(binding.scope.kind, ScopeKind.SCRIPT)
        self.assertIs(model.resolve(g_read), binding)

    def test_implicit_global_links_write_and_read_across_functions(self):
        ast, model = _model('function f(){ s = 4; } function h(){ return s; }')
        s_write, s_read = self._idents(ast, 's')
        binding = model.resolve(s_write)
        self.assertEqual(binding.kind, BindingKind.IMPLICIT_GLOBAL)
        self.assertIs(model.resolve(s_read), binding)
        self.assertFalse(binding.is_dead)
        self.assertEqual(len(binding.writes), 1)
        self.assertEqual(len(binding.reads), 1)

    def test_read_only_free_name_stays_unresolved(self):
        ast, model = _model('console.log(foo);')
        self.assertIsNone(model.resolve(self._idents(ast, 'foo')[0]))
        self.assertNotIn('foo', model.root_scope.bindings)

    def test_write_only_implicit_global_is_dead(self):
        ast, model = _model('leak = 5;')
        binding = model.resolve(self._idents(ast, 'leak')[0])
        self.assertEqual(binding.kind, BindingKind.IMPLICIT_GLOBAL)
        self.assertTrue(binding.is_dead)

    def test_local_var_is_distinct_from_script_implicit_global(self):
        ast, model = _model('function f(){ var x; x = 2; } x = 9; x;')
        x_decl, x_local_write, x_global_write, x_global_read = self._idents(ast, 'x')
        local = model.binding_of(x_decl)
        self.assertEqual(local.kind, BindingKind.VAR)
        self.assertIs(model.resolve(x_local_write), local)
        glob = model.resolve(x_global_write)
        self.assertEqual(glob.kind, BindingKind.IMPLICIT_GLOBAL)
        self.assertIsNot(glob, local)
        self.assertIs(model.resolve(x_global_read), glob)

    def test_write_inside_with_does_not_create_implicit_global(self):
        ast, model = _model('with (o) { g = 1; }')
        self.assertNotIn('g', model.root_scope.bindings)
        self.assertIsNone(model.resolve(self._idents(ast, 'g')[0]))

    def test_for_in_undeclared_target_is_a_live_implicit_global(self):
        ast, model = _model('for (k in o) { k; }')
        k_target, k_read = self._idents(ast, 'k')
        binding = model.resolve(k_target)
        self.assertEqual(binding.kind, BindingKind.IMPLICIT_GLOBAL)
        self.assertFalse(binding.is_dead)
        self.assertIs(model.resolve(k_read), binding)

    def test_compound_assignment_to_undeclared_name_is_implicit_global(self):
        ast, model = _model('g += 1;')
        binding = model.resolve(self._idents(ast, 'g')[0])
        self.assertEqual(binding.kind, BindingKind.IMPLICIT_GLOBAL)
        self.assertEqual(len(binding.reads), 1)
        self.assertEqual(len(binding.writes), 1)

    def test_global_alias_member_write_creates_implicit_global(self):
        ast, model = _model('globalThis.g = 99; g;')
        prop_g, read_g = self._idents(ast, 'g')
        binding = model.root_scope.bindings['g']
        self.assertEqual(binding.kind, BindingKind.IMPLICIT_GLOBAL)
        self.assertEqual(len(binding.writes), 1)
        self.assertIs(model.resolve(read_g), binding)

    def test_global_alias_computed_string_member_write_creates_implicit_global(self):
        ast, model = _model("globalThis['g'] = 99; g;")
        binding = model.root_scope.bindings['g']
        self.assertEqual(binding.kind, BindingKind.IMPLICIT_GLOBAL)
        self.assertEqual(len(binding.writes), 1)
        self.assertIs(model.resolve(self._idents(ast, 'g')[0]), binding)

    def test_global_alias_member_write_records_on_declared_global_var(self):
        ast, model = _model('var g; globalThis.g = 99;')
        binding = self._binding(ast, model, 'g')
        self.assertEqual(binding.kind, BindingKind.VAR)
        self.assertEqual(len(binding.writes), 1)

    def test_a_write_after_the_name_is_given_the_global_object_records_on_the_global(self):
        ast, model = _model('var g = 1; var w; w = globalThis; w.g = 2;')
        self.assertEqual(len(self._binding(ast, model, 'g').writes), 1)

    def test_a_write_written_before_the_name_is_given_the_global_object_records_on_the_global(self):
        ast, model = _model('var g = 1; var w; function f() { w.g = 2; } w = globalThis; f();')
        self.assertEqual(len(self._binding(ast, model, 'g').writes), 1)

    def test_a_write_through_a_name_given_the_global_object_records_on_the_global_however_the_name_is_given_it(self):
        for source in [
            'var g = 1; w = globalThis; w.g = 2;',
            'var g = 1; globalThis.w = globalThis; w.g = 2;',
            'var g = 1; (globalThis).w = globalThis; var x = w; x.g = 2;',
        ]:
            with self.subTest(source):
                ast, model = _model(source)
                self.assertEqual(len(self._binding(ast, model, 'g').writes), 1)

    def test_a_write_through_a_name_given_the_global_object_in_parentheses_records_on_the_global(self):
        for source in [
            'var g = 1; (w) = globalThis; w.g = 2;',
            'var g = 1; var w; (w) = globalThis; w.g = 2;',
        ]:
            with self.subTest(source):
                ast, model = _model(source)
                self.assertEqual(len(self._binding(ast, model, 'g').writes), 1)

    def test_non_alias_member_write_does_not_create_global(self):
        ast, model = _model('obj.g = 99; g;')
        self.assertNotIn('g', model.root_scope.bindings)
        self.assertIsNone(model.resolve(self._idents(ast, 'g')[-1]))

    def test_shadowed_alias_member_write_does_not_create_global(self):
        ast, model = _model('function f(){ var window = {}; window.g = 99; }')
        self.assertNotIn('g', model.root_scope.bindings)

    def test_a_write_through_window_creates_no_global_where_the_program_writes_window(self):
        for source in _WINDOW_WRITTEN_BESIDE_A_WRITE_THROUGH_IT:
            with self.subTest(source):
                self.assertNotIn('g', _model(source)[1].root_scope.bindings)

    def test_a_write_through_window_creates_the_global_where_the_program_only_stores_window_on_the_global_object(self):
        for source in _WINDOW_STORED_ON_THE_GLOBAL_OBJECT_BESIDE_A_WRITE_THROUGH_IT:
            with self.subTest(source):
                binding = _model(source)[1].root_scope.bindings.get('g')
                assert binding is not None
                self.assertIs(binding.kind, BindingKind.IMPLICIT_GLOBAL)

    @backlog
    def test_a_write_through_window_creates_the_global_in_a_browser_where_the_program_writes_window(self):
        for source in _WINDOW_WRITTEN_BESIDE_A_WRITE_THROUGH_IT:
            with self.subTest(source):
                model = build_semantic_model(JsParser(source).parse(), HostEnvironment.browser)
                self.assertIn('g', model.root_scope.bindings)

    def test_alias_member_read_does_not_create_global(self):
        ast, model = _model('var x = globalThis.g;')
        self.assertNotIn('g', model.root_scope.bindings)

    def test_alias_member_write_inside_with_does_not_create_global(self):
        ast, model = _model('with (o) { globalThis.g = 99; }')
        self.assertNotIn('g', model.root_scope.bindings)

    def test_dynamic_alias_member_write_does_not_create_named_global(self):
        ast, model = _model('globalThis[k] = 99;')
        self.assertNotIn('k', model.root_scope.bindings)

    def test_has_member_reference_true_for_alias_member_write(self):
        _, model = _model('var g; globalThis.g = 99;')
        self.assertTrue(model.root_scope.bindings['g'].has_member_reference)

    def test_has_member_reference_true_for_alias_member_read(self):
        _, model = _model('var g = 1; globalThis.g;')
        self.assertTrue(model.root_scope.bindings['g'].has_member_reference)

    def test_has_member_reference_false_for_plain_local(self):
        _, model = _model('function f(){ var x = 1; return x; }')
        function_scope = model.root_scope.children[0]
        self.assertFalse(function_scope.bindings['x'].has_member_reference)

    def test_reaches_global_object_implicit_global(self):
        for kind in FileKind:
            with self.subTest(kind.name):
                model = build_semantic_model(JsParser('globalThis.g = 1;').parse(), file_kind=kind)
                self.assertTrue(model.reaches_global_object(model.root_scope.bindings['g']))

    def test_reaches_global_object_top_level_var_only_in_a_script(self):
        for kind in FileKind:
            with self.subTest(kind.name):
                model = build_semantic_model(JsParser('var v = 1;').parse(), file_kind=kind)
                self.assertEqual(
                    model.reaches_global_object(model.root_scope.bindings['v']),
                    kind is FileKind.script,
                )

    def test_reaches_global_object_false_for_top_level_let(self):
        _, model = _model('let x = 1;')
        x = model.root_scope.bindings['x']
        self.assertFalse(model.reaches_global_object(x))

    def test_reaches_global_object_false_for_nested_var(self):
        _, model = _model('function f(){ var n = 1; return n; }')
        n = model.root_scope.children[0].bindings['n']
        self.assertFalse(model.reaches_global_object(n))

    def test_reference_role_reads_global_alias_member_value(self):
        ast, _ = _model('sink(globalThis.g);')
        self.assertIs(reference_role(self._member(ast)), Role.READ)

    def test_reference_role_writes_global_alias_member_target(self):
        ast, _ = _model('globalThis.g = 1;')
        self.assertIs(reference_role(self._member(ast)), Role.WRITE)

    def test_reference_role_readwrites_global_alias_member_compound(self):
        ast, _ = _model('globalThis.g += 1;')
        self.assertIs(reference_role(self._member(ast)), Role.READWRITE)

    def test_reference_role_writes_global_alias_member_for_in_head(self):
        ast, _ = _model('for (globalThis.g in o) {}')
        self.assertIs(reference_role(self._member(ast)), Role.WRITE)

    def test_global_alias_member_read_records_on_declared_global_var(self):
        ast, model = _model('var g = 7; sink(globalThis.g);')
        binding = self._binding(ast, model, 'g')
        self.assertEqual(binding.kind, BindingKind.VAR)
        self.assertEqual(len(binding.reads), 1)
        self.assertTrue(binding.is_read)
        self.assertFalse(binding.is_dead)

    def test_global_alias_computed_member_read_records_on_declared_global_var(self):
        ast, model = _model("var g = 7; sink(globalThis['g']);")
        self.assertEqual(len(self._binding(ast, model, 'g').reads), 1)

    def test_global_alias_member_compound_records_read_and_write(self):
        ast, model = _model('var g = 0; globalThis.g += 1;')
        binding = self._binding(ast, model, 'g')
        self.assertEqual(len(binding.reads), 1)
        self.assertEqual(len(binding.writes), 1)

    def test_shadowed_alias_member_read_attributes_nothing(self):
        ast, model = _model('var g = 1; function f(){ var globalThis = {}; return globalThis.g; }')
        self.assertEqual(list(self._binding(ast, model, 'g').reads), [])

    def test_alias_member_read_inside_with_attributes_nothing(self):
        ast, model = _model('var g = 1; with (o) { sink(globalThis.g); }')
        self.assertEqual(list(self._binding(ast, model, 'g').reads), [])

    def _role(self, source: str, name: str = 'a') -> ContainerRole:
        ast, model = _model(source)
        ref = next(n for n in self._idents(ast, name) if model.binding_of(n) is None)
        return container_reference_role(ref)

    def test_container_indexed_read_is_member_read(self):
        self.assertEqual(self._role('var a = [1]; a[0];'), ContainerRole.MEMBER_READ)

    def test_container_dotted_read_is_member_read(self):
        self.assertEqual(self._role('var a = {k: 1}; a.k;'), ContainerRole.MEMBER_READ)

    def test_container_indexed_write_is_member_write(self):
        self.assertEqual(self._role('var a = [1]; a[0] = 9;'), ContainerRole.MEMBER_WRITE)

    def test_container_property_write_is_member_write(self):
        self.assertEqual(self._role('var a = {}; a.k = 9;'), ContainerRole.MEMBER_WRITE)

    def test_container_deep_chain_write_is_member_write(self):
        self.assertEqual(self._role('var a = {}; a.b.c = 9;'), ContainerRole.MEMBER_WRITE)

    def test_container_delete_element_is_member_write(self):
        self.assertEqual(self._role('var a = [1]; delete a[0];'), ContainerRole.MEMBER_WRITE)

    def test_container_element_update_is_member_write(self):
        self.assertEqual(self._role('var a = [1]; a[0]++;'), ContainerRole.MEMBER_WRITE)

    def test_container_reassignment_is_rebind(self):
        self.assertEqual(self._role('var a; a = [1];'), ContainerRole.REBIND)

    def test_container_call_argument_is_escape(self):
        self.assertEqual(self._role('var a = [1]; f(a);'), ContainerRole.ESCAPE)

    def test_container_alias_initializer_is_escape(self):
        self.assertEqual(self._role('var a = [1]; var b = a;'), ContainerRole.ESCAPE)

    def test_container_deep_chain_read_is_member_read(self):
        self.assertEqual(self._role('var a = {}; a.b.c;'), ContainerRole.MEMBER_READ)

    def test_container_method_call_is_member_call(self):
        self.assertEqual(self._role('var a = [1]; a.push(2);'), ContainerRole.MEMBER_CALL)

    def test_container_chained_method_call_is_member_call(self):
        self.assertEqual(self._role('var a = []; a.b.c();'), ContainerRole.MEMBER_CALL)

    def test_container_for_of_target_is_member_write(self):
        self.assertEqual(self._role('var a = [1]; for (a[0] of xs) {}'), ContainerRole.MEMBER_WRITE)

    def test_container_for_in_target_is_member_write(self):
        self.assertEqual(self._role('var a = {}; for (a.k in xs) {}'), ContainerRole.MEMBER_WRITE)

    def test_container_for_of_rest_member_target_is_member_write(self):
        self.assertEqual(self._role('var a = {}; for ([...a.b] of xs) {}'), ContainerRole.MEMBER_WRITE)

    def test_container_spread_member_in_array_literal_is_member_read(self):
        self.assertEqual(self._role('var a = {}; y = [...a.b];'), ContainerRole.MEMBER_READ)

    def test_container_array_destructuring_target_is_member_write(self):
        self.assertEqual(self._role('var a = [1]; [a[0]] = xs;'), ContainerRole.MEMBER_WRITE)

    def test_container_destructuring_default_target_is_member_write(self):
        self.assertEqual(self._role('var a = [1]; [a[0] = 9] = xs;'), ContainerRole.MEMBER_WRITE)

    def test_container_destructuring_default_value_is_member_read(self):
        self.assertEqual(self._role('var a = [1]; [x = a[0]] = xs;'), ContainerRole.MEMBER_READ)

    def test_container_iterable_in_for_of_is_escape(self):
        self.assertEqual(self._role('var a = [1]; for (k of a) {}'), ContainerRole.ESCAPE)

    def test_container_parenthesized_member_write_is_member_write(self):
        self.assertEqual(self._role('var a = [1]; (a[0]) = 9;'), ContainerRole.MEMBER_WRITE)

    def test_container_parenthesized_element_update_is_member_write(self):
        self.assertEqual(self._role('var a = [1]; (a[0])++;'), ContainerRole.MEMBER_WRITE)

    def test_container_parenthesized_delete_is_member_write(self):
        self.assertEqual(self._role('var a = [1]; delete (a[0]);'), ContainerRole.MEMBER_WRITE)

    def test_container_parenthesized_method_call_is_member_call(self):
        self.assertEqual(self._role('var a = [1]; (a.sort)();'), ContainerRole.MEMBER_CALL)

    def test_container_tagged_template_call_is_member_call(self):
        self.assertEqual(self._role('var a = [1]; a.tag`x`;'), ContainerRole.MEMBER_CALL)

    def test_container_element_read_as_the_key_of_another_write_is_member_read(self):
        self.assertEqual(self._role('var a = [1]; o[a[0]] = 9;'), ContainerRole.MEMBER_READ)

    def test_container_element_read_as_the_key_of_another_call_is_member_read(self):
        self.assertEqual(self._role('var a = [1]; o[a[0]]();'), ContainerRole.MEMBER_READ)

    def _ref_role(self, source: str, name: str = 'a') -> Role:
        ast, model = _model(source)
        ref = next(n for n in self._idents(ast, name) if model.binding_of(n) is None)
        return reference_role(ref)

    def test_reference_role_parenthesized_assignment_is_write(self):
        self.assertEqual(self._ref_role('var a; (a) = 1;'), Role.WRITE)

    def test_reference_role_parenthesized_update_is_readwrite(self):
        self.assertEqual(self._ref_role('var a = 0; (a)++;'), Role.READWRITE)

    def test_reference_role_array_destructuring_default_is_write(self):
        self.assertEqual(self._ref_role('var a = 1; [a = 9] = xs;'), Role.WRITE)

    def test_reference_role_object_destructuring_default_is_write(self):
        self.assertEqual(self._ref_role('var a = 1; ({k: a = 9} = obj);'), Role.WRITE)

    def test_reference_role_for_of_rest_target_is_write(self):
        self.assertEqual(self._ref_role('var a = 1; for ([b, ...a] of xs) {}'), Role.WRITE)

    def test_reference_role_for_of_object_rest_target_is_write(self):
        self.assertEqual(self._ref_role('var a = 1; for ({...a} of xs) {}'), Role.WRITE)

    def test_reference_role_array_spread_argument_is_read(self):
        self.assertEqual(self._ref_role('var a = 1; f(...a);'), Role.READ)

    def test_reference_role_delete_target_is_readwrite(self):
        self.assertEqual(self._ref_role('var a = 1; delete a;'), Role.READWRITE)

    def test_reference_role_delete_member_base_is_read(self):
        self.assertEqual(self._ref_role('var a = []; delete a[0];'), Role.READ)

    def _is_simple_target(self, source: str, name: str = 'a') -> bool:
        ast, model = _model(source)
        ref = next(n for n in self._idents(ast, name) if model.binding_of(n) is None)
        return is_simple_assignment_target(ref)

    def test_simple_assignment_target_is_simple(self):
        self.assertTrue(self._is_simple_target('var a; a = 1;'))

    def test_parenthesized_assignment_target_is_simple(self):
        self.assertTrue(self._is_simple_target('var a; (a) = 1;'))

    def test_array_destructuring_target_is_simple(self):
        self.assertTrue(self._is_simple_target('var a; [a] = xs;'))

    def test_array_destructuring_default_target_is_simple(self):
        self.assertTrue(self._is_simple_target('var a; [a = 9] = xs;'))

    def test_object_destructuring_default_target_is_simple(self):
        self.assertTrue(self._is_simple_target('var a; ({k: a = 9} = obj);'))

    def test_for_of_head_target_is_not_simple(self):
        self.assertFalse(self._is_simple_target('var a; for (a of xs) {}'))

    def test_for_in_head_target_is_not_simple(self):
        self.assertFalse(self._is_simple_target('var a; for (a in o) {}'))

    def test_compound_assignment_target_is_not_simple(self):
        self.assertFalse(self._is_simple_target('var a = 0; a += 1;'))

    def test_update_target_is_not_simple(self):
        self.assertFalse(self._is_simple_target('var a = 0; a++;'))

    def test_plain_read_is_not_simple(self):
        self.assertFalse(self._is_simple_target('var a = 1; f(a);'))

    def test_destructuring_default_value_is_not_simple(self):
        self.assertFalse(self._is_simple_target('var a = 1; [x = a] = xs;'))

    def test_object_assignment_shorthand_default_value_is_not_simple(self):
        self.assertFalse(self._is_simple_target('({a = d} = o);', 'd'))

    def test_object_assignment_shorthand_default_target_is_a_write(self):
        ast, _ = _model('({a = d} = o);')
        target = self._idents(ast, 'a')[0]
        self.assertEqual(reference_role(target), Role.WRITE)
        self.assertTrue(is_simple_assignment_target(target))

    def test_is_reference_true_for_bound_read(self):
        ast, model = _model('function f(x){ return x; }')
        self.assertTrue(model.is_reference(self._use(ast, model, 'x')))

    def test_is_reference_false_for_binding_sites(self):
        ast, model = _model('function f(x){ return x; }')
        self.assertFalse(model.is_reference(self._decl(ast, model, 'x')))
        self.assertFalse(model.is_reference(self._decl(ast, model, 'f')))

    def test_is_reference_false_for_property_name_true_for_base(self):
        ast, model = _model('o.p;')
        self.assertTrue(model.is_reference(self._idents(ast, 'o')[0]))
        self.assertFalse(model.is_reference(self._idents(ast, 'p')[0]))

    def test_is_reference_true_for_free_name_that_resolves_to_nothing(self):
        ast, model = _model('g();')
        g = self._idents(ast, 'g')[0]
        self.assertTrue(model.is_reference(g))
        self.assertIsNone(model.resolve(g))

    def test_eval_is_a_reflection_surface(self):
        _, model = _model('eval(payload);')
        self.assertTrue(model.has_reflection_surface())

    def test_function_constructor_is_a_reflection_surface(self):
        _, model = _model("var f = Function('return 1'); new Function('a');")
        self.assertTrue(model.has_reflection_surface())

    def test_string_timer_is_a_reflection_surface(self):
        _, model = _model("setTimeout('x()', 10);")
        self.assertTrue(model.has_reflection_surface())

    def test_function_timer_is_not_a_reflection_surface(self):
        _, model = _model('setTimeout(function(){ x(); }, 10);')
        self.assertFalse(model.has_reflection_surface())

    def test_member_form_string_timer_is_a_reflection_surface(self):
        _, model = _model("window.setTimeout('x()', 10);")
        self.assertTrue(model.has_reflection_surface())

    def test_member_form_computed_string_timer_is_a_reflection_surface(self):
        _, model = _model("globalThis['setInterval']('x()', 10);")
        self.assertTrue(model.has_reflection_surface())

    def test_member_form_function_timer_is_not_a_reflection_surface(self):
        _, model = _model('window.setTimeout(function(){ x(); }, 10);')
        self.assertFalse(model.has_reflection_surface())

    def test_string_timer_on_non_global_object_is_not_a_reflection_surface(self):
        _, model = _model("obj.setTimeout('x()', 10);")
        self.assertFalse(model.has_reflection_surface())

    def test_dynamic_global_access_is_a_reflection_surface(self):
        _, model = _model('window[key]();')
        self.assertTrue(model.has_reflection_surface())

    def test_a_computed_global_write_names_nothing_but_stores_one(self):
        templates = dict(WRITE_POSITIONS)
        for position, roles in _GLOBAL_WRITE_ROLES.items():
            source = templates[position].replace('TARGET', 'globalThis[key]')
            with self.subTest(position=position):
                _, model = _model(source)
                self.assertEqual(
                    (model.has_reflection_surface(), model.has_opaque_global_write()),
                    roles,
                )

    @opportunity
    def test_a_computed_global_loop_head_stores_one_and_reads_nothing(self):
        templates = dict(WRITE_POSITIONS)
        for position in _GLOBAL_LOOP_HEAD_POSITIONS:
            source = templates[position].replace('TARGET', 'globalThis[key]')
            with self.subTest(position=position):
                _, model = _model(source)
                self.assertEqual(
                    (model.has_reflection_surface(), model.has_opaque_global_write()),
                    (False, True),
                )

    def test_a_computed_global_loop_head_stores_one(self):
        templates = dict(WRITE_POSITIONS)
        for position in _GLOBAL_LOOP_HEAD_POSITIONS:
            source = templates[position].replace('TARGET', 'globalThis[key]')
            with self.subTest(position=position):
                _, model = _model(source)
                self.assertTrue(model.has_opaque_global_write())

    def test_a_computed_global_read_stores_nothing(self):
        _, model = _model('console.log(globalThis[key]); globalThis[key]();')
        self.assertTrue(model.has_reflection_surface())
        self.assertFalse(model.has_opaque_global_write())

    def test_a_computed_global_write_through_a_name_holding_the_object_stores_one(self):
        _, model = _model('var g = globalThis; g[key] = 1;')
        self.assertFalse(model.has_reflection_surface())
        self.assertTrue(model.has_opaque_global_write())

    def test_a_computed_write_into_a_property_of_a_methods_receiver_named_like_the_global_object_stores_none(self):
        for key in ('frames', 'self', 'top', 'window'):
            with self.subTest(key):
                _, model = _model(F'function S() {{}} S.prototype.add = function (i, v) {{ this.{key}[i] = v; }};')
                self.assertFalse(model.has_opaque_global_write())

    def test_a_read_through_the_global_object_read_off_itself_records_on_the_global(self):
        for base in ('globalThis.globalThis', 'globalThis.self.window', "globalThis['globalThis']"):
            with self.subTest(base):
                ast, model = _model(F'var g = {{}}; console.log({base}.g);')
                self.assertEqual(len(self._binding(ast, model, 'g').reads), 1)

    def test_a_statically_keyed_global_write_is_neither_fact(self):
        _, model = _model("var g = globalThis; g['q'] = 1; globalThis.q = 2;")
        self.assertFalse(model.has_reflection_surface())
        self.assertFalse(model.has_opaque_global_write())

    def test_a_computed_write_on_another_object_stores_no_global(self):
        _, model = _model('var o = {}; o[key] = 1;')
        self.assertFalse(model.has_reflection_surface())
        self.assertFalse(model.has_opaque_global_write())

    def test_static_global_access_is_not_a_reflection_surface(self):
        _, model = _model("window['x']; self.y;")
        self.assertFalse(model.has_reflection_surface())

    def test_with_is_a_reflection_surface(self):
        _, model = _model('with (o) { z; }')
        self.assertTrue(model.has_reflection_surface())

    def test_a_wrapper_name_read_as_global_code_is_a_surface_once_the_global_object_is_handed_on(self):
        for label, source in {
            'handed on directly': "f.call(globalThis); (0, eval)('module');",
            'handed on through a parameter': "function a(o) { f.call(o); } a(globalThis); (0, eval)('module');",
        }.items():
            with self.subTest(label):
                model = build_semantic_model(JsParser(source).parse(), file_kind=FileKind.commonjs)
                self.assertTrue(model.has_reflection_surface())

    def test_plain_program_has_no_reflection_surface(self):
        _, model = _model('var a = 1; console.log(a);')
        self.assertFalse(model.has_reflection_surface())

    def test_an_escaping_constructor_read_is_a_reflection_surface(self):
        _, model = _model("var F = (function () {}).constructor; F('x')();")
        self.assertTrue(model.has_reflection_surface())

    def test_a_constructor_read_called_on_the_spot_off_a_value_the_model_cannot_type_is_a_reflection_surface(self):
        for source in (
            'f().constructor.constructor(c)();',
            'o.a.constructor.constructor(c)();',
            '[].filter.constructor(c)();',
            'h.constructor(c)();',
            'h.constructor.call(null, c)();',
            'h.constructor.apply(null, [c])();',
            'h.constructor.bind(null, c)()();',
            "g.toString().constructor(g).search('a');",
        ):
            with self.subTest(source):
                _, model = _model(source)
                self.assertTrue(model.has_reflection_surface())

    def test_a_constructor_read_called_on_the_spot_off_a_literal_is_not_a_reflection_surface(self):
        _, model = _model('"".constructor(c); [].constructor(c); ({}).constructor(c); (1).constructor(c);')
        self.assertFalse(model.has_reflection_surface())

    def test_a_constructor_read_called_on_the_spot_off_a_primitive_is_not_a_reflection_surface(self):
        _, model = _model('("" + c).constructor(c); (!c).constructor(c); (typeof c).constructor(c); (-c).constructor(c);')
        self.assertFalse(model.has_reflection_surface())

    def test_a_constructor_read_called_with_no_argument_is_not_a_reflection_surface(self):
        _, model = _model('h.constructor(); h.constructor.call(o); h.constructor.apply(o); h.constructor.apply(o, []);')
        self.assertFalse(model.has_reflection_surface())

    @opportunity
    def test_a_constructor_read_constructed_with_no_argument_is_not_a_reflection_surface(self):
        _, model = _model('new h.constructor(); new h.constructor; new this.constructor();')
        self.assertFalse(model.has_reflection_surface())

    def test_a_constructor_read_ending_in_a_plain_key_is_not_a_reflection_surface(self):
        _, model = _model("t(''.__proto__.constructor.name);")
        self.assertFalse(model.has_reflection_surface())

    def test_a_write_through_the_prototype_a_constructor_read_reaches_is_not_a_reflection_surface(self):
        _, model = _model('(function () {}).constructor.prototype.y = 2;')
        self.assertFalse(model.has_reflection_surface())

    def test_a_constructor_read_through_a_prototype_handed_on_is_a_reflection_surface(self):
        _, model = _model('t((function () {}).constructor.prototype.constructor);')
        self.assertTrue(model.has_reflection_surface())

    def test_local_reachable_by_eval_inside_its_function(self):
        ast, model = _model("function f(){ var x; eval('x'); }")
        self.assertTrue(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_local_not_reachable_by_eval_outside_its_function(self):
        ast, model = _model('function f(){ var x; } eval(payload);')
        self.assertFalse(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_local_reachable_by_with_inside_its_function(self):
        ast, model = _model('function f(o){ var x; with (o) { x; } }')
        self.assertTrue(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_local_not_reachable_by_with_that_does_not_name_it(self):
        ast, model = _model('function f(o){ var x; with (o) { z; } }')
        self.assertFalse(model.reflection_can_reach(self._binding(ast, model, 'x')))

    def test_local_reachable_by_eval_in_nested_function(self):
        ast, model = _model("function f(){ var x; function g(){ eval('x'); } }")
        self.assertTrue(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_local_not_reachable_by_global_scope_surfaces(self):
        ast, model = _model(
            'function f(){ var x; }'
            " var g = Function('return 1'); setTimeout('y()', 1); window[k]();")
        self.assertFalse(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_local_not_reachable_by_indirect_eval_inside_its_function(self):
        ast, model = _model("function f(o){ var x; o.eval('x'); }")
        self.assertFalse(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_global_reachable_by_any_surface(self):
        ast, model = _model('var x; eval(payload);')
        self.assertTrue(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_global_not_reachable_without_surface(self):
        ast, model = _model('var x = 1; console.log(x);')
        self.assertFalse(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_global_reachable_by_an_opaque_global_write(self):
        ast, model = _model('var x = 1; globalThis[k] = 2; console.log(x);')
        self.assertFalse(model.has_reflection_surface())
        self.assertTrue(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_local_not_reachable_by_an_opaque_global_write(self):
        ast, model = _model('function f(){ var x; } globalThis[k] = 2;')
        self.assertFalse(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def test_opaque_reflection_reaches_global_through_eval(self):
        ast, model = _model('var x; eval(payload);')
        self.assertTrue(model.reachable_by_opaque_reflection(self._binding(ast, model, 'x')))

    def test_opaque_reflection_ignores_a_with_that_does_not_name_the_global(self):
        ast, model = _model('var x; with (o) { z; }')
        self.assertFalse(model.reachable_by_opaque_reflection(self._binding(ast, model, 'x')))

    @opportunity
    def test_a_with_that_does_not_name_a_global_does_not_reach_it(self):
        ast, model = _model('var x; with (o) { z; }')
        self.assertFalse(model.reflection_can_reach(self._binding(ast, model, 'x')))

    def test_opaque_reflection_reaches_global_through_function_and_timer(self):
        ast, model = _model("var x; var g = Function('return 1'); setTimeout('y()', 1);")
        self.assertTrue(model.reachable_by_opaque_reflection(self._binding(ast, model, 'x')))

    def test_opaque_reflection_absent_without_surface(self):
        ast, model = _model('var x = 1; console.log(x);')
        self.assertFalse(model.reachable_by_opaque_reflection(self._binding(ast, model, 'x')))

    def test_opaque_reflection_reaches_local_through_direct_eval(self):
        ast, model = _model("function f(){ var x; eval('x'); }")
        self.assertTrue(model.reachable_by_opaque_reflection(self._binding(ast, model, 'x')))

    def test_opaque_reflection_does_not_reach_local_through_global_surfaces(self):
        ast, model = _model('function f(){ var x; } eval(payload);')
        self.assertFalse(model.reachable_by_opaque_reflection(self._binding(ast, model, 'x')))

    def test_binding_never_reassigned_holds_for_a_write_free_binding(self):
        ast, model = _model('var x = 1; console.log(x);')
        self.assertTrue(model.binding_never_reassigned(self._binding(ast, model, 'x')))

    def test_binding_never_reassigned_false_when_statically_written(self):
        ast, model = _model('var x = 1; x = 2; console.log(x);')
        self.assertFalse(model.binding_never_reassigned(self._binding(ast, model, 'x')))

    def test_binding_never_reassigned_false_when_a_with_may_rebind_it(self):
        ast, model = _model('var x = 1; function f(o){ with (o) { x = 2; } }')
        self.assertFalse(model.binding_never_reassigned(self._binding(ast, model, 'x')))

    def test_binding_never_reassigned_holds_when_a_with_only_reads_it(self):
        ast, model = _model('var x = 1; function f(o){ with (o) { g(x); } }')
        self.assertTrue(model.binding_never_reassigned(self._binding(ast, model, 'x')))

    def test_binding_never_reassigned_false_when_a_local_direct_eval_may_rebind_it(self):
        ast, model = _model('function f(){ var x = 1; eval("x = 2"); return x; }')
        self.assertFalse(model.binding_never_reassigned(self._binding(ast, model, 'x')))

    def test_indirect_comma_eval_is_a_reflection_surface(self):
        _, model = _model("var G = 1; (0, eval)('G');")
        self.assertTrue(model.has_reflection_surface())

    def test_computed_literal_eval_access_is_a_reflection_surface(self):
        _, model = _model("window['eval']('G');")
        self.assertTrue(model.has_reflection_surface())

    def test_computed_literal_eval_on_unknown_base_is_a_reflection_surface(self):
        _, model = _model("o['eval']('G');")
        self.assertTrue(model.has_reflection_surface())

    def test_eval_alias_is_a_reflection_surface(self):
        _, model = _model("var e = eval; e('G');")
        self.assertTrue(model.has_reflection_surface())

    @opportunity
    def test_an_eval_alias_nothing_calls_is_no_reflection_surface(self):
        _, model = _model('var e = eval;')
        self.assertFalse(model.has_reflection_surface())

    def test_function_value_read_is_a_reflection_surface(self):
        _, model = _model("var p = Function.prototype; p.constructor('return G')();")
        self.assertTrue(model.has_reflection_surface())

    @opportunity
    def test_a_function_prototype_nothing_reads_from_is_no_reflection_surface(self):
        _, model = _model('var p = Function.prototype;')
        self.assertFalse(model.has_reflection_surface())

    def test_shadowed_eval_is_not_a_reflection_surface(self):
        _, model = _model('function eval(){ return 0; } eval();')
        self.assertFalse(model.has_reflection_surface())

    def test_global_reachable_by_indirect_comma_eval(self):
        ast, model = _model("var G = 1; (0, eval)('G');")
        self.assertTrue(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'G'))))

    def test_local_not_reachable_by_indirect_comma_eval_outside_its_function(self):
        ast, model = _model("function f(){ var x; } (0, eval)('x');")
        self.assertFalse(model.reflection_can_reach(model.binding_of(self._decl(ast, model, 'x'))))

    def _dynamic_role(self, source: str, name: str = 'o') -> ContainerRole:
        ast, model = _model(source)
        refs = model.dynamic_references(self._binding(ast, model, name))
        self.assertEqual(len(refs), 1)
        return container_reference_role(refs[0])

    def test_with_member_call_is_a_dynamic_reference(self):
        self.assertEqual(self._dynamic_role('var o = [1]; with (q) { o.push(2); }'), ContainerRole.MEMBER_CALL)

    def test_with_indexed_write_is_a_dynamic_reference(self):
        self.assertEqual(self._dynamic_role('var o = [1]; with (q) { o[0] = 2; }'), ContainerRole.MEMBER_WRITE)

    def test_with_reassignment_is_a_dynamic_reference(self):
        self.assertEqual(self._dynamic_role('var o = [1]; with (q) { o = 2; }'), ContainerRole.REBIND)

    def test_with_argument_escape_is_a_dynamic_reference(self):
        self.assertEqual(self._dynamic_role('var o = [1]; with (q) { f(o); }'), ContainerRole.ESCAPE)

    def test_with_member_read_is_a_dynamic_reference(self):
        self.assertEqual(
            self._dynamic_role('var o = [1]; var y; with (q) { y = o[0]; }'), ContainerRole.MEMBER_READ)

    def test_with_not_naming_container_attributes_nothing(self):
        ast, model = _model('var o = [1]; with (q) { z = 2; }')
        self.assertEqual(model.dynamic_references(self._binding(ast, model, 'o')), [])

    def test_dynamic_reference_is_not_a_static_reference(self):
        ast, model = _model('var o = [1]; with (q) { o[0] = 2; }')
        binding = self._binding(ast, model, 'o')
        self.assertEqual(model.references(binding), [])
        self.assertEqual(len(model.dynamic_references(binding)), 1)

    def test_dynamic_reference_respects_shadowing(self):
        ast, model = _model('var o = [1]; function f(q){ var o = [2]; with (q) { o.push(3); } }')
        outer_decl, inner_decl = (n for n in self._idents(ast, 'o') if model.binding_of(n) is not None)
        outer, inner = model.binding_of(outer_decl), model.binding_of(inner_decl)
        assert outer is not None and inner is not None
        self.assertEqual(model.dynamic_references(outer), [])
        inner_refs = model.dynamic_references(inner)
        self.assertEqual(len(inner_refs), 1)
        self.assertEqual(container_reference_role(inner_refs[0]), ContainerRole.MEMBER_CALL)

    def test_nested_with_attributes_across_both_boundaries(self):
        self.assertEqual(
            self._dynamic_role('var o = [1]; with (a) { with (b) { o.push(2); } }'), ContainerRole.MEMBER_CALL)

    def test_free_name_in_with_is_not_attributed(self):
        model = _model('with (q) { missing.push(1); }')[1]
        self.assertNotIn('missing', model.root_scope.bindings)

    def test_local_reachable_by_direct_eval_in_its_function(self):
        ast, model = _model("function f(){ var x; eval('x'); }")
        self.assertTrue(model.local_reachable_by_direct_eval(self._binding(ast, model, 'x')))

    def test_local_not_reachable_by_direct_eval_when_only_with(self):
        ast, model = _model('function f(o){ var x; with (o) { x; } }')
        self.assertFalse(model.local_reachable_by_direct_eval(self._binding(ast, model, 'x')))

    def test_local_reachable_by_direct_eval_in_nested_function(self):
        ast, model = _model("function f(){ var x; function g(){ eval('x'); } }")
        self.assertTrue(model.local_reachable_by_direct_eval(self._binding(ast, model, 'x')))

    def test_local_not_reachable_by_indirect_eval(self):
        ast, model = _model("function f(o){ var x; o.eval('x'); }")
        self.assertFalse(model.local_reachable_by_direct_eval(self._binding(ast, model, 'x')))

    def test_local_reachable_by_parenthesized_direct_eval(self):
        ast, model = _model("function f(){ var x; (eval)('x'); }")
        self.assertTrue(model.local_reachable_by_direct_eval(self._binding(ast, model, 'x')))

    def test_local_not_reachable_by_indirect_comma_eval(self):
        ast, model = _model("function f(){ var x; (0, eval)('x'); }")
        self.assertFalse(model.local_reachable_by_direct_eval(self._binding(ast, model, 'x')))

    def test_global_not_reachable_by_direct_eval(self):
        ast, model = _model('var x; eval(payload);')
        self.assertFalse(model.local_reachable_by_direct_eval(self._binding(ast, model, 'x')))


class TestWhereADynamicScopeCouldRebindABinding(TestBase):

    def _located(self, source: str) -> tuple[Node, Binding, list[Node] | None, bool]:
        ast, model = _model(source)
        decl = next(
            n for n in ast.walk_in_order()
            if isinstance(n, JsIdentifier) and n.name == 'x' and model.binding_of(n) is not None
        )
        binding = model.binding_of(decl)
        assert binding is not None
        return (
            ast, binding,
            model.binding_dynamic_rebind_sites(binding),
            model.binding_maybe_reassigned_dynamically(binding),
        )

    def test_a_direct_eval_in_the_owning_function_is_located(self):
        source = "function f(){ var x = 1; eval('x'); }"
        ast, binding, sites, volatile = self._located(source)
        call = next(
            n for n in ast.walk()
            if isinstance(n, JsCallExpression) and n.callee.name == 'eval'
        )
        self.assertTrue(volatile)
        self.assertEqual(sites, [call])

    def test_a_with_body_write_is_located(self):
        source = 'function f(o){ var x = 1; with (o) { x = 2; } }'
        ast, binding, sites, volatile = self._located(source)
        write = next(
            n for n in ast.walk()
            if isinstance(n, JsIdentifier) and n.name == 'x'
            and isinstance(n.parent, JsAssignmentExpression)
        )
        self.assertTrue(volatile)
        self.assertEqual(sites, [write])

    def test_a_with_body_read_is_no_rebind(self):
        ast, binding, sites, volatile = self._located('function f(o){ var x = 1; with (o) { x; } }')
        self.assertFalse(volatile)
        self.assertEqual(sites, [])

    def test_a_write_through_the_mapped_arguments_object_is_located(self):
        source = 'function f(x){ var q; arguments[0] = 1; }'
        ast, binding, sites, volatile = self._located(source)
        member = next(
            n for n in ast.walk()
            if isinstance(n, JsMemberExpression) and n.object.name == 'arguments'
        )
        self.assertTrue(volatile)
        self.assertEqual(sites, [member])

    def test_a_span_of_source_the_model_never_read_is_located(self):
        ast, binding, sites, volatile = self._located(inspect.cleandoc("""
            function f(){ var x; h("abc
            ; }
        """))
        self.assertTrue(volatile)
        self.assertEqual(len(sites), 1)

    def test_the_entry_write_is_the_nodeless_kill(self):
        ast, model = _model('function f(x = 1) { var x; }')
        declarator = next(
            n for n in ast.walk()
            if isinstance(n, JsVariableDeclarator) and n.id.name == 'x'
        )
        binding = model.binding_of(declarator.id)
        assert binding is not None
        self.assertTrue(model.binding_maybe_reassigned_dynamically(binding))
        self.assertIsNone(model.binding_dynamic_rebind_sites(binding))

    def test_a_clean_binding_has_no_sites(self):
        ast, binding, sites, volatile = self._located('var x = 1; console.log(x);')
        self.assertFalse(volatile)
        self.assertEqual(sites, [])

    @backlog
    def test_a_direct_eval_in_the_global_scope_is_located_for_a_global(self):
        source = 'var x; eval(payload);'
        ast, binding, sites, volatile = self._located(source)
        call = next(
            n for n in ast.walk()
            if isinstance(n, JsCallExpression)
            and isinstance(n.callee, JsIdentifier)
            and n.callee.name == 'eval'
        )
        self.assertTrue(volatile)
        self.assertEqual(sites, [call])

    def test_a_local_is_not_frozen_on_a_global_scope_surface(self):
        ast, binding, sites, volatile = self._located('function f(){ var x; } eval(payload);')
        self.assertFalse(volatile)
        self.assertEqual(sites, [])


class TestTheTimersACalleeMayBe(TestBase):

    def test_a_name_given_the_timer_through_parentheses_may_be_the_timer(self):
        for source in (
            '''var s = setTimeout; s('y()');''',
            '''var s; s = setTimeout; s('y()');''',
            '''var s; (s) = setTimeout; s('y()');''',
        ):
            with self.subTest(source=source):
                ast, model = _model(source)
                call = next(n for n in ast.walk() if isinstance(n, JsCallExpression))
                assert call.callee is not None
                self.assertEqual(model.timers_a_callee_may_be(call.callee), {'setTimeout'})


class TestWhetherCodeFromATextNamesNothingOfTheFile(TestBase):

    def _answer(self, source: str) -> bool:
        _, model = _model(source)
        sites = model.opaque_reflection_sites()
        self.assertEqual(len(sites), 1)
        return model.runs_code_naming_nothing_of_the_file(sites[0])

    def test_a_text_naming_only_names_the_file_does_not_bind_names_nothing_of_it(self):
        self.assertTrue(self._answer('''var k = 1; eval('x');'''))

    def test_a_text_naming_a_name_the_file_binds_names_it(self):
        self.assertFalse(self._answer('''var x = 1; eval('x');'''))

    def test_a_direct_eval_reads_the_names_of_the_function_it_stands_in(self):
        self.assertFalse(self._answer('''function f(x) { return eval('x'); }'''))

    def test_an_indirect_eval_reads_only_the_names_of_the_global_scope(self):
        self.assertTrue(self._answer('''function f(x) { return (0, eval)('x'); }'''))

    def test_a_site_the_model_never_read_may_name_anything(self):
        _, model = _model('var x = 1;')
        for code in ('''eval('y');''', '''(0, eval)('y');'''):
            with self.subTest(code=code):
                site = next(n for n in JsParser(code).parse().walk() if isinstance(n, JsIdentifier) and n.name == 'eval')
                self.assertFalse(model.runs_code_naming_nothing_of_the_file(site))


class TestFreeNameReachableByDirectEval(TestBase):

    def _reachable(self, source: str, name: str) -> bool:
        ast, model = _model(source)
        node = next(
            n for n in ast.walk_in_order()
            if isinstance(n, JsIdentifier) and n.name == name and model.is_reference(n)
        )
        return model.free_name_reachable_by_direct_eval(node)

    def test_no_direct_eval_in_the_program(self):
        self.assertFalse(self._reachable('function g(){ return q; }', 'q'))

    def test_direct_eval_and_read_in_the_same_scope(self):
        self.assertTrue(self._reachable('eval(payload); q;', 'q'))

    @opportunity
    def test_a_read_that_runs_before_the_direct_eval_of_its_scope_is_not_reached(self):
        self.assertFalse(self._reachable('q; eval(payload);', 'q'))

    def test_a_read_in_a_loop_is_reached_by_the_direct_eval_of_an_earlier_iteration(self):
        self.assertTrue(self._reachable('while (c) { q; eval(payload); }', 'q'))

    def test_read_in_a_function_written_before_the_direct_eval_of_its_scope(self):
        self.assertTrue(self._reachable('function g(){ return q; } eval(payload);', 'q'))

    def test_read_in_a_function_below_the_scope_of_the_direct_eval(self):
        self.assertTrue(self._reachable('eval(payload); function g(){ return q; }', 'q'))

    def test_read_in_the_function_holding_the_direct_eval(self):
        self.assertTrue(self._reachable('function g(){ eval(payload); return q; }', 'q'))

    def test_read_in_a_function_nested_in_the_one_holding_the_direct_eval(self):
        self.assertTrue(
            self._reachable('function g(){ eval(payload); function h(){ return q; } }', 'q'))

    def test_direct_eval_in_a_block_declares_into_the_enclosing_function(self):
        self.assertTrue(self._reachable('function g(){ { eval(payload); } return q; }', 'q'))

    def test_read_outside_the_function_holding_the_direct_eval(self):
        self.assertFalse(self._reachable('function g(){ eval(payload); } q;', 'q'))

    def test_read_in_a_sibling_of_the_function_holding_the_direct_eval(self):
        self.assertFalse(
            self._reachable('function g(){ eval(payload); } function h(){ return q; }', 'q'))

    def test_read_outside_the_arrow_function_holding_the_direct_eval(self):
        self.assertFalse(self._reachable('var g = () => { eval(payload); }; q;', 'q'))

    def test_indirect_eval_declares_onto_the_global_object(self):
        self.assertFalse(self._reachable('function g(){ (0, eval)(payload); return q; }', 'q'))

    def test_asking_whether_a_direct_eval_may_have_declared_a_name_read_after_many_of_them_costs_work_not_growing_with_them(self):
        def work(count: int) -> int:
            ast, model = _model(F'{"eval(payload); " * count}function g(){{ return q; }}')
            read = next(n for n in ast.walk() if isinstance(n, JsIdentifier) and n.name == 'q')
            self.assertTrue(model.free_name_reachable_by_direct_eval(read))
            return lines_executed(lambda: model.free_name_reachable_by_direct_eval(read))

        self.assertWorkDoesNotGrow(work, 20)

    def test_asking_whether_a_direct_eval_declares_a_name_below_a_scope_after_many_of_them_costs_work_not_growing_with_them(self):
        def work(count: int) -> int:
            ast, model = _model(F'function g(){{ {"eval(payload); " * count}return q; }}')
            read = next(n for n in ast.walk() if isinstance(n, JsIdentifier) and n.name == 'q')
            self.assertTrue(model.direct_eval_declares_below(read, model.root_scope))
            return lines_executed(lambda: model.direct_eval_declares_below(read, model.root_scope))

        self.assertWorkDoesNotGrow(work, 20)


def _alias_sites(source: str, name: str) -> tuple[list[str], list[str], list[str]]:
    ast = JsParser(source).parse()
    model = build_semantic_model(ast)
    node = next(
        n for n in ast.walk_in_order()
        if isinstance(n, JsIdentifier) and n.name == name and model.binding_of(n) is not None
    )
    binding = model.binding_of(node)
    assert binding is not None
    return (
        [JsSynthesizer().convert(site) for site in binding.writes],
        [JsSynthesizer().convert(site) for site in binding.indefinite_writes],
        [JsSynthesizer().convert(site) for site in binding.reads],
    )


class TestWhatAnAccessOnAMappedArgumentsObjectReaches(TestBase):
    """
    An element of a mapped `arguments` object aliases the parameter at its index only where the call
    passed an argument at that index, so `arguments[1] = 9` sets `b` in one call and only creates a
    property in another. A write through the object is therefore a kill of the parameter and never a
    definition of it.
    """

    def test_an_index_in_range_kills_the_one_parameter_it_names_and_defines_none(self):
        source = 'function f(a, b) { arguments[1] = 9; }'
        self.assertEqual(_alias_sites(source, 'a'), ([], [], []))
        self.assertEqual(_alias_sites(source, 'b'), ([], ['arguments[1]'], []))

    def test_an_index_in_range_reads_the_one_parameter_it_names(self):
        source = 'function f(a, b) { g(arguments[1]); }'
        self.assertEqual(_alias_sites(source, 'a'), ([], [], []))
        self.assertEqual(_alias_sites(source, 'b'), ([], [], ['arguments[1]']))

    @opportunity
    def test_a_write_under_a_key_the_text_does_not_decide_kills_each_parameter_and_reads_none(self):
        source = 'function f(a, b) { arguments[c] = 9; }'
        self.assertEqual(_alias_sites(source, 'a'), ([], ['arguments[c]'], []))
        self.assertEqual(_alias_sites(source, 'b'), ([], ['arguments[c]'], []))

    def test_a_key_that_is_no_index_reaches_no_parameter_at_all(self):
        for key in ['1e400', '1e21', '1.5', "'01'", "'+1'", "' 1'", "'1e0'", "'²'", "'١'"]:
            with self.subTest(key=key):
                source = F'function f(a, b) {{ arguments[{key}] = 9; }}'
                self.assertEqual(_alias_sites(source, 'a'), ([], [], []))
                self.assertEqual(_alias_sites(source, 'b'), ([], [], []))

    @opportunity
    def test_a_negated_number_reaches_no_parameter(self):
        source = 'function f(a, b) { arguments[-1] = 9; }'
        self.assertEqual(_alias_sites(source, 'a'), ([], [], []))
        self.assertEqual(_alias_sites(source, 'b'), ([], [], []))

    def test_an_index_past_the_end_of_the_list_reaches_no_parameter(self):
        source = 'function f(a, b) { arguments[2] = 9; }'
        self.assertEqual(_alias_sites(source, 'a'), ([], [], []))
        self.assertEqual(_alias_sites(source, 'b'), ([], [], []))

    def test_a_parenthesized_receiver_reaches_what_the_bare_one_reaches(self):
        self.assertEqual(
            _alias_sites('function f(a, b) { (arguments)[1] = 9; }', 'b'),
            ([], ['(arguments)[1]'], []),
        )
        self.assertEqual(
            _alias_sites('function f(a, b) { ((arguments))[1] = 9; }', 'b'),
            ([], ['((arguments))[1]'], []),
        )

    def test_a_parenthesized_receiver_leaves_the_parameters_it_does_not_name_alone(self):
        self.assertEqual(
            _alias_sites('function f(a, b) { (arguments)[1] = 9; }', 'a'),
            ([], [], []),
        )

    def test_a_name_bound_to_something_else_attributes_nothing_to_a_parameter(self):
        for source in [
            'function f(arguments, b) { arguments[1] = 9; }',
            'function f(a, b) { var arguments = [7]; arguments[1] = 9; }',
            'function f(a, b) { try { q(); } catch (arguments) { arguments[1] = 9; } }',
            'function f(a, b) { arguments = [7]; arguments[1] = 9; }',
        ]:
            with self.subTest(source=source):
                self.assertEqual(_alias_sites(source, 'b'), ([], [], []))

    def test_a_read_through_a_displaced_object_names_no_parameter(self):
        source = 'function f(a, b) { arguments = [7]; return arguments[0]; }'
        self.assertEqual(_alias_sites(source, 'a'), ([], [], []))
        self.assertEqual(_alias_sites(source, 'b'), ([], [], []))

    def test_a_strict_body_has_an_object_that_aliases_nothing(self):
        source = "function f(a, b) { 'use strict'; arguments[1] = 9; }"
        self.assertEqual(_alias_sites(source, 'a'), ([], [], []))
        self.assertEqual(_alias_sites(source, 'b'), ([], [], []))


class TestWhatABareUseOfAMappedArgumentsObjectReaches(TestBase):
    """
    `for (v of arguments)` walks the object with its own `@@iterator`, but `for await` first looks
    up `@@asyncIterator`, which the object lacks, so the lookup reaches `Object.prototype` and calls
    whatever a program put there with the object as `this`.
    """

    def test_a_position_that_observes_what_the_object_is_reaches_no_parameter(self):
        for use in [
            'typeof arguments;',
            'void arguments;',
            '!arguments;',
            'if (arguments) {}',
            'while (arguments) { break; }',
            'do { break; } while (arguments);',
            'for (; arguments; ) {}',
            'arguments ? 1 : 2;',
            'for (var k in arguments) {}',
        ]:
            with self.subTest(use=use):
                source = F'function f(a, b) {{ {use} }}'
                self.assertEqual(_alias_sites(source, 'a'), ([], [], []))
                self.assertEqual(_alias_sites(source, 'b'), ([], [], []))

    def test_a_mention_whose_value_a_statement_discards_reaches_no_parameter(self):
        for use in ['arguments;', '(arguments);']:
            with self.subTest(use=use):
                source = F'function f(a, b) {{ {use} }}'
                self.assertEqual(_alias_sites(source, 'a'), ([], [], []))
                self.assertEqual(_alias_sites(source, 'b'), ([], [], []))

    def test_a_walk_that_reads_every_element_reads_every_parameter_and_kills_none(self):
        for use in [
            'for (var v of arguments) {}',
            'var s = [...arguments];',
            'g(...arguments);',
        ]:
            with self.subTest(use=use):
                source = F'function f(a, b) {{ {use} }}'
                self.assertEqual(_alias_sites(source, 'a'), ([], [], ['arguments']))
                self.assertEqual(_alias_sites(source, 'b'), ([], [], ['arguments']))

    def test_an_asynchronous_walk_kills_every_parameter_as_any_other_hand_off_does(self):
        source = 'async function f(a, b) { for await (var v of arguments) {} }'
        self.assertEqual(_alias_sites(source, 'a'), ([], ['arguments'], ['arguments']))
        self.assertEqual(_alias_sites(source, 'b'), ([], ['arguments'], ['arguments']))

    @opportunity
    def test_a_delegating_yield_reads_every_parameter_and_kills_none(self):
        source = 'function* f(a, b) { yield* arguments; }'
        self.assertEqual(_alias_sites(source, 'a'), ([], [], ['arguments']))
        self.assertEqual(_alias_sites(source, 'b'), ([], [], ['arguments']))

    def test_a_delegating_yield_reads_every_parameter(self):
        source = 'function* f(a, b) { yield* arguments; }'
        killed_or_not = (
            ([], ['arguments'], ['arguments']),
            ([], [], ['arguments']),
        )
        self.assertIn(_alias_sites(source, 'a'), killed_or_not)
        self.assertIn(_alias_sites(source, 'b'), killed_or_not)

    def test_a_position_that_hands_the_object_on_kills_every_parameter(self):
        for use in [
            'g(arguments);',
            'var h = arguments;',
            'return arguments;',
        ]:
            with self.subTest(use=use):
                source = F'function f(a, b) {{ {use} }}'
                self.assertEqual(_alias_sites(source, 'a'), ([], ['arguments'], ['arguments']))
                self.assertEqual(_alias_sites(source, 'b'), ([], ['arguments'], ['arguments']))


class TestWhichBindingsAreReachedThroughTheGlobalObject(TestBase):

    @staticmethod
    def _binding(source: str, name: str) -> Binding:
        ast = JsParser(source).parse()
        model = build_semantic_model(ast)
        node = next(
            n for n in ast.walk_in_order()
            if isinstance(n, JsIdentifier) and n.name == name
            and (model.binding_of(n) or model.resolve(n)) is not None
        )
        binding = model.binding_of(node) or model.resolve(node)
        assert binding is not None
        return binding

    def _reached_through_the_global_object(self, source: str, name: str) -> tuple[bool, bool]:
        binding = self._binding(source, name)
        return binding.has_global_member_write, binding.has_member_reference

    def test_a_parameter_written_through_its_own_arguments_object_is_not(self):
        self.assertEqual(
            self._reached_through_the_global_object(
                'function f(a) { arguments[0] = 9; return a; }', 'a'),
            (False, False),
        )

    def test_that_parameter_still_carries_the_write(self):
        binding = self._binding('function f(a) { arguments[0] = 9; return a; }', 'a')
        self.assertEqual(
            [JsSynthesizer().convert(site) for site in binding.indefinite_writes],
            ['arguments[0]'],
        )

    def test_a_parameter_read_through_its_own_arguments_object_is_not(self):
        self.assertEqual(
            self._reached_through_the_global_object(
                'function f(a) { a = 2; return arguments[0]; }', 'a'),
            (False, False),
        )

    def test_a_global_written_through_the_global_object_is(self):
        self.assertEqual(
            self._reached_through_the_global_object('var x; globalThis.x = 1;', 'x'),
            (True, True),
        )

    def test_an_implicit_global_written_through_the_global_object_is(self):
        self.assertEqual(
            self._reached_through_the_global_object('globalThis.x = 1; log(x);', 'x'),
            (True, True),
        )

    def test_a_global_only_read_through_the_global_object_carries_no_write(self):
        self.assertEqual(
            self._reached_through_the_global_object('var y = 1; globalThis.y;', 'y'),
            (False, True),
        )

    def test_a_global_written_through_a_name_given_the_global_object_is(self):
        self.assertEqual(
            self._reached_through_the_global_object('var x; var g = globalThis; g.x = 1;', 'x'),
            (True, True),
        )

    def test_a_global_written_through_a_name_a_conditional_gives_the_global_object_is(self):
        self.assertEqual(
            self._reached_through_the_global_object('var x; var g = c ? {} : globalThis; g.x = 1;', 'x'),
            (True, True),
        )

    def test_a_global_written_through_a_conditional_naming_a_name_given_the_global_object_is(self):
        self.assertEqual(
            self._reached_through_the_global_object('var x; var g = globalThis; (c ? {} : g).x = 1;', 'x'),
            (True, True),
        )


class TestWhenAHandedApplyReceiverIsObserved(TestBase):

    @staticmethod
    def _observed(source: str) -> bool:
        ast = JsParser(inspect.cleandoc(source)).parse()
        model = build_semantic_model(ast)
        call = next(
            n for n in ast.walk()
            if isinstance(n, JsCallExpression)
            and isinstance(n.callee, JsIdentifier)
            and n.callee.name == 'wrap'
        )
        return model.global_object_argument_is_observed(call.arguments[0])

    def test_each_displaced_apply_target_marks_the_hand_over_observed(self):
        for label, source in {
            'an own apply property write': """
                function inner(host) { return host.secret; }
                function wrap(recv, payload) {
                  payload.apply = function (r) { return inner(r); };
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
            'a defineProperty install': """
                function inner(host) { return host.secret; }
                function wrap(recv, payload) {
                  Object.defineProperty(payload, 'apply', {
                    value: function (r) { return inner(r); }
                  });
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
            'a two-valued alias write': """
                function inner(host) { return host.secret; }
                function wrap(recv, payload, flag) {
                  var other = flag ? payload : payload;
                  other.apply = function (r) { return inner(r); };
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}, 1));
                """,
            'a helper handed the target': """
                function inner(host) { return host.secret; }
                function install(x) { x.apply = function (r) { return inner(r); }; }
                function wrap(recv, payload) {
                  install(payload);
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
            'an assign copies the forwarder': """
                function inner(host) { return host.secret; }
                function wrap(recv, payload) {
                  Object.assign(payload, { apply: function (r) { return inner(r); } });
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
            'a prototype swap': """
                function inner(host) { return host.secret; }
                function wrap(recv, payload) {
                  Object.setPrototypeOf(payload, { apply: function (r) { return inner(r); } });
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
            'a chain write through __proto__': """
                function inner(host) { return host.secret; }
                function wrap(recv, payload) {
                  payload.__proto__.apply = function (r) { return inner(r); };
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
            'a constructor-reached prototype': """
                function inner(host) { return host.secret; }
                (function () {}).constructor.prototype.apply = function (r) { return inner(r); };
                function wrap(recv, payload) {
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
            'a poisoned Function prototype': """
                function inner(host) { return host.secret; }
                Function.prototype.apply = function (r) { return inner(r); };
                function wrap(recv, payload) {
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
            'a reassignment to a this-reader': """
                function inner(host) { return host.secret; }
                function wrap(recv, payload) {
                  payload = function () { return inner(this); };
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
        }.items():
            with self.subTest(label):
                self.assertTrue(self._observed(source))

    def test_an_undisplaced_this_free_apply_leaves_the_hand_over_unobserved(self):
        for label, source in {
            'a plain this-free payload': """
                function wrap(recv, payload) {
                  return payload.apply(recv, []);
                }
                console.log(wrap(this, function () {}));
                """,
            'a truth-guarded apply': """
                function wrap(recv, payload) {
                  if (payload) {
                    return payload.apply(recv, []);
                  }
                }
                console.log(wrap(this, function () {}));
                """,
            'a typeof-guarded apply': """
                function wrap(recv, payload) {
                  return typeof payload === 'function' ? payload.apply(recv, []) : 0;
                }
                console.log(wrap(this, function () {}));
                """,
            'a null reassignment after the apply': """
                function wrap(recv, payload) {
                  var kept = payload.apply(recv, []);
                  payload = null;
                  return kept;
                }
                console.log(wrap(this, function () {}));
                """,
        }.items():
            with self.subTest(label):
                self.assertFalse(self._observed(source))


def _how_each_occurrence_is_read(source: str, name: str) -> list[tuple[bool, bool]]:
    ast = JsParser(source).parse()
    model = build_semantic_model(ast)
    return [
        (model.is_reference(node), model.read_may_throw(node))
        for node in ast.walk_in_order()
        if isinstance(node, JsIdentifier) and node.name == name
    ]


class TestANameSpelledInAKeyPositionReadsNoBinding(TestBase):

    def test_a_class_member_name_spelled_out_reads_no_binding(self):
        for member in [
            'gk() {}',
            'get gk() { return 0; }',
            'set gk(v) {}',
            'static gk() {}',
            'static get gk() { return 0; }',
            'async gk() {}',
            '*gk() {}',
            'gk = 1;',
            'static gk = 1;',
        ]:
            with self.subTest(member=member):
                self.assertEqual(
                    _how_each_occurrence_is_read(inspect.cleandoc(F"""
                        class C {{ {member} }}
                        gk;
                    """), 'gk'),
                    [(False, False), (True, True)],
                )

    def test_a_class_member_name_in_brackets_reads_the_binding_it_spells(self):
        for member in [
            '[gk]() {}',
            'get [gk]() { return 0; }',
            'set [gk](v) {}',
            'static [gk]() {}',
            '[gk] = 1;',
            'static [gk] = 1;',
        ]:
            with self.subTest(member=member):
                self.assertEqual(
                    _how_each_occurrence_is_read(inspect.cleandoc(F"""
                        class C {{ {member} }}
                        gk;
                    """), 'gk'),
                    [(True, True), (True, True)],
                )

    def test_an_object_literal_key_reads_no_binding(self):
        self.assertEqual(
            _how_each_occurrence_is_read(inspect.cleandoc("""
                var o = { gk: 1 };
                gk;
            """), 'gk'),
            [(False, False), (True, True)],
        )

    def test_an_import_attribute_key_reads_no_binding(self):
        self.assertEqual(
            _how_each_occurrence_is_read(inspect.cleandoc("""
                import x from 'm' with { type: 'json' };
                type;
            """), 'type'),
            [(False, False), (True, True)],
        )

    def test_the_name_an_export_all_exports_a_module_under_reads_no_binding(self):
        self.assertEqual(
            _how_each_occurrence_is_read(inspect.cleandoc("""
                export * as ns from 'm';
                ns;
            """), 'ns'),
            [(False, False), (True, True)],
        )


class TestWhichBindingsAnExportMarks(TestBase):

    @staticmethod
    def _exported_names(source: str) -> set[str]:
        ast = JsParser(source).parse()
        model = build_semantic_model(ast)
        names = set()
        for node in ast.walk_in_order():
            if isinstance(node, JsIdentifier):
                binding = model.binding_of(node)
                if binding is not None and binding.exported:
                    names.add(node.name)
        return names

    def test_a_sourceless_export_list_marks_each_named_binding(self):
        self.assertEqual(self._exported_names('var a, b, c; export { a, b as q };'), {'a', 'b'})

    def test_an_exported_declaration_marks_what_destructuring_declares(self):
        self.assertEqual(self._exported_names('export var { p, q: r } = o;'), {'p', 'r'})

    def test_an_exported_function_and_class_declaration_mark_their_own_names(self):
        self.assertEqual(
            self._exported_names('export function f() {} export class k {}'),
            {'f', 'k'},
        )

    def test_export_default_marks_a_named_declaration_and_no_expression_binding(self):
        self.assertEqual(self._exported_names('export default function f() {}'), {'f'})
        self.assertEqual(self._exported_names('export default 1;'), set())

    def test_an_export_list_with_a_from_clause_marks_no_local_binding(self):
        self.assertEqual(self._exported_names("var a; export { a } from './m.js';"), set())

    def test_a_sourceless_export_list_still_records_one_read_of_the_named_binding(self):
        source = 'var a = 1; export { a }; use(a);'
        ast = JsParser(source).parse()
        model = build_semantic_model(ast)
        binding = model.binding_of(next(
            node for node in ast.walk_in_order()
            if isinstance(node, JsIdentifier) and node.name == 'a' and model.binding_of(node) is not None
        ))
        self.assertEqual(
            [JsSynthesizer().convert(read) for read in binding.reads],
            ['a', 'a'],
        )


#: In strict code a store into `undefined` throws because the language makes that property of the
#: global object read-only, and a store into `top` throws because a browser does.
WHETHER_THE_LAST_STATEMENT_CANNOT_THROW = {
    'var a = 1, b = "x", c = null, d = true;': True,
    'var f = function () {};': True,
    'var b; var a = b;': True,
    'var a = globalThis;': True,
    'var a = window;': False,
    'var a = q;': False,
    'let a = 1;': True,
    'var o = null; var {a} = o;': False,
    'var a; a = 1;': True,
    'var a, b; (a = 1, b = a);': True,
    'function f(p) { p = 1; }': True,
    'try {} catch (e) { e = 1; }': True,
    'const a = 1; a = 2;': False,
    'var undefined = 1;': True,
    '"use strict"; var undefined = 1;': False,
    'function f() { var undefined = 1; }': True,
    'var top; top = 1;': True,
    '"use strict"; var top; top = 1;': False,
    '"use strict"; function f() { var top; top = 1; }': True,
}

#: In sloppy code a store into the name of a function expression inside its own body is silently
#: ignored.
STATEMENTS_NO_RUN_OF_WHICH_CAN_THROW = (
    'let a; a = 1;',
    'a = 1;',
    'var f = function g() { g = 1; };',
    'var a; a += 1;',
    'var o = {}; o.p = 1;',
    'function f() {} f();',
    'var o = {}; with (o) { var a = 1; }',
)


def _last_statement_cannot_throw(source: str) -> bool:
    ast = JsParser(source).parse()
    model = build_semantic_model(ast)
    statements = [
        node for node in ast.walk_in_order()
        if isinstance(node, (JsVariableDeclaration, JsExpressionStatement))
    ]
    return model.statement_cannot_throw(statements[-1])


class TestWhichStatementsCannotThrow(TestBase):

    def test_each_statement_throws_or_not_as_the_language_says(self):
        rows = WHETHER_THE_LAST_STATEMENT_CANNOT_THROW
        self.assertEqual({source: _last_statement_cannot_throw(source) for source in rows}, rows)

    @opportunity
    def test_a_statement_no_run_of_which_can_throw_is_answered_as_one(self):
        rows = STATEMENTS_NO_RUN_OF_WHICH_CAN_THROW
        self.assertEqual(
            {source: _last_statement_cannot_throw(source) for source in rows},
            {source: True for source in rows},
        )


WHETHER_A_GLOBAL_THIS_AT_THE_THIS_REACHES_THE_HOST = {
    'this;': True,
    'function f() { this; }': True,
    'function f() { { let globalThis = 1; this; } }': False,
    'try {} catch (globalThis) { this; }': False,
    'function f(globalThis) { this; }': False,
    'globalThis = 1; this;': False,
    'function f(s) { eval(s); this; }': False,
    'function f() { this; } function g(s) { eval(s); }': True,
}

#: A `var` without an initializer at the top of a script declares a property the global object
#: already has and leaves its value alone.
A_GLOBAL_THIS_AT_THE_THIS_REACHING_THE_HOST_PAST_A_DECLARATION_OR_A_WITH = (
    'var globalThis; this;',
    'var o = {}; with (o) { this; }',
)


def _a_global_this_at_the_this_reaches_the_host(source: str) -> bool:
    ast = JsParser(source).parse()
    model = build_semantic_model(ast)
    this = next(node for node in ast.walk() if isinstance(node, JsThisExpression))
    return model.bare_name_reaches_the_host('globalThis', this)


class TestWhereABareNameReachesTheHost(TestBase):

    def test_a_global_this_written_at_each_this_reads_the_global_object_or_not(self):
        rows = WHETHER_A_GLOBAL_THIS_AT_THE_THIS_REACHES_THE_HOST
        self.assertEqual(
            {source: _a_global_this_at_the_this_reaches_the_host(source) for source in rows},
            rows,
        )

    @opportunity
    def test_a_declaration_or_a_with_leaving_global_this_alone_does_not_capture_it(self):
        rows = A_GLOBAL_THIS_AT_THE_THIS_REACHING_THE_HOST_PAST_A_DECLARATION_OR_A_WITH
        self.assertEqual(
            {source: _a_global_this_at_the_this_reaches_the_host(source) for source in rows},
            {source: True for source in rows},
        )


class TestTheElementsOfArgumentsHoldWhatTheCallsShownPass(TestBase):

    @staticmethod
    def _passed(source: str, position: int | None) -> tuple[list[str], bool]:
        ast = JsParser(source).parse()
        model = build_semantic_model(ast)
        function = next(node for node in ast.walk_in_order() if isinstance(node, JsFunctionDeclaration))
        values, complete = model.arguments_through_calls(function, position)
        return sorted(JsSynthesizer().convert(value) for value in values), complete

    def test_an_element_holds_what_every_call_shown_passes_at_its_position(self):
        source = 'function f() { return arguments[1]; } f(1, 2); f(3, 4);'
        self.assertEqual(self._passed(source, 1), (['2', '4'], True))

    def test_an_element_under_a_key_known_only_at_runtime_holds_what_the_calls_pass_anywhere(self):
        source = 'function f(k) { return arguments[k]; } f(1, 2); f(3, 4);'
        values, complete = self._passed(source, None)
        self.assertEqual(values, ['1', '2', '3', '4'])
        self.assertFalse(complete, 'the key may be callee, through which the function calls itself')

    def test_a_spread_hides_the_elements_from_its_position_on(self):
        source = 'function f() { return arguments[0]; } f(1, 2); f(3, ...rest);'
        self.assertEqual(self._passed(source, 0), (['1', '3'], True))
        values, complete = self._passed(source, 1)
        self.assertFalse(complete)
        self.assertIn('2', values)

    def test_a_call_that_may_come_another_way_leaves_the_elements_incomplete_with_the_shown_values(self):
        source = 'function f() { return arguments[1]; } f(1, 2); (0, f)(3, 4);'
        values, complete = self._passed(source, 1)
        self.assertFalse(complete)
        self.assertIn('2', values)


class TestTheValuesAParameterReceivesThroughTheCallsShown(TestBase):

    @staticmethod
    def _received(source: str, declared: tuple[str, ...] = ()) -> tuple[list[str], bool]:
        ast = JsParser(source).parse()
        model = build_semantic_model(ast, entrypoints=declared)
        parameter = next(
            node for node in ast.walk_in_order()
            if isinstance(node, JsIdentifier) and node.name == 'p' and model.binding_of(node) is not None
        )
        values, complete = model.values_through_calls(model.binding_of(parameter))
        return sorted(JsSynthesizer().convert(value) for value in values), complete

    def test_every_call_shown_gives_the_complete_list_of_what_the_calls_pass(self):
        for label, (source, expected) in {
            'two calls by name'              : ('function f(p) { return p; } f(1); f(2);', ['1', '2']),
            'a write of its own'             : ('function f(p) { p = 2; return p; } f(1);', ['1', '2']),
            'a call where it is written'     : ('(function (p) { return p; })(1);', ['1']),
            'a call through its own name'    : ('var f = function self(p, q) { if (!q) self(2, 1); return p; }; f(1);', ['1', '2']),
            'construction'                   : ('function f(p) { this.p = p; } new f(1); new f(2);', ['1', '2']),
            'a test of the name'             : ('function f(p) { return p; } if (typeof f === "function") f(1);', ['1']),
            'a default after it'             : ('function f(p, q = 0) { return p; } f(1); f(2);', ['1', '2']),
            'a rest parameter after it'      : ('function f(p, ...q) { return p; } f(1); f(2);', ['1', '2']),
            'a spread after its argument'    : ('function f(p, q) { return p; } f(1, ...[3]); f(2);', ['1', '2']),
            'its own default'                : ('function f(p = 3) { return p; } f(1); f();', ['1', '3']),
            'a class constructed by name'    : ('class C { constructor(p) { this.p = p; } } new C(1); new C(2);', ['1', '2']),
            'a subclass with no constructor' : ('class C { constructor(p) {} } class D extends C {} new C(1); new D(2);', ['1', '2']),
            'a super call'                   : (
                'class C { constructor(p) {} } class D extends C { constructor() { super(2); } } new C(1); new D();',
                ['1', '2'],
            ),
            'another parameter named caller' : ('function f(p, caller) { return p; } f(1); f(2);', ['1', '2']),
            'a name holding it'              : ('function f(p) { return p; } var g = f; g(1); f(2);', ['1', '2']),
            'a name assigned it'             : ('function f(p) { return p; } var g; g = f; g(1); f(2);', ['1', '2']),
            'a local name holding it'        : ('function f(p) { return p; } (function () { var g = f; g(1); })(); f(2);', ['1', '2']),
            'an alias of a name holding it'  : ('function f(p) { return p; } var g = f, h = g; h(1); g(2);', ['1', '2']),
            'a name holding an expression'   : ('var f = function (p) { return p; }; var g = f; g(1); f(2);', ['1', '2']),
            'a name holding it constructing' : ('function f(p) { this.p = p; } var g = f; new g(1); new f(2);', ['1', '2']),
            'the prototype of new.target'    : (
                'class B { constructor() { Object.setPrototypeOf(this, new.target.prototype); } }'
                ' class C extends B { constructor(p) { super(); } } new C(1); new C(2);',
                ['1', '2'],
            ),
        }.items():
            with self.subTest(label):
                self.assertEqual(self._received(source), (expected, True))

    def test_a_call_that_may_come_another_way_leaves_the_list_incomplete_with_the_shown_values(self):
        for label, source in {
            'a callback'                     : 'function f(p) { return p; } f(1); [2].forEach(f);',
            'a sequence'                     : 'function f(p) { return p; } f(1); (0, f)(2);',
            'an object method'               : 'function f(p) { return p; } f(1); var o = { f: f }; o.f(2);',
            'a spread'                       : 'function f(p) { return p; } f(1); f(...[2]);',
            'a tagged template'              : 'function f(p) { return p; } f(1); f`${2}`;',
            'Reflect.apply'                  : 'function f(p) { return p; } f(1); Reflect.apply(f, null, [2]);',
            'a method of the prototype'      : 'function f(p) { return p; } f(1); Object.prototype.f = f; [].f(2);',
            'arguments.callee'               : 'function f(p) { if (p === 1) arguments.callee(2); return p; } f(1);',
            'new.target'                     : 'function f(p) { if (p === 1 && new.target) new.target(2); return p; } new f(1);',
            'an instance constructor'        : 'function f(p) { return p; } var o = new f(1); o.constructor(2);',
            'caller'                         : 'function f(p) { if (p === 1) g(); return p; } function g() { g.caller(2); } f(1);',
            'another value under the name'   : 'var f = function (p) { return p; }; f(1); f = function (q) { return q; };',
            'a missing argument'             : 'function f(p) { return p; } f(1); f();',
            'reflection'                     : 'function f(p) { return p; } f(1); eval(s);',
            'Reflect.construct'              : 'class C { constructor(p) {} } new C(1); Reflect.construct(C, [2]);',
            'a static block'                 : 'class C { constructor(p) {} static { new this(2); } } new C(1);',
            'a decorator'                    : 'function d(C) { new C(2); } @d class C { constructor(p) {} } new C(1);',
            'a subclass handed on'           : (
                'class C { constructor(p) {} } class D extends C { constructor() { super(3); } } new C(1); f(D);'
            ),
            'a new of a constructor property' : (
                'class C { constructor(p) {} again() { return new this.constructor(2); } } new C(1);'
            ),
            'a new of new.target'            : (
                'class B { constructor() { if (!B.done) { B.done = 1; new new.target(2); } } }'
                ' class C extends B { constructor(p) { super(); } } new C(1);'
            ),
            'a subclass of a built-in'       : 'class C extends RegExp { constructor(p) { super(p); } } new C(1);',
            'a name holding it stored again' : 'function f(p) { return p; } var g = f; g = h; g(2); f(1);',
            'a name holding it handed on'    : 'function f(p) { return p; } var g = f; [2].forEach(g); f(1);',
            'a sequence stored into a name'  : 'function f(p) { return p; } var g = (0, f); g(2); f(1);',
            'a name holding a used store'    : 'function f(p) { return p; } var g, h = (g = f); g(2); f(1);',
            'a name holding it bound'        : 'function f(p) { return p; } var g = f; g.bind(null)(2); f(1);',
            'a name holding it reflected'    : 'function f(p) { return p; } (function () { var g = f; eval(s); })(); f(1);',
            'a name holding its table'       : 'var t = { call: function (p) { return p; } }; var u = t; u.call(2, 3); t.call(1);',
            'a method of it reading this'    : 'function f(p) { return p; } f.m = function () { return this(2); }; f(1); f.m();',
            'a method a name holds for it'   : 'function f(p) { return p; } var m = function () { return this(2); }; f.m = m; f(1); f.m();',
            'a method of it tagging a text'  : 'function f(p) { return p; } f.m = function () { return this(2); }; f(1); f.m``;',
            'a store under a run-time key'   : 'function f(p) { return p; } f[q] = function () { return this(2); }; f(1); f.m();',
            'a read under a run-time key'    : 'function f(p) { return p; } f(1); f[q](2);',
            'its prototype'                  : 'function f(p) { return p; } f(1); f.prototype.constructor(2);',
            'its prototype replaced'         : 'function f(p) { return p; } f.__proto__ = { get k() { return this(2); } }; f(1); f.k;',
            'its value'                      : 'function f(p) { return p; } f(1); f.valueOf()(2);',
            'a static getter of a class'     : 'class C { constructor(p) {} static get k() { return new this(2); } } new C(1); C.k;',
        }.items():
            with self.subTest(label):
                values, complete = self._received(source)
                self.assertFalse(complete)
                self.assertIn('1', values)

    @backlog
    def test_the_values_a_parameter_of_a_table_entry_receives_do_not_depend_on_which_is_asked_first(self):
        source = (
            'var t = { a: function (p) { return t[p](); }, b: function (q) { return t[q](); }, c: function () { return 1; } };'
            ' t.a(\'c\'); t.b(\'c\');'
        )

        def asked(order: tuple[str, ...]) -> dict[str, tuple[int, bool]]:
            ast = JsParser(source).parse()
            model = build_semantic_model(ast)
            named = {
                node.name: model.binding_of(node) for node in ast.walk_in_order()
                if isinstance(node, JsIdentifier) and node.name in order and model.binding_of(node) is not None
            }
            answers: dict[str, tuple[int, bool]] = {}
            for name in order:
                values, complete = model.values_through_calls(named[name])
                answers[name] = (len(values), complete)
            return answers

        self.assertEqual(asked(('p', 'q')), asked(('q', 'p')))

    def test_a_function_a_host_calls_through_a_name_holding_it_leaves_the_list_incomplete(self):
        values, complete = self._received('function f(p) { return p; } var install = f; f(1);', ('install',))
        self.assertFalse(complete)
        self.assertIn('1', values)

    def test_a_function_the_listed_global_object_holds_may_receive_values_no_call_shows(self):
        program = inspect.cleandoc("""
            var t = { k: function () { return RETURNED; } };
            function h(p) { return t[p](); }
            h('k');
            Object.keys(globalThis);
        """)
        for label, returned in {
            'a table entry returning a number': '1',
            'a table entry returning the Object intrinsic': 'Object',
        }.items():
            with self.subTest(label):
                values, complete = self._received(program.replace('RETURNED', returned))
                self.assertFalse(complete)
                self.assertIn("'k'", values)

    def test_a_function_a_host_calls_by_name_leaves_the_list_incomplete(self):
        values, complete = self._received('function install(p) { return p; } install(1);', ('install',))
        self.assertFalse(complete)
        self.assertIn('1', values)


class TestAFunctionReachedOnlyByTheCallsShown(TestBase):

    @staticmethod
    def _reached_only_by_calls(source: str) -> bool:
        ast = JsParser(source).parse()
        model = build_semantic_model(ast)
        function = next(node for node in ast.walk() if isinstance(node, JsFunctionDeclaration))
        return model.reached_only_by_shown_calls(function)

    def test_a_function_called_through_a_name_holding_it_is_reached_only_by_its_calls(self):
        self.assertTrue(self._reached_only_by_calls('function f(p) {} var g = f; g(1); f(2);'))

    def test_a_class_extending_a_name_holding_the_function_reads_its_properties(self):
        for source in (
            'function f(p) {} class D extends f {} f(1);',
            'function f(p) {} var g = f; class D extends g {} f(1);',
        ):
            with self.subTest(source=source):
                self.assertFalse(self._reached_only_by_calls(source))

    def test_a_function_whose_properties_the_program_reads_or_stores_is_reached_by_more_than_its_calls(self):
        for source in (
            'function f(p) {} f.k = 1; f(1);',
            'function f(p) {} f(1); f.k;',
            'function f(p) {} var g = f; g.k = 1; f(1);',
            'function f(p) {} f(1); f.length;',
        ):
            with self.subTest(source=source):
                self.assertFalse(self._reached_only_by_calls(source))


class TestAFunctionDeclaredInABlockHasTwoNames(TestBase):
    """
    Outside strict code a function declared in a block is bound in the block from the moment the
    block is entered, and evaluating the declaration copies that binding's value into a `var` of the
    same name in the enclosing function or script.
    """

    @staticmethod
    def _names(ast, name: str = 'f') -> list[JsIdentifier]:
        return [
            node for node in ast.walk_in_order()
            if isinstance(node, JsIdentifier) and node.name == name
        ]

    @staticmethod
    def _declaration(ast, name: str = 'f') -> JsFunctionDeclaration:
        return next(
            node for node in ast.walk_in_order()
            if isinstance(node, JsFunctionDeclaration)
            and isinstance(node.id, JsIdentifier)
            and node.id.name == name
        )

    def _block_binding(self, ast, model, name: str = 'f') -> Binding:
        declaration = self._declaration(ast, name)
        assert isinstance(declaration.id, JsIdentifier)
        binding = model.binding_of(declaration.id)
        assert binding is not None
        return binding

    def test_a_read_inside_the_block_reads_the_block_binding_and_one_after_it_the_variable(self):
        ast, model = _model('function g() { { f; function f() {} } f; }')
        inside, declared, after = self._names(ast)
        block = model.binding_of(declared)
        var = model.resolve(after)
        self.assertIs(model.resolve(inside), block)
        self.assertIs(block.scope.kind, ScopeKind.BLOCK)
        self.assertIsNot(var, block)
        self.assertTrue(var.scope.is_var_scope)

    def test_the_copy_is_one_record_both_bindings_list(self):
        ast, model = _model('{ function f() {} } f;')
        declaration = self._declaration(ast)
        block = self._block_binding(ast, model)
        var = model.resolve(self._names(ast)[-1])
        copy, = block.copies_made
        self.assertEqual(list(var.copies_received), [copy])
        self.assertIs(copy.declaration, declaration)
        self.assertIs(copy.block, block)
        self.assertIs(copy.var, var)

    def test_no_copy_is_made_where_the_language_makes_none(self):
        for label, source in {
            'strict code': '"use strict"; { function f() {} } typeof f;',
            'a let of the name around the block': 'let f = 1; { function f() {} } f;',
            'a generator': '{ function* f() {} } typeof f;',
        }.items():
            with self.subTest(label):
                ast, model = _model(source)
                self.assertEqual(list(self._block_binding(ast, model).copies_made), [])

    def test_the_copy_reads_the_block_binding_where_something_observes_the_variable(self):
        for source, observed in {
            '{ function f() {} } f;': True,
            '{ function f() {} } globalThis.f;': True,
            '{ function f() {} } with (o) { f; }': True,
            '{ function f() {} }': False,
            '{ function f() {} f(); }': False,
        }.items():
            with self.subTest(source):
                ast, model = _model(source)
                declaration = self._declaration(ast)
                block = self._block_binding(ast, model)
                self.assertEqual(any(read is declaration for read in block.reads), observed)

    def test_every_declaration_names_its_binding_or_a_copy_into_it(self):
        for source in [
            'var f = 1; { function f() {} } f;',
            'function g(c) { if (c) function f() {} return f; }',
            '{ function f() {} { function f() {} } } f;',
            '{ function f() {} function f() {} } f;',
            'let f = 1; { lab: function f() {} f; }',
            'function g() { var f; { function f() {} } { function f() {} } return f; }',
        ]:
            with self.subTest(source):
                _, model = _model(source)
                scopes = [model.root_scope]
                while scopes:
                    scope = scopes.pop()
                    scopes.extend(scope.children)
                    for binding in scope.bindings.values():
                        copied = {id(copy.declaration.id) for copy in binding.copies_received}
                        for declaration in binding.declarations:
                            self.assertTrue(
                                model.binding_of(declaration) is binding
                                or id(declaration) in copied
                            )

    def test_a_function_written_as_the_clause_of_an_if_is_bound_in_a_block_of_its_own(self):
        ast, model = _model('function g(c) { if (c) function f() {} return f; }')
        declaration = self._declaration(ast)
        block = self._block_binding(ast, model)
        copy, = block.copies_made
        self.assertIs(block.scope.kind, ScopeKind.BLOCK)
        self.assertIs(block.scope.node, declaration)
        self.assertIs(model.resolve(self._names(ast)[-1]), copy.var)

    def test_a_block_function_whose_own_body_is_strict_is_copied_where_the_code_around_it_is_not(self):
        for source in (
            "{ function f() { 'use strict'; return 1; } } f();",
            "function g() { { function f() { 'use strict'; return 1; } } return f(); }",
        ):
            with self.subTest(source):
                ast, model = _model(source)
                copy, = self._block_binding(ast, model).copies_made
                self.assertIs(model.resolve(self._names(ast)[-1]), copy.var)

    def test_a_function_written_as_the_clause_of_an_if_stands_in_its_block(self):
        ast, model = _model('function g(c) { if (c) function f() {} return f; }')
        declaration = self._declaration(ast)
        block = self._block_binding(ast, model)
        self.assertIs(model.scope_of(declaration), block.scope)
        self.assertIs(model.lookup('f', model.scope_of(declaration)), block)

    def test_a_name_is_shadowed_at_the_name_of_a_block_function_only_if_it_is_that_name(self):
        ast, model = _model('function g() { { function f() {} } }')
        declared = self._names(ast)[0]
        self.assertTrue(model.is_shadowed('f', declared, model.root_scope))
        self.assertFalse(model.is_shadowed('x', declared, model.root_scope))

    def test_a_labelled_function_whose_copy_a_let_stops_is_bound_in_its_block(self):
        ast, model = _model('let f = 1; { lab: function f() {} f; }')
        _, declared, inside = self._names(ast)
        block = model.binding_of(declared)
        self.assertIsNotNone(block)
        self.assertIs(model.resolve(inside), block)

    def test_the_variable_is_a_name_of_the_function_only_where_the_copy_is_observed(self):
        ast, model = _model('{ function f() {} f(); } f();')
        declaration = self._declaration(ast)
        block = self._block_binding(ast, model)
        _, inside, after = self._names(ast)
        names = model.function_names(declaration)
        assert names is not None
        self.assertEqual(names.bindings, (block, model.resolve(after)))
        self.assertEqual(list(names.reads_of(block)), [inside])
        ast, model = _model('{ function f() {} f(); }')
        names = model.function_names(self._declaration(ast))
        assert names is not None
        self.assertEqual(names.bindings, (self._block_binding(ast, model),))

    def test_the_copy_stores_the_function_only_where_the_block_name_is_only_called(self):
        for source, stores in {
            '{ function f() {} f(); } f;': True,
            '{ function f() {} new f(); } f;': True,
            '{ f = 1; function f() {} } f;': False,
            '{ function f() {} g(f); } f;': False,
            '{ function f() {} f.p = 1; } f;': False,
            '{ function f() {} function f() {} } f;': False,
        }.items():
            with self.subTest(source):
                ast, model = _model(source)
                copy = self._block_binding(ast, model).copies_made[0]
                self.assertEqual(model.copy_stores_the_function(copy), stores)

    def test_the_copy_of_a_function_named_arguments_lands_where_the_body_reads_the_name(self):
        for source in (
            'function g() { { function arguments() {} } return typeof arguments; }',
            'var g = function arguments() { { function arguments() {} } return typeof arguments; };',
            'function g(a = 1) { var arguments; { function arguments() {} } return typeof arguments; }',
            'function g(a = 1) { { function arguments() {} } var arguments; return typeof arguments; }',
        ):
            with self.subTest(source):
                ast, model = _model(source)
                *_, read = self._names(ast, 'arguments')
                declaration = self._declaration(ast, 'arguments')
                copy, = self._block_binding(ast, model, 'arguments').copies_made
                self.assertIs(copy.var, model.resolve(read))
                self.assertIn(declaration.id, copy.var.declarations)

    def test_a_function_named_arguments_declared_directly_in_a_body_is_no_copy(self):
        for source in (
            'function g() { function arguments() {} return typeof arguments; }',
            'function g() { lab: function arguments() {} return typeof arguments; }',
            'function g(a = 1) { function arguments() {} return typeof arguments; }',
        ):
            for kind in (FileKind.script, FileKind.commonjs, FileKind.commonjs_or_es_module):
                with self.subTest(source=source, kind=kind.name):
                    ast = JsParser(source).parse()
                    model = build_semantic_model(ast, file_kind=kind)
                    declaration = self._declaration(ast, 'arguments')
                    assert isinstance(declaration.id, JsIdentifier)
                    binding = model.binding_of(declaration.id)
                    assert binding is not None
                    self.assertEqual(list(binding.declarations), [declaration.id])
                    self.assertEqual([*binding.copies_made, *binding.copies_received], [])
                    self.assertFalse(binding.may_be_absent)


def _function_named_f(ast: Node) -> JsFunctionDeclaration:
    return next(
        node for node in ast.walk_in_order()
        if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == 'f'
    )


class TestWhatReachesAFunctionWithoutItsName(TestBase):

    @staticmethod
    def _reached(source: str) -> bool:
        ast = JsParser(source).parse()
        return build_semantic_model(ast).reached_without_its_name(_function_named_f(ast))

    def test_each_channel_reaches_the_function(self):
        for label, source in {
            'caller'                     : 'function g() { return g.caller; } function f() { g(); }',
            'caller under a string key'  : 'function g() { return g["caller"]; } function f() { g(); }',
            'arguments.callee'           : 'function f(n) { if (n) arguments.callee(0); }',
            'a name holding arguments'   : 'function f(n) { var a = arguments; if (n) a.callee(0); }',
            'arguments handed on'        : 'function f() { g(arguments); }',
            'new.target'                 : 'function f() { if (new.target) new new.target(); }',
            'new.target in an arrow'     : 'function f() { var make = () => new new.target(); if (new.target) make(); }',
        }.items():
            with self.subTest(label):
                self.assertTrue(self._reached(source))

    def test_a_function_reached_by_its_name_alone_is_not(self):
        for label, source in {
            'a call by name'                    : 'function f(n) { if (n) f(0); } f(1);',
            'an element of arguments'           : 'function f() { return arguments[0]; }',
            'the length of arguments'           : 'function f() { return arguments.length; }',
            'a parameter named caller'          : 'function f(caller) { return caller; }',
            'a strict body handing on arguments': 'function f() { "use strict"; g(arguments); }',
            'a strict body reading callee'      : 'function f() { "use strict"; return arguments.callee; }',
            'the new.target of a function in it': 'function f() { function g() { return new.target; } g(); }',
        }.items():
            with self.subTest(label):
                self.assertFalse(self._reached(source))


class TestWhatCodeOutsideTheFileReaches(TestBase):

    @staticmethod
    def _answers(source: str, kind: FileKind, declared: tuple[str, ...]) -> tuple[bool, bool, bool]:
        ast = JsParser(source).parse()
        model = build_semantic_model(ast, file_kind=kind, entrypoints=declared)
        function = _function_named_f(ast)
        assert function.id is not None
        binding = model.binding_of(function.id)
        assert binding is not None
        return (
            model.named_by_the_host(binding),
            model.reached_from_outside(binding),
            model.callable_from_outside(function),
        )

    def test_who_reaches_the_function_of_each_file(self):
        script = FileKind.script
        commonjs = FileKind.commonjs
        module = FileKind.es_module
        for label, (source, kind, declared, expected) in {
            'a script declaring the name': (
                'function f() {} f();', script, ('f',), (True, True, True)
            ),
            'a CommonJS file declaring the name': (
                'function f() {} f();', commonjs, ('f',), (False, False, False)
            ),
            'a script not declaring the name': (
                'function f() {} f();', script, (), (False, False, False)
            ),
            'a library': (
                'function f() {} function g() {}', script, (), (False, True, False)
            ),
            'a library declaring the name': (
                'function f() {} function g() {}', script, ('f',), (True, True, True)
            ),
            'a library read as CommonJS': (
                'function f() {} function g() {}', commonjs, (), (False, False, False)
            ),
            'a block declaring the name Annex B copies': (
                '{ function f() {} } f();', script, ('f',), (True, True, True)
            ),
            'a nested function of the name': (
                'function o() { function f() {} f(); } o();', script, ('f',), (False, False, False)
            ),
            'an export of a module in an import cycle': (
                'import "./b.mjs"; export function f() {}', module, (), (False, False, True)
            ),
            'an export of a module that imports nothing': (
                'export function f() {}', module, (), (False, False, False)
            ),
        }.items():
            with self.subTest(label):
                self.assertEqual(self._answers(source, kind, declared), expected)

    def test_a_name_code_outside_the_file_reaches_is_reached_where_no_read_stands(self):
        for label, (source, kind, declared, expected) in {
            'a script declaring the name'       : ('function f() {} f();', FileKind.script, ('f',), True),
            'a CommonJS file declaring the name': ('function f() {} f();', FileKind.commonjs, ('f',), False),
            'a script not declaring the name'   : ('function f() {} f();', FileKind.script, (), False),
            'a library'                         : ('function f() {} function g() {}', FileKind.script, (), True),
            'an export'                         : ('export function f() {}', FileKind.es_module, (), True),
        }.items():
            with self.subTest(label):
                ast = JsParser(source).parse()
                model = build_semantic_model(ast, file_kind=kind, entrypoints=declared)
                function = _function_named_f(ast)
                assert function.id is not None
                binding = model.binding_of(function.id)
                assert binding is not None
                self.assertEqual(model.reached_without_a_read(binding), expected)


class TestWhatSeesABindingWithoutItsName(TestBase):

    @staticmethod
    def _answers(source: str, name: str) -> tuple[bool, bool]:
        ast = JsParser(source).parse()
        model = build_semantic_model(ast)
        binding = next(
            binding for binding in (model.binding_of(node) for node in ast.walk_in_order() if isinstance(node, JsIdentifier))
            if binding is not None and binding.name == name
        )
        return model.seen_without_its_name(binding), model.reached_without_a_read(binding)

    def test_each_use_that_sees_the_binding_without_spelling_it(self):
        for label, (source, name, expected) in {
            'a read by its name'               : ('var q = 1; console.log(q);', 'q', (False, False)),
            'a read through globalThis'        : ('var q = 1; console.log(globalThis.q);', 'q', (True, False)),
            'a read through arguments'         : ('function f(a) { return arguments[0]; } f(1);', 'a', (True, False)),
            'a listing of the global object'   : ('var q = 1; Object.keys(globalThis); console.log(q);', 'q', (True, False)),
            'an in test naming it'             : ("var q = 1; var r = 2; console.log('q' in globalThis, q + r);", 'q', (True, False)),
            'an in test naming another'        : ("var q = 1; var r = 2; console.log('q' in globalThis, q + r);", 'r', (False, False)),
            'a for-in over the global object'  : ('var q = 1; for (var k in globalThis) {} console.log(q);', 'q', (True, False)),
            'a listing beside a lexical'       : ('let q = 1; Object.keys(globalThis); console.log(q);', 'q', (False, False)),
        }.items():
            with self.subTest(label):
                self.assertEqual(self._answers(source, name), expected)


WHETHER_THE_ONE_DECLARATION_OF_A_BINDING_HOLDS_A_VALUE = {
    'var b = 1;': True,
    'var b, b = 1;': False,
    'var b = 1; b = 2;': True,
    'for (var b = 1 in {});': False,
    'for (var b of []);': False,
    'try { throw 0; } catch (b) { var b = 1; }': False,
    'with ({}) { var b = 1; }': False,
}


def _the_one_declaration_holds_a_value(source: str) -> bool:
    ast = JsParser(source).parse()
    model = build_semantic_model(ast)
    declarator = next(
        node for node in ast.walk_in_order()
        if isinstance(node, JsVariableDeclarator) and isinstance(node.id, JsIdentifier)
    )
    return model.declared_value(model.binding_of(declarator.id)) is not None


class TestTheValueOfTheOneDeclarationABindingHas(TestBase):

    def test_each_declaration_holds_a_value_or_none_as_the_store_model_says(self):
        rows = WHETHER_THE_ONE_DECLARATION_OF_A_BINDING_HOLDS_A_VALUE
        self.assertEqual(
            {source: _the_one_declaration_holds_a_value(source) for source in rows},
            rows,
        )


class TestTheStoreOfAVarUnderACatchOfItsName(TestBase):

    def test_it_lands_in_the_catch_parameter_whatever_else_declares_the_name(self):
        for label, source in {
            'nothing else'          : 'try { throw 0; } catch (e) { var e = 1; }',
            'a function'            : 'function e() {} try { throw 0; } catch (e) { var e = 1; }',
            'a function in a block' : 'if (0) { function e() {} } try { throw 0; } catch (e) { var e = 1; }',
            'a parameter'           : 'function f(e) { try { throw 0; } catch (e) { var e = 1; } }',
        }.items():
            with self.subTest(label):
                ast = JsParser(source).parse()
                model = build_semantic_model(ast)
                declarator = next(node for node in ast.walk_in_order() if isinstance(node, JsVariableDeclarator))
                assert isinstance(declarator.id, JsIdentifier)
                self.assertTrue(model.stores_elsewhere(declarator.id))


class TestNoReaderCanChangeTheRecordsOfAModel(TestBase):

    def test_no_container_a_scope_or_a_binding_holds_can_be_changed(self):
        _, model = _model(inspect.cleandoc("""
            var a = 1, o = globalThis;
            function f(p) {
                { function g() { return arguments[0]; } }
                try { throw 0; } catch (e) { var e = 2; }
                with (o) { a = p; }
                return g(a) + o.q;
            }
            f(a);
        """))
        changeable = []
        pending = [model.root_scope]
        while pending:
            scope = pending.pop()
            pending.extend(scope.children)
            for record in (scope, *scope.bindings.values()):
                for name, value in vars(record).items():
                    if isinstance(value, (MutableSequence, MutableMapping, MutableSet)):
                        changeable.append(F'{type(record).__name__}.{name}')
        self.assertEqual(sorted(set(changeable)), [])

    def test_no_container_a_piece_of_the_model_holds_can_be_changed(self):
        _, model = _model(inspect.cleandoc("""
            let f = 1;
            { function f() {} }
            function h() { { function g() { return 1; } } return g; }
        """))
        changeable = []
        for piece in model.pieces.values():
            for name, value in vars(piece).items():
                if isinstance(value, (MutableSequence, MutableMapping, MutableSet)):
                    changeable.append(F'{type(piece).__name__}.{name}')
        self.assertEqual(sorted(set(changeable)), [])


class TestWhatAModelListsAroundANestedFunctionIsInSourceOrder(TestBase):

    _NESTED = 'function f() { %s; function g() { %s; } %s; }'

    def test_the_reads_of_a_name_before_in_and_after_a_nested_function(self):
        ast, model = _model('var x; ' + self._NESTED % ('x', 'x', 'x'))
        reads = [node for node in ast.walk_in_order() if isinstance(node, JsIdentifier) and node.name == 'x'][1:]
        self.assertEqual(list(model.root_scope.bindings['x'].reads), reads)

    def test_the_writes_through_the_global_object_before_in_and_after_a_nested_function(self):
        ast, model = _model('var v; ' + self._NESTED % ('globalThis.v = 1', 'globalThis.v = 2', 'globalThis.v = 3'))
        writes = [node for node in ast.walk_in_order() if isinstance(node, JsMemberExpression)]
        self.assertEqual(list(model.root_scope.bindings['v'].writes), writes)

    def test_the_globals_written_through_the_global_object_before_in_and_after_a_nested_function(self):
        _, model = _model(self._NESTED % ('globalThis.a = 1', 'globalThis.b = 1', 'globalThis.c = 1'))
        created = [name for name, binding in model.root_scope.bindings.items() if binding.kind is BindingKind.IMPLICIT_GLOBAL]
        self.assertEqual(created, ['a', 'b', 'c'])

    def test_the_reads_through_arguments_before_in_and_after_a_nested_arrow(self):
        ast, model = _model('function f(a) { arguments[0]; (() => arguments[0])(); arguments[0]; }')
        reads = [node for node in ast.walk_in_order() if isinstance(node, JsMemberExpression)]
        parameter = next(node for node in ast.walk_in_order() if isinstance(node, JsIdentifier) and node.name == 'a')
        binding = model.binding_of(parameter)
        assert binding is not None
        self.assertEqual(list(binding.reads), reads)

    def test_the_direct_eval_calls_before_in_and_after_a_nested_function(self):
        ast, model = _model('function f(s) { var a; eval(s); function g() { eval(s); } eval(s); }')
        calls = [node for node in ast.walk_in_order() if isinstance(node, JsCallExpression)]
        local = next(node for node in ast.walk_in_order() if isinstance(node, JsIdentifier) and node.name == 'a')
        binding = model.binding_of(local)
        assert binding is not None
        self.assertEqual(model.reflection_surface_sites(binding), calls)

    def test_the_reflection_surfaces_before_in_and_after_a_nested_function(self):
        ast, model = _model(self._NESTED % ('eval', 'eval', 'eval'))
        reads = [node for node in ast.walk_in_order() if isinstance(node, JsIdentifier) and node.name == 'eval']
        self.assertEqual(model.opaque_reflection_sites(), reads)

    def test_the_writes_under_a_runtime_key_through_the_global_object_before_in_and_after_a_nested_function(self):
        ast, model = _model(self._NESTED % ('globalThis[k] = 1', 'globalThis[k] = 2', 'globalThis[k] = 3'))
        writes = [node for node in ast.walk_in_order() if isinstance(node, JsMemberExpression)]
        self.assertEqual(model.opaque_global_write_sites(), writes)

    def test_the_loads_of_code_before_in_and_after_a_nested_function(self):
        ast = JsParser(self._NESTED % ('require(\'a\')', 'require(\'b\')', 'require(\'c\')')).parse()
        model = build_semantic_model(ast, file_kind=FileKind.commonjs)
        calls = [node for node in ast.walk_in_order() if isinstance(node, JsCallExpression)]
        self.assertEqual(model.code_load_sites(), calls)


def _the_first(kind: type[Node]) -> Callable[[Node], Node]:
    return lambda ast: next(node for node in ast.walk_in_order() if isinstance(node, kind))


def _the_keys_x_is_read_at(references: list) -> list[str]:
    keys = []
    for reference in references:
        member = reference.parent
        if isinstance(member, JsMemberExpression) and isinstance(member.property, JsIdentifier):
            keys.append(member.property.name)
    return keys


_X_READ_IN_FUNCTIONS_NESTED_IN_OTHERS = {
    'a function nested in the function left out': (
        'var x; function g() { return function () { return x.left; }; } function f() { return x.kept; }',
        _the_first(JsFunctionDeclaration),
        ['kept'],
    ),
    'a function nested in a function beside the code left out': (
        'var x; function g() { return function () { return x.kept; }; } function f() { return x.left; }',
        lambda ast: _function_named_f(ast).body,
        ['kept'],
    ),
    'a function nested in a function in the statement left out': (
        'var x; if (x.left) { (function () { return function () { return x.left; }; })(); } x.kept;',
        _the_first(JsIfStatement),
        ['kept'],
    ),
    'a method of an object a method of the object left out returns': (
        'var x; var o = {m: function () { return {n: function () { return x.left; }}; }, k: x.left}; x.kept;',
        _the_first(JsObjectExpression),
        ['kept'],
    ),
    'a function nested in a method of an object beside the object left out': (
        'var x; var o = {k: x.left}; var p = {m: function () { return function () { return x.kept; }; }};',
        _the_first(JsObjectExpression),
        ['kept'],
    ),
    'a static block and an arrow in a method of the class left out': (
        'var x; class C { static { (function () { return x.left; })(); } m() { return () => x.left; } } x.kept;',
        _the_first(JsClassDeclaration),
        ['kept'],
    ),
    'the program left out': (
        'var x; function g() { return function () { return x.left; }; } x.left;',
        lambda ast: ast,
        [],
    ),
}

_X_READ_IN_THE_KEY_OF_A_FIELD = {
    'the field whose key reads it': (
        'var x; class C { [x.left] = 1; m() { return x.kept; } }',
        _the_first(JsPropertyDefinition),
        ['kept'],
    ),
    'the field whose decorator reads it': (
        'var x; class C { @(x.left) f = 1; m() { return x.kept; } }',
        _the_first(JsPropertyDefinition),
        ['kept'],
    ),
    'a call in the key of a field, reading it in a function': (
        'var x; class C { [(() => x.left)()] = 1; m() { return x.kept; } }',
        _the_first(JsCallExpression),
        ['kept'],
    ),
    'a field of a class in the key of another field': (
        'var x; class C { [class { [x.left] = x.left; }] = 1; y = x.kept; }',
        _the_first(JsClassExpression),
        ['kept'],
    ),
}


class TestWhichReferencesStandOutsideTheCodeLeftOut(TestBase):

    def test_the_references_outside_are_those_no_code_left_out_holds(self):
        for label, (source, left_out, outside) in _X_READ_IN_FUNCTIONS_NESTED_IN_OTHERS.items():
            with self.subTest(label=label):
                ast, model = _model(source)
                references = model.references(model.root_scope.bindings['x'], exclude=left_out(ast))
                self.assertEqual(_the_keys_x_is_read_at(references), outside)

    def test_the_references_a_with_statement_resolves_outside_are_those_no_code_left_out_holds(self):
        ast, model = _model(
            'var x; with (o) { (function () { return function () { return x.left; }; })(); } with (o) { x.kept; }'
        )
        references = model.dynamic_references(model.root_scope.bindings['x'], exclude=_the_first(JsWithStatement)(ast))
        self.assertEqual(_the_keys_x_is_read_at(references), ['kept'])

    def test_the_references_outside_a_field_or_code_in_the_key_of_one_are_those_no_code_left_out_holds(self):
        for label, (source, left_out, outside) in _X_READ_IN_THE_KEY_OF_A_FIELD.items():
            with self.subTest(label=label):
                ast, model = _model(source)
                references = model.references(model.root_scope.bindings['x'], exclude=left_out(ast))
                self.assertEqual(_the_keys_x_is_read_at(references), outside)


_FUNCTIONS_DECLARED_IN_BLOCKS = (
    'function f() { { function g() {} } }',
    'function f() { if (x) { function g() {} } }',
    'function f() { let g; { function g() {} } }',
    'function f(g) { { function g() {} } }',
    'function f() { { let g; { function g() {} } } }',
    'function f() { { function arguments() {} } }',
    'var f = () => { { function arguments() {} } };',
    'function f() { { function* g() {} } }',
    'function f() { { async function g() {} } }',
    'function f() { "use strict"; { function g() {} } }',
    'class C { static { { function g() {} } } }',
    '{ function g() {} }',
    'let g; { function g() {} }',
    'if (x) { function g() {} } else { function g() {} }',
    'try {} catch (g) { { function g() {} } }',
    'try {} catch ({g}) { { function g() {} } }',
    'switch (x) { case 1: function g() {} }',
    'function f() { function g() {} }',
    'function f(g) { function g() {} }',
    'function f() { if (x) function g() {} }',
    'function f() { l: { function g() {} } }',
    'if (x) function g() {}',
    'let g = 0; { if (false) { function g() {} } }',
    'class g {} { function g() {} }',
)


class TestTheVarAFunctionDeclaredInABlockNamesIsReadOffTheCopyTheModelMade(TestBase):

    def test_the_model_answers_what_the_climb_over_the_code_around_answers(self):
        for kind in (FileKind.script, FileKind.commonjs, FileKind.commonjs_or_es_module, FileKind.es_module):
            for source in _FUNCTIONS_DECLARED_IN_BLOCKS:
                ast = JsParser(source).parse()
                model = build_semantic_model(ast, file_kind=kind)
                for node in ast.walk():
                    if isinstance(node, JsFunctionDeclaration):
                        with self.subTest(kind=kind.name, source=source):
                            self.assertIs(model.annex_b_var_home_of(node), annex_b_var_home(node, kind))
