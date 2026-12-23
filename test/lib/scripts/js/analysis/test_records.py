from __future__ import annotations

import dataclasses
import gc
import inspect
import weakref

from types import MappingProxyType
from unittest import mock

from test import TestBase, backlog, lines_executed, skipped_without_pin
from test.lib.scripts.js import recordcheck
from test.lib.scripts.js.recordcheck import UnreportedRecordChange
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import Node, _remove_from_parent, _replace_in_parent, set_child, set_child_list, set_value
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.changes import ModelChange, RecordChange, RecordGroup
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.owners import EVERY_OWNER, Owners
from refinery.lib.scripts.js.analysis.records import (
    RecordState,
    ReferenceTest,
    update_records,
)
from refinery.lib.scripts.js.model import (
    JsAssignmentExpression,
    JsBlockStatement,
    JsCallExpression,
    JsConditionalExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsIdentifier,
    JsNumericLiteral,
    JsScript,
    JsStringLiteral,
    JsThisExpression,
    JsVariableDeclarator,
    JsWithStatement,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.modelcache import ChangeSet, ModelCacheBase


def _parse(source: str) -> JsScript:
    return JsParser(inspect.cleandoc(source)).parse()


def _statement(source: str) -> Node:
    return JsParser(source).parse().body[0]


def _function(root: Node, name: str) -> JsFunctionDeclaration:
    for node in root.walk():
        if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name:
            return node
    raise LookupError(name)


def _body(root: Node, name: str) -> JsBlockStatement:
    body = _function(root, name).body
    assert body is not None
    return body


def _prepend(body: JsBlockStatement | JsScript, source: str) -> None:
    set_child_list(body, 'body', [_statement(source), *body.body])


def _names(root: Node, name: str) -> list[JsIdentifier]:
    return [node for node in root.walk_in_order() if isinstance(node, JsIdentifier) and node.name == name]


def _bound(model: SemanticModel, name: str) -> Binding:
    binding = model.root_scope.bindings.get(name)
    assert binding is not None
    return binding


def _declared(model: SemanticModel, name: str) -> Binding:
    binding = model.binding_of(_names(model.root, name)[0])
    assert binding is not None
    return binding


def _groups(cache: ModelCache, binding: Binding) -> RecordGroup:
    return cache.binding_records.change.groups.get(binding, RecordGroup(0))


class TestTheBuiltInNamesAVariableMayHold(KeptAnalysisTest):

    def test_an_alias_of_an_alias_holds_the_name_its_source_is_assigned_in_another_function(self):
        ast = _parse('''
            var m = 0;
            var n = m;
            function k() { return 1; }
        ''')
        cache = ModelCache(ast)
        self.assertEqual(cache.binding_records.names_of(_bound(cache.model, 'n')), frozenset())
        _prepend(_body(ast, 'k'), 'm = Math;')
        n = _bound(cache.model, 'n')
        self.assertEqual(cache.binding_records.names_of(n), {'Math'})
        self.assertIn(RecordGroup.NAMES, _groups(cache, n))

    def test_a_name_given_a_built_in_through_parentheses_holds_its_name(self):
        for source in ('var m; (m) = Math;', 'var m; ((m)) = Math;'):
            with self.subTest(source=source):
                cache = ModelCache(_parse(source))
                self.assertEqual(cache.binding_records.names_of(_bound(cache.model, 'm')), {'Math'})

    def test_a_built_in_renamed_in_the_value_of_an_alias_reports_its_names_and_not_its_values(self):
        ast = _parse('''
            var m = Math;
            var n = m;
        ''')
        cache = ModelCache(ast)
        cache.binding_records
        set_value(_names(ast, 'Math')[0], 'name', 'JSON')
        groups = _groups(cache, _bound(cache.model, 'n'))
        self.assertIn(RecordGroup.NAMES, groups)
        self.assertNotIn(RecordGroup.VALUES, groups)

    def test_the_first_link_of_an_alias_chain_given_another_built_in_gives_the_chain_its_name(self):
        ast = _parse('''
            var m = Math;
            var n = m;
        ''')
        cache = ModelCache(ast)
        self.assertEqual(cache.binding_records.names_of(_bound(cache.model, 'n')), {'Math'})
        set_value(_names(ast, 'Math')[0], 'name', 'JSON')
        self.assertEqual(cache.binding_records.names_of(_bound(cache.model, 'n')), {'JSON'})

    def test_two_aliases_of_each_other_lose_the_name_one_of_them_was_given(self):
        ast = _parse('''
            var a = b;
            var b = a;
            function f() { b = Math; }
        ''')
        cache = ModelCache(ast)
        self.assertEqual(cache.binding_records.names_of(_bound(cache.model, 'a')), {'Math'})
        set_child_list(_body(ast, 'f'), 'body', [])
        model = cache.model
        self.assertEqual(cache.binding_records.names_of(_bound(model, 'a')), frozenset())
        self.assertEqual(cache.binding_records.names_of(_bound(model, 'b')), frozenset())

    def test_an_alias_whose_source_resolves_to_an_outer_name_once_a_var_is_dropped_holds_its_name(self):
        ast = _parse('''
            var m = Math;
            function g() {
              var m = 0;
              function f() { var n = m; n.floor = 1; }
              f();
            }
            g();
        ''')
        cache = ModelCache(ast)
        self.assertEqual(cache.binding_records.names_of(_declared(cache.model, 'n')), frozenset())
        _remove_from_parent(_body(ast, 'g').body[0])
        self.assertEqual(cache.binding_records.names_of(_declared(cache.model, 'n')), {'Math'})

    def test_caches_under_other_options_are_served_the_names_their_models_hold(self):
        ast = _parse('var r = require;')
        script = ModelCache(ast)
        commonjs = ModelCache(ast, DeobfuscationOptions(execution=ExecutionModel.commonjs))
        self.assertEqual(script.binding_records.names_of(_bound(script.model, 'r')), {'require'})
        self.assertEqual(commonjs.binding_records.names_of(_bound(commonjs.model, 'r')), frozenset())

    def test_a_second_cache_over_the_same_tree_is_served_the_names_after_an_edit(self):
        ast = _parse('''
            var m = Math;
            var n = m;
            function k() { return 1; }
        ''')
        ModelCache(ast).binding_records
        _prepend(_body(ast, 'k'), 'm = JSON;')
        cache = ModelCache(ast)
        self.assertEqual(cache.binding_records.names_of(_bound(cache.model, 'n')), {'Math', 'JSON'})

    def test_an_alias_in_a_function_moved_out_of_a_with_statement_holds_the_name_its_source_holds(self):
        ast = _parse('''
            var m = Math;
            with (o) {
              var f = function () { var x = m; return x; };
            }
        ''')
        cache = ModelCache(ast)
        cache.binding_records
        declaration, statement = ast.body
        assert isinstance(statement, JsWithStatement) and isinstance(statement.body, JsBlockStatement)
        moved, = statement.body.body
        set_child_list(statement.body, 'body', [])
        set_child_list(ast, 'body', [declaration, moved, statement])
        self.assertEqual(cache.binding_records.names_of(_declared(cache.model, 'x')), {'Math'})


class TestWhetherAVariableMayHoldABuiltInObjectNoNameLeadsTo(KeptAnalysisTest):

    def test_aliases_one_and_two_names_away_from_a_value_that_becomes_one_may_hold_one(self):
        ast = _parse('''
            var m = 0;
            var n = m;
            var q = n;
            function k() { return 1; }
        ''')
        cache = ModelCache(ast)
        for name in 'nq':
            self.assertFalse(cache.binding_records.may_hold_unattributed(_bound(cache.model, name)))
        _prepend(_body(ast, 'k'), 'm = [].constructor;')
        for name in 'nq':
            binding = _bound(cache.model, name)
            with self.subTest(name=name):
                self.assertTrue(cache.binding_records.may_hold_unattributed(binding))
                self.assertIn(RecordGroup.UNATTRIBUTED, _groups(cache, binding))

    def test_an_alias_of_a_value_that_stops_being_one_no_longer_may_hold_one(self):
        ast = _parse('''
            var m = 0;
            var n = m;
            function k() { m = [].constructor; }
        ''')
        cache = ModelCache(ast)
        self.assertTrue(cache.binding_records.may_hold_unattributed(_bound(cache.model, 'n')))
        set_child_list(_body(ast, 'k'), 'body', [])
        n = _bound(cache.model, 'n')
        self.assertFalse(cache.binding_records.may_hold_unattributed(n))
        self.assertIn(RecordGroup.UNATTRIBUTED, _groups(cache, n))

    def test_two_variables_holding_each_other_lose_one_that_one_of_them_was_given(self):
        ast = _parse('''
            var a = b;
            var b = a;
            function f() { b = [].constructor; }
        ''')
        cache = ModelCache(ast)
        self.assertTrue(cache.binding_records.may_hold_unattributed(_bound(cache.model, 'a')))
        set_child_list(_body(ast, 'f'), 'body', [])
        model = cache.model
        self.assertFalse(cache.binding_records.may_hold_unattributed(_bound(model, 'a')))
        self.assertFalse(cache.binding_records.may_hold_unattributed(_bound(model, 'b')))

    def test_a_variable_destructured_under_a_key_renamed_to_one_a_built_in_supplies_may_hold_one(self):
        ast = _parse('''
            var {k: s} = '';
            var n = s;
        ''')
        cache = ModelCache(ast)
        self.assertFalse(cache.binding_records.may_hold_unattributed(_bound(cache.model, 'n')))
        set_value(_names(ast, 'k')[0], 'name', 'constructor')
        self.assertTrue(cache.binding_records.may_hold_unattributed(_bound(cache.model, 'n')))

    def test_an_edit_inside_an_initializer_that_leaves_the_answer_alone_reports_neither_it_nor_names(self):
        ast = _parse('''
            var m = [].constructor || h(x);
            var n = m;
        ''')
        cache = ModelCache(ast)
        cache.binding_records
        set_value(_names(ast, 'x')[0], 'name', 'y')
        model = cache.model
        self.assertTrue(cache.binding_records.may_hold_unattributed(_bound(model, 'm')))
        for name in 'mn':
            with self.subTest(name=name):
                groups = _groups(cache, _bound(model, name))
                self.assertNotIn(RecordGroup.UNATTRIBUTED, groups)
                self.assertNotIn(RecordGroup.NAMES, groups)

    def test_the_reports_of_two_updates_read_together_name_what_each_of_them_changed(self):
        ast = _parse('''
            var m = 0;
            var n = m;
            var p = 0;
            var q = p;
            function k() { return 1; }
            function j() { return 2; }
        ''')
        cache = ModelCache(ast)
        first = cache.binding_records.change
        _prepend(_body(ast, 'k'), 'm = Math;')
        cache.binding_records
        _prepend(_body(ast, 'j'), 'p = [].constructor;')
        cache.binding_records
        model = cache.model
        groups = first.since().groups
        self.assertIn(RecordGroup.NAMES, groups[_bound(model, 'n')])
        self.assertIn(RecordGroup.UNATTRIBUTED, groups[_bound(model, 'q')])


class TestTheBuiltInsAVariableHoldingOneNoNameLeadsToMayHold(KeptAnalysisTest):

    def _owners(self, source: str) -> dict[str, Owners]:
        cache = ModelCache(_parse(source))
        model = cache.model
        return {
            name: cache.binding_records.unattributed_owners(binding)
            for name, binding in model.root_scope.bindings.items()
            if name.startswith('v')
        }

    def test_a_read_under_a_key_the_run_reads_off_each_kind_of_literal_reaches_its_prototype_and_that_of_every_object(self):
        self.assertEqual(self._owners('''
            var k = process.argv[2];
            var v1 = ({})[k];
            var v2 = [][k];
            var v3 = ''[k];
            var v4 = (function () {})[k];
        '''), {
            'v1': Owners.of(('Object',)),
            'v2': Owners.of(('Array', 'Object')),
            'v3': Owners.of(('Object', 'String')),
            'v4': Owners.of(('Function', 'Object')),
        })

    def test_a_read_off_what_a_built_in_holds_also_reaches_what_stands_behind_every_built_in(self):
        self.assertEqual(self._owners('''
            var k = process.argv[2];
            var v1 = [][k][k];
            var v2 = Array.prototype[k];
        '''), {
            'v1': Owners.of(('Array', 'Function', 'Object')),
            'v2': Owners.of(('Array', 'Function', 'Object')),
        })

    def test_a_read_off_an_object_a_cache_fills_under_keys_the_run_reads_reaches_only_the_prototype_of_every_object(self):
        self.assertEqual(self._owners('''
            var cache = {};
            function put(a, b, x) { (cache[a] = cache[a] || {})[b] = x; }
            var v = cache[process.argv[2]];
        '''), {'v': Owners.of(('Object',))})

    def test_a_read_off_an_object_whose_prototype_code_may_replace_may_be_any_built_in(self):
        self.assertEqual(self._owners('''
            var k = process.argv[2];
            var o1 = { m: function () { this.__proto__ = []; } };
            o1.m();
            var v1 = o1[k];
            var o2 = {};
            o2.__proto__ = [].__proto__;
            var v2 = o2[k];
            var o3 = {};
            o3.__proto__ = {};
            o3.__proto__.__proto__ = [];
            var v3 = o3[k];
            var o4 = { a: [] };
            o4 = o4.a;
            var v4 = o4[k];
            var o5 = { prototype: [] };
            var v5 = o5.prototype[k];
            var a = [];
            var o6 = (a ||= {});
            var v6 = o6[k];
        '''), {name: EVERY_OWNER for name in ('v1', 'v2', 'v3', 'v4', 'v5', 'v6')})

    def test_a_read_off_an_object_another_name_may_give_a_prototype_may_be_any_built_in(self):
        self.assertEqual(self._owners('''
            var K = process.argv[2] ? 'join' : 'constructor';
            var o1 = {};
            var q1 = (o1.__proto__ = {});
            var v1 = o1[K];
            var o2 = {};
            o2.__proto__ = {};
            var q2 = (o2.__proto__ ??= {});
            var v2 = o2[K];
            var o3 = {};
            var d3;
            o3.__proto__ = d3 = {};
            var v3 = o3[K];
            var d4;
            var o4 = d4 = {};
            var v4 = o4[K];
            var n5 = 1;
            var o5 = (n5 += []);
            var v5 = o5[K];
        '''), {name: EVERY_OWNER for name in ('v1', 'v2', 'v3', 'v4', 'v5')})

    def test_a_store_that_sets_no_prototype_leaves_what_a_read_off_the_object_reaches(self):
        self.assertEqual(self._owners('''
            var K = process.argv[2] ? 'join' : 'constructor';
            var t = [];
            for (var i = 0; i < 3; i++) { t[i] = {}; }
            var v1 = t[K];
            var o = {};
            o[process.argv[3]] = 0;
            var v2 = o[K];
        '''), {'v1': Owners.of(('Array', 'Object')), 'v2': Owners.of(('Object',))})

    def test_a_name_a_pattern_nested_in_another_takes_a_built_in_into_may_hold_any(self):
        self.assertEqual(self._owners('''
            var { [process.argv[2]]: v1 } = [];
            var { a: { [process.argv[2]]: v2 } } = { a: [] };
        '''), {'v1': Owners.of(('Array', 'Object')), 'v2': EVERY_OWNER})

    def test_what_a_call_hands_back_holds_what_it_was_handed(self):
        self.assertEqual(self._owners('''
            var p = [][process.argv[2]];
            var v1 = p.valueOf();
            var v2 = Object(p);
            var v3 = new Object(p);
            var v4 = [].valueOf.call(p);
            var v5 = Object.freeze(p);
            var v6 = Object.freeze.call(null, p);
        '''), {name: Owners.of(('Array', 'Object')) for name in ('v1', 'v2', 'v3', 'v4', 'v5', 'v6')})

    def test_a_method_reading_a_prototype_or_handing_back_an_argument_called_through_call_or_apply_may_give_any(self):
        self.assertEqual(self._owners('''
            var p = [][process.argv[2]];
            var v1 = Object.getPrototypeOf.call(null, []);
            var v2 = Reflect.getPrototypeOf.apply(null, [[]]);
            var v3 = Object.freeze.apply(null, [p]);
        '''), {name: EVERY_OWNER for name in ('v1', 'v2', 'v3')})

    def test_a_read_off_what_a_call_hands_back_may_be_any_built_in(self):
        self.assertEqual(self._owners('''
            var K = process.argv[2] ? 'join' : 'constructor';
            var p = [][process.argv[2]];
            var v1 = Object(p)[K];
            var v2 = Object.freeze(p)[K];
            var v3 = Object.assign(p, {})[K];
        '''), {name: EVERY_OWNER for name in ('v1', 'v2', 'v3')})

    def test_a_kept_answer_follows_code_the_model_cannot_read_coming_and_going(self):
        ast = _parse('''
            var k = process.argv[2];
            var c = {};
            var v = c[k];
            function f() { }
        ''')
        cache = ModelCache(ast, DeobfuscationOptions(trust_eval=False))
        binding = _bound(cache.model, 'v')
        self.assertEqual(cache.binding_records.unattributed_owners(binding), Owners.of(('Object',)))
        _prepend(_body(ast, 'f'), 'eval(process.argv[3]);')
        binding = _bound(cache.model, 'v')
        self.assertEqual(cache.binding_records.unattributed_owners(binding), EVERY_OWNER)
        self.assertIn(RecordGroup.OWNERS, _groups(cache, binding))
        set_child_list(_body(ast, 'f'), 'body', [])
        binding = _bound(cache.model, 'v')
        self.assertEqual(cache.binding_records.unattributed_owners(binding), Owners.of(('Object',)))


class TestWhatTheLayerReportsOfTheKeysAVariableHolds(KeptAnalysisTest):

    def test_an_edit_leaving_the_keys_a_name_holds_reports_no_change_of_them_in_whatever_order_names_are_held(self):
        for count in range(24):
            held_elsewhere = [object() for _ in range(count)]
            ast = _parse('var o = {}; var s = \'a\'; var r = s; function e() { r = \'b\'; } o[r];')
            held_elsewhere.clear()
            cache = ModelCache(ast)
            cache.binding_records
            first, second = (node for node in ast.walk_in_order() if isinstance(node, JsStringLiteral))
            _replace_in_parent(first, JsStringLiteral(value='b', raw='\'b\''))
            _replace_in_parent(second, JsStringLiteral(value='a', raw='\'a\''))
            self.assertNotIn(RecordGroup.KEYS, _groups(cache, _bound(cache.model, 'r')))

    def test_a_statement_added_before_the_store_overwriting_a_parameter_reports_its_keys(self):
        ast = _parse('function a(k) { k = k - 1; return [1, 2][k]; } f(a);')
        cache = ModelCache(ast)
        cache.binding_records
        _prepend(_body(ast, 'a'), 'g();')
        self.assertIn(RecordGroup.KEYS, _groups(cache, _declared(cache.model, 'k')))


class TestWhatTheLayerReportsOfTheValuesOfAVariable(KeptAnalysisTest):

    def test_a_block_function_whose_call_becomes_a_plain_read_reports_the_values_of_the_var_it_is_copied_into(self):
        ast = _parse('''
            { function f(o) { return 1; } function g() { f(); } }
            f(window);
        ''')
        cache = ModelCache(ast)
        cache.binding_records
        call = next(node for node in ast.walk() if isinstance(node, JsCallExpression) and not node.arguments)
        _replace_in_parent(call, JsIdentifier(name='f'))
        self.assertIn(RecordGroup.VALUES, _groups(cache, _bound(cache.model, 'f')))

    def test_a_name_in_a_with_block_whose_assignment_becomes_a_plain_read_reports_its_values(self):
        ast = _parse('with (o) { var n = 1; n = 2; }')
        cache = ModelCache(ast)
        cache.binding_records
        assignment = next(node for node in ast.walk() if isinstance(node, JsAssignmentExpression))
        assert assignment.left is not None
        _replace_in_parent(assignment, assignment.left)
        self.assertIn(RecordGroup.VALUES, _groups(cache, _bound(cache.model, 'n')))

    def test_a_name_in_a_with_block_whose_plain_read_becomes_an_assignment_reports_its_values(self):
        ast = _parse('with (o) { var n = 1; n; }')
        cache = ModelCache(ast)
        cache.binding_records
        read = _names(ast, 'n')[-1]
        statement = _statement('x = 2;')
        assert isinstance(statement, JsExpressionStatement)
        assignment = statement.expression
        assert isinstance(assignment, JsAssignmentExpression)
        _replace_in_parent(read, assignment)
        set_child(assignment, 'left', read)
        self.assertIn(RecordGroup.VALUES, _groups(cache, _bound(cache.model, 'n')))

    def test_a_call_of_a_function_added_elsewhere_reports_no_change_of_its_values(self):
        ast = _parse('''
            function s() { return 1; }
            function r() { return 2; }
        ''')
        cache = ModelCache(ast)
        cache.binding_records
        _prepend(_body(ast, 'r'), 's();')
        self.assertNotIn(RecordGroup.VALUES, _groups(cache, _bound(cache.model, 's')))

    def test_an_edit_inside_a_function_reports_no_change_of_its_values(self):
        ast = _parse('''
            function s() { return 1; }
            function r() { return s(); }
        ''')
        cache = ModelCache(ast)
        cache.binding_records
        _prepend(_body(ast, 's'), 't;')
        self.assertNotIn(RecordGroup.VALUES, _groups(cache, _bound(cache.model, 's')))


class TestTheTestsOverTheReferencesOfAVariable(KeptAnalysisTest):

    def test_a_global_read_nowhere_is_read_once_a_var_hiding_it_from_a_reader_is_dropped_around_the_reader(self):
        ast = _parse('''
            var g = 1;
            function w() {
              var g;
              function f() { return g; }
              return f;
            }
            function k() { g = 2; }
        ''')
        cache = ModelCache(ast)
        self.assertTrue(cache.binding_records.holds(_bound(cache.model, 'g'), ReferenceTest.ONLY_DELETED))
        _remove_from_parent(_body(ast, 'w').body[0])
        g = _bound(cache.model, 'g')
        self.assertFalse(cache.binding_records.holds(g, ReferenceTest.ONLY_DELETED))
        self.assertIn(RecordGroup.RESOLUTION, _groups(cache, g))

    def test_a_global_read_nowhere_is_read_once_a_name_holding_the_global_object_is_declared(self):
        ast = _parse('''
            var g = 1;
            function f() { return G.g; }
            function k() { g = 2; }
        ''')
        cache = ModelCache(ast)
        self.assertTrue(cache.binding_records.holds(_bound(cache.model, 'g'), ReferenceTest.ONLY_DELETED))
        _prepend(ast, 'var G = globalThis;')
        self.assertFalse(cache.binding_records.holds(_bound(cache.model, 'g'), ReferenceTest.ONLY_DELETED))

    def test_a_container_reached_through_a_var_dropped_around_an_escaping_reader_is_no_longer_contained(self):
        ast = _parse('''
            function w() {
              var o = {};
              o.k = 1;
              function v() {
                var o;
                function h() { return o; }
                return h;
              }
              return v;
            }
        ''')
        cache = ModelCache(ast)
        self.assertTrue(cache.binding_records.holds(_declared(cache.model, 'o'), ReferenceTest.CONTAINED))
        _remove_from_parent(_body(ast, 'v').body[0])
        o = _declared(cache.model, 'o')
        self.assertFalse(cache.binding_records.holds(o, ReferenceTest.CONTAINED))
        self.assertIn(RecordGroup.OWNED, _groups(cache, o))

    def test_a_species_key_written_through_a_name_resolving_again_writes_the_species_of_the_container(self):
        ast = _parse('''
            function w() {
              var o = [];
              function v() {
                var o;
                function h() { o.constructor = 1; }
                return h;
              }
              return [o.slice(), v];
            }
        ''')
        cache = ModelCache(ast)
        self.assertTrue(cache.binding_records.holds(_declared(cache.model, 'o'), ReferenceTest.SPECIES_UNWRITTEN))
        _remove_from_parent(_body(ast, 'v').body[0])
        self.assertFalse(cache.binding_records.holds(_declared(cache.model, 'o'), ReferenceTest.SPECIES_UNWRITTEN))

    def test_a_species_key_written_through_a_new_name_of_the_global_object_writes_the_species_of_a_global(self):
        ast = _parse('''
            var t = [];
            function f() { G.t.constructor = 1; }
        ''')
        cache = ModelCache(ast)
        self.assertTrue(cache.binding_records.holds(_bound(cache.model, 't'), ReferenceTest.SPECIES_UNWRITTEN))
        _prepend(ast, 'var G = globalThis;')
        self.assertFalse(cache.binding_records.holds(_bound(cache.model, 't'), ReferenceTest.SPECIES_UNWRITTEN))

    def test_a_container_whose_escaping_reference_is_removed_is_contained(self):
        ast = _parse('''
            var o = {};
            function f() { return o; }
            function k() { o.k = 1; }
        ''')
        cache = ModelCache(ast)
        self.assertFalse(cache.binding_records.holds(_bound(cache.model, 'o'), ReferenceTest.CONTAINED))
        set_child_list(_body(ast, 'f'), 'body', [])
        self.assertTrue(cache.binding_records.holds(_bound(cache.model, 'o'), ReferenceTest.CONTAINED))

    def test_a_container_whose_method_call_becomes_a_store_is_contained(self):
        ast = _parse('''
            var o = {};
            function f() { o.m(); }
        ''')
        cache = ModelCache(ast)
        self.assertFalse(cache.binding_records.holds(_bound(cache.model, 'o'), ReferenceTest.CONTAINED))
        statement = _body(ast, 'f').body[0]
        assert isinstance(statement, JsExpressionStatement) and isinstance(statement.expression, JsCallExpression)
        call = statement.expression
        _replace_in_parent(call, JsAssignmentExpression(left=call.callee, operator='=', right=JsNumericLiteral(value=1, raw='1')))
        self.assertTrue(cache.binding_records.holds(_bound(cache.model, 'o'), ReferenceTest.CONTAINED))

    def test_a_species_key_written_in_a_nested_function_writes_the_species_of_the_container(self):
        ast = _parse('''
            function w() {
              var a = [];
              function f() { return 1; }
              f();
              return a.slice();
            }
        ''')
        cache = ModelCache(ast)
        self.assertTrue(cache.binding_records.holds(_declared(cache.model, 'a'), ReferenceTest.SPECIES_UNWRITTEN))
        _prepend(_body(ast, 'f'), 'a.constructor = 1;')
        self.assertFalse(cache.binding_records.holds(_declared(cache.model, 'a'), ReferenceTest.SPECIES_UNWRITTEN))


class TestTheOneFunctionHoldingEveryReferenceOfAVariable(KeptAnalysisTest):

    def test_a_variable_another_function_stops_reading_is_held_by_the_function_left_storing_into_it(self):
        ast = _parse('''
            var x;
            function f() { x = 1; }
            function g() { return x; }
        ''')
        cache = ModelCache(ast)
        self.assertIsNone(cache.binding_records.one_function_holding(_bound(cache.model, 'x')))
        set_child_list(_body(ast, 'g'), 'body', [])
        x = _bound(cache.model, 'x')
        self.assertIs(cache.binding_records.one_function_holding(x), _function(ast, 'f'))
        self.assertIn(RecordGroup.ONE_FUNCTION, _groups(cache, x))

    def test_a_variable_read_in_another_function_once_an_edit_adds_the_read_is_held_by_no_one_function(self):
        ast = _parse('''
            var x;
            function f() { x = 1; return x; }
            function g() { return 1; }
        ''')
        cache = ModelCache(ast)
        self.assertIs(cache.binding_records.one_function_holding(_bound(cache.model, 'x')), _function(ast, 'f'))
        _prepend(_body(ast, 'g'), 'x;')
        x = _bound(cache.model, 'x')
        self.assertIsNone(cache.binding_records.one_function_holding(x))
        self.assertIn(RecordGroup.ONE_FUNCTION, _groups(cache, x))

    def test_a_variable_read_in_a_function_nested_in_the_one_storing_into_it_is_held_by_no_one_function(self):
        ast = _parse('''
            var x;
            function f() { x = 1; function n() { return 1; } return n; }
        ''')
        cache = ModelCache(ast)
        self.assertIs(cache.binding_records.one_function_holding(_bound(cache.model, 'x')), _function(ast, 'f'))
        _prepend(_body(ast, 'n'), 'x;')
        self.assertIsNone(cache.binding_records.one_function_holding(_bound(cache.model, 'x')))

    def test_a_variable_given_a_value_where_it_is_declared_is_held_by_no_one_function(self):
        ast = _parse('''
            var x;
            function f() { x = 1; return x; }
        ''')
        cache = ModelCache(ast)
        self.assertIs(cache.binding_records.one_function_holding(_bound(cache.model, 'x')), _function(ast, 'f'))
        declarator = next(node for node in ast.walk() if isinstance(node, JsVariableDeclarator))
        set_child(declarator, 'init', JsNumericLiteral(value=0, raw='0'))
        x = _bound(cache.model, 'x')
        self.assertIsNone(cache.binding_records.one_function_holding(x))
        self.assertIn(RecordGroup.ONE_FUNCTION, _groups(cache, x))

    def test_an_edit_inside_the_function_holding_a_variable_that_leaves_every_reference_there_reports_no_change_of_it(self):
        ast = _parse('''
            var x;
            function f() { x = 1; return x; }
        ''')
        cache = ModelCache(ast)
        self.assertIs(cache.binding_records.one_function_holding(_bound(cache.model, 'x')), _function(ast, 'f'))
        _prepend(_body(ast, 'f'), 't;')
        x = _bound(cache.model, 'x')
        self.assertIs(cache.binding_records.one_function_holding(x), _function(ast, 'f'))
        self.assertNotIn(RecordGroup.ONE_FUNCTION, _groups(cache, x))


class TestTheCheckOfTheReports(KeptAnalysisTest):

    def test_an_update_of_the_records_that_reports_nothing_of_a_change_fails_the_read(self):
        def silent(state: RecordState, changes: ChangeSet) -> RecordState:
            state = update_records(state, changes)
            state.change.groups = MappingProxyType({})
            return state

        ast = _parse('''
            var m = 0;
            var n = m;
            function k() { return 1; }
        ''')
        slot = ModelCache._KEPT['_binding_records']
        with mock.patch.dict(ModelCache._KEPT, {'_binding_records': dataclasses.replace(slot, update=silent)}):
            cache = ModelCache(ast)
            cache.binding_records
            _prepend(_body(ast, 'k'), 'm = Math;')
            with self.assertRaises(UnreportedRecordChange):
                cache.binding_records

    def test_an_update_of_the_records_that_reports_no_change_of_names_fails_the_read(self):
        self._assert_a_silent_group_fails_the_read(RecordGroup.NAMES, 'm = Math;')

    def test_an_update_of_the_records_that_reports_no_change_of_a_built_in_no_name_leads_to_fails_the_read(self):
        self._assert_a_silent_group_fails_the_read(RecordGroup.UNATTRIBUTED, 'm = [].constructor;')

    def _assert_a_silent_group_fails_the_read(self, silenced: RecordGroup, statement: str) -> None:
        def silent(state: RecordState, changes: ChangeSet) -> RecordState:
            state = update_records(state, changes)
            state.change.groups = MappingProxyType({
                binding: groups & ~silenced for binding, groups in state.change.groups.items()
            })
            return state

        ast = _parse('''
            var m = 0;
            var n = m;
            function k() { return 1; }
        ''')
        slot = ModelCache._KEPT['_binding_records']
        with mock.patch.dict(ModelCache._KEPT, {'_binding_records': dataclasses.replace(slot, update=silent)}):
            cache = ModelCache(ast)
            cache.binding_records
            _prepend(_body(ast, 'k'), statement)
            with self.assertRaises(UnreportedRecordChange):
                cache.binding_records

    def test_an_update_of_the_records_that_reports_nothing_of_a_test_asked_since_they_were_served_fails_the_read(self):
        def silent(state: RecordState, changes: ChangeSet) -> RecordState:
            state = update_records(state, changes)
            state.change.groups = MappingProxyType({})
            return state

        ast = _parse('''
            var o = {};
            function f() { return o; }
            function k() { o.k = 1; }
        ''')
        slot = ModelCache._KEPT['_binding_records']
        with mock.patch.dict(ModelCache._KEPT, {'_binding_records': dataclasses.replace(slot, update=silent)}):
            cache = ModelCache(ast)
            self.assertFalse(cache.binding_records.holds(_bound(cache.model, 'o'), ReferenceTest.CONTAINED))
            set_child_list(_body(ast, 'f'), 'body', [])
            with self.assertRaises(UnreportedRecordChange):
                cache.binding_records

    def test_an_update_of_the_records_that_reports_no_change_of_the_one_function_holding_a_variable_asked_since_fails_the_read(self):
        def silent(state: RecordState, changes: ChangeSet) -> RecordState:
            state = update_records(state, changes)
            state.change.groups = MappingProxyType({
                binding: groups & ~RecordGroup.ONE_FUNCTION for binding, groups in state.change.groups.items()
            })
            return state

        ast = _parse('''
            var x;
            function f() { x = 1; }
            function g() { return x; }
        ''')
        slot = ModelCache._KEPT['_binding_records']
        with mock.patch.dict(ModelCache._KEPT, {'_binding_records': dataclasses.replace(slot, update=silent)}):
            cache = ModelCache(ast)
            self.assertIsNone(cache.binding_records.one_function_holding(_bound(cache.model, 'x')))
            set_child_list(_body(ast, 'g'), 'body', [])
            with self.assertRaises(UnreportedRecordChange):
                cache.binding_records

    def test_a_name_in_a_class_field_taken_over_by_a_var_added_around_the_class_is_no_unreported_change(self):
        ast = _parse('''
            var a = 1;
            function w() {
              var y = class { x = a; };
              return y;
            }
        ''')
        cache = ModelCache(ast)
        cache.binding_records
        _prepend(_body(ast, 'w'), 'var a;')
        self.assertEqual(cache.binding_records.names_of(_declared(cache.model, 'y')), frozenset())

    def test_a_name_renamed_right_of_a_logical_that_hands_over_the_global_object_is_no_unreported_change(self):
        ast = _parse('var n = 1; h(this || a);')
        cache = ModelCache(ast)
        cache.binding_records
        set_value(_names(ast, 'a')[0], 'name', 'b')
        self.assertEqual(cache.binding_records.names_of(_bound(cache.model, 'n')), frozenset())

    def test_the_global_object_handed_to_a_call_wrapped_in_a_conditional_is_no_unreported_change(self):
        ast = _parse('var n = 1; h(this);')
        cache = ModelCache(ast)
        cache.binding_records
        this = next(node for node in ast.walk() if isinstance(node, JsThisExpression))
        statement = _statement('c ? 0 : 0;')
        assert isinstance(statement, JsExpressionStatement)
        conditional = statement.expression
        assert isinstance(conditional, JsConditionalExpression)
        _replace_in_parent(this, conditional)
        set_child(conditional, 'consequent', this)
        self.assertEqual(cache.binding_records.names_of(_bound(cache.model, 'n')), frozenset())

    def test_a_tree_whose_records_the_check_took_is_freed_once_nothing_holds_it(self):
        def checked() -> weakref.ref[JsScript]:
            ast = _parse('''
                var m = 0;
                var n = m;
                function k() { return 1; }
            ''')
            cache = ModelCache(ast)
            cache.binding_records
            _prepend(_body(ast, 'k'), 'm = Math;')
            cache.binding_records
            return weakref.ref(ast)

        with mock.patch.object(recordcheck, 'checking', [True]):
            tree = checked()
        gc.collect()
        self.assertIsNone(tree())


class TestTheReportsUnderTheOldestSupportedPython(TestBase):

    def test_every_default_of_a_report_is_hashable_as_python_3_11_requires_of_a_dataclass_default(self):
        for report in (ModelChange, RecordChange):
            for item in dataclasses.fields(report):
                if item.default is dataclasses.MISSING:
                    continue
                with self.subTest(F'{report.__name__}.{item.name}'):
                    self.assertIsInstance(hash(item.default), int)


class TestTheLayerUnderAPin(KeptAnalysisTest):

    @skipped_without_pin
    def test_records_first_read_under_a_pin_after_an_edit_follow_the_edit_once_an_error_left_the_pin(self):
        ast = _parse('''
            var m = 0;
            var n = m;
            function k() { return 1; }
            function j() { return 2; }
        ''')
        cache = ModelCache(ast)
        cache.binding_records
        _prepend(_body(ast, 'k'), 'm = Math;')
        cache.model
        with self.assertRaises(LookupError):
            with cache.pinned():
                cache.model
                _prepend(_body(ast, 'j'), 'm = JSON;')
                cache.intrinsic_writes
                raise LookupError
        self.assertEqual(cache.binding_records.names_of(_bound(cache.model, 'n')), {'Math', 'JSON'})


class TestTheWorkOfTheLayer(KeptAnalysisTest):

    def test_a_name_renamed_at_the_end_of_a_chain_of_assignments_costs_the_layer_work_linear_in_their_number(self):
        def work(count: int) -> int:
            names = [F'a{index}' for index in range(count)]
            declared = ', '.join(names)
            chained = ' = '.join(names)
            ast = _parse(F'var {declared}; {chained} = g;')
            cache = ModelCache(ast)
            cache.binding_records
            set_value(_names(ast, 'g')[0], 'name', 'h')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), mock.patch.object(recordcheck, 'checking', [False]):
                cache.model
                return lines_executed(lambda: cache.binding_records)

        self.assertWorkGrowsLinearly(work, 100)

    def test_a_chain_of_assignments_costs_the_first_build_of_the_layer_work_linear_in_their_number(self):
        def work(count: int) -> int:
            names = [F'a{index}' for index in range(count)]
            declared = ', '.join(names)
            chained = ' = '.join(names)
            ast = _parse(F'var {declared}; {chained} = g;')
            cache = ModelCache(ast)
            cache.model
            with mock.patch.object(recordcheck, 'checking', [False]):
                return lines_executed(lambda: cache.binding_records)

        self.assertWorkGrowsLinearly(work, 100)

    def test_an_edit_leaving_what_a_key_many_reads_name_holds_costs_the_layer_work_not_growing_with_them(self):
        def work(count: int) -> int:
            reads = ' '.join(F'var x{index} = o[h];' for index in range(count))
            ast = _parse(F'var o = {{}}, h = 0; function e() {{ h = 1; }} {reads}')
            cache = ModelCache(ast)
            cache.binding_records
            one = next(node for node in ast.walk() if isinstance(node, JsNumericLiteral) and node.value == 1)
            _replace_in_parent(one, JsNumericLiteral(value=2, raw='2'))
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), mock.patch.object(recordcheck, 'checking', [False]):
                cache.model
                return lines_executed(lambda: cache.binding_records)

        self.assertLess(work(400) - work(100), 300)

    def test_a_key_moving_along_a_chain_of_assignments_costs_the_layer_work_linear_in_its_length(self):
        def work(count: int) -> int:
            chain = ' '.join(F'var a{index + 1} = a{index};' for index in range(count))
            ast = _parse(F'var o = {{}}, h = 0; function e() {{ h = 1; }} var a0 = h; {chain} o[a{count}];')
            return self._work_after_a_key_moves(ast)

        self.assertWorkGrowsLinearly(work, 50)

    def test_a_key_moving_around_a_cycle_of_assignments_costs_the_layer_work_linear_in_its_length(self):
        def work(count: int) -> int:
            cycle = ' '.join(F'var a{index} = h; a{index} = a{(index + 1) % count};' for index in range(count))
            ast = _parse(F'var o = {{}}, h = 0; function e() {{ h = 1; }} {cycle} o[a0];')
            return self._work_after_a_key_moves(ast)

        self.assertWorkGrowsLinearly(work, 25)

    def test_a_key_moving_into_a_name_many_names_are_stored_into_costs_the_layer_work_linear_in_their_number(self):
        def work(count: int) -> int:
            sources = ' '.join(F'var a{index} = h;' for index in range(count))
            stores = ' '.join(F'r = a{index};' for index in range(count))
            ast = _parse(F'var o = {{}}, h = 0, r; function e() {{ h = 1; }} {sources} {stores} o[r];')
            return self._work_after_a_key_moves(ast)

        self.assertWorkGrowsLinearly(work, 25)

    @backlog
    def test_a_call_edited_among_many_calls_of_a_function_costs_the_layer_work_not_growing_with_them(self):
        def work(count: int) -> int:
            callers = ' '.join(F'function g{index}() {{ var t = 1; f(a(t)); }}' for index in range(count))
            ast = _parse(F'function a(k) {{ return [1, 2][k]; }} {callers}')
            cache = ModelCache(ast)
            cache.binding_records
            one = [node for node in ast.walk_in_order() if isinstance(node, JsNumericLiteral) and node.value == 1][-1]
            _replace_in_parent(one, JsNumericLiteral(value=3, raw='3'))
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), mock.patch.object(recordcheck, 'checking', [False]):
                cache.model
                return lines_executed(lambda: cache.binding_records)

        self.assertLess(work(400) - work(100), 300)

    @backlog
    def test_an_edit_beside_many_functions_a_table_holds_costs_the_layer_work_not_growing_with_them(self):
        def work(count: int) -> int:
            entries = ', '.join(F'e{index}: function (p) {{ return p; }}' for index in range(count))
            calls = ' '.join(F't.e{index}(1);' for index in range(count))
            ast = _parse(F'var t = {{ {entries} }}; {calls} function g() {{ var x = 7; return x; }}')
            cache = ModelCache(ast)
            cache.binding_records
            seven = next(node for node in ast.walk() if isinstance(node, JsNumericLiteral) and node.value == 7)
            _replace_in_parent(seven, JsNumericLiteral(value=8, raw='8'))
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), mock.patch.object(recordcheck, 'checking', [False]):
                cache.model
                return lines_executed(lambda: cache.binding_records)

        self.assertLess(work(400) - work(100), 300)

    @staticmethod
    def _work_after_a_key_moves(ast: JsScript) -> int:
        cache = ModelCache(ast)
        cache.binding_records
        one = next(node for node in ast.walk() if isinstance(node, JsNumericLiteral) and node.value == 1)
        _replace_in_parent(one, JsStringLiteral(value='constructor', raw='\'constructor\''))
        with mock.patch.object(ModelCacheBase, 'check_reuse', False), mock.patch.object(recordcheck, 'checking', [False]):
            cache.model
            return lines_executed(lambda: cache.binding_records)

    def test_a_reference_added_to_a_contained_variable_with_many_costs_the_layer_work_not_growing_with_them(self):
        def work(count: int) -> int:
            writes = ' '.join(F'function f{index}() {{ o.k{index} = 1; }}' for index in range(count))
            ast = _parse(F'var o = {{}}; {writes} function g() {{ return 1; }}')
            cache = ModelCache(ast)
            self.assertTrue(cache.binding_records.holds(_bound(cache.model, 'o'), ReferenceTest.CONTAINED))
            _prepend(_body(ast, 'g'), 'o.z = 2;')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), mock.patch.object(recordcheck, 'checking', [False]):
                cache.model
                return lines_executed(lambda: cache.binding_records)

        self.assertLess(work(400) - work(100), 300)

    def test_an_edit_reaching_none_of_many_variables_asked_about_costs_the_layer_work_not_growing_with_them(self):
        def work(count: int) -> int:
            objects = ' '.join(F'function f{index}() {{ var o{index} = {{}}; o{index}.k = 1; }}' for index in range(count))
            ast = _parse(F'{objects} function g() {{ return 1; }}')
            cache = ModelCache(ast)
            model = cache.model
            records = cache.binding_records
            for node in ast.walk():
                if isinstance(node, JsIdentifier) and (binding := model.binding_of(node)) is not None:
                    records.holds(binding, ReferenceTest.CONTAINED)
            _prepend(_body(ast, 'g'), 't;')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), mock.patch.object(recordcheck, 'checking', [False]):
                cache.model
                return lines_executed(lambda: cache.binding_records)

        self.assertLess(work(400) - work(100), 300)

    def test_renaming_the_function_many_variables_alias_costs_the_layer_work_growing_linearly_with_them(self):
        def work(count: int) -> int:
            aliases = ' '.join(F'function f{index}() {{ var a{index} = d; return a{index}(1); }}' for index in range(count))
            ast = _parse(F'function d(i) {{ return i; }} function e(i) {{ return i; }} {aliases}')
            cache = ModelCache(ast)
            cache.binding_records
            for name in _names(ast, 'd')[1:]:
                set_value(name, 'name', 'e')
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), mock.patch.object(recordcheck, 'checking', [False]):
                cache.model
                return lines_executed(lambda: cache.binding_records)

        self.assertWorkGrowsLinearly(work, 100)
