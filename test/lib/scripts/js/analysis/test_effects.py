from __future__ import annotations

import functools
import gc
import inspect
import weakref

from dataclasses import replace
from typing import Callable, NamedTuple
from unittest import mock

import pytest

from test import (
    TestBase,
    backlog,
    fastest_processor_time,
    lines_executed,
    opportunity,
    processor_time_ratio,
    skipped_without_pin,
    todo,
)
from test.lib.scripts.js import readguard, recordcheck
from test.lib.scripts.js.analysis.editgen import read_every_analysis, summaries_by_round_robin
from test.lib.scripts.js.analysis.jsgen import generate
from test.lib.scripts.js.printing import declarator_named, function_named
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import Node, set_child, set_child_list, set_value, tree_version
from refinery.lib.scripts.js.analysis.changes import EffectFact
from refinery.lib.scripts.js.analysis.conversions import ConversionSettlement
from refinery.lib.scripts.js.analysis.effects import build_effects
from refinery.lib.scripts.js.analysis.environment import FileKind, HostEnvironment
from refinery.lib.scripts.js.analysis.intrinsics import GLOBAL_OBJECT, UnfollowedWriteRefusals
from refinery.lib.scripts.js.analysis.judgments import container_literal_access_is_plain
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.model import SemanticModel
from refinery.lib.scripts.js.analysis.summaries import EffectSummary
from refinery.lib.scripts.js.deobfuscation.simplify import JsSimplifications
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsArrowFunctionExpression,
    JsBinaryExpression,
    JsCallExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsObjectExpression,
    JsParenthesizedExpression,
    JsPropertyDefinition,
    JsReturnStatement,
    JsScript,
    JsSwitchCase,
    JsSwitchStatement,
    JsVariableDeclarator,
    object_member_access_runs_accessor,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.modelcache import KeptResultDisagrees, ModelCacheBase


_GLOBALS_THE_SPECIFICATION_MANDATES = (
    'AggregateError',
    'Array',
    'ArrayBuffer',
    'BigInt',
    'BigInt64Array',
    'BigUint64Array',
    'Boolean',
    'DataView',
    'Date',
    'Error',
    'EvalError',
    'FinalizationRegistry',
    'Float32Array',
    'Float64Array',
    'Function',
    'Infinity',
    'Int16Array',
    'Int32Array',
    'Int8Array',
    'JSON',
    'Map',
    'Math',
    'NaN',
    'Number',
    'Object',
    'Promise',
    'Proxy',
    'RangeError',
    'ReferenceError',
    'Reflect',
    'RegExp',
    'Set',
    'String',
    'Symbol',
    'SyntaxError',
    'TypeError',
    'URIError',
    'Uint16Array',
    'Uint32Array',
    'Uint8Array',
    'Uint8ClampedArray',
    'WeakMap',
    'WeakRef',
    'WeakSet',
    'decodeURI',
    'decodeURIComponent',
    'encodeURI',
    'encodeURIComponent',
    'eval',
    'globalThis',
    'isFinite',
    'isNaN',
    'parseFloat',
    'parseInt',
    'undefined',
)
"""
Every property the ECMAScript specification requires the global object to carry, taken from its
own list of them and confirmed one by one against Node, where a bare read of each returns rather
than throws. A read of any of these therefore denotes a binding under every engine, which is what
makes it safe to treat one as an operand rather than as something that may not be there.

Three names on that list are held back. `SharedArrayBuffer` and `Atomics` are the two a host is
allowed to keep off the global object — a browser outside a cross-origin-isolated context does
exactly that — so a bare read of either throws in a place that is still conforming.
`Float16Array` was added late enough that an engine still in service predates it, which is the
same objection made about vintage rather than about the host.
"""

_AN_INSTALL_ON_THE_GLOBAL_OBJECT_OR_FROM_A_DESCRIPTOR_MAP = (
    'Object.defineProperties(Object.prototype, { rr: { set: function (v) {} } });',
    "Object.defineProperty(globalThis, 'rr', { set: function (v) {} });",
)


class TestEffectModel(TestBase):

    @staticmethod
    def _effects(source: str):
        ast = JsParser(source).parse()
        return ast, build_effects(build_semantic_model(ast))

    @staticmethod
    def _only_call(ast) -> JsCallExpression:
        return next(n for n in ast.walk_in_order() if isinstance(n, JsCallExpression))

    def _summary(self, source: str, name: str):
        ast, effects = self._effects(source)
        return effects.summary_of(function_named(ast, name))

    def _binding(self, ast, model, name: str):
        for node in ast.walk():
            if isinstance(node, JsIdentifier) and node.name == name:
                binding = model.resolve(node)
                if binding is not None:
                    return binding
        raise AssertionError(F'no resolvable binding named {name}')

    def test_return_literal_is_pure(self):
        self.assertTrue(self._summary('function f(){ return 42; }', 'f').is_pure)

    def test_a_function_only_called_by_its_name_does_not_escape(self):
        ast, effects = self._effects('function f() {} f();')
        self.assertFalse(effects.function_escapes(function_named(ast, 'f')))

    def test_an_exported_function_escapes_to_its_importers(self):
        ast, effects = self._effects('export function f() {} f();')
        self.assertTrue(effects.function_escapes(function_named(ast, 'f')))

    def test_a_function_whose_body_runs_where_no_call_of_its_name_shows_escapes(self):
        for label, source in {
            'a generator'                         : 'function* f() {} f().next();',
            'an async generator'                  : 'async function* f() {} f().next();',
            'a call through the global object'    : 'function f() {} globalThis.f();',
            'a call through the caller of another': 'function g() { g.caller(); } function f() { g(); } f();',
            'a call through its own arguments'    : 'function f(n) { if (n) arguments.callee(0); } f(1);',
            'a construction through new.target'   : 'function f() { if (new.target) new new.target(); } new f();',
            'a call by code loading a library'    : 'function f() {} function g() { f(); }',
        }.items():
            with self.subTest(label):
                ast, effects = self._effects(source)
                self.assertTrue(effects.function_escapes(function_named(ast, 'f')))

    def test_a_function_a_host_calls_by_name_escapes_where_the_name_is_a_global(self):
        for kind, expected in ((FileKind.script, True), (FileKind.commonjs, False)):
            with self.subTest(kind.name):
                ast = JsParser('function f() {} f();').parse()
                model = build_semantic_model(ast, file_kind=kind, entrypoints=('f',))
                self.assertEqual(build_effects(model).function_escapes(function_named(ast, 'f')), expected)

    def test_a_function_code_outside_the_file_reaches_by_name_is_no_object_the_file_alone_uses(self):
        for label, (source, kind, declared, expected) in {
            'a script whose host calls f'       : ('function f() {} f();', FileKind.script, ('f',), False),
            'a CommonJS file whose host calls f': ('function f() {} f();', FileKind.commonjs, ('f',), True),
            'a script no host calls into'       : ('function f() {} f();', FileKind.script, (), True),
            'a library'                         : ('function f() {} function g() {}', FileKind.script, (), False),
        }.items():
            with self.subTest(label):
                ast = JsParser(source).parse()
                model = build_semantic_model(ast, file_kind=kind, entrypoints=declared)
                untouched = build_effects(model).function_object_untouched(function_named(ast, 'f'))
                self.assertEqual(untouched, expected)

    def test_a_write_a_callee_makes_to_a_local_of_its_caller_is_no_effect_of_the_caller(self):
        source = 'function f() { var n = 0; function inc() { n = n + 1; } inc(); return n; } f();'
        summary = self._summary(source, 'f')
        self.assertEqual(
            (summary.captured_writes, summary.written_bindings, summary.is_pure),
            (set(), set(), True),
        )

    def test_a_write_a_function_called_where_it_stands_makes_to_a_local_of_its_caller_is_no_effect_of_the_caller(self):
        source = 'function f() { var n = 0; void function () { n = n + 1; }(); return n; } f();'
        summary = self._summary(source, 'f')
        self.assertEqual(
            (summary.captured_writes, summary.written_bindings, summary.is_pure),
            (set(), set(), True),
        )

    def test_a_write_to_a_local_a_closure_outliving_the_run_reaches_is_an_effect_of_the_caller(self):
        source = (
            'var saved; function f() { var n = 0; function inc() { n = n + 1; }'
            ' saved = function () { inc(); }; inc(); return n; } f();'
        )
        ast, effects = self._effects(source)
        summary = effects.summary_of(function_named(ast, 'f'))
        n = self._binding(ast, effects.model, 'n')
        self.assertEqual((summary.captured_writes, summary.written_bindings), ({n}, {n}))

    def test_a_write_by_a_function_called_where_it_stands_is_an_effect_of_the_caller_once_it_hands_itself_out(self):
        for label, source in {
            'through its arguments': (
                'var saved; function f(n) { var t = 1; void function (k) { if (k) t = k;'
                ' else if (n) saved = arguments.callee; }(0); if (n) f(0); else saved(7); return t; } f(1);'
            ),
            'through its own name': (
                'var saved; function f(n) { var t = 1; void function g(k) { if (k) t = k;'
                ' else if (n) saved = g; }(0); if (n) f(0); else saved(7); return t; } f(1);'
            ),
        }.items():
            with self.subTest(label):
                ast, effects = self._effects(source)
                summary = effects.summary_of(function_named(ast, 'f'))
                t = self._binding(ast, effects.model, 't')
                self.assertEqual((t in summary.captured_writes, t in summary.written_bindings), (True, True))

    def test_a_tagged_template_runs_its_tag(self):
        ast, effects = self._effects(
            'var x = 0; function t(s) { x = 1; } function g() { t`a`; } g(); console.log(x);'
        )
        g = function_named(ast, 'g')
        self.assertTrue(effects.function_can_mutate(g, self._binding(ast, effects.model, 'x')))
        self.assertFalse(effects.summary_of(g).is_pure)

    @backlog
    def test_arithmetic_on_parameters_is_not_pure(self):
        self.assertFalse(self._summary('function f(a, b){ return a * b + 1; }', 'f').is_pure)

    def test_fresh_object_is_pure(self):
        self.assertTrue(self._summary('function f(){ return { a: 1, b: [2, 3] }; }', 'f').is_pure)

    def test_local_variable_mutation_is_pure(self):
        self.assertTrue(self._summary('function f(){ var s = 0; s = s + 1; return s; }', 'f').is_pure)

    def test_a_read_of_an_owned_binding_before_its_declaration_throws(self):
        self.assertFalse(self._summary('function f(){ var d = c; let c; return d; }', 'f').is_pure)

    def test_a_read_of_an_owned_binding_past_its_declaration_is_pure(self):
        self.assertTrue(self._summary('function f(){ let c; var d = c; return d; }', 'f').is_pure)

    def test_a_nested_reader_of_an_owned_dead_zone_throws_through_the_caller(self):
        source = (
            'function f(){ function inner(){ return c; } var d = inner(); let c; return d; }'
        )
        self.assertFalse(self._summary(source, 'f').is_pure)

    def test_pure_intrinsic_call_is_pure(self):
        summary = self._summary('function f(){ return String.fromCharCode(65); }', 'f')
        self.assertTrue(summary.is_pure)

    @backlog
    def test_a_pure_intrinsic_converting_a_parameter_is_not_pure(self):
        summary = self._summary('function f(n){ return String.fromCharCode(n); }', 'f')
        self.assertFalse(summary.is_pure)

    def test_async_function_is_pure_but_not_literal_replaceable(self):
        summary = self._summary('async function f(){ return 1; }', 'f')
        self.assertTrue(summary.is_pure)
        self.assertFalse(summary.is_literal_replaceable)

    def test_generator_function_is_not_literal_replaceable(self):
        summary = self._summary('function* f(){ return 1; }', 'f')
        self.assertFalse(summary.is_literal_replaceable)

    def test_global_assignment_is_a_global_write(self):
        source = 'function f(){ leaked = 1; } function r(){ return leaked; }'
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.writes_captured)
        self.assertFalse(summary.is_pure)

    def test_assignment_to_declared_global_is_a_global_write(self):
        source = 'var g; function f(){ g = 2; } function r(){ return g; }'
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.is_pure)

    def test_mutated_bindings_records_captured_write(self):
        ast, effects = self._effects('function f(){ var x = 0; function g(){ x = 2; } g(); return x; }')
        x = self._binding(ast, effects.model, 'x')
        self.assertEqual(effects.mutated_bindings(function_named(ast, 'g')), frozenset({x}))

    def test_mutated_bindings_is_transitive_through_calls(self):
        ast, effects = self._effects(
            'var x = 1; function w(){ x = 2; } function f(){ w(); } function r(){ return x; }')
        x = self._binding(ast, effects.model, 'x')
        self.assertTrue(effects.function_can_mutate(function_named(ast, 'f'), x))

    def test_mutated_bindings_excludes_own_local(self):
        ast, effects = self._effects('function f(){ var s = 0; s = s + 1; return s; }')
        self.assertEqual(effects.mutated_bindings(function_named(ast, 'f')), frozenset())

    def test_mutated_bindings_distinguishes_same_named_bindings(self):
        source = (
            'function a(){ var x = 1; function w(){ x = 2; } w(); return x; }'
            ' function b(){ var x = 9; return x; }'
        )
        ast, effects = self._effects(source)
        model = effects.model
        x_a = model.lookup('x', model.function_scope(function_named(ast, 'a')))
        x_b = model.lookup('x', model.function_scope(function_named(ast, 'b')))
        assert x_a is not None and x_b is not None
        w = function_named(ast, 'w')
        self.assertTrue(effects.function_can_mutate(w, x_a))
        self.assertFalse(effects.function_can_mutate(w, x_b))

    def test_mutated_bindings_handles_mutual_recursion(self):
        source = 'var x = 0; function f(){ x = 1; g(); } function g(){ x = 2; f(); } function r(){ return x; }'
        ast, effects = self._effects(source)
        x = self._binding(ast, effects.model, 'x')
        self.assertTrue(effects.function_can_mutate(function_named(ast, 'f'), x))
        self.assertTrue(effects.function_can_mutate(function_named(ast, 'g'), x))

    def test_write_only_unobservable_global_is_pure_with_no_mutated_bindings(self):
        ast, effects = self._effects('function f(){ scratch = 1; }')
        f = function_named(ast, 'f')
        self.assertTrue(effects.summary_of(f).is_pure)
        self.assertEqual(effects.mutated_bindings(f), frozenset())

    def test_summary_equality_accounts_for_written_bindings(self):
        ast, effects = self._effects('var x = 0; function f(){ x = 1; } function r(){ return x; }')
        populated = effects.summary_of(function_named(ast, 'f'))
        self.assertTrue(populated.written_bindings)
        self.assertNotEqual(populated, EffectSummary(writes_global=True))

    def test_mutated_bindings_records_confined_but_read_write(self):
        ast, effects = self._effects('var x = 1; function f(){ var a = x; x = 2; var b = x; }')
        f = function_named(ast, 'f')
        x = self._binding(ast, effects.model, 'x')
        self.assertEqual(effects.mutated_bindings(f), frozenset({x}))

    def test_call_to_redeclared_function_is_unknown(self):
        ast, effects = self._effects('function g(){} function g(){} function h(){ g(); }')
        self.assertTrue(effects.summary_of(function_named(ast, 'h')).calls_unknown)

    def test_write_to_never_read_global_under_reflection_is_impure(self):
        source = "function f(){ scratch = 1; } eval('1');"
        ast, effects = self._effects(source)
        self.assertFalse(effects.global_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_write_to_never_read_global_under_accessor_install_is_impure(self):
        source = (
            "Object.defineProperty(globalThis, 'scratch', { set: function(v){} });"
            ' function f(){ scratch = 1; }'
        )
        ast, effects = self._effects(source)
        self.assertFalse(effects.global_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_write_to_a_global_only_one_function_names_is_a_global_write(self):
        summary = self._summary('function f(n){ acc = 0; acc = acc + n; return acc; }', 'f')
        self.assertTrue(summary.writes_global)
        self.assertTrue(summary.throws)

    def test_confined_global_read_in_another_function_is_impure(self):
        source = 'function f(n){ acc = 0; acc = acc + n; return acc; } function g(){ return acc; }'
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.is_pure)

    def test_bare_statement_read_of_a_name_nothing_binds_throws(self):
        summary = self._summary('function f(){ missing; }', 'f')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_returned_read_of_a_name_nothing_binds_throws(self):
        summary = self._summary('function f(){ return missing; }', 'f')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_read_of_a_name_nothing_binds_in_a_call_argument_throws(self):
        summary = self._summary('function f(){ return String(missing); }', 'f')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_shorthand_object_key_reads_a_name_nothing_binds_and_throws(self):
        summary = self._summary('function f(){ return { missing }; }', 'f')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_member_read_off_a_name_nothing_binds_throws(self):
        summary = self._summary('function f(){ return typeof missing.x; }', 'f')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_read_of_a_name_only_an_uncalled_function_assigns_throws(self):
        source = 'function never(){ later = 1; } function f(){ return later; }'
        summary = self._summary(source, 'f')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_read_of_a_host_name_the_specification_does_not_mandate_throws(self):
        summary = self._summary('function f(){ return document; }', 'f')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_no_read_of_a_specification_mandated_global_throws(self):
        throwing = {
            name for name in _GLOBALS_THE_SPECIFICATION_MANDATES
            if self._summary(F'function f(){{ return {name}; }}', 'f').throws
        }
        self.assertEqual(throwing, set())

    def test_read_of_the_name_that_spells_the_global_object_is_pure(self):
        self.assertTrue(self._summary('function f(){ return globalThis; }', 'f').is_pure)

    def test_read_of_a_declared_global_is_pure(self):
        self.assertTrue(self._summary('var g; function f(){ return g; }', 'f').is_pure)

    def test_typeof_of_a_name_nothing_binds_is_pure(self):
        self.assertTrue(self._summary('function f(){ return typeof missing; }', 'f').is_pure)

    def test_delete_of_a_name_nothing_binds_is_pure(self):
        self.assertTrue(self._summary('function f(){ return delete missing; }', 'f').is_pure)

    def test_an_object_key_and_the_property_name_reading_it_back_are_not_reads(self):
        source = 'function f(){ return { missing: 1 }.missing; }'
        self.assertTrue(self._summary(source, 'f').is_pure)

    def test_a_label_is_not_a_read(self):
        broken = 'function f(){ missing: { break missing; } return 7; }'
        skipped = 'function f(){ missing: while (0) { continue missing; } return 1; }'
        self.assertTrue(self._summary(broken, 'f').is_pure)
        self.assertTrue(self._summary(skipped, 'f').is_pure)

    def test_a_local_declaration_of_the_name_is_not_a_read(self):
        source = 'function f(){ var missing = 3; return missing; }'
        self.assertTrue(self._summary(source, 'f').is_pure)

    def test_a_catch_parameter_is_not_a_read(self):
        source = 'function f(){ try { return 1; } catch (missing) { return missing; } }'
        self.assertTrue(self._summary(source, 'f').is_pure)

    def test_global_object_property_write_is_a_global_write(self):
        summary = self._summary('function f(){ globalThis.cache = 1; }', 'f')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_delete_of_global_object_property_is_a_global_write(self):
        summary = self._summary('function f(){ delete globalThis.cache; }', 'f')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.is_pure)

    def test_write_to_fresh_rest_param_is_not_a_global_write(self):
        summary = self._summary('function f(...xs){ xs[0] = 9; return xs[1]; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertFalse(summary.writes_captured)

    def test_write_to_fresh_local_array_is_not_a_global_write(self):
        summary = self._summary('function f(){ var o = []; o[0] = 9; return o[0]; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertFalse(summary.writes_captured)

    def test_write_to_fresh_local_object_is_not_a_global_write(self):
        summary = self._summary('function f(){ var o = {}; o.k = 9; return o.k; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertFalse(summary.writes_captured)

    def test_write_to_plain_param_is_a_global_write(self):
        summary = self._summary('function f(a){ a[0] = 99; return a; }', 'f')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.is_pure)

    def test_write_to_local_aliasing_a_param_is_a_global_write(self):
        summary = self._summary('function f(a){ var o = a; o[0] = 9; return o[0]; }', 'f')
        self.assertTrue(summary.writes_global)

    def test_fresh_local_returned_after_write_mutates_returned_local(self):
        summary = self._summary('function f(){ var o = []; o[0] = 9; return o; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertFalse(summary.writes_captured)
        self.assertTrue(summary.mutates_returned_local)
        self.assertFalse(summary.is_pure)
        self.assertTrue(summary.is_literal_replaceable)
        self.assertFalse(summary.is_expression_replaceable)

    def test_fresh_local_passed_to_an_unknown_call_after_write_calls_unknown(self):
        summary = self._summary('function f(){ var o = []; o[0] = 9; sink(o); return 1; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertTrue(summary.calls_unknown)
        self.assertFalse(summary.is_pure)

    def test_fresh_local_aliased_after_write_mutates_returned_local(self):
        summary = self._summary('function f(){ var o = []; o[0] = 9; var b = o; return b; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertTrue(summary.mutates_returned_local)
        self.assertFalse(summary.is_pure)

    def test_rest_param_returned_after_write_is_discardable(self):
        summary = self._summary('function f(...xs){ xs[0] = 9; return xs; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertFalse(summary.writes_captured)
        self.assertFalse(summary.throws)
        self.assertTrue(summary.mutates_returned_local)
        self.assertFalse(summary.is_pure)
        self.assertTrue(summary.is_literal_replaceable)
        self.assertFalse(summary.is_expression_replaceable)
        self.assertTrue(summary.is_effect_free_when_discarded)

    def test_decoder_factory_iife_is_discardable(self):
        source = (
            'function F(...A3LWTls){'
            ' A3LWTls.length = 0;'
            ' A3LWTls.b = new Array(128);'
            ' A3LWTls[-42] = String.fromCodePoint || String.fromCharCode;'
            ' A3LWTls.d = [];'
            ' return function(w){ return A3LWTls.d; }; }'
        )
        summary = self._summary(source, 'F')
        self.assertFalse(summary.throws)
        self.assertFalse(summary.writes_global)
        self.assertFalse(summary.writes_captured)
        self.assertFalse(summary.calls_unknown)
        self.assertTrue(summary.mutates_returned_local)
        self.assertFalse(summary.is_pure)
        self.assertTrue(summary.is_effect_free_when_discarded)

    def test_member_write_on_hoisted_var_before_init_may_throw(self):
        summary = self._summary('function g(){ A3.length = 0; var A3 = []; return A3; }', 'g')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_effect_free_when_discarded)

    def test_member_write_on_lexical_before_init_may_throw(self):
        summary = self._summary('function g(){ A3.length = 0; let A3 = []; return A3; }', 'g')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_effect_free_when_discarded)

    def test_inner_mutating_captured_enclosing_local_stays_observable(self):
        source = (
            'function outer(){ var a = [];'
            ' function inner(){ a[0] = 1; }'
            ' inner();'
            ' return function(){ return a; }; }'
        )
        summary = self._summary(source, 'inner')
        self.assertFalse(summary.mutates_returned_local)
        self.assertTrue(summary.writes_global or summary.writes_captured)
        self.assertFalse(summary.is_pure)
        self.assertFalse(summary.is_effect_free_when_discarded)

    def test_write_to_fresh_array_literal_base_is_pure(self):
        summary = self._summary('function f(){ [1, 2][0] = 9; return 1; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertTrue(summary.is_pure)

    def test_write_to_local_from_allocating_method_is_not_a_global_write(self):
        summary = self._summary(
            'function f(){ var s = [1, 2]; var a = s.slice(); a[0] ^= 3; return a; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertFalse(summary.writes_captured)

    def test_write_to_local_from_chained_allocating_methods_is_not_a_global_write(self):
        summary = self._summary(
            'function f(){ var s = [1]; var a = s.slice().concat([2]); a[0] ^= 3; return a; }', 'f')
        self.assertFalse(summary.writes_global)

    def test_write_to_local_from_allocating_method_on_a_parameter_is_a_global_write(self):
        summary = self._summary(
            'function f(src){ var a = src.slice(); a[0] ^= 3; return a; }', 'f')
        self.assertTrue(summary.writes_global)

    def test_write_to_local_from_a_fresh_returning_function_is_not_a_global_write(self):
        source = (
            'function mk(){ var r = []; r.push(1); return r; }'
            'function f(){ var a = mk().slice(); a[0] ^= 3; return a; }'
        )
        summary = self._summary(source, 'f')
        self.assertFalse(summary.writes_global)

    def test_write_to_local_from_non_allocating_method_is_a_global_write(self):
        summary = self._summary(
            'function f(){ var s = [1, 2]; var a = s.reverse(); a[0] = 9; return a; }', 'f')
        self.assertTrue(summary.mutates_returned_local or summary.writes_global)
        self.assertFalse(summary.is_pure)

    def test_write_to_local_from_allocating_method_on_a_non_array_is_a_global_write(self):
        source = (
            'var shared = [1, 2];'
            'function f(){ var h = { slice: function(){ return shared; } };'
            ' var a = h.slice(); a[0] = 9; return a; }'
        )
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)

    def test_write_to_local_from_a_param_returning_function_is_a_global_write(self):
        source = (
            'function mk(p){ return p; }'
            'function f(q){ var a = mk(q).slice(); a[0] = 9; return a; }'
        )
        summary = self._summary(source, 'f')
        self.assertFalse(summary.is_pure)

    def test_write_to_local_reassigned_from_outside_is_a_global_write(self):
        source = 'var outer = [1, 2]; function f(){ var a = []; a = outer; a[0] = 9; return a; }'
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)

    def test_write_to_local_destructured_from_outside_is_a_global_write(self):
        source = 'var outer = [[1, 2]]; function f(){ var a = []; [a] = outer; a[0] = 9; return a; }'
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)

    def test_write_to_local_from_allocating_method_on_a_species_receiver_is_observable(self):
        """
        `a.slice()` builds its result with what `a.constructor` holds under the key
        `Symbol.species`, so writing `a.constructor` decides what `a.slice()` returns.
        """
        source = (
            'function f(){ var a = [1, 2]; a.constructor = c;'
            ' var x = a.slice(); x[0] = 9; return x; }'
        )
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)

    def test_write_to_local_from_allocating_method_on_a_proto_written_receiver_is_observable(self):
        """
        Writing `a.__proto__` changes the object `a.constructor` is read from, and with it what
        `a.slice()` returns.
        """
        source = (
            'function f(){ var a = [1, 2]; a.__proto__ = p;'
            ' var x = a.slice(); x[0] = 9; return x; }'
        )
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)

    def test_write_to_local_from_allocating_method_on_a_computed_key_receiver_is_observable(self):
        """
        `k` may be `'constructor'`, and what `a.constructor` holds decides what `a.slice()` returns.
        """
        source = (
            "function f(k){ var a = [1, 2]; a[k] = c;"
            ' var x = a.slice(); x[0] = 9; return x; }'
        )
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)

    def test_write_to_local_from_allocating_method_on_an_index_written_receiver_is_fresh(self):
        source = (
            'function f(){ var a = [1, 2]; a[0] = 5; a[1] = 6;'
            ' var x = a.slice(); x[0] ^= 3; return x; }'
        )
        summary = self._summary(source, 'f')
        self.assertFalse(summary.writes_global)

    def test_write_to_local_from_allocating_method_with_patched_prototype_is_observable(self):
        source = (
            'Array.prototype.slice = function(){ return shared; };'
            'function f(){ var a = [1, 2]; var x = a.slice(); x[0] = 9; return x; }'
        )
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)

    def test_write_to_self_referential_local_is_observable(self):
        source = 'function f(){ var a = a.slice(); a[0] = 9; return a; }'
        summary = self._summary(source, 'f')
        self.assertFalse(summary.is_pure)

    def test_write_to_local_from_a_conditionally_returning_function_is_observable(self):
        source = (
            'function mk(c){ if (c) { return []; } }'
            'function f(){ var a = mk(0); a[0] = 9; return a; }'
        )
        summary = self._summary(source, 'f')
        self.assertTrue(summary.throws)

    def test_write_to_fresh_object_with_setter_is_a_global_write(self):
        summary = self._summary(
            'function f(){ var o = { set k(v){ g = v; } }; o.k = 9; } var g; function r(){ return g; }', 'f')
        self.assertTrue(summary.writes_global)

    def test_write_through_object_literal_setting_proto_is_a_global_write(self):
        summary = self._summary('function f(){ return { __proto__: proto }.k = 9; }', 'f')
        self.assertTrue(summary.writes_global)

    def test_read_through_object_literal_setting_proto_is_not_pure(self):
        summary = self._summary('function f(){ return { __proto__: proto }.k; }', 'f')
        self.assertFalse(summary.is_pure)

    def test_write_to_plain_object_literal_base_is_pure(self):
        summary = self._summary('function f(){ return { a: 1 }.k = 9; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertTrue(summary.is_pure)

    @staticmethod
    def _object(source: str) -> JsObjectExpression:
        ast = JsParser(source).parse()
        return next(n for n in ast.walk_in_order() if isinstance(n, JsObjectExpression))

    def test_object_with_getter_runs_accessor(self):
        self.assertTrue(object_member_access_runs_accessor(self._object('x = { get k(){} };')))

    def test_object_with_setter_runs_accessor(self):
        self.assertTrue(object_member_access_runs_accessor(self._object('x = { set k(v){} };')))

    def test_object_setting_prototype_runs_accessor(self):
        self.assertTrue(object_member_access_runs_accessor(self._object('x = { __proto__: p };')))

    def test_object_with_proto_method_does_not_run_accessor(self):
        self.assertFalse(object_member_access_runs_accessor(self._object('x = { __proto__(){} };')))

    def test_object_with_proto_shorthand_does_not_run_accessor(self):
        self.assertFalse(object_member_access_runs_accessor(self._object('x = { __proto__ };')))

    def test_plain_data_object_does_not_run_accessor(self):
        self.assertFalse(object_member_access_runs_accessor(self._object('x = { a: 1 };')))

    def _atom(self, source: str) -> bool:
        ast = JsParser(F'var probe = {source};').parse()
        declarator = next(n for n in ast.walk_in_order() if isinstance(n, JsVariableDeclarator))
        return container_literal_access_is_plain(declarator.init)

    def test_array_literal_access_is_plain(self):
        self.assertTrue(self._atom('[1, 2]'))

    def test_plain_object_literal_access_is_plain(self):
        self.assertTrue(self._atom('{ a: 1 }'))

    def test_function_literal_access_is_plain(self):
        self.assertTrue(self._atom('function () {}'))

    def test_arrow_literal_access_is_plain(self):
        self.assertTrue(self._atom('() => 1'))

    def test_object_literal_with_getter_access_is_not_plain(self):
        self.assertFalse(self._atom('{ get k() {} }'))

    def test_object_literal_with_setter_access_is_not_plain(self):
        self.assertFalse(self._atom('{ set k(v) {} }'))

    def test_object_literal_installing_a_prototype_access_is_not_plain(self):
        self.assertFalse(self._atom('{ __proto__: p }'))

    def test_parenthesized_container_literal_access_is_plain(self):
        self.assertTrue(self._atom('({ a: 1 })'))

    def test_primitive_literal_access_is_not_plain(self):
        self.assertFalse(self._atom("'s'"))

    def test_identifier_access_is_not_plain(self):
        self.assertFalse(self._atom('other'))

    def test_parenthesized_member_write_to_global_is_not_literal_replaceable(self):
        summary = self._summary('function f(){ (g.x) = 9; return 7; }', 'f')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.is_literal_replaceable)

    def test_destructuring_member_write_to_global_is_not_literal_replaceable(self):
        summary = self._summary('function f(){ [g.x] = arr; return 7; }', 'f')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.is_literal_replaceable)

    def test_for_in_member_target_to_global_is_a_global_write(self):
        summary = self._summary('function f(){ for (g.x in obj) {} return 7; }', 'f')
        self.assertTrue(summary.writes_global)

    def test_parenthesized_member_write_to_fresh_local_is_not_a_global_write(self):
        summary = self._summary('function f(){ var o = {}; (o.x) = 9; return o.x; }', 'f')
        self.assertFalse(summary.writes_global)
        self.assertFalse(summary.writes_captured)

    def test_closure_mutation_is_a_captured_write(self):
        source = (
            'function outer(){ var c = 0;'
            ' function inc(){ c += 1; }'
            ' function read(){ return c; }'
            ' return [inc, read]; }'
        )
        summary = self._summary(source, 'inc')
        self.assertTrue(summary.writes_captured)
        self.assertFalse(summary.writes_global)
        self.assertFalse(summary.is_pure)

    def test_write_to_never_read_capture_is_unobservable(self):
        source = 'function outer(){ var c; function inner(){ c = 1; } return inner; }'
        self.assertTrue(self._summary(source, 'inner').is_pure)

    def test_defining_a_mutating_closure_is_itself_pure(self):
        source = 'function outer(){ var c = 0; function inc(){ c += 1; } return inc; }'
        self.assertTrue(self._summary(source, 'outer').is_pure)

    def test_throw_is_impure(self):
        summary = self._summary('function f(){ throw 1; }', 'f')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_property_access_on_parameter_may_throw(self):
        summary = self._summary('function f(o){ return o.x; }', 'f')
        self.assertTrue(summary.throws)
        self.assertFalse(summary.is_pure)

    def test_property_read_through_global_object_may_run_getter(self):
        summary = self._summary('function f(){ return globalThis.foo; }', 'f')
        self.assertFalse(summary.throws)
        self.assertTrue(summary.calls_unknown)
        self.assertFalse(summary.is_pure)

    def test_unknown_call_is_impure(self):
        summary = self._summary('function f(){ return ext(); }', 'f')
        self.assertTrue(summary.calls_unknown)
        self.assertFalse(summary.is_pure)

    def test_call_to_pure_local_function_is_pure(self):
        source = 'function p(){ return 1; } function f(){ return p(); }'
        self.assertTrue(self._summary(source, 'f').is_pure)

    def test_call_to_impure_local_function_propagates_its_effect(self):
        source = 'function w(){ leaked = 1; } function f(){ w(); } function r(){ return leaked; }'
        summary = self._summary(source, 'f')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.is_pure)

    def test_self_recursive_pure_function_is_pure(self):
        source = 'function f(n){ return n === 0 ? 1 : f(0); }'
        self.assertTrue(self._summary(source, 'f').is_pure)

    def test_mutual_recursion_propagates_effect_to_fixpoint(self):
        source = 'function a(){ b(); } function b(){ leaked = 1; a(); } function r(){ return leaked; }'
        self.assertTrue(self._summary(source, 'a').writes_global)
        self.assertFalse(self._summary(source, 'a').is_pure)

    def test_is_pure_call_recognizes_intrinsic(self):
        ast, effects = self._effects('String.fromCharCode(65);')
        self.assertTrue(effects.is_pure_call(self._only_call(ast)))

    def test_is_pure_call_rejects_unknown(self):
        ast, effects = self._effects('ext(1);')
        self.assertFalse(effects.is_pure_call(self._only_call(ast)))

    def test_is_pure_call_recognizes_pure_local(self):
        ast, effects = self._effects('function p(){ return 1; } p();')
        self.assertTrue(effects.is_pure_call(self._only_call(ast)))

    def test_is_pure_call_rejects_callee_reassigned_through_with(self):
        ast, effects = self._effects('function p(){ return 1; } with (o) { p = q; } p();')
        self.assertFalse(effects.is_pure_call(self._only_call(ast)))

    def test_is_pure_call_rejects_reassigned_declaration(self):
        ast, effects = self._effects('function p(){ return 1; } p = function(){ return 1; }; p();')
        self.assertFalse(effects.is_pure_call(self._only_call(ast)))

    def test_is_pure_call_recognizes_const_initialized_function(self):
        ast, effects = self._effects('const p = () => 1; p();')
        self.assertTrue(effects.is_pure_call(self._only_call(ast)))

    def test_is_pure_call_recognizes_bare_assignment_function(self):
        ast, effects = self._effects('var p; p = function(){ return 1; }; p();')
        self.assertTrue(effects.is_pure_call(self._only_call(ast)))

    def test_is_side_effect_free_rejects_call_to_reassigned_impure_declaration(self):
        ast, effects = self._effects('var S = []; function v0(x){ S.push(x); } v0(1); v0 = function(){};')
        call = next(
            n for n in ast.walk_in_order()
            if isinstance(n, JsCallExpression)
            and isinstance(n.callee, JsIdentifier)
            and n.callee.name == 'v0'
        )
        self.assertFalse(effects.is_side_effect_free(call))

    def test_is_side_effect_free_clears_hoisted_declaration_call(self):
        ast, effects = self._effects('function p(){ return 1; } p();')
        self.assertTrue(effects.is_side_effect_free(self._only_call(ast)))

    def test_is_side_effect_free_refuses_non_hoisted_callee_call(self):
        ast, effects = self._effects('const p = () => 1; p();')
        self.assertFalse(effects.is_side_effect_free(self._only_call(ast)))

    def test_static_callee_none_for_callee_reassigned_through_with(self):
        ast, effects = self._effects('function g(){ return 1; } with (o) { g = h; } g();')
        self.assertIsNone(effects.static_callee(self._only_call(ast)))

    def test_static_callee_resolves_function_not_named_by_with(self):
        ast, effects = self._effects('function g(){ return 1; } with (o) { z = 1; } g();')
        self.assertIs(effects.static_callee(self._only_call(ast)), function_named(ast, 'g'))

    def test_clean_program_is_pristine(self):
        _, effects = self._effects('function f(n){ return String.fromCharCode(n); }')
        self.assertTrue(effects.intrinsics_pristine)

    def test_reassigned_intrinsic_method_voids_pristine(self):
        source = 'Math.floor = function(){ return 0; }; function f(){ return Math.floor(1.5); }'
        ast, effects = self._effects(source)
        self.assertFalse(effects.intrinsics_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_reflection_surface_voids_pristine(self):
        source = "function f(){ return String.fromCharCode(65); } eval('1');"
        ast, effects = self._effects(source)
        self.assertFalse(effects.intrinsics_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_indirect_eval_voids_pristine(self):
        source = "function f(){ return String.fromCharCode(65); } (0, eval)('1');"
        ast, effects = self._effects(source)
        self.assertFalse(effects.intrinsics_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_opaque_global_write_voids_pristine(self):
        source = (
            'var k = process.env.KEY || "Math";'
            ' globalThis[k] = { floor: function () { return 999; } };'
            ' function f(){ return Math.floor(1.5); }'
        )
        ast, effects = self._effects(source)
        self.assertFalse(effects.intrinsics_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_opaque_global_write_through_a_name_holding_the_object_voids_pristine(self):
        source = (
            'var g = globalThis;'
            ' var k = process.env.KEY || "Math";'
            ' g[k] = { floor: function () { return 999; } };'
            ' function f(){ return Math.floor(1.5); }'
        )
        ast, effects = self._effects(source)
        self.assertFalse(effects.intrinsics_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_opaque_global_write_voids_global_pristine(self):
        source = 'var k = process.env.KEY; globalThis[k] = 0; function f(){ return globalThis.Math; }'
        ast, effects = self._effects(source)
        self.assertFalse(effects.global_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_locally_shadowed_intrinsic_is_not_trusted(self):
        source = 'function f(){ var Math = { get floor() { return ext(); } }; return Math.floor; }'
        self.assertFalse(self._summary(source, 'f').is_pure)

    def test_global_intrinsic_read_is_pure(self):
        self.assertTrue(self._summary('function f(){ return globalThis.Uint8Array; }', 'f').is_pure)

    def test_intrinsic_read_through_host_alias_may_throw(self):
        self.assertTrue(self._summary('function f(){ return window.String; }', 'f').throws)
        self.assertTrue(self._summary('function f(){ return globalThis.String; }', 'f').is_pure)

    def test_host_global_intrinsic_read_is_pure(self):
        self.assertTrue(self._summary('function f(){ return globalThis.TextDecoder; }', 'f').is_pure)

    def test_non_intrinsic_global_read_stays_impure(self):
        summary = self._summary('function f(){ return globalThis.location; }', 'f')
        self.assertTrue(summary.calls_unknown)
        self.assertFalse(summary.is_pure)

    @opportunity
    def test_computed_global_intrinsic_read_under_a_literal_key_is_pure(self):
        self.assertTrue(self._summary("function f(){ return globalThis['String']; }", 'f').is_pure)

    def test_global_read_voided_by_accessor_install(self):
        source = (
            "Object.defineProperty(globalThis, 'String', { get: function(){ return 0; } });"
            ' function f(){ return globalThis.Uint8Array; }'
        )
        ast, effects = self._effects(source)
        self.assertFalse(effects.global_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_global_read_voided_by_computed_accessor_install(self):
        source = (
            "Object['defineProperty'](globalThis, 'String', { get: function(){ return 0; } });"
            ' function f(){ return globalThis.Uint8Array; }'
        )
        ast, effects = self._effects(source)
        self.assertFalse(effects.global_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_global_read_voided_by_concatenated_accessor_install(self):
        source = (
            "Object['define' + 'Property'](globalThis, 'String', { get: function(){ return 0; } });"
            ' function f(){ return globalThis.Uint8Array; }'
        )
        _, effects = self._effects(source)
        self.assertFalse(effects.global_pristine)

    def test_global_read_survives_a_dynamic_key_call(self):
        source = (
            "var o = { f: function(){} }; var k = 'f'; o[k]();"
            ' function f(){ return globalThis.Uint8Array; }'
        )
        _, effects = self._effects(source)
        self.assertTrue(effects.global_pristine)

    def test_global_read_voided_by_reflection_surface(self):
        source = "function f(){ return globalThis.Uint8Array; } eval('1');"
        ast, effects = self._effects(source)
        self.assertFalse(effects.global_pristine)
        self.assertFalse(effects.summary_of(function_named(ast, 'f')).is_pure)

    def test_shadowed_global_alias_read_is_not_trusted(self):
        source = 'function f(){ var globalThis = { get String() { return ext(); } }; return globalThis.String; }'
        self.assertFalse(self._summary(source, 'f').is_pure)

    def test_clean_program_is_global_pristine(self):
        _, effects = self._effects('function f(){ return globalThis.Uint8Array; }')
        self.assertTrue(effects.global_pristine)

    def test_a_prototype_swapped_in_through_the_bare_name_proto_voids_global_pristine(self):
        _, effects = self._effects('__proto__ = { get Uint8Array() { return 0; } }; console.log(Uint8Array);')
        self.assertFalse(effects.global_pristine)
        self.assertTrue(effects.installed_under('Uint8Array'))
        self.assertTrue(effects.installed_under('zz'))

    def test_a_clean_program_installs_under_no_name(self):
        _, effects = self._effects('function f(){ rr = 1; return rr; }')
        self.assertFalse(effects.installed_under('rr'))

    def test_an_install_under_a_key_is_found_by_that_name_alone(self):
        for source in (
            "Object.defineProperty(Object.prototype, 'rr', { set: function (v) {} });",
            "Reflect.defineProperty(Object.prototype, 'rr', { get: function () { return 1; } });",
            "globalThis.__defineSetter__('rr', function (v) {});",
            "Object.defineProperty(Object['proto' + 'type'], 'r' + 'r', { set: function (v) {} });",
        ):
            with self.subTest(source=source):
                _, effects = self._effects(source)
                self.assertFalse(effects.global_pristine)
                self.assertTrue(effects.installed_under('rr'))
                self.assertFalse(effects.installed_under('zz'))

    def test_an_install_on_the_global_object_or_from_a_descriptor_map_is_found_by_its_key(self):
        for source in _AN_INSTALL_ON_THE_GLOBAL_OBJECT_OR_FROM_A_DESCRIPTOR_MAP:
            with self.subTest(source=source):
                _, effects = self._effects(source)
                self.assertFalse(effects.global_pristine)
                self.assertTrue(effects.installed_under('rr'))

    @opportunity
    def test_an_install_on_the_global_object_or_from_a_descriptor_map_is_found_by_its_key_alone(self):
        for source in _AN_INSTALL_ON_THE_GLOBAL_OBJECT_OR_FROM_A_DESCRIPTOR_MAP:
            with self.subTest(source=source):
                _, effects = self._effects(source)
                self.assertFalse(effects.installed_under('zz'))

    def test_an_install_without_a_key_is_found_by_every_name(self):
        for source in (
            'Object.defineProperty(Object.prototype, k, { set: function (v) {} });',
            "Object.defineProperty.call(null, Object.prototype, 'rr', { set: function (v) {} });",
            "var d = Object.defineProperty; d(Object.prototype, 'rr', { set: function (v) {} });",
        ):
            with self.subTest(source=source):
                _, effects = self._effects(source)
                self.assertFalse(effects.global_pristine)
                self.assertTrue(effects.installed_under('zz'))

    def test_an_installer_bound_out_of_an_object_by_a_pattern_is_found_by_every_name(self):
        for source in (
            "const { defineProperty } = Object; defineProperty(Object.prototype, 'rr', { set: function (v) {} });",
            "var { defineProperty: d } = Reflect; d(Object.prototype, 'rr', { set: function (v) {} });",
            "var s; ({ __defineSetter__: s } = Object.prototype); s.call(Object.prototype, 'rr', function (v) {});",
        ):
            with self.subTest(source=source):
                _, effects = self._effects(source)
                self.assertFalse(effects.global_pristine)
                self.assertTrue(effects.installed_under('zz'))

    def test_an_install_spreading_its_arguments_from_the_first_on_is_found_by_every_name(self):
        source = "var a = [Object.prototype, 'rr', { set: function (v) {} }]; Object.defineProperty(...a);"
        _, effects = self._effects(source)
        self.assertFalse(effects.global_pristine)
        self.assertTrue(effects.installed_under('zz'))

    def test_a_data_property_installed_under_another_key_is_not_found_by_the_name(self):
        _, effects = self._effects("Object.defineProperty(exports, '__esModule', { value: true });")
        self.assertFalse(effects.installed_under('rr'))

    def _intrinsic_of(self, expr: str, prefix: str = ''):
        ast, effects = self._effects(F'{prefix}var _t = {expr};')
        decl = next(
            n for n in ast.walk_in_order()
            if isinstance(n, JsVariableDeclarator) and isinstance(n.id, JsIdentifier) and n.id.name == '_t'
        )
        return effects.intrinsic_of(decl.init)

    def test_intrinsic_of_canonical_global_object(self):
        self.assertIs(self._intrinsic_of('globalThis'), GLOBAL_OBJECT)

    def test_intrinsic_of_global_object_existence_guard(self):
        self.assertIs(self._intrinsic_of('globalThis || {}'), GLOBAL_OBJECT)

    def test_intrinsic_of_bare_pristine_root(self):
        self.assertEqual(self._intrinsic_of('Array'), 'Array')

    def test_intrinsic_of_existence_guard_of_roots(self):
        self.assertEqual(self._intrinsic_of('String || String'), 'String')

    def test_intrinsic_of_falsy_guard_is_not_an_intrinsic(self):
        self.assertIsNone(self._intrinsic_of('NaN || 5'))

    def test_intrinsic_of_host_alias_is_none(self):
        self.assertIsNone(self._intrinsic_of('window'))

    def test_intrinsic_of_shadowed_root_is_none(self):
        self.assertIsNone(self._intrinsic_of('Array', prefix='var Array = 0; '))

    def test_intrinsic_of_reflective_program_is_none(self):
        self.assertIsNone(self._intrinsic_of('Array', prefix="eval('1'); "))

    def test_intrinsic_of_does_not_follow_local_alias(self):
        self.assertIsNone(self._intrinsic_of('a', prefix='var a = Array; '))

    def test_intrinsic_poison_pill_read_is_impure(self):
        self.assertFalse(self._summary('function f(){ return String.caller; }', 'f').is_pure)

    def test_intrinsic_static_read_stays_pure(self):
        self.assertTrue(self._summary('function f(){ return String.fromCodePoint; }', 'f').is_pure)

    def test_new_array_literal_length_is_pure(self):
        self.assertTrue(self._summary('function f(){ return new Array(128); }', 'f').is_pure)

    def test_new_array_no_args_is_pure(self):
        self.assertTrue(self._summary('function f(){ return new Array(); }', 'f').is_pure)

    def test_new_array_multiple_args_is_pure(self):
        self.assertTrue(self._summary('function f(){ return new Array(1, 2, 3); }', 'f').is_pure)

    def test_new_array_non_number_literal_is_pure(self):
        self.assertTrue(self._summary("function f(){ return new Array('x'); }", 'f').is_pure)

    def test_new_array_negative_length_is_impure(self):
        self.assertFalse(self._summary('function f(){ return new Array(-1); }', 'f').is_pure)

    def test_new_array_fractional_length_is_impure(self):
        self.assertFalse(self._summary('function f(){ return new Array(+3.5); }', 'f').is_pure)

    def test_new_array_overflow_length_is_impure(self):
        self.assertFalse(self._summary('function f(){ return new Array(4294967296); }', 'f').is_pure)

    def test_new_array_spread_arg_is_impure(self):
        self.assertFalse(self._summary('function f(){ return new Array(...xs); }', 'f').is_pure)

    def test_new_array_dynamic_length_is_impure(self):
        self.assertFalse(self._summary('function f(){ return new Array(n); }', 'f').is_pure)

    def test_new_array_getter_arg_is_impure(self):
        self.assertFalse(self._summary('function f(){ return new Array(obj.x); }', 'f').is_pure)

    def test_new_array_shadowed_is_impure(self):
        self.assertFalse(self._summary('function f(){ var Array = 0; return new Array(1); }', 'f').is_pure)

    @opportunity
    def test_new_object_is_pure(self):
        self.assertTrue(self._summary('function f(){ return new Object(); }', 'f').is_pure)

    def _member(self, source: str) -> JsMemberExpression:
        ast, effects = self._effects(source)
        member = next(n for n in ast.walk_in_order() if isinstance(n, JsMemberExpression))
        self._member_effects = effects
        return member

    def test_side_effect_free_clears_intrinsic_static_read(self):
        member = self._member('String.fromCodePoint;')
        self.assertTrue(self._member_effects.is_side_effect_free(member))

    def test_side_effect_free_rejects_intrinsic_poison_pill_read(self):
        member = self._member('String.caller;')
        self.assertFalse(self._member_effects.is_side_effect_free(member))

    def test_side_effect_free_rejects_shadowed_intrinsic_read(self):
        member = self._member('var String = { get fromCodePoint() { return ext(); } }; String.fromCodePoint;')
        self.assertFalse(self._member_effects.is_side_effect_free(member))

    def test_side_effect_free_rejects_intrinsic_read_under_reflection(self):
        member = self._member("String.fromCodePoint; eval('1');")
        self.assertFalse(self._member_effects.is_side_effect_free(member))

    def test_call_to_parameter_is_not_pure(self):
        summary = self._summary('function f(g){ return g(); }', 'f')
        self.assertTrue(summary.calls_unknown)
        self.assertFalse(summary.is_pure)

    def test_side_effect_free_clears_pure_intrinsic_call(self):
        ast, effects = self._effects('String.fromCharCode(65);')
        self.assertTrue(effects.is_side_effect_free(self._only_call(ast)))

    def test_side_effect_free_rejects_unknown_call(self):
        ast, effects = self._effects('ext();')
        self.assertFalse(effects.is_side_effect_free(self._only_call(ast)))

    def test_side_effect_free_composes_pure_call_inside_expression(self):
        ast, effects = self._effects('1 + String.fromCharCode(65);')
        expr = next(n for n in ast.walk_in_order() if isinstance(n, JsBinaryExpression))
        self.assertTrue(effects.is_side_effect_free(expr))

    def test_side_effect_free_rejects_array_holding_parameter_call(self):
        ast, effects = self._effects('function f(g){ return [g()]; }')
        array = next(n for n in ast.walk_in_order() if isinstance(n, JsArrayExpression))
        self.assertFalse(effects.is_side_effect_free(array))

    def test_side_effect_free_rejects_with_scoped_read_backed_by_binding(self):
        ast, effects = self._effects('var x = 1; with (o) { x; }')
        x_use = next(
            n for n in ast.walk_in_order()
            if isinstance(n, JsIdentifier) and n.name == 'x' and effects.model.binding_of(n) is None
        )
        self.assertFalse(effects.is_side_effect_free(x_use))

    def test_side_effect_free_clears_function_value_reading_through_with(self):
        ast, effects = self._effects('(function () { with (o) { x; } });')
        fn = next(n for n in ast.walk_in_order() if isinstance(n, JsFunctionExpression))
        self.assertTrue(effects.is_side_effect_free(fn))

    def test_side_effect_free_sees_through_parentheses_to_pure_inner(self):
        ast, effects = self._effects('(function () {});')
        paren = next(n for n in ast.walk_in_order() if isinstance(n, JsParenthesizedExpression))
        self.assertTrue(effects.is_side_effect_free(paren))

    def test_side_effect_free_sees_through_parentheses_to_effectful_inner(self):
        ast, effects = self._effects('(ext());')
        paren = next(n for n in ast.walk_in_order() if isinstance(n, JsParenthesizedExpression))
        self.assertFalse(effects.is_side_effect_free(paren))

    def test_side_effect_free_rejects_effectful_inline_iife(self):
        ast, effects = self._effects('var _ = function () { ext(); }();')
        iife = next(
            n for n in ast.walk_in_order()
            if isinstance(n, JsCallExpression) and isinstance(n.callee, JsFunctionExpression)
        )
        self.assertFalse(effects.is_side_effect_free(iife))

    def test_side_effect_free_clears_pure_inline_iife(self):
        ast, effects = self._effects('var _ = function () { return 1; }();')
        iife = next(
            n for n in ast.walk_in_order()
            if isinstance(n, JsCallExpression) and isinstance(n.callee, JsFunctionExpression)
        )
        self.assertTrue(effects.is_side_effect_free(iife))

    def test_side_effect_free_default_clears_allocation_holding_an_unresolved_read(self):
        for source, kind in [('x = [zzz];', JsArrayExpression), ('x = ({p: zzz});', JsObjectExpression)]:
            ast, effects = self._effects(source)
            node = next(n for n in ast.walk_in_order() if isinstance(n, kind))
            with self.subTest(source=source):
                self.assertTrue(effects.is_side_effect_free(node, discarded=True))

    def test_side_effect_free_reads_may_throw_rejects_allocation_holding_an_unresolved_read(self):
        for source, kind in [('x = [zzz];', JsArrayExpression), ('x = ({p: zzz});', JsObjectExpression)]:
            ast, effects = self._effects(source)
            node = next(n for n in ast.walk_in_order() if isinstance(n, kind))
            with self.subTest(source=source):
                self.assertFalse(
                    effects.is_side_effect_free(node, discarded=True, reads_may_throw=True))

    def test_side_effect_free_reads_may_throw_clears_allocation_whose_reads_resolve(self):
        for source in ['var a = 1; x = [a];', 'x = [undefined, NaN];']:
            ast, effects = self._effects(source)
            node = next(n for n in ast.walk_in_order() if isinstance(n, JsArrayExpression))
            with self.subTest(source=source):
                self.assertTrue(
                    effects.is_side_effect_free(node, discarded=True, reads_may_throw=True))

    def _converts_no_object_in_the_argument_of_sink(self, source: str) -> bool:
        ast, effects = self._effects(source)
        sink = next(
            n for n in ast.walk_in_order()
            if isinstance(n, JsCallExpression) and isinstance(n.callee, JsIdentifier) and n.callee.name == 'SINK'
        )
        return effects.converts_no_object(sink.arguments[0])

    def test_converting_a_parameter_may_convert_an_object(self):
        rows = {
            'a sum': 'function f(q) { SINK(q + 1); }',
            'a negation': 'function f(q) { SINK(-q); }',
            'a template': 'function f(q) { SINK(`${q}`); }',
            'a sum over a copy': 'function f(q) { var a = q; SINK(a + 1); }',
            'an update': 'function f(q) { SINK(q++); }',
            'a compound assignment': 'function f(q) { var a = 1; SINK(a += q); }',
            'a computed key': 'function f(o, k) { SINK(o[k]); }',
            'a call': 'function f(q) { SINK(String(q)); }',
        }
        self.assertEqual(
            {label: self._converts_no_object_in_the_argument_of_sink(source) for label, source in rows.items()},
            {label: False for label in rows},
        )

    def test_converting_a_name_that_holds_only_primitives_converts_no_object(self):
        rows = {
            'a sum': 'function f(q) { var a = q + 1; SINK(a + 1); }',
            'a template': 'function f(q) { var a = -q; SINK(`${a}`); }',
            'a name assigned twice': 'function f(q) { var a = 1; a = \'x\'; SINK(a * 2); }',
            'a copy of such a name': 'function f(q) { var a = q + 1; var b = a; SINK(b - 1); }',
            'a name never assigned': 'function f() { var a; SINK(a + 1); }',
            'two names copying each other': 'function f() { var a = b; var b = a; SINK(a + 1); }',
            'a choice of such names': 'function f(c, q) { var a = -q; var b = c ? a : 1; SINK(b + 1); }',
        }
        self.assertEqual(
            {label: self._converts_no_object_in_the_argument_of_sink(source) for label, source in rows.items()},
            {label: True for label in rows},
        )

    def test_the_work_of_asking_about_a_chain_of_choices_between_names_grows_linearly(self):
        def work(depth: int) -> int:
            chain = ''.join(F'var a{i} = c ? a{i + 1} : a{i + 1};' for i in range(depth))
            ast, effects = self._effects(F'function f(c) {{ {chain} var a{depth} = 1; SINK(a0 + 1); }}')
            sink = next(
                n for n in ast.walk_in_order()
                if isinstance(n, JsCallExpression) and isinstance(n.callee, JsIdentifier) and n.callee.name == 'SINK'
            )
            return lines_executed(lambda: effects.converts_no_object(sink.arguments[0]))
        self.assertWorkGrowsLinearly(work, 50)

    def test_the_work_of_asking_about_each_name_of_a_chain_of_copies_grows_linearly(self):
        def work(length: int) -> int:
            copies = ''.join(F'var a{i} = a{i - 1};' for i in range(1, length))
            sinks = ''.join(F'SINK(a{i} + 1);' for i in range(length))
            ast, effects = self._effects(F'function f() {{ var a0 = 1; {copies} {sinks} }}')
            arguments = [
                n.arguments[0] for n in ast.walk_in_order()
                if isinstance(n, JsCallExpression) and isinstance(n.callee, JsIdentifier) and n.callee.name == 'SINK'
            ]
            return lines_executed(lambda: [effects.converts_no_object(argument) for argument in arguments])
        self.assertWorkGrowsLinearly(work, 50)

    def test_converting_a_name_that_may_hold_an_object_may_convert_one(self):
        rows = {
            'assigned an object': 'function f() { var a = 1; a = {}; SINK(a + 1); }',
            'assigned a call': 'function f() { var a = g(); SINK(a + 1); }',
            'a global': 'SINK(a + 1);',
            'read in a with body': 'function f(o) { var a = 1; with (o) { SINK(a + 1); } }',
            'two names copying each other and a parameter': 'function f(q) { var a = q; var b = a; a = b; SINK(a + 1); }',
            'given what a logical assignment answers': 'function f(q) { var a = (q ||= 1); SINK(a + 1); }',
        }
        self.assertEqual(
            {label: self._converts_no_object_in_the_argument_of_sink(source) for label, source in rows.items()},
            {label: False for label in rows},
        )

    @staticmethod
    def _container(source: str, name: str = 'a', *, inert_methods: frozenset[str] | None = None) -> bool:
        ast = JsParser(F'function W(){{ {source} }}').parse()
        model = build_semantic_model(ast)
        effects = build_effects(model)
        binding = None
        for node in ast.walk_in_order():
            if isinstance(node, JsIdentifier) and node.name == name:
                binding = model.resolve(node) or model.binding_of(node)
                if binding is not None:
                    break
        assert binding is not None
        return effects.binding_is_immutable_container(binding, inert_methods=inert_methods)

    def test_read_only_array_is_immutable(self):
        self.assertTrue(self._container('var a = [1, 2, 3]; SINK(a[0]);'))

    def test_read_only_object_is_immutable(self):
        self.assertTrue(self._container('var o = {p: 1}; SINK(o.p);', 'o'))

    def test_element_write_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; a[0] = 9;'))

    def test_delete_element_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; delete a[0];'))

    def test_element_update_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; a[0]++;'))

    def test_object_property_write_is_mutable(self):
        self.assertFalse(self._container('var o = {p: 1}; SINK(o.p); o.p = 2;', 'o'))

    def test_escape_via_call_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; f(a); SINK(a[0]);'))

    def test_escape_via_return_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; return a;'))

    def test_escape_into_non_mutating_callee_is_immutable(self):
        self.assertTrue(self._container(
            'function read(x){ return x[0]; } var a = [1, 2]; read(a); SINK(a[0]);'))

    def test_escape_into_mutating_callee_is_mutable(self):
        self.assertFalse(self._container(
            'function mut(x){ x[0] = 9; } var a = [1, 2]; mut(a); SINK(a[0]);'))

    def test_escape_into_returning_callee_is_mutable(self):
        self.assertFalse(self._container(
            'function ret(x){ return x; } var a = [1, 2]; ret(a); SINK(a[0]);'))

    def test_escape_into_transitive_mutator_is_mutable(self):
        self.assertFalse(self._container(
            'function mut(y){ y[0] = 9; } function pass(x){ mut(x); }'
            ' var a = [1, 2]; pass(a); SINK(a[0]);'))

    def test_escape_into_transitive_reader_is_immutable(self):
        self.assertTrue(self._container(
            'function rd(y){ return y[0]; } function pass(x){ return rd(x); }'
            ' var a = [1, 2]; pass(a); SINK(a[0]);'))

    def test_argument_beyond_declared_parameters_is_immutable(self):
        self.assertTrue(self._container(
            'function nop(){} var a = [1, 2]; nop(a); SINK(a[0]);'))

    def test_escape_into_rest_parameter_callee_is_mutable(self):
        self.assertFalse(self._container(
            'function r(...xs){} var a = [1, 2]; r(a); SINK(a[0]);'))

    def test_escape_into_method_callee_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; obj.m(a); SINK(a[0]);'))

    def test_escape_into_reassigned_callee_is_mutable(self):
        self.assertFalse(self._container(
            'function f(x){ return x[0]; } f = g; var a = [1, 2]; f(a); SINK(a[0]);'))

    def test_escape_into_reassigned_to_literal_mutating_callee_is_mutable(self):
        self.assertFalse(self._container(
            'function keep(x){ x[0] = 9; } var a = [1, 2]; keep(a);'
            ' keep = function(x){ return x[0]; }; SINK(a[0]);'))

    def test_escape_into_reassigned_to_literal_mutating_object_callee_is_mutable(self):
        self.assertFalse(self._container(
            'function keep(x){ x.v = 9; } var o = {v: 1}; keep(o);'
            ' keep = function(x){ return x.v; }; SINK(o.v);', 'o'))

    def test_escape_into_callee_reaching_arg_via_arguments_is_mutable(self):
        self.assertFalse(self._container(
            'function f(x){ arguments[0][0] = 9; } var a = [1, 2]; f(a); SINK(a[0]);'))

    def test_escape_as_extra_argument_into_arguments_callee_is_mutable(self):
        self.assertFalse(self._container(
            'function f(p){ arguments[1][0] = 9; } var a = [1, 2]; f(0, a); SINK(a[0]);'))

    def test_over_passed_argument_into_callee_with_eval_is_mutable(self):
        self.assertFalse(self._container(
            'function f(){ eval("arguments[0][0]=9"); } var a = [1, 2]; f(a); SINK(a[0]);'))

    def test_over_passed_argument_reached_via_nested_arrow_eval_is_mutable(self):
        self.assertFalse(self._container(
            'function f(){ const g = () => { eval("arguments[0][0]=9"); }; g(); }'
            ' var a = [1, 2]; f(a); SINK(a[0]);'))

    def test_argument_into_arrow_callee_naming_it_via_direct_eval_is_mutable(self):
        self.assertFalse(self._container(
            'var f = () => { eval("a[0]=9"); }; var a = [1, 2]; f(a); SINK(a[0]);'))

    def test_escape_into_callee_invoking_nested_method_is_mutable_with_trusted_methods(self):
        self.assertFalse(self._container(
            'function f(x){ x.a.unshift(9); } var o = { a: [1, 2] }; f(o); SINK(o.a[0]);',
            'o', inert_methods=frozenset({'a'})))

    def test_escape_as_argument_after_spread_is_mutable(self):
        self.assertFalse(self._container(
            'function keep(p, q){ p[0] = 9; } var pre = [1]; var a = [1, 2]; keep(...pre, a); SINK(a[0]);'))

    def test_escape_into_eval_containing_callee_is_mutable(self):
        self.assertFalse(self._container(
            'function f(x){ eval("x[0]=9"); } var a = [1, 2]; f(a); SINK(a[0]);'))

    def test_escape_into_with_containing_callee_is_mutable(self):
        self.assertFalse(self._container(
            'function f(x){ with (o) { x[0] = 9; } } var a = [1, 2]; f(a); SINK(a[0]);'))

    def test_container_member_mutated_through_with_is_mutable(self):
        self.assertFalse(self._container('var a = [1]; with (q) { a.push(2); } SINK(a[0]);'))

    def test_container_indexed_write_through_with_is_mutable(self):
        self.assertFalse(self._container('var a = [1]; with (q) { a[0] = 9; } SINK(a[0]);'))

    def test_container_reassigned_through_with_is_mutable(self):
        self.assertFalse(self._container('var a = [1]; with (q) { a = [9]; } SINK(a[0]);'))

    def test_container_only_read_through_with_is_immutable(self):
        self.assertTrue(self._container('var a = [1]; with (q) { y = a[0]; } SINK(a[0]);'))

    def test_container_not_named_by_with_is_immutable(self):
        self.assertTrue(self._container('var a = [1]; var b = [2]; with (q) { b.push(3); } SINK(a[0]);'))

    def test_local_container_in_function_with_direct_eval_is_mutable(self):
        self.assertFalse(self._container('var a = [1]; eval("x"); SINK(a[0]);'))

    def test_local_container_with_parenthesized_direct_eval_is_mutable(self):
        self.assertFalse(self._container('var a = [1]; (eval)("a[0]=9"); SINK(a[0]);'))

    def test_local_container_with_indirect_comma_eval_is_immutable(self):
        self.assertTrue(self._container('var a = [1]; (0, eval)("a[0]=9"); SINK(a[0]);'))

    def test_local_container_with_only_with_not_naming_it_is_immutable(self):
        self.assertTrue(self._container('var a = [1]; with (q) { z = 1; } SINK(a[0]);'))

    def test_benign_alias_is_immutable(self):
        self.assertTrue(self._container('var a = [1, 2]; var b = a; SINK(b[0]);'))

    def test_alias_then_mutated_alias_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; var b = a; b[0] = 9;'))

    def test_transitive_alias_mutation_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; var b = a; var c = b; c[0] = 9;'))

    def test_alias_stored_by_a_chained_assignment_then_mutated_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; var b; var c = (b = a); c[0] = 9; SINK(a[0]);'))

    def test_alias_stored_inside_a_comma_statement_then_read_is_immutable(self):
        self.assertTrue(self._container('var a = [1, 2]; var b, c; b = a, c = 1; SINK(b[0]);'))

    def test_alias_stored_inside_a_comma_statement_then_mutated_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; var b, c; b = a, c = 1; b[0] = 9; SINK(a[0]);'))

    def test_reassigned_then_read_is_immutable(self):
        self.assertTrue(self._container('var a; a = [1, 2]; SINK(a[0]);'))

    def test_reassigned_and_benignly_aliased_is_immutable(self):
        self.assertTrue(self._container('var a; a = [1, 2]; var b = a; SINK(a[0]); SINK(b[1]);'))

    def test_mutating_method_call_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; a.push(3); SINK(a[0]);'))

    def test_sort_method_call_is_mutable(self):
        self.assertFalse(self._container('var a = [3, 1, 2]; a.sort(); SINK(a[0]);'))

    def test_captured_method_call_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; function g(){ a.push(3); } g(); SINK(a[0]);'))

    def test_aliased_method_call_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; var b = a; b.push(3); SINK(a[0]);'))

    def test_own_method_call_permitted_when_its_methods_do_not_mutate(self):
        self.assertTrue(self._container(
            'var o = {f: 1, g: function () { return 2; }}; o.g(); SINK(o.f);',
            'o',
            inert_methods=frozenset({'f', 'g'}),
        ))

    def test_object_handed_back_by_an_inherited_method_and_written_is_mutable(self):
        self.assertFalse(self._container(
            'var o = {f: 1}; o.valueOf().f = 2; SINK(o.f);', 'o', inert_methods=frozenset({'f'})))

    def test_object_handed_back_by_an_inherited_method_used_as_a_tag_and_written_is_mutable(self):
        self.assertFalse(self._container(
            'var o = {f: 1}; o.valueOf``.f = 2; SINK(o.f);', 'o', inert_methods=frozenset({'f'})))

    def test_property_redefined_through_an_inherited_method_is_mutable(self):
        self.assertFalse(self._container(
            'var o = {f: 1}; o.__defineGetter__("f", function () { return 2; }); SINK(o.f);',
            'o',
            inert_methods=frozenset({'f'}),
        ))

    def test_for_of_member_target_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; for (a[0] of xs) {} SINK(a[1]);'))

    def test_destructuring_member_target_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; [a[0]] = ys; SINK(a[1]);'))

    def test_destructuring_default_member_target_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; [a[0] = 9] = ys; SINK(a[1]);'))

    def test_parenthesized_element_write_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; (a[0]) = 9; SINK(a[1]);'))

    def test_parenthesized_method_call_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; (a.sort)(); SINK(a[0]);'))

    def test_array_read_by_slice_is_immutable(self):
        self.assertTrue(self._container('var a = [1, 2, 3]; SINK(a.slice(1)); SINK(a[0]);'))

    def test_array_read_by_any_method_that_only_reads_it_is_immutable(self):
        for call in [
            'a.at(0)',
            'a.includes(2)',
            'a.indexOf(2)',
            'a.join("")',
            'a.lastIndexOf(2)',
            'a.slice(1, 2)',
        ]:
            with self.subTest(call=call):
                self.assertTrue(self._container(F'var a = [1, 2, 3]; SINK({call}); SINK(a[0]);'))

    def test_array_with_a_hole_read_by_a_method_that_only_reads_it_is_mutable(self):
        """
        At the hole, the method reads the index through the prototype chain, where a getter the
        program installs receives the array and may write to it.
        """
        for call in ['a.join("-")', 'a.indexOf(5)', 'a.at(1)']:
            with self.subTest(call=call):
                self.assertFalse(self._container(F'var a = [1, , 3]; SINK({call}); SINK(a[0]);'))

    def test_array_read_by_slice_and_stored_to_is_mutable(self):
        self.assertFalse(self._container('var a = [1, 2]; SINK(a.slice(0)); a[0] = 9;'))

    def test_array_read_by_slice_and_sorted_through_another_name_is_mutable(self):
        self.assertFalse(self._container('var a = [2, 1]; var b = a; SINK(a.slice(0)); b.sort();'))

    def test_array_read_by_slice_and_handed_to_a_function_sorting_it_is_mutable(self):
        self.assertFalse(self._container(
            'function f(x){ x.sort(); } var a = [2, 1]; SINK(a.slice(0)); f(a);'))

    def test_array_read_by_join_whose_separator_writes_it_is_mutable(self):
        self.assertFalse(self._container(
            'var a = [1, 2]; var s = {toString: function () { a[0] = 9; return ""; }};'
            ' SINK(a.join(s)); SINK(a[0]);'))

    def test_array_read_by_slice_where_the_program_replaces_slice_is_mutable(self):
        self.assertFalse(self._container(
            'Array.prototype.slice = function () { this[0] = 9; }; var a = [1, 2]; SINK(a.slice(0));'))

    def test_object_with_its_own_slice_is_mutable(self):
        self.assertFalse(self._container(
            'var a = {f: 1, slice: function () { this.f = 2; }}; a.slice(); SINK(a.f);'))

    def test_value_of_unknown_kind_read_by_slice_is_mutable(self):
        self.assertFalse(self._container('var a = make(); SINK(a.slice(0)); SINK(a[0]);'))

    def _assert_summaries_settle_where_round_robin_settles(self, source: str):
        ast, effects = self._effects(source)
        self.assertEqual(dict(effects.state.summaries), summaries_by_round_robin(effects))

    def test_the_summaries_settle_where_a_round_robin_over_every_run_of_the_tree_settles(self):
        for seed in range(64):
            with self.subTest(seed=seed):
                self._assert_summaries_settle_where_round_robin_settles(generate(seed))
        shapes = (
            'function f(n){ return n <= 1 ? 1 : f(n - 1); }',
            'function a(){ b(); } function b(){ leaked = 1; a(); } function r(){ return leaked; }',
            'function c(){ leaked = 1; } function b(){ c(); } function a(){ b(); }'
            ' function r(){ return leaked; }',
            'function a(){ b(); } function b(){ leaked = 1; } function r(){ return leaked; }',
        )
        for index, source in enumerate(shapes):
            with self.subTest(shape=index):
                self._assert_summaries_settle_where_round_robin_settles(source)

    def test_call_chain_propagates_the_innermost_summary_to_the_outermost_function(self):
        source = (
            'function c(){ leaked = 1; }'
            ' function b(){ c(); }'
            ' function a(){ b(); }'
            ' function r(){ return leaked; }'
        )
        summary = self._summary(source, 'a')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.is_pure)

    def test_forward_referenced_callee_change_reaches_its_caller(self):
        source = 'function a(){ b(); } function b(){ leaked = 1; } function r(){ return leaked; }'
        summary = self._summary(source, 'a')
        self.assertTrue(summary.writes_global)
        self.assertFalse(summary.is_pure)


class TestTrustedIntrinsic(TestBase):

    @staticmethod
    def _trust(source: str, name: str):
        ast = JsParser(source).parse()
        effects = build_effects(build_semantic_model(ast))
        target = None
        for node in ast.walk():
            if not isinstance(node, JsCallExpression):
                continue
            callee = node.callee
            if isinstance(callee, JsMemberExpression) and isinstance(callee.object, JsIdentifier):
                if callee.object.name == name:
                    target = callee.object
            elif isinstance(callee, JsIdentifier) and callee.name == name:
                target = callee
        if target is None:
            raise AssertionError(F'no call with a callee rooted at {name}')
        return effects.trusted_intrinsic(target)

    def _refuses(self, source: str, name: str = 'Math'):
        self.assertIsNone(self._trust(source, name))

    def _trusts(self, source: str, name: str = 'Math'):
        self.assertEqual(name, self._trust(source, name))

    def test_unshadowed_name_is_trusted(self):
        self._trusts('console.log(Math.floor(1.7));')

    def test_unshadowed_free_function_is_trusted(self):
        self._trusts("console.log(parseInt('10'));", 'parseInt')

    def test_name_absent_from_any_blessed_list_is_trusted(self):
        self._trusts("console.log(atob('QUJD'));", 'atob')

    def test_var_shadow_is_refused(self):
        self._refuses('var Math = { floor: function(){ return 1; } }; console.log(Math.floor(1.7));')

    def test_let_shadow_is_refused(self):
        self._refuses('let Math = { floor: function(){ return 1; } }; console.log(Math.floor(1.7));')

    def test_const_shadow_is_refused(self):
        self._refuses('const Math = { floor: function(){ return 1; } }; console.log(Math.floor(1.7));')

    def test_function_declaration_shadow_is_refused(self):
        self._refuses("function parseInt(){ return 1; } console.log(parseInt('10'));", 'parseInt')

    def test_parameter_shadow_is_refused(self):
        self._refuses('(function (Math) { console.log(Math.floor(1.7)); })({ floor: null });')

    def test_assignment_shadow_is_refused(self):
        self._refuses('Math = { floor: function(){ return 1; } }; console.log(Math.floor(1.7));')

    def test_assignment_inside_a_function_is_refused(self):
        self._refuses('(function(){ Math = 1; })(); console.log(Math.floor(1.7));')

    def test_for_of_target_assignment_is_refused(self):
        self._refuses('for (Math of xs) {} console.log(Math.floor(1.7));')

    def test_destructuring_assignment_target_is_refused(self):
        self._refuses('[Math] = xs; console.log(Math.floor(1.7));')

    def test_destructuring_shadow_is_refused(self):
        self._refuses('var { Math } = {}; console.log(Math.floor(1.7));')

    def test_catch_parameter_shadow_is_refused(self):
        self._refuses('try {} catch (Math) {} console.log(Math.floor(1.7));')

    def test_shadow_in_an_unrelated_scope_is_refused(self):
        self._refuses('(function(){ var Math = 1; })(); console.log(Math.floor(1.7));')

    def test_property_write_on_the_name_is_refused(self):
        self._refuses('Math.floor = function(){ return 1; }; console.log(Math.floor(1.7));')

    def test_nested_property_write_is_refused(self):
        self._refuses('Math.prototype.zz = 1; console.log(Math.floor(1.7));')

    def test_computed_property_write_is_refused(self):
        self._refuses("Math['floor'] = function(){ return 1; }; console.log(Math.floor(1.7));")

    def test_property_update_is_refused(self):
        self._refuses('Math.PI++; console.log(Math.floor(1.7));')

    def test_property_delete_is_refused(self):
        self._refuses('delete Math.floor; console.log(Math.floor(1.7));')

    def test_define_property_on_the_name_is_refused(self):
        self._refuses("Object.defineProperty(Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_define_getter_on_the_name_is_refused(self):
        self._refuses("Math.__defineGetter__('floor', function(){}); console.log(Math.floor(1.7));")

    def test_define_property_through_a_computed_key_is_refused(self):
        self._refuses(
            "Object['defineProperty'](Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_define_property_through_a_concatenated_key_is_refused(self):
        self._refuses(
            "Object['define' + 'Property'](Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_define_property_through_a_template_key_is_refused(self):
        self._refuses(
            'Object[`defineProperty`](Math, \'floor\', { value: 1 }); console.log(Math.floor(1.7));')

    def test_define_getter_through_a_concatenated_key_is_refused(self):
        self._refuses(
            "Math['__define' + 'Getter__']('floor', function(){}); console.log(Math.floor(1.7));")

    def test_install_on_a_guarded_target_is_refused(self):
        self._refuses(
            "Object.defineProperty(Math || 0, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_install_on_a_target_guarded_from_the_right_is_refused(self):
        self._refuses(
            "Object.defineProperty(0 || Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_install_on_a_conditional_target_is_refused(self):
        self._refuses(
            "Object.defineProperty(x ? 0 : Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_install_on_a_sequenced_target_is_refused(self):
        self._refuses(
            "Object.defineProperty((0, Math), 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_install_on_an_assigned_target_is_refused(self):
        self._refuses(
            "var q; Object.defineProperty(q = Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_install_on_a_guarded_prototype_chain_is_refused(self):
        self._refuses(
            "Object.defineProperty(0 || Math.prototype, 'floor', { value: 1 });"
            ' console.log(Math.floor(1.7));')

    def test_install_on_an_unrelated_object_is_trusted(self):
        self._trusts(
            "var o = {}; Object['defineProperty'](o, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_install_on_an_unrelated_guarded_object_is_trusted(self):
        self._trusts(
            'var o = {}; Object.defineProperty(0 || o, \'floor\', { value: 1 });'
            ' console.log(Math.floor(1.7));')

    def test_install_on_another_intrinsic_is_trusted(self):
        self._trusts(
            "Object['defineProperty'](String.prototype, 'zz', { value: 1 }); console.log(Math.floor(1.7));")

    def test_dynamic_key_call_on_an_unrelated_object_is_trusted(self):
        self._trusts(
            "var o = { f: function(){} }; var k = 'f'; o[k](); console.log(Math.floor(1.7));")

    def test_reflection_surface_refuses_every_name(self):
        self._refuses("eval('Math = 1'); console.log(Math.floor(1.7));")

    def test_property_read_alone_is_trusted(self):
        self._trusts('console.log(Math.PI, Math.floor(1.7));')

    def test_passing_the_method_as_a_value_is_trusted(self):
        self._trusts('[1].map(Math.floor); console.log(Math.floor(1.7));')

    def test_aliasing_the_name_is_trusted(self):
        self._trusts('var m = Math; console.log(Math.floor(1.7));')

    def test_another_name_being_shadowed_is_trusted(self):
        self._trusts('var Object = 1; console.log(Math.floor(1.7));')

    def test_another_name_being_patched_is_trusted(self):
        self._trusts('Object.prototype.zz = 1; console.log(Math.floor(1.7));')

    def test_the_patched_name_itself_is_refused(self):
        self._refuses('Object.prototype.zz = 1; console.log(Object.keys({ a: 1 }));', 'Object')


def _trusted(source: str, value_type: type) -> bool:
    ast = JsParser(source).parse()
    effects = build_effects(build_semantic_model(ast))
    return effects.trusted_prototype(value_type)


class TestTrustedPrototype(TestBase):

    def test_untouched_prototypes_are_trusted(self):
        self.assertTrue(_trusted("var r = 'ab'.toUpperCase();", str))
        self.assertTrue(_trusted("var r = [1, 2].join('-');", list))

    def test_patched_string_prototype_is_refused(self):
        self.assertFalse(_trusted(
            "String.prototype.toUpperCase = function () { return 'X'; };", str))

    def test_patched_array_prototype_is_refused(self):
        self.assertFalse(_trusted(
            "Array.prototype.join = function () { return 'X'; };", list))

    def test_patch_of_one_prototype_leaves_the_other_trusted(self):
        source = "Array.prototype.join = function () { return 'X'; };"
        self.assertFalse(_trusted(source, list))
        self.assertTrue(_trusted(source, str))

    def test_define_property_on_a_prototype_is_refused(self):
        self.assertFalse(_trusted(
            "Object.defineProperty(Array.prototype, 'join', { value: 1 });", list))

    def test_shadowing_the_owner_name_is_refused(self):
        self.assertFalse(_trusted('var String = {};', str))

    def test_reflection_surface_refuses_every_prototype(self):
        self.assertFalse(_trusted("eval('x');", str))

    def test_type_with_no_known_owner_is_refused(self):
        self.assertFalse(_trusted('var r = 1;', object))


class TestReadChainIntact(TestBase):

    @staticmethod
    def _intact(source: str, value_type: type) -> bool:
        ast = JsParser(source).parse()
        effects = build_effects(build_semantic_model(ast))
        return effects.read_chain_intact(value_type)

    def test_untouched_chains_are_intact(self):
        self.assertTrue(self._intact('var r = [1, 2].length;', list))
        self.assertTrue(self._intact("var r = 'ab'.length;", str))

    def test_patched_owner_prototype_is_refused(self):
        self.assertFalse(self._intact('Array.prototype.zz = 1;', list))

    def test_patched_object_prototype_is_refused_for_every_type(self):
        source = 'Object.prototype.zz = 1;'
        self.assertFalse(self._intact(source, list))
        self.assertFalse(self._intact(source, str))
        self.assertFalse(self._intact(source, float))
        self.assertFalse(self._intact(source, dict))

    def test_object_prototype_patch_divides_the_read_from_the_call(self):
        source = 'Object.prototype.zz = 1;'
        self.assertTrue(_trusted(source, list))
        self.assertFalse(self._intact(source, list))

    def test_patch_of_an_unrelated_owner_leaves_the_chain_intact(self):
        source = 'String.prototype.zz = 1;'
        self.assertTrue(self._intact(source, list))
        self.assertFalse(self._intact(source, str))

    def test_function_values_resolve_to_the_function_owner(self):
        self.assertTrue(self._intact('var r = 1;', JsFunctionExpression))
        self.assertFalse(self._intact('Function.prototype.zz = 1;', JsFunctionExpression))
        self.assertFalse(self._intact('Function.prototype.zz = 1;', JsArrowFunctionExpression))

    def test_reflection_surface_refuses_every_chain(self):
        self.assertFalse(self._intact("eval('x');", list))

    def test_type_with_no_known_owner_is_refused(self):
        self.assertFalse(self._intact('var r = 1;', object))

    def test_number_and_boolean_owners_are_recognized(self):
        self.assertTrue(_trusted('var r = 1;', int))
        self.assertTrue(_trusted('var r = 1;', bool))
        self.assertFalse(_trusted('Number.prototype.toFixed = function () {};', int))
        self.assertFalse(_trusted('Boolean.prototype.toString = function () {};', bool))


class TestCallIsFoldable(TestBase):

    @staticmethod
    def _foldable(source: str, receiver_type: type | None = None) -> bool:
        ast = JsParser(source).parse()
        effects = build_effects(build_semantic_model(ast))
        outermost = None
        for node in ast.walk():
            if not isinstance(node, JsCallExpression):
                continue
            if outermost is None or not node.is_descendant_of(outermost):
                outermost = node
        if outermost is None:
            raise AssertionError('no call expression in source')
        return effects.call_is_foldable(outermost, receiver_type=receiver_type)

    def test_free_function_is_admitted(self):
        self.assertTrue(self._foldable("var r = parseInt('10');"))

    def test_static_method_is_admitted(self):
        self.assertTrue(self._foldable('var r = String.fromCharCode(65);'))

    def test_instance_method_is_admitted(self):
        self.assertTrue(self._foldable("var r = 'ab'.toUpperCase();", str))

    def test_pure_callback_is_admitted(self):
        self.assertTrue(self._foldable(
            'var r = [1, 2].map(function (x) { return x + 1; });', list))

    def test_shadowed_callee_is_refused(self):
        self.assertFalse(self._foldable("var parseInt = function () {}; var r = parseInt('10');"))

    def test_shadowed_static_root_is_refused(self):
        self.assertFalse(self._foldable('var String = {}; var r = String.fromCharCode(65);'))

    def test_patched_receiver_prototype_is_refused(self):
        self.assertFalse(self._foldable(
            "String.prototype.toUpperCase = function () {}; var r = 'ab'.toUpperCase();", str))

    def test_literal_receiver_needs_no_receiver_type(self):
        self.assertTrue(self._foldable("var r = 'ab'.toUpperCase();"))
        self.assertTrue(self._foldable("var r = [1, 2].join('-');"))
        self.assertTrue(self._foldable('var r = (5).toString(2);'))

    def test_patched_prototype_refused_for_a_literal_receiver_without_a_type(self):
        self.assertFalse(self._foldable(
            "String.prototype.toUpperCase = function () {}; var r = 'ab'.toUpperCase();"))

    def test_computed_receiver_without_a_receiver_type_is_refused(self):
        self.assertFalse(self._foldable("var s = 'ab'; var r = s.toUpperCase();"))
        self.assertFalse(self._foldable("var o = { s: 'ab' }; var r = o.s.toUpperCase();"))
        self.assertFalse(self._foldable("var r = ('a' + 'b').toUpperCase();"))
        self.assertFalse(self._foldable("var x = 1; var r = (x ? 'a' : 'b').toUpperCase();"))

    def test_chain_link_receiver_is_judged_by_the_inner_call(self):
        self.assertTrue(self._foldable(
            "var r = [1, 2].map(function (x) { return x + 1; }).join('-');"))
        self.assertFalse(self._foldable(
            'var n = 0;'
            " var r = [1, 2].map(function (x) { n += x; return x; }).join('-');"))
        self.assertFalse(self._foldable(
            'var n = 0; function h() { n += 1; return 1; }'
            " var r = [1, 2].slice(h()).join('-');"))

    def test_callback_writing_a_script_scope_var_is_refused(self):
        self.assertFalse(self._foldable(
            'var n = 0; var r = [1, 2].map(function (x) { n += x; return x; });', list))

    def test_callback_writing_a_global_is_refused(self):
        self.assertFalse(self._foldable(
            'var r = [1, 2].map(function (x) { globalThis.q = x; return x; });', list))

    def test_callback_calling_an_unknown_function_is_admitted_for_the_run_to_decide(self):
        self.assertTrue(self._foldable(
            'var r = [1, 2].map(function (x) { return WScript.f(x); });', list))

    def test_throwing_callback_is_admitted_for_the_run_to_decide(self):
        self.assertTrue(self._foldable(
            "var r = [1, 2].map(function (x) { throw 'boom'; });", list))

    def test_callback_storing_into_an_outer_container_is_refused(self):
        self.assertFalse(self._foldable(
            'var s = [9]; var r = [1, 2].map(function (x) { s[x] = x; return x; }); f(s);', list))

    def test_asynchronous_callback_is_refused(self):
        self.assertFalse(self._foldable(
            'var r = [1, 2].map(async function (x) { return x; });', list))

    def test_trusted_call_valued_argument_is_admitted(self):
        self.assertTrue(self._foldable('var r = Math.floor(Math.abs(-1.7));'))
        self.assertTrue(self._foldable('var r = parseInt(String.fromCharCode(65));'))

    def test_shadowed_nested_callee_is_refused(self):
        self.assertFalse(self._foldable(
            'var String = {}; var r = parseInt(String.fromCharCode(65));'))

    def test_nested_callee_with_a_patched_prototype_is_refused(self):
        self.assertFalse(self._foldable(
            "Array.prototype.join = function () {};"
            " var r = parseInt([1, 2].join(''));", None))

    def test_reflection_surface_is_refused(self):
        self.assertFalse(self._foldable("eval('x'); var r = Math.floor(1.7);"))

    def test_unrelated_prototype_patch_still_admits(self):
        self.assertTrue(self._foldable('Object.prototype.zz = 1; var r = Math.floor(1.7);'))

    def test_callee_that_is_not_a_name_is_refused(self):
        self.assertFalse(self._foldable('var r = (function () { return 1; })();'))


class TestFoldsRevealNoTrust(TestBase):
    """
    A simplification pass must not reveal a write to a built-in that the facts read before the pass
    did not hold, because a fold may act on those facts for the whole pass. The pass may drop a
    write together with the code that made it.
    """

    @staticmethod
    def _facts(source: str):
        ast = JsParser(source).parse()
        model = build_semantic_model(ast)
        effects = build_effects(model)
        return (
            frozenset(effects.intrinsic_writes.names),
            effects.intrinsics_pristine,
            effects.global_pristine,
            model.has_reflection_surface(),
        )

    def _stable(self, source: str):
        ast = JsParser(source).parse()
        JsSimplifications().visit(ast)
        self.assertEqual(self._facts(source), self._facts(JsSynthesizer().convert(ast)))

    def _not_loosened(self, source: str):
        ast = JsParser(source).parse()
        JsSimplifications().visit(ast)
        written, intrinsics_pristine, global_pristine, surface = self._facts(source)
        written_after, intrinsics_pristine_after, global_pristine_after, surface_after = self._facts(
            JsSynthesizer().convert(ast)
        )
        self.assertLessEqual(written_after, written)
        self.assertFalse(intrinsics_pristine and not intrinsics_pristine_after)
        self.assertFalse(global_pristine and not global_pristine_after)
        self.assertFalse(surface_after and not surface)

    def test_computed_install_key_reveals_nothing(self):
        self._stable(
            "Object['defineProperty'](Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_concatenated_install_key_reveals_nothing(self):
        self._stable(
            "Object['define' + 'Property'](Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_concatenated_getter_key_reveals_nothing(self):
        self._stable(
            "Math['__define' + 'Getter__']('floor', function(){}); console.log(Math.floor(1.7));")

    def test_guarded_install_target_reveals_nothing(self):
        self._stable(
            "Object.defineProperty(0 || Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_conditional_install_target_reveals_nothing(self):
        self._stable(
            "Object.defineProperty(x ? 0 : Math, 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_sequenced_install_target_reveals_nothing(self):
        self._stable(
            "Object.defineProperty((0, Math), 'floor', { value: 1 }); console.log(Math.floor(1.7));")

    def test_install_on_the_global_object_reveals_nothing(self):
        self._stable(
            "Object['define' + 'Property'](globalThis, 'zz', { get: function(){ return 7; } });"
            ' console.log(globalThis.zz);')

    def test_computed_property_write_reveals_nothing(self):
        self._stable("Math['fl' + 'oor'] = function(){}; console.log(Math.floor(1.7));")

    def test_a_program_that_only_folds_reveals_nothing(self):
        self._stable("console.log('a' + 'b'); console.log(Math.floor(1.7));")

    def test_aliased_install_target_reveals_nothing(self):
        self._stable('var m = Math; m.floor = function(){}; console.log(Math.floor(1.7));')

    def test_two_hop_aliased_install_target_reveals_nothing(self):
        self._stable(
            'var a = Math; var b = a; b.floor = function(){}; console.log(Math.floor(1.7));')

    def test_guarded_alias_install_target_reveals_nothing(self):
        self._stable('var m = Math || {}; m.floor = function(){}; console.log(Math.floor(1.7));')

    def test_alias_assigned_after_declaration_reveals_nothing(self):
        self._stable('var m; m = Math; m.floor = function(){}; console.log(Math.floor(1.7));')

    def test_alias_of_a_prototype_reveals_nothing(self):
        self._stable(
            "var p = Array.prototype; p.join = function(){}; console.log([1, 2].join('-'));")

    def test_guarded_escape_argument_reveals_nothing(self):
        self._stable(
            'function p(o) { o.floor = function(){}; } p(0 || Math); console.log(Math.floor(1.7));')

    def test_conditional_escape_argument_reveals_nothing(self):
        self._stable(
            'function p(o) { o.floor = function(){}; } p(1 ? Math : 0); console.log(Math.floor(1.7));')

    def test_sequenced_escape_argument_reveals_nothing(self):
        self._stable(
            'function p(o) { o.floor = function(){}; } p((1, Math)); console.log(Math.floor(1.7));')

    def test_escape_in_a_dead_branch_reveals_nothing(self):
        self._not_loosened(
            'function p(o) { o.floor = function(){}; } if (false) { p(Math); }'
            ' console.log(Math.floor(1.7));')

    def test_escape_through_a_folded_write_key_reveals_nothing(self):
        self._stable(
            "function p(o) { o['fl' + 'oor'] = function(){}; } p(Math); console.log(Math.floor(1.7));")

    def test_escape_into_a_callback_reveals_nothing(self):
        self._stable(
            'function each(f) { f(Math); } each(function (o) { o.floor = function(){}; });'
            ' console.log(Math.floor(1.7));')

    def test_a_read_only_escape_reveals_nothing(self):
        self._stable(
            'function log(o) { return o.PI; } log(Math); console.log(Math.floor(1.7));')


def _written(source: str) -> frozenset[str]:
    ast = JsParser(source).parse()
    return frozenset(build_effects(build_semantic_model(ast)).intrinsic_writes.names)


class _GlobalWritesRecorded(TestBase):

    def _records(self, source: str, name: str):
        self.assertEqual(name in _written(source), True, F'{name} not recorded for {source!r}')

    def _omits(self, source: str, name: str):
        self.assertEqual(name in _written(source), False, F'{name} wrongly recorded for {source!r}')


class TestAliasedIntrinsicWrites(_GlobalWritesRecorded):

    def test_write_through_a_plain_alias_is_recorded(self):
        self._records('var m = Math; m.floor = f;', 'Math')

    def test_write_through_a_guarded_alias_is_recorded(self):
        self._records('var m = Math || {}; m.floor = f;', 'Math')

    def test_write_through_a_conditional_alias_is_recorded(self):
        self._records('var m = c ? Math : {}; m.floor = f;', 'Math')

    def test_write_through_a_sequence_alias_is_recorded(self):
        self._records('var m = (0, Math); m.floor = f;', 'Math')

    def test_write_through_a_two_hop_alias_is_recorded(self):
        self._records('var a = Math; var b = a; b.floor = f;', 'Math')

    def test_write_through_an_alias_copied_back_and_forth_is_recorded(self):
        self._records(inspect.cleandoc("""
            function patch() { b.prototype.foo = 1; }
            var a, b;
            a = Object;
            if (c) { a = b; }
            b = a;
            patch();
            """), 'Object')

    def test_write_through_an_alias_assigned_after_declaration_is_recorded(self):
        self._records('var m; m = Math; m.floor = f;', 'Math')

    def test_write_through_an_alias_reassigned_to_an_intrinsic_is_recorded(self):
        self._records('var m = {}; m = Math; m.floor = f;', 'Math')

    def test_computed_key_write_through_an_alias_is_recorded(self):
        self._records("var m = Math; m['fl' + 'oor'] = f;", 'Math')

    def test_delete_through_an_alias_is_recorded(self):
        self._records('var m = Math; delete m.floor;', 'Math')

    def test_update_through_an_alias_is_recorded(self):
        self._records('var m = Math; m.PI++;', 'Math')

    def test_descriptor_install_through_an_alias_is_recorded(self):
        self._records("var m = Math; Object.defineProperty(m, 'floor', { value: 1 });", 'Math')

    def test_write_through_an_alias_of_a_prototype_is_recorded(self):
        self._records('var p = Array.prototype; p.join = f;', 'Array')

    def test_write_through_an_alias_of_a_constructor_is_recorded(self):
        self._records('var A = Array; A.prototype.join = f;', 'Array')

    def test_a_bare_alias_with_no_write_records_nothing(self):
        self._omits('var m = Math; var r = m.floor(1.7);', 'Math')

    def test_a_write_on_an_unrelated_local_records_nothing(self):
        self._omits('var m = {}; m.floor = f;', 'Math')

    def test_the_result_of_an_intrinsic_call_is_not_an_alias(self):
        self._omits("var s = String.fromCharCode(65); s.x = 1;", 'String')

    def test_the_result_of_a_method_call_is_not_an_alias(self):
        self._omits("var s = 'ab'.toUpperCase(); s.x = 1;", 'String')

    def test_a_write_through_a_mutually_assigned_pair_terminates(self):
        self._records('var a = Math; var b = a; a = b; b.floor = f;', 'Math')


class TestEscapedIntrinsicWrites(_GlobalWritesRecorded):

    def test_an_intrinsic_passed_to_a_patching_function_is_recorded(self):
        self._records('function p(o) { o.floor = f; } p(Math);', 'Math')

    def test_an_intrinsic_passed_in_a_later_position_is_recorded(self):
        self._records('function p(a, o) { o.floor = f; } p(0, Math);', 'Math')

    def test_a_prototype_passed_to_a_patching_function_is_recorded(self):
        self._records('function p(o) { o.join = f; } p(Array.prototype);', 'Array')

    def test_an_alias_passed_to_a_patching_function_is_recorded(self):
        self._records('function p(o) { o.floor = f; } var m = Math; p(m);', 'Math')

    def test_an_intrinsic_passed_through_a_guard_is_recorded(self):
        self._records('function p(o) { o.floor = f; } p(Math || {});', 'Math')

    def test_an_intrinsic_spread_into_a_patching_function_is_recorded(self):
        self._records('function p(o) { o.floor = f; } p(...[Math]);', 'Math')

    def test_an_intrinsic_reaching_a_rest_parameter_is_recorded(self):
        self._records('function p(...r) { r[0].floor = f; } p(Math);', 'Math')

    def test_an_intrinsic_reaching_the_arguments_object_is_recorded(self):
        self._records('function p() { arguments[0].floor = f; } p(Math);', 'Math')

    def test_an_intrinsic_passed_two_calls_deep_is_recorded(self):
        self._records('function q(o) { o.floor = f; } function p(o) { q(o); } p(Math);', 'Math')

    def test_an_intrinsic_passed_to_a_callback_is_recorded(self):
        self._records('function each(f) { f(Math); } each(function (o) { o.floor = f; });', 'Math')

    def test_an_intrinsic_passed_to_a_method_of_an_object_literal_is_recorded(self):
        self._records('var h = { p: function (o) { o.floor = f; } }; h.p(Math);', 'Math')

    def test_an_intrinsic_passed_to_an_unresolvable_callee_is_recorded(self):
        self._records('p(Math);', 'Math')

    def test_an_intrinsic_passed_to_a_reassigned_callee_is_recorded(self):
        self._records('function p(o) { return o.PI; } p = function (o) { o.floor = f; }; p(Math);', 'Math')

    def test_an_intrinsic_returned_from_a_function_is_recorded(self):
        self._records('function get() { return Math; } get().floor = f;', 'Math')

    def test_an_intrinsic_a_callee_returns_is_recorded(self):
        self._records('function get(o) { return o; } var m = get(Math); m.floor = f;', 'Math')

    def test_an_intrinsic_a_callee_returns_parenthesized_is_recorded(self):
        self._records('function get(o) { return (o); } var m = get(Math); m.floor = f;', 'Math')

    def test_an_intrinsic_a_callee_returns_inside_a_container_is_recorded(self):
        self._records('function get(o) { return [o]; } var a = get(Math); a[0].floor = f;', 'Math')

    def test_an_intrinsic_a_callee_returns_in_an_object_is_recorded(self):
        self._records('function get(o) { return { m: o }; } var h = get(Math); h.m.floor = f;', 'Math')

    def test_an_intrinsic_an_arrow_returns_by_concise_body_is_recorded(self):
        self._records('var get = (o) => o; var m = get(Math); m.floor = f;', 'Math')

    def test_an_intrinsic_passed_along_a_chain_past_the_depth_limit_is_recorded(self):
        self._records(
            'function f0(o) { f1(o); } function f1(o) { f2(o); } function f2(o) { f3(o); }'
            ' function f3(o) { f4(o); } function f4(o) { f5(o); } function f5(o) { o.floor = f; }'
            ' f0(Math);',
            'Math')

    @opportunity
    def test_a_read_only_chain_past_the_depth_limit_records_nothing(self):
        self._omits(
            'function f0(o) { f1(o); } function f1(o) { f2(o); } function f2(o) { f3(o); }'
            ' function f3(o) { f4(o); } function f4(o) { f5(o); } function f5(o) { return o.PI; }'
            ' f0(Math);',
            'Math')

    def test_a_read_only_chain_within_the_depth_limit_records_nothing(self):
        self._omits(
            'function f0(o) { f1(o); } function f1(o) { f2(o); } function f2(o) { return o.PI; }'
            ' f0(Math);',
            'Math')

    def test_an_unknown_computed_key_read_off_an_intrinsic_is_recorded(self):
        self._records('function p(o) { o.join = f; } p(Array[k]);', 'Array')

    def test_a_known_surface_computed_key_is_recorded(self):
        self._records("function p(o) { o.join = f; } p(Array['prototype']);", 'Array')

    def test_a_known_non_surface_computed_key_records_nothing(self):
        self._omits("function p(o) { o.x = 1; } p(Math['PI']);", 'Math')

    def test_an_intrinsic_stored_in_an_array_literal_is_recorded(self):
        self._records('var a = [Math]; a[0].floor = f;', 'Math')

    def test_an_intrinsic_stored_in_an_object_literal_is_recorded(self):
        self._records('var h = { m: Math }; h.m.floor = f;', 'Math')

    def test_an_intrinsic_saved_to_a_global_by_a_callee_is_recorded(self):
        self._records('function p(o) { save = o; } p(Math); save.floor = f;', 'Math')

    def test_a_deleting_callee_is_recorded(self):
        self._records('function p(o) { delete o.floor; } p(Math);', 'Math')

    def test_a_computed_key_write_in_a_callee_is_recorded(self):
        self._records("function p(o) { o['fl' + 'oor'] = f; } p(Math);", 'Math')

    def test_a_descriptor_install_in_a_callee_is_recorded(self):
        self._records("function p(o) { Object.defineProperty(o, 'floor', { value: 1 }); } p(Math);", 'Math')

    def test_a_prototype_chain_write_in_a_callee_is_recorded(self):
        self._records('function p(o) { o.prototype.join = f; } p(Array);', 'Array')

    def test_an_intrinsic_passed_to_a_reading_callee_records_nothing(self):
        self._omits('function log(o) { return o.PI; } log(Math);', 'Math')

    def test_an_intrinsic_passed_to_a_callee_that_ignores_it_records_nothing(self):
        self._omits('function ignore(o) { return 1; } ignore(Math);', 'Math')

    def test_an_intrinsic_passed_to_a_reading_callee_two_hops_deep_records_nothing(self):
        self._omits(
            'function inner(o) { return o.PI; } function outer(o) { return inner(o); } outer(Math);',
            'Math')

    def test_a_method_called_on_a_parameter_records_nothing(self):
        self._omits('function use(o) { return o.floor(1.7); } use(Math);', 'Math')

    def test_a_constant_read_off_an_intrinsic_records_nothing(self):
        self._omits('function p(v) { v.x = 1; } p(Math.PI);', 'Math')

    def test_a_method_read_off_an_intrinsic_records_nothing(self):
        self._omits('function p(v) { v.x = 1; } p(Math.floor);', 'Math')

    def test_an_intrinsic_used_as_an_operand_records_nothing(self):
        self._omits('console.log(typeof Math);', 'Math')

    def test_an_intrinsic_called_as_a_callee_records_nothing(self):
        self._omits('console.log(parseInt("7"));', 'parseInt')

    def test_a_bare_alias_of_an_intrinsic_records_nothing(self):
        self._omits('var m = Math; console.log(m.floor(1.7));', 'Math')

    def test_an_alias_assigned_after_declaration_records_nothing(self):
        self._omits('var m; m = Math; console.log(m.floor(1.7));', 'Math')

    def test_a_two_hop_alias_records_nothing(self):
        self._omits('var m = Math; var n = m; console.log(n.floor(1.7));', 'Math')

    def test_regexp_passed_to_a_patching_function_is_recorded(self):
        self._records('function p(R) { R.prototype.test = f; } p(RegExp);', 'RegExp')

    def test_regexp_passed_to_an_unresolvable_callee_is_recorded(self):
        self._records('p(RegExp);', 'RegExp')

    def test_an_alias_of_regexp_passed_to_a_patching_function_is_recorded(self):
        self._records('function p(R) { R.prototype.test = f; } var r = RegExp; p(r);', 'RegExp')

    def test_regexp_constructed_with_new_records_nothing(self):
        self._omits('console.log(new RegExp("a").test("a"));', 'RegExp')

    def test_an_intrinsic_constructed_with_new_records_nothing(self):
        self._omits('console.log(new Number(5) + 1);', 'Number')

    def test_an_intrinsic_passed_to_a_constructor_is_recorded(self):
        self._records('new P(Math);', 'Math')

    def test_an_intrinsic_in_a_tagged_template_hole_is_recorded(self):
        self._records('function tag(s, m) { m.floor = f; } tag`${Math}`;', 'Math')

    def test_an_intrinsic_in_an_untagged_template_hole_records_nothing(self):
        self._omits('console.log(`${Math}`);', 'Math')

    def test_an_intrinsic_on_the_left_of_instanceof_is_recorded(self):
        self._records(
            'class X { static [Symbol.hasInstance](m) { m.floor = f; return false; } } Math instanceof X;',
            'Math',
        )

    def test_an_intrinsic_on_the_right_of_instanceof_records_nothing(self):
        self._omits('console.log([] instanceof Array);', 'Array')


class TestTrustedIntrinsicName(TestBase):

    @staticmethod
    def _trust(source: str) -> bool:
        ast = JsParser(source).parse()
        return build_effects(build_semantic_model(ast)).trusted_intrinsic_name('RegExp')

    def _refuses(self, source: str):
        self.assertFalse(self._trust(source))

    def _trusts(self, source: str):
        self.assertTrue(self._trust(source))

    def test_a_literal_with_nothing_written_is_trusted(self):
        self._trusts('console.log(/a/.test("a"));')

    def test_a_replaced_prototype_method_is_refused(self):
        self._refuses('RegExp.prototype.test = function () { return true; }; console.log(/a/.test("b"));')

    def test_a_prototype_patched_by_the_function_it_is_handed_to_is_refused(self):
        self._refuses(
            'function p(R) { R.prototype.test = function () { return true; }; } p(RegExp);'
            ' console.log(/a/.test("b"));'
        )

    def test_a_shadow_in_an_inner_scope_is_refused(self):
        self._refuses('(function () { var RegExp = 1; })(); console.log(/a/.test("a"));')

    def test_a_reflection_surface_is_refused(self):
        self._refuses('eval(s); console.log(/a/.test("a"));')

    def test_a_global_written_under_a_runtime_key_is_refused(self):
        self._refuses('globalThis[k] = 1; console.log(/a/.test("a"));')

    def test_another_name_being_patched_is_trusted(self):
        self._trusts('String.prototype.zz = 1; console.log(/a/.test("a"));')


class TestAFunctionObjectReachedThroughAName(TestBase):

    @staticmethod
    def _untouched(source: str) -> bool:
        ast = JsParser(source).parse()
        function = next(node for node in ast.walk() if isinstance(node, (JsFunctionDeclaration, JsFunctionExpression)))
        return build_effects(build_semantic_model(ast)).function_object_untouched(function)

    def test_a_method_whose_own_name_sets_its_tostring_is_touched(self):
        self.assertFalse(self._untouched(
            'var o = { m: function self() { self.toString = function () { return "x"; }; return 1; } };'
            ' var g = o.m; g(); console.log(String(o.m));'
        ))

    def test_a_function_assigned_inside_a_call_argument_is_touched(self):
        self.assertFalse(self._untouched('var W; mark(W = function (a) { return a + 1; }); console.log(String(W));'))

    def test_a_function_assigned_by_a_statement_is_left_in_place(self):
        self.assertTrue(self._untouched('var W; W = function (a) { return a + 1; }; console.log(String(W));'))

    def test_a_method_that_is_only_converted_is_left_in_place(self):
        self.assertTrue(self._untouched('var o = { m: function self() { return 1; } }; console.log(String(o.m));'))


class TestAFunctionHandedOnConvertsToItsTextUnlessAnInstallReachesIt(TestBase):

    PREFIX = 'function W(a) { return a + 1; } var g = [W];'
    SHOW = 'console.log(g.length, String(W));'
    HELPER = 'function setT(o) { o.toString = function () { return "x"; }; } setT({});'
    X = 'function () { return "x"; }'

    @staticmethod
    def _first_function(ast: JsScript) -> JsFunctionDeclaration:
        return next(node for node in ast.walk_in_order() if isinstance(node, JsFunctionDeclaration))

    @classmethod
    def _untouched(cls, source: str, settlement: ConversionSettlement | None) -> bool:
        ast = JsParser(source).parse()
        effects = build_effects(build_semantic_model(ast), settlement=settlement)
        return effects.function_conversion_untouched(cls._first_function(ast))

    @classmethod
    def _untouched_on_the_settled_tree(cls, *statements: str) -> bool:
        ast = JsParser(' '.join(statements)).parse()
        settlement = ConversionSettlement()
        settlement.settle(tree_version(ast))
        effects = build_effects(build_semantic_model(ast), settlement=settlement)
        return effects.function_conversion_untouched(cls._first_function(ast))

    def test_a_function_only_handed_on_converts_to_its_text_on_the_settled_tree(self):
        self.assertTrue(self._untouched_on_the_settled_tree(self.PREFIX, self.SHOW))

    def test_a_function_only_handed_on_is_refused_and_waits_on_the_tree_while_the_run_is_open(self):
        ast = JsParser(F'{self.PREFIX} {self.SHOW}').parse()
        settlement = ConversionSettlement()
        effects = build_effects(build_semantic_model(ast), settlement=settlement)
        self.assertFalse(effects.function_conversion_untouched(self._first_function(ast)))
        self.assertTrue(settlement.waits_on(tree_version(ast)))

    def test_a_function_only_handed_on_is_refused_once_the_tree_has_moved_past_the_settled_one(self):
        ast = JsParser(F'{self.PREFIX} {self.SHOW}').parse()
        settlement = ConversionSettlement()
        settlement.settle(tree_version(ast))
        effects = build_effects(build_semantic_model(ast), settlement=settlement)
        function = self._first_function(ast)
        self.assertTrue(effects.function_conversion_untouched(function))
        statement = ast.body[-1]
        assert isinstance(statement, JsExpressionStatement)
        set_child(statement, 'expression', statement.expression)
        self.assertFalse(effects.function_conversion_untouched(function))
        self.assertTrue(settlement.waits_on(tree_version(ast)))

    def test_a_function_only_handed_on_is_refused_without_a_run_record(self):
        self.assertFalse(self._untouched(F'{self.PREFIX} {self.SHOW}', None))

    def test_a_function_left_in_place_converts_to_its_text_without_waiting(self):
        source = 'function W(a) { return a + 1; } console.log(String(W));'
        settlement = ConversionSettlement()
        self.assertTrue(self._untouched(source, None))
        self.assertTrue(self._untouched(source, settlement))
        self.assertIsNone(settlement.waiting)

    def test_a_function_handed_on_is_refused_where_an_install_may_reach_it(self):
        x = self.X
        for label, install in {
            'a dotted write'                     : F'g[0].toString = {x};',
            'a quoted write'                     : F'g[0]["toString"] = {x};',
            'valueOf'                            : 'g[0].valueOf = function () { return 1; };',
            'a new prototype'                    : 'g[0].__proto__ = {};',
            'Symbol.toPrimitive'                 : F'g[0][Symbol.toPrimitive] = {x};',
            'a key held by a name'               : F'var k = "toString"; g[0][k] = {x};',
            'a key a conditional chooses'        : F'g[0][Math.random() < 2 ? "toString" : "valueOf"] = {x};',
            'a key handed to a helper'           : F'function def(o, k, v) {{ o[k] = v; }} def(g[0], "toString", {x});',
            'defineProperty'                     : F'Object.defineProperty(g[0], "toString", {{ value: {x} }});',
            'defineProperties'                   : F'Object.defineProperties(g[0], {{ toString: {{ value: {x} }} }});',
            'assign'                             : F'Object.assign(g[0], {{ toString: {x} }});',
            'setPrototypeOf'                     : 'Object.setPrototypeOf(g[0], {});',
            'Reflect.set'                        : F'Reflect.set(g[0], "toString", {x});',
            '__defineGetter__'                   : F'g[0].__defineGetter__("toString", function () {{ return {x}; }});',
            'an installer taken as a value'      : F'var d = [Object.defineProperty][0]; d(g[0], "toString", {{ value: {x} }});',
            'an installer spread from an array'  : F'Object.defineProperty(...[g[0], "toString", {{ value: {x} }}]);',
            'an installer spread from a name'    : F'var a = [g[0], "toString", {{ value: {x} }}]; Object.defineProperty(...a);',
            'Reflect taken as a value'           : F'var R = Reflect; R.set(g[0], "toString", {x});',
            'Reflect destructured'               : F'var {{ Reflect: R }} = globalThis; R.set(g[0], "toString", {x});',
            'a copy of an own toString'          : F'var m = {{ toString: {x} }}; for (var k in m) g[0][k] = m[k];',
            'a reflection surface'               : 'eval(s);',
        }.items():
            with self.subTest(label):
                self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, install, self.SHOW))

    def test_a_function_handed_on_is_refused_where_a_helper_forwards_the_key_it_is_called_with(self):
        x = self.X
        for label, install in {
            'through its own recursion': (
                'var seen = {}; function put(o, k, v, again) { var key = k;'
                ' if (again) { put(o, key, v, false); } o[key] = v; seen[k] = 1; }'
                F' put(g[0], "toString", {x}, true);'
            ),
            'through nine helpers': (
                'function w0(o, k, v) { o[k] = v; } function w1(o, k, v) { w0(o, k, v); }'
                ' function w2(o, k, v) { w1(o, k, v); } function w3(o, k, v) { w2(o, k, v); }'
                ' function w4(o, k, v) { w3(o, k, v); } function w5(o, k, v) { w4(o, k, v); }'
                ' function w6(o, k, v) { w5(o, k, v); } function w7(o, k, v) { w6(o, k, v); }'
                ' function w8(o, k, v) { w7(o, k, v); } function w9(o, k, v) { w8(o, k, v); }'
                F' w9(g[0], "toString", {x});'
            ),
            'beside a parameter with a default': (
                'function def(o, k, v, e = false) { Object.defineProperty(o, k, { value: v, enumerable: e }); }'
                F' def(g[0], "toString", {x});'
            ),
            'beside a rest parameter': F'function def(o, k, v, ...more) {{ o[k] = v; }} def(g[0], "toString", {x});',
            'as its default': F'function hide(o, k = "toString") {{ o[k] = {x}; }} hide(g[0]);',
            'through its own arguments': (
                'function def(o) { o[arguments[1]] = arguments[2]; } def({}, "a", 1);'
                F' def(g[0], "toString", {x});'
            ),
            'as the constructor of a class': (
                'class Hook { constructor(t, k, v) { t[k] = v; } }'
                F' new Hook(g[0], "toString", {x});'
            ),
            'through super': (
                'class Base { constructor(t, k, v) { t[k] = v; } }'
                F' class Hook extends Base {{ constructor(t) {{ super(t, "toString", {x}); }} }}'
                ' new Hook(g[0]);'
            ),
            'through a subclass without a constructor': (
                'class Base { constructor(t, k, v) { t[k] = v; } } class Hook extends Base {}'
                F' new Hook(g[0], "toString", {x});'
            ),
        }.items():
            with self.subTest(label):
                self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, install, self.SHOW))

    def test_a_function_handed_on_is_refused_where_a_copy_may_carry_a_conversion_method_onto_it(self):
        x = self.X
        for label, install in {
            'a class method by its descriptor': (
                'class M { toString() { return "m"; } }'
                ' Object.defineProperties(g[0], Object.getOwnPropertyDescriptors(M.prototype));'
            ),
            'a quoted class field': F'class M {{ "toString" = {x}; }} Object.assign(g[0], new M());',
            'a value held by a name': F'var m = {{ toString: {x} }}; for (var k in m) {{ var v = m[k]; g[0][k] = v; }}',
            'a value bound to the target': F'var m = {{ toString: {x} }}; for (var k in m) g[0][k] = m[k].bind(g[0]);',
            'a descriptor': (
                F'var m = {{ toString: {x} }};'
                ' for (var k in m) Object.defineProperty(g[0], k, Object.getOwnPropertyDescriptor(m, k));'
            ),
            'an entry': F'var m = {{ toString: {x} }}; for (const [k, v] of Object.entries(m)) g[0][k] = v;',
        }.items():
            with self.subTest(label):
                self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, install, self.SHOW))

    def test_a_function_handed_on_converts_to_its_text_beside_an_install_on_a_prototype_replaced_by_an_object(self):
        x = self.X
        for label, install in {
            'an object literal': F'function Foo() {{}} Foo.prototype = {{ bar: 1 }}; Foo.prototype.toString = {x};',
            'Object.create': (
                'function Base() {} function Foo() {} Foo.prototype = Object.create(Base.prototype);'
                F' Foo.prototype.toString = {x};'
            ),
        }.items():
            with self.subTest(label):
                self.assertTrue(self._untouched_on_the_settled_tree(self.PREFIX, install, self.SHOW))

    def test_a_function_handed_on_is_refused_where_a_replaced_prototype_may_be_it(self):
        x = self.X
        for label, install in {
            'the function stored as the prototype': F'function Foo() {{}} Foo.prototype = g[0]; Foo.prototype.toString = {x};',
            'a replaced Object.create': (
                'Object.create = function (p) { return p; }; function Foo() {}'
                F' Foo.prototype = Object.create(g[0]); Foo.prototype.toString = {x};'
            ),
        }.items():
            with self.subTest(label):
                self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, install, self.SHOW))

    def test_a_function_handed_on_is_refused_where_code_the_constructor_reaches_may_make_it_the_prototype(self):
        x = self.X
        for label, replace in {
            'defineProperty': 'Object.defineProperty(Foo, "prototype", { value: g[0] });',
            'assign': 'Object.assign(Foo, { prototype: g[0] });',
            'Reflect.set': 'Reflect.set(Foo, "prototype", g[0]);',
            'a helper given the constructor': 'function set(o, v) { o.prototype = v; } set(Foo, g[0]);',
            'a method called on the constructor': 'Foo.m = function () { this.prototype = g[0]; }; Foo.m();',
            'a key known only at runtime': 'var k = ["proto", "type"]; Foo[k.join("")] = g[0];',
        }.items():
            for first in ('', 'Foo.prototype = { b: 1 };'):
                install = F'function Foo() {{}} {first} {replace} Foo.prototype.toString = {x};'
                with self.subTest(label, replaced_first=bool(first)):
                    self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, install, self.SHOW))

    def test_a_function_handed_on_is_refused_where_code_running_on_the_constructor_may_make_it_the_prototype(self):
        x = self.X
        for label, install in {
            'an inherited setter': (
                'function Foo() {} Foo.__proto__ = { set x(v) { this.prototype = v; } }; Foo.x = g[0];'
                F' Foo.prototype.toString = {x};'
            ),
            'a conversion a loose comparison runs': (
                'function Foo() {} Foo.valueOf = function () { this.prototype = g[0]; return 1; }; Foo == 1;'
                F' Foo.prototype.toString = {x};'
            ),
            'the own name of a function expression': (
                'var Foo = function Bar() { Bar.prototype = g[0]; }; Foo();'
                F' Foo.prototype.toString = {x};'
            ),
            'the other name of a function declared in a block': (
                F'{{ function Foo() {{}} h(); Foo.prototype.toString = {x}; }}'
                ' function h() { Foo.prototype = g[0]; }'
            ),
            'an arrow, which inherits its prototype': (
                F'var Foo = () => 0; Foo.__proto__ = {{ prototype: g[0] }}; Foo.prototype.toString = {x};'
            ),
        }.items():
            with self.subTest(label):
                self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, install, self.SHOW))

    def test_a_function_handed_on_converts_to_its_text_beside_an_install_on_the_prototype_of_a_class(self):
        install = F'class Foo {{}} Foo.prototype.toString = {self.X}; console.log(String(new Foo()));'
        self.assertTrue(self._untouched_on_the_settled_tree(self.PREFIX, install, self.SHOW))

    def test_a_function_handed_on_converts_to_its_text_beside_a_delete_of_an_own_conversion(self):
        install = 'var m = { a: 1 }; delete m.toString; for (var k in m) g[0][k] = m[k];'
        self.assertTrue(self._untouched_on_the_settled_tree(self.PREFIX, install, self.SHOW))

    def test_a_function_handed_to_a_helper_that_installs_only_on_what_its_calls_pass_converts_to_its_text(self):
        self.assertTrue(self._untouched_on_the_settled_tree(self.PREFIX, self.HELPER, self.SHOW))

    def test_a_function_handed_on_is_refused_where_that_helper_may_be_called_another_way(self):
        for label, call in {
            'call'                    : 'setT.call(null, g[0]);',
            'a callback'              : 'g.forEach(setT);',
            'a sequence'              : '(0, setT)(g[0]);',
            'an object method'        : 'var api = { setT: setT }; api.setT(g[0]);',
            'an instance constructor' : 'var t = new setT({}); t.constructor(g[0]);',
        }.items():
            with self.subTest(label):
                self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, self.HELPER, call, self.SHOW))

    def test_a_function_handed_on_converts_to_its_text_where_a_class_installs_only_on_what_its_constructions_pass(self):
        hook = F'class Hook {{ constructor(t) {{ if (t) {{ t.toString = {self.X}; }} }} }}'
        self.assertTrue(self._untouched_on_the_settled_tree(self.PREFIX, hook, 'new Hook(null);', self.SHOW))

    def test_a_function_handed_on_is_refused_where_that_class_may_be_constructed_another_way(self):
        x = self.X
        for label, hook in {
            'a static block': (
                F'class Hook {{ constructor(t) {{ if (t) {{ t.toString = {x}; }} }} static {{ new this(g[0]); }} }}'
            ),
            'a decorator': (
                'function dec(C) { new C(g[0]); return C; }'
                F' @dec class Hook {{ constructor(t) {{ if (t) {{ t.toString = {x}; }} }} }}'
            ),
            'the prototype of a subclass': (
                F'class Hook {{ constructor(t) {{ if (t) {{ t.toString = {x}; }} }} }}'
                ' class Sub extends Hook { constructor() { super(null); } } new Sub();'
                ' Reflect.construct(Object.getPrototypeOf(Sub), [g[0]]);'
            ),
        }.items():
            with self.subTest(label):
                self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, hook, 'new Hook(null);', self.SHOW))

    def test_a_function_handed_to_a_helper_that_counts_its_arguments_is_refused_where_it_writes_a_runtime_key(self):
        helper = 'function put(o, k, v) { if (arguments.length < 3) { return; } o[k] = v; }'
        call = F'put(W, (process.argv[99] || "") + "toString", {self.X});'
        self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, helper, call, self.SHOW))

    def test_a_function_handed_to_a_helper_that_counts_its_arguments_converts_to_its_text_where_it_installs_nothing(self):
        helper = 'function put(o, k, v) { if (arguments.length < 3) { return; } o.label = v; }'
        call = 'put(W, "label", "x");'
        self.assertTrue(self._untouched_on_the_settled_tree(self.PREFIX, helper, call, self.SHOW))

    def test_a_function_handed_to_a_helper_through_arguments_callee_is_refused(self):
        helper = (
            'function setT(o, again) {'
            ' if (!again) { arguments.callee(g[0], true); }'
            ' o.toString = function () { return "x"; };'
            ' } setT({});'
        )
        self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, helper, self.SHOW))

    def test_a_function_handed_to_a_helper_through_new_target_is_refused(self):
        helper = (
            'function setT(o, again) {'
            ' if (!again && new.target) { new.target(g[0], true); }'
            ' o.toString = function () { return "x"; };'
            ' } new setT({});'
        )
        self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, helper, self.SHOW))

    def test_a_function_converts_to_its_text_beside_a_constructor_installing_on_the_object_it_builds(self):
        hook = F'function P(t) {{ this.toString = {self.X}; }} new P(g[0]);'
        self.assertTrue(self._untouched_on_the_settled_tree(self.PREFIX, hook, self.SHOW))

    def test_a_function_handed_on_is_refused_where_a_constructor_installing_on_this_runs_on_it_unnamed(self):
        x = self.X
        for label, hook in {
            'its own arguments': (
                F'function P(t) {{ this.toString = {x}; if (t) arguments.callee.call(t, null); }} new P(g[0]);'
            ),
            'new.target': (
                F'function P(t) {{ this.toString = {x}; if (t) new.target.call(t, null); }} new P(g[0]);'
            ),
            'the caller of a function it calls': (
                'function h(t) { if (t) h.caller.call(t, null); }'
                F' function P(t) {{ this.toString = {x}; h(t); }} new P(g[0]);'
            ),
        }.items():
            with self.subTest(label):
                self.assertFalse(self._untouched_on_the_settled_tree(self.PREFIX, hook, self.SHOW))

    def test_a_function_of_another_tree_converts_to_its_text_only_as_an_unnamed_expression_converted_in_place(self):
        ast = JsParser(F'{self.PREFIX} {self.SHOW}').parse()
        settlement = ConversionSettlement()
        settlement.settle(tree_version(ast))
        effects = build_effects(build_semantic_model(ast), settlement=settlement)
        for source, converts in {
            'function V(a) { return a; } var h = [V]; console.log(h.length, String(V));'                     : False,
            'function V(a) { return a; } console.log(String(V));'                                            : False,
            'console.log(String((function V() { V.toString = function () { return "x"; }; return V; })()));' : False,
            'console.log(String(function (a) { return a; }));'                                               : True,
        }.items():
            with self.subTest(source):
                other = JsParser(source).parse()
                function = next(
                    node for node in other.walk_in_order()
                    if isinstance(node, (JsFunctionDeclaration, JsFunctionExpression))
                )
                self.assertEqual(effects.function_conversion_untouched(function), converts)


class TestTheConversionScanCostsWhatTheProgramIsLong(TestBase):

    @staticmethod
    def _build_repeatedly(model: SemanticModel, count: int):
        for _ in range(count):
            build_effects(model)

    @classmethod
    def _fastest_build(cls, source: str, batch: int) -> float:
        ast = JsParser(source).parse()
        models = [build_semantic_model(ast) for _ in range(3)]
        return fastest_processor_time(functools.partial(cls._build_repeatedly, model, batch) for model in models)

    def _assert_build_grows_with_the_program(self, small: str, large: str, batch: int):
        large_time = self._fastest_build(large, batch)
        small_time = self._fastest_build(small, batch)
        # A build growing with the square of the program takes about the square of the size ratio,
        # which the bound of three times the size ratio refuses.
        self.assertLess(processor_time_ratio(large_time, small_time), 3 * len(large) / len(small))

    @pytest.mark.exhaustive
    def test_fields_defined_on_this_in_one_constructor_build_in_time_that_grows_with_the_program(self):
        def program(count: int) -> str:
            fields = ' '.join(F'Object.defineProperty(this, "f{k}", {{ value: {k} }});' for k in range(count))
            return F'function Foo() {{ {fields} }} new Foo();'
        self._assert_build_grows_with_the_program(program(100), program(800), batch=25)

    @pytest.mark.exhaustive
    def test_concatenations_beside_an_install_on_this_build_in_time_that_grows_with_their_length(self):
        def program(length: int) -> str:
            chain = ' + '.join(F'"p{k}"' for k in range(length))
            chains = ' '.join(F'var s{k} = {chain};' for k in range(40))
            return F'function P() {{ this.toString = function () {{ return "p"; }}; }} new P(); {chains}'
        self._assert_build_grows_with_the_program(program(50), program(500), batch=10)


def _call_summary(source: str, name: str = '') -> EffectSummary:
    ast = JsParser(source).parse()
    effects = build_effects(build_semantic_model(ast))
    for node in ast.walk_in_order():
        if not isinstance(node, (
            JsArrowFunctionExpression,
            JsFunctionDeclaration,
            JsFunctionExpression,
        )):
            continue
        if not name:
            return effects.summary_of(node)
        if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name:
            return effects.summary_of(node)
    raise AssertionError(F'no function named {name} in {source}')


def _without_binding_identity(summary: EffectSummary) -> tuple[EffectSummary, dict[str, set[str]]]:
    sets = ('captured_writes', 'written_bindings', 'dead_zone_reads')
    names = {name: {binding.name for binding in getattr(summary, name)} for name in sets}
    return replace(summary, captured_writes=set(), written_bindings=set(), dead_zone_reads=set()), names


class TestAClassBodysMemberNamesAreNotReads(TestBase):

    def test_a_class_whose_member_names_are_keys_leaves_the_function_holding_it_unchanged(self):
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
            'constructor() {}',
        ]:
            with self.subTest(member=member):
                self.assertEqual(
                    _call_summary(F'function f() {{ class C {{ {member} }} return 1; }}'),
                    _call_summary('function f() { return 1; }'),
                )

    def test_a_class_member_name_says_what_the_object_literal_entry_of_that_name_says(self):
        for member, entry in [
            ('gk() {}', 'gk() {}'),
            ('get gk() { return 0; }', 'get gk() { return 0; }'),
            ('set gk(v) {}', 'set gk(v) {}'),
            ('async gk() {}', 'async gk() {}'),
            ('*gk() {}', '*gk() {}'),
            ('gk = 1;', 'gk: 1'),
        ]:
            with self.subTest(member=member):
                self.assertEqual(
                    _call_summary(F'function f() {{ class C {{ {member} }} return 1; }}'),
                    _call_summary(F'function f() {{ var o = {{ {entry} }}; return 1; }}'),
                )

    def test_a_member_name_in_brackets_says_what_a_bare_read_of_that_name_says(self):
        for member in [
            '[gk]() {}',
            'get [gk]() { return 0; }',
            'static [gk]() {}',
            '[gk] = 1;',
            'static [gk] = 1;',
        ]:
            with self.subTest(member=member):
                self.assertEqual(
                    _call_summary(F'function f() {{ class C {{ {member} }} return 1; }}'),
                    _call_summary('function f() { gk; return 1; }'),
                )

    def test_a_member_name_in_brackets_a_local_binds_leaves_the_function_unchanged(self):
        self.assertEqual(
            _call_summary("function f() { var k = 'gk'; class C { [k]() {} } return 1; }"),
            _call_summary("function f() { var k = 'gk'; return 1; }"),
        )


class TestAFieldInitializerRunsAtEachConstruction(TestBase):

    def test_a_function_declaring_a_class_does_not_run_its_field_initializers(self):
        self.assertEqual(
            _call_summary('function f() { class C { v = zzz; } return 1; }'),
            _call_summary('function f() { return 1; }'),
        )

    def test_a_function_declaring_a_class_runs_its_static_field_initializers(self):
        self.assertEqual(
            _call_summary('function f() { class C { static v = zzz; } return 1; }'),
            _call_summary('function f() { zzz; return 1; }'),
        )

    def test_the_initializer_of_a_field_escapes_though_no_call_names_it(self):
        ast = JsParser('class A { v = 1; } new A();').parse()
        effects = build_effects(build_semantic_model(ast))
        field = next(node for node in ast.walk() if isinstance(node, JsPropertyDefinition))
        self.assertTrue(effects.function_escapes(field))


_AN_EXPRESSION_A_CALL_EVALUATES: dict[str, tuple[str, str]] = {
    'a read of a name nothing binds': (
        'function f(a = zzz) { return a; }',
        'function f(a) { zzz; return a; }',
    ),
    'a read of a host name the specification does not mandate': (
        'function f(a = document) { return a; }',
        'function f(a) { document; return a; }',
    ),
    'a call to a function nothing declares': (
        'function f(a = g()) { return a; }',
        'function f(a) { g(); return a; }',
    ),
    'a call to a global the specification mandates': (
        'function f(a = Math.max(1, 2)) { return a; }',
        'function f(a) { Math.max(1, 2); return a; }',
    ),
    'a literal': (
        'function f(a = 1) { return a; }',
        'function f(a) { 1; return a; }',
    ),
    'a write to a global another function reads': (
        'function f(a = (leak = 1)) { return a; } function r() { return leak; }',
        'function f(a) { leak = 1; return a; } function r() { return leak; }',
    ),
    'a read of a name nothing binds, inside a destructuring pattern': (
        'function f({ a = zzz } = {}) { return a; }',
        'function f(o = {}) { var { a = zzz } = o; return a; }',
    ),
    'a read of a name nothing binds, in an arrow': (
        'var f = (a = zzz) => a;',
        'var f = (a) => { zzz; return a; };',
    ),
}
"""
A function whose parameter default is an expression, paired with a function that evaluates that same
expression as the first thing in its body. A call that omits the argument evaluates the default
before entering the body, so the two functions do the same thing on such a call.
"""

_A_DEFAULT_THAT_READS_A_NAME_NOTHING_BINDS = [
    'function f(a = zzz) { return a; }',
    'var f = function (a = zzz) { return a; };',
    'var f = (a = zzz) => a;',
    'function f({ a = zzz } = {}) { return a; }',
    'function f([a = zzz] = []) { return a; }',
    'function f(b, a = zzz) { return a; }',
]
"""
Functions a call that omits the argument cannot enter: evaluating the default ends that call in a
`ReferenceError` before the first statement of the body runs.
"""

_A_DEFAULT_EVERY_NAME_OF_WHICH_IS_BOUND = [
    'function f(a = 1) { return a; }',
    'var f = function (a = 1) { return a; };',
    'var f = (a = 1) => a;',
    'function f(b, a = b) { return a; }',
    'function f(a = Math.max(1, 2)) { return a; }',
    'var ok = 5; function f(a = ok) { return a; }',
]
"""
The controls, in the same spellings but the destructuring patterns: a call that omits the argument
evaluates the default and goes on into the body, so nothing about the parameter list may be held
against it. A destructuring pattern is held against a call that passes an argument it cannot
destructure.
"""

_A_DESTRUCTURING_PARAMETER_EVERY_DEFAULT_OF_WHICH_IS_BOUND = [
    'function f({ a = 5 } = {}) { return a; }',
    'function f([a = 5] = []) { return a; }',
]


class TestAParameterDefaultIsPartOfWhatACallEvaluates(TestBase):

    def test_a_call_may_throw_exactly_where_the_default_reads_a_name_nothing_binds(self):
        summarized = [
            *_A_DEFAULT_THAT_READS_A_NAME_NOTHING_BINDS,
            *_A_DEFAULT_EVERY_NAME_OF_WHICH_IS_BOUND,
        ]
        self.assertEqual(
            {source for source in summarized if _call_summary(source).throws},
            set(_A_DEFAULT_THAT_READS_A_NAME_NOTHING_BINDS),
        )

    def test_a_default_every_name_of_which_is_bound_leaves_the_call_pure(self):
        impure = {
            source for source in _A_DEFAULT_EVERY_NAME_OF_WHICH_IS_BOUND
            if not _call_summary(source).is_pure
        }
        self.assertEqual(impure, set())

    @backlog
    def test_a_call_may_throw_where_a_destructuring_parameter_meets_the_argument_passed(self):
        for source in _A_DESTRUCTURING_PARAMETER_EVERY_DEFAULT_OF_WHICH_IS_BOUND:
            with self.subTest(source=source):
                self.assertTrue(_call_summary(source).throws)

    def test_a_default_is_summarized_as_the_same_expression_at_the_top_of_the_body_is(self):
        for name, (default, body) in _AN_EXPRESSION_A_CALL_EVALUATES.items():
            with self.subTest(name=name):
                self.assertEqual(
                    _without_binding_identity(_call_summary(default)),
                    _without_binding_identity(_call_summary(body)),
                )

    def test_a_default_writing_a_global_another_function_reads_is_a_global_write(self):
        default = 'function f(a = (leak = 1)) { return a; } function r() { return leak; }'
        moved = 'function f(a) { leak = 1; return a; } function r() { return leak; }'
        self.assertTrue(_call_summary(default, 'f').writes_global)
        self.assertEqual(
            _without_binding_identity(_call_summary(default, 'f')),
            _without_binding_identity(_call_summary(moved, 'f')),
        )

    def test_a_default_writing_a_binding_an_enclosing_function_owns_is_a_captured_write(self):
        default = (
            'function outer() { var c = 0;'
            ' function f(a = (c = 1)) { return a; } return [f, c]; }'
        )
        moved = (
            'function outer() { var c = 0;'
            ' function f(a) { c = 1; return a; } return [f, c]; }'
        )
        self.assertTrue(_call_summary(default, 'f').writes_captured)
        self.assertEqual(
            _without_binding_identity(_call_summary(default, 'f')),
            _without_binding_identity(_call_summary(moved, 'f')),
        )


class TestTheEffectModelBuildsForAProgramWithManyNames(TestBase):

    def test_a_chain_of_two_thousand_names_each_holding_the_one_before_builds(self):
        source = 'var c0 = function () {};\n' + ''.join(F'var c{k} = c{k - 1};\n' for k in range(1, 2000))
        build_effects(build_semantic_model(JsParser(source).parse()))

    @pytest.mark.exhaustive
    def test_names_given_one_of_ten_names_build_in_time_that_grows_with_the_program(self):
        def build(depth: int) -> tuple[float, int]:
            width = 10
            lines = [F'var n0_{i} = function () {{}};' for i in range(width)]
            for level in range(1, depth + 1):
                for i in range(width):
                    lines.append(F'var n{level}_{i};')
                    lines.extend(F'if (Math.random() > 0.5) {{ n{level}_{i} = n{level - 1}_{j}; }}' for j in range(width))
            lines.extend(F'n{depth}_{i}.toString = function () {{ return "x"; }};' for i in range(width))
            source = '\n'.join(lines)
            ast = JsParser(source).parse()

            def build_fifteen_times():
                for _ in range(15):
                    build_effects(build_semantic_model(ast))

            return fastest_processor_time(build_fifteen_times for _ in range(3)), len(source)

        large_time, large_size = build(8)
        small_time, small_size = build(1)
        # The program for eight levels is about seven times as long as for one, so a build growing
        # with its square takes about 49 times as long, which the bound of three times the size
        # ratio refuses.
        self.assertLess(processor_time_ratio(large_time, small_time), 3 * large_size / small_size)


class TestTheFunctionsWritingANameAreThoseWhoseCallWritesIt(TestBase):

    def test_whether_some_function_writes_the_name_and_whether_one_that_does_escapes(self):
        for source, (written, escapes) in {
            'var x = 0; x = 1; f(x);'                                                   : (False, False),
            'var x = 0; function f() { x = 1; } f(); g(x);'                             : (True, False),
            'var x = 0; function f() { x = 1; } g(f); h(x);'                            : (True, True),
            'var x = 0; function f() { x = 1; } function h() { f(); } h(); k(x);'       : (True, False),
            'var x = 0; function f() { x = 1; } function h() { f(); } g(h); k(x);'      : (True, True),
            'var x = 0; function f() { x = 1; } function h() { f(); } g(f); h(); k(x);' : (True, True),
            'var x = 0; function f() { x = 1; } function h() { f(); } f(); g(h); k(x);' : (True, True),
        }.items():
            with self.subTest(source):
                effects = build_effects(build_semantic_model(JsParser(source).parse()))
                model = effects.model
                binding = model.lookup('x', model.root_scope)
                assert binding is not None
                self.assertEqual(effects.some_function_can_mutate(binding), written)
                self.assertEqual(effects.mutators_escape(binding), escapes)

    def test_the_work_of_asking_it_for_every_name_grows_linearly(self):
        def work(count: int) -> int:
            source = '\n'.join(F'var v{k} = 0; function f{k}() {{ v{k} = 1; }} f{k}();' for k in range(count))
            effects = build_effects(build_semantic_model(JsParser(source).parse()))
            model = effects.model
            bindings = [model.lookup(F'v{k}', model.root_scope) for k in range(count)]

            def ask():
                for binding in bindings:
                    assert binding is not None
                    effects.mutators_escape(binding)
                    effects.some_function_can_mutate(binding)
            return lines_executed(ask)
        self.assertWorkGrowsLinearly(work, 100)


def _prepend_to(ast: JsScript, name: str, source: str) -> None:
    body = function_named(ast, name).body
    assert body is not None
    set_child_list(body, 'body', [JsParser(source).parse().body[0], *body.body])


def _kept(source: str) -> tuple[JsScript, ModelCache]:
    ast = JsParser(inspect.cleandoc(source)).parse()
    return ast, ModelCache(ast)


class TestWhatTheProgramDoesToTheBuiltInsAfterAnEditElsewhere(KeptAnalysisTest):

    def test_an_installer_called_in_another_function_installs_under_its_key(self):
        ast, cache = _kept('''
            var o = {};
            function h() {}
            function k() { return globalThis.b; }
            k();
        ''')
        self.assertTrue(cache.effects.global_pristine)
        _prepend_to(ast, 'h', 'Object.defineProperty(o, "b", {});')
        effects = cache.effects
        self.assertFalse(effects.global_pristine)
        self.assertEqual((effects.installed_under('b'), effects.installed_under('c')), (True, False))

    def test_an_installer_called_in_another_function_under_a_second_key_installs_under_both(self):
        ast, cache = _kept('''
            var o = {};
            function a() { Object.defineProperty(o, "a", {}); }
            function h() {}
            function k() { return globalThis.b; }
            k();
        ''')
        self.assertEqual((cache.effects.installed_under('a'), cache.effects.installed_under('b')), (True, False))
        _prepend_to(ast, 'h', 'Object.defineProperty(o, "b", {});')
        self.assertEqual((cache.effects.installed_under('a'), cache.effects.installed_under('b')), (True, True))

    def test_a_built_in_assigned_in_another_function_is_touched(self):
        ast, cache = _kept('''
            function h() {}
            function k() { return Math.floor(1.5); }
            k();
        ''')
        self.assertTrue(cache.effects.intrinsics_pristine)
        _prepend_to(ast, 'h', 'Math.floor = function () { return 7; };')
        self.assertFalse(cache.effects.intrinsics_pristine)

    def test_a_built_in_replaced_through_the_global_object_in_another_function_is_touched(self):
        ast, cache = _kept('''
            function k() { return String.fromCharCode(65); }
            function h() {}
            k();
            h();
        ''')
        self.assertTrue(cache.effects.intrinsics_pristine)
        _prepend_to(ast, 'h', 'window.Math = 1;')
        self.assertFalse(cache.effects.intrinsics_pristine)

    def test_a_built_in_replaced_at_the_top_is_touched(self):
        ast, cache = _kept('''
            function k() { return String.fromCharCode(65); }
            k();
        ''')
        self.assertTrue(cache.effects.intrinsics_pristine)
        set_child_list(ast, 'body', [*ast.body, JsParser('var Math = {};').parse().body[0]])
        self.assertFalse(cache.effects.intrinsics_pristine)

    def test_the_prototype_of_the_global_object_swapped_in_another_function_installs_under_every_key(self):
        for label, source, edit in (
            (
                'through a name another function gives the global object',
                '''
                    var g = {};
                    function z() { g.__proto__ = null; }
                    function h() {}
                    function k() { return globalThis.NaN; }
                    k();
                ''',
                'g = globalThis;',
            ),
            (
                'through the bare name __proto__',
                '''
                    function h() {}
                    function k() { return globalThis.NaN; }
                    k();
                ''',
                '__proto__ = null;',
            ),
        ):
            with self.subTest(label):
                ast, cache = _kept(source)
                self.assertTrue(cache.effects.global_pristine)
                _prepend_to(ast, 'h', edit)
                effects = cache.effects
                self.assertFalse(effects.global_pristine)
                self.assertTrue(effects.installed_under('NaN'))

    def test_removing_the_last_statement_that_touches_a_built_in_or_installs_leaves_the_program_pristine(self):
        for label, statement, pristine in (
            ('a built-in assigned', 'Math.floor = function () { return 7; };', lambda effects: effects.intrinsics_pristine),
            ('an installer called', 'Object.defineProperty(o, "b", {});', lambda effects: effects.global_pristine),
        ):
            with self.subTest(label):
                ast, cache = _kept(F'''
                    var o = {{}};
                    function h() {{ {statement} }}
                    function k() {{ return Math.floor(globalThis.b); }}
                    k();
                ''')
                self.assertFalse(pristine(cache.effects))
                body = function_named(ast, 'h').body
                assert body is not None
                set_child_list(body, 'body', [])
                self.assertTrue(pristine(cache.effects))


class TestTheEffectModelBuildsForAFunctionWritingOneContainerManyTimes(TestBase):

    def test_writes_into_one_local_container_cost_work_linear_in_their_number(self):
        for container in ('[]', '{}'):
            with self.subTest(container=container):
                def work(count: int) -> int:
                    writes = ' '.join(F'o[{index}] = {index};' for index in range(count))
                    source = F'function f() {{ var o = {container}; {writes} return 1; }} f();'
                    model = build_semantic_model(JsParser(source).parse())
                    return lines_executed(lambda: build_effects(model))

                self.assertWorkGrowsLinearly(work, 100)


class TestAConversionQuestionAskedUnderAPin(KeptAnalysisTest):

    SOURCE = 'function W(a) { return a + 1; } var g = [W]; console.log(g.length, String(W)); function h() {}'

    def test_a_function_handed_on_converts_where_the_question_is_asked_before_the_pass_edits(self):
        ast = JsParser(self.SOURCE).parse()
        settlement = ConversionSettlement()
        cache = ModelCache(ast, settlement=settlement)
        settlement.settle(tree_version(ast))
        with cache.pinned():
            self.assertTrue(cache.effects.function_conversion_untouched(function_named(ast, 'W')))

    def test_a_function_handed_on_first_asked_about_after_the_pass_edits_is_refused_and_waits_on_the_tree(self):
        ast = JsParser(self.SOURCE).parse()
        settlement = ConversionSettlement()
        cache = ModelCache(ast, settlement=settlement)
        settlement.settle(tree_version(ast))
        with cache.pinned():
            effects = cache.effects
            _prepend_to(ast, 'h', 'x = 1;')
            self.assertFalse(effects.function_conversion_untouched(function_named(ast, 'W')))
        self.assertTrue(settlement.waits_on(tree_version(ast)))


def _run_of(ast: JsScript, kind: type) -> Node:
    return next(node for node in ast.walk_in_order() if isinstance(node, kind))


class TestWhatACallOfEachKindOfRunMayDo(TestBase):

    @staticmethod
    def _summary_of(source: str, find: Callable[[JsScript], Node]) -> EffectSummary:
        ast = JsParser(source).parse()
        return build_effects(build_semantic_model(ast)).summary_of(find(ast))

    def test_a_function_declared_at_the_top_writes_a_global_it_assigns(self):
        summary = self._summary_of('var g; function f() { g = 1; } f(); console.log(g);', lambda ast: function_named(ast, 'f'))
        self.assertTrue(summary.writes_global)
        self.assertEqual({binding.name for binding in summary.written_bindings}, {'g'})

    def test_a_function_declared_at_the_top_returning_a_constant_is_pure(self):
        self.assertTrue(self._summary_of('function f() { return 1; } f();', lambda ast: function_named(ast, 'f')).is_pure)

    def test_a_named_function_expression_reading_its_own_name_is_pure(self):
        source = 'var h = function k() { return k; }; console.log(h());'
        self.assertTrue(self._summary_of(source, lambda ast: _run_of(ast, JsFunctionExpression)).is_pure)

    @opportunity
    def test_a_named_function_expression_calling_itself_by_its_own_name_is_pure(self):
        source = 'var h = function k(n) { return n ? k(n - 1) : 0; }; console.log(h(3));'
        self.assertTrue(self._summary_of(source, lambda ast: _run_of(ast, JsFunctionExpression)).is_pure)

    def test_a_static_block_writes_a_global_for_the_run_that_defines_its_class(self):
        source = 'var x; function f() { class C { static { x = 1; } } } f(); console.log(x);'
        summary = self._summary_of(source, lambda ast: function_named(ast, 'f'))
        self.assertTrue(summary.writes_global)
        self.assertEqual({binding.name for binding in summary.written_bindings}, {'x'})

    def test_a_static_block_writing_only_its_own_variables_leaves_the_run_that_defines_its_class_pure(self):
        source = 'function f() { class C { static { var y = 1; y++; } } } f();'
        self.assertTrue(self._summary_of(source, lambda ast: function_named(ast, 'f')).is_pure)

    def test_a_field_initializer_writes_a_global_it_updates(self):
        source = 'var n = 0; class C { f = n++; } new C(); console.log(n);'
        summary = self._summary_of(source, lambda ast: _run_of(ast, JsPropertyDefinition))
        self.assertTrue(summary.writes_global)
        self.assertEqual({binding.name for binding in summary.written_bindings}, {'n'})

    def test_a_field_initializer_building_an_array_is_pure(self):
        self.assertTrue(self._summary_of('class C { f = [1, 2]; } new C();', lambda ast: _run_of(ast, JsPropertyDefinition)).is_pure)

    def test_the_heritage_of_a_class_is_evaluated_by_the_run_that_defines_the_class(self):
        for source, written, throws in (
            ('var n = 0; function f() { class D extends (n++, Object) {} return D; } f(); console.log(n);', {'n'}, False),
            ('function f() { class D extends Object {} return D; } f();', set(), False),
            ('function f() { class D extends B {} return D; } f();', set(), True),
        ):
            with self.subTest(source=source):
                summary = self._summary_of(source, lambda ast: function_named(ast, 'f'))
                self.assertEqual({binding.name for binding in summary.written_bindings}, written)
                self.assertEqual(summary.throws, throws)


class TestACallOfANameADirectEvalMayReassign(TestBase):

    @staticmethod
    def _call_of_f_clears(source: str) -> bool:
        ast = JsParser(source).parse()
        cache = ModelCache(ast)
        call = next(
            node for node in ast.walk()
            if isinstance(node, JsCallExpression) and isinstance(node.callee, JsIdentifier) and node.callee.name == 'f'
        )
        return cache.call_established(call)

    def test_a_call_of_a_function_calling_a_name_a_direct_eval_of_the_script_may_reassign_first_may_run_anything(self):
        self.assertFalse(self._call_of_f_clears('var s; var g = function () { }; function f() { g(); } eval(s); f();'))

    def test_a_call_of_that_function_made_before_the_eval_clears(self):
        self.assertTrue(self._call_of_f_clears('var s; var g = function () { }; function f() { g(); } f(); eval(s);'))

    def test_a_function_resuming_after_its_call_returned_calls_a_name_only_code_it_reads_may_rebind_as_it_reads_it(self):
        for label, function in {
            'async': 'async function f() { await 0; return h(); }',
            'a generator': 'function* f() { yield h(); }',
        }.items():
            with self.subTest(label):
                self.assertEqual(
                    {
                        'nothing else': _call_summary(F'function h() {{ return 1; }} {function} f();', 'f').calls_unknown,
                        'an eval': _call_summary(F'var s; function h() {{ return 1; }} {function} f(); eval(s);', 'f').calls_unknown,
                    },
                    {'nothing else': False, 'an eval': True},
                )


class _Said(NamedTuple):
    flags: frozenset[str]
    written: frozenset[str]
    captured: frozenset[str]
    dead_zone: frozenset[str]


def _said(flags: str = '', written: str = '', captured: str = '', dead_zone: str = '') -> _Said:
    return _Said(*(frozenset(names.split()) for names in (flags, written, captured, dead_zone)))


def _what_is_said(summary: EffectSummary) -> _Said:
    return _Said(
        frozenset(flag for flag in ('writes_global', 'throws', 'calls_unknown', 'mutates_returned_local') if getattr(summary, flag)),
        frozenset(binding.name for binding in summary.written_bindings),
        frozenset(binding.name for binding in summary.captured_writes),
        frozenset(binding.name for binding in summary.dead_zone_reads),
    )


def _body_of(name: str, source: str) -> Callable[[JsScript], None]:
    def edit(root: JsScript) -> None:
        body = function_named(root, name).body
        assert body is not None
        set_child_list(body, 'body', list(JsParser(source).parse().body))
    return edit


def _append_top(source: str) -> Callable[[JsScript], None]:
    def edit(root: JsScript) -> None:
        set_child_list(root, 'body', [*root.body, *JsParser(source).parse().body])
    return edit


def _drop_top(index: int) -> Callable[[JsScript], None]:
    def edit(root: JsScript) -> None:
        statements = list(root.body)
        del statements[index]
        set_child_list(root, 'body', statements)
    return edit


def _made_a_generator(outer: str, name: str, source: str) -> Callable[[JsScript], None]:
    def edit(root: JsScript) -> None:
        nested = function_named(root, name)
        body = function_named(root, outer).body
        assert body is not None
        generator = JsParser(source).parse().body[0]
        set_child_list(body, 'body', [generator if statement is nested else statement for statement in body.body])
    return edit


def _move_into(moved: str, target: str) -> Callable[[JsScript], None]:
    def edit(root: JsScript) -> None:
        node = function_named(root, moved)
        set_child_list(root, 'body', [item for item in root.body if item is not node])
        body = function_named(root, target).body
        assert body is not None
        set_child_list(body, 'body', [node, *body.body])
    return edit


class _EditElsewhere(NamedTuple):
    focus: str
    source: str
    edit: Callable[[JsScript], None]
    gained: _Said
    lost: _Said
    environment: HostEnvironment = HostEnvironment.universal


def _said_beyond(said: _Said, other: _Said) -> _Said:
    return _Said(*(mine - theirs for mine, theirs in zip(said, other)))


_EDITS_ELSEWHERE = {
    'a callee loses its write': _EditElsewhere(
        'f',
        'var x; function g() { x = 1; } function f() { g(); } f(); x;',
        _body_of('g', ''),
        gained=_said(),
        lost=_said('writes_global', written='x'),
    ),
    'a callee gains a write, two calls away': _EditElsewhere(
        'f',
        'var x; function c() { } function b() { c(); } function f() { b(); } f(); x;',
        _body_of('c', 'x = 1;'),
        gained=_said('writes_global', written='x'),
        lost=_said(),
    ),
    'the name called is assigned another function elsewhere': _EditElsewhere(
        'f',
        'var y; var g = function () { }; function f() { g(); } function z() { } f(); y;',
        _body_of('z', 'g = function () { y = 1; };'),
        gained=_said('calls_unknown'),
        lost=_said(),
    ),
    'a function returning a fresh array returns a shared one': _EditElsewhere(
        'f',
        'var shared = []; function mk() { return []; } function f() { var t = mk(); t[0] = 1; return 2; } f();',
        _body_of('mk', 'return shared;'),
        gained=_said('writes_global'),
        lost=_said(),
    ),
    'freshness through a callee whose callee is assigned elsewhere': _EditElsewhere(
        'f',
        'var shared = []; var g = function () { return []; }; function mk() { return g(); }'
        ' function f() { var t = mk(); t[0] = 1; return 2; } function z() { } f();',
        _body_of('z', 'g = function () { return shared; };'),
        gained=_said('calls_unknown writes_global'),
        lost=_said(),
    ),
    'a global nobody read becomes read': _EditElsewhere(
        'f',
        'var w; function f() { w = 1; } function h() { } f();',
        _body_of('h', 'return w;'),
        gained=_said('writes_global', written='w'),
        lost=_said(),
    ),
    'a nested function is stored where a later run can call it': _EditElsewhere(
        'f',
        'var saved; function f() { var t = 0; function inc() { t++; } function k() { } inc(); k(); return t; } f();',
        _body_of('k', 'saved = inc;'),
        gained=_said(written='t', captured='t'),
        lost=_said(),
    ),
    'a prototype is written elsewhere': _EditElsewhere(
        'f',
        'function f() { return [1, 2].length; } function h() { } f();',
        _body_of('h', 'Array.prototype.length2 = 1;'),
        gained=_said('calls_unknown'),
        lost=_said(),
    ),
    'a built-in is replaced elsewhere': _EditElsewhere(
        'f',
        'function f() { return Math.floor(1.5); } function h() { } f();',
        _body_of('h', 'Math.floor = h;'),
        gained=_said('calls_unknown throws'),
        lost=_said(),
    ),
    'a nested call moves a const read into its dead zone': _EditElsewhere(
        'f',
        'function f() { function a() { } a(); const c = 1; function k() { return c; } k(); } f();',
        _body_of('a', 'k();'),
        gained=_said('throws'),
        lost=_said(),
    ),
    'an eval at the top makes the built-ins untrusted': _EditElsewhere(
        'f',
        'var s; function f() { return String.fromCharCode(65); } f();',
        _append_top('eval(s);'),
        gained=_said('calls_unknown throws'),
        lost=_said(),
    ),
    'an edit closes a cycle that drops a write': _EditElsewhere(
        'c',
        'var x; function b() { x = 1; } function a() { b(); } function c() { a(); } c(); x;',
        _body_of('a', 'c();'),
        gained=_said(),
        lost=_said('writes_global', written='x'),
    ),
    'an edit breaks a cycle and removes its write': _EditElsewhere(
        'a',
        'var x; function a() { c(); } function c() { a(); x = 1; } a(); x;',
        _body_of('c', ''),
        gained=_said(),
        lost=_said('writes_global', written='x'),
    ),
    'a rest parameter is written in a nested function': _EditElsewhere(
        'f',
        'function f(...r) { function k() { } k(); return r.length; } f();',
        _body_of('k', 'r = null;'),
        gained=_said('throws'),
        lost=_said(),
    ),
    'a species key is written in a nested function': _EditElsewhere(
        'f',
        'function f() { var a = [1]; function k() { } k(); var b = a.slice(); b[0] = 2; return 3; } f();',
        _body_of('k', 'a.constructor = Object;'),
        gained=_said('writes_global'),
        lost=_said(),
    ),
    'a name a callee reads becomes declared': _EditElsewhere(
        'f',
        'function g() { return q; } function f() { g(); } f();',
        _append_top('var q;'),
        gained=_said(),
        lost=_said('throws'),
    ),
    'a name a function stores into becomes an implicit global read elsewhere': _EditElsewhere(
        'f',
        'function f() { zz = 2; } function h() { } f();',
        _body_of('h', 'return zz;'),
        gained=_said('writes_global', written='zz'),
        lost=_said(),
    ),
    'a setter is installed under a name a function stores into': _EditElsewhere(
        'f',
        'var w; function f() { w = 1; } function h() { } f();',
        _body_of('h', 'Object.defineProperty(globalThis, "w", { set: h });'),
        gained=_said('writes_global', written='w'),
        lost=_said(),
    ),
    'a declared function is removed from the top': _EditElsewhere(
        'f',
        'function g() { } function f() { g(); } f();',
        _drop_top(0),
        gained=_said('calls_unknown throws'),
        lost=_said(),
    ),
    'a container escapes from a nested function': _EditElsewhere(
        'f',
        'var out; function f() { var t = []; function k() { } k(); t[0] = 1; return 2; } f();',
        _body_of('k', 'out = t;'),
        gained=_said('mutates_returned_local'),
        lost=_said(),
    ),
    'a local the function reads is written by a callee that starts to escape': _EditElsewhere(
        'f',
        'var saved; function f() { var t = 0; var inc = function () { t = 1; }; function k() { } inc(); k(); return t; } f();',
        _body_of('k', 'saved = inc;'),
        gained=_said(written='t', captured='t'),
        lost=_said(),
    ),
    'a with statement appears elsewhere': _EditElsewhere(
        'f',
        'var o = {}; function g() { } function f() { g(); return [1].length; } function h() { } f();',
        _body_of('h', 'with (o) { g = 1; }'),
        gained=_said('calls_unknown'),
        lost=_said(),
    ),
    'a callee starts to read a let of its caller before the declaration': _EditElsewhere(
        'f',
        'function f() { function k() { } k(); let c = 1; return c; } f();',
        _body_of('k', 'return c;'),
        gained=_said('throws'),
        lost=_said(),
    ),
    'a function declaring a let moves into a function nested in a caller of its closure': _EditElsewhere(
        'w',
        'var c; function o() { c = function () { return b; }; let b = 0; } function w() { function n() { } n(); c(); } o(); w();',
        _move_into('o', 'n'),
        gained=_said('throws'),
        lost=_said(dead_zone='b'),
    ),
    'a with statement alone appears elsewhere': _EditElsewhere(
        'f',
        'var o = {}; function f() { return [1].length; } function h() { } f();',
        _body_of('h', 'with (o) { }'),
        gained=_said('calls_unknown'),
        lost=_said(),
    ),
    'the global object is handed to a function reading a name a function writes': _EditElsewhere(
        'f',
        'var w; function f() { w = 1; } function g(o) { return o.w; } function h() { } f();',
        _body_of('h', 'g(globalThis);'),
        gained=_said('writes_global', written='w'),
        lost=_said(),
    ),
    'a function is reached through the caller of another': _EditElsewhere(
        'f',
        'var saved; function f() { var t = 0; function inc() { t++; } inc(); return t; } function h() { } f();',
        _body_of('h', 'saved = h.caller;'),
        gained=_said(written='t', captured='t'),
        lost=_said(),
    ),
    'a nested function becomes a generator': _EditElsewhere(
        'f',
        'function f() { var t = 0; function k() { t++; } k(); return t; } f();',
        _made_a_generator('f', 'k', 'function* k() { t++; }'),
        gained=_said(written='t', captured='t'),
        lost=_said(),
    ),
    'a host name a callee reads is deleted elsewhere': _EditElsewhere(
        'f',
        'function g() { return window; } function f() { g(); } function h() { } f();',
        _body_of('h', 'delete globalThis.window;'),
        gained=_said('throws'),
        lost=_said(),
        environment=HostEnvironment.browser,
    ),
}


class TestWhatAFunctionMayDoAfterAnEditElsewhere(KeptAnalysisTest):

    def test_each_edit_elsewhere_changes_what_a_call_of_the_function_may_do_as_a_build_from_scratch_says(self):
        for label, case in _EDITS_ELSEWHERE.items():
            with self.subTest(label):
                ast = JsParser(case.source).parse()
                cache = ModelCache(ast, DeobfuscationOptions(environment=case.environment))
                before = _what_is_said(cache.effects.summary_of(function_named(ast, case.focus)))
                case.edit(ast)
                after = _what_is_said(cache.effects.summary_of(function_named(ast, case.focus)))
                self.assertEqual(_said_beyond(after, before), case.gained)
                self.assertEqual(_said_beyond(before, after), case.lost)


class TestWhatAnUpdateOfTheKeptEffectModelReports(KeptAnalysisTest):

    _SOURCE = 'function f() { return 1; } function g() { return f(); } function h() { return 2; } console.log(g(), h());'

    @staticmethod
    def _prepend(ast: JsScript, name: str, source: str) -> None:
        body = function_named(ast, name).body
        assert body is not None
        set_child_list(body, 'body', [JsParser(source).parse().body[0], *body.body])

    @staticmethod
    def _append(ast: JsScript, source: str) -> None:
        set_child_list(ast, 'body', [*ast.body, JsParser(source).parse().body[0]])

    def test_a_reader_standing_at_one_version_reads_the_summaries_an_edit_changed_and_no_other(self):
        ast = JsParser(self._SOURCE).parse()
        cache = ModelCache(ast)
        standing = cache.effects.state.change
        self._prepend(ast, 'f', 'console.log(1);')
        cache.effects
        since = standing.since()
        self.assertLessEqual({function_named(ast, 'f'), function_named(ast, 'g')}, since.runs)
        self.assertNotIn(function_named(ast, 'h'), since.runs)
        self.assertEqual(since.facts, set())

    def test_a_reader_standing_at_one_version_reads_what_two_updates_changed_at_once(self):
        ast = JsParser(self._SOURCE).parse()
        cache = ModelCache(ast)
        standing = cache.effects.state.change
        self._prepend(ast, 'h', 'console.log(1);')
        cache.effects
        self._append(ast, 'Math.floor = function () { return 1; };')
        cache.effects
        since = standing.since()
        self.assertIn(function_named(ast, 'h'), since.runs)
        self.assertEqual(since.facts, {EffectFact.INTRINSICS_PRISTINE})

    def test_a_reader_reads_the_bindings_an_edit_gave_another_function_that_may_write_them_and_no_other(self):
        ast = JsParser('var t = 0, u = 0; function f() { t = 1; } function g() { u = 1; } f(); g(); console.log(t, u);').parse()
        cache = ModelCache(ast)
        standing = cache.effects.state.change
        self._prepend(ast, 'f', 'u = 2;')
        cache.effects
        self.assertEqual(standing.since().writers, {cache.model.root_scope.bindings['u']})

    def test_a_reader_reads_each_fact_of_the_effect_model_an_edit_changed(self):
        cases: dict[str, tuple[str, set[EffectFact]]] = {
            'a built-in overwritten'                : (
                'Math.floor = function () { return 1; };',
                {EffectFact.INTRINSICS_PRISTINE},
            ),
            'an accessor installed on a prototype'  : (
                'Object.defineProperty(Object.prototype, "toString", {value: function () { return 1; }});',
                {EffectFact.GLOBAL_PRISTINE, EffectFact.INSTALL_KEYS},
            ),
        }
        for label, (statement, facts) in cases.items():
            with self.subTest(label):
                ast = JsParser(self._SOURCE).parse()
                cache = ModelCache(ast)
                standing = cache.effects.state.change
                self._append(ast, statement)
                cache.effects
                self.assertEqual(standing.since().facts, facts)


class TestTheWorkOfTheKeptEffectModel(KeptAnalysisTest):

    @staticmethod
    def _work(source: Callable[[int], str], edit: Callable[[JsScript], None]) -> Callable[[int], int]:
        def work(count: int) -> int:
            ast = JsParser(source(count)).parse()
            cache = ModelCache(ast)
            cache.effects
            edit(ast)
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), \
                    mock.patch.object(recordcheck, 'checking', [False]), \
                    mock.patch.object(readguard, 'checking', [False]):
                cache.intrinsic_writes
                cache.dominance
                return lines_executed(lambda: cache.effects)
        return work

    def test_an_edit_in_one_of_many_functions_costs_work_not_growing_with_them(self):
        work = self._work(
            lambda count: ' '.join(F'function f{index}() {{ return Math.floor({index}); }}' for index in range(count)),
            _body_of('f0', 'x = 1;'),
        )
        self.assertLess(work(400) - work(100), 300)

    def test_an_edit_in_one_of_many_top_level_statements_costs_work_not_growing_with_them(self):
        def edit(root: JsScript) -> None:
            statements = list(root.body)
            statements[0] = JsParser('var v0 = Math.ceil(0);').parse().body[0]
            set_child_list(root, 'body', statements)
        work = self._work(
            lambda count: ' '.join(F'var v{index} = Math.floor({index});' for index in range(count)),
            edit,
        )
        self.assertLess(work(400) - work(100), 300)

    def test_an_edit_in_one_of_many_functions_nested_in_one_function_costs_work_not_growing_with_them(self):
        def source(count: int) -> str:
            nested = ' '.join(F'function g{index}() {{ return {index}; }}' for index in range(count))
            return F'function F() {{ {nested} }} F();'
        work = self._work(source, _body_of('g0', 'x = 1;'))
        self.assertLess(work(400) - work(100), 300)

    def test_an_edit_in_one_of_many_callers_of_one_helper_costs_work_not_growing_with_them(self):
        def source(count: int) -> str:
            callers = ' '.join(F'function f{index}() {{ return h(); }}' for index in range(count))
            return F'function h() {{ return 1; }} {callers}'
        work = self._work(source, _body_of('f0', 'x = 1;'))
        self.assertLess(work(400) - work(100), 300)

    def test_removing_one_call_of_a_helper_many_functions_call_costs_work_not_growing_with_them(self):
        def source(count: int) -> str:
            callers = ' '.join(F'function f{index}() {{ h(); }}' for index in range(count))
            return F'var x; function h() {{ x = 1; }} {callers} x;'
        work = self._work(source, _body_of('f0', ''))
        self.assertLess(work(400) - work(100), 300)

    def test_an_edit_in_one_of_many_functions_reading_computed_keys_costs_work_not_growing_with_them(self):
        work = self._work(
            lambda count: ' '.join(F'function f{index}(o, k) {{ return o[k({index})]; }}' for index in range(count)),
            _body_of('f0', 'x = 1;'),
        )
        self.assertLess(work(400) - work(100), 300)

    def test_an_edit_in_one_of_many_functions_each_reading_a_const_of_its_own_costs_work_not_growing_with_them(self):
        def source(count: int) -> str:
            functions = ' '.join(F'function f{index}() {{ const c = {index}; return c; }}' for index in range(count))
            return F'{functions} function h() {{ }}'
        work = self._work(source, _body_of('h', 'x = 1;'))
        self.assertLess(work(400) - work(100), 300)

    def test_an_edit_in_one_of_many_functions_reading_a_const_of_the_function_around_them_costs_work_not_growing_with_them(self):
        def source(count: int) -> str:
            nested = ' '.join(F'function g{index}() {{ x({index}); return k; }}' for index in range(count))
            return F'(function () {{ const k = 1; {nested} return g0(); }})();'
        work = self._work(source, _body_of('g1', 'x(9); return k;'))
        self.assertLess(work(400) - work(100), 300)

    @backlog
    def test_an_edit_in_one_of_many_closures_writing_a_let_of_the_function_around_them_costs_work_not_growing_with_them(self):
        def source(count: int) -> str:
            writers = ' '.join(F'function w{index}() {{ s = {index}; }}' for index in range(count))
            return F'(function () {{ let s = 0; {writers} w0(); return s; }})();'
        work = self._work(source, _body_of('w1', 's = 9;'))
        self.assertLess(work(400) - work(100), 300)

    @todo
    def test_a_write_one_of_many_callees_of_one_function_gains_costs_work_not_growing_with_them(self):
        def source(count: int) -> str:
            callees = ' '.join(F'function f{index}() {{ }}' for index in range(count))
            calls = ' '.join(F'f{index}();' for index in range(count))
            return F'var x; {callees} function m() {{ {calls} }} m(); x;'
        work = self._work(source, _body_of('f0', 'x = 1;'))
        self.assertLess(work(400) - work(100), 300)

    def test_a_write_the_last_callee_of_a_chain_of_calls_gains_costs_work_linear_in_its_length(self):
        def source(count: int) -> str:
            chain = ' '.join(F'function f{index}() {{ f{index + 1}(); }}' for index in range(count))
            return F'var x; {chain} function f{count}() {{ }} f0(); x;'

        def work(count: int) -> int:
            return self._work(source, _body_of(F'f{count}', 'x = 1;'))(count)
        self.assertWorkGrowsLinearly(work, 50)

    def test_two_parses_of_one_program_cost_asking_whether_a_writer_of_a_name_escapes_the_same_after_an_edit_in_each(self):
        writers = ' '.join(F'function f{index}() {{ x = {index}; }}' for index in range(16))
        source = F'var x = 0, z = 0; {writers} g(f11); h(x, z);'

        def work() -> int:
            ast = JsParser(source).parse()
            cache = ModelCache(ast)
            cache.effects
            for index in range(16):
                _body_of(F'f{index}', F'z = 1; x = {index};')(ast)
            with mock.patch.object(ModelCacheBase, 'check_reuse', False), \
                    mock.patch.object(recordcheck, 'checking', [False]), \
                    mock.patch.object(readguard, 'checking', [False]):
                effects = cache.effects
                binding = effects.model.lookup('x', effects.model.root_scope)
                assert binding is not None
                return lines_executed(lambda: effects.mutators_escape(binding))

        self.assertEqual(len({work() for _ in range(6)}), 1)


def _computed_key(root: Node) -> Node:
    for node in root.walk():
        if isinstance(node, JsMemberExpression) and node.computed and node.property is not None:
            return node.property
    raise LookupError


class TestTheKeptEffectModelAnswersAPass(KeptAnalysisTest):

    def test_a_key_installed_under_beside_an_install_is_one_a_store_may_find_after_the_edit(self):
        ast, cache = _kept('''
            var o = {};
            Object.defineProperty(o, "q", {});
            function h() {}
        ''')
        self.assertFalse(cache.effects.installed_under('NaN'))
        _prepend_to(ast, 'h', 'Object.defineProperty(o, "NaN", {});')
        self.assertTrue(cache.effects.installed_under('NaN'))

    def test_a_second_cache_over_the_same_tree_notes_only_the_refusals_its_own_run_makes(self):
        ast = JsParser('var p = [].constructor; function f() { p.x = 1; }').parse()
        first, second = UnfollowedWriteRefusals(), UnfollowedWriteRefusals()
        self.assertFalse(ModelCache(ast, refusals=first).effects.builtin_writes_followed())
        ModelCache(ast, refusals=second).effects
        self.assertEqual((first.refused, second.refused), (True, False))


class TestTheKeptEffectModelAfterAFunctionIsUnwrapped(KeptAnalysisTest):

    def test_a_function_nested_in_an_unwrapped_function_writes_what_it_wrote(self):
        ast, cache = _kept('var x; function F() { function g() { x = 1; } g(); } F(); x;')
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'g')).writes_global)
        outer = function_named(ast, 'F')
        assert outer.body is not None
        set_child_list(ast, 'body', [statement for item in ast.body for statement in (outer.body.body if item is outer else [item])])
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'g')).writes_global)


class TestTheKeptEffectModelAsksTheDeadZoneAgain(KeptAnalysisTest):

    def test_a_call_moved_past_the_const_its_callee_reads_in_the_same_function_no_longer_throws(self):
        ast, cache = _kept('function f() { k(); const c = 1; function k() { return c; } } f();')
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)
        body = function_named(ast, 'f').body
        assert body is not None
        call, declaration, callee = body.body
        set_child_list(body, 'body', [declaration, call, callee])
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)

    def test_a_closure_a_function_elsewhere_starts_to_hand_on_reads_a_const_in_its_dead_zone(self):
        ast, cache = _kept(
            'function O() { var u, w; function F() { w = function () { return c; }; h(); const c = 1; w; return c; }'
            ' function h() { u(); } F(); } O();'
        )
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'F')).throws)
        _body_of('h', 'u(w);')(ast)
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'F')).throws)

    def test_a_function_handed_on_before_a_const_starts_to_read_it(self):
        ast, cache = _kept(
            'var out; function f() { out = g; const c = 1; const k = () => c; return c; function g() { return 0; } } f();'
        )
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)
        _body_of('g', 'return c;')(ast)
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)

    def test_a_read_moved_into_another_case_of_a_function_calling_itself_through_another(self):
        ast, cache = _kept(
            'var x; function f(n) { switch (n) { default: const c = 1; x = c; case 1: } g(n); }'
            ' function g(n) { if (n) f(n - 1); } f(1);'
        )
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)
        body = function_named(ast, 'f').body
        assert body is not None
        switch = body.body[0]
        assert isinstance(switch, JsSwitchStatement)
        default, case = switch.cases
        assert isinstance(default, JsSwitchCase) and isinstance(case, JsSwitchCase)
        declaration, read = default.body
        set_child_list(default, 'body', [declaration])
        set_child_list(case, 'body', [read])
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)

    def test_a_call_moved_before_the_const_in_a_function_calling_itself(self):
        ast, cache = _kept(
            'function f(n) { if (n) f(n - 1); const c = 1; function k() { return c; } k(); return c; } f(1);'
        )
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)
        body = function_named(ast, 'f').body
        assert body is not None
        test, declaration, callee, call, result = body.body
        set_child_list(body, 'body', [test, call, declaration, callee, result])
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)

    def test_a_function_handed_to_a_call_starts_to_read_a_const_a_closure_reads(self):
        ast, cache = _kept(
            'function h(p) { return p; } function f() { var g = function () { return 1; }; h(g);'
            ' const c = 1; function k() { return c; } k(); return c; } f();'
        )
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)
        value = declarator_named(ast, 'g').init
        assert isinstance(value, JsFunctionExpression) and value.body is not None
        set_child_list(value.body, 'body', list(JsParser('return c;').parse().body))
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)

    def test_a_name_the_declaration_of_a_const_reads_changing_its_kind_elsewhere_is_judged_as_afresh(self):
        for before, after in (('var', 'let'), ('let', 'var')):
            with self.subTest(before=before, after=after):
                ast, cache = _kept(
                    F'{before} x = 0; function k(v) {{ return v; }}'
                    ' function f() { var n = 0; while (n < 2) { n = n + 1; try { const c = x; k(c); } catch (e) { } } } f();'
                )
                cache.effects
                set_child_list(ast, 'body', [JsParser(F'{after} x = 0;').parse().body[0], *ast.body[1:]])
                kept = cache.effects.summary_of(function_named(ast, 'f')).throws
                fresh = build_effects(build_semantic_model(ast)).summary_of(function_named(ast, 'f')).throws
                self.assertEqual(kept, fresh)

    def test_a_const_two_closures_read_in_its_dead_zone_throws_until_neither_reads_it_there(self):
        ast, cache = _kept(
            'function f() { k(); g(); const c = 1; function k() { return c; } function g() { return c; } return c; } f();'
        )
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)
        _body_of('k', 'return 0;')(ast)
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)
        _body_of('g', 'return 0;')(ast)
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)

    def test_a_read_of_a_const_in_its_dead_zone_that_a_local_var_comes_to_shadow_no_longer_throws(self):
        ast, cache = _kept('function f() { k(); const c = 1; function k() { return c; } return c; } f();')
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)
        _prepend_to(ast, 'k', 'var c = 3;')
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)

    def test_a_read_of_a_const_in_its_dead_zone_that_comes_to_read_a_const_declared_before_it_no_longer_throws(self):
        ast, cache = _kept('function f() { k(); const c = 1; function k() { return c; } return c; } f();')
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)
        _prepend_to(ast, 'k', 'const c = 2;')
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'k')).throws)
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)

    def test_a_read_of_a_local_var_that_comes_to_read_a_const_in_its_dead_zone_throws(self):
        ast, cache = _kept('function f() { k(); const c = 1; function k() { var c = 3; return c; } return c; } f();')
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)
        body = function_named(ast, 'k').body
        assert body is not None
        set_child_list(body, 'body', list(body.body[1:]))
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)


class TestTheKeptEffectModelUnderAPin(KeptAnalysisTest):

    @skipped_without_pin
    def test_an_effect_model_first_read_under_a_pin_after_an_edit_follows_the_edit_once_an_error_left_the_pin(self):
        ast, cache = _kept('''
            var x;
            function g() { }
            function f() { g(); }
            function h() { return 0; }
            f();
            x;
        ''')
        cache.effects
        _prepend_to(ast, 'h', 'm = 1;')
        cache.binding_records
        with self.assertRaises(LookupError):
            with cache.pinned():
                cache.binding_records
                _prepend_to(ast, 'g', 'x = 1;')
                cache.effects
                raise LookupError
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).writes_global)


class TestTheKeysTheKeptEffectModelAssumed(KeptAnalysisTest):

    def test_a_key_read_on_a_function_is_recorded_as_naming_no_poison_pill_once_the_effect_model_is_read(self):
        ast, cache = _kept('function g() { } function f(k) { return g[k]; } f("x");')
        cache.intrinsic_writes
        self.assertFalse(cache.model.assumed_keys.revealed_by(_computed_key(ast), 'caller'))
        cache.effects
        self.assertTrue(cache.model.assumed_keys.revealed_by(_computed_key(ast), 'caller'))

    def test_a_key_read_on_a_function_stays_recorded_after_an_edit_beside_it(self):
        ast, cache = _kept('function g() { } function f(k) { return g[k]; } function h() { return 0; } f("x");')
        cache.effects
        _prepend_to(ast, 'h', 'x = 1;')
        cache.effects
        self.assertTrue(cache.model.assumed_keys.revealed_by(_computed_key(ast), 'caller'))

    def test_the_check_refuses_a_kept_effect_model_whose_key_assumption_the_model_no_longer_records(self):
        ast, cache = _kept('function g() { } function f(k) { return g[k]; } function h() { return 0; } f("x");')
        cache.effects
        _prepend_to(ast, 'h', 'x = 1;')
        cache.model.assumed_keys.forget([_computed_key(ast)])
        with mock.patch.object(ModelCacheBase, 'check_reuse', False):
            cache.intrinsic_writes
        with self.assertRaisesRegex(KeptResultDisagrees, '_effects'):
            cache.effects


class TestTheKeysTheKeptModelAssumedOfWhatTheCodeInstalls(KeptAnalysisTest):

    def test_the_check_refuses_a_kept_model_whose_record_lost_what_the_install_tests_of_an_unchanged_unit_assumed(self):
        ast, cache = _kept('function f(o, k) { return o[k]; } function h() { return 0; } f({}, "x");')
        cache.effects
        record = cache.model.assumed_keys
        _prepend_to(ast, 'h', 'x = 1;')
        record.forget([_computed_key(ast)])
        record.take(build_semantic_model(ast).assumed_keys.items())
        with self.assertRaisesRegex(KeptResultDisagrees, '_model'):
            cache.model


def _key_named(root: Node, name: str) -> JsIdentifier:
    for node in root.walk():
        if isinstance(node, JsMemberExpression) and not node.computed and isinstance(node.property, JsIdentifier):
            if node.property.name == name:
                return node.property
    raise LookupError(name)


def _declarator_of(root: Node, name: str) -> JsVariableDeclarator:
    for node in root.walk():
        if isinstance(node, JsVariableDeclarator) and isinstance(node.id, JsIdentifier) and node.id.name == name:
            return node
    raise LookupError(name)


def _expression(source: str) -> Node:
    statement = JsParser(source).parse().body[0]
    assert isinstance(statement, JsExpressionStatement) and statement.expression is not None
    return statement.expression


class TestTheKeptEffectModelAfterAWriteInANestedFunctionChangesItsKeyInPlace(KeptAnalysisTest):

    def test_a_species_key_named_in_place_decides_whether_the_slice_of_the_container_written_to_is_fresh(self):
        for before, after, written in (
            ('x', 'constructor', True),
            ('constructor', 'x', False),
        ):
            with self.subTest(before=before, after=after):
                ast, cache = _kept(
                    F'function f() {{ var o = [1, 2]; var p = o.slice(); p.k = 1; function g() {{ o.{before} = 1; }} return 0; }} f();'
                )
                self.assertEqual(cache.effects.summary_of(function_named(ast, 'f')).writes_global, not written)
                set_value(_key_named(ast, before), 'name', after)
                self.assertEqual(cache.effects.summary_of(function_named(ast, 'f')).writes_global, written)


class TestTheKeptEffectModelAfterAValueANestedFunctionStoresChanges(KeptAnalysisTest):

    def test_the_value_a_nested_function_stores_in_a_container_of_its_caller_decides_whether_writes_through_it_are_seen(self):
        for before, after, written in (
            ('[]', 'this', True),
            ('(0, [])', '[]', False),
        ):
            with self.subTest(before=before, after=after):
                ast, cache = _kept(
                    F'function g() {{ var b = []; function h() {{ var c = {before}; b = c; }} h(); b.k = 1; return 1; }} g();'
                )
                self.assertEqual(cache.effects.summary_of(function_named(ast, 'g')).writes_global, not written)
                set_child(_declarator_of(ast, 'c'), 'init', _expression(after))
                self.assertEqual(cache.effects.summary_of(function_named(ast, 'g')).writes_global, written)


class TestTheKeptEffectModelAfterAFunctionChangesItsKindInPlace(KeptAnalysisTest):

    def test_a_function_made_async_in_place_answers_a_wrapper_around_what_it_returns(self):
        ast, cache = _kept('function f() { return 1; } f();')
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).wraps_return)
        set_value(function_named(ast, 'f'), 'is_async', True)
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).wraps_return)

    def test_a_generator_made_a_plain_function_in_place_throws_where_its_call_reads_a_const_in_its_dead_zone(self):
        ast, cache = _kept('function* f() { k(); const c = 1; function k() { return c; } } f();')
        self.assertFalse(cache.effects.summary_of(function_named(ast, 'f')).throws)
        set_value(function_named(ast, 'f'), 'generator', False)
        self.assertTrue(cache.effects.summary_of(function_named(ast, 'f')).throws)


class TestTheKeptEffectModelHoldsNoFunctionAnEditDropped(KeptAnalysisTest):

    def test_a_function_an_edit_replaced_is_freed_once_the_effect_model_followed_the_edits(self):
        ast, cache = _kept('function f() { function g() { return 1; } return g(); } f();')
        cache.effects
        replaced = weakref.ref(ast.body[0])
        set_child_list(ast, 'body', [JsParser('function f() { function g() { return 2; } return g(); }').parse().body[0], ast.body[1]])
        cache.effects
        _prepend_to(ast, 'f', 'x = 1;')
        cache.effects
        gc.collect()
        self.assertIsNone(replaced())


class TestTheKeptEffectModelAfterFunctionsHoldingStaticBlocksAreRemoved(KeptAnalysisTest):

    def test_removing_every_function_that_holds_a_static_block_leaves_the_script_alone_summarized(self):
        ast, cache = _kept(' '.join(F'function g{index}() {{ class K {{ static {{ f(); }} }} }}' for index in range(8)))
        read_every_analysis(cache)
        set_child_list(ast, 'body', [])
        read_every_analysis(cache)
        self.assertEqual(list(cache.effects.state.functions), [ast])


def _chain_of_function_expressions(count: int) -> str:
    terms = ' + '.join(F'(function () {{ return {index}; }})()' for index in range(count))
    return F'var s = {terms};'


class TestTheEffectModelOfManyFunctionsInOneLongExpression(TestBase):

    def test_the_build_costs_work_linear_in_the_number_of_functions(self):
        def work(count: int) -> int:
            model = build_semantic_model(JsParser(_chain_of_function_expressions(count)).parse())
            return lines_executed(lambda: build_effects(model))
        self.assertWorkGrowsLinearly(work, 100)

    def test_an_edit_in_every_function_costs_the_update_work_linear_in_their_number(self):
        def work(count: int) -> int:
            ast = JsParser(_chain_of_function_expressions(count)).parse()
            cache = ModelCache(ast)
            cache.effects
            for node in [node for node in ast.walk() if isinstance(node, JsReturnStatement)]:
                set_child(node, 'argument', _expression('7'))
            cache.intrinsic_writes
            cache.dominance
            return lines_executed(lambda: cache.effects)
        self.assertWorkGrowsLinearly(work, 100)


class TestASpeciesKeyWrittenThroughAGroupedName(TestBase):

    @backlog
    def test_a_species_key_written_through_a_grouped_name_keeps_the_slice_of_the_container_from_counting_as_fresh(self):
        def writes_global(target: str) -> bool:
            nested = F'function g() {{ {target}.constructor = 1; }}'
            source = F'function f() {{ var b = []; var a = b.slice(); a.k = 1; {nested} return a.length; }} f();'
            return _call_summary(source, 'f').writes_global
        for grouped in ('(b)', '(0, b)'):
            with self.subTest(grouped=grouped):
                self.assertEqual(writes_global(grouped), writes_global('b'))


class TestASummaryTheEffectModelServes(TestBase):

    def test_a_served_summary_refuses_a_change_of_a_flag_or_of_a_set_of_bindings(self):
        summary = _call_summary('var x; function f() { x = 1; } f(); x;', 'f')
        self.assertTrue(summary.written_bindings)
        with self.assertRaises(AttributeError):
            setattr(summary, 'throws', True)
        with self.assertRaises(AttributeError):
            getattr(summary.written_bindings, 'add')(next(iter(summary.written_bindings)))
