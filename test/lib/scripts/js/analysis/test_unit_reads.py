from __future__ import annotations

import contextlib
import dataclasses
import inspect
import types

from typing import Callable, Generator

from unittest import mock

from test import TestBase, backlog, lines_executed
from test.lib.scripts.js import readguard
from test.lib.scripts.js.readguard import UnitReadRefused, computing, guarding
from test.lib.scripts.keptcheck import checks

from refinery.lib import scripts
from refinery.lib.scripts import Node, Transformer, set_child_list
from refinery.lib.scripts.js.analysis import model as model_module
from refinery.lib.scripts.js.analysis import reads as reads_module
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.changes import Published, RunFact
from refinery.lib.scripts.js.analysis.completion import reaches_script_completion
from refinery.lib.scripts.js.analysis.effects import EffectModel, build_effects
from refinery.lib.scripts.js.analysis.environment import FileKind
from refinery.lib.scripts.js.analysis.evaluation import walk_run
from refinery.lib.scripts.js.analysis.intrinsics import build_intrinsic_writes
from refinery.lib.scripts.js.analysis.judgments import EffectJudgments
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    SemanticModel,
    is_the_this_of_a_script,
    outside_every_function,
    strict_at,
)
from refinery.lib.scripts.js.analysis.reads import (
    PARTS_READ,
    KindOf,
    ReadKind,
    ReadNotes,
    read_path,
    settle_every_standing,
)
from refinery.lib.scripts.js.analysis.summaries import build_summaries, last_step
from refinery.lib.scripts.js.analysis.tampering import TamperingModel, _Gathered
from refinery.lib.scripts.js.deobfuscation import _Run
from refinery.lib.scripts.js.deobfuscation.cff import JsControlFlowUnflattening
from refinery.lib.scripts.js.deobfuscation.deadcode import JsDeadCodeElimination
from refinery.lib.scripts.js.deobfuscation.objectfold import JsObjectFold
from refinery.lib.scripts.js.deobfuscation.protospelling import JsPrototypeSpellingNormalization
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.deobfuscation.unused import JsUnusedCodeRemoval
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsAssignmentExpression,
    JsBlockStatement,
    JsCallExpression,
    JsClassDeclaration,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsLogicalExpression,
    JsNumericLiteral,
    JsPropertyDefinition,
    JsReturnStatement,
    JsScript,
    JsStaticBlock,
    JsThisExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.pipeline import DeobfuscationPipeline, TransformerGroup
from refinery.lib.scripts.unitpass import Reach

_PROGRAMS = [
    '''
    var shared = []; var g = function () { return shared; };
    function mid() { function h() { return g(); } function f() { var a = h(); a[0] = 1; return a; } return f; }
    var o = { get k() { shared.push(1); return 1; } };
    function r() { return o.k; }
    const c = 1; function d() { return c; }
    var saved; function s(n) { var t = 0; if (n) saved = function () { t++; }; return t; }
    console.log(mid(), r(), d(), s(1));
    ''',
    '''
    var g = function (o) { o.floor = 1; };
    function outer() { function patch(o) { g(o); } function use() { patch(Math); } use(); }
    var m = Math; var n = m; function k() { n.max = function () { return 7; }; }
    outer(); k(); console.log(Math.floor(1.5));
    ''',
    '''
    function f(...xs) { return xs.length; }
    function early() { return late; }
    let late = early;
    var w; function set() { w = 1; }
    var copy = function () { return arguments[0]; };
    set(); console.log(f(1, 2), copy(3), w);
    ''',
]


def _parse(source: str) -> JsScript:
    return JsParser(inspect.cleandoc(source)).parse()


def _function(ast: JsScript, name: str) -> JsFunctionDeclaration:
    return next(
        node for node in ast.walk() if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name
    )


def _run(ast: JsScript, name: str) -> list:
    function = _function(ast, name)
    return [function, *walk_run(function)]


def _forgetting_facts(*names: str):
    read_facts = ReadNotes.read_facts

    def forget(notes: ReadNotes, facts) -> None:
        read_facts(notes, frozenset(fact for fact in facts if fact.value not in names))
    return forget


def _forgetting_kind(name: str):
    read = ReadNotes.read

    def forget(notes: ReadNotes, subject: Binding | Node | str, kind: ReadKind) -> None:
        if kind.value != name:
            read(notes, subject, kind)
    return forget


def _forgetting(name: str):
    read = ReadNotes.read

    def forget(notes: ReadNotes, subject: Binding | Node, kind: ReadKind) -> None:
        if not isinstance(subject, Binding) or subject.name != name:
            read(notes, subject, kind)
    return forget


class TestAUnitReadsOutsideItselfOnlyThroughAReadPath(TestBase):

    def test_a_read_of_a_list_of_a_binding_is_refused(self):
        ast = _parse('var a = 1; function f() { return a; }')
        binding = build_semantic_model(ast).root_scope.bindings['a']
        with computing(_run(ast, 'f')):
            with self.assertRaises(UnitReadRefused):
                binding.reads

    def test_a_read_of_a_node_outside_the_unit_is_refused(self):
        ast = _parse('var a = 1; function f() { return a; }')
        declaration = ast.body[0]
        with computing(_run(ast, 'f')):
            with self.assertRaises(UnitReadRefused):
                declaration.children()

    def test_a_read_of_a_node_of_the_unit_is_answered(self):
        ast = _parse('var a = 1; function f() { return a; }')
        function = ast.body[1]
        assert isinstance(function, JsFunctionDeclaration) and function.body is not None
        with computing(_run(ast, 'f')):
            self.assertEqual(len(function.body.body), 1)

    def test_a_read_path_reads_the_lists_of_a_binding(self):
        ast = _parse('var a = 1; function f() { return a; }')
        binding = build_semantic_model(ast).root_scope.bindings['a']
        with computing(_run(ast, 'f')):
            self.assertTrue(binding.is_read)

    def test_the_effect_scan_of_each_run_reads_outside_it_only_through_read_paths(self):
        for source in _PROGRAMS:
            with self.subTest(source=source), guarding():
                build_effects(build_semantic_model(_parse(source)))

    def test_an_effect_part_that_reads_which_function_a_name_holds_without_noting_it_is_refused(self):
        model = build_semantic_model(_parse(
            'var h = function () { return []; }; function mk() { return h(); } function f() { var t = mk(); t[0] = 1; return 2; } f();'
        ))
        writes = build_intrinsic_writes(model)
        with guarding(), mock.patch.object(ReadNotes, 'read', _forgetting('h')):
            with self.assertRaises(UnitReadRefused):
                EffectModel(model, intrinsic_writes=writes)

    def test_the_last_step_of_a_run_that_reads_the_kind_of_a_variable_its_callee_writes_without_noting_it_is_refused(self):
        model = build_semantic_model(_parse('function o() { var x; function w() { x = 1; } function f() { w(); } f(); return x; } o();'))
        writes = build_intrinsic_writes(model)
        with guarding(), mock.patch.object(ReadNotes, 'read', _forgetting('x')):
            with self.assertRaises(UnitReadRefused):
                EffectModel(model, intrinsic_writes=writes)

    def test_an_effect_part_that_reads_whether_the_built_ins_are_left_alone_without_noting_it_is_refused(self):
        model = build_semantic_model(_parse('function f() { return String.fromCharCode(65); } f();'))
        writes = build_intrinsic_writes(model)
        with guarding(), mock.patch.object(ReadNotes, 'read_facts', _forgetting_facts('intrinsics_pristine')):
            with self.assertRaises(UnitReadRefused):
                EffectModel(model, intrinsic_writes=writes)

    def test_an_effect_part_that_asks_whether_a_built_in_name_is_written_without_noting_it_is_refused(self):
        model = build_semantic_model(_parse('function f() { var a = [1, 2].slice(0); a[0] = 3; return a; } f();'))
        writes = build_intrinsic_writes(model)
        with guarding(), mock.patch.object(ReadNotes, 'read', _forgetting_kind('written')):
            with self.assertRaises(UnitReadRefused):
                EffectModel(model, intrinsic_writes=writes)

    def test_an_effect_part_that_reads_whether_the_scan_follows_every_write_is_refused(self):
        model = build_semantic_model(_parse('function f(o) { return o.x; } f({});'))
        writes = build_intrinsic_writes(model)
        getter_free_read = EffectJudgments._getter_free_read

        def reading_whether_writes_are_followed(self, member, region=None):
            self.intrinsic_writes.followable
            return getter_free_read(self, member, region)

        with guarding(), mock.patch.object(EffectJudgments, '_getter_free_read', reading_whether_writes_are_followed):
            with self.assertRaises(UnitReadRefused):
                EffectModel(model, intrinsic_writes=writes)

    def test_a_read_inside_a_read_path_that_the_kind_of_the_path_does_not_read_is_refused(self):
        source = 'function g() { var b = []; function h() { var c = []; b = c; } h(); b.k = 1; return 1; } g();'
        model = build_semantic_model(_parse(source))
        writes = build_intrinsic_writes(model)
        with guarding(), mock.patch.dict(PARTS_READ, {ReadKind.OWNED: Published.READS | Published.WRITES}):
            with self.assertRaises(UnitReadRefused):
                EffectModel(model, intrinsic_writes=writes)

    def test_the_effect_part_asking_whether_a_local_of_the_function_around_it_writes_is_read_at_all_reads_only_through_read_paths(self):
        with guarding():
            build_effects(build_semantic_model(_parse('function o() { var t; function f() { t = 1; } f(); return t; } o();')))

    def test_the_effect_part_asking_whether_its_write_to_a_local_of_the_function_around_is_unobservable_reads_only_through_read_paths(self):
        with guarding():
            build_effects(build_semantic_model(_parse('function o() { var t; function f() { t = 1; } f(); return 2; } o();')))

    def test_a_node_read_inside_a_question_about_a_binding_that_the_binding_does_not_hold_is_refused(self):
        ast = _parse('function o() { var t; function f() { t = 1; } f(); return 2; } function far() { return 3; } o();')
        model = build_semantic_model(ast)
        writes = build_intrinsic_writes(model)
        far = _function(ast, 'far')
        reached_without_a_read = SemanticModel.reached_without_a_read

        def reading_another_function(self, binding):
            far.body
            return reached_without_a_read(self, binding)

        with guarding(), mock.patch.object(SemanticModel, 'reached_without_a_read', reading_another_function):
            with self.assertRaises(UnitReadRefused):
                EffectModel(model, intrinsic_writes=writes)

    def test_a_binding_declared_outside_a_function_read_inside_a_question_about_the_body_of_the_function_is_refused(self):
        model = build_semantic_model(_parse('function a() { let t = 0; function b() { t++; } b(); return t; } var outside = 1; a();'))
        writes = build_intrinsic_writes(model)
        outside = model.root_scope.bindings['outside']
        runs_where_it_stands = EffectJudgments._runs_where_it_stands

        def reading_a_binding_declared_outside(self, func):
            outside.writes
            return runs_where_it_stands(self, func)

        with guarding(), mock.patch.object(EffectJudgments, '_runs_where_it_stands', reading_a_binding_declared_outside):
            with self.assertRaises(UnitReadRefused):
                EffectModel(model, intrinsic_writes=writes)

    def test_the_effect_parts_and_last_steps_of_nested_runs_writing_each_others_locals_read_outside_only_through_read_paths(self):
        source = '''
            var saved;
            function a() {
                let t = 0;
                function b() {
                    var u = [];
                    function c() { t++; u[0] = 1; return u; }
                    c();
                    saved = c;
                }
                b();
                return t;
            }
            a();
        '''
        with guarding():
            build_effects(build_semantic_model(_parse(source)))

    def test_the_last_steps_asking_whether_functions_named_in_other_units_escape_read_outside_only_through_read_paths(self):
        source = '''
            function outer() {
                var t = 0;
                { function gen() { t++; } gen(); }
                function inner() { var f; f = function () { t++; }; f(); }
                inner();
                return t;
            }
            outer();
        '''
        with guarding():
            build_effects(build_semantic_model(_parse(source)))

    def test_the_effect_part_of_a_store_replacing_the_exports_reads_outside_only_through_read_paths(self):
        source = 'function f() { return 1; } module.exports = f; console.log(typeof module);'
        model = build_semantic_model(_parse(source), file_kind=FileKind.commonjs, exports_read_outside=False)
        with guarding():
            build_effects(model)

    def test_an_effect_part_reading_a_member_beside_an_eval_reading_a_wrapper_name_reads_outside_only_through_read_paths(self):
        source = 'var t = (0, eval)("__dirname"); function f() { return [1, 2].length; } console.log(t, f());'
        with guarding():
            build_effects(build_semantic_model(_parse(source), file_kind=FileKind.commonjs))

    def test_a_read_of_the_write_scan_inside_a_read_path_that_no_note_of_the_unit_covers_is_refused(self):
        model = build_semantic_model(_parse('function g(o) { o.x = 1; } g(Math);'))
        with guarding(), mock.patch.object(ReadNotes, 'read', lambda self, subject, kind: None):
            with self.assertRaises(UnitReadRefused):
                build_intrinsic_writes(model)

    def test_a_part_whose_notes_are_cut_below_what_the_index_of_its_references_covers_is_refused(self):
        model = build_semantic_model(_parse('function g(o) { o.x = 1; } function h() { g(Math); }'))

        def cut_every_binding_and_every_answer_taken(notes: ReadNotes, bindings, kinds) -> None:
            notes.bindings = {}
            notes.taken = {}

        with guarding(), mock.patch.object(ReadNotes, 'leave_out', cut_every_binding_and_every_answer_taken):
            with self.assertRaises(UnitReadRefused):
                build_intrinsic_writes(model)

    def test_a_part_taking_a_stored_answer_whose_question_does_not_note_what_finding_it_read_is_refused(self):
        model = build_semantic_model(_parse('function f() { return Array; } f().isArray(1);'))
        undeclared = inspect.unwrap(SemanticModel.reached_without_its_name)
        with guarding(), mock.patch.object(SemanticModel, 'reached_without_its_name', undeclared):
            with self.assertRaises(UnitReadRefused):
                build_intrinsic_writes(model)

    def test_the_write_scan_of_each_unit_reads_outside_it_only_through_read_paths(self):
        for source in _PROGRAMS:
            with self.subTest(source=source), guarding():
                build_intrinsic_writes(build_semantic_model(_parse(source)))

    def test_the_write_scan_of_a_static_block_returning_a_built_in_reads_outside_its_unit_only_through_read_paths(self):
        with guarding():
            build_intrinsic_writes(build_semantic_model(_parse('class K { static { return Math; } }')))

    def test_the_write_scan_following_a_function_declared_twice_in_a_block_reads_outside_its_unit_only_through_read_paths(self):
        with guarding():
            build_intrinsic_writes(build_semantic_model(_parse('{ function g() { return String; } function g() {} }')))

    def test_each_hand_over_of_the_global_object_is_judged_reading_outside_its_unit_only_through_read_paths(self):
        source = '''
            function reader(o) { return o.x; }
            function relay(o) { return reader(o); }
            function quiet(o) { return 0; }
            var x = 1;
            relay(globalThis); quiet(this);
            function m() { return this.y; }
            m.call(globalThis);
            for (var k in globalThis) { console.log(k); }
            console.log('x' in globalThis, Object.keys(globalThis));
        '''
        with guarding():
            build_semantic_model(_parse(source))


class TestAReadPathIsDeclaredOnlyForReadsItCanNote(TestBase):

    def test_every_read_path_of_refinery_is_declared_in_an_analysis(self):
        for path in reads_module.read_paths():
            module = path.function.__module__
            if not module.startswith('refinery.'):
                continue
            with self.subTest(path.function.__qualname__):
                self.assertTrue(module.startswith(('refinery.lib.scripts.analysis.', 'refinery.lib.scripts.js.analysis.')))

    def test_a_read_path_naming_a_subject_for_a_kind_noted_as_the_facts_it_names_is_refused_where_it_is_declared(self):
        for label, kind in {
            'one kind': ReadKind.PROGRAM,
            'a kind among those its calls name': KindOf('kind', {'calls': ReadKind.CALLS, 'values': ReadKind.VALUES}),
        }.items():
            with self.subTest(label):
                with self.assertRaises(TypeError):
                    read_path(kind, subject='binding')


_A_NAME_HOLDING_A_FUNCTION ='var t = function () { return 1; }; function f() { return t; } function far() { return t(); } f();'

_A_NAME_AN_ESCAPING_FUNCTION_WRITES = '''
    var t = 0;
    function w() { t = 1; }
    var saved = w;
    function f() { return t; }
    function g() { return t; }
    w(); f(); g();
'''


class TestWhatTheEffectModelKeepsIsReadOnlyInsideAQuestionNamingIt(TestBase):

    def test_a_read_of_its_summaries_outside_such_a_question_is_refused(self):
        ast = _parse(_A_NAME_HOLDING_A_FUNCTION)
        model = build_semantic_model(ast)
        effects = build_effects(model)
        with guarding(), reads_module.computing(model, _function(ast, 'f'), ReadNotes()):
            with self.assertRaises(UnitReadRefused):
                effects.state.summaries

    def test_a_read_of_the_functions_that_may_write_a_binding_outside_such_a_question_is_refused(self):
        ast = _parse(_A_NAME_AN_ESCAPING_FUNCTION_WRITES)
        model = build_semantic_model(ast)
        effects = build_effects(model)
        with guarding(), reads_module.computing(model, _function(ast, 'f'), ReadNotes()):
            with self.assertRaises(UnitReadRefused):
                effects.state.writers

    def test_a_question_naming_the_function_whose_summary_it_reads_notes_the_function(self):
        ast = _parse(_A_NAME_HOLDING_A_FUNCTION)
        model = build_semantic_model(ast)
        effects = build_effects(model)
        notes = ReadNotes()
        far = _function(ast, 'far')
        with guarding(), reads_module.computing(model, _function(ast, 'f'), notes):
            effects.summary_of(far)
        self.assertTrue(notes.noted(far, ReadKind.SUMMARY))

    def test_a_question_naming_the_binding_whose_writing_functions_it_reads_notes_the_binding(self):
        ast = _parse(_A_NAME_AN_ESCAPING_FUNCTION_WRITES)
        model = build_semantic_model(ast)
        effects = build_effects(model)
        t = model.root_scope.bindings['t']
        notes = ReadNotes()
        with guarding(), reads_module.computing(model, _function(ast, 'f'), notes):
            self.assertTrue(effects.some_function_can_mutate(t))
        self.assertTrue(notes.noted(t, ReadKind.WRITERS))

    def test_a_second_question_whether_the_writers_of_a_binding_escape_notes_all_that_the_first_one_read(self):
        ast = _parse(_A_NAME_AN_ESCAPING_FUNCTION_WRITES)
        model = build_semantic_model(ast)
        effects = build_effects(model)
        t = model.root_scope.bindings['t']
        first = ReadNotes()
        second = ReadNotes()
        with guarding():
            with reads_module.computing(model, _function(ast, 'f'), first):
                self.assertTrue(effects.mutators_escape(t))
            with reads_module.computing(model, _function(ast, 'g'), second):
                self.assertTrue(effects.mutators_escape(t))
        self.assertTrue(first.noted(t, ReadKind.WRITERS))
        self.assertIn('w', {getattr(subject, 'name', None) for subject, _ in first.flattened().reads()})
        self.assertEqual(second, first)


def _asked_what_t_holds_reading(test: TestBase, found: Callable[[JsScript], Node], read: Callable[[Node], object]) -> None:
    ast = _parse(_A_NAME_HOLDING_A_FUNCTION)
    model = build_semantic_model(ast)
    binding = model.root_scope.bindings['t']
    channels = SemanticModel._binding_value_channels
    node = found(ast)

    def reading(self, *args, **kwargs):
        read(node)
        return channels(self, *args, **kwargs)

    with guarding(), mock.patch.object(SemanticModel, '_binding_value_channels', reading):
        with reads_module.computing(model, _function(ast, 'f'), ReadNotes()):
            test.assertIsNotNone(model.singular_value(binding))


def _stored_function(ast: JsScript) -> JsFunctionExpression:
    return next(node for node in ast.walk() if isinstance(node, JsFunctionExpression))


def _the_body_of_the_stored_function(ast: JsScript) -> Node:
    body = _stored_function(ast).body
    assert body is not None
    return body


def _the_call_of_t(ast: JsScript) -> JsCallExpression:
    return next(node for node in ast.walk() if isinstance(node, JsCallExpression))


def _the_read_of_t_in_far(ast: JsScript) -> Node:
    callee = _the_call_of_t(ast).callee
    assert callee is not None
    return callee


def _the_name_t_declares(ast: JsScript) -> Node:
    statement = ast.body[0]
    assert isinstance(statement, JsVariableDeclaration)
    name = statement.declarations[0].id
    assert name is not None
    return name


class TestAQuestionAboutANameReadsUnderItsNoteOnlyWhatTheReportOfThatNoteCovers(TestBase):

    def test_the_value_a_declaration_of_the_name_stores_is_read(self):
        _asked_what_t_holds_reading(self, _stored_function, lambda node: getattr(node, 'params'))

    def test_where_a_declaration_of_the_name_stands_in_its_declaration_statement_is_read(self):
        _asked_what_t_holds_reading(self, lambda ast: ast.body[0], lambda node: getattr(node, 'declarations'))

    def test_which_field_holds_a_declaration_of_the_name_asked_of_the_tree_is_read(self):
        _asked_what_t_holds_reading(self, _the_name_t_declares, scripts.owning_field)

    def test_another_field_of_the_declaration_statement_above_a_declaration_of_the_name_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _asked_what_t_holds_reading(self, lambda ast: ast.body[0], lambda node: getattr(node, 'kind'))

    def test_the_code_inside_a_function_the_name_stores_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _asked_what_t_holds_reading(self, _the_body_of_the_stored_function, lambda node: getattr(node, 'body'))

    def test_the_code_around_a_read_of_the_name_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _asked_what_t_holds_reading(self, _the_call_of_t, lambda node: getattr(node, 'arguments'))

    def test_where_a_read_of_the_name_stands_read_as_its_parent_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _asked_what_t_holds_reading(self, _the_read_of_t_in_far, lambda node: getattr(node, 'parent'))

    def test_where_a_read_of_the_name_stands_asked_of_the_tree_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _asked_what_t_holds_reading(self, _the_read_of_t_in_far, scripts.owning_field)

    def test_which_field_holds_a_node_no_list_of_the_name_holds_asked_of_the_tree_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _asked_what_t_holds_reading(self, _the_call_of_t, scripts.owning_field)


def _asked_whether_g_is_reached_without_its_name_reading(test: TestBase, read: Callable[[Node], object]) -> None:
    ast = _parse('function g() { return 1; } function f() { return 2; } f(); g();')
    model = build_semantic_model(ast)
    references_new_target = model_module.references_new_target

    def reading(function):
        read(function)
        return references_new_target(function)

    g = _function(ast, 'g')
    with guarding(), mock.patch.object(model_module, 'references_new_target', reading):
        with reads_module.computing(model, _function(ast, 'f'), ReadNotes()):
            test.assertFalse(model.reached_without_its_name(g))


class TestAQuestionAboutAFunctionReadsUnderItsNoteOnlyItsCode(TestBase):

    def test_the_code_at_or_below_the_function_is_read(self):
        _asked_whether_g_is_reached_without_its_name_reading(self, lambda function: getattr(getattr(function, 'body'), 'body'))

    def test_what_stands_above_the_function_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _asked_whether_g_is_reached_without_its_name_reading(self, lambda function: getattr(getattr(function, 'parent'), 'body'))


def _described_reads(ast: JsScript, notes: ReadNotes) -> set[tuple[str, str]]:
    position = {id(node): index for index, node in enumerate(ast.walk())}

    def where(subject: object) -> str:
        if isinstance(subject, Binding):
            return F'{subject.name}@{position.get(id(subject.scope.node))}'
        if isinstance(subject, Node):
            return F'@{position.get(id(subject))}'
        return str(subject)

    flat = notes.flattened()
    return {
        *((kind.value, where(subject)) for subject, kind in flat.reads()),
        *(('unit', where(unit)) for unit in flat.units),
        *(('fact', fact.value) for fact in flat.facts),
        *((('whole', ''),) if flat.whole else ()),
    }


def _noted_asking_alone_and_after_another_asked(
    source: str,
    first: Callable[[EffectModel, SemanticModel], Callable[[], object]],
    second: Callable[[EffectModel, SemanticModel], Callable[[], object]],
) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    noted: list[set[tuple[str, str]]] = []
    for warmed in (False, True):
        ast = _parse(source)
        model = build_semantic_model(ast)
        effects = build_effects(model)
        if warmed:
            ask = first(effects, model)
            with reads_module.computing(model, _function(ast, 'f'), ReadNotes()):
                ask()
        ask = second(effects, model)
        notes = ReadNotes()
        with reads_module.computing(model, _function(ast, 'g'), notes):
            ask()
        noted.append(_described_reads(ast, notes))
    return noted[0], noted[1]


def _named_binding(model: SemanticModel, name: str) -> Binding:
    return model.root_scope.bindings[name]


def _declared_function(model: SemanticModel, name: str) -> Node:
    function = next(iter(_named_binding(model, name).declarations)).parent
    assert function is not None
    return function


_TWO_ASKERS = 'function f() { return 1; } function g() { return 2; } f(); g();'


class TestAnAnswerTheEffectModelKeepsForManyAskers(TestBase):

    def test_whether_the_program_may_run_code_it_does_not_hold_notes_for_a_second_asker_all_it_notes_alone(self):
        def asked(effects: EffectModel, model: SemanticModel) -> Callable[[], object]:
            return effects.may_run_code_it_does_not_hold
        alone, second = _noted_asking_alone_and_after_another_asked(_TWO_ASKERS, asked, asked)
        self.assertTrue(alone)
        self.assertLessEqual(alone, second)

    def test_whether_a_name_holds_a_container_no_code_changes_notes_for_a_second_asker_all_it_notes_alone(self):
        source = 'function use(x) { return x.length; } var a = []; use(a); ' + _TWO_ASKERS

        def asked(effects: EffectModel, model: SemanticModel) -> Callable[[], object]:
            a = _named_binding(model, 'a')
            return lambda: effects.binding_is_immutable_container(a)
        alone, second = _noted_asking_alone_and_after_another_asked(source, asked, asked)
        self.assertTrue(alone)
        self.assertLessEqual(alone, second)

    def test_whether_a_callee_reads_its_own_arguments_notes_for_a_second_asker_all_it_notes_alone(self):
        source = 'function use(x) { return x.length; } var a = [], b = []; use(a); use(b); ' + _TWO_ASKERS

        def first(effects: EffectModel, model: SemanticModel) -> Callable[[], object]:
            a = _named_binding(model, 'a')
            return lambda: effects.binding_is_immutable_container(a)

        def second(effects: EffectModel, model: SemanticModel) -> Callable[[], object]:
            b = _named_binding(model, 'b')
            return lambda: effects.binding_is_immutable_container(b)
        alone, after = _noted_asking_alone_and_after_another_asked(source, first, second)
        self.assertTrue(alone)
        self.assertLessEqual(alone, after)

    def test_what_a_use_of_a_function_may_do_to_it_notes_for_a_second_asker_all_it_notes_alone(self):
        source = 'function h() { return 1; } var k = h; k(); ' + _TWO_ASKERS

        def asked(effects: EffectModel, model: SemanticModel) -> Callable[[], object]:
            h = _declared_function(model, 'h')
            return lambda: effects.function_object_untouched(h)
        alone, second = _noted_asking_alone_and_after_another_asked(source, asked, asked)
        self.assertTrue(alone)
        self.assertLessEqual(alone, second)

    def test_what_a_read_of_a_name_may_do_to_the_function_it_holds_notes_for_a_second_asker_all_it_notes_alone(self):
        source = 'function h() { return 1; } function i() { return 2; } var k = h; k = i; k(); ' + _TWO_ASKERS

        def first(effects: EffectModel, model: SemanticModel) -> Callable[[], object]:
            h = _declared_function(model, 'h')
            return lambda: effects.function_object_untouched(h)

        def second(effects: EffectModel, model: SemanticModel) -> Callable[[], object]:
            i = _declared_function(model, 'i')
            return lambda: effects.function_object_untouched(i)
        alone, after = _noted_asking_alone_and_after_another_asked(source, first, second)
        self.assertTrue(alone)
        self.assertLessEqual(alone, after)


_NESTED_FUNCTIONS = 'function outer() { function inner(a) { return a; } return inner(0); } console.log(outer());'


def _looked_at_under_every_check(
    source: str,
    *transformers: type[Transformer],
    preserve_script_return: bool = False,
    trust_eval: bool = True,
) -> JsScript:
    ast = _parse(source)
    pipeline = DeobfuscationPipeline([TransformerGroup('looks', *transformers)])
    options = DeobfuscationOptions(trust_eval=trust_eval, preserve_script_return=preserve_script_return)
    with checks():
        _Run.over(ast, options, pipeline=pipeline).deobfuscated(None)
    return ast


def _models(transformer: Transformer, node: Node) -> ModelCache:
    root = scripts.tree_root(node)
    assert isinstance(root, JsScript)
    return model_cache(transformer, root)


class _ReadingTheCodeAround(UnitTransformer):

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        cursor: Node | None = node
        while cursor is not None:
            getattr(cursor, 'body', None)
            cursor = cursor.parent
        return None


class _ReadingTheCodeAroundAndSayingSo(_ReadingTheCodeAround):
    reach = Reach.AROUND


class _AskingWhetherItsFunctionStandsAtTheTop(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        isinstance(node.parent, JsScript)
        return None


class _ReadingTheNamesOfTheFunctionsDeclaredInIt(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        for statement in node.body.body if node.body is not None else ():
            if isinstance(statement, JsFunctionDeclaration) and statement.id is not None:
                statement.id.name
        return None


class _ReadingTheKeysOfTheFieldsOfTheClassesDeclaredInIt(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        for statement in node.body.body if node.body is not None else ():
            if isinstance(statement, JsClassDeclaration) and statement.body is not None:
                for member in statement.body.body:
                    if isinstance(member, JsPropertyDefinition) and member.key is not None:
                        list(member.key.children())
        return None


class _ReadingTheFunctionInItAndThenRemovingIt(UnitTransformer):
    reach = Reach.NESTED
    nested_stops = FUNCTION_NODES
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        body = node.body
        if body is None or not body.body or not isinstance(inner := body.body[0], JsFunctionDeclaration):
            return None
        model = _models(self, node).model
        model.reading_the_code_of(node, lambda: (model.reading_the_code_below(inner, lambda: None), list(inner.walk())))
        set_child_list(body, 'body', body.body[1:])
        self.mark_changed()
        _models(self, node).model.knows(node)
        return None


_SHAPES_DEAD_CODE_ELIMINATION_LOOKS_AT = {
    'dropped branch holding a named function expression': (
        'function f() { if (false) { var q = function named() { return 1; }; } return q; } console.log(f());'
    ),
    'dropped branch holding a named IIFE': 'function f() { if (false) { (function named() {})(); } return 1; } console.log(f());',
    'test holding a named function expression': (
        'function f() { if (function named() {}) { a(); } else { b(); } } f();'
    ),
    'block at top, const at top': 'const K = {}; { if (K) { a(); } else { b(); } }',
    'block at top, written in a function': 'var K = {}; function h() { K = 0; } { if (K) { a(); } else { b(); } } h;',
    'block at top, IIFE test': '{ if ((function () { return 0; })()) { a(); } else { b(); } }',
    'block at top, typeof function at top': "{ if (typeof g === 'function') { a(); } else { b(); } } function g() {}",
    'block at top, call of a function at top': '{ if (f()) { a(); } else { b(); } } function f() { return 1; }',
    'block at top, test with effect': '{ if ((f(), 0)) { a(); } else { b(); } } function f() { return 1; }',
    'function, test reads a global written later at top': 'function f() { if (K) { a(); } else { b(); } } f(); var K = {};',
    'static block, test reads const at top': 'const K = {}; class A { static { if (K) { a(); } else { b(); } } }',
    'never-run statement holding a named function expression': (
        'function outer() { return 0; use(function inner() { return 1; }); } console.log(outer());'
    ),
    'never-run statement holding a named function expression at top': (
        'throw 0; use(function inner() { return 1; });'
    ),
    'never-run statement holding a class with methods and fields': (
        'function outer() { return 0; use(class K { m() {} get x() { return 1; } [k] = 1; static s = 2; static { use(3); } }); }'
        ' console.log(outer());'
    ),
    'never-run statement holding an object with methods': (
        'function outer() { return 0; use({ m() {}, get x() { return 1; }, [k]: function named() {} }); } console.log(outer());'
    ),
    'never-run statement holding an arrow with default': (
        'function outer() { return 0; use((a = 1) => a, async function* gen() {}); } console.log(outer());'
    ),
    'never-run statement holding a nested function declaration in a block': (
        'function outer() { return 0; { function inner() { return 1; } } } console.log(outer());'
    ),
    'block at top, let of the name at top': 'let g = 0; { if (false) { function g() {} } } console.log(typeof g, g);',
    'block at top, directive at top': "'use strict'; { if (false) { function g() {} } } console.log(typeof g);",
    'block at top, no conflict': '{ if (false) { function g() {} } } console.log(typeof g);',
    'labeled block at top': 'l: { if (false) { function g() {} } } console.log(typeof g);',
    'if at top in an if at top': 'if (c) { if (false) { function g() {} } } console.log(typeof g);',
    'block at top, class of the name at top': 'class g {} { if (false) { function g() {} } } console.log(typeof g);',
    'block at top, never-run statement declaring a block function': (
        '{ throw 0; { function g() {} } } console.log(typeof g);'
    ),
    'try at top': 'try { if (false) { function g() {} } } catch (e) {} console.log(typeof g);',
    'block in a static block': 'class A { static { { if (false) { function g() {} } } A.t = typeof g; } } console.log(A.t);',
    'block in a function, let at top': (
        'let g = 0; function f() { { if (false) { function g() {} } } return typeof g; } console.log(f(), g);'
    ),
}

_SHAPES_CONTROL_FLOW_UNFLATTENING_LOOKS_AT = {
    'block at top': (
        "{ var o = '1|0'.split('|'), i = 0;"
        " while (true) { switch (o[i++]) { case '0': 7; continue; case '1': 8; continue; } break; } } 9;"
    ),
}

_SHAPES_PROTOTYPE_SPELLING_LOOKS_AT = {
    'a spelling at the top': '[].__proto__.z = 9; console.log([].z);',
    'a spelling in a function': 'function f() { return Object.getPrototypeOf([]); } console.log(f() === Array.prototype);',
    'a spelling in the literal of a spelling': 'console.log(Object.getPrototypeOf([[].__proto__]) === Array.prototype);',
    'a literal holding a function': 'console.log([function () { return 1; }].__proto__ === Array.prototype);',
    'a spelling in a static block': 'class A { static { A.p = ({}).constructor.prototype; } } console.log(A.p === Object.prototype);',
    'a mechanism replaced in another function': (
        'function C() {} function g() { ({}).__proto__.constructor = C; }'
        ' function f() { return ({}).constructor.prototype; } g(); console.log(f() === C.prototype);'
    ),
}


_PARTS_OF_NESTED_ROOTS_THE_UNIT_AROUND_HOLDS = {
    'the name of a function declared in it': (
        _NESTED_FUNCTIONS,
        _ReadingTheNamesOfTheFunctionsDeclaredInIt,
    ),
    'the key of a field of a class declared in it': (
        'function outer() { class C { [k + 1] = 5; } return C; } console.log(outer());',
        _ReadingTheKeysOfTheFieldsOfTheClassesDeclaredInIt,
    ),
}


class _ReadingANestedFunction(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        for statement in node.body.body if node.body is not None else ():
            if isinstance(statement, JsFunctionDeclaration) and statement.body is not None:
                statement.body.body
        return self.generic_visit(node)


class _ReadingANestedFunctionAndSayingSo(_ReadingANestedFunction):
    reach = Reach.NESTED


class _ReadingANestedFunctionDownToTheFunctions(_ReadingANestedFunction):
    reach = Reach.NESTED
    nested_stops = FUNCTION_NODES


class _ReadingAStaticBlockOfItsFunction(UnitTransformer):
    reach = Reach.NESTED
    nested_stops = FUNCTION_NODES

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        for inner in node.walk():
            if isinstance(inner, JsStaticBlock):
                inner.body
        return self.generic_visit(node)


class _ReadingAroundTheReadsOfX(UnitTransformer):
    asks = True
    reach = Reach.NESTED
    nested_stops = FUNCTION_NODES
    asking_the_model = True

    def visit_JsVariableDeclarator(self, node: JsVariableDeclarator):
        if not isinstance(node.id, JsIdentifier) or node.id.name != 'x':
            return self.generic_visit(node)
        model = _models(self, node).model
        binding = model.binding_of(node.id)
        assert binding is not None
        if self.asking_the_model:
            model.reading_around_the_reads_of(binding, lambda read: read.parent)
        else:
            for read in model.reads_of(binding):
                read.parent
        return self.generic_visit(node)


class _ReadingAroundTheReadsOfXOnItsOwn(_ReadingAroundTheReadsOfX):
    asking_the_model = False


class _WalkingANestedFunction(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'outer':
            self.returns = sum(1 for inner in node.walk() if isinstance(inner, JsReturnStatement))
        return self.generic_visit(node)


class _WalkingANestedFunctionAndSayingSo(_WalkingANestedFunction):
    reach = Reach.NESTED


class _AskingForTheEffectModel(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        _models(self, node).effects
        return self.generic_visit(node)


class _EditingInInnerThenAskingForTheEffectModel(_AskingForTheEffectModel):

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if isinstance(node.argument, JsIdentifier) and node.argument.name == 'a':
            return JsReturnStatement(argument=JsNumericLiteral(value=1))
        return None


class _AskingWhereItsCodeStandsAndReadingItsName(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        assert node.id is not None and node.body is not None
        node.id.name
        for statement in node.body.body:
            scripts.is_attached(statement)
            scripts.owning_list(statement)
        return self.generic_visit(node)


class _RemovingTheReturnOfInnerInABatch(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'inner' and node.body is not None and node.body.body:
            lists = scripts.ListRemoval()
            lists.remove(node.body.body[0])
            if lists.apply():
                self.mark_changed()
        return None


class _ReplacingInner(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        body = node.body
        if node.id is not None and node.id.name == 'inner' and body is not None and len(body.body) == 1:
            return _parse('function inner(a) { a; return 0; }').body[0]
        return self.generic_visit(node)


class _RemovingInner(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'inner':
            if scripts._remove_from_parent(node):
                self.mark_changed()
            return None
        return self.generic_visit(node)


class _BuildingABlockAndReadingItBack(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        body = node.body
        if node.id is None or node.id.name != 'inner' or body is None or len(body.body) != 1:
            return None
        statement = JsExpressionStatement(expression=JsIdentifier(name='built'))
        scripts.set_body(body, [statement, *body.body])
        self.mark_changed()
        expression = body.body[0].expression if isinstance(body.body[0], JsExpressionStatement) else None
        assert isinstance(expression, JsIdentifier) and expression.name == 'built'
        return None


_A_NAME_HOLDING_A_NUMBER = 'var x = 1; function f() { return x; } console.log(f());'


class _AskingWhatANameHoldsAndRewritingItsReturn(UnitTransformer):
    asks = True
    kinds = frozenset({ReadKind.VALUES, ReadKind.RESOLUTION})

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if not isinstance(argument, JsIdentifier) or argument.name != 'x':
            return None
        _models(self, node).model.may_hold_what_the_host_passed(argument)
        return JsReturnStatement(argument=JsNumericLiteral(value=1))


class _CopyingAStatementOfItsUnitAndReadingTheCopy(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'inner' and node.body is not None:
            copied = scripts._clone_node(node.body.body[0])
            assert isinstance(copied, JsReturnStatement)
            copied.argument
        return self.generic_visit(node)


class _AskingWhetherReflectionCanReachAName(UnitTransformer):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        model = _models(self, node).model
        if (binding := model.lookup('counter', model.root_scope)) is not None:
            model.reflection_can_reach(binding)
        return None


class _ReadingTheNamesTheWriteScanFinds(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        _models(self, node).intrinsic_writes.names
        return self.generic_visit(node)


def _inner_of(outer: JsFunctionDeclaration) -> JsFunctionDeclaration:
    assert outer.body is not None
    inner = outer.body.body[0]
    assert isinstance(inner, JsFunctionDeclaration)
    return inner


class _ReadingTheGraphOfInnerFromOuterOutsideItsFinder(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'outer':
            _models(self, node).control_flow.graphs[id(_inner_of(node))].entry
        return self.generic_visit(node)


class _ReadingTheGraphOfInnerFromOuterThroughItsFinder(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'outer':
            graph = _models(self, node).control_flow.graph_of(_inner_of(node))
            assert graph is not None
            graph.entry
        return self.generic_visit(node)


_A_STORE_OVERWRITTEN = 'function f() { var y; y = 1; y = 2; return y; } console.log(f());'
_A_STORE_OVERWRITTEN_BESIDE_RUNS_IN_A_STATIC_BLOCK = {
    'a function': (
        'function f() { var y; y = 1; y = 2; class C { static { (function () { use(y); })(); } } return C; }'
        ' console.log(f());'
    ),
    'a field of a class': (
        'function f() { var y; y = 1; y = 2; class C { static { use(class { x = y; }); } } return C; }'
        ' console.log(f());'
    ),
}


class _AskingWhetherAStoreOfItsFunctionIsDead(UnitTransformer):
    asks = True

    def visit_JsAssignmentExpression(self, node: JsAssignmentExpression):
        if isinstance(node.left, JsIdentifier):
            _models(self, node).liveness.is_dead_store(node.left)
        return self.generic_visit(node)


class _AskingTheLocatorOfTheGraphsOutsideItsFindersForTheNodeOfWhatItReturns(UnitTransformer):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if node.argument is not None:
            _models(self, node).control_flow.locator.node_of(node.argument)
        return None


class _AskingTheFinderOfTheGraphsForTheNodeOfWhatItReturns(UnitTransformer):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if node.argument is not None:
            _models(self, node).control_flow.node_of(node.argument)
        return None


_A_NAME_STORED_FIRST_IN_A_FUNCTION_HOLDING_NESTED_RUNS = (
    'var x; function outer() { function inner() { x = 1;'
    ' function k() { return 0; } var e = function () { return 1; }; class C { z = 0; }'
    ' return x; } return inner(); } console.log(outer());'
)


class _AskingFromOuterWhetherXIsDeadOnEntryToInner(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'outer':
            models = _models(self, node)
            x = models.model.lookup('x', models.model.root_scope)
            assert x is not None
            models.liveness.is_dead_on_entry(x, _inner_of(node))
        return self.generic_visit(node)


class _AskingFromOuterWhetherInnerHasAGraphInTheMapOfTheGraphs(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'outer':
            assert id(_inner_of(node)) in _models(self, node).control_flow.graphs
        return self.generic_visit(node)


class _CountingTheRunsOfTheProgramFromOuter(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'outer':
            len(_models(self, node).control_flow.units.units)
        return self.generic_visit(node)


def _named_at_the_top(transformer: Transformer, node: Node, name: str) -> Binding:
    model = _models(transformer, node).model
    binding = model.lookup(name, model.root_scope)
    assert binding is not None
    return binding


def _returned(function: JsFunctionDeclaration) -> Node:
    assert function.body is not None
    statement = function.body.body[-1]
    assert isinstance(statement, JsReturnStatement) and statement.argument is not None
    return statement.argument


def _first_statement(function: JsFunctionDeclaration) -> Node:
    assert function.body is not None
    return function.body.body[0]


def _is_named(node: JsFunctionDeclaration, name: str) -> bool:
    return node.id is not None and node.id.name == name


_X_READ_IN_F_WHICH_G_CALLS = (
    'var x = 1; function f() { return x; } function g() { return f(); } console.log(g());'
)


class _AskingWhetherTheValueOfXIsStoredBeforeFReadsIt(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            models = _models(self, node)
            value = models.model.singular_value(_named_at_the_top(self, node, 'x'))
            assert value is not None
            models.dominance.runs_before(value, _returned(node))
        return self.generic_visit(node)


class _AskingWhetherXIsEstablishedBeforeFReadsIt(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            _models(self, node).dominance.binding_established_before(_named_at_the_top(self, node, 'x'), _returned(node))
        return self.generic_visit(node)


_X_READ_IN_F_AROUND_A_CALL_OF_H = (
    'var x = 1; function h() { x = 2; } function f() { var y = x; h(); return x; } console.log(f());'
)


class _AskingWhetherTheFirstStatementOfFNeverRunsAndWhetherItCompletes(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            dominance = _models(self, node).dominance
            statement = _first_statement(node)
            dominance.never_runs(statement)
            dominance.completes(statement)
            dominance.strictly_dominates(statement, _returned(node))
        return self.generic_visit(node)


_X_READ_IN_A_METHOD_THAT_SETUP_INSTALLS_ON_AN_OBJECT_DECLARED_AT_THE_TOP = (
    'var x; var o = {};'
    ' function setup() { o.m = function () { x; return "later"; }; }'
    ' function g() { return o.m(); }'
    ' function main() { setup(); x = 1; g(); } main();'
)

_X_READ_IN_A_METHOD_THAT_SETUP_INSTALLS_ON_AN_OBJECT_DECLARED_IN_MAIN = (
    'var x; function main() { var o = {};'
    ' function setup() { o.m = function () { x; return "later"; }; }'
    ' function g() { return o.m(); }'
    ' setup(); x = 1; g(); } main();'
)


class _AskingWhetherTheStoreOfXRunsBeforeTheMethodReadsIt(UnitTransformer):
    asks = True

    def visit_JsFunctionExpression(self, node: JsFunctionExpression):
        models = _models(self, node)
        value = models.model.singular_value(_named_at_the_top(self, node, 'x'))
        assert value is not None and node.body is not None
        read = node.body.body[0]
        assert isinstance(read, JsExpressionStatement) and read.expression is not None
        models.dominance.runs_before(value, read.expression)
        return self.generic_visit(node)


_X_STORED_IN_A_FUNCTION_KEPT_IN_A_NAME_AND_READ_IN_F = (
    'var x; var h = function () { x = 1; }; function f() { return x; } h(); console.log(f());'
)

_F_NAMED_BY_A_COMPUTED_READ_OF_THE_GLOBAL_OBJECT_IN_K = (
    'var x = 1; function f() { return x; } function k(s) { return globalThis[s]; } console.log(f(), k("f"));'
)

_A_LET_READ_IN_F_WHICH_G_CALLS = 'let x = 1; function f() { return x; } function g() { return f(); } console.log(g());'


class _AskingWhetherFReadsXPastItsDeadZone(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            models = _models(self, node)
            models.dominance.past_dead_zone(_named_at_the_top(self, node, 'x'), _returned(node))
            read = _returned(node)
            assert isinstance(read, JsIdentifier)
            models.read_established(read)
        return self.generic_visit(node)


class _AskingWhetherTheValueOfXReachesTheReturnOfFUnchanged(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            models = _models(self, node)
            x = _named_at_the_top(self, node, 'x')
            declaration = _first_statement(node)
            assert isinstance(declaration, JsVariableDeclaration)
            definition = declaration.declarations[0].init
            assert definition is not None
            models.reaching.value_preserved(x, definition, _returned(node))
            models.reaching.foreign_kills(x, node)
            models.reaching.reaching_store(x, _returned(node))
        return self.generic_visit(node)


_X_DECLARED_WITHOUT_A_VALUE_AND_STORED_IN_F = (
    'var x; function h() { x = 2; } function f() { x = 1; h(); return x; } console.log(f());'
)


class _AskingWhereOtherCodeMayChangeXInF(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            _models(self, node).reaching.foreign_kills(_named_at_the_top(self, node, 'x'), node)
        return self.generic_visit(node)


_A_NAME_NO_DECLARATION_BINDS = 'function f() { return v; } v = 1; console.log(f());'


class _AskingWhetherTheReadOfVInFIsEstablished(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            read = _returned(node)
            assert isinstance(read, JsIdentifier)
            _models(self, node).read_established(read)
        return self.generic_visit(node)


_X_READ_IN_F_AROUND_A_CALL_OF_H_WRITING_IT_THROUGH_THE_GLOBAL_OBJECT = (
    'var x = 1; function h() { globalThis.x = 2; } function f() { var y = x; h(); return x; } console.log(f());'
)

_X_READ_IN_F_WHICH_CALLS_NOTHING = 'var x = 1; function f() { var y = x; return x; } console.log(f());'

_X_OF_O_INCREMENTED_IN_F_NESTED_IN_O = 'function o() { var x; function f() { x++; return x; } return f(); } console.log(o());'

_X_READ_AFTER_A_STORE_THROUGH_THE_GLOBAL_OBJECT_IN_F_NESTED_IN_O = (
    'var x = 1; function o() { function f(k) { var y = x; globalThis[k] = 2; return x; } return f("z"); } console.log(o());'
)

_X_READ_BESIDE_A_STORE_THROUGH_THE_GLOBAL_OBJECT_IN_F_NESTED_IN_O = (
    'var x = 1; function o() { function f(k) { var y = x; return (globalThis[k] = 2) && x; } return f("z"); } console.log(o());'
)


class _AskingWhetherTheValueOfXAfterItsIncrementReachesTheReturnOfF(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            models = _models(self, node)
            statement = _first_statement(node)
            read = _returned(node)
            assert isinstance(read, JsIdentifier)
            x = models.model.resolve(read)
            assert isinstance(statement, JsExpressionStatement) and statement.expression is not None and x is not None
            models.reaching.value_preserved(x, statement.expression, read)
        return self.generic_visit(node)


class _AskingWhetherTheValueOfXReachesItsReadBesideTheStoreOfF(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            declaration = _first_statement(node)
            assert isinstance(declaration, JsVariableDeclaration)
            definition = declaration.declarations[0].init
            returned = _returned(node)
            assert definition is not None and isinstance(returned, JsLogicalExpression) and returned.right is not None
            _models(self, node).reaching.value_preserved(_named_at_the_top(self, node, 'x'), definition, returned.right)
        return self.generic_visit(node)


_G_CALLED_IN_F_AND_IN_K = (
    'function g() { return 1; } function f() { return g(); } function k() { g(); } console.log(f(), k());'
)

_G_STORED_IN_H_AND_CALLED_THROUGH_IT = 'function g() { return 1; } var h = g; function f() { h(); } console.log(f());'


class _AskingWhetherEveryCallOfGDiscardsItsValue(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'g'):
            _models(self, node).tampering.every_invocation_discards_the_value(node, lambda _: True)
        return self.generic_visit(node)


class _AskingWhetherTheBuiltInsAreIntactWhereFReturns(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            _models(self, node).builtins_intact_at(_returned(node))
        return self.generic_visit(node)


class _AskingOverTheWholeProgramWhetherTheBuiltInsAreIntactWhereFReturns(Transformer):

    def visit_JsScript(self, node: JsScript):
        f = next(item for item in node.body if isinstance(item, JsFunctionDeclaration) and _is_named(item, 'f'))
        _models(self, node).builtins_intact_at(_returned(f))
        return None


class _AskingWhetherWhereFReturnsRunsAtMostOnce(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            _models(self, node).tampering.at_most_once(_returned(node))
        return self.generic_visit(node)


class _AskingTheTrustOfAReadWhereFReturns(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            _models(self, node).trust_at(_returned(node)).chain(list)
        return self.generic_visit(node)


_A_HAND_OVER_IN_E_CALLED_BEFORE_F = (
    'function k(x) { return 0; } function e() { k(globalThis); } function f() { return [1, 2].join(); }'
    ' e(); console.log(f());'
)

_AN_INDIRECT_EVAL_IN_E_CALLED_BEFORE_F = (
    'function e() { (0, eval)(s); } function f() { return [1, 2].join(); } e(); console.log(f());'
)

_F_RUN_ONCE_BEFORE_TWO_HAND_OVERS_OF_THE_GLOBAL_OBJECT = (
    'function k(x) { return 0; } (function () { function f() { return [1, 2].join(); }'
    ' console.log(f()); k(globalThis); k(globalThis); })();'
)

_F_CALLED_TWICE_BESIDE_TWO_HAND_OVERS_IN_E = (
    'function k(x) { return 0; } function e() { k(globalThis); k(globalThis); }'
    ' function f() { return [1, 2].join(); } console.log(f(), f()); e();'
)


def _every_listing_at(gathered: _Gathered, anchor: Node) -> bool:
    return gathered.listed[id(anchor)] == gathered.count


@contextlib.contextmanager
def _answering_through(question: Callable, body: Callable) -> Generator[None, None, None]:
    function = inspect.unwrap(question)
    assert isinstance(function, types.FunctionType) and isinstance(body, types.FunctionType)
    code = function.__code__
    function.__code__ = body.__code__
    try:
        yield
    finally:
        function.__code__ = code


class _HoldingTheModelsThenAskingWhetherTheBuiltInsAreIntactWhereFReturns(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            models = _models(self, node)
            models.hold('_tampering')
            models.builtins_intact_at(_returned(node))
        return self.generic_visit(node)


_A_STATIC_BLOCK_IN_A_FUNCTION_CALLED_WHERE_IT_IS_WRITTEN = (
    '(function f() { var a = 1; class C { static { var b = 2; } } return a; })();'
)


class _AskingWhetherTheStaticBlockRunsAtMostOnce(UnitTransformer):
    asks = True
    reach = Reach.AROUND

    def visit_JsStaticBlock(self, node: JsStaticBlock):
        _models(self, node).tampering.at_most_once(node.body[0])
        return self.generic_visit(node)


_X_READ_IN_G_AND_ASKED_ABOUT_IN_F = (
    'var x = [1]; function f() { return 0; } function g() { return x[0]; } console.log(f(), g());'
)

_X_CALLED_A_METHOD_ON_IN_G_AND_ASKED_ABOUT_IN_F = (
    'var x = [1, 2]; function f() { return 0; } function g() { return x.slice(1); } console.log(f(), g());'
)

_A_FUNCTION_EXPRESSION_HELD_IN_A_NAME_AT_THE_TOP = (
    'var h = function () { return 0; }; function g() { return h(); } console.log(g());'
)

_A_FUNCTION_DECLARED_IN_A_BLOCK_AND_CALLED_AFTER_IT = (
    'function f() { { function k() { return 0; } } return k(); } console.log(f());'
)

_A_STATEMENT_AT_THE_TOP_BEFORE_ANOTHER = 'function f() { return 0; } f(); console.log(f());'

_X_READ_IN_AN_OBJECT_OF_F_AND_IN_A_FUNCTION_NESTED_IN_ANOTHER = {
    'a function another function returns': (
        'var x = [1]; function g() { return function () { return x[0]; }; }'
        ' function f() { var o = {a: 0 in x}; return o.a; } console.log(f(), g()());'
    ),
    'a method of an object another function returns': (
        'var x = {p: 1}; function g() { return {m: function () { return x.p; }}; }'
        ' function f() { var o = {a: \'p\' in x}; return o.a; } console.log(f(), g().m());'
    ),
    'a function a function at the top returns': (
        'var x = [1]; (function () { return function () { return x[0]; }; })()();'
        ' function f() { var o = {a: 0 in x}; return o.a; } console.log(f());'
    ),
}

_AN_OBJECT_OF_F_READ_IN_A_FUNCTION_NESTED_IN_ANOTHER_WHERE_NO_STATEMENT_STANDS = {
    'the body of an arrow': (
        'function F() { var o = {a: 1}; function H() { var g = () => o.a; return g(); } return H(); } console.log(F());'
    ),
    'an arrow handed to a call': (
        'function F() { var o = {a: 1}; function H() { return [1].map(() => o.a + 1); } return H(); } console.log(F());'
    ),
    'the default of a parameter of an arrow': (
        'function F() { var o = {a: 1}; function H() { var g = (x = o.a) => x; return g(); } return H(); }'
        ' console.log(F());'
    ),
}


def _asking_in_f(ask: Callable[[ModelCache, Binding], object]) -> type[UnitTransformer]:
    class _AskingInF(UnitTransformer):
        asks = True

        def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
            if _is_named(node, 'f'):
                ask(_models(self, node), _named_at_the_top(self, node, 'x'))
            return self.generic_visit(node)
    return _AskingInF


class _AskingWhetherCodeOutsideFChangesTheContainerOfX(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            _models(self, node).effects.binding_is_immutable_container(_named_at_the_top(self, node, 'x'), exclude=node.body)
        return self.generic_visit(node)


class _AskingTheNamesOfTheFunctionHeldInH(UnitTransformer):
    asks = True

    def visit_JsFunctionExpression(self, node: JsFunctionExpression):
        names = _models(self, node).model.function_names(node)
        assert names is not None
        for binding in names.bindings:
            binding.exported
        return self.generic_visit(node)


class _AskingWhetherTheCopyOfKIsObserved(UnitTransformer):
    asks = True
    reach = Reach.NESTED

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            block = next(item for item in node.walk() if isinstance(item, JsFunctionDeclaration) and _is_named(item, 'k'))
            _models(self, node).model.annex_b_copy_observed(block)
        return self.generic_visit(node)


class _AskingWhetherTheProgramMayRunCodeItDoesNotHold(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            _models(self, node).effects.may_run_code_it_does_not_hold()
        return self.generic_visit(node)


_A_THIS_IN_AN_ARROW_AT_THE_TOP = 'var read = () => this.x; console.log(read());'


class _AskingWhetherTheThisOfItsArrowIsTheScripts(UnitTransformer):
    asks = True

    def visit_JsThisExpression(self, node: JsThisExpression):
        is_the_this_of_a_script(node)
        return None


class _AskingWhetherTheCallAtTheTopReachesTheCompletionOfTheScript(UnitTransformer):
    asks = True

    def visit_JsExpressionStatement(self, node: JsExpressionStatement):
        root = scripts.tree_root(node)
        assert isinstance(root, JsScript)
        if node.parent is root:
            reaches_script_completion(node, root)
        return None


_A_FUNCTION_DECLARED_IN_A_FUNCTION_CALLED_WHERE_IT_IS_WRITTEN = (
    '(function () { function g() { return 1; } return g(); })();'
)

_A_FREE_NAME_READ_IN_F_NESTED_IN_O = 'function o() { function f() { return undefined; } return f(); } console.log(o());'


class _AskingWhetherTheValueOfGReachesItsCallUnchanged(UnitTransformer):
    asks = True
    reach = Reach.NESTED

    def visit_JsFunctionExpression(self, node: JsFunctionExpression):
        models = _models(self, node)
        declaration = next(item for item in node.walk() if isinstance(item, JsFunctionDeclaration))
        assert declaration.id is not None
        g = models.model.binding_of(declaration.id)
        assert g is not None
        call = _returned_from(node)
        models.reaching.value_preserved(g, declaration, call)
        return self.generic_visit(node)


class _AskingWhetherADirectEvalMayHaveDeclaredTheNameFReads(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            _models(self, node).model.free_name_reachable_by_direct_eval(_returned(node))
        return self.generic_visit(node)


def _returned_from(function: JsFunctionExpression) -> Node:
    assert function.body is not None
    statement = function.body.body[-1]
    assert isinstance(statement, JsReturnStatement) and statement.argument is not None
    return statement.argument


_A_BLOCK_IN_A_STATIC_BLOCK = 'class K { static { { var a = 1; } } } function f() { return 0; } f();'

_A_STRICT_SCRIPT_CALLING_F = "'use strict'; function f() { return 0; } f();"


class _AskingWhetherTheCodeOfFIsStrict(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            strict_at(_returned(node))
        return self.generic_visit(node)


class _AskingWhetherFIsReachedWithoutItsName(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            _models(self, node).model.reached_without_its_name(node)
        return self.generic_visit(node)


_W_HANDED_ON_AT_THE_TOP_BESIDE_F = (
    'function W(a) { return a + 1; } var g = [W]; function f() { return 0; } console.log(f(), String(g[0]));'
)


class _AskingFromFWhetherWIsLeftTheConversionItWasWrittenWith(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            models = _models(self, node)
            handed_on = models.effects.function_of(_named_at_the_top(self, node, 'W'))
            assert handed_on is not None
            models.effects.function_conversion_untouched(handed_on)
        return self.generic_visit(node)


_A_CATCH_PARAMETER_A_VAR_STORES_INTO_READ_IN_K = (
    'try { throw 0; } catch (b) { var b = "c"; var k = function () { return b; }; console.log(k()); }'
)


class _AskingTheValuesOfTheNameKReturns(UnitTransformer):
    asks = True

    def visit_JsFunctionExpression(self, node: JsFunctionExpression):
        model = _models(self, node).model
        returned = _returned_from(node)
        assert isinstance(returned, JsIdentifier)
        model.binding_values(model.resolve(returned))
        return self.generic_visit(node)


_A_TEXT_RUN_IN_A_FUNCTION_NESTED_IN_F_STORING_INTO_A_NAME_OF_F = (
    "function f() { var x = 1; (function () { eval('x = 2'); })(); return x; } console.log(f());"
)


class _AskingWhetherCodeItDoesNotHoldStoresIntoTheNameFReturns(UnitTransformer):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f'):
            model = _models(self, node).model
            returned = _returned(node)
            assert isinstance(returned, JsIdentifier)
            binding = model.resolve(returned)
            assert binding is not None
            model.binding_maybe_reassigned_dynamically(binding)
        return self.generic_visit(node)


_A_FUNCTION_DECLARED_IN_A_BLOCK_AT_THE_TOP = '{ function k() { return 0; } } if (1) { function m() { return 1; } } console.log(1);'


class _AskingWhetherABlockMayGiveTheScriptItsValue(UnitTransformer):
    asks = True

    def visit_JsBlockStatement(self, node: JsBlockStatement):
        if outside_every_function(node):
            strict_at(node)
        return self.generic_visit(node)


class TestALookAsksTheFlowModelsUnderTheNotesOfWhatTheirAnswersRead(TestBase):

    def test_a_look_asking_whether_a_value_is_stored_before_another_function_reads_it_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_F_WHICH_G_CALLS, _AskingWhetherTheValueOfXIsStoredBeforeFReadsIt)

    def test_a_look_asking_whether_a_name_is_established_before_its_function_reads_it_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_F_WHICH_G_CALLS, _AskingWhetherXIsEstablishedBeforeFReadsIt)

    def test_a_look_asking_whether_a_statement_of_its_function_never_runs_or_completes_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_F_AROUND_A_CALL_OF_H, _AskingWhetherTheFirstStatementOfFNeverRunsAndWhetherItCompletes)

    def test_a_look_asking_whether_a_store_precedes_a_method_another_function_installs_on_an_object_at_the_top_is_not_refused(self):
        _looked_at_under_every_check(
            _X_READ_IN_A_METHOD_THAT_SETUP_INSTALLS_ON_AN_OBJECT_DECLARED_AT_THE_TOP,
            _AskingWhetherTheStoreOfXRunsBeforeTheMethodReadsIt,
        )

    def test_a_look_asking_whether_a_store_precedes_a_method_a_nested_function_installs_on_an_object_of_its_caller_is_not_refused(self):
        _looked_at_under_every_check(
            _X_READ_IN_A_METHOD_THAT_SETUP_INSTALLS_ON_AN_OBJECT_DECLARED_IN_MAIN,
            _AskingWhetherTheStoreOfXRunsBeforeTheMethodReadsIt,
        )

    def test_a_look_asking_whether_a_store_in_a_function_kept_in_a_name_runs_before_another_function_reads_it_is_not_refused(self):
        _looked_at_under_every_check(_X_STORED_IN_A_FUNCTION_KEPT_IN_A_NAME_AND_READ_IN_F, _AskingWhetherTheValueOfXIsStoredBeforeFReadsIt)

    def test_a_look_asking_whether_a_store_precedes_a_function_a_computed_read_of_globalThis_may_name_is_not_refused(self):
        _looked_at_under_every_check(_F_NAMED_BY_A_COMPUTED_READ_OF_THE_GLOBAL_OBJECT_IN_K, _AskingWhetherTheValueOfXIsStoredBeforeFReadsIt)

    def test_a_look_asking_whether_its_function_reads_a_name_past_its_dead_zone_is_not_refused(self):
        _looked_at_under_every_check(_A_LET_READ_IN_F_WHICH_G_CALLS, _AskingWhetherFReadsXPastItsDeadZone)

    def test_a_look_asking_whether_a_value_reaches_a_read_unchanged_what_may_change_it_and_which_store_it_reads_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_F_AROUND_A_CALL_OF_H, _AskingWhetherTheValueOfXReachesTheReturnOfFUnchanged)

    def test_a_look_asking_where_other_code_may_change_a_name_declared_without_a_value_is_not_refused(self):
        _looked_at_under_every_check(_X_DECLARED_WITHOUT_A_VALUE_AND_STORED_IN_F, _AskingWhereOtherCodeMayChangeXInF)

    def test_a_look_asking_whether_a_read_of_a_name_no_declaration_binds_is_established_is_not_refused(self):
        _looked_at_under_every_check(_A_NAME_NO_DECLARATION_BINDS, _AskingWhetherTheReadOfVInFIsEstablished)

    def test_a_look_asking_whether_a_value_reaches_a_read_unchanged_where_a_callee_writes_it_through_globalThis_is_not_refused(self):
        _looked_at_under_every_check(
            _X_READ_IN_F_AROUND_A_CALL_OF_H_WRITING_IT_THROUGH_THE_GLOBAL_OBJECT,
            _AskingWhetherTheValueOfXReachesTheReturnOfFUnchanged,
        )

    def test_a_look_asking_whether_a_value_reaches_a_read_unchanged_in_a_function_calling_nothing_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_F_WHICH_CALLS_NOTHING, _AskingWhetherTheValueOfXReachesTheReturnOfFUnchanged)

    def test_a_look_asking_whether_a_value_reaches_a_read_from_an_increment_of_a_name_of_the_enclosing_function_is_not_refused(self):
        _looked_at_under_every_check(_X_OF_O_INCREMENTED_IN_F_NESTED_IN_O, _AskingWhetherTheValueOfXAfterItsIncrementReachesTheReturnOfF)

    def test_a_look_asking_whether_a_value_reaches_a_read_after_a_store_through_the_global_object_in_a_nested_function_is_not_refused(self):
        _looked_at_under_every_check(
            _X_READ_AFTER_A_STORE_THROUGH_THE_GLOBAL_OBJECT_IN_F_NESTED_IN_O,
            _AskingWhetherTheValueOfXReachesTheReturnOfFUnchanged,
        )

    def test_a_look_asking_whether_a_value_reaches_a_read_beside_a_store_through_globalThis_in_a_nested_function_is_not_refused(self):
        _looked_at_under_every_check(
            _X_READ_BESIDE_A_STORE_THROUGH_THE_GLOBAL_OBJECT_IN_F_NESTED_IN_O,
            _AskingWhetherTheValueOfXReachesItsReadBesideTheStoreOfF,
        )

    def test_a_look_asking_whether_every_call_of_its_function_discards_its_value_is_not_refused(self):
        _looked_at_under_every_check(_G_CALLED_IN_F_AND_IN_K, _AskingWhetherEveryCallOfGDiscardsItsValue)

    def test_a_look_asking_whether_every_call_of_its_function_discards_its_value_where_another_name_holds_it_is_not_refused(self):
        _looked_at_under_every_check(_G_STORED_IN_H_AND_CALLED_THROUGH_IT, _AskingWhetherEveryCallOfGDiscardsItsValue)

    def test_a_look_asking_whether_the_built_ins_are_intact_at_a_point_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_F_WHICH_G_CALLS, _AskingWhetherTheBuiltInsAreIntactWhereFReturns)

    def test_a_look_asking_whether_the_built_ins_are_intact_at_a_point_the_program_asked_about_before_the_look_is_not_refused(self):
        _looked_at_under_every_check(
            _X_READ_IN_F_WHICH_G_CALLS,
            _AskingOverTheWholeProgramWhetherTheBuiltInsAreIntactWhereFReturns,
            _AskingWhetherTheBuiltInsAreIntactWhereFReturns,
        )

    def test_a_look_asking_whether_the_built_ins_are_intact_at_a_point_after_holding_the_models_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_F_WHICH_G_CALLS, _HoldingTheModelsThenAskingWhetherTheBuiltInsAreIntactWhereFReturns)

    def test_a_look_asking_whether_the_built_ins_are_intact_at_a_point_a_site_in_another_function_may_precede_is_not_refused(self):
        _looked_at_under_every_check(_A_HAND_OVER_IN_E_CALLED_BEFORE_F, _AskingWhetherTheBuiltInsAreIntactWhereFReturns)

    def test_a_look_asking_whether_the_built_ins_are_intact_at_a_point_ordered_against_two_sites_is_not_refused(self):
        _looked_at_under_every_check(
            _F_RUN_ONCE_BEFORE_TWO_HAND_OVERS_OF_THE_GLOBAL_OBJECT,
            _AskingWhetherTheBuiltInsAreIntactWhereFReturns,
        )

    def test_a_look_asking_whether_the_built_ins_are_intact_at_a_point_that_may_run_twice_is_not_refused(self):
        _looked_at_under_every_check(_F_CALLED_TWICE_BESIDE_TWO_HAND_OVERS_IN_E, _AskingWhetherTheBuiltInsAreIntactWhereFReturns)

    def test_a_look_asking_the_trust_of_a_read_at_a_point_is_not_refused(self):
        _looked_at_under_every_check(_AN_INDIRECT_EVAL_IN_E_CALLED_BEFORE_F, _AskingTheTrustOfAReadWhereFReturns)

    def test_a_look_asking_the_built_ins_check_where_whether_it_vouches_for_any_point_is_read_without_a_note_is_refused(self):
        unnoted = inspect.unwrap(TamperingModel._placed_sites)
        with mock.patch.object(TamperingModel, '_placed_sites', unnoted), self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_F_CALLED_TWICE_BESIDE_TWO_HAND_OVERS_IN_E, _AskingWhetherTheBuiltInsAreIntactWhereFReturns)

    def test_a_look_asking_the_built_ins_check_where_how_many_sites_stand_is_read_without_a_note_is_refused(self):
        unnoted = inspect.unwrap(_Gathered.two_or_more)
        with mock.patch.object(_Gathered, 'two_or_more', unnoted), self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_F_CALLED_TWICE_BESIDE_TWO_HAND_OVERS_IN_E, _AskingWhetherTheBuiltInsAreIntactWhereFReturns)

    def test_a_look_asking_the_built_ins_check_where_a_question_of_how_many_sites_stand_reads_which_sites_stand_is_refused(self):
        with mock.patch.object(_Gathered, 'many', lambda self: len(self.listed) >= 2), self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_F_CALLED_TWICE_BESIDE_TWO_HAND_OVERS_IN_E, _AskingWhetherTheBuiltInsAreIntactWhereFReturns)

    def test_a_look_asking_the_built_ins_check_where_a_question_of_which_sites_stand_reads_how_often_a_site_is_listed_is_refused(self):
        with _answering_through(_Gathered.all_at, _every_listing_at), self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_A_HAND_OVER_IN_E_CALLED_BEFORE_F, _AskingWhetherTheBuiltInsAreIntactWhereFReturns)

    def test_a_look_asking_the_built_ins_check_where_the_sites_are_ordered_against_the_point_without_a_note_is_refused(self):
        unnoted = inspect.unwrap(_Gathered.none_can_precede)
        with mock.patch.object(_Gathered, 'none_can_precede', unnoted), self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(
                _F_RUN_ONCE_BEFORE_TWO_HAND_OVERS_OF_THE_GLOBAL_OBJECT,
                _AskingWhetherTheBuiltInsAreIntactWhereFReturns,
            )

    def test_a_look_asking_whether_its_code_runs_at_most_once_is_not_refused(self):
        _looked_at_under_every_check(
            _A_STATIC_BLOCK_IN_A_FUNCTION_CALLED_WHERE_IT_IS_WRITTEN,
            _AskingWhetherTheStaticBlockRunsAtMostOnce,
        )

    def test_a_look_asking_whether_the_code_of_a_function_called_by_its_name_runs_at_most_once_is_not_refused(self):
        _looked_at_under_every_check(_F_RUN_ONCE_BEFORE_TWO_HAND_OVERS_OF_THE_GLOBAL_OBJECT, _AskingWhetherWhereFReturnsRunsAtMostOnce)


class TestALookAsksTheModelAndTheEffectModelUnderTheNotesOfWhatTheirQuestionsRead(TestBase):

    def test_a_look_asking_where_a_name_of_another_function_is_referenced_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_G_AND_ASKED_ABOUT_IN_F, _asking_in_f(lambda models, x: models.model.references(x)))

    def test_a_look_asking_whether_a_name_another_function_reads_is_dead_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_G_AND_ASKED_ABOUT_IN_F, _asking_in_f(lambda models, x: x.is_dead))

    def test_a_look_asking_where_a_name_gets_its_values_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_G_AND_ASKED_ABOUT_IN_F, _asking_in_f(lambda models, x: models.model.binding_value_sites(x)))

    def test_a_look_asking_whether_some_access_writes_a_name_without_saying_what_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_G_AND_ASKED_ABOUT_IN_F, _asking_in_f(lambda models, x: x.has_indefinite_write))

    def test_a_look_asking_whether_code_outside_the_file_reaches_a_name_is_not_refused(self):
        _looked_at_under_every_check(
            _X_READ_IN_G_AND_ASKED_ABOUT_IN_F,
            _asking_in_f(lambda models, x: models.model.reached_from_outside(x)),
        )

    def test_a_look_asking_whether_a_name_another_function_reads_holds_a_container_no_code_changes_is_not_refused(self):
        _looked_at_under_every_check(
            _X_READ_IN_G_AND_ASKED_ABOUT_IN_F,
            _asking_in_f(lambda models, x: models.effects.binding_is_immutable_container(x)),
        )

    def test_a_look_asking_whether_an_array_another_function_reads_through_a_method_stays_as_it_is_is_not_refused(self):
        _looked_at_under_every_check(
            _X_CALLED_A_METHOD_ON_IN_G_AND_ASKED_ABOUT_IN_F,
            _asking_in_f(lambda models, x: models.effects.binding_is_immutable_container(x)),
        )

    def test_a_look_asking_whether_code_outside_its_own_changes_a_container_a_function_nested_in_another_reads_is_not_refused(self):
        for label, source in _X_READ_IN_AN_OBJECT_OF_F_AND_IN_A_FUNCTION_NESTED_IN_ANOTHER.items():
            with self.subTest(label=label):
                _looked_at_under_every_check(source, _AskingWhetherCodeOutsideFChangesTheContainerOfX)

    def test_object_folding_looking_at_an_object_reading_a_name_a_function_nested_in_another_reads_is_not_refused(self):
        for label, source in _X_READ_IN_AN_OBJECT_OF_F_AND_IN_A_FUNCTION_NESTED_IN_ANOTHER.items():
            with self.subTest(label=label):
                _looked_at_under_every_check(source, JsObjectFold)

    def test_object_folding_copying_a_value_where_the_unit_of_the_copy_holds_no_statement_is_not_refused(self):
        for label, source in _AN_OBJECT_OF_F_READ_IN_A_FUNCTION_NESTED_IN_ANOTHER_WHERE_NO_STATEMENT_STANDS.items():
            with self.subTest(label=label):
                _looked_at_under_every_check(source, JsObjectFold)

    @backlog
    def test_object_folding_copying_a_value_into_a_field_of_a_class_in_a_nested_function_is_not_refused(self):
        _looked_at_under_every_check(
            'function F() { var o = {a: 1}; function H() { class C { x = o.a; } return new C().x; } return H(); }'
            ' console.log(F());',
            JsObjectFold,
        )

    def test_dead_code_elimination_asking_whether_a_statement_holding_a_function_runs_is_not_refused(self):
        _looked_at_under_every_check(
            'function outer() { return 0; use(function () { return 1; }); } console.log(outer());',
            JsDeadCodeElimination,
        )

    def test_dead_code_elimination_asking_whether_a_statement_of_a_static_block_runs_is_not_refused(self):
        _looked_at_under_every_check(
            "class A { static { try { throw 1; use('never'); } catch (e) { use(e); } } } console.log(typeof A);",
            JsDeadCodeElimination,
        )

    def test_dead_code_elimination_dropping_a_branch_at_the_top_that_declares_a_function_is_not_refused(self):
        _looked_at_under_every_check(
            'let h = 0; if (false) { function g() {} } console.log(typeof g, h);',
            JsDeadCodeElimination,
        )

    def test_control_flow_unflattening_asking_whether_anything_else_reads_its_order_is_not_refused(self):
        _looked_at_under_every_check(
            "function f() { var o = '1|0'.split('|'), i = 0;"
            " while (true) { switch (o[i++]) { case '0': use(0); continue; case '1': use(1); continue; } break; } } f();",
            JsControlFlowUnflattening,
        )

    def test_dead_code_elimination_is_answered_under_every_check_on_each_shape(self):
        for label, source in _SHAPES_DEAD_CODE_ELIMINATION_LOOKS_AT.items():
            with self.subTest(label):
                _looked_at_under_every_check(source, JsDeadCodeElimination)

    def test_control_flow_unflattening_is_answered_under_every_check_on_each_shape(self):
        for label, source in _SHAPES_CONTROL_FLOW_UNFLATTENING_LOOKS_AT.items():
            with self.subTest(label):
                _looked_at_under_every_check(source, JsControlFlowUnflattening)

    def test_prototype_spelling_is_answered_under_every_check_on_each_shape(self):
        for label, source in _SHAPES_PROTOTYPE_SPELLING_LOOKS_AT.items():
            with self.subTest(label):
                _looked_at_under_every_check(source, JsPrototypeSpellingNormalization)

    def test_each_shape_is_answered_under_every_check_where_the_value_the_script_completes_with_is_kept(self):
        shapes = [
            *((label, source, JsDeadCodeElimination) for label, source in _SHAPES_DEAD_CODE_ELIMINATION_LOOKS_AT.items()),
            *((label, source, JsControlFlowUnflattening) for label, source in _SHAPES_CONTROL_FLOW_UNFLATTENING_LOOKS_AT.items()),
        ]
        for label, source, pass_type in shapes:
            with self.subTest(label):
                _looked_at_under_every_check(source, pass_type, preserve_script_return=True)

    def test_a_look_asking_the_names_of_its_function_which_the_code_around_it_gives_is_not_refused(self):
        _looked_at_under_every_check(_A_FUNCTION_EXPRESSION_HELD_IN_A_NAME_AT_THE_TOP, _AskingTheNamesOfTheFunctionHeldInH)

    def test_a_look_asking_whether_the_copy_annex_b_makes_of_a_function_declared_in_a_block_is_observed_is_not_refused(self):
        _looked_at_under_every_check(_A_FUNCTION_DECLARED_IN_A_BLOCK_AND_CALLED_AFTER_IT, _AskingWhetherTheCopyOfKIsObserved)

    def test_a_look_asking_whether_the_program_may_run_code_it_does_not_hold_is_not_refused(self):
        _looked_at_under_every_check(_X_READ_IN_G_AND_ASKED_ABOUT_IN_F, _AskingWhetherTheProgramMayRunCodeItDoesNotHold)

    def test_a_look_asking_whether_a_this_in_an_arrow_is_the_one_of_the_script_is_not_refused(self):
        _looked_at_under_every_check(_A_THIS_IN_AN_ARROW_AT_THE_TOP, _AskingWhetherTheThisOfItsArrowIsTheScripts)

    def test_a_look_asking_whether_a_statement_at_the_top_gives_the_script_its_value_is_not_refused(self):
        _looked_at_under_every_check(_A_STATEMENT_AT_THE_TOP_BEFORE_ANOTHER, _AskingWhetherTheCallAtTheTopReachesTheCompletionOfTheScript)

    def test_a_look_asking_whether_a_block_stands_outside_every_function_and_is_strict_is_not_refused(self):
        _looked_at_under_every_check(_A_FUNCTION_DECLARED_IN_A_BLOCK_AT_THE_TOP, _AskingWhetherABlockMayGiveTheScriptItsValue)

    def test_a_look_asking_whether_a_block_in_a_static_block_stands_outside_every_function_is_not_refused(self):
        _looked_at_under_every_check(_A_BLOCK_IN_A_STATIC_BLOCK, _AskingWhetherABlockMayGiveTheScriptItsValue)

    def test_a_look_asking_whether_its_code_is_strict_where_the_script_says_so_is_not_refused(self):
        _looked_at_under_every_check(_A_STRICT_SCRIPT_CALLING_F, _AskingWhetherTheCodeOfFIsStrict)

    def test_a_question_about_the_code_around_a_node_that_reads_past_the_unit_holding_it_is_refused(self):
        with mock.patch.object(readguard, '_AROUND_ITS_UNIT', frozenset()):
            with self.assertRaises(UnitReadRefused):
                _looked_at_under_every_check(_A_STRICT_SCRIPT_CALLING_F, _AskingWhetherTheCodeOfFIsStrict)

    def test_a_look_taking_an_answer_kept_without_notes_whose_finding_read_the_whole_program_is_refused(self):
        walk = read_path(ReadKind.WHOLE)(lambda: False)
        with mock.patch.object(model_module, 'arguments_name_their_function', lambda function: walk()):
            with self.assertRaises(UnitReadRefused):
                _looked_at_under_every_check(_X_READ_IN_G_AND_ASKED_ABOUT_IN_F, _AskingWhetherFIsReachedWithoutItsName)

    def test_a_look_asking_whether_a_function_its_function_declares_reaches_a_read_unchanged_is_not_refused(self):
        _looked_at_under_every_check(
            _A_FUNCTION_DECLARED_IN_A_FUNCTION_CALLED_WHERE_IT_IS_WRITTEN,
            _AskingWhetherTheValueOfGReachesItsCallUnchanged,
        )

    def test_a_look_asking_whether_a_direct_eval_may_have_declared_a_name_it_reads_is_not_refused(self):
        _looked_at_under_every_check(_A_FREE_NAME_READ_IN_F_NESTED_IN_O, _AskingWhetherADirectEvalMayHaveDeclaredTheNameFReads)

    def test_a_look_asking_whether_a_text_a_function_nested_in_its_own_runs_stores_into_a_name_is_not_refused(self):
        _looked_at_under_every_check(
            _A_TEXT_RUN_IN_A_FUNCTION_NESTED_IN_F_STORING_INTO_A_NAME_OF_F,
            _AskingWhetherCodeItDoesNotHoldStoresIntoTheNameFReturns,
        )

    def test_object_folding_looking_at_an_object_beside_a_function_that_runs_a_text_is_not_refused(self):
        _looked_at_under_every_check(
            "function g(a) { return (function () {}).constructor('x')(a); } var o = {a: g}; console.log(typeof o.a);",
            JsObjectFold,
            trust_eval=False,
        )

    def test_a_look_asking_whether_a_function_another_unit_hands_on_is_left_the_conversion_it_was_written_with_is_not_refused(self):
        _looked_at_under_every_check(_W_HANDED_ON_AT_THE_TOP_BESIDE_F, _AskingFromFWhetherWIsLeftTheConversionItWasWrittenWith)

    def test_a_look_asking_the_values_of_a_catch_parameter_a_var_of_another_unit_stores_into_is_not_refused(self):
        _looked_at_under_every_check(_A_CATCH_PARAMETER_A_VAR_STORES_INTO_READ_IN_K, _AskingTheValuesOfTheNameKReturns)


class TestALookReadsAGraphOnlyUnderTheNoteOfItsOwner(TestBase):

    def test_a_look_reading_the_graph_of_another_function_outside_the_finders_of_the_graphs_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingTheGraphOfInnerFromOuterOutsideItsFinder)

    def test_a_look_reading_the_graph_of_another_function_through_its_finder_is_not_refused(self):
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingTheGraphOfInnerFromOuterThroughItsFinder)

    def test_a_look_asking_whether_a_store_of_its_function_is_dead_is_not_refused(self):
        _looked_at_under_every_check(_A_STORE_OVERWRITTEN, _AskingWhetherAStoreOfItsFunctionIsDead)

    @backlog
    def test_the_liveness_a_pass_holds_for_a_function_with_runs_in_a_static_block_is_solved_without_a_refusal(self):
        for label, source in _A_STORE_OVERWRITTEN_BESIDE_RUNS_IN_A_STATIC_BLOCK.items():
            with self.subTest(label=label):
                try:
                    _looked_at_under_every_check(source, JsUnusedCodeRemoval)
                except UnitReadRefused as refusal:
                    self.fail(F'solving the liveness was refused: {refusal}')

    def test_a_look_asking_the_locator_of_the_graphs_outside_their_finders_for_the_node_of_an_expression_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _AskingTheLocatorOfTheGraphsOutsideItsFindersForTheNodeOfWhatItReturns)

    def test_a_look_asking_a_finder_of_the_graphs_for_the_node_of_an_expression_is_not_refused(self):
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _AskingTheFinderOfTheGraphsForTheNodeOfWhatItReturns)

    def test_a_look_asking_whether_a_name_is_dead_on_entry_to_another_function_holding_nested_runs_is_not_refused(self):
        _looked_at_under_every_check(_A_NAME_STORED_FIRST_IN_A_FUNCTION_HOLDING_NESTED_RUNS, _AskingFromOuterWhetherXIsDeadOnEntryToInner)

    def test_a_look_asking_the_map_of_the_graphs_whether_another_function_has_one_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _AskingFromOuterWhetherInnerHasAGraphInTheMapOfTheGraphs)

    def test_a_look_counting_the_runs_of_the_program_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _CountingTheRunsOfTheProgramFromOuter)


_X_READ_ONLY_IN_A_FUNCTION_NESTED_IN_OUTER = (
    'var x = 1; function outer() { function inner() { return x; } return inner(); }'
    ' console.log(outer());'
)

_X_READ_ONLY_IN_A_FUNCTION_BESIDE_OUTER = (
    'var x = 1; function outer() { function inner() { return 0; } return inner(); }'
    ' function g() { return x; } console.log(outer(), g());'
)


class _ReadingWhatXIsFromOuter(UnitTransformer):
    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'outer'):
            _named_at_the_top(self, node, 'x').kind
        return self.generic_visit(node)


class _ReadingWhatXIsFromOuterAndTheUnitsNestedInIt(_ReadingWhatXIsFromOuter):
    reach = Reach.NESTED


_X_READ_IN_F = 'var x = 1; function f() { return x; } console.log(f());'


def _reading_from_f_what_x_is_in(model: SemanticModel) -> type[UnitTransformer]:
    x = model.lookup('x', model.root_scope)
    assert x is not None

    class ReadingFromFWhatXIsInAModelOfItsOwn(UnitTransformer):
        asks = True
        kinds = frozenset({ReadKind.RESOLUTION})

        def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
            if _is_named(node, 'f'):
                x.kind
            return self.generic_visit(node)

    return ReadingFromFWhatXIsInAModelOfItsOwn


def _put_a_read_of_x_first_into(function: JsFunctionDeclaration) -> None:
    body = function.body
    assert body is not None
    scripts.set_body(body, [JsExpressionStatement(expression=JsIdentifier(name='x')), *body.body])


class _PuttingAReadOfXIntoFAndThenReadingWhatXIs(UnitTransformer):
    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if _is_named(node, 'f') and node.body is not None and len(node.body.body) == 1:
            _put_a_read_of_x_first_into(node)
            self.mark_changed()
            _named_at_the_top(self, node, 'x').kind
        return None


_X_READ_IN_G_BESIDE_F = (
    'var x = 1; function f() { return 0; } function g() { return x; } console.log(f(), g());'
)


def _returning_from_f_whether_the_code_of_g_references_x(
    g: JsFunctionDeclaration,
) -> type[UnitTransformer]:

    class ReturningFromFWhetherTheCodeOfGReferencesX(UnitTransformer):
        asks = True

        def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
            if not _is_named(node, 'f'):
                return None
            x = _named_at_the_top(self, node, 'x')
            wanted = 2 if x in _models(self, node).model.bindings_referenced_in(g) else 3
            returned = _returned(node)
            if isinstance(returned, JsNumericLiteral) and returned.value != wanted:
                statement = _first_statement(node)
                scripts.set_child(statement, 'argument', JsNumericLiteral(value=wanted))
                self.mark_changed()
            return None

    return ReturningFromFWhetherTheCodeOfGReferencesX


class TestALookReadsOutsideItsUnitOnlyAsItsPassDeclares(TestBase):

    def test_a_look_reading_which_names_the_code_of_another_unit_references_is_taken_again_once_that_code_changes(self):
        ast = _parse(_X_READ_IN_G_BESIDE_F)
        g = _function(ast, 'g')
        looks = _returning_from_f_whether_the_code_of_g_references_x(g)
        pipeline = DeobfuscationPipeline([TransformerGroup('looks', looks)])
        options = DeobfuscationOptions(trust_eval=True)
        _Run.over(ast, options, pipeline=pipeline).deobfuscated(None)
        self.assertEqual(getattr(_returned(_function(ast, 'f')), 'value'), 2)
        scripts.set_child(_first_statement(g), 'argument', JsNumericLiteral(value=5))
        _Run.over(ast, options, pipeline=pipeline).deobfuscated(None)
        self.assertEqual(getattr(_returned(_function(ast, 'f')), 'value'), 3)

    def test_a_look_reading_what_a_name_only_a_function_nested_in_its_unit_reads_is_refused_unless_its_pass_reads_nested_units(self):
        source = _X_READ_ONLY_IN_A_FUNCTION_NESTED_IN_OUTER
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(source, _ReadingWhatXIsFromOuter)
        _looked_at_under_every_check(source, _ReadingWhatXIsFromOuterAndTheUnitsNestedInIt)

    def test_a_look_of_a_pass_reading_nested_units_reading_what_a_name_only_a_function_beside_its_unit_reads_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(
                _X_READ_ONLY_IN_A_FUNCTION_BESIDE_OUTER,
                _ReadingWhatXIsFromOuterAndTheUnitsNestedInIt,
            )

    def test_a_look_reading_what_a_name_is_in_a_model_of_its_own_tree_that_no_cache_served_is_refused(self):
        ast = _parse(_X_READ_IN_F)
        looks = _reading_from_f_what_x_is_in(build_semantic_model(ast))
        pipeline = DeobfuscationPipeline([TransformerGroup('looks', looks)])
        options = DeobfuscationOptions(trust_eval=True)
        with checks(), self.assertRaises(UnitReadRefused):
            _Run.over(ast, options, pipeline=pipeline).deobfuscated(None)

    def test_a_look_reading_what_a_name_is_in_a_model_of_another_tree_is_not_refused(self):
        other = build_semantic_model(_parse(_X_READ_IN_F))
        _looked_at_under_every_check(_X_READ_IN_F, _reading_from_f_what_x_is_in(other))

    def test_a_look_editing_its_unit_and_then_reading_what_a_name_of_it_is_is_not_refused_where_pins_hold_nothing(self):
        with mock.patch.object(ModelCache, 'holding', False):
            _looked_at_under_every_check(_X_READ_IN_F, _PuttingAReadOfXIntoFAndThenReadingWhatXIs)

    def test_a_look_reading_the_names_the_write_scan_finds_outside_a_question_naming_the_name_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingTheNamesTheWriteScanFinds)

    def test_a_look_asking_whether_reflection_can_reach_a_binding_of_the_program_is_not_refused(self):
        source = 'var counter = 0; function f() { return 1; } console.log(counter, f());'
        _looked_at_under_every_check(source, _AskingWhetherReflectionCanReachAName)

    def test_a_look_asking_what_a_name_of_its_unit_holds_and_then_rewriting_its_unit_is_not_refused(self):
        body = _function(_looked_at_under_every_check(_A_NAME_HOLDING_A_NUMBER, _AskingWhatANameHoldsAndRewritingItsReturn), 'f').body
        assert body is not None
        self.assertIsInstance(body.body[0], JsReturnStatement)
        self.assertIsInstance(getattr(body.body[0], 'argument'), JsNumericLiteral)

    def test_a_look_copying_code_of_its_unit_and_reading_the_copy_is_not_refused(self):
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _CopyingAStatementOfItsUnitAndReadingTheCopy)

    def test_a_look_reading_the_code_around_its_unit_is_refused_at_the_read_unless_its_pass_declares_it(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingTheCodeAround)
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingTheCodeAroundAndSayingSo)

    def test_a_look_reading_which_node_holds_its_unit_is_answered_without_its_pass_declaring_it(self):
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _AskingWhetherItsFunctionStandsAtTheTop)

    def test_a_look_reading_a_nested_function_it_noted_inside_another_question_and_then_removing_it_is_answered(self):
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingTheFunctionInItAndThenRemovingIt)

    def test_a_look_reading_a_part_of_a_nested_root_that_the_nested_unit_leaves_to_its_unit_is_answered_without_its_pass_declaring_it(self):
        for label, (source, pass_type) in _PARTS_OF_NESTED_ROOTS_THE_UNIT_AROUND_HOLDS.items():
            with self.subTest(label):
                try:
                    _looked_at_under_every_check(source, pass_type)
                except UnitReadRefused as refusal:
                    self.fail(F'the read was refused: {refusal}')

    def test_a_look_reading_below_the_root_of_a_nested_unit_is_refused_at_the_read_unless_its_pass_declares_it(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingANestedFunction)
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingANestedFunctionAndSayingSo)

    def test_a_look_reading_below_the_root_of_a_nested_function_is_refused_where_its_pass_leaves_functions_to_their_own_looks(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingANestedFunctionDownToTheFunctions)

    def test_a_look_reading_a_static_block_of_its_function_is_answered_where_its_pass_reads_nested_units_down_to_the_functions(self):
        _looked_at_under_every_check(
            'function outer() { class C { static { use(1); } } return C; } console.log(outer());',
            _ReadingAStaticBlockOfItsFunction,
        )

    def test_a_look_reading_the_code_around_the_reads_of_a_name_in_a_nested_function_is_answered_inside_the_question_about_them(self):
        source = 'function outer() { var x = 1; function inner() { return x; } return inner(); } console.log(outer());'
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(source, _ReadingAroundTheReadsOfXOnItsOwn)
        _looked_at_under_every_check(source, _ReadingAroundTheReadsOfX)

    def test_a_look_walking_below_the_root_of_a_nested_unit_is_refused_at_the_read_unless_its_pass_declares_it(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _WalkingANestedFunction)
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _WalkingANestedFunctionAndSayingSo)

    def test_a_look_asking_for_an_analysis_no_one_asked_for_at_this_version_is_not_refused(self):
        for pass_type in (_AskingForTheEffectModel, _EditingInInnerThenAskingForTheEffectModel):
            with self.subTest(pass_type.__name__):
                _looked_at_under_every_check(_NESTED_FUNCTIONS, pass_type)

    def test_a_look_asking_where_its_code_stands_or_reading_the_name_of_its_function_is_not_refused(self):
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _AskingWhereItsCodeStandsAndReadingItsName)

    def test_a_look_removing_a_statement_of_its_unit_in_a_batch_is_not_refused(self):
        body = _function(_looked_at_under_every_check(_NESTED_FUNCTIONS, _RemovingTheReturnOfInnerInABatch), 'inner').body
        self.assertEqual(body.body if body is not None else None, [])

    def test_a_look_replacing_or_removing_the_root_of_its_unit_is_not_refused(self):
        for pass_type in (_ReplacingInner, _RemovingInner):
            with self.subTest(pass_type.__name__):
                _looked_at_under_every_check(_NESTED_FUNCTIONS, pass_type)

    def test_a_look_building_a_statement_putting_it_in_its_unit_and_reading_it_back_is_not_refused(self):
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _BuildingABlockAndReadingItBack)


class TestAnAnswerTakenByManyLastSteps(TestBase):

    def test_a_last_step_taking_whether_a_function_escapes_from_an_earlier_one_notes_all_that_asking_it_anew_notes(self):
        ast = _parse('''
            var saved;
            function a() {
                var t = 0;
                function b() {
                    var u = 0;
                    function c() { t++; u++; }
                    c();
                    saved = c;
                }
                b();
            }
            a();
        ''')
        model = build_semantic_model(ast)
        effects = EffectModel(model)
        outer = _function(ast, 'a')
        kept = build_summaries(effects).steps.get(outer)
        _, anew = last_step(EffectModel(model, state=effects.state), outer, effects.summary_of(outer))
        settle_every_standing(anew, model.unit_of)
        kept = kept or ReadNotes()
        both = ReadNotes()
        both.took(kept)
        both.took(anew or ReadNotes())
        self.assertIn('c', {binding.name for binding in kept.flattened().bindings})
        self.assertEqual(both, kept)


class TestTheWorkOfTheNotes(TestBase):

    def test_noting_many_answers_taken_costs_work_linear_in_them(self):
        def work(count: int) -> int:
            notes = ReadNotes()
            answers = [ReadNotes() for _ in range(count)]
            return lines_executed(lambda: [notes.took(answer) for answer in answers])

        self.assertWorkGrowsLinearly(work, 100)

    def test_reading_the_facts_of_notes_costs_work_that_does_not_grow_with_the_names_the_notes_they_took_read(self):
        def work(count: int) -> int:
            model = build_semantic_model(_parse(F'var {", ".join(F"a{index}" for index in range(count))};'))
            taken = ReadNotes()
            for binding in model.root_scope.bindings.values():
                taken.read(binding, ReadKind.RESOLUTION)
            taken.read_facts(frozenset({RunFact.REFUSED}))
            notes = ReadNotes()
            notes.took(taken)
            return lines_executed(notes.every_fact)

        self.assertWorkDoesNotGrow(work, 100)

    def test_asking_again_inside_a_unit_whether_a_name_may_be_rebound_costs_work_not_growing_with_its_with_references(self):
        def work(count: int) -> int:
            ast = _parse(F'var o = {{}}, x = 0; with (o) {{ {" ".join("x = x + 1;" for _ in range(count))} }} function f() {{ return x; }}')
            model = build_semantic_model(ast)
            x = model.lookup('x', model.root_scope)
            assert x is not None
            with reads_module.computing(model, _function(ast, 'f'), ReadNotes()):
                model.binding_maybe_reassigned_dynamically(x)
                return lines_executed(lambda: model.binding_maybe_reassigned_dynamically(x))

        self.assertWorkDoesNotGrow(work, 100)

    def test_asking_again_in_a_unit_whether_a_name_may_be_rebound_costs_work_not_growing_with_the_functions_naming_it_in_a_with_body(self):
        def work(count: int) -> int:
            functions = ' '.join(F'function w{index}() {{ with (o) {{ x = x + 1; }} }}' for index in range(count))
            ast = _parse(F'var o = {{}}, x = 0; {functions} function f() {{ return x; }}')
            model = build_semantic_model(ast)
            x = model.lookup('x', model.root_scope)
            assert x is not None
            with reads_module.computing(model, _function(ast, 'f'), ReadNotes()):
                model.binding_maybe_reassigned_dynamically(x)
                return lines_executed(lambda: model.binding_maybe_reassigned_dynamically(x))

        self.assertWorkDoesNotGrow(work, 50)

    def test_asking_whether_a_name_read_all_through_one_long_expression_holds_an_unchanged_container_costs_work_linear_in_its_reads(self):
        def work(count: int) -> int:
            model = build_semantic_model(_parse(F'var t = [1]; function f() {{ return {" + ".join(["t[0]"] * count)}; }} f();'))
            effects = build_effects(model)
            t = model.lookup('t', model.root_scope)
            assert t is not None
            return lines_executed(lambda: effects.binding_is_immutable_container(t))

        self.assertWorkGrowsLinearly(work, 100)

    def test_asking_whether_a_function_called_throughout_one_long_expression_is_left_in_place_costs_work_linear_in_its_calls(self):
        def work(count: int) -> int:
            ast = _parse(F'function h(n) {{ return n; }} function f() {{ return {" + ".join(["h(0)"] * count)}; }} f();')
            effects = build_effects(build_semantic_model(ast))
            h = _function(ast, 'h')
            return lines_executed(lambda: effects.function_object_untouched(h))

        self.assertWorkGrowsLinearly(work, 100)


class TestTheNotesUnderTheOldestSupportedPython(TestBase):

    def test_every_default_of_the_notes_is_hashable_as_python_3_11_requires_of_a_dataclass_default(self):
        for item in dataclasses.fields(ReadNotes):
            if item.default is dataclasses.MISSING:
                continue
            with self.subTest(item.name):
                self.assertIsInstance(hash(item.default), int)
