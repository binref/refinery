from __future__ import annotations

import dataclasses
import inspect

from unittest import mock

from test import TestBase, backlog, lines_executed, todo
from test.lib.scripts.js.readguard import UnitReadRefused, computing, guarding
from test.lib.scripts.keptcheck import checks

from refinery.lib import scripts
from refinery.lib.scripts import Node, Transformer
from refinery.lib.scripts.js.analysis import reads as reads_module
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.changes import Published
from refinery.lib.scripts.js.analysis.effects import EffectModel, build_effects
from refinery.lib.scripts.js.analysis.environment import FileKind
from refinery.lib.scripts.js.analysis.evaluation import walk_run
from refinery.lib.scripts.js.analysis.intrinsics import build_intrinsic_writes
from refinery.lib.scripts.js.analysis.judgments import EffectJudgments
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reads import PARTS_READ, ReadKind, ReadNotes, settle_every_standing
from refinery.lib.scripts.js.analysis.summaries import build_summaries, last_step
from refinery.lib.scripts.js.deobfuscation import _Run
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsIdentifier,
    JsNumericLiteral,
    JsReturnStatement,
    JsScript,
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

    def test_an_effect_part_that_reads_an_answer_of_a_model_built_for_every_version_is_refused(self):
        model = build_semantic_model(_parse('function f(o) { let x = 1; return o.x + x; } f({});'))
        writes = build_intrinsic_writes(model)
        getter_free_read = EffectJudgments._getter_free_read

        def asking_about_a_dead_zone(self, member, region=None):
            if isinstance(member.object, JsIdentifier) and (binding := self.model.resolve(member.object)) is not None:
                self._binding_reads_past_dead_zone(binding)
            return getter_free_read(self, member, region)

        with mock.patch.object(EffectJudgments, '_getter_free_read', asking_about_a_dead_zone):
            with self.assertRaisesRegex(RuntimeError, 'asked again'):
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

    @todo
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

    @todo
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

        def cut_every_binding(notes: ReadNotes, bindings, kinds) -> None:
            notes.bindings = {}

        with guarding(), mock.patch.object(ReadNotes, 'leave_out', cut_every_binding):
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


_A_NAME_HOLDING_A_FUNCTION = 'var t = function () { return 1; }; function f() { return t; } function far() { return t(); } f();'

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


_NESTED_FUNCTIONS = 'function outer() { function inner(a) { return a; } return inner(0); } console.log(outer());'


def _looked_at_under_every_check(source: str, *transformers: type[Transformer]) -> JsScript:
    ast = _parse(source)
    pipeline = DeobfuscationPipeline([TransformerGroup('looks', *transformers)])
    with checks():
        _Run.over(ast, DeobfuscationOptions(trust_eval=True), pipeline=pipeline).deobfuscated(None)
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


class _ReadingANestedFunction(UnitTransformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        for statement in node.body.body if node.body is not None else ():
            if isinstance(statement, JsFunctionDeclaration) and statement.body is not None:
                statement.body.body
        return self.generic_visit(node)


class _ReadingANestedFunctionAndSayingSo(_ReadingANestedFunction):
    reach = Reach.NESTED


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


class TestALookReadsOutsideItsUnitOnlyAsItsPassDeclares(TestBase):

    def test_a_look_reading_the_names_the_write_scan_finds_outside_a_question_naming_the_name_is_refused(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingTheNamesTheWriteScanFinds)

    @backlog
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

    def test_a_look_reading_below_the_root_of_a_nested_unit_is_refused_at_the_read_unless_its_pass_declares_it(self):
        with self.assertRaises(UnitReadRefused):
            _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingANestedFunction)
        _looked_at_under_every_check(_NESTED_FUNCTIONS, _ReadingANestedFunctionAndSayingSo)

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


class TestTheNotesUnderTheOldestSupportedPython(TestBase):

    def test_every_default_of_the_notes_is_hashable_as_python_3_11_requires_of_a_dataclass_default(self):
        for item in dataclasses.fields(ReadNotes):
            if item.default is dataclasses.MISSING:
                continue
            with self.subTest(item.name):
                self.assertIsInstance(hash(item.default), int)
