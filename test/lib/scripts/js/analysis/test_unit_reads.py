from __future__ import annotations

import dataclasses
import inspect

from unittest import mock

from test import TestBase, lines_executed, todo
from test.lib.scripts.js.readguard import UnitReadRefused, computing, guarding

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.changes import Published
from refinery.lib.scripts.js.analysis.effects import EffectModel, build_effects
from refinery.lib.scripts.js.analysis.environment import FileKind
from refinery.lib.scripts.js.analysis.evaluation import walk_run
from refinery.lib.scripts.js.analysis.intrinsics import build_intrinsic_writes
from refinery.lib.scripts.js.analysis.judgments import EffectJudgments
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reads import PARTS_READ, ReadKind, ReadNotes, settle_every_standing
from refinery.lib.scripts.js.analysis.summaries import build_summaries, last_step
from refinery.lib.scripts.js.model import JsFunctionDeclaration, JsIdentifier, JsScript
from refinery.lib.scripts.js.parser import JsParser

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
