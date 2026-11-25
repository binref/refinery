from __future__ import annotations

import dataclasses
import inspect

from unittest import mock

from test import TestBase, lines_executed
from test.lib.scripts.js.readguard import UnitReadRefused, computing, guarding

from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.effects import build_effects
from refinery.lib.scripts.js.analysis.evaluation import walk_run
from refinery.lib.scripts.js.analysis.intrinsics import build_intrinsic_writes
from refinery.lib.scripts.js.analysis.model import SemanticModel
from refinery.lib.scripts.js.analysis.reads import ReadNotes
from refinery.lib.scripts.js.model import JsFunctionDeclaration, JsScript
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


def _run(ast: JsScript, name: str) -> list:
    function = next(
        node for node in ast.walk() if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name
    )
    return [function, *walk_run(function)]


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
