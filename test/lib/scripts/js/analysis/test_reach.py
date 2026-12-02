from __future__ import annotations

import sys

from test import TestBase, lines_executed
from test.lib.scripts.js.printing import function_named

from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.changes import (
    At,
    Changed,
    EffectChange,
    EffectFact,
    ModelChange,
    Nowhere,
    Published,
    RecordChange,
    ScanChange,
    Standing,
)
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reach import Holder, NoteIndex, reached
from refinery.lib.scripts.js.analysis.reads import ReadKind, ReadNotes
from refinery.lib.scripts.js.parser import JsParser


def _model() -> SemanticModel:
    return build_semantic_model(JsParser('var a = 1, b = 2; function f() { return a + b; }').parse())


def _notes(binding: Binding) -> ReadNotes:
    notes = ReadNotes()
    notes.read(binding, ReadKind.VALUES)
    return notes


def _written(model: SemanticModel, index: NoteIndex, binding: Binding) -> set:
    report = ModelChange(published_bindings={binding: Published.WRITES})
    return reached(index, model, Changed({ModelChange: report, RecordChange: RecordChange()}), frozenset())


def _asked_the_scan_about_math(model: SemanticModel) -> NoteIndex:
    notes = ReadNotes()
    notes.read('Math', ReadKind.WRITTEN)
    index = NoteIndex()
    index.take((Holder.PART, function_named(model.root, 'f')), notes)
    return index


def _asked_whether_the_built_ins_are_pristine(model: SemanticModel) -> NoteIndex:
    notes = ReadNotes()
    notes.read_facts(frozenset({EffectFact.INTRINSICS_PRISTINE}))
    index = NoteIndex()
    index.take((Holder.PART, function_named(model.root, 'f')), notes)
    return index


_MODEL_AND_RECORDS = frozenset({ModelChange, RecordChange})

_MODEL_RECORDS_AND_SCAN = frozenset({ModelChange, RecordChange, ScanChange})

_RECORDS = RecordChange()


class TestTheNotesOfThePartAndOfTheLastStepOfOneFunction(TestBase):

    def test_a_report_reaches_the_part_or_the_last_step_whose_notes_name_what_changed(self):
        model = _model()
        f = function_named(model.root, 'f')
        a, b = model.root_scope.bindings['a'], model.root_scope.bindings['b']
        index = NoteIndex()
        index.take((Holder.PART, f), _notes(a))
        index.take((Holder.LAST_STEP, f), _notes(b))
        self.assertEqual(_written(model, index, a), {(Holder.PART, f)})
        self.assertEqual(_written(model, index, b), {(Holder.LAST_STEP, f)})

    def test_the_notes_of_the_last_step_stay_once_those_of_the_part_are_dropped(self):
        model = _model()
        f = function_named(model.root, 'f')
        a, b = model.root_scope.bindings['a'], model.root_scope.bindings['b']
        index = NoteIndex()
        part = _notes(a)
        index.take((Holder.PART, f), part)
        index.take((Holder.LAST_STEP, f), _notes(b))
        index.drop((Holder.PART, f), part)
        self.assertEqual(_written(model, index, a), set())
        self.assertEqual(_written(model, index, b), {(Holder.LAST_STEP, f)})


class TestTheNotesOfAnswersTakenOneFromAnother(TestBase):

    def test_a_result_taking_answers_through_a_chain_deeper_than_the_interpreter_stack_is_reached_by_what_the_last_one_read(self):
        model = _model()
        f = function_named(model.root, 'f')
        a = model.root_scope.bindings['a']
        chain = [ReadNotes() for _ in range(sys.getrecursionlimit() + 1)]
        for taker, taken in zip(chain, chain[1:]):
            taker.took(taken)
        chain[-1].read(a, ReadKind.VALUES)
        index = NoteIndex()
        index.take((Holder.PART, f), chain[0])
        self.assertEqual(_written(model, index, a), {(Holder.PART, f)})


class TestWhatAChangeOfTheEffectModelReaches(TestBase):

    def test_a_result_noting_a_fact_and_a_summary_is_reached_when_the_summary_changes_and_one_noting_the_fact_alone_is_not(self):
        model = _model()
        f = function_named(model.root, 'f')
        fact_and_summary = ReadNotes()
        fact_and_summary.read_facts(frozenset({EffectFact.INTRINSICS_PRISTINE}))
        fact_and_summary.read(f, ReadKind.SUMMARY)
        fact_alone = ReadNotes()
        fact_alone.read_facts(frozenset({EffectFact.INTRINSICS_PRISTINE}))
        index = NoteIndex()
        index.take((Holder.PART, model.root), fact_and_summary)
        index.take((Holder.PART, f), fact_alone)
        for label, (report, expected) in {
            'the summary changed': (EffectChange(runs=frozenset({f})), {(Holder.PART, model.root)}),
            'the fact changed': (
                EffectChange(facts=frozenset({EffectFact.INTRINSICS_PRISTINE})),
                {(Holder.PART, model.root), (Holder.PART, f)},
            ),
            'nothing changed': (EffectChange(), set()),
        }.items():
            with self.subTest(label):
                changed = Changed({ModelChange: ModelChange(), RecordChange: RecordChange(), EffectChange: report})
                self.assertEqual(reached(index, model, changed, frozenset()), expected)


class TestWhereAReaderStandsInTheReports(TestBase):

    def test_a_reader_whose_notes_name_a_read_or_a_fact_of_a_state_it_does_not_read_is_refused(self):
        model = _model()
        reader = Standing.at(_MODEL_AND_RECORDS, model.change, _RECORDS)
        for label, index in {
            'a read of the write scan': _asked_the_scan_about_math(model),
            'a fact of the effect model': _asked_whether_the_built_ins_are_pristine(model),
        }.items():
            with self.subTest(label):
                with self.assertRaises(LookupError):
                    reached(index, model, reader.until(reader), frozenset())

    def test_a_reader_learns_any_change_of_a_state_it_has_nothing_to_stand_at_in(self):
        model = _model()
        index = _asked_the_scan_about_math(model)
        nowhere = Standing(_MODEL_RECORDS_AND_SCAN, {
            ModelChange: At(model.change),
            RecordChange: At(_RECORDS),
            ScanChange: Nowhere.NOTHING_TO_STAND_AT,
        })
        f = function_named(model.root, 'f')
        self.assertEqual(reached(index, model, nowhere.until(nowhere), frozenset()), {(Holder.PART, f)})

    def test_a_reader_learns_what_the_reports_between_two_of_its_standings_name(self):
        model = _model()
        index = _asked_the_scan_about_math(model)
        first = ScanChange()
        math = first.later = ScanChange(frozenset({'Math'}))
        other = ScanChange()
        json = other.later = ScanChange(frozenset({'JSON'}))
        f = function_named(model.root, 'f')
        for label, (before, after, expected) in {
            'math written': (first, math, {(Holder.PART, f)}),
            'json written': (other, json, set()),
            'nothing since': (math, math, set()),
        }.items():
            with self.subTest(label):
                earlier = Standing.at(_MODEL_RECORDS_AND_SCAN, model.change, _RECORDS, before)
                later = Standing.at(_MODEL_RECORDS_AND_SCAN, model.change, _RECORDS, after)
                self.assertEqual(reached(index, model, earlier.until(later), frozenset()), expected)

    def test_a_reader_learns_any_change_of_a_state_built_from_scratch_or_stood_at_before_the_tree_as_it_stands(self):
        model = _model()
        index = _asked_the_scan_about_math(model)
        old = ScanChange()
        json = old.later = ScanChange(frozenset({'JSON'}))
        new = ScanChange()
        f = function_named(model.root, 'f')
        for label, (before, after) in {
            'built from scratch': (At(old), At(new)),
            'the later report of an earlier tree': (At(old), At(json, current=False)),
        }.items():
            with self.subTest(label):
                earlier = Standing(_MODEL_RECORDS_AND_SCAN, {ModelChange: At(model.change), RecordChange: At(_RECORDS), ScanChange: before})
                later = Standing(_MODEL_RECORDS_AND_SCAN, {ModelChange: At(model.change), RecordChange: At(_RECORDS), ScanChange: after})
                self.assertEqual(reached(index, model, earlier.until(later), frozenset()), {(Holder.PART, f)})

    def test_a_standing_lacking_a_position_for_a_state_its_reader_reads_cannot_be_made(self):
        model = _model()
        with self.assertRaises(ValueError):
            Standing(_MODEL_RECORDS_AND_SCAN, {ModelChange: At(model.change), RecordChange: At(_RECORDS)})

    def test_a_standing_with_a_position_for_a_state_its_reader_does_not_read_cannot_be_made(self):
        model = _model()
        with self.assertRaises(ValueError):
            Standing(frozenset({ModelChange}), {ModelChange: At(model.change), ScanChange: At(ScanChange())})


class TestTheWorkOfFindingWhatAChangeReaches(TestBase):

    def test_a_change_of_a_binding_many_results_read_another_part_of_costs_work_not_growing_with_them(self):
        model = _model()
        a = model.root_scope.bindings['a']
        changed = Changed({ModelChange: ModelChange(published_bindings={a: Published.READS}), RecordChange: RecordChange()})

        def work(count: int) -> int:
            index = NoteIndex()
            for number in range(count):
                index.take(number, _notes(a))
            return lines_executed(lambda: reached(index, model, changed, frozenset()))

        self.assertLess(work(400) - work(100), 100)
