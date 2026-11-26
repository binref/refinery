from __future__ import annotations

from test import TestBase
from test.lib.scripts.js.printing import function_named

from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.changes import ModelChange, Published
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reach import Holder, NoteIndex, reached
from refinery.lib.scripts.js.analysis.reads import ReadKind, ReadNotes
from refinery.lib.scripts.js.analysis.records import RecordChange
from refinery.lib.scripts.js.parser import JsParser


def _model() -> SemanticModel:
    return build_semantic_model(JsParser('var a = 1, b = 2; function f() { return a + b; }').parse())


def _notes(binding: Binding) -> ReadNotes:
    notes = ReadNotes()
    notes.read(binding, ReadKind.VALUES)
    return notes


def _written(model: SemanticModel, index: NoteIndex, binding: Binding) -> set:
    report = ModelChange(published_bindings={binding: Published.WRITES})
    return reached(index, model, report, RecordChange(), frozenset())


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
