"""
Which results of a JavaScript analysis kept across edits an update has to compute again: the notes
of what each result read outside its unit (`refinery.lib.scripts.js.analysis.reads.ReadNotes`),
taken by what they name (`NoteIndex`), and the results the reports of the semantic model and of the
records of its bindings reach through them (`reached`). The write scan
(`refinery.lib.scripts.js.analysis.writescan`) and the effect model keep their notes here. A result
is held by its node and by what it is (`Holder`): a function is a unit with a part of its own and a
run with a last step of its own, and each holds notes of its own.
"""
from __future__ import annotations

import enum

from dataclasses import dataclass, field
from typing import AbstractSet, Iterable

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.changes import EffectFact, ModelChange, ProgramFact, Published
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reads import PARTS_READ, ReadKind, ReadNotes
from refinery.lib.scripts.js.analysis.records import RecordChange, RecordGroup

__all__ = [
    'Holder',
    'NoteIndex',
    'Owner',
    'reached',
]


class Holder(enum.Enum):
    """
    What holds notes beside its node (`Owner`): the part of a unit, or the last step of the summary
    of a run, which reads the run as a whole.
    """
    PART = 'part'
    LAST_STEP = 'last_step'


Owner = tuple[Holder, Node]
"""
A result that holds notes: what it is, and the node of its unit or of its run.
"""

_Key = Owner | int
"""
What holds notes in the index: a result (`Owner`), or the identity of the notes of an answer kept
for many that results took.
"""

_GROUPS_OF_KIND = {
    ReadKind.RESOLUTION   : RecordGroup.RESOLUTION,
    ReadKind.NAMES        : RecordGroup.NAMES,
    ReadKind.UNATTRIBUTED : RecordGroup.UNATTRIBUTED,
    ReadKind.VALUES       : RecordGroup.VALUES,
}


@dataclass(eq=False)
class NoteIndex:
    """
    The notes of every result (`refinery.lib.scripts.js.analysis.reads.ReadNotes`) taken by what
    they name, so that an update finds the results a change reaches: per binding and kind of read
    the holders whose notes name that read of it, so that a change of one part of a binding costs
    the holders that read that part, per function the holders that walked its body, per unit the
    holders that looked at its code, per global name the holders that asked the write scan about
    it, per fact the holders that read it, and the holders that read the whole program. A holder is
    a result (`Owner`), whose notes the result holds, or the notes of an answer kept for many that
    results took (`refinery.lib.scripts.js.analysis.reads.ReadNotes.taken`), indexed once with the
    holders that took them (*takers*), however many results take the answer, and held here
    (*taken*) while one does.
    """
    taken: dict[int, ReadNotes] = field(default_factory=dict)
    takers: dict[int, set[_Key]] = field(default_factory=dict)
    bindings: dict[Binding, dict[ReadKind, set[_Key]]] = field(default_factory=dict)
    bodies: dict[Node, set[_Key]] = field(default_factory=dict)
    units: dict[Node, set[_Key]] = field(default_factory=dict)
    names: dict[str, set[_Key]] = field(default_factory=dict)
    facts: dict[ProgramFact | EffectFact, set[_Key]] = field(default_factory=dict)
    whole: set[_Key] = field(default_factory=set)

    def take(self, holder: _Key, notes: ReadNotes | None) -> None:
        """
        Index *notes*, held by *holder*, which has none indexed.
        """
        if notes is None:
            return
        for binding, kinds in notes.bindings.items():
            held = self.bindings.setdefault(binding, {})
            for kind in kinds:
                held.setdefault(kind, set()).add(holder)
        for body in notes.bodies:
            self.bodies.setdefault(body, set()).add(holder)
        for looked in notes.units:
            self.units.setdefault(looked, set()).add(holder)
        for name in notes.names:
            self.names.setdefault(name, set()).add(holder)
        for fact in notes.facts:
            self.facts.setdefault(fact, set()).add(holder)
        if notes.whole:
            self.whole.add(holder)
        for taken in notes.taken.values():
            key = id(taken)
            takers = self.takers.get(key)
            if takers is None:
                self.takers[key] = {holder}
                self.taken[key] = taken
                self.take(key, taken)
            else:
                takers.add(holder)

    def drop(self, holder: _Key, notes: ReadNotes | None) -> None:
        """
        Forget the notes *notes* that *holder* holds, and the notes of an answer no holder takes any
        more.
        """
        if notes is None:
            return
        for binding, kinds in notes.bindings.items():
            held = self.bindings.get(binding)
            if held is None:
                continue
            for kind in kinds:
                _discard(held, kind, holder)
            if not held:
                del self.bindings[binding]
        for body in notes.bodies:
            _discard(self.bodies, body, holder)
        for looked in notes.units:
            _discard(self.units, looked, holder)
        for name in notes.names:
            _discard(self.names, name, holder)
        for fact in notes.facts:
            _discard(self.facts, fact, holder)
        self.whole.discard(holder)
        for taken in notes.taken.values():
            key = id(taken)
            takers = self.takers.get(key)
            if takers is None:
                continue
            takers.discard(holder)
            if not takers:
                del self.takers[key]
                self.drop(key, self.taken.pop(key))

    def owners_of(self, holders: Iterable[_Key]) -> set[Owner]:
        """
        The results *holders* are, or that took notes from them, through any number of answers.
        """
        found: set[Owner] = set()
        seen: set[int] = set()
        pending = list(holders)
        while pending:
            holder = pending.pop()
            if isinstance(holder, int):
                if holder not in seen:
                    seen.add(holder)
                    pending.extend(self.takers.get(holder, ()))
            else:
                found.add(holder)
        return found


def _discard(index: dict, key: object, holder: _Key) -> None:
    held = index.get(key)
    if held is None:
        return
    held.discard(holder)
    if not held:
        del index[key]


def reached(
    index: NoteIndex,
    model: SemanticModel,
    report: ModelChange,
    layer: RecordChange,
    referenced: AbstractSet[ReadKind],
    facts: AbstractSet[EffectFact] = frozenset(),
    names: AbstractSet[str] = frozenset(),
) -> set[Owner]:
    """
    The results an update computes again, from the report *report* of the updates of *model* and
    the report *layer* of the updates of the records of its bindings since the results were
    computed, the facts of the effect model that changed since then (*facts*) and the global names
    the write scan finds written otherwise than then (*names*): the part of every unit the model
    built again, made or looked up again; the part of
    every unit referencing a binding that changed in a kind of read among *referenced*, which the
    analysis reads of every binding the code of a unit references without noting it, since the
    model finds those units (`refinery.lib.scripts.js.analysis.model.SemanticModel.units_referencing`);
    and every result whose notes name
    - a kind of read of a binding that changed in that kind, or a binding the model dropped;
    - a function at or above a unit built again, made, looked up again or dropped, whose body the
      result walked, or such a unit, whose code it looked at;
    - a fact of the program or of the effect model that changed;
    - a global name of *names*, asked of the write scan;
    - the whole program.
    """
    changed = {*report.rebuilt_units, *report.new_units, *report.relooked_units}
    due: set[_Key] = {(Holder.PART, unit) for unit in changed}
    unnoted = RecordGroup(0)
    for kind in referenced:
        unnoted |= _GROUPS_OF_KIND[kind]
    for binding, groups in layer.groups.items():
        if groups & unnoted:
            due.update((Holder.PART, unit) for unit in model.units_referencing(binding))
        for kind, holders in index.bindings.get(binding, {}).items():
            if groups & _GROUPS_OF_KIND.get(kind, RecordGroup(0)):
                due.update(holders)
    for binding, parts in report.published_bindings.items():
        for kind, holders in index.bindings.get(binding, {}).items():
            if parts & PARTS_READ.get(kind, Published(0)):
                due.update(holders)
    for binding in (*report.moved_units, *report.rejudged_bindings):
        held = index.bindings.get(binding, {})
        due.update(held.get(ReadKind.REFERENCES, ()))
        due.update(held.get(ReadKind.OWNED, ()))
    for binding in report.dropped_bindings:
        for holders in index.bindings.get(binding, {}).values():
            due.update(holders)
    for unit in (*changed, *report.dropped_units):
        due.update(index.units.get(unit, ()))
        cursor: Node | None = unit
        while cursor is not None:
            due.update(index.bodies.get(cursor, ()))
            cursor = cursor.parent
    for fact in (*report.facts, *facts):
        due.update(index.facts.get(fact, ()))
    for name in names:
        due.update(index.names.get(name, ()))
    due.update(index.whole)
    return index.owners_of(due)
