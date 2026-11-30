"""
Which results of a JavaScript analysis kept across edits an update has to compute again: the notes
of what each result read outside its unit (`refinery.lib.scripts.js.analysis.reads.ReadNotes`),
taken by what they name (`NoteIndex`), and the results reached through them by what changed in the
states kept across edits since a reader stood at their reports (`reached`,
`refinery.lib.scripts.js.analysis.changes.Changed`). The write scan
(`refinery.lib.scripts.js.analysis.writescan`) and the effect model keep their notes here. A result
is held by its node and by what it is (`Holder`): a function is a unit with a part of its own and a
run with a last step of its own, and each holds notes of its own.
"""
from __future__ import annotations

import enum

from dataclasses import dataclass, field
from typing import AbstractSet, Iterable

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.changes import (
    Changed,
    EffectChange,
    EffectFact,
    ModelChange,
    ProgramFact,
    RecordChange,
    RecordGroup,
    RunFact,
    ScanChange,
    Unknown,
)
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reads import PARTS_READ, ReadKind, ReadNotes

__all__ = [
    'Holder',
    'NoteIndex',
    'Owner',
    'REFERENCED_KINDS',
    'holders',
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

_Key = Node | Owner | int
"""
What holds notes in the index: the part of a unit, as its node; the last step of a run, as its
`Owner`; or the identity of the notes of an answer kept for many that results took.
"""

_Held = _Key | set[_Key]
"""
The holders of one entry of the index: one holder as it is, several in a set.
"""


def _stored(holder: Owner | int) -> _Key:
    if isinstance(holder, tuple) and holder[0] is Holder.PART:
        return holder[1]
    return holder


def _put(index: dict, key: object, holder: _Key) -> None:
    held = index.get(key)
    if held is None:
        index[key] = holder
    elif isinstance(held, set):
        held.add(holder)
    elif held != holder:
        index[key] = {held, holder}


def _pull(index: dict, key: object, holder: _Key) -> None:
    held = index.get(key)
    if held is None:
        return
    if isinstance(held, set):
        held.discard(holder)
        if len(held) == 1:
            index[key] = next(iter(held))
        elif not held:
            del index[key]
    elif held == holder:
        del index[key]


def holders(held: _Held | None) -> Iterable[_Key]:
    """
    The holders of one entry of the index (`NoteIndex`).
    """
    if held is None:
        return ()
    return held if isinstance(held, set) else (held,)


_GROUPS_OF_KIND = {
    ReadKind.RESOLUTION   : RecordGroup.RESOLUTION,
    ReadKind.NAMES        : RecordGroup.NAMES,
    ReadKind.UNATTRIBUTED : RecordGroup.UNATTRIBUTED,
    ReadKind.VALUES       : RecordGroup.VALUES,
    ReadKind.OWNED        : RecordGroup.OWNED,
}

REFERENCED_KINDS = frozenset(_GROUPS_OF_KIND)
"""
The kinds of read of the bindings the code of a unit references that `reached` can find the units
by (its *referenced*): each is a group of the records of a binding
(`refinery.lib.scripts.js.analysis.changes.RecordGroup`), which the report of an update names where
it changed. No other kind is.
"""


@dataclass(eq=False)
class NoteIndex:
    """
    The notes of every result (`refinery.lib.scripts.js.analysis.reads.ReadNotes`) taken by what
    they name, so that an update finds the results a change reaches: per binding and kind of read,
    as one key, the holders whose notes name that read of it, so that a change of one part of a
    binding costs the holders that read that part; per function the holders that walked its body;
    per unit the holders that looked at its code; per global name the holders that asked the write
    scan about it; per fact the holders that read it; and the holders that read the whole program.
    A holder is a result (`Owner`), whose notes the result holds and which the part of a unit is
    held as by its node, or the notes of an answer kept for many that results took
    (`refinery.lib.scripts.js.analysis.reads.ReadNotes.taken`), indexed once with the holders that
    took them (*takers*) and the number of results among them (*results*), however many results
    take the answer, and held here (*taken*) while one does, through any number of answers. An entry
    with one holder holds it as it is, and one with several a set of them (`holders`).
    """
    taken: dict[int, ReadNotes] = field(default_factory=dict)
    takers: dict[int, set[_Key]] = field(default_factory=dict)
    results: dict[int, int] = field(default_factory=dict)
    bindings: dict[tuple[Binding, ReadKind], _Held] = field(default_factory=dict)
    bodies: dict[Node, _Held] = field(default_factory=dict)
    units: dict[Node, _Held] = field(default_factory=dict)
    names: dict[str, _Held] = field(default_factory=dict)
    facts: dict[ProgramFact | EffectFact | RunFact, _Held] = field(default_factory=dict)
    whole: set[_Key] = field(default_factory=set)

    def take(self, holder: Owner | int, notes: ReadNotes | None) -> None:
        """
        Index *notes*, held by *holder*, which has none indexed.
        """
        if notes is None:
            return
        key = _stored(holder)
        for binding, kinds in notes.bindings.items():
            for kind in kinds:
                _put(self.bindings, (binding, kind), key)
        for body in notes.bodies:
            _put(self.bodies, body, key)
        for looked in notes.units:
            _put(self.units, looked, key)
        for name in notes.names:
            _put(self.names, name, key)
        for fact in notes.facts:
            _put(self.facts, fact, key)
        if notes.whole:
            self.whole.add(key)
        result = not isinstance(key, int)
        for taken in notes.taken.values():
            noted = id(taken)
            takers = self.takers.get(noted)
            if takers is None:
                self.takers[noted] = {key}
                self.results[noted] = int(result)
                self.taken[noted] = taken
                self.take(noted, taken)
            elif key not in takers:
                takers.add(key)
                self.results[noted] += result

    def drop(self, holder: Owner | int, notes: ReadNotes | None) -> None:
        """
        Forget the notes *notes* that *holder* holds, and the notes of every answer that no result
        takes any more through any number of answers: the notes of a value kept for many take the
        notes of every computation taking it (`refinery.lib.scripts.js.analysis.reads.share`), so
        that two answers may take each other while no result takes either.
        """
        if notes is None:
            return
        released = self._pull_every_read(_stored(holder), notes)
        while released:
            noted = released.pop()
            if noted in self.takers and not self._taken_by_a_result(noted):
                del self.takers[noted]
                del self.results[noted]
                released.extend(self._pull_every_read(noted, self.taken.pop(noted)))

    def _taken_by_a_result(self, noted: int) -> bool:
        """
        Whether a result takes the answer whose notes are indexed as *noted*, itself or through any
        number of answers that no result takes themselves.
        """
        if self.results[noted]:
            return True
        taken = False
        seen = {noted}
        pending = [noted]
        while pending:
            for holder in self.takers[pending.pop()]:
                if not isinstance(holder, int) or holder in seen:
                    continue
                seen.add(holder)
                if self.results[holder]:
                    taken = True
                else:
                    pending.append(holder)
        return taken

    def _pull_every_read(self, key: _Key, notes: ReadNotes) -> list[int]:
        """
        Forget every read the notes *notes* that *key* holds note, and return the answers they took,
        which *key* no longer takes.
        """
        for binding, kinds in notes.bindings.items():
            for kind in kinds:
                _pull(self.bindings, (binding, kind), key)
        for body in notes.bodies:
            _pull(self.bodies, body, key)
        for looked in notes.units:
            _pull(self.units, looked, key)
        for name in notes.names:
            _pull(self.names, name, key)
        for fact in notes.facts:
            _pull(self.facts, fact, key)
        self.whole.discard(key)
        result = not isinstance(key, int)
        released: list[int] = []
        for taken in notes.taken.values():
            noted = id(taken)
            takers = self.takers.get(noted)
            if takers is not None and key in takers:
                takers.discard(key)
                self.results[noted] -= result
                released.append(noted)
        return released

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
            elif isinstance(holder, tuple):
                found.add(holder)
            else:
                found.add((Holder.PART, holder))
        return found


def reached(
    index: NoteIndex,
    model: SemanticModel,
    changed: Changed,
    referenced: AbstractSet[ReadKind],
) -> set[Owner]:
    """
    The results an update computes again, from what changed since the results were computed
    (*changed*), which tells what changed in *model* and in the records of its bindings: the part
    of every unit the model built again, made or looked up again; the part of every unit
    referencing a binding that changed in a kind of read among *referenced*, which the analysis
    reads of every binding the code of a unit references without noting it, since the model
    finds those units (`refinery.lib.scripts.js.analysis.model.SemanticModel.units_referencing`);
    and every result whose notes name
    - a kind of read of a binding that changed in that kind, or a binding the model dropped;
    - a function at or above a unit built again, made, looked up again or dropped, whose body the
      result walked, or such a unit, whose code it looked at;
    - a fact of the program or of the effect model that changed;
    - a global name the write scan finds written otherwise, asked of the scan;
    - the whole program.

    Where it is not known what changed in the write scan or in the effect model, every result
    whose notes name something of that state is reached. The functions above the units are found
    by one climb up the tree from each unit, which ends where an earlier climb passed, so that
    many units deep in one expression cost one climb.
    """
    report = changed.known(ModelChange)
    layer = changed.known(RecordChange)
    rebuilt = {*report.rebuilt_units, *report.new_units, *report.relooked_units}
    due: set[_Key] = set(rebuilt)
    noted = index.bindings
    unnoted = RecordGroup(0)
    for kind in referenced:
        unnoted |= _GROUPS_OF_KIND[kind]
    for binding, groups in layer.groups.items():
        if groups & unnoted:
            due.update(model.units_referencing(binding))
        for kind, group in _GROUPS_OF_KIND.items():
            if groups & group:
                due.update(holders(noted.get((binding, kind))))
    for binding, parts in report.published_bindings.items():
        for kind, read in PARTS_READ.items():
            if parts & read:
                due.update(holders(noted.get((binding, kind))))
    for binding in (*report.moved_units, *report.rejudged_bindings):
        due.update(holders(noted.get((binding, ReadKind.REFERENCES))))
        due.update(holders(noted.get((binding, ReadKind.OWNED))))
    for binding in report.dropped_bindings:
        for kind in ReadKind:
            due.update(holders(noted.get((binding, kind))))
    climbed: set[int] = set()
    for unit in (*rebuilt, *report.dropped_units):
        due.update(holders(index.units.get(unit)))
        cursor: Node | None = unit
        while cursor is not None and id(cursor) not in climbed:
            climbed.add(id(cursor))
            due.update(holders(index.bodies.get(cursor)))
            cursor = cursor.parent
    effects = changed.of(EffectChange)
    if isinstance(effects, Unknown):
        facts = (*report.facts, *(fact for fact in index.facts if isinstance(fact, EffectFact)))
    else:
        facts = (*report.facts, *effects.facts)
    for fact in facts:
        due.update(holders(index.facts.get(fact)))
    scan = changed.of(ScanChange)
    for name in index.names if isinstance(scan, Unknown) else scan.names:
        due.update(holders(index.names.get(name)))
    due.update(index.whole)
    return index.owners_of(due)
