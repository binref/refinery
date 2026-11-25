"""
The write scan of a JavaScript program kept across edits
(`refinery.lib.scripts.js.analysis.intrinsics.build_intrinsic_writes`): the part of every unit
(`refinery.lib.scripts.js.analysis.intrinsics.WrittenPart`) with the notes of what it read outside
the unit (`refinery.lib.scripts.js.analysis.reads.ReadNotes`), and the counts the scan a cache is
served is composed from. An update computes again only the part of a unit the semantic model built
again, made or looked up again, and the parts whose notes name something the reports of the model
and of the records of its bindings name as changed (`update_scan`). Each update reports which names
changed in being written or in their keys and whether the scan stopped or started to follow every
write (`ScanChange`).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Iterable, Mapping

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.changes import (
    ModelChange,
    ProgramFact,
    Published,
    ReportChain,
)
from refinery.lib.scripts.js.analysis.intrinsics import (
    KEYED_WRITE_ROOTS,
    IntrinsicWrites,
    WrittenPart,
    _BuiltinReach,
    _IntrinsicAliases,
    bound_names,
    record_assumptions,
    written_part,
)
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reads import PARTS_READ, ReadKind, ReadNotes
from refinery.lib.scripts.js.analysis.records import (
    BindingRecords,
    RecordChange,
    RecordGroup,
    RecordState,
)
from refinery.lib.scripts.modelcache import ChangeSet

__all__ = [
    'ScanChange',
    'ScanState',
    'build_scan',
    'scans_agree',
    'served_scan',
    'update_scan',
]

_GROUPS_OF_KIND = {
    ReadKind.NAMES        : RecordGroup.NAMES,
    ReadKind.UNATTRIBUTED : RecordGroup.UNATTRIBUTED,
    ReadKind.VALUES       : RecordGroup.VALUES,
}

_REFERENCED_GROUPS = RecordGroup.NAMES | RecordGroup.UNATTRIBUTED


@dataclass(eq=False)
class ScanChange(ReportChain['ScanChange']):
    """
    What one update of a kept write scan changed: the names that started or stopped being written
    or whose written keys changed (`names`), and whether the scan stopped or started to follow
    every write on a built-in object (`followable`). The reports of the updates of a scan form a
    chain (`refinery.lib.scripts.js.analysis.changes.ReportChain`).
    """
    names: frozenset[str] = frozenset()
    followable: bool = False
    later: ScanChange | None = None

    @classmethod
    def folded(cls, reports: Iterable[ScanChange]) -> ScanChange:
        """
        The names and the flag any of *reports* names as changed.
        """
        names: set[str] = set()
        followable = False
        for report in reports:
            names.update(report.names)
            followable = followable or report.followable
        return ScanChange(frozenset(names), followable)


@dataclass(eq=False)
class _Counts:
    """
    What the scan is composed from, counted so that a part computed again takes its old counts out
    and puts its new ones in: per name, the bindings of that name (*bound*) and the parts writing it
    (*written*); per name and key, the parts writing the key (*keys*); per name, the parts leaving
    its keys unbounded (*unbounded*); and the parts that do not follow every write (*unfollowed*).
    """
    bound: Counter[str] = field(default_factory=Counter)
    written: Counter[str] = field(default_factory=Counter)
    keys: dict[str, Counter[str]] = field(default_factory=dict)
    unbounded: Counter[str] = field(default_factory=Counter)
    unfollowed: int = 0

    def add(self, part: WrittenPart, sign: int, touched: set[str]) -> None:
        """
        Count *part* in, with *sign* one, or out, with *sign* minus one, and note in *touched* every
        name whose count crossed zero.
        """
        for name in part.names:
            _move(self.written, name, sign, touched)
        for name, written in part.keys.items():
            if written is None:
                _move(self.unbounded, name, sign, touched)
                continue
            counts = self.keys.setdefault(name, Counter())
            for key in written:
                _move(counts, key, sign, touched, name)
            if not counts:
                del self.keys[name]
        if not part.followable:
            self.unfollowed += sign

    def bind(self, name: str, sign: int, touched: set[str]) -> None:
        """
        Count a binding of *name* in or out.
        """
        _move(self.bound, name, sign, touched)

    def names(self) -> frozenset[str]:
        """
        Every name bound or written.
        """
        return frozenset(self.bound.keys() | self.written.keys())

    def keys_of(self, name: str) -> frozenset[str] | None:
        """
        The keys written on *name*, `None` where they are not bounded.
        """
        if self.unbounded.get(name) or name in KEYED_WRITE_ROOTS and self.bound.get(name):
            return None
        return frozenset(self.keys.get(name, ()))

    def keyed(self) -> dict[str, frozenset[str] | None]:
        """
        The keys of every name a part or a binding says something about the keys of.
        """
        names = self.keys.keys() | self.unbounded.keys() | (self.bound.keys() & KEYED_WRITE_ROOTS)
        return {name: self.keys_of(name) for name in names}

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, _Counts)
            and self.bound == other.bound
            and self.written == other.written
            and self.keys == other.keys
            and self.unbounded == other.unbounded
            and self.unfollowed == other.unfollowed
        )


def _move(counts: Counter[str], item: str, sign: int, touched: set[str], name: str | None = None) -> None:
    value = counts[item] + sign
    if value:
        counts[item] = value
    else:
        del counts[item]
    if value == 0 or value == sign:
        touched.add(item if name is None else name)


_Owner = Node | int
"""
What holds notes in the index (`_NoteIndex`): the unit of a part, or the identity of the notes of
an answer kept for many that parts took.
"""


@dataclass(eq=False)
class _NoteIndex:
    """
    The notes of every part (`refinery.lib.scripts.js.analysis.reads.ReadNotes`) taken by what they
    name, so that an update finds the parts a change reaches: per binding the owners whose notes
    name a kind of read of it, per function the owners that walked its body, per unit the owners
    that looked at its code, per fact the owners that read it, and the owners that read the whole
    program. An owner is the unit of a part, or the notes of an answer kept for many that parts
    took (`refinery.lib.scripts.js.analysis.reads.ReadNotes.taken`), indexed once with the owners
    that took them (*takers*), however many parts take the answer.
    """
    notes: dict[_Owner, ReadNotes] = field(default_factory=dict)
    takers: dict[int, set[_Owner]] = field(default_factory=dict)
    bindings: dict[Binding, dict[_Owner, set[ReadKind]]] = field(default_factory=dict)
    bodies: dict[Node, set[_Owner]] = field(default_factory=dict)
    units: dict[Node, set[_Owner]] = field(default_factory=dict)
    facts: dict[ProgramFact, set[_Owner]] = field(default_factory=dict)
    whole: set[_Owner] = field(default_factory=set)

    def take(self, owner: _Owner, notes: ReadNotes | None) -> None:
        """
        Index *notes*, held by *owner*, which has none indexed.
        """
        if notes is None:
            return
        self.notes[owner] = notes
        for binding, kinds in notes.bindings.items():
            self.bindings.setdefault(binding, {})[owner] = kinds
        for body in notes.bodies:
            self.bodies.setdefault(body, set()).add(owner)
        for looked in notes.units:
            self.units.setdefault(looked, set()).add(owner)
        for fact in notes.facts:
            self.facts.setdefault(fact, set()).add(owner)
        if notes.whole:
            self.whole.add(owner)
        for taken in notes.taken:
            key = id(taken)
            takers = self.takers.get(key)
            if takers is None:
                self.takers[key] = {owner}
                self.take(key, taken)
            else:
                takers.add(owner)

    def drop(self, owner: _Owner) -> None:
        """
        Forget the notes *owner* holds, and the notes of an answer no owner takes any more.
        """
        notes = self.notes.pop(owner, None)
        if notes is None:
            return
        for binding in notes.bindings:
            _discard(self.bindings, binding, owner)
        for body in notes.bodies:
            _discard(self.bodies, body, owner)
        for looked in notes.units:
            _discard(self.units, looked, owner)
        for fact in notes.facts:
            _discard(self.facts, fact, owner)
        self.whole.discard(owner)
        for taken in notes.taken:
            key = id(taken)
            takers = self.takers.get(key)
            if takers is None:
                continue
            takers.discard(owner)
            if not takers:
                del self.takers[key]
                self.drop(key)

    def units_of(self, owners: Iterable[_Owner]) -> set[Node]:
        """
        The units of the parts *owners* are, or took notes from, through any number of answers.
        """
        found: set[Node] = set()
        seen: set[int] = set()
        pending = list(owners)
        while pending:
            owner = pending.pop()
            if isinstance(owner, int):
                if owner not in seen:
                    seen.add(owner)
                    pending.extend(self.takers.get(owner, ()))
            else:
                found.add(owner)
        return found


def _discard(index: dict, key: object, owner: _Owner) -> None:
    held = index.get(key)
    if held is None:
        return
    if isinstance(held, dict):
        held.pop(owner, None)
    else:
        held.discard(owner)
    if not held:
        del index[key]


def _normalized(model: SemanticModel, notes: ReadNotes | None) -> ReadNotes | None:
    """
    *notes*, and every note they took, with the nodes whose standing was read taken as the units
    holding them.
    """
    if notes is None:
        return notes
    seen: set[int] = set()
    pending = [notes]
    while pending:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        for node in item.standing:
            if (unit := model.unit_of(node)) is not None:
                item.units.add(unit)
        item.standing = set()
        pending.extend(item.taken)
    return notes


@dataclass(eq=False)
class ScanState:
    """
    The write scan kept for the records of the bindings *records*, the base it is bound to, as of
    the reports of the semantic model (*model_report*) and of the records (*records_report*) it
    stands at: the part of every unit, the index of their notes, the counts the scan is composed
    from, the scan composed last (*composed*, made again where a count crossed zero), the report
    of the update that made the state what it is (*change*), and whether the model records what
    every part assumed of a key (*recorded*): from the first time the state is served, and for
    each part an update computes again.
    """
    records: RecordState
    model_report: ModelChange
    records_report: RecordChange
    parts: dict[Node, WrittenPart]
    index: _NoteIndex
    counts: _Counts
    composed: tuple[frozenset[str], Mapping[str, frozenset[str] | None], bool]
    change: ScanChange
    recorded: bool


def _composed(counts: _Counts) -> tuple[frozenset[str], Mapping[str, frozenset[str] | None], bool]:
    return counts.names(), MappingProxyType(counts.keyed()), counts.unfollowed == 0


def build_scan(records: RecordState) -> ScanState:
    """
    The write scan of the model of *records*, built from scratch. What its parts assume of a key
    is recorded in the model only once it is served (`served_scan`): a scan built to be compared
    with a kept one leaves the model as it was.
    """
    model = records.model
    aliases = _IntrinsicAliases(model, BindingRecords(records))
    reach = _BuiltinReach(model, aliases)
    parts: dict[Node, WrittenPart] = {}
    index = _NoteIndex()
    counts = _Counts()
    touched: set[str] = set()
    for name in bound_names(model):
        counts.bind(name, 1, touched)
    for unit, piece in model.pieces.items():
        part = written_part(model, aliases, reach, piece)
        part = part._replace(notes=_normalized(model, part.notes))
        parts[unit] = part
        index.take(unit, part.notes)
        counts.add(part, 1, touched)
    return ScanState(records, model.change, records.change, parts, index, counts, _composed(counts), ScanChange(), False)


def _due(state: ScanState, model: SemanticModel, report: ModelChange, layer: RecordChange) -> set[Node]:
    """
    The units whose part an update computes again (`update_scan`).
    """
    index = state.index
    changed = {*report.rebuilt_units, *report.new_units, *report.relooked_units}
    due: set[_Owner] = set(changed)
    for binding, groups in layer.groups.items():
        if groups & _REFERENCED_GROUPS:
            due.update(model._units_referencing(binding))
        for unit, kinds in index.bindings.get(binding, {}).items():
            if any(groups & _GROUPS_OF_KIND.get(kind, RecordGroup(0)) for kind in kinds):
                due.add(unit)
    for binding, parts in report.published_bindings.items():
        for unit, kinds in index.bindings.get(binding, {}).items():
            if any(parts & PARTS_READ.get(kind, Published(0)) for kind in kinds):
                due.add(unit)
    for binding in (*report.moved_units, *report.rejudged_bindings):
        for unit, kinds in index.bindings.get(binding, {}).items():
            if ReadKind.REFERENCES in kinds or ReadKind.OWNED in kinds:
                due.add(unit)
    for binding in report.dropped_bindings:
        due.update(index.bindings.get(binding, ()))
    for unit in (*changed, *report.dropped_units):
        due.update(index.units.get(unit, ()))
        cursor: Node | None = unit
        while cursor is not None:
            due.update(index.bodies.get(cursor, ()))
            cursor = cursor.parent
    for fact in report.facts:
        due.update(index.facts.get(fact, ()))
    due.update(index.whole)
    return index.units_of(due)


def update_scan(state: ScanState, changes: ChangeSet) -> ScanState:
    """
    Make *state* the write scan of its model as the model now stands, from the reports of the
    updates of the semantic model and of the records since the ones the scan stands at. The part of
    a unit is computed again where

    - the model built the unit again, made it or looked up its references again;
    - a binding the code of the unit references holds other built-in names than before, or now may
      hold a built-in object no name leads to where it could not, or the other way round;
    - the part noted a kind of read of a binding that changed in that kind, or of a binding the
      model dropped;
    - a unit at or below a function whose body the part walked, or a unit whose code it looked at,
      was built again, made, looked up again or dropped;
    - a fact of the program it noted changed;
    - it noted that it read the whole program.

    The part of a unit the model dropped is forgotten. The counts of the names bound follow the
    bindings the model made and dropped. What a part computed again assumed of a key is recorded
    in the model where the state was served before (`ScanState.recorded`). The names whose being
    written or whose keys changed, and whether the scan stopped or started to follow every write,
    are reported (`ScanChange`).
    """
    records = state.records
    model = records.model
    report = state.model_report.since()
    layer = state.records_report.since()
    counts = state.counts
    touched: set[str] = set()
    for unit in report.dropped_units:
        part = state.parts.pop(unit, None)
        if part is not None:
            counts.add(part, -1, touched)
            state.index.drop(unit)
    for binding in report.new_bindings:
        counts.bind(binding.name, 1, touched)
    for binding in report.dropped_bindings:
        counts.bind(binding.name, -1, touched)
    due = [unit for unit in _due(state, model, report, layer) if unit in model.pieces]
    if due:
        aliases = _IntrinsicAliases(model, BindingRecords(records))
        reach = _BuiltinReach(model, aliases)
        for unit in due:
            part = written_part(model, aliases, reach, model.pieces[unit])
            part = part._replace(notes=_normalized(model, part.notes))
            old = state.parts.get(unit)
            if old is not None:
                counts.add(old, -1, touched)
                state.index.drop(unit)
            state.parts[unit] = part
            state.index.take(unit, part.notes)
            counts.add(part, 1, touched)
        if state.recorded:
            record_assumptions(model, (state.parts[unit] for unit in due))
    names, keys, followable = state.composed
    if touched or followable != (counts.unfollowed == 0):
        state.composed = _composed(counts)
    new_names, new_keys, new_followable = state.composed
    changed_names = {
        name for name in touched
        if (name in names) != (name in new_names) or keys.get(name, ()) != new_keys.get(name, ())
    }
    change = ScanChange(frozenset(changed_names), followable != new_followable)
    state.change.later = change
    state.change = change
    state.model_report = model.change
    state.records_report = records.change
    return state


def scans_agree(kept: ScanState, fresh: ScanState) -> bool:
    """
    Whether *kept*, a scan updated in place, holds what *fresh*, built from scratch over the same
    records, holds: the same units, each with a part that writes the same, follows the same and
    noted the same reads, and the same counts. Where *kept* was served, the model records every
    key assumption of the fresh parts: *fresh* recorded none in the model (`build_scan`), so none
    hides one the model lost.
    """
    if kept.parts.keys() != fresh.parts.keys() or kept.counts != fresh.counts:
        return False
    record = kept.records.model.assumed_keys
    for unit, part in kept.parts.items():
        other = fresh.parts[unit]
        if (part.names, part.keys, part.followable) != (other.names, other.keys, other.followable):
            return False
        if (part.notes or ReadNotes()) != (other.notes or ReadNotes()):
            return False
        if kept.recorded and other.assumed is not None and not record.covers(other.assumed):
            return False
    return kept.composed[:1] == fresh.composed[:1] and dict(kept.composed[1]) == dict(fresh.composed[1])


def served_scan(state: ScanState, records: BindingRecords) -> IntrinsicWrites:
    """
    The scan a cache serving *records* is served from *state*: the names and keys composed last
    and whether every part follows every write, read through an alias relation of its own, so that
    no answer stored for the cache that was served the state before reaches it. A state served for
    the first time has the model record what its parts assumed of a key (`ScanState.recorded`).
    """
    if not state.recorded:
        record_assumptions(state.records.model, state.parts.values())
        state.recorded = True
    names, keys, followable = state.composed
    return IntrinsicWrites(names, dict(keys), _IntrinsicAliases(records.model, records), followable)
