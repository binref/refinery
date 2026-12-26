"""
The write scan of a JavaScript program kept across edits
(`refinery.lib.scripts.js.analysis.intrinsics.build_intrinsic_writes`): the part of every unit
(`refinery.lib.scripts.js.analysis.intrinsics.WrittenPart`) with the notes of what it read outside
the unit (`refinery.lib.scripts.js.analysis.reads.ReadNotes`), and the counts the scan a cache is
served is composed from. An update computes again only the part of a unit the semantic model built
again, made or looked up again, and the parts whose notes name something the reports of the model
and of the records of its bindings name as changed (`update_scan`). Each update reports which names
changed in being written or in their keys and whether the scan stopped or started to follow every
write (`refinery.lib.scripts.js.analysis.changes.ScanChange`). The notes are kept in an index shared
with the effect model (`refinery.lib.scripts.js.analysis.reach.NoteIndex`).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Generic, Iterable, Mapping, NamedTuple, TypeVar

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.changes import (
    ModelChange,
    RecordChange,
    ReportChain,
    ScanChange,
    Standing,
)
from refinery.lib.scripts.js.analysis.intrinsics import (
    ANY_OWNER,
    INDEXED_KINDS,
    KEYED_WRITE_ROOTS,
    STORED_ROOTS,
    IntrinsicWrites,
    StoredKeys,
    WrittenPart,
    _IntrinsicAliases,
    record_assumptions,
    written_part,
)
from refinery.lib.scripts.js.analysis.model import Binding, ScopeKind
from refinery.lib.scripts.js.analysis.reach import Holder, NoteIndex, reached
from refinery.lib.scripts.js.analysis.reads import ReadNotes, settle_every_standing
from refinery.lib.scripts.js.analysis.records import BindingRecords, RecordState, _every_binding
from refinery.lib.scripts.modelcache import ChangeSet

__all__ = [
    'ScanState',
    'build_scan',
    'scans_agree',
    'served_scan',
    'update_scan',
]


_READS: frozenset[type[ReportChain]] = frozenset({ModelChange, RecordChange})
"""
The states the write scan reads the reports of
(`refinery.lib.scripts.js.analysis.changes.Standing`).
"""


_Key = TypeVar('_Key')


@dataclass
class _KeyCounts(Generic[_Key]):
    """
    The keys the parts of a scan hold of each name, counted: per name and key, the parts holding the
    key (*held*), and per name, the parts leaving its keys unbounded (*unbounded*).
    """
    held: dict[str, Counter[_Key]] = field(default_factory=dict)
    unbounded: Counter[str] = field(default_factory=Counter)

    def add(self, keys: Mapping[str, frozenset[_Key] | None], sign: int, touched: set[str]) -> None:
        """
        Count *keys*, what one part holds, in or out, and note in *touched* every name for which a
        count crossed zero.
        """
        for name, written in keys.items():
            if written is None:
                _move(self.unbounded, name, sign, touched)
                continue
            counts = self.held.setdefault(name, Counter())
            for key in written:
                if counted(counts, key, sign):
                    touched.add(name)
            if not counts:
                del self.held[name]

    def composed(self, unbounded: Iterable[str]) -> Mapping[str, frozenset[_Key] | None]:
        """
        The keys of each name, `None` for one a part leaves unbounded or *unbounded* holds.
        """
        keys = {name: frozenset(counts) for name, counts in self.held.items()}
        return MappingProxyType({**keys, **dict.fromkeys((*self.unbounded, *unbounded))})


@dataclass(eq=False)
class _Counts:
    """
    What the scan is composed from, counted so that a part computed again takes its old counts out
    and puts its new ones in: per name, the bindings of that name (*bound*), those of them the top
    of the program makes (*top*) and the parts writing it (*written*); the keys the parts write on
    each name (*keys*) and those their text stores on it (*stored*); per key, the parts writing it
    for no owner (*ownerless*,
    `refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.ownerless`); per name, the parts
    whose text stores it on the global object (*placed*); and the parts that do not follow every
    write (*unfollowed*).
    """
    bound: Counter[str] = field(default_factory=Counter)
    top: Counter[str] = field(default_factory=Counter)
    written: Counter[str] = field(default_factory=Counter)
    keys: _KeyCounts[str] = field(default_factory=lambda: _KeyCounts[str]())
    stored: _KeyCounts[str | Node] = field(default_factory=lambda: _KeyCounts[str | Node]())
    ownerless: Counter[str] = field(default_factory=Counter)
    placed: Counter[str] = field(default_factory=Counter)
    unfollowed: int = 0

    def add(self, part: WrittenPart, sign: int, touched: set[str]) -> None:
        """
        Count *part* in, with *sign* one, or out, with *sign* minus one, and note in *touched* every
        name whose count crossed zero, and every watched name where a key written for no owner or
        stored on a built-in object without naming its owner did, as the keys of each of them are
        answered with those keys.
        """
        for name in part.names:
            _move(self.written, name, sign, touched)
        for name in part.placed:
            _move(self.placed, name, sign, touched)
        self.keys.add(part.keys, sign, touched)
        stored: set[str] = set()
        self.stored.add(part.stored, sign, stored)
        touched.update(STORED_ROOTS if ANY_OWNER in stored else stored)
        crossed: set[str] = set()
        for key in part.ownerless:
            _move(self.ownerless, key, sign, crossed)
        if crossed:
            touched.update(KEYED_WRITE_ROOTS)
        if not part.followable:
            self.unfollowed += sign

    def bind(self, binding: Binding, sign: int, touched: set[str]) -> None:
        """
        Count *binding* in or out.
        """
        _move(self.bound, binding.name, sign, touched)
        if binding.scope.kind is ScopeKind.SCRIPT:
            _move(self.top, binding.name, sign, touched)

    def names(self) -> frozenset[str]:
        """
        Every name bound or written.
        """
        return frozenset(self.bound.keys() | self.written.keys())

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, _Counts)
            and self.bound == other.bound
            and self.top == other.top
            and self.written == other.written
            and self.keys == other.keys
            and self.stored == other.stored
            and self.ownerless == other.ownerless
            and self.placed == other.placed
            and self.unfollowed == other.unfollowed
        )


def counted(counts: Counter, item: object, sign: int) -> bool:
    """
    Count *item* in *counts* once more for a *sign* of one, once less for minus one, dropping it
    where its count comes to zero, and tell whether the count left or reached zero.
    """
    value = counts[item] + sign
    if value:
        counts[item] = value
    else:
        del counts[item]
    return value == 0 or value == sign


def _move(counts: Counter[str], item: str, sign: int, touched: set[str]) -> None:
    if counted(counts, item, sign):
        touched.add(item)


class _Composed(NamedTuple):
    """
    What the counts of a scan (`_Counts`) come to: the fields of
    `refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites` of the same names.
    """
    names: frozenset[str]
    keys: Mapping[str, frozenset[str] | None]
    followable: bool
    ownerless: frozenset[str]
    stored: Mapping[str, StoredKeys]
    placed: frozenset[str]


@dataclass(eq=False)
class ScanState:
    """
    The write scan kept for the records of the bindings *records*, the base it is bound to, as of
    where it stands in the reports of the semantic model and of the records (*standing*,
    `refinery.lib.scripts.js.analysis.changes.Standing`): the part of every unit, the index of
    their notes, the counts the scan is composed from, the scan composed last (*composed*, made
    again where a count crossed zero), the report of the update that made the state what it is
    (*change*), and whether the model records what every part assumed of a key (*recorded*): from
    the first time the state is served, and for each part an update computes again.
    """
    records: RecordState
    standing: Standing
    parts: dict[Node, WrittenPart]
    index: NoteIndex
    counts: _Counts
    composed: _Composed
    change: ScanChange
    recorded: bool


def _composed(counts: _Counts) -> _Composed:
    return _Composed(
        counts.names(),
        counts.keys.composed(counts.bound.keys() & KEYED_WRITE_ROOTS),
        counts.unfollowed == 0,
        frozenset(counts.ownerless),
        counts.stored.composed(counts.top.keys() & STORED_ROOTS),
        frozenset(counts.placed),
    )


def build_scan(records: RecordState) -> ScanState:
    """
    The write scan of the model of *records*, built from scratch. What its parts assume of a key
    is recorded in the model only once it is served (`served_scan`): a scan built to be compared
    with a kept one leaves the model as it was.
    """
    model = records.model
    aliases = _IntrinsicAliases(model, BindingRecords(records))
    parts: dict[Node, WrittenPart] = {}
    index = NoteIndex()
    counts = _Counts()
    touched: set[str] = set()
    for binding in _every_binding(model):
        counts.bind(binding, 1, touched)
    for unit, piece in model.pieces.items():
        part = written_part(model, aliases, piece)
        settle_every_standing(part.notes, model.unit_of)
        parts[unit] = part
        index.take((Holder.PART, unit), part.notes)
        counts.add(part, 1, touched)
    standing = Standing.at(_READS, model.change, records.change)
    return ScanState(records, standing, parts, index, counts, _composed(counts), ScanChange(), False)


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
    are reported (`refinery.lib.scripts.js.analysis.changes.ScanChange`). The parts these rules
    reach are found through the index of their notes
    (`refinery.lib.scripts.js.analysis.reach.reached`).
    """
    records = state.records
    model = records.model
    now = Standing.at(_READS, model.change, records.change)
    changed = state.standing.until(now)
    report = changed.known(ModelChange)
    counts = state.counts
    touched: set[str] = set()
    for unit in report.dropped_units:
        part = state.parts.pop(unit, None)
        if part is not None:
            counts.add(part, -1, touched)
            state.index.drop((Holder.PART, unit), part.notes)
    for binding in report.new_bindings:
        counts.bind(binding, 1, touched)
    for binding in report.dropped_bindings:
        counts.bind(binding, -1, touched)
    due = [unit for _, unit in reached(state.index, model, changed, INDEXED_KINDS) if unit in model.pieces]
    if due:
        aliases = _IntrinsicAliases(model, BindingRecords(records))
        for unit in due:
            part = written_part(model, aliases, model.pieces[unit])
            settle_every_standing(part.notes, model.unit_of)
            before = state.parts.get(unit)
            if before is not None:
                counts.add(before, -1, touched)
                state.index.drop((Holder.PART, unit), before.notes)
            state.parts[unit] = part
            state.index.take((Holder.PART, unit), part.notes)
            counts.add(part, 1, touched)
        if state.recorded:
            record_assumptions(model, (state.parts[unit] for unit in due))
    old = state.composed
    if touched or old.followable != (counts.unfollowed == 0):
        state.composed = _composed(counts)
    new = state.composed
    changed_names = {
        name for name in touched
        if (name in old.names) != (name in new.names)
        or (name in old.placed) != (name in new.placed)
        or old.keys.get(name, ()) != new.keys.get(name, ())
        or old.stored.get(name, ()) != new.stored.get(name, ())
        or old.ownerless != new.ownerless and name in KEYED_WRITE_ROOTS
        or old.stored.get(ANY_OWNER, ()) != new.stored.get(ANY_OWNER, ()) and name in STORED_ROOTS
    }
    change = ScanChange(frozenset(changed_names), old.followable != new.followable)
    state.change.later = change
    state.change = change
    state.standing = now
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
        if part._replace(notes=None, assumed=()) != other._replace(notes=None, assumed=()):
            return False
        if (part.notes or ReadNotes()) != (other.notes or ReadNotes()):
            return False
        if kept.recorded and not record.holds(other.assumed):
            return False
    a, b = kept.composed, fresh.composed
    return (
        a.names == b.names
        and dict(a.keys) == dict(b.keys)
        and a.ownerless == b.ownerless
        and dict(a.stored) == dict(b.stored)
        and a.placed == b.placed
    )


def served_scan(state: ScanState, records: BindingRecords) -> IntrinsicWrites:
    """
    The scan a cache serving *records* is served from *state*: the names and keys composed last
    and whether every part follows every write, read through an alias relation of its own, so that
    no answer stored for the cache that was served the state before reaches it, carrying the state
    it was served from. A state served for the first time has the model record what its parts
    assumed of a key (`ScanState.recorded`).
    """
    if not state.recorded:
        record_assumptions(state.records.model, state.parts.values())
        state.recorded = True
    composed = state.composed
    return IntrinsicWrites(
        composed.names,
        dict(composed.keys),
        _IntrinsicAliases(records.model, records),
        composed.followable,
        composed.ownerless,
        composed.stored,
        composed.placed,
        state,
    )
