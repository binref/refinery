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

import enum

from collections import Counter
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Iterable, Iterator, Mapping

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.changes import (
    ModelChange,
    RecordChange,
    ReportChain,
    ScanChange,
    Standing,
)
from refinery.lib.scripts.js.analysis.intrinsics import (
    INDEXED_KINDS,
    KEYED_WRITE_ROOTS,
    IntrinsicWrites,
    WrittenPart,
    _IntrinsicAliases,
    bound_names,
    record_assumptions,
    written_part,
)
from refinery.lib.scripts.js.analysis.reach import Holder, NoteIndex, reached
from refinery.lib.scripts.js.analysis.reads import ReadNotes, settle_every_standing
from refinery.lib.scripts.js.analysis.records import BindingRecords, RecordState
from refinery.lib.scripts.js.keys import KeyKind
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


class _KindPart(enum.Enum):
    """
    A part of a key kind (`refinery.lib.scripts.js.keys.KeyKind`) besides its texts, which the
    counts of the scan count apart from every text (`_kind_parts`).
    """
    NUMBERS = 'numbers'
    UNDEFINED = 'undefined'
    NUMERIC_LED = 'numeric_led'


def _kind_parts(kind: KeyKind) -> Iterator[str | _KindPart]:
    """
    The parts of *kind*, a key kind that holds no value of any kind (`KeyKind.anything`), which the
    scan never records for no owner: each of its texts, and a `_KindPart` for each other kind of
    value it holds.
    """
    yield from kind.texts
    if kind.numbers:
        yield _KindPart.NUMBERS
    if kind.undefined:
        yield _KindPart.UNDEFINED
    if kind.numeric_led:
        yield _KindPart.NUMERIC_LED


def _kind_of(parts: Iterable[str | _KindPart]) -> KeyKind:
    """
    The key kind whose parts are *parts* (`_kind_parts`).
    """
    parts = set(parts)
    return KeyKind(
        frozenset(part for part in parts if isinstance(part, str)),
        _KindPart.NUMBERS in parts,
        _KindPart.UNDEFINED in parts,
        numeric_led=_KindPart.NUMERIC_LED in parts,
    )


@dataclass(eq=False)
class _Counts:
    """
    What the scan is composed from, counted so that a part computed again takes its old counts out
    and puts its new ones in: per name, the bindings of that name (*bound*) and the parts writing it
    (*written*); per name and key, the parts writing the key (*keys*); per name, the parts leaving
    its keys unbounded (*unbounded*); per part of a key kind (`_kind_parts`), the parts writing a
    key of that part for no owner (*ownerless*,
    `refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.ownerless`); the parts writing for
    no owner under a key they cannot bound (*ownerless_unbounded*); and the parts that do not follow
    every write (*unfollowed*).
    """
    bound: Counter[str] = field(default_factory=Counter)
    written: Counter[str] = field(default_factory=Counter)
    keys: dict[str, Counter[str]] = field(default_factory=dict)
    unbounded: Counter[str] = field(default_factory=Counter)
    ownerless: Counter[str | _KindPart] = field(default_factory=Counter)
    ownerless_unbounded: int = 0
    unfollowed: int = 0

    def add(self, part: WrittenPart, sign: int, touched: set[str]) -> None:
        """
        Count *part* in, with *sign* one, or out, with *sign* minus one, and note in *touched* every
        name whose count crossed zero, and every watched name where a key written for no owner
        did, as the keys of each of them are answered with those keys.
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
        crossed = [counted(self.ownerless, item, sign) for item in _kind_parts(part.ownerless)]
        if part.ownerless_unbounded:
            self.ownerless_unbounded += sign
            crossed.append(self.ownerless_unbounded == 0 or self.ownerless_unbounded == sign)
        if any(crossed):
            touched.update(KEYED_WRITE_ROOTS)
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
            and self.ownerless == other.ownerless
            and self.ownerless_unbounded == other.ownerless_unbounded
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


def _move(counts: Counter[str], item: str, sign: int, touched: set[str], name: str | None = None) -> None:
    if counted(counts, item, sign):
        touched.add(item if name is None else name)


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
    composed: tuple[frozenset[str], Mapping[str, frozenset[str] | None], bool, KeyKind, bool]
    change: ScanChange
    recorded: bool


def _composed(counts: _Counts) -> tuple[frozenset[str], Mapping[str, frozenset[str] | None], bool, KeyKind, bool]:
    return (
        counts.names(),
        MappingProxyType(counts.keyed()),
        counts.unfollowed == 0,
        _kind_of(counts.ownerless),
        counts.ownerless_unbounded > 0,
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
    for name in bound_names(model):
        counts.bind(name, 1, touched)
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
        counts.bind(binding.name, 1, touched)
    for binding in report.dropped_bindings:
        counts.bind(binding.name, -1, touched)
    due = [unit for _, unit in reached(state.index, model, changed, INDEXED_KINDS) if unit in model.pieces]
    if due:
        aliases = _IntrinsicAliases(model, BindingRecords(records))
        for unit in due:
            part = written_part(model, aliases, model.pieces[unit])
            settle_every_standing(part.notes, model.unit_of)
            old = state.parts.get(unit)
            if old is not None:
                counts.add(old, -1, touched)
                state.index.drop((Holder.PART, unit), old.notes)
            state.parts[unit] = part
            state.index.take((Holder.PART, unit), part.notes)
            counts.add(part, 1, touched)
        if state.recorded:
            record_assumptions(model, (state.parts[unit] for unit in due))
    names, keys, followable, ownerless, ownerless_unbounded = state.composed
    if touched or followable != (counts.unfollowed == 0):
        state.composed = _composed(counts)
    new_names, new_keys, new_followable, new_ownerless, new_ownerless_unbounded = state.composed
    changed_names = {
        name for name in touched
        if (name in names) != (name in new_names)
        or keys.get(name, ()) != new_keys.get(name, ())
        or (ownerless, ownerless_unbounded) != (new_ownerless, new_ownerless_unbounded) and name in KEYED_WRITE_ROOTS
    }
    change = ScanChange(frozenset(changed_names), followable != new_followable)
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
        if part[:5] != other[:5]:
            return False
        if (part.notes or ReadNotes()) != (other.notes or ReadNotes()):
            return False
        if kept.recorded and not record.holds(other.assumed):
            return False
    return (
        kept.composed[:1] == fresh.composed[:1]
        and dict(kept.composed[1]) == dict(fresh.composed[1])
        and kept.composed[3:] == fresh.composed[3:]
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
    names, keys, followable, ownerless, ownerless_unbounded = state.composed
    aliases = _IntrinsicAliases(records.model, records)
    return IntrinsicWrites(names, dict(keys), aliases, followable, ownerless, ownerless_unbounded, state)
