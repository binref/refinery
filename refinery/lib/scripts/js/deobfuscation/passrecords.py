"""
The records the JavaScript deobfuscator keeps of the runs of its passes
(`refinery.lib.scripts.pipeline.PassRecords`), with the tree they ran on
(`refinery.lib.scripts.kept_results`). A run of a pass that changed nothing leaves a record: at this
version of the tree, under these answers about the state of the run, the pass has nothing to do.
While the record stands, the pass is not run: not in a later round of its group, a later run of the
group, a later pipeline run of the same call, or a later call over the same tree.

A run of a pass reads the tree, the options of the call and the kind of file, the state of the run,
and what passes keep beside a model (`refinery.lib.scripts.js.analysis.cache.ModelCache.beside`).
The records are kept per pass, per options and per kind of file, and a run is computed with notes of
the state of the run (`refinery.lib.scripts.js.analysis.reads.noting_the_run`), in which the
questions about the state of the run note the answers they gave
(`refinery.lib.scripts.js.analysis.judgments.RunRecords`): whether the write scan follows every
write, and whether the tree is the one the run settled. A record stands where the tree is at the
version it was made at and each of these questions its run asked would be answered as it was. The
answer to the first is decided at a version by whether the run assumes that the writes the scan does
not follow write nothing, and that is what the record holds of it. What the run told the run of the
deobfuscation, that a fold was refused because the scan does not follow every write or that a fold
waits for the settled tree, is told again for every run a record spares.

A pass that changes the tree and promises to need no second run after its own change
(`refinery.lib.scripts.Transformer.self_converging`) leaves a record at the version it left, where
it asked and told the state of the run nothing. A pass that raised leaves no record, and neither
does a run that moved the version of the tree without reporting a change: it never looked at the
tree it left. What a pass reads of the tree as the call found it is read before the first pass the
call runs, which is before the first edit of the call: a call that runs no pass reads nothing of it.

A pass that looks at one unit at a time (`refinery.lib.scripts.js.deobfuscation.unitpass`) is given
its looks before it runs (`refinery.lib.scripts.unitpass.Looks`). Each look is computed with notes
of its own, in which a read beyond what the pass declares is noted; the notes of the looks at one
unit in one sweep are one, and what a run reads outside every look, every look read. The records
keep the notes of the last look at each unit, taken by what they name, and those of the run outside
its looks, held as the run of the program as a whole (`refinery.lib.scripts.js.analysis.reach`),
and stand at the reports of the model, and for a pass that asks an analysis of the records of its
bindings, the write scan, the effect model and the control-flow model, of the tree the last sweep
of the pass started on (`refinery.lib.scripts.js.analysis.changes.Standing`). The cache brings the
scan, the effect model and the control-flow model up to date for that only where the notes name
something of them, and the records stand at the reports the tree keeps otherwise
(`refinery.lib.scripts.js.analysis.cache.ModelCache.standing`). A sweep looks at the units due
when it starts:

- the units the model reports built again, made, or listing their units again, which hold the
  nearest unit above every edit, and for a pass that asks an analysis the units the model looked up
  again;
- for a pass that reads the units nested in its unit, every unit around one of those, and for one
  that reads the units around its unit, every unit nested in one of those;
- the units whose notes name something that changed, which for a pass that declares kinds of fact
  of the bindings its code names includes every unit naming a binding that changed in such a kind;
- the units whose look got an answer about the state of the run that it would not get now;
- every unit whose notes name something of a state whose change the records cannot tell, as one
  built from scratch since they stood at its reports;
- every unit, where the pass has no notes under the model the cache serves or its last run raised,
  or where what a run read outside its looks changed.

The first sweep is worked out before the run; where the run edits the tree before it, it looks at
the units those edits reached as well, and at none they removed. A pass that promises to need no
second run after its own change stands at the reports of the tree it left. A pass that asks for its
due units while it holds its models, a look at a unit the model lists that is not due in its sweep,
and a look of a pass that declares it asks no analysis that asks one, are refused
(`UnitPassRefused`). What a look told the run is told again at the end of
every run that did not look at its unit. The observer of a run is called apart from it
(`JsPassRecords.observing`), so that what it reads is no read of the pass.

Where `JsPassRecords.keeping_looks` is cleared, a call keeps nothing of what the runs of unit passes
left in earlier calls, so that the last call of a deobfuscation that calls until a call changes
nothing looks at every unit once more.
"""
from __future__ import annotations

import contextlib

from collections import Counter
from dataclasses import dataclass, field
from typing import AbstractSet, Callable, ClassVar, Generator, Hashable, NamedTuple, Sequence

from refinery.lib.scripts import (
    Node,
    Transformer,
    attached_since,
    canonical,
    held_children,
    kept_results,
    tree_root,
    tree_version,
)
from refinery.lib.scripts.analysis.units import UnitTree, UnitWalk
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.changes import (
    ASKED_OF_THE_RUN,
    EVERY_REPORT_CHAIN,
    TOLD_THE_RUN,
    Changed,
    ModelChange,
    RecordChange,
    ReportChain,
    RunFact,
    Standing,
    Unknown,
)
from refinery.lib.scripts.js.analysis.model import SemanticModel
from refinery.lib.scripts.js.analysis.reach import (
    Holder,
    NoteIndex,
    holders,
    reached,
    readers_of_the_code_of,
)
from refinery.lib.scripts.js.analysis.reads import (
    ReadKind,
    ReadNotes,
    apart,
    computing,
    noting_outside_the_looks,
    noting_the_run,
    settle_every_standing,
)
from refinery.lib.scripts.js.deobfuscation.admission import KeptPurity
from refinery.lib.scripts.js.deobfuscation.unitpass import Look, UnitTransformer
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.pipeline import PassRecords
from refinery.lib.scripts.unitpass import Reach

_ASKED_WHAT_THE_RUN_ASSUMES = frozenset({
    RunFact.BOUNDED,
    RunFact.FOLLOWED,
    RunFact.UNBOUNDED,
    RunFact.UNFOLLOWED,
})
"""
The facts a run notes where it asked a question whose answer the assumption that every write the
scan does not follow writes nothing decides: whether the scan follows every write, and whether it
bounds the keys of every write through a value no name leads to.
"""

__all__ = [
    'JsPassRecords',
    'PassRecordDisagrees',
    'UnitPassRefused',
]


class PassRecordDisagrees(RuntimeError):
    """
    Raised under `JsPassRecords.check` where a run of a pass disagrees with its record, or changes
    the program without moving the version of the tree, or where a run of a unit pass that spares
    units leaves another program, or the run told something else, than a run that spares none.
    """


class UnitPassRefused(RuntimeError):
    """
    Raised where a unit pass asks for its due units while it holds its models, where it looks at a
    unit the model lists that is not due in its sweep, or where a look of a unit pass that declares
    it asks no analysis asks one.
    """


class _State(NamedTuple):
    """
    What a record is read against: the *version* of the tree, whether the run assumes that the
    writes the scan does not follow write nothing (*assuming*), and whether the tree is the one the
    run settled (*settled*).
    """
    version: int
    assuming: bool
    settled: bool


class _Entry(NamedTuple):
    """
    What one run of a pass left at *version* of the tree: whether the run assumed that the writes
    the scan does not follow write nothing (*assuming*), where it asked whether the scan follows
    every write or bounds the keys of every write through a value no name leads to
    (`_ASKED_WHAT_THE_RUN_ASSUMES`), and whether the tree was settled (*settled*), where it asked
    that, each `None` where it did not ask; and whether it told the run that a fold was refused
    because the scan does not follow every write (*refused*) or that a fold waits for the settled
    tree (*deferred*).
    """
    version: int
    assuming: bool | None
    settled: bool | None
    refused: bool
    deferred: bool

    @classmethod
    def of(cls, state: _State, facts: AbstractSet[object]) -> _Entry:
        """
        The entry of a run that ended in *state* and noted the facts *facts*.
        """
        return cls(
            state.version,
            state.assuming if facts & _ASKED_WHAT_THE_RUN_ASSUMES else None,
            state.settled if RunFact.SETTLED in facts or RunFact.UNSETTLED in facts else None,
            RunFact.REFUSED in facts,
            RunFact.DEFERRED in facts,
        )

    @property
    def silent(self) -> bool:
        """
        Whether the run asked and told the state of the run nothing.
        """
        return self.assuming is None and self.settled is None and not self.refused and not self.deferred

    def stands(self, state: _State) -> bool:
        """
        Whether a run of the pass in *state* would repeat the run that left this entry.
        """
        return (
            self.version == state.version
            and self.assuming in (None, state.assuming)
            and self.settled in (None, state.settled)
        )


class _Layout(NamedTuple):
    """
    What every node of a tree holds, read off its fields (`refinery.lib.scripts.held_children`): for
    each node in the order of a walk, the identities of the nodes it holds (*holds*). The nodes
    themselves are kept as well (*nodes*), so that none of them can be freed while a pass runs and
    lend its identity to a node the pass builds.
    """
    nodes: tuple[Node, ...]
    holds: tuple[tuple[int, ...], ...]

    @classmethod
    def of(cls, root: Node) -> _Layout:
        """
        The layout of the tree at *root*.
        """
        nodes: list[Node] = []
        holds: list[tuple[int, ...]] = []
        stack = [root]
        while stack:
            node = stack.pop()
            children = held_children(node)
            nodes.append(node)
            holds.append(tuple(map(id, children)))
            stack.extend(children)
        return cls(tuple(nodes), tuple(holds))


_LOOKING: frozenset[type[ReportChain]] = frozenset({ModelChange})
"""
The states the records of a pass that asks no analysis read the reports of; one that asks reads
those of every state (`refinery.lib.scripts.js.analysis.changes.EVERY_REPORT_CHAIN`).
"""


def _asks_an_analysis(notes: ReadNotes) -> bool:
    """
    Whether *notes* note a read of anything but the state of the run.
    """
    flat = notes.flattened()
    return bool(
        flat.whole
        or flat.units
        or any(True for _ in flat.reads())
        or any(not isinstance(fact, RunFact) for fact in flat.facts)
    )


class _Looked:
    """
    What the looks of one unit pass left with the tree, under the semantic model *model*: the notes
    of the last look at each unit (*notes*) and what the last run read outside every look
    (*outside*), taken by what they name in one index (*index*), the first each held as the part of
    its unit, the second as the run of the program as a whole; and where the pass stands in the
    reports of the states it reads (*standing*), and in the answers the tree keeps for every
    function (*purity*, `refinery.lib.scripts.js.deobfuscation.admission.KeptPurity.position`).
    """

    def __init__(self, model: SemanticModel, standing: Standing):
        self.model = model
        self.root = model.root
        self.standing = standing
        self.index = NoteIndex()
        self.notes: dict[Node, ReadNotes] = {}
        self.outside: ReadNotes | None = None
        self.purity: tuple[KeptPurity, int] | None = None

    def keep(self, unit: Node, notes: ReadNotes) -> None:
        """
        Hold *notes* as those of the last look at *unit*.
        """
        self.forget(unit)
        self.notes[unit] = notes
        self.index.take((Holder.PART, unit), notes)

    def forget(self, unit: Node) -> None:
        """
        Hold no notes of a look at *unit*.
        """
        self.index.drop((Holder.PART, unit), self.notes.pop(unit, None))

    def keep_outside(self, notes: ReadNotes | None) -> None:
        """
        Hold *notes* as what the last run read outside every look.
        """
        owner = (Holder.LAST_STEP, self.root)
        self.index.drop(owner, self.outside)
        self.outside = notes
        self.index.take(owner, notes)

    def told(self, fact: RunFact) -> set[Node]:
        """
        The units whose last look told the run the fact *fact*.
        """
        return {unit for holder, unit in self.index.owners_of(holders(self.index.facts.get(fact))) if holder is Holder.PART}


@dataclass(eq=False)
class _Kept:
    """
    What the records keep with the tree under one options and kind of file: the entries of the runs
    of each pass (*entries*), and what the looks of each unit pass left (*looked*).
    """
    entries: dict[type[Transformer], list[_Entry]] = field(default_factory=dict)
    looked: dict[type[Transformer], _Looked] = field(default_factory=dict)

    def forget_the_looks(self) -> None:
        """
        Keep nothing of the runs of the passes that look at one unit at a time: neither what their
        looks left nor the entries of their runs.
        """
        self.looked.clear()
        for transformer in [transformer for transformer in self.entries if issubclass(transformer, UnitTransformer)]:
            del self.entries[transformer]


class _LookBlocks:
    """
    The blocks the looks of one run of the unit pass *transformer* are computed in
    (`refinery.lib.scripts.js.analysis.reads.computing`), each under the semantic model the sweep it
    belongs to started under, with the notes of its unit for that sweep, which leave out, once they
    are kept, the reads of the kinds the pass declares of the bindings the code of the unit
    references: the records find the unit by those
    (`refinery.lib.scripts.js.analysis.reach.reached`). A unit the model does not list, such as one
    of a program the pass parsed apart, is looked at in no block.
    """

    def __init__(self, models: ModelCache, transformer: type[UnitTransformer]):
        self._models = models
        self._transformer = transformer
        self._model: SemanticModel | None = None
        self._tree: UnitTree | None = None
        self._fresh: dict[Node, ReadNotes] = {}
        self._looked_at: set[Node] = set()
        self._due_now: set[Node] = set()

    def _sweeping(self, due: Sequence[Node]) -> Sequence[Node]:
        """
        Hold *due* as the units the sweep starting now looks at, with the units a walk of it passes
        through (`refinery.lib.scripts.analysis.units.UnitWalk`), which it looks at where they are
        still due, and give it back.
        """
        self._due_now = set(due)
        if isinstance(due, UnitWalk):
            self._due_now.update(due.through)
        return due

    def still_due(self, unit: Node, renewing: bool) -> bool:
        """
        Whether the sweep looks at *unit* when its turn comes: every one.
        """
        return True

    def _units_of_another_program(self, program: Node) -> Sequence[Node] | None:
        """
        Every unit of *program*, in the order of looks, where it is not the tree the records serve.
        """
        if program is self._models.root:
            return None
        transformer = self._transformer
        return transformer.in_its_order(UnitTree.of(program, transformer.units))

    @contextlib.contextmanager
    def looking(self, unit: Node) -> Generator[None, None, None]:
        model = self._model
        tree = self._tree
        if model is None or tree is None:
            if tree_root(unit) is not self._models.root:
                yield
                return
            raise RuntimeError(F'{self._transformer.__name__} looks at a unit before it asked which are due')
        if not tree.knows(unit):
            yield
            return
        if unit not in self._due_now:
            raise UnitPassRefused(F'{self._transformer.__name__} looks at a {type(unit).__name__} that is not due')
        notes = self._fresh.get(unit)
        if notes is None:
            notes = self._fresh[unit] = ReadNotes()
        self._looked_at.add(unit)
        transformer = self._transformer
        with computing(Look(model, transformer.reach, transformer.nested_stops), unit, notes, transformer.kinds):
            yield


class _Looks(_LookBlocks):
    """
    The looks of one run of a unit pass under the records it keeps with the tree (`_Kept`): which
    units are due when a sweep starts (`due`), and the block of each look (`looking`). The units of
    the first sweep are worked out before the run (`prepare`), and whether any unit is spared then
    is `spares`; where the run edited the tree before its first sweep, that sweep also looks at the
    units the edits reached, and at none they removed.
    """

    def __init__(self, models: ModelCache, kept: _Kept, transformer: type[UnitTransformer]):
        super().__init__(models, transformer)
        self._kept = kept
        self._looked: _Looked | None = None
        self._first: Sequence[Node] | None = None
        self._first_reading: set[Node] = set()
        self._first_at = 0
        self._swept_at = 0
        self._spared = False
        self._reading: set[Node] = set()
        self._through: frozenset[Node] = frozenset()
        self._epoch = 0
        self._changed: dict[int, bool] = {}
        self._placed: dict[int, bool] = {}
        self._changed_at = -1
        self.spares = False

    def prepare(self) -> None:
        """
        Work out the units due in the first sweep of the run.
        """
        self._first, self._first_reading = self._due()
        self._first_at = tree_version(self._models.root)
        self.spares = self._looked is not None and self._spared

    def _sweeping_with(self, due: Sequence[Node], reading: set[Node]) -> Sequence[Node]:
        """
        Hold *due* as the units the sweep starting now looks at, *reading* as those of them due
        only because their last looks read the code of a unit due, and give it back.
        """
        self._epoch = tree_version(self._models.root)
        self._changed_at = -1
        self._reading = reading
        self._through = due.through if isinstance(due, UnitWalk) else frozenset()
        return self._sweeping(due)

    def still_due(self, unit: Node, renewing: bool) -> bool:
        """
        Whether the sweep looks at *unit* when its turn comes. A unit due only because its last look
        read the code of a unit due (`_closed`) is, and so is a unit a walk of the sweep passes
        through, only where an edit of the sweep changed its own code
        (`refinery.lib.scripts.analysis.units.UnitTree.changed_since`), or, for such a reader, the
        code that look read: the units it looked at and the bodies it walked, of its notes and of
        the notes they took; for a pass reading the units nested in its unit, any code at or below
        its root. Where the models the pass decides on were renewed in the sweep, or will be before
        its next decision (*renewing*), or the tree moved where it holds none, every such unit is
        due: a renewal may show a fact its look read. Every other unit is due. The answer is the
        records' own bookkeeping, worked out apart from the look in progress.
        """
        reading = unit in self._reading
        if not reading and unit not in self._through:
            return True
        if renewing:
            return True
        with apart():
            return self._renewed() or self._changed_since_the_sweep_began(unit) or reading and self._read_changed(unit)

    def _renewed(self) -> bool:
        """
        Whether the models the pass decides on are others than the sweep started with: renewed in
        the sweep where it holds them, and any model of the tree as it stands otherwise, once the
        tree moved.
        """
        models = self._models
        if models.pinning and models.holding:
            return models.described != self._epoch
        return tree_version(models.root) != self._epoch

    def _read_changed(self, unit: Node) -> bool:
        """
        Whether an edit of the sweep changed what the last look at *unit* read of the code of the
        program.
        """
        looked = self._looked
        notes = None if looked is None else looked.notes.get(unit)
        if notes is None:
            return True
        flat = notes.flattened()
        if flat.whole:
            return True
        if any(self._changed_since_the_sweep_began(read) for read in flat.units):
            return True
        epoch = self._epoch
        placed = self._placed
        return any(tree_version(body) > epoch or not attached_since(body, epoch, placed) for body in flat.bodies)

    def _changed_since_the_sweep_began(self, unit: Node) -> bool:
        """
        Whether an edit since the sweep began changed *unit*
        (`refinery.lib.scripts.analysis.units.UnitTree.changed_since`), or, for a pass reading the
        units nested in its unit, any code at or below its root. The answers hold until the tree
        moves again.
        """
        root = self._models.root
        if (version := tree_version(root)) != self._changed_at:
            self._changed_at = version
            self._changed.clear()
            self._placed.clear()
        if (known := self._changed.get(id(unit))) is not None:
            return known
        epoch = self._epoch
        tree = self._tree
        if Reach.NESTED in self._transformer.reach and tree_version(unit) > epoch:
            changed = True
        elif tree is None or not tree.knows(unit):
            changed = tree_version(unit) > epoch or not attached_since(unit, epoch, self._placed)
        else:
            changed = tree.changed_since(unit, epoch, self._placed)
        self._changed[id(unit)] = changed
        return changed

    def stand_after_the_trial(self) -> None:
        """
        Stand at the reports of the tree a trial of the run gave back
        (`refinery.lib.scripts.js.analysis.cache.ModelCache.trial`), which is the tree the first
        sweep was worked out for: what the trial changed and undid is no edit of that tree.
        """
        looked = self._looked
        if looked is None:
            return
        looked.standing = self._now(looked.index)
        self._first_at = tree_version(self._models.root)

    def due(self, program: Node) -> Sequence[Node]:
        if (units := self._units_of_another_program(program)) is not None:
            return units
        first, self._first = self._first, None
        if first is not None and tree_version(self._models.root) == self._first_at:
            return self._sweeping_with(first, self._first_reading)
        if self._models.pinning:
            raise UnitPassRefused(F'{self._transformer.__name__} asks which units are due while it holds its models')
        later, reading = self._due()
        if first is None:
            return self._sweeping_with(later, reading)
        tree = self._tree
        assert tree is not None
        known = {unit for unit in (*first, *later) if tree.knows(unit)}
        definite = {unit for unit in first if unit not in self._first_reading}
        definite.update(unit for unit in later if unit not in reading)
        due = self._transformer.in_its_order(tree, known)
        return self._sweeping_with(due, self._readers_left(known - definite, due))

    def finish(self, outside: ReadNotes) -> None:
        """
        Keep the notes of the looks of the last sweep, and *outside*, what the run read outside
        every look, and tell the run again what the last look at each unit the run did not look at
        told it (`tell_again`). Where the run ended under another semantic model than the one its
        last sweep started under, the notes are kept as well, and the next run looks at every unit.
        Where the run left the tree as its last sweep found it, the pass stands at the reports of
        the states as they now stand: the looks of that sweep may have built a state the sweep
        found unbuilt, and they read it as it stands now.
        """
        looked = self._looked
        if looked is None:
            return
        model = self._models.model_without_the_scan
        self._fold(looked, model)
        if outside and not self._transformer.asks and _asks_an_analysis(outside):
            raise UnitPassRefused(F'{self._transformer.__name__} declares that it asks no analysis, and its run did')
        settle_every_standing(outside, model.unit_as_read)
        looked.keep_outside(outside or None)
        if tree_version(self._models.root) == self._swept_at:
            looked.standing = self._now(looked.index)
        if looked.purity is None and (purity := KeptPurity.kept(self._models)) is not None:
            looked.purity = (purity, 1)
        self.tell_again()

    def tell_again(self) -> None:
        """
        Tell the run what the last look at a unit the run did not look at told it.
        """
        looked = self._looked
        if looked is None:
            return
        records = self._models.records
        if (refusals := records.refusals) is not None and looked.told(RunFact.REFUSED) - self._looked_at:
            refusals.note()
        if (settlement := records.settlement) is not None and looked.told(RunFact.DEFERRED) - self._looked_at:
            settlement.defer(tree_version(self._models.root))

    def stand_at_the_tree_left(self) -> None:
        """
        Stand at the reports of the tree as the run left it, for a pass that needs no second run
        after its own change, and hold no notes of the units the run removed, which no later report
        names.
        """
        looked = self._looked
        if looked is None:
            return
        now = self._now(looked.index)
        report = looked.standing.until(now).of(ModelChange)
        if not isinstance(report, Unknown):
            for unit in report.dropped_units:
                looked.forget(unit)
        looked.standing = now

    def run_facts(self) -> set[RunFact]:
        """
        The facts of the state of the run that the notes kept of every look, and of the run outside
        its looks, name.
        """
        looked = self._looked
        if looked is None:
            return set()
        return {fact for fact in looked.index.facts if isinstance(fact, RunFact)}

    def told(self) -> dict[Node, frozenset[RunFact]]:
        """
        For every unit whose last look told the run something, what it told.
        """
        looked = self._looked
        if looked is None:
            return {}
        found: dict[Node, set[RunFact]] = {}
        for fact in TOLD_THE_RUN:
            for unit in looked.told(fact):
                found.setdefault(unit, set()).add(fact)
        return {unit: frozenset(facts) for unit, facts in found.items()}

    def _now(self, index: NoteIndex | None) -> Standing:
        """
        Where the pass stands in the reports of the states it reads as the tree now stands, for
        looks whose notes are held in *index*: the cache brings a state up to date only where the
        notes name something of it (`refinery.lib.scripts.js.analysis.cache.ModelCache.standing`).
        """
        models = self._models
        if not self._transformer.asks:
            return models.standing(_LOOKING, frozenset())
        return models.standing(EVERY_REPORT_CHAIN, frozenset() if index is None else index.states_named())

    def _due(self) -> tuple[Sequence[Node], set[Node]]:
        """
        The units due now, in the order of looks, with those of them due only because their last
        looks read the code of a unit due, which a sweep looks at where they are still due
        (`still_due`).
        """
        models = self._models
        transformer = self._transformer
        model = self._model = models.model_without_the_scan
        held = self._kept.looked.get(transformer)
        if held is not None and held.model is model:
            self._fold(held, model)
        else:
            held = None
        now = self._now(None if held is None else held.index)
        due: set[Node] | None = None
        if held is not None:
            changed = held.standing.until(now)
            known = (ModelChange, RecordChange) if transformer.asks else (ModelChange,)
            if changed.knows(*known):
                due = self._reached(held, model, changed)
        if held is None or due is None:
            self._fresh = {}
            held = self._kept.looked[transformer] = _Looked(model, now)
        looked = held
        looked.standing = now
        self._stand_in_the_answers(looked)
        self._looked = looked
        self._swept_at = tree_version(models.root)
        tree = self._tree = model.units
        self._spared = due is not None
        if due is None:
            return transformer.in_its_order(tree), set()
        closed, reading = self._closed(due, model, looked.index)
        order = transformer.in_its_order(tree, closed)
        return order, self._readers_left(reading, order)

    def _readers_left(self, reading: set[Node], due: Sequence[Node]) -> set[Node]:
        """
        The units of *reading* a sweep of *due* looks at only where they are still due: for a pass
        that walks, none whose last look read the code of a unit nested in it that the walk looks
        at or passes through, as the walk reaches that unit inside the look at the reader, after the
        code before it and before the code after it, and the look at that unit may change it.
        """
        looked = self._looked
        if not reading or looked is None or not isinstance(due, UnitWalk):
            return reading
        listed = set(due)
        return {unit for unit in reading if not _reads_a_unit_due_nested_in_it(unit, looked.notes.get(unit), due, listed)}

    def _fold(self, looked: _Looked, model: SemanticModel) -> None:
        """
        Keep in *looked* the notes of the looks of the sweep before, each unit's once: they leave
        out the reads of the kinds the pass declares of the bindings the code of the unit references
        under *model*, by which the records find the unit.
        """
        fresh, self._fresh = self._fresh, {}
        transformer = self._transformer
        kinds = transformer.kinds
        for unit, notes in fresh.items():
            if kinds and notes.bindings:
                notes.leave_out(model._bindings_referenced_in(unit), kinds)
            if not notes:
                looked.forget(unit)
                continue
            if not transformer.asks and _asks_an_analysis(notes):
                raise UnitPassRefused(F'{transformer.__name__} declares that it asks no analysis, and a look of it did')
            settle_every_standing(notes, model.unit_as_read)
            looked.keep(unit, notes)

    def _reached(self, looked: _Looked, model: SemanticModel, changed: Changed) -> set[Node] | None:
        since = changed.known(ModelChange)
        for unit in since.dropped_units:
            looked.forget(unit)
        due: set[Node] = {*since.rebuilt_units, *since.new_units, *since.relisted_units, *since.reheld_units}
        transformer = self._transformer
        if transformer.asks:
            for holder, unit in reached(looked.index, model, changed, transformer.kinds):
                if holder is not Holder.PART:
                    return None
                due.add(unit)
        answered = self._answered_otherwise(looked)
        if answered is None:
            return None
        admitted = self._admitted_otherwise(looked)
        if admitted is None:
            return None
        return due | answered | admitted

    def _answered_otherwise(self, looked: _Looked) -> set[Node] | None:
        """
        The units whose last look got an answer about the state of the run that it would not get
        now (`refinery.lib.scripts.js.analysis.cache.ModelCache.answers_yes`), or `None` where the
        run outside its looks got one.
        """
        index = looked.index
        found: set[Node] = set()
        for yes, no in ASKED_OF_THE_RUN:
            if yes not in index.facts and no not in index.facts:
                continue
            other = no if self._models.answers_yes(yes) else yes
            for holder, unit in index.owners_of(holders(index.facts.get(other))):
                if holder is not Holder.PART:
                    return None
                found.add(unit)
        return found

    def _admitted_otherwise(self, looked: _Looked) -> set[Node] | None:
        """
        The units whose last look took whether a call of a function may be run where the answers
        the tree keeps for every function, brought up to the tree as it stands
        (`refinery.lib.scripts.js.deobfuscation.admission.KeptPurity`), changed that answer since
        the pass stood at them, or every unit whose last look took one where those are other
        answers than the ones the looks took; `None` where the run outside its looks took one.
        """
        index = looked.index
        admitted = index.subjects[ReadKind.ADMITTED]
        if not admitted:
            return set()
        purity = KeptPurity.brought_up_to_date(self._models)
        stood = looked.purity
        functions = admitted.keys() if stood is None or stood[0] is not purity else purity.changed_since(stood[1])
        found: set[Node] = set()
        for function in functions:
            for holder, unit in index.owners_of(holders(admitted.get(function))):
                if holder is not Holder.PART:
                    return None
                found.add(unit)
        return found

    def _stand_in_the_answers(self, looked: _Looked) -> None:
        """
        Stand where the answers the tree keeps for every function stand
        (`refinery.lib.scripts.js.deobfuscation.admission.KeptPurity.position`), where it keeps any.
        """
        purity = KeptPurity.kept(self._models)
        looked.purity = None if purity is None else (purity, purity.position)

    def _closed(self, due: set[Node], model: SemanticModel, index: NoteIndex) -> tuple[set[Node], set[Node]]:
        """
        The units *due* the tree lists, with every unit whose look reads one of them: for a pass
        reading the units nested in its unit, each unit around one that holds it through units of
        none of the kinds the pass leaves to their own looks, the unit due included
        (`refinery.lib.scripts.unitpass.UnitTransformer.nested_stops`); for a pass reading the units
        around its unit, every unit nested in one. The look at a unit due may change its code before
        the run comes to a decision that read it, as a run looking at every unit does, so the units
        reading the code of a unit due are due as well, and so on: every unit whose last look read
        it, whose notes in *index* say so (`readers_of_the_code_of`), and, for a pass reading the
        units nested in its unit, the units around it as above. A unit nested in one of these the
        run looks at before it. Answers these units, and those of them due only for reading the code
        of a unit due, which a sweep looks at only where they are still due (`still_due`).
        """
        tree = model.units
        known = {unit for unit in due if tree.knows(unit)}
        closed = set(known)
        closed |= self._units_around_reading(known, tree, closed)
        if Reach.AROUND in self._transformer.reach:
            pending = list(known)
            while pending:
                for inner in tree.nested_in(pending.pop()):
                    if inner not in closed:
                        closed.add(inner)
                        pending.append(inner)
        reading: set[Node] = set()
        fresh = set(closed)
        while fresh:
            fresh = {
                unit for holder, unit in index.owners_of(readers_of_the_code_of(index, fresh))
                if holder is Holder.PART and unit not in closed and tree.knows(unit)
            }
            closed |= fresh
            fresh |= self._units_around_reading(fresh, tree, closed)
            closed |= fresh
            reading |= fresh
        return closed, reading

    def _units_around_reading(self, units: set[Node], tree: UnitTree, closed: set[Node]) -> set[Node]:
        """
        For a pass reading the units nested in its unit, each unit outside *closed* around one of
        *units* that holds it through units of none of the kinds the pass leaves to their own looks.
        """
        found: set[Node] = set()
        if Reach.NESTED not in self._transformer.reach:
            return found
        stops = self._transformer.nested_stops
        for unit in units:
            cursor = unit
            while (
                not isinstance(cursor, stops)
                and (holder := tree.holding(cursor)) is not None
                and holder not in closed
                and holder not in found
            ):
                found.add(holder)
                cursor = holder
        return found


def _reads_a_unit_due_nested_in_it(reader: Node, notes: ReadNotes | None, walk: UnitWalk, due: set[Node]) -> bool:
    """
    Whether the last look at *reader*, with *notes*, read the code of a unit nested in *reader* at
    any depth, as *walk* nests them, that the walk looks at or passes through, which a look after a
    renewal may change: a unit of *due* or one the walk passes through that it looked at, or one at
    or below a function whose body it walked, which is *reader* or one around it, or one nested in
    it that is due or holds a unit due.
    """
    if not walk.leading_to(reader):
        return False
    if notes is None:
        return True
    flat = notes.flattened()
    through = walk.through
    if any((unit in due or unit in through) and walk.holds(reader, unit) for unit in flat.units):
        return True
    for body in flat.bodies:
        if body is reader or walk.holds(body, reader):
            return True
        if walk.holds(reader, body) and (body in due or walk.leading_to(body)):
            return True
    return False


class _EveryLook(_LookBlocks):
    """
    The looks of a run of a unit pass that spares no unit and keeps nothing with the tree: what the
    check compares a run that spares units with (`JsPassRecords.check`). Every sweep looks at every
    unit, and the notes of the last look at each unit tell what it told the run.
    """

    def __init__(self, models: ModelCache, transformer: type[UnitTransformer]):
        super().__init__(models, transformer)
        self._last: dict[Node, ReadNotes] = {}

    def due(self, program: Node) -> Sequence[Node]:
        if (units := self._units_of_another_program(program)) is not None:
            return units
        self._last.update(self._fresh)
        self._fresh = {}
        model = self._model = self._models.model_without_the_scan
        tree = self._tree = model.units
        return self._sweeping(self._transformer.in_its_order(tree))

    def told(self) -> dict[Node, frozenset[RunFact]]:
        """
        For every unit whose last look told the run something, what it told.
        """
        self._last.update(self._fresh)
        self._fresh = {}
        found: dict[Node, frozenset[RunFact]] = {}
        for unit, notes in self._last.items():
            if facts := TOLD_THE_RUN & notes.every_fact():
                found[unit] = frozenset(facts)
        return found


class _Outcome(NamedTuple):
    """
    What a run of a unit pass left: the program (*program*, `refinery.lib.scripts.canonical`) and
    its text (*text*), what the last look at each unit told the run (*told*), and what the run as a
    whole was left told (*run*): whether a fold was refused because the scan does not follow every
    write, and whether the run waits on the tree, where the run made no edit, or that it made one.
    The units the tree listed before the run are *listed*; the exception a run raised is *raised*.
    """
    program: Hashable
    text: str
    told: dict[Node, frozenset[RunFact]]
    run: tuple[bool, bool]
    listed: frozenset[Node] = frozenset()
    raised: Exception | None = None


class JsPassRecords(PassRecords):
    """
    The records of the passes of one call of `refinery.lib.scripts.js.deobfuscation.deobfuscate`
    over the tree the cache *models* serves, under its options, kind of file and the keys earlier
    rounds of the call revealed. The call reads what its passes need of the tree as the call found
    it through *read_input*, before the first pass it runs.
    """

    #: When set, a pass whose record stands is run anyway, with every value a pass keeps beside a
    #: model dropped first, and the run raises `PassRecordDisagrees` where the pass changes the tree
    #: or asks or tells the state of the run something else than the record holds; every run that
    #: changes which node holds which without moving the version of the tree raises as well. A field
    #: written in place that holds no node is not seen here. A run of a unit pass that spares units
    #: in its first sweep is made first by a second object of the pass that spares none, whose run
    #: is then undone (`refinery.lib.scripts.js.analysis.cache.ModelCache.trial`), and the run
    #: raises where it leaves another program, the last look at a unit told the run something else,
    #: the looks at the units the run made told it something else, the run is left told something
    #: else, or the run that spares none raised. The test suite sets it.
    check: ClassVar[bool] = False

    #: When cleared, a call keeps nothing of what the runs of a pass that looks at one unit at a
    #: time left in earlier calls: each such pass is run in the call, and its first sweep looks at
    #: every unit. The records of the other passes stand as when it is set, since each of their
    #: runs looks at the whole program, and within the call a unit pass spares units as it does
    #: when it is set. A call leaves the same program either way; where it does not, the records
    #: of a unit pass missed an edit.
    keeping_looks: ClassVar[bool] = True

    def __init__(self, models: ModelCache, read_input: Callable[[], None] | None = None):
        self._models = models
        self._read_input = read_input
        kept: dict[object, _Kept] = kept_results(models.root).setdefault(JsPassRecords, {})
        key = (models.options, models.file_kind, models.model_options.known_keys)
        if (held := kept.get(key)) is None:
            held = kept[key] = _Kept()
        elif not self.keeping_looks:
            held.forget_the_looks()
        self._kept = held

    def _state(self) -> _State:
        models = self._models
        version = tree_version(models.root)
        settlement = models.records.settlement
        return _State(version, models.assuming, settlement is not None and settlement.settled(version))

    def _standing(self, transformer: type[Transformer]) -> _Entry | None:
        state = self._state()
        for entry in self._kept.entries.get(transformer, ()):
            if entry.stands(state):
                return entry
        return None

    def idle(self, transformer: type[Transformer]) -> bool:
        if self.check:
            return False
        if (entry := self._standing(transformer)) is None:
            return False
        records = self._models.records
        if entry.refused and records.refusals is not None:
            records.refusals.note()
        if entry.deferred and records.settlement is not None:
            records.settlement.defer(entry.version)
        return True

    def observing(self) -> contextlib.AbstractContextManager[object]:
        """
        The block the observer of a run is called in: apart from the run
        (`refinery.lib.scripts.js.analysis.reads.apart`), so that what the observer reads is no read
        of the pass.
        """
        return apart()

    def run(
        self,
        transformer: type[Transformer],
        make: Callable[[], Transformer],
        visit: Callable[[Transformer], bool],
    ) -> bool:
        if (read_input := self._read_input) is not None:
            self._read_input = None
            read_input()
        models = self._models
        root = models.root
        kept = self._kept
        subject = make()
        looks: _Looks | None = None
        sparing_none: _Outcome | None = None
        try:
            if isinstance(subject, UnitTransformer):
                looks = _Looks(models, kept, type(subject))
                looks.prepare()
                if self.check and looks.spares:
                    sparing_none = self._run_sparing_none(type(subject), make)
                    looks.stand_after_the_trial()
                subject.looks = looks
            version = tree_version(root)
            layout: _Layout | None = None
            standing = None
            if self.check:
                if (standing := self._standing(transformer)) is not None:
                    models.forget_beside()
                layout = _Layout.of(root)
            notes = ReadNotes()
            with noting_the_run(notes) if looks is None else noting_outside_the_looks(notes):
                changed = visit(subject)
            if looks is not None:
                looks.finish(notes)
        except BaseException:
            kept.looked.pop(transformer, None)
            raise
        state = self._state()
        facts: set[object] = set(notes.every_fact())
        if looks is not None:
            facts.update(looks.run_facts())
        entry = _Entry.of(state, facts)
        if layout is not None:
            self._check(transformer, standing, entry, changed, version, layout)
        if sparing_none is not None and looks is not None:
            self._compare(transformer, sparing_none, self._outcome(looks.told(), version))
        if changed:
            if transformer.self_converging and entry.silent:
                kept.entries[transformer] = [entry]
                if looks is not None:
                    looks.stand_at_the_tree_left()
            else:
                kept.entries.pop(transformer, None)
            return True
        if state.version != version:
            kept.entries.pop(transformer, None)
            return False
        held = [earlier for earlier in kept.entries.get(transformer, ()) if earlier.version == version]
        if entry not in held:
            held.append(entry)
        kept.entries[transformer] = held
        return False

    def _outcome(self, told: dict[Node, frozenset[RunFact]], start: int) -> _Outcome:
        models = self._models
        root = models.root
        records = models.records
        version = tree_version(root)
        refused = records.refusals is not None and records.refusals.refused
        waits = version != start or records.settlement is not None and records.settlement.waits_on(version)
        return _Outcome(canonical(root), JsSynthesizer().convert(root), told, (refused, waits))

    def _run_sparing_none(self, transformer: type[UnitTransformer], make: Callable[[], Transformer]) -> _Outcome:
        """
        Run a second object of *transformer*, made by *make*, that spares no unit, and undo the run
        (`refinery.lib.scripts.js.analysis.cache.ModelCache.trial`): what it left is the outcome a
        run that spares units has to leave. An exception of that run is part of its outcome, which
        the comparison reports, and does not leave the trial.
        """
        models = self._models
        root = models.root
        start = tree_version(root)
        listed = frozenset(models.model_without_the_scan.units.units)
        probe = make()
        looks = _EveryLook(models, transformer)
        if not isinstance(probe, UnitTransformer):
            raise TypeError(F'{transformer.__name__} made an object that looks at no unit')
        probe.looks = looks
        with models.trial():
            try:
                with noting_outside_the_looks(ReadNotes()):
                    probe.visit(root)
            except Exception as error:
                return _Outcome(None, '', {}, (False, False), listed, error)
            return self._outcome(looks.told(), start)._replace(listed=listed)

    def _compare(self, transformer: type[Transformer], sparing_none: _Outcome, sparing: _Outcome) -> None:
        name = transformer.__name__
        if (raised := sparing_none.raised) is not None:
            raise PassRecordDisagrees(
                F'{name} raised {type(raised).__name__} sparing none and nothing sparing units: {raised}'
            ) from raised
        if sparing.program != sparing_none.program:
            raise PassRecordDisagrees(
                F'{name} left another program sparing units than sparing none:'
                F' {sparing.text[:400]!r} against {sparing_none.text[:400]!r}'
            )
        if sparing.run != sparing_none.run:
            raise PassRecordDisagrees(
                F'{name} left the run told something else sparing units than sparing none, whether a fold'
                F' was refused and whether the run waits on the tree or edited it: {sparing.run} against {sparing_none.run}'
            )
        units = self._models.model_without_the_scan.units
        listed = sparing_none.listed
        for unit in {*sparing.told, *sparing_none.told}:
            if unit in listed and units.knows(unit) and sparing.told.get(unit) != sparing_none.told.get(unit):
                raise PassRecordDisagrees(
                    F'{name} holds that the look at a {type(unit).__name__} told the run something else than'
                    F' a look at it sparing none told: {sparing.told.get(unit)} against {sparing_none.told.get(unit)}'
                )
        made = Counter(facts for unit, facts in sparing.told.items() if unit not in listed)
        made_sparing_none = Counter(facts for unit, facts in sparing_none.told.items() if unit not in listed)
        if made != made_sparing_none:
            raise PassRecordDisagrees(
                F'{name} holds that the looks at the units its run made told the run something else than the'
                F' looks at the units a run sparing none made told: {dict(made)} against {dict(made_sparing_none)}'
            )

    def _check(
        self,
        transformer: type[Transformer],
        standing: _Entry | None,
        entry: _Entry,
        changed: bool,
        version: int,
        layout: _Layout,
    ) -> None:
        name = transformer.__name__
        if entry.version == version and _Layout.of(self._models.root).holds != layout.holds:
            raise PassRecordDisagrees(F'{name} changed the program without moving the version of the tree')
        if standing is None:
            return
        if changed or entry.version != version:
            raise PassRecordDisagrees(F'{name} changed a tree its record says it has nothing to do in')
        if entry != standing:
            raise PassRecordDisagrees(
                F'{name} asked or told the state of the run something else than its record holds:'
                F' {entry} against {standing}'
            )
