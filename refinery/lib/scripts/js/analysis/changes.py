"""
What an update of a JavaScript state kept across edits changed, and where a reader of such states
stands in the reports of their updates. The states that report are the semantic model
(`refinery.lib.scripts.js.analysis.assembly.update_semantic_model`, `ModelChange`), the records of
its bindings (`refinery.lib.scripts.js.analysis.records.update_records`, `RecordChange`), the write
scan (`refinery.lib.scripts.js.analysis.writescan.update_scan`, `ScanChange`), the effect model
(`refinery.lib.scripts.js.analysis.summaries.update_kept_effects`, `EffectChange`), the control-flow
model (`refinery.lib.scripts.js.analysis.cfg.update_control_flow_model`, `FlowChange`) and the sites
of the built-ins check (`refinery.lib.scripts.js.analysis.tampering.update_tampering`,
`TamperingChange`), each named by the type of its reports. A reader of some of them stands at one
report of each (`Standing`) and reads what changed up to a later standing (`Standing.until`,
`Changed`) to find what it has to work out again.
"""
from __future__ import annotations

import enum

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, AbstractSet, Generic, Iterable, Mapping, TypeVar

from refinery.lib.scripts import Node

if TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.model import Binding, Scope

__all__ = [
    'At',
    'Changed',
    'EffectChange',
    'EffectFact',
    'Fact',
    'FlowChange',
    'ModelChange',
    'Nowhere',
    'Position',
    'ProgramFact',
    'Published',
    'RecordChange',
    'RecordGroup',
    'ReportChain',
    'RunFact',
    'ScanChange',
    'Standing',
    'TamperingChange',
    'TamperingFact',
    'Unknown',
]

_Item = TypeVar('_Item')
_Report = TypeVar('_Report', bound='ReportChain')


class ReportChain(Generic[_Report]):
    """
    The report of one update of a state kept across edits, which refers to the report of the
    update after it, *later*. The state holds the report of the update that made it what it is. A
    reader that holds the report of the version it read reads what changed since then (`since`) or
    up to the report of a later version (`until`), and a report is freed once no reader holds it or
    a report before it. The report of a state built from scratch names nothing, and starts a chain
    of its own.
    """
    later: _Report | None

    def since(self) -> _Report:
        """
        What every update after the one this report describes changed, as one report.
        """
        reports: list[_Report] = []
        report = self.later
        while report is not None:
            reports.append(report)
            report = report.later
        return self.folded(reports)

    def until(self, report: ReportChain) -> _Report | None:
        """
        What every update after the one this report describes changed, up to the one *report*
        describes, as one report; `None` where *report* is neither this report nor the report of a
        later update of the same state.
        """
        reports: list[_Report] = []
        cursor: ReportChain = self
        while cursor is not report:
            later = cursor.later
            if later is None:
                return None
            reports.append(later)
            cursor = later
        return self.folded(reports)

    @classmethod
    def folded(cls, reports: Iterable[_Report]) -> _Report:
        """
        What the updates *reports* describe, one after the other, changed, as one report.
        """
        raise NotImplementedError


class Published(enum.Flag):
    """
    A part of what a semantic model publishes of a binding (`ModelChange.published_bindings`):

    - *DECLARED*: what declares it: its kind, its declarations, those whose store lands in another
      binding, the copies Annex B makes of it and into it, and whether the call writes it before
      its scope runs, whether the host supplies it and whether it may be absent;
    - *READS*, *WRITES*, *INDEFINITE_WRITES* and *DYNAMIC_REFS*: its references of each kind;
    - *READ_AT_ALL*: whether it has a read at all;
    - *REACHED*: whether a reference captures it or reaches it through an object aliasing it,
      whether it is exported, and whether a call may reach it through an object it is handed;
    - *STORED*: that what one of its declarations or writes stores may be another than before
      where the lists name the same nodes: something was edited in the value, or a name in it now
      reaches another binding.
    """
    DECLARED = enum.auto()
    READS = enum.auto()
    WRITES = enum.auto()
    INDEFINITE_WRITES = enum.auto()
    DYNAMIC_REFS = enum.auto()
    READ_AT_ALL = enum.auto()
    REACHED = enum.auto()
    STORED = enum.auto()


class ProgramFact(enum.Enum):
    """
    A fact of a semantic model that reads the whole program: a field of
    `refinery.lib.scripts.js.analysis.model.ProgramLayers` or of
    `refinery.lib.scripts.js.analysis.model.ProgramFacts`, by its name.
    """
    ANNEX_B_COPIES = 'annex_b_copies'
    GLOBAL_OBJECT_HOLDERS = 'global_object_holders'
    GLOBAL_OBJECT_WIDE_HOLDERS = 'global_object_wide_holders'
    OBSERVED_HAND_OVER = 'observed_hand_over'
    DELETED_HOST_GLOBALS = 'deleted_host_globals'
    DIRECT_EVAL_SITES = 'direct_eval_sites'
    UNREAD_SOURCE_SITES = 'unread_source_sites'
    MODULE_MAY_BE_REENTERED = 'module_may_be_reentered'
    REFLECTION_SURFACES = 'reflection_surfaces'
    READ_AS_GLOBAL_CODE = 'read_as_global_code'
    WITH_STATEMENT = 'with_statement'
    IMPORT_DECLARATION = 'import_declaration'
    IMPORTS_CODE = 'imports_code'
    OPAQUE_GLOBAL_WRITES = 'opaque_global_writes'
    DISPATCH_SURFACE = 'dispatch_surface'
    SPELLS_CALLER = 'spells_caller'
    SPELLS_ARGUMENTS = 'spells_arguments'
    CONSTRUCTORS_ESCAPE = 'constructors_escape'
    CONSTRUCTS_UNSEEN = 'constructs_unseen'
    CODE_LOADS = 'code_loads'
    DECLARES_ONLY_FUNCTIONS = 'declares_only_functions'
    TRUSTED_ROOTS_WRITTEN = 'trusted_roots_written'
    INSTALLS = 'installs'
    GLOBAL_KEYS_READ = 'global_keys_read'
    TRUSTED_TEXT_SITES = 'trusted_text_sites'


class EffectFact(enum.Enum):
    """
    A fact of the effect model that reads the whole program, which the effect model combines from
    what the semantic model keeps of each unit and from what it reads of the program as a whole:
    whether the program leaves every trusted built-in alone (*INTRINSICS_PRISTINE*), whether it
    installs nothing a read or a store of a global name may run (*GLOBAL_PRISTINE*), and the keys it
    may install under (*INSTALL_KEYS*).
    """
    INTRINSICS_PRISTINE = 'intrinsics_pristine'
    GLOBAL_PRISTINE = 'global_pristine'
    INSTALL_KEYS = 'install_keys'


class RunFact(enum.Enum):
    """
    A fact of the state of one deobfuscation run, which no analysis keeps, since it changes while
    the tree stands: that the write scan follows every write on a built-in object as the run reads
    it (*FOLLOWED*) or does not (*UNFOLLOWED*), that it bounds the keys of every write it makes
    through a value no name leads to as the run reads it (*BOUNDED*) or does not (*UNBOUNDED*),
    and that the tree is the one the run settled
    (*SETTLED*) or is not (*UNSETTLED*), each the answer a question gave; that a fold was refused
    because the scan does not follow every write (*REFUSED*), and that a fold waits for the settled
    tree (*DEFERRED*), each told the run (`refinery.lib.scripts.js.analysis.judgments.RunRecords`).
    """
    FOLLOWED = 'followed'
    UNFOLLOWED = 'unfollowed'
    BOUNDED = 'bounded'
    UNBOUNDED = 'unbounded'
    SETTLED = 'settled'
    UNSETTLED = 'unsettled'
    REFUSED = 'refused'
    DEFERRED = 'deferred'


ASKED_OF_THE_RUN: tuple[tuple[RunFact, RunFact], ...] = (
    (RunFact.FOLLOWED, RunFact.UNFOLLOWED),
    (RunFact.BOUNDED, RunFact.UNBOUNDED),
    (RunFact.SETTLED, RunFact.UNSETTLED),
)
"""
The questions about the state of the run, each as the fact its answer yes notes and the fact its
answer no notes.
"""

TOLD_THE_RUN = frozenset({RunFact.REFUSED, RunFact.DEFERRED})
"""
The facts a computation tells the run.
"""


class TamperingFact(enum.Enum):
    """
    A fact of the built-ins check (`refinery.lib.scripts.js.analysis.tampering.TamperingModel`)
    about the sites of the whole program, the points at which a built-in may be replaced or code
    may run: whether the check vouches for no point, because the program holds what no ordering
    places or stores on the global object it cannot list (*UNPLACED*); whether the program holds
    two sites or more (*MANY_SITES*); and the sites themselves, each with the run evaluating it
    (*SITES*), of which how often a site is listed is no part.
    """
    UNPLACED = 'unplaced'
    MANY_SITES = 'many_sites'
    SITES = 'sites'


Fact = ProgramFact | EffectFact | RunFact | TamperingFact
"""
A fact a computation notes by its name: of the semantic model, of the effect model, of the state of
the deobfuscation run, or of the built-ins check.
"""


_NO_BINDINGS: Mapping = MappingProxyType({})


@dataclass(eq=False)
class ModelChange(ReportChain['ModelChange']):
    """
    What one update of a semantic model changed: the units whose pieces it built again
    (`rebuilt_units`), those it made a piece for that the model before had none of (`new_units`),
    those whose piece it dropped (`dropped_units`) and those whose references it looked up again
    without building them (`relooked_units`); the units that listed the units nested in them again
    (`relisted_units`), which hold the nearest unit above every edit, as the root of a function
    declaration whose name was edited; the units no edit reached whose root another node holds now
    (`reheld_units`), which it did not build again; the bindings whose published state changed,
    each with the parts that changed (`published_bindings`, `Published`), those it made and those it
    dropped; for each binding, the units whose record of its references changed in a group of
    references kept per unit (`moved_units`), and the bindings whose references through the global
    object handed on or the copies Annex B makes, judged as a whole, changed (`rejudged_bindings`);
    the scopes whose names changed; and the facts of the program that changed (`facts`). A binding
    that one update drops stays dropped: one that a later update makes of the same scope and name
    is another binding. The reports of the updates of a model form a chain (`ReportChain`).
    """
    rebuilt_units: frozenset[Node] = frozenset()
    new_units: frozenset[Node] = frozenset()
    dropped_units: frozenset[Node] = frozenset()
    relooked_units: frozenset[Node] = frozenset()
    relisted_units: frozenset[Node] = frozenset()
    reheld_units: frozenset[Node] = frozenset()
    published_bindings: Mapping[Binding, Published] = field(default_factory=lambda: _NO_BINDINGS)
    new_bindings: frozenset[Binding] = frozenset()
    dropped_bindings: frozenset[Binding] = frozenset()
    moved_units: Mapping[Binding, frozenset[Node]] = field(default_factory=lambda: _NO_BINDINGS)
    rejudged_bindings: frozenset[Binding] = frozenset()
    renamed_scopes: frozenset[Scope] = frozenset()
    facts: frozenset[ProgramFact] = frozenset()
    later: ModelChange | None = None

    @classmethod
    def folded(cls, reports: Iterable[ModelChange]) -> ModelChange:
        """
        What the updates *reports* describe changed, read in one pass over what each of them names
        (`_Combined`).
        """
        combined = _Combined()
        for report in reports:
            combined.follow(report)
        return combined.report()


class _Sequence(Generic[_Item]):
    """
    What a sequence of updates made, dropped and changed of some kind of item, to a reader of all
    of them, as the updates are followed one after the other (`follow`): what is made and then
    dropped is neither, what is dropped and then made again is changed, and what is made or dropped
    is not also changed.
    """

    def __init__(self):
        self.made: set[_Item] = set()
        self.dropped: set[_Item] = set()
        self.changed: set[_Item] = set()

    def follow(self, made: Iterable[_Item], dropped: Iterable[_Item], changed: Iterable[_Item]) -> None:
        """
        Follow an update that made, dropped and changed the given items.
        """
        for item in dropped:
            self.changed.discard(item)
            if item in self.made:
                self.made.discard(item)
            else:
                self.dropped.add(item)
        for item in made:
            if item in self.dropped:
                self.dropped.discard(item)
                self.changed.add(item)
            else:
                self.made.add(item)
        for item in changed:
            if item not in self.made:
                self.changed.add(item)


class _Combined:
    """
    What the updates of a sequence of reports changed, as the reports are followed one after the
    other (`follow`), each in one pass over what it names: the units and the bindings as a
    `_Sequence`, the parts of each binding whose published state changed united, and the units
    looked up again, the units listing their units again, the units held by another node, the units
    moving the references of each binding, the bindings judged again, the scopes renamed and the
    facts changed united, where a unit looked up again or held by another node is left to the other
    lists that name it, a unit listing again and dropped to the list of the units dropped, and a
    binding made or dropped to those lists.
    """

    def __init__(self):
        self.units: _Sequence[Node] = _Sequence()
        self.bindings: _Sequence[Binding] = _Sequence()
        self.parts: dict[Binding, Published] = {}
        self.relooked: set[Node] = set()
        self.relisted: set[Node] = set()
        self.reheld: set[Node] = set()
        self.moved: dict[Binding, set[Node]] = {}
        self.rejudged: set[Binding] = set()
        self.renamed: set[Scope] = set()
        self.facts: set[ProgramFact] = set()

    def follow(self, report: ModelChange) -> None:
        """
        Follow the update *report* describes.
        """
        self.units.follow(report.new_units, report.dropped_units, report.rebuilt_units)
        self.bindings.follow(report.new_bindings, report.dropped_bindings, report.published_bindings)
        parts = self.parts
        for binding, changed in report.published_bindings.items():
            parts[binding] = parts.get(binding, Published(0)) | changed
        moved = self.moved
        for binding, units in report.moved_units.items():
            moved.setdefault(binding, set()).update(units)
        self.relooked.update(report.relooked_units)
        self.relisted.update(report.relisted_units)
        self.reheld.update(report.reheld_units)
        self.rejudged.update(report.rejudged_bindings)
        self.renamed.update(report.renamed_scopes)
        self.facts.update(report.facts)

    def report(self) -> ModelChange:
        """
        What the updates followed changed, as one report.
        """
        units = self.units
        bindings = self.bindings
        parts = self.parts
        gone = bindings.made | bindings.dropped
        return ModelChange(
            rebuilt_units=frozenset(units.changed),
            new_units=frozenset(units.made),
            dropped_units=frozenset(units.dropped),
            relooked_units=frozenset(self.relooked - units.made - units.dropped - units.changed),
            relisted_units=frozenset(self.relisted - units.dropped),
            reheld_units=frozenset(self.reheld - units.made - units.dropped - units.changed),
            published_bindings=MappingProxyType({binding: parts[binding] for binding in bindings.changed}),
            new_bindings=frozenset(bindings.made),
            dropped_bindings=frozenset(bindings.dropped),
            moved_units=MappingProxyType({
                binding: frozenset(moving) for binding, moving in self.moved.items() if binding not in gone
            }),
            rejudged_bindings=frozenset(self.rejudged - gone),
            renamed_scopes=frozenset(self.renamed),
            facts=frozenset(self.facts),
        )


@dataclass(eq=False)
class EffectChange(ReportChain['EffectChange']):
    """
    What one update of a kept effect model
    (`refinery.lib.scripts.js.analysis.summaries.update_kept_effects`) changed: the runs whose
    summary changed or that it dropped (`runs`), the facts of the effect model that changed
    (`facts`), and the bindings whose set of runs that may write them changed (`writers`). The
    reports of the updates of an effect model form a chain (`ReportChain`).
    """
    runs: frozenset[Node] = frozenset()
    facts: frozenset[EffectFact] = frozenset()
    writers: frozenset[Binding] = frozenset()
    later: EffectChange | None = None

    @classmethod
    def folded(cls, reports: Iterable[EffectChange]) -> EffectChange:
        """
        The runs, the facts and the bindings any of *reports* names as changed.
        """
        runs: set[Node] = set()
        facts: set[EffectFact] = set()
        writers: set[Binding] = set()
        for report in reports:
            runs.update(report.runs)
            facts.update(report.facts)
            writers.update(report.writers)
        return EffectChange(frozenset(runs), frozenset(facts), frozenset(writers))


@dataclass(eq=False)
class ScanChange(ReportChain['ScanChange']):
    """
    What one update of a kept write scan (`refinery.lib.scripts.js.analysis.writescan.update_scan`)
    changed: the names that started or stopped being written or whose written keys changed
    (`names`), and whether the scan stopped or started to follow every write on a built-in object
    (`followable`). The reports of the updates of a scan form a chain (`ReportChain`).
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


class RecordGroup(enum.Flag):
    """
    A group of what a reader reads of a binding in the records of the bindings of a semantic model
    (`refinery.lib.scripts.js.analysis.records.BindingRecords`, `RecordChange`):

    - *RESOLUTION*: its kind and scope, what its references say of it
      (`refinery.lib.scripts.js.analysis.model.Binding.captured` and the like), whether it is read
      at all, and whether every read is the operand of a `delete`
      (`refinery.lib.scripts.js.analysis.records.ReferenceTest.ONLY_DELETED`);
    - *VALUES*: its declarations and writes, what they store and what the names in that reach, and
      whether a copy Annex B makes into it stores the function;
    - *OWNED*: the other tests over all its references
      (`refinery.lib.scripts.js.analysis.records.ReferenceTest`);
    - *NAMES*: the built-in names it may hold
      (`refinery.lib.scripts.js.analysis.records.BindingRecords.names_of`);
    - *UNATTRIBUTED*: whether it may hold a built-in object no name leads to
      (`refinery.lib.scripts.js.analysis.records.BindingRecords.may_hold_unattributed`);
    - *KEYS*: what a value it holds, and an element of a list it holds, may evaluate to as a key
      (`refinery.lib.scripts.js.analysis.records.BindingRecords.key_fact_of`);
    - *ONE_FUNCTION*: the one function holding every read of it and every site that stores into
      it, where one does
      (`refinery.lib.scripts.js.analysis.records.BindingRecords.one_function_holding`).
    """
    RESOLUTION = enum.auto()
    VALUES = enum.auto()
    OWNED = enum.auto()
    NAMES = enum.auto()
    UNATTRIBUTED = enum.auto()
    KEYS = enum.auto()
    ONE_FUNCTION = enum.auto()


_NO_GROUPS: Mapping = MappingProxyType({})


@dataclass(eq=False)
class RecordChange(ReportChain['RecordChange']):
    """
    What one update of the records of the bindings of a semantic model
    (`refinery.lib.scripts.js.analysis.records.update_records`) changed: for every binding, the
    groups of what a reader reads of it that changed (`groups`, `RecordGroup`), and the facts of the
    program that changed, which every reader of them reads (`facts`). The reports of the updates of
    the records form a chain (`ReportChain`).
    """
    groups: Mapping[Binding, RecordGroup] = field(default_factory=lambda: _NO_GROUPS)
    facts: frozenset[ProgramFact] = frozenset()
    later: RecordChange | None = None

    @classmethod
    def folded(cls, reports: Iterable[RecordChange]) -> RecordChange:
        """
        The groups of each binding and the facts that changed in any of *reports*.
        """
        groups: dict[Binding, RecordGroup] = {}
        facts: set[ProgramFact] = set()
        for report in reports:
            for binding, changed in report.groups.items():
                groups[binding] = groups.get(binding, RecordGroup(0)) | changed
            facts.update(report.facts)
        return RecordChange(MappingProxyType(groups), frozenset(facts))


@dataclass(eq=False)
class FlowChange(ReportChain['FlowChange']):
    """
    What one update of a kept control-flow model
    (`refinery.lib.scripts.js.analysis.cfg.update_control_flow_model`) changed: the owners whose
    graph it built again or dropped (`graphs`). The reports of the updates of a control-flow model
    form a chain (`ReportChain`).
    """
    graphs: frozenset[Node] = frozenset()
    later: FlowChange | None = None

    @classmethod
    def folded(cls, reports: Iterable[FlowChange]) -> FlowChange:
        """
        The owners any of *reports* names.
        """
        graphs: set[Node] = set()
        for report in reports:
            graphs.update(report.graphs)
        return FlowChange(frozenset(graphs))


@dataclass(eq=False)
class TamperingChange(ReportChain['TamperingChange']):
    """
    What the updates of the sites a built-ins check keeps across edits
    (`refinery.lib.scripts.js.analysis.tampering.update_tampering`) changed since the sites were
    last found: the facts of the check whose value differs from what they were then (`facts`). The
    first finding of the sites after one update or more makes the report and links it, complete
    (`refinery.lib.scripts.js.analysis.tampering.TamperingState.report`), so that until then the
    state holds the report of the finding before: a reader that names a fact of the check has the
    sites found before it reads the report. The reports of the findings form a chain
    (`ReportChain`).
    """
    facts: frozenset[TamperingFact] = frozenset()
    later: TamperingChange | None = None

    @classmethod
    def folded(cls, reports: Iterable[TamperingChange]) -> TamperingChange:
        """
        The facts any of *reports* names as changed.
        """
        facts: set[TamperingFact] = set()
        for report in reports:
            facts.update(report.facts)
        return TamperingChange(frozenset(facts))


EVERY_REPORT_CHAIN: frozenset[type[ReportChain]] = frozenset({
    ModelChange,
    RecordChange,
    ScanChange,
    EffectChange,
    FlowChange,
    TamperingChange,
})
"""
The kinds of report the states of a model cache chain: one per state kept across edits.
"""


@dataclass(frozen=True, eq=False)
class At:
    """
    Where a reader stands in the reports of a state it reads: at *report*, which is the report of
    the state as the tree stands where *current* holds, and the report of an earlier version of the
    tree otherwise. A reader at an earlier report reads every update after it all the same.
    """
    report: ReportChain
    current: bool = True


class Nowhere(enum.Enum):
    """
    Where a reader stands in the reports of a state it reads where there is nothing to stand at: no
    state is kept, or none that is the reader's to read.
    """
    NOTHING_TO_STAND_AT = 'nothing to stand at'


Position = At | Nowhere
"""
Where a reader stands in the reports of one state it reads (`Standing`).
"""


class Unknown(enum.Enum):
    """
    What changed in a state a reader reads where the reader cannot tell (`Standing.until`): anything
    the state holds may have.
    """
    UNKNOWN = 'unknown'


_Reads = AbstractSet[type[ReportChain]]
"""
The states a reader reads, each named by the type of its reports.
"""


def _named(states: Iterable[type[ReportChain]]) -> str:
    return ', '.join(sorted(state.__name__ for state in states)) or 'nothing'


class Standing:
    """
    Where a reader of states kept across edits stands in the reports of their updates: one position
    (`Position`) for each state the reader reads, named by the type of its reports. A state the
    reader does not read has no position, and a standing cannot be made that lacks a position for a
    state its reader reads or has one for a state it does not. What changed from one standing of a
    reader to a later one is `until`.
    """
    __slots__ = 'positions',

    positions: Mapping[type[ReportChain], Position]

    def __init__(self, reads: _Reads, positions: Mapping[type[ReportChain], Position]):
        if positions.keys() != reads:
            raise ValueError(F'a reader of {_named(reads)} cannot stand at positions in {_named(positions)}')
        self.positions = MappingProxyType(dict(positions))

    @classmethod
    def at(cls, reads: _Reads, *reports: ReportChain) -> Standing:
        """
        The standing of a reader of the states *reads* at *reports*, each the report of its state
        as the tree stands.
        """
        return cls(reads, {type(report): At(report) for report in reports})

    def until(self, later: Standing) -> Changed:
        """
        What changed in each state the reader reads from this standing to *later*, a standing of
        the same reader: the reports of the updates in between, as one report, or `Unknown.UNKNOWN`
        where either standing has nothing to stand at in the state, where the position of *later* is
        not the report of the state as the tree stands, or where the report stood at here does not
        lead to the one of *later*, since the state was built from scratch in between.
        """
        if later.positions.keys() != self.positions.keys():
            raise ValueError(F'a reader of {_named(self.positions)} reads no standing in {_named(later.positions)}')
        reports: dict[type[ReportChain], ReportChain | Unknown] = {}
        for state, position in self.positions.items():
            after = later.positions[state]
            between = None
            if isinstance(position, At) and isinstance(after, At) and after.current:
                between = position.report.until(after.report)
            reports[state] = Unknown.UNKNOWN if between is None else between
        return Changed(reports)


class Changed:
    """
    What changed in the states a reader reads from one standing of it to a later one
    (`Standing.until`), each named by the type of its reports: the reports of the updates in
    between, as one report, or `Unknown.UNKNOWN` where the reader cannot tell. What changed in a
    state the reader does not read is no question of the reader: asking it is refused.
    """
    __slots__ = '_reports',

    def __init__(self, reports: Mapping[type[ReportChain], ReportChain | Unknown]):
        self._reports = reports

    def of(self, state: type[_Report]) -> _Report | Unknown:
        """
        What changed in the state whose reports are of type *state*, which the reader reads:
        `LookupError` is raised where it does not.
        """
        report = self._reports.get(state)
        if report is None:
            raise LookupError(F'a reader of {_named(self._reports)} reads no reports of {state.__name__}')
        if isinstance(report, state):
            return report
        return Unknown.UNKNOWN

    def knows(self, *states: type[ReportChain]) -> bool:
        """
        Whether the reader can tell what changed in each of *states*, which it reads.
        """
        return all(self.of(state) is not Unknown.UNKNOWN for state in states)

    def known(self, state: type[_Report]) -> _Report:
        """
        What changed in the state whose reports are of type *state*, which the reader has to be
        able to tell: `LookupError` is raised where it cannot.
        """
        report = self.of(state)
        if isinstance(report, Unknown):
            raise LookupError(F'what changed in the state reporting {state.__name__} is not known')
        return report

    def including(self, report: ReportChain) -> Changed:
        """
        What changed, and what *report* names of a state the reader reads no reports of: what an
        update in progress found changed so far in the state it updates.
        """
        state = type(report)
        if state in self._reports:
            raise ValueError(F'what changed already holds a report of {state.__name__}')
        return Changed({**self._reports, state: report})
