"""
What an update of a JavaScript semantic model changed
(`refinery.lib.scripts.js.analysis.assembly.update_semantic_model`): the report a model derived
from the semantic model reads to find what it has to work out again.
"""
from __future__ import annotations

import enum

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Generic, Iterable, Mapping, TypeVar

from refinery.lib.scripts import Node

if TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.model import Binding, Scope

__all__ = [
    'EffectChange',
    'EffectFact',
    'ModelChange',
    'ProgramFact',
    'Published',
    'ReportChain',
    'RunFact',
    'ScanChange',
]

_Item = TypeVar('_Item')
_Report = TypeVar('_Report', bound='ReportChain')


class ReportChain(Generic[_Report]):
    """
    The report of one update of a state kept across edits, which refers to the report of the
    update after it, *later*. The state holds the report of the update that made it what it is. A
    reader that holds the report of the version it read reads what changed since then (`since`),
    and a report is freed once no reader holds it or a report before it. The report of a state
    built from scratch names nothing.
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
    OBSERVED_HAND_OVER = 'observed_hand_over'
    DELETED_HOST_GLOBALS = 'deleted_host_globals'
    DIRECT_EVAL_SITES = 'direct_eval_sites'
    UNREAD_SOURCE_SITES = 'unread_source_sites'
    MODULE_MAY_BE_REENTERED = 'module_may_be_reentered'
    REFLECTION_SURFACES = 'reflection_surfaces'
    READ_AS_GLOBAL_CODE = 'read_as_global_code'
    WITH_STATEMENT = 'with_statement'
    IMPORT_DECLARATION = 'import_declaration'
    OPAQUE_GLOBAL_WRITES = 'opaque_global_writes'
    DISPATCH_SURFACE = 'dispatch_surface'
    SPELLS_CALLER = 'spells_caller'
    CONSTRUCTORS_ESCAPE = 'constructors_escape'
    CONSTRUCTS_UNSEEN = 'constructs_unseen'
    CODE_LOADS = 'code_loads'
    DECLARES_ONLY_FUNCTIONS = 'declares_only_functions'
    TRUSTED_ROOTS_WRITTEN = 'trusted_roots_written'
    INSTALLS = 'installs'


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
    it (*FOLLOWED*) or does not (*UNFOLLOWED*), and that the tree is the one the run settled
    (*SETTLED*) or is not (*UNSETTLED*), each the answer a question gave; that a fold was refused
    because the scan does not follow every write (*REFUSED*), and that a fold waits for the settled
    tree (*DEFERRED*), each told the run (`refinery.lib.scripts.js.analysis.judgments.RunRecords`).
    """
    FOLLOWED = 'followed'
    UNFOLLOWED = 'unfollowed'
    SETTLED = 'settled'
    UNSETTLED = 'unsettled'
    REFUSED = 'refused'
    DEFERRED = 'deferred'


_NO_BINDINGS: Mapping = MappingProxyType({})


@dataclass(eq=False)
class ModelChange(ReportChain['ModelChange']):
    """
    What one update of a semantic model changed: the units whose pieces it built again
    (`rebuilt_units`), those it made a piece for that the model before had none of (`new_units`),
    those whose piece it dropped (`dropped_units`) and those whose references it looked up again
    without building them (`relooked_units`); the units that listed the units nested in them again
    (`relisted_units`), which hold the nearest unit above every edit, as the root of a function
    declaration whose name was edited; the bindings whose published state changed, each with
    the parts that changed (`published_bindings`, `Published`), those it made and those it dropped;
    for each binding, the units whose record of its references changed in a group of references
    kept per unit (`moved_units`), and the bindings whose references through the global object
    handed on or the copies Annex B makes, judged as a whole, changed (`rejudged_bindings`); the
    scopes whose names changed; and the facts of the program that changed (`facts`). A binding that
    one update drops stays dropped: one that a later update makes of the same scope and name is
    another binding. The reports of the updates of a model form a chain (`ReportChain`).
    """
    rebuilt_units: frozenset[Node] = frozenset()
    new_units: frozenset[Node] = frozenset()
    dropped_units: frozenset[Node] = frozenset()
    relooked_units: frozenset[Node] = frozenset()
    relisted_units: frozenset[Node] = frozenset()
    published_bindings: Mapping[Binding, Published] = field(default_factory=lambda: _NO_BINDINGS)
    new_bindings: frozenset[Binding] = frozenset()
    dropped_bindings: frozenset[Binding] = frozenset()
    moved_units: Mapping[Binding, frozenset[Node]] = field(default_factory=lambda: _NO_BINDINGS)
    rejudged_bindings: frozenset[Binding] = frozenset()
    renamed_scopes: frozenset[Scope] = frozenset()
    facts: frozenset[ProgramFact] = frozenset()
    later: ModelChange | None = None

    def then(self, after: ModelChange) -> ModelChange:
        """
        This report and *after*, the report of a later update, as one report of what both changed.
        """
        return self.folded((self, after))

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
    looked up again, the units listing their units again, the units moving the references of each
    binding, the bindings judged again, the scopes renamed and the facts changed united, where a
    unit looked up again is left to the other lists that name it, a unit listing again and dropped
    to the list of the units dropped, and a binding made or dropped to those lists.
    """

    def __init__(self):
        self.units: _Sequence[Node] = _Sequence()
        self.bindings: _Sequence[Binding] = _Sequence()
        self.parts: dict[Binding, Published] = {}
        self.relooked: set[Node] = set()
        self.relisted: set[Node] = set()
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
    summary changed or that it dropped (`runs`), and the facts of the effect model that changed
    (`facts`). The reports of the updates of an effect model form a chain (`ReportChain`).
    """
    runs: frozenset[Node] = frozenset()
    facts: frozenset[EffectFact] = frozenset()
    later: EffectChange | None = None

    @classmethod
    def folded(cls, reports: Iterable[EffectChange]) -> EffectChange:
        """
        The runs and the facts any of *reports* names as changed.
        """
        runs: set[Node] = set()
        facts: set[EffectFact] = set()
        for report in reports:
            runs.update(report.runs)
            facts.update(report.facts)
        return EffectChange(frozenset(runs), frozenset(facts))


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
