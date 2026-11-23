"""
The records a JavaScript semantic model keeps of its bindings beside the model
(`refinery.lib.scripts.js.analysis.model.SemanticModel`): what no reader can take from a binding
itself, kept across edits. These are the built-in names a binding may hold through other bindings
(`BindingRecords.names_of`), the tests over every reference of a binding that a reader asked
(`BindingRecords.holds`, `ReferenceTest`), and whether each copy Annex B makes stores the function
its declaration declares. An update of the records reads what the updates of the model changed
(`refinery.lib.scripts.js.analysis.changes.ModelChange`) and reports, for every binding, which
group of what a reader reads of it changed (`RecordChange`, `RecordGroup`).
"""
from __future__ import annotations

import enum

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import AbstractSet, Callable, Iterable, Iterator, Mapping

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.components import strongly_connected_components
from refinery.lib.scripts.js.analysis.changes import ModelChange, ProgramFact, Published
from refinery.lib.scripts.js.analysis.intrinsics import (
    PURE_INTRINSIC_ROOTS,
    SPECIES_KEYS,
    binding_value_roots,
)
from refinery.lib.scripts.js.analysis.model import (
    AnnexBCopy,
    Binding,
    ContainerRole,
    ReferenceNode,
    SemanticModel,
    _UseList,
    container_reference_role,
    is_delete_operand,
    is_member_write_target,
)
from refinery.lib.scripts.js.keys import key_may_be
from refinery.lib.scripts.js.model import JsFunctionDeclaration, JsMemberExpression
from refinery.lib.scripts.modelcache import ChangeSet

__all__ = [
    'BindingRecords',
    'RecordChange',
    'RecordGroup',
    'RecordState',
    'ReferenceTest',
    'build_records',
    'records_agree',
    'update_records',
]


class RecordGroup(enum.Flag):
    """
    A group of what a reader reads of a binding (`RecordChange`):

    - *RESOLUTION*: its kind and scope, what its references say of it
      (`refinery.lib.scripts.js.analysis.model.Binding.captured` and the like), whether it is read
      at all, and whether every read is the operand of a `delete` (`ReferenceTest.ONLY_DELETED`);
    - *VALUES*: its declarations and writes, what they store and what the names in that reach, the
      built-in names it may hold, and whether a copy Annex B makes into it stores the function;
    - *OWNED*: the other tests over all its references (`ReferenceTest`).
    """
    RESOLUTION = enum.auto()
    VALUES = enum.auto()
    OWNED = enum.auto()


_RESOLUTION_PARTS = Published.DECLARED | Published.REACHED | Published.READ_AT_ALL

_VALUE_PARTS = (
    Published.DECLARED
    | Published.WRITES
    | Published.INDEFINITE_WRITES
    | Published.DYNAMIC_REFS
    | Published.STORED
)

_CONTAINED = frozenset({
    ContainerRole.MEMBER_READ,
    ContainerRole.MEMBER_WRITE,
    ContainerRole.VERDICT_READ,
})


class ReferenceTest(enum.Enum):
    """
    A test over the references of a binding, which holds where none of them fails it:

    - *ONLY_DELETED*: every read of the binding is the operand of a `delete`
      (`refinery.lib.scripts.js.analysis.model.is_delete_operand`), so none reads its value;
    - *CONTAINED*: every reference keeps the container the binding holds where it is
      (`refinery.lib.scripts.js.analysis.model.container_reference_role`): it reads or writes a
      member of it, or reads the value whole for a verdict;
    - *SPECIES_UNWRITTEN*: no reference writes, on the container the binding holds, a property that
      decides what an allocating `Array.prototype` method returns
      (`refinery.lib.scripts.js.analysis.intrinsics.SPECIES_KEYS`); a key not known may be one.
    """
    ONLY_DELETED = 'only_deleted'
    CONTAINED = 'contained'
    SPECIES_UNWRITTEN = 'species_unwritten'

    @property
    def group(self) -> RecordGroup:
        """
        The group of what a reader reads of a binding the test belongs to.
        """
        return RecordGroup.RESOLUTION if self is ReferenceTest.ONLY_DELETED else RecordGroup.OWNED

    def ranges_over(self, kind: _UseList) -> bool:
        """
        Whether the test reads the references of a binding that land in the list *kind*: the reads
        alone for *ONLY_DELETED*, the reads and the writes for the others.
        """
        if self is ReferenceTest.ONLY_DELETED:
            return kind is _UseList.READS
        return kind is _UseList.READS or kind is _UseList.WRITES

    def fails(self, reference: ReferenceNode) -> bool:
        """
        Whether *reference* fails the test.
        """
        if self is ReferenceTest.ONLY_DELETED:
            return not is_delete_operand(reference)
        if self is ReferenceTest.CONTAINED:
            return container_reference_role(reference) not in _CONTAINED
        parent = reference.parent
        return (
            isinstance(parent, JsMemberExpression)
            and parent.object is reference
            and is_member_write_target(parent)
            and key_may_be(parent, SPECIES_KEYS)
        )


_Failing = tuple[ReferenceNode, Node | None]
"""
A reference that fails a test (`ReferenceTest`), with the unit whose code records it, or `None`
where it is judged as a whole (`refinery.lib.scripts.js.analysis.model.SemanticModel`).
"""

_NO_NAMES: frozenset[str] = frozenset()

_NO_GROUPS: Mapping[Binding, RecordGroup] = MappingProxyType({})

_NO_HOLDERS: frozenset[Binding] = frozenset()


@dataclass(eq=False)
class RecordChange:
    """
    What one update of the records of a model changed: for every binding, the groups of what a
    reader reads of it that changed (`groups`, `RecordGroup`), and the facts of the program that
    changed, which every reader of them reads (`facts`). The records hold the report of the update
    that made them what they are, and each report refers to the report of the update after it,
    *later*; a reader holding the report of the version it read reads what changed since then
    (`since`). The report of records built from scratch names nothing.
    """
    groups: Mapping[Binding, RecordGroup] = field(default_factory=lambda: _NO_GROUPS)
    facts: frozenset[ProgramFact] = frozenset()
    later: RecordChange | None = None

    def since(self) -> RecordChange:
        """
        What every update after the one this report describes changed, as one report.
        """
        groups: dict[Binding, RecordGroup] = {}
        facts: set[ProgramFact] = set()
        report = self.later
        while report is not None:
            for binding, changed in report.groups.items():
                groups[binding] = groups.get(binding, RecordGroup(0)) | changed
            facts.update(report.facts)
            report = report.later
        return RecordChange(MappingProxyType(groups), frozenset(facts))


@dataclass(eq=False)
class RecordState:
    """
    The records of the bindings of *model*, kept across its updates (`update_records`), as of the
    report of the update of the model they stand at (*report*):

    - *names*: the built-in names each binding may hold (`BindingRecords.names_of`), where any;
    - *sources*: the bindings each binding holds, whose names it holds too, where any;
    - *holders*: the bindings holding each binding, where any;
    - *tests*: for every binding and test a reader asked (`ReferenceTest`), a reference failing the
      test, or `None` where none does;
    - *copies*: for every copy Annex B makes, taken by what it copies, whether it stores the
      function its declaration declares
      (`refinery.lib.scripts.js.analysis.model.SemanticModel.copy_stores_the_function`);
    - *change*: the report of the update that made the records what they are (`RecordChange`).
    """
    model: SemanticModel
    report: ModelChange
    names: dict[Binding, frozenset[str]]
    sources: dict[Binding, tuple[Binding, ...]]
    holders: dict[Binding, tuple[Binding, ...]]
    tests: dict[tuple[Binding, ReferenceTest], _Failing | None]
    copies: dict[tuple, bool]
    change: RecordChange


class BindingRecords:
    """
    The records of the bindings of a semantic model a cache serves
    (`refinery.lib.scripts.js.analysis.cache.ModelCache.binding_records`), read off their kept state
    (`RecordState`).
    """

    def __init__(self, state: RecordState):
        self._state = state

    @property
    def model(self) -> SemanticModel:
        """
        The semantic model the records are kept for.
        """
        return self._state.model

    @property
    def change(self) -> RecordChange:
        """
        The report of the update that made the records what they are.
        """
        return self._state.change

    def names_of(self, binding: Binding) -> frozenset[str]:
        """
        Every built-in name a value of *binding* may denote: the names its declarations and its
        writes spell (`refinery.lib.scripts.js.analysis.intrinsics.binding_value_roots`), and those
        of every binding whose name they spell, through chains of any length and through cycles.
        """
        return self._state.names.get(binding, _NO_NAMES)

    def holds(self, binding: Binding, test: ReferenceTest) -> bool:
        """
        Whether no reference of *binding* fails *test*. The answer is kept and follows the edits
        from then on.
        """
        state = self._state
        key = (binding, test)
        if key not in state.tests:
            state.tests[key] = _failing(state.model, binding, test, None, True)
        return state.tests[key] is None


def _every_binding(model: SemanticModel) -> Iterator[Binding]:
    pending = [model.root_scope]
    while pending:
        scope = pending.pop()
        yield from scope.bindings.values()
        pending.extend(scope.children)


def _sources_of(model: SemanticModel, binding: Binding) -> tuple[frozenset[str], tuple[Binding, ...]]:
    """
    The names a value of *binding* denotes directly, and the bindings of the names it holds. A root
    spelled as a pure intrinsic denotes it even where a local of that name exists, and a root that
    resolves to no binding is a free global denoting itself.
    """
    names: set[str] = set()
    sources: dict[Binding, None] = {}
    for root in binding_value_roots(model, binding):
        if root.name in PURE_INTRINSIC_ROOTS:
            names.add(root.name)
        elif (source := model.resolve(root)) is None:
            names.add(root.name)
        else:
            sources[source] = None
    return frozenset(names), tuple(sources)


def _rehold(
    holders: dict[Binding, tuple[Binding, ...]],
    released: Mapping[Binding, AbstractSet[Binding]],
    held: Mapping[Binding, list[Binding]],
) -> None:
    """
    Take out of the bindings *holders* keeps as holding each binding those *released* names for
    it, and add those *held* names for it after the others. The holders of each binding are listed
    again once, however many of them leave or join.
    """
    for source in released.keys() | held.keys():
        gone = released.get(source, _NO_HOLDERS)
        kept = [holder for holder in holders.get(source, ()) if holder not in gone]
        kept.extend(held.get(source, ()))
        if kept:
            holders[source] = tuple(kept)
        else:
            holders.pop(source, None)


def _answer_names(
    state: RecordState,
    bindings: Iterable[Binding],
    direct: Mapping[Binding, frozenset[str]],
) -> dict[Binding, frozenset[str]]:
    """
    The names of each of *bindings*, every one of which has its sources in *state* and the names it
    denotes directly in *direct*, answered from nothing: the bindings are split into strongly
    connected components along their sources, each answered after every one it reaches, from the
    names its members denote directly and those of the bindings outside it they hold. The answer of
    a source outside *bindings* is the one *state* holds.
    """
    asked = set(bindings)
    sources = state.sources
    answers: dict[Binding, frozenset[str]] = {}

    def inside(binding: Binding) -> list[Binding]:
        return [source for source in sources.get(binding, ()) if source in asked]

    for component in strongly_connected_components(asked, inside):
        members = set(component)
        found: set[str] = set()
        for member in component:
            found.update(direct[member])
            for source in sources.get(member, ()):
                if source in members:
                    continue
                found.update(answers[source] if source in asked else state.names.get(source, _NO_NAMES))
        answer = frozenset(found)
        for member in component:
            answers[member] = answer
    return answers


def _failing(
    model: SemanticModel,
    binding: Binding,
    test: ReferenceTest,
    units: Iterable[Node] | None,
    judged: bool,
) -> _Failing | None:
    """
    A reference of *binding* that fails *test*, or `None` where none does: among the references the
    code of each of *units* records, or of every unit where *units* is `None`, and among those
    judged as a whole where *judged*.
    """
    for unit in model._units_referencing(binding) if units is None else units:
        for kind, reference in model._references_in(unit, binding):
            if test.ranges_over(kind) and test.fails(reference):
                return reference, unit
    if judged:
        for kind, reference in model._judged_references(binding):
            if test.ranges_over(kind) and test.fails(reference):
                return reference, None
    return None


def _copy_key(copy: AnnexBCopy) -> tuple[JsFunctionDeclaration, Binding, Binding, bool]:
    return copy.declaration, copy.block, copy.var, copy.conditional


def _copy_answers(model: SemanticModel) -> dict[tuple, bool]:
    return {_copy_key(copy): model.copy_stores_the_function(copy) for copy in model._layers.annex_b_copies}


def build_records(model: SemanticModel) -> RecordState:
    """
    The records of the bindings of *model*, built from scratch: the names of every binding and the
    answer of every copy Annex B makes. No test is asked yet.
    """
    state = RecordState(model, model.change, {}, {}, {}, {}, _copy_answers(model), RecordChange())
    bindings = list(_every_binding(model))
    direct: dict[Binding, frozenset[str]] = {}
    held: dict[Binding, list[Binding]] = {}
    for binding in bindings:
        names, sources = _sources_of(model, binding)
        direct[binding] = names
        if sources:
            state.sources[binding] = sources
            for source in sources:
                held.setdefault(source, []).append(binding)
    _rehold(state.holders, {}, held)
    for binding, names in _answer_names(state, bindings, direct).items():
        if names:
            state.names[binding] = names
    return state


def update_records(state: RecordState, changes: ChangeSet) -> RecordState:
    """
    Make *state* the records of its model as the model now stands, from the reports of the updates
    of the model since the one the records stand at (*changes* names the edits those followed):

    - a binding the model dropped is forgotten;
    - the names are answered again for every binding whose values changed, a binding made among
      them, and for every binding holding one of these, from nothing;
    - every copy Annex B makes is answered again;
    - a test a reader asked is checked again where a reference of the binding moved, stands in a
      unit built again, or is judged as a whole and changed: a failing reference elsewhere still
      fails; otherwise the references that moved are tested, and all of them where the one that
      failed is among those and none of them fails.

    The groups of what a reader reads that changed, for each binding, and the facts of the program
    that changed are reported (`RecordChange`).
    """
    model = state.model
    report = state.report.since()
    groups: dict[Binding, RecordGroup] = {}

    def note(binding: Binding, group: RecordGroup) -> None:
        groups[binding] = groups.get(binding, RecordGroup(0)) | group

    for binding, parts in report.published_bindings.items():
        group = RecordGroup(0)
        if parts & _RESOLUTION_PARTS:
            group |= RecordGroup.RESOLUTION
        if parts & _VALUE_PARTS:
            group |= RecordGroup.VALUES
        if group:
            note(binding, group)
    dropped = report.dropped_bindings
    released: dict[Binding, set[Binding]] = {}
    for binding in dropped:
        state.names.pop(binding, None)
        state.holders.pop(binding, None)
        for source in state.sources.pop(binding, ()):
            released.setdefault(source, set()).add(binding)
    _rehold(state.holders, released, {})
    _update_names(state, report, note)
    copies = _copy_answers(model)
    for key, stores in copies.items():
        if state.copies.get(key, stores) != stores:
            note(key[2], RecordGroup.VALUES)
    state.copies = copies
    _update_tests(state, report, note)
    change = RecordChange(MappingProxyType(groups), report.facts)
    state.change.later = change
    state.change = change
    state.report = model.change
    return state


def _update_names(state: RecordState, report: ModelChange, note: Callable[[Binding, RecordGroup], None]) -> None:
    """
    Answer again the names of every binding whose values changed or that the model made, and of
    every binding holding one of these, and note the values of each binding whose names changed.
    """
    model = state.model
    changed = [binding for binding, parts in report.published_bindings.items() if parts & _VALUE_PARTS]
    changed.extend(report.new_bindings)
    direct: dict[Binding, frozenset[str]] = {}
    released: dict[Binding, set[Binding]] = {}
    held: dict[Binding, list[Binding]] = {}
    for binding in changed:
        names, sources = _sources_of(model, binding)
        direct[binding] = names
        for source in state.sources.pop(binding, ()):
            released.setdefault(source, set()).add(binding)
        if sources:
            state.sources[binding] = sources
            for source in sources:
                held.setdefault(source, []).append(binding)
    _rehold(state.holders, released, held)
    asked = set(changed)
    pending = list(changed)
    while pending:
        for holder in state.holders.get(pending.pop(), ()):
            if holder not in asked:
                asked.add(holder)
                pending.append(holder)
                direct[holder] = _sources_of(model, holder)[0]
    for binding, names in _answer_names(state, asked, direct).items():
        if names != state.names.get(binding, _NO_NAMES):
            note(binding, RecordGroup.VALUES)
        if names:
            state.names[binding] = names
        else:
            state.names.pop(binding, None)


def _update_tests(state: RecordState, report: ModelChange, note: Callable[[Binding, RecordGroup], None]) -> None:
    """
    Check again every test a reader asked of a binding a reference of which moved, stands in a unit
    built again, or is judged as a whole and changed, and note the group of each test that flipped;
    forget every test of a binding the model dropped. The tests of no other binding are looked at.
    """
    model = state.model
    dropped = report.dropped_bindings
    built: dict[Binding, set[Node]] = {}
    for unit in (*report.rebuilt_units, *report.new_units):
        if unit in model.pieces:
            for binding in model._bindings_referenced_in(unit):
                built.setdefault(binding, set()).add(unit)
    tests = state.tests
    reached = {*dropped, *report.moved_units, *built, *report.rejudged_bindings}
    for key in [(binding, test) for binding in reached for test in ReferenceTest]:
        if key not in tests:
            continue
        binding, test = key
        if binding in dropped:
            del tests[key]
            continue
        units = {*report.moved_units.get(binding, ()), *built.get(binding, ())}
        judged = binding in report.rejudged_bindings
        if not units and not judged:
            continue
        failing = tests[key]
        if failing is not None:
            _, unit = failing
            if not (judged if unit is None else unit in units):
                continue
        found = _failing(model, binding, test, units, judged)
        if found is None and failing is not None:
            found = _failing(model, binding, test, None, True)
        tests[key] = found
        if (found is None) != (failing is None):
            note(binding, test.group)


def records_agree(kept: RecordState, fresh: RecordState) -> bool:
    """
    Whether *kept*, records updated in place, hold what *fresh*, built from scratch over the same
    model, hold: the same names, sources, holders and copy answers, and for every test asked of the
    kept records, the answer the fresh ones give.
    """
    if kept.names != fresh.names or kept.copies != fresh.copies:
        return False
    if kept.sources != fresh.sources:
        return False
    kept_holders = {source: set(holders) for source, holders in kept.holders.items()}
    fresh_holders = {source: set(holders) for source, holders in fresh.holders.items()}
    if kept_holders != fresh_holders:
        return False
    records = BindingRecords(fresh)
    return all((failing is None) == records.holds(binding, test) for (binding, test), failing in kept.tests.items())
