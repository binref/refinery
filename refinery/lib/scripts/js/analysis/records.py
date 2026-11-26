"""
The records a JavaScript semantic model keeps of its bindings beside the model
(`refinery.lib.scripts.js.analysis.model.SemanticModel`): what no reader can take from a binding
itself, kept across edits. These are the built-in names a binding may hold through other bindings
(`BindingRecords.names_of`), whether it may hold a built-in object no name leads to
(`BindingRecords.may_hold_unattributed`), the tests over every reference of a binding that a reader
asked (`BindingRecords.holds`, `ReferenceTest`), and whether each copy Annex B makes stores the
function its declaration declares. An update of the records reads what the updates of the model
changed (`refinery.lib.scripts.js.analysis.changes.ModelChange`) and reports, for every binding,
which group of what a reader reads of it changed (`RecordChange`, `RecordGroup`).
"""
from __future__ import annotations

import enum

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import AbstractSet, Callable, Generic, Iterable, Iterator, Mapping, TypeVar

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.components import strongly_connected_components
from refinery.lib.scripts.js.analysis.changes import ModelChange, ProgramFact, ReportChain
from refinery.lib.scripts.js.analysis.intrinsics import (
    SPECIES_KEYS,
    binding_unattributed_sources,
    binding_value_roots,
    value_sources,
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
from refinery.lib.scripts.js.analysis.reads import PARTS_READ, ReadKind, read_path
from refinery.lib.scripts.js.builtins import PURE_INTRINSIC_ROOTS
from refinery.lib.scripts.js.keys import key_may_be
from refinery.lib.scripts.js.model import JsFunctionDeclaration, JsMemberExpression
from refinery.lib.scripts.modelcache import ChangeSet

__all__ = [
    'BindingRecords',
    'CarriedFact',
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
    - *VALUES*: its declarations and writes, what they store and what the names in that reach, and
      whether a copy Annex B makes into it stores the function;
    - *OWNED*: the other tests over all its references (`ReferenceTest`);
    - *NAMES*: the built-in names it may hold (`BindingRecords.names_of`);
    - *UNATTRIBUTED*: whether it may hold a built-in object no name leads to
      (`BindingRecords.may_hold_unattributed`).
    """
    RESOLUTION = enum.auto()
    VALUES = enum.auto()
    OWNED = enum.auto()
    NAMES = enum.auto()
    UNATTRIBUTED = enum.auto()


_RESOLUTION_PARTS = PARTS_READ[ReadKind.RESOLUTION]

_VALUE_PARTS = PARTS_READ[ReadKind.VALUES]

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

_Fact = TypeVar('_Fact')


@dataclass(eq=False)
class RecordChange(ReportChain['RecordChange']):
    """
    What one update of the records of a model changed: for every binding, the groups of what a
    reader reads of it that changed (`groups`, `RecordGroup`), and the facts of the program that
    changed, which every reader of them reads (`facts`). The reports of the updates of the records
    form a chain (`refinery.lib.scripts.js.analysis.changes.ReportChain`).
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
class CarriedFact(Generic[_Fact]):
    """
    A fact of the bindings of a model that a binding holds where its own declarations and writes
    give it or where a binding it takes a value from holds it: the built-in names it may hold, or
    whether it may hold a built-in object no name leads to.

    - *answers*: the fact of each binding, where it is not the one a binding holds without any
      value giving it;
    - *sources*: the bindings each binding takes a value from, where any;
    - *holders*: the bindings taking a value from each binding, where any.
    """
    answers: dict[Binding, _Fact] = field(default_factory=dict)
    sources: dict[Binding, tuple[Binding, ...]] = field(default_factory=dict)
    holders: dict[Binding, tuple[Binding, ...]] = field(default_factory=dict)


@dataclass(eq=False)
class _Searched:
    """
    What the searches of the values of bindings found below each assignment they passed, kept for
    one build or one update of the records, over which the model stands still: the nodes each may
    evaluate to (`refinery.lib.scripts.js.analysis.intrinsics.denoting_leaves`), and the bindings
    it may take a value from, `None` where it is unattributed by itself
    (`refinery.lib.scripts.js.analysis.intrinsics.value_sources`). The searches of what each name
    of `a = b = c = g` holds start at the value of each assignment and share what lies below it.
    """
    leaves: dict[Node, tuple[Node, ...]] = field(default_factory=dict)
    sources: dict[Node, tuple[Binding, ...] | None] = field(default_factory=dict)


@dataclass(frozen=True)
class _Carrier(Generic[_Fact]):
    """
    How a fact (`CarriedFact`) is carried from binding to binding: *direct* gives the fact a binding
    holds through its own declarations and writes and the bindings it takes a value from, sharing
    what the searches of one build or update found (`_Searched`), *join* the fact of a binding from
    those of everything it takes a value from, and *nothing* the fact of a binding nothing gives
    it. An update reports a changed fact in *group*.
    """
    group: RecordGroup
    nothing: _Fact
    direct: Callable[[SemanticModel, Binding, _Searched], tuple[_Fact, tuple[Binding, ...]]]
    join: Callable[[list[_Fact]], _Fact]


@dataclass(eq=False)
class RecordState:
    """
    The records of the bindings of *model*, kept across its updates (`update_records`), as of the
    report of the update of the model they stand at (*report*):

    - *names*: the built-in names each binding may hold (`BindingRecords.names_of`);
    - *unattributed*: whether each binding may hold a built-in object no name leads to
      (`BindingRecords.may_hold_unattributed`);
    - *tests*: for every binding and test a reader asked (`ReferenceTest`), a reference failing the
      test, or `None` where none does;
    - *copies*: for every copy Annex B makes, taken by what it copies, whether it stores the
      function its declaration declares
      (`refinery.lib.scripts.js.analysis.model.SemanticModel.copy_stores_the_function`);
    - *change*: the report of the update that made the records what they are (`RecordChange`).
    """
    model: SemanticModel
    report: ModelChange
    names: CarriedFact[frozenset[str]]
    unattributed: CarriedFact[bool]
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

    @read_path(ReadKind.NAMES, subject='binding')
    def names_of(self, binding: Binding) -> frozenset[str]:
        """
        Every built-in name a value of *binding* may denote: the names its declarations and its
        writes spell (`refinery.lib.scripts.js.analysis.intrinsics.binding_value_roots`), and those
        of every binding whose name they spell, through chains of any length and through cycles.
        """
        return self._state.names.answers.get(binding, _NO_NAMES)

    @read_path(ReadKind.UNATTRIBUTED, subject='binding')
    def may_hold_unattributed(self, binding: Binding) -> bool:
        """
        Whether a value of *binding* may be a built-in object no name leads to, which the write scan
        cannot attribute a write through to the name owning it
        (`refinery.lib.scripts.js.analysis.intrinsics.unattributed_sources`): one its declarations
        and its writes store, or one of a binding they take a value from, through chains of any
        length and through cycles.
        """
        return self._state.unattributed.answers.get(binding, False)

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


def _names_given(model: SemanticModel, binding: Binding, searched: _Searched) -> tuple[frozenset[str], tuple[Binding, ...]]:
    """
    The names a value of *binding* denotes directly, and the bindings of the names it holds. A root
    spelled as a pure intrinsic denotes it even where a local of that name exists, and a root that
    resolves to no binding is a free global denoting itself.
    """
    names: set[str] = set()
    sources: dict[Binding, None] = {}
    for root in binding_value_roots(model, binding, searched.leaves):
        if root.name in PURE_INTRINSIC_ROOTS:
            names.add(root.name)
        elif (source := model.resolve(root)) is None:
            names.add(root.name)
        else:
            sources[source] = None
    return frozenset(names), tuple(sources)


def _unattributed_given(model: SemanticModel, binding: Binding, searched: _Searched) -> tuple[bool, tuple[Binding, ...]]:
    """
    Whether a value the declarations and the writes of *binding* store is a built-in object no name
    leads to by itself, and otherwise the bindings the values it stores take a value from
    (`refinery.lib.scripts.js.analysis.intrinsics.value_sources`).
    """
    leaf, values = binding_unattributed_sources(model, binding)
    if leaf:
        return True, ()
    sources = value_sources(model, values, searched.sources)
    if sources is None:
        return True, ()
    return False, sources


def _united(names: list[frozenset[str]]) -> frozenset[str]:
    return _NO_NAMES.union(*names)


_NAMES = _Carrier(RecordGroup.NAMES, _NO_NAMES, _names_given, _united)

_UNATTRIBUTED = _Carrier(RecordGroup.UNATTRIBUTED, False, _unattributed_given, any)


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


def _answered(
    fact: CarriedFact[_Fact],
    carrier: _Carrier[_Fact],
    bindings: Iterable[Binding],
    direct: Mapping[Binding, _Fact],
) -> dict[Binding, _Fact]:
    """
    The fact of each of *bindings*, every one of which has its sources in *fact* and the fact it
    holds through its own declarations and writes in *direct*, answered from nothing: the bindings
    are split into strongly connected components along their sources, each answered after every
    one it reaches, from what its members hold directly and the facts of the bindings outside it
    they take a value from. The answer of a source outside *bindings* is the one *fact* holds.
    """
    asked = set(bindings)
    sources = fact.sources
    answers: dict[Binding, _Fact] = {}

    def inside(binding: Binding) -> list[Binding]:
        return [source for source in sources.get(binding, ()) if source in asked]

    for component in strongly_connected_components(asked, inside):
        members = set(component)
        found: list[_Fact] = []
        for member in component:
            found.append(direct[member])
            for source in sources.get(member, ()):
                if source in members:
                    continue
                found.append(answers[source] if source in asked else fact.answers.get(source, carrier.nothing))
        answer = carrier.join(found)
        for member in component:
            answers[member] = answer
    return answers


def _carried(model: SemanticModel, carrier: _Carrier[_Fact], searched: _Searched) -> CarriedFact[_Fact]:
    """
    The fact *carrier* carries, for every binding of *model*, answered from nothing.
    """
    fact: CarriedFact[_Fact] = CarriedFact()
    bindings = list(_every_binding(model))
    direct: dict[Binding, _Fact] = {}
    held: dict[Binding, list[Binding]] = {}
    for binding in bindings:
        value, sources = carrier.direct(model, binding, searched)
        direct[binding] = value
        if sources:
            fact.sources[binding] = sources
            for source in sources:
                held.setdefault(source, []).append(binding)
    _rehold(fact.holders, {}, held)
    for binding, answer in _answered(fact, carrier, bindings, direct).items():
        if answer != carrier.nothing:
            fact.answers[binding] = answer
    return fact


def _carry(
    model: SemanticModel,
    fact: CarriedFact[_Fact],
    carrier: _Carrier[_Fact],
    report: ModelChange,
    note: Callable[[Binding, RecordGroup], None],
    searched: _Searched,
) -> None:
    """
    Make *fact* the fact *carrier* carries as *model* now stands, after the updates *report*
    describes: forget every binding the model dropped, answer again every binding whose values
    changed or that the model made and every binding holding one of these, from nothing, and note
    the group of the carrier for each binding whose answer changed.
    """
    released: dict[Binding, set[Binding]] = {}
    for binding in report.dropped_bindings:
        fact.answers.pop(binding, None)
        fact.holders.pop(binding, None)
        for source in fact.sources.pop(binding, ()):
            released.setdefault(source, set()).add(binding)
    changed = [binding for binding, parts in report.published_bindings.items() if parts & _VALUE_PARTS]
    changed.extend(report.new_bindings)
    direct: dict[Binding, _Fact] = {}
    held: dict[Binding, list[Binding]] = {}
    for binding in changed:
        value, sources = carrier.direct(model, binding, searched)
        direct[binding] = value
        for source in fact.sources.pop(binding, ()):
            released.setdefault(source, set()).add(binding)
        if sources:
            fact.sources[binding] = sources
            for source in sources:
                held.setdefault(source, []).append(binding)
    _rehold(fact.holders, released, held)
    asked = set(changed)
    pending = list(changed)
    while pending:
        for holder in fact.holders.get(pending.pop(), ()):
            if holder not in asked:
                asked.add(holder)
                pending.append(holder)
                direct[holder] = carrier.direct(model, holder, searched)[0]
    for binding, answer in _answered(fact, carrier, asked, direct).items():
        if answer != fact.answers.get(binding, carrier.nothing):
            note(binding, carrier.group)
        if answer != carrier.nothing:
            fact.answers[binding] = answer
        else:
            fact.answers.pop(binding, None)


def _carried_alike(kept: CarriedFact[_Fact], fresh: CarriedFact[_Fact]) -> bool:
    if kept.answers != fresh.answers or kept.sources != fresh.sources:
        return False
    kept_holders = {source: set(holders) for source, holders in kept.holders.items()}
    fresh_holders = {source: set(holders) for source, holders in fresh.holders.items()}
    return kept_holders == fresh_holders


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
    The records of the bindings of *model*, built from scratch: the names of every binding, whether
    it may hold a built-in object no name leads to, and the answer of every copy Annex B makes. No
    test is asked yet.
    """
    searched = _Searched()
    return RecordState(
        model,
        model.change,
        _carried(model, _NAMES, searched),
        _carried(model, _UNATTRIBUTED, searched),
        {},
        _copy_answers(model),
        RecordChange(),
    )


def update_records(state: RecordState, changes: ChangeSet) -> RecordState:
    """
    Make *state* the records of its model as the model now stands, from the reports of the updates
    of the model since the one the records stand at (*changes* names the edits those followed):

    - a binding the model dropped is forgotten;
    - the names, and whether a binding may hold a built-in object no name leads to, are answered
      again for every binding whose values changed, a binding made among them, and for every
      binding holding one of these, from nothing (`CarriedFact`);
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
    searched = _Searched()
    _carry(model, state.names, _NAMES, report, note, searched)
    _carry(model, state.unattributed, _UNATTRIBUTED, report, note, searched)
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
    model, hold: the same names and the same answers of whether a binding may hold a built-in object
    no name leads to, each with the same sources and holders, the same copy answers, and for every
    test asked of the kept records, the answer the fresh ones give.
    """
    if kept.copies != fresh.copies:
        return False
    if not _carried_alike(kept.names, fresh.names) or not _carried_alike(kept.unattributed, fresh.unattributed):
        return False
    records = BindingRecords(fresh)
    return all((failing is None) == records.holds(binding, test) for (binding, test), failing in kept.tests.items())
