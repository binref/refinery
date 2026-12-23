"""
The records a JavaScript semantic model keeps of its bindings beside the model
(`refinery.lib.scripts.js.analysis.model.SemanticModel`): what no reader can take from a binding
itself, kept across edits. These are the built-in names a binding may hold through other bindings
(`BindingRecords.names_of`), whether it may hold a built-in object no name leads to
(`BindingRecords.may_hold_unattributed`), the tests over every reference of a binding that a reader
asked (`BindingRecords.holds`, `ReferenceTest`), and whether each copy Annex B makes stores the
function its declaration declares. An update of the records reads what the updates of the model
changed (`refinery.lib.scripts.js.analysis.changes.ModelChange`) and reports, for every binding,
which group of what a reader reads of it changed
(`refinery.lib.scripts.js.analysis.changes.RecordChange`,
`refinery.lib.scripts.js.analysis.changes.RecordGroup`).
"""
from __future__ import annotations

import enum

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import AbstractSet, Callable, Generic, Iterable, Iterator, Mapping, TypeVar

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.components import strongly_connected_components
from refinery.lib.scripts.js.analysis.changes import (
    Changed,
    ModelChange,
    RecordChange,
    RecordGroup,
    ReportChain,
    Standing,
)
from refinery.lib.scripts.js.analysis.evaluation import enclosing_run
from refinery.lib.scripts.js.analysis.intrinsics import (
    SPECIES_KEYS,
    OwnerFacts,
    SourcesBelow,
    binding_chains,
    binding_owner_values,
    binding_unattributed_sources,
    binding_value_leaves,
    owners_spelled_at,
    reach_off,
    value_owners,
    value_sources,
)
from refinery.lib.scripts.js.analysis.keykinds import (
    KeyFact,
    KeyFacts,
    build_key_facts,
    update_key_facts,
)
from refinery.lib.scripts.js.analysis.model import (
    FUNCTION_NODES,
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
from refinery.lib.scripts.js.analysis.owners import EVERY_OWNER, NO_OWNERS, Owners, united_owners
from refinery.lib.scripts.js.analysis.reach import BindingOwner, Holder, NoteIndex, reached_bindings
from refinery.lib.scripts.js.analysis.reads import (
    KINDS_OF_GROUPS,
    PARTS_READ,
    KindOf,
    ReadKind,
    ReadNotes,
    apart,
    notes_cover,
    noting,
    read_path,
    settle_every_standing,
)
from refinery.lib.scripts.js.builtins import PURE_INTRINSIC_ROOTS
from refinery.lib.scripts.js.keys import key_may_be
from refinery.lib.scripts.js.model import JsFunctionDeclaration, JsIdentifier, JsMemberExpression
from refinery.lib.scripts.modelcache import ChangeSet

__all__ = [
    'BindingRecords',
    'CarriedFact',
    'RecordState',
    'ReferenceTest',
    'build_records',
    'records_agree',
    'update_records',
]


_READS: frozenset[type[ReportChain]] = frozenset({ModelChange})
"""
The states the records read the reports of (`refinery.lib.scripts.js.analysis.changes.Standing`).
"""

_RESOLUTION_PARTS = PARTS_READ[ReadKind.RESOLUTION]

_VALUE_PARTS = PARTS_READ[ReadKind.VALUES]

_KEY_PARTS = _VALUE_PARTS | PARTS_READ[ReadKind.REFERENCES] | _RESOLUTION_PARTS
"""
The parts of a binding whose change may change what it holds as a key: its values, the references
that decide whether a list it holds is changed by no code, and what the binding is, which decides
what code the model cannot read may name it (`KeyFacts`).
"""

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

_NO_HOLDERS: frozenset[Binding] = frozenset()

_Fact = TypeVar('_Fact')


@dataclass(eq=False)
class CarriedFact(Generic[_Fact]):
    """
    A fact of the bindings of a model that a binding holds where its own declarations and writes
    give it or where a binding it takes a value from holds it: the built-in names it may hold, or
    whether it may hold a built-in object no name leads to.

    - *answers*: the fact of each binding, where it is not the one a binding holds without any
      value giving it;
    - *sources*: the bindings each binding takes a value from, where any;
    - *holders*: the bindings taking a value from each binding, where any;
    - *reads*: the bindings whose key facts (`refinery.lib.scripts.js.analysis.keykinds.KeyFact`)
      the fact each binding holds directly was read off, where any;
    - *readers*: for each binding, those whose direct facts read its key fact.
    """
    answers: dict[Binding, _Fact] = field(default_factory=dict)
    sources: dict[Binding, tuple[Binding, ...]] = field(default_factory=dict)
    holders: dict[Binding, tuple[Binding, ...]] = field(default_factory=dict)
    reads: dict[Binding, frozenset[Binding]] = field(default_factory=dict)
    readers: dict[Binding, set[Binding]] = field(default_factory=dict)


@dataclass(eq=False)
class _Searched:
    """
    What the searches of the values of bindings found below each assignment they passed, kept for
    one build or one update of the records, over which the model stands still: the nodes each may
    evaluate to (`refinery.lib.scripts.js.analysis.intrinsics.denoting_leaves`), and the bindings
    it may take a value from with the key facts read on the way
    (`refinery.lib.scripts.js.analysis.intrinsics.SourcesBelow`). The searches of what each name
    of `a = b = c = g` holds start at the value of each assignment and share what lies below it.
    The key facts the searches read are *keys*. The searches of owners (`_owners_given`) read
    whether a binding may hold a built-in object no name leads to off *unattributed* and its
    built-in names off *names*, once those are carried, and keep the prototypes of the values of a
    binding (`refinery.lib.scripts.js.analysis.intrinsics.binding_chains`) in *chains*, with the
    bindings whose key facts each read.
    """
    keys: KeyFacts
    leaves: dict[Node, tuple[Node, ...]] = field(default_factory=dict)
    sources: dict[Node, SourcesBelow] = field(default_factory=dict)
    unattributed: Mapping[Binding, bool] = field(default_factory=dict)
    names: Mapping[Binding, frozenset[str]] = field(default_factory=dict)
    chains: ChainFacts = field(default_factory=lambda: ChainFacts())

    def key_fact_of(self, binding: Binding) -> KeyFact:
        return self.keys.of(binding)

    def may_hold_unattributed(self, binding: Binding) -> bool:
        return self.unattributed.get(binding, False)

    def names_of(self, binding: Binding) -> frozenset[str]:
        return self.names.get(binding, _NO_NAMES)

    def owner_facts(self, model: SemanticModel) -> OwnerFacts:
        """
        What the searches of owners ask of the bindings of *model* (`OwnerFacts`).
        """
        chains = self.chains

        def chains_of(binding: Binding, read: set[Binding]) -> Owners:
            return chains.of(model, binding, self.key_fact_of, read)

        return OwnerFacts(self.key_fact_of, self.may_hold_unattributed, self.names_of, chains_of)


_Direct = tuple[_Fact, tuple[Binding, ...], frozenset[Binding]]
"""
What a binding holds of a fact through its own declarations and writes (`_Carrier.direct`): the
fact, the bindings it takes a value from, and the bindings whose key facts the fact was read off.
"""

_NOTHING_READ: frozenset[Binding] = frozenset()


@dataclass(frozen=True)
class _Carrier(Generic[_Fact]):
    """
    How a fact (`CarriedFact`) is carried from binding to binding: *direct* gives what a binding
    holds of it through its own declarations and writes (`_Direct`), sharing what the searches of
    one build or update found (`_Searched`), *join* the fact of a binding from those of everything
    it takes a value from, and *nothing* the fact of a binding nothing gives it. An update reports a
    changed fact in *group*.
    """
    group: RecordGroup
    nothing: _Fact
    direct: Callable[[SemanticModel, Binding, _Searched], _Direct[_Fact]]
    join: Callable[[list[_Fact]], _Fact]


@dataclass(eq=False)
class RecordState:
    """
    The records of the bindings of *model*, kept across its updates (`update_records`), as of
    where they stand in the reports of the updates of the model (*standing*,
    `refinery.lib.scripts.js.analysis.changes.Standing`):

    - *names*: the built-in names each binding may hold (`BindingRecords.names_of`);
    - *keys*: what each binding holds as a property key (`BindingRecords.key_fact_of`);
    - *unattributed*: whether each binding may hold a built-in object no name leads to
      (`BindingRecords.may_hold_unattributed`);
    - *owners*: the roots whose objects those may be (`BindingRecords.unattributed_owners`);
    - *chains*: for every binding a search of owners read off, the roots whose prototypes the values
      it holds that are no built-in objects inherit from (`ChainFacts`);
    - *tests*: for every binding and test a reader asked (`ReferenceTest`), a reference failing the
      test, or `None` where none does;
    - *copies*: for every copy Annex B makes, taken by what it copies, whether it stores the
      function its declaration declares
      (`refinery.lib.scripts.js.analysis.model.SemanticModel.copy_stores_the_function`);
    - *homes*: for every binding a reader asked, the one function holding every read of it and
      every site that stores into it, or `None` where none does
      (`BindingRecords.one_function_holding`);
    - *change*: the report of the update that made the records what they are
      (`refinery.lib.scripts.js.analysis.changes.RecordChange`).
    """
    model: SemanticModel
    standing: Standing
    names: CarriedFact[frozenset[str]]
    keys: KeyFacts
    unattributed: CarriedFact[bool]
    owners: CarriedFact[Owners]
    chains: ChainFacts
    tests: dict[tuple[Binding, ReferenceTest], _Failing | None]
    copies: dict[tuple, bool]
    homes: dict[Binding, Node | None]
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
        writes spell (`refinery.lib.scripts.js.analysis.intrinsics.binding_value_leaves`), and those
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

    @read_path(ReadKind.OWNERS, subject='binding')
    def unattributed_owners(self, binding: Binding) -> Owners:
        """
        The roots whose objects a built-in object no name leads to that *binding* may hold may be
        (`refinery.lib.scripts.js.analysis.owners.Owners`), through its declarations and writes and
        through the bindings they take a value from: a reader that asks which built-ins a write
        through such a value may reach asks this, and one that asks only whether it may reach any
        asks `may_hold_unattributed`, which changes less often.
        """
        return self._state.owners.answers.get(binding, NO_OWNERS)

    @read_path(ReadKind.KEYS, subject='binding')
    def key_fact_of(self, binding: Binding) -> KeyFact:
        """
        What *binding* holds as a property key
        (`refinery.lib.scripts.js.analysis.keykinds.KeyFact`): what a value it holds may evaluate
        to, and what an element of a list it holds may.
        """
        return self._state.keys.of(binding)

    @read_path(KindOf('test.group', KINDS_OF_GROUPS), subject='binding')
    def holds(self, binding: Binding, test: ReferenceTest) -> bool:
        """
        Whether no reference of *binding* fails *test*. The answer is kept and follows the edits
        from then on. It is found apart from the computation that asks
        (`refinery.lib.scripts.js.analysis.reads.apart`), which reads it as a fact of the binding
        of the kind an update reports a change of the group of the test under
        (`ReferenceTest.group`, `refinery.lib.scripts.js.analysis.reads.KINDS_OF_GROUPS`).
        """
        state = self._state
        key = (binding, test)
        if key not in state.tests:
            with apart():
                state.tests[key] = _failing(state.model, binding, test, None, True)
        return state.tests[key] is None

    @read_path(ReadKind.ONE_FUNCTION, subject='binding')
    def one_function_holding(self, binding: Binding) -> Node | None:
        """
        The one function whose body holds every read of *binding* and every site that stores into
        it (`refinery.lib.scripts.js.analysis.model.Binding.store_sites`), or `None` where they
        stand in more than one function, at the top of the script, in a parameter list or in a
        field that runs at each construction, or where there are none. A site in a function nested
        in another stands in the nested one. The answer is kept and follows the edits from then on;
        it is found apart from the computation that asks.
        """
        homes = self._state.homes
        if binding not in homes:
            with apart():
                homes[binding] = _one_function_holding(binding)
        return homes[binding]


def _every_binding(model: SemanticModel) -> Iterator[Binding]:
    pending = [model.root_scope]
    while pending:
        scope = pending.pop()
        yield from scope.bindings.values()
        pending.extend(scope.children)


def _names_given(model: SemanticModel, binding: Binding, searched: _Searched) -> _Direct[frozenset[str]]:
    """
    The names a value of *binding* denotes directly, and the bindings of the names it holds. A name
    spelled as a pure intrinsic denotes it even where a local of that name exists, a name that
    resolves to no binding is a free global denoting itself, and a spelling of a built-in object
    through a literal denotes its owner
    (`refinery.lib.scripts.js.analysis.intrinsics.owners_spelled_at`), which records what it assumed
    of a key it could not read in the model.
    """
    names: set[str] = set()
    sources: dict[Binding, None] = {}
    for leaf in binding_value_leaves(model, binding, searched.leaves):
        if not isinstance(leaf, JsIdentifier):
            names.update(owners_spelled_at(leaf, model.assumed_keys))
        elif leaf.name in PURE_INTRINSIC_ROOTS:
            names.add(leaf.name)
        elif (source := model.resolve(leaf)) is None:
            names.add(leaf.name)
        else:
            sources[source] = None
    return frozenset(names), tuple(sources), _NOTHING_READ


def _unattributed_given(model: SemanticModel, binding: Binding, searched: _Searched) -> _Direct[bool]:
    """
    Whether a value the declarations and the writes of *binding* store is a built-in object no name
    leads to by itself, and otherwise the bindings the values it stores take a value from
    (`refinery.lib.scripts.js.analysis.intrinsics.value_sources`), with the bindings whose key
    facts the search read either way.
    """
    leaf, values = binding_unattributed_sources(model, binding)
    if leaf:
        return True, (), _NOTHING_READ
    read: set[Binding] = set()
    sources = value_sources(model, values, searched.key_fact_of, searched.sources, read)
    if sources is None:
        return True, (), frozenset(read)
    return False, sources, frozenset(read)


def _owners_given(model: SemanticModel, binding: Binding, searched: _Searched) -> _Direct[Owners]:
    """
    The roots whose objects a built-in object no name leads to that the declarations and the writes
    of *binding* store may be by themselves
    (`refinery.lib.scripts.js.analysis.intrinsics.value_owners`), with those a destructuring that
    reads a key a built-in type's chain may supply reads off its value
    (`refinery.lib.scripts.js.analysis.intrinsics.reach_off`), the bindings whose owners join them,
    and the bindings whose facts the searches read.
    """
    stored, read_off = binding_owner_values(model, binding)
    if read_off is None:
        return EVERY_OWNER, (), _NOTHING_READ
    facts = searched.owner_facts(model)
    read: set[Binding] = set()
    owners, sources = value_owners(model, stored, facts, read)
    for destructured in read_off:
        found, also = reach_off(model, destructured, facts, read)
        owners = owners.united(found)
        sources = (*sources, *also)
    if owners.everywhere:
        return EVERY_OWNER, (), frozenset(read)
    return owners, tuple(dict.fromkeys(sources)), frozenset(read)


def _united(names: list[frozenset[str]]) -> frozenset[str]:
    return _NO_NAMES.union(*names)


_NAMES = _Carrier(RecordGroup.NAMES, _NO_NAMES, _names_given, _united)

_UNATTRIBUTED = _Carrier(RecordGroup.UNATTRIBUTED, False, _unattributed_given, any)

_OWNERS = _Carrier(RecordGroup.OWNERS, NO_OWNERS, _owners_given, united_owners)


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
    asked = dict.fromkeys(bindings)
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
        value, sources, read = carrier.direct(model, binding, searched)
        direct[binding] = value
        _read_again(fact, binding, read)
        if sources:
            fact.sources[binding] = sources
            for source in sources:
                held.setdefault(source, []).append(binding)
    _rehold(fact.holders, {}, held)
    for binding, answer in _answered(fact, carrier, bindings, direct).items():
        if answer != carrier.nothing:
            fact.answers[binding] = answer
    return fact


def _read_again(fact: CarriedFact, binding: Binding, read: frozenset[Binding]) -> None:
    """
    Make *read* what the direct fact of *binding* was read off (`CarriedFact.reads`), and keep the
    readers of each binding in step.
    """
    for source in fact.reads.pop(binding, ()):
        if readers := fact.readers.get(source):
            readers.discard(binding)
            if not readers:
                del fact.readers[source]
    if read:
        fact.reads[binding] = read
        for source in read:
            fact.readers.setdefault(source, set()).add(binding)


def _carry(
    model: SemanticModel,
    fact: CarriedFact[_Fact],
    carrier: _Carrier[_Fact],
    report: ModelChange,
    note: Callable[[Binding, RecordGroup], None],
    searched: _Searched,
    read_changed: AbstractSet[Binding] = frozenset(),
) -> None:
    """
    Make *fact* the fact *carrier* carries as *model* now stands, after the updates *report*
    describes: forget every binding the model dropped, answer again every binding whose values
    changed, that the model made, or whose direct fact read a fact of a binding in *read_changed*
    (the key facts that changed; for the owners, also the names and whether a binding may hold a
    built-in object no name leads to, and the values and references of a binding whose prototypes
    a search read), and every binding holding one of these, from nothing, and note the group of
    the carrier for each binding whose answer changed.
    """
    released: dict[Binding, set[Binding]] = {}
    for binding in report.dropped_bindings:
        fact.answers.pop(binding, None)
        fact.holders.pop(binding, None)
        _read_again(fact, binding, _NOTHING_READ)
        for source in fact.sources.pop(binding, ()):
            released.setdefault(source, set()).add(binding)
    changed = dict.fromkeys(binding for binding, parts in report.published_bindings.items() if parts & _VALUE_PARTS)
    changed.update(dict.fromkeys(report.new_bindings))
    for binding in read_changed:
        changed.update(dict.fromkeys(fact.readers.get(binding, ())))
    direct: dict[Binding, _Fact] = {}
    held: dict[Binding, list[Binding]] = {}
    for binding in changed:
        value, sources, read = carrier.direct(model, binding, searched)
        direct[binding] = value
        _read_again(fact, binding, read)
        for source in fact.sources.pop(binding, ()):
            released.setdefault(source, set()).add(binding)
        if sources:
            fact.sources[binding] = sources
            for source in sources:
                held.setdefault(source, []).append(binding)
    _rehold(fact.holders, released, held)
    asked = dict.fromkeys(changed)
    pending = list(changed)
    while pending:
        for holder in fact.holders.get(pending.pop(), ()):
            if holder not in asked:
                asked[holder] = None
                pending.append(holder)
                value, _, read = carrier.direct(model, holder, searched)
                direct[holder] = value
                _read_again(fact, holder, read)
    for binding, answer in _answered(fact, carrier, asked, direct).items():
        if answer != fact.answers.get(binding, carrier.nothing):
            note(binding, carrier.group)
        if answer != carrier.nothing:
            fact.answers[binding] = answer
        else:
            fact.answers.pop(binding, None)


def _carried_alike(kept: CarriedFact[_Fact], fresh: CarriedFact[_Fact]) -> bool:
    if kept.answers != fresh.answers or kept.sources != fresh.sources or kept.reads != fresh.reads:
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
    for unit in model.units_referencing(binding) if units is None else units:
        for kind, reference in model._references_in(unit, binding):
            if test.ranges_over(kind) and test.fails(reference):
                return reference, unit
    if judged:
        for kind, reference in model._judged_references(binding):
            if test.ranges_over(kind) and test.fails(reference):
                return reference, None
    return None


def _one_function_holding(binding: Binding) -> Node | None:
    """
    The answer of `BindingRecords.one_function_holding` for *binding*, worked out from its
    references.
    """
    owner: Node | None = None
    body: Node | None = None
    for site in (*binding.reads, *binding.store_sites):
        function = enclosing_run(site)
        if not isinstance(function, FUNCTION_NODES):
            return None
        if owner is None:
            owner = function
            body = getattr(function, 'body', None)
        elif function is not owner:
            return None
        if body is None or not site.is_descendant_of(body):
            return None
    return owner


def _copy_key(copy: AnnexBCopy) -> tuple[JsFunctionDeclaration, Binding, Binding, bool]:
    return copy.declaration, copy.block, copy.var, copy.conditional


def _copy_answers(model: SemanticModel) -> dict[tuple, bool]:
    return {_copy_key(copy): model.copy_stores_the_function(copy) for copy in model._layers.annex_b_copies}


def build_records(model: SemanticModel) -> RecordState:
    """
    The records of the bindings of *model*, built from scratch: the names of every binding, what it
    holds as a key, whether it may hold a built-in object no name leads to and which roots own it,
    and the answer of every copy Annex B makes. No test is asked yet.
    """
    keys = build_key_facts(model, _every_binding(model))
    searched = _Searched(keys)
    names = _carried(model, _NAMES, searched)
    unattributed = _carried(model, _UNATTRIBUTED, searched)
    searched.names = names.answers
    searched.unattributed = unattributed.answers
    return RecordState(
        model,
        Standing.at(_READS, model.change),
        names,
        keys,
        unattributed,
        _carried(model, _OWNERS, searched),
        searched.chains,
        {},
        _copy_answers(model),
        {},
        RecordChange(),
    )


def update_records(state: RecordState, changes: ChangeSet) -> RecordState:
    """
    Make *state* the records of its model as the model now stands, from the reports of the updates
    of the model since the one the records stand at (*changes* names the edits those followed):

    - a binding the model dropped is forgotten;
    - what a binding holds as a key is answered again for every binding whose values or
      references changed, which a unit records the references of anew, which a copy Annex B makes
      whose answer changed, came or went copies into or out of, a binding made among them,
      every binding whose answer read something of the model that changed, such as the sites of
      code the model cannot read or the calls of a function whose parameter it is, and every
      binding reading one dropped, and a binding reading one of these where an answer it reads
      moved (`KeyFacts`);
    - the names, and whether a binding may hold a built-in object no name leads to, are answered
      again for every binding whose values changed, a binding made among them, every binding whose
      answer read a key fact that changed (`CarriedFact.reads`), and for every binding holding one
      of these, from nothing (`CarriedFact`);
    - every copy Annex B makes is answered again;
    - a test a reader asked is checked again where a reference of the binding moved, stands in a
      unit built again, or is judged as a whole and changed: a failing reference elsewhere still
      fails; otherwise the references that moved are tested, and all of them where the one that
      failed is among those and none of them fails;
    - the one function holding every reference of a binding a reader asked is found again where
      a reference of the binding moved, stands in a unit built again or is judged as a whole and
      changed, and where the model publishes a change of the binding: a `var x;` that is given a
      value stores at the top of the script, and moves no reference.

    The groups of what a reader reads that changed, for each binding, and the facts of the program
    that changed are reported (`refinery.lib.scripts.js.analysis.changes.RecordChange`).
    """
    model = state.model
    now = Standing.at(_READS, model.change)
    changed = state.standing.until(now)
    report = changed.known(ModelChange)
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
    anew = model.units_recording_anew(report)
    asked_keys = {
        *report.new_bindings,
        *report.rejudged_bindings,
        *(binding for binding in anew if binding not in report.dropped_bindings),
        *(binding for binding, parts in report.published_bindings.items() if parts & _KEY_PARTS),
    }
    copies = _copy_answers(model)
    for key in state.copies.keys() ^ copies.keys() | {key for key in copies if state.copies.get(key) != copies[key]}:
        asked_keys.update(binding for binding in key[1:3] if binding not in report.dropped_bindings)
    keys_changed = update_key_facts(model, state.keys, asked_keys, report.dropped_bindings, changed)
    for binding in keys_changed:
        note(binding, RecordGroup.KEYS)
    searched = _Searched(state.keys)
    _carry(model, state.names, _NAMES, report, note, searched)
    _carry(model, state.unattributed, _UNATTRIBUTED, report, note, searched, keys_changed)
    searched.names = state.names.answers
    searched.unattributed = state.unattributed.answers
    searched.chains = state.chains
    carried = {binding for binding, group in groups.items() if group & (RecordGroup.NAMES | RecordGroup.UNATTRIBUTED)}
    chains_changed = _update_chains(state, report, asked_keys, keys_changed, changed, searched)
    _carry(model, state.owners, _OWNERS, report, note, searched, {*keys_changed, *carried, *chains_changed})
    for key, stores in copies.items():
        if state.copies.get(key, stores) != stores:
            note(key[2], RecordGroup.VALUES)
    state.copies = copies
    _update_tests(state, report, anew, note)
    _update_homes(state, report, anew, note)
    change = RecordChange(MappingProxyType(groups), report.facts)
    state.change.later = change
    state.change = change
    state.standing = now
    return state


@dataclass(eq=False)
class ChainFacts:
    """
    The roots whose prototypes the values a binding holds that are no built-in objects inherit
    from (`refinery.lib.scripts.js.analysis.intrinsics.binding_chains`), for every binding a search
    of owners asked about: *answers*, *reads* the bindings whose key facts each answer read, and
    *notes* what each read of the model, such as its values, its references and whether code the
    model cannot read may name it, held in *index* by the binding
    (`refinery.lib.scripts.js.analysis.reach.BindingOwner`).
    """
    answers: dict[Binding, Owners] = field(default_factory=dict)
    reads: dict[Binding, frozenset[Binding]] = field(default_factory=dict)
    notes: dict[Binding, ReadNotes] = field(default_factory=dict)
    index: NoteIndex = field(default_factory=NoteIndex)

    def of(self, model: SemanticModel, binding: Binding, fact_of: Callable[[Binding], KeyFact], read: set[Binding]) -> Owners:
        """
        The answer for *binding*, found where none is kept; the bindings whose key facts it read
        are added to *read*.
        """
        if (answer := self.answers.get(binding)) is None:
            found: set[Binding] = set()
            notes = ReadNotes()
            with noting(notes):
                answer = binding_chains(model, binding, fact_of, found)
            settle_every_standing(notes, model.unit_of)
            self.answers[binding] = answer
            if found:
                self.reads[binding] = frozenset(found)
            if notes:
                self.notes[binding] = notes
                self.index.take(BindingOwner(Holder.CHAINS, binding), notes)
        read.update(self.reads.get(binding, ()))
        return answer

    def forget(self, binding: Binding) -> None:
        """
        Drop the answer for *binding* and what it read.
        """
        self.answers.pop(binding, None)
        self.reads.pop(binding, None)
        self.index.drop(BindingOwner(Holder.CHAINS, binding), self.notes.pop(binding, None))

    def agree(self, fresh: ChainFacts) -> bool:
        """
        Whether these answers, kept across updates, give what *fresh*, given from scratch over the
        same model, gives for every binding both answered, and are answered again wherever those
        would be: every binding whose key fact an answer of *fresh* read, and everything it read of
        the model, is one these note it read, and the index holds the notes these keep and no
        others.
        """
        kept = self.answers
        if any(kept[binding] != chains for binding, chains in fresh.answers.items() if binding in kept):
            return False
        for binding, read in fresh.reads.items():
            if binding in kept and not read <= self.reads.get(binding, frozenset()):
                return False
        if not all(notes_cover(self.notes.get(binding), notes) for binding, notes in fresh.notes.items() if binding in kept):
            return False
        rebuilt = NoteIndex()
        for binding, notes in self.notes.items():
            rebuilt.take(BindingOwner(Holder.CHAINS, binding), notes)
        return self.index.holdings() == rebuilt.holdings()


def _update_chains(
    state: RecordState,
    report: ModelChange,
    asked: AbstractSet[Binding],
    keys_changed: AbstractSet[Binding],
    changed: Changed,
    searched: _Searched,
) -> set[Binding]:
    """
    Answer again the prototypes of the values of every binding a search of owners asked about
    (`ChainFacts`) where its values or references changed, which *asked* names, where its notes
    name what changed in the model (*changed*,
    `refinery.lib.scripts.js.analysis.reach.reached_bindings`), or where a key fact it read
    changed (*keys_changed*); forget those of a binding the model dropped; and give the bindings
    whose answer moved.
    """
    model = state.model
    chains = state.chains
    for binding in report.dropped_bindings:
        chains.forget(binding)
    reached = reached_bindings(chains.index, model, changed.including(RecordChange()))
    stale = [
        binding for binding in chains.answers
        if binding in asked or binding in reached or not chains.reads.get(binding, frozenset()).isdisjoint(keys_changed)
    ]
    moved: set[Binding] = set()
    for binding in stale:
        old = chains.answers[binding]
        chains.forget(binding)
        if chains.of(model, binding, searched.key_fact_of, set()) != old:
            moved.add(binding)
    return moved


def _update_homes(
    state: RecordState,
    report: ModelChange,
    anew: Mapping[Binding, set[Node]],
    note: Callable[[Binding, RecordGroup], None],
) -> None:
    """
    Find again the one function holding every reference of a binding a reader asked
    (`BindingRecords.one_function_holding`) where a unit records its references anew (*anew*,
    `refinery.lib.scripts.js.analysis.model.SemanticModel.units_recording_anew`), where its
    references judged as a whole changed, and where the model publishes a change of it; note the
    group of each answer that changed, and forget the answer for a binding the model dropped.
    """
    homes = state.homes
    for binding in report.dropped_bindings:
        homes.pop(binding, None)
    reached = {*report.published_bindings, *anew, *report.rejudged_bindings}
    for binding in reached:
        if binding not in homes:
            continue
        home = _one_function_holding(binding)
        if home is not homes[binding]:
            homes[binding] = home
            note(binding, RecordGroup.ONE_FUNCTION)


def _update_tests(
    state: RecordState,
    report: ModelChange,
    anew: Mapping[Binding, set[Node]],
    note: Callable[[Binding, RecordGroup], None],
) -> None:
    """
    Check again every test a reader asked of a binding a unit records the references of anew
    (*anew*, `refinery.lib.scripts.js.analysis.model.SemanticModel.units_recording_anew`) or whose
    references judged as a whole changed, and note the group of each test that flipped; forget
    every test of a binding the model dropped. The tests of no other binding are looked at.
    """
    model = state.model
    dropped = report.dropped_bindings
    tests = state.tests
    reached = {*dropped, *anew, *report.rejudged_bindings}
    for key in [(binding, test) for binding in reached for test in ReferenceTest]:
        if key not in tests:
            continue
        binding, test = key
        if binding in dropped:
            del tests[key]
            continue
        units = anew.get(binding, set())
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
    test asked of the kept records and every binding whose one function holding its references was
    asked, the answer the fresh ones give.
    """
    if kept.copies != fresh.copies:
        return False
    if not _carried_alike(kept.names, fresh.names) or not _carried_alike(kept.unattributed, fresh.unattributed):
        return False
    if not _carried_alike(kept.owners, fresh.owners) or not kept.chains.agree(fresh.chains):
        return False
    if not kept.keys.agree(fresh.keys, _every_binding(fresh.model)):
        return False
    records = BindingRecords(fresh)
    if not all(records.one_function_holding(binding) is home for binding, home in kept.homes.items()):
        return False
    return all((failing is None) == records.holds(binding, test) for (binding, test), failing in kept.tests.items())
