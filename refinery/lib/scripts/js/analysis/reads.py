"""
The ways in which the computation of one unit of a JavaScript analysis reads what lies outside
the unit. An analysis that computes its result unit by unit, such as the effect summary of one
run, reads the code of the unit itself, and everything else only through a function declared as a
read path (`read_path`), under the kind of fact it reads (`ReadKind`). What a result read outside
its unit is what a result kept across edits depends on there, so every such read has a kind that
says when the result has to be computed again.

A computation that keeps its result across edits computes each unit with notes of what it reads
(`ReadNotes`, `computing`): a read path that names what it reads of (its *subject*) or the facts of
the program it reads notes them at every call, whether or not the answer behind it was kept from an
earlier question; an answer a model keeps whose reads the question does not tell keeps its notes
beside it and hands them on wherever it is taken (`NotedAnswers`). A run of a pass notes only what
it asks and tells the state of the deobfuscation run (`noting_the_run`). Outside such a computation
and inside such a run, a read path of another kind costs a check. One table says where the notes
keep the reads of each kind and which reports of the states kept across edits name a change of
them (`NOTED`, `FACTS_REPORTED`); whatever goes over the notes goes over that table.

The test suite refuses, while a unit is computed, every read of the lists of a binding and of a
node outside the unit that does not happen inside a read path, and every read inside one that the
notes of the unit do not cover.
"""
from __future__ import annotations

import contextlib
import enum
import functools
import inspect
import operator
import typing

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import (
    TYPE_CHECKING,
    AbstractSet,
    Any,
    Callable,
    Generator,
    Generic,
    Hashable,
    Iterable,
    Iterator,
    Mapping,
    NamedTuple,
    TypeVar,
)

from refinery.lib.scripts.js.analysis.changes import (
    EffectChange,
    EffectFact,
    Fact,
    FlowChange,
    ModelChange,
    ProgramFact,
    Published,
    RecordChange,
    RecordGroup,
    ReportChain,
    RunFact,
    ScanChange,
    TamperingChange,
    TamperingFact,
)

if TYPE_CHECKING:
    from refinery.lib.scripts import Node
    from refinery.lib.scripts.js.analysis.model import Binding

__all__ = [
    'FACTS_REPORTED',
    'KINDS_OF_GROUPS',
    'KindOf',
    'NOTED',
    'Noted',
    'NotedAnswers',
    'PARTS_READ',
    'ReadKind',
    'ReadNotes',
    'ReadPath',
    'Reported',
    'computing',
    'covers',
    'noting',
    'noting_the_run',
    'read_path',
    'read_paths',
    'notes_the_code_around',
    'notes_the_run',
    'read_the_code_in',
    'read_the_name',
    'read_the_code_of',
    'settle_every_standing',
    'share',
    'take',
    'watching',
]

_Function = TypeVar('_Function', bound=Callable)
_Key = TypeVar('_Key', bound=Hashable)
_Answer = TypeVar('_Answer')


class ReadKind(enum.Enum):
    """
    The kinds of fact a unit reads outside itself.
    """
    RESOLUTION = 'resolution'
    """
    What a binding is: its kind, its scope and its flags, whether it is a rest parameter, whether
    it is read at all and how, and whether a `with` body names it.
    """
    VALUES = 'values'
    """
    The values a binding may hold: its declarations, its writes and what they store, its indefinite
    writes and dynamic references, the copies Annex B makes of it, and the values these give.
    """
    NAMES = 'names'
    """
    The built-in names a binding may hold through the bindings it takes a value from
    (`refinery.lib.scripts.js.analysis.records.BindingRecords.names_of`).
    """
    UNATTRIBUTED = 'unattributed'
    """
    Whether a binding may hold a built-in object no name leads to
    (`refinery.lib.scripts.js.analysis.records.BindingRecords.may_hold_unattributed`).
    """
    REFERENCES = 'references'
    """
    Where the references of a binding stand and of which kind they are.
    """
    OWNED = 'owned'
    """
    How the references of a binding use it, wherever they stand: whether each keeps a container
    inside, writes a species key, or is a call by name, and what kind of value it holds, which its
    declarations and what they and its writes store decide.
    """
    CALLEE = 'callee'
    """
    The code of a function and of every unit at or below it, read where the unit follows a call
    into the function or judges the function by its code, such as whether a function written in it
    may be called elsewhere.
    """
    CALLS = 'calls'
    """
    The calls of a function: those whose parameters or return the unit follows, the positions its
    value reaches, and whether anything but those can run it. Noted as no fact of its own: what the
    question reads of the names and code it follows is noted where it is read, and the read check
    holds the reads inside it to those notes when the unit is done.
    """
    PROGRAM = 'program'
    """
    A fact about the whole program, by its name.
    """
    VERSION = 'version'
    """
    The answer of a model built for every version of the tree. Only a computation asked again at
    every update for what it read of this kind reads one (`computing`), so what finding the answer
    reads is noted nowhere: only the read itself is.
    """
    STANDING = 'standing'
    """
    A fact about the code around the unit, such as whether it is strict.
    """
    WRITTEN = 'written'
    """
    Whether the write scan finds a global name written, and the keys it finds written on it
    (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites`), read of the name.
    """
    RUN = 'run'
    """
    A fact of the state of the deobfuscation run, by its name
    (`refinery.lib.scripts.js.analysis.changes.RunFact`): what a pass asks about the run, and what
    it tells the run.
    """
    SUMMARY = 'summary'
    """
    What the effect model sums up of a run of a function, or whether it sums one up at all
    (`refinery.lib.scripts.js.analysis.effects.EffectModel.summary_of`), read of the function.
    """
    WRITERS = 'writers'
    """
    The functions whose call may write a binding, themselves or through a callee
    (`refinery.lib.scripts.js.analysis.effects.EffectModel.some_function_can_mutate`), read of
    the binding.
    """
    ONE_FUNCTION = 'one_function'
    """
    The one function whose body holds every read of a binding and every site that stores into it,
    where one does (`refinery.lib.scripts.js.analysis.records.BindingRecords.one_function_holding`).
    """
    GRAPH = 'graph'
    """
    The control-flow graph of the script, of a function or of a field that runs at each
    construction, and what is worked out from that graph alone
    (`refinery.lib.scripts.js.analysis.cfg.JsControlFlowModel`), read of its owner: the own code
    of the owner, which the graph is drawn from, down to the roots of the runs nested in it.
    """
    WHOLE = 'whole'
    """
    The whole program, such as a walk of all of it: noted as such (`ReadNotes.whole`), so that a
    computation reading it is computed again at every later version.
    """
    ADMITTED = 'admitted'
    """
    Whether a call of a function may be run where it is in place, as the answers kept for every
    function of the tree give it (`refinery.lib.scripts.js.deobfuscation.admission.KeptPurity`),
    read of the function. No report of a state the analyses keep names a change of it: those
    answers name the functions whose answer an update changed, which the answers reading them and
    the records of a pass read themselves.
    """


_Item = TypeVar('_Item', bound=Hashable)

_NO_BINDINGS: Mapping[Binding, frozenset[ReadKind]] = MappingProxyType({})
_NO_FUNCTIONS: Mapping[Node, frozenset[ReadKind]] = MappingProxyType({})
_NO_KINDS: frozenset[ReadKind] = frozenset()
_NO_NODES: frozenset[Node] = frozenset()
_NO_NAMES: frozenset[str] = frozenset()
_NO_FACTS: frozenset[Fact] = frozenset()
_NO_TAKEN: Mapping[int, ReadNotes] = MappingProxyType({})
_KINDS: dict[frozenset[ReadKind], frozenset[ReadKind]] = {}
_A_NAME_WHOLE = (ReadKind.RESOLUTION, ReadKind.VALUES, ReadKind.REFERENCES)
_FACT_SETS: dict[frozenset[Fact], frozenset[Fact]] = {}


def _kinds(kinds: frozenset[ReadKind]) -> frozenset[ReadKind]:
    return _KINDS.setdefault(kinds, kinds)


def _added(held: AbstractSet[_Item], item: _Item) -> AbstractSet[_Item]:
    if item in held:
        return held
    if isinstance(held, set):
        held.add(item)
        return held
    return {*held, item}


def _joined(held: AbstractSet[_Item], more: AbstractSet[_Item]) -> AbstractSet[_Item]:
    if more <= held:
        return held
    if not held:
        return more
    if isinstance(held, set):
        held |= more
        return held
    return {*held, *more}


@dataclass(eq=False, slots=True)
class ReadNotes:
    """
    What the computation of one unit, or of one answer kept for many, read outside the unit and
    outside the index a model keeps of the bindings each unit references, each kind of read kept
    where the table of the kinds says (`NOTED`):

    - *bindings*: the kinds of fact read of each binding (`ReadKind`);
    - *functions*: the kinds of fact read of each function, such as its summary
      (`ReadKind.SUMMARY`);
    - *bodies*: the functions whose body was walked, with every unit at or below them;
    - *units*: the units whose code was looked at;
    - *standing*: the nodes the code around which was asked about (`ReadKind.STANDING`), which
      the unit holding each covers;
    - *names*: the global names the write scan was asked about (`ReadKind.WRITTEN`);
    - *facts*: the facts of the program read, those of the semantic model and those of the effect
      model (`refinery.lib.scripts.js.analysis.changes.EffectFact`), and the facts of the state of
      the run (`refinery.lib.scripts.js.analysis.changes.RunFact`);
    - *whole*: whether the whole program was read, which no note narrows;
    - *taken*: the notes of the answers kept for many that the computation took
      (`NotedAnswers`), by their identity, each held once however many computations take it, whose
      reads are read here too (`flattened`).

    Notes are written through their methods only. Notes that read nothing of a part share one
    empty collection for it, and the kinds read of a subject are a set shared by every note of the
    same kinds, so that notes kept for every unit of a large program take little memory. Two notes
    are equal where they note the same reads, the notes they took counted as their own.
    """
    bindings: Mapping[Binding, frozenset[ReadKind]] = field(default_factory=lambda: _NO_BINDINGS)
    functions: Mapping[Node, frozenset[ReadKind]] = field(default_factory=lambda: _NO_FUNCTIONS)
    bodies: AbstractSet[Node] = _NO_NODES
    units: AbstractSet[Node] = _NO_NODES
    standing: AbstractSet[Node] = _NO_NODES
    names: AbstractSet[str] = _NO_NAMES
    facts: AbstractSet[Fact] = _NO_FACTS
    whole: bool = False
    taken: Mapping[int, ReadNotes] = field(default_factory=lambda: _NO_TAKEN)

    def read(self, subject: Hashable, kind: ReadKind) -> None:
        """
        Note a read of the fact of kind *kind* about *subject* where the table of the kinds keeps
        it (`NOTED`): a fact of a binding or of a function, the body of a function for
        `ReadKind.CALLEE`, the code around a node for `ReadKind.STANDING`, and what the write scan
        finds of a global name for `ReadKind.WRITTEN`. A kind that is noted as the facts it names,
        and of no subject, is refused.
        """
        place = NOTED[kind].kept
        if place is None:
            raise TypeError(F'a read of the {kind.value} is noted as the facts it names, not of a subject')
        if place in _MAPS:
            noted = self._map(place)
            kinds = noted.get(subject, _NO_KINDS)
            if kind not in kinds:
                noted[subject] = _kinds(kinds | {kind})
        else:
            setattr(self, place, _added(getattr(self, place), subject))

    def read_name(self, binding: Binding) -> None:
        """
        Note that what *binding* is, what it holds and where it is read and written were read: what
        an answer reads of a name it reasons about as a whole.
        """
        for kind in _A_NAME_WHOLE:
            self.read(binding, kind)

    def reads(self) -> Iterator[tuple[Hashable, ReadKind]]:
        """
        Every read of a subject these notes note themselves, as the subject and the kind of the
        read; the units looked at, the facts and the notes taken are not among them.
        """
        for place, kind in _KEPT_ALONE.items():
            for subject in getattr(self, place):
                yield subject, kind
        for place in _MAPS:
            for subject, kinds in getattr(self, place).items():
                for kind in kinds:
                    yield subject, kind

    def noted(self, subject: Hashable, kind: ReadKind) -> bool:
        """
        Whether these notes note themselves a read of the fact of kind *kind* about *subject*.
        """
        place = NOTED[kind].kept
        if place is None:
            raise TypeError(F'a read of the {kind.value} is noted as the facts it names, not of a subject')
        if place in _MAPS:
            return kind in getattr(self, place).get(subject, _NO_KINDS)
        return subject in getattr(self, place)

    @property
    def only_facts(self) -> bool:
        """
        Whether these notes note facts and nothing else.
        """
        return bool(self.facts) and not (self.whole or self.taken or any(getattr(self, place) for place in _PLACES))

    def looked_at(self, unit: Node) -> None:
        """
        Note that the code of *unit* was looked at.
        """
        self.units = _added(self.units, unit)

    def read_facts(self, facts: frozenset[Fact]) -> None:
        """
        Note that the facts of the program *facts* were read. The facts notes hold are sets shared
        by every note of the same facts.
        """
        held = self.facts
        if facts <= held:
            return
        joined = frozenset(held | facts) if held else facts
        self.facts = _FACT_SETS.setdefault(joined, joined)

    def took(self, other: ReadNotes) -> None:
        """
        Note that the computation took an answer whose notes are *other*.
        """
        if other is self or id(other) in self.taken:
            return
        taken = self.taken
        if not isinstance(taken, dict):
            taken = self.taken = {}
        taken[id(other)] = other

    def leave_out(self, bindings: Iterable[Binding], kinds: AbstractSet[ReadKind]) -> None:
        """
        Forget the reads of the kinds *kinds* of each of *bindings*.
        """
        if not self.bindings:
            return
        noted = self._map('bindings')
        for binding in bindings:
            if (held := noted.get(binding)) is None or held.isdisjoint(kinds):
                continue
            if rest := held - kinds:
                noted[binding] = _kinds(rest)
            else:
                del noted[binding]
        if not noted:
            self.bindings = _NO_BINDINGS

    def settle_standing(self, unit_of: Callable[[Node], Node | None]) -> None:
        """
        Note, for every node the code around which was asked about, that the code of the unit
        *unit_of* gives for it was looked at, and forget the nodes.
        """
        for node in self.standing:
            if (unit := unit_of(node)) is not None:
                self.looked_at(unit)
        self.standing = _NO_NODES

    def _map(self, place: str) -> dict:
        noted = getattr(self, place)
        if not isinstance(noted, dict):
            noted = {}
            setattr(self, place, noted)
        return noted

    def every_fact(self) -> set[Fact]:
        """
        Every fact these notes and the notes they took note, read without joining what else they
        note (`flattened`).
        """
        facts: set[Fact] = set()
        seen: set[int] = set()
        pending: list[ReadNotes] = [self]
        while pending:
            notes = pending.pop()
            if id(notes) in seen:
                continue
            seen.add(id(notes))
            facts.update(notes.facts)
            pending.extend(notes.taken.values())
        return facts

    def flattened(self) -> ReadNotes:
        """
        Every read these notes and the notes they took note, as notes that took none.
        """
        maps: dict[str, dict] = {place: {} for place in _MAPS}
        sets: dict[str, set] = {place: set() for place in _SETS}
        facts: set[Fact] = set()
        whole = False
        seen: set[int] = set()
        pending: list[ReadNotes] = [self]
        while pending:
            notes = pending.pop()
            if id(notes) in seen:
                continue
            seen.add(id(notes))
            for place, joined in maps.items():
                for subject, kinds in getattr(notes, place).items():
                    joined[subject] = joined.get(subject, _NO_KINDS) | kinds
            for place, joined in sets.items():
                joined.update(getattr(notes, place))
            facts.update(notes.facts)
            whole = whole or notes.whole
            pending.extend(notes.taken.values())
        flat = ReadNotes(facts=facts, whole=whole)
        for place, joined in (*maps.items(), *sets.items()):
            setattr(flat, place, joined)
        return flat

    def uncovered(self) -> ReadNotes:
        """
        Every read these notes and the notes they took note (`flattened`), but those that a walk of
        a body they note covers (`covers`), and the looks at the code of a unit at or below such a
        body.
        """
        flat = self.flattened()
        walked: set[Node] = {typing.cast('Node', subject) for subject, kind in flat.reads() if NOTED[kind].body}
        if not walked:
            return flat
        left = ReadNotes(facts=flat.facts, whole=flat.whole)
        for subject, kind in flat.reads():
            if not covers(walked, subject, kind):
                left.read(subject, kind)
        for unit in flat.units:
            if not _at_or_below(unit, walked):
                left.looked_at(unit)
        return left

    def _own(self) -> tuple:
        return (*(getattr(self, place) for place in _PLACES), self.facts, self.whole)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ReadNotes) and self.flattened()._own() == other.flattened()._own()

    def __bool__(self) -> bool:
        return bool(self.facts or self.whole or self.taken or any(getattr(self, place) for place in _PLACES))


_MAPS = (
    'bindings',
    'functions',
)
"""
The fields of `ReadNotes` that keep, for each subject, the kinds of fact read of it.
"""

_SETS = (
    'bodies',
    'units',
    'standing',
    'names',
)
"""
The fields of `ReadNotes` that keep a set of nodes or names: the subjects of the reads of one kind
each, and the units looked at.
"""

_PLACES = _MAPS + _SETS


def _at_or_below(node: Node | None, bodies: AbstractSet[Node]) -> bool:
    while node is not None:
        if node in bodies:
            return True
        node = node.parent
    return False


def covers(walked: AbstractSet[Node], subject: Hashable, kind: ReadKind) -> bool:
    """
    Whether a walk of the body of each function of *walked* covers a read of the kind *kind* of
    *subject*: one whose subject stands at or below one of them (`Noted.stands`), or strictly below
    one where the read walks a body itself. A unit built again, made, looked up again or dropped at
    or below a function reaches every walk of its body
    (`refinery.lib.scripts.js.analysis.reach.reached`), and with it every read so covered.
    """
    noted = NOTED[kind]
    if noted.stands is None:
        return False
    node = noted.stands(subject)
    if noted.body:
        node = node.parent
    return _at_or_below(node, walked)


def settle_every_standing(notes: ReadNotes | None, unit_of: Callable[[Node], Node | None]) -> None:
    """
    Take, in *notes* and every note they took, the nodes whose standing was read as the units
    *unit_of* gives for them (`ReadNotes.settle_standing`), which is what a result kept across edits
    holds.
    """
    if notes is None:
        return
    seen: set[int] = set()
    pending = [notes]
    while pending:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        item.settle_standing(unit_of)
        pending.extend(item.taken.values())


PARTS_READ: dict[ReadKind, Published] = {
    ReadKind.RESOLUTION : Published.DECLARED | Published.DYNAMIC_REFS | Published.REACHED | Published.READ_AT_ALL,
    ReadKind.VALUES     : Published.DECLARED | Published.WRITES | Published.INDEFINITE_WRITES | Published.DYNAMIC_REFS | Published.STORED,
    ReadKind.REFERENCES : Published.READS | Published.WRITES | Published.INDEFINITE_WRITES | Published.DYNAMIC_REFS,
    ReadKind.OWNED      : Published.DECLARED | Published.READS | Published.WRITES | Published.STORED,
}
"""
The parts of what a semantic model publishes of a binding
(`refinery.lib.scripts.js.analysis.changes.Published`) that a read of each kind reads.
"""


class Reported(NamedTuple):
    """
    Where the reports of one state kept across edits name a change of what reads of one kind read
    (`Noted`): the type of the reports of the state
    (`refinery.lib.scripts.js.analysis.changes.ReportChain`, *state*), and what gives, for one
    report of it, the subjects whose reads of the kind it changed (*subjects*).
    """
    state: type[ReportChain]
    subjects: Callable[[Any], Iterable[Any]]


class Noted(NamedTuple):
    """
    How the notes keep the reads of one kind, and what reaches them (`NOTED`):

    - *kept*: the field of `ReadNotes` that keeps them, a map of the kinds read of each subject or
      a set of the subjects; `None` for a kind that is noted as the facts it names, of no subject;
    - *reported*: where the reports of the states kept across edits name a change of them;
    - *body*: whether a read of the kind reads the code of a function and of every unit at or below
      it, which a unit built again, made, looked up again or dropped at or below the function
      reaches instead, as the semantic model reports it;
    - *stands*: where the subject of a read stands in the tree, at or below which a read that walks
      a body covers it (`covers`); `None` where no such read covers it;
    - *around*: whether a read of the kind reads the code around its subject, all of which the
      unit holding the subject covers (`ReadNotes.settle_standing`), which the model builds again
      with that unit.
    """
    kept: str | None
    reported: tuple[Reported, ...] = ()
    body: bool = False
    stands: Callable[[Any], Node] | None = None
    around: bool = False


def _published(kind: ReadKind) -> Reported:
    parts = PARTS_READ[kind]
    return Reported(ModelChange, lambda report: [
        binding for binding, published in report.published_bindings.items() if published & parts
    ])


KINDS_OF_GROUPS: dict[RecordGroup, ReadKind] = {
    RecordGroup.RESOLUTION   : ReadKind.RESOLUTION,
    RecordGroup.VALUES       : ReadKind.VALUES,
    RecordGroup.OWNED        : ReadKind.OWNED,
    RecordGroup.NAMES        : ReadKind.NAMES,
    RecordGroup.UNATTRIBUTED : ReadKind.UNATTRIBUTED,
    RecordGroup.ONE_FUNCTION : ReadKind.ONE_FUNCTION,
}
"""
For each group of what a reader reads of a binding in the records of the bindings
(`refinery.lib.scripts.js.analysis.changes.RecordGroup`), the kind of read whose change the
records report under that group (`NOTED`).
"""


def _grouped(kind: ReadKind) -> Reported:
    group = next(group for group, grouped in KINDS_OF_GROUPS.items() if grouped is kind)
    return Reported(RecordChange, lambda report: [
        binding for binding, groups in report.groups.items() if groups & group
    ])


_MOVED = Reported(ModelChange, lambda report: (*report.moved_units, *report.rejudged_bindings))
_DROPPED = Reported(ModelChange, lambda report: report.dropped_bindings)


def _scope_of(binding: Binding) -> Node:
    return binding.scope.node


def _itself(node: Node) -> Node:
    return node


def _binding(*reported: Reported) -> Noted:
    return Noted('bindings', (*reported, _DROPPED), stands=_scope_of)


NOTED: dict[ReadKind, Noted] = {
    ReadKind.RESOLUTION   : _binding(_published(ReadKind.RESOLUTION), _grouped(ReadKind.RESOLUTION)),
    ReadKind.VALUES       : _binding(_published(ReadKind.VALUES), _grouped(ReadKind.VALUES)),
    ReadKind.NAMES        : _binding(_grouped(ReadKind.NAMES)),
    ReadKind.UNATTRIBUTED : _binding(_grouped(ReadKind.UNATTRIBUTED)),
    ReadKind.REFERENCES   : _binding(_published(ReadKind.REFERENCES), _MOVED),
    ReadKind.OWNED        : _binding(_published(ReadKind.OWNED), _MOVED, _grouped(ReadKind.OWNED)),
    ReadKind.CALLEE       : Noted('bodies', body=True, stands=_itself),
    ReadKind.CALLS        : Noted(None),
    ReadKind.PROGRAM      : Noted(None),
    ReadKind.VERSION      : _binding(),
    ReadKind.STANDING     : Noted('standing', stands=_itself, around=True),
    ReadKind.WRITTEN      : Noted('names', (Reported(ScanChange, lambda report: report.names),)),
    ReadKind.RUN          : Noted(None),
    ReadKind.SUMMARY      : Noted('functions', (Reported(EffectChange, lambda report: report.runs),)),
    ReadKind.WRITERS      : Noted('bindings', (Reported(EffectChange, lambda report: report.writers), _DROPPED)),
    ReadKind.ONE_FUNCTION : _binding(_grouped(ReadKind.ONE_FUNCTION)),
    ReadKind.GRAPH        : Noted('functions', (Reported(FlowChange, lambda report: report.graphs),), stands=_itself),
    ReadKind.WHOLE        : Noted(None),
    ReadKind.ADMITTED     : Noted('functions'),
}
"""
How the notes keep the reads of each kind, and which reports of the states kept across edits name
a change of them (`Noted`). The reads of a binding the semantic model drops are reached, of every
kind. The parts of what the model publishes of a binding that a read of each kind reads
(`PARTS_READ`) are the model's half of this table. A read of a kind kept in no field is noted as
the facts it names, whose reports `FACTS_REPORTED` gives. A walk of a body covers no read of
the functions that may write a binding: a function that calls one of them may stand anywhere.
"""

FACTS_REPORTED: dict[type[Fact], Reported] = {
    ProgramFact   : Reported(ModelChange, lambda report: report.facts),
    EffectFact    : Reported(EffectChange, lambda report: report.facts),
    TamperingFact : Reported(TamperingChange, lambda report: report.facts),
}
"""
Which reports name a change of a fact of each kind: those of the semantic model, those of the
effect model and those of the sites of the built-ins check. No report names a fact of the state of
the run (`refinery.lib.scripts.js.analysis.changes.RunFact`), which the records of a pass read
themselves.
"""


def _reported_alone() -> None:
    """
    Refuse a table of reported facts that misses a kind of fact a computation notes
    (`refinery.lib.scripts.js.analysis.changes.Fact`) other than the facts of the state of the run,
    which the records of a pass read themselves: a fact no report names would never reach the
    results that read it.
    """
    if missing := [kind.__name__ for kind in typing.get_args(Fact) if kind is not RunFact and kind not in FACTS_REPORTED]:
        raise TypeError(F'no report names a change of the facts of kind {", ".join(missing)}')


_reported_alone()


def _kept_alone() -> dict[str, ReadKind]:
    """
    For each set of `ReadNotes` that keeps the subjects of the reads of a kind, that kind (`NOTED`).
    A table that misses a kind, keeps one in a field the notes do not have, or keeps two kinds in
    one set is refused.
    """
    if missing := [kind.value for kind in ReadKind if kind not in NOTED]:
        raise TypeError(F'the table of the kinds of read misses {", ".join(missing)}')
    alone: dict[str, ReadKind] = {}
    for kind, noted in NOTED.items():
        if noted.kept is None or noted.kept in _MAPS:
            continue
        if noted.kept not in _SETS:
            raise TypeError(F'the notes keep no field {noted.kept} for the reads of the {kind.value}')
        if alone.setdefault(noted.kept, kind) is not kind:
            raise TypeError(F'the notes keep the reads of the {kind.value} and the {alone[noted.kept].value} in one set')
    return alone


_KEPT_ALONE = _kept_alone()

_frames: list[ReadNotes] = []

_asked_again: list[AbstractSet[ReadKind]] = []
"""
For each of the notes on `_frames`, the kinds of read the computation noting in them is asked again
for at every update (`computing`).
"""

_noted: list[AbstractSet[ReadKind]] = []
"""
For each of the notes on `_frames`, the kinds of read noted in them.
"""

_VERSIONS = frozenset({ReadKind.VERSION})
_EVERY_KIND = frozenset(ReadKind)
_THE_RUN = frozenset({ReadKind.RUN})

_Watcher = Callable[[object, 'Node | None', ReadNotes, AbstractSet[ReadKind]], contextlib.AbstractContextManager]

_watchers: list[_Watcher] = []


@contextlib.contextmanager
def _frame(
    notes: ReadNotes,
    asked_again: AbstractSet[ReadKind],
    noted: AbstractSet[ReadKind],
) -> Generator[ReadNotes, None, None]:
    _frames.append(notes)
    _asked_again.append(asked_again)
    _noted.append(noted)
    try:
        yield notes
    finally:
        _noted.pop()
        _asked_again.pop()
        _frames.pop()


def noting(notes: ReadNotes, asked_again: AbstractSet[ReadKind] = frozenset()) -> contextlib.AbstractContextManager[ReadNotes]:
    """
    Note in *notes* what every read path called in the block reads, for a computation that is asked
    again at every update for what it read of the kinds *asked_again*.
    """
    return _frame(notes, asked_again, _EVERY_KIND)


def noting_the_run(notes: ReadNotes) -> contextlib.AbstractContextManager[ReadNotes]:
    """
    Note in *notes* what every read path of the state of the deobfuscation run (`ReadKind.RUN`)
    called in the block reads, and the notes of every answer the block takes, for one run of a pass,
    which is asked again at every version. A read of another kind made in the block is noted only by
    the computation it is made in.
    """
    return _frame(notes, _EVERY_KIND, _THE_RUN)


def noting_outside_the_looks(notes: ReadNotes) -> contextlib.AbstractContextManager[ReadNotes]:
    """
    Note in *notes* what every read path called in the block reads outside every look, for one run
    of a pass that looks at one unit at a time (`refinery.lib.scripts.unitpass`), each look of which
    is computed with notes of its own (`computing`): what such a run reads outside its looks, every
    one of its looks read. Neither the run nor a look is asked again at every version.
    """
    return _frame(notes, frozenset(), _EVERY_KIND)


@contextlib.contextmanager
def computing(
    model: object,
    unit: Node | None,
    notes: ReadNotes,
    left_out: AbstractSet[ReadKind] = frozenset(),
    asked_again: AbstractSet[ReadKind] = frozenset(),
) -> Generator[ReadNotes, None, None]:
    """
    Compute the result of *unit* of the analysis of *model*, or of what the analysis reads of the
    whole of it where *unit* is `None`, in the block, noting in *notes* what it reads. The reads of
    the kinds *left_out* of the bindings the code of *unit* references are left out of the notes
    before the block ends: the index the model keeps of the bindings each unit references finds
    the results that read them (`refinery.lib.scripts.js.analysis.reach.reached`). The analysis
    asks the result again at every update for what it read of the kinds *asked_again*: only such a
    result reads the answers of a model built for every version (`ReadKind.VERSION`). Every watcher
    (`watching`) sees the block.
    """
    with contextlib.ExitStack() as stack:
        for watcher in list(_watchers):
            stack.enter_context(watcher(model, unit, notes, left_out))
        stack.enter_context(noting(notes, asked_again))
        yield notes


def apart() -> contextlib.AbstractContextManager[ReadNotes]:
    """
    Compute in the block for none of the computations in progress: what the block reads is noted
    by none of them, and only by the computations made inside the block. A model is built and
    updated apart, whoever asked for it first
    (`refinery.lib.scripts.js.analysis.cache.ModelCache`).
    """
    return _frame(ReadNotes(), frozenset(), frozenset())


def watching(watcher: _Watcher) -> Callable[[], None]:
    """
    Enter *watcher* around every computation of a unit (`computing`) from now on, and return what
    stops it.
    """
    _watchers.append(watcher)
    return lambda: _watchers.remove(watcher)


def _hand_on(notes: ReadNotes) -> None:
    if _frames:
        _frames[-1].took(notes)


def take(notes: ReadNotes) -> None:
    """
    Hand *notes*, those of an answer kept beside no model, to the computation in progress, which
    takes them as it takes those of an answer kept with notes (`NotedAnswers`).
    """
    _hand_on(notes)


def notes_the_run() -> bool:
    """
    Whether the computation in progress notes what it asks and tells the state of the run
    (`ReadKind.RUN`), as a computation made apart from every other does not: one that takes an
    answer kept beyond the computation that worked it out tells the run again what working it out
    told it only where this holds.
    """
    return bool(_frames) and ReadKind.RUN in _noted[-1]


def notes_the_code_around() -> bool:
    """
    Whether the computation in progress notes the code around a node (`ReadKind.STANDING`), where
    `read_the_code_of` and `read_the_code_in` note: a question finds the units it would note only
    where this holds.
    """
    return bool(_frames) and ReadKind.STANDING in _noted[-1]


def read_the_code_of(unit: Node | None) -> None:
    """
    Note, in the computation in progress where it notes the code around a node
    (`notes_the_code_around`), that the code of *unit* was looked at: a question that reads the code
    around a node, wherever the node stands, says so of the unit holding it.
    """
    if unit is not None and notes_the_code_around():
        _frames[-1].looked_at(unit)


def read_the_name(binding: Binding) -> None:
    """
    Note, in the computation in progress, that what *binding* is, what it holds and where it is
    read and written were read (`ReadNotes.read_name`): what a question reasoning about a name as a
    whole reads of it.
    """
    if _frames:
        _frames[-1].read_name(binding)


def read_the_code_in(notes: ReadNotes | None) -> None:
    """
    Note, in the computation in progress where it notes the code around a node
    (`notes_the_code_around`), that the code of every unit *notes* looked at was looked at, in one
    step whatever their number: the units holding the references of one name, which a model finds
    once and every question reading the code around those references hands on.
    """
    if notes is not None and notes_the_code_around():
        _frames[-1].took(notes)


def share(notes: ReadNotes) -> None:
    """
    Hand *notes* to the computation in progress, and the notes of that computation to *notes*: the
    notes of a value kept for many computations, each of which may add to the value while it holds
    it, so that every computation taking the value reads what each one before it read while it held
    the value.
    """
    if _frames:
        taker = _frames[-1]
        taker.took(notes)
        notes.took(taker)


class NotedAnswers(Generic[_Key, _Answer]):
    """
    The answers a model keeps for one question, each with the notes of what computing it read
    (`ReadNotes`), which every computation taking the answer is handed with it, so that a kept
    answer hides none of its reads.
    """

    def __init__(self):
        self._held: dict[_Key, tuple[_Answer, ReadNotes]] = {}

    def answer(self, key: _Key, compute: Callable[[ReadNotes], _Answer]) -> _Answer:
        """
        The answer kept for *key*, computed by *compute* where none is kept yet, which is handed the
        notes to note in what it reads besides its read paths; the notes are handed on to the
        computation the call is made in.
        """
        held = self._held.get(key)
        if held is None:
            notes = ReadNotes()
            with noting(notes):
                answer = compute(notes)
            held = self._held[key] = (answer, notes)
        _hand_on(held[1])
        return held[0]

    def kept(self, key: _Key) -> tuple[_Answer, ReadNotes] | None:
        """
        The answer kept for *key* with the notes of what computing it read, handed to no
        computation, or `None` where none is kept: for a computation that takes the notes into its
        own, such as one search that answers for many keys (`NotedAnswers.keep`).
        """
        return self._held.get(key)

    def keep(self, key: _Key, answer: _Answer, notes: ReadNotes) -> None:
        """
        Keep *answer* for *key* with *notes*, the notes of what working it out read, where one
        computation works out the answers to many keys at once.
        """
        self._held[key] = (answer, notes)

    def forget(self, key: _Key) -> None:
        """
        Forget the answer kept for *key*, if one is.
        """
        self._held.pop(key, None)

    def __contains__(self, key: object) -> bool:
        return key in self._held

    def __iter__(self) -> Iterator[_Key]:
        return iter(self._held)

    def __len__(self) -> int:
        return len(self._held)

    def clear(self) -> None:
        """
        Forget every answer.
        """
        self._held.clear()


class KindOf(NamedTuple):
    """
    The kind of the read a read path makes, taken from each call (`read_path`): the kind *kinds*
    gives for what the argument *argument* names, a parameter followed by the attributes that lead
    from what it holds, joined by dots. A value *kinds* gives no kind for is refused.
    """
    argument: str
    kinds: Mapping[Any, ReadKind]


class ReadPath(NamedTuple):
    """
    A function declared a read path (`read_path`): the function as modules and classes hold it,
    the kind of fact it reads or where each call names it (`KindOf`), the argument naming what it
    reads of, where it notes that, every fact it may note, whatever it answers or by its answer,
    and what a call asks (*asked*): what it reads of, given the arguments of the call, and the kind
    of the read.
    """
    function: Callable
    kind: ReadKind | KindOf
    subject: str | None
    facts: frozenset[Fact]
    asked: Callable[[tuple, dict], tuple[Any, ReadKind]]


_READ_PATHS: list[ReadPath] = []


def _argument(function: Callable, path: str) -> Callable[[tuple, dict], Any]:
    """
    What reads, of the arguments of a call of *function*, what the argument *path* names: a
    parameter followed by the attributes that lead from what it holds, joined by dots; `None` where
    the parameter holds `None` or is not given.
    """
    name, _, rest = path.partition('.')
    position = list(inspect.signature(function).parameters).index(name)
    attributes = operator.attrgetter(rest) if rest else None

    def argument(args: tuple, kwargs: dict) -> Any:
        item = args[position] if position < len(args) else kwargs.get(name)
        if item is not None and attributes is not None:
            item = attributes(item)
        return item
    return argument


def _kind_asked(function: Callable, kind: ReadKind | KindOf) -> Callable[[tuple, dict], ReadKind]:
    """
    What reads, of the arguments of a call of *function*, the kind of the read it makes.
    """
    if isinstance(kind, ReadKind):
        return lambda args, kwargs: kind
    value_of = _argument(function, kind.argument)
    kinds = kind.kinds

    def kind_of(args: tuple, kwargs: dict) -> ReadKind:
        value = value_of(args, kwargs)
        if (read := kinds.get(value)) is None:
            raise TypeError(F'{function.__qualname__} reads, for {value!r}, a fact of no kind')
        return read
    return kind_of


def read_path(
    kind: ReadKind | KindOf,
    subject: str | None = None,
    facts: Iterable[Fact] = (),
    yes: Iterable[RunFact] = (),
    no: Iterable[RunFact] = (),
) -> Callable[[_Function], _Function]:
    """
    Declare the decorated function a read path for facts of *kind*: what it reads while a unit is
    computed is read by that unit as a fact of that kind, or of the kind each call names where
    *kind* says where (`KindOf`). Where *subject* names the parameter holding the binding, function
    or name it reads of, followed by the attributes that lead to it from what the parameter holds
    where it is held there, joined by dots, or *facts* names the facts of the program it reads,
    every call made while a unit is computed with notes (`computing`) notes them; a question
    whose answer is a fact of its own notes the facts *yes* where it answers true and the facts *no*
    where it answers false. A read path of the answers of a model built for every version
    (`ReadKind.VERSION`) names its subject, notes nothing of what it reads itself, and refuses to be
    read by a computation that is not asked again for it at every update. A read path of the whole
    program (`ReadKind.WHOLE`) notes that, every call made while a unit is computed with notes. A
    read path naming a subject for a kind of read that is noted as the facts it names (`NOTED`) is
    refused. A read path that notes nothing is returned as it is.
    """
    noted_facts = frozenset(facts)
    yes_facts = frozenset(yes)
    no_facts = frozenset(no)
    answered = bool(yes_facts or no_facts)
    kinds = set(kind.kinds.values()) if isinstance(kind, KindOf) else {kind}
    if subject is not None and any(NOTED[read].kept is None for read in kinds):
        raise TypeError('a read path names no subject for a kind of read noted as the facts it names')
    if isinstance(kind, KindOf) and (subject is None or ReadKind.VERSION in kinds):
        raise TypeError('a read path whose calls name the kind of its read names its subject, and no model built for every version')
    if kind is ReadKind.VERSION and subject is None:
        raise TypeError('a read path of the answers of a model built for every version names its subject')
    if kind is ReadKind.VERSION and answered:
        raise TypeError('a read path of the answers of a model built for every version notes nothing of its answer')

    def declare(function: _Function) -> _Function:
        kind_asked = _kind_asked(function, kind)
        if subject is None and not noted_facts and not answered and kind is not ReadKind.WHOLE:
            _READ_PATHS.append(ReadPath(function, kind, None, noted_facts, lambda args, kwargs: (None, kind_asked(args, kwargs))))
            return function
        name, _, rest = (subject or '').partition('.')
        position = list(inspect.signature(function).parameters).index(name) if subject else -1
        attributes = operator.attrgetter(rest) if rest else None
        fixed = kind if isinstance(kind, ReadKind) else None
        subject_asked = _argument(function, subject) if subject else lambda args, kwargs: None

        @functools.wraps(function)
        def noted(*args, **kwargs):
            if not _frames:
                return function(*args, **kwargs)
            read = fixed or kind_asked(args, kwargs)
            if read not in _noted[-1]:
                return function(*args, **kwargs)
            notes = _frames[-1]
            if position >= 0:
                item = args[position] if position < len(args) else kwargs.get(name)
                if item is not None and attributes is not None:
                    item = attributes(item)
                if item is not None:
                    notes.read(item, read)
            if noted_facts:
                notes.read_facts(noted_facts)
            if read is ReadKind.WHOLE:
                notes.whole = True
            if read is not ReadKind.VERSION:
                answer = function(*args, **kwargs)
                if answered:
                    notes.read_facts(yes_facts if answer else no_facts)
                return answer
            if ReadKind.VERSION not in _asked_again[-1]:
                raise RuntimeError(
                    'an answer of a model built for every version is read by a computation that is not'
                    ' asked again for it at every update'
                )
            with noting(ReadNotes(), _VERSIONS):
                return function(*args, **kwargs)

        _READ_PATHS.append(ReadPath(
            noted,
            kind,
            subject,
            noted_facts | yes_facts | no_facts,
            lambda args, kwargs: (subject_asked(args, kwargs), kind_asked(args, kwargs)),
        ))
        return typing.cast(_Function, noted)
    return declare


def read_paths() -> tuple[ReadPath, ...]:
    """
    Every function declared a read path (`ReadPath`).
    """
    return tuple(_READ_PATHS)
