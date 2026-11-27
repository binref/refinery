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
and inside such a run, a read path of another kind costs a check.

The test suite refuses, while a unit is computed, every read of the lists of a binding and of a
node outside the unit that does not happen inside a read path, and every read inside one that the
notes of the unit do not cover.
"""
from __future__ import annotations

import contextlib
import enum
import functools
import inspect
import typing

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import (
    TYPE_CHECKING,
    AbstractSet,
    Callable,
    Generator,
    Generic,
    Hashable,
    Iterable,
    Mapping,
    NamedTuple,
    TypeVar,
)

from refinery.lib.scripts.js.analysis.changes import EffectFact, ProgramFact, Published, RunFact

if TYPE_CHECKING:
    from refinery.lib.scripts import Node
    from refinery.lib.scripts.js.analysis.model import Binding

__all__ = [
    'NotedAnswers',
    'PARTS_READ',
    'ReadKind',
    'ReadNotes',
    'ReadPath',
    'computing',
    'noting',
    'noting_the_run',
    'read_path',
    'read_paths',
    'settle_every_standing',
    'share',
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
    The calls of a function whose parameters or return the unit follows.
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


_Item = TypeVar('_Item', bound=Hashable)

_NO_BINDINGS: Mapping[Binding, frozenset[ReadKind]] = MappingProxyType({})
_NO_NODES: frozenset[Node] = frozenset()
_NO_NAMES: frozenset[str] = frozenset()
_NO_FACTS: frozenset[ProgramFact | EffectFact | RunFact] = frozenset()
_NO_TAKEN: Mapping[int, ReadNotes] = MappingProxyType({})
_KINDS: dict[frozenset[ReadKind], frozenset[ReadKind]] = {}
_FACT_SETS: dict[frozenset[ProgramFact | EffectFact | RunFact], frozenset[ProgramFact | EffectFact | RunFact]] = {}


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
    outside the index a model keeps of the bindings each unit references:

    - *bindings*: the kinds of fact read of each binding (`ReadKind`);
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
    empty collection for it, and the kinds read of a binding are a set shared by every note of the
    same kinds, so that notes kept for every unit of a large program take little memory. Two notes
    are equal where they note the same reads, the notes they took counted as their own.
    """
    bindings: Mapping[Binding, frozenset[ReadKind]] = field(default_factory=lambda: _NO_BINDINGS)
    bodies: AbstractSet[Node] = _NO_NODES
    units: AbstractSet[Node] = _NO_NODES
    standing: AbstractSet[Node] = _NO_NODES
    names: AbstractSet[str] = _NO_NAMES
    facts: AbstractSet[ProgramFact | EffectFact | RunFact] = _NO_FACTS
    whole: bool = False
    taken: Mapping[int, ReadNotes] = field(default_factory=lambda: _NO_TAKEN)

    def read(self, subject: Binding | Node | str, kind: ReadKind) -> None:
        """
        Note a read of the fact of kind *kind* about *subject*: the body of a function for
        `ReadKind.CALLEE`, the code around a node for `ReadKind.STANDING`, what the write scan finds
        of a global name for `ReadKind.WRITTEN`, and a fact of a binding otherwise.
        """
        if kind is ReadKind.CALLEE:
            self.bodies = _added(self.bodies, typing.cast('Node', subject))
        elif kind is ReadKind.STANDING:
            self.standing = _added(self.standing, typing.cast('Node', subject))
        elif kind is ReadKind.WRITTEN:
            self.names = _added(self.names, typing.cast(str, subject))
        else:
            binding = typing.cast('Binding', subject)
            bindings = self._bindings()
            kinds = bindings.get(binding, frozenset())
            if kind not in kinds:
                bindings[binding] = _kinds(kinds | {kind})

    def looked_at(self, unit: Node) -> None:
        """
        Note that the code of *unit* was looked at.
        """
        self.units = _added(self.units, unit)

    def read_facts(self, facts: frozenset[ProgramFact | EffectFact | RunFact]) -> None:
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
        noted = self._bindings()
        for binding in bindings:
            if (held := noted.get(binding)) is None:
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

    def _bindings(self) -> dict[Binding, frozenset[ReadKind]]:
        bindings = self.bindings
        if not isinstance(bindings, dict):
            bindings = self.bindings = {}
        return bindings

    def flattened(self) -> ReadNotes:
        """
        Every read these notes and the notes they took note, as notes that took none.
        """
        bindings: dict[Binding, frozenset[ReadKind]] = {}
        bodies: set[Node] = set()
        units: set[Node] = set()
        standing: set[Node] = set()
        names: set[str] = set()
        facts: set[ProgramFact | EffectFact | RunFact] = set()
        whole = False
        seen: set[int] = set()
        pending: list[ReadNotes] = [self]
        while pending:
            notes = pending.pop()
            if id(notes) in seen:
                continue
            seen.add(id(notes))
            for binding, kinds in notes.bindings.items():
                bindings[binding] = bindings.get(binding, frozenset()) | kinds
            bodies.update(notes.bodies)
            units.update(notes.units)
            standing.update(notes.standing)
            names.update(notes.names)
            facts.update(notes.facts)
            whole = whole or notes.whole
            pending.extend(notes.taken.values())
        return ReadNotes(bindings, bodies, units, standing, names, facts, whole)

    def _own(self) -> tuple:
        return self.bindings, self.bodies, self.units, self.standing, self.names, self.facts, self.whole

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ReadNotes) and self.flattened()._own() == other.flattened()._own()

    def __bool__(self) -> bool:
        return bool(
            self.bindings
            or self.bodies
            or self.units
            or self.standing
            or self.names
            or self.facts
            or self.whole
            or self.taken
        )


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

    def __contains__(self, key: object) -> bool:
        return key in self._held

    def __len__(self) -> int:
        return len(self._held)

    def clear(self) -> None:
        """
        Forget every answer.
        """
        self._held.clear()


class ReadPath(NamedTuple):
    """
    A function declared a read path (`read_path`): the function as modules and classes hold it,
    the kind of fact it reads, the name of the parameter holding what it reads of, where it notes
    that, and every fact it may note, whatever it answers or by its answer.
    """
    function: Callable
    kind: ReadKind
    subject: str | None
    facts: frozenset[ProgramFact | EffectFact | RunFact]


_READ_PATHS: list[ReadPath] = []


def read_path(
    kind: ReadKind,
    subject: str | None = None,
    facts: Iterable[ProgramFact | EffectFact | RunFact] = (),
    yes: Iterable[RunFact] = (),
    no: Iterable[RunFact] = (),
) -> Callable[[_Function], _Function]:
    """
    Declare the decorated function a read path for facts of *kind*: what it reads while a unit is
    computed is read by that unit as a fact of that kind. Where *subject* names the parameter
    holding the binding, function or name it reads of, or *facts* names the facts of the program it
    reads, every call made while a unit is computed with notes (`computing`) notes them; a question
    whose answer is a fact of its own notes the facts *yes* where it answers true and the facts *no*
    where it answers false. A read path of the answers of a model built for every version
    (`ReadKind.VERSION`) names its subject, notes nothing of what it reads itself, and refuses to be
    read by a computation that is not asked again for it at every update. A read path that notes
    nothing is returned as it is.
    """
    noted_facts = frozenset(facts)
    yes_facts = frozenset(yes)
    no_facts = frozenset(no)
    answered = bool(yes_facts or no_facts)
    if kind is ReadKind.VERSION and subject is None:
        raise TypeError('a read path of the answers of a model built for every version names its subject')
    if kind is ReadKind.VERSION and answered:
        raise TypeError('a read path of the answers of a model built for every version notes nothing of its answer')

    def declare(function: _Function) -> _Function:
        if subject is None and not noted_facts and not answered:
            _READ_PATHS.append(ReadPath(function, kind, None, noted_facts))
            return function
        name = subject or ''
        position = list(inspect.signature(function).parameters).index(name) if subject else -1

        @functools.wraps(function)
        def noted(*args, **kwargs):
            if not _frames or kind not in _noted[-1]:
                return function(*args, **kwargs)
            notes = _frames[-1]
            if position >= 0:
                item = args[position] if position < len(args) else kwargs.get(name)
                if item is not None:
                    notes.read(item, kind)
            if noted_facts:
                notes.read_facts(noted_facts)
            if kind is not ReadKind.VERSION:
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

        _READ_PATHS.append(ReadPath(noted, kind, subject, noted_facts | yes_facts | no_facts))
        return typing.cast(_Function, noted)
    return declare


def read_paths() -> tuple[ReadPath, ...]:
    """
    Every function declared a read path (`ReadPath`).
    """
    return tuple(_READ_PATHS)
