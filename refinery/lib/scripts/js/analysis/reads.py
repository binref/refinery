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
beside it and hands them on wherever it is taken (`NotedAnswers`). Outside such a computation, a
read path costs a check.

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
from typing import (
    TYPE_CHECKING,
    Callable,
    Generator,
    Generic,
    Hashable,
    Iterable,
    NamedTuple,
    TypeVar,
)

from refinery.lib.scripts.js.analysis.changes import ProgramFact, Published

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
    'read_path',
    'read_paths',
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
    it is read at all and how.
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
    inside, writes a species key, or is a call by name, and what kind of value it holds.
    """
    CALLEE = 'callee'
    """
    The body of a function a call reaches, read where the unit follows the call into it.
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
    The answer of a model built for every version of the tree.
    """
    MAINTAINED = 'maintained'
    """
    A fact kept about a run from the units nested in it: whether a function made in it may run
    elsewhere.
    """
    STANDING = 'standing'
    """
    A fact about the code around the unit, such as whether it is strict.
    """


@dataclass(eq=False)
class ReadNotes:
    """
    What the computation of one unit, or of one answer kept for many, read outside the unit and
    outside the index a model keeps of the bindings each unit references:

    - *bindings*: the kinds of fact read of each binding (`ReadKind`);
    - *bodies*: the functions whose body was walked, with every unit at or below them;
    - *units*: the units whose code was looked at;
    - *standing*: the nodes the code around which was asked about (`ReadKind.STANDING`), which
      the unit holding each covers;
    - *facts*: the facts of the program read;
    - *whole*: whether the whole program was read, which no note narrows;
    - *taken*: the notes of the answers kept for many that the computation took
      (`NotedAnswers`), each held once however many computations take it, whose reads are read
      here too (`flattened`).

    Two notes are equal where they note the same reads, the notes they took counted as their own.
    """
    bindings: dict[Binding, set[ReadKind]] = field(default_factory=dict)
    bodies: set[Node] = field(default_factory=set)
    units: set[Node] = field(default_factory=set)
    standing: set[Node] = field(default_factory=set)
    facts: set[ProgramFact] = field(default_factory=set)
    whole: bool = False
    taken: list[ReadNotes] = field(default_factory=list)

    def read(self, subject: Binding | Node, kind: ReadKind) -> None:
        """
        Note a read of the fact of kind *kind* about *subject*: the body of a function for
        `ReadKind.CALLEE`, the code around a node for `ReadKind.STANDING`, and a fact of a binding
        otherwise.
        """
        if kind is ReadKind.CALLEE:
            self.bodies.add(typing.cast('Node', subject))
        elif kind is ReadKind.STANDING:
            self.standing.add(typing.cast('Node', subject))
        else:
            self.bindings.setdefault(typing.cast('Binding', subject), set()).add(kind)

    def took(self, other: ReadNotes) -> None:
        """
        Note that the computation took an answer whose notes are *other*.
        """
        if other is not self and not any(taken is other for taken in self.taken):
            self.taken.append(other)

    def flattened(self) -> ReadNotes:
        """
        Every read these notes and the notes they took note, as notes that took none.
        """
        flat = ReadNotes()
        seen: set[int] = set()
        pending: list[ReadNotes] = [self]
        while pending:
            notes = pending.pop()
            if id(notes) in seen:
                continue
            seen.add(id(notes))
            for binding, kinds in notes.bindings.items():
                flat.bindings.setdefault(binding, set()).update(kinds)
            flat.bodies.update(notes.bodies)
            flat.units.update(notes.units)
            flat.standing.update(notes.standing)
            flat.facts.update(notes.facts)
            flat.whole = flat.whole or notes.whole
            pending.extend(notes.taken)
        return flat

    def _own(self) -> tuple:
        return self.bindings, self.bodies, self.units, self.standing, self.facts, self.whole

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ReadNotes) and self.flattened()._own() == other.flattened()._own()

    def __bool__(self) -> bool:
        return bool(
            self.bindings
            or self.bodies
            or self.units
            or self.standing
            or self.facts
            or self.whole
            or self.taken
        )


PARTS_READ: dict[ReadKind, Published] = {
    ReadKind.RESOLUTION : Published.DECLARED | Published.REACHED | Published.READ_AT_ALL,
    ReadKind.VALUES     : Published.DECLARED | Published.WRITES | Published.INDEFINITE_WRITES | Published.DYNAMIC_REFS | Published.STORED,
    ReadKind.REFERENCES : Published.READS | Published.WRITES | Published.INDEFINITE_WRITES | Published.DYNAMIC_REFS,
    ReadKind.OWNED      : Published.READS | Published.WRITES,
}
"""
The parts of what a semantic model publishes of a binding
(`refinery.lib.scripts.js.analysis.changes.Published`) that a read of each kind reads.
"""

_frames: list[ReadNotes] = []

_watchers: list[Callable[[object, Node | None, ReadNotes], contextlib.AbstractContextManager]] = []


@contextlib.contextmanager
def noting(notes: ReadNotes) -> Generator[ReadNotes, None, None]:
    """
    Note in *notes* what every read path called in the block reads.
    """
    _frames.append(notes)
    try:
        yield notes
    finally:
        _frames.pop()


@contextlib.contextmanager
def computing(model: object, unit: Node | None, notes: ReadNotes) -> Generator[ReadNotes, None, None]:
    """
    Compute the result of *unit* of the analysis of *model*, or of what the analysis reads of the
    whole of it where *unit* is `None`, in the block, noting in *notes* what it reads. Every watcher
    (`watching`) sees the block.
    """
    with contextlib.ExitStack() as stack:
        for watcher in list(_watchers):
            stack.enter_context(watcher(model, unit, notes))
        stack.enter_context(noting(notes))
        yield notes


def watching(
    watcher: Callable[[object, Node | None, ReadNotes], contextlib.AbstractContextManager],
) -> Callable[[], None]:
    """
    Enter *watcher* around every computation of a unit (`computing`) from now on, and return what
    stops it.
    """
    _watchers.append(watcher)
    return lambda: _watchers.remove(watcher)


def _hand_on(notes: ReadNotes) -> None:
    if _frames:
        _frames[-1].took(notes)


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
    that, and the facts of the program it reads.
    """
    function: Callable
    kind: ReadKind
    subject: str | None
    facts: frozenset[ProgramFact]


_READ_PATHS: list[ReadPath] = []


def read_path(
    kind: ReadKind,
    subject: str | None = None,
    facts: Iterable[ProgramFact] = (),
) -> Callable[[_Function], _Function]:
    """
    Declare the decorated function a read path for facts of *kind*: what it reads while a unit is
    computed is read by that unit as a fact of that kind. Where *subject* names the parameter
    holding the binding or function it reads of, or *facts* names the facts of the program it
    reads, every call made while a unit is computed with notes (`computing`) notes them. A read
    path that notes nothing is returned as it is.
    """
    noted_facts = frozenset(facts)

    def declare(function: _Function) -> _Function:
        if subject is None and not noted_facts:
            _READ_PATHS.append(ReadPath(function, kind, None, noted_facts))
            return function
        name = subject or ''
        position = list(inspect.signature(function).parameters).index(name) if subject else -1

        @functools.wraps(function)
        def noted(*args, **kwargs):
            if _frames:
                notes = _frames[-1]
                if position >= 0:
                    item = args[position] if position < len(args) else kwargs.get(name)
                    if item is not None:
                        notes.read(item, kind)
                if noted_facts:
                    notes.facts.update(noted_facts)
            return function(*args, **kwargs)

        _READ_PATHS.append(ReadPath(noted, kind, subject, noted_facts))
        return typing.cast(_Function, noted)
    return declare


def read_paths() -> tuple[ReadPath, ...]:
    """
    Every function declared a read path (`ReadPath`).
    """
    return tuple(_READ_PATHS)
