"""
Which results of a JavaScript analysis kept across edits an update has to compute again: the notes
of what each result read outside its unit (`refinery.lib.scripts.js.analysis.reads.ReadNotes`),
taken by what they name (`NoteIndex`), and the results reached through them by what changed in the
states kept across edits since a reader stood at their reports (`reached`,
`refinery.lib.scripts.js.analysis.changes.Changed`). The write scan
(`refinery.lib.scripts.js.analysis.writescan`) and the effect model keep their notes here. A result
is held by its node and by what it is (`Holder`): a function is a unit with a part of its own and a
run with a last step of its own, and each holds notes of its own.
"""
from __future__ import annotations

import enum
import functools

from dataclasses import dataclass, field
from typing import (
    AbstractSet,
    Callable,
    Generic,
    Hashable,
    Iterable,
    Iterator,
    Mapping,
    NamedTuple,
    TypeVar,
)

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.changes import (
    Changed,
    Fact,
    ModelChange,
    RecordChange,
    ReportChain,
    Unknown,
)
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reads import (
    FACTS_REPORTED,
    NOTED,
    NotedAnswers,
    ReadKind,
    ReadNotes,
    settle_every_standing,
)

__all__ = [
    'BindingOwner',
    'Holder',
    'KeptAnswers',
    'KeptReadTest',
    'NoteIndex',
    'Owner',
    'REFERENCED_KINDS',
    'holders',
    'reached',
    'reached_bindings',
    'readers_of_the_code_of',
]


class Holder(enum.Enum):
    """
    What holds notes beside its node (`Owner`): the part of a unit; the last step of the summary
    of a run, which reads the run as a whole; the flow of the value of a place where code may run,
    which reads every position the value reaches; a store on the global object, which reads where
    it stands; the places of a program, as its facts list them, held by its root; or an answer
    kept across edits about the node, such as whether a call of a function may be run. What a
    binding holds as a key, and the prototypes its values inherit from, are held beside the binding
    (`BindingOwner`, `refinery.lib.scripts.js.analysis.keykinds.KeyFacts`,
    `refinery.lib.scripts.js.analysis.records.ChainFacts`).
    """
    PART = 'part'
    LAST_STEP = 'last_step'
    FLOW = 'flow'
    STORE = 'store'
    PLACES = 'places'
    ANSWER = 'answer'
    KEYS = 'keys'
    CHAINS = 'chains'


Owner = tuple[Holder, Node]
"""
A result that holds notes: what it is, and the node of its unit or of its run.
"""


class BindingOwner(NamedTuple):
    """
    A result about a binding that holds notes: what it is, and the binding.
    """
    holder: Holder
    binding: Binding


_Key = Node | Owner | BindingOwner | int
"""
What holds notes in the index: the part of a unit, as its node; the last step of a run, as its
`Owner`; a result about a binding, as its `BindingOwner`; or the identity of the notes of an answer
kept for many that results took.
"""

_Held = _Key | set[_Key]
"""
The holders of one entry of the index: one holder as it is, several in a set.
"""

_Answer = TypeVar('_Answer')


def _stored(holder: Owner | BindingOwner | int) -> _Key:
    if isinstance(holder, BindingOwner):
        return holder
    if isinstance(holder, tuple) and holder[0] is Holder.PART:
        return holder[1]
    return holder


def _put(index: dict, key: object, holder: _Key) -> None:
    held = index.get(key)
    if held is None:
        index[key] = holder
    elif isinstance(held, set):
        held.add(holder)
    elif held != holder:
        index[key] = {held, holder}


def _pull(index: dict, key: object, holder: _Key) -> None:
    held = index.get(key)
    if held is None:
        return
    if isinstance(held, set):
        held.discard(holder)
        if len(held) == 1:
            index[key] = next(iter(held))
        elif not held:
            del index[key]
    elif held == holder:
        del index[key]


def holders(held: _Held | None) -> Iterable[_Key]:
    """
    The holders of one entry of the index (`NoteIndex`).
    """
    if held is None:
        return ()
    return held if isinstance(held, set) else (held,)


REFERENCED_KINDS = frozenset(
    kind for kind, noted in NOTED.items() if any(reported.state is RecordChange for reported in noted.reported)
)
"""
The kinds of read of the bindings the code of a unit references that `reached` can find the units
by (its *referenced*): those whose change the report of an update of the records of the bindings
names (`refinery.lib.scripts.js.analysis.reads.NOTED`). No other kind is.
"""

_BODIES = tuple(kind for kind, noted in NOTED.items() if noted.body)
"""
The kinds of read that read the code of a function and of every unit at or below it.
"""


@dataclass(eq=False)
class NoteIndex:
    """
    The notes of every result (`refinery.lib.scripts.js.analysis.reads.ReadNotes`) taken by what
    they name, so that an update finds the results a change reaches: per kind of read and subject,
    the holders whose notes name that read of it (*subjects*), so that a change of one part of a
    binding costs the holders that read that part; per unit the holders that looked at its code;
    per fact the holders that read it; and the holders that read the whole program.
    A holder is a result (`Owner`), whose notes the result holds and which the part of a unit is
    held as by its node, or the notes of an answer kept for many that results took
    (`refinery.lib.scripts.js.analysis.reads.ReadNotes.taken`), indexed once with the holders that
    took them (*takers*) and the number of results among them (*results*), however many results
    take the answer, and held here (*taken*) while one does, through any number of answers. An entry
    with one holder holds it as it is, and one with several a set of them (`holders`).
    """
    taken: dict[int, ReadNotes] = field(default_factory=dict)
    takers: dict[int, set[_Key]] = field(default_factory=dict)
    results: dict[int, int] = field(default_factory=dict)
    subjects: dict[ReadKind, dict[Hashable, _Held]] = field(default_factory=lambda: {
        kind: {} for kind, noted in NOTED.items() if noted.kept is not None
    })
    units: dict[Node, _Held] = field(default_factory=dict)
    facts: dict[Fact, _Held] = field(default_factory=dict)
    whole: set[_Key] = field(default_factory=set)

    def take(self, holder: Owner | BindingOwner | int, notes: ReadNotes | None) -> None:
        """
        Index *notes*, held by *holder*, which has none indexed, and the notes of every answer they
        take through any number of answers that the index holds no notes of yet, one after the
        other: an answer may take another through a chain of any length.
        """
        if notes is None:
            return
        subjects = self.subjects
        pending: list[tuple[Owner | BindingOwner | int, ReadNotes]] = [(holder, notes)]
        while pending:
            holding, held = pending.pop()
            key = _stored(holding)
            for subject, kind in held.reads():
                _put(subjects[kind], subject, key)
            for looked in held.units:
                _put(self.units, looked, key)
            for fact in held.facts:
                _put(self.facts, fact, key)
            if held.whole:
                self.whole.add(key)
            result = not isinstance(key, int)
            for taken in held.taken.values():
                noted = id(taken)
                takers = self.takers.get(noted)
                if takers is None:
                    self.takers[noted] = {key}
                    self.results[noted] = int(result)
                    self.taken[noted] = taken
                    pending.append((noted, taken))
                elif key not in takers:
                    takers.add(key)
                    self.results[noted] += result

    def drop(self, holder: Owner | BindingOwner | int, notes: ReadNotes | None) -> None:
        """
        Forget the notes *notes* that *holder* holds, and the notes of every answer that no result
        takes any more through any number of answers: the notes of a value kept for many take the
        notes of every computation taking it (`refinery.lib.scripts.js.analysis.reads.share`), so
        that two answers may take each other while no result takes either.
        """
        if notes is None:
            return
        released = self._pull_every_read(_stored(holder), notes)
        while released:
            noted = released.pop()
            if noted in self.takers and not self._taken_by_a_result(noted):
                del self.takers[noted]
                del self.results[noted]
                released.extend(self._pull_every_read(noted, self.taken.pop(noted)))

    def _taken_by_a_result(self, noted: int) -> bool:
        """
        Whether a result takes the answer whose notes are indexed as *noted*, itself or through any
        number of answers that no result takes themselves.
        """
        if self.results[noted]:
            return True
        taken = False
        seen = {noted}
        pending = [noted]
        while pending:
            for holder in self.takers[pending.pop()]:
                if not isinstance(holder, int) or holder in seen:
                    continue
                seen.add(holder)
                if self.results[holder]:
                    taken = True
                else:
                    pending.append(holder)
        return taken

    def _pull_every_read(self, key: _Key, notes: ReadNotes) -> list[int]:
        """
        Forget every read the notes *notes* that *key* holds note, and return the answers they took,
        which *key* no longer takes.
        """
        subjects = self.subjects
        for subject, kind in notes.reads():
            _pull(subjects[kind], subject, key)
        for looked in notes.units:
            _pull(self.units, looked, key)
        for fact in notes.facts:
            _pull(self.facts, fact, key)
        self.whole.discard(key)
        result = not isinstance(key, int)
        released: list[int] = []
        for taken in notes.taken.values():
            noted = id(taken)
            takers = self.takers.get(noted)
            if takers is not None and key in takers:
                takers.discard(key)
                self.results[noted] -= result
                released.append(noted)
        return released

    def states_named(self) -> set[type[ReportChain]]:
        """
        The states kept across edits whose reports name a change of something the notes held here
        name (`refinery.lib.scripts.js.analysis.reads.NOTED`, `FACTS_REPORTED`).
        """
        named: set[type[ReportChain]] = set()
        for kind, entries in self.subjects.items():
            if entries:
                named.update(reported.state for reported in NOTED[kind].reported)
        for fact in self.facts:
            if (reported := FACTS_REPORTED.get(type(fact))) is not None:
                named.add(reported.state)
        return named

    def held(self, subject: Hashable, kind: ReadKind) -> _Held | None:
        """
        The holders whose notes name a read of the kind *kind* of *subject*.
        """
        return self.subjects[kind].get(subject)

    def owners_of(self, holders: Iterable[_Key]) -> set[Owner]:
        """
        The results held by a node (`Owner`) that *holders* are, or that took notes from them,
        through any number of answers.
        """
        return {owner for owner in self._results_of(holders) if not isinstance(owner, BindingOwner)}

    def binding_owners_of(self, holders: Iterable[_Key]) -> set[BindingOwner]:
        """
        The results about a binding (`BindingOwner`) that *holders* are, or that took notes from
        them, through any number of answers.
        """
        return {owner for owner in self._results_of(holders) if isinstance(owner, BindingOwner)}

    def _results_of(self, holders: Iterable[_Key]) -> set[Owner | BindingOwner]:
        """
        The results *holders* are, or that took notes from them, through any number of answers.
        """
        found: set[Owner | BindingOwner] = set()
        seen: set[int] = set()
        pending = list(holders)
        while pending:
            holder = pending.pop()
            if isinstance(holder, int):
                if holder not in seen:
                    seen.add(holder)
                    pending.extend(self.takers.get(holder, ()))
            elif isinstance(holder, tuple):
                found.add(holder)
            else:
                found.add((Holder.PART, holder))
        return found

    def holdings(self) -> dict[tuple[str, object], dict[Owner | BindingOwner, frozenset[ReadKind]]]:
        """
        What the index holds, each holder taken to the results it stands for, so that two indexes
        built over the same notes compare equal however their answers kept for many are held: per
        read of a subject, unit looked at, fact and the whole program, the results whose notes name
        it, those held by a node and those about a binding, with the kinds of read they name of a
        subject.
        """
        owned: dict[tuple[str, object], dict[Owner | BindingOwner, frozenset[ReadKind]]] = {}

        def add(where: tuple[str, object], holder: _Key, kinds: frozenset[ReadKind]) -> None:
            entry = owned.setdefault(where, {})
            for owner in self._results_of([holder]):
                entry[owner] = entry.get(owner, frozenset()) | kinds

        for kind, held_of in self.subjects.items():
            for subject, held in held_of.items():
                for holder in holders(held):
                    add(('subject', subject), holder, frozenset({kind}))
        for category, entries in (('unit', self.units), ('fact', self.facts)):
            for key, held in entries.items():
                for holder in holders(held):
                    add((category, key), holder, frozenset())
        for holder in self.whole:
            add(('whole', None), holder, frozenset())
        return owned


class KeptAnswers(Generic[_Answer]):
    """
    The answers a state kept across edits keeps for one question about nodes
    (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`), each with the notes of what working it
    out read, which the index of the state (*index*) holds under the result the node and *holder*
    are (`Owner`) from the answer being worked out until it is forgotten, settled as a result kept
    across edits holds them (`refinery.lib.scripts.js.analysis.reads.settle_every_standing`).
    """

    def __init__(self, index: NoteIndex, holder: Holder):
        self._answers: NotedAnswers[Node, _Answer] = NotedAnswers()
        self._index = index
        self._holder = holder
        self._unsettled: list[Node] = []

    def answer(
        self,
        node: Node,
        compute: Callable[[ReadNotes], _Answer],
        unit_of: Callable[[Node], Node | None],
        taken: Callable[[_Answer], object] | None = None,
    ) -> _Answer:
        """
        The answer kept for *node*, worked out by *compute* where none is kept, whose notes are then
        settled, finding the unit holding a node with *unit_of*, and indexed, and *taken* is handed
        the answer.
        """
        answers = self._answers
        new = node not in answers
        answer = answers.answer(node, compute)
        if new and (held := answers.kept(node)) is not None:
            settle_every_standing(held[1], unit_of)
            self._index.take((self._holder, node), held[1])
            if taken is not None:
                taken(answer)
        return answer

    def answer_unsettled(self, node: Node, compute: Callable[[ReadNotes], _Answer]) -> _Answer:
        """
        The answer kept for *node*, worked out by *compute* where none is kept, for a computation in
        progress that takes its notes: they are settled and indexed only by the next `settle`, since
        settling them changes notes that computation is checked against.
        """
        answers = self._answers
        if node not in answers:
            self._unsettled.append(node)
        return answers.answer(node, compute)

    def unsettled(self) -> list[tuple[Node, ReadNotes]]:
        """
        Every answer `answer_unsettled` worked out since the last `settle`, by its node, with its
        notes.
        """
        return [(node, held[1]) for node in self._unsettled if (held := self._answers.kept(node)) is not None]

    def settle(self, unit_of: Callable[[Node], Node | None]) -> None:
        """
        Settle and index the notes of every answer `answer_unsettled` worked out since the last
        settle, as `answer` does, finding the unit holding a node with *unit_of*.
        """
        unsettled, self._unsettled = self._unsettled, []
        for node in unsettled:
            if (held := self._answers.kept(node)) is not None:
                settle_every_standing(held[1], unit_of)
                self._index.take((self._holder, node), held[1])

    def kept(self, node: Node) -> tuple[_Answer, ReadNotes] | None:
        """
        The answer kept for *node* with its notes, or `None` where none is kept.
        """
        return self._answers.kept(node)

    def keep(self, node: Node, answer: _Answer, notes: ReadNotes, unit_of: Callable[[Node], Node | None]) -> None:
        """
        Keep *answer* for *node*, worked out apart from this state with *notes*, which are settled
        and indexed as those of an answer worked out here (`answer`).
        """
        self.forget(node)
        settle_every_standing(notes, unit_of)
        self._answers.keep(node, answer, notes)
        self._index.take((self._holder, node), notes)

    def forget(self, node: Node) -> tuple[_Answer, ReadNotes] | None:
        """
        Forget the answer kept for *node* and take its notes out of the index; the answer forgotten
        with its notes, or `None` where none was kept.
        """
        held = self._answers.kept(node)
        if held is not None:
            self._answers.forget(node)
            self._index.drop((self._holder, node), held[1])
        return held

    def index_into(self, index: NoteIndex) -> None:
        """
        Take the notes of every answer kept into *index*, as the index of the state holds them.
        """
        for node in self._answers:
            if (held := self._answers.kept(node)) is not None:
                index.take((self._holder, node), held[1])

    def __contains__(self, node: object) -> bool:
        return node in self._answers

    def __iter__(self) -> Iterator[Node]:
        return iter(self._answers)

    def __len__(self) -> int:
        return len(self._answers)


def _first_failing(reads: Iterable[Node], passes: Callable[[Node], bool]) -> Node | None:
    return next((read for read in reads if not passes(read)), None)


class KeptReadTest:
    """
    A test over the reads of the bindings a state kept across edits asks it of, which holds for a
    binding where every read of it passes. The answer for each read is kept with the notes of what
    working it out read (*reads*, `KeptAnswers`) and with the binding it was asked for, and for each
    binding asked, the first read found failing, or `None` where every read passes (*failing*). An
    update asks again only the reads whose answers its changes reached and the reads of a binding in
    the units recording its references anew (`update`); the reads of a binding are walked again
    only where its references judged as a whole changed or where the read found failing passes now
    or left it. A binding no reader asks about any more is forgotten with the answers about its
    reads (`forget`).
    """

    def __init__(self, index: NoteIndex, holder: Holder):
        self.reads: KeptAnswers[bool] = KeptAnswers(index, holder)
        self.failing: dict[Binding, Node | None] = {}
        self._asked: dict[Node, Binding] = {}
        self._asked_of: dict[Binding, dict[Node, None]] = {}

    def passes(
        self,
        binding: Binding,
        read: Node,
        compute: Callable[[ReadNotes], bool],
        unit_of: Callable[[Node], Node | None],
    ) -> bool:
        """
        Whether the read *read* of *binding* passes the test: the answer kept, where it was asked
        for the same binding, or else the one *compute* works out (`KeptAnswers.answer`).
        """
        if self._asked.get(read, binding) is not binding:
            self._forget_read(read)
        self._asked[read] = binding
        self._asked_of.setdefault(binding, {})[read] = None
        return self.reads.answer(read, compute, unit_of)

    def forget(self, binding: Binding) -> None:
        """
        Forget the answer about *binding* and the answers about every read asked for it.
        """
        self.failing.pop(binding, None)
        for read in self._asked_of.pop(binding, ()):
            self._asked.pop(read, None)
            self.reads.forget(read)

    def _forget_read(self, read: Node) -> Binding | None:
        """
        Forget the answer about *read*; the binding it was asked for, or `None` where none was kept.
        """
        self.reads.forget(read)
        if (binding := self._asked.pop(read, None)) is not None:
            self._asked_of.get(binding, {}).pop(read, None)
        return binding

    def holds(self, binding: Binding, passes: Callable[[Node], bool]) -> bool:
        """
        Whether every read of *binding* passes the test, asking a read with *passes*: the reads are
        walked where the binding is asked for the first time, and the first one failing is kept.
        """
        failing = self.failing
        if binding not in failing:
            failing[binding] = _first_failing(binding.reads, passes)
        return failing[binding] is None

    def update(
        self,
        model: SemanticModel,
        report: ModelChange,
        reached: Iterable[Node],
        anew: Mapping[Binding, set[Node]],
        passes: Callable[[Binding, Node], bool],
    ) -> list[Binding]:
        """
        Bring the test up to the update of *model* that *report* reports: forget the answers about
        the reads *reached*, which its changes reached, and every binding the model dropped; find
        again the first read failing for every binding asked that a forgotten answer was asked for,
        whose references a unit records anew (*anew*,
        `refinery.lib.scripts.js.analysis.model.SemanticModel.units_recording_anew`) or whose
        references judged as a whole changed, asking a read with *passes*. Of a binding whose reads
        all passed, only the reads of those answers that are still its reads and its reads in those
        units are asked. The bindings whose answer changed are returned.
        """
        failing = self.failing
        for binding in report.dropped_bindings:
            self.forget(binding)
        forgotten: dict[Binding, list[Node]] = {}
        for read in reached:
            if (asker := self._forget_read(read)) is not None and asker in failing:
                forgotten.setdefault(asker, []).append(read)
        recorded: dict[Binding, list[Node]] = {}
        for binding, units in anew.items():
            if binding in failing:
                recorded[binding] = [read for unit in units for read in model.reads_in(unit, binding)]
        judged = {binding for binding in report.rejudged_bindings if binding in failing}
        changed: list[Binding] = []
        for asked in dict.fromkeys((*forgotten, *recorded, *judged)):
            asks = functools.partial(passes, asked)
            before = failing[asked]
            if before is not None and before in asked.reads and not asks(before):
                continue
            if before is not None or asked in judged:
                now = _first_failing(asked.reads, asks)
            else:
                candidates = recorded.get(asked, [])
                if again := forgotten.get(asked):
                    current = set(asked.reads)
                    candidates = [*candidates, *(read for read in again if read in current)]
                now = _first_failing(candidates, asks)
            failing[asked] = now
            if (now is None) != (before is None):
                changed.append(asked)
        return changed

    def agrees_with(self, fresh: KeptReadTest) -> bool:
        """
        Whether this test, kept across edits, gives the answers *fresh*, worked out from scratch
        over the same program, gives: about every binding *fresh* asked, and about every read both
        asked for the same binding.
        """
        mine = self.failing
        for binding, failing in fresh.failing.items():
            if binding not in mine or (mine[binding] is None) != (failing is None):
                return False
        for read, binding in fresh._asked.items():
            if self._asked.get(read) is not binding:
                continue
            kept = self.reads.kept(read)
            theirs = fresh.reads.kept(read)
            if kept is not None and theirs is not None and kept[0] != theirs[0]:
                return False
        return True


def readers_of_the_code_of(index: NoteIndex, units: Iterable[Node]) -> set[_Key]:
    """
    The holders in *index* whose notes read the code of one of *units*: that looked at the code of
    the unit, or walked the body of a function at or above it. The functions above the units are
    found by one climb up the tree from each unit, which ends where an earlier climb passed, so that
    many units deep in one expression cost one climb.
    """
    found: set[_Key] = set()
    bodies = [index.subjects[kind] for kind in _BODIES]
    climbed: set[int] = set()
    for unit in units:
        found.update(holders(index.units.get(unit)))
        cursor: Node | None = unit
        while cursor is not None and id(cursor) not in climbed:
            climbed.add(id(cursor))
            for walked in bodies:
                found.update(holders(walked.get(cursor)))
            cursor = cursor.parent
    return found


def reached(
    index: NoteIndex,
    model: SemanticModel,
    changed: Changed,
    referenced: AbstractSet[ReadKind],
) -> set[Owner]:
    """
    The results an update computes again, from what changed since the results were computed
    (*changed*), which tells what changed in *model* and in the records of its bindings: the part
    of every unit the model built again, made or looked up again; the part of every unit
    referencing a binding that changed in a kind of read among *referenced*, which the analysis
    reads of every binding the code of a unit references without noting it, since the model
    finds those units (`refinery.lib.scripts.js.analysis.model.SemanticModel.units_referencing`);
    and every result whose notes name
    - a read of a subject that a report names as changed, by the table of the kinds of read
      (`refinery.lib.scripts.js.analysis.reads.NOTED`);
    - a function at or above a unit built again, made, looked up again, dropped or held by another
      node, whose body the result walked, or such a unit, whose code it looked at, as the node
      holding the root of a unit is part of its code
      (`refinery.lib.scripts.analysis.units.UnitTree.changed_since`);
    - a fact that a report names as changed
      (`refinery.lib.scripts.js.analysis.reads.FACTS_REPORTED`);
    - the whole program.

    What changed in the model and in the records has to be known: `LookupError` is raised where it
    is not (`refinery.lib.scripts.js.analysis.changes.Changed.known`), and where the notes name
    something only a report of a state the reader does not read names. Where it is not known what
    changed in another state, every result whose notes name something a report of that state names
    is reached. The results reading the code of the units are found by `readers_of_the_code_of`.
    The results about a binding are not among the results answered (`reached_bindings`).
    """
    return index.owners_of(_due(index, model, changed, referenced))


def reached_bindings(index: NoteIndex, model: SemanticModel, changed: Changed) -> set[Binding]:
    """
    The bindings whose results about them (`BindingOwner`) an update computes again: those whose
    notes name what `reached` reaches results by, through their notes alone.
    """
    return {owner.binding for owner in index.binding_owners_of(_due(index, model, changed, frozenset()))}


def _due(
    index: NoteIndex,
    model: SemanticModel,
    changed: Changed,
    referenced: AbstractSet[ReadKind],
) -> set[_Key]:
    """
    The holders in *index* an update reaches (`reached`), and the units built again, made or
    looked up again, and those referencing a binding that changed in a kind of read among
    *referenced*, as the parts of those units.
    """
    report = changed.known(ModelChange)
    layer = changed.known(RecordChange)
    rebuilt = {*report.rebuilt_units, *report.new_units, *report.relooked_units}
    due: set[_Key] = set(rebuilt)
    referencing: set[Binding] = set()
    for kind in referenced:
        for reported in NOTED[kind].reported:
            if reported.state is RecordChange:
                referencing.update(reported.subjects(layer))
    for binding in referencing:
        due.update(model.units_referencing(binding))
    for kind, noted in NOTED.items():
        if not (entries := index.subjects.get(kind)):
            continue
        for reported in noted.reported:
            of_state = changed.of(reported.state)
            if isinstance(of_state, Unknown):
                for held in entries.values():
                    due.update(holders(held))
                continue
            for subject in reported.subjects(of_state):
                due.update(holders(entries.get(subject)))
    due.update(readers_of_the_code_of(index, (*rebuilt, *report.dropped_units, *report.reheld_units)))
    for kind_of_fact, reported in FACTS_REPORTED.items():
        if not (facts := [fact for fact in index.facts if isinstance(fact, kind_of_fact)]):
            continue
        if not isinstance(of_state := changed.of(reported.state), Unknown):
            facts = reported.subjects(of_state)
        for fact in facts:
            due.update(holders(index.facts.get(fact)))
    due.update(index.whole)
    return due
