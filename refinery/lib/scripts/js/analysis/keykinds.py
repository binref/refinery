"""
What each binding of a JavaScript program may hold as a property key, kept with the records of its
bindings (`refinery.lib.scripts.js.analysis.records`): what a value it holds may evaluate to, and
what an element of a list it holds may evaluate to where it holds lists no code may change
(`KeyFact`). A key such as `o[k]` or `o[l[i]]` is read through what the names in it hold
(`refinery.lib.scripts.js.keys.expression_kind`), so that a loop counter, a remainder `m % y` and an
element of `['log', 'warn']` read under one are known to name no member a built-in object hands
out.

The facts are a least fixpoint over the bindings, answered per strongly connected component of
the bindings whose facts each one reads, every component after those it reads. A name holds
`undefined` before its first store, which every value it holds is united with; a parameter holds
what every call of its function passes it. An update answers again the bindings whose values or
references changed, those the model made and those whose answer read something of the model that
changed, such as the calls of a function whose parameter it is, the code those calls stand in and
the sites of code the model cannot read, each with the component it stands in, and a binding
reading one of these only where an answer it reads moved.
"""
from __future__ import annotations

import weakref

from dataclasses import dataclass, field
from typing import Callable, Collection, Iterable, Iterator, NamedTuple

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.components import strongly_connected_components
from refinery.lib.scripts.js.analysis.changes import Changed, ProgramFact, RecordChange
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    BindingKind,
    ContainerRole,
    ReferenceNode,
    SemanticModel,
    container_reference_role,
    enclosing_operator,
)
from refinery.lib.scripts.js.analysis.reach import BindingOwner, Holder, NoteIndex, reached_bindings
from refinery.lib.scripts.js.analysis.reads import Fact, ReadNotes, noting, settle_every_standing
from refinery.lib.scripts.js.keys import (
    ANY_KEY,
    KEY_DEPTH,
    NO_KEY,
    KeyKind,
    element_read_kind,
    expression_kind,
    key_text,
)
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsIdentifier,
    JsMemberExpression,
    JsSpreadElement,
    strip_parens,
)


class KeyFact(NamedTuple):
    """
    What a binding holds as a property key: what a value it holds may evaluate to (*value*), and
    what an element of a list it holds may evaluate to (*elements*), which is any value where it
    holds anything but array literals no code may change.
    """
    value: KeyKind
    elements: KeyKind


UNKNOWN_KEYS = KeyFact(ANY_KEY, ANY_KEY)
"""
The fact of a binding that may hold any value.
"""

_NOTHING_YET = KeyFact(NO_KEY, NO_KEY)

_READ_BEFORE_A_STORE = KeyKind(undefined=True)

_ONLY_READING = frozenset({
    ContainerRole.MEMBER_READ,
    ContainerRole.VERDICT_READ,
    ContainerRole.REBIND,
})
"""
The ways a reference may touch a list without changing it or handing it to code that could
(`refinery.lib.scripts.js.analysis.model.container_reference_role`).
"""

FactOf = Callable[[Binding], KeyFact]

NameKind = Callable[[JsIdentifier], KeyKind]

ElementKind = Callable[[JsMemberExpression, int], KeyKind]

_COPIES: frozenset[Fact] = frozenset({ProgramFact.ANNEX_B_COPIES})
"""
The fact of the program that decides, for a binding Annex B copies into or out of, or one that may
be absent, whether code in the global scope may name it, which the questions about code the model
cannot read ask without noting it.
"""


def member_key_kind(
    model: SemanticModel,
    member: JsMemberExpression,
    fact_of: FactOf,
    read: set[Binding] | None = None,
) -> KeyKind:
    """
    What the key of *member* may evaluate to: the text it certainly names, and otherwise what its
    key expression may evaluate to, with the names and elements it reads answered by *fact_of*.
    Every binding whose fact is read is added to *read*, where given.
    """
    name_kind, element_kind = _readers(model, fact_of, read)
    return _member_key(member, name_kind, element_kind, KEY_DEPTH)


def expression_key_kind(model: SemanticModel, node: Node | None, fact_of: FactOf) -> KeyKind:
    """
    What the expression *node*, read as a property key, may evaluate to
    (`refinery.lib.scripts.js.keys.expression_kind`), with the names and elements it reads answered
    by *fact_of*; `undefined` where there is no expression, as for an argument a call leaves out.
    """
    if node is None:
        return KeyKind(undefined=True)
    name_kind, element_kind = _readers(model, fact_of, None)
    return expression_kind(node, name_kind, element_kind, KEY_DEPTH)


def _member_key(member: JsMemberExpression, name_kind: NameKind, element_kind: ElementKind, depth: int) -> KeyKind:
    """
    What the key of *member* may evaluate to, reading *depth* expressions deep at most
    (`refinery.lib.scripts.js.keys.expression_kind`).
    """
    text = key_text(member)
    if text is not None:
        return KeyKind(frozenset({text}))
    if not member.computed:
        return ANY_KEY
    return expression_kind(member.property, name_kind, element_kind, depth)


def _readers(model: SemanticModel, fact_of: FactOf, read: set[Binding] | None) -> tuple[NameKind, ElementKind]:
    """
    The two questions `refinery.lib.scripts.js.keys.expression_kind` asks of what lies outside an
    expression, answered by *fact_of*: what a name holds, and what a read of an element of a list
    a name holds may evaluate to (`refinery.lib.scripts.js.keys.element_read_kind`), whose key is
    read as deep as the expression holding the read may still be read.
    """
    def name_kind(identifier: JsIdentifier) -> KeyKind:
        binding = model.resolve(identifier)
        if binding is None:
            return ANY_KEY
        if read is not None:
            read.add(binding)
        return fact_of(binding).value

    def element_kind(member: JsMemberExpression, depth: int) -> KeyKind:
        base = strip_parens(member.object)
        if not isinstance(base, JsIdentifier) or (binding := model.resolve(base)) is None:
            return ANY_KEY
        if read is not None:
            read.add(binding)
        elements = fact_of(binding).elements
        if elements.anything:
            return ANY_KEY
        return element_read_kind(_member_key(member, name_kind, element_kind, depth), elements)

    return name_kind, element_kind


def _key_fact(model: SemanticModel, binding: Binding, fact_of: FactOf, read: set[Binding] | None) -> KeyFact:
    """
    The fact of *binding* with the facts of the bindings its values read answered by *fact_of*. A
    binding is unknown where code the model cannot see may name it: an exported one, one a dynamic
    scope may resolve to, and one code the model cannot read may store into
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.rewritable_by_code_it_cannot_read`), as
    reflective code and a store into the global object under a key only the runtime knows may; and
    where some value it may hold is not spelled
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.values_through_calls`, where an
    update and a compound assignment of the name spell the value they store, and a parameter holds
    what every call of its function passes it). A parameter whose first statement overwrites it
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.entry_overwrite`) holds, wherever a key
    may read it, only what that store and the later writes give it
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.values_past_entry`), whatever a call
    passes; in the value of that store it reads what the call passed, which may be any key. Where
    both readings hold, each part of the fact is taken from one that bounds it. A parameter holds no
    `undefined` before a store, as a call gives it a value on entry, and a name no store gives a
    value holds `undefined` alone. The questions that read no fact of the program are asked first,
    so that only a binding whose values are all spelled reads one.
    """
    if binding.exported or model.dynamic_references(binding):
        return UNKNOWN_KEYS
    readings: list[tuple[list, Node | None]] = []
    values, complete = model.values_through_calls(binding, compound_stores=True)
    if complete:
        readings.append((values, None))
    if (entry := model.entry_overwrite(binding)) is not None:
        values, complete = model.values_past_entry(binding, compound_stores=True)
        if complete:
            readings.append((values, strip_parens(entry.right)))
    if not readings or model.rewritable_by_code_it_cannot_read(binding):
        return UNKNOWN_KEYS
    name_kind, element_kind = _readers(model, fact_of, read)
    facts = [_values_fact(model, binding, values, entered, name_kind, element_kind) for values, entered in readings]
    return KeyFact(
        next((fact.value for fact in facts if not fact.value.anything), ANY_KEY),
        next((fact.elements for fact in facts if not fact.elements.anything), ANY_KEY),
    )


def _values_fact(
    model: SemanticModel,
    binding: Binding,
    values: list,
    entered: Node | None,
    name_kind: NameKind,
    element_kind: ElementKind,
) -> KeyFact:
    """
    The fact of *binding* where it holds what *values* evaluate to, the value of the store that
    overwrites a parameter on entry reading the parameter as any key where *entered* is that value.
    """
    def passed_kind(identifier: JsIdentifier) -> KeyKind:
        return ANY_KEY if model.resolve(identifier) is binding else name_kind(identifier)

    value = NO_KEY if binding.kind is BindingKind.PARAM else _READ_BEFORE_A_STORE
    for stored in values:
        value = value.united(expression_kind(stored, passed_kind if stored is entered else name_kind, element_kind))
        if value.anything:
            break
    return KeyFact(value, _list_elements(model, binding, values, name_kind, element_kind))


def _list_elements(
    model: SemanticModel,
    binding: Binding,
    values: list,
    name_kind: NameKind,
    element_kind: ElementKind,
) -> KeyKind:
    """
    What an element of a list *binding* holds may evaluate to, where every value it holds is an
    array literal and every reference only reads an element or the length of it, consumes it for
    a verdict or stores a list into it (`_only_reads`): such a list is handed to no code, no method
    runs on it and no getter its prototypes may hold reads it, so its elements are those it was
    written with. Any value otherwise, where a list spreads, and where the list is what a call
    passes a parameter whose function reads its own `arguments`, through which a list is reached
    with no reference of the parameter
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.passed_through_its_arguments`).
    """
    arrays: list[JsArrayExpression] = []
    for value in values:
        if not isinstance(value := strip_parens(value), JsArrayExpression):
            return ANY_KEY
        arrays.append(value)
    if binding.kind is BindingKind.PARAM and model.passed_through_its_arguments(binding):
        return ANY_KEY
    model.read_around_the_references_of(binding)
    if not all(_only_reads(reference, name_kind, element_kind) for reference in model.references(binding)):
        return ANY_KEY
    kind = NO_KEY
    for array in arrays:
        for element in array.elements:
            if element is None:
                continue
            if isinstance(element, JsSpreadElement):
                return ANY_KEY
            kind = kind.united(expression_kind(element, name_kind, element_kind))
            if kind.anything:
                return ANY_KEY
    return kind


def _only_reads(reference: ReferenceNode, name_kind: NameKind, element_kind: ElementKind) -> bool:
    """
    Whether the reference *reference* of a list leaves the list as it is (`_ONLY_READING`), and,
    where it reads through the list, reads an own element or the length of it
    (`refinery.lib.scripts.js.keys.KeyKind.an_element_or_length`): a read under any other key may
    run a getter the prototypes of an array hold, with the list as its receiver.
    """
    role = container_reference_role(reference)
    if role not in _ONLY_READING:
        return False
    if role is not ContainerRole.MEMBER_READ:
        return True
    member = enclosing_operator(reference)
    if not isinstance(member, JsMemberExpression):
        return False
    return _member_key(member, name_kind, element_kind, KEY_DEPTH).an_element_or_length


@dataclass(eq=False)
class KeyFacts:
    """
    The facts of the bindings of a model (`KeyFact`): *answers* for every binding whose fact is not
    `UNKNOWN_KEYS`, *reads* the other bindings the answer of each was read off, and *readers* for
    each binding those whose answers read it; *notes* what the answer of each binding read of the
    model (`refinery.lib.scripts.js.analysis.reads.ReadNotes`), such as the values of a name, the
    calls of a function whose parameter it is and the sites of code the model cannot read, held in
    *index* by the binding (`refinery.lib.scripts.js.analysis.reach.BindingOwner`); *gone* the
    bindings an update dropped, which a later update may still name as changed.
    """
    answers: dict[Binding, KeyFact] = field(default_factory=dict)
    reads: dict[Binding, frozenset[Binding]] = field(default_factory=dict)
    readers: dict[Binding, set[Binding]] = field(default_factory=dict)
    notes: dict[Binding, ReadNotes] = field(default_factory=dict)
    index: NoteIndex = field(default_factory=NoteIndex)
    gone: weakref.WeakSet[Binding] = field(default_factory=weakref.WeakSet)

    def of(self, binding: Binding) -> KeyFact:
        """
        The fact of *binding*.
        """
        return self.answers.get(binding, UNKNOWN_KEYS)

    def agree(self, fresh: KeyFacts, bindings: Iterable[Binding]) -> bool:
        """
        Whether these facts, kept across updates, answer what *fresh*, built from scratch over the
        model holding *bindings*, answers for each of them, and are answered again wherever those
        would be: every binding the answer of a binding in *fresh* read, and everything it read of
        the model, is one these note it read, and the index holds the notes these keep and no
        others. These may hold more, as for a binding a rename took out of the model with no update
        dropping it, which no reader asks about, and whose notes cost an answer given again and lose
        none.
        """
        if any(self.of(binding) != fresh.of(binding) for binding in bindings):
            return False
        for binding, read in fresh.reads.items():
            if not read <= self.reads.get(binding, frozenset()):
                return False
        if not all(_covers(self.notes.get(binding), notes) for binding, notes in fresh.notes.items()):
            return False
        rebuilt = NoteIndex()
        for binding, notes in self.notes.items():
            rebuilt.take(BindingOwner(Holder.KEYS, binding), notes)
        return self.index.holdings() == rebuilt.holdings()


def _covers(kept: ReadNotes | None, fresh: ReadNotes) -> bool:
    """
    Whether the notes *kept* note every read the notes *fresh* note.
    """
    theirs = fresh.flattened()
    if kept is None:
        return not theirs
    mine = kept.flattened()
    return mine.whole or (
        not theirs.whole
        and set(theirs.reads()) <= set(mine.reads())
        and theirs.units <= mine.units
        and theirs.facts <= mine.facts
    )


def build_key_facts(model: SemanticModel, bindings: Iterable[Binding]) -> KeyFacts:
    """
    The facts of *bindings*, every binding of *model*, answered from nothing.
    """
    facts = KeyFacts()
    _answer(model, facts, dict.fromkeys(bindings))
    return facts


def update_key_facts(
    model: SemanticModel,
    facts: KeyFacts,
    changed: Iterable[Binding],
    dropped: Collection[Binding],
    since: Changed,
) -> set[Binding]:
    """
    Make *facts* those of *model* as it now stands: forget every binding in *dropped*, which no
    later update answers again (`KeyFacts.gone`), and answer again every binding in *changed*,
    every binding whose notes name what changed in the model since the facts were answered
    (*since*, `refinery.lib.scripts.js.analysis.reach.reached_bindings`), and every binding reading
    one dropped, after finding again what each of these reads (`_discover`): what every one of them
    read is released first, then each is found again, all in the order of their names and places
    (`_in_order`), so that the work of the index of their notes hangs on no order a set of bindings
    happens to keep. Each is answered with the whole strongly connected component of the reads it
    stands in, from nothing up to the least fixpoint, so that a fact that shrinks holds nothing up
    by a cycle, and after every binding it reads that is still to be answered (`_Settling`); a
    reader outside the component is answered again only where an answer of it moved. The bindings
    whose fact differs from the one they had before are returned.
    """
    facts.gone.update(dropped)
    asked: dict[Binding, None] = dict.fromkeys(changed)
    asked.update(dict.fromkeys(reached_bindings(facts.index, model, since.including(RecordChange()))))
    for binding in _in_order(dropped):
        facts.answers.pop(binding, None)
        asked.update(dict.fromkeys(facts.readers.pop(binding, ())))
        _release(facts, binding)
    stale = _in_order(binding for binding in asked if binding not in facts.gone)
    for binding in stale:
        _release(facts, binding)
    for binding in stale:
        _discover(model, facts, binding)
    return _Settling(model, facts).settle(stale)


def _in_order(bindings: Iterable[Binding]) -> list[Binding]:
    """
    The bindings *bindings* by their names, the places of their declarations and the place of the
    node their scope belongs to, an order that hangs on the program alone.
    """
    return sorted(bindings, key=_place)


def _place(binding: Binding) -> tuple[str, list[int], int]:
    """
    Where *binding* stands, for `_in_order`.
    """
    return binding.name, [declaration.offset for declaration in binding.declarations], binding.scope.node.offset


class _Settling:
    """
    One update of the facts of a model whose reads are found (`update_key_facts`): *due* the
    bindings still to be answered, *settled* those answered whose sources have not moved since,
    *components* the strongly connected component of every binding one was found for, which no
    later step of the update changes, and *before* the fact each binding answered had before the
    update.
    """

    def __init__(self, model: SemanticModel, facts: KeyFacts):
        self.model = model
        self.facts = facts
        self.due: set[Binding] = set()
        self.settled: set[Binding] = set()
        self.components: dict[Binding, frozenset[Binding]] = {}
        self.before: dict[Binding, KeyFact] = {}

    def settle(self, stale: Iterable[Binding]) -> set[Binding]:
        """
        Answer every binding in *stale*, and every reader of a binding whose answer moved, once
        every binding it reads that is due is settled: each component is answered once, and again
        only where a binding it reads moved after it was. The bindings whose fact differs from the
        one they had before are returned.
        """
        facts = self.facts
        pending = list(stale)
        self.due.update(pending)
        while pending:
            start = pending.pop()
            stack = [start]
            while stack:
                binding = stack[-1]
                if binding in self.settled or binding not in self.due or binding in facts.gone:
                    stack.pop()
                    continue
                component = self._component(binding)
                waiting = [
                    source
                    for member in component
                    for source in facts.reads.get(member, ())
                    if source not in component and source in self.due and source not in self.settled
                ]
                if waiting:
                    stack.extend(waiting)
                    continue
                stack.pop()
                for member in component:
                    self.before.setdefault(member, facts.of(member))
                moved = _answer_component(self.model, facts, list(component))
                self.settled.update(component)
                self.due.difference_update(component)
                for member in moved:
                    for reader in facts.readers.get(member, ()):
                        if reader not in component and reader not in facts.gone:
                            self.settled.discard(reader)
                            self.due.add(reader)
                            pending.append(reader)
        return {binding for binding, fact in self.before.items() if facts.of(binding) != fact}

    def _component(self, binding: Binding) -> frozenset[Binding]:
        """
        The strongly connected component of the reads that *binding* stands in: the bindings it
        reads, through chains of any length, that read it back the same way. The bindings it reads
        and those reading it are walked by turns, one link at a time, until one walk ends, and the
        component is the part of that walk from which its links lead back to *binding*; neither walk
        passes a binding whose component is known, which is not in this one, and neither is
        anything only it leads to.
        """
        if (known := self.components.get(binding)) is not None:
            return known
        facts = self.facts
        components = self.components
        gone = facts.gone
        walks: tuple[Callable[[Binding], Iterable[Binding]], Callable[[Binding], Iterable[Binding]]] = (
            lambda node: facts.reads.get(node, ()),
            lambda node: facts.readers.get(node, ()),
        )
        seen: tuple[set[Binding], set[Binding]] = ({binding}, {binding})
        links: tuple[list[Iterator[Binding]], list[Iterator[Binding]]] = (
            [iter(walks[0](binding))],
            [iter(walks[1](binding))],
        )
        side = 0
        while links[side]:
            neighbour = next(links[side][-1], None)
            if neighbour is None:
                links[side].pop()
            elif neighbour not in seen[side] and neighbour not in components and neighbour not in gone:
                seen[side].add(neighbour)
                links[side].append(iter(walks[side](neighbour)))
            side = 1 - side
        region = seen[side]
        back: dict[Binding, list[Binding]] = {}
        for node in region:
            for neighbour in walks[side](node):
                if neighbour in region:
                    back.setdefault(neighbour, []).append(node)
        members = {binding}
        pending = [binding]
        while pending:
            for neighbour in back.get(pending.pop(), ()):
                if neighbour not in members:
                    members.add(neighbour)
                    pending.append(neighbour)
        component = frozenset(members)
        for member in component:
            components[member] = component
        return component


def _discover(model: SemanticModel, facts: KeyFacts, binding: Binding) -> None:
    """
    Find again what the answer of *binding*, which holds no reads (`_release`), reads: answering
    every name and element it reads with nothing, under which every operand it may read is read,
    keep the bindings it reads and their readers (`KeyFacts.reads`), and the notes of what it read
    of the model (`KeyFacts.notes`), the code around a node as the code of its unit.
    """
    read: set[Binding] = set()
    notes = ReadNotes()
    with noting(notes):
        _key_fact(model, binding, lambda _: _NOTHING_YET, read)
    if notes.every_fact() and (binding.copies_made or binding.copies_received or binding.may_be_absent):
        notes.read_facts(_COPIES)
    settle_every_standing(notes, model.unit_of)
    if read:
        facts.reads[binding] = frozenset(read)
        for source in read:
            facts.readers.setdefault(source, set()).add(binding)
    if notes:
        facts.notes[binding] = notes
        facts.index.take(BindingOwner(Holder.KEYS, binding), notes)


def _release(facts: KeyFacts, binding: Binding) -> None:
    for source in facts.reads.pop(binding, ()):
        if readers := facts.readers.get(source):
            readers.discard(binding)
            if not readers:
                del facts.readers[source]
    facts.index.drop(BindingOwner(Holder.KEYS, binding), facts.notes.pop(binding, None))


def _answer(model: SemanticModel, facts: KeyFacts, asked: dict[Binding, None]) -> set[Binding]:
    """
    Answer every binding in *asked* again: first find what each reads (`_discover`); then answer
    each strongly connected component of those reads from nothing up to its least fixpoint, after
    every component it reads (`_answer_component`). The bindings whose fact changed are returned.
    """
    for binding in asked:
        _discover(model, facts, binding)

    def inside(binding: Binding) -> list[Binding]:
        return [source for source in facts.reads.get(binding, ()) if source in asked]

    changed: set[Binding] = set()
    for component in strongly_connected_components(asked, inside):
        changed.update(_answer_component(model, facts, component))
    return changed


def _answer_component(model: SemanticModel, facts: KeyFacts, component: list[Binding]) -> set[Binding]:
    """
    Answer the bindings of *component*, a strongly connected component of the reads, from nothing
    up to their least fixpoint, every binding outside it answered by *facts*: a member is answered
    again only where a member it reads moved. The answers are kept, and the members whose fact
    changed returned.
    """
    current = dict.fromkeys(component, _NOTHING_YET)

    def fact_of(binding: Binding) -> KeyFact:
        if (fact := current.get(binding)) is not None:
            return fact
        return facts.of(binding)

    readers: dict[Binding, list[Binding]] = {}
    for member in component:
        for source in facts.reads.get(member, ()):
            if source in current:
                readers.setdefault(source, []).append(member)
    pending = list(component)
    waiting = set(component)
    while pending:
        member = pending.pop()
        waiting.discard(member)
        fact = _key_fact(model, member, fact_of, None)
        if fact == current[member]:
            continue
        current[member] = fact
        for reader in readers.get(member, ()):
            if reader not in waiting:
                waiting.add(reader)
                pending.append(reader)
    changed: set[Binding] = set()
    for binding, fact in current.items():
        if fact != facts.of(binding):
            changed.add(binding)
        if fact == UNKNOWN_KEYS:
            facts.answers.pop(binding, None)
        else:
            facts.answers[binding] = fact
    return changed
