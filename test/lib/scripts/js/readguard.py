"""
The check the test suite makes of the units of the JavaScript analyses: while a unit is computed, a
read of a list of a binding, or of a node outside the unit, raises where it is made, unless it
happens inside a read path (`refinery.lib.scripts.js.analysis.reads.read_path`), while `checking`
holds. The units checked are the units whose writes the write scan reads, the parts of the units
and the last steps of the runs the effect model sums up, and the units the semantic model judges a
hand-over of the global object in, reads the parts of the facts of the whole program off, reads
the parts of the facts its answers about reflection, dispatch, constructors and loads of code read
off, and records the references through member accesses on the global object of.

A unit computed with notes of what it reads (`refinery.lib.scripts.js.analysis.reads.computing`)
is checked further. A read inside a read path that names what it reads of is covered by the note
that read path makes only where the report that reaches the kind of that note names every change
of what was read (`_Held`), and the note has to be among the notes when the unit is done: for a
function, the code at or below it but where it stands; for the code around a node, all of it; for
a name, its declarations and references themselves but where they stand, and, by the parts of the
binding the kind reads (`refinery.lib.scripts.js.analysis.reads.PARTS_READ`), where a declaration
stands up to the node holding the statement list it stands in, and the code the model watches for
another value stored (`refinery.lib.scripts.js.analysis.model.store_watched`); for a summary, a
writer set or a global name, nothing of the tree. Which list or field of its parent holds a node,
asked of the tree (`refinery.lib.scripts.WHERE_A_NODE_STANDS`), is a read of where the node stands
and of that field, outside an edit; which scope the body of a function introduces is a lookup, and
no read. Every other read inside such a read path is a read of the unit. A field
of the binding the read path names is refused where it is read unless the kind of the read path
reads the part the field belongs to, or a kind the read path itself noted of the binding since it
began does; inside a computation with notes of its own that the read path started, such as an
answer kept with notes, unless a kind that computation noted of the binding does. Asking whether
the binding is read at all reads its list of reads only for whether it is empty, which is the
part `READ_AT_ALL` (`refinery.lib.scripts.js.analysis.changes.Published`). Every
other read inside a read path, of a list of a binding, of a node outside the unit or of a fact of
the program, and every read of another field of a binding, has to be covered by the notes when the
unit is done: a field by a kind of read of that binding that reads the part the field belongs to
(`refinery.lib.scripts.js.analysis.reads.PARTS_READ`), or, for a binding the code of the unit
references, by such a kind the computation leaves to the index the model keeps of those bindings;
a node by the unit holding it being looked at or lying at or below a body walked; a fact by its
note. The place of the root of a unit and the parts of it the unit does not cover, such as the
name of a function declaration, are the code around the unit: reading only these is covered by the
unit the root stands in as well. Whether a node is the root of the tree, and that the root has no
parent, is no part of the program. An answer kept with notes
(`refinery.lib.scripts.js.analysis.reads.NotedAnswers`) is checked the same way against its own
notes. Such a unit reads the names a scope binds only through a lookup of a name or inside a read
path: which names its own code resolves to is what the model looks up again. A part or last step
of the effect model reads a fact of the effect model under its note
(`refinery.lib.scripts.js.analysis.changes.EffectFact`), asks the write scan about a global name
only inside a read path that names the name (`refinery.lib.scripts.js.analysis.reads.ReadKind`
`WRITTEN`), and never reads whether the scan follows every write: only the questions of a pass ask
that. What the built-ins check found of the sites of the program is read only inside a question
noting the fact of the check it reads (`refinery.lib.scripts.js.analysis.changes.TamperingFact`,
`_GATHERED`, `_FOUND`).

A read of a control-flow graph or of a node of one reads the graph of its owner, and a question to
the locator of the graphs where an element stands
(`refinery.lib.scripts.analysis.cfg.ElementLocator`) reads the graph of the run evaluating the
element, whether the locator places it or not. Either has to be covered by a note of that graph
(`refinery.lib.scripts.js.analysis.reads.ReadKind.GRAPH`) or by a body walked at or above its
owner. Such a note covers the own code of the owner: the nodes its run evaluates, down to the roots
of the runs nested in it (`_graph_holds`).

A look of a pass that looks at one unit at a time
(`refinery.lib.scripts.js.deobfuscation.unitpass.Look`) is checked as such a unit, whose code is the
code the pass reads as its own: the root of its unit and every node below it down to the roots of
the units nested in it, those roots included; every node below its root where the pass reads the
units nested in its unit, down to the roots of those of the kinds it leaves to their own looks
(`refinery.lib.scripts.unitpass.UnitTransformer.nested_stops`), those roots included; and the own
code of every unit above it where the pass reads the units around it. A node built while a unit is
computed is its own, and so is a copy made then
(`refinery.lib.scripts._clone_node`), whose original is read as any node is. A walk that takes the
children of a node from their memo (`refinery.lib.scripts.Node.walk`) reads them of that node as
asking for its children does. A read made through
a function that edits a tree or tells whether its tree still holds a node and the root of its tree
(`refinery.lib.scripts.EDITS_AND_PLACEMENTS`, `refinery.lib.scripts.EDITING_KINDS`) is no read,
and what is computed apart from the computation in progress
(`refinery.lib.scripts.js.analysis.reads.apart`), as a model is built and updated, is checked as
its own computations only. What the check reads back of a unit once it is done is no read of a
model either (`test.lib.scripts.guard.exempting`), as the unit may have moved the tree on. Where
pins hold nothing, a question asked of a model a cache built again for the same tree, once the tree
moved during the sweep, reads under its note what that model places there (`_model_judging`).

Every such unit is computed with the answers the semantic model and the effect model keep emptied,
and a look with those of the flow models as well (`_FLOW_MODELS`), so that none of them hides a read
from these checks, whoever worked it out first; what is computed for no one, apart or unchecked,
works with the answers of the model itself. An answer a model keeps without notes beside it notes
nothing where it is taken again, so what finding it noted has to be noted by the innermost read path
around the question at every call: the fact of its subject, a fact of the program it names, or a
read at or below the body it names. Anything else would be noted only by the first unit to ask, and
hidden from every unit taking the answer later. The answers a flow model keeps without notes are
watched in a look as well. An answer of a model built for every version of the tree
(`refinery.lib.scripts.js.analysis.reads.ReadKind.VERSION`) hides nothing: a unit that noted it asks
it again at every update, and nothing read inside the read path of such an answer is noted or
checked.
"""
from __future__ import annotations

import contextlib
import functools
import inspect
import sys
import typing
import weakref

from dataclasses import dataclass, field, fields, is_dataclass
from typing import Generator, Iterable

from test.lib.scripts import guard

from refinery.lib import scripts
from refinery.lib.scripts import Node, tree_root
from refinery.lib.scripts.analysis.cfg import CfgNode, ControlFlowGraph, ElementLocator
from refinery.lib.scripts.analysis.units import covering_unit
from refinery.lib.scripts.js.analysis import reads
from refinery.lib.scripts.js.analysis.changes import (
    EffectFact,
    Fact,
    ProgramFact,
    Published,
    RecordChange,
    TamperingFact,
)
from refinery.lib.scripts.js.analysis.assignment import DefiniteAssignmentModel
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.cfg import JsControlFlowModel
from refinery.lib.scripts.js.analysis.dominance import DominanceModel
from refinery.lib.scripts.js.analysis.evaluation import enclosing_run
from refinery.lib.scripts.js.analysis.reaching import ReachingModel
from refinery.lib.scripts.js.analysis.tampering import TamperingModel, _Gathered
from refinery.lib.scripts.js.analysis.intrinsics import IntrinsicWrites
from refinery.lib.scripts.js.analysis.judgments import EffectJudgments, _EffectAnswers
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    GlobalInstalls,
    ProgramFacts,
    ProgramLayers,
    Scope,
    SemanticModel,
    StoredAnswers,
    statement_list_of,
    store_watched,
)
from refinery.lib.scripts.js.analysis.pieces import _PART_OF_FIELD, Piece, Region
from refinery.lib.scripts.js.analysis.reads import (
    NOTED,
    PARTS_READ,
    ReadKind,
    ReadNotes,
    ReadPath,
    covers,
    read_paths,
)
from refinery.lib.scripts.js.analysis.summaries import EffectState
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS
from refinery.lib.scripts.js.deobfuscation.unitpass import Look
from refinery.lib.scripts.unitpass import Reach


class UnitReadRefused(AssertionError):
    pass


LISTS = frozenset({
    'declarations',
    'reads',
    'writes',
    'dynamic_refs',
    'indefinite_writes',
    'stored_elsewhere',
    'copies_made',
    'copies_received',
})

FIELDS = frozenset(_PART_OF_FIELD) - LISTS

_FACTS = {fact.value: fact for fact in ProgramFact}

_INSTALL_FACTS = {
    'pristine' : EffectFact.GLOBAL_PRISTINE,
    'keys'     : EffectFact.INSTALL_KEYS,
}

_KEPT_FOR_A_QUESTION: dict[type, tuple[str, dict[str, ReadKind]]] = {
    IntrinsicWrites : ('the write scan', {'names': ReadKind.WRITTEN, 'keys': ReadKind.WRITTEN}),
    EffectState     : ('the effect model', {'summaries': ReadKind.SUMMARY, 'writers': ReadKind.WRITERS}),
}

_SITES = frozenset({TamperingFact.SITES})

_GATHERED: dict[str, frozenset[TamperingFact]] = {
    'distinct' : frozenset({TamperingFact.MANY_SITES}),
    'listed'   : _SITES,
    'count'    : frozenset(),
    'grouped'  : _SITES,
    'held'     : frozenset(),
    'moved'    : frozenset(),
}
"""
What the built-ins check gathers of the sites (`refinery.lib.scripts.js.analysis.tampering`), each
with the facts of the check (`refinery.lib.scripts.js.analysis.changes.TamperingFact`) a question
reading it may note: read while a unit is computed only inside a question noting one of them. How
often the sites are listed, and what was gathered and let go of since the sites were last found, no
question reads: no report names a change of either.
"""

_FOUND: dict[str, frozenset[TamperingFact]] = {
    '_sites_found': frozenset({TamperingFact.UNPLACED}),
}
"""
What a built-ins check found for its version (`refinery.lib.scripts.js.analysis.tampering`): the
sites, or none where it vouches for no point, read as `_GATHERED` is.
"""

_FLOW_MODELS: tuple[type, ...] = (
    DominanceModel,
    ReachingModel,
    DefiniteAssignmentModel,
    TamperingModel,
)
"""
The flow models whose answers to the questions asked of them are kept for a version, each in one
place (`_answers`): a look works out again every answer it takes from them, so that none hides a
read from the check, whoever asked first, and an answer one keeps without notes beside it is watched
as those of the semantic model are (`_answers_of_a_look`).
"""

_answers_of_the_look: list[dict[int, tuple[object, object]]] = []
"""
For each look in progress, innermost last, the answers it gave the flow models (`_looking`): a look
at a unit nested in the unit of another look, made where the visit of that look reaches its root,
works out its answers again as well.
"""

_WATCHED_FLOW_ANSWERS: dict[type, type] = {}

_units: list[set[int]] = []
_inside = [0]
_unchecked = [0]
_looking_up = [0]
checking = [True]
_restore: list[typing.Callable[[], None]] = []


@dataclass(eq=False)
class _Read:
    notes: ReadNotes
    nodes: dict[int, Node] = field(default_factory=dict)
    names: dict[int, set[str]] = field(default_factory=dict)
    fields: set[tuple[Binding, str]] = field(default_factory=set)
    facts: set[Fact] = field(default_factory=set)
    expected: set[tuple[object, ReadKind]] = field(default_factory=set)
    graphs: dict[int, Node] = field(default_factory=dict)


class _Asked(typing.NamedTuple):
    path: ReadPath
    subject: object
    kind: ReadKind


@dataclass(eq=False)
class _Fill:
    answer: str
    frame: ReadNotes
    before: ReadNotes
    asked: _Asked | None


@dataclass(eq=False)
class _Part:
    model: SemanticModel
    unit: Node | None
    notes: ReadNotes
    own: set[int]
    left_out: typing.AbstractSet[ReadKind]
    judgments: EffectJudgments | None
    look: bool = False
    nested: bool = False
    stops: tuple[type[Node], ...] = ()
    seen: dict[int, _Read] = field(default_factory=dict)
    missed: dict[tuple[int, str, object], _Fill] = field(default_factory=dict)
    stored: list[tuple[_Fill, ReadNotes]] = field(default_factory=list)

    def read_in(self, notes: ReadNotes) -> _Read:
        held = self.seen.get(id(notes))
        if held is None:
            held = self.seen[id(notes)] = _Read(notes)
        return held


@dataclass(eq=False)
class _Question:
    path: ReadPath
    subject: object
    kind: ReadKind
    notes: ReadNotes
    noted_before: frozenset[ReadKind]
    asked_of: SemanticModel | None = None
    held: _Held | None = None


_parts: list[_Part | None] = []
_named: list[_Question] = []
_asked: list[_Asked] = []

_READ_AS: dict[typing.Callable, dict[str, Published]] = {
    typing.cast(typing.Callable, vars(Binding)['is_read'].fget): {'reads': Published.READ_AT_ALL},
}


class _EveryNode(set):
    """
    The nodes a computation made apart from the one in progress may read, which are all of them.
    """

    def __contains__(self, item: object) -> bool:
        return True


def _apart() -> bool:
    return bool(_parts) and _parts[-1] is None


def _checked() -> bool:
    return bool(_parts) and _parts[-1] is not None and bool(reads._frames) and not _unchecked[0]


def _part() -> _Part:
    part = _parts[-1]
    assert part is not None
    return part


def _missing(answer: str, key: object) -> None:
    if not _checked():
        return
    frame = reads._frames[-1]
    missed = _part().missed
    token = (id(frame), answer, key)
    if token not in missed:
        missed[token] = _Fill(answer, frame, frame.flattened(), _asked[-1] if _asked else None)


def _stored(answer: str, key: object) -> None:
    if not _checked():
        return
    part = _part()
    fill = part.missed.get((id(reads._frames[-1]), answer, key))
    if fill is not None:
        part.stored.append((fill, fill.frame.flattened()))


class _WatchedAnswerMap(dict):
    """
    A mapping of the answers the semantic model keeps (`StoredAnswers`) that tells the guard where
    a question finds an answer missing and where the answer is stored (`_missing`, `_stored`).
    """

    def __init__(self, answer: str):
        super().__init__()
        self.answer = answer

    def get(self, key, default=None):
        if not dict.__contains__(self, key):
            _missing(self.answer, key)
        return dict.get(self, key, default)

    def __contains__(self, key) -> bool:
        if dict.__contains__(self, key):
            return True
        _missing(self.answer, key)
        return False

    def __setitem__(self, key, value) -> None:
        dict.__setitem__(self, key, value)
        _stored(self.answer, key)


def _watched(answers: type) -> type:
    """
    The answers a model keeps, of the dataclass *answers*, none yet, each mapping of them and each
    field holding one answer watched as `_WatchedAnswerMap` watches a mapping.
    """
    one_answer = frozenset(item.name for item in fields(answers) if item.default is None)

    class Watched(answers):

        def __init__(self):
            super().__init__()
            for item in fields(answers):
                if item.default_factory is dict:
                    object.__setattr__(self, item.name, _WatchedAnswerMap(item.name))

        def __getattribute__(self, name: str):
            value = object.__getattribute__(self, name)
            if value is None and name in one_answer:
                _missing(name, None)
            return value

        def __setattr__(self, name: str, value: object) -> None:
            object.__setattr__(self, name, value)
            if name in one_answer:
                _stored(name, None)

    return Watched


_WatchedAnswers = _watched(StoredAnswers)
_WatchedEffectAnswers = _watched(_EffectAnswers)


def _read_by() -> str:
    frame = sys._getframe(3)
    names = []
    while frame is not None and len(names) < 6:
        if 'refinery' in frame.f_code.co_filename and 'test' not in frame.f_code.co_filename:
            names.append(frame.f_code.co_qualname)
        frame = frame.f_back
    return ' < '.join(names)


def refuse(read: str) -> None:
    """
    Raise for *read*, made by a unit outside itself and outside a read path.
    """
    raise UnitReadRefused(F'{read}, read by {_read_by()}')


def _current() -> _Read | None:
    if not _checked():
        return None
    return _part().read_in(reads._frames[-1])


_REFERENCE_LISTS = ('declarations', 'reads', 'writes', 'indefinite_writes', 'dynamic_refs')

_STORING_LISTS = ('declarations', 'writes', 'indefinite_writes', 'dynamic_refs')

_OF_THE_LISTS = frozenset(
    kind
    for kind, noted in NOTED.items()
    if kind in PARTS_READ or any(reported.state is RecordChange for reported in noted.reported)
)
"""
The kinds of read of a binding that the reports of the model or of the records reach: a question of
such a kind reads the declarations and references of its binding under its own note.
"""


def _at_or_below(node: Node | None, top: Node) -> bool:
    while node is not None:
        if node is top:
            return True
        node = node.parent
    return False


def _is_or_holds(item: object, child: Node) -> bool:
    return item is child or isinstance(item, tuple) and any(part is child for part in item)


def _fields_holding(node: Node, child: Node) -> set[str]:
    held: set[str] = set()
    for name in scripts.child_fields(type(node)):
        value = getattr(node, name)
        if value is child or isinstance(value, list) and any(_is_or_holds(item, child) for item in value):
            held.add(name)
    return held


_AROUND_ITS_UNIT = frozenset({
    'refinery.lib.scripts.js.analysis.model.strict_at',
    'refinery.lib.scripts.js.analysis.model.SemanticModel.joins_the_directive_prologue',
})
"""
The questions about the code around a node that read past the unit holding it what the model builds
that unit again for where it changes: the strictness of the code around the unit, and whether a
statement at the top of the file is the one its Directive Prologue does not take in, which its piece
records.
"""


@dataclass(eq=False)
class _Held:
    """
    What a question naming its subject reads under its own note: where it asks of the code around a
    node, the reads of the nodes of the unit holding that node (*unit*), or every read for a question
    `_AROUND_ITS_UNIT` names and for a node of no unit of the model (*around*); for a question about
    the code of a function, the reads at or below that function (*walked*), but where it stands;
    for a question about a binding, the fields but `parent` of its declarations and references
    (*own*), where the kind reads them, each field of the nodes from one of its declarations up to
    the node holding the statement list it stands in that the way down leads through, and `parent`
    of each of them but that node (*declaring*), where the kind reads what declares the binding,
    and the reads at or below a node the model watches for another value stored (*stored*), down
    to the roots of the units nested there, but where the watched node stands, where the kind reads
    what the binding stores. A question of any other kind reads nothing of the tree under its note.
    """
    around: bool = False
    unit: set[int] | None = None
    walked: Node | None = None
    own: set[int] = field(default_factory=set)
    declaring: dict[int, set[str]] = field(default_factory=dict)
    stored: set[int] = field(default_factory=set)
    graph: tuple[Node, Node] | None = None

    @classmethod
    def of(cls, model: SemanticModel, subject: object, kind: ReadKind, path: ReadPath) -> _Held:
        noted = NOTED[kind]
        if noted.around:
            function = path.function
            name = F'{function.__module__}.{function.__qualname__}'
            if name in _AROUND_ITS_UNIT or not isinstance(subject, Node):
                return cls(around=True)
            unit = subject if subject in model.pieces else covering_unit(MODEL_UNITS, subject)
            if unit is model.root or unit not in model.pieces:
                return cls(around=True)
            return cls(unit=_unit_of(model, unit))
        if noted.body and isinstance(subject, Node):
            return cls(walked=subject)
        if kind is ReadKind.GRAPH and isinstance(subject, Node):
            return cls(graph=(subject, model.root))
        held = cls()
        if not isinstance(subject, Binding) or kind not in _OF_THE_LISTS:
            return held
        held.own.update(id(node) for name in _REFERENCE_LISTS for node in getattr(subject, name))
        parts = PARTS_READ.get(kind, Published(0))
        if parts & Published.DECLARED:
            for declaration in subject.declarations:
                held.declaring.setdefault(id(declaration), set()).add('parent')
                below: Node = declaration
                cursor = declaration.parent
                while cursor is not None:
                    fields = held.declaring.setdefault(id(cursor), set())
                    fields.update(_fields_holding(cursor, below))
                    if statement_list_of(cursor) is not None:
                        break
                    fields.add('parent')
                    below = cursor
                    cursor = cursor.parent
        if parts & Published.STORED:
            for name in _STORING_LISTS:
                for site in getattr(subject, name):
                    if (unit := model.unit_of(site)) is not None and (watched := store_watched(site, unit)) is not None:
                        held.stored.add(id(watched[0]))
        return held

    def holds(self, node: Node, name: str) -> bool:
        if self.around:
            return True
        if self.unit is not None:
            return id(node) in self.unit
        if self.graph is not None:
            return _graph_holds(*self.graph, node, name)
        if self.walked is not None:
            return _at_or_below(node, self.walked) and not (node is self.walked and name == 'parent')
        key = id(node)
        if key in self.own and name != 'parent' or name in self.declaring.get(key, ()):
            return True
        cursor: Node | None = node
        while self.stored and cursor is not None:
            if id(cursor) in self.stored:
                return cursor is not node or name != 'parent'
            if cursor is not node and MODEL_UNITS.is_unit(cursor):
                return False
            cursor = cursor.parent
        return False


def _run_of(node: Node, script: Node) -> Node:
    """
    The owner of the run that evaluates *node*: a function, a field that runs at each construction,
    or the script *script*.
    """
    return enclosing_run(node) or script


def _graph_holds(owner: Node, script: Node, node: Node, name: str) -> bool:
    """
    Whether the field *name* of *node* is part of the own code of *owner*, which its graph is drawn
    from and which the control-flow model draws again on every edit
    (`refinery.lib.scripts.js.analysis.changes.FlowChange`): *node* is *owner* or stands in its
    run. An edit of a field of such a node reaches *owner*, whatever the field holds, the root of a
    run nested in it among them (`refinery.lib.scripts.analysis.units.reached_units`); the code
    below that root is read of the nested run. The `parent` of the owner stands outside.
    """
    if name == 'parent':
        return node is not owner and _run_of(node, script) is owner
    return node is owner or _run_of(node, script) is owner


def _program_of(part: _Part) -> Node:
    """
    The program *part* is computed in: the root of the tree holding its unit, or the root of its
    model where it is computed for no unit. A look a unit pass makes after an earlier look of its
    sweep edited the tree is computed under the model the sweep started with, which describes an
    older version of the tree than the one the look reads; its program is the same node.
    """
    if part.unit is None:
        return _root_of_the_model_of(part)
    return tree_root(part.unit)


def _root_of_the_model_of(part: _Part) -> Node:
    """
    The root of the model *part* is computed under, read as a read of the check and not of what a
    cache served: that model may describe an older version of the tree (`_program_of`).
    """
    with guard.exempting():
        return part.model.root


def _run_asked_of(element: Node) -> Node:
    """
    The owner of the run evaluating *element*, whose graph a question to the locator of the graphs
    where *element* stands reads.
    """
    _inside[0] += 1
    _unchecked[0] += 1
    try:
        return _run_of(element, _program_of(_part()))
    finally:
        _unchecked[0] -= 1
        _inside[0] -= 1


def _graph_covers(notes: ReadNotes, script: Node, node: Node, names: Iterable[str]) -> bool:
    """
    Whether a note of the graph of a run in *notes* covers every field *names* of *node* read
    (`_graph_holds`).
    """
    owners = [owner for owner, kinds in notes.functions.items() if ReadKind.GRAPH in kinds]
    _inside[0] += 1
    _unchecked[0] += 1
    try:
        return any(all(_graph_holds(owner, script, node, name) for name in names) for owner in owners)
    finally:
        _unchecked[0] -= 1
        _inside[0] -= 1


def _own_read(node: Node, name: str) -> bool:
    """
    Whether the read of the field *name* of *node* is made inside a read path that names what it
    reads of, in the computation that read path notes in, and is one its note covers (`_Held`).
    """
    if not _named or _named[-1].notes is not reads._frames[-1]:
        return False
    question = _named[-1]
    _inside[0] += 1
    _unchecked[0] += 1
    try:
        if question.held is None:
            judging = _model_judging(question)
            with guard.exempting() if judging is _part().model else contextlib.nullcontext():
                question.held = _Held.of(judging, question.subject, question.kind, question.path)
        return question.held.holds(node, name)
    finally:
        _unchecked[0] -= 1
        _inside[0] -= 1


def _model_judging(question: _Question) -> SemanticModel:
    """
    The model whose code tells what *question* reads under its note: the model the part is computed
    under, or, where pins hold nothing, the model the question was asked of where a cache served it
    for the same tree, which describes the tree as it stands once it moved during the sweep, as a
    binding of such a model is judged (`_of_another_tree_or_built_where_pins_hold_nothing`). The
    model of the part may describe an older version of the tree (`_root_of_the_model_of`); the one
    the question was asked of is read as any served model is.
    """
    part = _part()
    model = part.model
    asked = question.asked_of
    if (
        asked is None
        or asked is model
        or ModelCache.holding
        or asked.root is not _root_of_the_model_of(part)
        or not guard.served(asked)
    ):
        return model
    return asked


def _read_in_question(question: _Question, binding: Binding, name: str) -> None:
    part = _READ_AS.get(question.path.function, {}).get(name, _PART_OF_FIELD[name])
    notes = reads._frames[-1]
    if notes is question.notes:
        kinds = {question.kind, *(notes.bindings.get(binding, frozenset()) - question.noted_before)}
    else:
        kinds = notes.bindings.get(binding, frozenset())
        if not _reads_part(kinds, part):
            kinds = notes.flattened().bindings.get(binding, frozenset())
    if not _reads_part(kinds, part):
        noted = sorted(kind.value for kind in kinds)
        refuse(F'the {name} of a binding inside a read path of its {question.kind.value}, noted there as {noted}')


def noted_reader(read: typing.Callable[..., object], noted: typing.Mapping[str, frozenset[TamperingFact]]):
    """
    A read of what the built-ins check found of the sites (`_GATHERED`, `_FOUND`), refused while a
    unit is computed outside a question noting one of the facts of the check that may cover it.
    """
    def get(self, name: str):
        if (
            (facts := noted.get(name)) is not None
            and _checked()
            and not (_asked and facts & _asked[-1].path.facts)
        ):
            refuse(F'the {name} the built-ins check found, outside a question noting what it reads of the sites')
        return read(self, name)
    return get


def _effect_part() -> _Part | None:
    if not _checked() or (part := _part()).judgments is None:
        return None
    return part


def _note_fact(part: _Part, fact: EffectFact) -> None:
    part.read_in(reads._frames[-1]).facts.add(fact)


def _subclasses_reading_on_their_own(kind: type) -> list[type]:
    """
    Every subclass of *kind* that reads its attributes through a `__getattribute__` of its own,
    which a hook on *kind* does not reach.
    """
    found: list[type] = []
    pending = list(kind.__subclasses__())
    while pending:
        sub = pending.pop()
        pending.extend(sub.__subclasses__())
        if '__getattribute__' in sub.__dict__:
            found.append(sub)
    return found


def _enter() -> None:
    judgments_kinds = [EffectJudgments, *_subclasses_reading_on_their_own(EffectJudgments)]
    hooked = (
        Node,
        Binding,
        Scope,
        ProgramLayers,
        ProgramFacts,
        *judgments_kinds,
        GlobalInstalls,
        IntrinsicWrites,
        EffectState,
        ControlFlowGraph,
        CfgNode,
        _Gathered,
        TamperingModel,
    )
    saved = [(kind, kind.__dict__.get('__getattribute__')) for kind in hooked]
    gathered_read = _Gathered.__getattribute__
    tampering_read = TamperingModel.__getattribute__
    graph_read = ControlFlowGraph.__getattribute__
    cfg_node_read = CfgNode.__getattribute__
    node_read = Node.__getattribute__
    binding_read = Binding.__getattribute__
    scope_read = Scope.__getattribute__
    layers_read = ProgramLayers.__getattribute__
    facts_read = ProgramFacts.__getattribute__
    installs_read = GlobalInstalls.__getattribute__
    scan_read = IntrinsicWrites.__getattribute__
    state_read = EffectState.__getattribute__

    def node_get(self, name: str):
        if (
            (name[0] != '_' or name == '_child_cache')
            and id(self) not in _units[-1]
            and name != 'is_program'
            and not (name == 'parent' and node_read(self, 'parent') is None)
        ):
            if not _inside[0]:
                refuse(F'{type(self).__name__}.{name} outside the unit')
            elif (read := _current()) is not None and not _own_read(self, name):
                read.nodes[id(self)] = self
                read.names.setdefault(id(self), set()).add(name)
        return node_read(self, name)

    def binding_get(self, name: str):
        asked = bool(_named) and _named[-1].subject is self
        if name in LISTS:
            if not _inside[0] and not _apart():
                refuse(F'the {name} of a binding')
            elif not asked and (read := _current()) is not None:
                read.fields.add((self, name))
        elif name in FIELDS and not asked and (read := _current()) is not None:
            read.fields.add((self, name))
        if asked and name in _PART_OF_FIELD and _checked():
            _read_in_question(_named[-1], self, name)
        return binding_read(self, name)

    def scope_get(self, name: str):
        if name == 'bindings' and _parts and not _apart() and reads._frames and not _inside[0] and not _looking_up[0]:
            refuse('the names of a scope outside a lookup')
        return scope_read(self, name)

    def fact_reader(read: typing.Callable[..., object]):
        def get(self, name: str):
            if (fact := _FACTS.get(name)) is not None and _checked():
                _part().read_in(reads._frames[-1]).facts.add(fact)
            return read(self, name)
        return get

    def judgments_reader(read: typing.Callable[..., object]):
        def get(self, name: str):
            if name == '_pristine' and (part := _effect_part()) is not None and part.judgments is self:
                _note_fact(part, EffectFact.INTRINSICS_PRISTINE)
            return read(self, name)
        return get

    def installs_get(self, name: str):
        if (
            (fact := _INSTALL_FACTS.get(name)) is not None
            and (part := _effect_part()) is not None
            and object.__getattribute__(part.judgments, '_installs') is self
        ):
            _note_fact(part, fact)
        return installs_read(self, name)

    def kept_reader(kind: type, read: typing.Callable[..., object]):
        owner, kept = _KEPT_FOR_A_QUESTION[kind]

        def get(self, name: str):
            if (
                (asked := kept.get(name)) is not None
                and _checked()
                and (not _asked or _asked[-1].kind is not asked)
            ):
                refuse(F'the {name} {owner} keeps, outside a read path naming what is read of them')
            return read(self, name)
        return get

    scan_kept = kept_reader(IntrinsicWrites, scan_read)

    def scan_get(self, name: str):
        if name == 'followable' and _effect_part() is not None:
            refuse('whether the write scan follows every write, in an effect part')
        return scan_kept(self, name)

    def graph_get(self, name: str):
        if (read := _current()) is not None:
            owner = graph_read(self, 'owner')
            read.graphs[id(owner)] = owner
        return graph_read(self, name)

    def cfg_node_get(self, name: str):
        if (read := _current()) is not None:
            owner = graph_read(cfg_node_read(self, 'graph'), 'owner')
            read.graphs[id(owner)] = owner
        return cfg_node_read(self, name)

    post_init = Node.__post_init__

    def post_init_of_a_node_built(self):
        _units[-1].add(id(self))
        _inside[0] += 1
        _unchecked[0] += 1
        try:
            post_init(self)
        finally:
            _unchecked[0] -= 1
            _inside[0] -= 1

    setattr(Node, '__post_init__', post_init_of_a_node_built)
    setattr(Node, '__getattribute__', node_get)
    setattr(Binding, '__getattribute__', binding_get)
    setattr(Scope, '__getattribute__', scope_get)
    setattr(ProgramLayers, '__getattribute__', fact_reader(layers_read))
    setattr(ProgramFacts, '__getattribute__', fact_reader(facts_read))
    for kind in judgments_kinds:
        setattr(kind, '__getattribute__', judgments_reader(kind.__getattribute__))
    setattr(GlobalInstalls, '__getattribute__', installs_get)
    setattr(IntrinsicWrites, '__getattribute__', scan_get)
    setattr(EffectState, '__getattribute__', kept_reader(EffectState, state_read))
    setattr(_Gathered, '__getattribute__', noted_reader(gathered_read, _GATHERED))
    setattr(TamperingModel, '__getattribute__', noted_reader(tampering_read, _FOUND))
    setattr(ControlFlowGraph, '__getattribute__', graph_get)
    setattr(CfgNode, '__getattribute__', cfg_node_get)

    def leave() -> None:
        setattr(Node, '__post_init__', post_init)
        for kind, getter in saved:
            if getter is None:
                delattr(kind, '__getattribute__')
            else:
                setattr(kind, '__getattribute__', getter)
    _restore.append(leave)


_looks = [0]

_BEYOND_THE_FINDERS = frozenset({'graphs', 'units', 'locator'})
"""
What the control-flow model holds besides its finders: the map of its graphs, the tree of its runs
and its locator. Read outside a read path, each hands a look graphs that no note names.
"""


@contextlib.contextmanager
def _looking() -> Generator[None, None, None]:
    """
    While a look is computed, give every flow model (`_FLOW_MODELS`) answers of the look's own in
    every computation the look checks, empty when the look begins, watched where a model keeps them
    without notes (`_answers_of_a_look`) and dropped when the look ends, and refuse every read of
    the control-flow model outside its finders (`_BEYOND_THE_FINDERS`). The classes are watched
    while a look is on the stack alone.
    """
    _looks[0] += 1
    _answers_of_the_look.append({})
    restore: list[tuple[type, typing.Callable | None]] = []
    if _looks[0] == 1:
        for kind in (*_FLOW_MODELS, JsControlFlowModel):
            restore.append((kind, kind.__dict__.get('__getattribute__')))
            read = kind.__getattribute__
            if kind is JsControlFlowModel:
                setattr(kind, '__getattribute__', _read_through_the_finders(read))
            else:
                setattr(kind, '__getattribute__', _answered_in_the_look(read))
    try:
        yield
    finally:
        _looks[0] -= 1
        _answers_of_the_look.pop()
        for kind, getter in restore:
            if getter is None:
                delattr(kind, '__getattribute__')
            else:
                setattr(kind, '__getattribute__', getter)


def _answered_in_the_look(read: typing.Callable[..., object]):
    def get(self, name: str):
        if name != '_answers' or not _checked():
            return read(self, name)
        answers = _answers_of_the_look[-1]
        held = answers.get(id(self))
        if held is None:
            held = answers[id(self)] = (self, _answers_of_a_look(type(read(self, name)))())
        return held[1]
    return get


def _answers_of_a_look(kind: type) -> type:
    """
    The type of the answers a look gives a flow model whose answers are of the type *kind*: for
    answers kept in the fields of a dataclass, the one whose maps and single answers are watched as
    those of the semantic model are (`_watched`), so that an answer the model keeps without the
    notes of what finding it read is refused where it would hide them from a later question
    (`_hidden`).
    """
    if not is_dataclass(kind):
        return kind
    if (watched := _WATCHED_FLOW_ANSWERS.get(kind)) is None:
        watched = _WATCHED_FLOW_ANSWERS[kind] = _watched(kind)
    return watched


def _read_through_the_finders(read: typing.Callable[..., object]):
    def get(self, name: str):
        if name in _BEYOND_THE_FINDERS and not _inside[0] and _checked() and _part().look:
            refuse(F'the {name} of the control-flow model outside its finders, in a look')
        return read(self, name)
    return get


def _asked_of_the_locator(find: typing.Callable[..., object]):
    """
    Wrap a question of the locator of the graphs where an element stands
    (`refinery.lib.scripts.analysis.cfg.ElementLocator`), which reads the graph of the run
    evaluating the element, whether the locator places it or not.
    """
    @functools.wraps(find)
    def ask(self, element: Node):
        if (read := _current()) is not None:
            owner = _run_asked_of(element)
            read.graphs[id(owner)] = owner
        return find(self, element)
    return ask


def computing(nodes: Iterable[Node]) -> contextlib.AbstractContextManager[None]:
    """
    Check every read made in the block as made by the computation of a unit whose code is *nodes*.
    """
    return _computing({id(node) for node in nodes})


@contextlib.contextmanager
def _computing(allowed: set[int]) -> Generator[None, None, None]:
    if not _units:
        _enter()
    _units.append(allowed)
    try:
        yield
    finally:
        _units.pop()
        if not _units:
            _restore.pop()()


_PIECE_NODES: weakref.WeakKeyDictionary[Piece, set[int]] = weakref.WeakKeyDictionary()


def _unit_of(model: SemanticModel, node: Node) -> set[int]:
    unit = node if node in model.pieces else covering_unit(MODEL_UNITS, node)
    if unit is model.root:
        unit = node
    piece = model.pieces[unit]
    nodes = _PIECE_NODES.get(piece)
    if nodes is None:
        nodes = _PIECE_NODES[piece] = {id(unit), *(id(item) for item in piece.walk if not isinstance(item, Region))}
    return nodes


def _below(unit: Node, bodies: typing.AbstractSet[Node]) -> bool:
    cursor: Node | None = unit
    while cursor is not None:
        if cursor in bodies:
            return True
        cursor = cursor.parent
    return False


def _noted(part: _Part, frame: ReadNotes, notes: ReadNotes, subject: typing.Hashable, kind: ReadKind) -> bool:
    if notes.noted(subject, kind):
        return True
    return (
        frame is part.notes
        and kind in part.left_out
        and part.unit is not None
        and subject in part.model._bindings_referenced_in(part.unit)
    )


def _reads_part(kinds: Iterable[ReadKind], published: Published) -> bool:
    return any(PARTS_READ.get(kind, Published(0)) & published for kind in kinds)


def _hidden(fill: _Fill, after: ReadNotes) -> list[str]:
    before = fill.before
    if before.whole:
        return []
    asked = fill.asked
    if asked is not None and asked.kind is ReadKind.VERSION:
        return []
    facts: frozenset[Fact] = frozenset() if asked is None else asked.path.facts
    walked: set[Node] = set()
    if asked is not None and asked.subject is not None and NOTED[asked.kind].body:
        walked.add(typing.cast(Node, asked.subject))
    whole = after.whole and (asked is None or asked.kind is not ReadKind.WHOLE)
    found: list[str] = ['the whole program'] if whole else []
    for read, kind in after.reads():
        if before.noted(read, kind) or covers(walked, read, kind):
            continue
        if asked is None or read != asked.subject or kind is not asked.kind:
            found.append(F'the {kind.value} of {_described(read)}')
    for unit in after.units - before.units:
        if not _below(unit, walked):
            found.append(F'the code of {_described(unit)}')
    found.extend(F'the fact {fact.value}' for fact in after.facts - before.facts - facts)
    return [F'{read}, which the kept answer {fill.answer} hides from a later question' for read in found]


def _described(subject: object) -> str:
    if isinstance(subject, Binding):
        return repr(subject.name)
    if isinstance(subject, Node):
        return F'a {type(subject).__name__}'
    return repr(subject)


def _unit_around(model: SemanticModel, node: Node, names: set[str]) -> Node | None:
    if node not in model.pieces:
        return None
    for name in names:
        if name == 'parent':
            continue
        child = getattr(node, name, None)
        if not isinstance(child, Node) or MODEL_UNITS.covers(node, child):
            return None
    unit = covering_unit(MODEL_UNITS, node)
    return unit if unit in model.pieces else None


def _looked_at(unit: Node | None, notes: ReadNotes) -> bool:
    return unit is not None and (unit in notes.units or _below(unit, notes.bodies))


def _uncovered(part: _Part, read: _Read) -> list[str]:
    notes = read.notes.flattened()
    if notes.whole:
        return []
    model = part.model
    found: list[str] = []
    for subject, kind in read.expected:
        if not _noted(part, read.notes, notes, subject, kind):
            found.append(F'a read of the {kind.value} of {subject!r} that is not noted')
    for binding, name in read.fields:
        if _below(binding.scope.node, notes.bodies):
            continue
        if _of_another_tree_or_built_where_pins_hold_nothing(binding, model):
            continue
        published = _PART_OF_FIELD[name]
        if _reads_part(notes.bindings.get(binding, ()), published):
            continue
        if (
            read.notes is part.notes
            and part.unit is not None
            and _reads_part(part.left_out, published)
            and _referenced_in_the_part(part, binding)
        ):
            continue
        found.append(F'the {name} of {binding.name!r}, noted as {sorted(kind.value for kind in notes.bindings.get(binding, ()))}')
    for fact in read.facts:
        if fact not in notes.facts:
            found.append(F'the fact {fact.value}')
    for owner in read.graphs.values():
        if notes.noted(owner, ReadKind.GRAPH) or _below(owner, notes.bodies):
            continue
        found.append(F'the graph of {_described(owner)}')
    for key, node in read.nodes.items():
        if read.notes is part.notes and key in part.own:
            continue
        unit = model.unit_of(node)
        if _looked_at(unit, notes) or _below(node, notes.bodies):
            continue
        if _looked_at(_unit_around(model, node, read.names[key]), notes):
            continue
        if _graph_covers(notes, model.root, node, read.names[key]):
            continue
        found.append(F'{type(node).__name__} in {"no unit" if unit is None else type(unit).__name__}')
    return found


def _of_another_tree_or_built_where_pins_hold_nothing(
    binding: Binding,
    model: SemanticModel,
) -> bool:
    """
    Whether *binding* is one of a model of another tree than the one *model* describes, or, where
    pins hold nothing (`refinery.lib.scripts.modelcache.ModelCacheBase.holding`), of another model
    of that tree that a cache served (`test.lib.scripts.guard.served`). A model of another tree, as
    one of code the part took from a string, answers from that tree alone. Where pins hold nothing,
    a part reads the models the cache builds again once the tree moved during its sweep; where they
    hold, the same read is of the model the part was computed under, and judged there. Any other
    model of the tree, as one no cache served, is judged against the notes of the part.
    """
    scope = binding.scope
    while scope.parent is not None:
        scope = scope.parent
    if scope is model.root_scope:
        return False
    if scope.node is not model.root:
        return True
    return not ModelCache.holding and guard.served(scope)


def _referenced_in_the_part(part: _Part, binding: Binding) -> bool:
    """
    Whether the code of the unit of *part* references *binding*, or, for a look of a pass that reads
    the units nested in its unit, the code of one of those it reads: the records of such a pass find
    a unit by what the bindings its code references are, and hold every unit around a unit due that
    reads it to be due.
    """
    model = part.model
    unit = part.unit
    assert unit is not None
    if binding in model._bindings_referenced_in(unit):
        return True
    if not part.nested:
        return False
    units = model.units
    if not units.knows(unit):
        return False
    pending = [inner for inner in units.nested_in(unit) if not isinstance(inner, part.stops)]
    while pending:
        inner = pending.pop()
        if binding in model._bindings_referenced_in(inner):
            return True
        pending.extend(nested for nested in units.nested_in(inner) if not isinstance(nested, part.stops))
    return False


def _own_code(unit: Node) -> set[int]:
    """
    The nodes of the own code of *unit* for a pass: its root and every node below it down to the
    roots of the units nested in it, those roots included, and the parts of those roots their units
    leave to the code around them (`_left_around`).
    """
    own = {id(unit)}
    pending = list(unit.children())
    while pending:
        node = pending.pop()
        own.add(id(node))
        pending.extend(_left_around(node) if MODEL_UNITS.is_unit(node) else node.children())
    return own


def _nested_code(unit: Node, stops: tuple[type[Node], ...]) -> set[int]:
    """
    The nodes a look at *unit* reads where its pass reads the units nested in it: every node below
    it down to the roots of the nested units of the kinds *stops*, those roots included, and the
    parts of those roots their units leave to the code around them (`_left_around`).
    """
    own = {id(unit)}
    pending = list(unit.children())
    while pending:
        node = pending.pop()
        own.add(id(node))
        if isinstance(node, stops) and MODEL_UNITS.is_unit(node):
            pending.extend(_left_around(node))
        else:
            pending.extend(node.children())
    return own


def _left_around(root: Node) -> list[Node]:
    """
    The children of *root*, the root of a unit, that its unit does not cover
    (`refinery.lib.scripts.js.analysis.units.MODEL_UNITS`), which are code of the unit around it:
    the name of a function declared below the top, the key and the decorators of a field.
    """
    covers = MODEL_UNITS.covers
    return [child for child in root.children() if not covers(root, child)]


def _own_nodes_of_a_look(look: Look, unit: Node) -> set[int]:
    """
    The nodes the look *look* at *unit* reads as its own: the own code of the unit, every node below
    it down to the units its pass leaves to their own looks where the pass reads the units nested in
    it, and the own code of every unit above it where the pass reads the units around it. They are
    found apart from the computation in progress, which is the look at the unit around *unit* where
    the pass looks at a nested unit where its visit reaches the root
    (`refinery.lib.scripts.unitpass.UnitTransformer.walks`).
    """
    _unchecked[0] += 1
    _units.append(_EveryNode())
    try:
        if Reach.NESTED in look.reach:
            own = _nested_code(unit, look.stops)
        else:
            own = _own_code(unit)
        if Reach.AROUND in look.reach:
            cursor = unit
            while (holder := cursor.parent) is not None:
                while holder.parent is not None and not MODEL_UNITS.is_unit(holder):
                    holder = holder.parent
                own |= _own_code(holder)
                cursor = holder
        return own
    finally:
        _units.pop()
        _unchecked[0] -= 1


@contextlib.contextmanager
def _guarded_part(
    analysis: object,
    unit: Node | None,
    notes: ReadNotes,
    left_out: typing.AbstractSet[ReadKind],
) -> Generator[None, None, None]:
    judgments: EffectJudgments | None = None
    model = analysis
    look: Look | None = None
    if isinstance(analysis, EffectJudgments):
        judgments = analysis
        model = analysis.model
    elif isinstance(analysis, Look):
        look = analysis
        model = analysis.model
    if not checking[0] or not isinstance(model, SemanticModel):
        yield
        return
    if look is not None and unit is not None:
        own = _own_nodes_of_a_look(look, unit)
    else:
        own = set() if unit is None else _unit_of(model, unit)
    nested = look is not None and Reach.NESTED in look.reach
    stops = () if look is None else look.stops
    part = _Part(model, unit, notes, own, left_out, judgments, look is not None, nested, stops)
    answers = model._answers
    effect_answers = None
    _unchecked[0] += 1
    try:
        watched = model._answers = _WatchedAnswers()
        if judgments is not None:
            effect_answers = judgments._answers
            judgments._answers = _WatchedEffectAnswers()
    finally:
        _unchecked[0] -= 1
    _parts.append(part)
    try:
        with _computing(own), (_looking() if look is not None else contextlib.nullcontext()):
            yield
    finally:
        _parts.pop()
        if model._answers is watched:
            model._answers = answers
        if judgments is not None and effect_answers is not None:
            judgments._answers = effect_answers
    _units.append(_EveryNode())
    try:
        with guard.exempting():
            problems = [problem for read in part.seen.values() for problem in _uncovered(part, read)]
            problems.extend(problem for fill, after in part.stored for problem in _hidden(fill, after))
    finally:
        _units.pop()
    if problems:
        where = 'the script' if unit is None else type(unit).__name__
        raise UnitReadRefused(F'reads of a part of {where} no note covers: {"; ".join(sorted(set(problems))[:8])}')


@contextlib.contextmanager
def guarding() -> Generator[None, None, None]:
    """
    Check the units of the analyses for the length of the block.
    """
    restore = install()
    before = checking[0]
    checking[0] = True
    try:
        yield
    finally:
        checking[0] = before
        restore()


def _exempting(path: ReadPath) -> typing.Callable:
    function = path.function

    @functools.wraps(function)
    def read_path(*args, **kwargs):
        item, kind = path.asked(args, kwargs)
        covering = path.subject is not None and _checked()
        if covering:
            notes = reads._frames[-1]
            noted_before: frozenset[ReadKind] = frozenset()
            if item is not None:
                _part().read_in(notes).expected.add((item, kind))
            if isinstance(item, Binding):
                noted_before = notes.bindings.get(item, frozenset())
            asked_of = args[0] if args and isinstance(args[0], SemanticModel) else None
            _named.append(_Question(path, item, kind, notes, noted_before, asked_of))
        unchecked = kind is ReadKind.VERSION
        _asked.append(_Asked(path, item, kind))
        _inside[0] += 1
        _unchecked[0] += unchecked
        try:
            return function(*args, **kwargs)
        finally:
            _unchecked[0] -= unchecked
            _inside[0] -= 1
            _asked.pop()
            if covering:
                _named.pop()
    return read_path


def _owners(function: typing.Callable) -> Iterable[tuple[object, str, object]]:
    """
    Every place a module or a class of refinery holds *function* under a name: the holder, the name
    and what it holds there, which is *function* or a static method or property made of it.
    """
    for module in list(sys.modules.values()):
        name = getattr(module, '__name__', '')
        if not name.startswith('refinery.'):
            continue
        for key, value in list(vars(module).items()):
            if value is function:
                yield module, key, value
            elif isinstance(value, type) and value.__module__ == name:
                for attribute, held in list(vars(value).items()):
                    if (
                        held is function
                        or isinstance(held, staticmethod) and held.__func__ is function
                        or isinstance(held, property) and held.fget is function
                    ):
                        yield value, attribute, held


def _exempt_read_paths() -> typing.Callable[[], None]:
    """
    Replace every read path, where modules and classes hold it, by one that exempts what it reads,
    and return what puts the originals back.
    """
    replaced: list[tuple[object, str, object]] = []
    for path in read_paths():
        wrapper = _exempting(path)
        for holder, name, held in list(_owners(path.function)):
            if isinstance(held, staticmethod):
                replacement = staticmethod(wrapper)
            elif isinstance(held, property):
                replacement = property(wrapper, held.fset, held.fdel, held.__doc__)
            else:
                replacement = wrapper
            setattr(holder, name, replacement)
            replaced.append((holder, name, held))

    def restore() -> None:
        for holder, name, held in reversed(replaced):
            setattr(holder, name, held)
    return restore


def _no_read(function: typing.Callable) -> typing.Callable:
    @functools.wraps(function)
    def edit_or_placement(*args, **kwargs):
        _inside[0] += 1
        _unchecked[0] += 1
        try:
            return function(*args, **kwargs)
        finally:
            _unchecked[0] -= 1
            _inside[0] -= 1
    return edit_or_placement


def _placed(function: typing.Callable[[Node], tuple[Node, str] | None]) -> typing.Callable[[Node], tuple[Node, str] | None]:
    @functools.wraps(function)
    def where_it_stands(node: Node) -> tuple[Node, str] | None:
        answer = function(node)
        if answer is not None and _checked():
            getattr(*answer)
        return answer
    return where_it_stands


def _built_by_copying(clone: typing.Callable[[Node], Node]) -> typing.Callable[[Node], Node]:
    @functools.wraps(clone)
    def copied(node: Node) -> Node:
        copy = clone(node)
        if _units:
            _units[-1].add(id(copy))
        return copy
    return copied


def _apart_from_the_computation_in_progress(apart: typing.Callable[[], contextlib.AbstractContextManager]) -> typing.Callable:
    @functools.wraps(apart)
    @contextlib.contextmanager
    def computed_apart() -> Generator[None, None, None]:
        with apart():
            if not _units:
                yield
                return
            counters = _inside[0], _unchecked[0], _looking_up[0]
            named, asked = _named[:], _asked[:]
            _inside[0] = _unchecked[0] = _looking_up[0] = 0
            _named.clear()
            _asked.clear()
            _units.append(_EveryNode())
            _parts.append(None)
            try:
                yield
            finally:
                _parts.pop()
                _units.pop()
                _named[:] = named
                _asked[:] = asked
                _inside[0], _unchecked[0], _looking_up[0] = counters
    return computed_apart


def _exempt_edits_and_builds() -> typing.Callable[[], None]:
    """
    Replace, where modules and classes hold them, every function through which a tree is edited or
    a node asked whether it stands in it (`refinery.lib.scripts.EDITS_AND_PLACEMENTS`) and every
    method of a kind that does so in batches (`refinery.lib.scripts.EDITING_KINDS`) by one whose
    reads are no reads of the computation in progress, every function asked which list or field
    holds a node (`refinery.lib.scripts.WHERE_A_NODE_STANDS`) by one that reads that field of the
    parent as well, and the block that computes apart from it
    (`refinery.lib.scripts.js.analysis.reads.apart`), in which a model is built or updated, by one
    that checks no read made in it as a read of that computation. Return what puts the originals
    back.
    """
    replaced: list[tuple[object, str, object]] = []
    for function in scripts.EDITS_AND_PLACEMENTS:
        wrapper = _no_read(function)
        for holder, name, held in list(_owners(function)):
            setattr(holder, name, wrapper)
            replaced.append((holder, name, held))
    for function in scripts.WHERE_A_NODE_STANDS:
        placed = _placed(function)
        for holder, name, held in list(_owners(function)):
            setattr(holder, name, placed)
            replaced.append((holder, name, held))
    for kind in scripts.EDITING_KINDS:
        for name, held in list(vars(kind).items()):
            if inspect.isfunction(held):
                setattr(kind, name, _no_read(held))
                replaced.append((kind, name, held))
    copying = _built_by_copying(scripts._clone_node)
    for holder, name, held in list(_owners(scripts._clone_node)):
        setattr(holder, name, copying)
        replaced.append((holder, name, held))
    wrapper = _apart_from_the_computation_in_progress(reads.apart)
    for holder, name, held in list(_owners(reads.apart)):
        setattr(holder, name, wrapper)
        replaced.append((holder, name, held))

    def restore() -> None:
        for holder, name, held in reversed(replaced):
            setattr(holder, name, held)
    return restore


_INSTALLED = [False]


def install() -> typing.Callable[[], None]:
    """
    Check the units of the analyses from now on, and return what undoes it. Where they are checked
    already, nothing changes and nothing is undone.
    """
    if _INSTALLED[0]:
        return lambda: None
    _INSTALLED[0] = True
    restore_read_paths = _exempt_read_paths()
    restore_edits_and_builds = _exempt_edits_and_builds()
    stop_watching = reads.watching(_guarded_part)
    hand_over_at = SemanticModel._hand_over_at

    def hand_over_at_guarded(self, node):
        if not checking[0]:
            return hand_over_at(self, node)
        with _computing(_unit_of(self, node)):
            return hand_over_at(self, node)

    SemanticModel._hand_over_at = hand_over_at_guarded
    lookup = SemanticModel.lookup

    @functools.wraps(lookup)
    def lookup_watched(self, *args, **kwargs):
        _looking_up[0] += 1
        try:
            return lookup(self, *args, **kwargs)
        finally:
            _looking_up[0] -= 1

    SemanticModel.lookup = lookup_watched
    function_scope = SemanticModel.function_scope
    SemanticModel.function_scope = _no_read(function_scope)
    layers_in = SemanticModel._layers_in
    facts_in = SemanticModel._facts_in
    member_uses_in = SemanticModel._member_uses_in

    def layers_in_guarded(self, piece):
        if not checking[0]:
            return layers_in(self, piece)
        with _computing(_unit_of(self, piece.unit)):
            return layers_in(self, piece)

    def facts_in_guarded(self, piece):
        if not checking[0]:
            return facts_in(self, piece)
        with _computing(_unit_of(self, piece.unit)):
            return facts_in(self, piece)

    def member_uses_in_guarded(self, piece):
        if not checking[0]:
            return member_uses_in(self, piece)
        with _computing(_unit_of(self, piece.unit)):
            return member_uses_in(self, piece)

    SemanticModel._layers_in = layers_in_guarded
    SemanticModel._facts_in = facts_in_guarded
    SemanticModel._member_uses_in = member_uses_in_guarded
    locator_finds = [(name, ElementLocator.__dict__[name]) for name in ('node_of', 'locate')]
    for name, find in locator_finds:
        setattr(ElementLocator, name, _asked_of_the_locator(find))

    def restore() -> None:
        _INSTALLED[0] = False
        restore_edits_and_builds()
        restore_read_paths()
        stop_watching()
        SemanticModel._hand_over_at = hand_over_at
        SemanticModel.lookup = lookup
        SemanticModel.function_scope = function_scope
        SemanticModel._layers_in = layers_in
        SemanticModel._facts_in = facts_in
        SemanticModel._member_uses_in = member_uses_in
        for name, find in locator_finds:
            setattr(ElementLocator, name, find)
    return restore
