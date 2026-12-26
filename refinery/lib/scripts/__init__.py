"""
Minimal unified AST base for script parsers. Provides abstract node types shared
across language-specific parsers.
"""
from __future__ import annotations

import contextlib
import copy
import dataclasses
import enum
import functools
import io
import types
import typing

from dataclasses import dataclass, field
from typing import Callable, Generator, NamedTuple, Protocol, TypeVar

from refinery.lib.tools import RecursionDepth

#: The interpreter recursion limit under which a whole tree is read, printed or compared. Each
#: entry point that descends a tree raises the limit to this depth once, for the duration of the
#: call, so that how deep a tree may be is decided by the parser rather than by whatever ambient
#: limit the process happens to run under. The JS parser's nesting limit is derived from it: one
#: level of nesting costs a fixed number of interpreter frames, and the limit is the number of
#: levels that fit below this depth.
TREE_RECURSION_DEPTH = 10000


class Kind(enum.IntEnum):
    ChildNode = 1
    ChildList = 2
    TupleList = 3


_SKIP_FIELDS = frozenset(('offset', 'parent', 'leading_comments', 'trailing_comments', 'errors'))

#: The names under which `set_stash` keeps what a pass knows about a node beside the tree: the
#: resolution `refinery.lib.scripts.js.deobfuscation.stringarray` keeps on what holds a string
#: array, and the names the identifiers below a node spell
#: (`refinery.lib.scripts.js.deobfuscation.helpers.collect_identifier_names`).
_STASHES = frozenset((
    '_stringarray_cache',
    '_names_spelled',
))

#: Names that may appear in a node's instance `__dict__` although no dataclass field declares them:
#: the `Node.children` memo, the two edit marks `tree_version` and `edited_since` read, the
#: `kept_results` of a root, the flag of a node waiting to take code a program holds
#: (`Node.__post_init__`), and the `_STASHES`. Whatever else joins them must hold no list:
#: `_replace_in_parent`, `_remove_from_parent`, `owning_list` and `owning_field` read every
#: list-valued attribute of a parent as a child container, and would mistake a list-valued extra
#: for one.
_INSTANCE_EXTRAS = frozenset(('_child_cache', '_edited_here', '_edited_below', '_kept_results', '_unadopted')) | _STASHES

_VARS_SKIP = _SKIP_FIELDS | _INSTANCE_EXTRAS

_child_fields_cache: dict[type, list[tuple[str, Kind]]] = {}

_value_fields_cache: dict[type, tuple[str, ...]] = {}


def _has_node_type(hint) -> bool:
    if isinstance(hint, type):
        return issubclass(hint, Node)
    return any(_has_node_type(a) for a in typing.get_args(hint))


def _without_none(hint):
    """
    The hint with a `| None` taken off, or the hint itself when it declares none. A nullable
    child list — a `finally` body a `try` need not have — is as much a child list as any other,
    and is classified by what it holds, not by the optionality around it.
    """
    if typing.get_origin(hint) in (typing.Union, types.UnionType):
        args = [a for a in typing.get_args(hint) if a is not type(None)]
        if len(args) == 1:
            return args[0]
    return hint


def _classify_fields(node_type: type[Node]) -> list[tuple[str, Kind]]:
    try:
        return _child_fields_cache[node_type]
    except KeyError:
        pass
    result: list[tuple[str, Kind]] = []
    try:
        hints = typing.get_type_hints(node_type)
    except Exception:
        _child_fields_cache[node_type] = result
        return result
    for f in dataclasses.fields(node_type):
        if f.name in _SKIP_FIELDS:
            continue
        hint = _without_none(hints.get(f.name))
        if hint is None:
            continue
        origin = typing.get_origin(hint)
        if origin is list:
            args = typing.get_args(hint)
            if not args:
                continue
            inner = args[0]
            inner_origin = typing.get_origin(inner)
            if inner_origin is tuple:
                inner_args = typing.get_args(inner)
                if any(_has_node_type(a) for a in inner_args):
                    result.append((f.name, Kind.TupleList))
            elif _has_node_type(inner):
                result.append((f.name, Kind.ChildList))
        elif _has_node_type(hint):
            result.append((f.name, Kind.ChildNode))
    _child_fields_cache[node_type] = result
    return result


def _compute_children(node: Node) -> tuple[Node, ...]:
    result: list[Node] = []
    for name, kind in _classify_fields(type(node)):
        field = getattr(node, name)
        if kind == Kind.ChildNode:
            if isinstance(field, Node):
                result.append(field)
        elif kind == Kind.ChildList:
            if field is not None:
                for item in field:
                    if isinstance(item, Node):
                        result.append(item)
        elif kind == Kind.TupleList:
            if field is not None:
                for item in field:
                    for elem in item:
                        if isinstance(elem, Node):
                            result.append(elem)
    return tuple(result)


def held_children(node: Node) -> tuple[Node, ...]:
    """
    The nodes *node* holds, in the order `Node.children` gives them, read off its fields at every
    call: `Node.children` remembers them until the next edit, and so misses a list of children
    changed in place, which is no edit.
    """
    return _compute_children(node)


def child_fields(node_type: type[Node]) -> tuple[str, ...]:
    """
    The names of the fields of *node_type* that hold child nodes, alone or in a list, in the order
    `Node.children` reads them.
    """
    return tuple(name for name, _ in _classify_fields(node_type))


def child_list_fields(node: Node) -> list[tuple[str, list]]:
    """
    The child-list fields of `node`, as name and list pairs. A caller that wants to know where a
    tree branches into a variable number of children — how many arguments a call has, how many
    clauses an `if` has — asks here rather than matching on node types, so a node class added later
    is covered without the caller changing. A child list that holds nothing yet, because its node
    was built without one, is left out along with its `None`.
    """
    result = []
    for name, kind in _classify_fields(type(node)):
        if kind not in (Kind.ChildList, Kind.TupleList):
            continue
        field = getattr(node, name)
        if field is not None:
            result.append((name, field))
    return result


def _value_fields(node_type: type[Node]) -> tuple[str, ...]:
    try:
        return _value_fields_cache[node_type]
    except KeyError:
        pass
    skip = _SKIP_FIELDS | node_type.spelling_fields
    result = tuple(f.name for f in dataclasses.fields(node_type) if f.name not in skip)
    _value_fields_cache[node_type] = result
    return result


#: How often `canonical` follows `Node.canonical_form` before it concludes that the identifications
#: a model declares are cyclic. A parenthesis around a parenthesis is two steps, and the shapes that
#: chain at all are wrappers around wrappers, so the bound is never approached by a real tree.
_IDENTIFICATION_LIMIT = 64


def _canonical_value(value):
    if isinstance(value, Node):
        return _canonical(value)
    if isinstance(value, enum.Enum):
        return (enum.Enum, type(value).__name__, value.name, value.value)
    if isinstance(value, (list, tuple)):
        return tuple(_canonical_value(item) for item in value)
    return value


def _canonical(node: Node):
    for _ in range(_IDENTIFICATION_LIMIT):
        form = node.canonical_form()
        if form is None:
            break
        node = form
    else:
        raise RecursionError(F'cyclic canonical form at {type(node).__name__}')
    return (
        type(node).canonical_type,
        *(_canonical_value(getattr(node, name)) for name in _value_fields(type(node))),
    )


def canonical(node: Node):
    """
    A hashable value that identifies the *program* a node spells, so that two trees compare equal
    exactly when they mean the same thing. This is what makes "the parser and the synthesizer are
    inverses" a checkable statement: a synthesizer is faithful when `canonical(parse(synth(T)))`
    equals `canonical(T)` for every well-formed `T`.

    Three things are deliberately compared away, each declared by the model rather than known here:
    the bookkeeping fields in `_SKIP_FIELDS`, which record where a node came from; the fields a node
    declares as its `spelling`, which record how a value was written; and the identifications a node
    makes through `Node.canonical_form`. Everything else is compared, including scalars such as an
    operator string. Enumerations compare by name as well as value, because an `IntEnum` member is
    equal to the integer it wraps and would otherwise collide with an unrelated field holding it.

    The comparison descends the whole tree, so it runs under `TREE_RECURSION_DEPTH` rather than the
    ambient interpreter limit, which a tree the parser accepts can exhaust on its own.
    """
    with RecursionDepth(TREE_RECURSION_DEPTH):
        return _canonical(node)


def spells_its_source(root: Node) -> bool:
    """
    Whether the tree at `root` spells the source it was read from. Three things take a tree out of
    it. A node that `Node.has_spelling` rejects cannot be printed at all; an `unparsed` node prints
    source that no parser agreed to read, so re-reading it yields whatever the recovery happens to
    make of the text; and a node that `Node.is_recovered` reports as repaired prints a program the
    file did not hold. None of the three says anything about whether a synthesizer is faithful.
    """
    return all(
        node.has_spelling() and not node.unparsed and not node.is_recovered()
        for node in root.walk()
    )


def is_well_formed(root: Node) -> bool:
    """
    Whether the tree at `root` is a program: it spells its source, which `spells_its_source`
    decides and which is the domain over which `canonical` states a fidelity law, and the language
    reads that text, which `Node.early_errors` reports on under the file's own mode and goal. A
    tree the language refuses prints, however faithfully, a text no engine loads.
    """
    return spells_its_source(root) and not root.early_errors()


@dataclass(repr=False, eq=False)
class Node:
    """
    Base class for all AST nodes.

    A subclass declares how it relates to the program it spells using class keywords:

        class Ps1IntegerLiteral(Expression, spelling='raw'):
            ...

    - `spelling` names the fields that record *how* a value was written rather than *what* it is.
      `canonical` compares them away, so two nodes that spell the same value differently are the
      same program. Declarations accumulate down the hierarchy.
    - `unparsed` marks a node that stands for source text no parser understood. Such a node prints
      text that reads back as arbitrary other nodes, so it is excluded from `is_well_formed`.
    - `identity` names another node class this one is the same program as, for two classes that
      differ only in how the source spelled them — a here-string and a quoted string hold the same
      value. The two must carry the same value fields, since `canonical` then compares them
      field by field. Where an identification instead needs to look at the instance, because it
      holds only for some values, override `canonical_form` instead.
    - `program` marks the root of a whole program, the node a parser returns for a file. A node
      built around code a program holds does not take that code until it is installed in a tree
      (`Node.__post_init__`), so building a node a caller then discards changes no program.

    Three further facts are per-instance rather than per-class and so are methods: `has_spelling`
    reports whether this node can be printed at all, `is_recovered` reports whether the parser had
    to supply source in order to build it, and `canonical_form` reports the node this one is
    identified with when comparing programs.
    """
    offset: int = -1
    parent: Node | None = field(default=None, compare=False)
    leading_comments: list[str] = field(default_factory=list, compare=False)
    #: The comments standing behind the last item of a list this node holds — a block, a class
    #: body, a switch, a file — which no item of the list can carry.
    trailing_comments: list[str] = field(default_factory=list, compare=False)

    spelling_fields: typing.ClassVar[frozenset[str]] = frozenset()
    unparsed: typing.ClassVar[bool] = False
    is_program: typing.ClassVar[bool] = False
    canonical_type: typing.ClassVar[str] = 'Node'
    _child_cache: typing.ClassVar[tuple[int, tuple[Node, ...]] | None] = None

    @classmethod
    def __init_subclass__(
        cls,
        spelling: str | typing.Iterable[str] = (),
        unparsed: bool = False,
        identity: type[Node] | None = None,
        program: bool = False,
        **kwargs,
    ):
        super().__init_subclass__(**kwargs)
        if isinstance(spelling, str):
            spelling = (spelling,)
        inherited = frozenset()
        for base in cls.__bases__:
            inherited |= getattr(base, 'spelling_fields', frozenset())
        cls.spelling_fields = inherited | frozenset(spelling)
        cls.canonical_type = cls.__name__ if identity is None else identity.canonical_type
        if unparsed:
            cls.unparsed = True
        if program:
            cls.is_program = True

    def __post_init__(self):
        """
        Adopt the children the node was built with. A child a program holds stays where it is, and
        the node waits to take it until it is installed in a tree (`_settle_adoptions`); so does a
        node built around such a node, which then waits as well.
        """
        self._edited_here = 0
        self._edited_below = 0
        self._unadopted = False
        for c in _compute_children(self):
            holder = c.parent
            if holder is self:
                continue
            if holder is not None and _held_by_a_program(holder):
                self._unadopted = True
                continue
            self._adopt(c)
            if c._unadopted:
                self._unadopted = True

    def has_spelling(self) -> bool:
        """
        Whether this node can be written as source at all. A node for which this is false has no
        spelling in the language, so a synthesizer cannot print it and a parser must never build
        it: `,` is not a PowerShell expression, and neither is a `do` loop with no condition. The
        synthesizer refuses such a node rather than printing something else, because printing an
        approximation of a node that cannot exist is the silent corruption this predicate exists to
        prevent.
        """
        return True

    def is_recovered(self) -> bool:
        """
        Whether reading this node needed the parser to supply source that was not written. A
        recovery that writes the token it was waiting for answers a file nobody can run with a
        program that runs: `f(1, 2` becomes the call `f(1, 2)`, and `try {} catch` a handler with a
        body nobody wrote.

        Such a node prints perfectly well, which is why this is a fact of its own rather than a case
        of `has_spelling`. What is wrong with it is not that no text spells it, but that the text it
        was read from spells something else. A parser that cannot say which node it repaired answers
        this at the root of the file, since a token it stepped over belongs to no node at all.
        """
        return False

    def early_errors(self) -> typing.Sequence[object]:
        """
        The constructs in the tree at this node that the language refuses to read although the
        parser read them, so that a file holding one is a program no engine loads. A node kind that
        can name none answers nothing, which is the default; the root node of a language answers
        with what its early-error pass reports under the file's own mode and goal.
        """
        return ()

    def canonical_form(self) -> Node | None:
        """
        The node this one is identified with when comparing programs, or `None` when it stands for
        itself. Two shapes are identified: a *transparent wrapper* that spells nothing of its own,
        such as a parenthesis around an expression, and a *deliberate normalization* between two
        spellings of one value, such as a here-string and the quoted string holding the same text.

        `canonical` applies this repeatedly, so a form may itself have a form.
        """
        return None

    def children(self) -> tuple[Node, ...]:
        """
        The nodes this node holds, in declaration order, memoized on the instance against
        `mutation_epoch` so that a repeated read costs one lookup rather than a pass of reflection
        over the node's fields. Every mutation chokepoint drops the memo by moving the epoch; a
        pass that assigns a child field directly opts out, exactly as it opts out of
        `tree_version`.

        The memo is deliberately not populated at construction: parsers append to the child lists
        of already-constructed nodes, and nothing bumps the epoch during parse, so a memo built
        there would outlive those appends. `reattach` keeps a fresh compute for the same reason
        from the other side — it repairs structure and must not trust a memo a raw write left
        stale.

        `walk` and `walk_in_order` read the memo in place under the same epoch check rather than
        through this method: a traversal over a held tree hits the memo at nearly every node, and
        the method call per node was the larger part of what such a traversal paid.
        """
        epoch = _mutation_epoch
        cached = self._child_cache
        if cached is not None and cached[0] == epoch:
            return cached[1]
        result = _compute_children(self)
        self._child_cache = (epoch, result)
        return result

    def walk(self) -> Generator[Node, None, None]:
        stack: list[Node] = [self]
        while stack:
            node = stack.pop()
            yield node
            cached = node._child_cache
            if cached is not None and cached[0] == _mutation_epoch:
                stack.extend(cached[1])
            else:
                stack.extend(node.children())

    def walk_short_of(
        self,
        kinds: tuple[type[Node], ...],
        stops: Callable[[Node], bool],
    ) -> Generator[Node, None, None]:
        """
        The nodes `walk` yields, in its order, but for every node below this one that is of one of
        *kinds* and that *stops* accepts, and every node below such a node: the code one part of the
        tree holds short of the parts nested in it, which *kinds* tells apart before *stops* is asked.
        """
        stack: list[Node] = [self]
        while stack:
            node = stack.pop()
            yield node
            cached = node._child_cache
            children = cached[1] if cached is not None and cached[0] == _mutation_epoch else node.children()
            for child in children:
                if not isinstance(child, kinds) or not stops(child):
                    stack.append(child)

    def walk_in_order_short_of(
        self,
        kinds: tuple[type[Node], ...],
        stops: Callable[[Node], bool],
    ) -> Generator[Node, None, None]:
        """
        The nodes `walk_short_of` yields, in the order of `walk_in_order`: the order of the source.
        """
        stack: list[Node] = [self]
        while stack:
            node = stack.pop()
            yield node
            cached = node._child_cache
            children = cached[1] if cached is not None and cached[0] == _mutation_epoch else node.children()
            for child in reversed(children):
                if not isinstance(child, kinds) or not stops(child):
                    stack.append(child)

    def walk_in_order_up_to(
        self,
        kinds: tuple[type[Node], ...],
        stops: Callable[[Node], bool],
    ) -> Generator[Node, None, None]:
        """
        The nodes `walk_in_order_short_of` yields and, where the walk reaches it, every node below
        this one that it passes over, but no node below such a node: the code one part of the tree
        holds, in the order of the source, with the root of each part nested in it where it stands.
        """
        stack: list[Node] = [self]
        while stack:
            node = stack.pop()
            yield node
            if node is not self and isinstance(node, kinds) and stops(node):
                continue
            cached = node._child_cache
            children = cached[1] if cached is not None and cached[0] == _mutation_epoch else node.children()
            stack.extend(reversed(children))

    def walk_in_order(self) -> Generator[Node, None, None]:
        """
        Pre-order left-to-right traversal that preserves source order:
        The regular `Node.walk` method uses a LIFO stack which reverses child
        order; this variant pushes children in reverse so that the first child is popped first.
        """
        stack: list[Node] = [self]
        while stack:
            node = stack.pop()
            yield node
            cached = node._child_cache
            if cached is not None and cached[0] == _mutation_epoch:
                stack.extend(reversed(cached[1]))
            else:
                stack.extend(reversed(node.children()))

    def is_descendant_of(self, ancestor: Node) -> bool:
        cursor = self.parent
        while cursor is not None:
            if cursor is ancestor:
                return True
            cursor = cursor.parent
        return False

    def _adopt(self, *nodes: Node | None):
        journal = _journal
        for node in nodes:
            if node is not None:
                if journal is not None:
                    journal._adoption(node, self)
                node.parent = self

    def __repr__(self):
        name = type(self).__name__
        return F'{name}@{self.offset}'


class Expression(Node):
    """
    Abstract base for all expression nodes.
    """
    pass


class Statement(Node):
    """
    Abstract base for all statement nodes.
    """
    pass


@dataclass(repr=False, eq=False)
class Block(Node):
    """
    Ordered sequence of statements.
    """
    body: list[Statement] = field(default_factory=list)


@dataclass(repr=False, eq=False)
class Script(Node, program=True):
    """
    Top-level node representing an entire script.
    """
    body: list[Statement] = field(default_factory=list)


class Visitor:
    """
    Dispatch-based tree walker. Subclasses define visit_ClassName methods;
    unhandled nodes fall through to generic_visit.
    """

    def __init__(self):
        self._dispatch: dict[type[Node], Callable[[Node], Node | None]] = {}

    def visit(self, node: Node) -> Node | None:
        t = type(node)
        try:
            handler = self._dispatch[t]
        except KeyError:
            handler = getattr(self, F'visit_{t.__name__}', self.generic_visit)
            self._dispatch[t] = handler
        return handler(node)

    def generic_visit(self, node: Node) -> Node | None:
        for child in node.children():
            self.visit(child)


class AnalysisCache(Protocol):
    """
    The minimal surface the transformer base needs from a per-run analysis cache: a hook to drop its
    memoized analyses when the tree changes. A concrete cache adds the model accessors its consumers
    use; see `refinery.lib.scripts.modelcache.ModelCacheBase` and its per-language subclasses.
    """
    def invalidate(self) -> None:
        ...


class Transformer(Visitor):
    """
    In-place tree rewriter. Each visit method may return a replacement node
    or `None` to keep the original. Tracks whether any transformation was applied
    via the `changed` flag.

    When a `models` cache is attached by the pipeline, setting `changed` truthy invalidates it, so a
    transform that mutates the tree never leaves a stale model behind for the next consumer. The
    same set advances the global mutation epoch, which protects the `Node.children` memo exactly
    as far as the model caches.
    """

    self_converging: bool = False

    def __init__(self):
        super().__init__()
        self._changed = False
        self.models: AnalysisCache | None = None
        self.options: object | None = None

    @property
    def changed(self) -> bool:
        return self._changed

    @changed.setter
    def changed(self, value: bool):
        self._changed = value
        if value:
            bump_mutation_epoch()
            if self.models is not None:
                self.models.invalidate()

    def mark_changed(self):
        self.changed = True

    def generic_visit(self, node: Node):
        for field_name, kind in _classify_fields(type(node)):
            if kind == Kind.ChildNode:
                value = getattr(node, field_name)
                if isinstance(value, Node):
                    replacement = self.visit(value)
                    if replacement is not None:
                        set_child(node, field_name, replacement)
                        self.mark_changed()
            elif kind == Kind.ChildList:
                items = getattr(node, field_name)
                new_list = None
                for idx, item in enumerate(items or ()):
                    if isinstance(item, Node):
                        replacement = self.visit(item)
                        if replacement is not None:
                            if new_list is None:
                                new_list = list(items[:idx])
                            new_list.append(replacement)
                            continue
                    if new_list is not None:
                        new_list.append(item)
                if new_list is not None:
                    set_child_list(node, field_name, new_list)
                    self.mark_changed()
            elif kind == Kind.TupleList:
                items = getattr(node, field_name)
                new_list = None
                for idx, item in enumerate(items or ()):
                    new_tuple = []
                    tuple_changed = False
                    for elem in item:
                        if isinstance(elem, Node):
                            replacement = self.visit(elem)
                            if replacement is not None:
                                new_tuple.append(replacement)
                                tuple_changed = True
                            else:
                                new_tuple.append(elem)
                        else:
                            new_tuple.append(elem)
                    if tuple_changed:
                        if new_list is None:
                            new_list = list(items[:idx])
                        new_list.append(tuple(new_tuple))
                    elif new_list is not None:
                        new_list.append(item)
                if new_list is not None:
                    set_child_list(node, field_name, new_list)
                    self.mark_changed()
        return None


def tree_version(node: Node) -> int:
    """
    The `mutation_epoch` of the latest edit made at or below *node*, or zero when no edit reached
    it since it was built. For the root of a tree, this is the version of the tree. Every edit made
    through `_replace_in_parent`, `_replace_each_in_parent`, `_remove_from_parent`, `set_child`,
    `set_child_list`, `set_value` or `BodyEdit` — and so through `Transformer.generic_visit`, which
    installs every `visit_X` replacement through `set_child` and `set_child_list` — advances the
    epoch and marks the node whose field it wrote and every node above it, up to the topmost
    ancestor, with the new epoch, which is later than any mark made before. Every other tree keeps
    its marks.

    `refinery.lib.scripts.modelcache.ModelCacheBase` records the version its own root stood at when
    its models were built and rebuilds once it moves, so a transform observes models consistent
    with the current tree even when an earlier mutation in the same pass has not yet been announced
    through `Transformer.changed`. Mutations to unrelated trees — parsed snippets or clones probed
    during analysis — never move this root's version and so never force a needless rebuild.
    """
    return node._edited_below


def written_since(node: Node, epoch: int) -> bool:
    """
    Whether an edit after *epoch* wrote a field of *node* itself, which `edited_since` finds such
    nodes by.
    """
    return node._edited_here > epoch


def edited_since(node: Node, epoch: int) -> list[Node]:
    """
    The nodes at or below *node* whose fields an edit wrote after *epoch*, in source order, each
    before the nodes below it. The search enters only the children whose `tree_version` is later
    than *epoch*, so it costs the paths to the edits rather than the tree. Building a node is no
    edit, so a node built around code after that code was edited carries no mark of the edit, and
    the search does not see the edit through it: a reader keeping results per part of the tree
    searches a part it has not seen before on its own.
    """
    found: list[Node] = []
    if node._edited_below <= epoch:
        return found
    seen: set[int] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if current._edited_here > epoch:
            found.append(current)
        marked = [child for child in current.children() if child._edited_below > epoch]
        stack.extend(reversed(marked))
    return found


def kept_results(root: Node) -> dict[object, typing.Any]:
    """
    The models kept for the tree at *root* across its edits, each with the `mutation_epoch` it was
    built at and what else the cache keeping it records, keyed by the declaration it was kept under
    (`refinery.lib.scripts.modelcache.KeptSlot`). They live on the root rather than in a cache, so
    that a cache built later over the same tree starts from them. A copy of the tree made with
    `_clone_node` starts with none.
    """
    extras = vars(root)
    if (store := extras.get('_kept_results')) is None:
        store = extras['_kept_results'] = {}
    return store


def tree_root(node: Node) -> Node:
    """
    The topmost ancestor of *node*, which is the tree it belongs to. Both the version and the
    analysis caches are read off this rather than off whatever node a caller happens to hold: a
    model built over a subtree answers questions about that subtree alone, and a whole-script fact
    derived from it — whether any statement anywhere runs opaque code — would come back wrong in
    the permissive direction for every node outside it.
    """
    while node.parent is not None:
        node = node.parent
    return node


_mutation_epoch = 0


def mutation_epoch() -> int:
    """
    How many mutations have been made to *any* tree, which is what a cache keyed on a single node
    rather than on a root watches. Every mutation that advances a `tree_version` advances this too,
    and so does every truthy set of `Transformer.changed`, which announces a raw write to the
    per-node caches the same way it announces it to the model caches.

    The two are not redundant and neither replaces the other; they answer for caches with opposite
    cost profiles. A `tree_version` reader holds a root already and pays nothing to ask, so it can
    afford the precision of being told about its own tree only — and it must have it, because what
    it rebuilds is a whole-script model. A reader keyed on a node holds no root and would have to
    walk `tree_root` to find one, which is itself proportional to the node's depth and so turns the
    query it was meant to make cheap back into a walk. This is the counter such a reader can ask in
    constant time, and it is *coarser on purpose*: a mutation to some unrelated tree drops entries
    that were still good, and what that costs is recomputing one node's answer rather than
    rebuilding a model. `refinery.lib.scripts.ps1.analysis.values.evaluate`, `Node.children` and the
    verdict `refinery.lib.scripts.ps1.deobfuscation.removal.Ps1RemovalPlan` keeps between a pass
    asking for it and the batch committing it are the readers it exists for.

    A pass that assigns a field directly instead of through `set_child`, `set_child_list` or
    `set_value` opts out of this counter exactly as it opts out of `tree_version`, and the entries
    keyed on it go stale in the same way the models do.
    """
    return _mutation_epoch


def bump_mutation_epoch() -> None:
    """
    Advance the global mutation epoch without crediting the mutation to any one tree: the
    announcement a transformer makes through `Transformer.changed` has no mutation site to hand.
    """
    global _mutation_epoch
    _mutation_epoch += 1


def _mark_edited(site: Node) -> Node:
    """
    Mark *site* as edited here and every node above it as edited below, and return the root of
    its tree, which the climb reaches.
    """
    bump_mutation_epoch()
    epoch = _mutation_epoch
    site._edited_here = epoch
    node = site
    while True:
        node._edited_below = epoch
        if (parent := node.parent) is None:
            return node
        node = parent


def _carry_marks(holder: Node, epoch: int) -> None:
    node: Node | None = holder
    while node is not None:
        if node._edited_below < epoch:
            node._edited_below = epoch
        node = node.parent


_ABSENT = object()


class EditJournal:
    """
    The record of what every edit made while the journal is open overwrote, so that `undo` can give
    the tree back as it stood when the journal opened: every node the same object, at the same
    place, holding what it held, with the parent it had. Every edit primitive records the field, the
    list slot or the list contents it writes; every node that a construction, an edit or `reattach`
    gives a new parent records the parent it had, so that a node a construction took from the tree
    goes back to its holder; and `set_stash` records what a pass kept on a node. A node that had no
    parent, which is a root or a node built while the journal was open, keeps the parent it was
    given, the way a whole-tree copy put back with `restore` would keep it.

    The undo plays the record back latest first. Every field and list it writes back is an edit like
    any other: it advances the epoch and marks its site, so a reader that kept results across the
    journal finds, through `edited_since`, where the tree changed back. The marks are made only once
    the whole record is played back, along the parents the tree has again: midway, a node built
    while the journal was open can still name as its parent a node that is being given back to it,
    and a climb between the two would never end. Only one journal is open at a time.
    """

    def __init__(self):
        self._entries: list[tuple] = []

    def __enter__(self) -> EditJournal:
        global _journal
        if _journal is not None:
            raise RuntimeError('an edit journal is already open')
        _journal = self
        return self

    def __exit__(self, *exc_info) -> None:
        global _journal
        _journal = None

    def undo(self) -> None:
        """
        Put back everything the edits made while the journal was open overwrote, the latest first.
        The journal holds nothing afterwards.
        """
        if _journal is self:
            raise RuntimeError('an open edit journal cannot be undone')
        self.undo_to(0)

    def mark(self) -> int:
        """
        Where the record stands now, which `undo_to` gives the tree back to.
        """
        return len(self._entries)

    def undo_to(self, mark: int) -> None:
        """
        Put back everything the edits made since the record stood at *mark* (`mark`) overwrote, the
        latest first, as `undo` does, and while the journal is open as well: the record stands at
        *mark* again afterwards, and the edits before it are still recorded.
        """
        entries = self._entries[mark:]
        del self._entries[mark:]
        written: dict[int, Node] = {}
        for restore_entry, *arguments in reversed(entries):
            if (site := restore_entry(*arguments)) is not None:
                written[id(site)] = site
        for site in written.values():
            _mark_edited(site)

    def _field(self, parent: Node, attr: str) -> None:
        self._entries.append((_restore_field, parent, attr, vars(parent).get(attr, _ABSENT)))

    def _slot(self, parent: Node, items: list, index: int) -> None:
        self._entries.append((_restore_slot, parent, items, index, items[index]))

    def _removal(self, parent: Node, items: list, index: int) -> None:
        self._entries.append((_restore_removal, parent, items, index, items[index]))

    def _contents(self, parent: Node, items: list) -> None:
        self._entries.append((_restore_contents, parent, items, list(items)))

    def _adoption(self, node: Node, parent: Node) -> None:
        if (previous := node.parent) is not None and previous is not parent:
            self._entries.append((_restore_parent, node, previous))

    def _waiting(self, node: Node) -> None:
        self._entries.append((_restore_waiting, node, node._unadopted))

    def _stash(self, node: Node, name: str) -> None:
        self._entries.append((_restore_stash, node, name, vars(node).get(name, _ABSENT)))


_journal: EditJournal | None = None


@contextlib.contextmanager
def journaled() -> Generator[Callable[[], None], None, None]:
    """
    Record every edit the block makes, so that the call the block is given puts the tree back as it
    stood when the block began once the block has ended: back to where the record of the journal
    that is open stood (`EditJournal.undo_to`), or through a journal of the block's own where none
    is open. The block is a run whose edits may be kept or not.
    """
    if (journal := _journal) is not None:
        yield functools.partial(journal.undo_to, journal.mark())
        return
    own = EditJournal()
    with own:
        yield own.undo


@contextlib.contextmanager
def undoing() -> Generator[None, None, None]:
    """
    Undo every edit the block makes when the block ends, also where it raises (`journaled`). The
    block is a trial whose edits are not kept.
    """
    undo: Callable[[], None] | None = None
    try:
        with journaled() as undo:
            yield
    finally:
        if undo is not None:
            undo()


def _restore_field(parent: Node, attr: str, value: object) -> Node:
    if value is _ABSENT:
        delattr(parent, attr)
    else:
        setattr(parent, attr, value)
    return parent


def _restore_slot(parent: Node, items: list, index: int, value: object) -> Node:
    items[index] = value
    return parent


def _restore_removal(parent: Node, items: list, index: int, value: object) -> Node:
    items.insert(index, value)
    return parent


def _restore_contents(parent: Node, items: list, contents: list) -> Node:
    items[:] = contents
    return parent


def _restore_parent(node: Node, parent: Node) -> None:
    node.parent = parent


def _restore_waiting(node: Node, waiting: bool) -> None:
    node._unadopted = waiting


def _restore_stash(node: Node, name: str, value: object) -> None:
    if value is _ABSENT:
        delattr(node, name)
    else:
        setattr(node, name, value)


def set_stash(node: Node, name: str, value: object) -> None:
    """
    Keep *value* on *node* under *name*, one of the names in `_STASHES`: what a pass keeps about a
    node beside the tree, for a later run of the pass. Keeping it is no edit of the program and
    marks nothing, but an open `EditJournal` records what it replaced, so that an undo gives the
    node back what it held.
    """
    if name not in _STASHES:
        raise ValueError(F'{name} is not a registered stash')
    if (journal := _journal) is not None:
        journal._stash(node, name)
    setattr(node, name, value)


def _replace_in_parent(old: Node, new: Node) -> bool:
    """
    Replace `old` with `new` in `old`'s parent node. Sets `new.parent` and handles direct fields,
    list items, and tuple-in-list items. Returns whether `old` was found and replaced, the same way
    `_remove_from_parent` reports whether it removed anything — a caller that turns tree edits into
    a `Transformer.changed` flag needs the answer, and reading `None` as "nothing moved" leaves the
    pipeline calling a pass stable while its edit has already advanced the version.

    `new.parent` is set only once a slot has been found, so that a failed replacement leaves `new`
    naming no holder rather than naming one that does not hold it — a caller that abandons the
    replacement then has nothing to undo.

    A node two fields of its parent hold at once — the one identifier a parser builds for both
    halves of a shorthand property or of an export specifier — is refused outright: writing one
    slot would leave the other holding a node the tree no longer owns, and which slot was meant is
    knowledge only a caller has. The callers with that knowledge take those shapes apart before
    reaching here, so the refusal loses nothing.
    """
    return _replace_each_in_parent([(old, new)]) == 1


def _replace_each_in_parent(replacements: typing.Iterable[tuple[Node, Node]]) -> int:
    """
    Replace the first node of each pair with the second as `_replace_in_parent` does, walking the
    fields of a parent once however many of its nodes are replaced. Returns how many were.
    """
    parents: dict[int, tuple[Node, dict[int, Node]]] = {}
    for old, new in replacements:
        if (parent := old.parent) is not None:
            parents.setdefault(id(parent), (parent, {}))[1][id(old)] = new
    return sum(_replace_children(parent, replaced) for parent, replaced in parents.values())


def _replace_children(parent: Node, replaced: dict[int, Node]) -> int:
    """
    Put each node of *replaced* into the slot of *parent* that holds the node whose identity it is
    listed under, unless two slots do (`_replace_in_parent`). Returns how many were put.
    """
    slots: dict[int, list[tuple[str, list | None, int, int]]] = {}
    for attr_name in vars(parent):
        if attr_name in _VARS_SKIP:
            continue
        value = getattr(parent, attr_name)
        if id(value) in replaced:
            slots.setdefault(id(value), []).append((attr_name, None, 0, 0))
        elif isinstance(value, list):
            for i, item in enumerate(value):
                if id(item) in replaced:
                    slots.setdefault(id(item), []).append((attr_name, value, i, -1))
                elif isinstance(item, tuple):
                    for j, elem in enumerate(item):
                        if id(elem) in replaced:
                            slots.setdefault(id(elem), []).append((attr_name, value, i, j))
    journal = _journal
    count = 0
    for key, held in slots.items():
        if len(held) > 1:
            continue
        new = replaced[key]
        (attr_name, items, i, j), = held
        if journal is not None:
            journal._adoption(new, parent)
            if items is None:
                journal._field(parent, attr_name)
            else:
                journal._slot(parent, items, i)
        new.parent = parent
        if items is None:
            setattr(parent, attr_name, new)
        elif j < 0:
            items[i] = new
        else:
            items[i] = (*items[i][:j], new, *items[i][j + 1:])
        _settle_adoptions(parent, new, _mark_edited(parent))
        count += 1
    return count


def _remove_from_parent(node: Node) -> bool:
    """
    Remove `node` from its parent's child list. Returns `True` if the node was found and removed.
    Uses identity comparison to avoid removing structurally equal but distinct nodes.
    """
    parent = node.parent
    if parent is None:
        return False
    for attr_name in vars(parent):
        if attr_name in _VARS_SKIP:
            continue
        value = getattr(parent, attr_name)
        if isinstance(value, list):
            for i, item in enumerate(value):
                if item is node:
                    if (journal := _journal) is not None:
                        journal._removal(parent, value, i)
                    del value[i]
                    _mark_edited(parent)
                    return True
    return False


def reattach(node: Node) -> None:
    """
    Restore every parent pointer inside the subtree at `node` to name its actual holder.

    Building a node adopts the children handed to it that no program holds (`Node.__post_init__`),
    so a node built over parts of a tree that is no program, and then *not* installed, leaves those
    parts in their tree with their parent pointers aimed at a node that does not hold them.
    Anything reading upward from inside such a subtree then walks out of the tree. A program is
    never left this way: a node built around code it holds takes that code only once installed.

    An edit made under such a part while it pointed at the abandoned node marked that node and not
    the tree, so a part given back to its holder carries its marks up to the topmost ancestor:
    `tree_version` and `edited_since` then count the edit for the tree. Giving back a part under
    which nothing was edited changes nothing in the tree and moves no version.
    """
    journal = _journal
    for parent in node.walk():
        carried = 0
        for child in _compute_children(parent):
            if child.parent is not parent:
                if journal is not None:
                    journal._adoption(child, parent)
                child.parent = parent
                carried = max(carried, child._edited_below)
        if carried:
            _carry_marks(parent, carried)


def is_attached(node: Node) -> bool:
    """
    Whether *node* is still held by the tree its parent pointers name. Removal and replacement
    never sever the link of the node they detach — `_remove_from_parent` and `_replace_in_parent`
    leave it pointing at the holder that no longer holds — so a climb to `tree_root` cannot tell a
    detached node from an attached one. Every parent along the chain is therefore checked for
    still holding its child.
    """
    while (parent := node.parent) is not None:
        if node not in parent.children():
            return False
        node = parent
    return True


def attached_since(node: Node, epoch: int, placed: dict[int, bool] | None = None) -> bool:
    """
    Whether *node*, which its tree held at *epoch*, is held by it still, as `is_attached` tells.
    Only a node an edit wrote after *epoch* (`written_since`) can have let go of a child, so only
    those along the climb are asked whether they still hold it: where no edit since then wrote a
    node above *node*, the climb costs its depth and no more. Where *placed* is given, it holds the
    answer for every node the climbs before it passed over the tree as it still stands, and keeps
    the answer for the nodes this climb passes: a climb ends where it reaches one of them, so the
    climbs of one search cost the nodes they pass once.
    """
    passed: list[Node] = []
    attached = True
    while (parent := node.parent) is not None:
        if placed is not None and (known := placed.get(id(node))) is not None:
            attached = known
            break
        passed.append(node)
        if written_since(parent, epoch) and node not in parent.children():
            attached = False
            break
        node = parent
    if placed is not None:
        for item in passed:
            placed[id(item)] = attached
    return attached


def owning_list(node: Node) -> tuple[Node, str] | None:
    """
    The parent node and attribute name of the child list `node` sits in, or `None` when it sits in
    none. Every list attribute of the parent is searched, by identity, the same way
    `_remove_from_parent` searches for the node it removes — a caller that wants to edit the list
    around a node it found by a whole-tree walk needs the same answer that removal would reach.
    """
    parent = node.parent
    if parent is None:
        return None
    for name, value in vars(parent).items():
        if name in _VARS_SKIP or not isinstance(value, list):
            continue
        if any(item is node for item in value):
            return parent, name
    return None


def owning_field(node: Node) -> tuple[Node, str] | None:
    """
    The parent node and attribute name of the single-node field `node` sits in, or `None` when it
    sits in a list, in a tuple inside one, or nowhere. This is the counterpart of `owning_list` for
    the shape a whole-tree walk also reaches: the inner store of `($y = ($z = 1))` is a statement to
    every pass that finds it and a direct field to the parenthesis that holds it.
    """
    parent = node.parent
    if parent is None:
        return None
    for name, value in vars(parent).items():
        if name not in _VARS_SKIP and value is node:
            return parent, name
    return None


def set_child_list(parent: Node, attr: str, items: list) -> None:
    """
    Replace the contents of the child list at `parent.<attr>` with `items`, adopt every `Node` among
    them (including nodes nested one level inside tuple items, as in a
    `refinery.lib.scripts.ps1.model.Ps1IfStatement` `(condition, block)` clause), and advance the
    version of the tree `parent` belongs to.

    This is the in-place body/clause counterpart to `_replace_in_parent` and `_remove_from_parent`:
    a transform that rewrites a whole statement list splices it through here rather than mutating
    the list object directly, so an `AnalysisCache` over the tree rebuilds on next access instead of
    serving a model built before the edit. A raw `body[:] = ...` or `body.clear(); body.extend(...)`
    leaves the version untouched and silently opts the tree out of that consistency check.

    The existing list object is spliced rather than replaced, so a caller iterating the list it was
    handed — as `refinery.lib.scripts.js.deobfuscation.cff.sequential.JsControlFlowUnflattening`
    goes on through the list it recovered a dispatcher in — keeps observing the node's current
    children. Where the field holds no list yet, a copy of `items` is installed rather than the
    caller's own object: a caller retaining that list has no handle on the tree.
    """
    journal = _journal
    installed: list[Node] = []
    for item in items:
        if isinstance(item, Node):
            installed.append(item)
        elif isinstance(item, tuple):
            installed.extend(elem for elem in item if isinstance(elem, Node))
    for node in installed:
        if journal is not None:
            journal._adoption(node, parent)
        node.parent = parent
    existing = getattr(parent, attr, None)
    if isinstance(existing, list):
        if journal is not None:
            journal._contents(parent, existing)
        existing[:] = items
    else:
        if journal is not None:
            journal._field(parent, attr)
        setattr(parent, attr, list(items))
    root = _mark_edited(parent)
    for node in installed:
        _settle_adoptions(parent, node, root)


def set_body(parent: Node, statements: list) -> None:
    """
    Replace `parent.body` with `statements` through `set_child_list` — the common case of splicing a
    statement body, used by transforms that rebuild a `refinery.lib.scripts.Block` or
    `refinery.lib.scripts.ps1.model.Ps1Code` body in place.
    """
    set_child_list(parent, 'body', statements)


def set_child(parent: Node, attr: str, child: Node | None) -> None:
    """
    Replace the single child node at `parent.<attr>`, adopt it, and advance the version of
    the tree `parent` belongs to. This is the direct-field counterpart to `set_child_list`; passing
    `None` clears the field, which is how a transform drops an optional sub-node such as a loop's
    condition or a `finally` block.
    """
    if (journal := _journal) is not None:
        if child is not None:
            journal._adoption(child, parent)
        journal._field(parent, attr)
    if child is not None:
        child.parent = parent
    setattr(parent, attr, child)
    root = _mark_edited(parent)
    if child is not None:
        _settle_adoptions(parent, child, root)


def _held_by_a_program(node: Node) -> bool:
    """
    Whether the tree *node* stands in is a program (`Node.is_program`).
    """
    return tree_root(node).is_program


def _settle_adoptions(holder: Node, node: Node, root: Node) -> None:
    """
    Let *node*, just installed under *holder* in the tree of *root*, take the code a program holds
    that it was built around (`Node.__post_init__`), and so every node below it that waits as
    well. Under a holder no program holds, *node* goes on waiting, and the holder and every node
    above it wait with it, so the code moves when that tree is installed in a program.
    """
    if not node._unadopted:
        return
    journal = _journal
    if not root.is_program:
        cursor: Node | None = holder
        while cursor is not None and not cursor._unadopted:
            if journal is not None:
                journal._waiting(cursor)
            cursor._unadopted = True
            cursor = cursor.parent
        return
    pending = [node]
    while pending:
        waiting = pending.pop()
        if not waiting._unadopted:
            continue
        if journal is not None:
            journal._waiting(waiting)
        waiting._unadopted = False
        for child in _compute_children(waiting):
            if child.parent is not waiting:
                if journal is not None:
                    journal._adoption(child, waiting)
                child.parent = waiting
            if child._unadopted:
                pending.append(child)


def set_value(parent: Node, attr: str, value: object) -> None:
    """
    Replace the value field at `parent.<attr>` — one holding a scalar rather than a child node, such
    as an operator string, a name, or a flag — and advance the version of the tree `parent`
    belongs to.

    A value field is as much part of the program a node spells as its children are: `canonical`
    compares them, the synthesizer prints them, and the analysis models read them — the block model
    reads a `refinery.lib.scripts.ps1.model.Ps1CommandInvocation`'s invocation operator to say what
    scope a body runs in, and the world model reads it as evidence that another script file runs. A
    pass that assigns such a field directly therefore changes the program without moving the version
    every `AnalysisCache` over that tree watches, which is the same silent opt-out a raw
    `body[:] = ...` makes and is why `set_child_list` exists.
    """
    if (journal := _journal) is not None:
        journal._field(parent, attr)
    setattr(parent, attr, value)
    _mark_edited(parent)


class BodyEdit:
    """
    A batch of splices against one child list, applied as a single mutation.

    A transform that rewrites several entries of the same statement list registers each rewrite with
    `splice` and then calls `apply` once. The alternative — one `set_child_list` per entry, or worse
    a direct `list.remove` — advances the version once per entry, so every analysis cache
    over the tree rebuilds mid-pass and each rebuild observes a body that is half rewritten. Here
    the list the tree holds is untouched until `apply`, and the version moves exactly once.

    Splices are keyed by node identity, so an entry that appears twice by equality is still
    rewritten only where it actually sits. An empty replacement list deletes the entry, which is the
    shape a removal takes; the class itself knows nothing about why an entry is being removed and
    enforces no policy about what may be.
    """

    def __init__(self, parent: Node, attr: str = 'body'):
        self.parent = parent
        self.attr = attr
        #: The spliced-out node is kept beside its replacement, and not only its `id`, so that it
        #: cannot be collected while the splice is pending: a recycled `id` would make the batch
        #: rewrite whatever object next took the address.
        self._splices: dict[int, tuple[Node, list]] = {}

    def splice(self, node: Node, items: list) -> None:
        """
        Register that `node` is to be replaced by `items` in the target list. An empty `items`
        deletes it. Registering the same node twice replaces the earlier splice.
        """
        self._splices[id(node)] = (node, items)

    def result(self) -> list:
        """
        The list `apply` would install, without installing it. Entries with no registered splice are
        carried over unchanged; a registered node that is not in the list at all is ignored, since a
        splice describes an edit to this list and nothing else.
        """
        current = getattr(self.parent, self.attr, None) or []
        if not self._splices:
            return list(current)
        result = []
        for item in current:
            try:
                _, items = self._splices[id(item)]
            except KeyError:
                result.append(item)
            else:
                result.extend(items)
        return result

    def apply(self) -> bool:
        """
        Install the spliced list and advance the version, returning whether anything moved.
        A batch whose splices all turn out to be no-ops leaves the tree and the version alone.
        """
        if not self._splices:
            return False
        current = getattr(self.parent, self.attr, None) or []
        result = self.result()
        if len(result) == len(current) and all(a is b for a, b in zip(result, current)):
            return False
        set_child_list(self.parent, self.attr, result)
        return True


class _Place(NamedTuple):
    """
    Where a child sits in its parent: the attribute, the position in that attribute's list or
    `None` for a single field, and the position inside the tuple at that list position or `None`
    for a child the list holds directly.
    """
    name: str
    position: int | None
    slot: int | None


class ListIndex:
    """
    Which child list of its parent a node sits in, the answer `owning_list` gives, without scanning
    the parent's lists once per question. The places of a parent's children are indexed by identity
    on the first question about one of them, and every answer is checked against the place it names:
    a child the list holds directly answers with that list, and a child in a tuple inside a list or
    in a single field answers that no list holds it, as `owning_list` does. An entry whose place no
    longer holds the node, and a node the index does not know, index that parent afresh. So the
    answer is the one `owning_list` gives for the tree as it stands, however it was edited in
    between, and a batch asking about many children of one parent pays for the parent once rather
    than once per child — the conditions of an `elseif` chain no less than the statements of a body.
    """

    def __init__(self):
        self._indexes: dict[Node, dict[int, _Place]] = {}

    def _index(self, parent: Node) -> dict[int, _Place]:
        index: dict[int, _Place] = {}
        nested: list[tuple[int, _Place]] = []
        for name, value in vars(parent).items():
            if name in _VARS_SKIP:
                continue
            if isinstance(value, list):
                for position, item in enumerate(value):
                    if isinstance(item, tuple):
                        nested.extend((id(inner), _Place(name, position, slot)) for slot, inner in enumerate(item))
                    else:
                        index.setdefault(id(item), _Place(name, position, None))
            elif isinstance(value, Node):
                nested.append((id(value), _Place(name, None, None)))
        for key, place in nested:
            index.setdefault(key, place)
        self._indexes[parent] = index
        return index

    @staticmethod
    def _holds(parent: Node, place: _Place, node: Node) -> bool:
        value = vars(parent).get(place.name)
        if place.position is None:
            return value is node
        if not isinstance(value, list) or place.position >= len(value):
            return False
        item = value[place.position]
        if place.slot is None:
            return item is node
        return isinstance(item, tuple) and place.slot < len(item) and item[place.slot] is node

    def knows(self, parent: Node) -> bool:
        """
        Whether the children of *parent* have been indexed since the last `clear`.
        """
        return parent in self._indexes

    def _place_in_a_list(self, node: Node) -> tuple[Node, _Place, int] | None:
        parent = node.parent
        if parent is None:
            return None
        index = self._indexes.get(parent)
        place = None if index is None else index.get(id(node))
        if place is None or not self._holds(parent, place, node):
            place = self._index(parent).get(id(node))
        if place is None or place.position is None or place.slot is not None:
            return None
        return parent, place, place.position

    def owning_list(self, node: Node) -> tuple[Node, str] | None:
        """
        The parent and attribute name of the child list `node` sits in, or `None` when it sits in
        none.
        """
        if (held := self._place_in_a_list(node)) is None:
            return None
        parent, place, _ = held
        return parent, place.name

    def preceding(self, node: Node) -> Node | None:
        """
        The node right before `node` in the child list it sits in, or `None` when it sits in none
        or first in one.
        """
        if (held := self._place_in_a_list(node)) is None:
            return None
        parent, place, position = held
        if not position or not isinstance(item := vars(parent)[place.name][position - 1], Node):
            return None
        return item

    def clear(self) -> None:
        self._indexes.clear()


class ListRemoval:
    """
    A batch of removals from whichever child lists hold the removed nodes, each list that loses an
    entry installed once.

    `_remove_from_parent` finds the list holding a node by searching every list of the parent, and
    removes the node on the spot. A pass that removes many statements from one long list therefore
    scans that list once per removal and advances the version once per removal. Here the
    list holding a node is found through a `ListIndex`, and each list that lost an entry is
    installed through one `BodyEdit` when `apply` runs. Until then the tree is untouched, so a
    pass keeps asking its questions about the tree it decides on.

    The edits describe the tree as it stood when they were registered, so the batch serves one tree,
    and any answer or `apply` after an edit that reached the tree by another route raises instead of
    answering for lists that may have changed since.
    """

    def __init__(self):
        self._root: Node | None = None
        self._version = 0
        self._lists = ListIndex()
        self._edits: dict[tuple[int, str], BodyEdit] = {}

    def _check_unmoved(self) -> None:
        if self._root is not None and tree_version(self._root) != self._version:
            raise RuntimeError('the tree was edited while a list removal batch was pending')

    def owning_list(self, node: Node) -> tuple[Node, str] | None:
        """
        The parent and attribute name of the child list `node` sits in, which is the answer
        `owning_list` gives for the tree as it stands.
        """
        parent = node.parent
        if parent is None:
            return None
        self._check_unmoved()
        if not self._lists.knows(parent):
            root = tree_root(parent)
            if self._root is None:
                self._root = root
                self._version = tree_version(root)
            elif root is not self._root:
                raise RuntimeError('a list removal batch was asked about a second tree')
        return self._lists.owning_list(node)

    def remove(self, node: Node) -> bool:
        """
        Register `node` for removal from the child list that holds it. The answer is the one
        `_remove_from_parent` gives: whether a list holds the node at all.
        """
        if (held := self.owning_list(node)) is None:
            return False
        parent, name = held
        key = id(parent), name
        if (edit := self._edits.get(key)) is None:
            edit = self._edits[key] = BodyEdit(parent, name)
        edit.splice(node, [])
        return True

    def apply(self) -> bool:
        """
        Install every list that lost an entry and return whether any did. The batch is empty
        afterwards, also when it refuses to apply, and indexes the tree afresh on its next question.
        """
        try:
            self._check_unmoved()
            changed = False
            for edit in self._edits.values():
                changed = edit.apply() or changed
            return changed
        finally:
            self._root = None
            self._lists.clear()
            self._edits.clear()


EDITS_AND_PLACEMENTS: tuple[Callable, ...] = (
    _replace_in_parent,
    _replace_each_in_parent,
    _remove_from_parent,
    reattach,
    set_child,
    set_child_list,
    set_body,
    set_value,
    set_stash,
    is_attached,
    attached_since,
    tree_root,
)
"""
The functions through which a tree is edited, and those that tell whether its tree still holds a
node and the root of its tree. What they read of a tree to do so is no read of the program, which a
check of what a computation reads, such as the test suite's, does not count. The kinds of
`EDITING_KINDS` edit and answer the same in batches. Which list or field of its parent holds a node
is a read (`WHERE_A_NODE_STANDS`).
"""

WHERE_A_NODE_STANDS: tuple[Callable, ...] = (
    owning_list,
    owning_field,
)
"""
The functions that tell which list or field of its parent holds a node: what they answer is a read
of the parent of the node and of that field of the parent, which a check of what a computation
reads counts as such, outside an edit (`EDITS_AND_PLACEMENTS`).
"""

EDITING_KINDS: tuple[type, ...] = (
    BodyEdit,
    ListIndex,
    ListRemoval,
)
"""
The kinds whose methods edit a tree, or tell where a node stands in it, in batches: what they read
of a tree to do so is no read of the program either (`EDITS_AND_PLACEMENTS`).
"""


_N = TypeVar('_N', bound='Node')


def _clone_node(node: _N) -> _N:
    """
    Deep-clone a node tree downward without following parent pointers. The copy carries the
    original's instance `__dict__`, whose children memo names the original's children rather than
    the clones, so it is dropped before the cloned child fields are installed; whose edit marks
    record edits made to the original, which a copy has not had; whose `kept_results` describe
    the original's tree; and whose stashes (`set_stash`) describe the original at the edit marks
    it had when they were kept, which the copy no longer has.
    """
    clone = copy.copy(node)
    clone.parent = None
    clone.leading_comments = list(node.leading_comments)
    clone.trailing_comments = list(node.trailing_comments)
    clone._child_cache = None
    clone._edited_here = 0
    clone._edited_below = 0
    clone._unadopted = False
    extras = vars(clone)
    extras.pop('_kept_results', None)
    for stash in _STASHES:
        extras.pop(stash, None)
    for field_name, kind in _classify_fields(type(node)):
        if kind == Kind.ChildNode:
            value = getattr(node, field_name)
            if isinstance(value, Node):
                child = _clone_node(value)
                child.parent = clone
                setattr(clone, field_name, child)
        elif kind == Kind.ChildList:
            items = getattr(node, field_name)
            cloned = None if items is None else []
            for item in items or ():
                if isinstance(item, Node):
                    child = _clone_node(item)
                    child.parent = clone
                    cloned.append(child)
                else:
                    cloned.append(item)
            setattr(clone, field_name, cloned)
        elif kind == Kind.TupleList:
            items = getattr(node, field_name)
            cloned = None if items is None else []
            for tup in items or ():
                new_tup = []
                for elem in tup:
                    if isinstance(elem, Node):
                        child = _clone_node(elem)
                        child.parent = clone
                        new_tup.append(child)
                    else:
                        new_tup.append(elem)
                cloned.append(tuple(new_tup))
            setattr(clone, field_name, cloned)
    return clone


def restore(node: Node, snapshot: Node) -> None:
    """
    Give *node* every field and comment of *snapshot*, a `_clone_node` copy of it taken earlier,
    and adopt the snapshot's children. Every field goes through the setter that advances the
    version, so no cache over the tree keeps a model of what *node* held in between. The
    snapshot hands its children over and is of no further use.
    """
    if type(snapshot) is not type(node):
        raise TypeError(F'a {type(node).__name__} cannot be restored from a {type(snapshot).__name__}')
    kinds = dict(_classify_fields(type(node)))
    for f in dataclasses.fields(node):
        if f.name == 'parent':
            continue
        value = getattr(snapshot, f.name)
        kind = kinds.get(f.name)
        if kind is Kind.ChildNode:
            set_child(node, f.name, value)
        elif kind is not None and value is not None:
            set_child_list(node, f.name, value)
        else:
            set_value(node, f.name, value)


class UnspellableNode(LookupError):
    """
    Raised when a synthesizer is handed a node the model says has no spelling. See
    `Node.has_spelling`.
    """
    def __init__(self, node: Node):
        super().__init__(F'{type(node).__name__} has no spelling')
        self.node = node


class Synthesizer(Visitor):
    """
    Base class for AST-to-source synthesizers. Provides indentation-aware output buffering shared
    by all language-specific synthesizers.
    """

    def visit(self, node: Node) -> Node | None:
        """
        Refuse a node the model declares unspellable rather than printing an approximation of it.
        A shape that cannot be written is one no parser may produce — the parsers build an error
        node holding the source instead — so reaching one here means a transform assembled it, and
        the alternative to failing is emitting a script that quietly means something else.
        """
        if not node.has_spelling():
            raise UnspellableNode(node)
        return super().visit(node)

    def __init__(self, indent: str = '  ', line_length: int = 140):
        super().__init__()
        self._indent = indent
        self._line_length = line_length
        self._depth = 0
        self._parts = io.StringIO()
        self._col = 0

    def convert(self, node: Node) -> str:
        self._parts.seek(0)
        self._parts.truncate(0)
        self._depth = 0
        self._col = 0
        self.visit(node)
        return self._parts.getvalue()

    def _write(self, text: str):
        self._parts.write(text)
        nc = len(text)
        self._col = (nc - br - 1) if (br := text.rfind('\n')) >= 0 else (self._col + nc)

    def _capture_output(self) -> tuple[int, int]:
        """
        The state of the output buffer — how much it holds and the column it ends at — for a
        later `_rewind_output` to take every write since back.
        """
        return self._parts.tell(), self._col

    def _rewind_output(self, captured: tuple[int, int]) -> None:
        """
        Take back every write since `_capture_output` returned *captured*: the caller writes a
        candidate spelling, reads where it landed, then rewinds and writes the form it chose.
        """
        position, column = captured
        self._parts.seek(position)
        self._parts.truncate()
        self._col = column

    def _newline(self):
        self._parts.write('\n')
        indent = self._indent * self._depth
        self._parts.write(indent)
        self._col = len(indent)

    def generic_visit(self, node: Node):
        raise LookupError(F'no synthesizer visit method for {type(node).__name__}')
