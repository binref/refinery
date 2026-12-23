"""
The pieces of a JavaScript semantic model. The model is read off the units of the program
(`refinery.lib.scripts.js.analysis.units.MODEL_UNITS`), and a `Piece` holds what one unit's own
code gives it: the scopes the unit opens and what each of them declares, the scope of each node the
unit covers, the stores of its `var` declarators that land in another binding, and the copies Annex
B makes in it; a top-level statement also holds what it declares at the top of the file
(`TopDeclarations`). What a unit nested in another covers is that unit's piece.

`PieceWalk` builds the scope of the script from the declarations of the top-level statements, and
then the pieces of the units it is asked to build, keeping the piece of every other unit.
"""
from __future__ import annotations

import itertools

from collections import ChainMap
from dataclasses import MISSING, dataclass, field, fields
from types import MappingProxyType
from typing import (
    AbstractSet,
    Callable,
    Iterable,
    Iterator,
    Mapping,
    NamedTuple,
    Sequence,
    TypeGuard,
)

from refinery.lib.scripts import Node, Statement
from refinery.lib.scripts.analysis.units import UnitTree, UnitUpdate
from refinery.lib.scripts.js.analysis.changes import Published
from refinery.lib.scripts.js.analysis.environment import COMMONJS_WRAPPER_PARAMETERS, FileKind
from refinery.lib.scripts.js.analysis.evaluation import evaluated_later
from refinery.lib.scripts.js.analysis.model import (
    AnnexBCopy,
    AnnexBTarget,
    Binding,
    BindingKind,
    LexicalNameCache,
    ReferenceNode,
    Scope,
    ScopeKind,
    SemanticModel,
    annex_b_target,
    call_whose_argument_may_be,
    declaration_under_export,
    function_bound_by,
    hoists_its_functions,
    is_direct_eval_call,
    is_global_object_base,
    is_unread_source,
    lets_another_module_run,
    lexically_declared_names,
    loop_head_assigns,
    object_leaf_kind,
    object_leaves,
    pattern_binds_unread_names,
    pattern_identifiers,
    presence_test,
    statement_list_holding,
    walk_skipping_functions,
)
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS, stands_at_the_top
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsBlockStatement,
    JsCatchClause,
    JsClassDeclaration,
    JsClassExpression,
    JsErrorNode,
    JsExportDefaultDeclaration,
    JsExportNamedDeclaration,
    JsForInStatement,
    JsForOfStatement,
    JsForStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsFunctionNode,
    JsIdentifier,
    JsIfStatement,
    JsImportDeclaration,
    JsLabeledStatement,
    JsMemberExpression,
    JsObjectExpression,
    JsPropertyDefinition,
    JsSpreadElement,
    JsStaticBlock,
    JsSwitchCase,
    JsSwitchStatement,
    JsThisExpression,
    JsUnaryExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsVarKind,
    JsWithStatement,
    strip_parens,
)
from refinery.lib.scripts.js.strict import has_parameter_expressions, prologue_end, strict_mode_at

__all__ = [
    'copied',
    'Growth',
    'parts_changed',
    'published_state',
    'ScriptState',
    'Uses',
    'Piece',
    'PieceWalk',
    'Region',
    'ScopeChanges',
    'settle_children',
    'TopDeclaration',
    'TopDeclarations',
]


@dataclass(eq=False)
class GrowingBinding:
    """
    What a build declares of one binding it made or declared again, while it fills it: the
    identifiers declaring it, the declarators whose store lands in another binding, and the copies
    Annex B makes of it and into it.
    """
    declarations: list[JsIdentifier] = field(default_factory=list)
    copies_made: list[AnnexBCopy] = field(default_factory=list)
    copies_received: list[AnnexBCopy] = field(default_factory=list)
    stored_elsewhere: set[JsIdentifier] = field(default_factory=set)


class Uses(NamedTuple):
    """
    The references one group of the references of a binding makes, in source order: the reads, the
    writes, the dynamic references past a `with` or of a binding that may be absent, and the writes
    that name no value.
    """
    reads: tuple[ReferenceNode, ...] = ()
    writes: tuple[ReferenceNode, ...] = ()
    dynamic_refs: tuple[JsIdentifier, ...] = ()
    indefinite_writes: tuple[ReferenceNode, ...] = ()


_UNPUBLISHED = frozenset({
    'name',
    'scope',
})

_PART_OF_FIELD = {
    'kind'                              : Published.DECLARED,
    'declarations'                      : Published.DECLARED,
    'reads'                             : Published.READS,
    'writes'                            : Published.WRITES,
    'dynamic_refs'                      : Published.DYNAMIC_REFS,
    'indefinite_writes'                 : Published.INDEFINITE_WRITES,
    'captured'                          : Published.REACHED,
    'written_at_entry'                  : Published.DECLARED,
    'reachable_through_a_handed_object' : Published.REACHED,
    'referenced_through_an_alias'       : Published.REACHED,
    'exported'                          : Published.REACHED,
    'copies_made'                       : Published.DECLARED,
    'copies_received'                   : Published.DECLARED,
    'supplied_by_host'                  : Published.DECLARED,
    'may_be_absent'                     : Published.DECLARED,
    'stored_elsewhere'                  : Published.DECLARED,
}

_PUBLISHED_FIELDS = tuple(item.name for item in fields(Binding) if item.name not in _UNPUBLISHED)
_PUBLISHED_PARTS = tuple(_PART_OF_FIELD[name] for name in _PUBLISHED_FIELDS)
_READS_AT = _PUBLISHED_FIELDS.index('reads')


def copied(copies: Iterable[AnnexBCopy]) -> tuple[tuple[JsFunctionDeclaration, Binding, Binding, bool], ...]:
    """
    The copies Annex B makes, *copies*, each taken by what it copies, which two builds compare them
    by: a piece built again makes its copies again.
    """
    return tuple((copy.declaration, copy.block, copy.var, copy.conditional) for copy in copies)


def published_state(binding: Binding) -> tuple:
    """
    What a model publishes for *binding*, as a value two versions of the binding compare by: every
    field but its name and scope, the copies Annex B makes and receives taken by what they copy
    (`copied`).
    """
    state: list[object] = []
    for name in _PUBLISHED_FIELDS:
        value = getattr(binding, name)
        if name in ('copies_made', 'copies_received'):
            value = copied(value)
        state.append(value)
    return tuple(state)


def parts_changed(before: tuple, after: tuple) -> Published:
    """
    The parts (`refinery.lib.scripts.js.analysis.changes.Published`) in which two published states
    of a binding (`published_state`) differ.
    """
    parts = Published(0)
    for part, was, now in zip(_PUBLISHED_PARTS, before, after):
        if was != now:
            parts |= part
    if bool(before[_READS_AT]) != bool(after[_READS_AT]):
        parts |= Published.READ_AT_ALL
    return parts


def _declared_names(bindings: Mapping[str, Binding]) -> frozenset[str]:
    """
    The names among *bindings* that a declaration or the host binds, which leaves out the implicit
    globals a write of a name no declaration binds makes.
    """
    return frozenset(name for name, binding in bindings.items() if binding.kind is not BindingKind.IMPLICIT_GLOBAL)


def _reset(record: Scope | Binding, **values) -> None:
    """
    Give every field of *record* the value in *values*, or its default.
    """
    for item in fields(record):
        if item.name in values:
            value = values[item.name]
        elif item.default is not MISSING:
            value = item.default
        elif (factory := item.default_factory) is not MISSING:
            value = factory()
        else:
            raise TypeError(F'{type(record).__name__}.{item.name} has no default and was given no value')
        setattr(record, item.name, value)


class ScopeChanges(NamedTuple):
    """
    What changed in the scopes a build took over, as far as a lookup of a name among the declared
    bindings can tell: each scope with a name it declares now and did not before (*gained*), each
    scope with a name it declared before and no longer does (*lost*), and the scopes that got
    another parent or became dynamic or no longer are (*moved*).
    """
    gained: tuple[tuple[Scope, str], ...]
    lost: tuple[tuple[Scope, str], ...]
    moved: frozenset[Scope]


class Growth:
    """
    What a build of a model declares, which only the build holds, and the bindings it publishes.
    The bindings of a scope are a read-only view of the map the build declares them in, so the
    build sees every binding as soon as it is declared.

    A build of a model that had scopes before takes them over: a scope opened for a node and of a
    kind the scope it had before was opened for (`scope`) is that scope, with every field set anew,
    and a binding such a scope declares of a name it declared before is that binding, set anew. The
    scopes of the pieces kept whole stay as they are, with their bindings, and the scopes of the
    pieces built again or dropped that no piece took over are dropped (`drop`).

    The scope of the script is kept as it is and opened again (`reopen`): a name it declares is
    declared again (`declare_again`) or withdrawn (`withdraw`) one by one, and every other binding
    stays as it is.

    A binding the build makes or declares again is held for publication with what the build
    declares of it (`declared`), and so is every binding `hold` is given, with the state it had
    before; the model publishes the bindings held (`held`). The bindings the build made and those
    it dropped, those whose published state it changed, with the parts that changed and the
    bindings `store_again` was given, and the scopes it took over that declare other names than
    they did, are `bindings_made`, `bindings_dropped`, `bindings_published` and `scopes_renamed`.
    """

    def __init__(self):
        self._bindings: dict[Binding, GrowingBinding] = {}
        self._before: dict[Binding, tuple | None] = {}
        self.held: list[Binding] = []
        self._declared: dict[Scope, dict[str, Binding]] = {}
        self._taken: set[Scope] = set()
        self._dropped_scopes: list[Scope] = []
        self._reusable_bindings: dict[Scope, dict[str, Binding]] = {}
        self._names_before: dict[Scope, frozenset[str]] = {}
        self._declared_before: dict[Scope, frozenset[str]] = {}
        self._placed_before: dict[Scope, tuple[Scope | None, bool]] = {}
        self._new_scopes: list[Scope] = []
        self._absent_before: dict[Binding, bool] = {}
        self._made: list[Binding] = []
        self._declared_again: list[Binding] = []
        self._dropped: frozenset[Binding] | None = None
        self._reopened: dict[Scope, dict[str, bool]] = {}
        self._appended: set[Scope] = set()
        self._stored: set[Binding] = set()
        self.copies: tuple[AnnexBCopy, ...] = ()

    def scope(self, kind: ScopeKind, node: Node, parent: Scope | None, before: Scope | None) -> Scope:
        """
        A scope of *kind* for *node* inside *parent*: *before*, the scope the model had for them,
        where there is one.
        """
        declared: dict[str, Binding] = {}
        bindings = MappingProxyType(declared)
        scope = before
        if scope is None or scope in self._taken:
            scope = Scope(kind=kind, node=node, parent=parent, bindings=bindings)
            self._new_scopes.append(scope)
        else:
            self._taken.add(scope)
            held = self._reusable_bindings[scope] = dict(scope.bindings)
            self._names_before[scope] = frozenset(held)
            self._declared_before[scope] = _declared_names(held)
            self._placed_before[scope] = scope.parent, scope.is_dynamic
            _reset(scope, kind=kind, node=node, parent=parent, bindings=bindings)
        self._declared[scope] = declared
        return scope

    def reopen(self, scope: Scope, declared: dict[str, Binding]) -> None:
        """
        Take over *scope* as it is, whose bindings are those of *declared*, which the scope reads
        through a view, to declare its names one by one (`declare_again`, `withdraw`).
        """
        self._declared[scope] = declared
        self._names_before[scope] = frozenset(declared)
        self._reusable_bindings[scope] = {}
        self._reopened[scope] = {}

    def _note(self, scope: Scope, name: str) -> None:
        """
        Note, for a scope opened again, whether it declared *name* before the build changed it.
        """
        if (status := self._reopened.get(scope)) is not None and name not in status:
            binding = self._declared[scope].get(name)
            status[name] = binding is not None and binding.kind is not BindingKind.IMPLICIT_GLOBAL

    def declare_again(self, scope: Scope, name: str, kind: BindingKind) -> Binding:
        """
        The binding *scope*, opened again, has of *name*, declared again as one of *kind* in its
        place among the others, or declared after them where the scope has none of the name.
        """
        binding = self._declared[scope].get(name)
        if binding is None:
            return self.binding(scope, name, kind)
        if binding not in self._bindings:
            self._note(scope, name)
            self.hold(binding)
            self._absent_before[binding] = binding.may_be_absent
            _reset(binding, name=name, kind=kind, scope=scope)
            self._declared_again.append(binding)
            self._bindings[binding] = GrowingBinding()
        return binding

    def withdraw(self, scope: Scope, name: str) -> None:
        """
        Take the binding *scope*, opened again, has of *name* out of it: it is dropped unless the
        build declares the name again.
        """
        self._note(scope, name)
        if (binding := self._declared[scope].pop(name, None)) is not None:
            self._reusable_bindings[scope][name] = binding

    def appended(self, scope: Scope) -> bool:
        """
        Whether the build declared a name in *scope*, opened again, that it did not hold.
        """
        return scope in self._appended

    def undeclared(self, scope: Scope) -> list[str]:
        """
        The names *scope*, opened again, declared before the build and has no binding of now.
        """
        declared = self._declared[scope]
        return [name for name, before in self._reopened.get(scope, {}).items() if before and name not in declared]

    def drop(self, scopes: Iterable[Scope]) -> None:
        """
        Drop those of *scopes*, the scopes of the pieces built again or dropped, that no piece of
        the build took over.
        """
        self._dropped_scopes.extend(scope for scope in scopes if scope not in self._taken)

    def binding(self, scope: Scope, name: str, kind: BindingKind) -> Binding:
        """
        The binding *scope* has of *name*, declared as one of *kind* where it has none yet: the
        one the scope had of the name where it had one.
        """
        declared = self._declared[scope]
        binding = declared.get(name)
        if binding is None:
            self._note(scope, name)
            if scope in self._reopened:
                self._appended.add(scope)
            reusable = self._reusable_bindings.get(scope)
            binding = reusable.pop(name, None) if reusable is not None else None
            if binding is None:
                binding = Binding(name=name, kind=kind, scope=scope)
                self._made.append(binding)
                self._before[binding] = None
                self.held.append(binding)
            else:
                self.hold(binding)
                self._absent_before[binding] = binding.may_be_absent
                _reset(binding, name=name, kind=kind, scope=scope)
            self._declared_again.append(binding)
            declared[name] = binding
            self._bindings[binding] = GrowingBinding()
        return binding

    def of(self, binding: Binding) -> GrowingBinding:
        """
        What the build declares of *binding*, which it made or declared again.
        """
        return self._bindings[binding]

    def declared(self, binding: Binding) -> GrowingBinding | None:
        """
        What the build declares of *binding*, or `None` where it neither made nor declared it again.
        """
        return self._bindings.get(binding)

    def hold(self, binding: Binding) -> None:
        """
        Hold *binding* for publication, noting the state it had before where it is not held yet.
        """
        if binding not in self._before:
            self._before[binding] = published_state(binding)
            self.held.append(binding)

    def parts_changed(self, binding: Binding) -> Published:
        """
        The parts of the published state of *binding*, which the build holds, that differ from the
        state it had before (`parts_changed`): all of them where the build made it.
        """
        before = self._before[binding]
        if before is None:
            return ~Published(0)
        return parts_changed(before, published_state(binding))

    def store_again(self, bindings: Iterable[Binding]) -> None:
        """
        Note that what a declaration or a write of each of *bindings* stores may be another than
        before (`refinery.lib.scripts.js.analysis.changes.Published.STORED`).
        """
        self._stored.update(bindings)

    def scope_changes(self) -> ScopeChanges:
        """
        What changed in the scopes taken over so far (`ScopeChanges`), where the scopes made new
        gained every name they declare and those dropped, which were not taken over, lost every
        name they declared.
        """
        gained: list[tuple[Scope, str]] = []
        lost: list[tuple[Scope, str]] = []
        moved: list[Scope] = []
        for scope, before in self._declared_before.items():
            after = _declared_names(self._declared[scope])
            gained.extend((scope, name) for name in after - before)
            lost.extend((scope, name) for name in before - after)
            if self._placed_before[scope] != (scope.parent, scope.is_dynamic):
                moved.append(scope)
        for scope in self._new_scopes:
            gained.extend((scope, name) for name in self._declared[scope])
        for scope in self._dropped_scopes:
            lost.extend((scope, name) for name in _declared_names(scope.bindings))
        for scope, status in self._reopened.items():
            declared = self._declared[scope]
            for name, before in status.items():
                binding = declared.get(name)
                if before != (binding is not None and binding.kind is not BindingKind.IMPLICIT_GLOBAL):
                    (lost if before else gained).append((scope, name))
        return ScopeChanges(tuple(gained), tuple(lost), frozenset(moved))

    def names_changed(self, scope: Scope) -> frozenset[str]:
        """
        The names *scope*, taken over, declares now and did not before, or the other way round.
        """
        return self._names_before.get(scope, frozenset()) ^ self._declared[scope].keys()

    def absence_changes(self) -> frozenset[Binding]:
        """
        The bindings taken over whose `Binding.may_be_absent` the build has changed so far.
        """
        return frozenset(binding for binding, before in self._absent_before.items() if binding.may_be_absent != before)

    def bindings_declared(self) -> tuple[Binding, ...]:
        """
        The bindings the build declared, made or taken over and set anew, which leaves out the
        bindings of the scopes of the pieces it kept whole.
        """
        return tuple(self._declared_again)

    def settle(self) -> None:
        """
        Note that every piece is in place: the bindings of the scopes taken over that were not
        declared again, and those of the scopes dropped (`drop`), are dropped from here on.
        """
        dropped = [binding for held in self._reusable_bindings.values() for binding in held.values()]
        dropped.extend(binding for scope in self._dropped_scopes for binding in scope.bindings.values())
        self._dropped = frozenset(dropped)

    def bindings_dropped(self) -> frozenset[Binding]:
        """
        The bindings the build dropped (`settle`).
        """
        if self._dropped is None:
            raise RuntimeError('the bindings a build dropped were asked before every piece was in place')
        return self._dropped

    def bindings_published(self) -> Mapping[Binding, Published]:
        """
        The bindings the build neither made nor dropped of which it held one whose published state
        (`published_state`) is another than before or noted that what a declaration or write of it
        stores may be another (`store_again`), each with the parts that changed.
        """
        dropped = self.bindings_dropped()
        published: dict[Binding, Published] = {}
        for binding, before in self._before.items():
            if before is None or binding in dropped:
                continue
            if before != (after := published_state(binding)):
                published[binding] = parts_changed(before, after)
        made = self.bindings_made()
        for binding in self._stored:
            if binding in dropped or binding in made:
                continue
            published[binding] = published.get(binding, Published(0)) | Published.STORED
        return MappingProxyType(published)

    def bindings_made(self) -> frozenset[Binding]:
        """
        The bindings the build made, none of which it took over.
        """
        return frozenset(self._made)

    def scopes_renamed(self) -> frozenset[Scope]:
        """
        The scopes the build took over that declare other names than they did.
        """
        return frozenset(
            scope for scope, before in self._names_before.items() if before != self._declared[scope].keys()
        )


_HOST = 0
_HOISTED = 1
_INTO_ARGUMENTS = 2
_IMPORTED = 3
_LEXICAL = 4

_HOST_NAMES = (*COMMONJS_WRAPPER_PARAMETERS, 'arguments')


class _Entry(NamedTuple):
    """
    One declaration of a name of the script by a statement at the top (`TopDeclarations`): its
    category, which orders the declarations of the script before the statements do (the hoisted
    names, the copies into the file's own `arguments`, the imports and the lexical names), its
    position in the list of its category, its kind, its identifier, and whether the identifier
    names the binding (`TopDeclaration.copied`).
    """
    category: int
    position: int
    kind: BindingKind
    identifier: JsIdentifier
    names: bool


@dataclass(eq=False)
class ScriptState:
    """
    What the scope of a script is made from, which its model keeps across updates
    (`PieceWalk.script_scope`): the scope itself, `None` until the first build makes it, whatever
    the script holds then or later; the map of the bindings the scope declares, which the scope
    reads through a view; whether the script is strict; the first statement at the top its
    Directive Prologue does not take in (`refinery.lib.scripts.js.strict.prologue_end`); for each
    name the statements at the top declare lexically, how many do; for each name the scope declares,
    the statements declaring it and what stands first among its declarations (category, statement
    and index; the statement is `None` for what the host binds), which places the binding among the
    others; for each name, the statements at the top with a function declared in a block under it;
    the scopes each statement opens in the scope of the script; and whether the bindings are to be
    put in order again.
    """
    scope: Scope | None = None
    bindings: dict[str, Binding] = field(default_factory=dict)
    strict: bool = False
    prologue_end: Node | None = None
    lexical: dict[str, int] = field(default_factory=dict)
    declaring: dict[str, set[Node]] = field(default_factory=dict)
    firsts: dict[str, tuple[int, Node | None, int]] = field(default_factory=dict)
    block_functions: dict[str, set[Node]] = field(default_factory=dict)
    children: dict[Node, tuple[Scope, ...]] = field(default_factory=dict)
    unsorted: bool = False

    def put_in_order(self, top: Mapping[int, int], implicit: Callable[[str], tuple[int, ...]]) -> None:
        """
        Put the bindings in the order a build from scratch declares them in: what the host binds
        and what the statements at the top declare, by the first declaration of each (*firsts*,
        the statements in the order *top* gives their places in), and then the globals the code
        makes by writing their names, in the order *implicit* places those.
        """
        bindings = self.bindings
        firsts = self.firsts

        def place(name: str) -> tuple[int, ...]:
            if bindings[name].kind is BindingKind.IMPLICIT_GLOBAL:
                return (1, *implicit(name))
            category, statement, index = firsts[name]
            return (0, category, -1 if statement is None else top[id(statement)], index)

        order = sorted(bindings, key=place)
        held = list(map(bindings.__getitem__, order))
        bindings.clear()
        bindings.update(zip(order, held))


def _entries_of(top: TopDeclarations) -> dict[str, list[_Entry]]:
    """
    The declarations of *top*, by the name they declare (`_Entry`).
    """
    entries: dict[str, list[_Entry]] = {}
    for index, item in enumerate(top.hoisted):
        entries.setdefault(item.name, []).append(_Entry(_HOISTED, index, item.kind, item.identifier, not item.copied))
    for index, identifier in enumerate(top.into_arguments):
        entries.setdefault('arguments', []).append(_Entry(_INTO_ARGUMENTS, index, BindingKind.ARGUMENTS, identifier, False))
    for index, item in enumerate(top.imported):
        entries.setdefault(item.name, []).append(_Entry(_IMPORTED, index, item.kind, item.identifier, True))
    for index, item in enumerate(top.lexical):
        entries.setdefault(item.name, []).append(_Entry(_LEXICAL, index, item.kind, item.identifier, True))
    return entries


class TopDeclaration(NamedTuple):
    """
    One name a top-level statement declares at the top of the file. *declaration* is the function
    declaration of a lexical function name, and *target* where the copy Annex B makes of it lands.
    A name is *copied* where it is the `var` Annex B gives a function declared in a block, whose
    identifier names the binding of the block.
    """
    name: str
    kind: BindingKind
    identifier: JsIdentifier
    declaration: JsFunctionDeclaration | None = None
    target: AnnexBTarget | None = None
    copied: bool = False


@dataclass(frozen=True)
class TopDeclarations:
    """
    What a top-level statement declares at the top of the file: the names it hoists, with a `var`
    or a function declaration, in the order its code holds them; the declarations of functions
    whose Annex B copy writes the `arguments` the file has of its own; the names it imports; and
    the names it binds lexically.
    """
    hoisted: tuple[TopDeclaration, ...]
    into_arguments: tuple[JsIdentifier, ...]
    imported: tuple[TopDeclaration, ...]
    lexical: tuple[TopDeclaration, ...]


class Region(NamedTuple):
    """
    Where, among the nodes of a piece, the nodes *unit* covers lie: the unit is nested in the
    piece's unit, and its own piece lists them.
    """
    unit: Node


@dataclass(frozen=True, eq=False)
class Piece:
    """
    What the semantic model reads off the code of one unit (`MODEL_UNITS`). A list of nodes holds
    them in source order, with a `Region` where the code of a unit nested in this one lies.

    - *standing*: the scope the unit stands in;
    - *scopes*: the scopes it opens, in the order they are opened;
    - *entries*: for each scope it opens a scope in, those scopes in the order they are opened,
      with a `Region` where a unit nested in it opens its own (`settle_children`);
    - *walk*: the nodes it covers;
    - *members*: the member accesses among them that may name a global (`member_site`);
    - *holder_stores*: the names it stores what may be the global object into (`holder_store`);
    - *global_holder_stores*: its stores of what may be the global object into a property of a
      spelling of the object (`global_holder_store`);
    - *hand_overs*: where the global object may be handed to a call or have its names seen
      (`hand_over_site`);
    - *deletes*: the deletions of a member (`delete_site`);
    - *identifiers*: the names among the nodes;
    - *reflective*: the direct `eval` calls and the spans the model never read among the nodes;
    - *exports*: its export declarations;
    - *runs_another_module*: whether it lets another module run before the module has finished
      (`refinery.lib.scripts.js.analysis.model.lets_another_module_run`);
    - *declarations*: the declaring identifiers it binds, each with the binding it declares (the
      name of a function declared in a block declares two, its block binding and the `var` an
      Annex B copy writes);
    - *misdirected*: the declarators whose store lands in another binding than the `var` they
      declare, each with that `var`;
    - *copies*: the copies Annex B makes in it, in the order they are made, with a `Region`
      where a unit nested in it makes its own;
    - *top*: what a top-level statement declares at the top of the file;
    - *strict*: whether the code around the unit is strict, which its piece reads where it asks
      where an Annex B copy lands;
    - *block_functions*: for a top-level statement, the names of the functions declared in its
      blocks, whose Annex B copy is stopped by a lexical name at the top of the file;
    - *script_names*: those of them a lexical declaration at the top of the file declared;
    - *ends_the_prologue*: whether the unit is the first statement at the top of the file its
      Directive Prologue does not take in (`refinery.lib.scripts.js.strict.prologue_end`), which a
      question about the statement reads off the statements before it
      (`refinery.lib.scripts.js.analysis.model.SemanticModel.joins_the_directive_prologue`).
    """
    unit: Node
    standing: Scope
    scopes: tuple[Scope, ...]
    entries: Mapping[Scope, tuple[Scope | Region, ...]]
    walk: tuple[Node | Region, ...]
    members: tuple[JsMemberExpression | Region, ...]
    holder_stores: tuple[JsIdentifier, ...]
    global_holder_stores: tuple[JsAssignmentExpression, ...]
    hand_overs: tuple[Node | Region, ...]
    deletes: tuple[JsUnaryExpression, ...]
    identifiers: tuple[JsIdentifier | Region, ...]
    reflective: tuple[Node | Region, ...]
    exports: tuple[JsExportNamedDeclaration | JsExportDefaultDeclaration, ...]
    runs_another_module: bool
    declarations: tuple[tuple[Binding, JsIdentifier], ...]
    misdirected: tuple[tuple[Binding, JsIdentifier], ...]
    copies: tuple[AnnexBCopy | Region, ...]
    top: TopDeclarations | None
    strict: bool
    block_functions: frozenset[str]
    script_names: frozenset[str]
    ends_the_prologue: bool


class _OpenPiece:
    """
    The piece of a unit while the walk builds it.
    """

    def __init__(self, unit: Node, standing: Scope, top: TopDeclarations | None):
        self.unit = unit
        self.standing = standing
        self.top = top
        self.scopes: list[Scope] = []
        self.entries: dict[Scope, list[Scope | Region]] = {}
        self.declarations: list[tuple[Binding, JsIdentifier]] = []
        self.misdirected: list[tuple[Binding, JsIdentifier]] = []
        self.copies: list[AnnexBCopy | Region] = []

    def finished(self, script_names: AbstractSet[str], prologue_end: Node | None) -> Piece:
        walk = _source_order(self.unit)
        block_functions: frozenset[str] = frozenset()
        if self.top is not None:
            block_functions = frozenset(
                item.id.name for item in walk
                if isinstance(item, JsFunctionDeclaration) and item is not self.unit and item.id
            )
        exports = (JsExportNamedDeclaration, JsExportDefaultDeclaration)
        stored: dict[Node, tuple[Node, ...]] = {}
        return Piece(
            unit=self.unit,
            standing=self.standing,
            scopes=tuple(self.scopes),
            entries=MappingProxyType({scope: tuple(items) for scope, items in self.entries.items()}),
            walk=walk,
            members=tuple(item for item in walk if isinstance(item, Region) or member_site(item)),
            holder_stores=tuple(store for item in walk if (store := holder_store(item, stored)) is not None),
            global_holder_stores=tuple(
                store for item in walk if (store := global_holder_store(item, stored)) is not None
            ),
            hand_overs=tuple(item for item in walk if isinstance(item, Region) or hand_over_site(item)),
            deletes=tuple(item for item in walk if delete_site(item)),
            identifiers=tuple(item for item in walk if isinstance(item, (Region, JsIdentifier))),
            reflective=tuple(
                item for item in walk
                if isinstance(item, Region) or is_direct_eval_call(item) or is_unread_source(item)
            ),
            exports=tuple(item for item in walk if isinstance(item, exports)),
            runs_another_module=any(
                not isinstance(item, Region) and lets_another_module_run(item) for item in walk
            ),
            declarations=tuple(self.declarations),
            misdirected=tuple(self.misdirected),
            copies=tuple(self.copies),
            top=self.top,
            strict=strict_mode_at(self.unit),
            block_functions=block_functions,
            script_names=block_functions.intersection(script_names),
            ends_the_prologue=self.unit is prologue_end,
        )


def member_site(node: Node | Region) -> TypeGuard[JsMemberExpression]:
    """
    Whether *node* is a member access that may name a global: its base may be the global object as
    far as the text tells (`_may_be_the_object`), which every reading of a global through a member
    asks first (`refinery.lib.scripts.js.analysis.model.SemanticModel.may_name_a_global`).
    """
    return isinstance(node, JsMemberExpression) and _may_be_the_object(node.object)


def _may_be_the_object(node: Node | None) -> bool:
    """
    Whether *node* may be the global object as far as its text tells: a node that may give it its
    value (`refinery.lib.scripts.js.analysis.model.object_leaves`) is of a kind that may hand the
    object on (`refinery.lib.scripts.js.analysis.model.object_leaf_kind`): a `this`, a name, a
    property of what may be the object under a key that may spell it, as `window.window` is, or a
    call of a name or of a function written in place, whose value is what that function returns.
    """
    return any(object_leaf_kind(leaf) is not None for leaf in object_leaves(node))


def holder_store(node: Node | Region, known: dict[Node, tuple[Node, ...]]) -> JsIdentifier | None:
    """
    The name *node* stores what may be the global object into: a declarator of a name or a plain
    `=` to a name, where the value may pass the object on (`_may_pass_on_the_object`, which *known*
    is handed to).
    """
    if isinstance(node, JsVariableDeclarator) and isinstance(node.id, JsIdentifier):
        target: Node | None = node.id
        value = node.init
    elif isinstance(node, JsAssignmentExpression) and node.operator == '=':
        target = strip_parens(node.left)
        value = node.right
    else:
        return None
    if not isinstance(target, JsIdentifier) or not _may_pass_on_the_object(value, known):
        return None
    return target


def global_holder_store(
    node: Node | Region,
    known: dict[Node, tuple[Node, ...]],
) -> JsAssignmentExpression | None:
    """
    *node* where it is a plain `=` to a property of a spelling of the global object
    (`refinery.lib.scripts.js.analysis.model.is_global_object_base`), whose value may pass the
    object on (`_may_pass_on_the_object`, which *known* is handed to) or may be a function a call
    of the name runs, bound (`refinery.lib.scripts.js.analysis.model.function_bound_by`) or not,
    whose call may return it: a store into the global of that name, as `self.window = self`
    stores into `window` and a function written as the value of `globalThis.G` into `G`.
    """
    if not isinstance(node, JsAssignmentExpression) or node.operator != '=':
        return None
    target = strip_parens(node.left)
    if not isinstance(target, JsMemberExpression) or not is_global_object_base(target.object):
        return None
    if not _may_pass_on_the_object(node.right, known) and not any(
        isinstance(leaf, FUNCTION_NODES) or function_bound_by(leaf) is not None
        for leaf in object_leaves(node.right, known)
    ):
        return None
    return node


def _may_pass_on_the_object(value: Node | None, known: dict[Node, tuple[Node, ...]]) -> bool:
    """
    Whether *value* may be the global object or pass on what another name holds
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.names_the_global_object`): a node that
    may give it its value (`refinery.lib.scripts.js.analysis.model.object_leaves`, which *known* is
    handed to) is of a kind that may hand the object on
    (`refinery.lib.scripts.js.analysis.model.object_leaf_kind`).
    """
    if value is None:
        return False
    return any(object_leaf_kind(leaf) is not None for leaf in object_leaves(value, known))


def hand_over_site(node: Node) -> bool:
    """
    Whether *node* is a place where a call may be handed the global object or a use may see which
    names it carries: a name or a `this` an argument of a call may evaluate to
    (`refinery.lib.scripts.js.analysis.model.call_whose_argument_may_be`), a `for-in` statement, an
    object spread into an object literal, which copies every name it carries, or a test whether an
    object carries a property (`refinery.lib.scripts.js.analysis.model.presence_test`).
    """
    if isinstance(node, (JsIdentifier, JsThisExpression)):
        return call_whose_argument_may_be(node) is not None
    if isinstance(node, JsSpreadElement):
        return isinstance(node.parent, JsObjectExpression)
    return isinstance(node, JsForInStatement) or presence_test(node) is not None


def delete_site(node: Node | Region) -> TypeGuard[JsUnaryExpression]:
    """
    Whether *node* deletes a member: `delete o.p` or `delete o[k]`, parentheses looked through.
    """
    return (
        isinstance(node, JsUnaryExpression)
        and node.operator == 'delete'
        and isinstance(strip_parens(node.operand), JsMemberExpression)
    )


def _source_order(unit: Node) -> tuple[Node | Region, ...]:
    """
    The nodes *unit* covers in source order (`refinery.lib.scripts.Node.walk_in_order`), with a
    `Region` at the first part of a unit nested in it that the nested unit covers. The parts of a
    nested unit root that it does not cover, such as the name of a function declaration, are the
    code around it and are listed here.
    """
    rule = MODEL_UNITS
    if stands_at_the_top(unit):
        start: list[Node] = [unit]
    else:
        start = [child for child in unit.children() if rule.covers(unit, child)]
    found: list[Node | Region] = []
    stack: list[Node | Region] = list(reversed(start))
    while stack:
        node = stack.pop()
        found.append(node)
        if isinstance(node, Region):
            continue
        children = node.children()
        if node is unit or not rule.is_unit(node):
            stack.extend(reversed(children))
            continue
        around: list[Node | Region] = []
        region = Region(node)
        for child in children:
            if not rule.covers(node, child):
                around.append(child)
            elif region not in around:
                around.append(region)
        stack.extend(reversed(around))
    return tuple(found)


def settle_children(
    pieces: Mapping[Node, Piece],
    settled: Iterable[tuple[Scope, Iterable[Scope | Region]]],
) -> None:
    """
    Give each scope of *settled* its children from the entries listed with it, those its opener
    lists for it (`Piece.entries`): the scopes opened in it, in the order a walk of the program
    opens them, where a unit nested in the opener opens its own as the piece of that unit lists
    them.
    """
    for scope, entries in settled:
        scope.children = _opened_in(pieces, scope, entries)


def _opened_in(
    pieces: Mapping[Node, Piece],
    scope: Scope,
    entries: Iterable[Scope | Region],
) -> tuple[Scope, ...]:
    """
    The scopes opened in *scope* that *entries* list (`settle_children`).
    """
    found: list[Scope] = []
    stack: list[Iterator[Scope | Region]] = [iter(entries)]
    while stack:
        item = next(stack[-1], None)
        if item is None:
            stack.pop()
        elif isinstance(item, Scope):
            found.append(item)
        else:
            stack.append(iter(pieces[item.unit].entries.get(scope, ())))
    return tuple(found)


def _opens_as_before(
    unit: Node,
    standing: Scope,
    pieces: dict[Node, Piece],
    gone: dict[Node, Piece],
) -> bool:
    """
    Whether the piece of *unit* in *pieces*, built again where its piece in *gone* stood
    (*standing*), opens the scopes there that the piece it had opened, so that the children of
    *standing* are what they were (`_opened_in`).
    """
    old = gone.get(unit)
    if old is None or old.standing is not standing:
        return False
    region = [Region(unit)]
    return _opened_in(ChainMap(gone, pieces), standing, region) == _opened_in(pieces, standing, region)


def _depth(units: UnitTree, unit: Node) -> int:
    """
    How many units *unit*, one *units* lists, is nested in.
    """
    depth = 0
    holder = units.holding(unit)
    while holder is not None:
        depth += 1
        holder = units.holding(holder)
    return depth


class _Enter(NamedTuple):
    """
    What a visit yields where the code of *unit* begins, which stands in *standing*.
    """
    unit: Node
    standing: Scope


class _Leave:
    """
    What a visit yields where the code of the unit it entered ends and the code around it resumes.
    """


_LEAVE = _Leave()

_Request = tuple[Node, Scope] | _Enter | _Leave


class PieceWalk:
    """
    Builds the scopes and declarations of a semantic model. Bindings are collected when a scope is
    created (parameters and hoisted `var` and function names for function scopes, lexical `let`,
    `const` and `class` names for block scopes); the walk records which scope each node belongs to
    and credits everything it records to the piece of the unit whose code it is in.

    Each visit is a generator yielding the visits of the parts it hands on, in the order a
    recursive walk would make them, and `_run` makes them from one stack, so that the depth of the
    tree is not bounded by the depth of the call stack. A visit yields `_Enter` where the code of a
    unit begins and, for the initializer of a field, `_LEAVE` where it ends.
    """

    def __init__(
        self,
        model: SemanticModel,
        growth: Growth,
        old: dict[Node, Piece],
        renew: AbstractSet[Node],
        state: ScriptState,
    ):
        self.model = model
        self.growth = growth
        self._old = old
        self._renew = renew
        self._script = state.scope
        self._state = state
        self._scopes_before: dict[Node, dict[tuple[int, ScopeKind], Scope]] = {}
        self._lexical_names = LexicalNameCache()
        self._script_names = state.lexical.keys()
        self._lexical_flipped: set[str] = set()
        self._entries: dict[Node, dict[str, list[_Entry]]] = {}
        self._script_declared: set[str] = set()
        self._piece: _OpenPiece | None = None
        self._pieces: list[_OpenPiece] = []
        self._prologue_end = prologue_end(model.root)

    def keeps_at_the_top(self, statement: Node) -> bool:
        """
        Whether the piece *statement*, a top-level statement, had is kept: it is not to be built
        again, it was the piece of a top-level statement too (and not of a function moved to the
        top, whose piece leaves its name to the code around it), and the facts it was built under
        hold, which are the strictness of the script, the lexical names at the top of the file its
        Annex B copies would be stopped by, and whether it is the first statement the Directive
        Prologue does not take in.
        """
        piece = self._old.get(statement)
        return (
            piece is not None
            and piece.top is not None
            and statement not in self._renew
            and piece.strict == strict_mode_at(statement)
            and piece.block_functions & self._script_names == piece.script_names
            and piece.ends_the_prologue == (statement is self._prologue_end)
        )

    def _keeps(self, unit: Node, standing: Scope) -> bool:
        """
        Whether the piece *unit*, a unit nested in code being built, had is kept: it was built for a
        unit nested in code as well, it is not to be built again, it stands in the scope *standing*
        it stood in, and the strictness around it is the one it was built under. A statement at the
        top of the file is no unit nested in code: it covers its own name and node besides, and
        `keeps_at_the_top` decides for it, also where the visit building its piece meets it as a
        function.
        """
        piece = self._old.get(unit)
        return (
            piece is not None
            and piece.top is None
            and not stands_at_the_top(unit)
            and unit not in self._renew
            and piece.standing is standing
            and piece.strict == strict_mode_at(unit)
        )

    def _nest(self, unit: Node, standing: Scope) -> None:
        """
        Note in the piece being built where the code of *unit*, nested in it, lies. The piece of a
        unit never lists its own code as nested: the regions would then expand without end.
        """
        if (piece := self._piece) is None:
            return
        if piece.unit is unit:
            raise RuntimeError(F'the piece of a {type(unit).__name__} would list its own code as nested in it')
        region = Region(unit)
        piece.entries.setdefault(standing, []).append(region)
        piece.copies.append(region)

    def top_declarations(self, statement: Node) -> TopDeclarations:
        """
        What *statement*, a statement at the top of the file, declares there. A function declared
        at the top is hoisted, whatever stands around it, and so no lexical name at the top is one,
        which the scope of the script reads as given: it makes no copy.
        """
        root = self.model.root
        hoisted, into_arguments = self._hoisted([statement], root)
        lexical = self._lexical([statement], True)
        if any(item.declaration is not None for item in lexical):
            raise RuntimeError('a function at the top of the file is declared lexically')
        return TopDeclarations(
            tuple(hoisted),
            tuple(into_arguments),
            tuple(self._imported([statement])),
            tuple(lexical),
        )

    def top_statements(self, update: UnitUpdate) -> tuple[dict[Node, TopDeclarations], list[Node]]:
        """
        The statements at the top whose pieces are built again, each with what it declares there
        (`top_declarations`), in the order of the statements, and the statements the top held and
        no longer holds. A statement is asked whether its piece is kept (`keeps_at_the_top`) where
        *update* says an edit reached or made it, the relisting of the script put it at the top, it
        holds a function declared in a block under a name the top came to declare lexically or
        stopped declaring, it ends the Directive Prologue and did not before or ended it before and
        does not now, or, every statement, where the strictness of the script changed. The lexical
        names at the top are counted per statement (`ScriptState`), and a climb to the top of the
        file reads them (`LexicalNameCache`).
        """
        state = self._state
        root = self.model.root
        units = update.units
        statements = units.nested_in(root)
        listed = update.relisted.get(root)
        removed: list[Node] = []
        if listed is not None:
            after = {id(statement) for statement in statements}
            removed = [statement for statement in listed if id(statement) not in after]
        strict = strict_mode_at(root)
        if not self._old or strict != state.strict:
            candidates = dict.fromkeys(statements)
        else:
            candidates = dict.fromkeys(unit for unit in self._renew if units.holding(unit) is root)
            if listed is not None:
                before = {id(statement) for statement in listed}
                candidates.update(dict.fromkeys(statement for statement in statements if id(statement) not in before))
        state.strict = strict
        ending = self._prologue_end
        if ending is not state.prologue_end:
            candidates.update(dict.fromkeys(
                statement for statement in (state.prologue_end, ending)
                if statement is not None and units.holding(statement) is root
            ))
            state.prologue_end = ending
        lexical = state.lexical
        present: dict[str, bool] = {}

        def count(name: str, delta: int) -> None:
            present.setdefault(name, name in lexical)
            if total := lexical.get(name, 0) + delta:
                lexical[name] = total
            else:
                del lexical[name]

        for statement in (*candidates, *removed):
            if (piece := self._old.get(statement)) is not None and piece.top is not None:
                for name in {item.name for item in piece.top.lexical}:
                    count(name, -1)
        for statement in candidates:
            if isinstance(statement, Statement):
                for name in lexically_declared_names([statement]):
                    count(name, 1)
        flipped = self._lexical_flipped = {name for name, before in present.items() if before != (name in lexical)}
        self._lexical_names.note(root, lexical)
        for name in flipped:
            candidates.update(dict.fromkeys(
                statement for statement in state.block_functions.get(name, ()) if units.holding(statement) is root
            ))
        index = self.model._top_index
        rebuilt = sorted(
            (statement for statement in candidates if not self.keeps_at_the_top(statement)),
            key=lambda statement: index[id(statement)],
        )
        return {statement: self.top_declarations(statement) for statement in rebuilt}, removed

    def script_scope(
        self,
        update: UnitUpdate,
        tops: Mapping[Node, TopDeclarations],
        removed: Sequence[Node],
    ) -> Scope:
        """
        The scope of the script, declaring what the host binds there and what the statements at the
        top declare, kept from the model before and opened again (`Growth.reopen`): the names that
        the statements built again (*tops*) or no longer at the top (*removed*) declared or declare
        are declared again (`_declare_script_name`), with `arguments` where the top came to declare
        it lexically or stopped, and, where the statements at the top stand in another order among
        each other, every name more than one of them declares.
        """
        state = self._state
        root = self.model.root
        scope = state.scope
        made = scope is None
        if scope is None:
            bindings = MappingProxyType(state.bindings)
            scope = state.scope = Scope(kind=ScopeKind.SCRIPT, node=root, parent=None, bindings=bindings)
        self._script = scope
        self.growth.reopen(scope, state.bindings)
        self.model._node_scope[root] = scope
        names: set[str] = set()
        if self.model.file_kind.may_be_commonjs:
            if made:
                names.update(_HOST_NAMES)
            elif 'arguments' in self._lexical_flipped:
                names.add('arguments')
        declaring = state.declaring
        for statement in (*tops, *removed):
            if (piece := self._old.get(statement)) is not None and piece.top is not None:
                for name in _entries_of(piece.top):
                    names.add(name)
                    declarers = declaring[name]
                    declarers.discard(statement)
                    if not declarers:
                        del declaring[name]
        for statement, top in tops.items():
            entries = self._entries[statement] = _entries_of(top)
            for name in entries:
                names.add(name)
                declaring.setdefault(name, set()).add(statement)
        listed = update.relisted.get(root)
        if listed is not None and self._old:
            statements = update.units.nested_in(root)
            after = {id(statement) for statement in statements}
            before = {id(statement) for statement in listed}
            first = [statement for statement in listed if id(statement) in after]
            second = [statement for statement in statements if id(statement) in before]
            if any(a is not b for a, b in zip(first, second)):
                state.unsorted = True
                for statement in second:
                    for name in self._entries_at(statement):
                        if len(declaring.get(name, ())) > 1:
                            names.add(name)
        for name in names:
            self._declare_script_name(name)
        return scope

    def _entries_at(self, statement: Node) -> dict[str, list[_Entry]]:
        """
        The declarations of *statement*, a statement at the top, by name (`_entries_of`).
        """
        if (entries := self._entries.get(statement)) is None:
            top = self._old[statement].top
            assert top is not None
            entries = self._entries[statement] = _entries_of(top)
        return entries

    def _declare_script_name(self, name: str, stored: bool = False) -> None:
        """
        Declare *name* again in the scope of the script, from what the host binds of it and every
        declaration of it by a statement at the top, in their order: the category first, then the
        statement, then the place in the statement (`_Entry`). The copies Annex B makes into the
        file's own `arguments` count only where the host or a hoisted declaration binds it; a name
        nothing declares is withdrawn. A name whose kind, declarations and first declaration stay
        what they were is left as it is, unless declarators store into it or copies are made into
        it in a piece built again or dropped (*stored*), which its binding lists; a name declared
        again or withdrawn is so once in a build.
        """
        if name in self._script_declared:
            return
        state = self._state
        scope = self._script
        assert scope is not None
        file_kind = self.model.file_kind
        host: tuple[int, BindingKind] | None = None
        if file_kind.may_be_commonjs:
            if name in COMMONJS_WRAPPER_PARAMETERS:
                host = COMMONJS_WRAPPER_PARAMETERS.index(name), BindingKind.PARAM
            elif name == 'arguments' and name not in state.lexical:
                host = len(COMMONJS_WRAPPER_PARAMETERS), BindingKind.ARGUMENTS
        index = self.model._top_index
        placed: list[tuple[tuple[int, int, int], Node, _Entry]] = []
        for statement in state.declaring.get(name, ()):
            for entry in self._entries_at(statement).get(name, ()):
                placed.append(((entry.category, index[id(statement)], entry.position), statement, entry))
        placed.sort(key=lambda item: item[0])
        if host is None and not any(entry.category == _HOISTED for _, _, entry in placed):
            placed = [item for item in placed if item[2].category != _INTO_ARGUMENTS]
        binding = scope.bindings.get(name)
        if host is None and not placed:
            self._script_declared.add(name)
            if binding is not None and binding.kind is not BindingKind.IMPLICIT_GLOBAL:
                self.growth.withdraw(scope, name)
            state.firsts.pop(name, None)
            return
        if host is not None:
            first: tuple[int, Node | None, int] = (_HOST, None, host[0])
            kind = host[1]
        else:
            _, statement, entry = placed[0]
            first = (entry.category, statement, entry.position)
            kind = entry.kind
        declarations = tuple(entry.identifier for _, _, entry in placed)
        if (
            not stored
            and binding is not None
            and binding.kind is kind
            and binding.declarations == declarations
            and state.firsts.get(name) == first
        ):
            return
        self._script_declared.add(name)
        if state.firsts.get(name) != first:
            state.unsorted = True
        state.firsts[name] = first
        binding = self.growth.declare_again(scope, name, kind)
        for _, _, entry in placed:
            self._declare(scope, name, entry.kind, entry.identifier, entry.names)
        if host is not None:
            binding.supplied_by_host = True
            binding.may_be_absent = file_kind is not FileKind.commonjs and not declarations

    def walk(
        self,
        update: UnitUpdate,
        script: Scope,
        tops: Mapping[Node, TopDeclarations],
    ) -> tuple[dict[Node, Piece], dict[Node, Piece], list[Node]]:
        """
        Build the pieces of the units of *update* that are to be built again, in a program whose
        scope is *script* and whose top-level statements declare *tops*, and put them in place of
        the pieces the model had, of which those of the units *update* dropped go. A top-level
        statement whose piece is kept (`keeps_at_the_top`) keeps it; the piece of every other one is
        built, and with it the piece of every unit nested in it that is not kept. A unit to be
        built again that stands in code whose piece is kept is built alone, where it stands, a unit
        before the units nested in it. Answers the pieces built, the pieces the model had of the
        units built again or dropped, and the units that stand elsewhere among the others than they
        did (`refinery.lib.scripts.js.analysis.model.SemanticModel._reordered`).
        """
        for statement, top in tops.items():
            self._run(self._visit(statement, script), _OpenPiece(statement, script, top))
        built = {id(piece.unit) for piece in self._pieces}
        units = update.units
        root = self.model.root
        for unit in sorted(self._renew, key=lambda unit: _depth(units, unit)):
            if id(unit) in built or unit is root:
                continue
            old = self._old.get(unit)
            if old is None:
                raise RuntimeError(F'{type(unit).__name__} is new and stands in code kept as it was')
            start = len(self._pieces)
            self._run(self._visit_alone(unit, old.standing), None)
            built.update(id(piece.unit) for piece in self._pieces[start:])
        finished = {piece.unit: piece.finished(self._script_names, self._prologue_end) for piece in self._pieces}
        pieces = self._old
        gone = {unit: pieces[unit] for unit in finished if unit in pieces}
        for unit in update.dropped:
            gone[unit] = pieces.pop(unit)
        pieces.update(finished)
        growth = self.growth
        growth.drop(scope for piece in gone.values() for scope in piece.scopes)
        self._forget(finished, gone, tops)
        self._settle_the_top(update, script, finished, gone)
        for piece in finished.values():
            for binding, declaration in piece.declarations:
                growth.of(binding).declarations.append(declaration)
        for binding, store in self.model._misdirected_stores(finished, gone):
            if (grown := growth.declared(binding)) is not None:
                grown.stored_elsewhere.add(store)
        model = self.model
        moved = model._reordered(update, finished, gone)
        growth.copies = model._copies_in_order(finished, gone, moved)
        received: list[AnnexBCopy] = []
        for piece in finished.values():
            for copy in piece.copies:
                if not isinstance(copy, AnnexBCopy):
                    continue
                if (grown := growth.declared(copy.block)) is not None:
                    grown.copies_made.append(copy)
                if copy.var.scope is not script and (grown := growth.declared(copy.var)) is not None:
                    grown.copies_received.append(copy)
                    received.append(copy)
        if self._script_declared:
            for copy in model._copies_at_the_top():
                if (grown := growth.declared(copy.var)) is not None:
                    grown.copies_received.append(copy)
                    received.append(copy)
        self._settle_conditional_copies(received)
        settled: dict[Scope, Iterable[Scope | Region]] = {}
        for unit, piece in finished.items():
            settled.update((scope, piece.entries.get(scope, ())) for scope in piece.scopes)
            standing = piece.standing
            if standing in settled or standing is script or _opens_as_before(unit, standing, pieces, gone):
                continue
            opener = units.holding(unit)
            while opener is not None and standing not in pieces[opener].scopes:
                opener = units.holding(opener)
            if opener is not None:
                settled[standing] = pieces[opener].entries.get(standing, ())
        settle_children(pieces, settled.items())
        return finished, gone, moved

    def _settle_the_top(
        self,
        update: UnitUpdate,
        script: Scope,
        built: Mapping[Node, Piece],
        gone: dict[Node, Piece],
    ) -> None:
        """
        Keep the facts of the statements at the top up to date with the pieces *built* and *gone*:
        the names a function declared in a block of each statement has, the scopes each statement
        opens in the scope of the script, which are the children of that scope in the order of the
        statements, joined again only where one changed or the statements did, and the names of
        the bindings of the script declarators in such a piece store into or copies made in it
        land in, which are declared again (`_declare_script_name`).
        """
        state = self._state
        root = self.model.root
        units = update.units
        block_functions = state.block_functions
        children = state.children
        joined = root in update.relisted or not children
        for unit, piece in gone.items():
            if piece.top is None:
                continue
            if unit not in built or built[unit].top is None:
                children.pop(unit, None)
            for name in piece.block_functions:
                holders = block_functions[name]
                holders.discard(unit)
                if not holders:
                    del block_functions[name]
        statements: dict[Node, None] = {}
        for unit, piece in built.items():
            if piece.top is not None:
                for name in piece.block_functions:
                    block_functions.setdefault(name, set()).add(unit)
            if piece.standing is not script:
                continue
            statement = unit
            while (holder := units.holding(statement)) is not None and holder is not root:
                statement = holder
            if statement in children and _opens_as_before(unit, script, self._old, gone):
                continue
            statements[statement] = None
        for statement in statements:
            opened = _opened_in(self._old, script, [Region(statement)])
            if children.get(statement) != opened:
                children[statement] = opened
                joined = True
        if joined:
            script.children = tuple(itertools.chain.from_iterable(map(children.__getitem__, units.nested_in(root))))
        for piece in (*gone.values(), *built.values()):
            if piece.top is None:
                continue
            for binding, _ in piece.misdirected:
                if binding.scope is script:
                    self._declare_script_name(binding.name, True)
            for copy in piece.copies:
                if isinstance(copy, AnnexBCopy) and copy.var.scope is script:
                    self._declare_script_name(copy.var.name, True)

    def _run(self, first: Iterator[_Request], piece: _OpenPiece | None) -> None:
        """
        Make the visits *first* yields and the ones they yield in turn, crediting what they record
        to *piece*, and from where a unit begins, to the piece of that unit.
        """
        if piece is not None:
            self._pieces.append(piece)
        stack: list[tuple[Iterator[_Request], list[_OpenPiece | None]]] = [(first, [piece])]
        while stack:
            visit, pieces = stack[-1]
            self._piece = pieces[-1]
            try:
                request = next(visit)
            except StopIteration:
                stack.pop()
                continue
            if isinstance(request, _Enter):
                current = pieces[-1]
                if current is not None and request.unit is current.unit:
                    pieces.append(current)
                else:
                    self._nest(request.unit, request.standing)
                    entered = _OpenPiece(request.unit, request.standing, None)
                    self._pieces.append(entered)
                    pieces.append(entered)
            elif isinstance(request, _Leave):
                pieces.pop()
            else:
                child, scope = request
                stack.append((self._visit(child, scope), [pieces[-1]]))
        self._piece = None

    def _forget(
        self,
        built: Mapping[Node, Piece],
        gone: Mapping[Node, Piece],
        tops: Mapping[Node, TopDeclarations],
    ) -> None:
        """
        Forget what the pieces that were built again or dropped (*gone*) filed in the maps of the
        model: the nodes they gave a scope, the identifiers they declared and the stores they found
        misdirected, except where a piece built now (*built*), or the scope of the script, filed
        them again.
        """
        model = self.model
        nodes: set[int] = set()
        declarations: set[int] = set()
        stores: set[int] = set()
        for piece in built.values():
            nodes.update(id(node) for node in piece.walk if isinstance(node, Node))
            declarations.update(id(declaration) for _, declaration in piece.declarations)
            stores.update(id(store) for _, store in piece.misdirected)
        for top in tops.values():
            for item in (*top.hoisted, *top.imported, *top.lexical):
                declarations.add(id(item.identifier))
            declarations.update(id(identifier) for identifier in top.into_arguments)
        for old in gone.values():
            for node in old.walk:
                if isinstance(node, Node) and id(node) not in nodes:
                    model._node_scope.pop(node, None)
            dropped = [declaration for _, declaration in old.declarations]
            if (top := old.top) is not None:
                dropped.extend(item.identifier for item in (*top.hoisted, *top.imported, *top.lexical))
                dropped.extend(top.into_arguments)
            for declaration in dropped:
                if id(declaration) not in declarations:
                    model._binding_of.pop(declaration, None)
            for _, store in old.misdirected:
                if id(store) not in stores:
                    model._misdirected.pop(store, None)

    def _settle_conditional_copies(self, copies: Iterable[AnnexBCopy]):
        """
        Mark as `Binding.may_be_absent` the `var` of every conditional copy of *copies*
        (`AnnexBCopy.conditional`), which land in a `var` declared in this build, that nothing
        but such copies declares: the ES-module reading makes no copy, so there the name means what
        it means outside the scope of the `var`. A `var` not declared again keeps what it was given.
        """
        for copy in copies:
            var = copy.var
            if not copy.conditional or var.may_be_absent:
                continue
            if (grown := self.growth.declared(var)) is None:
                continue
            copied = {id(received.declaration.id) for received in grown.copies_received}
            if all(id(site) in copied for site in grown.declarations):
                var.may_be_absent = True

    def _map(self, node: Node, scope: Scope):
        self.model._node_scope[node] = scope

    def _new_scope(self, kind: ScopeKind, node: Node, parent: Scope) -> Scope:
        """
        A scope of *kind* for *node* inside *parent*, opened in the piece being built, which is the
        one the piece the model had of its unit opened for them where it opened one.
        """
        before = None
        if (piece := self._piece) is not None and (old := self._old.get(piece.unit)) is not None:
            if (opened := self._scopes_before.get(piece.unit)) is None:
                opened = self._scopes_before[piece.unit] = {(id(scope.node), scope.kind): scope for scope in old.scopes}
            before = opened.get((id(node), kind))
        scope = self.growth.scope(kind, node, parent, before)
        if piece is not None:
            piece.scopes.append(scope)
            piece.entries.setdefault(parent, []).append(scope)
        return scope

    def _declare(
        self,
        scope: Scope,
        name: str,
        kind: BindingKind,
        decl_id: JsIdentifier | None,
        names: bool = True,
    ) -> Binding:
        """
        Declare in *scope* the binding of *name*, of *kind* where it has none yet, with *decl_id*
        among its declarations, which *names* the binding unless it names a binding of a block
        too: the identifier of a function declared in a block names its block binding, and the
        `var` Annex B gives it lists the identifier and is not what it names.
        """
        binding = self.growth.binding(scope, name, kind)
        if decl_id is not None:
            if names:
                self.model._binding_of[decl_id] = binding
            if (piece := self._piece) is not None:
                piece.declarations.append((binding, decl_id))
            else:
                self.growth.of(binding).declarations.append(decl_id)
        return binding

    def _hoisted(self, stmts: list, home: Node) -> tuple[list[TopDeclaration], list[JsIdentifier]]:
        """
        The names the statements of *stmts* bind in the scope *home* introduces with a `var` or
        with a function declaration, which is what runs before any of them does, and the function
        declarations whose Annex B copy writes the `arguments` *home* has of its own.

        A function declared inside a block and given a `var` outside it by Annex B is hoisted too,
        as a copied name (`TopDeclaration.copied`), and declared in its block as well (`_lexical`).
        The `var` holds the function only from the point the copy runs, which is
        `binding_establishment_sites`' answer rather than this one's.
        """
        hoisted: list[TopDeclaration] = []
        into_arguments: list[JsIdentifier] = []
        for node in walk_skipping_functions(stmts):
            if isinstance(node, JsVariableDeclaration) and node.kind is JsVarKind.VAR:
                for decl in node.declarations:
                    if isinstance(decl, JsVariableDeclarator):
                        for ident in pattern_identifiers(decl.id):
                            hoisted.append(TopDeclaration(ident.name, BindingKind.VAR, ident))
            elif isinstance(node, JsFunctionDeclaration) and node.id is not None:
                target = annex_b_target(node, self.model.file_kind, self._lexical_names)
                if target is None or target.home is not home:
                    continue
                if target.own_arguments:
                    into_arguments.append(node.id)
                else:
                    held = statement_list_holding(node)
                    copied = held is None or not hoists_its_functions(held)
                    hoisted.append(TopDeclaration(node.id.name, BindingKind.FUNCTION, node.id, copied=copied))
        return hoisted, into_arguments

    def _hoist(self, stmts: list, func_scope: Scope):
        """
        Declare in *func_scope* the names *stmts* hoist (`_hoisted`). A copy into the `arguments`
        the function or the file has of its own is declared where it lands once every `var` of the
        body is in place (`_own_arguments`), so the order of the statements decides nothing.
        """
        hoisted, into_arguments = self._hoisted(stmts, func_scope.node)
        for item in hoisted:
            self._declare(func_scope, item.name, item.kind, item.identifier, not item.copied)
        if not into_arguments:
            return
        if (own := self._own_arguments(func_scope, func_scope.node)) is not None:
            for name in into_arguments:
                self._declare(own.scope, 'arguments', BindingKind.ARGUMENTS, name, False)

    @staticmethod
    def _imported(stmts: list) -> list[TopDeclaration]:
        imported: list[TopDeclaration] = []
        for stmt in stmts:
            if not isinstance(stmt, JsImportDeclaration):
                continue
            for spec in stmt.specifiers:
                if isinstance(spec, JsErrorNode):
                    continue
                if isinstance(spec.local, JsIdentifier):
                    imported.append(TopDeclaration(spec.local.name, BindingKind.IMPORT, spec.local))
        return imported

    def _lexical(self, stmts: list, in_var_scope: bool) -> list[TopDeclaration]:
        """
        What the statements of *stmts* bind lexically: a `let`, a `const`, a class, and a function
        declared in a block, which *in_var_scope* says the statements are not in.

        A function declared in a block is bound in the block in every mode, holding the function
        from the moment the block is entered. Outside strict code Annex B also gives the enclosing
        function, script or static block a `var` of the name, which `_hoisted` lists, and copies
        the block's binding into it where the declaration runs (`AnnexBCopy`), unless §B.3.3.1
        stops the copy. A label is looked through, as `lexically_declared_names` reads it.

        A declaration written under an `export` is read through it: the export names what the
        declaration binds and binds nothing of its own.
        """
        lexical: list[TopDeclaration] = []
        for stmt in stmts:
            stmt = declaration_under_export(stmt)
            while isinstance(stmt, JsLabeledStatement):
                stmt = declaration_under_export(stmt.body)
            if isinstance(stmt, JsVariableDeclaration) and stmt.kind in (
                JsVarKind.LET, JsVarKind.CONST,
            ):
                kind = BindingKind.LET if stmt.kind is JsVarKind.LET else BindingKind.CONST
                for decl in stmt.declarations:
                    if isinstance(decl, JsVariableDeclarator):
                        for ident in pattern_identifiers(decl.id):
                            lexical.append(TopDeclaration(ident.name, kind, ident))
            elif isinstance(stmt, JsClassDeclaration) and stmt.id is not None:
                lexical.append(TopDeclaration(stmt.id.name, BindingKind.CLASS, stmt.id))
            elif isinstance(stmt, JsFunctionDeclaration) and stmt.id is not None:
                target = annex_b_target(stmt, self.model.file_kind, self._lexical_names)
                if target is not None and not target.own_arguments and in_var_scope:
                    continue
                name = stmt.id.name
                lexical.append(TopDeclaration(name, BindingKind.FUNCTION, stmt.id, stmt, target))
        return lexical

    def _declare_lexical(self, lexical: list[TopDeclaration], scope: Scope):
        """
        Declare in *scope* the names *lexical* (`_lexical`), and make the copy Annex B makes of
        each function among them.
        """
        for item in lexical:
            binding = self._declare(scope, item.name, item.kind, item.identifier)
            declaration = item.declaration
            target = item.target
            if declaration is None or target is None:
                continue
            if target.own_arguments:
                var = self._own_arguments(scope, target.home)
            else:
                var = self._copy_target(scope, target.home, item.name)
            if var is None:
                continue
            conditional = self.model.file_kind is FileKind.commonjs_or_es_module
            if (piece := self._piece) is None:
                raise RuntimeError('a copy Annex B makes is made outside the code of a unit')
            piece.copies.append(AnnexBCopy(declaration, binding, var, conditional))

    def _collect_lexical(self, stmts: list, scope: Scope):
        self._declare_lexical(self._lexical(stmts, scope.is_var_scope), scope)

    @staticmethod
    def _own_arguments(scope: Scope, home: Node) -> Binding | None:
        """
        The `arguments` of the function or the file *home* that the copy of a block function of
        that name writes, found from *scope* inside it. The copy writes the variables of the body
        (§B.3.2.1), so it is the binding of the name in the scope of the body where there is one
        (`_copy_target`): the object itself where parameters and body share a scope, a function
        expression's own name too, which the model holds as one binding with the object, or the
        `var arguments` of a body whose parameters hold an expression and live apart from it.
        Otherwise it is the object of kind `ARGUMENTS` in the scope of the parameters.
        """
        if (var := PieceWalk._copy_target(scope, home, 'arguments')) is not None:
            return var
        cursor: Scope | None = scope
        while cursor is not None:
            if cursor.node is home:
                own = cursor.bindings.get('arguments')
                if own is not None and own.kind is BindingKind.ARGUMENTS:
                    return own
            cursor = cursor.parent
        return None

    @staticmethod
    def _copy_target(scope: Scope, home: Node, name: str) -> Binding | None:
        """
        The binding *name* has in the scope *home* introduces, found from *scope* inside it: the
        `var` Annex B copies a function declared in a block of *scope* into.
        """
        cursor: Scope | None = scope
        while cursor is not None:
            if cursor.node is home and cursor.is_var_scope and cursor.kind is not ScopeKind.PARAMS:
                return cursor.bindings.get(name)
            cursor = cursor.parent
        return None

    def _file_misdirected_stores(self, declaration: JsVariableDeclaration, scope: Scope):
        """
        Find the identifiers of a `var` declaration under a `catch` or `with` whose store lands in
        another binding than the `var` they declare, and note each one for the binding it declares
        and for the def-use pass, which files it where it lands. The store resolves the name where
        the declarator stands (B.3.5), whatever else declares the name in the scope of the `var`,
        a function or a parameter among them.
        """
        cursor: Scope | None = scope
        between = False
        while cursor is not None and not cursor.is_var_scope:
            if cursor.kind in (ScopeKind.CATCH, ScopeKind.WITH):
                between = True
                break
            cursor = cursor.parent
        if not between:
            return
        for declarator in declaration.declarations:
            if not isinstance(declarator, JsVariableDeclarator):
                continue
            if declarator.init is None and not loop_head_assigns(declarator):
                continue
            for ident in pattern_identifiers(declarator.id):
                declared = self.model._binding_of.get(ident)
                if declared is None:
                    continue
                reached = self.model.lookup(ident.name, scope)
                if reached is declared:
                    continue
                self.model._misdirected[ident] = reached
                if (piece := self._piece) is not None:
                    piece.misdirected.append((declared, ident))

    def _visit(self, node: Node, scope: Scope) -> Iterator[_Request]:
        self._map(node, scope)
        if isinstance(node, JsVariableDeclaration) and node.kind is JsVarKind.VAR:
            self._file_misdirected_stores(node, scope)
        if isinstance(node, JsFunctionDeclaration) and isinstance(node.parent, JsIfStatement):
            yield from self._visit_clause_function(node, scope)
        elif isinstance(node, (
            JsFunctionDeclaration, JsFunctionExpression, JsArrowFunctionExpression,
        )):
            yield from self._visit_function(node, scope)
        elif isinstance(node, JsBlockStatement):
            yield from self._visit_block(node, scope)
        elif isinstance(node, JsForStatement):
            yield from self._visit_for(node, scope)
        elif isinstance(node, (JsForInStatement, JsForOfStatement)):
            yield from self._visit_for_in_of(node, scope)
        elif isinstance(node, JsSwitchStatement):
            yield from self._visit_switch(node, scope)
        elif isinstance(node, JsCatchClause):
            yield from self._visit_catch(node, scope)
        elif isinstance(node, JsWithStatement):
            yield from self._visit_with(node, scope)
        elif isinstance(node, (JsClassDeclaration, JsClassExpression)):
            yield from self._visit_class(node, scope)
        elif isinstance(node, JsStaticBlock):
            yield from self._visit_static_block(node, scope)
        elif isinstance(node, JsPropertyDefinition):
            yield from self._visit_field(node, scope)
        else:
            for child in node.children():
                yield child, scope

    def _visit_function(self, node: JsFunctionNode, enclosing: Scope) -> Iterator[_Request]:
        """
        Build the scopes of *node*. A function whose parameter list holds no expression gets one
        scope for its name, its parameters and its body together, which nothing in such a function
        can tell from the three the specification gives it: no parameter runs, so none of them can
        read a name, and no reference is made before the body's declarations exist.

        A function whose parameter list does hold an expression gets all three, nested the way §10.2
        nests them - the name outside the parameters, so a parameter spelling it wins, and the
        parameters outside the body, so a default reads what encloses the function rather than what
        the body declares. A `var` of a parameter's name is then a second binding, which is what the
        entry copy is: the body's name starts out holding the argument, and only the declarator that
        follows says anything about what it holds after that.

        The name of a function declaration is declared and evaluated where the function stands, and
        belongs to the code around it; everything else is the function's own.
        """
        if isinstance(node, JsFunctionDeclaration) and node.id is not None:
            self._map(node.id, enclosing)
        if self._keeps(node, enclosing):
            self._nest(node, enclosing)
            return
        yield _Enter(node, enclosing)
        split = has_parameter_expressions(node)
        outer = enclosing
        if split and isinstance(node, JsFunctionExpression) and node.id is not None:
            outer = self._new_scope(ScopeKind.NAME, node, outer)
            self._declare(outer, node.id.name, BindingKind.FUNC_NAME, node.id)
            self._map(node.id, outer)
        pscope = self._new_scope(ScopeKind.PARAMS, node, outer) if split else None
        fscope = self._new_scope(ScopeKind.FUNCTION, node, pscope or outer)
        params = pscope or fscope
        if pscope is not None:
            pscope.function_body = fscope
            if outer is not enclosing:
                outer.function_body = fscope
        is_arrow = isinstance(node, JsArrowFunctionExpression)
        if not split and isinstance(node, JsFunctionExpression) and node.id is not None:
            self._declare(fscope, node.id.name, BindingKind.FUNC_NAME, node.id)
            self._map(node.id, fscope)
        for param in node.params:
            for ident in pattern_identifiers(param):
                self._declare(params, ident.name, BindingKind.PARAM, ident)
            if pattern_binds_unread_names(param):
                params.is_dynamic = True
        if not is_arrow:
            self._declare(params, 'arguments', BindingKind.ARGUMENTS, None)
        body = node.body
        if isinstance(body, JsBlockStatement):
            self._hoist(body.body, fscope)
            self._collect_lexical(body.body, fscope)
            self._note_entry_copies(fscope, params)
        for param in node.params:
            yield param, params
        if isinstance(body, JsBlockStatement):
            self._map(body, fscope)
            for stmt in body.body:
                yield stmt, fscope
        elif body is not None:
            yield body, fscope

    @staticmethod
    def _note_entry_copies(fscope: Scope, params: Scope):
        """
        Record, on every body binding repeating a parameter's name, that the call writes it before
        any statement runs and says nothing about what it wrote.

        The name starts the body holding the argument. A `var` declarator for it is a write that
        happens later, so neither the value it installs nor its own position is what the name holds
        throughout - and a `var` with no declarator at all installs nothing, leaving the argument
        standing. Entering the declarators as writes that name no value is what says both.
        """
        if params is fscope:
            return
        for name, binding in fscope.bindings.items():
            if binding.kind is BindingKind.VAR and name in params.bindings:
                binding.written_at_entry = True

    def _visit_clause_function(
        self,
        node: JsFunctionDeclaration,
        enclosing: Scope,
    ) -> Iterator[_Request]:
        """
        Build the scopes of a function declaration written as the whole clause of an `if`, which
        binds its name as though it were the one statement of a block in that position (§B.3.4).
        The scope of that block is introduced by the declaration, since nothing else stands there,
        and the declaration stands in it, as a function declared in a block statement stands in the
        block.
        """
        bscope = self._new_scope(ScopeKind.BLOCK, node, enclosing)
        self._map(node, bscope)
        self._collect_lexical([node], bscope)
        yield from self._visit_function(node, bscope)

    def _visit_block(self, node: JsBlockStatement, enclosing: Scope) -> Iterator[_Request]:
        bscope = self._new_scope(ScopeKind.BLOCK, node, enclosing)
        self._collect_lexical(node.body, bscope)
        for stmt in node.body:
            yield stmt, bscope

    def _visit_for(self, node: JsForStatement, enclosing: Scope) -> Iterator[_Request]:
        init = node.init
        if isinstance(init, JsVariableDeclaration) and init.kind in (JsVarKind.LET, JsVarKind.CONST):
            scope = self._new_scope(ScopeKind.BLOCK, node, enclosing)
            self._collect_lexical([init], scope)
        else:
            scope = enclosing
        for part in (node.init, node.test, node.update, node.body):
            if part is not None:
                yield part, scope

    def _visit_for_in_of(
        self,
        node: JsForInStatement | JsForOfStatement,
        enclosing: Scope,
    ) -> Iterator[_Request]:
        """
        The loop's own `let` or `const` names are bound before its head is evaluated and hold no
        value yet (ForIn/OfHeadEvaluation), so the object or iterable is read in the scope of the
        loop: a name the declaration binds is read there in its dead zone, not from outside.
        """
        left = node.left
        if isinstance(left, JsVariableDeclaration) and left.kind in (JsVarKind.LET, JsVarKind.CONST):
            scope = self._new_scope(ScopeKind.BLOCK, node, enclosing)
            self._collect_lexical([left], scope)
        else:
            scope = enclosing
        if node.right is not None:
            yield node.right, scope
        if left is not None:
            yield left, scope
        if node.body is not None:
            yield node.body, scope

    def _visit_switch(self, node: JsSwitchStatement, enclosing: Scope) -> Iterator[_Request]:
        if node.discriminant is not None:
            yield node.discriminant, enclosing
        sscope = self._new_scope(ScopeKind.BLOCK, node, enclosing)
        cases = [case for case in node.cases if isinstance(case, JsSwitchCase)]
        for case in cases:
            self._collect_lexical(case.body, sscope)
        for case in cases:
            self._map(case, sscope)
            if case.test is not None:
                yield case.test, sscope
            for stmt in case.body:
                yield stmt, sscope

    def _visit_catch(self, node: JsCatchClause, enclosing: Scope) -> Iterator[_Request]:
        cscope = self._new_scope(ScopeKind.CATCH, node, enclosing)
        if node.param is not None:
            for ident in pattern_identifiers(node.param):
                self._declare(cscope, ident.name, BindingKind.CATCH, ident)
            if pattern_binds_unread_names(node.param):
                cscope.is_dynamic = True
            yield node.param, cscope
        if node.body is not None:
            yield node.body, cscope

    def _visit_with(self, node: JsWithStatement, enclosing: Scope) -> Iterator[_Request]:
        if node.object is not None:
            yield node.object, enclosing
        wscope = self._new_scope(ScopeKind.WITH, node, enclosing)
        wscope.is_dynamic = True
        if node.body is not None:
            yield node.body, wscope

    def _visit_class(
        self,
        node: JsClassDeclaration | JsClassExpression,
        enclosing: Scope,
    ) -> Iterator[_Request]:
        """
        The `extends` clause is evaluated in the scope of the class, where the own name of a class
        expression is bound and holds no value yet (ClassDefinitionEvaluation), so a read of that
        name there is one in its dead zone.
        """
        for decorator in node.decorators:
            yield decorator, enclosing
        cscope = self._new_scope(ScopeKind.CLASS, node, enclosing)
        if isinstance(node, JsClassExpression) and node.id is not None:
            self._declare(cscope, node.id.name, BindingKind.CLASS, node.id)
            self._map(node.id, cscope)
        if node.super_class is not None:
            yield node.super_class, cscope
        if isinstance(node, JsClassDeclaration) and node.id is not None:
            self._map(node.id, enclosing)
        body = node.body
        if body is not None:
            self._map(body, cscope)
            for member in body.body:
                yield member, cscope

    def _visit_field(self, node: JsPropertyDefinition, enclosing: Scope) -> Iterator[_Request]:
        """
        The key and the decorators of a field are evaluated with its class. An initializer that runs
        at each construction (`refinery.lib.scripts.js.analysis.evaluation.evaluated_later`) is
        evaluated by a run of its own, in a scope of its own, and is the field's own code.
        """
        for child in node.children():
            if not evaluated_later(node, child):
                yield child, enclosing
            elif self._keeps(node, enclosing):
                self._nest(node, enclosing)
            else:
                yield from self._visit_initializer(node, child, enclosing)

    def _visit_initializer(
        self,
        node: JsPropertyDefinition,
        value: Node,
        enclosing: Scope,
    ) -> Iterator[_Request]:
        yield _Enter(node, enclosing)
        yield value, self._new_scope(ScopeKind.FIELD, node, enclosing)
        yield _LEAVE

    def _visit_alone(self, unit: Node, standing: Scope) -> Iterator[_Request]:
        """
        The visit of *unit*, a unit nested in code whose piece is kept, which stands in the scope
        *standing*: its own code only, from where the visit of the code around it enters it.
        """
        if isinstance(unit, (JsFunctionDeclaration, JsFunctionExpression, JsArrowFunctionExpression)):
            return self._visit_function(unit, standing)
        if isinstance(unit, JsStaticBlock):
            return self._visit_static_block(unit, standing)
        if isinstance(unit, JsPropertyDefinition) and unit.value is not None:
            return self._visit_initializer(unit, unit.value, standing)
        raise TypeError(F'{type(unit).__name__} is no unit nested in code')

    def _visit_static_block(self, node: JsStaticBlock, enclosing: Scope) -> Iterator[_Request]:
        if self._keeps(node, enclosing):
            self._nest(node, enclosing)
            return
        yield _Enter(node, enclosing)
        sscope = self._new_scope(ScopeKind.STATIC_BLOCK, node, enclosing)
        self._hoist(node.body, sscope)
        self._collect_lexical(node.body, sscope)
        for stmt in node.body:
            yield stmt, sscope
