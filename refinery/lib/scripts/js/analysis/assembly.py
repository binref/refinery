"""
The assembly of a JavaScript semantic model (`refinery.lib.scripts.js.analysis.model.SemanticModel`)
from the pieces of the units of its program (`refinery.lib.scripts.js.analysis.pieces`) and the
facts that read the whole program. `build_semantic_model` is the one way a model is built.
"""
from __future__ import annotations

import dataclasses
import enum
import itertools
import types

from dataclasses import replace
from types import MappingProxyType
from typing import AbstractSet, Mapping

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.units import UnitTree, reached_units
from refinery.lib.scripts.js.analysis.changes import ModelChange
from refinery.lib.scripts.js.analysis.environment import FileKind, HostEnvironment
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    ModelOptions,
    ProgramLayers,
    Scope,
    SemanticModel,
    StoredAnswers,
)
from refinery.lib.scripts.js.analysis.pieces import Growth, PieceWalk, settle_children
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS
from refinery.lib.scripts.js.model import JsScript
from refinery.lib.scripts.modelcache import ChangeSet

__all__ = [
    'ModelAssembler',
    'build_semantic_model',
    'dump_semantic_model',
    'semantic_models_agree',
    'update_semantic_model',
]


class ModelAssembler:
    """
    Builds the semantic model of the script at *root* under *options*: the scope of the script from
    what the top-level statements declare, the pieces of every unit, and then the references and the
    facts that read the whole program.
    """

    def __init__(self, root: JsScript, options: ModelOptions):
        self.root = root
        self.options = options

    def build(self) -> SemanticModel:
        """
        The model of the script, built from scratch: the assembly of an empty model in which
        every unit is new.
        """
        model = SemanticModel(self.root, self.options)
        self.assemble(model, UnitTree.of(self.root, MODEL_UNITS), frozenset(), ())
        return model

    def assemble(
        self,
        model: SemanticModel,
        units: UnitTree,
        renew: AbstractSet[Node],
        scopes: tuple[Scope, ...],
    ) -> ModelChange:
        """
        Make *model* the model of the script whose units are *units*, from the pieces it holds:
        the piece of every unit in *renew*, or new, or standing under other facts than its piece
        was built under, is built again, every other piece is kept; *scopes* are the scopes the
        model had, which the pieces built again take over. The keys the answers about the code of
        a piece built again or dropped assumed are forgotten, and every fact that reads the whole
        program is then found again. Answers what changed against the pieces and scopes the model
        had.
        """
        model._built = False
        model._answers = StoredAnswers()
        model._layers = ProgramLayers()
        old = model._pieces
        growth = Growth(scopes)
        walk = PieceWalk(model, growth, old, renew)
        tops = {}
        for statement in self.root.body:
            kept = old.get(statement)
            if kept is not None and kept.top is not None and walk.keeps_at_the_top(statement):
                tops[statement] = kept.top
            else:
                tops[statement] = walk.top_declarations(statement)
        model.root_scope = walk.script_scope([tops[statement] for statement in self.root.body])
        pieces = model._pieces = MappingProxyType(walk.walk(units, model.root_scope, tops))
        rebuilt = frozenset(unit for unit, piece in pieces.items() if old.get(unit, piece) is not piece)
        new = frozenset(unit for unit in pieces if unit not in old)
        dropped = frozenset(unit for unit in old if unit not in pieces)
        for unit in itertools.chain(rebuilt, dropped):
            model.assumed_keys.forget(old[unit].walk)
        model._units = units
        settle_children(model._pieces, model.root_scope, self.root.body)
        model._layers = replace(model._layers, annex_b_copies=tuple(growth.copies))
        model._look_up_references(old, growth.scope_changes(), growth.absence_changes())
        growth.publish()
        model._growth = growth
        model._build_def_use()
        deleted = model._scan_deleted_host_globals()
        model._layers = replace(model._layers, deleted_host_globals=deleted)
        del model._growth
        model._drop_stored_answers()
        model._built = True
        return ModelChange(
            rebuilt,
            new,
            dropped,
            growth.bindings_published(),
            growth.bindings_made(),
            growth.bindings_dropped(),
            growth.scopes_renamed(),
        )


def build_semantic_model(
    root: JsScript,
    environment: HostEnvironment = HostEnvironment.universal,
    trust_eval: bool = False,
    file_kind: FileKind = FileKind.script,
    exports_read_outside: bool = True,
    entrypoints: tuple[str, ...] = (),
) -> SemanticModel:
    """
    Build the `refinery.lib.scripts.js.analysis.model.SemanticModel` for a parsed script, resolving
    bare global reads against *environment*. The default `universal` environment asserts only
    `GUARANTEED_GLOBALS`, so the model answers `read_may_throw` exactly as an unpinned run; a pinned
    host recovers the reads that host guarantees. *trust_eval* selects the trusting model, which
    assumes code supplied as data is inert; see
    `refinery.lib.scripts.js.options.DeobfuscationOptions`. *file_kind* is what the file is, which
    `refinery.lib.scripts.js.options.file_kind` decides for a run; text that runs as global code,
    such as the payload of a `Function` construction, is a script. *exports_read_outside* says
    whether code that loads the file may read what it exports; see
    `refinery.lib.scripts.js.analysis.model.SemanticModel.module_exports_unread`. *entrypoints*
    holds the wildcard patterns of the names the analyst declared a host calls by name; see
    `refinery.lib.scripts.js.analysis.model.SemanticModel.called_by_name`. The default declares
    none, and a host then reaches only the properties *environment* reads
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.host_reaches_global`).
    """
    options = ModelOptions(
        environment,
        trust_eval,
        file_kind,
        exports_read_outside,
        entrypoints,
    )
    return ModelAssembler(root, options).build()


def _scopes_of(model: SemanticModel) -> tuple[Scope, ...]:
    """
    Every scope of *model*, the scope of the script first.
    """
    found: list[Scope] = []
    pending = [model.root_scope]
    while pending:
        scope = pending.pop()
        found.append(scope)
        pending.extend(scope.children)
    return tuple(found)


def update_semantic_model(model: SemanticModel, changes: ChangeSet) -> SemanticModel:
    """
    The model of the tree as it stands, made from *model*, the one built at the epoch *changes*
    names, which is updated in place: the piece of every unit an edit since then reached
    (`refinery.lib.scripts.analysis.units.reached_units`) is built again, with every unit standing
    under other facts than its piece was built under, every other piece is kept, and every fact
    reading the whole program is found again (`ModelAssembler.assemble`). The report of what
    changed follows the report the model held
    (`refinery.lib.scripts.js.analysis.changes.ModelChange`).
    """
    update = reached_units(model._units, changes.since)
    renew = frozenset((*update.reached, *update.new))
    assembler = ModelAssembler(model.root, model.options)
    scopes = _scopes_of(model)
    published = {binding: _published_state(binding) for scope in scopes for binding in scope.bindings.values()}
    report = assembler.assemble(model, update.units, renew, scopes)
    report = replace(report, published_bindings=frozenset(
        binding for binding in report.published_bindings
        if (before := published.get(binding)) is not None and before != _published_state(binding)
    ))
    model.change.later = report
    model.change = report
    return model


_UNPUBLISHED = frozenset({
    'name',
    'scope',
})


def _published_state(binding: Binding) -> tuple:
    """
    What a model publishes for *binding*, as a value two versions of the binding compare by: every
    field but its name and scope, the copies Annex B makes and receives taken by what they copy,
    since a piece built again makes its copies again.
    """
    state: list[object] = []
    for item in dataclasses.fields(binding):
        if item.name in _UNPUBLISHED:
            continue
        value = getattr(binding, item.name)
        if item.name in ('copies_made', 'copies_received'):
            value = tuple((copy.declaration, copy.block, copy.var, copy.conditional) for copy in value)
        state.append(value)
    return tuple(state)


_ASKED = frozenset({
    '_answers',
    'assumed_keys',
})

_NOT_DUMPED = frozenset({
    'root',
    'root_scope',
    'change',
    '_leaving',
    '_uses_of',
    '_users',
    '_identified',
    '_uses_due',
    '_uses_touched',
    '_growth',
})

_SCOPE_PARTS = frozenset({
    'children',
    'bindings',
})

_BINDING_SCOPE = frozenset({
    'scope',
})


class _Dumper:
    """
    Writes a semantic model as text (`dump_semantic_model`).
    """

    def __init__(self, model: SemanticModel):
        self.nodes = {id(node): index for index, node in enumerate(model.root.walk_in_order())}
        self.scopes: dict[int, int] = {}
        self.order: list[Scope] = []
        pending = [model.root_scope]
        while pending:
            scope = pending.pop()
            self.scopes[id(scope)] = len(self.order)
            self.order.append(scope)
            pending.extend(reversed(scope.children))
        self.active: set[int] = set()

    def ref(self, value: object) -> str | None:
        if isinstance(value, Node):
            index = self.nodes.get(id(value))
            return F'#{index}' if index is not None else F'?{type(value).__name__}'
        if isinstance(value, Scope):
            index = self.scopes.get(id(value))
            return F'S{index}' if index is not None else F'?S{value.kind.value}'
        if isinstance(value, Binding):
            return F'B({self.ref(value.scope)},{value.name!r})'
        if isinstance(value, SemanticModel):
            return 'M'
        return None

    def value(self, value: object) -> str:
        if value is None or isinstance(value, (bool, int, float, str, bytes)):
            return repr(value)
        if isinstance(value, enum.Enum):
            return F'{type(value).__name__}.{value.name}'
        if (ref := self.ref(value)) is not None:
            return ref
        if isinstance(value, (types.FunctionType, types.MethodType, types.BuiltinFunctionType)):
            return F'<{value.__qualname__}>'
        if id(value) in self.active:
            return F'<cycle {type(value).__name__}>'
        self.active.add(id(value))
        try:
            return self.compound(value)
        finally:
            self.active.discard(id(value))

    def compound(self, value: object) -> str:
        if isinstance(value, Mapping):
            items = [(self.value(key), self.value(item)) for key, item in value.items()]
            if not all(isinstance(key, str) for key in value):
                items.sort()
            entries = ', '.join(F'{key}: {item}' for key, item in items)
            return F'{{{entries}}}'
        if isinstance(value, (list, tuple)):
            name = type(value).__name__ if hasattr(value, '_fields') else ''
            listed = ', '.join(self.value(item) for item in value)
            return F'{name}[{listed}]'
        if isinstance(value, (set, frozenset)):
            members = ', '.join(sorted(self.value(item) for item in value))
            return F'{{{members}}}'
        return F'{type(value).__name__}({self.fields(value)})'

    def fields(self, record: object, skip: frozenset[str] = frozenset()) -> str:
        if dataclasses.is_dataclass(record):
            names = [item.name for item in dataclasses.fields(record)]
        else:
            names = sorted(vars(record))
        return ', '.join(F'{name}={self.value(getattr(record, name))}' for name in names if name not in skip)

    def dump(self, model: SemanticModel, skip: frozenset[str]) -> str:
        lines = [
            F'{name} = {self.value(getattr(model, name))}'
            for name in SemanticModel.__annotations__ if name not in _NOT_DUMPED and name not in skip
        ]
        for index, scope in enumerate(self.order):
            lines.append(F'S{index} {self.fields(scope, _SCOPE_PARTS)}')
            for name, binding in scope.bindings.items():
                lines.append(F'  {name!r} {self.fields(binding, _BINDING_SCOPE)}')
        return ''.join(F'{line}\n' for line in lines)


def dump_semantic_model(model: SemanticModel) -> str:
    """
    The whole state of *model* as text: every field `SemanticModel` annotates, and every scope with
    its bindings, in which a node is named by its position in a source-order walk of the tree, a
    scope by its position in a pre-order walk of the scope tree, and a binding by its scope and
    name. A map keyed by anything but a string is written in key order, since nothing reads its
    order; the bindings of a scope and every list keep theirs. Two models of one tree dump alike
    exactly where they hold the same state.
    """
    return _Dumper(model).dump(model, frozenset())


def semantic_models_agree(kept: SemanticModel, fresh: SemanticModel) -> bool:
    """
    Whether *kept*, a model updated in place, holds what *fresh*, one built from scratch over the
    same tree, holds (`dump_semantic_model`), which the reuse check of the kept slot asks
    (`refinery.lib.scripts.modelcache.ModelCacheBase.check_reuse`). The answers a model stores and
    the key assumptions they record grow as the model is asked, and the check is made of a kept
    model that was asked questions before: the answers are left out, and of the assumptions the
    kept model holds at least every one the fresh model holds. One that an answer asked before left
    behind makes a fold that spells its key renew the models, and no answer wrong.
    """
    def dump(model: SemanticModel) -> str:
        return _Dumper(model).dump(model, _ASKED)

    return dump(kept) == dump(fresh) and kept.assumed_keys.covers(fresh.assumed_keys)
