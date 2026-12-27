"""
The assembly of a JavaScript semantic model (`refinery.lib.scripts.js.analysis.model.SemanticModel`)
from the pieces of the units of its program (`refinery.lib.scripts.js.analysis.pieces`) and the
facts that read the whole program. `build_semantic_model` is the one way a model is built.
"""
from __future__ import annotations

import dataclasses
import enum
import types

from dataclasses import fields, replace
from typing import Mapping

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.units import UnitTree, UnitUpdate, reached_units
from refinery.lib.scripts.js.analysis.changes import ModelChange, ProgramFact
from refinery.lib.scripts.js.analysis.environment import FileKind, HostEnvironment
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    ModelOptions,
    ProgramLayers,
    Scope,
    SemanticModel,
    StoredAnswers,
)
from refinery.lib.scripts.js.analysis.pieces import Growth, PieceWalk, ScriptState, copied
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
        units = UnitTree.of(self.root, MODEL_UNITS)
        model._units = units
        model._script = ScriptState()
        self.assemble(model, UnitUpdate(units, (), units.units[1:], (), {}, ()))
        return model

    def assemble(self, model: SemanticModel, update: UnitUpdate, since: int | None = None) -> ModelChange:
        """
        Make *model* the model of the script whose units are those of *update*, from the pieces it
        holds: the piece of every unit *update* says an edit reached, or new, or standing under
        other facts than its piece was built under, is built again, taking over the scopes its
        piece had, the pieces of the units *update* dropped go, and every other piece is kept. The
        keys the answers about the code of a piece built again or dropped assumed are forgotten,
        and the references and the facts that read the whole program are found again from what
        each unit gives them. Once the model stands for the tree, it looks at the checks of its
        assumptions that wait for a text
        (`refinery.lib.scripts.js.keys.KeyAssumptions.look_at_what_waits`). Answers what changed
        against the pieces, scopes and facts the model had, which the edits after the epoch *since*
        changed; *since* is `None` for a model built from scratch.
        """
        layers = model._layers
        model._built = False
        model._answers = StoredAnswers()
        model._layers = ProgramLayers()
        old = model._pieces
        root = self.root
        if not old or root in update.relisted:
            model._top_index = {id(statement): index for index, statement in enumerate(update.units.nested_in(root))}
        growth = Growth()
        renew = frozenset((*update.reached, *update.new))
        walk = PieceWalk(model, growth, old, renew, model._script)
        tops, removed = walk.top_statements(update)
        model.root_scope = walk.script_scope(update, tops, removed)
        built, gone, moved = walk.walk(update, model.root_scope, tops)
        for piece in gone.values():
            model.assumed_keys.forget(piece.walk, root)
        model._layers = replace(model._layers, annex_b_copies=growth.copies)
        model._look_up_references(update, built, gone, moved, growth.scope_changes(), growth.absence_changes(), since)
        model._growth = growth
        model._publish(0)
        model._build_def_use()
        settled = model._settle_update()
        model._layers = replace(model._layers, deleted_host_globals=model._kept.deleted)
        del model._growth
        model._drop_stored_answers()
        model._built = True
        model.assumed_keys.look_at_what_waits(root, model.texts_an_argument_may_give, model.timers_a_callee_may_be)
        return ModelChange(
            rebuilt_units=frozenset(unit for unit in built if unit in gone),
            new_units=frozenset(unit for unit in built if unit not in gone),
            dropped_units=frozenset(update.dropped),
            relooked_units=settled.relooked,
            relisted_units=frozenset(update.relisted),
            reheld_units=frozenset(unit for unit in update.reheld if unit not in built),
            published_bindings=growth.bindings_published(),
            new_bindings=growth.bindings_made(),
            dropped_bindings=growth.bindings_dropped(),
            moved_units=settled.moved,
            rejudged_bindings=settled.rejudged,
            renamed_scopes=growth.scopes_renamed(),
            facts=_facts_changed(layers, model._layers) | settled.refiled,
        )


_FILED_IN_PLACE = frozenset({
    ProgramFact.DIRECT_EVAL_SITES,
    ProgramFact.UNREAD_SOURCE_SITES,
})
"""
The facts of the program the layers read through a view of what the model files in place, which
two versions of the layers share; the update of the model notes where their sites changed.
"""


def _program_facts(layers: ProgramLayers) -> dict[ProgramFact, object]:
    """
    Every fact of the program *layers* hold (`refinery.lib.scripts.js.analysis.changes.ProgramFact`)
    but those filed in place (`_FILED_IN_PLACE`), with its value: the copies Annex B makes taken by
    what they copy, and the facts of `refinery.lib.scripts.js.analysis.model.ProgramFacts` only
    where the layers hold them.
    """
    values: dict[ProgramFact, object] = {}
    for item in fields(layers):
        if item.name != 'facts':
            values[ProgramFact(item.name)] = getattr(layers, item.name)
    values[ProgramFact.ANNEX_B_COPIES] = copied(layers.annex_b_copies)
    if (facts := layers.facts) is not None:
        for item in fields(facts):
            values[ProgramFact(item.name)] = getattr(facts, item.name)
    for fact in _FILED_IN_PLACE:
        del values[fact]
    return values


def _facts_changed(before: ProgramLayers, after: ProgramLayers) -> frozenset[ProgramFact]:
    """
    The facts of the program, but those filed in place, whose values the layers *before* and
    *after* hold differ in, or that one of them holds and the other does not (`_program_facts`).
    """
    old = _program_facts(before)
    new = _program_facts(after)
    return frozenset(fact for fact in old.keys() | new.keys() if fact not in old or fact not in new or old[fact] != new[fact])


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


def update_semantic_model(model: SemanticModel, changes: ChangeSet) -> SemanticModel:
    """
    The model of the tree as it stands, made from *model*, the one built at the epoch *changes*
    names, which is updated in place: its units are those of the tree as it stands
    (`refinery.lib.scripts.analysis.units.reached_units`), the piece of every unit an edit since
    then reached is built again, with every unit standing under other facts than its piece was
    built under, and every other piece is kept (`ModelAssembler.assemble`). The report of what
    changed follows the report the model held
    (`refinery.lib.scripts.js.analysis.changes.ModelChange`).
    """
    update = reached_units(model._units, changes.since)
    report = ModelAssembler(model.root, model.options).assemble(model, update, changes.since)
    model.change.later = report
    model.change = report
    return model


_ASKED = frozenset({
    '_answers',
    'assumed_keys',
})

_NOT_DUMPED = frozenset({
    'root',
    'root_scope',
    'change',
    '_top_index',
    '_script',
    '_leaving',
    '_filed',
    '_kept',
    '_update',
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
        if isinstance(value, (type, types.FunctionType, types.MethodType, types.BuiltinFunctionType)):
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
    same tree, holds (`dump_semantic_model`), with what the code of each unit gives the facts of the
    program, which a kept model keeps across updates. The reuse check of the kept slot asks it
    (`refinery.lib.scripts.modelcache.ModelCacheBase.check_reuse`). The answers a model stores and
    the key assumptions they record grow as the model is asked, and the check is made of a kept
    model that was asked questions before: the answers are left out, and of the assumptions the
    kept model holds at least every one the fresh model holds. One that an answer asked before left
    behind makes a fold that spells its key renew the models, and no answer wrong. The kept model
    also still holds what the tests of each unit it did not record again assumed of a key, where it
    was asked what the code installs
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.installs_in_code`), which takes only
    what the units recorded since then assumed.
    """
    def dump(model: SemanticModel) -> str:
        dumper = _Dumper(model)
        return dumper.dump(model, _ASKED) + dumper.value(model._kept.facts.of)

    return (
        dump(kept) == dump(fresh)
        and kept.assumed_keys.covers(fresh.assumed_keys)
        and kept._kept.facts.install_assumptions_held(kept.assumed_keys)
    )
