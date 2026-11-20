"""
The assembly of a JavaScript semantic model (`refinery.lib.scripts.js.analysis.model.SemanticModel`)
from the pieces of the units of its program (`refinery.lib.scripts.js.analysis.pieces`) and the
facts that read the whole program. `build_semantic_model` is the one way a model is built.
"""
from __future__ import annotations

from dataclasses import replace
from types import MappingProxyType
from typing import AbstractSet, Callable

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.units import UnitTree
from refinery.lib.scripts.js.analysis.environment import FileKind, HostEnvironment
from refinery.lib.scripts.js.analysis.model import (
    ModelOptions,
    ProgramLayers,
    Scope,
    SemanticModel,
    StoredAnswers,
)
from refinery.lib.scripts.js.analysis.pieces import Growth, PieceWalk, settle_children
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS
from refinery.lib.scripts.js.keys import KeyAssumptions
from refinery.lib.scripts.js.model import JsScript

__all__ = [
    'ModelAssembler',
    'build_semantic_model',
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
        return self.assemble(model, UnitTree.of(self.root, MODEL_UNITS), frozenset(), ())

    def assemble(
        self,
        model: SemanticModel,
        units: UnitTree,
        renew: AbstractSet[Node],
        scopes: tuple[Scope, ...],
    ) -> SemanticModel:
        """
        Make *model* the model of the script whose units are *units*, from the pieces it holds:
        the piece of every unit in *renew*, or new, or standing under other facts than its piece
        was built under, is built again, every other piece is kept; *scopes* are the scopes the
        model had, which the pieces built again take over. Every fact that reads the whole
        program is then found again.
        """
        model._built = False
        model._answers = StoredAnswers()
        model._layers = ProgramLayers()
        model.assumed_keys = KeyAssumptions()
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
        model._pieces = MappingProxyType(walk.walk(units, model.root_scope, tops))
        model._units = units
        settle_children(model._pieces, model.root_scope, self.root.body)
        model._layers = replace(model._layers, annex_b_copies=tuple(growth.copies))
        growth.publish()
        model._growth = growth
        model._build_def_use()
        deleted = model._scan_deleted_host_globals()
        model._layers = replace(model._layers, deleted_host_globals=deleted)
        del model._growth
        model._drop_stored_answers()
        model._built = True
        return model


def build_semantic_model(
    root: JsScript,
    environment: HostEnvironment = HostEnvironment.universal,
    trust_eval: bool = False,
    file_kind: FileKind = FileKind.script,
    exports_read_outside: bool = True,
    host_entrypoint: Callable[[str], bool] | None = None,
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
    `refinery.lib.scripts.js.analysis.model.SemanticModel.module_exports_unread`. *host_entrypoint*
    says whether the analyst declared a name one a host calls by name; see
    `refinery.lib.scripts.js.analysis.model.SemanticModel.called_by_name`. The default declares
    none, and a host then reaches only the properties *environment* reads
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.host_reaches_global`).
    """
    options = ModelOptions(
        environment,
        trust_eval,
        file_kind,
        exports_read_outside,
        host_entrypoint,
    )
    return ModelAssembler(root, options).build()
