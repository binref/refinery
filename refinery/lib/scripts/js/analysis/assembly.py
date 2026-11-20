"""
The assembly of a JavaScript semantic model (`refinery.lib.scripts.js.analysis.model.SemanticModel`)
from the pieces of the units of its program (`refinery.lib.scripts.js.analysis.pieces`) and the
facts that read the whole program. `build_semantic_model` is the one way a model is built.
"""
from __future__ import annotations

from dataclasses import replace
from types import MappingProxyType
from typing import Callable

from refinery.lib.scripts.js.analysis.environment import FileKind, HostEnvironment
from refinery.lib.scripts.js.analysis.model import ModelOptions, SemanticModel
from refinery.lib.scripts.js.analysis.pieces import Growth, PieceWalk, settle_children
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
        model = SemanticModel(self.root, self.options)
        growth = Growth()
        walk = PieceWalk(model, growth)
        tops = [walk.top_declarations(statement) for statement in self.root.body]
        model.root_scope = walk.script_scope(tops)
        model._pieces = MappingProxyType(walk.walk(model.root_scope, tops))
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
