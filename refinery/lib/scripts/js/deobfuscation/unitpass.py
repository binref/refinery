"""
The JavaScript passes that look at one unit of the semantic model at a time
(`refinery.lib.scripts.unitpass`). Their units are those of the semantic model
(`refinery.lib.scripts.js.analysis.units.MODEL_UNITS`), and the run of one starts in the handler of
the script.
"""
from __future__ import annotations

from typing import ClassVar, NamedTuple

from refinery.lib.scripts import unitpass
from refinery.lib.scripts.js.analysis.model import SemanticModel
from refinery.lib.scripts.js.analysis.reach import REFERENCED_KINDS
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS
from refinery.lib.scripts.js.model import JsScript

__all__ = [
    'Look',
    'UnitTransformer',
]


class Look(NamedTuple):
    """
    What a look of a unit pass is computed as (`refinery.lib.scripts.js.analysis.reads.computing`):
    a look under the semantic model *model* that reads beyond the code of its unit what the pass
    declares (*reach*, `refinery.lib.scripts.unitpass.UnitTransformer.reach`).
    """
    model: SemanticModel
    reach: unitpass.Reach


class UnitTransformer(unitpass.UnitTransformer):
    """
    A JavaScript pass that looks at one unit of the semantic model at a time. Besides what a look
    reads beyond the code of its unit (*reach*), it declares whether a look asks an analysis at all
    (*asks*), and the kinds of fact a look reads of every binding the code of its unit names
    (*kinds*), which have to be kinds the library finds units by
    (`refinery.lib.scripts.js.analysis.reach.REFERENCED_KINDS`). A declaration naming another kind,
    naming kinds and that the pass asks nothing, or naming units of another rule than those of the
    semantic model, which are the units its records list, is refused where the class is defined.
    """

    units = MODEL_UNITS
    asks: ClassVar[bool] = False
    kinds: ClassVar[frozenset[ReadKind]] = frozenset()

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if cls.units is not MODEL_UNITS:
            raise TypeError(F'{cls.__name__} declares units of another rule than those of the semantic model')
        if unknown := cls.kinds - REFERENCED_KINDS:
            names = sorted(kind.value for kind in unknown)
            raise TypeError(F'{cls.__name__} declares kinds of fact no unit is found by: {names}')
        if cls.kinds and not cls.asks:
            raise TypeError(F'{cls.__name__} declares kinds of fact it reads and that it asks no analysis')

    def visit_JsScript(self, node: JsScript):
        self.run(node)
        return None
