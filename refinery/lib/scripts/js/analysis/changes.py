"""
What an update of a JavaScript semantic model changed
(`refinery.lib.scripts.js.analysis.assembly.update_semantic_model`): the report a model derived
from the semantic model reads to find what it has to work out again.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeVar

from refinery.lib.scripts import Node

if TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.model import Binding, Scope

__all__ = ['ModelChange']

_Item = TypeVar('_Item')


def _in_sequence(
    made: frozenset[_Item],
    dropped: frozenset[_Item],
    changed: frozenset[_Item],
    made_later: frozenset[_Item],
    dropped_later: frozenset[_Item],
    changed_later: frozenset[_Item],
) -> tuple[frozenset[_Item], frozenset[_Item], frozenset[_Item]]:
    """
    What an item made, dropped or changed by one update, and made, dropped or changed by a later
    one, is to a reader of both: what is made and then dropped is neither, what is dropped and then
    made again is changed, and what is made or dropped is not also changed.
    """
    both_made = (made - dropped_later) | (made_later - dropped)
    both_dropped = (dropped - made_later) | (dropped_later - made)
    both_changed = ((changed | changed_later) - both_made - both_dropped) | (dropped & made_later)
    return both_made, both_dropped, both_changed


@dataclass(eq=False)
class ModelChange:
    """
    What one update of a semantic model changed: the units whose pieces it built again
    (`rebuilt_units`), those it made a piece for that the model before had none of (`new_units`)
    and those whose piece it dropped (`dropped_units`); the bindings whose published state changed
    (`published_bindings`), those it made and those it dropped; and the scopes whose names changed.
    A binding that one update drops stays dropped: one that a later update makes of the same scope
    and name is another binding.

    The model holds the report of the update that made it what it is, and each report refers to the
    report of the update after it, *later*. A reader that holds the report of the version it read
    reads what changed since then (`since`), and a report is freed once no reader holds it or a
    report before it. The report of a model built from scratch names nothing.
    """
    rebuilt_units: frozenset[Node] = frozenset()
    new_units: frozenset[Node] = frozenset()
    dropped_units: frozenset[Node] = frozenset()
    published_bindings: frozenset[Binding] = frozenset()
    new_bindings: frozenset[Binding] = frozenset()
    dropped_bindings: frozenset[Binding] = frozenset()
    renamed_scopes: frozenset[Scope] = frozenset()
    later: ModelChange | None = None

    def then(self, after: ModelChange) -> ModelChange:
        """
        This report and *after*, the report of a later update, as one report of what both changed.
        A unit or binding the first update made and the second dropped is in neither list, a unit
        the first dropped and the second made again was built again, and the scopes whose names
        either changed are united.
        """
        new_units, dropped_units, rebuilt_units = _in_sequence(
            self.new_units,
            self.dropped_units,
            self.rebuilt_units,
            after.new_units,
            after.dropped_units,
            after.rebuilt_units,
        )
        new_bindings, dropped_bindings, published_bindings = _in_sequence(
            self.new_bindings,
            self.dropped_bindings,
            self.published_bindings,
            after.new_bindings,
            after.dropped_bindings,
            after.published_bindings,
        )
        return ModelChange(
            rebuilt_units,
            new_units,
            dropped_units,
            published_bindings,
            new_bindings,
            dropped_bindings,
            self.renamed_scopes | after.renamed_scopes,
        )

    def since(self) -> ModelChange:
        """
        What every update after the one this report describes changed, as one report.
        """
        combined = ModelChange()
        report = self.later
        while report is not None:
            combined = combined.then(report)
            report = report.later
        return combined
