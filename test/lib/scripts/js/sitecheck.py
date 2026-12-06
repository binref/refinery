"""
The check the test suite makes of the facts the built-ins check reports
(`refinery.lib.scripts.js.analysis.tampering.TamperingState.report`): every time the sites are found
while `checking` holds, they are taken whole, each with the run evaluating it, and kept on the
state, so that what the check takes lives no longer than the state does. Where a report was linked
since the sites were last taken, a fact of the check
(`refinery.lib.scripts.js.analysis.changes.TamperingFact`) whose value differs from what it was
then, and that no report since then names, fails the finding. What the check reads, it reads where
the sites are found, apart from any computation in progress.
"""
from __future__ import annotations

import typing

from typing import NamedTuple

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.changes import TamperingChange, TamperingFact
from refinery.lib.scripts.js.analysis.tampering import TamperingState


class UnreportedSitesChange(AssertionError):
    pass


checking = [True]

_TAKEN = '_sitecheck_taken'

_Sites = frozenset[tuple[Node, Node]] | None


class _Taken(NamedTuple):
    change: TamperingChange
    sites: _Sites


def _sites(state: TamperingState, unplaced: bool) -> _Sites:
    if unplaced:
        return None
    return frozenset(
        (node, activation)
        for activation, group in state.gathered.grouped.items()
        for node in group.values()
    )


def _distinct(sites: frozenset[tuple[Node, Node]]) -> int:
    return len({id(node) for node, _ in sites})


def _differing(before: _Sites, after: _Sites) -> set[TamperingFact]:
    if (before is None) != (after is None):
        return {TamperingFact.UNPLACED}
    if before is None or after is None:
        return set()
    differing: set[TamperingFact] = set()
    if before != after:
        differing.add(TamperingFact.SITES)
    if (_distinct(before) >= 2) != (_distinct(after) >= 2):
        differing.add(TamperingFact.MANY_SITES)
    return differing


def _check(state: TamperingState, unplaced: bool) -> None:
    kept = vars(state)
    held: _Taken | None = kept.get(_TAKEN)
    now = kept[_TAKEN] = _Taken(state.change, _sites(state, unplaced))
    if held is None or held.change is now.change:
        return
    since = held.change.until(now.change)
    if since is None:
        raise UnreportedSitesChange('the report the sites were last taken at does not lead to the last report')
    if missing := _differing(held.sites, now.sites) - since.facts:
        named = ', '.join(sorted(fact.value for fact in missing))
        raise UnreportedSitesChange(F'the reports of the updates of the sites do not name {named}')


def install() -> typing.Callable[[], None]:
    """
    Check every report of the sites from now on, while `checking` holds, and return what stops it.
    """
    report = TamperingState.report

    def checked(self: TamperingState, unplaced: bool) -> None:
        report(self, unplaced)
        if checking[0]:
            _check(self, unplaced)

    TamperingState.report = checked

    def restore() -> None:
        TamperingState.report = report
    return restore
