"""
The check the test suite makes of the facts the built-ins check reports
(`refinery.lib.scripts.js.analysis.tampering.TamperingState.report`): every time the sites are found
and a report is linked, they are taken whole, each with the run evaluating it, and compared with
what they were when they were found before, which the check keeps beside the state so that it lives
no longer than the state does. A fact of the check
(`refinery.lib.scripts.js.analysis.changes.TamperingFact`) whose value differs where the report of
the update does not name it fails the finding, while `checking` holds. What the check reads, it
reads where the sites are found, apart from any computation in progress.
"""
from __future__ import annotations

import typing
import weakref

from collections import Counter

from refinery.lib.scripts.js.analysis.changes import TamperingFact
from refinery.lib.scripts.js.analysis.tampering import TamperingState


class UnreportedSitesChange(AssertionError):
    pass


checking = [True]

_Taken = Counter | None

_taken: weakref.WeakKeyDictionary[TamperingState, _Taken] = weakref.WeakKeyDictionary()


def _sites(state: TamperingState, unplaced: bool) -> _Taken:
    if unplaced:
        return None
    gathered = state.gathered
    sites: Counter = Counter()
    for activation, group in gathered.grouped.items():
        for key, node in group.items():
            sites[node, activation] = gathered.held[id(activation), key]
    return sites


def _distinct(sites: Counter) -> int:
    return len({id(node) for node, _ in sites})


def _differing(before: _Taken, after: _Taken) -> set[TamperingFact]:
    if (before is None) != (after is None):
        return {TamperingFact.UNPLACED}
    if before is None or after is None:
        return set()
    differing: set[TamperingFact] = set()
    if set(before) != set(after):
        differing.add(TamperingFact.SITES)
    if (_distinct(before) >= 2) != (_distinct(after) >= 2):
        differing.add(TamperingFact.MANY_SITES)
    return differing


def install() -> typing.Callable[[], None]:
    """
    Check every report of the sites from now on, while `checking` holds, and return what stops it.
    """
    report = TamperingState.report

    def checked(self: TamperingState, unplaced: bool) -> None:
        last = self.change
        known = self in _taken
        before = _taken.get(self)
        report(self, unplaced)
        after = _taken[self] = _sites(self, unplaced)
        if not checking[0] or self.change is last or not known:
            return
        if missing := _differing(before, after) - self.change.facts:
            named = ', '.join(sorted(fact.value for fact in missing))
            raise UnreportedSitesChange(F'the report of an update of the sites does not name {named}')

    TamperingState.report = checked

    def restore() -> None:
        TamperingState.report = report
    return restore
