"""
The checks the test suite makes of the analyses a cache keeps across edits, and the base class of
the tests that state something about such an analysis. While the checks are on, a kept analysis a
cache updates is compared with one built from scratch
(`refinery.lib.scripts.modelcache.ModelCacheBase.check_reuse`), a unit of a JavaScript analysis
that reads outside itself other than through a read path fails the read
(`test.lib.scripts.js.readguard`), so does an update of the records of the bindings that changes
what a reader of a binding gets without reporting it (`test.lib.scripts.js.recordcheck`), so does a
finding of the sites of the built-ins check after an update whose report does not name a fact of the
check that changed (`test.lib.scripts.js.sitecheck`), a pass of the JavaScript deobfuscator is run
where its record says it has nothing to do, and fails where it disagrees with the record
(`refinery.lib.scripts.js.deobfuscation.passrecords.JsPassRecords.check`), and a read of what a
JavaScript cache served for an older version of the tree fails (`test.lib.scripts.guard`).

The tests of a `KeptAnalysisTest` class run with the checks on, and every other test runs with them
off: a test that runs the deobfuscator states what comes out, not that a kept analysis equals a
fresh one. The option `--check-kept` of the suite turns them on in every test, to hunt for a kept
analysis that differs from a fresh one on the edits a real run makes; each one it finds gets a test
of its own on a `KeptAnalysisTest` class.
"""
from __future__ import annotations

import contextlib
import typing

from typing import Generator

from test import TestBase
from test.lib.scripts import guard
from test.lib.scripts.js import readguard, recordcheck, sitecheck

from refinery.lib.scripts.js.deobfuscation.passrecords import JsPassRecords
from refinery.lib.scripts.modelcache import ModelCacheBase


def _state() -> tuple[bool, bool, bool, bool, bool]:
    return (
        ModelCacheBase.check_reuse,
        readguard.checking[0],
        recordcheck.checking[0],
        sitecheck.checking[0],
        JsPassRecords.check,
    )


def _set(reuse: bool, reads: bool, records: bool, sites: bool, passes: bool) -> None:
    ModelCacheBase.check_reuse = reuse
    readguard.checking[0] = reads
    recordcheck.checking[0] = records
    sitecheck.checking[0] = sites
    JsPassRecords.check = passes


def install() -> typing.Callable[[], None]:
    """
    Make the checks of the read guard, of the records and of the reports of the sites available,
    turn every check off, and return what undoes it.
    """
    before = _state()
    restore_reads = readguard.install()
    restore_records = recordcheck.install()
    restore_sites = sitecheck.install()
    _set(False, False, False, False, False)

    def restore() -> None:
        restore_sites()
        restore_records()
        restore_reads()
        _set(*before)
    return restore


@contextlib.contextmanager
def checks(on: bool = True) -> Generator[None, None, None]:
    """
    Turn every check on, or off, for the length of the block. The checks tell the models a cache
    served from others, so the reads of those models are checked wherever these checks are on.
    """
    before = _state()
    with guard.guarding() if on else contextlib.nullcontext():
        _set(on, on, on, on, on)
        try:
            yield
        finally:
            _set(*before)


class KeptAnalysisTest(TestBase):

    def setUp(self):
        super().setUp()
        self.enterContext(checks())
