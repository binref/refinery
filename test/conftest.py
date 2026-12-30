"""
Four differentials, each an option that runs a whole test selection under a cost device turned off,
and one option that turns the checks of the kept analyses on in every test:

- `--no-pin` makes every model-cache pin hold nothing (`ModelCacheBase.holding`), so each model
  read observes the current tree. A pin is a cost device, never a semantic one — the obligation
  `refinery.lib.scripts.modelcache.ModelCacheBase.pinned` states — so any test that fails only under
  this option has found a pass acting on a stale answer. Build-count pins measure the cost the pin
  itself buys and skip themselves through the `REFINERY_TEST_NO_PIN` environment variable this
  option sets before collection.

- `--no-batch` turns every batched pass into its sequential self, each decided plan applied the
  moment it is decided, or, in a pass that looks at one unit at a time, once the look deciding it
  ends, and every later decision taken against the model the tree then warrants. A batch is a cost
  device the same way a pin is — the obligation
  `refinery.lib.scripts.js.deobfuscation.helpers.BatchedTransformer` states — so any test that
  fails only under one of the two modes has found a pass whose batch diverges from its sequential
  self. Tests that count builds or edits measure what the batch itself buys and skip themselves
  through the `REFINERY_TEST_NO_BATCH` environment variable this option sets before collection.

- `--no-node-answers` asks Node about every program instead of giving the answer it kept from an
  earlier run. A kept answer is a cost device as well, so any test that fails only under this
  option was given an answer that Node no longer gives.

- `--no-kept-looks` makes every call of the JavaScript deobfuscator keep nothing of what the
  passes that look at one unit at a time left in earlier calls, so that each such pass looks at
  every unit once in every call
  (`refinery.lib.scripts.js.deobfuscation.passrecords.JsPassRecords.keeping_looks`). What they
  keep is a cost device the same way, so any test whose outcome differs under this option has
  found a unit pass whose records missed an edit. Tests of what the looks keep across calls skip
  themselves through the `REFINERY_TEST_NO_KEPT_LOOKS` environment variable this option sets
  before collection.

- `--check-kept` compares every analysis a cache keeps across an edit with one built from scratch,
  and makes the other checks of `test.lib.scripts.keptcheck`, in every test. Without it, only the
  tests of `test.lib.scripts.keptcheck.KeptAnalysisTest` make them. A test that fails only with the
  option has found a kept analysis that differs from a fresh one on the edits a real run makes,
  which then gets a test of its own on that class.

Two last options change how much of the suite runs, and the last one given counts:

- `--exhaustive` runs every test, with every check a run can afford once. A regular run, which is
  one without either option, leaves out two things that cost too much for every run:

  The tests marked `expensive` are skipped. The mark is for the tests that ask Windows PowerShell,
  and for a test that costs ten seconds or more and whose outcome rarely changes: a check of the
  machinery behind the results over many programs, a bound on time or memory, a race that takes
  thousands of attempts to show, or a known defect that only its fix can turn. Any other test of
  what a unit returns for an input is not marked.

  A read of what a JavaScript model cache serves once the tree has moved past the version it
  describes, unless a pin holds that version, is not refused (`test.lib.scripts.guard`), although it
  answers for a tree that no longer stands. Only the tests of
  `test.lib.scripts.keptcheck.KeptAnalysisTest` refuse it in every run, and those that ask for it
  themselves.

- `--expensive` runs what an exhaustive run adds to a regular one: the tests marked `expensive`, and
  with outdated reads refused, the tests that run the JavaScript deobfuscator. A regular and an
  expensive run together find what an exhaustive run finds.

Every run refuses a write to a field of a node a program holds that the shared edit functions did
not make, at the write (`test.lib.scripts.writecheck`): such a write leaves no mark, and a model
kept across it would describe a tree that no longer stands.

Node's answers to the JavaScript oracle are kept between runs in the folder `node` of pytest's
cache, which `--cache-clear` empties. Each process keeps them from its configuration to the end of
its session, which is before xdist stops a worker, and makes the folder only at its first question.
Which answers are kept, and when they are dropped, is `test.lib.scripts.js.node.answers`.
"""
from __future__ import annotations

import os

import pytest

from contextlib import ExitStack
from pathlib import Path

_NODE_ANSWERS = ExitStack()
_CHECKS = ExitStack()

_RUNNING_THE_JAVASCRIPT_DEOBFUSCATOR = (
    'test/lib/scripts/js/',
    'test/units/scripting/test_djs.py::',
)


def pytest_addoption(parser):
    parser.addoption(
        '--no-pin',
        action='store_true',
        default=False,
        help='neutralize every model-cache pin and run the selection as a differential',
    )
    parser.addoption(
        '--no-batch',
        action='store_true',
        default=False,
        help=(
            'apply every batched pass edit as it is decided and run the selection as a differential'
        ),
    )
    parser.addoption(
        '--no-node-answers',
        action='store_true',
        default=False,
        help='ask Node about every program instead of giving the answers kept from earlier runs',
    )
    parser.addoption(
        '--no-kept-looks',
        action='store_true',
        default=False,
        help=(
            'keep nothing of the looks of unit passes across calls of the JavaScript deobfuscator'
            ' and run the selection as a differential'
        ),
    )
    parser.addoption(
        '--check-kept',
        action='store_true',
        default=False,
        help='compare every analysis kept across an edit with one built from scratch, in every test',
    )
    parser.addoption(
        '--exhaustive',
        action='store_const',
        const='exhaustive',
        dest='extent',
        default='regular',
        help=(
            'run the tests marked as expensive as well, which are skipped otherwise, and refuse every'
            ' read of an outdated JavaScript model'
        ),
    )
    parser.addoption(
        '--expensive',
        action='store_const',
        const='expensive',
        dest='extent',
        default='regular',
        help='run only what --exhaustive adds to a run without it',
    )


def node_answers_folder(config) -> Path | None:
    """
    The folder in which this run keeps Node's answers, made if need be, or `None` when it keeps
    none: with `--no-node-answers`, without the cache provider, or where its folder cannot be made.
    """
    if config.getoption('--no-node-answers'):
        return None
    if (cache := getattr(config, 'cache', None)) is None:
        return None
    try:
        return cache.mkdir('node')
    except OSError:
        return None


def _adds_to_a_regular_run(item) -> bool:
    """
    Whether an exhaustive run can find something with *item* that a regular one cannot.
    """
    from test.lib.scripts.keptcheck import KeptAnalysisTest
    if item.get_closest_marker('expensive') is not None:
        return True
    if item.cls is not None and issubclass(item.cls, KeptAnalysisTest):
        return False
    return item.nodeid.startswith(_RUNNING_THE_JAVASCRIPT_DEOBFUSCATOR)


def pytest_collection_modifyitems(config, items):
    extent = config.getoption('extent')
    if extent == 'expensive':
        config.hook.pytest_deselected(items=[item for item in items if not _adds_to_a_regular_run(item)])
        items[:] = [item for item in items if _adds_to_a_regular_run(item)]
    elif extent == 'regular':
        skipped = pytest.mark.skip(reason='an expensive test, which only runs with --exhaustive or --expensive')
        for item in items:
            if item.get_closest_marker('expensive') is not None:
                item.add_marker(skipped)


def pytest_configure(config):
    config.addinivalue_line(
        'markers',
        'expensive: a test that a run only includes with --exhaustive or --expensive',
    )
    from test.lib.scripts.js.node.answers import answers_kept_in
    _NODE_ANSWERS.enter_context(answers_kept_in(lambda: node_answers_folder(config)))
    from refinery.lib.scripts.modelcache import ModelCacheBase
    from test.lib.scripts import guard, keptcheck, writecheck
    writecheck.install()
    keptcheck.install()
    if config.getoption('extent') != 'regular':
        _CHECKS.enter_context(guard.guarding())
    if config.getoption('--check-kept'):
        _CHECKS.enter_context(keptcheck.checks())
    if config.getoption('--no-pin'):
        os.environ['REFINERY_TEST_NO_PIN'] = '1'
        ModelCacheBase.holding = False
    if config.getoption('--no-batch'):
        os.environ['REFINERY_TEST_NO_BATCH'] = '1'
        from refinery.lib.scripts.js.deobfuscation.helpers import BatchedTransformer

        BatchedTransformer.batching = False
    if config.getoption('--no-kept-looks'):
        os.environ['REFINERY_TEST_NO_KEPT_LOOKS'] = '1'
        from refinery.lib.scripts.js.deobfuscation.passrecords import JsPassRecords

        JsPassRecords.keeping_looks = False


def pytest_sessionfinish():
    _CHECKS.close()
    _NODE_ANSWERS.close()
