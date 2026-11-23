"""
Three differentials, each an option that runs a whole test selection under a cost device turned off:

- `--no-pin` makes every model-cache pin hold nothing (`ModelCacheBase.holding`), so each model
  read observes the current tree. A pin is a cost device, never a semantic one — the obligation
  `refinery.lib.scripts.modelcache.ModelCacheBase.pinned` states — so any test that fails only under
  this option has found a pass acting on a stale answer. Build-count pins measure the cost the pin
  itself buys and skip themselves through the `REFINERY_TEST_NO_PIN` environment variable this
  option sets before collection.

- `--no-batch` turns every batched pass into its sequential self, each decided plan applied the
  moment it is decided and against the model the tree then warrants. A batch is a cost device the
  same way a pin is — the obligation
  `refinery.lib.scripts.js.deobfuscation.helpers.BatchedTransformer` states — so any test that
  fails only under one of the two modes has found a pass whose batch diverges from its sequential
  self. Tests that count builds or edits measure what the batch itself buys and skip themselves
  through the `REFINERY_TEST_NO_BATCH` environment variable this option sets before collection.

- `--no-node-answers` asks Node about every program instead of giving the answer it kept from an
  earlier run. A kept answer is a cost device as well, so any test that fails only under this
  option was given an answer that Node no longer gives.

Every run checks the models kept across edits: a kept model a cache updates is compared with one
built from scratch (`refinery.lib.scripts.modelcache.ModelCacheBase.check_reuse`), and a difference
fails the test that read it. A unit of a JavaScript analysis that reads outside itself other than
through a read path fails the test as well (`test.lib.scripts.js.readguard`), and so does an update
of the records of the bindings that changes what a reader of a binding gets without reporting it
(`test.lib.scripts.js.recordcheck`). The tests of the JavaScript analyses make these checks; of the
other tests, the ones `_SAMPLED` picks by their name make them, which holds the model work the
checks add to the JavaScript tests below a half. Every run also refuses a write to a field of a
node a program holds that the shared edit functions did not make, at the write
(`test.lib.scripts.writecheck`): such a write leaves no mark, and a model kept across it would
describe a tree that no longer stands. And every run refuses a read of what a
JavaScript model cache serves once the tree has moved past the version it describes, unless a pin
holds that version (`test.lib.scripts.guard`): such a read answers for a tree that no longer
stands.

Node's answers to the JavaScript oracle are kept between runs in the folder `node` of pytest's
cache, which `--cache-clear` empties. Each process keeps them from its configuration to the end of
its session, which is before xdist stops a worker, and makes the folder only at its first question.
Which answers are kept, and when they are dropped, is `test.lib.scripts.js.node.answers`.
"""
from __future__ import annotations

import os
import zlib

from contextlib import ExitStack
from pathlib import Path

_NODE_ANSWERS = ExitStack()
_ALWAYS_CHECKED = Path(__file__).parent / 'lib' / 'scripts' / 'js' / 'analysis'
_SAMPLED = 7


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


def pytest_configure(config):
    from test.lib.scripts.js.node.answers import answers_kept_in
    _NODE_ANSWERS.enter_context(answers_kept_in(lambda: node_answers_folder(config)))
    from refinery.lib.scripts.modelcache import ModelCacheBase
    ModelCacheBase.check_reuse = True
    from test.lib.scripts import guard, writecheck
    from test.lib.scripts.js import readguard, recordcheck
    writecheck.install()
    guard.install()
    readguard.install()
    recordcheck.install()
    if config.getoption('--no-pin'):
        os.environ['REFINERY_TEST_NO_PIN'] = '1'
        ModelCacheBase.holding = False
    if config.getoption('--no-batch'):
        os.environ['REFINERY_TEST_NO_BATCH'] = '1'
        from refinery.lib.scripts.js.deobfuscation.helpers import BatchedTransformer

        BatchedTransformer.batching = False


def pytest_runtest_setup(item):
    from refinery.lib.scripts.modelcache import ModelCacheBase
    from test.lib.scripts.js import readguard, recordcheck
    checked = (
        _ALWAYS_CHECKED in Path(item.path).parents
        or zlib.crc32(item.nodeid.encode('utf8')) % _SAMPLED == 0
    )
    ModelCacheBase.check_reuse = checked
    readguard.checking[0] = checked
    recordcheck.checking[0] = checked


def pytest_sessionfinish():
    _NODE_ANSWERS.close()
