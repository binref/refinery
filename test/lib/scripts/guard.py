"""
The check the test suite installs over the models a JavaScript cache serves: a model, and every
scope and binding of a semantic model, answers only for the tree version it describes, and inside a
pin of a cache that served it also for the version the pin holds. The caches over one tree share
what they keep across edits, so a model kept that way may be served by several of them. A read of a
public attribute past that raises where it is made. A kept slot's own update and its comparison
with a build from scratch read the state they update, and are exempt.

A tampering model reads the tree for its sites when it is made, so the version a pin holds does not
cover that read. A model made after the tree moved past the version its models describe fails here,
where a run outside the suite trusts no built-in (`as_shipped`,
`refinery.lib.scripts.js.analysis.tampering.TamperingModel.check_sites_found_in_time`).
"""
from __future__ import annotations

import contextlib
import typing
import weakref

from typing import Generator

from refinery.lib.scripts import Node, tree_version
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.model import Binding, Scope, SemanticModel
from refinery.lib.scripts.js.analysis.tampering import TamperingModel
from refinery.lib.scripts.modelcache import ModelCacheBase


class HeldModelRead(AssertionError):
    pass


_STAMP = '_guard_described'
_Stamp = tuple['weakref.WeakSet[ModelCacheBase]', Node, int]
_EXEMPT = [0]
_INSTALLED = [False]


def _served_types() -> tuple[type, ...]:
    hints = typing.get_type_hints(ModelCache)
    served: list[type] = [Scope, Binding]
    for slot in ModelCache._SLOTS:
        for kind in typing.get_args(hints[slot]) or (hints[slot],):
            if isinstance(kind, type) and kind is not type(None) and kind not in served:
                served.append(kind)
    return tuple(served)


def _stamp(cache: ModelCacheBase, slot: str, value: object) -> None:
    try:
        state = object.__getattribute__(value, '__dict__')
    except AttributeError:
        return
    version = cache._described
    if cache._holds() and slot in cache._root_slots() and tree_version(cache.root) != version:
        version = tree_version(cache.root)
    stamp: _Stamp | None = state.get(_STAMP)
    if stamp is None or stamp[1] is not cache.root or stamp[2] != version:
        stamp = state[_STAMP] = (weakref.WeakSet(), cache.root, version)
    stamp[0].add(cache)
    if isinstance(value, SemanticModel):
        pending = [value.root_scope]
        while pending:
            scope = pending.pop()
            scope.__dict__[_STAMP] = stamp
            pending.extend(object.__getattribute__(scope, 'children'))
            for binding in object.__getattribute__(scope, 'bindings').values():
                binding.__dict__[_STAMP] = stamp


def _check(holder: object, name: str) -> None:
    state = object.__getattribute__(holder, '__dict__')
    stamp = state.get(_STAMP)
    if stamp is None:
        return
    servers, root, version = stamp
    if version == tree_version(root):
        return
    if any(cache._pins and version == cache._pin_version for cache in servers):
        return
    raise HeldModelRead(
        F'{type(holder).__name__}.{name} was read for the tree version {version} after the tree moved on'
    )


def served(value: object) -> bool:
    """
    Whether a JavaScript cache served *value*, a model or a scope or binding of a semantic model,
    while the reads of what such caches serve were checked (`install`).
    """
    try:
        state = object.__getattribute__(value, '__dict__')
    except AttributeError:
        return False
    return _STAMP in state


@contextlib.contextmanager
def exempting() -> Generator[None, None, None]:
    """
    Check no read made in the block, as those of a check that reads back what a computation read
    once the computation is done, which may have moved the tree on.
    """
    _EXEMPT[0] += 1
    try:
        yield
    finally:
        _EXEMPT[0] -= 1


@contextlib.contextmanager
def as_shipped() -> Generator[None, None, None]:
    """
    Let a tampering model made after the tree moved answer in the block as a run outside the suite
    does, trusting no built-in.
    """
    checking = TamperingModel.check_sites_found_in_time
    TamperingModel.check_sites_found_in_time = False
    try:
        yield
    finally:
        TamperingModel.check_sites_found_in_time = checking


@contextlib.contextmanager
def guarding() -> Generator[None, None, None]:
    """
    Check every read of what a JavaScript cache serves for the length of the block.
    """
    restore = install()
    try:
        yield
    finally:
        restore()


def install() -> typing.Callable[[], None]:
    """
    Check every read of what a JavaScript cache serves from now on, and return what undoes it. Where
    the reads are checked already, nothing changes and nothing is undone.
    """
    if _INSTALLED[0]:
        return lambda: None
    _INSTALLED[0] = True
    served = ModelCacheBase._served
    kept_state = ModelCacheBase._kept_state
    checking_sites = TamperingModel.check_sites_found_in_time
    reads = {kind: kind.__dict__.get('__getattribute__') for kind in _served_types()}

    def stamping(self, slot, value):
        if isinstance(self, ModelCache):
            _stamp(self, slot, value)
        served(self, slot, value)

    def exempt(self, slot, kept, build):
        _EXEMPT[0] += 1
        try:
            return kept_state(self, slot, kept, build)
        finally:
            _EXEMPT[0] -= 1

    def guarded(kind: type) -> typing.Callable[[object, str], object]:
        read = typing.cast(typing.Callable[[object, str], object], kind.__getattribute__)

        def get(self, name: str):
            if name[0] != '_' and not _EXEMPT[0]:
                _check(self, name)
            return read(self, name)
        return get

    ModelCacheBase._served = stamping
    ModelCacheBase._kept_state = exempt
    TamperingModel.check_sites_found_in_time = True
    for kind in reads:
        setattr(kind, '__getattribute__', guarded(kind))

    def restore() -> None:
        _INSTALLED[0] = False
        ModelCacheBase._served = served
        ModelCacheBase._kept_state = kept_state
        TamperingModel.check_sites_found_in_time = checking_sites
        for kind, read in reads.items():
            if read is None:
                del kind.__getattribute__
            else:
                setattr(kind, '__getattribute__', read)

    return restore
