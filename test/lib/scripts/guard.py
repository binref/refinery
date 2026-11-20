"""
The check the test suite installs over the models a JavaScript cache serves: a model, and every
scope and binding of a semantic model, answers only for the tree version it describes, and inside a
pin also for the version the pin holds. A read of a public attribute past that raises where it is
made. The kept slot's own update and its comparison with a build from scratch read the model they
update, and are exempt.
"""
from __future__ import annotations

import contextlib
import typing
import weakref

from typing import Generator

from refinery.lib.scripts import tree_version
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.model import Binding, Scope, SemanticModel
from refinery.lib.scripts.modelcache import ModelCacheBase


class HeldModelRead(AssertionError):
    pass


_STAMP = '_guard_described'
_OWNER = '_guard_model'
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
    state[_STAMP] = (weakref.ref(cache), cache.root, version)
    if isinstance(value, SemanticModel):
        pending = [value.root_scope]
        while pending:
            scope = pending.pop()
            pending.extend(scope.children)
            scope.__dict__[_OWNER] = value
            for binding in scope.bindings.values():
                binding.__dict__[_OWNER] = value


def _check(holder: object, name: str) -> None:
    state = object.__getattribute__(holder, '__dict__')
    owner = state.get(_OWNER)
    if owner is not None:
        state = object.__getattribute__(owner, '__dict__')
    stamp = state.get(_STAMP)
    if stamp is None:
        return
    served, root, version = stamp
    if version == tree_version(root):
        return
    cache = served()
    if cache is not None and cache._pins and version == cache._pin_version:
        return
    raise HeldModelRead(
        F'{type(holder).__name__}.{name} was read for the tree version {version} after the tree moved on')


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
    kept_value = ModelCacheBase._kept_value
    reads = {kind: kind.__dict__.get('__getattribute__') for kind in _served_types()}

    def stamping(self, slot, value):
        if isinstance(self, ModelCache):
            _stamp(self, slot, value)
        served(self, slot, value)

    def exempt(self, slot, kept, build):
        _EXEMPT[0] += 1
        try:
            return kept_value(self, slot, kept, build)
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
    ModelCacheBase._kept_value = exempt
    for kind in reads:
        setattr(kind, '__getattribute__', guarded(kind))

    def restore() -> None:
        _INSTALLED[0] = False
        ModelCacheBase._served = served
        ModelCacheBase._kept_value = kept_value
        for kind, read in reads.items():
            if read is None:
                del kind.__getattribute__
            else:
                setattr(kind, '__getattribute__', read)

    return restore
