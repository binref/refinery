from __future__ import annotations

import operator
import unittest

from contextlib import contextmanager
from dataclasses import dataclass
from unittest import mock

from refinery.lib.scripts import (
    Node,
    Script,
    Statement,
    Transformer,
    _clone_node,
    edited_since,
    set_child_list,
    set_value,
)
from refinery.lib.scripts.modelcache import ChangeSet, Input, KeptResultDisagrees, KeptSlot, ModelCacheBase


@dataclass(repr=False, eq=False)
class _Leaf(Statement):
    name: str = ''


_LOG: list[tuple[str, ChangeSet | None]] = []


def _names_of(root: Node) -> tuple[str, ...]:
    return tuple(node.name for node in root.walk_in_order() if isinstance(node, _Leaf))


def _build(root: Node) -> tuple[str, ...]:
    _LOG.append(('build', None))
    return _names_of(root)


def _update(old: tuple[str, ...], changes: ChangeSet) -> tuple[str, ...]:
    _LOG.append(('update', changes))
    return _names_of(changes.root)


def _update_nothing(old: tuple[str, ...], changes: ChangeSet) -> tuple[str, ...]:
    _LOG.append(('update', changes))
    return old


class _NamesCache(ModelCacheBase):

    _SLOTS = ('_names', '_assumed_names')
    _KEPT = {
        '_names': KeptSlot(frozenset({Input.TREE}), _update, operator.eq),
        '_assumed_names': KeptSlot(frozenset({Input.TREE, Input.SPECULATION}), _update, operator.eq),
    }
    _names: tuple[str, ...] | None
    _assumed_names: tuple[str, ...] | None

    @property
    def names(self) -> tuple[str, ...]:
        return self._lazy('_names', lambda: _build(self.root))

    @property
    def assumed_names(self) -> tuple[str, ...]:
        return self._lazy('_assumed_names', lambda: _build(self.root))

    @contextmanager
    def assuming(self):
        self._drop(Input.SPECULATION)
        try:
            yield
        finally:
            self._drop(Input.SPECULATION)


class _StaleCache(_NamesCache):

    _KEPT = {
        '_names': KeptSlot(frozenset({Input.TREE}), _update_nothing, operator.eq),
    }


class _RawWrite(Transformer):

    def visit__Leaf(self, node: _Leaf):
        node.name = 'raw'
        self.mark_changed()


class _Rename(Transformer):

    def visit__Leaf(self, node: _Leaf):
        set_value(node, 'name', 'renamed')
        self.mark_changed()


def _script(*names: str) -> Script:
    script = Script()
    set_child_list(script, 'body', [_Leaf(name=name) for name in names])
    return script


def _kinds() -> list[str]:
    return [kind for kind, _ in _LOG]


class TestKeptResults(unittest.TestCase):

    def setUp(self):
        _LOG.clear()
        patch = mock.patch.object(ModelCacheBase, 'check_reuse', False)
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_new_cache_over_the_same_unedited_tree_serves_the_kept_value(self):
        script = _script('a', 'b')
        kept = _NamesCache(script).names
        _LOG.clear()
        self.assertIs(_NamesCache(script).names, kept)
        self.assertEqual(_kinds(), [])

    def test_after_an_edit_the_kept_value_is_updated_with_the_sites_edited_since_its_build(self):
        script = _script('a', 'b')
        cache = _NamesCache(script)
        cache.names
        leaf = script.body[1]
        set_value(leaf, 'name', 'x')
        _LOG.clear()
        self.assertEqual(cache.names, ('a', 'x'))
        self.assertEqual(_kinds(), ['update'])
        _, changes = _LOG[0]
        assert changes is not None
        self.assertIs(changes.root, script)
        self.assertEqual(edited_since(changes.root, changes.since), [leaf])

    def test_a_new_cache_after_an_edit_updates_the_kept_value(self):
        script = _script('a', 'b')
        _NamesCache(script).names
        set_value(script.body[0], 'name', 'x')
        _LOG.clear()
        self.assertEqual(_NamesCache(script).names, ('x', 'b'))
        self.assertEqual(_kinds(), ['update'])

    def test_an_announcement_after_an_edit_keeps_the_value_for_an_update(self):
        script = _script('a')
        cache = _NamesCache(script)
        cache.names
        rename = _Rename()
        rename.models = cache
        rename.visit(script)
        _LOG.clear()
        self.assertEqual(cache.names, ('renamed',))
        self.assertEqual(_kinds(), ['update'])

    def test_an_announcement_with_no_edit_since_the_last_one_drops_the_kept_value(self):
        script = _script('a')
        cache = _NamesCache(script)
        cache.names
        raw = _RawWrite()
        raw.models = cache
        raw.visit(script)
        _LOG.clear()
        self.assertEqual(cache.names, ('raw',))
        self.assertEqual(_kinds(), ['build'])
        _LOG.clear()
        self.assertEqual(_NamesCache(script).names, ('raw',))
        self.assertEqual(_kinds(), [])

    def test_a_value_held_by_a_pin_is_updated_after_the_pin(self):
        script = _script('a')
        cache = _NamesCache(script)
        with cache.pinned():
            cache.names
            set_value(script.body[0], 'name', 'x')
        _LOG.clear()
        self.assertEqual(cache.names, ('x',))
        self.assertEqual(_kinds(), ['update'])

    def test_a_renewal_updates_the_kept_value(self):
        script = _script('a')
        cache = _NamesCache(script)
        with cache.pinned():
            cache.names
            set_value(script.body[0], 'name', 'x')
            _LOG.clear()
            cache.renew('_names')
            self.assertEqual(cache.names, ('x',))
        self.assertEqual(_kinds(), ['update'])

    def test_a_change_of_an_input_a_value_does_not_read_keeps_the_value(self):
        script = _script('a')
        cache = _NamesCache(script)
        names = cache.names
        cache.assumed_names
        _LOG.clear()
        with cache.assuming():
            self.assertIs(cache.names, names)
            self.assertEqual(_kinds(), [])
            cache.assumed_names
            self.assertEqual(_kinds(), ['build'])
        _LOG.clear()
        self.assertIs(cache.names, names)
        cache.assumed_names
        self.assertEqual(_kinds(), ['build'])

    def test_a_clone_starts_from_nothing(self):
        script = _script('a')
        _NamesCache(script).names
        clone = _clone_node(script)
        _LOG.clear()
        self.assertEqual(_NamesCache(clone).names, ('a',))
        self.assertEqual(_kinds(), ['build'])

    def test_without_the_reuse_check_an_update_builds_nothing_from_scratch(self):
        script = _script('a')
        cache = _StaleCache(script)
        cache.names
        set_value(script.body[0], 'name', 'x')
        _LOG.clear()
        self.assertEqual(cache.names, ('a',))
        self.assertEqual(_kinds(), ['update'])


class TestReuseCheck(unittest.TestCase):

    def setUp(self):
        _LOG.clear()
        patch = mock.patch.object(ModelCacheBase, 'check_reuse', True)
        patch.start()
        self.addCleanup(patch.stop)

    def test_an_update_that_disagrees_with_a_build_from_scratch_is_refused(self):
        script = _script('a')
        cache = _StaleCache(script)
        cache.names
        set_value(script.body[0], 'name', 'x')
        with self.assertRaises(KeptResultDisagrees):
            cache.names

    def test_a_kept_value_a_raw_write_left_stale_is_refused(self):
        script = _script('a')
        _NamesCache(script).names
        leaf = script.body[0]
        assert isinstance(leaf, _Leaf)
        leaf.name = 'x'
        with self.assertRaises(KeptResultDisagrees):
            _NamesCache(script).names

    def test_an_update_that_agrees_with_a_build_from_scratch_is_served(self):
        script = _script('a')
        cache = _NamesCache(script)
        cache.names
        set_value(script.body[0], 'name', 'x')
        self.assertEqual(cache.names, ('x',))


if __name__ == '__main__':
    unittest.main()
