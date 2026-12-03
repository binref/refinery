from __future__ import annotations

import gc
import operator
import unittest
import weakref

from contextlib import contextmanager
from dataclasses import dataclass
from typing import NamedTuple
from unittest import mock

from test.lib.scripts.writecheck import TreeWrittenDirectly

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
from refinery.lib.scripts.modelcache import (
    ChangeSet,
    ForeignPin,
    Input,
    KeptResultDisagrees,
    KeptSlot,
    ModelCacheBase,
)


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


class _UpdateFailed(Exception):
    pass


_FAILING = [False]


def _update_or_fail(old: tuple[str, ...], changes: ChangeSet) -> tuple[str, ...]:
    if _FAILING[0]:
        raise _UpdateFailed
    return _update(old, changes)


class _FailingCache(_NamesCache):

    _KEPT = {
        '_names': KeptSlot(frozenset({Input.TREE}), _update_or_fail, operator.eq),
    }


class _HoldFailed(Exception):
    pass


class _FailingToHoldCache(_NamesCache):

    def _read_whole(self, slot: str) -> None:
        raise _HoldFailed


class _HoldingTheAssumedNamesWithTheNamesCache(_NamesCache):

    def _read_whole(self, slot: str) -> None:
        if slot == '_names':
            self.assumed_names


def _build_under(options: object, root: Node) -> tuple[str, ...]:
    _LOG.append(('build', None))
    return (str(options), *_names_of(root))


def _update_under(old: tuple[str, ...], changes: ChangeSet) -> tuple[str, ...]:
    _LOG.append(('update', changes))
    return (old[0], *_names_of(changes.root))


class _OptionsCache(ModelCacheBase):

    _SLOTS = ('_names',)
    _KEPT = {
        '_names': KeptSlot(frozenset({Input.TREE, Input.OPTIONS}), _update_under, operator.eq),
    }
    _names: tuple[str, ...] | None

    @property
    def model_options(self) -> object:
        return self.options

    @property
    def names(self) -> tuple[str, ...]:
        return self._lazy('_names', lambda: _build_under(self.options, self.root))


class _UnkeptNamesCache(ModelCacheBase):

    _SLOTS = ('_names',)
    _names: tuple[str, ...] | None

    @property
    def names(self) -> tuple[str, ...]:
        return self._lazy('_names', lambda: _build(self.root))


@dataclass(eq=False)
class _Listing:
    names: list[str]


def _build_listing(root: Node) -> _Listing:
    _LOG.append(('build listing', None))
    return _Listing(list(_names_of(root)))


_LISTING_FAILS = [False]


def _update_listing(listing: _Listing, changes: ChangeSet) -> _Listing:
    if _LISTING_FAILS[0]:
        raise _UpdateFailed
    _LOG.append(('update listing', changes))
    listing.names[:] = _names_of(changes.root)
    return listing


@dataclass(frozen=True)
class _Lengths:
    listing: _Listing
    lengths: tuple[int, ...]


class _Served(NamedTuple):
    lengths: tuple[int, ...]
    record: object


def _lengths_of(listing: _Listing) -> _Lengths:
    return _Lengths(listing, tuple(len(name) for name in listing.names))


def _build_lengths(listing: _Listing) -> _Lengths:
    _LOG.append(('build lengths', None))
    return _lengths_of(listing)


def _update_lengths(state: _Lengths, changes: ChangeSet) -> _Lengths:
    _LOG.append(('update lengths', changes))
    models = changes.models
    assert isinstance(models, _DerivedCache)
    return _lengths_of(models.listing)


def _update_lengths_wrongly(state: _Lengths, changes: ChangeSet) -> _Lengths:
    return state


def _over_the_listing(models: _DerivedCache) -> tuple[object, ...]:
    return (models.listing,)


def _serve_lengths(state: _Lengths, models: _DerivedCache) -> _Served:
    return _Served(state.lengths, models.record)


class _DerivedCache(ModelCacheBase):

    _SLOTS = ('_listing', '_lengths')
    _KEPT = {
        '_listing': KeptSlot(frozenset({Input.TREE}), _update_listing, operator.eq),
        '_lengths': KeptSlot(
            frozenset({Input.TREE}),
            _update_lengths,
            operator.eq,
            bases=_over_the_listing,
            serve=_serve_lengths,
        ),
    }
    _listing: _Listing | None
    _lengths: _Served | None

    def __init__(self, root: Node, record: object = None):
        self.record = record
        super().__init__(root)

    @property
    def listing(self) -> _Listing:
        return self._lazy('_listing', lambda: _build_listing(self.root))

    @property
    def lengths(self) -> _Served:
        return self._derived('_lengths', lambda: _build_lengths(self.listing))


class _WrongDerivedCache(_DerivedCache):

    _KEPT = {
        '_listing': _DerivedCache._KEPT['_listing'],
        '_lengths': KeptSlot(
            frozenset({Input.TREE}),
            _update_lengths_wrongly,
            operator.eq,
            bases=_over_the_listing,
            serve=_serve_lengths,
        ),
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

    def test_a_pass_writing_a_field_of_a_program_directly_is_refused_where_it_writes(self):
        script = _script('a')
        cache = _NamesCache(script)
        cache.names
        raw = _RawWrite()
        raw.models = cache
        with self.assertRaises(TreeWrittenDirectly):
            raw.visit(script)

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


class TestOneKeptValuePerTreeAndOptions(unittest.TestCase):

    def setUp(self):
        _LOG.clear()
        _FAILING[0] = False
        for name, value in (('check_reuse', False), ('holding', True)):
            patch = mock.patch.object(ModelCacheBase, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_cache_reading_a_kept_value_another_cache_holds_under_its_pin_is_refused(self):
        script = _script('a')
        holder = _NamesCache(script)
        with holder.pinned():
            holder.names
            set_value(script.body[0], 'name', 'x')
            with self.assertRaises(ForeignPin):
                _NamesCache(script).names

    def test_a_cache_that_served_a_kept_value_last_is_refused_it_while_another_cache_holds_it_under_its_pin(self):
        script = _script('a')
        holder = _NamesCache(script)
        holder.names
        reader = _NamesCache(script)
        reader.names
        with holder.pinned():
            holder.names
            set_value(script.body[0], 'name', 'x')
            with self.assertRaises(ForeignPin):
                reader.names

    def test_a_cache_reading_a_kept_value_after_the_pin_that_held_it_ended_is_served(self):
        script = _script('a')
        holder = _NamesCache(script)
        with holder.pinned():
            holder.names
            set_value(script.body[0], 'name', 'x')
        self.assertEqual(_NamesCache(script).names, ('x',))

    def test_a_cache_reading_a_kept_value_after_a_pin_failed_to_hold_it_at_its_entry_is_served(self):
        script = _script('a')
        holder = _FailingToHoldCache(script)
        holder.names
        with self.assertRaises(_HoldFailed):
            with holder.pinned():
                pass
        set_value(script.body[0], 'name', 'x')
        self.assertEqual(_NamesCache(script).names, ('x',))

    def test_a_cache_reading_a_kept_value_a_pin_built_at_its_entry_is_refused_while_the_pin_holds_it(self):
        script = _script('a')
        holder = _HoldingTheAssumedNamesWithTheNamesCache(script)
        holder.names
        with holder.pinned():
            set_value(script.body[0], 'name', 'x')
            with self.assertRaises(ForeignPin):
                _NamesCache(script).assumed_names

    def test_a_kept_value_does_not_keep_the_cache_that_served_it_alive(self):
        script = _script('a')
        cache = _NamesCache(script)
        cache.names
        served = weakref.ref(cache)
        del cache
        gc.collect()
        self.assertIsNone(served())

    def test_after_an_update_that_raised_the_next_read_builds_from_scratch(self):
        script = _script('a')
        _FailingCache(script).names
        set_value(script.body[0], 'name', 'x')
        _FAILING[0] = True
        with self.assertRaises(_UpdateFailed):
            _FailingCache(script).names
        _FAILING[0] = False
        _LOG.clear()
        self.assertEqual(_FailingCache(script).names, ('x',))
        self.assertEqual(_kinds(), ['build'])

    def test_a_cache_under_other_options_never_serves_the_value_kept_for_another(self):
        script = _script('a')
        self.assertEqual(_OptionsCache(script, 'first').names, ('first', 'a'))
        self.assertEqual(_OptionsCache(script, 'second').names, ('second', 'a'))
        _LOG.clear()
        self.assertEqual(_OptionsCache(script, 'first').names, ('first', 'a'))
        self.assertEqual(_kinds(), [])


class TestPinsThatHoldNothing(unittest.TestCase):

    def setUp(self):
        _LOG.clear()
        for name, value in (('check_reuse', False), ('holding', False)):
            patch = mock.patch.object(ModelCacheBase, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_read_after_an_edit_inside_a_pinned_block_answers_for_the_tree_as_it_stands(self):
        script = _script('a')
        cache = _UnkeptNamesCache(script)
        with cache.pinned():
            self.assertEqual(cache.names, ('a',))
            set_value(script.body[0], 'name', 'x')
            self.assertEqual(cache.names, ('x',))

    def test_a_model_first_read_after_an_edit_inside_a_pinned_block_is_not_refused(self):
        script = _script('a')
        cache = _UnkeptNamesCache(script)
        with cache.pinned():
            set_value(script.body[0], 'name', 'x')
            self.assertEqual(cache.names, ('x',))

    def test_a_kept_value_read_past_the_pins_tree_is_left_to_the_edits_since_it_was_kept(self):
        script = _script('a')
        cache = _NamesCache(script)
        cache.names
        with cache.pinned():
            set_value(script.body[0], 'name', 'x')
            self.assertEqual(cache.names, ('x',))
            set_value(script.body[0], 'name', 'y')
        _LOG.clear()
        self.assertEqual(_NamesCache(script).names, ('y',))
        _, changes = _LOG[0]
        assert changes is not None
        self.assertEqual(edited_since(changes.root, changes.since), [script.body[0]])


class TestWhatIsKeptBesideAModel(unittest.TestCase):

    def setUp(self):
        for name, value in (('check_reuse', False), ('holding', True)):
            patch = mock.patch.object(ModelCacheBase, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def _counting(cache: _NamesCache):
        made: list[tuple[str, ...]] = []

        def make() -> int:
            made.append(cache.names)
            return len(made)
        return lambda: cache.beside('_names', 'key', make)

    def test_it_is_made_once_while_the_model_stands(self):
        cache = _NamesCache(_script('a'))
        beside = self._counting(cache)
        self.assertEqual((beside(), beside()), (1, 1))

    def test_it_is_made_again_after_an_edit(self):
        script = _script('a')
        beside = self._counting(_NamesCache(script))
        beside()
        set_value(script.body[0], 'name', 'x')
        self.assertEqual(beside(), 2)

    def test_it_is_made_again_after_a_renewal_past_an_edit(self):
        script = _script('a')
        cache = _NamesCache(script)
        beside = self._counting(cache)
        with cache.pinned():
            beside()
            set_value(script.body[0], 'name', 'x')
            self.assertEqual(beside(), 1)
            cache.renew('_names')
            self.assertEqual(beside(), 2)


class TestAKeptModelDerivedFromAnother(unittest.TestCase):

    def setUp(self):
        _LOG.clear()
        _LISTING_FAILS[0] = False
        for name, value in (('check_reuse', False), ('holding', True)):
            patch = mock.patch.object(ModelCacheBase, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_cache_over_the_unedited_tree_serves_the_kept_state_with_its_own_record(self):
        script = _script('a', 'bb')
        self.assertEqual(_DerivedCache(script, 'first').lengths, _Served((1, 2), 'first'))
        _LOG.clear()
        self.assertEqual(_DerivedCache(script, 'second').lengths, _Served((1, 2), 'second'))
        self.assertEqual(_kinds(), [])

    def test_after_an_edit_the_state_is_updated_from_the_base_as_the_cache_serves_it(self):
        script = _script('a', 'bb')
        _DerivedCache(script, 'first').lengths
        set_value(script.body[0], 'name', 'ccc')
        _LOG.clear()
        self.assertEqual(_DerivedCache(script, 'second').lengths, _Served((3, 2), 'second'))
        self.assertEqual(_kinds(), ['update listing', 'update lengths'])

    def test_a_state_over_a_base_built_from_scratch_is_built_from_scratch(self):
        script = _script('a', 'bb')
        _DerivedCache(script).lengths
        set_value(script.body[0], 'name', 'ccc')
        _LISTING_FAILS[0] = True
        with self.assertRaises(_UpdateFailed):
            _DerivedCache(script).listing
        _LISTING_FAILS[0] = False
        _LOG.clear()
        self.assertEqual(_DerivedCache(script).lengths.lengths, (3, 2))
        self.assertEqual(_kinds(), ['build listing', 'build lengths'])

    def test_a_cache_reading_a_state_another_cache_holds_under_its_pin_is_refused(self):
        script = _script('a')
        holder = _DerivedCache(script)
        with holder.pinned():
            holder.lengths
            set_value(script.body[0], 'name', 'x')
            with self.assertRaises(ForeignPin):
                _DerivedCache(script).lengths

    def test_a_pinned_block_reads_the_state_it_took_with_the_record_of_its_cache(self):
        script = _script('a')
        holder = _DerivedCache(script, 'holder')
        with holder.pinned():
            served = holder.lengths
            set_value(script.body[0], 'name', 'xyz')
            self.assertIs(holder.lengths, served)
        self.assertEqual(holder.lengths, _Served((3,), 'holder'))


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

    def test_a_raw_write_that_would_leave_a_kept_value_stale_is_refused_where_it_writes(self):
        script = _script('a')
        _NamesCache(script).names
        leaf = script.body[0]
        assert isinstance(leaf, _Leaf)
        with self.assertRaises(TreeWrittenDirectly):
            leaf.name = 'x'

    def test_an_update_that_agrees_with_a_build_from_scratch_is_served(self):
        script = _script('a')
        cache = _NamesCache(script)
        cache.names
        set_value(script.body[0], 'name', 'x')
        self.assertEqual(cache.names, ('x',))

    def test_a_cache_over_the_unedited_tree_is_served_the_kept_value_with_nothing_built_from_scratch(self):
        script = _script('a')
        _NamesCache(script).names
        _LOG.clear()
        _NamesCache(script).names
        self.assertEqual(_kinds(), [])

    def test_a_derived_state_updated_unlike_a_build_from_scratch_is_refused(self):
        script = _script('a')
        _WrongDerivedCache(script).lengths
        set_value(script.body[0], 'name', 'xyz')
        with self.assertRaises(KeptResultDisagrees):
            _WrongDerivedCache(script).lengths


if __name__ == '__main__':
    unittest.main()
