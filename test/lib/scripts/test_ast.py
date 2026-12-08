"""
Tests for the shared AST mutation surface: the version contract every structural edit owes the
analysis caches, and the batching primitive that keeps a multi-edit pass from advancing the counter
once per edit.
"""
from __future__ import annotations

import gc
import threading
import unittest
import weakref

from dataclasses import dataclass, field
from typing import Callable

from test import TestBase, backlog, lines_executed, todo
from test.lib.scripts import tree_state

from refinery.lib.scripts import (
    BodyEdit,
    EditJournal,
    ListIndex,
    ListRemoval,
    Node,
    Script,
    Statement,
    Transformer,
    _clone_node,
    _remove_from_parent,
    _replace_in_parent,
    attached_since,
    canonical,
    edited_since,
    mutation_epoch,
    owning_list,
    reattach,
    set_body,
    set_child,
    set_child_list,
    set_stash,
    set_value,
    tree_version,
)


@dataclass(repr=False, eq=False)
class _Leaf(Statement):
    name: str = ''


@dataclass(repr=False, eq=False)
class _Holder(Node):
    child: Node | None = None
    items: list[Node] = field(default_factory=list)


@dataclass(repr=False, eq=False)
class _LateHolder(Node):
    items: list[Node] | None = None


@dataclass(repr=False, eq=False)
class _Mixed(Node):
    child: Node | None = None
    items: list[Node | tuple[Node, Node]] = field(default_factory=list)


@dataclass(repr=False, eq=False)
class _TwoLists(Node):
    first: list[Node] = field(default_factory=list)
    second: list[Node] = field(default_factory=list)


@dataclass(repr=False, eq=False)
class _Clauses(Node):
    clauses: list[tuple[Node, Node]] = field(default_factory=list)


def _script(*names: str) -> Script:
    script = Script()
    set_child_list(script, 'body', [_Leaf(name=name) for name in names])
    return script


def _names(script: Script) -> list[str]:
    return [stmt.name for stmt in script.body]


def _walked(nodes) -> list[str]:
    return [node.name for node in nodes if isinstance(node, _Leaf)]


class _MarkedTree:

    def __init__(self):
        self.leaf = _Leaf(name='a')
        self.listed = _Leaf(name='b')
        self.paired = _Leaf(name='p')
        self.clauses = _Clauses(clauses=[(self.paired, _Leaf(name='q'))])
        self.inner = _Holder(child=self.leaf, items=[self.listed])
        self.sibling = _Holder(child=_Leaf(name='c'), items=[self.clauses])
        self.root = _Holder(items=[self.inner, self.sibling])


class TestAttachedSinceAnEpoch(TestBase):

    def test_a_node_whose_holder_let_go_of_it_after_the_epoch_is_no_longer_attached(self):
        leaf = _Leaf(name='a')
        holder = _Holder(child=leaf)
        root = _Holder(items=[holder])
        epoch = tree_version(root)
        set_child(holder, 'child', None)
        self.assertFalse(attached_since(leaf, epoch))
        self.assertTrue(attached_since(holder, epoch))

    def test_placing_the_nodes_of_a_tree_in_one_search_answers_as_placing_each_alone(self):
        tree = _MarkedTree()
        nodes = list(tree.root.walk())
        epoch = tree_version(tree.root)
        set_child(tree.inner, 'child', None)
        set_child_list(tree.sibling, 'items', [])
        placed: dict[int, bool] = {}
        self.assertEqual(
            [attached_since(node, epoch, placed) for node in nodes],
            [attached_since(node, epoch) for node in nodes],
        )

    def test_placing_every_node_of_a_chain_in_one_search_costs_work_linear_in_its_length(self):
        def work(count: int) -> int:
            node: Node = _Leaf(name='a')
            nodes: list[Node] = [node]
            for _ in range(count):
                node = _Holder(child=node)
                nodes.append(node)
            epoch = tree_version(node)
            placed: dict[int, bool] = {}
            return lines_executed(lambda: [attached_since(item, epoch, placed) for item in nodes])

        self.assertWorkGrowsLinearly(work, 100)


class TestTheSearchForEdits(TestBase):

    @backlog
    def test_finding_an_edit_in_a_long_list_costs_nothing_for_the_items_no_edit_reached(self):
        def work(count: int) -> int:
            items: list[Node] = [_Leaf(name=F'n{k}') for k in range(count)]
            root = _Holder(items=[_Holder(items=items)])
            epoch = tree_version(root)
            set_value(items[0], 'name', 'x')
            return lines_executed(lambda: edited_since(root, epoch))

        self.assertWorkDoesNotGrow(work, 10)


class TestTreeVersionContract(unittest.TestCase):
    """
    Every structural edit has to advance the counter of the tree it edits, because
    `refinery.lib.scripts.modelcache.ModelCacheBase` reads that counter to decide whether the models
    it holds still describe the tree. An edit that leaves the counter alone hands the next consumer
    a model of a tree that no longer exists.
    """

    def test_replacing_a_child_node_advances_the_counter(self):
        holder = _Holder(child=_Leaf(name='a'))
        before = tree_version(holder)
        set_child(holder, 'child', _Leaf(name='b'))
        self.assertGreater(tree_version(holder), before)

    def test_clearing_a_child_node_advances_the_counter(self):
        holder = _Holder(child=_Leaf(name='a'))
        before = tree_version(holder)
        set_child(holder, 'child', None)
        self.assertIsNone(holder.child)
        self.assertGreater(tree_version(holder), before)

    def test_a_replaced_child_is_adopted(self):
        holder = _Holder(child=_Leaf(name='a'))
        replacement = _Leaf(name='b')
        set_child(holder, 'child', replacement)
        self.assertIs(replacement.parent, holder)

    def test_a_visitor_replacement_advances_the_counter(self):
        class _Rename(Transformer):
            def visit__Leaf(self, node: _Leaf):
                return _Leaf(name=node.name.upper())

        script = _script('a', 'b')
        before = tree_version(script)
        _Rename().visit(script)
        self.assertEqual(_names(script), ['A', 'B'])
        self.assertGreater(tree_version(script), before)

    def test_a_visitor_replacement_in_a_direct_field_advances_the_counter(self):
        class _Rename(Transformer):
            def visit__Leaf(self, node: _Leaf):
                return _Leaf(name=node.name.upper())

        holder = _Holder(child=_Leaf(name='a'))
        holder.child.parent = holder
        before = tree_version(holder)
        _Rename().visit(holder)
        self.assertEqual(holder.child.name, 'A')
        self.assertGreater(tree_version(holder), before)

    def test_a_visitor_that_changes_nothing_leaves_the_counter_alone(self):
        class _Nothing(Transformer):
            def visit__Leaf(self, node: _Leaf):
                return None

        script = _script('a', 'b')
        before = tree_version(script)
        _Nothing().visit(script)
        self.assertEqual(tree_version(script), before)

    def test_an_edit_leaves_an_unrelated_tree_alone(self):
        script = _script('a')
        other = _script('b')
        before = tree_version(other)
        set_child_list(script, 'body', [_Leaf(name='c')])
        self.assertEqual(tree_version(other), before)


class TestWalkReadsTheChildrenOfTheMoment(unittest.TestCase):
    """
    A traversal reads a node's children when it reaches that node, as the tree stands at that
    moment: an edit made before the node is reached — before the walk began, or by the consumer
    between two yields — is what the walk descends into, never a children memo the edit outdated.
    """

    def test_a_walk_reverses_siblings_and_an_in_order_walk_keeps_them(self):
        script = _script('a', 'b', 'c')
        self.assertEqual(_walked(script.walk()), ['c', 'b', 'a'])
        self.assertEqual(_walked(script.walk_in_order()), ['a', 'b', 'c'])

    def test_a_walk_after_an_edit_descends_into_the_children_the_edit_installed(self):
        script = _script('a', 'b')
        list(script.walk())
        set_child_list(script, 'body', [_Leaf(name='c')])
        self.assertEqual(_walked(script.walk()), ['c'])

    def test_a_walk_started_before_an_edit_descends_into_the_children_the_edit_installed(self):
        script = _script('a', 'b')
        script.children()
        walk = script.walk()
        self.assertIs(next(walk), script)
        set_child_list(script, 'body', [_Leaf(name='c'), _Leaf(name='d')])
        self.assertEqual(_walked(walk), ['d', 'c'])

    def test_an_in_order_walk_started_before_an_edit_descends_into_the_children_the_edit_installed(self):
        script = _script('a', 'b')
        script.children()
        walk = script.walk_in_order()
        self.assertIs(next(walk), script)
        set_child_list(script, 'body', [_Leaf(name='c'), _Leaf(name='d')])
        self.assertEqual(_walked(walk), ['c', 'd'])

    def test_a_walk_descends_into_a_nested_edit_made_before_the_holder_is_reached(self):
        holder = _Holder(child=_Leaf(name='a'))
        script = Script()
        set_child_list(script, 'body', [holder])
        list(script.walk())
        walk = script.walk()
        self.assertIs(next(walk), script)
        set_child(holder, 'child', _Leaf(name='b'))
        self.assertEqual(_walked(walk), ['b'])


class TestMutationEpochContract(unittest.TestCase):
    """
    The epoch is what a cache reads that holds answers about nodes rather than about one tree: such
    a cache cannot ask `tree_version` of a root it does not have, and an edit to a tree it never
    looked at can still be an edit to a node it answered for. It therefore has to move for every
    mutation made anywhere, which is the one way it differs from `tree_version`.
    """

    def test_replacing_a_child_node_advances_the_epoch(self):
        holder = _Holder(child=_Leaf(name='a'))
        before = mutation_epoch()
        set_child(holder, 'child', _Leaf(name='b'))
        self.assertGreater(mutation_epoch(), before)

    def test_replacing_a_child_list_advances_the_epoch(self):
        holder = _Holder()
        before = mutation_epoch()
        set_child_list(holder, 'items', [_Leaf(name='a')])
        self.assertGreater(mutation_epoch(), before)

    def test_replacing_a_body_advances_the_epoch(self):
        script = _script('a')
        before = mutation_epoch()
        set_body(script, [_Leaf(name='b')])
        self.assertEqual(_names(script), ['b'])
        self.assertGreater(mutation_epoch(), before)

    def test_replacing_a_value_field_advances_the_epoch(self):
        script = _script('a')
        before = mutation_epoch()
        set_value(script.body[0], 'name', 'b')
        self.assertEqual(_names(script), ['b'])
        self.assertGreater(mutation_epoch(), before)

    def test_a_batch_of_removals_advances_the_epoch_once(self):
        script = _script('a', 'b', 'c', 'd')
        before = mutation_epoch()
        edit = BodyEdit(script)
        edit.splice(script.body[0], [])
        edit.splice(script.body[2], [])
        self.assertTrue(edit.apply())
        self.assertEqual(_names(script), ['b', 'd'])
        self.assertEqual(mutation_epoch(), before + 1)

    def test_a_visitor_replacement_advances_the_epoch(self):
        class _Rename(Transformer):
            def visit__Leaf(self, node: _Leaf):
                return _Leaf(name=node.name.upper())

        script = _script('a', 'b')
        before = mutation_epoch()
        _Rename().visit(script)
        self.assertEqual(_names(script), ['A', 'B'])
        self.assertGreater(mutation_epoch(), before)

    def test_a_changed_announcement_advances_the_epoch(self):
        """
        A pass that writes a field directly and announces the fact through `changed` owes the
        per-node caches the same protection the announcement already owes the model caches.
        """
        class _Announce(Transformer):
            def visit__Leaf(self, node: _Leaf):
                self.mark_changed()
                return None

        script = _script('a')
        before = mutation_epoch()
        _Announce().visit(script)
        self.assertGreater(mutation_epoch(), before)

    def test_an_edit_to_one_tree_advances_the_epoch_of_a_reader_of_another(self):
        script = _script('a')
        other = _script('b')
        version = tree_version(other)
        epoch = mutation_epoch()
        set_child_list(script, 'body', [_Leaf(name='c')])
        self.assertEqual(tree_version(other), version)
        self.assertGreater(mutation_epoch(), epoch)

    def test_a_visitor_that_replaces_nothing_leaves_the_epoch_alone(self):
        class _Nothing(Transformer):
            def visit__Leaf(self, node: _Leaf):
                return None

        script = _script('a', 'b')
        before = mutation_epoch()
        _Nothing().visit(script)
        self.assertEqual(mutation_epoch(), before)

    def test_reading_a_tree_leaves_the_epoch_alone(self):
        script = _script('a', 'b')
        before = mutation_epoch()
        self.assertEqual(_names(script), ['a', 'b'])
        self.assertEqual(len(list(script.walk())), 3)
        self.assertEqual(script.children(), tuple(script.body))
        self.assertEqual(tree_version(script), tree_version(script))
        self.assertEqual(mutation_epoch(), before)

    def test_building_nodes_that_are_attached_to_nothing_leaves_the_epoch_alone(self):
        before = mutation_epoch()
        leaf = _Leaf(name='a')
        holder = _Holder(child=leaf, items=[_Leaf(name='b')])
        self.assertIs(holder.child, leaf)
        self.assertIsInstance(Script(), Script)
        self.assertEqual(mutation_epoch(), before)


class _ReplaceLeafNamedA(Transformer):

    def visit__Leaf(self, node: _Leaf):
        if node.name == 'a':
            return _Leaf(name='x')


class _AnnounceAtEveryLeaf(Transformer):

    def visit__Leaf(self, node: _Leaf):
        self.mark_changed()


def _remove_in_a_batch(node: Node) -> None:
    removal = ListRemoval()
    removal.remove(node)
    removal.apply()


def _splice_in_a_batch(parent: Node, attr: str, node: Node) -> None:
    edit = BodyEdit(parent, attr)
    edit.splice(node, [_Leaf(name='x'), _Leaf(name='y')])
    edit.apply()


class TestEditMarks(unittest.TestCase):

    def _assert_marked(self, tree: _MarkedTree, site: Node, before: int):
        self.assertEqual(edited_since(tree.root, before), [site])
        above: list[Node] = []
        node: Node | None = site
        while node is not None:
            above.append(node)
            self.assertGreater(tree_version(node), before)
            node = node.parent
        self.assertIs(above[-1], tree.root)
        for node in tree.root.walk():
            if not any(node is mark for mark in above):
                self.assertLessEqual(tree_version(node), before)

    def test_an_edit_through_each_primitive_marks_its_site_and_every_node_above_it(self):
        edits = {
            'set_child'           : lambda t: (set_child(t.inner, 'child', _Leaf(name='x')), t.inner),
            'set_child to None'   : lambda t: (set_child(t.inner, 'child', None), t.inner),
            'set_child_list'      : lambda t: (set_child_list(t.inner, 'items', [_Leaf(name='x')]), t.inner),
            'set_value'           : lambda t: (set_value(t.leaf, 'name', 'x'), t.leaf),
            'replace a field'     : lambda t: (_replace_in_parent(t.leaf, _Leaf(name='x')), t.inner),
            'replace a list item' : lambda t: (_replace_in_parent(t.listed, _Leaf(name='x')), t.inner),
            'replace in a tuple'  : lambda t: (_replace_in_parent(t.paired, _Leaf(name='x')), t.clauses),
            'remove'              : lambda t: (_remove_from_parent(t.listed), t.inner),
            'batch removal'       : lambda t: (_remove_in_a_batch(t.listed), t.inner),
            'batch splice'        : lambda t: (_splice_in_a_batch(t.inner, 'items', t.listed), t.inner),
            'transformer'         : lambda t: (_ReplaceLeafNamedA().visit(t.root), t.inner),
        }
        for name, edit in edits.items():
            with self.subTest(name):
                tree = _MarkedTree()
                set_value(tree.sibling, 'offset', 1)
                before = mutation_epoch()
                _, site = edit(tree)
                self._assert_marked(tree, site, before)

    def test_every_edit_moves_the_version_of_its_tree_past_every_version_before(self):
        tree = _MarkedTree()
        versions = [tree_version(tree.root)]
        set_value(tree.leaf, 'name', 'x')
        versions.append(tree_version(tree.root))
        set_child(tree.sibling, 'child', None)
        versions.append(tree_version(tree.root))
        _remove_from_parent(tree.listed)
        versions.append(tree_version(tree.root))
        set_value(tree.leaf, 'name', 'y')
        versions.append(tree_version(tree.root))
        self.assertTrue(all(a < b for a, b in zip(versions, versions[1:])), versions)

    def test_the_version_of_a_tree_stays_through_an_edit_of_another_tree(self):
        tree = _MarkedTree()
        other = _MarkedTree()
        before = tree_version(tree.root)
        set_value(other.leaf, 'name', 'x')
        set_child_list(other.inner, 'items', [])
        self.assertEqual(tree_version(tree.root), before)
        self.assertEqual(edited_since(tree.root, 0), [])

    def test_the_version_of_a_tree_stays_through_an_announcement(self):
        tree = _MarkedTree()
        before = tree_version(tree.root)
        epoch = mutation_epoch()
        _AnnounceAtEveryLeaf().visit(tree.root)
        self.assertGreater(mutation_epoch(), epoch)
        self.assertEqual(tree_version(tree.root), before)
        self.assertEqual(edited_since(tree.root, 0), [])

    def test_the_search_finds_exactly_the_sites_edited_since_an_epoch(self):
        tree = _MarkedTree()
        start = mutation_epoch()
        set_value(tree.leaf, 'name', 'x')
        after_leaf = mutation_epoch()
        set_child(tree.sibling, 'child', None)
        after_sibling = mutation_epoch()
        set_child_list(tree.inner, 'items', [])
        set_value(tree.leaf, 'name', 'y')
        after_inner = mutation_epoch()
        expected = {
            start         : {tree.leaf, tree.sibling, tree.inner},
            after_leaf    : {tree.leaf, tree.sibling, tree.inner},
            after_sibling : {tree.leaf, tree.inner},
            after_inner   : set(),
        }
        for epoch, sites in expected.items():
            with self.subTest(epoch=epoch - start):
                found = edited_since(tree.root, epoch)
                self.assertEqual(len(found), len(set(found)))
                self.assertEqual(set(found), sites)

    def test_the_search_from_a_node_finds_the_sites_at_or_below_it(self):
        tree = _MarkedTree()
        before = mutation_epoch()
        set_value(tree.inner, 'offset', 1)
        set_value(tree.leaf, 'name', 'x')
        set_value(tree.paired, 'name', 'x')
        self.assertEqual(set(edited_since(tree.inner, before)), {tree.inner, tree.leaf})
        self.assertEqual(edited_since(tree.clauses, before), [tree.paired])

    def test_a_site_taken_out_of_the_tree_is_not_found_and_its_holder_is(self):
        tree = _MarkedTree()
        before = mutation_epoch()
        set_value(tree.leaf, 'name', 'x')
        set_child(tree.inner, 'child', None)
        self.assertEqual(edited_since(tree.root, before), [tree.inner])

    def test_a_site_moved_to_another_holder_is_found_there(self):
        tree = _MarkedTree()
        before = mutation_epoch()
        set_value(tree.leaf, 'name', 'x')
        set_child(tree.inner, 'child', None)
        set_child(tree.sibling, 'child', tree.leaf)
        self.assertEqual(set(edited_since(tree.root, before)), {tree.leaf, tree.inner, tree.sibling})

    def test_a_clone_carries_no_mark(self):
        tree = _MarkedTree()
        set_value(tree.leaf, 'name', 'x')
        set_child_list(tree.inner, 'items', [])
        clone = _clone_node(tree.root)
        self.assertTrue(all(tree_version(node) == 0 for node in clone.walk()))
        self.assertEqual(edited_since(clone, 0), [])

    def test_an_edit_to_a_clone_leaves_the_original_alone(self):
        tree = _MarkedTree()
        clone = _clone_node(tree.root)
        before = tree_version(tree.root)
        epoch = mutation_epoch()
        for node in clone.walk():
            if isinstance(node, _Leaf):
                set_value(node, 'name', 'x')
        self.assertEqual(tree_version(tree.root), before)
        self.assertEqual(edited_since(tree.root, epoch), [])

    def test_an_edit_under_a_discarded_construction_counts_for_the_tree_once_reattach_gives_the_node_back(self):
        tree = _MarkedTree()
        before = tree_version(tree.root)
        epoch = mutation_epoch()
        _Holder(child=tree.leaf)
        set_value(tree.leaf, 'name', 'x')
        reattach(tree.root)
        self.assertIs(tree.leaf.parent, tree.inner)
        self.assertGreater(tree_version(tree.root), before)
        self.assertEqual(edited_since(tree.root, epoch), [tree.leaf])

    def test_reattach_after_a_discarded_construction_with_no_edit_leaves_the_version_alone(self):
        tree = _MarkedTree()
        before = tree_version(tree.root)
        _Holder(child=tree.leaf, items=[tree.clauses])
        reattach(tree.root)
        self.assertIs(tree.leaf.parent, tree.inner)
        self.assertIs(tree.clauses.parent, tree.sibling)
        self.assertEqual(tree_version(tree.root), before)

    def test_reattach_climbs_once_for_a_parent_however_many_edited_children_it_gives_back(self):
        def given_back(depth: int, count: int) -> int:
            holder = _Holder(items=[_Leaf(name=F'a{k}') for k in range(count)])
            top = holder
            for _ in range(depth):
                top = _Holder(child=top)
            _Holder(items=list(holder.items))
            for leaf in holder.items:
                set_value(leaf, 'name', 'x')
            return lines_executed(lambda: reattach(holder))

        self.assertEqual(
            given_back(40, 200) - given_back(40, 100),
            given_back(1, 200) - given_back(1, 100),
        )


def _deep_in_a_program(depth: int, bottom: _Holder) -> None:
    top: Node = bottom
    for _ in range(depth):
        top = _Holder(child=top)
    set_child_list(Script(), 'body', [top])


class TestTheWorkOfANodeBuiltAroundAProgramSCode(unittest.TestCase):

    @todo
    def test_it_costs_no_more_to_build_deep_in_the_program_than_a_node_built_around_new_code(self):
        def built(depth: int, held: bool) -> int:
            leaf = _Leaf(name='a')
            _deep_in_a_program(depth, _Holder(child=leaf))
            child = leaf if held else _Leaf(name='b')
            return lines_executed(lambda: _Holder(child=child))

        self.assertEqual(built(80, True) - built(80, False), built(10, True) - built(10, False))

    def test_it_costs_no_more_to_install_deep_in_the_program_than_a_node_built_around_new_code(self):
        def installed(depth: int, held: bool, listed: bool, install: Callable[[_Holder, _Holder], object]) -> int:
            leaf = _Leaf(name='a')
            bottom = _Holder(items=[leaf]) if listed else _Holder(child=leaf)
            _deep_in_a_program(depth, bottom)
            wrapper = _Holder(child=leaf if held else _Leaf(name='b'))
            return lines_executed(lambda: install(bottom, wrapper))

        for label, listed, install in [
            ('replacing a node', True, lambda bottom, wrapper: _replace_in_parent(bottom.items[0], wrapper)),
            ('setting a child list', True, lambda bottom, wrapper: set_child_list(bottom, 'items', [wrapper])),
            ('setting a child', False, lambda bottom, wrapper: set_child(bottom, 'child', wrapper)),
        ]:
            with self.subTest(label):
                self.assertEqual(
                    installed(80, True, listed, install) - installed(80, False, listed, install),
                    installed(10, True, listed, install) - installed(10, False, listed, install),
                )


class TestEditJournal(unittest.TestCase):

    def _edit_everything(self, tree: _MarkedTree) -> None:
        set_value(tree.leaf, 'name', 'x')
        wrapper = _Holder(child=tree.leaf, items=[tree.listed])
        set_child(tree.inner, 'child', wrapper)
        set_value(tree.leaf, 'name', 'y')
        set_child_list(tree.inner, 'items', [tree.paired, _Leaf(name='new')])
        _replace_in_parent(tree.paired, _Leaf(name='x'))
        set_child(tree.sibling, 'child', None)
        _remove_from_parent(tree.clauses)
        set_child_list(tree.root, 'items', [tree.sibling, tree.inner, tree.clauses])
        _replace_in_parent(tree.clauses.clauses[0][1], _Leaf(name='x'))
        _splice_in_a_batch(tree.root, 'items', tree.clauses)
        _remove_in_a_batch(tree.sibling)
        set_value(tree.listed, 'name', 'a')
        _ReplaceLeafNamedA().visit(tree.root)
        set_value(tree.root, 'offset', 7)
        _Holder(child=tree.inner)
        reattach(tree.root)

    def test_an_undone_journal_leaves_every_node_as_it_was(self):
        tree = _MarkedTree()
        before = tree_state(tree.root)
        with EditJournal() as journal:
            self._edit_everything(tree)
        self.assertNotEqual(tree_state(tree.root), before)
        journal.undo()
        self.assertEqual(tree_state(tree.root), before)
        for node in tree.root.walk():
            for child in node.children():
                self.assertIs(child.parent, node)

    def test_an_undone_journal_puts_back_a_node_a_construction_took_without_installing_it(self):
        tree = _MarkedTree()
        before = tree_state(tree.root)
        with EditJournal() as journal:
            _Holder(child=tree.leaf, items=[tree.clauses])
        journal.undo()
        self.assertEqual(tree_state(tree.root), before)

    def test_a_node_built_around_a_program_s_code_takes_it_when_installed_again_after_an_undo(self):
        script = _script('a', 'b')
        leaf = script.body[0]
        with EditJournal() as journal:
            wrapper = _Holder(child=leaf)
            set_child_list(script, 'body', [wrapper, *script.body[1:]])
        journal.undo()
        self.assertIs(leaf.parent, script)
        set_child_list(script, 'body', [wrapper, *script.body[1:]])
        self.assertIs(leaf.parent, wrapper)

    def test_every_place_an_undo_writes_is_an_edit(self):
        tree = _MarkedTree()
        with EditJournal() as journal:
            set_value(tree.leaf, 'name', 'x')
            set_child_list(tree.sibling, 'items', [])
            _replace_in_parent(tree.listed, _Leaf(name='x'))
        built = mutation_epoch()
        journal.undo()
        self.assertEqual(set(edited_since(tree.root, built)), {tree.leaf, tree.sibling, tree.inner})

    def test_an_edit_made_under_a_construction_the_undo_takes_back_is_an_edit_of_the_tree(self):
        tree = _MarkedTree()
        with EditJournal() as journal:
            _Holder(child=tree.leaf)
            set_value(tree.leaf, 'name', 'x')
        built = mutation_epoch()
        journal.undo()
        self.assertEqual(tree.leaf.name, 'a')
        self.assertEqual(edited_since(tree.root, built), [tree.leaf])

    def test_an_edit_after_the_journal_closed_is_not_undone(self):
        tree = _MarkedTree()
        with EditJournal() as journal:
            set_value(tree.leaf, 'name', 'x')
        set_value(tree.listed, 'name', 'y')
        journal.undo()
        self.assertEqual(tree.leaf.name, 'a')
        self.assertEqual(tree.listed.name, 'y')

    def test_an_undo_gives_back_a_node_that_a_node_built_meanwhile_ended_up_below(self):
        tree = _MarkedTree()
        before = tree_state(tree.root)
        with EditJournal() as journal:
            wrapper = _Holder(child=tree.inner)
            set_child_list(tree.root, 'items', [tree.sibling])
            set_child(tree.sibling, 'child', tree.inner)
            set_child(wrapper, 'child', _Leaf(name='y'))
            set_child(tree.inner, 'child', wrapper)
        undoing = threading.Thread(target=journal.undo, daemon=True)
        undoing.start()
        undoing.join(10)
        self.assertFalse(undoing.is_alive())
        self.assertEqual(tree_state(tree.root), before)

    def test_undoing_a_splice_costs_the_same_however_many_items_it_leaves_in_place(self):
        def undone(count: int) -> int:
            script = _script(*(F'a{k}' for k in range(count)))
            with EditJournal() as journal:
                set_child_list(script, 'body', script.body[1:])
            return lines_executed(journal.undo)

        self.assertEqual(undone(100), undone(400))

    def test_what_a_pass_stashed_on_a_node_is_put_back(self):
        tree = _MarkedTree()
        set_stash(tree.inner, '_stringarray_cache', 'before')
        with EditJournal() as journal:
            set_stash(tree.inner, '_stringarray_cache', 'during')
            set_stash(tree.sibling, '_stringarray_cache', 'during')
        journal.undo()
        self.assertEqual(getattr(tree.inner, '_stringarray_cache'), 'before')
        self.assertFalse(hasattr(tree.sibling, '_stringarray_cache'))

    def test_a_journal_cannot_be_opened_while_another_is_open(self):
        with EditJournal():
            with self.assertRaises(RuntimeError):
                with EditJournal():
                    pass

    def test_an_open_journal_cannot_be_undone(self):
        with EditJournal() as journal:
            with self.assertRaises(RuntimeError):
                journal.undo()

    @backlog
    def test_an_undo_leaves_alone_what_another_thread_edited_meanwhile(self):
        opened = threading.Event()
        edited = threading.Event()
        other = _MarkedTree()

        def speculate():
            with EditJournal() as journal:
                opened.set()
                edited.wait(10)
            journal.undo()

        def edit():
            opened.wait(10)
            set_value(other.leaf, 'name', 'x')
            edited.set()

        threads = [threading.Thread(target=speculate), threading.Thread(target=edit)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(other.leaf.name, 'x')


class TestReplaceInParent(unittest.TestCase):
    """
    A caller that turns tree edits into a `Transformer.changed` flag needs to know whether the edit
    happened. Reporting nothing on success reads as "nothing moved", which leaves the pipeline
    calling a pass stable while the mutation counter has already advanced past it.
    """

    def test_replacing_a_direct_field_reports_success(self):
        holder = _Holder(child=_Leaf(name='a'))
        self.assertTrue(_replace_in_parent(holder.child, _Leaf(name='b')))
        self.assertEqual(holder.child.name, 'b')

    def test_replacing_a_list_item_reports_success(self):
        script = _script('a', 'b')
        self.assertTrue(_replace_in_parent(script.body[0], _Leaf(name='c')))
        self.assertEqual(_names(script), ['c', 'b'])

    def test_replacing_a_parentless_node_reports_failure(self):
        self.assertFalse(_replace_in_parent(_Leaf(name='a'), _Leaf(name='b')))

    def test_replacing_a_node_its_parent_no_longer_holds_reports_failure(self):
        script = _script('a')
        orphan = script.body[0]
        set_child_list(script, 'body', [_Leaf(name='b')])
        self.assertFalse(_replace_in_parent(orphan, _Leaf(name='c')))

    def test_a_successful_replacement_advances_the_counter(self):
        script = _script('a')
        before = tree_version(script)
        _replace_in_parent(script.body[0], _Leaf(name='b'))
        self.assertGreater(tree_version(script), before)


class TestBodyEdit(unittest.TestCase):

    def test_a_batch_of_removals_advances_the_counter_once(self):
        script = _script('a', 'b', 'c', 'd')
        before = tree_version(script)
        edit = BodyEdit(script)
        edit.splice(script.body[0], [])
        edit.splice(script.body[2], [])
        self.assertTrue(edit.apply())
        self.assertEqual(_names(script), ['b', 'd'])
        self.assertEqual(tree_version(script), before + 1)

    def test_a_replacement_expands_in_place(self):
        script = _script('a', 'b')
        edit = BodyEdit(script)
        edit.splice(script.body[0], [_Leaf(name='x'), _Leaf(name='y')])
        edit.apply()
        self.assertEqual(_names(script), ['x', 'y', 'b'])

    def test_replacements_are_adopted(self):
        script = _script('a')
        replacement = _Leaf(name='x')
        edit = BodyEdit(script)
        edit.splice(script.body[0], [replacement])
        edit.apply()
        self.assertIs(replacement.parent, script)

    def test_an_empty_batch_leaves_the_tree_and_the_counter_alone(self):
        script = _script('a', 'b')
        before = tree_version(script)
        self.assertFalse(BodyEdit(script).apply())
        self.assertEqual(_names(script), ['a', 'b'])
        self.assertEqual(tree_version(script), before)

    def test_a_batch_of_identity_splices_leaves_the_counter_alone(self):
        script = _script('a', 'b')
        before = tree_version(script)
        edit = BodyEdit(script)
        for stmt in script.body:
            edit.splice(stmt, [stmt])
        self.assertFalse(edit.apply())
        self.assertEqual(tree_version(script), before)

    def test_splices_are_keyed_by_identity_not_equality(self):
        twin = _Leaf(name='a')
        script = Script()
        set_child_list(script, 'body', [twin, _Leaf(name='a')])
        edit = BodyEdit(script)
        edit.splice(script.body[1], [])
        edit.apply()
        self.assertEqual(len(script.body), 1)
        self.assertIs(script.body[0], twin)

    def test_a_splice_for_a_foreign_node_is_ignored(self):
        script = _script('a', 'b')
        edit = BodyEdit(script)
        edit.splice(_Leaf(name='elsewhere'), [_Leaf(name='x')])
        self.assertFalse(edit.apply())
        self.assertEqual(_names(script), ['a', 'b'])

    def test_result_does_not_touch_the_tree(self):
        script = _script('a', 'b')
        before = tree_version(script)
        edit = BodyEdit(script)
        edit.splice(script.body[0], [])
        self.assertEqual([stmt.name for stmt in edit.result()], ['b'])
        self.assertEqual(_names(script), ['a', 'b'])
        self.assertEqual(tree_version(script), before)

    def test_the_later_splice_for_a_node_wins(self):
        script = _script('a', 'b')
        edit = BodyEdit(script)
        edit.splice(script.body[0], [])
        edit.splice(script.body[0], [_Leaf(name='x')])
        edit.apply()
        self.assertEqual(_names(script), ['x', 'b'])

    def test_the_spliced_list_object_is_the_one_the_tree_already_held(self):
        script = _script('a', 'b')
        held = script.body
        edit = BodyEdit(script)
        edit.splice(script.body[0], [])
        edit.apply()
        self.assertIs(script.body, held)


class TestListRemoval(unittest.TestCase):
    """
    The batch answers what `owning_list` and `_remove_from_parent` answer for every place a node can
    stand, while it edits each list it removes from only once.
    """

    @staticmethod
    def _places() -> tuple[Node, dict[str, Node]]:
        listed = _Leaf(name='listed')
        held = _Leaf(name='held')
        paired = _Leaf(name='paired')
        clauses = _Clauses(clauses=[(paired, _Leaf(name='other'))])
        holder = _Holder(child=held, items=[_Leaf(name='before'), listed, clauses])
        places: dict[str, Node] = {
            'listed': listed,
            'held': held,
            'paired': paired,
            'orphan': _Leaf(name='orphan'),
        }
        return holder, places

    def test_the_list_holding_a_node_is_the_one_owning_list_names(self):
        _, places = self._places()
        lists = ListRemoval()
        for name, node in places.items():
            with self.subTest(name):
                self.assertEqual(lists.owning_list(node), owning_list(node))

    def test_a_removal_succeeds_exactly_where_one_from_the_parent_does(self):
        for name in ('listed', 'held', 'paired', 'orphan'):
            with self.subTest(name):
                batched_tree, batched = self._places()
                direct_tree, direct = self._places()
                lists = ListRemoval()
                self.assertEqual(lists.remove(batched[name]), _remove_from_parent(direct[name]))
                lists.apply()
                self.assertEqual(canonical(batched_tree), canonical(direct_tree))

    def test_several_removals_from_one_list_advance_the_counter_once(self):
        script = _script('a', 'b', 'c', 'd')
        before = tree_version(script)
        lists = ListRemoval()
        self.assertTrue(lists.remove(script.body[0]))
        self.assertTrue(lists.remove(script.body[2]))
        self.assertEqual(_names(script), ['a', 'b', 'c', 'd'])
        self.assertTrue(lists.apply())
        self.assertEqual(_names(script), ['b', 'd'])
        self.assertEqual(tree_version(script), before + 1)

    def test_removals_from_two_lists_edit_each_list(self):
        inner = _script('x', 'y')
        outer = _Holder(items=[_Leaf(name='a'), inner, _Leaf(name='b')])
        lists = ListRemoval()
        lists.remove(inner.body[0])
        lists.remove(outer.items[0])
        self.assertTrue(lists.apply())
        self.assertEqual(_names(inner), ['y'])
        self.assertIs(outer.items[0], inner)
        self.assertEqual(len(outer.items), 2)

    def test_a_batch_with_nothing_to_remove_leaves_the_counter_alone(self):
        script = _script('a')
        before = tree_version(script)
        lists = ListRemoval()
        self.assertFalse(lists.remove(_Leaf(name='orphan')))
        self.assertFalse(lists.apply())
        self.assertEqual(tree_version(script), before)

    def test_an_edit_by_another_route_is_refused_at_apply(self):
        script = _script('a', 'b', 'c')
        lists = ListRemoval()
        lists.remove(script.body[0])
        _remove_from_parent(script.body[1])
        with self.assertRaises(RuntimeError):
            lists.apply()

    def test_a_batch_that_refused_to_apply_serves_the_edited_tree(self):
        script = _script('a', 'b', 'c')
        lists = ListRemoval()
        lists.remove(script.body[0])
        _remove_from_parent(script.body[1])
        with self.assertRaises(RuntimeError):
            lists.apply()
        self.assertTrue(lists.remove(script.body[0]))
        self.assertTrue(lists.apply())
        self.assertEqual(_names(script), ['c'])

    def test_an_edit_by_another_route_is_refused_at_the_next_question(self):
        script = _script('a', 'b', 'c')
        lists = ListRemoval()
        lists.remove(script.body[0])
        set_child_list(script, 'body', [script.body[2]])
        with self.assertRaises(RuntimeError):
            lists.owning_list(script.body[0])

    def test_a_question_about_a_second_tree_is_refused(self):
        first = _script('a')
        second = _script('b')
        lists = ListRemoval()
        lists.remove(first.body[0])
        with self.assertRaises(RuntimeError):
            lists.remove(second.body[0])

    def test_an_applied_batch_serves_the_edited_tree(self):
        script = _script('a', 'b', 'c')
        lists = ListRemoval()
        lists.remove(script.body[0])
        lists.apply()
        self.assertTrue(lists.remove(script.body[0]))
        self.assertTrue(lists.apply())
        self.assertEqual(_names(script), ['c'])


class TestListIndex(TestBase):
    """
    The index answers what `owning_list` answers for the tree as it stands, including after edits
    that change a list in place without going through any edit primitive.
    """

    def _assert_agrees(self, index: ListIndex, nodes: list[Node], step: str):
        for node in nodes:
            with self.subTest(step=step, node=getattr(node, 'name', None)):
                self.assertEqual(index.owning_list(node), owning_list(node))

    def test_the_list_holding_a_node_is_the_one_owning_list_names(self):
        _, places = TestListRemoval._places()
        self._assert_agrees(ListIndex(), list(places.values()), 'places')

    def test_an_answer_follows_raw_edits_of_the_lists(self):
        a, b, c, d, e = (_Leaf(name=name) for name in 'abcde')
        holder = _TwoLists()
        set_child_list(holder, 'first', [a, b, c])
        set_child_list(holder, 'second', [d])
        nodes: list[Node] = [a, b, c, d, e]
        index = ListIndex()
        self._assert_agrees(index, nodes, 'as built')
        holder.first.reverse()
        self._assert_agrees(index, nodes, 'reversed')
        holder.first.remove(b)
        self._assert_agrees(index, nodes, 'removed')
        holder.first.insert(0, e)
        e.parent = holder
        self._assert_agrees(index, nodes, 'inserted')
        holder.first.remove(a)
        holder.second.append(a)
        self._assert_agrees(index, nodes, 'moved to the other list')
        holder.second = [c, d]
        holder.first.remove(c)
        self._assert_agrees(index, nodes, 'list replaced')

    def test_an_answer_follows_raw_edits_between_a_list_a_tuple_and_a_field(self):
        held, paired, other, listed = (_Leaf(name=name) for name in ('held', 'paired', 'other', 'listed'))
        clauses = _Clauses(clauses=[(paired, other)])
        holder = _Mixed(child=held, items=[listed, clauses])
        for node in (held, paired, other, listed):
            node.parent = holder
        nodes: list[Node] = [held, paired, other, listed]
        index = ListIndex()
        holder.items.append(paired)
        self._assert_agrees(index, nodes, 'tuple item also listed')
        holder.child = listed
        holder.items[0] = held
        self._assert_agrees(index, nodes, 'field and list swapped')
        holder.items.remove(paired)
        holder.items.append((paired, other))
        self._assert_agrees(index, nodes, 'listed item moved into a tuple')

    def test_a_cleared_index_keeps_no_parent_alive(self):
        script = _script('a', 'b')
        child = script.body[0]
        index = ListIndex()
        index.owning_list(child)
        alive = weakref.ref(script)
        child.parent = None
        del script
        index.clear()
        gc.collect()
        self.assertIsNone(alive())

    def test_the_work_of_asking_about_every_condition_of_a_long_chain_grows_linearly(self):
        def work(count: int) -> int:
            conditions = [_Leaf(name=F'c{index}') for index in range(count)]
            chain = _Clauses(clauses=[(condition, _Leaf(name='body')) for condition in conditions])
            for condition in conditions:
                condition.parent = chain
            index = ListIndex()
            return lines_executed(lambda: [index.owning_list(condition) for condition in conditions])

        self.assertWorkGrowsLinearly(work, 250)


class TestChildrenMemo(unittest.TestCase):
    """
    `Node.children` is the reader every walker and every model descends through, so it owes each
    mutation the answer a fresh reflection over the node's fields would give. Each test populates
    the memo first — a mutation that arrives before any read has nothing to invalidate — and then
    asks again after the mutation.
    """

    def _names(self, script: Script) -> list[str]:
        return [stmt.name for stmt in script.children()]

    def test_a_replaced_body_is_answered_by_children(self):
        script = _script('a', 'b')
        self.assertEqual(self._names(script), ['a', 'b'])
        set_body(script, [_Leaf(name='c')])
        self.assertEqual(self._names(script), ['c'])

    def test_a_spliced_entry_is_answered_by_children(self):
        script = _script('a', 'b', 'c')
        self.assertEqual(self._names(script), ['a', 'b', 'c'])
        edit = BodyEdit(script)
        edit.splice(script.body[1], [_Leaf(name='x')])
        edit.apply()
        self.assertEqual(self._names(script), ['a', 'x', 'c'])

    def test_a_replaced_child_is_answered_by_children(self):
        holder = _Holder(child=_Leaf(name='a'))
        self.assertEqual(holder.children(), (holder.child,))
        set_child(holder, 'child', _Leaf(name='b'))
        self.assertEqual(holder.children(), (holder.child,))

    def test_a_replaced_list_item_is_answered_by_children(self):
        script = _script('a', 'b')
        self.assertEqual(self._names(script), ['a', 'b'])
        _replace_in_parent(script.body[0], _Leaf(name='c'))
        self.assertEqual(self._names(script), ['c', 'b'])

    def test_a_removed_child_is_answered_by_children(self):
        script = _script('a', 'b')
        self.assertEqual(self._names(script), ['a', 'b'])
        _remove_from_parent(script.body[0])
        self.assertEqual(self._names(script), ['b'])

    def test_a_raw_write_announced_through_changed_is_answered_by_children(self):
        """
        The dispatcher shape: a transform that writes a list directly and then announces the fact.
        `changed` has to cover the memo for exactly as long as it covers the model caches.
        """
        class _RawWrite(Transformer):
            def visit_Script(self, node: Script):
                node.body.pop()
                self.mark_changed()
                return None

        script = _script('a', 'b')
        self.assertEqual(self._names(script), ['a', 'b'])
        _RawWrite().visit(script)
        self.assertEqual(self._names(script), ['a'])

    def test_a_clone_answers_with_the_clones_children(self):
        script = _script('a')
        source_child = script.children()[0]
        clone = _clone_node(script)
        clone_child = clone.children()[0]
        self.assertIsNot(clone_child, source_child)
        self.assertIs(clone_child.parent, clone)
        set_body(clone, [_Leaf(name='z')])
        self.assertEqual([stmt.name for stmt in clone.children()], ['z'])

    def test_the_memo_is_not_mistaken_for_a_child_container(self):
        """
        The memo lives in the instance `__dict__` beside the node's fields, and the parent scanners
        read every list-valued attribute of a parent as a child container. A memo a scanner mistook
        for one would refuse every edit.
        """
        script = _script('a', 'b')
        self.assertEqual(self._names(script), ['a', 'b'])
        holder = _Holder(child=_Leaf(name='a'))
        self.assertEqual(holder.children(), (holder.child,))
        self.assertTrue(_replace_in_parent(holder.child, _Leaf(name='b')))
        self.assertTrue(_remove_from_parent(script.body[0]))
        self.assertEqual(self._names(script), ['b'])


class TestChildListOwnership(unittest.TestCase):
    """
    `set_child_list` splices the tree's own list object where it finds one, and installs a copy
    where it finds none. Either way, the caller that handed the list in keeps no handle on the
    tree: an append to the list a caller still holds must not appear among the node's children
    without a mutation.
    """

    def test_a_field_that_holds_no_list_yet_gets_a_copy_of_the_callers_list(self):
        holder = _LateHolder()
        items = [_Leaf(name='a')]
        set_child_list(holder, 'items', items)
        items.append(_Leaf(name='b'))
        self.assertEqual([stmt.name for stmt in holder.items], ['a'])
        self.assertEqual([stmt.name for stmt in holder.children()], ['a'])

    def test_a_field_that_holds_a_list_is_not_the_callers_list(self):
        script = _script('a')
        items = [_Leaf(name='b')]
        set_child_list(script, 'body', items)
        items.append(_Leaf(name='c'))
        self.assertEqual(_names(script), ['b'])

    def test_an_existing_field_keeps_the_object_the_tree_held(self):
        script = _script('a')
        held = script.body
        set_child_list(script, 'body', [_Leaf(name='b')])
        self.assertIs(script.body, held)


class TestNullableChildList(unittest.TestCase):
    """
    A child list declared nullable — `list[Node] | None`, the shape of a `finally` body a `try` need
    not have — is a child list all the same: reflection classifies it, construction adopts into
    it, and cloning copies it rather than handing both trees the one list.
    """

    def test_the_nodes_of_a_nullable_list_belong_to_the_tree(self):
        holder = _LateHolder(items=[_Leaf(name='a')])
        self.assertEqual([stmt.name for stmt in holder.children()], ['a'])
        self.assertIs(holder.children()[0].parent, holder)

    def test_a_nullable_list_that_holds_nothing_is_nothing(self):
        holder = _LateHolder()
        self.assertEqual(holder.children(), ())
        self.assertIsNone(_clone_node(holder).items)

    def test_a_clone_of_a_nullable_list_holds_copies(self):
        holder = _LateHolder(items=[_Leaf(name='a')])
        clone = _clone_node(holder)
        self.assertIsNot(clone.items[0], holder.items[0])
        self.assertIs(clone.items[0].parent, clone)

    def test_a_transformer_passes_over_a_nullable_list_that_is_empty(self):
        """
        The rewriter iterates every child list it rewrites, including one that holds nothing yet.
        """
        visited = []

        class _Recorder(Transformer):
            def visit__Leaf(self, node):
                visited.append(node.name)

        _Recorder().visit(_LateHolder())
        _Recorder().visit(_LateHolder(items=[_Leaf(name='a')]))
        self.assertEqual(visited, ['a'])


if __name__ == '__main__':
    unittest.main()
