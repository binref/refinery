"""
The units of a program tree: the parts an analysis builds a result for one at a time and keeps
across edits, building each again only where an edit reached it.

A language names its units with a `UnitRule`: which nodes are the root of a unit, and which parts of
a unit root are evaluated in its unit rather than in the code around it. The program is the
outermost unit, and every other unit is nested in the nearest unit above it. A unit covers what its
root covers, down to the next unit roots; a part of a unit root that the unit does not cover belongs
to the unit covering the root, as the name of a JavaScript function declaration belongs to the code
around the function.

`UnitTree` lists the units of a tree with their nesting. `reached_units` finds the units an edit
since an epoch reached, through the marks edits leave (`refinery.lib.scripts.edited_since`), and
makes the tree list the units of the tree as it now stands.
"""
from __future__ import annotations

from collections import deque
from typing import Callable, NamedTuple

from refinery.lib.scripts import Node, edited_since, tree_version

__all__ = [
    'UnitRule',
    'UnitTree',
    'UnitUpdate',
    'covering_unit',
    'reached_units',
]


class UnitRule(NamedTuple):
    """
    How a language cuts a program into units. *is_unit* tells whether a node is the root of a unit
    nested in the program. *covers* tells, for a node and one of its children, whether the node is
    the root of a unit that covers the child, which is then evaluated in that unit.
    """
    is_unit: Callable[[Node], bool]
    covers: Callable[[Node, Node], bool]


def _climb(start: Node, stops: Callable[[Node, Node], bool], seen: dict[int, Node]) -> Node:
    """
    The first node above *start* that *stops*, asked of it and of the part of it the climb comes
    from, accepts, or the root of the tree. *seen* holds the answer of every node an earlier climb
    over the same tree passed with the same *stops*, which is the answer for each of them too: a
    climb reaching one of them ends there, and notes the nodes it passed itself.
    """
    passed: list[Node] = []
    cursor = start
    found: Node | None = None
    while found is None and (holder := cursor.parent) is not None:
        if (found := seen.get(id(cursor))) is None:
            passed.append(cursor)
            if stops(holder, cursor):
                found = holder
            else:
                cursor = holder
    if found is None:
        found = cursor
    for node in passed:
        seen[id(node)] = found
    return found


def covering_unit(rule: UnitRule, node: Node, seen: dict[int, Node] | None = None) -> Node:
    """
    The root of the unit that covers *node* under *rule*: the nearest node above it that covers the
    part holding *node*, or the root of the tree. Where *seen* is given, it holds the answer for
    every node the climbs before it passed under the same rule over the tree as it still stands, and
    keeps the answer for the nodes this climb passes: a climb ends where it reaches one of them.
    """
    return _climb(node, rule.covers, {} if seen is None else seen)


def _nested_units(rule: UnitRule, unit: Node) -> tuple[Node, ...]:
    """
    The unit roots below *unit* that no other unit root between them and *unit* holds, in source
    order.
    """
    found: list[Node] = []
    stack = list(reversed(unit.children()))
    while stack:
        node = stack.pop()
        if rule.is_unit(node):
            found.append(node)
        else:
            stack.extend(reversed(node.children()))
    return tuple(found)


class UnitTree:
    """
    The units of one tree under a `UnitRule`, with their nesting: for the program and for every
    unit, the units nested in it, which are the unit roots below it that no other unit root between
    them holds, and the unit each is nested in. `units` lists the program and every unit in source
    order, each before the units nested in it. The tree holds every node it lists, so no other node
    takes the identity of one. `reached_units` makes the tree that of the tree as it stands after
    edits, in place.
    """

    def __init__(
        self,
        rule: UnitRule,
        root: Node,
        nested: dict[int, tuple[Node, ...]],
        holders: dict[int, Node],
    ):
        self.rule = rule
        self.root = root
        self._nested = nested
        self._holders = holders
        self._known = {id(root): root}
        for inner in nested.values():
            self._known.update((id(unit), unit) for unit in inner)

    @classmethod
    def of(cls, root: Node, rule: UnitRule) -> UnitTree:
        """
        The units of the tree at *root* under *rule*.
        """
        nested: dict[int, tuple[Node, ...]] = {}
        holders: dict[int, Node] = {}
        stack = [root]
        while stack:
            unit = stack.pop()
            inner = nested[id(unit)] = _nested_units(rule, unit)
            for node in inner:
                holders[id(node)] = unit
            stack.extend(reversed(inner))
        return cls(rule, root, nested, holders)

    @property
    def units(self) -> tuple[Node, ...]:
        """
        The program and every unit, in source order, each before the units nested in it: a walk
        of the whole tree of units.
        """
        found: list[Node] = []
        stack = [self.root]
        while stack:
            unit = stack.pop()
            found.append(unit)
            stack.extend(reversed(self._nested[id(unit)]))
        return tuple(found)

    def knows(self, node: Node) -> bool:
        """
        Whether *node* is the program or a unit this tree lists.
        """
        return self._known.get(id(node)) is node

    def nested_in(self, unit: Node) -> tuple[Node, ...]:
        """
        The units nested in *unit*, the program or a unit this tree lists, in source order.
        """
        return self._nested[id(unit)]

    def holding(self, unit: Node) -> Node | None:
        """
        The unit *unit*, one this tree lists, is nested in, or `None` for the program.
        """
        return self._holders.get(id(unit))

    def same_as(self, other: UnitTree) -> bool:
        """
        Whether *other* lists the same units under the same rule, in the same order and with the
        same units nested in each.
        """
        listed = self.units
        listing = other.units
        if self.rule is not other.rule or len(listed) != len(listing):
            return False
        if any(a is not b for a, b in zip(listed, listing)):
            return False
        for unit in listed:
            mine = self.nested_in(unit)
            theirs = other.nested_in(unit)
            if len(mine) != len(theirs) or any(a is not b for a, b in zip(mine, theirs)):
                return False
        return True


class UnitUpdate(NamedTuple):
    """
    What edits since an epoch changed in the units of a tree (`reached_units`). *units* is the
    `UnitTree` of the tree at that epoch, which now lists the units of the tree as it stands;
    *reached* holds the units the earlier tree listed that an edit reached, *new* the units it did
    not list, and *dropped* the units it listed that the tree no longer holds; *relisted* holds,
    for every unit that listed its nested units again, the units it listed before. Each comes in
    the order the search meets them, which is that of the tree but where code moved in from
    elsewhere is searched in turn.
    """
    units: UnitTree
    reached: tuple[Node, ...]
    new: tuple[Node, ...]
    dropped: tuple[Node, ...]
    relisted: dict[Node, tuple[Node, ...]]


def reached_units(units: UnitTree, since: int) -> UnitUpdate:
    """
    Make *units*, which lists the units of a tree as it stood at the epoch *since*, list them as the
    tree now stands, and answer what changed (`UnitUpdate`).

    An edit is found through its mark (`refinery.lib.scripts.edited_since`) at the node whose field
    it wrote, its site. It reaches the unit covering the site (`covering_unit`), and where the site
    is a unit root, that unit too, as the mark does not tell which part of the site it wrote. It can
    change which units are nested in the nearest unit above the site, and in the site where that is
    a unit root: these list their nested units again, and so does every unit *units* does not list.
    A unit that stood elsewhere is nested where such a listing meets it. Building a node is no edit,
    so a node built around edited code carries no mark of the edit, and the search from the root
    does not reach the edit through it; a unit *units* lists that a new listing meets and that is
    marked as edited below since the epoch is searched in turn. A unit that a listing no longer
    holds and none holds now is dropped, with the units nested in it that no listing holds
    elsewhere. A climb from a site ends where a climb from another site passed, so many edits in
    one unit cost the paths to them once, and only the units that list again are listed.
    """
    rule = units.rule
    known = units._known
    nested = units._nested
    holders = units._holders
    reached: dict[int, Node] = {}
    relisting: set[int] = set()
    pending: deque[Node] = deque()
    sites: set[int] = set()
    covering: dict[int, Node] = {}
    above: dict[int, Node] = {}

    def holds_a_unit(holder: Node, part: Node) -> bool:
        return rule.is_unit(holder)

    def relist(unit: Node) -> None:
        if id(unit) not in relisting:
            relisting.add(id(unit))
            pending.append(unit)

    def note(start: Node) -> None:
        for site in edited_since(start, since):
            if id(site) in sites:
                continue
            sites.add(id(site))
            unit = _climb(site, rule.covers, covering)
            reached.setdefault(id(unit), unit)
            if rule.is_unit(site):
                reached.setdefault(id(site), site)
                relist(site)
            relist(_climb(site, holds_a_unit, above))

    note(units.root)
    new: list[Node] = []
    made: set[int] = set()
    relisted: dict[Node, tuple[Node, ...]] = {}
    cut: list[tuple[Node, Node]] = []
    while pending:
        unit = pending.popleft()
        if known.get(id(unit)) is not unit or id(unit) in made:
            continue
        before = relisted[unit] = nested[id(unit)]
        stack: list[Node] = [unit]
        while stack:
            lister = stack.pop()
            inner = nested[id(lister)] = _nested_units(rule, lister)
            for node in inner:
                if known.get(id(node)) is not node:
                    known[id(node)] = node
                    made.add(id(node))
                    new.append(node)
                    stack.append(node)
                elif id(node) not in made and tree_version(node) > since:
                    note(node)
                holders[id(node)] = lister
        listed = {id(node) for node in nested[id(unit)]}
        cut.extend((node, unit) for node in before if id(node) not in listed)
    dropped: list[Node] = []
    while cut:
        unit, holder = cut.pop()
        if holders.get(id(unit)) is not holder:
            continue
        dropped.append(unit)
        del known[id(unit)]
        del holders[id(unit)]
        relisted.pop(unit, None)
        cut.extend((node, unit) for node in nested.pop(id(unit)))
    return UnitUpdate(
        units,
        tuple(unit for key, unit in reached.items() if key not in made and known.get(key) is unit),
        tuple(unit for unit in new if known.get(id(unit)) is unit),
        tuple(unit for unit in dropped if id(unit) not in made),
        relisted,
    )
