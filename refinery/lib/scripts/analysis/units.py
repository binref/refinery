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
lists the units of the tree as it now stands.
"""
from __future__ import annotations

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


def covering_unit(rule: UnitRule, node: Node) -> Node:
    """
    The root of the unit that covers *node* under *rule*: the nearest node above it that covers the
    part holding *node*, or the root of the tree.
    """
    return _climb(node, rule.covers, {})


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
    them holds. `units` lists the program and every unit in source order, each before the units
    nested in it. The tree holds every node it lists, so no other node takes the identity of one.
    """

    def __init__(
        self,
        rule: UnitRule,
        root: Node,
        nested: dict[int, tuple[Node, ...]],
        units: tuple[Node, ...],
    ):
        self.rule = rule
        self.root = root
        self.units = units
        self._nested = nested
        self._known = {id(unit): unit for unit in units}

    @classmethod
    def of(cls, root: Node, rule: UnitRule) -> UnitTree:
        """
        The units of the tree at *root* under *rule*.
        """
        nested: dict[int, tuple[Node, ...]] = {}
        units: list[Node] = []
        stack = [root]
        while stack:
            unit = stack.pop()
            units.append(unit)
            inner = nested[id(unit)] = _nested_units(rule, unit)
            stack.extend(reversed(inner))
        return cls(rule, root, nested, tuple(units))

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

    def same_as(self, other: UnitTree) -> bool:
        """
        Whether *other* lists the same units under the same rule, in the same order and with the
        same units nested in each.
        """
        if self.rule is not other.rule or len(self.units) != len(other.units):
            return False
        if any(a is not b for a, b in zip(self.units, other.units)):
            return False
        for unit in self.units:
            mine = self.nested_in(unit)
            theirs = other.nested_in(unit)
            if len(mine) != len(theirs) or any(a is not b for a, b in zip(mine, theirs)):
                return False
        return True


class UnitUpdate(NamedTuple):
    """
    The units of a tree after its edits since an epoch, against the `UnitTree` of the tree at that
    epoch. *units* lists them as the tree now stands; *reached* holds the units of the earlier tree
    that an edit reached, *new* the units the earlier tree does not list, and *dropped* the units it
    lists that *units* does not. Each comes in the order of the tree listing it.
    """
    units: UnitTree
    reached: tuple[Node, ...]
    new: tuple[Node, ...]
    dropped: tuple[Node, ...]


def reached_units(units: UnitTree, since: int) -> UnitUpdate:
    """
    The units of the tree of *units* as it now stands, where *units* lists them as the tree stood at
    the epoch *since*, and the units an edit since then reached.

    An edit is found through its mark (`refinery.lib.scripts.edited_since`) at the node whose field
    it wrote, its site. It reaches the unit covering the site (`covering_unit`), and where the site
    is a unit root, that unit too, as the mark does not tell which part of the site it wrote. It can
    change which units are nested in the nearest unit above the site, and in the site where that is
    a unit root: these list their nested units again, and so does every unit *units* does not list.
    A unit that stood elsewhere is nested where such a listing meets it. Building a node is no edit,
    so a node built around edited code carries no mark of the edit, and the search from the root
    does not reach the edit through it; a unit *units* lists that a new listing meets and that is
    marked as edited below since the epoch is searched in turn. The units no listing reaches are
    dropped. A climb from a site ends where a climb from another site passed, so many edits in one
    unit cost the paths to them once.
    """
    rule = units.rule
    root = units.root
    reached: set[int] = set()
    relisted: set[int] = set()
    sites: set[int] = set()
    covering: dict[int, Node] = {}
    above: dict[int, Node] = {}

    def holds_a_unit(holder: Node, part: Node) -> bool:
        return rule.is_unit(holder)

    def note(start: Node) -> None:
        for site in edited_since(start, since):
            if id(site) in sites:
                continue
            sites.add(id(site))
            reached.add(id(_climb(site, rule.covers, covering)))
            if rule.is_unit(site):
                reached.add(id(site))
                relisted.add(id(site))
            relisted.add(id(_climb(site, holds_a_unit, above)))

    note(root)
    nested: dict[int, tuple[Node, ...]] = {}
    order: list[Node] = []
    stack: list[Node] = [root]
    while stack:
        unit = stack.pop()
        order.append(unit)
        if id(unit) in relisted or not units.knows(unit):
            inner = _nested_units(rule, unit)
            for node in inner:
                if units.knows(node) and tree_version(node) > since:
                    note(node)
        else:
            inner = units.nested_in(unit)
        nested[id(unit)] = inner
        stack.extend(reversed(inner))
    tree = UnitTree(rule, root, nested, tuple(order))
    return UnitUpdate(
        tree,
        tuple(unit for unit in order if id(unit) in reached and units.knows(unit)),
        tuple(unit for unit in order if not units.knows(unit)),
        tuple(unit for unit in units.units if not tree.knows(unit)),
    )
