"""
Passes that look at one unit of a program at a time, the units being those a language cuts its
programs into (`refinery.lib.scripts.analysis.units`).

The run of such a pass (`UnitTransformer.run`) is the pass's own: by default one sweep. A sweep
(`UnitTransformer.sweep`) asks which units are due now and looks at each of them
(`UnitTransformer.look_at_each`), every unit after the units nested in it and the units nested in
one unit in source order; a unit an earlier look of the sweep removed is not looked at. A pass that
walks (`UnitTransformer.walks`) looks at them in the order one walk of the whole program reaches
them instead, and its look at a unit looks at each due unit nested in it where the visit reaches
its root. A pass with work of its own before, between or after its sweeps writes its own run, and
one with work between asking which units are due and looking at them its own sweep. A pass may
also take the due units (`UnitTransformer.due`) and look at each of them in several stages, every
stage over all of them; each look is then a block the pass opens around its work on that unit
(`UnitTransformer.looking`).

The look the base class gives a visitor (`UnitTransformer.look`) visits the unit from its root and
stops at the root of every unit nested in it: a unit root is looked at whole by its own look and by
no other, so the look at a function visits its name, which the code around the function does not
read in it. The bound sits in the table the visitor dispatches from, at the kinds of node the root
of a nested unit can be (`refinery.lib.scripts.analysis.units.UnitRule`): it costs no call level
and no test at any other node, and a pass that dispatches through that table by itself keeps it.
The look at the program, whose own code is the list of its top-level statements, each a unit of its
own, is `UnitTransformer.look_at_program`, which does nothing unless the pass writes it.

A visitor may take the given look where none of its handlers hands something down to the handlers
of the code below it, and none leaves code below it unvisited on purpose: under looks, a nested unit
is looked at on its own, before the code around it, or, where the pass walks, inside the look at the
code around it but in a look of its own. A look may visit a program the pass parsed apart: the
pass sweeps that program as one its records keep no looks for, and the look goes on bounded as
before.

The records of a pass tell it which units are due (`Looks`), and give them to it before they run it;
without records, every sweep looks at every unit. A language starts the run of a unit pass in the
handler of its program; called on a node that is no program, a unit pass walks that node whole, as
any pass does.
"""
from __future__ import annotations

import contextlib
import enum

from typing import Callable, ClassVar, Iterable, Iterator, Protocol, Sequence

from refinery.lib.scripts import Node, Transformer, _replace_in_parent, attached_since, tree_version
from refinery.lib.scripts.analysis.units import UnitRule, UnitTree, UnitWalk

__all__ = [
    'Looks',
    'Reach',
    'UnitTransformer',
]


class Reach(enum.Flag):
    """
    What a look of a unit pass reads beyond the code of its unit: the units nested in it (*NESTED*),
    the units around it (*AROUND*), both, or neither. A pass reading the units nested in its unit
    may leave the units of some kinds to their own looks (`UnitTransformer.nested_stops`).
    """
    NESTED = enum.auto()
    AROUND = enum.auto()


class Looks(Protocol):
    """
    What the records of a unit pass give it for a run: the units due when a sweep starts, and the
    block in which the pass looks at one of them.
    """

    def due(self, program: Node) -> Sequence[Node]:
        """
        The units of *program* due now, in the order of looks (`UnitTransformer.sweep`): of a
        program the records keep no looks for, such as one the pass parsed apart, every unit.
        Asking about the program they keep looks for starts a sweep of it.
        """
        ...

    def looking(self, unit: Node) -> contextlib.AbstractContextManager[object]:
        """
        The block in which the pass looks at *unit*.
        """
        ...

    def still_due(self, unit: Node, renewing: bool) -> bool:
        """
        Whether the sweep looks at *unit* when its turn comes, a unit due or one a walk of the sweep
        passes through (`refinery.lib.scripts.analysis.units.UnitWalk`): a unit due only because
        its last look read the code of a unit due, or one passed through, is looked at only where
        an edit of the sweep changed its own code, or what that look read, or where the next
        decision of the pass reads other models than the sweep started with: *renewing* tells
        that the pass renews the models it holds before it (`UnitTransformer.renewal_pending`).
        """
        ...


class UnitTransformer(Transformer):
    """
    A pass that looks at one unit of a program at a time, under the unit rule of its language
    (*units*), declaring what a look reads beyond the code of its unit (*reach*). Where a look reads
    the units nested in its unit, *nested_stops* are the kinds of nested unit it leaves to their
    own looks: it reads the root of such a unit, as the code around the unit holds it, and nothing
    below the root, so a look reads a unit nested in its unit only where no root of such a kind
    stands between them. The records of the pass give it its looks (*looks*); a pass that has none
    looks at every unit. A pass that decides only in the looks at units of some kinds names them
    (*looks_at*), and its sweeps open no look at a unit of another kind; a pass that walks looks at
    every unit its walk reaches, and names none.

    A pass *walks* where a decision it makes in one unit may rest on what an edit it made in another
    unit showed it in the same run, as a pass holding its models across its edits renews them after
    such an edit: its sweep makes the looks in the order one walk of the whole program would make
    its decisions (`refinery.lib.scripts.analysis.units.UnitTree.in_walk_order`), and the look at a
    unit looks at each due unit nested in it where the visit reaches its root, after the code before
    it and before the code after it, each in its own block (`looking`), and passes through a unit
    that is not due on its way to one that is (`walk_reaches`). Where every unit is due, its run
    then makes the decisions of one walk of the whole program, in that order.
    """

    units: ClassVar[UnitRule]
    reach: ClassVar[Reach] = Reach(0)
    nested_stops: ClassVar[tuple[type[Node], ...]] = ()
    looks_at: ClassVar[tuple[type[Node], ...]] = ()
    walks: ClassVar[bool] = False

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if cls.walks and cls.looks_at:
            raise TypeError(F'{cls.__name__} walks and names the kinds of unit it looks at')

    def __init__(self):
        super().__init__()
        self.looks: Looks | None = None
        self._unit: Node | None = None
        self._looking_at: Node | None = None
        self._in_place: set[Node] = set()
        self._walk: UnitWalk | None = None
        self._swept: tuple[Node, int] | None = None
        for kind in self.units.nested_kinds:
            self._dispatch[kind] = self._bounded(getattr(self, F'visit_{kind.__name__}', self.generic_visit))

    @classmethod
    def in_its_order(cls, tree: UnitTree, due: Iterable[Node] | None = None) -> Sequence[Node]:
        """
        The units of *due*, units *tree* lists, or the program and every unit where *due* is not
        given, in the order a sweep of the pass looks at them: the order one walk of the whole
        program reaches them where the pass `walks`, with the way there
        (`refinery.lib.scripts.analysis.units.UnitWalk`), and every unit after the units nested in
        it otherwise.
        """
        if cls.walks:
            return tree.in_walk_order(due)
        return tree.in_look_order(due)

    def _bounded(self, handler: Callable[[Node], Node | None]) -> Callable[[Node], Node | None]:
        """
        The handler *handler* of a kind of node the root of a nested unit can be, which visits no
        such root but that of the unit looked at, and, where the pass walks, that of a unit the
        walk looks at where it reaches its root (`takes_its_turn`), there in a block of its own.
        """
        is_unit = self.units.is_unit

        def visit_unless_the_root_of_a_nested_unit(node: Node) -> Node | None:
            unit = self._unit
            if unit is None or node is unit or not is_unit(node):
                return handler(node)
            turn = self.takes_its_turn(node)
            if not turn:
                if turn is not None:
                    self.pass_through(node)
                return None
            self._unit = node
            try:
                with self.looking(node):
                    return handler(node)
            finally:
                self._unit = unit
        return visit_unless_the_root_of_a_nested_unit

    def run(self, program: Node) -> None:
        """
        The run of the pass on *program*: one sweep, unless the pass writes another run.
        """
        self.sweep(program)

    def sweep(self, program: Node) -> None:
        """
        Look at every unit of *program* that is due when the sweep starts (`due`), as
        `look_at_each` does.
        """
        self.look_at_each(program, self.due(program))

    def look_at_each(self, program: Node, due: Sequence[Node]) -> None:
        """
        Look at every unit of *due*, the units of *program* due in this sweep, in that order, each
        in its block (`looking`), where it is still due (`still_due`), but at none of a kind the
        pass does not look at (`looks_at`), at none an earlier look of the sweep removed, and, where
        the pass walks, at none an earlier look looked at where its visit reached the root
        (`walk_reaches`); the walk starts at the program. A sweep made inside a look, of a program
        the pass parsed apart, leaves the units the sweep around it has yet to look at as they were.
        """
        epoch = tree_version(program)
        around = self._in_place, self._walk, self._swept
        walks = self.walks
        looks_at = self.looks_at
        self._in_place = set(due) if walks else set()
        self._walk = due if walks and isinstance(due, UnitWalk) else None
        self._swept = (program, epoch)
        try:
            if walks:
                self.walk_reaches(program, program, epoch)
            for unit in due:
                if walks:
                    self.walk_reaches(program, unit, epoch)
                    continue
                if looks_at and not isinstance(unit, looks_at):
                    continue
                if tree_version(program) != epoch and not attached_since(unit, epoch):
                    continue
                if self.still_due(unit):
                    with self.looking(unit):
                        self.look(program, unit)
        finally:
            self._in_place, self._walk, self._swept = around

    def takes_its_turn(self, unit: Node) -> bool | None:
        """
        What a walk of the sweep does where it reaches the root of *unit*, once for each unit: it
        looks at a unit due that no look of the sweep looked at yet, and at a unit it would pass
        through, where either is still due (`still_due`), and answers `True`; it passes through
        such a unit otherwise (`pass_through`), and answers `False`. For any other unit, and for
        every unit where the pass does not walk, it answers `None`.
        """
        in_place = self._in_place
        if unit in in_place:
            in_place.discard(unit)
        elif (walk := self._walk) is None or unit not in walk.through:
            return None
        return self.still_due(unit)

    def walk_reaches(self, program: Node, unit: Node, epoch: int) -> bool:
        """
        Where a walk of *program* the pass makes reaches the root of *unit*, taken from a list of
        nodes made at the tree version *epoch*: look at it there in a block of its own, or pass
        through it, as its turn tells (`takes_its_turn`), unless an edit since *epoch* removed it.
        The look at the program reaches the root of none of its statements, so the walk goes on
        from the program to them as from a unit it passes through, whether it looks at it or not.
        Answers whether *unit* was a unit the walk of the sweep looks at or passes through.
        """
        in_place = self._in_place
        walk = self._walk
        if unit not in in_place and (walk is None or unit not in walk.through):
            return False
        if tree_version(program) != epoch and not attached_since(unit, epoch):
            return True
        if not self.takes_its_turn(unit):
            self.pass_through(unit)
            return True
        with self.looking(unit):
            self.look(program, unit)
        if unit is program:
            self.pass_through(unit)
        return True

    def pass_through(self, unit: Node) -> None:
        """
        Where the pass walks and its walk reaches the root of *unit* without looking at it, reach
        each unit nested in it that is due in the sweep or holds one, in the order of the walk
        (`refinery.lib.scripts.analysis.units.UnitWalk.leading_to`), as the look at *unit* would
        have where it reaches its root: a unit a walk reaches through units it does not look at is
        looked at after the code before them and before the code after them, as in a walk of the
        whole program.
        """
        walk = self._walk
        swept = self._swept
        if walk is None or swept is None:
            return
        program, epoch = swept
        for inner in walk.leading_to(unit):
            self.walk_reaches(program, inner, epoch)

    def code_of(self, unit: Node) -> Iterator[Node]:
        """
        The nodes of the code of *unit* down to the units nested in it: what a look at *unit* reads
        of the tree where its pass reads no unit nested in it. The roots of those units are no part
        of it. A pass that walks takes them in the order of the source
        (`refinery.lib.scripts.Node.walk_in_order_short_of`), the order its walk decides in, and
        any other in the order of `refinery.lib.scripts.Node.walk`.
        """
        rule = self.units
        is_unit = rule.is_unit
        kinds = rule.nested_kinds
        if not unit.is_program:
            yield from (unit.walk_in_order_short_of if self.walks else unit.walk_short_of)(kinds, is_unit)
            return
        yield unit
        children = unit.children()
        for child in (children if self.walks else reversed(children)):
            if not is_unit(child):
                yield from (child.walk_in_order_short_of if self.walks else child.walk_short_of)(kinds, is_unit)

    def due(self, program: Node) -> Sequence[Node]:
        """
        The units of *program* due now, in the order of looks (`in_its_order`): what the records
        tell, and every unit where there are none. Asking starts a sweep.
        """
        looks = self.looks
        if looks is None:
            return self.in_its_order(UnitTree.of(program, self.units))
        return looks.due(program)

    @contextlib.contextmanager
    def looking(self, unit: Node) -> Iterator[None]:
        """
        The block in which the pass looks at *unit*: every look at it, and all the work on it, of
        one sweep is made in such a block, the records' block where the pass has records, and
        *unit* is the unit looked at (`looking_at`) inside it.
        """
        around, self._looking_at = self._looking_at, unit
        try:
            looks = self.looks
            if looks is None:
                yield
            else:
                with looks.looking(unit):
                    yield
        finally:
            self._looking_at = around

    @property
    def looking_at(self) -> Node | None:
        """
        The unit whose look is in progress, the innermost where a look is made inside another
        (`looking`), and `None` outside every look.
        """
        return self._looking_at

    def still_due(self, unit: Node) -> bool:
        """
        Whether the sweep looks at *unit* when its turn comes, as the records tell
        (`Looks.still_due`); every unit where there are none.
        """
        looks = self.looks
        return looks is None or looks.still_due(unit, self.renewal_pending())

    def renewal_pending(self) -> bool:
        """
        Whether the next decision of the pass reads models it renews before it, other than the ones
        it decided on so far: a pass holding no models renews none.
        """
        return False

    def look(self, program: Node, unit: Node) -> None:
        """
        The look the base class gives a visitor at *unit* of *program*: a visit from the root of the
        unit, stopping at the root of every unit nested in it, and a node the visit returns in place
        of the root installed there. The look at the program is `look_at_program`.
        """
        if unit is program:
            self.look_at_program(program)
            return
        around, self._unit = self._unit, unit
        try:
            replacement = self.visit(unit)
        finally:
            self._unit = around
        if replacement is None:
            return
        if not _replace_in_parent(unit, replacement):
            raise RuntimeError(F'{type(self).__name__} replaced the root of a unit its tree no longer holds')
        self.mark_changed()

    def look_at_program(self, program: Node) -> None:
        """
        The look at *program*, whose own code is the list of its top-level statements, each a unit
        of its own: nothing, unless the pass writes it.
        """
