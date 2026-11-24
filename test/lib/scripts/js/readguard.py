"""
The check the test suite makes of the units of the JavaScript analyses: while a unit is computed, a
read of a list of a binding, or of a node outside the unit, raises where it is made, unless it
happens inside a read path (`refinery.lib.scripts.js.analysis.reads.read_path`), while `checking`
holds. The units checked are the runs an effect model scans, the units whose writes the write scan
reads, and the units the semantic model judges a hand-over of the global object in, reads the parts
of the facts of the whole program off, reads the parts of the facts its answers about reflection,
dispatch, constructors and loads of code read off, and records the references through member
accesses on the global object of.
"""
from __future__ import annotations

import contextlib
import functools
import sys
import typing
import weakref

from typing import Generator, Iterable

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.units import covering_unit
from refinery.lib.scripts.js.analysis import intrinsics
from refinery.lib.scripts.js.analysis.effects import EffectModel
from refinery.lib.scripts.js.analysis.evaluation import walk_run
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.pieces import Piece, Region
from refinery.lib.scripts.js.analysis.reads import read_paths
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS


class UnitReadRefused(AssertionError):
    pass


LISTS = frozenset({
    'declarations',
    'reads',
    'writes',
    'dynamic_refs',
    'indefinite_writes',
    'stored_elsewhere',
    'copies_made',
    'copies_received',
})

_units: list[set[int]] = []
_inside = [0]
checking = [True]
_restore: list[typing.Callable[[], None]] = []


def _read_by() -> str:
    frame = sys._getframe(3)
    names = []
    while frame is not None and len(names) < 6:
        if 'refinery' in frame.f_code.co_filename and 'test' not in frame.f_code.co_filename:
            names.append(frame.f_code.co_qualname)
        frame = frame.f_back
    return ' < '.join(names)


def refuse(read: str) -> None:
    """
    Raise for *read*, made by a unit outside itself and outside a read path.
    """
    raise UnitReadRefused(F'{read}, read by {_read_by()}')


def _enter() -> None:
    node_saved = Node.__dict__.get('__getattribute__')
    binding_saved = Binding.__dict__.get('__getattribute__')
    node_read = Node.__getattribute__
    binding_read = Binding.__getattribute__

    def node_get(self, name: str):
        if name[0] != '_' and not _inside[0] and id(self) not in _units[-1]:
            refuse(F'{type(self).__name__}.{name} outside the unit')
        return node_read(self, name)

    def binding_get(self, name: str):
        if name in LISTS and not _inside[0]:
            refuse(F'the {name} of a binding')
        return binding_read(self, name)

    setattr(Node, '__getattribute__', node_get)
    setattr(Binding, '__getattribute__', binding_get)

    def leave() -> None:
        for kind, saved in ((Node, node_saved), (Binding, binding_saved)):
            if saved is None:
                delattr(kind, '__getattribute__')
            else:
                setattr(kind, '__getattribute__', saved)
    _restore.append(leave)


def computing(nodes: Iterable[Node]) -> contextlib.AbstractContextManager[None]:
    """
    Check every read made in the block as made by the computation of a unit whose code is *nodes*.
    """
    return _computing({id(node) for node in nodes})


@contextlib.contextmanager
def _computing(allowed: set[int]) -> Generator[None, None, None]:
    if not _units:
        _enter()
    _units.append(allowed)
    try:
        yield
    finally:
        _units.pop()
        if not _units:
            _restore.pop()()


def _run_of(owner: Node) -> list[Node]:
    return [owner, *walk_run(owner)]


_PIECE_NODES: weakref.WeakKeyDictionary[Piece, set[int]] = weakref.WeakKeyDictionary()


def _unit_of(model: SemanticModel, node: Node) -> set[int]:
    unit = node if node in model.pieces else covering_unit(MODEL_UNITS, node)
    if unit is model.root:
        unit = node
    piece = model.pieces[unit]
    nodes = _PIECE_NODES.get(piece)
    if nodes is None:
        nodes = _PIECE_NODES[piece] = {id(unit), *(id(item) for item in piece.walk if not isinstance(item, Region))}
    return nodes


@contextlib.contextmanager
def guarding() -> Generator[None, None, None]:
    """
    Check the units of the analyses for the length of the block.
    """
    restore = install()
    before = checking[0]
    checking[0] = True
    try:
        yield
    finally:
        checking[0] = before
        restore()


def _exempting(function: typing.Callable) -> typing.Callable:
    @functools.wraps(function)
    def read_path(*args, **kwargs):
        _inside[0] += 1
        try:
            return function(*args, **kwargs)
        finally:
            _inside[0] -= 1
    return read_path


def _owners(function: typing.Callable) -> Iterable[tuple[object, str, object]]:
    """
    Every place a module or a class of refinery holds *function* under a name: the holder, the name
    and what it holds there, which is *function* or a static method or property made of it.
    """
    for module in list(sys.modules.values()):
        name = getattr(module, '__name__', '')
        if not name.startswith('refinery.'):
            continue
        for key, value in list(vars(module).items()):
            if value is function:
                yield module, key, value
            elif isinstance(value, type) and value.__module__ == name:
                for attribute, held in list(vars(value).items()):
                    if (
                        held is function
                        or isinstance(held, staticmethod) and held.__func__ is function
                        or isinstance(held, property) and held.fget is function
                    ):
                        yield value, attribute, held


def _exempt_read_paths() -> typing.Callable[[], None]:
    """
    Replace every read path, where modules and classes hold it, by one that exempts what it reads,
    and return what puts the originals back.
    """
    replaced: list[tuple[object, str, object]] = []
    for function, _ in read_paths():
        wrapper = _exempting(function)
        for holder, name, held in list(_owners(function)):
            if isinstance(held, staticmethod):
                replacement = staticmethod(wrapper)
            elif isinstance(held, property):
                replacement = property(wrapper, held.fset, held.fdel, held.__doc__)
            else:
                replacement = wrapper
            setattr(holder, name, replacement)
            replaced.append((holder, name, held))

    def restore() -> None:
        for holder, name, held in reversed(replaced):
            setattr(holder, name, held)
    return restore


_INSTALLED = [False]


def install() -> typing.Callable[[], None]:
    """
    Check the units of the analyses from now on, and return what undoes it. Where they are checked
    already, nothing changes and nothing is undone.
    """
    if _INSTALLED[0]:
        return lambda: None
    _INSTALLED[0] = True
    restore_read_paths = _exempt_read_paths()
    scan = EffectModel._scan

    def scan_guarded(self, func, record_call=None):
        if not checking[0]:
            return scan(self, func, record_call)
        with computing(_run_of(func)):
            return scan(self, func, record_call)

    EffectModel._scan = scan_guarded
    written_part = intrinsics._written_part

    def written_part_guarded(model, aliases, reach, piece):
        if piece is None or not checking[0]:
            return written_part(model, aliases, reach, piece)
        with _computing(_unit_of(model, piece.unit)):
            return written_part(model, aliases, reach, piece)

    intrinsics._written_part = written_part_guarded
    hand_over_at = SemanticModel._hand_over_at

    def hand_over_at_guarded(self, node):
        if not checking[0]:
            return hand_over_at(self, node)
        with _computing(_unit_of(self, node)):
            return hand_over_at(self, node)

    SemanticModel._hand_over_at = hand_over_at_guarded
    layers_in = SemanticModel._layers_in
    facts_in = SemanticModel._facts_in
    member_uses_in = SemanticModel._member_uses_in

    def layers_in_guarded(self, piece):
        if not checking[0]:
            return layers_in(self, piece)
        with _computing(_unit_of(self, piece.unit)):
            return layers_in(self, piece)

    def facts_in_guarded(self, piece):
        if not checking[0]:
            return facts_in(self, piece)
        with _computing(_unit_of(self, piece.unit)):
            return facts_in(self, piece)

    def member_uses_in_guarded(self, piece):
        if not checking[0]:
            return member_uses_in(self, piece)
        with _computing(_unit_of(self, piece.unit)):
            return member_uses_in(self, piece)

    SemanticModel._layers_in = layers_in_guarded
    SemanticModel._facts_in = facts_in_guarded
    SemanticModel._member_uses_in = member_uses_in_guarded

    def restore() -> None:
        _INSTALLED[0] = False
        restore_read_paths()
        EffectModel._scan = scan
        intrinsics._written_part = written_part
        SemanticModel._hand_over_at = hand_over_at
        SemanticModel._layers_in = layers_in
        SemanticModel._facts_in = facts_in
        SemanticModel._member_uses_in = member_uses_in
    return restore
