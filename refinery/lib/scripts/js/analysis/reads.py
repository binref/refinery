"""
The ways in which the computation of one unit of a JavaScript analysis reads what lies outside
the unit. An analysis that computes its result unit by unit, such as the effect summary of one
run, reads the code of the unit itself, and everything else only through a function declared as a
read path (`read_path`), under the kind of fact it reads (`ReadKind`). What a result read outside
its unit is what a result kept across edits depends on there, so every such read has a kind that
says when the result has to be computed again.

The declaration costs nothing when the analysis runs. The test suite refuses, while a unit is
computed, every read of the lists of a binding and of a node outside the unit that does not happen
inside a read path.
"""
from __future__ import annotations

import enum

from typing import Callable, TypeVar

__all__ = [
    'ReadKind',
    'read_path',
    'read_paths',
]

_Function = TypeVar('_Function', bound=Callable)


class ReadKind(enum.Enum):
    """
    The kinds of fact a unit reads outside itself.
    """
    RESOLUTION = 'resolution'
    """
    What a binding is: its kind, its scope and its flags, whether it is a rest parameter, whether
    it is read at all and how.
    """
    VALUES = 'values'
    """
    The values a binding may hold: its declarations, its writes and what they store, its indefinite
    writes and dynamic references, the copies Annex B makes of it, and the values these give.
    """
    OWNED = 'owned'
    """
    How the references of a binding use it, wherever they stand: whether each keeps a container
    inside, writes a species key, or is a call by name, and what kind of value it holds.
    """
    CALLEE = 'callee'
    """
    The body of a function a call reaches, read where the unit follows the call into it.
    """
    CALLS = 'calls'
    """
    The calls of a function whose parameters or return the unit follows.
    """
    PROGRAM = 'program'
    """
    A fact about the whole program, by its name.
    """
    VERSION = 'version'
    """
    The answer of a model built for every version of the tree.
    """
    MAINTAINED = 'maintained'
    """
    A fact kept about a run from the units nested in it: whether a function made in it may run
    elsewhere.
    """
    STANDING = 'standing'
    """
    A fact about the code around the unit, such as whether it is strict.
    """


_READ_PATHS: list[tuple[Callable, ReadKind]] = []


def read_path(kind: ReadKind) -> Callable[[_Function], _Function]:
    """
    Declare the decorated function a read path for facts of *kind*: what it reads while a unit is
    computed is read by that unit as a fact of that kind. The function is returned as it is.
    """
    def declare(function: _Function) -> _Function:
        _READ_PATHS.append((function, kind))
        return function
    return declare


def read_paths() -> tuple[tuple[Callable, ReadKind], ...]:
    """
    Every function declared a read path, with the kind of fact it reads.
    """
    return tuple(_READ_PATHS)
