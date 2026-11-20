"""
The check the test suite installs over every syntax tree: a field of a node that a program holds is
written only by the shared edit functions of `refinery.lib.scripts`, which mark every edit for the
models kept across it. A write from anywhere else raises where it is made.
"""
from __future__ import annotations

import dataclasses
import os
import sys

from refinery.lib import scripts
from refinery.lib.scripts import Node, _held_by_a_program


class TreeWrittenDirectly(AssertionError):
    pass


_EDIT_FUNCTIONS = os.path.normcase(os.path.abspath(scripts.__file__))

_FIELDS: dict[type, frozenset[str]] = {}


def _fields(cls: type) -> frozenset[str]:
    try:
        return _FIELDS[cls]
    except KeyError:
        names = _FIELDS[cls] = frozenset(f.name for f in dataclasses.fields(cls)) - {'parent'}
        return names


def install() -> None:
    write = Node.__setattr__

    def checked(node: Node, name: str, value: object) -> None:
        if (
            '_edited_here' in node.__dict__
            and name in _fields(type(node))
            and _held_by_a_program(node)
            and os.path.normcase(os.path.abspath(sys._getframe(1).f_code.co_filename)) != _EDIT_FUNCTIONS
        ):
            raise TreeWrittenDirectly(F'{type(node).__name__}.{name} was written outside the edit functions')
        write(node, name, value)

    Node.__setattr__ = checked
