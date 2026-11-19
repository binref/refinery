from __future__ import annotations

import inspect

from refinery.lib.scripts import Node

_BOOKKEEPING = frozenset(('_child_cache', '_edited_here', '_edited_below'))


def _held(value) -> object:
    if isinstance(value, Node):
        return ('node', id(value))
    if isinstance(value, list):
        return ('list', id(value), tuple(_held(item) for item in value))
    if isinstance(value, tuple):
        return ('tuple', tuple(_held(item) for item in value))
    return ('value', value)


def tree_state(root: Node) -> dict[int, tuple]:
    state: dict[int, tuple] = {}
    for node in root.walk():
        fields = tuple((name, _held(value)) for name, value in vars(node).items() if name not in _BOOKKEEPING)
        state[id(node)] = (node, id(node.parent), fields)
    return state


def a_program(text: str, indent: int = 0, tablen: int = 2) -> str:
    code = inspect.cleandoc(text)
    if indent > 0:
        padding = indent * tablen * ' '
        code = ''.join(
            F'{padding}{line}' for line in code.splitlines(True)
        )
    return F'{code}\n'


def on_separate_lines(*texts: str) -> str:
    return '\n'.join(texts)
