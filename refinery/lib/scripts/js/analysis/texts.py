"""
The code a call that runs code builds from the texts it is handed, as the language builds it: a
text handed to `eval` or to a timer is a program of its own, and the texts handed to the constructor
of a function are the parameters and the body of one function (`built_function_source`). What the
code spells is read off the program the parser makes of that source (`read_code`).
"""
from __future__ import annotations

from collections import OrderedDict
from typing import Iterable, NamedTuple

from refinery.lib.scripts import Node, spells_its_source
from refinery.lib.scripts.js.keys import expression_key
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsClassDeclaration,
    JsClassExpression,
    JsIdentifier,
    JsMethodDefinition,
    JsStringLiteral,
    JsTemplateLiteral,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.utf16 import from_code_units

FUNCTION_KINDS = ('function', 'function*', 'async function', 'async function*')
"""
The kinds of function a constructor builds: `Function` builds the first, and the constructors of
generator, async and async generator functions, which the `constructor` of such a function is,
build the others.
"""

_HELD_SOURCE_UNITS = 1 << 24
"""
The most code units of source whose readings are held (`read_code`): a payload of megabytes is
held as long as it is read, and dropped once others take its place.
"""


def built_function_source(parameters: Iterable[str], body: str, kind: str = 'function') -> str:
    """
    The source the language parses for a function of *kind* built from the texts *parameters* and
    *body*: the parameters joined by commas, and the parameters and the body each closed by a line
    feed, so a line comment in either ends there. The function is written without a name, as it
    binds none in its own scope.
    """
    return F'({kind} ({",".join(parameters)}\n) {{\n{body}\n}})'


class _HeldReadings:
    """
    The readings of the sources read last (`read_code`), held while the sources together hold at
    most `_HELD_SOURCE_UNITS` code units, the one read longest ago dropped first.
    """

    def __init__(self):
        self._held: OrderedDict[str, CodeReading | None] = OrderedDict()
        self._units = 0

    def get(self, source: str) -> tuple[bool, CodeReading | None]:
        held = self._held
        if source not in held:
            return False, None
        held.move_to_end(source)
        return True, held[source]

    def put(self, source: str, reading: CodeReading | None) -> None:
        held = self._held
        if source in held:
            return
        held[source] = reading
        self._units += len(source)
        while self._units > _HELD_SOURCE_UNITS and len(held) > 1:
            dropped, _ = held.popitem(last=False)
            self._units -= len(dropped)


_held_readings = _HeldReadings()

_LEAVING_CODE = FUNCTION_NODES + (JsClassExpression, JsClassDeclaration, JsMethodDefinition)
"""
The nodes of code that leave code behind: functions, methods and accessors, and classes.
"""


class CodeReading(NamedTuple):
    """
    What the program a source is spells (`read_code`): every name it may read or write by
    (*names*), and whether it leaves code behind that may run after it (*leaves_code*).
    """
    names: frozenset[str]
    leaves_code: bool


def read_code(source: str) -> CodeReading | None:
    """
    What the program the source *source*, a string in code units, is spells, or `None` where the
    parser does not read the whole of the source (`refinery.lib.scripts.spells_its_source`): the
    language may read a text this parser does not.

    Its names are every identifier, those it binds itself and the names of properties among them,
    and every string it spells, as the key `this["k"]` names `k`, with the names of the code each
    such string is where the parser reads it, as code built from a string inside the text reads
    them. It leaves code behind where it holds a function, a method, an accessor or a class, or a
    string that is such code: what it builds may run after the program itself ran.
    """
    held, reading = _held_readings.get(source)
    if held:
        return reading
    try:
        parsed = JsParser(from_code_units(source)).parse()
    except Exception:
        reading = None
    else:
        reading = _read_parsed(parsed) if spells_its_source(parsed) else None
    _held_readings.put(source, reading)
    return reading


def _read_parsed(parsed: Node) -> CodeReading:
    names: set[str] = set()
    leaves_code = False
    for node in parsed.walk():
        if isinstance(node, JsIdentifier):
            names.add(node.name)
        elif isinstance(node, _LEAVING_CODE):
            leaves_code = True
        elif isinstance(node, (JsStringLiteral, JsTemplateLiteral)) and (text := expression_key(node)) is not None:
            names.add(text)
            if text and (nested := read_code(text)) is not None:
                names.update(nested.names)
                leaves_code = leaves_code or nested.leaves_code
    return CodeReading(frozenset(names), leaves_code)
