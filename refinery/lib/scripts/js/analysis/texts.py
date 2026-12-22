"""
The code a call that runs code builds from the texts it is handed, as the language builds it: a
text handed to `eval` or to a timer is a program of its own, and the texts handed to the constructor
of a function are the parameters and the body of one function (`built_function_source`). What the
code spells is read off the program the parser makes of that source (`read_code`).
"""
from __future__ import annotations

from collections import OrderedDict
from typing import Generic, Hashable, Iterable, NamedTuple, TypeVar

from refinery.lib.scripts import Node, spells_its_source
from refinery.lib.scripts.js.analysis.environment import GLOBAL_OBJECT_ALIASES
from refinery.lib.scripts.js.keys import UNHELD, expression_key, key_is, key_may_be
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsAssignmentExpression,
    JsBlockStatement,
    JsCallExpression,
    JsClassDeclaration,
    JsClassExpression,
    JsConditionalExpression,
    JsExpressionStatement,
    JsFunctionExpression,
    JsIdentifier,
    JsLogicalExpression,
    JsMemberExpression,
    JsMethodDefinition,
    JsParenthesizedExpression,
    JsReturnStatement,
    JsSequenceExpression,
    JsStringLiteral,
    JsTemplateLiteral,
    JsThisExpression,
    JsUnaryExpression,
    JsUpdateExpression,
    names_a_property,
    strip_parens,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.utf16 import from_code_units

FUNCTION_KINDS = ('function', 'function*', 'async function', 'async function*')
"""
The kinds of function a constructor builds: `Function` builds the first, and the constructors of
generator, async and async generator functions, which the `constructor` of such a function is,
build the others.
"""

HELD_SOURCE_UNITS = 1 << 24
"""
The most code units of source whose readings one record holds (`HeldBySource`): a payload of
megabytes is held as long as it is read, and dropped once others take its place.
"""


def built_function_source(parameters: Iterable[str], body: str, kind: str = 'function') -> str:
    """
    The source the language parses for a function of *kind* built from the texts *parameters* and
    *body*: the parameters joined by commas, and the parameters and the body each closed by a line
    feed, so a line comment in either ends there. The function is written without a name, as it
    binds none in its own scope.
    """
    return F'({kind} ({",".join(parameters)}\n) {{\n{body}\n}})'


_Held = TypeVar('_Held')


class HeldBySource(Generic[_Held]):
    """
    What was found last for each of some sources, each kept under the source and whatever else
    decided it, held while the sources together hold at most `HELD_SOURCE_UNITS` code units, the
    one asked about longest ago dropped first.
    """

    def __init__(self):
        self._held: OrderedDict[tuple[str, Hashable], _Held] = OrderedDict()
        self._units = 0

    def get(self, source: str, decided_by: Hashable) -> tuple[bool, _Held | None]:
        """
        Whether something is held for *source* decided by *decided_by*, and what.
        """
        held = self._held
        if (key := (source, decided_by)) not in held:
            return False, None
        held.move_to_end(key)
        return True, held[key]

    def put(self, source: str, decided_by: Hashable, found: _Held) -> None:
        """
        Hold *found* for *source* decided by *decided_by*.
        """
        held = self._held
        if (key := (source, decided_by)) in held:
            return
        held[key] = found
        self._units += len(source)
        while self._units > HELD_SOURCE_UNITS and len(held) > 1:
            (dropped, _), _ = held.popitem(last=False)
            self._units -= len(dropped)


class CodeReading(NamedTuple):
    """
    What the program a source is spells (`read_code`): every name it may read or write by
    (*names*); whether it leaves code behind that may run after it (*leaves_code*); and whether it
    may reach the global object under a key it does not spell (*escapes*).
    """
    names: frozenset[str]
    leaves_code: bool
    escapes: bool


_held_readings: HeldBySource[CodeReading | None] = HeldBySource()

_LEAVING_CODE = FUNCTION_NODES + (JsClassExpression, JsClassDeclaration, JsMethodDefinition)
"""
The nodes of code that leave code behind: functions, methods and accessors, and classes.
"""


def read_code(source: str, function: bool = False, nested: bool = False) -> CodeReading | None:
    """
    What the program the source *source*, a string in code units, is spells, or `None` where the
    parser does not read the whole of the source (`refinery.lib.scripts.spells_its_source`): the
    language may read a text this parser does not. Where *function* says so, the source is a
    function a constructor builds (`built_function_source`), whose body is the code that runs.
    Where *nested* says so, the source is a string inside such code, whose value goes to that code.

    Its names are every identifier, those it binds itself and the names of properties among them,
    and every string it spells, as the key `this["k"]` names `k`, with the names of the code each
    such string is where the parser reads it, as code built from a string inside the text reads
    them. It leaves code behind where it holds a function, a method, an accessor or a class, or a
    string that is such code: what it builds may run after the program itself ran.

    It escapes where it may reach the global object under a key it does not spell
    (`_reaches_the_global_object`): through a `this`, a spelling of the global object
    (`GLOBAL_OBJECT_ALIASES`) or a key yielding it (`_KEYS_OF_THE_GLOBAL_OBJECT`), anywhere but as
    the object of a key it reads that is no such key, as the operand of `typeof`, as a value no one
    uses, or as the value the code hands back to the file: the value of a statement of a program, or
    what the body of a function returns, which a nested source hands to no file. The `this` of a
    function built from text is the global object where it is called without a receiver, so
    `this[n]`, `for (p in this)` and `Reflect.get(this, n)` may name any global, `this.k = v`
    may replace the global `k`, and `this.valueOf()[n]` may name any global, as may a string such
    code is.
    """
    held, reading = _held_readings.get(source, (function, nested))
    if held:
        return reading
    try:
        parsed = JsParser(from_code_units(source)).parse()
    except Exception:
        reading = None
    else:
        reading = _read_parsed(parsed, function, nested) if spells_its_source(parsed) else None
    _held_readings.put(source, (function, nested), reading)
    return reading


def _body_of(parsed: Node, function: bool) -> Node | None:
    """
    The node whose statements are the code that runs: the program, or the body of the function the
    program is where *function* says so.
    """
    if not function:
        return parsed
    statements = getattr(parsed, 'body', None) or []
    if len(statements) != 1 or not isinstance(statement := statements[0], JsExpressionStatement):
        return None
    if not isinstance(built := strip_parens(statement.expression), JsFunctionExpression):
        return None
    return built.body if isinstance(built.body, JsBlockStatement) else None


def _handed_back(node: Node, body: Node | None) -> bool:
    """
    Whether the value of *node* is the value the code whose statements stand in *body* hands back:
    the value of one of its statements, or what one of them returns.
    """
    child, parent = node, node.parent
    while parent is not None:
        if isinstance(parent, JsConditionalExpression):
            if child is parent.test:
                return False
        elif isinstance(parent, JsSequenceExpression):
            if child is not parent.expressions[-1]:
                return False
        elif isinstance(parent, (JsReturnStatement, JsExpressionStatement)):
            return parent.parent is body
        elif not isinstance(parent, (JsParenthesizedExpression, JsLogicalExpression)):
            return False
        child, parent = parent, parent.parent
    return False


_KEYS_OF_THE_GLOBAL_OBJECT = GLOBAL_OBJECT_ALIASES | frozenset({'defaultView'})
"""
The keys under which a value may hand out the global object: a spelling of the object, read off
the object itself, and the `defaultView` of a document.
"""


def _outermost(node: Node) -> Node:
    """
    The node *node* stands for once its parentheses are read through.
    """
    while isinstance(parent := node.parent, JsParenthesizedExpression):
        node = parent
    return node


def _written(member: JsMemberExpression) -> bool:
    """
    Whether the access *member* is stored into, updated or deleted.
    """
    node = _outermost(member)
    parent = node.parent
    if isinstance(parent, JsAssignmentExpression):
        return parent.left is node
    if isinstance(parent, JsUpdateExpression):
        return True
    return isinstance(parent, JsUnaryExpression) and parent.operator == 'delete'


def _reaches_the_global_object(node: Node, body: Node | None, root: Node) -> bool:
    """
    Whether *node*, which may be the global object, may reach it under a key the code does not
    spell (`read_code`), where *body* holds the statements whose values the code hands back to the
    file, `None` where it hands none, and *root* is the program. Where *node* is the object of a
    key, it does where the key may yield the object again, where the access is written, and where
    the access is called and what the call answers reaches it in turn: a method of the object may
    answer the object. The value of a statement below the top of the program goes nowhere.
    """
    node = _outermost(node)
    parent = node.parent
    if isinstance(parent, JsMemberExpression) and parent.object is node:
        if key_may_be(parent, _KEYS_OF_THE_GLOBAL_OBJECT) or _written(parent):
            return True
        called = _outermost(parent)
        if isinstance(call := called.parent, JsCallExpression) and call.callee is called:
            return _reaches_the_global_object(call, body, root)
        return False
    if isinstance(parent, JsUnaryExpression) and parent.operator == 'typeof':
        return False
    if isinstance(parent, JsExpressionStatement) and parent.parent is not root:
        return False
    return body is None or not _handed_back(node, body)


def _read_parsed(parsed: Node, function: bool, nested: bool) -> CodeReading:
    names: set[str] = set()
    leaves_code = False
    body = None if nested else _body_of(parsed, function)
    escapes = function and not nested and body is None
    for node in parsed.walk():
        if isinstance(node, JsIdentifier):
            names.add(node.name)
            if (
                not escapes
                and node.name in GLOBAL_OBJECT_ALIASES
                and not names_a_property(node)
                and _reaches_the_global_object(node, body, parsed)
            ):
                escapes = True
        elif isinstance(node, JsThisExpression):
            escapes = escapes or _reaches_the_global_object(node, body, parsed)
        elif isinstance(node, JsMemberExpression):
            escapes = escapes or (
                key_is(node, _KEYS_OF_THE_GLOBAL_OBJECT, UNHELD) and _reaches_the_global_object(node, body, parsed)
            )
        elif isinstance(node, _LEAVING_CODE):
            leaves_code = True
        elif isinstance(node, (JsStringLiteral, JsTemplateLiteral)) and (text := expression_key(node)) is not None:
            names.add(text)
            if text and (inner := read_code(text, nested=True)) is not None:
                names.update(inner.names)
                leaves_code = leaves_code or inner.leaves_code
                escapes = escapes or inner.escapes
    return CodeReading(frozenset(names), leaves_code, escapes)
