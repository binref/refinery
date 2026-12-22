"""
A seeded generator of edits to small JavaScript programs, the input of the test that compares every
analysis a cache keeps across an edit with one built from scratch. A program is made from the
statement templates of one `Vocabulary`. Each step of a run makes one edit the way a pass makes it,
through the shared edit functions of `refinery.lib.scripts`, and reads the cache in one of the ways
a run reads it. The programs are parsed and analysed and never run.

A vocabulary is never changed once a test reads it, since the programs of its seeds would change
with it: a new shape makes a new vocabulary with seeds of its own.
"""
from __future__ import annotations

import enum
import random

from dataclasses import dataclass, field
from typing import Callable

from refinery.lib.scripts import (
    Node,
    _replace_in_parent,
    set_child,
    set_child_list,
    set_value,
)
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.effects import EffectModel
from refinery.lib.scripts.js.analysis.evaluation import owns_a_run, walk_run
from refinery.lib.scripts.js.analysis.intrinsics import SpeculationRefuted
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.records import ReferenceTest
from refinery.lib.scripts.js.analysis.summaries import EffectSummary, _account_node, _Gathered, last_step, together
from refinery.lib.scripts.js.keys import KeyAssumptions
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsBlockStatement,
    JsCallExpression,
    JsConditionalExpression,
    JsExpressionStatement,
    JsIdentifier,
    JsIfStatement,
    JsLogicalExpression,
    JsMemberExpression,
    JsNewExpression,
    JsParenthesizedExpression,
    JsProperty,
    JsReturnStatement,
    JsScript,
    JsSequenceExpression,
    JsUnaryExpression,
    JsVariableDeclarator,
    JsWithStatement,
)
from refinery.lib.scripts.js.parser import JsParser


@dataclass(frozen=True)
class Vocabulary:
    """
    The shapes the programs of a run are made of. A statement template fills `{x}`, `{y}` and `{z}`
    with one of `names`, `{B}` with one of `builtins`, `{f}` with one of `functions`, `{p}` with a
    parameter name, and a block template also fills `{S}` with statements. A program ends in one of
    `endings`, most of which cut it off before its end. An expression edit puts in one of
    `expressions`, filled the same way, and renames a key to one of `keys`.
    """
    names: tuple[str, ...]
    builtins: tuple[str, ...]
    functions: tuple[str, ...]
    statements: tuple[str, ...]
    blocks: tuple[str, ...]
    endings: tuple[str, ...]
    expressions: tuple[str, ...]
    keys: tuple[str, ...]


BINDINGS_AND_THE_GLOBAL_OBJECT = Vocabulary(
    names=('a', 'b', 'm', 'n', 'o', 't'),
    builtins=('Math', 'JSON', 'Array'),
    functions=('f', 'g', 'w'),
    statements=(
        'var {x} = {y};',
        'var {x} = {B};',
        '{x} = {y};',
        '{x} = {B};',
        '{x}.k = 1;',
        '{x}.constructor = 1;',
        '{x}[{y}] = 1;',
        'delete {x};',
        '{x}.m();',
        '{x};',
        'if ({x}) {{}}',
        'h({x});',
        'h(window);',
        'for (var k in globalThis) {{}}',
        '\'{x}\' in globalThis;',
        'var G = globalThis;',
        'G.{x} = 1;',
        'G.{x}.constructor = 1;',
        '{{ function {f}() {{ {x}(); }} }}',
        'with (o) {{ {x} = 1; }}',
        'eval({x});',
        'try {{}} catch ({x}) {{ {x} = {y}; }}',
        'arguments[0] = {x};',
        '{x}++;',
        'for ({x} of {y}) {{}}',
        'for (var {x} of {y}) {{}}',
        '{x} = {y} || {B};',
        'var {x} = {y}, {z} = {x};',
        'var {x} = () => {{ arguments[0] = {y}; }};',
        'arguments[0] = 1;',
        'var {x} = eval;',
        'function {f}() {{ return 1; }}',
    ),
    blocks=(
        'function {f}({p}) {{ {S} }}',
        'var {f} = function ({p}) {{ {S} }};',
        '{f}();',
        'var {f} = ({p}) => {{ {S} }};',
        'with ({x}) {{ {S} }}',
    ),
    endings=(
        '{ a();',
        'switch (x) { case 1: a();',
        'foo(1, 2',
        '',
    ),
    expressions=(
        '{x}',
        '{B}',
        '{x}.k',
        '{B}.prototype',
        '{f}()',
        'this',
        'globalThis',
    ),
    keys=(
        'k',
        'm',
        'constructor',
        'prototype',
    ),
)
"""
Variables that alias each other and built-in objects, write through and delete them, and hand the
global object on; `with`, `eval`, `arguments` written in arrows, functions declared in blocks, and
programs cut off before their end.
"""

BUILT_INS_HANDED_AND_RETURNED = Vocabulary(
    names=('a', 'b', 'm', 'n', 'o', 't'),
    builtins=('Math', 'JSON', 'Array', 'Object', 'String'),
    functions=('f', 'g', 'w'),
    statements=(
        'var {x} = {B};',
        '{x} = {B};',
        'var {x} = {y};',
        '{x}.floor = 1;',
        '{x}.prototype.k = 1;',
        '{f}({B});',
        '{f}({x});',
        'var {x} = {f}({B});',
        '{f}({B}).floor = 1;',
        '{f}({x}).k = 1;',
        'var {x} = [].constructor;',
        'var {x} = "".constructor.prototype;',
        'var {x} = {{ k: function ({p}) {{ return {B}; }} }};',
        '{x}.k().floor = 1;',
        'var {x} = {y}.k();',
        '{x}.valueOf;',
        'box({x});',
        'function {f}() {{ return {B}; }}',
        'function {f}({p}) {{ return {p}; }}',
        'function {f}({p}) {{ {p}.floor = 1; }}',
        'function {f}({p}) {{ return {p}.PI; }}',
        'Object.defineProperty({x}, "k", {{ value: 1 }});',
        '{B}.prototype.push(5);',
        'var {x} = arguments;',
        '{f}.caller;',
        'eval({x});',
    ),
    blocks=(
        'function {f}({p}) {{ {S} }}',
        'var {f} = function ({p}) {{ {S} }};',
        'var {f} = ({p}) => {{ {S} }};',
        'if ({x}) {{ {S} }}',
    ),
    endings=(
        '',
        '{ a();',
        'foo(1, 2',
    ),
    expressions=(
        '{x}',
        '{B}',
        '{x}.k',
        '{B}.prototype',
        '{f}({B})',
        '[].constructor',
        'this',
    ),
    keys=(
        'k',
        'floor',
        'constructor',
        'prototype',
        'valueOf',
        'push',
    ),
)
"""
Built-in objects handed to functions and returned from them, written through what a call returns
and through parameters, reached through constructors and prototypes and through the methods of
object literals; `arguments`, `caller`, `eval`, a descriptor installed, and programs cut off before
their end.
"""

CLASSES_TABLES_AND_THE_HOST = Vocabulary(
    names=('a', 'b', 'm', 'n', 'window', 'self'),
    builtins=('Math', 'Object', 'Array', 'Function', 'globalThis'),
    functions=('f', 'g', 'w'),
    statements=(
        'class {f} {{ m() {{ return {B}; }} }}',
        'class C extends {f} {{ }}',
        'new {f}({B});',
        '{f}.call(null, {B});',
        '{f}.apply(null, [{B}]);',
        'var {x} = {f}.bind(null, {B});',
        'var {{ {x} }} = {B};',
        'var [{x}] = [{B}];',
        '({{ k: {x} }} = {{ k: {B} }});',
        '\'use strict\';',
        'window.{x} = {B};',
        'self.{x}.floor = 1;',
        'document.{x} = 1;',
        '{{ function {f}() {{ return {B}; }} }}',
        'if ({x}) {{ function {f}() {{ }} }}',
        'var {x} = {{ get k() {{ return {B}; }} }};',
        '{x}[{y}] = {B};',
        'var {x} = {{ [{y}]: {B} }};',
        '{x}.floor = 1;',
        'var {x} = {y};',
    ),
    blocks=(
        'function {f}({p}) {{ {S} }}',
        'function {f}({p}) {{ \'use strict\'; {S} }}',
        'class K{f} {{ static {{ {S} }} }}',
        'with ({x}) {{ {S} }}',
        '{{ {S} }}',
    ),
    endings=(
        '',
        '{ a();',
    ),
    expressions=(
        '{x}',
        '{B}',
        '{x}.k',
        '{B}.prototype',
        '{f}.call(null, {B})',
        'this',
        'window',
    ),
    keys=(
        'k',
        'floor',
        'constructor',
        'prototype',
        'call',
        'apply',
    ),
)
"""
Classes with methods and static blocks, calls through `call`, `apply` and `bind`, destructuring,
strict code, the names the host gives the global object, functions declared in blocks, getters, and
tables written under computed keys.
"""

BLOCK_FUNCTIONS_IN_WITH_AND_EVAL = Vocabulary(
    names=('a', 'b', 'o', 'p'),
    builtins=('Math', 'Array', 'String'),
    functions=('f', 'g', 'h'),
    statements=(
        'var {f} = function ({p}) {{ return {p}; }};',
        'var {f} = function ({p}) {{ {p}.k = 1; }};',
        '{{ function {f}({p}) {{ return {p}; }} }}',
        'if ({x}) {{ function {f}({p}) {{ {p}.k = 1; }} }}',
        'if ({x}) {{ function {f}({p}) {{ with (o) {{ return {f}({p}); }} }} }}',
        '{f}({B}).k = 1;',
        '{f}({B});',
        'var {x} = {f}({B});',
        '{x}.k = 1;',
        'with ({x}) {{ {f} = {y}; }}',
        'with ({x}) {{ {f}({B}); }}',
        'eval({x});',
        'if ({x}) {{ eval({y}); }}',
        '{f} = {y};',
        'function {f}({p}) {{ return {p}; }}',
        '{f}.caller;',
        'h({f});',
    ),
    blocks=(
        'function {f}({p}) {{ {S} }}',
        'if ({x}) {{ {S} }}',
        'with ({x}) {{ {S} }}',
        '{{ {S} }}',
    ),
    endings=(
        '',
        'foo(1, 2',
    ),
    expressions=(
        '{x}',
        '{B}',
        '{f}({B})',
        '{f}',
    ),
    keys=(
        'k',
        'caller',
        'constructor',
    ),
)
"""
Functions declared in blocks, whose names Annex B copies into variables that other functions call
built-in objects through, calling themselves inside `with`, beside `eval` and assignments to the
variables they are copied into, and programs cut off before their end.
"""

CALLS_WRITES_AND_CLOSURES = Vocabulary(
    names=('a', 'b', 's', 't', 'u'),
    builtins=('Math', 'Array', 'String'),
    functions=('f', 'g', 'h'),
    statements=(
        '{x} = 1;',
        '{x}++;',
        'var {x} = [];',
        'var {x} = {f}();',
        '{x}[0] = 1;',
        '{x}.k = {y};',
        'return {x};',
        'return [];',
        '{f}();',
        'saved = {f};',
        'let {x} = 1;',
        'const {x} = {y};',
        '{B}.floor = {f};',
        '{B}.prototype.k = 1;',
        'var {x} = {y}.slice();',
        '{x}.constructor = Object;',
        'if ({x}) {{ {f}(); }}',
        '{f}.caller;',
    ),
    blocks=(
        'function {f}({p}) {{ {S} }}',
        'var {f} = function ({p}) {{ {S} }};',
        'function* {f}() {{ {S} }}',
        'var {f} = ({p}) => {{ {S} }};',
        'if ({x}) {{ {S} }}',
    ),
    endings=(
        '',
        'f();',
        '{ a();',
    ),
    expressions=(
        '{x}',
        '{f}()',
        '{f}',
        '[]',
        '{B}',
    ),
    keys=(
        'k',
        'constructor',
        'floor',
    ),
)
"""
Functions that write variables of the functions they are nested in, call each other in cycles,
build the containers their callers write into, are stored where a later run calls them, read a
`let` of their caller, or become generators; built-ins patched beside them, and programs cut off
before their end.
"""


def summaries_by_round_robin(effects: EffectModel) -> dict[Node, EffectSummary]:
    """
    The summaries of the runs of *effects* worked out a second way, apart from the units of its
    model: the runs are found in the tree, the nodes of each are those its evaluation walks
    (`refinery.lib.scripts.js.analysis.evaluation.walk_run`), and every run is computed in turn from
    what its nodes may do and the summaries of its callees as they stand, starting from empty
    summaries, until none changes. What this assumes of a key is recorded nowhere.
    """
    root = effects.model.root
    runs = [root, *(node for node in root.walk() if owns_a_run(node))]
    gathered: dict[Node, _Gathered] = {}
    summaries: dict[Node, EffectSummary] = {run: EffectSummary() for run in runs}
    with effects.assuming(KeyAssumptions()):
        for run in runs:
            found = gathered[run] = _Gathered()
            fresh: dict[Binding, bool] = {}
            for node in walk_run(run):
                _account_node(effects, found, node, run, fresh)
        changed = True
        while changed:
            changed = False
            for run in runs:
                found = gathered[run]
                own = EffectSummary(
                    found.writes_global,
                    found.throws,
                    found.calls_unknown,
                    found.mutates_returned_local,
                    False,
                    found.captured_writes,
                    found.written_bindings,
                    found.dead_zone_reads,
                    found.calls_through_a_global_name,
                )
                callees = (summaries.get(callee, EffectSummary(calls_unknown=True)) for callee in found.callees.values())
                summary, _ = last_step(effects, run, together((own, *callees)))
                if summary != summaries[run]:
                    summaries[run] = summary
                    changed = True
    return summaries


def summaries_settle_by_round_robin(cache: ModelCache) -> None:
    """
    Raise where the runs or the summaries of the effect model *cache* serves are not the ones a
    round robin over every run of the tree settles on (`summaries_by_round_robin`).
    """
    effects = cache.effects
    if dict(effects.state.summaries) != summaries_by_round_robin(effects):
        raise AssertionError('the summaries differ from those of a round robin over every run of the tree')


class Read(str, enum.Enum):
    """
    How a step reads the cache after its edit.
    """
    EVERY_ANALYSIS = 'every kept analysis'
    MODEL = 'the model only'
    NOTHING = 'nothing'
    PINNED = 'every kept analysis under a pin taken before the edit'
    SECOND_CACHE = 'every kept analysis through a second cache over the tree'
    SPECULATING = 'every kept analysis under a speculation taken before the edit'


_LITERALS = (
    '0',
    '1',
    'void 0',
    'null',
)

_WRAPPERS = (
    '0 || 0',
    '(0, 0)',
    '!0',
    'c ? 0 : 0',
)

_VALUE_SLOTS: dict[type[Node], tuple[str, ...]] = {
    JsBinaryExpression: ('left', 'right'),
    JsLogicalExpression: ('left', 'right'),
    JsConditionalExpression: ('test', 'consequent', 'alternate'),
    JsUnaryExpression: ('operand',),
    JsSequenceExpression: ('expressions',),
    JsCallExpression: ('callee', 'arguments'),
    JsNewExpression: ('callee', 'arguments'),
    JsMemberExpression: ('object',),
    JsAssignmentExpression: ('right',),
    JsVariableDeclarator: ('init',),
    JsExpressionStatement: ('expression',),
    JsIfStatement: ('test',),
    JsReturnStatement: ('argument',),
    JsArrayExpression: ('elements',),
    JsProperty: ('value',),
    JsParenthesizedExpression: ('expression',),
    JsWithStatement: ('object',),
}

_OPERATORS = (
    JsBinaryExpression,
    JsLogicalExpression,
    JsConditionalExpression,
    JsUnaryExpression,
    JsSequenceExpression,
    JsParenthesizedExpression,
)


def _fill(vocabulary: Vocabulary, template: str, rng: random.Random, depth: int) -> str:
    body = ''
    if '{S}' in template:
        body = ' '.join(_statement(vocabulary, rng, depth + 1) for _ in range(rng.randint(0, 3)))
    return template.format(
        x=rng.choice(vocabulary.names),
        y=rng.choice(vocabulary.names),
        z=rng.choice(vocabulary.names),
        B=rng.choice(vocabulary.builtins),
        f=rng.choice(vocabulary.functions),
        p=rng.choice(vocabulary.names),
        S=body,
    )


def _statement(vocabulary: Vocabulary, rng: random.Random, depth: int = 0) -> str:
    if depth < 2 and rng.random() < 0.3:
        return _fill(vocabulary, rng.choice(vocabulary.blocks), rng, depth)
    return _fill(vocabulary, rng.choice(vocabulary.statements), rng, depth)


def program(vocabulary: Vocabulary, rng: random.Random) -> str:
    """
    The source of a random program of *vocabulary*.
    """
    statements = ' '.join(_statement(vocabulary, rng) for _ in range(rng.randint(2, 7)))
    return F'{statements} {rng.choice(vocabulary.endings)}'


def _parsed_statement(source: str) -> Node:
    return JsParser(source).parse().body[0]


def _parsed_expression(source: str) -> Node:
    statement = JsParser(F'({source});').parse().body[0]
    assert isinstance(statement, JsExpressionStatement) and statement.expression is not None
    node = statement.expression
    while isinstance(node, JsParenthesizedExpression) and node.expression is not None:
        node = node.expression
    return node


def _bodies(ast: JsScript) -> list[JsScript | JsBlockStatement]:
    return [node for node in ast.walk() if isinstance(node, (JsScript, JsBlockStatement))]


def _in_value_slot(node: Node) -> bool:
    parent = node.parent
    if parent is None:
        return False
    if isinstance(parent, JsProperty) and (parent.shorthand or parent.method):
        return False
    if isinstance(parent, JsMemberExpression) and parent.computed and parent.property is node:
        return True
    for name in _VALUE_SLOTS.get(type(parent), ()):
        held = getattr(parent, name)
        if held is node or isinstance(held, list) and any(item is node for item in held):
            return True
    return False


def _values(ast: JsScript) -> list[Node]:
    return [node for node in ast.walk() if _in_value_slot(node)]


def _keys(ast: JsScript) -> list[JsIdentifier]:
    keys: list[JsIdentifier] = []
    for node in ast.walk():
        if isinstance(node, JsMemberExpression) and not node.computed and isinstance(node.property, JsIdentifier):
            keys.append(node.property)
        elif isinstance(node, JsProperty) and not node.computed and not node.shorthand and isinstance(node.key, JsIdentifier):
            keys.append(node.key)
    return keys


def _operands(node: Node) -> list[Node]:
    if isinstance(node, (JsBinaryExpression, JsLogicalExpression)):
        operands = [node.left, node.right]
    elif isinstance(node, JsConditionalExpression):
        operands = [node.test, node.consequent, node.alternate]
    elif isinstance(node, JsUnaryExpression):
        operands = [node.operand]
    elif isinstance(node, JsSequenceExpression):
        operands = list(node.expressions)
    elif isinstance(node, JsParenthesizedExpression):
        operands = [node.expression]
    else:
        operands = []
    return [operand for operand in operands if operand is not None]


def _remove(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    holders = [body for body in _bodies(ast) if body.body]
    if not holders:
        return 'nothing to remove'
    body = rng.choice(holders)
    index = rng.randrange(len(body.body))
    set_child_list(body, 'body', [*body.body[:index], *body.body[index + 1:]])
    return F'remove statement {index} of a {type(body).__name__}'


def _insert(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    body = rng.choice(_bodies(ast))
    index = rng.randint(0, len(body.body))
    source = _statement(vocabulary, rng, 1)
    set_child_list(body, 'body', [*body.body[:index], _parsed_statement(source), *body.body[index:]])
    return F'insert {source!r} at {index} of a {type(body).__name__}'


def _move(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    holders = [body for body in _bodies(ast) if body.body]
    if not holders:
        return 'nothing to move'
    origin = rng.choice(holders)
    index = rng.randrange(len(origin.body))
    moved = origin.body[index]
    targets = [body for body in _bodies(ast) if body is not moved and not body.is_descendant_of(moved)]
    set_child_list(origin, 'body', [*origin.body[:index], *origin.body[index + 1:]])
    target = rng.choice(targets)
    position = rng.randint(0, len(target.body))
    set_child_list(target, 'body', [*target.body[:position], moved, *target.body[position:]])
    return F'move statement {index} of a {type(origin).__name__} to {position} of a {type(target).__name__}'


def _wrap_in_with(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    holders = [body for body in _bodies(ast) if body.body]
    if not holders:
        return 'nothing to wrap in a with'
    holder = rng.choice(holders)
    index = rng.randrange(len(holder.body))
    held = holder.body[index]
    wrapper = _parsed_statement('with (o) { }')
    assert isinstance(wrapper, JsWithStatement) and isinstance(wrapper.body, JsBlockStatement)
    set_child_list(holder, 'body', [*holder.body[:index], wrapper, *holder.body[index + 1:]])
    set_child_list(wrapper.body, 'body', [held])
    return F'wrap statement {index} of a {type(holder).__name__} in a with'


def _unwrap_a_with(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    withs = [
        node for node in ast.walk()
        if isinstance(node, JsWithStatement)
        and isinstance(node.parent, (JsScript, JsBlockStatement))
        and isinstance(node.body, JsBlockStatement)
    ]
    if not withs:
        return 'no with to unwrap'
    wrapper = rng.choice(withs)
    holder = wrapper.parent
    body = wrapper.body
    assert isinstance(holder, (JsScript, JsBlockStatement)) and isinstance(body, JsBlockStatement)
    index = next(position for position, item in enumerate(holder.body) if item is wrapper)
    held = list(body.body)
    set_child_list(body, 'body', [])
    set_child_list(holder, 'body', [*holder.body[:index], *held, *holder.body[index + 1:]])
    return F'unwrap the with at {index} of a {type(holder).__name__}'


def _replace_a_value(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    values = _values(ast)
    if not values:
        return 'no value to replace'
    node = rng.choice(values)
    literal = rng.choice(_LITERALS)
    _replace_in_parent(node, _parsed_expression(literal))
    return F'replace a {type(node).__name__} by {literal}'


def _replace_a_child(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    values = _values(ast)
    if not values:
        return 'no child to replace'
    node = rng.choice(values)
    source = _fill(vocabulary, rng.choice(vocabulary.expressions), rng, 2)
    _replace_in_parent(node, _parsed_expression(source))
    return F'replace a {type(node).__name__} by {source}'


def _unwrap_an_operator(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    operators = [node for node in _values(ast) if isinstance(node, _OPERATORS) and _operands(node)]
    if not operators:
        return 'no operator to unwrap'
    node = rng.choice(operators)
    operands = _operands(node)
    index = rng.randrange(len(operands))
    _replace_in_parent(node, operands[index])
    return F'replace a {type(node).__name__} by its operand {index}'


def _wrap_a_value(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    values = _values(ast)
    if not values:
        return 'no value to wrap'
    node = rng.choice(values)
    source = rng.choice(_WRAPPERS)
    wrapper = _parsed_expression(source)
    _replace_in_parent(node, wrapper)
    if isinstance(wrapper, JsLogicalExpression):
        set_child(wrapper, 'left', node)
    elif isinstance(wrapper, JsSequenceExpression):
        set_child_list(wrapper, 'expressions', [wrapper.expressions[0], node])
    elif isinstance(wrapper, JsUnaryExpression):
        set_child(wrapper, 'operand', node)
    else:
        set_child(wrapper, 'consequent', node)
    return F'wrap a {type(node).__name__} in {source}'


def _rename_a_name(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    identifiers = [node for node in ast.walk() if isinstance(node, JsIdentifier)]
    if not identifiers:
        return 'no name to rename'
    node = rng.choice(identifiers)
    old = node.name
    new = rng.choice([*vocabulary.names, *vocabulary.builtins, *vocabulary.functions])
    set_value(node, 'name', new)
    return F'rename {old} to {new}'


def _rename_a_key(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    keys = _keys(ast)
    if not keys:
        return 'no key to rename'
    node = rng.choice(keys)
    old = node.name
    new = rng.choice(vocabulary.keys)
    set_value(node, 'name', new)
    return F'rename the key {old} to {new}'


def _add_an_argument(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    calls = [node for node in ast.walk() if isinstance(node, (JsCallExpression, JsNewExpression))]
    if not calls:
        return 'no call to add an argument to'
    call = rng.choice(calls)
    source = _fill(vocabulary, rng.choice(vocabulary.expressions), rng, 2)
    set_child_list(call, 'arguments', [*call.arguments, _parsed_expression(source)])
    return F'add the argument {source} to a call'


_EDITS = (
    _remove,
    _insert,
    _move,
    _wrap_in_with,
    _unwrap_a_with,
    _replace_a_value,
    _replace_a_child,
    _unwrap_an_operator,
    _wrap_a_value,
    _rename_a_name,
    _rename_a_key,
    _add_an_argument,
)


def edit(ast: JsScript, vocabulary: Vocabulary, rng: random.Random) -> str:
    """
    Make one random edit to *ast*, and describe it.
    """
    return rng.choice(_EDITS)(ast, vocabulary, rng)


def _every_binding(model: SemanticModel):
    pending = [model.root_scope]
    while pending:
        scope = pending.pop()
        yield from scope.bindings.values()
        pending.extend(scope.children)


def read_every_analysis(cache: ModelCache) -> None:
    """
    Read every analysis *cache* keeps across edits, and every answer of the records of the bindings.
    """
    model = cache.model
    records = cache.binding_records
    for binding in _every_binding(model):
        records.names_of(binding)
        for test in ReferenceTest:
            records.holds(binding, test)
    cache.control_flow
    cache.intrinsic_writes
    cache.effects


@dataclass
class EditRun:
    """
    One seeded run: a program of *vocabulary* and the steps made on it, each an edit and a read,
    after every read of every analysis outside a pin also checked by *check*, where there is one: a
    pin holds the analyses of the tree it was taken over, and the check reads the tree as it stands.
    """
    vocabulary: Vocabulary
    seed: int
    source: str = ''
    steps: list[str] = field(default_factory=list)
    check: Callable[[ModelCache], None] | None = None

    def _read(self, cache: ModelCache) -> None:
        read_every_analysis(cache)
        if self.check is not None and not cache._pins:
            self.check(cache)

    def play(self, count: int) -> None:
        """
        Parse the program, read every analysis of a cache over it, and make *count* steps.
        """
        rng = random.Random(self.seed)
        self.source = program(self.vocabulary, rng)
        ast = JsParser(self.source).parse()
        cache = ModelCache(ast)
        self._read(cache)
        for _ in range(count):
            read = rng.choice(list(Read))
            if read is Read.PINNED:
                with cache.pinned():
                    self._read(cache)
                    self.steps.append(edit(ast, self.vocabulary, rng))
                    self._read(cache)
            elif read is Read.SPECULATING:
                try:
                    with cache.speculating():
                        self._read(cache)
                        self.steps.append(edit(ast, self.vocabulary, rng))
                        self._read(cache)
                except SpeculationRefuted:
                    pass
            else:
                self.steps.append(edit(ast, self.vocabulary, rng))
                if read is Read.EVERY_ANALYSIS:
                    self._read(cache)
                elif read is Read.MODEL:
                    cache.model
                elif read is Read.SECOND_CACHE:
                    self._read(ModelCache(ast))
            self.steps[-1] = F'{self.steps[-1]}; read {read.value}'
        self._read(cache)

    def report(self) -> str:
        """
        The seed, the program and the steps of the run.
        """
        steps = '\n'.join(F'  {step}' for step in self.steps)
        return F'seed {self.seed}: {self.source}\n{steps}'
