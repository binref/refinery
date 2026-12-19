"""
Resolve statically-evaluable array rotation calls.

Some obfuscators wrap array literals in a rotation function call:

    fn([...elements...], shift)

The function rotates the array left by `shift` positions at runtime using `arr.push(arr.shift())`
repeated `shift` times. This transformer detects such calls and replaces them with the statically
unrotated array literal.
"""
from __future__ import annotations

from functools import partial
from typing import NamedTuple

from refinery.lib.scripts import Node, _replace_in_parent
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import BatchedUnitTransformer, is_literal
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsBlockStatement,
    JsCallExpression,
    JsExpressionStatement,
    JsForStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsNumericLiteral,
    JsReturnStatement,
    JsScript,
    JsUpdateExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    wraps_return,
)
from refinery.lib.scripts.js.numbers import exact_integer


def _is_push_shift_rotation(func: JsFunctionDeclaration | JsFunctionExpression) -> bool:
    """
    Check if a function is a push/shift rotation: takes 2 params and its body contains a for-loop
    that calls

        param1.push(param1.shift())

    and returns `param1`.
    """
    if wraps_return(func):
        return False
    if len(func.params) != 2:
        return False
    p0, p1 = func.params
    if not isinstance(p0, JsIdentifier) or not isinstance(p1, JsIdentifier):
        return False
    if func.body is None or not isinstance(func.body, JsBlockStatement):
        return False
    arr_param = p0.name
    shift_param = p1.name
    has_for_loop = False
    has_return = False
    for stmt in func.body.body:
        if isinstance(stmt, JsForStatement) and _is_rotation_loop(stmt, arr_param, shift_param):
            has_for_loop = True
        if isinstance(stmt, JsReturnStatement) and stmt.argument is not None:
            if isinstance(stmt.argument, JsIdentifier) and stmt.argument.name == arr_param:
                has_return = True
    return has_for_loop and has_return


def _is_rotation_loop(node: JsForStatement, arr_param: str, shift_param: str) -> bool:
    """
    Check if a for-statement matches the rotation loop pattern:

        for (var i = 0; i < shift; i++) arr.push(arr.shift())
    """
    if node.init is None or node.test is None or node.update is None or node.body is None:
        return False
    loop_var = _extract_loop_init_var(node.init)
    if loop_var is None:
        return False
    if not _is_loop_test(node.test, loop_var, shift_param):
        return False
    if not _is_increment(node.update, loop_var):
        return False
    return _body_is_push_shift(node.body, arr_param)


def _extract_loop_init_var(init: Node) -> str | None:
    """
    Extract the loop variable name from `var i = 0` or `i = 0`.
    """
    if isinstance(init, JsVariableDeclaration):
        if len(init.declarations) == 1:
            decl = init.declarations[0]
            if isinstance(decl, JsVariableDeclarator) and isinstance(decl.id, JsIdentifier):
                if isinstance(decl.init, JsNumericLiteral) and decl.init.value == 0:
                    return decl.id.name
    elif isinstance(init, JsAssignmentExpression):
        if isinstance(init.left, JsIdentifier) and init.operator == '=':
            if isinstance(init.right, JsNumericLiteral) and init.right.value == 0:
                return init.left.name
    return None


def _is_loop_test(test: Node, loop_var: str, shift_param: str) -> bool:
    if not isinstance(test, JsBinaryExpression):
        return False
    if test.operator != '<':
        return False
    if not isinstance(test.left, JsIdentifier) or test.left.name != loop_var:
        return False
    if not isinstance(test.right, JsIdentifier) or test.right.name != shift_param:
        return False
    return True


def _is_increment(update: Node, loop_var: str) -> bool:
    if isinstance(update, JsUpdateExpression) and update.operator == '++':
        if isinstance(update.argument, JsIdentifier) and update.argument.name == loop_var:
            return True
    return False


def _body_is_push_shift(body: Node, arr_param: str) -> bool:
    """
    Check if the loop body is (or contains) `arr.push(arr.shift())`.
    """
    stmts: list[Node] = []
    if isinstance(body, JsBlockStatement):
        stmts = list(body.body)
    else:
        stmts = [body]
    for stmt in stmts:
        target = stmt
        if isinstance(target, JsExpressionStatement):
            target = target.expression
        if not isinstance(target, JsCallExpression):
            continue
        if not isinstance(target.callee, JsMemberExpression):
            continue
        callee = target.callee
        if callee.computed:
            continue
        if not isinstance(callee.property, JsIdentifier) or callee.property.name != 'push':
            continue
        if not isinstance(callee.object, JsIdentifier) or callee.object.name != arr_param:
            continue
        if len(target.arguments) != 1:
            continue
        arg = target.arguments[0]
        if not isinstance(arg, JsCallExpression):
            continue
        if not isinstance(arg.callee, JsMemberExpression):
            continue
        if arg.callee.computed:
            continue
        if not isinstance(arg.callee.property, JsIdentifier) or arg.callee.property.name != 'shift':
            continue
        if not isinstance(arg.callee.object, JsIdentifier) or arg.callee.object.name != arr_param:
            continue
        return True
    return False


def _is_all_literal_array(node: JsArrayExpression) -> bool:
    return len(node.elements) >= 10 and all(
        e is not None and is_literal(e) for e in node.elements
    )


def _unrotate(elements: list, shift: int) -> list:
    """
    Reverse a left-rotation of `shift` positions. The obfuscator stored the array rotated right by
    `shift`, and the runtime function rotates left by `shift` to restore. We apply the same left
    rotation statically:

        elements[shift:] + elements[:shift]
    """
    return elements[shift:] + elements[:shift]


def _rotated_array(call: JsCallExpression) -> tuple[JsArrayExpression, int] | None:
    """
    The array literal *call* hands a rotation and the positions it rotates it by, read off the call
    alone: two arguments, an array of at least ten literals and a number of positions between one
    and its length.
    """
    if len(call.arguments) != 2:
        return None
    array, shift_arg = call.arguments
    if not isinstance(array, JsArrayExpression) or not isinstance(shift_arg, JsNumericLiteral):
        return None
    shift = exact_integer(shift_arg.value)
    if shift is None or shift <= 0 or shift >= len(array.elements):
        return None
    if not _is_all_literal_array(array):
        return None
    return array, shift


class _Unrotation(NamedTuple):
    """
    A call of a rotation decided to be replaced, with the array literal it hands the rotation and
    the positions it rotates it by.
    """
    call: JsCallExpression
    array: JsArrayExpression
    shift: int


def _rotates_when_called(cache: ModelCache, call: JsCallExpression) -> bool:
    """
    Whether the rotation *call* reaches holds its function when the call runs
    (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.callee_established_before`), and
    the methods it calls on the array it hands over are the language's there: the array prototype
    owns `push` and `shift`, and the program writes neither key on it
    (`refinery.lib.scripts.js.analysis.effects.EffectModel.global_key_written`), while a write of
    another key, such as a polyfill of `indexOf`, changes no rotation. An accessor for an index on
    a prototype, which `push` would call instead of filling the slot `shift` emptied, is not asked
    about: no obfuscator installs one, and the scripts it writes hold `Object` in a name of their
    own, so the keys written on it cannot be bounded. Code the model cannot read is not asked about
    either: every script the obfuscator writes reads the global object through a reflective surface
    of its own.
    """
    effects = cache.effects
    return cache.dominance.callee_established_before(call) and not any(
        effects.global_key_written('Array', key) for key in ('push', 'shift')
    )


class JsArrayUnshuffle(BatchedUnitTransformer[_Unrotation]):
    """
    Resolve array rotation calls where a function rotates an array by N positions using
    `push`/`shift`. Detects rotation functions structurally and replaces call sites with the
    statically un-rotated array literal.

    The pass looks at one unit of the semantic model at a time and decides in a batch
    (`refinery.lib.scripts.js.deobfuscation.helpers.BatchedUnitTransformer`): it decides about
    every call of its unit's code that hands an array of literals and a number to a name
    (`_rotated_array`) where the name holds one function declaration, judged a rotation by its code
    (`_is_push_shift_rotation`). Whether that function rotates when the call runs reads the whole
    program (`_rotates_when_called`). The calls are replaced once the last look of the sweep ends;
    no decision reads another call.
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript):
            return
        cache = model_cache(self, program)
        model = cache.model
        for call in self.code_of(unit):
            if not isinstance(call, JsCallExpression) or not isinstance(callee := call.callee, JsIdentifier):
                continue
            if (rotated := _rotated_array(call)) is None:
                continue
            target = cache.effects.function_of(model.resolve(callee))
            if not isinstance(target, JsFunctionDeclaration):
                continue
            if not model.reading_the_code_below(target, partial(_is_push_shift_rotation, target)):
                continue
            if model.reading_the_whole_program(partial(_rotates_when_called, cache, call)):
                self._submit(_Unrotation(call, *rotated))

    def _apply_plan(self, plan: _Unrotation) -> None:
        """
        Replace the call of *plan* by the array it hands the rotation, unrotated, where the tree
        still holds the call.
        """
        replacement = JsArrayExpression(elements=_unrotate(plan.array.elements, plan.shift))
        if _replace_in_parent(plan.call, replacement):
            self.mark_changed()
