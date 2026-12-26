"""
The arithmetic the machinery of a string array spells its numbers with: offsets, positions, rotation
targets and checksums.
"""
from __future__ import annotations

from typing import Callable

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.model import (
    JsBinaryExpression,
    JsCallExpression,
    JsNumericLiteral,
    JsParenthesizedExpression,
    JsUnaryExpression,
)
from refinery.lib.scripts.js.values import BINARY_OPS, HostApproximated


class EvaluationError(Exception):
    """
    Raised where the text alone does not say what an expression, a call or a string comes to.
    """


def arithmetic(operator: str, left: float, right: float) -> float:
    """
    The number *operator* computes from two numbers, refusing an operator whose result is no number,
    a power the engine approximates, and a division by zero.
    """
    apply = BINARY_OPS.get(operator)
    if apply is None or operator == '/' and right == 0:
        raise EvaluationError
    try:
        result = apply(left, right)
    except HostApproximated:
        raise EvaluationError
    if not isinstance(result, float):
        raise EvaluationError
    return result


def eval_arithmetic(node: Node, call: Callable[[JsCallExpression], float] | None = None) -> float:
    """
    Evaluate a pure arithmetic expression AST to a float. Handles numeric literals, unary `+`/`-`,
    binary operators, parenthesized expressions, and a call where *call* evaluates one. Raises
    `EvaluationError` on any node that is not statically computable.
    """
    if isinstance(node, JsNumericLiteral):
        return float(node.value)
    if isinstance(node, JsParenthesizedExpression) and node.expression:
        return eval_arithmetic(node.expression, call)
    if isinstance(node, JsUnaryExpression) and node.operand:
        if node.operator == '-':
            return -eval_arithmetic(node.operand, call)
        if node.operator == '+':
            return eval_arithmetic(node.operand, call)
    if isinstance(node, JsBinaryExpression) and node.left and node.right:
        left = eval_arithmetic(node.left, call)
        right = eval_arithmetic(node.right, call)
        return arithmetic(node.operator, left, right)
    if call is not None and isinstance(node, JsCallExpression):
        return call(node)
    raise EvaluationError
