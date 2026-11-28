"""
Write each statement that evaluates a comma sequence as one statement per part.

The statement `a = x, b = y;` runs `a = x` and then `b = y`, and its completion value is that of
its last part, which is also what `a = x; b = y;` leaves behind. Every pass that removes or moves
code reads a store, a call or a discarded value as the statement it stands in, so a store joined
to another one by a comma is a part of an expression to all of them: two dead stores written in
one sequence stay where the same two written as statements go. Minifiers and obfuscators join
statements this way throughout. A `return` or a `throw` of a sequence joins statements the same
way: `return a, b;` runs `a` and then returns `b`, which is `a; return b;`.
"""
from __future__ import annotations

from refinery.lib.scripts import Node, set_child_list
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    Expression,
    JsBlockStatement,
    JsExpressionStatement,
    JsReturnStatement,
    JsScript,
    JsSequenceExpression,
    JsStaticBlock,
    JsSwitchCase,
    JsThrowStatement,
    Statement,
    evaluated_expression,
    strip_parens,
)
from refinery.lib.scripts.unitpass import Reach

_STATEMENT_LISTS = (
    JsScript,
    JsBlockStatement,
    JsStaticBlock,
    JsSwitchCase,
)


def statement_parts(statement: Node) -> list[Statement] | None:
    """
    The statements the parts of *statement* make, or `None` where the expression it evaluates
    (`refinery.lib.scripts.js.model.evaluated_expression`) is not a comma sequence. Each part
    becomes an expression statement but the last part of a `return` or a `throw`, which that
    statement returns or throws. A part that is itself a sequence in parentheses gives its own
    parts, in the order they run. The comments around the statement go with its first and its last
    part.
    """
    head = evaluated_expression(statement)
    if not isinstance(strip_parens(head), JsSequenceExpression):
        return None
    expressions: list[Expression] = []
    pending = [head]
    while pending:
        expression = pending.pop()
        if isinstance(sequence := strip_parens(expression), JsSequenceExpression):
            pending.extend(reversed(sequence.expressions))
        elif expression is not None:
            expressions.append(expression)
    if not expressions:
        return None
    *evaluated, last = expressions
    parts: list[Statement] = [
        JsExpressionStatement(expression=expression, offset=expression.offset)
        for expression in evaluated
    ]
    if isinstance(statement, (JsReturnStatement, JsThrowStatement)):
        parts.append(type(statement)(argument=last, offset=statement.offset))
    else:
        parts.append(JsExpressionStatement(expression=last, offset=last.offset))
    parts[0].leading_comments = list(statement.leading_comments)
    parts[-1].trailing_comments = list(statement.trailing_comments)
    return parts


class JsSequenceStatementSplitting(UnitTransformer):
    """
    Replace each statement that evaluates a comma sequence by the statements its parts make
    (`statement_parts`). Where the statement stands in a list, its parts take its place in that
    list; where it is the whole body of a branch, a loop or a label, they make a block, which
    declares nothing and so changes no scope. The pass looks at one unit at a time, and a look
    reads the units nested in its unit: the look at the program splits its top-level statements,
    each of which is a unit of its own.
    """

    self_converging = True
    reach = Reach.NESTED

    def generic_visit(self, node: Node):
        super().generic_visit(node)
        if isinstance(node, _STATEMENT_LISTS):
            self._split_in_place(node)
        return None

    def look_at_program(self, program: Node) -> None:
        if isinstance(program, JsScript):
            self._split_in_place(program)

    def _split_outside_a_list(self, node: Statement):
        self.generic_visit(node)
        if isinstance(node.parent, _STATEMENT_LISTS):
            return None
        if (parts := statement_parts(node)) is None:
            return None
        return JsBlockStatement(body=parts, offset=node.offset)

    visit_JsExpressionStatement = _split_outside_a_list
    visit_JsReturnStatement = _split_outside_a_list
    visit_JsThrowStatement = _split_outside_a_list

    def _split_in_place(self, holder: JsScript | JsBlockStatement | JsStaticBlock | JsSwitchCase):
        statements: list[Statement] = []
        split = False
        for statement in holder.body:
            if (parts := statement_parts(statement)) is None:
                statements.append(statement)
                continue
            statements.extend(parts)
            split = True
        if split:
            set_child_list(holder, 'body', statements)
            self.mark_changed()
