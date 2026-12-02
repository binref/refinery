"""
Where a statement stands towards the completion value of a script: the value an `eval` of the whole
script receives, which the last statement answering it supplies.
"""
from __future__ import annotations

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.evaluation import walk_scope
from refinery.lib.scripts.js.analysis.reads import ReadKind, read_path
from refinery.lib.scripts.js.model import (
    JsBlockStatement,
    JsBreakStatement,
    JsContinueStatement,
    JsExpressionStatement,
    JsFunctionNode,
    JsLabeledStatement,
    JsReturnStatement,
    JsScript,
    JsThrowStatement,
    Statement,
)

__all__ = [
    'definitely_answers_the_completion',
    'reaches_script_completion',
]


def definitely_answers_the_completion(stmt: Statement) -> bool:
    """
    Whether evaluating *stmt* certainly supplies a value — the value the statement list it stands
    in answers when nothing behind it does, which is what an `eval` of the file receives and what a
    function hands its caller when control falls off its end. A statement this answers for is one
    no statement ahead of it can be answering, so a reader deciding whether an inert statement may
    go finds here the shadow it needs to drop it.

    An expression statement supplies one even where evaluating it throws: the throw is what the
    program does then, and no earlier statement was the answer. A `return` supplies its function's
    value and a `throw` aborts, and neither leaves an earlier statement answering. A block or a
    label passes the question inward, unless a `break` or `continue` can carry control out of it
    before the value is reached: such a jump completes the block empty and lets the enclosing
    construct answer from an earlier value, so a block that holds one is not certain to answer and
    is refused. Everything else — a declaration, an empty statement, a `debugger`, and every
    conditional or iterative construct, whose run may skip the value it guards — answers `False`,
    which keeps the statement ahead of it standing.
    """
    if isinstance(stmt, (JsExpressionStatement, JsReturnStatement, JsThrowStatement)):
        return True
    if isinstance(stmt, JsBlockStatement):
        if any(
            isinstance(node, (JsBreakStatement, JsContinueStatement))
            for node in walk_scope(stmt)
        ):
            return False
        return any(definitely_answers_the_completion(inner) for inner in stmt.body)
    if isinstance(stmt, JsLabeledStatement):
        return stmt.body is not None and definitely_answers_the_completion(stmt.body)
    return False


@read_path(ReadKind.WHOLE)
def reaches_script_completion(stmt: Node, root: JsScript) -> bool:
    """
    Whether *stmt* can supply *root*'s top-level completion value — the value an `eval` of the
    whole script receives. Climbing from *stmt* to the script, at each statement-list ancestor a
    later sibling that certainly answers the completion (`definitely_answers_the_completion`)
    shadows everything before it, so *stmt*'s value can never reach the end and the answer is
    `False`. A conditional or iterative ancestor is passed through: its branch may or may not run,
    so a statement it guards is conservatively still able to reach the completion. A function
    boundary is the end of the walk: a statement inside a function supplies that function's return,
    not the script's, so a body reached through a function node never reaches the script
    completion. Only a *reachable* later sibling can shadow: the scan for one stops at a `break` or
    `continue`, which ends the block's straight-line run so nothing behind it executes — the value
    the abrupt exit carries out to the loop it targets is the one standing when it runs, which the
    climb then follows into that loop. This is the position every pass that would drop or rewrite a
    completion-supplying statement must spare under `preserve_script_return`. What follows *stmt* up
    to the top of the script is read, which is noted as a read of the whole program.
    """
    node: Node = stmt
    while node is not root:
        parent = node.parent
        if parent is None or isinstance(parent, JsFunctionNode):
            return False
        body = parent.body if isinstance(parent, (JsScript, JsBlockStatement)) else None
        if body is not None:
            index = next((k for k, s in enumerate(body) if s is node), None)
            if index is not None:
                for later in body[index + 1:]:
                    if definitely_answers_the_completion(later):
                        return False
                    if isinstance(later, (JsBreakStatement, JsContinueStatement)):
                        break
        node = parent
    return True
