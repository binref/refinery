"""
Hoist void subexpressions out of expandable strings, replacing the expandable string with a plain
string literal of its text parts. The hoisted statements are inserted before the parent statement
preserving their side effects. Only operates on expandable strings where ALL subexpressions are
void-producing (assignments only — a command inside `$( ... )` contributes its output to the
string, so it is never hoisted).

Safety constraint: only a string that its statement evaluates exactly once whenever the statement
runs is hoisted; one in a script block, a body, a condition of a compound statement or an operand a
`-and` or `-or` may skip is left alone. Only a string that nothing but constants is evaluated before
is hoisted, since its assignments were going to run first anyway. One evaluated after anything else
stays where it is: whatever its statement evaluates after it may read what it assigns, a function
called there included, as may the statement's own assignment, so neither side of the statement is
its place.
"""
from __future__ import annotations

from typing import Iterator, NamedTuple

from refinery.lib.scripts import (
    Block,
    Node,
    Statement,
    Transformer,
    attached_since,
    tree_version,
)
from refinery.lib.scripts.ps1.analysis.values import UNKNOWN, evaluate, make_string_literal
from refinery.lib.scripts.ps1.ast import (
    get_body,
    in_evaluation_order,
    may_be_skipped_by_a_short_circuit,
    writes_nothing_as_a_statement,
)
from refinery.lib.scripts.ps1.deobfuscation.substitution import (
    may_substitute,
    may_substitute_statement,
    substitute,
    substitute_statement,
)
from refinery.lib.scripts.ps1.model import (
    Ps1Code,
    Ps1CommandArgument,
    Ps1ExpandableString,
    Ps1ExpressionStatement,
    Ps1Pipeline,
    Ps1StringLiteral,
    Ps1SubExpression,
)

#: The statements that evaluate each of their parts once, in order, whenever they run. Every other
#: statement holds a body or a condition that runs conditionally, repeatedly, or not at all.
_STATEMENTS_EVALUATED_ONCE = (
    Ps1ExpressionStatement,
    Ps1Pipeline,
)


def _is_constant(node) -> bool:
    """
    Whether evaluating *node* reads no variable, runs nothing and cannot throw, which is what a
    value the domain pins without any environment is.
    """
    outcome = evaluate(node)
    return not outcome.may_throw and outcome.value is not UNKNOWN


def _runs_once_with(node: Node, stmt: Node) -> bool:
    """
    Whether *node* is evaluated exactly once whenever the statement *stmt* runs: *stmt* and every
    statement between the two evaluate their parts once, no script block or body stands between
    them, and no `-and` or `-or` may skip *node*.
    """
    if not isinstance(stmt, _STATEMENTS_EVALUATED_ONCE):
        return False
    cursor = node.parent
    while cursor is not stmt:
        if cursor is None or isinstance(cursor, (Ps1Code, Block)):
            return False
        if isinstance(cursor, Statement) and not isinstance(cursor, _STATEMENTS_EVALUATED_ONCE):
            return False
        cursor = cursor.parent
    return not may_be_skipped_by_a_short_circuit(node)


def _ancestors_up_to(node: Node, stmt: Node) -> Iterator[Node]:
    """
    The nodes between *node* and the statement *stmt* that holds it, innermost first.
    """
    cursor = node.parent
    while cursor is not None and cursor is not stmt:
        yield cursor
        cursor = cursor.parent


class _Rewrite(NamedTuple):
    string: Ps1ExpandableString
    literal: Ps1StringLiteral
    moved: list[Statement]


class Ps1ExpandableStringHoist(Transformer):

    def visit(self, node):
        """
        Hoist out of every body the tree holds. A body is listed before the edits, and an edit that
        rewrites a string takes the subexpressions of that string out of the tree while their
        statements move before it: a listed body that no longer stands in the tree is skipped,
        since its statements are the moved ones, which the next round reads where they now stand.
        Whether a body still stands is asked only once this visit has edited the tree, and then of
        the nodes an edit wrote since (`attached_since`), so a script of many bodies is not climbed
        and scanned once for each of them.
        """
        epoch = tree_version(node)
        for container in list(node.walk()):
            body = get_body(container)
            if body is None:
                continue
            if tree_version(node) != epoch and not attached_since(container, epoch):
                continue
            i = 0
            while i < len(body):
                statement = body[i]
                rewrites = self._planned_rewrites(statement)
                hoisted = [moved for rewrite in rewrites for moved in rewrite.moved]
                if hoisted and not may_substitute_statement(container, statement, [*hoisted, statement]):
                    rewrites = [rewrite for rewrite in rewrites if not rewrite.moved]
                    hoisted = []
                landed = [
                    rewrite for rewrite in rewrites
                    if substitute(rewrite.string, rewrite.literal, moved=rewrite.moved)
                ]
                hoisted = [moved for rewrite in landed for moved in rewrite.moved]
                if hoisted and substitute_statement(container, statement, [*hoisted, statement]):
                    i += len(hoisted)
                if landed:
                    self.mark_changed()
                i += 1
        return None

    @staticmethod
    def _is_void_statement(stmt) -> bool:
        """
        A statement is void when it contributes nothing to an interpolating string; see
        `refinery.lib.scripts.ps1.ast.writes_nothing_as_a_statement`.
        """
        if not isinstance(stmt, Ps1ExpressionStatement):
            return False
        return writes_nothing_as_a_statement(stmt.expression)

    @staticmethod
    def _runs_first(node: Node, stmt: Node, rewritten: set[int]) -> bool:
        """
        Check whether nothing but constants is evaluated before *node* when the statement *stmt*
        runs, reading its parts in the order `refinery.lib.scripts.ps1.ast.in_evaluation_order`
        gives: an operand, an argument, an element or a receiver that is evaluated ahead of the
        part holding *node* has to be a constant that cannot throw, and the name of an argument
        evaluates nothing. A string in *rewritten* counts as one, since it becomes the literal of
        its text in the same edit. A constant reads no variable and runs nothing, so evaluating it
        later leaves every other effect where it was, and hoisting the subexpressions before the
        statement does not change what anything observes. That is the one place they may go when the
        statement is a pipeline: its commands run after the whole of its input is evaluated, and
        read what the input assigned.
        """
        holding: set[int] = set()
        cursor = node.parent
        while cursor is not None:
            holding.add(id(cursor))
            if cursor is stmt:
                break
            cursor = cursor.parent
        for evaluated in in_evaluation_order(stmt):
            if evaluated is node:
                return True
            parent = evaluated.parent
            if id(evaluated) in holding or parent is None or id(parent) not in holding:
                continue
            if isinstance(evaluated, Ps1CommandArgument):
                holding.add(id(evaluated))
                continue
            if id(evaluated) not in rewritten and not _is_constant(evaluated):
                return False
        return True

    def _planned_rewrites(self, stmt) -> list[_Rewrite]:
        """
        The expandable strings of the statement whose every part is literal text or a void
        subexpression, each with the literal of its text and the statements its subexpressions
        hold, in the order they run. Nothing is edited here, so that the caller can ask whether the
        whole edit lands before making any part of it: a string rewritten while its assignments are
        refused a place in the list would lose them.

        Every part has to be accounted for: a part that is neither — the `$env:APPDATA` in
        `"$env:APPDATA$($z=1)\\dropper.exe"` — has no text this can write down, so rewriting the
        string around it would silently delete what it interpolated. A subexpression with an empty
        body rewrites the string while hoisting no statement. A string nested inside one already
        planned is not planned again, since it is moved with the statements of the outer one. A
        string whose subexpressions hoist a statement is rewritten only where `_runs_once_with`
        places it and where `_runs_first` finds nothing evaluated ahead of it: hoisted out of a
        body, a condition or a skipped operand, an assignment would run where the string never did,
        and hoisted past something its statement evaluates first, it would run before that.
        """
        rewrites: list[_Rewrite] = []
        rewritten: set[int] = set()
        for node in list(stmt.walk_in_order()):
            if not isinstance(node, Ps1ExpandableString):
                continue
            if any(id(ancestor) in rewritten for ancestor in _ancestors_up_to(node, stmt)):
                continue
            if not all(
                isinstance(part, (Ps1StringLiteral, Ps1SubExpression))
                for part in node.parts
            ):
                continue
            subs = [p for p in node.parts if isinstance(p, Ps1SubExpression)]
            if not subs:
                continue
            if not all(
                all(self._is_void_statement(s) for s in sub.body)
                for sub in subs
            ):
                continue
            literal = make_string_literal(''.join(
                part.value for part in node.parts if isinstance(part, Ps1StringLiteral)
            ))
            moved: list[Statement] = [statement for sub in subs for statement in sub.body]
            if moved and not (_runs_once_with(node, stmt) and self._runs_first(node, stmt, rewritten)):
                continue
            if not may_substitute(node, literal, moved):
                continue
            rewrites.append(_Rewrite(node, literal, moved))
            rewritten.add(id(node))
        return rewrites
