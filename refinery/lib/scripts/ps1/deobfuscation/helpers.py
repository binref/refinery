"""
Shared utilities for PowerShell deobfuscation transforms.
"""
from __future__ import annotations

import functools
import math

from typing import TYPE_CHECKING, Sequence, TypeGuard

from refinery.lib.scripts import Node, Statement, set_value
from refinery.lib.scripts.ps1.analysis.blocks import binds_the_pipeline_variable, reads_one_of
from refinery.lib.scripts.ps1.analysis.values import (
    coerced_text,
    collect_facts,
    integer_of,
    make_string_literal,
)
from refinery.lib.scripts.ps1.ast import (
    get_command_name,
    get_member_name,
    resolve_command_name,
    string_value,
)
from refinery.lib.scripts.ps1.data import FOREACH_ALIASES, is_type
from refinery.lib.scripts.ps1.deobfuscation.substitution import substitute_field
from refinery.lib.scripts.ps1.model import (
    Expression,
    Ps1AccessKind,
    Ps1ArrayExpression,
    Ps1AssignmentExpression,
    Ps1BreakStatement,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1ErrorNode,
    Ps1ExpressionStatement,
    Ps1HereString,
    Ps1InvokeMember,
    Ps1MemberAccess,
    Ps1ParenExpression,
    Ps1ScopeModifier,
    Ps1ScriptBlock,
    Ps1StringLiteral,
    Ps1SubExpression,
    Ps1TypeExpression,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.parser import Ps1Parser

if TYPE_CHECKING:
    from refinery.lib.scripts.ps1.analysis.callgraph import Ps1CallGraph
    from refinery.lib.scripts.ps1.analysis.dispatch import Ps1Dispatch


def store_dropped_to_value(rhs: Expression) -> Ps1ExpressionStatement:
    """
    The statement an expression becomes when it is lifted out of a position that swallowed its
    value: a discard of `rhs`, so the swallowing goes but whatever evaluating it does survives.

    The discard wrapper is not decoration. A bare expression statement *emits* its value, so
    rewriting `$unused = [ordered]@{ a = 1 }` to the hashtable alone makes the deobfuscated script
    print something the original never printed — and inside a function body, return it. The same
    holds for a `for` initializer, which PowerShell evaluates in a void context:
    `for ((Get-Date); $False; ) { }` prints nothing where the bare `(Get-Date)` prints the date.
    `$Null = ...` keeps the work and emits nothing. It carries `StatementEffect.DISCARD`, so a later
    pass drops it when the work it wraps is pure.
    """
    discard = Ps1AssignmentExpression(
        target=Ps1Variable(name='Null'), operator='=', value=rhs)
    return Ps1ExpressionStatement(expression=discard)


def collect_format_arguments(node: Expression) -> list[str | int] | None:
    """
    The values a `-f` operator's right-hand side hands to the format string, each as the number it
    names or else as the text it coerces to. The number is what a numeric specifier needs — `'{0:X}'
    -f 255` is `FF` and the digits of the text would not be — and everything else contributes what
    `[string]` of it produces, which is what every other string operator does with an operand.
    """
    facts = collect_facts(node)
    if facts is None:
        return None
    arguments: list[str | int] = []
    for fact in facts:
        number = integer_of(fact)
        if number is not None:
            arguments.append(number)
            continue
        text = coerced_text(fact)
        if text is None:
            return None
        arguments.append(text)
    return arguments


def unwrap_single_paren(node: Expression) -> Expression:
    if isinstance(node, Ps1ParenExpression) and node.expression is not None:
        return node.expression
    return node


def inside_value_producing_context(node) -> bool:
    """
    Return `True` when `node` is or is nested inside a context whose statement bodies produce
    observable values and must not be pruned as junk or dead code: a
    `refinery.lib.scripts.ps1.model.Ps1SubExpression` (`$(...)`), a
    `refinery.lib.scripts.ps1.model.Ps1ScriptBlock`, a
    `refinery.lib.scripts.ps1.model.Ps1ArrayExpression` (`@(...)`), or the statement-valued
    right-hand side of an assignment (`$x = if (...) { ... }`).
    """
    cursor = node
    prev = None
    while cursor is not None:
        if isinstance(cursor, (Ps1SubExpression, Ps1ScriptBlock, Ps1ArrayExpression)):
            return True
        if isinstance(cursor, Ps1AssignmentExpression) and cursor.value is prev:
            return True
        prev = cursor
        cursor = cursor.parent
    return False


def is_static_type_call(node: Ps1InvokeMember, canonical: str) -> bool:
    if node.access != Ps1AccessKind.STATIC:
        return False
    if not isinstance(node.object, Ps1TypeExpression):
        return False
    return is_type(node.object.name, canonical)


def detect_encoding_chain(node: Ps1InvokeMember) -> str | None:
    """
    If *node* is `[Text.Encoding]::X.GetString(args)`, return the encoding member name (e.g.
    `'UTF8'`).  Otherwise return `None`.
    """
    member = get_member_name(node.member)
    if member is None or member.lower() != 'getstring':
        return None
    obj = node.object
    if not isinstance(obj, Ps1MemberAccess):
        return None
    if obj.access != Ps1AccessKind.STATIC:
        return None
    if not isinstance(obj.object, Ps1TypeExpression):
        return None
    if not is_type(obj.object.name, 'System.Text.Encoding'):
        return None
    enc_name = get_member_name(obj.member)
    return enc_name


def extract_foreach_scriptblock(
    expr: Expression,
    shadowed: frozenset[str] = frozenset(),
) -> Ps1ScriptBlock | None:
    """
    The script block a `ForEach-Object` invocation runs once per input object, or `None` when
    *expr* is not one of `%`, `foreach` or `ForEach-Object` carrying a single positional block.

    *shadowed* is the whole-run set of command names the script has taken over
    (`refinery.lib.scripts.ps1.analysis.world.Ps1TypeWorld.shadowed_names`). The three spellings
    all resolve to `foreach-object`, and a script that redefines that name runs its own body where
    the block would otherwise run: measured on 5.1, `function ForEach-Object { 'H' }` makes
    `1, 2 | % { $_ * 2 }` write `H`, not `2 4`, so a caller that folds the block as the cmdlet's
    must pass the set and this refuses where the name is in it. The default is empty, so a caller
    with no world reads the name at face value.
    """
    if not isinstance(expr, Ps1CommandInvocation):
        return None
    name = get_command_name(expr)
    if name is None or name.lower() not in FOREACH_ALIASES:
        return None
    if resolve_command_name(expr) in shadowed:
        return None
    if len(expr.arguments) != 1:
        return None
    arg = expr.arguments[0]
    if isinstance(arg, Ps1CommandArgument):
        if arg.kind != Ps1CommandArgumentKind.POSITIONAL:
            return None
        arg = arg.value
    if isinstance(arg, Ps1ScriptBlock):
        return arg
    return None


def is_pipeline_item(node: Node | None) -> TypeGuard[Ps1Variable]:
    """
    Return `True` when `node` is the current pipeline item variable, written either as `$_` or its
    full synonym `$PSItem`.
    """
    return (
        isinstance(node, Ps1Variable)
        and node.scope == Ps1ScopeModifier.NONE
        and node.name.lower() in ('_', 'psitem')
    )


def ps_divide(a: int | float, b: int | float) -> int | float:
    """
    PowerShell division: integer operands yield an `int` only when the division is exact, otherwise
    a `float`; any float operand yields a `float`. Raises `ZeroDivisionError` on division by zero.
    """
    if b == 0:
        raise ZeroDivisionError
    if isinstance(a, int) and isinstance(b, int) and a % b == 0:
        return a // b
    return a / b


def ps_modulo(a: int | float, b: int | float) -> int | float:
    """
    PowerShell modulo: the result truncates toward zero and takes the sign of the dividend (unlike
    Python's floored `%`). Raises `ZeroDivisionError` when `b` is zero.
    """
    if b == 0:
        raise ZeroDivisionError
    if isinstance(a, int) and isinstance(b, int):
        r = abs(a) % abs(b)
        return -r if a < 0 else r
    return math.fmod(a, b)


def ps_shift_left(value: int, count: int) -> int:
    """
    PowerShell `-shl`: the left operand is taken as a 32-bit integer unless its magnitude needs 64
    bits, the shift count is masked to the operand width (5 bits for `Int32`, 6 for `Int64`), and the
    result wraps within the signed range of that width, matching .NET.
    """
    width = 32 if -0x80000000 <= value <= 0x7FFFFFFF else 64
    span = 1 << width
    result = (value << (count & (width - 1))) & (span - 1)
    if result >= span >> 1:
        result -= span
    return result


def ps_shift_right(value: int, count: int) -> int:
    """
    PowerShell `-shr`: an arithmetic, sign-preserving right shift of the left operand taken as a
    32-bit integer unless its magnitude needs 64 bits, with the shift count masked to the operand
    width (5 bits for `Int32`, 6 for `Int64`), matching .NET.
    """
    width = 32 if -0x80000000 <= value <= 0x7FFFFFFF else 64
    return value >> (count & (width - 1))


def switch_text(value) -> str | None:
    """
    The text a `switch` clause comparison reads *value* as, or `None` where the host culture
    writes it: measured, the clause test compares the texts of the two operands once either is not
    a number, so every other operand reaches the comparison as its text — a `Boolean` as `True`
    or `False`, `$null` as the empty string, an integer as its digits — and a `Double`'s text is
    the culture's to write.
    """
    if isinstance(value, bool):
        return 'True' if value else 'False'
    if isinstance(value, str):
        return value
    if value is None:
        return ''
    if isinstance(value, int):
        return str(value)
    return None


def switch_clause_body(
    body: list[Statement],
    dispatch: Ps1Dispatch,
    calls: Ps1CallGraph,
    shadowed: frozenset[str],
) -> tuple[list[Statement], bool] | None:
    """
    The statements of a matched switch clause and whether the clause ends the switch, which an
    unlabelled trailing `break` does; or `None` when inlining the clause would move where a jump in
    it lands, or what a variable in it reads. Any other `break` or `continue` that leaves the clause
    lands on the switch, or on what its label names, and once the clause stands outside the switch
    an unlabelled one lands on the loop around it instead. A labelled one is refused without
    matching its label. The switch binds `$_` and `$PSItem` to the value a clause runs for and
    `$switch` to its enumerator; outside the switch these read whatever the code around it holds,
    and a block the clause runs reads them from the clause's scope as well, as does the body of a
    function the clause calls. A `$_` that a pipeline in the clause binds for its own body reads
    that binding instead; *shadowed* is the whole-run set of command names the script has taken
    over, which `refinery.lib.scripts.ps1.analysis.blocks.binds_the_pipeline_variable` reads.
    """
    stmts = list(body)
    stop = False
    if stmts and isinstance(last := stmts[-1], Ps1BreakStatement) and last.label is None:
        stmts = stmts[:-1]
        stop = True
    if any(dispatch.lets_out_a_loop_jump(stmt) for stmt in stmts):
        return None
    if reads_what_the_switch_binds(stmts, calls, shadowed):
        return None
    return stmts, stop


#: The variables a switch binds for the clause it runs: the value it runs the clause for, under
#: both its names, and the enumerator.
_BOUND_BY_A_SWITCH = frozenset({
    '_',
    'psitem',
    'switch',
})

#: The variables of `_BOUND_BY_A_SWITCH` that a pipeline binds again for a body it runs once per
#: input object.
_BOUND_BY_A_PIPELINE = frozenset({
    '_',
    'psitem',
})


def reads_what_the_switch_binds(
    nodes: Sequence[Node],
    calls: Ps1CallGraph,
    shadowed: frozenset[str],
) -> bool:
    """
    Whether running *nodes* may read a variable of `_BOUND_BY_A_SWITCH`, however its name is
    spelled: where the read is written in *nodes*, and in the body of every function that *calls*
    says they call, since a function reads these from whatever scope calls it. Below a body that a
    pipeline runs once per input object, the variables of `_BOUND_BY_A_PIPELINE` read what that
    pipeline binds.
    """
    pending: list[tuple[Node, bool]] = [(node, False) for node in nodes]
    reached: set[tuple[int, bool]] = set()
    while pending:
        node, rebound = pending.pop()
        if isinstance(node, Ps1ScriptBlock):
            rebound = rebound or binds_the_pipeline_variable(node, shadowed) is not None
        bound = _BOUND_BY_A_SWITCH - _BOUND_BY_A_PIPELINE if rebound else _BOUND_BY_A_SWITCH
        if reads_one_of(node, bound):
            return True
        pending.extend((child, rebound) for child in node.children())
        if not isinstance(node, Ps1CommandInvocation):
            continue
        name = get_command_name(node)
        for definition in () if name is None else calls.definitions(name):
            if definition.body is not None and (id(definition), rebound) not in reached:
                reached.add((id(definition), rebound))
                pending.append((definition.body, rebound))
    return False


def switch_matches(value, condition, *, case_sensitive: bool = False) -> bool | None:
    """
    PowerShell `switch` clause matching for already-evaluated scalar values, or `None` where the
    host culture decides the match and this does not. Measured, two numbers compare numerically —
    `5` matches `5.0` — and every other pairing compares the texts of the two operands, which is
    an answer no `-eq` direction gives: `'True'` matches `$true`, `'007'` does not match `7`, `5`
    does not match `'005'`, and `$null` matches only `''`. A text either side carries beyond ASCII
    is a collation there and not a reading of code points, and the two agree only where both
    operands are ASCII.
    """
    if _switches_as_numbers(value, condition):
        return value == condition
    left = switch_text(value)
    right = switch_text(condition)
    if left is None or right is None:
        return None
    if not left.isascii() or not right.isascii():
        return None
    return left == right if case_sensitive else left.lower() == right.lower()


def _switches_as_numbers(value, condition) -> bool:
    """
    Whether both operands are numbers no `Boolean` hides in, the one pairing the clause test
    answers numerically: measured, `5` matches `5.0` while `$true` matches no number at all.
    """
    return (
        isinstance(value, (int, float))
        and isinstance(condition, (int, float))
        and not isinstance(value, bool)
        and not isinstance(condition, bool)
    )


@functools.lru_cache(maxsize=4096)
def is_bare_command_name(name: str) -> bool:
    """
    Whether `name` can be written as a command name without quotes: written alone, it reads back as
    one command of exactly that name, with no argument, operator or redirection. The question is
    put to the parser rather than restated as a set of characters, because a set misses what the
    reader does with them: a typographic quote opens a string, a `#` at the start opens a comment,
    and a keyword starts a statement.
    """
    if not name:
        return False
    script = Ps1Parser(name).parse()
    commands = [node for node in script.walk() if isinstance(node, Ps1CommandInvocation)]
    if len(script.body) != 1 or len(commands) != 1:
        return False
    command, = commands
    literal = command.name
    return (
        isinstance(literal, Ps1StringLiteral)
        and literal.is_bare_word
        and literal.value == name
        and not command.arguments
        and not command.invocation_operator
        and not command.redirections
        and not any(isinstance(node, Ps1ErrorNode) for node in script.walk())
    )


def set_command_name(node: Ps1CommandInvocation, name: str) -> bool:
    """
    Replace the command name of `node` with a literal for `name`, quoting it (and adding the call
    operator `&`) when the name is not a bare-safe command token. Returns `True` when the name
    actually changed, so callers should only `mark_changed()` on a `True` result; this guards
    against self-resolving rewrites that would otherwise loop forever.

    Both edits go through the mutation API — the name through
    `refinery.lib.scripts.ps1.deobfuscation.substitution.substitute_field` and the operator through
    `refinery.lib.scripts.set_value` — so the rewrite advances the tree's mutation counter and every
    analysis model over it is rebuilt from the name now written.

    The operator is written only once the name has landed, because a substitution that would drop a
    redirection is refused and the command then runs exactly as written, call operator included.
    """
    if node.name is not None and string_value(node.name) == name:
        return False
    offset = node.name.offset if node.name is not None else -1
    bare = is_bare_command_name(name)
    if bare:
        literal: Ps1StringLiteral | Ps1HereString = Ps1StringLiteral(
            offset=offset, value=name, raw=name)
    else:
        literal = make_string_literal(name)
        literal.offset = offset
    if not substitute_field(node, 'name', literal):
        return False
    if not bare and not node.invocation_operator:
        set_value(node, 'invocation_operator', '&')
    return True
