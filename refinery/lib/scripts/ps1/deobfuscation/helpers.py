"""
Shared utilities for PowerShell deobfuscation transforms.
"""
from __future__ import annotations

import functools

from typing import TYPE_CHECKING, Sequence, TypeGuard

from refinery.lib.scripts import Node, Statement, set_value
from refinery.lib.scripts.ps1.analysis.blocks import binds_the_pipeline_variable, reads_one_of
from refinery.lib.scripts.ps1.analysis.values import (
    Ps1Fact,
    coerced_text,
    collect_facts,
    elements_of,
    integer_of,
    make_string_literal,
)
from refinery.lib.scripts.ps1.ast import (
    get_command_name,
    get_member_name,
    get_named_blocks,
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
    Ps1Script,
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

#: The most elements a collection a pass writes into the script may hold. A fold or an emulated run
#: builds a larger one where the script does, and spelling it would put every element into the
#: script text.
MAX_WRITTEN_ELEMENTS = 0x1000


def too_large_to_write(fact: Ps1Fact) -> bool:
    """
    Whether *fact* is a collection of more than `MAX_WRITTEN_ELEMENTS` elements, which no pass
    writes into the script.
    """
    elements = elements_of(fact)
    return elements is not None and len(elements) > MAX_WRITTEN_ELEMENTS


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


def parsed_code(code: str) -> Ps1Script | None:
    """
    The script that text run as code parses to, or `None` where 5.1 refuses to parse it and so
    runs none of it: measured, `Invoke-Expression '}{'` reports `ParseException` and the script
    goes on to its next statement. The parser here reads on past such an error and leaves a node
    standing for what it could not read, so a script holding one is not code that runs, and its
    statements written into the script in place of the text would stop the whole script from
    parsing. Each call parses anew, because the caller writes the statements into a script.
    """
    try:
        script = Ps1Parser(code).parse()
    except Exception:
        return None
    if any(isinstance(node, Ps1ErrorNode) for node in script.walk()):
        return None
    return script


def holds_no_statement(script: Ps1Script) -> bool:
    """
    Whether *script* holds no code at all: no statement, no named block and no `param` block.
    """
    return not script.body and not get_named_blocks(script) and script.param_block is None


def runs_as_nothing(code: str) -> bool:
    """
    Whether `Invoke-Expression` handed *code* does nothing: the text is not empty, and holds no
    statement, only blanks and comments. Measured on 5.1, `Invoke-Expression ' '` and
    `Invoke-Expression '# c'` raise nothing, write nothing, leave `$Error` and `$?` as they were,
    and the code around them goes on with its next statement. The empty text is not one of them: the
    binder rejects it as an argument. Text whose first character past the blanks opens no comment
    begins a statement or a parse error, so only text that may be blank is parsed at all, which a
    whole payload would cost.
    """
    text = code.lstrip()
    if not code or text and not text.startswith(('#', '<#')):
        return False
    script = parsed_code(code)
    return script is not None and holds_no_statement(script)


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
