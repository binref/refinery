"""
Inline constant IEX (Invoke-Expression) and [scriptblock]::Create() calls
by parsing the string argument.

When the argument is not a plain string literal but a .NET expression chain
(e.g. base64-decode -> decompress -> stream-read), the evaluator attempts to
resolve it to a string value at deobfuscation time.
"""
from __future__ import annotations

import gzip
import zlib

from typing import Iterable

from refinery.lib.scripts import Expression, Node, Statement, Transformer
from refinery.lib.scripts.ps1.analysis.blocks import (
    CALL_BOUND_VARIABLES,
    PROVENANCE_VARIABLES,
    reads_one_of,
    runs_alike_in_the_scope_around_it,
)
from refinery.lib.scripts.ps1.analysis.cache import model_cache
from refinery.lib.scripts.ps1.analysis.textops import dotnet_from_base64, stream_reader_text
from refinery.lib.scripts.ps1.analysis.values import collect_byte_array, integer_of, is_fault_free, read
from refinery.lib.scripts.ps1.analysis.world import names_taken_over
from refinery.lib.scripts.ps1.ast import (
    encoding_property,
    extract_new_object,
    get_body,
    get_command_name,
    get_member_name,
    get_named_blocks,
    is_scriptblock_create,
    is_using_statement,
    normalize_dotnet_type_name,
    resolve_command_name,
    string_value,
    unwrap_parens,
)
from refinery.lib.scripts.ps1.data import is_type
from refinery.lib.scripts.ps1.deobfuscation.helpers import (
    extract_foreach_scriptblock,
    parsed_code,
    runs_as_nothing,
)
from refinery.lib.scripts.ps1.deobfuscation.removal import Ps1RemovalPlans
from refinery.lib.scripts.ps1.deobfuscation.substitution import (
    carried_redirections,
    substitute,
    substitute_field,
    substitute_statements,
)
from refinery.lib.scripts.ps1.model import (
    Ps1AccessKind,
    Ps1ArrayExpression,
    Ps1ArrayLiteral,
    Ps1AssignmentExpression,
    Ps1BinaryExpression,
    Ps1CastExpression,
    Ps1Code,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1ExpressionStatement,
    Ps1InvokeMember,
    Ps1MemberAccess,
    Ps1ParenExpression,
    Ps1Pipeline,
    Ps1PipelineElement,
    Ps1ReturnStatement,
    Ps1Script,
    Ps1ScriptBlock,
    Ps1StringLiteral,
    Ps1SubExpression,
    Ps1TypeExpression,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.token import parameter_name

_IEX_NAMES = frozenset({'iex', 'invoke-expression'})

_INVOKE_METHODS = frozenset({'invoke', 'invokereturnasis'})

_INVOKE_COMMAND_NAMES = frozenset({'invoke-command', 'icm'})


def _runs_the_command_it_names(cmd: Ps1CommandInvocation, shadowed: frozenset[str]) -> bool:
    """
    Whether *cmd* runs the command its name resolves to, rather than a function or an item of the
    `function:` drive under that name, which outranks the cmdlet. *shadowed* is the whole-run set of
    command names the script takes over.
    """
    return resolve_command_name(cmd) not in shadowed


def _holds_a_using_statement(script: Ps1Script) -> bool:
    """
    Whether *script*, code parsed from a string, holds a `using` statement. Only the start of a
    script may hold one, and the string is a script of its own where its statements, once inlined,
    stand anywhere.
    """
    return any(
        isinstance(statement, Ps1ExpressionStatement)
        and is_using_statement(statement.expression)
        for statement in script.body
    )


def _returns_from_the_code(script: Ps1Script) -> bool:
    """
    Whether *script*, code parsed from a string, holds a `return` that leaves the code itself: one
    no script block of its own stands around, including one in a `trap` of the code. The code is
    a block of its own where `Invoke-Expression` runs it, so such a `return` ends the code alone;
    once the statements stand where the call stood, it ends whatever holds them.
    """
    for node in script.walk():
        if not isinstance(node, Ps1ReturnStatement):
            continue
        cursor = node.parent
        while cursor is not None and not isinstance(cursor, Ps1Code):
            cursor = cursor.parent
        if cursor is script:
            return True
    return False


def _try_extract_invoke_command_body(
    cmd: Ps1CommandInvocation,
    shadowed: frozenset[str] = frozenset(),
) -> list | None:
    """
    If `cmd` is `Invoke-Command` handed a literal block as `-ScriptBlock`, optionally with
    `-NoNewScope`, and the statements of the block do the same in place of the call, return them.

    Any other argument refuses the call. A remoting parameter runs the block somewhere else, and an
    argument list or input object binds values the statements would no longer receive. Without
    `-NoNewScope` the block runs in a child scope, which only statements that
    `refinery.lib.scripts.ps1.analysis.blocks.runs_alike_in_the_scope_around_it` clears may leave.
    The block is not otherwise rewritten: it is written out in the source already, and the call
    around it hides nothing an analyst has to decode.

    An empty block resolves to no statements, which is not code to inline but a statement to delete,
    and deleting one is `refinery.lib.scripts.ps1.deobfuscation.removal`'s question rather than this
    pass's. It is reported as nothing resolved, the same answer `_try_parse` gives for a string that
    parses to an empty script.
    """
    name = get_command_name(cmd)
    if name is None or name.lower() not in _INVOKE_COMMAND_NAMES:
        return None
    if cmd.redirections or not _runs_the_command_it_names(cmd, shadowed):
        return None
    scriptblock: Ps1ScriptBlock | None = None
    own_scope = True
    index = 0
    args = cmd.arguments
    while index < len(args):
        arg = args[index]
        if not isinstance(arg, Ps1CommandArgument) or arg.kind != Ps1CommandArgumentKind.SWITCH:
            return None
        name_lower = arg.name.lower() if isinstance(arg.name, str) else ''
        if name_lower == '-nonewscope':
            own_scope = False
            index += 1
            continue
        if name_lower != '-scriptblock' or scriptblock is not None or index + 1 >= len(args):
            return None
        next_arg = args[index + 1]
        if isinstance(next_arg, Ps1CommandArgument):
            if next_arg.kind != Ps1CommandArgumentKind.POSITIONAL:
                return None
            next_arg = next_arg.value
        if not isinstance(next_arg, Ps1ScriptBlock):
            return None
        scriptblock = next_arg
        index += 2
    if scriptblock is None or not scriptblock.body:
        return None
    if not runs_alike_in_the_scope_around_it(scriptblock, own_scope):
        return None
    return list(scriptblock.body)


def _is_execution_context_invoke_script(expr: Ps1InvokeMember) -> bool:
    """
    Return `True` when `expr` matches `$ExecutionContext.InvokeCommand.InvokeScript(...)`.
    """
    return (
        expr.access == Ps1AccessKind.INSTANCE
        and isinstance(expr.member, str)
        and expr.member.lower() == 'invokescript'
        and len(expr.arguments) == 1
        and isinstance(mid := expr.object, Ps1MemberAccess)
        and mid.access == Ps1AccessKind.INSTANCE
        and isinstance(mid.member, str)
        and mid.member.lower() == 'invokecommand'
        and isinstance(root := mid.object, Ps1Variable)
        and root.name.lower() == 'executioncontext'
    )


def _is_command_switch(arg) -> bool:
    return (
        isinstance(arg, Ps1CommandArgument)
        and arg.kind == Ps1CommandArgumentKind.SWITCH
        and isinstance(arg.name, str)
        and parameter_name(arg.name).startswith('c')
    )


def _extract_iex_value(cmd: Ps1CommandInvocation) -> Expression | None:
    args = cmd.arguments
    if len(args) == 1:
        arg = args[0]
    elif len(args) == 2 and _is_command_switch(args[0]):
        arg = args[1]
    else:
        return None
    if isinstance(arg, Ps1CommandArgument):
        if arg.kind != Ps1CommandArgumentKind.POSITIONAL:
            return None
        return arg.value
    return arg


def _is_the_code_of_a_call_running_code(node: Node, shadowed: frozenset[str]) -> bool:
    """
    Whether *node*, in parentheses, is the code another call of `Invoke-Expression` runs. An error
    raised there ends that call's statement, where in a `$( )` it hands the call nothing, which
    the command rejects as an error of its own and does nothing else: measured, with `$x` holding
    5, `$x = Invoke-Expression ([int]'a')` and `$x = Invoke-Expression ($([int]'a'))` both leave
    5, the second reporting one error more.
    """
    paren = node.parent
    if not isinstance(paren, Ps1ParenExpression):
        return False
    holder = paren.parent
    if isinstance(holder, Ps1CommandArgument):
        holder = holder.parent
    if not isinstance(holder, Ps1CommandInvocation):
        return False
    name = get_command_name(holder)
    return (
        name is not None
        and name.lower() in _IEX_NAMES
        and _runs_the_command_it_names(holder, shadowed)
        and _extract_iex_value(holder) is paren
    )


def _try_extract_scriptblock_create_arg(expr: Expression) -> Expression | None:
    """
    If `expr` is `[scriptblock]::Create(arg)` with a single argument, return that argument. The
    recognition is shared with the closed-world predicate through
    `refinery.lib.scripts.ps1.ast.is_scriptblock_create`; the arity check stays local, because
    inlining needs the one argument the predicate, which only classifies, does not.
    """
    if not is_scriptblock_create(expr):
        return None
    if len(expr.arguments) != 1:
        return None
    return expr.arguments[0]


def _opens_to_decompress(mode: Expression) -> bool:
    """
    Whether *mode*, the second argument of a `DeflateStream` or `GZipStream`, opens the stream to
    decompress: `[IO.Compression.CompressionMode]::Decompress`, its name as text, or its value `0`.
    A stream opened to compress cannot be read, and the read raises on the host.
    """
    if isinstance(mode, Ps1ParenExpression) and mode.expression is not None:
        return _opens_to_decompress(mode.expression)
    if (
        isinstance(mode, Ps1MemberAccess)
        and mode.access == Ps1AccessKind.STATIC
        and isinstance(mode.object, Ps1TypeExpression)
        and is_type(mode.object.name, 'System.IO.Compression.CompressionMode')
    ):
        name = get_member_name(mode.member)
        return name is not None and name.lower() == 'decompress'
    text = string_value(mode)
    if text is not None:
        return text.strip().lower() == 'decompress'
    return integer_of(read(mode)) == 0


def _try_evaluate(
    expr: Expression,
    bindings: dict[str, str | bytes] | None = None,
    shadowed: frozenset[str] = frozenset(),
) -> str | bytes | None:
    """
    Recursively evaluate a .NET expression chain to `str` or `bytes`. Handles the pattern:

        [Convert]::FromBase64String(literal)
        -> [IO.MemoryStream]
        -> New-Object DeflateStream/GZipStream(stream, Decompress)
        -> New-Object StreamReader(stream, encoding)
        -> .ReadToEnd()

    Also handles pipelines of the form

        expr | %{ body } | %{ body }

    where the `ForEach-Object` stage receives the previous result via `$_`.

    *shadowed* is the whole-run set of command names the script has taken over. A pipeline stage
    reads it so a `%` the script has redefined runs its own body rather than the cmdlet, and the
    chain refuses rather than decode what 5.1 never decodes — see `extract_foreach_scriptblock`.
    """
    if isinstance(expr, Ps1StringLiteral):
        return expr.value

    if isinstance(expr, Ps1ParenExpression) and expr.expression is not None:
        return _try_evaluate(expr.expression, bindings, shadowed)

    if isinstance(expr, Ps1SubExpression):
        if len(expr.body) == 1:
            stmt = expr.body[0]
            if isinstance(stmt, Ps1ExpressionStatement) and stmt.expression is not None:
                return _try_evaluate(stmt.expression, bindings, shadowed)
        return None

    if isinstance(expr, Ps1Variable):
        if bindings and expr.name.lower() in bindings:
            return bindings[expr.name.lower()]
        return None

    if isinstance(expr, (Ps1ArrayLiteral, Ps1ArrayExpression)):
        return collect_byte_array(expr)

    if isinstance(expr, Ps1BinaryExpression) and expr.operator == '+':
        if expr.left is not None and expr.right is not None:
            left = _try_evaluate(expr.left, bindings, shadowed)
            right = _try_evaluate(expr.right, bindings, shadowed)
            if isinstance(left, str) and isinstance(right, str):
                return left + right

    if isinstance(expr, Ps1InvokeMember):
        if (
            expr.access == Ps1AccessKind.STATIC
            and isinstance(expr.object, Ps1TypeExpression)
            and is_type(expr.object.name, 'System.Convert')
            and isinstance(expr.member, str)
            and expr.member.lower() == 'frombase64string'
            and len(expr.arguments) == 1
        ):
            sv = string_value(expr.arguments[0])
            if sv is not None:
                return dotnet_from_base64(sv)

        if (
            expr.access == Ps1AccessKind.INSTANCE
            and isinstance(expr.member, str)
            and expr.member.lower() == 'readtoend'
            and len(expr.arguments) == 0
            and expr.object is not None
        ):
            return _try_evaluate(expr.object, bindings, shadowed)

    if isinstance(expr, Ps1CastExpression) and expr.operand is not None:
        tn = normalize_dotnet_type_name(expr.type_name)
        if tn == 'io.memorystream':
            return _try_evaluate(expr.operand, bindings, shadowed)
        if tn == 'byte[]':
            return collect_byte_array(expr)

    if isinstance(expr, Ps1CommandInvocation):
        result = extract_new_object(expr)
        if result is None:
            return None
        type_name, ctor_args = result
        tn = normalize_dotnet_type_name(type_name)

        if tn == 'io.memorystream' and len(ctor_args) >= 1:
            return _try_evaluate(ctor_args[0], bindings, shadowed)

        if tn in ('io.compression.deflatestream', 'io.compression.gzipstream'):
            if len(ctor_args) not in (2, 3) or not _opens_to_decompress(ctor_args[1]):
                return None
            data = _try_evaluate(ctor_args[0], bindings, shadowed)
            if isinstance(data, bytes):
                try:
                    if tn == 'io.compression.gzipstream':
                        return gzip.decompress(data)
                    return zlib.decompress(data, -15)
                except Exception:
                    return None

        if tn == 'io.streamreader' and len(ctor_args) in (1, 2):
            data = _try_evaluate(ctor_args[0], bindings, shadowed)
            if not isinstance(data, bytes):
                return None
            if len(ctor_args) == 1:
                return stream_reader_text(data)
            encoding = encoding_property(unwrap_parens(ctor_args[1]))
            if encoding is None:
                return None
            return stream_reader_text(data, encoding)

    if isinstance(expr, Ps1Pipeline):
        return _try_evaluate_pipeline(expr, bindings, shadowed)

    return None


def _try_evaluate_pipeline(
    node: Ps1Pipeline,
    bindings: dict[str, str | bytes] | None = None,
    shadowed: frozenset[str] = frozenset(),
) -> str | bytes | None:
    """
    Evaluate a pipeline `expr | %{ body } | %{ body }` by threading the result of each stage into
    the next via `$_` bindings. *shadowed* refuses a stage whose `ForEach-Object` the script has
    redefined — see `extract_foreach_scriptblock`.
    """
    if not node.elements:
        return None
    first = node.elements[0]
    if not isinstance(first, Ps1PipelineElement):
        return None
    if first.expression is None:
        return None
    value = _try_evaluate(first.expression, bindings, shadowed)
    if value is None:
        return None
    for elem in node.elements[1:]:
        if not isinstance(elem, Ps1PipelineElement):
            return None
        if elem.expression is None:
            return None
        script_block = extract_foreach_scriptblock(elem.expression, shadowed)
        if script_block is None:
            return None
        if len(script_block.body) != 1:
            return None
        stmt = script_block.body[0]
        if isinstance(stmt, Ps1ExpressionStatement):
            inner_expr = stmt.expression
        elif isinstance(stmt, Expression):
            inner_expr = stmt
        else:
            return None
        if inner_expr is None:
            return None
        stage_bindings: dict[str, str | bytes] = {**(bindings or {}), '_': value}
        value = _try_evaluate(inner_expr, stage_bindings, shadowed)
        if value is None:
            return None
    return value


def _resolve_to_string(expr: Expression, shadowed: frozenset[str] = frozenset()) -> str | None:
    """
    Try to resolve an expression to a string: first as a literal, then via evaluation. *shadowed* is
    the whole-run set of command names the script has taken over, threaded to `_try_evaluate` so a
    redefined `ForEach-Object` in a decode pipeline is not read as the cmdlet.
    """
    s = string_value(expr)
    if s is not None:
        return s
    result = _try_evaluate(expr, shadowed=shadowed)
    if isinstance(result, str):
        return result
    return None


def _try_extract_scriptblock_create_from_statement(expr: Expression) -> Expression | None:
    """
    Given a top-level expression, check whether it is one of:

    - `&([scriptblock]::Create(arg))`
    - `[scriptblock]::Create(arg).Invoke()`
    - `[scriptblock]::Create(arg).InvokeReturnAsIs()`
    - `$ExecutionContext.InvokeCommand.InvokeScript(arg)`

    Returns the `Create`/`InvokeScript` argument expression, or `None`. Each of these runs the code
    in a scope of its own, which is what `Ps1IexInlining._splice_or_call` keeps. A call that passes
    arguments is not matched: they bind to the code's parameters, which the inlined code would no
    longer have.
    """
    if isinstance(expr, Ps1CommandInvocation) and expr.invocation_operator == '&':
        if expr.arguments or expr.redirections:
            return None
        name = expr.name
        if isinstance(name, Ps1ParenExpression):
            name = name.expression
        if name is not None:
            return _try_extract_scriptblock_create_arg(name)
    if isinstance(expr, Ps1InvokeMember):
        if (
            expr.access == Ps1AccessKind.INSTANCE
            and isinstance(expr.member, str)
            and expr.member.lower() in _INVOKE_METHODS
            and expr.object is not None
            and not expr.arguments
        ):
            return _try_extract_scriptblock_create_arg(expr.object)
        if _is_execution_context_invoke_script(expr):
            return expr.arguments[0]
    return None


class Ps1IexInlining(Transformer):
    """
    Replaces the following patterns with the parsed statements from the
    reflectively loaded code:

    - `'CODE' | Invoke-Expression`
    - `Invoke-Expression 'CODE'`
    - `[scriptblock]::Create('CODE')`
    """

    def __init__(self):
        super().__init__()
        self._shadowed: frozenset[str] = frozenset()

    def visit(self, node):
        """
        The whole-run set of command names the script has taken over is measured once here and
        widened by the names each payload this walk puts into the script takes over
        (`refinery.lib.scripts.ps1.analysis.world.names_taken_over`), which is the set a measurement
        of the script would find after the payload: an `Invoke-Expression` this walk has inlined
        can install a `function ForEach-Object`, and a decode pipeline read later in the same walk
        must see it or it inlines what 5.1 never runs. Measuring the script again after every
        inline instead costs the whole script per payload. A payload taking the place of the call
        removes no name: the set may keep a name only the call's text spelled, which refuses more.
        """
        self._shadowed = model_cache(self, node).closed_world.shadowed_names
        self._inline_statements(node)
        self._inline_expressions(node)
        self._delete_code_that_runs_as_nothing(node)
        return None

    def _took_in(self, code: Iterable[Node]) -> None:
        for part in code:
            self._shadowed |= names_taken_over(part)

    def _delete_code_that_runs_as_nothing(self, node):
        """
        Delete each statement that is nothing but `Invoke-Expression` run on text that runs as
        nothing (`refinery.lib.scripts.ps1.deobfuscation.helpers.runs_as_nothing`): there are no
        statements to put in its place, so the statement goes. Deleting one is still the removal
        plans' question, which keep it where a read of `$?` observes it; they are told that it
        cannot fault. A statement carrying a redirection opens its target, and stays.
        """
        plans: Ps1RemovalPlans | None = None
        for container in list(node.walk()):
            body = get_body(container)
            if body is None:
                continue
            for statement in body:
                if not isinstance(statement, Ps1ExpressionStatement):
                    continue
                if isinstance(statement.expression, Ps1AssignmentExpression):
                    continue
                if carried_redirections(statement):
                    continue
                code = self._try_extract_iex_string(statement, self._shadowed)
                if code is None:
                    code = self._try_extract_piped_iex_string(statement, self._shadowed)
                if code is None or not runs_as_nothing(code):
                    continue
                if plans is None:
                    cache = model_cache(self, node)
                    plans = Ps1RemovalPlans(
                        handlers=cache.handlers,
                        under_the_world=False,
                        error_state=cache.error_state,
                    )
                plans.propose(statement, cannot_fault=True)
        if plans is not None and plans.commit():
            self.mark_changed()

    def _inline_statements(self, node):
        """
        Put the code each statement of a body runs in its place, the statements of one body landing
        together as one edit of it (`substitute_statements`): an edit of a body costs the whole
        body, and a loader is often one long body of calls that run code. A refused substitution is
        not counted as a change: `refinery.lib.scripts.ps1.deobfuscation.deobfuscate` runs its
        passes to a fixpoint, so a pass that reports a change it did not make never converges.
        """
        for container in list(node.walk()):
            body = get_body(container)
            if body is None:
                continue
            spliced: list[tuple[Statement, list[Statement]]] = []
            for statement in list(body):
                parsed = self._try_resolve_inline(statement)
                if parsed is None:
                    continue
                assignment = self._assignment_of(statement)
                if assignment is None:
                    spliced.append((statement, parsed))
                    self._took_in(parsed)
                elif self._bind(assignment, parsed):
                    self._took_in(parsed)
                    self.mark_changed()
            if spliced and substitute_statements(container, spliced):
                self.mark_changed()

    @staticmethod
    def _assignment_of(statement: Statement) -> Ps1AssignmentExpression | None:
        if not isinstance(statement, Ps1ExpressionStatement):
            return None
        expression = statement.expression
        return expression if isinstance(expression, Ps1AssignmentExpression) else None

    @staticmethod
    def _bind(assignment: Ps1AssignmentExpression, parsed: list[Statement]) -> bool:
        """
        Bind the code an assignment's (piped) `Invoke-Expression` runs to the assignment's target,
        reporting whether it landed. Code that is not a single expression cannot be bound to one, so
        the statement is left untouched rather than the target silently discarded.
        """
        if len(parsed) != 1:
            return False
        inlined = parsed[0]
        if not isinstance(inlined, Ps1ExpressionStatement) or inlined.expression is None:
            return False
        return substitute_field(assignment, 'value', inlined.expression)

    def _try_resolve_inline(self, stmt) -> list | None:
        shadowed = self._shadowed
        code = self._try_extract_iex_string(stmt, shadowed)
        if code is None:
            code = self._try_extract_piped_iex_string(stmt, shadowed)
        if code is not None:
            return self._try_parse(code)
        code = self._try_extract_scriptblock_create_string(stmt, shadowed)
        if code is not None:
            return self._splice_or_call(code, isinstance(stmt.expression, Ps1CommandInvocation))
        return self._try_extract_invoke_command(stmt, shadowed)

    def _inline_expressions(self, node):
        for expr in list(node.walk()):
            if isinstance(expr, Ps1CommandInvocation):
                if isinstance(expr.parent, Ps1ExpressionStatement):
                    continue
                replacement = self._try_inline_expression(expr)
            elif isinstance(expr, Ps1InvokeMember):
                if isinstance(expr.parent, Ps1ExpressionStatement):
                    continue
                replacement = self._try_inline_scriptblock_create_expression(expr)
            else:
                continue
            if replacement is None:
                continue
            if not substitute(expr, replacement):
                continue
            self._took_in((replacement,))
            self.mark_changed()

    def _try_inline_expression(self, node: Ps1CommandInvocation) -> Expression | None:
        """
        What stands in place of a call that runs code of one statement in a value position: the one
        value the code spells where it cannot fail, and otherwise the statement in a `$( )`. An
        error the code raises ends only the statement of the call that runs it, so the statement
        holding the call still finishes, and so does one holding a `$( )`: measured,
        `$x = 5; $x = Invoke-Expression '[int]''a'''` empties `$x`, as `$x = $([int]'a')` does,
        where `$x = [int]'a'` leaves it 5. A statement of the code that writes nothing, such as an
        assignment, writes nothing in a `$( )` either. The value is written bare as well where it
        is the code of another `Invoke-Expression`, which `_is_the_code_of_a_call_running_code`
        explains.
        """
        shadowed = self._shadowed
        sb_arg = _try_extract_scriptblock_create_from_statement(node)
        if sb_arg is not None:
            code = _resolve_to_string(sb_arg, shadowed)
            parsed = None if code is None else self._try_parse_in_a_scope_of_its_own(code)
        else:
            name = get_command_name(node)
            if name is None or name.lower() not in _IEX_NAMES:
                return None
            if not _runs_the_command_it_names(node, shadowed):
                return None
            val = _extract_iex_value(node)
            if val is None:
                return None
            code = _resolve_to_string(val, shadowed)
            parsed = None if code is None else self._try_parse(code)
        if parsed is None or len(parsed) != 1:
            return None
        stmt, = parsed
        if (
            isinstance(stmt, Ps1ExpressionStatement)
            and stmt.expression is not None
            and (
                is_fault_free(stmt.expression)
                or _is_the_code_of_a_call_running_code(node, shadowed)
            )
        ):
            return stmt.expression
        return Ps1SubExpression(body=[stmt])

    def _try_inline_scriptblock_create_expression(self, node: Ps1InvokeMember) -> Expression | None:
        """
        Handles:
        - `[scriptblock]::Create(expr).Invoke()`
        - `$ExecutionContext.InvokeCommand.InvokeScript(expr)`
        in expression position.
        """
        if _is_execution_context_invoke_script(node):
            sb_arg = node.arguments[0]
        elif (
            node.access == Ps1AccessKind.INSTANCE
            and isinstance(node.member, str)
            and node.member.lower() in _INVOKE_METHODS
            and node.object is not None
            and not node.arguments
        ):
            sb_arg = _try_extract_scriptblock_create_arg(node.object)
        else:
            return None
        if sb_arg is None:
            return None
        code = _resolve_to_string(sb_arg, self._shadowed)
        if code is None:
            return None
        parsed = self._try_parse_in_a_scope_of_its_own(code)
        if parsed is None or len(parsed) != 1:
            return None
        stmt = parsed[0]
        if not isinstance(stmt, Ps1ExpressionStatement) or stmt.expression is None:
            return None
        return stmt.expression

    @staticmethod
    def _is_bare_iex(cmd, shadowed: frozenset[str] = frozenset()) -> bool:
        if not isinstance(cmd, Ps1CommandInvocation):
            return False
        name = get_command_name(cmd)
        if name is None or name.lower() not in _IEX_NAMES:
            return False
        if not _runs_the_command_it_names(cmd, shadowed):
            return False
        if len(cmd.arguments) == 0:
            return True
        return len(cmd.arguments) == 1 and _is_command_switch(cmd.arguments[0])

    @staticmethod
    def _try_extract_iex_string(stmt, shadowed: frozenset[str] = frozenset()) -> str | None:
        if not isinstance(stmt, Ps1ExpressionStatement):
            return None
        cmd = stmt.expression
        if not isinstance(cmd, Ps1CommandInvocation):
            return None
        name = get_command_name(cmd)
        if name is None or name.lower() not in _IEX_NAMES:
            return None
        if not _runs_the_command_it_names(cmd, shadowed):
            return None
        val = _extract_iex_value(cmd)
        if val is None:
            return None
        return _resolve_to_string(val, shadowed)

    @classmethod
    def _try_extract_piped_iex_string(
        cls, stmt, shadowed: frozenset[str] = frozenset()
    ) -> str | None:
        if not isinstance(stmt, Ps1ExpressionStatement):
            return None
        pipeline = stmt.expression
        if isinstance(pipeline, Ps1AssignmentExpression):
            pipeline = pipeline.value
        if not isinstance(pipeline, Ps1Pipeline):
            return None
        if len(pipeline.elements) < 2:
            return None
        last = pipeline.elements[-1]
        if not cls._is_bare_iex(last.expression, shadowed):
            return None
        if len(pipeline.elements) != 2:
            return None
        source = pipeline.elements[0].expression
        if source is None:
            return None
        return _resolve_to_string(source, shadowed)

    @staticmethod
    def _try_extract_scriptblock_create_string(
        stmt, shadowed: frozenset[str] = frozenset()
    ) -> str | None:
        """
        Match `&([scriptblock]::Create(expr))` and
        `[scriptblock]::Create(expr).Invoke()` at the statement level.
        """
        if not isinstance(stmt, Ps1ExpressionStatement):
            return None
        expr = stmt.expression
        if expr is None:
            return None
        sb_arg = _try_extract_scriptblock_create_from_statement(expr)
        if sb_arg is None:
            return None
        return _resolve_to_string(sb_arg, shadowed)

    @staticmethod
    def _try_extract_invoke_command(stmt, shadowed: frozenset[str] = frozenset()) -> list | None:
        if not isinstance(stmt, Ps1ExpressionStatement):
            return None
        cmd = stmt.expression
        if not isinstance(cmd, Ps1CommandInvocation):
            return None
        return _try_extract_invoke_command_body(cmd, shadowed)

    @classmethod
    def _try_parse(cls, code: str) -> list | None:
        """
        The statements of code that `Invoke-Expression` runs where it stands, or `None` where the
        code parses to none or holds more than statements: a `param` block, which binds its
        parameters where the code runs, a `using` statement, which only the start of a script
        may hold, or a `return` that `_returns_from_the_code` reports.
        """
        parsed = parsed_code(code)
        if parsed is None or not parsed.body or parsed.param_block is not None:
            return None
        if _holds_a_using_statement(parsed) or _returns_from_the_code(parsed):
            return None
        return list(parsed.body)

    @classmethod
    def _try_parse_in_a_scope_of_its_own(cls, code: str) -> list | None:
        """
        The statements of code that runs in a scope of its own, where they do the same in place of
        the call that runs it; `None` where they do not, or where the code does not parse to any.
        """
        parsed = parsed_code(code)
        if parsed is None or not parsed.body or _holds_a_using_statement(parsed):
            return None
        if not runs_alike_in_the_scope_around_it(parsed):
            return None
        return list(parsed.body)

    @staticmethod
    def _runs_alike_as_a_block(parsed: Ps1Script, called: bool) -> bool:
        """
        Whether *parsed*, code made from a string and run in a scope of its own, does the same as a
        block written in the script and run by `&`. The two differ in the file they come from and
        the invocation that runs them, so the code may read neither. *called* says whether the code
        is run by `&` as well; a method of the block runs only a body with no `param` block and no
        named blocks, and binds its variables otherwise, so the code may then read none of those.
        """
        names = PROVENANCE_VARIABLES
        if not called:
            if parsed.param_block is not None or get_named_blocks(parsed):
                return False
            names = names | CALL_BOUND_VARIABLES
        return not any(reads_one_of(node, names) for node in parsed.walk())

    @classmethod
    def _splice_or_call(cls, code: str, called: bool) -> list | None:
        """
        What a statement that runs `code` in a scope of its own becomes: the statements of the code
        where they do the same in place of the call, and otherwise a call of the code as a block,
        `& { ... }`, which keeps the scope and still shows what runs. *called* says whether the
        statement runs the code with `&` rather than a method of the block; see
        `_runs_alike_as_a_block`.
        """
        parsed = parsed_code(code)
        if parsed is None or not (parsed.body or get_named_blocks(parsed)):
            return None
        if _holds_a_using_statement(parsed):
            return None
        if parsed.body and runs_alike_in_the_scope_around_it(parsed):
            return list(parsed.body)
        if not cls._runs_alike_as_a_block(parsed, called):
            return None
        block = Ps1ScriptBlock(
            param_block=parsed.param_block,
            begin_block=parsed.begin_block,
            process_block=parsed.process_block,
            end_block=parsed.end_block,
            dynamicparam_block=parsed.dynamicparam_block,
            body=list(parsed.body),
        )
        call = Ps1CommandInvocation(name=block, invocation_operator='&')
        return [Ps1ExpressionStatement(expression=call)]
