"""
Accessors over the PowerShell node model: small, total functions that read a shape out of a
`refinery.lib.scripts.ps1.model` node without interpreting it. They live at the language level
because both the analysis substrate (`refinery.lib.scripts.ps1.analysis`) and the deobfuscation
transforms (`refinery.lib.scripts.ps1.deobfuscation`) need them, and neither subsystem may import
from the other.

Nothing here decides anything. A function that answers a semantic question — whether a write is
dead, whether an expression is pure, whether a body's value is observed — belongs to the analysis
layer instead.
"""
from __future__ import annotations

import io

from typing import Callable, Iterator, NamedTuple, TypeGuard

from refinery.lib.scripts import Block, Node, Statement, owning_field
from refinery.lib.scripts.ps1.data import (
    BUILTIN_VARIABLES,
    DOTNET_ENCODINGS,
    KNOWN_ALIAS,
    KNOWN_CMDLETS,
    PROGRAM_NAMES,
    abbreviated_parameter,
    binds_strictly,
    is_type,
    parameter_set_layouts,
    value_parameters,
)
from refinery.lib.scripts.ps1.model import (
    Expression,
    Ps1AccessKind,
    Ps1ArrayExpression,
    Ps1ArrayLiteral,
    Ps1AssignmentExpression,
    Ps1BinaryExpression,
    Ps1CastExpression,
    Ps1CatchClause,
    Ps1Code,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1DoLoop,
    Ps1Exit,
    Ps1ExpandableString,
    Ps1ExpressionStatement,
    Ps1ForEachLoop,
    Ps1FunctionDefinition,
    Ps1HereString,
    Ps1IfStatement,
    Ps1IntegerLiteral,
    Ps1InvokeMember,
    Ps1Jump,
    Ps1MemberAccess,
    Ps1ParamBlock,
    Ps1ParenExpression,
    Ps1Pipeline,
    Ps1PipelineElement,
    Ps1RealLiteral,
    Ps1ScopeModifier,
    Ps1ScriptBlock,
    Ps1StringLiteral,
    Ps1SubExpression,
    Ps1SwitchStatement,
    Ps1TrapStatement,
    Ps1TypeExpression,
    Ps1UnaryExpression,
    Ps1Variable,
    Ps1WhileLoop,
)
from refinery.lib.scripts.ps1.token import parameter_name


def standalone_command_statement(cmd: Ps1CommandInvocation) -> Statement | None:
    """
    The statement that is nothing but `cmd`, or `None` when the invocation is part of something
    larger. A pass that has decided one command need not run asks this for the statement to take
    out, because a command whose value flows anywhere — into a store, into a condition, into the
    next stage of a pipeline — cannot be removed by removing a statement.

    Only the wrappers that spell nothing of their own are climbed through, which is the same set
    `refinery.lib.scripts.ps1.model.Ps1Pipeline.canonical_form` and
    `refinery.lib.scripts.ps1.model.Ps1PipelineElement.canonical_form` identify away: a pipeline of
    one stage is that stage, and an element that redirects nothing is its expression. An element
    that *does* redirect is not climbed through, because the redirection is a second thing the
    statement does and would be reported here as if the invocation were alone in it.

    Whether the statement may then be removed is a different question and not this one's: it is
    syntax that a command stands alone, and a pass still owes the redirections written anywhere
    inside it — see `refinery.lib.scripts.ps1.deobfuscation.substitution.carried_redirections`,
    which reads the whole subtree because the carrier is rarely the node the pass is holding.

    A `refinery.lib.scripts.ps1.model.Ps1Pipeline` is itself a statement, so being one is not on its
    own evidence that it stands as one: a single-stage pipeline written into a value field — the
    right-hand side of a store, the condition of a loop — would otherwise answer with itself and
    hand a caller the very shape this refuses. A node its holder keeps in a field rather than in a
    list is that shape, whichever body the field belongs to, which is why the refusal is spelled
    against `refinery.lib.scripts.owning_field` and not against a particular body.
    """
    node: Node = cmd
    element = node.parent
    if isinstance(element, Ps1PipelineElement):
        if element.redirections or element.expression is not node:
            return None
        pipeline = element.parent
        if not isinstance(pipeline, Ps1Pipeline) or len(pipeline.elements) != 1:
            return None
        node = pipeline
    statement = node.parent
    if isinstance(statement, Ps1ExpressionStatement) and statement.expression is node:
        node = statement
    if not isinstance(node, Statement) or owning_field(node) is not None:
        return None
    return node


def get_body(node) -> list | None:
    """
    The statement list that `node` owns, or `None` when it owns none.

    A `refinery.lib.scripts.ps1.model.Ps1ArrayExpression` also has a `body` and is deliberately
    excluded: the cleanup passes recognize a prunable body only through this accessor, so returning
    it here would drop the contents of `@( ... )` — a captured value — into their pruning walks.
    """
    if isinstance(node, (Ps1Code, Block, Ps1SubExpression)):
        return node.body
    return None


def get_named_blocks(node) -> list[Block]:
    """
    The `begin`, `process`, `end` and `dynamicparam` blocks a
    `refinery.lib.scripts.ps1.model.Ps1Code` node owns.

    The parser fills either these or `body`, never both, so `get_body` reports an empty list for an
    advanced function whose whole implementation sits in a named block. `get_body` deliberately does
    not merge them — they are not the single statement list a pass can rebuild with
    `refinery.lib.scripts.set_body` — so any caller that reads "no statements" as "nothing happens
    here" has to ask this as well.
    """
    if not isinstance(node, Ps1Code):
        return []
    blocks = (node.begin_block, node.process_block, node.end_block, node.dynamicparam_block)
    return [block for block in blocks if block is not None]


def get_param_block(node) -> Ps1ParamBlock | None:
    """
    The `param( ... )` block a `refinery.lib.scripts.ps1.model.Ps1Code` node owns, or `None`.

    Like `get_named_blocks` this is code that `get_body` does not report: a parameter default is an
    expression the engine evaluates on every call that omits the argument, and a validation
    attribute carries arguments of its own. Any caller that reads "no statements" as "nothing
    happens here" has to ask this as well.
    """
    if not isinstance(node, Ps1Code):
        return None
    return node.param_block


#: The .NET attribute type names that, on a function's `param` block, bind command aliases for the
#: function — `[Alias('q')]` and its `Attribute`-suffixed and namespace-qualified spellings. Matched
#: after the namespace is stripped, the way .NET resolves an attribute type name.
COMMAND_ALIAS_ATTRIBUTES = frozenset({
    'alias',
    'aliasattribute',
})


def declared_command_aliases(definition: Ps1FunctionDefinition) -> list[str]:
    """
    The command names a function-level `[Alias(...)]` attribute binds to the function *definition*
    defines, the moment the definition runs. Only the attributes on the `param` block itself are
    read: an `[Alias]` on one of the parameters names a parameter of the function, not a command.
    """
    block = get_param_block(definition.body)
    if block is None:
        return []
    names: list[str] = []
    for attribute in block.attributes:
        if attribute.name.rpartition('.')[2].lower() not in COMMAND_ALIAS_ATTRIBUTES:
            continue
        pending: list[Node] = list(attribute.positional_args)
        while pending:
            argument = unwrap_parens(pending.pop(0))
            if isinstance(argument, Ps1ArrayLiteral):
                pending[:0] = argument.elements
                continue
            written = argument_text(argument)
            if written is not None:
                names.append(written)
    return names


def get_statement_owners(node: Ps1Code) -> list[Ps1Code | Block]:
    """
    `node` and each block in `get_named_blocks`: every node owning a statement list that `node` runs
    at its own top level, which `get_body` reads off each of them. The parser fills either the body
    or the named blocks, so a question about what stands at the top of a script or a function asks
    all of these.
    """
    return [node, *get_named_blocks(node)]


def command_name_literal(cmd: Ps1CommandInvocation) -> Ps1StringLiteral | None:
    """
    The string literal a command is invoked under, read through the parentheses and the subexpression
    of one statement around it, or `None` when the name is computed (`& $cmd`, an expandable string)
    and therefore not statically known. A wrapper around a literal computes nothing: `& ('f1')` and
    `& $('f1')` look up `f1` as `& 'f1'` does, and constant folding leaves that shape behind when it
    folds `& ('f' + '1')`.
    """
    name = cmd.name
    if name is None:
        return None
    name = unwrap_parens(name)
    return name if isinstance(name, Ps1StringLiteral) else None


def get_command_name(cmd: Ps1CommandInvocation) -> str | None:
    """
    The value of `command_name_literal`, or `None` where it has none.
    """
    literal = command_name_literal(cmd)
    return None if literal is None else literal.value


def is_using_statement(node: Node | None) -> TypeGuard[Ps1CommandInvocation]:
    """
    Whether *node* is a `using` statement, which the parser reads as a command of that name.
    """
    if not isinstance(node, Ps1CommandInvocation):
        return False
    literal = command_name_literal(node)
    return literal is not None and literal.value.lower() == 'using'


def has_wildcard(name: str) -> bool:
    """
    Whether `name` spells a wildcard pattern rather than one name. PowerShell reads `*`, `?` and
    `[` in a name handed to a lookup — `Get-Command i*e-e*`, `Set-Alias zzq Write-*` — as a pattern
    that may match many commands or none, never as the name of exactly one.
    """
    return any(character in name for character in '*?[')


#: The scope qualifiers a command name may carry. Each selects which scope table the name is written
#: to or read from, and none of them is part of the name. Spelled through the enum so the set cannot
#: drift from the scopes the parser produces.
_COMMAND_SCOPES = frozenset({
    Ps1ScopeModifier.GLOBAL.value,
    Ps1ScopeModifier.LOCAL.value,
    Ps1ScopeModifier.PRIVATE.value,
    Ps1ScopeModifier.SCRIPT.value,
})


def normalize_command_name(name: str) -> str:
    """
    The lowercased command name with every leading scope qualifier stripped: the key under which a
    definition and the calls that reach it agree. `function global:Get-Date` defines what an
    unqualified `Get-Date` then resolves to, so both spellings must key as `get-date`. Qualifiers are
    stripped in a loop because they stack — `global:script:Get-Date` parses as one name.

    Only a caller that keys a *definition* should normalize: a shadow set, a callgraph. A caller
    deciding whether to *trust* a name against an allow-list must not. An unqualified spelling that
    fails a lookup is kept, which is the safe answer, whereas normalizing there would turn a
    scope-qualified spelling into a purity grant.
    """
    name = name.lower()
    while True:
        scope, colon, rest = name.partition(':')
        if not colon or scope not in _COMMAND_SCOPES:
            return name
        name = rest


def resolve_command_spelling(name: str) -> str:
    """
    The lowercased command the spelling `name` resolves to, following one level of known alias
    (`ipmo` → `import-module`). A module qualifier is dropped first and a scope qualifier after it,
    so that `Microsoft.PowerShell.Utility\\Invoke-Expression` and `global:iex` each resolve to what
    the bare spelling runs.

    This is the *deny-list* reading of a name, and it is the exact opposite of what
    `normalize_command_name` advises for an allow-list. Resolving toward a bare name can only match
    more entries, so on a table whose hits withhold an action — a world opener, a command that emits
    nothing — every extra match is the conservative answer, and a spelling that dodges the table is
    the dangerous one. A table whose hits *grant* something must not read a name this way.

    `resolve_command_name` is this reading of the name an invocation is written under. It is also
    the reading for a caller holding a name and no node — a deny-list keyed on names, a binding
    that spells the name it takes over — so that the name a table holds and the name a call arrives
    under are resolved by one transform and cannot drift apart.
    """
    name = normalize_command_name(name.rpartition('\\')[2])
    return KNOWN_ALIAS.get(name, name).lower()


def resolve_command_name(cmd: Ps1CommandInvocation) -> str | None:
    """
    `resolve_command_spelling` of the name `cmd` is invoked under, or `None` when the name is not a
    static literal. A qualified name reaches this whole under every spelling — `& global:iex`,
    `& 'global:iex'` and the bare statement `global:iex` alike, and the same for a module qualifier
    — so every table keyed on the bare spelling sees the qualified call.
    """
    name = get_command_name(cmd)
    if name is None:
        return None
    return resolve_command_spelling(name)


def implicit_get_retry(name: str) -> str | None:
    """
    The name 5.1 tries next when nothing claims `name`, or `None` when nothing else is tried. This
    is the engine's implicit `Get-` retry: `item` runs `Get-Item`, `childitem` runs `Get-ChildItem`.

    Two measured properties decide the whole of it, and both are refusals:

    - **It is a last resort.** The retry is reached only once the alias, function and cmdlet tables
      have all missed, so `function item { }` beats it and a name any table claims never reaches it
      at all. `help` is the case where getting this wrong costs something: 5.1 spells it as a
      function and our cmdlet table holds both `help` and `Get-Help`, so a retry that did not ask
      about the bare name first would resolve `help` to `Get-Help`.
    - **It applies only to a name that carries no dash.** `Zq-Frob` does not reach `Get-Zq-Frob`,
      and neither does `Get-Zqfrob` reach `Get-Get-Zqfrob` (both measured). Prefixing regardless
      invents a resolution for a name 5.1 reports as not found.

    What this reports is a *name*, not a command: the prefixed spelling is then looked up through
    the ordinary precedence, so `function Get-Item { }; item` runs the function. A caller that owns
    the script's own tables asks them about the answer in that same order; one that can see only
    the host's tables — see `resolved_command_names` — must read the answer as a possibility.

    **Two tiers of that precedence are not tables at all.** 5.1 searches the scripts and the
    executables on `PATH` before it retries, and both are machine state no capture can carry:
    `function Get-Hostname { 'x' }; hostname` runs `hostname.exe` and never reaches the function
    (measured). What that tier costs was measured rather than assumed, and it is one name:
    intersecting every program Windows ships against the 523 nouns this rewrites leaves `tpm` alone,
    which `refinery.lib.scripts.ps1.data.PROGRAM_NAMES` refuses. A program the analyst installed is
    the part that stays open — `date` is Git's `date.exe` on a box that has Git and `Get-Date` on
    one that does not — and it is one instance of the wider residual that the retry, being the
    lowest tier, is the resolution an unread definition takes back.
    """
    name = normalize_command_name(name)
    if not name or '-' in name:
        return None
    if name in KNOWN_ALIAS or name in KNOWN_CMDLETS or name in PROGRAM_NAMES:
        return None
    return F'get-{name}'


def resolved_command_names(cmd: Ps1CommandInvocation) -> tuple[str, ...]:
    """
    Every lowercased name the call at `cmd` may run, or the empty tuple when its name is not a
    static literal: what `resolve_command_name` reports, and the implicit `Get-` retry's name where
    there is one. This is the *deny-list* reading of `implicit_get_retry`, and the caveats on
    `resolve_command_name` apply to it whole.

    Both names are reported rather than one, because which of them runs is a question about the
    script and this can see only the host's tables. Deciding it needs the function and alias
    definitions the script makes, which is
    `refinery.lib.scripts.ps1.analysis.commands.Ps1CommandModel`'s job; a table here that answered
    `get-item` alone would claim a name a `function item` takes back, and one that answered `item`
    alone would miss what `item` runs in every script that defines no such function.
    Reporting both is the conservative reading for a table whose hits withhold an action, and it is
    the only one available at this level.

    Only a caller that loses recall without the retry should read this rather than
    `resolve_command_name`; a table whose hits *grant* something must read neither.
    """
    resolved = resolve_command_name(cmd)
    if resolved is None:
        return ()
    retry = implicit_get_retry(resolved)
    return (resolved,) if retry is None else (resolved, retry)


def extract_new_object(cmd: Ps1CommandInvocation) -> tuple[str, list[Expression]] | None:
    """
    Extract the type name and constructor arguments from a `New-Object` invocation. Returns
    `(type_name, [arg_expressions])`, or `None` when `cmd` is not a resolvable `New-Object` call.

    `New-Object` binds only two positional parameters, the type name and the argument list, so a
    third positional argument does not resolve. Reporting the first two and dropping the rest would
    hand every caller a shape that leaves part of the call unexamined — that is how a purity check
    came to clear a `New-Object` whose trailing argument runs a command.
    """
    name = get_command_name(cmd)
    if name is None or name.lower() != 'new-object':
        return None
    positional: list[Expression] = []
    for arg in cmd.arguments:
        if isinstance(arg, Ps1CommandArgument):
            if arg.kind != Ps1CommandArgumentKind.POSITIONAL or arg.value is None:
                return None
            positional.append(arg.value)
        elif isinstance(arg, Expression):
            positional.append(arg)
        else:
            return None
    if not positional or len(positional) > 2:
        return None
    type_name_expr = positional[0]
    if not isinstance(type_name_expr, Ps1StringLiteral):
        return None
    type_name = type_name_expr.value
    ctor_args: list[Expression] = []
    if len(positional) == 2:
        second = positional[1]
        if isinstance(second, Ps1ParenExpression) and second.expression is not None:
            inner = second.expression
            if isinstance(inner, Ps1ArrayLiteral):
                ctor_args = list(inner.elements)
            else:
                ctor_args = [inner]
        else:
            ctor_args = [second]
    return type_name, ctor_args


def string_value(node: Node | None) -> str | None:
    if isinstance(node, Ps1StringLiteral):
        return node.value
    if isinstance(node, Ps1HereString):
        return node.value
    if isinstance(node, Ps1ExpandableString):
        out = io.StringIO()
        for p in node.parts:
            if not isinstance(p, Ps1StringLiteral):
                break
            out.write(p.value)
        else:
            return out.getvalue()
    if isinstance(node, Ps1SubExpression) and len(node.body) == 1:
        stmt = node.body[0]
        if isinstance(stmt, Ps1ExpressionStatement) and stmt.expression is not None:
            return string_value(stmt.expression)
    return None


def argument_text(node: Node | None) -> str | None:
    """
    The text PowerShell reads a command argument as, or `None` for an argument that is not a literal.

    It differs from `string_value` for a number, which is read as the text it is written as and not
    as the text of the value it denotes. Measured at runtime on 5.1, over every numeric spelling the
    language has: `Set-Variable 007 v` creates `$007`, `0x10` creates `$0x10`, `1.50` creates
    `$1.50`, `1e3` creates `$1e3`, `2kb` creates `$2kb` and `10L` creates `$10L`. Reading the value
    instead names variables the script never mentions and misses the ones it does.
    """
    if isinstance(node, (Ps1IntegerLiteral, Ps1RealLiteral)):
        return node.raw
    return string_value(node)


def unwrap_parens(node: Node) -> Node:
    """
    Unwrap nested `refinery.lib.scripts.ps1.model.Ps1ParenExpression` wrappers and single-statement
    `refinery.lib.scripts.ps1.model.Ps1SubExpression` wrappers, stopping at an empty wrapper.
    """
    while True:
        if isinstance(node, Ps1ParenExpression) and node.expression is not None:
            node = node.expression
            continue
        if isinstance(node, Ps1SubExpression) and len(node.body) == 1:
            stmt = node.body[0]
            if isinstance(stmt, Ps1ExpressionStatement) and stmt.expression is not None:
                node = stmt.expression
                continue
        break
    return node


def get_member_name(member: str | Expression) -> str | None:
    """
    The member name as a string, or `None` for a computed member name that is neither a bare string
    nor a string literal.
    """
    if isinstance(member, str):
        return member
    if isinstance(member, Ps1StringLiteral):
        return member.value
    return None


def encoding_property(node: Node | None) -> str | None:
    """
    The lowercase name of the encoding *node* reads, where it is `[Text.Encoding]::X` for a static
    property `refinery.lib.scripts.ps1.data.DOTNET_ENCODINGS` holds, and `None` for anything else:
    another name reads `$null` on the host.
    """
    if not isinstance(node, Ps1MemberAccess):
        return None
    if node.access != Ps1AccessKind.STATIC:
        return None
    if not isinstance(node.object, Ps1TypeExpression):
        return None
    if not is_type(node.object.name, 'System.Text.Encoding'):
        return None
    name = get_member_name(node.member)
    if name is None or name.lower() not in DOTNET_ENCODINGS:
        return None
    return name.lower()


def extract_positional_values(
    cmd: Ps1CommandInvocation,
) -> list[Expression]:
    result: list[Expression] = []
    for arg in cmd.arguments:
        if isinstance(arg, Ps1CommandArgument):
            if arg.kind == Ps1CommandArgumentKind.POSITIONAL and arg.value is not None:
                result.append(arg.value)
        elif isinstance(arg, Expression):
            result.append(arg)
    return result


def extract_first_positional_string(
    cmd: Ps1CommandInvocation,
) -> str | None:
    values = extract_positional_values(cmd)
    if values:
        return string_value(values[0])
    return None


def normalize_type_expression(name: str) -> str:
    """
    Fold a type name as written in PowerShell source into its lookup form: lower-cased, with the
    whitespace a type literal may carry between namespace parts removed.
    """
    return name.lower().replace(' ', '')


def normalize_dotnet_type_name(name: str) -> str:
    """
    Fold a type name into its lookup form as `normalize_type_expression` does, additionally dropping
    the redundant `System.` prefix so `[System.Convert]` and `[Convert]` reduce to the same key.
    """
    result = normalize_type_expression(name)
    if result.startswith('system.'):
        result = result[7:]
    return result


def is_opaque_dispatch(cmd: Ps1CommandInvocation) -> bool:
    """
    Whether an invocation may resolve to an arbitrary command at runtime: its name is neither a
    string literal (a statically known command) nor an inline scriptblock (`&{ ... }`, whose body is
    visible). `& $f`, `. $f`, and a call through an expandable string or subexpression all dispatch
    to whatever the expression yields, so nothing static bounds what they run. The
    inline-scriptblock exclusion is why this is not `get_command_name(cmd) is None`, which would
    also flag `&{ ... }`.
    """
    return command_name_literal(cmd) is None and not isinstance(cmd.name, Ps1ScriptBlock)


def member_may_be(member: str | Expression, names: frozenset[str]) -> bool:
    """
    Whether the member *member* names may be one of the lowercased *names*: it reads as one of them,
    or it cannot be read at all and so may be any of them.
    """
    name = get_member_name(member)
    return name is None or name.lower() in names


def _is_scriptblock_type_call(expr: Expression) -> TypeGuard[Ps1InvokeMember]:
    return (
        isinstance(expr, Ps1InvokeMember)
        and expr.access is Ps1AccessKind.STATIC
        and isinstance(expr.object, Ps1TypeExpression)
        and is_type(expr.object.name, 'System.Management.Automation.ScriptBlock')
    )


_SCRIPTBLOCK_CREATE = frozenset({'create'})


def is_scriptblock_create(expr: Expression) -> bool:
    """
    Whether `expr` is a `[scriptblock]::Create(...)` call, which compiles an arbitrary string into a
    runnable scriptblock. The argument count is not checked — any such call is recognized — so a
    caller that needs the single argument checks the arity itself.
    """
    if not _is_scriptblock_type_call(expr):
        return False
    name = get_member_name(expr.member)
    return name is not None and name.lower() in _SCRIPTBLOCK_CREATE


def may_create_a_scriptblock(expr: Expression) -> bool:
    """
    Whether `expr` may be a `[scriptblock]::Create(...)` call: `is_scriptblock_create`, or a static
    call on the type whose member name cannot be read, `[scriptblock]::($m)($s)`. A `GetScriptBlock`
    call on any receiver makes one as well: it compiles the syntax tree the parser API read from
    text, as `[Parser]::ParseInput($s, [ref]$t, [ref]$e).GetScriptBlock()` does.
    """
    if _is_scriptblock_type_call(expr) and member_may_be(expr.member, _SCRIPTBLOCK_CREATE):
        return True
    if not isinstance(expr, Ps1InvokeMember) or expr.access is not Ps1AccessKind.INSTANCE:
        return False
    method = get_member_name(expr.member)
    return method is not None and method.lower() == 'getscriptblock'


_SCRIPTBLOCK_INVOKE_METHODS = frozenset({
    'invoke',
    'invokereturnasis',
    'invokewithcontext',
    'foreach',
    'where',
})


def is_scriptblock_invoke(expr: Expression) -> bool:
    """
    Whether `expr` may run code a receiver carries rather than a fixed .NET method: `$sb.Invoke(...)`,
    `.InvokeReturnAsIs`, `.InvokeWithContext`, or the intrinsic `.ForEach`/`.Where`, which each take
    and run a scriptblock, or an instance call whose member name cannot be read and so may be any of
    them. The receiver is not typed, so any instance call by one of these names counts; a false
    positive on an unrelated `.Where` only keeps a statement, never deletes one.
    """
    return (
        isinstance(expr, Ps1InvokeMember)
        and expr.access is Ps1AccessKind.INSTANCE
        and member_may_be(expr.member, _SCRIPTBLOCK_INVOKE_METHODS)
        and not _invokes_a_command_lookup(expr)
    )


def _invokes_a_command_lookup(call: Ps1InvokeMember) -> bool:
    """
    Whether *call* is the `Invoke` of a command lookup method of `$ExecutionContext.InvokeCommand`,
    as `.GetCmdlets.Invoke('*w-*ct')` spells it, which runs the lookup and nothing else.
    """
    method = get_member_name(call.member)
    receiver = call.object
    if method is None or method.lower() != 'invoke' or not isinstance(receiver, Ps1MemberAccess):
        return False
    lookup = get_member_name(receiver.member)
    if lookup is None or lookup.lower() not in COMMAND_LOOKUP_METHODS:
        return False
    intrinsics = receiver.object
    if not isinstance(intrinsics, Ps1MemberAccess):
        return False
    holder = get_member_name(intrinsics.member)
    if holder is None or holder.lower() != 'invokecommand':
        return False
    root = intrinsics.object
    while isinstance(root, Ps1MemberAccess):
        root = root.object
    return isinstance(root, Ps1Variable) and root.name.lower() == 'executioncontext'


def is_execution_context_invoke(expr: Expression) -> bool:
    """
    Whether `expr` invokes a member of `$ExecutionContext.InvokeCommand` — `.InvokeScript(...)`,
    `.NewScriptBlock(...)`, `.ExpandString(...)` — each of which runs or compiles code from a
    string. Matched on the `.InvokeCommand` receiver chain rather than the member name, so the whole
    command surface is covered but for the lookups of `COMMAND_LOOKUP_METHODS`, which run nothing:
    they read the command table as `Get-Command` does, and a member whose name cannot be read may be
    any member, so it counts.

    The chain is followed to whatever it is rooted in rather than being pinned to one depth:
    `$ExecutionContext.SessionState.InvokeCommand` reaches the same
    `CommandInvocationIntrinsics` object as `$ExecutionContext.InvokeCommand`, so accepting only the
    shorter spelling would leave the longer one reading as an ordinary member call. An advanced
    function's `$PSCmdlet.InvokeCommand` is that object as well.

    The object may also be held — `$ic = $ExecutionContext.InvokeCommand; $ic.InvokeScript($c)` —
    where no chain leads back to it. So a call of one of `CODE_RUNNING_INTRINSICS` counts on any
    receiver: no other object a script reaches has a method of those names that runs nothing.
    """
    if not (isinstance(expr, Ps1InvokeMember) and expr.access is Ps1AccessKind.INSTANCE):
        return False
    method = get_member_name(expr.member)
    if method is not None and method.lower() in COMMAND_LOOKUP_METHODS:
        return False
    if method is not None and method.lower() in CODE_RUNNING_INTRINSICS:
        return True
    middle = expr.object
    if not isinstance(middle, Ps1MemberAccess):
        return False
    if not member_may_be(middle.member, frozenset({'invokecommand'})):
        return False
    receiver = middle.object
    while isinstance(receiver, Ps1MemberAccess):
        receiver = receiver.object
    return isinstance(receiver, Ps1Variable) and receiver.name.lower() in _INTRINSICS_HOLDERS


#: The automatic variables a chain of members reaches `CommandInvocationIntrinsics` from, in lower
#: case.
_INTRINSICS_HOLDERS = frozenset({
    'executioncontext',
    'pscmdlet',
})

#: The methods of `CommandInvocationIntrinsics` that run or compile code handed to them as text,
#: lowercased.
CODE_RUNNING_INTRINSICS = frozenset({
    'expandstring',
    'invokescript',
    'newscriptblock',
})

#: The methods of `CommandInvocationIntrinsics` that look a command up by a name or a pattern and
#: hand back what they find, lowercased.
COMMAND_LOOKUP_METHODS = frozenset({
    'getcmdlet',
    'getcmdletbytypename',
    'getcmdlets',
    'getcommand',
    'getcommandname',
    'getcommands',
})


def is_builtin_variable(
    node: Node | None,
    names: set[str] | frozenset[str] = BUILTIN_VARIABLES,
) -> TypeGuard[Ps1Variable]:
    """
    Return `True` when `node` is an unscoped `refinery.lib.scripts.ps1.model.Ps1Variable` whose
    lowered name is in `names` (defaults to `$Null`, `$True`, `$False`).
    """
    return (
        isinstance(node, Ps1Variable)
        and node.scope == Ps1ScopeModifier.NONE
        and node.name.lower() in names
    )


def binding_key(var: Ps1Variable) -> str:
    """
    The key a variable binds under within a scope's binding table: its lowercased name, prefixed
    with `env:` for an environment variable so the process-global `$env:X` namespace stays distinct
    from a script variable `$X` of the same name, and keyed through `variable_key` otherwise.

    This lives here rather than with the semantic model because a name addressed as a *string* —
    `Set-Variable X` — has to be keyed the same way as one addressed as a variable, and the layer
    that recognises those cannot depend on the model that consumes them.
    """
    if var.scope is Ps1ScopeModifier.ENV:
        return F'{_ENVIRONMENT_KEY}{var.name.lower()}'
    return variable_key(var.name)


#: The prefix of the key an environment variable binds under.
_ENVIRONMENT_KEY = 'env:'

#: The prefix of the key a variable whose name holds a colon binds under.
_COLON_NAME_KEY = 'variable:'


def variable_key(name: str) -> str:
    """
    The key the variable named *name* binds under: its lowercased name. A name holding a colon is
    one only a command or a braced `${variable:…}` reference spells — measured on 5.1,
    `Set-Variable 'env:x' 1` makes a variable named `env:x` and leaves `$env:x` alone — and its key
    is prefixed so that it cannot be the key of the environment variable the same text spells.
    """
    lowered = name.lower()
    return F'{_COLON_NAME_KEY}{lowered}' if ':' in lowered else lowered


def variable_table_name(key: str) -> str | None:
    """
    The name the variable table lists under the binding *key*, lowercased, or `None` for the key of
    an environment variable, which the table does not hold.
    """
    if key.startswith(_ENVIRONMENT_KEY):
        return None
    return key.removeprefix(_COLON_NAME_KEY)


def binds_parameter(written: str, parameter: str) -> bool:
    """
    Whether the parameter name *written* in a command binds *parameter*, given in full, lowercased
    and without its dash.

    PowerShell binds any unambiguous abbreviation, so the written name is a *prefix* of the
    parameter and not the other way round. Testing it the other way round matches `-NameFoo`, which
    is a different parameter, and misses `-Na`, which is this one. This is the reading a caller
    refusing on a parameter needs: it answers whether the written name *may* bind *parameter*, and
    is asked the same way of every command, including one a script defines. An abbreviation short
    enough to be ambiguous raises a `ParameterBindingException` on 5.1, and a rewrite that would
    drop such a call is refused by `refinery.lib.scripts.ps1.deobfuscation.substitution`, which
    reads `binding_fails`.
    """
    written = parameter_name(written)
    return bool(written) and parameter.startswith(written)


def switch_setting(cmd: Ps1CommandInvocation, parameter: str) -> bool | None:
    """
    Whether *cmd* turns on the switch *parameter*, given in full, lowercased and without its dash:
    `True` where it is written bare or bound to `$true`, `False` where it is not written or is bound
    to `$false`, and `None` where it is bound to a value this does not read. A switch takes its
    value only through a colon, so `-ValueOnly:$false` turns the switch off while
    `-ValueOnly $false` turns it on and leaves `$false` a positional argument of its own.
    """
    setting: bool | None = False
    for argument in cmd.arguments:
        if not isinstance(argument, Ps1CommandArgument):
            continue
        if argument.kind is Ps1CommandArgumentKind.POSITIONAL:
            continue
        if not binds_parameter(argument.name, parameter):
            continue
        value = argument.value
        if argument.kind is Ps1CommandArgumentKind.SWITCH or value is None:
            setting = True
        elif is_builtin_variable(value, {'true'}):
            setting = True
        elif is_builtin_variable(value, {'false'}):
            setting = False
        else:
            setting = None
    return setting


def bound_argument_value(
    cmd: Ps1CommandInvocation, parameter: str,
) -> Expression | None:
    """
    The value bound to *parameter* in `cmd`, written either `-Parameter:value` or `-Parameter
    value`, or `None` when the parameter is not written or is given no value.

    **The caller must know that *parameter* takes a value.** PowerShell tells `-Recurse C:\\` — a
    switch and an unrelated positional path — from `-Name x` by the command's own parameter
    metadata, and the parser has none, so it leaves both as a switch followed by a positional.
    Asking this about a parameter that takes no value would claim whatever positional came next.
    """
    arguments = [
        argument for argument in cmd.arguments if isinstance(argument, Ps1CommandArgument)
    ]
    for index, argument in enumerate(arguments):
        if not binds_parameter(argument.name, parameter):
            continue
        if argument.kind is Ps1CommandArgumentKind.NAMED and argument.value is not None:
            return argument.value
        if argument.kind is Ps1CommandArgumentKind.SWITCH:
            following = arguments[index + 1] if index + 1 < len(arguments) else None
            if following is not None and following.kind is Ps1CommandArgumentKind.POSITIONAL:
                return following.value
    return None


def bound_parameter_value(
    cmd: Ps1CommandInvocation, command: str, parameter: str,
) -> Expression | None:
    """
    The value *cmd* binds to the parameter of *command* named *parameter*, given in full and
    lowercased, under any spelling the collected surface of *command* binds it by: its name, an
    alias, or an unambiguous abbreviation of either — `Set-Content -PSPath x` binds `-LiteralPath`.
    `None` where no argument binds the parameter or the one that does is given no value.

    `bound_argument_value` reads a spelling as a prefix of one parameter alone, which every command
    a script may define has to be asked by; this is the reading of a command whose surface is known.
    """
    arguments = [
        argument for argument in cmd.arguments if isinstance(argument, Ps1CommandArgument)
    ]
    for index, argument in enumerate(arguments):
        if argument.kind is Ps1CommandArgumentKind.POSITIONAL:
            continue
        found = abbreviated_parameter(command, argument.name)
        if found is None or found.lower() != parameter:
            continue
        if argument.kind is Ps1CommandArgumentKind.NAMED and argument.value is not None:
            return argument.value
        if argument.kind is Ps1CommandArgumentKind.SWITCH:
            following = arguments[index + 1] if index + 1 < len(arguments) else None
            if following is not None and following.kind is Ps1CommandArgumentKind.POSITIONAL:
                return following.value
    return None


def is_piped_into(node: Node) -> bool:
    """
    Whether *node* fills an element of a pipeline behind its first one: the elements in front of it
    hand it their output, which binds a parameter of a command standing there, and only a command
    may stand there. Measured on 5.1, `function zzqf { 'H' }; $r = 'x' | zzqf` stores `H`, and the
    same script with the call replaced by its value writes `ExpressionsMustBeFirstInPipeline` and
    runs nothing at all.
    """
    element = node.parent
    if not isinstance(element, Ps1PipelineElement):
        return False
    pipeline = element.parent
    if not isinstance(pipeline, Ps1Pipeline):
        return False
    return bool(pipeline.elements) and pipeline.elements[0] is not element


def stands_in_a_stream(node: Node) -> bool:
    """
    Whether what *node* hands out goes on object by object rather than as one value: it stands as a
    statement of its own, or as an element of a pipeline. A command there writes each object as it
    stands, and an expression written in its place is unrolled once, so the call that writes one
    array is not the same as its value written there: measured, `function g { ,(1, 2) }` makes
    `@(g).Count` 1 and `@((1, 2)).Count` 2, where `$x = g` and `$x = (1, 2)` store the same array.
    """
    parent = node.parent
    if isinstance(parent, Ps1PipelineElement):
        return True
    return isinstance(parent, Ps1ExpressionStatement) and parent.expression is node


def consumes_a_value(command: str, written: str) -> bool:
    """
    Whether the parameter *written* in a call to *command* takes the bare word that follows it as
    its value, rather than leaving that word a positional argument of its own. *command* is the
    canonical name `resolve_command_name` reports.

    The parser has no parameter metadata, so it hands `-Name x` and `-Force C:\\` over in the same
    shape — a switch followed by a positional. This is the metadata that tells them apart. The
    parameter the binder resolves the spelling to answers, because PowerShell binds any unambiguous
    abbreviation and a cmdlet's own parameters before the common ones: `Set-Alias -P` is the switch
    `-PassThru` although the common `-PipelineVariable` shares the prefix. A spelling the binder
    resolves to no parameter is read through `binds_parameter`, as taking a word wherever a
    parameter it may abbreviate takes one. A caller deciding what an unrecognized parameter did to
    the argument list needs exactly this: a genuine switch leaves every following word where it
    stands, so reading the list on past one is safe, and only a value-taking parameter moves the
    words after it.
    """
    taking = value_parameters(command)
    bound = abbreviated_parameter(command, written)
    if bound is not None:
        return bound.lower() in taking
    return any(binds_parameter(written, parameter) for parameter in taking)


def binding_fails(cmd: Ps1CommandInvocation) -> bool:
    """
    Whether the binder rejects *cmd* before the command runs, which it reports as a
    `ParameterBindingException` a rewrite dropping the call would lose. Read off the collected
    surface of the command the name resolves to through the built-in alias table, and only where
    that command binds strictly (`refinery.lib.scripts.ps1.data.binds_strictly`):

    - a named argument binds no parameter, because no parameter carries its name and none is
      prefixed by it unambiguously — measured on 5.1, `Get-Command -N x` is `AmbiguousParameter`
      between `-Name` and `-Noun`, and `Get-Variable x -Bogus` is `NamedParameterNotFound`;
    - a value-taking parameter is written last, with no value after it;
    - the parameters bound by name share no parameter set;
    - the free arguments outnumber the positions every set the named ones leave open still has,
      and no such set takes the remaining arguments — `Set-Variable x 'a' 'b'` is
      `PositionalParameterNotFound`, where `Write-Output 'a' 'b'` binds both to `-InputObject`;
    - every such set leaves a mandatory parameter unbound that no input piped into the command
      may bind — `Set-Variable -Value 5` and `Get-Item -Filter x` are `MissingMandatoryParameter`
      on a host that cannot ask for the value, where `Get-Variable -ValueOnly` lists every value.

    A splat counts as failing, since what it binds is not written here, and so does an argument
    the parser left in a shape no parameter reading accepts. A command the surface does not carry,
    a plain function and a name that is not a literal answer `False`: their binder is not one this
    can read, and the answer is the one that keeps every rewrite it has.
    """
    command = resolve_command_name(cmd)
    if command is None or not binds_strictly(command):
        return False
    bound: set[str] = set()
    free = 0
    expecting = False
    for argument in cmd.arguments:
        if not isinstance(argument, Ps1CommandArgument):
            return True
        value = argument.value
        if isinstance(value, Ps1Variable) and value.splatted:
            return True
        if argument.kind is Ps1CommandArgumentKind.POSITIONAL:
            if expecting:
                expecting = False
            else:
                free += 1
            continue
        if expecting:
            return True
        parameter = abbreviated_parameter(command, argument.name)
        if parameter is None:
            return True
        bound.add(parameter)
        expecting = (
            argument.kind is Ps1CommandArgumentKind.SWITCH
            and parameter.lower() in value_parameters(command)
        )
    if expecting:
        return True
    piped = is_piped_into(cmd)
    for layout in parameter_set_layouts(command):
        if not bound <= layout.parameters:
            continue
        open_positions = [parameter for parameter in layout.positions if parameter not in bound]
        filled = bound.union(open_positions[:free])
        if free > len(open_positions):
            remaining = layout.remaining - bound
            if not remaining:
                continue
            filled.update(remaining)
        missing = layout.mandatory - filled
        if piped:
            missing -= layout.piped
        if not missing:
            return False
    return True


def free_positional_values(
    cmd: Ps1CommandInvocation, command: str,
) -> list[Expression]:
    """
    The positional argument values of *cmd* that no named parameter consumed, in order. *command*
    is the canonical name `resolve_command_name` reports, since which parameters take a value is a
    fact about the command rather than about the invocation.

    `extract_positional_values` reads the argument list as the parser left it, where a
    value-taking parameter written without a colon is a switch followed by a positional. Every
    caller that means *arguments the command binds by position* wants this one instead:
    `Set-Variable -Scope Global x 5` binds the name `x`, not the name `Global`, and reading the
    scope as an argument in its own right both misnames the variable and appends the word `Global`
    to its value.
    """
    result: list[Expression] = []
    consumed = False
    for argument in cmd.arguments:
        if not isinstance(argument, Ps1CommandArgument):
            continue
        if argument.kind is Ps1CommandArgumentKind.SWITCH:
            consumed = consumes_a_value(command, argument.name)
            continue
        if argument.kind is Ps1CommandArgumentKind.NAMED:
            consumed = False
            continue
        if consumed:
            consumed = False
            continue
        if argument.value is not None:
            result.append(argument.value)
    return result


def is_reference_cast(expr: Node | None) -> TypeGuard[Ps1CastExpression]:
    """
    Whether `expr` is a `[ref]` cast, which hands the callee a wrapper it can store back through
    rather than the operand's value. What the operand then denotes is the caller's question: a cast
    over a variable names storage the callee may write, and one over a literal names nothing.
    """
    return (
        isinstance(expr, Ps1CastExpression)
        and is_type(expr.type_name, 'System.Management.Automation.PSReference')
    )


#: The value-producing constructs whose operand is a statement list PowerShell runs in sequence, so a
#: statement-terminating error inside one is reported and stepped over to the next statement *within*
#: the construct rather than ending it — a subexpression `$( )` and an array expression `@( )`, which
#: share that shape. A pipeline is deliberately absent: its stages stream rather than run in sequence,
#: and a soft error ends the whole pipeline and resumes after it, so it is not a statement list. Both
#: the finer control-flow graph (which descends into one) and `is_soft_error_source` (which stops at
#: one) read this single language-shape fact.
#: Left unannotated so an `isinstance` against it narrows to the construct's own type, which is what
#: lets a caller read the matched construct's statement list off it.
STATEMENT_LIST_EXPRESSIONS = (Ps1SubExpression, Ps1ArrayExpression)

#: The operators that may not evaluate their right operand at all: `-and` skips it after a false
#: left operand and `-or` after a true one. These are the only two 5.1 short-circuits; `? :` and
#: `??` are 5.1 parse errors.
SHORT_CIRCUIT_OPERATORS = frozenset({'-and', '-or'})


def may_be_skipped_by_a_short_circuit(node: Node) -> bool:
    """
    Whether *node* stands in the right operand of a `-and` or `-or`, read up to the script block it
    runs in, so that it is evaluated only where the left operand does not settle the result.
    """
    child = node
    parent = node.parent
    while parent is not None and not isinstance(parent, Ps1Code):
        if (
            isinstance(parent, Ps1BinaryExpression)
            and parent.right is child
            and parent.operator.lower() in SHORT_CIRCUIT_OPERATORS
        ):
            return True
        child = parent
        parent = parent.parent
    return False


#: The binary operators whose evaluation writes the automatic `$Matches` variable, so an expression
#: built on one is a store to engine state rather than a value. Every case-sensitivity and negation
#: spelling is listed, because the engine populates `$Matches` for all of them.
MATCH_OPERATORS = frozenset({
    '-cmatch',
    '-cnotmatch',
    '-imatch',
    '-inotmatch',
    '-match',
    '-notmatch',
})

#: The binary operators whose operands may raise a statement-terminating error: division and
#: remainder by a zero, and arithmetic or bitwise operators over a pairing 5.1 defines no operation
#: for or over a string that does not convert to a number. Read as a shape — the operands' values are
#: not consulted — so every one of these is a source and one that never fails costs a missed
#: simplification, not a wrong answer.
_FALLIBLE_BINARY_OPERATORS = frozenset({
    '/', '%', '*', '+', '-', '-band', '-bor', '-bxor', '-shl', '-shr',
})

#: The unary operators with the same reach: bitwise complement of an operand that does not convert to
#: a number raises a statement-terminating error.
_FALLIBLE_UNARY_OPERATORS = frozenset({'-bnot'})


def _reaches_a_raising_leaf(
    node: Node,
    *,
    commands: bool,
    cleared: Callable[[Node], bool] | None,
) -> bool:
    """
    Whether the subtree of `node` holds a leaf that can raise, where `commands` decides whether a
    command invocation counts as one. The walk and its stop rule are shared by the two public
    predicates below so that the leaf roster — and the case-fold on the operator spellings the
    normalize pass canonicalizes — live in one place.

    A leaf that `cleared` answers for cannot raise, and nothing it evaluates can either; it is how a
    caller holding a judgment of values hands it to a walk that reads only shapes.

    The walk stops at a `STATEMENT_LIST_EXPRESSIONS` construct and at a nested script block, because a
    source inside one becomes that construct's own node in the finer control-flow graph: claiming it
    here would double-count a raiser the descent already isolated.
    """
    def leaf(element: Node) -> bool:
        if isinstance(element, (Ps1CastExpression, Ps1InvokeMember)):
            return True
        if commands and isinstance(element, Ps1CommandInvocation):
            return True
        if isinstance(element, Ps1BinaryExpression) and element.operator.lower() in _FALLIBLE_BINARY_OPERATORS:
            return True
        return isinstance(element, Ps1UnaryExpression) and element.operator.lower() in _FALLIBLE_UNARY_OPERATORS

    def raises(element: Node) -> bool:
        if leaf(element):
            return cleared is None or not cleared(element)
        for child in element.children():
            if isinstance(child, (Ps1ScriptBlock, *STATEMENT_LIST_EXPRESSIONS)):
                continue
            if raises(child):
                return True
        return False
    return raises(node)


def is_soft_error_source(node: Node, cleared: Callable[[Node], bool] | None = None) -> bool:
    """
    Whether evaluating `node` can raise a *statement-terminating* (soft) error — one PowerShell
    reports and steps over to the next statement, as opposed to a terminating error that ends the
    script (those are named where `ends_the_script` classifies them) or no error at all.

    A may-predicate and a pure shape: it reads syntax, never a value, and answers True wherever a
    shape it lists *can* fail, accepting that some instances never do — a cast that always succeeds
    is still a source here, a missed simplification rather than a wrong answer.

    **Completeness is the other axis, and here the roster is a hand-built list.** A soft-error shape
    it does not name reads as no source at all, so the one place this feeds — the trap-removal
    transpose — would judge a trap that shape makes load-bearing removable, a genuine unsound removal
    rather than a missed simplification. So the list carries every shape `ends_the_script`'s docstring
    names as the soft complement of the terminating tier, and grows by a shape whenever a new one is
    found to reach it. Today:

    - a cast or conversion `[T]x`, whose conversion may fail;
    - a division or remainder `x / y`, `x % y`, whose divisor may be zero, and any other arithmetic or
      bitwise operator (`* + -`, `-band -bor -bxor -shl -shr`, unary `-bnot`), which 5.1 leaves
      undefined for some type pairings and which fail over a string that does not convert to a number;
    - a method call `x.m(...)`, which may not resolve, may be handed an argument out of range, or may
      itself throw;
    - a command invocation, which may not resolve or may report an error.

    Deliberately *not* sources: a property access `x.m` and an index `x[i]`, which under the default
    (non-strict) semantics yield `$null` rather than raising — only strict mode makes them fault, and
    that arming is read elsewhere. A comparison or a logical operator does not raise either.

    A leaf that `cleared` answers for is not a source.
    """
    return _reaches_a_raising_leaf(node, commands=True, cleared=cleared)


def raises_a_caught_terminating_error(node: Node, cleared: Callable[[Node], bool] | None = None) -> bool:
    """
    Whether evaluating `node` can raise a fault a `try` catches *without* consulting the script's
    error preferences — `is_soft_error_source` minus the command invocation.

    A cast, a fallible operator and a method call raise a genuinely terminating error the `try`
    catches whatever the preferences say. A command's *default* error is non-terminating: 5.1 reports
    it and steps over it, so the `try` does not catch it and a statement after the command still runs
    — deleting the command therefore changes nothing on that path. A command becomes catchable only
    under `Stop`, which is a fact of the script rather than of the shape and is read from the fault
    model (`Ps1FaultReach`), not here.

    A leaf that `cleared` answers for is not a source.
    """
    return _reaches_a_raising_leaf(node, commands=False, cleared=cleared)


def is_void_cast(node: Node) -> TypeGuard[Ps1CastExpression]:
    """
    Whether a node is a cast to `[Void]`, the discard idiom that throws a value away. The name is
    resolved rather than compared as text, so every spelling of the type — `[System.Void]` among
    them — is the same idiom.
    """
    return (
        isinstance(node, Ps1CastExpression)
        and is_type(node.type_name, 'System.Void')
    )


def is_null_discard(node: Node) -> TypeGuard[Ps1AssignmentExpression]:
    """
    Whether a node is the `$Null = ...` discard idiom, which evaluates its right-hand side and puts
    nothing on the output.
    """
    return (
        isinstance(node, Ps1AssignmentExpression)
        and node.operator == '='
        and is_builtin_variable(node.target, {'null'})
    )


def writes_nothing_as_a_statement(node: Node | None) -> bool:
    """
    Whether an expression that stands as a statement of its own hands nothing to the success
    stream: an assignment, and an increment or decrement written on either side of its variable.
    5.1 writes the value of every other expression statement, and of these too once they are
    bracketed: `$i++` writes nothing where `($i++)` writes the old value, in a body, in `$( )` and
    in `@( )` alike.
    """
    if isinstance(node, Ps1AssignmentExpression):
        return True
    return isinstance(node, Ps1UnaryExpression) and node.operator in ('++', '--')


def fault_operand(stmt: Node) -> Node | None:
    """
    The expression whose fault is `stmt`'s fault, or `None` where `stmt` is not one expression.

    A discard idiom performs no work of its own: `$Null = X` and `[Void]X` evaluate `X`, name
    nothing and emit nothing, so what either of them can raise is what `X` can raise. Asking the
    statement's own expression instead asks about an assignment, which no reading of the value
    domain calls safe, and every discarded constant in an obfuscated script then reads as something
    that might throw.
    """
    if not isinstance(stmt, Ps1ExpressionStatement):
        return None
    expression = stmt.expression
    if expression is None:
        return None
    if is_void_cast(expression):
        return expression.operand
    if is_null_discard(expression):
        return expression.value
    return expression


def point_operands(point: Node) -> list[Node] | None:
    """
    The expressions evaluated where the control-flow graphs place *point*, or `None` where this
    cannot say. The graphs stand a compound statement for the first thing it evaluates — an `if` for
    its first test, a `while` or `do` loop for its condition, a `foreach` loop for the collection it
    enumerates — and every other test, and each part of a `for` loop, is a point of its own, spelled
    by its expression. A `switch` is the one exception: its point stands for the whole dispatch, the
    subject and every clause condition it tests. A jump evaluates its label, `return`, `exit` and
    `throw` the value they are handed, and a handler entry nothing.

    A statement that is one expression evaluates what `fault_operand` says it does, so that a
    discard is judged by what it evaluates. This cannot say anything about a `switch -File`, which
    reads a file this cannot see, nor about a `switch` that runs a script block as a condition or
    reads its conditions as patterns, which `-Regex` and `-Wildcard` do and which fails on a
    malformed one.
    """
    if isinstance(point, Ps1ExpressionStatement):
        operand = fault_operand(point)
        return None if operand is None else [operand]
    if isinstance(point, Ps1Exit):
        return [] if point.pipeline is None else [point.pipeline]
    if isinstance(point, Ps1Jump):
        return [] if point.label is None else [point.label]
    if isinstance(point, (Ps1CatchClause, Ps1TrapStatement)):
        return []
    if isinstance(point, Ps1IfStatement):
        return [point.clauses[0][0]] if point.clauses else None
    if isinstance(point, (Ps1WhileLoop, Ps1DoLoop)):
        return [] if point.condition is None else [point.condition]
    if isinstance(point, Ps1ForEachLoop):
        return None if point.iterable is None else [point.iterable]
    if isinstance(point, Ps1SwitchStatement):
        if point.file or point.value is None:
            return None
        conditions = [condition for condition, _ in point.clauses if condition is not None]
        if conditions and (point.regex or point.wildcard):
            return None
        if any(isinstance(condition, Ps1ScriptBlock) for condition in conditions):
            return None
        return [point.value, *conditions]
    if isinstance(point, Expression):
        return [point]
    return None


def unwrap_assignment_target(target: Node | None) -> Node | None:
    """
    Peel type-constraint casts and parentheses from an assignment target, so `[Type]$x` and `($x)`
    both resolve to the variable `$x` the assignment writes.
    """
    while isinstance(target, (Ps1ParenExpression, Ps1CastExpression)):
        target = target.expression if isinstance(target, Ps1ParenExpression) else target.operand
    return target


def assignment_target_variables(target: Node | None) -> list[Ps1Variable]:
    """
    The variables written by an assignment target. A plain variable target yields a single entry, a
    `refinery.lib.scripts.ps1.model.Ps1ArrayLiteral` target (the PowerShell multi-assignment
    `$a, $b = 1, 2`) yields one entry per element that unwraps to a variable, and any other target
    (index, member access, literal) yields an empty list.
    """
    target = unwrap_assignment_target(target)
    if isinstance(target, Ps1Variable):
        return [target]
    if isinstance(target, Ps1ArrayLiteral):
        variables: list[Ps1Variable] = []
        for element in target.elements:
            unwrapped = unwrap_assignment_target(element)
            if isinstance(unwrapped, Ps1Variable):
                variables.append(unwrapped)
        return variables
    return []


def assignment_target_is_all_variables(target: Node | None) -> bool:
    """
    Whether every slot of an assignment target unwraps to a plain variable. `False` when any slot is
    an index or member-access expression (e.g. `$arr[0]`), which means the assignment writes to
    memory other than a named variable and cannot be removed on variable-liveness information alone.
    """
    target = unwrap_assignment_target(target)
    if isinstance(target, Ps1Variable):
        return True
    if isinstance(target, Ps1ArrayLiteral):
        return all(isinstance(unwrap_assignment_target(e), Ps1Variable) for e in target.elements)
    return False


def in_evaluation_order(node: Node) -> Iterator[Node]:
    """
    The subtree of `node` in the order PowerShell evaluates it, `node` itself first.

    Source order, with two inversions. An assignment produces the value before it stores it, so its
    value is yielded ahead of its target. That is why `$x = [char]($x)` reads the previous `$x` and
    why `$x, $y = $y, $x` swaps. And a command evaluates every argument before it runs a script
    block it is given, as its name or as an argument, so such a block is yielded after the rest of
    the command: `& { $x } ($x = 'b')` reads the store the argument makes. Every other form
    evaluates its parts left to right, which is the order `refinery.lib.scripts.Node.children`
    returns them in.

    This orders the parts of *one* statement against each other, which the control-flow graphs do
    not: a graph node stands for a whole statement, so a read and a write inside it share a point.
    It says nothing across statements, where the graph is the authority and source order is not.
    """
    stack: list[Node] = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(list(_evaluation_children(current))))


def _evaluation_children(node: Node) -> Iterator[Node]:
    if isinstance(node, Ps1AssignmentExpression) and node.value is not None:
        yield node.value
        for child in node.children():
            if child is not node.value:
                yield child
        return
    if isinstance(node, Ps1CommandInvocation):
        blocks: list[Node] = []
        for child in node.children():
            if _is_a_block_the_command_runs(child):
                blocks.append(child)
            else:
                yield child
        yield from blocks
        return
    yield from node.children()


def _is_a_block_the_command_runs(child: Node) -> bool:
    """
    Whether *child* of a command invocation is a script block the command is given to run, as its
    name or as an argument, rather than an expression evaluated to produce an argument.
    """
    value = child.value if isinstance(child, Ps1CommandArgument) else child
    return isinstance(value, Ps1ScriptBlock)


def assignment_of(node: Node) -> Ps1AssignmentExpression | None:
    """
    The `refinery.lib.scripts.ps1.model.Ps1AssignmentExpression` that writes *node* when *node*
    occupies its target position — directly, or as an element of a multi-assignment
    `refinery.lib.scripts.ps1.model.Ps1ArrayLiteral` target — else `None`. Enclosing
    type-constraint casts and parentheses are transparent.
    """
    cursor: Node = node
    parent = cursor.parent
    while isinstance(parent, (Ps1CastExpression, Ps1ParenExpression, Ps1ArrayLiteral)):
        cursor = parent
        parent = cursor.parent
    if isinstance(parent, Ps1AssignmentExpression) and parent.target is cursor:
        return parent
    return None


class Ps1StoredValue(NamedTuple):
    """
    What a plain assignment stores into one of its targets. `value` is the expression whose value
    it is, or `None` where no expression spells it; `constraint` is the type a cast on the target
    converts it to on the way in, if the target carries one.
    """
    value: Node | None
    constraint: str | None


def stored_value(var: Ps1Variable) -> Ps1StoredValue | None:
    """
    What the plain assignment *var* is a target of stores into it, or `None` where *var* is not the
    target of a plain `=`: a compound assignment, a `[ref]`, a parameter, a `foreach` variable and
    a read all store nothing an assignment spells.

    The target of a plain `=` is handed the whole value. A slot of a multi-assignment is handed the
    element standing opposite it, which is its own only where both sides have the same number of
    elements: `$a, $b = 1, 2, 3` gives `$b` the rest as a new array, `$a, $b = 1` gives it `$null`,
    and `$b, $c = $x` gives `$b` the first element of whatever `$x` holds. Measured,
    `$b, $c = $x, 5` gives `$b` the very array `$x` holds. Where no expression spells what the slot
    is handed, the value is `None` and the constraint is still read.
    """
    assignment = assignment_of(var)
    if assignment is None or assignment.operator != '=' or assignment.value is None:
        return None
    constraint = target_constraint(var)
    cursor: Node = var
    slot: int | None = None
    while (parent := cursor.parent) is not None and parent is not assignment:
        if isinstance(parent, Ps1ArrayLiteral):
            if slot is not None:
                return Ps1StoredValue(None, constraint)
            slot = next(at for at, element in enumerate(parent.elements) if element is cursor)
        cursor = parent
    if slot is None:
        return Ps1StoredValue(assignment.value, constraint)
    written = unwrap_parens(assignment.value)
    targets = unwrap_parens(assignment.target) if assignment.target is not None else None
    if (
        not isinstance(written, Ps1ArrayLiteral)
        or not isinstance(targets, Ps1ArrayLiteral)
        or len(written.elements) != len(targets.elements)
    ):
        return Ps1StoredValue(None, constraint)
    return Ps1StoredValue(written.elements[slot], constraint)


def target_constraint(var: Ps1Variable) -> str | None:
    """
    The type a constrained assignment target names for *var* — the `string` of `[string]$q = 5` and
    of `$a, [string]$q = 1, 5` — or `None` where the occurrence is not one.

    Only a cast between the occurrence and the assignment counts, so `$q = [string]5` is not a
    constraint: it converts what is stored once and leaves the variable free.
    """
    return next(iter(target_constraints(var)), None)


def target_constraints(var: Ps1Variable) -> list[str]:
    """
    Every type or attribute a constrained assignment target names for *var*, the one standing next
    to it first: `[ValidateRange(1,5)][int]$x = 1` names `int` and then `ValidateRange(1,5)`. The
    variable keeps each of them, so each decides what a later write may store in it.
    """
    assignment = assignment_of(var)
    if assignment is None:
        return []
    named: list[str] = []
    cursor: Node = var
    parent = cursor.parent
    while parent is not None and parent is not assignment:
        if isinstance(parent, Ps1CastExpression):
            named.append(parent.type_name)
        cursor = parent
        parent = cursor.parent
    return named
