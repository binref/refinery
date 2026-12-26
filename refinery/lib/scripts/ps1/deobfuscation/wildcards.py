"""
The listing folds: each replaces a lookup of the session by the one name it yields, where the
session lists exactly that one name wherever the lookup runs. Three listings are read:

1. The command table, through `Get-Command` and the lookups of `$ExecutionContext.InvokeCommand`:
   `(Get-Command ???t?).Name` is `'write'`, and `& (Get-Command 'wr?te')` runs `write`.
2. The members of a value, through `Get-Member` and its `psobject`:
   `([string] | Get-Member -Static | ? { $_.Name -like 'Conc?t' }).Name` is `'Concat'`.
3. The variable table, through `Get-Variable` and the `Variable:` drive:
   `(Get-Item Variable:E*t).Value` is `$ExecutionContext`, and `Set-Variable x 5` is `$x = 5`.

What each listing holds, how its lookups read a name, and what must hold at a lookup for the
collected surface to be what the session lists there is
`refinery.lib.scripts.ps1.analysis.listing`'s to say; this module decides where a lookup's result
can stand in for its name. A lookup hands back objects — a `CmdletInfo`, a `MemberDefinition`, a
`PSVariable` — so it is replaced by a name only where its result is used as one: its `.Name` is
read, a call operator runs it, another lookup is handed it, or a `GetCommandName` list is unrolled
by the statement it stands in. A narrowed `Get-Command` keeps its object and loses the filter.
"""
from __future__ import annotations

from refinery.lib.scripts import Node, owning_field
from refinery.lib.scripts.ps1.analysis.cache import Ps1ModelCache, model_cache
from refinery.lib.scripts.ps1.analysis.environment import takes_a_read_the_environment_owns
from refinery.lib.scripts.ps1.analysis.listing import (
    command_listing_holds_at,
    get_command_selection,
    listed_command,
    listed_member,
    listed_variable,
    lookup_selection,
    member_listing_holds_at,
    member_selection,
    name_narrowing,
    variable_listing_holds_at,
)
from refinery.lib.scripts.ps1.analysis.values import make_string_literal, resolve_expression_type
from refinery.lib.scripts.ps1.ast import (
    argument_text,
    bound_argument_value,
    free_positional_values,
    get_member_name,
    is_piped_into,
    resolve_command_name,
    string_value,
    switch_setting,
    unwrap_parens,
)
from refinery.lib.scripts.ps1.data import (
    RUNTIME_VARIABLES,
    SESSION_VARIABLES,
    abbreviated_parameter,
    is_enumerable,
    is_type,
)
from refinery.lib.scripts.ps1.deobfuscation.substitution import substitute_field, substituted
from refinery.lib.scripts.ps1.deobfuscation.typenames import VariableTypeAwareTransformer
from refinery.lib.scripts.ps1.model import (
    Expression,
    Ps1AssignmentExpression,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1ExpressionStatement,
    Ps1InvokeMember,
    Ps1MemberAccess,
    Ps1ParenExpression,
    Ps1Pipeline,
    Ps1PipelineElement,
    Ps1ScopeModifier,
    Ps1Script,
    Ps1StringLiteral,
    Ps1Variable,
    Ps1VerbatimArgument,
)
from refinery.lib.scripts.ps1.patterns import is_wildcard_pattern, literal_name

_GET_COMMAND = 'get-command'
_GET_ITEM_COMMANDS = frozenset({'get-item', 'get-childitem'})
_GET_VARIABLE = 'get-variable'
_SET_ITEM = 'set-item'
_SET_VARIABLE = 'set-variable'
_VARIABLE_DRIVE = 'variable:'

#: The type whose methods look a command up by a name or a pattern: what `InvokeCommand` holds.
_COMMAND_LOOKUP_TYPE = 'System.Management.Automation.CommandInvocationIntrinsics'

#: The members of a lookup's result a fold may read the name off: the result's name.
_NAME_MEMBER = 'name'

#: The `-Scope` arguments a variable reference can express, mapped to the qualifier that expresses
#: them. `Local` needs none, since an unqualified reference means the scope it stands in. Every
#: other spelling — `-Scope 1`, which names the *caller's* scope, an unrecognised word, a computed
#: expression — names a scope no qualifier reaches, and the rewrite is declined rather than
#: approximated.
_EXPRESSIBLE_SCOPES: dict[str, Ps1ScopeModifier] = {
    'global': Ps1ScopeModifier.GLOBAL,
    'local': Ps1ScopeModifier.NONE,
    'private': Ps1ScopeModifier.PRIVATE,
    'script': Ps1ScopeModifier.SCRIPT,
}

#: The variable commands a reference or an assignment may stand in for, each with the parameters
#: of its own whose effect the replacement carries: the name or path it addresses, the value it
#: writes, the scope a qualifier spells, and `-ValueOnly`, which decides the fold.
#:
#: Every other parameter declines the rewrite. Measured on 5.1: after `New-Variable x -Option
#: ReadOnly` a later `$x = …` raises where `Set-Item Variable:x 5 -Force` writes; `-Exclude`,
#: `-Include` and `-Filter` filter by name — `$x = 1; (Get-Variable x -Exclude x).Value` is
#: `$null` — `-WhatIf` writes nothing at all, and a `-Description` is what the variable object a
#: later `Get-Variable` hands out reports. An allowance that misses a parameter withholds a
#: rewrite; a refusal that misses one drops an effect.
_EXPRESSIBLE_PARAMETERS: dict[str, frozenset[str]] = {
    'get-childitem': frozenset({'path'}),
    'get-item': frozenset({'path'}),
    'get-variable': frozenset({'name', 'scope', 'valueonly'}),
    'set-item': frozenset({'path', 'value'}),
    'set-variable': frozenset({'name', 'scope', 'value'}),
}

#: The common parameters whose effect the replacement of a variable command carries: what to do
#: with an error, which these commands raise only where the replacement already differs from them,
#: and with a warning or a message, which they write none of; and the size of an output buffer.
#: Every common parameter that fills a variable, writes a stream or asks before it writes declines.
_EXPRESSIBLE_COMMON_PARAMETERS = frozenset({
    'erroraction',
    'informationaction',
    'outbuffer',
    'warningaction',
})

#: The qualifiers a variable command reads off the front of the name it is handed, mapped to the
#: qualifier a reference spells them with: `Set-Variable global:y 1` writes `$global:y`.
_NAME_QUALIFIERS: dict[str, Ps1ScopeModifier] = {
    'global': Ps1ScopeModifier.GLOBAL,
    'local': Ps1ScopeModifier.LOCAL,
    'private': Ps1ScopeModifier.PRIVATE,
    'script': Ps1ScopeModifier.SCRIPT,
}

#: The variables the engine owns. The analyses look for some of them by name.
_ENGINE_VARIABLES = frozenset(name.lower() for name in (*SESSION_VARIABLES, *RUNTIME_VARIABLES))

#: The models a question about the command table or the identity of a command reads.
_COMMAND_MODELS = frozenset({'_world_reach'})

#: The models a question about a listing of the variable table reads.
_VARIABLE_MODELS = frozenset({'_variable_flow', '_variable_table_writes'})


def _models_told_more_by(replacement: Node) -> frozenset[str]:
    """
    The models that may read in *replacement*, where it stands in the tree, what they could not read
    in the lookup it stands in for. A name written out and a variable of the engine may tell all of
    them something. A variable of the script, read or assigned, tells the models of a command
    nothing that makes it less trusted. Those of the variable table read every occurrence of a
    variable, and they order a write within its statement by the node that makes it, which a command
    replaced by an assignment no longer is.
    """
    variable = replacement
    if isinstance(replacement, Ps1AssignmentExpression):
        variable = replacement.target
    if isinstance(variable, Ps1Variable) and variable.name.lower() not in _ENGINE_VARIABLES:
        return _VARIABLE_MODELS
    return _COMMAND_MODELS | _VARIABLE_MODELS


class _HeldModels:
    """
    The models of a pinned cache that one walk of `Ps1WildcardResolution` reads across its own
    rewrites. A model is renewed once a rewrite that may tell it more (`_models_told_more_by`)
    stands in the tree. A held answer is therefore meant to be no more permissive than that of a
    model built anew, though it may be less so: a rewrite can take away the last call of a name an
    alias rebinds.
    """

    def __init__(self, cache: Ps1ModelCache):
        self._cache = cache
        self._held: frozenset[str] = frozenset()
        self._rewrites: list[Node] = []

    def note(self, replacement: Node) -> None:
        """
        Take note of a rewrite. What a `visit_X` method returns is installed only after it returned,
        so *replacement* need not stand in the tree yet.
        """
        self._release()
        self._rewrites.append(replacement)

    def read(self, models: frozenset[str]) -> Ps1ModelCache:
        """
        The cache, holding *models* of a tree in which no rewrite told them more since.
        """
        self._release()
        if not models <= self._held:
            self._held |= models
            self._cache.renew(*sorted(self._held))
        return self._cache

    def _release(self) -> None:
        """
        Let go of every model that a rewrite installed since the last call may tell more. The walk
        installs the rewrites of an inner list before those of the list around it, so every rewrite
        noted before one that still waits is waiting as well.
        """
        rewrites = self._rewrites
        while rewrites and rewrites[-1].parent is not None:
            self._held -= _models_told_more_by(rewrites.pop())


def _expresses_every_effect(cmd: Ps1CommandInvocation, command: str) -> bool:
    """
    Whether a variable reference or an assignment carries everything the variable command *cmd*,
    which runs *command*, does with its arguments, or drops an effect on the floor.
    """
    allowed = _EXPRESSIBLE_PARAMETERS[command] | _EXPRESSIBLE_COMMON_PARAMETERS
    for argument in cmd.arguments:
        if not isinstance(argument, Ps1CommandArgument):
            return False
        if isinstance(argument.value, Ps1Variable) and argument.value.splatted:
            return False
        if argument.kind is Ps1CommandArgumentKind.POSITIONAL:
            continue
        parameter = abbreviated_parameter(command, argument.name)
        if parameter is None or parameter.lower() not in allowed:
            return False
    return True


def _subject_argument_value(
    cmd: Ps1CommandInvocation,
    command: str,
    parameter: str,
) -> str | None:
    """
    The literal name *cmd* is about, written either as `-Name x` / `-Path x` or as the first
    argument it binds by position, or `None` when it is not a literal this can read. The same
    reading `refinery.lib.scripts.ps1.analysis.naming` takes, down to
    `refinery.lib.scripts.ps1.ast.argument_text`, so the two layers agree on which argument a
    variable command names *and* on what it is called.
    """
    explicit = bound_argument_value(cmd, parameter)
    if explicit is not None:
        return argument_text(explicit)
    for value in free_positional_values(cmd, command):
        return argument_text(value)
    return None


def _expressible_reference(
    node: Ps1CommandInvocation,
    var_name: str,
) -> tuple[str, Ps1ScopeModifier | None] | None:
    """
    The bare name of the variable *node* is about and the qualifier a reference replacing it must
    carry, the qualifier being `None` where no reference can name the scope. A qualifier written
    into the name, as `global:y`, is the reference's own and is not part of its name; it is
    declined beside a `-Scope` argument, since the two would have to be rendered one inside the
    other. A prefix no qualifier spells, as `env:y`, names no variable this can reference at all.
    """
    declared = bound_argument_value(node, 'scope')
    qualifier, separator, bare = var_name.rpartition(':')
    if separator:
        scope = _NAME_QUALIFIERS.get(qualifier.lower())
        if scope is None or not bare:
            return None
        return bare, None if declared is not None else scope
    if declared is None:
        return var_name, Ps1ScopeModifier.NONE
    written = string_value(declared)
    if written is None:
        return var_name, None
    return var_name, _EXPRESSIBLE_SCOPES.get(written.lower())


def _session_spelling(name: str) -> str:
    """
    The name a variable lookup of the literal *name* reports: the session's own spelling where the
    session starts with such a variable, the name as written otherwise.
    """
    folded = name.casefold()
    return next((known for known in SESSION_VARIABLES if known.casefold() == folded), name)


def _value_carrier(node: Node) -> Node:
    """
    The node that stands where *node*'s value is used: *node* itself, or the parenthesis around it.
    """
    while isinstance(node.parent, Ps1ParenExpression):
        node = node.parent
    return node


def _stands_as_a_statement(node: Node) -> bool:
    """
    Whether the value of *node* is written to the output by the statement it stands in, with
    nothing between them: the expression of a statement, or the one stage of a pipeline that a
    statement list holds rather than a value slot.
    """
    parent = node.parent
    if isinstance(parent, Ps1ExpressionStatement):
        return parent.expression is node and owning_field(parent) is None
    if isinstance(parent, Ps1PipelineElement) and not parent.redirections:
        pipeline = parent.parent
        return (
            isinstance(pipeline, Ps1Pipeline)
            and len(pipeline.elements) == 1
            and owning_field(pipeline) is None
        )
    return False


def _output_is_collected(node: Node) -> bool:
    """
    Whether what *node* writes out is collected into one value where it stands, which unrolls
    nothing: it is the expression of a parenthesis, or the value of an assignment. Measured on 5.1,
    with `$x = 1, 2` both `(Get-Variable x -ValueOnly).Count` and the `Count` of
    `$y = Get-Variable x -ValueOnly` are `2`, where `@(Get-Variable x -ValueOnly).Count` is `1`,
    and `$(…)` writes its value back out one object at a time.
    """
    parent = node.parent
    if isinstance(parent, Ps1ParenExpression):
        return parent.expression is node
    if isinstance(parent, Ps1AssignmentExpression):
        return parent.value is node
    return False


class Ps1WildcardResolution(VariableTypeAwareTransformer):

    def __init__(self):
        super().__init__()
        self._held: _HeldModels | None = None

    def visit_Ps1Script(self, node: Ps1Script):
        with model_cache(self, node).pinned() as cache:
            self._held = _HeldModels(cache)
            try:
                self.generic_visit(node)
            finally:
                self._held = None

    def _models(self, site: Node, models: frozenset[str]) -> Ps1ModelCache:
        return model_cache(self, site) if self._held is None else self._held.read(models)

    def _rewritten(self, replacement: Node | None) -> Node | None:
        """
        Every rewrite of this pass goes through here: *replacement*, noted for the held models.
        """
        if replacement is not None and self._held is not None:
            self._held.note(replacement)
        return replacement

    def visit_Ps1MemberAccess(self, node: Ps1MemberAccess):
        self.generic_visit(node)
        replacement = (
            self._try_resolve_variable_value(node)
            or self._try_resolve_listed_name(node)
        )
        return self._rewritten(substituted(
            node,
            replacement,
            flow=self._flow,
            options=self.options,
        ))

    def visit_Ps1InvokeMember(self, node: Ps1InvokeMember):
        self.generic_visit(node)
        return self._rewritten(substituted(
            node,
            self._try_resolve_lookup_used_as_a_name(node),
            flow=self._flow,
            options=self.options,
        ))

    def visit_Ps1Pipeline(self, node: Ps1Pipeline):
        self.generic_visit(node)
        return self._rewritten(substituted(
            node,
            self._try_resolve_narrowed_command_listing(node),
            flow=self._flow,
            options=self.options,
        ))

    def visit_Ps1CommandInvocation(self, node: Ps1CommandInvocation):
        self.generic_visit(node)
        self._try_resolve_command_run_by_a_lookup(node)
        replacement = self._try_resolve_get_variable_value_only(node)
        if replacement is not None:
            return self._rewritten(substituted(node, replacement, flow=self._flow, options=self.options))
        return self._rewritten(substituted(node, self._try_resolve_set_variable(node)))

    def _runs_what_it_names(self, invocation: Ps1CommandInvocation) -> bool:
        return self._models(invocation, _COMMAND_MODELS).world_reach.may_trust_invocation(invocation)

    def _command_listed_by(
        self,
        invocation: Ps1CommandInvocation,
        narrowed_by: Node | None = None,
    ) -> str | None:
        """
        The one command name the `Get-Command` *invocation*, narrowed by the `Where-Object` stage
        *narrowed_by* where one is given, lists at the place it stands, or `None`.
        """
        if resolve_command_name(invocation) != _GET_COMMAND:
            return None
        selection = get_command_selection(invocation)
        if selection is None:
            return None
        narrowing = None
        if narrowed_by is not None:
            narrowing = name_narrowing(narrowed_by)
            where = narrowed_by.expression if isinstance(narrowed_by, Ps1PipelineElement) else narrowed_by
            if narrowing is None or not isinstance(where, Ps1CommandInvocation):
                return None
            if not self._runs_what_it_names(where):
                return None
        name = listed_command(selection, narrowing)
        if name is None:
            return None
        patterns = [pattern for pattern in (selection.name, narrowing and narrowing.pattern) if pattern]
        if not command_listing_holds_at(invocation, patterns, self._models(invocation, _COMMAND_MODELS)):
            return None
        return name

    def _try_resolve_narrowed_command_listing(self, node: Ps1Pipeline) -> Expression | None:
        """
        `Get-Command [S] | ? { $_.Name -like P }` → `Get-Command 'N'`, where `N` is the one command
        the narrowed listing holds: the same object, without the filter.
        """
        if len(node.elements) != 2:
            return None
        source, narrowing = node.elements
        if source.redirections or narrowing.redirections:
            return None
        invocation = source.expression
        if not isinstance(invocation, Ps1CommandInvocation):
            return None
        name = self._command_listed_by(invocation, narrowing)
        if name is None:
            return None
        return Ps1Pipeline(offset=node.offset, elements=[Ps1PipelineElement(
            offset=node.offset,
            expression=Ps1CommandInvocation(
                offset=invocation.offset,
                name=Ps1StringLiteral(offset=invocation.offset, value='Get-Command', raw='Get-Command'),
                arguments=[Ps1CommandArgument(
                    offset=invocation.offset,
                    kind=Ps1CommandArgumentKind.POSITIONAL,
                    value=make_string_literal(name),
                )],
            ),
        )])

    def _try_resolve_command_run_by_a_lookup(self, node: Ps1CommandInvocation) -> None:
        """
        `& (Get-Command S) …` → `& 'N' …`: a call operator runs the command a lookup hands it, and
        that command is the one the lookup lists. A lookup that lists none raises at the call as it
        does at the lookup, but not with the same error, so it stays.
        """
        if node.invocation_operator not in ('&', '.'):
            return
        name = node.name
        if not isinstance(name, Ps1ParenExpression):
            return
        inner = name.expression
        if isinstance(inner, Ps1Pipeline) and len(inner.elements) == 1 and not inner.elements[0].redirections:
            inner = inner.elements[0].expression
        if not isinstance(inner, Ps1CommandInvocation):
            return
        listed = self._command_listed_by(inner)
        if listed is None:
            return
        replacement = make_string_literal(listed)
        if substitute_field(node, 'name', replacement):
            self._rewritten(replacement)
            self.mark_changed()

    def _looks_up_commands(self, call: Ps1InvokeMember) -> bool:
        """
        Whether *call* is a method of the engine's `CommandInvocationIntrinsics`, as
        `$ExecutionContext.InvokeCommand` holds them, called directly or through its `Invoke`.
        """
        receiver = call.object
        member = get_member_name(call.member)
        if member is not None and member.lower() == 'invoke':
            if not isinstance(receiver, Ps1MemberAccess):
                return False
            receiver = receiver.object
        if receiver is None:
            return False
        found = resolve_expression_type(receiver, self._type_of_variable)
        return found is not None and is_type(str(found), _COMMAND_LOOKUP_TYPE)

    def _command_looked_up_by(self, call: Ps1InvokeMember) -> str | None:
        """
        The one command name the intrinsic lookup *call* lists at the place it stands, or `None`.
        """
        if not self._looks_up_commands(call):
            return None
        selection = lookup_selection(call)
        if selection is None or selection.name is None:
            return None
        name = listed_command(selection)
        if name is None:
            return None
        if not command_listing_holds_at(call, [selection.name], self._models(call, _COMMAND_MODELS)):
            return None
        return name

    def _try_resolve_lookup_used_as_a_name(self, node: Ps1InvokeMember) -> Expression | None:
        """
        An intrinsic lookup whose result is used as its name: run by a call operator, handed to
        another lookup as the name it looks up, or a `GetCommandName` standing as a statement,
        whose one-name list the output unrolls into that name.
        """
        carrier = _value_carrier(node)
        parent = carrier.parent
        runs = (
            isinstance(parent, Ps1CommandInvocation)
            and parent.name is carrier
            and parent.invocation_operator in ('&', '.')
        )
        named = (
            isinstance(parent, Ps1InvokeMember)
            and bool(parent.arguments)
            and parent.arguments[0] is carrier
            and self._looks_up_commands(parent)
        )
        unrolled = False
        if not runs and not named:
            selection = lookup_selection(node)
            unrolled = (
                selection is not None
                and not selection.cmdlets_only
                and selection.pattern
                and _stands_as_a_statement(carrier)
                and (get_member_name(node.member) or '').lower() == 'getcommandname'
            )
        if not runs and not named and not unrolled:
            return None
        name = self._command_looked_up_by(node)
        if name is None:
            return None
        return make_string_literal(name)

    def _try_resolve_listed_name(self, node: Ps1MemberAccess) -> Expression | None:
        """
        The `.Name` of a lookup's result, where the lookup lists one name: a `Get-Command`, an
        intrinsic lookup, or a narrowed listing of a value's members.
        """
        member = get_member_name(node.member)
        if member is None or member.lower() != _NAME_MEMBER or node.object is None:
            return None
        inner = unwrap_parens(node.object)
        if isinstance(inner, Ps1Pipeline) and len(inner.elements) == 1 and not inner.elements[0].redirections:
            inner = inner.elements[0].expression
        name: str | None = None
        if isinstance(inner, Ps1CommandInvocation):
            name = self._command_listed_by(inner)
        elif isinstance(inner, Ps1InvokeMember):
            name = self._command_looked_up_by(inner)
        elif isinstance(inner, Ps1Pipeline):
            name = self._member_listed_by(inner)
        return None if name is None else make_string_literal(name)

    def _member_listed_by(self, pipeline: Ps1Pipeline) -> str | None:
        """
        The one member name the pipeline lists, where it pipes a listing of a value's members into
        a `Where-Object` filter on the name.
        """
        if len(pipeline.elements) < 2 or any(element.redirections for element in pipeline.elements):
            return None
        *stages, last = pipeline.elements
        narrowing = name_narrowing(last)
        where = last.expression
        if narrowing is None or not isinstance(where, Ps1CommandInvocation):
            return None
        if not self._runs_what_it_names(where):
            return None
        if not member_listing_holds_at(pipeline, self._models(pipeline, _COMMAND_MODELS)):
            return None
        selection = member_selection(stages, self._type_of_variable)
        if selection is None:
            return None
        return listed_member(selection, narrowing)

    def _variable_command(self, node: Ps1CommandInvocation) -> str | None:
        """
        The variable command *node* runs, where a reference or an assignment may stand in for it
        whatever it is about: it still runs the command it names, no input is piped into it — which
        binds a parameter of its own, or raises `InputObjectNotBound` where its name is bound
        already — and it binds no parameter whose effect the replacement drops.
        """
        command = resolve_command_name(node)
        if command not in _EXPRESSIBLE_PARAMETERS or is_piped_into(node):
            return None
        if not _expresses_every_effect(node, command) or not self._runs_what_it_names(node):
            return None
        return command

    def _variable_named_by(
        self,
        written: str,
        site: Node,
    ) -> str | None:
        """
        The name of the variable the lookup at *site* of the name or pattern *written* addresses:
        the one variable a pattern lists there, or the name a literal spells, in the session's
        spelling where it is one of the session's variables.
        """
        if is_wildcard_pattern(written):
            listed = listed_variable(written)
            if listed is None or not variable_listing_holds_at(written, site, self._models(site, _VARIABLE_MODELS)):
                return None
            return listed
        literal = literal_name(written)
        return None if literal is None else _session_spelling(literal)

    def _try_resolve_variable_value(
        self,
        node: Ps1MemberAccess,
    ) -> Expression | None:
        """
        Resolve property access on `Get-Item Variable:X` or `Get-Variable X`:

        - `.Value` resolves to `$X` (the variable's value)
        - `.Name` resolves to `'X'` as a string literal (the variable's name)

        `Get-Item Variable:X` and `Get-Variable X` return a `PSVariable` wrapper object whose
        `.Value` property gives the actual variable content and `.Name` property gives its name.
        """
        member_name = get_member_name(node.member)
        if member_name is None:
            return None
        member_lower = member_name.lower()
        if member_lower not in ('value', 'name'):
            return None
        if node.object is None:
            return None
        found = self._resolve_get_variable_pattern(node.object)
        if found is None:
            return None
        resolved, scope = found
        if member_lower == 'value':
            if scope is None:
                return None
            return Ps1Variable(
                offset=node.offset,
                name=resolved,
                scope=scope,
            )
        return make_string_literal(resolved)

    def _resolve_get_variable_pattern(
        self,
        expr: Expression,
    ) -> tuple[str, Ps1ScopeModifier | None] | None:
        """
        Given the object expression of a member access, check if it is a `Get-Item Variable:X` or
        `Get-Variable X` invocation and resolve the variable name (supporting wildcards) together
        with the qualifier a reference replacing it must carry.

        The qualifier is `None` for a `-Scope` no reference can name, which only the `.Value`
        rewrite has to decline: the name a command is about is that name whichever scope it reads.
        A `Get-Variable` told `-ValueOnly` hands out the value rather than the variable, whose own
        members are what the read would then name.
        """
        inner = unwrap_parens(expr)
        if not isinstance(inner, Ps1CommandInvocation):
            return None
        command = self._variable_command(inner)
        if command in _GET_ITEM_COMMANDS:
            arg_value = _subject_argument_value(inner, command, 'path')
            if arg_value is None or not arg_value.lower().startswith(_VARIABLE_DRIVE):
                return None
            pattern = arg_value[len(_VARIABLE_DRIVE):].lstrip('/\\')
        elif command == _GET_VARIABLE:
            if switch_setting(inner, 'valueonly') is not False:
                return None
            pattern = _subject_argument_value(inner, command, 'name')
            if pattern is None:
                return None
        else:
            return None
        resolved = self._variable_named_by(pattern, inner)
        if resolved is None:
            return None
        return _expressible_reference(inner, resolved)

    def _try_resolve_get_variable_value_only(
        self,
        node: Ps1CommandInvocation,
    ) -> Expression | None:
        """
        Resolve `Get-Variable X -ValueOnly` to `$X` where the two write out the same: the command
        writes the value out whole, as one object, and the reference is unrolled where it stands as
        a pipeline's value. They agree where the output is collected into one value or where the
        value is not one the pipeline unrolls (`_writes_one_object`).
        """
        if resolve_command_name(node) != _GET_VARIABLE or switch_setting(node, 'valueonly') is not True:
            return None
        command = self._variable_command(node)
        if command is None:
            return None
        arg_value = _subject_argument_value(node, command, 'name')
        if arg_value is None:
            return None
        resolved = self._variable_named_by(arg_value, node)
        if resolved is None:
            return None
        reference = _expressible_reference(node, resolved)
        if reference is None:
            return None
        name, scope = reference
        if scope is None:
            return None
        if not _output_is_collected(node) and not self._writes_one_object(name, node):
            return None
        return Ps1Variable(
            offset=node.offset,
            name=name,
            scope=scope,
        )

    def _writes_one_object(self, name: str, site: Node) -> bool:
        """
        Whether the variable *name* holds, where *site* reads it, a value the pipeline does not
        unroll: a variable of the session no write of the script can have replaced before *site*,
        whose type is not enumerable. Measured on 5.1, `Get-Variable ExecutionContext -ValueOnly`
        and `$ExecutionContext` both pipe one `EngineIntrinsics`.
        """
        typed = resolve_expression_type(Ps1Variable(offset=site.offset, name=name))
        if typed is None or is_enumerable(typed) is not False:
            return False
        return variable_listing_holds_at(name, site, self._models(site, _VARIABLE_MODELS))

    def _try_resolve_set_variable(
        self,
        node: Ps1CommandInvocation,
    ) -> Expression | None:
        """
        Resolve `Set-Item Variable:X value` or `Set-Variable X value` to `$X = value` where it
        stands as a statement: the command writes nothing out, and an assignment written where its
        value is used is that value — `Write-Output (Set-Variable x 5)` writes nothing and
        `Write-Output ($x = 5)` writes `5`, while `$x = 5 | Out-Null` stores what `Out-Null` writes.
        """
        command = resolve_command_name(node)
        if command not in (_SET_ITEM, _SET_VARIABLE) or not _stands_as_a_statement(node):
            return None
        if self._variable_command(node) is None:
            return None
        if command == _SET_ITEM:
            return self._handle_set_item_variable(node, command)
        return self._handle_set_variable(node, command)

    def _keeps_every_read_the_environment_owns(
        self,
        node: Ps1CommandInvocation,
        carried: Expression,
    ) -> bool:
        """
        Whether rewriting *node* as an assignment keeps every read of an `$env:` name the script
        stores that its arguments hold: the expression an assignment is built from is carried
        into it, while a parameter an assignment has no spelling for is dropped together with the
        read bound to it.
        """
        for argument in node.arguments:
            if not isinstance(argument, Ps1CommandArgument):
                continue
            value = argument.value
            if value is None or value is carried:
                continue
            if takes_a_read_the_environment_owns(value, self._flow, self.options):
                return False
        return True

    @staticmethod
    def _assigned_value(
        node: Ps1CommandInvocation,
        positionals: list[Expression],
    ) -> Expression | None:
        """
        The one value a variable write *node* assigns: the `-Value` it binds, or the one free
        argument left for it. A second free argument is a call the binder rejects, which
        `refinery.lib.scripts.ps1.deobfuscation.substitution` refuses to fold away. The text after
        the stop-parsing token is no such value: it hands the command two arguments, `--%` and the
        text (`refinery.lib.scripts.ps1.model.Ps1VerbatimArgument`), and an assignment has no
        spelling for either.
        """
        named = bound_argument_value(node, 'value')
        if named is None:
            if len(positionals) != 1:
                return None
            named = positionals[0]
        return None if isinstance(named, Ps1VerbatimArgument) else named

    def _handle_set_item_variable(
        self,
        node: Ps1CommandInvocation,
        command: str,
    ) -> Expression | None:
        """
        Set-Item Variable:/X val → $X = val

        `-Path` and `-Value` name the same two arguments the positional spelling does, and a command
        binding either of them by name leaves nothing free for the positional reading to find. A
        name holding a colon is declined: no reference spells it — `$e:x` reads the item `x` of the
        drive `e:` — and measured on 5.1, `Set-Item 'Variable:global:x' 1` writes `$global:x` under
        a variable whose name lists as `global:x`, where `$global:x = 1` lists as `x`.
        """
        positionals = free_positional_values(node, command)
        path_expr = bound_argument_value(node, 'path')
        if path_expr is None:
            if not positionals:
                return None
            path_expr, positionals = positionals[0], positionals[1:]
        value = self._assigned_value(node, positionals)
        if value is None:
            return None
        path_str = string_value(path_expr)
        if path_str is None or not path_str.lower().startswith(_VARIABLE_DRIVE):
            return None
        written = path_str[len(_VARIABLE_DRIVE):].lstrip('/\\')
        if is_wildcard_pattern(written):
            return None
        var_name = literal_name(written)
        if var_name is None or ':' in var_name:
            return None
        if not self._keeps_every_read_the_environment_owns(node, value):
            return None
        return self._build_assignment(node.offset, _session_spelling(var_name), value, Ps1ScopeModifier.NONE)

    def _handle_set_variable(
        self,
        node: Ps1CommandInvocation,
        command: str,
    ) -> Expression | None:
        """
        Set-Variable X val or Set-Variable -Name X -Value val → $X = val
        """
        positionals = free_positional_values(node, command)
        name_expr = bound_argument_value(node, 'name')
        if name_expr is not None:
            written = argument_text(name_expr)
        elif positionals:
            written = argument_text(positionals[0])
            positionals = positionals[1:]
        else:
            return None
        if written is None or is_wildcard_pattern(written):
            return None
        var_name = literal_name(written)
        if var_name is None:
            return None
        reference = _expressible_reference(node, _session_spelling(var_name))
        if reference is None:
            return None
        resolved, scope = reference
        if scope is None:
            return None
        value = self._assigned_value(node, positionals)
        if value is None:
            return None
        if not self._keeps_every_read_the_environment_owns(node, value):
            return None
        return self._build_assignment(node.offset, resolved, value, scope)

    @staticmethod
    def _build_assignment(
        offset: int,
        var_name: str,
        value: Expression,
        scope: Ps1ScopeModifier,
    ) -> Ps1AssignmentExpression:
        target = Ps1Variable(
            offset=offset,
            name=var_name,
            scope=scope,
        )
        return Ps1AssignmentExpression(
            offset=offset,
            target=target,
            operator='=',
            value=value,
        )
