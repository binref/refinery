"""
The closed-world model of the PowerShell analysis substrate: whether the script leaves the .NET type
system and the command table intact, so that a present-member purity grant in
`refinery.lib.scripts.ps1.analysis.effects` can be trusted. A member read the metadata proves inert
(`String.Length` is a plain property) still runs code when the script has re-pointed that member
through the Extended Type System (`Update-TypeData -Force`), and a resolved type name still
constructs a different type when the script has remapped its accelerator — both confirmed possible
on Windows PowerShell. The gate therefore grants a present-member read only where the world is
*closed*: no code the script runs can have performed such a mutation.

The predicate opens the world on two axes with opposite defaults. **Dispatch** is an allow-list: a
command is inert only when its name is statically known, so any `& $x` / `. $x` / computed-name
call opens the world, closing the open-ended escape of runtime-constructed code without a list to
forget.
**Mutation** is a curated, documented deny-list — a pure allow-list would be vacuous, since the
collected metadata omits hundreds of host cmdlets and every one would then read as a possible
mutator. The deny-list is enumerated here rather than left silent, and its residual — an exotic
aliasing spelling, a `using module` statement, a computed provider path — is a *soundness* gap, not a
recall gap: a mutator the list misses leaves the world reading closed, which fires the grants and
deletes the reads that mutator makes effectful. Every name added to it buys correctness, not recall.

This is a leaf value model — a one-shot whole-script verdict plus the shadow set — cached in
`refinery.lib.scripts.ps1.analysis.cache.Ps1ModelCache`. Whether the world is closed at *one*
particular read, which depends on where that read sits relative to the leaks that reach it, is a
graph question and does not live here: `refinery.lib.scripts.ps1.analysis.worldflow.Ps1WorldReach`
answers it, layered on this model and on the control-flow graph. `measure_world` produces the
verdict and the opener positions the flow gate floods from in one walk, so the two cannot disagree
about what an opener is.
"""
from __future__ import annotations

import enum

from typing import NamedTuple, TypeGuard

from refinery.lib.scripts import Node, tree_version
from refinery.lib.scripts.ps1.analysis.aliasdef import extract_alias_definition
from refinery.lib.scripts.ps1.ast import (
    assignment_target_variables,
    binds_parameter,
    bound_argument_value,
    bound_parameter_value,
    command_name_literal,
    declared_command_aliases,
    free_positional_values,
    get_member_name,
    is_execution_context_invoke,
    is_opaque_dispatch,
    is_piped_into,
    is_scriptblock_invoke,
    is_using_statement,
    may_create_a_scriptblock,
    member_may_be,
    normalize_command_name,
    normalize_dotnet_type_name,
    resolve_command_name,
    resolve_command_spelling,
    resolved_command_names,
    string_value,
    switch_setting,
    unwrap_assignment_target,
    unwrap_parens,
)
from refinery.lib.scripts.ps1.data import LISTING_ENVIRONMENT_NAMES, type_members
from refinery.lib.scripts.ps1.model import (
    Ps1AccessKind,
    Ps1ArrayLiteral,
    Ps1AssignmentExpression,
    Ps1ClassDefinition,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1EnumDefinition,
    Ps1FunctionDefinition,
    Ps1InvokeMember,
    Ps1MemberAccess,
    Ps1ScopeModifier,
    Ps1Script,
    Ps1ScriptBlock,
    Ps1TypeExpression,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.options import eval_is_trusted
from refinery.lib.scripts.ps1.patterns import wildcard_regex


class WorldRole(enum.Enum):
    """
    What a command does to the type world and the command table. The three opening roles are kept
    apart rather than collapsed into one boolean because a caller acts differently on each: a pass
    deleting an alias definition has to know that the invocation blocking it is another alias
    definition, which it may yet be able to delete too, and not a leak, which it never can.

    `NONE` and `UNKNOWN` are the two ways of not naming a role, and they are as far apart as they
    are in `refinery.lib.scripts.ps1.analysis.commands.CommandKind`: `NONE` says the command leaves
    the world as it found it, `UNKNOWN` says nothing static bounds what it runs.
    """
    #: Runs code supplied as data, so what it does to the world is whatever that data says.
    LEAK = enum.auto()
    #: Mutates the .NET type system, after which reflection no longer describes a type's members.
    MUTATION = enum.auto()
    #: Redefines command identity, after which a bareword no longer names what the metadata says.
    IDENTITY = enum.auto()
    #: Leaves both intact.
    NONE = enum.auto()
    #: Dispatches to whatever an expression yields, so it may be any of the above.
    UNKNOWN = enum.auto()


#: Commands that execute arbitrary code supplied as data. `Invoke-Expression` is the canonical one;
#: the opaque dispatch and scriptblock-execution forms are recognized syntactically instead. The job
#: and remoting cmdlets belong here rather than beside the mutators: each takes a scriptblock the
#: walk cannot read when it is written as a variable, and the type-system effects such a block
#: performs are runspace-global, so a child scope does not contain them. `Invoke-History` runs a
#: command line out of the session's history, and an event registration runs the `-Action` block
#: it is handed whenever the event fires, which may be between any two statements after it.
_LEAK_CMDLETS = frozenset({
    'invoke-command',
    'invoke-expression',
    'invoke-history',
    'register-cimindicationevent',
    'register-engineevent',
    'register-objectevent',
    'register-wmievent',
    'start-job',
    'start-threadjob',
})

#: The subset of the above that runs its code in the scope that called it, so that a command or
#: variable the code writes lands in this script's own tables. See `runs_code_in_the_calling_scope`.
_CALLER_SCOPE_LEAKS = frozenset({'invoke-expression'})

#: The mutators that also load commands into the session, so a bareword after one may name a command
#: this tree never spells: `Import-Module` imports a module's commands, `New-Module` runs a body
#: whose functions become callable, and `Add-PSSnapin` and `Import-PSSession` bring in the commands
#: of a snap-in and of a remote session. Held apart from the pure type-system mutators and folded
#: back into `_MUTATION_CMDLETS` as one half of its union, so it cannot drift out of that deny-list:
#: a loader missing from it resolves to `WorldRole.NONE`, `_opens_command_namespace` then never sees
#: it, and the command axis reads closed beside a live import — the dangerous direction.
_MODULE_LOADER_CMDLETS = frozenset({
    'add-pssnapin',
    'import-module',
    'import-pssession',
    'new-module',
})

#: The mutators that touch only the .NET type system and leave the command table as they found it: a
#: `class`/`Add-Type` puts a type into the session, `Update-TypeData`/`Add-Member` re-point a type's
#: members, and none binds a command name — the complement of `_MODULE_LOADER_CMDLETS`.
_PURE_TYPE_MUTATION_CMDLETS = frozenset({
    'add-member',
    'add-type',
    'update-typedata',
})

#: Commands that mutate the .NET type system, so reflection can no longer be trusted to describe a
#: type's members. Curated and documented rather than derived — the module docstring says why a
#: mutation allow-list would be vacuous — and assembled as the union of its two curated halves so a
#: module loader is a mutator by construction. Names are compared after alias resolution.
_MUTATION_CMDLETS = _MODULE_LOADER_CMDLETS | _PURE_TYPE_MUTATION_CMDLETS

#: Commands that redefine command identity, after which a later bareword can no longer be trusted to
#: name what the metadata says — including a mutator hidden behind the new name. A static
#: single-definition alias is inlined away before this runs, so a *surviving* one is an alias the
#: inliner could not resolve.
_ALIAS_CMDLETS = frozenset({
    'import-alias',
    'new-alias',
    'remove-alias',
    'set-alias',
})

#: The subset of the above that binds one name to one command, written out in the script, and
#: nothing else — the only alias definition a pass is in a position to take out. See
#: `Ps1TypeWorld.closed_but_for_alias_bindings`.
_ALIAS_BINDING_COMMANDS = frozenset({'set-alias'})

#: The file extension of a PowerShell script. Invoking one runs its definitions and whatever type
#: mutations it performs into this session, whichever operator carries the call.
_SCRIPT_FILE_SUFFIX = '.ps1'

#: The variable namespaces that name a command rather than a value: assigning into either redefines
#: command identity the way `_ALIAS_CMDLETS` do.
_IDENTITY_SCOPES = frozenset({
    Ps1ScopeModifier.ALIAS,
    Ps1ScopeModifier.FUNCTION,
})

#: The provider names that address command identity, written as a path argument to an item cmdlet
#: (`Set-Item alias:x ...`). Matched by name rather than by enumerating every aliasing cmdlet, which
#: is the family the mutation deny-list cannot close by name.
_IDENTITY_PROVIDERS = ('alias', 'function')

#: The cmdlets whose subject is a provider path, so that one they are given as an expression may be
#: a path into an identity provider however it is spelled. See `may_touch_identity_provider`.
_ITEM_CMDLETS = frozenset({
    'clear-item',
    'copy-item',
    'move-item',
    'new-item',
    'remove-item',
    'rename-item',
    'set-item',
})

#: The cmdlets that write the content of a provider item. `Set-Content` writes a function's body
#: as `Set-Item` does, and every one of them writes an environment variable.
_CONTENT_CMDLETS = frozenset({
    'add-content',
    'clear-content',
    'set-content',
})

#: The item cmdlets whose second free argument names a path as well, the item it copies, moves or
#: renames to.
_TWO_PATH_CMDLETS = frozenset({'copy-item', 'move-item', 'rename-item'})

#: The parameters an item or content cmdlet takes a path under: the item it writes, and where one
#: of `_TWO_PATH_CMDLETS` puts it.
_PATH_PARAMETERS = ('path', 'literalpath')
_DESTINATION_PARAMETERS = ('destination', 'newname')

#: The commands that change the location, after which a bare item path addresses the drive they
#: entered.
_LOCATION_COMMANDS = frozenset({'push-location', 'set-location'})

#: The command that adds a drive of any name over a provider.
_NEW_DRIVE = 'new-psdrive'

#: The provider names of the environment drive, which holds the names a listing of the command
#: table reads.
_ENVIRONMENT_PROVIDERS = ('env', 'environment')

#: The variables through which a script reaches its own session state.
_SESSION_HOLDERS = frozenset({'executioncontext', 'pscmdlet'})

#: The members of the engine's intrinsics that hand out an object able to write the session's
#: tables, and the subset that does nothing else.
_SESSION_INTRINSICS = frozenset({
    'drive',
    'invokecommand',
    'invokeprovider',
    'module',
    'path',
    'provider',
    'psvariable',
    'sessionstate',
})
_TABLE_WRITING_INTRINSICS = frozenset({'drive', 'invokeprovider', 'module'})

#: The keywords that define a command under a name given as an argument rather than as a definition
#: node. `workflow NAME { ... }` and `configuration NAME { ... }` each introduce a command named NAME
#: that shadows a same-named cmdlet under 5.1's Function-over-Cmdlet precedence, but the parser emits
#: both as a plain invocation whose name is the keyword, so the name they take over is read off the
#: arguments the way an item cmdlet's provider path is.
_COMMAND_DEFINITION_KEYWORDS = frozenset({'workflow', 'configuration'})


def command_role(name: str) -> WorldRole:
    """
    What the command `name` does to the world, or `WorldRole.NONE` when no deny-list holds it. Never
    `WorldRole.UNKNOWN`: a name is by construction something this can look up, and not knowing what
    an invocation runs is a fact about the invocation rather than about any name.

    The lookup key is the *deny-list* reading
    `refinery.lib.scripts.ps1.ast.resolve_command_spelling` performs, taken here rather than owed
    by the caller: the module and scope qualifiers dropped and one hop through the built-in alias
    table, so that neither `Microsoft.PowerShell.Utility\\iex` nor `global:iex` nor plain `iex` can
    dodge a table the bare `Invoke-Expression` matches. Eight of the entries below are reachable
    only through that hop, so a caller handing over a name it had not resolved would otherwise
    read a deny-list answer of `NONE` — the one direction a deny-list must never fail in. Taking
    the key here is what makes that impossible to get wrong at a call site. It is idempotent: no
    built-in alias names what another one resolves to.

    This is the one place the three tables are read. `refinery.lib.scripts.ps1.analysis.commands`
    asks the same question of a name it reached by following the script's own aliases — which this
    module cannot follow, since the command model is built over the shadow set this one produces —
    and a second reading of the tables there would be a second deny-list to keep in step.
    """
    key = resolve_command_spelling(name)
    if key in _LEAK_CMDLETS:
        return WorldRole.LEAK
    if key in _MUTATION_CMDLETS:
        return WorldRole.MUTATION
    if key in _ALIAS_CMDLETS:
        return WorldRole.IDENTITY
    return WorldRole.NONE


def _opens_type_system(role: WorldRole) -> bool:
    """
    Whether an opener `_opens_world` gave `role` leaves the .NET type system in a state reflection
    no longer describes — the axis a present-member purity grant reads.

    `WorldRole.MUTATION` is the plain-sight change to it, and `LEAK` and `UNKNOWN` open it by
    running code that can perform one. `WorldRole.IDENTITY` does not: rebinding a command name
    through `Set-Alias` or the `function:`/`alias:` namespace touches no type and no member. The
    command that identity binds may itself mutate the type system when it later runs, but that is a
    fact about the *call* to the rebound name — the command axis — not about the binding itself.
    """
    return role in (WorldRole.LEAK, WorldRole.MUTATION, WorldRole.UNKNOWN)


def _opens_command_namespace(node, role: WorldRole) -> bool:
    """
    Whether the opener `node`, which `_opens_world` gave `role`, leaves a bareword able to name a
    command this tree never spells — the axis `refinery.lib.scripts.ps1.analysis.callgraph` reads.

    A `WorldRole.MUTATION` opens the type system but binds no command name — a `class` or `Add-Type`
    puts a *type* into the session, `Update-TypeData` and `Add-Member` re-point a type's *members* —
    so none of them says a later call runs something other than what the metadata names. The two
    module loaders are the exception the type-system deny-list folds in for its own reasons: an
    `Import-Module` imports commands and a `New-Module` runs a body whose functions become callable,
    so each does open the command namespace. `LEAK`, `IDENTITY` and `UNKNOWN` open it by running
    unreadable code, rebinding a name, or dispatching opaquely.

    Every opener opens at least one of the two axes, so `_opens_type_system` and this one together
    reproduce `closed_for_the_whole_run` as their conjunction — no opener is invisible to both.
    """
    if role in (WorldRole.LEAK, WorldRole.IDENTITY, WorldRole.UNKNOWN):
        return True
    if role is WorldRole.MUTATION and isinstance(node, Ps1CommandInvocation):
        if _loaded_by_using(node) == 'module':
            return True
        return (resolve_command_name(node) or '') in _MODULE_LOADER_CMDLETS
    return False


def _loaded_by_using(cmd: Ps1CommandInvocation) -> str | None:
    """
    What a `using` statement *cmd* loads into the session, `module` or `assembly`, or `None` where
    *cmd* is no such statement. A module brings its commands and types in as `Import-Module` does,
    and an assembly its types as `Add-Type` does; a `using namespace` only shortens type names.
    """
    if not is_using_statement(cmd) or not cmd.arguments:
        return None
    first = cmd.arguments[0]
    if not isinstance(first, Ps1CommandArgument):
        return None
    if first.kind is not Ps1CommandArgumentKind.POSITIONAL:
        return None
    kind = (string_value(first.value) or '').lower()
    return kind if kind in ('module', 'assembly') else None


class Ps1ShadowSite(NamedTuple):
    """
    One statement that takes a command name over: the `name` it rebinds, keyed through
    `refinery.lib.scripts.ps1.ast.normalize_command_name` like the shadow set, and the `site` node
    performing the redefinition. `refinery.lib.scripts.ps1.analysis.worldflow.build_world_reach`
    floods forward from these the way it floods from the openers, so a call no redefinition of its
    name can precede still means the built-in the metadata describes.
    """
    name: str
    site: Node


class Ps1WorldMeasurement(NamedTuple):
    """
    One walk's reading of *root*: the whole-run `world` verdict, the `openers` that produced it and
    the `shadow_sites` where a command name is taken over, each in walk order, the
    `invoked_command_names` the script calls under a static spelling, and the `root` and
    `build_version` they were measured over. All come from the same walk, so
    `world.closed_for_the_whole_run` and `not openers` are the same fact, and the names of
    `shadow_sites` are exactly `world.shadowed_names` — a node one counts and the other misses
    cannot exist. Held in a `refinery.lib.scripts.ps1.analysis.cache.Ps1ModelCache` slot;
    `build_world_reach` floods from `openers` and `shadow_sites` and stamps `build_version` onto
    the reach model so a held one notices the tree change.

    The invoked names are read the deny-list way, through
    `refinery.lib.scripts.ps1.ast.resolved_command_names`, because of what they are held against: an
    opener that binds one name (`opens_command_table_only_by_binding`) is left out of the flood
    when no call resolves to that name, and a call that resolves to more names is a call that
    withholds the skip more often. Both names a bare noun may run are recorded — its own spelling
    and the implicit `Get-` retry `refinery.lib.scripts.ps1.ast.implicit_get_retry` names — so that
    a `Set-Alias Get-Item iex` beside a bare `item` call is held invoked and floods, since 5.1 runs
    the alias where `item` misses every table. A computed name is absent, since such a call is an
    opener in its own right and floods wherever it stands.

    The opener and site nodes are live tree references, which is why this is a cache record rather
    than a field of the leaf `Ps1TypeWorld`: a slot is dropped whole on the next version bump, so
    its node references are never read against a tree they no longer belong to.

    `openers` is the axis-blind whole — every opener, whichever axis it opened — while
    `type_openers` and `command_openers` are the two halves, each recording where the matching
    axis flag was unset, so a flood or a refusal can be taken per axis: a leak sits in both halves,
    a `Set-Alias` in `command_openers` alone, a `class` in `type_openers` alone. Each half is
    empty exactly when its axis reads closed, since flag and half are written at the same statement
    of the same walk.

    `table_writers` are the nodes that may change what a lookup of the command table lists without
    opening either axis: an item cmdlet whose path nobody can read, which may write a `function:`
    item, and a store of the environment variables the listing reads (`PATHEXT`, `PSModulePath`).
    They are kept apart from the openers because opening the command axis on them would cost every
    trusted call in a script that copies a file by variable, where only a listing read cares. Only
    `refinery.lib.scripts.ps1.analysis.worldflow.Ps1WorldReach.may_read_the_command_table_at`
    floods from them.
    """
    world: Ps1TypeWorld
    openers: tuple[Node, ...]
    type_openers: tuple[Node, ...]
    command_openers: tuple[Node, ...]
    table_writers: tuple[Node, ...]
    shadow_sites: tuple[Ps1ShadowSite, ...]
    invoked_command_names: frozenset[str]
    root: Ps1Script
    build_version: int


#: The commands that write the command table with a binding written down beside them. `Import-Alias`
#: is the aliasing cmdlet that is not one: it takes its names from a file no analysis here sees, so
#: what it does to the table is unreadable in exactly the sense an `Invoke-Expression` payload is. A
#: command outside this set that merely mentions a provider path — `Get-ChildItem alias:`,
#: `Test-Path 'function:more'` — is read as an identity opener by `touches_identity_provider`, which
#: cannot tell a read from a write, and binds nothing at all.
_NAME_BINDING_COMMANDS = (_ALIAS_CMDLETS - {'import-alias'}) | _ITEM_CMDLETS


def _carries_the_binding(written: str) -> bool:
    """
    Whether the parameter spelling *written* may carry the binding such a command performs: a
    spelling of `-Name` or `-Value`, which PowerShell binds by any unambiguous prefix of the name.
    Every other named parameter — `-Force`, `-Scope`, `-Option`, `-Description` — steers the
    binding without saying what it is, and reading one as part of the binding would let a
    `-Force:$true` make a fully written-out rebinding look unreadable.
    """
    return binds_parameter(written, 'name') or binds_parameter(written, 'value')


def _runs_unreadable_code(node, role: WorldRole) -> bool:
    """
    Whether the danger `role` names at `node` is that code this analysis cannot read will run — now,
    for `WorldRole.LEAK` and `WorldRole.UNKNOWN`, or under a name a later statement invokes, for
    `WorldRole.IDENTITY`. These are the openers
    `refinery.lib.scripts.ps1.options.Ps1DeobfuscationOptions.trust_eval` excuses.

    `WorldRole.MUTATION` is never one: it is a change the script performs in plain sight, and
    excusing it would mean disbelieving a statement the walk can read. Neither is a hook of the
    command lookup, whose block stands in the tree. Nor is a command that
    writes the command table with the whole binding spelled out beside it — `New-Alias Get-Date
    Stop-Process`, `Set-Item alias:Out-Null Write-Host`, `Set-Item function:Get-Date { ... }`. That
    is the same plain-sight change to command identity, and it is the one opener nothing else
    covers: `_identity_redefinitions` classifies a `function` statement and a
    `function:`/`alias:` variable write, so a name an aliasing or item cmdlet takes over never
    reaches the shadow set, and the verdict is all that stands between such a statement and a later
    call to the name it rebound.

    A binding with an unreadable half is excused, name or target either way, which is where the
    trade the option buys actually sits: `Set-Alias Copy-Item $t` says which name it takes over but
    not what that name will run, and refusing it would keep every script whose payload dispatcher is
    reached through an alias. The residual is stated rather than left silent — such a name is
    trusted afterwards, and closing that needs the shadow set to record what an aliasing cmdlet
    binds, which is a reading no walk here performs.

    Three more writers of command identity stand in plain sight and are never excused: a
    location command whose literal path enters the `function:` or `alias:` drive, after which a
    bare item path names a command; a `New-PSDrive` whose literal provider is one of the two, after
    which a drive of any name addresses one; and a call reached through `$ExecutionContext` or
    `$PSCmdlet` with a literal path into either provider among its arguments, which writes it as an
    item cmdlet does. Measured on 5.1, each of them adds a function a later lookup lists, and
    `$ExecutionContext.InvokeProvider.Item.Set('function:Get-Command', ...)` takes `Get-Command`
    over. A `New-PSDrive` whose provider is computed is a binding nobody can read, and excused.
    """
    if role is WorldRole.MUTATION or role is WorldRole.NONE:
        return False
    if _installs_a_command_lookup_hook(node):
        return False
    if role is not WorldRole.IDENTITY:
        return True
    if isinstance(node, Ps1InvokeMember):
        return not _writes_identity_through_the_session(node)
    if not isinstance(node, Ps1CommandInvocation):
        return True
    command = normalize_command_name(resolve_command_name(node) or '')
    if command in _LOCATION_COMMANDS:
        return False
    if command == _NEW_DRIVE:
        return _drive_provider(node) is not _DriveProvider.IDENTITY
    if command not in _NAME_BINDING_COMMANDS:
        return True
    return _binds_what_the_walk_cannot_read(node)


def _binds_what_the_walk_cannot_read(cmd: Ps1CommandInvocation) -> bool:
    """
    Whether any argument of `cmd` that carries the binding hides what it holds.

    A parameter and the value written after it reach the tree as two arguments — a switch naming the
    parameter, then a positional holding the value — so the two are paired here. A value written
    after `-Name` or `-Value`, and a positional that follows no parameter at all, carry the binding;
    a value written after any other parameter steers it without saying what it is, and reading one
    as part of the binding lets a `-Scope 1` make a fully written-out rebinding look unreadable.
    """
    pending: str | None = None
    for argument in cmd.arguments:
        if not isinstance(argument, Ps1CommandArgument):
            if not _is_written_out(argument):
                return True
            continue
        if argument.kind is Ps1CommandArgumentKind.SWITCH:
            pending = argument.name
            continue
        if argument.kind is Ps1CommandArgumentKind.NAMED:
            carries = _carries_the_binding(argument.name)
        else:
            carries = pending is None or _carries_the_binding(pending)
        pending = None
        if carries and not _is_written_out(argument.value):
            return True
    return False


def _is_written_out(value) -> bool:
    """
    Whether `value` stands in the tree as something this walk reads whole: a static string, a
    scriptblock whose body is written out, a list of such values, or the absent value of a switch.
    Anything else — a variable, the result of a call — hides what the command holding it binds.
    """
    if value is None:
        return True
    value = unwrap_parens(value)
    if isinstance(value, Ps1ScriptBlock):
        return True
    if isinstance(value, Ps1ArrayLiteral):
        return all(_is_written_out(element) for element in value.elements)
    return string_value(value) is not None


def measure_world(root: Ps1Script, options: object | None = None) -> Ps1WorldMeasurement:
    """
    Walk the whole tree once, computing the world verdict and every position together: whether any
    node opens the type system (`_opens_type_system`) and whether any opens the command table
    (`_opens_command_namespace`) — the two independent axes the world carries apart — the set of
    command names the script redefines and the site of each redefinition, every opener node in
    walk order with the per-axis halves recorded beside the axis flags, and every command name a
    statically-spelled call may run — its resolved name and the implicit `Get-` retry, both the
    deny-list way. A single opener anywhere is global and retroactive, so it closes off the axis
    it opens. The walk cannot short-circuit on the first opener because the shadow set needs every
    redefinition, wherever it sits, and the floods need every position and every invoked name.

    An opener is yielded as the node itself, not its role. The class or enum definition among them
    opens the world at no position — the engine compiles it before the first statement runs — and is
    recognized by `build_world_reach`, which must fail closed on it.

    Under `refinery.lib.scripts.ps1.options.Ps1DeobfuscationOptions.trust_eval` an opener
    `_runs_unreadable_code` answers for is not recorded at all, so it neither opens the whole-run
    verdict nor floods a position. The shadow set is untouched by the option: every site in it is a
    redefinition this walk *did* read, so nothing about it rests on what unreadable code does. A
    table writer nobody can read is left out the same way, and one in plain sight is kept.
    """
    trusting = eval_is_trusted(options)
    type_system_closed = True
    command_table_closed = True
    closed_but_for_alias_bindings = True
    shadowed: set[str] = set()
    openers: list[Node] = []
    type_openers: list[Node] = []
    command_openers: list[Node] = []
    table_writers: list[Node] = []
    shadow_sites: list[Ps1ShadowSite] = []
    invoked: set[str] = set()
    for node in root.walk():
        resolved = None
        if isinstance(node, Ps1CommandInvocation):
            names = resolved_command_names(node)
            invoked.update(names)
            resolved = names[0] if names else None
        if isinstance(node, _LISTING_WRITER_NODES):
            written = _writes_the_listing(node, resolved)
            if written is _ListingWrite.PLAIN_SIGHT or (written is _ListingWrite.UNREADABLE and not trusting):
                table_writers.append(node)
        redefined = _identity_redefinitions(node)
        shadowed.update(record.name for record in redefined)
        shadow_sites.extend(Ps1ShadowSite(record.name, node) for record in redefined)
        role = _opens_world(node, redefined)
        if role is WorldRole.NONE or (trusting and _runs_unreadable_code(node, role)):
            continue
        openers.append(node)
        if _opens_type_system(role):
            type_system_closed = False
            type_openers.append(node)
        if _opens_command_namespace(node, role):
            command_table_closed = False
            command_openers.append(node)
        if not _opens_world_only_by_binding_an_alias(node):
            closed_but_for_alias_bindings = False
    world = Ps1TypeWorld(
        type_system_closed,
        frozenset(shadowed),
        closed_but_for_alias_bindings,
        command_table_closed,
    )
    return Ps1WorldMeasurement(
        world,
        tuple(openers),
        tuple(type_openers),
        tuple(command_openers),
        tuple(table_writers),
        tuple(shadow_sites),
        frozenset(invoked),
        root,
        tree_version(root),
    )


def names_taken_over(root: Node) -> frozenset[str]:
    """
    The command names the code under *root* redefines, as `measure_world` collects them into
    `Ps1TypeWorld.shadowed_names`. The whole-run set is the union of these over every node of the
    script, so a pass that puts code into the script widens the set it measured by the names of the
    code it put there, rather than measuring the whole script again.
    """
    return frozenset(record.name for node in root.walk() for record in _identity_redefinitions(node))


class Ps1TypeWorld:
    """
    The verdict of `build_closed_world`: whether the running script leaves the .NET type system and
    the command table intact. These are two independent axes with two independent openers — a
    `class` mutates the type system without binding a command name, a `Set-Alias` the reverse — so
    the world carries them apart, `type_system_closed` and `command_table_closed`, and the combined
    whole-run verdict `closed_for_the_whole_run` is their conjunction rather than a third stored
    flag that could drift from them. Callers read the axis they need: the call graph reads the
    command axis, the present-member purity gate reads the combined verdict. Alongside them sit the
    set of command names the script redefines (`command_shadowed`) and the one question asked of the
    verdict-and-set pair (`may_trust_command_name`). Held in a
    `refinery.lib.scripts.ps1.analysis.cache.Ps1ModelCache` slot and passed to the effect layer.

    A world nothing was measured over is spelled `Ps1TypeWorld(False, frozenset())` — open on both
    axes, trusting no name — rather than by an absent object, so that "we did not look" and "we
    looked and it is open" cannot become two verdicts a caller distinguishes.
    """

    def __init__(
        self,
        type_system_closed: bool,
        shadowed: frozenset[str],
        closed_but_for_alias_bindings: bool | None = None,
        command_table_closed: bool | None = None,
    ):
        """
        A `command_table_closed` left unstated takes the value of `type_system_closed`, the answer
        for a world with no opener at all and the conservative one for a world stated by a single
        closed/open verdict — a hand-built world that does not distinguish the axes. A
        `closed_but_for_alias_bindings` left unstated takes the whole-run verdict once both axes are
        settled, so it never reads closed beside a command axis opened for some other reason.
        """
        self._type_system_closed = type_system_closed
        self._command_table_closed = (
            type_system_closed if command_table_closed is None else command_table_closed)
        self._closed_but_for_alias_bindings = (
            (self._type_system_closed and self._command_table_closed)
            if closed_but_for_alias_bindings is None else closed_but_for_alias_bindings)
        self._shadowed = shadowed

    @property
    def closed_but_for_alias_bindings(self) -> bool:
        """
        Whether the only thing keeping this world open is that the script binds aliases — so that a
        pass which deleted every `Set-Alias` would leave it closed.

        A pass cannot work this out from `closed_for_the_whole_run` and its own list of what it is
        about to remove, because a verdict of *open* names no reason: it would have to re-walk the
        tree for every other way the world opens, which is the whole of this model restated in a
        transform.
        Asking here instead is one walk, and the two answers cannot disagree about what an opener is.

        Only `Set-Alias` is set aside, not every command that redefines identity. `New-Alias` throws
        on a name that is already bound, `Import-Alias` reads a file this analysis cannot see, and a
        provider path such as `Set-Item alias:x` is not a binding this model reads at all — none of
        them is something a caller is in a position to delete, so a script containing one is one
        whose world stays open however many `Set-Alias` statements go.
        """
        return self._closed_but_for_alias_bindings

    @property
    def type_system_closed(self) -> bool:
        """
        Whether nothing the script runs leaves the .NET type system in a state reflection no longer
        describes: the type-system half of the world. A pure command-table opener — a `Set-Alias`,
        an `Import-Alias`, a `function:`/`alias:` binding — leaves this closed while opening
        `command_table_closed`, the mirror of a `class` opening this one alone. See
        `_opens_type_system`.
        """
        return self._type_system_closed

    @property
    def closed_for_the_whole_run(self) -> bool:
        """
        Whether the world is closed on *both* axes *anywhere* the script runs: no node opens the
        type system and none opens the command table, so a present-member grant holds everywhere.
        This is the whole-script verdict, position free by construction — a question about the run
        entire, not about one read within it. It is the conjunction of the two axes, not a stored
        flag: a world open on either axis is not closed for the whole run.

        The flow-sensitive successor to this — whether the world is closed at one particular read,
        which depends on where that read sits relative to the leaks that reach it — is not a fact
        about this value object. It needs the control-flow graph, so it lives in
        `refinery.lib.scripts.ps1.analysis.worldflow.Ps1WorldReach`, layered on this the way
        `refinery.lib.scripts.ps1.analysis.commands.Ps1CommandModel` is layered on `shadowed_names`.
        A verdict of closed here means that model grants at every position; only when this is open
        does the position start to matter.
        """
        return self._type_system_closed and self._command_table_closed

    @property
    def command_table_closed(self) -> bool:
        """
        Whether nothing the script runs can leave a bareword naming a command this tree never
        spells: the command-table half of the world, read by
        `refinery.lib.scripts.ps1.analysis.callgraph` where `closed_for_the_whole_run` is the wider
        type-system-and-command verdict the member-trust gate reads.

        A pure type-system mutation — a `class`, `Add-Type`, `Update-TypeData`, `Add-Member`, a
        type-accelerator remap, a PSObject member mutation — opens `closed_for_the_whole_run` but
        not this: it changes what a *type* name denotes, never what a *command* name runs. So
        `closed_for_the_whole_run` implies this, and the converse fails for exactly those mutations.
        See `_opens_command_namespace` for what does open it.
        """
        return self._command_table_closed

    def command_shadowed(self, name: str) -> bool:
        """
        Whether `name` is a command the script redefines with a script-local `function`/`filter`
        or a `function:`/`alias:`-scope assignment, so the collected metadata no longer describes
        what the name runs. The analysis must not trust such a name for typing or purity. The set is
        whole-script and conservative — an inner-scope redefinition distrusts the name everywhere,
        which only keeps more — mirroring `closed_for_the_whole_run`'s whole-script granularity.

        The query is normalized the way the set was built, so the spelling a caller happens to hold
        cannot answer `False` for a name the walk recorded under its canonical key.
        """
        return normalize_command_name(name) in self._shadowed

    def may_trust_command_name(self, name: str) -> bool:
        """
        Whether the collected metadata still describes what the command `name` runs, so a site may
        act on the name — for typing or for purity. Two things stop it describing it, and both are
        this model's to answer: the script redefines the name where the walk can classify the
        redefinition, or the world is open anywhere the run reaches, in which case a dot-sourced
        file, an imported module, an `iex`, an item cmdlet writing the `function:` provider or an
        opaque dispatch can bind *any* name to code this tree does not contain. Reading the shadow
        set alone would trust every name in exactly the scripts able to rebind them, and that set
        holds only the two spellings the classifier sees.

        This is the whole-run verdict, position free by construction. Whether the name may be
        trusted at *one particular node* — which depends on where that node sits relative to the
        openers and to the redefinitions of this very name — is
        `refinery.lib.scripts.ps1.analysis.worldflow.Ps1WorldReach.may_trust_command_name_at`,
        layered on this verdict the way `closed_at` is layered on `closed_for_the_whole_run`. A
        verdict of trusted here means that model grants at every position; only when this refuses
        does the position start to matter. That short-circuit is the whole of what reads this in
        the package today — every pass asks the positional query — and it is why the verdict stays
        here rather than moving into the layer above it: the wider question is answered by
        narrowing this one, so this one has to exist first.

        Named for the question a caller actually has rather than for the shadow set, because the
        answer is wider than the set: a reader who takes this for "is it redefined?" and narrows it
        back to that would reopen a hole that deletes code, and no `_grant` sits in the path to
        catch it.

        The verdict read is the combined `closed_for_the_whole_run`, which a pure type-system
        mutation opens. That is safe over-refusal, not a requirement: a `class` or `Add-Type` cannot
        change what a *command* name runs, so this could read `command_table_closed` and trust the
        name over such a mutation. Tightening it that way is a separate increment, since it would
        move member-grant behaviour on every script that mutates a type beside a trusted command.
        """
        return self.closed_for_the_whole_run and not self.command_shadowed(name)

    def runs_the_command_it_names(self, name: str) -> bool:
        """
        Whether the command `name` runs the command it names wherever the script calls it: the
        command table is closed for the whole run and the script does not take the name over. This
        is the command half of `may_trust_command_name` alone. A `class` or an `Add-Type` changes
        what a *type* name denotes and never what a command name runs, so a caller asking only which
        command a name runs reads this rather than refusing over a mutation that cannot answer it.
        """
        return self.command_table_closed and not self.command_shadowed(name)

    @property
    def shadowed_names(self) -> frozenset[str]:
        """
        Every command name the script redefines, keyed through
        `refinery.lib.scripts.ps1.ast.normalize_command_name`. Exposed so a transform that must not
        rewrite a name the script has taken over reads the one set the whole-tree walk built,
        instead of keeping a narrower private one that sees only `function` definitions.
        """
        return self._shadowed


def build_closed_world(root: Ps1Script) -> Ps1TypeWorld:
    """
    The whole-run verdict alone, for a caller that wants the leaf value without a cache and not the
    opener positions `refinery.lib.scripts.ps1.analysis.worldflow.build_world_reach` floods from —
    the tests that assert the verdict. A projection of `measure_world`, so a verdict read this way
    and one the flow gate floods from are never two different answers. The cache reaches that same
    projection through `refinery.lib.scripts.ps1.analysis.cache.Ps1ModelCache.world_measurement`,
    not through here.
    """
    return measure_world(root).world


def runs_code_supplied_as_data(measurement: Ps1WorldMeasurement) -> bool:
    """
    Whether any opener the measurement recorded runs code this analysis cannot read — see
    `runs_code_it_cannot_read` — the ones that can write script state out of data the tree does not
    contain. A driver asked to read a name no binding claims may answer `$null` only where this
    says no such site exists, because an `Invoke-Expression` payload writing that name is state no
    collection in the tree sees. The openers the measurement recorded are the ones the run's
    options leave standing.
    """
    return any(runs_code_it_cannot_read(node) for node in measurement.openers)


def runs_code_it_cannot_read(node: Node) -> bool:
    """
    Whether *node* runs code this analysis cannot read, in whatever scope it runs it: the
    `WorldRole.LEAK` and `WorldRole.UNKNOWN` openers — a block made or run from a string, code a
    command runs out of data, a dispatch whose target the source does not spell. Asked of the node
    alone, whatever the options of a run excuse.
    """
    return _opens_world(node, _identity_redefinitions(node)) in (WorldRole.LEAK, WorldRole.UNKNOWN)


def _opens_world_only_by_binding_an_alias(node) -> bool:
    """
    Whether the sole reason `node` opens the world is that it is a `Set-Alias` — see
    `Ps1TypeWorld.closed_but_for_alias_bindings`. Every other reason the same node might open it is
    excluded here rather than assumed away, because a `Set-Alias` that also dispatches opaquely or
    addresses a provider path is still each of those things. The flow gate asks a wider question
    of the same node, `opens_command_table_only_by_binding`, and that one says why the two differ.
    """
    if not isinstance(node, Ps1CommandInvocation):
        return False
    if is_opaque_dispatch(node) or runs_another_script_file(node):
        return False
    if touches_identity_provider(node):
        return False
    return resolve_command_name(node) in _ALIAS_BINDING_COMMANDS


def opens_command_table_only_by_binding(node) -> str | None:
    """
    The command name `node` takes over when binding that one name is the whole of what it does to
    the world — read the way `refinery.lib.scripts.ps1.ast.resolve_command_spelling` reads a name —
    or `None` when `node` opens the world in any other way. Such an opener runs nothing and rebinds
    nothing but the name it spells, so where the tree invokes that name nowhere it poisons no
    position: `refinery.lib.scripts.ps1.analysis.worldflow.build_world_reach` leaves it out of the
    flood on exactly that condition, and floods from one whose name is invoked, because the call
    may run a leak this model does not resolve. The node stays an opener of the whole-run verdict
    either way, so the command axis reads open to the call graph however inert the binding is.
    Resolving the target instead, to let an invoked alias of a harmless command go the same way,
    would be a second reading of the alias table beside the command model's, and the table is read
    once.

    `refinery.lib.scripts.ps1.analysis.aliasdef.extract_alias_definition` reading the node is what
    makes it a binding and nothing else: an opaque dispatch, a script file and a provider path each
    resolve to something the reader does not accept. Its `refuse` is the one further gate. A
    binding it could not account for — an unrecognized parameter, a target that is not written out
    — is certain about neither half, and an opaque target in particular is the binding
    `refinery.lib.scripts.ps1.options.Ps1DeobfuscationOptions.trust_eval` exists to excuse, so
    accepting it here would remove under the suspecting model what only the trusting one may. The
    target's shape is otherwise not read: a wildcard or unresolvable target binds the name all the
    same, and which name is bound is the only thing the flood asks.

    The name is resolved the deny-list way on both sides of the comparison, because a match
    *withholds* the skip: `Set-Alias Get-ChildItem iex` beside a call spelled `gci` must match, as
    must `Set-Alias gci Foo` beside one spelled `gci`. A scope qualifier is stripped although the
    alias table keeps it — measured on 5.1, `Set-Alias global:x` binds a command that only the
    spelling `global:x` runs — since that spelling resolves to the same bare name, and a bare name
    matches more calls, never fewer.

    Held apart from `_opens_world_only_by_binding_an_alias`, which answers whether a pass could
    *delete* every binding and leave the world closed — a question only a `Set-Alias` qualifies
    for, since a `New-Alias` throws on a bound name and cannot be taken out. A `New-Alias` that
    throws still binds no other name, so it is as inert to the flood as any.

    What the flood cannot see stays with the option that hides it: under `trust_eval` an opaque
    `iex $v` is excused, so a name reached only through its payload is neither invoked in the tree
    nor guarded by a poisoning opener. That is the documented cost of the option and not a new one
    — it removes the same junk below a bare `iex $v` with no alias beside it — and under the
    suspecting model every path to a name the tree does not spell is itself an opener that floods.
    """
    if not isinstance(node, Ps1CommandInvocation):
        return None
    alias = extract_alias_definition(node)
    if alias is None or alias.refuse:
        return None
    return resolve_command_spelling(alias.name)


class _IdentityBody(enum.Enum):
    """
    What a command redefinition binds the name to, which is what decides whether the redefinition
    also opens the type world. An enum rather than a boolean because the two ways of *not* being a
    visible block are unrelated — one hides a body inside a value, the other names another command
    entirely — and collapsing them would make the world rule read as if it had one reason.
    """
    #: A scriptblock literal standing in the tree, so the whole-tree walk reads its statements and
    #: catches a mutation inside it by presence. The only kind that leaves the world closed.
    VISIBLE_BLOCK = enum.auto()
    #: A value the walk cannot see through — a variable, a call's result, or a compound assignment
    #: folding in whatever the name held before.
    OPAQUE_VALUE = enum.auto()
    #: Another command, named rather than defined. Its body is not in this script at all.
    EXTERNAL_COMMAND = enum.auto()


class _IdentityRedefinition(NamedTuple):
    name: str
    body: _IdentityBody


def _identity_redefinitions(node) -> tuple[_IdentityRedefinition, ...]:
    """
    The command names `node` redefines, each normalized to the key a call resolves under and paired
    with what it binds, or an empty tuple. A `function`/`filter` definition names one command
    directly; an assignment into the `function:`/`alias:` variable namespace names one per slot it
    writes, so the multi-assignment `${function:Get-Date}, $y = { ... }, 2` records `get-date` where
    matching one target shape against one variable would miss it; an item cmdlet writing a
    `function:`/`alias:` provider path names the item that path addresses; a `workflow`/`configuration`
    statement names the command its first argument spells.

    Normalizing is what makes the name usable: `function global:Get-Date` defines exactly what a
    later unqualified `Get-Date` runs, and a shadow set holding the qualified spelling answers `False`
    to every consumer that asks about the unqualified one.

    Only a plain `=` onto a single target reports `VISIBLE_BLOCK`. A multi-assignment could be
    paired up with the values on its right, but the target list drops non-variable slots, so the
    position a variable came from is already lost — and the shape is rare enough that reading
    every slot of one as opaque costs nothing.
    """
    if isinstance(node, Ps1FunctionDefinition):
        return tuple(
            _IdentityRedefinition(normalize_command_name(name), _IdentityBody.VISIBLE_BLOCK)
            for name in (node.name, *declared_command_aliases(node))
        )
    if isinstance(node, Ps1CommandInvocation):
        keyword = _command_definition_keyword_redefinition(node)
        return (keyword,) if keyword is not None else _provider_path_redefinitions(node)
    if not isinstance(node, Ps1AssignmentExpression):
        return ()
    targets = assignment_target_variables(node.target)
    single = len(targets) == 1 and not isinstance(
        unwrap_assignment_target(node.target), Ps1ArrayLiteral)
    return tuple(
        _IdentityRedefinition(
            normalize_command_name(variable.name),
            _assigned_identity_body(node, variable, single),
        )
        for variable in targets
        if variable.scope in _IDENTITY_SCOPES
    )


def _assigned_identity_body(
    node: Ps1AssignmentExpression, variable: Ps1Variable, single: bool,
) -> _IdentityBody:
    """
    What an identity-scope assignment binds its name to. The `alias:` namespace always names another
    command; the `function:` namespace binds a scriptblock, which is readable only when written out
    as a literal and this assignment plainly rebinds one target.
    """
    if variable.scope is Ps1ScopeModifier.ALIAS:
        return _IdentityBody.EXTERNAL_COMMAND
    if not single or node.operator != '=' or node.value is None:
        return _IdentityBody.OPAQUE_VALUE
    if isinstance(unwrap_parens(node.value), Ps1ScriptBlock):
        return _IdentityBody.VISIBLE_BLOCK
    return _IdentityBody.OPAQUE_VALUE


def _provider_path_redefinitions(cmd: Ps1CommandInvocation) -> tuple[_IdentityRedefinition, ...]:
    """
    The command names an item cmdlet takes over by writing a `function:`/`alias:` provider path —
    `Set-Item function:ForEach-Object { ... }` rebinds `ForEach-Object` exactly as
    `function ForEach-Object { ... }` does, but through a path this reads out of the argument rather
    than off the statement keyword. Only the item cmdlets are read this way: `Get-ChildItem alias:`
    and `Test-Path 'function:x'` name the same provider and bind nothing, so a command outside
    `_ITEM_CMDLETS` yields no name however it spells a provider.

    The bound body is `OPAQUE_VALUE`: what a path write installs is not a scriptblock standing where
    the name is declared, and the world opens on the command through `_command_opens_world` as it
    always has. A computed path (`Set-Item $p { ... }`) spells no name here; it leaves the world
    closed, since `touches_identity_provider` cannot read `$p` either, and catching that shape is
    the `may_touch_identity_provider` residual the command model carries, not this walk.

    A name an item cmdlet binds outside a provider-path string is not read: a `-Name`/`-NewName`
    operand, a positional new-name (`Rename-Item function:t X`), an array element
    (`Set-Item a,b { ... }`), or a path behind a `/` this does not canonicalize. A pipeline over
    such a rebound iterator still folds. Measured on 5.1 and pinned in `test_aliases.py`; closing
    it is the extraction-completeness increment.
    """
    if normalize_command_name(resolve_command_name(cmd) or '') not in _ITEM_CMDLETS:
        return ()
    redefinitions: list[_IdentityRedefinition] = []
    for argument in cmd.arguments:
        value = argument.value if isinstance(argument, Ps1CommandArgument) else argument
        text = string_value(value)
        if text is None:
            continue
        item = _identity_provider_item_name(text)
        if item is not None:
            redefinitions.append(_IdentityRedefinition(
                normalize_command_name(item), _IdentityBody.OPAQUE_VALUE))
    return tuple(redefinitions)


def _identity_provider_item_name(path: str) -> str | None:
    """
    The command name a `function:`/`alias:` provider path addresses — `ForEach-Object` for
    `function:ForEach-Object`, `x` for `Alias:\\x`, `Get-Date` for
    `Microsoft.PowerShell.Core\\Function::Get-Date` — or `None` for a path naming no identity
    provider or no item under one. The drive is read in both spellings `touches_identity_provider`
    reads it, and the item is what follows the provider's colon, cleared of the `:` a qualified path
    doubles and the `\\` a drive-rooted one leads with.
    """
    for spelling in (path, path.rpartition('\\')[2]):
        drive, separator, item = spelling.partition(':')
        if separator and drive.lower() in _IDENTITY_PROVIDERS:
            item = item.lstrip('\\:')
            if item:
                return item
    return None


def command_definition_keyword_binding(
    cmd: Ps1CommandInvocation,
) -> tuple[str, Ps1ScriptBlock] | None:
    """
    The command a `workflow`/`configuration` statement defines and the scriptblock body it binds to
    that name, or `None` when `cmd` is not one. The defined name is the statement's first positional
    argument and the body is a scriptblock standing among the arguments; a form carrying no
    scriptblock defines nothing and is left alone, and one whose name is not a static literal names no
    command this can read. It is the one recognizer of these keywords, shared with
    `refinery.lib.scripts.ps1.analysis.callgraph` so that the shadow set and the call graph cannot
    disagree on what a `workflow` defines.
    """
    if resolve_command_name(cmd) not in _COMMAND_DEFINITION_KEYWORDS:
        return None
    positionals = [
        argument.value
        for argument in cmd.arguments
        if isinstance(argument, Ps1CommandArgument)
        and argument.kind is Ps1CommandArgumentKind.POSITIONAL
    ]
    body = next((value for value in positionals if isinstance(value, Ps1ScriptBlock)), None)
    if body is None:
        return None
    name = string_value(positionals[0]) if positionals else None
    if name is None:
        return None
    return normalize_command_name(name), body


def _command_definition_keyword_redefinition(
    cmd: Ps1CommandInvocation,
) -> _IdentityRedefinition | None:
    """
    The identity redefinition a `workflow`/`configuration` statement performs, or `None` when `cmd`
    is not one. The body is a `VISIBLE_BLOCK` for the same reason `function NAME { ... }` is — it
    stands in the tree, so a mutation inside it is caught by presence and the redefinition leaves the
    world closed.
    """
    binding = command_definition_keyword_binding(cmd)
    if binding is None:
        return None
    name, _ = binding
    return _IdentityRedefinition(name, _IdentityBody.VISIBLE_BLOCK)


def _opens_world(node, redefined: tuple[_IdentityRedefinition, ...]) -> WorldRole:
    """
    The role by which `node` leaves the type system or the command table in a state the collected
    metadata no longer describes, or `WorldRole.NONE` for a node that leaves both as it found them.
    `redefined` is the identity classification of the same node, so an assignment into the identity
    namespaces is recognized once, not by two functions that can drift apart.

    The role rather than a boolean, because `measure_world` has a caller that acts differently on
    each: `refinery.lib.scripts.ps1.options.Ps1DeobfuscationOptions.trust_eval` excuses an opener
    that runs code nobody can read and never one that mutates the world in plain sight.

    A redefinition binding a visible scriptblock does *not* open the world. Its body stands in the
    tree, so a mutation inside it is caught by presence like any other statement, and the same
    construct spelled `function X { }` has always left the world closed. Opening on it would kill
    every member grant in the script over a name the shadow set already distrusts.

    A `class` or `enum` definition does open it, for the reason `Add-Type` does: it puts a type into
    the session under a name the collected metadata never described, and a name it *did* describe is
    exactly the interesting case — `class Math { static [int] Abs([int]$x) { <payload> } }` makes
    `[Math]::Abs(1)` run that body while `resolve_type` still vouches for `System.Math`. The
    definition standing in the tree does not help, because the grant is keyed on the type name
    rather than on the presence of a body.
    """
    if isinstance(node, (Ps1ClassDefinition, Ps1EnumDefinition)):
        return WorldRole.MUTATION
    if isinstance(node, Ps1CommandInvocation):
        return _command_opens_world(node)
    if isinstance(node, Ps1InvokeMember):
        if (
            _is_type_accelerator_mutation(node)
            or _is_psobject_member_mutation(node)
            or _loads_an_assembly(node)
        ):
            return WorldRole.MUTATION
        if (
            may_create_a_scriptblock(node)
            or is_scriptblock_invoke(node)
            or is_execution_context_invoke(node)
        ):
            return WorldRole.LEAK
        if _installs_a_command_lookup_hook(node):
            return WorldRole.IDENTITY
        if _writes_identity_through_the_session(node):
            return WorldRole.IDENTITY
        return WorldRole.NONE
    if isinstance(node, Ps1AssignmentExpression):
        if _installs_a_command_lookup_hook(node):
            return WorldRole.IDENTITY
        if any(record.body is not _IdentityBody.VISIBLE_BLOCK for record in redefined):
            return WorldRole.IDENTITY
        return WorldRole.NONE
    return WorldRole.NONE


#: The hooks of the engine's command lookup, lowercased. A block stored in one runs whenever a name
#: is looked up, before the table is read or after it misses, and may hand back any command for any
#: name: measured on 5.1, a `PreCommandLookupAction` that answers `Get-Random` with a block that
#: throws makes every later `Get-Random` throw.
_COMMAND_LOOKUP_HOOKS = frozenset({
    'commandnotfoundaction',
    'postcommandlookupaction',
    'precommandlookupaction',
})


def _installs_a_command_lookup_hook(node: Node) -> bool:
    """
    Whether *node* may store a block in a hook of the command lookup, by assignment or through the
    setter, on whatever object it is reached through: after that no command name is sure to run what
    the metadata says, and the block that decides it is in plain sight. A member name this cannot
    read may name a hook, so an assignment to one is read as storing one, and so is a call of one
    with the single argument a setter takes, unless the member is reached on a type literal whose
    static surface carries no hook.
    """
    if isinstance(node, Ps1AssignmentExpression):
        target = node.target
        if not isinstance(target, Ps1MemberAccess):
            return False
        member = get_member_name(target.member)
        if member is None:
            return _may_reach_a_hook(target)
        return member.lower() in _COMMAND_LOOKUP_HOOKS
    if isinstance(node, Ps1InvokeMember):
        member = get_member_name(node.member)
        if member is None:
            return len(node.arguments) == 1 and _may_reach_a_hook(node)
        member = member.lower()
        return member.startswith('set_') and member[4:] in _COMMAND_LOOKUP_HOOKS
    return False


def _may_reach_a_hook(node: Ps1MemberAccess | Ps1InvokeMember) -> bool:
    """
    Whether a member of *node*'s receiver whose name cannot be read may be a hook of the command
    lookup. A type literal reaches only the static members of its type, so it reaches a hook only
    where the collected type carries a static hook property it can write; any other receiver, and a
    type that is not collected, may reach one.
    """
    receiver = node.object
    if node.access is not Ps1AccessKind.STATIC or not isinstance(receiver, Ps1TypeExpression):
        return True
    members = type_members(receiver.name)
    if members is None:
        return True
    return any(
        name.lower() in _COMMAND_LOOKUP_HOOKS
        and record.get('static')
        and record.get('writable')
        for name, record in members.items()
    )


def _command_opens_world(cmd: Ps1CommandInvocation) -> WorldRole:
    """
    The deny-list is read before the opaque-file test, so that a command the tables name keeps the
    role they give it however it is invoked. Both spellings open the world either way, but the role
    is what decides whether `_runs_unreadable_code` may excuse the node, and a dot-invoked
    `Add-Type` mutates the type system in plain sight rather than running a file nobody can read.
    """
    if is_opaque_dispatch(cmd):
        return WorldRole.UNKNOWN
    if _loaded_by_using(cmd) is not None:
        return WorldRole.MUTATION
    name = resolve_command_name(cmd)
    if name is not None and (role := command_role(name)) is not WorldRole.NONE:
        return role
    if runs_another_script_file(cmd):
        return WorldRole.LEAK
    if name is None:
        return WorldRole.NONE
    if touches_identity_provider(cmd):
        return WorldRole.IDENTITY
    if normalize_command_name(name) == _NEW_DRIVE and _drive_provider(cmd) is not _DriveProvider.OTHER:
        return WorldRole.IDENTITY
    return WorldRole.NONE


def runs_another_script_file(cmd: Ps1CommandInvocation) -> bool:
    """
    Whether `cmd` runs a `.ps1` file that is not part of this tree, so the analysis cannot see what
    it defines or mutates. Dot-sourcing is the spelling that matters most — it runs the file's
    definitions into the current scope — but the operator is not what makes the file opaque: a
    `& '.\\stage2.ps1'` or a bareword `stage2.ps1` runs the same code, and the Extended Type System
    and accelerator mutations it may perform are runspace-global rather than scope-local, so the
    child scope a call operator opens does not contain them.

    A dot-sourced inline block (`.{ ... }`) runs only its visible body, which the walk covers, and
    `. $x` is already opaque dispatch.
    """
    name = command_name_literal(cmd)
    if name is None:
        return False
    return (
        cmd.invocation_operator == '.'
        or name.value.lower().endswith(_SCRIPT_FILE_SUFFIX)
    )


def touches_identity_provider(cmd: Ps1CommandInvocation) -> bool:
    """
    Whether any argument is a literal path into the `alias:` or `function:` provider, the vector
    that escapes a name-keyed deny-list because `Set-Item alias:x Update-TypeData` mutates identity
    without `Set-Item` being an aliasing cmdlet. Recognized by the provider the path names, not by
    resolving the aliased target, so an obfuscated or dynamic target cannot slip through.

    The provider is read both as written and after the module qualifier `resolve_command_name`
    strips from a command name, because a path addresses the identical namespace through either
    and the separator between them is the same character:
    `Microsoft.PowerShell.Core\\Function::Get-Date` is what `function:Get-Date` is short for and is
    only found after the strip, while `Alias:\\x` — which is what `Get-ChildItem Alias:` completes
    to, and what a provider path most often looks like — is only found before it. Reading either
    spelling alone leaves the other looking like an ordinary file path, which is the direction a
    deny-list must never fail in.

    **The colon is what makes it a path.** A drive qualifier is a name followed by `:`, so a bare
    `alias` is an ordinary word and `Write-Output 'alias'` addresses nothing. Reading the part before
    the separator without checking that there was one answers `True` for every argument that happens
    to spell a provider's name, which opened the world over a string.
    """
    for arg in cmd.arguments:
        value = arg.value if isinstance(arg, Ps1CommandArgument) else arg
        text = string_value(value)
        if text is not None and _names_an_identity_path(text):
            return True
    return False


def runs_code_in_the_calling_scope(cmd: Ps1CommandInvocation, resolved: str | None) -> bool:
    """
    Whether `cmd` runs code this analysis cannot read *in the scope it is written in*, so a command
    table that code writes is this script's own. `resolved` is the command name after the caller has
    followed the script's own aliases, since `Set-Alias e iex` puts one behind any spelling.

    `WorldRole.LEAK` is not this question, and the difference is the scope rather than the leak.
    `Invoke-Expression` and dot-sourcing run their code where they stand — measured on 5.1,
    `Invoke-Expression 'Set-Alias zzq Get-Date'` leaves `zzq` bound to `Get-Date` afterwards — so
    what they run may rebind any name. `Start-Job` and `Start-ThreadJob` run in another runspace,
    `Invoke-Command` opens a child scope unless it is told `-NoNewScope`, and a script file invoked
    with `&` or as a bareword gets a child scope too: a binding any of them performs is gone before
    the next statement here.

    The dot-source test is the operator rather than the file, which is the opposite of
    `runs_another_script_file`'s reason for existing: there the file is opaque however it is called,
    here the operator is what decides whose tables the file writes. An inline `.{ ... }` is excluded
    with the same test that excludes it there — its body stands in the tree, so whatever it binds is
    read like any other statement.
    """
    if command_name_literal(cmd) is not None and cmd.invocation_operator == '.':
        return True
    if resolved is None:
        return False
    name = normalize_command_name(resolved.rpartition('\\')[2])
    if name in _CALLER_SCOPE_LEAKS:
        return True
    return name == 'invoke-command' and switch_setting(cmd, 'nonewscope') is not False


def may_touch_identity_provider(cmd: Ps1CommandInvocation) -> bool:
    """
    Whether `cmd` may address the `alias:` or `function:` provider — `touches_identity_provider`
    widened to the item cmdlets carrying a path this cannot read.

    `Set-Item $p Write-Host` addresses whatever `$p` spells, and a script that computes the drive
    qualifier (`('Ali' + 'as:') + $n`) addresses it through a spelling no literal reading finds. The
    item cmdlets are named because the provider path is what they take: widening every command this
    way would say that any call with a variable argument may rebind a name.

    Held apart from `touches_identity_provider` rather than replacing it, because the two answer
    different questions and pay differently for being wrong. Opening the *type world* on this would
    cost every member-read grant in a script that merely deletes a file by variable, and the
    mutation deny-list this belongs to is documented as carrying a computed-path residual. Refusing
    an *alias resolution* on it costs only the names that script also binds, which is the claim
    `refinery.lib.scripts.ps1.analysis.commands` is making complete.
    """
    if touches_identity_provider(cmd):
        return True
    if normalize_command_name(resolve_command_name(cmd) or '') not in _ITEM_CMDLETS:
        return False
    return any(
        string_value(arg.value if isinstance(arg, Ps1CommandArgument) else arg) is None
        for arg in cmd.arguments
    )


def _names_an_identity_path(text: str) -> bool:
    """
    Whether *text* is a path into the `alias:` or `function:` provider, read in both spellings
    `touches_identity_provider` reads.
    """
    for spelling in (text, text.rpartition('\\')[2]):
        drive, separator, _ = spelling.partition(':')
        if separator and drive.lower() in _IDENTITY_PROVIDERS:
            return True
    return False


def _environment_item(text: str) -> str | None:
    """
    The item *text* addresses on the environment drive — the empty string for the drive itself — or
    `None` where it is a path into no environment drive. Read in both spellings
    `touches_identity_provider` reads, so `Microsoft.PowerShell.Core\\Environment::PATHEXT` is
    found as well as `Env:\\PATHEXT`.
    """
    for spelling in (text, text.rpartition('\\')[2]):
        drive, separator, item = spelling.partition(':')
        if separator and drive.lower() in _ENVIRONMENT_PROVIDERS:
            return item.lstrip('\\/:')
    return None


def _stores_a_listing_environment_name(text: str) -> bool:
    """
    Whether a write of the path *text* may store one of the environment variables a listing of the
    command table reads: the drive itself, a name of them, or a pattern one of them matches.
    """
    item = _environment_item(text)
    if item is None:
        return False
    if not item:
        return True
    regex = wildcard_regex(item)
    return regex is None or any(regex.match(name) for name in LISTING_ENVIRONMENT_NAMES)


class _DriveProvider(enum.Enum):
    """
    What a `New-PSDrive` adds a drive over, as far as the command table is concerned.
    """
    #: The `Alias` or `Function` provider, written out.
    IDENTITY = enum.auto()
    #: The `Environment` provider, written out.
    ENVIRONMENT = enum.auto()
    #: Any other provider written out, or none at all.
    OTHER = enum.auto()
    #: A provider nobody can read.
    UNREADABLE = enum.auto()


def _drive_provider(cmd: Ps1CommandInvocation) -> _DriveProvider:
    """
    The provider the `New-PSDrive` *cmd* adds a drive over: the value of `-PSProvider`, or the free
    argument at its position, the second where `-Name` is not bound by name. A provider name is
    read after its module qualifier, so `Microsoft.PowerShell.Core\\Function` is the `Function`
    provider; measured on 5.1, every spelling adds a drive a later `Set-Item` writes functions
    through.
    """
    for argument in cmd.arguments:
        if not isinstance(argument, Ps1CommandArgument):
            return _DriveProvider.UNREADABLE
        if isinstance(argument.value, Ps1Variable) and argument.value.splatted:
            return _DriveProvider.UNREADABLE
    provider = bound_argument_value(cmd, 'psprovider')
    if provider is None:
        positionals = free_positional_values(cmd, _NEW_DRIVE)
        index = 0 if bound_argument_value(cmd, 'name') is not None else 1
        provider = positionals[index] if len(positionals) > index else None
    if provider is None:
        return _DriveProvider.OTHER
    text = string_value(provider)
    if text is None:
        return _DriveProvider.UNREADABLE
    name = text.rpartition('\\')[2].lower()
    if name in _IDENTITY_PROVIDERS:
        return _DriveProvider.IDENTITY
    if name in _ENVIRONMENT_PROVIDERS:
        return _DriveProvider.ENVIRONMENT
    return _DriveProvider.OTHER


def _session_holder_root(node: Node) -> Ps1Variable | None:
    """
    The `$ExecutionContext` or `$PSCmdlet` a member chain ending in *node* is read off, or `None`.
    """
    cursor = node
    while isinstance(cursor, (Ps1MemberAccess, Ps1InvokeMember)):
        cursor = cursor.object
    if _is_a_session_holder(cursor):
        return cursor
    return None


def _is_a_session_holder(node: Node | None) -> TypeGuard[Ps1Variable]:
    return (
        isinstance(node, Ps1Variable)
        and node.scope in _VARIABLE_SCOPES
        and node.name.lower() in _SESSION_HOLDERS
    )


#: The qualifiers under which a variable reference reads a variable rather than an item of another
#: provider: `$variable:ExecutionContext` is the variable `$ExecutionContext` read off its drive.
_VARIABLE_SCOPES = frozenset({
    Ps1ScopeModifier.GLOBAL,
    Ps1ScopeModifier.LOCAL,
    Ps1ScopeModifier.NONE,
    Ps1ScopeModifier.PRIVATE,
    Ps1ScopeModifier.SCRIPT,
    Ps1ScopeModifier.VARIABLE,
})


def _writes_identity_through_the_session(call: Ps1InvokeMember) -> bool:
    """
    Whether *call* is reached through the script's session state and hands it a literal path into
    the `alias:` or `function:` provider: `InvokeProvider.Item.Set('function:x', ...)`,
    `SessionState.PSVariable.Set('function:x', ...)` and `SessionState.Path.SetLocation('function:')`
    each write command identity in plain sight. The command lookups of `InvokeCommand` read the
    table and are not among them.
    """
    root = _session_holder_root(call)
    if root is None:
        return False
    first = root.parent
    if isinstance(first, (Ps1MemberAccess, Ps1InvokeMember)) and first.object is root:
        member = get_member_name(first.member)
        if member is not None and member.lower() == 'invokecommand':
            return False
    return any(
        (text := string_value(argument)) is not None and _names_an_identity_path(text)
        for argument in call.arguments
    )


class _ListingWrite(enum.Enum):
    """
    Whether a node may change what a lookup of the command table lists without opening either axis
    of the world, and whether it does so in plain sight.
    """
    NONE = enum.auto()
    PLAIN_SIGHT = enum.auto()
    UNREADABLE = enum.auto()


#: The nodes `_writes_the_listing` may find a write of the listing in.
_LISTING_WRITER_NODES = (
    Ps1AssignmentExpression,
    Ps1CommandInvocation,
    Ps1InvokeMember,
    Ps1Variable,
)


def _writes_the_listing(node: Node, resolved: str | None = None) -> _ListingWrite:
    """
    Whether *node* may change what a lookup of the command table lists, short of opening the
    command axis: a write nobody can read through which a `function:` or `alias:` item may be
    written, or a store of an environment variable the listing reads. See `table_writers`. For an
    invocation, *resolved* is the name its spelling resolves to.
    """
    if isinstance(node, Ps1CommandInvocation):
        return _command_writes_the_listing(node, resolved)
    if isinstance(node, Ps1Variable):
        return _session_holder_writes_the_listing(node)
    if isinstance(node, Ps1AssignmentExpression):
        if any(
            variable.scope is Ps1ScopeModifier.ENV
            and variable.name.lower() in LISTING_ENVIRONMENT_NAMES
            for variable in assignment_target_variables(node.target)
        ):
            return _ListingWrite.PLAIN_SIGHT
        return _ListingWrite.NONE
    if isinstance(node, Ps1InvokeMember):
        return _environment_call_writes_the_listing(node)
    return _ListingWrite.NONE


def _path_arguments(cmd: Ps1CommandInvocation, command: str) -> list[str] | None:
    """
    The paths the item or content cmdlet *cmd* writes, read off `-Path` and `-LiteralPath`, off
    `-Destination` and `-NewName` for the cmdlets that take a second path, and off the free
    arguments at the positions those leave, or `None` where one of them cannot be read. Each
    parameter is read under every spelling the cmdlet binds it by, `-PSPath` for `-LiteralPath`
    among them.
    """
    for argument in cmd.arguments:
        if not isinstance(argument, Ps1CommandArgument):
            return None
        if isinstance(argument.value, Ps1Variable) and argument.value.splatted:
            return None
    groups: list[tuple[str, ...]] = [_PATH_PARAMETERS]
    if command in _TWO_PATH_CMDLETS:
        groups.append(_DESTINATION_PARAMETERS)
    texts: list[str] = []
    slots = len(groups)
    for group in groups:
        for parameter in group:
            value = bound_parameter_value(cmd, command, parameter)
            if value is None:
                continue
            text = string_value(value)
            if text is None:
                return None
            texts.append(text)
            slots -= 1
            break
    for value in free_positional_values(cmd, command)[:max(slots, 0)]:
        text = string_value(value)
        if text is None:
            return None
        texts.append(text)
    return texts


def _command_writes_the_listing(cmd: Ps1CommandInvocation, resolved: str | None) -> _ListingWrite:
    """
    `_writes_the_listing` for an invocation whose name resolves to *resolved*: an item or content
    cmdlet whose path nobody can read or that takes its path from the pipeline, a location command
    whose path nobody can read, and either of them, or a `New-PSDrive` over the environment,
    addressing the environment drive.
    """
    command = normalize_command_name(resolved or '')
    if command in _ITEM_CMDLETS or command in _CONTENT_CMDLETS:
        paths = _path_arguments(cmd, command)
        if paths is None:
            return _ListingWrite.UNREADABLE
        if any(_stores_a_listing_environment_name(text) for text in paths):
            return _ListingWrite.PLAIN_SIGHT
        if is_piped_into(cmd):
            return _ListingWrite.UNREADABLE
        return _ListingWrite.NONE
    if command in _LOCATION_COMMANDS:
        paths = _path_arguments(cmd, command)
        if paths is None:
            return _ListingWrite.UNREADABLE
        if any(_environment_item(text) is not None for text in paths):
            return _ListingWrite.PLAIN_SIGHT
        return _ListingWrite.NONE
    if command == _NEW_DRIVE and _drive_provider(cmd) is _DriveProvider.ENVIRONMENT:
        return _ListingWrite.PLAIN_SIGHT
    return _ListingWrite.NONE


def _session_holder_writes_the_listing(holder: Ps1Variable) -> _ListingWrite:
    """
    `_writes_the_listing` for a read of `$ExecutionContext` or `$PSCmdlet`: the holder kept or
    handed on, a member nobody can read, the item provider, the drive table, the module table, an
    intrinsic handed on, and a write of a variable or a location whose name nobody can read. A
    lookup of `InvokeCommand`, a read of a variable and a property read are none of these.
    """
    if not _is_a_session_holder(holder):
        return _ListingWrite.NONE
    members: list[str] = []
    node: Node = holder
    call: Ps1InvokeMember | None = None
    while True:
        parent = node.parent
        if not isinstance(parent, (Ps1MemberAccess, Ps1InvokeMember)) or parent.object is not node:
            break
        member = get_member_name(parent.member)
        if member is None:
            return _ListingWrite.UNREADABLE
        members.append(member.lower())
        node = parent
        if isinstance(parent, Ps1InvokeMember):
            call = parent
            break
    if not members:
        return _ListingWrite.UNREADABLE
    if any(member in _TABLE_WRITING_INTRINSICS for member in members):
        return _ListingWrite.UNREADABLE
    if call is None:
        return _ListingWrite.UNREADABLE if members[-1] in _SESSION_INTRINSICS else _ListingWrite.NONE
    method = members[-1]
    owner = members[-2] if len(members) > 1 else None
    if (owner, method) not in (
        ('psvariable', 'set'),
        ('psvariable', 'remove'),
        ('path', 'setlocation'),
        ('path', 'pushcurrentlocation'),
    ):
        return _ListingWrite.NONE
    text = string_value(call.arguments[0]) if call.arguments else None
    if text is None:
        return _ListingWrite.UNREADABLE
    if _environment_item(text) is not None:
        return _ListingWrite.PLAIN_SIGHT
    return _ListingWrite.NONE


def _environment_call_writes_the_listing(call: Ps1InvokeMember) -> _ListingWrite:
    """
    `_writes_the_listing` for a call of `[Environment]`: `SetEnvironmentVariable` of a name the
    listing reads, of a name nobody can read, or a member nobody can read.
    """
    receiver = call.object
    if call.access is not Ps1AccessKind.STATIC or not isinstance(receiver, Ps1TypeExpression):
        return _ListingWrite.NONE
    if normalize_dotnet_type_name(receiver.name) != 'environment':
        return _ListingWrite.NONE
    member = get_member_name(call.member)
    if member is None:
        return _ListingWrite.UNREADABLE
    if member.lower() != 'setenvironmentvariable':
        return _ListingWrite.NONE
    name = string_value(call.arguments[0]) if call.arguments else None
    if name is None:
        return _ListingWrite.UNREADABLE
    if name.lower() in LISTING_ENVIRONMENT_NAMES:
        return _ListingWrite.PLAIN_SIGHT
    return _ListingWrite.NONE


def assigns_an_alias_name(node) -> bool:
    """
    Whether `node` binds a command name by writing the `alias:` variable namespace — `${alias:x} =
    'Write-Host'`, which rebinds `x` without any command being invoked at all.

    This is the one binding form that is not an invocation, so a caller asking what a script does to
    the alias table through `refinery.lib.scripts.ps1.analysis.commands.Ps1CommandModel.world_role`
    alone never sees it. It is stated here beside the rest of the identity rules rather than in the
    command model, which reads the tables and does not own them.
    """
    if not isinstance(node, Ps1AssignmentExpression):
        return False
    return any(
        variable.scope is Ps1ScopeModifier.ALIAS
        for variable in assignment_target_variables(node.target)
    )


def _is_type_accelerator_mutation(node: Ps1InvokeMember) -> bool:
    """
    Whether `node` adds or removes a type accelerator through
    `[…PSObject+TypeAccelerators]::Add/Remove`, which remaps what a type name resolves to.
    """
    obj = node.object
    return (
        node.access is Ps1AccessKind.STATIC
        and isinstance(obj, Ps1TypeExpression)
        and 'typeaccelerators' in normalize_dotnet_type_name(obj.name)
        and member_may_be(node.member, _MEMBER_MUTATORS)
    )


_MEMBER_MUTATORS = frozenset({'add', 'remove'})

#: The static methods of `System.Reflection.Assembly` that load an assembly whose types a script may
#: name afterwards, lowercased. The reflection-only loads are left out: nothing runs their types.
_ASSEMBLY_LOADERS = frozenset({
    'load',
    'loadfile',
    'loadfrom',
    'loadwithpartialname',
    'unsafeloadfrom',
})


def _loads_an_assembly(node: Ps1InvokeMember) -> bool:
    """
    Whether `node` loads an assembly into the session, through a loader of `[Reflection.Assembly]`
    or through `[AppDomain]::CurrentDomain.Load`. That is a type-system change as `Add-Type` is: a
    type the assembly defines may take a name the collected metadata describes — `[Math]` resolves
    to a `Math` it declares in no namespace — and a script loads one to call into it.
    """
    obj = node.object
    if node.access is Ps1AccessKind.STATIC:
        return (
            isinstance(obj, Ps1TypeExpression)
            and normalize_dotnet_type_name(obj.name) == 'reflection.assembly'
            and member_may_be(node.member, _ASSEMBLY_LOADERS)
        )
    return (
        member_may_be(node.member, frozenset({'load'}))
        and isinstance(obj, Ps1MemberAccess)
        and obj.access is Ps1AccessKind.STATIC
        and isinstance(obj.object, Ps1TypeExpression)
        and normalize_dotnet_type_name(obj.object.name) == 'appdomain'
        and member_may_be(obj.member, frozenset({'currentdomain'}))
    )


def _is_psobject_member_mutation(node: Ps1InvokeMember) -> bool:
    """
    Whether `node` adds or removes a member through the reflective
    `$obj.PSObject.Members.Add/Remove` chain, the Extended Type System mutation that is not a cmdlet
    call and so escapes the name-keyed deny-list.
    """
    if node.access is not Ps1AccessKind.INSTANCE:
        return False
    if not member_may_be(node.member, _MEMBER_MUTATORS):
        return False
    members = node.object
    if not isinstance(members, Ps1MemberAccess):
        return False
    if not member_may_be(members.member, frozenset({'members'})):
        return False
    psobject = members.object
    if not isinstance(psobject, Ps1MemberAccess):
        return False
    return member_may_be(psobject.member, frozenset({'psobject'}))
