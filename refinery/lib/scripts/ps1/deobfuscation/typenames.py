"""
.NET type system utilities for PowerShell deobfuscation.
"""
from __future__ import annotations

from refinery.lib.scripts import Node, Transformer, set_value
from refinery.lib.scripts.ps1.analysis.cache import model_cache
from refinery.lib.scripts.ps1.analysis.calls import Ps1CallReader, call_reader
from refinery.lib.scripts.ps1.analysis.commands import CommandKind
from refinery.lib.scripts.ps1.analysis.dataflow import Ps1VariableFlow
from refinery.lib.scripts.ps1.analysis.values import (
    Ps1VariableTyping,
    make_string_literal,
    member_owner_floor,
    resolve_expression_type,
)
from refinery.lib.scripts.ps1.analysis.variable_types import non_null_type_at, type_at
from refinery.lib.scripts.ps1.ast import (
    binds_parameter,
    get_command_name,
    get_member_name,
    unwrap_parens,
)
from refinery.lib.scripts.ps1.data import (
    CANONICAL_TYPE_NAMES,
    GET_MEMBER_ALIASES,
    TYPE_ACCELERATORS,
    MemberLookup,
    canonical_member,
    instance_overloads,
    is_enum,
    member_order,
    member_record,
)
from refinery.lib.scripts.ps1.data import resolve_member_type as data_member_type
from refinery.lib.scripts.ps1.data import (
    resolve_type,
    static_overloads,
    view_members,
)
from refinery.lib.scripts.ps1.deobfuscation.substitution import substituted
from refinery.lib.scripts.ps1.dotnet import Ps1TypeName, parse_type_name
from refinery.lib.scripts.ps1.model import (
    Expression,
    Ps1AccessKind,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1IndexExpression,
    Ps1IntegerLiteral,
    Ps1InvokeMember,
    Ps1MemberAccess,
    Ps1Pipeline,
    Ps1PipelineElement,
    Ps1Script,
    Ps1StringLiteral,
    Ps1Variable,
)

_OBJECT = 'System.Object'

#: The types whose values may hold keys, which a member read finds before any member of the type:
#: measured, `$h = @{ToString = 'x'}; $h.ToString` reads the key. `System.Object` stands for every
#: value whose type is known no narrower.
_MAY_HOLD_KEYS = frozenset(
    resolved.generic_definition for resolved in (
        resolve_type(name) for name in (
            'System.Object',
            'System.Collections.IDictionary',
            'System.Collections.Hashtable',
            'System.Collections.SortedList',
            'System.Collections.Specialized.OrderedDictionary',
            'System.Collections.Generic.Dictionary[string,object]',
            'System.Collections.Generic.IDictionary[string,object]',
            'System.Collections.Generic.SortedDictionary[string,object]',
            'System.Management.Automation.PSObject',
        )
    ) if resolved is not None
)


def _accelerator_spelling(name: str) -> bool:
    """
    Whether `name` is written as a type accelerator, with or without array, pointer or reference
    suffixes. A name the type-name grammar does not understand is judged as written.
    """
    parsed = parse_type_name(name)
    if parsed is None:
        return name.lower() in TYPE_ACCELERATORS
    return parsed.name.lower() in TYPE_ACCELERATORS


def canonical_type_name(name: str) -> str | None:
    """
    Return the canonical PascalCase display name for a .NET type, preserving an explicit `System.`
    prefix if the caller used one. Returns `None` if the type is not in the database, or if the name
    is already a type accelerator: `[ref]`, `[int]` and `[string]` are the readable forms and are
    left untouched, where a verbose `[System.Int32]` still folds to `[Int32]`.

    The array suffixes are carried through rather than looked up, because the display table is keyed
    by the element type: rendering `byte[]` off its definition alone would answer `Byte`, a
    different type, turning `New-Object Byte[] $n` into `New-Object Byte $n`.

    An accelerator keeps its spelling through a suffix too. `[byte[]]` is the readable form for the
    same reason `[byte]` is, and it reached the display table only because the name it was looked up
    under carried the suffix and the table is keyed without one.

    A constructed generic type is left as written. The display table names only its definition, so
    rendering `List[int]` off it would answer the open type ``List`1``, which no `New-Object` can
    build.
    """
    if _accelerator_spelling(name):
        return None
    resolved = resolve_type(name)
    if resolved is not None and resolved.arguments:
        return None
    lower = resolved.definition.lower() if resolved is not None else name.lower()
    display = CANONICAL_TYPE_NAMES.get(lower)
    if display is None:
        bare = lower.removeprefix('system.')
        if bare != lower:
            display = CANONICAL_TYPE_NAMES.get(bare)
    if display is None:
        return None
    has_system = name.lower().startswith('system.')
    display_has_system = display.lower().startswith('system.')
    if has_system and not display_has_system:
        display = F'System.{display}'
    if resolved is not None and (resolved.ranks or resolved.pointers or resolved.byref):
        return str(resolved._replace(name=display, arity=0, arguments=()))
    return display


def canonical_member_name(type_name: str | Ps1TypeName, member: str) -> str | None:
    """
    Return the canonical PascalCase member name for a known .NET type.
    """
    return canonical_member(type_name, member)


def resolve_member_type(
    obj: Expression,
    member: str,
    type_of_variable: Ps1VariableTyping | None = None,
) -> Ps1TypeName | None:
    """
    Resolve the .NET result type of accessing `member` on `obj`, or `None` if the object type or the
    member cannot be resolved.
    """
    obj_type = resolve_expression_type(obj, type_of_variable)
    if obj_type is None:
        return None
    return data_member_type(obj_type, member)


def get_member_order(type_name: str | Ps1TypeName, kind: str = '') -> list[str] | None:
    """
    Return the members of a .NET type in the order `Get-Member` lists them, as observed on a real
    instance by `refinery.lib.scripts.ps1.data.member_order`; with a `kind`, only the members
    `refinery.lib.scripts.ps1.data.view_members` records under it, in the same order. A type whose
    order was not observed is refused: `Get-Member` lists events first and extended members beside
    the reflected ones, and the member table records neither, so an order built from it puts every
    name after the first event at the wrong index. Measured, this is the event `Disposed`:

        (New-Object Net.WebClient | Get-Member)[0].Name

    An enum is refused. `refinery.lib.scripts.ps1.data.view_members` lists an enum's values, which
    is what may follow `::` on the type, where `Get-Member` on a value of the enum lists the
    instance surface of `System.Enum` — measured, `($VerbosePreference | Get-Member)[0].Name` is
    `CompareTo` — and the two lists share no name.
    """
    if is_enum(type_name):
        return None
    ordered = member_order(type_name)
    if ordered is None:
        return None
    if not kind:
        return list(ordered)
    members = view_members(type_name) or {}
    return [name for name in ordered if members.get(name, {}).get('kind') == kind]


def _members_listed(command: Ps1CommandInvocation) -> str | None:
    """
    Which members a `Get-Member` call lists, as the kind `get_member_order` narrows to: the empty
    string for every member when the call has no arguments, `'method'` for `-MemberType Method`,
    and `None` for any other call, whose list this does not order. `-MemberType Property` is not
    answered, because the member table does not tell a property from a parameterized one, which
    `Get-Member` lists under a member type of its own.
    """
    arguments = [
        argument for argument in command.arguments if isinstance(argument, Ps1CommandArgument)
    ]
    if len(arguments) != len(command.arguments):
        return None
    if not arguments:
        return ''
    head, *rest = arguments
    if (
        head.kind is Ps1CommandArgumentKind.POSITIONAL
        or not any(binds_parameter(head.name, parameter) for parameter in ('membertype', 'type'))
    ):
        return None
    if head.kind is Ps1CommandArgumentKind.NAMED and not rest:
        value = head.value
    elif (
        head.kind is Ps1CommandArgumentKind.SWITCH
        and len(rest) == 1
        and rest[0].kind is Ps1CommandArgumentKind.POSITIONAL
    ):
        value = rest[0].value
    else:
        return None
    if isinstance(value, Ps1StringLiteral) and value.value.lower() == 'method':
        return 'method'
    return None


def _pipeline_get_member(pipeline: Ps1Pipeline) -> Ps1CommandInvocation | None:
    """
    The `Get-Member` command that ends a pipeline, or `None` where it ends in anything else.
    """
    if not pipeline.elements:
        return None
    last = pipeline.elements[-1]
    if not isinstance(last, Ps1PipelineElement):
        return None
    cmd = last.expression
    if not isinstance(cmd, Ps1CommandInvocation):
        return None
    name = get_command_name(cmd)
    if name is None or name.lower() not in GET_MEMBER_ALIASES:
        return None
    return cmd


def _pipeline_source_type(
    pipeline: Ps1Pipeline,
    type_of_variable: Ps1VariableTyping | None = None,
) -> Ps1TypeName | None:
    """
    Determine the .NET type of the expression piped into `Get-Member`. Assumes `Get-Member` is the
    last pipeline element.
    """
    if len(pipeline.elements) < 2:
        return None
    source = pipeline.elements[-2]
    if not isinstance(source, Ps1PipelineElement):
        return None
    if source.expression is None:
        return None
    return resolve_expression_type(source.expression, type_of_variable)


def _carries_the_method(owner: Ps1TypeName, name: str, *, static: bool) -> bool:
    """
    Whether the member `name` of `owner` is a method with an overload on the given side. The member
    is the first one its name matches, as PowerShell reads it, so a property that shares the name
    with a method is not taken for the method.
    """
    record = member_record(owner, name)
    if isinstance(record, MemberLookup) or record.get('kind') != 'method':
        return False
    overloads = static_overloads(owner, name) if static else instance_overloads(owner, name)
    return bool(overloads)


class VariableTypeAwareTransformer(Transformer):
    """
    A pass that asks `refinery.lib.scripts.ps1.analysis.variable_types.type_at` what a variable
    holds where it is read, rather than carrying a table of names it built itself.

    The flow model is captured once at the root and dropped when the walk ends, for the reason
    `refinery.lib.scripts.ps1.deobfuscation.typecast.Ps1TypeCasts.visit` gives. The answers are held
    for as long as the model is, keyed on the occurrence they were asked about: `type_at` walks
    every write of a binding, and a member chain, two passes and every iteration of the normalize
    group ask about the same occurrences again. The occurrence is kept beside its answer because
    `id` alone identifies a node only while that node is alive, and this walk frees the ones it
    replaces.
    """

    def __init__(self):
        super().__init__()
        self._flow: Ps1VariableFlow | None = None
        self._calls: Ps1CallReader | None = None
        self._typed: dict[int, tuple[Ps1Variable, Ps1TypeName | None]] = {}
        self._origins: dict[int, tuple[Ps1Variable, Ps1TypeName | None]] = {}
        self._entry = False

    def visit(self, node: Node):
        if self._entry or not isinstance(node, Ps1Script):
            return super().visit(node)
        self._entry = True
        try:
            cache = model_cache(self, node)
            self._flow = cache.variable_flow
            self._calls = call_reader(cache.world_reach)
            return super().visit(node)
        finally:
            self._entry = False
            self._flow = None
            self._calls = None
            self._typed.clear()
            self._origins.clear()

    def _type_of_variable(self, var: Ps1Variable) -> Ps1TypeName | None:
        if self._flow is None:
            return None
        found = self._typed.get(id(var))
        if found is None or found[0] is not var:
            found = self._typed[id(var)] = (var, type_at(var, self._flow))
        return found[1]

    def _origin_of_variable(self, var: Ps1Variable) -> Ps1TypeName | None:
        if self._flow is None:
            return None
        found = self._origins.get(id(var))
        if found is None or found[0] is not var:
            found = self._origins[id(var)] = (var, non_null_type_at(var, self._flow, self._calls))
        return found[1]


class Ps1TypeSystemSimplifications(VariableTypeAwareTransformer):
    """
    Resolve type-aware patterns. For example, the following resolves to the Nth member name string:

        ($X | Get-Member)[N].Name
    """

    def visit_Ps1MemberAccess(self, node: Ps1MemberAccess):
        self.generic_visit(node)
        result = self._try_resolve_get_member_index_name(node)
        if result is not None:
            return substituted(node, result, flow=self._flow, options=self.options)
        result = self._try_strip_name_on_string(node)
        if result is not None:
            return result
        self._try_normalize_member_case(node)
        return None

    def visit_Ps1InvokeMember(self, node: Ps1InvokeMember):
        self.generic_visit(node)
        called = self._try_call_the_invoked_method(node)
        if called is not None:
            return called
        self._try_normalize_member_case(node)
        return None

    def _try_call_the_invoked_method(self, node: Ps1InvokeMember) -> Ps1InvokeMember | None:
        """
        The call `X.Name(...)` that `X.Name.Invoke(...)` makes where `X.Name` reads a method of `X`.
        Where it reads a property instead, the `Invoke` runs what the property holds, a script block
        for instance, and `X.Name(...)` asks for a method the receiver does not have.
        """
        member = get_member_name(node.member)
        if member is None or member.lower() != 'invoke':
            return None
        held = node.object
        if not isinstance(held, Ps1MemberAccess) or held.object is None:
            return None
        name = get_member_name(held.member)
        if name is None or not self._reads_a_method(held.object, name, held.access):
            return None
        return Ps1InvokeMember(
            offset=node.offset,
            object=held.object,
            member=held.member,
            arguments=node.arguments,
            access=held.access,
        )

    def _reads_a_method(self, receiver: Expression, name: str, access: Ps1AccessKind) -> bool:
        """
        Whether reading the member `name` off `receiver` reads a method. A value whose type does not
        list the member still carries the methods of `System.Object`. A value whose type is not
        known, or may be one that holds keys (`_MAY_HOLD_KEYS`), may answer the read with a key of
        that name instead, so it is not read as a method.
        """
        owner = member_owner_floor(receiver, access, self._type_of_variable)
        if access is Ps1AccessKind.STATIC:
            return owner is not None and _carries_the_method(owner, name, static=True)
        if owner is None or owner.generic_definition in _MAY_HOLD_KEYS:
            return False
        if isinstance(member_record(owner, name), MemberLookup):
            owner = resolve_type(_OBJECT)
        return owner is not None and _carries_the_method(owner, name, static=False)

    def _try_normalize_member_case(self, node: Ps1MemberAccess | Ps1InvokeMember):
        if node.object is None:
            return
        obj_type = resolve_expression_type(node.object, self._type_of_variable)
        if obj_type is None:
            return
        member_name = get_member_name(node.member)
        if member_name is None:
            return
        canonical = canonical_member_name(obj_type, member_name)
        if canonical is not None and canonical != member_name:
            set_value(node, 'member', canonical)
            self.mark_changed()

    def _try_strip_name_on_string(
        self,
        node: Ps1MemberAccess,
    ) -> Expression | None:
        """
        Strip `.Name` access on a string literal: After `Where-Object` wildcard resolution or
        `Get-Member` index resolution, a MemberInfo `.Name` access can be left dangling on the
        resolved string: `'GetCmdlets'.Name` -> `'GetCmdlets'`.
        """
        member_name = get_member_name(node.member)
        if member_name is None or member_name.lower() != 'name':
            return None
        if not isinstance(node.object, Ps1StringLiteral):
            return None
        return node.object

    def _runs_get_member(self, command: Ps1CommandInvocation) -> bool:
        """
        Whether *command* runs the `Get-Member` cmdlet rather than a function or an alias the
        script binds under its name, which outrank the cmdlet.
        """
        denotation = model_cache(self, command).commands.denotation(command)
        if denotation.kind not in (CommandKind.ALIAS, CommandKind.CMDLET):
            return False
        return (denotation.target or '').lower() == 'get-member'

    def _try_resolve_get_member_index_name(
        self,
        node: Ps1MemberAccess,
    ) -> Expression | None:
        member_name = get_member_name(node.member)
        if member_name is None or member_name.lower() != 'name':
            return None
        obj = node.object
        if not isinstance(obj, Ps1IndexExpression):
            return None
        if not isinstance(obj.index, Ps1IntegerLiteral):
            return None
        index = obj.index.value
        inner = unwrap_parens(obj.object) if obj.object is not None else None
        if not isinstance(inner, Ps1Pipeline):
            return None
        get_member = _pipeline_get_member(inner)
        if get_member is None or not self._runs_get_member(get_member):
            return None
        kind = _members_listed(get_member)
        if kind is None:
            return None
        type_name = _pipeline_source_type(inner, self._type_of_variable)
        if type_name is None:
            return None
        ordered = get_member_order(type_name, kind)
        if ordered is None or index < 0 or index >= len(ordered):
            return None
        return make_string_literal(ordered[index])
