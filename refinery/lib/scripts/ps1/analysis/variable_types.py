"""
The .NET type a variable carries where it is read, and the non-null origin of the value it holds.

A variable has no type of its own — the value it holds does — so the question is which write a read
observes and what type that write establishes. The first half is
`refinery.lib.scripts.ps1.analysis.dataflow.Ps1VariableFlow.reaching_definition` and the second is
`refinery.lib.scripts.ps1.analysis.values.resolve_expression_type`; what is left here is the join,
and `non_null_type_at` is the same join asked of the *value* a write stores rather than its type.

The type must follow the reaching definition, not the name: a per-name scan crosses every scope
boundary the language has. A write inside a function body would type a read at the top level, so
`function f { $q = New-Object Net.WebClient }` followed by `($q | Get-Member)[0].Name` would fold to
a member of a type the top-level `$q` never holds — it holds `$null`, and `Get-Member` over `$null`
is an error rather than a member list.
"""
from __future__ import annotations

from typing import TypeGuard

from refinery.lib.scripts import Node
from refinery.lib.scripts.ps1.analysis.dataflow import Ps1FlowUnknown, Ps1VariableFlow
from refinery.lib.scripts.ps1.analysis.environment import (
    ENV_DRIVE_TYPE,
    as_the_env_drive_holds,
)
from refinery.lib.scripts.ps1.analysis.model import Binding, is_mutated_in_place
from refinery.lib.scripts.ps1.analysis.values import (
    Ps1Calls,
    convert,
    non_null_type,
    read,
    render,
    resolve_expression_type,
)
from refinery.lib.scripts.ps1.ast import (
    Ps1StoredValue,
    assignment_of,
    stored_value,
    target_constraints,
)
from refinery.lib.scripts.ps1.data import (
    VARIABLE_TYPES,
    is_assignable_to,
    resolve_type,
    type_is_sealed,
)
from refinery.lib.scripts.ps1.dotnet import Ps1TypeName
from refinery.lib.scripts.ps1.model import (
    Expression,
    Ps1ArrayLiteral,
    Ps1ForEachLoop,
    Ps1HereString,
    Ps1ScopeModifier,
    Ps1StringLiteral,
    Ps1Variable,
)

#: The reasons a binding's values cannot be tracked that no reasoning about its *type* can survive:
#: each of the six is a way for the writes this layer sees to say nothing about what the name holds
#: where it is read. Four of them are a store of any type by something out of view, a store into the
#: `Value` of a variable handed out among them. The other two are the opposite shape and have the
#: same consequence: the writes are all in view, and a read resolves past some of them.
#: `SHADOWS_A_WIDER_SCOPE` reads `$q = 'text'; $global:q = 5` as one name typed twice where the
#: language has two, and `HIDDEN_FROM_A_READER` a private variable that a read from another scope
#: never sees.
#: A write nothing can place is not among them — it says which write ran cannot be settled, and
#: where the writes agree that question has no bearing on the type. Writes spread over several
#: bodies are of that kind too, and `type_at` refuses them on its own account rather than here,
#: because its first rule can still name one of them.
_INSTALLS_ANY_TYPE = (
    Ps1FlowUnknown.READ_THROUGH_USING
    | Ps1FlowUnknown.SHADOWS_A_WIDER_SCOPE
    | Ps1FlowUnknown.HIDDEN_FROM_A_READER
    | Ps1FlowUnknown.WRITTEN_BY_DEFERRED_BODY
    | Ps1FlowUnknown.WRITTEN_BY_UNREADABLE_NAME
    | Ps1FlowUnknown.WRITTEN_THROUGH_ITS_VARIABLE
)


def type_at(var: Ps1Variable, flow: Ps1VariableFlow) -> Ps1TypeName | None:
    """
    The type of the value *var* reads where it stands, or `None` where no single type is.

    **Two rules, and either one alone answers.** The write the read observes is the first and the
    precise one: it names the type even where the binding's writes disagree. Where the ordering
    names no single write, a binding *all* of whose writes establish the same type still has that
    type at every read of it, because which of them ran cannot matter. The second rule is what
    keeps this answering at the positions the ordering declines and a type survives anyway — a
    name stored through a member, and a write and a read inside one `$( ... )`, which the graphs
    hold as a single point — and dropping it took the member spellings off a real sample.

    The second rule has to establish two things the first gets for free. **That a write has run at
    all**, which `written_before` answers: writes that agree say nothing about a read that precedes
    every one of them, where the name holds what it held before the script started. And **that the
    writes it is agreeing over are all of them**, which `foreign_write_before` answers:
    `Invoke-Expression $code` stores a value of any type under any name and `. { $q = … }` stores
    into the caller's scope from a binding of its own, so agreement among the writes this binding
    holds is no claim about the ones it does not. Writes spread over several bodies are refused
    there too, because whether one body runs before another is what this layer does not answer.

    **A store through the name is not one of the writes the second rule agrees over.** It installs
    no value, and what it does to the one already there cannot change its type: `$q.Proxy = $null`
    leaves `$q` naming the object it named before. Counting it in the set instead makes it
    contribute the refusal it is and takes the whole agreement down with it, which costs the member
    spellings inside a `$( ... )` — where the graphs hold the writes and the read as one point, so
    the second rule is the only one answering at all. For the same reason, where the ordering names
    no single write because a store through reaches the read as well, the writes that gave the read
    its object (`refinery.lib.scripts.ps1.analysis.dataflow.Ps1VariableFlow.writes_reaching`) answer
    first: `$sb.Append($x)` in a loop leaves `$sb` the builder the loop started with.
    """
    return _type_at(var, flow, frozenset())


def _observed_write(var: Ps1Variable, flow: Ps1VariableFlow) -> tuple[Binding, Node] | None:
    """
    The binding a read of *var* belongs to and the one write it observes, or `None` where no
    binding is in view or its writes may install any type: the prologue `type_at` and the
    non-null origin join below share.
    """
    binding = flow.semantic.binding_of(var)
    if binding is None or not binding.writes:
        return None
    if flow.unknowns(binding) & _INSTALLS_ANY_TYPE:
        return None
    return binding, flow.reaching_definition(var)


def _type_at(
    var: Ps1Variable,
    flow: Ps1VariableFlow,
    chased: frozenset[int],
) -> Ps1TypeName | None:
    binding = flow.semantic.binding_of(var)
    if binding is None or not binding.writes:
        return _pristine_type(var)
    observed = _observed_write(var, flow)
    if observed is None:
        return None
    binding, write = observed
    if write is not None:
        return _installed_by(write, flow, chased)
    givers = flow.writes_reaching(var)
    if givers:
        given = {_established_by(giver, flow) for giver in givers}
        if len(given) == 1:
            return given.pop()
    if flow.unknowns(binding) & Ps1FlowUnknown.WRITES_IN_SEVERAL_BODIES:
        return None
    if flow.foreign_write_before(var) or not flow.written_before(var):
        return None
    named = {
        _installed_by(write.node, flow, chased)
        for write in binding.writes
        if not _stores_through(write.node)
    }
    return named.pop() if len(named) == 1 else None


def _pristine_type(var: Ps1Variable) -> Ps1TypeName | None:
    """
    The type an automatic or preference variable holds in a session nothing has changed, which is
    what a name the script writes no binding of holds. A name the script stores into holds what the
    store left, whatever the session gave it first: `$ErrorView = Get-Item .` holds a
    `DirectoryInfo` and no longer the String it started as. Only the bare name is the session's
    variable: a name under a qualifier is another store, `$env:PID` an environment variable and no
    process number.
    """
    if var.scope is not Ps1ScopeModifier.NONE:
        return None
    declared = VARIABLE_TYPES.get(var.name.lower())
    return None if declared is None else resolve_type(declared)


def non_null_type_at(
    var: Ps1Variable,
    flow: Ps1VariableFlow,
    calls: Ps1Calls | None,
) -> Ps1TypeName | None:
    """
    The non-null type the value *var* reads carries where it stands, or `None` where no origin
    establishes one. This is `type_at`'s question narrowed to the reaching write — whether a
    value is `$null` is a property of the write that installed it — and widened past it: the
    value stored is *judged* by
    `refinery.lib.scripts.ps1.analysis.values.non_null_type` rather than only typed, so a chain
    of assignments is followed where `type_at` stops. The chase set bounds that recursion, so a
    cycle like `$a = $b; $b = $a` answers `None` instead of recursing. A `foreach` binding and a
    compound assignment are refused where `type_at` answers their *type*: a non-null value is
    not something a slot's type can vouch for. A call is vouched for only by *calls*.
    """
    return _non_null_type_at(var, flow, frozenset(), calls)


def _non_null_type_at(
    var: Ps1Variable,
    flow: Ps1VariableFlow,
    chased: frozenset[int],
    calls: Ps1Calls | None,
) -> Ps1TypeName | None:
    observed = _observed_write(var, flow)
    if observed is None or observed[1] is None:
        return None
    return _origin_installed_by(observed[1], flow, chased, calls)


def _origin_installed_by(
    write: Node,
    flow: Ps1VariableFlow,
    chased: frozenset[int],
    calls: Ps1Calls | None,
) -> Ps1TypeName | None:
    """
    The non-null type the write a read observes installs, with the same chase `_installed_by`
    carries for a store through the name and a write that is its own reaching definition.
    """
    if id(write) in chased:
        return None
    chased = chased | {id(write)}
    if not _stores_through(write):
        return _origin_established_by(write, flow, chased, calls)
    return _non_null_type_at(write, flow, chased, calls)


def _origin_established_by(
    write: Node,
    flow: Ps1VariableFlow,
    chased: frozenset[int],
    calls: Ps1Calls | None,
) -> Ps1TypeName | None:
    """
    The non-null type *write* puts under the name, judged from the value it stores. Only a plain
    `=` assignment carries a value this can name; `_established_by` also reads a `foreach`
    binding, whose element is a value no single write installed.

    What the assignment stores is `refinery.lib.scripts.ps1.ast.stored_value`'s to say: a cast on
    the target is a constraint the store converts through, so the value judged is the literal
    `value_under_declared_constraint` answers, and a multi-assignment slot's value is the element
    standing opposite it. A constraint the binding installed *earlier* converts the value on the
    way in, so `constraint_converts` refuses those the same way `_stored_type` does.
    """
    if not isinstance(write, Ps1Variable):
        return None
    stored = stored_value(write)
    if stored is None or not isinstance(value := stored.value, Expression):
        return None
    if write.scope is Ps1ScopeModifier.ENV:
        return _env_store_type(write, stored)
    if stored.constraint is not None:
        converted = value_under_declared_constraint(write, value)
        return None if converted is None else _judged(converted, flow, chased, calls)
    if constraint_converts(flow.semantic.binding_of(write), value):
        return None
    return _judged(value, flow, chased, calls)


def _env_store_type(write: Ps1Variable, stored: Ps1StoredValue) -> Ps1TypeName | None:
    """
    The type a store to an `$env:` name establishes: the drive's String where the drive model
    settles what the store leaves, and nothing where it does not. Both layers read the one
    conversion, so they refuse the same plain stores; a store that declares a constraint is where
    they part, by design — the value layer refuses it whole, while this types what the cast leaves
    once the drive converts it.

    A cast on the target converts the value before the drive does, so a constrained store is asked
    of the value under its cast and the cast answers nothing of its own: `[int]$env:zq = 5` leaves
    the String `'5'`, where answering the cast's Int32 typed the name out of the drive's hands.

    The empty string removes the name, so a store that settles to one establishes no origin: the
    read after it observes `$null`, which `as_the_env_drive_holds` already refuses to model.
    """
    value = stored.value
    if stored.constraint is not None:
        if not isinstance(value, Expression):
            return None
        value = value_under_declared_constraint(write, value)
    if not isinstance(value, Expression):
        return None
    return ENV_DRIVE_TYPE if as_the_env_drive_holds(value) is not None else None


def _judged(
    value: Expression,
    flow: Ps1VariableFlow,
    chased: frozenset[int],
    calls: Ps1Calls | None,
) -> Ps1TypeName | None:
    """
    The judgment on a stored value, wired with the two callbacks a variable needs there:
    `type_at` for typing the receiver a vouched call names, this join for the value itself, and
    the chase carried through so a cycle stays bounded.
    """
    return non_null_type(
        value,
        lambda var: type_at(var, flow),
        lambda var: _non_null_type_at(var, flow, chased, calls),
        calls,
    )


def _stores_through(write: Node) -> TypeGuard[Ps1Variable]:
    """
    Whether *write* changes the value under the name without installing one of its own.
    """
    return isinstance(write, Ps1Variable) and is_mutated_in_place(write)


def _installed_by(
    write: Node,
    flow: Ps1VariableFlow,
    chased: frozenset[int],
) -> Ps1TypeName | None:
    """
    The type the name holds once *write* has run.

    A write that stores *through* the name installs no value of its own: `$q.Proxy = $null` leaves
    `$q` naming the object it already named, so the type is the one whichever write put that object
    there established. It is chased rather than refused because refusing it costs every member
    spelling below the first store through, which was measured on a real sample.

    `chased` bounds the chase, and the bound is not decoration. A store through does not observe
    itself where the statement runs once, but inside a loop it does — the previous visit's store is
    what it reads — so `while ($c) { $x.P = 1 }` is a write whose reaching definition is itself.
    """
    if not _stores_through(write):
        return _established_by(write, flow)
    if id(write) in chased:
        return None
    return _type_at(write, flow, chased | {id(write)})


def _established_by(write: Node, flow: Ps1VariableFlow) -> Ps1TypeName | None:
    """
    The type a write occurrence puts into the name, or `None` for a write whose type this cannot
    name.

    Only the two writes that carry a type with them are read. A plain assignment establishes the
    type of what was assigned, and a `foreach` binding the type of one element of what is iterated.
    Everything else — a compound assignment, a `[ref]` cast, a parameter with no default, a `++`,
    a name a command writes — is a write whose type is not written down beside it, and a write
    this cannot type is one it must refuse rather than look past: looking past it is what the
    whole-script scan did.

    The assigned expression is typed with no variable typing of its own, so `$b = $a` leaves `$b`
    untyped rather than chasing `$a`'s write in turn. That is what the scan did as well, and the
    chase is a recursion this would have to bound — `$x = $x` inside a loop is a cycle in it.

    Which occurrences are assignment targets is `refinery.lib.scripts.ps1.ast.assignment_of`'s to
    say, and asking it is what brings the two spellings a test of `write.parent` cannot see: a
    constrained target, whose type the constraint decides rather than the value — `[string]$q =
    'abc'` types `$q` as `String` and every member spelling below it reads against that — and a
    multi-assignment slot, where the value is the element standing opposite it.
    """
    if isinstance(write, Ps1Variable) and assignment_of(write) is not None:
        return _assigned_type(write, flow)
    parent = write.parent
    if isinstance(parent, Ps1ForEachLoop) and parent.variable is write:
        if write.scope is Ps1ScopeModifier.ENV:
            # Each element the loop stores is converted by the drive on its way in, so the answer
            # is the drive's String where the drive model settles what every element leaves and
            # nothing where one does not: an element whose text the host renders leaves the name
            # holding a string this cannot name, and an element that stores the empty string
            # removes the name rather than holding one, so a read inside the body observes `$null`
            # on that iteration.
            elements = _spelled_elements(parent.iterable)
            if elements is None:
                return None
            settled = [as_the_env_drive_holds(element) for element in elements]
            return ENV_DRIVE_TYPE if all(held is not None for held in settled) else None
        return _element_type(parent.iterable)
    return None


def _assigned_type(write: Ps1Variable, flow: Ps1VariableFlow) -> Ps1TypeName | None:
    """
    The type the assignment *write* is a target of puts into it, or `None` where it names none.

    What the assignment stores is `refinery.lib.scripts.ps1.ast.stored_value`'s to say. A cast on
    the target is a type constraint, and PowerShell converts to it rather than storing what was
    written — `[string]$q = 5` leaves a String — so a sealed constraint answers even for a slot
    whose value no expression spells. A constraint a subtype can satisfy converts nothing that is
    one already: `[object]$q = 'abc'` stores the String, whose type is the stored value's own, as
    it is where no constraint stands. A value that is not one is converted, and what the conversion
    builds is not named here: `[regex]$q = 'a+'` holds a Regex, and `[type]$q = 'int'` a type of
    the runtime's own beneath the one the constraint names.
    """
    stored = stored_value(write)
    if stored is None:
        return None
    if write.scope is Ps1ScopeModifier.ENV:
        return _env_store_type(write, stored)
    if stored.constraint is not None:
        constrained = resolve_type(stored.constraint)
        if constrained is None or type_is_sealed(constrained):
            return constrained
        value = stored.value
        held = resolve_expression_type(value) if isinstance(value, Expression) else None
        if held is None or is_assignable_to(held, constrained) is not True:
            return None
        return held
    if not isinstance(value := stored.value, Expression):
        return None
    return _stored_type(value, flow.semantic.binding_of(write))


def _stored_type(value: Expression, binding: Binding | None) -> Ps1TypeName | None:
    """
    The type an unconstrained write of *value* leaves under the name, or `None` where it names none.

    Where the binding carries no constraint that is just the value's own type. Where it carries one,
    the value is converted on the way in and the answer is the constraint's — but only from the
    point the constraint runs, which the ordering here does not settle, so the two are separated
    only where they disagree: a value already of the constrained type is stored unchanged whether or
    not the constraint is yet in force, and one of any other type is refused.
    """
    named = resolve_expression_type(value)
    return named if not constraint_converts(binding, value) else None


def constraint_converts(binding: Binding | None, value: Expression) -> bool:
    """
    Whether the binding's type constraint changes *value* before it is stored, so that what the name
    holds is not what the source wrote.

    `[string]$q = 5` stores an `ArgumentTypeConverterAttribute` on the *variable* rather than on the
    statement, so every later write is converted through it too: measured, `[string]$q = 5;
    $q = 1, 2, 3; Write-Output $q.Length` prints 5, because `$q` holds the String `1 2 3` rather
    than the array. A value whose own type is already the constrained one passes through untouched,
    which is what keeps `[string]$q = 'abc'` answering.

    Two constraints on one name are refused without asking which: which of them is in force at a
    given write is an ordering question, and the answer would have to be the value under whichever
    ran. `Binding.constraints` holds resolved types rather than spellings, so `[string]` written
    beside `[System.String]` is the one constraint it is and not two.
    """
    if binding is None or not binding.constraints:
        return False
    if len(binding.constraints) > 1:
        return True
    constrained = next(iter(binding.constraints))
    return constrained is None or resolve_expression_type(value) != constrained


def _declared_constraint_type(write: Node) -> Ps1TypeName | None:
    """
    The type a cast on *write*'s target constrains it to, when *write* is the target of a plain
    assignment that carries one — the `[string]` of `[string]$q = 5`. `None` for a target with no
    cast, or one reached through anything but a plain `=`: a compound assignment carries no fresh
    constraint and is answered by the value it accumulates. `None` as well for a target that names
    more than one type or attribute, as `[ValidateRange(1,5)][int]$x = 9` does: an attribute may
    refuse or transform what is stored, and a type further out converts the value first, neither
    of which one conversion to the type next to the variable describes.
    """
    if not isinstance(write, Ps1Variable):
        return None
    stored = stored_value(write)
    if stored is None or stored.constraint is None:
        return None
    if len(target_constraints(write)) > 1:
        return None
    return resolve_type(stored.constraint)


def value_under_declared_constraint(write: Node, value: Expression) -> Expression | None:
    """
    The literal a constrained assignment stores, when *write* is the target that declares the
    constraint: `[string]$q = 5` holds the String `5`, so a read of `$q` observes `'5'` and not the
    integer written. `None` where *write* carries no constraining cast, or where converting *value*
    to the constrained type is a question `refinery.lib.scripts.ps1.analysis.values.convert` does not
    settle — a collection to a String needs the session's `$OFS`, and a value the domain cannot read
    has no conversion at all.

    Only the declaring write is answered. A constraint converts a write only from the point it is in
    force, and which writes a constraint declared elsewhere reaches is an ordering question this does
    not settle; at the cast that installs the constraint there is none, because the cast that
    constrains the variable is the cast that converts the value written through it.
    """
    constrained = _declared_constraint_type(write)
    if constrained is None:
        return None
    outcome = convert(read(value), constrained)
    return None if outcome.may_throw else render(outcome.value)


def _spelled_elements(iterable: Expression | None) -> list[Expression] | None:
    """
    The elements a `foreach` iterable spells out, or `None` where it does not spell them: a string
    yields itself rather than its characters, which is measured.
    """
    if isinstance(iterable, (Ps1StringLiteral, Ps1HereString)):
        return [iterable]
    if not isinstance(iterable, Ps1ArrayLiteral) or not iterable.elements:
        return None
    if any(not isinstance(element, Expression) for element in iterable.elements):
        return None
    return list(iterable.elements)


def _element_type(iterable: Expression | None) -> Ps1TypeName | None:
    """
    The type of one element a `foreach` iterable yields, or `None` where its elements do not share
    one this can name.
    """
    elements = _spelled_elements(iterable)
    if elements is None:
        return None
    named = set()
    for element in elements:
        one = resolve_expression_type(element)
        if one is None:
            return None
        named.add(one)
    return named.pop() if len(named) == 1 else None
