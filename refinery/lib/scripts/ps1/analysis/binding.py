"""
How a call binds the arguments written in it to the parameters of the script function it calls, read
the way the 5.1 binder reads them, or refused where this cannot say.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from typing import Sequence

from refinery.lib.scripts.ps1.analysis.values import (
    NULL,
    Ps1Constant,
    Ps1Fact,
    convert,
    is_value,
    read,
    type_of,
)
from refinery.lib.scripts.ps1.ast import is_builtin_variable
from refinery.lib.scripts.ps1.data import named_type, resolve_type
from refinery.lib.scripts.ps1.model import (
    Expression,
    Ps1Attribute,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1IntegerLiteral,
    Ps1ParameterDeclaration,
    Ps1RealLiteral,
    Ps1ScopeModifier,
    Ps1ScriptBlock,
    Ps1TypeExpression,
    Ps1Variable,
)
from refinery.lib.scripts.ps1.token import parameter_name

_OBJECT = named_type('System.Object')
_STRING = named_type('System.String')

#: The parameter types measured to take the number a numeral written as a command argument spells,
#: rather than its spelling: `g 0x20` binds 32 to each of them.
_CONVERTED_FROM_THE_NUMBER = frozenset(named_type(name) for name in (
    'System.Byte',
    'System.Char',
    'System.Decimal',
    'System.Double',
    'System.Int32',
    'System.Int64',
))
_SWITCH = named_type('System.Management.Automation.SwitchParameter')

#: The parameter types 5.1 binds only a value of their own type to, where every other declared type
#: converts what it is given: a `Boolean` parameter refuses a String outright.
_BOUND_AS_THEY_ARE = frozenset({named_type('System.Boolean'), _SWITCH})

#: The arguments of a `Parameter` attribute this reads: the ones that say whether a call must bind
#: the parameter, and the ones that matter only to a call that is piped into, which a call this
#: binds is not. Any other argument, `Position` and `ParameterSetName` among them, changes what a
#: call binds in a way this does not read.
_PARAMETER_FLAGS = frozenset({
    'mandatory',
    'valuefrompipeline',
    'valuefrompipelinebypropertyname',
    'helpmessage',
})


class Ps1Binding(NamedTuple):
    """
    What a call of a script function binds: the value each declared parameter holds, keyed by its
    lowercased name, and the arguments no parameter takes, which the body reads as `$args`.
    """
    parameters: dict[str, Ps1Fact]
    remaining: tuple[Ps1Fact, ...]


class _Parameter(NamedTuple):
    key: str
    declaration: Ps1ParameterDeclaration
    mandatory: bool


class _Handed(NamedTuple):
    fact: Ps1Fact
    spelled: Expression | None


def bind_arguments(
    body: Ps1ScriptBlock,
    arguments: Sequence[Ps1CommandArgument | Expression],
    values: Sequence[Ps1Fact | None],
) -> Ps1Binding | None:
    """
    What a call handing *body* the *arguments* written in it binds, where the argument at each index
    evaluated to the fact at that index of *values*, and `None` stands for a parameter name written
    without a value. `None` where the 5.1 binder rejects the call, or binds it in a way this does
    not read. Measured on 5.1:

    - A parameter name binds the declared parameter it spells, whatever its case, or else the one
      declared parameter it is a prefix of: `-b` binds `$bar`, and `-ba` beside `$bar` and `$baz`
      is `AmbiguousParameter`.
    - A declared parameter is asked before a common one: in an advanced function `-e` binds a
      declared `$eval` rather than `-ErrorAction`.
    - A name written as `-b:'x'` takes the value after the colon, and one written as `-b 'x'` takes
      the argument after it; with no argument after it, the call is `MissingArgument`.
    - A positional argument binds the first declared parameter no name has bound: `g -b:'x' 'y'`
      binds `y` to `$a` of `g($a, $b)`. What is left over is `$args` in a plain function and
      `PositionalParameterNotFound` in an advanced one, and `$args` is an empty array in both
      where nothing is.
    - A parameter that declares a type holds what it is bound to converted to that type, as a cast
      converts it — `g([int]$k)` called with `'41'` holds 42, and with `'abc'` the call fails —
      except a `Boolean`, which binds only a value of its own type.

    Refused besides: a name no declared parameter takes, which a plain function hands to `$args`
    together with the value after it and an advanced one rejects or binds to a common parameter; a
    parameter bound twice; a switch, whose value no fact holds; a parameter named `$args`, which the
    leftover arguments are bound to as well; a splat; a dynamic parameter block; a default this
    cannot read; a mandatory parameter left unbound; and every attribute but a bare `CmdletBinding`
    and a `Parameter` carrying only the flags in `_PARAMETER_FLAGS`.
    """
    if body.dynamicparam_block is not None:
        return None
    block = body.param_block
    if block is None:
        declared: list[_Parameter] = []
        advanced = False
    else:
        if any(
            attribute.name.lower() != 'cmdletbinding'
            or attribute.positional_args
            or attribute.named_args
            for attribute in block.attributes
        ):
            return None
        parameters = [_declared(declaration) for declaration in block.parameters]
        if any(parameter is None for parameter in parameters):
            return None
        declared = [parameter for parameter in parameters if parameter is not None]
        advanced = bool(block.attributes) or any(
            isinstance(attribute, Ps1Attribute)
            for parameter in block.parameters
            for attribute in parameter.attributes
        )
    if len({parameter.key for parameter in declared}) != len(declared):
        return None
    named: dict[str, _Handed] = {}
    positional: list[_Handed] = []
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        value = values[index]
        index += 1
        if (
            not isinstance(argument, Ps1CommandArgument)
            or argument.kind is Ps1CommandArgumentKind.POSITIONAL
        ):
            spelled = argument.value if isinstance(argument, Ps1CommandArgument) else argument
            if value is None or isinstance(spelled, Ps1Variable) and spelled.splatted:
                return None
            positional.append(_Handed(value, spelled))
            continue
        parameter = _named_by(argument.name, declared)
        if parameter is None or parameter.key in named:
            return None
        spelled = argument.value
        if argument.kind is Ps1CommandArgumentKind.SWITCH:
            if index >= len(arguments):
                return None
            following = arguments[index]
            if isinstance(following, Ps1CommandArgument):
                if following.kind is not Ps1CommandArgumentKind.POSITIONAL:
                    return None
                spelled = following.value
            else:
                spelled = following
            value = values[index]
            index += 1
        if value is None:
            return None
        named[parameter.key] = _Handed(value, spelled)
    bound: dict[str, Ps1Fact] = {}
    unbound = iter(positional)
    for parameter in declared:
        handed = named.get(parameter.key)
        if handed is None:
            handed = next(unbound, None)
        if handed is None:
            if parameter.mandatory:
                return None
            default = _default_of(parameter.declaration)
            if default is None:
                return None
            handed = _Handed(default, None)
        held = _held(parameter.declaration, handed)
        if held is None:
            return None
        bound[parameter.key] = held
    remaining = tuple(handed.fact for handed in unbound)
    if advanced and remaining:
        return None
    return Ps1Binding(bound, remaining)


def _declared(declaration: Ps1ParameterDeclaration) -> _Parameter | None:
    """
    The parameter *declaration* declares, or `None` where it is one this does not bind: a name that
    is not a plain variable or is `$args`, a switch, or an attribute this does not read.
    """
    variable = declaration.variable
    if not isinstance(variable, Ps1Variable) or variable.scope is not Ps1ScopeModifier.NONE:
        return None
    if variable.name.lower() == 'args':
        return None
    mandatory = False
    for attribute in declaration.attributes:
        if isinstance(attribute, Ps1TypeExpression):
            if resolve_type(attribute.name) == _SWITCH:
                return None
            continue
        if attribute.name.lower() != 'parameter' or attribute.positional_args:
            return None
        for name, value in attribute.named_args:
            flag = name.lower()
            if flag not in _PARAMETER_FLAGS:
                return None
            if flag != 'mandatory':
                continue
            if value is None or is_builtin_variable(value, {'true'}):
                mandatory = True
            elif not is_builtin_variable(value, {'false'}):
                return None
    return _Parameter(variable.name.lower(), declaration, mandatory)


def _named_by(written: str, declared: Sequence[_Parameter]) -> _Parameter | None:
    """
    The declared parameter the name *written* binds: the one it spells in full, or else the one it
    is a prefix of. `None` where it spells none and is a prefix of none or of more than one.
    """
    name = parameter_name(written)
    if not name:
        return None
    for parameter in declared:
        if parameter.key == name:
            return parameter
    prefixed = [parameter for parameter in declared if parameter.key.startswith(name)]
    if len(prefixed) != 1:
        return None
    return prefixed[0]


def _default_of(declaration: Ps1ParameterDeclaration) -> Ps1Fact | None:
    """
    What an unbound parameter holds: `$null` where it declares no default, the value its default
    spells, or `None` where the default is not one the source pins.
    """
    default = declaration.default_value
    if default is None:
        return NULL
    fact = read(default)
    return fact if is_value(fact) else None


def _held(declaration: Ps1ParameterDeclaration, handed: _Handed) -> Ps1Fact | None:
    """
    What the parameter *declaration* declares holds when it is bound to what was *handed*: the
    value itself where no type is declared, or the value converted to the one type that is. `None`
    where the binder rejects the value or this cannot say what the conversion gives.

    A numeral written as a command argument keeps its spelling as its text
    (`refinery.lib.scripts.ps1.model.Ps1IntegerLiteral.as_argument`), and a String parameter takes
    that text where the types in `_CONVERTED_FROM_THE_NUMBER` take the number: measured, `g 0x10`
    binds `0x10` to `g([string]$s)` and 16 to `g([byte]$k)`, while `g($a)` holds a value `"[$a]"`
    writes as `[16]`. What another declared type makes of such a numeral is not read here, so it
    is not bound.
    """
    value = handed.fact
    spelled = handed.spelled
    numeral = None
    if isinstance(spelled, (Ps1IntegerLiteral, Ps1RealLiteral)) and spelled.as_argument:
        numeral = spelled
    declared = [
        resolve_type(constraint.name) for constraint in declaration.attributes
        if isinstance(constraint, Ps1TypeExpression)
    ]
    if not declared:
        return value
    if len(declared) > 1:
        return None
    target, = declared
    if target is None:
        return None
    if numeral is not None and target != _OBJECT and target not in _CONVERTED_FROM_THE_NUMBER:
        return Ps1Constant(_STRING, numeral.raw) if target == _STRING else None
    if target in _BOUND_AS_THEY_ARE:
        return value if type_of(value) == target else None
    if target == _OBJECT:
        return value
    outcome = convert(value, target)
    if outcome.may_throw or not is_value(outcome.value):
        return None
    return outcome.value
