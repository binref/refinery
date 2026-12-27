"""
Evaluate user-defined PowerShell functions called with constant arguments.
"""
from __future__ import annotations

from collections import ChainMap, defaultdict
from typing import TYPE_CHECKING, NamedTuple, NoReturn

if TYPE_CHECKING:
    from typing import Any, Callable, Hashable, Iterable, Mapping, Sequence

    from refinery.lib.scripts.ps1.analysis.callgraph import Ps1CallSite

from refinery.lib.scripts import (
    Block,
    Node,
    Statement,
    Transformer,
    _clone_node,
    canonical,
    tree_root,
)
from refinery.lib.scripts.ps1.analysis.binding import Ps1Binding, bind_arguments
from refinery.lib.scripts.ps1.analysis.blocks import reads_one_of, runs_alike_in_the_scope_around_it
from refinery.lib.scripts.ps1.analysis.cache import Ps1ModelCache, model_cache
from refinery.lib.scripts.ps1.analysis.commands import CommandKind, Denotation, Ps1CommandModel
from refinery.lib.scripts.ps1.analysis.effects import (
    is_a_library,
    opens_a_redirection_target,
    takes_output_away,
)
from refinery.lib.scripts.ps1.analysis.identity import object_sources
from refinery.lib.scripts.ps1.analysis.model import (
    Binding,
    Ps1NameSet,
    Ps1SemanticModel,
    is_write_occurrence,
    occurrence_role,
)
from refinery.lib.scripts.ps1.analysis.separator import OFS_FALLBACK, OFS_NAME
from refinery.lib.scripts.ps1.analysis.textops import (
    convert_method,
    decoded_text,
    join_operator,
    like_operator,
    match_operator,
    math_method,
    replace_operator,
    split_operator,
    split_unary,
    string_method,
    string_static,
)
from refinery.lib.scripts.ps1.analysis.values import (
    NULL,
    UNKNOWN,
    Ps1Array,
    Ps1Constant,
    Ps1Fact,
    Ps1ValueSettings,
    apply,
    apply_unary,
    array_element,
    convert,
    convert_as,
    elements_of,
    frozen,
    integer_of,
    invariant_text,
    is_value,
    make_string_literal,
    null_expression,
    read,
    read_operand,
    render,
    survives_being_written,
    switch_matches,
    text_of,
    truth_of,
    type_of,
)
from refinery.lib.scripts.ps1.analysis.world import (
    WorldRole,
    measure_world,
    runs_code_supplied_as_data,
)
from refinery.lib.scripts.ps1.ast import (
    MATCH_OPERATORS,
    get_body,
    get_command_name,
    get_member_name,
    is_builtin_variable,
    is_piped_into,
    normalize_command_name,
    stands_in_a_stream,
    unwrap_parens,
    writes_nothing_as_a_statement,
)
from refinery.lib.scripts.ps1.data import (
    PS1_KNOWN_VARIABLES,
    SIMPLE_IDENTIFIER,
    is_type,
    named_type,
    resolve_type,
)
from refinery.lib.scripts.ps1.deobfuscation.constants import PS1_ENGINE_VARIABLES
from refinery.lib.scripts.ps1.deobfuscation.helpers import (
    Ps1Code,
    detect_encoding_chain,
    extract_foreach_scriptblock,
    holds_no_statement,
    read_code,
    runs_as_nothing,
    too_large_to_write,
)
from refinery.lib.scripts.ps1.deobfuscation.removal import Ps1RemovalPlan, Ps1RemovalPlans
from refinery.lib.scripts.ps1.deobfuscation.substitution import (
    carried_redirections,
    substitute_list,
    substitute_statement,
    substituted,
)
from refinery.lib.scripts.ps1.dotnet import Ps1TypeName
from refinery.lib.scripts.ps1.model import (
    Expression,
    Ps1AccessKind,
    Ps1ArrayExpression,
    Ps1ArrayLiteral,
    Ps1AssignmentExpression,
    Ps1BinaryExpression,
    Ps1BreakStatement,
    Ps1CastExpression,
    Ps1ClassDefinition,
    Ps1CommandArgument,
    Ps1CommandArgumentKind,
    Ps1CommandInvocation,
    Ps1ContinueStatement,
    Ps1DoLoop,
    Ps1EnumDefinition,
    Ps1ExpandableHereString,
    Ps1ExpandableString,
    Ps1ExpressionStatement,
    Ps1ForEachLoop,
    Ps1ForLoop,
    Ps1FunctionDefinition,
    Ps1HereString,
    Ps1IfStatement,
    Ps1IndexExpression,
    Ps1IntegerLiteral,
    Ps1InvokeMember,
    Ps1MemberAccess,
    Ps1ParenExpression,
    Ps1Pipeline,
    Ps1PipelineElement,
    Ps1RealLiteral,
    Ps1ReturnStatement,
    Ps1ScopeModifier,
    Ps1Script,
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
from refinery.lib.scripts.ps1.options import eval_is_trusted

_MAX_INTERPRETER_ITERATIONS = 100_000
_MAX_INTERPRETER_STRING_LEN = 1_000_000
_MAX_INTERPRETER_DEPTH = 64

#: The depth a value's own nesting may not exceed. A fold that builds one — `for () { $a = ,$a }` —
#: spells it back as a literal recursion this deep, so the run's budget goes to the refusal instead.
_MAX_INTERPRETER_NESTING = 100

#: How many array elements, and how many String characters, the interpreter builds in the time one
#: step of its budget takes. Measured: a pass of a loop takes about 25 µs, building an array with
#: identity about 45 ns per element and copying a String about 45 µs per million characters. A
#: value built is charged one step per this many, so a loop that appends to what it holds pays for
#: every copy it makes, and the budget bounds its time as it bounds any other loop's.
_ELEMENTS_PER_STEP = 512
_CHARACTERS_PER_STEP = 0x80000

#: What a script may read unseen before the cache of one run has said otherwise: nothing.
_NOTHING_UNSEEN = Ps1NameSet(False, frozenset())

#: What a script that runs code the tree cannot show may read unseen: every name, the answer the
#: prefix evaluator gives `_names_a_reader_may_observe` where
#: `_runs_code_the_tree_cannot_see` has found such a site.
_EVERY_NAME_UNSEEN = Ps1NameSet(True, frozenset())

_OBJECT = named_type('System.Object')
_OBJECT_ARRAY = named_type('System.Object[]')
_STRING = named_type('System.String')
_CHAR = named_type('System.Char')
_BOOLEAN = named_type('System.Boolean')
_INT32 = named_type('System.Int32')
_DOUBLE = named_type('System.Double')
_DECIMAL = named_type('System.Decimal')

_TRUE = Ps1Constant(_BOOLEAN, True)
_FALSE = Ps1Constant(_BOOLEAN, False)
_ONE = Ps1Constant(_INT32, 1)
_EMPTY = Ps1Constant(_STRING, '')

#: The element types whose arrays `New-Object` fills with the zero of the type, which is what a cast
#: of `$null` to each converts to; an array of a reference type holds `$null` in every cell instead.
_ZEROED_ELEMENTS = frozenset(named_type(name) for name in (
    'System.Boolean',
    'System.Byte',
    'System.Char',
    'System.Double',
    'System.Int16',
    'System.Int32',
    'System.Int64',
    'System.SByte',
    'System.UInt16',
    'System.UInt32',
    'System.UInt64',
))
_NULLED_ELEMENTS = frozenset({_OBJECT, _STRING})

#: The compound assignments, each the binary operator it applies between what the name holds and
#: what it is given.
_COMPOUND_OPERATORS = {
    '+=': '+',
    '-=': '-',
    '*=': '*',
    '/=': '/',
    '%=': '%',
}

#: The string operators by every spelling 5.1 accepts, each mapped to the operation it names,
#: whether the case of a text counts, and whether its answer is negated: the bare spelling and the
#: `-i` one ignore the case and the `-c` one keeps it.
_STRING_OPERATORS: dict[str, tuple[str, bool, bool]] = {
    F'-{prefix}{negation}{base}': (base, prefix == 'c', negation == 'not')
    for base, negations in (
        ('split', ('',)),
        ('replace', ('',)),
        ('match', ('', 'not')),
        ('like', ('', 'not')),
        ('contains', ('', 'not')),
        ('in', ('', 'not')),
    )
    for negation in negations
    for prefix in ('', 'i', 'c')
}


class _Nothing(Ps1Fact):
    """
    What a statement, a call or a pipeline that wrote nothing evaluates to, which 5.1 keeps apart
    from `$null`: measured, after `function g { }; $x = g`, `@($x).Count` is 0 where
    `@($null).Count` is 1, a pipeline and a `foreach` over `$x` run no pass, and a bare `$x` writes
    nothing. An assignment keeps it as it is; an operator, a conversion and a parameter bound to it
    read it as `$null`, and so does an element of a comma list. It has no spelling.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return 'NOTHING'


_NOTHING = _Nothing()


class _MatchTable(Ps1Fact):
    """
    The `$Matches` automatic variable, the `System.Hashtable` a successful `-match` leaves behind.
    It holds the whole match under the Int32 key `0` and each group that took part under its own
    number, every value a String. It answers a subscript and nothing else: a script reads its
    captures as `$Matches[<n>]`, so an index into it is honoured, and every other use — coercing it
    to text, adding to it, spelling it back as a value — reaches the value module as a fact it names
    nothing for, which stops a fold at the first step that would need a hashtable this does not
    model rather than inventing one.
    """

    __slots__ = ('entries',)

    def __init__(self, entries: dict[int, str]):
        self.entries = entries


#: The lowercased name of the `$Matches` automatic variable in the interpreter's scope.
_MATCHES_NAME = 'matches'


def _variable_key(name: str) -> str:
    """
    The key the interpreter holds the variable *name* under: its lowercased name, where `$PSItem`
    is the pipeline variable `$_` under a second name, measured: `1, 2 | % { $PSItem = 9; $_ }`
    writes `9` twice.
    """
    key = name.lower()
    return '_' if key == 'psitem' else key


#: Every name the engine supplies a value for that an isolated body does not carry: the automatic
#: variables, the session defaults and the known session and preference variables,
#: `$FormatEnumerationLimit`, `$ErrorView` and the `$Maximum*Count` scalars among them. A read of
#: one before the emulated body writes it is refused rather than answered `$null`, since `$null` is
#: not what the host holds — measured, 5.1 reads `$FormatEnumerationLimit` as `4`, so
#: `$FormatEnumerationLimit + 1` is `5` and not `1`, and `'x' + $ErrorView` is `xNormalView`.
_ENGINE_SUPPLIED_VARIABLES = PS1_ENGINE_VARIABLES | frozenset(PS1_KNOWN_VARIABLES)


def _equals(left: Ps1Fact, right: Ps1Fact) -> bool:
    """
    What `Object.Equals` answers for two values the domain holds, short of a `Decimal`: an array is
    equal only to itself, two values of one type are equal where their values are, and a Double is
    equal to another by its number, so the two zeros are equal and NaN is equal to NaN.
    """
    if left is right:
        return True
    if not isinstance(left, Ps1Constant) or not isinstance(right, Ps1Constant):
        return False
    if left.type != right.type:
        return False
    here, there = left.payload, right.payload
    if isinstance(here, float) and isinstance(there, float):
        return here == there or here != here and there != there
    return left == right


def _read(value: Ps1Fact) -> Ps1Fact:
    """
    What an operator, a conversion, a method and a parameter read *value* as: nothing written is
    `$null` to every one of them.
    """
    return NULL if value is _NOTHING else value


def _thawed(fact: Ps1Fact) -> Ps1Fact:
    """
    *fact* as the emulated script holds it. An array value read off the source or built by an
    operation becomes an array with identity, so that a store into it is seen through every name
    that holds it: each evaluation of a literal builds a new array on the host, and so does each
    operation that builds one. An array that already has identity is that array, inside a new one
    as much as on its own, which is what keeps `@(0) + (,$i)` holding the array `$i` holds.

    The test is on the class rather than through `isinstance`, because it runs once per element of
    every array an append builds and no class derives from `Ps1Constant`.
    """
    if type(fact) is not Ps1Constant or type(fact.payload) is not tuple:
        return fact
    return Ps1Array(fact.type, [
        one if type(one) is not Ps1Constant or type(one.payload) is not tuple else _thawed(one)
        for one in fact.payload
    ])


def _bound_names(binding: Ps1Binding) -> dict[str, Ps1Fact]:
    """
    The names a body runs with under *binding*: each parameter, and `$args` holding what no
    parameter took. A value read off the source is a new value on every call, so an array argument
    or default is a new array each time; an array the caller holds is that array, as on the host.
    """
    names = {key: _thawed(value) for key, value in binding.parameters.items()}
    names['args'] = Ps1Array(_OBJECT_ARRAY, [_thawed(one) for one in binding.remaining])
    return names


def _collapse(stream: list[Ps1Fact]) -> Ps1Fact:
    """
    The value a success stream is where a statement, a call or a pipeline produces it: nothing for
    an empty stream, the one object it holds, or an `Object[]` of them all.
    """
    if not stream:
        return _NOTHING
    if len(stream) == 1:
        return stream[0]
    return Ps1Array(_OBJECT_ARRAY, list(stream))


def _spelled(value: Ps1Fact) -> Expression | None:
    """
    The expression that spells a computed value, or `None` where nothing does. A value leaves the
    interpreter as the one it holds at that moment
    (`refinery.lib.scripts.ps1.analysis.values.frozen`) and only where the fact it is reads back
    from the spelling `render` writes, so a spelling that would fold out as a different value
    refuses rather than installs. A `Decimal` whose places a numeral standing in for it would lose
    is refused (`survives_being_written`), and so is a value nested deeper than
    `_MAX_INTERPRETER_NESTING`. Nothing written has no spelling: measured, `@(g).Count` is 0 for a
    body that writes nothing and 1 for `@($null)`. An array the value reaches by more than one
    route is refused too (`_spells_a_shared_container`), and so is a collection too large for any
    pass to write (`refinery.lib.scripts.ps1.deobfuscation.helpers.too_large_to_write`).
    """
    if value is _NOTHING or _deeper_than_the_nesting_bound(value) or too_large_to_write(value):
        return None
    if _spells_a_shared_container(value):
        return None
    fact = frozen(value)
    if not survives_being_written(fact):
        return None
    expression = render(fact)
    if expression is None:
        return None
    return expression if read(expression) == fact else None


def _written_in_place_of(call: Node, stream: list[Ps1Fact]) -> Ps1Fact:
    """
    The value whose spelling, written where *call* stands, hands on what the call wrote to
    *stream*: the value the call produces, except where the call stands in a stream and wrote one
    collection as one object, which only a collection holding it hands on there. See
    `refinery.lib.scripts.ps1.ast.stands_in_a_stream`.
    """
    if len(stream) == 1 and elements_of(stream[0]) is not None and stands_in_a_stream(call):
        return Ps1Array(_OBJECT_ARRAY, [stream[0]])
    return _collapse(stream)


def _deeper_than_the_nesting_bound(value: Ps1Fact) -> bool:
    """
    Whether *value* nests collections deeper than `_MAX_INTERPRETER_NESTING`, which is asked of
    every collection the interpreter builds: a fold that builds one this deep spells it back as a
    literal just as deep, so the refusal is paid at the construction rather than in the spelling.

    The deepest route through a container is asked once per container: a value the interpreter
    builds by sharing one, which the memo answers at no cost in nodes, would otherwise be walked
    once per route through it, and a value built by doubling a shared container grows those routes
    exponentially while its containers grow not at all. A container that holds itself spells no
    literal at all, which this counts as deeper than the bound.
    """
    return _deepest_nesting(value, {}, set()) > _MAX_INTERPRETER_NESTING


def _deepest_nesting(value: Ps1Fact, memo: dict[int, int], measuring: set[int]) -> int:
    elements = elements_of(value)
    if elements is None:
        return 0
    if id(value) not in memo:
        if id(value) in measuring:
            memo[id(value)] = _MAX_INTERPRETER_NESTING + 1
        else:
            measuring.add(id(value))
            deepest = max(
                (_deepest_nesting(one, memo, measuring) for one in elements),
                default=0,
            )
            measuring.discard(id(value))
            memo[id(value)] = 1 + deepest
    return memo[id(value)]


class _Ps1InterpreterError(Exception):
    pass


class _BudgetExhausted(_Ps1InterpreterError):
    """
    The run spent its step budget. Unlike any other refusal, this one costs the whole budget to
    reach, which is why a driver remembers it.
    """


class _ReturnSignal(Exception):
    """
    A `return` unwinding to the block it leaves, carrying the success **stream** written up to that
    point rather than the value it collapses to.

    The stream is what it has to be, for the reason `_Ps1Interpreter.emit` states: collapsing here
    and letting the catcher re-assemble runs one object through the same lossy step twice, and
    `return ,($x, $y)` then hands out the two values where the bare expression hands out the one
    array. A `return` writes to the stream exactly as the expression alone does, so it must reach
    its catcher in the same shape.
    """
    def __init__(self, stream: list[Ps1Fact]):
        self.stream = stream


class InvokeExpression(Exception):
    """
    Raised when the interpreter encounters `Invoke-Expression` with a string argument. Instead of
    attempting to execute the string (which may contain constructs the interpreter cannot handle),
    the string is propagated upward so the function evaluator can emit it as a literal replacement.
    *site* is the command that hands the code out: the `Invoke-Expression` itself, or the call of a
    function whose body handed it out in turn.
    """
    def __init__(self, code: str, site: Node, parsed: Ps1Code | None = None):
        self.code = code
        self.site = site
        self._parsed = parsed
        self._parse_tried = parsed is not None

    @property
    def parsed(self) -> Ps1Code | None:
        """
        What the code reads as, or `None` where the parser gives up on it. The code may be a whole
        payload, so it is parsed once, for whichever question asks first.
        """
        if not self._parse_tried:
            self._parse_tried = True
            self._parsed = read_code(self.code)
        return self._parsed


class _JumpSignal(Exception):
    """
    A `break` or `continue` unwinding towards the loop it leaves, carrying the label it names or
    `None` where it names none. 5.1 routes one by label: unlabelled, it leaves the innermost loop
    the emulation runs; labelled, the loop whose label it names — which a loop this holds none of
    must pass on rather than answer for the scope outside it.
    """
    def __init__(self, label: str | None):
        self.label = label


class _BreakSignal(_JumpSignal):
    pass


class _ContinueSignal(_JumpSignal):
    pass


def _jump_label(jump: Ps1BreakStatement | Ps1ContinueStatement) -> str | None:
    """
    The label a `break` or `continue` names, lowercased the way a loop label is stored. A label this
    cannot read is refused rather than read as none: a jump that names anything acts on a loop
    outside the spelling this holds. A label spelled with its colon names nothing: measured, the
    host reads `break :outer` as an unlabelled break wherever it stands, acting on the construct
    it is written in, so the colon spelling is the unlabelled one here too.
    """
    label = jump.label
    if label is None:
        return None
    if isinstance(label, Ps1StringLiteral) and label.is_bare_word:
        if label.value.startswith(':'):
            return None
        return label.value.lower()
    raise _Ps1InterpreterError


def _takes_the_jump(signal: _JumpSignal, loop_label: str | None) -> bool:
    """
    Whether the loop *loop_label* names is the one *signal* leaves: an unlabelled jump leaves the
    innermost loop, and a labelled one the loop whose label it names.
    """
    if signal.label is None:
        return True
    return loop_label is not None and loop_label[1:].lower() == signal.label


def _strict_v2_may_be_in_force(cache: Ps1ModelCache) -> bool:
    """
    Whether `Set-StrictMode -Version 2` may be in force where a driver emulates a body, under which
    the object adapter's faked `Count` on `$null` raises.
    """
    return cache.faults.strict_mode_v2_may_be_in_force()


def _unset_reads_refused(
    script: Ps1Script,
    cache: Ps1ModelCache,
    bound_elsewhere: frozenset[str] = frozenset(),
) -> Ps1NameSet:
    """
    The names a read of which, before the emulated code writes them, is not the `$null` 5.1 reads a
    never-assigned name as on a script run of its own; the interpreter refuses those reads.

    It is every name where `Set-StrictMode` may be in force, under which such a read is an error;
    where the script writes a name no reader can spell, which may be any of them; and where code the
    script runs from data may assign any of them — under a run that does not trust eval, any such
    code (`_runs_code_the_tree_cannot_see`), and under one that does, a payload the run can read
    and has not spliced yet, such as `iex '$u = 5'`: a run that trusts eval assumes that code it
    cannot read leaves the script's names alone, and code it can read is no such code. Otherwise it
    is *bound_elsewhere*, the names a write outside the emulated code may have bound first, and the
    parameters the script declares, which the invocation that runs it binds.
    """
    if eval_is_trusted(cache.options):
        runs_code = _runs_a_payload_it_can_read(script, cache)
    else:
        runs_code = _runs_code_the_tree_cannot_see(script, cache)
    every_name = (
        runs_code
        or cache.faults.strict_mode_may_be_in_force()
        or cache.model.writes_unreadable_names
    )
    if every_name:
        return _EVERY_NAME_UNSEEN
    parameters = () if script.param_block is None else script.param_block.parameters
    declared = frozenset(
        parameter.variable.name.lower() for parameter in parameters
        if isinstance(parameter.variable, Ps1Variable)
    )
    return Ps1NameSet(False, bound_elsewhere | declared)


def _runs_a_payload_it_can_read(script: Ps1Script, cache: Ps1ModelCache) -> bool:
    """
    Whether a command in *script* runs code supplied as data whose text the source spells as a
    String, handed as an argument or piped in: `iex '$u = 5'` and `'$u = 5' | iex`. Such code is
    not the code a run that trusts eval excuses, because it can be read, and what it assigns is
    assigned by the script.
    """
    commands = cache.commands
    for invocation in script.walk():
        if not isinstance(invocation, Ps1CommandInvocation):
            continue
        if commands.world_role(invocation) is not WorldRole.LEAK:
            continue
        handed: list[Node | None] = [
            argument.value if isinstance(argument, Ps1CommandArgument) else argument
            for argument in invocation.arguments
        ]
        element = invocation.parent
        pipeline = None if element is None else element.parent
        if isinstance(element, Ps1PipelineElement) and isinstance(pipeline, Ps1Pipeline):
            position = next(
                index for index, one in enumerate(pipeline.elements) if one is element
            )
            if position > 0:
                handed.append(pipeline.elements[position - 1].expression)
        if any(text_of(read(one)) is not None for one in handed):
            return True
    return False


#: The variables the engine reads by itself, so that code depends on the value one holds where it
#: runs without naming it: `$OFS` joins an array converted to a string, and a preference decides
#: what a command does with an error or a message.
_READ_BY_THE_ENGINE = PS1_ENGINE_VARIABLES | frozenset(PS1_KNOWN_VARIABLES)


def _is_the_last_statement(script_block: Ps1ScriptBlock, site: Node) -> bool:
    """
    Whether *site* is the whole of the last thing *script_block* does, which is the one position
    where the code it hands out stands in for everything the body does from there on: its last
    statement, or the value its last statement returns, with nothing but a `return` of no value
    after it.
    """
    body = list(script_block.body)
    while body and isinstance(body[-1], Ps1ReturnStatement) and body[-1].pipeline is None:
        body.pop()
    if not body:
        return False
    last = body[-1]
    if isinstance(last, Ps1ExpressionStatement):
        return last.expression is site
    if isinstance(last, Ps1ReturnStatement) and last.pipeline is not None:
        return unwrap_parens(last.pipeline) is site
    return False


def _runs_nothing(code: Ps1Code) -> bool:
    """
    Whether the code a function's body hands to `Invoke-Expression` runs no statement of its own,
    while the command raises an error over it: it does not parse, or it is the empty text, which
    the binder rejects. Other text without a statement the interpreter runs as nothing
    (`_Ps1Interpreter._eval_iex`). Measured, what the command raises inside the function ends only
    the statement it stands in there, and the caller's statement still finishes: `$x = 5; $x = g`
    leaves `$x` empty, where `$x = Invoke-Expression '}{'` written at the call keeps 5. Run in a
    block of its own by `&`, the command ends the block's statement again, and leaves `$?` set as
    the call does.
    """
    return not code.parses or holds_no_statement(code.script)


class _FunctionTable(NamedTuple):
    """
    The commands a run may call by name. `live` holds the definition each name denotes where the
    run began, for the names whose definition there this can tell. `defined` holds every name the
    script defines: a call of one that `live` lacks is refused, because the name may denote a
    definition of the script there, and reading it as the cmdlet the name would otherwise run
    guesses. `denotes` answers, for a call standing in the tree the table was built for, what the
    script's command model says its name denotes there, and `None` for any other call. `aliases` is
    `refinery.lib.scripts.ps1.analysis.commands.Ps1CommandModel.alias_targets` of that script.
    """
    live: Mapping[str, Ps1FunctionDefinition]
    defined: frozenset[str]
    denotes: Callable[[Ps1CommandInvocation], Denotation | None]
    aliases: Mapping[str, str | None]

    def runs_a_function(self, call: Ps1CommandInvocation) -> bool:
        """
        Whether the name of *call* denotes a function where it stands, which an alias of the same
        name outranks.
        """
        denotation = self.denotes(call)
        return denotation is not None and denotation.kind is CommandKind.FUNCTION

    def runs_the_cmdlet(self, call: Ps1CommandInvocation) -> str | None:
        """
        The lowercased name of the cmdlet *call* runs, by its own name or through an alias, or
        `None` where it runs something else or this cannot tell. A name is the command it denotes
        and not the one its spelling suggests: `Set-Alias iex Write-Output` makes `iex` write its
        argument, and `New-Obj-ect` is no command at all.
        """
        denotation = self.denotes(call)
        if denotation is None or denotation.target is None:
            return None
        if denotation.kind not in (CommandKind.ALIAS, CommandKind.CMDLET):
            return None
        cmdlet = denotation.target.lower()
        return None if normalize_command_name(cmdlet) in self.defined else cmdlet


def _denotations(
    commands: Ps1CommandModel | None,
    script: Node | None,
) -> Callable[[Ps1CommandInvocation], Denotation | None]:
    """
    What a call standing in *script* denotes by the command model *commands* of that script, and
    `None` for a call standing anywhere else.
    """
    if commands is None or script is None:
        return lambda _: None
    return lambda call: commands.denotation(call) if tree_root(call) is script else None


def _no_functions(cache: Ps1ModelCache, script: Node) -> _FunctionTable:
    """
    The table of a run that may call no function of the script but reads the names of the commands
    it calls by the command model of *script*.
    """
    commands = cache.commands
    return _FunctionTable({}, frozenset(), _denotations(commands, script), commands.alias_targets())


_NO_FUNCTIONS = _FunctionTable({}, frozenset(), _denotations(None, None), {})


def _runs_alike_where_the_call_stands(
    parsed: Ps1Script,
    function: Ps1FunctionDefinition,
    bound: Iterable[str],
    functions: _FunctionTable,
    own_scope: bool = True,
) -> bool:
    """
    Whether the code a function's body hands to `Invoke-Expression`, parsed to *parsed*, does the
    same where the call of the function stands, which is where an evaluator that hands it on puts
    it, as in the function's scope, where 5.1 runs it. Without *own_scope* the code is put there in
    a block of its own, run by `&`, which opens a child scope of the call site as the call of the
    function does, so what the code writes ends with that scope in both. It has to run alike in
    that scope rather than the function's
    (`refinery.lib.scripts.ps1.analysis.blocks.runs_alike_in_the_scope_around_it`) and read no
    variable the call binds: one in *bound*, the names the evaluated call holds, or one the body
    writes anywhere, its parameters included. Such a read finds the function's binding where 5.1
    runs the code, and whatever the caller holds where the code is put; measured, this writes x:

        function B { $r = 'x'; Invoke-Expression '$r' }; Write-Host (B)

    A read is one however the name is spelled: a variable, or a string that `Get-Variable` or the
    session state is handed. And it is one wherever it runs from the code: the body of a function of
    *functions* that the code calls reads the names of whatever scope calls it. The body must not
    set a variable the engine reads by itself either, which the code reads without naming it.
    """
    if not runs_alike_in_the_scope_around_it(parsed, functions.aliases, own_scope):
        return False
    written = set() if function.body is None else {
        node.name.lower()
        for node in function.body.walk()
        if isinstance(node, Ps1Variable)
        and is_write_occurrence(node)
        and not is_builtin_variable(node)
    }
    if not written.isdisjoint(_READ_BY_THE_ENGINE):
        return False
    names = written.union(name.lower() for name in bound)
    if not names:
        return True
    pending: list[Node] = [parsed]
    reached: set[int] = set()
    while pending:
        for node in pending.pop().walk():
            if reads_one_of(node, names):
                return False
            if not isinstance(node, Ps1CommandInvocation):
                continue
            name = get_command_name(node)
            callee = None if name is None else functions.live.get(normalize_command_name(name))
            if callee is None or callee.body is None or id(callee) in reached:
                continue
            reached.add(id(callee))
            pending.append(callee.body)
    return True


def _rebind(env: dict[str, Ps1Fact], key: str, bound: bool, held: Ps1Fact) -> None:
    if bound:
        env[key] = held
    else:
        del env[key]


def _refill(elements: list[Ps1Fact], index: int, held: Ps1Fact) -> None:
    elements[index] = held


class _StoreJournal:
    """
    What the stores of a run overwrote since the journal was last cleared, so that `undo` gives back
    every variable and every array element as it stood then: a binding records the value the name
    held, or that it held none, and an element store the value in its slot. The undo plays the
    record back latest first, so a name stored twice gets the value from before the first store.
    What it costs is one entry per store, where a copy of the state would cost every variable and
    every element the run holds.
    """

    def __init__(self):
        self._entries: list[tuple] = []

    def binding(self, env: dict[str, Ps1Fact], key: str) -> None:
        self._entries.append((_rebind, env, key, key in env, env.get(key, NULL)))

    def element(self, elements: list[Ps1Fact], index: int) -> None:
        self._entries.append((_refill, elements, index, elements[index]))

    def clear(self) -> None:
        self._entries.clear()

    def undo(self) -> None:
        for restore, *arguments in reversed(self._entries):
            restore(*arguments)
        self._entries.clear()


class _Ps1Interpreter:
    """
    Runs a script block over values of `refinery.lib.scripts.ps1.analysis.values`: every operator,
    conversion and comparison is the value module's answer and every string operation and library
    method that of `refinery.lib.scripts.ps1.analysis.textops`, so this owns only what the language
    does with them — the scopes, the success stream, the control flow and the short-circuit. Any
    answer of "may throw" or "unknown" ends the run with `_Ps1InterpreterError`.
    """

    def __init__(
        self,
        max_iterations: int = _MAX_INTERPRETER_ITERATIONS,
        max_string_len: int = _MAX_INTERPRETER_STRING_LEN,
        functions: _FunctionTable = _NO_FUNCTIONS,
        parent_env: Mapping[str, Ps1Fact] | None = None,
        depth: int = 0,
        strict_v2_may_be_in_force: bool = True,
        unset_reads_refused: Ps1NameSet = _NOTHING_UNSEEN,
        numerals: dict[int, Ps1Fact] | None = None,
        journal: _StoreJournal | None = None,
    ):
        self.max_iterations = max_iterations
        self.max_string_len = max_string_len
        self._functions = functions
        #: Where every store of the run records what it overwrote, for a caller that may have to
        #: give the state back as it stood before a statement it then refuses; see `_StoreJournal`.
        self._journal = journal
        self._parent_env: Mapping[str, Ps1Fact] | None = parent_env
        self._env: dict[str, Ps1Fact] = {}
        self._iterations = 0
        self._depth = depth
        #: Whether the script may arm `Set-StrictMode -Version 2`, under which the `Count` and
        #: `Length` the object adapter fakes onto `$null` raise rather than answer. The default is
        #: the safe one: a body evaluated without a script to scan for the arming withholds those
        #: fakes. Only the driver that has scanned the whole script lowers it. See `_property`.
        self._strict_v2 = strict_v2_may_be_in_force
        #: The names a read of which, before the emulated code writes them, is refused rather than
        #: read as `$null`; see `_unset_reads_refused` and `_eval_variable`.
        self._unset_reads_refused = unset_reads_refused
        #: The value each numeral node reads as, by the identity of the node, shared with every
        #: interpreter a call opens: a loop reads the same numerals on every pass, and the tree it
        #: reads them from does not change while the run lasts.
        self._numerals: dict[int, Ps1Fact] = {} if numerals is None else numerals
        self._settings: Ps1ValueSettings | None = None

    def _lookup(self, key: str) -> Ps1Fact:
        """
        Read a variable through the scope chain: the local scope first, then enclosing scopes.
        """
        if key in self._env:
            return self._env[key]
        if self._parent_env is not None:
            return self._parent_env.get(key, NULL)
        return NULL

    def _written(self, key: str) -> bool:
        """
        Whether the emulated code has written this name anywhere in the scope chain it holds.

        `_lookup` answers `$null` both for a name written `$null` and for one no emulated scope has
        touched, which is the right answer for a *read* — the caller scope this interpreter is
        entered without is a hole it has always had — and the wrong one wherever the two differ.
        `$OFS` is where they differ, so that is what asks this.
        """
        if key in self._env:
            return True
        return self._parent_env is not None and key in self._parent_env

    def _store(self, key: str, value: Ps1Fact):
        if self._journal is not None:
            self._journal.binding(self._env, key)
        self._env[key] = value
        if key == OFS_NAME:
            self._settings = None

    def _unbind(self, key: str):
        if self._journal is not None:
            self._journal.binding(self._env, key)
        del self._env[key]

    def _roll_back(self):
        """
        Give back every variable and array element as it stood when the journal was last cleared.
        """
        if self._journal is not None:
            self._journal.undo()
        self._settings = None

    def _value_settings(self) -> Ps1ValueSettings:
        """
        What this run decides about the values an operation builds: no String or array longer than
        `max_string_len`, and a collection joined into a String with the separator `$OFS` holds.
        """
        if self._settings is None:
            self._settings = Ps1ValueSettings(self.max_string_len, self._separator())
        return self._settings

    def _separator(self) -> str | None:
        """
        What a collection coerced to a String is written with between its elements: `$OFS`, read
        out of the scope chain the way the engine reads it at the point the coercion happens, or
        `None` where this cannot say.

        **A name the emulated code has not itself written is not defaulted.** An interpreter is
        entered at a call site whose caller scope it does not hold, and the caller is entitled to
        have written `$OFS`; writing the fallback space there would be a value 5.1 does not
        produce. `refinery.lib.scripts.ps1.analysis.separator` asks the same question statically,
        at a point where the enclosing scope is in view, and it is what folds the collections this
        declines. A write of `$null` is the fallback and a write of `''` is not — see that module
        for the measurement. A separator whose text the host's culture writes, or a collection, is
        not named either.
        """
        if not self._written(OFS_NAME):
            return None
        written = _read(self._lookup(OFS_NAME))
        if written is NULL:
            return OFS_FALLBACK
        return invariant_text(written)

    def emit(
        self,
        script_block: Ps1ScriptBlock,
        bindings: dict[str, Ps1Fact],
    ) -> list[Ps1Fact]:
        """
        The success stream a script block writes: one entry per object it hands out.

        `execute` is this collapsed, and the two are separate entries because **the collapse is
        lossy in exactly the way a pipeline needs**. A block emitting one two-element array and a
        block emitting two values collapse to the same array, and nothing downstream can tell them
        apart afterwards — measured, they are different pipelines: `@(1, 2) | %{ ,($_, $_) }` has
        `.Count` 2 with an `Object[]` at each position, where `%{ $_, $_ }` has `.Count` 4. A
        caller assembling a pipeline's own stream out of per-item results therefore asks this, and
        one that wants the value a call produced asks `execute`.
        """
        if script_block.begin_block or script_block.process_block:
            raise _Ps1InterpreterError
        if script_block.end_block or script_block.dynamicparam_block:
            raise _Ps1InterpreterError
        self._env = dict(bindings)
        self._settings = None
        self._iterations = 0
        stream: list[Ps1Fact] = []
        try:
            for statement in script_block.body:
                self._emit_stmt(statement, stream)
        except _ReturnSignal as signal:
            return signal.stream
        except (_BreakSignal, _ContinueSignal):
            # A loop exit that reached this boundary left every loop the emulation ran: 5.1 sends
            # it on to a loop *outside* the emulated body, which is a program state this holds no
            # value for. The loops inside the body catch these signals before they get here.
            raise _Ps1InterpreterError
        except InvokeExpression as handed_out:
            if stream or not _is_the_last_statement(script_block, handed_out.site):
                raise _Ps1InterpreterError
            raise
        return stream

    def execute(
        self,
        script_block: Ps1ScriptBlock,
        bindings: dict[str, Ps1Fact],
    ) -> Ps1Fact:
        return _collapse(self.emit(script_block, bindings))

    def _exec_statements(self, stmts: list) -> Ps1Fact:
        """
        Execute a statement list and return the collapsed success-stream value, mirroring how
        PowerShell assembles a function/scriptblock result: a statement that writes nothing
        contributes nothing, every other statement contributes what it writes, and the
        accumulated output collapses to nothing, one object, or an array of them.

        The list is a capture; see `_captured`.
        """
        return _collapse(self._captured(stmts))

    def _captured(self, stmts: list) -> list[Ps1Fact]:
        """
        What a capture, a `$( )` or a `@( )`, collects from the statements it holds. A `return`
        among them is refused: measured, `function fq { 'a'; $x = $(return 'b'); 'c' }` writes
        `a b`, as the return leaves the function and hands what the capture holds to the function's
        own stream, which is no value of the expression the capture stands in.
        """
        stream: list[Ps1Fact] = []
        try:
            for stmt in stmts:
                self._emit_stmt(stmt, stream)
        except _ReturnSignal as signal:
            raise _Ps1InterpreterError from signal
        return stream

    @staticmethod
    def _append(stream: list[Ps1Fact], value: Ps1Fact):
        """
        Hand *stream* what an expression standing as a statement writes: nothing written is
        nothing, a collection is its elements, and any other value is itself — `$null` included.
        """
        if value is _NOTHING:
            return
        elements = elements_of(value)
        if elements is None:
            stream.append(value)
        else:
            stream.extend(elements)

    def _write(self, stream: list[Ps1Fact], expression):
        """
        Hand *stream* what *expression* writes as a statement of its own. A command hands on each
        object it wrote as it stands, so a body that writes one array writes that one array; any
        other expression writes its value, which the stream unrolls once.
        """
        if isinstance(expression, Ps1Pipeline):
            element = self._only_element(expression)
            written: list[Ps1Fact] = []
            self._write(written, element.expression)
            if not takes_output_away(element):
                stream.extend(written)
        elif isinstance(expression, Ps1CommandInvocation):
            stream.extend(self._command_stream(expression))
        else:
            self._append(stream, self._eval(expression))

    def _emit_stmt(self, stmt, stream: list[Ps1Fact]):
        if isinstance(stmt, Ps1ExpressionStatement):
            if writes_nothing_as_a_statement(stmt.expression):
                self._eval(stmt.expression)
            else:
                self._write(stream, stmt.expression)
            return
        if isinstance(stmt, Ps1Pipeline):
            self._write(stream, stmt)
            return
        if isinstance(stmt, Ps1ForLoop):
            self._exec_for(stmt, stream)
            return
        if isinstance(stmt, Ps1ForEachLoop):
            self._exec_foreach(stmt, stream)
            return
        if isinstance(stmt, Ps1WhileLoop):
            self._exec_while(stmt, stream)
            return
        if isinstance(stmt, Ps1DoLoop):
            self._exec_do_loop(stmt, stream)
            return
        if isinstance(stmt, Ps1IfStatement):
            self._exec_if(stmt, stream)
            return
        if isinstance(stmt, Ps1SwitchStatement):
            self._exec_switch(stmt, stream)
            return
        if isinstance(stmt, Ps1ReturnStatement):
            if stmt.pipeline:
                self._write(stream, stmt.pipeline)
            raise _ReturnSignal(list(stream))
        if isinstance(stmt, Ps1BreakStatement):
            raise _BreakSignal(_jump_label(stmt))
        if isinstance(stmt, Ps1ContinueStatement):
            raise _ContinueSignal(_jump_label(stmt))
        raise _Ps1InterpreterError

    def _exec_pipeline(self, node: Ps1Pipeline) -> Ps1Fact:
        """
        The value a one-stage pipeline hands the body around it. An element is where the parser
        writes a redirection that follows an expression — a command keeps its own — so the two
        questions `_command_stream` asks a redirected command are asked of the element here, with
        the answers it gives there: a redirection that opens a file ends the emulation rather
        than answer for a file the source writes, and a discard takes the value away where a
        merge leaves it standing.
        """
        elem = self._only_element(node)
        result = self._eval(elem.expression)
        return _NOTHING if takes_output_away(elem) else result

    @staticmethod
    def _only_element(node: Ps1Pipeline) -> Ps1PipelineElement:
        if len(node.elements) != 1:
            raise _Ps1InterpreterError
        elem = node.elements[0]
        if not isinstance(elem, Ps1PipelineElement):
            raise _Ps1InterpreterError
        if opens_a_redirection_target(elem):
            raise _Ps1InterpreterError
        return elem

    def _exec_for(self, node: Ps1ForLoop, stream: list[Ps1Fact]):
        if node.initializer:
            self._eval(node.initializer)
        while True:
            self._tick()
            if node.condition:
                if not self._truthy(self._eval(node.condition)):
                    break
            try:
                self._exec_block(node.body, stream)
            except _BreakSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise
                break
            except _ContinueSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise
                pass
            if node.iterator:
                self._eval(node.iterator)

    def _exec_foreach(self, node: Ps1ForEachLoop, stream: list[Ps1Fact]):
        """
        A `foreach` statement runs one pass per element of a collection and one for any other
        value; over nothing written it runs none, measured. Over `$null` it is refused, because
        what 5.1 does there was never measured.
        """
        if not isinstance(node.variable, Ps1Variable):
            raise _Ps1InterpreterError
        if node.variable.scope not in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL):
            # A header bound to a qualified name writes the scope the qualifier names, which the
            # plain key this stores under is not.
            raise _Ps1InterpreterError
        key = _variable_key(node.variable.name)
        iterable = self._eval(node.iterable)
        if iterable is NULL:
            raise _Ps1InterpreterError
        elements = elements_of(iterable)
        if iterable is _NOTHING:
            items: Sequence[Ps1Fact] = ()
        elif elements is None:
            items = (iterable,)
        else:
            items = elements
        for item in items:
            self._tick()
            self._store(key, item)
            try:
                self._exec_block(node.body, stream)
            except _BreakSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise
                break
            except _ContinueSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise
                continue

    def _exec_while(self, node: Ps1WhileLoop, stream: list[Ps1Fact]):
        while True:
            self._tick()
            if not self._truthy(self._eval(node.condition)):
                break
            try:
                self._exec_block(node.body, stream)
            except _BreakSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise
                break
            except _ContinueSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise
                continue

    def _exec_do_loop(self, node: Ps1DoLoop, stream: list[Ps1Fact]):
        while True:
            self._tick()
            try:
                self._exec_block(node.body, stream)
            except _BreakSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise
                break
            except _ContinueSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise
                pass
            truth = self._truthy(self._eval(node.condition))
            if node.is_until == truth:
                break

    def _exec_if(self, node: Ps1IfStatement, stream: list[Ps1Fact]):
        for condition, body in node.clauses:
            if self._truthy(self._eval(condition)):
                self._exec_block(body, stream)
                return
        if node.else_block:
            self._exec_block(node.else_block, stream)

    def _exec_switch(self, node: Ps1SwitchStatement, stream: list[Ps1Fact]):
        """
        The clauses a `switch` runs for the one value its input spells. A collection input is
        refused: 5.1 runs its clause scan once per element, and one scan is not that. A `break`
        ends the switch and a `continue` the clause scan for the value — with the one value this
        runs for, the switch — where a label names a loop outside it instead, the signal passes on.
        The scan reads the value as `$_`, and the engine restores what the name held once the scan
        ends, measured, clause writes included, so this binds it for the scan alone. An input that
        writes nothing is no value at all and runs no clause, its `default` among them: measured,
        `switch (g) { default { 'd' } }` writes nothing where `g` writes nothing.
        """
        if node.regex or node.wildcard or node.file:
            raise _Ps1InterpreterError
        value = self._eval(node.value)
        if value is _NOTHING:
            return
        if elements_of(value) is not None:
            raise _Ps1InterpreterError
        bound = '_' in self._env
        held = self._env.get('_', NULL)
        self._store('_', value)
        try:
            self._scan_switch_clauses(node, stream, value)
        finally:
            if bound:
                self._store('_', held)
            else:
                self._unbind('_')

    def _scan_switch_clauses(
        self,
        node: Ps1SwitchStatement,
        stream: list[Ps1Fact],
        value: Ps1Fact,
    ):
        default_block = None
        matched = False
        for condition, block in node.clauses:
            if condition is None:
                default_block = block
                continue
            matches = switch_matches(value, self._value(condition), node.case_sensitive)
            if matches is None:
                raise _Ps1InterpreterError
            if matches:
                matched = True
                try:
                    self._exec_block(block, stream)
                except _BreakSignal as signal:
                    if not _takes_the_jump(signal, node.label):
                        raise
                    return
                except _ContinueSignal as signal:
                    if not _takes_the_jump(signal, node.label):
                        raise
                    return
        if not matched and default_block is not None:
            try:
                self._exec_block(default_block, stream)
            except _BreakSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise
            except _ContinueSignal as signal:
                if not _takes_the_jump(signal, node.label):
                    raise

    def _exec_block(self, block, stream: list[Ps1Fact]):
        if block is None:
            return
        if isinstance(block, Block):
            for stmt in block.body:
                self._emit_stmt(stmt, stream)
            return
        raise _Ps1InterpreterError

    def _tick(self, steps: int = 1):
        """
        Charge *steps* against the budget. A pass of a loop and a call of a user function each
        cost one, so that neither a long loop nor a deep or wide recursion runs unbounded: a body
        without a loop still calls itself as often as its arguments say. A value built costs what
        `_built` charges for it.
        """
        self._iterations += steps
        if self._iterations > self.max_iterations:
            raise _BudgetExhausted

    def _built(self, value: Ps1Fact) -> Ps1Fact:
        """
        *value*, which the run has just built, with the building charged: one step per
        `_ELEMENTS_PER_STEP` elements of an array and per `_CHARACTERS_PER_STEP` characters of a
        String.
        """
        elements = elements_of(value)
        if elements is not None:
            steps = len(elements) // _ELEMENTS_PER_STEP
        elif isinstance(value, Ps1Constant) and isinstance(value.payload, str):
            steps = len(value.payload) // _CHARACTERS_PER_STEP
        else:
            return value
        if steps:
            self._tick(steps)
        return value

    def _numeral(self, literal: Ps1IntegerLiteral | Ps1RealLiteral) -> Ps1Fact:
        """
        The value a numeral is, as the value module reads it off its spelling: a hexadecimal
        numeral names the pattern its digits fill and not the magnitude they read as, so
        `0xFFFFFFFF` is -1 and `0xFFFFFFFFL` is 4294967295, and a multiplier suffix does not make a
        numeral a fraction, so `1kb` is the Int32 1024.
        """
        found = self._numerals.get(id(literal))
        if found is None:
            found = self._numerals[id(literal)] = read(literal)
        if not isinstance(found, Ps1Constant):
            raise _Ps1InterpreterError
        return found

    def _operand(self, expression) -> Ps1Fact:
        """
        What an operand of an operator reads as: a numeral written there is the value the parser
        folds it to (`refinery.lib.scripts.ps1.analysis.values.read_operand`), which a `Decimal`
        written to places that hold no fraction differs in, and anything else is its value.
        """
        inner = unwrap_parens(expression) if isinstance(expression, Expression) else expression
        if not isinstance(inner, (Ps1IntegerLiteral, Ps1RealLiteral)):
            return self._value(expression)
        key = -id(inner)
        found = self._numerals.get(key)
        if found is None:
            found = self._numerals[key] = read_operand(inner)
        if not isinstance(found, Ps1Constant):
            raise _Ps1InterpreterError
        return found

    def _value(self, expression) -> Ps1Fact:
        """
        The value an expression produces where it is read rather than written: nothing written
        is `$null` there.
        """
        return _read(self._eval(expression))

    def _answer(self, fact: Ps1Fact) -> Ps1Fact:
        """
        A value the value module or a library operation answered, as the script holds it, or the
        end of the run where it answered none.
        """
        if not is_value(fact):
            raise _Ps1InterpreterError
        return self._built(_thawed(fact))

    def _applied(self, operator: str, left: Ps1Fact, right: Ps1Fact) -> Ps1Fact:
        outcome = apply(operator, left, right, self._value_settings())
        if outcome.may_throw:
            raise _Ps1InterpreterError
        return self._answer(outcome.value)

    def _converted(self, value: Ps1Fact, target: Ps1TypeName) -> Ps1Fact:
        outcome = convert(value, target, self._value_settings())
        if outcome.may_throw:
            raise _Ps1InterpreterError
        return self._answer(outcome.value)

    def _truthy(self, value: Ps1Fact) -> bool:
        truth = truth_of(_read(value))
        if truth is None:
            raise _Ps1InterpreterError
        return truth

    def _eval(self, expr) -> Ps1Fact:
        """
        The value *expr* produces, by the evaluator `_EVALUATORS` names for its class.
        """
        kind = type(expr)
        evaluator = _EVALUATORS.get(kind)
        if evaluator is None:
            evaluator = _evaluator_for(kind)
        return evaluator(self, expr)

    def _eval_string_literal(self, expr: Ps1StringLiteral | Ps1HereString) -> Ps1Fact:
        return Ps1Constant(_STRING, expr.value)

    def _eval_expandable(self, expr: Ps1ExpandableString | Ps1ExpandableHereString) -> Ps1Fact:
        return self._eval_string_parts(expr.parts)

    def _eval_paren(self, expr: Ps1ParenExpression) -> Ps1Fact:
        if expr.expression is None:
            raise _Ps1InterpreterError
        return self._eval(expr.expression)

    def _eval_array_literal(self, expr: Ps1ArrayLiteral) -> Ps1Fact:
        array = Ps1Array(_OBJECT_ARRAY, [self._value(e) for e in expr.elements])
        if _deeper_than_the_nesting_bound(array):
            raise _Ps1InterpreterError
        return self._built(array)

    def _eval_subexpression(self, expr: Ps1SubExpression) -> Ps1Fact:
        """
        The value of a `$( )`. Measured, one that holds no statement is `$null`, an object a body
        writes and `@( )` counts, where one whose statements write nothing is nothing written:
        `@($())` has one element and `@($($x = 1))` none.
        """
        if not expr.body:
            return NULL
        return self._exec_statements(expr.body)

    def _eval_pipeline_element(self, expr: Ps1PipelineElement) -> Ps1Fact:
        if expr.redirections:
            raise _Ps1InterpreterError
        return self._eval(expr.expression)

    def _refuse(self, expr) -> NoReturn:
        raise _Ps1InterpreterError

    def _eval_command(self, node: Ps1CommandInvocation) -> Ps1Fact:
        """
        The value a command in the emulated body produces, or `_Ps1InterpreterError` when this
        cannot say.

        A redirection is two questions and both have to be asked, because neither implies the other
        and they have different answers. Opening a file is work this cannot do: PowerShell creates
        or truncates the target as it sets the redirection up whatever the command then writes, so
        folding the enclosing call into the result would delete a file the script produced, and the
        only honest answer is that this cannot say. Taking the output away is not a reason to stop —
        the command still runs, and `Invoke-Expression $code > $Null` still hands its code out — it
        only means the value never reaches the caller: `$a = j > $Null` binds `$a` to nothing. So it
        is asked *after* the command has been evaluated and discards what came back. Asking it
        before would refuse a body this can fold; not asking it at all answers `4` for
        `$a = New-Object byte[] 4 > $Null; $a.Length`. A merge that neither opens nor takes —
        `j 2>&1` — leaves both alone.

        The call site asks its own, blunter question through
        `refinery.lib.scripts.ps1.deobfuscation.substitution.may_substitute`, because there the
        replacement stands where the redirection was written and changes what it evaluates to.
        """
        return _collapse(self._command_stream(node))

    def _command_stream(self, node: Ps1CommandInvocation) -> list[Ps1Fact]:
        """
        The objects a command hands the success stream, one entry each; `_eval_command` is this
        collapsed into the value the call produces.
        """
        if opens_a_redirection_target(node):
            raise _Ps1InterpreterError
        stream = self._command_output(node)
        return [] if takes_output_away(node) else stream

    def _command_output(self, node: Ps1CommandInvocation) -> list[Ps1Fact]:
        name = get_command_name(node)
        if name is None:
            raise _Ps1InterpreterError
        key = normalize_command_name(name)
        if key in self._functions.defined:
            return self._eval_user_function_call(node, key)
        cmdlet = self._functions.runs_the_cmdlet(node)
        if cmdlet == 'invoke-expression':
            return self._eval_iex(node)
        if cmdlet == 'new-object':
            return self._eval_new_object(node)
        raise _Ps1InterpreterError

    def _eval_iex(self, node: Ps1CommandInvocation) -> list[Ps1Fact]:
        """
        What `Invoke-Expression` writes where *node* runs it: nothing, for text that runs as nothing
        (`refinery.lib.scripts.ps1.deobfuscation.helpers.runs_as_nothing`), and otherwise the text
        is handed out as `InvokeExpression`.
        """
        positional = self._collect_positional_args(node)
        if len(positional) != 1:
            raise _Ps1InterpreterError
        code = text_of(positional[0])
        if code is None:
            raise _Ps1InterpreterError
        if runs_as_nothing(code):
            return []
        raise InvokeExpression(code, node)

    def _eval_user_function_call(self, node: Ps1CommandInvocation, key: str) -> list[Ps1Fact]:
        funcdef = self._functions.live.get(key)
        if funcdef is None or not self._functions.runs_a_function(node):
            raise _Ps1InterpreterError
        self._tick()
        if node.invocation_operator == '.':
            # Dot-sourced, the body runs in the scope of the caller, and a child interpreter holds
            # what it writes in a scope of its own.
            raise _Ps1InterpreterError
        if self._depth >= _MAX_INTERPRETER_DEPTH:
            raise _Ps1InterpreterError
        body = funcdef.body
        if body is None:
            raise _Ps1InterpreterError
        if body.begin_block or body.process_block:
            raise _Ps1InterpreterError
        if body.end_block or body.dynamicparam_block:
            raise _Ps1InterpreterError
        binding = bind_arguments(body, node.arguments, self._evaluated_arguments(node))
        if binding is None:
            raise _Ps1InterpreterError
        bindings = _bound_names(binding)
        if self._parent_env is None:
            parent_env: Mapping[str, Ps1Fact] = self._env
        else:
            parent_env = ChainMap(self._env, self._parent_env)
        child = _Ps1Interpreter(
            max_iterations=self.max_iterations - self._iterations,
            max_string_len=self.max_string_len,
            functions=self._functions,
            parent_env=parent_env,
            depth=self._depth + 1,
            strict_v2_may_be_in_force=self._strict_v2,
            unset_reads_refused=self._unset_reads_refused,
            numerals=self._numerals,
            journal=self._journal,
        )
        try:
            return child.emit(body, bindings)
        except InvokeExpression as iex:
            parsed = iex.parsed
            if parsed is None or not _runs_alike_where_the_call_stands(
                parsed.script, funcdef, child._env, self._functions
            ):
                raise _Ps1InterpreterError
            written: list[Ps1Fact] = []
            self._append(written, self._resolve_iex_code(iex.code, parsed, node))
            return written
        finally:
            self._iterations += child._iterations

    def _resolve_iex_code(
        self,
        code: str,
        parsed: Ps1Code,
        site: Ps1CommandInvocation,
    ) -> Ps1Fact:
        """
        What the call at *site* produces when the function it calls hands *code*, which reads as
        *parsed*, to `Invoke-Expression`, which runs it where the call stands. Code that only reads
        a variable writes that variable's value, which is read in the current scope; it is a value
        the call writes and not code it runs. Any other code is handed on, now by *site*.
        """
        body = parsed.script.body
        if (
            parsed.parses
            and len(body) == 1
            and isinstance(body[0], Ps1ExpressionStatement)
        ):
            expr = body[0].expression
            if isinstance(expr, Ps1Variable):
                resolved = self._eval_variable(expr)
                if text_of(resolved) is not None:
                    return resolved
                raise _Ps1InterpreterError
        raise InvokeExpression(code, site, parsed)

    def _evaluated_arguments(self, node: Ps1CommandInvocation) -> list[Ps1Fact | None]:
        """
        What each argument of *node* evaluates to, in the order they are written, and `None` for a
        parameter name written without a value.
        """
        values: list[Ps1Fact | None] = []
        for argument in node.arguments:
            if isinstance(argument, Ps1CommandArgument):
                if argument.kind is Ps1CommandArgumentKind.SWITCH:
                    values.append(None)
                    continue
                argument = argument.value
            values.append(None if argument is None else self._value(argument))
        return values

    def _collect_positional_args(self, node: Ps1CommandInvocation) -> list[Ps1Fact]:
        positional: list[Ps1Fact] = []
        for arg in node.arguments:
            if isinstance(arg, Ps1CommandArgument):
                if arg.kind != Ps1CommandArgumentKind.POSITIONAL:
                    continue
                expr = arg.value
            elif isinstance(arg, Expression):
                expr = arg
            else:
                continue
            positional.append(NULL if expr is None else self._value(expr))
        return positional

    def _eval_new_object(self, node: Ps1CommandInvocation) -> list[Ps1Fact]:
        """
        What `New-Object T[] size` writes: one `T[]` holding *size* cells, measured — `@(New-Object
        byte[] 2).Count` is 1. A cell of a value type holds that type's zero, which is what a cast
        of `$null` to it is, and a cell of `String` or `Object` holds `$null`; any other element
        type is not one this vouches for. A size 5.1's `[int]` converter certainly rejects is a
        non-terminating error, so the command writes nothing and the body runs on, measured —
        `$a = New-Object byte[] '0b10'; $a.Count` is 0.
        """
        positional = self._collect_positional_args(node)
        if len(positional) != 2:
            raise _Ps1InterpreterError
        spelling, size = positional
        name = text_of(spelling)
        array = None if name is None else resolve_type(name)
        element = None if array is None else array_element(array)
        if array is None or element is None:
            raise _Ps1InterpreterError
        if element in _ZEROED_ELEMENTS:
            fill = self._converted(NULL, element)
        elif element in _NULLED_ELEMENTS:
            fill = NULL
        else:
            raise _Ps1InterpreterError
        counted = convert(size, _INT32)
        if counted.certainly_throws and text_of(size) is not None:
            return []
        cells = None if counted.may_throw else integer_of(counted.value)
        if cells is None or cells < 0 or cells > self.max_string_len:
            raise _Ps1InterpreterError
        return [self._built(Ps1Array(array, [fill] * cells))]

    def _interpolated(self, value: Ps1Fact) -> str:
        """
        The text a value contributes to an expandable string: nothing for `$null` and for nothing
        written, the elements of a collection joined with the separator `$OFS` names, and for any
        other value the text no culture writes differently.
        """
        value = _read(value)
        if value is NULL:
            return ''
        elements = elements_of(value)
        if elements is None:
            text = invariant_text(value)
            if text is None:
                raise _Ps1InterpreterError
            return text
        texts = [self._interpolated(one) for one in elements if elements_of(one) is None]
        if len(texts) != len(elements):
            raise _Ps1InterpreterError
        if len(texts) < 2:
            return ''.join(texts)
        separator = self._value_settings().separator
        if separator is None:
            raise _Ps1InterpreterError
        return separator.join(texts)

    def _eval_string_parts(self, parts: list) -> Ps1Fact:
        out: list[str] = []
        for part in parts:
            if isinstance(part, Ps1StringLiteral):
                out.append(part.value)
            elif isinstance(part, Ps1SubExpression):
                out.append(self._interpolated(self._exec_statements(part.body)))
            else:
                out.append(self._interpolated(self._eval(part)))
        result = ''.join(out)
        if len(result) > self.max_string_len:
            raise _Ps1InterpreterError
        return self._built(Ps1Constant(_STRING, result))

    def _eval_array_expression(self, expr: Ps1ArrayExpression) -> Ps1Fact:
        """
        The `Object[]` that `@(...)` collects: what its statements write, each collection among
        it unrolled once, and nothing for a statement that wrote nothing. A `$null` a statement
        writes is one of the elements — measured, `[byte[]]@($null)` is the one-element array of
        `0`.

        Around one expression whose compiled type is already an array, `@(...)` gives that array
        back rather than a new one, as
        `refinery.lib.scripts.ps1.analysis.identity.object_sources` reads it: measured,
        `@([object[]]$x)` is the array `$x` holds, so a store through it reaches `$x`. Where that
        rests on how 5.1 compiled the block, which a local a constraint may type, this cannot say.
        """
        sources = object_sources(expr)
        if sources.operand is not None:
            if not sources.certain:
                raise _Ps1InterpreterError
            handed = self._eval(sources.operand)
            if elements_of(handed) is None:
                raise _Ps1InterpreterError
            return handed
        return self._built(Ps1Array(_OBJECT_ARRAY, self._captured(expr.body)))

    def _eval_variable(self, node: Ps1Variable) -> Ps1Fact:
        if node.scope not in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL):
            # A name qualified by anything but `local:` — `$global:`, `$script:`, the `env:` drive,
            # any provider drive — is a store outside the currency this body runs on: the `env:`
            # drive keeps strings, so what a `$true` stored there reads back as is `'True'` on the
            # host and `True` here, and a `global:` one may be a caller's. Reading one as the plain
            # name this would fall through to is a wrong answer every caller of the interpreter
            # shares, so the refusal lives here and not in one driver. The parser spells every
            # qualification this check sees with a scope, and a drive only ever with the `DRIVE`
            # one, so no drive needs asking after.
            raise _Ps1InterpreterError
        name = _variable_key(node.name)
        if name == 'true':
            return _TRUE
        if name == 'false':
            return _FALSE
        if name == 'null':
            return NULL
        if self._written(name):
            return self._lookup(name)
        return self._unwritten(name)

    def _unwritten(self, name: str) -> Ps1Fact:
        """
        What a read of the variable *name* the emulated code has not written answers, or the end
        of the run where the host may hold a value for it.
        """
        if name in _ENGINE_SUPPLIED_VARIABLES:
            # An engine-supplied variable holds state this body does not carry: the pipeline item
            # of the caller, `$args` of a call that supplied none, the `$Matches` an earlier match
            # left, and the session scalars such as `$FormatEnumerationLimit` the host seeds with a
            # value no isolated body knows. A write the emulated code itself performed — the
            # `matches` a `-match` inside the body refills, the `_` a driver seeds — is what
            # `_written` clears it on.
            raise _Ps1InterpreterError
        refused = self._unset_reads_refused
        if refused.every_name or name in refused.names:
            # A name something outside the emulated code may have bound first is not `$null`:
            # `$q = $env:Temp; function f { $q + 1 }` is `$env:Temp + 1` on the host, not `1`.
            raise _Ps1InterpreterError
        # A name nothing assigns reads as `$null`, as it does on a script run of its own: an
        # accumulator `$r = $r + …` reads its first `$r` that way.
        return NULL

    def _eval_assignment(self, node: Ps1AssignmentExpression) -> Ps1Fact:
        if isinstance(node.target, Ps1IndexExpression):
            return self._eval_index_assignment(node)
        if not isinstance(node.target, Ps1Variable):
            raise _Ps1InterpreterError
        if node.target.scope not in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL):
            # The same refusal `_eval_variable` states of a read: a store qualified past the local
            # scope is not a store into the plain name it would land in here.
            raise _Ps1InterpreterError
        key = _variable_key(node.target.name)
        value = self._eval(node.value)
        if node.operator == '=':
            self._store(key, value)
            return value
        operator = _COMPOUND_OPERATORS.get(node.operator)
        if operator is None:
            raise _Ps1InterpreterError
        # A compound assignment reads only the local scope (verified): a `$x += v` against a
        # variable that exists only in an enclosing scope starts from $null, unlike a plain read
        # of `$x`. Do NOT look through the scope chain here. A name the run has not written is
        # read as an unwritten read is, so a script parameter is not `$null` to `$x += 1`.
        current = _read(self._env[key] if key in self._env else self._unwritten(key))
        updated = self._applied(operator, current, _read(value))
        self._store(key, updated)
        return updated

    def _eval_index_assignment(self, node: Ps1AssignmentExpression) -> Ps1Fact:
        """
        A store into one element of an array. An `Object[]` keeps what it is given as it is, and an
        array of one element type converts it the way a cast to that type does — measured, an
        `Int32[]` given `'5'` holds the Int32 5, a `Char[]` given 72 the Char `H` and a `String[]`
        given `$null` the empty String. A conversion that may throw ends the run: 5.1 reports the
        error and leaves the element as it was. The value is evaluated before the place it is stored
        into: measured, `$a[$i] = ($i = 2)` stores into the element at 2.
        """
        target = node.target
        if not isinstance(target, Ps1IndexExpression):
            raise _Ps1InterpreterError
        if not isinstance(target.object, Ps1Variable):
            raise _Ps1InterpreterError
        if target.object.scope not in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL):
            raise _Ps1InterpreterError
        if node.operator != '=':
            raise _Ps1InterpreterError
        value = self._value(node.value)
        array = self._lookup(_variable_key(target.object.name))
        if not isinstance(array, Ps1Array):
            raise _Ps1InterpreterError
        index = self._index(self._value(target.index))
        if array.type == _OBJECT_ARRAY:
            stored = value
        else:
            element = array_element(array.type)
            if element is None:
                raise _Ps1InterpreterError
            stored = self._converted(value, element)
        if not -len(array.elements) <= index < len(array.elements):
            raise _Ps1InterpreterError
        if self._journal is not None:
            self._journal.element(array.elements, index)
        array.elements[index] = stored
        return value

    def _eval_binary(self, node: Ps1BinaryExpression) -> Ps1Fact:
        op = node.operator.lower()
        if op == '-as':
            if not isinstance(node.right, Ps1TypeExpression):
                raise _Ps1InterpreterError
            target = resolve_type(node.right.name)
            if target is None:
                raise _Ps1InterpreterError
            outcome = convert_as(self._value(node.left), target, self._value_settings())
            if outcome.may_throw:
                raise _Ps1InterpreterError
            return self._answer(outcome.value)
        if op in ('-and', '-or'):
            left = self._operand(node.left)
            if self._truthy(left) == (op == '-or'):
                return _TRUE if op == '-or' else _FALSE
            return self._applied(op, left, self._operand(node.right))
        if op == '-join':
            items, separator = self._value(node.left), self._value(node.right)
            return self._answer(join_operator(items, separator, self._value_settings()))
        spelled = _STRING_OPERATORS.get(op)
        if spelled is not None:
            left, right = self._value(node.left), self._value(node.right)
            return self._eval_string_operator(spelled, left, right)
        return self._applied(op, self._operand(node.left), self._operand(node.right))

    def _eval_string_operator(
        self,
        spelled: tuple[str, bool, bool],
        left: Ps1Fact,
        right: Ps1Fact,
    ) -> Ps1Fact:
        operation, cased, negated = spelled
        if operation == 'split':
            return self._answer(split_operator(left, right, cased))
        if operation == 'replace':
            return self._answer(replace_operator(left, right, cased, self._value_settings()))
        if operation == 'match':
            found = match_operator(left, right, cased)
            if found is None:
                raise _Ps1InterpreterError
            occurs, table = found
            if occurs:
                self._store(_MATCHES_NAME, _MatchTable(table))
            return _TRUE if occurs != negated else _FALSE
        if operation == 'like':
            liked = like_operator(left, right, cased)
            if not isinstance(liked, Ps1Constant):
                raise _Ps1InterpreterError
            return _TRUE if (liked.payload is True) != negated else _FALSE
        if operation == 'in':
            left, right = right, left
        held = self._contains(left, right, '-ceq' if cased else '-eq')
        return _TRUE if held != negated else _FALSE

    def _contains(self, collection: Ps1Fact, item: Ps1Fact, equality: str) -> bool:
        """
        The `-contains`/`-in` membership test: an element matches when 5.1's `LanguagePrimitives.
        Equals` holds between it and the item, which is the same equality `-eq` runs with the
        element on its left. A single element that matches answers `$True`; an item this cannot
        decide against some element leaves the whole test refused rather than answered `$False`,
        since a later element it could not read might have been the one that matched.
        """
        elements = elements_of(collection)
        if elements is None:
            raise _Ps1InterpreterError
        undecided = False
        for element in elements:
            if element is item:
                return True
            outcome = apply(equality, element, item, self._value_settings())
            if outcome.may_throw or type_of(outcome.value) != _BOOLEAN:
                undecided = True
            elif outcome.value == _TRUE:
                return True
        if undecided:
            raise _Ps1InterpreterError
        return False

    def _eval_unary(self, node: Ps1UnaryExpression) -> Ps1Fact:
        op = node.operator.lower()
        if op in ('++', '--'):
            return self._eval_increment(node)
        if op == '-split':
            return self._answer(split_unary(self._value(node.operand)))
        if op == '-join':
            items = self._value(node.operand)
            return self._answer(join_operator(items, _EMPTY, self._value_settings()))
        outcome = apply_unary(op, self._operand(node.operand))
        if outcome.may_throw:
            raise _Ps1InterpreterError
        return self._answer(outcome.value)

    def _eval_increment(self, node: Ps1UnaryExpression) -> Ps1Fact:
        """
        `++` and `--`, which add one to or take one from a number and store it back: 5.1 starts a
        `$null` from zero and refuses every other value that is not a number, raising
        OperatorRequiresNumber and leaving the name holding what it held, so this ends the run
        there rather than answers a value it computes.
        """
        if not isinstance(node.operand, Ps1Variable):
            raise _Ps1InterpreterError
        if node.operand.scope not in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL):
            # The same refusal `_eval_assignment` states of a store: an increment of a name
            # qualified past the local scope writes the store it names, which is not the plain
            # one this would write.
            raise _Ps1InterpreterError
        key = _variable_key(node.operand.name)
        current = _read(self._eval_variable(node.operand))
        if current is NULL:
            current = Ps1Constant(_INT32, 0)
        elif integer_of(current) is None and type_of(current) not in (_DOUBLE, _DECIMAL):
            raise _Ps1InterpreterError
        updated = self._applied('+' if node.operator == '++' else '-', current, _ONE)
        self._store(key, updated)
        return updated if node.prefix else current

    def _eval_member_access(self, node: Ps1MemberAccess) -> Ps1Fact:
        obj = self._value(node.object)
        member = get_member_name(node.member)
        if member is None:
            raise _Ps1InterpreterError
        result = self._property(obj, member.lower())
        if result is not None:
            return result
        raise _Ps1InterpreterError

    def _property(self, obj: Ps1Fact, name: str) -> Ps1Fact | None:
        if obj is NULL:
            # The object adapter fakes a `Count` of 0 onto `$null`, which reads on wherever
            # `Set-StrictMode -Version 2` is not armed and raises where it is; a real `Length` it
            # does not fake, so that stays refused.
            if name == 'count' and not self._strict_v2:
                return Ps1Constant(_INT32, 0)
            return None
        if name not in ('length', 'count'):
            return None
        elements = elements_of(obj)
        if elements is not None:
            return Ps1Constant(_INT32, len(elements))
        text = text_of(obj)
        if text is not None and name == 'length':
            return Ps1Constant(_INT32, len(text))
        return None

    def _eval_invoke_member(self, node: Ps1InvokeMember) -> Ps1Fact:
        if node.access == Ps1AccessKind.STATIC:
            return self._eval_static_invoke(node)
        encoding = detect_encoding_chain(node)
        if encoding is not None:
            if len(node.arguments) != 1:
                raise _Ps1InterpreterError
            return self._answer(decoded_text(self._value(node.arguments[0]), encoding))
        obj = self._value(node.object)
        member = get_member_name(node.member)
        if member is None:
            raise _Ps1InterpreterError
        name = member.lower()
        args = [self._value(a) for a in node.arguments]
        elements = elements_of(obj)
        if elements is None:
            return self._answer(string_method(obj, name, args, self._value_settings()))
        if name == 'contains' and len(args) == 1:
            return self._list_contains(elements, args[0])
        raise _Ps1InterpreterError

    @staticmethod
    def _list_contains(elements: Sequence[Ps1Fact], item: Ps1Fact) -> Ps1Fact:
        """
        What an array's `Contains` method answers: whether an element is `Equals` to the item, which
        for two values of the domain is that they have one type and one value, and for an array that
        it is the same array. Two Doubles are equal by their value, so `0.0` and `-0.0` are, which a
        fact tells apart, and so is NaN with itself. A `Decimal` is refused, because .NET calls two
        of them equal across the places they were written with and a fact does not.
        """
        if any(type_of(one) == _DECIMAL for one in (*elements, item)):
            raise _Ps1InterpreterError
        return _TRUE if any(_equals(one, item) for one in elements) else _FALSE

    def _eval_static_invoke(self, node: Ps1InvokeMember) -> Ps1Fact:
        if not isinstance(node.object, Ps1TypeExpression):
            raise _Ps1InterpreterError
        type_name = node.object.name
        member = get_member_name(node.member)
        if member is None:
            raise _Ps1InterpreterError
        args = [self._value(a) for a in node.arguments]
        if is_type(type_name, 'System.Convert'):
            return self._answer(convert_method(member, args))
        if is_type(type_name, 'System.String'):
            return self._answer(string_static(member, args, self._value_settings()))
        if is_type(type_name, 'System.Math'):
            return self._answer(math_method(member, args))
        raise _Ps1InterpreterError

    def _eval_index(self, node: Ps1IndexExpression) -> Ps1Fact:
        obj = self._value(node.object)
        if isinstance(obj, _MatchTable):
            return self._match_group(obj, self._value(node.index))
        index = self._index(self._value(node.index))
        try:
            elements = elements_of(obj)
            if elements is not None:
                return elements[index]
            text = text_of(obj)
            if text is not None:
                return Ps1Constant(_CHAR, text[index])
        except IndexError:
            raise _Ps1InterpreterError
        raise _Ps1InterpreterError

    def _index(self, value: Ps1Fact) -> int:
        """
        A subscript is converted to Int32 the way any value is, except that `$null` is no index:
        5.1 raises NullArrayIndex where a plain Int32 conversion of `$null` would answer zero.
        """
        if value is NULL:
            raise _Ps1InterpreterError
        index = integer_of(self._converted(value, _INT32))
        if index is None:
            raise _Ps1InterpreterError
        return index

    @staticmethod
    def _match_group(table: _MatchTable, index: Ps1Fact) -> Ps1Fact:
        """
        A subscript into `$Matches`. 5.1 keys the table by Int32 group number and reads a key it
        does not hold as `$null` — `$Matches['1']` is empty where `$Matches[1]` is the first group,
        and a group an optional quantifier skipped is no key at all — so a String or an out-of-range
        number answers absent rather than a wrong group. An index that is neither a number nor text
        is refused, so the fold stops rather than guessing which group a value names.
        """
        number = integer_of(index)
        if number is not None:
            captured = table.entries.get(number)
            return NULL if captured is None else Ps1Constant(_STRING, captured)
        if text_of(index) is not None:
            return NULL
        raise _Ps1InterpreterError

    def _eval_cast(self, node: Ps1CastExpression) -> Ps1Fact:
        target = resolve_type(node.type_name)
        if target is None:
            raise _Ps1InterpreterError
        return self._converted(self._value(node.operand), target)


#: The method of `_Ps1Interpreter` that evaluates an expression, by the class of the expression. A
#: class this does not name is answered by the first of its bases it does (`_evaluator_for`), and
#: one with no such base is refused.
_EVALUATORS: dict[type, Callable[[_Ps1Interpreter, Any], Ps1Fact]] = {
    Ps1StringLiteral          : _Ps1Interpreter._eval_string_literal,
    Ps1HereString             : _Ps1Interpreter._eval_string_literal,
    Ps1ExpandableString       : _Ps1Interpreter._eval_expandable,
    Ps1ExpandableHereString   : _Ps1Interpreter._eval_expandable,
    Ps1IntegerLiteral         : _Ps1Interpreter._numeral,
    Ps1RealLiteral            : _Ps1Interpreter._numeral,
    Ps1Variable               : _Ps1Interpreter._eval_variable,
    Ps1AssignmentExpression   : _Ps1Interpreter._eval_assignment,
    Ps1BinaryExpression       : _Ps1Interpreter._eval_binary,
    Ps1UnaryExpression        : _Ps1Interpreter._eval_unary,
    Ps1ParenExpression        : _Ps1Interpreter._eval_paren,
    Ps1MemberAccess           : _Ps1Interpreter._eval_member_access,
    Ps1InvokeMember           : _Ps1Interpreter._eval_invoke_member,
    Ps1IndexExpression        : _Ps1Interpreter._eval_index,
    Ps1ArrayLiteral           : _Ps1Interpreter._eval_array_literal,
    Ps1ArrayExpression        : _Ps1Interpreter._eval_array_expression,
    Ps1CastExpression         : _Ps1Interpreter._eval_cast,
    Ps1SubExpression          : _Ps1Interpreter._eval_subexpression,
    Ps1Pipeline               : _Ps1Interpreter._exec_pipeline,
    Ps1PipelineElement        : _Ps1Interpreter._eval_pipeline_element,
    Ps1CommandInvocation      : _Ps1Interpreter._eval_command,
}


def _evaluator_for(kind: type) -> Callable[[_Ps1Interpreter, Any], Ps1Fact]:
    """
    The evaluator `_EVALUATORS` names for the first base of *kind* it names, filed under *kind*
    for the next expression of it, or the refusal where it names none.
    """
    for base in kind.__mro__:
        found = _EVALUATORS.get(base)
        if found is not None:
            break
    else:
        found = _Ps1Interpreter._refuse
    _EVALUATORS[kind] = found
    return found


class _CallMemory:
    """
    What `Ps1FunctionEvaluator` learned from the calls it ran over one tree, kept on the tree so
    that every later pass over it reads it: the expression a call folds to, or `None` where it folds
    to nothing because its value has no spelling or its run spent the whole budget. Any other
    refusal is cheap to reach again and is not kept.

    An answer is filed under what the run read: the definitions of every function as programs
    (`refinery.lib.scripts.canonical`), the settings of the run — its budget, its size limit, the
    strict mode and the names a read of which is refused — and, per call, the function called, the
    facts it was handed and whether the call stands in a stream. A call that matches all of it is
    a call whose run would repeat the one that was filed. Once the definitions or the settings
    change, no call can match an answer filed before, so those are dropped.
    """

    def __init__(self):
        self._filed_under: Hashable = None
        self._answers: dict[Hashable, Expression | None] = {}

    @staticmethod
    def of(node: Node) -> _CallMemory:
        """
        The memory kept on the tree *node* belongs to.
        """
        extras = vars(tree_root(node))
        memory = extras.get('_ps1_call_memory')
        if memory is None:
            memory = extras['_ps1_call_memory'] = _CallMemory()
        return memory

    def answers(self, filed_under: Hashable) -> dict[Hashable, Expression | None]:
        """
        The answers filed under *filed_under*, the definitions and settings of the run asking.
        """
        if filed_under != self._filed_under:
            self._filed_under = filed_under
            self._answers = {}
        return self._answers


class Ps1FunctionEvaluator(Transformer):
    """
    Evaluate calls to user-defined functions when all arguments are constants.
    Replaces the call expression with the computed string or integer literal.
    Removes function definitions once all their calls have been resolved.

    A call this ran before over the same definitions is answered from `_CallMemory`: a pass of
    the pipeline runs this again after every change anywhere in the script, and a call that spent
    the whole budget would otherwise spend it again each time.
    """

    def __init__(
        self,
        max_iterations: int = _MAX_INTERPRETER_ITERATIONS,
        max_string_len: int = _MAX_INTERPRETER_STRING_LEN,
    ):
        super().__init__()
        self.max_iterations = max_iterations
        self.max_string_len = max_string_len
        self._functions: dict[str, Ps1FunctionDefinition] = {}
        self._definitions: dict[str, list[Ps1FunctionDefinition]] = {}
        self._script: Ps1Script | None = None
        self._statement_order: dict[int, int] = {}
        self._resolved: set[str] = set()
        self._ambiguous: set[str] = set()
        self._rebound: set[str] = set()
        self._unreached: frozenset[str] = frozenset()
        self._commands: Ps1CommandModel | None = None
        self._strict_v2 = True
        self._unset_reads_refused = _NOTHING_UNSEEN
        self._memory = _CallMemory()
        self._remembered: dict[Hashable, Expression | None] | None = None
        self._entry = False

    def visit(self, node):
        if self._entry:
            return super().visit(node)
        self._entry = True
        try:
            self._functions.clear()
            self._definitions.clear()
            self._resolved.clear()
            self._ambiguous.clear()
            self._collect_functions(node)
            if not self._functions:
                return None
            self._script = node if isinstance(node, Ps1Script) else None
            self._statement_order = {} if self._script is None else {
                id(statement): index for index, statement in enumerate(self._script.body)
            }
            # Read before the fold rather than after it: folding a call into its value can neither
            # create nor destroy an `Export-ModuleMember` invocation, and asking afterwards drops
            # the whole shared model on the mutation counter to rebuild it for one boolean.
            cache = model_cache(self, node)
            graph = cache.call_graph
            exports = graph.exports_a_name
            # An assignment into the `function:` namespace is one more definition of the name, so
            # the name is as ambiguous as one with two `function` statements.
            self._rebound = {key for key in self._functions if graph.rebinds(key)}
            self._ambiguous.update(self._rebound)
            self._commands = cache.commands
            self._strict_v2 = _strict_v2_may_be_in_force(cache)
            self._unset_reads_refused = _unset_reads_refused(
                node, cache, cache.model.script_scope_write_names(),
            ) if isinstance(node, Ps1Script) else _EVERY_NAME_UNSEEN
            self._unreached = cache.used_before_defined
            self._memory = _CallMemory.of(node)
            self._remembered = None
            super().visit(node)
            # Folding a call into its value preserves meaning whoever else can reach the name, so
            # the substitution above is unconditional. Deleting the *definition* is a name-keyed
            # removal, and an exported name has a caller this walk never read: the definition is a
            # reachable entry point and folding its one internal call proves nothing about it.
            #
            # `exports_a_name` and not `is_readable`, deliberately: the other five unknowns
            # `is_readable` carries are risks this pass accepts to resolve the `iex` trampolines
            # obfuscators are built out of, but an export is a reachable call site this walk never
            # scans and is worth nothing to accept.
            if not exports:
                self._remove_resolved_definitions(node)
            return None
        finally:
            self._entry = False

    def _collect_functions(self, root):
        for node in root.walk_in_order():
            if isinstance(node, Ps1FunctionDefinition):
                if not node.name:
                    continue
                key = normalize_command_name(node.name)
                self._definitions.setdefault(key, []).append(node)
                if node.is_filter or node.body is None:
                    self._ambiguous.add(key)
                    continue
                # A name with more than one definition is not foldable everywhere: which body a call
                # reaches depends on the order and scope in which the definitions run, which only
                # `_functions_at` reads, and only where the script's own body orders them.
                if key in self._functions:
                    self._ambiguous.add(key)
                self._functions[key] = node

    def _functions_at(self, site: Node) -> _FunctionTable:
        """
        The functions a run that *site* starts may call. A name with one definition denotes it,
        unless a call to the name may run before it. A name with several denotes the last of them
        that runs before *site*, where every one is a statement of the script's own body and *site*
        runs as part of a later statement of that body: those run in the order they are written,
        and nothing in between defines the name again. A filter, a definition with no body and an
        assignment into the `function:` namespace leave a name no call may run.
        """
        statement = self._statement_running(site)
        live: dict[str, Ps1FunctionDefinition] = {}
        for key, definitions in self._definitions.items():
            if key in self._rebound or any(d.is_filter or d.body is None for d in definitions):
                continue
            if len(definitions) == 1:
                if key not in self._unreached:
                    live[key] = definitions[0]
                continue
            if statement is None:
                continue
            order = self._statement_order
            if not all(id(definition) in order for definition in definitions):
                continue
            before = [d for d in definitions if order[id(d)] < order[id(statement)]]
            if before:
                live[key] = before[-1]
        return _FunctionTable(
            live,
            frozenset(self._definitions),
            _denotations(self._commands, self._script),
            {} if self._commands is None else self._commands.alias_targets(),
        )

    def _statement_running(self, site: Node) -> Node | None:
        """
        The statement of the script's own body that runs *site* while it runs, or `None` where
        *site* stands in the body of a function or a script block, which runs when it is called, or
        in the body of a `trap`, which runs when an error is raised below it.
        """
        if self._script is None:
            return None
        cursor = site
        while True:
            if isinstance(cursor, (Ps1ScriptBlock, Ps1TrapStatement)) or cursor.parent is None:
                return None
            if cursor.parent is self._script:
                return cursor if id(cursor) in self._statement_order else None
            cursor = cursor.parent

    def visit_Ps1FunctionDefinition(self, node: Ps1FunctionDefinition):
        return None

    def visit_Ps1ClassDefinition(self, node: Ps1ClassDefinition):
        return None

    def visit_Ps1EnumDefinition(self, node: Ps1EnumDefinition):
        return None

    def visit_Ps1CommandInvocation(self, node: Ps1CommandInvocation):
        self.generic_visit(node)
        if is_piped_into(node):
            return None
        name_str = get_command_name(node)
        if name_str is None:
            return None
        key = normalize_command_name(name_str)
        functions = self._functions_at(node)
        funcdef = functions.live.get(key)
        if funcdef is None:
            return None
        if carried_redirections(node) or node.invocation_operator == '.':
            # What this pass installs is an expression and an expression carries no redirections. A
            # call that dot-sources the function runs its body in the scope of the caller, which
            # keeps what the body writes, its parameters included, and a value standing in for it
            # keeps none.
            return None
        if self._commands is not None and (
            self._commands.denotation(node).kind is not CommandKind.FUNCTION
        ):
            # Folding a call into its function body is a claim that the name denotes that function.
            # An alias of the same name beats it, so `Set-Alias echo X; function echo { }; echo`
            # runs the alias, not the body — folding it would substitute a value 5.1 never produces.
            return None
        if funcdef.body is None:
            return None
        values = self._argument_values(node)
        if values is None:
            return None
        binding = bind_arguments(funcdef.body, node.arguments, values)
        if binding is None:
            return None
        answers = self._answers()
        handed = (tuple(sorted(binding.parameters.items())), binding.remaining)
        live = tuple(sorted(
            (name, self._definitions[name].index(definition))
            for name, definition in functions.live.items()
        ))
        call = (key, handed, stands_in_a_stream(node), live)
        if call in answers:
            remembered = answers[call]
            if remembered is None:
                return None
            self._resolved.add(key)
            return _clone_node(remembered)
        interpreter = _Ps1Interpreter(
            max_iterations=self.max_iterations,
            max_string_len=self.max_string_len,
            functions=functions,
            strict_v2_may_be_in_force=self._strict_v2,
            unset_reads_refused=self._unset_reads_refused,
        )
        try:
            stream = interpreter.emit(funcdef.body, _bound_names(binding))
        except InvokeExpression as iex:
            parsed = iex.parsed
            if parsed is None:
                return None
            if _runs_nothing(parsed):
                own_scope = False
            else:
                for own_scope in (True, False):
                    if _runs_alike_where_the_call_stands(
                        parsed.script, funcdef, interpreter._env, functions, own_scope
                    ):
                        break
                else:
                    return None
            self._resolved.add(key)
            return self._make_iex_node(iex.code, in_a_block=not own_scope)
        except _BudgetExhausted:
            answers[call] = None
            return None
        except _Ps1InterpreterError:
            return None
        replacement = _spelled(_written_in_place_of(node, stream))
        answers[call] = None if replacement is None else _clone_node(replacement)
        if replacement is not None:
            self._resolved.add(key)
        return replacement

    def _answers(self) -> dict[Hashable, Expression | None]:
        """
        The answers `_CallMemory` holds for the definitions and settings of this walk, asked for
        once per walk and only where a call is about to be run.
        """
        if self._remembered is None:
            commands = self._commands
            definitions = tuple(
                (
                    name,
                    tuple(canonical(definition) for definition in written),
                    commands is not None and bool(commands.alias_definitions(name)),
                )
                for name, written in sorted(self._definitions.items(), key=lambda item: item[0])
            )
            self._remembered = self._memory.answers((
                definitions,
                self.max_iterations,
                self.max_string_len,
                self._strict_v2,
                self._unset_reads_refused,
            ))
        return self._remembered

    @staticmethod
    def _argument_values(node: Ps1CommandInvocation) -> list[Ps1Fact | None] | None:
        """
        What each argument of *node* pins, `None` for a parameter name written without a value, or
        `None` for the whole call where an argument pins nothing. The value comes through `read`,
        not from an integer literal's derived `value`: `0xFFFFFFFF` binds to a parameter as -1,
        where its derived value is four billion.
        """
        values: list[Ps1Fact | None] = []
        for argument in node.arguments:
            if isinstance(argument, Ps1CommandArgument):
                if argument.kind is Ps1CommandArgumentKind.SWITCH:
                    values.append(None)
                    continue
                argument = argument.value
            fact = read(argument)
            if not is_value(fact):
                return None
            values.append(fact)
        return values

    @staticmethod
    def _make_iex_node(code: str, in_a_block: bool = False) -> Ps1CommandInvocation:
        """
        Build an `Invoke-Expression 'code'` command node so that the existing IEX-inlining pass
        can pick it up in a later round, run in a block of its own by `&` when *in_a_block* is set.
        """
        call = Ps1CommandInvocation(
            name=Ps1StringLiteral(value='Invoke-Expression', raw='Invoke-Expression'),
            arguments=[Ps1CommandArgument(
                kind=Ps1CommandArgumentKind.POSITIONAL,
                name='',
                value=make_string_literal(code),
            )],
        )
        if not in_a_block:
            return call
        block = Ps1ScriptBlock(body=[Ps1ExpressionStatement(expression=call)])
        return Ps1CommandInvocation(name=block, invocation_operator='&')

    def _remove_resolved_definitions(self, root):
        """
        Delete each definition this pass resolved calls to, as one edit with nothing else, once no
        call to it stands anywhere but in the body of a function that goes in the same batch; all
        of them are one batch decided against one tree
        (`refinery.lib.scripts.ps1.deobfuscation.removal.Ps1RemovalPlans`), so a script emitting
        one function per operation is judged with one build of the models however many it holds.

        The calls that still stand are read off the tree as the fold left it, wherever they sit: one
        the fold refused, one piped into, one in a body this pass never ran. Any of them keeps the
        definition, since deleting it leaves the call running whatever else answers to the name —
        `whoami.exe` for a function `whoami`. A call in the body of the function itself, or of one
        that goes beside it, goes with that body. A function whose calls this pass resolved none
        of, and that no body going in the batch calls, is not this pass's to delete, and neither is
        one the script reaches other than by calling it, such as through `$function:K` or
        `Get-Command K` (`refinery.lib.scripts.ps1.analysis.callgraph.Ps1CallGraph.hands_out`).

        A removal can be declined — a definition holding a payload is kept whatever the call graph
        says — so what lands is read off what the batch accepts, back to a fixpoint: a definition
        the batch declines is withdrawn, and so is every one whose calls stood in its body. The
        batch only shrinks, so this terminates.
        """
        cache = model_cache(self, root)
        graph = cache.call_graph
        candidates = {
            key: funcdef for key, funcdef in self._functions.items()
            if key not in self._ambiguous
            and not graph.hands_out(key)
            and isinstance(funcdef.parent, (Ps1Script, Block))
        }
        sites = {key: graph.call_sites(key) for key in candidates}
        going: dict[str, Ps1FunctionDefinition] = {}
        growing = True
        while growing:
            growing = False
            for key, funcdef in candidates.items():
                if key not in going and self._goes_beside(key, sites[key], going):
                    going[key] = funcdef
                    growing = True
        if not going:
            return
        plans = Ps1RemovalPlans(
            handlers=cache.handlers,
            under_the_world=False,
            error_state=cache.error_state,
        )
        for funcdef in going.values():
            if isinstance(parent := funcdef.parent, (Ps1Script, Block)):
                plans.propose_in(parent, funcdef)
        while True:
            accepted = {id(statement) for statement in plans.accepted}
            broken = [
                key for key, funcdef in going.items()
                if id(funcdef) not in accepted or not self._goes_beside(key, sites[key], going)
            ]
            if not broken:
                break
            for key in broken:
                plans.withdraw(going.pop(key))
        if plans.commit():
            self.mark_changed()

    def _goes_beside(
        self,
        key: str,
        standing: Sequence[Ps1CallSite],
        going: Mapping[str, object],
    ) -> bool:
        """
        Whether the definition of *key* may go beside the definitions of the names in *going*, where
        *standing* are the calls to it that stand in the tree. See `_remove_resolved_definitions`.
        """
        called_by_a_body_that_goes = False
        for site in standing:
            if site.caller == key:
                continue
            if site.caller is None or site.caller not in going:
                return False
            called_by_a_body_that_goes = True
        return called_by_a_body_that_goes or key in self._resolved


class Ps1SubExpressionEvaluator(Transformer):
    """
    Evaluate a `$(...)` whose body the interpreter can run, replacing the body with one statement
    that spells the value it produced.

    The value domain folds only the bodies it can pin as literal structure; every other body — a
    statement, an operator, an unbound name — is `UNKNOWN` to it and is exactly what this pass may
    fold instead. No fold the domain performs is revisited: a body it pinned reads as a fact and
    this pass declines it.

    A sub-expression runs in the scope it is written in, so a fold is a claim about everything
    around it, and each part of that claim is a refusal here rather than a guess: the names the body
    reads were written nowhere it can see, and its state does not carry between evaluations of the
    one site. The names it writes are the one claim answered differently — a name a reader could
    observe is retained, with one store per name holding the final value the emulator computed,
    hoisted before the statement the sub-expression is written in. The value is the stream the body
    emits, collapsed the way a function result collapses.
    """

    def __init__(
        self,
        max_iterations: int = _MAX_INTERPRETER_ITERATIONS,
        max_string_len: int = _MAX_INTERPRETER_STRING_LEN,
    ):
        super().__init__()
        self.max_iterations = max_iterations
        self.max_string_len = max_string_len
        self._entry = False
        self._model: Ps1SemanticModel | None = None
        self._unseen = _NOTHING_UNSEEN
        self._read_at_the_end = False
        self._strict_v2 = True
        self._unset_reads_refused = _NOTHING_UNSEEN
        self._write_sites: dict[str, list[Node]] = {}
        self._commands = _NO_FUNCTIONS

    def visit(self, node: Node):
        if self._entry or not isinstance(node, Ps1Script):
            return super().visit(node)
        self._entry = True
        try:
            cache = model_cache(self, node)
            self._model = cache.model
            self._commands = _no_functions(cache, node)
            # The same readers `Ps1PrefixEvaluator` guards its stores against: code the tree runs
            # as data — an `iex` payload spelled out or hidden behind an alias of the script's own —
            # reads a name no occurrence stands for, and the splice that installs it runs after
            # this pass. Where any site runs such code (`_runs_code_the_tree_cannot_see`), every
            # written name may be read unseen; the trusting model's lifting of a leak opener is
            # about payloads it cannot read and not about one standing in the tree.
            if _runs_code_the_tree_cannot_see(node, cache):
                self._unseen = _EVERY_NAME_UNSEEN
            else:
                self._unseen = cache.names_may_be_read_unseen
            self._read_at_the_end = cache.caller_reads_the_script_scope
            self._strict_v2 = _strict_v2_may_be_in_force(cache)
            self._unset_reads_refused = _unset_reads_refused(node, cache)
            self._write_sites = cache.model.write_sites()
            return super().visit(node)
        finally:
            self._entry = False
            self._model = None
            self._unseen = _NOTHING_UNSEEN
            self._read_at_the_end = False
            self._strict_v2 = True
            self._unset_reads_refused = _NOTHING_UNSEEN
            self._write_sites = {}
            self._commands = _NO_FUNCTIONS

    def visit_Ps1SubExpression(self, node: Ps1SubExpression):
        self.generic_visit(node)
        model = self._model
        if model is None or read(node) is not UNKNOWN:
            return None
        reads, written = _names_read_and_written(node)
        if not self._may_evaluate(node, written):
            return None
        retained = _names_a_reader_may_observe(
            self._model,
            self._unseen,
            self._read_at_the_end,
            (node,),
            written,
        )
        if retained is None:
            return None
        hoist = None
        if retained:
            hoist = self._hoist_position(node)
            if hoist is None:
                return None
        result = self._evaluate(node, reads)
        if result is None:
            return None
        value, env = result
        if _spells_a_shared_container(value, *(env[name] for name in retained if name in env)):
            return None
        literal = _spelled(value)
        if literal is None:
            return None
        stores = _retained_stores(retained, env)
        if stores is None:
            return None
        if stores:
            if hoist is None:
                return None
            container, statement = hoist
            if not substitute_statement(container, statement, [*stores, statement]):
                return None
        if not substitute_list(node, 'body', [Ps1ExpressionStatement(expression=literal)]):
            return None
        self.mark_changed()
        return None

    def _may_evaluate(self, node: Ps1SubExpression, written: set[str]) -> bool:
        if carried_redirections(node):
            # 5.1 keeps what a redirected stage writes out of the stream this folds, and the
            # interpreter refuses the spelling already; this is the one scan that keeps the
            # driver sound should a parser change ever open a path the interpreter does not.
            return False
        for descendant in node.walk():
            if isinstance(
                descendant,
                (Ps1ReturnStatement, Ps1BreakStatement, Ps1ContinueStatement),
            ):
                # These act on the scope the sub-expression is written in — a `return` exits the
                # enclosing function, a `break` the enclosing loop — so the value this would
                # install is not the value the script produces.
                return False
        return self._reads_follow_certain_writes(node, written)

    def _reads_follow_certain_writes(
        self, node: Ps1SubExpression, written: set[str],
    ) -> bool:
        """
        Whether every read of a name the body writes follows a write of it that certainly ran.
        A read that can execute with the name unset answers `$null` on a fresh evaluation and the
        value the previous evaluation left on the host, and a sub-expression inside a loop is
        evaluated more than once. Textual order alone does not certify: a write nested in a branch
        that does not run leaves the read seeing the store the last evaluation made.
        """
        certain: set[str] = set()
        for statement in node.body:
            store = _plain_statement_store_target(statement)
            if store is not None:
                name, value = store
                if not self._reads_certified(value, written, certain):
                    return False
                certain.add(name)
                continue
            if isinstance(statement, Ps1ForLoop):
                if not self._for_reads_follow(statement, written, certain):
                    return False
                continue
            if not self._reads_certified(statement, written, certain):
                return False
        return True

    def _for_reads_follow(
        self, loop: Ps1ForLoop, written: set[str], certain: set[str],
    ) -> bool:
        """
        A top-level `for` initializer runs exactly once, before the condition, the iterator and the
        body, so a plain store it carries certifies every read after it — its own right side
        excepted, which a store does not reach across: `for($c = $c + 'x'; …)` reads the value the
        previous evaluation left.
        """
        parts: list[Node] = []
        initializer = loop.initializer
        if initializer is not None:
            store = _plain_store_target(initializer)
            if store is not None:
                name, value = store
                if not self._reads_certified(value, written, certain):
                    return False
                certain.add(name)
            else:
                parts.append(initializer)
        parts.extend(
            part for part in (loop.condition, loop.iterator, loop.body) if part is not None
        )
        return all(self._reads_certified(part, written, certain) for part in parts)

    def _reads_certified(self, root: Node | None, written: set[str], certain: set[str]) -> bool:
        """
        Whether every observing read under *root* of a name written somewhere in the body is
        covered by *certain* — the names a store that certainly ran has bound — or by the
        header of a `foreach` the read sits inside, a body running only after its binding.
        """
        if root is None:
            return True
        for descendant in root.walk():
            if not isinstance(descendant, Ps1Variable):
                continue
            if descendant.scope not in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL):
                continue
            if not occurrence_role(descendant).observes:
                continue
            name = _variable_key(descendant.name)
            if name not in written or name in certain:
                continue
            if self._bound_by_a_foreach_body(descendant, name):
                continue
            return False
        return True

    def _bound_by_a_foreach_body(self, var: Ps1Variable, name: str) -> bool:
        """
        Whether *var* sits inside the body of a `foreach` whose header binds *name*.
        """
        cursor: Node = var
        inside_a_body = False
        while (parent := cursor.parent) is not None:
            if isinstance(parent, Ps1ForEachLoop):
                if inside_a_body:
                    bound = parent.variable
                    if isinstance(bound, Ps1Variable) and bound.name.lower() == name:
                        return True
                inside_a_body = False
            elif (
                isinstance(parent, Block)
                and isinstance(parent.parent, Ps1ForEachLoop)
                and parent.parent.body is parent
            ):
                inside_a_body = True
            cursor = parent
        return False

    def _hoist_position(self, node: Ps1SubExpression) -> tuple[Node, Statement] | None:
        """
        The statement the retained stores go before and the body that holds it, or `None` for a
        position whose window is not empty.

        A retained store runs earlier than the body's own store did — before the statement the
        sub-expression is written in rather than inside it — so the statement between the two must
        read nothing the store writes before it reaches the sub-expression. That holds exactly where
        the sub-expression is the first thing its statement evaluates: the entire right-hand side
        of a plain `$name = ...` assignment, or a bare expression statement. A compound assignment
        reads its target first and an index assignment its container, so both keep the refusal; so
        does every position deeper inside a statement, which reads what stands before the
        sub-expression to build the expression around it.
        """
        parent = node.parent
        if isinstance(parent, Ps1ExpressionStatement) and parent.expression is node:
            statement = parent
        else:
            if not (
                isinstance(parent, Ps1AssignmentExpression)
                and parent.value is node
                and parent.operator == '='
                and isinstance(parent.target, Ps1Variable)
                and parent.target.scope in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL)
                and isinstance(parent.parent, Ps1ExpressionStatement)
                and parent.parent.expression is parent
            ):
                return None
            statement = parent.parent
        container = statement.parent
        if container is None:
            return None
        body = get_body(container)
        if body is None or not any(one is statement for one in body):
            return None
        return container, statement

    def _evaluate(
        self, node: Ps1SubExpression, reads: set[str],
    ) -> tuple[Ps1Fact, Mapping[str, Ps1Fact]] | None:
        """
        The value the body's success stream collapses to and the environment the body left, or
        `None` where this will not answer. A name the body reads before it writes it is `$null`
        where nothing assigns it anywhere and refused where a write outside the body may have
        bound it first, or wherever `_unset_reads_refused` refuses every such read. The interpreter
        is given no functions: a user-function call inside a `$(...)` declines, because the
        call-site bookkeeping that licenses folding a call is the function evaluator's and does not
        transfer to a value position. An `Invoke-Expression` the body raises refuses the fold rather
        than installing the command the function evaluator substitutes, which would drop the rest
        of the stream.
        """
        bound_elsewhere = frozenset(name for name in reads if self._written_outside(node, name))
        refused = self._unset_reads_refused
        interpreter = _Ps1Interpreter(
            max_iterations=self.max_iterations,
            max_string_len=self.max_string_len,
            functions=self._commands,
            strict_v2_may_be_in_force=self._strict_v2,
            unset_reads_refused=Ps1NameSet(refused.every_name, refused.names | bound_elsewhere),
        )
        try:
            value = interpreter._exec_statements(node.body)
        except (InvokeExpression, _Ps1InterpreterError):
            return None
        return value, interpreter._env

    def _written_outside(self, node: Ps1SubExpression, name: str) -> bool:
        region_ids = {id(node)}
        return any(
            not _is_inside(site, region_ids) for site in self._write_sites.get(name, ())
        )


class Ps1PrefixEvaluator(Transformer):
    """
    Evaluate the leading statements of the top-level script body, replacing the run prefix the
    interpreter can execute with the stores a reader could observe.

    A decode loop at the top of a script is beyond every other driver: the function evaluator
    needs a call, the pipeline a pipeline, the sub-expression evaluator a `$(...)`, and a value
    the domain can pin. What the interpreter runs here instead is the statements the script
    itself starts with — one environment held across them, because a decode loop's accumulator
    is written by one statement and read by nothing until a later one.

    **The prefix is the longest clean run from the top and nothing else.** The first statement
    that refuses ends it and ends the pass: a statement is never skipped over, because a refused
    statement may write a name a later read observes — `read-host | % { $a = 2 }` writes script
    scope on a host — and the statements after one that emits are not reached by this pass
    either, an emitted value being the script's own output. A `return`, `break` or `continue`
    that leaves a statement, an `Invoke-Expression` handed out, and any exception at all end it
    alike.

    **The interpreter is given no functions and no caller.** A call inside the prefix declines —
    the call-site bookkeeping that licenses folding one is the function evaluator's — and a read of
    a name before the prefix writes it is the `$null` a script run of its own reads, except where
    `_unset_reads_refused` says something the tree does not show may have bound it.

    **What the fold keeps is decided over the whole prefix at once.** The names the prefix
    writes are asked of the union of its statements' subtrees — per-statement retention would
    drop the store a later statement reads — and one store per observed name lands in place of
    the first folded statement, holding the final value the interpreter computed. The removal is
    proposed as one group that stands or falls together, through
    `refinery.lib.scripts.ps1.deobfuscation.removal.Ps1RemovalPlan`, with `removals_may_fault`
    `False`: the pass has run every statement it removes to completion, so the fault a deleted
    statement would have raised is one the interpreter already declined to see — the same
    exposure the sub-expression evaluator's folds carry and the emulator oracle ledgers.

    **A library is not this pass's to edit.** A script that only defines, stores and discards
    keeps what it stores for the caller that dot-sources it
    (`refinery.lib.scripts.ps1.analysis.effects.is_a_library`), which is the same line the
    cleanup passes hold, so the pass stands down over one entirely rather than weighing each
    store itself. A script that runs something has no such caller to answer to, and there the
    store no reader observes is dropped exactly as the cleanup passes drop it.

    **A reader can hide in code the script runs as data.** A store is dropped only for want of a
    reader, and the code an `Invoke-Expression` site runs — spelled out as a literal, hidden behind
    an alias of the script's own, or still a .NET chain a later sweep decodes — is a reader that
    stands nowhere in the tree until the splicer installs it. Where any site runs code the tree
    cannot show (`_runs_code_the_tree_cannot_see`), every name the prefix writes is kept: the fold
    still replaces the loop with the values it computed, it only declines to decide that one of
    them is read by nothing. `$JUA = 700; sal e iex; e '$JUA'` is the shape that caught this —
    folded ahead of the splice, the store the spliced code reads is the one a reader-less fold
    deletes.

    **A value two routes reach is not spelled.** A container the interpreter holds under two
    names — `$a[0] = $x`, a `@(...)` that collects another variable's elements — is one object on
    the host, and the statements after the fold may write through one name what a later read takes
    through the other. The literal a fold writes for it is a second object where one was, so the
    fold declines over the whole prefix when any value it would spell is a container more than one
    route reaches (`_spells_a_shared_container`); the interpreter's own answer keeps the alias,
    which is why the refusal is asked of its state rather than of the tree.

    A prefix whose stores spell its own statements is left alone, so a fold that changes nothing
    does not mark the tree changed and set the pipeline rewriting it until its budget runs out.
    """

    def __init__(
        self,
        max_iterations: int = _MAX_INTERPRETER_ITERATIONS,
        max_string_len: int = _MAX_INTERPRETER_STRING_LEN,
    ):
        super().__init__()
        self.max_iterations = max_iterations
        self.max_string_len = max_string_len

    def visit(self, node: Node):
        if isinstance(node, Ps1Script):
            self._fold_prefix(node)

    def _fold_prefix(self, script: Ps1Script) -> None:
        body = list(script.body)
        if not body:
            return
        cache = model_cache(self, script)
        if is_a_library(script, cache.world_reach):
            return
        journal = _StoreJournal()
        interpreter = _Ps1Interpreter(
            max_iterations=self.max_iterations,
            max_string_len=self.max_string_len,
            functions=_no_functions(cache, script),
            strict_v2_may_be_in_force=_strict_v2_may_be_in_force(cache),
            unset_reads_refused=_unset_reads_refused(script, cache),
            journal=journal,
        )
        folded: list[Statement] = []
        for statement in body:
            if not self._may_fold(statement):
                break
            stream: list[Ps1Fact] = []
            try:
                interpreter._emit_stmt(statement, stream)
            except Exception:
                interpreter._roll_back()
                break
            if stream:
                interpreter._roll_back()
                break
            folded.append(statement)
            journal.clear()
        if not folded:
            return
        env = interpreter._env
        if _spells_a_shared_container(*env.values()):
            return
        written = set[str]()
        for statement in folded:
            written |= _names_read_and_written(statement)[1]
        if _runs_code_the_tree_cannot_see(script, cache):
            unseen = _EVERY_NAME_UNSEEN
        else:
            unseen = cache.names_may_be_read_unseen
        retained = _names_a_reader_may_observe(
            cache.model,
            unseen,
            cache.caller_reads_the_script_scope,
            folded,
            written,
        )
        if retained is None:
            return
        stores = _retained_stores(retained, env)
        if stores is None or _already_spells(folded, stores):
            return
        plan = Ps1RemovalPlan(
            script,
            removals_may_fault=False,
            handlers=cache.handlers,
            under_the_world=False,
            error_state=cache.error_state,
        )
        replacements = [
            (statement, stores if index == 0 else None)
            for index, statement in enumerate(folded)
        ]
        if not plan.propose_together(replacements):
            return
        if plan.commit():
            self.mark_changed()

    def _may_fold(self, statement: Statement) -> bool:
        """
        Whether *statement* is a shape this pass may take out of the script at all. The interpreter
        refuses every statement kind it does not know and every redirected pipeline once execution
        reaches them; the scans here are the backstops for the two ways a statement can be
        unreached by that refusal and still not be this pass's to delete. A `class` or `enum`
        definition registers when the script is compiled, before the first statement runs, so one
        standing in a branch the interpreter never took is a type the compiled script still
        defines. And should a parser change ever open a path the interpreter does not, the
        redirection scan holds the line.
        """
        if carried_redirections(statement):
            return False
        for descendant in statement.walk():
            if isinstance(descendant, (Ps1ClassDefinition, Ps1EnumDefinition)):
                return False
        return True


def _spells_a_shared_container(*spelled: Ps1Fact) -> bool:
    """
    Whether any value among *spelled* is a container more than one route reaches — under two
    names, twice within one value, or from itself. The interpreter holds such a value as one
    object the script can reach two ways and a mutation through either reaches both, which is the
    reach a spelled literal does not have: it is a second object where one was, so statements
    after the fold that write through one name would no longer be read through the other. Measured,
    `$a[0] = $x; $a[0][0] = 9` writes the `9` through to `$x`, which is the alias a copy breaks.

    What a caller hands it is its answer to which values its fold spells: the prefix its whole
    environment, the sub-expression the value it folds to with the stores it retains.
    """
    seen: set[int] = set()
    return any(_revisits_a_container(one, seen) for one in spelled)


def _revisits_a_container(value: Ps1Fact, seen: set[int]) -> bool:
    if not isinstance(value, Ps1Array):
        return False
    if id(value) in seen:
        return True
    seen.add(id(value))
    return any(_revisits_a_container(one, seen) for one in value.elements)


def _already_spells(folded: Sequence[Statement], stores: Sequence[Statement]) -> bool:
    """
    Whether the retained stores spell the statements they would replace, so the edit would
    rewrite the script into itself — the fold a pass that marked it changed anyway would repeat
    until the pipeline's budget ran out.
    """
    if len(folded) != len(stores):
        return False
    spelled: dict[str, Node | None] = {}
    for statement in folded:
        target = _plain_statement_store_target(statement)
        if target is None:
            return False
        name, value = target
        if name in spelled:
            return False
        spelled[name] = value
    for store in stores:
        target = _plain_statement_store_target(store)
        if target is None:
            return False
        name, value = target
        if name not in spelled:
            return False
        written = read(value)
        if written is UNKNOWN or written != read(spelled[name]):
            return False
    return True


def _plain_store_target(expression: Node | None) -> tuple[str, Node | None] | None:
    """
    The name a plain `=` onto an unqualified variable stores and the value it stores, or `None` for
    any other expression shape. The value is handed back rather than re-read off the expression so a
    caller certifies the store without reaching through a node the type checker only knows as a
    `Statement`.
    """
    if not isinstance(expression, Ps1AssignmentExpression) or expression.operator != '=':
        return None
    target = expression.target
    if not isinstance(target, Ps1Variable):
        return None
    if target.scope not in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL):
        return None
    return target.name.lower(), expression.value


def _plain_statement_store_target(statement: Node) -> tuple[str, Node | None] | None:
    """
    The name and value a top-level statement of a statement list stores with a plain `=` onto an
    unqualified variable. Such a statement runs exactly once per evaluation of the list, before every
    later statement, which is what makes it the one certain write.
    """
    if not isinstance(statement, Ps1ExpressionStatement):
        return None
    return _plain_store_target(statement.expression)


def _names_read_and_written(root: Node) -> tuple[set[str], set[str]]:
    """
    The names a subtree reads and the names it writes. A read is every occurrence that observes
    a value — a plain read as much as the target of a `+=`, the operand of a `++` or the
    container a store reaches through — and a write is every occurrence that changes what a
    read observes, `matches` included whenever the subtree holds a `-match` operator that refills
    it. A name a `foreach` header binds is a write and not a read: the header supplies it
    before the body runs. A `switch` binds the pipeline variable for its clause scan and restores
    it once the scan ends, measured, so the scan writes no name any reader outside it observes.
    """
    reads: set[str] = set()
    written: set[str] = set()
    for descendant in root.walk():
        if isinstance(descendant, Ps1Variable):
            if descendant.scope not in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL):
                continue
            role = occurrence_role(descendant)
            name = _variable_key(descendant.name)
            if role.observes:
                reads.add(name)
            if role.stores:
                written.add(name)
        elif (
            isinstance(descendant, Ps1BinaryExpression)
            and descendant.operator.lower() in MATCH_OPERATORS
        ):
            written.add(_MATCHES_NAME)
    return reads, written


def _is_inside(inner: Node, region_ids: set[int]) -> bool:
    """
    Whether *inner* sits inside the subtree of any one node whose id is among *region_ids*.
    """
    cursor: Node | None = inner
    while cursor is not None:
        if id(cursor) in region_ids:
            return True
        cursor = cursor.parent
    return False


def _names_a_reader_may_observe(
    model: Ps1SemanticModel | None,
    unseen: Ps1NameSet,
    read_at_the_end: bool,
    region: Sequence[Node],
    written: set[str],
) -> set[str] | None:
    """
    The written names a reader could observe, or `None` where the fold must refuse outright.

    An engine variable is the outright refusal, because the engine reads it between statements —
    `$OFS` at the next collection coercion, `$ErrorActionPreference` at the next failing cmdlet —
    so a reader of one observes the write wherever a pass could put a store. Every other written
    name is one a reader could observe for one of three reasons, and each is answered by
    retention rather than refusal: the script spells a reader outside *region*, which
    `_binding_reads_outside` answers through the semantic model — in both models, since a spelled
    reader is not what the trusting model's contract excuses — or the script may read it where no
    occurrence of it stands, which
    `refinery.lib.scripts.ps1.analysis.cache.Ps1ModelCache.names_may_be_read_unseen` answers:
    code taken from data, a listing of every variable, a variable handed out; or it is a name of
    the script's own scope, and *read_at_the_end* says the caller that dot-sources the script reads
    those once it has run (`Ps1ModelCache.caller_reads_the_script_scope`). A name with no reader is
    one no fold needs to answer for and is dropped.
    """
    if not written:
        return set()
    if written & PS1_ENGINE_VARIABLES:
        return None
    if unseen.every_name:
        return set(written)
    if model is None:
        return set(written)
    region_ids = {id(outer) for outer in region}
    bindings_of: defaultdict[str, set[Binding]] = defaultdict(set)
    for root in region:
        for descendant in root.walk():
            if (
                isinstance(descendant, Ps1Variable)
                and descendant.name.lower() in written
                and (binding := model.binding_of(descendant)) is not None
            ):
                bindings_of[descendant.name.lower()].add(binding)
    script_scope = model.script_scope
    return (written & unseen.names) | {
        name
        for name in written
        if name not in bindings_of
        or _binding_reads_outside(bindings_of[name], region_ids)
        or read_at_the_end and any(binding.scope is script_scope for binding in bindings_of[name])
    }


def _binding_reads_outside(bindings: set[Binding], region_ids: set[int]) -> bool:
    """
    Whether any of *bindings* is read or written anywhere outside the nodes whose ids are
    *region_ids*: a same-named local of another scope is not a reader of this write, while a reader
    inside a nested function or a captured scriptblock is, and so is a binding a `$using:` read
    arrives at.
    """
    for binding in bindings:
        if binding.read_through_using:
            return True
        for occurrence in (*binding.reads, *binding.writes):
            if not _is_inside(occurrence.node, region_ids):
                return True
    return False


def _runs_code_the_tree_cannot_see(script: Ps1Script, cache: Ps1ModelCache) -> bool:
    """
    Whether any site in *script* runs code the tree does not spell out as statements: a reader of a
    name can hide in it, so a store this tree shows no reader of is not a store nothing reads.

    Two readings of the same question, because neither one alone sees every shape. The suspecting
    world measurement records the openers that run code out of data, a block made or invoked from
    an expression among them; a run that does not trust eval has already measured one over this
    script in `cache.world_measurement`, while a trusting run must measure it here, for the
    cached one is the trusting measurement that lifts the very openers this asks about. And
    `refinery.lib.scripts.ps1.analysis.commands.Ps1CommandModel.world_role` re-asks the question
    of every command invocation with the script's own aliases followed, which the world model
    cannot do: it reads a name one hop through the built-in alias table and no further, so a
    `Set-Alias e iex` hides the leak from it. A role that runs unreadable code or names no command
    this model can bound is the answer that keeps the names; a mutation alone is not, since what it
    changes is the type system and the command table rather than which statements read a name.
    """
    if eval_is_trusted(cache.options):
        measurement = measure_world(script)
    else:
        measurement = cache.world_measurement
    if runs_code_supplied_as_data(measurement):
        return True
    commands = cache.commands
    return any(
        commands.world_role(invocation) in (WorldRole.LEAK, WorldRole.UNKNOWN)
        for invocation in script.walk()
        if isinstance(invocation, Ps1CommandInvocation)
    )


def _retained_stores(
    retained: set[str], env: Mapping[str, Ps1Fact],
) -> list[Statement] | None:
    """
    One store per retained name the emulated code wrote on the taken path, holding the final
    value the emulator computed, or `None` where a value has no spelling.

    Single-threaded execution means nothing observes the intermediate stores, so the value each
    written name holds afterwards is the interpreter's final one; a store that rewrites it where
    the fold can spell it is exact. The names are visited in their own order, so the fold is
    deterministic over a set. A name the code wrote `$null` is stored as `$Null` — it was set on
    5.1, and `Set-StrictMode` tells a set-to-`$null` name from an unset one — and a name holding
    nothing written refuses the fold, because no spelling stores that. A name the code never wrote
    on the taken path is not stored at all: it is unset on both sides of the fold.

    Two names holding the one collection are refused. Each store spells a collection of its own,
    and a change made in place through one name would no longer show through the other.

    A store braces its name wherever the bare spelling would not read back as one: `${a-b}` is a
    name and `$a-b` the variable `$a` less the constant `b`, so a later read of the name would
    not find it.
    """
    stores: list[Statement] = []
    collections: set[int] = set()
    for name in sorted(retained):
        if name not in env:
            continue
        value = env[name]
        if isinstance(value, Ps1Array):
            if id(value) in collections:
                return None
            collections.add(id(value))
        spelled = null_expression() if value is NULL else _spelled(value)
        if spelled is None:
            return None
        stores.append(Ps1ExpressionStatement(
            expression=Ps1AssignmentExpression(
                target=Ps1Variable(name=name, braced=not SIMPLE_IDENTIFIER.match(name)),
                operator='=',
                value=spelled,
            ),
        ))
    return stores


class Ps1ForEachPipeline(Transformer):
    """
    Evaluate pipelines of the form `<array> | %{ <scriptblock> }` by executing the scriptblock
    for each element and replacing the pipeline with the computed result.
    """

    _BUILTIN_VARS = frozenset({'_', 'psitem', 'true', 'false', 'null'})

    def visit_Ps1Pipeline(self, node: Ps1Pipeline):
        self.generic_visit(node)
        if len(node.elements) != 2:
            return None
        src_elem = node.elements[0]
        cmd_elem = node.elements[1]
        if not isinstance(src_elem, Ps1PipelineElement):
            return None
        if not isinstance(cmd_elem, Ps1PipelineElement):
            return None
        items = self._get_constant_array(src_elem.expression)
        if items is None:
            return None
        if cmd_elem.expression is None:
            return None
        cache = model_cache(self, node)
        script_block = extract_foreach_scriptblock(
            cmd_elem.expression,
            cache.closed_world.shadowed_names,
        )
        if script_block is None:
            return None
        if self._has_free_variables(script_block):
            return None
        results: list[Ps1Fact] = []
        interpreter = _Ps1Interpreter(functions=_no_functions(cache, tree_root(node)))
        for item in items:
            try:
                results.extend(interpreter.emit(script_block, {'_': _thawed(item)}))
            except (_Ps1InterpreterError, InvokeExpression):
                return None
        return substituted(node, self._results_to_node(node, results))

    @staticmethod
    def _has_free_variables(script_block: Ps1ScriptBlock) -> bool:
        for node in script_block.walk():
            if isinstance(node, Ps1Variable):
                if node.scope not in (Ps1ScopeModifier.NONE, Ps1ScopeModifier.LOCAL):
                    return True
                if node.name.lower() not in Ps1ForEachPipeline._BUILTIN_VARS:
                    return True
        return False

    @staticmethod
    def _get_constant_array(expr: Expression | None) -> Sequence[Ps1Fact] | None:
        """
        The items a pipeline source hands one at a time, or `None` where this cannot say what they
        are. A scalar source is one item, which is what a pipeline does with one, and a collection
        hands each element. An array cast converts each element to its element type, so the block
        reads what 5.1 hands it: `[char[]](72, 73)` hands two Chars, `[int[]]('1', '2')` two
        Int32s, and `[byte[]](300, 1)` nothing at all, because 5.1 throws there and the pipeline
        never runs. A cast whose type does not resolve is refused, and a cast to a scalar is one
        item: `[string](1, 2)` is one String.
        """
        casts: list[Ps1TypeName] = []
        while isinstance(expr, Ps1CastExpression):
            target = resolve_type(expr.type_name)
            if target is None:
                return None
            if array_element(target) is None:
                break
            casts.append(target)
            expr = expr.operand
        fact = read(expr)
        for target in reversed(casts):
            outcome = convert(fact, target)
            if outcome.may_throw:
                return None
            fact = outcome.value
        if not is_value(fact):
            return None
        elements = elements_of(fact)
        return (fact,) if elements is None else elements

    @staticmethod
    def _results_to_node(pipeline: Ps1Pipeline, results: list[Ps1Fact]) -> Expression | None:
        """
        Turn the success stream of `<array> | %{ ... }` into a node that stands for *pipeline*.

        **A pipeline builds a collection whatever its items are**, so what stands here is the
        stream and nothing narrower — joining a run of one-character strings into one String would
        be wrong: `@('a', 'b') | %{ $_ }` is an `Object[]` of two, so `.Count` is 2, `-join '-'`
        writes the separator, and `foreach` runs twice. Joining is `$OFS`'s job, which
        `refinery.lib.scripts.ps1.analysis.separator` answers: the collection this writes reaches
        the enclosing coercion as a collection, and the fold that follows the emulation is where it
        becomes a String with the separator the script wrote.

        The stream arrives already assembled (see `emit`). Concatenating what a block *returned*
        would flatten a block that hands out one array into the objects inside it: measured,
        `@(1, 2) | %{ $_, $_ }` is four Int32s where `%{ ,($_, $_) }` is two pairs, and a collapsed
        result spells both the same way, which is also why the spelling is the one
        `_written_in_place_of` chooses for where the pipeline stands. A stream that ends up empty is
        refused rather than spelled `$null`, because a pipeline that produced no value is not an
        expression this can put in its place.
        """
        if not results:
            return None
        return _spelled(_written_in_place_of(pipeline, results))


def evaluate_truthy(condition: Expression, bindings: Mapping[str, Ps1Fact]) -> bool | None:
    """
    The truth a PowerShell condition has where each name of *bindings* holds its value, or `None`
    where it cannot be evaluated. A condition that stores into a variable is not evaluated: the run
    that would hold the store ends here, and a caller deciding the condition by the answer drops
    the condition with it. The `$Matches` a match operator fills is not counted as such a store.
    """
    if _names_read_and_written(condition)[1] - {_MATCHES_NAME}:
        return None
    try:
        interp = _Ps1Interpreter(max_iterations=100)
        interp._env = {name: _thawed(value) for name, value in bindings.items()}
        return interp._truthy(interp._eval(condition))
    except (_Ps1InterpreterError, InvokeExpression, _BreakSignal, _ContinueSignal, _ReturnSignal):
        return None
