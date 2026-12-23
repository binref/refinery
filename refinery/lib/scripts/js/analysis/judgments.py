"""
The judgments the effect model of a JavaScript program makes without the summaries of its runs
(`EffectJudgments`): of one node, whether a read of a member is free of getters, whether a base may
be nullish, how a write into a container is classed and which function a call reaches; of one
binding, whether it only holds containers built where it is owned and whether its dead zone ends
before every read the model orders; of one function, whether it escapes and what a use of its
object may do to it; and whether a built-in is still the language's. The summaries of the runs
(`refinery.lib.scripts.js.analysis.effects.EffectModel`) are put together with these judgments,
and the questions of the passes read both.
"""
from __future__ import annotations

import contextlib
import enum
import functools

from dataclasses import dataclass, field
from typing import Callable, Generator, Iterable, Sequence

from refinery.lib.scripts import Expression, Node, tree_root, tree_version
from refinery.lib.scripts.js.analysis.changes import EffectFact, RunFact
from refinery.lib.scripts.js.analysis.conversions import (
    CONVERSION_KEYS,
    NAMES,
    RECEIVER_INSTALL_METHODS,
    ConversionInstalls,
    ConversionSettlement,
)
from refinery.lib.scripts.js.analysis.dominance import DominanceModel, build_dominance
from refinery.lib.scripts.js.analysis.environment import GLOBAL_OBJECT_ALIASES
from refinery.lib.scripts.js.analysis.evaluation import owns_a_run, walk_run
from refinery.lib.scripts.js.analysis.foreign import may_run_code_it_does_not_hold
from refinery.lib.scripts.js.analysis.intrinsics import (
    GLOBAL_OBJECT,
    INHERITED_CHAIN_ROOTS,
    KEYED_WRITE_ROOTS,
    PROTOTYPE_OWNERS,
    SPECIES_KEYS,
    IntrinsicWrites,
    UnfollowedWriteRefusals,
    _GlobalObject,
    unambiguous_callee,
    unambiguous_function,
)
from refinery.lib.scripts.js.analysis.model import (
    _TESTED_FORMS,
    FUNCTION_NODES,
    Binding,
    BindingKind,
    ContainerRole,
    GlobalInstalls,
    SemanticModel,
    arguments_reads_only_elements,
    container_reference_role,
    element_positions,
    enclosing_member_access,
    enclosing_operator,
    is_invocation_target,
    is_member_write_target,
    is_plain_store_target,
    own_arguments_binding,
)
from refinery.lib.scripts.js.analysis.reach import KeptReadTest
from refinery.lib.scripts.js.analysis.reads import (
    NotedAnswers,
    ReadKind,
    ReadNotes,
    apart,
    read_path,
)
from refinery.lib.scripts.js.analysis.records import ReferenceTest
from refinery.lib.scripts.js.builtins import (
    METHOD_KEYS_READ,
    PURE_GLOBAL_FUNCTIONS,
    PURE_INTRINSIC_METHODS,
    PURE_INTRINSIC_ROOTS,
)
from refinery.lib.scripts.js.keys import (
    NO_IS_STRICTER,
    KeyAssumptions,
    KeyReveals,
    installers_read,
    key_is,
    key_may_be,
    key_text,
)
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsBooleanLiteral,
    JsCallExpression,
    JsConditionalExpression,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsLogicalExpression,
    JsMemberExpression,
    JsNewExpression,
    JsNullLiteral,
    JsNumericLiteral,
    JsObjectExpression,
    JsProperty,
    JsPropertyKind,
    JsRestElement,
    JsReturnStatement,
    JsSequenceExpression,
    JsSpreadElement,
    JsStringLiteral,
    JsTaggedTemplateExpression,
    JsTemplateLiteral,
    JsThrowStatement,
    JsUnaryExpression,
    JsVariableDeclarator,
    is_generator_function,
    object_member_access_runs_accessor,
    strip_parens,
    value_is_discarded,
)
from refinery.lib.scripts.js.values import (
    JS_HOLE,
    BuiltinFunction,
    RegExpObject,
)

_REGEXP_TEXT_KEYS = CONVERSION_KEYS | frozenset({
    'source',
    'flags',
    'hasIndices',
    'global',
    'ignoreCase',
    'multiline',
    'dotAll',
    'unicode',
    'unicodeSets',
    'sticky',
})
"""
The keys of `RegExp.prototype` whose replacement changes what converting a regular expression
gives: a conversion key, and the getters `RegExp.prototype.toString` reads, `source` and `flags`
and every flag `flags` reads in turn.
"""

_FRESH_ARRAY_RESULT_METHODS = frozenset({
    'slice',
    'concat',
    'map',
    'filter',
    'flat',
    'flatMap',
})
"""
`Array.prototype` methods the specification requires to return a *newly created* array, so a write through the
result cannot be observed through the receiver. Membership turns on that guarantee alone and not on any other
property a method may have: `join` returns a string, `reverse` and `sort` return the receiver itself, and
`splice` returns a fresh array but also mutates the receiver — none of them belong here.

Each of these routes through ArraySpeciesCreate, which reads `constructor[Symbol.species]` off the
receiver, so the guarantee holds only for a receiver whose prototype and `constructor` the program
has left alone. `EffectJudgments.trusted_prototype` answers the prototype half and
`EffectJudgments._species_written` the per-receiver half; the interpreter additionally refuses to
model a named property write on an array at all.
"""

_ARRAY_READING_METHODS = frozenset({
    'at',
    'includes',
    'indexOf',
    'join',
    'lastIndexOf',
    'slice',
})
"""
`Array.prototype` methods a call of which leaves its receiver as it was: the method neither writes
the receiver nor hands it to code of the program, as `map` hands it to its callback. Code of the
program may still run during the call, converting an argument (`valueOf`, `toString`), an element
`join` converts, or the constructor `slice` creates its result with, but none of it is handed the
receiver: it reaches the array only through a reference of its own, which the container question
judges like every other. That holds for an array that owns every position below its length: at a
hole, the method reads the position from the prototypes, where an accessor is handed the receiver.
Unlike `_FRESH_ARRAY_RESULT_METHODS`, membership says nothing about the result.
"""

_PURE_CONSTRUCTOR_ROOTS = frozenset({'Array'})
"""
Intrinsic roots whose `new`-construction has no observable effect when its arguments are safe. Only
`Array` here: it is already guarded against reassignment and shadowing by
`refinery.lib.scripts.js.analysis.summaries.intrinsics_pristine` (it is a
`refinery.lib.scripts.js.builtins.PURE_INTRINSIC_ROOTS` member via `Array.isArray`), and its sole
throw is a bad single numeric length. Adding a root not already in
`refinery.lib.scripts.js.builtins.PURE_INTRINSIC_ROOTS` (e.g. `Object`) requires first extending
the `refinery.lib.scripts.js.analysis.summaries.intrinsics_pristine` guard to it, or trusting
`new Object()` while `Object` was monkeypatched would be unsound.
"""

_SPEC_GLOBAL_INTRINSICS = frozenset({
    'Object',
    'Boolean',
    'Symbol',
    'BigInt',
    'Number',
    'Math',
    'Date',
    'String',
    'RegExp',
    'Array',
    'JSON',
    'Promise',
    'Reflect',
    'Proxy',
    'Map',
    'Set',
    'WeakMap',
    'WeakSet',
    'ArrayBuffer',
    'SharedArrayBuffer',
    'DataView',
    'Int8Array',
    'Uint8Array',
    'Uint8ClampedArray',
    'Int16Array',
    'Uint16Array',
    'Int32Array',
    'Uint32Array',
    'Float32Array',
    'Float64Array',
    'BigInt64Array',
    'BigUint64Array',
    'Error',
    'EvalError',
    'RangeError',
    'ReferenceError',
    'SyntaxError',
    'TypeError',
    'URIError',
})
"""
Global properties the ECMAScript specification mandates as writable, configurable *data* properties of
the global object. A read of one runs no user getter and so carries no observable effect, soundly and
without any host assumption.
"""

_HOST_GLOBAL_INTRINSICS = frozenset({
    'TextDecoder',
    'TextEncoder',
    'Buffer',
})
"""
Global intrinsics a standard, non-adversarial host (Node, browsers) exposes as data properties. Trusted
like `_SPEC_GLOBAL_INTRINSICS`, but resting on that host assumption rather than the language standard.
"""

_GLOBAL_DATA_PROPERTIES = _SPEC_GLOBAL_INTRINSICS | _HOST_GLOBAL_INTRINSICS

_POISON_PILL_PROPERTIES = frozenset({'caller', 'arguments', '__proto__'})
"""
Property names whose read is never treated as getter-free even off an otherwise trusted base. `caller`
and `arguments` are the poison-pill accessors on strict and built-in functions — reading one may throw a
`TypeError` — and `__proto__` is an `Object.prototype` accessor rather than an own data slot. A read of
one carries a possible throw or accessor call, so it is not the plain field read the getter-safe base
rule would otherwise clear.
"""

_PROTOTYPE_REPLACING_KEY = '__proto__'
"""
The key a write through which replaces the prototype of what it writes, so that a read passing it
then passes prototypes no question about the chain names.
"""

_EXPORTS = frozenset({'exports'})


_PURE_METHODS_OF = {
    root: frozenset(name.partition('.')[2] for name in PURE_INTRINSIC_METHODS if name.partition('.')[0] == root)
    for root in PURE_INTRINSIC_ROOTS
}
"""
The methods of `refinery.lib.scripts.js.analysis.intrinsics.PURE_INTRINSIC_METHODS`, by the root
that holds them.
"""


def _is_poison_pill_property(member: JsMemberExpression, assumptions: KeyAssumptions) -> bool:
    """
    Whether *member* reads a poison-pill property (`.caller`, `.arguments`, `.__proto__`) by name, in
    the dotted (`f.caller`) or a computed form (`f['caller']`). A computed access whose key is not
    known (`f[k]`) names no fixed property and does not count; *assumptions* records it
    (`refinery.lib.scripts.js.keys.key_is`).
    """
    return key_is(member, _POISON_PILL_PROPERTIES, assumptions)


_FUNCTION_KEYS_READ_IN_PLACE = frozenset({'call', 'apply', 'toString', 'name', 'length'})
"""
The keys `EffectJudgments.function_object_untouched` lets a read of a function take: `call` and
`apply` run it, and `toString`, `name` and `length` answer what it was created with. `bind` is not
one of them, because `new` on the bound copy builds an object whose `constructor` is the function.
"""

_FUNCTION_FOLLOW_LIMIT = 4
"""
How many names and parameters `EffectJudgments.function_object_untouched` follows a function object
through before it refuses. The limit bounds a function handed around a cycle of calls.
"""

_UNARY_OPERATORS_READING_A_FUNCTION = frozenset({'typeof', '!', 'void', '+', '-', '~'})


class FunctionUse(enum.IntEnum):
    """
    What a use of a function object may do to the function, from least to most: `IN_PLACE` leaves
    it where it is, in the sense of `EffectJudgments.function_object_untouched`; `TOUCHED` may hand
    it to code that could give it a property of its own, or gives it one under a key other than a
    conversion key; `CONVERSION` may give it a `toString`, `valueOf` or `Symbol.toPrimitive` of its
    own, or a new prototype: a write under a conversion key or under a key known only at runtime,
    an installer call with the function as its target whose key may name a conversion, or a call
    through a key known only at runtime that receives the function.
    """
    IN_PLACE = 0
    TOUCHED = 1
    CONVERSION = 2


_INTRINSIC_CHAIN_ROOTS = frozenset({'Object', 'Function'})
"""
The prototypes an intrinsic root's own chain can contain. `Math` is a plain object and inherits from
`Object.prototype` alone, while a constructor such as `Array` is a function and inherits from
`Function.prototype` first, so a plain read on either walks one of these two.
"""

_LITERAL_RECEIVER_TYPES: dict[type, type] = {
    JsArrayExpression: list,
    JsStringLiteral: str,
    JsNumericLiteral: float,
    JsBooleanLiteral: bool,
    JsObjectExpression: dict,
}
"""
The runtime type of a receiver whose literal syntax fixes it, mapping an AST node type to the value
type `refinery.lib.scripts.js.analysis.intrinsics.PROTOTYPE_OWNERS` is keyed on. A literal is the
one receiver form whose prototype is knowable from the expression alone: `[1, 2].join('-')` has an
array receiver whatever the surrounding program does, whereas `a.join('-')` depends on what `a`
holds and on whether anything mutated it in between.

Deciding this here rather than at each caller is what lets a fold ask about a whole chain without walking
it: the recursive case above resolves an inner link, and this resolves the literal the chain starts from.
The `receiver_type` parameter remains for callers that hold an evaluated receiver — a value whose type is
known but whose syntax is not a literal — and is consulted only when the syntax settles nothing.

A function literal is deliberately absent, so `(function () {}).call(x)` is not a trusted callee. The
interpreter's `.call`/`.apply` dispatch carries no prototype guard, unlike its `list` and `str` neighbours,
so admitting one here would fold a dispatch a patched `Function.prototype` had redirected. Reading a
property of a function literal is a different question and has its own table below.
"""

_LITERAL_READ_TYPES: dict[type, type] = dict(_LITERAL_RECEIVER_TYPES)
_LITERAL_READ_TYPES[JsFunctionExpression] = JsFunctionExpression
_LITERAL_READ_TYPES[JsArrowFunctionExpression] = JsArrowFunctionExpression
"""
The value type of a literal whose *property read* must consult a prototype, extending
`_LITERAL_RECEIVER_TYPES` with the two function forms. Reading `f.name` walks `Function.prototype`,
which a program can patch, so the read needs an answer where the method call above must refuse
outright: the call is unsound to fold because the interpreter cannot guard its dispatch, while the
read is merely a question about one named intrinsic. A function node maps to itself, since the
interpreter represents a function value as its own AST node and
`refinery.lib.scripts.js.analysis.intrinsics.PROTOTYPE_OWNERS` is keyed on that type's name.
"""


class _PureCall:
    """
    Sentinel marking a callee resolved to a known-pure intrinsic, distinct from an unresolved callee.
    """


_PURE = _PureCall()


def _literal_number(node: Node) -> int | float | None:
    """
    The numeric value *node* denotes as a literal, folding a leading `-`/`+` on a numeric literal, or
    `None` when it is not a numeric literal. `void` and any non-literal are not numbers here; `NaN` and
    `Infinity` are identifiers, not literals, so they too return `None`.
    """
    if isinstance(node, JsNumericLiteral):
        return node.value
    if (
        isinstance(node, JsUnaryExpression)
        and node.operator in ('-', '+')
        and isinstance(node.operand, JsNumericLiteral)
    ):
        return -node.operand.value if node.operator == '-' else node.operand.value
    return None


def _array_construct_is_pure(arguments: Sequence[Node]) -> bool:
    """
    Whether `new Array(*arguments)` is a pure allocation — it runs no user code and cannot throw. `Array`
    throws a `RangeError` only for a single numeric argument that is not a valid length
    (`ToUint32(v) != v`, i.e. not an integer in `[0, 2**32)`); a single argument provably not a number
    builds a one-element array; two or more arguments build a list. A spread argument runs the iterable's
    iterator (arbitrary user code) and its element count may be an invalid length, so it is never pure,
    and a single non-literal argument has an unknown value that could be an out-of-range length.
    """
    if any(isinstance(arg, JsSpreadElement) for arg in arguments):
        return False
    if len(arguments) != 1:
        return True
    arg = arguments[0]
    number = _literal_number(arg)
    if number is not None:
        return 0 <= number < 2 ** 32 and number == int(number)
    return isinstance(arg, (
        JsStringLiteral,
        JsBooleanLiteral,
        JsNullLiteral,
        JsArrayExpression,
        JsObjectExpression,
        JsFunctionExpression,
        JsArrowFunctionExpression,
    ))


def container_literal_access_is_plain(node: Node | None) -> bool:
    """
    Whether *node* is a container literal on which a plain member access touches a data slot and
    nothing else: an array or function expression, or an object literal that declares no accessor
    and installs no custom prototype. This is the one shared atom behind every predicate that has to
    decide what a member access on a freshly built value does — `EffectJudgments._base_is_safe` and
    `EffectJudgments._base_getter_safe` here, and `strict_divergence._fresh_writable_base`.

    Each of those asks a further question this deliberately does not answer, which is why they
    remain distinct predicates rather than aliases of this one: whether the base can be nullish,
    whether a primitive or a pristine intrinsic also qualifies, whether every slot is *writable* as
    opposed to merely accessor-free. What they must not disagree about is this atom.

    It answers only what the *literal* declares, so it is never sufficient on its own for a
    getter-freeness question: `[1, 2]` declares no accessor and still inherits everything on
    `Array.prototype` and `Object.prototype`. A caller asking about a read must pair this with
    `EffectJudgments.read_chain_intact`.
    """
    node = strip_parens(node)
    if isinstance(node, JsObjectExpression):
        return not object_member_access_runs_accessor(node)
    return isinstance(node, (JsArrayExpression, JsFunctionExpression, JsArrowFunctionExpression))


def _method_call_is_inert(reference: Node, methods: frozenset[str] | None) -> bool:
    """
    Whether the method call *reference* begins leaves the container it holds unchanged, by the
    promise of a caller that names its inert own *methods*: a call on the container itself,
    `reference.m(...)` or the tag `` reference.m`...` ``, for an `m` among them, and a call on a
    value the container holds, `reference.k.m(...)`, which the caller vouches for. No call is inert
    where *methods* is `None`.
    """
    if methods is None:
        return False
    member = enclosing_member_access(reference)
    if member is None:
        return False
    if not is_invocation_target(member):
        return True
    return key_is(member, methods, NO_IS_STRICTER)


def _method_call_reads_an_array(reference: Node) -> bool:
    """
    Whether *reference* is the receiver of a call of one of `_ARRAY_READING_METHODS`,
    `reference.slice(...)` or the tag `` reference.join`...` ``.
    """
    member = enclosing_member_access(reference)
    if member is None:
        return False
    if not is_invocation_target(member):
        return False
    return key_is(member, _ARRAY_READING_METHODS, NO_IS_STRICTER)


def _owns_every_position(value: Node | None) -> bool:
    """
    Whether *value* is an array literal without holes, so that the array owns every position.
    """
    if not isinstance(value, JsArrayExpression):
        return False
    return all(element is not None for element in value.elements)


def _result_goes_nowhere(node: Node) -> bool:
    """
    Whether the value of *node* is thrown away: it is the value of a statement, an operand of a
    sequence but its last, or a branch of a conditional, an operand of a logical operator or the
    last operand of a sequence whose own value is thrown away. A logical operator tests its left
    operand for truth, which reads nothing of an object.
    """
    while True:
        parent = enclosing_operator(node)
        if isinstance(parent, JsConditionalExpression) and node is not strip_parens(parent.test):
            node = parent
        elif isinstance(parent, JsLogicalExpression):
            node = parent
        elif (
            isinstance(parent, JsSequenceExpression)
            and parent.expressions
            and strip_parens(parent.expressions[-1]) is node
        ):
            node = parent
        else:
            return value_is_discarded(node)


def _is_called_by_name(reference: Node) -> bool:
    """
    Whether *reference* is a name that is itself the callee of a call, which runs what it holds
    there and hands it nowhere.
    """
    parent = reference.parent
    return (
        isinstance(reference, JsIdentifier)
        and isinstance(parent, JsCallExpression)
        and parent.callee is reference
    )


class _WriteClass(enum.Enum):
    """
    How far a member write through a container base can be observed by code outside the writing
    function. `UNOBSERVABLE`: the container is a fresh value the function owns and never lets escape, so
    no other code can ever reach it and the write is invisible. `VIA_RESULT`: the container is a fresh
    local the function owns, but it — or a closure over it — leaves the function only through the value
    the call returns, so the write is seen only if that value is used, and a call whose result is
    discarded may still be dropped. `OBSERVABLE`: the base may alias state the caller already holds — a
    global, a plain parameter, a binding captured from an enclosing scope, or a write hidden behind a
    dynamic scope — so the write is a plain side effect that any caller can observe.
    """
    UNOBSERVABLE = 0
    VIA_RESULT = 1
    OBSERVABLE = 2


class _FreshKind(enum.Enum):
    """
    What an expression is known to evaluate to, for the purpose of deciding whether a write through it can be
    observed. `NOT_FRESH`: nothing is known, so the value may alias state the caller already holds.
    `CONTAINER`: a container no other code can reach, built where the expression sits. `ARRAY`: the same, and
    additionally known to be an array.

    Array-ness is tracked apart from freshness because the two are independent and both are needed: an
    allocating `Array.prototype` method returns a new array only when the receiver really is an array, and an
    object literal carrying its own `slice` is a fresh container whose `slice` may hand back a shared one. A
    boolean would force that second question to be asked separately at the one site that needs it, which is
    how a predicate acquires a divergent copy.
    """
    NOT_FRESH = 0
    CONTAINER = 1
    ARRAY = 2

    @property
    def is_fresh(self) -> bool:
        return self is not _FreshKind.NOT_FRESH


@read_path(ReadKind.RUN, facts=(RunFact.REFUSED,))
def _tell_refusal(refusals: UnfollowedWriteRefusals) -> None:
    """
    Tell the run whose record *refusals* is that a question was answered no because the scan does
    not follow every write.
    """
    refusals.note()


@read_path(ReadKind.RUN, facts=(RunFact.DEFERRED,))
def _tell_deferral(settlement: ConversionSettlement, version: int) -> None:
    """
    Tell the run whose record *settlement* is that a question asked on the tree at *version* was
    refused until a settled tree.
    """
    settlement.defer(version)


@dataclass(eq=False)
class RunRecords:
    """
    The records of the deobfuscation run a cache serves, which the effect models it serves read and
    write: *settlement*, the tree the run settled (`ConversionSettlement`), *refusals*, whether
    a question was answered no because the write scan does not follow every write
    (`UnfollowedWriteRefusals`), and *keys*, what the run revealed of the keys its answers assumed
    away and what the rounds of the call before it revealed
    (`refinery.lib.scripts.js.keys.KeyReveals`), which the semantic models it serves tell. A cache
    made outside a run holds none of them.

    They are the one place a question about the state of the run is asked and a decision told to it:
    each asks or tells through a read path of the run
    (`refinery.lib.scripts.js.analysis.reads.ReadKind.RUN`), which notes its fact
    (`refinery.lib.scripts.js.analysis.changes.RunFact`) in the computation in progress, a question
    the answer it gave, so that the record of a pass run holds what it asked and told the run
    (`refinery.lib.scripts.js.deobfuscation.passrecords`). Records made outside a run tell nothing,
    and so a decision told to them is noted nowhere.
    """
    settlement: ConversionSettlement | None = None
    refusals: UnfollowedWriteRefusals | None = None
    keys: KeyReveals | None = None

    @read_path(ReadKind.RUN, yes=(RunFact.FOLLOWED,), no=(RunFact.UNFOLLOWED,))
    def followed(self, writes: IntrinsicWrites) -> bool:
        """
        Whether the write scan *writes*, as the run reads it, follows every write on a built-in
        object (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.followable`). A no is
        told the run (`RunRecords.refuse`).
        """
        if writes.followable:
            return True
        self.refuse()
        return False

    def refuse(self) -> None:
        """
        Tell the run that a question was answered no because the scan does not follow every write.
        """
        if self.refusals is not None:
            _tell_refusal(self.refusals)

    @read_path(ReadKind.RUN, yes=(RunFact.SETTLED,), no=(RunFact.UNSETTLED,))
    def settled(self, version: int) -> bool:
        """
        Whether the tree at *version* is the one the run settled; a cache made outside a run holds
        no settled tree.
        """
        return self.settlement is not None and self.settlement.settled(version)

    def defer(self, version: int) -> None:
        """
        Tell the run that a question asked on the tree at *version* was refused until a settled
        tree. Telling it asks whether the tree is settled (`RunRecords.settled`): the run settles
        the tree it waits on and asks the question again there.
        """
        if self.settlement is not None:
            self.settled(version)
            _tell_deferral(self.settlement, version)


@dataclass(eq=False)
class _EffectAnswers:
    """
    The answers an effect model gave to the questions asked of it, each kept for the model that
    gave it with the notes of what deciding it read
    (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`), since many askers take it: whether a
    read runs past the dead zone of its binding, whether a value is immutable, whether a function
    reads its own `arguments`, whether a writer of a binding escapes, whether a function escapes,
    how a function or a name is used, whether the program may run code it does not hold, the
    intrinsic every value of a binding denotes, and whether a binding holds no object.
    """
    dead_zone_safe: NotedAnswers[Node, bool] = field(default_factory=NotedAnswers)
    immutable: NotedAnswers[tuple[int, frozenset[str] | None, bool], bool] = field(
        default_factory=NotedAnswers,
    )
    uses_arguments: NotedAnswers[int, bool] = field(default_factory=NotedAnswers)
    mutators_escape: NotedAnswers[Binding, bool] = field(default_factory=NotedAnswers)
    escapes: NotedAnswers[Node, bool] = field(default_factory=NotedAnswers)
    function_uses: NotedAnswers[tuple[Node, frozenset[Node]], FunctionUse] = field(
        default_factory=NotedAnswers,
    )
    name_uses: NotedAnswers[tuple[Binding, int, frozenset[Node]], FunctionUse] = field(
        default_factory=NotedAnswers,
    )
    runs_code_it_does_not_hold: NotedAnswers[None, bool] = field(default_factory=NotedAnswers)
    held_intrinsics: NotedAnswers[Binding, str | _GlobalObject | None] = field(default_factory=NotedAnswers)
    holds_no_object: NotedAnswers[Binding, bool] = field(default_factory=NotedAnswers)


def _weakest(left: _FreshKind, right: _FreshKind) -> _FreshKind:
    """
    The kind that holds for both operands — the weaker of the two, since a consumer may rely only on what is
    true of every value an expression or binding can take.
    """
    return left if left.value <= right.value else right


def _returns_on_every_path(func: Node) -> bool:
    """
    Whether *func* cannot complete without an explicit `return`, so its call never yields the implicit
    `undefined`. Deciding this exactly is a control-flow question, and this model has no graph, so the test is
    the conservative syntactic one: the body's last statement must itself be a `return` or a `throw`. That
    refuses `if (c) { return x; } else { return y; }`, which does return on every path — a missed opportunity,
    not an unsound answer, and the direction to err in when a caller is about to treat the result as a
    container it may write through.
    """
    body = getattr(func, 'body', None)
    statements = getattr(body, 'body', None)
    if isinstance(body, (JsReturnStatement, JsThrowStatement)):
        return True
    if not isinstance(statements, list) or not statements:
        return isinstance(body, Expression)
    return isinstance(statements[-1], (JsReturnStatement, JsThrowStatement))


class EffectJudgments:
    """
    The judgments of the effect model of one program that read no summary of a run. They read the
    semantic model *model*, the ordering model *dominance*, which is built when a judgment first
    needs it where none is handed in, the write scan *intrinsic_writes*, the records of the run a
    cache serves (*records*), and two facts of the program: whether it leaves every trusted
    built-in alone (*pristine*, `refinery.lib.scripts.js.analysis.summaries.intrinsics_pristine`)
    and what it installs that a read or a store of a global name may run (*installs*,
    `refinery.lib.scripts.js.analysis.summaries.global_installs`). The answers they give are kept
    for as long as the judgments live (`_EffectAnswers`), but for those about dead zones a last step
    asks of the test kept across edits it hands over (`_binding_reads_past_dead_zone`).
    """

    def __init__(
        self,
        model: SemanticModel,
        dominance: DominanceModel | None,
        intrinsic_writes: IntrinsicWrites,
        records: RunRecords,
        pristine: bool,
        installs: GlobalInstalls,
    ):
        self.model = model
        self.assumed_keys = model.assumed_keys
        self._dominance = dominance
        self.intrinsic_writes = intrinsic_writes
        self._records = records
        self._pristine = pristine
        self._installs = installs
        self._version = tree_version(model.root)
        self._answers = _EffectAnswers()

    @contextlib.contextmanager
    def assuming(self, record: KeyAssumptions) -> Generator[KeyAssumptions, None, None]:
        """
        Record in *record*, for the length of the block, what the judgments assume of a key they
        cannot read, instead of in the model: the part of a unit holds what it assumed, which the
        model records once the part is served.
        """
        held = self.assumed_keys
        self.assumed_keys = record
        try:
            yield record
        finally:
            self.assumed_keys = held

    @property
    def conversion_installs(self) -> ConversionInstalls | None:
        """
        The conversion installs of the program
        (`refinery.lib.scripts.js.analysis.conversions.ConversionInstalls`), scanned when first
        asked for: most models are asked no question that needs them. The scan reads the tree as it
        stands, so asked for the first time once the tree has moved past the version the model was
        built for, as a pass holding the model across its own edits may ask, it scans nothing: this
        is `None`, and every question needing the scan refuses. The scan reads the whole program
        apart from every computation in progress (`refinery.lib.scripts.js.analysis.reads.apart`);
        what a question asks of it notes what it reads
        (`refinery.lib.scripts.js.analysis.conversions.ConversionInstalls`).
        """
        return self._conversion_scan

    @functools.cached_property
    def _conversion_scan(self) -> ConversionInstalls | None:
        if tree_version(self.model.root) != self._version:
            return None
        with apart():
            return ConversionInstalls(self)

    @property
    def name_installs(self) -> ConversionInstalls | None:
        """
        The installs of the program that may give a function another `name` or take it away
        (`refinery.lib.scripts.js.analysis.conversions.NAMES`), scanned when first asked for and
        `None` on a moved tree, as the conversion installs are (`conversion_installs`).
        """
        return self._name_scan

    @functools.cached_property
    def _name_scan(self) -> ConversionInstalls | None:
        if tree_version(self.model.root) != self._version:
            return None
        with apart():
            return ConversionInstalls(self, NAMES)

    @property
    @read_path(ReadKind.PROGRAM, facts=(EffectFact.INTRINSICS_PRISTINE,))
    def intrinsics_pristine(self) -> bool:
        """
        Whether the program leaves every intrinsic the registry trusts alone and holds no reflection
        surface through which one could be replaced
        (`refinery.lib.scripts.js.analysis.summaries.intrinsics_pristine`).
        """
        return self._pristine

    @property
    @read_path(ReadKind.PROGRAM, facts=(EffectFact.GLOBAL_PRISTINE,))
    def global_pristine(self) -> bool:
        """
        Whether no reflective surface stands and the program installs no accessor on the global
        object, so a read of a property of the global object runs no code of the program
        (`refinery.lib.scripts.js.analysis.summaries.global_installs`).
        """
        return self._installs.pristine

    @read_path(ReadKind.REFERENCES)
    def function_escapes(self, func: Node) -> bool:
        """
        Whether the body of *func* may run at a point the surrounding scope cannot enumerate as a
        call `name(...)` whose callee `static_callee` resolves: an anonymous function (an IIFE, a
        callback, stored and called later), or a named function whose binding is exported, which
        hands it to every importer, reassigned, redeclared, or referenced anywhere other than as
        the identifier callee of a direct call (aliased, passed as an argument, `f.call(...)`, or
        called through the global object as `globalThis.f()`). A reference inside a dynamic scope —
        a name a `with` body resolves at runtime — counts too: the model cannot order or resolve
        it, so the function may be invoked or aliased there with no static call site.

        A body also runs where no reference of its name shows. A generator's body runs at each step
        of the object a call returns, wherever that object is stepped. The function may be called
        or handed out without its name, through the `caller` of another function, its own
        `arguments` or `new.target`
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_without_its_name`). The
        initializer of a field runs at each construction of its class, which no call names. And code
        outside the file may call it by a name it reaches
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.called_from_outside`): a host calls
        a declared entry point whenever the script hands it control, and code loading a library
        calls its functions once the file has run, as an importer calls an export.

        A call to such a function can land at a point no call site pins down; a function only ever
        called directly by name has all its invocations enumerated by those call sites. The answer
        is kept per function with the notes of what deciding it read: the code of *func* and of the
        unit it stands in, what each of its names is and where it is referenced, the `var` of every
        copy Annex B makes of it, and the code of the units holding the references, which every
        computation taking the answer takes with it
        (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`).
        """
        return self._answers.escapes.answer(func, lambda notes: self._compute_function_escapes(func, notes))

    def _compute_function_escapes(self, func: Node, notes: ReadNotes) -> bool:
        notes.read(func, ReadKind.CALLEE)
        if not isinstance(func, FUNCTION_NODES):
            return True
        if (parent := func.parent) is not None and (around := self.model.unit_of(parent)) is not None:
            notes.looked_at(around)
        names = self.model.function_names(func)
        if names is None:
            return True
        for binding in (names.own, *(copy.var for copy in names.own.copies_made)):
            notes.read(binding, ReadKind.RESOLUTION)
            notes.read(binding, ReadKind.REFERENCES)
        if is_generator_function(func) or self.model.reached_without_its_name(func):
            return True
        for binding in names.bindings:
            if (
                binding.exported
                or self.model.called_from_outside(binding)
                or binding.writes
                or binding.dynamic_refs
                or len(binding.declarations) != 1
            ):
                return True
            if not self.model.binding_pinned_to(binding, func):
                return True
            references = names.references_of(binding)
            for ref in references:
                if (unit := self.model.unit_of(ref)) is not None:
                    notes.looked_at(unit)
            if not all(_is_called_by_name(ref) for ref in references):
                return True
        return False

    def throwing_read_effect(
        self, read_established: Callable[[JsIdentifier], bool] | None,
    ) -> Callable[[Node], bool]:
        """
        The read leaf for a caller that keeps the throw half of the contract: rejects a read that
        fires a `with` object's getter or may throw a `ReferenceError`, except one *read_established*
        vouches a creating write has certainly completed for.
        `refinery.lib.scripts.js.analysis.effects.EffectModel.is_side_effect_free` composes it for
        its own callers; a pass that reaches the module-level
        `refinery.lib.scripts.js.analysis.effects.side_effect_free` directly passes it as that
        function's *read_effect*, so every discarding context asks one read contract.
        """
        if read_established is None:
            return self._read_effectful_or_throwing
        return lambda node: self.read_throws(node, read_established)

    def read_throws(
        self, node: Node, read_established: Callable[[JsIdentifier], bool],
    ) -> bool:
        """
        Whether reading *node* fires a `with` object's getter or may throw a `ReferenceError`
        *read_established* does not vouch the read is past — a creating write that has completed, or
        a lexical binding whose declaration has run, ending its temporal dead zone. A read of a
        `let`/`const`/`class` binding is a candidate here even though the name resolves, since it
        throws all the same while the declaration has not run; the establishment proof clears it
        once the declaration is ordered before the read. The predicate `throwing_read_effect`
        composes, exposed directly so a caller that queries one node at a time (the reflective
        inliner) allocates no closure per read.
        """
        if self.model.read_has_dynamic_effect(node):
            return True
        if not isinstance(node, JsIdentifier):
            return False
        if not self.model.read_may_raise_reference_error(node):
            return False
        return not read_established(node)

    def _read_effectful_or_throwing(self, node: Node) -> bool:
        """
        Whether reading *node* fires a `with` object's getter or may throw a `ReferenceError` — the
        whole of the *read_effect* contract
        `refinery.lib.scripts.js.analysis.effects.side_effect_free` states, of which
        `read_has_dynamic_effect` alone answers the getter half. `read_may_raise_reference_error`
        asks whether the read may not resolve (a name the program neither declares nor is certain
        the host defines) or resolves to a lexical binding that may be in its temporal dead zone;
        with no establishment proof to clear the dead-zone case it fails closed, so an allocation
        discarded to answer its shape keeps the throw that reading it would have raised.
        """
        return self.model.read_has_dynamic_effect(node) or (
            isinstance(node, JsIdentifier) and self.model.read_may_raise_reference_error(node)
        )

    def binding_is_immutable_container(
        self,
        binding: Binding,
        *,
        inert_methods: frozenset[str] | None = None,
        exclude: Node | None = None,
        direct_eval_ordered: bool = False,
    ) -> bool:
        """
        Whether *binding* holds a container — an object or array — whose element and property values
        are stable after construction, so that an access into it may be soundly inlined at its read
        sites. Every reference must read through the container (`obj.k`, `obj[i]`) or plainly rebind
        the name (`obj = ...`, whose value the caller resolves by domination); a write through the
        container (`obj.k = v`, `obj[i]++`, `delete obj[i]`, a `for-of` or destructuring target)
        makes it mutable. A method invoked on the container (`obj.m(...)`) may mutate it — an
        array's `sort`/`push`/`splice` and so on — so by default it too counts as mutable, except
        a method of `Array.prototype` that only reads its receiver (`_ARRAY_READING_METHODS`)
        called on an array literal without holes while the program leaves that prototype trusted;
        a caller that knows some of the container's own methods cannot mutate it (an object literal
        with no `this`-bound property) names their keys in *inert_methods*: a call of one of those
        on the container is permitted, and so is a call on a value it holds (`obj.k.split(...)`),
        which such a caller vouches for. A method the container inherits is never one of them:
        `obj.valueOf()` hands the container back and `obj.__defineGetter__(k, g)` replaces a
        property. A reference that escapes is safe in three cases: it aliases another binding that
        is itself an immutable container (alias-following the textual predicates this replaces could
        not do, and the reason a reassigned-and-aliased lookup array stays inlinable), it is passed
        to a statically known function as an argument whose parameter is itself an immutable
        container (so the callee neither mutates nor further-escapes it), or it is the value of a
        store no code observes (`store_unobserved`). Any other escape — returned, stored as a
        property, passed to a call that cannot be resolved — is treated conservatively as mutable,
        and so is an exported binding or an alias of one: an importer holds the container and may
        change it after the module has run, which no reference in this file records. A mutation
        through a dynamic scope is modelled: a `with` body that names the container — a member
        write, method call, reassignment, or escape — is attributed to it as a dynamic reference and
        judged by the same role logic, so a `with` that never names it keeps it foldable, and a
        direct `eval` in a local container's own function makes it mutable. The one residual is a
        script-scope container reached by an opaque global surface — a direct `eval`, `Function`,
        timer, or dynamic global write whose code cannot be read — which cannot be frozen without
        also freezing the lookup arrays real samples fold, so it is left to the caller's reflection
        reasoning, the trust an unresolved external call already receives.

        The query is over a *resolved binding*, so it is shadowing-correct, and it descends through
        alias chains, callee parameters, and nested functions, so a capturing closure that mutates
        the container is caught. The answer is fixed for the model's lifetime — a binding's
        reference set does not change — so it is memoized per
        `(binding, inert_methods, direct_eval_ordered)`. A caller may pass *exclude* to
        disregard references within that subtree — asking whether the container is stable across
        the rest of the program, ignoring a read site about to be relocated into it; such a query is
        not memoized, since the answer depends on the excluded region.

        *direct_eval_ordered* is the caller's promise that it has ordered every direct-`eval` site
        of the container's owning function against the read it is folding — the definition-to-read
        span `ReachingModel.value_preserved` proves, whose kills hold those sites — so the eval
        leg does not refuse here. A caller that cannot order its reads against the sites keeps the
        default and the refusal; the promise covers the binding asked about and not the aliases
        its escapes are judged through, which keep the strict answer.
        """
        if exclude is not None:
            return self._immutable_container(
                binding, set(), inert_methods, exclude, direct_eval_ordered)
        return self._answers.immutable.answer(
            (id(binding), inert_methods, direct_eval_ordered),
            lambda _: self._immutable_container(
                binding,
                set(),
                inert_methods,
                None,
                direct_eval_ordered,
            ),
        )

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _immutable_container(
        self,
        binding: Binding,
        visiting: set[int],
        inert_methods: frozenset[str] | None,
        exclude: Node | None = None,
        direct_eval_ordered: bool = False,
    ) -> bool:
        key = id(binding)
        if key in visiting:
            return True
        if binding.exported:
            return False
        visiting = visiting | {key}
        if self._dynamic_scope_mutates(binding, inert_methods, exclude, direct_eval_ordered):
            return False
        return self._references_keep_container(binding, visiting, inert_methods, exclude)

    @read_path(ReadKind.REFERENCES, subject='binding')
    def _references_keep_container(
        self,
        binding: Binding,
        visiting: set[int],
        inert_methods: frozenset[str] | None,
        exclude: Node | None,
    ) -> bool:
        """
        Whether no reference of *binding* changes the container it holds (`_immutable_container`),
        reading the code around each, which the unit holding it covers.
        """
        self.model.read_around_the_references_of(binding)
        for ref in self.model.references(binding, exclude=exclude):
            role = container_reference_role(ref)
            if role is ContainerRole.MEMBER_WRITE:
                return False
            if role is ContainerRole.MEMBER_CALL and not self._call_keeps_container(binding, ref, inert_methods):
                return False
            if role is ContainerRole.ESCAPE:
                if not isinstance(ref, JsIdentifier):
                    return False
                if not self._escape_keeps_container(ref, visiting, inert_methods):
                    return False
        return True

    def _call_keeps_container(
        self,
        binding: Binding,
        reference: Node,
        inert_methods: frozenset[str] | None,
    ) -> bool:
        """
        Whether the method call *reference* begins leaves the container *binding* holds as it was:
        a call its caller vouches for (`_method_call_is_inert`), or a call of one of
        `_ARRAY_READING_METHODS` where the one value of the binding is an array literal without
        holes and the program leaves `Array.prototype` trusted, so that the method called is the
        built-in and every position it reads is one the array owns. The code of that value is read
        as a value of the binding
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_values_of`).
        """
        if _method_call_is_inert(reference, inert_methods):
            return True
        if not _method_call_reads_an_array(reference):
            return False
        model = self.model
        value = model.singular_value(binding)
        if not model.reading_the_values_of(binding, lambda: _owns_every_position(value)):
            return False
        return self.trusted_prototype(list)

    def _dynamic_scope_mutates(
        self,
        binding: Binding,
        inert_methods: frozenset[str] | None,
        exclude: Node | None,
        direct_eval_ordered: bool = False,
    ) -> bool:
        """
        Whether a dynamic scope may change the container *binding* holds. A direct `eval` in a
        local container's own function can rewrite it opaquely — a global is left to the caller's
        reflection reasoning, since freezing every global on any surface over-blocks — unless the
        caller has ordered the eval sites against its read (*direct_eval_ordered*), which carries
        the promise the public query documents. A `with` body's accesses are attributed by name: a
        member write, a reassignment, or an escape mutates it or may alias it out, and a method
        call may mutate it unless the caller vouches that its methods cannot; only a plain member
        read leaves it intact, so a `with` that never names the container is no threat. A dynamic
        escape or reassignment cannot be alias-followed or ordered the way a resolved one can, so
        either is treated as mutating.
        """
        if not direct_eval_ordered and self.model.local_reachable_by_direct_eval(binding):
            return True
        self.model.read_around_the_dynamic_references_of(binding)
        for ref in self.model.dynamic_references(binding, exclude=exclude):
            role = container_reference_role(ref)
            if role is ContainerRole.MEMBER_READ:
                continue
            if role is ContainerRole.MEMBER_CALL and _method_call_is_inert(ref, inert_methods):
                continue
            return True
        return False

    def _escape_keeps_container(
        self,
        ref: JsIdentifier,
        visiting: set[int],
        inert_methods: frozenset[str] | None,
    ) -> bool:
        """
        Whether an escaping reference leaves the container unmutated. Two escapes are precise: an
        alias (`var x = ref` or `x = ref`) keeps it when the aliased binding is itself an immutable
        container, and an argument passed to a statically known function (`f(ref)`) keeps it when
        the parameter it binds is itself an immutable container — interprocedural Case B, the
        parameter's own references decide whether the callee mutates or further-escapes it. A store
        no code observes (`store_unobserved`) hands the container to nobody, as long as the value of
        the assignment goes nowhere either. Every other escape is conservatively unsafe, an
        assignment that is no statement of its own among them: `var x = (y = ref)` stores the
        container in `x` as well as in `y`.
        """
        alias = self.model.name_holding(ref)
        if alias is not None:
            return self._immutable_container(alias, visiting, inert_methods)
        store = enclosing_operator(ref)
        if (
            isinstance(store, JsAssignmentExpression)
            and strip_parens(store.right) is ref
            and isinstance(target := strip_parens(store.left), JsMemberExpression)
            and self.store_unobserved(target)
        ):
            return _result_goes_nowhere(store)
        return self._argument_keeps_container(ref, visiting)

    def _argument_keeps_container(self, ref: JsIdentifier, visiting: set[int]) -> bool:
        """
        Case B: whether an argument *ref* passed to a statically known function leaves the container
        it holds unmutated — true when the parameter it binds is itself an immutable container,
        judged recursively from that parameter's own references, so the callee neither member-writes
        the argument nor lets it escape mutably. The parameter is judged with no inert method: the
        caller's *inert_methods* is its promise that the container's own methods cannot mutate it at
        the original site, and does not carry to a method the callee invokes on the argument or on
        one of its nested containers (`x.a.push(...)`), which may mutate it. False, conservatively,
        when the call cannot be analysed: the callee is not a single known function, it can reach
        the argument through its own `arguments` object, the argument is spread, a spread precedes
        it (so its runtime position shifts past the textual index and the parameter it binds cannot
        be pinned down), the slot it lands in is a rest or destructuring parameter, or the parameter
        is reachable through a `with` or direct `eval` in the callee that resolves a name at runtime
        (an unrecorded write the parameter's reference set cannot rule out). An argument with no
        parameter to bind — passed beyond the declared parameters of a function with no rest
        collector and no `arguments` reach, textual or reflective — is safe, since the callee cannot
        name it.
        """
        parent = ref.parent
        if not isinstance(parent, JsCallExpression) or ref not in parent.arguments:
            return False
        func = self.unambiguous_callee(parent)
        if func is None:
            return False
        if self._callee_uses_arguments(func):
            return False
        params = func.params
        if any(isinstance(param, JsRestElement) for param in params):
            return False
        index = parent.arguments.index(ref)
        if any(isinstance(arg, JsSpreadElement) for arg in parent.arguments[:index]):
            return False
        if index >= len(params):
            return True
        param = params[index]
        if not isinstance(param, JsIdentifier):
            return False
        binding = self.model.binding_of(param)
        if binding is None:
            return False
        if self.model.reflection_can_reach(binding):
            return False
        return self._immutable_container(binding, visiting, None)

    def _callee_uses_arguments(self, func: Node) -> bool:
        """
        Whether a non-arrow callee can reach its call's arguments through its own `arguments` object,
        which aliases the positional arguments — including any passed beyond the declared parameters — so
        that `arguments[i][...] = v` mutates a container the by-position parameter reasoning in
        `_argument_keeps_container` would otherwise miss. It is reached either by naming `arguments`
        directly, or reflectively: a `with` or a direct `eval` in the callee — or in a closure nested
        inside it, which inherits the callee's `arguments` — can read that object with no textual
        reference, so a reflectively reachable `arguments` counts too. An arrow has no `arguments` of its
        own (a reference inside it binds the enclosing function's, unrelated to the arrow's parameters),
        so it is exempt. When the callee can reach `arguments`, the escape is treated as mutable. The
        answer is a structural property of the callee, so it is memoized per function.
        """
        return self._answers.uses_arguments.answer(
            id(func),
            lambda notes: self._compute_callee_uses_arguments(func, notes),
        )

    def _compute_callee_uses_arguments(self, func: Node, notes: ReadNotes) -> bool:
        notes.read(func, ReadKind.CALLEE)
        if isinstance(func, JsArrowFunctionExpression):
            return False
        binding = self.model.arguments_declared_by(func)
        if binding is None:
            return False
        if self.model.references(binding):
            return True
        return self.model.reflection_can_reach(binding)

    def static_callee(
        self, call: JsCallExpression
    ) -> JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression | None:
        """
        The function a call invokes, resolved permissively through `function_of`: a direct function or
        arrow expression callee, or an identifier bound to a single function — a declaration, a
        `var`/`let`/`const` initializer, or the value a name is assigned exactly once. For a name that
        held a value and was then reassigned this returns the post-reassignment value, which is the
        running target only where that reassignment is established before the call; a consumer that
        cannot order the reassignment against the call must use `unambiguous_callee` instead. `None` for
        a method call, a parameter, a redeclared or dynamically-rebindable binding, or an unresolved name.
        """
        callee = call.callee
        if isinstance(callee, (JsFunctionExpression, JsArrowFunctionExpression)):
            return callee
        if not isinstance(callee, JsIdentifier):
            return None
        return self.function_of(self.model.resolve(callee))

    def a_name_this_file_binds_holds_the_callee(self, call: JsCallExpression) -> bool:
        """
        Whether *call* names its callee with an identifier this file binds, while `static_callee`
        declines to say which function that binding holds.

        A caller reasoning about what a call may have done reads `static_callee` answering `None` in
        two ways, and this tells them apart. Where the callee is a method, a host function, a name
        nothing here declares, or one holding what the host passed
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.supplied_from_outside`), `None` means
        the call runs something outside this file's reckoning, which is a standing condition every
        such caller was written under. Where it is a name this file binds, `None` means the model
        saw the binding and would not state its value - one Annex B copies into a block's enclosing
        scope is such a function - and what it runs may be any of the ones written here, one that
        writes the very binding being reasoned about included.
        """
        callee = strip_parens(call.callee)
        if not isinstance(callee, JsIdentifier):
            return False
        if self.model.supplied_from_outside(self.model.resolve(callee)):
            return False
        return self.static_callee(call) is None

    def unambiguous_callee(
        self, call: JsCallExpression
    ) -> JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression | None:
        """
        The ordering-free twin of `static_callee`, for a consumer that reasons about a call without
        knowing where it sits in execution order. Identical except an identifier callee resolves through
        `unambiguous_function`, so a name that held a value and was then reassigned — whose running target
        depends on the call's position relative to the reassignment — yields `None` rather than the
        post-reassignment value.
        """
        return unambiguous_callee(self.model, call)

    @read_path(ReadKind.CALLEE, subject='func')
    def _keeps_its_closures(self, func: Node) -> bool:
        """
        Whether no code outside the run of *func* that made a function written inside it can call
        that function: each runs only at the call where it stands (`_runs_where_it_stands`), or only
        where its name is called (`function_escapes`), which no code outside that run can reach. A
        write such a function makes to a local of *func* is then one to the local of the run that
        made it, which no caller of *func* sees, and the summary of *func* leaves it out; an `async`
        body an `await` suspends resumes in that run, called by no one. A function stored where a
        later run can call it writes the local of the run that made it:

            var saved; function f(n) { var t = 0; if (n) saved = function () { t++; }; ... }

        It reads the code of *func* and of every function written inside it; the last step of the
        run of *func* asks it once.
        """
        return all(
            self._runs_where_it_stands(nested) or not self.function_escapes(nested)
            for nested in func.walk()
            if nested is not func and owns_a_run(nested)
        )

    def _runs_where_it_stands(self, func: Node) -> bool:
        """
        Whether *func* runs at the one call it is the callee of, written where it is called, and
        nowhere else: it is no generator, whose body would run at the steps of its object instead;
        nothing reaches it without its name
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_without_its_name`); and the
        name a function expression gives itself is only ever called.
        """
        call = enclosing_operator(func)
        if (
            not isinstance(call, JsCallExpression)
            or strip_parens(call.callee) is not func
            or not isinstance(func, FUNCTION_NODES)
            or is_generator_function(func)
            or self.model.reached_without_its_name(func)
        ):
            return False
        if not isinstance(func, JsFunctionExpression) or func.id is None:
            return True
        own = self.model.binding_of(func.id)
        return own is not None and not own.dynamic_refs and all(_is_called_by_name(read) for read in own.reads)

    @read_path(ReadKind.REFERENCES, subject='binding')
    def _binding_reads_past_dead_zone(self, binding: Binding, zones: KeptReadTest | None = None) -> bool:
        """
        Whether every read of *binding* is guaranteed to run past its temporal dead zone, so no call
        that reaches one raises the `ReferenceError` a read before the declaration would. The reads
        are enumerated from the binding itself rather than the scan that reached it: a function that
        owns the binding may read it directly or only through a nested function whose summary the
        scan absorbed, so the computation in progress reads where the references of the binding
        stand. Each read is answered on its own: in the test the summaries keep across edits where
        they hand it over as *zones* (`_kept_read_runs_past_dead_zone`), which keeps the answer
        about the binding as well, and otherwise for as long as the judgments live
        (`_read_runs_past_dead_zone`).

        A function's generator is the one shape that never asks: its body runs at an iteration
        rather than the call, so a dead-zone read inside it is not an effect the call carries.
        """
        if zones is not None:
            return zones.holds(binding, functools.partial(self._kept_read_runs_past_dead_zone, zones, binding))
        return all(self._read_runs_past_dead_zone(binding, read) for read in binding.reads)

    def _read_runs_past_dead_zone(self, binding: Binding, read: Node) -> bool:
        """
        Whether the read *read* of *binding* runs past the dead zone of the binding: the question
        `DominanceModel.past_dead_zone` answers, ordering the read against the declarations across
        a nested call the same way the call-site gate orders an outer binding against the call. The
        answer is kept for as long as the judgments live, with the notes of what it read, which
        every computation asking it takes.
        """
        return self._answers.dead_zone_safe.answer(read, lambda _: self._dominance_model().past_dead_zone(binding, read))

    def _kept_read_runs_past_dead_zone(self, zones: KeptReadTest, binding: Binding, read: Node) -> bool:
        """
        `_read_runs_past_dead_zone`, with the answer kept across edits in *zones* with the notes of
        what it read, asked apart from the computation in progress: a reordered read reaches the
        answer kept for it, and only a read whose answer changes reaches what took it.
        """
        with apart():
            return zones.passes(
                binding,
                read,
                lambda _: self._dominance_model().past_dead_zone(binding, read),
                self.model.unit_of,
            )

    def _dominance_model(self) -> DominanceModel:
        """
        The dominance model this one was built with, or one built apart over the same semantic
        model where none was given, which no computation in progress reads.
        """
        if self._dominance is None:
            with apart():
                self._dominance = build_dominance(self.model, intrinsic_writes=self.intrinsic_writes)
        return self._dominance

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _write_unobservable(self, binding: Binding) -> bool:
        """
        Whether assigning *binding* has no observable consumer, so the assignment is not counted as
        a write: nothing reads the value of the binding, a `delete` of the name reading none
        (`refinery.lib.scripts.js.analysis.model.is_delete_operand`), nothing reaches it where no
        read of it stands
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_without_a_read`), such as an
        importer reading an export or a host reading the `location` a script stores, and the
        program is `global_pristine`: it exposes no reflection surface through which the name could
        be read and installs no accessor that an assignment to a global property could trigger as a
        setter. This ports the evaluator's sound permissiveness for an obfuscator's write-only
        scratch binding.

        A binding every reference of which lies in one function is observed all the same: a later
        run of the function reads what an earlier one stored, and a run that calls the function
        again reads what the inner run stored. In

            var done = false; function init() { if (done) return 1; done = true; return 2; }

        the second call of `init` returns `1` because the first one stored `true`. Whether every
        run reads only what it stored itself is the question
        `refinery.lib.scripts.js.analysis.localization` answers, and once it holds, that pass moves
        the declaration into the function, whose own binding a write to is not counted at all.
        """
        if not self.global_pristine:
            return False
        if not self.intrinsic_writes.binding_records.holds(binding, ReferenceTest.ONLY_DELETED):
            return False
        return not self.model.reached_without_a_read(binding)

    def _member_write_class(self, member: JsMemberExpression, func: Node, fresh: dict[Binding, bool]) -> _WriteClass:
        """
        How observable the container written by *member* (`base.k = v`, `base[i]++`, `delete base[i]`) is
        to code outside *func* — the distinction that lets a mutation of an obfuscator's scratch container
        be tolerated without weakening purity. The base must be a fresh value: written directly on an
        object/array/function literal, or resolving to a binding *func* owns whose value is always freshly
        built — a rest parameter, which the language guarantees is a new array, or a local initialized
        only to an object/array/function literal. An object literal with an own setter — or one that
        installs a custom prototype through `__proto__:`, which may carry an inherited setter — does NOT
        qualify, since the write then runs an accessor a caller can observe. A plain parameter does NOT
        qualify either: it aliases the caller's object, so `function modify(a){ a[0] = 9; }` mutates the
        argument observably — the soundness boundary this rests on. Ownership is the exact test a
        plain-identifier write is accounted by (`_owns_binding`), so a binding captured *from an
        enclosing scope* is not owned and its mutation stays `OBSERVABLE`, matching that a call
        mutating an outer local is a visible effect.

        For an owned fresh container the outcome splits on how it escapes. When no reference lets it out
        (`_container_non_escaping`) and no nested function captures it, the write is `UNOBSERVABLE` — the
        container dies with the call and no caller can ever reach it, so a function whose only effect is
        the mutation is pure. Otherwise the container — or a closure over it — leaves *func*, but every
        escape route other than the return value independently sets a blocking flag on the summary (a
        store to a global or captured binding, a leak into an unknown callee, a throw), so the only
        unflagged escape is `return`, whose value the caller may discard: the write is then `VIA_RESULT`,
        seen only if that value is used.

        A write hidden behind a dynamic scope — through a name a `with` body or direct `eval` resolves at
        runtime — is `OBSERVABLE`: the base resolves to no binding, so the write is conservatively kept,
        which is sound. The residual is the opaque-surface one `binding_is_immutable_container` documents:
        a reflective surface whose code cannot be read could install a prototype accessor that observes a
        write this deems unobservable, and freezing on it would refuse the obfuscator idioms this is meant
        to see through, so it is left to that boundary.

        The part of a unit asks this once of each of its member writes, and keeps in *fresh*, for
        its length, whether a binding only ever holds a container built inside *func*: asked anew
        for each write through the binding, that costs every reference of the binding each time.
        """
        if self.store_unobserved(member):
            return _WriteClass.UNOBSERVABLE
        base = member.object
        if isinstance(base, (JsArrayExpression, JsFunctionExpression)):
            return _WriteClass.UNOBSERVABLE
        if isinstance(base, JsObjectExpression):
            if object_member_access_runs_accessor(base):
                return _WriteClass.OBSERVABLE
            return _WriteClass.UNOBSERVABLE
        if not isinstance(base, JsIdentifier):
            return _WriteClass.OBSERVABLE
        binding = self.model.resolve(base)
        if binding is None or not self._owns_binding(binding, func):
            return _WriteClass.OBSERVABLE
        if (origin := fresh.get(binding)) is None:
            origin = fresh[binding] = self._fresh_container_origin(binding, func)
        if not origin:
            return _WriteClass.OBSERVABLE
        if not binding.captured and self._container_non_escaping(binding):
            return _WriteClass.UNOBSERVABLE
        return _WriteClass.VIA_RESULT

    def store_unobserved(self, member: JsMemberExpression) -> bool:
        """
        Whether the store whose target is *member* is observed by no code: it is the store
        `module.exports = v` through the `module` the host passed, and nothing reads what the file
        stores there (`SemanticModel.module_exports_unread`). The host made `exports` a data
        property of its own on that object, so the store runs no setter and cannot fail; under the
        reading as an ES module, where the name may be absent, the read of `module` keeps its own
        throw.
        """
        if not is_plain_store_target(member):
            return False
        base = strip_parens(member.object)
        if not isinstance(base, JsIdentifier) or base.name != 'module':
            return False
        if not key_is(member, _EXPORTS, NO_IS_STRICTER):
            return False
        binding = self.model.resolve(base)
        if binding is None or binding.scope is not self.model.root_scope:
            return False
        return self.model.module_exports_unread()

    def _owns_binding(self, binding: Binding, func: Node) -> bool:
        """
        Whether *binding* is declared within *func* rather than reaching in from an enclosing scope
        or the global object — the exact ownership test a plain-identifier write is accounted by
        (`refinery.lib.scripts.js.analysis.summaries.part_of`), so a mutation of an owned local and
        a mutation of its name agree on observability. A binding *func* owns has all its references
        inside *func*'s subtree, so the parts of the units of *func* see every one of its escapes.

        A function whose parameter list holds an expression introduces its parameters and its own
        name in scopes standing *outside* its body's, so containment alone would read a write to its
        own parameter as a write reaching in from elsewhere. `Scope.closure_home` says those scopes
        are the same call as the body, and answers for all three shapes a function is built in.

        A binding of the script, an implicit global among them, is owned by no function, whatever
        else it is, so no note of it is taken (`_owns_a_local`).
        """
        if binding.scope is self.model.root_scope:
            return False
        return self._owns_a_local(binding, func)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _owns_a_local(self, binding: Binding, func: Node) -> bool:
        """
        `_owns_binding` for a binding that is not one of the script.
        """
        func_scope = self.model.function_scope(func)
        if func_scope is None:
            return False
        return func_scope.contains(binding.scope) or binding.scope.closure_home is func_scope

    def _fresh_container_origin(self, binding: Binding, func: Node) -> bool:
        """
        Whether *binding* only ever holds a container freshly built inside *func*, so a member write through
        it cannot be observed anywhere else. The binding-level face of `_fresh_kind`; see that method.
        """
        return self._binding_fresh_kind(binding, func, frozenset()).is_fresh

    @read_path(ReadKind.OWNED, subject='binding')
    def _binding_fresh_kind(
        self, binding: Binding, func: Node, visiting: frozenset[int]
    ) -> _FreshKind:
        """
        The kind of container *binding* is known to hold on every path, judged from inside *func*. A rest
        parameter is a fresh array by language guarantee. Otherwise the binding must be one *func* owns — a
        name reaching in from an enclosing scope or the global object denotes a container other code can
        already reach, however freshly its initializer built it — and *every* value it can take must be
        fresh: each declaration's initializer and each later write, because a name that holds an outer
        container even once makes a write through it observable there. A binding written through a pattern
        rather than a plain assignment target has no single value expression to judge, so it fails.

        A binding whose `constructor` or `__proto__` is written anywhere is never an `ARRAY`, however it was
        built. Those two properties decide what an allocating `Array.prototype` method actually returns:
        `slice` and its neighbours route through ArraySpeciesCreate, which reads
        `constructor[Symbol.species]` off the receiver, so a program that writes either one can make the
        "new" array be a shared object — or make the call throw, by leaving a primitive there. The container
        is still fresh, so a write *into* it stays unobservable; it is only the array guarantee that is lost.

        The kind is the weakest of the values, since a consumer may only rely on what holds for all of them.
        """
        if self._is_rest_param(binding):
            return _FreshKind.ARRAY
        if binding.kind not in (BindingKind.VAR, BindingKind.LET, BindingKind.CONST):
            return _FreshKind.NOT_FRESH
        if not self._owns_binding(binding, func):
            return _FreshKind.NOT_FRESH
        if not binding.declarations or id(binding) in visiting:
            return _FreshKind.NOT_FRESH
        visiting = visiting | {id(binding)}
        kind = _FreshKind.ARRAY
        if self._species_written(binding):
            kind = _FreshKind.CONTAINER
        for decl in binding.declarations:
            declarator = decl.parent
            if not isinstance(declarator, JsVariableDeclarator):
                return _FreshKind.NOT_FRESH
            if self.model.stores_elsewhere(decl):
                return _FreshKind.NOT_FRESH
            kind = _weakest(kind, self._fresh_kind(declarator.init, func, visiting))
            if not kind.is_fresh:
                return _FreshKind.NOT_FRESH
        for ref in binding.writes:
            parent = ref.parent
            if not isinstance(parent, JsAssignmentExpression) or parent.left is not ref:
                return _FreshKind.NOT_FRESH
            if parent.operator != '=':
                return _FreshKind.NOT_FRESH
            kind = _weakest(kind, self._fresh_kind(parent.right, func, visiting))
            if not kind.is_fresh:
                return _FreshKind.NOT_FRESH
        return kind

    def _species_written(self, binding: Binding) -> bool:
        """
        Whether any reference to *binding* writes a property that decides what an allocating
        `Array.prototype` method returns. Only `constructor` and `__proto__` do: ArraySpeciesCreate reads
        `constructor[Symbol.species]` off the receiver, and `__proto__` replaces the prototype the
        `constructor` lookup walks.

        A key not known counts, because it may name either one. That conservatism is affordable
        here and would not be in a whole-program rule: the question is asked about the handful of references
        to one binding, so an ordinary `s[i] = v` element write on a *different* binding is untouched. It is
        also the direction that survives constant folding — a fold turns `a['const' + 'ructor']` into
        `a.constructor`, moving the answer from unsafe to unsafe rather than from safe to unsafe.
        The records of the bindings keep the answer
        (`refinery.lib.scripts.js.analysis.records.ReferenceTest.SPECIES_UNWRITTEN`).
        """
        return not self.intrinsic_writes.binding_records.holds(binding, ReferenceTest.SPECIES_UNWRITTEN)

    def _fresh_kind(self, node: Node | None, func: Node, visiting: frozenset[int]) -> _FreshKind:
        """
        The kind of container the expression *node* is known to build when evaluated inside *func*, or
        `NOT_FRESH` when it may evaluate to something other code can already reach. This is a *must* analysis:
        it answers only for expressions whose result is provably a new object, which is what lets a member
        write through the result be classified as unobservable.

        Five forms qualify. A container literal builds its value on the spot — unless its member access runs an
        accessor, the shared `container_literal_access_is_plain` test. An identifier resolves through its
        binding, which *func* must own. An allocating `Array.prototype` method
        (`_FRESH_ARRAY_RESULT_METHODS`) returns a new array, but only when the prototype is undisturbed and
        the receiver is itself known to be an array: a fresh object literal carrying its own `slice` is not,
        and neither is a value of unknown type such as a plain parameter. A call the model resolves to one
        function qualifies when every `return` in that function yields a fresh container — and a function with
        a path that returns no value does not, since that path yields `undefined`. `new Array(...)` is
        deferred to `_pure_construct`, which owns the argument rule for that root.

        Deliberately *not* a may-allocate analysis. `JsObjectFold._value_allocates` asks the opposite
        question — whether an expression might mint an object whose identity a fold would duplicate — and
        answers `True` for any nested call, where this answers `NOT_FRESH` for nearly all of them. The two are
        not monotone in one another and must not be merged.
        """
        node = strip_parens(node)
        if node is None:
            return _FreshKind.NOT_FRESH
        if isinstance(node, JsArrayExpression):
            return _FreshKind.ARRAY
        if isinstance(node, (JsObjectExpression, JsFunctionExpression, JsArrowFunctionExpression)):
            return _FreshKind.CONTAINER if container_literal_access_is_plain(node) else _FreshKind.NOT_FRESH
        if isinstance(node, JsIdentifier):
            binding = self.model.resolve(node)
            if binding is None:
                return _FreshKind.NOT_FRESH
            return self._binding_fresh_kind(binding, func, visiting)
        if isinstance(node, JsNewExpression):
            return _FreshKind.ARRAY if self._pure_construct(node) else _FreshKind.NOT_FRESH
        if isinstance(node, JsCallExpression):
            return self._call_fresh_kind(node, func, visiting)
        return _FreshKind.NOT_FRESH

    def _call_fresh_kind(
        self, call: JsCallExpression, func: Node, visiting: frozenset[int]
    ) -> _FreshKind:
        callee = strip_parens(call.callee)
        if isinstance(callee, JsMemberExpression) and not callee.computed:
            if not key_is(callee, _FRESH_ARRAY_RESULT_METHODS, NO_IS_STRICTER):
                return _FreshKind.NOT_FRESH
            if not self.trusted_prototype(list):
                return _FreshKind.NOT_FRESH
            if self._fresh_kind(callee.object, func, visiting) is not _FreshKind.ARRAY:
                return _FreshKind.NOT_FRESH
            return _FreshKind.ARRAY
        if isinstance(callee, JsIdentifier):
            callee_func = self.unambiguous_function(self.model.resolve(callee))
            if callee_func is None or id(callee_func) in visiting:
                return _FreshKind.NOT_FRESH
            return self._returned_fresh_kind(callee_func, visiting | {id(callee_func)})
        return _FreshKind.NOT_FRESH

    @read_path(ReadKind.CALLEE, subject='callee')
    def _returned_fresh_kind(self, callee: Node, visiting: frozenset[int]) -> _FreshKind:
        """
        The kind of container every call of *callee* returns, read off the returns in its body
        (`_fresh_kind`): none where a path of the body returns no value.
        """
        returns = [n for n in walk_run(callee) if isinstance(n, JsReturnStatement)]
        if not returns or not _returns_on_every_path(callee):
            return _FreshKind.NOT_FRESH
        kind = _FreshKind.ARRAY
        for statement in returns:
            kind = _weakest(kind, self._fresh_kind(statement.argument, callee, visiting))
            if not kind.is_fresh:
                return _FreshKind.NOT_FRESH
        return kind

    @staticmethod
    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _is_rest_param(binding: Binding) -> bool:
        """
        Whether *binding* is a function's rest parameter (`function f(...xs)`), whose value the language
        guarantees is a fresh array on every call.
        """
        return binding.kind is BindingKind.PARAM and any(
            isinstance(decl.parent, JsRestElement) for decl in binding.declarations
        )

    @read_path(ReadKind.OWNED, subject='binding')
    def _container_non_escaping(self, binding: Binding) -> bool:
        """
        Whether every reference to *binding* keeps its container contained: each is a member read or
        write (`obj.k`, `obj[i] = v`), a verdict read (`!obj`, `if (obj)`) that consumes the value
        whole and forwards nothing, or — failing those — an escape, rebinding, or method call
        through which the container could be aliased out, mutated by other code, or replaced. The
        tightest form of the escape check, since a mutation only stays unobservable while no other
        code can reach the object.

        Orthogonal to freshness, and deliberately not merged with `_binding_fresh_kind`: this asks where a
        container *goes*, that asks where it *came from*. Both are needed and neither implies the other — a
        fresh literal can escape, and a parameter that never escapes was still not built here.
        `_member_write_class` is where the two compose. The records of the bindings keep the
        answer (`refinery.lib.scripts.js.analysis.records.ReferenceTest.CONTAINED`).
        """
        return self.intrinsic_writes.binding_records.holds(binding, ReferenceTest.CONTAINED)

    def _resolve_callee(
        self,
        call: JsCallExpression | JsNewExpression | JsTaggedTemplateExpression,
    ) -> Node | _PureCall | None:
        callee = call.tag if isinstance(call, JsTaggedTemplateExpression) else call.callee
        if isinstance(call, JsNewExpression) and self._pure_construct(call):
            return _PURE
        if isinstance(callee, (JsFunctionExpression, JsArrowFunctionExpression)):
            return callee
        if self.calls_a_pure_intrinsic(call):
            return _PURE
        if isinstance(callee, JsIdentifier):
            return self.unambiguous_function(self.model.resolve(callee))
        return None

    def calls_through_a_global_name(
        self,
        call: JsCallExpression | JsNewExpression | JsTaggedTemplateExpression,
    ) -> bool:
        """
        Whether *call* reads its callee through a name code running in the global scope may name
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.global_code_finds`): code the model
        cannot read may give that name another function before the call reads it, which only the
        point of the call can order
        (`refinery.lib.scripts.js.analysis.effects.EffectModel.call_clearable`).
        """
        callee = call.tag if isinstance(call, JsTaggedTemplateExpression) else call.callee
        if not isinstance(callee, JsIdentifier):
            return False
        binding = self.model.resolve(callee)
        return binding is not None and self.model.global_code_finds(binding)

    def code_may_rebind_a_global_name(self) -> bool:
        """
        Whether the program holds code the model cannot read that may give a name code in the
        global scope finds another value: a reflection surface, a store on the global object under
        a key only the runtime knows, or a text the trusting model reads that spells a name.
        """
        model = self.model
        return model.has_reflection_surface() or model.has_opaque_global_write() or bool(model.trusted_text_sites().named)

    def calls_a_pure_intrinsic(
        self,
        call: JsCallExpression | JsNewExpression | JsTaggedTemplateExpression,
    ) -> bool:
        """
        Whether *call* invokes one of the trusted pure intrinsic functions, `PURE_INTRINSIC_METHODS`
        and `PURE_GLOBAL_FUNCTIONS`. Each of them converts the arguments it is handed, and converting
        an object runs code the program may have installed, as `parseInt([5])` runs
        `Array.prototype.join`; the purity of the call covers the intrinsic and not that conversion.
        """
        callee = call.tag if isinstance(call, JsTaggedTemplateExpression) else call.callee
        if isinstance(callee, JsMemberExpression) and not callee.computed:
            base = callee.object
            return (
                isinstance(base, JsIdentifier)
                and key_is(callee, _PURE_METHODS_OF.get(base.name, frozenset()), NO_IS_STRICTER)
                and self._is_global_intrinsic(base)
            )
        return (
            isinstance(callee, JsIdentifier)
            and callee.name in PURE_GLOBAL_FUNCTIONS
            and self._is_global_intrinsic(callee)
        )

    def _pure_construct(self, call: JsNewExpression) -> bool:
        """
        Whether `new <callee>(...)` is a pure allocation: the callee denotes a pristine constructor root in
        `_PURE_CONSTRUCTOR_ROOTS` and its arguments are safe for that root. `Array` — the only such root
        today — throws only on a bad single numeric length, decided by `_array_construct_is_pure`; a root
        added to the set needs its own argument rule wired in here rather than reusing Array's.

        Purity of the construction, not freshness of its result: those are separate questions, and this stays
        separate from `_fresh_kind` even though that predicate's `new Array(n)` form calls it. A construction
        can be impure and still yield a fresh object, so a caller wanting freshness must ask `_fresh_kind`.
        """
        root = self.intrinsic_of(call.callee)
        if not (isinstance(root, str) and root in _PURE_CONSTRUCTOR_ROOTS):
            return False
        return _array_construct_is_pure(call.arguments)

    def function_of(
        self, binding: Binding | None
    ) -> JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression | None:
        """
        The single function a *binding* stably resolves to — a sole declaration's function declaration or
        function/arrow initializer, or a name assigned a function exactly once (`f = function(){}`, the
        form namespace flattening leaves) — or `None` when the binding is absent, redeclared, reassigned
        to more than one value, dynamically rebindable, or not bound to a function. A lone assignment
        counts because the name denotes that one function wherever it is not in the value's temporal dead
        zone; a caller that also needs the value established before a use orders it separately. The
        binding-level twin of `static_callee`, and the function-typed specialization of
        `SemanticModel.singular_value`: it filters that value-resolution to a function node.
        """
        value = self.model.singular_value(binding)
        if isinstance(value, FUNCTION_NODES):
            return value
        return None

    @read_path(ReadKind.VALUES, subject='binding')
    def unambiguous_function(
        self, binding: Binding | None
    ) -> JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression | None:
        """
        The single function *binding* names for a consumer that resolves calls without execution ordering
        — the interpreter — or `None`. A name that carried a value from its declaration and is then
        reassigned holds two values across its life and is refused; since `SemanticModel.singular_value`
        took the complete-singleton contract, that refusal is the query's own, and this answer equals
        `function_of`. The name survives for the intent it documents at its call sites — the ordering-free
        view the evaluator's visible-functions map applied before interpretation routed resolution
        through the model.
        """
        return unambiguous_function(self.model, binding)

    def _is_global_intrinsic(self, name: JsIdentifier) -> bool:
        """
        Whether *name* denotes a trusted intrinsic root that the program leaves pristine and does not
        shadow with a local binding at this use site.
        """
        if not self.intrinsics_pristine:
            return False
        return self.model.lookup(name.name, self.model.scope_of(name)) is None

    def intrinsic_of(self, node: Node | None) -> str | _GlobalObject | None:
        """
        The pristine intrinsic value *node* provably denotes: `GLOBAL_OBJECT` for the global object,
        an intrinsic root name (`'Array'`, `'String'`, …) for a named intrinsic, or `None`. A name
        is returned only under `intrinsics_pristine` and where the identifier is unshadowed at this
        use site, so the result may be *value-trusted* — used to construct, to clear a getter-free
        static read, or to fold `A || B`. Every value it can return — `globalThis` and every
        `refinery.lib.scripts.js.builtins.PURE_INTRINSIC_ROOTS` member — is truthy, so
        `A || B` evaluates to `A` whenever `intrinsic_of(A)` is not `None`; a contributor extending
        this must preserve that truthiness invariant and never return a falsy name such as
        `NaN`/`undefined`.

        It deliberately does NOT follow a local alias through its value — `intrinsic_of` of an identifier
        bound to `var x = Array` is `None` — because a local's value holds only where it is established, a
        control-flow fact this flow-insensitive query cannot certify; a consumer that owns dominance
        resolves the alias itself against `singular_value`. It likewise does not treat `<global-object>.Name`
        as a value: that read's getter-freeness rests on `global_pristine`, a weaker premise than value
        trust, so it stays the concern of `_is_trusted_global_read`.
        """
        node = strip_parens(node)
        if isinstance(node, JsIdentifier):
            if node.name == 'globalThis' and self.model.lookup(node.name, self.model.scope_of(node)) is None:
                return GLOBAL_OBJECT
            if node.name in PURE_INTRINSIC_ROOTS and self._is_global_intrinsic(node):
                return node.name
            return None
        if isinstance(node, JsLogicalExpression) and node.operator == '||':
            return self.intrinsic_of(node.left)
        return None

    @read_path(ReadKind.VALUES, subject='binding')
    def intrinsic_held_by(self, binding: Binding) -> str | _GlobalObject | None:
        """
        The pristine intrinsic every value of *binding* denotes (`intrinsic_of`), where the model
        lists every value the binding takes
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.binding_values`), at least one, and
        all of them denote the same; `None` otherwise. Read as a fact of the values of *binding*
        wherever they stand, and kept per binding for every asker. Whether a value is in place
        where it is read is the asker's question.
        """
        return self._answers.held_intrinsics.answer(binding, lambda _: self._held_intrinsic(binding))

    @read_path(ReadKind.VALUES, subject='binding')
    def _held_intrinsic(self, binding: Binding) -> str | _GlobalObject | None:
        values, complete = self.model.binding_values(binding)
        if not complete:
            return None
        held = {self.intrinsic_of(value) for value in values}
        if len(held) != 1:
            return None
        return held.pop()

    def trusted_intrinsic(self, node: Node | None) -> str | None:
        """
        The global name *node* denotes, when that one name is provably still the built-in, or `None`. A
        name qualifies when the program never binds it, never assigns to it, never writes or updates a
        property anywhere on it, and neither exposes a reflection surface through which it could be
        replaced at runtime nor stores a property on the global object under a runtime key
        (`SemanticModel.has_opaque_global_write`), which may replace that name's value the same way.

        This differs from `intrinsic_of` in *scope of the question*, not in strictness. `intrinsic_of`
        rests on `intrinsics_pristine`, one program-wide flag over a fixed root set, so a single
        `Object.prototype.x = 1` withdraws trust from every intrinsic in the file — including `Math`,
        which that line cannot affect. This query answers per name, so the same program still folds
        `Math.floor` while declining `Object.keys`. Its callers are the constant folds, which need to know
        whether *this* built-in is intact; `intrinsic_of` answers the stronger question of whether a value
        may be trusted for construction or `A || B` folding, and keeps its own callers and vocabulary.

        The name is not checked against a list of blessed intrinsics: whether a fold *knows how* to
        evaluate the call is the caller's question, answered by its own registry lookup. Conflating the two
        is what let a registry entry exist with no matching trust rule.

        Shadowing needs no per-site scope resolution, because a name bound *anywhere* in the program
        is already disqualified: the write scan counts every binding in every scope among the names
        it finds written (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.names`). That
        is stricter than JavaScript requires — a shadow inside an unrelated function does not
        affect this use site — and deliberately so. A name the program binds at all is one an
        obfuscator may be routing values through, and the price of refusing is an unfolded call
        rather than a wrong value.
        """
        node = strip_parens(node)
        if not isinstance(node, JsIdentifier):
            return None
        if not self.trusted_intrinsic_name(node.name):
            return None
        return node.name

    def trusted_intrinsic_name(self, name: str) -> bool:
        """
        `EffectJudgments.trusted_intrinsic` for a caller that holds a global name rather than a node
        spelling it: a regular-expression literal builds its object from `RegExp` without naming it,
        so a fold deciding what `/a/g` matches has no identifier to ask about.
        """
        if self.model.has_reflection_surface() or self.model.has_opaque_global_write():
            return False
        return not self._name_written(name)

    def intrinsic_name_unwritten(self, node: Node | None) -> str | None:
        """
        The per-name arm of `trusted_intrinsic`: the global name *node* denotes when the program
        never binds it, never assigns to it, and never writes or updates a property anywhere on it.
        The question a consumer that holds an oracle clearance composes with it — the oracle
        answered the reflection terms at the anchor, so the name question is what remains. A
        consumer without one takes `trusted_intrinsic`, which is this plus those terms.
        """
        node = strip_parens(node)
        if not isinstance(node, JsIdentifier):
            return None
        if self._name_written(node.name):
            return None
        return node.name

    def prototype_name_unwritten(self, value_type: type) -> bool:
        """
        The per-name arm of `trusted_prototype`: whether the intrinsic owning *value_type*'s
        prototype was never written. The question a consumer that holds an oracle clearance
        composes with it; a consumer without one takes `trusted_prototype`, which is this plus its
        reflection term.
        """
        owner = PROTOTYPE_OWNERS.get(value_type.__name__)
        return owner is not None and not self._name_written(owner)

    def trusted_prototype(self, value_type: type) -> bool:
        """
        Whether the prototype supplying *value_type*'s methods is provably unmodified, so a method call on
        a receiver of that type still means what the language says. A method call on a literal receiver
        names no global, which is exactly why it needs its own question: `trusted_intrinsic` can only
        judge names the expression mentions, and `'ab'.toUpperCase()` mentions none.

        The owning intrinsic is looked up rather than assumed, and then asked the same per-name question a
        named callee gets — `String.prototype.toUpperCase = f` and
        `Object.defineProperty(Array.prototype, ...)` are both already recorded as writes to `String` and
        `Array` by `refinery.lib.scripts.js.analysis.intrinsics.build_intrinsic_writes`. A type with
        no known owner is never trusted.
        """
        owner = PROTOTYPE_OWNERS.get(value_type.__name__)
        if owner is None:
            return False
        if self.model.has_reflection_surface():
            return False
        return self.prototype_name_unwritten(value_type)

    @read_path(ReadKind.PROGRAM, facts=(EffectFact.INSTALL_KEYS,))
    def installed_under(self, name: str) -> bool:
        """
        Whether the program may install an accessor or a property under the key *name* that a
        store into the global name *name* finds: on the global object, on a prototype it inherits
        from, or on any other object, since the analysis does not follow which objects those are.
        It answers yes for every name where the program swaps the prototype of the global object or
        installs under a key it cannot bound
        (`refinery.lib.scripts.js.analysis.summaries.global_installs`), and no for every name where
        `global_pristine` answers yes.
        """
        keys = self._installs.keys
        return keys is None or name in keys

    def may_run_code_it_does_not_hold(self) -> bool:
        """
        Whether the program may run code its text does not hold
        (`refinery.lib.scripts.js.analysis.foreign.may_run_code_it_does_not_hold`), asked once and
        kept with the notes of that walk of the whole program.
        """
        return self._answers.runs_code_it_does_not_hold.answer(
            None,
            lambda _: may_run_code_it_does_not_hold(self.model, self._dominance_model()),
        )

    @read_path(ReadKind.WRITTEN, subject='name')
    def _name_written(self, name: str) -> bool:
        """
        Whether the write scan finds the global *name* written: bound by the program, assigned, or
        written on (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.names`).
        """
        return name in self.intrinsic_writes.names

    @read_path(ReadKind.WRITTEN, subject='name')
    def global_key_written(self, name: str, key: str) -> bool:
        """
        Whether the program writes the property *key* on a chain rooted at the global *name*:
        `Object.prototype.constructor = C`, `delete Object.getPrototypeOf`, or a descriptor
        installed for that key. The per-name question `_name_written` answers is too coarse for a
        caller that cares which property was replaced — a file patching `Object.prototype.z` has
        written `Object`, and refusing everything about `Object` on that basis refuses the very
        files the question is asked about.

        The write is attributed to a *name* rather than to a receiver, which is what makes it
        answerable at all: the receiver of `Object.prototype.constructor = C` is a value no static
        analysis names, while the chain it is written through is rooted in one that is. A name whose
        written keys cannot be bounded — one the program binds, hands to code this analysis cannot
        read, writes a computed key on, or installs a descriptor on from a value it cannot read —
        answers `True` for every key, and so does a name outside
        `refinery.lib.scripts.js.analysis.intrinsics.KEYED_WRITE_ROOTS`, which the scan records
        nothing about at all. A write through a value no name leads to under a key the scan cannot
        bound is no part of the answer: a fold that reads a chain or converts an object asks it
        through `builtin_writes_followed`.
        """
        return self.intrinsic_writes.key_written(name, key)

    def builtin_keys_unwritten(self, owner: str, keys: Iterable[str]) -> bool:
        """
        Whether the program writes none of the properties *keys* a fold reads on the built-in the
        global *owner* names, by that name or through a value no name leads to
        (`global_key_written`). The scan records no keys for a built-in outside
        `refinery.lib.scripts.js.analysis.intrinsics.KEYED_WRITE_ROOTS`, which owns no prototype
        a value inherits from: what writes it is asked of its name (`trusted_intrinsic`).
        """
        return owner not in KEYED_WRITE_ROOTS or not any(self.global_key_written(owner, key) for key in keys)

    def method_keys_unwritten(self, owner: str, method: str) -> bool:
        """
        Whether the program writes neither the method *method* of the built-in *owner* nor a key the
        method reads besides (`refinery.lib.scripts.js.builtins.METHOD_KEYS_READ`), by name or
        through a value no name leads to (`builtin_keys_unwritten`): a method of `Array.prototype`
        building a new array reads the species of its receiver through `constructor` and
        `__proto__`, and `[1, 2].toString()` runs the `join` of the array.
        """
        if not self.builtin_keys_unwritten(owner, (method,)):
            return False
        read = METHOD_KEYS_READ.get((owner, method), {})
        return all(self.builtin_keys_unwritten(other, keys) for other, keys in read.items())

    def array_holes_unwritten(self, values: list) -> bool:
        """
        Whether reading each hole of the array *values* off its chain gives `undefined`: the program
        writes none of the indices it has holes at on `Array.prototype` or `Object.prototype`, by
        name or through a value no name leads to, and replaces neither prototype
        (`holes_unwritten`). Where neither may supply any index, the elements are not looked at.
        """
        writes = self.intrinsic_writes
        if not writes.index_may_be_supplied('Array') and not writes.index_may_be_supplied('Object'):
            return True
        return self.holes_unwritten(index for index, element in enumerate(values) if element is JS_HOLE)

    def chain_key_unwritten(self, value_type: type, key: str) -> bool:
        """
        Whether the program writes *key* on none of the prototypes a read of it off a value of
        *value_type* passes, the one that supplies the methods of the type and `Object.prototype`,
        by name or through a value no name leads to (`builtin_keys_unwritten`), and replaces none
        of them through `__proto__`, after which the read passes prototypes no question names. A
        type no built-in owns the prototype of answers no.
        """
        owner = PROTOTYPE_OWNERS.get(value_type.__name__)
        if owner is None:
            return False
        keys = (key, _PROTOTYPE_REPLACING_KEY)
        return all(self.builtin_keys_unwritten(root, keys) for root in (owner, *INHERITED_CHAIN_ROOTS))

    def key_unwritten_for_no_owner(self, key: str) -> bool:
        """
        Whether no write through a value no name leads to may store *key*, or replace a prototype
        through `__proto__`, on a built-in object
        (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.written_for_no_owner`): the
        part of `chain_key_unwritten` that no question about names answers.
        """
        writes = self.intrinsic_writes
        return not any(writes.written_for_no_owner('Object', each) for each in (key, _PROTOTYPE_REPLACING_KEY))

    def method_keys_unwritten_for_no_owner(self, owner: str, method: str) -> bool:
        """
        The part of `method_keys_unwritten` no question about names answers: no write through a
        value no name leads to may store the method *method* of the built-in *owner*, a key the
        method reads besides (`refinery.lib.scripts.js.builtins.METHOD_KEYS_READ`), or a prototype
        through `__proto__` (`key_unwritten_for_no_owner`). A pass whose refusal costs more than
        one fold asks this beside the question about the names, as an escape of the owner to code
        the scan cannot read leaves every key of it unbounded in real files.
        """
        keys = {method}.union(*METHOD_KEYS_READ.get((owner, method), {}).values())
        return all(self.key_unwritten_for_no_owner(key) for key in keys)

    def conversion_keys_unwritten_for_no_owner(self) -> bool:
        """
        The part of `conversion_keys_unwritten` no question about names answers: no write through a
        value no name leads to may store a key converting a value to a primitive reads
        (`refinery.lib.scripts.js.analysis.conversions.CONVERSION_KEYS`), or a prototype through
        `__proto__` (`key_unwritten_for_no_owner`), for the callers
        `method_keys_unwritten_for_no_owner` names.
        """
        return all(self.key_unwritten_for_no_owner(key) for key in CONVERSION_KEYS)

    def holes_unwritten(self, holes: Iterable[int]) -> bool:
        """
        Whether the program writes none of the indices *holes* of an array on the prototypes a read
        of a hole reaches, `Array.prototype` and `Object.prototype` (`builtin_keys_unwritten`), and
        replaces neither through `__proto__`: after `Object.prototype[0] = 'X'`, `[, 'a'].join('-')`
        gives `X-a`. An array without holes asks nothing.
        """
        keys = [str(index) for index in holes]
        if not keys:
            return True
        keys.append(_PROTOTYPE_REPLACING_KEY)
        return self.builtin_keys_unwritten('Array', keys) and self.builtin_keys_unwritten('Object', keys)

    def typed_array_chain_unwritten(self) -> bool:
        """
        Whether the methods and conversion keys a `Buffer` takes from `Uint8Array.prototype` and the
        prototype behind it are still the language's: the program does not write `Uint8Array` by
        name. A write on that chain through `Buffer` or through a value no name leads to is one
        `builtin_keys_unwritten` answers of `Buffer`.
        """
        return not self._name_written('Uint8Array')

    def conversion_keys_unwritten(self, value_type: type, holes: Iterable[int] = ()) -> bool:
        """
        Whether the program writes no key that converting a value of *value_type* to a primitive
        reads (`refinery.lib.scripts.js.analysis.conversions.CONVERSION_KEYS`), on the built-in that
        owns its prototype or on `Object`, by name or through a value no name leads to
        (`builtin_keys_unwritten`). An array converts through `join` as well, which reads the
        indices *holes* of the array off its chain (`holes_unwritten`); a `Buffer` through the
        decoder `Buffer.prototype.toString` runs and the conversion keys of the prototype of
        `Uint8Array` behind it (`typed_array_chain_unwritten`). A type no built-in owns the
        prototype of answers no. A write under another key changes no conversion:
        `Object.prototype.helper = f` leaves `[{}] + ''` what the language says.
        """
        owner = PROTOTYPE_OWNERS.get(value_type.__name__)
        if owner is None:
            return False
        keys = CONVERSION_KEYS
        if owner == 'Array':
            keys = keys | {'join'}
        if owner == 'Buffer':
            if not self.typed_array_chain_unwritten():
                return False
            keys = keys | METHOD_KEYS_READ[('Buffer', 'toString')]['Buffer']
        if not self.builtin_keys_unwritten(owner, keys) or not self.builtin_keys_unwritten('Object', CONVERSION_KEYS):
            return False
        return self.holes_unwritten(holes)

    def conversion_untouched(self, value_type: type, holes: Iterable[int] = ()) -> bool:
        """
        `conversion_keys_unwritten` with the reflection term of `read_chain_intact`: no code string
        a reflection surface may run writes a key the conversion reads without the scan seeing it.
        A caller the tampering oracle has cleared at an anchor asks `conversion_keys_unwritten`
        alone.
        """
        return not self.model.has_reflection_surface() and self.conversion_keys_unwritten(value_type, holes)

    def builtin_writes_followed(self) -> bool:
        """
        Whether every write the program makes on a built-in object is one the questions about names
        and keys see (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.followable`):
        `[].constructor.prototype.join = f` replaces the join of every array while writing `Array`
        by no name, which `global_key_written` answers for `join`, but `[][k].join = f` for a `k`
        that may hold anything stores under a key no question bounds. A fold that reads a built-in's
        chain or converts an object without spelling the owner of either asks this beside the
        questions about the keys it reads. A no is noted on the run's record
        (`refinery.lib.scripts.js.analysis.intrinsics.UnfollowedWriteRefusals`).
        """
        return self._records.followed(self.intrinsic_writes)

    def builtin_function_text(self, function: BuiltinFunction) -> str | None:
        """
        The string converting the built-in *function* gives in the engine of the host the model
        assumes (`refinery.lib.scripts.js.analysis.environment.JsEngine.function_text`), or `None`
        where that host has no one engine or the conversion may run code the program installed. It
        runs
        `Function.prototype.toString` unless the program gave a conversion key
        (`refinery.lib.scripts.js.analysis.conversions.CONVERSION_KEYS`) to `Function.prototype`,
        to `Object.prototype`, or to the constructor *function* names, by name or through no name
        (`global_key_written`); a write through no name under a key the scan cannot bound is one
        `builtin_writes_followed` refuses, and so is a write by a code string a reflection surface
        may run.
        """
        if not self.builtin_writes_followed() or self.model.has_reflection_surface():
            return None
        owners = ['Function', 'Object']
        if function.is_constructor:
            owners.append(function.name)
        if any(self.global_key_written(owner, key) for owner in owners for key in CONVERSION_KEYS):
            return None
        engine = self.model.environment.engine
        return None if engine is None else engine.function_text(function.name)

    def array_iterator_conversion_untouched(self) -> bool:
        """
        Whether converting an array iterator
        (`refinery.lib.scripts.js.values.ArrayIterator`) runs `Object.prototype.toString` and gives
        `[object Array Iterator]`. The scan has to follow every write on a built-in object, since the
        prototype of every array iterator is reached through no name; the program may give `Object`
        no conversion key (`refinery.lib.scripts.js.analysis.conversions.CONVERSION_KEYS`) and write
        no `Iterator`, whose prototype every array iterator inherits; and no reflection surface may
        run a code string that does either.
        """
        if not self.builtin_writes_followed() or self.model.has_reflection_surface():
            return False
        if self._name_written('Iterator'):
            return False
        return not any(self.global_key_written('Object', key) for key in CONVERSION_KEYS)

    def regexp_text(self, value: RegExpObject) -> str | None:
        """
        The string converting the regular expression *value* gives in the engine of the host the
        model assumes (`refinery.lib.scripts.js.analysis.environment.JsEngine.regexp_text`), or
        `None` where that host has no one engine or the conversion may run code the program
        installed. It runs `RegExp.prototype.toString`, which reads the getters of
        `_REGEXP_TEXT_KEYS`, unless the program writes one of those keys on `RegExp` or a conversion
        key on `Object`, by name or through no name (`global_key_written`); a write through no name
        under a key the scan cannot bound is one `builtin_writes_followed` refuses, and so is a
        write by a code string a reflection surface may run.
        """
        engine = self.model.environment.engine
        if engine is None or not self.builtin_writes_followed() or self.model.has_reflection_surface():
            return None
        if any(self.global_key_written('RegExp', key) for key in _REGEXP_TEXT_KEYS):
            return None
        if any(self.global_key_written('Object', key) for key in CONVERSION_KEYS):
            return None
        return engine.regexp_text(value.source)

    def builtin_function_named(self, function: BuiltinFunction) -> bool:
        """
        Whether the built-in *function* still owns the `name` the language gave it: the program
        writes no `name` key on the constructor *function* names, and none through a value no name
        leads to, which `global_key_written` answers of `Function` as of every built-in; a write
        through no name under a key the scan cannot bound is one `builtin_writes_followed` refuses.
        """
        if not self.builtin_writes_followed() or self.global_key_written('Function', 'name'):
            return False
        return not function.is_constructor or not self.global_key_written(function.name, 'name')

    def builtin_function_constructor_untouched(self, function: BuiltinFunction) -> bool:
        """
        Whether reading `constructor` off the built-in *function* gives `Function`: a function owns
        no `constructor`, so the read reaches `Function.prototype`, unless the program writes that
        key there or gives the function a `constructor` or a prototype of its own. Each is a write
        on `Function` or on the constructor *function* names, by name or through no name
        (`global_key_written`), or a write through no name under a key the scan cannot bound
        (`builtin_writes_followed`).
        """
        if not self.builtin_writes_followed():
            return False
        if any(self.global_key_written('Function', key) for key in SPECIES_KEYS):
            return False
        if not function.is_constructor:
            return True
        return not any(self.global_key_written(function.name, key) for key in SPECIES_KEYS)

    def _prototypes_intact(self, owner: str, roots: frozenset[str], region: list[Node] | None = None) -> bool:
        """
        `refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.roots_unwritten` with the
        reflection term, which is what separates the two questions `read_chain_intact` and
        `chain_roots_unwritten` ask. Neither is spelled out twice, so a term added to one chain
        question reaches both arms rather than only the one it was written into.

        With *region*, the reflection term is asked of the opaque surfaces the nodes of *region*
        leave standing rather than of the whole program — the tree an edit that deletes them
        leaves, which is the tree a fold deciding what that same edit may drop has to judge on.
        """
        if region is None:
            if self.model.has_reflection_surface():
                return False
        elif any(
            not any(site is root or site.is_descendant_of(root) for root in region)
            for site in self.model.opaque_reflection_sites()
        ):
            return False
        return self.intrinsic_writes.roots_unwritten(owner, roots)

    def read_chain_intact(self, value_type: type, region: list[Node] | None = None) -> bool:
        """
        Whether every prototype a plain property read on a value of *value_type* consults is unmodified, so
        the read touches a data slot and runs nothing. Strictly stronger than `trusted_prototype`, which
        answers the neighbouring question for a method *call*, and the two must not be merged: a method
        resolves on the prototype that owns it, so `Array.prototype.join` shadows anything installed on
        `Object.prototype` and a patch there cannot change what `[1, 2].join('-')` means. A read of an
        arbitrary name has no such shadow — `Object.prototype` roots every chain, so a getter installed
        there is reached by a read on an array literal, on a primitive, and on `Math` alike.

        Confirmed against Node in both directions rather than reasoned from the specification: patching
        `Object.prototype.join` leaves `[1, 2].join('-')` intact, while patching `Object.prototype.zz`
        makes `[1, 2].zz` run a getter.

        Two separate facts have to hold and this is their conjunction: no chain root was written,
        which is `chain_roots_unwritten`, and no reflective surface could have written one without
        saying so. A caller for which the second costs more than it buys takes the first alone — see
        the note there for what that trade is and where it is made.
        """
        owner = PROTOTYPE_OWNERS.get(value_type.__name__)
        if owner is None:
            return False
        return self._prototypes_intact(owner, INHERITED_CHAIN_ROOTS, region)

    def chain_roots_unwritten(self, value_type: type) -> bool:
        """
        Whether the program writes no prototype a plain property read on a value of *value_type*
        consults. This is `read_chain_intact` without its reflection term, and the difference is not
        a weakening of the same question but a different one: `read_chain_intact` also refuses
        wherever `SemanticModel.has_reflection_surface` holds, and that predicate answers whether
        code could reference a global *by name* — true of `new Function('return this')`, which
        writes no prototype at all.

        The distinction is what the answer costs where it is wrong, and it decides who may ask this
        rather than being a judgement each caller makes for itself. A caller folding one expression
        pays an unfolded expression for refusing, so it may as well refuse under a surface, and
        every one of them asks `read_chain_intact`. A caller deciding whether a whole *pass* may run
        pays the pass, and a reflective surface is exactly what real obfuscated files carry: the
        surface is present in the input and gone from the finished output, so a pass gated on it
        never runs and never clears the surface that was gating it. Only those callers ask this —
        today namespace flattening and the dispatcher unwrapper — and they accept that an
        unresolvable `eval` could in principle have written a prototype, which is no worse than the
        nothing they asked before.
        """
        return self.intrinsic_writes.chain_roots_unwritten(value_type)

    def function_object_untouched(self, function: Node, exempt: Sequence[Node] = ()) -> bool:
        """
        Whether no code but the reads in *exempt* can give the function object *function* a
        property of its own, or hand it to code that could: whether every use of it is
        `FunctionUse.IN_PLACE`. A fold deciding whether the object may carry a property it reads
        asks this; a conversion asks `function_conversion_untouched`.

        The object is reached only through the names holding it — its declaring name, the one name
        a declarator or an assignment statement stores it into, a named expression's own name — or
        as the value of a property of an object literal that one name holds as a read-only
        container, and a literal no name holds is reached only where it is written. An assignment
        that is not a statement of its own hands its value on as well, as `f(W = function () {})`
        does, so a function written there is not left in place. Every read of those names, and the
        position of a literal no name holds, has to leave the object where it is: call it, run
        `call` or `apply` on it, read its `toString`, `name` or `length`, convert, compare or test
        it, or hand it to `String` while `String` is the built-in. A read may also copy it into
        another name, or hand it to a parameter of a function the call certainly runs, when the
        reads of that name or parameter answer the same question in turn, up to
        `_FUNCTION_FOLLOW_LIMIT` steps. The left of
        `instanceof` is handed to a method of the right operand, a tagged template hands its holes
        to the tag, and `new` hands the function to its own body as `new.target` and to the object
        it builds as its `constructor`, so none of these leave it in place. Its body may use its own
        `arguments` only by index, length, spread or as the second argument of `apply`, since
        `arguments.callee` is the function. A program that spells `caller` anywhere is refused:
        `g.caller` is whichever function called `g`.
        """
        return self._function_use(function, frozenset(exempt)) is FunctionUse.IN_PLACE

    def function_conversion_untouched(self, function: Node, exempt: Sequence[Node] = ()) -> bool:
        """
        Whether no code but the reads in *exempt* can give the function object *function* a
        `toString`, `valueOf` or `Symbol.toPrimitive` of its own, or a new prototype, so that
        converting it answers the text it was written with as far as the function itself goes. A
        function `function_object_untouched` accepts converts so, and a use that may install a
        conversion (`FunctionUse.CONVERSION`) refuses.

        A function that is only handed on converts so when no install the program makes can reach
        it (`refinery.lib.scripts.js.analysis.conversions.ConversionInstalls`), but this is asked
        only of the tree the run has settled, since a key the run decodes later may yet spell an
        install. On any other tree the question is refused and the run record notes the tree
        (`refinery.lib.scripts.js.analysis.conversions.ConversionSettlement`); a model built without
        a record refuses it and notes nothing. The tree is read as it stands, not as this model saw
        it, so a model a pass holds across its own changes refuses as soon as the tree has moved. A
        function of another tree, such as one in the body of a `new Function` the interpreter
        parsed, is judged by its own position alone: this model holds none of its names, and the
        scan never read that tree.

        The run record and the tree are read on every question; only the grade and the scan are
        remembered. Where the scan was first asked for on a moved tree (`conversion_installs`),
        every use that needs it may be a conversion, and the question is refused and waits on the
        tree as it would on any tree the run has not settled.
        """
        use = self._function_use(function, frozenset(exempt))
        if use is FunctionUse.IN_PLACE:
            return True
        if tree_root(function) is not self.model.root:
            return False
        installs = self.conversion_installs
        if installs is None:
            self._asked_on_a_moved_tree()
        if installs is not None and use is FunctionUse.CONVERSION:
            return False
        if installs is not None and installs.may_reach(function):
            return False
        version = tree_version(self.model.root)
        if installs is not None and self._records.settled(version):
            return True
        self._records.defer(version)
        return False

    def function_keeps_its_name(self, function: Node) -> bool:
        """
        Whether no code can give the function *function* another `name` or take its own away
        (`name_installs`), so that reading it answers the name it was given. As for its conversions
        (`function_conversion_untouched`), the absence of such an install is asked only of the tree
        the run has settled, since a key the run decodes later may yet spell one; on any other tree
        the question is refused and the run record notes the tree.
        """
        if tree_root(function) is not self.model.root:
            return False
        installs = self.name_installs
        if installs is None:
            self._asked_on_a_moved_tree()
        elif installs.may_reach(function):
            return False
        version = tree_version(self.model.root)
        if installs is not None and self._records.settled(version):
            return True
        self._records.defer(version)
        return False

    @read_path(ReadKind.WHOLE)
    def _asked_on_a_moved_tree(self) -> None:
        """
        Note that a question needing the conversion installs was asked once the tree had moved past
        the version this model was built for, where the scan finds nothing: the refusal read the
        whole program as it stands, which no report names, so it is asked again at every later
        version, as the answer of a scan would be.
        """

    def _function_use(self, function: Node, spared: frozenset[Node]) -> FunctionUse:
        """
        The most a use of the function object *function* may do to it, the reads in *spared*
        aside. The answer is fixed for the model's lifetime, so it is memoized per function and set
        of spared reads: every conversion of a function the interpreter folds asks it again.
        """
        return self._answers.function_uses.answer(
            (function, spared),
            lambda _: self._compute_function_use(function, spared),
        )

    @read_path(ReadKind.CALLEE, subject='function')
    def _compute_function_use(self, function: Node, spared: frozenset[Node]) -> FunctionUse:
        """
        `_function_use` worked out: what the code of *function* and the code around it, where it is
        written, let a use of it do.
        """
        if function.parent is not None:
            self.model.read_around(function.parent)
        use = FunctionUse.IN_PLACE
        if self.model.reached_without_its_name(function):
            use = FunctionUse.TOUCHED
        if isinstance(function, JsFunctionExpression) and isinstance(function.id, JsIdentifier):
            own = self.model.binding_of(function.id)
            if own is None:
                use = max(use, FunctionUse.TOUCHED)
            else:
                use = max(use, self._name_use(own, spared, 0))
        if isinstance(function, JsFunctionDeclaration):
            names = self.model.function_names(function)
            if names is None:
                return max(use, FunctionUse.TOUCHED)
            for binding in names.bindings:
                use = max(use, self._name_use(binding, spared | {function}, 0))
            return use
        method = self._method_use(function)
        if method is not None:
            return max(use, method)
        name = self.model.name_holding(function)
        if name is not None:
            return max(use, self._name_use(name, spared, 0))
        return max(use, self._function_read_use(function, 0))

    def _name_use(self, name: Binding, spared: frozenset[Node], depth: int) -> FunctionUse:
        """
        The most a read of the name *name*, which may hold a function object, may do to that object,
        the reads in *spared* aside; a name code can reach without a read
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_without_a_read`) is
        `FunctionUse.TOUCHED` at least. Memoized: a parameter is asked once for every read that
        hands a function to it.
        """
        return self._answers.name_uses.answer(
            (name, depth, spared),
            lambda _: self._compute_name_use(name, spared, depth),
        )

    @read_path(ReadKind.REFERENCES, subject='name')
    def _compute_name_use(self, name: Binding, spared: frozenset[Node], depth: int) -> FunctionUse:
        """
        `_name_use` worked out: what each read of *name*, and the code around it, lets a use of the
        function it holds do.
        """
        use = FunctionUse.IN_PLACE
        if self.model.reached_without_a_read(name):
            use = FunctionUse.TOUCHED
        self.model.read_around_the_reads_of(name)
        for read in self.model.reads_of(name):
            if read in spared:
                continue
            use = max(use, self._function_read_use(read, depth))
            if use is FunctionUse.CONVERSION:
                break
        return use

    def _method_use(self, function: Node) -> FunctionUse | None:
        """
        `_function_use` for a function written as the value of a property of an object literal, or
        `None` for a function written anywhere else. The literal has to be the one value of a name
        that holds it as a read-only container, and every read of that name has to take a key off
        it; a read that may take the function's key is a read of the function.
        """
        parent = enclosing_operator(function)
        if not isinstance(parent, JsProperty) or strip_parens(parent.value) is not function:
            return None
        key = key_text(parent)
        holder = parent.parent
        if parent.kind is not JsPropertyKind.INIT or key is None or not isinstance(holder, JsObjectExpression):
            return FunctionUse.TOUCHED
        declarator = enclosing_operator(holder)
        if (
            not isinstance(declarator, JsVariableDeclarator)
            or strip_parens(declarator.init) is not holder
            or not isinstance(declarator.id, JsIdentifier)
        ):
            return FunctionUse.TOUCHED
        binding = self.model.binding_of(declarator.id)
        if binding is None or strip_parens(self.model.singular_value(binding)) is not holder:
            return FunctionUse.TOUCHED
        if not self.binding_is_immutable_container(binding) or self.model.reflection_can_reach(binding):
            return FunctionUse.TOUCHED
        use = FunctionUse.IN_PLACE
        names = frozenset({key})
        reads = self.model.reads_of(binding)
        self.model.read_around_the_reads_of(binding)
        for read in reads:
            member = enclosing_member_access(read)
            if member is None:
                use = max(use, FunctionUse.TOUCHED)
                continue
            if key_may_be(member, names):
                use = max(use, self._function_read_use(member, 0))
        return use

    def _function_read_use(self, read: Node, depth: int) -> FunctionUse:
        """
        The most the read *read* of a function object may do to the object, in the sense of
        `function_object_untouched`; *depth* counts the names and parameters followed to reach it.
        """
        parent = enclosing_operator(read)
        if isinstance(parent, JsCallExpression):
            return self._call_use(parent, read, depth)
        if isinstance(parent, (JsVariableDeclarator, JsAssignmentExpression)):
            if depth >= _FUNCTION_FOLLOW_LIMIT:
                return FunctionUse.TOUCHED
            alias = self.model.name_holding(read)
            if alias is None:
                return FunctionUse.TOUCHED
            return self._name_use(alias, frozenset(), depth + 1)
        if isinstance(parent, JsMemberExpression):
            return self._member_use(parent, read)
        if isinstance(parent, JsTaggedTemplateExpression):
            in_place = strip_parens(parent.tag) is read
        elif isinstance(parent, JsBinaryExpression):
            in_place = parent.operator != 'instanceof' or strip_parens(parent.right) is read
        elif isinstance(parent, JsUnaryExpression):
            in_place = parent.operator in _UNARY_OPERATORS_READING_A_FUNCTION
        elif isinstance(parent, JsTemplateLiteral):
            in_place = not isinstance(parent.parent, JsTaggedTemplateExpression)
        elif isinstance(parent, _TESTED_FORMS):
            in_place = strip_parens(parent.test) is read
        else:
            in_place = False
        return FunctionUse.IN_PLACE if in_place else FunctionUse.TOUCHED

    def _call_use(self, call: JsCallExpression, read: Node, depth: int) -> FunctionUse:
        """
        `_function_read_use` for a function read as the callee or an argument of *call*. A call
        through a key known only at runtime, which the callee may read through the forms that hand
        a value on (`refinery.lib.scripts.js.keys.installers_read`), may run an installer, and so is
        a `CONVERSION`, as is a call of an installer that may install a conversion on the function.
        """
        callee = strip_parens(call.callee)
        if callee is read:
            return FunctionUse.IN_PLACE
        if any(key_text(member) is None for member, _ in installers_read(call)):
            return FunctionUse.CONVERSION
        if (installs := self.conversion_installs) is None:
            return FunctionUse.CONVERSION
        installers = installs.installers_of_call(call)
        if installers:
            for target, argument in enumerate(call.arguments):
                argument = strip_parens(argument)
                if isinstance(argument, JsSpreadElement):
                    break
                if argument is read:
                    uses = {self._install_use(call, installer, target) for installer in installers}
                    if FunctionUse.CONVERSION in uses or len(uses) > 1:
                        return FunctionUse.CONVERSION
                    return uses.pop()
            return FunctionUse.CONVERSION
        if self.trusted_intrinsic(call.callee) == 'String':
            return FunctionUse.IN_PLACE
        return self._parameter_use(call, read, depth)

    def _member_use(self, member: JsMemberExpression, read: Node) -> FunctionUse:
        """
        `_function_read_use` for a function read as the object or the key of *member*. A write
        under a key that may be a conversion key, and a call of a method under a key known only at
        runtime, are a `CONVERSION`; reading `call`, `apply`, `toString`, `name` or `length` leaves
        the function in place.
        """
        if strip_parens(member.object) is not read:
            return FunctionUse.TOUCHED
        if is_member_write_target(member):
            governor = enclosing_operator(member)
            if isinstance(governor, JsUnaryExpression) and governor.operator == 'delete':
                return FunctionUse.TOUCHED
            installs = self.conversion_installs
            if installs is not None and installs.spells_member_key(member.property, member.computed) is False:
                return FunctionUse.TOUCHED
            return FunctionUse.CONVERSION
        key = key_text(member)
        call = enclosing_operator(member)
        if isinstance(call, JsCallExpression) and strip_parens(call.callee) is member:
            if key is None:
                return FunctionUse.CONVERSION
            if key_is(member, RECEIVER_INSTALL_METHODS, NO_IS_STRICTER):
                return self._install_use(call, key, -1)
        if key_is(member, _FUNCTION_KEYS_READ_IN_PLACE, NO_IS_STRICTER):
            return FunctionUse.IN_PLACE
        return FunctionUse.TOUCHED

    def _install_use(self, call: JsCallExpression, installer: str, target: int) -> FunctionUse:
        """
        The use the installer call *call* makes of the value at argument *target*, or of its
        receiver when *target* is -1: a `CONVERSION` unless it certainly installs no conversion.
        """
        installs = self.conversion_installs
        if installs is not None and installs.install_spelled(call, installer, target) is False:
            return FunctionUse.TOUCHED
        return FunctionUse.CONVERSION

    def _parameter_use(self, call: JsCallExpression, read: Node, depth: int) -> FunctionUse:
        """
        The use handing the function read at *read* to *call* makes of it: the use the receiving
        parameter makes, when the call certainly runs one function whose parameters are plain
        names, together with the use its own `arguments` make of it (`_element_use`). A value past
        the last parameter is reached through `arguments` alone.
        """
        if depth >= _FUNCTION_FOLLOW_LIMIT:
            return FunctionUse.TOUCHED
        callee = self.unambiguous_callee(call)
        if callee is None or not all(isinstance(param, JsIdentifier) for param in callee.params):
            return FunctionUse.TOUCHED
        position = None
        for index, argument in enumerate(call.arguments):
            if isinstance(argument, JsSpreadElement):
                return FunctionUse.TOUCHED
            if strip_parens(argument) is read:
                position = index
                break
        if position is None:
            return FunctionUse.TOUCHED
        use = FunctionUse.IN_PLACE
        if self._callee_uses_arguments(callee):
            use = self._element_use(callee, position, depth)
        if position >= len(callee.params) or use is FunctionUse.CONVERSION:
            return use
        param = callee.params[position]
        binding = self.model.binding_of(param) if isinstance(param, JsIdentifier) else None
        if binding is None:
            return FunctionUse.TOUCHED
        return max(use, self._name_use(binding, frozenset(), depth + 1))

    def _element_use(self, callee: Node, position: int, depth: int) -> FunctionUse:
        """
        The use the function *callee*, which can reach its own `arguments`, makes through them of
        the value its call passes at *position*. It is `TOUCHED` at least, and where every
        reference reads the object element by element (`arguments_reads_only_elements`), the most
        any read of an element that may be that one does to the value.
        """
        own = own_arguments_binding(self.model, callee)
        if own is None or self.model.reflection_can_reach(own) or not arguments_reads_only_elements(own):
            return FunctionUse.TOUCHED
        use = FunctionUse.TOUCHED
        for reference in own.reads:
            element = enclosing_operator(reference)
            if not isinstance(element, JsMemberExpression):
                continue
            positions = element_positions(element)
            if positions is None or position in positions:
                use = max(use, self._function_read_use(element, depth + 1))
            if use is FunctionUse.CONVERSION:
                break
        return use

    def call_names_an_unwritten_builtin(
        self,
        node: JsCallExpression,
        *,
        receiver_type: type | None = None,
    ) -> bool:
        """
        The callee-trust question of
        `refinery.lib.scripts.js.analysis.effects.EffectModel.call_is_foldable` with the reflection
        terms lifted: whether the built-in *node* spells is still that built-in, judged by
        attributed writes alone. A named callee is asked `intrinsic_name_unwritten`; a literal
        receiver's or known receiver type's method is asked `prototype_name_unwritten`; and a
        chained call is asked this same question of its inner link. A method of a named built-in or
        of a prototype is asked as well whether a write through no name may store it or a key it
        reads (`called_method_unwritten`). The composition a consumer that holds an oracle clearance
        makes — the oracle answered the reflection terms at the anchor, so the name questions are
        what remain. A consumer without one takes
        `refinery.lib.scripts.js.analysis.effects.EffectModel.call_is_foldable`, whose trust leg is
        this plus those terms.
        """
        callee = strip_parens(node.callee)
        if isinstance(callee, JsIdentifier):
            return self.intrinsic_name_unwritten(callee) is not None
        if not isinstance(callee, JsMemberExpression):
            return False
        base = strip_parens(callee.object)
        if isinstance(base, JsIdentifier):
            name = self.intrinsic_name_unwritten(base)
            return name is not None and self.called_method_unwritten(callee, name)
        if isinstance(base, JsCallExpression):
            return self.call_names_an_unwritten_builtin(base)
        value_type = _LITERAL_RECEIVER_TYPES.get(type(base)) or receiver_type
        if value_type is None or not self.prototype_name_unwritten(value_type):
            return False
        owner = PROTOTYPE_OWNERS.get(value_type.__name__)
        return owner is not None and self.called_method_unwritten(callee, owner)

    def called_method_unwritten(self, callee: JsMemberExpression, owner: str) -> bool:
        """
        Whether the method the call through *callee* reads off the built-in *owner* names is one the
        program writes neither by name nor through a value no name leads to, with every key it reads
        besides (`method_keys_unwritten`). A method under a key the text does not spell is no
        built-in a fold looks up.
        """
        method = key_text(callee)
        return method is None or self.method_keys_unwritten(owner, method)

    def _is_trusted_global_read(self, member: JsMemberExpression) -> bool:
        """
        Whether reading *member* off the global object runs no user getter, so the read carries no
        observable effect: a non-computed access of a trusted intrinsic-named data property on the global
        object, sound only under the `global_pristine` precondition. This mirrors the intrinsic-call trust
        of `_resolve_callee`, lifted from methods to global data-property reads.
        """
        if not self.global_pristine or member.computed or member.object is None:
            return False
        if not key_is(member, _GLOBAL_DATA_PROPERTIES, NO_IS_STRICTER):
            return False
        return self._base_is_global_object(member.object)

    def _base_is_global_object(self, node: Node) -> bool:
        """
        Whether *node* denotes the global object through a base read that itself cannot throw: an
        unshadowed `globalThis`, the one global-object alias the language mandates in every host.
        Both callers remove code on the strength of this answer — `_base_is_safe` clears a property
        access and `_is_trusted_global_read` clears a getter — so a host-conditional alias
        (`window`, `self`, `top`, `frames`, `global`) is refused here: it denotes the global object
        where it resolves, but a host that lacks it throws a `ReferenceError` on the base read, and
        clearing that read would drop the throw (`SemanticModel.read_may_throw`). An analyst who
        pins the host recovers the alias as certain. A local that only holds the global from an
        establishing definition is resolved separately by `_trusted_global_alias_read`, whose caller
        orders that definition before the read.
        """
        if isinstance(node, JsIdentifier) and node.name == 'globalThis':
            return self.model.lookup(node.name, self.model.scope_of(node)) is None
        return False

    def member_read_getter_free(
        self,
        member: JsMemberExpression,
        established: Callable[[Binding, JsMemberExpression], bool] | None = None,
    ) -> bool:
        """
        Whether reading *member* runs no user getter, so it carries no observable effect: a
        getter-free read off a pristine value (a fresh literal or a pristine intrinsic root) or a
        trusted global data-property read off a syntactic global-object alias — always, since
        neither is nullish — or off a local single-assigned to the global object, which holds it
        only from its establishing definition onward, or off a local the model knows holds a
        function, of a key outside the accessor-poisoned set. The local cases qualify only when
        *established* confirms the single definition reaches the read, an ordering this effect
        model cannot decide on its own (see
        `refinery.lib.scripts.js.analysis.reaching.ReachingModel.value_preserved`).
        """
        if self._getter_free_read(member):
            return True
        if established is None:
            return False
        binding = self._trusted_global_alias_read(member)
        if binding is not None and established(binding, member):
            return True
        return self._typed_local_function_read(member, established)

    def _typed_local_function_read(
        self,
        member: JsMemberExpression,
        established: Callable[[Binding, JsMemberExpression], bool],
    ) -> bool:
        """
        Whether *member* is a non-computed read off a local the model knows holds a function, reading
        a key a function cannot answer with a trap: `caller` and `arguments` are accessors that
        throw off a strict-mode function, and `__proto__` is an accessor every prototype chain
        carries, so none of the three is provably throw-free or getter-free. Every other name on a
        function resolves through the prototype chain `read_chain_intact` vouches for — which only
        holds where no reflective surface stands, the term the trusting model clears — and an own
        property of the key can only be there through a write, so the container the binding holds
        must be immutable (`binding_is_immutable_container`, the alias-aware own-write check: a
        write through any alias of the binding refuses it). The value must be in place at the read
        (`established`), since a hoisted `var` reads `undefined` before its initializer runs and
        `undefined.constructor` throws.
        """
        if member.computed or key_text(member) is None or _is_poison_pill_property(member, self.assumed_keys):
            return False
        base = member.object
        if not isinstance(base, JsIdentifier):
            return False
        binding = self.model.resolve(base)
        if binding is None or self.model.reflection_can_reach(binding):
            return False
        value = self.model.singular_value(binding)
        if not isinstance(value, (JsFunctionDeclaration, JsFunctionExpression, JsArrowFunctionExpression)):
            return False
        if not self.read_chain_intact(type(value)):
            return False
        if not self.binding_is_immutable_container(binding):
            return False
        return established(binding, member)

    def _trusted_global_alias_read(self, member: JsMemberExpression) -> Binding | None:
        """
        The local binding *member*'s base reads when *member* is a non-computed access of a trusted
        global data property through a local provably holding the global object — a `globalThis` alias
        or a `globalThis || ...` guard — under `global_pristine`; `None` otherwise. This answer drives
        a rewrite, so it takes the removing polarity over `SemanticModel.binding_values`: the value set
        must be complete, non-empty (a complete empty set answers the universal question vacuously),
        and EVERY value must be the object — the opposite reading from the recording
        `names_the_global_object`, which admits on ANY value. The binding is returned rather than a
        verdict because whether it already holds the global where it is read is an ordering question
        for a layer that sees control flow.
        """
        if not self.global_pristine or member.computed:
            return None
        if not key_is(member, _GLOBAL_DATA_PROPERTIES, NO_IS_STRICTER):
            return None
        base = member.object
        if not isinstance(base, JsIdentifier) or base.name in GLOBAL_OBJECT_ALIASES:
            return None
        binding = self.model.resolve(base)
        if binding is None or self.model.reflection_can_reach(binding):
            return None
        return binding if self.intrinsic_held_by(binding) is GLOBAL_OBJECT else None

    def _base_is_safe(self, node: Node) -> bool:
        """
        Whether a property access on *node* cannot throw because *node* is known not to be nullish: a
        container literal whose access is plain, a primitive literal other than `null`, the global object, a
        pristine intrinsic root, a name holding what the CommonJS host passed where it passes it (none of
        which is nullish), or a never-rebound rest parameter. A rest parameter is bound to a fresh array
        at function entry, before any body statement runs — no temporal-dead-zone or hoisted-`undefined` window
        a flow-insensitive check could miss — so a member access on it is safe wherever it appears, provided the
        name is never reassigned to a value that could be nullish. A `var`/`let`/`const` local initialized to a
        literal is deliberately NOT admitted here: its initializer may not have run yet at the access
        (`function(){ a.x = 1; var a = []; }` throws), which this flow-insensitive predicate cannot rule out.
        The global object is recognized through `_base_is_global_object`, so an alias spelling a
        local declaration shadows names that local and is decided by the same rules as any other
        name: a shadowed `window` is the hoisted-`undefined` window this predicate refuses
        elsewhere.

        Non-nullishness is a *different* question from freshness and from getter-freeness, so this shares only
        the container-literal atom with its neighbours: a primitive qualifies here and is not fresh, while a
        fresh local qualifies as fresh and not here. It needs no prototype question either, unlike
        `_base_getter_safe`: no patch to any prototype can make `[1, 2]` nullish, and a throwing getter
        reached through a patched chain is that predicate's concern. There is no member-chain arm, because
        `root.a` may be `undefined` however safe *root* is, and the second read would then throw.
        """
        if container_literal_access_is_plain(node):
            return True
        if isinstance(node, (JsStringLiteral, JsNumericLiteral, JsBooleanLiteral)):
            return True
        if isinstance(node, JsIdentifier):
            if self._base_is_global_object(node):
                return True
            if isinstance(self.intrinsic_of(node), str):
                return True
            binding = self.model.resolve(node)
            if binding is None:
                return False
            if binding.supplied_by_host and not binding.may_be_absent:
                return self.model.holds_what_the_host_passed(binding)
            return self._holds_its_rest_array(binding)
        return False

    @read_path(ReadKind.VALUES, subject='binding')
    def _holds_its_rest_array(self, binding: Binding) -> bool:
        """
        Whether *binding* is a rest parameter that nothing writes, so that it holds the fresh array
        its call made wherever it is read.
        """
        return self._is_rest_param(binding) and not binding.writes

    def _base_getter_safe(self, node: Node, region: list[Node] | None = None) -> bool:
        """
        Whether reading a property of *node* cannot run a user-defined getter, so the read carries no
        hidden effect: a literal, or a pristine intrinsic root, whose entire prototype chain the program
        leaves alone. Unlike `_base_is_safe`, the global object does not qualify — a global property such as
        `location` may be an accessor — so a read through it is treated as an unknown call. Unlike
        freshness, a primitive and an intrinsic root do qualify: neither is a newly built container, and
        neither runs user code on a read of a pristine chain.

        Syntax alone settles the *type* of a literal base but not its behaviour, which is why every arm ends
        in `read_chain_intact` rather than returning on the node kind: the prototype may carry a getter. A
        container literal must additionally declare no
        accessor of its own, the shared `container_literal_access_is_plain` question, since a getter written
        into the literal needs no prototype at all. There is no member-chain arm, for the reason given on
        `_base_is_safe`. With *region*, the chain question is asked of the tree an edit deleting the nodes
        of *region* leaves standing — see `getter_free_read_dropped_with`.
        """
        inner = strip_parens(node)
        value_type = _LITERAL_READ_TYPES.get(type(inner))
        if value_type is not None:
            if self._literal_declares_accessor(inner):
                return False
            return self.read_chain_intact(value_type, region)
        if isinstance(inner, JsIdentifier) and isinstance(self.intrinsic_of(inner), str):
            return self._prototypes_intact('Object', _INTRINSIC_CHAIN_ROOTS, region)
        return False

    def _literal_declares_accessor(self, node: Node) -> bool:
        """
        Whether *node* is a container literal that declares an accessor of its own, so a member access on it
        runs user code with no prototype involved. Separate from the chain question because it needs no
        model: the getter is written into the expression.
        """
        if not isinstance(node, (JsObjectExpression, JsArrayExpression)):
            return False
        return not container_literal_access_is_plain(node)

    def _getter_free_read(self, member: JsMemberExpression, region: list[Node] | None = None) -> bool:
        """
        Whether reading *member* runs no user getter and cannot fire a poison-pill accessor: the
        base is a getter-safe value (a fresh literal or a pristine intrinsic root) or a trusted
        global-object data property, and the property is not one of the poison-pill names whose
        read may throw or run an `Object.prototype` accessor. This is the single getter-freeness
        gate the parts of the summaries and
        `refinery.lib.scripts.js.analysis.effects.EffectModel.is_side_effect_free` share. With
        *region*, the chain question on the base is asked of the tree an edit deleting the nodes of
        *region* leaves standing — see `getter_free_read_dropped_with`.
        """
        if _is_poison_pill_property(member, self.assumed_keys):
            return False
        if member.object is not None and self._base_getter_safe(member.object, region):
            return True
        return self._is_trusted_global_read(member)

    def getter_free_read_dropped_with(self, member: JsMemberExpression, region: list[Node]) -> bool:
        """
        `member_read_getter_free` asked of the tree an edit deleting the nodes of *region* leaves
        standing: a read inside the region is dropped together with them, so the opaque surfaces
        that tree still carries — those outside the region — are the only ones that could have
        tampered the chain the read consults, and a surface the edit removes never gets to. A
        read outside the region survives the edit and keeps the stock answer, which the
        trusted-global arm keeps in full: it rests on `global_pristine`, a whole-program
        precondition this question does not re-ask per region.
        """
        if not any(member is root or member.is_descendant_of(root) for root in region):
            return self.member_read_getter_free(member)
        return self._getter_free_read(member, region)
