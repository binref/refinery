"""
What a JavaScript program writes on the intrinsics, computed once per
`refinery.lib.scripts.js.analysis.model.SemanticModel`. `build_intrinsic_writes` scans the program
for every global name it binds, assigns, writes a property on, installs a descriptor on, or hands to
code this analysis cannot read, and for the property keys it writes on the names whose keys are
watched; `IntrinsicWrites` holds the answer and asks the prototype-chain questions of it.

The scan reads only the semantic model, so it sits beside it rather than above any layer that orders
or summarizes code: the `refinery.lib.scripts.js.analysis.effects.EffectModel` and the
`refinery.lib.scripts.js.analysis.dominance.DominanceModel` both read the one answer
`refinery.lib.scripts.js.analysis.cache.ModelCache` builds, and neither has to reach into the other
for it. The registry of intrinsics the scan watches lives here for the same reason.
"""
from __future__ import annotations

import enum

from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Callable, Iterable, Iterator, Mapping, NamedTuple, Sequence

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.units import covering_unit
from refinery.lib.scripts.js.analysis.environment import HostEnvironment, typeof_of_global
from refinery.lib.scripts.js.analysis.keykinds import FactOf, expression_key_kind, member_key_kind
from refinery.lib.scripts.js.analysis.model import (
    _TESTED_FORMS,
    FUNCTION_NODES,
    Binding,
    BindingKind,
    ContainerRole,
    Role,
    SemanticModel,
    _Below,
    _governing_target,
    container_reference_role,
    enclosing_member_access,
    enclosing_operator,
    forwarded_operands,
    is_invocation_target,
    is_member_write_target,
    is_simple_assignment_target,
    reference_role,
)
from refinery.lib.scripts.js.analysis.owners import EVERY_OWNER, NO_OWNERS, Owners
from refinery.lib.scripts.js.analysis.pieces import Piece, Region
from refinery.lib.scripts.js.analysis.reads import (
    NotedAnswers,
    ReadKind,
    ReadNotes,
    computing,
    read_path,
)
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS
from refinery.lib.scripts.js.builtins import (
    BUILTIN_MEMBER_NAMES,
    PROTOTYPE_CHAIN_PROPERTIES,
    PURE_INTRINSIC_ROOTS,
    RECEIVER_WRITING_METHODS,
)
from refinery.lib.scripts.js.keys import (
    ANY_KEY,
    NO_KEY,
    UNHELD,
    KeyAssumptions,
    KeyKind,
    accessor_installs,
    call_argument,
    evaluates_to_a_primitive,
    key_is,
    key_may_be,
    key_text,
    may_be_callable,
    same_key,
)
from refinery.lib.scripts.js.model import (
    ACCESSOR_INSTALL_METHODS,
    LOGICAL_ASSIGNMENT_OPERATORS,
    RECEIVER_INSTALL_METHODS,
    JsArrayExpression,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsBigIntLiteral,
    JsBinaryExpression,
    JsBooleanLiteral,
    JsCallExpression,
    JsConditionalExpression,
    JsExpressionStatement,
    JsForInStatement,
    JsForOfStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsLogicalExpression,
    JsMemberExpression,
    JsNewExpression,
    JsNumericLiteral,
    JsObjectExpression,
    JsObjectPattern,
    JsParenthesizedExpression,
    JsProperty,
    JsRegExpLiteral,
    JsReturnStatement,
    JsSequenceExpression,
    JsSpreadElement,
    JsStringLiteral,
    JsTaggedTemplateExpression,
    JsTemplateLiteral,
    JsUnaryExpression,
    JsUpdateExpression,
    JsVariableDeclarator,
    object_member_access_runs_accessor,
    strip_parens,
    value_is_discarded,
)
from refinery.lib.scripts.js.numbers import canonical_array_index

if TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.records import BindingRecords
    from refinery.lib.scripts.js.analysis.writescan import ScanState

SPECIES_KEYS = PROTOTYPE_CHAIN_PROPERTIES
"""
The two property names that decide what an allocating `Array.prototype` method returns.
ArraySpeciesCreate reads `constructor[Symbol.species]` off the receiver, and `__proto__` replaces
the prototype that `constructor` lookup walks, so writing either can make the "newly created" array
be a shared object — or make the call throw, by leaving a primitive where a constructor is expected.
"""

_SURFACE_KEYS = SPECIES_KEYS | frozenset({'prototype'})
"""
The property names whose value shares the mutable surface of the intrinsic it was read from, so
handing that value to unanalysable code is as dangerous as handing over the intrinsic itself.
`SPECIES_KEYS` reach the prototype chain and `prototype` is the chain. Every other key yields
something whose properties nobody consults when the intrinsic is used: patching a property of the
number `Math.PI` or of the function `Math.floor` cannot change what `Math.floor(1.7)` returns, while
patching one of `Array.prototype` decides what `[1, 2].join()` means.
"""


class _GlobalObject:
    """
    Sentinel denoting the global object as the value an expression evaluates to, distinct from a
    named intrinsic root and from an unresolved value.
    """


GLOBAL_OBJECT = _GlobalObject()

_CALLEE_DEPTH_LIMIT = 4
"""
How far `_callee_is_write_free` follows an intrinsic through nested calls before refusing. A chain
longer than this is not proven safe, merely unproven, so exhausting the limit records the write.
Four was enough for every shape measured; the limit exists because the recursion is over call
*edges*, which a mutually-recursive pair makes unbounded.
"""

_VALUE_FORWARDING_NODES = (
    JsParenthesizedExpression,
    JsLogicalExpression,
    JsConditionalExpression,
    JsSequenceExpression,
    JsSpreadElement,
)
"""
The forms that hand an operand's value onward unchanged, so an intrinsic inside one escapes wherever
the form itself does. These are the outward counterpart of the arms `_denoted_roots` looks *into*,
and the pairing is not incidental: a fold that collapses `Math || 0` to `Math` must not change this
analysis's answer, which the pinning contract in `refinery.lib.scripts.js.analysis.cache.ModelCache`
requires.
"""

PROTOTYPE_OWNERS: dict[str, str] = {
    'str': 'String',
    'list': 'Array',
    'JsBuffer': 'Buffer',
    'dict': 'Object',
    'bool': 'Boolean',
    'int': 'Number',
    'float': 'Number',
    'JsFunctionDeclaration': 'Function',
    'JsFunctionExpression': 'Function',
    'JsArrowFunctionExpression': 'Function',
    'RegExpObject': 'RegExp',
}
"""
The intrinsic whose prototype supplies the methods of each interpreter value type, keyed by type
name so this module needs no import from the interpreter that depends on it. A method call on a
literal receiver names no global at the call site, so trusting it means asking whether *this*
prototype is intact: `String.prototype.toUpperCase = f` is a write to `String`, and it changes what
`'ab'.toUpperCase()` means even though the expression mentions no identifier at all.

Every type in the interpreter's value domain is named here directly, including
`refinery.lib.scripts.js.values.JsBuffer`, whose methods come from `Buffer.prototype`
rather than the `Array.prototype` its `list` base would suggest. A function value is represented as
its own AST node, so the two function node names appear here as value types rather than as syntax;
both inherit from `Function.prototype`. Lookup is exact rather than a walk up the Python MRO, which
would silently answer `Array` for any future `list` subclass instead of refusing. A type with no
entry is never trusted through this route.
"""

INHERITED_CHAIN_ROOTS = frozenset({'Object'})
"""
The prototypes every value inherits from beyond the one that owns its own methods.
`Object.prototype` roots every chain, so a getter installed there is reached by a plain read on an
array literal and on `Math` alike — which is why reading a property is a strictly stronger
requirement than calling a method.
"""

KEYED_WRITE_ROOTS = (
    PURE_INTRINSIC_ROOTS
    | INHERITED_CHAIN_ROOTS
    | frozenset(PROTOTYPE_OWNERS.values())
)
"""
The global names whose written property keys `IntrinsicWrites.key_written` bounds. A name outside
this set is one the scan records no key for, so answering `False` about it would read an absence of
evidence as evidence of absence; that predicate answers `True` for every key of such a name instead.

The set is the union of the names this module already watches for a reason: the intrinsics whose
methods are trusted, the roots a plain property read walks through, and the owners of the prototypes
that supply each value type's members. A caller asking about a name outside it is asking a question
this scan was not built to answer, and is told so.
"""

ESCAPE_RECORDED_ROOTS = PURE_INTRINSIC_ROOTS | frozenset({'RegExp', 'Date', 'Iterator'})
"""
The global names an escape records as written by name, not only by key: the names a fold trusts
to run code. A fold runs the methods of the pure roots, a fold that decides what a regular
expression answers trusts `RegExp`, so `p(RegExp)` for a `p` that replaces `RegExp.prototype.test`
must withdraw that trust, a fold that decides a comparison of the clock trusts `Date`, which
`Reflect.set(Date, 'now', f)` must withdraw, and a fold that converts an array iterator trusts the
prototype `Iterator` holds, which every such iterator inherits.

`Object` and `Function` are left out on purpose. Real samples hand `Object` to a call this scan
cannot resolve, and recording that escape refuses every fold that trusts `Object.prototype` in
them; the precise answer follows the escaped value to its writes, which this scan does not do.
"""

ESCAPE_WATCHED_ROOTS = KEYED_WRITE_ROOTS | ESCAPE_RECORDED_ROOTS
"""
The global names whose escape the scan looks for: every name it records keys for, and every name
`ESCAPE_RECORDED_ROOTS` records by name.
"""

_KEY_RECORDED_ROOTS = ESCAPE_WATCHED_ROOTS - ESCAPE_RECORDED_ROOTS
"""
The watched names whose escape the scan records by key alone: `IntrinsicWrites.key_written`
answers every key of one handed off, or of one read as a property (`g.Object`) and handed off or
written through, while `IntrinsicWrites.names` still lists it as unwritten.
"""

_WRITING_METHODS = RECEIVER_WRITING_METHODS | ACCESSOR_INSTALL_METHODS
"""
The methods that write the object they are read off: the methods of the built-in prototypes that
store into their receiver, and the accessor installers.
"""

_ARRAY_RECEIVER_WRITING_METHODS = RECEIVER_WRITING_METHODS - RECEIVER_INSTALL_METHODS
"""
The methods that write the object they are read off as an array's methods do: its elements and its
`length`.
"""

_ELEMENTS_AND_LENGTH = KeyKind(frozenset({'length'}), numbers=True)
"""
The keys a method of an array writes on its receiver (`_ARRAY_RECEIVER_WRITING_METHODS`).
"""


def _a_fold_may_trust(name: str, environment: HostEnvironment) -> bool:
    """
    Whether a fold may trust the global *name* as a built-in, and so rely on the program writing
    it nowhere: a name the scan watches (`ESCAPE_WATCHED_ROOTS`), one the global object of a host
    has (`refinery.lib.scripts.js.analysis.environment.HostEnvironment.has_a_global`), or one
    whose `typeof` the host answers
    (`refinery.lib.scripts.js.analysis.environment.typeof_of_global`). A fold trusts a name only
    to run the built-in it names or to read what a host holds under it.
    """
    return (
        name in ESCAPE_WATCHED_ROOTS
        or environment.has_a_global(name)
        or typeof_of_global(name, environment) is not None
    )


def _supplies_an_index(key: str) -> bool:
    """
    Whether writing *key* on an object may make it supply a value under an array index: *key* is
    one (`refinery.lib.scripts.js.numbers.canonical_array_index`), or `__proto__`, which gives it
    a prototype that may hold any.
    """
    return key == '__proto__' or canonical_array_index(key) is not None


_PROTOTYPE_READERS = frozenset({'getPrototypeOf'})

_RECEIVER_RETURNING_METHODS = frozenset({'copyWithin', 'fill', 'reverse', 'sort', 'valueOf'})
"""
The methods a built-in object holds that hand back their receiver, so that what a call of one gives
is the object it was read off: `[].__proto__.valueOf()` gives `Array.prototype`.
"""

_FIRST_ARGUMENT_RETURNING_METHODS = frozenset({
    'assign',
    'defineProperties',
    'defineProperty',
    'freeze',
    'preventExtensions',
    'seal',
    'setPrototypeOf',
})
"""
The methods of `Object` that hand back their first argument, so that what a call of one gives is
what it was handed: `Object.assign(p, {})` gives `p`. Calling `Object` itself hands back an object
it is given.
"""


_INVOKING_METHODS = frozenset({'apply', 'call'})
"""
The methods of a function that call it with the receiver they are handed first.
"""

_APPLYING_METHOD = frozenset({'apply'})
"""
The method of a function that calls it with the arguments a list it is handed holds.
"""


def _handed_back(model: SemanticModel, call: JsCallExpression | JsNewExpression) -> tuple[bool, list[Node | Binding]]:
    """
    Whether *call* is unattributed by itself, as a call of a method that may read a prototype is,
    and otherwise the values it may hand back: the receiver of a method that may hand it back
    (`_RECEIVER_RETURNING_METHODS`), the first argument of a method that may hand that back
    (`_KEYS_HANDING_BACK_THE_FIRST_ARGUMENT`), and the first argument of `Object` called or
    constructed by its global name. Called through `call` or `apply`, the first such method hands
    back the receiver the call is handed first, and through `call`, the second one hands back the
    argument after it. A method that may read a prototype called through either, one that may
    hand back its first argument called through `apply`, which hands the arguments over in a
    list, and a spread at or before the argument a call hands back make the call unattributed by
    itself.
    """
    callee = strip_parens(call.callee)
    handed: list[Node | Binding] = []
    if isinstance(callee, JsMemberExpression):
        if isinstance(call, JsCallExpression):
            if key_may_be(callee, _PROTOTYPE_READERS):
                return True, []
            invoked = strip_parens(callee.object)
            if isinstance(invoked, JsMemberExpression) and key_may_be(callee, _INVOKING_METHODS):
                if key_may_be(invoked, _PROTOTYPE_READERS):
                    return True, []
                if key_may_be(invoked, _RECEIVER_RETURNING_METHODS) and not _hands_on(call, 0, handed):
                    return True, []
                if key_may_be(invoked, _KEYS_HANDING_BACK_THE_FIRST_ARGUMENT) and (
                    key_may_be(callee, _APPLYING_METHOD) or not _hands_on(call, 1, handed)
                ):
                    return True, []
        if key_may_be(callee, _RECEIVER_RETURNING_METHODS) and callee.object is not None:
            handed.append(callee.object)
        if key_may_be(callee, _KEYS_HANDING_BACK_THE_FIRST_ARGUMENT) and not _hands_on(call, 0, handed):
            return True, []
    elif isinstance(callee, JsIdentifier) and callee.name == 'Object' and model.resolve(callee) is None:
        if not _hands_on(call, 0, handed):
            return True, []
    return False, handed


def _hands_on(call: JsCallExpression | JsNewExpression, index: int, handed: list[Node | Binding]) -> bool:
    """
    Add the argument *call* passes at *index* to *handed*, where it passes one, and give whether
    the arguments show what it passes there: a spread at or before *index* hides it.
    """
    arguments = call.arguments
    if any(isinstance(argument, JsSpreadElement) for argument in arguments[:index + 1]):
        return False
    if index < len(arguments):
        handed.append(arguments[index])
    return True


_PROTOTYPE_KEY = frozenset({'prototype'})

_CONSTRUCTOR_KEY = frozenset({'constructor'})

_KEYS_HANDING_BACK_THE_FIRST_ARGUMENT = _FIRST_ARGUMENT_RETURNING_METHODS | _CONSTRUCTOR_KEY
"""
The keys of the methods a call of which may hand back its first argument: those of
`_FIRST_ARGUMENT_RETURNING_METHODS`, and `constructor`, which may be `Object`.
"""


class _BuiltinReach:
    """
    Which values of a program may be a built-in object the scan cannot attribute a write through to
    the root owning it, and whether a write, a call writing its receiver, or a hand-off reaches one:
    the question behind `IntrinsicWrites.followable`.

    The scan attributes a write to the name at the foot of the chain it goes through, or to the
    owner of a literal a spelling at its foot reads a built-in object off (`spelled_owners`), and
    follows that name through the bindings holding it (`_IntrinsicAliases`). A built-in object
    reached without naming its owner is one the scan cannot follow for certain:
    `''.constructor.prototype.x = 1` writes `String.prototype` only while the mechanism its spelling
    goes through is the language's, `var p = [].__proto__; p.x = 1` likewise, and
    `[].__proto__.__proto__.x = 1` writes `Object.prototype` through a chain rooted at `Array`. The
    scan records the key of each such write for no owner as well (`IntrinsicWrites.ownerless`). A
    value is *unattributed* where it may be such an object:

    - a member read whose key may be one a built-in type's chain supplies
      (`refinery.lib.scripts.js.builtins.BUILTIN_MEMBER_NAMES`), which a key without a text may be
      unless what the names and list elements it reads hold say it is none
      (`refinery.lib.scripts.js.analysis.keykinds.member_key_kind`, the key facts the records
      keep): each may hand out a prototype or a function the language installed;
    - `prototype` read off an unattributed value;
    - a call of a method whose key may be `getPrototypeOf` (`refinery.lib.scripts.js.keys.key_may_be`);
    - a call that may hand back an unattributed receiver or first argument (`_handed_back`);
    - a name of a binding that a declarator or an assignment stores an unattributed value into, or
      that a destructuring takes under a key the first arm counts;
    - an operand handed on unchanged by a logical operator, a conditional, a sequence or a plain
      assignment, where the operand is unattributed.

    A fold that collapses a key to a string the first arm does not count takes a value out, and a
    forwarding form it removes is one the search looked through. A fold that writes a method a name
    held into a call by its key, as inlining `var g = Object.getPrototypeOf; g(p)` does, may add
    one: the writes through it are then new writes of the scan, which refute a run that assumed
    the writes it does not follow write nothing (`IntrinsicWrites.records_more_than`).

    Whether a binding may hold an unattributed value is a fact the records of the bindings of the
    model keep (`refinery.lib.scripts.js.analysis.records.BindingRecords.may_hold_unattributed`):
    the search of a value stops at every name, and asks the records about its binding. The check
    serves the part of one unit (`written_part`) and remembers what it found of each value for the
    length of that part, so that the questions about the values of one chain of forwarding forms
    cost one search between them.
    """

    def __init__(self, model: SemanticModel, aliases: _IntrinsicAliases, assumed: KeyAssumptions):
        self.model = model
        self.aliases = aliases
        self.assumed = assumed
        self._answers: dict[Node, bool] = {}

    def unattributed(self, node: Node) -> bool:
        """
        Whether *node* may evaluate to an unattributed value: one of the values it may take its
        value from is unattributed by itself (`unattributed_sources`), or one of the bindings is
        that the records say may hold one. The values are searched with a stack rather than by
        recursion, so a chain of any length costs no depth. Every value searched without finding
        an unattributed one is remembered as having none, and every one on the way from *node* to
        one found is remembered as having one.
        """
        known = self._answers.get(node)
        if known is not None:
            return known
        records = self.aliases.records
        searched: list[Node] = []
        seen: set[Node] = set()
        reached_from: dict[Node, Node] = {}
        pending: list[tuple[Node | Binding, Node | None]] = [(node, None)]
        found: Node | None = None
        while pending and found is None:
            item, origin = pending.pop()
            if isinstance(item, Binding):
                if records.may_hold_unattributed(item):
                    found = origin
                continue
            if item in seen:
                continue
            seen.add(item)
            if origin is not None:
                reached_from[item] = origin
            known = self._answers.get(item)
            if known is False:
                continue
            if known:
                found = item
                continue
            searched.append(item)
            leaf, sources = unattributed_sources(self.model, item, records.key_fact_of)
            if leaf:
                found = item
                continue
            pending.extend((source, item) for source in sources)
        if found is None:
            for item in searched:
                self._answers[item] = False
            return False
        cursor: Node | None = found
        while cursor is not None:
            self._answers[cursor] = True
            cursor = reached_from.get(cursor)
        return True

    def stored_at(self, node: Node) -> KeyKind | None:
        """
        What the keys may be that *node* writes on a built-in object in a way the scan does not
        follow by name, or `None` where it writes none so. A write through an unattributed value
        stores under the key of the member it writes
        (`refinery.lib.scripts.js.analysis.keykinds.member_key_kind`). A call of a method that may
        write its receiver (`refinery.lib.scripts.js.builtins.RECEIVER_WRITING_METHODS`, or a key
        not known), on a value that may be a built-in object, stores elements and `length` where the
        method may be one of an array's, and under its first argument where it may install an
        accessor on its receiver (`_receiver_written`). The scan reads no call as a write, so
        `Array.prototype.push(5)`, which stores an element every array then inherits, counts here
        although it names its owner.
        """
        stored: KeyKind | None = None
        fact_of = self.aliases.records.key_fact_of
        for member in _written_members(_write_target(node)):
            if member.object is not None and self.unattributed(member.object):
                stored = (stored or NO_KEY).united(member_key_kind(self.model, member, fact_of))
        if isinstance(node, (JsCallExpression, JsTaggedTemplateExpression)):
            callee = strip_parens(node.callee if isinstance(node, JsCallExpression) else node.tag)
            if isinstance(callee, JsMemberExpression) and callee.object is not None:
                if key_may_be(callee, RECEIVER_WRITING_METHODS) and self._may_be_a_builtin(callee.object):
                    stored = (stored or NO_KEY).united(self._receiver_written(node, callee))
        return stored

    def _receiver_written(self, call: JsCallExpression | JsTaggedTemplateExpression, callee: JsMemberExpression) -> KeyKind:
        """
        The keys the method *callee* reads off its receiver may store there when *call* calls it,
        or a tagged template does: the indices and `length` for a method of an array that writes
        its receiver (`stored_at`), and the key of the first argument for an accessor installer
        (`refinery.lib.scripts.js.model.RECEIVER_INSTALL_METHODS`), which for a tagged template is
        the array of its strings. An installer handed a second argument that cannot be a function
        throws and installs nothing (`refinery.lib.scripts.js.keys.may_be_callable`).
        """
        fact_of = self.aliases.records.key_fact_of
        method = member_key_kind(self.model, callee, fact_of)
        written = NO_KEY
        if method.may_be(_ARRAY_RECEIVER_WRITING_METHODS):
            written = _ELEMENTS_AND_LENGTH
        if method.may_be(RECEIVER_INSTALL_METHODS):
            if isinstance(call, JsTaggedTemplateExpression):
                return ANY_KEY
            if not may_be_callable(call_argument(call, 1)):
                return written
            first = call.arguments[0] if call.arguments else None
            if isinstance(first, JsSpreadElement):
                return ANY_KEY
            written = written.united(expression_key_kind(self.model, first, fact_of))
        return written

    def hands_off(self, node: Node) -> bool:
        """
        Whether *node* is an unattributed value and hands it off, to code that may write anything
        through it. A name an assignment stores into hands no value anywhere, and neither does a
        member a plain `=` stores into, whose value the store does not read: `c[k] = v` writes
        through `c` alone, which `stored_at` asks; what a logical assignment evaluates to, which may
        be the target's old value, is asked of the assignment.
        """
        if isinstance(node, JsIdentifier) and reference_role(node) is not Role.READ:
            return False
        if isinstance(node, JsMemberExpression) and is_simple_assignment_target(node):
            return False
        return self.unattributed(node) and self._handed_off(node)

    def _may_be_a_builtin(self, node: Node) -> bool:
        """
        Whether *node* may evaluate to a built-in object: an unattributed value, or a value rooted
        at a name the scan watches (`ESCAPE_WATCHED_ROOTS`), as `Array.prototype` is rooted at
        `Array` and `[].__proto__.p` at `Array` too (`spelled_owners`).
        """
        if self.unattributed(node):
            return True
        return bool(self.aliases.names_at(node, self.assumed) & ESCAPE_WATCHED_ROOTS)

    def _handed_off(self, node: Node) -> bool:
        """
        Whether the unattributed value at *node*, carried outward through the forms that hand it on,
        reaches a position `_hands_over` reads as handing it over, or is stored into anything but a
        name, whose binding the search follows instead. A read off it hands over nothing: what the
        read yields is a value of its own, which this asks about where it stands.
        """
        cursor = node
        while True:
            parent = cursor.parent
            if parent is None or isinstance(parent, JsExpressionStatement):
                return False
            if isinstance(parent, JsMemberExpression) and parent.object is cursor:
                return False
            if isinstance(parent, JsConditionalExpression) and parent.test is cursor:
                return False
            if not isinstance(parent, _VALUE_FORWARDING_NODES):
                break
            cursor = parent
        target = _rebinding_target(cursor)
        if target is not None:
            return not isinstance(strip_parens(target), JsIdentifier)
        return _hands_over(self.model, self.aliases, cursor, 0)


def _destructured_under_a_builtin_key(target: Node) -> bool:
    """
    Whether the destructuring that stores into *target* reads, on its way there, a key a built-in
    type's chain may supply (`refinery.lib.scripts.js.builtins.BUILTIN_MEMBER_NAMES`) or a key not
    known. Each of `({constructor: S} = '')`, `var {constructor: S = 0} = ''` and
    `var {constructor: {prototype: P}} = ''` stores a built-in object without spelling its owner.
    The way from *target* to the pattern is the climb
    `refinery.lib.scripts.js.analysis.model.is_member_write_target` takes, through defaults and
    nested patterns, so every property it passes is one the destructuring reads.
    """
    _, outermost = _governing_target(target)
    cursor = target
    while cursor is not outermost and cursor.parent is not None:
        cursor = cursor.parent
        if isinstance(cursor, JsProperty) and key_may_be(cursor, BUILTIN_MEMBER_NAMES):
            return True
    return False


def _constructs_through_an_unread_key(model: SemanticModel, node: Node) -> bool:
    """
    Whether, under the model that suspects code it cannot read, *node* calls or constructs through a
    `constructor` read or a key not known. The reflection check counts no such read that is invoked
    in place (`test_unfixed_defects.TestCodeRunThroughAConstructorReadInPlaceIsAReflectionSurface`),
    so a string of code `[].constructor.constructor(s)()` runs is one nothing else accounts for.
    """
    if model.trust_eval or not isinstance(node, (JsCallExpression, JsNewExpression)):
        return False
    callee = strip_parens(node.callee)
    return isinstance(callee, JsMemberExpression) and key_may_be(callee, _CONSTRUCTOR_KEY)


@dataclass(frozen=True, eq=False)
class IntrinsicWrites:
    """
    What one scan of a program says about the globals it writes: *names*, the set a caller asks
    about a whole name with, and *keys*, the properties each of the watched names was written at —
    or `None` for a name whose written keys this scan cannot bound. *aliases* is the relation the
    scan resolved write targets through, kept for `follows_only_through_bindings`. *ownerless* is
    what the keys may be (`refinery.lib.scripts.js.keys.KeyKind`) that the program writes, deletes
    or installs a descriptor for through a value that may be a built-in object no name leads to
    (`_BuiltinReach.stored_at`), wherever the scan can bound them:
    `[].__proto__.__proto__.constructor = C` writes `constructor` on `Object.prototype` through a
    chain rooted at `Array`, `var o = {}; o.__proto__.x = 1` writes `x` through no root at all, and
    `[][k].push(1)` writes an index and `length`; *ownerless_unbounded* says whether such a write
    stores under a key the scan cannot bound, as `a[i][j] = v` does for an `i` that may hold
    anything, after which any key may be written on any built-in. *followable* says whether the
    scan follows every write the program makes on a built-in object, by name or by the keys
    *ownerless* bounds: no write stores under a key the scan cannot bound, no value that may be a
    built-in object no name leads to is handed off, no watched name is handed off, nor read as a
    property and handed off or written through, where the scan records the escape by key alone
    (`_KEY_RECORDED_ROOTS`), and, under the model that suspects code it cannot read, no call runs
    through a key the reflection check leaves uncounted (`_constructs_through_an_unread_key`). A
    fold that reads a built-in's chain or converts an object without spelling its owner asks it on
    top of the questions about the keys it reads.

    The three are produced together because they are read off the same nodes and must not
    disagree: a name recorded in one for a reason the other cannot express is a name one caller
    refuses and the other clears. Where a write cannot be pinned to a key, *keys* records the name
    unbounded rather than omitting it, so `keys` never reports less about a name than `names` does.

    A scan a cache serves from the state it keeps across edits carries that state (*state*,
    `refinery.lib.scripts.js.analysis.writescan.ScanState`), which the analyses kept over the scan
    are bound to.
    """
    names: frozenset[str]
    keys: dict[str, frozenset[str] | None]
    aliases: _IntrinsicAliases
    followable: bool
    ownerless: KeyKind
    ownerless_unbounded: bool
    state: ScanState | None = None

    @read_path(ReadKind.WRITTEN, subject='name')
    def key_written(self, name: str, key: str) -> bool:
        """
        Whether the program may write the property *key* on a built-in object of the global
        *name*: on a chain rooted at it, `Object.prototype.constructor = C`,
        `delete Object.getPrototypeOf`, or a descriptor installed for that key, or through a value
        that may be any built-in object, under a key the scan bounds (`ownerless`). A name whose
        written keys cannot be bounded answers `True` for every key, and so does a name outside
        `KEYED_WRITE_ROOTS`, which the scan records nothing about at all. A write through such a
        value under a key the scan cannot bound (`ownerless_unbounded`) is no part of the answer: it
        leaves the scan not following every write (`followable`), which a fold asks apart. See
        `refinery.lib.scripts.js.analysis.effects.EffectModel.global_key_written` for why the
        question is asked of a name rather than of a receiver.
        """
        if name not in KEYED_WRITE_ROOTS or self.ownerless.may_be(frozenset({key})):
            return True
        keys = self.keys.get(name, frozenset())
        return keys is None or key in keys

    @read_path(ReadKind.WRITTEN, subject='name')
    def written_for_no_owner(self, name: str, key: str) -> bool:
        """
        Whether a write through a value no name leads to may store *key* on a built-in object of
        the global *name*, one the scan records keys for, under a key the scan bounds
        (`ownerless`): the part of `key_written` no write by name answers.
        """
        return name in KEYED_WRITE_ROOTS and self.ownerless.may_be(frozenset({key}))

    @read_path(ReadKind.WRITTEN, subject='name')
    def index_may_be_supplied(self, name: str) -> bool:
        """
        Whether a built-in object of the global *name* may supply a value under an array index, as
        `key_written` answers for any one key: a key written on it, or one written through a value
        no name leads to (`ownerless`), is or may be a canonical index or `__proto__`, which
        replaces the prototype behind it, or its keys are unbounded.
        """
        if name not in KEYED_WRITE_ROOTS:
            return True
        ownerless = self.ownerless
        if ownerless.numbers or ownerless.numeric_led or any(map(_supplies_an_index, ownerless.texts)):
            return True
        keys = self.keys.get(name, frozenset())
        return keys is None or any(map(_supplies_an_index, keys))

    @property
    def binding_records(self) -> BindingRecords:
        """
        The records of the bindings of the model the scan read
        (`refinery.lib.scripts.js.analysis.records.BindingRecords`), which a reader of the scan
        asks of the model as the scan did.
        """
        return self.aliases.records

    def follows_only_through_bindings(self, value: Node) -> bool:
        """
        Whether a write through what *value* evaluates to is one this scan or the semantic model it
        read records where the value is spelled or a binding holds it, and never through a property
        holding it. The scan follows a value through the bindings that hold it and trusts `Object`,
        `Function`, `Boolean` and `Buffer` when they escape (`ESCAPE_RECORDED_ROOTS`), and the
        semantic model finds a write to a global through a name holding the global object, not
        through a property holding it. Stored in a property, `scope.P = Object.prototype` lets
        `scope.P.p = 1` write `Object.prototype` unrecorded; stored in a binding,
        `var P = Object.prototype` makes `P.p = 1` a recorded write.

        A value may carry what any of its `denoting_leaves` evaluates to. It qualifies where the
        scan resolves one of them to a root the scan watches (`_IntrinsicAliases.names_at`, which
        records in the model what it assumed of a key it could not read), and where one of them may
        be the global object or the model was not built over it and so cannot say. The foot of a
        member chain is no value the chain evaluates to: it qualifies through the root it names, as
        `Object` does for `Object.prototype`, and never as the global object, since what
        `window.document` evaluates to is a property of that object.
        """
        model = self.aliases.model
        if self.aliases.names_at(value, model.assumed_keys) & ESCAPE_WATCHED_ROOTS:
            return True
        for leaf in denoting_leaves(value):
            if not model.knows(leaf):
                return True
            if enclosing_member_access(leaf) is None and model.may_be_the_global_object(leaf):
                return True
        return False

    def records_a_read(self, node: Node, names: frozenset[str]) -> bool:
        """
        Whether the scan records the watched *names* read at *node*: what *node* evaluates to is
        written through or escapes (`_records_a_watched_read`), the test the scan applies to a
        property read naming one of them.
        """
        return _records_a_watched_read(self.aliases.model, self.aliases, node, names)

    def denotes_a_watched_root(self, binding: Binding) -> bool:
        """
        Whether a value *binding* may hold denotes a root the scan watches, so that a write through
        a name resolving to the binding is one the scan attributes to that root.
        """
        return bool(self.aliases.names_of(binding) & ESCAPE_WATCHED_ROOTS)

    def roots_unwritten(self, owner: str, roots: frozenset[str]) -> bool:
        """
        Whether the program writes neither *owner* nor any prototype in *roots*. A property read
        resolves against the whole prototype chain rather than one prototype, so each name the chain
        passes through has to answer the same question
        `refinery.lib.scripts.js.analysis.effects.EffectModel.trusted_prototype` asks of the owner
        alone.
        """
        return not any(self.name_written(name) for name in (owner, *roots))

    @read_path(ReadKind.WRITTEN, subject='name')
    def name_written(self, name: str) -> bool:
        """
        Whether the scan finds the global *name* written: bound by the program, assigned, or written
        on (`IntrinsicWrites.names`).
        """
        return name in self.names

    def chain_roots_unwritten(self, value_type: type) -> bool:
        """
        Whether the program writes no prototype a plain property read on a value of *value_type*
        consults, so such a read can run no accessor the program installed there. See
        `refinery.lib.scripts.js.analysis.effects.EffectModel.chain_roots_unwritten` for what the
        answer leaves out and who may ask it.
        """
        owner = PROTOTYPE_OWNERS.get(value_type.__name__)
        if owner is None:
            return False
        return self.roots_unwritten(owner, INHERITED_CHAIN_ROOTS)

    def records_more_than(self, other: WrittenRecord) -> bool:
        """
        Whether this scan records a written name a fold may trust as a built-in
        (`_a_fold_may_trust`), a key written on a name, a name whose written keys it cannot bound,
        or a key written through a value no name leads to (`ownerless`), that the record *other* of
        another scan does not record. A name no fold trusts is one no fold relied on being
        unwritten: `global._H = h`, which decoding a string reveals, writes a name nothing asks.
        """
        environment = self.aliases.model.environment
        if any(_a_fold_may_trust(name, environment) for name in self.names - other.names):
            return True
        for name, keys in self.keys.items():
            known = other.keys.get(name, frozenset())
            if known is None:
                continue
            if keys is None or keys - known:
                return True
        return not self.ownerless.within(other.ownerless)


class WrittenRecord(NamedTuple):
    """
    What `IntrinsicWrites.records_more_than` compares of a scan: its written names and keys, and
    the keys it bounds of the writes through a value no name leads to, plain values that outlive
    the tree the scan read.
    """
    names: frozenset[str]
    keys: dict[str, frozenset[str] | None]
    ownerless: KeyKind


class SpeculationState(enum.Enum):
    """
    Where a `WriteSpeculation` stands.
    """
    ASSUMING = 'assuming'
    DISCHARGED = 'discharged'
    REFUTED = 'refuted'


class SpeculationRefuted(Exception):
    """
    Raised by `WriteSpeculation.observe` at a build of the scan that records more than the build
    before it, and at every build after that one.
    """


class WriteSpeculation:
    """
    The record of a run that assumes every write on a built-in object the scan does not follow
    (`IntrinsicWrites.followable`) writes nothing. While it assumes, `observe` presents each build
    of the scan as following every write and compares it with the build before it: one that
    records more (`IntrinsicWrites.records_more_than`) refutes the assumption. A build that follows
    every write and records no more discharges it, and every later build is presented as it is.

    A run that ends discharged may keep its result. Each fold it made before the discharge read the
    record of some build, its keys, the keys written through no name (`IntrinsicWrites.ownerless`)
    and those of its names a fold may trust as a built-in (`_a_fold_may_trust`), the only names a
    fold relies on being unwritten: it runs the built-in a name names or reads what a host holds
    under it. No build records more of these than the one before, so that part of the record of
    the discharging build, R, is part of every earlier one. Take an execution and the first write a
    fold relied on being absent, if one happens: up to that moment every fold's premise held, so
    the discharged tree behaves alike up to it and makes the same write. That tree has no write the
    scan does not follow by name or by a key it bounds, so the write is in R, and so in every
    earlier record: no fold relied on its absence. So no such write happens. Code a splice brings
    in after the discharge is read by the scan as it is, as in any run.
    """

    def __init__(self):
        self.state = SpeculationState.ASSUMING
        self._record: WrittenRecord | None = None

    @property
    def assuming(self) -> bool:
        return self.state is SpeculationState.ASSUMING

    @property
    def discharged(self) -> bool:
        return self.state is SpeculationState.DISCHARGED

    def saved(self) -> tuple[SpeculationState, WrittenRecord | None]:
        """
        What the speculation holds now, its state and the record of the last build it observed,
        which `restore` puts back.
        """
        return self.state, self._record

    def restore(self, saved: tuple[SpeculationState, WrittenRecord | None]) -> None:
        """
        Hold again what *saved*, an answer of `saved`, holds.
        """
        self.state, self._record = saved

    def observe(self, writes: IntrinsicWrites) -> IntrinsicWrites:
        """
        The build *writes* of the scan as the run reads it: presented as following every write,
        and as writing through no name under no key it cannot bound
        (`IntrinsicWrites.ownerless_unbounded`), while the assumption holds, and as it is once the
        assumption is discharged. Raises
        `SpeculationRefuted` where *writes* records more than the build before it, and at every
        build once that has happened. The keys written for no owner (`IntrinsicWrites.ownerless`)
        are presented as they are: they are part of the record each fold reads, which no later
        build may exceed.
        """
        if self.state is SpeculationState.DISCHARGED:
            return writes
        if self.state is SpeculationState.REFUTED or (
            self._record is not None and writes.records_more_than(self._record)
        ):
            self.state = SpeculationState.REFUTED
            raise SpeculationRefuted
        self._record = WrittenRecord(writes.names, writes.keys, writes.ownerless)
        if writes.followable:
            self.state = SpeculationState.DISCHARGED
            return writes
        return replace(writes, followable=True, ownerless_unbounded=False)


class UnfollowedWriteRefusals:
    """
    The record one deobfuscation run keeps of whether a question was answered no because the scan
    does not follow every write on a built-in object (`IntrinsicWrites.followable`), on any tree of
    the run. Only such an answer can refuse a fold, so a run whose last tree is not followed runs
    again under a `WriteSpeculation` only where one was given.
    """

    def __init__(self):
        self.refused = False

    def note(self) -> None:
        """
        Record that a question was answered no because the scan does not follow every write.
        """
        self.refused = True


def build_intrinsic_writes(model: SemanticModel, records: BindingRecords | None = None) -> IntrinsicWrites:
    """
    The set of global names the program does anything with beyond reading them, and the property
    keys it writes on each of the names whose keys are watched.

    A name belongs to the first for binding it in any scope, assigning to it, writing or updating or
    deleting a property anywhere along a chain rooted at it (`Object.prototype.x = 1`,
    `Math.PI++`), installing a descriptor on it with `Object.defineProperty`, or handing it to
    code whose writes this analysis cannot enumerate.

    This is the per-name counterpart of
    `refinery.lib.scripts.js.analysis.summaries.intrinsics_pristine`, which answers the same
    question for a fixed root set but collapses it to one program-wide flag. Keeping the answer per
    name is what lets a program that patches `Object.prototype` still have its `Math.floor` calls
    folded; the flag cannot express that, because one disturbed root disables every other one.

    Bindings cover every *assignment* form too, so no separate scan of write-role identifiers is
    needed: a bare `Math = 1` introduces an implicit-global binding for `Math`, as do the
    destructuring and `for`-target forms. Only property writes, deletes, and descriptor installs —
    which leave the name itself a plain read — need the explicit branches below.

    A write target names the intrinsic it patches only when the program spells it out.
    `var m = Math; m.floor = f` patches `Math` while mentioning it nowhere in the assignment, so the
    chain root is resolved through the values its binding may hold rather than taken as the name it
    is spelled with. A chain rooted in a literal is attributed to the owner of the built-in object
    it reaches there (`spelled_owners`): `[].__proto__.x = 1` writes `Array` as
    `Array.prototype.x = 1` does.

    A write need not be *anywhere* in the program for a name to belong here. Handing an intrinsic to
    code whose writes this analysis cannot enumerate — `patch(Math)` for a `patch` it cannot resolve
    — leaves the name looking untouched while its properties are replaced, so an intrinsic that
    escapes is recorded as written. `_value_escapes` decides which uses hand the value over.

    The keyed answer is the same scan read for the property a write names rather than only for the
    name it is rooted at, and it exists because the per-name question is too coarse for a caller
    that cares which property was replaced — a file patching `Object.prototype.z` has written
    `Object`, and refusing everything about `Object` on that basis refuses the very files the
    question is asked about.

    Only the *final* key of a chain is recorded, which is the one a write replaces:
    `Object.prototype.z = 9` replaces `z` and leaves `prototype` and `constructor` alone, so
    recording the keys it passes through would report a file as having patched the mechanism a
    caller is asking about when it did nothing of the kind. Every other route by which a name's
    properties can change — a binding that shadows it, a value that escapes, a computed key, a
    descriptor read from a value this analysis cannot read — bounds no key at all and is recorded
    as unbounded.

    The scan is the union of what the code of each unit of the program writes
    (`written_part`), and of the names its scopes bind (`bound_names`). It reads the names a binding
    may hold off *records*, the records of the bindings of the model, which a scan built without
    them builds on the spot (`refinery.lib.scripts.js.analysis.records.build_records`).
    """
    aliases = _IntrinsicAliases(model, _records_of(model, records))
    parts = _parts_of(model, aliases)
    record_assumptions(model, parts.values())
    return composed_writes(model, parts.values(), aliases)


def written_parts(model: SemanticModel, records: BindingRecords | None = None) -> dict[Node, WrittenPart]:
    """
    What the code of every unit of *model* writes (`WrittenPart`): the parts
    `build_intrinsic_writes` composes. The keys they assumed are not recorded in the model
    (`record_assumptions`).
    """
    return _parts_of(model, _IntrinsicAliases(model, _records_of(model, records)))


def record_assumptions(model: SemanticModel, parts: Iterable[WrittenPart]) -> None:
    """
    Record in the key assumptions of *model* what each of *parts* assumed of a key it could not
    read, so that a fold spelling such a key renews the model and the scan served with it
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.assumed_keys`).
    """
    record = model.assumed_keys
    for part in parts:
        record.take(part.assumed)


def _records_of(model: SemanticModel, records: BindingRecords | None) -> BindingRecords:
    if records is None:
        from refinery.lib.scripts.js.analysis.records import BindingRecords, build_records
        records = BindingRecords(build_records(model))
    return records


def _parts_of(model: SemanticModel, aliases: _IntrinsicAliases) -> dict[Node, WrittenPart]:
    return {unit: written_part(model, aliases, piece) for unit, piece in model.pieces.items()}


def bound_names(model: SemanticModel) -> Iterator[str]:
    """
    The name of every binding of *model*, once for each binding: a name a scope binds is one the
    program does something with beyond reading it.
    """
    pending = [model.root_scope]
    while pending:
        scope = pending.pop()
        yield from scope.bindings
        pending.extend(scope.children)


def composed_writes(model: SemanticModel, parts: Iterable[WrittenPart], aliases: _IntrinsicAliases) -> IntrinsicWrites:
    """
    The scan of *model* whose parts are *parts*, read through the relation *aliases*: the names its
    scopes bind, whose keys a watched one of them leaves unbounded, and the union of the names, of
    the keys of each name, of the keys written for no owner, whether a part writes for no owner
    under a key it cannot bound, and whether every part follows every write it makes.
    """
    names: set[str] = set(bound_names(model))
    keys: dict[str, set[str] | None] = {name: None for name in names & KEYED_WRITE_ROOTS}
    followable = True
    ownerless = NO_KEY
    ownerless_unbounded = False
    for part in parts:
        names.update(part.names)
        followable = followable and part.followable
        ownerless = ownerless.united(part.ownerless)
        ownerless_unbounded = ownerless_unbounded or part.ownerless_unbounded
        for name, written in part.keys.items():
            if written is None:
                keys[name] = None
            elif (known := keys.setdefault(name, set())) is not None:
                known.update(written)
    return IntrinsicWrites(
        frozenset(names),
        {name: None if written is None else frozenset(written) for name, written in keys.items()},
        aliases,
        followable,
        ownerless,
        ownerless_unbounded,
    )


class WrittenPart(NamedTuple):
    """
    What the code of one unit contributes to the write scan of its program
    (`build_intrinsic_writes`): the names it writes, the keys it writes on each watched name, or
    `None` for a name whose keys it cannot bound, whether the scan follows every write it makes on
    a built-in object, what the keys may be it writes through a value that may be a built-in object
    no name leads to (`IntrinsicWrites.ownerless`) and whether it writes so under a key it cannot
    bound (`IntrinsicWrites.ownerless_unbounded`), and what its computation read outside the unit
    (`refinery.lib.scripts.js.analysis.reads.ReadNotes`), or `None` where it read nothing beyond the
    built-in names of the bindings the code of the unit references and whether they may hold a
    built-in object no name leads to. It also holds what it assumed of each key among its nodes it
    could not read, as the key and the names it is none of
    (`refinery.lib.scripts.js.keys.KeyAssumptions.items`); the model records them where the part
    is served (`record_assumptions`). The parts of the units that write nothing, follow every
    write and read and assumed nothing are one part (`_UNWRITTEN`).
    """
    names: frozenset[str]
    keys: Mapping[str, frozenset[str] | None]
    followable: bool
    ownerless: KeyKind
    ownerless_unbounded: bool
    notes: ReadNotes | None
    assumed: tuple[tuple[Node, frozenset[str] | None], ...]


_NO_NAMES: frozenset[str] = frozenset()

_NO_KEYS: Mapping[str, frozenset[str] | None] = MappingProxyType({})

_UNWRITTEN = WrittenPart(_NO_NAMES, _NO_KEYS, True, NO_KEY, False, None, ())

INDEXED_KINDS = frozenset({ReadKind.NAMES, ReadKind.UNATTRIBUTED, ReadKind.KEYS})
"""
The kinds of read of a binding the code of a unit references that a part of the write scan leaves
out of its notes (`written_part`): the index the model keeps of the bindings each unit references
finds the parts that read them (`refinery.lib.scripts.js.analysis.reach.reached`).
"""


def written_part(
    model: SemanticModel,
    aliases: _IntrinsicAliases,
    piece: Piece,
) -> WrittenPart:
    """
    What the code of the unit of *piece* writes (`WrittenPart`): the writes and hand-offs among its
    nodes, read through the relation *aliases* that the whole scan shares, and through a check of
    its own of which values may be a built-in object no name leads to (`_BuiltinReach`). The names
    its scopes bind are no part of it: the scan takes every name a scope binds (`bound_names`). The
    part is computed with notes of what it reads outside the unit
    (`refinery.lib.scripts.js.analysis.reads.computing`), which leave out, before the computation
    ends, what the model keeps for the bindings the code of the unit references: their built-in
    names and whether they may hold a built-in object no name leads to.
    """
    notes = ReadNotes()
    assumed = KeyAssumptions()
    with computing(model, piece.unit, notes, INDEXED_KINDS):
        part = _written_part(model, aliases, _BuiltinReach(model, aliases, assumed), piece, assumed)
        if notes.bindings:
            notes.leave_out(model._bindings_referenced_in(piece.unit), INDEXED_KINDS)
    return part._replace(notes=notes) if notes else part


def _written_part(
    model: SemanticModel,
    aliases: _IntrinsicAliases,
    reach: _BuiltinReach,
    piece: Piece,
    assumed: KeyAssumptions,
) -> WrittenPart:
    nodes = [node for node in piece.walk if not isinstance(node, Region)]
    names: set[str] = set()
    keys: dict[str, set[str] | None] = {}

    def record_keys(found: frozenset[str], key: str | None) -> None:
        for name in found & KEYED_WRITE_ROOTS:
            if key is None:
                keys[name] = None
                continue
            known = keys.setdefault(name, set())
            if known is not None:
                known.add(key)

    def record(found: frozenset[str], key: str | None) -> None:
        names.update(found)
        record_keys(found, key)

    followable = True
    ownerless = NO_KEY
    ownerless_unbounded = False

    def record_escape(watched: frozenset[str]) -> None:
        nonlocal followable
        record_keys(watched, None)
        names.update(watched & ESCAPE_RECORDED_ROOTS)
        if watched & _KEY_RECORDED_ROOTS:
            followable = False

    def record_ownerless(stored: KeyKind) -> None:
        nonlocal followable, ownerless, ownerless_unbounded
        if stored.anything:
            followable = False
            ownerless_unbounded = True
        else:
            ownerless = ownerless.united(stored)

    for node in nodes:
        stored = reach.stored_at(node)
        if stored is not None:
            record_ownerless(stored)
        if followable and (reach.hands_off(node) or _constructs_through_an_unread_key(model, node)):
            followable = False
        if isinstance(node, JsIdentifier):
            if not _names_a_member_property(node) and reference_role(node) is Role.READ:
                watched = aliases.names_denoted_by(node) & ESCAPE_WATCHED_ROOTS
                if watched and _value_escapes(model, aliases, node, watched):
                    record_escape(watched)
            continue
        if not isinstance(node, (JsMemberExpression, JsCallExpression)):
            for member in _written_members(_write_target(node)):
                key = key_text(member)
                spelled = spelled_owners(_innermost_member(member), assumed)
                record(aliases.names_at(_member_chain_foot(member), assumed) | spelled, key)
                written_global = model.may_name_a_global(member, assumed)
                if written_global is not None:
                    record(frozenset({written_global}), None)
            continue
        if watched := spelled_owners(node, assumed) & ESCAPE_WATCHED_ROOTS:
            if _value_escapes(model, aliases, node, watched):
                record_escape(watched)
        if isinstance(node, JsMemberExpression):
            if not key_may_be(node, ESCAPE_WATCHED_ROOTS):
                continue
            key = key_text(node)
            watched = ESCAPE_WATCHED_ROOTS if key is None else frozenset({key})
            if (
                _records_a_watched_read(model, aliases, node, watched)
                and key_is(node, ESCAPE_WATCHED_ROOTS, assumed)
            ):
                record_escape(watched)
            continue
        if isinstance(node, JsCallExpression):
            for install in accessor_installs(node):
                installed = ANY_KEY if install.key is None else KeyKind(frozenset({install.key}))
                if install.target is None:
                    record_ownerless(installed)
                    continue
                record(aliases.names_at(install.target, assumed), install.key)
                if reach.unattributed(install.target):
                    record_ownerless(installed)
                if install.key is not None and model.may_be_the_global_object(install.target):
                    record(frozenset({install.key}), None)
    held = assumed.items()
    if not names and not keys and followable and ownerless == NO_KEY and not ownerless_unbounded and not held:
        return _UNWRITTEN
    return WrittenPart(
        frozenset(names) if names else _NO_NAMES,
        {name: None if written is None else frozenset(written) for name, written in keys.items()} if keys else _NO_KEYS,
        followable,
        ownerless,
        ownerless_unbounded,
        None,
        held,
    )


def _records_a_watched_read(
    model: SemanticModel,
    aliases: _IntrinsicAliases,
    node: Node,
    names: frozenset[str],
) -> bool:
    """
    Whether what *node* evaluates to, which may be one of the watched *names*, is written through
    (`_written_through`) or escapes (`_value_escapes`).
    """
    return _written_through(node) or _value_escapes(model, aliases, node, names)


def _written_members(target: Node | None) -> Iterator[JsMemberExpression]:
    """
    Every member access a write to *target* may store through. A plain member target is that one
    access; a pattern holds one per position it assigns into, which `[Object.prototype.z] = [9]` and
    `({k: Object.prototype.z} = o)` both write a property through while naming no member target at
    the top. A pattern is read by walking it, so a member standing in a computed key inside one is
    yielded too — which over-reports a write and is the direction this whole scan fails in. The walk
    stops at the units nested in the pattern (`MODEL_UNITS`), such as a function given as a default
    value: the assignment does not run their code, and the scan reads the writes they make where
    they stand.
    """
    cursor = strip_parens(target)
    if isinstance(cursor, JsMemberExpression):
        yield cursor
    elif cursor is not None and not isinstance(cursor, JsIdentifier):
        pending: list[Node] = [cursor]
        while pending:
            node = pending.pop()
            if isinstance(node, JsMemberExpression):
                yield node
            pending.extend(child for child in node.children() if not MODEL_UNITS.is_unit(child))


def _value_escapes(
    model: SemanticModel,
    aliases: _IntrinsicAliases,
    node: Node,
    names: frozenset[str],
    depth: int = 0,
) -> bool:
    """
    Whether the value read at *node* — which may denote the intrinsics *names* — reaches code that
    could write a property on it without this analysis seeing the write. A property read names its
    value at the member access, so a caller asks about `g.String` there, not at the name `String`.

    The question is deliberately inverted. Tracking where an intrinsic *flows to* would need a
    binder from each argument to its parameter, and that binder reaches none of the routes an
    obfuscator actually uses: a callback that receives the value, a function that returns it,
    `arguments`, spread, rest, or a method on an object literal. Asking instead whether the value
    leaves a position whose effect is *known* covers all of them at once, and fails in the safe
    direction by construction — an unrecognized position counts as an escape, which costs an
    unfolded call rather than a wrong value.

    The positions that hand nothing over, and so must stay free or every fold collapses:

    - a member base, when the key cannot yield the intrinsic's own mutable surface
      (`Math.floor(1.7)`)
    - a callee of a call or of `new`, which consumes it (`parseInt(x)`, `new RegExp(p)`)
    - an operator operand, which reads a value without capturing the object (`typeof Math`), except
      the left of `instanceof`, which is handed to the right operand's `Symbol.hasInstance` method
    - a hole of an untagged template; a tagged template hands its holes to the tag as arguments
    - the test of a branch or a loop, which converts it to a boolean and calls nothing on an object
      (`if (String.prototype)`)
    - a rebinding whose target the alias analysis still resolves to the same names (`var m = Math`)
    - a return of a function whose every call the text shows, where the value at none of those
      calls escapes and none is written through (`_returned_value_escapes`)

    That last arm is what makes one predicate serve both this scan and the parameter-escape question
    inside `_callee_is_write_free`, rather than two walks differing by a flag. A rebinding is safe
    precisely when a later write through the new name is still attributed back, which is a question
    `_IntrinsicAliases` already answers: `var m = Math` is spared because `m` denotes `Math`, while
    `save = o` inside a callee is not, because a parameter denotes nothing and the attribution chain
    dies there. The *names* being non-empty is therefore load-bearing — an empty set is a subset of
    everything, and would spare the very case the arm exists to catch.
    """
    value = _forwarded_value(node)
    if value is None:
        return False
    target = _rebinding_target(value)
    if target is not None:
        return not (names and names <= _names_bound_to(model, aliases, target))
    parent = value.parent
    if (
        isinstance(parent, JsReturnStatement)
        or isinstance(parent, JsArrowFunctionExpression) and parent.body is value
    ):
        return _returned_value_escapes(model, aliases, value, names, depth)
    return _hands_over(model, aliases, value, depth)


def _rebinding_target(value: Node) -> Node | None:
    """
    The target *value* is stored into, where it is the initializer of a declarator or the right
    side of an assignment, or `None` where it stands anywhere else.
    """
    parent = value.parent
    if isinstance(parent, JsVariableDeclarator) and parent.init is value:
        return parent.id
    if isinstance(parent, JsAssignmentExpression) and parent.right is value:
        return parent.left
    return None


def _hands_over(model: SemanticModel, aliases: _IntrinsicAliases, value: Node, depth: int) -> bool:
    """
    Whether the position *value* stands in hands its value to code that could write a property on
    it unseen: every position but those `_value_escapes` lists as handing nothing over, where a
    rebinding (`_rebinding_target`) and a return count as handing it over. Whether either of those
    spares the value depends on the names it may denote, which only `_value_escapes` knows.
    """
    parent = value.parent
    if isinstance(parent, _TESTED_FORMS) and parent.test is value:
        return False
    if isinstance(parent, JsNewExpression) and parent.callee is value:
        return False
    if isinstance(parent, JsCallExpression):
        if parent.callee is value:
            return False
        callee = unambiguous_callee(model, parent)
        return not _callee_is_write_free(model, aliases, callee, depth + 1)
    if isinstance(parent, JsBinaryExpression) and parent.operator == 'instanceof':
        return parent.left is value
    if isinstance(parent, JsTemplateLiteral):
        return isinstance(parent.parent, JsTaggedTemplateExpression)
    if isinstance(parent, (JsUnaryExpression, JsBinaryExpression)):
        return False
    return True


@read_path(ReadKind.CALLS)
def _returned_value_escapes(
    model: SemanticModel,
    aliases: _IntrinsicAliases,
    value: Node,
    names: frozenset[str],
    depth: int,
) -> bool:
    """
    Whether *value*, returned by the function whose code holds it
    (`refinery.lib.scripts.js.analysis.units.MODEL_UNITS`), escapes where that function returns it:
    every call and construction of the function is shown
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.shown_calls`), the value escapes at none
    of them, and none is the foot of a member chain written through or installed on
    (`_written_through`), a write the scan attributes to the name at the foot of a chain and so
    never to a call. A generator or an async function hands its value to an object, which escapes,
    and so does a value returned in code no function holds, such as a static block of a class,
    where nothing returns it.
    """
    function = covering_unit(MODEL_UNITS, value)
    if not isinstance(function, FUNCTION_NODES) or depth > _CALLEE_DEPTH_LIMIT or function.is_async:
        return True
    if isinstance(function, (JsFunctionDeclaration, JsFunctionExpression)) and function.generator:
        return True
    calls = model.shown_calls(function)
    if calls is None:
        return True
    return any(
        _written_through(call) or _value_escapes(model, aliases, call, names, depth + 1)
        for call in calls
    )


def _written_through(value: Node) -> bool:
    """
    Whether a member chain whose foot is *value*, looking through the forms that forward it, is
    written or deleted somewhere along it, or invokes on what it holds an accessor install or a
    method that writes its receiver (`_invokes_a_write`).
    """
    cursor = value
    while (parent := cursor.parent) is not None:
        if isinstance(parent, JsMemberExpression):
            if parent.object is not cursor:
                return False
            if is_member_write_target(parent) or _invokes_a_write(parent):
                return True
        elif not isinstance(parent, _VALUE_FORWARDING_NODES):
            return False
        cursor = parent
    return False


def _invokes_a_write(member: JsMemberExpression) -> bool:
    """
    Whether *member* is invoked under a key that may be an accessor installer
    (`refinery.lib.scripts.js.model.ACCESSOR_INSTALL_METHODS`) or a method that writes the object
    it is read off (`refinery.lib.scripts.js.builtins.RECEIVER_WRITING_METHODS`):
    `globalThis.Array.prototype.push(5)` stores an element every array then inherits.
    """
    return is_invocation_target(member) and key_may_be(member, _WRITING_METHODS)


def _names_a_member_property(node: JsIdentifier) -> bool:
    """
    Whether *node* is the name a dotted member access reads, whose value is the access itself.
    """
    parent = node.parent
    if not isinstance(parent, JsMemberExpression):
        return False
    return parent.property is node and not parent.computed


def _write_target(node: Node) -> Node | None:
    """
    The target the write at *node* stores through: the left of an assignment, the operand of an
    update or a `delete`, or the head of a `for`-`in` or `for`-`of`; `None` where *node* writes
    nothing.
    """
    if isinstance(node, JsAssignmentExpression):
        return node.left
    if isinstance(node, JsUpdateExpression):
        return node.argument
    if isinstance(node, JsUnaryExpression) and node.operator == 'delete':
        return node.operand
    if isinstance(node, (JsForInStatement, JsForOfStatement)):
        return node.left
    return None


def _forwarded_value(node: Node) -> Node | None:
    """
    The outermost expression still carrying *node*'s value, or `None` when no enclosing form can
    hand that value on. The walk looks through the forms that forward a value unchanged —
    parentheses, the operands of `||`/`&&`/`??`, the branches of a conditional, the last expression
    of a sequence, and a spread — and through a member access only when its key reaches the
    intrinsic's own surface, since `p(Array.prototype)` hands over an object whose properties decide
    what `[1, 2].join()` means while `p(Math.PI)` hands over a number nobody consults.

    Strictly outward through `parent`, the counterpart of `denoting_leaves`, which walks *into*
    an expression.
    """
    cursor: Node = node
    while True:
        parent = cursor.parent
        if parent is None:
            return None
        if isinstance(parent, JsMemberExpression) and parent.object is cursor:
            if not _reaches_intrinsic_surface(parent):
                return None
            cursor = parent
            continue
        if isinstance(parent, JsConditionalExpression) and parent.test is cursor:
            return cursor
        if isinstance(parent, _VALUE_FORWARDING_NODES):
            cursor = parent
            continue
        return cursor


def _reaches_intrinsic_surface(member: JsMemberExpression) -> bool:
    """
    Whether reading *member*'s key off an intrinsic can yield an object sharing that intrinsic's
    mutable surface. A key not known may be any of them, so it counts: a missed reach is a name
    that keeps its trust while the program patches it.
    """
    return key_may_be(member, _SURFACE_KEYS)


def _names_bound_to(
    model: SemanticModel, aliases: _IntrinsicAliases, target: Node | None
) -> frozenset[str]:
    """
    The intrinsic names a value stored into *target* may still be found under, so a rebinding that
    keeps the value reachable by name is not an escape. A destructuring or member target yields
    nothing, since neither leaves a name this analysis resolves writes through.

    Both binding lookups are needed. A declarator id is not a *reference*, so `resolve` finds
    nothing for it and only `refinery.lib.scripts.js.analysis.model.SemanticModel.binding_of`
    answers; an assignment target is a reference and only `resolve` does.
    """
    if not isinstance(target, JsIdentifier):
        return frozenset()
    binding = model.declarator_store_binding(target) or model.resolve(target)
    if binding is None:
        return frozenset({target.name})
    return aliases.names_of(binding)


@read_path(ReadKind.CALLEE, subject='func')
def _callee_is_write_free(
    model: SemanticModel,
    aliases: _IntrinsicAliases,
    func: JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression | None,
    depth: int,
) -> bool:
    """
    Whether a call to *func* provably writes no property reachable from one of its parameters, and
    lets no parameter escape further. This is what keeps the escape rule from refusing every call:
    `log(Math)` for a `log` that only reads `o.PI` hands the intrinsic to code whose writes are
    fully enumerable, so `Math` keeps its trust.

    Fails closed on every way the enumeration could be incomplete — an unresolvable callee, a rest
    or destructured parameter whose contents no name tracks, a reachable `arguments` object, or
    recursion past `_CALLEE_DEPTH_LIMIT`. Each of those means a parameter's value could be written
    through somewhere this scan does not look. The writes are read off the targets as
    `build_intrinsic_writes` reads them (`_written_members`): a pattern, `[p.now] = [f]`, and the
    head of a `for`-`in` or `for`-`of` store through a member as a plain assignment does.

    The parameter-escape question routes back through `_value_escapes` rather than scanning for
    identifiers, so a callee that merely *reads* through its parameter (`return o.PI`) stays
    write-free while one that passes it on (`g(o)`) does not. That reuse also answers the return
    case: a parameter returned goes wherever each call of the callee puts its value, and one a call
    may receive another way escapes, as do `return [o]` and `return { m: o }`.

    The answer depends on *func* and *depth* alone, so one scan decides it once for each pair
    (`_IntrinsicAliases.write_free`): a function that returns its parameter is asked about at each
    of its calls, and deciding it walks every one of them (`_returned_value_escapes`).
    """
    if func is None or depth > _CALLEE_DEPTH_LIMIT:
        return False
    return aliases.write_free.answer((func, depth), lambda notes: _parameters_stay_unwritten(model, aliases, func, depth, notes))


def _parameters_stay_unwritten(
    model: SemanticModel,
    aliases: _IntrinsicAliases,
    func: JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression,
    depth: int,
    notes: ReadNotes,
) -> bool:
    """
    The answer `_callee_is_write_free` gives for *func* at *depth*, decided anew, which walks the
    body of *func* and notes so in *notes*.
    """
    notes.read(func, ReadKind.CALLEE)
    scope = model.parameter_scope(func)
    if scope is None:
        return False
    if not isinstance(func, JsArrowFunctionExpression):
        binding = scope.bindings.get('arguments')
        if binding is not None and (model.references(binding) or model.reflection_can_reach(binding)):
            return False
    names = [param.name for param in func.params if isinstance(param, JsIdentifier)]
    if len(names) != len(func.params):
        return False
    params = frozenset(names)
    if not params:
        return True
    body = getattr(func, 'body', None)
    if body is None:
        return False
    for node in body.walk():
        if any(
            base.name in params
            for member in _written_members(_write_target(node))
            for base in _member_chain_roots(member)
        ):
            return False
        if isinstance(node, JsIdentifier) and node.name in params:
            if not _names_a_member_property(node) and reference_role(node) is Role.READ:
                names = aliases.names_denoted_by(node)
                if _value_escapes(model, aliases, node, names, depth):
                    return False
    return True


def unambiguous_callee(
    model: SemanticModel, call: JsCallExpression
) -> JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression | None:
    """
    The function *call* certainly invokes for a consumer that cannot order the call against a
    reassignment of the callee's name, or `None`. The module-scope form of
    `refinery.lib.scripts.js.analysis.effects.EffectModel.unambiguous_callee`, which delegates here:
    the answer needs only the model, so `build_intrinsic_writes`, which runs before any effect model
    exists, can still ask it.
    """
    callee = call.callee
    if isinstance(callee, (JsFunctionExpression, JsArrowFunctionExpression)):
        return callee
    if not isinstance(callee, JsIdentifier):
        return None
    return unambiguous_function(model, model.resolve(callee))


@read_path(ReadKind.VALUES, subject='binding')
def unambiguous_function(
    model: SemanticModel, binding: Binding | None
) -> JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression | None:
    """
    The module-scope form of
    `refinery.lib.scripts.js.analysis.effects.EffectModel.unambiguous_function`, which delegates
    here. See that method for which bindings qualify.
    """
    value = model.singular_value(binding)
    return value if isinstance(value, FUNCTION_NODES) else None


class _IntrinsicAliases:
    """
    Resolves the identifier at the root of a write target to every name it may denote, so that a
    property write reaching an intrinsic through a local is attributed to the intrinsic rather than
    to the local. `var m = Math; m.floor = f` must record `Math`, or the write stays invisible to
    every consumer of `IntrinsicWrites.names` and `Math.floor(1.7)` goes on folding to the built-in.

    A *may* analysis on purpose: every value a binding can hold contributes, so one branch assigning
    an intrinsic is enough to poison the name. The direction is forced — missing an alias yields a
    wrong value, while an extra name yields an unfolded call — and it matches how the
    accessor-install targets are already over-approximated, `Object.defineProperty(0 || Math, …)`
    among them.

    The backward step is `denoting_leaves` (`names_at`, and `binding_value_leaves` for the
    records), the same value-preserving walk the install-target scan uses, reused rather than
    reimplemented for two reasons. It already looks through exactly the
    forms a fold collapses (`||`, `&&`, `??`, conditional, sequence-last, assignment-RHS, parens),
    which is what keeps this answer stable while passes run — the pinning contract in
    `refinery.lib.scripts.js.analysis.cache.ModelCache` requires that this set never *grow* across a
    pass. And it stops at a call, so `var s = String.fromCharCode(x)` does not alias `String`: the
    local holds the *result*. Its member-chain arm over-approximates in the one remaining direction
    — `var n = Array.length` reports `Array` — which is sound and costs nothing.
    """

    def __init__(self, model: SemanticModel, records: BindingRecords):
        self.model = model
        self.records = records
        self.write_free: NotedAnswers[tuple[Node, int], bool] = NotedAnswers()
        """
        What `_callee_is_write_free` decided of each callee at each depth, during the scan that
        built this relation and threads it through every question it asks, each with what deciding
        it read (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`).
        """

    def names_denoted_by(self, node: JsIdentifier) -> frozenset[str]:
        """
        Every intrinsic-root name *node* may denote, including its own when it names one directly. A
        name that resolves to no binding is a free global and denotes itself.
        """
        if node.name in PURE_INTRINSIC_ROOTS:
            return frozenset({node.name})
        binding = self.model.resolve(node)
        if binding is None:
            return frozenset({node.name})
        return self.names_of(binding)

    def names_of(self, binding: Binding) -> frozenset[str]:
        """
        Every name a value of *binding* may denote, which the records of the bindings of the model
        keep (`refinery.lib.scripts.js.analysis.records.BindingRecords.names_of`). The binding-level
        entry point, for a caller holding a binding rather than a reference to it — resolving a
        *write* target, whose declaration id is not a reference at all.
        """
        return self.records.names_of(binding)

    def names_at(self, node: Node | None, assumptions: KeyAssumptions) -> frozenset[str]:
        """
        Every intrinsic-root name the value of *node* may denote: those of each name among its
        `denoting_leaves` (`names_denoted_by`), and the owner of each spelling of a built-in object
        through a literal that one of them is or is the foot of (`owners_spelled_at`), which
        records in *assumptions* what it assumed of a key it could not read.
        """
        names: set[str] = set()
        for leaf in denoting_leaves(node):
            if isinstance(leaf, JsIdentifier):
                names.update(self.names_denoted_by(leaf))
            else:
                names.update(owners_spelled_at(leaf, assumptions))
        return frozenset(names)


def unattributed_sources(
    model: SemanticModel,
    value: Node,
    fact_of: FactOf,
    read: set[Binding] | None = None,
) -> tuple[bool, list[Node | Binding]]:
    """
    Whether *value* is unattributed by itself (`_BuiltinReach`), and otherwise the values and the
    bindings it may take its value from: the binding a name resolves to, the value `prototype` is
    read off, what a call may hand back (`_handed_back`), and the operands a forwarding form hands
    on. A member read is unattributed by itself where its key may name a member a built-in object
    hands out, which a key without a text is asked through what the names it reads hold
    (*fact_of*, `refinery.lib.scripts.js.analysis.keykinds.member_key_kind`); every binding whose
    fact that reads is added to *read*, where given.
    """
    node = strip_parens(value)
    if isinstance(node, JsIdentifier):
        binding = model.resolve(node)
        return False, [] if binding is None else [binding]
    if isinstance(node, JsMemberExpression):
        key = member_key_kind(model, node, fact_of, read)
        if key.may_be(BUILTIN_MEMBER_NAMES):
            return True, []
        if key.may_be(_PROTOTYPE_KEY) and node.object is not None:
            return False, [node.object]
        return False, []
    if isinstance(node, (JsCallExpression, JsNewExpression)):
        return _handed_back(model, node)
    sources: Sequence[Node | None] = ()
    if isinstance(node, JsLogicalExpression):
        sources = [node.left, node.right]
    elif isinstance(node, JsConditionalExpression):
        sources = [node.consequent, node.alternate]
    elif isinstance(node, JsSequenceExpression):
        sources = node.expressions[-1:]
    elif isinstance(node, JsAssignmentExpression):
        if node.operator == '=':
            sources = [node.right]
        elif node.operator in LOGICAL_ASSIGNMENT_OPERATORS:
            sources = [node.left, node.right]
    return False, [source for source in sources if source is not None]


class SourcesBelow(NamedTuple):
    """
    What `value_sources` found below an assignment: the bindings the value may take a value from,
    `None` where it is unattributed by itself, and the bindings whose key facts the search read on
    the way there (`unattributed_sources`).
    """
    sources: tuple[Binding, ...] | None
    read: frozenset[Binding]


def value_sources(
    model: SemanticModel,
    values: Iterable[Node],
    fact_of: FactOf,
    known: dict[Node, SourcesBelow] | None = None,
    read: set[Binding] | None = None,
) -> tuple[Binding, ...] | None:
    """
    The bindings *values* may take a value from (`unattributed_sources`, which reads keys through
    *fact_of*), or `None` where one of them is unattributed by itself. The values are searched with
    a stack rather than by recursion, so a chain of any length costs no depth. Where *known* is
    given, what the search finds below every assignment it passes is kept in it and taken from it
    (`SourcesBelow`): the searches of what each name of `a = b = c = g` holds start at the value of
    each assignment, and with *known* shared between them, each assignment is walked once. Every
    binding whose key fact the search read is added to *read*, where given, those read below an
    assignment taken from *known* among them.
    """
    found: list[Binding] = []
    pending: list[Node | Binding | _Below] = list(values)
    below_read: dict[Node, set[Binding]] = {}
    sources: tuple[Binding, ...] | None = None
    log: set[Binding] = set()
    while pending:
        item = pending.pop()
        if isinstance(item, _Below):
            if known is not None:
                known[item.assignment] = SourcesBelow(tuple(found[item.start:]), frozenset(below_read.pop(item.assignment)))
            continue
        if isinstance(item, Binding):
            found.append(item)
            continue
        node = strip_parens(item)
        if known is not None and isinstance(node, JsAssignmentExpression):
            if node in known:
                below = known[node]
                _log(log, below_read, below.read)
                if below.sources is None:
                    _unattributed_below(pending, known, below_read)
                    break
                found.extend(below.sources)
                continue
            pending.append(_Below(node, len(found)))
            below_read[node] = set()
        item_read: set[Binding] = set()
        leaf, items = unattributed_sources(model, item, fact_of, item_read)
        _log(log, below_read, item_read)
        if leaf:
            if known is not None:
                _unattributed_below(pending, known, below_read)
            break
        pending.extend(items)
    else:
        sources = tuple(dict.fromkeys(found))
    if read is not None:
        read.update(log)
    return sources


def _log(log: set[Binding], below_read: dict[Node, set[Binding]], read: Iterable[Binding]) -> None:
    """
    Add *read* to what the search read, *log*, and to what it read below every assignment whose
    search has not ended, *below_read*.
    """
    log.update(read)
    for open_read in below_read.values():
        open_read.update(read)


def _unattributed_below(
    pending: list[Node | Binding | _Below],
    known: dict[Node, SourcesBelow],
    below_read: dict[Node, set[Binding]],
) -> None:
    """
    Keep in *known* that every assignment whose search `value_sources` has not ended, marked on its
    stack *pending*, is unattributed: the value found unattributed lies below each of them, with
    what the search read below it (*below_read*).
    """
    for item in pending:
        if isinstance(item, _Below):
            known[item.assignment] = SourcesBelow(None, frozenset(below_read.get(item.assignment, ())))


def binding_unattributed_sources(model: SemanticModel, binding: Binding) -> tuple[bool, list[Node]]:
    """
    Whether *binding* takes an unattributed value (`_BuiltinReach`) from a destructuring by itself
    (`_destructured_under_a_builtin_key`), and otherwise the values its declarators and the
    assignments to it store. A declaration and an assignment destructure alike.
    """
    sources: list[Node] = []
    for declaration in binding.declarations:
        parent = declaration.parent
        if isinstance(parent, JsVariableDeclarator) and parent.id is declaration:
            if parent.init is not None and not model.stores_elsewhere(declaration):
                sources.append(parent.init)
        elif _destructured_under_a_builtin_key(declaration):
            return True, []
    for reference in (*binding.writes, *binding.indefinite_writes):
        parent = enclosing_operator(reference)
        if isinstance(parent, JsAssignmentExpression) and strip_parens(parent.left) is reference:
            if parent.right is not None:
                sources.append(parent.right)
        elif isinstance(parent, JsVariableDeclarator) and parent.id is reference:
            if parent.init is not None:
                sources.append(parent.init)
        elif _destructured_under_a_builtin_key(reference):
            return True, []
    return False, sources


class OwnerFacts(NamedTuple):
    """
    What the searches of owners (`value_owners`) ask of the bindings a value reads: what each holds
    as a key, whether it may hold a built-in object no name leads to, the built-in names it may
    hold, and the roots whose prototypes the values it holds that are no built-in objects inherit
    from (`binding_chains`).
    """
    key_fact_of: FactOf
    may_hold_unattributed: Callable[[Binding], bool]
    names_of: Callable[[Binding], frozenset[str]]
    chains_of: Callable[[Binding, set[Binding]], Owners]


_BEHIND_A_BUILT_IN = Owners.of(('Function', 'Object'))
"""
The roots whose objects stand behind every built-in object: what reading a key the run decides off
one gives may be a prototype or a function these own, as `Array.__proto__` is `Function.prototype`
and `Array.prototype.__proto__` is `Object.prototype`.
"""

_BEHIND_EVERY_OBJECT = Owners.of(('Object',))
"""
The root whose prototype stands behind every object a literal builds.
"""


def value_owners(
    model: SemanticModel,
    values: Iterable[Node],
    facts: OwnerFacts,
    read: set[Binding],
) -> tuple[Owners, tuple[Binding, ...]]:
    """
    The owners (`refinery.lib.scripts.js.analysis.owners.Owners`) of the built-in objects *values*
    may evaluate to by themselves, and the bindings whose owners they may take as well: a value
    unattributed by itself (`unattributed_sources`) has the owners `leaf_owners` gives, and every
    other one is searched through the values and bindings it takes its value from. A value no
    built-in object reaches adds nothing. Every binding whose facts the search read is added to
    *read*.
    """
    owners, sources, _ = _owner_search(model, values, facts, read, False)
    return owners, sources


def reach_off(
    model: SemanticModel,
    base: Node,
    facts: OwnerFacts,
    read: set[Binding],
) -> tuple[Owners, tuple[Binding, ...]]:
    """
    The owners of what reading a key the run decides off *base* may give, and the bindings whose
    owners it may take as well: off a literal, an object its prototype owns or `Object.prototype`
    holds (`plain_literal_owner`); off a name, an object the prototypes of the values it holds own
    (`binding_chains`) or `Object.prototype` holds, and where it may hold a built-in object, an
    object that one owns (the binding's own owners) or `Object` or `Function` stand behind
    (`_BEHIND_A_BUILT_IN`); off a value unattributed by itself, an object its owners own or those
    two stand behind; off a global name a built-in is bound to, that one or those two; and off
    anything else, any built-in object.
    """
    owners, sources, unknown = _owner_search(model, (base,), facts, read, True)
    return (EVERY_OWNER, ()) if unknown else (owners, sources)


def leaf_owners(
    model: SemanticModel,
    node: Node,
    facts: OwnerFacts,
    read: set[Binding],
) -> tuple[Owners, tuple[Binding, ...]]:
    """
    The owners of the value *node*, unattributed by itself (`unattributed_sources`), and the
    bindings whose owners it may take as well: a member read gives what reading its key off its
    object may give (`reach_off`); a call that may read a prototype may give any.
    """
    member = strip_parens(node)
    if isinstance(member, JsMemberExpression) and member.object is not None:
        return reach_off(model, member.object, facts, read)
    return EVERY_OWNER, ()


def _owner_search(
    model: SemanticModel,
    values: Iterable[Node],
    facts: OwnerFacts,
    read: set[Binding],
    reaching: bool,
) -> tuple[Owners, tuple[Binding, ...], bool]:
    """
    The search behind `value_owners` and, where *reaching*, behind `reach_off`: the owners found,
    the bindings whose owners join them, and, where *reaching*, whether a value was met whose
    prototype nothing bounds, which `reach_off` reads as any built-in object. Where *reaching*, a
    member read or a call that is not unattributed by itself is such a value, as the object it
    gives may be any the program built: `x.prototype` for an `x` holding `{prototype: []}`, or what
    an own `valueOf` hands back. A stack replaces recursion, so forms nested to any depth cost no
    depth.
    """
    owners = NO_OWNERS
    sources: dict[Binding, None] = {}
    pending: list[Node | Binding] = list(values)
    seen: set[Node | Binding] = set()
    while pending:
        item = pending.pop()
        if item in seen:
            continue
        seen.add(item)
        if isinstance(item, Binding):
            if not reaching:
                sources[item] = None
                continue
            read.add(item)
            owners = owners.united(facts.chains_of(item, read)).united(_BEHIND_EVERY_OBJECT)
            if facts.may_hold_unattributed(item):
                owners = owners.united(_BEHIND_A_BUILT_IN)
                sources[item] = None
            if watched := facts.names_of(item) & ESCAPE_WATCHED_ROOTS:
                owners = owners.united(Owners.of(watched)).united(_BEHIND_A_BUILT_IN)
        elif (node := strip_parens(item)) is not None:
            if (stored := _name_an_assignment_stores(model, node)) is not None:
                pending.append(stored)
                continue
            leaf, items = unattributed_sources(model, node, facts.key_fact_of, read)
            if leaf:
                found, also = leaf_owners(model, node, facts, read)
                if reaching:
                    found = found.united(_BEHIND_A_BUILT_IN)
                owners = owners.united(found)
                sources.update(dict.fromkeys(also))
            elif reaching and (root := _prototype_of_a_global(model, node)) is not None:
                owners = owners.united(Owners.of((root,))).united(_BEHIND_A_BUILT_IN)
            elif reaching and isinstance(node, (JsMemberExpression, JsCallExpression, JsNewExpression)):
                return EVERY_OWNER, (), True
            elif items:
                pending.extend(items)
            elif reaching:
                if (owner := plain_literal_owner(node)) is not None:
                    owners = owners.united(Owners.of((owner,))).united(_BEHIND_EVERY_OBJECT)
                elif isinstance(node, JsIdentifier) and node.name in ESCAPE_WATCHED_ROOTS:
                    owners = owners.united(Owners.of((node.name,))).united(_BEHIND_A_BUILT_IN)
                else:
                    return EVERY_OWNER, (), True
        if owners.everywhere:
            return EVERY_OWNER, (), False
    return owners, tuple(sources), False


def _prototype_of_a_global(model: SemanticModel, node: Node) -> str | None:
    """
    The watched root *node* reads the prototype of by its global name, as `Array.prototype` does.
    """
    if not isinstance(node, JsMemberExpression) or not key_is(node, _PROTOTYPE_KEY, UNHELD):
        return None
    base = strip_parens(node.object)
    if isinstance(base, JsIdentifier) and base.name in ESCAPE_WATCHED_ROOTS and model.resolve(base) is None:
        return base.name
    return None


def _name_an_assignment_stores(model: SemanticModel, node: Node) -> Binding | None:
    """
    The binding an assignment *node* stores into by name, plainly or under a logical operator,
    whose value then is one the binding holds: a search of owners takes the binding in place of
    the value, so that the values of `a = b = c = g` are searched once, by the binding each lands
    in, and not again for every name the chain stores into.
    """
    if not isinstance(node, JsAssignmentExpression):
        return None
    if node.operator != '=' and node.operator not in LOGICAL_ASSIGNMENT_OPERATORS:
        return None
    target = strip_parens(node.left)
    return model.resolve(target) if isinstance(target, JsIdentifier) else None


def plain_literal_owner(node: Node | None) -> str | None:
    """
    The owner of the prototype the literal *node* inherits (`literal_owner`), where a member access
    on what it builds runs no accessor it declares
    (`refinery.lib.scripts.js.model.object_member_access_runs_accessor`).
    """
    node = strip_parens(node)
    if isinstance(node, JsObjectExpression) and object_member_access_runs_accessor(node):
        return None
    return literal_owner(node)


def binding_chains(model: SemanticModel, binding: Binding, fact_of: FactOf, read: set[Binding]) -> Owners:
    """
    The roots whose prototypes the values *binding* holds that are no built-in objects inherit
    from: a value a plain literal builds (`plain_literal_owner`) inherits from the prototype its
    owner owns. A value unattributed by itself (`unattributed_sources`, which reads keys through
    *fact_of* and adds every binding whose fact it read to *read*), or a built-in a global name
    spells, adds nothing here, as `reach_off` asks about those apart, and neither does a read of
    the binding itself. Any other value, the name of another binding among them, and a parameter,
    a binding code the model cannot see may name or write
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.rewritable_by_code_it_cannot_read`),
    and one some reference of which hands the value on, calls a method on it, or may store a
    prototype into it nothing bounds (`_store_sets_no_other_prototype`), may inherit from any. So
    may one that is given a prototype of its own and hands that prototype out
    (`_hands_the_prototype_out`), as a read under a key that may be `__proto__` does, through
    which `c.__proto__.__proto__ = []` puts another prototype behind it; the prototype a literal
    starts with is a built-in one, which a write through such a read is recorded as a write on.
    Whether a key may be `__proto__` is asked through what the names it reads hold (*fact_of*,
    `refinery.lib.scripts.js.analysis.keykinds.member_key_kind`).
    """
    if binding.kind is BindingKind.PARAM or binding.exported or model.dynamic_references(binding):
        return EVERY_OWNER
    if model.rewritable_by_code_it_cannot_read(binding):
        return EVERY_OWNER
    values, complete = model.values_through_calls(binding, compound_stores=True)
    if not complete:
        return EVERY_OWNER
    roots: set[str] = set()
    for value in values:
        found = _literal_chains(model, binding, value, fact_of, read, None)
        if found is None:
            return EVERY_OWNER
        roots.update(found)
    given_a_prototype = False
    handed_out = False
    for reference in model.references(binding):
        role = container_reference_role(reference)
        if role is ContainerRole.MEMBER_WRITE:
            stored = _store_sets_no_other_prototype(model, binding, reference, fact_of, read)
            if stored is None:
                return EVERY_OWNER
            roots.update(stored)
            given_a_prototype = given_a_prototype or bool(stored)
        elif role not in _KEEPING_THE_PROTOTYPE:
            return EVERY_OWNER
        handed_out = handed_out or _hands_the_prototype_out(model, reference, fact_of, read)
    if given_a_prototype and handed_out:
        return EVERY_OWNER
    return Owners.of(roots)


def _hands_the_prototype_out(model: SemanticModel, reference: Node, fact_of: FactOf, read: set[Binding]) -> bool:
    """
    Whether *reference* reaches the prototype of the value its binding holds under a key that may
    be `__proto__` (`_may_set_the_prototype`) and hands it on: it reads the key and uses what it
    gives, or stores under the key by a plain or logical assignment whose value is used, which is
    the prototype the value then has, as `var q = (c.__proto__ = {})` hands it to `q`.
    """
    member = enclosing_operator(reference)
    if not isinstance(member, JsMemberExpression) or strip_parens(member.object) is not reference:
        return False
    if not _may_set_the_prototype(model, member, fact_of, read):
        return False
    store = enclosing_operator(member)
    if not isinstance(store, JsAssignmentExpression) or strip_parens(store.left) is not member:
        return True
    if store.operator != '=' and store.operator not in LOGICAL_ASSIGNMENT_OPERATORS:
        return False
    return not value_is_discarded(store)


def _may_set_the_prototype(model: SemanticModel, member: JsMemberExpression, fact_of: FactOf, read: set[Binding]) -> bool:
    """
    Whether the key of *member* may be `__proto__`, asked through what the names it reads hold
    (*fact_of*, `refinery.lib.scripts.js.analysis.keykinds.member_key_kind`, which adds every
    binding whose fact it read to *read*): a counter the key facts know to be a number is none.
    """
    return member_key_kind(model, member, fact_of, read).may_be(_PROTOTYPE_SETTING_KEY)


_KEEPING_THE_PROTOTYPE = frozenset({
    ContainerRole.MEMBER_READ,
    ContainerRole.REBIND,
    ContainerRole.VERDICT_READ,
})
"""
The ways a reference may touch the value its binding holds without giving it another prototype or
handing it to code that could (`refinery.lib.scripts.js.analysis.model.container_reference_role`);
a store into a member is asked about apart (`_store_sets_no_other_prototype`).
"""

_PROTOTYPE_SETTING_KEY = frozenset({'__proto__'})


def _literal_chains(
    model: SemanticModel,
    binding: Binding,
    value: Node,
    fact_of: FactOf,
    read: set[Binding],
    store: JsMemberExpression | None,
) -> set[str] | None:
    """
    The owners of the prototypes the values *value* may evaluate to inherit from, for
    `binding_chains`, or `None` where a value inherits from one nothing bounds. Where *value* is
    what a store into the member *store* of the binding's value under a key that may be
    `__proto__` stores, it becomes the prototype: a built-in object or a global name then gives
    one nothing here bounds, and a read off the binding under the key of *store* gives the
    prototype the value has already. Elsewhere a built-in object and a global name add nothing, as
    `reach_off` asks about them apart, and neither does a read of the binding itself; a read of a
    member off the binding gives one nothing bounds, as the member may hold any object. So does a
    plain assignment, as what it stores into keeps a handle on the value (`var c = d = {}` lets
    `d.__proto__ = []` give `c` another prototype), and a compound one, whose value is a primitive
    no literal builds.
    """
    roots: set[str] = set()
    pending: list[Node | None] = [value]
    while pending:
        if (leaf := strip_parens(pending.pop())) is None:
            continue
        if isinstance(leaf, JsAssignmentExpression):
            if leaf.operator not in LOGICAL_ASSIGNMENT_OPERATORS:
                return None
            pending.extend((leaf.left, leaf.right))
            continue
        if (operands := forwarded_operands(leaf)) is not None:
            pending.extend(operands)
            continue
        if (owner := plain_literal_owner(leaf)) is not None:
            roots.add(owner)
            continue
        if isinstance(leaf, JsIdentifier):
            source = model.resolve(leaf)
            if source is binding:
                continue
            if store is None and source is None and leaf.name in ESCAPE_WATCHED_ROOTS:
                continue
            return None
        if isinstance(leaf, JsMemberExpression) and _reads_off(model, leaf, binding):
            if store is not None and same_key(leaf, store):
                continue
            return None
        if store is not None:
            return None
        is_leaf, _ = unattributed_sources(model, leaf, fact_of, read)
        if not is_leaf:
            return None
    return roots


def _reads_off(model: SemanticModel, member: JsMemberExpression, binding: Binding) -> bool:
    """
    Whether *member* reads a key off a value of *binding*, named as such.
    """
    base = strip_parens(member.object)
    return isinstance(base, JsIdentifier) and model.resolve(base) is binding


def _store_sets_no_other_prototype(
    model: SemanticModel,
    binding: Binding,
    reference: Node,
    fact_of: FactOf,
    read: set[Binding],
) -> set[str] | None:
    """
    For a write through the reference *reference* into a member of what *binding* holds, the
    owners of the prototypes it may give that value, for `binding_chains`, an empty set where it
    gives it none, or `None` where it may give one nothing bounds. A write into a member of a
    member gives the value no prototype, and neither does a `delete`, an update or a compound
    store, none of which stores an object, nor a store under a key that cannot be `__proto__`
    (`_may_set_the_prototype`). A store under a key that may be `__proto__` gives it the value it
    stores (`_literal_chains`), unless that is a primitive, which such a store ignores, or the
    value under the same key, as `c[k] = c[k] || {}` stores, which under `__proto__` is the
    prototype the value has, never nullish; a destructuring or a loop head storing there gives it a
    value nothing bounds.
    """
    member = enclosing_operator(reference)
    if not isinstance(member, JsMemberExpression) or not is_member_write_target(member):
        return set()
    if not _may_set_the_prototype(model, member, fact_of, read):
        return set()
    store = enclosing_operator(member)
    if isinstance(store, JsUpdateExpression) or isinstance(store, JsUnaryExpression) and store.operator == 'delete':
        return set()
    if not isinstance(store, JsAssignmentExpression) or strip_parens(store.left) is not member:
        return None
    if store.operator != '=' and store.operator not in LOGICAL_ASSIGNMENT_OPERATORS:
        return set()
    if (stored := strip_parens(store.right)) is None:
        return None
    if store.operator in ('||=', '??=') or evaluates_to_a_primitive(stored):
        return set()
    if _keeps_the_value_under_the_key(model, binding, stored, member):
        return set()
    return _literal_chains(model, binding, stored, fact_of, read, member)


def _keeps_the_value_under_the_key(model: SemanticModel, binding: Binding, stored: Node, store: JsMemberExpression) -> bool:
    """
    Whether *stored*, stored under the key of *store*, is the value already under that key unless
    that is falsy or nullish, as `c[k] || {}` is: under `__proto__` the store then keeps the
    prototype the value has.
    """
    if not isinstance(stored, JsLogicalExpression) or stored.operator not in ('||', '??'):
        return False
    left = strip_parens(stored.left)
    return isinstance(left, JsMemberExpression) and _reads_off(model, left, binding) and same_key(left, store)


def binding_owner_values(model: SemanticModel, binding: Binding) -> tuple[list[Node], list[Node] | None]:
    """
    The values *binding* takes its owners from (`value_owners`): those its declarators and the
    assignments to it store, and the values off which a destructuring that binds it under a key a
    built-in type's chain may supply reads that key (`reach_off`), or `None` for the second where
    a destructuring reads off a value no one pattern of a declarator states, nested in a pattern,
    behind a default, a parameter, or the head of a loop, which may be any built-in object.
    """
    stored: list[Node] = []
    read_off: list[Node] = []
    for declaration in binding.declarations:
        parent = declaration.parent
        if isinstance(parent, JsVariableDeclarator) and parent.id is declaration:
            if parent.init is not None and not model.stores_elsewhere(declaration):
                stored.append(parent.init)
        elif _destructured_under_a_builtin_key(declaration):
            if (destructured := _destructured_by_a_declarator(declaration)) is None:
                return stored, None
            read_off.append(destructured)
    for reference in (*binding.writes, *binding.indefinite_writes):
        parent = enclosing_operator(reference)
        if isinstance(parent, JsAssignmentExpression) and strip_parens(parent.left) is reference:
            if parent.right is not None:
                stored.append(parent.right)
        elif isinstance(parent, JsVariableDeclarator) and parent.id is reference:
            if parent.init is not None:
                stored.append(parent.init)
        elif _destructured_under_a_builtin_key(reference):
            if (destructured := _destructured_by_a_declarator(reference)) is None:
                return stored, None
            read_off.append(destructured)
    return stored, read_off


def _destructured_by_a_declarator(target: Node) -> Node | None:
    """
    The value a declarator destructures where *target* is the value of a property of the object
    pattern the declarator binds, with no default and no pattern between them: `var {[k]: v} = []`
    reads `k` off the array. `None` for any other place.
    """
    prop = target.parent
    if not isinstance(prop, JsProperty) or prop.value is not target:
        return None
    pattern = prop.parent
    declarator = pattern.parent if isinstance(pattern, JsObjectPattern) else None
    if not isinstance(declarator, JsVariableDeclarator) or declarator.id is not pattern:
        return None
    return declarator.init


def binding_value_leaves(
    model: SemanticModel,
    binding: Binding,
    known: dict[Node, tuple[Node, ...]] | None = None,
) -> Iterator[Node]:
    """
    Every node a value of *binding* may evaluate to (`denoting_leaves`), a name among them or the
    foot of a spelling of a built-in object through a literal (`owners_spelled_at`), over its
    declarations' initializers and the right side of every plain assignment to it. Both are
    needed: a binding declared empty and assigned later (`var m; m = Math`) holds the intrinsic
    just as one initialized with it does. A declarator whose store lands in another binding than
    the one it declares contributes nothing: the value it spells never reaches the binding it
    declares.

    A write the model cannot pin to a value
    (`refinery.lib.scripts.js.analysis.model.Binding.indefinite_writes`) contributes as well. This
    is a *may* analysis, and `arguments[k] = Math` stores the intrinsic under a parameter's name
    whether or not the text says which parameter or whether the call supplied it; leaving it out is
    exactly the missed alias the caller's docstring names as a wrong answer.

    The may-side sibling of `refinery.lib.scripts.js.analysis.model.SemanticModel.binding_values`,
    deliberately wider than its readable channels: a compound assignment's right side contributes
    here where the must-query refuses the whole binding, because `_value_escapes`'s rebinding arm
    spares a target only while the names it may denote are still attributed back, and narrowing this
    walk would turn those rebindings into escapes. A channel neither walk reads — an intrinsic
    stored through a pattern, a parameter fed at a call site — is covered at its source instead: the
    intrinsic *read* that fed it escapes, which withdraws the key trust there.

    The values are walked by `denoting_leaves`, which *known* is handed to.
    """
    for declaration in binding.declarations:
        parent = getattr(declaration, 'parent', None)
        initializer = getattr(parent, 'init', None)
        if initializer is not None and not model.stores_elsewhere(declaration):
            yield from denoting_leaves(initializer, known)
    for reference in (*binding.writes, *binding.indefinite_writes):
        parent = enclosing_operator(reference)
        if isinstance(parent, JsAssignmentExpression) and strip_parens(parent.left) is reference:
            yield from denoting_leaves(parent.right, known)
        elif isinstance(parent, JsVariableDeclarator) and parent.id is reference:
            if parent.init is not None:
                yield from denoting_leaves(parent.init, known)


def denoting_leaves(node: Node | None, known: dict[Node, tuple[Node, ...]] | None = None) -> list[Node]:
    """
    Every node whose value *node* may evaluate to, looking through the forms that hand the value of
    an operand on (`refinery.lib.scripts.js.analysis.model.forwarded_operands`), which a constant
    fold collapses. A member access yields the foot of its chain, `Object` for
    `Object.prototype.x`, which is what a write through the access is attributed to.

    Resolving only the syntactic form would make an answer read off these leaves change as folds
    fire — `Math || 0` names nothing until it collapses to `Math` — which is precisely what a
    consumer holding the answer across a pass cannot tolerate.

    The walk keeps a stack rather than recursing, so a value nested in such forms to any depth is
    walked whole: a walk cut short would report no leaf past the cut, which every reader takes for
    a value that is none of them. Where *known* is given, the leaves of every assignment the walk
    passes are kept in it and taken from it: the searches for what each name of `a = b = c = Math`
    holds start at the value of each assignment, and with *known* shared between them, each
    assignment is walked once.
    """
    leaves: list[Node] = []
    pending: list[Node | None | _Below] = [node]
    while pending:
        item = pending.pop()
        if isinstance(item, _Below):
            if known is not None:
                known[item.assignment] = tuple(leaves[item.start:])
            continue
        cursor = strip_parens(item)
        if cursor is None:
            continue
        if isinstance(cursor, JsMemberExpression):
            foot = _member_chain_foot(cursor)
            if foot is not None:
                leaves.append(foot)
        elif isinstance(cursor, JsAssignmentExpression) and known is not None:
            if (found := known.get(cursor)) is not None:
                leaves.extend(found)
            else:
                pending.append(_Below(cursor, len(leaves)))
                pending.append(cursor.right)
        elif (operands := forwarded_operands(cursor)) is not None:
            pending.extend(reversed(operands))
        else:
            leaves.append(cursor)
    return leaves


def literal_owner(node: Node | None) -> str | None:
    """
    The global name owning the prototype the literal *node* inherits and the `constructor` it reads
    there, as the syntax alone decides them: `Array` for an array literal, `Object` for an object
    literal that spreads nothing and no property of which may be keyed `__proto__` or
    `constructor`, `Function` for a function or an arrow that is neither async nor a generator, and
    the owner of the primitive a string, number, BigInt, boolean or regular expression literal, or
    a template no tag reads, evaluates to. `None` for any other node, a class among them, whose
    heritage and static members decide.

    A `__proto__` property sets another prototype or installs an own property that shadows the
    accessor, a `constructor` property shadows the one the prototype holds, and a spread may carry
    either in, so no such literal is decided by its syntax.
    """
    node = strip_parens(node)
    if isinstance(node, JsArrayExpression):
        return 'Array'
    if isinstance(node, JsObjectExpression):
        if all(
            isinstance(prop, JsProperty) and not key_may_be(prop, PROTOTYPE_CHAIN_PROPERTIES)
            for prop in node.properties
        ):
            return 'Object'
        return None
    if isinstance(node, JsFunctionExpression):
        return None if node.is_async or node.generator else 'Function'
    if isinstance(node, JsArrowFunctionExpression):
        return None if node.is_async else 'Function'
    if isinstance(node, (JsStringLiteral, JsTemplateLiteral)):
        return 'String'
    if isinstance(node, JsNumericLiteral):
        return 'Number'
    if isinstance(node, JsBigIntLiteral):
        return 'BigInt'
    if isinstance(node, JsBooleanLiteral):
        return 'Boolean'
    if isinstance(node, JsRegExpLiteral):
        return 'RegExp'
    return None


def _literal_owners(node: Node | None) -> frozenset[str]:
    """
    The owners (`literal_owner`) of the literals *node* may evaluate to, looking through the forms
    that hand the value of an operand on
    (`refinery.lib.scripts.js.analysis.model.forwarded_operands`) as `denoting_leaves` does, but
    into no member access and no assignment that computes its value (`_computes_its_value`):
    `(0, [])` and `c ? [] : {}` evaluate to their literals, while `[].x` and `s += []` evaluate to
    no literal at all.
    """
    owners: set[str] = set()
    pending: list[Node | None] = [node]
    while pending:
        cursor = strip_parens(pending.pop())
        if cursor is None or _computes_its_value(cursor):
            continue
        if (operands := forwarded_operands(cursor)) is not None:
            pending.extend(operands)
        elif (owner := literal_owner(cursor)) is not None:
            owners.add(owner)
    return frozenset(owners)


def _computes_its_value(node: Node) -> bool:
    """
    Whether *node* is an assignment whose value its operator computes from both sides, as `s += []`
    makes a string, rather than one that evaluates to its right side or to the old value of its
    target.
    """
    return (
        isinstance(node, JsAssignmentExpression)
        and node.operator != '='
        and node.operator not in LOGICAL_ASSIGNMENT_OPERATORS
    )


def spelled_owners(node: Node, assumptions: KeyAssumptions) -> frozenset[str]:
    """
    The global names owning the built-in objects *node* may reach through a literal
    (`literal_owner`), where the mechanisms the language installs answer it: `[].__proto__` and
    `Object.getPrototypeOf([])` reach `Array.prototype`, `({}).constructor` reaches `Object`, and
    `(c ? [] : {}).__proto__` reaches either prototype. A member access counts where it is read
    under a key certainly `__proto__` or `constructor` off a value that may be a literal, so
    `[].__proto__ = p`, which sets the prototype of a new array, reaches nothing; a call counts
    where it is given one value that may be a literal and reads a method certainly keyed
    `getPrototypeOf` off any object. What the answer assumed of a key it could not read is recorded
    in *assumptions*, and only where the receiver may be a literal.

    The scan attributes a write through such a spelling, a descriptor installed on it and its
    hand-off to the owner, as it attributes those of `Array.prototype` to `Array`, so that it
    records the same names and keys whether a program spells a built-in object through a literal or
    names it. A write through a spelling stays one the scan does not follow for certain by name
    (`_BuiltinReach`): its keys count as written on every built-in object
    (`IntrinsicWrites.ownerless`), since a program that replaced the mechanism the spelling goes
    through writes elsewhere.
    """
    if isinstance(node, JsMemberExpression):
        if not key_may_be(node, PROTOTYPE_CHAIN_PROPERTIES):
            return _NO_NAMES
        owners = _literal_owners(node.object)
        if not owners or reference_role(node) is not Role.READ:
            return _NO_NAMES
        return owners if key_is(node, PROTOTYPE_CHAIN_PROPERTIES, assumptions) else _NO_NAMES
    if isinstance(node, JsCallExpression):
        if len(node.arguments) != 1 or isinstance(node.arguments[0], JsSpreadElement):
            return _NO_NAMES
        callee = strip_parens(node.callee)
        if not isinstance(callee, JsMemberExpression) or not key_may_be(callee, _PROTOTYPE_READERS):
            return _NO_NAMES
        owners = _literal_owners(node.arguments[0])
        if not owners:
            return _NO_NAMES
        return owners if key_is(callee, _PROTOTYPE_READERS, assumptions) else _NO_NAMES
    return _NO_NAMES


def owners_spelled_at(leaf: Node, assumptions: KeyAssumptions) -> frozenset[str]:
    """
    The owners (`spelled_owners`) of the spelling of a built-in object through a literal that a
    value whose leaf (`denoting_leaves`) is *leaf* evaluates to: those of *leaf* itself where it is
    such a call, and otherwise those of the member access *leaf* is the foot of
    (`_member_chain_foot`), which reads its key off *leaf* in parentheses or none, as `.__proto__`
    does off `[]` in `[].__proto__.x` and off `(0, [])` in `(0, []).__proto__.x`. A leaf any other
    form hands on is a value of its own, which no spelling around that form stores: `p` holds an
    array in `Object.getPrototypeOf(p = [])`. What the answer assumed of a key it could not read is
    recorded in *assumptions*.
    """
    if isinstance(leaf, JsCallExpression):
        return spelled_owners(leaf, assumptions)
    if (access := enclosing_member_access(leaf)) is not None:
        return spelled_owners(access, assumptions)
    return _NO_NAMES


def _denoted_roots(node: Node | None, known: dict[Node, tuple[Node, ...]] | None = None) -> Iterator[JsIdentifier]:
    """
    Every name *node* may denote: the identifiers among its `denoting_leaves`, which *known* is
    handed to.
    """
    for leaf in denoting_leaves(node, known):
        if isinstance(leaf, JsIdentifier):
            yield leaf


def _member_chain_foot(node: JsMemberExpression) -> Node | None:
    """
    The node at the foot of the member-access chain *node*, looking through parentheses.
    """
    cursor: Node | None = node
    while isinstance(cursor, JsMemberExpression):
        cursor = strip_parens(cursor.object)
    return cursor


def _innermost_member(node: JsMemberExpression) -> JsMemberExpression:
    """
    The member access of the chain *node* that reads its key off the foot of the chain
    (`_member_chain_foot`), looking through parentheses: `[].__proto__` in `[].__proto__.x.y`.
    """
    cursor = node
    while isinstance(inner := strip_parens(cursor.object), JsMemberExpression):
        cursor = inner
    return cursor


def _member_chain_roots(node: Node | None) -> Iterator[JsIdentifier]:
    """
    The names the foot of a member-access chain may evaluate to (`_denoted_roots`), none where
    *node* is no member access. `Math.prototype.x` roots at `Math`, so a write anywhere along the
    chain is attributed to the name that owns it; testing only the immediate `.object` would miss
    every nested write. A foot written `(0, Math)`, `(Math || m)` or `c ? Math : Date` roots at
    every name it may be, as an escape through those forms is attributed
    (`_VALUE_FORWARDING_NODES`).
    """
    cursor = strip_parens(node)
    if isinstance(cursor, JsMemberExpression):
        yield from _denoted_roots(_member_chain_foot(cursor))
