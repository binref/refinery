"""
Per-function effect summaries for JavaScript, computed over the
`refinery.lib.scripts.js.analysis.model.SemanticModel`'s resolved bindings and call graph. A summary
records, conservatively, what observable effects *one call* of a function may have — writing a
global, mutating a binding captured from an enclosing scope, throwing, or invoking code the analysis
cannot account for — from which a single `is_pure` verdict follows.

This is the second layer of the analysis substrate. Like the model it sits on, it is *flow-insensitive*
and conservative by construction: every effect is an over-approximation (when in doubt, an effect is
reported), so a function judged pure is pure on every path, and callers may treat a pure call whose
result is unused as removable. The summary deliberately does not model termination; purity here means
freedom from observable effects, not a guarantee that the call returns. The one ordering question it
does answer is the temporal dead zone of a binding the function itself owns, where the read and its
declaration both run inside the call and no call site can order them: the summary consults the
`refinery.lib.scripts.js.analysis.dominance.DominanceModel` — the one `build_effects` accepts, or a
private one built on demand — for that alone, so deleting a call never drops the `ReferenceError`
such a read raises.

Purity of a call to a built-in (for example `String.fromCharCode`) is asserted only under a verified
*pristine-intrinsics precondition*: the whole program must not reassign or monkeypatch any intrinsic the
registry trusts, nor contain a reflection surface through which one could be replaced at runtime. When
that precondition fails the registry is disregarded and such calls are treated as unknown. A read of a
trusted intrinsic-named property off the global object (for example `globalThis.Uint8Array`) is treated
likewise, under a parallel *pristine-global precondition*: no reflective surface and no accessor installed
on the global object, so the read cannot run a user getter.

Symmetrically, an assignment is not counted as a write when nothing can observe it: no reference
reads the value of the assigned binding. This rests on the same pristine-global precondition, since
a reflective surface or an installed setter could otherwise observe the assignment, and it is what
lets a function whose only effect is an obfuscator's write-only scratch global be judged pure. A
binding the function reads as well is observed, even where every reference of it lies in that
function: a later run reads what an earlier one stored. Such a binding behaves as a local of the
function only where `refinery.lib.scripts.js.analysis.localization` proves that every run reads
what it stored itself, and that pass then moves its declaration into the function.

The public surface — `EffectSummary`, `EffectModel.summary_of`, `EffectModel.is_pure_call`,
`build_effects` — is representation-agnostic and keyed to AST node identity, matching the model's
contract so a later control-flow layer can sharpen the same answers without changing callers. The
judgments that read no summary (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments`) are
the base of the model.
"""
from __future__ import annotations


from collections import deque
from dataclasses import dataclass, field
from typing import Callable

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.conversions import ConversionSettlement
from refinery.lib.scripts.js.analysis.dominance import DominanceModel
from refinery.lib.scripts.js.analysis.environment import typeof_of_global
from refinery.lib.scripts.js.analysis.evaluation import owns_a_run, walk_run
from refinery.lib.scripts.js.analysis.intrinsics import (
    IntrinsicWrites,
    UnfollowedWriteRefusals,
    build_intrinsic_writes,
)
from refinery.lib.scripts.js.analysis.judgments import (
    _LITERAL_RECEIVER_TYPES,
    _PURE,
    EffectJudgments,
    RunRecords,
    _is_poison_pill_property,
    _WriteClass,
)
from refinery.lib.scripts.js.analysis.model import (
    ANY_INSTALL,
    FUNCTION_NODES,
    Binding,
    BindingKind,
    GlobalInstalls,
    Role,
    SemanticModel,
    is_member_write_target,
    reference_role,
)
from refinery.lib.scripts.js.builtins import PURE_INTRINSIC_ROOTS
from refinery.lib.scripts.js.keys import (
    NO_IS_STRICTER,
    KeyAssumptions,
    key_is,
)
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsAwaitExpression,
    JsBinaryExpression,
    JsBooleanLiteral,
    JsCallExpression,
    JsConditionalExpression,
    JsFunctionExpression,
    JsIdentifier,
    JsImportExpression,
    JsLogicalExpression,
    JsMemberExpression,
    JsNewExpression,
    JsNullLiteral,
    JsNumericLiteral,
    JsObjectExpression,
    JsParenthesizedExpression,
    JsProperty,
    JsSequenceExpression,
    JsStringLiteral,
    JsTaggedTemplateExpression,
    JsTemplateLiteral,
    JsThrowStatement,
    JsUnaryExpression,
    JsUpdateExpression,
    JsYieldExpression,
    is_generator_function,
    strip_parens,
    wraps_return,
)
from refinery.lib.scripts.js.values import (
    COERCING_BINARY_OPERATORS,
    COERCING_UNARY_OPERATORS,
)


_CALL = frozenset({'call'})
_NOW = frozenset({'now'})
_GET_TIME = frozenset({'getTime'})
_PROTOTYPE = frozenset({'prototype'})


@dataclass
class EffectSummary:
    """
    The observable effects one call of a function may have, each field a conservative over-estimate.
    `writes_global` covers assignment to a global or to a property of an object reached through one;
    `captured_writes` names each binding owned by an enclosing function that a call may assign, a
    closure mutation visible after the call returns, and `writes_captured` says whether there is
    one; `throws` covers a `throw`, an operation that may throw on a value the analysis cannot prove
    safe, or a read of a name that is not certain to denote a binding
    (`SemanticModel.read_may_throw`); `calls_unknown` covers invoking a callee that cannot be
    resolved and summarized. A summary with none of these set is `is_pure`. `mutates_returned_local` is
    held apart from those four: it records a write to a fresh local the function owns whose sole route to
    the caller is the value the call returns. Such a write is a real mutation baked into the returned
    value, so it blocks `is_pure` and `is_expression_replaceable`, but not
    `is_effect_free_when_discarded` — a call whose result is thrown away can never expose it — and not
    `is_literal_replaceable`, whose replacement is a fresh object at every site. `wraps_return` is separate:
    it does not bear on purity but records that a call to the function yields a wrapper (a promise from
    an `async` function, an iterator from a generator) rather than the value of its return expression,
    so the call cannot be replaced by that expression. `written_bindings` names, by identity, the outer
    bindings — captured locals and globals — a call may write where the write resolves to one, so a
    caller can ask which binding a call mutates rather than only whether it mutates some. A binding
    written but never read anywhere adds nothing, as no read can observe the change; likewise a
    coarse write with no resolvable binding (a dynamic-scope or `globalThis.x =` member write) sets
    `writes_global` but adds nothing here.

    A write the summarized function makes to a binding it owns itself is in neither
    `captured_writes` nor `written_bindings`. A write a callee makes to such a binding is left out
    of both as well where every function written inside the summarized one runs only within the
    run that made it (`EffectModel._keeps_its_closures`): it is then part of the run under way, and
    no caller sees it once the call returns.

    `dead_zone_reads` mirrors `written_bindings` for a read that throws only at some call sites: it
    names, by identity, the outer `let`/`const`/`class` bindings a call to this function may read
    (directly or through a transitive callee) before that binding is initialized, which is a
    `ReferenceError` the function raises iff the call lands in the binding's temporal dead zone.
    The flow-insensitive summary cannot collapse this to `throws` — that flag fires at *every*
    call, but this read throws only inside the dead zone and is safe after the declaration — so it
    is deferred per binding to the call site, which owns the ordering judgment. A binding the
    function itself owns is decided at the summary instead (see `_scan`): the call site cannot
    order it, since the read and its declaration both run inside the call, so the summary asks the
    dominance model whether every read of it runs past its declaration and a read that may land in
    the zone sets `throws`, the same ReferenceError the call would raise itself.

    Four properties read these flags, and they are not a scale from strict to permissive — each answers a
    different question about a *different rewrite*, so a consumer picks by naming the rewrite it is about to
    perform rather than by how many flags a property excludes:

    - `is_pure` — may the call be deleted outright, result and all? Nothing may be lost, so every flag blocks.
    - `is_effect_free_when_discarded` — may the call be deleted when its result is already unused? A mutation
      confined to the returned value is then unreachable, so only that flag is forgiven.
    - `is_literal_replaceable` — may the call become a literal denoting its value? Throwing and unknown reads
      are reproduced by actually evaluating it, and `mutates_returned_local` is forgiven because a literal is a
      fresh object at every site. A rewrite that yields something other than a literal may not use this.
    - `is_expression_replaceable` — may the call become one expression lifted out of its body, with the rest of
      the body discarded? Everything the literal case needs, plus a refusal of `mutates_returned_local`, since
      a lifted expression yields no fresh object.
    """
    writes_global: bool = False
    throws: bool = False
    calls_unknown: bool = False
    mutates_returned_local: bool = False
    wraps_return: bool = False
    captured_writes: set[Binding] = field(default_factory=set)
    written_bindings: set[Binding] = field(default_factory=set)
    dead_zone_reads: set[Binding] = field(default_factory=set)

    @property
    def writes_captured(self) -> bool:
        """
        Whether a call may assign a binding an enclosing function owns, which outlives the call.
        """
        return bool(self.captured_writes)

    @property
    def is_pure(self) -> bool:
        """
        Whether a call to the summarized function produces no observable effect, so it carries no
        consequence the program can detect (termination aside) whether or not its result is used. A
        mutation the function confines to its returned value (`mutates_returned_local`) disqualifies it
        here, since a caller that uses the result observes that mutation; `is_effect_free_when_discarded`
        is the companion test for a call whose result is thrown away, which tolerates it.

        A `dead_zone_reads` throw is NOT reflected here: it fires only inside a binding's dead
        zone, not at every call, so it cannot set `throws`. A consumer that EVALUATES the call (a
        value fold, a HOF fold) needs no extra guard — the dead-zone read manifests as the
        evaluation throwing, which aborts the rewrite exactly as reading the binding would. A
        consumer that DELETES the call without evaluating it (the dead-store and orphan sweeps, via
        `call_clearable`) must gate on the call-site establishment of every `dead_zone_reads`
        binding; reading `is_pure` alone would drop the throw. A binding the function itself owns
        is the exception the summary decides itself: its dead zone runs inside the call, so a read
        that may land in it sets `throws` and blocks every property alike.
        """
        return not (
            self.writes_global
            or self.writes_captured
            or self.throws
            or self.calls_unknown
            or self.mutates_returned_local
        )

    @property
    def is_effect_free_when_discarded(self) -> bool:
        """
        Whether a call to the summarized function, its result discarded, produces no observable effect.
        Identical to `is_pure` except it tolerates `mutates_returned_local`: a write to a fresh local the
        function owns is observable only through the value the call returns, so once that value is thrown
        away the write can never be seen and the call is free to drop. Every other way such a local — or a
        closure over it — reaches the caller is a distinct effect that independently sets a blocking flag
        (a store to a global, a store to an enclosing capture, a leak into an unknown callee, a throw), so
        excluding only `mutates_returned_local` here stays sound.

        As with `is_pure`, a `dead_zone_reads` throw is not reflected here — the read raises
        regardless of whether the result is used — so a consumer that deletes the call on the
        strength of this property must additionally gate on call-site establishment of every
        `dead_zone_reads` binding.
        """
        return not (self.writes_global or self.writes_captured or self.throws or self.calls_unknown)

    @property
    def is_literal_replaceable(self) -> bool:
        """
        Whether a call to the summarized function may be replaced by a *literal* denoting its computed return
        value. This holds when the call writes no state visible after it returns — neither a global nor a
        captured binding — and returns its value directly rather than wrapped: an `async` function's call is a
        promise and a generator's is an iterator, neither equal to the return expression, so `wraps_return`
        disqualifies it. Unlike `is_pure`, a call that may throw or read unknown state still qualifies: an
        evaluator that actually executes the call to a value reproduces those, and only a *write* would be
        silently lost.

        `mutates_returned_local` is tolerated, and the name of this property is what licenses that. Such a
        mutation is baked into a container the call returns, so the substituted value must be a distinct
        object per call — which a literal is, because `value_to_node` builds a new array or object literal at
        every site it fills. A replacement that is *not* a literal has no such guarantee and must not consult
        this property; see the family note on `EffectSummary`.
        """
        return not (
            self.writes_global
            or self.writes_captured
            or self.wraps_return
        )

    @property
    def is_expression_replaceable(self) -> bool:
        """
        Whether a call to the summarized function may be replaced by a single expression lifted out of its
        body, with everything else the body would have done discarded.

        Everything `is_literal_replaceable` requires is required here, for the same reasons: a write to a
        global or a capture would be lost, and a wrapped return is not the return expression. Throwing and
        unknown reads are tolerated identically — the lifted expression sits at the call site and still
        performs them, so they are reproduced rather than dropped, which is why the discard question is *not*
        the right one to ask even though statements are being discarded.

        What this additionally forbids is `mutates_returned_local`. The literal case tolerates it because
        `value_to_node` builds a new array or object at every site it fills, so the distinct container the
        mutation is baked into survives. A lifted expression is spliced from the body and names whatever the
        body named, guaranteeing nothing about identity, so a mutated container must not travel this way.
        """
        return self.is_literal_replaceable and not self.mutates_returned_local

    def absorb(self, other: EffectSummary):
        """
        Union *other*'s effects into this summary, used to fold a callee's effects into its caller.
        """
        self.writes_global = self.writes_global or other.writes_global
        self.captured_writes |= other.captured_writes
        self.throws = self.throws or other.throws
        self.calls_unknown = self.calls_unknown or other.calls_unknown
        self.mutates_returned_local = self.mutates_returned_local or other.mutates_returned_local
        self.written_bindings |= other.written_bindings
        self.dead_zone_reads |= other.dead_zone_reads


def _is_safe_property_base(node: Node, defunct: set[str] | None = None) -> bool:
    """
    Whether a property access on *node* cannot run a custom getter without consulting any model: only an
    identifier in *defunct*, which names a binding being removed, so whatever getters it carries are
    irrelevant to the code that remains.

    No literal qualifies here, though the syntax of one fixes its type. Every property read walks a
    prototype chain the program can patch — `Object.defineProperty(Array.prototype, 'k', { get: … })` makes
    `[1, 2].k` run user code, and `Object.prototype` roots the chain of even a primitive — so the question
    cannot be answered from syntax at all. It needs `_globals_written`, which only a model has, and
    `EffectModel._base_getter_safe` asks it there. `_SideEffectScan` consults that through *member_safe*
    for everything this refuses, so a caller with a model loses nothing; a caller without one keeps the
    read, which is the sound direction.
    """
    return isinstance(node, JsIdentifier) and bool(defunct) and node.name in defunct


_CallPredicate = Callable[[JsCallExpression | JsNewExpression], bool]


_OBJECT_TESTING_BINARY_OPERATORS = frozenset({'in', 'instanceof'})
"""
The binary operators the language decides from the *kind* of the right operand rather than from
coercing an operand, so no operand value settles whether they run cleanly. `in` throws a `TypeError`
unless its right operand is an object, coerces its left operand to a property key, and fires a
proxy's `has` trap where the right operand carries one; `instanceof` throws unless its right operand
is callable and otherwise runs the `Symbol.hasInstance` method or reads the `prototype` getter it
finds there. Where the caller drops the evaluation (`coercions_may_write`) neither may go: the throw
and the code it runs are effects of the operator that dropping the operands cannot excuse.
"""


def _comparison_with_null(node: JsBinaryExpression) -> bool:
    """
    Whether *node* is a loose equality beside the `null` literal, which the language answers from
    the two values alone: `x == null` is true where *x* is `null` or `undefined` and false
    everywhere else, so no operand is coerced and neither needs a value that cannot be an object.
    """
    if node.operator not in ('==', '!='):
        return False
    return isinstance(node.left, JsNullLiteral) or isinstance(node.right, JsNullLiteral)


def _value_cannot_be_an_object(node: Node | None) -> bool:
    """
    Whether the value *node* evaluates to is beyond doubt one of the primitives, so a coercion
    applied to it runs no code and asks no `valueOf` for anything. Every unary, binary, update and
    template expression answers a primitive by its own operation, whatever its operands were, and
    the remaining cases are decided by the value they hand on: a parenthesis and a sequence by the
    expression they group or end with, a logical operator and a conditional by the operand that
    supplies their answer. A name, a member read, a call, an allocation — anything whose value a
    program may make an object — is not decided here.
    """
    if isinstance(node, (JsStringLiteral, JsNumericLiteral, JsBooleanLiteral, JsNullLiteral)):
        return True
    if isinstance(node, (
        JsUnaryExpression,
        JsBinaryExpression,
        JsUpdateExpression,
        JsTemplateLiteral,
    )):
        return True
    if isinstance(node, JsParenthesizedExpression):
        return _value_cannot_be_an_object(node.expression)
    if isinstance(node, JsSequenceExpression):
        return bool(node.expressions) and _value_cannot_be_an_object(node.expressions[-1])
    if isinstance(node, JsLogicalExpression):
        return (
            _value_cannot_be_an_object(node.left)
            and _value_cannot_be_an_object(node.right)
        )
    if isinstance(node, JsConditionalExpression):
        return (
            _value_cannot_be_an_object(node.consequent)
            and _value_cannot_be_an_object(node.alternate)
        )
    return False


class _SideEffectScan:
    """
    The recursive engine behind `side_effect_free`. It holds the fixed policy — the callables and the
    *defunct* set — so that only the per-node `discarded` flag threads down the recursion, and every
    consumed sub-expression is scanned with `discarded` reset to false by default.

    `discarded` is true where the value being scanned is thrown away by the enclosing context, which
    lets a top-level call be cleared by the more permissive *call_pure_discarded* — one that tolerates a
    write the call confines to its own returned value (`EffectSummary.mutates_returned_local`), since a
    discarded result can never expose it. It is propagated only into positions that are themselves
    discarded whenever the whole is: the expression a parenthesis groups, and every element of a
    sequence (each but the last is always discarded; the last inherits the sequence's own fate). It is
    reset for every operand whose value is consumed — a call argument, a unary/binary operand, a member
    base, a conditional branch — because a call nested there does have its result used, so a mutation it
    confines to that result must still count.
    """

    def __init__(
        self,
        defunct: set[str] | None,
        call_pure: _CallPredicate | None,
        read_effect: Callable[[Node], bool] | None,
        member_safe: Callable[[JsMemberExpression], bool] | None,
        call_established: _CallPredicate | None,
        call_pure_discarded: _CallPredicate | None,
        coercions_may_write: bool = False,
        store_unobserved: Callable[[JsMemberExpression], bool] | None = None,
        call_converts: _CallPredicate | None = None,
        *,
        assumptions: KeyAssumptions,
    ):
        self.assumptions = assumptions
        self.defunct = defunct
        self.call_pure = call_pure
        self.read_effect = read_effect
        self.member_safe = member_safe
        self.call_established = call_established
        self.call_pure_discarded = call_pure_discarded
        self.coercions_may_write = coercions_may_write
        self.store_unobserved = store_unobserved
        self.call_converts = call_converts

    def free(self, node: Node, discarded: bool = False) -> bool:
        if isinstance(node, (JsStringLiteral, JsNumericLiteral, JsBooleanLiteral, JsNullLiteral)):
            return True
        if isinstance(node, JsIdentifier):
            return self.read_effect is None or not self.read_effect(node)
        if isinstance(node, (JsFunctionExpression, JsArrowFunctionExpression)):
            return True
        if isinstance(node, JsParenthesizedExpression):
            return node.expression is not None and self.free(node.expression, discarded)
        if isinstance(node, JsUnaryExpression):
            if node.operator == 'delete':
                return False
            if (
                self.coercions_may_write
                and node.operator in COERCING_UNARY_OPERATORS
                and not _value_cannot_be_an_object(node.operand)
            ):
                return False
            return node.operand is not None and self.free(node.operand)
        if isinstance(node, JsMemberExpression):
            if node.object is None:
                return False
            if not self.free(node.object):
                return False
            if node.property is not None and not self.free(node.property):
                return False
            if _is_poison_pill_property(node, self.assumptions):
                return self.member_safe is not None and self.member_safe(node)
            if _is_safe_property_base(node.object, self.defunct):
                return True
            return self.member_safe is not None and self.member_safe(node)
        if isinstance(node, (JsBinaryExpression, JsLogicalExpression)):
            if self.coercions_may_write and isinstance(node, JsBinaryExpression):
                if node.operator in _OBJECT_TESTING_BINARY_OPERATORS:
                    return False
                if (
                    node.operator in COERCING_BINARY_OPERATORS
                    and not _comparison_with_null(node)
                    and not (
                        _value_cannot_be_an_object(node.left)
                        and _value_cannot_be_an_object(node.right)
                    )
                ):
                    return False
            return (
                node.left is not None
                and self.free(node.left)
                and node.right is not None
                and self.free(node.right)
            )
        if isinstance(node, JsConditionalExpression):
            return (
                node.test is not None
                and self.free(node.test)
                and node.consequent is not None
                and self.free(node.consequent)
                and node.alternate is not None
                and self.free(node.alternate)
            )
        if isinstance(node, JsObjectExpression):
            for prop in node.properties:
                if not isinstance(prop, JsProperty):
                    return False
                if prop.computed and (prop.key is None or not self.free(prop.key)):
                    return False
                if prop.value is not None and not self.free(prop.value):
                    return False
            return True
        if isinstance(node, JsArrayExpression):
            return all(elem is None or self.free(elem) for elem in node.elements)
        if isinstance(node, JsSequenceExpression):
            return all(self.free(e, discarded) for e in node.expressions)
        if isinstance(node, JsAssignmentExpression):
            target = strip_parens(node.left)
            return (
                isinstance(target, JsMemberExpression)
                and self.store_unobserved is not None
                and self.store_unobserved(target)
                and target.object is not None
                and self.free(target.object)
                and node.right is not None
                and self.free(node.right)
            )
        if isinstance(node, JsCallExpression):
            if self.defunct and isinstance(node.callee, JsIdentifier) and node.callee.name in self.defunct:
                # The callee is read before it is called, and a name being removed is one a read of
                # may not resolve, so the read leaf decides it exactly as any other operand's does.
                return self.free(node.callee) and all(self.free(arg) for arg in node.arguments)
        if (
            isinstance(node, (JsCallExpression, JsNewExpression))
            and self._call_is_pure(node, discarded)
            and self.call_established is not None
            and self.call_established(node)
        ):
            if (
                self.coercions_may_write
                and self.call_converts is not None
                and self.call_converts(node)
                and not all(map(_value_cannot_be_an_object, node.arguments))
            ):
                return False
            return all(self.free(arg) for arg in node.arguments)
        return False

    def _call_is_pure(self, node: JsCallExpression | JsNewExpression, discarded: bool) -> bool:
        """
        Whether the call leaf itself carries no effect, choosing the discard-aware predicate only where
        the call's result is thrown away and one was supplied; otherwise the ordinary purity predicate.
        """
        if discarded and self.call_pure_discarded is not None:
            return self.call_pure_discarded(node)
        return self.call_pure is not None and self.call_pure(node)


def side_effect_free(
    node: Node,
    defunct: set[str] | None = None,
    call_pure: _CallPredicate | None = None,
    read_effect: Callable[[Node], bool] | None = None,
    member_safe: Callable[[JsMemberExpression], bool] | None = None,
    call_established: _CallPredicate | None = None,
    discarded: bool = False,
    call_pure_discarded: _CallPredicate | None = None,
    coercions_may_write: bool = False,
    store_unobserved: Callable[[JsMemberExpression], bool] | None = None,
    call_converts: _CallPredicate | None = None,
    *,
    assumptions: KeyAssumptions,
) -> bool:
    """
    Conservative check for whether evaluating an expression can be dropped or reordered with no
    observable side effect. Compositional: an expression is free when every sub-expression is. Three
    leaves can bear an effect. The store — free only where *store_unobserved* certifies that no code
    observes it, with its base and its value free. The call — free only when its callee is a
    *defunct* identifier, or, when both *call_pure* and *call_established* are supplied, when
    *call_pure* certifies the call (or `new`) pure, *call_established* certifies its callee is in
    place before the call runs, and its arguments are free. An inline function-expression callee is
    not special-cased: it is resolved like any other callee through *call_pure*, which inspects its
    body, so a called IIFE with an effectful body is not cleared. The identifier read — free unless
    *read_effect* rejects it, which `EffectModel.is_side_effect_free` supplies as
    `SemanticModel.read_has_dynamic_effect` to reject a bare name that resolves through a `with`
    body's dynamic scope (reading it may fire the `with` object's getter or throw). A function
    expression is free without descending into its body — defining it runs nothing — so a
    dynamic-scope read inside an un-called function does not make the value effectful. A
    parenthesized expression is transparent, bearing exactly the effects of the expression it
    groups. A member read is free when its base is a safe value or *member_safe* certifies it;
    `EffectModel.is_side_effect_free` supplies `EffectModel._is_trusted_global_read` to clear a
    getter-free read of a trusted global data property. It passes `EffectModel.is_pure_call`,
    `read_has_dynamic_effect` and `EffectModel.store_unobserved` too. A caller without a model gets
    the conservative behaviour. When *defunct* is given its identifiers name bindings being removed,
    so calls to them and property reads through them are treated as free.

    When *discarded* is set the expression's own value is thrown away by the caller, so a top-level call
    (or `new`) leaf is cleared through *call_pure_discarded* instead of *call_pure* — admitting a call
    whose only residual effect is a write it confines to its returned value, unobservable once that value
    is dropped. The flag reaches only positions that stay discarded — a parenthesized group and every
    element of a sequence — and is reset into any consumed operand, so a nested call whose result is used
    is still held to *call_pure*.

    When *coercions_may_write* is set the caller drops the evaluation, and an operator that converts an
    operand is then held to a value that cannot be an object: unary `+`, `-` and `~` take their operand
    to a number, the arithmetic, bitwise, shift, loose-equality and relational operators and `in` take
    theirs to a primitive or a property key, and a conversion asks the operand's `valueOf` or
    `Symbol.toPrimitive`, which is code the operand carries. The conversion is an effect of the operator
    itself, of no sub-expression, so the composition alone cannot see it and the caller must say it is
    dropping the evaluation for it to matter. A caller that relocates the evaluation — the object fold
    moving a property value to its use — keeps the conversion where it runs and answers for it with its
    own gates, which is why the flag is opt-in rather than the rule. A call *call_converts* names
    hands its arguments to a callee that converts them, so it is held to arguments that cannot be
    objects in the same way. A key the check reads as naming no poison-pill property without
    reading it is recorded in *assumptions*: the record of the model holding the answer, or
    `refinery.lib.scripts.js.keys.UNHELD` where no model holds it.
    """
    return _SideEffectScan(
        defunct,
        call_pure,
        read_effect,
        member_safe,
        call_established,
        call_pure_discarded,
        coercions_may_write,
        store_unobserved,
        call_converts,
        assumptions=assumptions,
    ).free(node, discarded)


class _CallEdges:
    """
    The reverse call-edge index the worklist in `EffectModel._compute` schedules from: for every
    function, the set of functions that call it. One instance per compute; `caller` names the
    function whose scan is in progress, and `record` is the edge sink handed to `_scan`.
    """

    def __init__(self):
        self.callers: dict[int, set[int]] = {}
        self.caller: int | None = None

    def record(self, callee: Node):
        if self.caller is None:
            raise RuntimeError('an edge was recorded outside a scan')
        callers = self.callers.get(id(callee))
        if callers is None:
            self.callers[id(callee)] = {self.caller}
        else:
            callers.add(self.caller)


@dataclass(eq=False)
class EffectState:
    """
    What an effect model works out of its program, which is all of it that outlives the cache
    serving it: the runs it summarizes (*functions*, the script first and then every run in the
    order of the program), the summary of each by the identity of its node, the runs other than the
    script whose call may write each binding (*writers*), whether the program leaves the intrinsics
    alone (`_intrinsics_pristine`), and what it installs on the global object (`_global_installs`).
    It reads the semantic model and the write scan, and no record of a run and no answer to a
    question asked of the model.
    """
    intrinsics_pristine: bool
    installs: GlobalInstalls
    functions: list[Node] = field(default_factory=list)
    summaries: dict[int, EffectSummary] = field(default_factory=dict)
    writers: dict[Binding, list[Node]] = field(default_factory=dict)


class EffectModel(EffectJudgments):
    """
    Per-function effect summaries for one script, built over a
    `refinery.lib.scripts.js.analysis.model.SemanticModel`. Query a function's summary with
    `summary_of` and a call expression's purity with `is_pure_call`. Build through `build_effects`.

    A model is made of the judgments of its program that read no summary
    (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments`), over the models it reads as the
    cache serving it serves them (the semantic model *model*, the ordering model *dominance* and the
    write scan *intrinsic_writes*) and the records of the run that cache serves (*records*), with
    answers that start empty; and of what it works out of its program (`EffectState`), which it is
    given as *state* where that was worked out before over the same semantic model and is worked
    out here otherwise.
    """

    def __init__(
        self,
        model: SemanticModel,
        dominance: DominanceModel | None = None,
        intrinsic_writes: IntrinsicWrites | None = None,
        records: RunRecords | None = None,
        state: EffectState | None = None,
    ):
        if intrinsic_writes is None:
            intrinsic_writes = build_intrinsic_writes(model)
        if records is None:
            records = RunRecords()
        built = state is None
        if state is None:
            state = EffectState(_intrinsics_pristine(model), _global_installs(model))
        super().__init__(model, dominance, intrinsic_writes, records, state.intrinsics_pristine, state.installs)
        self._state = state
        if built:
            state.functions = self._collect_functions()
            self._compute()
            state.writers = self._index_writers()

    @property
    def state(self) -> EffectState:
        """
        What the model worked out of its program (`EffectState`).
        """
        return self._state

    def summary_of(self, func: Node) -> EffectSummary:
        """
        The effect summary of a function node (or the script). An unknown node is reported as impure.
        """
        return self._state.summaries.get(id(func), EffectSummary(calls_unknown=True))

    def summarizes(self, func: Node) -> bool:
        """
        Whether `summary_of` answers for *func* with what the scan found, rather than with the summary
        of an unknown node, which records no write.
        """
        return id(func) in self._state.summaries

    def mutated_bindings(self, func: Node) -> frozenset[Binding]:
        """
        The outer bindings (captured locals and globals) a call to *func* may write, directly or through
        any function it transitively calls, each identified by its `Binding` rather than its name so a
        caller can ask whether one specific binding is mutated. Empty for a function with no such writes
        and for an unknown node alike — use `summary_of(func).calls_unknown` to tell those apart.
        """
        return frozenset(self.summary_of(func).written_bindings)

    def function_can_mutate(self, func: Node, binding: Binding) -> bool:
        """
        Whether a call to *func* may write *binding*, itself or through a transitive callee.
        """
        return binding in self.summary_of(func).written_bindings

    def mutators_escape(self, binding: Binding) -> bool:
        """
        Whether some function that may write *binding* — itself or through a transitive callee — escapes
        (`function_escapes`), so a write to *binding* may occur at a point no call site enumerates. When
        true, the places *binding* changes cannot be pinned down, and a caller reasoning about where its
        value survives must treat it as volatile everywhere. Memoized per binding.
        """
        cached = self._answers.mutators_escape.get(binding)
        if cached is None:
            cached = any(self.function_escapes(func) for func in self._state.writers.get(binding, ()))
            self._answers.mutators_escape[binding] = cached
        return cached

    def some_function_can_mutate(self, binding: Binding) -> bool:
        """
        Whether any function this file writes may write *binding*, itself or through a transitive
        callee. The answer a caller needs where a call runs a function it cannot name: not knowing
        which one runs, it has to reckon with every one that could.
        """
        return binding in self._state.writers

    def _index_writers(self) -> dict[Binding, list[Node]]:
        """
        The functions other than the script whose call may write each binding, itself or through a
        transitive callee, in the order of `_functions`: the summaries `_compute` has settled, read
        the other way round. Asked per binding of every function instead, a file with as many
        written names as functions costs the square of its size.
        """
        writers: dict[Binding, list[Node]] = {}
        root = self.model.root
        for func in self._state.functions:
            if func is root:
                continue
            for written in self.summary_of(func).written_bindings:
                writers.setdefault(written, []).append(func)
        return writers

    def is_pure_call(self, call: JsCallExpression | JsNewExpression) -> bool:
        """
        Whether evaluating *call* has no observable effect: it invokes a trusted pure intrinsic (under
        the pristine-intrinsics precondition) or a local function whose summary is pure.
        """
        callee = self._resolve_callee(call)
        if callee is _PURE:
            return True
        if isinstance(callee, Node):
            return self.summary_of(callee).is_pure
        return False

    def is_pure_call_discarded(self, call: JsCallExpression | JsNewExpression) -> bool:
        """
        Whether evaluating *call* and discarding its result has no observable effect. Like `is_pure_call`
        but resolved through `EffectSummary.is_effect_free_when_discarded`, so a callee whose only residual
        effect is a write it confines to its returned value qualifies — that write is unobservable once the
        result is thrown away. A caller may use this only in a position it has proven discards the value.
        """
        callee = self._resolve_callee(call)
        if callee is _PURE:
            return True
        if isinstance(callee, Node):
            return self.summary_of(callee).is_effect_free_when_discarded
        return False

    def call_clearable(
        self,
        call: JsCallExpression | JsNewExpression,
        callee_established: Callable[[Binding], bool],
        binding_established: Callable[[Binding], bool],
    ) -> bool:
        """
        Whether *call* may be cleared with respect to ordering — its callee in place before the
        call runs, and every outer lexical binding its body may read past that binding's
        temporal dead zone. Two ordering judgments the caller supplies, since only its layer can
        make them: *callee_established* tests the name a named local callee is read through, which
        holds the function from a point of its own, and
        *binding_established* tests a `dead_zone_reads` binding (whether the call sits after the
        binding's declaration). A trusted pure intrinsic qualifies unconditionally. Otherwise
        the callee resolves to a function, and the call is refused unless every binding the
        callee's summary defers here is `binding_established` — a dead-zone read would throw a
        `ReferenceError` the deletion of the call would silently drop, which no establishment of
        the callee itself excuses. Past that gate, an inline function-expression callee (defined
        at the call site, hence always in place) qualifies, and a call resolving to a single
        named local function qualifies when *callee_established* accepts it; an unresolved or
        ambiguous callee does not.

        The resolution, the intrinsic case, the dead-zone gate, and the inline-callee case live
        here so callers supply only the ordering judgments their layer can make. An ordering-free
        caller passes `binding_established = lambda binding: False`, which refuses any callee that
        reads an outer lexical binding. This certifies establishment ONLY, not purity — a caller
        deciding whether a call may be dropped must conjoin it with `is_pure_call`, as
        `side_effect_free` does, since an established callee may still run an effectful body.
        """
        resolved = self._resolve_callee(call)
        if resolved is _PURE:
            return True
        if isinstance(resolved, Node):
            deferred = self.summary_of(resolved).dead_zone_reads
            if deferred and not all(binding_established(binding) for binding in deferred):
                return False
            callee = call.callee
            if isinstance(strip_parens(callee), (JsFunctionExpression, JsArrowFunctionExpression)):
                return True
            name = self.model.resolve(callee) if isinstance(callee, JsIdentifier) else None
            return name is not None and callee_established(name)
        return False

    def _established_call_default(self, call: JsCallExpression | JsNewExpression) -> bool:
        """
        The ordering-free floor for `is_side_effect_free`: clears a trusted pure intrinsic, an
        inline function-expression callee (established at its call site), or a call through a name a
        function declaration hoists (empty
        `refinery.lib.scripts.js.analysis.model.SemanticModel.binding_establishment_sites`), whose
        value is in place before any statement runs. A non-hoisted named local callee — a
        `const`/`let`/`var` initializer, a bare assignment, or the copy Annex B makes — is
        refused, since this model cannot order the definition against the call; a caller that can
        supplies its own `call_established`. Being ordering-free, it passes `lambda binding: False`
        for the dead-zone gate, so a callee reading any outer lexical binding is refused here — the
        fail-closed floor a caller with a dominance model lifts by supplying its own
        `binding_established`.
        """
        return self.call_clearable(
            call,
            lambda binding: self.model.binding_establishment_sites(binding) == [],
            lambda binding: False,
        )

    def is_side_effect_free(
        self,
        node: Node,
        defunct: set[str] | None = None,
        member_safe: Callable[[JsMemberExpression], bool] | None = None,
        call_established: Callable[[JsCallExpression | JsNewExpression], bool] | None = None,
        discarded: bool = False,
        reads_may_throw: bool = False,
        read_established: Callable[[JsIdentifier], bool] | None = None,
        coercions_may_write: bool = False,
    ) -> bool:
        """
        Whether evaluating *node* can be dropped or reordered without an observable side effect, with
        the call leaf resolved through this model's `is_pure_call`: a call to a proven-pure function or
        trusted intrinsic is free, recursing into its arguments. *defunct* names bindings being removed,
        whose calls and property reads are treated as free. This is the model-aware form of the
        model-free `side_effect_free` in this module, which clears only calls to a defunct name; unlike
        it, an identifier read that resolves through a `with` body's dynamic
        scope is rejected here — reading the bare name may fire the `with` object's getter or throw (see
        `refinery.lib.scripts.js.analysis.model.SemanticModel.read_has_dynamic_effect`) — while a
        function value whose body performs such a read stays free, since defining it runs nothing. A
        caller with control-flow context passes *member_safe* to also clear a getter-free read through a
        local global-object alias it can prove established before the read; the default clears only the
        syntactic global case (`_is_trusted_global_read`).

        With *discarded* the caller asserts *node*'s own value is thrown away, so a top-level call leaf is
        cleared through `is_pure_call_discarded` and a callee that only mutates a local it returns is
        droppable — the removal contexts of `JsUnusedCodeRemoval` supply it.

        With *reads_may_throw* the read leaf is rejected not only when it fires a `with` object's getter
        but also when it may throw a `ReferenceError`, which is the throw half of the *read_effect*
        contract that `read_has_dynamic_effect` supplies only the getter half of. A caller asks for
        it of an expression whose value it drops with nothing left evaluating the read — an
        allocation discarded to answer its type or truthiness, the store-removal sweep, the
        discarded-test and dead-branch folds, the string-array dispatcher's dropped trailing
        arguments, and the reflective inliner's dropped comma-sequence prefix — so the throw that
        reading it would have raised is not muted. A pass that relocates the read into a position
        still evaluated — the object fold moving a property value to its use, an inliner
        substituting an argument into a body — keeps the throw at that position and asks this only
        of the sub-expression it truly drops (an unaccessed property, an unused parameter, a
        `typeof` operand). With *read_established* a caller passes its establishment proof — in
        every consumer the query of
        one shared `refinery.lib.scripts.js.analysis.assignment.DefiniteAssignmentModel` — and a
        may-throw read the proof vouches a completed creating write for is free again, which is what
        lets a sweep still drop `X = 5; y = X;` whole rather than keep the read of `X` a kept store
        establishes. A proof is only ever offered against the throw it excuses, so supplying one
        asks for that half of the contract as much as *reads_may_throw* does, and neither is quietly
        ignored for want of the other.

        With *coercions_may_write* the caller drops the evaluation, so an operator that converts
        its operand is held to a value that cannot be an object — the conversion asks the operand's
        `valueOf` or `Symbol.toPrimitive`, which is code the operand carries, and the composition
        alone cannot see it. The same drop-versus-relocation divide as *reads_may_throw* applies:
        a pass that relocates the evaluation keeps the conversion where it runs and answers for it
        with its own gates. A call of a pure intrinsic converts its arguments
        (`calls_a_pure_intrinsic`), so it is held to arguments that cannot be objects as well.
        """
        read_effect = self.model.read_has_dynamic_effect
        if reads_may_throw or read_established is not None:
            read_effect = self.throwing_read_effect(read_established)
        return side_effect_free(
            node,
            defunct,
            self.is_pure_call,
            read_effect,
            member_safe or self._getter_free_read,
            call_established or self._established_call_default,
            discarded,
            self.is_pure_call_discarded,
            coercions_may_write,
            self.store_unobserved,
            self.calls_a_pure_intrinsic,
            assumptions=self.assumed_keys,
        )

    def _collect_functions(self) -> list[Node]:
        functions: list[Node] = [self.model.root]
        for node in self.model.root.walk():
            if owns_a_run(node):
                functions.append(node)
        return functions

    def _compute(self):
        """
        The least fixpoint of the function summaries, by worklist: every function is scanned once, and a
        scan that changes a summary re-queues only the functions that call the changed one. An edge is
        recorded on every scan, including one that changes no summary, so the edge exists by the time its
        callee first changes even when the caller was scanned before it.
        """
        functions: dict[int, Node] = {}
        for func in self._state.functions:
            fid = id(func)
            functions[fid] = func
            self._state.summaries[fid] = EffectSummary()
        edges = _CallEdges()
        queue = deque(functions.values())
        queued = set(functions)
        while queue:
            func = queue.popleft()
            queued.discard(id(func))
            edges.caller = id(func)
            summary = self._scan(func, edges.record)
            if summary == self._state.summaries[id(func)]:
                continue
            self._state.summaries[id(func)] = summary
            for caller in edges.callers.get(id(func), ()):
                if caller not in queued:
                    queued.add(caller)
                    queue.append(functions[caller])

    def _scan(
        self,
        func: Node,
        record_call: Callable[[Node], None] | None = None,
    ) -> EffectSummary:
        summary = EffectSummary()
        if isinstance(func, FUNCTION_NODES) and wraps_return(func):
            summary.wraps_return = True
        fresh: dict[Binding, bool] = {}
        for node in walk_run(func):
            if isinstance(node, JsThrowStatement):
                summary.throws = True
            elif isinstance(node, JsIdentifier):
                if not summary.throws and self.model.read_may_throw(node):
                    summary.throws = True
                lexical_read = self.model.lexical_binding_read(node)
                if lexical_read is not None:
                    summary.dead_zone_reads.add(lexical_read)
                if reference_role(node) is not Role.READ:
                    self._account_write(summary, node, func)
                elif self.model.stores_elsewhere(node):
                    self._account_declarator_store(summary, node, func)
            elif isinstance(node, JsMemberExpression):
                base = node.object
                if base is not None and not self._base_is_safe(base):
                    summary.throws = True
                if is_member_write_target(node):
                    write_class = self._member_write_class(node, func, fresh)
                    if write_class is _WriteClass.OBSERVABLE:
                        summary.writes_global = True
                    elif write_class is _WriteClass.VIA_RESULT:
                        summary.mutates_returned_local = True
                elif base is not None and not self._getter_free_read(node):
                    summary.calls_unknown = True
            elif isinstance(node, (JsCallExpression, JsNewExpression, JsTaggedTemplateExpression)):
                self._account_call(summary, node, record_call)
            elif isinstance(node, JsImportExpression):
                summary.calls_unknown = True
        if func is not self.model.root and not (
            isinstance(func, FUNCTION_NODES) and is_generator_function(func)
        ):
            for binding in summary.dead_zone_reads:
                if (
                    self._owns_binding(binding, func)
                    and not self._binding_reads_past_dead_zone(binding)
                ):
                    summary.throws = True
            summary.dead_zone_reads = {
                binding
                for binding in summary.dead_zone_reads
                if not self._owns_binding(binding, func)
            }
        else:
            summary.dead_zone_reads = set()
        if func is not self.model.root:
            owned = {
                binding
                for binding in summary.captured_writes | summary.written_bindings
                if self._owns_binding(binding, func)
            }
            if owned and self._keeps_its_closures(func):
                summary.captured_writes = summary.captured_writes - owned
                summary.written_bindings = summary.written_bindings - owned
        return summary

    def _account_declarator_store(self, summary: EffectSummary, target: JsIdentifier, func: Node):
        """
        Account the store of a `var` declarator that lands in another binding of its name, as the
        plain store `name = value` in the same place is accounted: where a `with` object may take
        it, it writes a global as an unresolved name does.
        """
        binding = self.model.declarator_store_binding(target)
        if binding is None:
            summary.writes_global = True
            return
        self._account_binding_write(summary, binding, func)

    def _account_write(self, summary: EffectSummary, target: JsIdentifier, func: Node):
        binding = self.model.resolve(target)
        if binding is None:
            summary.writes_global = True
            return
        self._account_binding_write(summary, binding, func)

    def _account_binding_write(self, summary: EffectSummary, binding: Binding, func: Node):
        if self._owns_binding(binding, func):
            return
        if binding.is_read:
            summary.written_bindings.add(binding)
        if self._write_unobservable(binding):
            return
        if binding.kind is BindingKind.IMPLICIT_GLOBAL or binding.scope is self.model.root_scope:
            summary.writes_global = True
        else:
            summary.captured_writes.add(binding)

    def _account_call(
        self,
        summary: EffectSummary,
        call: JsCallExpression | JsNewExpression | JsTaggedTemplateExpression,
        record_call: Callable[[Node], None] | None = None,
    ):
        """
        Absorb into *summary* what *call* runs: a call, a construction, or a tagged template, which
        calls its tag with the template's parts.
        """
        callee = self._resolve_callee(call)
        if callee is _PURE:
            return
        if isinstance(callee, Node):
            if record_call is not None:
                record_call(callee)
            summary.absorb(self.summary_of(callee))
        else:
            summary.calls_unknown = True

    def program_trust(self) -> AnchoredTrust:
        """
        The trust questions of a fold no point is given for, each answered for the whole program:
        the oracle vouches for no anchor, and a load of code anywhere may precede the fold.
        """
        model = self.model
        return AnchoredTrust(self, lambda: False, lambda: model.imports_code() or bool(model.code_load_sites()))

    def call_is_foldable(
        self,
        node: JsCallExpression,
        *,
        receiver_type: type | None = None,
        trust: AnchoredTrust | None = None,
    ) -> bool:
        """
        Whether the call *node* may be evaluated to a constant and have its result replace it. This is the
        one admission gate every fold shares, so that a rule proven necessary at one site cannot be missing
        at another — the fold surface acquired its divergent hand-rolled checks precisely because each
        transform owned its own.

        Three questions must all answer yes:

        - The callee is still the built-in it is spelled as. A named callee (`parseInt(...)`,
          `String.fromCharCode(...)`) is judged by `trusted_intrinsic` on its root name; a call on a
          literal receiver is judged by `trusted_prototype` on the type that literal's syntax fixes; and a
          call on another call — a chain link — is judged by asking this whole question of that inner call.
          `receiver_type` covers the remaining case, a caller holding an already-evaluated receiver whose
          type it knows and this model does not.
        - Every function-valued argument writes nothing outside itself. `is_literal_replaceable` is the
          right predicate: the fold runs the call and writes the value it computed as a literal, so a
          callback that throws or calls something this model cannot name loses nothing — the run throws
          or makes that call, and the interpreter refuses a function it reaches that writes. A callback
          that mutates a fresh local and returns it — the `reduce` accumulator idiom — is not pure, but
          that mutation is the value being computed.
        - Nothing in the argument list is itself a call this gate does not also clear, so admitting an outer
          call cannot smuggle in an inner one. A nested built-in (`Math.floor(Math.abs(-1.7))`) is fine
          precisely because the same questions are asked of it.
        - No part of the call stores anything the residual would go on to read. The fold deletes the
          whole expression, so a store is lost wherever in it the store was written — an argument, the
          receiver, or the computed key naming the method; see `_call_stores_nothing`.

        Trust is not evaluability, and this answers only the first. `trusted_intrinsic` says `unknownFn` is
        undisturbed — true, and no help, since no such built-in exists to fold. Whether a callee can
        actually be evaluated is the caller's question, answered by its own registry lookup before it asks
        this one; conflating the two is what let a registry entry exist with no matching trust rule.

        The first question is asked of the whole program, or at a point where *trust* is given: the
        `AnchoredTrust` of that point answers it, for the call and for every call nested in its
        arguments.
        """
        if trust is None:
            if not self._callee_is_trusted(node, receiver_type):
                return False
        elif not trust.callee(node, receiver_type):
            return False
        if not self._call_stores_nothing(node):
            return False
        return all(self._argument_is_admissible(arg, trust) for arg in node.arguments)

    def _call_stores_nothing(self, node: JsCallExpression) -> bool:
        """
        Whether the parts of *node* that name what is being called store anything: the receiver it is
        called on, and the computed key that says which method. The fold deletes the whole call
        expression, so a store written into either is lost exactly as one written into an argument is,
        and `Math[v = 'floor'](1.9)` drops the write to `v` while answering `1`.

        A receiver that is itself a call is not asked here. It is a link in a chain, and
        `_callee_is_trusted` already puts it through this same gate in full, where its own receiver,
        key and arguments are each accounted for.
        """
        callee = strip_parens(node.callee)
        if not isinstance(callee, JsMemberExpression):
            return True
        base = strip_parens(callee.object)
        if not isinstance(base, JsCallExpression) and not self._stores_nothing(base):
            return False
        return not callee.computed or self._stores_nothing(callee.property)

    def _callee_is_trusted(self, node: JsCallExpression, receiver_type: type | None) -> bool:
        callee = strip_parens(node.callee)
        if isinstance(callee, JsIdentifier):
            return self.trusted_intrinsic(callee) is not None
        if not isinstance(callee, JsMemberExpression):
            return False
        base = strip_parens(callee.object)
        if isinstance(base, JsIdentifier):
            return self.trusted_intrinsic(base) is not None
        if isinstance(base, JsCallExpression):
            # A chained call (`Buffer.from(x).toString('hex')`, `[1, 2].map(f).join('')`) has no name at
            # this link. Its receiver is whatever the inner call returned, so it is trustworthy exactly
            # when that inner call is admissible in full — including its arguments, since an effectful
            # argument to the inner link is just as observable as one to the outer.
            return self.call_is_foldable(base)
        literal_type = _LITERAL_RECEIVER_TYPES.get(type(base))
        if literal_type is not None:
            return self.trusted_prototype(literal_type)
        if receiver_type is None:
            return False
        return self.trusted_prototype(receiver_type)

    def _argument_is_admissible(self, arg: Node | None, trust: AnchoredTrust | None = None) -> bool:
        """
        Whether *arg* may be evaluated as part of a fold that then replaces the whole call, deleting
        the argument's text along with it.

        A function-valued argument is judged by what calling it would do, because the call is what the
        fold performs. A call is judged by this same gate in full, so that admitting an outer call
        cannot smuggle in an inner one. Everything else is judged by whether evaluating it can be
        dropped at all, which is the question `is_side_effect_free` already answers over the whole
        subtree — and it is the argument's *subtree* that matters, because a store need not be the
        argument itself. `Math.floor(v = 4)` is only the plainest spelling of it; the same store hides
        in a summand, a comma operand, a template substitution, and a compound or logical assignment,
        each of which the fold would delete while the residual keeps reading the old value.
        """
        node = strip_parens(arg)
        if isinstance(node, FUNCTION_NODES):
            summary = self.summary_of(node)
            return summary.is_literal_replaceable
        if isinstance(node, JsCallExpression):
            return self.call_is_foldable(node, trust=trust)
        return self._stores_nothing(node)

    def _stores_nothing(self, node: Node | None) -> bool:
        """
        Whether evaluating the expression *node* performs no store, so that a fold which replaces it
        with the value it computed loses nothing a later statement could read.

        A fold deletes the expression it replaces. Where that expression assigned, updated or deleted
        something, the store went with it and the residual program keeps reading the old value, which
        is what makes `Math.floor(v = 4)` answer `4` and leave `v` at `0`. The store is rarely the
        whole argument — it hides in a summand, a comma operand, a template substitution, a compound
        or a logical assignment — so the question is asked of the whole subtree and not of the shape
        at its root.

        A `yield` or an `await` is refused under the same heading: neither stores, but both hand
        control somewhere that can, and a fold that runs them decides when they resume.

        A function written down inside the expression stores nothing by being evaluated, since it is a
        value and only calling it could store; its body is therefore not walked.

        A call is refused when its callee can be named and that callee is known to write. It is
        admitted when the callee cannot be named, which is where this predicate stops being a proof:
        `s.charCodeAt(i)` on a parameter resolves to nothing this model can summarize and stores
        nothing, and refusing every unnameable call would decline the string decoders this tool exists
        to read. A `new` expression is admitted on the same terms. Admitting them is what the gate did
        for every call in this position before, so the rule only ever narrows what folds.
        """
        if node is None:
            return True
        pending: list[Node] = [node]
        while pending:
            current = pending.pop()
            if isinstance(current, FUNCTION_NODES):
                continue
            if isinstance(current, (JsAssignmentExpression, JsUpdateExpression)):
                return False
            if isinstance(current, JsUnaryExpression) and current.operator == 'delete':
                return False
            if isinstance(current, (JsYieldExpression, JsAwaitExpression)):
                return False
            if isinstance(current, JsCallExpression):
                callee = self.unambiguous_callee(current)
                if callee is not None and self.summary_of(callee).written_bindings:
                    return False
            pending.extend(current.children())
        return True


def _intrinsics_pristine(model: SemanticModel) -> bool:
    """
    Whether the program leaves every trusted intrinsic untouched: it neither reassigns an intrinsic
    root nor writes a property on one
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.writes_a_trusted_root`), nor shadows one
    with a binding of its own, nor contains a reflection surface through which an intrinsic could
    be replaced at runtime, nor stores a property on the global object under a runtime key, which
    may replace an intrinsic the same way. Only then may a call to a registry intrinsic be trusted
    to behave as specified.
    """
    if model.has_reflection_surface() or model.has_opaque_global_write():
        return False
    if any(name in model.root_scope.bindings for name in PURE_INTRINSIC_ROOTS):
        return False
    return not model.writes_a_trusted_root()


def _global_installs(model: SemanticModel) -> GlobalInstalls:
    """
    What the program installs that a read or a store of a global name may run. A property read on
    the global object is free of user getters where it is pristine: the program exposes no
    reflective surface through which an accessor could be installed at runtime, stores nothing on
    the global object under a runtime key, which may give the read property a new value or setter,
    writes no bare `__proto__` no declaration binds, which swaps the prototype of the global object,
    and its code installs none (`refinery.lib.scripts.js.analysis.model.SemanticModel.installs_in_code`).
    Only under this precondition may a read of a trusted global data property be treated as
    effect-free. An accessor installed under one key is found by a name of that key alone, so the
    keys of the installs are listed.
    """
    if model.has_reflection_surface() or model.has_opaque_global_write():
        return ANY_INSTALL
    proto = model.root_scope.bindings.get('__proto__')
    if proto is not None and proto.kind is BindingKind.IMPLICIT_GLOBAL and proto.writes:
        return ANY_INSTALL
    return model.installs_in_code()


class AnchoredTrust:
    """
    The questions whether the built-ins are still the language's, asked at one point of the program,
    the anchor. Each is the program-wide question of the `EffectModel`, or, where the tampering
    oracle vouches that no built-in was replaced before the anchor runs (*oracle*), its per-name arm
    alone: the oracle has answered the reflection terms at the anchor, and the writes the text
    attributes to a name are what remains. This is the composition the oracle's consumers share, so
    no consumer asks a per-name arm without the oracle having cleared its point. The oracle is asked
    once, and only where a program-wide question refuses. *loads* says whether code the text does
    not hold may have been loaded before the anchor, which may have set up a global name. Built by
    `refinery.lib.scripts.js.analysis.tampering.TamperingModel.trust_at`, and for no point at all by
    `EffectModel.program_trust`.
    """

    def __init__(self, effects: EffectModel, oracle: Callable[[], bool], loads: Callable[[], bool]):
        self._effects = effects
        self._oracle = oracle
        self._loads = loads
        self._cleared: bool | None = None

    @property
    def cleared(self) -> bool:
        """
        Whether the oracle vouches for the anchor.
        """
        if (cleared := self._cleared) is None:
            self._cleared = cleared = self._oracle()
        return cleared

    def intrinsic(self, node: Node | None) -> str | None:
        """
        `EffectModel.trusted_intrinsic` at the anchor.
        """
        effects = self._effects
        if (name := effects.trusted_intrinsic(node)) is not None:
            return name
        return effects.intrinsic_name_unwritten(node) if self.cleared else None

    def intrinsic_name(self, name: str) -> bool:
        """
        `EffectModel.trusted_intrinsic_name` at the anchor.
        """
        effects = self._effects
        if effects.trusted_intrinsic_name(name):
            return True
        return self.cleared and name not in effects._globals_written

    def global_typeof(self, name: str) -> str | None:
        """
        What `typeof name` yields at the anchor, for a name that resolves to no binding there: the
        answer of the host (`typeof_of_global`), where the name is still the host's at the anchor
        (`intrinsic_name`) and no code the text does not hold may have been loaded before it.
        """
        folded = typeof_of_global(name, self._effects.model.environment)
        if folded is None or not self.intrinsic_name(name) or self._loads():
            return None
        return folded

    def reads_the_clock(self, node: Node | None) -> bool:
        """
        Whether *node* reads the host's clock and does nothing else: `Date.now()`, `getTime()` of a
        `new Date()`, or `Date.prototype.getTime.call(new Date())`, with no argument but that date,
        where `Date` is the built-in at the anchor (`intrinsic`) and, in the last form, so is the
        `call` of every function (`prototype`).
        """
        call = strip_parens(node)
        if not isinstance(call, JsCallExpression) or call.optional:
            return False
        method = strip_parens(call.callee)
        if not isinstance(method, JsMemberExpression) or method.optional:
            return False
        receiver = strip_parens(method.object)
        if key_is(method, _CALL, NO_IS_STRICTER):
            return (
                len(call.arguments) == 1
                and isinstance(receiver, JsMemberExpression)
                and key_is(receiver, _GET_TIME, NO_IS_STRICTER)
                and isinstance(owner := strip_parens(receiver.object), JsMemberExpression)
                and key_is(owner, _PROTOTYPE, NO_IS_STRICTER)
                and self._constructs_the_date(call.arguments[0])
                and self.intrinsic(owner.object) == 'Date'
                and self.prototype(JsFunctionExpression)
            )
        if call.arguments:
            return False
        if key_is(method, _NOW, NO_IS_STRICTER):
            return self.intrinsic(receiver) == 'Date'
        return key_is(method, _GET_TIME, NO_IS_STRICTER) and self._constructs_the_date(receiver)

    def _constructs_the_date(self, node: Node | None) -> bool:
        """
        Whether *node* is `new Date()` without arguments, `Date` being the built-in at the anchor.
        """
        node = strip_parens(node)
        return (
            isinstance(node, JsNewExpression)
            and not node.arguments
            and self.intrinsic(node.callee) == 'Date'
        )

    def prototype(self, value_type: type) -> bool:
        """
        `EffectModel.trusted_prototype` at the anchor.
        """
        effects = self._effects
        if effects.trusted_prototype(value_type):
            return True
        return self.cleared and effects.prototype_name_unwritten(value_type)

    def chain(self, value_type: type) -> bool:
        """
        `EffectModel.read_chain_intact` at the anchor.
        """
        effects = self._effects
        if effects.read_chain_intact(value_type):
            return True
        return self.cleared and effects.chain_roots_unwritten(value_type)

    def callee(self, node: JsCallExpression, receiver_type: type | None = None) -> bool:
        """
        Whether the built-in the call *node* spells is still that built-in at the anchor: the trust
        leg of `EffectModel.call_is_foldable` there.
        """
        effects = self._effects
        if effects._callee_is_trusted(node, receiver_type):
            return True
        return self.cleared and effects.call_names_an_unwritten_builtin(node, receiver_type=receiver_type)

    def call_is_foldable(self, node: JsCallExpression, receiver_type: type | None = None) -> bool:
        """
        `EffectModel.call_is_foldable` at the anchor.
        """
        return self._effects.call_is_foldable(node, receiver_type=receiver_type, trust=self)


def build_effects(
    model: SemanticModel,
    dominance: DominanceModel | None = None,
    intrinsic_writes: IntrinsicWrites | None = None,
    settlement: ConversionSettlement | None = None,
    refusals: UnfollowedWriteRefusals | None = None,
) -> EffectModel:
    """
    Build the `EffectModel` for a script's `refinery.lib.scripts.js.analysis.model.SemanticModel`,
    sharing *dominance* when the caller holds one so the two models order the same tree through one
    control-flow layer. A `None` is not a refusal: the model builds its own the first time a summary
    must order a binding's temporal dead zone. *intrinsic_writes* is shared the same way, so the
    effect and ordering layers read one scan of what the program writes on the intrinsics; a `None`
    builds it here. *settlement* is the record of the deobfuscation run the model serves, which
    `EffectModel.function_conversion_untouched` reads; without one that question refuses wherever
    it would wait for the run to settle. *refusals* is that run's record of the questions
    `EffectModel.builtin_writes_followed` answered no.
    """
    return EffectModel(model, dominance, intrinsic_writes, RunRecords(settlement, refusals))
