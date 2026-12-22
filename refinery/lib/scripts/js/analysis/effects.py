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

The public surface — `refinery.lib.scripts.js.analysis.summaries.EffectSummary`,
`EffectModel.summary_of`, `EffectModel.is_pure_call`, `build_effects` — is representation-agnostic
and keyed to AST node identity, matching the model's contract so a later control-flow layer can
sharpen the same answers without changing callers. The judgments that read no summary
(`refinery.lib.scripts.js.analysis.judgments.EffectJudgments`) are the base of the model.
"""
from __future__ import annotations

from typing import Callable, Iterator

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.conversions import ConversionSettlement
from refinery.lib.scripts.js.analysis.dominance import DominanceModel
from refinery.lib.scripts.js.analysis.environment import typeof_of_global
from refinery.lib.scripts.js.analysis.evaluation import walk_scope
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
)
from refinery.lib.scripts.js.analysis.model import (
    FUNCTION_NODES,
    Binding,
    SemanticModel,
    forwarded_operands,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind, ReadNotes, read_path, take
from refinery.lib.scripts.js.analysis.summaries import (
    EffectState,
    EffectSummary,
    build_summaries,
    effect_state,
    global_installs,
    intrinsics_pristine,
)
from refinery.lib.scripts.js.keys import (
    NO_IS_STRICTER,
    KeyAssumptions,
    key_is,
)
from refinery.lib.scripts.js.model import (
    LOGICAL_ASSIGNMENT_OPERATORS,
    JsArrayExpression,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsAwaitExpression,
    JsBinaryExpression,
    JsBooleanLiteral,
    JsCallExpression,
    JsConditionalExpression,
    JsFunctionExpression,
    JsFunctionNode,
    JsIdentifier,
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
    JsUnaryExpression,
    JsUpdateExpression,
    JsYieldExpression,
    strip_parens,
)
from refinery.lib.scripts.js.values import (
    COERCING_BINARY_OPERATORS,
    COERCING_UNARY_OPERATORS,
)

_CALL = frozenset({'call'})
_NOW = frozenset({'now'})
_GET_TIME = frozenset({'getTime'})
_PROTOTYPE = frozenset({'prototype'})


def _is_safe_property_base(node: Node, defunct: set[str] | None = None) -> bool:
    """
    Whether a property access on *node* cannot run a custom getter without consulting any model: only an
    identifier in *defunct*, which names a binding being removed, so whatever getters it carries are
    irrelevant to the code that remains.

    No literal qualifies here, though the syntax of one fixes its type. Every property read walks a
    prototype chain the program can patch — `Object.defineProperty(Array.prototype, 'k', { get: … })` makes
    `[1, 2].k` run user code, and `Object.prototype` roots the chain of even a primitive — so the question
    cannot be answered from syntax at all. It needs the write scan, which only a model has, and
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


_NameHoldsNoObject = Callable[[JsIdentifier], bool]


def _value_leaves(node: Node | None) -> Iterator[Node | None]:
    """
    Every node that may give *node* its value, looking through the forms that hand the value of an
    operand on (`refinery.lib.scripts.js.analysis.model.forwarded_operands`): a parenthesis and a
    sequence the expression they group or end with, a logical operator and a conditional each
    operand that may supply their answer, and a plain assignment the value it stores. A logical
    assignment may answer the value its target held before, which no operand of it spells, so it is
    a leaf of its own.
    """
    pending = [node]
    while pending:
        cursor = pending.pop()
        if isinstance(cursor, JsAssignmentExpression) and cursor.operator in LOGICAL_ASSIGNMENT_OPERATORS:
            yield cursor
        elif cursor is not None and (operands := forwarded_operands(cursor)) is not None:
            pending.extend(operands)
        else:
            yield cursor


def _is_a_primitive_by_its_form(node: Node | None) -> bool:
    """
    Whether *node* evaluates to a primitive by its own form, whatever its operands are: a literal
    of a primitive, and every unary, binary, update and template expression.
    """
    return isinstance(node, (
        JsStringLiteral,
        JsNumericLiteral,
        JsBooleanLiteral,
        JsNullLiteral,
        JsUnaryExpression,
        JsBinaryExpression,
        JsUpdateExpression,
        JsTemplateLiteral,
    ))


def _value_cannot_be_an_object(node: Node | None, holds_no_object: _NameHoldsNoObject | None = None) -> bool:
    """
    Whether the value *node* evaluates to is beyond doubt one of the primitives, so a coercion
    applied to it runs no code and asks no `valueOf` for anything: every node that may give it its
    value (`_value_leaves`) is a primitive by its own form, or a name *holds_no_object* answers
    for, which a caller with a model supplies (`EffectModel.holds_no_object`). A member read, a
    call, an allocation — anything whose value a program may make an object — is not decided here.
    """
    return all(
        _is_a_primitive_by_its_form(leaf) or (
            isinstance(leaf, JsIdentifier)
            and holds_no_object is not None
            and holds_no_object(leaf)
        )
        for leaf in _value_leaves(node)
    )


def _may_convert_an_object(node: Node, holds_no_object: _NameHoldsNoObject | None = None) -> bool:
    """
    Whether the operation of *node* itself, not of its operands, may convert an operand that is an
    object, which asks that object's `valueOf`, `toString` or `Symbol.toPrimitive`: code the operand
    carries. A converting unary operator, an update, an assignment that operates, and a converting
    binary operator other than a loose comparison with `null` do so unless their operands cannot be
    objects (`_value_cannot_be_an_object`); a template literal converts each value it holds to a
    string, and a computed member access its key to a property key. An `in` or an `instanceof`
    runs code of its right operand whatever it is (`_OBJECT_TESTING_BINARY_OPERATORS`).
    """
    if isinstance(node, JsUnaryExpression):
        return (
            node.operator in COERCING_UNARY_OPERATORS
            and not _value_cannot_be_an_object(node.operand, holds_no_object)
        )
    if isinstance(node, JsUpdateExpression):
        return not _value_cannot_be_an_object(node.argument, holds_no_object)
    if isinstance(node, JsAssignmentExpression) and node.operator not in ('=', *LOGICAL_ASSIGNMENT_OPERATORS):
        return not (
            _value_cannot_be_an_object(node.left, holds_no_object)
            and _value_cannot_be_an_object(node.right, holds_no_object)
        )
    if isinstance(node, JsMemberExpression) and node.computed:
        return not _value_cannot_be_an_object(node.property, holds_no_object)
    if isinstance(node, JsBinaryExpression):
        if node.operator in _OBJECT_TESTING_BINARY_OPERATORS:
            return True
        return (
            node.operator in COERCING_BINARY_OPERATORS
            and not _comparison_with_null(node)
            and not (
                _value_cannot_be_an_object(node.left, holds_no_object)
                and _value_cannot_be_an_object(node.right, holds_no_object)
            )
        )
    if isinstance(node, JsTemplateLiteral):
        return not all(_value_cannot_be_an_object(value, holds_no_object) for value in node.expressions)
    return False


class _SideEffectScan:
    """
    The recursive engine behind `side_effect_free`. It holds the fixed policy — the callables and the
    *defunct* set — so that only the per-node `discarded` flag threads down the recursion, and every
    consumed sub-expression is scanned with `discarded` reset to false by default.

    `discarded` is true where the value being scanned is thrown away by the enclosing context,
    which lets a top-level call be cleared by the more permissive *call_pure_discarded* — one that
    tolerates a write the call confines to its own returned value
    (`refinery.lib.scripts.js.analysis.summaries.EffectSummary.mutates_returned_local`), since a
    discarded result can never expose it. It is propagated only into positions that are themselves
    discarded whenever the whole is: the expression a parenthesis groups, and every element of a
    sequence (each but the last is always discarded; the last inherits the sequence's own fate). It
    is reset for every operand whose value is consumed — a call argument, a unary/binary operand, a
    member base, a conditional branch — because a call nested there does have its result used, so a
    mutation it confines to that result must still count.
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
        holds_no_object: _NameHoldsNoObject | None = None,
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
        self.holds_no_object = holds_no_object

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
            if self.coercions_may_write and _may_convert_an_object(node, self.holds_no_object):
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
            if self.coercions_may_write and _may_convert_an_object(node, self.holds_no_object):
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
                and not all(_value_cannot_be_an_object(argument, self.holds_no_object) for argument in node.arguments)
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
    holds_no_object: _NameHoldsNoObject | None = None,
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
    objects in the same way. A name is such a value where *holds_no_object* says so, which
    `EffectModel.is_side_effect_free` supplies as `EffectModel.holds_no_object`. A key the check
    reads as naming no poison-pill property without reading it is recorded in *assumptions*: the
    record of the model holding the answer, or `refinery.lib.scripts.js.keys.UNHELD` where no model
    holds it.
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
        holds_no_object,
        assumptions=assumptions,
    ).free(node, discarded)


class EffectModel(EffectJudgments):
    """
    Per-function effect summaries for one script, built over a
    `refinery.lib.scripts.js.analysis.model.SemanticModel`. Query a function's summary with
    `summary_of` and a call expression's purity with `is_pure_call`. Build through `build_effects`.

    A model is made of the judgments of its program that read no summary
    (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments`), over the models it reads as the
    cache serving it serves them (the semantic model *model*, the ordering model *dominance* and the
    write scan *intrinsic_writes*) and the records of the run that cache serves (*records*), with
    answers that start empty; and of what it works out of its program
    (`refinery.lib.scripts.js.analysis.summaries.EffectState`), which it is given as *state* where
    that was worked out before over the same semantic model and is worked out here otherwise.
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
            state = EffectState(intrinsics_pristine(model), global_installs(model))
        super().__init__(model, dominance, intrinsic_writes, records, state.intrinsics_pristine, state.installs)
        if built:
            composed = build_summaries(self)
            for part in composed.parts.values():
                model.assumed_keys.take(part.assumed)
            state = effect_state(state.intrinsics_pristine, state.installs, composed)
        self._state = state

    @property
    def state(self) -> EffectState:
        """
        What the model worked out of its program
        (`refinery.lib.scripts.js.analysis.summaries.EffectState`).
        """
        return self._state

    @read_path(ReadKind.SUMMARY, subject='func')
    def summary_of(self, func: Node) -> EffectSummary:
        """
        The effect summary of a function node (or the script). An unknown node is reported as impure.
        """
        return self._state.summaries.get(func, EffectSummary(calls_unknown=True))

    @read_path(ReadKind.SUMMARY, subject='func')
    def summarizes(self, func: Node) -> bool:
        """
        Whether `EffectModel.summary_of` answers for *func* with the summary of a run of the
        program, rather than with the summary of an unknown node, which records no write.
        """
        return func in self._state.summaries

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

    @read_path(ReadKind.WRITERS, subject='binding')
    def mutators_escape(self, binding: Binding) -> bool:
        """
        Whether some function that may write *binding* — itself or through a transitive callee — escapes
        (`function_escapes`), so a write to *binding* may occur at a point no call site enumerates. When
        true, the places *binding* changes cannot be pinned down, and a caller reasoning about where its
        value survives must treat it as volatile everywhere. Kept per binding with the notes of what
        finding it read. The functions are asked in the order a pass looks at units
        (`refinery.lib.scripts.analysis.units.UnitTree.in_look_order`), so that how many are asked
        before one escapes does not depend on where the nodes are held.
        """
        writers = self._state.writers.get(binding, ())
        return self._answers.mutators_escape.answer(
            binding,
            lambda _: any(map(self.function_escapes, self.model.units.in_look_order(writers))),
        )

    @read_path(ReadKind.WRITERS, subject='binding')
    def some_function_can_mutate(self, binding: Binding) -> bool:
        """
        Whether any function this file writes may write *binding*, itself or through a transitive
        callee. The answer a caller needs where a call runs a function it cannot name: not knowing
        which one runs, it has to reckon with every one that could.
        """
        return binding in self._state.writers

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
        Whether evaluating *call* and discarding its result has no observable effect. Like
        `EffectModel.is_pure_call` but resolved through
        `refinery.lib.scripts.js.analysis.summaries.EffectSummary.is_effect_free_when_discarded`,
        so a callee whose only residual effect is a write it confines to its returned value
        qualifies — that write is unobservable once the result is thrown away. A caller may use this
        only in a position it has proven discards the value.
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
        trust: Callable[[], AnchoredTrust] | None = None,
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
        the callee itself excuses — and unless code the model cannot read leaves every name the
        call and its run reach a function through holding that function where the call runs
        (`_names_hold_their_functions`), as the trust at the call answers, which *trust* gives
        where it is needed. Past that
        gate, an inline function-expression callee (defined at the call site, hence always in
        place) qualifies, and a call resolving to a single named local function qualifies when
        *callee_established* accepts it; an unresolved or ambiguous callee does not.

        The resolution, the intrinsic case, the dead-zone gate, and the inline-callee case live
        here so callers supply only the ordering judgments their layer can make. An ordering-free
        caller passes `binding_established = lambda binding: False`, which refuses any callee that
        reads an outer lexical binding, and no *trust*, which refuses a call through a name such
        code may rebind. This certifies establishment ONLY, not purity — a caller deciding whether
        a call may be dropped must conjoin it with `is_pure_call`, as `side_effect_free` does,
        since an established callee may still run an effectful body.
        """
        resolved = self._resolve_callee(call)
        if resolved is _PURE:
            return True
        if isinstance(resolved, Node):
            summary = self.summary_of(resolved)
            deferred = summary.dead_zone_reads
            if deferred and not all(binding_established(binding) for binding in deferred):
                return False
            callee = call.callee
            if isinstance(strip_parens(callee), (JsFunctionExpression, JsArrowFunctionExpression)):
                return self._names_hold_their_functions(None, resolved, summary, trust)
            name = self.model.resolve(callee) if isinstance(callee, JsIdentifier) else None
            return (
                name is not None
                and callee_established(name)
                and self._names_hold_their_functions(name, resolved, summary, trust)
            )
        return False

    def _names_hold_their_functions(
        self,
        name: Binding | None,
        function: Node,
        summary: EffectSummary,
        trust: Callable[[], AnchoredTrust] | None,
    ) -> bool:
        """
        Whether, where the call the trust *trust* gives is anchored at runs, *name*, the name the
        call reads its callee *function* through, still holds it, and so does every name the run
        of the callee reaches a function through (`EffectSummary.calls_through_a_global_name`):
        code the model cannot read may give such a name another function, and it does so only at
        the sites the trust orders against the call. The trust is asked for only where such code
        may rebind a name. Without a trust, a name such code may rebind refuses.
        """
        anchored: AnchoredTrust | None = None
        if name is not None and self.model.rewritable_by_code_it_cannot_read(name):
            if trust is None:
                return False
            anchored = trust()
            if anchored.function(name) is not function:
                return False
        if summary.calls_through_a_global_name and self.code_may_rebind_a_global_name():
            if trust is None:
                return False
            return (anchored or trust()).cleared
        return True

    def code_may_rebind_a_global_name(self) -> bool:
        """
        Whether the program holds code the model cannot read that may give a name code in the
        global scope finds another value: a reflection surface, a store on the global object under
        a key only the runtime knows, or a text the trusting model reads that spells a name.
        """
        model = self.model
        return model.has_reflection_surface() or model.has_opaque_global_write() or bool(model.trusted_text_sites().named)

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
            self.holds_no_object,
            assumptions=self.assumed_keys,
        )

    def holds_no_object(self, node: JsIdentifier) -> bool:
        """
        Whether the name *node* reads holds no object, so that converting what it reads runs no
        code. An object reaches a name only from a value that may be one, handed on through the
        names that copy it, so the question is whether such a value reaches the binding the read
        resolves to: every binding the walk meets has every one of its values spelled
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.binding_values`), and every node
        that may give one of those values (`_value_leaves`) is a primitive by its own form or a name
        whose binding the walk meets in turn. A binding the text spells no value for holds
        `undefined`, and names copying one another in a cycle hold only what enters the cycle. A
        read a `with` body governs resolves to no binding, since it may read a property of the
        object of the body. The answer is kept per binding, and a walk that finds no object keeps it
        for every binding it met, all of which it found holding none.
        """
        start = self.model.resolve(node)
        if start is None:
            return False
        return self._answers.holds_no_object.answer(start, lambda notes: self._binding_holds_no_object(start, notes))

    def _binding_holds_no_object(self, start: Binding, notes: ReadNotes) -> bool:
        model = self.model
        answers = self._answers.holds_no_object
        met = {start}
        pending = [start]
        while pending:
            values, complete = model.binding_values(pending.pop())
            if not complete:
                return False
            for value in values:
                for leaf in _value_leaves(value):
                    if _is_a_primitive_by_its_form(leaf):
                        continue
                    if not isinstance(leaf, JsIdentifier) or (source := model.resolve(leaf)) is None:
                        return False
                    if source in met:
                        continue
                    if (kept := answers.kept(source)) is not None:
                        take(kept[1])
                        if not kept[0]:
                            return False
                        continue
                    met.add(source)
                    pending.append(source)
        for binding in met:
            if binding is not start:
                answers.keep(binding, True, notes)
        return True

    def converts_no_object(self, node: Node) -> bool:
        """
        Whether evaluating *node* converts no operand that may be an object, which would run code
        that object carries (`_may_convert_an_object`). A call runs code that may convert anything.
        Code inside a function written in *node* does not run where *node* is evaluated and is not
        asked about. A pass that moves or copies an evaluation asks this where it cannot promise
        that the conversion runs once and in its place.
        """
        return not any(
            isinstance(part, (JsCallExpression, JsNewExpression, JsTaggedTemplateExpression))
            or _may_convert_an_object(part, self.holds_no_object)
            for part in walk_scope(node)
        )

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
        return self.cleared and not effects._name_written(name)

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

    def function(self, binding: Binding | None) -> JsFunctionNode | None:
        """
        `EffectModel.unambiguous_function` at the anchor. A name code the model cannot read may
        rebind
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.rewritable_by_code_it_cannot_read`)
        holds that function only where the oracle vouches for the anchor: the sites of such code
        are tampering sites, so none of them runs before the anchor, and an interpreted run from the
        anchor runs none of them.
        """
        effects = self._effects
        if binding is None or (function := effects.unambiguous_function(binding)) is None:
            return None
        if effects.model.rewritable_by_code_it_cannot_read(binding) and not self.cleared:
            return None
        return function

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
