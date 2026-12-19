"""
Inline trivial function call wrappers.

A call wrapper is a small function whose only purpose is to forward a call to another function
after rearranging or arithmetically transforming its arguments. This is a common obfuscation
technique that adds a layer of indirection around every call site. The transformer detects these
wrappers and substitutes each call site with the inlined return expression.
"""
from __future__ import annotations

from collections import Counter
from typing import NamedTuple

from functools import partial

from refinery.lib.scripts import Node, _replace_in_parent, is_attached
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.model import (
    SemanticModel,
    is_direct_eval_call,
    is_use_position,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import (
    BatchedUnitTransformer,
    arguments_substitutable,
    expression_a_call_answers,
    is_closed_expression,
    is_literal,
    is_simple_expression,
    names_used_under_a_nested_scope,
    substitute_params,
)
from refinery.lib.scripts.js.model import (
    JsCallExpression,
    JsFunctionDeclaration,
    JsIdentifier,
    JsScript,
)


class _WrapperInfo(NamedTuple):
    """
    Describes a detected call wrapper function. *multi_use* holds the parameters read more than once
    by the return expression: substituting anything but a simple, identity-stable argument for one
    of these would evaluate the argument once per read, splitting one value into distinct copies.
    *deferred* holds the parameters read inside a function nested in the return expression, where a
    substituted argument would no longer evaluate at the call but on each later run of that body;
    only a literal argument reads the same there. *unused* holds the parameters the return
    expression never reads, whose argument the inline drops: a dropped argument that may throw a
    `ReferenceError` would mute the throw the call raised, so its inline is refused.
    """
    node: JsFunctionDeclaration
    name: str
    param_names: list[str]
    return_expression: Node
    multi_use: frozenset[str]
    deferred: frozenset[str]
    unused: frozenset[str]


def _detect_wrapper(node: JsFunctionDeclaration) -> _WrapperInfo | None:
    """
    Test whether a function declaration is a trivial wrapper. Two forms are recognized:

    1. **Call wrappers** (one or more parameters): the body is a single return of a call expression
       whose arguments are closed over the wrapper's parameters and literal constants.
    2. **Constant functions** (zero parameters): the body is a single return of an expression that
       is closed (no free variables — only literal constants).

    A body that evaluates anything ahead of its return is neither.

    Neither is recognized where a call to the function answers a wrapper around the return
    expression rather than the expression itself, which
    `refinery.lib.scripts.js.deobfuscation.helpers.expression_a_call_answers` decides, nor where
    the return expression is a direct `eval`, which reads the scope it is written in and would
    read the scope of each call site instead.
    """
    if node.id is None:
        return None
    answered = expression_a_call_answers(node)
    if answered is None or (expr := answered.sole_expression) is None:
        return None
    param_names = answered.param_names
    if is_direct_eval_call(expr):
        return None
    if param_names:
        if not isinstance(expr, JsCallExpression):
            return None
        if not isinstance(expr.callee, JsIdentifier):
            return None
        allowed_names = set(param_names) | {expr.callee.name}
        for arg in expr.arguments:
            if not is_closed_expression(arg, allowed_names):
                return None
    else:
        if not is_closed_expression(expr, set()):
            return None
    uses = Counter(
        n.name for n in expr.walk()
        if isinstance(n, JsIdentifier) and is_use_position(n)
    )
    multi_use = frozenset(name for name in param_names if uses[name] > 1)
    deferred = frozenset(param_names) & names_used_under_a_nested_scope(expr)
    unused = frozenset(name for name in param_names if uses[name] == 0)
    return _WrapperInfo(node, node.id.name, param_names, expr, multi_use, deferred, unused)


class _Inline(NamedTuple):
    """
    A call a look decided to inline, and the copy of the expression it is replaced by.
    """
    call: JsCallExpression
    replacement: Node


class JsCallWrapperInliner(BatchedUnitTransformer[_Inline]):
    """
    Detect trivial call wrapper functions and inline them at every call site the wrapper's value has
    reached. A function declared in the scope it names has that value before any statement runs, so
    every call site qualifies; one Annex B copies into the scope around a block has it only from the
    declaration onwards, and a call written before that reads `undefined` and throws.

    The pass looks at one unit of the semantic model at a time and decides in a batch
    (`refinery.lib.scripts.js.deobfuscation.helpers.BatchedUnitTransformer`): the look at a unit
    decides about every call of its code, judging the function the call reaches a wrapper by its
    code (`_detect_wrapper`) and leaving one that forwards to itself through a chain of wrappers,
    each read by its code too, once per look (`_Judged`). The copy of the expression a call is
    replaced by is made when the call is decided, and the calls are inlined once the last look of
    the sweep ends, in the order they were decided: a call before the calls in its arguments, which
    its copy carries.

    A decision reads the code of the wrapper, the arguments of the call, whether they are free of
    effects, and whether the wrapper and the name it forwards to hold their values where the call
    runs; the copy reads the arguments whole, the functions written in them included, so a look
    that inlines a call reads the code below its unit. An inline replaces one call by a copy: the
    calls not yet inlined keep their arguments and their order, and no declaration moves, so a
    decision valid on the tree the sweep started on is valid on the tree it leaves. A call inside
    the arguments of another goes with it, and the copy is decided again in the next run.
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript):
            return
        cache = model_cache(self, program)
        judged = _Judged()
        for node in self.code_of(unit):
            if isinstance(node, JsCallExpression) and (replacement := self._inlined(node, cache, judged)) is not None:
                cache.model.noting_the_code_below(unit)
                self._submit(_Inline(node, replacement))

    def _apply_plan(self, plan: _Inline) -> None:
        """
        Inline the call of *plan* where the tree still holds it.
        """
        if is_attached(plan.call) and _replace_in_parent(plan.call, plan.replacement):
            self.mark_changed()

    def _inlined(
        self,
        call: JsCallExpression,
        cache: ModelCache,
        judged: _Judged,
    ) -> Node | None:
        """
        The expression *call* is replaced by, a copy of what the wrapper it reaches forwards to with
        the arguments of the call in place of the parameters, or `None` where the call is left.
        """
        callee = call.callee
        if not isinstance(callee, JsIdentifier):
            return None
        model = cache.model
        if not isinstance(target := model.singular_value(model.resolve(callee)), JsFunctionDeclaration):
            return None
        info = judged.wrapper(target, cache)
        if info is None or judged.forwards_to_itself(info, cache):
            return None
        effects = cache.effects
        if not cache.dominance.callee_established_before(call):
            return None
        if not arguments_substitutable(call.arguments, info.param_names):
            return None
        if not all(effects.is_side_effect_free(a) for a in call.arguments):
            return None
        if any(
            name in info.unused
            and not effects.is_side_effect_free(
                argument,
                reads_may_throw=True,
                read_established=cache.read_established,
            )
            for name, argument in zip(info.param_names, call.arguments)
        ):
            return None
        if not all(
            is_simple_expression(argument)
            for name, argument in zip(info.param_names, call.arguments)
            if name in info.multi_use
        ):
            return None
        if not all(
            is_literal(argument)
            for name, argument in zip(info.param_names, call.arguments)
            if name in info.deferred
        ):
            return None
        model = cache.model
        if not model.reading_the_code_below(target, partial(self._forwarded_callee_reaches, model, info, call)):
            return None
        return model.reading_the_code_below(target, partial(self._copy_forwarded_by, info, call, cache))

    def _copy_forwarded_by(self, info: _WrapperInfo, call: JsCallExpression, cache: ModelCache) -> Node:
        """
        A copy of the expression the wrapper *info* describes returns, with the arguments of *call*
        in place of its parameters.
        """
        return substitute_params(
            info.return_expression,
            info.node.params,
            call.arguments,
            transformer=self,
            held=cache,
        )

    @staticmethod
    def _forwarded_callee_reaches(
        model: SemanticModel, info: _WrapperInfo, call: JsCallExpression,
    ) -> bool:
        """
        Whether the free name the wrapper's return expression calls resolves, from *call*'s scope,
        to the same binding it reads at the wrapper — so that the forwarded name does not get
        captured by a local of that name at the destination. A callee that is one of the wrapper's
        own parameters is substituted by the argument and carries no name into the destination, and
        a callee that is not a bare name — a constant wrapper's body may call through a
        literal — carries none either; neither places a constraint.
        """
        expr = info.return_expression
        if not isinstance(expr, JsCallExpression):
            return True
        callee = expr.callee
        if not isinstance(callee, JsIdentifier) or callee.name in info.param_names:
            return True
        return model.looked_up_from(callee.name, model.scope_of(call)) is model.resolve(callee)


class _Judged:
    """
    The functions one look judged by their code: which are wrappers (`_detect_wrapper`), and which
    of those forward to themselves through a chain of wrappers.
    """

    def __init__(self):
        self._wrappers: dict[int, _WrapperInfo | None] = {}
        self._cycles: dict[int, bool] = {}

    def wrapper(self, function: JsFunctionDeclaration, cache: ModelCache) -> _WrapperInfo | None:
        """
        The wrapper *function* is (`_detect_wrapper`), read off its code.
        """
        key = id(function)
        if key not in self._wrappers:
            self._wrappers[key] = cache.model.reading_the_code_below(function, partial(_detect_wrapper, function))
        return self._wrappers[key]

    def forwards_to_itself(self, info: _WrapperInfo, cache: ModelCache) -> bool:
        """
        Whether the wrapper *info* describes lies on a cycle of wrapper-to-wrapper forwarding, where
        inlining would never bottom out: a wrapper whose body forwards to itself, directly or through
        a chain of other wrappers (`W -> V -> W`). Each call wrapper forwards to at most one
        statically resolvable callee, so the forwarding graph is functional and the wrapper lies on
        a cycle exactly when following its single edge returns to it. Inlining such a wrapper would
        regenerate an equivalent call on every pass and the fold loop would never terminate.
        """
        start = info.node
        if (known := self._cycles.get(id(start))) is not None:
            return known
        seen: set[int] = set()
        cursor: _WrapperInfo | None = info
        cycle = False
        while cursor is not None:
            expr = cursor.return_expression
            if not isinstance(expr, JsCallExpression):
                break
            target = cache.model.reading_the_code_below(cursor.node, partial(cache.effects.static_callee, expr))
            if target is start:
                cycle = True
                break
            if not isinstance(target, JsFunctionDeclaration) or id(target) in seen:
                break
            seen.add(id(target))
            cursor = self.wrapper(target, cache)
        self._cycles[id(start)] = cycle
        return cycle
