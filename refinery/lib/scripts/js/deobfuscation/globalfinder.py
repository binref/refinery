"""
Resolve global-object-finder functions to `globalThis`.

A *global-object finder* is the common obfuscation idiom of a function that locates the host's global
object by probing a sequence of candidates — `globalThis`, `global`, `window`, `self`, `this`, or
closures returning them — validating each and returning the first that works. Because `globalThis` is
the global object in every standard host, a call to such a finder evaluates to the same value as the
identifier `globalThis`; rewriting the call as `globalThis` lets the surrounding reflection collapse and
leaves the finder unreferenced for
`refinery.lib.scripts.js.deobfuscation.unused.JsUnusedCodeRemoval` to drop.

This recognition is a *trusted* judgment rather than a static proof: a finder's success depends on which
globals the host defines, and its fallback path is not statically decidable, so "returns the global
object" holds only under the standard-host assumption the obfuscator itself relies on. The trust is the
same one `refinery.lib.scripts.js.deobfuscation.reflection.JsReflectionInlining` already applies when it
rewrites the `Function('return this')()` idiom to `globalThis`. It is confined by strict gates: every
return is global-object-valued, the function performs no observable write, every call it makes is rooted
at one of its own locals (never `console.log` or any other external), and it actually references a
global-object alias — so only a function that does nothing but compute the global object qualifies.
"""
from __future__ import annotations

from functools import partial
from typing import Sequence

from refinery.lib.scripts import Node, _replace_in_parent, is_attached
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.dominance import DominanceModel
from refinery.lib.scripts.js.analysis.effects import EffectModel
from refinery.lib.scripts.js.analysis.environment import GLOBAL_OBJECT_ALIASES
from refinery.lib.scripts.js.analysis.evaluation import walk_run
from refinery.lib.scripts.js.analysis.intrinsics import GLOBAL_OBJECT
from refinery.lib.scripts.js.analysis.model import (
    FUNCTION_NODES,
    Binding,
    BindingKind,
    SemanticModel,
    call_of,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS
from refinery.lib.scripts.js.deobfuscation.helpers import (
    BatchedUnitTransformer,
    coerces_uninterceptably,
    is_nullish,
    is_truthy,
    names_this_realms_global_object,
)
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsBlockStatement,
    JsBooleanLiteral,
    JsBreakStatement,
    JsCallExpression,
    JsConditionalExpression,
    JsContinueStatement,
    JsDoWhileStatement,
    JsEmptyStatement,
    JsExpressionStatement,
    JsForStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsIfStatement,
    JsLabeledStatement,
    JsLogicalExpression,
    JsMemberExpression,
    JsNewExpression,
    JsNullLiteral,
    JsNumericLiteral,
    JsReturnStatement,
    JsScript,
    JsSequenceExpression,
    JsStringLiteral,
    JsThisExpression,
    JsTryStatement,
    JsUnaryExpression,
    JsUpdateExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWhileStatement,
    strip_parens,
    wraps_return,
)

_CLOSURE_NODES = (JsFunctionExpression, JsArrowFunctionExpression)


class JsGlobalFinderInlining(BatchedUnitTransformer[JsCallExpression]):
    """
    Replace each call to a recognized global-object-finder function with the identifier `globalThis`.
    See the module documentation for the recognition criteria and the trust they rest on.

    The pass looks at one unit of the semantic model at a time and decides in a batch
    (`refinery.lib.scripts.js.deobfuscation.helpers.BatchedUnitTransformer`): it decides about a
    finder in the look at it, as one walk over the program judged each function once. A function a
    name holds where it stands (`_binding_naming`), read off the code it stands in, whose shape is
    that of a finder (`_may_be_a_finder`), read off its own code and that of the functions nested
    in it, and whose names are called with no argument outside it, read off the references of each
    (`_bare_calls_outside`), is judged reading the whole program
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`), with the
    calls it replaces (`_calls_of_a_finder`). The names of a function declared in a block are its
    own and the `var` each copy Annex B makes of it writes (`_names_holding`), through which the
    code after the block calls it. The calls are replaced once the last look of the sweep ends,
    and the run sweeps again after every sweep that replaced one: a function returning the call of
    a finder is a finder once that call reads `globalThis`.

    A decision reads whether the names of a finder hold it where its calls run, and whether
    `globalThis` reaches the host there. A replacement puts `globalThis` where the call of a finder
    stood, which answers the same object, so the program computes what it computed before and every
    decision of the sweep stays valid on the tree the sweep leaves. The models of that tree may say
    less than those of the tree the sweep started on: where the call handed what it answered to a
    call, `globalThis` now visibly hands the global object on, and the names of every other finder
    at the top read as written through it. Deciding every finder of a sweep before the first
    replacement lands keeps that from refusing the calls of the finders judged after it.
    """

    self_converging = True
    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})
    looks_at = FUNCTION_NODES

    def __init__(self):
        super().__init__()
        self._replaced = False

    def run(self, program: Node) -> None:
        """
        Sweep until a sweep replaces no call.
        """
        if not isinstance(program, JsScript):
            return
        while True:
            self._replaced = False
            self.sweep(program)
            if not self._replaced:
                return

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript) or not isinstance(unit, FUNCTION_NODES):
            return
        cache = model_cache(self, program)
        model = cache.model
        binding = model.reading_the_code_around(unit, partial(_binding_naming_where_it_stands, model, unit))
        if binding is None or not _may_be_a_finder(unit, model):
            return
        called = [
            (name, calls)
            for name in _names_holding(model, binding, unit)
            if (calls := model.reading_the_references_of(name, partial(_bare_calls_outside, model, name, unit)))
        ]
        if not called:
            return
        for call in model.reading_the_whole_program(partial(_calls_of_a_finder, unit, called, cache)):
            self._submit(call)

    def _apply_plan(self, plan: JsCallExpression) -> None:
        """
        Replace the call of a finder *plan* by `globalThis`, where the tree still holds it.
        """
        if is_attached(plan) and _replace_in_parent(plan, JsIdentifier(name='globalThis')):
            self.mark_changed()
            self._replaced = True


def _may_be_a_finder(function: Node, model: SemanticModel) -> bool:
    """
    Whether *function* has the shape of a finder (`_is_finder`): every `return` of its own code
    hands a value that may be the global object (`_returns_what_may_be_the_global_object`), which
    is read off that code alone, and it references a global-object alias and constructs nothing,
    which is read off its code and the code of the functions nested in it
    (`_references_an_alias_and_constructs_nothing`).
    """
    return (
        model.reading_the_code_of(function, partial(_returns_what_may_be_the_global_object, function))
        and model.reading_the_code_below(function, partial(_references_an_alias_and_constructs_nothing, function, model))
    )


def _bare_calls_outside(model: SemanticModel, binding: Binding, function: Node) -> list[JsCallExpression]:
    """
    Every call of a reference of *binding* that passes no argument and stands outside *function*,
    read off the references of *binding* and the code around them.
    """
    calls: list[JsCallExpression] = []
    for reference in model.references(binding):
        call = call_of(reference)
        if (
            isinstance(call, JsCallExpression)
            and not call.arguments
            and not call.is_descendant_of(function)
        ):
            calls.append(call)
    return calls


def _calls_of_a_finder(
    function: Node,
    called: list[tuple[Binding, list[JsCallExpression]]],
    cache: ModelCache,
) -> list[JsCallExpression]:
    """
    Where *function* is a finder (`_is_finder`), every call of *called*, which pairs each name
    holding it with the calls of that name that pass no argument outside it, made through a name
    that holds the function as its one value, that runs where the name holds it and from where
    `globalThis` reaches the host; no call otherwise. The judgment asks the effect and flow models
    and reads the names the function reads where they are declared and the functions they hold, so
    it reads the whole program.
    """
    model = cache.model
    held = [calls for binding, calls in called if model.singular_value(binding) is function]
    if not held or not _is_finder(function, cache):
        return []
    return [
        call for calls in held for call in calls
        if cache.dominance.callee_established_before(call) and model.bare_name_reaches_the_host('globalThis', call)
    ]


def _names_holding(model: SemanticModel, binding: Binding, function: Node) -> list[Binding]:
    """
    The names that may hold *function*, whose name where it stands is *binding*: *binding*, and,
    for a function declared in a block, the `var` each copy Annex B makes of it where the
    declaration runs writes
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.annex_b_copies_of`).
    """
    copies = model.annex_b_copies_of(binding) if isinstance(function, JsFunctionDeclaration) else ()
    return [binding, *(copy.var for copy in copies if copy.declaration is function)]


def _binding_naming(model: SemanticModel, function: Node) -> Binding | None:
    """
    The binding of the name that holds *function* where it stands: the name a declaration declares,
    the name a declarator gives it as its value, or the name a plain assignment stores it in.
    """
    parent = function.parent
    if isinstance(function, JsFunctionDeclaration) and function.id is not None:
        return model.binding_of(function.id)
    if isinstance(parent, JsVariableDeclarator) and parent.init is function and isinstance(parent.id, JsIdentifier):
        return model.binding_of(parent.id)
    if (
        isinstance(parent, JsAssignmentExpression)
        and parent.operator == '='
        and parent.right is function
        and isinstance(name := strip_parens(parent.left), JsIdentifier)
    ):
        return model.resolve(name)
    return None


def _binding_naming_where_it_stands(model: SemanticModel, function: Node) -> Binding | None:
    """
    The binding of the name that holds *function* where it stands (`_binding_naming`), read off the
    code it stands in.
    """
    if (parent := function.parent) is None:
        return None
    return model.reading_the_code_around(parent, partial(_binding_naming, model, function))


def _returns_what_may_be_the_global_object(function: Node) -> bool:
    """
    Whether the body of *function*, short of the units nested in it, holds a `return`, and every
    one hands a value that may be the global object (`_may_be_global_valued`).
    """
    body = getattr(function, 'body', None)
    if not isinstance(body, Node):
        return False
    returns = [
        node for node in body.walk_short_of(MODEL_UNITS.nested_kinds, MODEL_UNITS.is_unit)
        if isinstance(node, JsReturnStatement)
    ]
    return bool(returns) and all(_may_be_global_valued(node.argument) for node in returns)


def _may_be_global_valued(expression: Node | None) -> bool:
    """
    Whether *expression* has a shape `_GlobalValues.answers_it` may find to answer the global
    object, read off its code: `this`, a name, a call, or a choice between values of which one has
    such a shape.
    """
    expression = strip_parens(expression)
    if isinstance(expression, (JsThisExpression, JsIdentifier, JsCallExpression)):
        return True
    if isinstance(expression, JsLogicalExpression):
        return _may_be_global_valued(expression.left) or _may_be_global_valued(expression.right)
    if isinstance(expression, JsConditionalExpression):
        return _may_be_global_valued(expression.consequent) or _may_be_global_valued(expression.alternate)
    return False


def _references_an_alias_and_constructs_nothing(function: Node, model: SemanticModel) -> bool:
    """
    Whether the code of *function* or of a function nested in it references a global-object alias,
    and none of it constructs anything with `new`.
    """
    alias = False
    for node in function.walk():
        if isinstance(node, JsNewExpression):
            return False
        alias = alias or _is_global_alias(node, model)
    return alias


def _is_finder(func: Node, cache: ModelCache) -> bool:
    model = cache.model
    effects = cache.effects
    summary = effects.summary_of(func)
    if not summary.is_expression_replaceable:
        return False
    if not any(_is_global_alias(node, model) for node in func.walk()):
        return False
    for node in func.walk():
        if isinstance(node, JsNewExpression):
            return False
        if isinstance(node, JsCallExpression) and not _root_is_local(node.callee, func, model):
            return False
    returns = [node for node in walk_run(func) if isinstance(node, JsReturnStatement)]
    if not returns:
        return False
    if not _FinderThrowFreedom(func, model, effects, cache.dominance).certifies():
        return False
    this_is_global = _receiver_is_global(func, model, called_bare=True, lexical=False)
    values = _GlobalValues(func, cache, this_is_global, set())
    return all(ret.argument is not None and values.answers_it(ret.argument) for ret in returns)


def _receiver_is_global(
    function: Node,
    model: SemanticModel,
    *,
    called_bare: bool,
    lexical: bool,
) -> bool:
    """
    Whether `this` is the global object in the code of *function* when it is called. An arrow
    function has the `this` of the code around it, which *lexical* answers for. Any other function
    called with no receiver (*called_bare*) has the global object as its `this` in sloppy code and
    `undefined` in strict code, and one called as a method, `arr[0]()` among them, has the object it
    was read from.
    """
    if isinstance(function, JsArrowFunctionExpression):
        return lexical
    return called_bare and not model.may_run_as_strict(function)


class _GlobalValues:
    """
    Which expressions of the code of *func* answer the global object under the reading of a
    standard host the module documentation states, asking the models of *cache*, where
    *this_is_global* is whether `this` does there (`_receiver_is_global`), and *visiting* holds the
    closures whose returns are judged further up. A local of the code is one of its *holders* where
    a plain store gives it what answers the object: in a standard host the finder trusts that store
    to have run where the local is read, as it trusts the host to pass a test whose value nothing
    decides. What an operator falls back on where its first operand gives no value is no such trust:
    the code that spells a fallback says that the run may need it, so the fallback has to answer the
    object as well, unless the first operand is one that is never without it.
    """

    def __init__(self, func: Node, cache: ModelCache, this_is_global: bool, visiting: set[int]):
        model = cache.model
        self.func = func
        self.cache = cache
        self.model = model
        self.this_is_global = this_is_global
        self.visiting = visiting
        stores: list[tuple[Binding, Node | None]] = []
        for node in walk_run(func):
            if isinstance(node, JsVariableDeclarator) and node.init is not None and isinstance(node.id, JsIdentifier):
                binding = model.declarator_store_binding(node.id)
                value = node.init
            elif isinstance(node, JsAssignmentExpression) and node.operator == '=' and isinstance(node.left, JsIdentifier):
                binding = model.resolve(node.left)
                value = node.right
            else:
                continue
            if binding is not None and _binding_within(binding, func, model):
                stores.append((binding, value))
        self.holders: set[Binding] = set()
        changed = True
        while changed:
            changed = False
            for binding, value in stores:
                if binding not in self.holders and self.answers_it(value):
                    self.holders.add(binding)
                    changed = True

    def answers_it(self, expr: Node | None) -> bool:
        """
        Whether *expr* answers the global object: `this` where it is the object, a name of the
        object, a holder, a call of closures that each answer it, a choice whose every value does,
        `a && b` where `b` does and `a` is no value known to be falsy, as a standard host passes a
        test nothing decides, and `a || b` or `a ?? b` where `a` is never without the object
        (`_never_without_it`), or where `b` answers it and `a` answers the object or what the
        operator falls back on: a falsy value for `||` (`answers_it_or_nothing`), `null` or
        `undefined` for `??` (`answers_it_or_nullish`).
        """
        expr = strip_parens(expr)
        if isinstance(expr, JsThisExpression):
            return self.this_is_global
        if isinstance(expr, JsIdentifier):
            return names_this_realms_global_object(self.model, expr) or self.model.resolve(expr) in self.holders
        if isinstance(expr, JsLogicalExpression):
            if expr.operator == '&&':
                return (
                    self.answers_it(expr.right)
                    and expr.left is not None
                    and is_truthy(expr.left, self.cache) is not False
                )
            if self._never_without_it(expr.left):
                return True
            if expr.operator == '??':
                return self.answers_it_or_nullish(expr.left) and self.answers_it(expr.right)
            return self.answers_it_or_nothing(expr.left) and self.answers_it(expr.right)
        if isinstance(expr, JsConditionalExpression):
            return self.answers_it(expr.consequent) and self.answers_it(expr.alternate)
        if isinstance(expr, JsCallExpression):
            closures = _callee_closures(expr.callee, self.func, self.model)
            called_bare = not isinstance(strip_parens(expr.callee), JsMemberExpression)
            return bool(closures) and all(
                _closure_returns_global(
                    closure,
                    self.cache,
                    self.visiting,
                    _receiver_is_global(
                        closure,
                        self.model,
                        called_bare=called_bare,
                        lexical=self.this_is_global,
                    ),
                )
                for closure in closures
            )
        return False

    def answers_it_or_nothing(self, expr: Node | None) -> bool:
        """
        Whether *expr* answers the global object (`answers_it`) or a falsy value: a value known to
        be falsy (`refinery.lib.scripts.js.deobfuscation.helpers.is_truthy`), `a && b` where `b`
        does, since a falsy `a` is answered itself, and `a || b`, `a ?? b` and a choice where every
        value does.
        """
        expr = strip_parens(expr)
        if expr is None:
            return False
        if self.answers_it(expr) or is_truthy(expr, self.cache) is False:
            return True
        if isinstance(expr, JsLogicalExpression):
            if expr.operator == '&&':
                return self.answers_it_or_nothing(expr.right)
            return self.answers_it_or_nothing(expr.left) and self.answers_it_or_nothing(expr.right)
        if isinstance(expr, JsConditionalExpression):
            return self.answers_it_or_nothing(expr.consequent) and self.answers_it_or_nothing(expr.alternate)
        return False

    def answers_it_or_nullish(self, expr: Node | None) -> bool:
        """
        Whether *expr* answers the global object (`answers_it`), `null` or `undefined`: a value
        known to be one of the two (`refinery.lib.scripts.js.deobfuscation.helpers.is_nullish`),
        `a && b` and `a ?? b` where both do, since `a` is answered itself only where it is falsy or
        nullish, `a || b` where `a` answers the object or a falsy value and `b` does, and a choice
        where every value does.
        """
        expr = strip_parens(expr)
        if expr is None:
            return False
        if self.answers_it(expr) or self._is_nullish(expr):
            return True
        if isinstance(expr, JsLogicalExpression):
            if expr.operator == '||':
                return self.answers_it_or_nothing(expr.left) and self.answers_it_or_nullish(expr.right)
            return self.answers_it_or_nullish(expr.left) and self.answers_it_or_nullish(expr.right)
        if isinstance(expr, JsConditionalExpression):
            return self.answers_it_or_nullish(expr.consequent) and self.answers_it_or_nullish(expr.alternate)
        return False

    def _is_nullish(self, expr: Node) -> bool:
        """
        Whether *expr* is known to be `null` or `undefined`
        (`refinery.lib.scripts.js.deobfuscation.helpers.is_nullish`).
        """
        effects = self.cache.effects
        return bool(is_nullish(expr, self.model, lambda converted: coerces_uninterceptably(effects, converted)))

    def _never_without_it(self, expr: Node | None) -> bool:
        """
        Whether *expr* answers the global object with no trust in a store having run: `this` where
        it is the object, or a name of the object.
        """
        expr = strip_parens(expr)
        if isinstance(expr, JsThisExpression):
            return self.this_is_global
        return isinstance(expr, JsIdentifier) and names_this_realms_global_object(self.model, expr)


def _callee_closures(callee: Node | None, func: Node, model: SemanticModel) -> list[Node]:
    callee = strip_parens(callee)
    if isinstance(callee, _CLOSURE_NODES):
        return [callee]
    if isinstance(callee, JsIdentifier):
        return _function_declarations(model.resolve(callee), model)
    if isinstance(callee, JsMemberExpression):
        base = strip_parens(callee.object)
        if isinstance(base, JsIdentifier):
            return _array_closures(model.resolve(base), func, model)
    return []


def _array_closures(binding: Binding | None, func: Node, model: SemanticModel) -> list[Node]:
    value = strip_parens(_sole_value(binding, func, model))
    if not isinstance(value, JsArrayExpression):
        return []
    closures: list[Node] = []
    for element in value.elements:
        element = strip_parens(element)
        if not isinstance(element, _CLOSURE_NODES):
            return []
        closures.append(element)
    return closures


def _closure_returns_global(
    closure: Node,
    cache: ModelCache,
    visiting: set[int],
    this_is_global: bool,
) -> bool:
    """
    Whether calling *closure* answers the global object, where *this_is_global* is whether its
    `this` is the global object on that call (`_receiver_is_global`). What the body returns decides
    that only where the call answers what the body returned: an `async` closure answers a promise
    and a generator answers a generator object, neither of which is the global object however the
    body ends. `_is_finder` asks `is_expression_replaceable` of the finder itself, which cannot
    cover this — `refinery.lib.scripts.js.analysis.summaries.together` deliberately leaves
    `wraps_return` out, so a callee's wrapping never reaches its caller's summary.
    """
    if isinstance(closure, FUNCTION_NODES) and wraps_return(closure):
        return False
    if id(closure) in visiting:
        return False
    values = _GlobalValues(closure, cache, this_is_global, visiting | {id(closure)})
    body = getattr(closure, 'body', None)
    if isinstance(closure, JsArrowFunctionExpression) and not isinstance(body, JsBlockStatement):
        return values.answers_it(body)
    returns = [node for node in walk_run(closure) if isinstance(node, JsReturnStatement)]
    return bool(returns) and all(ret.argument is not None and values.answers_it(ret.argument) for ret in returns)


def _sole_value(binding: Binding | None, func: Node, model: SemanticModel) -> Node | None:
    """
    The one value *binding* holds, or `None` where no single one does: it has no spelled value,
    more than one, or a store that lands in it from a `var` declarator of the same name, which
    arrives only after the binding already held a value this function cannot spell — the object a
    `catch` threw, a `let` still in its dead zone — and nothing here orders the reads before that
    store against it.
    """
    if binding is None:
        return None
    values: list[Node] = []
    for decl in model.declarations_of(binding):
        parent = decl.parent
        if (
            isinstance(parent, JsVariableDeclarator)
            and parent.init is not None
            and not model.stores_elsewhere(decl)
        ):
            values.append(parent.init)
    for node in walk_run(func):
        if (
            isinstance(node, JsAssignmentExpression)
            and node.operator == '='
            and isinstance(node.left, JsIdentifier)
            and node.right is not None
            and model.resolve(node.left) is binding
        ):
            values.append(node.right)
    for write in model.writes_of(binding):
        if isinstance(write, JsIdentifier) and model.stores_elsewhere(write):
            return None
    return values[0] if len(values) == 1 else None


def _root_is_local(expr: Node | None, func: Node, model: SemanticModel) -> bool:
    expr = strip_parens(expr)
    if isinstance(expr, _CLOSURE_NODES):
        return True
    if isinstance(expr, JsIdentifier):
        return _binding_within(model.resolve(expr), func, model)
    if isinstance(expr, JsMemberExpression):
        return _root_is_local(expr.object, func, model)
    if isinstance(expr, JsCallExpression):
        return _root_is_local(expr.callee, func, model)
    return False


def _binding_within(binding: Binding | None, func: Node, model: SemanticModel) -> bool:
    if binding is None:
        return False
    func_scope = model.function_scope(func)
    return func_scope is not None and func_scope.contains(binding.scope)


class _FinderThrowFreedom:
    """
    Whether calling a recognized finder cannot raise a `ReferenceError` in any host, so replacing the
    call with `globalThis` drops no throw. The fold lifts the finder's return value and discards its
    body, unlike an expression replacement (`EffectSummary.is_expression_replaceable`), which reproduces
    a throw where the call stood; a finder that reads a host-conditional alias (`window`, `self`, `top`,
    `frames`, `global`) on a path some host runs would have that throw silently dropped.

    A read of such an alias is safe only where a host lacking it never evaluates the read: past a
    `globalThis` short-circuit that leaves it unevaluated, inside a `try` whose handler catches the
    throw, after an unconditional `return` that makes it unreachable, or as a `typeof`/`delete` operand,
    which `SemanticModel.read_may_throw` already answers cannot throw. `globalThis` and any bound local
    read the same way. A read of a `let`/`const`/`class` the finder itself declares throws while it
    stands in that binding's temporal dead zone, a `ReferenceError` in every host, so a bare read defers
    to `dominance.past_dead_zone` exactly as a called closure's dead-zone read does. The host-existence
    fact is not re-encoded here: each read defers to `read_may_throw`, each called closure to
    `EffectSummary.throws` for the host reads it makes and to the dominance model for a dead-zone read it
    defers, so this judgment is only the control flow deciding which of those reads a lacking host
    reaches. A construct not modelled here is refused, keeping the fold sound at the cost of at most a
    fold a host pin would recover; a binding target that is not a plain identifier — a destructuring or
    defaulted parameter, declarator, or catch clause, whose defaults and computed keys evaluate reads a
    lacking host reaches — is one such refusal.

    A `try` reaches its handler on any throw its block raises, not only a `ReferenceError`, and the walk
    proves only `ReferenceError`-freedom, never that the block cannot throw at all. So a present handler
    may run, and its body is what must be `ReferenceError`-free, unless nothing in the block can
    throw at all (`_never_leaves_for_a_handler`), as in `try { r = globalThis; }`; the block behind a
    handler is left unwalked, since the handler catches whatever it raises.

    One host read it cannot see through is one a called closure makes inside its own catching `try`:
    `EffectSummary.throws` is flow-insensitive and reports that read, so a finder calling such a closure
    is refused rather than folded. That is a recall loss, never an unsound fold.
    """

    def __init__(
        self, func: Node, model: SemanticModel, effects: EffectModel, dominance: DominanceModel
    ) -> None:
        self.func = func
        self.model = model
        self.effects = effects
        self.dominance = dominance

    def certifies(self) -> bool:
        if not all(isinstance(param, JsIdentifier) for param in getattr(self.func, 'params', ())):
            return False
        body = getattr(self.func, 'body', None)
        return isinstance(body, JsBlockStatement) and self._stmts(body.body)

    def _stmts(self, stmts: Sequence[Node]) -> bool:
        """
        The statements that can run, since a host read in one that never runs is one no host
        evaluates (`refinery.lib.scripts.analysis.dominance.DominatorModel.never_runs`). This is
        what lets the canonical finder fold once `typeof globalThis` has folded its guard away: the
        body is then a bare `return globalThis` ahead of the host-conditional arms, which never run.
        """
        return all(self.dominance.never_runs(stmt) or self._stmt(stmt) for stmt in stmts)

    def _stmt(self, stmt: Node | None) -> bool:
        if stmt is None or isinstance(stmt, (
            JsEmptyStatement, JsBreakStatement, JsContinueStatement, JsFunctionDeclaration,
        )):
            return True
        if isinstance(stmt, JsReturnStatement):
            return self._expr(stmt.argument)
        if isinstance(stmt, JsExpressionStatement):
            return self._expr(stmt.expression)
        if isinstance(stmt, JsVariableDeclaration):
            return all(
                isinstance(d.id, JsIdentifier) and self._expr(d.init)
                for d in stmt.declarations
            )
        if isinstance(stmt, JsBlockStatement):
            return self._stmts(stmt.body)
        if isinstance(stmt, JsLabeledStatement):
            return self._stmt(stmt.body)
        if isinstance(stmt, JsIfStatement):
            return (
                self._expr(stmt.test)
                and self._stmt(stmt.consequent)
                and self._stmt(stmt.alternate)
            )
        if isinstance(stmt, JsTryStatement):
            handler = stmt.handler
            if handler is not None:
                if handler.param is not None and not isinstance(handler.param, JsIdentifier):
                    return False
                block_ok = self._never_leaves_for_a_handler(stmt.block) or self._stmt(handler.body)
            else:
                block_ok = self._stmt(stmt.block)
            return block_ok and self._stmt(stmt.finalizer)
        if isinstance(stmt, JsForStatement):
            init = stmt.init
            init_ok = (
                self._stmt(init)
                if isinstance(init, JsVariableDeclaration)
                else self._expr(init)
            )
            return (
                init_ok
                and self._expr(stmt.test)
                and self._expr(stmt.update)
                and self._stmt(stmt.body)
            )
        if isinstance(stmt, (JsWhileStatement, JsDoWhileStatement)):
            return self._expr(stmt.test) and self._stmt(stmt.body)
        return False

    def _never_leaves_for_a_handler(self, block: Node | None) -> bool:
        """
        Whether no statement of *block* throws on any run
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.statement_cannot_throw`), so that a
        handler of the block never runs.
        """
        return isinstance(block, JsBlockStatement) and all(
            stmt.argument is None or self.model.evaluation_cannot_throw(stmt.argument)
            if isinstance(stmt, JsReturnStatement)
            else self.model.statement_cannot_throw(stmt, self._stores_past_the_dead_zone)
            for stmt in block.body
        )

    def _stores_past_the_dead_zone(self, store: JsAssignmentExpression) -> bool:
        """
        Whether *store* gives a `let` a value where its dead zone has ended.
        """
        if not isinstance(name := strip_parens(store.left), JsIdentifier):
            return False
        binding = self.model.resolve(name)
        return (
            binding is not None
            and binding.kind is BindingKind.LET
            and self.dominance.past_dead_zone(binding, name)
        )

    def _expr(self, expr: Node | None) -> bool:
        if expr is None:
            return True
        expr = strip_parens(expr)
        if isinstance(expr, JsIdentifier):
            if self.model.read_may_throw(expr):
                return False
            binding = self.model.lexical_binding_read(expr)
            return binding is None or self.dominance.past_dead_zone(binding, expr)
        if isinstance(expr, (
            JsThisExpression,
            JsNumericLiteral,
            JsStringLiteral,
            JsBooleanLiteral,
            JsNullLiteral,
            JsFunctionExpression,
            JsArrowFunctionExpression,
        )):
            return True
        if isinstance(expr, JsArrayExpression):
            return all(self._expr(element) for element in expr.elements)
        if isinstance(expr, (JsUnaryExpression, JsUpdateExpression)):
            operand = expr.operand if isinstance(expr, JsUnaryExpression) else expr.argument
            return self._expr(operand)
        if isinstance(expr, JsBinaryExpression):
            return self._expr(expr.left) and self._expr(expr.right)
        if isinstance(expr, JsLogicalExpression):
            if expr.operator in ('||', '??') and self._guaranteed_truthy(expr.left):
                return self._expr(expr.left)
            return self._expr(expr.left) and self._expr(expr.right)
        if isinstance(expr, JsConditionalExpression):
            return (
                self._expr(expr.test)
                and self._expr(expr.consequent)
                and self._expr(expr.alternate)
            )
        if isinstance(expr, JsSequenceExpression):
            return all(self._expr(part) for part in expr.expressions)
        if isinstance(expr, JsAssignmentExpression):
            return self._expr(expr.left) and self._expr(expr.right)
        if isinstance(expr, JsMemberExpression):
            key_ok = not expr.computed or self._expr(expr.property)
            return self._expr(expr.object) and key_ok
        if isinstance(expr, JsCallExpression):
            if not self._expr(expr.callee):
                return False
            if not all(self._expr(arg) for arg in expr.arguments):
                return False
            closures = _callee_closures(expr.callee, self.func, self.model)
            return bool(closures) and all(self._call_cannot_throw(c, expr) for c in closures)
        return False

    def _call_cannot_throw(self, closure: Node, call: JsCallExpression) -> bool:
        """
        Whether calling *closure* at *call* raises no `ReferenceError`. A host-conditional alias the
        closure reads is reported by its flow-insensitive `EffectSummary.throws`; a captured
        `let`/`const`/`class` it reads before that binding's declaration throws only in the binding's
        dead zone, so it is deferred per binding (`EffectSummary.dead_zone_reads`) and cleared here by
        ordering the call past every such declaration through the dominance model.
        """
        summary = self.effects.summary_of(closure)
        if summary.throws:
            return False
        return all(self.dominance.past_dead_zone(b, call) for b in summary.dead_zone_reads)

    def _guaranteed_truthy(self, expr: Node | None) -> bool:
        """
        Whether *expr* evaluates to a truthy value in every host, so a `||`/`??` whose left it is never
        evaluates the right. `globalThis` qualifies as a leaf — the one global-object alias the language
        mandates everywhere, always a truthy object — as does a local the model proves holds it, once its
        establishing value is ordered before the read; a `||`/`??` chain is truthy where its own left is.
        """
        expr = strip_parens(expr)
        if isinstance(expr, JsIdentifier):
            if expr.name == 'globalThis' and _is_global_alias(expr, self.model):
                return True
            binding = self.model.resolve(expr)
            if binding is None or not self.dominance.binding_established_before(binding, expr):
                return False
            value = _sole_value(binding, self.func, self.model)
            return self.effects.intrinsic_of(value) is GLOBAL_OBJECT
        if isinstance(expr, JsLogicalExpression) and expr.operator in ('||', '??'):
            return self._guaranteed_truthy(expr.left)
        return False


def _is_global_alias(node: Node, model: SemanticModel) -> bool:
    if not isinstance(node, JsIdentifier) or node.name not in GLOBAL_OBJECT_ALIASES:
        return False
    scope = model.scope_of(node)
    return scope is not None and model.lookup(node.name, scope) is None


def _function_declarations(binding: Binding | None, model: SemanticModel) -> list[Node]:
    if binding is None:
        return []
    return [decl.parent for decl in model.declarations_of(binding) if isinstance(decl.parent, FUNCTION_NODES)]
