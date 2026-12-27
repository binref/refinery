"""
Remove the self-defending anti-tamper pattern a common JavaScript obfuscator emits.

The obfuscator emits a run-once wrapper factory and one or more guard sites. Each guard hands the
global object and a payload function to the factory and invokes the result:

    FACTORY = (function () {
        var flag = true;
        return function (recv, payload) {
            var run = flag
                ? function () { if (payload) { var x = payload.apply(recv, arguments); return payload = null, x; } }
                : function () {};
            return flag = false, run;
        };
    }());
    var guard = FACTORY(this, function () { /* anti-analysis payload */ });
    guard();

This transformer detects the pattern in two independent ways and removes the factory and each guard
invocation:

- By the ReDoS signature string `(((.+)+)+)+$` carried by the payload.
- Structurally, by the run-once `apply`-payload factory template together with a positive
  anti-analysis marker in the guard's payload, which covers payloads that do not carry the ReDoS
  string: the console-disable payload writes `console` members, and the debug-protection payload
  and older self-defending ones test function source text with a regular expression.

Both detectors feed the same shared removal executor. An obfuscator chose the names of the guards
and of the factory, so only code that says one of them uses it
(`refinery.lib.scripts.js.deobfuscation.chosennames`): handing the global object to a call, as every
guard does with `this`, uses none.
"""
from __future__ import annotations

from functools import partial

from refinery.lib.scripts import Node, _remove_from_parent, is_attached
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.environment import SAME_REALM_GLOBAL_OBJECT_ALIASES
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    SemanticModel,
    call_of,
    enclosing_function,
    enclosing_operator,
    function_given_by,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.chosennames import (
    is_written_only_by_itself,
    spelled_outside,
    used_where_no_node_shows,
)
from refinery.lib.scripts.js.deobfuscation.helpers import (
    remove_declarator,
    remove_statement,
)
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsAssignmentExpression,
    JsBlockStatement,
    JsCallExpression,
    JsConditionalExpression,
    JsExpressionStatement,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsNullLiteral,
    JsParenthesizedExpression,
    JsScript,
    JsSequenceExpression,
    JsStringLiteral,
    JsThisExpression,
    JsVariableDeclarator,
    strip_parens,
    value_is_discarded,
)

_REDOS_SIGNATURE = '(((.+)+)+)+$'


def _is_global_receiver(node) -> bool:
    node = strip_parens(node)
    if isinstance(node, JsThisExpression):
        return True
    return isinstance(node, JsIdentifier) and node.name in SAME_REALM_GLOBAL_OBJECT_ALIASES


def _is_empty_function(node) -> bool:
    node = strip_parens(node)
    return isinstance(node, JsFunctionExpression) and node.body is not None and not node.body.body


def _holds_apply_and_nulling(model, fn, recv_b, payload_b) -> bool:
    """
    Whether `fn` contains both actions the template's run-once branch performs on the factory's
    parameters: an invocation `payload.apply(recv, ...)` or `payload.call(recv, ...)`, and a
    `payload = null` assignment, each resolved through the param bindings rather than by name.
    """
    apply_shape = False
    payload_nulled = False
    for n in fn.walk():
        if isinstance(n, JsCallExpression):
            callee = strip_parens(n.callee)
            if isinstance(callee, JsMemberExpression):
                prop = callee.property
                prop_name = getattr(prop, 'name', None) or getattr(prop, 'value', None)
                base = strip_parens(callee.object)
                arg0 = strip_parens(n.arguments[0]) if n.arguments else None
                if (
                    prop_name in ('apply', 'call')
                    and isinstance(base, JsIdentifier)
                    and model.resolve(base) is payload_b
                    and isinstance(arg0, JsIdentifier)
                    and model.resolve(arg0) is recv_b
                ):
                    apply_shape = True
        if isinstance(n, JsAssignmentExpression) and n.operator == '=':
            lhs = strip_parens(n.left)
            rhs = strip_parens(n.right)
            if (
                isinstance(lhs, JsIdentifier)
                and model.resolve(lhs) is payload_b
                and isinstance(rhs, JsNullLiteral)
            ):
                payload_nulled = True
    return apply_shape and payload_nulled


def _matches_self_defending_factory(model, fn) -> bool:
    """
    True when `fn` matches the run-once `apply`-payload factory template: exactly two plain-identifier
    params `(recv, payload)`, and one conditional tying the template's shapes to a single run-once
    branch — an empty function expression as its alternate, a consequent function holding both a
    `payload.apply(recv, ...)` (or `.call`) invocation and a `payload = null` assignment resolved
    through the param bindings, and a test naming the run-once flag: a binding that is not a
    parameter, is declared outside `fn`, and is written inside it. A wrapper whose conditional tests
    its payload parameter — the shape a benign `once` utility takes — has no such flag and does not
    match.
    """
    if not isinstance(fn, FUNCTION_NODES) or len(fn.params) != 2:
        return False
    if not all(isinstance(p, JsIdentifier) for p in fn.params):
        return False
    recv_b = model.binding_of(fn.params[0])
    payload_b = model.binding_of(fn.params[1])
    if recv_b is None or payload_b is None:
        return False
    for n in fn.walk():
        if not isinstance(n, JsConditionalExpression):
            continue
        if not _is_empty_function(n.alternate):
            continue
        consequent = strip_parens(n.consequent)
        if not isinstance(consequent, FUNCTION_NODES):
            continue
        if not _holds_apply_and_nulling(model, consequent, recv_b, payload_b):
            continue
        test = strip_parens(n.test)
        if not isinstance(test, JsIdentifier):
            continue
        flag = model.resolve(test)
        if flag is None or flag is recv_b or flag is payload_b:
            continue
        if any(declaration.is_descendant_of(fn) for declaration in flag.declarations):
            continue
        if not any(write.is_descendant_of(fn) for write in flag.writes):
            continue
        return True
    return False


_SOURCE_SHAPES = (
    _REDOS_SIGNATURE,
    'function *\\(',
    '\\w+ *\\(\\) *{\\w+ *',
    '^([^ ]+( +[^ ]+)+)+[^ ]}',
)
"""
What the regular expressions a payload tests the source text of a function with hold. A function
whose code was formatted fails the last two.
"""


def _payload_carries_anti_analysis_marker(payload) -> bool:
    """
    Whether the function handed to a matched factory carries positive evidence of an anti-analysis
    payload. Real guard payloads — measured over the self-defending, console-disable, and
    debug-protection features of versions 0.28.5, 2.19.1, and 5.6.0 — each carry at least one
    of: the ReDoS signature string; an assignment through a `console` member, which the
    console-disable payload uses to overwrite every log method; or a string literal spelling a
    regular expression over function source text (`_SOURCE_SHAPES`), which the debug-protection
    payload tests its callers with and a self-defending one its own code. The payload of a benign
    run-once wrapper carries none, so the structural remover demands one before it deletes a guard.
    Reading a `console` member is not a marker: a benign payload logs, only an anti-analysis one
    overwrites.
    """
    payload = strip_parens(payload)
    if payload is None:
        return False
    for n in payload.walk():
        if isinstance(n, JsStringLiteral) and n.value is not None:
            if any(shape in n.value for shape in _SOURCE_SHAPES):
                return True
        if isinstance(n, JsAssignmentExpression):
            target = strip_parens(n.left)
            if not isinstance(target, JsMemberExpression):
                continue
            prop = target.property
            prop_name = getattr(prop, 'name', None) or getattr(prop, 'value', None)
            base = strip_parens(target.object)
            if prop_name == 'console' or (isinstance(base, JsIdentifier) and base.name == 'console'):
                return True
    return False


def _removal_unit(call: JsCallExpression) -> JsCallExpression:
    """
    Return the IIFE call that wraps `call` when `call` is the sole statement of an
    immediately-invoked function body, and the call of that function does nothing else: it passes no
    argument, and nothing uses its value, as the `!` in `!function () { ... }()` does. Otherwise
    return `call` itself.
    """
    es = call.parent
    if not isinstance(es, JsExpressionStatement):
        return call
    block = es.parent
    if not isinstance(block, JsBlockStatement) or len(block.body) != 1:
        return call
    fn = block.parent
    if not isinstance(fn, FUNCTION_NODES):
        return call
    outer = enclosing_operator(fn)
    if (
        isinstance(outer, JsCallExpression)
        and strip_parens(outer.callee) is fn
        and not outer.arguments
        and value_is_discarded(outer)
    ):
        return outer
    return call


def _remove_expr(node) -> None:
    """
    Remove `node` as an expression: strips to the innermost non-paren ancestor, then removes the
    sequence operand, the enclosing expression statement, or the node itself.
    """
    cur = node
    p = cur.parent
    while isinstance(p, JsParenthesizedExpression):
        cur, p = p, p.parent
    if isinstance(p, JsSequenceExpression):
        _remove_from_parent(cur)
    elif isinstance(p, JsExpressionStatement):
        remove_statement(p)
    else:
        _remove_from_parent(cur)


def _passes_no_effect(models: ModelCache, call: Node | None) -> bool:
    """
    Whether nothing *call*, where it is a call, passes has an effect, so that the arguments can go
    with it: the factory is passed the global object and the payload, and a guard is passed nothing.
    """
    return not isinstance(call, JsCallExpression) or all(
        _is_global_receiver(argument) or models.effects.is_side_effect_free(argument)
        for argument in call.arguments
    )


def _guard_invocations_to_excise(
    models: ModelCache,
    binding: Binding | None,
    declarator: JsVariableDeclarator,
) -> list[JsCallExpression] | None:
    """
    The guard invocations to excise when the guard binding stored in `declarator` can be removed
    whole, or `None` when it cannot. Every use outside the declarator that says the name of the
    guard must be a call whose result is discarded and which passes nothing that has an effect
    (`_passes_no_effect`), so `_remove_expr` can excise it and leave the program running the same; a
    binding with any other use outside cannot go, since removing its declaration would leave that
    use naming an undeclared name. A reference inside the declarator is the payload closing over its
    own guard — the self-defending payload reads its guard's source through it — and vanishes with
    the declaration, so it neither blocks the removal nor needs excising. A binding no invocation
    reaches is left alone. So is one that a store gives another value, and one the model also reads
    through a member access standing in for its name: `w.guard()` for a variable `w` that may hold
    the global object calls whatever `w` holds, which excising would mute and keeping would leave
    without its target.
    """
    model = models.model
    if binding is None or binding.dynamic_refs or used_where_no_node_shows(model, binding, True):
        return None
    if not is_written_only_by_itself(model, models.intrinsic_writes, binding, declarator, True):
        return None
    if not _passes_no_effect(models, strip_parens(declarator.init)):
        return None
    calls: list[JsCallExpression] = []
    for use in spelled_outside(model, binding, frozenset()):
        if use.is_descendant_of(declarator):
            continue
        if not isinstance(use, JsIdentifier):
            return None
        call = call_of(use)
        if not isinstance(call, JsCallExpression) or not value_is_discarded(call) or not _passes_no_effect(models, call):
            return None
        calls.append(call)
    return calls if calls else None


def _factory_declarator(model: SemanticModel, name: Node | None) -> JsVariableDeclarator | None:
    """
    The one declarator that gives *name* its value, where that is a function or what a function
    written in place answers with (`refinery.lib.scripts.js.analysis.model.function_given_by`), the
    ways a factory is written, or `None`.
    """
    if not isinstance(name := strip_parens(name), JsIdentifier):
        return None
    binding = model.resolve(name)
    if binding is None or function_given_by(model.declared_value(binding)) is None:
        return None
    declarator = binding.declarations[0].parent
    return declarator if isinstance(declarator, JsVariableDeclarator) else None


def _factory_called(models: ModelCache, call: JsCallExpression) -> Node | None:
    """
    The function *call* runs, where its callee is a function, or a name that holds one and that
    nothing but its declaration stores into
    (`refinery.lib.scripts.js.deobfuscation.chosennames.is_written_only_by_itself`), or `None`.
    """
    model = models.model
    if (function := model.target_function_of_call(call)) is not None:
        return function
    if (declarator := _factory_declarator(model, call.callee)) is None or not isinstance(declarator.id, JsIdentifier):
        return None
    binding = model.binding_of(declarator.id)
    if binding is None or not is_written_only_by_itself(model, models.intrinsic_writes, binding, declarator, True):
        return None
    return function_given_by(declarator.init)


class JsRemoveSelfDefending(UnitTransformer):
    """
    Detect and remove the self-defending factory+guard pattern, keyed both by the ReDoS
    signature string and by the structural run-once `apply`-payload template.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.unitpass`) and decides about every string literal of its
    unit's code that carries the ReDoS signature, and every call of its code that hands a global
    receiver and a payload function carrying an anti-analysis marker to a function: the payload is
    read by its code. The guard, its invocations and the factory are then decided and removed
    reading the whole program
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`), where they
    stand; the factory goes with the last guard that references it.
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript):
            return
        candidates = [
            node for node in self.code_of(unit)
            if isinstance(node, JsStringLiteral) and node.value is not None and _REDOS_SIGNATURE in node.value
            or isinstance(node, JsCallExpression) and _hands_over_a_payload(node)
        ]
        for node in candidates:
            if not is_attached(node):
                continue
            model = model_cache(self, program).model
            if isinstance(node, JsStringLiteral):
                model.reading_the_whole_program(partial(self._remove_redos, node, program))
            elif isinstance(node, JsCallExpression) and _the_payload_carries_a_marker(model, node):
                model.reading_the_whole_program(partial(self._remove_structural, node, program))

    def _remove_unused_factories(self, factories: list[JsVariableDeclarator], root: JsScript) -> None:
        """
        Remove each of *factories* nothing uses any longer.
        """
        for factory in factories:
            if not is_attached(factory) or not isinstance(factory.id, JsIdentifier):
                continue
            model = model_cache(self, root).model
            binding = model.declarator_store_binding(factory.id)
            if binding is None or used_where_no_node_shows(model, binding, True):
                continue
            if all(use.is_descendant_of(factory) for use in spelled_outside(model, binding, frozenset())):
                remove_declarator(factory)

    def _remove_redos(self, redos_literal: JsStringLiteral, root: JsScript) -> None:
        """
        Remove the guard whose payload spells *redos_literal*, with its invocations, and the factory
        where nothing references it any longer. A variable around the text holds that guard only
        where the call it takes its value from hands the payload over (`_hands_over`).
        """
        guard_decl = redos_literal.parent
        while guard_decl is not None and not isinstance(guard_decl, JsVariableDeclarator):
            guard_decl = guard_decl.parent
        if guard_decl is None or not isinstance(guard_decl.id, JsIdentifier):
            return
        if not isinstance(guard_decl.init, JsCallExpression) or not _hands_over(guard_decl.init, redos_literal):
            return
        callee = guard_decl.init.callee
        if isinstance(callee, JsIdentifier):
            named: list[Node] = [callee]
        elif isinstance(callee, JsFunctionExpression):
            named = list(guard_decl.init.arguments)
        else:
            return
        models = model_cache(self, root)
        binding = models.model.declarator_store_binding(guard_decl.id)
        calls = _guard_invocations_to_excise(models, binding, guard_decl)
        if calls is None:
            return
        factories = [it for name in named if (it := _factory_declarator(models.model, name)) is not None]
        for call in calls:
            _remove_expr(call)
        remove_declarator(guard_decl)
        self._remove_unused_factories(factories, root)
        self.mark_changed()

    def _remove_structural(self, node: JsCallExpression, root: JsScript) -> None:
        """
        Remove the guard *node* is, a call of the self-defending factory handing it a global
        receiver and a payload carrying an anti-analysis marker, with its invocations, and the
        factory where nothing references it any longer.
        """
        models = model_cache(self, root)
        model = models.model
        fn = _factory_called(models, node)
        if fn is None or not _matches_self_defending_factory(model, fn):
            return
        factory = _factory_declarator(model, node.callee)
        parent = enclosing_operator(node)
        if isinstance(parent, JsCallExpression) and strip_parens(parent.callee) is node:
            unit = _removal_unit(parent)
            if not value_is_discarded(unit):
                return
            if not _passes_no_effect(models, node) or not _passes_no_effect(models, parent):
                return
            _remove_expr(unit)
        elif isinstance(parent, JsVariableDeclarator) and isinstance(parent.id, JsIdentifier):
            binding = model.declarator_store_binding(parent.id)
            calls = _guard_invocations_to_excise(models, binding, parent)
            if calls is None:
                return
            for call in calls:
                _remove_expr(call)
            remove_declarator(parent)
        else:
            return
        if factory is not None:
            self._remove_unused_factories([factory], root)
        self.mark_changed()


def _hands_over(call: JsCallExpression, marker: JsStringLiteral) -> bool:
    """
    Whether *call* is passed *marker*, or the function whose own code spells it, which is the
    payload of a guard. A function of the program that makes a guard inside itself holds the text as
    well, and is no payload.
    """
    payload = enclosing_function(marker)
    return any(
        (handed := strip_parens(argument)) is marker or handed is payload
        for argument in call.arguments
    )


def _hands_over_a_payload(call: JsCallExpression) -> bool:
    """
    Whether *call* hands a global receiver and a payload function to the function it calls, the
    shape of a guard, read off the call alone.
    """
    return (
        len(call.arguments) >= 2
        and _is_global_receiver(call.arguments[0])
        and isinstance(strip_parens(call.arguments[1]), FUNCTION_NODES)
    )


def _the_payload_carries_a_marker(model: SemanticModel, call: JsCallExpression) -> bool:
    """
    Whether the payload function *call* hands over (`_hands_over_a_payload`) carries an
    anti-analysis marker (`_payload_carries_anti_analysis_marker`), read by its code.
    """
    if not isinstance(payload := strip_parens(call.arguments[1]), FUNCTION_NODES):
        return False
    return model.reading_the_code_below(payload, partial(_payload_carries_anti_analysis_marker, payload))
