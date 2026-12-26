"""
Remove the debugger trap a common JavaScript obfuscator adds to a program.

The trap is a function that calls itself until the stack overflows and stops an attached debugger on
the way, and a timer that starts it over and over:

    function TRAP(ret) {
        function spin(counter) {
            if (typeof counter === 'string') {
                return function (arg) {}.constructor('while (true) {}').apply('counter');
            }
            if (('' + counter / counter).length !== 1 || counter % 20 === 0) {
                (function () { return true; }).constructor('debugger').call('action');
            } else {
                (function () { return false; }).constructor('debugger').apply('stateObject');
            }
            spin(++counter);
        }
        try {
            if (ret) { return spin; } else { spin(0); }
        } catch (y) {}
    }
    setInterval(TRAP, 4000);

Once the texts are resolved, the code they spell stands in their place. The guard that starts the
trap as well is the concern of `refinery.lib.scripts.js.deobfuscation.antidbg`.
"""
from __future__ import annotations

from functools import partial

from refinery.lib.scripts import Node, _remove_from_parent
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.chosennames import (
    is_written_only_by_itself,
    spelled_outside,
    used_where_no_node_shows,
)
from refinery.lib.scripts.js.deobfuscation.helpers import (
    names_this_realms_global_object,
    string_value,
)
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.keys import key_text
from refinery.lib.scripts.js.model import (
    JsBinaryExpression,
    JsBlockStatement,
    JsBooleanLiteral,
    JsCallExpression,
    JsCatchClause,
    JsConditionalExpression,
    JsDebuggerStatement,
    JsEmptyStatement,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsIfStatement,
    JsLogicalExpression,
    JsMemberExpression,
    JsNumericLiteral,
    JsParenthesizedExpression,
    JsReturnStatement,
    JsScript,
    JsStringLiteral,
    JsTryStatement,
    JsUnaryExpression,
    JsUpdateExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWhileStatement,
    strip_parens,
)

_TRAP_TEXTS = frozenset({
    'debugger',
    'debugger;',
    'while (true) {}',
})

_KEYS_OF_A_TRAP = frozenset({
    'apply',
    'call',
    'constructor',
    'length',
})

_FORMS_OF_A_TRAP = (
    JsBinaryExpression,
    JsBlockStatement,
    JsBooleanLiteral,
    JsCallExpression,
    JsCatchClause,
    JsConditionalExpression,
    JsDebuggerStatement,
    JsEmptyStatement,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsIfStatement,
    JsLogicalExpression,
    JsMemberExpression,
    JsNumericLiteral,
    JsParenthesizedExpression,
    JsReturnStatement,
    JsStringLiteral,
    JsTryStatement,
    JsUnaryExpression,
    JsUpdateExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWhileStatement,
)

_TIMERS = frozenset({
    'setInterval',
    'setTimeout',
})


class JsRemoveDebuggerTrap(UnitTransformer):
    """
    Remove each debugger trap with the statements that only start it: a call of it, and a timer that
    is handed it.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.unitpass`) and decides at a function whether it is a trap
    (`_has_the_code_of_a_trap`), reading its code alone. What the names in that code denote, the
    statements that start the trap and every other use of it are then read, and the trap removed,
    reading the whole program
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`).

    A trap has no effect but to hold up the program: it uses nothing from outside its own code
    (`_uses_only_its_own_names`), and its handler catches the overflow of the stack. So a statement
    that only starts one goes even where the program uses the trap in another way, which keeps the
    trap itself.
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})
    looks_at = (JsFunctionDeclaration,)

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript) or not isinstance(unit, JsFunctionDeclaration):
            return
        model = model_cache(self, program).model
        if model.reading_the_code_below(unit, partial(_has_the_code_of_a_trap, unit)):
            model.reading_the_whole_program(partial(self._remove, unit, program))

    def _remove(self, trap: JsFunctionDeclaration, root: JsScript) -> None:
        """
        Remove the statements that only start *trap*, and *trap* where nothing else uses it.
        """
        models = model_cache(self, root)
        model = models.model
        binding = None if trap.id is None else model.binding_of(trap.id)
        if binding is None or not _uses_only_its_own_names(model, trap):
            return
        if not is_written_only_by_itself(model, models.intrinsic_writes, binding, trap, True):
            return
        starts: dict[Node, None] = {}
        used = used_where_no_node_shows(model, binding)
        for use in spelled_outside(model, binding, frozenset({id(trap)})):
            if (start := _statement_starting(models, use, binding)) is None:
                used = True
            else:
                starts[start] = None
        for part in (*starts, *(() if used else (trap,))):
            if _remove_from_parent(part):
                self.mark_changed()


def _has_the_code_of_a_trap(function: JsFunctionDeclaration) -> bool:
    """
    Whether *function* is written the way a trap is: it declares one function, which ends in a call
    of itself with its counter raised, and starts it or returns it in a `try` whose handler is
    empty. It holds what holds up a debugger, as code or as a text that is made into code
    (`_holds_up_a_debugger`), makes no other text into code, and consists of forms that have no
    effect of their own (`_FORMS_OF_A_TRAP`, `_KEYS_OF_A_TRAP`).
    """
    if len(function.params) != 1 or function.is_async or function.generator or function.body is None:
        return False
    spins = [statement for statement in function.body.body if isinstance(statement, JsFunctionDeclaration)]
    others = [statement for statement in function.body.body if not isinstance(statement, JsFunctionDeclaration)]
    if len(spins) != 1 or len(others) != 1 or not _calls_itself_at_its_end(spins[0]):
        return False
    if not isinstance(attempt := others[0], JsTryStatement) or attempt.finalizer is not None:
        return False
    if attempt.handler is None or attempt.handler.body is None or attempt.handler.body.body:
        return False
    return (
        all(isinstance(node, _FORMS_OF_A_TRAP) and _has_no_effect_of_its_own(node) for node in function.walk())
        and any(_holds_up_a_debugger(node) for node in spins[0].walk())
    )


def _calls_itself_at_its_end(function: JsFunctionDeclaration) -> bool:
    """
    Whether the last statement of *function* is a call of its own name that passes its one
    parameter, raised by one.
    """
    if function.id is None or function.body is None or not function.body.body or len(function.params) != 1:
        return False
    last = function.body.body[-1]
    call = strip_parens(last.expression) if isinstance(last, JsExpressionStatement) else None
    if not isinstance(call, JsCallExpression) or len(call.arguments) != 1:
        return False
    callee, raised, counter = strip_parens(call.callee), strip_parens(call.arguments[0]), function.params[0]
    return (
        isinstance(callee, JsIdentifier)
        and callee.name == function.id.name
        and isinstance(raised, JsUpdateExpression)
        and raised.operator == '++'
        and isinstance(counted := strip_parens(raised.argument), JsIdentifier)
        and isinstance(counter, JsIdentifier)
        and counted.name == counter.name
    )


def _has_no_effect_of_its_own(node: Node) -> bool:
    """
    Whether *node*, a part of what may be a trap, is no access to a member a trap does not read, no
    `constructor` that makes anything but the text of a trap into code, and no generator and no
    `async` function, whose calls do not run their code to its end.
    """
    if isinstance(node, (JsFunctionDeclaration, JsFunctionExpression)):
        return not node.is_async and not node.generator
    if not isinstance(node, JsMemberExpression):
        return True
    if (key := key_text(node)) != 'constructor':
        return key in _KEYS_OF_A_TRAP
    made = node.parent
    return (
        isinstance(made, JsCallExpression)
        and made.callee is node
        and len(made.arguments) == 1
        and string_value(made.arguments[0]) in _TRAP_TEXTS
    )


def _holds_up_a_debugger(node: Node) -> bool:
    """
    Whether *node* is a `debugger` statement, a loop that does nothing and never ends, or a text
    spelling one of the two.
    """
    if isinstance(node, JsStringLiteral):
        return node.value in _TRAP_TEXTS
    if isinstance(node, JsWhileStatement):
        test = strip_parens(node.test)
        return (
            isinstance(test, JsBooleanLiteral)
            and test.value
            and isinstance(node.body, JsBlockStatement)
            and not node.body.body
        )
    return isinstance(node, JsDebuggerStatement)


def _uses_only_its_own_names(model: SemanticModel, function: JsFunctionDeclaration) -> bool:
    """
    Whether every name the code of *function* refers to is declared in it, but for `undefined`.
    """
    if (scope := model.function_scope(function)) is None:
        return False
    for node in function.walk():
        if not isinstance(node, JsIdentifier) or not model.is_reference(node):
            continue
        if (binding := model.resolve(node)) is None:
            if node.name != 'undefined':
                return False
        elif not scope.contains(binding.scope):
            return False
    return True


def _statement_starting(models: ModelCache, use: Node, trap: Binding) -> Node | None:
    """
    The outermost statement around *use*, a use of *trap*, that does nothing but start it
    (`_only_starts`), or `None`.
    """
    found: Node | None = None
    node: Node | None = use
    while (node := node.parent) is not None:
        if isinstance(node, JsExpressionStatement):
            if not _only_starts(models, node, trap):
                break
            found = node
    return found


def _only_starts(models: ModelCache, statement: Node, trap: Binding) -> bool:
    """
    Whether all *statement* does is call *trap* with no argument, or hand a timer of the host
    (`_is_a_timer`) the trap, or a function doing nothing else, with at most a number as the delay.
    """
    if not isinstance(statement, JsExpressionStatement):
        return False
    if not isinstance(call := strip_parens(statement.expression), JsCallExpression) or call.optional:
        return False
    callee = strip_parens(call.callee)
    if isinstance(callee, JsIdentifier) and models.model.resolve(callee) is trap:
        return not call.arguments
    if not _is_a_timer(models, callee) or not 1 <= len(call.arguments) <= 2:
        return False
    if len(call.arguments) == 2 and not isinstance(strip_parens(call.arguments[1]), JsNumericLiteral):
        return False
    handler = strip_parens(call.arguments[0])
    if isinstance(handler, JsIdentifier):
        return models.model.resolve(handler) is trap
    return (
        isinstance(handler, JsFunctionExpression)
        and not handler.params
        and handler.body is not None
        and len(handler.body.body) == 1
        and _only_starts(models, handler.body.body[0], trap)
    )


def _is_a_timer(models: ModelCache, callee: Node | None) -> bool:
    """
    Whether *callee* is `setInterval` or `setTimeout` of the host, by its name or off the global
    object, which the text of the program gives no value of its own.
    """
    if isinstance(callee, JsMemberExpression):
        if not names_this_realms_global_object(models.model, callee.object):
            return False
        name = key_text(callee)
    elif isinstance(callee, JsIdentifier):
        if not models.model.bare_name_reaches_the_host(callee.name, callee):
            return False
        name = callee.name
    else:
        return False
    return (
        name in _TIMERS
        and models.model.root_scope.bindings.get(name) is None
        and not models.intrinsic_writes.name_placed(name)
    )
