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

Newer versions read the timer off the global object, which they take from the first host that has
it. Once the texts are resolved, the code they spell stands in their place. The guard that starts
the trap as well is the concern of `refinery.lib.scripts.js.deobfuscation.antidbg`.
"""
from __future__ import annotations

from functools import partial
from typing import Callable

from refinery.lib.scripts import Node, is_attached
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.completion import reaches_script_completion
from refinery.lib.scripts.js.analysis.intrinsics import is_the_this_of_the_global_object
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    SemanticModel,
    enclosing_function,
    is_the_this_of_a_script,
    strict_at,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.chosennames import (
    is_written_only_by_itself,
    spelled_outside,
    used_where_no_node_shows,
)
from refinery.lib.scripts.js.deobfuscation.helpers import (
    names_this_realms_global_object,
    never_leaves_for_a_handler,
    never_throws,
    remove_statement,
    string_value,
)
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.keys import key_text
from refinery.lib.scripts.js.model import (
    JsAssignmentExpression,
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
    JsThisExpression,
    JsTryStatement,
    JsUnaryExpression,
    JsUpdateExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWhileStatement,
    strip_parens,
)
from refinery.lib.scripts.js.options import preserves_script_return

_TRAP_TEXTS = frozenset({
    'debugger',
    'debugger;',
    'while (true) {}',
})

_KEYS_OF_A_TRAP = frozenset({
    'apply',
    'call',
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
    Remove each debugger trap with the statements that only start it: a call of it, a timer that is
    handed it, and the call of a function written in place that does nothing else.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.unitpass`) and decides at a function whether it is a
    trap (`_has_the_code_of_a_trap`), reading its code alone. What the names in that code denote,
    the statements that start the trap and every other use of it are then read, and the trap
    removed, reading the whole program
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
        Remove the statements that only start *trap*, and *trap* where nothing else uses it. All of
        it stays where code no node shows uses the name
        (`refinery.lib.scripts.js.deobfuscation.chosennames.used_where_no_node_shows`), which may
        give it another function. Where the value the script completes with is kept
        (`refinery.lib.scripts.js.options.preserves_script_return`), a statement that may supply it
        stays, and uses the trap.
        """
        models = model_cache(self, root)
        model = models.model
        binding = None if trap.id is None else model.binding_of(trap.id)
        if binding is None or not _uses_only_its_own_names(model, trap):
            return
        if used_where_no_node_shows(model, binding, True):
            return
        if not is_written_only_by_itself(model, models.intrinsic_writes, binding, trap, True):
            return
        starts: dict[Node, None] = {}
        used = False
        keeps_the_end_value = preserves_script_return(self.options)

        def may_go(statement: Node) -> bool:
            return not keeps_the_end_value or not reaches_script_completion(statement, root)

        for use in spelled_outside(model, binding, frozenset({id(trap)})):
            start = _statement_starting(models, use, binding, may_go)
            if start is None:
                used = True
            else:
                starts[start] = None
        for part in (*starts, *(() if used else (trap,))):
            if is_attached(part):
                remove_statement(part)
                self.mark_changed()


def _has_the_code_of_a_trap(function: JsFunctionDeclaration) -> bool:
    """
    Whether *function* is written the way a trap is: it declares one function, which ends in a call
    of itself with its counter raised (`_calls_itself_at_its_end`), and holds nothing else but a
    `try` whose handler is empty. The function it declares holds what holds up a debugger, as code
    or as a text (`_holds_up_a_debugger`), and the whole consists of forms that have no effect of
    their own (`_FORMS_OF_A_TRAP`, `_has_no_effect_of_its_own`).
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
    parameter, raised by `++` on the way.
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


def _statement_starting(
    models: ModelCache,
    use: Node,
    trap: Binding,
    may_go: Callable[[Node], bool],
) -> Node | None:
    """
    The outermost statement around *use*, a use of *trap*, that *may_go* and does nothing but start
    it (`_only_starts`), or `None`.
    """
    found: Node | None = None
    node: Node | None = use
    while (node := node.parent) is not None:
        if isinstance(node, JsExpressionStatement):
            if not may_go(node) or not _only_starts(models, node, trap, found):
                break
            found = node
    return found


def _only_starts(models: ModelCache, statement: Node, trap: Binding, known: Node | None) -> bool:
    """
    Whether all *statement* does is call *trap* with no argument, hand a timer of the host
    (`_is_a_timer`) the trap, or a function that only starts it (`_the_code_only_starts`), with at
    most a number as the delay, or call such a function where it is written. The statement *known*
    is one that does no more than that.
    """
    if statement is known:
        return True
    if not isinstance(statement, JsExpressionStatement):
        return False
    if not isinstance(call := strip_parens(statement.expression), JsCallExpression) or call.optional:
        return False
    callee = strip_parens(call.callee)
    if isinstance(callee, JsIdentifier) and models.model.resolve(callee) is trap:
        return not call.arguments
    if isinstance(callee, JsFunctionExpression):
        return not call.arguments and _the_code_only_starts(models, callee, trap, known)
    if not _is_a_timer(models, callee) or not 1 <= len(call.arguments) <= 2:
        return False
    if len(call.arguments) == 2 and not isinstance(strip_parens(call.arguments[1]), JsNumericLiteral):
        return False
    handler = strip_parens(call.arguments[0])
    if isinstance(handler, JsIdentifier):
        return models.model.resolve(handler) is trap
    return isinstance(handler, JsFunctionExpression) and _the_code_only_starts(models, handler, trap, known)


def _the_code_only_starts(
    models: ModelCache,
    function: JsFunctionExpression,
    trap: Binding,
    known: Node | None,
) -> bool:
    """
    Whether all a call of *function* does is start *trap* (`_only_starts`). It takes no parameter,
    and nothing outside it sees what else it does (`_nothing_outside_sees`), as where it takes the
    global object to read the timer off it:

        (function () {
            let that;
            try { that = globalThis; } catch (e) { that = window; }
            that.setInterval(TRAP, 4000);
        }());
    """
    return not function.params and function.body is not None and all(
        _only_starts(models, statement, trap, known) or _nothing_outside_sees(models, statement, function)
        for statement in function.body.body
    )


def _nothing_outside_sees(models: ModelCache, statement: Node, function: JsFunctionExpression) -> bool:
    """
    Whether nothing outside *function* can tell that *statement*, a part of its code, ran: it
    declares names, or gives names *function* declares a value, at no cost
    (`_costs_nothing_to_compute`) and without a throw, or does so in a `try` whose handler never
    runs (`refinery.lib.scripts.js.deobfuscation.helpers.never_leaves_for_a_handler`).
    """
    if isinstance(statement, JsFunctionDeclaration):
        return True
    if isinstance(statement, JsVariableDeclaration):
        return all(
            isinstance(declarator, JsVariableDeclarator)
            and isinstance(declarator.id, JsIdentifier)
            and (declarator.init is None or _costs_nothing_to_compute(models, declarator.init))
            for declarator in statement.declarations
        )
    if isinstance(statement, JsTryStatement):
        return (
            statement.finalizer is None
            and statement.block is not None
            and never_leaves_for_a_handler(models.dominance, statement.block)
            and all(_nothing_outside_sees(models, part, function) for part in statement.block.body)
        )
    store = strip_parens(statement.expression) if isinstance(statement, JsExpressionStatement) else None
    if not isinstance(store, JsAssignmentExpression) or not isinstance(name := strip_parens(store.left), JsIdentifier):
        return False
    binding = models.model.resolve(name)
    scope = models.model.function_scope(function)
    return (
        binding is not None
        and scope is not None
        and scope.contains(binding.scope)
        and never_throws(models.dominance, statement)
        and _costs_nothing_to_compute(models, store.right)
    )


def _costs_nothing_to_compute(models: ModelCache, value: Node | None) -> bool:
    """
    Whether computing *value* has no effect: it only reads the global object
    (`_only_reads_the_global_object`), or nothing it evaluates does anything or can throw.
    """
    return value is not None and (
        _only_reads_the_global_object(models, value)
        or models.effects.is_side_effect_free(
            value,
            reads_may_throw=True,
            read_established=models.read_established,
            coercions_may_write=True,
        )
    )


def _is_a_timer(models: ModelCache, callee: Node | None) -> bool:
    """
    Whether *callee* is `setInterval` or `setTimeout` of the host, by its name or read off the
    global object (`_only_reads_the_global_object`), which the text of the program gives no value of
    its own.
    """
    if isinstance(callee, JsMemberExpression):
        if not _only_reads_the_global_object(models, callee.object):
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
        and not models.intrinsic_writes.name_written(name)
    )


def _only_reads_the_global_object(
    models: ModelCache,
    node: Node | None,
    tested: frozenset[str] = frozenset(),
) -> bool:
    """
    Whether *node* answers the global object and does nothing else: it is a name of the object the
    host is sure to have, or one the code tests for (*tested*), a name that holds one of its values
    there (`_was_given_a_value`) and every value of which is a name of the object, the `this` of
    code that runs on it
    (`refinery.lib.scripts.js.analysis.intrinsics.is_the_this_of_the_global_object`), which neither
    the top of a module nor the strict code of a function does, or a choice between such nodes. The
    code that takes the object from the first host that has it is written in one of these ways:

        try { g = globalThis; } catch (e) { g = window; }
        g = typeof global === 'object' ? global : this;
    """
    model = models.model
    node = strip_parens(node)
    if isinstance(node, JsConditionalExpression):
        if node.test is None or not models.effects.is_side_effect_free(node.test):
            return False
        tested |= _names_tested_for(node.test)
        return all(_only_reads_the_global_object(models, value, tested) for value in (node.consequent, node.alternate))
    if isinstance(node, JsThisExpression):
        if is_the_this_of_a_script(node):
            return not model.file_kind.scopes_declarations_to_the_file
        return not strict_at(node) and is_the_this_of_the_global_object(model, node)
    if not isinstance(node, JsIdentifier):
        return False
    if names_this_realms_global_object(model, node):
        return node.name in tested or not model.read_may_throw(node)
    binding = model.resolve(node)
    values, complete = model.binding_values(binding)
    return (
        binding is not None
        and complete
        and bool(values)
        and all(names_this_realms_global_object(model, value) for value in values)
        and _was_given_a_value(models, binding, node)
    )


def _was_given_a_value(models: ModelCache, binding: Binding, read: JsIdentifier) -> bool:
    """
    Whether *binding* holds one of its values where *read* reads it on every run, and not the
    `undefined` it starts out with.
    """
    if models.reaching.holds_its_value_at(binding, read):
        return True
    function = enclosing_function(read)
    return function is not None and models.liveness.is_dead_on_entry(binding, function)


def _names_tested_for(test: Node) -> frozenset[str]:
    """
    The names *test* asks the `typeof` of, as code does before it reads a `window` that the host may
    not have.
    """
    return frozenset(
        name.name for node in test.walk()
        if isinstance(node, JsUnaryExpression)
        and node.operator == 'typeof'
        and isinstance(name := strip_parens(node.operand), JsIdentifier)
    )
