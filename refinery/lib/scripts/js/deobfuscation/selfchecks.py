"""
Fold the two self-checks an obfuscator inserts that read the source text of a function.

The line-break check tests a function's text for a line break. The obfuscator writes its whole
output on one line, so the check never trips on its input, while a deobfuscation that prints the
function over several lines makes it trip:

    var N = function () {
        const T = function () { const R = new RegExp('\\n'); return R.test(N); };
        if (T()) { while (true) {} }
    };

The hash guard runs a copy `G` of a function only while a hash of `G`'s text, with spaces, line
breaks and `;,{}().[]` removed, equals a constant. Any rewrite of `G` changes the hash:

    function F() {
        var h = F.P || (F.P = HASH(G, 7878154));
        if (h === 3355300757180592) { return G(...arguments); } else { while (true) {} }
    }

`HASH` is the public cyrb53 hash. An older form hashes `TEXT(G)`, the text with a separate helper,
and wraps the whole program in one such guard.

Both checks are decided on the text the parser kept for the function, which is what the engine
answers for it as long as the program gave the function no conversion of its own
(`refinery.lib.scripts.js.analysis.effects.EffectModel.function_conversion_untouched`) and the
prototypes it reads are the built-ins. The memo of the newer guard is read off a property of a
function, so that function has to carry no property of its own at all
(`refinery.lib.scripts.js.analysis.effects.EffectModel.function_object_untouched`). A hash helper
is recognized only where it equals its template up to the changes other transforms make
(`refinery.lib.scripts.js.deobfuscation.templates`), so the hash computed here is the one the file
computes.

A helper may carry a statement another transform inserted into it, a check of the date, of the
host or of the text of a function. Such a statement is left out when the helper is compared to its
template, and a guard decided over helpers that carry one keeps its hash call as a statement of its
own, so that the inserted check still runs where it ran. A hash call standing alone over helpers
that carry nothing computes a number nobody reads, and goes.
"""
from __future__ import annotations

import re

from functools import partial
from itertools import chain
from typing import Callable, Iterator, NamedTuple

from refinery.lib.scripts import (
    Node,
    _remove_from_parent,
    _replace_in_parent,
    is_attached,
    tree_version,
)
from refinery.lib.scripts.js.analysis.cache import model_cache
from refinery.lib.scripts.js.analysis.completion import reaches_script_completion
from refinery.lib.scripts.js.analysis.dominance import DominanceModel
from refinery.lib.scripts.js.analysis.effects import EffectModel
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    SemanticModel,
    enclosing_operator,
    is_constructed_or_invoked,
    is_invocation_target,
    references_new_target,
    statement_list_of,
    walk_receiver_scope,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import (
    FUNCTION_MEMBERS,
    BatchedUnitTransformer,
    integer_literal,
    remove_declarator,
    walk_scope,
)
from refinery.lib.scripts.js.deobfuscation.templates import Template, matches, template_form
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    LOOP_NODES,
    JsAssignmentExpression,
    JsAwaitExpression,
    JsBinaryExpression,
    JsBlockStatement,
    JsBooleanLiteral,
    JsBreakStatement,
    JsCallExpression,
    JsContinueStatement,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionNode,
    JsIdentifier,
    JsIfStatement,
    JsLogicalExpression,
    JsMemberExpression,
    JsNewExpression,
    JsReturnStatement,
    JsScript,
    JsSwitchStatement,
    JsThisExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWithStatement,
    JsYieldExpression,
    static_property_key,
    static_string,
    strip_parens,
    wraps_return,
)
from refinery.lib.scripts.js.options import preserves_script_return
from refinery.lib.scripts.js.utf16 import to_code_units
from refinery.lib.scripts.js.values import _to_int32

_STRIPPED_PATTERN = r' |\n|;|,|\{|\}|\(|\)|\.|\[|\]'
"""
The regular expression every hash helper removes from a function's text before hashing it.
"""


_HASH_TEMPLATE = Template(
    'function HASH(str, seed) {'
    ' var h1 = 0xdeadbeef ^ seed; var h2 = 0x41c6ce57 ^ seed;'
    ' for (var i = 0, ch; i < str.length; i++) {'
    ' ch = str.charCodeAt(i); h1 = IMUL(h1 ^ ch, 2654435761); h2 = IMUL(h2 ^ ch, 1597334677); }'
    ' h1 = IMUL(h1 ^ (h1 >>> 16), 2246822507) ^ IMUL(h2 ^ (h2 >>> 13), 3266489909);'
    ' h2 = IMUL(h2 ^ (h2 >>> 16), 2246822507) ^ IMUL(h1 ^ (h1 >>> 13), 3266489909);'
    ' return 4294967296 * (2097151 & h2) + (h1 >>> 0); }',
    frozenset({'IMUL'}),
)
"""
The cyrb53 hash as the obfuscator writes it, `IMUL` standing for its 32-bit multiplication.
"""

_TEXT_HASH_TEMPLATE = Template(
    'function TEXTHASH(fnObject, seed, regex = new RegExp("'
    + _STRIPPED_PATTERN.replace('\\', '\\\\')
    + '", "g")) { var fnStringed = fnObject.toString().replace(regex, ""); return HASH(fnStringed, seed); }',
    frozenset({'HASH'}),
)
"""
The helper that hashes a function's stripped text, `HASH` standing for `_HASH_TEMPLATE`.
"""

_TEXT_TEMPLATE = Template(F'function TEXT(x) {{ return x.toString().replace(/{_STRIPPED_PATTERN}/g, ""); }}')
"""
The older helper that strips a function's text, for the older hash guard to hash with
`_HASH_TEMPLATE`.
"""

_POLYFILL_TEMPLATE = Template(
    'function POLYFILL(opA, opB) { opB |= 0; var result = (opA & 0x003fffff) * opB;'
    ' if (opA & 0xffc00000) { result += (opA & 0xffc00000) * opB | 0; } return result | 0; }'
)
"""
The 32-bit multiplication the obfuscator falls back to where `Math.imul` is missing.
"""


def _leaves(jump: JsBreakStatement | JsContinueStatement, statement: Node) -> bool:
    """
    Whether *jump* leaves *statement*: it names a label, or no statement it may end lies between it
    and *statement*.
    """
    if jump.label is not None:
        return True
    targets = LOOP_NODES if isinstance(jump, JsContinueStatement) else (*LOOP_NODES, JsSwitchStatement)
    cursor = jump.parent
    while cursor is not None and cursor is not statement:
        if isinstance(cursor, targets):
            return False
        cursor = cursor.parent
    return True


def _is_inserted(model: SemanticModel, function: JsFunctionNode, statement: Node) -> bool:
    """
    Whether *statement* of the helper *function* is one another transform inserted, which cannot
    change what the helper computes: an `if` without `else` that holds no `return`, `yield`,
    `await`, `this`, `super`, `new.target`, `arguments`, `eval` or `with` statement, no jump leaving
    it, and no name of the helper that the helper declares, reads or writes anywhere else.
    """
    if not isinstance(statement, JsIfStatement) or statement.alternate is not None:
        return False
    for node in walk_scope(statement):
        if isinstance(node, (JsReturnStatement, JsYieldExpression, JsAwaitExpression)):
            return False
        if isinstance(node, (JsBreakStatement, JsContinueStatement)) and _leaves(node, statement):
            return False
    if references_new_target(statement):
        return False
    for node in walk_receiver_scope(statement):
        if isinstance(node, JsThisExpression):
            return False
    checked: set[int] = set()
    for node in statement.walk():
        if isinstance(node, JsWithStatement):
            return False
        if not isinstance(node, JsIdentifier):
            continue
        if node.name in ('arguments', 'eval', 'super'):
            return False
        binding = model.resolve(node) or model.binding_of(node)
        if binding is None or id(binding) in checked:
            continue
        checked.add(id(binding))
        if not binding.declared_within(function):
            continue
        for copy in binding.copies_made:
            var = copy.var
            for use in chain(var.declarations, var.reads, var.writes):
                if use is not statement and not use.is_descendant_of(statement):
                    return False
        if binding.scope.node.is_descendant_of(statement):
            continue
        for use in chain(binding.declarations, binding.reads, binding.writes):
            if use is not statement and not use.is_descendant_of(statement):
                return False
    return True


def _inserted_statements(model: SemanticModel, function: JsFunctionNode) -> list[Node]:
    """
    The statements another transform inserted into the helper *function* (`_is_inserted`), in any
    block of the helper, its loops included: a lock inserts its check as an `if` without `else` at
    some position of a block, a check of the date, of the host, or of the text of a function.
    """
    inserted: list[Node] = []
    stack: list[Node] = [] if function.body is None else [function.body]
    while stack:
        node = stack.pop()
        if isinstance(node, FUNCTION_NODES):
            continue
        if not isinstance(node, JsBlockStatement):
            stack.extend(node.children())
            continue
        for statement in node.body:
            if _is_inserted(model, function, statement):
                inserted.append(statement)
            else:
                stack.append(statement)
    return inserted


class _Hashed(NamedTuple):
    """
    A hash call the pass recognized: the name of the function whose text it hashes, the seed, the
    call, the names holding the helpers it runs and the names those call in turn, all of which have
    to be in place before it runs, and whether a statement another transform inserted runs in one
    of those helpers.
    """
    subject: JsIdentifier
    seed: int
    call: JsCallExpression
    helpers: tuple[Binding, ...]
    carries: bool


class _HelperRecognizer:
    """
    Recognizes the hash helpers of one script, each function once.
    """

    def __init__(self, model: SemanticModel, effects: EffectModel):
        self.model = model
        self.effects = effects
        self.memo: dict[tuple[str, int, bool], bool] = {}
        self.inserted: dict[int, list[Node]] = {}

    def function_held_by(self, name: Node | None) -> tuple[Binding | None, JsFunctionNode | None]:
        """
        The binding *name* resolves to and the one function it holds.
        """
        name = strip_parens(name)
        if not isinstance(name, JsIdentifier):
            return None, None
        binding = self.model.resolve(name)
        if binding is None or binding.dynamic_refs or binding.exported:
            return None, None
        value = self.model.singular_value(binding)
        if not isinstance(value, FUNCTION_NODES):
            return None, None
        return binding, value

    def _remembered(self, kind: str, subject: object, es2015: bool, decide: Callable[[], bool]) -> bool:
        key = (kind, id(subject), es2015)
        known = self.memo.get(key)
        if known is None:
            known = self.memo[key] = decide()
        return known

    def inserted_statements(self, function: JsFunctionNode) -> list[Node]:
        """
        The statements another transform inserted into *function* (`_inserted_statements`).
        """
        known = self.inserted.get(id(function))
        if known is None:
            known = self.inserted[id(function)] = _inserted_statements(self.model, function)
        return known

    def _matches(self, function: JsFunctionNode, template: Template, placeholders: dict[int, str]) -> bool:
        """
        Whether *function* is *template* once the statements another transform inserted into it are
        left out, the names *placeholders* maps standing for the template's placeholders. A function
        with another number of parameters is refused before its inserted statements are looked for.
        """
        if len(function.params) != len(template_form(template).params):
            return False
        inserted = self.inserted_statements(function)
        return matches(self.model, function, (template,), placeholders, left_out=inserted)

    def multiplication(self, binding: Binding, es2015: bool) -> bool:
        """
        Whether *binding* holds `Math.imul` or a fallback the template allows. Under *es2015* the
        engine has `Math.imul`, so the fallback never runs and need not match.
        """
        return self._remembered('imul', binding, es2015, lambda: self._multiplication(binding, es2015))

    def _multiplication(self, binding: Binding, es2015: bool) -> bool:
        if binding.dynamic_refs or binding.exported:
            return False
        value = strip_parens(self.model.singular_value(binding))
        if not isinstance(value, JsLogicalExpression) or value.operator != '||':
            return False
        method = strip_parens(value.left)
        if not isinstance(method, JsMemberExpression) or static_property_key(method) != 'imul':
            return False
        if self.effects.trusted_intrinsic(method.object) != 'Math':
            return False
        fallback = strip_parens(value.right)
        if not isinstance(fallback, FUNCTION_NODES):
            _, fallback = self.function_held_by(fallback)
        if fallback is None:
            return False
        return es2015 or self._matches(fallback, _POLYFILL_TEMPLATE, {})

    def hash(self, function: JsFunctionNode, es2015: bool = False) -> bool:
        """
        Whether *function* is the cyrb53 helper.
        """
        return self._remembered('hash', function, es2015, lambda: self._hash(function, es2015))

    def _hash(self, function: JsFunctionNode, es2015: bool) -> bool:
        placeholders: dict[int, str] = {}
        for _, binding in _outer_calls(self.model, function):
            value = self.model.singular_value(binding)
            if isinstance(value, FUNCTION_NODES) and not value.params and statement_list_of(value) == []:
                continue
            if not self.multiplication(binding, es2015):
                return False
            placeholders[id(binding)] = 'IMUL'
        if not self._matches(function, _HASH_TEMPLATE, placeholders):
            return False
        return self._string_methods_unwritten('charCodeAt')

    def _string_methods_unwritten(self, *methods: str) -> bool:
        """
        Whether the methods *methods* of `String.prototype` a helper calls are the language's: the
        program writes `String` by no name
        (`refinery.lib.scripts.js.analysis.effects.EffectModel.trusted_prototype`), and neither by
        name, nor by code `String` is handed to, nor through a value no name leads to any method or
        a key one reads besides
        (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments.method_keys_unwritten`).
        """
        effects = self.effects
        if not effects.trusted_prototype(str):
            return False
        return all(effects.method_keys_unwritten('String', method) for method in methods)

    def text_hash(self, function: JsFunctionNode) -> bool:
        """
        Whether *function* is the helper that hashes a function's stripped text.
        """
        return self._remembered('text_hash', function, False, lambda: self._text_hash(function))

    def _text_hash(self, function: JsFunctionNode) -> bool:
        placeholders: dict[int, str] = {}
        for call, binding in _outer_calls(self.model, function):
            _, value = self.function_held_by(call.callee)
            if value is None or not self.hash(value, es2015=True):
                return False
            placeholders[id(binding)] = 'HASH'
        return (
            self._matches(function, _TEXT_HASH_TEMPLATE, placeholders)
            and self.effects.trusted_intrinsic_name('RegExp')
            and self._string_methods_unwritten('replace')
        )

    def text(self, function: JsFunctionNode) -> bool:
        """
        Whether *function* is the older helper that strips a function's text.
        """
        return self._remembered('text', function, False, lambda: self._text(function))

    def _text(self, function: JsFunctionNode) -> bool:
        return (
            self._matches(function, _TEXT_TEMPLATE, {})
            and self.effects.trusted_intrinsic_name('RegExp')
            and self._string_methods_unwritten('replace')
        )

    def hashed(self, call: Node | None) -> _Hashed | None:
        """
        The hash call *call* is, when it runs recognized helpers on one name.
        """
        call = strip_parens(call)
        if not isinstance(call, JsCallExpression) or len(call.arguments) != 2:
            return None
        seed = integer_literal(call.arguments[1])
        if seed is None:
            return None
        helper_name, helper = self.function_held_by(call.callee)
        if helper_name is None or not isinstance(helper, JsFunctionDeclaration):
            return None
        subject = strip_parens(call.arguments[0])
        if isinstance(subject, JsIdentifier):
            if not self.text_hash(helper):
                return None
            return self._hashed(subject, seed, call, (helper_name,))
        if isinstance(subject, JsCallExpression) and len(subject.arguments) == 1:
            text_name, text = self.function_held_by(subject.callee)
            if text_name is None or text is None or not self.text(text) or not self.hash(helper):
                return None
            name = strip_parens(subject.arguments[0])
            if not isinstance(name, JsIdentifier):
                return None
            return self._hashed(name, seed, call, (helper_name, text_name))
        return None

    def _hashed(self, subject: JsIdentifier, seed: int, call: JsCallExpression, names: tuple[Binding, ...]) -> _Hashed:
        helpers: dict[int, Binding] = {}
        for name in names:
            helpers[id(name)] = name
            function = self.model.singular_value(name)
            if function is not None:
                _helper_names(self.model, function, helpers)
        carries = False
        for helper in helpers.values():
            function = strip_parens(self.model.singular_value(helper))
            if isinstance(function, JsLogicalExpression):
                function = strip_parens(function.right)
            if isinstance(function, FUNCTION_NODES) and self.inserted_statements(function):
                carries = True
        return _Hashed(subject, seed, call, tuple(helpers.values()), carries)


def _imul(a: int, b: int) -> int:
    return _to_int32((a & 0xFFFFFFFF) * (b & 0xFFFFFFFF))


def cyrb53(text: str, seed: int) -> int:
    """
    The cyrb53 hash of *text* read as UTF-16 code units, as `_HASH_TEMPLATE` computes it.
    """
    h1 = _to_int32(0xDEADBEEF ^ seed)
    h2 = _to_int32(0x41C6CE57 ^ seed)
    for unit in to_code_units(text):
        code = ord(unit)
        h1 = _imul(h1 ^ code, 2654435761)
        h2 = _imul(h2 ^ code, 1597334677)
    h1 = _to_int32(_imul(h1 ^ ((h1 & 0xFFFFFFFF) >> 16), 2246822507) ^ _imul(h2 ^ ((h2 & 0xFFFFFFFF) >> 13), 3266489909))
    h2 = _to_int32(_imul(h2 ^ ((h2 & 0xFFFFFFFF) >> 16), 2246822507) ^ _imul(h1 ^ ((h1 & 0xFFFFFFFF) >> 13), 3266489909))
    return 4294967296 * (2097151 & h2) + (h1 & 0xFFFFFFFF)


class _LineBreakShape(NamedTuple):
    """
    The parts of a line-break check read off its code alone: the name whose text it tests, what the
    test is called on, and the declarator of the constant that holds the `RegExp` where the check
    keeps it in one.
    """
    subject: JsIdentifier
    receiver: Node
    declarator: JsVariableDeclarator | None


def _line_break_shape(check: JsFunctionNode) -> _LineBreakShape | None:
    """
    The shape of a line-break check, read off the code of *check* alone: it has no parameters, its
    call answers what its body returns rather than a promise or a generator for it, and its body
    constructs `RegExp` from a line break and returns what its `test` answers for a name, through a
    constant or directly.
    """
    if check.params or wraps_return(check):
        return None
    body = statement_list_of(check)
    if not body or len(body) > 2:
        return None
    last = body[-1]
    if not isinstance(last, JsReturnStatement):
        return None
    test = strip_parens(last.argument)
    if not isinstance(test, JsCallExpression) or test.optional or len(test.arguments) != 1:
        return None
    method = strip_parens(test.callee)
    if not isinstance(method, JsMemberExpression) or method.optional or static_property_key(method) != 'test':
        return None
    subject = strip_parens(test.arguments[0])
    if not isinstance(subject, JsIdentifier):
        return None
    if (receiver := strip_parens(method.object)) is None:
        return None
    construction = receiver
    declarator = None
    if len(body) == 2:
        first = body[0]
        if not isinstance(first, JsVariableDeclaration) or len(first.declarations) != 1:
            return None
        declarator = first.declarations[0]
        if not isinstance(receiver, JsIdentifier) or not isinstance(declarator, JsVariableDeclarator):
            return None
        if not isinstance(declarator.id, JsIdentifier):
            return None
        construction = strip_parens(declarator.init)
    if not isinstance(construction, JsNewExpression) or len(construction.arguments) != 1:
        return None
    if static_string(construction.arguments[0]) != '\n':
        return None
    return _LineBreakShape(subject, receiver, declarator)


def _hash_call_shape(expression: Node | None) -> JsCallExpression | None:
    """
    The call *expression* makes where it has the shape of a hash call or of a hash kept in a
    property of a function (`JsSelfCheckFolding._hash_call`, `_HelperRecognizer.hashed`), read off
    its code alone: a call of a name with two arguments, by itself or as the value
    `F.P || (F.P = call)` stores, whose first argument is a name or the call of a name with a name,
    and whose second is an integer.
    """
    expression = strip_parens(expression)
    if isinstance(expression, JsLogicalExpression) and expression.operator == '||':
        store = strip_parens(expression.right)
        if not isinstance(store, JsAssignmentExpression):
            return None
        expression = strip_parens(store.right)
    if (
        not isinstance(expression, JsCallExpression)
        or not isinstance(strip_parens(expression.callee), JsIdentifier)
        or len(expression.arguments) != 2
        or integer_literal(expression.arguments[1]) is None
    ):
        return None
    subject = strip_parens(expression.arguments[0])
    if isinstance(subject, JsIdentifier):
        return expression
    if (
        isinstance(subject, JsCallExpression)
        and isinstance(strip_parens(subject.callee), JsIdentifier)
        and len(subject.arguments) == 1
        and isinstance(strip_parens(subject.arguments[0]), JsIdentifier)
    ):
        return expression
    return None


def _may_be_a_hash_call(model: SemanticModel, expression: Node | None) -> bool:
    """
    Whether *expression* has the shape of a hash call (`_hash_call_shape`) whose callee is a name
    holding a function declaration, as the name of every hash helper does
    (`_HelperRecognizer.hashed`).
    """
    if (call := _hash_call_shape(expression)) is None:
        return False
    callee = strip_parens(call.callee)
    assert isinstance(callee, JsIdentifier)
    return isinstance(model.singular_value(model.resolve(callee)), JsFunctionDeclaration)


def _may_be_a_hash_guard(model: SemanticModel, guard: JsIfStatement) -> bool:
    """
    Whether the test of *guard* compares a name to an integer, the name is read there alone, written
    nowhere and declared once by a declarator whose value may be a hash call
    (`_may_be_a_hash_call`): the shape of a hash guard, read off the code of *guard* and the values
    of the name it compares.
    """
    test = strip_parens(guard.test)
    if not isinstance(test, JsBinaryExpression) or test.operator not in ('==', '==='):
        return False
    name = strip_parens(test.left)
    if not isinstance(name, JsIdentifier) or integer_literal(test.right) is None:
        return False
    binding = model.resolve(name)
    if (
        binding is None
        or model.reads_of(binding) != (name,)
        or model.writes_of(binding)
        or model.dynamic_references(binding)
        or len(model.declarations_of(binding)) != 1
    ):
        return False
    return model.reading_the_values_of(binding, partial(_declared_holding_a_hash_call, model, binding))


def _declared_holding_a_hash_call(model: SemanticModel, binding: Binding) -> bool:
    """
    Whether the one declaration of *binding* is a declarator whose value may be a hash call
    (`_may_be_a_hash_call`).
    """
    declarator = model.declarations_of(binding)[0].parent
    return isinstance(declarator, JsVariableDeclarator) and _may_be_a_hash_call(model, declarator.init)


def _regexp_statics_observable(model: SemanticModel, root: JsScript) -> bool:
    """
    Whether the program may read the match statics of `RegExp`, such as `RegExp.$1`, which the
    `replace` in a hash helper sets: a reflection surface may, and so may any use of `RegExp` other
    than as the callee of `new RegExp(…)` or `RegExp(…)` or as the tag of a template, which builds
    a regular expression and reads none of them. So may any read of a `constructor`, which reaches
    `RegExp` from every regular expression without naming it: `/x/.constructor.$1`.
    """
    if model.has_reflection_surface() or model.has_opaque_global_write():
        return True
    for node in root.walk():
        if isinstance(node, JsMemberExpression) and static_property_key(node) == 'constructor':
            return True
        if isinstance(node, JsIdentifier):
            if node.name != 'RegExp' or not model.is_reference(node) or model.resolve(node) is not None:
                continue
        elif not isinstance(node, JsMemberExpression) or model.may_name_a_global(node, model.assumed_keys) != 'RegExp':
            continue
        if not is_constructed_or_invoked(node):
            return True
    return False


def _outer_calls(model: SemanticModel, function: Node) -> Iterator[tuple[JsCallExpression, Binding]]:
    """
    The calls in *function* of a name declared in the file outside it, each with the binding of
    that name, in the order *function* holds them.
    """
    for node in function.walk():
        if not isinstance(node, JsCallExpression) or not isinstance(node.callee, JsIdentifier):
            continue
        binding = model.resolve(node.callee)
        if binding is None or model.supplied_from_outside(binding):
            continue
        if binding.declared_within(function):
            continue
        yield node, binding


def _helper_names(model: SemanticModel, function: Node, found: dict[int, Binding]) -> None:
    """
    Every name outside *function* that it calls, and that the functions those names hold call in
    turn, including the fallback a `Math.imul || fallback` name holds: the names a hash call needs
    in place before it runs.
    """
    for _, binding in _outer_calls(model, function):
        if id(binding) in found:
            continue
        found[id(binding)] = binding
        value = strip_parens(model.singular_value(binding))
        if isinstance(value, JsLogicalExpression):
            value = strip_parens(value.right)
            if isinstance(value, JsIdentifier):
                fallback = model.resolve(value)
                if fallback is None:
                    continue
                found[id(fallback)] = fallback
                value = model.singular_value(fallback)
        if isinstance(value, FUNCTION_NODES):
            _helper_names(model, value, found)


class _Folds(NamedTuple):
    """
    What a look decided to fold: the sites that become `true` or `false`, the declarators of the
    hashes its guards compare, the statements of the hash calls that stand alone and go, and whether
    the program may read the match statics a hash helper sets.
    """
    root: JsScript
    folds: list[tuple[Node, bool]]
    decided: list[tuple[JsVariableDeclarator, _Hashed]]
    alone: list[JsExpressionStatement]
    statics: bool


class _SharedByTheLooks:
    """
    What the looks of the pass share while they decide on one version of the tree of *program*: the
    hash helpers recognized (`_HelperRecognizer`), and whether the program may read the match
    statics of `RegExp` (`_regexp_statics_observable`), worked out when a look first asks. Each look
    still notes the reads its decision rests on, as it asks.
    """

    def __init__(self, program: JsScript, model: SemanticModel, effects: EffectModel):
        self._program = program
        self._version = tree_version(program)
        self._model = model
        self._statics: bool | None = None
        self.recognizer = _HelperRecognizer(model, effects)

    def describes(self, program: JsScript) -> bool:
        """
        Whether these shares describe *program* as it stands.
        """
        return program is self._program and tree_version(program) == self._version

    def regexp_statics_observable(self) -> bool:
        """
        Whether the program may read the match statics of `RegExp` (`_regexp_statics_observable`).
        """
        if (statics := self._statics) is None:
            statics = self._statics = _regexp_statics_observable(self._model, self._program)
        return statics


class JsSelfCheckFolding(BatchedUnitTransformer[_Folds]):
    """
    Fold every line-break check and hash guard the module describes whose answer the input text
    decides: the call of a line-break check becomes `false`, and the test of a hash guard becomes
    `true`. Every other shape is left as it is.

    The pass looks at one unit of the semantic model at a time and decides in a batch
    (`refinery.lib.scripts.js.deobfuscation.helpers.BatchedUnitTransformer`): the look at a function
    whose own code has the shape of a line-break check (`_line_break_shape`) decides about its
    calls, and the look at a unit decides about every `if` of its code whose test compares a name
    holding a hash call (`_may_be_a_hash_guard`) and every statement of its code that may make one
    (`_may_be_a_hash_call`). Each of these reads the whole program
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`), and the
    shapes are read off the code of the unit and the values of the names it compares. The looks
    that decide on one tree share the hash helpers recognized and whether the program may read the
    match statics of `RegExp` (`_SharedByTheLooks`), as one walk over the program did. The folds
    land once the last look of the sweep ends: a fold puts a literal where a call or a test stood,
    a hash the guard decided goes or keeps its call as a statement, and a lone hash call goes; none
    of these is a site, a helper or a function another decision of the sweep reads.
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})

    def __init__(self):
        super().__init__()
        self._shared: _SharedByTheLooks | None = None

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript):
            return
        check = unit if isinstance(unit, FUNCTION_NODES) and _line_break_shape(unit) is not None else None
        guards: list[JsIfStatement] = []
        statements: list[JsExpressionStatement] = []
        for node in self.code_of(unit):
            if isinstance(node, JsIfStatement):
                guards.append(node)
            elif isinstance(node, JsExpressionStatement) and _hash_call_shape(node.expression) is not None:
                statements.append(node)
        if check is None and not guards and not statements:
            return
        cache = model_cache(self, program)
        model = cache.model
        guards = [guard for guard in guards if _may_be_a_hash_guard(model, guard)]
        statements = [statement for statement in statements if _may_be_a_hash_call(model, statement.expression)]
        if check is None and not guards and not statements:
            return
        effects = cache.effects
        dominance = cache.dominance
        folds: list[tuple[Node, bool]] = []
        if check is not None:
            calls = model.reading_the_whole_program(partial(self._line_break_checks, model, effects, dominance, check))
            folds.extend((call, False) for call in calls)
        shared = self._shared_by_the_looks(program, model, effects)
        recognizer = shared.recognizer
        decided: list[tuple[JsVariableDeclarator, _Hashed]] = []
        lone: list[tuple[JsExpressionStatement, _Hashed, JsFunctionNode]] = []
        for guard in guards:
            found = model.reading_the_whole_program(partial(self._decided_hash, model, effects, dominance, recognizer, guard))
            if found is not None and guard.test is not None:
                folds.append((guard.test, True))
                decided.append(found)
        for statement in statements:
            hashed = model.reading_the_whole_program(
                partial(self._lone_hash_call, model, effects, dominance, recognizer, statement, program)
            )
            if hashed is not None:
                lone.append((statement, *hashed))
        statics = bool(decided or lone) and model.reading_the_whole_program(shared.regexp_statics_observable)
        alone: list[JsExpressionStatement] = []
        if not statics:
            alone = [
                statement for statement, hashed, subject in lone
                if model.reading_the_whole_program(
                    partial(effects.function_conversion_untouched, subject, (hashed.subject,))
                )
                and effects.builtin_writes_followed()
            ]
        if folds or alone:
            self._submit(_Folds(program, folds, decided, alone, statics))

    def _shared_by_the_looks(self, program: JsScript, model: SemanticModel, effects: EffectModel) -> _SharedByTheLooks:
        """
        What the looks deciding on the tree as it stands share (`_SharedByTheLooks`): the shares of
        the last look where the tree did not move since, and new ones otherwise.
        """
        shared = self._shared
        if shared is None or not shared.describes(program):
            shared = self._shared = _SharedByTheLooks(program, model, effects)
        return shared

    def _apply_plan(self, plan: _Folds) -> None:
        """
        Make the folds of *plan* where the tree still holds their sites: the sites become literals,
        a hash a guard decided goes where the program reads no match statics and no helper carries
        an inserted statement, and keeps its call as a statement otherwise, and the lone hash calls
        go.
        """
        for site, value in plan.folds:
            if is_attached(site):
                _replace_in_parent(site, JsBooleanLiteral(value=value))
        keeps_the_end_value = preserves_script_return(self.options)
        for declarator, hashed in plan.decided:
            if not is_attached(declarator):
                continue
            declaration = declarator.parent
            if not plan.statics and not hashed.carries:
                remove_declarator(declarator)
            elif (
                declaration is not None
                and declarator.init is not None
                and not (keeps_the_end_value and reaches_script_completion(declaration, plan.root))
            ):
                _replace_in_parent(declaration, JsExpressionStatement(expression=declarator.init))
        for statement in plan.alone:
            if is_attached(statement):
                _remove_from_parent(statement)
        self.mark_changed()

    def _line_break_checks(
        self,
        model: SemanticModel,
        effects: EffectModel,
        dominance: DominanceModel,
        check: JsFunctionNode,
    ) -> list[JsCallExpression]:
        """
        The calls of *check* a line-break check answers `false` for: *check* tests the text of one
        function for a line break, that text has none, and the call runs after *check* is in place.
        """
        subject = self._line_break_subject(model, effects, check)
        if subject is None:
            return []
        binding = model.resolve(subject)
        if binding is None or not binding.is_hoisted or binding.dynamic_refs or binding.exported:
            return []
        value = model.singular_value(binding)
        if not isinstance(value, FUNCTION_NODES) or value.source_text is None or '\n' in value.source_text:
            return []
        declarator = check.parent
        if not isinstance(declarator, JsVariableDeclarator) or not isinstance(declarator.id, JsIdentifier):
            return []
        name = model.binding_of(declarator.id)
        if name is None or model.singular_value(name) is not check:
            return []
        calls = []
        for read in name.reads:
            call = enclosing_operator(read)
            if (
                isinstance(read, JsIdentifier)
                and isinstance(call, JsCallExpression)
                and is_invocation_target(read)
                and not call.arguments
                and dominance.binding_established_before(name, call)
            ):
                calls.append(call)
        if not calls or not self._tests_the_text_the_language_gives(effects, type(value)):
            return []
        if not effects.function_conversion_untouched(value, (subject,)):
            return []
        if not effects.builtin_writes_followed():
            return []
        return calls

    @staticmethod
    def _tests_the_text_the_language_gives(effects: EffectModel, function_type: type) -> bool:
        """
        Whether a line-break check testing a function of *function_type* runs what the language put
        on the chains it reads: the chain of the function is intact
        (`refinery.lib.scripts.js.analysis.effects.EffectModel.read_chain_intact`), no write may
        store a key the conversion reads
        (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments.conversion_keys_unwritten`),
        or the `test` the check calls, or a key that reads besides
        (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments.method_keys_unwritten`). None
        of these tells the run anything, so the caller asks them before the questions that do: the
        conversion of the function itself, which may wait for the settled tree, and whether the
        scan follows every write
        (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments.builtin_writes_followed`).
        """
        return (
            effects.read_chain_intact(function_type)
            and effects.conversion_keys_unwritten(function_type)
            and effects.method_keys_unwritten('RegExp', 'test')
        )

    @staticmethod
    def _line_break_subject(model: SemanticModel, effects: EffectModel, check: JsFunctionNode) -> JsIdentifier | None:
        """
        The name whose text *check* tests for a line break: *check* has the shape of a line-break
        check (`_line_break_shape`), and the `RegExp` it constructs is the built-in, held by a
        constant the test alone reads where the check keeps it in one.
        """
        shape = _line_break_shape(check)
        if shape is None:
            return None
        construction = shape.receiver
        if (declarator := shape.declarator) is not None:
            if not isinstance(receiver := shape.receiver, JsIdentifier) or not isinstance(name := declarator.id, JsIdentifier):
                return None
            binding = model.resolve(receiver)
            if binding is None or binding is not model.binding_of(name) or len(binding.reads) != 1:
                return None
            if model.singular_value(binding) is not declarator.init:
                return None
            construction = strip_parens(declarator.init)
        if not isinstance(construction, JsNewExpression):
            return None
        if effects.trusted_intrinsic(construction.callee) != 'RegExp':
            return None
        return shape.subject

    def _decided_hash(
        self,
        model: SemanticModel,
        effects: EffectModel,
        dominance: DominanceModel,
        recognizer: _HelperRecognizer,
        guard: JsIfStatement,
    ) -> tuple[JsVariableDeclarator, _Hashed] | None:
        """
        The declarator of the hash the test of *guard* compares and the hash call it evaluates, when
        that hash equals the constant it is compared to. The declaration has to be a statement of
        its own, which the hash call can replace, and no importer may read the name it declares.
        """
        test = strip_parens(guard.test)
        if not isinstance(test, JsBinaryExpression) or test.operator not in ('==', '==='):
            return None
        name = strip_parens(test.left)
        expected = integer_literal(test.right)
        if not isinstance(name, JsIdentifier) or expected is None:
            return None
        binding = model.resolve(name)
        if (
            binding is None
            or binding.reads != (name,)
            or binding.writes
            or binding.dynamic_refs
            or binding.exported
            or len(binding.declarations) != 1
        ):
            return None
        declarator = binding.declarations[0].parent
        if not isinstance(declarator, JsVariableDeclarator) or declarator.id is not binding.declarations[0]:
            return None
        declaration = declarator.parent
        if not isinstance(declaration, JsVariableDeclaration) or len(declaration.declarations) != 1:
            return None
        holder = declaration.parent
        if holder is None or not any(statement is declaration for statement in statement_list_of(holder) or ()):
            return None
        hashed = recognizer.hashed(self._hash_call(model, effects, dominance, declarator.init))
        if hashed is None or not dominance.binding_established_before(binding, name):
            return None
        subject = self._hashed_function(effects, dominance, recognizer, hashed)
        if subject is None or subject.source_text is None:
            return None
        if cyrb53(re.sub(_STRIPPED_PATTERN, '', subject.source_text), hashed.seed) != expected:
            return None
        if not effects.function_conversion_untouched(subject, (hashed.subject,)):
            return None
        if not effects.builtin_writes_followed():
            return None
        return declarator, hashed

    @staticmethod
    def _hashed_function(
        effects: EffectModel,
        dominance: DominanceModel,
        recognizer: _HelperRecognizer,
        hashed: _Hashed,
    ) -> JsFunctionNode | None:
        """
        The function whose text *hashed* hashes, when it and every helper the hash runs are in place
        before the call, a property read on it runs nothing, and no write may replace the
        `toString` the helpers call on it
        (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments.method_keys_unwritten`).
        Whether the scan follows every write, as a write under a key it cannot bound may replace any
        method the helpers call, is the callers' last question
        (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments.builtin_writes_followed`),
        since a no to it is told the run.
        """
        subject_binding, subject = recognizer.function_held_by(hashed.subject)
        if subject_binding is None or subject is None:
            return None
        for helper in (*hashed.helpers, subject_binding):
            if not dominance.binding_established_before(helper, hashed.call):
                return None
        if not effects.read_chain_intact(type(subject)):
            return None
        if not effects.method_keys_unwritten('Function', 'toString'):
            return None
        return subject

    def _lone_hash_call(
        self,
        model: SemanticModel,
        effects: EffectModel,
        dominance: DominanceModel,
        recognizer: _HelperRecognizer,
        statement: JsExpressionStatement,
        root: JsScript,
    ) -> tuple[_Hashed, JsFunctionNode] | None:
        """
        The hash call *statement* makes and the function it hashes, when the call stands in a
        statement list doing nothing but compute the number it discards, directly or through the
        property of a function it keeps the number in (`_hash_call`): its helpers carry no
        inserted statement, they read the text the parser kept for the function it hashes, and the
        number is not the value the script ends on where that value is kept
        (`refinery.lib.scripts.js.options.preserves_script_return`).

        Whether the match statics the call sets are read, whether the program gave the function a
        conversion of its own, and whether the scan follows every write are the caller's questions,
        in that order: a call the first one keeps is not worth a run, the second one is noted
        against the run wherever the tree is not yet settled
        (`refinery.lib.scripts.js.analysis.effects.EffectModel.function_conversion_untouched`), and
        a no to the third is told the run
        (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments.builtin_writes_followed`).
        """
        hashed = recognizer.hashed(self._hash_call(model, effects, dominance, statement.expression))
        if hashed is None or hashed.carries:
            return None
        holder = statement.parent
        if holder is None or not any(item is statement for item in statement_list_of(holder) or ()):
            return None
        if preserves_script_return(self.options) and reaches_script_completion(statement, root):
            return None
        subject = self._hashed_function(effects, dominance, recognizer, hashed)
        return None if subject is None else (hashed, subject)

    @staticmethod
    def _hash_call(
        model: SemanticModel,
        effects: EffectModel,
        dominance: DominanceModel,
        init: Node | None,
    ) -> Node | None:
        """
        The hash call *init* makes: *init* itself, or the call it keeps in a property of the one
        function `F` a name holds, as `F.P || (F.P = call)`. The key `P` has to be one a function
        object does not have before the program writes it: `F.name || …` answers the name, and the
        call never runs; nor may a write give the chain of `F` one, by name, by code a built-in on
        that chain is handed to, or through a value no name leads to
        (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments.chain_key_unwritten`).
        """
        init = strip_parens(init)
        if isinstance(init, JsCallExpression):
            return init
        if not isinstance(init, JsLogicalExpression) or init.operator != '||':
            return None
        read = strip_parens(init.left)
        store = strip_parens(init.right)
        if not isinstance(read, JsMemberExpression) or not isinstance(store, JsAssignmentExpression):
            return None
        write = strip_parens(store.left)
        if store.operator != '=' or not isinstance(write, JsMemberExpression) or read.optional:
            return None
        key = static_property_key(read)
        if key is None or key in FUNCTION_MEMBERS or static_property_key(write) != key:
            return None
        owner = strip_parens(read.object)
        other = strip_parens(write.object)
        if not isinstance(owner, JsIdentifier) or not isinstance(other, JsIdentifier):
            return None
        binding = model.resolve(owner)
        if binding is None or binding is not model.resolve(other):
            return None
        value = model.singular_value(binding)
        if not isinstance(value, FUNCTION_NODES) or not dominance.binding_established_before(binding, owner):
            return None
        if not effects.function_object_untouched(value, (owner, other)) or not effects.read_chain_intact(type(value)):
            return None
        if not effects.chain_key_unwritten(type(value), key):
            return None
        return store.right
