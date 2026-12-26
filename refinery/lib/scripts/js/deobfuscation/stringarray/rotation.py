"""
The rotation of a string array: a function called where it stands, which moves the first string to
the end until a checksum computed from the strings matches its target, or as often as it is told.
"""
from __future__ import annotations

import functools

from string import Template
from typing import Callable, Hashable, NamedTuple, Sequence

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.effects import side_effect_free
from refinery.lib.scripts.js.analysis.model import SemanticModel
from refinery.lib.scripts.js.deobfuscation.helpers import access_key
from refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic import (
    EvaluationError,
    eval_arithmetic,
)
from refinery.lib.scripts.js.deobfuscation.stringarray.kits import (
    AccessorFunction,
    KeptStrings,
    StringTable,
    calls_with_nothing,
    decode_call,
    position_asked,
)
from refinery.lib.scripts.js.deobfuscation.stringarray.templates import NormalForm, function_held
from refinery.lib.scripts.js.keys import UNHELD
from refinery.lib.scripts.js.model import (
    JsAssignmentExpression,
    JsAwaitExpression,
    JsBinaryExpression,
    JsBreakStatement,
    JsCallExpression,
    JsEmptyStatement,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsIfStatement,
    JsMemberExpression,
    JsParenthesizedExpression,
    JsSequenceExpression,
    JsStringLiteral,
    JsUpdateExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWhileStatement,
    is_generator_function,
    sole_statement,
    strip_parens,
)
from refinery.lib.scripts.js.numbers import ImplementationApproximated, exact_integer, js_parse_int
from refinery.lib.scripts.js.parser import JsParser


class RotationIIFE(NamedTuple):
    """
    A rotation: the *node* to remove with it, the number it is passed (*target*), which is the
    checksum it turns the table until or, where it is *counted*, how often it turns it, and the
    statements of its function (*body*), in which *target_param* names that number.
    """
    node: Node
    target: float
    body: Sequence[Node]
    target_param: str | None
    counted: bool = False


def find_rotation_iife(
    model: SemanticModel,
    body: Sequence[Node],
    table: StringTable,
) -> RotationIIFE | None:
    """
    Detect the rotation IIFE pattern:

        (function(getArray, target) {
          var arr = getArray();
          while (true) { try { ... parseInt ... push(shift) } catch { push(shift) } }
        })(ARRAY_FN, TARGET_NUMBER);

    where a table held by a variable is passed itself, so the function calls nothing to get it, and
    may instead be turned as often as the second argument says (`turns_as_often_as_told`).

    A generator is refused and an `async` function is not, unless it holds an `await`, which is
    where the two kinds a call wraps the answer of part company: this IIFE is read for its effect
    on the array and never for what the call answered, and calling a generator runs no body at all,
    where an `async` body with no `await` in it runs to completion before the call returns.

    The rotation call may also be an element of a comma-separated sequence expression, which is then
    the node of the result (`RotationIIFE`).
    """
    passed_itself = isinstance(table.node, JsVariableDeclarator)
    for stmt in body:
        if not isinstance(stmt, JsExpressionStatement):
            continue
        expr = stmt.expression
        if isinstance(expr, JsParenthesizedExpression):
            expr = expr.expression
        candidates: list[tuple[Node, JsCallExpression]] = []
        if isinstance(expr, JsCallExpression):
            candidates.append((stmt, expr))
        elif isinstance(expr, JsSequenceExpression):
            for sub in expr.expressions:
                if isinstance(sub, JsCallExpression):
                    candidates.append((sub, sub))
        for removable, call in candidates:
            fn = call.callee
            if isinstance(fn, JsParenthesizedExpression):
                fn = fn.expression
            if not isinstance(fn, JsFunctionExpression):
                continue
            if is_generator_function(fn) or any(isinstance(node, JsAwaitExpression) for node in fn.walk()):
                continue
            if len(call.arguments) != 2:
                continue
            first_arg = call.arguments[0]
            second_arg = call.arguments[1]
            if not (isinstance(first_arg, JsIdentifier) and first_arg.name == table.name):
                continue
            try:
                target = eval_arithmetic(second_arg)
            except EvaluationError:
                continue
            fn_body = fn.body
            if fn_body is None:
                continue
            if passed_itself and turns_as_often_as_told(model, fn):
                return RotationIIFE(removable, target, fn_body.body, None, True)
            loops = [s for s in fn_body.body if isinstance(s, JsWhileStatement)]
            if not loops or not all(_rotates_left(loop) for loop in loops):
                continue
            get = fn.params[0] if fn.params and not passed_itself else None
            if not all(_only_prepares(s, get) for s in fn_body.body if s not in loops):
                continue
            target_param = None
            if len(fn.params) >= 2 and isinstance(fn.params[1], JsIdentifier):
                target_param = fn.params[1].name
            return RotationIIFE(removable, target, fn_body.body, target_param)
    return None


_TURNS_WHERE_IT_WAS_NOT_FORMATTED = Template(r'''
    function (a, n) {
      var f = function (k) { while (--k) { a.push(a.shift()); } };
      var g = function () {
        var h = {
          data: { key: 'cookie', value: 'timeout' },
          setCookie: function (r, s, v, o) {
            o = o || {};
            var u = s + '=' + v;
            var w = 0;
            for (var $counter = 0, l = r.length; $counter < l; $counter++) {
              var x = r[$counter];
              u += '; ' + x;
              var y = r[x];
              r.push(y);
              l = r.length;
              if (y !== true) { u += '=' + y; }
            }
            o.cookie = u;
          },
          removeCookie: function () { return 'dev'; },
          getCookie: function (p, q) {
            p = p || function (z) { return z; };
            var m = p(new RegExp('(?:^|; )' + q.replace(/([.$$?*|{}()[]\/+^])/g, '$$1') + '=([^;]*)'));
            var c = function (e, t) { e(++t); };
            c(f, n);
            return m ? decodeURIComponent(m[1]) : undefined;
          }
        };
        var i = function () {
          var j = new RegExp('\\w+ *\\(\\) *{\\w+ *[\'|"].+[\'|"];? *}');
          return j.test(h.removeCookie.toString());
        };
        h.updateCookie = i;
        var b = '';
        var d = h.updateCookie();
        if (!d) {
          h.setCookie(['*'], 'counter', 1);
        } else if (d) {
          b = h.getCookie(null, 'counter');
        } else {
          h.removeCookie();
        }
      };
      g();
    }
''')

_TURNS_BY_A_COUNT = (
    'function (a, n) { var f = function (k) { while (--k) { a.push(a.shift()); } }; f(++n); }',
    _TURNS_WHERE_IT_WAS_NOT_FORMATTED.substitute(counter='w'),
    _TURNS_WHERE_IT_WAS_NOT_FORMATTED.substitute(counter='w1'),
)


@functools.lru_cache(maxsize=None)
def _forms_of_counted_rotations() -> frozenset[Hashable]:
    """
    The normal forms of `_TURNS_BY_A_COUNT`.
    """
    forms: set[Hashable] = set()
    for text in _TURNS_BY_A_COUNT:
        root = JsParser(F'var R = {text};').parse()
        declaration, = root.body
        assert isinstance(declaration, JsVariableDeclaration)
        function = function_held(declaration.declarations[0])
        assert function is not None
        forms.add(NormalForm(build_semantic_model(root), function).form)
    return frozenset(forms)


def counts_down_in_a_loop(function: Node) -> bool:
    """
    Whether all *function* does is run a loop while the number it is passed, less one each time, is
    not zero, as

        function (k) { while (--k) { a.push(a.shift()); } }

    does. Every rotation that is told how often to turn the table (`turns_as_often_as_told`) holds a
    function written so.
    """
    if not isinstance(function, JsFunctionExpression) or len(function.params) != 1:
        return False
    if not isinstance(loop := sole_statement(function.body), JsWhileStatement):
        return False
    return isinstance(counted := strip_parens(loop.test), JsUpdateExpression) and counted.operator == '--'


def turns_as_often_as_told(model: SemanticModel, function: JsFunctionExpression) -> bool:
    """
    Whether *function* turns the array it is passed by one string as often as its second argument
    says and does nothing else: it equals one of the rotations an obfuscator writes
    (`refinery.lib.scripts.js.deobfuscation.stringarray.templates.NormalForm`). Some of them check
    first whether their code was formatted, which that of the program as it was written passes.
    """
    if len(function.params) != 2 or not any(counts_down_in_a_loop(node) for node in function.walk()):
        return False
    try:
        return NormalForm(model, function).form in _forms_of_counted_rotations()
    except RecursionError:
        return False


def _only_prepares(statement: Node, get: Node | None) -> bool:
    """
    Whether *statement*, one beside the loop of a rotation, only declares what the loop uses: a
    function, or variables whose values take no effect but the call of *get*, the parameter holding
    the function of the array. The removal of the rotation would take any other from the program.
    """
    if isinstance(statement, JsVariableDeclaration):
        return all(
            isinstance(declarator, JsVariableDeclarator)
            and (
                declarator.init is None
                or side_effect_free(declarator.init, assumptions=UNHELD)
                or isinstance(get, JsIdentifier) and calls_with_nothing(declarator.init, get.name)
            )
            for declarator in statement.declarations
        )
    return isinstance(statement, (JsFunctionDeclaration, JsEmptyStatement))


_ARRAY_MOVES = frozenset({'push', 'shift', 'unshift', 'pop', 'splice', 'reverse', 'sort', 'fill', 'copyWithin'})


def _rotates_left(loop: JsWhileStatement) -> bool:
    """
    Whether every move *loop* makes on an array is the one a rotation is simulated as
    (`simulate_rotation`): the first element shifted off and pushed onto the end of the same
    array, `a['push'](a['shift']())`. A loop that turns the array the other way, or orders it any
    other way, is no rotation this module simulates, and neither is one that does anything else,
    which its removal would take from the program.
    """
    shifted: set[int] = set()
    moves: list[tuple[JsCallExpression, str]] = []
    for node in loop.walk():
        if isinstance(node, (JsAssignmentExpression, JsUpdateExpression)):
            return False
        if isinstance(node, JsExpressionStatement) and not _is_a_move(node.expression):
            return False
        if not isinstance(node, JsCallExpression):
            continue
        callee = strip_parens(node.callee)
        if isinstance(callee, JsMemberExpression) and (key := access_key(callee)) in _ARRAY_MOVES:
            moves.append((node, key))
    for call, key in moves:
        if key != 'push':
            continue
        callee = strip_parens(call.callee)
        if len(call.arguments) != 1 or not isinstance(callee, JsMemberExpression):
            return False
        inner = strip_parens(call.arguments[0])
        if not isinstance(inner, JsCallExpression) or inner.arguments:
            return False
        shift = strip_parens(inner.callee)
        if not isinstance(shift, JsMemberExpression) or access_key(shift) != 'shift':
            return False
        array, source = strip_parens(callee.object), strip_parens(shift.object)
        if not isinstance(array, JsIdentifier) or not isinstance(source, JsIdentifier) or array.name != source.name:
            return False
        shifted.add(id(inner))
    return bool(moves) and all(key == 'push' or id(call) in shifted for call, key in moves)


def _is_a_move(node: Node | None) -> bool:
    """
    Whether *node* calls a method that moves elements of an array (`_ARRAY_MOVES`).
    """
    call = strip_parens(node)
    if not isinstance(call, JsCallExpression):
        return False
    callee = strip_parens(call.callee)
    return isinstance(callee, JsMemberExpression) and access_key(callee) in _ARRAY_MOVES


def extract_checksum_expression(
    iife_body: Sequence[Node],
    target_param: str | None = None,
) -> Node | None:
    """
    Extract the checksum expression AST node from the rotation IIFE body. Handles two structural
    variants:

    1. Variable declaration: `var x = CHECKSUM; if (x === target) break;`
    2. Inline if-condition: `if (CHECKSUM === target) break;`

    Variant 2 occurs when earlier passes eliminate the intermediate variable or constant-fold the
    checksum expression to a value equal to the rotation target.
    """
    checksum_node: Node | None = None
    for s in iife_body:
        if not isinstance(s, JsWhileStatement) or s.body is None:
            continue
        for ws in s.walk():
            if isinstance(ws, JsVariableDeclaration):
                for decl in ws.declarations:
                    if isinstance(decl, JsVariableDeclarator) and decl.init is not None:
                        checksum_node = decl.init
                        break
                if checksum_node is not None:
                    break
        if checksum_node is None and target_param is not None:
            for ws in s.walk():
                if not (
                    isinstance(ws, JsIfStatement)
                    and isinstance(ws.test, JsBinaryExpression)
                    and ws.test.operator == '==='
                    and isinstance(sole_statement(ws.consequent), JsBreakStatement)
                ):
                    continue
                left, right = ws.test.left, ws.test.right
                if isinstance(right, JsIdentifier) and right.name == target_param:
                    checksum_node = left
                elif isinstance(left, JsIdentifier) and left.name == target_param:
                    checksum_node = right
                if checksum_node is not None:
                    break
        break
    return checksum_node


def _eval_checksum(
    node: Node,
    strings: list[str],
    decoder_calls: dict[int, AccessorFunction],
    parse_int_calls: set[int],
) -> float:
    """
    Evaluate a checksum expression against the current array state: the arithmetic of
    `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.eval_arithmetic`, and `parseInt`
    calls on string literals and accessor lookups. The accessor lookups are the calls in
    *decoder_calls*, which maps the `id` of each to the accessor it reaches, and the `parseInt`
    calls those in *parse_int_calls*, the `id` of each call whose callee is the built-in.

    Raises `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError` on any
    unrecognized pattern.
    """
    def parse_int(call: JsCallExpression) -> float:
        if id(call) not in parse_int_calls or not call.arguments:
            raise EvaluationError
        radix = _checksum_radix(call.arguments[1:], lambda argument: eval_arithmetic(argument, parse_int))
        inner = call.arguments[0]
        if isinstance(inner, JsStringLiteral):
            if inner.value is None:
                raise EvaluationError
            return _checksum_parse_int(inner.value, radix)
        if (accessor := decoder_calls.get(id(inner))) is not None:
            assert isinstance(inner, JsCallExpression)
            return _checksum_parse_int(decode_call(inner, accessor, strings), radix)
        raise EvaluationError
    return eval_arithmetic(node, parse_int)


def _checksum_parse_int(text: str, radix: int) -> float:
    """
    The Number `parseInt` answers for *text* in *radix* inside a checksum, raising
    `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError` where it answers
    `NaN` or where the engine running the script may compute another Number.
    """
    try:
        result = js_parse_int(text, radix)
    except ImplementationApproximated:
        raise EvaluationError
    if result is None:
        raise EvaluationError
    return result


def _checksum_radix(
    rest: Sequence[Node],
    recurse: Callable[[Node], float],
) -> int:
    """
    The radix a `parseInt` call in a checksum expression names, or `0` for the language's "not
    supplied". Reading it is what keeps the simulated checksum equal to the one the engine computes:
    an unsupplied radix takes a `0x` prefix as base 16, so ignoring a written `10` would read
    `'0x1F'` as `31` where the engine reads `0`. A radix that does not evaluate to an integer is not
    a checksum this module can simulate.
    """
    if not rest:
        return 0
    radix = exact_integer(recurse(rest[0]))
    if radix is None:
        raise EvaluationError
    return radix


class RotatedStrings(NamedTuple):
    """
    A table as its rotation leaves it, and where the accessors found the strings they kept while the
    rotation read it.
    """
    strings: list[str]
    kept: KeptStrings


def counted_turns(strings: list[str], count: float) -> RotatedStrings | None:
    """
    The table *strings* once a rotation has turned it *count* times (`turns_as_often_as_told`), or
    `None` where *count* is no whole number or a negative one, for which the rotation never ends.
    """
    turns = exact_integer(count)
    if turns is None or turns < 0:
        return None
    turns %= len(strings)
    return RotatedStrings(strings[turns:] + strings[:turns], KeptStrings())


def simulate_rotation(
    strings: list[str],
    checksum_node: Node,
    decoder_calls: dict[int, AccessorFunction],
    parse_int_calls: set[int],
    target: float,
) -> RotatedStrings | None:
    """
    Simulate the array rotation loop. For each rotation position, evaluate the checksum
    expression against the current array state (`_eval_checksum`). Stop when the checksum matches
    the target, or bail after len(strings) attempts. The rotation is not simulated either where an
    accessor that keeps its strings may answer it with one it kept
    (`refinery.lib.scripts.js.deobfuscation.stringarray.kits.KeptStrings`). Every call of the
    checksum counts as run in every state: a string that spells no number makes the checksum `NaN`
    and does not stop it.
    """
    array = list(strings)
    kept = KeptStrings()
    calls = [
        (node, decoder_calls[id(node)]) for node in checksum_node.walk()
        if isinstance(node, JsCallExpression) and id(node) in decoder_calls
    ]
    try:
        asked = [(accessor, position_asked(call, accessor)) for call, accessor in calls]
    except EvaluationError:
        return None
    for _ in range(len(array)):
        try:
            for accessor, position in asked:
                kept.keep(accessor, position, array)
        except EvaluationError:
            return None
        try:
            if _eval_checksum(checksum_node, array, decoder_calls, parse_int_calls) == target:
                return RotatedStrings(array, kept)
        except EvaluationError:
            pass
        array.append(array.pop(0))
    return None
