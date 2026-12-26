"""
The parts of a string array: the function holding its strings, the accessors answering a call with
one of them, and the names a call reaches an accessor through.
"""
from __future__ import annotations

from typing import Callable, NamedTuple, Sequence

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.deobfuscation.helpers import string_value
from refinery.lib.scripts.js.deobfuscation.stringarray.codec import (
    B64_ALPHABET,
    Encoding,
    EvaluationError,
    decode_string,
)
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsArrayExpression,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsCallExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsIfStatement,
    JsNumericLiteral,
    JsParenthesizedExpression,
    JsReturnStatement,
    JsStringLiteral,
    JsUnaryExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    strip_parens,
    wraps_return,
)
from refinery.lib.scripts.js.numbers import exact_integer, js_string_to_number
from refinery.lib.scripts.js.values import BINARY_OPS, HostApproximated


class ArrayFunction(NamedTuple):
    node: JsFunctionDeclaration
    name: str
    strings: list[str]


class AccessorFunction(NamedTuple):
    node: JsFunctionDeclaration
    name: str
    base_offset: int
    encoding: Encoding


def _answers_a_wrapper(node: Node | None) -> bool:
    """
    Whether *node* denotes a function a call to which answers a promise or a generator object.

    A recognizer here reads the function it can see, but what the program calls is often the one a
    self-replacing shape installs in its place. The replacement is read through this, so that the
    keyword is asked of the function whose answer the pass goes on to substitute for.
    """
    node = strip_parens(node)
    return isinstance(node, FUNCTION_NODES) and wraps_return(node)


def array_function(statement: Node) -> ArrayFunction | None:
    """
    The array-holder function *statement* declares, when it has the pattern

        function NAME() {
          var x = ['str0', 'str1', ...];
          NAME = function() { return x; };
          return NAME();
        }

    read off its code alone, or `None` where *statement* declares no such function.
    """
    if not isinstance(statement, JsFunctionDeclaration) or wraps_return(statement):
        return None
    if statement.id is None or statement.body is None:
        return None
    name = statement.id.name
    statements = statement.body.body
    if len(statements) < 2:
        return None
    array_literal: list[str] | None = None
    has_self_reassignment = False
    for s in statements:
        if isinstance(s, JsVariableDeclaration):
            for decl in s.declarations:
                if (
                    isinstance(decl, JsVariableDeclarator)
                    and isinstance(decl.init, JsArrayExpression)
                ):
                    elements = []
                    for element in decl.init.elements:
                        if (sv := string_value(element)) is None:
                            break
                        elements.append(sv)
                    else:
                        if elements:
                            array_literal = elements
        elif (
            isinstance(s, JsExpressionStatement)
            and isinstance(assign := s.expression, JsAssignmentExpression)
            and isinstance(assign.left, JsIdentifier)
            and assign.left.name == name
        ):
            has_self_reassignment = not _answers_a_wrapper(assign.right)
    if array_literal is not None and has_self_reassignment:
        return ArrayFunction(statement, name, array_literal)
    return None


def find_accessor_functions(
    model: SemanticModel,
    body: Sequence[Node],
    array_fn_name: str,
) -> list[AccessorFunction]:
    """
    Detect all accessor functions for a given array. An obfuscator can produce multiple accessors
    sharing the same array (e.g. one base64 and one RC4). Two structural variants are recognized:

    Simple pattern::

        function NAME(param, _unused) {
          param = param - BASE_OFFSET;
          var v = ARRAY_FN();
          var r = v[param];
          return r;
        }

    Self-overwriting (memoization) pattern::

        function NAME(B, I) {
          const Y = ARRAY_FN();
          NAME = function(Z, o) {
            Z = Z - BASE_OFFSET;
            ...
          };
          return NAME(B, I);
        }

    In both, subtracting the offset is the first thing the function does with its index, so the
    position a call asks for is the Number the subtraction reads from its argument, which is what
    `_decoder_index` computes. An accessor that does anything else with its index first is not
    recognized.
    """
    results: list[AccessorFunction] = []
    for stmt in body:
        if not isinstance(stmt, JsFunctionDeclaration):
            continue
        if wraps_return(stmt):
            continue
        if stmt.id is None or stmt.body is None:
            continue
        if len(stmt.params) != 2:
            continue
        fn_name = stmt.id.name
        first_param = stmt.params[0]
        if not isinstance(first_param, JsIdentifier):
            continue
        statements = stmt.body.body
        calls_array_fn = any(
            isinstance(decl, JsVariableDeclarator)
            and isinstance(decl.init, JsCallExpression)
            and isinstance(decl.init.callee, JsIdentifier)
            and decl.init.callee.name == array_fn_name
            for s in statements if isinstance(s, JsVariableDeclaration)
            for decl in s.declarations
        )
        if not calls_array_fn:
            continue
        base_offset = _index_shift(statements, first_param.name)
        if base_offset is None:
            base_offset = _extract_self_overwriting_offset(model, statements, fn_name, first_param)
        if base_offset is not None:
            results.append(AccessorFunction(stmt, fn_name, base_offset, detect_encoding(stmt)))
    return results


def _index_shift(statements: Sequence[Node], param_name: str) -> int | None:
    """
    The offset the first of *statements* subtracts from the index parameter, when it is the plain
    assignment `param = param - OFFSET`, or `None`.
    """
    if not statements:
        return None
    first = statements[0]
    if not isinstance(first, JsExpressionStatement):
        return None
    assign = first.expression
    if not (
        isinstance(assign, JsAssignmentExpression)
        and assign.operator == '='
        and isinstance(assign.left, JsIdentifier)
        and assign.left.name == param_name
        and isinstance(assign.right, JsBinaryExpression)
        and assign.right.operator == '-'
        and isinstance(assign.right.left, JsIdentifier)
        and assign.right.left.name == param_name
        and assign.right.right is not None
    ):
        return None
    try:
        return exact_integer(eval_arithmetic(assign.right.right))
    except EvaluationError:
        return None


def _extract_self_overwriting_offset(
    model: SemanticModel,
    body: Sequence[Node],
    fn_name: str,
    param: JsIdentifier,
) -> int | None:
    """
    Detect the self-overwriting accessor variant where the function reassigns itself to an inner
    function expression containing the offset subtraction. Returns the base offset or None. The
    outer function hands its index on untouched: the only reference to its index parameter is the
    first argument of the call to its replacement that it returns. The replacement may declare a
    parameter of the same name, as a minifier spells it, and that is another binding.
    """
    if not body:
        return None
    forward = body[-1]
    if not (
        isinstance(forward, JsReturnStatement)
        and isinstance(call := forward.argument, JsCallExpression)
        and isinstance(call.callee, JsIdentifier)
        and call.callee.name == fn_name
        and call.arguments
        and isinstance(index := call.arguments[0], JsIdentifier)
        and (binding := model.binding_of(param)) is not None
    ):
        return None
    references = model.references(binding)
    if (
        len(references) != 1
        or references[0] is not index
        or model.dynamic_references(binding)
        or model.binding_maybe_reassigned_dynamically(binding)
    ):
        return None
    for s in body[:-1]:
        if not isinstance(s, JsExpressionStatement):
            continue
        if not isinstance(s.expression, JsAssignmentExpression):
            continue
        assign = s.expression
        if not isinstance(assign.left, JsIdentifier) or assign.left.name != fn_name:
            continue
        if not isinstance(assign.right, JsFunctionExpression):
            continue
        if wraps_return(assign.right):
            continue
        inner_fn = assign.right
        if inner_fn.body is None or len(inner_fn.params) < 2:
            continue
        inner_param = inner_fn.params[0]
        if not isinstance(inner_param, JsIdentifier):
            continue
        return _index_shift(inner_fn.body.body, inner_param.name)
    return None


def detect_encoding(accessor_node: JsFunctionDeclaration) -> Encoding:
    """
    Detect the string encoding mode by inspecting the accessor function body. The base64 and RC4
    variants inject an init guard:

        if (NAME['...'] === undefined)

    that contains the base64 alphabet string and one (base64) or two (RC4) inner function
    definitions. For the self-overwriting variant, the guard is inside the inner function expression.
    """
    if accessor_node.body is None:
        return Encoding.NONE
    search_bodies: list[Sequence[Node]] = [accessor_node.body.body]
    if accessor_node.id is not None:
        fn_name = accessor_node.id.name
        for stmt in accessor_node.body.body:
            if (
                isinstance(stmt, JsExpressionStatement)
                and isinstance(stmt.expression, JsAssignmentExpression)
                and isinstance(stmt.expression.left, JsIdentifier)
                and stmt.expression.left.name == fn_name
                and isinstance(stmt.expression.right, JsFunctionExpression)
                and stmt.expression.right.body is not None
            ):
                search_bodies.append(stmt.expression.right.body.body)
    for body in search_bodies:
        for stmt in body:
            if not isinstance(stmt, JsIfStatement):
                continue
            inner_functions = 0
            has_alphabet = False
            for child in stmt.walk():
                if isinstance(child, JsStringLiteral) and child.value == B64_ALPHABET:
                    has_alphabet = True
                if (
                    isinstance(child, JsVariableDeclarator)
                    and isinstance(child.init, JsFunctionExpression)
                ):
                    inner_functions += 1
            if has_alphabet:
                return Encoding.RC4 if inner_functions >= 2 else Encoding.B64
    return Encoding.NONE


def array_order_is_literal(
    model: SemanticModel,
    array: ArrayFunction,
    accessors: Sequence[AccessorFunction],
) -> bool:
    """
    Whether the strings are in the order the array literal spells them. The model names every way
    the program reaches the array function — a reference, a write through an alias, a `with`-body
    name, an export, a global handed to a call — and the literal order is the order the accessors
    read only when each of those ways belongs to the array function itself or to an accessor. A
    rotation has to reach the array function before it can reorder the array, so a reference
    anywhere else is a hand this resolver cannot see the moves of.
    """
    if (name := array.node.id) is None or (binding := model.binding_of(name)) is None:
        return False
    if binding.exported or binding.reachable_through_a_handed_object:
        return False
    inside = {
        id(node)
        for root in (array.node, *(accessor.node for accessor in accessors))
        for node in root.walk()
    }
    references = [
        *model.references(binding),
        *model.dynamic_references(binding),
        *binding.indefinite_writes,
    ]
    return all(id(reference) in inside for reference in references)


def _arithmetic(operator: str, left: float, right: float) -> float:
    """
    The number *operator* computes from two numbers, refusing an operator whose result is no number,
    a power the engine approximates, and a division by zero.
    """
    apply = BINARY_OPS.get(operator)
    if apply is None or operator == '/' and right == 0:
        raise EvaluationError
    try:
        result = apply(left, right)
    except HostApproximated:
        raise EvaluationError
    if not isinstance(result, float):
        raise EvaluationError
    return result


def eval_arithmetic(node: Node, call: Callable[[JsCallExpression], float] | None = None) -> float:
    """
    Evaluate a pure arithmetic expression AST to a float. Handles numeric literals, unary `+`/`-`,
    binary operators, parenthesized expressions, and a call where *call* evaluates one. Raises
    `EvaluationError` on any node that is not statically computable.
    """
    if isinstance(node, JsNumericLiteral):
        return float(node.value)
    if isinstance(node, JsParenthesizedExpression) and node.expression:
        return eval_arithmetic(node.expression, call)
    if isinstance(node, JsUnaryExpression) and node.operand:
        if node.operator == '-':
            return -eval_arithmetic(node.operand, call)
        if node.operator == '+':
            return eval_arithmetic(node.operand, call)
    if isinstance(node, JsBinaryExpression) and node.left and node.right:
        left = eval_arithmetic(node.left, call)
        right = eval_arithmetic(node.right, call)
        return _arithmetic(node.operator, left, right)
    if call is not None and isinstance(node, JsCallExpression):
        return call(node)
    raise EvaluationError


def _decoder_index(node: Node) -> int | None:
    """
    The position a call to the decoder asks for, as the decoder's subtraction reads it from the
    argument: the Number the argument evaluates to, where it is a whole number. The obfuscator
    spells an index as a numeric string as often as a number, and the subtraction reads a string
    through StringToNumber, so `'0x13d'` asks for 317 where `'1_72'` asks for no position at all.
    """
    if isinstance(node, JsStringLiteral) and (text := string_value(node)) is not None:
        return exact_integer(js_string_to_number(text))
    try:
        return exact_integer(eval_arithmetic(node))
    except EvaluationError:
        return None


def _read_decoder_call(call: JsCallExpression) -> tuple[int, str | None]:
    """
    The position and the RC4 key a call to the decoder passes. The key is `None` where the call
    passes none, which the encodings without one never read. Raises `EvaluationError` when the position
    is not one `_decoder_index` can read.
    """
    if not call.arguments:
        raise EvaluationError
    index = _decoder_index(call.arguments[0])
    if index is None:
        raise EvaluationError
    key = string_value(call.arguments[1]) if len(call.arguments) >= 2 else None
    return index, key


def decode_call(call: JsCallExpression, accessor: AccessorFunction, strings: Sequence[str]) -> str:
    """
    The string *call*, a call to *accessor*, answers when the accessor reads *strings*: the element
    at the position the call asks for less the accessor's own offset, decoded the way the accessor
    decodes it. Raises `EvaluationError` when the call asks for no position this module can read, the
    position names no element, or the element does not decode.
    """
    index, key = _read_decoder_call(call)
    position = index - accessor.base_offset
    if not 0 <= position < len(strings):
        raise EvaluationError
    return decode_string(strings[position], accessor.encoding, key)


class Decoders(NamedTuple):
    """
    The bindings a call names an accessor through, each mapped to the accessor it denotes, and the
    declarators that make the aliases among them.
    """
    accessors: dict[Binding, AccessorFunction]
    alias_declarators: list[JsVariableDeclarator]

    def called_by(self, model: SemanticModel, node: Node) -> AccessorFunction | None:
        """
        The accessor *node* calls, where it is a call whose callee resolves to one of these
        bindings, or `None`.
        """
        if not isinstance(node, JsCallExpression) or not isinstance(node.callee, JsIdentifier):
            return None
        if (binding := model.resolve(node.callee)) is None:
            return None
        return self.accessors.get(binding)


def _is_written_only_by_itself(
    model: SemanticModel,
    binding: Binding,
    function: JsFunctionDeclaration,
) -> bool:
    """
    Whether every store into *binding* happens inside *function*, the one it declares. The
    self-overwriting decoder replaces itself with the function that does the work, and a store
    anywhere else means a call may reach some other function under the same name. A second
    declaration of the name is such a store: a later function declaration of it is the one the
    name holds, and a `var` of it with a value replaces the decoder where it runs.
    """
    if binding.exported or binding.reachable_through_a_handed_object:
        return False
    if len(binding.declarations) != 1 or binding.declarations[0] is not function.id:
        return False
    writes = [
        *binding.writes,
        *binding.indefinite_writes,
        *(ref for ref in model.dynamic_references(binding) if model.dynamic_reference_may_store(ref)),
    ]
    return all(write.is_descendant_of(function) for write in writes)


def find_decoders(
    model: SemanticModel,
    scope: Node,
    accessors: Sequence[AccessorFunction],
) -> Decoders:
    """
    Every binding through which a call reaches one of the *accessors*: the binding each declares,
    where nothing else stores into it, and every name declared with one of those as its only value,
    such as `const a0x = a0d` and the chains an obfuscator builds from it. A call is read as a call
    to the decoder when its callee resolves to one of these bindings, never by spelling alone: a
    parameter or a local of the same name inside some function is another binding.
    """
    found: dict[Binding, AccessorFunction] = {}
    for accessor in accessors:
        assert accessor.node.id is not None
        binding = model.binding_of(accessor.node.id)
        if binding is not None and _is_written_only_by_itself(model, binding, accessor.node):
            found[binding] = accessor
    copies: dict[Binding, list[tuple[Binding, JsVariableDeclarator]]] = {}
    for node in scope.walk():
        if (
            isinstance(node, JsVariableDeclarator)
            and isinstance(node.id, JsIdentifier)
            and isinstance(node.init, JsIdentifier)
            and (alias := model.binding_of(node.id)) is not None
            and (source := model.resolve(node.init)) is not None
        ):
            copies.setdefault(source, []).append((alias, node))
    aliases: list[JsVariableDeclarator] = []
    pending = list(found)
    while pending:
        source = pending.pop()
        for alias, declarator in copies.get(source, ()):
            if alias in found or model.singular_value(alias) is not declarator.init:
                continue
            found[alias] = found[source]
            aliases.append(declarator)
            pending.append(alias)
    return Decoders(found, aliases)
