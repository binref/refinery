"""
The parts of a string array: the function holding its strings, the accessors answering a call with
one of them, and the names a call reaches an accessor through.
"""
from __future__ import annotations

from typing import AbstractSet, NamedTuple, Sequence

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.deobfuscation.helpers import spells_the_name, string_value
from refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic import (
    EvaluationError,
    eval_arithmetic,
)
from refinery.lib.scripts.js.deobfuscation.stringarray.codec import Encoding, decode_string
from refinery.lib.scripts.js.deobfuscation.stringarray.templates import Cache, recognized_accessor
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsArrayExpression,
    JsAssignmentExpression,
    JsCallExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsIdentifier,
    JsStringLiteral,
    JsVariableDeclaration,
    JsVariableDeclarator,
    strip_parens,
    wraps_return,
)
from refinery.lib.scripts.js.numbers import exact_integer, js_string_to_number


class ArrayFunction(NamedTuple):
    node: JsFunctionDeclaration
    name: str
    strings: list[str]


class AccessorFunction(NamedTuple):
    node: JsFunctionDeclaration
    name: str
    base_offset: int
    encoding: Encoding
    cache: Cache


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
    array: ArrayFunction,
) -> list[AccessorFunction]:
    """
    The accessors of *array* among the functions the statements of *body* declare: those that equal
    a template an obfuscator writes one from
    (`refinery.lib.scripts.js.deobfuscation.stringarray.templates.recognized_accessor`). An array
    may have several, one decoding base64 and one RC4, say.

    Every template subtracts the offset from the index before it does anything else with it, so the
    position a call asks for is the Number the subtraction reads from its argument, which is what
    `_decoder_index` computes.
    """
    found: list[AccessorFunction] = []
    for statement in body:
        if (
            not isinstance(statement, JsFunctionDeclaration)
            or statement.id is None
            or not _keeps_what_a_call_returns(statement, array.name)
            or (recognized := recognized_accessor(model, statement, array.node)) is None
        ):
            continue
        try:
            offset = exact_integer(eval_arithmetic(recognized.offset))
        except EvaluationError:
            continue
        if offset is not None:
            found.append(AccessorFunction(
                statement,
                statement.id.name,
                offset,
                recognized.encoding,
                recognized.cache,
            ))
    return found


def _keeps_what_a_call_returns(function: JsFunctionDeclaration, called: str) -> bool:
    """
    Whether a statement of the body of *function* declares a variable holding what a call of the
    function named *called* returns.
    """
    return function.body is not None and any(
        isinstance(declarator, JsVariableDeclarator)
        and isinstance(call := declarator.init, JsCallExpression)
        and isinstance(call.callee, JsIdentifier)
        and call.callee.name == called
        for statement in function.body.body if isinstance(statement, JsVariableDeclaration)
        for declarator in statement.declarations
    )


def spelled_outside(model: SemanticModel, binding: Binding, inside: AbstractSet[int]) -> bool:
    """
    Whether a use of *binding*, or of a `var` Annex B copies it into, that says its name stands at a
    node that is none of *inside*. An obfuscator chooses the names of a string array, so a use the
    text does not spell, such as a read of the global object under a key the program computes, means
    another name.
    """
    for named in (binding, *(copy.var for copy in binding.copies_made)):
        references = (
            *model.references(named),
            *model.dynamic_references(named),
            *named.indefinite_writes,
        )
        if any(id(node) not in inside and spells_the_name(node, named.name) for node in references):
            return True
    return False


def reached_only_from(model: SemanticModel, array: ArrayFunction, inside: AbstractSet[int]) -> bool:
    """
    Whether the function holding *array* is reached only from the nodes *inside*, the parts of the
    string array: then nothing but the rotation among them moves the strings. A name exported, or
    carried by an object a call is handed, is reached from code this module does not read, and a
    second declaration of the name makes it another function. The object may well carry the copy
    Annex B makes of a function declared in a block: code handed it would have to say the name the
    obfuscator chose.
    """
    if array.node.id is None or (binding := model.binding_of(array.node.id)) is None:
        return False
    if len(binding.declarations) != 1:
        return False
    if binding.exported or binding.reachable_through_a_handed_object:
        return False
    if any(copy.var.exported for copy in binding.copies_made):
        return False
    return not spelled_outside(model, binding, inside)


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


def position_asked(call: JsCallExpression, accessor: AccessorFunction) -> int:
    """
    The position in the table *call*, a call to *accessor*, asks for: its index less the offset of
    the accessor. Raises `EvaluationError` when the index is not one `_decoder_index` can read.
    """
    index = _decoder_index(call.arguments[0]) if call.arguments else None
    if index is None:
        raise EvaluationError
    return index - accessor.base_offset


def decode_call(call: JsCallExpression, accessor: AccessorFunction, strings: Sequence[str]) -> str:
    """
    The string *call*, a call to *accessor*, answers when the accessor reads *strings*: the element
    at the position the call asks for, decoded the way the accessor decodes it with the RC4 key the
    call passes. Raises `EvaluationError` when the call asks for no position this module can read,
    the position names no element, or the element does not decode.
    """
    position = position_asked(call, accessor)
    if not 0 <= position < len(strings):
        raise EvaluationError
    key = string_value(call.arguments[1]) if len(call.arguments) >= 2 else None
    return decode_string(strings[position], accessor.encoding, key)


class KeptStrings:
    """
    Where the accessors of a string array found the strings they keep (`Cache`), by the key they
    keep each under: the position asked for, followed by the text of the first element the table
    held then. Since the table turns, two strings may come under one key, as the string at `1`
    before `5x` and the string at `15` before `x` do, and an accessor asked for the second answers
    with the first. All accessors are taken to keep their strings in one place, which only finds
    more strings under one key.
    """

    def __init__(self):
        self._found: dict[str, tuple[int, str]] = {}

    def keep(self, accessor: AccessorFunction, position: int, first: str) -> None:
        """
        Note that *accessor* is asked for *position* while *first* is the first element. Raises
        `EvaluationError` where it answers with something else than the string standing there.
        """
        self.check(accessor, position, first)
        if accessor.cache is not Cache.NONE:
            self._found[F'{position}{first}'] = position, first

    def check(self, accessor: AccessorFunction, position: int, first: str) -> None:
        """
        Raise `EvaluationError` where *accessor*, asked for *position* while *first* is the first
        element, does not answer with the string standing there: another one is kept under its key,
        or the key is only the position and may be that of an argument of its first call.
        """
        if accessor.cache is Cache.NONE:
            return
        if accessor.cache is Cache.ARGUMENTS and not first:
            raise EvaluationError
        found = position, first
        if self._found.get(F'{position}{first}', found) != found:
            raise EvaluationError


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
