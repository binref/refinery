"""
The parts of a string array: the function or the variable holding its strings, the accessors
answering a call with one of them, and the names a call reaches an accessor through.
"""
from __future__ import annotations

import re

from typing import AbstractSet, Iterator, NamedTuple, Sequence

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.intrinsics import IntrinsicWrites
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    SemanticModel,
    call_of,
    enclosing_function,
)
from refinery.lib.scripts.js.analysis.texts import read_code
from refinery.lib.scripts.js.deobfuscation.helpers import spells_the_name, string_value
from refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic import (
    EvaluationError,
    eval_arithmetic,
)
from refinery.lib.scripts.js.deobfuscation.stringarray.codec import Base64, Encoding, decode_string
from refinery.lib.scripts.js.deobfuscation.stringarray.templates import (
    Cache,
    Holder,
    function_held,
    recognized_accessor,
)
from refinery.lib.scripts.js.keys import UNHELD, code_texts
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsArrayExpression,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsBlockStatement,
    JsCallExpression,
    JsErrorNode,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsNumericLiteral,
    JsParenthesizedExpression,
    JsReturnStatement,
    JsSequenceExpression,
    JsStringLiteral,
    JsUnaryExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    strip_parens,
    wraps_return,
)
from refinery.lib.scripts.js.numbers import exact_integer, js_string_to_number


class StringTable(NamedTuple):
    """
    The strings of a string array, and what holds them: a function returning them, or a variable.
    """
    node: Holder
    name: str
    strings: list[str]


class AccessorFunction(NamedTuple):
    node: Holder
    name: str
    base_offset: int
    encoding: Encoding
    base64: Base64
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


def array_function(statement: Node) -> StringTable | None:
    """
    The array-holder function *statement* declares, when it has the pattern

        function NAME() {
          var x = ['str0', 'str1', ...];
          NAME = function() { return x; };
          return NAME();
        }

    read off its code alone, or `None` where *statement* declares no such function: one that does
    anything else would lose that when it is removed, and one that returns anything but the array
    hands other strings to the accessors.
    """
    if not isinstance(statement, JsFunctionDeclaration) or wraps_return(statement):
        return None
    if statement.id is None or statement.body is None:
        return None
    name = statement.id.name
    statements = statement.body.body
    if len(statements) < 2:
        return None
    strings: list[str] | None = None
    held: str | None = None
    returned: str | None = None
    for s in statements:
        if isinstance(s, JsVariableDeclaration):
            for declarator in s.declarations:
                if not isinstance(declarator, JsVariableDeclarator) or not isinstance(declarator.id, JsIdentifier):
                    return None
                if declarator.init is None:
                    continue
                if strings is not None or (strings := _strings_of(declarator.init)) is None:
                    return None
                held = declarator.id.name
        elif (
            isinstance(s, JsExpressionStatement)
            and isinstance(assign := s.expression, JsAssignmentExpression)
            and assign.operator == '='
            and isinstance(assign.left, JsIdentifier)
            and assign.left.name == name
        ):
            if (returned := _name_returned_by(assign.right)) is None:
                return None
        elif not isinstance(s, JsReturnStatement) or not calls_with_nothing(s.argument, name):
            return None
    if strings is None or returned is None or returned != held:
        return None
    return StringTable(statement, name, strings)


def array_variable(node: Node | None) -> StringTable | None:
    """
    The variable *node* declares with an array of strings,

        var NAME = ['str0', 'str1', ...]

    or `None` where it declares none.
    """
    if not isinstance(node, JsVariableDeclarator) or not isinstance(node.id, JsIdentifier) or node.init is None:
        return None
    strings = _strings_of(node.init)
    return None if strings is None else StringTable(node, node.id.name, strings)


def table_read_at_a_shifted_index(function: Node) -> JsIdentifier | None:
    """
    The variable *function* reads an element of at its first parameter, once that has been shifted
    in the first statement, the way every accessor of a string array held by a variable starts: `X`
    in

        function (i, k) { i = i - 7; var v = X[i]; ... }

    and `None` where it starts in another way.
    """
    if not isinstance(function, (JsFunctionDeclaration, JsFunctionExpression)) or function.body is None:
        return None
    if len(function.params) != 2 or len(function.body.body) < 2 or not isinstance(index := function.params[0], JsIdentifier):
        return None
    shift, read, *_ = function.body.body
    if not (
        isinstance(shift, JsExpressionStatement)
        and isinstance(assign := strip_parens(shift.expression), JsAssignmentExpression)
        and isinstance(assign.left, JsIdentifier)
        and assign.left.name == index.name
    ):
        return None
    if isinstance(read, JsVariableDeclaration) and read.declarations:
        element = read.declarations[0].init if isinstance(read.declarations[0], JsVariableDeclarator) else None
    else:
        element = read.argument if isinstance(read, JsReturnStatement) else None
    element = strip_parens(element)
    if not isinstance(element, JsMemberExpression) or not element.computed:
        return None
    asked, table = strip_parens(element.property), strip_parens(element.object)
    if isinstance(asked, JsIdentifier) and asked.name == index.name and isinstance(table, JsIdentifier):
        return table
    return None


def calls_with_nothing(node: Node | None, name: str) -> bool:
    """
    Whether *node* calls what *name* holds, passing nothing.
    """
    call = strip_parens(node)
    if not isinstance(call, JsCallExpression) or call.arguments:
        return False
    callee = strip_parens(call.callee)
    return isinstance(callee, JsIdentifier) and callee.name == name


def _strings_of(array: Node) -> list[str] | None:
    """
    The elements of *array* where it is an array literal of strings that is not empty, or `None`.
    """
    if not isinstance(array, JsArrayExpression):
        return None
    strings = [value for element in array.elements if (value := string_value(element)) is not None]
    return strings if strings and len(strings) == len(array.elements) else None


def _name_returned_by(function: Node | None) -> str | None:
    """
    The name of the variable *function* returns where it does nothing else, or `None`. A function
    a call to which answers a promise or a generator object returns none (`_answers_a_wrapper`).
    """
    function = strip_parens(function)
    if (
        not isinstance(function, (JsFunctionExpression, JsArrowFunctionExpression))
        or function.params
        or _answers_a_wrapper(function)
    ):
        return None
    value: Node | None = function.body
    if isinstance(value, JsBlockStatement):
        if len(value.body) != 1 or not isinstance(only := value.body[0], JsReturnStatement):
            return None
        value = only.argument
    value = strip_parens(value)
    return value.name if isinstance(value, JsIdentifier) else None


def find_accessor_functions(
    model: SemanticModel,
    body: Sequence[Node],
    table: StringTable,
) -> list[AccessorFunction]:
    """
    The accessors of *table* among the functions the statements of *body* declare, or declare a
    variable with: those that equal a template an obfuscator writes one from
    (`refinery.lib.scripts.js.deobfuscation.stringarray.templates.recognized_accessor`). A table may
    have several, one decoding base64 and one RC4, say.

    Every template subtracts the offset from the index before it does anything else with it, so the
    index a call passes is the Number the subtraction reads from its argument, which is what
    `_decoder_index` computes.
    """
    found: list[AccessorFunction] = []
    for holder in _holders_among(body):
        if (
            (function := function_held(holder)) is None
            or not isinstance(holder.id, JsIdentifier)
            or not _starts_as_an_accessor(function, table)
            or (recognized := recognized_accessor(model, holder, table.node)) is None
        ):
            continue
        try:
            offset = exact_integer(eval_arithmetic(recognized.offset))
        except EvaluationError:
            continue
        if offset is not None:
            found.append(AccessorFunction(
                holder,
                holder.id.name,
                offset,
                recognized.encoding,
                recognized.base64,
                recognized.cache,
            ))
    return found


def _holders_among(body: Sequence[Node]) -> Iterator[Holder]:
    """
    What the statements of *body* declare that may be a part of a string array.
    """
    for statement in body:
        if isinstance(statement, JsFunctionDeclaration):
            yield statement
        elif isinstance(statement, JsVariableDeclaration):
            yield from (declarator for declarator in statement.declarations if isinstance(declarator, JsVariableDeclarator))


def _starts_as_an_accessor(function: JsFunctionDeclaration | JsFunctionExpression, table: StringTable) -> bool:
    """
    Whether *function* or the function it replaces itself with reads *table* the way an accessor
    does (`table_read_at_a_shifted_index`), or, where a function holds the table, whether a
    statement of *function* declares a variable holding what a call of that function returns. This
    is asked of every function beside the table, before one is compared with the templates.
    """
    if function.body is None:
        return False
    if isinstance(table.node, JsVariableDeclarator):
        return any(
            (read := table_read_at_a_shifted_index(reading)) is not None and read.name == table.name
            for reading in (function, *_functions_stored_by(function))
        )
    return any(
        isinstance(declarator, JsVariableDeclarator)
        and isinstance(call := declarator.init, JsCallExpression)
        and isinstance(call.callee, JsIdentifier)
        and call.callee.name == table.name
        for statement in function.body.body if isinstance(statement, JsVariableDeclaration)
        for declarator in statement.declarations
    )


def _functions_stored_by(function: JsFunctionDeclaration | JsFunctionExpression) -> Iterator[Node]:
    """
    The function expressions the statements of *function* store into a name, in a statement of its
    own or before the value a statement returns.
    """
    assert function.body is not None
    for statement in function.body.body:
        value = statement.expression if isinstance(statement, JsExpressionStatement) else None
        if isinstance(statement, JsReturnStatement):
            value = statement.argument
        value = strip_parens(value)
        for part in value.expressions if isinstance(value, JsSequenceExpression) else (value,):
            if isinstance(part := strip_parens(part), JsAssignmentExpression):
                if isinstance(stored := strip_parens(part.right), JsFunctionExpression):
                    yield stored


def declared_by(model: SemanticModel, holder: Holder) -> Binding | None:
    """
    The name *holder* declares, or `None` where it declares those of a pattern.
    """
    return model.binding_of(holder.id) if isinstance(holder.id, JsIdentifier) else None


def statements_naming(model: SemanticModel, table: StringTable, scope: Node) -> list[Node]:
    """
    The statements directly in *scope* that hold a reference to *table*, which every accessor of it
    and its rotation do.
    """
    if (binding := declared_by(model, table.node)) is None:
        return []
    found: dict[int, Node] = {}
    for reference in model.references(binding):
        node: Node | None = reference
        while node is not None and node.parent is not scope:
            node = node.parent
        if node is not None:
            found[id(node)] = node
    return list(found.values())


def spelled_outside(model: SemanticModel, binding: Binding, inside: AbstractSet[int]) -> list[Node]:
    """
    The uses of *binding*, and of each `var` Annex B copies it into, that say its name at a node
    that is none of *inside*. An obfuscator chooses the names of a string array, so a use the text
    does not spell, such as a read of the global object under a key the program computes, means
    another name.
    """
    return [
        node
        for named in (binding, *(copy.var for copy in binding.copies_made))
        for node in (
            *model.references(named),
            *model.dynamic_references(named),
            *named.indefinite_writes,
        )
        if id(node) not in inside and spells_the_name(node, named.name)
    ]


def read_off_the_global_object(model: SemanticModel, binding: Binding) -> bool:
    """
    Whether the program reads *binding*, or a `var` Annex B copies it into, off the global object
    under a key its text gives, as `'D' in globalThis` and `var {D: d} = globalThis` do.
    """
    return any(
        model.lands_where_the_program_reads(named.name, named.scope)
        for named in (binding, *(copy.var for copy in binding.copies_made))
    )


def said_in_a_text(model: SemanticModel, binding: Binding) -> bool:
    """
    Whether code the tree holds as a text says the name of *binding*: a text the program runs, as
    `eval('D(0)')` does, which the model reads
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.trusted_text_sites`) or which the call
    running it spells, where the model takes every such call for one that may do anything; or source
    the parser could not read.
    """
    if binding.name in model.trusted_text_sites().named:
        return True
    return any(_says(text, binding.name) for site in model.opaque_reflection_sites() for text in _texts_at(site))


def _texts_at(site: Node) -> Iterator[str]:
    """
    The code *site*, a place at which the program may run code the model does not read, holds as a
    text: the source the parser could not read, or what a call that runs a text spells of it.
    """
    if isinstance(site, JsErrorNode):
        yield site.text
    elif (call := site if isinstance(site, JsCallExpression) else call_of(site)) is not None:
        for argument in call.arguments:
            yield from code_texts(argument, UNHELD)


def _says(text: str, name: str) -> bool:
    """
    Whether the code *text* says *name*, in code the parser does not read whole wherever the name
    stands as a word of its own.
    """
    if name not in text:
        return False
    if (reading := read_code(text)) is not None:
        return name in reading.names
    return re.search(F'(?<![\\w$]){re.escape(name)}(?![\\w$])', text) is not None


def _reached_through_the_global_object(
    model: SemanticModel,
    writes: IntrinsicWrites,
    binding: Binding,
    trusted: bool,
) -> bool:
    """
    Whether code may reach *binding* through the global object: code the program hands the object,
    which in a string array *trusted* to be an obfuscator's (`is_unmistakable`) would have to say
    the name the obfuscator chose, or a store of that name the text makes on the object, where the
    binding is a property of it
    (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.name_placed`).
    """
    if binding.reachable_through_a_handed_object and not trusted:
        return True
    return model.reaches_global_object(binding) and writes.name_placed(binding.name)


def reached_only_from(
    model: SemanticModel,
    writes: IntrinsicWrites,
    table: StringTable,
    inside: AbstractSet[int],
    trusted: bool,
) -> bool:
    """
    Whether what holds *table* is reached only from the nodes *inside*, the parts of the string
    array: then nothing but the rotation among them moves the strings. A name exported is reached
    from code this module does not read, and so may be one the global object carries
    (`_reached_through_the_global_object`); a second declaration of the name gives it another value.
    Code handed an object that carries the copy Annex B makes of a function declared in a block
    would have to say the name the obfuscator chose.
    """
    if (binding := declared_by(model, table.node)) is None:
        return False
    if len(binding.declarations) != 1:
        return False
    if binding.exported or _reached_through_the_global_object(model, writes, binding, trusted):
        return False
    if any(copy.var.exported for copy in binding.copies_made):
        return False
    return not (read_off_the_global_object(model, binding) or spelled_outside(model, binding, inside))


def _decoder_index(node: Node) -> int | None:
    """
    The index a call passes a decoder, as the decoder's subtraction reads it from the argument: the
    Number the argument evaluates to, where it is a whole number. The obfuscator spells an index as
    a numeric string as often as a number, and the subtraction reads a string through
    StringToNumber, so `'0x13d'` is the index 317 where `'1_72'` is none at all.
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
    the accessor. Raises
    `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError` when the index is
    not one `_decoder_index` can read.
    """
    index = _decoder_index(call.arguments[0]) if call.arguments else None
    if index is None:
        raise EvaluationError
    return index - accessor.base_offset


def decode_call(call: JsCallExpression, accessor: AccessorFunction, strings: Sequence[str]) -> str:
    """
    The string *call*, a call to *accessor*, answers when the accessor reads *strings*: the element
    at the position the call asks for, decoded the way the accessor decodes it with the RC4 key the
    call passes. Raises
    `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError` when the call
    asks for no position this module can read, the position names no element, or the element does
    not decode.
    """
    position = position_asked(call, accessor)
    if not 0 <= position < len(strings):
        raise EvaluationError
    key = string_value(call.arguments[1]) if len(call.arguments) >= 2 else None
    return decode_string(strings[position], accessor.encoding, key, accessor.base64)


class KeptStrings:
    """
    The strings the accessors of a string array keep
    (`refinery.lib.scripts.js.deobfuscation.stringarray.templates.Cache`), as the table holds each,
    by the key it is found again under: the position asked for, alone or with the text of the first
    element the table held then. Since the table turns, two strings may come under one key: the
    strings at one position in two states, where the key holds the position alone or both states
    begin with the same text, and, for an accessor that writes the two parts of the key one after
    the other, the string at `1` before `5x` and the one at `15` before `x`. An accessor asked for
    the second answers with the first. All accessors are taken to keep their strings in one place
    and to forget none, which only brings more strings under one key.
    """

    def __init__(self):
        self._kept: dict[tuple[int | str, str], str] = {}
        self._parted: dict[str, tuple[str, str]] = {}

    def _key(self, accessor: AccessorFunction, position: int, first: str) -> tuple[int | str, str]:
        """
        The key *accessor* keeps the string at *position* under while *first* is the text of the
        first element, which is no part of the key where it keeps its strings under the position
        alone (`Cache.POSITION`). Where it writes the two one after the other, the digits the text
        starts with are moved behind the position: two keys are still equal exactly where the
        written ones are, and a long text is not copied for every call.
        """
        if accessor.cache is Cache.POSITION:
            return position, ''
        if accessor.cache is Cache.UNTIL_TURNED:
            return position, first
        if (parts := self._parted.get(first)) is None:
            rest = first.lstrip('0123456789')
            parts = self._parted[first] = first[:len(first) - len(rest)], rest
        digits, rest = parts
        return F'{position}{digits}', rest

    def keep(self, accessor: AccessorFunction, position: int, strings: Sequence[str]) -> None:
        """
        Note that *accessor* is asked for *position* while the table holds *strings*. Raises
        `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError` as `check`
        does.
        """
        self.check(accessor, position, strings)
        if accessor.cache is not Cache.NONE:
            self._kept[self._key(accessor, position, strings[0])] = strings[position]

    def check(self, accessor: AccessorFunction, position: int, strings: Sequence[str]) -> None:
        """
        Raise `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError` where
        *accessor*, asked for *position* while the table holds *strings*, does not answer with the
        string standing there: none does, another one is kept under its key, or the key is only the
        position and may be that of an argument of its first call.
        """
        if not 0 <= position < len(strings):
            raise EvaluationError
        if accessor.cache is Cache.NONE:
            return
        first, asked = strings[0], strings[position]
        if accessor.cache is Cache.ARGUMENTS and not first:
            raise EvaluationError
        if self._kept.get(self._key(accessor, position, first), asked) != asked:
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

    def calls(self, model: SemanticModel) -> list[tuple[JsCallExpression, AccessorFunction]]:
        """
        Every call the program makes through one of these bindings, with the accessor it reaches.
        """
        return [(call, accessor) for name, accessor in self.accessors.items() for call in calls_naming(model, name)]


def _names_of(model: SemanticModel, binding: Binding) -> Iterator[JsIdentifier]:
    """
    The references of *binding* that are its name. The model lists beside them each property of that
    name read off what may be the global object, as `this.D` is in any function: such a read keeps
    a declaration, but it may well be a method of an object of the program, so nothing is decided
    about what it calls or copies.
    """
    return (reference for reference in model.references(binding) if isinstance(reference, JsIdentifier))


def calls_naming(model: SemanticModel, binding: Binding) -> Iterator[JsCallExpression]:
    """
    The calls of what *binding* holds that say its name (`_names_of`).
    """
    for name in _names_of(model, binding):
        if isinstance(call := name.parent, JsCallExpression) and call.callee is name:
            yield call


def _copies_of(model: SemanticModel, binding: Binding) -> Iterator[tuple[Binding, JsVariableDeclarator]]:
    """
    Each variable declared with the value of *binding*, as `var d = D` declares one, with the
    declarator giving it that value.
    """
    for name in _names_of(model, binding):
        declarator = name.parent
        if (
            isinstance(declarator, JsVariableDeclarator)
            and declarator.init is name
            and isinstance(declarator.id, JsIdentifier)
            and (alias := model.binding_of(declarator.id)) is not None
        ):
            yield alias, declarator


def _is_written_only_by_itself(
    model: SemanticModel,
    writes: IntrinsicWrites,
    binding: Binding,
    holder: Holder,
    trusted: bool,
) -> bool:
    """
    Whether every store into *binding* happens inside *holder*, the function it declares or the
    declarator giving it one. The self-overwriting decoder replaces itself with the function that
    does the work, and a store anywhere else means a call may reach some other function under the
    same name. A second declaration of the name is such a store: a later function declaration of it
    is the one the name holds, and a `var` of it with a value replaces the decoder where it runs.
    Where the string array is *trusted* to be an obfuscator's (`is_unmistakable`), only a store
    whose text says the name counts, where it stands
    (`refinery.lib.scripts.js.deobfuscation.helpers.spells_the_name`) or on the global object, as
    *writes* tells (`_reached_through_the_global_object`).
    """
    if binding.exported or _reached_through_the_global_object(model, writes, binding, trusted):
        return False
    if len(binding.declarations) != 1 or binding.declarations[0] is not holder.id:
        return False
    stores = [
        *binding.writes,
        *binding.indefinite_writes,
        *(ref for ref in model.dynamic_references(binding) if model.dynamic_reference_may_store(ref)),
    ]
    return all(
        store.is_descendant_of(holder) or trusted and not spells_the_name(store, binding.name)
        for store in stores
    )


def is_unmistakable(
    model: SemanticModel,
    accessors: Sequence[AccessorFunction],
    rotated: bool,
    inside: AbstractSet[int],
) -> bool:
    """
    Whether a string array with these *accessors* and parts made of the nodes *inside* can only be
    an obfuscator's: it is *rotated*, one of the accessors decodes what it reads, or the program
    asks them for strings and does so in hexadecimal alone (`_asked_in_hexadecimal`). Any other may
    be a table and a lookup written by hand.
    """
    return (
        rotated
        or any(accessor.encoding is not Encoding.NONE for accessor in accessors)
        or _asked_in_hexadecimal(model, accessors, inside)
    )


def _asked_in_hexadecimal(
    model: SemanticModel,
    accessors: Sequence[AccessorFunction],
    inside: AbstractSet[int],
) -> bool:
    """
    Whether the program calls the *accessors*, each under its own name or a copy of it, at nodes
    that are none of *inside*, and passes each such call a hexadecimal number spelled as a string,
    as `D('0x1f')` does. An accessor that replaces itself hands its own call on at a node *inside*.
    """
    pending = [name for accessor in accessors if (name := declared_by(model, accessor.node)) is not None]
    seen = set(pending)
    asked = False
    while pending:
        name = pending.pop()
        for call in calls_naming(model, name):
            if id(call) in inside:
                continue
            index = string_value(call.arguments[0]) if call.arguments else None
            if index is None or not index.startswith('0x'):
                return False
            asked = True
        for alias, _ in _copies_of(model, name):
            if alias not in seen:
                seen.add(alias)
                pending.append(alias)
    return asked


def find_decoders(
    model: SemanticModel,
    writes: IntrinsicWrites,
    accessors: Sequence[AccessorFunction],
    trusted: bool,
) -> Decoders:
    """
    Every binding through which a call reaches one of the *accessors*: the binding each declares,
    where nothing else stores into it, and every name declared with one of those as its only value,
    such as `const a0x = a0d` and the chains an obfuscator builds from it. A call is read as a call
    to the decoder when its callee resolves to one of these bindings, never by spelling alone: a
    parameter or a local of the same name inside some function is another binding. In a string array
    *trusted* to be an obfuscator's, only a store saying the name of a binding gives it another
    value (`_is_written_only_by_itself`).
    """
    found: dict[Binding, AccessorFunction] = {}
    for accessor in accessors:
        binding = declared_by(model, accessor.node)
        if binding is not None and _is_written_only_by_itself(model, writes, binding, accessor.node, trusted):
            found[binding] = accessor
    aliases: list[JsVariableDeclarator] = []
    pending = list(found)
    while pending:
        source = pending.pop()
        for alias, declarator in _copies_of(model, source):
            if alias in found:
                continue
            if (
                model.singular_value(alias) is not declarator.init
                and not (trusted and _is_written_only_by_itself(model, writes, alias, declarator, trusted))
            ):
                continue
            found[alias] = found[source]
            aliases.append(declarator)
            pending.append(alias)
    return Decoders(found, aliases)


def unused_forwarders(model: SemanticModel, decoders: Decoders, inside: AbstractSet[int]) -> list[Node]:
    """
    The functions that only hand their parameters on to one of the *decoders* or to another of them
    (`_forwarded_callee`), and that nothing names but the nodes *inside*, the parts of the string
    array, and one another, nor the host. An obfuscator writes some of them for no call at all.
    """
    forwarders: dict[JsFunctionDeclaration, Binding] = {}
    pending = list(decoders.accessors)
    while pending:
        for reference in model.references(pending.pop()):
            function = enclosing_function(reference)
            if (
                isinstance(function, JsFunctionDeclaration)
                and function not in forwarders
                and _forwarded_callee(function) is reference
                and function.id is not None
                and (binding := model.binding_of(function.id)) is not None
            ):
                forwarders[function] = binding
                pending.append(binding)
    holding = {id(node): function for function in forwarders for node in function.walk()}
    named_by: dict[JsFunctionDeclaration, list[JsFunctionDeclaration]] = {}
    used: list[JsFunctionDeclaration] = []
    for function, binding in forwarders.items():
        if binding.exported or read_off_the_global_object(model, binding) or model.named_by_the_host(binding):
            used.append(function)
        for reference in spelled_outside(model, binding, inside):
            if (reader := holding.get(id(reference))) is None:
                used.append(function)
            else:
                named_by.setdefault(reader, []).append(function)
    kept: set[JsFunctionDeclaration] = set()
    while used:
        if (function := used.pop()) not in kept:
            kept.add(function)
            used.extend(named_by.get(function, ()))
    return [function for function in forwarders if function not in kept]


_FORWARDED_FORMS = (
    JsBinaryExpression,
    JsNumericLiteral,
    JsParenthesizedExpression,
    JsStringLiteral,
    JsUnaryExpression,
)


def _forwarded_callee(function: JsFunctionDeclaration) -> JsIdentifier | None:
    """
    The name *function* calls where all it does is return what that call answers for arguments
    computed from its own parameters and literals, as

        function f(a, b) { return D(b - 7, a); }

    does, or `None`.
    """
    if function.body is None or len(function.body.body) != 1 or wraps_return(function):
        return None
    if not isinstance(answer := function.body.body[0], JsReturnStatement):
        return None
    call = strip_parens(answer.argument)
    if not isinstance(call, JsCallExpression) or not isinstance(call.callee, JsIdentifier):
        return None
    names = {param.name for param in function.params if isinstance(param, JsIdentifier)}
    if len(names) != len(function.params) or call.callee.name in names:
        return None
    for argument in call.arguments:
        for node in argument.walk():
            if not (isinstance(node, _FORWARDED_FORMS) or isinstance(node, JsIdentifier) and node.name in names):
                return None
    return call.callee
