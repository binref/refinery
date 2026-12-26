"""
Resolve the string-array rotation pattern produced by popular JavaScript obfuscators.

The obfuscator extracts all string literals into a single array, wraps access through an accessor
function and scrambles the array via a rotation IIFE that push/shifts until a checksum computed
from parseInt of the array's own elements matches a target constant. This transformer detects that
three-part pattern, simulates the rotation in Python, resolves every accessor call to its string
literal, and removes the dead definitions.
"""
from __future__ import annotations

import functools
import itertools

from typing import AbstractSet, Callable, NamedTuple, Sequence

from refinery.lib.scripts import (
    Node,
    _remove_from_parent,
    _replace_in_parent,
    set_stash,
)
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.intrinsics import IntrinsicWrites
from refinery.lib.scripts.js.analysis.model import Binding, SemanticModel
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import (
    make_string_literal,
    remove_declarator,
)
from refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic import EvaluationError
from refinery.lib.scripts.js.deobfuscation.stringarray.codec import Encoding
from refinery.lib.scripts.js.deobfuscation.stringarray.kits import (
    AccessorFunction,
    ArrayFunction,
    Decoders,
    KeptStrings,
    array_function,
    decode_call,
    find_accessor_functions,
    find_decoders,
    position_asked,
    reached_only_from,
    read_off_the_global_object,
    spelled_outside,
)
from refinery.lib.scripts.js.deobfuscation.stringarray.rotation import (
    RotatedStrings,
    RotationIIFE,
    extract_checksum_expression,
    find_rotation_iife,
    simulate_rotation,
)
from refinery.lib.scripts.js.deobfuscation.stringarray.templates import Cache
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    JsBlockStatement,
    JsCallExpression,
    JsFunctionDeclaration,
    JsIdentifier,
    JsScript,
    JsVariableDeclarator,
    strip_parens,
)
from refinery.lib.scripts.js.strict import statement_list


def _statements_beside(declaration: JsFunctionDeclaration) -> JsScript | JsBlockStatement | None:
    """
    The script or the block that holds *declaration* as one of its statements, or `None` where
    another node holds it. An obfuscator adds the parts of its string array to one list of
    statements, that of a script or of a function, which may be wrapped in a block afterwards.
    """
    parent = declaration.parent
    return parent if isinstance(parent, (JsScript, JsBlockStatement)) else None


_MOVES_OF_A_ROTATION = (
    ('Array', 'push'),
    ('Array', 'shift'),
)

_METHODS_OF_A_DECODER = (
    ('Number', 'toString'),
    ('String', 'charAt'),
    ('String', 'charCodeAt'),
    ('String', 'fromCharCode'),
    ('String', 'indexOf'),
    ('String', 'slice'),
)


def _runs_on_its_own_builtins(
    writes: IntrinsicWrites,
    accessors: Sequence[AccessorFunction],
    rotation: RotationIIFE | None,
    text_of: Callable[[Node], str | None],
) -> bool:
    """
    Whether the built-ins the rotation and the *accessors* call are the ones of the language, as far
    as the text of the program says: it neither writes them nor gives their names another value.
    Code the text does not show, which the program hands a built-in object to or loads, is taken to
    leave them alone, because no program changes how a number is parsed or an array is turned before
    its own strings are in place.

    A program may store a method under a key it reads from its string array, as `Array[D(1)] = f`
    does. *text_of* gives what such a call comes to on the built-ins of the language. The first of
    these stores runs on them, so it stores what *text_of* says; where that is no key asked about,
    the next one runs on them as well.
    """
    names: list[str] = []
    keys: list[tuple[str, str]] = []
    if rotation is not None:
        names.append('parseInt')
        keys.extend(_MOVES_OF_A_ROTATION)
    if any(accessor.encoding is not Encoding.NONE for accessor in accessors):
        names.append('decodeURIComponent')
        keys.extend(_METHODS_OF_A_DECODER)
    return not (
        any(writes.name_stored(name) for name in names)
        or any(writes.key_stored(owner, key, text_of) for owner, key in keys)
    )


def _string_answered(call: JsCallExpression, accessor: AccessorFunction, table: RotatedStrings) -> str:
    """
    The string *call*, a call to *accessor*, answers once the strings stand in the order of *table*.
    Raises `refinery.lib.scripts.js.deobfuscation.stringarray.arithmetic.EvaluationError` where the
    call names none, or where the accessor may answer with one it kept while the table was turned
    (`refinery.lib.scripts.js.deobfuscation.stringarray.kits.KeptStrings`).
    """
    table.kept.check(accessor, position_asked(call, accessor), table.strings)
    return decode_call(call, accessor, table.strings)


def _text_of(model: SemanticModel, decoders: Decoders, table: RotatedStrings, node: Node) -> str | None:
    """
    The string *node* comes to where it is a call of one of the *decoders* reading *table*, or
    `None`.
    """
    call = strip_parens(node)
    if call is None or (accessor := decoders.called_by(model, call)) is None:
        return None
    assert isinstance(call, JsCallExpression)
    try:
        return _string_answered(call, accessor, table)
    except EvaluationError:
        return None


def _replace_accessor_calls(
    root: Node,
    model: SemanticModel,
    decoders: Decoders,
    table: RotatedStrings,
    inside: AbstractSet[int],
) -> int:
    """
    Replace every call to a decoder below *root* with the string it answers (`_string_answered`). A
    call is one to a decoder when its callee resolves to a binding of *decoders*. A call at one of
    the nodes *inside* the infrastructure stays: the rotation reads the array it is still turning,
    and answering those reads with the strings the turning ends on stops the loop before it turns,
    so a call the pass leaves standing would read the array unturned. Returns the number of replaced
    calls.
    """
    calls: list[tuple[JsCallExpression, AccessorFunction]] = []
    for node in root.walk():
        if id(node) in inside:
            continue
        if (accessor := decoders.called_by(model, node)) is not None:
            assert isinstance(node, JsCallExpression)
            calls.append((node, accessor))
    count = 0
    for call, accessor in calls:
        try:
            value = _string_answered(call, accessor, table)
        except EvaluationError:
            continue
        _replace_in_parent(call, make_string_literal(value))
        count += 1
    return count


def _nodes_of(parts: Sequence[Node]) -> set[int]:
    """
    The identities of every node of *parts*, the parts of a string array. A reference from one of
    them into another goes with their removal, and only one from outside all of them keeps them.
    """
    return {id(node) for part in parts for node in part.walk()}


def _replaced_before(
    models: ModelCache,
    function: JsFunctionDeclaration,
    binding: Binding,
    uses: Sequence[Node],
) -> bool:
    """
    Whether *binding*, the name of *function*, holds another value by the time any of *uses* reads
    it: a function declared under the name further down among the same statements takes its place
    before the first of them runs, and a declaration with a value does where it runs.
    """
    if binding.copies_made:
        return False
    statements = statement_list(function.parent) or []
    further_down = {id(statement) for statement in itertools.dropwhile(lambda it: it is not function, statements)}
    for name in binding.declarations:
        declaration = name.parent
        if isinstance(declaration, JsFunctionDeclaration):
            if declaration is not function and id(declaration) in further_down:
                return True
        elif isinstance(declaration, JsVariableDeclarator) and declaration.init is not None:
            if models.dominance.runs_before_all(declaration, uses):
                return True
    return False


def _nothing_outside_spells(models: ModelCache, removed: Sequence[Node], inside: AbstractSet[int]) -> bool:
    """
    Whether deleting *removed*, the parts of a string array whose nodes are *inside*, takes no value
    from a use of a name they declare
    (`refinery.lib.scripts.js.deobfuscation.stringarray.kits.spelled_outside`,
    `refinery.lib.scripts.js.deobfuscation.stringarray.kits.read_off_the_global_object`) and no
    export with it. A function another declaration of its name replaces before every such use
    (`_replaced_before`) gives them none.
    """
    model = models.model
    for part in removed:
        if not isinstance(part, (JsFunctionDeclaration, JsVariableDeclarator)) or not isinstance(part.id, JsIdentifier):
            continue
        binding = model.binding_of(part.id)
        if binding is None or binding.exported or read_off_the_global_object(model, binding):
            return False
        uses = spelled_outside(model, binding, inside)
        if not uses or isinstance(part, JsFunctionDeclaration) and _replaced_before(models, part, binding, uses):
            continue
        return False
    return True


def _remove_infrastructure(nodes: Sequence[Node]) -> None:
    """
    Delete *nodes*, the parts of a string array, each the way its kind is deleted: a declarator
    through `refinery.lib.scripts.js.deobfuscation.helpers.remove_declarator`, so that the
    declaration holding it goes too once it holds nothing else, and every other node out of the
    list of statements, or of the expressions of a comma sequence, that it stands in.
    """
    for node in nodes:
        if isinstance(node, JsVariableDeclarator):
            remove_declarator(node)
        else:
            _remove_from_parent(node)


class _CachedResolution(NamedTuple):
    """
    Cached result of a successful array rotation simulation, stored on the function holding the
    array to survive across pipeline iterations. This prevents re-simulation failures when the
    simplifier modifies the checksum expression in the rotation IIFE between string array passes.
    The result holds for the accessors `_accessor_signature` describes.
    """
    table: RotatedStrings
    accessors: list[tuple[str, int, Encoding, Cache]]


def _accessor_signature(accessors: Sequence[AccessorFunction]) -> list[tuple[str, int, Encoding, Cache]]:
    """
    What a cached rotation was simulated with of each of the *accessors*: its name, its offset, its
    encoding and where it keeps its strings.
    """
    return [(accessor.name, accessor.base_offset, accessor.encoding, accessor.cache) for accessor in accessors]


_CACHE_ATTR = '_stringarray_cache'


class JsStringArrayResolver(UnitTransformer):
    """
    Resolve every call of an accessor of a string array to the string it returns, and remove the
    array, its accessors and its rotation where nothing else names them.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.unitpass`) and decides about a string array in the
    look at the function holding it, a function declaration standing in a script or a block
    (`_statements_beside`). A function whose code does not have the shape of the array holder
    (`refinery.lib.scripts.js.deobfuscation.stringarray.kits.array_function`) is decided reading
    that code alone; the accessors, decoders and rotation it finds beside it, the resolution and its
    edits read the whole program
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`).
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})
    looks_at = (JsFunctionDeclaration,)

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript) or not isinstance(unit, JsFunctionDeclaration):
            return
        model = model_cache(self, program).model
        array = model.reading_the_code_below(unit, functools.partial(array_function, unit))
        if array is not None:
            model.reading_the_whole_program(functools.partial(self._resolve, program, array))

    def _table_as_read(
        self,
        models: ModelCache,
        array: ArrayFunction,
        accessors: Sequence[AccessorFunction],
        decoders: Decoders,
        rotation: RotationIIFE | None,
    ) -> RotatedStrings | None:
        """
        The string table in the order the accessors read it, or `None` when that order cannot be
        established. A rotation reorders the table until a checksum matches, so a found one is
        simulated and its result cached on the function holding the array — a later pass may
        simplify the checksum expression into something this resolver can no longer read, and a
        scope may hold more than one array. The checksum reads the table through the calls in it
        that *decoders* says reach an accessor, and parses numbers with the calls in it of the
        `parseInt` no scope around them binds. Where no rotation is found, the literal already
        spells the order the accessors read.
        """
        if rotation is None:
            return RotatedStrings(array.strings, KeptStrings())
        signature = _accessor_signature(accessors)
        cache: _CachedResolution | None = getattr(array.node, _CACHE_ATTR, None)
        if cache is not None and cache.accessors == signature:
            return cache.table
        checksum = extract_checksum_expression(rotation.body, rotation.target_param)
        if checksum is None:
            return None
        model = models.model
        calls = [node for node in checksum.walk() if isinstance(node, JsCallExpression)]
        decoder_calls = {
            id(node): accessor for node in calls
            if (accessor := decoders.called_by(model, node)) is not None
        }
        parse_int_calls = {
            id(node) for node in calls
            if isinstance(node.callee, JsIdentifier)
            and node.callee.name == 'parseInt'
            and model.resolve(node.callee) is None
        }
        table = simulate_rotation(array.strings, checksum, decoder_calls, parse_int_calls, rotation.target)
        if table is not None:
            set_stash(array.node, _CACHE_ATTR, _CachedResolution(table, signature))
        return table

    def _resolve(self, root: JsScript, array: ArrayFunction) -> None:
        """
        Resolve the accessor calls of the string array *array* holds, among the statements its
        function stands in, and remove what nothing names any longer. A string array in the body of
        a `with` statement stays, since the object may supply any name its parts read.
        """
        models = model_cache(self, root)
        model = models.model
        scope = _statements_beside(array.node)
        if scope is None or model.stands_in_a_with_body(array.node):
            return
        accessors = find_accessor_functions(model, scope.body, array)
        if not accessors:
            return
        rotation = find_rotation_iife(scope.body, array.name)
        machinery: list[Node] = [array.node, *(accessor.node for accessor in accessors)]
        if rotation is not None:
            machinery.append(rotation.node)
        if not reached_only_from(model, array, _nodes_of(machinery)):
            return
        decoders = find_decoders(model, scope, accessors)
        table = self._table_as_read(models, array, accessors, decoders, rotation)
        if table is None:
            return
        text_of = functools.partial(_text_of, model, decoders, table)
        if not _runs_on_its_own_builtins(models.intrinsic_writes, accessors, rotation, text_of):
            return
        infrastructure = [*machinery, *decoders.alias_declarators]
        inside = _nodes_of(infrastructure)
        replaced = _replace_accessor_calls(scope, model, decoders, table, inside)
        if _nothing_outside_spells(model_cache(self, root), infrastructure, inside):
            _remove_infrastructure(infrastructure)
            self.mark_changed()
        elif replaced > 0:
            self.mark_changed()
