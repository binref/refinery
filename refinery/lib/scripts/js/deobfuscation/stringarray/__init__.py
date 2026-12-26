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

from typing import NamedTuple, Sequence

from refinery.lib.scripts import (
    Node,
    _remove_from_parent,
    _replace_in_parent,
    set_stash,
)
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.model import SemanticModel
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import (
    get_body,
    make_string_literal,
    nothing_still_names,
    remove_declarator,
    scope_decided_at,
)
from refinery.lib.scripts.js.deobfuscation.stringarray.codec import Encoding, EvaluationError
from refinery.lib.scripts.js.deobfuscation.stringarray.kits import (
    AccessorFunction,
    ArrayFunction,
    Decoders,
    array_function,
    array_order_is_literal,
    decode_call,
    find_accessor_functions,
    find_decoders,
)
from refinery.lib.scripts.js.deobfuscation.stringarray.rotation import (
    RotationIIFE,
    extract_checksum_expression,
    find_rotation_iife,
    simulate_rotation,
)
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    JsBlockStatement,
    JsCallExpression,
    JsFunctionDeclaration,
    JsScript,
    JsVariableDeclarator,
)


def _scope_holding(declaration: JsFunctionDeclaration) -> Node | None:
    """
    The scope whose body holds *declaration* as one of its statements: the script, or the block
    body of a function (`refinery.lib.scripts.js.deobfuscation.helpers.scope_decided_at`), or `None`
    where another statement list holds it.
    """
    parent = declaration.parent
    if isinstance(parent, JsScript):
        return parent
    if isinstance(parent, JsBlockStatement) and (function := parent.parent) is not None:
        if scope_decided_at(function) is parent:
            return parent
    return None


def _replace_accessor_calls(
    root: Node,
    model: SemanticModel,
    decoders: Decoders,
    strings: Sequence[str],
    infrastructure: Sequence[Node],
) -> int:
    """
    Replace every call to a decoder below *root* with the string `decode_call` reads for it from
    *strings*, the table in the order the accessors read it. A call is one to a decoder when its
    callee resolves to a binding of *decoders*. A call inside the *infrastructure* stays: the
    rotation reads the array it is still turning, and answering those reads with the strings the
    turning ends on stops the loop before it turns, so a call the pass leaves standing would read
    the array unturned. Returns the number of replaced calls.
    """
    machinery = {id(node) for part in infrastructure for node in part.walk()}
    calls: list[tuple[JsCallExpression, AccessorFunction]] = []
    for node in root.walk():
        if id(node) in machinery:
            continue
        if (accessor := decoders.called_by(model, node)) is not None:
            assert isinstance(node, JsCallExpression)
            calls.append((node, accessor))
    count = 0
    for call, accessor in calls:
        try:
            value = decode_call(call, accessor, strings)
        except EvaluationError:
            continue
        _replace_in_parent(call, make_string_literal(value))
        count += 1
    return count


def _infrastructure_nodes(
    array: ArrayFunction,
    accessors: list[AccessorFunction],
    rotation: RotationIIFE | None,
    decoders: Decoders,
) -> list[Node]:
    """
    Every node the string-array infrastructure occupies: the array function, the accessor functions,
    the rotation IIFE that puts the strings in order, and the declarators that alias an accessor.
    They are collected before anything is removed, so that the names they declare can be asked about
    together — a reference from one of them into another goes with the removal, and only a reference
    from outside all of them keeps the infrastructure alive.
    """
    nodes: list[Node] = [array.node]
    nodes.extend(accessor.node for accessor in accessors)
    if rotation is not None:
        nodes.append(rotation.node)
    nodes.extend(decoders.alias_declarators)
    return nodes


def _remove_infrastructure(nodes: Sequence[Node]) -> None:
    """
    Delete the nodes `_infrastructure_nodes` collected, each the way its kind is deleted: a
    declarator through `refinery.lib.scripts.js.deobfuscation.helpers.remove_declarator`, so that the
    declaration holding it goes too once it holds nothing else, and every other node out of the
    statement list it sits in.
    """
    for node in nodes:
        if isinstance(node, JsVariableDeclarator):
            remove_declarator(node)
        else:
            _remove_from_parent(node)


class _CachedResolution(NamedTuple):
    """
    Cached result of a successful array rotation simulation, stored on the scope root node to
    survive across pipeline iterations. This prevents re-simulation failures when the simplifier
    modifies the checksum expression in the rotation IIFE between string array passes. The result
    holds for the accessors `_accessor_signature` describes.
    """
    resolved: list[str]
    accessors: list[tuple[str, int, Encoding]]


def _accessor_signature(accessors: Sequence[AccessorFunction]) -> list[tuple[str, int, Encoding]]:
    """
    The name, offset and encoding of each of the *accessors*, which is what a cached rotation was
    simulated with.
    """
    return [(accessor.name, accessor.base_offset, accessor.encoding) for accessor in accessors]


_CACHE_ATTR = '_stringarray_cache'


class JsStringArrayResolver(UnitTransformer):
    """
    Resolve every call of an accessor of a string array to the string it returns, and remove the
    array, its accessors and its rotation where nothing else names them.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.unitpass`) and decides about a string array in the
    look at the function holding it, a function declaration standing in the body of a scope
    (`refinery.lib.scripts.js.deobfuscation.helpers.scope_decided_at`). A function whose code does
    not have the shape of the array holder (`array_function`) is decided reading that code alone;
    the accessors, decoders and rotation it finds in the body of the scope, the resolution and its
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

    def _strings_in_read_order(
        self,
        models: ModelCache,
        array: ArrayFunction,
        accessors: Sequence[AccessorFunction],
        decoders: Decoders,
        rotation: RotationIIFE | None,
    ) -> list[str] | None:
        """
        The string table in the order the accessors read it, or `None` when that order cannot be
        established. A rotation reorders the table until a checksum matches, so a found one is
        simulated and its result cached on the function holding the array — a later pass may
        simplify the checksum expression into something this resolver can no longer read, and a
        scope may hold more than one array. The checksum reads the table through the calls in it
        that *decoders* says reach an accessor, and parses numbers with the `parseInt` calls in it
        whose callee is the built-in where the rotation runs
        (`refinery.lib.scripts.js.analysis.cache.ModelCache.trust_at`): a program that declares a
        `parseInt` of its own rotates its table by what that function answers. The rotation moves
        the elements with the `push` and `shift` of arrays, which must be the built-ins there too.
        Where no rotation is found, the literal already spells the order the accessors read, unless
        the model can name a hand that reaches the array besides them.
        """
        model = models.model
        if rotation is None:
            if not array_order_is_literal(model, array, accessors):
                return None
            return array.strings
        signature = _accessor_signature(accessors)
        cache: _CachedResolution | None = getattr(array.node, _CACHE_ATTR, None)
        if cache is not None and cache.accessors == signature:
            return cache.resolved
        checksum = extract_checksum_expression(rotation.body, rotation.target_param)
        if checksum is None:
            return None
        decoder_calls = {
            id(node): accessor for node in checksum.walk()
            if (accessor := decoders.called_by(model, node)) is not None
        }
        trust = models.trust_at(rotation.node)
        if not trust.prototype(list):
            return None
        parse_int_calls = {
            id(node) for node in checksum.walk()
            if isinstance(node, JsCallExpression) and trust.intrinsic(node.callee) == 'parseInt'
        }
        resolved = simulate_rotation(array.strings, checksum, decoder_calls, parse_int_calls, rotation.target)
        if resolved is None:
            return None
        set_stash(array.node, _CACHE_ATTR, _CachedResolution(resolved, signature))
        return resolved

    def _resolve(self, root: JsScript, array: ArrayFunction) -> None:
        """
        Resolve the accessor calls of the string array *array* holds, in the scope whose body holds
        its function, and remove what nothing names any longer.
        """
        if (scope := _scope_holding(array.node)) is None:
            return
        body = get_body(scope)
        if body is None:
            return
        models = model_cache(self, root)
        model = models.model
        accessors = find_accessor_functions(model, body, array.name)
        if not accessors:
            return
        decoders = find_decoders(model, scope, accessors)
        rotation = find_rotation_iife(body, array.name)
        resolved = self._strings_in_read_order(models, array, accessors, decoders, rotation)
        if resolved is None:
            return
        infrastructure = _infrastructure_nodes(array, accessors, rotation, decoders)
        replaced = _replace_accessor_calls(scope, model, decoders, resolved, infrastructure)
        if nothing_still_names(model_cache(self, root).model, infrastructure):
            _remove_infrastructure(infrastructure)
            self.mark_changed()
        elif replaced > 0:
            self.mark_changed()
