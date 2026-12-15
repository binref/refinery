"""
Rewrite the spellings that reach an intrinsic prototype without naming it to `Owner.prototype`.

A prototype pollution gadget writes `Object.prototype` through a literal rather than through the
name — `({}).__proto__.z = 9`, `Object.getPrototypeOf({}).z = 9`,
`({}).constructor.prototype.z = 9` — and every one of them means the same object as
`Object.prototype`. Spelling it that way instead is what lets the rest of the pipeline trust the
write: the write scan records a write through a spelling under the owner of the literal, as it does
one through the name (`refinery.lib.scripts.js.analysis.intrinsics.spelled_owners`), but follows it
for certain only through the name, since a program that replaced the mechanism the spelling goes
through writes elsewhere. While a spelling stands, every fold asking whether the scan follows each
write on a built-in object
(`refinery.lib.scripts.js.analysis.effects.EffectModel.builtin_writes_followed`) is refused; the
gates below establish that the spelling reaches the owner.

The rewrite is the same shape as
`refinery.lib.scripts.js.deobfuscation.globalfinder.JsGlobalFinderInlining`, which already rewrites
a call that computes the global object to `globalThis`, and it earns its place the same way twice
over: the file the analyst reads says which object is being patched, and every existing check sees
the write with no new analysis behind it.

The identity is not unconditional and each gate below was established by running Node. It holds
because the mechanism each spelling goes through is the one the language installs, so a file that
replaces that mechanism is asking for something else — `Object.prototype.constructor = C` makes
`({}).constructor.prototype` mean `C.prototype`, and replacing the `__proto__` accessor or
`Object.getPrototypeOf` redirects the other two. Those are asked of the effect model per key,
since asking per name would refuse every file this exists for: a file that writes
`Object.prototype.z` has written `Object`.
"""
from __future__ import annotations

from typing import NamedTuple

from refinery.lib.scripts import Node, _replace_in_parent, is_attached
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.intrinsics import spelled_owners
from refinery.lib.scripts.js.analysis.model import Role, reference_role
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import BatchedUnitTransformer, access_key
from refinery.lib.scripts.js.keys import NO_IS_STRICTER
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsCallExpression,
    JsIdentifier,
    JsMemberExpression,
    JsObjectExpression,
    JsScript,
    JsSpreadElement,
    strip_parens,
)

_PROTO_KEY = '__proto__'

_GET_PROTOTYPE_OF = 'getPrototypeOf'

_CONSTRUCTOR_KEY = 'constructor'


class _Rewrite(NamedTuple):
    """
    A spelling a look decided to write as the prototype of the intrinsic *owner* names.
    """
    node: Node
    owner: str


class JsPrototypeSpellingNormalization(BatchedUnitTransformer[_Rewrite]):
    """
    Replace each expression that reaches an intrinsic prototype through a literal with the
    `Owner.prototype` that names it. See the module documentation for the spellings recognized and
    the gates the identity rests on.

    The pass looks at one unit of the semantic model at a time and decides in a batch
    (`refinery.lib.scripts.js.deobfuscation.helpers.BatchedUnitTransformer`): a look decides about
    each node of the code of its unit after the nodes below it, every decision of a sweep reads the
    tree the sweep started on, and the rewrites land once its last look ends. It rewrites only a
    spelling the write scan attributes to the same owner
    (`refinery.lib.scripts.js.analysis.intrinsics.spelled_owners`).

    A decision reads three facts: the keys the write scan records on the owner, or for no owner
    (`refinery.lib.scripts.js.analysis.effects.EffectModel.global_key_written`), whether the name
    of the owner reaches the host, and whether the elements of the literal the rewrite drops are
    free of effects. No rewrite of the sweep makes one of them stricter: the scan records the same
    names and keys for a write through a spelling as for one through the name the rewrite puts in
    its place, and no more keys for no owner, while whether it follows every write can only come to
    hold; a rewrite binds no name; and it puts in the place of an element a read free of effects.
    So a decision valid on the tree the sweep started on is valid on the tree it leaves. A spelling
    whose literal holds another spelling is decided on the tree before the inner one is written, and
    in the next run, which the records make due, as is every look whose answer a rewrite made more
    permissive.
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})

    def look(self, program: Node, unit: Node) -> None:
        """
        Decide about every recognized spelling in the code of *unit*, each after the spellings below
        it.
        """
        if not isinstance(program, JsScript):
            return
        cache = model_cache(self, program)
        for candidate in reversed(list(self.code_of(unit))):
            if not isinstance(candidate, (JsMemberExpression, JsCallExpression)):
                continue
            owner = self._owner_whose_prototype_is_named(candidate, cache)
            if owner is not None:
                self._submit(_Rewrite(candidate, owner))

    def _apply_plan(self, plan: _Rewrite) -> None:
        """
        Write the spelling of *plan* as the prototype its owner names, where the tree still holds
        it: a spelling inside another one the batch wrote before goes with it.
        """
        if is_attached(plan.node) and _replace_in_parent(plan.node, _a_prototype_of(plan.owner)):
            self.mark_changed()

    def _owner_whose_prototype_is_named(
        self,
        node: JsMemberExpression | JsCallExpression,
        cache: ModelCache,
    ) -> str | None:
        """
        The name of the intrinsic whose `prototype` *node* denotes, or `None` where *node* is not
        one of the recognized spellings or a gate refuses it. The models of *cache* are read only
        for a node of the shape of a spelling.

        The identity is one between *values*, so it settles only a spelling read as a value. A
        spelling standing where the language wants a reference — the target of an assignment, the
        operand of a `delete`, the head of a `for-in` — is a different question with a different
        answer: `({}).__proto__ = x` sets the prototype of an object nothing else can reach, while
        `Object.prototype = x` writes a property the language made neither writable nor
        configurable, which a module answers with a `TypeError` and the original answered with
        nothing at all.
        """
        if isinstance(node, JsCallExpression):
            return self._owner_read_through_get_prototype_of(node, cache)
        key = access_key(node)
        if key != _PROTO_KEY and key != 'prototype':
            return None
        if reference_role(node) is not Role.READ:
            return None
        if key == _PROTO_KEY:
            return self._owner_read_through_proto(node, cache)
        return self._owner_read_through_constructor(node, cache)

    def _owner_read_through_proto(
        self,
        node: JsMemberExpression,
        cache: ModelCache,
    ) -> str | None:
        """
        The owner of `<literal>.__proto__`. The accessor that answers it is installed on
        `Object.prototype` whatever the receiver is, so replacing it there redirects the spelling
        for an array literal as much as for an object one.

        Installing it *closer* redirects the spelling too, and only for that receiver: the key is
        found by an ordinary chain walk, so an own `__proto__` on `Array.prototype` shadows the
        accessor for every array and leaves it answering for everything else. Both names are asked
        because a write to either is one the read goes through.
        """
        owner = _owner_of_literal(node.object, cache)
        if owner is None or owner not in spelled_owners(node, NO_IS_STRICTER):
            return None
        effects = cache.effects
        if effects.global_key_written('Object', _PROTO_KEY):
            return None
        if effects.global_key_written(owner, _PROTO_KEY):
            return None
        return owner if cache.model.bare_name_reaches_the_host(owner, node) else None

    def _owner_read_through_constructor(
        self,
        node: JsMemberExpression,
        cache: ModelCache,
    ) -> str | None:
        """
        The owner of `<literal>.constructor.prototype`. The `constructor` the receiver inherits is a
        data property of the owner's own prototype, so a file that writes that key is naming its own
        function rather than the intrinsic.
        """
        inner = strip_parens(node.object)
        if not isinstance(inner, JsMemberExpression) or access_key(inner) != _CONSTRUCTOR_KEY:
            return None
        owner = _owner_of_literal(inner.object, cache)
        if owner is None or owner not in spelled_owners(inner, NO_IS_STRICTER):
            return None
        if cache.effects.global_key_written(owner, _CONSTRUCTOR_KEY):
            return None
        return owner if cache.model.bare_name_reaches_the_host(owner, node) else None

    def _owner_read_through_get_prototype_of(
        self,
        node: JsCallExpression,
        cache: ModelCache,
    ) -> str | None:
        """
        The owner of `Object.getPrototypeOf(<literal>)`, where `Object` is the intrinsic and the
        method is the one it was given.
        """
        callee = strip_parens(node.callee)
        if not isinstance(callee, JsMemberExpression) or access_key(callee) != _GET_PROTOTYPE_OF:
            return None
        base = strip_parens(callee.object)
        if not isinstance(base, JsIdentifier) or base.name != 'Object':
            return None
        if len(node.arguments) != 1:
            return None
        owner = _owner_of_literal(node.arguments[0], cache)
        if owner is None or owner not in spelled_owners(node, NO_IS_STRICTER):
            return None
        if cache.effects.global_key_written('Object', _GET_PROTOTYPE_OF):
            return None
        model = cache.model
        if not model.bare_name_reaches_the_host('Object', node):
            return None
        return owner if model.bare_name_reaches_the_host(owner, node) else None


def _owner_of_literal(node: Node | None, cache: ModelCache) -> str | None:
    """
    The intrinsic whose prototype a literal receiver inherits, or `None` for a receiver whose
    prototype is not knowable from the syntax alone or whose evaluation the rewrite may not drop.

    An array literal always inherits `Array.prototype`: no spelling of one says otherwise, an
    elision included. An object literal is taken only when it is empty, because every way of
    writing a `__proto__` key changes what the receiver answers — written with a colon it sets the
    prototype, and written as a shorthand or a computed key it installs an own property that
    shadows the accessor — and a spread carries one in from a value the syntax does not show.

    The receiver is the one part of the spelling the rewrite does not keep, so the elements have to
    be free of anything the program could miss: `[f()].__proto__` runs `f` and `Array.prototype`
    does not. A spread is refused outright rather than asked, since it iterates its argument and
    `[...null]` is a `TypeError` where the array it would build is not. The effect model of
    *cache* is read only for a literal with elements.
    """
    node = strip_parens(node)
    if isinstance(node, JsArrayExpression):
        if any(isinstance(element, JsSpreadElement) for element in node.elements):
            return None
        elements = [element for element in node.elements if element is not None]
        if elements and not all(
            cache.effects.is_side_effect_free(element, discarded=True, reads_may_throw=True)
            for element in elements
        ):
            return None
        return 'Array'
    if isinstance(node, JsObjectExpression) and not node.properties:
        return 'Object'
    return None


def _a_prototype_of(owner: str) -> JsMemberExpression:
    return JsMemberExpression(
        object=JsIdentifier(name=owner),
        property=JsIdentifier(name='prototype'),
        computed=False,
    )
