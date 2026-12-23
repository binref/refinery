"""
Where a JavaScript program may give a function a conversion of its own from code that does not name
the function. Converting a function (`String(W)`, `W + ''`) consults its `Symbol.toPrimitive`, then
its `toString` and `valueOf`, each through its prototype chain, and a program changes the answer by
giving the function one of these methods of its own or a new prototype.

`refinery.lib.scripts.js.analysis.effects.EffectModel.function_object_untouched` follows a function
through the names that hold it and refuses wherever one hands it on. A function handed on may still
never receive such a method: `ConversionInstalls` scans the whole program once for every install
that could reach a function, so a function handed on that no install reaches still converts to the
text it was written with. A key known only at runtime is no evidence of an install. A key the run
decodes later is, which is why a fold resting on the absence of evidence waits for a tree the run
has settled; `ConversionSettlement` is the record of that wait.
"""
from __future__ import annotations

import weakref

from typing import TYPE_CHECKING, Callable, Iterable, Iterator, NamedTuple, Sequence, TypeVar, cast

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.intrinsics import GLOBAL_OBJECT
from refinery.lib.scripts.js.analysis.model import (
    FUNCTION_NODES,
    Binding,
    BindingKind,
    ReferenceNode,
    Role,
    call_of,
    constructed_class,
    element_positions,
    enclosing_member_access,
    enclosing_operator,
    is_member_write_target,
    read_is_only_tested,
    receiver_owner,
    reference_role,
)
from refinery.lib.scripts.js.keys import (
    SETTLED_TREE,
    expression_key,
    installers_read,
    key_is,
    key_text,
)
from refinery.lib.scripts.js.model import (
    ACCESSOR_INSTALL_METHODS,
    CONVERSION_INSTALL_METHODS,
    RECEIVER_INSTALL_METHODS,
    JsArrayExpression,
    JsArrayPattern,
    JsAssignmentExpression,
    JsAssignmentPattern,
    JsBinaryExpression,
    JsBooleanLiteral,
    JsCallExpression,
    JsClassDeclaration,
    JsClassExpression,
    JsConditionalExpression,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsLogicalExpression,
    JsMemberExpression,
    JsMethodDefinition,
    JsNewExpression,
    JsNullLiteral,
    JsNumericLiteral,
    JsObjectExpression,
    JsObjectPattern,
    JsProperty,
    JsPropertyDefinition,
    JsPropertyKind,
    JsRegExpLiteral,
    JsSequenceExpression,
    JsSpreadElement,
    JsStringLiteral,
    JsTaggedTemplateExpression,
    JsTemplateLiteral,
    JsThisExpression,
    JsUnaryExpression,
    JsUpdateExpression,
    strip_parens,
)

if TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.judgments import EffectJudgments

_T = TypeVar('_T')
_K = TypeVar('_K')

CONVERSION_KEYS = frozenset({'toString', 'valueOf', '__proto__'})
"""
The keys a write installs a conversion under: an own `toString` or `valueOf`, or a new prototype
through `__proto__`. `Symbol.toPrimitive` is no string; a member read named `toPrimitive` stands
for it whatever its object.
"""

_TO_PRIMITIVE = frozenset({'toPrimitive'})


class InstallFamily(NamedTuple):
    """
    The properties a scan of installs asks about (`ConversionInstalls`): the keys a member, a
    property or an installer spells them under (*keys*), the well-known symbols a member read
    named so stands for (*symbols*), the methods that install them given as a member's key
    (*methods*), those of `Reflect` that do (*reflected*), whether a plain store under such a key
    gives one (*stored*), whether a `delete` takes one away (*deleted*), and whether every function
    owns one already (*owned*), so that a copy from a source the scan cannot read may carry one.
    """
    keys: frozenset[str]
    symbols: frozenset[str]
    methods: frozenset[str]
    reflected: frozenset[str]
    stored: bool
    deleted: bool
    owned: bool


CONVERSIONS = InstallFamily(
    keys=CONVERSION_KEYS,
    symbols=_TO_PRIMITIVE,
    methods=CONVERSION_INSTALL_METHODS,
    reflected=frozenset({'set'}),
    stored=True,
    deleted=False,
    owned=False,
)
"""
The conversions of a function: an own `toString`, `valueOf` or `Symbol.toPrimitive`, or a new
prototype.
"""

NAMES = InstallFamily(
    keys=frozenset({'name'}),
    symbols=frozenset(),
    methods=ACCESSOR_INSTALL_METHODS,
    reflected=frozenset({'deleteProperty'}),
    stored=False,
    deleted=True,
    owned=True,
)
"""
The `name` of a function, which a plain store leaves as it is, since the property is not writable,
and which an installer redefines and a `delete` takes away, leaving the empty one of
`Function.prototype`.
"""

_CALL_OR_APPLY = frozenset({'call', 'apply'})
_PROTOTYPE = frozenset({'prototype'})
_CREATE = frozenset({'create'})
_REFLECT = frozenset({'Reflect'})
_BIND = frozenset({'bind'})
_GET_OWN_PROPERTY_DESCRIPTOR = frozenset({'getOwnPropertyDescriptor'})

NON_FUNCTION_BUILDERS = frozenset({
    'Array',
    'Map',
    'Set',
    'WeakMap',
    'WeakSet',
    'Date',
    'RegExp',
    'Error',
    'TypeError',
    'RangeError',
    'SyntaxError',
    'ReferenceError',
    'EvalError',
    'URIError',
    'ArrayBuffer',
    'DataView',
    'Uint8Array',
    'Int8Array',
    'Uint16Array',
    'Int16Array',
    'Uint32Array',
    'Int32Array',
    'Float32Array',
    'Float64Array',
    'Uint8ClampedArray',
    'BigInt64Array',
    'BigUint64Array',
    'Promise',
    'String',
    'Number',
    'Boolean',
})
"""
Built-ins whose result is never a function, whether they are called or constructed.
"""

_NAME_DEPTH = 8
"""
How many names a reader follows through the values they are given. A reader that reaches the limit
answers as if the name could hold anything: a key may spell a conversion, a receiver may hold any
function. The limit bounds a chain of names each holding the previous one.
"""


class _ArgumentAt(NamedTuple):
    """
    An element of the `arguments` of *function*: the one at *position*, or any one when it is
    `None`. A key reader follows it the way it follows a name.
    """
    function: JsFunctionDeclaration | JsFunctionExpression
    position: int | None


_VALUE_FREE_OF_FUNCTIONS = (
    JsObjectExpression,
    JsArrayExpression,
    JsStringLiteral,
    JsNumericLiteral,
    JsBooleanLiteral,
    JsNullLiteral,
    JsRegExpLiteral,
    JsTemplateLiteral,
    JsUnaryExpression,
    JsBinaryExpression,
    JsUpdateExpression,
)


class ConversionSettlement:
    """
    The record one deobfuscation run keeps of the conversions it could not fold yet. A function that
    is handed on, with no evidence that an install reaches it, folds only on the tree the run has
    settled: the one the pipeline reached its fixpoint on, where every key the run can decode has
    been decoded. A question asked on any other tree is refused, and the record notes the tree it
    was asked on. When the pipeline reaches its fixpoint on a tree a question was refused on, the
    run settles that tree and runs again. A change in that run leaves the settled tree behind,
    since it may let the run decode a key that spells an install, so the questions asked after it
    wait for the next fixpoint.
    """

    def __init__(self):
        self.version: int | None = None
        self.waiting: int | None = None

    def settled(self, version: int) -> bool:
        """
        Whether the tree at *version* is the one the run settled.
        """
        return version == self.version

    def defer(self, version: int) -> None:
        """
        Record that a question asked on the tree at *version* was refused until a settled tree.
        """
        self.waiting = version

    def waits_on(self, version: int) -> bool:
        """
        Whether a question was refused on the tree at *version*, the last tree it was asked on.
        """
        return version == self.waiting

    def settle(self, version: int) -> None:
        """
        Declare that the pipeline reached its fixpoint on the tree at *version*.
        """
        self.version = version
        self.waiting = None

    def reopen(self) -> None:
        """
        Declare that the run now assumes more than it did when it settled a tree, so the passes may
        decode keys they could not decode there: no tree is settled, and none waits, until the
        pipeline reaches its next fixpoint.
        """
        self.version = None
        self.waiting = None


def _is_direct_callee(node: Node) -> bool:
    """
    Whether *node*, through any parentheses, is the callee of a call.
    """
    return isinstance(call_of(node), JsCallExpression)


def _owns_a_prototype(value: Node | None) -> bool:
    """
    Whether the literal *value* makes an object that owns a `prototype` the language gives it as a
    plain object: a class, or a function that is no arrow and no method, and is a generator if it
    is `async`. Any other function reads `prototype` off the objects it inherits from.
    """
    if isinstance(value, (JsClassDeclaration, JsClassExpression)):
        return True
    if not isinstance(value, (JsFunctionDeclaration, JsFunctionExpression)):
        return False
    holder = value.parent
    is_a_method = isinstance(holder, JsMethodDefinition) or (
        isinstance(holder, JsProperty)
        and (holder.method or holder.kind is not JsPropertyKind.INIT)
    )
    if is_a_method:
        return value.generator
    return value.generator or not value.is_async


def _stores_under_its_key(member: JsMemberExpression) -> bool:
    """
    Whether *member* is the target of a write that stores a value under its key, which a `delete`
    of it does not.
    """
    if not is_member_write_target(member):
        return False
    governor = enclosing_operator(member)
    return not (isinstance(governor, JsUnaryExpression) and governor.operator == 'delete')


def _spread_out(arguments: Sequence[Node]) -> tuple[list[Node], bool]:
    """
    The arguments a call passes as far as their positions are known, every spread of an array
    literal written out in place, and whether a spread of anything else hides the arguments after
    them.
    """
    spread: list[Node] = []
    for argument in arguments:
        stripped = strip_parens(argument)
        if not isinstance(stripped, JsSpreadElement):
            spread.append(argument if stripped is None else stripped)
            continue
        array = strip_parens(stripped.argument)
        if not isinstance(array, JsArrayExpression):
            return spread, True
        for element in array.elements:
            element = strip_parens(element)
            if element is None or isinstance(element, JsSpreadElement):
                return spread, True
            spread.append(element)
    return spread, False


def _destructured_key(binding: Binding) -> str | None:
    """
    The key a destructuring pattern takes the value of *binding* from, or `None`.
    """
    if not binding.declarations:
        return None
    parent = binding.declarations[0].parent
    if isinstance(parent, JsAssignmentPattern):
        parent = parent.parent
    if isinstance(parent, JsProperty) and isinstance(parent.parent, JsObjectPattern):
        return key_text(parent)
    return None


def _entry_position(binding: Binding) -> tuple[JsArrayPattern, int] | None:
    """
    The array pattern that declares *binding* and its position in it, the way a loop over
    `Object.entries` names a key and its value: `[k, v]`.
    """
    if not binding.declarations:
        return None
    declaration = binding.declarations[0]
    pattern = declaration.parent
    if not isinstance(pattern, JsArrayPattern):
        return None
    for index, element in enumerate(pattern.elements):
        if element is declaration:
            return pattern, index
    return None


class ConversionInstalls:
    """
    The conversion installs of one script, scanned when its
    `refinery.lib.scripts.js.analysis.effects.EffectModel` is first asked a question that needs
    them (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments.conversion_installs`): every
    place that may give a function a `toString`, `valueOf` or `Symbol.toPrimitive` of its own, or
    a new prototype. `reach` holds the function literals one of them may reach, or `None` when one
    may reach any function. The scan asks about the properties of the family it is built for
    (`InstallFamily`), these conversions by default and the `name` of a function
    (`NAMES`, `refinery.lib.scripts.js.analysis.judgments.EffectJudgments.name_installs`) besides,
    where a `delete` counts and a plain store does not. An install counts when the program
    certainly makes it:

    - a write, but no `delete`, under a conversion key on a receiver that may hold a function;
    - an installer call (`refinery.lib.scripts.js.model.CONVERSION_INSTALL_METHODS`, also through
      `Reflect.set`) whose target may hold a function and which spells a conversion key, sets a
      prototype, or copies from a source spelling one;
    - a copy, onto a receiver that may hold a function, from a source the scan cannot read: an
      `assign` or `defineProperties` call, or a write or `defineProperty` under a key the scan
      cannot read whose value is read off another object under the same key, directly, through
      names, through `bind`, as its descriptor, or beside the key in a `[key, value]` entry. It
      counts only when the program gives some object an own conversion method a copy could carry.

    Any function may be reached when the program has a reflection surface, reads an installer or
    `Reflect` as a value other than through a name every read of which calls or tests it, or
    destructures an installer into such a name, or passes the target of an installer call through
    a spread the scan cannot write out.

    A key, a source or a receiver is read through the values its names are given, a parameter
    through the calls of its function the text shows
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.values_through_calls`), and a key also
    through the arguments those calls pass where it reads the function's own `arguments`. A key
    known only at runtime is no evidence. The readers remember their answers, a key per name and
    the others per name and depth, so a name reused for many writes is read once, and no answer
    depends on which question came first. The effect model that holds the scan is held back only
    weakly, so the two leave memory together.

    The scan reads the whole program, and a question answered from what it found, or from what its
    readers remember, reads the whole program as well
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`): which
    functions an install may reach, which names hold an installer, the key a name holds and what a
    source spells. A key a member, a property or an installer call spells by itself is read off
    that key alone.
    """

    def __init__(self, effects: EffectJudgments, family: InstallFamily = CONVERSIONS):
        self._effects = cast('EffectJudgments', weakref.proxy(effects))
        self._model = effects.model
        self._family = family
        self._keys: dict[Binding | _ArgumentAt, bool | None] = {}
        self._sources: dict[tuple[Binding, int], bool | None] = {}
        self._may_hold: dict[tuple[Binding, int], bool] = {}
        self._held: dict[tuple[Binding, int], frozenset[Node] | None] = {}
        self._fresh_receivers: dict[Node, bool] = {}
        self._prototypes_free_of_functions: dict[tuple[Binding, int], bool] = {}
        self._installer_aliases, self._installers_escape = self._collect_installer_aliases()
        self.reach = self._scan()

    def may_reach(self, function: Node) -> bool:
        """
        Whether some install may give *function* a conversion of its own: a read of the whole
        program (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`),
        which the scan found it in.
        """
        return self._model.reading_the_whole_program(lambda: self.reach is None or function in self.reach)

    def installers_of_call(self, call: JsCallExpression) -> list[str]:
        """
        The installers *call* may run, by their method names (`Reflect.set` for that one): those
        its callee may read off a member (`refinery.lib.scripts.js.keys.installers_read`), a
        receiver installer only where the call keeps its receiver, as one called without it throws,
        or the one a name it calls holds.
        """
        callee = strip_parens(call.callee)
        if isinstance(callee, JsIdentifier):
            binding = self._model.resolve(callee)
            if binding is None:
                return []
            installer = self._model.reading_the_whole_program(lambda: self._installer_aliases.get(binding))
            return [] if installer is None else [installer]
        installers: list[str] = []
        for member, receiver in installers_read(call):
            installer = self._installer_key(member)
            if installer is None or installer in installers:
                continue
            if receiver or installer not in RECEIVER_INSTALL_METHODS:
                installers.append(installer)
        return installers

    def install_spelled(self, call: JsCallExpression, installer: str, target: int) -> bool | None:
        """
        What the installer call *call* spells for the value at argument *target*, or for its
        receiver when *target* is -1: `True` a conversion key or a new prototype, `False` another
        key or a position it does not install on, `None` a key or a source known only at runtime.
        A spread of an array literal is read as the arguments it writes out.
        """
        arguments, hidden = _spread_out(call.arguments)

        def argument(index: int) -> Node | None:
            return arguments[index] if index < len(arguments) else None

        def unknown_past(index: int) -> bool:
            return hidden and index >= len(arguments)

        if installer == 'setPrototypeOf':
            return target == 0
        if installer in ('defineProperty', 'Reflect.deleteProperty'):
            if target != 0:
                return False
            return None if unknown_past(1) else self.spells_key(argument(1))
        if installer == 'Reflect.set':
            if target not in (0, 3):
                return False
            return None if unknown_past(1) else self.spells_key(argument(1))
        if installer in ('assign', 'defineProperties'):
            if target != 0:
                return False
            sources = arguments[1:]
            answers = self._model.reading_the_whole_program(lambda: [self._spells_source(source) for source in sources])
            if any(answers):
                return True
            if hidden or any(answer is None for answer in answers):
                return None
            return False
        if installer in RECEIVER_INSTALL_METHODS:
            if target != -1:
                return False
            return None if unknown_past(0) else self.spells_key(argument(0))
        return False

    def spells_member_key(self, key: Node | None, computed: bool) -> bool | None:
        """
        Whether the key of a member, a property or a class member spells a conversion key, in the
        sense of `spells_key`; a key that is not computed is its own name, quoted or not.
        """
        if computed:
            return self.spells_key(key)
        name = key.name if isinstance(key, JsIdentifier) else expression_key(key)
        return name in self._family.keys

    def spells_key(self, node: Node | None) -> bool | None:
        """
        Whether the key expression *node* spells a key of the family (`InstallFamily.keys`): `True`,
        `False` when it spells another key, `None` when it is known only at runtime. A member read
        named after one of its symbols, as `toPrimitive` is, counts whatever its object, and so does a
        name destructured from that key. A conditional is
        read through its branches the way a name is read through its values (`_key_of_name`), and
        an element of a function's own `arguments` through the arguments its calls pass there.
        """
        answer: bool | None = False
        for atom in self._key_atoms(node):
            if isinstance(atom, (Binding, _ArgumentAt)):
                name = atom
                atom = self._model.reading_the_whole_program(lambda: self._key_of_name(name))
            if atom is True:
                return True
            if atom is None:
                answer = None
        return answer

    def _key_atoms(self, node: Node | None) -> Iterator[Binding | _ArgumentAt | bool | None]:
        """
        What the key expression *node* may evaluate to, as `spells_key` reads it without following
        names: an answer of its own, or the name or the element of `arguments` whose values it
        takes.
        """
        node = strip_parens(node)
        if node is None:
            yield None
            return
        text = expression_key(node)
        if text is not None:
            yield text in self._family.keys
        elif isinstance(node, JsMemberExpression):
            if self._family.symbols and key_is(node, self._family.symbols, SETTLED_TREE):
                yield True
            elif key_text(node) is not None and self._effects.trusted_intrinsic(node.object) == 'Symbol':
                yield False
            else:
                yield self._argument_read(node)
        elif isinstance(node, JsSequenceExpression):
            yield from self._key_atoms(node.expressions[-1] if node.expressions else None)
        elif isinstance(node, JsConditionalExpression):
            yield from self._key_atoms(node.consequent)
            yield from self._key_atoms(node.alternate)
        elif isinstance(node, JsIdentifier):
            yield self._model.resolve(node)
        else:
            yield None

    def _argument_read(self, member: JsMemberExpression) -> Binding | _ArgumentAt | None:
        """
        What the key *member* reads when it takes an element of a function's own `arguments`: the
        parameter the function names at that position, which the element starts out as and a
        sloppy function's element keeps mirroring, or else the element itself; `None` for any
        other member.
        """
        receiver = strip_parens(member.object)
        if not isinstance(receiver, JsIdentifier):
            return None
        binding = self._model.resolve(receiver)
        if binding is None or binding.kind is not BindingKind.ARGUMENTS:
            return None
        function = binding.scope.node
        if not isinstance(function, (JsFunctionDeclaration, JsFunctionExpression)):
            return None
        positions = element_positions(member)
        if positions is None:
            return _ArgumentAt(function, None)
        if not positions:
            return None
        position = positions.start
        if position < len(function.params):
            parameter = function.params[position]
            if isinstance(parameter, JsIdentifier):
                return self._model.binding_of(parameter)
        return _ArgumentAt(function, position)

    def _key_of_name(self, name: Binding | _ArgumentAt) -> bool | None:
        """
        `spells_key` for a key the name or the element of `arguments` *name* holds: `True` when
        some value of it, or of a name those values lead to within `_NAME_DEPTH` names, spells a
        conversion key, or when the names lead on past that; `False` when every value read spells
        another key and every name read lists all its values; `None` otherwise. Each name is read
        once, so a cycle of names adds nothing the names in it do not hold, and the answer is
        remembered per name.
        """
        return self._remembered(self._keys, name, lambda: self._read_key_of_name(name))

    def _read_key_of_name(self, name: Binding | _ArgumentAt) -> bool | None:
        answer: bool | None = False
        seen = {name}
        level = [name]
        for _ in range(_NAME_DEPTH):
            following: list[Binding | _ArgumentAt] = []
            for source in level:
                atoms: Iterable[Binding | _ArgumentAt | bool | None]
                if source is not name and source in self._keys:
                    atoms = (self._keys[source],)
                elif isinstance(source, Binding) and _destructured_key(source) in self._family.symbols:
                    return True
                else:
                    if isinstance(source, Binding):
                        values, complete = self._model.values_through_calls(source)
                    else:
                        values, complete = self._model.arguments_through_calls(source.function, source.position)
                    if not complete or not values:
                        answer = None
                    atoms = (atom for value in values for atom in self._key_atoms(value))
                for atom in atoms:
                    if isinstance(atom, (Binding, _ArgumentAt)):
                        if atom not in seen:
                            seen.add(atom)
                            following.append(atom)
                    elif atom is True:
                        return True
                    elif atom is None:
                        answer = None
            if not following:
                return answer
            level = following
        return True

    def _spells_source(self, node: Node | None, depth: int = 0) -> bool | None:
        """
        Whether a source handed to `assign` or `defineProperties` spells a conversion key: `True`,
        `False`, or `None` for a source whose keys are unknown. An object literal is read with its
        spreads; a name through its values and the writes made through it.
        """
        node = strip_parens(node)
        if isinstance(node, JsObjectExpression):
            unknown = False
            for prop in node.properties:
                if isinstance(prop, JsSpreadElement):
                    spread = self._spells_source(prop.argument, depth + 1)
                    if spread:
                        return True
                    if spread is None:
                        unknown = True
                    continue
                if not isinstance(prop, JsProperty):
                    unknown = True
                    continue
                spelled = self.spells_member_key(prop.key, prop.computed)
                if spelled:
                    return True
                if spelled is None:
                    unknown = True
            return None if unknown else False
        if not isinstance(node, JsIdentifier) or depth >= _NAME_DEPTH:
            return None
        binding = self._model.resolve(node)
        if binding is None:
            return None

        def source_spelled() -> bool | None:
            values, complete = self._model.values_through_calls(binding)
            answers = [self._spells_source(value, depth + 1) for value in values]
            if any(answers):
                return True
            for read in binding.reads:
                member = enclosing_member_access(read)
                if (
                    member is not None
                    and _stores_under_its_key(member)
                    and self.spells_member_key(member.property, member.computed)
                ):
                    return True
            if (
                complete
                and values
                and self._effects.binding_is_immutable_container(binding)
                and all(answer is False for answer in answers)
            ):
                return False
            return None

        return self._remembered(self._sources, (binding, depth), source_spelled)

    def _may_hold_function(self, node: Node | None, depth: int = 0) -> bool:
        """
        Whether *node* may evaluate to a function. It certainly does not when it is one of these:

        - a literal other than a function, or an operator yielding a primitive;
        - the global object;
        - the result of a built-in in `NON_FUNCTION_BUILDERS`, or of `Object.create`, which builds a
          plain object whatever prototype it is given;
        - a `prototype` that holds no function (`_prototype_holds_no_function`);
        - a `this` only a constructor call supplies (`_this_is_fresh`);
        - a name every value of which certainly holds none.
        """
        node = strip_parens(node)
        if node is None:
            return False
        if isinstance(node, _VALUE_FREE_OF_FUNCTIONS):
            return False
        if isinstance(node, JsSequenceExpression):
            return bool(node.expressions) and self._may_hold_function(node.expressions[-1], depth)
        if isinstance(node, JsLogicalExpression):
            return self._may_hold_function(node.left, depth) or self._may_hold_function(node.right, depth)
        if isinstance(node, JsConditionalExpression):
            return self._may_hold_function(node.consequent, depth) or self._may_hold_function(node.alternate, depth)
        if isinstance(node, JsAssignmentExpression) and node.operator == '=':
            return self._may_hold_function(node.right, depth)
        if isinstance(node, JsThisExpression):
            return not self._this_is_fresh(node)
        if isinstance(node, (JsNewExpression, JsCallExpression)):
            callee = strip_parens(node.callee)
            if (
                isinstance(node, JsCallExpression)
                and isinstance(callee, JsMemberExpression)
                and key_is(callee, _CALL_OR_APPLY, SETTLED_TREE)
                and self._effects.trusted_intrinsic(callee.object) in NON_FUNCTION_BUILDERS
            ):
                return False
            if (
                isinstance(node, JsCallExpression)
                and isinstance(callee, JsMemberExpression)
                and key_is(callee, _CREATE, SETTLED_TREE)
                and self._effects.trusted_intrinsic(callee.object) == 'Object'
            ):
                return False
            return self._effects.trusted_intrinsic(node.callee) not in NON_FUNCTION_BUILDERS
        if isinstance(node, JsMemberExpression) and key_is(node, _PROTOTYPE, SETTLED_TREE):
            return not self._prototype_holds_no_function(node, depth)
        if not isinstance(node, JsIdentifier):
            return True
        if self._effects.intrinsic_of(node) is GLOBAL_OBJECT:
            return False
        if depth >= _NAME_DEPTH:
            return True
        binding = self._model.resolve(node)
        if binding is None:
            return True

        def may_hold() -> bool:
            values, complete = self._model.values_through_calls(binding)
            if not complete or not values:
                return True
            return any(self._may_hold_function(value, depth + 1) for value in values)

        return self._remembered(self._may_hold, (binding, depth), may_hold)

    def _held_functions(self, node: Node | None, depth: int = 0) -> frozenset[Node] | None:
        """
        The function literals *node* may evaluate to, or `None` when it may be any function.
        """
        node = strip_parens(node)
        if node is None:
            return frozenset()
        if isinstance(node, FUNCTION_NODES):
            return frozenset({node})
        if isinstance(node, (JsClassExpression, JsClassDeclaration)):
            return frozenset()
        if isinstance(node, JsSequenceExpression):
            parts = node.expressions[-1:]
        elif isinstance(node, JsLogicalExpression):
            parts = [node.left, node.right]
        elif isinstance(node, JsConditionalExpression):
            parts = [node.consequent, node.alternate]
        elif isinstance(node, JsAssignmentExpression) and node.operator == '=':
            parts = [node.right]
        elif isinstance(node, JsIdentifier):
            return self._functions_held_by_name(node, depth)
        else:
            return None if self._may_hold_function(node, depth) else frozenset()
        return self._union_of_held(parts, depth)

    def _functions_held_by_name(self, node: JsIdentifier, depth: int) -> frozenset[Node] | None:
        if self._effects.intrinsic_of(node) is GLOBAL_OBJECT:
            return frozenset()
        if depth >= _NAME_DEPTH:
            return None
        binding = self._model.resolve(node)
        if binding is None:
            return None

        def held() -> frozenset[Node] | None:
            values, complete = self._model.values_through_calls(binding)
            if not complete or not values:
                return None
            return self._union_of_held(values, depth + 1)

        return self._remembered(self._held, (binding, depth), held)

    def _union_of_held(self, parts: Iterable[Node | None], depth: int) -> frozenset[Node] | None:
        held: frozenset[Node] = frozenset()
        for part in parts:
            more = self._held_functions(part, depth)
            if more is None:
                return None
            held |= more
        return held

    def _this_is_fresh(self, node: JsThisExpression) -> bool:
        """
        Whether `this` at *node* is an object a constructor call has just built: the receiver of a
        class constructor whose class extends nothing or a built-in in `NON_FUNCTION_BUILDERS`, or
        of a plain function only `new` reaches (`_only_constructed`). The function must not reach
        itself without its name: its body names neither `new.target` nor its own `arguments` beyond
        index and length, and the program spells no `caller`. The answer is the function's, so it is
        remembered per function.
        """
        owner = receiver_owner(node)
        if not isinstance(owner, (JsFunctionDeclaration, JsFunctionExpression)):
            return False
        return self._remembered(self._fresh_receivers, owner, lambda: self._receiver_is_fresh(owner))

    def _receiver_is_fresh(self, owner: JsFunctionDeclaration | JsFunctionExpression) -> bool:
        """
        `_this_is_fresh` for every `this` of the function *owner*.
        """
        if owner.generator or owner.is_async:
            return False
        if self._model.reached_without_its_name(owner):
            return False
        if isinstance(owner.parent, JsMethodDefinition):
            cls = constructed_class(owner)
            if cls is None:
                return False
            return cls.super_class is None or self._effects.trusted_intrinsic(cls.super_class) in NON_FUNCTION_BUILDERS
        if isinstance(owner, JsFunctionDeclaration):
            names = self._model.function_names(owner)
            return names is not None and all(
                self._only_constructed(name, names.reads_of(name)) for name in names.bindings
            )
        if isinstance(owner.id, JsIdentifier):
            own = self._model.binding_of(owner.id)
            if own is not None and not self._only_constructed(own):
                return False
        return self._only_constructed(self._model.name_holding(owner))

    def _only_constructed(
        self, binding: Binding | None, reads: Sequence[ReferenceNode] | None = None,
    ) -> bool:
        """
        Whether every read of the name *binding*, which holds a function, constructs with it, reads
        its `prototype`, is the right of `instanceof`, or is a test; and the function cannot be
        reached another way: nothing reaches the name where no read of it stands
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_without_a_read`), and no
        `constructor` property escapes in the program
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.constructors_may_escape`). *reads*
        are the reads through which the name reaches the function, all of its reads by default
        (`refinery.lib.scripts.js.analysis.model.FunctionNames.reads_of`).
        """
        if binding is None or self._model.reached_without_a_read(binding):
            return False
        if self._model.constructors_may_escape():
            return False
        for read in binding.reads if reads is None else reads:
            parent = enclosing_operator(read)
            if isinstance(parent, JsNewExpression) and strip_parens(parent.callee) is read:
                continue
            if (
                isinstance(parent, JsMemberExpression)
                and strip_parens(parent.object) is read
                and key_is(parent, _PROTOTYPE, SETTLED_TREE)
            ):
                continue
            if (
                isinstance(parent, JsBinaryExpression)
                and parent.operator == 'instanceof'
                and strip_parens(parent.right) is read
            ):
                continue
            if read_is_only_tested(read):
                continue
            return False
        return True

    def _prototype_holds_no_function(self, member: JsMemberExpression, depth: int) -> bool:
        """
        Whether `X.prototype` at *member* certainly holds no function: `X` is a trusted built-in
        other than `Function`, or `X` names only literals that own a `prototype` the language gives
        as a plain object (`_owns_a_prototype`), and no code but what the reads of the function show
        may replace it (`_prototypes_of_hold_no_function`). The answer is the name's, so it is
        remembered per name and depth.
        """
        owner = strip_parens(member.object)
        trusted = self._effects.trusted_intrinsic(owner)
        if trusted is not None:
            return trusted != 'Function'
        if not isinstance(owner, JsIdentifier) or depth >= _NAME_DEPTH:
            return False
        binding = self._model.resolve(owner)
        if binding is None:
            return False
        return self._remembered(
            self._prototypes_free_of_functions,
            (binding, depth),
            lambda: self._prototypes_of_hold_no_function(binding, depth),
        )

    def _prototypes_of_hold_no_function(self, binding: Binding, depth: int) -> bool:
        """
        `_prototype_holds_no_function` for the `prototype` of every function the name *binding*
        holds. Every value of the name owns a `prototype` (`_owns_a_prototype`). The `prototype`
        of a class can be neither written nor redefined, so a class keeps the one it was given. For
        a function, nothing reaches the name where no read of it stands and no `constructor`
        property escapes, as `_only_constructed` asks; the function is reached without a name
        nowhere (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_without_its_name`);
        and no read of a name holding it (`_names_holding`) hands it to code that could replace its
        `prototype` (`_read_keeps_the_prototype`).
        """
        values, complete = self._model.values_through_calls(binding)
        if not complete or not values:
            return False
        literals = [strip_parens(value) for value in values]
        if not all(_owns_a_prototype(value) for value in literals):
            return False
        functions = [value for value in literals if isinstance(value, (JsFunctionDeclaration, JsFunctionExpression))]
        if not functions:
            return True
        if self._model.reached_without_a_read(binding) or self._model.constructors_may_escape():
            return False
        names: set[Binding] = {binding}
        for function in functions:
            if self._model.reached_without_its_name(function):
                return False
            holding = self._names_holding(function)
            if holding is None:
                return False
            names.update(holding)
        return all(self._read_keeps_the_prototype(read, depth) for name in names for read in name.reads)

    def _names_holding(self, function: JsFunctionDeclaration | JsFunctionExpression) -> set[Binding] | None:
        """
        The names that hold *function* by its own spelling: every name a declaration gives it
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.function_names`), which for one
        declared in a block includes the `var` Annex B copies it into, or the own name of a named
        function expression; `None` where the model knows them not.
        """
        if isinstance(function, JsFunctionDeclaration):
            names = self._model.function_names(function)
            return None if names is None else set(names.bindings)
        if function.id is None:
            return set()
        own = self._model.binding_of(function.id)
        return None if own is None else {own}

    def _read_keeps_the_prototype(self, read: ReferenceNode, depth: int) -> bool:
        """
        Whether the read *read* of a name holding a function hands the function to no code that
        could replace its `prototype`: it constructs or calls the function, is the right of
        `instanceof`, is a test that converts nothing (`read_is_only_tested`), or reads the
        `prototype` without calling it, where a write of it is the target of a plain store of a
        value that holds no function. A member access under any other key may run a getter or a
        setter the function inherits, or a method it carries, with the function as the receiver.
        """
        parent = enclosing_operator(read)
        if isinstance(parent, (JsNewExpression, JsCallExpression)) and strip_parens(parent.callee) is read:
            return True
        if isinstance(parent, JsBinaryExpression) and parent.operator == 'instanceof' and strip_parens(parent.right) is read:
            return True
        if read_is_only_tested(read, loosely=False):
            return True
        if not isinstance(parent, JsMemberExpression) or strip_parens(parent.object) is not read:
            return False
        if not key_is(parent, _PROTOTYPE, SETTLED_TREE):
            return False
        governor = enclosing_operator(parent)
        if isinstance(governor, JsCallExpression) and strip_parens(governor.callee) is parent:
            return False
        if isinstance(governor, JsTaggedTemplateExpression) and strip_parens(governor.tag) is parent:
            return False
        if not is_member_write_target(parent):
            return True
        return (
            isinstance(governor, JsAssignmentExpression)
            and governor.operator == '='
            and strip_parens(governor.left) is parent
            and not self._may_hold_function(governor.right, depth + 1)
        )

    def _is_global_reflect(self, node: Node | None) -> bool:
        node = strip_parens(node)
        return (
            isinstance(node, JsIdentifier)
            and node.name == 'Reflect'
            and self._model.is_reference(node)
            and self._model.resolve(node) is None
        )

    def _installer_key(self, member: JsMemberExpression) -> str | None:
        """
        The installer the member read *member* names, or `None`: one of the methods of the family,
        under its name, or one of its methods of `Reflect`, under the name `Reflect.` and its own.
        """
        family = self._family
        if key_is(member, family.methods, SETTLED_TREE):
            return key_text(member)
        if family.reflected and self._is_global_reflect(member.object) and key_is(member, family.reflected, SETTLED_TREE):
            return F'Reflect.{key_text(member)}'
        return None

    def _calls_or_tests_only(self, binding: Binding) -> bool:
        """
        Whether every read of *binding* calls it or only tests it, and nothing reaches the name
        without a read
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_without_a_read`).
        """
        if self._model.reached_without_a_read(binding):
            return False
        return all(_is_direct_callee(read) or read_is_only_tested(read) for read in binding.reads)

    def _installer_alias(self, member: JsMemberExpression) -> Binding | None:
        """
        The name the installer read *member* is stored into, when it is that name's one value and
        every read of the name calls or tests it.
        """
        alias = self._model.name_holding(member)
        if alias is None or strip_parens(self._model.singular_value(alias)) is not member:
            return None
        return alias if self._calls_or_tests_only(alias) else None

    def _pattern_alias(self, prop: JsProperty) -> Binding | None:
        """
        The name the destructuring property *prop* binds an installer to, when every read of the
        name calls or tests it.
        """
        target = strip_parens(prop.value)
        if isinstance(target, JsAssignmentPattern):
            target = strip_parens(target.left)
        if not isinstance(target, JsIdentifier):
            return None
        alias = self._model.declarator_store_binding(target)
        if alias is None:
            alias = self._model.resolve(target)
        if alias is None:
            return None
        return alias if self._calls_or_tests_only(alias) else None

    def _collect_installer_aliases(self) -> tuple[dict[Binding, str], bool]:
        """
        The names that hold an installer and are only called or tested, by the installer they hold,
        and whether an installer is read another way: as a value that is no such name's one value,
        or destructured into a name that is read another way. Destructuring `Reflect` hands it on
        as well.
        """
        aliases: dict[Binding, str] = {}
        escape = False
        for node in self._model.root.walk():
            if isinstance(node, JsMemberExpression):
                key = self._installer_key(node)
                if (
                    key is None
                    or is_member_write_target(node)
                    or _is_direct_callee(node)
                    or read_is_only_tested(node)
                ):
                    continue
                alias = self._installer_alias(node)
            elif isinstance(node, JsProperty) and isinstance(node.parent, JsObjectPattern):
                if key_is(node, _REFLECT, SETTLED_TREE):
                    escape = True
                    continue
                key = key_text(node)
                if key is None or not key_is(node, self._family.methods, SETTLED_TREE):
                    continue
                alias = self._pattern_alias(node)
            else:
                continue
            if alias is None:
                escape = True
            else:
                aliases[alias] = key
        return aliases, escape

    def _is_copy_write(self, member: JsMemberExpression) -> bool:
        """
        Whether the write through *member* stores, under a key the scan cannot read, a value read
        off another object under the same key (`_copies_under`).
        """
        store = enclosing_operator(member)
        if not isinstance(store, JsAssignmentExpression) or strip_parens(store.left) is not member:
            return False
        key = strip_parens(member.property)
        if not member.computed or not isinstance(key, JsIdentifier):
            return False
        binding = self._model.resolve(key)
        return binding is not None and self._copies_under(store.right, binding)

    def _copies_under(self, value: Node | None, key: Binding, depth: int = 0) -> bool:
        """
        Whether *value* is read off another object under the name *key* holds: `s[k]`, a copy of
        that bound with `bind`, its descriptor `Object.getOwnPropertyDescriptor(s, k)`, a name
        holding one of these, or the value beside *key* in a `[key, value]` entry.
        """
        value = strip_parens(value)
        if isinstance(value, JsMemberExpression):
            other = strip_parens(value.property)
            return value.computed and isinstance(other, JsIdentifier) and self._model.resolve(other) is key
        if isinstance(value, JsCallExpression):
            callee = strip_parens(value.callee)
            if not isinstance(callee, JsMemberExpression):
                return False
            if key_is(callee, _BIND, SETTLED_TREE):
                return self._copies_under(callee.object, key, depth)
            if len(value.arguments) > 1 and key_is(callee, _GET_OWN_PROPERTY_DESCRIPTOR, SETTLED_TREE):
                other = strip_parens(value.arguments[1])
                return isinstance(other, JsIdentifier) and self._model.resolve(other) is key
            return False
        if not isinstance(value, JsIdentifier) or depth >= _NAME_DEPTH:
            return False
        binding = self._model.resolve(value)
        if binding is None:
            return False
        entry = _entry_position(binding)
        if entry is not None and entry[1] == 1 and _entry_position(key) == (entry[0], 0):
            return True
        values, _ = self._model.values_through_calls(binding)
        return any(self._copies_under(other, key, depth + 1) for other in values)

    def _gives_an_own_conversion(self, node: Node) -> bool:
        """
        Whether *node* gives some object an own conversion method a copy could carry: the key of an
        object literal's property, of a class method or of a class field, a member write, or an
        install spelling a conversion key.
        """
        if isinstance(node, JsProperty):
            return (
                isinstance(node.parent, JsObjectExpression)
                and self.spells_member_key(node.key, node.computed) is True
            )
        if isinstance(node, (JsMethodDefinition, JsPropertyDefinition)):
            return self.spells_member_key(node.key, node.computed) is True
        if isinstance(node, JsMemberExpression):
            return _stores_under_its_key(node) and self.spells_member_key(node.property, node.computed) is True
        if isinstance(node, JsCallExpression):
            return any(
                self.install_spelled(node, installer, target) is True
                for installer in self.installers_of_call(node)
                for target in (-1, 0, 3)
            )
        return False

    def _gives_some_object_an_own_conversion(self) -> bool:
        """
        Whether the program gives some object an own conversion method (`_gives_an_own_conversion`),
        as it does wherever every function owns a property of the family already.
        """
        if self._family.owned:
            return True
        return any(self._gives_an_own_conversion(node) for node in self._model.root.walk())

    def _reads_reflect_as_a_value(self, node: JsIdentifier) -> bool:
        if not self._is_global_reflect(node) or reference_role(node) is not Role.READ:
            return False
        if read_is_only_tested(node):
            return False
        parent = enclosing_member_access(node)
        return parent is None or key_text(parent) is None

    def _scan(self) -> frozenset[Node] | None:
        """
        The function literals some install may reach, or `None` when one may reach any function.
        """
        if self._installers_escape or self._model.has_reflection_surface():
            return None
        sites: list[Node | None] = []
        copies: list[Node | None] = []
        for node in self._model.root.walk():
            if isinstance(node, JsIdentifier):
                if self._reads_reflect_as_a_value(node):
                    return None
            elif isinstance(node, JsMemberExpression):
                if is_member_write_target(node):
                    stores = _stores_under_its_key(node)
                    if not (self._family.stored if stores else self._family.deleted):
                        continue
                    spelled = self.spells_member_key(node.property, node.computed)
                    if spelled is True or spelled is None and not stores:
                        sites.append(node.object)
                    elif spelled is None and self._is_copy_write(node):
                        copies.append(node.object)
                elif not read_is_only_tested(node) and key_is(node, _REFLECT, SETTLED_TREE):
                    return None
            elif isinstance(node, JsCallExpression):
                if self._collect_install_sites(node, sites, copies):
                    return None
        if copies and self._gives_some_object_an_own_conversion():
            sites.extend(copies)
        return self._union_of_held(sites, 0)

    def _collect_install_sites(
        self,
        call: JsCallExpression,
        sites: list[Node | None],
        copies: list[Node | None],
    ) -> bool:
        """
        Add the receivers the installer call *call* installs a conversion on to *sites*, and those
        it copies onto from a source the scan cannot read to *copies*, for each installer it may run
        (`installers_of_call`). Answers whether the call may install on any function: a spread
        hides which value it installs on.
        """
        anywhere = False
        for installer in self.installers_of_call(call):
            anywhere = self._collect_installs_of(call, installer, sites, copies) or anywhere
        return anywhere

    def _collect_installs_of(
        self,
        call: JsCallExpression,
        installer: str,
        sites: list[Node | None],
        copies: list[Node | None],
    ) -> bool:
        """
        `_collect_install_sites` for the one installer *installer* the call *call* may run. Where
        every function owns a property of the family already (`InstallFamily.owned`), a key the scan
        cannot read may be one of its keys, so the call installs there as surely as one spelling it.
        """
        unread = self._family.owned
        if installer in RECEIVER_INSTALL_METHODS:
            callee = strip_parens(call.callee)
            spelled = self.install_spelled(call, installer, -1)
            if isinstance(callee, JsMemberExpression) and (spelled is True or unread and spelled is None):
                sites.append(callee.object)
            return False
        arguments, hidden = _spread_out(call.arguments)
        for target in (0, 3) if installer == 'Reflect.set' else (0,):
            if target >= len(arguments):
                if hidden:
                    return True
                continue
            spelled = self.install_spelled(call, installer, target)
            if spelled is True or unread and spelled is None:
                sites.append(arguments[target])
            elif spelled is None and target == 0 and self._copies_a_source(installer, arguments, hidden):
                copies.append(arguments[target])
        return False

    def _copies_a_source(self, installer: str, arguments: list[Node], hidden: bool) -> bool:
        """
        Whether the installer call with *arguments*, whose key or source the scan cannot read,
        copies from another object: `assign` and `defineProperties` always do, `defineProperty` and
        `Reflect.set` when the value they store is read off another object under their key.
        """
        if installer in ('assign', 'defineProperties'):
            return True
        if hidden or len(arguments) < 3:
            return False
        key = strip_parens(arguments[1])
        if not isinstance(key, JsIdentifier):
            return False
        binding = self._model.resolve(key)
        return binding is not None and self._copies_under(arguments[2], binding)

    @staticmethod
    def _remembered(memo: dict[_K, _T], key: _K, compute: Callable[[], _T]) -> _T:
        """
        The answer *compute* gives for *key*, remembered in *memo*. Where the key is a name read at
        a depth, how many more names a reader may follow decides its answer, so only a question at
        the same depth shares it; and a reader that follows a name goes one step deeper, so no
        question is asked again while it is being answered.
        """
        if key in memo:
            return memo[key]
        answer = memo[key] = compute()
        return answer
