"""
Unpack rest-parameter arrays that pack multiple variables into a single parameter.

Some obfuscation transforms replace named function parameters and locals with indexed accesses
on a single rest parameter array:

    function(...stack) { stack.length = N; ... }

This transformer detects the pattern, builds a variable map from collected access keys, and
replaces indexed accesses with fresh named identifiers.
"""
from __future__ import annotations

from functools import partial
from typing import NamedTuple

from refinery.lib.scripts import BodyEdit, Node, _replace_in_parent, is_attached, set_child_list
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    SemanticModel,
    arguments_name_their_function,
    enclosing_operator,
    is_invocation_target,
    is_member_write_target,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import (
    BatchedUnitTransformer,
    insert_after_prologue,
    numeric_value,
    property_is_inherited,
    references_receiver_this,
    var_declaration,
)
from refinery.lib.scripts.js.deobfuscation.parameters import ParameterList, parameter_list
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    Expression,
    JsAssignmentExpression,
    JsBlockStatement,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsNumericLiteral,
    JsRestElement,
    JsScript,
    JsStringLiteral,
    JsUnaryExpression,
    strip_parens,
)
from refinery.lib.scripts.js.numbers import (
    canonical_array_index,
    exact_integer,
    js_number_to_string,
)

_MAX_PARAMETERS = 65535
"""
The largest truncation length this pass will rewrite into a formal parameter list. A larger one does
not describe the pattern, and taking it at face value would spend the rest of the run minting names
for parameters no engine would accept.

The number is not itself an engine limit and should not be read as one: V8 refuses a function of
more than 65525 formal parameters, so a length between that and this bound is still rewritten into a
program the engine will not load. Nor is every larger length a runtime error to begin with — a
non-uint32 length such as `1e300` throws `RangeError`, but any uint32 up to 4294967295 does not.
"""


class _TruncationInfo(NamedTuple):
    param_count: int
    length_access: JsMemberExpression


def _extract_truncation(
    stmts: list,
    rest_name: str,
) -> _TruncationInfo | None:
    """
    Find the `.length = N` truncation of the rest array in the function body. Returns the param
    count, or None if no truncation pattern is found.

    The object decides which statement is the truncation, and the length is read afterwards: the
    first write to the length of the rest array is the one this rewrite is about, and a length it
    cannot read as a parameter count means the rewrite cannot be done. Reading the length first and
    moving on when it does not answer would let a later, unrelated `.length =` stand in for the real
    one, and the parameter list would then be built from a count belonging to something else.

    A length written on anything but the rest parameter is no truncation of it. An array an object
    holds is the object's: what it holds is whatever the program stored there, and that the program
    stored the rest array there is a question of what the object holds, which the passes that take
    such objects apart answer, leaving the rest parameter itself.
    """
    for stmt in stmts:
        if not isinstance(stmt, JsExpressionStatement):
            continue
        expr = stmt.expression
        if not isinstance(expr, JsAssignmentExpression) or expr.operator != '=':
            continue
        lhs = expr.left
        if not isinstance(lhs, JsMemberExpression):
            continue
        if lhs.computed:
            continue
        if not isinstance(lhs.property, JsIdentifier) or lhs.property.name != 'length':
            continue
        obj = lhs.object
        if not isinstance(obj, JsIdentifier) or obj.name != rest_name:
            continue
        rhs = expr.right
        n = None if rhs is None else numeric_value(rhs)
        length = None if n is None else exact_integer(n)
        if length is None or not (0 <= length <= _MAX_PARAMETERS):
            return None
        return _TruncationInfo(length, lhs)
    return None


def _collect_accesses_simple(
    model: SemanticModel,
    binding: Binding,
    length_access: JsMemberExpression,
    param_count: int,
) -> dict[str, list[JsMemberExpression]] | None:
    """
    Collect every access of the rest array from the references the model records for *binding*,
    those of the functions nested in the masked one included, as a map from string key to the member
    nodes. Returns None if the rest array is used in a way that prevents demasking: a reference that
    is no access of a fixed key, the operand of `delete`, or a key the prototype chain of an array
    supplies, such as `push` or `join`, which the array answers and no slot does.

    A slot called with the array as its receiver, as in `m[0]()`, hands the array to the function
    as `this`, and the unpacked call hands it nothing. Such a slot is unpacked only where it is no
    parameter, whose value the caller chooses, and every value stored into it is a function that
    reads no receiver.

    Only the one `.length` member that *length_access* names is skipped, because it is the one the
    rewrite removes. Any other mention of the rest array's length is an ordinary read of a binding
    the rewrite is about to delete, and answering it with a rewritten body would leave a reference
    to a name that no longer exists.
    """
    accesses: dict[str, list[JsMemberExpression]] = {}
    called: set[str] = set()
    for reference in model.references(binding):
        member = reference.parent
        if not isinstance(reference, JsIdentifier) or not isinstance(member, JsMemberExpression):
            return None
        if member.object is not reference:
            return None
        if member is length_access:
            continue
        operator = enclosing_operator(member)
        if isinstance(operator, JsUnaryExpression) and operator.operator == 'delete':
            return None
        key = _extract_access_key(member)
        if key is None:
            return None
        if canonical_array_index(key) is None and property_is_inherited(list, key):
            return None
        if is_invocation_target(member):
            called.add(key)
        accesses.setdefault(key, []).append(member)
    for key in called:
        index = canonical_array_index(key)
        if index is not None and index < param_count:
            return None
        for member in accesses[key]:
            if is_member_write_target(member) and not _stores_a_function_reading_no_receiver(model, member):
                return None
    return accesses


def _stores_a_function_reading_no_receiver(model: SemanticModel, member: JsMemberExpression) -> bool:
    """
    Whether the write to *member* is a plain assignment of a function that reads no receiver, which
    reads the code of that function.
    """
    store = enclosing_operator(member)
    if not isinstance(store, JsAssignmentExpression) or store.operator != '=':
        return False
    if strip_parens(store.left) is not member:
        return False
    value = strip_parens(store.right)
    if not isinstance(value, FUNCTION_NODES):
        return False
    return not model.reading_the_code_below(value, partial(references_receiver_this, value))


def _numeric_key(value: float) -> str | None:
    """
    The property name a Number indexes, or `None` when it names no slot this pass rewrites. The
    spelling is `Number.prototype.toString` and not `str` of a Python integer, because the two part
    ways exactly where a double stops determining its own digits: `s[2 ** 60]` reads the property
    `'1152921504606847000'`, which is not what the exact value spells.
    """
    if exact_integer(value) is None:
        return None
    return js_number_to_string(value)


def _extract_access_key(node: JsMemberExpression) -> str | None:
    """
    The key *node* reads, or `None` where the key is computed at runtime or is `length`, which the
    array answers itself however the key is spelled.
    """
    prop = node.property
    if not node.computed:
        key = prop.name if isinstance(prop, JsIdentifier) else None
    elif isinstance(prop, JsNumericLiteral):
        key = _numeric_key(prop.value)
    elif isinstance(prop, JsStringLiteral):
        key = prop.value
    elif (
        isinstance(prop, JsUnaryExpression)
        and prop.operator == '-'
        and isinstance(prop.operand, JsNumericLiteral)
    ):
        key = _numeric_key(-prop.operand.value)
    else:
        key = None
    return None if key == 'length' else key


class _StackNames(NamedTuple):
    """
    The identifier every stack key is rewritten to, together with the parameter list the function is
    given and the locals it has to declare. The three are answered at once because they are one
    classification, and a rewrite that re-derives it reaches a different verdict in each place it
    asks.
    """
    of_key: dict[str, str]
    params: list[str]
    local_names: list[str]


def _generate_names(
    param_count: int,
    keys: set[str],
    taken: set[str],
) -> _StackNames:
    """
    Fresh identifier names for the stack keys, together with the whole parameter list they are drawn
    from. A key naming an index below *param_count* is that parameter and takes its name from its
    position, so that two keys can never land on one name; every other key names a local.

    Naming an index is what `canonical_array_index` decides and not what `str.isdigit` accepts: an
    array is indexed only by the canonical decimal spelling of its index, so `'01'`, `'٢'` and `'²'`
    are ordinary property names that read `undefined`. Handing any of them the parameter it resembles
    both collapses two properties onto one binding and mints one parameter name twice.
    """
    used = set(taken)
    params: list[str] = []
    candidate = 0
    while len(params) < param_count:
        name = F'p{candidate}'
        candidate += 1
        if name not in used:
            used.add(name)
            params.append(name)
    of_key: dict[str, str] = {}
    local_names: list[str] = []
    candidate = 0
    for key in sorted(keys, key=_sort_key):
        index = canonical_array_index(key)
        if index is not None and index < param_count:
            of_key[key] = params[index]
            continue
        while True:
            name = F'v{candidate}'
            candidate += 1
            if name not in used:
                break
        used.add(name)
        of_key[key] = name
        local_names.append(name)
    return _StackNames(of_key, params, local_names)


def _sort_key(key: str) -> tuple[int, int | str]:
    index = canonical_array_index(key)
    return (1, key) if index is None else (0, index)


def _remove_truncation(body: JsBlockStatement, length_access: JsMemberExpression) -> None:
    """
    Remove the truncation statement from the function body. It is found by the member node the match
    recorded rather than by re-running the match: a body may hold more than one `.length =` and only
    the one that was read as the parameter count may be dropped.
    """
    stmts = body.body
    for stmt in stmts:
        if not isinstance(stmt, JsExpressionStatement):
            continue
        expr = stmt.expression
        if isinstance(expr, JsAssignmentExpression) and expr.left is length_access:
            edit = BodyEdit(body, 'body')
            edit.splice(stmt, [])
            edit.apply()
            return


class _Unpacking(NamedTuple):
    """
    What the decision on one masked function found: the function, the parameter count its
    truncation names, the truncating member, every access of the rest array by key, and how many
    of the parameters are parameters of their own, those after them being the elements of a rest
    pattern. Nodes and plain values only, so the decision outlives the edits that the unpackings
    before it make.
    """
    fn: JsFunctionExpression | JsFunctionDeclaration
    param_count: int
    length_access: JsMemberExpression
    accesses: dict[str, list[JsMemberExpression]]
    own: int


class JsRestArrayUnpacking(BatchedUnitTransformer[_Unpacking]):
    """
    Unpack rest-param arrays back into named identifiers. Detects functions where all parameters
    and locals are packed into a single rest parameter accessed by index, and replaces indexed
    accesses with fresh named variables.

    The pass looks at one unit of the semantic model at a time and decides in a batch
    (`refinery.lib.scripts.js.deobfuscation.helpers.BatchedUnitTransformer`): the look at a function
    decides its unpacking, reading the references of its rest array and the code around each, those
    in the functions nested in it included, and the unpackings are made once the last look of the
    sweep ends, in the order of the looks, a function after the functions nested in it, as they are
    made without the batch. One unpacking edits only its own function: its parameters, the accesses
    of its own rest array, its truncation and the locals it declares. A decision on another
    function reads none of these but one: whether every way to that function is a call the file
    shows (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_only_by_shown_calls`),
    which an unpacking turning a store of it on a rest array into a local can make so. Deciding
    first then keeps a rest pattern holding its parameters where deciding after would not, which is
    still sound, and `refinery.lib.scripts.js.deobfuscation.parameters.JsRestPatternParameters`
    writes them as plain names in a later sweep. The fresh names are chosen when a function is
    unpacked, against the tree as it is then (`_names_to_avoid`).
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})
    looks_at = (JsFunctionExpression, JsFunctionDeclaration)

    def __init__(self):
        super().__init__()
        self._minted: dict[Node, frozenset[str]] = {}

    def _open_batch(self) -> None:
        """
        Start a batch that holds no plan, in a sweep that has unpacked no function.
        """
        super()._open_batch()
        self._minted.clear()

    def _names_to_avoid(self, body: Node, accesses: dict[str, list[JsMemberExpression]]) -> set[str]:
        """
        The names a name minted for the function of *body* has to differ from: every identifier
        name *body* mentions, and not only the declared ones, since a name matching a local the body
        declares shadows it and one matching a name the body reads from an enclosing scope captures
        it. The exception are the names minted by a function nested in it that the sweep unpacked,
        where they stand inside that function and it holds none of the *accesses* the minted names
        replace: there they name that function's own parameters and locals, which it minted apart
        from every name it mentioned, and a name minted around it only shadows them. So a function
        around another takes the names it takes whichever of the two is unpacked first.
        """
        minted = self._minted
        holding: set[Node] = set()
        for nodes in accesses.values():
            for node in nodes:
                cursor = node.parent
                while cursor is not None and cursor is not body:
                    if cursor in minted:
                        holding.add(cursor)
                    cursor = cursor.parent
        taken: set[str] = set()
        stack: list[tuple[Node, frozenset[str]]] = [(body, frozenset())]
        while stack:
            node, own = stack.pop()
            if (names := minted.get(node)) is not None and node not in holding:
                own = own | names
            if isinstance(node, JsIdentifier) and node.name not in own:
                taken.add(node.name)
            stack.extend((child, own) for child in node.children())
        return taken

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript) or not isinstance(unit, (JsFunctionExpression, JsFunctionDeclaration)):
            return
        cache = model_cache(self, program)
        if (unpacking := self._decide(unit, cache)) is not None:
            self._submit(unpacking)

    def _apply_plan(self, plan: _Unpacking) -> None:
        """
        Make the unpacking of *plan* where the tree still holds its function and its truncation.
        """
        if is_attached(plan.fn) and is_attached(plan.length_access) and self._unpack(plan):
            self.mark_changed()

    def _decide(
        self,
        fn: JsFunctionExpression | JsFunctionDeclaration,
        cache: ModelCache,
    ) -> _Unpacking | None:
        """
        The unpacking of *fn*, or `None` where it is not one this pass makes. The truncation writing
        the length of the rest array must have run before every access of the array, those in
        nested functions included: before it, a slot past the truncated length still holds the
        argument passed at its index, and a value written to it is gone once the truncation runs;
        the fresh local the rewrite gives the slot holds neither. A nested function called before
        the truncation reads the array as early as a read written there. The function keeps the
        `length` 0 its rest parameter gives it wherever a read of it may see the change
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_only_by_shown_calls`), and
        its parameters then stay in a rest pattern
        (`refinery.lib.scripts.js.deobfuscation.parameters.parameter_list`). Unlike the rest
        parameter, that pattern runs the iteration of an array at every call, which the program
        must leave as the language has it there. A sloppy function left with no parameter gets an
        `arguments` object whose `callee` is the function, where that of the rest parameter throws,
        so one whose `arguments` may name it is left alone
        (`refinery.lib.scripts.js.analysis.model.arguments_name_their_function`).
        """
        model = cache.model
        if len(fn.params) != 1:
            return None
        param = fn.params[0]
        if not isinstance(param, JsRestElement):
            return None
        if not isinstance(param.argument, JsIdentifier):
            return None
        rest_name = param.argument.name
        if fn.body is None or not isinstance(fn.body, JsBlockStatement):
            return None
        if not fn.body.body:
            return None
        result = _extract_truncation(fn.body.body, rest_name)
        if result is None:
            return None
        binding = model.binding_of(param.argument)
        if (
            binding is None
            or any(site is not param.argument and site is not fn.id for site in model.declarations_of(binding))
            or model.dynamic_references(binding)
            or model.reflection_can_reach(binding)
        ):
            return None
        param_count, length_access = result
        stack = length_access.object
        if not isinstance(stack, JsIdentifier) or model.resolve(stack) is not binding:
            return None
        accesses = model.reading_the_references_of(
            binding,
            partial(_collect_accesses_simple, model, binding, length_access, param_count),
        )
        if accesses is None:
            return None
        every_access = (access for keyed in accesses.values() for access in keyed)
        if not cache.dominance.runs_before_all(length_access, every_access):
            return None
        if param_count > 0 and not any(str(i) in accesses for i in range(param_count)):
            return None
        if param_count == 0 and arguments_name_their_function(fn):
            return None
        length = None if model.reached_only_by_shown_calls(fn) else 0
        shape = parameter_list([JsIdentifier(name=F'p{k}') for k in range(param_count)], fn, length)
        if shape is None:
            return None
        if shape.tail and not cache.trust_at(fn.body.body[0]).chain(list):
            return None
        return _Unpacking(fn, param_count, length_access, accesses, len(shape.head))

    def _unpack(self, unpacking: _Unpacking) -> bool:
        fn, param_count, length_access, accesses, own = unpacking
        assert isinstance(fn.body, JsBlockStatement)
        if not accesses:
            _remove_truncation(fn.body, length_access)
            set_child_list(fn, 'params', [])
            return True
        taken = self._names_to_avoid(fn.body, accesses)
        names = _generate_names(param_count, set(accesses.keys()), taken)
        named: list[Expression] = [JsIdentifier(name=name) for name in names.params]
        parameters = ParameterList(named[:own], [*named[own:]])
        self._minted[fn] = frozenset((*names.params, *names.local_names))
        for key, nodes in accesses.items():
            name = names.of_key[key]
            for access_node in nodes:
                replacement = JsIdentifier(name=name)
                _replace_in_parent(access_node, replacement)
        _remove_truncation(fn.body, length_access)
        set_child_list(fn, 'params', parameters.build())
        self._add_local_declarations(fn.body, names.local_names)
        return True

    def _add_local_declarations(
        self,
        body: JsBlockStatement,
        locals_: list[str],
    ) -> None:
        """
        Insert `var` declarations for the locals the rewrite minted, behind the body's Directive
        Prologue rather than ahead of it: a declaration written above a `'use strict'` ends the
        prologue before it is reached and the unpacked function runs sloppy where the source wrote it
        strict.
        """
        if not locals_:
            return
        insert_after_prologue(body, [var_declaration(locals_)])
