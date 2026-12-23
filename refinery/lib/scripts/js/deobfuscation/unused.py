"""
Remove unreachable function declarations and unused variable assignments.

This transformer performs seven phases:

1. **Dead function removal** — transitive reachability analysis: starting from non-function
   statements, it collects all function names referenced directly or transitively. Function
   declarations not in the reachable set are removed.

2. **Dead variable removal** — collects assignment targets that are never read anywhere in the
   enclosing function scope. Because `var` bindings are function-scoped, a name read through a
   closure in a nested function stays live unless that function shadows it. Dead assignment
   statements are removed, along with their hoisted `var` declarators when there is no initializer.

3. **Dead store removal** — a flow-sensitive sweep that drops an individual write whose stored value
   the liveness analysis proves is never read, even when the binding is read elsewhere (so phase 2
   keeps it). Only an uncaptured function-local `var`/`let` store qualifies; the side effects of the
   value expression are preserved.

4. **Pseudo-global localization** — a script-scope `var` read and stored only in the body of one
   function, every run of which reads only what that run stored, is relocated into that function as
   a true local, tightening a global the obfuscator hoisted back to where it is used
   (`refinery.lib.scripts.js.analysis.localization`); the later sweeps then act on the tightened
   scope.

5. **Redundant global member store removal** — a store to a member of the global object whose value
   an earlier store in the same unbroken run of such stores already left there, judged per run of
   consecutive store statements rather than per adjacent pair, so an obfuscator interleaving two
   stores with their duplicates loses each duplicate. A descriptor installed anywhere on the global
   object, or any reflective surface, keeps every store: an installed accessor fires on each one.

6. **Discarded completion value removal** — a `return` ending the body of a function whose every
   invocation throws its completion value away and that carries no name a host could call it by
   returns a value nothing observes; control falls off the end the same way without it. A `return`
   of a value that costs nothing to compute goes, and any other becomes the statement of its
   expression, so that a store it made (`return a = f;`) is one the dead variable removal reads.

7. **Empty statement removal** — an empty statement standing in a statement list executes nothing
   and goes; one standing as the whole body of a branch stays, being that branch's body itself.
"""
from __future__ import annotations

from itertools import groupby
from typing import AbstractSet, Callable, Iterable, Iterator, NamedTuple, Sequence

from refinery.lib.scripts import (
    ListRemoval,
    Node,
    _replace_in_parent,
    attached_since,
    set_child,
    tree_root,
    tree_version,
)
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.completion import (
    definitely_answers_the_completion,
    reaches_script_completion,
)
from refinery.lib.scripts.js.analysis.dominance import DominanceModel
from refinery.lib.scripts.js.analysis.effects import EffectModel
from refinery.lib.scripts.js.analysis.environment import (
    GLOBAL_OBJECT_ALIASES,
    SAME_REALM_GLOBAL_OBJECT_ALIASES,
)
from refinery.lib.scripts.js.analysis.liveness import LivenessModel
from refinery.lib.scripts.js.analysis.localization import localization_target
from refinery.lib.scripts.js.analysis.model import (
    FUNCTION_NODES,
    Binding,
    BindingKind,
    Scope,
    ScopeKind,
    SemanticModel,
    annex_b_suppressor_names,
    enclosing_operator,
    is_binding_site,
    is_simple_assignment_target,
    is_the_this_of_a_script,
    may_be_global_object_base,
    names_read_in,
    object_leaves,
    outside_every_function,
    strict_at,
)
from refinery.lib.scripts.js.analysis.reaching import ReachingModel
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS
from refinery.lib.scripts.js.builtins import PROTOTYPE_METHODS
from refinery.lib.scripts.js.deobfuscation.helpers import (
    access_key,
    coerces_uninterceptably,
    collect_identifier_names,
    denoted_value,
    extract_literal_value,
    insert_after_prologue,
    remove_declarator,
    var_declaration,
    walk_scope,
)
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsArrayPattern,
    JsAssignmentExpression,
    JsBinaryExpression,
    JsBlockStatement,
    JsBooleanLiteral,
    JsCallExpression,
    JsConditionalExpression,
    JsDebuggerStatement,
    JsDoWhileStatement,
    JsEmptyStatement,
    JsExpressionStatement,
    JsForStatement,
    JsFunctionDeclaration,
    JsFunctionNode,
    JsIdentifier,
    JsIfStatement,
    JsLabeledStatement,
    JsMemberExpression,
    JsNewExpression,
    JsNullLiteral,
    JsNumericLiteral,
    JsObjectExpression,
    JsObjectPattern,
    JsProperty,
    JsReturnStatement,
    JsScript,
    JsStringLiteral,
    JsThisExpression,
    JsUnaryExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsVarKind,
    JsWhileStatement,
    Statement,
    object_member_access_runs_accessor,
    strip_parens,
    value_is_discarded,
)
from refinery.lib.scripts.js.options import preserves_script_return
from refinery.lib.scripts.js.strict import (
    is_bare_string_statement,
    is_use_strict_directive,
)
from refinery.lib.scripts.js.values import OBJECT_VALUE_TYPES
from refinery.lib.scripts.unitpass import Reach


def _global_alias_read_names(model: SemanticModel, root: Node) -> frozenset[str]:
    """
    The global properties *root* reads through the global object, which are the ones a write of may
    not be removed for want of a reader.

    The base is read through `may_be_global_object_base`, so every spelling of the global object
    counts here, including a `this` a call may supply the global object for and the two names that
    denote another realm's global object, and it is asked of each node that may give the base its
    value (`refinery.lib.scripts.js.analysis.model.object_leaves`). That set is wider than the one
    the write side keys on, and deliberately: a name found here keeps a write, and keeping one costs
    a reduction where missing one deletes a read.

    A name or a call the file may give the object to counts as well, and the model is asked which
    those are under its wide reading, which takes the receiver any call may supply and what any call
    may give for the object —
    `refinery.lib.scripts.js.analysis.model.SemanticModel.may_hold_the_global_object`.

    A computed access with a statically known string key (`globalThis['g']`) reads the same name its
    dot spelling reads, so it counts here through `access_key`; one whose key the text does not state
    is not a read of any one name but of potentially all of them, which is
    `_the_global_object_escapes`'s question rather than this scan's.
    """
    names: set[str] = set()
    for node in root.walk():
        if not isinstance(node, JsMemberExpression):
            continue
        name = access_key(node)
        if name is None:
            continue
        if is_simple_assignment_target(node):
            continue
        if any(
            may_be_global_object_base(leaf) or model.may_hold_the_global_object(leaf)
            for leaf in object_leaves(node.object)
        ):
            names.add(name)
    return frozenset(names)


_IDENTITY_OBSERVING_UNARY = frozenset({'typeof', 'void', '!'})

_IDENTITY_COMPARISONS = frozenset({'===', '!=='})

_KEYS_HANDING_ON_THE_GLOBAL_OBJECT = GLOBAL_OBJECT_ALIASES | PROTOTYPE_METHODS['Object'] | frozenset({'parent'})
"""
The keys under which a global object holds or answers a global object, under one of its own
spellings or as the window of a frame, and the methods every object inherits: one answers the
object itself, others look up a property under the key a call hands them, and `toLocaleString`
calls the `toString` the object holds.
"""


def _observes_no_global_property(node: Node) -> bool:
    """
    Whether the position *node* stands in cannot read a property of the global object it denotes:
    the base of a member access whose key `access_key` states, unless the key hands the object on
    or looks into it (`_KEYS_HANDING_ON_THE_GLOBAL_OBJECT`), a plain overwrite of the name, a
    `typeof`/`void`/`!` operand, an operand of a strict comparison, the test of a branch or a loop,
    or an expression statement whose value nothing takes. Every other position — a call or `new`
    argument, a `for-in` subject, an initializer, a return value, a computed access with no static
    key — hands the object itself onward, where its properties are readable without being spelled.
    """
    parent = enclosing_operator(node)
    if isinstance(parent, JsMemberExpression) and strip_parens(parent.object) is node:
        key = access_key(parent)
        return key is not None and key not in _KEYS_HANDING_ON_THE_GLOBAL_OBJECT
    if isinstance(parent, JsUnaryExpression):
        return (
            parent.operator in _IDENTITY_OBSERVING_UNARY
            and strip_parens(parent.operand) is node
        )
    if isinstance(parent, JsBinaryExpression):
        return parent.operator in _IDENTITY_COMPARISONS
    if isinstance(parent, (
        JsConditionalExpression,
        JsDoWhileStatement,
        JsIfStatement,
        JsWhileStatement,
    )):
        return strip_parens(parent.test) is node
    if isinstance(parent, JsForStatement):
        return parent.test is not None and strip_parens(parent.test) is node
    if isinstance(parent, JsExpressionStatement):
        return strip_parens(parent.expression) is node
    return is_simple_assignment_target(node)


def _the_global_object_escapes(model: SemanticModel, root: Node) -> bool:
    """
    Whether the global object itself reaches a position the per-name scans cannot read through: a
    spelling of it that nothing else binds, the `this` of the top level, or a name the model says
    holds it, standing anywhere `_observes_no_global_property` does not accept. From such a position
    every global is readable without its name being spelled — `Object.keys(globalThis)` holds them
    all, a `for-in` walks them, and `(function (w) { ... })(window)` reads them through `w` — so
    while one exists no global-property write can be proven unread.

    The `this` question is the narrow one every rewrite-driving reader of the model asks. A method's
    `this` is its receiver, and taking every escaping method `this` for the global object would turn
    the sweep off for ordinary object code, the same trade `_is_reflective_member` writes down.
    """
    for node in root.walk():
        if isinstance(node, JsThisExpression):
            if is_the_this_of_a_script(node) and not _observes_no_global_property(node):
                return True
            continue
        if not isinstance(node, JsIdentifier) or not model.is_reference(node):
            continue
        if _observes_no_global_property(node):
            continue
        if node.name in GLOBAL_OBJECT_ALIASES:
            binding = model.resolve(node)
            if binding is None or binding.kind is BindingKind.IMPLICIT_GLOBAL:
                return True
        if model.names_the_global_object(node):
            return True
    return False


def _reachable_functions(
    body: list[Statement],
    functions: dict[str, JsFunctionDeclaration],
    entrypoints: frozenset[str],
    removable: Callable[[Node], bool],
) -> tuple[set[str], dict[str, list[Statement]]]:
    """
    Compute the set of function names transitively reachable from non-function statements in
    *body*. A function is reachable if its name appears as any identifier in a reachable statement
    or in the body of another reachable function.

    A name in *entrypoints* is reachable regardless of what the file references, because a host invokes
    it from outside: in the script execution model a top-level function is a property of the global
    object, so the file is not the whole program and its references are not the whole call graph.
    Seeding such a name here rather than exempting it from removal later is what makes everything it
    calls survive too — the transitive closure below then does that work — which matters because the
    entrypoint is typically the root of the whole program.

    A function whose only references in *body* are property-write statements (`funcName.prop =
    ...`) whose value and computed key *removable* lets go unevaluated, with neither the function
    nor its properties read anywhere else in *body*, is write-only. Those statements do not make
    it reachable: it is reachable only where the body of another reachable function names it, as
    a reachable `f` returning `W.extra` names `W`, and once it is, the names its statements hold
    are reachable too. Two write-only functions that only name each other stay unreachable. A name
    in *entrypoints* is never write-only: code outside *body* reaches it, and what it reads of it
    is not in *body* to see. Returns a `(set, dict)` pair: the set of reachable function names and
    a dict mapping each unreachable write-only function name to the statements that are its only
    references.
    """
    named: list[tuple[Statement, frozenset[str]]] = []
    naming: dict[str, list[Statement]] = {}
    for stmt in body:
        if isinstance(stmt, JsFunctionDeclaration):
            continue
        names = collect_identifier_names(stmt)
        named.append((stmt, names))
        for name in names & functions.keys():
            naming.setdefault(name, []).append(stmt)
    write_only: dict[str, list[Statement]] = {}
    for name, stmts in naming.items():
        if name in entrypoints:
            continue
        if all(_is_pure_property_write(stmt, name, removable) for stmt in stmts):
            write_only[name] = stmts
    written = {id(stmt) for stmts in write_only.values() for stmt in stmts}
    reachable: set[str] = set(entrypoints & functions.keys())
    for stmt, names in named:
        if id(stmt) not in written:
            reachable |= names & functions.keys()
    frontier = list(reachable)
    while frontier:
        name = frontier.pop()
        for spelling in (functions[name], *write_only.get(name, ())):
            for ident_name in collect_identifier_names(spelling) & functions.keys():
                if ident_name not in reachable:
                    reachable.add(ident_name)
                    frontier.append(ident_name)
    return reachable, {name: stmts for name, stmts in write_only.items() if name not in reachable}


def _is_pure_property_write(stmt: Statement, func_name: str, removable: Callable[[Node], bool]) -> bool:
    """
    Return True if `stmt` is an expression statement of the form `funcName.prop = expr` where
    `func_name` does not appear in the RHS, and where evaluating the RHS and a computed key can be
    dropped (*removable*): `f.x = alert(1)` stays with its function.
    """
    if not isinstance(stmt, JsExpressionStatement) or (expr := _plain_assignment(stmt)) is None:
        return False
    lhs = expr.left
    if not isinstance(lhs, JsMemberExpression):
        return False
    if not isinstance(lhs.object, JsIdentifier) or lhs.object.name != func_name:
        return False
    if expr.right is not None and func_name in collect_identifier_names(expr.right):
        return False
    if expr.right is not None and not removable(expr.right):
        return False
    return not lhs.computed or lhs.property is None or removable(lhs.property)


def _pattern_target_idents(left: Node | None) -> list[JsIdentifier] | None:
    """
    If *left* is a destructuring pattern composed entirely of plain identifier targets (`[a, b]` or
    `{a, b}`), return those identifier nodes. Returns `None` for anything with nesting, defaults, rest
    elements, holes, computed keys, or member-expression targets.
    """
    if isinstance(left, (JsArrayExpression, JsArrayPattern)):
        idents: list[JsIdentifier] = []
        for elem in left.elements:
            if not isinstance(elem, JsIdentifier):
                return None
            idents.append(elem)
        return idents or None
    if isinstance(left, (JsObjectExpression, JsObjectPattern)):
        idents = []
        for prop in left.properties:
            if not isinstance(prop, JsProperty) or prop.computed:
                return None
            if not isinstance(prop.value, JsIdentifier):
                return None
            idents.append(prop.value)
        return idents or None
    return None


def _destructuring_target_safe(left: Node | None, right: Node | None) -> bool:
    """
    Whether assigning *right* into the destructuring pattern *left* is guaranteed neither to throw
    nor to run observable code, even when *right* is side-effect-free as a plain expression. Array
    patterns require an iterable source, so only an array literal is accepted. Object patterns throw
    on `null`/`undefined` and additionally *read* their named keys from the source, so only an object
    literal on which a plain member access can run no user-defined accessor is accepted: a getter or
    setter, or a `__proto__:` data property that installs a custom prototype (which may carry an
    inherited accessor), could execute code when the pattern matches, and a computed key — not even
    covered by `refinery.lib.scripts.js.analysis.effects.side_effect_free` — or a spread element could
    too. A `__proto__` method or shorthand defines an ordinary own property and stays safe. The
    accessor-and-prototype test is the shared `object_member_access_runs_accessor` the effect model
    uses; the spread and computed-key rejections it does not cover are kept explicit. Any other
    right-hand side is rejected conservatively.
    """
    if isinstance(left, (JsArrayExpression, JsArrayPattern)):
        return isinstance(right, JsArrayExpression)
    if isinstance(left, (JsObjectExpression, JsObjectPattern)):
        if not isinstance(right, JsObjectExpression):
            return False
        for prop in right.properties:
            if not isinstance(prop, JsProperty) or prop.computed:
                return False
        return not object_member_access_runs_accessor(right)
    return False


def _stores_the_same_value(first: Node, second: Node) -> bool:
    """
    Whether the store values *first* and *second* denote the same value every time the run
    executes: the same bare name — one body's statements read one binding by that name — or a
    literal spelling the same constant. A number compares by the text of its value as well as the
    value itself, so a `-0` the second store would replace a `0` with stays a different store. A
    string literal the lenient parser could not decode carries no value; two such are never taken
    for equal, since their differing spellings may still stand for different bytes.
    """
    if isinstance(first, JsIdentifier) and isinstance(second, JsIdentifier):
        return first.name == second.name
    if type(first) is not type(second):
        return False
    if isinstance(first, JsNumericLiteral):
        return first.value == second.value and repr(first.value) == repr(second.value)
    if isinstance(first, JsNullLiteral):
        return True
    left = first.value
    return left is not None and left == second.value


def _right_sides_around(
    reads: AbstractSet[int],
    rhs_owner: dict[int, Binding],
    right_sides: list[Node],
) -> dict[int, tuple[Node, ...]]:
    """
    For each node whose identity is in *reads* and that stands in one of the right-hand sides
    *right_sides* of the candidate stores *rhs_owner* maps to their bindings, every such right-hand
    side holding it, the outermost first. The right-hand sides are walked from the top down, so that
    nothing outside them is read: a read standing elsewhere is held by none.
    """
    nested: set[int] = set()
    for right in right_sides:
        for node in right.walk():
            if node is not right and id(node) in rhs_owner:
                nested.add(id(node))
    around: dict[int, tuple[Node, ...]] = {}
    for right in right_sides:
        if id(right) in nested:
            continue
        pending: list[tuple[Node, tuple[Node, ...]]] = [(right, (right,))]
        while pending:
            node, holding = pending.pop()
            if id(node) in reads:
                around[id(node)] = holding
            for child in node.children():
                pending.append((child, (*holding, child) if id(child) in rhs_owner else holding))
    return around


class _GlobalMemberStore(NamedTuple):
    """
    A store-class statement `base.key = value`: the global property it stores, the value it stores
    there, and the name it reads the global object through.
    """
    key: str
    value: Node
    base: JsIdentifier


def _global_member_store_form(
    stmt: Statement,
) -> tuple[JsMemberExpression, Node, JsIdentifier] | None:
    """
    The member written, the value stored and the base read of *stmt* where it has the form of a
    store-class statement (`JsUnusedCodeRemoval._global_member_store`): an expression statement
    `global.key = value` whose base is spelled with a same-realm global name, whose key the text
    states, and whose value is a bare name or a literal. Whether nothing binds the base where it
    stands is the model's to say.
    """
    if not isinstance(stmt, JsExpressionStatement) or (expr := _plain_assignment(stmt)) is None:
        return None
    target = strip_parens(expr.left)
    value = strip_parens(expr.right)
    if not isinstance(target, JsMemberExpression):
        return None
    if not isinstance(value, (
        JsIdentifier,
        JsStringLiteral,
        JsNumericLiteral,
        JsBooleanLiteral,
        JsNullLiteral,
    )):
        return None
    base = strip_parens(target.object)
    if not isinstance(base, JsIdentifier) or base.name not in SAME_REALM_GLOBAL_OBJECT_ALIASES:
        return None
    if access_key(target) is None:
        return None
    return target, value, base


def _holds_two_global_member_stores(body: list[Statement]) -> bool:
    """
    Whether *body* holds two statements of the form of a store-class statement
    (`_global_member_store_form`), as a store repeating another needs.
    """
    forms = (stmt for stmt in body if _global_member_store_form(stmt) is not None)
    return next(forms, None) is not None and next(forms, None) is not None


def _plain_assignment(statement: JsExpressionStatement) -> JsAssignmentExpression | None:
    """
    The assignment `target = value` that *statement* makes as a whole, or `None`.
    """
    if isinstance(store := statement.expression, JsAssignmentExpression) and store.operator == '=':
        return store
    return None


def _store_into_a_name(statement: Statement) -> JsAssignmentExpression | None:
    """
    The store `x = value` into a name that *statement* makes as a whole, or `None`.
    """
    if (
        isinstance(statement, JsExpressionStatement)
        and (store := _plain_assignment(statement)) is not None
        and isinstance(store.left, JsIdentifier)
    ):
        return store
    return None


def _plain_store_target(node: JsExpressionStatement | JsVariableDeclarator) -> JsIdentifier | None:
    """
    The name a store of *node* writes where *node* stores a value into a name: a statement `x =
    value` and a declarator `var x = value`; `None` for any other.
    """
    if isinstance(node, JsVariableDeclarator):
        if isinstance(target := node.id, JsIdentifier) and node.init is not None:
            return target
        return None
    if (store := _store_into_a_name(node)) is not None:
        target = store.left
        assert isinstance(target, JsIdentifier)
        return target
    return None


class _CodeDue(NamedTuple):
    """
    The code of the units due in one sweep, walked once at its start: for each unit, the nodes
    holding a statement list in its code (*lists*: the program for the program, the blocks of its
    code for another unit) and the expression statements and variable declarators of its code
    (*stores*); and every block of their code with the unit holding it, in the order a walk of the
    whole tree finishes them, the program last (*finished*): a block after the blocks inside it and
    after the units nested in it before it, the blocks of a unit nested in another between the
    blocks of the code around it as the text places them. A unit not due is not entered: the records
    of a pass that reads the units nested in its unit hold every unit around a unit due to be due.
    """
    lists: dict[Node, list[JsScript | JsBlockStatement]]
    stores: dict[Node, list[JsExpressionStatement | JsVariableDeclarator]]
    finished: list[tuple[Node, JsScript | JsBlockStatement]]

    @classmethod
    def of(cls, program: JsScript, due: Sequence[Node]) -> _CodeDue:
        """
        The code of the units *due* of *program* as the tree now holds it.
        """
        code = cls({}, {}, [])
        wanted = {id(unit) for unit in due}
        if id(program) not in wanted:
            return code
        is_unit = MODEL_UNITS.is_unit
        kinds = MODEL_UNITS.nested_kinds
        stack: list[tuple[Node, Node, bool]] = [(program, program, False)]
        while stack:
            node, unit, finished = stack.pop()
            if finished:
                if isinstance(node, JsBlockStatement):
                    code.finished.append((unit, node))
                continue
            if isinstance(node, (JsScript, JsBlockStatement)):
                code.lists.setdefault(unit, []).append(node)
            elif isinstance(node, (JsExpressionStatement, JsVariableDeclarator)):
                code.stores.setdefault(unit, []).append(node)
            stack.append((node, unit, True))
            top = node is program
            for child in reversed(node.children()):
                if (top or isinstance(child, kinds)) and is_unit(child):
                    if id(child) in wanted:
                        stack.append((child, child, False))
                    continue
                stack.append((child, unit, False))
        code.finished.append((program, program))
        return code


class JsUnusedCodeRemoval(UnitTransformer):
    """
    Remove function declarations that are never referenced from live code, and remove assignments
    to variables that are never read in the outer scope.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.unitpass`), and a look reads the units nested in its
    unit: each stage of a sweep decides about the code of a unit in the look at that unit, and the
    look at the program decides about the list of top-level statements. A sweep looks only at the
    units due when it starts; with every unit due, it makes the edits a sweep over the whole program
    makes, in the same order.
    """

    self_converging = True
    reach = Reach.NESTED
    asks = True
    kinds = frozenset({ReadKind.RESOLUTION, ReadKind.ONE_FUNCTION})

    def __init__(self):
        super().__init__()
        self._cache: ModelCache | None = None
        self._epoch = 0

    def run(self, program: Node) -> None:
        """
        Sweep the units due until a sweep changes nothing, each sweep holding the models of the tree
        it started on through `refinery.lib.scripts.modelcache.ModelCacheBase.pinned`, with every
        model that reads the tree when it is built warmed at the sweep's start, liveness included.
        Transitive deadness falls out of the loop rather than needing the pipeline: the next sweep,
        over models brought up to date for the edited tree, takes whatever the held answers held
        back, at the units the edits of the sweep before reached.

        A held answer is never more permissive than one from models rebuilt after the sweep's own
        edits, because those edits only take facts away. They remove statements, declarators and
        returns, leaving an empty statement where a removed declaration was the one statement of
        another; they put a right-hand side in place of the assignment holding it; they drop an
        initializer; and they add a bare `var` for a name they take from the script scope. A
        removal deletes references, so a binding the held model calls live may be dead now, never
        the reverse, and a write it calls established still precedes every read it established.
        None of these edits puts a node that was in the tree at the sweep's start under a node the
        sweep creates, so the held control-flow model, which places a node by climbing its parents
        when asked, places every such node where it was built. The one edit that does, a `return`
        whose value nothing reads becoming the statement of its expression
        (`_state_discarded_values`), is the sweep's last, after which no model of the sweep is
        asked. The tampering model is made before any edit, where the program holds code that
        may rebind a global name, since the trust at a call it may drop asks it
        (`_call_established`). It enumerates invocations over the live tree when asked, which
        the sweep's removals only make fewer, and the sites it found at the start include every
        one still standing, so a later answer is no more permissive than a rebuilt one.
        """
        if not isinstance(program, JsScript):
            return
        while True:
            previously_changed = self.changed
            self.changed = False
            due = self.due(program)
            self._epoch = tree_version(program)
            cache = model_cache(self, program)
            with cache.pinned():
                cache.warm('_liveness')
                if cache.effects.code_may_rebind_a_global_name():
                    cache.tampering
                self._cache = cache
                self._sweep(program, due)
            pass_changed = self.changed
            # Carry the cumulative change flag without going through the setter: this is bookkeeping,
            # not a tree mutation, so it must not drop the shared model cache.
            self._changed = previously_changed or pass_changed
            if not pass_changed:
                break

    def _sweep(self, program: JsScript, due: Sequence[Node]):
        """
        One sweep over the units *due* of *program*: each stage looks at every one of them still in
        the tree before the next stage begins.
        """
        code = _CodeDue.of(program, due)
        discarded_values = self._remove_discarded_completions(due)
        self._remove_stores_of_undefined(due, code)
        self._remove_dead_stores(due, code)
        self._remove_redundant_global_stores(due, code)
        self._remove_empty_statements(due, code)
        self._localize_pseudo_globals(due)
        placed: dict[int, bool] = {}
        for _, run in groupby(code.finished, key=lambda finished: id(finished[0])):
            blocks = list(run)
            holders = [
                holder for _, holder in blocks if attached_since(holder, self._epoch, placed)
            ]
            if not holders:
                continue
            with self.looking(blocks[0][0]):
                for holder in holders:
                    self._process_body(holder, holder.body)
        self._state_discarded_values(program, discarded_values)

    def _standing(self, due: Sequence[Node]) -> Iterator[Node]:
        """
        The units of *due* that the tree still holds: an earlier stage of the sweep may have
        removed a unit, as a statement at the top.
        """
        epoch = self._epoch
        for unit in due:
            if attached_since(unit, epoch):
                yield unit

    def _own_lists(self, unit: Node, code: _CodeDue) -> Iterator[list[Statement]]:
        """
        Every statement list the code of *unit* runs in order that the tree still holds: the list
        of the top-level statements for the program, and the list of each block of its code for
        another unit.
        """
        placed: dict[int, bool] = {}
        for holder in code.lists.get(unit, ()):
            if attached_since(holder, self._epoch, placed):
                yield holder.body

    @property
    def model(self) -> SemanticModel:
        assert self._cache is not None
        return self._cache.model

    @property
    def effects(self) -> EffectModel:
        assert self._cache is not None
        return self._cache.effects

    @property
    def liveness(self) -> LivenessModel:
        assert self._cache is not None
        return self._cache.liveness

    @property
    def reaching(self) -> ReachingModel:
        assert self._cache is not None
        return self._cache.reaching

    def _remove_stores_of_undefined(self, due: Sequence[Node], code: _CodeDue):
        """
        Drop `x = undefined` where the `var` it stores holds `undefined` already, so its other
        value is the one it ever holds: the store moving a declaration leaves where a `var` without
        a value stood. The `var` belongs to a function, or to a file that scopes its declarations to
        itself, so it starts out `undefined` each time its scope runs; a script's `var` names a
        property of the global object another script may have set. No reflection reaches it, the
        store stands in the statement list of that scope, so it runs at most once per run of the
        scope, and every other way a value reaches the `var`
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.binding_value_sites`) runs after it
        (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.runs_before`). A `var` given no
        other value keeps the store, which then gives it its one value. The look at a unit is opened
        only where its lists hold a store into a name.
        """
        assert self._cache is not None
        model = self.model
        dominance = self._cache.dominance
        removals: list[Statement] = []
        for unit in self._standing(due):
            stores = [
                (statement, store)
                for body in self._own_lists(unit, code)
                for statement in body
                if (store := _store_into_a_name(statement)) is not None
            ]
            if not stores:
                continue
            with self.looking(unit):
                for statement, store in stores:
                    if self._stores_undefined_needlessly(statement, store, model, dominance):
                        removals.append(statement)
        self._remove_all(statement for statement in removals if statement.parent is not None)

    def _stores_undefined_needlessly(
        self,
        statement: Statement,
        store: JsAssignmentExpression,
        model: SemanticModel,
        dominance: DominanceModel,
    ) -> bool:
        """
        Whether `_remove_stores_of_undefined` drops *statement*, which makes the store *store* into
        a name.
        """
        target = store.left
        assert isinstance(target, JsIdentifier)
        known, value = denoted_value(
            store.right,
            model,
            lambda converted: coerces_uninterceptably(self.effects, converted),
        )
        if not known or value is not None:
            return False
        binding = model.resolve(target)
        if (
            binding is None
            or binding.kind is not BindingKind.VAR
            or model.dynamic_references(binding)
            or model.reflection_can_reach(binding)
        ):
            return False
        scope = binding.scope
        owner = statement.parent
        if isinstance(owner, JsBlockStatement) and isinstance(owner.parent, FUNCTION_NODES):
            owner = owner.parent
        if owner is not scope.node or not (
            scope.kind is ScopeKind.FUNCTION
            or (scope.kind is ScopeKind.SCRIPT and model.file_kind.scopes_declarations_to_the_file)
        ):
            return False
        if (sites := model.binding_value_sites(binding)) is None:
            return False
        others = [site for site in sites if site is not target]
        return bool(others) and all(dominance.runs_before(statement, site) for site in others)

    def _remove_dead_stores(self, due: Sequence[Node], code: _CodeDue):
        """
        Drop writes whose stored value the flow-sensitive liveness proves dead while the binding is
        still read elsewhere — the case the binding-level sweep in `_remove_dead_variables` cannot see,
        because it reasons per binding rather than per store. Only an unconditional store to an
        uncaptured function-local `var`/`let` qualifies (the liveness model enforces this and reports
        nothing under any reflection surface); a fully dead binding is left to the binding-level sweep.

        Candidates and their verdicts are taken over the pristine tree before any edit, which keeps
        the verdicts mutually consistent: removing a dead store deletes no read, so it cannot revive
        another store's value. A dead assignment statement is dropped when its right-hand side is
        itself removable and otherwise kept as a bare expression for its effect; a dead declarator
        initializer is dropped only when removable, leaving `var x;` so the still-live binding keeps
        its declaration. The look at a unit is opened only where its code holds such a store.
        """
        lists = ListRemoval()
        kept_for_effect: list[JsExpressionStatement] = []
        cleared: list[JsVariableDeclarator] = []
        placed: dict[int, bool] = {}
        for unit in self._standing(due):
            stores = [
                (node, target)
                for node in code.stores.get(unit, ())
                if (target := _plain_store_target(node)) is not None
                and attached_since(node, self._epoch, placed)
            ]
            if not stores:
                continue
            with self.looking(unit):
                for node, target in stores:
                    if not self._is_flow_dead_store(target):
                        continue
                    if isinstance(node, JsVariableDeclarator):
                        if node.init is not None and self._is_removable(node.init):
                            cleared.append(node)
                        continue
                    expr = node.expression
                    assert isinstance(expr, JsAssignmentExpression)
                    if expr.right is None or self._is_removable(expr.right):
                        lists.remove(node)
                    else:
                        kept_for_effect.append(node)
        if lists.apply():
            self.mark_changed()
        self._keep_for_effect(kept_for_effect)
        for decl in cleared:
            set_child(decl, 'init', None)
            self.mark_changed()

    def _is_flow_dead_store(self, write: JsIdentifier) -> bool:
        """
        Whether *write* is a dead store the binding-level sweep would miss: its value is dead by
        flow-sensitive liveness, yet the binding is still read somewhere (a binding with no read at all
        is left to `_remove_dead_variables`, which also removes its declaration).
        """
        if not self.liveness.is_dead_store(write):
            return False
        binding = self.model.binding_of(write) or self.model.resolve(write)
        return binding is not None and binding.is_read

    def _remove_redundant_global_stores(self, due: Sequence[Node], code: _CodeDue):
        """
        Drop a store to a member of the global object whose value an earlier store in the same
        unbroken run of such stores already left there. The run — every consecutive store-class
        statement in one body — is the unit rather than the adjacent pair, because the interleaved
        residue this sweep exists for (`global.r = f; global.m = g; global.r = f; global.m = g;`)
        repeats neither store beside its own duplicate. Any other statement breaks the run: one of
        them could read the member back, write it under a computed key, or install the accessor the
        next store would fire, so a duplicate across a break is a store of something the program may
        have observed changing.

        The whole sweep runs only where the global object is pristine
        (`EffectModel.global_pristine`): no reflective surface stands, no property is stored under a
        runtime key, and no accessor is installed anywhere — on the object or on a prototype it
        inherits, since a setter reached through the chain fires on every plain-looking store alike.
        Under that precondition a stored value that is a bare name or a literal can be re-read
        without firing a getter or throwing. A bare name that reads a global, though, reads a
        property of the object — the same property a store to the member of that same name writes —
        so a store to member `k` earlier in the run may rewrite what a later value spelled `k`
        denotes. The run therefore retires any remembered value spelled with the store's own key,
        keeping the later store of a name that now means something else; a value spelled like a true
        local is retired too, at the cost only of a dedup no realistic run offers.

        A store reads its base before it writes, and a base the host may not define — `window`
        where no host is pinned — raises a `ReferenceError` there (`SemanticModel.read_may_throw`).
        Such a duplicate goes only where a store the run keeps ahead of it already read the same
        base: control reaches the duplicate only after that read succeeded, and nothing in a run
        of stores takes a property off the global object.

        The run of stores is read over one statement list, the script body or a block's, and the
        question whether the global object is pristine is asked in the look at a unit whose code
        holds such a duplicate. The look at a unit is opened only where one of its lists holds two
        statements of the form of such a store.
        """
        removals: list[Statement] = []
        for unit in self._standing(due):
            own = self._own_lists(unit, code)
            bodies = [body for body in own if _holds_two_global_member_stores(body)]
            if not bodies:
                continue
            with self.looking(unit):
                found = [stmt for body in bodies for stmt in self._redundant_global_stores_in(body)]
                if found and self.effects.global_pristine:
                    removals.extend(found)
        self._remove_all(removals)

    def _redundant_global_stores_in(self, body: list[Statement]) -> Iterator[Statement]:
        """
        The statements of *body* that `_remove_redundant_global_stores` drops.
        """
        stored: dict[str, Node] = {}
        bases_read: set[str] = set()
        for stmt in body:
            store = self._global_member_store(stmt)
            if store is None:
                stored = {}
                bases_read = set()
                continue
            stored = {
                key: held for key, held in stored.items()
                if not (isinstance(held, JsIdentifier) and held.name == store.key)
            }
            if (
                stored.get(store.key) is not None
                and _stores_the_same_value(stored[store.key], store.value)
                and (
                    store.base.name in bases_read
                    or not self.model.read_may_throw(store.base)
                )
            ):
                yield stmt
            else:
                stored[store.key] = store.value
                bases_read.add(store.base.name)

    def _global_member_store(self, stmt: Statement) -> _GlobalMemberStore | None:
        """
        The store *stmt* makes, when it is a store-class statement: an expression statement
        `global.key = value` whose base is spelled with a same-realm global name nothing binds where
        it stands, whose key the text states, and whose value is a bare name or a literal. `None`
        for any other statement, which breaks a store run.
        """
        if (form := _global_member_store_form(stmt)) is None:
            return None
        target, value, base = form
        name = self.model.global_alias_member_name(target)
        if name is None:
            return None
        return _GlobalMemberStore(name, value, base)

    def _remove_discarded_completions(self, due: Sequence[Node]) -> list[JsReturnStatement]:
        """
        Drop the value of the `return` ending the body of a function whose every invocation throws
        its completion value away (`_value_goes_nowhere`); control falls off the end either way. A
        `return` whose value costs nothing to compute (`_is_removable`) goes; a `return` of a store
        is returned, to become the store at the end of the sweep (`_state_discarded_values`), which
        the removal of dead variables then reads; any other stays a `return`, the shape in which
        other passes read a forwarder. The invocation question is the tampering model's
        (`TamperingModel.every_invocation_discards_the_value` over the forward value-flow
        enumeration): a function whose value escapes anywhere, or that the text never invokes, keeps
        its return.

        The function carries no name a host could call it by: a top-level function is a property of
        the global object, so the file is not the whole program and a caller outside it may read a
        completion value every invocation in the text discards. An `async` function keeps the
        return of anything but a primitive the text spells
        (`refinery.lib.scripts.js.deobfuscation.helpers.denoted_value`): it settles its promise with
        the value, which reads `then` off an object, and that read runs code where the value is one
        with a getter.

        The `return` ending the body of a function is code of that function's unit, so it is
        decided in the look at the function.
        """
        removals: list[JsReturnStatement] = []
        statements: list[JsReturnStatement] = []
        for function in self._standing(due):
            if not isinstance(function, FUNCTION_NODES):
                continue
            body = function.body
            if not isinstance(body, JsBlockStatement) or not body.body:
                continue
            node = body.body[-1]
            if not isinstance(node, JsReturnStatement) or node.argument is None:
                continue
            with self.looking(function):
                verdict = self._discarded_completion(function, node)
            if verdict is None:
                continue
            if verdict:
                removals.append(node)
            else:
                statements.append(node)
        self._remove_all(removals)
        return statements

    def _discarded_completion(
        self,
        function: JsFunctionNode,
        node: JsReturnStatement,
    ) -> bool | None:
        """
        For the `return` *node* ending the body of *function*, `None` where it stays, `True` where
        its value costs nothing and it goes, and `False` where it becomes the statement of its
        expression (`_remove_discarded_completions`).
        """
        assert self._cache is not None
        assert node.argument is not None
        if function.is_async:
            constant, value = denoted_value(
                node.argument,
                self.model,
                lambda converted: coerces_uninterceptably(self.effects, converted),
            )
            if not constant or isinstance(value, OBJECT_VALUE_TYPES):
                return None
        removable = self._is_removable(node.argument)
        if not removable and not isinstance(strip_parens(node.argument), JsAssignmentExpression):
            return None
        names = self.model.function_names(function)
        if names is not None and any(
            name.exported
            or (owner := name.scope.var_scope) is None
            or owner.kind is ScopeKind.SCRIPT
            for name in names.bindings
        ):
            return None
        if not self._cache.tampering.every_invocation_discards_the_value(
            function, self._value_goes_nowhere,
        ):
            return None
        return removable

    def _value_goes_nowhere(self, node: Node) -> bool:
        """
        Whether the value of *node* is thrown away (`value_is_discarded`): where the script's own
        completion value is kept (`refinery.lib.scripts.js.options.preserves_script_return`), an
        expression statement that may supply it
        (`refinery.lib.scripts.js.analysis.completion.reaches_script_completion`) hands its value to
        whoever evaluated the script.
        """
        if not value_is_discarded(node):
            return False
        if not preserves_script_return(self.options):
            return True
        statement = enclosing_operator(node)
        return (
            not isinstance(statement, JsExpressionStatement)
            or not reaches_script_completion(statement, self.model.root)
        )

    def _state_discarded_values(self, root: JsScript, returns: list[JsReturnStatement]):
        """
        Put the expression of each `return` in *returns*, whose value nothing reads, in a statement
        of its own, `return a = f;` becoming `a = f;`, which the next sweep reads like any other
        statement. A `return` an earlier stage of this sweep removed, with its function or alone,
        stands in the tree no more and stays as it is.
        """
        for node in returns:
            if node.argument is None or tree_root(node) is not root:
                continue
            if _replace_in_parent(node, JsExpressionStatement(expression=node.argument)):
                self.mark_changed()

    def _remove_empty_statements(self, due: Sequence[Node], code: _CodeDue):
        """
        Drop an empty statement standing in a statement list: it executes nothing, so removing it
        changes no run. One standing as the whole body of a branch or a loop is not a member of a
        list and stays, since unwrapping it would rewrite the construct around it. An empty block
        in a list is the same non-event — it declares nothing (a declaration inside it would be a
        member keeping it alive) and runs nothing — so it goes too, unless it is labeled, the one
        form a jump can target from within, or it carries comments, which are content rather than
        residue, or the file ended inside it, which the output has to keep saying. A `debugger`
        statement goes the same way: without a debugger it has no observable effect (§14.16), and
        its completion is empty. The stage asks the model nothing, and opens no look.
        """
        removals: list[Statement] = []
        for unit in self._standing(due):
            for body in self._own_lists(unit, code):
                for stmt in body:
                    if isinstance(stmt, (JsEmptyStatement, JsDebuggerStatement)):
                        removals.append(stmt)
                    elif (
                        isinstance(stmt, JsBlockStatement)
                        and not stmt.body
                        and stmt.terminated
                        and not isinstance(stmt.parent, JsLabeledStatement)
                        and not stmt.leading_comments
                        and not stmt.trailing_comments
                    ):
                        removals.append(stmt)
        self._remove_all(removals)

    def _remove_all(self, statements: Iterable[Statement]):
        """
        Remove every one of *statements* from the list holding it, each list edited once.
        """
        lists = ListRemoval()
        for stmt in statements:
            lists.remove(stmt)
        if lists.apply():
            self.mark_changed()

    def _localize_pseudo_globals(self, due: Sequence[Node]):
        """
        Relocate a script-scope `var`, or a name no declaration binds, that behaves as one
        function's local into that function
        (`refinery.lib.scripts.js.analysis.localization.localization_target`): a global the
        obfuscator hoisted or left undeclared, every run of the function reading only what that run
        stored. The script-scope declarator of a `var` is removed, and a bare `var` for the name is
        hoisted into the function body, where the later sweeps act on the tightened scope; the next
        pass, over a fresh model, sees it as a local. The names a function takes are declared in
        the order the script declares or first names them.

        Such a name is decided in the look at the one function whose code holds every reference
        of it (`refinery.lib.scripts.js.analysis.liveness.LivenessModel.pseudo_local_owner`): the
        look at a function asks that of every script-scope name its code references, and a name
        no function holds every reference of moves nowhere.

        Targets are gathered from the pass-start models before any mutation. Relocating one binding
        removes no reference to another, and a localization candidate is never a dead-store
        candidate (one is script-scope, the other strictly function-local), so the batch stays
        mutually consistent.
        """
        relocations: list[tuple[JsBlockStatement, list[str]]] = []
        declarators: list[JsVariableDeclarator] = []
        order: dict[int, int] = {}
        for function in self._standing(due):
            if (
                not isinstance(function, FUNCTION_NODES)
                or not isinstance(body := function.body, JsBlockStatement)
            ):
                continue
            taken: list[Binding] = []
            with self.looking(function):
                for binding in self._names_of_the_script_in(function):
                    if (sites := self._sites_taken_into(function, binding)) is not None:
                        taken.append(binding)
                        declarators.extend(sites)
            if not taken:
                continue
            if len(taken) > 1:
                if not order:
                    declared = taken[0].scope.bindings.values()
                    order.update((id(binding), index) for index, binding in enumerate(declared))
                taken.sort(key=lambda binding: order[id(binding)])
            relocations.append((body, [binding.name for binding in taken]))
        if not relocations:
            return
        for declarator in declarators:
            remove_declarator(declarator)
        for body, names in relocations:
            insert_after_prologue(body, [var_declaration(names)])
        self.mark_changed()

    def _names_of_the_script_in(self, function: Node) -> Iterator[Binding]:
        """
        Every binding of the script's scope the code of *function* references.
        """
        model = self.model
        root_scope = model.root_scope
        for binding in model.bindings_referenced_in(function):
            if binding.scope is root_scope:
                yield binding

    def _sites_taken_into(
        self,
        function: Node,
        binding: Binding,
    ) -> list[JsVariableDeclarator] | None:
        """
        Where *binding*, a binding of the script's scope, moves into *function* from: the
        declarators that leave the script with it, none for a name no declaration binds; `None`
        where it does not move there, or where a declaration site is not a plain declarator, so the
        binding cannot be cleanly relocated.
        """
        if self.liveness.pseudo_local_owner(binding) is not function:
            return None
        if localization_target(self.liveness, self.reaching, binding) is not function:
            return None
        if binding.kind is BindingKind.IMPLICIT_GLOBAL:
            return []
        return self.model.declarators_of(binding) or None

    def _is_removable(self, node: Node, defunct: set[str] | None = None) -> bool:
        """
        Whether evaluating *node* can be dropped without losing an observable effect, via
        `refinery.lib.scripts.js.analysis.effects.EffectModel.is_side_effect_free`: a call proven pure
        under a pristine intrinsic surface is removable when its arguments are, so a dead binding whose
        initializer is a pure decoder or factory can be dropped even though it is a call. A member read
        through a local global-object alias is cleared only where the alias is established before it, and
        a pure call only where its callee is established before it. Every call site of this method drops
        *node*'s value outright — a dead store, a bare expression statement, an unreferenced initializer —
        so it is scanned as *discarded*: a call whose sole residual effect is a mutation of a local it
        returns (a decoder-factory IIFE building a scratch container) is removable, its mutation being
        unobservable once the result is thrown away.
        """
        assert self._cache is not None
        return self.effects.is_side_effect_free(
            node,
            defunct,
            member_safe=self._member_read_ok,
            call_established=self._call_established,
            discarded=True,
            reads_may_throw=True,
            read_established=self._cache.read_established,
            coercions_may_write=True,
        )

    def _call_established(self, call: JsCallExpression | JsNewExpression) -> bool:
        """
        Whether a pure call may be dropped: its callee is a trusted intrinsic, or a local function whose
        definition reaches the call, so a call textually before a not-yet-established function keeps its
        runtime throw. A callee whose summary defers outer `let`/`const`/`class` reads
        (`EffectSummary.dead_zone_reads`) keeps its throw unless each such binding's declaration is
        guaranteed to have run before the call, so a dead store to a dead-zone reader is not
        dropped. Code the model cannot read leaves the names the call reaches a function through
        holding it, as the trust at the call answers
        (`refinery.lib.scripts.js.analysis.effects.EffectModel.call_clearable`).
        """
        cache = self._cache
        assert cache is not None
        return self.effects.call_clearable(
            call,
            lambda name: self.reaching.dominance.binding_established_before(name, call),
            lambda binding: self.reaching.dominance.past_dead_zone(binding, call),
            lambda: cache.trust_at(call),
        )

    def _member_read_ok(self, member: JsMemberExpression) -> bool:
        """
        Whether a member read is getter-free for removal: a trusted global data-property read, including
        one through a local global-object alias proven to hold the global object before the read.
        """
        return self.effects.member_read_getter_free(member, self._alias_established)

    def _alias_established(self, binding: Binding, member: JsMemberExpression) -> bool:
        """
        Whether *binding*'s one value is the one *member* reads its base off
        (`refinery.lib.scripts.js.analysis.reaching.ReachingModel.holds_its_value_at`), so a read
        through a local holding the global object or a function cannot throw on a nullish base.
        """
        base = member.object
        return base is not None and self.reaching.holds_its_value_at(binding, base)

    def _reflection_reachable(self, binding: Binding | None) -> bool:
        """
        Whether code this pass cannot read could name *binding*, so its declaration and assignments
        must be kept even when no static reference remains: code that sees it without its name
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.seen_without_its_name`), which is
        a `with` or direct `eval` inside its own function for a function-local and also any
        reflective surface, a read through the global object and a listing of its names for a
        global; code outside the file reading or calling a global
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_from_outside`); and for a
        name no declaration binds, an accessor the program installs under it, which a store into the
        name runs (`refinery.lib.scripts.js.analysis.effects.EffectModel.installed_under`).

        Those last cases have references the model does record where the text spells them, and they
        keep everything reached through such a name. The model decides them all; a `None` binding (a
        synthesized node the model never saw) is treated as not reachable, matching the surrounding
        removal logic.
        """
        if binding is None:
            return False
        if self.model.seen_without_its_name(binding):
            return True
        if binding.kind is BindingKind.IMPLICIT_GLOBAL and self.effects.installed_under(binding.name):
            return True
        return self.model.reached_from_outside(binding)

    @staticmethod
    def _owns(scope: Scope, binding: Binding | None) -> bool:
        """
        Whether removing dead assignments to *binding* is the responsibility of the variable scope
        *scope*: a binding declared in this very scope, or an implicit global (which the program may
        write from anywhere). A *live* binding from an enclosing scope is left alone here — the
        assignment writes through a closure into a still-reachable outer variable — though a write to a
        dead enclosing binding is still removable and is admitted separately by the caller.
        """
        if binding is None:
            return False
        if binding.kind is BindingKind.IMPLICIT_GLOBAL:
            return True
        return binding.scope is scope

    @staticmethod
    def _is_var_scope_root(parent: Node) -> bool:
        """
        Whether *parent* is the body that introduces a variable scope — the script, or a function's own
        body block — as opposed to a nested block. Dead assignments and destructuring are swept once per
        variable scope from its root, so the whole scope (across its nested blocks, but not nested
        functions) is considered together and no statement is examined twice. The model maps a nested
        block to its *enclosing* scope, so a structural test, not `scope_of`, identifies the root.
        """
        if isinstance(parent, JsScript):
            return True
        return isinstance(parent, JsBlockStatement) and isinstance(parent.parent, FUNCTION_NODES)

    def _process_body(self, parent: Node, body: list[Statement]):
        removed_functions = self._remove_dead_functions(parent, body)
        dead_variables, preserved = self._remove_dead_variables(parent, body, removed_functions)
        dead_variables |= self._remove_dead_destructuring(
            parent, body, removed_functions | dead_variables)
        if isinstance(parent, JsScript):
            dead_variables |= self._remove_dead_global_properties(parent, dead_variables)
        self._remove_empty_declarators(parent, body, set())
        self._remove_dead_expressions(body, removed_functions | dead_variables, preserved)

    def _remove_dead_functions(self, parent: Node, body: list[Statement]) -> set[str]:
        functions: dict[str, JsFunctionDeclaration] = {}
        for stmt in body:
            if isinstance(stmt, JsFunctionDeclaration) and stmt.id is not None:
                functions[stmt.id.name] = stmt
        if not functions:
            return set()
        roots = self._host_entrypoints(functions)
        if not isinstance(parent, JsScript):
            roots |= self._referenced_outside(parent, body, functions)
        roots |= self._seen_without_their_names(functions)
        reachable, write_only_stmts = _reachable_functions(body, functions, roots, self._is_removable)
        unreachable = set(functions.keys()) - reachable
        if not unreachable:
            return set()
        if isinstance(parent, JsBlockStatement) and self._may_give_the_script_its_value(parent):
            unreachable = {
                name for name in unreachable
                if not reaches_script_completion(functions[name], self.model.root)
            }
            if not unreachable:
                return set()
        lists = ListRemoval()
        for name in unreachable:
            lists.remove(functions[name])
            for stmt in write_only_stmts.get(name, ()):
                lists.remove(stmt)
        if lists.apply():
            self.mark_changed()
        return unreachable

    def _referenced_outside(
        self,
        parent: Node,
        body: list[Statement],
        functions: dict[str, JsFunctionDeclaration],
    ) -> frozenset[str]:
        """
        Which of *functions* the model resolves a reference to from outside the statement list
        *body*. Reachability is otherwise read off the names *body* spells, which covers every
        reference only when *body* is all of the function's scope. A function declared in a block
        is copied into the enclosing function by Annex B (§B.3.3), and a call after the block
        reaches it from a list that walk never sees, as does a host reading the copy at the top of a
        script (`refinery.lib.scripts.js.analysis.model.SemanticModel.annex_b_copy_observed`). A
        reference an earlier stage of the sweep took out of the tree references nothing any more,
        as a model built after that stage would say, and is passed over. A reference the code of a
        unit outside the one holding *parent* records stands outside; one in that unit or below it
        is followed up to a statement of *body* or the root of that unit, and one judged as a whole
        is looked for in the statements of *body*.
        """
        model = self.model
        holder = model.unit_of(parent)
        members = {id(stmt) for stmt in body}
        walked: set[int] | None = None
        placed: dict[int, bool] = {}
        names: set[str] = set()
        for name, func in functions.items():
            if not isinstance(func.id, JsIdentifier):
                continue
            binding = model.binding_of(func.id)
            if binding is None:
                continue
            if model.annex_b_copy_observed(func):
                names.add(name)
                continue
            if not (references := model.references(binding)):
                continue
            units = model.units_of_the_references_of(binding)
            for reference in references:
                if not attached_since(reference, self._epoch, placed):
                    continue
                if (unit := units.get(id(reference))) is not None:
                    outside = (
                        not self._at_or_below(unit, holder)
                        or not self._in_one_of(reference, members, holder)
                    )
                else:
                    if walked is None:
                        walked = {id(node) for stmt in body for node in stmt.walk()}
                    outside = id(reference) not in walked
                if outside:
                    names.add(name)
                    break
        return frozenset(names)

    def _at_or_below(self, unit: Node, holder: Node | None) -> bool:
        """
        Whether *unit* is *holder* or a unit nested in it, as the model lists its units.
        """
        tree = self.model.units
        cursor: Node | None = unit
        while cursor is not None:
            if cursor is holder:
                return True
            cursor = tree.holding(cursor)
        return False

    @staticmethod
    def _in_one_of(node: Node, members: set[int], holder: Node | None) -> bool:
        """
        Whether *node*, which stands in the code of *holder* or of a unit nested in it, stands in
        one of the statements whose identities are *members*: the climb from it ends at one of them,
        or at *holder*.
        """
        cursor: Node | None = node
        while cursor is not None and id(cursor) not in members:
            if cursor is holder:
                return False
            cursor = cursor.parent
        return cursor is not None

    @staticmethod
    def _may_give_the_script_its_value(block: JsBlockStatement) -> bool:
        """
        Whether a function declared in *block* may give the script its value: Node takes a
        block-level declaration in sloppy code for the value of a script whose completion its
        position reaches
        (`refinery.lib.scripts.js.analysis.completion.reaches_script_completion`), where an
        `eval` of the same text does not. That is a block of the script's own code, outside every
        function, in the mode of the block; a directive of the declaration's own body does not
        change it.
        """
        return outside_every_function(block) and not strict_at(block)

    def _host_entrypoints(self, functions: dict[str, JsFunctionDeclaration]) -> frozenset[str]:
        """
        Which of *functions* code outside the file calls
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.called_from_outside`): those the
        caller declared a host invokes by name or the host calls as event handlers, and every
        function of a file that holds nothing but function declarations, a library that code
        outside it calls. Naming one seeds it as a reachability root, so everything it calls is
        reachable through it and survives too, which is the point, since an entrypoint is usually
        the root of the whole program. The binding is taken from each declaration's own identifier
        rather than looked up by name, so a same-named function in a nested body is judged on its
        own merits. A host that only reads a property is not asked about here: a declaration at the
        top of a script defines the property without storing into it, and the store a function
        declared in a block makes through its Annex B copy is one `_referenced_outside` keeps.
        """
        names: set[str] = set()
        for name, func in functions.items():
            if not isinstance(func.id, JsIdentifier):
                continue
            binding = self.model.binding_of(func.id)
            if binding is not None and self.model.called_from_outside(binding):
                names.add(name)
        return frozenset(names)

    def _seen_without_their_names(self, functions: dict[str, JsFunctionDeclaration]) -> frozenset[str]:
        """
        Which of *functions* code sees in a way no spelling of their name shows
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.seen_without_its_name`): reflection,
        a read through the global object, a listing of its names, an importer. Such code may call
        the function, so each is a reachability root and what it calls is kept with it.
        """
        names: set[str] = set()
        for name, func in functions.items():
            if not isinstance(func.id, JsIdentifier):
                continue
            binding = self.model.binding_of(func.id)
            if binding is not None and self.model.seen_without_its_name(binding):
                names.add(name)
        return frozenset(names)

    def _remove_dead_variables(
        self, parent: Node, body: list[Statement], defunct: set[str],
    ) -> tuple[set[str], set[JsExpressionStatement]]:
        """
        Remove simple assignments (`T = rhs`) whose target is never read. A target is a candidate when
        it resolves to a binding this variable scope owns — a local declaration or an implicit global —
        or to any binding that is already dead everywhere (a write-through to a never-read outer
        variable). A candidate is removed when it is dead: every read of it lies within the right-hand
        side of an assignment to another dead target, so nothing observes its value. Reads come from the
        whole-program model, so a binding read across a function boundary or captured by a closure stays
        live. A side-effect-free right-hand side is dropped with the statement; an effectful one is kept
        as a bare expression. Returns the dead target names and the statements kept for their side effects.

        A statement the tree refuses to give up — one standing as the unbraced body of a branch or a
        loop, a single-node field no `refinery.lib.scripts.ListRemoval` can take it out of — keeps
        its binding out of the returned names: the write survives, so the declaration must survive
        with it, and a pass that changed nothing must say so or the fixpoint driver never stops
        rebuilding the model.
        """
        if not self._is_var_scope_root(parent):
            return set(), set()
        scope = self.model.scope_of(parent)
        assert scope is not None
        stores: dict[Binding, list[JsExpressionStatement]] = {}
        for node in walk_scope(parent):
            if (
                not isinstance(node, JsExpressionStatement)
                or (expr := _plain_assignment(node)) is None
                or not isinstance(target := expr.left, JsIdentifier)
            ):
                continue
            binding = self.model.resolve(target)
            if binding is None or self._reflection_reachable(binding):
                continue
            if self._owns(scope, binding) or binding.is_dead:
                stores.setdefault(binding, []).append(node)
        if not stores:
            return set(), set()
        lists = ListRemoval()
        dead, removable = self._dead_store_bindings(stores, defunct, lists)
        if not dead:
            return set(), set()
        preserved: set[JsExpressionStatement] = set()
        eliminated: set[Binding] = set()
        for binding in dead:
            fully = True
            removed: set[int] = set()
            for stmt in stores[binding]:
                expr = stmt.expression
                assert isinstance(expr, JsAssignmentExpression)
                if expr.right is None or removable[id(stmt)]:
                    if lists.remove(stmt):
                        removed.add(id(expr.left))
                    else:
                        fully = False
                else:
                    preserved.add(stmt)
                    removed.add(id(expr.left))
            if fully and self._every_store_goes(binding, removed):
                eliminated.add(binding)
        names = {binding.name for binding in eliminated}
        declared = {decl for binding in eliminated for decl in self.model.declarations_of(binding)}
        if lists.apply():
            self.mark_changed()
        self._keep_for_effect(preserved)
        self._remove_empty_declarators(parent, body, declared)
        return names, preserved

    def _every_store_goes(self, binding: Binding, removed: set[int]) -> bool:
        """
        Whether every store into *binding* is one the sweep takes away, whose targets' ids are
        *removed*, so that its declaration may go as well. A store the walk of the variable scope
        does not meet — one in the initializer of a class field or in a static block, which runs
        at a time of its own, or in a nested function — writes the name all the same, and without
        its declaration it creates a global, or throws in strict code.
        """
        return all(
            id(write) in removed
            for write in self.model.writes_of(binding)
            if isinstance(write, JsIdentifier)
        ) and not self.model.a_dynamic_reference_may_store(binding)

    def _dead_store_bindings(
        self,
        stores: dict[Binding, list[JsExpressionStatement]],
        defunct: set[str],
        lists: ListRemoval,
    ) -> tuple[set[Binding], dict[int, bool]]:
        """
        From candidate bindings mapped to their removable assignments, return those that are dead. A
        binding is live if it has a read that is *not* contained in the right-hand side of any candidate
        assignment — a use in live code, in a live function, a closure, or a non-candidate assignment.
        Liveness then propagates back along right-hand sides: if a live binding's assignment reads another
        candidate, that candidate is live too. The rest, whose every read sits inside the right-hand side
        of an assignment that is itself dead, are dead — removing those assignments removes the reads, so
        nothing observes the value. A read nested arbitrarily deep inside a candidate's right-hand side
        (for instance within an assigned function body) is covered by the outermost candidate, which is
        what distinguishes a read inside a dead store from one inside a live function declaration.
        A read goes with its store only where *lists* can take that store out of a list. A read an
        earlier stage of the sweep took out of the tree reads nothing any more, as a model built
        after that stage would say, and is passed over.
        """
        candidates = set(stores)
        rhs_owner: dict[int, Binding] = {}
        rhs_names: dict[int, frozenset[str]] = {}
        right_sides: list[Node] = []
        all_statements: list[JsExpressionStatement] = []
        for binding, statements in stores.items():
            for stmt in statements:
                all_statements.append(stmt)
                expr = stmt.expression
                if isinstance(expr, JsAssignmentExpression) and expr.right is not None:
                    rhs_owner[id(expr.right)] = binding
                    right_sides.append(expr.right)
                    rhs_names[id(stmt)] = collect_identifier_names(expr.right)
        in_a_list = {id(stmt) for stmt in all_statements if lists.owning_list(stmt) is not None}
        reads = {binding: self.model.reads_of(binding) for binding in candidates}
        around = _right_sides_around(
            {id(read) for found in reads.values() for read in found},
            rhs_owner,
            right_sides,
        )
        placed: dict[int, bool] = {}
        gone = {
            id(read)
            for found in reads.values()
            for read in found
            if id(read) not in around and not attached_since(read, self._epoch, placed)
        }
        live: set[Binding] = set()
        removable: dict[int, bool] = {}
        rhs_verdicts: dict[int, bool] = {}
        pending = list(all_statements)
        while True:
            assumed_dead = candidates - live
            defunct_now = defunct | {binding.name for binding in assumed_dead}
            for stmt in pending:
                expr = stmt.expression
                assert isinstance(expr, JsAssignmentExpression)
                if expr.right is not None:
                    verdict = self._is_removable(expr.right, defunct_now)
                    removable[id(stmt)] = verdict
                    rhs_verdicts[id(expr.right)] = verdict and id(stmt) in in_a_list
            grown = set(live)
            for binding in candidates - live:
                for read in reads[binding]:
                    if id(read) in gone:
                        continue
                    holding = around.get(id(read), ())
                    if not holding or rhs_owner[id(holding[0])] is binding:
                        grown.add(binding)
                        break
                    if not any(
                        rhs_owner[id(right)] in assumed_dead and rhs_verdicts.get(id(right), False)
                        for right in holding
                    ):
                        grown.add(binding)
                        break
            newly_live = grown - live
            if not newly_live:
                break
            live = grown
            newly_names = {binding.name for binding in newly_live}
            pending = [
                stmt for stmt in all_statements
                if rhs_names.get(id(stmt), frozenset()) & newly_names
            ]
        return candidates - live, removable

    def _remove_dead_destructuring(
        self, parent: Node, body: list[Statement], defunct: set[str],
    ) -> set[str]:
        """
        Remove destructuring-assignment statements (`[a, b] = rhs`) whose every target the variable
        scope owns, that are never read, and whose right-hand side is side-effect-free. These arise from
        CFF recovery of vestigial state variables. Reads are taken over the whole scope including
        nested functions, so a closure reference or any use other than a plain assignment keeps a
        target alive. An implicit global is owned by every scope that writes it and read by any code
        in the script, so the reads of a statement with such a target are taken over the whole
        script.
        """
        if not self._is_var_scope_root(parent):
            return set()
        scope = self.model.scope_of(parent)
        assert scope is not None
        candidates: list[tuple[JsExpressionStatement, list[Binding], bool]] = []
        for node in walk_scope(parent):
            if not isinstance(node, JsExpressionStatement) or (expr := _plain_assignment(node)) is None:
                continue
            targets = _pattern_target_idents(expr.left)
            if not targets:
                continue
            bindings = [self.model.resolve(t) for t in targets]
            if any(not self._owns(scope, binding) for binding in bindings):
                continue
            if any(self._reflection_reachable(binding) for binding in bindings):
                continue
            if expr.right is None or not self._is_removable(expr.right, defunct):
                continue
            if not _destructuring_target_safe(expr.left, expr.right):
                continue
            owned = [binding for binding in bindings if binding is not None]
            writes_a_global = any(binding.kind is BindingKind.IMPLICIT_GLOBAL for binding in owned)
            candidates.append((node, owned, writes_a_global))
        if not candidates:
            return set()
        read_in_scope = names_read_in(parent)
        lists = ListRemoval()
        removed: set[Binding] = set()
        for stmt, targets, writes_a_global in candidates:
            read_names = self.model.names_read_in_the_program() if writes_a_global else read_in_scope
            if any(t.name in read_names for t in targets):
                continue
            if not lists.remove(stmt):
                continue
            removed.update(targets)
        declared = [(binding.name, self.model.declarations_of(binding)) for binding in removed]
        if not lists.apply():
            return set()
        removed_names = {name for name, _ in declared}
        still_written = {
            node.name
            for node in parent.walk()
            if isinstance(node, JsIdentifier)
            and node.name in removed_names
            and is_simple_assignment_target(node)
        }
        dead = [(name, decls) for name, decls in declared if name not in still_written]
        if dead:
            dead_declarations = {decl for _, decls in dead for decl in decls}
            self._remove_empty_declarators(parent, body, dead_declarations)
        self.mark_changed()
        return {name for name, _ in dead}

    def _remove_dead_global_properties(
        self, parent: JsScript, defunct: set[str],
    ) -> set[str]:
        """
        Remove global-property write statements (`global.x = value`) where property name `x` is
        never referenced anywhere in the script (not by any identifier or member expression).

        The base has to denote the global object where the write stands, which is the model's
        question rather than the spelling's: a declaration of the alias name binds it, and from then
        on `window.x = 1` writes a property of an ordinary object the program may read back whole,
        through `JSON.stringify` or any second name for it, without ever spelling `x`. The spelling
        test stays as the sweep's own policy on top of the model's answer, because a removal keys on
        the same-realm names only, and the model's alias set is wider by two names, `top` and
        `frames`, that a removal must not trust to denote this document's global object.

        The same whole-object read exists for the global object itself, and needs no declaration:
        `Object.keys(globalThis)` holds every dead-looking name, a `for-in` walks them, and
        `(function (w) { ... })(window)` hands the object to a body that reads them through `w`.
        While `_the_global_object_escapes` finds any such position, nothing is removed, because no
        property can be proven unread.

        A base whose own read may throw is no candidate at all: `window.x = 1` reads `window` before it
        writes, so in a host without `window` the statement raises a `ReferenceError` that removing it
        would drop (`SemanticModel.read_may_throw`). Only `globalThis` and a bound alias resolve for
        certain, so only a write through one of those is a dead store to sweep.

        The whole sweep runs only where the global object is pristine
        (`EffectModel.global_pristine`): a store to a plain-looking property fires an inherited
        setter where one was installed — through `Object.defineProperty` or a prototype swapped
        onto the global object through `__proto__` — so the write is observable and cannot be
        dropped though its property is never read.

        A property a host reaches from outside the file is never dead, whatever the file reads of
        it: the window calls the handler a script stores in `window.onload`
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.host_reaches_global`).

        Under `preserve_script_return`, a name whose store can reach the script's completion is
        spared though its property is dead: the store's value is the value the script yields, which
        dropping the store would change (`reaches_script_completion`).
        """
        if not self.effects.global_pristine:
            return set()
        write_stmts: dict[str, list[JsExpressionStatement]] = {}
        for node in walk_scope(parent):
            if not isinstance(node, JsExpressionStatement) or (expr := _plain_assignment(node)) is None:
                continue
            lhs = expr.left
            if (
                not isinstance(lhs, JsMemberExpression)
                or lhs.computed
                or not isinstance(lhs.object, JsIdentifier)
                or lhs.object.name not in SAME_REALM_GLOBAL_OBJECT_ALIASES
                or self.model.read_may_throw(lhs.object)
            ):
                continue
            name = self.model.global_alias_member_name(lhs)
            if name is not None:
                write_stmts.setdefault(name, []).append(node)
        if not write_stmts:
            return set()
        if _the_global_object_escapes(self.model, parent):
            return set()
        alias_reads = _global_alias_read_names(self.model, parent)
        bare_refs: set[str] = set()
        for node in parent.walk():
            if not isinstance(node, JsIdentifier) or node.name not in write_stmts:
                continue
            if is_binding_site(node):
                continue
            p = node.parent
            if isinstance(p, JsMemberExpression) and p.property is node and not p.computed:
                continue
            bare_refs.add(node.name)
        lists = ListRemoval()
        kept_for_effect: list[JsExpressionStatement] = []
        dead: set[str] = set()
        for name, stmts in write_stmts.items():
            if name in alias_reads or name in bare_refs:
                continue
            if self.model.host_reaches_global(name):
                continue
            if preserves_script_return(self.options) and any(
                reaches_script_completion(stmt, parent) for stmt in stmts
            ):
                continue
            dead.add(name)
            for stmt in stmts:
                expr = stmt.expression
                if (
                    not isinstance(expr, JsAssignmentExpression)
                    or expr.right is None
                    or self._is_removable(expr.right, defunct | dead)
                ):
                    lists.remove(stmt)
                else:
                    kept_for_effect.append(stmt)
        if lists.apply():
            self.mark_changed()
        self._keep_for_effect(kept_for_effect)
        return dead

    def _keep_for_effect(self, stores: Iterable[JsExpressionStatement]) -> None:
        """
        Replace each of *stores*, a statement `target = value` whose store is dead, by the value it
        stores, kept for the effects of computing it.
        """
        for stmt in stores:
            expr = stmt.expression
            assert isinstance(expr, JsAssignmentExpression)
            set_child(stmt, 'expression', expr.right)
            self.mark_changed()

    def _remove_dead_expressions(
        self, body: list[Statement], defunct: set[str], preserved: set[JsExpressionStatement],
    ):
        """
        Remove standalone expression statements that are side-effect-free given the set of
        known-removed names. Also iteratively discovers orphan functions: functions whose only
        live references are from preserved RHS statements (created by dead variable removal)
        that would be side-effect-free if the function were defunct. A reference that *calls* the
        function only counts as removable when the function is itself pure — dropping a call to an
        impure function would discard its effect — whereas a bare reference is removable regardless.

        A Use Strict Directive is the one statement here that computes nothing and yet cannot go. Its
        effect is on the code around it rather than on any value, so every test this loop applies says
        it is dead; dropping it leaves a body that runs in the other mode, where an assignment to an
        undeclared name silently creates a global instead of throwing. Deleting a directive that is
        *not* `use strict` is safe, and shortening a prefix-closed run from the front cannot change
        what any statement behind it is.

        The other statement a removal here must not promote is a string literal standing behind one
        that ends the Directive Prologue. The run is a prefix, so a statement that ends it is one
        behind which no literal is a directive; deleting it hands that literal the directive position
        and with it a mode the body never ran in. A candidate is therefore refused while the
        statements still standing ahead of it are all directives and a string literal follows it —
        which it cannot itself be, since removing a directive only shortens the run from the front.

        The completion value is the other statement that computes nothing here and stays: the last
        value-producing statement of a list is the value the list answers — the value an `eval` of
        the file receives, or a function hands its caller when control falls off its end — so a
        bare read is removed only where a statement behind it certainly supplies one, which
        `definitely_answers_the_completion` decides.
        """
        functions: dict[str, JsFunctionDeclaration] = {}
        for stmt in body:
            if isinstance(stmt, JsFunctionDeclaration) and stmt.id is not None:
                if stmt.id.name not in defunct:
                    functions[stmt.id.name] = stmt
        if functions and preserved:
            stmt_names: dict[int, frozenset[str]] = {
                id(stmt): collect_identifier_names(stmt)
                for stmt in body
                if not isinstance(stmt, JsFunctionDeclaration)
            }
            clears: dict[str, bool] = {}
            extended = True
            while extended:
                extended = False
                for name, func in list(functions.items()):
                    if name in defunct:
                        continue
                    referencing: list[JsExpressionStatement] = []
                    for stmt in body:
                        if isinstance(stmt, JsFunctionDeclaration):
                            continue
                        if name not in stmt_names.get(id(stmt), frozenset()):
                            continue
                        if (
                            stmt not in preserved
                            or not isinstance(stmt, JsExpressionStatement)
                            or stmt.expression is None
                            or isinstance(stmt.expression, JsAssignmentExpression)
                        ):
                            break
                        referencing.append(stmt)
                    else:
                        if not referencing:
                            continue
                        assumed_pure = defunct
                        if self.effects.summary_of(func).is_pure:
                            if name not in clears:
                                clears[name] = self._each_call_clears(name, referencing)
                            if clears[name]:
                                assumed_pure = defunct | {name}
                        if all(
                            stmt.expression is not None and self._is_removable(stmt.expression, assumed_pure)
                            for stmt in referencing
                        ):
                            defunct.add(name)
                            extended = True
        statements = list(body)
        answering = (
            index
            for index in reversed(range(len(statements)))
            if definitely_answers_the_completion(statements[index])
        )
        last_answer = next(answering, -1)
        lists = ListRemoval()
        prologue_intact = True
        for index, stmt in enumerate(statements):
            if self._dead_expression_may_go(
                stmt, statements, index, index < last_answer, prologue_intact, defunct
            ):
                lists.remove(stmt)
            else:
                prologue_intact = prologue_intact and is_bare_string_statement(stmt)
        for name in defunct:
            if name in functions:
                lists.remove(functions[name])
        if lists.apply():
            self.mark_changed()

    def _each_call_clears(self, name: str, statements: list[JsExpressionStatement]) -> bool:
        """
        Whether every call of *name* in *statements*, the statements of the list that name it, may
        be cleared where it stands (`_call_established`): a function the sweep takes for pure is
        pure at each of its calls only where code the model cannot read leaves the names its run
        reaches a function through holding it there, and only where each call is past the dead zone
        of every `let`, `const` or `class` it reads.
        """
        for stmt in statements:
            for node in stmt.walk():
                if (
                    isinstance(node, JsCallExpression)
                    and isinstance(callee := node.callee, JsIdentifier)
                    and callee.name == name
                    and not self._call_established(node)
                ):
                    return False
        return True

    def _dead_expression_may_go(
        self,
        stmt: Statement,
        statements: list[Statement],
        index: int,
        answered_behind: bool,
        prologue_intact: bool,
        defunct: set[str],
    ) -> bool:
        """
        Whether *stmt*, a candidate from the sweep over *statements*, leaves the list without
        changing what any statement behind it computes, answers, or declares. The value the list
        itself hands back is one such thing — a bare read standing last is the list's completion —
        and it is defended, so a computed value the program ends on stays. The one completion not
        defended is one that spells `undefined`: a `void 0` a fold left where a call returned
        nothing carries no value a reader wants, so when `preserve_script_return` does not ask for
        the end value it goes, clearing the residue of a dropped wrapper while the program's own
        last value stays. *answered_behind* is whether a statement behind it certainly supplies the
        completion instead. *prologue_intact* is whether the statements still standing ahead of it
        are all directives, which is what its removal needs to promote the string literal behind it;
        a removed candidate does not disturb it, so the sweep hands each statement a prefix the tree
        still has. A statement that stores goes only where no code observes the store
        (`refinery.lib.scripts.js.analysis.effects.EffectModel.store_unobserved`).
        """
        if not isinstance(stmt, JsExpressionStatement):
            return False
        if stmt.expression is None:
            return False
        if isinstance(stmt.expression, JsAssignmentExpression):
            target = strip_parens(stmt.expression.left)
            if not isinstance(target, JsMemberExpression) or not self.effects.store_unobserved(target):
                return False
        if is_use_strict_directive(stmt):
            return False
        if not answered_behind:
            if preserves_script_return(self.options):
                return False
            answered, value = extract_literal_value(stmt.expression)
            if not (answered and value is None):
                return False
        if not self._is_removable(stmt.expression, defunct):
            return False
        if (
            prologue_intact
            and not is_bare_string_statement(stmt)
            and index + 1 < len(statements)
            and is_bare_string_statement(statements[index + 1])
        ):
            return False
        return True

    def _remove_empty_declarators(
        self, parent: Node, body: list[Statement], dead: set[JsIdentifier],
    ):
        """
        Remove `var X;` declarators whose binding is wholly unreferenced. A bare declarator (no
        initializer) is dropped when the identifier it declares is in *dead*, the declarations of
        the bindings found dead while removing their assignments, taken before that removal: the
        pass-start model may still record references of such a binding because they sat in
        now-removed statements. It is also dropped when its binding has no reads and no writes at
        all. Another binding of the same name, a catch parameter or a block `let`, being dead says
        nothing of this one. An initialized declarator is dropped only when its binding is wholly
        unreferenced and the initializer is side-effect-free. A binding still written by a surviving
        statement keeps its declaration, so it does not silently become an implicit global; a
        binding read across a function boundary or captured by a closure likewise keeps its
        declaration.

        A declaration whose every declarator goes is taken out of *body* whole. The removals from
        *body* and from the declarator lists are taken through one
        `refinery.lib.scripts.ListRemoval`, so many dead declarations in one long body cost one
        edit of it.
        """
        lists = ListRemoval()
        for stmt in body:
            if not isinstance(stmt, JsVariableDeclaration):
                continue
            load_bearing = (
                annex_b_suppressor_names(stmt, self.model.file_kind)
                if stmt.kind in (JsVarKind.LET, JsVarKind.CONST)
                else frozenset()
            )
            dropped = [
                decl for decl in stmt.declarations
                if self._empty_declarator_may_go(decl, load_bearing, dead)
            ]
            if not dropped:
                continue
            if len(dropped) == len(stmt.declarations):
                lists.remove(stmt)
                continue
            for decl in dropped:
                lists.remove(decl)
        if lists.apply():
            self.mark_changed()

    def _empty_declarator_may_go(
        self, decl: Node, load_bearing: frozenset[str], dead: set[JsIdentifier],
    ) -> bool:
        """
        Whether `_remove_empty_declarators` drops *decl*, a declarator of a declaration whose names
        in *load_bearing* keep their declarators.
        """
        if not isinstance(decl, JsVariableDeclarator) or not isinstance(decl.id, JsIdentifier):
            return False
        if decl.id.name in load_bearing:
            return False
        binding = self.model.binding_of(decl.id)
        if self._reflection_reachable(binding):
            return False
        if self.model.stores_elsewhere(decl.id):
            return False
        unreferenced = (
            binding is not None
            and not self.model.reads_of(binding)
            and not self.model.writes_of(binding)
        )
        if decl.init is None:
            return decl.id in dead or unreferenced
        return unreferenced and self._is_removable(decl.init)
