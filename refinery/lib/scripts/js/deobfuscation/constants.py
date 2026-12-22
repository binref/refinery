"""
Inline constant variable references in JavaScript.
"""
from __future__ import annotations

from typing import NamedTuple

from refinery.lib.scripts import (
    Node,
    _clone_node,
    _replace_in_parent,
    is_attached,
    set_child,
)
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.dominance import DominanceModel
from refinery.lib.scripts.js.analysis.effects import EffectModel
from refinery.lib.scripts.js.analysis.evaluation import evaluated_whenever_completed
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    BindingKind,
    Role,
    SemanticModel,
    enclosing_operator,
    pattern_identifiers,
    reference_role,
    statement_list_of,
    stored_value,
)
from refinery.lib.scripts.js.analysis.reaching import ReachingModel
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import (
    BatchedScopeUnitTransformer,
    collect_identifier_names,
    is_literal,
    names_global_value,
    remove_declarator,
    substitute_use_position,
    value_to_node,
    walk_scope,
)
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsArrayPattern,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsAwaitExpression,
    JsBinaryExpression,
    JsCallExpression,
    JsClassExpression,
    JsForInStatement,
    JsForOfStatement,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsNewExpression,
    JsNumericLiteral,
    JsObjectExpression,
    JsObjectPattern,
    JsScript,
    JsStringLiteral,
    JsTaggedTemplateExpression,
    JsUnaryExpression,
    JsUpdateExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsVarKind,
    JsYieldExpression,
    stands_in_a_with_body,
    strip_parens,
)
from refinery.lib.scripts.js.numbers import exact_integer
from refinery.lib.scripts.js.values import GLOBAL_VALUE_NAMES


def _identifiers_in(pattern: Node) -> list[JsIdentifier]:
    """
    Every identifier of a destructuring pattern or a loop head outside the functions it holds: the
    variables it assigns to, and the names its defaults and computed keys read where they stand. A
    function written in a default or a key is a scope of its own, whose code its own look reads.
    """
    return [n for n in walk_scope(pattern) if isinstance(n, JsIdentifier)]


class _CandidateEntry(NamedTuple):
    declarator: JsVariableDeclarator
    value: Node


class _Substitution(NamedTuple):
    """
    One read or index access (*target*) to replace with *value*, the value of *binding*; for a read
    of a binding stored again, the declarator of that binding (*stored_again*), whose value the
    fold may leave dead.
    """
    target: Node
    value: Node
    binding: Binding
    stored_again: JsVariableDeclarator | None = None


class _CrossingRead(NamedTuple):
    """
    A read of a constant in a run other than the one of the scope declaring it, with what the code
    around it says: the computed member access it is the object of (*member*) and the constant the
    access names (*element*), both `None` for a plain read, the run evaluating it (*run*), and
    whether a `typeof` reads it (*by_typeof*, `_read_by_typeof`).
    """
    node: JsIdentifier
    member: JsMemberExpression | None
    element: Node | None
    run: Node
    by_typeof: bool


class _DeclaratorRemoval(NamedTuple):
    declarator: JsVariableDeclarator
    name: str


class _ScopePlan(NamedTuple):
    """
    The edits one scope decided in a round, in the look at *unit*. *reached* maps every
    identifier standing in the scope when the round decided, and spelling the name of a proposed
    removal, to the index of the removal whose binding it reaches on the round's model, or to `None`
    where it reaches another binding: the answer the round's model gives about the identifiers the
    round leaves standing, taken as nodes before the edits.
    """
    unit: Node
    scope: Node
    substitutions: list[_Substitution]
    declarator_removals: list[_DeclaratorRemoval]
    decl_ids: set[int]
    reached: dict[JsIdentifier, int | None]


class _Candidates(NamedTuple):
    """
    What one scope walk found: the *entries*, a candidate binding mapped to the one declarator and
    the one value that define it, and the *mutated* names, those a store writes that no candidate
    survives for, the free names among them included. A binding the scope walk can reach is told
    apart from another of its name by `SemanticModel.binding_of` at a declaration and
    `SemanticModel.resolve` at a reference, so a store into a catch parameter or a block `let` is
    no value of the `var` its name also spells. The bindings the walk meets *stored again*, each
    mapped to the declarator that declares it, are read store by store
    (`refinery.lib.scripts.js.analysis.reaching.ReachingModel.reaching_store`): none of them is a
    destructuring target, and each passes the refusals a candidate does.
    """
    entries: dict[Binding, _CandidateEntry]
    mutated: set[str]
    stored_again: dict[Binding, JsVariableDeclarator]


def _candidate_decl_ids(candidates: dict[Binding, _CandidateEntry]) -> set[int]:
    """
    Collect the `id()` values of all declaration-site identifier nodes across candidate entries.
    Used to distinguish binding occurrences from reference occurrences during scope walks.
    """
    return {id(entry.declarator.id) for entry in candidates.values()}


def _is_primitive_and_pure(node: Node) -> bool:
    """
    Return whether *node* calls, stores and allocates nothing and reads no property, so the result
    is a primitive value (not an object, array, or function). This is stricter than
    `refinery.lib.scripts.js.analysis.effects.side_effect_free` — it rejects expressions
    that allocate objects or access properties, because inlining such expressions into a new
    location can change reference identity or trigger getters at a different point in execution.
    An operator converting an operand that is an object runs code of that object all the same,
    which the substitution answers for (`_moving_each_conversion_once`).

    The deliberate complement of `EffectModel._fresh_kind`, over primitives rather than containers, and not
    to be merged with it: this admits exactly the values that have no identity to duplicate, where that one
    admits containers whose identity is known to be new. Their answers are disjoint by construction.

    A `delete` is observable — it removes a binding or property — so its unary form is rejected while
    the operator's other uses, none of which touch what they name, stay admitted. An `in` reads a
    property of its right operand and an `instanceof` the prototype chain of its left, so each is a
    property access by another spelling and is rejected as one.
    """
    for n in node.walk():
        if isinstance(n, (
            JsCallExpression,
            JsNewExpression,
            JsAssignmentExpression,
            JsUpdateExpression,
            JsYieldExpression,
            JsAwaitExpression,
            JsTaggedTemplateExpression,
            JsMemberExpression,
            JsObjectExpression,
            JsArrayExpression,
            JsFunctionExpression,
            JsArrowFunctionExpression,
            JsClassExpression,
        )):
            return False
        if isinstance(n, JsUnaryExpression) and n.operator == 'delete':
            return False
        if isinstance(n, JsBinaryExpression) and n.operator in ('in', 'instanceof'):
            return False
    return True


def _binding_reached(model: SemanticModel, ident: JsIdentifier) -> Binding | None:
    """
    The binding the reference *ident* reads or writes: the one it resolves to, and where a `with`
    body governs it, the lexical binding it may reach past the body
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.lookup`), or `None` where *ident* is no
    reference or reaches no binding.
    """
    if not model.is_reference(ident):
        return None
    binding = model.resolve(ident)
    if binding is None:
        binding = model.lookup(ident.name, model.scope_of(ident), cross_dynamic=True)
    return binding


def _every_write_is_located(
    binding: Binding, model: SemanticModel, effects: EffectModel,
) -> bool:
    """
    Whether every change to *binding* is a site this file spells and the model places, so the
    reaching query can order each of them against every read: none goes through a global-object
    alias, no dynamic rebind is nodeless, no host reaches the binding by name, and no run that
    escapes writes it.
    """
    return (
        not model.written_through_the_global_object(binding)
        and model.binding_dynamic_rebind_sites(binding) is not None
        and not model.reached_from_outside(binding)
        and not effects.mutators_escape(binding)
    )


def _counts_as_a_reference(node: JsIdentifier) -> bool:
    """
    Whether *node* keeps a declarator its binding would lose: anything but the target of a plain
    `=`, which stores and reads nothing, and the name of a property.
    """
    parent = node.parent
    if isinstance(parent, JsAssignmentExpression) and parent.left is node and parent.operator == '=':
        return False
    if isinstance(parent, JsMemberExpression) and parent.property is node and not parent.computed:
        return False
    return True


def _reached_by_standing_identifiers(
    scope: Node,
    removals: list[_DeclaratorRemoval],
    bindings: list[Binding],
    decl_ids: set[int],
    model: SemanticModel,
) -> dict[JsIdentifier, int | None]:
    """
    Every identifier in the subtree of *scope* spelling the name of one of *removals*, outside the
    declaration sites in *decl_ids*, mapped to the index of the removal whose binding of *bindings*
    it reaches on *model* (`_binding_reached`), or to `None` where it reaches none of them.
    """
    names = {removal.name for removal in removals}
    index = {binding: position for position, binding in enumerate(bindings)}
    reached: dict[JsIdentifier, int | None] = {}
    for node in scope.walk():
        if not isinstance(node, JsIdentifier) or id(node) in decl_ids or node.name not in names:
            continue
        binding = _binding_reached(model, node)
        reached[node] = None if binding is None else index.get(binding)
    return reached


def _still_referenced(plan: _ScopePlan) -> set[int]:
    """
    The indices of the removals of *plan* whose binding an identifier anywhere in the subtree of
    its scope still references, nested functions included, excluding declaration sites. The count
    is taken on a tree the round's substitutions edited: an identifier that stood when the round
    decided counts for the binding it reached then, and one that did not, which a substitution
    wrote, counts for every removal of its name, since no model of the round can say which binding
    it reaches.
    """
    by_name: dict[str, list[int]] = {}
    for position, removal in enumerate(plan.declarator_removals):
        by_name.setdefault(removal.name, []).append(position)
    referenced: set[int] = set()
    for node in plan.scope.walk():
        if not isinstance(node, JsIdentifier) or id(node) in plan.decl_ids:
            continue
        if (named := by_name.get(node.name)) is None or not _counts_as_a_reference(node):
            continue
        if node not in plan.reached:
            referenced.update(named)
        elif (position := plan.reached[node]) is not None:
            referenced.add(position)
    return referenced


def _references_in_scope(
    scope: Node,
    candidates: dict[Binding, _CandidateEntry],
    decl_ids: set[int],
    model: SemanticModel,
) -> dict[Binding, int]:
    """
    Count the references within the scope walk of *scope* that reach each candidate binding
    (`_binding_reached`), excluding declaration sites in *decl_ids* and the targets of a plain `=`.
    A compound assignment reads its target and counts.
    """
    counts: dict[Binding, int] = {}
    names = {binding.name for binding in candidates}
    for node in walk_scope(scope, include_root_body=True):
        if not isinstance(node, JsIdentifier) or id(node) in decl_ids:
            continue
        if node.name not in names or not _counts_as_a_reference(node):
            continue
        binding = _binding_reached(model, node)
        if binding is not None and binding in candidates:
            counts[binding] = counts.get(binding, 0) + 1
    return counts


def _constant_node(node: Node | None, model: SemanticModel) -> Node | None:
    """
    The node a read of a constant holding *node* is replaced with, or `None` where *node* is no
    constant. A literal writes itself. A name that still denotes `undefined`, `NaN` or `Infinity`
    where it stands (`refinery.lib.scripts.js.deobfuscation.helpers.names_global_value`) writes the
    value it denotes, never the name, which may mean another binding at the read.
    """
    if node is None:
        return None
    if is_literal(node):
        return node
    if isinstance(node, JsIdentifier) and names_global_value(node, model):
        return value_to_node(GLOBAL_VALUE_NAMES[node.name])
    return None


def _is_constant_array(node: Node, model: SemanticModel) -> bool:
    """
    Whether *node* is a `refinery.lib.scripts.js.model.JsArrayExpression` every element of which is
    a constant (`_constant_node`).
    """
    if not isinstance(node, JsArrayExpression):
        return False
    return all(_constant_node(el, model) is not None for el in node.elements)


def _is_constant_value(node: Node, model: SemanticModel) -> bool:
    """
    Whether *node* is a constant value eligible for multi-use inlining: a scalar constant or an
    array of them.
    """
    return _constant_node(node, model) is not None or _is_constant_array(node, model)


def _is_intrinsic_alias_value(effects: EffectModel, node: Node) -> bool:
    """
    Whether *node* is a bare identifier naming a pristine intrinsic (or the global object) — a stable,
    unshadowed value that may be inlined at a cross-function use as itself, emitting the same name. Like a
    literal it never goes stale (the intrinsic is pristine and the binding is single-assigned), so it
    joins the `const`-like class the cross-function inliner admits; the emitted name is separately checked
    unshadowed at each use, since intrinsic pristineness only rules out shadowing at the script scope.
    """
    return isinstance(node, JsIdentifier) and effects.intrinsic_of(node) is not None


def _is_const_qualified(declarator: JsVariableDeclarator) -> bool:
    parent = declarator.parent
    return isinstance(parent, JsVariableDeclaration) and parent.kind is JsVarKind.CONST


def _calls_a_function_of_this_file_by_an_unstated_name(scope: Node, effects: EffectModel) -> bool:
    """
    Whether *scope* holds a call naming its callee by an identifier this file binds while the model
    declines to say which function that name holds.

    Such a call may run any function written here, one that writes a candidate included, and
    `_collect_call_sites` cannot report it: that answers with the functions a call may reach, and
    this one reaches none it can name. Where it is true, a candidate survives only if no function of
    this file writes it at all, which is what the substitution needs: it is the only guard standing
    between a non-escaping mutator and a constant inlined past its write.
    """
    return any(
        effects.a_name_this_file_binds_holds_the_callee(node)
        for node in walk_scope(scope, include_root_body=True)
        if isinstance(node, JsCallExpression)
    )


def _collect_called_functions(scope: Node, effects: EffectModel) -> list[Node]:
    """
    The statically resolvable callees within *scope*, each listed once in first-seen order. A call
    whose target `EffectModel.static_callee` cannot pin down (a method, a reassigned or redeclared
    binding, an unresolved name) contributes nothing.
    """
    called_funcs: list[Node] = []
    seen: set[int] = set()
    for node in walk_scope(scope, include_root_body=True):
        if isinstance(node, JsCallExpression):
            target = effects.static_callee(node)
            if target is not None and id(target) not in seen:
                seen.add(id(target))
                called_funcs.append(target)
    return called_funcs


def _declarator_may_go(binding: Binding, entry: _CandidateEntry, model: SemanticModel) -> bool:
    """
    Whether the declarator of the candidate *binding* goes once its reads are folded
    (`JsConstantInlining._decide_dead_declarators`): it holds the value, and no code may still read
    the binding where no reference stands, neither code the model cannot read nor code that sees the
    binding without its name.
    """
    return (
        entry.declarator.init is not None
        and not binding.seen_without_a_spelling
        and not model.reachable_by_opaque_reflection(binding)
        and not model.dynamic_references(binding)
    )


def _hides_a_throw_under_typeof(read: Node, value: Node, model: SemanticModel) -> bool:
    """
    Whether putting *value* where *read* stands turns a read that may throw into one that does not:
    *read* is what a `typeof` reads (`_read_by_typeof`), and *value* is a name a read of which may
    throw (`_a_name_whose_read_may_throw`).
    """
    return _read_by_typeof(read) and _a_name_whose_read_may_throw(value, model)


def _read_by_typeof(read: Node) -> bool:
    """
    Whether *read* is what a `typeof` reads, which answers `'undefined'` for a name nothing resolves
    where a read of the name throws a `ReferenceError`.
    """
    operator = enclosing_operator(read)
    return isinstance(operator, JsUnaryExpression) and operator.operator == 'typeof'


def _a_name_whose_read_may_throw(value: Node, model: SemanticModel) -> bool:
    """
    Whether *value* is a name nothing resolves, bound neither by the file nor by every host the
    environment covers (`refinery.lib.scripts.js.analysis.environment.HostEnvironment.provides`), so
    that a read of it may throw a `ReferenceError`.
    """
    name = strip_parens(value)
    return (
        isinstance(name, JsIdentifier)
        and model.resolve(name) is None
        and not model.environment.provides(name.name)
    )


def _read_runs_once_with(declarator: JsVariableDeclarator, read: Node) -> bool:
    """
    Whether *read* is evaluated once on every run on which *declarator* is and on no other: the
    statement declaring it and the statement holding the read stand in one statement list, the
    second no earlier than the first, and each part is evaluated whenever its statement completes
    (`refinery.lib.scripts.js.analysis.evaluation.evaluated_whenever_completed`). A read in a loop,
    in a branch, or in a function the list holds is evaluated another number of times.
    """
    declaration = declarator.parent
    if declaration is None or (holder := declaration.parent) is None:
        return False
    statements = statement_list_of(holder)
    if statements is None or not any(statement is declaration for statement in statements):
        return False
    statement = read
    while statement.parent is not holder:
        if (statement := statement.parent) is None:
            return False
    order = [id(node) for node in statements]
    return (
        order.index(id(statement)) >= order.index(id(declaration))
        and evaluated_whenever_completed(declarator, declaration)
        and evaluated_whenever_completed(read, statement)
    )


def _moving_each_conversion_once(
    substitutions: list[_Substitution],
    candidates: dict[Binding, _CandidateEntry],
    effects: EffectModel,
) -> list[_Substitution]:
    """
    The *substitutions*, but for each whose value converts what may be an object
    (`refinery.lib.scripts.js.analysis.effects.EffectModel.converts_no_object`) and would not run
    that conversion as often as the program does: a conversion asks code the object carries. The
    substitution moves the evaluation only where it folds the one read of the binding in the whole
    program, where that read runs once whenever the declarator does (`_read_runs_once_with`), where
    the declarator holding the value goes with it (`_declarator_may_go`), and where no other
    substitution of the round copies the read it folds: the copies are taken before the round
    applies, and one taken of the value around the read would keep the binding read. With `q` a
    parameter, the round deciding

        var a = q + 1; var b = a + 1; f(b);

    leaves the read of `a`, since the substitution of `b` copies it, and folds the read of `b`,
    since `a` holds a number. A read in a loop stays, since it would run the conversion once for
    every iteration. Whether the conversion moves past other code is not asked.
    """
    model = effects.model
    copied = {id(node) for substitution in substitutions for node in substitution.value.walk()}
    return [
        substitution for substitution in substitutions
        if effects.converts_no_object(substitution.value) or (
            id(substitution.target) not in copied
            and len(model.reads_of(substitution.binding)) == 1
            and _read_runs_once_with(candidates[substitution.binding].declarator, substitution.target)
            and _declarator_may_go(substitution.binding, candidates[substitution.binding], model)
        )
    ]


def _reader_qualifies(
    value: Node, reader: Node, binding: Binding,
    effects: EffectModel, dominance: DominanceModel,
) -> bool:
    """
    Whether a candidate that is not `const`-qualified — a `var` carrying its own initializer,
    whose value a call could rewrite — may be inlined into the reader function *reader* holding
    *value*, the question both arms of the cross-function substitution ask, stated once so the
    computed-member and plain-identifier arms cannot disagree. The reader must not write the
    binding, and the value must run before every one of its invocations, of which it must have at
    least one (`runs_before_every_invocation`): a reader nothing invokes answers the ordering
    vacuously and is refused, while an anonymous IIFE or arrow is always orderable, its single
    reference point being the function expression itself — the closure cannot be invoked before it
    is created. A `const`-qualified candidate, or an intrinsic alias, needs neither: its value
    cannot be replaced short of a dynamic rebind, which the candidate collection has already
    refused.
    """
    if effects.function_can_mutate(reader, binding):
        return False
    return dominance.runs_before_every_invocation(value, reader)


class JsConstantInlining(BatchedScopeUnitTransformer[_ScopePlan]):
    """
    Inline variables that are assigned once and never mutated. Literal-valued variables are inlined
    at all use sites; single-use variables with side-effect-free initializers are inlined when no
    intervening mutation could alter the referenced identifiers. All-literal arrays declared with
    `const` are inlined element-by-element when accessed with numeric literal indices.

    The pass is a batched scope pass that looks at one unit at a time
    (`refinery.lib.scripts.js.deobfuscation.helpers.BatchedScopeUnitTransformer`). A look reads the
    code of its scope, which covers the static blocks and the initializers of fields in it, and for
    the script the statements at the top, and notes the code of each such unit as read, so that an
    edit there makes the look due. The constants that cross into a nested function are found at the
    reads of each constant, whose units the look notes as read as well. With every unit due, the
    pass makes the edits a pass over the whole program makes.

    One invocation decides in sweeps: each sweep looks at the units due when it starts, every scope
    decides one round of edits against the models of the tree the sweep's decisions read, and the
    sweep's plans apply once its last look ends, in the order of the looks, inner scopes first. A
    sweep that lands no edit ends the invocation.

    Every edit the batch applies removes something — a read, an index access, a declarator — and
    installs no binding, so the emission registry has no reader here: the one bare name a
    substitution can write is an intrinsic alias, checked unshadowed at the site it goes.

    Non-interference, per fact the decisions read:

    - `refinery.lib.scripts.js.analysis.reaching.ReachingModel.value_preserved` — whether a
      definition's value reaches a read unchanged. Batch edits remove reads, write sites, and
      declarators; none adds a kill, so a value that reached a read unchanged still does. A
      declined read — one a kill stood between — may become inlinable once the edit removing the
      kill applies, which the next round decides; the refusal the batch acted on stays valid.
    - `refinery.lib.scripts.js.analysis.dominance.DominanceModel.runs_before_function` and
      `refinery.lib.scripts.js.analysis.dominance.DominanceModel.runs_before_every_invocation` —
      whether a value runs before a function, or before every invocation of one. Batch edits
      remove statements and reads, so the set of invocation points can only shrink; a value that
      preceded them all still does.
    - The effect summaries over functions the batch never rewrites:
      `refinery.lib.scripts.js.analysis.effects.EffectModel.mutators_escape`,
      `refinery.lib.scripts.js.analysis.effects.EffectModel.static_callee`,
      `refinery.lib.scripts.js.analysis.effects.EffectModel.function_can_mutate` and
      `refinery.lib.scripts.js.analysis.effects.EffectModel.some_function_can_mutate`. Removing
      a call site removes a mutation opportunity rather than adding one, so a function that could
      not write a binding still cannot.
    - The reference counts that gate removals: no removal decision reads one — a count taken
      before the round's plans apply cannot see the reads another plan of the same round deletes,
      and a substitution whose value is an identifier adds a read the entry snapshot never saw —
      so the plan counts at apply time, on the tree its substitutions leave behind, and
      `refinery.lib.scripts.is_attached` refuses the substitutions an earlier plan detached.
    - The values the substitutions write: each is a node of the entry tree, an initializer that a
      substitution of the same round can rewrite in place before the one writing it lands. In
      `var x = p; var y = x; f(); g(y);` the round substitutes `p` for the `x` in `y`'s initializer
      and that initializer for the `y` in `g(y)`, so a copy taken at apply time would carry the
      read of `p` past `f()`. The plan holds a copy made at decision and writes what it checked.
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})

    def __init__(self, max_inline_length: int = 64):
        super().__init__()
        self.max_inline_length = max_inline_length
        self._root: JsScript | None = None
        self._edits_applied = 0
        self._left_dead: dict[Node, dict[JsVariableDeclarator, None]] = {}

    def run(self, program: Node) -> None:
        """
        Sweep until a sweep lands no edit.
        """
        if not isinstance(program, JsScript):
            return
        self._root = program
        self._left_dead = {}
        while True:
            self._edits_applied = 0
            self.sweep(program)
            if not self._edits_applied:
                break

    def sweep(self, program: Node) -> None:
        """
        Ask which units are due, clear the values the folds of the sweep before left dead
        (`_clear_dead_values`), and look at the units due.
        """
        due = self.due(program)
        self._clear_dead_values(program)
        self.look_at_each(program, due)

    def _clear_dead_values(self, root: Node) -> None:
        """
        Clear the value of each declarator of a binding stored again whose reads a fold of the sweep
        before replaced, where no read observes it any more: the flow-sensitive liveness proves the
        store dead (`refinery.lib.scripts.js.analysis.liveness.LivenessModel.is_dead_store`) while
        the binding is still read, and dropping the value runs nothing. `var b = 'a'` becomes
        `var b;`. The sweep that folded the reads could not see this, since its reads were still
        standing, and a sweep's edits only remove reads, so a value dead on this sweep's tree stays
        dead. Each declarator is decided in the look at the unit whose look decided the fold, which
        the fold edited, and the values clear once every such look has ended.
        """
        left_dead, self._left_dead = self._left_dead, {}
        if not left_dead:
            return
        assert isinstance(root, JsScript)
        cache = model_cache(self, root)
        cleared: list[JsVariableDeclarator] = []
        for unit, declarators in left_dead.items():
            held = [declarator for declarator in declarators if is_attached(declarator)]
            if not held:
                continue
            with self.looking(unit):
                model = cache.model
                liveness = cache.liveness
                for declarator in held:
                    init = declarator.init
                    if init is None or not isinstance(declarator.id, JsIdentifier):
                        continue
                    if not model.knows(declarator.id) or not is_literal(init):
                        continue
                    binding = model.binding_of(declarator.id)
                    if binding is None or not binding.is_read or not liveness.is_dead_store(declarator.id):
                        continue
                    cleared.append(declarator)
        for declarator in cleared:
            set_child(declarator, 'init', None)
            self.mark_changed()
            self._edits_applied += 1

    def _process_scope(self, unit: Node, scope: Node) -> None:
        assert self._root is not None
        cache = model_cache(self, self._root)
        candidates, mutated, stored_again = self._collect_candidates(scope, cache.effects)
        if not candidates and not stored_again:
            return
        decl_ids = _candidate_decl_ids(candidates)
        substitutions = self._decide_constants(scope, candidates, decl_ids, cache) if candidates else []
        substitutions.extend(self._decide_stored_again(scope, stored_again, cache))
        if not substitutions and candidates:
            substitutions = self._decide_expressions(scope, candidates, mutated, decl_ids, cache)
        if not substitutions:
            return
        removals, bindings = self._decide_dead_declarators(candidates, substitutions, cache)
        reached: dict[JsIdentifier, int | None] = {}
        if removals:
            model = cache.model
            model.reading_the_code_below(
                unit,
                lambda: reached.update(_reached_by_standing_identifiers(scope, removals, bindings, decl_ids, model)),
            )
        self._submit(_ScopePlan(
            unit,
            scope,
            [sub._replace(value=_clone_node(sub.value)) for sub in substitutions],
            removals,
            decl_ids,
            reached,
        ))

    def _collect_candidates(self, scope: Node, effects: EffectModel) -> _Candidates:
        """
        Collect the candidate bindings of *scope*, each with the one declarator and the one value
        that define it (`_Candidates`), from a walk of the scope that does not enter a nested
        function. A binding is a candidate where the walk meets exactly one store of it: a
        declarator with a value, or a bare `var` the walk meets first and one plain `=` into the
        same binding after it. A second store of the binding, an update, a destructuring target and
        a loop head reject it. Every store is filed under the binding it writes: a declarator under
        the binding it declares, a reference under the one it resolves to, and a reference a `with`
        body governs under the lexical binding it may reach past the body, which it may write as
        well. A store into another binding of the same name, a catch parameter or a block `let`, is
        a store of that binding only. The names the rejected stores write, and the free names any
        store writes, are returned as the mutated names.

        A candidate is rejected as well where a run that escapes writes it
        (`refinery.lib.scripts.js.analysis.effects.EffectModel.mutators_escape`), be it a function
        or the initializer of a field, whose value cannot be pinned to a single definition. A
        candidate a dynamic scope could rewrite with no static write site is no longer rejected
        outright: the reaching query orders every located rebind hazard
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.binding_reflection_kill_sites`)
        against each read, so the reads that stand before the hazard fold and the ones after it
        stay. The one rebind that keeps its rejection is the nodeless one — the write a call makes
        on entry, which the text does not spell and no ordering can place
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.binding_dynamic_rebind_sites`
        answering `None`) — and a candidate the analyst declared a host reaches by name is rejected
        the same way: the host reads it once the file has run, and may have rewritten it before any
        read the substitution would fold, so neither its declarator nor any read of it may be
        replaced. A write through a global-object alias is rejected alongside. The binding a run
        can never store again is rejected with them: an assignment into a `const` binding throws
        where it stands, so no read after it observes the assigned value, and folding it would
        fabricate the completion of a store that never ran. The points past
        which a surviving candidate's value no longer holds are not enumerated here; the reaching
        query derives them from the effect model at each use.
        """
        model = effects.model
        candidates: dict[Binding, _CandidateEntry] = {}
        rejected: set[Binding] = set()
        uninitialized: dict[Binding, JsVariableDeclarator] = {}
        declared: dict[Binding, JsVariableDeclarator] = {}
        unfit: set[Binding] = set()
        mutated: set[str] = set()

        def reject(target: JsIdentifier, *, destructured: bool = False) -> None:
            mutated.add(target.name)
            binding = model.binding_of(target) or _binding_reached(model, target)
            if binding is None:
                return
            if destructured:
                unfit.add(binding)
            rejected.add(binding)
            candidates.pop(binding, None)
            uninitialized.pop(binding, None)

        for node in walk_scope(scope, include_root_body=True):
            if isinstance(node, JsVariableDeclaration):
                for decl in node.declarations:
                    if not isinstance(decl, JsVariableDeclarator):
                        continue
                    if not isinstance(decl.id, JsIdentifier):
                        for ident in pattern_identifiers(decl.id):
                            reject(ident, destructured=True)
                        continue
                    binding = model.binding_of(decl.id)
                    if binding is None:
                        continue
                    if model.stores_elsewhere(decl.id):
                        continue
                    if binding in declared:
                        unfit.add(binding)
                    declared.setdefault(binding, decl)
                    if binding in rejected:
                        continue
                    if decl.init is None:
                        if binding not in candidates:
                            uninitialized[binding] = decl
                        continue
                    if binding in candidates:
                        reject(decl.id)
                        continue
                    candidates[binding] = _CandidateEntry(decl, decl.init)
                    uninitialized.pop(binding, None)

            if isinstance(node, JsAssignmentExpression):
                left = strip_parens(node.left)
                if isinstance(left, JsIdentifier):
                    binding = _binding_reached(model, left)
                    if (
                        node.operator == '='
                        and binding is not None
                        and binding in uninitialized
                        and binding not in candidates
                        and binding not in rejected
                    ):
                        decl = uninitialized.pop(binding)
                        if node.right is None:
                            reject(left)
                        else:
                            candidates[binding] = _CandidateEntry(decl, node.right)
                    else:
                        reject(left)
                elif isinstance(left, (JsArrayPattern, JsObjectPattern)):
                    for ident in _identifiers_in(left):
                        reject(ident, destructured=True)

            if isinstance(node, JsUpdateExpression):
                target = strip_parens(node.argument)
                if isinstance(target, JsIdentifier):
                    reject(target)

            if isinstance(node, (JsForInStatement, JsForOfStatement)):
                left = strip_parens(node.left)
                if isinstance(left, JsVariableDeclaration):
                    for decl in left.declarations:
                        if isinstance(decl, JsVariableDeclarator) and decl.id is not None:
                            for ident in _identifiers_in(decl.id):
                                reject(ident)
                elif isinstance(left, (
                    JsIdentifier, JsArrayExpression, JsObjectExpression, JsArrayPattern, JsObjectPattern,
                )):
                    for ident in _identifiers_in(left):
                        reject(ident, destructured=not isinstance(left, JsIdentifier))

        for binding in list(candidates):
            if not _every_write_is_located(binding, model, effects):
                del candidates[binding]
                mutated.add(binding.name)

        stored_again = {
            binding: decl for binding, decl in declared.items()
            if binding.declared_kind in (BindingKind.VAR, BindingKind.LET)
            and binding in rejected
            and binding not in unfit
            and _every_write_is_located(binding, model, effects)
        }
        return _Candidates(candidates, mutated, stored_again)

    def _decide_constants(
        self,
        scope: Node,
        candidates: dict[Binding, _CandidateEntry],
        decl_ids: set[int],
        cache: ModelCache,
    ) -> list[_Substitution]:
        """
        Decide the constant (literal and literal-array) inlines of one round. A reference is inlined
        only where the definition's value provably reaches it unchanged
        (`ReachingModel.value_preserved`), covering both scalar references and computed index access
        into all-literal arrays. The value each decision records is the entry snapshot's own node,
        which `_process_scope` copies into the plan, or the node `_constant_node` writes for a name
        denoting a global value. A string too long to paste is inlined only where its binding is
        read once, wherever that read stands: the reads counted are the binding's own, in a `with`
        body too, so a name a nested function binds for itself never counts against it. A read is
        paired with a candidate by the binding it resolves to, so a read of another binding of the
        name, a catch parameter's, takes nothing of the candidate's value.
        """
        effects = cache.effects
        reaching = cache.reaching
        model = effects.model

        bloat_blocked = {
            binding for binding, entry in candidates.items()
            if self._too_long_to_repeat(binding, entry.value, model)
        }

        constants = {
            binding: entry for binding, entry in candidates.items()
            if binding not in bloat_blocked and (
                _is_constant_value(entry.value, model) or _is_intrinsic_alias_value(effects, entry.value)
            )
        }
        if not constants:
            return []
        names = {binding.name for binding in constants}

        substitutions: list[_Substitution] = []
        for node in walk_scope(scope, include_root_body=True):
            if isinstance(node, JsMemberExpression) and node.computed:
                obj = node.object
                if isinstance(obj, JsIdentifier) and obj.name in names and id(obj) not in decl_ids:
                    binding = model.resolve(obj)
                    entry = constants.get(binding) if binding is not None else None
                    if (
                        binding is not None
                        and entry is not None
                        and self._index_array_immutable(obj, effects)
                        and reaching.value_preserved(binding, entry.value, node)
                    ):
                        element = self._index_access_element(node, entry, model)
                        if element is not None:
                            substitutions.append(_Substitution(node, element, binding))
                continue
            if not isinstance(node, JsIdentifier) or node.name not in names:
                continue
            if id(node) in decl_ids:
                continue
            parent = node.parent
            if reference_role(node) is not Role.READ:
                continue
            if isinstance(parent, JsMemberExpression) and parent.object is node and parent.computed:
                continue
            binding = model.resolve(node)
            if binding is None or (entry := constants.get(binding)) is None:
                continue
            value = _constant_node(entry.value, model)
            if value is None:
                continue
            if not reaching.value_preserved(binding, entry.value, node):
                continue
            if _hides_a_throw_under_typeof(node, entry.value, model):
                continue
            substitutions.append(_Substitution(node, value, binding))

        substitutions.extend(self._decide_const_across_functions(scope, constants, decl_ids, cache))

        return substitutions

    def _decide_stored_again(
        self,
        scope: Node,
        stored_again: dict[Binding, JsVariableDeclarator],
        cache: ModelCache,
    ) -> list[_Substitution]:
        """
        Decide the inlines of one round into the reads of bindings stored again: each read takes
        the value of the one store that reaches it
        (`refinery.lib.scripts.js.analysis.reaching.ReachingModel.reaching_store`), where that
        store is a declarator with a value or a plain `=`, the value is a constant, and it reaches
        the read unchanged
        (`refinery.lib.scripts.js.analysis.reaching.ReachingModel.value_preserved`). A read any
        other store reaches, a compound one, an update or the head of a loop, stays. A string
        too long to paste folds only where its binding is read once, as a candidate's does.
        """
        if not stored_again:
            return []
        reaching = cache.reaching
        model = cache.model
        names = {binding.name for binding in stored_again}
        substitutions: list[_Substitution] = []
        for node in walk_scope(scope, include_root_body=True):
            if not isinstance(node, JsIdentifier) or node.name not in names:
                continue
            if not model.is_reference(node) or reference_role(node) is not Role.READ:
                continue
            parent = node.parent
            if isinstance(parent, JsMemberExpression) and parent.object is node and parent.computed:
                continue
            binding = model.resolve(node)
            if binding is None or binding not in stored_again:
                continue
            site = reaching.reaching_store(binding, node)
            if site is None or (stored := stored_value(site)) is None:
                continue
            value = _constant_node(stored, model)
            if value is None:
                continue
            if self._too_long_to_repeat(binding, stored, model):
                continue
            if not reaching.value_preserved(binding, stored, node):
                continue
            if _hides_a_throw_under_typeof(node, stored, model):
                continue
            substitutions.append(_Substitution(node, value, binding, stored_again[binding]))
        return substitutions

    def _too_long_to_repeat(self, binding: Binding, value: Node, model: SemanticModel) -> bool:
        """
        Whether *value* is a string longer than `max_inline_length` that the name *binding* is read
        more than once for: pasting it at every read would grow the file by every copy, so it folds
        only where the binding is read once.
        """
        return (
            isinstance(value, JsStringLiteral)
            and value.value is not None
            and len(value.value) > self.max_inline_length
            and len(model.reads_of(binding)) + len(model.dynamic_references(binding)) > 1
        )

    @staticmethod
    def _index_array_immutable(obj: JsIdentifier, effects: EffectModel) -> bool:
        """
        Whether the array binding referenced by *obj* is an immutable, non-escaping container, so that
        `obj[idx]` may be inlined to its literal element. Resolved through the binding (not the textual
        name), so shadowing is respected; the model memoizes the judgment for the model's lifetime. A
        name that does not resolve to a local binding (a free or global array) is treated as unsafe.
        The caller orders the direct-`eval` sites against the read it is folding — the
        `value_preserved` check the same arm makes — so a local array in a function holding a direct
        `eval` stays inlinable where the read is ordered before every eval site.
        """
        binding = effects.model.resolve(obj)
        if binding is None:
            return False
        return effects.binding_is_immutable_container(binding, direct_eval_ordered=True)

    @staticmethod
    def _index_access_element(
        member: JsMemberExpression,
        entry: _CandidateEntry,
        model: SemanticModel,
    ) -> Node | None:
        """
        The node an index access into a candidate's array of constants is replaced with
        (`_constant_node`), or `None` when the access names no in-bounds constant element.
        """
        prop = member.property
        if not isinstance(prop, JsNumericLiteral):
            return None
        idx = exact_integer(prop.value)
        if idx is None:
            return None
        value = entry.value
        if not isinstance(value, JsArrayExpression):
            return None
        if not (0 <= idx < len(value.elements)):
            return None
        return _constant_node(value.elements[idx], model)

    def _decide_const_across_functions(
        self,
        scope: Node,
        constants: dict[Binding, _CandidateEntry],
        decl_ids: set[int],
        cache: ModelCache,
    ) -> list[_Substitution]:
        """
        Decide the constant-valued inlines of one round that cross into nested function bodies, for
        the *constants* the same-function arm admitted. A
        `const`-qualified candidate, or an uninitialized `var` later assigned a single constant, is
        inlined into a function only when the value provably runs before every invocation of that
        function (`DominanceModel.runs_before_function`) — otherwise a call could read the value
        early: a stale read for the `var` form, a temporal-dead-zone throw for the `const` form. A
        `var`/`let` candidate that carries its own initializer is additionally restricted by
        `_reader_qualifies` to a reader that neither writes the binding nor runs an invocation the
        value does not precede — a named function invoked in scope, an anonymous IIFE, an arrow, or
        a function stored in a binding, each of whose invocation points is enumerable and ordered;
        an uncalled named function is refused, since its ordering answer is the vacuous one an
        empty set of reference points gives. The interprocedural runs-before check subsumes the
        earlier escape and statement-position heuristics: a function cannot be invoked before a
        reference to it has been evaluated, so it orders the value against every point the function
        is referenced — recursing up the call graph for a reference that lies inside another
        function, and ordering functions that call each other by the references from outside
        their cycle — and inlines only when the value dominates all of them, refusing whenever a
        reference cannot be ordered (its binding is reassigned or redeclared).

        A candidate a dynamic scope could rewrite is refused here
        (`binding_maybe_reassigned_dynamically`): this consumer's ordering runs the value before an
        *invocation*, and an invocation cannot be ordered against the site that rewrites the value
        — a name read once can be stored and invoked arbitrarily later, past the hazard — so the
        reads that fold on the located hazards are the same-function ones, which the reaching query
        answers at the use itself. A candidate code the model cannot read may rewrite
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.rewritable_by_code_it_cannot_read`),
        as a string handed to a timer may before the callback handed to another runs, is inlined
        only into a read the tampering oracle vouches for
        (`refinery.lib.scripts.js.analysis.cache.ModelCache.builtins_intact_at`): the sites of such
        code are tampering sites, and the oracle orders each against every invocation that may run
        the read.

        The reads are those the model lists of each constant, the code around each read as the
        model's question about them reads it
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_around_the_reads_of`): no
        walk goes below the scope, so a look decides here without reading the functions nested in
        its scope that read none of its constants. The run evaluating a read is found by the
        question of the control-flow model, which reads the graph of that run
        (`refinery.lib.scripts.js.analysis.cfg.JsControlFlowModel.run_of`): from a read in a
        static block, finding it climbs code of the function around the block.
        """
        effects = cache.effects
        dominance = cache.dominance
        runs = cache.control_flow
        model = effects.model

        called_funcs = _collect_called_functions(scope, effects)
        a_callee_is_unstated = _calls_a_function_of_this_file_by_an_unstated_name(scope, effects)

        crossing = {
            binding: entry for binding, entry in constants.items()
            if not (
                model.binding_maybe_reassigned_dynamically(binding)
                or model.receives_a_copy(binding)
                or (a_callee_is_unstated and effects.some_function_can_mutate(binding))
                or any(effects.function_can_mutate(func, binding) for func in called_funcs)
            )
        }
        if not crossing:
            return []
        const_like = {
            binding for binding, entry in crossing.items()
            if _is_const_qualified(entry.declarator)
            or entry.declarator.init is None
            or _is_intrinsic_alias_value(effects, entry.value)
        }

        outer = model.scope_of(scope)
        assert outer is not None
        owner = runs.run_of(scope)

        def run_admitted(run: Node, binding: Binding, entry: _CandidateEntry) -> bool:
            if binding in const_like:
                return dominance.runs_before_function(entry.value, run)
            return _reader_qualifies(entry.value, run, binding, effects, dominance)

        written: dict[Binding, tuple[bool, Node | None]] = {}

        def value_written(binding: Binding, entry: _CandidateEntry) -> tuple[bool, Node | None]:
            if (known := written.get(binding)) is None:
                alias = _is_intrinsic_alias_value(effects, entry.value)
                known = written[binding] = (alias, entry.value if alias else _constant_node(entry.value, model))
            return known

        substitutions: list[_Substitution] = []
        for binding, entry in crossing.items():
            reads: list[_CrossingRead] = []

            def read_around(
                node: Node,
                binding: Binding = binding,
                entry: _CandidateEntry = entry,
                reads: list[_CrossingRead] = reads,
            ) -> None:
                if not isinstance(node, JsIdentifier) or id(node) in decl_ids:
                    return
                parent = node.parent
                if isinstance(parent, JsMemberExpression) and parent.object is node and parent.computed:
                    member, element = parent, self._index_access_element(parent, entry, model)
                    if element is None:
                        return
                elif reference_role(node) is Role.READ and value_written(binding, entry)[1] is not None:
                    member, element = None, None
                else:
                    return
                run = runs.run_of(node)
                if run is owner or model.is_shadowed(node.name, node, outer):
                    return
                reads.append(_CrossingRead(node, member, element, run, _read_by_typeof(node)))

            model.reading_around_the_reads_of(binding, read_around)
            if not reads:
                continue
            intrinsic_alias, value = value_written(binding, entry)
            rewritable = model.rewritable_by_code_it_cannot_read(binding)
            for read in reads:
                if model.resolve(read.node) is not binding:
                    continue
                if rewritable and not cache.builtins_intact_at(read.node):
                    continue
                if read.member is not None:
                    if (
                        read.element is not None
                        and effects.binding_is_immutable_container(binding)
                        and run_admitted(read.run, binding, entry)
                    ):
                        substitutions.append(_Substitution(read.member, read.element, binding))
                    continue
                if value is None or not run_admitted(read.run, binding, entry):
                    continue
                if (
                    intrinsic_alias
                    and isinstance(entry.value, JsIdentifier)
                    and model.lookup(entry.value.name, model.scope_of(read.node)) is not None
                ):
                    continue
                if read.by_typeof and _a_name_whose_read_may_throw(entry.value, model):
                    continue
                substitutions.append(_Substitution(read.node, value, binding))
        return substitutions

    def _decide_expressions(
        self,
        scope: Node,
        candidates: dict[Binding, _CandidateEntry],
        mutated: set[str],
        decl_ids: set[int],
        cache: ModelCache,
    ) -> list[_Substitution]:
        """
        Decide the single-use, side-effect-free, non-literal expression inlines of one round.
        Relocating the initializer to its use is sound only when the value it computed still holds
        there — which means the candidate's own binding reaches the use unchanged *and* every
        variable the initializer reads holds, at the use, the value it held at the definition.
        `ReachingModel.value_preserved` decides each: the candidate binding for ordering and its
        own kills, then one query per resolved free variable. The `_is_primitive_and_pure` gate
        keeps the initializer free of calls, stores and reference identity, and a value converting
        what may be an object is substituted only where the substitution moves its evaluation
        rather than copies it (`_moving_each_conversion_once`). The `mutated` gate rejects a free
        variable written through a name no binding resolves (a global reassigned in scope), which
        the binding-keyed reaching query cannot see. A candidate whose initializer reads a bare name
        through a `with` body's dynamic scope needs no separate gate here: such an initializer is
        inside the `with` body, so the candidate's own binding is written in a dynamic scope and the
        reaching query orders that hazard against the relocated read. The one use is counted among
        the references of the scope walk that reach the binding, so a read of another binding of the
        name, a catch parameter's, is no use of it.
        """
        effects = cache.effects
        model = effects.model
        ref_counts = _references_in_scope(scope, candidates, decl_ids, model)

        to_inline: dict[Binding, _CandidateEntry] = {}
        for binding, entry in candidates.items():
            init = entry.value
            if _is_constant_value(init, model) or ref_counts.get(binding, 0) != 1:
                continue
            if not _is_primitive_and_pure(init):
                continue
            if collect_identifier_names(init) & mutated:
                continue
            to_inline[binding] = entry

        if not to_inline:
            return []

        reaching = cache.reaching
        names = {binding.name for binding in to_inline}

        substitutions: list[_Substitution] = []
        for node in walk_scope(scope, include_root_body=True):
            if not isinstance(node, JsIdentifier) or node.name not in names:
                continue
            if id(node) in decl_ids:
                continue
            if reference_role(node) is not Role.READ:
                continue
            binding = model.resolve(node)
            if binding is None or (entry := to_inline.get(binding)) is None:
                continue
            if not reaching.value_preserved(binding, entry.value, node):
                continue
            if not self._free_variables_preserved(entry.value, node, model, reaching):
                continue
            if _hides_a_throw_under_typeof(node, entry.value, model):
                continue
            substitutions.append(_Substitution(node, entry.value, binding))
        return _moving_each_conversion_once(substitutions, to_inline, effects)

    @staticmethod
    def _free_variables_preserved(
        value: Node, use: Node, model: SemanticModel, reaching: ReachingModel,
    ) -> bool:
        """
        Whether re-evaluating *value* at *use* yields the same result it had where *value* was
        defined. Each name *value* reads must resolve, from *use*'s scope, to the binding it read
        where it was defined — a name a block or function around *use* shadows would read a
        different binding there, so a global read at the definition becomes a local read once
        substituted — and, where that binding exists, must still hold the value it held
        (`ReachingModel.value_preserved`). A free name that stays free preserves its value by the
        caller's `mutated` gate, which sees the stores of the scope, unless a store in a
        dynamically scoped region anywhere may create it
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.names_a_dynamic_scope_may_create`):
        a call between the definition and *use* may run that store, and the refusal is made for the
        whole program, without ordering such calls against the two. This is the twin of
        `JsCallWrapperInliner._forwarded_callee_reaches`, which guards the same capture for a
        forwarded callee.
        """
        use_scope = model.scope_of(use)
        for ident in value.walk():
            if not isinstance(ident, JsIdentifier) or not model.is_reference(ident):
                continue
            binding = model.resolve(ident)
            if model.lookup(ident.name, use_scope) is not binding:
                return False
            if binding is None and ident.name in model.names_a_dynamic_scope_may_create():
                return False
            if binding is not None and not reaching.value_preserved(binding, value, use):
                return False
        return True

    def _decide_dead_declarators(
        self,
        candidates: dict[Binding, _CandidateEntry],
        substitutions: list[_Substitution],
        cache: ModelCache,
    ) -> tuple[list[_DeclaratorRemoval], list[Binding]]:
        """
        Decide which declarators of the round-inlined bindings are up for removal. No reference
        count is read here — one taken before the round's plans apply cannot see the reads another
        plan of the same round deletes — so every binding the round substitutes is proposed and the
        plan counts references at apply time. Only a declarator that holds the inlined value is
        proposed: where the value came from a store after a bare `var b;`, removing the declaration
        would leave that store writing a global, and a dead store goes with its declaration in
        `refinery.lib.scripts.js.deobfuscation.unused.JsUnusedCodeRemoval`. An exported binding
        keeps its declarator even with every local read inlined, because an importer still reads it
        across the module boundary; removing it would leave an `export` naming a binding the module
        no longer declares. A binding that code the model cannot read could name keeps its
        declarator for the same reason: every read this file spells may have folded, and the surface
        — a direct `eval`, a span of source the model never read, a `with` body — reads the binding
        through no reference the inlining counted, so removing the declaration would turn its value
        into a `ReferenceError`. So does a binding the model records code seeing without its name
        (`refinery.lib.scripts.js.analysis.model.Binding.seen_without_a_spelling`): a read through
        the global object or a listing of its names counts as no spelled reference either. An opaque
        global write is not such a surface: it stores a property and runs nothing, and the reads it
        could replace were ordered against it before they folded, so the property it may write is
        the same residual the fold already concedes.
        """
        model = cache.model
        removals: list[_DeclaratorRemoval] = []
        bindings: list[Binding] = []
        for binding in dict.fromkeys(sub.binding for sub in substitutions):
            entry = candidates.get(binding)
            if entry is None or not _declarator_may_go(binding, entry, model):
                continue
            removals.append(_DeclaratorRemoval(entry.declarator, binding.name))
            bindings.append(binding)
        return removals, bindings

    def _apply_plan(self, plan: _ScopePlan) -> None:
        for sub in plan.substitutions:
            if not is_attached(sub.target):
                continue
            if isinstance(sub.target, JsIdentifier):
                substituted = substitute_use_position(sub.target, sub.value, in_a_with_body=stands_in_a_with_body)
            else:
                substituted = _replace_in_parent(sub.target, sub.value)
            if not substituted:
                continue
            self.mark_changed()
            self._edits_applied += 1
            if sub.stored_again is not None:
                self._left_dead.setdefault(plan.unit, {})[sub.stored_again] = None
        if plan.declarator_removals:
            referenced = _still_referenced(plan)
            for position, removal in enumerate(plan.declarator_removals):
                if position in referenced:
                    continue
                if not is_attached(removal.declarator):
                    continue
                remove_declarator(removal.declarator)
                self.mark_changed()
                self._edits_applied += 1
