"""
The effect summaries of the runs of a JavaScript program
(`refinery.lib.scripts.js.analysis.effects.EffectSummary`), put together from what the code of each
unit of the semantic model gives them (`EffectPart`, `part_of`) and from the summaries of the
functions their calls reach, per cycle of calls, callees first (`build_summaries`). A run is the
script or a part of the program evaluated at a time of its own
(`refinery.lib.scripts.js.analysis.evaluation.owns_a_run`); the nodes it evaluates are those of the
units it evaluates, and of a unit that owns a run, the few nodes the run around it evaluates: its
name and the keys computed with it. The summary of a run is its last step (`last_step`) over the
effects of its units and of the summaries of its callees. Parts and last steps are computed with
notes of what they read outside their unit
(`refinery.lib.scripts.js.analysis.reads.computing`), with the judgments of the effect model that
read no summary (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments`). A part leaves out
of its notes what the model's index of the bindings each unit references finds
(`INDEXED_KINDS`); a last step leaves out nothing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import NamedTuple

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.components import strongly_connected_components
from refinery.lib.scripts.js.analysis.evaluation import enclosing_run, evaluated_later, owns_a_run
from refinery.lib.scripts.js.analysis.judgments import _PURE, EffectJudgments, _WriteClass
from refinery.lib.scripts.js.analysis.model import (
    FUNCTION_NODES,
    Binding,
    BindingKind,
    GlobalInstalls,
    Role,
    is_member_write_target,
    reference_role,
)
from refinery.lib.scripts.js.analysis.pieces import Piece, Region
from refinery.lib.scripts.js.analysis.reads import ReadKind, ReadNotes, computing
from refinery.lib.scripts.js.model import (
    JsCallExpression,
    JsIdentifier,
    JsImportExpression,
    JsMemberExpression,
    JsNewExpression,
    JsTaggedTemplateExpression,
    JsThrowStatement,
    is_generator_function,
    wraps_return,
)

__all__ = [
    'Contribution',
    'EffectPart',
    'EffectState',
    'EffectSummary',
    'INDEXED_KINDS',
    'Summaries',
    'UnitRuns',
    'build_summaries',
    'last_step',
    'part_of',
    'runs_of_unit',
]

INDEXED_KINDS = frozenset({ReadKind.RESOLUTION})
"""
The kinds of read of a binding the code of a unit references that the part of the unit leaves out
of its notes (`part_of`): the index the model keeps of the bindings each unit references finds the
parts that read them (`refinery.lib.scripts.js.analysis.reach.reached`).
"""


@dataclass
class EffectSummary:
    """
    The observable effects one call of a function may have, each field a conservative over-estimate.
    `writes_global` covers assignment to a global or to a property of an object reached through one;
    `captured_writes` names each binding owned by an enclosing function that a call may assign, a
    closure mutation visible after the call returns, and `writes_captured` says whether there is
    one; `throws` covers a `throw`, an operation that may throw on a value the analysis cannot prove
    safe, or a read of a name that is not certain to denote a binding
    (`SemanticModel.read_may_throw`); `calls_unknown` covers invoking a callee that cannot be
    resolved and summarized. A summary with none of these set is `is_pure`. `mutates_returned_local` is
    held apart from those four: it records a write to a fresh local the function owns whose sole route to
    the caller is the value the call returns. Such a write is a real mutation baked into the returned
    value, so it blocks `is_pure` and `is_expression_replaceable`, but not
    `is_effect_free_when_discarded` — a call whose result is thrown away can never expose it — and not
    `is_literal_replaceable`, whose replacement is a fresh object at every site. `wraps_return` is separate:
    it does not bear on purity but records that a call to the function yields a wrapper (a promise from
    an `async` function, an iterator from a generator) rather than the value of its return expression,
    so the call cannot be replaced by that expression. `written_bindings` names, by identity, the outer
    bindings — captured locals and globals — a call may write where the write resolves to one, so a
    caller can ask which binding a call mutates rather than only whether it mutates some. A binding
    written but never read anywhere adds nothing, as no read can observe the change; likewise a
    coarse write with no resolvable binding (a dynamic-scope or `globalThis.x =` member write) sets
    `writes_global` but adds nothing here.

    A write the summarized function makes to a binding it owns itself is in neither
    `captured_writes` nor `written_bindings`. A write a callee makes to such a binding is left out
    of both as well where every function written inside the summarized one runs only within the
    run that made it (`EffectModel._keeps_its_closures`): it is then part of the run under way, and
    no caller sees it once the call returns.

    `dead_zone_reads` mirrors `written_bindings` for a read that throws only at some call sites: it
    names, by identity, the outer `let`/`const`/`class` bindings a call to this function may read
    (directly or through a transitive callee) before that binding is initialized, which is a
    `ReferenceError` the function raises iff the call lands in the binding's temporal dead zone.
    The flow-insensitive summary cannot collapse this to `throws` — that flag fires at *every*
    call, but this read throws only inside the dead zone and is safe after the declaration — so it
    is deferred per binding to the call site, which owns the ordering judgment. A binding the
    function itself owns is decided at the summary instead (see `last_step`): the call site cannot
    order it, since the read and its declaration both run inside the call, so the summary asks the
    dominance model whether every read of it runs past its declaration and a read that may land in
    the zone sets `throws`, the same ReferenceError the call would raise itself.

    Four properties read these flags, and they are not a scale from strict to permissive — each answers a
    different question about a *different rewrite*, so a consumer picks by naming the rewrite it is about to
    perform rather than by how many flags a property excludes:

    - `is_pure` — may the call be deleted outright, result and all? Nothing may be lost, so every flag blocks.
    - `is_effect_free_when_discarded` — may the call be deleted when its result is already unused? A mutation
      confined to the returned value is then unreachable, so only that flag is forgiven.
    - `is_literal_replaceable` — may the call become a literal denoting its value? Throwing and unknown reads
      are reproduced by actually evaluating it, and `mutates_returned_local` is forgiven because a literal is a
      fresh object at every site. A rewrite that yields something other than a literal may not use this.
    - `is_expression_replaceable` — may the call become one expression lifted out of its body, with the rest of
      the body discarded? Everything the literal case needs, plus a refusal of `mutates_returned_local`, since
      a lifted expression yields no fresh object.
    """
    writes_global: bool = False
    throws: bool = False
    calls_unknown: bool = False
    mutates_returned_local: bool = False
    wraps_return: bool = False
    captured_writes: set[Binding] = field(default_factory=set)
    written_bindings: set[Binding] = field(default_factory=set)
    dead_zone_reads: set[Binding] = field(default_factory=set)

    @property
    def writes_captured(self) -> bool:
        """
        Whether a call may assign a binding an enclosing function owns, which outlives the call.
        """
        return bool(self.captured_writes)

    @property
    def is_pure(self) -> bool:
        """
        Whether a call to the summarized function produces no observable effect, so it carries no
        consequence the program can detect (termination aside) whether or not its result is used. A
        mutation the function confines to its returned value (`mutates_returned_local`) disqualifies it
        here, since a caller that uses the result observes that mutation; `is_effect_free_when_discarded`
        is the companion test for a call whose result is thrown away, which tolerates it.

        A `dead_zone_reads` throw is NOT reflected here: it fires only inside a binding's dead
        zone, not at every call, so it cannot set `throws`. A consumer that EVALUATES the call (a
        value fold, a HOF fold) needs no extra guard — the dead-zone read manifests as the
        evaluation throwing, which aborts the rewrite exactly as reading the binding would. A
        consumer that DELETES the call without evaluating it (the dead-store and orphan sweeps, via
        `call_clearable`) must gate on the call-site establishment of every `dead_zone_reads`
        binding; reading `is_pure` alone would drop the throw. A binding the function itself owns
        is the exception the summary decides itself: its dead zone runs inside the call, so a read
        that may land in it sets `throws` and blocks every property alike.
        """
        return not (
            self.writes_global
            or self.writes_captured
            or self.throws
            or self.calls_unknown
            or self.mutates_returned_local
        )

    @property
    def is_effect_free_when_discarded(self) -> bool:
        """
        Whether a call to the summarized function, its result discarded, produces no observable effect.
        Identical to `is_pure` except it tolerates `mutates_returned_local`: a write to a fresh local the
        function owns is observable only through the value the call returns, so once that value is thrown
        away the write can never be seen and the call is free to drop. Every other way such a local — or a
        closure over it — reaches the caller is a distinct effect that independently sets a blocking flag
        (a store to a global, a store to an enclosing capture, a leak into an unknown callee, a throw), so
        excluding only `mutates_returned_local` here stays sound.

        As with `is_pure`, a `dead_zone_reads` throw is not reflected here — the read raises
        regardless of whether the result is used — so a consumer that deletes the call on the
        strength of this property must additionally gate on call-site establishment of every
        `dead_zone_reads` binding.
        """
        return not (self.writes_global or self.writes_captured or self.throws or self.calls_unknown)

    @property
    def is_literal_replaceable(self) -> bool:
        """
        Whether a call to the summarized function may be replaced by a *literal* denoting its computed return
        value. This holds when the call writes no state visible after it returns — neither a global nor a
        captured binding — and returns its value directly rather than wrapped: an `async` function's call is a
        promise and a generator's is an iterator, neither equal to the return expression, so `wraps_return`
        disqualifies it. Unlike `is_pure`, a call that may throw or read unknown state still qualifies: an
        evaluator that actually executes the call to a value reproduces those, and only a *write* would be
        silently lost.

        `mutates_returned_local` is tolerated, and the name of this property is what licenses that. Such a
        mutation is baked into a container the call returns, so the substituted value must be a distinct
        object per call — which a literal is, because `value_to_node` builds a new array or object literal at
        every site it fills. A replacement that is *not* a literal has no such guarantee and must not consult
        this property; see the family note on `EffectSummary`.
        """
        return not (
            self.writes_global
            or self.writes_captured
            or self.wraps_return
        )

    @property
    def is_expression_replaceable(self) -> bool:
        """
        Whether a call to the summarized function may be replaced by a single expression lifted out of its
        body, with everything else the body would have done discarded.

        Everything `is_literal_replaceable` requires is required here, for the same reasons: a write to a
        global or a capture would be lost, and a wrapped return is not the return expression. Throwing and
        unknown reads are tolerated identically — the lifted expression sits at the call site and still
        performs them, so they are reproduced rather than dropped, which is why the discard question is *not*
        the right one to ask even though statements are being discarded.

        What this additionally forbids is `mutates_returned_local`. The literal case tolerates it because
        `value_to_node` builds a new array or object at every site it fills, so the distinct container the
        mutation is baked into survives. A lifted expression is spliced from the body and names whatever the
        body named, guaranteeing nothing about identity, so a mutated container must not travel this way.
        """
        return self.is_literal_replaceable and not self.mutates_returned_local

    def absorb(self, other: EffectSummary):
        """
        Union *other*'s effects into this summary, used to fold a callee's effects into its caller.
        """
        self.writes_global = self.writes_global or other.writes_global
        self.captured_writes |= other.captured_writes
        self.throws = self.throws or other.throws
        self.calls_unknown = self.calls_unknown or other.calls_unknown
        self.mutates_returned_local = self.mutates_returned_local or other.mutates_returned_local
        self.written_bindings |= other.written_bindings
        self.dead_zone_reads |= other.dead_zone_reads


@dataclass(eq=False)
class EffectState:
    """
    What an effect model works out of its program, which is all of it that outlives the cache
    serving it: the runs it summarizes (*functions*, the script first and then every run in the
    order of the units of the semantic model), the summary of each by the identity of its node, the
    runs other than the script whose call may write each binding (*writers*), whether the program
    leaves the intrinsics alone (`_intrinsics_pristine`), and what it installs on the global object
    (`_global_installs`). It reads the semantic model and the write scan, and no record of a run and
    no answer to a question asked of the model.
    """
    intrinsics_pristine: bool
    installs: GlobalInstalls
    functions: list[Node] = field(default_factory=list)
    summaries: dict[int, EffectSummary] = field(default_factory=dict)
    writers: dict[Binding, list[Node]] = field(default_factory=dict)


class Contribution(NamedTuple):
    """
    What the code of one unit gives the summary of one run (*run*): the effects of the nodes of the
    unit that run evaluates (*effects*), before its last step, and the functions their calls reach
    (*callees*), in the order the calls stand.
    """
    run: Node
    effects: EffectSummary
    callees: tuple[Node, ...]


class EffectPart(NamedTuple):
    """
    What the code of one unit gives the summaries of the runs (`part_of`): what it gives the run
    evaluating its nodes, and where the unit owns a run, first what it gives the run around it
    (*given*); and the notes of what computing it read outside the unit
    (`refinery.lib.scripts.js.analysis.reads.ReadNotes`), `None` where it read nothing.
    """
    given: tuple[Contribution, ...]
    notes: ReadNotes | None


class Summaries(NamedTuple):
    """
    The summaries of the runs of a program put together from scratch (`build_summaries`): the runs
    (*runs*, the script first), the part of every unit (*parts*), the summary of each run by the
    identity of its node (*summaries*), and the notes of what the last step of each run read
    (*steps*), where it read anything.
    """
    runs: list[Node]
    parts: dict[Node, EffectPart]
    summaries: dict[int, EffectSummary]
    steps: dict[Node, ReadNotes]


class UnitRuns(NamedTuple):
    """
    The runs the nodes of a unit are evaluated by (`runs_of_unit`): *own*, the run of most of them,
    and *around*, where the unit owns a run, the run around it, which evaluates the unit itself
    and the children of it evaluated when it is made: the name of a function, the key of a field.
    """
    own: Node
    around: Node | None


def runs_of_unit(root: Node, unit: Node) -> UnitRuns:
    """
    The runs the nodes of *unit*, a unit of the semantic model of *root*, are evaluated by
    (`UnitRuns`). They are read off where the unit stands in the tree, not off its code.
    """
    if owns_a_run(unit):
        return UnitRuns(unit, enclosing_run(unit) or root)
    return UnitRuns(enclosing_run(unit) or root, None)


def part_of(judgments: EffectJudgments, piece: Piece, runs: UnitRuns) -> EffectPart:
    """
    What the code of the unit of *piece* gives the summaries of the runs (`EffectPart`), where
    *runs* are the runs its nodes are evaluated by (`runs_of_unit`), computed with notes of what it
    reads outside the unit, which leave out what a binding its code references is
    (`INDEXED_KINDS`). Whether a binding only holds containers built in the run is asked once for
    the part.
    """
    model = judgments.model
    unit = piece.unit
    own, around = runs
    outside: set[int] = set()
    if around is not None:
        outside.add(id(unit))
        for child in unit.children():
            if not evaluated_later(unit, child):
                outside.update(id(node) for node in child.walk())
    effects = EffectSummary()
    callees: dict[int, Node] = {}
    around_effects = EffectSummary()
    around_callees: dict[int, Node] = {}
    fresh: dict[Binding, bool] = {}
    around_fresh: dict[Binding, bool] = {}
    notes = ReadNotes()
    with computing(judgments, unit, notes, INDEXED_KINDS):
        for node in piece.walk:
            if isinstance(node, Region):
                continue
            if around is not None and id(node) in outside:
                _account_node(judgments, around_effects, around_callees, node, around, around_fresh)
            else:
                _account_node(judgments, effects, callees, node, own, fresh)
        if notes.bindings:
            notes.leave_out(model._bindings_referenced_in(unit), INDEXED_KINDS)
    given = [Contribution(own, effects, tuple(callees.values()))]
    if around is not None:
        given.insert(0, Contribution(around, around_effects, tuple(around_callees.values())))
    return EffectPart(tuple(given), notes if notes else None)


def _account_node(
    judgments: EffectJudgments,
    summary: EffectSummary,
    callees: dict[int, Node],
    node: Node,
    func: Node,
    fresh: dict[Binding, bool],
) -> None:
    """
    Account in *summary* and *callees* what evaluating *node* in the run of *func* may do.
    """
    model = judgments.model
    if isinstance(node, JsThrowStatement):
        summary.throws = True
    elif isinstance(node, JsIdentifier):
        if not summary.throws and model.read_may_throw(node):
            summary.throws = True
        lexical_read = model.lexical_binding_read(node)
        if lexical_read is not None:
            summary.dead_zone_reads.add(lexical_read)
        if reference_role(node) is not Role.READ:
            binding = model.resolve(node)
            if binding is None:
                summary.writes_global = True
            else:
                _account_binding_write(judgments, summary, binding, func)
        elif model.stores_elsewhere(node):
            binding = model.declarator_store_binding(node)
            if binding is None:
                summary.writes_global = True
            else:
                _account_binding_write(judgments, summary, binding, func)
    elif isinstance(node, JsMemberExpression):
        base = node.object
        if base is not None and not judgments._base_is_safe(base):
            summary.throws = True
        if is_member_write_target(node):
            write_class = judgments._member_write_class(node, func, fresh)
            if write_class is _WriteClass.OBSERVABLE:
                summary.writes_global = True
            elif write_class is _WriteClass.VIA_RESULT:
                summary.mutates_returned_local = True
        elif base is not None and not judgments._getter_free_read(node):
            summary.calls_unknown = True
    elif isinstance(node, (JsCallExpression, JsNewExpression, JsTaggedTemplateExpression)):
        callee = judgments._resolve_callee(node)
        if callee is _PURE:
            return
        if isinstance(callee, Node):
            callees.setdefault(id(callee), callee)
        else:
            summary.calls_unknown = True
    elif isinstance(node, JsImportExpression):
        summary.calls_unknown = True


def _account_binding_write(judgments: EffectJudgments, summary: EffectSummary, binding: Binding, func: Node) -> None:
    """
    Account a write of *binding* in the run of *func*: none where the run owns the binding, and
    otherwise a write of the binding where it is read at all, and a write of a global or of a
    captured binding where something may observe it.
    """
    if judgments._owns_binding(binding, func):
        return
    if binding.is_read:
        summary.written_bindings.add(binding)
    if judgments._write_unobservable(binding):
        return
    if binding.kind is BindingKind.IMPLICIT_GLOBAL or binding.scope is judgments.model.root_scope:
        summary.writes_global = True
    else:
        summary.captured_writes.add(binding)


def last_step(judgments: EffectJudgments, func: Node, merged: EffectSummary) -> tuple[EffectSummary, ReadNotes | None]:
    """
    The summary of the run of *func* from *merged*, the effects of its units and the summaries of
    its callees, with the notes of what the step read outside the run: a function that wraps its
    return says so; a read of a binding the run owns that may land in its dead zone throws, and the
    reads of the other bindings in their dead zones stay for the call site to judge; and the writes
    of bindings the run owns are left out where no function made in the run can be called outside
    it (`refinery.lib.scripts.js.analysis.judgments.EffectJudgments._keeps_its_closures`).
    """
    model = judgments.model
    summary = EffectSummary(
        writes_global=merged.writes_global,
        throws=merged.throws,
        calls_unknown=merged.calls_unknown,
        mutates_returned_local=merged.mutates_returned_local,
        captured_writes=set(merged.captured_writes),
        written_bindings=set(merged.written_bindings),
        dead_zone_reads=set(merged.dead_zone_reads),
    )
    notes = ReadNotes()
    with computing(judgments, None if func is model.root else func, notes):
        if isinstance(func, FUNCTION_NODES) and wraps_return(func):
            summary.wraps_return = True
        if func is not model.root and not (isinstance(func, FUNCTION_NODES) and is_generator_function(func)):
            for binding in summary.dead_zone_reads:
                if judgments._owns_binding(binding, func) and not judgments._binding_reads_past_dead_zone(binding):
                    summary.throws = True
            summary.dead_zone_reads = {
                binding for binding in summary.dead_zone_reads if not judgments._owns_binding(binding, func)
            }
        else:
            summary.dead_zone_reads = set()
        if func is not model.root:
            owned = {
                binding
                for binding in summary.captured_writes | summary.written_bindings
                if judgments._owns_binding(binding, func)
            }
            if owned and judgments._keeps_its_closures(func):
                summary.captured_writes = summary.captured_writes - owned
                summary.written_bindings = summary.written_bindings - owned
    return summary, notes if notes else None


def build_summaries(judgments: EffectJudgments) -> Summaries:
    """
    The summaries of the runs of the model of *judgments*, from scratch: the part of every unit
    (`part_of`), and then the summary of every run from the effects its units give it and the
    summaries of the runs their calls reach, a cycle of calls at a time, callees first. A cycle
    starts from empty summaries and computes its runs in turn until none changes; a callee that is
    no run of the program may do anything.
    """
    model = judgments.model
    root = model.root
    parts = {unit: part_of(judgments, piece, runs_of_unit(root, unit)) for unit, piece in model.pieces.items()}
    runs: list[Node] = [root, *(unit for unit in model.pieces if unit is not root and owns_a_run(unit))]
    merged: dict[int, EffectSummary] = {id(run): EffectSummary() for run in runs}
    callees: dict[int, dict[int, Node]] = {id(run): {} for run in runs}
    for part in parts.values():
        for contribution in part.given:
            merged[id(contribution.run)].absorb(contribution.effects)
            reached = callees[id(contribution.run)]
            for callee in contribution.callees:
                reached.setdefault(id(callee), callee)
    summaries: dict[int, EffectSummary] = {}
    steps: dict[Node, ReadNotes] = {}
    unknown = EffectSummary(calls_unknown=True)

    def inside(run: Node) -> list[Node]:
        return [callee for callee in callees[id(run)].values() if id(callee) in merged]

    def step(run: Node) -> EffectSummary:
        effects = EffectSummary()
        effects.absorb(merged[id(run)])
        for callee in callees[id(run)].values():
            effects.absorb(summaries.get(id(callee), unknown) if id(callee) in merged else unknown)
        summary, notes = last_step(judgments, run, effects)
        if notes is not None:
            steps[run] = notes
        else:
            steps.pop(run, None)
        return summary

    for component in strongly_connected_components(runs, inside):
        if len(component) == 1 and not any(callee is component[0] for callee in inside(component[0])):
            run = component[0]
            summaries[id(run)] = step(run)
            continue
        for run in component:
            summaries[id(run)] = EffectSummary()
        changed = True
        while changed:
            changed = False
            for run in component:
                summary = step(run)
                if summary != summaries[id(run)]:
                    summaries[id(run)] = summary
                    changed = True
    return Summaries(runs, parts, summaries, steps)
