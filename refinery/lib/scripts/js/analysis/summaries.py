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

import typing

from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Collection, Mapping, NamedTuple

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.components import strongly_connected_components
from refinery.lib.scripts.js.analysis.changes import EffectFact, ModelChange, ScanChange
from refinery.lib.scripts.js.analysis.dominance import DominanceModel
from refinery.lib.scripts.js.analysis.evaluation import enclosing_run, evaluated_later, owns_a_run
from refinery.lib.scripts.js.analysis.intrinsics import IntrinsicWrites
from refinery.lib.scripts.js.analysis.judgments import _PURE, EffectJudgments, RunRecords, _WriteClass
from refinery.lib.scripts.js.analysis.model import (
    ANY_INSTALL,
    FUNCTION_NODES,
    Binding,
    BindingKind,
    GlobalInstalls,
    Role,
    SemanticModel,
    is_member_write_target,
    reference_role,
)
from refinery.lib.scripts.js.analysis.pieces import Piece, Region
from refinery.lib.scripts.js.analysis.reach import Holder, NoteIndex, Owner, reached
from refinery.lib.scripts.js.analysis.reads import ReadKind, ReadNotes, computing, settle_every_standing
from refinery.lib.scripts.js.analysis.records import RecordChange
from refinery.lib.scripts.js.analysis.writescan import ScanState
from refinery.lib.scripts.js.builtins import PURE_INTRINSIC_ROOTS
from refinery.lib.scripts.js.keys import KeyAssumptions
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
from refinery.lib.scripts.modelcache import ChangeSet

if TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.cache import ModelCache

__all__ = [
    'Contribution',
    'EffectPart',
    'EffectState',
    'EffectSummary',
    'INDEXED_KINDS',
    'KeptEffects',
    'Summaries',
    'UnitRuns',
    'build_kept_effects',
    'build_summaries',
    'effect_state',
    'global_installs',
    'intrinsics_pristine',
    'kept_effects_agree',
    'last_step',
    'part_of',
    'record_assumed_keys',
    'runs_of_unit',
    'update_kept_effects',
    'update_summaries',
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
    serving it: whether the program leaves the intrinsics alone (`intrinsics_pristine`), what it
    installs on the global object (`global_installs`), the runs it summarizes (*functions*, the
    script first), the summary of each by the identity of its node, and the runs other than the
    script whose call may write each binding (*writers*). It reads the semantic model and the write
    scan, and no record of a run and no answer to a question asked of the model. A state kept across
    edits (`KeptEffects`) holds the runs of what its summaries are put together from.
    """
    intrinsics_pristine: bool
    installs: GlobalInstalls
    functions: Collection[Node] = field(default_factory=list)
    summaries: dict[int, EffectSummary] = field(default_factory=dict)
    writers: dict[Binding, dict[Node, None]] = field(default_factory=dict)


class Contribution(NamedTuple):
    """
    What the code of one unit gives the summary of one run (*run*): the effects of the nodes of the
    unit that run evaluates (*effects*), before its last step, and the functions their calls reach
    (*callees*), in the order the calls stand.
    """
    run: Node
    effects: EffectSummary
    callees: tuple[Node, ...]


_Assumed = tuple[tuple[Node, 'frozenset[str] | None'], ...]


class EffectPart(NamedTuple):
    """
    What the code of one unit gives the summaries of the runs (`part_of`): what it gives the run
    evaluating its nodes, and where the unit owns a run, first what it gives the run around it
    (*given*); the notes of what computing it read outside the unit
    (`refinery.lib.scripts.js.analysis.reads.ReadNotes`), `None` where it read nothing; and what
    computing it assumed of a key it could not read (*assumed*), which the model records once the
    part is served (`record_assumed_keys`).
    """
    given: tuple[Contribution, ...]
    notes: ReadNotes | None
    assumed: _Assumed = ()


_FLAGS = ('writes_global', 'throws', 'calls_unknown', 'mutates_returned_local')

_SETS = ('captured_writes', 'written_bindings', 'dead_zone_reads')


def _count(counts: Counter, item: object, sign: int) -> bool:
    value = counts[item] + sign
    if value:
        counts[item] = value
    else:
        del counts[item]
    return value == 0 or value == sign


@dataclass(eq=False)
class _Input:
    """
    What the units give one run (`Contribution`), counted, so that the part of a unit computed again
    takes its old contribution out and puts its new one in: per flag of a summary the contributions
    setting it (*flags*), per set of bindings of a summary the contributions naming each binding
    (*bindings*), and per function the contributions whose calls reach it (*callees*).
    """
    flags: Counter[str] = field(default_factory=Counter)
    bindings: dict[str, Counter[Binding]] = field(default_factory=lambda: {name: Counter() for name in _SETS})
    callees: Counter[Node] = field(default_factory=Counter)

    def add(self, contribution: Contribution, sign: int) -> list[Node]:
        """
        Count *contribution* in, with *sign* one, or out, with *sign* minus one, and return the
        functions that started or stopped being called.
        """
        effects = contribution.effects
        for name in _FLAGS:
            if getattr(effects, name):
                _count(self.flags, name, sign)
        for name in _SETS:
            counts = self.bindings[name]
            for binding in getattr(effects, name):
                _count(counts, binding, sign)
        return [callee for callee in contribution.callees if _count(self.callees, callee, sign)]

    def merged(self) -> EffectSummary:
        """
        The effects all contributions give the run together.
        """
        flags = self.flags
        bindings = self.bindings
        return EffectSummary(
            writes_global='writes_global' in flags,
            throws='throws' in flags,
            calls_unknown='calls_unknown' in flags,
            mutates_returned_local='mutates_returned_local' in flags,
            captured_writes=set(bindings['captured_writes']),
            written_bindings=set(bindings['written_bindings']),
            dead_zone_reads=set(bindings['dead_zone_reads']),
        )

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, _Input)
            and self.flags == other.flags
            and self.bindings == other.bindings
            and self.callees.keys() == other.callees.keys()
        )


@dataclass(eq=False)
class Summaries:
    """
    The summaries of the runs of a program and what they are put together from (`build_summaries`,
    `update_summaries`): the runs (*runs*, the script first), the part of every unit (*parts*), per
    run what its units give it, counted (*inputs*), per function the runs whose units call it
    (*callers*), the summary of each run (*summaries*), the notes of what the last step of each run
    read, where it read anything (*steps*), the index of the notes of the parts and the last steps
    (*index*), the runs whose code holds each unit, innermost first (*around*), and the answers
    about dead zones the last steps took (*dead_zones*), which an update asks again.
    """
    runs: dict[Node, None] = field(default_factory=dict)
    parts: dict[Node, EffectPart] = field(default_factory=dict)
    inputs: dict[Node, _Input] = field(default_factory=dict)
    callers: dict[Node, set[Node]] = field(default_factory=dict)
    summaries: dict[Node, EffectSummary] = field(default_factory=dict)
    steps: dict[Node, ReadNotes] = field(default_factory=dict)
    index: NoteIndex = field(default_factory=NoteIndex)
    around: dict[Node, tuple[Node, ...]] = field(default_factory=dict)
    dead_zones: dict[Binding, bool] = field(default_factory=dict)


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
    (`INDEXED_KINDS`), and with a record of its own of what it assumes of a key. Whether a binding
    only holds containers built in the run is asked once for the part.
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
    record = KeyAssumptions()
    with judgments.assuming(record), computing(judgments, unit, notes, INDEXED_KINDS):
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
    return EffectPart(tuple(given), notes if notes else None, record.items())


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


def intrinsics_pristine(model: SemanticModel) -> bool:
    """
    Whether the program leaves every trusted intrinsic untouched: it neither reassigns an intrinsic
    root nor writes a property on one
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.writes_a_trusted_root`), nor shadows one
    with a binding of its own, nor contains a reflection surface through which an intrinsic could
    be replaced at runtime, nor stores a property on the global object under a runtime key, which
    may replace an intrinsic the same way. Only then may a call to a registry intrinsic be trusted
    to behave as specified.
    """
    if model.has_reflection_surface() or model.has_opaque_global_write():
        return False
    if any(name in model.root_scope.bindings for name in PURE_INTRINSIC_ROOTS):
        return False
    return not model.writes_a_trusted_root()


def global_installs(model: SemanticModel) -> GlobalInstalls:
    """
    What the program installs that a read or a store of a global name may run. A property read on
    the global object is free of user getters where it is pristine: the program exposes no
    reflective surface through which an accessor could be installed at runtime, stores nothing on
    the global object under a runtime key, which may give the read property a new value or setter,
    writes no bare `__proto__` no declaration binds, which swaps the prototype of the global object,
    and its code installs none (`refinery.lib.scripts.js.analysis.model.SemanticModel.installs_in_code`).
    Only under this precondition may a read of a trusted global data property be treated as
    effect-free. An accessor installed under one key is found by a name of that key alone, so the
    keys of the installs are listed.
    """
    if model.has_reflection_surface() or model.has_opaque_global_write():
        return ANY_INSTALL
    proto = model.root_scope.bindings.get('__proto__')
    if proto is not None and proto.kind is BindingKind.IMPLICIT_GLOBAL and proto.writes:
        return ANY_INSTALL
    return model.installs_in_code()


_UNKNOWN = EffectSummary(calls_unknown=True)


def _runs_around(unit: Node, runs: Mapping[Node, None]) -> tuple[Node, ...]:
    """
    The runs among *runs* whose code holds *unit*, innermost first.
    """
    chain: list[Node] = []
    cursor = unit.parent
    while cursor is not None:
        if cursor in runs:
            chain.append(cursor)
        cursor = cursor.parent
    return tuple(chain)


def _give(composed: Summaries, contributions: tuple[Contribution, ...], sign: int) -> set[Node]:
    """
    Count *contributions* into the input of the runs they give to, with *sign* one, or out of it,
    with *sign* minus one, keep the callers of every function they call, and return those runs. A
    run an update forgot took its input with it, so what a part kept elsewhere gave it is not
    counted out of it; an update takes the parts of every dropped unit out before it forgets a
    dropped run.
    """
    touched: set[Node] = set()
    for contribution in contributions:
        run = contribution.run
        held = composed.inputs.get(run)
        if held is None:
            if run not in composed.runs:
                if sign > 0:
                    raise RuntimeError('a contribution is given to a function that is no run')
                continue
            if sign < 0:
                raise RuntimeError('a contribution is taken out of a run that holds none')
            held = composed.inputs[run] = _Input()
        for callee in held.add(contribution, sign):
            if sign > 0:
                composed.callers.setdefault(callee, set()).add(run)
            elif (callers := composed.callers.get(callee)) is not None:
                callers.discard(run)
                if not callers:
                    del composed.callers[callee]
        touched.add(run)
    return touched


def _take_part(composed: Summaries, model: SemanticModel, unit: Node, part: EffectPart) -> set[Node]:
    """
    Hold *part* as the part of *unit* in *composed*, with its notes in the index, and return the
    runs whose input it changed.
    """
    settle_every_standing(part.notes, model.unit_of)
    touched: set[Node] = set()
    old = composed.parts.get(unit)
    if old is not None:
        composed.index.drop((Holder.PART, unit), old.notes)
    if old is None or old.given != part.given:
        if old is not None:
            touched |= _give(composed, old.given, -1)
        touched |= _give(composed, part.given, 1)
    composed.parts[unit] = part
    composed.index.take((Holder.PART, unit), part.notes)
    return touched


def _drop_part(composed: Summaries, unit: Node) -> set[Node]:
    """
    Forget the part of *unit*, and return the runs it gave something to.
    """
    part = composed.parts.pop(unit, None)
    if part is None:
        return set()
    composed.index.drop((Holder.PART, unit), part.notes)
    return _give(composed, part.given, -1)


def _drop_run(composed: Summaries, run: Node) -> set[Node]:
    """
    Forget the run *run*, and return the runs whose units call it, which now call a function that
    is no run of the program.
    """
    del composed.runs[run]
    composed.summaries.pop(run, None)
    composed.index.drop((Holder.LAST_STEP, run), composed.steps.pop(run, None))
    held = composed.inputs.pop(run, None)
    for callee in () if held is None else held.callees:
        if (callers := composed.callers.get(callee)) is not None:
            callers.discard(run)
            if not callers:
                del composed.callers[callee]
    return set(composed.callers.get(run, ()))


def _callees(composed: Summaries, run: Node) -> Collection[Node]:
    held = composed.inputs.get(run)
    return () if held is None else held.callees.keys()


def _step(judgments: EffectJudgments, composed: Summaries, run: Node) -> EffectSummary:
    """
    The summary of *run* from what its units give it and the summaries of its callees as they stand
    (`last_step`), whose notes replace the ones of the step before.
    """
    held = composed.inputs.get(run)
    merged = EffectSummary() if held is None else held.merged()
    for callee in _callees(composed, run):
        merged.absorb(composed.summaries.get(callee, _UNKNOWN) if callee in composed.runs else _UNKNOWN)
    summary, notes = last_step(judgments, run, merged)
    composed.index.drop((Holder.LAST_STEP, run), composed.steps.pop(run, None))
    if notes is not None:
        settle_every_standing(notes, judgments.model.unit_of)
        composed.steps[run] = notes
        composed.index.take((Holder.LAST_STEP, run), notes)
        for binding, kinds in notes.flattened().bindings.items():
            if ReadKind.VERSION in kinds:
                composed.dead_zones[binding] = judgments._binding_reads_past_dead_zone(binding)
    return summary


def _compute(judgments: EffectJudgments, composed: Summaries, visit: list[Node], marked: set[Node]) -> set[Node]:
    """
    Visit the runs *visit* by cycles of calls, callees first, and compute the summaries of a cycle
    again where it holds a run of *marked* or calls a run whose summary this visit changed. A cycle
    starts from empty summaries and computes its runs in turn until none changes. The runs whose
    summary changed are returned.
    """
    visiting = set(visit)
    changed: set[Node] = set()

    def inside(run: Node) -> list[Node]:
        return [callee for callee in _callees(composed, run) if callee in visiting]

    for component in strongly_connected_components(visit, inside):
        if not any(run in marked for run in component) and not any(
            callee in changed for run in component for callee in _callees(composed, run)
        ):
            continue
        before = {run: composed.summaries.get(run) for run in component}
        if len(component) == 1 and component[0] not in inside(component[0]):
            composed.summaries[component[0]] = _step(judgments, composed, component[0])
        else:
            for run in component:
                composed.summaries[run] = EffectSummary()
            moving = True
            while moving:
                moving = False
                for run in component:
                    summary = _step(judgments, composed, run)
                    if summary != composed.summaries[run]:
                        composed.summaries[run] = summary
                        moving = True
        changed.update(run for run in component if composed.summaries[run] != before[run])
    return changed


def build_summaries(judgments: EffectJudgments) -> Summaries:
    """
    The summaries of the runs of the model of *judgments*, from scratch: the part of every unit
    (`part_of`), and then the summary of every run from the effects its units give it and the
    summaries of the runs their calls reach, a cycle of calls at a time, callees first. A cycle
    starts from empty summaries and computes its runs in turn until none changes; a callee that is
    no run of the program may do anything. What the parts assume of a key is held by each part.
    """
    model = judgments.model
    root = model.root
    composed = Summaries()
    composed.runs[root] = None
    for unit in model.pieces:
        if unit is not root and owns_a_run(unit):
            composed.runs[unit] = None
    for unit, piece in model.pieces.items():
        _take_part(composed, model, unit, part_of(judgments, piece, runs_of_unit(root, unit)))
        composed.around[unit] = _runs_around(unit, composed.runs)
    _compute(judgments, composed, list(composed.runs), set(composed.runs))
    return composed


class SummaryChange(NamedTuple):
    """
    What one update of the summaries changed (`update_summaries`): the runs whose summary changed
    (*runs*), the runs it dropped (*dropped*), and the units whose part it computed again (*parts*).
    """
    runs: set[Node]
    dropped: list[Node]
    parts: list[Node]


def update_summaries(
    judgments: EffectJudgments,
    composed: Summaries,
    report: ModelChange,
    layer: RecordChange,
    facts: set[EffectFact],
    names: frozenset[str],
) -> SummaryChange:
    """
    Make *composed* the summaries of the model of *judgments* as it now stands, from the report
    *report* of the updates of the model and the report *layer* of the updates of the records of its
    bindings since the summaries were put together, the facts of the effect model that changed since
    then (*facts*), and the global names the write scan finds written otherwise (*names*). The part
    of a unit is computed again where the rules of the shared index of notes reach it
    (`refinery.lib.scripts.js.analysis.reach.reached`); the part of a dropped unit is forgotten. The
    last step of a run is due where those rules reach its notes, where a dead-zone answer it took
    differs when asked again, and where a unit below it is new, was dropped, or stands under other
    runs than before; the script owns nothing and is never due for that. The runs whose input
    changed, the new runs, the runs whose last step is due, and every run that calls one of them,
    directly or not, are visited by cycles of calls, callees first; a cycle is computed again where
    it holds one of the first three or calls a run whose summary changed (`_compute`).
    """
    model = judgments.model
    root = model.root
    marked: set[Node] = set()
    moved: set[Node] = set()
    dropped: list[Node] = []
    for unit in report.dropped_units:
        marked |= _drop_part(composed, unit)
        moved.update(composed.around.pop(unit, ()))
    for unit in report.dropped_units:
        if unit in composed.runs:
            marked |= _drop_run(composed, unit)
            dropped.append(unit)
    for unit in report.new_units:
        if unit is not root and owns_a_run(unit) and unit in model.pieces:
            composed.runs[unit] = None
            marked.add(unit)
    gone = set(report.dropped_bindings)
    for binding, answer in list(composed.dead_zones.items()):
        holders = composed.index.bindings.get(binding, {}).get(ReadKind.VERSION)
        if binding in gone or not holders:
            del composed.dead_zones[binding]
            continue
        if judgments._binding_reads_past_dead_zone(binding) != answer:
            composed.dead_zones[binding] = not answer
            marked.update(node for holder, node in composed.index.owners_of(holders) if holder is Holder.LAST_STEP)
    due: list[Node] = []
    for holder, node in reached(composed.index, model, report, layer, INDEXED_KINDS, facts, names):
        if holder is Holder.PART:
            if node in model.pieces:
                due.append(node)
        elif node in composed.runs:
            marked.add(node)
    for unit in due:
        marked |= _take_part(composed, model, unit, part_of(judgments, model.pieces[unit], runs_of_unit(root, unit)))
    for unit in (*report.rebuilt_units, *report.relooked_units, *report.new_units):
        if unit not in model.pieces:
            continue
        now = _runs_around(unit, composed.runs)
        before = composed.around.get(unit)
        if before != now:
            moved.update(before or ())
            moved.update(now)
            composed.around[unit] = now
    moved.discard(root)
    marked |= moved
    marked &= composed.runs.keys()
    visit: dict[Node, None] = {}
    pending = list(marked)
    while pending:
        run = pending.pop()
        if run in visit or run not in composed.runs:
            continue
        visit[run] = None
        pending.extend(composed.callers.get(run, ()))
    changed = _compute(judgments, composed, list(visit), marked)
    return SummaryChange(changed, dropped, due)


def _writers(composed: Summaries) -> dict[Binding, dict[Node, None]]:
    writers: dict[Binding, dict[Node, None]] = {}
    root = next(iter(composed.runs))
    for run, summary in composed.summaries.items():
        if run is root:
            continue
        for binding in summary.written_bindings:
            writers.setdefault(binding, {})[run] = None
    return writers


def effect_state(pristine: bool, installs: GlobalInstalls, composed: Summaries) -> EffectState:
    """
    What an effect model reads of the summaries *composed* (`EffectState`), for a program that
    leaves the intrinsics alone where *pristine* holds and installs *installs*.
    """
    summaries = {id(run): summary for run, summary in composed.summaries.items()}
    return EffectState(pristine, installs, composed.runs, summaries, _writers(composed))


def _publish(state: EffectState, composed: Summaries, change: SummaryChange) -> None:
    """
    Carry the runs *change* dropped and the summaries it changed over to *state*, and the writers
    of each binding with them.
    """
    root = next(iter(composed.runs))
    for run in change.dropped:
        old = state.summaries.pop(id(run), None)
        if old is not None:
            _unwrite(state, run, old)
    for run in change.runs:
        old = state.summaries.get(id(run))
        new = composed.summaries[run]
        state.summaries[id(run)] = new
        if run is root:
            continue
        if old is not None:
            _unwrite(state, run, old)
        for binding in new.written_bindings:
            state.writers.setdefault(binding, {})[run] = None


def _unwrite(state: EffectState, run: Node, summary: EffectSummary) -> None:
    for binding in summary.written_bindings:
        writers = state.writers.get(binding)
        if writers is not None:
            writers.pop(run, None)
            if not writers:
                del state.writers[binding]


@dataclass(eq=False)
class KeptEffects:
    """
    The effect model kept across edits for the write scan *scan*, the base it is bound to, as of the
    reports of the semantic model (*model_report*), of the records (*records_report*) and of the
    scan (*scan_report*) it stands at: what its summaries are put together from (*composed*), what
    a served effect model reads (*state*), and whether the model records what every part assumed of
    a key (*recorded*): from the first time the state is served, and for each part an update
    computes again.
    """
    scan: ScanState
    model_report: ModelChange
    records_report: RecordChange
    scan_report: ScanChange
    composed: Summaries
    state: EffectState
    recorded: bool


def _judgments(model: SemanticModel, writes: IntrinsicWrites, dominance: DominanceModel | None, state: EffectState) -> EffectJudgments:
    return EffectJudgments(model, dominance, writes, RunRecords(), state.intrinsics_pristine, state.installs)


def build_kept_effects(scan: ScanState, writes: IntrinsicWrites, dominance: DominanceModel | None) -> KeptEffects:
    """
    The effect model of the program of the write scan *scan*, served as *writes*, built from scratch
    with the ordering model *dominance*. What its parts assume of a key is recorded in the model only
    once it is served (`record_assumed_keys`): a state built to be compared with a kept one leaves the
    model as it was.
    """
    records = scan.records
    model = records.model
    state = EffectState(intrinsics_pristine(model), global_installs(model))
    composed = build_summaries(_judgments(model, writes, dominance, state))
    state = effect_state(state.intrinsics_pristine, state.installs, composed)
    return KeptEffects(scan, model.change, records.change, scan.change, composed, state, False)


def update_kept_effects(kept: KeptEffects, changes: ChangeSet) -> KeptEffects:
    """
    Make *kept* the effect model of its program as it now stands, from the reports of the updates of
    the semantic model, the records and the write scan since the ones it stands at, reading the scan
    and the ordering model through the cache serving the update (*changes*). The three facts of the
    effect model are read anew, a fixed number of lookups, and the ones that changed are reported to
    the summaries (`update_summaries`).
    """
    models = typing.cast('ModelCache', changes.models)
    records = kept.scan.records
    model = records.model
    state = kept.state
    pristine = intrinsics_pristine(model)
    installs = global_installs(model)
    facts: set[EffectFact] = set()
    if pristine != state.intrinsics_pristine:
        facts.add(EffectFact.INTRINSICS_PRISTINE)
    if installs.pristine != state.installs.pristine:
        facts.add(EffectFact.GLOBAL_PRISTINE)
    if installs != state.installs:
        facts.add(EffectFact.INSTALL_KEYS)
    state.intrinsics_pristine = pristine
    state.installs = installs
    judgments = _judgments(model, models.intrinsic_writes, models.dominance, state)
    change = update_summaries(
        judgments,
        kept.composed,
        kept.model_report.since(),
        kept.records_report.since(),
        facts,
        kept.scan_report.since().names,
    )
    _publish(state, kept.composed, change)
    if kept.recorded:
        for unit in change.parts:
            model.assumed_keys.take(kept.composed.parts[unit].assumed)
    kept.model_report = model.change
    kept.records_report = records.change
    kept.scan_report = kept.scan.change
    return kept


def record_assumed_keys(kept: KeptEffects) -> None:
    """
    Have the model record what every part of *kept* assumed of a key, the first time the state is
    served (`KeptEffects.recorded`).
    """
    if kept.recorded:
        return
    record = kept.scan.records.model.assumed_keys
    for part in kept.composed.parts.values():
        record.take(part.assumed)
    kept.recorded = True


def _index_owned(index: NoteIndex) -> dict[tuple[str, object], dict[object, frozenset[ReadKind]]]:
    """
    What the index holds, each holder taken to the results it stands for, so that two indexes built
    over the same notes compare equal however their answers kept for many are held.
    """
    owned: dict[tuple[str, object], dict[object, frozenset[ReadKind]]] = {}

    def add(where: tuple[str, object], holder: Owner | int, kinds: frozenset[ReadKind]) -> None:
        entry = owned.setdefault(where, {})
        for owner in index.owners_of([holder]):
            entry[owner] = entry.get(owner, frozenset()) | kinds

    for binding, held in index.bindings.items():
        for kind, holders in held.items():
            for holder in holders:
                add(('binding', binding), holder, frozenset({kind}))
    for category, held in (('body', index.bodies), ('unit', index.units), ('name', index.names), ('fact', index.facts)):
        for key, holders in held.items():
            for holder in holders:
                add((category, key), holder, frozenset())
    for holder in index.whole:
        add(('whole', None), holder, frozenset())
    return owned


def _covered(notes: ReadNotes | None) -> tuple:
    """
    What *notes* and every note they took cover: a unit looked at, and a binding whose scope lies,
    at or below a function whose body was walked is covered by that walk, so two notes of the same
    reads are alike whether an answer kept for many hid such a read or not.
    """
    flat = (notes or ReadNotes()).flattened()
    bodies = flat.bodies

    def below(node: Node | None) -> bool:
        while node is not None:
            if node in bodies:
                return True
            node = node.parent
        return False

    bindings = {binding: kinds for binding, kinds in flat.bindings.items() if not below(binding.scope.node)}
    units = frozenset(unit for unit in flat.units if not below(unit))
    return bindings, frozenset(bodies), units, frozenset(flat.standing), frozenset(flat.names), frozenset(flat.facts), flat.whole


def _index_of(composed: Summaries) -> NoteIndex:
    index = NoteIndex()
    for unit, part in composed.parts.items():
        index.take((Holder.PART, unit), part.notes)
    for run, notes in composed.steps.items():
        index.take((Holder.LAST_STEP, run), notes)
    return index


def kept_effects_agree(kept: KeptEffects, fresh: KeptEffects) -> bool:
    """
    Whether *kept*, an effect model updated in place, holds what *fresh*, built from scratch over the
    same scan, holds: the same runs, the same parts with notes that cover the same reads
    (`_covered`), the same counted input and callers of every run, the same summaries, last steps whose
    notes cover the same reads, the same runs around every unit, the dead-zone answers the fresh
    steps took, and the same state served; and whether the index of the notes of *kept* is the one
    its notes make. Where *kept* was served, the model records every key assumption of the fresh
    parts: *fresh* recorded none in the model (`build_kept_effects`), so none hides one the model
    lost.
    """
    mine, other = kept.composed, fresh.composed
    if mine.runs.keys() != other.runs.keys():
        return False
    if mine.parts.keys() != other.parts.keys():
        return False
    record = kept.scan.records.model.assumed_keys
    for unit, part in mine.parts.items():
        theirs = other.parts[unit]
        if part.given != theirs.given or _covered(part.notes) != _covered(theirs.notes):
            return False
        if kept.recorded and not record.holds(theirs.assumed):
            return False
    if {run: held for run, held in mine.inputs.items() if held.callees or held.flags or any(held.bindings.values())} != {
        run: held for run, held in other.inputs.items() if held.callees or held.flags or any(held.bindings.values())
    }:
        return False
    if mine.callers != other.callers or mine.summaries != other.summaries or mine.around != other.around:
        return False
    if mine.steps.keys() != other.steps.keys():
        return False
    if any(_covered(notes) != _covered(other.steps[run]) for run, notes in mine.steps.items()):
        return False
    if any(mine.dead_zones.get(binding) != answer for binding, answer in other.dead_zones.items()):
        return False
    if _index_owned(mine.index) != _index_owned(_index_of(mine)):
        return False
    a, b = kept.state, fresh.state
    return (
        a.intrinsics_pristine == b.intrinsics_pristine
        and a.installs == b.installs
        and a.summaries == b.summaries
        and a.writers == b.writers
    )
