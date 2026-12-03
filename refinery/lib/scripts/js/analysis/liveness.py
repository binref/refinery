"""
Flow-sensitive live-variable analysis for JavaScript, computed over the per-function control-flow
graphs and the resolved bindings of the `refinery.lib.scripts.js.analysis.model.SemanticModel`. For
each program point it answers which local bindings are *live* — may still be read before being
overwritten — and from that derives a *dead-store* query: a write whose value no execution can
observe.

This is the flow-sensitive layer of the analysis substrate. It sharpens the model's flow-insensitive
`refinery.lib.scripts.js.analysis.model.Binding.is_dead` (a binding never read anywhere) into
`is_dead_store` (this particular write is never read on any path). Where the model must keep a
binding that is written, then read, then written again, the liveness solution sees that the first
write is dead even though the binding is read elsewhere.

Soundness is the governing concern, because a later pass removes the stores this layer reports: the
analysis over-approximates liveness, so the reported dead stores are a *subset* of the truly dead ones.
Two rules secure that direction. Intra-statement evaluation order is not modelled, so every read is
treated as observing the value of any earlier write in the same statement, keeping such a write live. And
a write counts as killing a binding only when it is unconditional and the statement completes normally;
a conditional write, or one on a path that may throw before it runs (an exceptional edge out of a `try`),
does not mask an earlier live store. Only a function's own, uncaptured `var`/`let` bindings are analysed
— anything a closure or another scope might read is conservatively kept.

Beyond the locals, the dataflow tracks a script-scope `var`, or a name no declaration binds, every
read and store of which lies in the body of one function inside that function's graph
(`LivenessModel.pseudo_local_owner`), so that `refinery.lib.scripts.js.analysis.localization` can
ask where it is live there. The tracking is kept separate from `LivenessModel.is_dead_store`,
which retains its strict function-local candidacy, so widening the dataflow never widens what
counts as a removable dead store.

A cache keeps the solve of the graph of each function across edits (`LivenessState`,
`update_liveness`) until an edit reaches what solving it read: the graph, what it read of a binding,
or the names in the code of the function, which the model looks up again where a declaration around
them changes. A round of a pass after an edit then solves the graphs the edit reached, not every
graph of the program. The graphs of the script and of fields track no binding and are never solved.

The public surface — `LivenessModel.live_in`, `LivenessModel.live_out`,
`LivenessModel.live_around`, `LivenessModel.node_of`, `LivenessModel.is_dead_store`,
`LivenessModel.dead_stores`, `LivenessModel.is_dead_on_entry`, `LivenessModel.pseudo_local_owner`,
`build_liveness` — is keyed to AST node identity, matching the contract of the model and effect
layers.
"""
from __future__ import annotations

import typing
import weakref

from dataclasses import dataclass, field
from typing import Iterator, NamedTuple

from refinery.lib.scripts import Node, tree_version
from refinery.lib.scripts.analysis.liveness import solve_liveness
from refinery.lib.scripts.js.analysis.cfg import (
    CfgNode,
    ControlFlowGraph,
    JsControlFlowModel,
    build_control_flow_model,
    report_of,
)
from refinery.lib.scripts.js.analysis.changes import (
    FlowChange,
    ModelChange,
    RecordChange,
    ReportChain,
    Standing,
)
from refinery.lib.scripts.js.analysis.evaluation import (
    evaluated_later,
    evaluated_whenever_completed,
    owns_a_run,
)
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    BindingKind,
    Role,
    Scope,
    ScopeKind,
    SemanticModel,
    _governing_target,
    is_use_position,
    reference_role,
)
from refinery.lib.scripts.js.analysis.reach import Holder, NoteIndex, reached
from refinery.lib.scripts.js.analysis.reads import (
    NotedAnswers,
    ReadKind,
    ReadNotes,
    computing,
    read_path,
    settle_every_standing,
)
from refinery.lib.scripts.js.analysis.records import BindingRecords, build_records
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsAssignmentExpression,
    JsIdentifier,
    JsVariableDeclarator,
)
from refinery.lib.scripts.modelcache import ChangeSet

if typing.TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.cache import ModelCache

_CANDIDATE_KINDS = (BindingKind.VAR, BindingKind.LET)

_PSEUDO_LOCAL_KINDS = (BindingKind.VAR, BindingKind.IMPLICIT_GLOBAL)
"""
The kinds of a script-scope binding the dataflow tracks inside the one function using it: a `var`
the file declares at its top, and a name no declaration binds, which a store makes a global.
"""


class _Found(NamedTuple):
    """
    What solving one graph found of each binding it met, kept for the rest of that solve: whether
    it is a local of the function the graph sees every store of (*local*,
    `LivenessModel._trackable`), and whether the graph tracks it at all (*tracked*,
    `LivenessModel._analysable`). A binding referenced many times in a graph is judged once.
    """
    local: dict[Binding, bool]
    tracked: dict[Binding, bool]


_READS: frozenset[type[ReportChain]] = frozenset({ModelChange, RecordChange, FlowChange})
"""
The states whose reports a liveness kept across edits reads (`LivenessState.standing`): the
semantic model, the records of its bindings and the graphs.
"""


def tracks_bindings(owner: Node) -> bool:
    """
    Whether the graph of *owner* can track a binding, which only the graph of a function can: a
    local it tracks is one of the function whose body scope is a function's
    (`LivenessModel._trackable`), and the one function holding every reference of a script-scope
    name is a function (`LivenessModel.pseudo_local_owner`). The scope of the script and the scope
    a field runs in are no function's, so every live set of their graphs is empty.
    """
    return isinstance(owner, FUNCTION_NODES)


class Solve(NamedTuple):
    """
    The solve of the graph of one function: the graph solved, and the bindings live on entry to
    and on exit from each of its nodes, by the identity of the node.
    """
    graph: ControlFlowGraph
    live_in: dict[int, frozenset[Binding]]
    live_out: dict[int, frozenset[Binding]]


def _no_cache() -> ModelCache | None:
    return None


@dataclass(eq=False)
class LivenessState:
    """
    What liveness keeps across edits (`refinery.lib.scripts.modelcache.KeptSlot`): the solve of
    every graph solved so far, kept with the notes of what solving it read (*solved*); the notes,
    indexed by what they name (*index*); the owners of the graphs that track a binding
    (`tracks_bindings`) and are not solved yet (*due*); where the state stands in the reports of
    the semantic model, of the records and of the graphs (*standing*); and the cache that built the
    state or last brought it up to date, held weakly (*cache*), over whose models the reuse check
    solves a state built from scratch (`liveness_states_agree`).
    """
    due: set[Node]
    standing: Standing | None = None
    cache: typing.Callable[[], ModelCache | None] = _no_cache
    solved: NotedAnswers[Node, Solve] = field(default_factory=NotedAnswers)
    index: NoteIndex = field(default_factory=NoteIndex)

    def forget(self, owner: Node) -> None:
        """
        Forget the solve of the graph of *owner* and its notes, so that the graph is due again.
        """
        held = self.solved.kept(owner)
        if held is None:
            return
        self.solved.forget(owner)
        self.index.drop((Holder.PART, owner), held[1])
        self.due.add(owner)


class LivenessModel:
    """
    Flow-sensitive live-variable sets and dead-store verdicts for one script, built over a
    `refinery.lib.scripts.js.analysis.model.SemanticModel`. Query a control-flow node's live sets
    with `live_in` and `live_out`, find the node standing for an AST element with `node_of`, and ask
    whether a write is dead with `is_dead_store`. Build through `build_liveness`.

    The graph of a function is solved at the first question about it; the graphs of the script
    and of fields track no binding (`tracks_bindings`) and are never solved. Each solve is kept
    with the notes of what it read (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`): the
    graph, what each binding it tracks is, the one function holding every reference of each
    script-scope name it tracks, and the code of its function, whose names it resolves. A model
    held across edits has every function's graph solved before the first one (`solve_every_graph`).
    The solves are kept in *state*, which a cache keeps across edits (`update_liveness`); a model
    built without one starts from none. The model answers for the version of the tree the models it
    reads describe (*version*, by default the version the tree stands at): a solve asked once the
    tree moved past that version is refused, as the graph and the tree no longer agree.
    """

    def __init__(
        self,
        model: SemanticModel,
        control_flow: JsControlFlowModel | None = None,
        records: BindingRecords | None = None,
        version: int | None = None,
        state: LivenessState | None = None,
    ):
        self.model = model
        self._flow = control_flow if control_flow is not None else build_control_flow_model(model.root)
        self._records = records if records is not None else BindingRecords(build_records(model))
        self._version = tree_version(model.root) if version is None else version
        self._state = LivenessState(_functions(self._flow)) if state is None else state

    def solve_every_graph(self) -> None:
        """
        Solve the graph of every function not solved yet, as the tree stands at the version the
        models describe.
        """
        for owner in list(self._state.due):
            self._solving(owner)

    def live_in(self, node: CfgNode) -> frozenset[Binding]:
        """
        The bindings live on entry to *node* — those that may be read before being overwritten on some
        path that begins at *node*.
        """
        if (solve := self._solve_of(node.graph)) is None:
            return frozenset()
        return solve.live_in.get(id(node), frozenset())

    def live_out(self, node: CfgNode) -> frozenset[Binding]:
        """
        The bindings live on exit from *node* — those that may be read on some path that leaves it,
        including the path taken if *node* throws.
        """
        if (solve := self._solve_of(node.graph)) is None:
            return frozenset()
        return solve.live_out.get(id(node), frozenset())

    def _solve_of(self, graph: ControlFlowGraph) -> Solve | None:
        """
        The solve of *graph*, or `None` where it tracks no binding (`tracks_bindings`). The solve
        kept for its owner is refused where it is not of *graph*: an update that kept it missed
        the graph built again.
        """
        owner = graph.owner
        if not tracks_bindings(owner):
            return None
        solve = self._solving(owner)
        if solve.graph is not graph:
            raise RuntimeError('liveness kept the solve of another graph of the same function')
        return solve

    def _solving(self, owner: Node) -> Solve:
        """
        The solve of the graph of *owner*, a function, made at the first question about it; the
        notes of what solving it read are handed on at every question. The notes of a new solve
        are kept as a result kept across edits holds them
        (`refinery.lib.scripts.js.analysis.reads.settle_every_standing`) and indexed by what they
        name.
        """
        state = self._state
        new = owner not in state.solved
        solve = state.solved.answer(owner, lambda notes: self._computed(owner, notes))
        if new and (held := state.solved.kept(owner)) is not None:
            notes = held[1]
            settle_every_standing(notes, self.model.unit_of)
            state.index.take((Holder.PART, owner), notes)
            state.due.discard(owner)
        return solve

    def _computed(self, owner: Node, notes: ReadNotes) -> Solve:
        """
        Solve the graph of *owner* as the result of its unit, noting in *notes* what solving it
        reads: with the graph and what it reads of the bindings, the code of every unit the
        graph holds the code of (`_units_run_with`), whose names it resolves and which the model
        looks up again where a declaration around them changes. A solve asked once the tree moved
        past the version the models describe is refused before it reads anything.
        """
        if tree_version(self.model.root) != self._version:
            raise RuntimeError('liveness is asked to solve a graph after the tree moved past the version its models describe')
        with computing(self.model, owner, notes):
            for unit in self._units_run_with(owner):
                notes.looked_at(unit)
            return self._solve(owner)

    def _units_run_with(self, owner: Node) -> list[Node]:
        """
        The units of the semantic model whose code the run of the function *owner* evaluates: the
        function and every unit nested in it, at any depth, that owns no run of its own, such as
        a static block. The code around a unit that owns a run, such as the name of a function
        declared in it, is code of the unit it is nested in.
        """
        units = self.model.units
        found = [owner]
        pending = [owner]
        while pending:
            for unit in units.nested_in(pending.pop()):
                if not owns_a_run(unit):
                    found.append(unit)
                    pending.append(unit)
        return found

    @read_path(ReadKind.GRAPH, subject='owner')
    def _solve(self, owner: Node) -> Solve:
        graph = self._flow.graph_of(owner)
        if graph is None:
            raise LookupError('liveness is asked to solve the graph of a node that owns none')
        owner_scope = self.model.function_scope(owner)
        found = _Found({}, {})

        def node_sets(_graph: ControlFlowGraph, node: CfgNode) -> tuple[set[Binding], set[Binding]]:
            return self._node_sets(_graph, node, owner_scope, found)

        live_in, live_out = solve_liveness(graph, node_sets)
        return Solve(graph, live_in, live_out)

    def live_around(self, element: Node) -> frozenset[Binding] | None:
        """
        The bindings live on entry to or on exit from the control-flow node that evaluates
        *element*, climbing out of any expression it is nested in, or `None` when no graph places
        it. The graph does not order the parts of one node, so a binding live here may be read
        after *element* is evaluated.
        """
        located = self._flow.locate(element)
        if located is None:
            return None
        node = located[1]
        return self.live_in(node) | self.live_out(node)

    def node_of(self, element: Node) -> CfgNode | None:
        """
        The control-flow node standing for *element* in whichever function graph owns it, or `None` if
        *element* is not a node the graphs represent.
        """
        return self._flow.node_of(element)

    def is_dead_store(self, write: JsIdentifier) -> bool:
        """
        Whether the value written to a binding at *write* is never read on any execution. Only an
        unconditional store to an uncaptured function-local `var`/`let` qualifies; a read, a compound or
        conditional write, a captured or outer binding, or a store whose value may still be read all
        return `False`, the conservative verdict. The verdict concerns the stored *value* alone: a
        caller removing the store must still preserve any side effect of the expression producing it.

        No store is reported while a `with` or direct `eval` lexically inside the owning function could
        read the local by name without a reference the model sees. A reflective surface elsewhere in the
        program runs in the global scope and cannot reach a local, so it does not suppress the report.
        """
        located = self._flow.locate(write)
        if located is None:
            return False
        graph, node = located
        owner_scope = self.model.function_scope(graph.owner)
        binding, construct = self._store_target(write)
        if binding is None or construct is None:
            return False
        if not self._trackable(binding, owner_scope):
            return False
        if self.model.reflection_can_reach(binding):
            return False
        if binding in self.live_out(node):
            return False
        return self._unobserved_within(graph, node, write, binding, construct)

    def dead_stores(self) -> list[JsIdentifier]:
        """
        Every write identifier in the script whose stored value is dead, in source order.
        """
        result: list[JsIdentifier] = []
        for node in self.model.root.walk_in_order():
            if isinstance(node, JsIdentifier) and self._is_candidate_write(node):
                if self.is_dead_store(node):
                    result.append(node)
        return result

    def is_dead_on_entry(self, binding: Binding, function: Node) -> bool:
        """
        Whether *function* writes *binding* before reading it on every path, so no value carried into the
        call — from a previous invocation or from load — is ever observed. Answered from the liveness at
        the function's control-flow entry; a binding not tracked in *function* returns `False`.
        """
        graph = self._flow.graph_of(function)
        if graph is None:
            return False
        if not self._analysable(graph, binding, self.model.function_scope(graph.owner)):
            return False
        return binding not in self.live_in(graph.entry)

    def pseudo_local_owner(self, binding: Binding) -> Node | None:
        """
        The function whose graph tracks *binding*, a script-scope binding of `_PSEUDO_LOCAL_KINDS`,
        as one of its locals: the one function whose body holds every read of it and every site
        that stores into it (`refinery.lib.scripts.js.analysis.model.Binding.store_sites`), none at
        script scope, in the parameter list or in a function nested below it
        (`refinery.lib.scripts.js.analysis.records.BindingRecords.one_function_holding`). `None` for
        every other binding.
        """
        if not self._is_pseudo_local(binding):
            return None
        return self._records.one_function_holding(binding)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _is_pseudo_local(self, binding: Binding) -> bool:
        """
        Whether *binding* is a script-scope binding of `_PSEUDO_LOCAL_KINDS`.
        """
        return binding.scope is self.model.root_scope and binding.kind in _PSEUDO_LOCAL_KINDS

    def _node_sets(
        self, graph: ControlFlowGraph, node: CfgNode, owner_scope: Scope | None, found: _Found,
    ) -> tuple[set[Binding], set[Binding]]:
        use: set[Binding] = set()
        kill: set[Binding] = set()
        if node.element is None:
            return use, kill
        for ident in self._shallow_idents(graph, node.element):
            if self.model.binding_of(ident) is not None:
                target = self.model.declarator_store_binding(ident)
                if (
                    target is not None
                    and self._local_found(target, owner_scope, found)
                    and self._declarator_has_init(ident)
                ):
                    kill.add(target)
                continue
            if not is_use_position(ident):
                continue
            binding = self.model.resolve(ident)
            if binding is None or not self._tracked_found(graph, binding, owner_scope, found):
                continue
            role = reference_role(ident)
            if role is not Role.WRITE:
                use.add(binding)
            elif self._is_assignment_kill(ident, node.element):
                kill.add(binding)
        return use, kill

    def _local_found(self, binding: Binding, owner_scope: Scope | None, found: _Found) -> bool:
        """
        Whether *binding* is a local of the function *owner_scope* is the body scope of
        (`_trackable`), judged once in a solve (*found*).
        """
        local = found.local.get(binding)
        if local is None:
            local = found.local[binding] = self._trackable(binding, owner_scope)
        return local

    def _tracked_found(
        self,
        graph: ControlFlowGraph,
        binding: Binding,
        owner_scope: Scope | None,
        found: _Found,
    ) -> bool:
        """
        Whether *graph* tracks *binding* (`_analysable`), judged once in a solve (*found*).
        """
        tracked = found.tracked.get(binding)
        if tracked is None:
            tracked = found.tracked[binding] = self._analysable(graph, binding, owner_scope)
        return tracked

    def _unobserved_within(
        self,
        graph: ControlFlowGraph,
        node: CfgNode,
        write: JsIdentifier,
        binding: Binding,
        construct: Node,
    ) -> bool:
        """
        Whether no reference to *binding* other than *write* within *node* can observe *write*'s value.
        A read nested in *construct* (the assignment or declarator performing the write) consumes the
        prior value, so it is ignored; any other reference — a later read or a second write in the same
        node — is treated conservatively as observing the store, since the graph does not order
        the parts of one node.
        """
        assert node.element is not None
        for ident in self._shallow_idents(graph, node.element):
            if ident is write:
                continue
            if self._reference_binding(ident) is not binding:
                continue
            if self._is_read(ident) and ident.is_descendant_of(construct):
                continue
            return False
        return True

    def _shallow_idents(self, graph: ControlFlowGraph, element: Node) -> Iterator[JsIdentifier]:
        """
        Yield the identifiers belonging to *element*'s own control-flow node: *element* itself and
        those in its subtree that are not in a part evaluated at a time of its own, as the body of a
        nested function or the initializer of a field is, or in a descendant that is itself a
        separate control-flow node (whose identifiers are accounted there). This keeps a loop or
        branch head from double-counting the body that follows it.
        """
        stack: list[Node] = [element]
        while stack:
            current = stack.pop()
            if current is not element and graph.node_of(current) is not None:
                continue
            if isinstance(current, JsIdentifier):
                yield current
            stack.extend(
                child for child in current.children() if not evaluated_later(current, child)
            )

    def _store_target(self, write: JsIdentifier) -> tuple[Binding | None, Node | None]:
        """
        The binding *write* stores into and the construct whose completion performs the store, or
        `(None, None)` if *write* is not an unconditional value store: a `var`/`let`/`const` declarator
        with an initializer, or the target of a plain `=` assignment.
        """
        if self.model.binding_of(write) is not None:
            if not self._declarator_has_init(write):
                return None, None
            return self.model.declarator_store_binding(write), self._enclosing_declarator(write)
        if not is_use_position(write):
            return None, None
        binding = self.model.resolve(write)
        if binding is None or reference_role(write) is not Role.WRITE:
            return None, None
        governor = self._governor(write)
        if not isinstance(governor, JsAssignmentExpression) or governor.operator != '=':
            return None, None
        return binding, governor

    def _is_candidate_write(self, ident: JsIdentifier) -> bool:
        if self.model.binding_of(ident) is not None:
            return self._declarator_has_init(ident)
        if not is_use_position(ident):
            return False
        return reference_role(ident) is Role.WRITE

    def _is_assignment_kill(self, ident: JsIdentifier, element: Node) -> bool:
        governor = self._governor(ident)
        if not isinstance(governor, JsAssignmentExpression) or governor.operator != '=':
            return False
        return evaluated_whenever_completed(ident, element)

    def _is_read(self, ident: JsIdentifier) -> bool:
        if not self.model.is_reference(ident):
            return False
        return reference_role(ident) is not Role.WRITE

    def _reference_binding(self, ident: JsIdentifier) -> Binding | None:
        if self.model.binding_of(ident) is not None:
            return self.model.declarator_store_binding(ident)
        if not is_use_position(ident):
            return None
        return self.model.resolve(ident)

    def _declarator_has_init(self, ident: JsIdentifier) -> bool:
        declarator = self._enclosing_declarator(ident)
        return declarator is not None and declarator.init is not None

    def _enclosing_declarator(self, ident: JsIdentifier) -> JsVariableDeclarator | None:
        governor, target = _governing_target(ident)
        if isinstance(governor, JsVariableDeclarator) and governor.id is target:
            return governor
        return None

    def _governor(self, ident: JsIdentifier) -> Node | None:
        """
        The construct that governs the binding target *ident* sits in — the assignment, declarator, or
        loop head reached by climbing out through any destructuring containers and parentheses around
        it, or `None` past the top of the tree.
        """
        governor, _ = _governing_target(ident)
        return governor

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def _trackable(self, binding: Binding, owner_scope: Scope | None) -> bool:
        """
        Whether *binding* is a local of the function *owner_scope* is the body scope of, so that the
        graph built for that function sees every store to it.

        The parameters of a function whose parameter list holds an expression are bound in a scope
        of their own standing outside the body's, so their variable scope is that one rather than
        the body's; `Scope.closure_home` says the two belong to one call, and is what this asks.
        """
        return (
            binding.kind in _CANDIDATE_KINDS
            and not binding.captured
            and owner_scope is not None
            and owner_scope.kind is ScopeKind.FUNCTION
            and binding.scope.closure_home is owner_scope
        )

    def _analysable(
        self, graph: ControlFlowGraph, binding: Binding, owner_scope: Scope | None,
    ) -> bool:
        """
        Whether *binding* is tracked in *graph*: either an uncaptured function-local of the graph's
        own function (the strict store candidate) or a script-scope binding that function owns
        (`LivenessModel.pseudo_local_owner`). The second case feeds only the live sets; it never
        reaches `LivenessModel.is_dead_store`, which keeps the strict candidacy.
        """
        if self._trackable(binding, owner_scope):
            return True
        return self.pseudo_local_owner(binding) is graph.owner


def build_liveness(
    model: SemanticModel,
    control_flow: JsControlFlowModel | None = None,
    records: BindingRecords | None = None,
    version: int | None = None,
) -> LivenessModel:
    """
    Build the `LivenessModel` for a script's `refinery.lib.scripts.js.analysis.model.SemanticModel`,
    reusing *control_flow* and *records* when the caller has them to share, or building fresh ones
    where they are `None`, for the version of the tree they describe (*version*, by default the
    version the tree stands at).
    """
    return LivenessModel(model, control_flow, records, version)


def _functions(flow: JsControlFlowModel) -> set[Node]:
    """
    The owners of the graphs of *flow* that track a binding (`tracks_bindings`).
    """
    return {owner for owner in flow.owners() if tracks_bindings(owner)}


def _standing(models: ModelCache) -> Standing:
    return Standing.at(
        _READS,
        models.model_without_the_scan.change,
        models.binding_records.change,
        report_of(models.control_flow),
    )


def build_liveness_state(models: ModelCache) -> LivenessState:
    """
    The liveness of the program of the cache *models* kept across edits, with no graph solved yet,
    standing at the reports of the models the cache serves.
    """
    return LivenessState(
        _functions(models.control_flow),
        _standing(models),
        weakref.ref(models),
    )


def update_liveness(state: LivenessState, changes: ChangeSet) -> LivenessState:
    """
    Make *state* the liveness of its program as it now stands, from the reports of the updates of
    the semantic model, of the records and of the graphs since the ones it stands at. A solve is
    forgotten where the rules of the index of notes reach it
    (`refinery.lib.scripts.js.analysis.reach.reached`): its graph was built again or dropped,
    something it read of a binding changed, or the model built its function again, made it or
    looked up again what the names in its code resolve to. The graphs of the functions the report
    of the graphs names that are not dropped are due, with those of the solves forgotten. Where
    what changed in the model, in the records or in the graphs is not known, every solve is
    forgotten.
    """
    models = typing.cast('ModelCache', changes.models)
    now = _standing(models)
    changed = None if state.standing is None else state.standing.until(now)
    if changed is None or not changed.knows(ModelChange, RecordChange, FlowChange):
        return build_liveness_state(models)
    model = models.model_without_the_scan
    for _, owner in reached(state.index, model, changed, frozenset()):
        state.forget(owner)
    flow = models.control_flow
    for owner in changed.known(FlowChange).graphs:
        if tracks_bindings(owner) and flow.graph_of(owner) is not None:
            state.due.add(owner)
        else:
            state.due.discard(owner)
    state.standing = now
    state.cache = weakref.ref(models)
    return state


def liveness_states_agree(kept: LivenessState, fresh: LivenessState) -> bool:
    """
    Whether every solve *kept*, a liveness updated in place, holds is what *fresh*, with no graph
    solved, solves over the models of the cache that built it: a solve of the graph those models
    hold for its owner, with the same live sets at every node and notes that cover the same reads;
    whether the graphs due in *kept* are those of every function it holds no solve of; and whether
    the index of *kept* holds the notes of its solves and nothing else.
    """
    functions = set(fresh.due)
    solved = set(kept.solved)
    if kept.due != functions - solved or not solved <= functions:
        return False
    rebuilt = NoteIndex()
    for owner in solved:
        if (held := kept.solved.kept(owner)) is not None:
            rebuilt.take((Holder.PART, owner), held[1])
    if kept.index.holdings() != rebuilt.holdings():
        return False
    if kept.index.taken.keys() != rebuilt.taken.keys():
        return False
    if (models := fresh.cache()) is None:
        return False
    checking = LivenessModel(
        models.model_without_the_scan,
        models.control_flow,
        models.binding_records,
        models.described,
        fresh,
    )
    for owner in solved:
        mine = kept.solved.kept(owner)
        theirs = checking._solving(owner)
        notes = fresh.solved.kept(owner)
        if mine is None or notes is None:
            return False
        if (
            mine[0].graph is not theirs.graph
            or mine[0].live_in != theirs.live_in
            or mine[0].live_out != theirs.live_out
            or mine[1].uncovered() != notes[1].uncovered()
        ):
            return False
    return True
