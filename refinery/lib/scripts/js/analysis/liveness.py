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

The public surface — `LivenessModel.live_in`, `LivenessModel.live_out`,
`LivenessModel.live_around`, `LivenessModel.node_of`, `LivenessModel.is_dead_store`,
`LivenessModel.dead_stores`, `LivenessModel.is_dead_on_entry`, `LivenessModel.pseudo_local_owner`,
`build_liveness` — is keyed to AST node identity, matching the contract of the model and effect
layers.
"""
from __future__ import annotations

from typing import Iterator, NamedTuple

from refinery.lib.scripts import Node, tree_version
from refinery.lib.scripts.analysis.liveness import solve_liveness
from refinery.lib.scripts.js.analysis.cfg import (
    CfgNode,
    ControlFlowGraph,
    JsControlFlowModel,
    build_control_flow_model,
)
from refinery.lib.scripts.js.analysis.evaluation import (
    evaluated_later,
    evaluated_whenever_completed,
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
from refinery.lib.scripts.js.analysis.reads import NotedAnswers, ReadKind, read_path
from refinery.lib.scripts.js.analysis.records import BindingRecords, build_records
from refinery.lib.scripts.js.model import (
    JsAssignmentExpression,
    JsIdentifier,
    JsVariableDeclarator,
)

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


class LivenessModel:
    """
    Flow-sensitive live-variable sets and dead-store verdicts for one script, built over a
    `refinery.lib.scripts.js.analysis.model.SemanticModel`. Query a control-flow node's live sets
    with `live_in` and `live_out`, find the node standing for an AST element with `node_of`, and ask
    whether a write is dead with `is_dead_store`. Build through `build_liveness`.

    The graph of a function is solved at the first question about it. The live sets are kept for
    the version of the tree the models it reads describe (*version*, by default the version the
    tree stands at), and the notes of what solving each graph read with it
    (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`): the graph, what each binding it tracks
    is, and the one function holding every reference of each script-scope name it tracks. A solve
    asked once the tree moved past that version is refused: the graph and the tree no longer
    agree. A model held across edits has every graph solved before the first one
    (`solve_every_graph`).
    """

    def __init__(
        self,
        model: SemanticModel,
        control_flow: JsControlFlowModel | None = None,
        records: BindingRecords | None = None,
        version: int | None = None,
    ):
        self.model = model
        self._flow = control_flow if control_flow is not None else build_control_flow_model(model.root)
        self._records = records if records is not None else BindingRecords(build_records(model))
        self._version = tree_version(model.root) if version is None else version
        self._live_in: dict[int, frozenset[Binding]] = {}
        self._live_out: dict[int, frozenset[Binding]] = {}
        self._solved: NotedAnswers[Node, None] = NotedAnswers()

    def solve_every_graph(self) -> None:
        """
        Solve the graph of every function, the script and every field that runs at each
        construction, as the tree stands at the version the models describe.
        """
        for owner in self._flow.owners():
            self._solving(owner)

    def live_in(self, node: CfgNode) -> frozenset[Binding]:
        """
        The bindings live on entry to *node* — those that may be read before being overwritten on some
        path that begins at *node*.
        """
        self._solving(node.graph.owner)
        return self._live_in.get(id(node), frozenset())

    def live_out(self, node: CfgNode) -> frozenset[Binding]:
        """
        The bindings live on exit from *node* — those that may be read on some path that leaves it,
        including the path taken if *node* throws.
        """
        self._solving(node.graph.owner)
        return self._live_out.get(id(node), frozenset())

    def _solving(self, owner: Node) -> None:
        """
        Solve the graph of *owner* at the first question about it, and hand on the notes of what
        solving it read at every question.
        """
        self._solved.answer(owner, lambda notes: self._solve(owner))

    @read_path(ReadKind.GRAPH, subject='owner')
    def _solve(self, owner: Node) -> None:
        if tree_version(self.model.root) != self._version:
            raise RuntimeError('liveness is asked to solve a graph after the tree moved past the version its models describe')
        graph = self._flow.graph_of(owner)
        if graph is None:
            return
        owner_scope = self.model.function_scope(owner)
        found = _Found({}, {})

        def node_sets(_graph: ControlFlowGraph, node: CfgNode) -> tuple[set[Binding], set[Binding]]:
            return self._node_sets(_graph, node, owner_scope, found)

        live_in, live_out = solve_liveness(graph, node_sets)
        self._live_in.update(live_in)
        self._live_out.update(live_out)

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
