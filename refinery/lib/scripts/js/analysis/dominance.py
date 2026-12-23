"""
Dominance over the per-function control-flow graphs of the
`refinery.lib.scripts.js.analysis.model.SemanticModel`. One node *dominates* another when every path
from the function's entry to the second passes through the first — so the first is guaranteed to have
executed by the time the second runs. This is the flow-sensitive replacement for the constant
inliner's statement-position heuristics: because an inlining candidate is single-assignment, "does the
constant hold its value at this use?" is exactly "does the definition dominate the use?".

This is a fourth layer of the analysis substrate, built on the control-flow graphs in
`refinery.lib.scripts.js.analysis.cfg` and keyed to AST node identity. Like those graphs it is
per-function — a nested function is a separate graph — and conservative by construction: the
exceptional edges the graph adds (a throw reaching a handler) are kept in the dominator computation, so
a definition is reported as dominating a use only when it runs before that use on *every* path,
including the ones that leave a `try` by throwing. A use a definition does not dominate, or one in a
different function's graph, is answered conservatively as not-dominated.

The public surface — `DominanceModel.dominates`, `DominanceModel.strictly_dominates`,
`DominanceModel.cfg_node_of`, `DominanceModel.runs_before_function`, `build_dominance` — is keyed to AST
nodes: an arbitrary node is located to the control-flow node of the statement (or loop head) that
evaluates it, the granularity at which the graph reasons. `strictly_dominates` is the non-reflexive
`dominates`, refusing a same-statement pair a caller must order. The ordering the queries below
are built from is that of statements: dominance orders *entering* a statement, and a run reaching
a handler because the statement threw has entered it without completing it, so a point such a run
reaches is ordered after the statement only when the statement cannot throw at all.
`runs_before_function` lifts that ordering across calls: it answers whether a definition runs
before every invocation of a function, which a single graph cannot, by ordering the definition
against the points the function is referenced and recursing up the call graph. `runs_before` and
`runs_before_all` expose that same ordering against a single reference, or every reference in a
set — the query a transform needs to confirm a value is established before every use that could
observe it.

A statement may complete without evaluating every part of it: a store below `&&` is skipped on the
runs that complete `x && (c = 5)` without it. So every ordering query here answers whether the
node it is asked about has run, `completes_before` included, and holds only where the statement
evaluates the node on every run on which it completes. The exceptions are `cannot_precede`, which
asks whether anything can run before a node on a run on which the node runs, and for which the
statement is enough, and the dominance queries `dominates`, `strictly_dominates` and
`completes_before_node`, which order the statements alone.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Mapping, NamedTuple, Sequence

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.cfg import Projection
from refinery.lib.scripts.analysis.dominance import DominatorModel
from refinery.lib.scripts.js.analysis.cfg import (
    CfgNode,
    ControlFlowGraph,
    JsControlFlowModel,
    build_control_flow_model,
    evaluated_part,
)
from refinery.lib.scripts.js.analysis.evaluation import enclosing_run, evaluated_whenever_completed
from refinery.lib.scripts.js.analysis.intrinsics import (
    SPECIES_KEYS,
    IntrinsicWrites,
    build_intrinsic_writes,
)
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    FunctionNames,
    SemanticModel,
    enclosing_member_access,
    enclosing_operator,
    is_invocation_target,
    is_member_write_target,
    is_simple_assignment_target,
)
from refinery.lib.scripts.js.analysis.reads import (
    NotedAnswers,
    ReadKind,
    ReadNotes,
    notes_the_code_around,
    noting,
    read_path,
    read_the_code_of,
)
from refinery.lib.scripts.js.analysis.units import stands_at_the_top
from refinery.lib.scripts.js.keys import key_may_be, key_text
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsArrowFunctionExpression,
    JsAssignmentExpression,
    JsCallExpression,
    JsExportDefaultDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsNewExpression,
    JsObjectExpression,
    is_async_function,
    is_generator_function,
    object_member_access_runs_accessor,
    strip_parens,
    value_is_discarded,
)


@dataclass(eq=False)
class _HandOver:
    """
    The moment one local object reaches code that can call a function installed on it without
    reading the key the function is stored at. A method call on the object runs its callee with
    the object as `this`; where an accessor may run on the object's prototype chain, any access
    runs one with the object as `this`. The functions installed on the object share this node of
    the ordering graph, whose *points* are those accesses, so the accesses are listed and ordered
    once for all of them (`DominanceModel._member_reference_points`). The other points of such a
    function name it and belong to it alone: the *reads* of its key, the reads at a key that is
    not statically known (*unnamed*), the reflective *surfaces* that can name the object, and the
    end of the script where an importer reaches the object (*exported*).
    """
    points: list[Node]
    reads: dict[str, list[Node]]
    unnamed: list[Node]
    surfaces: list[Node]
    exported: bool


class SiteReach(NamedTuple):
    """
    What some nodes of one body reach in its *graph* (`DominanceModel.reached_from`): the ids of
    the control-flow nodes evaluating them, whose parts the graph orders no further, and of those
    control reaches after leaving one of them, normally or after a throw, along any edge the graph
    draws (*ids*).
    """
    graph: ControlFlowGraph
    ids: frozenset[int]


_PROTO = frozenset({'__proto__'})


def _may_name_the_prototype(access: JsMemberExpression) -> bool:
    """
    Whether *access* may read or write the prototype of the object it accesses, or the constructor
    whose `prototype` that is: its key is one of
    `refinery.lib.scripts.js.analysis.intrinsics.SPECIES_KEYS`, or not statically known.
    """
    return key_may_be(access, SPECIES_KEYS)


def _may_hand_out_the_prototype(access: JsMemberExpression) -> bool:
    """
    Whether *access* may hand out the prototype of the object it reads for code to install an
    accessor on (`_may_name_the_prototype`). A write into the key only swaps the prototype of this
    one object, and a call only runs what the key holds, so neither hands the prototype out; any
    other use of the value, a member access or install through it included, may.
    """
    return (
        _may_name_the_prototype(access)
        and not is_invocation_target(access)
        and not is_member_write_target(access)
    )


@dataclass(eq=False)
class _DominanceAnswers:
    """
    The answers a dominance model gave to the questions asked of it, each with the notes of what
    working it out read: the points no invocation of each function precedes (*reference_points*);
    for each definition and function, whether every invocation of the function comes after the
    definition (*invocation_orders*); for each activation, whether a function is entered from it
    (*entered_from*); the hand-over of the object each name holds (*hand_overs*); whether the
    statement evaluating a site evaluates it whenever it completes (*runs_with_its_node*); and the
    calls each definition lifts to (*lifts*).
    """
    reference_points: NotedAnswers[Node, list[Node | _HandOver] | None] = field(default_factory=NotedAnswers)
    invocation_orders: dict[Node | CfgNode, NotedAnswers[Node | _HandOver, bool]] = field(default_factory=dict)
    entered_from: dict[Node, NotedAnswers[Node, bool]] = field(default_factory=dict)
    hand_overs: NotedAnswers[Binding, _HandOver | None] = field(default_factory=NotedAnswers)
    runs_with_its_node: NotedAnswers[Node, bool] = field(default_factory=NotedAnswers)
    lifts: NotedAnswers[Node, list[tuple[Node, Node]]] = field(default_factory=NotedAnswers)


class DominanceModel(DominatorModel):
    """
    Dominator relations for the per-function control-flow graphs of one script, built over a
    `refinery.lib.scripts.js.analysis.model.SemanticModel`. Ask whether one AST node is guaranteed to
    execute before another with `dominates`. Build through `build_dominance`.

    The ordering across calls reads three facts about what lies outside the text: *intrinsic_writes*
    says whether the program writes the prototype chain a plain object reads through, and the
    semantic model what the file is and which of its bindings code outside it may reach
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.callable_from_outside`).

    Every answer the model keeps for many questions is kept, in one place (`_DominanceAnswers`),
    with the notes of what working it out read
    (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`), which every question taking it is
    handed: the graphs of the runs whose code it read, the names whose references, values or
    standing it read, and the facts of the program. The answers one search works out together are
    kept with the notes of what the search read for each (`_solve_invocation_orders`, `_entered`).
    """

    def __init__(
        self,
        model: SemanticModel,
        control_flow: JsControlFlowModel | None = None,
        *,
        intrinsic_writes: IntrinsicWrites | None = None,
    ):
        flow = control_flow if control_flow is not None else build_control_flow_model(model.root)
        super().__init__(flow)
        self._runs = flow
        self.model = model
        if intrinsic_writes is None:
            intrinsic_writes = build_intrinsic_writes(model)
        self.intrinsic_writes = intrinsic_writes
        self._answers = _DominanceAnswers()

    @property
    def control_flow(self) -> JsControlFlowModel:
        """
        The control-flow model the ordering is read off, whose graphs its answers are noted as
        reading: a state kept across edits that takes such answers stands at its reports.
        """
        return self._runs

    @read_path(ReadKind.GRAPH)
    def completes_before(self, definition: Node, point: Node) -> bool:
        """
        Whether *definition* has run on every run that reaches *point*, both in one graph: the
        statement evaluating it evaluates it whenever it completes (`_runs_with_its_node`), and has
        completed (`_statement_completes_before`).
        """
        return (
            self._runs_with_its_node(definition)
            and self._statement_completes_before(definition, point)
        )

    def _statement_completes_before(self, definition: Node, point: Node) -> bool:
        """
        Whether the statement evaluating *definition* has completed on every run that reaches the
        statement evaluating *point*, both in one graph. Dominance alone orders entering the first
        statement: in `try { r = window; } catch (e) {} use(r);` the statement `r = window`
        dominates `use(r)`, yet the handler runs exactly when reading `window` threw and `r` was
        never written. So a point
        `refinery.lib.scripts.analysis.cfg.ControlFlowGraph.reached_after_a_throw` places after a
        throw out of the statement is ordered after it only when
        `refinery.lib.scripts.js.analysis.model.SemanticModel.statement_cannot_throw` holds for the
        statement. Not reflexive: a point sharing the node is refused, since the graph orders the
        parts of one node no further; a declarator is a node of its own
        (`refinery.lib.scripts.js.analysis.cfg.evaluated_part`), the operands of an expression are
        not. The script root as *point* stands for the end of the script
        (`_completes_before_the_end`).
        """
        if point is self.model.root:
            return self._completes_before_the_end(definition)
        located = self.locate_pair(definition, point)
        return located is not None and self.completes_before_node(*located)

    def _completes_before_the_end(self, definition: Node) -> bool:
        """
        Whether the statement evaluating *definition* has completed on every run that finishes the
        script, the point where an importer outside every import cycle calls what a module
        exports: `_completes_before_exit` of the script's graph. A run that ends in a throw finishes
        nothing, since no importer runs after a module whose body threw.
        """
        return self._completes_before_exit(self.model.root, definition)

    def _completes_before_exit(self, activation: Node, definition: Node) -> bool:
        """
        Whether the statement evaluating *definition* has completed on every run of *activation*
        that ends without a throw: every predecessor a completed run enters the exit of its graph
        from is that statement, or one it `completes_before_node`. A predecessor joined to the exit
        both plainly and by an error edge, as an empty `finally` is, is one such run.
        """
        graph = self._flow.graph_of(activation)
        located = self.locate(definition)
        if graph is None or located is None or located[0] is not graph:
            return False
        node = located[1]
        return all(
            source is node or self.completes_before_node(graph, node, source)
            for source in graph.exit.predecessors
            if graph.completes_into(source, graph.exit)
        )

    def completes_before_node(self, graph: ControlFlowGraph, a: CfgNode, b: CfgNode) -> bool:
        """
        The counterpart of `_statement_completes_before` for a caller that has already located the
        two nodes in *graph*. Whether *a* can throw is asked of what its node evaluates
        (`refinery.lib.scripts.js.analysis.cfg.evaluated_part`), which reads how the names in it
        resolve and so the code around it.
        """
        if a is b or not self.dominates_node(graph, a, b, Projection.MAY):
            return False
        thrown = graph.reached_after_a_throw(a)
        if id(b) not in thrown:
            return True
        if a.element is None or (part := evaluated_part(graph, a.element)) is None:
            return False
        model = self.model
        return model.reading_the_code_around(part, lambda: model.statement_cannot_throw(part))

    @read_path(ReadKind.GRAPH)
    def runs_before_function(self, definition: Node, function: Node) -> bool:
        """
        Whether *definition* is guaranteed to have executed before any invocation of *function* — so
        a value established at *definition* holds throughout every call of *function*, and may be
        inlined into its body. The reasoning rests on one fact: a function cannot be invoked before
        a reference to it has been evaluated. Its reference points are its own creation, for an
        anonymous function expression, or the uses of its name, for a named binding; no invocation
        can precede the earliest of them. So *definition* runs before every invocation exactly when
        it runs before every reference point — and that, per point, is `completes_before` when the
        point lies in *definition*'s own function, or the same question applied to the function the
        point lies in, recursing up the call graph. Where *definition* stands in a function the
        program calls where it writes it, a point outside that function is ordered by the call
        instead, once every return of the function follows *definition* (`_lifts`). The ordering is
        *strict*: a reference sharing the definition's node — an earlier operand of a sequence
        evaluated before it — is not accepted, since dominance is reflexive and orders the parts
        of one node no further; a declarator before it is a node of its own and is ordered. A
        reference's function is its nearest enclosing function (its `activation_of`), so a use in
        a function's parameter defaults is attributed to that function's invocation, not to the
        statement that declares it. Functions that reach each other's invocations — a recursive
        function, mutually recursive ones — are answered together
        (`_solve_invocation_orders`). This is the interprocedural counterpart of `dominates`, and
        the sound replacement for ordering a cross-function inline by statement position.

        Conservatively `False` when a reference point cannot be ordered or enumerated: the named
        binding is reassigned or redeclared (its references no longer pin one function), code
        outside the file can call the function, or a reference lies in a function that itself runs
        too late or escapes, and when the statement evaluating *definition* may complete without
        evaluating it (`_runs_with_its_node`). A function neither referenced nor within reflection's
        reach is vacuously safe.
        """
        return self._runs_with_its_node(definition) and self._ordered(definition, function)

    @read_path(ReadKind.GRAPH)
    def runs_before_every_invocation(self, definition: Node, function: Node) -> bool:
        """
        Whether *definition* is guaranteed to run before every invocation of *function*, and
        *function* is entered from the activation that runs *definition*, or from one a call it
        lifts to runs in (`_entered`, `_lifts`) — `runs_before_function` with the vacuity
        refused. A reader nothing in the file obtains, or one only code nothing obtains calls,
        answers the ordering question over no invocation at all and passes vacuously; a value
        established against no invocation is established for no read, so such a reader does not
        qualify. An object handed to code does not enter the
        methods stored on it. An anonymous function expression created in that activation is
        entered by its own creation, the one point no invocation can precede.
        """
        if not self.runs_before_function(definition, function):
            return False
        return any(self._entered(owner, function) for _, owner in self._lifts(definition))

    @read_path(ReadKind.GRAPH)
    def runs_before(self, definition: Node, reference: Node) -> bool:
        """
        Whether *definition* is guaranteed to have executed before *reference* is evaluated — the
        single-reference form of the ordering `runs_before_function` applies per reference point.
        When *reference* shares *definition*'s activation this is `completes_before` (a reference
        sharing *definition*'s node is not accepted, since dominance is reflexive and orders the
        parts of one node no further); when *reference* lies inside a function that cannot be
        invoked until after *definition*, it is the interprocedural runs-before-function query,
        recursing up the call graph. Conservatively `False` whenever the
        ordering cannot be established — a reference in an activation that may run before
        *definition*, a reference point that cannot be enumerated, or a statement that may complete
        without evaluating *definition* (`_runs_with_its_node`) — so a caller may treat `True` as
        a guarantee.
        """
        return (
            self._runs_with_its_node(definition)
            and self._runs_after(definition, reference)
        )

    @read_path(ReadKind.GRAPH)
    def runs_before_all(self, definition: Node, references: Iterable[Node]) -> bool:
        """
        Whether *definition* is guaranteed to run before every reference in *references* — `runs_before`
        for each, vacuously `True` for an empty iterable.
        """
        if not self._runs_with_its_node(definition):
            return False
        return all(self._runs_after(definition, reference) for reference in references)

    @read_path(ReadKind.GRAPH)
    def cannot_precede(self, reference: Node, anchor: Node) -> bool:
        """
        Whether *reference* cannot run before *anchor* on any run on which *anchor* runs: the
        statement evaluating *anchor* has completed before *reference* runs, as `runs_before` asks
        without asking whether that statement evaluates *anchor* at all. A run that skips *anchor*
        has nothing for *reference* to precede, so a fold made at *anchor* holds wherever it is
        evaluated as long as no such *reference* comes first. An *anchor* in a part that runs at a
        time of its own, as the initializer of a field does each time an instance is constructed,
        is located in the graph of that run and ordered there.
        """
        located = self.locate(anchor)
        if located is None or located[1].element is None:
            return False
        return self._runs_after(anchor, reference)

    @read_path(ReadKind.GRAPH)
    def none_can_precede(
        self,
        grouped: Mapping[Node, Mapping[int, Node]],
        anchor: Node,
        once: Callable[[], bool],
        invoked_once: Callable[[Node], bool],
        reach_of: Callable[[Node], SiteReach | None],
    ) -> bool:
        """
        Whether no node of *grouped* other than *anchor* itself can run before any evaluation of
        *anchor*, the nodes grouped by the activation evaluating each
        (`activation_where_it_stands`), each by its identity. A node in an activation the run of
        *anchor* climbs through (`_lifts`) cannot where it reaches no evaluation of the node
        standing for *anchor* there and that activation is invoked at most once (*invoked_once*,
        the script counting as once): a node after the branch, the `try` or the loop that evaluates
        *anchor* follows every evaluation of it. What the nodes of an activation reach is asked of
        *reach_of* (`reached_from`), so that an anchor reads no node of the group one by one, but
        where *anchor* is itself among them (`_cannot_run_before`), where its own run precedes a
        later one unless it is off every cycle of the graph (`_may_run_again`). A node in another
        activation cannot where *anchor* is evaluated at most once (*once*) and before every
        invocation of that activation (`_ordered`), which is asked once for all the nodes in it.
        """
        located = self.locate(anchor)
        orderable = located is not None and located[1].element is not None
        lifted: dict[Node, Node] = {}
        if orderable:
            for site, owner in self._lifts(anchor):
                lifted.setdefault(owner, site)
        root = self.model.root
        for owner, nodes in grouped.items():
            among = id(anchor) in nodes
            if len(nodes) <= int(among):
                continue
            if not orderable:
                return False
            if (site := lifted.get(owner)) is not None:
                if owner is not root and not invoked_once(owner):
                    return False
                if among:
                    if self._may_run_again(site):
                        return False
                    others = [node for node in nodes.values() if node is not anchor]
                    if not all(self._cannot_run_before(node, site) for node in others):
                        return False
                elif not self._reached_by_none(site, reach_of(owner)):
                    return False
            elif owner is root or not once() or not self._ordered(anchor, owner):
                return False
        return True

    @read_path(ReadKind.GRAPH)
    def lifted_activations(self, anchor: Node) -> list[Node]:
        """
        The activations the run of *anchor* climbs through (`_lifts`), innermost first: the one
        evaluating it, then each one evaluating the call of a function written where it is called
        that runs the one before.
        """
        return [owner for _, owner in self._lifts(anchor)]

    def graph_holding(self, node: Node) -> ControlFlowGraph | None:
        """
        The graph of the body evaluating *node*, `None` where it is not located.
        """
        located = self.locate(node)
        return None if located is None else located[0]

    def reached_from(self, nodes: Iterable[Node]) -> SiteReach | None:
        """
        What *nodes* reach in the graph they stand in (`SiteReach`), in one walk for them all;
        `None` where one of them is not located or they stand in more than one graph.
        """
        graph: ControlFlowGraph | None = None
        seen: set[int] = set()
        stack: list[CfgNode] = []
        for node in nodes:
            if (located := self.locate(node)) is None:
                return None
            if graph is None:
                graph = located[0]
            elif located[0] is not graph:
                return None
            if id(start := located[1]) not in seen:
                seen.add(id(start))
                stack.append(start)
        if graph is None:
            return None
        while stack:
            for successor in stack.pop().successors:
                if id(successor) not in seen:
                    seen.add(id(successor))
                    stack.append(successor)
        return SiteReach(graph, frozenset(seen))

    def _reached_by_none(self, site: Node, reach: SiteReach | None) -> bool:
        """
        Whether the node evaluating *site* stands in the graph of *reach* and is none of the nodes
        it holds: no node *reach* was found for shares it or leads to it.
        """
        if reach is None or (located := self.locate(site)) is None:
            return False
        return located[0] is reach.graph and id(located[1]) not in reach.ids

    def _may_run_again(self, node: Node) -> bool:
        """
        Whether *node* may be evaluated again within one invocation of the body holding it, after a
        run of it: a path the graph draws leads from its node back to it, normally or after a throw,
        or it is not located. A site that is the anchor itself then precedes a later run of it.
        """
        if (located := self.locate(node)) is None:
            return True
        graph, at = located
        normal, raising = graph.exit_reach(at)
        return id(at) in normal or id(at) in raising

    def _cannot_run_before(self, node: Node, site: Node) -> bool:
        """
        Whether *node* cannot run before any evaluation of *site* within one invocation of the body
        holding both: the two stand in different control-flow nodes of its graph and no path the
        graph draws leads from the node of *node*, normally or after a throw, to the node of *site*
        (`refinery.lib.scripts.analysis.cfg.ControlFlowGraph.exit_reach`). Parts of one node are
        ordered no further, so a node sharing the node of *site* may run before it.
        """
        located = self.locate_pair(site, node)
        if located is None:
            return False
        graph, at, before = located
        if at is before:
            return False
        normal, raising = graph.exit_reach(before)
        return id(at) not in normal and id(at) not in raising

    @read_path(ReadKind.GRAPH)
    def callee_established_before(self, call: JsCallExpression | JsNewExpression) -> bool:
        """
        Whether the name *call* reads its callee through holds its `singular_value` before *call*
        runs (`binding_established_before`). A function declared in a block has two names, each in
        place from a point of its own, which is why the name is the one the call reads and not the
        one the function declares. `False` for a callee that is no name.
        """
        callee = strip_parens(call.callee)
        if not isinstance(callee, JsIdentifier):
            return False
        return self.binding_established_before(self.model.resolve(callee), call)

    @read_path(ReadKind.VALUES, subject='binding')
    def binding_established_before(self, binding: Binding | None, reference: Node) -> bool:
        """
        Whether *binding*'s `singular_value` is in place before *reference* runs: every node in its
        `SemanticModel.binding_establishment_sites` executes first. A hoisted function declaration has no
        sites and qualifies unconditionally; a `var`/`let`/`const` initializer, a class declaration, or a
        lone assignment (`f = function(){}`, the form namespace flattening leaves) qualifies only where
        each establishing node runs before *reference*. `False` when the binding holds no single orderable
        value, so its presence cannot be ordered — the query a consumer needs before trusting a value that
        would otherwise be read out of its temporal dead zone or before its establishing write.
        A site the statement or loop head holding it evaluates on some runs only orders nothing
        (`runs_before`): `x && (T = [])` completes without writing `T`.
        """
        sites = self.model.binding_establishment_sites(binding)
        if sites is None:
            return False
        return all(self.runs_before(site, reference) for site in sites)

    def _runs_with_its_node(self, site: Node) -> bool:
        """
        Whether *site* has run whenever the control-flow node evaluating it has completed. A graph
        has a node for a statement, a loop head and a declarator and none for the parts of an
        expression, so an ordering against that node answers for *site* only where the node
        evaluates it on every run
        (`refinery.lib.scripts.js.analysis.evaluation.evaluated_whenever_completed`). Kept per
        site, since every ordering query of one definition asks it again for each reference.
        """
        return self._answers.runs_with_its_node.answer(site, lambda _: self._compute_runs_with_its_node(site))

    def _compute_runs_with_its_node(self, site: Node) -> bool:
        located = self.locate(site)
        element = None if located is None else located[1].element
        return element is not None and evaluated_whenever_completed(site, element)

    @read_path(ReadKind.RESOLUTION, subject='binding')
    def past_dead_zone(self, binding: Binding, reference: Node) -> bool:
        """
        Whether *reference* is guaranteed to run past *binding*'s temporal dead zone: every
        declaration of this `let`/`const`/`class` binding executes first, so a read at *reference*
        cannot raise a `ReferenceError`. Distinct from `binding_established_before`, which orders
        the singular value's establishing write: a dead zone ends at the DECLARATION, not at the
        first value assignment, so a `let` declared before *reference* but reassigned afterward is
        past its dead zone here while `binding_established_before` — reasoning about the value —
        answers `False`. `False` when the binding carries no declaration to order, so the dead
        zone's end cannot be proven.
        """
        return bool(binding.declarations) and all(
            self.runs_before(site, reference) for site in binding.declarations
        )

    def _ordered(self, definition: Node, function: Node) -> bool:
        """
        Whether *definition* runs before every invocation of *function*. The search reads
        *definition* only through the control-flow node evaluating it, which also fixes the
        activation it stands in (`_lifts`, `_statement_completes_before`), so answers are kept per
        such node, and per definition where there is none. Every one kept is final, so each query of
        a definition in the same statement shares the functions an earlier one solved.
        """
        located = self.locate(definition)
        key: Node | CfgNode = definition if located is None else located[1]
        orders = self._answers.invocation_orders.setdefault(key, NotedAnswers())
        return orders.answer(function, lambda notes: self._solve_invocation_orders(definition, function, orders, notes))

    def _solve_invocation_orders(
        self,
        definition: Node,
        function: Node,
        orders: NotedAnswers[Node | _HandOver, bool],
        notes: ReadNotes,
    ) -> bool:
        """
        Solve `_ordered` for *function* and for every function a reference point of it lies in,
        one strongly connected component of that graph at a time: Tarjan's algorithm, kept on an
        explicit stack so a long chain of calls cannot exhaust the interpreter's. A point that is a
        `_HandOver` is a node of the graph in its own right, shared by every function installed on
        one object. The members of one component reach each other's invocations and get one
        answer: they are ordered when every point outside the component is, one in an activation
        that runs the definition or a call returning only once it has (`_site_in`) by
        `_statement_completes_before` of that site, one in another function or hand-over by that
        node's answer. A function expression such an activation creates only after the site has
        completed is ordered without its points (`_created_after`).

        This is sound because the earliest invocation of any function in a component follows a
        reference to it that nothing in the component can have evaluated yet, so that reference is
        one of the points outside it. A node stops at the first point it cannot order: that point
        lies outside every component the node belongs to, so it leaves each of them unordered
        however the other points stand. Every other component is stored only once every component
        it reaches is, which is what makes each stored answer final.

        What the search reads for a node is noted apart from what it reads for any other: the
        answer of a component is kept in *orders* with the notes of its members and of the
        components they reach, and *notes*, those of the answer for *function*, take them.
        """
        index: dict[Node | _HandOver, int] = {}
        lowlink: dict[Node | _HandOver, int] = {}
        ordered: dict[Node | _HandOver, bool] = {}
        read: dict[Node | _HandOver, ReadNotes] = {}
        stack: list[Node | _HandOver] = []
        frames: list[tuple[Node | _HandOver, Iterator[Node | _HandOver]]] = []

        def open_frame(opened: Node | _HandOver):
            index[opened] = lowlink[opened] = len(index)
            stack.append(opened)
            with noting(read.setdefault(opened, ReadNotes())):
                if self._created_after(definition, opened):
                    points = ()
                else:
                    points = self._reference_points(opened)
            ordered[opened] = points is not None
            frames.append((opened, iter(points or ())))

        open_frame(function)
        while frames:
            current, points = frames[-1]
            with noting(read[current]):
                for point in points:
                    if not ordered[current]:
                        break
                    if isinstance(point, _HandOver):
                        activation: Node | _HandOver = point
                    else:
                        activation = self.activation_of(point)
                        if (site := self._site_in(definition, activation)) is not None:
                            if not self._statement_completes_before(site, point):
                                ordered[current] = False
                            continue
                        if activation is self.model.root:
                            ordered[current] = False
                            continue
                    if (known := orders.kept(activation)) is not None:
                        read[current].took(known[1])
                        if not known[0]:
                            ordered[current] = False
                    elif activation not in index:
                        open_frame(activation)
                        break
                    else:
                        lowlink[current] = min(lowlink[current], index[activation])
            if frames[-1][0] is not current:
                continue
            frames.pop()
            if lowlink[current] == index[current]:
                members: list[Node | _HandOver] = []
                while not members or members[-1] is not current:
                    members.append(stack.pop())
                answer = all(ordered[member] for member in members)
                found = ReadNotes()
                for member in members:
                    found.took(read[member])
                for member in members:
                    orders.keep(member, answer, found)
            if frames:
                parent = frames[-1][0]
                if (kept := orders.kept(current)) is not None:
                    read[parent].took(kept[1])
                    ordered[parent] = ordered[parent] and kept[0]
                else:
                    lowlink[parent] = min(lowlink[parent], lowlink[current])
        solved = orders.kept(function)
        assert solved is not None
        notes.took(solved[1])
        return solved[0]

    def _created_after(self, definition: Node, activation: Node | _HandOver) -> bool:
        """
        Whether *activation* is a function expression created, in an activation `_site_in` places
        *definition* in, only once that site has completed. No copy of the function exists before
        that, so none is invoked before it, whatever its reference points are: a method call that
        hands its object over before the method is stored there cannot call the method yet. A
        function declaration exists from the start of its activation and never qualifies.
        """
        if not isinstance(activation, (JsFunctionExpression, JsArrowFunctionExpression)):
            return False
        site = self._site_in(definition, self.activation_of(activation))
        return site is not None and self._statement_completes_before(site, activation)

    def _entered(self, owner: Node, function: Node) -> bool:
        """
        Whether a reference point of *function* that names it lies in *owner*, or in a function
        entered from *owner* the same way: a read of its name or of the key it is stored at, a
        reflective surface that can name it, the end of the script where an importer calls it, or
        its own creation for a function bound to nothing. The accesses of a `_HandOver` hand an
        object on and never enter a function, so a method no code in the file obtains stays
        unentered however often its object is handed over. Answers are kept per activation, since
        the question does not depend on the definition, each with the notes of the search that
        found it.
        """
        known = self._answers.entered_from.setdefault(owner, NotedAnswers())
        return known.answer(function, lambda notes: self._search_entered(owner, function, known, notes))

    def _search_entered(
        self,
        owner: Node,
        function: Node,
        known: NotedAnswers[Node, bool],
        notes: ReadNotes,
    ) -> bool:
        """
        Search the activations whose reference points enter *function*, for `_entered`. Where none
        lies in *owner*, each activation the search met is not entered from it either, and is kept
        so in *known* with *notes*, the notes of the search.
        """
        seen: set[Node] = {function}
        pending: list[Node] = [function]
        while pending:
            current = pending.pop()
            for point in self._reference_points(current) or ():
                if isinstance(point, _HandOver):
                    continue
                activation = self.activation_of(point)
                if activation is owner:
                    return True
                if (kept := known.kept(activation)) is not None:
                    notes.took(kept[1])
                    if kept[0]:
                        return True
                    continue
                if activation is not self.model.root and activation not in seen:
                    seen.add(activation)
                    pending.append(activation)
        for node in seen:
            if node is not function:
                known.keep(node, False, notes)
        return False

    def _reference_points(self, activation: Node | _HandOver) -> Sequence[Node | _HandOver] | None:
        """
        The points no invocation of *activation* can precede, or `None` when they cannot be
        enumerated. A `_HandOver` holds its own points. For a function pinned to its names
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.function_names`) these are the
        value-reads of those names — a read must be evaluated before the value it denotes can be
        called — together with the opaque reflective surface sites that could invoke it by name
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reflection_surface_sites`): a direct
        `eval`, `Function`, a string timer, or a dynamic global access cannot invoke the function
        before the surface that grants the capability has run, so each surface is itself a point no
        invocation precedes, ranked exactly like a read. The enumeration is `None` when the name is
        redeclared, reassigned to another value so a read no longer pins this one function
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.binding_pinned_to`), or resolved
        inside a dynamic scope a `with` body governs, whose
        `refinery.lib.scripts.js.analysis.model.Binding.dynamic_refs` entry is unorderable; this
        mirrors the escape verdict
        `refinery.lib.scripts.js.analysis.effects.EffectModel.function_escapes` draws from the same
        fact. A surface lexically inside the function is dropped: it cannot trigger the function's
        first invocation, only a re-entrant one, so it never bounds the ordering. A function
        installed as a property of a non-escaping local object (`_member_reference_points`) is
        enumerated instead by the points that name it and the object's `_HandOver`; this is
        consulted first, so a namespace method ordered by its call sites is not mistaken for an
        anonymous closure ordered by its creation.

        A function is ordered by its creation alone, the one point no invocation can precede, when
        it is bound to no name and matches neither pattern, and when the value of the assignment
        installing it flows on (`_installed_value_escapes`). So is the initializer of a field: it
        runs at the constructions of its class, none of which precedes the class statement creating
        it, and one that statement makes itself, in a static block, shares its node. A function
        code outside the file can call while the file runs
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.callable_from_outside`) has no
        enumeration at all. One an importer outside every import cycle can call has the end of the
        script as one more point, the script root standing for it (`_statement_completes_before`),
        since such an importer calls in only once the module has finished, and so has one code
        loading a library calls by name
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.called_from_outside`).

        Kept per function with the notes of what finding the points read
        (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`): the code around the function, in
        the run creating it, and what each of its names is, holds and where it is read
        (`DominanceModel.names_of`). The enumeration is a function of *activation* and the model,
        both fixed for the model's lifetime — the whole DominanceModel is rebuilt when the tree
        version advances — so every `runs_before*` caller shares one result per function instead of
        recomputing it per reference and per query. The points a `_HandOver` holds are taken as they
        are: the answer that listed the hand-over took the notes of finding them (`_hand_over`,
        `_member_reference_points`).
        """
        if isinstance(activation, _HandOver):
            return activation.points
        return self._answers.reference_points.answer(
            activation, lambda notes: self._compute_reference_points(activation, notes)
        )

    def _compute_reference_points(self, function: Node, notes: ReadNotes) -> list[Node | _HandOver] | None:
        if not isinstance(function, FUNCTION_NODES):
            return [function]
        names = self.names_of(function, notes)
        if self.model.callable_from_outside(function):
            return None
        if self._installed_value_escapes(function):
            return [function]
        if names is None and isinstance(function.parent, JsExportDefaultDeclaration):
            return [self.model.root]
        member_points = self._member_reference_points(function)
        if member_points is not None:
            return member_points
        if names is None:
            return [function]
        points: list[Node | _HandOver] = []
        for name in names.bindings:
            if (
                name.dynamic_refs
                or len(name.declarations) != 1
                or not self.model.binding_pinned_to(name, function)
            ):
                return None
            points.extend(names.reads_of(name))
            points.extend(
                site
                for site in self.model.reflection_surface_sites(name)
                if not self._runs_inside(site, function)
            )
            if name.exported or self.model.called_from_outside(name):
                points.append(self.model.root)
        return points

    def names_of(self, function: Node, notes: ReadNotes) -> FunctionNames | None:
        """
        The names of *function*
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.function_names`), with what finding
        them reads noted in *notes*: the code around *function* (`DominanceModel.read_around`) and
        each name as a whole (`refinery.lib.scripts.js.analysis.reads.ReadNotes.read_name`). The
        semantic model holds no graph, so the answers of the flow models that reason about the names
        of a function ask them here.
        """
        self.read_around(function)
        names = self.model.function_names(function)
        for name in () if names is None else names.bindings:
            notes.read_name(name)
        return names

    def read_around(self, element: Node) -> None:
        """
        Note, in the computation in progress, the graph of the run evaluating *element*, before
        code around *element* is read: that code is code of the run, which its graph is drawn from.
        """
        self.activation_of(element)

    @read_path(ReadKind.STANDING)
    def activation_where_it_stands(self, element: Node) -> Node:
        """
        The run owner whose invocation evaluates *element*, or the script root when no run owner
        does, as `activation_of` finds it, read off where *element* stands rather than off the graph
        of the run: in the computation in progress where it notes the code around a node, the code
        of the unit holding *element* and of every unit around that unit up to the run is noted as
        looked at (`refinery.lib.scripts.js.analysis.reads.read_the_code_of`).
        """
        run = enclosing_run(element) or self.model.root
        if notes_the_code_around():
            model = self.model
            unit = model.unit_of(element)
            read_the_code_of(unit)
            while (
                unit is not None
                and unit is not run
                and not stands_at_the_top(unit)
                and (holder := unit.parent) is not None
            ):
                unit = model.unit_of(holder)
                read_the_code_of(unit)
        return run

    def _runs_inside(self, element: Node, function: Node) -> bool:
        """
        Whether *element* stands in *function*: *function* is among the runs around the run
        evaluating it (`activation_of`), which climbing to it reads the graphs of.
        """
        run = self.activation_of(element)
        while run is not self.model.root:
            if run is function:
                return True
            run = self.activation_of(run)
        return False

    @staticmethod
    def _installed_value_escapes(function: Node) -> bool:
        """
        Whether *function* is the right side of an assignment whose own value the program goes on
        to use: chained into another name or key (`h = NS.g = function(){}`), called on the spot,
        or passed on as an argument. That value reaches code through no read of the name or of the
        key the assignment installs into, so neither enumeration lists it.
        """
        parent = function.parent
        return (
            isinstance(parent, JsAssignmentExpression)
            and parent.right is function
            and not value_is_discarded(parent)
        )

    def _member_reference_points(self, function: Node) -> list[Node | _HandOver] | None:
        """
        The points no invocation of *function* can precede when it is installed as a property of a
        non-escaping local object, or `None` where that pattern does not hold. *function* is the
        value of a `BASE.key = function` statement whose `BASE` resolves to a binding with a
        `_HandOver`, one holding a single object literal that never escapes as a bare value
        (`_hand_over`). The callable can then be obtained in two ways only: by reading `BASE.key`,
        or by code the object is handed to, which reads the key itself. The points are the
        hand-over, the reads of `key` and of keys that are not statically known, the reflective
        surfaces that could name the binding, and the end of the script for an object an importer
        reaches. A write of `key` never obtains the value and is not a point. An install at the key
        `__proto__` makes *function* the object's prototype rather than a property of it, so every
        inherited read reaches it, and the pattern does not hold.
        """
        parent = function.parent
        if not (
            isinstance(parent, JsAssignmentExpression)
            and parent.operator == '='
            and parent.right is function
        ):
            return None
        target = strip_parens(parent.left)
        if not isinstance(target, JsMemberExpression) or not isinstance(target.object, JsIdentifier):
            return None
        key = key_text(target)
        if key is None or key_may_be(target, _PROTO):
            return None
        binding = self.model.resolve(target.object)
        if binding is None:
            return None
        hand_over = self._hand_over(binding)
        if hand_over is None:
            return None
        points: list[Node | _HandOver] = [hand_over]
        points.extend(hand_over.reads.get(key, ()))
        points.extend(hand_over.unnamed)
        points.extend(site for site in hand_over.surfaces if not self._runs_inside(site, function))
        if hand_over.exported:
            points.append(self.model.root)
        return points

    def _hand_over(self, binding: Binding) -> _HandOver | None:
        """
        The `_HandOver` of the object *binding* holds, computed once per binding, or `None` where
        its accesses cannot all be enumerated: the binding holds no single object literal
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.singular_value`), one of its reads is
        not the object of a member access, a `with` could rename it (a
        `refinery.lib.scripts.js.analysis.model.Binding.dynamic_refs` entry), an importer can reach
        it before the module has finished
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.importer_may_run_first`), or a host
        can reach it by name
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.named_by_the_host`).

        An access hands the object to code when it is a method call in any form, whose callee
        receives the object as `this`, when it reads or writes the object's prototype
        (`_may_name_the_prototype`), after which the object may inherit accessors from another
        prototype, and when a write through a value no name leads to may install an accessor under
        its key (`_key_written_for_no_owner`). Every access does, the establishing writes included,
        when an accessor may run on the object's prototype chain and receive the object as `this`,
        or at its own key the very function being stored there. That is so when the literal declares
        an accessor or a prototype
        (`refinery.lib.scripts.js.model.object_member_access_runs_accessor`); when the program
        writes the prototype chain of a plain object
        (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.chain_roots_unwritten`); when
        it holds code this analysis cannot read, which may install one anywhere
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.has_reflection_surface`), the term
        `refinery.lib.scripts.js.analysis.effects.EffectModel.read_chain_intact` asks of a plain
        read as well; and when an access of the object may hand out its prototype
        (`_may_hand_out_the_prototype`). An accessor installed through what that access yields lands
        on a prototype every later object of the same kind inherits, the objects later runs of the
        same code create included, so a point at the access alone would not order those.

        An accessor can receive the object at no other moment, since the object never escapes as
        a bare value. Nothing can call a function through the object before the access that hands
        the object over has run, so such an access is a point rather than a reason to refuse, for
        the reason a reflective surface is one.

        Kept per binding with the notes of what finding it read: what the binding is, holds and
        where it is read, the code around the literal and around each read, in the runs evaluating
        them, the names whose writes the scan is asked about, and the facts of the program.
        """
        return self._answers.hand_overs.answer(binding, lambda notes: self._compute_hand_over(binding, notes))

    def _compute_hand_over(self, binding: Binding, notes: ReadNotes) -> _HandOver | None:
        notes.read_name(binding)
        literal = self.model.singular_value(binding)
        if not isinstance(literal, JsObjectExpression):
            return None
        self.read_around(literal)
        if (
            binding.dynamic_refs
            or self.model.importer_may_run_first(binding)
            or self.model.named_by_the_host(binding)
        ):
            return None
        accesses: list[JsMemberExpression] = []
        for read in binding.reads:
            self.read_around(read)
            access = enclosing_member_access(read)
            if access is None:
                return None
            accesses.append(access)
        every_access_runs_code = (
            object_member_access_runs_accessor(literal)
            or not self.intrinsic_writes.chain_roots_unwritten(dict)
            or self.model.has_reflection_surface()
            or any(_may_hand_out_the_prototype(access) for access in accesses)
        )
        points: list[Node] = []
        reads: dict[str, list[Node]] = {}
        unnamed: list[Node] = []
        for access in accesses:
            if (
                every_access_runs_code
                or is_invocation_target(access)
                or _may_name_the_prototype(access)
                or self._key_written_for_no_owner(access)
            ):
                points.append(access)
            if is_simple_assignment_target(access):
                continue
            if (key := key_text(access)) is None:
                unnamed.append(access)
            else:
                reads.setdefault(key, []).append(access)
        return _HandOver(
            points,
            reads,
            unnamed,
            self.model.reflection_surface_sites(binding),
            binding.exported,
        )

    def _key_written_for_no_owner(self, access: JsMemberExpression) -> bool:
        """
        Whether a write through a value no name leads to may store the key *access* names on
        `Object.prototype`, under a key the scan bounds
        (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.written_for_no_owner`): an
        accessor installed so runs at the access, as `[].__proto__.__proto__` names that prototype
        through no name. An access under a key with no text is a point already
        (`_may_name_the_prototype`).
        """
        key = key_text(access)
        return key is not None and self.intrinsic_writes.written_for_no_owner('Object', key)

    def _runs_after(self, definition: Node, point: Node) -> bool:
        owner = self.activation_of(point)
        if (site := self._site_in(definition, owner)) is not None:
            return self._statement_completes_before(site, point)
        if owner is not self.model.root:
            return self._ordered(definition, owner)
        return False

    def _site_in(self, definition: Node, activation: Node | _HandOver) -> Node | None:
        """
        The node of *activation* whose completion orders *definition*: *definition* itself where
        *activation* runs it, and otherwise the call that runs a function *definition* stands in,
        climbing outward through such calls (`_lifts`). `None` where *activation* is not on that
        climb.
        """
        for site, owner in self._lifts(definition):
            if owner is activation:
                return site
        return None

    def _lifts(self, definition: Node) -> list[tuple[Node, Node]]:
        """
        *definition* with its activation, followed by every call it lifts to: where a function
        expression the program calls where it writes it holds the site so far, and every run of the
        function that returns rather than throws has evaluated the site
        (`_completes_before_exit`), the call has returned only after the site ran, so the call,
        in its own activation, orders the site for every point there. A generator or an `async`
        function returns before its body has run, and holds no such site; the statement evaluating
        the call must evaluate it whenever it completes (`_runs_with_its_node`). Kept per
        definition with the notes of what finding the calls read.
        """
        return self._answers.lifts.answer(definition, lambda _: self._compute_lifts(definition))

    def _compute_lifts(self, definition: Node) -> list[tuple[Node, Node]]:
        site = definition
        owner = self.activation_of(definition)
        lifts = [(site, owner)]
        while (call := self._call_returning_after(owner, site)) is not None:
            site = call
            owner = self.activation_of(call)
            lifts.append((site, owner))
        return lifts

    def _call_returning_after(self, owner: Node, site: Node) -> JsCallExpression | None:
        """
        The call that runs *owner* where the program writes it, a function expression that is no
        generator and not `async`, where every run of *owner* that returns rather than throws has
        evaluated *site* and the statement evaluating the call evaluates it whenever it completes;
        `None` where there is no such call. Finding the call reads the code around *owner*, in the
        run creating it.
        """
        if (
            not isinstance(owner, (JsFunctionExpression, JsArrowFunctionExpression))
            or is_generator_function(owner)
            or is_async_function(owner)
        ):
            return None
        self.read_around(owner)
        call = enclosing_operator(owner)
        if (
            not isinstance(call, JsCallExpression)
            or strip_parens(call.callee) is not owner
            or not self._completes_before_exit(owner, site)
            or not self._runs_with_its_node(call)
        ):
            return None
        return call

    def activation_of(self, element: Node) -> Node:
        """
        The run owner whose invocation evaluates *element*
        (`refinery.lib.scripts.js.analysis.evaluation.enclosing_run`), or the script root when no
        run owner does. This is the unit `runs_before_function` reasons about: a reference in a
        function's body *or its parameter defaults* runs when that function is invoked, and one in
        the initializer of a field when an instance is constructed, so each attributes to its run,
        never to the statement that merely declares it in the enclosing graph. Finding it reads the
        graph of that run (`refinery.lib.scripts.js.analysis.cfg.JsControlFlowModel.run_of`).
        """
        return self._runs.run_of(element)


def build_dominance(
    model: SemanticModel,
    control_flow: JsControlFlowModel | None = None,
    *,
    intrinsic_writes: IntrinsicWrites | None = None,
) -> DominanceModel:
    """
    Build the `DominanceModel` for a script's `refinery.lib.scripts.js.analysis.model.SemanticModel`,
    reusing *control_flow* and *intrinsic_writes* when the caller has them to share, or building
    fresh ones when they are `None`.
    """
    return DominanceModel(model, control_flow, intrinsic_writes=intrinsic_writes)
