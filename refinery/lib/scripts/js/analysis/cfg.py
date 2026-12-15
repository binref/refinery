"""
JavaScript's contribution to the shared control-flow substrate: which node types are which
control-flow shape, and where the parts of each are stored.

Everything structural — the graph, the frontier threading, the jump-target and handler stacks, and
the shapes themselves — lives in `refinery.lib.scripts.analysis.cfg`. What remains here is
`_Builder.statement`, the recognition of `Js*` node types, and the accessors that pull a construct
apart. Three of the shape parameters are answered from JavaScript semantics rather than from syntax:
`switch` falls through from one case to the next, an unlabelled `break` may leave a `switch` as well
as a loop, and a `catch` carries no type filter, so a throw the guarded block makes gets past it only
where binding the caught value can itself throw — see `_catch_may_rethrow`.
"""
from __future__ import annotations

from typing import Iterator, Sequence

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.cfg import (
    ArmFlow,
    CfgBuilder,
    CfgNode,
    ControlFlowGraph,
    ControlFlowModel,
    ElementLocator,
)
from refinery.lib.scripts.analysis.units import UnitTree, reached_units
from refinery.lib.scripts.js.analysis.changes import FlowChange
from refinery.lib.scripts.js.analysis.evaluation import enclosing_run, evaluated_later
from refinery.lib.scripts.js.analysis.reads import ReadKind, read_path
from refinery.lib.scripts.js.analysis.units import RUN_UNITS
from refinery.lib.scripts.js.model import (
    LOOP_NODES,
    JsArrayPattern,
    JsBlockStatement,
    JsBreakStatement,
    JsCatchClause,
    JsContinueStatement,
    JsDoWhileStatement,
    JsExportNamedDeclaration,
    JsForInStatement,
    JsForOfStatement,
    JsForStatement,
    JsIfStatement,
    JsLabeledStatement,
    JsObjectPattern,
    JsReturnStatement,
    JsScript,
    JsStaticBlock,
    JsSwitchCase,
    JsSwitchStatement,
    JsThrowStatement,
    JsTryStatement,
    JsVariableDeclaration,
    JsWhileStatement,
    JsWithStatement,
)
from refinery.lib.scripts.modelcache import ChangeSet

__all__ = [
    'CfgNode',
    'ControlFlowGraph',
    'ControlFlowModel',
    'ElementLocator',
    'JsControlFlowModel',
    'build_cfg',
    'build_control_flow',
    'build_control_flow_model',
    'control_flow_models_agree',
    'evaluated_part',
    'update_control_flow_model',
]


def _catch_may_rethrow(handler: JsCatchClause | None) -> bool:
    """
    Whether a throw offered to *handler* may still reach whatever guards the construct.

    A `catch` carries no type filter, so the clause always matches and the throw stops there — with
    one exception, which is why this is a question rather than a constant. Binding the caught value
    is a destructuring assignment when the parameter is a pattern, and destructuring evaluates:
    `catch ({ a })` over a thrown `null` throws again while binding, and that second throw leaves
    the construct. A plain identifier binds by name and an omitted parameter binds nothing, so
    neither can.
    """
    if handler is None:
        return False
    return isinstance(handler.param, (JsObjectPattern, JsArrayPattern))


def _label_name(statement: Node) -> str | None:
    label = getattr(statement, 'label', None)
    return label.name if label is not None else None


def _label_chain(statement: JsLabeledStatement) -> tuple[list[str], Node | None]:
    """
    The labels written in front of a statement, outermost first, and the statement they label. In
    `a: b: while (…)` both name the loop, and `continue a` continues it.
    """
    labels: list[str] = []
    body: Node | None = statement
    while isinstance(body, JsLabeledStatement):
        if (name := _label_name(body)) is not None:
            labels.append(name)
        body = body.body
    return labels, body


class _Builder(CfgBuilder):
    """
    The JavaScript dispatch over `refinery.lib.scripts.analysis.cfg.CfgBuilder`.
    """

    def body_blocks(self, owner: Node) -> Sequence[Sequence[Node]]:
        """
        The one block a JavaScript body is. A concise arrow function's body is an expression rather
        than a block, and it is reported as the single statement it evaluates, as the initializer of
        a field is.
        """
        if isinstance(owner, JsScript):
            return [list(owner.body)]
        body = getattr(owner, 'body', None)
        if isinstance(body, JsBlockStatement):
            return [list(body.body)]
        if isinstance(body, Node):
            return [[body]]
        return [[part for part in owner.children() if evaluated_later(owner, part)]]

    def statement(self, statement: Node, frontier: list[CfgNode]) -> list[CfgNode]:
        if isinstance(statement, JsBlockStatement):
            return self.sequence(statement.body, frontier)
        if isinstance(statement, JsIfStatement):
            arms: list[Node | None] = [statement.consequent]
            if statement.alternate is not None:
                arms.append(statement.alternate)
            return self.branch_on(
                statement, arms, frontier, exhaustive=statement.alternate is not None)
        if isinstance(statement, JsWhileStatement):
            return self.loop_head_tested(statement, statement.body, frontier)
        if isinstance(statement, JsDoWhileStatement):
            return self.loop_tail_tested(statement, statement.body, frontier)
        if isinstance(statement, JsForStatement):
            return self.loop_counted(
                statement.init, statement.test, statement.update, statement.body, frontier)
        if isinstance(statement, (JsForInStatement, JsForOfStatement)):
            return self.loop_over(
                statement, statement.right, statement.left, statement.body, frontier)
        if isinstance(statement, JsSwitchStatement):
            return self._switch(statement, frontier)
        if isinstance(statement, JsTryStatement):
            handler = statement.handler
            finalizer = statement.finalizer
            return self.guarded(
                statement.block,
                [(handler, handler.body)] if handler is not None else (),
                finalizer,
                list(finalizer.body) if finalizer is not None else (),
                frontier,
                escapes=_catch_may_rethrow(handler),
            )
        if isinstance(statement, JsLabeledStatement):
            labels, body = _label_chain(statement)
            return self.labelled(
                labels,
                body,
                frontier,
                binds_to_body=isinstance(body, (*LOOP_NODES, JsSwitchStatement)),
            )
        if isinstance(statement, JsReturnStatement):
            return self.terminate(statement, frontier, exceptional=False)
        if isinstance(statement, JsThrowStatement):
            return self.terminate(statement, frontier, exceptional=True)
        if isinstance(statement, JsBreakStatement):
            return self.jump_out(statement, _label_name(statement), frontier)
        if isinstance(statement, JsContinueStatement):
            return self.jump_back(statement, _label_name(statement), frontier)
        if isinstance(statement, JsWithStatement):
            node = self.node(statement)
            self.link(frontier, node)
            return self.statement(statement.body, [node]) if statement.body else [node]
        if (declaration := _declaration_of(statement)) is not None:
            return self._in_steps(statement, declaration, frontier)
        return self.opaque(statement, frontier)

    def evaluated(self, element: Node, frontier: list[CfgNode]) -> list[CfgNode]:
        if isinstance(element, JsVariableDeclaration):
            return self._in_steps(element, element, frontier)
        return super().evaluated(element, frontier)

    def _in_steps(
        self,
        element: Node,
        declaration: JsVariableDeclaration,
        frontier: list[CfgNode],
    ) -> list[CfgNode]:
        """
        The nodes of *element*, which evaluates *declaration*: its declarators run one after the
        other, so each but the last is a node of its own, and the node of *element* evaluates the
        last one (`evaluated_part`). In `var s = '…', t = f(s);` the store of `s` completes before
        `t` is computed.
        """
        for declarator in declaration.declarations[:-1]:
            frontier = self.opaque(declarator, frontier)
        return self.opaque(element, frontier)

    def _switch(self, statement: JsSwitchStatement, frontier: list[CfgNode]) -> list[CfgNode]:
        cases = [case for case in statement.cases if isinstance(case, JsSwitchCase)]
        if len(cases) != len(statement.cases):
            return self.opaque(statement, frontier)
        arms: list[Sequence[Node]] = [list(case.body) for case in cases]
        exhaustive = any(case.test is None for case in cases)
        return self.dispatch(
            statement, arms, frontier, arm_flow=ArmFlow.SEQUENTIAL, exhaustive=exhaustive)


def _declaration_of(statement: Node) -> JsVariableDeclaration | None:
    """
    The declaration *statement* evaluates where it is one, standing alone or under `export`.
    """
    declared = statement.declaration if isinstance(statement, JsExportNamedDeclaration) else statement
    return declared if isinstance(declared, JsVariableDeclaration) else None


def evaluated_part(graph: ControlFlowGraph, element: Node) -> Node:
    """
    What the node of *element* evaluates itself: the last declarator of a declaration, standing
    alone, under `export` or in a `for` head, whose other declarators are nodes of their own
    (`_Builder._in_steps`), and *element* otherwise. Every reader of what a node evaluates asks
    here, so a node standing for part of a statement is never judged by the whole of it.
    """
    declaration = _declaration_of(element) or element
    if (
        isinstance(declaration, JsVariableDeclaration)
        and len(declaration.declarations) > 1
        and graph.node_of(declaration.declarations[0]) is not None
    ):
        return declaration.declarations[-1]
    return element


def build_cfg(owner: Node) -> ControlFlowGraph:
    """
    Build the control-flow graph of *owner*, a `refinery.lib.scripts.js.model.JsScript` or a
    function node, over its own body without descending into nested function bodies.
    """
    return _Builder(owner).build()


class JsControlFlowModel(ControlFlowModel):
    """
    The `refinery.lib.scripts.analysis.cfg.ControlFlowModel` of a script, with *units*, the
    `refinery.lib.scripts.analysis.units.UnitTree` of its runs
    (`refinery.lib.scripts.js.analysis.units.RUN_UNITS`): the script and every run owner. The graphs
    come in the order of that tree, which is source order, every owner before the owners nested in
    it. `update_control_flow_model` reads the tree to tell which owners an edit reached, and
    *change* is the report of the update that made the model, or of none where it was built
    (`refinery.lib.scripts.js.analysis.changes.FlowChange`). The report describes updates, not the
    tree, so a reader standing at an earlier one reads it after the tree moved on (`report_of`).

    A graph is handed out only by the finders here, each a read of the graph of its owner
    (`refinery.lib.scripts.js.analysis.reads.ReadKind.GRAPH`): what is worked out from a graph
    reads it, and is to be worked out again where an update builds the graph again or drops it. A
    finder that places an element nowhere read the graph of the run evaluating it, which an edit
    placing it there builds again (`_run_evaluating`).
    """

    def __init__(
        self,
        graphs: dict[int, ControlFlowGraph],
        units: UnitTree,
        locator: ElementLocator | None = None,
        change: FlowChange | None = None,
    ):
        super().__init__(graphs, evaluated_later, locator)
        self.units = units
        self._change = FlowChange() if change is None else change

    @read_path(ReadKind.GRAPH, subject='owner')
    def graph_of(self, owner: Node) -> ControlFlowGraph | None:
        return super().graph_of(owner)

    @read_path(ReadKind.GRAPH)
    def graph_around(self, statement: Node) -> ControlFlowGraph | None:
        return super().graph_around(statement)

    def draws(self, holder: Node) -> bool:
        """
        Whether the graphs draw the code *holder* holds: every node but a static block of a class,
        whose statements no graph has a node for.
        """
        return not isinstance(holder, JsStaticBlock)

    @read_path(ReadKind.GRAPH)
    def node_of(self, element: Node) -> CfgNode | None:
        node = super().node_of(element)
        self.graph_of(self._run_evaluating(element) if node is None else node.graph.owner)
        return node

    @read_path(ReadKind.GRAPH)
    def locate(self, element: Node) -> tuple[ControlFlowGraph, CfgNode] | None:
        located = super().locate(element)
        self.graph_of(self._run_evaluating(element) if located is None else located[0].owner)
        return located

    @read_path(ReadKind.GRAPH)
    def run_of(self, element: Node) -> Node:
        """
        The owner of the run that evaluates *element*: a function, a field that runs at each
        construction, or the script. Finding it climbs the own code of that run, which its graph is
        drawn from, so it reads that graph.
        """
        run = self._run_evaluating(element)
        self.graph_of(run)
        return run

    def _run_evaluating(self, element: Node) -> Node:
        """
        The owner of the run that evaluates *element*: a function, a field that runs at each
        construction, or the script.
        """
        return enclosing_run(element) or self.units.root

    def owners(self) -> Iterator[Node]:
        """
        The owner of every graph, in the order of the graphs; reading a graph of one of them is
        a read of it (`graph_of`).
        """
        for graph in self.graphs.values():
            yield graph.owner


def build_control_flow(root: JsScript) -> dict[int, ControlFlowGraph]:
    """
    Build one control-flow graph for the script and one for each run owner, a function or a field
    with an initializer (`refinery.lib.scripts.js.analysis.evaluation.owns_a_run`), keyed by the
    owner node's identity.
    """
    return build_control_flow_model(root).graphs


def build_control_flow_model(root: JsScript) -> JsControlFlowModel:
    """
    Build the `JsControlFlowModel` for a script root — the shared control-flow layer the
    `refinery.lib.scripts.js.analysis.dominance.DominanceModel` and
    `refinery.lib.scripts.js.analysis.liveness.LivenessModel` consume.
    """
    units = UnitTree.of(root, RUN_UNITS)
    return JsControlFlowModel({id(owner): build_cfg(owner) for owner in units.units}, units)


def update_control_flow_model(model: JsControlFlowModel, changes: ChangeSet) -> JsControlFlowModel:
    """
    The `JsControlFlowModel` of the script as it stands, made from *model*, the one built at the
    epoch *changes* names, whose element locator it takes over: *model* is not read again
    (`refinery.lib.scripts.modelcache.KeptSlot`). A graph depends on its owner's run alone, so a
    graph is built again only for an owner an edit since then reached and for an owner *model* does
    not have (`refinery.lib.scripts.analysis.units.reached_units`); every other graph is the one
    *model* holds, and the graphs of the owners no longer in the tree are left out.
    """
    update = reached_units(model.units, changes.since)
    rebuilt = {id(owner) for owner in (*update.reached, *update.new)}
    old_graphs = model.graphs
    graphs: dict[int, ControlFlowGraph] = {}
    added: list[ControlFlowGraph] = []
    for owner in update.units.units:
        if id(owner) in rebuilt:
            graph = build_cfg(owner)
            added.append(graph)
        else:
            graph = old_graphs[id(owner)]
        graphs[id(owner)] = graph
    dropped = [graph for key, graph in old_graphs.items() if graphs.get(key) is not graph]
    locator = model.locator
    locator.update(dropped, added)
    change = FlowChange(frozenset(graph.owner for graph in (*dropped, *added)))
    report_of(model).later = change
    return JsControlFlowModel(graphs, update.units, locator, change)


def report_of(model: JsControlFlowModel) -> FlowChange:
    """
    The report of the update that made *model* (`JsControlFlowModel`), readable after the tree moved
    past the version *model* describes.
    """
    return model._change


def control_flow_models_agree(a: JsControlFlowModel, b: JsControlFlowModel) -> bool:
    """
    Whether two control-flow models of one tree are the same: the same owners in the same order and
    nested alike, every graph the same
    (`refinery.lib.scripts.analysis.cfg.ControlFlowGraph.same_as`), and every element placed in the
    graph of the same owner.
    """
    if list(a.graphs) != list(b.graphs) or not a.units.same_as(b.units):
        return False
    if not all(x.same_as(y) for x, y in zip(a.graphs.values(), b.graphs.values())):
        return False
    return a.locator.same_as(b.locator)
