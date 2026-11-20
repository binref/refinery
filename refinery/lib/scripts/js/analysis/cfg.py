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

from typing import Sequence

from refinery.lib.scripts import Node, edited_since, tree_version
from refinery.lib.scripts.analysis.cfg import (
    ArmFlow,
    CfgBuilder,
    CfgNode,
    ControlFlowGraph,
    ControlFlowModel,
    ElementLocator,
)
from refinery.lib.scripts.js.analysis.evaluation import enclosing_run, evaluated_later, owns_a_run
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


def _nested_owners(owner: Node) -> tuple[Node, ...]:
    """
    The run owners (`refinery.lib.scripts.js.analysis.evaluation.owns_a_run`) below *owner* that no
    other owner between them and *owner* holds, in the order `refinery.lib.scripts.Node.walk` meets
    them.
    """
    found: list[Node] = []
    stack = list(owner.children())
    while stack:
        node = stack.pop()
        if owns_a_run(node):
            found.append(node)
        else:
            stack.extend(node.children())
    return tuple(found)


def _owner_above(site: Node, root: Node) -> Node:
    """
    The nearest run owner strictly above *site*, or the script.
    """
    node = site.parent
    while node is not None and not owns_a_run(node):
        node = node.parent
    return root if node is None else node


class JsControlFlowModel(ControlFlowModel):
    """
    The `refinery.lib.scripts.analysis.cfg.ControlFlowModel` of a script, with the tree of its run
    owners: `nested` holds, for the script and for every owner, the owners below it that no other
    owner between them holds. The graphs come in the order of this tree, every owner before the
    owners nested in it, which is the order in which `refinery.lib.scripts.Node.walk` meets them.
    `update_control_flow_model` reads the tree to tell which owners an edit can have moved.
    """

    def __init__(
        self,
        graphs: dict[int, ControlFlowGraph],
        nested: dict[int, tuple[Node, ...]],
        locator: ElementLocator | None = None,
    ):
        super().__init__(graphs, evaluated_later, locator)
        self.nested = nested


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
    graphs: dict[int, ControlFlowGraph] = {}
    nested: dict[int, tuple[Node, ...]] = {}
    stack: list[Node] = [root]
    while stack:
        owner = stack.pop()
        graphs[id(owner)] = build_cfg(owner)
        inner = nested[id(owner)] = _nested_owners(owner)
        stack.extend(reversed(inner))
    return JsControlFlowModel(graphs, nested)


def update_control_flow_model(model: JsControlFlowModel, changes: ChangeSet) -> JsControlFlowModel:
    """
    The `JsControlFlowModel` of the script as it stands, made from *model*, the one built at the
    epoch *changes* names, whose element locator it takes over: *model* is not read again
    (`refinery.lib.scripts.modelcache.KeptSlot`). A graph depends on its owner's run alone, so a
    graph is built again only for an owner an edit since then can have changed; every other graph
    is the one *model* holds.

    The edits are found through their marks (`refinery.lib.scripts.edited_since`). An edit at a
    site changes the graph of the run that evaluates the site
    (`refinery.lib.scripts.js.analysis.evaluation.enclosing_run`, or the script's), and the graph of
    the site itself when it owns a run. It can change which owners are nested in the nearest owner
    strictly above the site, and in the site when it owns a run: the nested owners of these, and of
    every owner *model* does not know, are found again by walking the tree down to the next owners.
    Building a node is no edit, so a node built around edited code carries no mark of the edit, and
    the search from the script does not reach the edit through it; an owner met in such a walk that
    *model* knows and that is marked as edited below since then is searched in turn. The owners no
    walk reaches any more are left out.
    """
    root = changes.root
    since = changes.since
    old_graphs = model.graphs
    rebuilt: set[int] = set()
    rewalked: set[int] = set()
    sites: set[int] = set()

    def known(owner: Node) -> bool:
        graph = old_graphs.get(id(owner))
        return graph is not None and graph.owner is owner

    def note(start: Node) -> None:
        for site in edited_since(start, since):
            if id(site) in sites:
                continue
            sites.add(id(site))
            run = enclosing_run(site)
            rebuilt.add(id(root if run is None else run))
            if owns_a_run(site):
                rebuilt.add(id(site))
                rewalked.add(id(site))
            rewalked.add(id(_owner_above(site, root)))

    note(root)
    nested: dict[int, tuple[Node, ...]] = {}
    order: list[Node] = []
    stack: list[Node] = [root]
    while stack:
        owner = stack.pop()
        order.append(owner)
        if id(owner) in rewalked or not known(owner):
            inner = _nested_owners(owner)
            for node in inner:
                if known(node) and tree_version(node) > since:
                    note(node)
        else:
            inner = model.nested[id(owner)]
        nested[id(owner)] = inner
        stack.extend(reversed(inner))
    graphs: dict[int, ControlFlowGraph] = {}
    added: list[ControlFlowGraph] = []
    for owner in order:
        if id(owner) in rebuilt or not known(owner):
            graph = build_cfg(owner)
            added.append(graph)
        else:
            graph = old_graphs[id(owner)]
        graphs[id(owner)] = graph
    dropped = [graph for key, graph in old_graphs.items() if graphs.get(key) is not graph]
    locator = model.locator
    locator.update(dropped, added)
    return JsControlFlowModel(graphs, nested, locator)


def control_flow_models_agree(a: JsControlFlowModel, b: JsControlFlowModel) -> bool:
    """
    Whether two control-flow models of one tree are the same: the same owners in the same order and
    nested alike, every graph the same
    (`refinery.lib.scripts.analysis.cfg.ControlFlowGraph.same_as`), and every element placed in the
    graph of the same owner.
    """
    if list(a.graphs) != list(b.graphs) or list(a.nested) != list(b.nested):
        return False
    if not all(x.same_as(y) for x, y in zip(a.graphs.values(), b.graphs.values())):
        return False
    for key, inner in a.nested.items():
        other = b.nested[key]
        if len(inner) != len(other) or any(x is not y for x, y in zip(inner, other)):
            return False
    return a.locator.same_as(b.locator)
