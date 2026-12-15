"""
Recover sequential code from control-flow-flattened dispatchers.

Handles the sequential reordering pattern: a `while(true)` loop with `switch(t[i++])` where a
pre-defined array holds the execution sequence.
"""
from __future__ import annotations

from typing import NamedTuple

from refinery.lib.scripts import Node, Statement, set_body, set_child_list
from refinery.lib.scripts.js.analysis.cache import model_cache
from refinery.lib.scripts.js.analysis.completion import reaches_script_completion
from refinery.lib.scripts.js.analysis.model import SemanticModel
from refinery.lib.scripts.js.analysis.units import MODEL_UNITS
from refinery.lib.scripts.js.deobfuscation.helpers import (
    access_key,
    binding_has_references,
    is_while_true,
    preserve_script_end_value,
    string_value,
)
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsBlockStatement,
    JsBreakStatement,
    JsCallExpression,
    JsContinueStatement,
    JsIdentifier,
    JsMemberExpression,
    JsNumericLiteral,
    JsScript,
    JsSwitchCase,
    JsSwitchStatement,
    JsUpdateExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsWhileStatement,
)
from refinery.lib.scripts.js.numbers import js_number_to_string
from refinery.lib.scripts.js.options import preserves_script_return
from refinery.lib.scripts.js.strict import keeping_directives
from refinery.lib.scripts.unitpass import Reach


def _strip_trailing_flow(stmts: list[Statement]) -> list[Statement]:
    """
    Return a copy of the statement list with a trailing `continue` or `break` removed.
    """
    if not stmts:
        return []
    last = stmts[-1]
    if isinstance(last, (JsContinueStatement, JsBreakStatement)) and last.label is None:
        return stmts[:-1]
    return stmts


def _case_loops_back(stmts: list[Statement]) -> bool:
    """
    Whether a switch case runs on into the next dispatch iteration rather than leaving the loop: its
    body ends in a bare `continue`, which returns to the `while (true)` head. A case that ends in a
    bare `break`, or in neither, instead leaves the switch and falls to the loop's trailing `break`,
    so the loop completes with that case's own value rather than the `undefined` an exhausted dispatch
    washes in.
    """
    return bool(stmts) and isinstance(stmts[-1], JsContinueStatement) and stmts[-1].label is None


class _DispatcherMatch(NamedTuple):
    order_var: str
    counter_var: str
    case_map: dict[str, list[Statement]]
    loops_back: dict[str, bool]
    dispatch: Node


def _match_dispatcher(
    while_node: JsWhileStatement,
) -> _DispatcherMatch | None:
    """
    Test whether *while_node* is a CFF dispatcher. Returns a `_DispatcherMatch` or `None`.

    Expected structure::

        while (true) {
            switch (ORDER[COUNTER++]) {
                case 'N': ...; continue;
                ...
            }
            break;
        }
    """
    if not is_while_true(while_node):
        return None
    body = while_node.body
    if not isinstance(body, JsBlockStatement):
        return None
    stmts = body.body
    if len(stmts) != 2:
        return None
    switch = stmts[0]
    tail = stmts[1]
    if not isinstance(switch, JsSwitchStatement):
        return None
    if not isinstance(tail, JsBreakStatement):
        return None
    disc = switch.discriminant
    if not isinstance(disc, JsMemberExpression) or not disc.computed:
        return None
    if not isinstance(disc.object, JsIdentifier):
        return None
    order_var = disc.object.name
    prop = disc.property
    if not isinstance(prop, JsUpdateExpression):
        return None
    if prop.operator != '++' or prop.prefix:
        return None
    if not isinstance(prop.argument, JsIdentifier):
        return None
    counter_var = prop.argument.name
    case_map: dict[str, list[Statement]] = {}
    loops_back: dict[str, bool] = {}
    for case in switch.cases:
        if not isinstance(case, JsSwitchCase) or case.test is None:
            return None
        label = string_value(case.test)
        if label is None:
            if isinstance(case.test, JsNumericLiteral):
                label = js_number_to_string(case.test.value)
            else:
                return None
        loops_back[label] = _case_loops_back(case.body)
        case_map[label] = _strip_trailing_flow(case.body)
    return _DispatcherMatch(order_var, counter_var, case_map, loops_back, disc)


def _extract_order_sequence(node: Node | None) -> list[str] | None:
    """
    Extract the dispatch sequence from the order variable's initializer. Accepts an array literal
    of constants (the canonical form after simplification) or a `'...'['split']('|')` call (the
    raw obfuscator output, as fallback).
    """
    if isinstance(node, JsArrayExpression):
        result: list[str] = []
        for el in node.elements:
            s = string_value(el)
            if s is not None:
                result.append(s)
            elif isinstance(el, JsNumericLiteral):
                result.append(js_number_to_string(el.value))
            else:
                return None
        return result
    if not isinstance(node, JsCallExpression) or len(node.arguments) != 1:
        return None
    sep = string_value(node.arguments[0])
    if sep != '|':
        return None
    callee = node.callee
    if not isinstance(callee, JsMemberExpression):
        return None
    if access_key(callee) != 'split':
        return None
    obj = string_value(callee.object)
    if obj is None:
        return None
    return obj.split('|')


class _OrderSequenceInfo(NamedTuple):
    order_sequence: list[str]
    first_init_idx: int
    strip_declarators: tuple[JsVariableDeclarator, ...]


def _find_order_sequence(
    body: list[Statement],
    end_idx: int,
    order_var: str,
    counter_var: str,
) -> _OrderSequenceInfo | None:
    """
    Scan backwards from *end_idx* in *body* to find the initialization of the order array and the
    counter variable. Both may be declarators in a single multi-declarator `var` statement. Returns
    an `_OrderSequenceInfo` or `None`.
    """
    order_init_idx: int | None = None
    counter_init_idx: int | None = None
    order_sequence: list[str] | None = None
    order_decl: JsVariableDeclarator | None = None
    counter_decl: JsVariableDeclarator | None = None

    for i in range(end_idx - 1, -1, -1):
        stmt = body[i]
        if not isinstance(stmt, JsVariableDeclaration):
            continue
        for decl in stmt.declarations:
            if not isinstance(decl, JsVariableDeclarator) or not isinstance(decl.id, JsIdentifier):
                continue
            name = decl.id.name
            if name == counter_var and counter_decl is None:
                if isinstance(decl.init, JsNumericLiteral) and decl.init.value == 0:
                    counter_decl = decl
                    counter_init_idx = i
            elif name == order_var and order_decl is None:
                seq = _extract_order_sequence(decl.init)
                if seq is not None:
                    order_sequence = seq
                    order_decl = decl
                    order_init_idx = i
        if order_decl is not None and counter_decl is not None:
            break

    if (
        order_sequence is None
        or order_init_idx is None
        or counter_init_idx is None
        or order_decl is None
        or counter_decl is None
    ):
        return None
    first = min(order_init_idx, counter_init_idx)
    return _OrderSequenceInfo(order_sequence, first, (order_decl, counter_decl))


def _consumed_only_by_dispatcher(
    model: SemanticModel,
    match: _DispatcherMatch,
    info: _OrderSequenceInfo,
) -> bool:
    """
    Check that the order and counter variables are referenced only by the dispatcher machinery that
    the transform removes: their own declarators and the `ORDER[COUNTER++]` access. If any surviving
    statement (a sibling declarator, an inlined case body, code before or after the loop) still
    reads them, recovery would leave a dangling reference, so the dispatcher must be left untouched.
    """
    removed = (*info.strip_declarators, match.dispatch)
    exclude_ids = {id(n) for node in removed for n in node.walk()}
    for declarator in info.strip_declarators:
        binding = (
            model.declarator_store_binding(declarator.id)
            if isinstance(declarator.id, JsIdentifier)
            else None
        )
        if binding_has_references(model, binding, exclude_ids=exclude_ids):
            return False
    return True


class JsControlFlowUnflattening(UnitTransformer):
    """
    Detect and recover CFF dispatchers in function bodies and script-level code.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.unitpass`): the look at a unit recovers the dispatchers
    standing in the statement lists of its code (the program's list of top-level statements, and the
    blocks of any other unit), the lists inside another first. The look at the program reads the
    statements of the top-level list, units of their own; no look reads the code of a function, a
    static block or the initializer of a field nested in its unit.

    A dispatcher whose last dispatched case runs on with a bare `continue` exhausts its order array,
    matches no case, and completes `undefined`; a last case that instead leaves the switch reaches the
    loop's own trailing `break` and completes with that case's value. Under `preserve_script_return`
    the recovered straight-line code holds the script's completion at `undefined` only in the former
    case — decided per dispatcher by whether the last dispatched case loops back — where the dispatcher
    stood at the completion position and the recovered tail would otherwise answer with a value.
    """

    reach = Reach.NESTED
    nested_stops = MODEL_UNITS.nested_kinds
    asks = True

    def __init__(self):
        super().__init__()
        self._root: JsScript | None = None

    def look(self, program: Node, unit: Node) -> None:
        """
        Recover the dispatchers in the program's list of top-level statements where *unit* is the
        program, and in every block of the code of *unit* otherwise, the lists inside another first.
        """
        if not isinstance(program, JsScript):
            return
        self._root = program
        holders = [node for node in self.code_of(unit) if isinstance(node, (JsScript, JsBlockStatement))]
        for holder in reversed(holders):
            self._process_body(holder, holder.body)

    def _process_body(self, parent: Node, body: list[Statement]) -> None:
        i = 0
        while i < len(body):
            stmt = body[i]
            if not isinstance(stmt, JsWhileStatement):
                i += 1
                continue
            match = _match_dispatcher(stmt)
            if match is None:
                i += 1
                continue
            order_info = _find_order_sequence(body, i, match.order_var, match.counter_var)
            if order_info is None:
                i += 1
                continue
            if not all(label in match.case_map for label in order_info.order_sequence):
                i += 1
                continue
            assert self._root is not None
            model = model_cache(self, self._root).model
            if not _consumed_only_by_dispatcher(model, match, order_info):
                i += 1
                continue
            recovered: list[Statement] = []
            for j in range(order_info.first_init_idx, i):
                decl_stmt = body[j]
                if isinstance(decl_stmt, JsVariableDeclaration):
                    remaining = [
                        d for d in decl_stmt.declarations
                        if all(d is not s for s in order_info.strip_declarators)
                    ]
                    if not remaining:
                        continue
                    if len(remaining) != len(decl_stmt.declarations):
                        set_child_list(decl_stmt, 'declarations', remaining)
                recovered.append(decl_stmt)
            for label in order_info.order_sequence:
                recovered.extend(match.case_map[label])
            if preserves_script_return(self.options):
                last_label = order_info.order_sequence[-1] if order_info.order_sequence else None
                recovered = preserve_script_end_value(
                    recovered,
                    returns_undefined=last_label is None or match.loops_back[last_label],
                    reaches_completion=reaches_script_completion(stmt, self._root),
                )
            replacement = body[:order_info.first_init_idx] + recovered + body[i + 1:]
            set_body(parent, keeping_directives(parent, replacement))
            self.mark_changed()
            i = order_info.first_init_idx + len(recovered)
