"""
The two ways a JavaScript program is cut into units (`refinery.lib.scripts.analysis.units`).

`RUN_UNITS` are the runs the control-flow graphs are drawn for: the script and every node a part of
which is evaluated at a time of its own (`refinery.lib.scripts.js.analysis.evaluation.owns_a_run`),
which is a function, or a field that is not `static` and has an initializer. A unit covers the parts
evaluated in its run (`refinery.lib.scripts.js.analysis.evaluation.enclosing_run`).

`MODEL_UNITS` are the parts the semantic model is built from: every top-level statement and every
closure home, which is a function, a static block, or the initializer of a field that is not
`static`. A `static` field's initializer runs with its class, in the scope around it, and is no
unit. A function covers its parameters and its body, and a function expression its own name too; a
static block covers its statements and a field its initializer. A top-level statement covers all of
itself down to the units nested in it, the name of a function it declares included. Below the top,
the name of a function declaration, the key and decorators of a field and the heritage of a class
belong to the unit around them.
"""
from __future__ import annotations

from refinery.lib.scripts import Node
from refinery.lib.scripts.analysis.units import UnitRule
from refinery.lib.scripts.js.analysis.evaluation import RUN_HOLDERS, evaluated_later, owns_a_run
from refinery.lib.scripts.js.model import (
    JsArrowFunctionExpression,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsPropertyDefinition,
    JsStaticBlock,
)

__all__ = [
    'MODEL_UNITS',
    'RUN_UNITS',
    'stands_at_the_top',
]

_CLOSURE_HOMES = (
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsArrowFunctionExpression,
    JsStaticBlock,
)


def stands_at_the_top(node: Node) -> bool:
    """
    Whether *node* is a statement at the top of its program, which `MODEL_UNITS` makes a unit that
    covers all of itself.
    """
    parent = node.parent
    return parent is not None and parent.is_program


def _is_model_unit(node: Node) -> bool:
    if isinstance(node, _CLOSURE_HOMES):
        return True
    if isinstance(node, JsPropertyDefinition):
        return owns_a_run(node)
    return stands_at_the_top(node)


def _covers_in_the_model(holder: Node, part: Node) -> bool:
    if stands_at_the_top(holder):
        return True
    if isinstance(holder, JsFunctionDeclaration):
        return part is not holder.id
    if isinstance(holder, _CLOSURE_HOMES):
        return True
    return isinstance(holder, JsPropertyDefinition) and evaluated_later(holder, part)


RUN_UNITS = UnitRule(owns_a_run, evaluated_later, tuple(RUN_HOLDERS))
"""
The runs of the control-flow graphs.
"""

MODEL_UNITS = UnitRule(_is_model_unit, _covers_in_the_model, (*_CLOSURE_HOMES, JsPropertyDefinition))
"""
The units of the semantic model.
"""
