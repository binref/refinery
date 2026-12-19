"""
The obfuscator converts statement sequences into calls to a self-disabling no-op function whose
arguments carry all side effects. This transformer detects the pattern structurally, expands the
calls that reach such a function back into individual statements, and removes the declaration where
the expansion left nothing that reads it.

Which calls reach it is a question about the binding the wrapper declares and never about the name
it answers to, and every part of that question is settled before anything is rewritten:
`refinery.lib.scripts.js.deobfuscation.helpers.self_disabling_wrapper_calls` holds the rule, which
the template matcher asks too.
"""
from __future__ import annotations

from functools import partial
from typing import NamedTuple

from refinery.lib.scripts import (
    Expression,
    Node,
    _remove_from_parent,
    _replace_in_parent,
    owning_list,
    set_child_list,
)
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.completion import reaches_script_completion
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import (
    BatchedUnitTransformer,
    declares_a_self_disabling_wrapper,
    has_the_code_of_a_self_disabling_wrapper,
    outermost_first,
    self_disabling_wrapper_calls,
)
from refinery.lib.scripts.js.model import (
    JsCallExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsNumericLiteral,
    JsScript,
    JsSequenceExpression,
    JsSpreadElement,
    JsUnaryExpression,
)
from refinery.lib.scripts.js.options import preserves_script_return


class _Wrapper(NamedTuple):
    """
    A self-disabling wrapper declaration of *program* and every call that reaches it.

    The calls are the nodes themselves rather than a question asked again later, because the
    rewrite moves them: the declaration goes exactly when every one of them was expanded, and that
    is a question about the calls this list named before anything moved. The list is never empty, so
    that answer is never one no call was asked for.
    """
    program: JsScript
    declaration: JsFunctionDeclaration
    calls: list[JsCallExpression]


def _admitted_wrapper(cache: ModelCache, program: JsScript, node: JsFunctionDeclaration) -> _Wrapper | None:
    """
    The self-disabling wrapper *node* declares, with the calls that reach it, where the pass may
    expand them, and `None` otherwise.

    A wrapper whose call answers a promise or a generator object is refused: expanding one call site
    takes the body that disables the wrapper with it, so a call left standing beside an expanded one
    answers a promise where the input answered `undefined`. This is decided per declaration and
    poisons no plain wrapper elsewhere that happens to answer to the same name.
    """
    if not declares_a_self_disabling_wrapper(node):
        return None
    assert node.id is not None
    if (binding := cache.model.binding_of(node.id)) is None:
        return None
    if not (calls := self_disabling_wrapper_calls(cache.model, binding)):
        return None
    return _Wrapper(program, node, calls)


class JsAssignmentsAsFunctionArgs(BatchedUnitTransformer[_Wrapper]):
    """
    Detect self-disabling wrapper functions and expand the call sites that reach one: a call in
    statement position becomes the individual argument statements, and a call embedded in a larger
    expression becomes the equivalent comma sequence in place, so evaluation order is preserved.

    The pass looks at one unit of the semantic model at a time and decides in a batch
    (`refinery.lib.scripts.js.deobfuscation.helpers.BatchedUnitTransformer`): it decides about a
    wrapper in the look at its declaration. A function whose code does not have the shape of a
    wrapper
    (`refinery.lib.scripts.js.deobfuscation.helpers.has_the_code_of_a_self_disabling_wrapper`) is
    decided reading that code alone; which calls reach a wrapper and whether it may be expanded at
    all read the whole program
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`). The calls
    are expanded once the last look of the sweep ends, the outermost first whichever wrapper each
    reaches, as one walk over the program expanded them: a call standing in an argument of another
    becomes a statement of its own once that one is expanded. Where a call is expanded is decided
    when it is, and no decision of the sweep reads the calls of another wrapper.
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})
    looks_at = (JsFunctionDeclaration,)

    @staticmethod
    def _sequence_lowering(arguments: list[Expression]) -> Expression:
        """
        The value a self-disabling wrapper call `W(a, b)` computes — its arguments evaluated left to
        right, then `undefined` — expressed in place so nothing is reordered: the comma sequence
        `(a, b, void 0)`, or a bare `void 0` when there are no arguments.
        """
        void_0 = JsUnaryExpression(operator='void', operand=JsNumericLiteral(value=0, raw='0'))
        if not arguments:
            return void_0
        return JsSequenceExpression(expressions=[*arguments, void_0])

    def _expand(self, call: JsCallExpression, root: JsScript) -> bool:
        """
        Expand one call to the statements or the sequence it is worth, and report whether it was.

        A spread argument is neither a statement nor a sequence operand, and a statement its own
        list does not hold cannot be spliced into; either way the call stays, and the wrapper it
        reaches stays with it. Which list holds it is `refinery.lib.scripts.owning_list`'s answer,
        the same one `refinery.lib.scripts._remove_from_parent` would reach, so a statement position
        this pass can splice is exactly one a removal could take the statement from. A replacement
        that finds no slot is the same answer. A statement whose value may be the one the script
        ends on, where that value is kept (`preserve_script_return`), becomes the sequence, which
        ends on `undefined` as the call did.
        """
        if any(isinstance(arg, JsSpreadElement) for arg in call.arguments):
            return False
        parent = call.parent
        if (
            isinstance(parent, JsExpressionStatement)
            and (held := owning_list(parent)) is not None
            and not (preserves_script_return(self.options) and reaches_script_completion(parent, root))
        ):
            block, attribute = held
            body = getattr(block, attribute)
            index = next(i for i, item in enumerate(body) if item is parent)
            statements = [JsExpressionStatement(expression=arg) for arg in call.arguments]
            set_child_list(block, attribute, [*body[:index], *statements, *body[index + 1:]])
            return True
        return _replace_in_parent(call, self._sequence_lowering(call.arguments))

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript) or not isinstance(unit, JsFunctionDeclaration):
            return
        cache = model_cache(self, program)
        model = cache.model
        if not model.reading_the_code_below(unit, partial(has_the_code_of_a_self_disabling_wrapper, unit)):
            return
        if (wrapper := model.reading_the_whole_program(partial(_admitted_wrapper, cache, program, unit))) is not None:
            self._submit(wrapper)

    def _apply_plans(self) -> None:
        """
        Expand the calls of every wrapper the batch holds, the outermost call first whichever
        wrapper it reaches, remove each declaration whose calls were all expanded, and hold none.
        """
        plans, self._plans = self._plans, []
        wrapper_of = {call: wrapper for wrapper in plans for call in wrapper.calls}
        expanded: dict[JsFunctionDeclaration, list[bool]] = {wrapper.declaration: [] for wrapper in plans}
        for call in outermost_first(wrapper_of):
            wrapper = wrapper_of[call]
            expanded[wrapper.declaration].append(self._expand(call, wrapper.program))
        for wrapper in plans:
            done = expanded[wrapper.declaration]
            if not any(done):
                continue
            self.mark_changed()
            if all(done):
                _remove_from_parent(wrapper.declaration)
