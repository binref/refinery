"""
Unwrap a function the whole script exists to call once.

A one-shot wrapper is a function declaration at the script's top level whose only reference is a
bare statement, at that same top level, invoking it. The body is the payload; the declaration and
the invocation are the machinery. This pass moves the body to the invocation and deletes both in
one edit.
"""
from __future__ import annotations

from functools import partial

from refinery.lib.scripts import Node, set_body, set_value
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.completion import reaches_script_completion
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    is_direct_eval_call,
    own_arguments_binding,
    references_new_target,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation.helpers import (
    body_returns_undefined,
    host_landing_names,
    inlined_declarations_safe,
    nothing_still_names,
    preserve_script_end_value,
    references_receiver_this,
    rename_bindings,
    sanitize_inlined_body,
    walk_scope,
)
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    JsCallExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsIdentifier,
    JsScript,
    Statement,
)
from refinery.lib.scripts.js.options import preserves_script_return
from refinery.lib.scripts.js.strict import declares_use_strict


class JsSingleUseFunctionInliner(UnitTransformer):
    """
    Move the body of a top-level function the script invokes exactly once to that invocation. A
    plain call at statement position discards the completion value, so the move keeps every
    observable the body produces; what it changes is only where the body's own bindings live, and
    the move is admitted exactly where that changes nothing a name can tell.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.unitpass`) and decides about a function declared at the
    top in the look at its declaration: one that takes no parameters and whose name is read once
    and written nowhere is decided reading the whole program
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`), and the
    move is made in that look, its last step, so no model answer is read after the rewrite.
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})
    looks_at = (JsFunctionDeclaration,)

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript) or not isinstance(unit, JsFunctionDeclaration) or unit.parent is not program:
            return
        if unit.id is None or unit.body is None or unit.params or unit.generator or unit.is_async:
            return
        cache = model_cache(self, program)
        model = cache.model
        binding = model.binding_of(unit.id)
        if binding is None or len(model.reads_of(binding)) != 1 or model.writes_of(binding):
            return
        model.reading_the_whole_program(partial(self._unwrap, unit, program, cache))

    def _unwrap(self, declaration: JsFunctionDeclaration, root: JsScript, cache: ModelCache) -> bool:
        """
        Whether *declaration* is a one-shot wrapper this pass unwrapped, performing the edit and
        reporting it. Every gate refuses rather than repairs: the only safe move is the one that
        changes nothing a name can tell.

        The reference gates hold the shape — the name is read exactly once, as the callee of a
        bare top-level call, written nowhere, exported nowhere, called by no code outside the file
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.called_from_outside`), and named by
        nothing outside the declaration and the invocation, so nothing survives the edit that could
        miss the function. A declaration stores nothing a browser reads, so a wrapper declared as
        `function name` goes like any other. The tampering gate holds the multiplicity — the one
        invocation executes at most once, so the moved body runs exactly as often as the call did.
        The body gates hold what a splice at statement position cannot reproduce — a receiver,
        `arguments`, `new.target`, a strict prologue, a nested `return`, or a direct `eval` that
        resolves in the wrapper's scope rather than the script's — and the arguments of the call
        must be droppable, since the call evaluates them and nothing reads them. The call reaches
        the declaration where it runs, as the trust at the call answers
        (`refinery.lib.scripts.js.analysis.effects.AnchoredTrust.function`): code the model cannot
        read may have given the name another function before. The declaration
        gate holds the move itself: every binding the body declares lands in the script's own scope
        without capturing or colliding, and no opaque surface stands anywhere that could re-invoke
        the wrapper by name once it is gone. A declaration that would land on a property of the
        global object a host reads takes a name nothing spells instead
        (`refinery.lib.scripts.js.deobfuscation.helpers.host_landing_names`): the body's own
        `var location` stays a variable rather than navigating the window.
        """
        model = cache.model
        if (
            declaration.id is None
            or declaration.body is None
            or declaration.params
            or declaration.generator
            or declaration.is_async
        ):
            return False
        binding = model.binding_of(declaration.id)
        if (
            binding is None
            or binding.exported
            or binding.declarations != (declaration.id,)
            or binding.scope is not model.root_scope
        ):
            return False
        invoked = self._single_top_level_invocation(binding, root)
        if invoked is None:
            return False
        call, statement = invoked
        if not nothing_still_names(model, [declaration, statement]):
            return False
        if model.called_from_outside(binding):
            return False
        if model.reflection_surface_sites(binding):
            return False
        if not cache.tampering.at_most_once(call):
            return False
        if cache.trust_at(call).function(binding) is not declaration:
            return False
        if not all(
            cache.effects.is_side_effect_free(
                argument, None,
                call_established=cache.call_established, discarded=True,
                reads_may_throw=True, read_established=cache.read_established,
                coercions_may_write=True,
            )
            for argument in call.arguments
        ):
            return False
        body = declaration.body
        if declares_use_strict(body):
            return False
        if references_receiver_this(body) or references_new_target(body):
            return False
        arguments_binding = own_arguments_binding(model, declaration)
        if arguments_binding is not None and (
            arguments_binding.reads
            or arguments_binding.writes
            or arguments_binding.dynamic_refs
            or arguments_binding.indefinite_writes
        ):
            return False
        if any(
            is_direct_eval_call(node)
            for node in walk_scope(declaration, include_root_body=True)
            if isinstance(node, JsCallExpression)
        ):
            return False
        wrapper_scope = model.function_scope(declaration)
        if wrapper_scope is None:
            return False
        renamed = host_landing_names(
            wrapper_scope.bindings.values(),
            lambda binding: model.root_scope if binding.is_hoisted or binding.is_lexical else None,
            model,
            (root,),
            model,
        )
        if renamed is None:
            return False
        if not inlined_declarations_safe(wrapper_scope, model, model.root_scope, renamed=renamed):
            return False
        statements = sanitize_inlined_body(list(body.body))
        if statements is None:
            return False
        if preserves_script_return(self.options):
            statements = preserve_script_end_value(
                statements,
                returns_undefined=body_returns_undefined(body.body),
                reaches_completion=reaches_script_completion(statement, root),
            )
        rename_bindings(renamed)
        self._replace_invocation_with_body(root, declaration, statement, statements)
        self.mark_changed()
        return True

    @staticmethod
    def _single_top_level_invocation(
        binding: Binding, root: JsScript,
    ) -> tuple[JsCallExpression, JsExpressionStatement] | None:
        """
        The one call that invokes *binding*'s function — a plain call, in a bare expression
        statement of the script's own body, through the function's name read exactly once — or
        `None`. The statement position is what makes the move an identity for control flow: an
        invocation written under an `if`, inside a loop, or nested in another expression does not
        run unconditionally at that position, and a `new` expression or a read that hands the
        function elsewhere is not the call this pass replaces. Neither is a member access the model
        records as a read through an object that may be the global object: `w.f()` for a name `w`
        that holds the object on one path only calls whatever `w` holds there.
        """
        if len(binding.reads) != 1 or binding.writes:
            return None
        read = binding.reads[0]
        if not isinstance(read, JsIdentifier):
            return None
        call = read.parent
        if not isinstance(call, JsCallExpression) or call.callee is not read:
            return None
        statement = call.parent
        if (
            not isinstance(statement, JsExpressionStatement)
            or statement.expression is not call
            or statement.parent is not root
        ):
            return None
        return call, statement

    @staticmethod
    def _replace_invocation_with_body(
        root: JsScript,
        declaration: JsFunctionDeclaration,
        statement: JsExpressionStatement,
        statements: list[Statement],
    ) -> None:
        """
        Splice *statements* where the wrapper's invocation *statement* stands and drop the
        declaration, in one body assignment, so no reader of the tree observes either edit without
        the other. The splice keeps the invocation's position, which is the moment the body already
        runs; the declaration takes no statement with it but its own, so the statements between
        the two keep their distance to the body.

        The comments the wrapper's block carried behind its last statement stand in the payload,
        not on the machinery, so they land behind the spliced statements — on the statement that
        follows them, or on the file's tail where none does — which is the position a parse of
        the spliced text would have given them.
        """
        invoked_at = root.body.index(statement)
        declared_at = root.body.index(declaration)
        kept = [
            other for other in root.body
            if other is not declaration and other is not statement
        ]
        body_lands_at = invoked_at - (1 if declared_at < invoked_at else 0)
        set_body(root, [*kept[:body_lands_at], *statements, *kept[body_lands_at:]])
        trailing = declaration.body.trailing_comments if declaration.body is not None else []
        if trailing:
            follower = body_lands_at + len(statements)
            if follower < len(root.body):
                landing = root.body[follower]
                set_value(landing, 'leading_comments', [*trailing, *landing.leading_comments])
            else:
                set_value(root, 'trailing_comments', [*trailing, *root.trailing_comments])
