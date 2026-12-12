"""
Evaluate pure JavaScript functions called with constant arguments and replace call sites with
computed results.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Iterator

if TYPE_CHECKING:
    from refinery.lib.scripts.js.values import Value

from refinery.lib.scripts import (
    Node,
    Transformer,
    _remove_from_parent,
    _replace_in_parent,
    attached_since,
    tree_version,
)
from refinery.lib.scripts.js.analysis.cache import model_cache
from refinery.lib.scripts.js.analysis.effects import EffectModel
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    SemanticModel,
    pattern_identifiers,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind, apart
from refinery.lib.scripts.js.deobfuscation.admission import CallAdmission, is_evaluable
from refinery.lib.scripts.js.deobfuscation.helpers import (
    PinnedUnitTransformer,
    binding_has_references,
    extract_literal_value,
    folded_literal,
    remove_declarator,
    substitute_params,
    value_to_node,
)
from refinery.lib.scripts.js.deobfuscation.interpreter import (
    InterpreterError,
    IrreducibleExpression,
    JsInterpreter,
)
from refinery.lib.scripts.js.model import (
    JsArrowFunctionExpression,
    JsCallExpression,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsMemberExpression,
    JsScript,
    JsVariableDeclarator,
    strip_parens,
)

_FuncNode = JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression


class JsFunctionEvaluator(PinnedUnitTransformer):
    """
    Evaluate pure JavaScript functions called with constant arguments, replacing call sites with
    computed results. Handles named function calls and IIFEs.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.helpers.PinnedUnitTransformer`) and walks: it decides in
    the order of one walk of the whole program, the code of a unit in the order of the source and a
    unit nested in it where the walk reaches its root, so that a call is tried before the calls in
    it, a fold leaves the calls it takes away untried, and a call written after a function runs the
    body the folds in that function left (`look`). It does not renew the models it holds
    (`JsFunctionEvaluator.run`).
    """

    asks = True
    kinds = frozenset({ReadKind.RESOLUTION})
    reads = (
        '_model',
        '_binding_records',
        '_intrinsic_writes',
        '_control_flow',
        '_effects',
        '_assignment',
        '_tampering',
    )

    def __init__(self):
        super().__init__()
        self._admission: CallAdmission | None = None
        self._called: dict[int, _FuncNode] = {}

    def run(self, program: Node) -> None:
        """
        Decide every fold of one invocation against the model snapshot it opened with, holding the
        cache pinned through analysis and evaluation. The pin's obligation holds in one direction
        only, and every read obeys it: a fold replaces a call with its value or a substituted clone
        of a body expression, which only ever deletes — a callee reference, the effects the call
        carried, a tampering site it contained — so each held answer stays the stricter one and a
        later fold declines where a fresh model might have proceeded. The dominance a fold reads to
        know the callee's value is established before the call is a statement-order fact, which no
        expression replacement moves, and a spliced clone lands exactly where the call stood and
        carries only names `_substitution_would_break` has already bound identically at that spot,
        so no held fact is revealed more permissive by the splice. The held model has never
        resolved the names of such a clone, so a later fold running the code that holds it reads
        none of them off the model and declines instead. The tampering model is held with its sites
        found before the first fold (`refinery.lib.scripts.modelcache.ModelCacheBase.hold`), so a
        site a fold deletes stays in its list. The admission is built before the first fold, so
        that whether a call of a function may be run is decided for the tree the run found
        (`refinery.lib.scripts.js.deobfuscation.admission.KeptPurity`).

        The removal of resolved definitions runs after the pin is released, against the model the
        cache rebuilds over the post-evaluation tree: whether anything still names a function is a
        structural fact the folds themselves change — each one deletes the references that kept
        the callee alive, and a spliced clone can name a binding the entry snapshot never saw —
        so this decision cannot be made against the held model without deleting a live function
        or holding a dead one back forever. It runs apart from the run
        (`refinery.lib.scripts.js.analysis.reads.apart`): its candidates are the functions a call
        of this run was admitted for, so what it reads is read for no decision of a later run.
        """
        assert isinstance(program, JsScript)
        admission, called = self._admission, self._called
        self._called = {}
        try:
            due = self.due(program)
            with self.holding_models(program):
                self._admission = CallAdmission(self.held_models(), program)
                self.look_at_each(program, due)
            self._admission = None
            with apart():
                self._remove_resolved_definitions(program)
        finally:
            self._admission, self._called = admission, called

    def look(self, program: Node, unit: Node) -> None:
        """
        Try every call of the code of *unit* the folds before it left in the tree, in the order of
        the source, and put what a call folds into in its place; where the walk reaches the root of
        a unit nested in *unit* that is due in this sweep, look at that unit there, in a block of
        its own (`refinery.lib.scripts.unitpass.UnitTransformer.looking`), so that the decisions
        come in the order of one walk of the whole program (`_walk_of`). A call written after a
        function in the code of *unit* thus runs the body the folds in that function left, as the
        interpreter reads the code of a function it runs as it stands. The calls in the code a fold
        takes away are admitted for the functions a run looking at every unit tries
        (`_count_the_calls_in`).
        """
        admission = self._admission
        assert admission is not None
        epoch = tree_version(program)
        in_place = self._in_place
        for node in list(self._walk_of(unit)):
            if node in in_place:
                if tree_version(program) == epoch or attached_since(node, epoch):
                    in_place.discard(node)
                    with self.looking(node):
                        self.look(program, node)
                continue
            if not isinstance(node, JsCallExpression) or node.callee is None:
                continue
            if tree_version(program) != epoch and not attached_since(node, epoch):
                continue
            callee = strip_parens(node.callee)
            replacement = None
            if isinstance(callee, JsIdentifier):
                replacement = self._try_named_call(node, admission)
            elif isinstance(callee, (JsFunctionExpression, JsArrowFunctionExpression)):
                replacement = self._try_iife(node, callee, admission)
            elif isinstance(callee, JsMemberExpression):
                replacement = self._try_method_chain(node, admission)
            if replacement is None:
                continue
            with apart():
                self._count_the_calls_in(node, admission)
            if _replace_in_parent(node, replacement):
                self.mark_changed()

    def _walk_of(self, unit: Node) -> Iterator[Node]:
        """
        The nodes of the code of *unit* in the order of the source, each before the nodes below it,
        and the root of each unit nested in it where the walk reaches it, but no node below such a
        root (`refinery.lib.scripts.Node.walk_in_order_up_to`). The program has no code but its
        statements, each a unit of its own that the sweep looks at in the order of the source
        (`code_of`).
        """
        if unit.is_program:
            return self.code_of(unit)
        rule = self.units
        return unit.walk_in_order_up_to(rule.nested_kinds, rule.is_unit)

    def _count_the_calls_in(self, node: Node, admission: CallAdmission) -> None:
        """
        Hold the functions the calls by name in *node*, code a fold takes away, are admitted for
        among those a call of this run was admitted for: the removal of resolved definitions tries
        them as a run trying every call of the program does.
        """
        self._called.update((id(callee), callee) for callee in self._admitted_in(node, admission))

    def _try_method_chain(self, node: JsCallExpression, admission: CallAdmission) -> Node | None:
        """
        Evaluate a method call whose value the interpreter can compute — the `[66, 79].map(f).join('')`
        decoder shape and everything it composes from. Unlike a call to a named function, there is no
        function node to run with arguments: the call *is* the expression, so it goes to
        `eval_expression` and the result replaces it.

        Walking outermost-first means the longest chain is attempted before any of its links, so a
        whole decoder collapses in one step and the inner links are gone before they are reached.
        Admission is the shared gate's decision alone, asked at the call
        (`refinery.lib.scripts.js.analysis.cache.ModelCache.trust_at`); this adds no question of its
        own, because every one it would ask — is the prototype intact, does a callback write outside
        itself, is an argument effectful — the gate already asks.
        """
        known, result = admission.method_chain_value(node)
        return folded_literal(result) if known else None

    def _try_named_call(self, node: JsCallExpression, admission: CallAdmission) -> Node | None:
        func = admission.callee(node)
        if func is None:
            return None
        self._called[id(func)] = func
        interpreter = admission.interpreter_at(node)
        args = self._extract_constant_args(node.arguments, interpreter)
        if args is None:
            return None
        return self._evaluated(node, func, args, interpreter, admission.effects, gate_unresolved=True)

    def _try_iife(
        self,
        node: JsCallExpression,
        func: JsFunctionExpression | JsArrowFunctionExpression,
        admission: CallAdmission,
    ) -> Node | None:
        model = admission.effects.model
        if not admission.effects.summary_of(func).is_literal_replaceable:
            return None

        def evaluable() -> bool:
            return is_evaluable(func, admission.known_names(model.scope_of(node), func), model)
        if not model.reading_the_code_below(func, evaluable):
            return None
        interpreter = admission.interpreter_at(node)
        args = self._extract_constant_args(node.arguments, interpreter)
        if args is None:
            return None
        return self._evaluated(node, func, args, interpreter, admission.effects, gate_unresolved=False)

    def _evaluated(
        self,
        node: JsCallExpression,
        func: JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression,
        args: list,
        interpreter: JsInterpreter,
        effects: EffectModel,
        gate_unresolved: bool,
    ) -> Node | None:
        """
        Run *interpreter*, the one
        `refinery.lib.scripts.js.deobfuscation.admission.CallAdmission.interpreter_at` built for
        *node*, on *func* with *args*, and give what replaces *node*: the literal of the result, or
        a clone of the body expression the interpreter could not reduce with the arguments
        substituted (`_spliced`), or `None` where neither may.
        """
        try:
            result = interpreter.execute(func, args)
        except IrreducibleExpression as irr:
            irreducible = irr.node
            return effects.model.reading_the_code_below(
                func,
                lambda: self._spliced(irreducible, node, func, args, effects, gate_unresolved),
            )
        except InterpreterError:
            return None
        return folded_literal(result)

    def _spliced(
        self,
        irreducible: Node,
        node: JsCallExpression,
        func: JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression,
        args: list,
        effects: EffectModel,
        gate_unresolved: bool,
    ) -> Node | None:
        """
        The clone of *irreducible*, an expression of the body of *func*, with the arguments *args*
        substituted, that replaces *node*, or `None` where none may: read as the code of *func*.
        """
        if gate_unresolved and self._is_unresolved_call(irreducible):
            return None
        if not effects.summary_of(func).is_expression_replaceable:
            # Splicing one body expression into the call site discards the rest of the body, so
            # this exit needs a stricter admission than the literal one that follows: the dropped
            # statements must carry no effect, and the spliced expression is not a fresh object
            # the way a literal is, so a mutation the body baked into its returned container
            # cannot come along.
            return None
        if self._substitution_would_break(irreducible, func, node):
            return None
        return self._substitute_params_in_clone(irreducible, func, args, self)

    def _function_is_removable(self, model: SemanticModel, func: _FuncNode) -> bool:
        """
        Whether *func*'s definition can be deleted: it has no surviving static reference, and no
        code sees a name holding it without spelling that name
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.seen_without_its_name`) — a `with`
        body or other reflection, a read through the global object, a listing of its names, an
        importer of an export. Such code still needs the binding once every direct call has folded
        away, and the unused-code remover asks the same question, so both transforms keep the same
        functions.

        A function code outside the file reaches by name is likewise never removable
        (`_reached_from_outside`): no reference here can prove it dead.
        """
        names = model.function_names(func)
        if names is None:
            return False
        exclude = self._function_exclude_node(func)
        for binding in names.bindings:
            if self._reached_from_outside(model, func, binding):
                return False
            if binding_has_references(model, binding, exclude=exclude):
                return False
            if model.seen_without_its_name(binding):
                return False
        return True

    @staticmethod
    def _reached_from_outside(model: SemanticModel, func: _FuncNode, binding: Binding) -> bool:
        """
        Whether code outside the file reaches the definition of *func* through *binding*, a name
        holding it. A declaration is reached where such code calls the function
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.called_from_outside`), as a host
        calls an entry point the analyst named or an event handler. A `var` holding the function
        stores it, and the store is reached where a host reads what it holds
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_from_outside`): a browser
        navigates to the function stored in `location`. The unused-code remover asks the same two
        questions of a declaration and of a store.
        """
        if isinstance(func, JsFunctionDeclaration):
            return model.called_from_outside(binding)
        return model.reached_from_outside(binding)

    def _remove_resolved_definitions(self, script: JsScript) -> None:
        """
        Remove, round by round, the functions a call of this run was admitted for that nothing names
        any longer. Each round decides every removal against the model of the tree it starts on and
        then removes them: a removal only takes references away, so a function the round found
        unnamed stays unnamed, and one a removal of the round left unnamed is found by the next
        round. A call standing in a function the round removes is one a run looking at every unit
        tries, so the function it is admitted for is one of the next round's (`_admitted_in`).
        """
        removed: set[int] = set()
        while True:
            cache = model_cache(self, script)
            model = cache.model
            doomed: list[_FuncNode] = []
            for func_id, func in self._called.items():
                if func_id in removed:
                    continue
                if self._function_name(func) is None:
                    continue
                if self._function_is_removable(model, func):
                    doomed.append(func)
                    removed.add(func_id)
            if not doomed:
                break
            admission = CallAdmission(cache, script)
            for func in doomed:
                self._called.update((id(callee), callee) for callee in self._admitted_in(func, admission))
            for func in doomed:
                self._remove_function(func)
                self.mark_changed()

    @staticmethod
    def _admitted_in(code: Node, admission: CallAdmission) -> Iterator[_FuncNode]:
        """
        The functions the calls by name standing in *code* are admitted for (*admission*).
        """
        for node in code.walk():
            if (
                isinstance(node, JsCallExpression)
                and node.callee is not None
                and isinstance(strip_parens(node.callee), JsIdentifier)
                and (callee := admission.callee(node)) is not None
            ):
                yield callee

    @staticmethod
    def _function_name(func: _FuncNode) -> str | None:
        if isinstance(func, JsFunctionDeclaration):
            return func.id.name if isinstance(func.id, JsIdentifier) else None
        declarator = func.parent
        if isinstance(declarator, JsVariableDeclarator) and isinstance(declarator.id, JsIdentifier):
            return declarator.id.name
        return None

    @staticmethod
    def _function_exclude_node(func: _FuncNode) -> Node:
        if isinstance(func, JsFunctionDeclaration):
            return func
        declarator = func.parent
        if isinstance(declarator, JsVariableDeclarator):
            return declarator
        return func

    def _remove_function(self, func: _FuncNode) -> None:
        if isinstance(func, JsFunctionDeclaration):
            _remove_from_parent(func)
        else:
            declarator = func.parent
            if isinstance(declarator, JsVariableDeclarator):
                remove_declarator(declarator)
            else:
                _remove_from_parent(func)

    def _extract_constant_args(
        self,
        arguments: list,
        interpreter: JsInterpreter,
    ) -> list[Value] | None:
        """
        The values of a call's *arguments*, or `None` when one of them is not known: a literal, or a
        name that holds a constant when the call runs. The name is read by the *interpreter* that
        runs the call, through
        `refinery.lib.scripts.js.deobfuscation.interpreter.JsInterpreter.constant_of`, so an
        argument naming a table is the same object a read of that name in the body answers, as it
        is in the program.
        """
        args: list[Value] = []
        for arg in arguments:
            known, value = extract_literal_value(arg)
            if not known and isinstance(arg, JsIdentifier):
                known, value = interpreter.constant_of(arg)
            if not known:
                return None
            args.append(value)
        return args

    def _is_unresolved_call(self, node: Node) -> bool:
        """
        Check whether the irreducible expression contains any function call. If so, the wrapper
        inliner or string-array resolver should handle it — the evaluator should not substitute
        parameters into a call that it couldn't fully evaluate.
        """
        for child in node.walk():
            if isinstance(child, JsCallExpression):
                return True
        return False

    def _substitution_would_break(self, node: Node, func: _FuncNode, call_site: Node) -> bool:
        """
        Whether splicing *node* — an irreducible sub-expression of *func*'s body — into *call_site* by
        parameter substitution would change behavior. Substitution replaces each parameter with its
        original argument value and discards the rest of the body, so it is unsafe when *node*:

        - writes a parameter, which would place the argument value at a write target (`delete p`
          becomes `delete <literal>`, `(p = 5)` becomes `(<literal> = 5)`);
        - reads a parameter that *func* reassigns — statically, or through a `with` body or direct
          `eval` — whose value at the irreducible point is no longer the original argument the
          substitution would supply;
        - references a name bound inside *func* but declared outside *node* — a body local (including a
          destructured or `catch` binding), a nested declaration, `arguments`, or the function
          expression's own name — which has no binding once the body is discarded, leaving a dangling
          reference;
        - references a name that resolves outside *func*, or to no binding at all, but which a
          same-named local in scope at *call_site* would recapture, so the spliced reference would bind
          to a different declaration there than it does in *func*.

        A binding *node* itself introduces travels with it and stays intact. Every reference is resolved
        through the model, so shadowing and destructuring are exact; a free name whose read crosses a
        `with` in *func* is treated as unsafe, since its runtime target cannot be matched at *call_site*.
        A name is looked up where *call_site* stands as the code around the call is read
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.looked_up_from`): an edit of a unit
        around the call that declares the name, or stops declaring it, makes the look due again.
        """
        model = self.held_models().model
        call_scope = model.scope_of(call_site)
        if call_scope is None:
            return True
        param_bindings = {
            binding
            for param in func.params
            for ident in pattern_identifiers(param)
            if (binding := model.binding_of(ident)) is not None
        }
        for child in node.walk():
            if not isinstance(child, JsIdentifier) or not model.is_reference(child):
                continue
            binding = model.resolve(child)
            if binding is None:
                if model.read_has_dynamic_effect(child):
                    return True
                if model.looked_up_from(child.name, call_scope) is not None:
                    return True
                continue
            if not binding.scope.introduced_within(func):
                if model.looked_up_from(child.name, call_scope) is not binding:
                    return True
                continue
            if binding in param_bindings:
                if not model.binding_never_reassigned(binding):
                    return True
                continue
            if binding.declared_within(node):
                continue
            return True
        return False

    @staticmethod
    def _substitute_params_in_clone(
        node: Node,
        func: JsFunctionDeclaration | JsFunctionExpression | JsArrowFunctionExpression,
        args: list[Value],
        transformer: Transformer,
    ) -> Node | None:
        """
        A clone of *node* with every parameter of *func* replaced by the argument the call handed it,
        or None where a parameter *node* reads has nothing to be replaced by.

        A parameter is left standing when the value handed to it has no faithful literal form, and a
        parameter that is not a plain name binds no single node to substitute at all. Either way it
        keeps its own name, and a name spliced into the call site reads whatever is bound to it there
        rather than the value the call made. Refusing leaves the call standing, which reduces less
        and states nothing false.
        """
        params: list[Node] = []
        arguments: list[Node] = []
        standing: set[str] = set()
        for index, param in enumerate(func.params):
            argument = None
            if isinstance(param, JsIdentifier):
                argument = value_to_node(args[index] if index < len(args) else None)
            if argument is None:
                standing.update(ident.name for ident in pattern_identifiers(param))
                continue
            params.append(param)
            arguments.append(argument)
        for child in node.walk():
            if isinstance(child, JsIdentifier) and child.name in standing:
                return None
        return substitute_params(node, params, arguments, transformer=transformer, held=None)
