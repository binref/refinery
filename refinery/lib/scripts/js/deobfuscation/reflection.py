"""
Inline reflectively executed JavaScript code: eval, Function constructor, constructor chains, and
setTimeout/setInterval with string arguments. An obfuscator which wraps the entire program in

    Function(param, code)(proxyObject)

is handled as a special case with automatic proxy object resolution.
"""
from __future__ import annotations

import enum
import functools

from typing import (
    Callable,
    Collection,
    Concatenate,
    Container,
    Iterable,
    Iterator,
    Mapping,
    NamedTuple,
    ParamSpec,
    Sequence,
    TypeVar,
)

from refinery.lib.scripts import (
    BodyEdit,
    Expression,
    Node,
    _replace_in_parent,
    is_attached,
    set_body,
    spells_its_source,
    tree_version,
)
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.completion import reaches_script_completion
from refinery.lib.scripts.js.analysis.effects import EffectModel, build_effects, side_effect_free
from refinery.lib.scripts.js.analysis.environment import SYNC_EVAL_NAMES, TIMER_NAMES
from refinery.lib.scripts.js.analysis.model import (
    REFLECTIVE_INTRINSICS,
    Binding,
    BindingKind,
    Role,
    Scope,
    SemanticModel,
    crosses_dynamic_scope,
    enclosing_function,
    enclosing_operator,
    is_direct_eval_call,
    is_member_write_target,
    name_uses_in_scope,
    reference_role,
    references_new_target,
    walk_receiver_scope,
)
from refinery.lib.scripts.js.analysis.reads import ReadKind, apart
from refinery.lib.scripts.js.analysis.tampering import (
    denotes_function_intrinsic,
    function_intrinsic_aliases,
)
from refinery.lib.scripts.js.analysis.texts import built_function_source
from refinery.lib.scripts.js.deobfuscation.helpers import (
    PinnedUnitTransformer,
    body_returns_undefined,
    coerces_uninterceptably,
    denoted_value,
    expression_a_call_answers,
    extract_literal_value,
    get_body,
    hoist_path_is_clear,
    host_landing_names,
    inlined_declarations_safe,
    is_valid_identifier,
    make_string_literal,
    names_this_realms_global_object,
    nothing_still_names,
    preserve_script_end_value,
    references_receiver_this,
    remove_declarator,
    rename_bindings,
    replace_with_value,
    rewrite_receiver_this_to_global,
    sanitize_inlined_body,
    seed_script_end_value,
    string_value,
    walk_scope,
)
from refinery.lib.scripts.js.deobfuscation.interpreter import INTERPRETATION_FAILURES, JsInterpreter
from refinery.lib.scripts.js.deobfuscation.nameproxy import NameProxy, Reading
from refinery.lib.scripts.js.deobfuscation.strict_divergence import diverges_under_strict
from refinery.lib.scripts.js.keys import UNHELD
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    SCRIPT_CONTEXT,
    CodeContext,
    JsArrayExpression,
    JsArrowFunctionExpression,
    JsAwaitExpression,
    JsBigIntLiteral,
    JsBlockStatement,
    JsBooleanLiteral,
    JsBreakStatement,
    JsCallExpression,
    JsClassDeclaration,
    JsClassExpression,
    JsContinueStatement,
    JsDoWhileStatement,
    JsExpressionStatement,
    JsForInStatement,
    JsForOfStatement,
    JsForStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIdentifier,
    JsIfStatement,
    JsLabeledStatement,
    JsMemberExpression,
    JsNewExpression,
    JsNullLiteral,
    JsNumericLiteral,
    JsObjectExpression,
    JsParenthesizedExpression,
    JsProperty,
    JsRegExpLiteral,
    JsReturnStatement,
    JsScript,
    JsSequenceExpression,
    JsSpreadElement,
    JsStringLiteral,
    JsSwitchCase,
    JsSwitchStatement,
    JsTemplateElement,
    JsTryStatement,
    JsUnaryExpression,
    JsVariableDeclaration,
    JsVariableDeclarator,
    JsVarKind,
    JsWhileStatement,
    JsWithStatement,
    Statement,
    code_context_at,
    function_context,
    strip_parens,
)
from refinery.lib.scripts.js.numbers import TRIMMABLE_WHITESPACE
from refinery.lib.scripts.js.options import preserves_script_return
from refinery.lib.scripts.js.strict import (
    _target_identifiers,
    collect_strict_violations,
    declares_use_strict,
    directive_prologue,
    strict_mode_at,
)
from refinery.lib.scripts.js.utf16 import from_code_units, is_well_formed
from refinery.lib.scripts.js.values import BuiltinFunction

_REFLECTIVE_CALLEE_NAMES = REFLECTIVE_INTRINSICS | TIMER_NAMES | SYNC_EVAL_NAMES

_P = ParamSpec('_P')
_R = TypeVar('_R')


class ReflectedScope(enum.Enum):
    """
    The execution scope of reflectively evaluated code, which decides how its free names, `this`, and
    top-level declarations must be treated when the code is inlined at its call site. A
    `Function`-constructed function, indirect `eval` code, and the classic script a string timer or
    `execScript` runs all resolve their free names in the global sloppy scope; a direct `eval` runs
    in the caller's scope, which is the inline site itself, so its references and `this` are already
    correct there and only its declarations need care. A classic script differs from `eval` code in
    its declarations alone: a top-level `let`, `const` or `class` of it joins the global scope that
    every later script finds, where the one of `eval` code is discarded when it returns.
    """
    FUNCTION_CONSTRUCTOR = enum.auto()
    GLOBAL_EVAL = enum.auto()
    CLASSIC_SCRIPT = enum.auto()
    DIRECT_EVAL = enum.auto()


class _EndValueMode(enum.Enum):
    """
    How an inlined reflective body must be adapted to hold the script's completion under
    `preserve_script_return`, decided by the reflective form's own completion semantics. A constructed
    function or an `execScript` that ran off its end returned `undefined` regardless of the value its
    body's tail answers with, so an appended `void 0` forces the completion to `undefined`
    (`FORCE_UNDEFINED`). A direct or indirect `eval` returned its code's own completion, so a prepended
    `void 0` seeds the completion at `undefined` only where the code may complete empty, leaving a value
    the body answers with in place (`SEED_UNDEFINED`, applied by `seed_script_end_value`). A form that
    already carries its value — a trailing `return x` the splice exposed as the tail expression — needs
    no adaptation (`NONE`).
    """
    NONE = enum.auto()
    FORCE_UNDEFINED = enum.auto()
    SEED_UNDEFINED = enum.auto()


def _try_parse(
    code: str,
    *,
    strict: bool,
    module: bool = False,
    context: CodeContext = SCRIPT_CONTEXT,
) -> JsScript | None:
    """
    The tree the reflected code spells, or `None` where it spells no program. Inlining is the one
    place a parse has to be believed rather than merely used: what comes back is printed into the
    file around it, so text the parser did not read would be printed as source it never agreed to,
    and a literal the code left open would run on into whatever follows it at the call site.

    The *code* is a string the program holds, in UTF-16 code units, and the host parses the code
    points it spells, which is what `StringToCodePoints` reads off it: a surrogate pair is one
    character of the source, in the raw text of a template and in a name as much as anywhere else.
    A lone surrogate stays a code point of its own, which no file can hold where the printer writes
    the text as it stands, so a text holding one there is refused (`_spells_a_lone_surrogate`).

    Recovery makes the parser total, so raising is not the test. The test is whether the tree
    spells its source, which `refinery.lib.scripts.spells_its_source` decides and which is
    precisely the domain over which printing it back means what it said. A payload cut off in the
    middle of a construct is the case that makes the difference: the parser finishes it by writing
    the token it was waiting for, so `x = f(1, 2` reads as a call that runs, and only the repair the
    parser records keeps that from being spliced into the file as though it had been written whole.

    Spelling its source is not the whole of it. A text can spell a tree the printer reproduces
    exactly and still be one the language refuses to read — a repeated parameter where the grammar
    wants a unique list, an accessor of the wrong arity, a Use Strict Directive under a parameter
    list that may hold none. Evaluated, such a text is a `SyntaxError` the call site catches and
    the program carries on from; spliced into the file, it takes the whole file down with it, and
    nothing runs at all. So it is refused here, which leaves the `eval` or `Function` call standing
    to throw exactly what it threw before.

    Every surface evaluates its text with the Script goal — a direct `eval` inside an `async`
    function included (§19.2.1.1) — so `await` is a name throughout the text and a `for await`
    head stands only inside an `async` function written in it. A text awaiting at its own top level
    is therefore a `SyntaxError` the call site catches, whatever the destination reads `await` as,
    and `_has_top_level_await` refuses it so that the call stands to throw as it did. The text is
    read the way a file is, and a file's top level reads a `for await` head, which is why that gate
    is asked after the parse rather than of it.

    *context* is what the splice site reads `await`, `yield` and `arguments` as, seeded into the
    collector so that a payload legal as a script is refused where the site would refuse it: a
    reference to `arguments` from a class field initializer, `await` bound in a static block,
    `typeof yield` in a generator body, `typeof await` in an `async` one.

    *strict* is the mode at the destination, and it is the mode the text has to be legal in, whichever
    mode it would have run in where it stood. A body a `Function` constructor builds runs sloppy in the
    global scope, but inlining it puts its text where the destination's mode governs; a direct `eval`
    already runs in the destination's mode, and a text that mode refuses is a `SyntaxError` the call
    site catches and carries on from. The two arrive by different routes at the same requirement, which
    is why one seed answers for every surface.

    *module* is the destination's goal symbol, told apart from its mode because a module carries two
    rules beyond a strict script: `await` names nothing in it, and the HTML-like comment delimiters
    open no comment. The reflected text runs its code as a script wherever it stood, so a payload
    naming `await` is legal there and a `SyntaxError` only once inlined into a module — the very
    throw that would take the file down where the call it replaced merely raised one the site
    caught. So it is refused here, on the same seed and for the same reason as a strict violation,
    whichever surface the text reached the file through.

    Module-only syntax is refused for the same reason and needs no mode to decide it. Every surface
    that reaches here evaluates its text as a Script, where an `import` or `export` declaration is a
    `SyntaxError` the call site catches; spliced into the file it is a `SyntaxError` the file cannot
    survive, and where the host does load the file as a module it is a declaration the program never
    made. It is read off the mark the parser left rather than walked for again, so this gate and the
    mode `refinery.lib.scripts.js.strict.strict_mode_at` reads for the same tree cannot part
    company.

    Refusing is free: the `eval` or `Function` call is left standing to throw exactly what it threw
    before. Whether such a body would additionally *behave* differently at a strict destination is a
    separate question, and one only the surfaces that run sloppy have to ask; `diverges_under_strict`
    owns it.
    """
    try:
        from refinery.lib.scripts.js.parser import JsParser
        parsed = JsParser(from_code_units(code)).parse()
    except Exception:
        return None
    if not parsed.body or parsed.module or not spells_its_source(parsed):
        return None
    if _spells_a_lone_surrogate(parsed):
        return None
    if _has_top_level_await(parsed.body):
        return None
    if collect_strict_violations(parsed, strict=strict, module=module, context=context):
        return None
    if _jump_leaves_its_target(parsed) or _redeclares_a_lexical_name(parsed):
        return None
    return parsed


def _spells_a_lone_surrogate(root: Node) -> bool:
    """
    Whether the tree at *root* writes a lone surrogate as it stands: in the raw text of a template
    or of a regular expression, or in a comment. A file holds no such code point, and an escape in
    its place spells other source, since the raw text of a template and the source of a regular
    expression read the escape itself. A string literal is spelled again from its value, which
    escapes such a unit, and a name holds none.
    """
    for node in root.walk():
        if isinstance(node, (JsTemplateElement, JsRegExpLiteral)) and not is_well_formed(node.raw):
            return True
        if not all(is_well_formed(comment) for comment in (*node.leading_comments, *node.trailing_comments)):
            return True
    return False


def _droppable(
    cache: ModelCache,
    node: Node,
    member_safe: Callable[[JsMemberExpression], bool] | None = None,
) -> bool:
    """
    Whether evaluating *node*, whose value goes nowhere, may be dropped: it has no effect, and no
    read in it may throw where it runs (`refinery.lib.scripts.js.analysis.effects.EffectModel`),
    a member read counted free where *member_safe* says so.
    """
    return cache.effects.is_side_effect_free(
        node,
        None,
        member_safe=member_safe,
        call_established=cache.call_established,
        discarded=True,
        reads_may_throw=True,
        read_established=cache.read_established,
    )


def _try_eval_string_arg(node: Expression, model: SemanticModel, effects: EffectModel) -> str | None:
    """
    Fold an expression to the string it denotes by interpreting it, or `None` where that refuses.
    The interpreter runs with the real effect model — every caller here is an extraction arm on a
    file that carries a reflection surface by definition, so a builtin the program may have replaced
    is not one this fold may trust on the strength of having no question to ask. The model answers
    name resolution alone: a caller that holds only the semantic model passes it and pays no effect
    model it never consults, which is why the two arrive separately.
    """
    try:
        result = JsInterpreter(model=model, effects=effects).eval_expression(node)
    except INTERPRETATION_FAILURES:
        return None
    if isinstance(result, str):
        return result
    return None


def _extract_eval_code(
    node: JsCallExpression,
    *,
    free_global_name: Callable[[Expression | None], str | None],
    eval_string: Callable[[Expression | None], str | None],
) -> str | None:
    """
    Extract the code string from a direct `eval("code")` / `(eval)("code")`. The callee must be the
    free global `eval`; a locally-shadowed `eval` names an ordinary value whose call is left intact.
    """
    if free_global_name(node.callee) != 'eval':
        return None
    if len(node.arguments) != 1:
        return None
    return string_value(node.arguments[0]) or eval_string(node.arguments[0])


def _extract_indirect_eval_code(
    node: JsCallExpression,
    read_effect: Callable[[Node], bool] | None = None,
    *,
    alias_name: Callable[[Expression | None], str | None],
    free_global_name: Callable[[Expression | None], str | None],
    eval_string: Callable[[Expression | None], str | None],
    base_droppable: Callable[[Expression | None], bool] | None = None,
) -> str | None:
    """
    Extract the code string from indirect eval patterns:
    - `(0, eval)("code")`
    - `window.eval("code")` / `globalThis.eval("code")` / `window['eval']("code")`

    Inlining discards the comma-sequence prefix, so it is admitted only when dropping it is
    side-effect free; *read_effect* rejects a prefix read that resolves through a `with` body's dynamic
    scope (firing a getter or throwing), which the model-free check cannot see. *free_global_name*
    confirms the sequence tail is the free global `eval` and *alias_name* resolves a global-object-alias
    member to the intrinsic it names, both declining a shadowed name or a dynamic scope.

    Inlining `<alias>.eval(code)` to `code` discards the base read and runs the code where the fold
    stands rather than off the alias, so *base_droppable* gates it: the base must resolve, or its
    `ReferenceError` where the host lacks the alias is dropped, and it must name *this* realm's global
    object, or code that ran in another realm through `top`/`frames` is moved into this one.
    """
    if len(node.arguments) != 1:
        return None
    callee = strip_parens(node.callee) if node.callee is not None else None
    if isinstance(callee, JsSequenceExpression):
        exprs = callee.expressions
        if len(exprs) >= 2 and free_global_name(exprs[-1]) == 'eval':
            if all(side_effect_free(e, read_effect=read_effect, assumptions=UNHELD) for e in exprs[:-1]):
                return string_value(node.arguments[0]) or eval_string(node.arguments[0])
    if alias_name(node.callee) == 'eval':
        if base_droppable is None or not base_droppable(node.callee):
            return None
        return string_value(node.arguments[0]) or eval_string(node.arguments[0])
    return None


def _extract_string_call_code(
    node: JsCallExpression,
    names: frozenset[str],
    *,
    alias_name: Callable[[Expression | None], str | None],
    free_global_name: Callable[[Expression | None], str | None],
    eval_string: Callable[[Expression | None], str | None],
) -> str | None:
    """
    Extract the code string a named global string-call evaluates — a deferred timer
    (`setTimeout("code", ...)`, `setInterval`, `setImmediate`) or a synchronous global eval
    (`execScript("code")`) — whether the global is named directly or through a global-object alias
    (`window.setTimeout("code", ...)`), both of which reach the same evaluating global. *names* selects
    which globals qualify. The callee must denote the free global: *free_global_name* resolves a bare
    name and *alias_name* a global-object-alias member, each declining a locally shadowed name or a
    dynamic scope.
    """
    if node.callee is None:
        return None
    name = free_global_name(node.callee) or alias_name(node.callee)
    if name not in names:
        return None
    if not node.arguments:
        return None
    return string_value(node.arguments[0]) or eval_string(node.arguments[0])


def _extract_function_body_code(
    constructor_call: JsCallExpression | JsNewExpression,
    *,
    eval_string: Callable[[Expression | None], str | None],
) -> tuple[str, bool] | None:
    """
    The body code string of a `Function` construction together with whether the construction binds
    parameters, or `None` where its arguments spell no body; whether its callee denotes the
    intrinsic is asked first, by its callers (`JsReflectionInlining._resolved_constructor_call`,
    `JsReflectionInlining._construction_held_by`). The shapes are the ones the callee can take:

        Function("code")                          the free global, by name
        new Function("code")                      the same, constructed
        (function(){}).constructor("code")        a `.constructor` navigation
        var g = f.constructor; g("code")          a name holding one of those

    The last string argument is the function body; every preceding argument must be a string literal,
    because those name parameters. A single leading argument that is empty or whitespace names a
    zero-parameter function (`Function(" ", code)` — the parameter text is trimmed before the list is
    parsed) and binds nothing; anything else the leading arguments spell is taken as binding, which
    declines the inline rather than guessing the parameter list.
    """
    args = constructor_call.arguments
    if not args:
        return None
    last = args[-1]
    body = string_value(last) or eval_string(last)
    if body is None:
        return None
    if not all(isinstance(a, JsStringLiteral) for a in args[:-1]):
        return None
    return body, _leading_arguments_bind_parameters(args[:-1])


def _leading_arguments_bind_parameters(leading: list[Node]) -> bool:
    """
    Whether the leading string arguments of a `Function` construction bind parameters. None do when
    there are none — `Function(code)` is zero-parameter — and none when there is exactly one that is
    empty or whitespace. Two empty arguments are parameter
    text `','`, a `SyntaxError` the construction itself raises, and a construction that may not parse
    is left standing rather than replaced by its body.
    """
    if len(leading) != 1:
        return bool(leading)
    text = string_value(leading[0])
    return bool(text and text.strip(TRIMMABLE_WHITESPACE))


class _ResolvedConstruction(NamedTuple):
    """
    The `Function` construction a call invokes (`JsReflectionInlining._resolved_constructor_call`):
    the *construction*, the single-use temporary to *retire* once its sole read is inlined, the
    *code* of its body, and whether it *binds* parameters (`_extract_function_body_code`).
    """
    construction: Node
    retire: Binding | None
    code: str
    binds: bool


def _parse_construction_function(ctor_call: Node, code: str) -> tuple[JsScript, JsFunctionExpression] | None:
    """
    The script wrapping a `Function` construction's body as the function the construction builds,
    together with that script, or `None` where the body is not one this package can execute: it does
    not parse as a plain function's body, its parameters — the construction's leading string
    arguments, spliced into the wrapper's parameter list — are not a plain comma-separated
    identifier list, or it declares strict mode, which changes what `arguments`, `this` and a
    global assignment mean in ways the execution below does not model. The language ends the
    parameters and the body each with a line feed, so a line comment in either ends there, and it
    parses the two on their own, so a text that closes the wrapper and parses as more than the one
    function is a `SyntaxError` at the construction, not a function. The parameters are therefore
    parsed once more beside an empty body: a parameter text that closes its list, as `a) { /*` does
    before a body opening with `*/`, builds one function only together with that body.

    The wrapper is a function expression rather than a bare statement list so the fragment model
    built over it sees the function's own scope: the `arguments` binding the body reads lives there,
    and the execution's question — may this call hand the body an arguments object — is one the
    model can answer only for a function it placed.
    """
    leading = [string_value(argument) for argument in ctor_call.arguments[:-1]]
    if any(text is None for text in leading):
        return None
    parameters = ','.join(text for text in leading if text is not None)
    if _parse_built_function(parameters, '') is None:
        return None
    built = _parse_built_function(parameters, code)
    if built is None:
        return None
    parsed, function = built
    if not all(isinstance(param, JsIdentifier) for param in function.params):
        return None
    if declares_use_strict(function.body):
        return None
    return parsed, function


def _parse_built_function(parameters: str, body: str) -> tuple[JsScript, JsFunctionExpression] | None:
    """
    The script the language builds from the source of the *parameters* and the *body* of a
    `Function` construction, together with the one function expression it consists of, or `None`
    where it is no such script: a text that closes the function and goes on is a `SyntaxError` at
    the construction.
    """
    parsed = _try_parse(
        built_function_source((parameters,), body),
        strict=False,
        module=False,
        context=function_context(False, False),
    )
    if parsed is None or len(parsed.body) != 1:
        return None
    statement = parsed.body[0]
    if not isinstance(statement, JsExpressionStatement) or statement.expression is None:
        return None
    function = strip_parens(statement.expression)
    if not isinstance(function, JsFunctionExpression):
        return None
    return parsed, function


def _holds_no_function_reading_its_receiver(binding: Binding | None, model: SemanticModel) -> bool:
    """
    Whether a call made on a name of *binding* in the program *model* describes runs what it holds
    as a call through a getter of the packing object runs it, which passes the object as `this`:
    every value of the binding is a function that reads no receiver of its own, in its text or
    through a direct `eval` (`_may_read_its_receiver`), and the values are complete; or nothing
    binds the name but the host, which supplies it and the file neither declares nor writes, as the
    `require` of a CommonJS file, and so it names a function of the host.
    """
    if binding is None:
        return True
    if binding.supplied_by_host and not binding.writes and not binding.declarations:
        return True
    values, complete = model.binding_values(binding)
    if not complete:
        return False
    return all(isinstance(value, FUNCTION_NODES) and not _may_read_its_receiver(value) for value in values)


def _may_read_its_receiver(function: Node) -> bool:
    """
    Whether *function* may read its own `this`: its text does (`references_receiver_this`), or it
    holds a direct `eval`, whose code sees the receiver of the function.
    """
    return references_receiver_this(function) or any(
        is_direct_eval_call(node) for node in walk_receiver_scope(function)
    )


def _substitute_proxy_accesses(
    parsed: JsScript,
    body_model: SemanticModel,
    param_name: str,
    proxy: NameProxy,
    model: SemanticModel,
) -> list[JsIdentifier] | None:
    """
    Replace every free `param[key]` access in the parsed code with what
    `refinery.lib.scripts.js.deobfuscation.nameproxy.NameProxy.stand_in` writes it as on the names,
    returning the identifiers written, or `None` where an access has none. Only a reference the
    body leaves free is the constructed function's parameter: one a nested function binds is that
    function's own and is left alone, while a top-level binding of the name aliases the parameter
    itself, which no script splice reproduces, so it fails, as does a free use that is not a member
    access, since it uses the proxy object as a value. A call through a method reads the name after
    its arguments, where the call on the bare name reads it before them, and fails too. A call
    through a getter passes the object as `this`, which the call on the name does not, and fails
    where a function the name may hold reads its receiver (`_holds_no_function_reading_its_receiver`):
    the name the getter reads, where it stands in the file *model* describes, and the name the
    body's global code finds.
    """
    bound = body_model.root_scope.bindings.get(param_name)
    if bound is not None and bound.kind is not BindingKind.IMPLICIT_GLOBAL:
        return None
    replaced: list[JsIdentifier] = []
    for node in list(parsed.walk()):
        if not isinstance(node, JsIdentifier) or node.name != param_name:
            continue
        if not body_model.is_reference(node):
            continue
        binding = body_model.resolve(node)
        if binding is not None and binding.kind is not BindingKind.IMPLICIT_GLOBAL:
            continue
        member = node.parent
        if not isinstance(member, JsMemberExpression) or member.object is not node:
            return None
        stand_in = proxy.stand_in(member)
        if stand_in is None or stand_in.late is not None:
            return None
        if stand_in.receiver and not all(
            _holds_no_function_reading_its_receiver(model.resolve(read), model)
            and _holds_no_function_reading_its_receiver(body_model.root_scope.bindings.get(written.name), body_model)
            for written, read in stand_in.names
        ):
            return None
        _replace_in_parent(member, stand_in.node)
        replaced.extend(written for written, _ in stand_in.names)
    return replaced


def _try_unpack_function_constructor(
    node: JsCallExpression,
    *,
    free_global_name: Callable[[Expression | None], str | None],
    model: SemanticModel,
) -> tuple[JsScript, frozenset[str], list[JsIdentifier]] | None:
    """
    Unpack an immediately-invoked `Function` constructor whose single argument is a proxy object
    with getter/setter properties that redirect to global variables:

        Function("p", "p.abc = p.def(p.ghi)")(
            {get abc() { return x }, set abc(v) { x = v }, get def() { return y }, ...}
        )

    Parses the code string and resolves all free `p.key` accesses through the proxy mapping back to
    their original identifiers. Returns the substituted body, the names whose site resolution the
    substitution has already settled, and the identifiers the substitution introduced, or `None` if
    the node does not match — including when the inner callee is not the free global `Function` — or
    if any proxy access cannot be resolved. A getter answering with a literal declines the object
    before the code is parsed: the packer writes none, and the folds write one only into an object
    whose pack was declined already, which would otherwise be parsed again in every round. The
    caller must still admit the body the way every reflected body is admitted; this function earns
    only the one exemption it returns. A getter or setter target is spelled inside an accessor
    defined at the call site itself, so it resolves at the site exactly as the accessor does,
    provided the substituted occurrence is still free where it lands in the body — a body binding
    capturing one is declined in the admission — and provided the packed code did not also read the
    name freely, in which case it stays held to the global-resolution rule and is not returned. The
    body is read in the mode and with the goal of the site in the file *model* describes.
    """
    if (shape := _pack_shape(node, free_global_name=free_global_name)) is None:
        return None
    inner, proxy_obj = shape
    inner_args = inner.arguments
    if len(inner_args) == 1:
        param_name = ''
        code = string_value(inner_args[0])
    elif len(inner_args) == 2:
        param_name = string_value(inner_args[0])
        code = string_value(inner_args[1])
        if param_name is None:
            return None
        param_name = param_name.strip(TRIMMABLE_WHITESPACE)
        if param_name and not is_valid_identifier(from_code_units(param_name)):
            return None
    else:
        return None
    if code is None:
        return None
    proxy = NameProxy.read(proxy_obj, model)
    if proxy is None or any(member.reading is Reading.LITERAL for member in proxy.members.values()):
        return None
    parsed = _try_parse(
        code,
        strict=model.may_run_as_strict(node),
        module=model.file_kind.may_be_an_es_module,
        context=code_context_at(node),
    )
    if parsed is None:
        return None
    if not param_name:
        return parsed, frozenset(), []
    body_model = build_semantic_model(parsed)
    originally_free = _body_free_names(body_model, parsed)
    replaced = _substitute_proxy_accesses(parsed, body_model, param_name, proxy, model)
    if replaced is None:
        return None
    introduced = {ident.name for ident in replaced}
    return parsed, frozenset(introduced - (originally_free - {param_name})), replaced


def _pack_shape(
    node: JsCallExpression,
    *,
    free_global_name: Callable[[Expression | None], str | None],
) -> tuple[JsCallExpression, JsObjectExpression] | None:
    """
    The `Function()` call and the object of a pack pattern where *node* has its shape: the callee is
    a call of the free global `Function` and the one argument is an object expression; `None`
    otherwise. Where this shape is seen, the generic extraction of a function body is skipped, so
    that no code with unresolved proxy references is inlined. The callee is identified through the
    model, so a locally shadowed `Function` is not mistaken for the intrinsic.
    """
    inner = node.callee
    if not isinstance(inner, JsCallExpression) or free_global_name(inner.callee) != 'Function':
        return None
    if len(node.arguments) != 1 or not isinstance(proxy := node.arguments[0], JsObjectExpression):
        return None
    return inner, proxy


def _has_top_level_await(stmts: list[Statement]) -> bool:
    """
    Whether *stmts* await outside every function written in them: an `await` expression or a
    `for await` head that no `async` function within the text encloses. Reflected text is read
    with the Script goal, which has no top-level `await`, so such a text is a `SyntaxError` at the
    call that evaluates it, whatever the destination would read.
    """
    return any(
        isinstance(n, JsAwaitExpression) or (isinstance(n, JsForOfStatement) and n.is_await)
        for s in stmts
        for n in walk_scope(s)
    )


def _has_top_level_return(stmts: list[Statement]) -> bool:
    """
    Whether *stmts* — an evaluated code string's body — has a `return` at its own top level, outside any
    nested function. A `return` outside a function is a SyntaxError in `eval` and string-timer code, so
    such a body throws when evaluated and must not be inlined as if it produced a value or ran to
    completion. The `Function` constructor is exempt: its body is a real function body, where a
    top-level `return` is the function's own return.
    """
    return any(isinstance(n, JsReturnStatement) for s in stmts for n in walk_scope(s))


def _body_free_names(body_model: SemanticModel, parsed: JsScript) -> set[str]:
    """
    The names *parsed* reads or writes without binding them locally — the names a
    `Function`-constructed body resolves against the global scope. A name bound inside the body is
    excluded (inlining carries its binding along), as is a property name or key; an implicit-global
    write the body performs is included, since it targets a global rather than a local binding.
    """
    return {ident.name for ident in _free_references(body_model, parsed)}


def _free_references(body_model: SemanticModel, parsed: JsScript) -> Iterator[JsIdentifier]:
    """
    The references in *parsed* to a name it does not bind locally (`_body_free_names`).
    """
    for ident in parsed.walk():
        if not isinstance(ident, JsIdentifier) or not body_model.is_reference(ident):
            continue
        binding = body_model.resolve(ident)
        if binding is None or binding.kind is BindingKind.IMPLICIT_GLOBAL:
            yield ident


_LOOP_STATEMENTS = (
    JsDoWhileStatement,
    JsForStatement,
    JsForInStatement,
    JsForOfStatement,
    JsWhileStatement,
)


def _labels_a_loop(body: Statement | None) -> bool:
    """
    Whether *body*, the statement a label is written on, is an iteration statement once every label
    nested inside it is unwrapped, which is the statement a labeled `continue` has to name.
    """
    while isinstance(body, JsLabeledStatement):
        body = body.body
    return isinstance(body, _LOOP_STATEMENTS)


def _jump_leaves_its_target(script: JsScript) -> bool:
    """
    Whether *script* holds a `break` or `continue` no statement around it answers: an unlabeled one
    outside every loop — a `continue` that a `switch` alone stands around as well — or one whose label
    no statement around it spells, or whose label names no loop where the jump is a `continue`. The
    language refuses such a text before it runs, so it is a `SyntaxError` at the call that evaluates
    it, whatever the destination would read; the parser here reads it anyway, so the question is
    asked of the tree. A jump written inside a nested function is asked there, of the statements of
    that function alone.
    """
    stack: list[tuple[Node, bool, bool, frozenset[tuple[str, bool]]]] = [
        (stmt, False, False, frozenset()) for stmt in reversed(script.body)
    ]
    while stack:
        node, in_loop, in_switch, labels = stack.pop()
        child_loop, child_switch, child_labels = in_loop, in_switch, labels
        if isinstance(node, JsBreakStatement):
            if node.label is None:
                if not in_loop and not in_switch:
                    return True
            elif all(node.label.name != name for name, _ in labels):
                return True
        elif isinstance(node, JsContinueStatement):
            if node.label is None:
                if not in_loop:
                    return True
            elif (node.label.name, True) not in labels:
                return True
        elif isinstance(node, _LOOP_STATEMENTS):
            child_loop = True
        elif isinstance(node, JsSwitchStatement):
            child_switch = True
        elif isinstance(node, JsLabeledStatement) and node.label is not None:
            child_labels = labels | {(node.label.name, _labels_a_loop(node.body))}
        elif isinstance(node, FUNCTION_NODES):
            child_loop = False
            child_switch = False
            child_labels = frozenset()
        for child in node.children():
            stack.append((child, child_loop, child_switch, child_labels))
    return False


def _parameter_names(func: Node) -> list[str]:
    """
    The names *func* binds for its parameters, flattening binding patterns to their leaves.
    """
    names: list[str] = []
    for param in getattr(func, 'params', None) or []:
        names.extend(identifier.name for identifier in _target_identifiers(param))
    return names


def _scope_redeclares(stmts: Sequence[Statement], prebound: frozenset[str]) -> bool:
    """
    Whether one of *stmts* binds a name its own scope already binds where the language refuses the
    second: a `let`, `const` or `class` declaration of a name the same scope binds lexically, with
    `var`, with a function declaration, or in *prebound*, the parameters or `catch` binding of the
    scope. A nested block is a scope of its own, so a `let` shadowing an outer name there is no
    redeclaration; a `var` and a lexical name of the same scope are one either way round.
    """
    lex: set[str] = set()
    var: set[str] = set()
    pending: list[tuple[Sequence[Statement], frozenset[str]]] = []
    for stmt in stmts:
        current = stmt
        while isinstance(current, JsLabeledStatement):
            current = current.body
        if current is None:
            continue
        if isinstance(current, JsVariableDeclaration):
            for decl in current.declarations:
                if not isinstance(decl, JsVariableDeclarator) or not isinstance(decl.id, JsIdentifier):
                    continue
                name = decl.id.name
                if current.kind is JsVarKind.VAR:
                    var.add(name)
                elif name in lex or name in var or name in prebound:
                    return True
                else:
                    lex.add(name)
        elif isinstance(current, JsFunctionDeclaration):
            if current.id is not None:
                var.add(current.id.name)
        elif isinstance(current, JsClassDeclaration):
            if current.id is None:
                continue
            if current.id.name in lex or current.id.name in var or current.id.name in prebound:
                return True
            lex.add(current.id.name)
        elif isinstance(current, FUNCTION_NODES):
            body = current.body
            if isinstance(body, JsBlockStatement):
                pending.append((body.body, frozenset(_parameter_names(current))))
        elif isinstance(current, JsBlockStatement):
            pending.append((current.body, frozenset()))
        elif isinstance(current, JsIfStatement):
            for branch in (current.consequent, current.alternate):
                if branch is not None:
                    pending.append(([branch], frozenset()))
        elif isinstance(current, JsForStatement):
            head: list[Statement] = []
            if isinstance(current.init, JsVariableDeclaration):
                head.append(current.init)
            if current.body is not None:
                head.append(current.body)
            pending.append((head, frozenset()))
        elif isinstance(current, (JsForInStatement, JsForOfStatement)):
            parts: list[Statement] = []
            if isinstance(current.left, JsVariableDeclaration):
                parts.append(current.left)
            if current.body is not None:
                parts.append(current.body)
            pending.append((parts, frozenset()))
        elif isinstance(current, (JsWhileStatement, JsDoWhileStatement, JsWithStatement)):
            if current.body is not None:
                pending.append(([current.body], frozenset()))
        elif isinstance(current, JsSwitchStatement):
            cases = [case.body for case in current.cases if isinstance(case, JsSwitchCase)]
            pending.append(([stmt for body in cases for stmt in body], frozenset()))
        elif isinstance(current, JsTryStatement):
            if current.block is not None:
                pending.append((current.block.body, frozenset()))
            if current.finalizer is not None:
                pending.append((current.finalizer.body, frozenset()))
            if current.handler is not None and current.handler.body is not None:
                caught = frozenset(
                    identifier.name for identifier in _target_identifiers(current.handler.param)
                )
                pending.append((current.handler.body.body, caught))
        else:
            for nested in walk_scope(current):
                if isinstance(nested, FUNCTION_NODES) and isinstance(nested.body, JsBlockStatement):
                    pending.append((nested.body.body, frozenset(_parameter_names(nested))))
    if lex & var or lex & prebound:
        return True
    return any(_scope_redeclares(nested, pre) for nested, pre in pending)


def _redeclares_a_lexical_name(script: JsScript) -> bool:
    """
    Whether *script* binds one name twice where the language refuses the second, in any scope it
    holds, nested functions included. Such a text is a `SyntaxError` at the call that evaluates it,
    whatever the destination would read; the parser here reads it anyway, so the question is asked
    of the tree.
    """
    return _scope_redeclares(script.body, frozenset())


def _body_declared_bindings(body_model: SemanticModel) -> list[Binding]:
    """
    The bindings a `Function`-constructed body declares at its top level — the `var`, function,
    `let`, `const`, and `class` bindings that inlining would hoist into the caller's scope. Implicit
    globals are excluded: those are writes to globals, covered by the free-name check rather than
    introduced as new bindings.
    """
    return [
        binding for binding in body_model.root_scope.bindings.values()
        if binding.kind is not BindingKind.IMPLICIT_GLOBAL
    ]


def _landing_scope(binding: Binding, scope: ReflectedScope, site_scope: Scope) -> Scope | None:
    """
    The scope a top-level declaration of a reflected body lands in once the body is spliced at a
    site in *site_scope*, where it bound a name of the body's own, or `None` where the splice puts
    it where the body itself would. A `Function`-constructed body's declarations are its own and
    land where they hoist to at the site. `eval` code keeps its `let`, `const` and `class` to
    itself and so lands them at the site, where the classic script a string timer runs keeps none
    and is declined (`ReflectedScope.CLASSIC_SCRIPT`); its `var` and function declarations land in
    the scope they would land in without the splice.
    """
    if binding.is_lexical:
        return site_scope
    if scope is ReflectedScope.FUNCTION_CONSTRUCTOR and binding.is_hoisted:
        return site_scope.var_scope
    return None


def _global_code_reads(
    parsed: JsScript,
    body_model: SemanticModel,
    names: Collection[str],
) -> list[tuple[Expression, str]] | None:
    """
    For every reference *parsed* makes to one of the free *names*, the expression that reads it and
    the text global code reads it with: the name itself, or `typeof` of it where the reference is
    the operand of one, since an unresolvable name answers `typeof` with a string and every other
    read with a `ReferenceError`. `None` where a reference does anything else — writes or deletes
    the name, or is the shorthand of a property, whose key the name also is — or where a bare name
    standing at the reference would not reach the global scope: a `with` body may supply it, a
    direct `eval` may have declared it, or the body binds `eval` there, which the indirect `eval`
    reading it must denote.
    """
    reads: list[tuple[Expression, str]] = []
    for ident in parsed.walk():
        if (
            not isinstance(ident, JsIdentifier)
            or ident.name not in names
            or not body_model.is_reference(ident)
        ):
            continue
        if reference_role(ident) is not Role.READ:
            return None
        if isinstance(ident.parent, JsProperty) and ident.parent.shorthand:
            return None
        if not body_model.bare_name_reaches_the_host(ident.name, ident):
            return None
        if not body_model.bare_name_reaches_the_host('eval', ident):
            return None
        holder = enclosing_operator(ident)
        if isinstance(holder, JsUnaryExpression) and holder.operator == 'typeof':
            reads.append((holder, F'typeof {ident.name}'))
        else:
            reads.append((ident, ident.name))
    return reads


def _indirect_eval_of(text: str) -> JsCallExpression:
    """
    The indirect `eval` of *text*, which runs it as global code wherever it stands.
    """
    return JsCallExpression(
        callee=JsSequenceExpression(expressions=[
            JsNumericLiteral(value=0, raw='0'),
            JsIdentifier(name='eval'),
        ]),
        arguments=[make_string_literal(text)],
    )


def _as_the_function_it_answers(parsed: JsScript) -> JsScript | None:
    """
    The evaluated text *parsed* rewritten as the one expression its value is, where it declares a
    function and answers it by name, `function f() {...} f;`: a named function expression, which
    creates the same function under the same name, the name bound inside it as the declaration bound
    it. A `use strict` directive of the text makes the function strict and moves into its body; a
    function whose parameters forbid the directive there is declined, and so is one whose body may
    write its own name, which the declaration lets it do and the expression does not. `None` for
    any other text. Where else the declaration would have been visible is the caller's question.
    """
    prologue = directive_prologue(parsed)
    strict = declares_use_strict(parsed)
    if len(prologue) != int(strict):
        return None
    rest = parsed.body[len(prologue):]
    if len(rest) != 2:
        return None
    declaration, answer = rest
    if not isinstance(declaration, JsFunctionDeclaration) or declaration.id is None:
        return None
    if not isinstance(answer, JsExpressionStatement):
        return None
    name = strip_parens(answer.expression) if answer.expression is not None else None
    if not isinstance(name, JsIdentifier) or name.name != declaration.id.name:
        return None
    if strict and not all(isinstance(param, JsIdentifier) for param in declaration.params):
        return None
    body_model = build_semantic_model(parsed)
    binding = body_model.binding_of(declaration.id)
    if binding is None or not body_model.binding_never_reassigned(binding):
        return None
    body = declaration.body
    if body is None:
        return None
    if strict:
        set_body(body, [*prologue, *body.body])
    function = JsFunctionExpression(
        id=JsIdentifier(name=declaration.id.name),
        params=list(declaration.params),
        body=body,
        generator=declaration.generator,
        is_async=declaration.is_async,
    )
    set_body(parsed, [JsExpressionStatement(expression=function)])
    return parsed


def _direct_eval_of_its_parameter(
    function: Node,
    free_global_name: Callable[[Expression | None], str | None],
) -> JsCallExpression | None:
    """
    The direct `eval` a call of *function* answers, where its body is one `return` of the direct
    `eval` of its first parameter, a plain name it never writes:

        function w(code) { return eval(code); }

    A call of it runs the text it is handed in a new scope of *function*, which holds that
    parameter and the call's `arguments`.
    """
    answered = expression_a_call_answers(function) if isinstance(function, FUNCTION_NODES) else None
    if answered is None or (answer := answered.sole_expression) is None or not answered.param_names:
        return None
    evaluated = strip_parens(answer)
    if not isinstance(evaluated, JsCallExpression) or not is_direct_eval_call(evaluated):
        return None
    if free_global_name(evaluated.callee) != 'eval' or len(evaluated.arguments) != 1:
        return None
    argument = strip_parens(evaluated.arguments[0])
    if not isinstance(argument, JsIdentifier) or argument.name != answered.param_names[0]:
        return None
    return evaluated


def _body_written_free_names(body_model: SemanticModel, parsed: JsScript) -> set[str]:
    """
    The names *parsed* writes without binding them locally — the subset of `_body_free_names` whose
    reference is an assignment target rather than a read — and the globals it writes through a
    spelling of the global object (`window.m = 5`,
    `refinery.lib.scripts.js.analysis.model.SemanticModel.global_alias_member_name`). A body that
    only reads a free name changes nothing about what the name denotes elsewhere, while one that
    writes it gives every later consultation of that name a value the pinned model has never seen.
    """
    written = {
        ident.name for ident in _free_references(body_model, parsed)
        if reference_role(ident) is not Role.READ
    }
    for node in parsed.walk():
        if (
            isinstance(node, JsMemberExpression)
            and is_member_write_target(node)
            and (name := body_model.global_alias_member_name(node)) is not None
        ):
            written.add(name)
    return written


_NEVER_A_STRING = (
    JsFunctionExpression,
    JsArrowFunctionExpression,
    JsClassExpression,
    JsObjectExpression,
    JsArrayExpression,
    JsNumericLiteral,
    JsBigIntLiteral,
    JsBooleanLiteral,
    JsNullLiteral,
    JsRegExpLiteral,
)


def _never_a_string(node: Node) -> bool:
    """
    Whether *node* evaluates to no string, whatever the program does: a function, class, object or
    array it makes, or a literal of no string.
    """
    return isinstance(strip_parens(node), _NEVER_A_STRING)


def _names_no_string(model: SemanticModel, node: Node) -> bool:
    """
    Whether *node* is a name whose binding holds one value that is no string, whatever the program
    does: a function or class the binding declares, or a value of which `_never_a_string` holds. It
    is read as a question of the values of that binding.
    """
    name = strip_parens(node)
    if not isinstance(name, JsIdentifier) or (binding := model.resolve(name)) is None:
        return False

    def holds_no_string() -> bool:
        value = model.singular_value(binding)
        if isinstance(value, (JsFunctionDeclaration, JsClassDeclaration)):
            return True
        return value is not None and _never_a_string(value)
    return model.reading_the_values_of(binding, holds_no_string)


def _read_of_the_whole_program(
    method: Callable[Concatenate[JsReflectionInlining, _P], _R],
) -> Callable[Concatenate[JsReflectionInlining, _P], _R]:
    """
    The method *method* of `JsReflectionInlining`, run as a read of the whole program
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.reading_the_whole_program`).
    """
    @functools.wraps(method)
    def reading(self: JsReflectionInlining, *args: _P.args, **kwargs: _P.kwargs) -> _R:
        return self.held_models().model.reading_the_whole_program(lambda: method(self, *args, **kwargs))
    return reading


class _Splices(Container[str]):
    """
    The names the splices of a run declare, write or consume. A name found among them reads what the
    looks of the run spliced anywhere in the program (*noting*): a site declined for it in this run
    is due at the next, which decides it on models that see the splice. The names are asked about
    one at a time and never listed, so that every answer that finds one notes the read.
    """

    def __init__(self, noting: Callable[[], None]):
        self._noting = noting
        self._names: set[str] = set()

    def add(self, names: Iterable[str]) -> None:
        """
        Record that a splice declares, writes or consumes *names*.
        """
        self._names.update(names)

    def __contains__(self, name: object) -> bool:
        if found := name in self._names:
            self._noting()
        return found

    def isdisjoint(self, names: Iterable[str]) -> bool:
        """
        Whether none of *names* is among the names spliced.
        """
        return not any([name in self for name in names])

    def __bool__(self) -> bool:
        return bool(self._names)


class JsReflectionInlining(PinnedUnitTransformer):
    """
    Inline reflective code execution: `eval`, `Function` constructor, constructor chains, and
    indirect invocation via `setTimeout` and `setInterval`.

    The pass looks at one unit of the semantic model at a time
    (`refinery.lib.scripts.js.deobfuscation.helpers.PinnedUnitTransformer`): the look at a unit
    inlines the reflective sites of its code (`JsReflectionInlining.look`). It neither walks nor
    renews the models it holds: a splice puts code the held models do not know, which no decision of
    the run reads (`JsReflectionInlining.run`), and the one thing a decision reads of another one
    of the run, the names that run spliced, holds the site back to the next run (`_Splices`).
    """

    walks = False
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

    _read_effect: Callable[[Node], bool]
    _alias_name: Callable[[Expression | None], str | None]
    _free_global: Callable[[Expression | None], str | None]
    _eval_string: Callable[[Expression | None], str | None]
    _intrinsic_callee: Callable[[Expression | None], bool]
    _pending_retire: dict[int, JsIdentifier]
    _retire_candidates: dict[int, JsIdentifier]
    _pending_atomic: dict[int, list[JsVariableDeclarator]]
    _spliced_names: _Splices

    def renews_after_edits(self) -> bool:
        return False

    def run(self, program: Node) -> None:
        """
        Inline every reflective site in the units due, holding the semantic model for the sweep.

        Each inline splices in code that was a string, so this pass *can* reveal facts its held model
        predates — `eval('Math.floor = f')` makes a write visible that no pre-inline model could see. What
        makes holding the model sound is the precondition rather than the absence of such reveals: this
        transform only ever does work on a script that has a reflective surface — the eval, `Function`,
        timer, and constructor-chain sites it inlines are themselves read surfaces — and
        `has_reflection_surface`
        being true withdraws trust from every intrinsic (see
        `refinery.lib.scripts.js.analysis.effects.EffectModel.trusted_intrinsic`). No fold against a
        built-in can be admitted anywhere inside this window, so a write revealed here cannot be acted on
        before the pin is released and the model rebuilt. Inlining can only turn that flag off, never on,
        which leaves the held answer the stricter one. The write-side refusal
        (`SemanticModel.has_opaque_global_write`) does not share that never-on property — a splice can
        write one (`eval('globalThis[k] = f')`) — but it does not need it: while the read surface
        stands, the same folds are refused under either fact, and the work sites keep the read
        surface standing for as long as there is work to do.

        The retirement of consumed temporaries is the one decision that argument cannot carry — whether a
        temporary is still named is a structural fact the splices themselves change — so it runs after the
        pin is released, against the model rebuilt over the post-splice tree. That rebuild is the second
        root-model build a pass with a retirement candidate pays, and the only one. It runs apart from
        the run (`refinery.lib.scripts.js.analysis.reads.apart`): its candidates are those of the run
        alone, so what it reads is read for no decision of a later run.

        Should this transform ever run on a script with no reflective surface, or should that flag stop
        gating intrinsic trust, this argument does not hold and the pin must be reconsidered. The
        tampering oracle (`refinery.lib.scripts.js.analysis.cache.ModelCache.builtins_intact_at`) is
        that reconsideration for the consumers that hold an anchor: the pass holds it with its sites
        found on the tree it entered on, and a site whose string it inlines stands for the inlined
        code, the argument `refinery.lib.scripts.js.analysis.tampering` states in full. The consumer
        that does not ask keeps the program-wide refusal above.
        """
        assert isinstance(program, JsScript)
        self._spliced_names = _Splices(self._reading_the_whole_program)
        self._read_effect = self._dynamic_read_effect(program)
        self._alias_name = self._alias_member_name(program)
        self._free_global = self._free_global_name(program)
        self._base_droppable = self._reflective_base_droppable(program)
        self._eval_string = self._string_argument_value(program)
        self._intrinsic_callee = self._function_intrinsic_callee(program)
        self._pending_retire = {}
        self._retire_candidates = {}
        self._pending_atomic = {}
        super().run(program)
        with apart():
            self._retire_consumed_temporaries(program)

    def look(self, program: Node, unit: Node) -> None:
        """
        Inline the reflective sites of the code of *unit* (`code_of`): its statements, then its
        calls standing in an expression, then its string timers, each stage over the code as the
        stage before left it: walked again wherever a stage edited the tree.
        """
        assert isinstance(program, JsScript)
        version = tree_version(program)
        code = list(self.code_of(unit))
        self._inline_statements(program, unit, code)
        if tree_version(program) != version:
            if not is_attached(unit):
                return
            version = tree_version(program)
            code = list(self.code_of(unit))
        self._inline_expressions(program, code)
        if tree_version(program) != version:
            code = list(self.code_of(unit))
        self._lower_timers(program, code)

    def _reading_the_whole_program(self) -> None:
        """
        Note that the look reads the whole program.
        """
        self.held_models().model.noting_the_whole_program()

    def _note_retirement(self, site: Node, binding: Binding | None) -> None:
        """
        Record that inlining the reflective call at *site* would retire the single-use temporary
        *binding* — the local whose sole value is the `Function` construction the call invokes, or
        the `eval` it calls.
        The note is provisional: it is keyed by the site and only acted on once
        `_confirm_retirement` sees the inlining committed, so a resolution the caller declines (a
        body that could not be reduced to an expression, a statement `_sanitize_inlined_body`
        rejects) retires nothing. The note keeps the one declaration of the temporary, taken before
        the inlining edits the tree; a temporary declared more than once is not noted.
        """
        if binding is None:
            return
        declarations = self.held_models().model.reading_the_values_of(binding, lambda: list(binding.declarations))
        if len(declarations) == 1:
            self._pending_retire[id(site)] = declarations[0]

    def _confirm_retirement(self, site: Node) -> None:
        """
        Acknowledge that the inlining at *site* was committed, marking its temporary a retirement
        candidate. Whether the candidate may actually go is decided by `_retire_consumed_temporaries`
        against the model rebuilt after the pin, where every read the splices added is visible.
        """
        declaration = self._pending_retire.pop(id(site), None)
        if declaration is not None:
            self._retire_candidates[id(declaration)] = declaration

    def _retire_consumed_temporaries(self, root: JsScript) -> None:
        """
        Drop the declarator of each single-assignment temporary whose construction invocations this
        pass inlined, or whose `eval` it called and this pass inlined the code of, and which nothing
        in the post-splice tree still names. The read of `eval` is free of effects, and it no longer
        surfaces once the temporary holding it goes, which is how it is read for the others: a
        temporary another surface may name goes only once every such surface is the `eval` of one
        that goes. The construction itself is side-effect-free precisely because the inlining
        succeeded — `_resolve_reflected_body` parses the code and declines a body it cannot, so a
        construction whose body was inlined provably parses and cannot throw — which is the judgment
        `refinery.lib.scripts.js.analysis.effects.EffectModel` withholds from an intrinsic under a
        live reflection surface and only this pass, having parsed the code, can make. That judgment
        covers the construction alone: its arguments are ordinary expressions whose effects the
        retirement would delete, so each must be droppable on its own.

        Every question is asked of the model rebuilt after the pin, because the splices this pass
        committed are exactly what the pinned model cannot see: a spliced `eval` body or lowered timer
        that names the temporary, the handed-over global object a folded finder minted through which a
        callee reads it as a property (both counted by `nothing_still_names`), and the name code
        outside the file reaches
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_from_outside`). A reflective
        surface that survives the pass — an `eval` this pass declined, a string timer it could not
        lower — can name the temporary at runtime with no reference any model records, so any such
        site outside the candidates' own constructions refuses the retirement; the constructions
        themselves are the one surface whose code this pass parsed, which is what makes them
        transparent rather than opaque.
        """
        if not self._retire_candidates:
            return
        cache = model_cache(self, root)
        model = cache.model
        transparent: set[int] = set()
        candidates: list[tuple[Binding, JsVariableDeclarator, list[Expression], int | None]] = []
        for declaration in self._retire_candidates.values():
            binding = model.binding_of(declaration)
            if binding is None or binding.exported or len(binding.declarations) != 1:
                continue
            if model.stores_elsewhere(declaration):
                continue
            declarator = binding.declarations[0].parent
            if not isinstance(declarator, JsVariableDeclarator) or declarator.init is None:
                continue
            value = strip_parens(declarator.init)
            if isinstance(value, (JsCallExpression, JsNewExpression)):
                transparent.add(id(value.callee))
                candidates.append((binding, declarator, list(value.arguments), None))
            elif isinstance(value, JsIdentifier) and value.name == 'eval' and model.resolve(value) is None:
                candidates.append((binding, declarator, [], id(value)))
        retired: list[JsVariableDeclarator] = []
        pending = candidates
        while pending:
            left: list[tuple[Binding, JsVariableDeclarator, list[Expression], int | None]] = []
            for candidate in pending:
                binding, declarator, arguments, read = candidate
                if not nothing_still_names(model, [declarator]) or model.reached_from_outside(binding):
                    continue
                if not all(_droppable(cache, argument) for argument in arguments):
                    continue
                if any(
                    id(site) not in transparent and id(site) != read
                    for site in model.reflection_surface_sites(binding)
                ):
                    left.append(candidate)
                    continue
                retired.append(declarator)
                if read is not None:
                    transparent.add(read)
            if len(left) == len(pending):
                break
            pending = left
        for declarator in retired:
            remove_declarator(declarator)
            self.mark_changed()

    def _dynamic_read_effect(self, root: JsScript) -> Callable[[Node], bool]:
        """
        A predicate reporting whether reading a node fires a `with` object's getter or may throw a
        `ReferenceError` a creating write has not certainly completed for, resolved against *root*'s
        current model. Threaded into the reflective-inlining safety checks so a read that may fire a
        getter or throw is never dropped as if it were pure — the same throwing read leaf every
        other discarding context asks
        (`refinery.lib.scripts.js.analysis.effects.EffectModel.throwing_read_effect` over the shared
        establishment proof). Resolved lazily through the shared cache, so a script with no
        reflective site builds no model.
        """
        def read_effect(node: Node) -> bool:
            cache = model_cache(self, root)
            return cache.effects.read_throws(node, cache.read_established)
        return read_effect

    def _alias_member_name(self, root: JsScript) -> Callable[[Expression | None], str | None]:
        """
        A resolver reporting the intrinsic a global-object-alias member names — `window.eval` yields
        `'eval'`, `globalThis['setTimeout']` yields `'setTimeout'` — or `None` when the base is not the
        real, unshadowed global object. A local `window` (a parameter, a `var`, a `with`-object
        property) names an ordinary object whose member is not the reflective intrinsic and must not be
        inlined; the model's shadow- and dynamic-scope-aware check is the single source of that judgment.
        Resolved lazily against *root*'s current model, mirroring `_dynamic_read_effect`.
        """
        def resolve(callee: Expression | None) -> str | None:
            if callee is None:
                return None
            member = strip_parens(callee)
            if not isinstance(member, JsMemberExpression):
                return None
            base = strip_parens(member.object)
            if isinstance(base, JsIdentifier) and base.name in self._spliced_names:
                return None
            model = model_cache(self, root).model
            if model.scope_of(member) is None:
                return None
            name = model.global_alias_member_name(member)
            if name is not None and name in self._spliced_names:
                return None
            return name
        return resolve

    def _reflective_base_droppable(self, root: JsScript) -> Callable[[Expression | None], bool]:
        """
        Whether the base of a global-object-alias `eval` member may be discarded when its call is
        inlined. The base must name *this* realm's global object (`names_this_realms_global_object`, the
        shared same-realm-alias predicate the finder fold and the alias-member collapse also key on),
        never the cross-realm `top`/`frames`, whose `eval` runs code in another realm the inline would
        move it out of; and it must resolve without throwing under the pinned host
        (`SemanticModel.read_may_throw`), so the `ReferenceError` a lacking host raises reading it is not
        dropped. Resolved lazily against *root*'s current model like `_alias_member_name`.
        """
        def resolve(callee: Expression | None) -> bool:
            member = strip_parens(callee) if callee is not None else None
            if not isinstance(member, JsMemberExpression):
                return False
            model = model_cache(self, root).model
            base = strip_parens(member.object)
            if not isinstance(base, JsIdentifier) or not names_this_realms_global_object(model, base):
                return False
            return not model.read_may_throw(base)
        return resolve

    def _free_global_name(self, root: JsScript) -> Callable[[Expression | None], str | None]:
        """
        A resolver reporting the reflective intrinsic a bare callee identifier denotes — `eval` yields
        `'eval'`, `Function` yields `'Function'`, a timer or `execScript` its own name — or `None`. Only
        a name that could name such a callee is resolved; any other identifier is declined before any
        model lookup, since no caller acts on a non-reflective name. A local binding (a parameter, a
        `var`, a `with`-object property) of the name is an ordinary value, not the intrinsic, and must
        not drive an inline; the model resolves a reference to its binding for a shadow and to `None` for
        a free global, and `read_has_dynamic_effect` rejects a name read through a dynamic scope.
        Resolved lazily against *root*'s current model, mirroring `_dynamic_read_effect`.
        """
        def resolve(callee: Expression | None) -> str | None:
            if callee is None:
                return None
            ident = strip_parens(callee)
            if not isinstance(ident, JsIdentifier) or ident.name not in _REFLECTIVE_CALLEE_NAMES:
                return None
            if ident.name in self._spliced_names:
                return None
            model = model_cache(self, root).model
            if model.scope_of(ident) is None:
                return None
            if model.resolve(ident) is None and not model.read_has_dynamic_effect(ident):
                return ident.name
            return None
        return resolve

    def _no_opaque_global_write_before(self, root: JsScript, at: Node) -> bool:
        """
        Whether no store into the global object under a key only the run knows may have replaced a
        global by the time *at* runs: the program makes no such store
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.has_opaque_global_write`), or the
        tampering oracle orders every one after *at*
        (`refinery.lib.scripts.js.analysis.cache.ModelCache.builtins_intact_at`). A global a bare
        name reads, a reflective intrinsic among them, is what its name says at *at* only where this
        holds; a store the text spells under the name binds the name in the model, which resolving
        the name declines already.
        """
        cache = model_cache(self, root)
        return not cache.model.has_opaque_global_write() or cache.builtins_intact_at(at)

    def _string_argument_value(self, root: JsScript) -> Callable[[Expression | None], str | None]:
        """
        A resolver folding an argument expression to the string it denotes — `atob('...')` to the code
        it decodes — or `None`. The interpreter is given *root*'s semantic model, because a call it
        answers from the built-in registry is the built-in only where nothing has bound that name,
        and the run's effect model, because whether it is the built-in at all is the trust question
        no model-free fold may skip. Resolved lazily against *root*'s current models, mirroring
        `_dynamic_read_effect`. The fold is read as the code of the unit holding the argument, the
        interpreter noting what it reads beyond it; an argument that cannot be a string
        (`_never_a_string`), or a name holding no string (`_names_no_string`), is declined before
        it, on what the declining reads alone.
        """
        def resolve(node: Expression | None) -> str | None:
            if node is None or _never_a_string(node):
                return None
            cache = model_cache(self, root)
            model = cache.model
            if model.scope_of(node) is None or _names_no_string(model, node):
                return None
            unit = model.unit_of(node)
            if unit is None:
                return model.reading_the_whole_program(lambda: folded(node, model, cache.effects))
            return model.reading_the_code_of(unit, lambda: folded(node, model, cache.effects))

        def folded(node: Expression, model: SemanticModel, effects: EffectModel) -> str | None:
            if self._spliced_names and any(
                isinstance(ident, JsIdentifier) and ident.name in self._spliced_names
                for ident in node.walk()
            ):
                return None
            return _try_eval_string_arg(node, model, effects)
        return resolve

    def _function_intrinsic_callee(self, root: JsScript) -> Callable[[Expression | None], bool]:
        """
        A resolver reporting whether a callee expression denotes the `Function` intrinsic — the
        bare free global, a `.constructor` navigation (from a literal, or from a name the model pins
        to one function), or a name holding one of those, transitively. This is the callee half of
        every `Function`-construction extraction: a construction spelled with any of those
        spellings builds the function the named intrinsic does, from the same arguments.

        The recognition itself is the one shared vocabulary
        (`refinery.lib.scripts.js.analysis.tampering.denotes_function_intrinsic`), consumed here
        with the model's facts and this pass's own string resolution and effect checks: the same
        recognizer answers the tampering oracle's construction sites. The alias hops resolve with
        the position supplied — the cache's tampering model, its `singular_value_at` — so a
        volatile alias the run can order answers where the stock question declines. A resolver it
        cannot decide declines the inline, which is the safe answer for both consumers of it.
        """
        def resolve(callee: Expression | None) -> bool:
            cache = model_cache(self, root)
            model = cache.model
            if callee is None:
                return False
            return model.reading_the_code_of(
                callee,
                lambda: denotes_function_intrinsic(
                    callee,
                    model,
                    cache.effects,
                    cache.dominance,
                    eval_string=self._eval_string,
                    read_effect=self._read_effect,
                    positioned_value=cache.tampering.singular_value_at,
                    spliced_names=self._spliced_names,
                    builtin_function=self._builtin_function(root),
                ) is True,
            )

        return resolve

    def _builtin_function(self, root: JsScript) -> Callable[[Node], bool]:
        """
        A resolver reporting whether an expression denotes a function the language installs, as the
        simplifier decides it (`refinery.lib.scripts.js.deobfuscation.helpers.denoted_value` with
        the run's effect model), whose `constructor` read the effect model says still reaches
        `Function`: `[].at` and `''.constructor` do. A name holding a constructor denotes it as long
        as the program writes nothing on it by name, while handing it to code that gives it a
        `constructor` of its own is recorded by key alone, so the second question is asked of every
        such function. Every expression it decides reads without an effect. Resolved lazily against
        *root*'s current models.
        """
        def resolve(node: Node) -> bool:
            cache = model_cache(self, root)
            model = cache.model
            if model.scope_of(node) is None:
                return False
            known, value = denoted_value(
                node,
                model,
                lambda converted: coerces_uninterceptably(cache.effects, converted),
                lambda: cache.effects,
            )
            if not known or not isinstance(value, BuiltinFunction):
                return False
            return cache.effects.builtin_function_constructor_untouched(value)

        return resolve

    def _inline_statements(self, root: JsScript, unit: Node, code: list[Node]) -> None:
        """
        Inline the reflective statements of *code*, the code of *unit*: the statement *unit* is
        where it stands at the top of *root*, and those of each block of its code.
        """
        if (
            unit.parent is root
            and isinstance(unit, Statement)
            and (parsed := self._statements_inlined(unit, root, True)) is not None
        ):
            self._remove_consumed_temporaries_of(unit, None, 0)
            edit = BodyEdit(root)
            edit.splice(unit, parsed)
            edit.apply()
            self._confirm_retirement(unit)
            self.mark_changed()
            return
        for container in code:
            if not isinstance(container, JsBlockStatement):
                continue
            body = container.body
            i = 0
            while i < len(body):
                original = body[i]
                parsed = self._statements_inlined(original, root, False)
                if parsed is None:
                    i += 1
                    continue
                i -= self._remove_consumed_temporaries_of(original, container, i)
                set_body(container, [*body[:i], *parsed, *body[i + 1:]])
                self._confirm_retirement(original)
                self.mark_changed()
                i += len(parsed)

    def _statements_inlined(
        self, original: Statement, root: JsScript, at_global_scope: bool,
    ) -> list[Statement] | None:
        """
        The statements the reflective statement *original* becomes, its completion held where the
        options ask it to be, or `None` where it is no reflective statement this pass inlines.
        """
        resolved = self._try_resolve_statement(original, root, at_global_scope)
        if resolved is None:
            return None
        mode, parsed = resolved
        parsed = sanitize_inlined_body(parsed)
        if parsed is None:
            self._pending_atomic.pop(id(original), None)
            return None
        if preserves_script_return(self.options) and mode is not _EndValueMode.NONE:
            reaches = reaches_script_completion(original, root)
            if mode is _EndValueMode.SEED_UNDEFINED:
                parsed = seed_script_end_value(parsed, reaches_completion=reaches)
            else:
                parsed = preserve_script_end_value(
                    parsed,
                    returns_undefined=True,
                    reaches_completion=reaches,
                )
        return parsed

    def _inline_expressions(self, root: JsScript, code: list[Node]) -> None:
        """
        Inline the reflective calls of *code* that stand in an expression.
        """
        for node in code:
            if not isinstance(node, JsCallExpression):
                continue
            if isinstance(node.parent, JsExpressionStatement):
                continue
            replacement = self._try_resolve_expression(node, root)
            if replacement is None:
                continue
            _replace_in_parent(node, replacement)
            self._remove_consumed_temporaries_of(node, None, 0)
            self._confirm_retirement(node)
            self.mark_changed()

    def _lower_timers(self, root: JsScript, code: list[Node]) -> None:
        """
        Rewrite a string-argument timer — `setTimeout("code", delay)`, `setInterval`, and their
        `setImmediate`/global-alias variants — into a deferred function call
        `setTimeout(function () { code }, delay)`, so the evaluated code is deobfuscated without changing
        when or how often it runs. Unlike the eval and constructor paths, a timer is not inlined at the
        call site: its value is a handle and its execution is deferred, so only its code string is
        lowered. `execScript` is not a timer — it evaluates synchronously — so it is inlined in place by
        `_try_resolve_statement` instead of lowered here.
        """
        for node in code:
            if isinstance(node, JsCallExpression):
                self._try_lower_timer(node, root)

    def _try_lower_timer(self, node: JsCallExpression, root: JsScript) -> None:
        """
        Replace a string timer's code argument with a function wrapping the parsed code, when that code
        runs safely in the global scope the timer would give it. The wrapper is defined at the call site,
        so it is held to the same global-scope safety as an indirect eval — its `this` is rewritten to
        `globalThis`, its free names must still denote the same global, and a top-level declaration
        (whose global or transient environment a local function cannot reproduce) or a `return`/`await`
        that a plain function body cannot host declines the lowering, leaving the string timer intact.
        The body lands inside that wrapper and not as text at the site, so the words it is weighed
        against are those a plain function reads: `await` and `yield` are names there, and
        `arguments` is the wrapper's own, whatever the site reads them as.
        """
        code = _extract_string_call_code(
            node,
            TIMER_NAMES,
            alias_name=self._alias_name,
            free_global_name=self._free_global,
            eval_string=self._eval_string,
        )
        if code is None:
            return
        resolved = self._resolve_reflected_body(
            code,
            node,
            root,
            ReflectedScope.CLASSIC_SCRIPT,
            at_global_scope=False,
            destination=function_context(False, False),
        )
        if resolved is None:
            return
        block = JsBlockStatement(body=resolved.body)
        wrapper = JsFunctionExpression(params=[], body=block)
        block.parent = wrapper
        for stmt in resolved.body:
            stmt.parent = block
        _replace_in_parent(node.arguments[0], wrapper)
        self.mark_changed()

    def _try_resolve_statement(
        self, stmt: Statement, root: JsScript, at_global_scope: bool,
    ) -> tuple[_EndValueMode, list[Statement]] | None:
        """
        Resolve a statement-position reflective call to the statements it should become, paired with
        how its completion must be held under `preserve_script_return`, or `None`. A
        `Function`-constructor pack is unpacked and its substituted body admitted like any constructed
        body; a direct or indirect `eval` and a `Function` body are handled by
        `_resolve_reflected_call`; `execScript("code")` runs its code synchronously in the global scope
        and discards the value, so at statement position it is replaced by that code inlined in place.
        An `await`-ed call is not a plain call expression here, so it is left for the expression pass,
        which rewrites the `eval` inside `await eval("expr")` to `await (expr)` without dropping the
        `await`.

        The first element is the completion adaptation the inlined body needs (`_EndValueMode`). A
        constructed function and `execScript` returned `undefined` unless the body ends in a value
        `return` the splice exposes, so a fall-off body is forced to `undefined`. An `eval` returned its
        own code's completion — a value the code answers with, or `undefined` where it completes empty —
        which the inlined body reproduces on its own, seeded at `undefined` for the empty run.
        """
        if not isinstance(stmt, JsExpressionStatement) or stmt.expression is None:
            return None
        node = stmt.expression
        if not isinstance(node, JsCallExpression):
            return None
        sync = _extract_string_call_code(
            node,
            SYNC_EVAL_NAMES,
            alias_name=self._alias_name,
            free_global_name=self._free_global,
            eval_string=self._eval_string,
        )
        if sync is not None:
            parsed = self._resolve_reflected_body(
                sync, stmt, root, ReflectedScope.CLASSIC_SCRIPT, at_global_scope,
            )
            if parsed is None:
                return None
            return _EndValueMode.FORCE_UNDEFINED, parsed.body
        if _pack_shape(node, free_global_name=self._free_global) is not None:
            return self._unpacked(node, stmt, root, at_global_scope)
        resolved = self._resolve_reflected_call(node, stmt, root, at_global_scope)
        if resolved is None:
            return None
        scope, script = resolved
        if scope is ReflectedScope.FUNCTION_CONSTRUCTOR:
            mode = (
                _EndValueMode.FORCE_UNDEFINED
                if body_returns_undefined(script.body)
                else _EndValueMode.NONE
            )
        else:
            mode = _EndValueMode.SEED_UNDEFINED
        return mode, script.body

    @_read_of_the_whole_program
    def _unpacked(
        self, node: JsCallExpression, stmt: Statement, root: JsScript, at_global_scope: bool,
    ) -> tuple[_EndValueMode, list[Statement]] | None:
        """
        The statements a `Function`-constructor pack at statement *stmt* becomes, its body
        unpacked (`_try_unpack_function_constructor`) and admitted like any constructed body, paired
        with how its completion must be held, or `None`.
        """
        pack = _try_unpack_function_constructor(
            node,
            free_global_name=self._free_global,
            model=model_cache(self, root).model,
        )
        if pack is None:
            return None
        packed, site_resolved, substituted = pack
        admitted = self._admit_reflected_body(
            packed, stmt, root, ReflectedScope.FUNCTION_CONSTRUCTOR, at_global_scope,
            site_resolved=site_resolved,
            substituted=substituted,
        )
        if admitted is None:
            return None
        constructed = (
            _EndValueMode.FORCE_UNDEFINED
            if body_returns_undefined(admitted.body)
            else _EndValueMode.NONE
        )
        return constructed, list(admitted.body)

    def _try_resolve_expression(self, node: JsCallExpression, root: JsScript) -> Expression | None:
        resolved = self._resolve_reflected_call(node, node, root, at_global_scope=False)
        if resolved is None:
            return None
        scope, parsed = resolved
        body = parsed.body
        if scope is ReflectedScope.FUNCTION_CONSTRUCTOR:
            if len(body) == 1 and isinstance(stmt := body[0], JsReturnStatement) and stmt.argument is not None:
                return stmt.argument
            return self._called_in_place(parsed, node, root)
        if len(body) != 1:
            return None
        stmt = body[0]
        if isinstance(stmt, JsExpressionStatement) and stmt.expression is not None:
            return stmt.expression
        return None

    def _called_in_place(self, parsed: JsScript, node: JsCallExpression, root: JsScript) -> Expression | None:
        """
        The function a `Function` construction builds, written out with the admitted body *parsed*
        and called where its invocation *node* stood, or `None` where the body may not be held by a
        plain function written there. This is what the construction was: a sloppy function of no
        parameters, called with no receiver. An `eval` has no such form, since its value is the
        completion of its code and its declarations land in the scope that runs it.

        The admission weighed the body as statements spliced at *node*, whose declarations land in
        the scope around it; inside the function they stay its own, as they were. It is therefore
        stricter than the function needs and never admits a body the function would change. What it
        does not ask is whether the text is legal where it now stands, because it read the text in
        the context of *node*, which may read `await` and `yield` as operators where the function
        reads them as names.
        """
        if collect_strict_violations(
            parsed,
            strict=self._destination_may_be_strict(node, root),
            module=model_cache(self, root).model.file_kind.may_be_an_es_module,
            context=function_context(False, False),
        ):
            return None
        block = JsBlockStatement(body=parsed.body)
        function = JsFunctionExpression(params=[], body=block)
        call = JsCallExpression(callee=function, arguments=[])
        block.parent = function
        function.parent = call
        for stmt in parsed.body:
            stmt.parent = block
        return call

    def _resolve_reflected_call(
        self,
        node: JsCallExpression,
        site: Node,
        root: JsScript,
        at_global_scope: bool,
    ) -> tuple[ReflectedScope, JsScript] | None:
        """
        Dispatch a reflective call to the safety gate for its execution scope, pairing the resolved body
        with that scope or returning `None` to decline. A `Function` constructor or constructor chain is
        a fresh global-scope function; a direct `eval` runs in the caller's scope; an indirect `eval`
        runs in the global scope. A string timer is not inlined here: its value is a handle, not the
        code's completion value, and its deferred execution is preserved instead by `_lower_timers`.

        A construction whose body the inline route declines — one that binds parameters or reads its
        `arguments`, or a call that passes any — is not the end: `_try_evaluate_construction` executes
        the constructed body over the call's argument values, so a body too entangled to splice as
        text can still resolve the call to the value it answers.
        """
        read_effect = self._read_effect
        alias_name = self._alias_name
        free_global_name = self._free_global
        resolved = self._resolved_constructor_call(node, root)
        if resolved is not None:
            ctor_call, retire, code, ctor_binds = resolved
            parsed = self._resolve_reflected_body(
                code,
                site,
                root,
                ReflectedScope.FUNCTION_CONSTRUCTOR,
                at_global_scope,
                binds=ctor_binds,
                invocation_arguments=node.arguments,
            )
            if parsed is not None:
                self._note_retirement(site, retire)
                return ReflectedScope.FUNCTION_CONSTRUCTOR, parsed
            parsed = self._try_atomic_construction_inline(
                node,
                site,
                ctor_call,
                retire,
                code,
                root,
                at_global_scope,
                binds=ctor_binds,
            )
            if parsed is not None:
                return ReflectedScope.FUNCTION_CONSTRUCTOR, parsed
            self._try_evaluate_construction(node, site, ctor_call, code, retire, root)
            return None
        direct = _extract_eval_code(
            node, free_global_name=free_global_name, eval_string=self._eval_string)
        if direct is not None:
            parsed = self._resolve_reflected_body(
                direct, site, root, ReflectedScope.DIRECT_EVAL, at_global_scope,
            )
            return (ReflectedScope.DIRECT_EVAL, parsed) if parsed is not None else None
        code = _extract_indirect_eval_code(
            node, read_effect, alias_name=alias_name, free_global_name=free_global_name,
            eval_string=self._eval_string, base_droppable=self._base_droppable)
        temporary: Binding | None = None
        if code is None and (through := self._eval_through_a_name(node, root)) is not None:
            code, temporary = through
        if code is not None:
            parsed = self._resolve_reflected_body(
                code, site, root, ReflectedScope.GLOBAL_EVAL, at_global_scope,
            )
            if parsed is None:
                return None
            self._note_retirement(site, temporary)
            return ReflectedScope.GLOBAL_EVAL, parsed
        parsed = self._resolve_eval_wrapper_call(node, site, root)
        return (ReflectedScope.DIRECT_EVAL, parsed) if parsed is not None else None

    def _eval_through_a_name(self, node: JsCallExpression, root: JsScript) -> tuple[str, Binding] | None:
        """
        The text *node* runs where it is an indirect `eval` through a name, with that name, or
        `None`:

            var e = eval;
            e(text);

        The callee is a name whose one value is the free global `eval`
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.singular_value`), in place before
        the call
        (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.binding_established_before`),
        that no text this run spliced writes (`_spliced_names`), and that the call is the one read
        of: no other call through it runs code that may give it another value first. The read of
        `eval` the name holds is the one reflective surface that may name it
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reflection_surface_sites`), and no
        store under a key only the run knows may have replaced `eval` or the name by the call
        (`_no_opaque_global_write_before`).
        """
        callee = strip_parens(node.callee)
        if node.optional or len(node.arguments) != 1 or not isinstance(callee, JsIdentifier):
            return None
        if callee.name in self._spliced_names:
            return None
        cache = model_cache(self, root)
        model = cache.model
        if (binding := model.resolve(callee)) is None:
            return None

        def holds_eval() -> bool:
            value = strip_parens(model.singular_value(binding))
            return (
                isinstance(value, JsIdentifier)
                and self._free_global(value) == 'eval'
                and model.reads_of(binding) == (callee,)
                and all(site is value for site in model.reflection_surface_sites(binding))
                and cache.dominance.binding_established_before(binding, node)
            )
        if not model.reading_the_values_of(binding, holds_eval) or not self._no_opaque_global_write_before(root, node):
            return None
        if (code := string_value(node.arguments[0]) or self._eval_string(node.arguments[0])) is None:
            return None
        return code, binding

    def _resolve_eval_wrapper_call(
        self,
        node: JsCallExpression,
        site: Node,
        root: JsScript,
    ) -> JsScript | None:
        """
        The text a call of a function answering the direct `eval` of its parameter runs
        (`_direct_eval_of_its_parameter`), where it means at *site* what it means in the scope the
        call creates, or `None`. The call must reach that function, hand it a string, and pass no
        other argument that is not droppable. The text is read in the mode of the function's
        `eval`; a function it declares and answers is the expression of that function
        (`_as_the_function_it_answers`), whose declaration nothing else in that scope sees. What
        remains is admitted as an `eval` at *site* whose text runs at the function's `eval`
        (`_admit_reflected_body` with an origin). The function's `eval` must still be the language's
        when the call runs (`_no_opaque_global_write_before`).
        """
        if node.optional or not node.arguments or any(isinstance(a, JsSpreadElement) for a in node.arguments):
            return None
        cache = model_cache(self, root)
        model = cache.model
        function = cache.effects.static_callee(node)
        if function is None:
            return None
        if not model.holds_a_direct_eval(function):
            return None
        origin = model.reading_the_code_below(
            function,
            lambda: _direct_eval_of_its_parameter(function, self._free_global),
        )
        if origin is None:
            return None
        return self._eval_wrapper_call_resolved(node, site, root, origin)

    @_read_of_the_whole_program
    def _eval_wrapper_call_resolved(
        self, node: JsCallExpression, site: Node, root: JsScript, origin: JsCallExpression,
    ) -> JsScript | None:
        """
        The text a call *node* of a function answering the direct `eval` *origin* of its parameter
        runs, admitted at *site*, as `_resolve_eval_wrapper_call` gives it, or `None`.
        """
        cache = model_cache(self, root)
        if not cache.dominance.callee_established_before(node):
            return None
        code = string_value(node.arguments[0]) or self._eval_string(node.arguments[0])
        if code is None or not self._no_opaque_global_write_before(root, node):
            return None
        if not all(self._argument_may_be_dropped(argument, root) for argument in node.arguments[1:]):
            return None
        parsed = _try_parse(
            code,
            strict=strict_mode_at(origin) or self._destination_may_be_strict(site, root),
            module=cache.model.file_kind.may_be_an_es_module,
            context=code_context_at(origin),
        )
        if parsed is None:
            return None
        if len(parsed.body) != 1:
            parsed = _as_the_function_it_answers(parsed)
            if parsed is None:
                return None
        return self._admit_reflected_body(
            parsed, site, root, ReflectedScope.DIRECT_EVAL, False, origin=origin,
        )

    def _resolved_constructor_call(
        self, node: JsCallExpression, root: JsScript,
    ) -> _ResolvedConstruction | None:
        """
        The `Function` construction that *node* invokes with its body
        (`_extract_function_body_code`), paired with the single-use temporary to retire once its
        sole read is inlined (or `None` to retire nothing). For the immediate forms —
        `Function("code")()`, `new Function(...)()`, `(function(){}).constructor("code")()` — the
        construction is `node`'s own callee. When the callee is a bare identifier, the construction is
        the value the name provably holds (`SemanticModel.singular_value`, which already declines a
        reassigned or dynamically rebindable binding), taken only where that value is established before
        *node* (`DominanceModel.binding_established_before`) so the invocation cannot read it out of its
        temporal dead zone — and not at all for a script-scope name while the program stores a property
        on the global object under a runtime key (`SemanticModel.has_opaque_global_write`) that the
        tampering oracle does not clear at *node* (`ModelCache.builtins_intact_at`): under the script
        execution model such a name is a property of that object, the one such a write may rebind, so
        its spelled value is not what the call runs — unless every write is guaranteed to follow the
        invocation. A value that is not itself a construction declines, whatever it denotes: a name
        holding the intrinsic (`var g = f.constructor`) makes a call through it a construction —
        one that *builds* a function and never runs it — so there is no invocation for this to
        resolve, and the call stays standing. The body is inlined at *node*, never the
        construction relocated, so a `Function` reference in the initializer keeps its original scope;
        retiring the dead temporary is
        left to `_retire_consumed_temporaries` on the model rebuilt after the pass. Whether the
        value is a construction is read first, so the orderings are asked only of a construction,
        and its body, whose code may take a fold to read, only for a call they admit.
        """
        callee = strip_parens(node.callee)
        if isinstance(callee, (JsCallExpression, JsNewExpression)):
            if not self._intrinsic_callee(callee.callee):
                return None
            body = _extract_function_body_code(callee, eval_string=self._eval_string)
            return None if body is None else _ResolvedConstruction(callee, None, *body)
        if not isinstance(callee, JsIdentifier):
            return None
        if callee.name in self._spliced_names:
            return None
        model = model_cache(self, root).model
        if (binding := model.resolve(callee)) is None:
            return None
        if not isinstance(model.singular_value(binding), (JsCallExpression, JsNewExpression, JsParenthesizedExpression)):
            return None
        return model.reading_the_values_of(binding, lambda: self._construction_held_by(binding, node, root))

    def _construction_held_by(
        self, binding: Binding, node: JsCallExpression, root: JsScript,
    ) -> _ResolvedConstruction | None:
        """
        The `Function` construction *binding* holds where *node* invokes it through its name, with
        its body, as `_resolved_constructor_call` gives it, or `None`.
        """
        cache = model_cache(self, root)
        value = strip_parens(cache.model.singular_value(binding))
        if not isinstance(value, (JsCallExpression, JsNewExpression)):
            return None
        if not self._intrinsic_callee(value.callee):
            return None
        if (
            binding is not None
            and binding.scope is cache.model.root_scope
            and not self._no_opaque_global_write_before(root, node)
        ):
            return None
        if not cache.dominance.binding_established_before(binding, node):
            return None
        body = _extract_function_body_code(value, eval_string=self._eval_string)
        return None if body is None else _ResolvedConstruction(value, binding, *body)

    @_read_of_the_whole_program
    def _try_atomic_construction_inline(
        self,
        node: JsCallExpression,
        site: Node,
        ctor_call: Node,
        retire: Binding | None,
        code: str,
        root: JsScript,
        at_global_scope: bool,
        *,
        binds: bool = False,
    ) -> JsScript | None:
        """
        The atomic route: splice the constructed body at the invocation and delete the temporaries
        that spell the construction in the same edit, admitting the body against the tree that edit
        leaves. The plain route holds every site-scope binding of a spliced body's names to the
        global-resolution rule and every declaration to the capture rule, which is sound — but a
        body whose injected dead code names exactly the holder (`var h = … .constructor`) or the
        construction temporary (`var f = h(code)`) collides only with bindings the fold itself
        consumes, and the collision is an artifact of asking before the edit. This route asks
        after it: the bindings are excluded from the model's answers, so a name they occupy resolves
        past it and a use resolving to one is carried off.

        Only the temporaries may be deleted this way. Everything else the plain route refuses for
        stays refused — a free name resolving to a binding the fold keeps, a declaration capturing
        a live reference — because the exclusion covers no binding but the consumed ones.

        The route runs only where the plain admission declined, so a construction whose argument
        is not droppable (`atob(…)`) keeps every fold the plain route already gives it: the atomic
        gates — a droppable initializer for each holder, arguments no other fold must keep — are
        asked of no construction that inlines without them. A body that binds parameters keeps
        declining with the plain route, which is where the evaluation route below picks it up.
        """
        if binds:
            return None
        cache = model_cache(self, root)
        aliases = function_intrinsic_aliases(
            ctor_call.callee, cache.model, cache.effects, cache.dominance,
            eval_string=self._eval_string, read_effect=self._read_effect,
            positioned_value=cache.tampering.singular_value_at,
            spliced_names=self._spliced_names,
            builtin_function=self._builtin_function(root),
        )
        if aliases is None:
            return None
        consumed = list(aliases)
        if retire is not None:
            consumed.append(retire)
        if not consumed:
            return None
        declarators = self._consumed_temporaries_may_go(cache, consumed, ctor_call, site)
        if declarators is None:
            return None
        parsed = self._resolve_reflected_body(
            code, site, root, ReflectedScope.FUNCTION_CONSTRUCTOR, at_global_scope,
            invocation_arguments=node.arguments,
            exclude=frozenset(consumed),
        )
        if parsed is None:
            return None
        self._spliced_names.add(binding.name for binding in consumed)
        self._pending_atomic[id(site)] = declarators
        return parsed

    def _consumed_temporaries_may_go(
        self,
        cache: ModelCache,
        consumed: list[Binding],
        ctor_call: Node,
        site: Node,
    ) -> list[JsVariableDeclarator] | None:
        """
        Whether every temporary the fold consumes — the holder names the construction's callee
        resolves through and the construction binding itself — may be deleted together with the
        splice, returning their declarators or `None`. The questions are the ones
        `_retire_consumed_temporaries` asks after the pin, asked here against the pinned model
        because this deletion rides the same edit as the splice rather than following it: nothing
        outside the region the edit replaces may still name a temporary (a second read, a
        `with`-body use, an alias through a form no pass matches), no host the analyst named
        reaches one, and no opaque reflective surface the edit does not carry off could name one
        at runtime with no reference any model records. The construction itself is the one surface
        whose code this fold parsed, which is what makes deleting it side-effect-free; its
        arguments and each holder's initializer must be droppable on their own — a `.constructor`
        read is a property read, droppable only while the chain it consults is intact. The hop
        ordering the recognizer proves is what makes each declarator hold the value the
        construction read, so no establishment question is asked here again.
        """
        model = cache.model
        declarators: list[JsVariableDeclarator] = []
        for binding in consumed:
            if binding.exported or len(binding.declarations) != 1:
                return None
            declaration = binding.declarations[0]
            declarator = declaration.parent
            if not isinstance(declarator, JsVariableDeclarator) or declarator.init is None:
                return None
            if model.stores_elsewhere(declaration):
                return None
            if model.reached_from_outside(binding):
                return None
            declarators.append(declarator)
        region = [site, *declarators]
        if not nothing_still_names(model, region):
            return None
        for binding in consumed:
            if any(
                not any(
                    surface is removed or surface.is_descendant_of(removed)
                    for removed in region
                )
                for surface in model.reflection_surface_sites(binding)
            ):
                return None
        for declarator in declarators:
            init = strip_parens(declarator.init)
            if init is ctor_call:
                continue
            if not self._droppable_within_region(cache, init, region):
                return None
        if not all(
            self._droppable_within_region(cache, argument, region)
            for argument in ctor_call.arguments
        ):
            return None
        return declarators

    def _droppable_within_region(
        self, cache: ModelCache, node: Node, region: list[Node],
    ) -> bool:
        """
        Whether dropping the evaluation of *node* — an initializer or construction argument
        inside *region* — removes nothing observable, with every member read judged on the tree
        the edit deleting *region* leaves standing rather than the one the pass is pinned to.
        The reads this asks about all live inside the region, so each one's chain question
        reaches `getter_free_read_dropped_with`, which forgives exactly the opaque surfaces the
        same edit carries off and none of those it leaves.
        """
        return _droppable(cache, node, lambda member: cache.effects.getter_free_read_dropped_with(member, region))

    def _remove_consumed_temporaries_of(
        self, site: Node, container: Node | None, index: int,
    ) -> int:
        """
        Delete the declarators the committed splice at *site* consumes — the second half of the one
        edit `_try_atomic_construction_inline` admitted against — returning how many statements
        vanished from the body of *container* before *index*, so a caller splicing at that index
        splices at the shifted one. Where the splice does not replace a statement of *container*'s
        body — *container* is `None` — the declarators' parents are untouched by the replacement
        and no shift is returned. A declaration left with other declarators keeps its statement,
        which is why only a sole declarator counts as taking one away.
        """
        removed = self._pending_atomic.pop(id(site), [])
        vanished = 0
        body = get_body(container) if container is not None else None
        for declarator in removed:
            declaration = declarator.parent
            if (
                body is not None
                and isinstance(declaration, JsVariableDeclaration)
                and declaration.parent is container
                and len(declaration.declarations) == 1
                and next((k for k, s in enumerate(body) if s is declaration), len(body)) < index
            ):
                vanished += 1
            remove_declarator(declarator)
        return vanished

    @_read_of_the_whole_program
    def _try_evaluate_construction(
        self,
        node: JsCallExpression,
        site: Node,
        ctor_call: Node,
        code: str,
        retire: Binding | None,
        root: JsScript,
    ) -> None:
        """
        The evaluation route: execute the body a `Function` construction builds over the argument
        values the call passes, and replace the call with the value it answers. Where the inline
        route splices the body's text — sound only where nothing in it binds parameters, reads
        `arguments`, or observes the call's arguments — this route runs the body as an interpreter
        would, so exactly the bodies the inline route exists for are the ones this one resolves:
        the decoders that fold their arguments through `arguments[p]`.

        The interpreter runs the parsed fragment against two models, one question per model. The
        real program's effect model answers name integrity — which built-in is still the built-in
        — and the tampering oracle vouches for it at *node*, the anchor: a construction a later
        tampering site would not reach may trust what the program-wide questions refuse. The
        fragment model over the parsed body answers name resolution, so a free name in the fragment
        denotes the host global or nothing, never a binding of the real tree, and where the body
        holds a function, the effect model over it summarizes the functions the body declares and
        calls. That one is built apart from the computation in progress
        (`refinery.lib.scripts.js.analysis.reads.apart`): it is a model of the fragment, which no
        update of the real tree changes.

        Two static gates refuse before anything runs. The fragment may not write a free name —
        every write form, through the role machinery — for an execution that replaced the call
        would drop the write the real program performs. And the fragment's free names must be
        disjoint from the real tree's root-scope bindings: script-level `let`, `const`, `class`
        and `var` names live in the global lexical environment, visible to a `Function`-constructed
        body, so a fragment reading one answers a binding this route cannot see. Root scope only —
        a binding nested inside a function is invisible to code the global scope runs, and reading
        it as though it were reachable is what the tree-binding gate exists to stop.

        A third gate refuses a fragment reading a name this pass has spliced in. The route runs
        inside the pass's pinned-model window, so a statement an earlier site of the same pass
        inlined — the write an `eval` carried, spliced after the models were built — is one no
        pinned fact records: the name's write is invisible to the effect model that would refuse
        it, and the fragment would answer a value the program replaced. The names the pass has
        spliced are the gate's own record, the same one the inline route refuses through.

        The route's remaining safety is the rule `refinery.lib.scripts.js.analysis.tampering`
        states for a pass that asks across its own edits: the sites are found on the tree the pass
        entered on, and a site whose string the pass inlined stands for the inlined code.
        """
        fragment = _parse_construction_function(ctor_call, code)
        if fragment is None:
            return
        fragment_script, function = fragment
        cache = model_cache(self, root)
        fragment_model = build_semantic_model(fragment_script)
        if _body_written_free_names(fragment_model, fragment_script):
            return
        free = _body_free_names(fragment_model, fragment_script)
        if not free.isdisjoint(cache.model.root_scope.bindings):
            return
        if not self._spliced_names.isdisjoint(free):
            return
        argument_values = self._construction_argument_values(node, root)
        if argument_values is None:
            return
        summaries = None
        if any(isinstance(nested, FUNCTION_NODES) for nested in function.walk() if nested is not function):
            with apart():
                summaries = build_effects(fragment_model)
        interpreter = JsInterpreter(
            effects=cache.effects,
            model=fragment_model,
            anchor=node,
            tampering=cache.tampering,
            summaries=summaries,
        )
        try:
            result = interpreter.execute(function, argument_values)
        except INTERPRETATION_FAILURES:
            return
        self._note_retirement(site, retire)
        if not replace_with_value(node, result):
            return
        self._confirm_retirement(site)
        self.mark_changed()

    def _construction_argument_values(
        self, node: JsCallExpression, root: JsScript,
    ) -> list | None:
        """
        The values of *node*'s arguments, extracted under the evaluator's gates: a literal value,
        or an interpreter evaluation — anchored at *node*, like the execution it feeds — of an
        argument whose evaluation is side-effect free and cannot throw before the body runs.
        `None` refuses the call: an argument with an effect or a throw is the program's business,
        not a value this route may consume silently. Passing the values, rather than substituting
        their text, is what keeps call-time binding — the value is read at the call, whatever the
        name held when the fragment was written.
        """
        cache = model_cache(self, root)
        values: list = []
        for argument in node.arguments:
            if argument is None:
                return None
            ok, value = extract_literal_value(argument)
            if ok:
                values.append(value)
                continue
            if not _droppable(cache, argument):
                return None
            interpreter = JsInterpreter(
                effects=cache.effects,
                anchor=node,
                tampering=cache.tampering,
                established=cache.dominance.binding_established_before,
            )
            try:
                values.append(interpreter.eval_expression(argument))
            except INTERPRETATION_FAILURES:
                return None
        return values

    def _argument_may_be_dropped(self, argument: Node, root: JsScript) -> bool:
        """
        Whether replacing a call that passes *argument* with the body it invokes may drop the
        argument's evaluation. A literal is required — the value the call reads is one no splice of
        the body reproduces, so anything that reads a name or runs a call keeps the call standing —
        and the literal must additionally be one whose evaluation is side-effect free and cannot
        throw, the same question `_retire_consumed_temporaries` asks of the arguments of a
        construction it drops: a fold never mutes the program's own effects. The second gate holds
        of every literal the first admits today, and is what keeps the first one sound to widen.
        """
        ok, _ = extract_literal_value(argument)
        if not ok:
            return False
        return _droppable(model_cache(self, root), argument)

    def _destination_may_be_strict(self, site: Node, root: JsScript) -> bool:
        """
        Whether the destination of an inline could run the spliced text in strict mode. A
        syntactically strict site is strict, and so is every site of a file that may run as an ES
        module (`refinery.lib.scripts.js.analysis.model.SemanticModel.may_run_as_strict`): the
        `module` execution model covers a strict ES module and a sloppy CommonJS file alike, and
        nothing in the file tells the two apart. Under the `commonjs` model the file's own text
        decides.

        This is the one mode the reflected text must be legal and mode-invariant in, because inlining
        must be sound for the strict reading too: a sloppy-only body spliced into what turns out to be
        an ES module is a `SyntaxError` that takes the whole file down, or behaves differently, where
        the call it replaced merely raised one the site caught. The sloppy reading only ever inlines a
        strict subset of what this admits, so declining here costs a CommonJS-only recall and never a
        soundness; the `commonjs` model is how an analyst who knows the file is CommonJS recovers
        it. This is why it is asked at every reflection strictness gate rather than left to
        `refinery.lib.scripts.js.strict.strict_mode_at`, whose pure-tree answer is blind to the
        execution model, and why the complementary sloppy-conservative gates — a mapped `arguments`
        object, a rest unpacking — read `refinery.lib.scripts.js.strict.strict_mode_at` alone: their
        soundness runs the other way, so they must assume the sloppy CommonJS reading, not the
        strict one.
        """
        return model_cache(self, root).model.may_run_as_strict(site)

    @_read_of_the_whole_program
    def _resolve_reflected_body(
        self,
        code: str,
        site: Node,
        root: JsScript,
        scope: ReflectedScope,
        at_global_scope: bool,
        *,
        binds: bool = False,
        destination: CodeContext | None = None,
        invocation_arguments: Sequence[Node] | None = None,
        exclude: Collection[Binding] = (),
    ) -> JsScript | None:
        """
        Parse reflectively evaluated *code* and admit it through `_admit_reflected_body`, or decline
        (`None`). A body that binds parameters (*binds*) cannot be inlined as text, so it declines
        before the parse; a body that observes its arguments declines in the admission, which has
        the parsed body to ask. *invocation_arguments* is the argument list of the call the splice
        would replace, where the code is a construction's body and the call is the invocation of
        what it built — `None` where the site is no call that passes any. *destination* is the
        context the text is read in once spliced, where that is not *site*'s own: a string timer's
        body lands inside a plain function of its own. *exclude* is the set of bindings the same
        edit deletes, handed to the admission as its post-rewrite view.
        """
        if binds:
            return None
        parsed = _try_parse(
            code,
            strict=self._destination_may_be_strict(site, root),
            module=model_cache(self, root).model.file_kind.may_be_an_es_module,
            context=code_context_at(site) if destination is None else destination,
        )
        if parsed is None:
            return None
        return self._admit_reflected_body(
            parsed, site, root, scope, at_global_scope,
            invocation_arguments=invocation_arguments,
            exclude=exclude,
        )

    @_read_of_the_whole_program
    def _admit_reflected_body(
        self,
        parsed: JsScript,
        site: Node,
        root: JsScript,
        scope: ReflectedScope,
        at_global_scope: bool,
        *,
        site_resolved: frozenset[str] = frozenset(),
        substituted: Collection[JsIdentifier] = (),
        invocation_arguments: Sequence[Node] | None = None,
        exclude: Collection[Binding] = (),
        origin: JsCallExpression | None = None,
    ) -> JsScript | None:
        """
        Decide whether inlining the reflected body *parsed* at *site* preserves meaning, given the
        `ReflectedScope` it runs in. Global-scope code — a `Function`-constructed body or indirect
        `eval`/string-timer code — must run in the global sloppy mode it would have: a strict
        context at *site* declines a body that would diverge under strict mode
        (`diverges_under_strict`), as does a `"use strict"` prologue; every receiver `this` becomes
        `globalThis`; and a body reading `arguments`, `super`, or `new.target`, or a free name that
        no longer denotes the same global at *site* — including one a `with` on the path could
        capture — declines. Where the file may run as CommonJS, a name the host binds around the
        file (`refinery.lib.scripts.js.analysis.model.Binding.supplied_by_host`) is such a name,
        written or not: global code reading `require` reads a global that does not exist, and the
        same text at *site* reads the one the host hands the file. A `Function`-constructed body
        that only reads such a name keeps reading the global scope, each read becoming an indirect
        `eval` of the name (`_global_code_reads`), where `eval` is still the language's at *site*
        (`_no_opaque_global_write_before`); any other use of the name declines. A direct `eval` in
        such a body reads and declares names on the scope chain at run time, which no free-name
        check sees; where the file runs as a module, the chain at *site* holds the file's own scope
        and, for a CommonJS file, the host's parameters, so the body declines. Direct `eval` runs in
        the caller's scope, which is *site* itself, so its references and `this` are already correct
        there and only the checks below apply. A top-level `return` is a SyntaxError in evaluated
        code, so an eval body with one declines. Declaration handling is delegated to
        `_reflected_declarations_safe`. Anything not provably safe is left intact (returns `None`) —
        declining is always sound.

        *invocation_arguments* is the argument list of the call the splice replaces, where the site
        is the invocation of a construction: the call evaluates those arguments before the body
        runs, so a splice that drops them may mute an effect or a throw. Every one of them must be
        droppable — `_argument_may_be_dropped` — and a body reading its `arguments` declines below,
        for the call's arguments are exactly what such a body observes.

        *site_resolved* is the one exemption the pack route earns: a name its proxy substitution
        introduced resolves at the site by construction, the accessor spelling it being defined
        there, so it is not held to the global-resolution rule the reflected code's own free names
        must meet. The exemption is conditional, and the admission holds the condition itself:
        every identifier entering the body from outside its own text must still resolve to the
        implicit global where it lands, asked of the model this admission builds. Those the pack
        substitution spliced in (*substituted*) are declined where a body binding captures one; a
        landing inside a `with` body is accepted, since the `with` objects of packed code rebind
        the machinery names the pack itself spells and never the accessor targets. Those the
        receiver rewrite above synthesized are declined wherever a bare `globalThis` does not reach
        the global object
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.bare_name_reaches_the_host`), a
        `with` body among them, since the original read was of the receiver, which no `with` object
        supplies. That holds of the body and of the site alike: the free-name check below accepts a
        script-level `var globalThis` for reaching the global object's property, but the receiver
        is the object itself, not whatever the program stored under that name. Every other check
        still applies to an exempted name.

        Every name-based answer above is read from the model pinned before any splice, so a body
        naming what an earlier splice this pass declared or wrote is declined outright: for such a
        name the pinned lookup, capture, and dominance answers describe a tree that no longer
        exists. The declined site is untouched and inlines on the next pass, whose model has seen
        the splice. A body that only reads names no splice bound contributes nothing to that veto,
        so a chain of sites sharing free reads still inlines in one pass.
        """
        resolves_globally = scope is not ReflectedScope.DIRECT_EVAL
        site_is_strict = strict_mode_at(site)
        if declares_use_strict(parsed) and (resolves_globally or not site_is_strict):
            return None
        synthesized: list[JsIdentifier] = []
        if resolves_globally:
            synthesized = rewrite_receiver_this_to_global(parsed)
            if references_receiver_this(parsed) or references_new_target(parsed):
                return None
        if scope is not ReflectedScope.FUNCTION_CONSTRUCTOR and _has_top_level_return(parsed.body):
            return None
        if invocation_arguments and any(
            argument is not None and not self._argument_may_be_dropped(argument, root)
            for argument in invocation_arguments
        ):
            return None
        body_model = build_semantic_model(parsed)
        for ident in substituted:
            binding = body_model.resolve(ident)
            if binding is not None and binding.kind is not BindingKind.IMPLICIT_GLOBAL:
                return None
        if not all(
            body_model.bare_name_reaches_the_host('globalThis', ident) for ident in synthesized
        ):
            return None
        if resolves_globally and self._destination_may_be_strict(site, root) and diverges_under_strict(
            parsed, body_model, site_resolved,
        ):
            return None
        free = _body_free_names(body_model, parsed)
        if resolves_globally and 'arguments' in free:
            return None
        declarations = _body_declared_bindings(body_model)
        declared = {binding.name for binding in declarations}
        if not self._spliced_names.isdisjoint(free | declared):
            return None
        if origin is not None and not self._runs_alike_at_its_origin(
            parsed, body_model, free, declared, origin, site, root,
        ):
            return None
        if not free and not declared:
            return parsed
        root_model = model_cache(self, root).model
        site_scope = root_model.scope_of(site)
        if site_scope is None:
            return None
        if synthesized and not root_model.bare_name_reaches_the_host('globalThis', site):
            return None
        host_bound: set[str] = set()
        global_reads: list[tuple[Expression, str]] = []
        if resolves_globally and free:
            if crosses_dynamic_scope(site_scope):
                return None
            if (
                root_model.file_kind.scopes_declarations_to_the_file
                and any(is_direct_eval_call(node) for node in parsed.walk())
            ):
                return None
            for name in free:
                if name in site_resolved:
                    continue
                binding = root_model.lookup(name, site_scope, exclude=exclude)
                if binding is None or root_model.global_code_finds(binding):
                    continue
                if scope is not ReflectedScope.FUNCTION_CONSTRUCTOR or not binding.supplied_by_host:
                    return None
                host_bound.add(name)
        if host_bound:
            if (
                'eval' in self._spliced_names
                or not root_model.bare_name_reaches_the_host('eval', site)
                or not self._no_opaque_global_write_before(root, site)
            ):
                return None
            reads = _global_code_reads(parsed, body_model, host_bound)
            if reads is None:
                return None
            global_reads = reads
        renamed: dict[Binding, str] = {}
        if declared:
            landing = host_landing_names(
                declarations,
                lambda binding: _landing_scope(binding, scope, site_scope),
                root_model,
                (root, parsed),
                body_model,
            )
            if landing is None or not self._reflected_declarations_safe(
                body_model, root_model, site_scope, site, scope, at_global_scope, landing, exclude,
            ):
                return None
            renamed = landing
        for read, text in global_reads:
            _replace_in_parent(read, _indirect_eval_of(text))
        rename_bindings(renamed)
        self._spliced_names.add(renamed.get(binding, binding.name) for binding in declarations)
        self._spliced_names.add(_body_written_free_names(body_model, parsed))
        return parsed

    def _runs_alike_at_its_origin(
        self,
        parsed: JsScript,
        body_model: SemanticModel,
        free: set[str],
        declared: set[str],
        origin: JsCallExpression,
        site: Node,
        root: JsScript,
    ) -> bool:
        """
        Whether the text *parsed*, which runs at *origin*, a direct `eval` in a function the call at
        *site* runs, does at *site* what it does there. The scope it runs in is a new one of that
        function, so a declaration of the text lands there and nothing at *site* sees it, and its
        `this`, `new.target` and `arguments` are the function's: none of them may be in the text.
        Every free name must find the same binding from *origin* and from *site*, none of the
        function's own, with no `with` body or direct `eval` able to supply it on either path. A
        direct `eval` anywhere in the text reads, when it runs, the scopes around the place the text
        runs, the function's among them, which no free-name check sees, so the text may hold none.
        The text is read in the mode of *origin*, and where *site* may read it in the other mode it
        must not run differently there (`diverges_under_strict`).
        """
        if declared or 'arguments' in free:
            return False
        if any(is_direct_eval_call(node) for node in parsed.walk()):
            return False
        if references_receiver_this(parsed) or references_new_target(parsed):
            return False
        origin_is_strict = strict_mode_at(origin) or declares_use_strict(parsed)
        if (
            origin_is_strict and not strict_mode_at(site)
            or not origin_is_strict and self._destination_may_be_strict(site, root)
        ):
            if diverges_under_strict(parsed, body_model, frozenset()):
                return False
        model = model_cache(self, root).model
        function = enclosing_function(origin)
        origin_scope = model.scope_of(origin)
        site_scope = model.scope_of(site)
        if function is None or origin_scope is None or site_scope is None:
            return False
        if crosses_dynamic_scope(origin_scope) or crosses_dynamic_scope(site_scope):
            return False
        for name in free:
            binding = model.lookup(name, origin_scope)
            if binding is not model.lookup(name, site_scope):
                return False
            if binding is None:
                if (
                    model.free_name_reachable_by_direct_eval(origin.arguments[0])
                    or model.free_name_reachable_by_direct_eval(site)
                ):
                    return False
            elif binding.declared_within(function):
                return False
        return True

    def _reflected_declarations_safe(
        self,
        body_model: SemanticModel,
        root_model: SemanticModel,
        site_scope: Scope,
        site: Node,
        scope: ReflectedScope,
        at_global_scope: bool,
        renamed: Mapping[Binding, str],
        exclude: Collection[Binding] = (),
    ) -> bool:
        """
        Whether the top-level declarations of a reflected body can be reproduced by inlining it at the
        call site, each under the name *renamed* gives it, if any. A `Function`-constructed body's
        declarations are local to the created function and lift into the caller's scopes
        (`refinery.lib.scripts.js.deobfuscation.helpers.inlined_declarations_safe`); evaluated code
        declares in its execution scope and is handled by `_eval_declarations_safe`. *exclude*
        carries the atomic fold's post-rewrite view to the lift check.
        """
        if scope is ReflectedScope.FUNCTION_CONSTRUCTOR:
            return inlined_declarations_safe(
                body_model.root_scope,
                root_model,
                site_scope,
                exclude=exclude,
                renamed=renamed,
            )
        return self._eval_declarations_safe(
            body_model, root_model, site_scope, site, scope, at_global_scope, renamed,
        )

    def _eval_declarations_safe(
        self,
        body_model: SemanticModel,
        root_model: SemanticModel,
        site_scope: Scope,
        site: Node,
        scope: ReflectedScope,
        at_global_scope: bool,
        renamed: Mapping[Binding, str],
    ) -> bool:
        """
        Whether an `eval` body's top-level declarations can be inlined at the call site, a
        `let`/`const`/`class` under the name *renamed* gives it, if any. A `let`/`const`/`class`
        lives in a declarative environment discarded when the evaluation returns, so a persistent
        inlined binding differs only if a name it declares is referenced outside the body; it is
        declined where introducing it at the site would capture such a reference, and where it
        would land on a name the host binds around a CommonJS file
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.declaration_may_land`). A `var` or
        function persists: under indirect eval it becomes a global-object property, reproducible
        only at top-level script scope and never under a module model; under direct eval it lands in
        the caller's variable scope, but never under a strict direct eval, whose `var` stays local
        to the eval. The `module` execution model could be a strict ES module, where the `var` is
        ephemeral, so `_destination_may_be_strict` treats a direct eval there as possibly strict and
        declines the inline; the sloppy CommonJS reading would leak the `var` and keep the inline,
        but declining is sound for both. Under the `commonjs` model a site the text leaves sloppy
        keeps it. Such a declaration hoists to the head of its variable scope, so it is inlined only
        when the eval site strictly dominates every reference to the name already there — one that
        runs before it or shares its statement, or reads the name through a closure, would be
        rebound — and only where no scope from the site up to that variable scope declares the name
        otherwise: against a `let`, `const` or `class` the evaluation throws a `SyntaxError` the
        site catches, and a function it declares replaces one of the file only when it runs, where
        the same text spliced in is a redeclaration the file cannot survive or a function that wins
        at hoisting instead.

        The classic script a string timer or `execScript` runs keeps no `let`, `const` or `class`
        to itself: each joins the global scope, where a later script finds it, and one whose name
        that scope already binds throws a `SyntaxError` when the script runs. No splice reproduces
        either, so such a body is declined.
        """
        root = root_model.root
        bindings = body_model.root_scope.bindings
        lexical = {
            renamed.get(binding, name) for name, binding in bindings.items() if binding.is_lexical
        }
        if lexical and scope is ReflectedScope.CLASSIC_SCRIPT:
            return False
        if lexical and not root_model.declaration_may_land(lexical, site_scope):
            return False
        hoisted = {name for name, binding in bindings.items() if binding.is_hoisted}
        if not hoisted:
            return True
        if scope is ReflectedScope.GLOBAL_EVAL or scope is ReflectedScope.CLASSIC_SCRIPT:
            if root_model.file_kind.scopes_declarations_to_the_file or not at_global_scope:
                return False
        elif self._destination_may_be_strict(site, root) or declares_use_strict(body_model.root):
            return False
        var_scope = site_scope.var_scope
        if var_scope is None or not hoist_path_is_clear(hoisted, site_scope, var_scope):
            return False
        if any(
            binding is not None and (binding.is_lexical or binding.kind is BindingKind.FUNCTION)
            for binding in map(var_scope.bindings.get, hoisted)
        ):
            return False
        dominance = model_cache(self, root).dominance
        return all(
            dominance.strictly_dominates(site, node)
            for node in name_uses_in_scope(hoisted, var_scope)
        )
