"""
The anchored tampering oracle: whether the built-ins a fold or an interpreted execution is about to
trust still mean what the language says at one point in the program — the anchor.

The trust questions the effect model answers (`EffectModel.trusted_intrinsic`,
`EffectModel.trusted_prototype`, `EffectModel.read_chain_intact`) are asked without a point: a
reflective surface anywhere withdraws trust everywhere, because code could have replaced a built-in
before any use. That refusal is sound and costs recall in proportion to the program — the obfuscated
files this pipeline reads carry their decoder in an `eval` or a `Function` construction, so every
later fold is refused even where the construction provably runs after the fold it blocks.
`TamperingModel.builtins_intact_at` asks the same question with the point supplied, as the
conjunction of:

- program-wide refusals: no static import, no `with`, no span of source the model never read —
  facts that cannot be ordered against an anchor at all;
- a site enumeration by forward value-flow — every store through a base that may be the global
  object under a key only the runtime resolves, every read of the global object in an argument
  position, every code-execution surface, every load of code the text does not hold
  (`SemanticModel.code_load_sites`), and every recognized construction, followed to the
  positions that obtain its value: a callee position is an invocation of it, a binding initializer
  flows onward through that binding's reads, and any other position is an unreadable escape;
- multiplicity: the anchor executes at most once, counted by invocation *capability* — the
  activation chain up to the script root holds exactly one alias-resolved invocation each, off
  cycle, with no `callee`/`caller` re-entry spelling and no activation the host may invoke freely;
- ordering: every site is guaranteed to run after the anchor
  (`DominanceModel.runs_before`, the interprocedural first-execution guarantee).

With no sites there is nothing a re-execution could cross, so the answer is `True` without the
multiplicity walk — which is what keeps an ordinary clean program foldable at every anchor in it.

The per-name arms (`EffectModel.trusted_intrinsic`'s written-name check,
`EffectModel.trusted_prototype`'s owner check, `EffectModel.global_key_written`) stay independent of
the oracle: they answer attributed writes, the oracle answers unattributable execution, and a
consumer composes the two — the oracle first, then the per-name arm. A consumer without an anchor
keeps the program-wide question; see the consumers of `ModelCache.builtins_intact_at` for what
asking the oracle presupposes.

The sites are those of the tree the models were built for. A pass that asks across its own edits
names this model among the models it holds, and has the sites enumerated when it starts to hold it
and whenever it renews it (`refinery.lib.scripts.modelcache.ModelCacheBase.hold`); no edit removes
one. Code a pass inlines from a string runs where the string was executed; the models allow for any
code running there, so the site that executed the string stands for the inlined code until the
models are rebuilt. Where the tree was edited before the sites were enumerated, they are not
enumerated from the edited tree, and no anchor is vouched for.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, ClassVar, Collection, NamedTuple

from refinery.lib.scripts import Node, tree_version
from refinery.lib.scripts.analysis.cycles import CycleModel
from refinery.lib.scripts.js.analysis.dominance import DominanceModel
from refinery.lib.scripts.js.analysis.effects import AnchoredTrust, EffectModel, side_effect_free
from refinery.lib.scripts.js.analysis.evaluation import enclosing_run
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    ScopeKind,
    SemanticModel,
    _pattern_reflective_exposure,
)
from refinery.lib.scripts.js.analysis.reads import NotedAnswers, ReadKind, ReadNotes, read_path
from refinery.lib.scripts.js.keys import (
    NO_IS_STRICTER,
    KeyAssumptions,
    key_is,
    key_spells,
    key_text,
)
from refinery.lib.scripts.js.model import (
    FUNCTION_NODES,
    JsAssignmentExpression,
    JsCallExpression,
    JsExpressionStatement,
    JsIdentifier,
    JsImportExpression,
    JsMemberExpression,
    JsNewExpression,
    JsObjectPattern,
    JsParenthesizedExpression,
    JsProperty,
    JsVariableDeclarator,
    file_ended_inside,
    strip_parens,
    wraps_return,
)

#: How many name-to-value hops the recognizer follows in search of the `Function` intrinsic. A
#: chain longer than any real spelling of it is a cycle, and the limit answers undecided
#: before walking it.
_CONSTRUCTOR_ALIAS_LIMIT = 8

_EVAL = frozenset({'eval'})


def _key_is_known(member: JsMemberExpression) -> bool:
    """
    Whether the key of *member* is statically known (`refinery.lib.scripts.js.keys.key_text`) and no
    literal the file ended inside.
    """
    key = member.property
    return key is not None and not file_ended_inside(key) and key_text(member) is not None


def _spells_constructor(member: JsMemberExpression) -> bool:
    """
    Whether *member* certainly reads `constructor` (`refinery.lib.scripts.js.keys.key_spells`) under a
    key that is no literal the file ended inside.
    """
    return _key_is_known(member) and key_spells(member, 'constructor')


def denotes_function_intrinsic(
    callee: Node | None,
    model: SemanticModel,
    effects: EffectModel,
    dominance: DominanceModel,
    *,
    eval_string: Callable[[Node | None], str | None] | None = None,
    read_effect: Callable[[Node], bool] | None = None,
    positioned_value: Callable[[Binding, Node], Node | None] | None = None,
    spliced_names: Collection[str] = (),
    depth: int = 0,
    builtin_function: Callable[[Node], bool] | None = None,
) -> bool | None:
    """
    Whether *callee* denotes the `Function` intrinsic — the callee every spelling of a code
    construction calls — or `None` when that cannot be decided. `True` covers the spellings the
    text can pin: the bare free global, a `.constructor` navigation off a literal or off a name the
    model pins to one plain function, and a name holding one of those, transitively through
    `SemanticModel.singular_value` up to the alias-hop limit. `None` marks the shapes no reading of
    the text decides — a node the model cannot place, a computed key no string resolution reads, an
    alias chain past the limit — and `False` everything else, including every callee that provably
    denotes some other value.

    The one gate every navigation spelling passes first: a program that writes the `constructor`
    key on a chain rooted at `Function` has replaced the intrinsic every navigation hands out, so
    all of them are refused at once. A callee the recognizer declines leaves its construction
    unrecognized, which is sound for the callers this package serves — the value a construction
    produces can only reach a callee position through a position the tampering enumeration reads,
    so an unrecognized spelling costs recall there and never a site.

    Every name-to-value hop of an alias chain is ordered against the read that resolves it: the
    name's single value must be established before the hop's identifier is read, or the name
    spelled `undefined` there and the construction threw. A chain is a value *at the moment each
    hop reads it*, which is what the recursion's node positions carry and why the check sits on
    the hop rather than on the invocation that started the walk. A hop is ordered only once the
    value it names may denote the intrinsic: the ordering is the costlier question.

    *eval_string* resolves a computed key the model cannot read by folding; a caller with no folder
    passes `None` and every unresolvable key answers `None` — undecided. *read_effect* rejects a
    navigation base whose evaluation fires an effect; without it more bases read as side-effect
    free, which recognizes more constructions and never fewer. *positioned_value* resolves the two
    alias hops with the read's position supplied — the value the name holds at the moment it is
    read (`TamperingModel.singular_value_at`), so a binding the program-wide volatility question
    refuses can still answer where ordering proves the read safe. It is asked only where
    `SemanticModel.singular_value` has no value, so every verdict the stock sequence already gives
    is kept and the repair recognizes only what stock declines; on that path the member hop's
    establishment question is answered by the query's own leg — the same
    `SemanticModel.binding_establishment_sites` rules — and the stock
    `DominanceModel.binding_established_before` call runs only beside the stock value.

    *builtin_function* says whether a node denotes a function the language installs, read without
    an effect, whose `constructor` read still reaches `Function`: `[].at.constructor` is `Function`
    as `f.constructor` is for a plain function `f`. Only a caller that evaluates such reads can say
    so; without it no such base is recognized.
    """
    return _denotes_function_intrinsic(
        callee, model, effects, dominance,
        eval_string=eval_string, read_effect=read_effect,
        positioned_value=positioned_value, spliced_names=spliced_names,
        depth=depth, aliases=None, builtin_function=builtin_function,
    )


def function_intrinsic_aliases(
    callee: Node | None,
    model: SemanticModel,
    effects: EffectModel,
    dominance: DominanceModel,
    *,
    eval_string: Callable[[Node | None], str | None] | None = None,
    read_effect: Callable[[Node], bool] | None = None,
    positioned_value: Callable[[Binding, Node], Node | None] | None = None,
    spliced_names: Collection[str] = (),
    builtin_function: Callable[[Node], bool] | None = None,
) -> list[Binding] | None:
    """
    The name-to-value bindings *callee* resolves through to the `Function` intrinsic — one entry
    per identifier hop of the spelling, innermost first — or `None` where it does not provably
    denote it. The verdict is `denotes_function_intrinsic`'s, read off the same walk, so the two
    can never disagree about a callee; the chain is what a fold that consumes the construction
    together with the names it was spelled through has to delete, and the hop ordering the walk
    already proves is what makes each of those declarators hold the value the construction read.
    """
    aliases: list[Binding] = []
    verdict = _denotes_function_intrinsic(
        callee, model, effects, dominance,
        eval_string=eval_string, read_effect=read_effect,
        positioned_value=positioned_value, spliced_names=spliced_names,
        depth=0, aliases=aliases, builtin_function=builtin_function,
    )
    if verdict is True:
        return aliases
    return None


def _denotes_function_intrinsic(
    callee: Node | None,
    model: SemanticModel,
    effects: EffectModel,
    dominance: DominanceModel,
    *,
    eval_string: Callable[[Node | None], str | None] | None,
    read_effect: Callable[[Node], bool] | None,
    positioned_value: Callable[[Binding, Node], Node | None] | None,
    spliced_names: Collection[str],
    depth: int,
    aliases: list[Binding] | None,
    builtin_function: Callable[[Node], bool] | None,
) -> bool | None:

    def resolved_member(member: JsMemberExpression) -> bool | None:
        if model.scope_of(member) is None:
            return None
        if not _key_is_known(member):
            if member.computed:
                key = eval_string(member.property) if eval_string is not None else None
                if key != 'constructor':
                    return None
            else:
                return False
        base = strip_parens(member.object)
        if not isinstance(base, JsIdentifier) or base.name in spliced_names:
            return False
        if model.scope_of(base) is None:
            return None
        binding = model.resolve(base)
        if binding is None:
            return False
        value = model.singular_value(binding)
        if value is None and positioned_value is not None:
            value = positioned_value(binding, base)
            if value is not None:
                return isinstance(value, FUNCTION_NODES) and not wraps_return(value)
        if not isinstance(value, FUNCTION_NODES) or wraps_return(value):
            return False
        return dominance.binding_established_before(binding, member)

    expr = strip_parens(callee)
    if expr is None or depth > _CONSTRUCTOR_ALIAS_LIMIT:
        return None
    if isinstance(expr, JsIdentifier):
        if expr.name in spliced_names:
            return False
        if model.scope_of(expr) is None:
            return None
        binding = model.resolve(expr)
        if binding is None:
            return expr.name == 'Function' and not model.read_has_dynamic_effect(expr)
        if effects.global_key_written('Function', 'constructor'):
            return False
        if aliases is not None:
            aliases.append(binding)
        value = model.singular_value(binding)
        stock = value is not None
        if not stock and positioned_value is not None:
            value = positioned_value(binding, expr)
        if value is None:
            return False
        verdict = _denotes_function_intrinsic(
            value, model, effects, dominance,
            eval_string=eval_string, read_effect=read_effect,
            positioned_value=positioned_value,
            spliced_names=spliced_names, depth=depth + 1, aliases=aliases,
            builtin_function=builtin_function,
        )
        if verdict is False:
            return False
        if stock and not dominance.binding_established_before(binding, expr):
            return False
        return verdict
    if effects.global_key_written('Function', 'constructor'):
        return False
    if isinstance(expr, JsMemberExpression):
        return _denotes_function_constructor(
            expr,
            read_effect,
            resolved_member,
            builtin_function,
            assumptions=model.assumed_keys,
        )
    return False


def _denotes_function_constructor(
    expr: JsMemberExpression,
    read_effect: Callable[[Node], bool] | None = None,
    resolved_member: Callable[[JsMemberExpression], bool | None] | None = None,
    builtin_function: Callable[[Node], bool] | None = None,
    *,
    assumptions: KeyAssumptions,
) -> bool | None:
    """
    Whether *expr* evaluates to the `Function` intrinsic, reached by `.constructor` navigation from
    a side-effect-free base. `Function` is what the reflective `Function("code")` idiom calls, so a
    callee that denotes it under another spelling constructs a function from the same code. Two
    spellings reach it without the model:

        <function literal>.constructor          (a plain function or arrow literal)
        <literal>.constructor.constructor        (any side-effect-free base)

    A plain function or arrow literal's own `.constructor` is `Function`, since every ordinary
    function is an instance of `Function`; an `async` or generator literal is refused, its
    `.constructor` being `AsyncFunction` or `GeneratorFunction`, which build a coroutine or
    generator body rather than the plain function `Function` builds. Any value's
    `.constructor.constructor` is `Function`, because the first hop yields that value's constructor
    — itself a function — whose own `.constructor` is `Function`. Inlining discards the evaluation
    of the base, so it must be side-effect free; a function literal always is, and for the double
    hop *read_effect* rejects a bare-identifier base that resolves through a `with` body's dynamic
    scope (firing a getter or throwing), which the model-free check cannot see.

    The one spelling left is a `.constructor` read whose base is a *name* rather than a literal —
    `f.constructor`, `f[key]` — where only the model can pin the base to one function value and
    only the caller can read the key. That arm is *resolved_member*, a resolver the caller injects
    for exactly those questions, keeping this predicate model-free. A base that is a function the
    language installs, `[].at`, is one only *builtin_function* can recognize, for the same reason.
    """
    if not _spells_constructor(expr):
        return resolved_member is not None and resolved_member(expr)
    base = strip_parens(expr.object)
    if base is None:
        return False
    if isinstance(base, FUNCTION_NODES):
        return not wraps_return(base)
    if isinstance(base, JsMemberExpression) and _spells_constructor(base):
        inner = base.object
        return inner is not None and side_effect_free(inner, read_effect=read_effect, assumptions=assumptions)
    if builtin_function is not None and builtin_function(base):
        return True
    return resolved_member is not None and resolved_member(expr)


class _Flow(NamedTuple):
    """
    The positions a value reaches, as one forward value-flow walk classifies them: the calls and
    constructions that invoke it, and the positions that obtain it where the text alone does not
    say what runs next — an argument, a member store, an array element, an object-literal value, a
    return.
    """
    invocations: list[Node]
    escapes: list[Node]


class SitesFoundLate(RuntimeError):
    """
    Raised under `TamperingModel.check_sites_found_in_time` where the sites of a tampering model are
    first asked for after the tree moved past the version its models describe.
    """


@dataclass(eq=False)
class _TamperingAnswers:
    """
    The answers a tampering model gave to the questions asked of it: whether its sites were *found*,
    and the *sites*, or `None` where it vouches for no anchor (`TamperingModel.find_sites`), with
    how often each is *listed* and the sites *grouped* by the activation evaluating each; whether
    the built-ins are intact at each anchor; whether each activation, and every one up to the script
    root, is invoked at most once (*once*); where the value of each function flows (*flows*) and
    whether nothing can run it but what its flow lists (*complete*), each with the notes of what
    finding it read; and the single value a binding holds at a point.
    """
    found: bool = False
    sites: list[Node] | None = None
    listed: Counter[int] = field(default_factory=Counter)
    grouped: dict[Node, list[Node]] = field(default_factory=dict)
    intact_at: dict[int, bool] = field(default_factory=dict)
    once: dict[Node | None, bool] = field(default_factory=dict)
    flows: NotedAnswers[Node, _Flow] = field(default_factory=NotedAnswers)
    complete: NotedAnswers[Node, bool] = field(default_factory=NotedAnswers)
    positioned: dict[tuple[int, int], Node | None] = field(default_factory=dict)


class TamperingModel:
    """
    The anchored trust oracle for one script, built over a
    `refinery.lib.scripts.js.analysis.model.SemanticModel`, an
    `refinery.lib.scripts.js.analysis.effects.EffectModel`, a
    `refinery.lib.scripts.js.analysis.dominance.DominanceModel`, and the
    `refinery.lib.scripts.analysis.cycles.CycleModel` the cycle questions go through. Ask whether
    the built-ins are intact at one point with `builtins_intact_at`, and the trust questions of a
    fold or an execution there with `trust_at`;
    ask which single value a binding holds at one point with
    `singular_value_at` — the positioned value question the same models answer; ask whether every
    invocation of a function discards its completion value with
    `every_invocation_discards_the_value`. Build through `build_tampering`.

    A model is made of the models it reads, as the cache serving it serves them, the version of the
    tree they describe, and the answers to the questions asked of it; it works out nothing beyond
    them, and a cache builds one for every version of its tree.
    """

    #: When set, a model asked for its sites for the first time after the tree moved past the
    #: version its models describe raises `SitesFoundLate` instead of vouching for no anchor. The
    #: test suite sets it.
    check_sites_found_in_time: ClassVar[bool] = False

    def __init__(
        self,
        model: SemanticModel,
        effects: EffectModel,
        dominance: DominanceModel,
        cycles: CycleModel,
        version: int,
    ):
        self.model = model
        self.effects = effects
        self.dominance = dominance
        self._cycles = cycles
        self._version = version
        self._answers = _TamperingAnswers()

    def builtins_intact_at(self, anchor: Node) -> bool:
        """
        Whether every built-in is still what the language says at the moment *anchor* is evaluated,
        so a fold or an interpreted execution at that point may trust a name, a prototype, or a
        chain the program-wide questions refuse. The answer is the conjunction of no program-wide
        refusal, every tampering site being guaranteed to run after the anchor, and the anchor
        executing at most once — the conjunct the name does not suggest: a site the anchor's
        re-execution could cross on a second run is a site before it, so a call inside a loop or a
        twice-called function is refused wherever a site exists at all. With no sites there is
        nothing to cross and the answer is `True` without the multiplicity walk.
        """
        cached = self._answers.intact_at.get(id(anchor))
        if cached is None:
            cached = self._compute_intact(anchor)
            self._answers.intact_at[id(anchor)] = cached
        return cached

    def trust_at(self, anchor: Node) -> AnchoredTrust:
        """
        The questions whether the built-ins are still the language's when *anchor* is evaluated:
        `builtins_intact_at` composed with the effect model's per-name arms (`AnchoredTrust`).
        """
        return AnchoredTrust(
            self.effects,
            lambda: self.builtins_intact_at(anchor),
            lambda: self.code_load_may_precede(anchor),
        )

    def code_load_may_precede(self, anchor: Node) -> bool:
        """
        Whether code the text does not hold may have been loaded before *anchor* runs: the file
        imports such code, which the host runs before its body
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.imports_code`), or a site of
        `refinery.lib.scripts.js.analysis.model.SemanticModel.code_load_sites` may come first. A
        site comes first unless the anchor executes at most once (`at_most_once`) and
        `refinery.lib.scripts.js.analysis.dominance.DominanceModel.cannot_precede` places the site
        after it: a second run of the anchor follows a load the first run preceded.
        """
        if self.model.imports_code():
            return True
        sites = self.model.code_load_sites()
        if not sites:
            return False
        if not self.at_most_once(anchor):
            return True
        return not all(self.dominance.cannot_precede(site, anchor) for site in sites)

    def find_sites(self) -> None:
        """
        Find the sites now, and the facts of the whole program the answer of `builtins_intact_at`
        reads with them, as its first question would. A block that holds this model across its edits
        has them found before its first edit
        (`refinery.lib.scripts.modelcache.ModelCacheBase.hold`); found after the tree moved past the
        version its models describe, there are none, and no anchor is vouched for.
        """
        self._found_sites()

    def _found_sites(self) -> list[Node] | None:
        """
        The sites, found at the first call: `None` where no anchor is vouched for, because the tree
        moved past the version the models describe before the sites were found, the program holds
        what no ordering places (`_program_is_clear`), or the sites cannot be enumerated (`_sites`).
        """
        answers = self._answers
        if not answers.found:
            if tree_version(self.model.root) != self._version:
                if self.check_sites_found_in_time:
                    raise SitesFoundLate(
                        'the sites of the built-ins check were first asked for after the tree moved'
                        ' past the version its models describe'
                    )
                sites = None
            elif self._program_is_clear():
                sites = self._sites()
            else:
                sites = None
            if sites is not None:
                answers.listed = Counter(id(site) for site in sites)
                answers.grouped = self.dominance.by_activation(sites)
            answers.sites = sites
            answers.found = True
        return answers.sites

    def _compute_intact(self, anchor: Node) -> bool:
        sites = self._found_sites()
        if sites is None:
            return False
        if self._answers.listed[id(anchor)] == len(sites):
            return True
        if not self.at_most_once(anchor):
            return False
        return self.dominance.none_can_precede(self._answers.grouped, anchor)

    def singular_value_at(self, binding: Binding | None, at: Node) -> Node | None:
        """
        The single value *binding* provably holds at the moment *at* is evaluated —
        `SemanticModel.singular_value` with the position supplied, so a binding the program-wide
        volatility question refuses can still answer where ordering proves the read safe. The value
        is the one channel the text spells, judged by three legs, each asked of every binding the
        query answers:

        1. establishment: the channel's establishing write has run before the read, judged by the
           `SemanticModel.binding_establishment_sites` rules, so a hoisted function declaration
           needs no ordering;
        2. hazards: every dynamic rebind the located question
           (`SemanticModel.binding_dynamic_rebind_sites`) finds first-executes after the read;
        3. multiplicity: the read executes at most once (`at_most_once`), since ordering first
           executions does not bound what a read on a cycle sees on its second one.

        The channels and their completeness are read on the ignore view
        (`binding_values` with *ignore_dynamic_rebinds*), the one where a rebind is a located
        hazard rather than a program-wide refusal. A script-scope binding fails closed as leg 2's
        own case: its eval-surface hazards are the whole-program questions the volatility boolean
        already refuses to freeze it on. `None` whenever any leg fails, the binding holds no
        single spelled value, or its only incompleteness is the nodeless entry write. Memoized per
        (binding, read) for the model's lifetime, exactly as the site enumeration is — the
        recognizer asks the same hops from the site enumeration and the flow walk.
        """
        if binding is None:
            return None
        key = (id(binding), id(at))
        if key not in self._answers.positioned:
            self._answers.positioned[key] = self._compute_singular_value_at(binding, at)
        return self._answers.positioned[key]

    def _compute_singular_value_at(self, binding: Binding, at: Node) -> Node | None:
        owner = binding.scope.var_scope
        if owner is None or owner.kind is ScopeKind.SCRIPT:
            return None
        values, complete = self.model.binding_values(
            binding, ignore_dynamic_rebinds=True)
        establishment = self.model.binding_establishment_sites(
            binding, ignore_dynamic_rebinds=True)
        if not complete or establishment is None or len(values) != 1:
            return None
        hazards = self.model.binding_dynamic_rebind_sites(binding)
        if hazards is None or not self.at_most_once(at):
            return None
        if not all(self.dominance.runs_before(site, at) for site in establishment):
            return None
        if not all(self.dominance.cannot_precede(hazard, at) for hazard in hazards):
            return None
        return values[0]

    def _program_is_clear(self) -> bool:
        """
        Whether the program holds nothing that cannot be ordered against an anchor: no static
        import declaration, no `with` statement, and no span of source the model never read. Each
        of these may rebind or invoke anything at a point no dominance question places, so their
        presence refuses every anchor rather than degrading to an ordering that cannot hold
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.has_unorderable_construct`).
        """
        return not self.model.has_unorderable_construct()

    def at_most_once(self, anchor: Node) -> bool:
        """
        Whether *anchor* executes at most once: its own control-flow node is off a cycle, and
        every activation up to the script root is invoked at most once — exactly one
        alias-resolved invocation site, off a cycle, not lexically inside the function it invokes.
        An activation that may be called without its name, through the `caller` of another
        function, its own `arguments` or `new.target`
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_without_its_name`), breaks
        it: it runs again where no textual count sees it. So does an activation the host may invoke
        freely or that reflective code in its own scope could re-invoke by name, and the initializer
        of a field, which runs at each construction of its class. What holds of the activations is
        worked out once per activation (`_invoked_at_most_once`).
        """
        located = self.dominance.locate(anchor)
        if located is None:
            return False
        if self._cycles.on_a_cycle(located[0], located[1]):
            return False
        return self._invoked_at_most_once(enclosing_run(anchor))

    def _invoked_at_most_once(self, function: Node | None) -> bool:
        """
        Whether *function*, and every activation from it up to the script root, is invoked at most
        once, as `at_most_once` states it; `True` for the script root, which *function* is `None`
        for. Kept per activation.
        """
        once = self._answers.once
        known = once.get(function)
        if known is None:
            known = once[function] = self._compute_invoked_at_most_once(function)
        return known

    def _compute_invoked_at_most_once(self, function: Node | None) -> bool:
        seen: set[int] = set()
        while function is not None:
            if not isinstance(function, FUNCTION_NODES) or id(function) in seen:
                return False
            seen.add(id(function))
            if self.model.reached_without_its_name(function):
                return False
            flow = self._invocations_of(function)
            if flow.escapes or len(flow.invocations) != 1:
                return False
            point = flow.invocations[0]
            if enclosing_run(point) is function:
                return False
            if not self._invocation_is_singly_executed(function, point):
                return False
            function = enclosing_run(point)
        return True

    def _invocation_is_singly_executed(self, function: Node, point: Node) -> bool:
        """
        Whether the one invocation *point* of *function* runs its callee at most once: the point's
        own node is off a cycle, and the activation is not one the host or reflective code may
        invoke freely.
        """
        if not self._invocation_enumeration_is_complete(function):
            return False
        located = self.dominance.locate(point)
        return located is not None and not self._cycles.on_a_cycle(located[0], located[1])

    def _invocation_enumeration_is_complete(self, function: Node) -> bool:
        """
        Whether nothing can run *function* through a channel the invocation enumeration never saw:
        code outside the file
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.callable_from_outside`), a
        script-scope name under any opaque surface (executable text in the global scope can
        re-invoke it by name), or a function-local name reflection can reach in its own scope. A
        function whose enumeration is complete is one whose listed invocations are every way its
        body runs. Kept per function with the notes of what finding it read: the code around the
        function, what each of its names is, holds and where it is read, and the facts of the
        program.
        """
        return self._answers.complete.answer(function, lambda notes: self._compute_enumeration_is_complete(function, notes))

    def _compute_enumeration_is_complete(self, function: Node, notes: ReadNotes) -> bool:
        names = self.dominance.names_of(function, notes)
        if self.model.callable_from_outside(function):
            return False
        for binding in () if names is None else names.bindings:
            owner = binding.scope.var_scope
            if owner is None or owner.kind is ScopeKind.SCRIPT:
                if self.model.has_reflection_surface():
                    return False
            elif self.model.reflection_can_reach(binding):
                return False
        return True

    @read_path(ReadKind.CALLS)
    def every_invocation_discards_the_value(
        self, function: Node, value_discarded: Callable[[Node], bool],
    ) -> bool:
        """
        Whether every invocation of *function* throws its completion value away, judged by the
        forward value-flow enumeration `_invocations_of` reads: a position the value reaches without
        being invoked — an argument, a store, a return — could hand it to a reader, so one such
        escape refuses the answer, as does a function the text never invokes at all (an entrypoint
        or dead code, neither of which this model can pin). *value_discarded* classifies each
        invocation position, the caller's own reading of the positions it knows; no invocation, or
        one whose value a caller of this method would keep, answers `False`.

        The enumeration must also be complete — nothing may run *function* outside the invocations
        it listed, since a host or reflective caller could read what every listed one discards.
        Multiplicity is deliberately absent: a value discarded at every invocation is discarded at
        each of them however often they run.
        """
        flow = self._invocations_of(function)
        if flow.escapes or not flow.invocations:
            return False
        if not self._invocation_enumeration_is_complete(function):
            return False
        return all(value_discarded(point) for point in flow.invocations)

    def _invocations_of(self, function: Node) -> _Flow:
        """
        The positions *function*'s value reaches: the reads of the name it is invoked through, or
        the function node itself when no name pins it — the immediate-invocation form. Kept per
        function with the notes of what finding them read: the code around the function and around
        every position the value reaches, in the runs evaluating them, and what each name the value
        is stored in is, holds and where it is read.
        """
        return self._answers.flows.answer(function, lambda notes: self._compute_invocations_of(function, notes))

    def _compute_invocations_of(self, function: Node, notes: ReadNotes) -> _Flow:
        names = self.dominance.names_of(function, notes)
        frontier: list[Node] = [*names.reads] if names is not None else [function]
        return self._flow(frontier, through_constructions=False, notes=notes)

    def _flow(self, frontier: list[Node], *, through_constructions: bool, notes: ReadNotes | None = None) -> _Flow:
        """
        The one forward value-flow walk: every position that obtains a value the walk follows. The
        positions are read the same way whichever value is flowing — the callee of a call or `new`
        invokes it, the initializer of a declarator or `=` assignment stores it in a name whose
        reads the walk follows, an expression statement drops it, and any other position escapes —
        with one variation: a value that flows into the callee of a recognized *construction* is
        built with rather than invoked, so the walk continues from that call's result instead of
        recording an invocation.

        *frontier* holds the nodes whose positions the walk starts from — the reads of a binding,
        or a value expression. A binding the walk follows must have its reads enumerable: dynamic
        references a `with` body records, or a write nothing attributes, make the flow escape
        rather than guess at what runs. Where the walk is made for an answer kept with *notes*, it
        notes in them the code around every position, in the run evaluating it, and what each name
        it follows is, holds and where it is read.
        """
        invocations: list[Node] = []
        escapes: list[Node] = []
        pending = list(frontier)
        visited: set[int] = set()
        while pending:
            node = pending.pop()
            if id(node) in visited:
                continue
            visited.add(id(node))
            if notes is not None:
                self.dominance.read_around(node)
            cursor = node
            parent = cursor.parent
            while isinstance(parent, JsParenthesizedExpression):
                cursor = parent
                parent = cursor.parent
            if parent is None:
                escapes.append(node)
                continue
            if (
                isinstance(parent, (JsCallExpression, JsNewExpression))
                and parent.callee is cursor
            ):
                if (
                    through_constructions
                    and denotes_function_intrinsic(
                        parent.callee, self.model, self.effects, self.dominance,
                        positioned_value=self.singular_value_at,
                    ) is True
                ):
                    pending.append(parent)
                    continue
                invocations.append(parent)
                continue
            reads = self._stored_reads(parent, cursor, notes)
            if reads is None:
                escapes.append(node)
            else:
                pending.extend(reads)
        return _Flow(invocations, escapes)

    def _stored_reads(
        self, parent: Node, node: Node, notes: ReadNotes | None = None,
    ) -> list[Node] | None:
        """
        The reads of the binding *node* is stored into by *parent* — a declarator initializer or
        the right side of an `=` assignment — or `None` when *node*'s position neither stores it in
        a name nor drops it as an expression statement, so the value escapes the walk's reading. A
        declarator stores into the binding its name resolves to where it stands
        (`SemanticModel.declarator_store_binding`). A binding with dynamic references or an
        unattributed write also escapes: its reads do not enumerate what could invoke the value.
        """
        if isinstance(parent, JsVariableDeclarator) and parent.init is node:
            if not isinstance(parent.id, JsIdentifier):
                return None
            binding = self.model.declarator_store_binding(parent.id)
        elif (
            isinstance(parent, JsAssignmentExpression)
            and parent.operator == '='
            and parent.right is node
        ):
            stripped = strip_parens(parent.left)
            if not isinstance(stripped, JsIdentifier):
                return None
            binding = self.model.lookup(stripped.name, self.model.scope_of(stripped))
        elif isinstance(parent, JsExpressionStatement):
            return []
        else:
            return None
        if binding is not None and notes is not None:
            notes.read_name(binding)
        if binding is None or binding.dynamic_refs or binding.has_indefinite_write:
            return None
        return list(binding.reads)

    def _may_be_global_object(self, node: Node | None) -> bool:
        """
        Whether *node* may be the global object once the program runs —
        `SemanticModel.may_be_the_global_object` — widened by the one case the model cannot answer:
        a node it never placed, which is treated as may-be-global, the fail-closed direction that
        keeps such a base a site.
        """
        if node is None:
            return False
        if self.model.scope_of(node) is None:
            return True
        return self.model.may_be_the_global_object(node)

    def _sites(self) -> list[Node] | None:
        """
        Every point in the program at which a built-in may be replaced or executed code may run, or
        `None` when that cannot be enumerated — the hand-over of the global object to a callee that
        may write it, a fact with no site to order. Found once, by `_found_sites`; the anchor's own
        call node is excluded by the caller, its rebind routes owned by the gates of the execution
        that asked.
        """
        stores = self.model.opaque_global_write_sites()
        if stores is None:
            return None
        sites: list[Node] = list(stores)
        root = self.model.root
        for node in root.walk():
            if not isinstance(node, (JsCallExpression, JsNewExpression)):
                continue
            if any(
                self._may_be_global_object(argument)
                for argument in node.arguments
            ):
                sites.append(node)
        for site in self.model.opaque_reflection_sites():
            sites.extend(self._surface_sites(site))
        for site in self.model.code_load_sites():
            sites.extend(self._surface_sites(site))
        for node in root.walk():
            if not isinstance(node, (JsCallExpression, JsNewExpression)):
                continue
            verdict = denotes_function_intrinsic(
                node.callee, self.model, self.effects, self.dominance,
                positioned_value=self.singular_value_at,
            )
            if verdict is True:
                flow = self._flow([node], through_constructions=True)
                sites.extend(flow.invocations)
                sites.extend(flow.escapes)
            elif verdict is None:
                sites.append(node)
        return sites

    def _surface_sites(self, site: Node) -> list[Node]:
        """
        The sites an opaque reflective surface or a load of code implies. A dynamic `import()`, a
        string timer and a `require` that loads code run code at their own node; every other surface
        is a value-read of a reflective intrinsic, so the sites are the positions that value
        reaches — its invocations and escapes, by the one forward walk. A read of `eval` invokes the
        code it is handed, while a read of `Function` builds with it and the walk continues through
        the construction; a computed read on the global object names an unknown global and is
        followed without the construction continuation, so a call it flows into is a site at that
        call.
        """
        if isinstance(site, (JsImportExpression, JsCallExpression)):
            return [site]
        through_constructions = True
        if isinstance(site, JsMemberExpression):
            through_constructions = not key_is(site, _EVAL, NO_IS_STRICTER)
        elif isinstance(site, JsIdentifier):
            through_constructions = site.name != 'eval'
        elif isinstance(site, (JsVariableDeclarator, JsAssignmentExpression)):
            if self._destructuring_reads_a_reflective_intrinsic_imprecisely(site):
                return [site]
            flows: list[_Flow] = []
            for name, follows_construction in self._destructured_reflective_names(site):
                binding = self._destructured_binding(site, name)
                if binding is None:
                    return [site]
                flows.append(self._flow(list(binding.reads), through_constructions=follows_construction))
            return [
                position
                for flow in flows
                for position in (*flow.invocations, *flow.escapes)
            ]
        else:
            return [site]
        flow = self._flow([site], through_constructions=through_constructions)
        return [*flow.invocations, *flow.escapes]

    def _destructured_reflective_names(
        self, site: JsVariableDeclarator | JsAssignmentExpression,
    ) -> list[tuple[str, bool]]:
        """
        The reflective-intrinsic names an object pattern binds out of a source that may be the
        global object, each paired with whether its read builds rather than invokes — `Function`
        builds, `eval` runs. `const {eval} = globalThis` is the same value-read of the intrinsic
        the bare name spells, so it starts the same walk.
        """
        if isinstance(site, JsVariableDeclarator):
            pattern, source = site.id, site.init
        else:
            pattern, source = site.left, site.right
        if not isinstance(pattern, JsObjectPattern):
            return []
        if not self._may_be_global_object(source):
            return []
        exposure = _pattern_reflective_exposure(pattern)
        return [(name, name != 'eval') for name in exposure.named]

    def _destructuring_reads_a_reflective_intrinsic_imprecisely(
        self, site: JsVariableDeclarator | JsAssignmentExpression,
    ) -> bool:
        """
        Whether the object pattern at *site*, off a source that may be the global object, reads a
        reflective intrinsic under a spelling this model cannot bind to a forward flow — a computed
        key the runtime resolves (`{[k]: e}`) or a rest element (`{...r}`) that captures whatever the
        object holds, `eval`/`Function` among it. Such a read reaches no invocation the walk can
        find, so the surface it forms must fall back to the whole node as its tampering site;
        otherwise `builtins_intact_at` would clear on an empty site list. A named key with a
        non-identifier value already falls back through `_destructured_binding`.
        """
        if isinstance(site, JsVariableDeclarator):
            pattern, source = site.id, site.init
        else:
            pattern, source = site.left, site.right
        if not isinstance(pattern, JsObjectPattern) or not self._may_be_global_object(source):
            return False
        exposure = _pattern_reflective_exposure(pattern)
        return exposure.dynamic_key or exposure.rest

    def _destructured_binding(
        self, site: JsVariableDeclarator | JsAssignmentExpression, name: str,
    ) -> Binding | None:
        """
        The binding the name *name* of a destructuring at *site* reads into: the binding its
        pattern position declares for a declarator, or resolves for an assignment pattern. `None`
        when the model places no binding for it.
        """
        if isinstance(site, JsVariableDeclarator):
            for prop in _pattern_properties(site.id):
                value = prop.value
                if isinstance(value, JsIdentifier) and value.name == name:
                    return self.model.declarator_store_binding(value)
            return None
        for prop in _pattern_properties(site.left):
            value = prop.value
            if isinstance(value, JsIdentifier) and value.name == name:
                return self.model.resolve(value)
        return None


def _pattern_properties(pattern: Node) -> list[JsProperty]:
    if not isinstance(pattern, JsObjectPattern):
        return []
    return [prop for prop in pattern.properties if isinstance(prop, JsProperty)]


def build_tampering(
    model: SemanticModel,
    effects: EffectModel,
    dominance: DominanceModel,
    cycles: CycleModel,
    version: int,
) -> TamperingModel:
    """
    Build the `TamperingModel` for a script's analysis models, reusing *dominance* and *cycles* the
    caller already holds. *version* is the version of the tree the models describe
    (`refinery.lib.scripts.tree_version`). The host entry points the multiplicity guard refuses are
    the ones *model* was built under.
    """
    return TamperingModel(model, effects, dominance, cycles, version)
