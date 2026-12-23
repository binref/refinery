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
- ordering: every site is guaranteed to run after every evaluation of the anchor
  (`DominanceModel.none_can_precede`). In each body the anchor's run climbs through — its own and
  each one evaluating the call of a function written where it is called that runs it — a site
  follows where no path of the body's graph leads from it back to the node standing for the
  anchor, so a call in a branch, a `try` or a loop before a store is trusted. Each such body is
  run by that call alone, and the outermost one is the script or invoked at most once, counted by
  invocation *capability*: exactly one alias-resolved invocation, off cycle, with no
  `callee`/`caller` re-entry spelling and no activation the host may invoke freely. A site in
  any other function needs the anchor to execute at most once and before every invocation of
  that function.

With no sites there is nothing a re-execution could cross, so the answer is `True` without the
multiplicity walk — which is what keeps an ordinary clean program foldable at every anchor in it.

The per-name arms (`EffectModel.trusted_intrinsic`'s written-name check,
`EffectModel.trusted_prototype`'s owner check, `EffectModel.global_key_written`) stay independent of
the oracle: they answer attributed writes, the oracle answers unattributable execution, and a
consumer composes the two — the oracle first, then the per-name arm. A consumer without an anchor
keeps the program-wide question; see the consumers of `ModelCache.builtins_intact_at` for what
asking the oracle presupposes.

The sites are those of the tree the models were built for. A pass that asks across its own edits
names this model among the models it holds, which finds the sites when the pass starts to hold it
and whenever it renews it (`refinery.lib.scripts.modelcache.ModelCacheBase.hold`); no edit removes
one. The sites in the code of each unit, and those the value of each place where code may run
reaches, are kept across edits with the notes of what finding them read (`TamperingState`), so an
enumeration after an edit finds again only those the edit reached (`update_tampering`). A model
finds the sites when it is made, and the finding after an update links the report of that update,
which names the facts of the check whose value changed (`TamperingState.report`); an answer notes
of the sites only the fact it reads (`refinery.lib.scripts.js.analysis.changes.TamperingFact`).
Code a pass inlines from a string runs where the string was executed; the models allow for any code
running there, so the site that executed the string stands for the inlined code until the models
are rebuilt. A model made after the tree was edited past the version its models describe finds no
sites, and vouches for no anchor.
"""
from __future__ import annotations

import functools
import typing
import weakref

from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, ClassVar, Container, Iterable, NamedTuple

from refinery.lib.scripts import Node, tree_version
from refinery.lib.scripts.analysis.cycles import CycleModel
from refinery.lib.scripts.js.analysis.changes import (
    EffectChange,
    FlowChange,
    ModelChange,
    RecordChange,
    ReportChain,
    ScanChange,
    Standing,
    TamperingChange,
    TamperingFact,
)
from refinery.lib.scripts.js.analysis.dominance import DominanceModel, SiteReach
from refinery.lib.scripts.js.analysis.effects import AnchoredTrust, EffectModel, side_effect_free
from refinery.lib.scripts.js.analysis.model import (
    Binding,
    ScopeKind,
    SemanticModel,
    _pattern_reflective_exposure,
    _PatternExposure,
)
from refinery.lib.scripts.js.analysis.reach import Holder, KeptAnswers, NoteIndex, Owner, reached
from refinery.lib.scripts.js.analysis.reads import (
    NotedAnswers,
    ReadKind,
    ReadNotes,
    computing,
    notes_the_code_around,
    read_path,
    read_the_code_of,
)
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
    JsFunctionExpression,
    JsFunctionNode,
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
from refinery.lib.scripts.modelcache import ChangeSet

if typing.TYPE_CHECKING:
    from refinery.lib.scripts.js.analysis.cache import ModelCache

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
    spliced_names: Container[str] = (),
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
    unrecognized. Where the program reads `constructor` as a member, that is sound for the callers
    this package serves: a read that may build code where it is read, or that is passed on, is a
    reflection surface of the program
    (`refinery.lib.scripts.js.analysis.model.SemanticModel.opaque_reflection_sites`), and the
    positions its value reaches are sites of the check, so an unrecognized spelling costs recall
    there and never a site. A program that reaches a constructor of functions otherwise, by a
    destructuring, through `Reflect.get` or a property descriptor, or through a prototype chain it
    replaced, is out of scope.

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
    spliced_names: Container[str] = (),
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
    spliced_names: Container[str],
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
                return isinstance(value, FUNCTION_NODES) and not _wraps_return_where(value, model)
        if not isinstance(value, FUNCTION_NODES) or _wraps_return_where(value, model):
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
        if isinstance(value, (JsIdentifier, JsMemberExpression, JsParenthesizedExpression)):
            _read_the_code_holding(value, model)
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


def _wraps_return_where(function: JsFunctionNode, model: SemanticModel) -> bool:
    """
    Whether calling the function *function*, the value of a name, gives something other than what
    it returns (`refinery.lib.scripts.js.model.wraps_return`), read as code of the unit holding it.
    """
    _read_the_code_holding(function, model)
    return wraps_return(function)


def _read_the_code_holding(node: Node, model: SemanticModel) -> None:
    """
    Note, where the computation in progress notes the code around a node
    (`refinery.lib.scripts.js.analysis.reads.notes_the_code_around`), that the code of the unit
    holding *node* was read; the unit is found only there.
    """
    if notes_the_code_around():
        read_the_code_of(model.unit_of(node))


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
        if _key_is_known(expr):
            return False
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
    Raised under `TamperingModel.check_sites_found_in_time` where a tampering model is made after
    the tree moved past the version its models describe.
    """


_READS: frozenset[type[ReportChain]] = frozenset({
    ModelChange,
    RecordChange,
    FlowChange,
    ScanChange,
    EffectChange,
})
"""
The states whose reports the sites a built-ins check keeps across edits read
(`TamperingState.standing`): the semantic model, the records of its bindings, the graphs, the write
scan and the effect model.
"""


class _Site(NamedTuple):
    """
    A site of the built-ins check (`TamperingModel`), a point at which a built-in may be replaced or
    executed code may run (*node*), with the activation evaluating it
    (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.activation_of`).
    """
    node: Node
    activation: Node


@dataclass(eq=False)
class _Gathered:
    """
    Sites gathered from the parts and places that give them: how often each is listed, by its
    identity (*listed*), how many there are (*count*) and how many distinct ones (*distinct*), the
    sites grouped by the activation evaluating each, each once, in the order they were first
    gathered (*grouped*), as
    `refinery.lib.scripts.js.analysis.dominance.DominanceModel.none_can_precede` reads them, and
    how often each is gathered in its group, by the identities of the activation and the site
    (*held*), so that letting go of a site costs the same wherever it stands in its group; and how
    often each site with its activation was gathered or let go of since the facts of the check were
    last named (*moved*), each held as it is, so that no other node takes its identity meanwhile,
    which no answer reads. An answer reads the sites through the questions of this class alone, each
    of which notes the fact of the check it reads
    (`refinery.lib.scripts.js.analysis.changes.TamperingFact`). What the sites of an activation
    reach in its graph is kept per activation until they change (*reaches*, `reach_of`).
    """
    listed: Counter[int] = field(default_factory=Counter)
    count: int = 0
    distinct: int = 0
    grouped: dict[Node, dict[int, Node]] = field(default_factory=dict)
    held: Counter[tuple[int, int]] = field(default_factory=Counter)
    moved: dict[_Site, int] = field(default_factory=dict)
    reaches: dict[Node, SiteReach] = field(default_factory=dict)

    def add(self, sites: Iterable[_Site], times: int = 1) -> None:
        """
        Gather *sites*, each *times* times.
        """
        if not times:
            return
        for site in sites:
            node, activation = site
            if not self.listed[id(node)]:
                self.distinct += 1
            self.listed[id(node)] += times
            self.count += times
            self.held[id(activation), id(node)] += times
            self.grouped.setdefault(activation, {}).setdefault(id(node), node)
            self.reaches.pop(activation, None)
            self._move(site, times)

    def remove(self, sites: Iterable[_Site], times: int = 1) -> None:
        """
        Let go of *sites*, each gathered *times* times before.
        """
        if not times:
            return
        for site in sites:
            node, activation = site
            self._move(site, -times)
            key = id(node)
            if (left := self.listed[key] - times) > 0:
                self.listed[key] = left
            else:
                del self.listed[key]
                self.distinct -= 1
            self.count -= times
            pair = id(activation), key
            if (left := self.held[pair] - times) > 0:
                self.held[pair] = left
                continue
            del self.held[pair]
            group = self.grouped[activation]
            del group[key]
            self.reaches.pop(activation, None)
            if not group:
                del self.grouped[activation]

    def _move(self, site: _Site, times: int) -> None:
        if left := self.moved.get(site, 0) + times:
            self.moved[site] = left
        else:
            del self.moved[site]

    def came_or_went(self, moved: dict[_Site, int]) -> bool:
        """
        Whether a site, with the activation evaluating it, is gathered now that was not before the
        moves *moved*, or was and is not: the value of the fact
        `refinery.lib.scripts.js.analysis.changes.TamperingFact.SITES` changed. A site gathered more
        or less often is the same site to every answer.
        """
        for (node, activation), times in moved.items():
            now = self.held[id(activation), id(node)]
            if (now > 0) != (now - times > 0):
                return True
        return False

    def many(self) -> bool:
        """
        Whether two distinct sites or more are gathered: the value of the fact
        `refinery.lib.scripts.js.analysis.changes.TamperingFact.MANY_SITES`, which `two_or_more`
        asks and the report of an update compares (`TamperingState.report`).
        """
        return self.distinct >= 2

    @read_path(ReadKind.PROGRAM, facts=(TamperingFact.MANY_SITES,))
    def two_or_more(self) -> bool:
        """
        Whether two sites or more are gathered (`many`).
        """
        return self.many()

    @read_path(ReadKind.PROGRAM, facts=(TamperingFact.SITES,))
    def all_at(self, anchor: Node) -> bool:
        """
        Whether every site gathered is *anchor* itself, none gathered included.
        """
        return self.listed.keys() <= {id(anchor)}

    @read_path(ReadKind.PROGRAM, facts=(TamperingFact.SITES,))
    def none_can_precede(
        self,
        anchor: Node,
        dominance: DominanceModel,
        once: Callable[[], bool],
        invoked_once: Callable[[Node], bool],
    ) -> bool:
        """
        Whether no site but *anchor* itself can run before *anchor*
        (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.none_can_precede`, which *once*
        and *invoked_once* are handed to, and what the sites of an activation reach, `reach_of`).
        """
        return dominance.none_can_precede(
            self.grouped,
            anchor,
            once,
            invoked_once,
            lambda owner: self.reach_of(owner, dominance),
        )

    @read_path(ReadKind.PROGRAM, facts=(TamperingFact.SITES,))
    def reach_of(self, owner: Node, dominance: DominanceModel) -> SiteReach | None:
        """
        What the sites of the activation *owner* reach in its graph
        (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.reached_from`), `None` where
        they stand in no one graph. Kept until the sites of *owner* change or the graph holding them
        is built again, so that every anchor asks one walk of the graph for them all; an answer kept
        for a graph built again since is let go of.
        """
        group = self.grouped.get(owner)
        if not group:
            return None
        if (kept := self.reaches.pop(owner, None)) is not None:
            if dominance.graph_holding(next(iter(group.values()))) is kept.graph:
                self.reaches[owner] = kept
                return kept
        if (found := dominance.reached_from(group.values())) is not None:
            self.reaches[owner] = found
        return found


_Places = tuple[Owner, ...]
"""
The places of a program that the facts of the program list, each as often as listed and in the
order listed: the stores on the global object under a key only the runtime resolves, the opaque
reflective surfaces and the loads of code, each the result that holds its sites
(`refinery.lib.scripts.js.analysis.reach.Owner`, `Holder.STORE` and `Holder.FLOW`).
"""


def _no_cache() -> ModelCache | None:
    return None


@dataclass(eq=False)
class TamperingState:
    """
    What the built-ins check keeps across edits (`refinery.lib.scripts.modelcache.KeptSlot`): the
    sites found in the code of each unit so far (*parts*); the places the facts of the program list,
    or `None` where the program holds what no ordering places or the stores on the global object
    cannot be listed (*places*); the sites of each place listed: the store itself (*stores*), or the
    positions the value of a place where code may run reaches (*flows*); each kept with the notes of
    what finding it read, which the index holds by what they name (*index*). The units whose sites
    are not found yet (*due*); how often each place is listed as last listed (*listed*), with where
    it is first listed (*position*), and the places listed whose sites are not found yet
    (*waiting*); the sites of the parts and places held, each as often as listed, gathered
    (*gathered*); where the state stands in the reports of the states it reads (*standing*); the
    cache that built the state or last brought it up to date, held weakly (*cache*), over whose
    models the reuse check finds the sites of a state built from scratch (`tampering_states_agree`);
    the last report of the facts of the check (*change*), whether the state was updated since the
    sites were last found (*unreported*), and whether no anchor was vouched for and whether two
    sites or more were gathered when the sites were last found (*reported*), or `None` where they
    were never found.
    """
    due: set[Node]
    standing: Standing | None = None
    cache: Callable[[], ModelCache | None] = _no_cache
    change: TamperingChange = field(default_factory=TamperingChange)
    unreported: bool = False
    reported: tuple[bool, bool] | None = None
    index: NoteIndex = field(default_factory=NoteIndex)
    listed: Counter[Owner] = field(default_factory=Counter)
    position: dict[Owner, int] = field(default_factory=dict)
    waiting: set[Owner] = field(default_factory=set)
    gathered: _Gathered = field(default_factory=_Gathered)
    parts: KeptAnswers[tuple[_Site, ...]] = field(init=False)
    places: KeptAnswers[_Places | None] = field(init=False)
    stores: KeptAnswers[tuple[_Site, ...]] = field(init=False)
    flows: KeptAnswers[tuple[_Site, ...]] = field(init=False)

    def __post_init__(self):
        index = self.index
        self.parts = KeptAnswers(index, Holder.PART)
        self.places = KeptAnswers(index, Holder.PLACES)
        self.stores = KeptAnswers(index, Holder.STORE)
        self.flows = KeptAnswers(index, Holder.FLOW)

    def sites_of(self, place: Owner) -> KeptAnswers[tuple[_Site, ...]]:
        """
        The sites kept of places of the kind of *place*.
        """
        return self.stores if place[0] is Holder.STORE else self.flows

    def forget_part(self, unit: Node) -> None:
        """
        Forget the sites found in the code of *unit* and their notes, so that they are due again.
        """
        if (held := self.parts.forget(unit)) is not None:
            self.gathered.remove(held[0])
            self.due.add(unit)

    def forget_place(self, place: Owner) -> None:
        """
        Forget the sites of *place* and their notes, so that they wait to be found again where the
        place is listed.
        """
        if (held := self.sites_of(place).forget(place[1])) is None:
            return
        if times := self.listed[place]:
            self.gathered.remove(held[0], times)
            self.waiting.add(place)

    def forget_places(self, root: Node) -> None:
        """
        Forget the places the facts of the program list and their notes, so that they are listed
        again.
        """
        self.places.forget(root)

    def relist(self, places: _Places | None) -> None:
        """
        Make *places* the places listed: the sites of a place no longer listed are forgotten, and
        those of every place are gathered as often as it is listed; a place listed whose sites are
        not found waits.
        """
        now: Counter[Owner] = Counter(() if places is None else places)
        before = self.listed
        for place in [place for place in before if place not in now]:
            if (held := self.sites_of(place).forget(place[1])) is not None:
                self.gathered.remove(held[0], before[place])
            self.waiting.discard(place)
        for place, times in now.items():
            if (held := self.sites_of(place).kept(place[1])) is None:
                self.waiting.add(place)
            elif (change := times - before[place]) > 0:
                self.gathered.add(held[0], change)
            elif change < 0:
                self.gathered.remove(held[0], -change)
        self.listed = now
        self.position = {}
        for at, place in enumerate(() if places is None else places):
            self.position.setdefault(place, at)

    def updated(self) -> None:
        """
        Note that the state was brought up to date with edits, whose report the next finding of the
        sites makes (`report`).
        """
        self.unreported = True

    def report(self, unplaced: bool) -> None:
        """
        The sites are found, and no anchor is vouched for where *unplaced* holds. Where the state
        was updated since the sites were found before, link the report of that update into the chain
        (`refinery.lib.scripts.js.analysis.changes.TamperingChange`), complete: it names the facts
        of the check whose value differs from what it was then. Where no anchor was vouched for then
        or now, only whether one is vouched for can differ for an answer: every answer reads it
        before anything else. Where the sites were never found before, every fact may differ.
        """
        gathered = self.gathered
        many = gathered.many()
        moved, gathered.moved = gathered.moved, {}
        before, self.reported = self.reported, (unplaced, many)
        if not self.unreported:
            return
        self.unreported = False
        facts: set[TamperingFact] = set()
        if before is None:
            facts.update(TamperingFact)
        elif before[0] != unplaced:
            facts.add(TamperingFact.UNPLACED)
        elif not unplaced:
            if gathered.came_or_went(moved):
                facts.add(TamperingFact.SITES)
            if before[1] != many:
                facts.add(TamperingFact.MANY_SITES)
        report = TamperingChange(frozenset(facts))
        self.change.later = report
        self.change = report


@dataclass(eq=False)
class _TamperingAnswers:
    """
    The answers a tampering model gave to the questions asked of it that many questions share:
    whether each activation, and every one up to the script root, is invoked at most once (*once*);
    where the value of each function flows (*flows*) and whether nothing can run it but what its
    flow lists (*complete*); and the single value a binding holds at a point (*positioned*), each
    with the notes of what finding it read.
    """
    once: NotedAnswers[Node | None, bool] = field(default_factory=NotedAnswers)
    flows: NotedAnswers[Node, _Flow] = field(default_factory=NotedAnswers)
    complete: NotedAnswers[Node, bool] = field(default_factory=NotedAnswers)
    positioned: NotedAnswers[tuple[int, int], Node | None] = field(default_factory=NotedAnswers)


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
    `every_invocation_discards_the_value`. A cache serves one for every version of its tree
    (`refinery.lib.scripts.js.analysis.cache.ModelCache.tampering`).

    A model is made of the models it reads, as the cache serving it serves them, the version of the
    tree they describe, the sites it keeps across edits (*state*, `TamperingState`), and the answers
    to the questions asked of it; it works out nothing beyond them, and a cache builds one for every
    version of its tree. It finds the sites when it is made, which the cache does apart from
    whoever asked for it, so that the state it keeps names in its report what the edits since the
    sites were last found changed. The sites found in the code of each unit are kept with the notes
    of what finding them read until an edit reaches what they read (`update_tampering`), and so are
    the sites the value of each place where code may run reaches; a model built without a state
    starts from none.
    """

    #: When set, a model made after the tree moved past the version its models describe raises
    #: `SitesFoundLate` instead of vouching for no anchor. The test suite sets it.
    check_sites_found_in_time: ClassVar[bool] = False

    def __init__(
        self,
        model: SemanticModel,
        effects: EffectModel,
        dominance: DominanceModel,
        cycles: CycleModel,
        version: int,
        state: TamperingState | None = None,
    ):
        self.model = model
        self.effects = effects
        self.dominance = dominance
        self._cycles = cycles
        self._version = version
        self._state = TamperingState(set(model.pieces)) if state is None else state
        self._answers = _TamperingAnswers()
        self._late = tree_version(model.root) != version
        self._sites_found = self._found_sites()

    @property
    def change(self) -> TamperingChange | None:
        """
        The report of the last update of the sites this model is made of, which names the facts of
        the check that changed (`refinery.lib.scripts.js.analysis.changes.TamperingChange`), or
        `None` where the model was made after the tree moved past the version its models describe:
        it found no sites, and the state reports nothing of that version.
        """
        return None if self._late else self._state.change

    def builtins_intact_at(self, anchor: Node) -> bool:
        """
        Whether every built-in is still what the language says at the moment *anchor* is evaluated,
        so a fold or an interpreted execution at that point may trust a name, a prototype, or a
        chain the program-wide questions refuse. The answer is the conjunction of no program-wide
        refusal and every tampering site being guaranteed to run after every evaluation of the
        anchor (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.none_can_precede`): a
        site the anchor's re-execution could cross on a second run is a site before it. A site in
        the body evaluating the anchor follows every evaluation where no path leads from it back to
        the anchor and the body is invoked at most once (`_invoked_at_most_once`), so a call in a
        loop, a branch or a `try` before a store is trusted; a site in another function needs the
        anchor to run at most once (`at_most_once`). With no sites there is nothing to cross and the
        answer is `True` without the multiplicity walk; where the outermost body the anchor runs in
        (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.outermost_activation`) is a
        function that may be invoked more than once, every site may precede a later run and the
        answer is `False` without reading them. Worked out at every question, in the computation
        asking, which notes of the sites only the fact of the check the answer reads
        (`refinery.lib.scripts.js.analysis.changes.TamperingFact`): whether an anchor is vouched for
        at all, whether two sites or more stand where the anchor may run twice, and the sites
        themselves where they are ordered against the anchor or fewer than two stand; what it reads
        besides, the answers it shares with other anchors hand on.
        """
        sites = self._placed_sites()
        if sites is None:
            return False
        if not sites.two_or_more() and sites.all_at(anchor):
            return True
        *inner, outermost = self.dominance.lifted_activations(anchor)
        if outermost is not self.model.root and not self._invoked_at_most_once(outermost):
            return False
        if not all(self._run_only_where_written(function) for function in inner):
            return False
        return sites.none_can_precede(
            anchor,
            self.dominance,
            lambda: self.at_most_once(anchor),
            self._invoked_at_most_once,
        )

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

    def _found_sites(self) -> _Gathered | None:
        """
        The sites, found as the model is made, which a cache does apart from any computation in
        progress (`refinery.lib.scripts.modelcache.ModelCacheBase._building`): an answer reads of
        them only what it asks of them. `None` where no anchor is vouched for, because the tree
        moved past the version the models describe before the model was made, or the program holds
        what no ordering places or the sites cannot be enumerated (`_sites`).
        """
        if self._late:
            if self.check_sites_found_in_time:
                raise SitesFoundLate(
                    'a model of the built-ins check was made after the tree moved past the version its'
                    ' models describe'
                )
            return None
        return self._sites()

    @read_path(ReadKind.PROGRAM, facts=(TamperingFact.UNPLACED,))
    def _placed_sites(self) -> _Gathered | None:
        """
        The sites, or `None` where no anchor is vouched for (`_found_sites`): what an answer reads
        first, which notes whether an anchor is vouched for, and, of a model made after the tree
        moved past the version its models describe, that the answer read the whole program, which no
        report of the sites names: it is worked out again at every later version.
        """
        if self._late:
            self._made_late()
        return self._sites_found

    @read_path(ReadKind.WHOLE)
    def _made_late(self) -> None:
        """
        Note that what is asked of a model made after the tree moved past the version its models
        describe reads the whole program.
        """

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
        (binding, read) for the model's lifetime with the notes of what working it out read: the
        recognizer asks the same hops from the site enumeration and the flow walk.
        """
        if binding is None:
            return None
        return self._answers.positioned.answer(
            (id(binding), id(at)),
            lambda notes: self._compute_singular_value_at(binding, at),
        )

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
        graph, node = located
        if self._cycles.on_a_cycle(graph, node):
            return False
        owner = graph.owner
        return self._invoked_at_most_once(None if owner is self.model.root else owner)

    def _activation(self, point: Node) -> Node | None:
        """
        The run owner whose invocation evaluates *point*, or `None` where the script's own run does
        (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.activation_of`).
        """
        activation = self.dominance.activation_of(point)
        return None if activation is self.model.root else activation

    def _run_only_where_written(self, function: Node) -> bool:
        """
        Whether *function*, written where a call runs it, runs by that call alone: nothing reaches
        it without its name
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reached_without_its_name`), the one
        position its value reaches is that call, it escapes nowhere, its own name among the ways
        (`_invocations_of`), and nothing outside the text may run it
        (`_invocation_enumeration_is_complete`). How often the call runs is the question of the body
        holding it.
        """
        if self.model.reached_without_its_name(function):
            return False
        flow = self._invocations_of(function)
        if flow.escapes or len(flow.invocations) != 1:
            return False
        return self._invocation_enumeration_is_complete(function)

    def _invoked_at_most_once(self, function: Node | None) -> bool:
        """
        Whether *function*, and every activation from it up to the script root, is invoked at most
        once, as `at_most_once` states it; `True` for the script root, which *function* is `None`
        for. Kept per activation with the notes of what finding it read.
        """
        return self._answers.once.answer(function, lambda notes: self._compute_invoked_at_most_once(function))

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
            caller = self._activation(point)
            if caller is function:
                return False
            if not self._invocation_is_singly_executed(function, point):
                return False
            function = caller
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

    @read_path(ReadKind.CALLS)
    def _invocation_enumeration_is_complete(self, function: Node) -> bool:
        """
        Whether nothing can run *function* through a channel the invocation enumeration never saw:
        code outside the file
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.callable_from_outside`), a
        script-scope name under any opaque surface (executable text in the global scope can
        re-invoke it by name) or beside a text the trusting model reads that spells it
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.reachable_by_opaque_reflection`),
        or a function-local name reflection can reach in its own scope. A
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
                if self.model.has_reflection_surface() or self.model.reachable_by_opaque_reflection(binding):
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

    @read_path(ReadKind.CALLS)
    def _invocations_of(self, function: Node) -> _Flow:
        """
        The positions *function*'s value reaches: the reads of the name it is invoked through, or
        the function node itself when no name pins it — the immediate-invocation form — and the
        reads of the own name of a function expression, through which its body may hand it on. A
        name the value is stored in that code the model cannot read may name lets the value escape
        (`_flow`): that code may call the function there any number of times and use what it
        answers. Kept per function with the notes of what finding them read: the code around the
        function and around every position the value reaches, in the runs evaluating them, and
        what each name the value is stored in is, holds and where it is read.
        """
        return self._answers.flows.answer(function, lambda notes: self._compute_invocations_of(function, notes))

    def _compute_invocations_of(self, function: Node, notes: ReadNotes) -> _Flow:
        names = self.dominance.names_of(function, notes)
        frontier: list[Node] = [*names.reads] if names is not None else [function]
        if isinstance(function, JsFunctionExpression) and isinstance(function.id, JsIdentifier):
            if (own := self.model.binding_of(function.id)) is not None:
                notes.read_name(own)
                frontier.extend(own.reads)
        return self._flow(frontier, through_constructions=False, notes=notes, reflection_escapes=True)

    @read_path(ReadKind.STANDING)
    def _flow(
        self,
        frontier: list[Node],
        *,
        through_constructions: bool,
        notes: ReadNotes | None = None,
        reflection_escapes: bool = False,
    ) -> _Flow:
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
        rather than guess at what runs. With *reflection_escapes*, so does a binding code the
        model cannot read may name (`SemanticModel.reflection_can_reach`). A walk without it looks
        for where a code runner runs: such code is a site of its own there, ordered where it
        stands. Where the walk is made for an answer kept with *notes*, it
        notes in them the code around every position, as the code of the unit holding what holds
        the position (`refinery.lib.scripts.js.analysis.model.SemanticModel.read_around`), and what
        each name it follows is, holds and where it is read.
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
            cursor = node
            parent = cursor.parent
            if notes is not None and parent is not None:
                self.model.read_around(parent)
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
                if through_constructions and self._constructs_with(parent.callee) is True:
                    pending.append(parent)
                    continue
                invocations.append(parent)
                continue
            reads = self._stored_reads(parent, cursor, notes, reflection_escapes)
            if reads is None:
                escapes.append(node)
            else:
                pending.extend(reads)
        return _Flow(invocations, escapes)

    def _stored_reads(
        self, parent: Node, node: Node, notes: ReadNotes | None = None, reflection_escapes: bool = False,
    ) -> list[Node] | None:
        """
        The reads of the binding *node* is stored into by *parent* — a declarator initializer or
        the right side of an `=` assignment — or `None` when *node*'s position neither stores it in
        a name nor drops it as an expression statement, so the value escapes the walk's reading. A
        declarator stores into the binding its name resolves to where it stands
        (`SemanticModel.declarator_store_binding`). A binding with dynamic references or an
        unattributed write also escapes, as does one code the model cannot read may name where
        *reflection_escapes* says so (`_flow`): its reads do not enumerate what could invoke the
        value.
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
        model = self.model
        if binding is None or model.dynamic_references(binding) or binding.has_indefinite_write:
            return None
        if reflection_escapes and model.reflection_can_reach(binding):
            return None
        return list(model.reads_of(binding))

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

    def _sites(self) -> _Gathered | None:
        """
        Every point in the program at which a built-in may be replaced or executed code may run, or
        `None` where the program holds what no ordering places or the points cannot be enumerated
        (`_places`). Found once, by `_found_sites`; the anchor's own call node is excluded by the
        caller, its rebind routes owned by the gates of the execution that asked. The sites in the
        code of each unit are those it gives (`_part`), and those of each place the facts of the
        program list (`_places`) are the store itself or the positions the value of a place where
        code may run reaches (`_place`); all are kept across edits, and only those not kept are
        found, the units in the order a pass looks at them and the places in the order listed, so
        that what an answer reads first does not depend on where a node happens to be held.
        """
        state = self._state
        if self._places() is None:
            state.report(True)
            return None
        for unit in self.model.units.in_look_order(state.due):
            self._part(unit)
        for place in sorted(state.waiting, key=state.position.__getitem__):
            self._place(place)
        state.report(False)
        return state.gathered

    def _places(self) -> _Places | None:
        """
        The places the facts of the program list (`_Places`), listed at the first question after an
        edit reached what listing them read and kept with the notes of it; the state is brought to
        the places listed (`TamperingState.relist`). `None` where no anchor is vouched for: the
        program holds a static import declaration, a `with` statement or a span of source the model
        never read, each of which may rebind or invoke anything at a point no ordering places
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.has_unorderable_construct`), or the
        stores on the global object under a key only the runtime resolves cannot be listed: the
        global object is handed over to a callee that may write it, a fact with no site to order.
        """
        state = self._state
        return state.places.answer(
            self.model.root,
            self._listed_places,
            self.model.unit_of,
            state.relist,
        )

    def _listed_places(self, notes: ReadNotes) -> _Places | None:
        model = self.model
        with computing(model, None, notes):
            if model.has_unorderable_construct():
                return None
            if (stores := model.opaque_global_write_sites()) is None:
                return None
            return (
                *((Holder.STORE, store) for store in stores),
                *((Holder.FLOW, place) for place in model.opaque_reflection_sites()),
                *((Holder.FLOW, place) for place in model.code_load_sites()),
            )

    def _part(self, unit: Node) -> tuple[_Site, ...]:
        """
        The sites in the code *unit* covers, found at the first question about them and kept with
        the notes of what finding them read, which are indexed by what they name.
        """
        state = self._state

        def took(part: tuple[_Site, ...]) -> None:
            state.due.discard(unit)
            state.gathered.add(part)

        return state.parts.answer(
            unit,
            functools.partial(self._computed_part, unit),
            self.model.unit_of,
            took,
        )

    def _computed_part(self, unit: Node, notes: ReadNotes) -> tuple[_Site, ...]:
        """
        The sites in the code *unit* covers, as the model read it off the unit
        (`refinery.lib.scripts.js.analysis.model.SemanticModel.pieces`), noting in *notes* what
        finding them reads: every call handing over what may be the global object, every call whose
        callee no reading of the text decides, and the positions the value of every construction
        through `Function` reaches.
        """
        found: list[Node] = []
        with computing(self.model, unit, notes):
            for node in self.model.pieces[unit].walk:
                if not isinstance(node, (JsCallExpression, JsNewExpression)):
                    continue
                if any(self._may_be_global_object(argument) for argument in node.arguments):
                    found.append(node)
                verdict = self._constructs_with(node.callee)
                if verdict is True:
                    flow = self._flow([node], through_constructions=True, notes=notes)
                    found.extend(flow.invocations)
                    found.extend(flow.escapes)
                elif verdict is None:
                    found.append(node)
            return self._with_activations(found)

    @read_path(ReadKind.VALUES)
    def _constructs_with(self, callee: Node | None) -> bool | None:
        """
        Whether *callee* denotes the `Function` intrinsic (`denotes_function_intrinsic`), with the
        value of a name it reads at the position read where the program-wide value refuses
        (`singular_value_at`): what the values of the names it follows are.
        """
        return denotes_function_intrinsic(
            callee, self.model, self.effects, self.dominance,
            positioned_value=self.singular_value_at,
        )

    def _place(self, place: Owner) -> tuple[_Site, ...]:
        """
        The sites of *place*, a place the facts of the program list, found at the first question
        about them and kept with the notes of what finding them read, which are indexed by what
        they name: a store on the global object is a site itself, and the sites of a place where
        code may run are the positions its value reaches (`_surface_sites`).
        """
        state = self._state

        def took(sites: tuple[_Site, ...]) -> None:
            state.waiting.discard(place)
            state.gathered.add(sites, state.listed[place])

        return state.sites_of(place).answer(
            place[1],
            functools.partial(self._sites_of_a_place, place),
            self.model.unit_of,
            took,
        )

    def _sites_of_a_place(self, place: Owner, notes: ReadNotes) -> tuple[_Site, ...]:
        holder, node = place
        with computing(self.model, None, notes):
            if holder is Holder.STORE:
                return self._with_activations([node])
            return self._with_activations(self._surface_sites(node, notes))

    def _with_activations(self, nodes: Iterable[Node]) -> tuple[_Site, ...]:
        """
        Each of *nodes* with the activation evaluating it, read off where it stands
        (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.activation_where_it_stands`).
        """
        activation = self.dominance.activation_where_it_stands
        return tuple(_Site(node, activation(node)) for node in nodes)

    @read_path(ReadKind.STANDING, subject='site')
    def _surface_sites(self, site: Node, notes: ReadNotes | None = None) -> list[Node]:
        """
        The sites an opaque reflective surface or a load of code implies. A dynamic `import()`, a
        string timer and a `require` that loads code run code at their own node; every other surface
        is a value-read of a reflective intrinsic, so the sites are the positions that value
        reaches — its invocations and escapes, by the one forward walk. A read of `eval` invokes the
        code it is handed, while a read of `Function` builds with it and the walk continues through
        the construction; a computed read on the global object names an unknown global and is
        followed without the construction continuation, so a call it flows into is a site at that
        call. It reads the code around *site*, such as the pattern a destructuring takes names out
        with; where the sites are found for a result kept with *notes*, the walks note in them what
        they read.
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
                reads: list[Node] = list(self.model.reads_of(binding))
                flows.append(self._flow(reads, through_constructions=follows_construction, notes=notes))
            return [
                position
                for flow in flows
                for position in (*flow.invocations, *flow.escapes)
            ]
        else:
            return [site]
        flow = self._flow([site], through_constructions=through_constructions, notes=notes)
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
        if (exposure := self._global_pattern_exposure(site)) is None:
            return []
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
        if (exposure := self._global_pattern_exposure(site)) is None:
            return False
        return exposure.dynamic_key or exposure.rest

    def _global_pattern_exposure(
        self, site: JsVariableDeclarator | JsAssignmentExpression,
    ) -> _PatternExposure | None:
        """
        What the object pattern at *site* reads of the reflective intrinsics
        (`refinery.lib.scripts.js.analysis.model._pattern_reflective_exposure`), where its source
        may be the global object; `None` for any other pattern or source.
        """
        if isinstance(site, JsVariableDeclarator):
            pattern, source = site.id, site.init
        else:
            pattern, source = site.left, site.right
        if not isinstance(pattern, JsObjectPattern) or not self._may_be_global_object(source):
            return None
        return _pattern_reflective_exposure(pattern)

    def _destructured_binding(
        self, site: JsVariableDeclarator | JsAssignmentExpression, name: str,
    ) -> Binding | None:
        """
        The binding the name *name* of a destructuring at *site* reads into: the binding its
        pattern position declares for a declarator, or resolves for an assignment pattern. `None`
        when the model places no binding for it.
        """
        declares = isinstance(site, JsVariableDeclarator)
        for prop in _pattern_properties(site.id if declares else site.left):
            value = prop.value
            if isinstance(value, JsIdentifier) and value.name == name:
                return self.model.declarator_store_binding(value) if declares else self.model.resolve(value)
        return None


def _pattern_properties(pattern: Node | None) -> list[JsProperty]:
    if not isinstance(pattern, JsObjectPattern):
        return []
    return [prop for prop in pattern.properties if isinstance(prop, JsProperty)]


def _standing(models: ModelCache) -> Standing:
    return models.standing(_READS, _READS)


def build_tampering_state(models: ModelCache) -> TamperingState:
    """
    The sites of the program of the cache *models* kept across edits, none found yet, standing at
    the reports of the models the cache serves.
    """
    return TamperingState(
        set(models.model_without_the_scan.pieces),
        _standing(models),
        weakref.ref(models),
    )


def update_tampering(state: TamperingState, changes: ChangeSet) -> TamperingState:
    """
    Make *state* the sites of its program as it now stands, from the reports of the updates of the
    states it reads since the ones it stands at. The sites of a unit, or of a place where code may
    run, are forgotten where the rules of the index of notes reach them
    (`refinery.lib.scripts.js.analysis.reach.reached`): the model built the unit again, made it or
    looked up again what the names in its code resolve to, or something finding them read of a
    binding, a graph or a fact changed. The units the model made are due, and those it dropped are
    forgotten. The places the facts of the program list are forgotten where what listing them read
    changed, and listed again at the next question (`TamperingState.relist`). Where what changed in
    any of the states is not known, the sites are found from scratch.
    """
    models = typing.cast('ModelCache', changes.models)
    now = _standing(models)
    changed = None if state.standing is None else state.standing.until(now)
    if changed is None or not changed.knows(*_READS):
        return build_tampering_state(models)
    model = models.model_without_the_scan
    for holder, node in reached(state.index, model, changed, frozenset()):
        if holder is Holder.PART:
            state.forget_part(node)
        elif holder is Holder.PLACES:
            state.forget_places(node)
        else:
            state.forget_place((holder, node))
    report = changed.known(ModelChange)
    for unit in report.dropped_units:
        state.forget_part(unit)
        state.due.discard(unit)
    state.due.update(unit for unit in report.new_units if unit in model.pieces)
    state.standing = now
    state.cache = weakref.ref(models)
    state.updated()
    return state


def tampering_states_agree(kept: TamperingState, fresh: TamperingState) -> bool:
    """
    Whether the sites *kept*, a state updated in place, holds for each unit and for each place, and
    the places it holds listed, are those *fresh*, with none found, finds over the models of the
    cache that built it, with notes that cover the same reads; whether the units due in *kept* are
    those of every unit it holds no sites of, and the places waiting those listed it holds no sites
    of; whether its gathered sites are those of its parts and places, each place as often as it is
    listed; and whether its index holds the notes of its answers and nothing else.
    """
    if (models := fresh.cache()) is None:
        return False
    units = set(fresh.due)
    checking = TamperingModel(
        models.model_without_the_scan,
        models.effects,
        models.dominance,
        models.cycles,
        models.described,
        fresh,
    )
    held = set(kept.parts)
    if kept.due != units - held or not held <= units:
        return False
    root = checking.model.root
    if set(kept.places) - {root}:
        return False
    listing = checking._places()
    listed_now = set(() if listing is None else listing)
    if (places := kept.places.kept(root)) is not None:
        if (
            places[0] != listing
            or (fresh_places := fresh.places.kept(root)) is None
            or places[1].uncovered() != fresh_places[1].uncovered()
            or kept.listed != Counter(() if places[0] is None else places[0])
        ):
            return False
    rebuilt = NoteIndex()
    for answers in (kept.parts, kept.places, kept.stores, kept.flows):
        answers.index_into(rebuilt)
    if (
        kept.index.holdings() != rebuilt.holdings()
        or kept.index.taken.keys() != rebuilt.taken.keys()
    ):
        return False
    gathered = _Gathered()
    for unit in held:
        if (part := kept.parts.kept(unit)) is None:
            return False
        gathered.add(part[0])
        if not _found_alike(part, checking._part(unit), fresh.parts.kept(unit)):
            return False
    places_held: set[Owner] = set()
    for holder, answers in ((Holder.STORE, kept.stores), (Holder.FLOW, kept.flows)):
        for node in answers:
            place = holder, node
            places_held.add(place)
            if (sites := answers.kept(node)) is None or not kept.listed[place]:
                return False
            gathered.add(sites[0], kept.listed[place])
            if place not in listed_now:
                if places is not None:
                    return False
                continue
            if not _found_alike(sites, checking._place(place), fresh.sites_of(place).kept(node)):
                return False
    if (
        kept.waiting != set(kept.listed) - places_held
        or kept.position.keys() != kept.listed.keys()
    ):
        return False
    return (
        kept.gathered.listed == gathered.listed
        and kept.gathered.count == gathered.count
        and kept.gathered.distinct == gathered.distinct
        and kept.gathered.held == gathered.held
        and _grouped_alike(kept.gathered.grouped, gathered.grouped)
    )


def _found_alike(
    kept: tuple[tuple[_Site, ...], ReadNotes],
    sites: tuple[_Site, ...],
    fresh: tuple[tuple[_Site, ...], ReadNotes] | None,
) -> bool:
    """
    Whether the sites *kept* with their notes are *sites*, found from scratch, each as often and in
    the same activation, with notes that cover the reads of those kept with them (*fresh*).
    """
    return (
        fresh is not None
        and _counted(kept[0]) == _counted(sites)
        and kept[1].uncovered() == fresh[1].uncovered()
    )


def _counted(sites: Iterable[_Site]) -> Counter[tuple[int, int]]:
    return Counter((id(node), id(activation)) for node, activation in sites)


def _grouped_alike(a: dict[Node, dict[int, Node]], b: dict[Node, dict[int, Node]]) -> bool:
    """
    Whether *a* and *b* group the same sites by the same activations.
    """
    return a.keys() == b.keys() and all(a[key].keys() == b[key].keys() for key in a)
