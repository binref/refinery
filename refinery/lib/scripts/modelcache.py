"""
Shared machinery for the per-run analysis model caches. A language builds one cache over the script
being transformed and shares it across every transform in a run, rebuilding its models only after
that script's tree changes — whether a transform announces the change through
`refinery.lib.scripts.Transformer.changed` or an in-pass mutation moves the script's
`refinery.lib.scripts.tree_version` — instead of each transform rebuilding from scratch on every
pass. A model that declares itself kept (`KeptSlot`) is updated from the edits instead of rebuilt,
and a kept model derived from another is served composed with the cache serving it.

`refinery.lib.scripts.js.analysis.cache.ModelCache` and
`refinery.lib.scripts.ps1.analysis.cache.Ps1ModelCache` are the concrete caches: each subclass
declares its typed model slots in `_SLOTS` and exposes one lazy property per model built through
`_lazy`, and inherits the version tracking, edge-triggered invalidation, the `ModelCacheBase.pinned`
suspension of that invalidation, and the transformer-reuse stash from here. Keeping the mechanism in
one place is why a new language's cache cannot drift from the invalidation contract the base
establishes.
"""
from __future__ import annotations

import enum
import weakref

from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass
from typing import Any, Callable, ClassVar, Generator, Hashable, NamedTuple, TypeVar

from refinery.lib.scripts import (
    Node,
    Transformer,
    kept_results,
    mutation_epoch,
    tree_root,
    tree_version,
)

_T = TypeVar('_T')
_C = TypeVar('_C', bound='ModelCacheBase')


class Input(enum.Enum):
    """
    What a kept model is built from, besides the base models it reads: the tree, whose edits the
    marks show (`refinery.lib.scripts.edited_since`), the speculation a run may be under, and the
    options the cache's models read (`ModelCacheBase.model_options`).
    """
    TREE = 'tree'
    SPECULATION = 'speculation'
    OPTIONS = 'options'


class ChangeSet(NamedTuple):
    """
    What a kept model is updated for: every edit of the tree at *root* after the epoch *since*,
    found through `refinery.lib.scripts.edited_since` and `refinery.lib.scripts.tree_version`, and
    *models*, the cache serving the update, through which a model derived from another reads the
    models it is built over as they now stand.
    """
    root: Node
    since: int
    models: ModelCacheBase


class ForeignPin(RuntimeError):
    """
    Raised where a cache reads a kept model that another live cache over the same tree holds under
    its pin: an update would change the model under the block that holds it.
    """


class KeptResultDisagrees(RuntimeError):
    """
    Raised under `ModelCacheBase.check_reuse` where a kept model differs from the one a build from
    scratch makes of the same tree.
    """


def _served_as_kept(kept: Any, models: Any) -> Any:
    return kept


@dataclass(frozen=True, eq=False)
class KeptSlot:
    """
    The declaration a model slot makes to be kept across edits instead of being dropped with the
    others. *inputs* names what the model is built from; *update* makes the model of the current
    tree from the one built at an earlier epoch and the `ChangeSet` since then, by changing that
    model or as a new value; *agree* is the equality under which `ModelCacheBase.check_reuse`
    compares an updated model with one built from scratch.

    Either way the model before the update is dead outside the pin that holds it: no reader outside
    that pin reads it again. An update that raises leaves nothing for a later read; the cache drops
    the kept model before the error leaves it, and the next read builds one from scratch.

    A model derived from the models of other slots names, as *bases*, what the slot of each of
    those models updates in place, as a cache serves it: the model, its state, or the part of it a
    model made by an update takes over. The tree then keeps the state of the derived model, bound
    to the bases it was last built or updated over: a cache that serves another for any of them
    builds the state from scratch. *serve* composes the model a cache serves from the kept state
    and that cache, at every serve, so that no model, record or answer of the cache that served
    the state before survives into the next one; *update* and *agree* read states. A slot that
    names no bases keeps the model it serves.
    """
    inputs: frozenset[Input]
    update: Callable[[Any, ChangeSet], Any]
    agree: Callable[[Any, Any], bool]
    bases: Callable[[Any], tuple[object, ...]] | None = None
    serve: Callable[[Any, Any], Any] = _served_as_kept


class _KeptEntry(NamedTuple):
    """
    What the tree keeps for a kept slot: its *state*, the *epoch* the state describes, every cache
    that served it, held weakly, and the bases the state is bound to, none where the slot names
    no bases (`KeptSlot`).
    """
    state: object
    epoch: int
    servers: weakref.WeakSet[ModelCacheBase]
    bases: tuple[object, ...]

    def stands_over(self, bases: tuple[object, ...]) -> bool:
        """
        Whether the state is bound to *bases*: as many, each the very object.
        """
        return len(bases) == len(self.bases) and all(a is b for a, b in zip(bases, self.bases))


class ModelCacheBase:
    """
    The version-tracking, invalidation, and reuse mechanism shared by every language's model cache.
    A subclass lists its lazily-built model attributes in `_SLOTS`, reads each through `_lazy`, and
    re-declares `root` at the node type it builds its models from. The base nulls the slots on
    construction, drops them together whenever this root's version
    (`refinery.lib.scripts.tree_version`) moves past the value they were built at, and rebuilds
    on next access. Dropping the models together keeps a derived model consistent with the base
    model it was layered on. A slot declared in `_KEPT` is dropped with the others but not lost:
    the tree keeps it (`refinery.lib.scripts.kept_results`), and its next read, in this cache or in
    one built later over the same tree, updates it from the edits made since it was built.

    The tree keeps one model per kept slot, and per the options it was built under where the slot
    reads them (`Input.OPTIONS`), together with the epoch it describes and every cache that served
    it, held weakly; for a slot whose model is derived from others, it keeps the state of the
    model, which every serve composes with the cache serving it (`KeptSlot`). A kept model the pin
    of another live cache took is not updated while that pin lasts: a cache reading it is refused
    (`ForeignPin`), and where pins hold nothing (`holding`), a read that would update it is
    answered by a model built from scratch instead.

    Because the base owns the whole mechanism, `invalidate` — the one method the
    `refinery.lib.scripts.AnalysisCache` protocol requires — is defined once, not per language.
    `pinned` suspends that mechanism for the length of a block, and lives here for the same reason:
    it is the one thing that can hold a model across a mutation, so a language cache cannot be
    allowed to grow its own version of it.

    The run's caller-supplied `options` are held here rather than per language, because a model
    built differently under them is built once per cache and `for_transformer` is the one place a
    cache is created without a caller naming them. Taking them off the transformer there is what
    keeps the two from disagreeing: the pipeline sets the same object on both, and a cache that
    defaulted its own would answer under a configuration the transformer beside it does not hold.
    """

    _SLOTS: tuple[str, ...] = ()

    # The slots kept across edits rather than dropped with the others, each under the declaration
    # that says what it is built from and how it is updated; see `KeptSlot`.
    _KEPT: ClassVar[dict[str, KeptSlot]] = {}

    #: When set, every kept model a cache updates is compared with one built from scratch, and a
    #: difference raises `KeptResultDisagrees`. The test suite and the benchmark set it.
    check_reuse: ClassVar[bool] = False

    #: When cleared, a pin is counted and has a version but holds nothing: every read inside a
    #: pinned block is answered by models of the tree as it stands, and a model the block took
    #: before an edit keeps its answers. A kept model read while the tree stands past the version
    #: of the pin is built from scratch and kept by nobody. The test suite clears it for its run
    #: with every pin neutralized.
    holding: ClassVar[bool] = True

    # The slots whose build reads the live tree (`root`), not only already-built base models — the
    # guard's refusal set. A model derived from held bases is safe to build late: it reads those
    # bases and yields the entry-version answer. One of these, built late, layers a tree-reading
    # model over held bases, so only these are refused. `None` from a cache that has not classified
    # its slots reads as the whole slot set — the conservative default refusing any late fill. It is
    # the complete backstop: every build-time tree reader, whether or not a pinned pass reads it.
    # `warm` builds only the `_WARM_SLOTS` subset the pinned passes actually read.
    _ROOT_SLOTS: tuple[str, ...] | None = None

    # The subset of `_ROOT_SLOTS` that `warm` builds at a pin's entry: the tree-reading models a
    # pinned pass reads, held from entry so no read of one falls past an edit. A tree reader outside
    # this subset is not pre-built — a pinned pass that reads one late trips the guard rather than
    # silently layering it over the moved tree. `None` falls back to the full `_ROOT_SLOTS`.
    _WARM_SLOTS: tuple[str, ...] | None = None

    root: Node
    options: object | None

    def __init__(self, root: Node, options: object | None = None):
        # Normalized here and not only in `for_transformer`, because an edit moves the version of
        # the nodes above its site alone: a cache holding a nested node as its root would read a
        # version that an edit anywhere else in the tree never moves, and never invalidate.
        root = tree_root(root)
        self.root = root
        self.options = options
        self._described = tree_version(root)
        self._pins = 0
        self._pin_version: int | None = None
        self._taken: dict[str, object] = {}
        self._states: dict[str, object] = {}
        self._late_fill: str | None = None
        self._invalidation_requested = False
        self._beside: dict[str, dict[Hashable, Any]] = {}
        self._clear_slots()

    @property
    def model_options(self) -> Hashable:
        """
        The options this cache's models read, under which the tree keeps a kept model whose slot
        names `Input.OPTIONS`: a cache under other options is served another model. A cache whose
        kept slots read no options names none.
        """
        return None

    def invalidate(self) -> None:
        """
        Drop every model, at the announcement `refinery.lib.scripts.Transformer.changed` makes that
        the tree changed. Under a pin the drop is deferred to the outermost exit rather than
        refused, since an exit that read the unmoved version alone would keep the models past an
        announced change. A kept model stays with the tree, and its next read updates it from the
        edits the marks show: every edit of a program goes through the edit functions of
        `refinery.lib.scripts`, which mark it, so an announcement adds nothing the marks miss.
        """
        self._drop()

    def _drop(self, *changed: Input) -> None:
        """
        Drop every model, at the outermost exit when a pin holds them. A kept model is not lost: it
        stays with the tree, and its next read updates it from the edits since it was built, unless
        it is built from one of the inputs *changed* names, which discards it.
        """
        self._discard(*changed)
        if self._holds():
            self._invalidation_requested = True
            return
        self._clear_slots()

    def _holds(self) -> bool:
        return self._pins > 0 and self.holding

    @property
    def described(self) -> int:
        """
        The version of the tree the models this cache serves describe: the version the tree stands
        at, or inside a pin the version the pin holds the models of.
        """
        return self._described

    @property
    def read_version(self) -> int:
        """
        The version of the tree a model this cache serves may be asked about: the one a pin holds
        the models of, and the one the tree stands at where nothing is held. A model that refuses
        to answer once the tree has moved compares the version it was built at with this one.
        """
        return self._described if self._holds() else tree_version(self.root)

    @property
    def pinning(self) -> bool:
        """
        Whether a block holds the models of this cache now (`pinned`), whether or not its pin
        holds anything (`holding`).
        """
        return self._pins > 0

    def _discard(self, *changed: Input) -> None:
        if not changed or not self._KEPT:
            return
        store = kept_results(self.root)
        discarded = {kept for kept in self._KEPT.values() if not kept.inputs.isdisjoint(changed)}
        for key in [key for key in store if isinstance(key, tuple) and key[0] in discarded]:
            del store[key]

    def _kept_key(self, kept: KeptSlot) -> tuple[KeptSlot, Hashable]:
        return kept, (self.model_options if Input.OPTIONS in kept.inputs else None)

    def _clear_slots(self) -> None:
        for slot in self._SLOTS:
            setattr(self, slot, None)
        self._states = {}
        self._beside = {}

    def beside(self, slot: str, key: Hashable, make: Callable[[], _T]) -> _T:
        """
        The value a pass keeps beside the model in *slot* under *key*, made by *make* where none is
        kept: what a pass derives from a model is dropped with that model, and made again from the
        one that replaces it.
        """
        self._ensure_fresh()
        kept = self._beside.setdefault(slot, {})
        if key not in kept:
            kept[key] = make()
        return kept[key]

    def _served(self, slot: str, value: object) -> None:
        """
        Called where *slot* is filled with *value*, built, updated or taken from the tree, apart
        from the computation that asked, as a build is (`_building`). Nothing happens here; the test
        suite checks every read of what a cache served against the tree version it describes, and
        learns that version here.
        """

    @contextmanager
    def pinned(self: _C) -> Generator[_C, None, None]:
        """
        Hold the models for the duration of the block: each is still built on first use, and
        afterwards the memoized instance is served even as the tree changes underneath it. On exit
        the pin is released, and the models are dropped when the block changed the tree — its
        version moved past the entry value, or an invalidation was requested while the pin held —
        so no stale model outlives the block. A block that changed nothing keeps them: a model is a
        function of the tree and the run's options alone, so rebuilding it over the same tree would
        produce the same model, and a pass that consults the models but finds no site to rewrite
        would otherwise cost the next pass a full rebuild for nothing.

        This exists because a transform that both rewrites the tree and consults a model on every
        rewrite otherwise rebuilds the model per rewrite — the cost is the product of the two, and
        it dominated deobfuscation runtime. Suppression is counted so that an inner pin cannot
        release an outer one. Where the outermost pin is entered, every model the cache serves
        already reads what it reads of the tree when asked (`_hold_served`), as the block may read
        it across its edits.

        **The caller must know that its own rewrites cannot make the models it reads more
        permissive.** That is a property of the specific transform, not of pinning: a pass that
        could reveal a fact its held model predates would act on the stale, more permissive answer.
        A pass whose rewrites only ever make facts *more* restrictive is safe, because it then
        declines where it could have proceeded.

        The pin also records the tree version it was entered at, and the outermost exit raises when
        a root-reading model was first built after the tree had moved past that version. Such a model
        reads the live tree, so building it there layers it over base models the pin holds from the
        earlier tree — the one state no unpinned run builds (there, a version change drops every slot
        together). A model derived only from held bases is not such a case: built late, it reads those
        bases and yields the entry answer. A pass that trips this reads a root-reading model at a
        point its own edits ran ahead of, and fixing that pass — or `warm`-ing it at entry — is the
        response.
        """
        self._ensure_fresh()
        if not self._pins:
            if self.holding:
                self._hold_served()
            self._pin_version = tree_version(self.root)
            self._taken = dict(self._states)
        self._pins += 1
        block_raised = False
        try:
            yield self
        except BaseException:
            block_raised = True
            raise
        finally:
            self._pins -= 1
            if not self._pins:
                version = tree_version(self.root)
                changed = self._invalidation_requested or version != self._described
                offender = self._late_fill
                self._described = version
                self._pin_version = None
                self._taken = {}
                self._late_fill = None
                self._invalidation_requested = False
                if changed:
                    self._drop()
                if not block_raised and offender is not None:
                    raise RuntimeError(
                        F'the root-reading model in slot {offender!r} was built at a tree version'
                        ' past the one the pin was entered at, layering it over models the pin held'
                        ' from an earlier tree'
                    )

    def _ensure_fresh(self) -> None:
        if self._holds():
            return
        version = tree_version(self.root)
        if version != self._described:
            self._described = version
            self._drop()

    def _root_slots(self) -> tuple[str, ...]:
        return self._SLOTS if self._ROOT_SLOTS is None else self._ROOT_SLOTS

    def _warm_slots(self) -> tuple[str, ...]:
        return self._root_slots() if self._WARM_SLOTS is None else self._WARM_SLOTS

    def warm(self, *also: str) -> None:
        """
        Build the tree-reading models a pinned block reads, at the current tree version. A block
        that both edits the tree and reads models calls this at its entry, so no such model is first
        built after an edit has moved the tree — the one state the pin's exit refuses. A model
        derived only from held bases needs no warming: built late, it reads those bases and yields
        the entry answer. The set is the cache's `_WARM_SLOTS`, declared once beside the model
        definitions, so a call site cannot drift from the models it must hold the way a hand-copied
        pre-build list did. A tree reader most pinned passes do not read is left out of it and out
        of this build; the one pass that reads it names its slot in *also*, and the guard still
        refuses it if some other pass reads it late, so leaving it out of the warm set cannot go
        silently wrong.

        This holds for models that read the tree at build, and for a model that reads it at query
        time where the cache reads the tree for it when its slot is held (`hold`). For any other
        model that reads the tree lazily, a pass that queries it across its edits owns that
        consistency itself.
        """
        self.hold(*self._warm_slots(), *also)

    def hold(self, *slots: str) -> None:
        """
        Build the models in *slots* at the current tree version, for a block that reads them across
        its edits; `warm` and `renew` hold the models they name through here. A model built here
        reads the tree as it stands, and one that reads it only when asked is held whole where the
        cache reads the tree for it here (`_read_whole`).
        """
        for slot in slots:
            self._hold(slot)

    def _hold(self, slot: str) -> None:
        """
        Hold the model in *slot* for `hold`: build it, and have it read what it reads of the tree
        when asked (`_read_whole`).
        """
        getattr(self, slot[1:])
        self._read_whole(slot)

    def _read_whole(self, slot: str) -> None:
        """
        Have the model served in *slot* read now what it otherwise reads of the tree when asked. The
        models of a cache that does not override this read the tree at build alone.
        """

    def _hold_served(self) -> None:
        """
        Where the outermost pin is entered, have every model this cache serves read what it reads of
        the tree when asked (`_read_whole`), before the block can edit the tree. Nothing is built
        here: a model the cache serves describes the tree already. It runs before the pin takes what
        the cache serves, so that a read that raises leaves no pin behind.
        """
        for slot in self._SLOTS:
            if getattr(self, slot) is not None:
                self._read_whole(slot)

    def renew(self, *slots: str) -> None:
        """
        Inside the outermost pin, hold the models in *slots* of the current tree, by default the
        warm set, as leaving the pin and entering it again would: where the block changed the tree
        since the pin was entered or last renewed, every held model is dropped first. A pass inside
        a walk it cannot leave calls this after an edit that may have made a held answer more
        permissive than a rebuilt one, naming the models it reads. The pin's entry version moves
        here, so a model the pass did not name and first reads after a later edit is still refused
        on exit, and so is a late build noted before the renewal.

        Outside a pin nothing is held and nothing happens. Under a nested pin it raises: the outer
        holder reads the models it would replace.
        """
        if not self._pins:
            return
        if self._pins > 1:
            raise RuntimeError('a nested pin cannot renew the models an outer pin holds')
        version = tree_version(self.root)
        self._pin_version = version
        if self._invalidation_requested or version != self._described:
            self._clear_slots()
            self._described = version
            self._invalidation_requested = False
        self.hold(*(slots or self._warm_slots()))

    def _lazy(self, slot: str, build: Callable[[], _T]) -> _T:
        """
        The value memoized in *slot*, built through *build* on first access after construction or
        an invalidation. Every model property routes through here, or through `_derived`, so
        freshness is checked and the slot is filled by the one accessor primitive rather than a
        hand-copied check-build-store per model. The first root-reading slot built while a pin
        holds the cache and the tree has already moved past the pin's entry is noted, for the
        refusal `pinned` performs on the outermost exit.
        """
        return self._fill(slot, build)

    def _derived(self, slot: str, build: Callable[[], object]) -> Any:
        """
        The model memoized in the kept *slot* that names a base (`KeptSlot`): composed by the
        slot's serve step from the state the tree keeps for it, or from the state *build* makes
        where the tree keeps none, as `_lazy` fills any other slot.
        """
        return self._fill(slot, build)

    def _fill(self, slot: str, build: Callable[[], Any]) -> Any:
        self._ensure_fresh()
        value = getattr(self, slot)
        if value is None:
            kept = self._KEPT.get(slot)
            with self._building():
                value = build() if kept is None else kept.serve(self._kept_state(slot, kept, build), self)
            if (
                self._holds()
                and self._late_fill is None
                and tree_version(self.root) != self._described
                and slot in self._root_slots()
            ):
                self._late_fill = slot
            setattr(self, slot, value)
            with self._building():
                self._served(slot, value)
        return value

    def _building(self) -> AbstractContextManager[object]:
        """
        Entered around every build, update and serve of a model. A model is built for the tree, not
        for whoever asked for it first: a language whose computations note what they read builds
        it apart from them here. The base enters nothing.
        """
        return nullcontext()

    def _kept_state(self, slot: str, kept: KeptSlot, build: Callable[[], object]) -> object:
        """
        The state of the current tree for the kept *slot*: the one the tree keeps, updated from the
        edits since it was built where there were any, or one built from scratch where the tree
        keeps none or keeps one bound to other bases than this cache serves (`KeptSlot`). Kept
        again with the epoch it describes, the caches serving it and its bases.
        Inside a pin that holds nothing, read while the tree stands past the version of the pin, it
        is built from scratch and not kept: a model the block took at its version keeps its
        answers. So is a state derived from base models whose build reads the tree (`_ROOT_SLOTS`),
        inside any pin the tree has moved past: it would read the tree as it stands over bases the
        pin holds from an earlier one, and the next read after the pin updates the kept state from
        where it stood.

        A state the pin of another live cache took (`_took`) is not updated while that pin lasts.
        Where pins hold their models, reading it is refused (`ForeignPin`); where they hold
        nothing, a read past the edits since it was kept is answered by a state built from
        scratch, which nobody keeps. A state derived from base models is read, inside a pin that
        holds its models while the tree stands past the version of the pin, over the bases the pin
        holds, and is kept as of that version: the first read after the pin updates it again.
        """
        if (
            self._pins
            and tree_version(self.root) != self._pin_version
            and (not self.holding or kept.bases is not None and slot in self._root_slots())
        ):
            return build()
        store = kept_results(self.root)
        key = self._kept_key(kept)
        epoch = mutation_epoch()
        bases = () if kept.bases is None else kept.bases(self)
        pinned = self._pin_version
        if bases and self._pins and pinned is not None and tree_version(self.root) != pinned:
            epoch = pinned
        held: _KeptEntry | None = store.get(key)
        if held is not None:
            moved = tree_version(self.root) > held.epoch
            if any(server is not self and server._took(slot, held.state) for server in held.servers):
                if self.holding:
                    raise ForeignPin(F'the kept model in slot {slot!r} is held by the pin of another cache')
                if moved:
                    return build()
            if not held.stands_over(bases):
                held = None
        if held is None:
            state = build()
            servers: weakref.WeakSet[ModelCacheBase] = weakref.WeakSet()
        else:
            state, since, servers, _ = held
            if tree_version(self.root) > since:
                try:
                    state = kept.update(state, ChangeSet(self.root, since, self))
                except BaseException:
                    del store[key]
                    raise
                if self.check_reuse and not kept.agree(state, build()):
                    del store[key]
                    raise KeptResultDisagrees(
                        F'the kept model in slot {slot!r} differs from one built from scratch'
                    )
        servers.add(self)
        store[key] = _KeptEntry(state, epoch, servers, bases)
        self._states[slot] = state
        if self._pins:
            self._taken[slot] = state
        return state

    def _took(self, slot: str, state: object) -> bool:
        """
        Whether the pin of this cache took *state*, the kept state of *slot*, so that the block it
        holds reads it until the pin ends: at the outermost entry, or when the cache served it
        inside the pin.
        """
        return self._taken.get(slot) is state

    @classmethod
    def for_transformer(cls: type[_C], transformer: Transformer, root: Node) -> _C:
        """
        The pipeline's shared cache for *root* when one of this exact class is attached to
        *transformer* and built over that same root, otherwise a fresh cache — stashed back onto
        *transformer* so later lookups within its single-pass lifetime reuse it instead of
        rebuilding the models per call. A transform still runs standalone (in tests, or outside the
        pipeline); freshness stays governed by the tree version, and a standalone mutation
        invalidates the stashed cache exactly as it would the shared one.

        *root* is normalized to the tree it belongs to — by the constructor, so the two entry points
        cannot disagree — and a transform that visits a nested body therefore means the same cache
        as one that visits the script. Skipping that leaves a whole-script model derived from a
        subtree: a leak sitting outside it becomes invisible and the world reads closed, which is
        the one direction that deletes code.

        A fresh cache takes the options the transformer is holding, which is the run's own
        configuration wherever the pipeline set it. Defaulting them here instead would let one
        transform in a run read a model built under a configuration the run never asked for, and
        stash that cache back for every transform after it.
        """
        root = tree_root(root)
        cache = transformer.models
        if isinstance(cache, cls) and cache.root is root:
            return cache
        cache = cls(root, transformer.options)
        transformer.models = cache
        return cache
