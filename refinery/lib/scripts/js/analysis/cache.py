"""
A per-run cache of the JavaScript analysis models. The deobfuscation pipeline builds one cache over
the script being transformed and shares it across every transform in a run, rebuilding the models
only after that script's tree changes — whether a transform announces the change through
`refinery.lib.scripts.Transformer.changed` or an in-pass mutation advances the script's
`refinery.lib.scripts.tree_version` counter — instead of each transform rebuilding from scratch on
every pass. The version tracking, invalidation, and transformer-reuse mechanism live in
`refinery.lib.scripts.modelcache.ModelCacheBase`; this module only declares the JavaScript model
slots and their `build_*` wiring.
"""
from __future__ import annotations

from contextlib import AbstractContextManager, contextmanager
from typing import AbstractSet, Any, Callable, Generator, Hashable, TypeVar

from refinery.lib.scripts import Node, Transformer, kept_results, tree_version, undoing
from refinery.lib.scripts.analysis.cycles import CycleModel
from refinery.lib.scripts.js.analysis.assembly import (
    ModelAssembler,
    semantic_models_agree,
    update_semantic_model,
)
from refinery.lib.scripts.js.analysis.assignment import (
    DefiniteAssignmentModel,
    build_definite_assignment,
)
from refinery.lib.scripts.js.analysis.cfg import (
    JsControlFlowModel,
    build_control_flow_model,
    control_flow_models_agree,
    report_of,
    update_control_flow_model,
)
from refinery.lib.scripts.js.analysis.changes import (
    At,
    EffectChange,
    FlowChange,
    ModelChange,
    Nowhere,
    Position,
    RecordChange,
    ReportChain,
    RunFact,
    ScanChange,
    Standing,
    TamperingChange,
)
from refinery.lib.scripts.js.analysis.conversions import ConversionSettlement
from refinery.lib.scripts.js.analysis.dominance import DominanceModel, build_dominance
from refinery.lib.scripts.js.analysis.effects import AnchoredTrust, EffectModel
from refinery.lib.scripts.js.analysis.environment import FileKind
from refinery.lib.scripts.js.analysis.intrinsics import (
    IntrinsicWrites,
    UnfollowedWriteRefusals,
    WriteSpeculation,
)
from refinery.lib.scripts.js.analysis.judgments import RunRecords
from refinery.lib.scripts.js.analysis.liveness import (
    LivenessModel,
    LivenessState,
    build_liveness_state,
    liveness_states_agree,
    update_liveness,
)
from refinery.lib.scripts.js.analysis.model import ModelOptions, SemanticModel
from refinery.lib.scripts.js.analysis.reaching import ReachingModel, build_reaching
from refinery.lib.scripts.js.analysis.reads import NotedAnswers, ReadNotes, apart, share
from refinery.lib.scripts.js.analysis.records import (
    BindingRecords,
    RecordState,
    build_records,
    records_agree,
    update_records,
)
from refinery.lib.scripts.js.analysis.summaries import (
    KeptEffects,
    build_kept_effects,
    kept_effects_agree,
    record_assumed_keys,
    update_kept_effects,
)
from refinery.lib.scripts.js.analysis.tampering import (
    TamperingModel,
    TamperingState,
    build_tampering_state,
    tampering_states_agree,
    update_tampering,
)
from refinery.lib.scripts.js.analysis.writescan import (
    ScanState,
    build_scan,
    scans_agree,
    served_scan,
    update_scan,
)
from refinery.lib.scripts.js.keys import NO_KNOWN_KEYS, KeyReveals
from refinery.lib.scripts.js.model import JsCallExpression, JsIdentifier, JsNewExpression, JsScript
from refinery.lib.scripts.js.options import (
    DeobfuscationOptions,
    eval_is_trusted,
    exports_are_read_outside,
    file_kind,
    host_environment,
)
from refinery.lib.scripts.modelcache import Input, KeptSlot, ModelCacheBase

_T = TypeVar('_T')


def _over_the_semantic_model(cache: ModelCache) -> tuple[object, ...]:
    return (cache._semantic_model(),)


def _served_records(state: RecordState, cache: ModelCache) -> BindingRecords:
    return BindingRecords(state)


def _served_record_state(cache: ModelCache) -> RecordState:
    return cache.binding_records._state


def _over_the_records(cache: ModelCache) -> tuple[object, ...]:
    return (_served_record_state(cache),)


def _over_the_records_and_the_graphs(cache: ModelCache) -> tuple[object, ...]:
    return (_served_record_state(cache), cache.control_flow.locator)


def _served_writes(state: ScanState, cache: ModelCache) -> IntrinsicWrites:
    writes = served_scan(state, cache.binding_records)
    speculation = cache._speculation
    return writes if speculation is None else speculation.observe(writes)


def _served_scan_state(cache: ModelCache) -> ScanState:
    state = cache._held_intrinsic_writes().state
    if state is None:
        raise RuntimeError('the write scan a cache serves carries no state')
    return state


def _over_the_scan(cache: ModelCache) -> tuple[object, ...]:
    return (_served_scan_state(cache),)


def _served_effects(kept: KeptEffects, cache: ModelCache) -> EffectModel:
    record_assumed_keys(kept)
    return EffectModel(cache.model, cache.dominance, cache.intrinsic_writes, cache.records, kept.state)


def _served_liveness(state: LivenessState, cache: ModelCache) -> LivenessModel:
    liveness = LivenessModel(
        cache.model,
        cache.control_flow,
        cache.binding_records,
        cache.described,
        state,
    )
    if cache._holds():
        liveness.solve_every_graph()
    return liveness


def _over_the_records_the_graphs_and_the_scan(cache: ModelCache) -> tuple[object, ...]:
    return (_served_record_state(cache), cache.control_flow.locator, _served_scan_state(cache))


def _served_tampering(state: TamperingState, cache: ModelCache) -> TamperingModel:
    return TamperingModel(
        cache.model,
        cache.effects,
        cache.dominance,
        cache.cycles,
        cache.described,
        state,
    )


_BESIDE_THE_MODEL: frozenset[type[ReportChain]] = frozenset({RecordChange, ScanChange, EffectChange, TamperingChange})
"""
The records of the bindings of the semantic model, and the states kept across edits that read
them.
"""


def _position(kept: tuple[Any, bool] | None, report: Callable[[Any], ReportChain]) -> Position:
    """
    Where a reader stands in the reports of a state the tree keeps, given as
    `ModelCache._kept_as_it_stands` gives it, whose report *report* reads off the state.
    """
    if kept is None:
        return Nowhere.NOTHING_TO_STAND_AT
    state, current = kept
    return At(report(state), current)


class ModelCache(ModelCacheBase):
    """
    Lazily builds and memoizes the `refinery.lib.scripts.js.analysis.model.SemanticModel`, the
    `refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites` scan the effect and dominance
    models both read, the `refinery.lib.scripts.js.analysis.effects.EffectModel`, the
    `refinery.lib.scripts.js.analysis.cfg.JsControlFlowModel` shared by the
    `refinery.lib.scripts.js.analysis.liveness.LivenessModel` and
    `refinery.lib.scripts.js.analysis.dominance.DominanceModel`, the
    `refinery.lib.scripts.js.analysis.reaching.ReachingModel` layered on them, and the
    `refinery.lib.scripts.js.analysis.assignment.DefiniteAssignmentModel`, for one root script.
    What the file is (`refinery.lib.scripts.js.options.file_kind`) is decided once, on the tree the
    cache is created over, and every semantic model it builds holds that answer: an edit that
    removes the declaration which made a file an ES module does not make it something else.
    The memoized models are dropped whenever this root's AST-mutation counter advances past the
    value they were built at, so a transform that reads the cache after an earlier mutation in the
    same pass — even one not yet announced through `refinery.lib.scripts.Transformer.changed` —
    observes models consistent with the current tree. The derived models are always built on the
    current semantic model, so dropping them together keeps them consistent.

    A transform may hold the models for the length of one pass through `pinned`, which suppresses both
    drops until the pass ends. The obligation is the one
    `refinery.lib.scripts.modelcache.ModelCacheBase.pinned` states: the transform's own rewrites must
    never make the models it reads more permissive. A rewrite that only restricts what the models would
    answer makes the held answer the stricter one, so the pass declines where it could have proceeded;
    one that could reveal a fact the held models predate would act on the stale, more permissive answer
    and must not read them pinned. The `--no-pin` differential (`test/conftest.py`) is the mechanical
    check: the whole suite must pass identically with every pin neutralized.

    The cache hands the records of the run it serves (`records`) to every effect model it builds:
    *settlement*, the record of the trees the run settled
    (`refinery.lib.scripts.js.analysis.conversions.ConversionSettlement`). Only
    `refinery.lib.scripts.js.deobfuscation.deobfuscate` creates one; a cache built anywhere else
    holds none, and its effect models then refuse what they would only answer on a tree a run has
    settled. It hands the run's record of folds refused because the scan does not follow every
    write, *refusals*, to them the same way
    (`refinery.lib.scripts.js.analysis.intrinsics.UnfollowedWriteRefusals`). A run that assumes
    that every write the scan does not follow writes nothing runs inside `speculating`, which hands
    every build of the scan to the record of that assumption.

    What a pass keeps beside a model (`ModelCache.beside`) is dropped with the models, and also
    where the tree the run settled changed since it was kept, and it carries the notes of what the
    passes taking it read while they held it.
    """

    _SLOTS = (
        '_model',
        '_binding_records',
        '_intrinsic_writes',
        '_control_flow',
        '_cycles',
        '_effects',
        '_liveness',
        '_dominance',
        '_reaching',
        '_assignment',
        '_tampering',
    )

    # The semantic model is read off the pieces of its units, and an edit costs the pieces of the
    # units it reached and the facts that read the whole program (`update_semantic_model`). The
    # control-flow graphs read the tree alone, and one function's graph its own run alone, so an
    # edit costs the graphs of the runs it touched (`update_control_flow_model`). The records of
    # the bindings are derived from the semantic model and follow the reports of its updates
    # (`update_records`), the write scan those of the records, and the effect model those of all
    # three (`update_kept_effects`). Liveness keeps the solve of the graph of each function until
    # the reports of the model, the records and the graphs reach what solving it read
    # (`update_liveness`). The built-ins check keeps the sites found in the code of each unit, and
    # those the value of each place where code may run reaches, until the reports of the states it
    # reads reach what finding them read (`update_tampering`).
    _KEPT = {
        '_model': KeptSlot(
            frozenset({Input.TREE, Input.OPTIONS}),
            update_semantic_model,
            semantic_models_agree,
        ),
        '_binding_records': KeptSlot(
            frozenset({Input.TREE, Input.OPTIONS}),
            update_records,
            records_agree,
            bases=_over_the_semantic_model,
            serve=_served_records,
        ),
        '_intrinsic_writes': KeptSlot(
            frozenset({Input.TREE, Input.OPTIONS}),
            update_scan,
            scans_agree,
            bases=_over_the_records,
            serve=_served_writes,
        ),
        '_control_flow': KeptSlot(
            frozenset({Input.TREE}),
            update_control_flow_model,
            control_flow_models_agree,
        ),
        '_effects': KeptSlot(
            frozenset({Input.TREE, Input.OPTIONS}),
            update_kept_effects,
            kept_effects_agree,
            bases=_over_the_scan,
            serve=_served_effects,
        ),
        '_liveness': KeptSlot(
            frozenset({Input.TREE, Input.OPTIONS}),
            update_liveness,
            liveness_states_agree,
            bases=_over_the_records_and_the_graphs,
            serve=_served_liveness,
        ),
        '_tampering': KeptSlot(
            frozenset({Input.TREE, Input.OPTIONS}),
            update_tampering,
            tampering_states_agree,
            bases=_over_the_records_the_graphs_and_the_scan,
            serve=_served_tampering,
        ),
    }

    # The slots whose build walks the live tree — the guard refuses any of these built late over a
    # moved tree: `model`/`control_flow` from `root`, `binding_records`, which reads the values of
    # every binding at build, `intrinsic_writes`/`effects`/`assignment` which re-walk `model.root`
    # at build, and `liveness`, which walks the element subtrees of a graph when it solves it: at
    # the first question about it, and for the graph of every function it holds no solve of where a
    # pin holds it (`_read_whole`).
    # `dominance` and `reaching` build purely from held base models — the former is built by
    # warming `effects` all the same, as the ordering base its summary computation reads.
    # `tampering` reads the tree for its sites when a model of it is made, which a model made after
    # the tree moved refuses; `reaching`'s call walk no warming can force, and a pass reading it
    # across its edits owns that.
    _ROOT_SLOTS = (
        '_model',
        '_binding_records',
        '_intrinsic_writes',
        '_control_flow',
        '_effects',
        '_assignment',
        '_liveness',
    )

    # The tree readers every pinned pass reads, warmed at entry: all but `liveness`, a tree reader
    # only `unused` reads, which names it to `warm`, so it stays in the guard set above yet out of
    # the warm build — warming it would solve liveness in pinned blocks that never ask.
    _WARM_SLOTS = tuple(slot for slot in _ROOT_SLOTS if slot != '_liveness')

    root: JsScript
    file_kind: FileKind
    _model: SemanticModel | None
    _binding_records: BindingRecords | None
    _intrinsic_writes: IntrinsicWrites | None
    _control_flow: JsControlFlowModel | None
    _cycles: CycleModel | None
    _effects: EffectModel | None
    _liveness: LivenessModel | None
    _dominance: DominanceModel | None
    _reaching: ReachingModel | None
    _assignment: DefiniteAssignmentModel | None
    _tampering: TamperingModel | None

    def __init__(
        self,
        root: Node,
        options: object | None = None,
        settlement: ConversionSettlement | None = None,
        refusals: UnfollowedWriteRefusals | None = None,
        keys: KeyReveals | None = None,
    ):
        self.records = RunRecords(settlement, refusals, keys)
        self._speculation: WriteSpeculation | None = None
        self._beside_settled: int | None = None
        super().__init__(root, options)
        self.file_kind = file_kind(self.options, self.root)

    @property
    def assuming(self) -> bool:
        """
        Whether the run assumes that every write the scan does not follow writes nothing: the models
        are served under a `refinery.lib.scripts.js.analysis.intrinsics.WriteSpeculation` that
        neither the scan discharged nor a build refuted. Reading it builds nothing.
        """
        speculation = self._speculation
        return speculation is not None and speculation.assuming

    def answers_yes(self, fact: RunFact) -> bool:
        """
        Whether the question about the state of the run whose answer yes is *fact*
        (`refinery.lib.scripts.js.analysis.changes.ASKED_OF_THE_RUN`) is answered yes now. Whether
        the scan follows every write is yes while the run assumes it, and is read off the scan only
        where it does not, where no build of the scan refutes anything.
        """
        if fact is RunFact.FOLLOWED:
            return self.assuming or self.intrinsic_writes.followable
        if fact is RunFact.BOUNDED:
            return self.assuming or not self.intrinsic_writes.ownerless_unbounded
        settlement = self.records.settlement
        return settlement is not None and settlement.settled(tree_version(self.root))

    def beside(self, slot: str, key: Hashable, make: Callable[[], _T]) -> _T:
        """
        The value a pass keeps beside the model in *slot* under *key*, made by *make* where none is
        kept, as `refinery.lib.scripts.modelcache.ModelCacheBase.beside` keeps it. The values are
        also dropped where the tree the run settled changed since they were kept
        (`refinery.lib.scripts.js.analysis.conversions.ConversionSettlement`): a pass may answer
        otherwise on a settled tree. A value is kept with notes that every computation taking it
        takes, and that take the notes of every one of them
        (`refinery.lib.scripts.js.analysis.reads.share`), so that what a pass asks about the run
        while it makes or fills a kept value is asked by every pass that takes the value.
        """
        self._forget_beside_past_the_settled_tree()
        value, notes = super().beside(slot, key, lambda: (make(), ReadNotes()))
        share(notes)
        return value

    def answers_beside(self, slot: str, key: Hashable) -> NotedAnswers:
        """
        The answers a pass keeps beside the model in *slot* under *key*, each with the notes of what
        computing it read (`refinery.lib.scripts.js.analysis.reads.NotedAnswers`): a computation
        that takes one answer takes its notes and nothing of what the computations taking another
        answer read. They are dropped as the values of `ModelCache.beside` are.
        """
        self._forget_beside_past_the_settled_tree()
        return super().beside(slot, (NotedAnswers, key), NotedAnswers)

    def _forget_beside_past_the_settled_tree(self) -> None:
        settlement = self.records.settlement
        settled = None if settlement is None else settlement.version
        if settled != self._beside_settled:
            self._beside = {}
            self._beside_settled = settled

    def forget_beside(self) -> None:
        """
        Drop every value a pass keeps beside a model (`ModelCache.beside`,
        `ModelCache.answers_beside`).
        """
        self._beside = {}

    @contextmanager
    def trial(self) -> Generator[None, None, None]:
        """
        Make the block a run whose result is not kept: every edit the block makes is undone when it
        ends (`refinery.lib.scripts.undoing`), and what the run was told and assumes is put back as
        it was, the tree it settled and the tree it waits on, whether it refused a fold because the
        scan does not follow every write, the keys it revealed, and the state of the write
        speculation. The undo moves the version of the tree, and the tree the run settled or waits
        on before the block, which stands again, is settled or waited on at the version it stands at
        afterwards. The values passes keep beside a model are dropped before and after the block,
        which finds none and leaves none, and so are the models the block was served, which were
        served under what the block assumed: the write speculation observes the scan again at its
        next build. The keys are looked at first (`look_at_the_assumed_keys`), so that a key the
        edits before the block revealed is told the run before what the block reveals is put back.
        """
        settlement = self.records.settlement
        refusals = self.records.refusals
        keys = self.records.keys
        if keys is not None:
            self.look_at_the_assumed_keys()
        speculation = self._speculation
        start = tree_version(self.root)
        settled = None if settlement is None else (settlement.version, settlement.waiting)
        refused = None if refusals is None else refusals.refused
        revealed = None if keys is None else keys.saved()
        speculated = None if speculation is None else speculation.saved()
        self.forget_beside()
        try:
            with undoing():
                yield
        finally:
            self.forget_beside()
            now = tree_version(self.root)
            if settlement is not None and settled is not None:
                version, waiting = settled
                settlement.version = now if version == start else version
                settlement.waiting = now if waiting == start else waiting
            if refusals is not None and refused is not None:
                refusals.refused = refused
            if keys is not None and revealed is not None:
                keys.restore(revealed)
            if speculation is not None and speculated is not None:
                speculation.restore(speculated)
            self._drop()

    def _building(self) -> AbstractContextManager[ReadNotes]:
        return apart()

    @property
    def model_options(self) -> ModelOptions:
        """
        The options the semantic model is built under: the host, whether code given as data is
        trusted, what the file is, whether its exports are read outside, the names of the functions
        a host calls by name, and the keys earlier rounds of the call revealed. A cache under other
        ones is served another kept model.
        """
        options = self.options
        keys = self.records.keys
        return ModelOptions(
            host_environment(options),
            eval_is_trusted(options),
            self.file_kind,
            exports_are_read_outside(options),
            options.entrypoints if isinstance(options, DeobfuscationOptions) else (),
            NO_KNOWN_KEYS if keys is None else keys.known,
        )

    @contextmanager
    def speculating(self) -> Generator[WriteSpeculation, None, None]:
        """
        Serve the block's models under a new
        `refinery.lib.scripts.js.analysis.intrinsics.WriteSpeculation`, which every build of the
        write scan in the block passes through. While it assumes, every build of the semantic model
        also builds the scan, so a tree is checked before a pass acts on what the model says of it,
        and so is the tree the block leaves. The models held before the block were built without the
        speculation and are dropped on entry; on exit, those built while it assumed are dropped as
        well, since they read a scan presented as following writes it does not follow.
        """
        speculation = self._speculation = WriteSpeculation()
        self._drop(Input.SPECULATION)
        try:
            yield speculation
            self._held_intrinsic_writes()
        finally:
            self._speculation = None
            if not speculation.discharged:
                self._drop(Input.SPECULATION)

    @property
    def model(self) -> SemanticModel:
        model = self._semantic_model()
        speculation = self._speculation
        if speculation is not None and speculation.assuming:
            self._held_intrinsic_writes()
        return model

    @property
    def model_without_the_scan(self) -> SemanticModel:
        """
        The semantic model `model` serves, without the build of the write scan `model` makes beside
        it while the run assumes (`speculating`), which may refute the assumption: what a reader of
        the units of the program and of the reports of the model asks for, which asks the model
        nothing that reads the scan.
        """
        return self._semantic_model()

    def _semantic_model(self) -> SemanticModel:
        """
        The semantic model, built or brought up to the tree as it stands; every key it revealed
        meanwhile (`refinery.lib.scripts.js.keys.KeyAssumptions.drained`) is told the run this cache
        serves, and dropped outside one, and it keeps the names declared where an argument was read
        as no text with the run (`refinery.lib.scripts.js.keys.KeyAssumptions.share`).
        """
        model = self._lazy('_model', lambda: ModelAssembler(self.root, self.model_options).build())
        self._take_reveals(model)
        return model

    def look_at_the_assumed_keys(self) -> None:
        """
        Bring the semantic model up to the tree as it stands and look once more at every key its
        answers assumed away under which code may be built or run, at every argument of a call
        running code they read as no text, which the model now lists the texts of, and at every
        callee they read as no function running a string of code, which the model now lists what it
        may be of (`refinery.lib.scripts.js.keys.KeyAssumptions.sweep`,
        `refinery.lib.scripts.js.analysis.model.SemanticModel.texts_an_argument_may_give`,
        `refinery.lib.scripts.js.analysis.model.SemanticModel.timers_a_callee_may_be`), telling the
        run what that reveals.
        """
        model = self._semantic_model()
        model.assumed_keys.sweep(self.root, model.texts_an_argument_may_give, model.timers_a_callee_may_be)
        self._take_reveals(model)

    def _take_reveals(self, model: SemanticModel) -> None:
        assumed = model.assumed_keys
        revealed = assumed.drained()
        if (keys := self.records.keys) is None:
            return
        assumed.share(keys.declared)
        if revealed:
            keys.take(revealed)

    @property
    def binding_records(self) -> BindingRecords:
        """
        The `refinery.lib.scripts.js.analysis.records.BindingRecords` of the semantic model: what
        no reader can take from a binding itself, kept across edits.
        """
        return self._derived('_binding_records', lambda: build_records(self._semantic_model()))

    @property
    def intrinsic_writes(self) -> IntrinsicWrites:
        return self._held_intrinsic_writes()

    def _held_intrinsic_writes(self) -> IntrinsicWrites:
        return self._derived('_intrinsic_writes', lambda: build_scan(self.binding_records._state))

    def standing(
        self,
        reads: AbstractSet[type[ReportChain]],
        asked: AbstractSet[type[ReportChain]],
    ) -> Standing:
        """
        Where a reader of the states *reads* stands as the tree now stands
        (`refinery.lib.scripts.js.analysis.changes.Standing`), each named by the type of its
        reports, for a reader whose notes name something of the states *asked*. The semantic model
        and the records of its bindings are brought up to date, and the control-flow model where
        the reader asks it. The write scan is brought up to date where the reader asks it, the
        effect model or the sites of the built-ins check, and the effect model where the reader asks
        it or the sites, but none of these while the run assumes (`assuming`): a build of the scan
        may end the assumption. The reader stands at the report of the state the tree keeps, which
        is the report of an earlier version where nothing brought the state up to date, and has
        nothing to stand at where the tree keeps no state, keeps one bound to another base, or keeps
        one the pin of another cache took. In the sites of the built-ins check, a reader that asks
        them stands at the report of the model this cache serves, which found the sites when it was
        made (`refinery.lib.scripts.js.analysis.tampering.TamperingModel.change`); any other stands
        where the sites were last found (`_sites_as_last_found`).
        """
        positions: dict[type[ReportChain], Position] = {}
        if ModelChange in reads:
            positions[ModelChange] = At(self._semantic_model().change)
        if FlowChange in reads:
            if FlowChange in asked:
                self.control_flow
            flow = self._kept_as_it_stands('_control_flow', ())
            positions[FlowChange] = _position(flow, report_of)
        if not reads & _BESIDE_THE_MODEL:
            return Standing(reads, positions)
        records = self.binding_records
        if RecordChange in reads:
            positions[RecordChange] = At(records.change)
        asking = frozenset() if self.assuming else reads & asked
        sites = self.tampering.change if TamperingChange in asking else None
        if EffectChange in asking:
            self.effects
        elif ScanChange in asking:
            self._held_intrinsic_writes()
        scan = self._kept_as_it_stands('_intrinsic_writes', (records._state,))
        if ScanChange in reads:
            positions[ScanChange] = _position(scan, lambda state: state.change)
        if EffectChange in reads:
            effects = None if scan is None else self._kept_as_it_stands('_effects', (scan[0],))
            positions[EffectChange] = _position(effects, lambda kept: kept.state.change)
        if TamperingChange in reads:
            positions[TamperingChange] = self._sites_as_last_found() if sites is None else At(sites)
        return Standing(reads, positions)

    def _sites_as_last_found(self) -> Position:
        """
        Where a reader stands in the sites of the built-ins check without asking them, or where the
        model this cache serves was made after the tree moved past the version its models describe:
        at the report of the last finding of the sites the tree keeps, which is no report of the
        tree as it stands, since an update links its report at the next finding of the sites
        (`refinery.lib.scripts.js.analysis.tampering.TamperingState.report`); a reader standing
        there learns at a later standing what every update since then changed. Nowhere while the run
        assumes, whose answers the reports of the sites do not follow, or where the tree keeps none.
        """
        if self.assuming:
            return Nowhere.NOTHING_TO_STAND_AT
        held = kept_results(self.root).get(self._kept_key(self._KEPT['_tampering']))
        if held is None:
            return Nowhere.NOTHING_TO_STAND_AT
        return At(held.state.change, current=False)

    def _kept_as_it_stands(self, slot: str, bases: tuple[object, ...]) -> tuple[Any, bool] | None:
        """
        The state the tree keeps for the kept *slot*, updated for no edit and built by no one, and
        whether it is the state of the tree as it stands; `None` where the tree keeps none, keeps
        one bound to other bases than *bases*, or keeps one the pin of another cache took.
        """
        held = kept_results(self.root).get(self._kept_key(self._KEPT[slot]))
        if held is None or not held.stands_over(bases):
            return None
        if any(server is not self and server._took(slot, held.state) for server in held.servers):
            return None
        return held.state, tree_version(self.root) <= held.epoch

    @property
    def effects(self) -> EffectModel:
        return self._derived('_effects', lambda: build_kept_effects(
            _served_scan_state(self),
            self.intrinsic_writes,
            self.dominance,
        ))

    @property
    def control_flow(self) -> JsControlFlowModel:
        return self._lazy('_control_flow', lambda: build_control_flow_model(self.root))

    @property
    def cycles(self) -> CycleModel:
        """
        The `refinery.lib.scripts.analysis.cycles.CycleModel` over the graphs of `control_flow`:
        which points of the script control can reach more than once.
        """
        return self._lazy('_cycles', lambda: CycleModel(self.control_flow))

    @property
    def liveness(self) -> LivenessModel:
        """
        The `refinery.lib.scripts.js.analysis.liveness.LivenessModel` for this root, for the version
        of the tree the models it reads describe, over the solves kept across edits
        (`refinery.lib.scripts.js.analysis.liveness.update_liveness`). Served while a pin holds the
        models, it solves the graph of every function it holds no solve of (`_read_whole`).
        """
        return self._derived('_liveness', lambda: build_liveness_state(self))

    @property
    def dominance(self) -> DominanceModel:
        """
        The `refinery.lib.scripts.js.analysis.dominance.DominanceModel` for this root.
        """
        return self._lazy('_dominance', lambda: build_dominance(
            self.model,
            self.control_flow,
            intrinsic_writes=self.intrinsic_writes,
        ))

    @property
    def reaching(self) -> ReachingModel:
        return self._lazy('_reaching', lambda: build_reaching(self.dominance, self.effects))

    @property
    def assignment(self) -> DefiniteAssignmentModel:
        """
        The `refinery.lib.scripts.js.analysis.assignment.DefiniteAssignmentModel` for this root.
        It is the one establishment answer for implicit-global reads: every consumer in a run reads
        this slot, so no tree is ever judged under two establishment answers at once.
        """
        return self._lazy('_assignment', lambda: build_definite_assignment(
            self.model,
            self.control_flow,
        ))

    @property
    def tampering(self) -> TamperingModel:
        """
        The `refinery.lib.scripts.js.analysis.tampering.TamperingModel` for this root — the model
        every anchored trust question in a run shares, so no call is ever judged under two
        tampering verdicts at once.
        """
        return self._derived('_tampering', lambda: build_tampering_state(self))

    def _read_whole(self, slot: str) -> None:
        """
        Liveness solves the graph of every function it holds no solve of
        (`refinery.lib.scripts.js.analysis.liveness.LivenessModel.solve_every_graph`), which it
        otherwise solves at the first question about it, apart from the computation that holds it,
        as a model is built: what a block holding it reads is what it asks. The built-ins check
        finds its sites when it is made.
        """
        if slot == '_liveness' and (liveness := self._liveness) is not None:
            with self._building():
                liveness.solve_every_graph()

    def builtins_intact_at(self, anchor: Node) -> bool:
        """
        Whether every built-in is still what the language says at the moment *anchor* is evaluated:
        no program-wide refusal, every tampering site guaranteed to run after the anchor, and the
        anchor executing at most once — the conjunction
        `refinery.lib.scripts.js.analysis.tampering.TamperingModel.builtins_intact_at` states in
        full. The one composition point every anchored consumer shares; a consumer that does not
        ask keeps the program-wide refusal the no-anchor arms answer.
        """
        return self.tampering.builtins_intact_at(anchor)

    def trust_at(self, anchor: Node) -> AnchoredTrust:
        """
        The trust questions of a fold at *anchor*:
        `refinery.lib.scripts.js.analysis.tampering.TamperingModel.trust_at` on the run's tampering
        model, the one place the oracle and the per-name arms are composed.
        """
        return self.tampering.trust_at(anchor)

    def call_established(self, call: JsCallExpression | JsNewExpression) -> bool:
        """
        Whether *call* may be cleared by the purity oracle at all: its callee is a trusted
        intrinsic, or a local function whose definition reaches the call, so a call textually before
        a not-yet-established function keeps its runtime throw. The callee's summary may also defer
        outer `let`/`const`/`class` bindings its body reads (`EffectSummary.dead_zone_reads`); the
        call keeps its throw unless each such binding's declaration is guaranteed to have run first,
        judged by the same dominance model. This is the one composition of the effect and dominance
        models every consumer shares, so no pass can pair a purity verdict with a weaker
        establishment reading than another.
        """
        return self.effects.call_clearable(
            call,
            lambda name: self.dominance.binding_established_before(name, call),
            lambda binding: self.dominance.past_dead_zone(binding, call),
            lambda: self.trust_at(call),
        )

    def read_established(self, node: JsIdentifier) -> bool:
        """
        Whether reading *node* cannot be the evaluation that raises a `ReferenceError`: the one
        composition of the establishment and dominance models every discarding context shares, so no
        pass drops a read another would keep. True when a creating write has certainly completed
        (`refinery.lib.scripts.js.analysis.assignment.DefiniteAssignmentModel`, the implicit-global
        case), or when *node* reads a `let`/`const`/`class` binding whose declaration is guaranteed
        to have run first, ending its temporal dead zone
        (`refinery.lib.scripts.js.analysis.dominance.DominanceModel.runs_before` over the binding's
        declarations). A lexical read the ordering cannot vouch for — one that may run in the dead
        zone, or one whose binding carries no declaration site to order against — is not
        established, so the sweep keeps the store and the throw with it. This generalizes the
        write-only proof the consumers threaded before: every context that dropped a read the moment
        a creating write reached it now keeps a lexical read the same context would move out of its
        dead zone.
        """
        binding = self.model.resolve(node)
        if self.assignment.definitely_assigned_at(binding, node):
            return True
        if binding is None or not binding.is_lexical:
            return False
        return self.dominance.past_dead_zone(binding, node)


def model_cache(transformer: Transformer, root: JsScript) -> ModelCache:
    """
    The pipeline's shared `ModelCache` for *root* when one is attached to *transformer* and built
    over that same root, otherwise a fresh cache stashed back onto *transformer* for reuse within
    its single-pass lifetime. See `refinery.lib.scripts.modelcache.ModelCacheBase.for_transformer`.
    """
    return ModelCache.for_transformer(transformer, root)
