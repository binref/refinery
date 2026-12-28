"""
JavaScript AST deobfuscation transforms.

The passes of the `normalize` group write code in one normal form, and the passes of the groups
after it are written for that form: those groups run only once `normalize` changes nothing more,
and the run goes back to it once a group that changed the tree settles. In that form, no expression
statement, `return` or `throw` evaluates a comma sequence: `a, b;`, `return a, b;` and
`throw a, b;` are written as `a;` followed by `b;`, `return b;` and `throw b;`
(`refinery.lib.scripts.js.deobfuscation.sequences`). Until its group settles, a pass may meet code
in another form that a pass of the same group wrote; it leaves alone what it does not read, and
meets that code again in the normal form.
"""
from __future__ import annotations

import functools

from typing import Any, Callable, NamedTuple

from refinery.lib.scripts import journaled, kept_results, tree_version
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.conversions import ConversionSettlement
from refinery.lib.scripts.js.analysis.environment import ASSUMED_CLOCK, ClockWindow, HostEnvironment
from refinery.lib.scripts.js.analysis.intrinsics import SpeculationRefuted, UnfollowedWriteRefusals
from refinery.lib.scripts.js.deobfuscation.antidbg import JsRemoveSelfDefending
from refinery.lib.scripts.js.deobfuscation.argwrap import JsAssignmentsAsFunctionArgs
from refinery.lib.scripts.js.deobfuscation.b91strings import (
    JsBase91AccessorDecoys,
    JsBase91StringDecoder,
)
from refinery.lib.scripts.js.deobfuscation.bodies import JsBareBodyBlocking
from refinery.lib.scripts.js.deobfuscation.cff import (
    JsControlFlowUnflattening,
    JsStateMachineUnflattening,
)
from refinery.lib.scripts.js.deobfuscation.constants import JsConstantInlining
from refinery.lib.scripts.js.deobfuscation.deadcode import JsDeadCodeElimination
from refinery.lib.scripts.js.deobfuscation.debugtrap import JsRemoveDebuggerTrap
from refinery.lib.scripts.js.deobfuscation.dispatcher import JsDispatcherUnwrapper
from refinery.lib.scripts.js.deobfuscation.evaluator import JsFunctionEvaluator
from refinery.lib.scripts.js.deobfuscation.flatfunctions import JsFunctionUnflattening
from refinery.lib.scripts.js.deobfuscation.globalfinder import JsGlobalFinderInlining
from refinery.lib.scripts.js.deobfuscation.iifeaccessor import JsIIFEAccessorPromoter
from refinery.lib.scripts.js.deobfuscation.lzstrings import JsLZStringDecoder
from refinery.lib.scripts.js.deobfuscation.modulemap import JsModuleMapUnwrapper
from refinery.lib.scripts.js.deobfuscation.namespaces import JsNamespaceFlattening
from refinery.lib.scripts.js.deobfuscation.objectfold import JsObjectFold
from refinery.lib.scripts.js.deobfuscation.paramcopy import JsParameterCopyCoalescing
from refinery.lib.scripts.js.deobfuscation.parameters import JsRestPatternParameters
from refinery.lib.scripts.js.deobfuscation.passrecords import JsPassRecords
from refinery.lib.scripts.js.deobfuscation.protospelling import JsPrototypeSpellingNormalization
from refinery.lib.scripts.js.deobfuscation.reflection import JsReflectionInlining
from refinery.lib.scripts.js.deobfuscation.restunpack import JsRestArrayUnpacking
from refinery.lib.scripts.js.deobfuscation.scramble import JsScrambleStringDecoder
from refinery.lib.scripts.js.deobfuscation.selfchecks import JsSelfCheckFolding
from refinery.lib.scripts.js.deobfuscation.sequences import JsSequenceStatementSplitting
from refinery.lib.scripts.js.deobfuscation.simplify import JsSimplifications
from refinery.lib.scripts.js.deobfuscation.singleuse import JsSingleUseFunctionInliner
from refinery.lib.scripts.js.deobfuscation.stringarray import JsStringArrayResolver
from refinery.lib.scripts.js.deobfuscation.unpassed import JsUnpassedParameters
from refinery.lib.scripts.js.deobfuscation.unshuffle import JsArrayUnshuffle
from refinery.lib.scripts.js.deobfuscation.unused import JsUnusedCodeRemoval
from refinery.lib.scripts.js.deobfuscation.wordcodes import JsWordCodeDecoder
from refinery.lib.scripts.js.deobfuscation.wrappers import JsCallWrapperInliner
from refinery.lib.scripts.js.keys import NO_KNOWN_KEYS, KeyReveals, KnownKeys
from refinery.lib.scripts.js.model import JsScript, JsStringLiteral, JsTemplateElement
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.values import texts_as_long_as
from refinery.lib.scripts.pipeline import (
    DeobfuscationLimit,
    DeobfuscationPipeline,
    PipelineObserver,
    TransformerGroup,
)


class _TextSpelled:
    """
    The length of the text the string literals and the runs of the template literals of *ast*
    spell together, measured again wherever the tree changed since it was last measured, and never
    less than a measurement before: a fold that decodes the text of a literal asks while that
    literal still stands, and a text one pass removed counts for the folds after it.
    """

    def __init__(self, ast: JsScript):
        self.ast = ast
        self.version: object = None
        self.length = 0

    def __call__(self) -> int:
        version = tree_version(self.ast)
        if version != self.version:
            self.version = version
            self.length = max(self.length, sum(
                len(node.value)
                for node in self.ast.walk()
                if isinstance(node, (JsStringLiteral, JsTemplateElement)) and node.value is not None
            ))
        return self.length


_pipeline = DeobfuscationPipeline(
    groups=[
        TransformerGroup(
            'unpack',
            JsReflectionInlining,
        ),
        TransformerGroup(
            'decode',
            JsWordCodeDecoder,
        ),
        TransformerGroup(
            'normalize',
            JsBareBodyBlocking,
            JsPrototypeSpellingNormalization,
            JsSequenceStatementSplitting,
            JsAssignmentsAsFunctionArgs,
            JsSimplifications,
            JsDeadCodeElimination,
        ),
        TransformerGroup(
            'fold',
            JsSelfCheckFolding,
            JsNamespaceFlattening,
            JsCallWrapperInliner,
            JsDispatcherUnwrapper,
            JsModuleMapUnwrapper,
            JsFunctionUnflattening,
            JsIIFEAccessorPromoter,
            JsFunctionEvaluator,
            JsObjectFold,
            JsControlFlowUnflattening,
            JsStateMachineUnflattening,
            JsRestArrayUnpacking,
            JsParameterCopyCoalescing,
            JsRestPatternParameters,
            JsUnpassedParameters,
            JsArrayUnshuffle,
            JsConstantInlining,
            JsGlobalFinderInlining,
        ),
        TransformerGroup(
            'resolve',
            JsStringArrayResolver,
            JsBase91AccessorDecoys,
            JsBase91StringDecoder,
            JsScrambleStringDecoder,
            JsLZStringDecoder,
        ),
        TransformerGroup(
            'cleanup',
            JsRemoveSelfDefending,
            JsRemoveDebuggerTrap,
            JsUnusedCodeRemoval,
            JsSingleUseFunctionInliner,
        ),
    ],
    dependencies={
        'decode': {'unpack'},
        'normalize': {'decode'},
        'fold': {'normalize'},
        'resolve': {'fold'},
        'cleanup': {'fold'},
    },
)


def deobfuscate(
    ast: JsScript,
    max_steps: int = 5000,
    *,
    execution: ExecutionModel = ExecutionModel.script,
    entrypoints: tuple[str, ...] = (),
    environment: HostEnvironment = HostEnvironment.universal,
    trust_eval: bool = False,
    preserve_script_return: bool = False,
    loaded_by_other_files: bool = False,
    clock: ClockWindow | None = ASSUMED_CLOCK,
    observer: PipelineObserver | None = None,
) -> int:
    """
    Apply all available deobfuscators to the input. A non-zero *max_steps* bounds the total number
    of change-producing transformer passes and raises
    `refinery.lib.scripts.pipeline.DeobfuscationTimeout` once it is exceeded, so a transform that
    fails to converge fails loudly instead of hanging. The default is generous — real inputs settle
    in a few to a few dozen passes (the differential corpus peaks in the low tens) — so it never
    bounds a legitimate deobfuscation, only a runaway loop. Pass `0` to disable the bound entirely.
    *execution* selects the execution model the input is assumed to run under, *entrypoints* names
    top-level functions a host calls by name, and *environment* pins the host whose global names are
    assumed present; see `refinery.lib.scripts.js.options.DeobfuscationOptions`. *trust_eval*
    selects the trusting model, which assumes code supplied as data is inert and is deliberately
    unsound; the default is the suspecting model, so a caller that reads this function's output as
    equivalent to its input keeps that claim. *loaded_by_other_files* says that code may load the
    input and read what it exports. *clock* is the window of times a run reads from the host's
    clock. *observer* is called around every transformer, which is how a property of the tree is
    attributed to the pass that moved it; see
    `refinery.lib.scripts.js.deobfuscation.audit.StrictModeAudit`.

    A conversion of a function that is handed on, with no evidence that the program installs a
    conversion on it, is folded only on a tree the run has settled: a key a later pass decodes may
    yet spell such an install. The run keeps a record of the tree it last refused such a
    conversion on (`refinery.lib.scripts.js.analysis.conversions.ConversionSettlement`). When the
    pipeline reaches its fixpoint on that tree, every pass that decodes has run to its end, so the
    record settles the tree and the pipeline runs again over the same models, with the step budget
    carried over. A change in that run leaves the settled tree behind, since a fold may let a pass
    decode more, so the pipeline runs again as long as a run that changed the tree ends on one it
    refused a conversion on.

    A run that ends on a tree whose write scan does not follow every write
    (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.followable`) has refused every
    fold that reads a built-in's chain, among them the folds that would read the hand-off away.
    Where it refused one on any of its trees
    (`refinery.lib.scripts.js.analysis.intrinsics.UnfollowedWriteRefusals`), the pipeline then runs
    to settlement again on that tree, over the same models, assuming that every write the scan does
    not follow writes nothing, and keeps the result only where the assumption was discharged
    (`refinery.lib.scripts.js.analysis.intrinsics.WriteSpeculation`); everywhere else the tree is
    restored. No tree is settled for that run before it reaches a fixpoint of its own, since it may
    decode keys the run before it could not.

    Every pipeline run of the call reads and writes the records of the passes kept with the tree
    (`refinery.lib.scripts.js.deobfuscation.passrecords.JsPassRecords`): a pass whose run on the
    tree as it stands changed nothing, under the answers it read about the state of the run, is not
    run again, in this call or a later one. Where
    `refinery.lib.scripts.js.deobfuscation.passrecords.JsPassRecords.keeping_looks` is cleared, a
    pass that looks at one unit at a time is run in a later call as well, over every unit.

    A key the models cannot read yet is assumed to name nothing under which code may be built or
    run, and a fold may rest on that before a later pass decodes the key. Where a run reveals such a
    key (`refinery.lib.scripts.js.keys.KeyReveals`), its edits are undone and the call runs again,
    knowing every key revealed so far; see `_Call`. The step budget bounds each of these runs. A
    call whose last run still reveals a key raises
    `refinery.lib.scripts.pipeline.DeobfuscationLimit`, and so does every later call over the tree
    it leaves.
    """
    options = DeobfuscationOptions(
        execution=execution,
        entrypoints=tuple(entrypoints),
        environment=environment,
        trust_eval=trust_eval,
        preserve_script_return=preserve_script_return,
        loaded_by_other_files=loaded_by_other_files,
        clock=clock,
    )
    return _Call(ast, options, max_steps, _pipeline).deobfuscated(observer)


_RUNS = 16
"""
The most runs one call makes (`_Call`).
"""

_RUNS_ENDING_EARLY = 2
"""
How many runs of a call end at the first key they reveal (`_Call`).
"""


class KeysStillRevealed(DeobfuscationLimit):
    """
    Raised when the last run a call makes still reveals a key its answers assumed away, and by every
    later call over the tree that run left, whose rewrites rest on what the run assumed.
    """

    def __init__(self):
        super().__init__(
            F'names that may run code were still being decoded in run {_RUNS},'
            ' so the result may not behave as the input does'
        )


class _Call(NamedTuple):
    """
    One call of the deobfuscator over *ast* under *options*, which runs *pipeline* with the step
    budget *max_steps*: a run (`_Run`) that reveals a key its answers assumed away under which code
    may be built or run, one no run before it revealed, is undone and made again from the tree the
    call was given, knowing every key revealed so far; the first run that reveals none is kept. The
    first runs (`_RUNS_ENDING_EARLY`) end at the first key they reveal, which is most often the only
    one; those after them run to their end, so that each learns all it can. The last run the call
    makes (`_RUNS`) keeps no journal, and one that still reveals a key raises `KeysStillRevealed`
    over the tree it leaves. What it revealed is kept with that tree, and every later call over it
    raises alike, since none can tell which of its rewrites rest on what the run assumed. The undo
    gives back every node the same object, and a key is known by its place in the source, which
    every copy keeps (`refinery.lib.scripts.js.keys.KnownKeys`). What the call knows is kept with
    the tree, so a later call over it starts from it; what a run that is undone kept with the tree
    is dropped with it.
    """
    ast: JsScript
    options: DeobfuscationOptions
    max_steps: int
    pipeline: DeobfuscationPipeline

    def deobfuscated(self, observer: PipelineObserver | None) -> int:
        """
        Make the runs of the call, each with a fork of *observer* called around every pass, merged
        for the run kept, and return the steps the run kept took.
        """
        kept = kept_results(self.ast)
        if KeysStillRevealed in kept:
            raise KeysStillRevealed
        known: KnownKeys = kept.get(KnownKeys, NO_KNOWN_KEYS)
        for number in range(1, _RUNS + 1):
            fork = None if observer is None else observer.fork()
            ends = number <= _RUNS_ENDING_EARLY and number < _RUNS
            run = _Run.over(self.ast, self.options, self.max_steps, self.pipeline, known, ends)
            if number == _RUNS:
                steps = run.deobfuscated(fork)
                if (learned := run.keys.learned()) is not None:
                    kept[KeysStillRevealed] = learned
                    raise KeysStillRevealed
            else:
                before = _KeptBy.now(kept)
                with journaled() as undo:
                    steps = run.deobfuscated(fork)
                if (learned := run.keys.learned()) is not None:
                    undo()
                    before.restore(kept)
                    known = learned
                    continue
            kept[KnownKeys] = known
            if observer is not None and fork is not None:
                observer.merge(fork)
            return steps
        raise AssertionError('the last run of a call is kept or raises')


class _KeptBy(NamedTuple):
    """
    What the tree keeps before a run of a call (`refinery.lib.scripts.kept_results`): the keys of
    its kept results and of the records of its passes.
    """
    results: frozenset[object]
    records: frozenset[object]

    @classmethod
    def now(cls, kept: dict[object, Any]) -> _KeptBy:
        return cls(frozenset(kept), frozenset(kept.get(JsPassRecords, ())))

    def restore(self, kept: dict[object, Any]) -> None:
        """
        Drop from *kept* everything a run that is undone added to it.
        """
        for key in set(kept) - self.results:
            del kept[key]
        if (records := kept.get(JsPassRecords)) is not None:
            for key in set(records) - self.records:
                del records[key]


class _Run(NamedTuple):
    """
    What every pipeline run of one round of a `deobfuscate` call shares: the tree, the step budget,
    the models, the options, the record of the trees the run settled, of the folds refused because
    the scan does not follow every write and of the keys it revealed, the pipeline it runs, the
    records of its passes, and whether it ends at the first pass after it revealed a key (*ends*).
    """
    ast: JsScript
    max_steps: int
    models: ModelCache
    options: DeobfuscationOptions
    settlement: ConversionSettlement
    refusals: UnfollowedWriteRefusals
    keys: KeyReveals
    pipeline: DeobfuscationPipeline
    records: JsPassRecords
    ends: bool

    @classmethod
    def over(
        cls,
        ast: JsScript,
        options: DeobfuscationOptions,
        max_steps: int = 5000,
        pipeline: DeobfuscationPipeline = _pipeline,
        known: KnownKeys = NO_KNOWN_KEYS,
        ends: bool = False,
    ) -> _Run:
        """
        The run over *ast* under *options* that runs *pipeline*, knowing the keys *known*, which
        reads the builds of the lz-string library its input holds before the first pass it runs
        (`refinery.lib.scripts.js.deobfuscation.lzstrings.JsLZStringDecoder.read_input`); where
        *ends* is set, it ends at the first pass after it revealed a key, since the call will not
        keep it (`_Call`).
        """
        settlement = ConversionSettlement()
        refusals = UnfollowedWriteRefusals()
        keys = KeyReveals(known)
        models = ModelCache(ast, options, settlement, refusals, keys)
        records = JsPassRecords(models, functools.partial(JsLZStringDecoder.read_input, models))
        return cls(ast, max_steps, models, options, settlement, refusals, keys, pipeline, records, ends)

    def deobfuscated(self, observer: PipelineObserver | None) -> int:
        """
        Run the round as `deobfuscate` describes it, with *observer* called around every pass, and
        return the steps it took. A fold of the run builds texts as long as the text the program
        spells in its literals (`refinery.lib.scripts.js.values.texts_as_long_as`, `_TextSpelled`),
        so that a payload the program carries is decoded whatever its length. At its end, wherever
        that is, the run looks once more at every key its answers assumed away, on the model of the
        tree it leaves (`refinery.lib.scripts.js.keys.KeyAssumptions.sweep`), so that the run after
        it knows all this one can tell.
        """
        with texts_as_long_as(_TextSpelled(self.ast)):
            steps = self.to_settlement(0, observer)
            if not self.ended() and not self.models.intrinsic_writes.followable and self.refusals.refused:
                steps = self.assuming_followed_writes(steps, observer)
            self.models.look_at_the_assumed_keys()
            return steps

    def ended(self) -> bool:
        """
        Whether the run ends here: it ends at a reveal, and revealed a key the call did not know.
        """
        return self.ends and self.keys.revealed

    def to_settlement(self, steps: int, observer: PipelineObserver | None) -> int:
        """
        Run the pipeline until it reaches a fixpoint on a tree the settlement record does not wait
        on, or the run ends (`ended`), with *steps* carried over, and return the steps taken in all.
        """
        ast = self.ast
        steps = self._run_pipeline(steps, observer)
        while not self.ended() and self.settlement.waits_on(tree_version(ast)):
            self.settlement.settle(tree_version(ast))
            settled_steps = self._run_pipeline(steps, observer)
            if settled_steps == steps:
                break
            steps = settled_steps
        return steps

    def _run_pipeline(self, steps: int, observer: PipelineObserver | None) -> int:
        return self.pipeline.run(
            self.ast,
            max_steps=self.max_steps,
            initial_steps=steps,
            models=self.models,
            options=self.options,
            observer=observer,
            records=self.records,
            ended=self.ended if self.ends else None,
        )

    def assuming_followed_writes(self, steps: int, observer: PipelineObserver | None) -> int:
        """
        Run to settlement again, assuming that every write the scan does not follow writes nothing,
        and keep the result only where the run discharged that assumption; see
        `refinery.lib.scripts.js.analysis.intrinsics.WriteSpeculation`. Otherwise the run's edits
        are undone (`refinery.lib.scripts.journaled`), which leaves every node of the tree the one
        it was, and *steps* returned, with no key the undone run revealed; the keys are looked at
        before the run (`refinery.lib.scripts.js.analysis.cache.ModelCache.look_at_the_assumed_keys`),
        so a key the edits before it revealed stays told the round. An exception undoes them
        as well and is raised again, except at the recursion limit, where the run before this one is
        the result. *observer* sees the run through a fork, merged where the result is kept.
        """
        fork = None if observer is None else observer.fork()
        self.settlement.reopen()
        self.models.look_at_the_assumed_keys()
        revealed = self.keys.saved()
        undo: Callable[[], None] | None = None
        try:
            with journaled() as undo, self.models.speculating() as speculation:
                speculated_steps = self.to_settlement(steps, fork)
        except (SpeculationRefuted, RecursionError):
            pass
        except BaseException:
            if undo is not None:
                undo()
            self.keys.restore(revealed)
            raise
        else:
            if speculation.discharged:
                if observer is not None and fork is not None:
                    observer.merge(fork)
                return speculated_steps
        if undo is not None:
            undo()
        self.keys.restore(revealed)
        return steps
