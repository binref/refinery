"""
Dependency-tree-based deobfuscation scheduler.

Transformers are organized into groups of co-dependent transforms that iterate internally until
stable. Groups form a DAG: a group only runs once all of its declared dependencies are stable. When
any group makes changes, all other groups are marked unstable. Whether a transformer has anything to
do on the tree as it stands is the answer of the records the scheduler is given (`PassRecords`), and
of the records each group run keeps where it is given none.
"""
from __future__ import annotations

import contextlib
import functools

from typing import Callable

from refinery.lib.scripts import AnalysisCache, Node, Transformer


class DeobfuscationLimit(Exception):
    """
    Raised when a deobfuscation reaches a bound on its work before it is done. The tree it leaves is
    a partial result.
    """


class DeobfuscationTimeout(DeobfuscationLimit):
    """
    Raised when the pipeline exceeds the maximum number of transformation steps. The exception
    names the group and the transformer whose change exhausted the budget; with an oscillating
    fixpoint that transformer is the one that failed to settle.
    """

    def __init__(self, group: str, transformer: str):
        super().__init__(F'transformer {transformer} in group {group} exceeded the step budget')
        self.group = group
        self.transformer = transformer


class PipelineObserver:
    """
    A hook the scheduler calls around every transformer invocation, so that a property of the tree can
    be read before and after and the pass that changed it can be named. The scheduler knows nothing
    about the property: an observer for a particular language reads whatever that language's meaning
    depends on, and the hook only says when to look and on whose behalf.

    An observer sees a pass that ran and what it left behind. It cannot see a pass that examined
    something and declined, which reports no change and is indistinguishable here from one that found
    nothing to do — a refusal costs recall silently, and naming it needs a channel out of the pass
    itself rather than a hook around it.

    Every `before` is answered exactly once, by `after` when the transformer returns and by `failed`
    when it raises. `after` is not called on the failure path, because a transformer that raises
    leaves the tree half-edited and a reading taken from it would be reported as the pass's result;
    `failed` exists so an observer holding the reading taken in `before`, and through it the tree,
    can drop both rather than keep them for as long as it lives and compare the next pass against
    them. An `Exception` out of `failed` is suppressed, because it runs while the transformer's own
    exception unwinds and would otherwise replace the exception the caller needs. A `BaseException`
    is not, since `KeyboardInterrupt` is the caller asking for the run to end and no exception in
    flight outranks that. Nothing out of `after` is suppressed: the transformer returned, so there
    is no exception to mask, and an observer that cannot read a tree a pass finished with is a
    defect of the observer that the caller has to be shown.
    """

    def before(self, group: str, transformer: type[Transformer], ast: Node) -> None:
        """
        Called with the tree as it stands before *transformer* runs.
        """

    def after(
        self, group: str, transformer: type[Transformer], ast: Node, changed: bool,
    ) -> None:
        """
        Called with the tree as *transformer* left it, and whether it reported a change.
        """

    def failed(self, group: str, transformer: type[Transformer]) -> None:
        """
        Called instead of `after` when *transformer* raised. The tree is not passed, because the
        state it was left in is not the pass's result and must not be read as one.
        """

    def fork(self) -> PipelineObserver:
        """
        An observer for a run whose result the caller may discard, called around its transformers
        in place of this one; `merge` adopts what it saw where the caller keeps the result. The base
        forks to an observer that records nothing, so an observer that does not override both sees
        nothing of such a run, which is a gap and never a report of a run that was discarded.
        """
        return PipelineObserver()

    def merge(self, fork: PipelineObserver) -> None:
        """
        Adopt what *fork*, an observer `fork` returned, saw of a run whose result the caller kept.
        """


class PassRecords:
    """
    What the scheduler knows of the runs of the transformers it schedules: before it would run a
    transformer, it asks whether the transformer has nothing to do on the tree as it stands
    (`PassRecords.idle`), and it makes every run of one through the records (`PassRecords.run`),
    which learn from it how the run ended. A transformer the records call idle is not run, and the
    observer is not called for it, since an observer reports runs. The observer of a run is called
    in the block the records give for it (`PassRecords.observing`). Where the scheduler is given no
    records, every group run keeps its own (`GroupRunRecords`).
    """

    def idle(self, transformer: type[Transformer]) -> bool:
        """
        Whether *transformer* has nothing to do on the tree as it stands.
        """
        raise NotImplementedError

    def observing(self) -> contextlib.AbstractContextManager[object]:
        """
        The block in which the scheduler calls the observer of a run, which is no part of the run:
        what the observer reads is nothing the run read. By default, no block.
        """
        return contextlib.nullcontext()

    def run(
        self,
        transformer: type[Transformer],
        make: Callable[[], Transformer],
        visit: Callable[[Transformer], bool],
    ) -> bool:
        """
        Run *transformer* once, and return whether the run changed the tree. Each call of *make*
        gives a new object of the transformer, holding the cache and the options of the run, and
        *visit* runs such an object over the tree, with the observer called around it, and returns
        whether it changed the tree. The run is the visit of the object the records hand to it.
        """
        raise NotImplementedError


class GroupRunRecords(PassRecords):
    """
    The records one group run keeps where the scheduler is given none: a transformer whose run
    changed nothing has nothing to do until another one changes the tree, and one that promises to
    need no second run after its own change (`refinery.lib.scripts.Transformer.self_converging`) has
    nothing to do after that change either.
    """

    def __init__(self):
        self._idle: set[type[Transformer]] = set()

    def idle(self, transformer: type[Transformer]) -> bool:
        return transformer in self._idle

    def run(
        self,
        transformer: type[Transformer],
        make: Callable[[], Transformer],
        visit: Callable[[Transformer], bool],
    ) -> bool:
        changed = visit(make())
        if not changed:
            self._idle.add(transformer)
        elif transformer.self_converging:
            self._idle = {transformer}
        else:
            self._idle = set()
        return changed


class TransformerGroup:
    """
    A named set of co-dependent transformers that iterate until stable.
    """

    def __init__(self, name: str, *transformers: type[Transformer]):
        self.name = name
        self.transformers = transformers

    def run(
        self,
        ast: Node,
        steps: int = 0,
        max_steps: int = 0,
        models: AnalysisCache | None = None,
        options: object | None = None,
        observer: PipelineObserver | None = None,
        records: PassRecords | None = None,
        ended: Callable[[], bool] | None = None,
    ) -> tuple[bool, int]:
        """
        Run all transformers in a loop until none report changes. Returns (changed, steps) where
        changed indicates whether any transformation was applied and steps is the updated step
        counter. Each transformer instance shares the *models* cache so it reuses the run's analysis
        models instead of rebuilding them, and invalidates that cache when it changes the tree. The
        *options* value is attached to every transformer so language-specific transforms can read
        caller-supplied settings, and *observer* is called around each one. A transformer the
        *records* call idle is not run (`PassRecords`); without records, the group run keeps its own
        (`GroupRunRecords`). Where *ended* answers yes before a transformer would run, the group run
        ends there: the caller will not keep what the run leaves.
        """
        if records is None:
            records = GroupRunRecords()
        changed = False
        while True:
            round_changed = False
            for cls in self.transformers:
                if ended is not None and ended():
                    return changed or round_changed, steps
                if records.idle(cls):
                    continue
                make = functools.partial(self._make, cls, models, options)
                visit = functools.partial(self._visit, cls, ast, observer, records.observing)
                if not records.run(cls, make, visit):
                    continue
                steps += 1
                round_changed = True
                if max_steps and steps > max_steps:
                    raise DeobfuscationTimeout(self.name, cls.__name__)
            if not round_changed:
                break
            changed = True
        return changed, steps

    @staticmethod
    def _make(transformer: type[Transformer], models: AnalysisCache | None, options: object | None) -> Transformer:
        """
        A new object of *transformer* that shares the cache *models* and reads *options*.
        """
        t = transformer()
        t.models = models
        t.options = options
        return t

    def _visit(
        self,
        cls: type[Transformer],
        ast: Node,
        observer: PipelineObserver | None,
        observing: Callable[[], contextlib.AbstractContextManager[object]],
        t: Transformer,
    ) -> bool:
        """
        Run *t*, an object of the transformer *cls*, once over *ast*, with *observer* called around
        it in the blocks *observing* gives, and return whether it changed the tree.
        """
        if observer is None:
            t.visit(ast)
            return t.changed
        with observing():
            observer.before(self.name, cls, ast)
        try:
            t.visit(ast)
        except BaseException:
            try:
                with observing():
                    observer.failed(self.name, cls)
            except Exception:
                pass
            raise
        with observing():
            observer.after(self.name, cls, ast, t.changed)
        return t.changed


class DeobfuscationPipeline:
    """
    Scheduler that runs transformer groups respecting a dependency DAG.

    Groups are run in declaration order, skipping any whose dependencies are not yet stable. When a
    group makes changes, all other groups are invalidated unless a selective invalidation set is
    configured for that group. The pipeline terminates when every group is stable.

    A selective invalidation set is an optimization over invalidating everything, and it has to
    list every group that transitively depends on the changing group. A set that omits one is
    refused: that group would stay stable and never see the tree the groups it depends on went on
    to change.
    """

    def __init__(
        self,
        groups: list[TransformerGroup],
        dependencies: dict[str, set[str]] | None = None,
        invalidators: dict[str, set[str]] | None = None,
    ):
        self._groups = {g.name: g for g in groups}
        self._pipeline = [g.name for g in groups]
        self._dependencies = dependencies or {}
        self._invalidators = invalidators or {}
        all_names = set(self._pipeline)
        for name, deps in self._dependencies.items():
            if name not in all_names:
                raise ValueError(F'unknown group in dependencies: {name!r}')
            if unknown := deps - all_names:
                raise ValueError(F'group {name!r} depends on unknown groups: {unknown}')
        dependents = self._transitive_dependents()
        for name, targets in self._invalidators.items():
            if name not in all_names:
                raise ValueError(F'unknown group in invalidators: {name!r}')
            if unknown := targets - all_names:
                raise ValueError(F'group {name!r} invalidates unknown groups: {unknown}')
            if missing := dependents[name] - targets:
                raise ValueError(
                    F'group {name!r} does not invalidate {sorted(missing)}, which depend on it')

    def _transitive_dependents(self) -> dict[str, set[str]]:
        direct: dict[str, set[str]] = {name: set() for name in self._pipeline}
        for name, deps in self._dependencies.items():
            for dep in deps:
                direct[dep].add(name)
        dependents: dict[str, set[str]] = {}
        for name in self._pipeline:
            reached: set[str] = set()
            pending = [name]
            while pending:
                for dependent in direct[pending.pop()]:
                    if dependent not in reached:
                        reached.add(dependent)
                        pending.append(dependent)
            dependents[name] = reached
        return dependents

    def run(
        self,
        ast: Node,
        max_steps: int = 0,
        initial_steps: int = 0,
        models: AnalysisCache | None = None,
        options: object | None = None,
        observer: PipelineObserver | None = None,
        records: PassRecords | None = None,
        ended: Callable[[], bool] | None = None,
    ) -> int:
        """
        Execute the pipeline. Returns the total number of transformer invocations that resulted in a
        change, including `initial_steps` carried over from an earlier phase so that a shared
        `max_steps` budget is enforced across phases. A return value equal to `initial_steps` means
        the pipeline was already stable. When *models* is given, every transformer in the run shares
        that analysis cache. The *options* value is passed through to every transformer, and
        *observer* is called around each one. The *records* are handed to every group run
        (`TransformerGroup.run`), and so is *ended*, which ends the run before the first transformer
        it answers yes before.
        """
        stable: set[str] = set()
        steps = initial_steps
        while True:
            progress = False
            for name in self._pipeline:
                if name in stable:
                    continue
                if (d := self._dependencies.get(name)) and not d <= stable:
                    continue
                group = self._groups[name]
                changed, steps = group.run(ast, steps, max_steps, models, options, observer, records, ended)
                if ended is not None and ended():
                    return steps
                stable.add(name)
                if changed:
                    targets = self._invalidators.get(name)
                    if targets is None:
                        stable = {name}
                    else:
                        stable -= targets
                    progress = True
                    break
                progress = True
            if not progress:
                break
        return steps
