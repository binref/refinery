"""
The records the JavaScript deobfuscator keeps of the runs of its passes
(`refinery.lib.scripts.pipeline.PassRecords`), with the tree they ran on
(`refinery.lib.scripts.kept_results`). A run of a pass that changed nothing leaves a record: at this
version of the tree, under these answers about the state of the run, the pass has nothing to do.
While the record stands, the pass is not run: not in a later round of its group, a later run of the
group, a later pipeline run of the same call, or a later call over the same tree.

A run of a pass reads the tree, the options of the call and the kind of file, the state of the run,
and what passes keep beside a model (`refinery.lib.scripts.js.analysis.cache.ModelCache.beside`).
The records are kept per pass, per options and per kind of file, and a run is computed with notes
(`refinery.lib.scripts.js.analysis.reads.noting`), in which the questions about the state of the run
note themselves (`refinery.lib.scripts.js.analysis.judgments.RunRecords`): whether the write scan
follows every write, and whether the tree is the one the run settled. A record stands where the tree
is at the version it was made at and each of these questions its run asked would be answered as it
was. The answer to the first is decided at a version by whether the run assumes that the writes the
scan does not follow write nothing, and that is what the record holds of it. What the run told the
run of the deobfuscation, that a fold was refused because the scan does not follow every write or
that a fold waits for the settled tree, is told again for every run a record spares.

A pass that changes the tree and promises to need no second run after its own change
(`refinery.lib.scripts.Transformer.self_converging`) leaves a record at the version it left, where
it asked and told the state of the run nothing. A pass that raised leaves no record. What a pass
reads of the tree as the call found it is read before the first pass the call runs, which is before
the first edit of the call: a call that runs no pass reads nothing of it.
"""
from __future__ import annotations

from typing import AbstractSet, Callable, ClassVar, NamedTuple

from refinery.lib.scripts import Node, Transformer, held_children, kept_results, tree_version
from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.changes import RunFact
from refinery.lib.scripts.js.analysis.reads import ReadKind, ReadNotes, noting
from refinery.lib.scripts.pipeline import PassRecords

__all__ = [
    'JsPassRecords',
    'PassRecordDisagrees',
]

_EVERY_KIND = frozenset(ReadKind)


class PassRecordDisagrees(RuntimeError):
    """
    Raised under `JsPassRecords.check` where a run of a pass disagrees with its record, or changes
    the program without moving the version of the tree.
    """


class _State(NamedTuple):
    """
    What a record is read against: the *version* of the tree, whether the run assumes that the
    writes the scan does not follow write nothing (*assuming*), and whether the tree is the one the
    run settled (*settled*).
    """
    version: int
    assuming: bool
    settled: bool


class _Entry(NamedTuple):
    """
    What one run of a pass left at *version* of the tree: whether the run assumed that the writes
    the scan does not follow write nothing (*assuming*), where it asked whether the scan follows
    every write, and whether the tree was settled (*settled*), where it asked that, each `None`
    where it did not ask; and whether it told the run that a fold was refused because the scan does
    not follow every write (*refused*) or that a fold waits for the settled tree (*deferred*).
    """
    version: int
    assuming: bool | None
    settled: bool | None
    refused: bool
    deferred: bool

    @classmethod
    def of(cls, state: _State, facts: AbstractSet[object]) -> _Entry:
        """
        The entry of a run that ended in *state* and noted the facts *facts*.
        """
        return cls(
            state.version,
            state.assuming if RunFact.FOLLOWED in facts else None,
            state.settled if RunFact.SETTLED in facts else None,
            RunFact.REFUSED in facts,
            RunFact.DEFERRED in facts,
        )

    @property
    def silent(self) -> bool:
        """
        Whether the run asked and told the state of the run nothing.
        """
        return self.assuming is None and self.settled is None and not self.refused and not self.deferred

    def stands(self, state: _State) -> bool:
        """
        Whether a run of the pass in *state* would repeat the run that left this entry.
        """
        return (
            self.version == state.version
            and self.assuming in (None, state.assuming)
            and self.settled in (None, state.settled)
        )


def _layout(root: Node) -> tuple[int, ...]:
    """
    The nodes of the tree at *root*, by identity, in the order of a walk that reads every node off
    the fields of its parent (`refinery.lib.scripts.held_children`).
    """
    seen: list[int] = []
    stack = [root]
    while stack:
        node = stack.pop()
        seen.append(id(node))
        stack.extend(held_children(node))
    return tuple(seen)


class JsPassRecords(PassRecords):
    """
    The records of the passes of one call of `refinery.lib.scripts.js.deobfuscation.deobfuscate`
    over the tree the cache *models* serves, under its options and kind of file. The call reads
    what its passes need of the tree as the call found it through *read_input*, before the first
    pass it runs.
    """

    #: When set, a pass whose record stands is run anyway, with every value a pass keeps beside a
    #: model dropped first, and the run raises `PassRecordDisagrees` where the pass changes the
    #: tree or asks or tells the state of the run something else than the record holds; every run
    #: that changes the program without moving the version of the tree raises as well. The test
    #: suite sets it.
    check: ClassVar[bool] = False

    def __init__(self, models: ModelCache, read_input: Callable[[], None] | None = None):
        self._models = models
        self._read_input = read_input
        kept: dict[object, dict[type[Transformer], list[_Entry]]] = kept_results(models.root).setdefault(JsPassRecords, {})
        self._entries = kept.setdefault((models.options, models.file_kind), {})

    def _state(self) -> _State:
        models = self._models
        version = tree_version(models.root)
        settlement = models.records.settlement
        return _State(version, models.assuming, settlement is not None and settlement.settled(version))

    def _standing(self, transformer: type[Transformer]) -> _Entry | None:
        state = self._state()
        for entry in self._entries.get(transformer, ()):
            if entry.stands(state):
                return entry
        return None

    def idle(self, transformer: type[Transformer]) -> bool:
        if self.check:
            return False
        if (entry := self._standing(transformer)) is None:
            return False
        records = self._models.records
        if entry.refused and records.refusals is not None:
            records.refusals.note()
        if entry.deferred and records.settlement is not None:
            records.settlement.defer(entry.version)
        return True

    def run(self, transformer: type[Transformer], visit: Callable[[], bool]) -> bool:
        if (read_input := self._read_input) is not None:
            self._read_input = None
            read_input()
        root = self._models.root
        before: tuple[int, tuple[int, ...]] | None = None
        standing = None
        if self.check:
            if (standing := self._standing(transformer)) is not None:
                self._models.forget_beside()
            before = (tree_version(root), _layout(root))
        notes = ReadNotes()
        with noting(notes, _EVERY_KIND):
            changed = visit()
        state = self._state()
        entry = _Entry.of(state, notes.flattened().facts)
        if before is not None:
            self._check(transformer, standing, entry, changed, before)
        if changed:
            if transformer.self_converging and entry.silent:
                self._entries[transformer] = [entry]
            else:
                self._entries.pop(transformer, None)
            return True
        held = [kept for kept in self._entries.get(transformer, ()) if kept.version == state.version]
        if entry not in held:
            held.append(entry)
        self._entries[transformer] = held
        return False

    def _check(
        self,
        transformer: type[Transformer],
        standing: _Entry | None,
        entry: _Entry,
        changed: bool,
        before: tuple[int, tuple[int, ...]],
    ) -> None:
        version, layout = before
        name = transformer.__name__
        if entry.version == version and _layout(self._models.root) != layout:
            raise PassRecordDisagrees(F'{name} changed the program without moving the version of the tree')
        if standing is None:
            return
        if changed:
            raise PassRecordDisagrees(F'{name} changed a tree its record says it has nothing to do in')
        if entry != standing:
            raise PassRecordDisagrees(
                F'{name} asked or told the state of the run something else than its record holds:'
                F' {entry} against {standing}'
            )
