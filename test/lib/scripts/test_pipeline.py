"""
Tests for the deobfuscation pipeline scheduler.
"""
from __future__ import annotations

import contextlib
import unittest

from dataclasses import dataclass, field
from typing import Callable, Generator

from refinery.lib.scripts import Node, Transformer
from refinery.lib.scripts.pipeline import (
    DeobfuscationPipeline,
    DeobfuscationTimeout,
    PassRecords,
    PipelineObserver,
    TransformerGroup,
)


@dataclass(repr=False)
class _MockNode(Node):
    counters: dict[str, int] = field(default_factory=dict)


def _ChangeN(change: int, key: str = 'default'):
    class _ChangeN(Transformer):
        def visit__MockNode(self, node: _MockNode):
            current = node.counters.get(self._key, 0)
            if current < self.ceiling:
                node.counters[self._key] = current + 1
                self.mark_changed()
        ceiling = change
        _key = key
    return _ChangeN


class _SettleAfterOne(_ChangeN(1, 'settle')):
    pass


class _NeverSettle(_ChangeN(1000, 'churn')):
    pass


class TestTransformerGroup(unittest.TestCase):

    def test_group_runs_until_stable(self):
        node = _MockNode()
        group = TransformerGroup('g', _ChangeN(3))
        changed, steps = group.run(node)
        self.assertTrue(changed)
        self.assertEqual(steps, 3)
        self.assertEqual(node.counters['default'], 3)

    def test_group_respects_max_steps(self):
        node = _MockNode()
        group = TransformerGroup('g', _ChangeN(3))
        self.assertEqual(group.run(node, max_steps=0), (True, 3))
        node.counters.clear()
        self.assertEqual(group.run(node, max_steps=3), (True, 3))
        node.counters.clear()
        self.assertEqual(group.run(node, max_steps=5), (True, 3))
        node.counters.clear()
        with self.assertRaises(DeobfuscationTimeout):
            group.run(node, max_steps=2)


class TestDeobfuscationPipeline(unittest.TestCase):

    def test_pipeline_respects_max_steps(self):
        node = _MockNode()
        pipeline = DeobfuscationPipeline([
            TransformerGroup('a', _ChangeN(3, 'a')),
            TransformerGroup('b', _ChangeN(3, 'b')),
        ])
        self.assertEqual(pipeline.run(node, max_steps=0), 6)
        node.counters.clear()
        self.assertEqual(pipeline.run(node, max_steps=6), 6)
        node.counters.clear()
        with self.assertRaises(DeobfuscationTimeout):
            pipeline.run(node, max_steps=5)


class TestDeobfuscationTimeoutReport(unittest.TestCase):

    def test_group_timeout_names_the_transformer_that_kept_changing(self):
        node = _MockNode()
        group = TransformerGroup('grp', _SettleAfterOne, _NeverSettle)
        with self.assertRaises(DeobfuscationTimeout) as context:
            group.run(node, max_steps=4)
        self.assertEqual(context.exception.group, 'grp')
        self.assertEqual(context.exception.transformer, '_NeverSettle')

    def test_pipeline_timeout_names_the_group_that_exhausted_the_budget(self):
        node = _MockNode()
        pipeline = DeobfuscationPipeline([
            TransformerGroup('quiet', _ChangeN(2, 'quiet')),
            TransformerGroup('noisy', _NeverSettle),
        ])
        with self.assertRaises(DeobfuscationTimeout) as context:
            pipeline.run(node, max_steps=5)
        self.assertEqual(context.exception.group, 'noisy')
        self.assertEqual(context.exception.transformer, '_NeverSettle')

    def test_timeout_message_names_group_and_transformer(self):
        node = _MockNode()
        group = TransformerGroup('g', _NeverSettle)
        with self.assertRaises(DeobfuscationTimeout) as context:
            group.run(node, max_steps=1)
        self.assertEqual(
            str(context.exception),
            'transformer _NeverSettle in group g exceeded the step budget')


class _TransformerFailure(Exception):
    pass


def _RaiseWith(error: BaseException):
    class _RaiseWith(Transformer):
        def visit__MockNode(self, node: _MockNode):
            raise error
    return _RaiseWith


class _EventLedger(PipelineObserver):

    def __init__(self):
        self.events: list[tuple] = []

    def before(self, group: str, transformer: type[Transformer], ast: Node) -> None:
        self.events.append(('before', group, transformer, ast))

    def after(
        self, group: str, transformer: type[Transformer], ast: Node, changed: bool,
    ) -> None:
        self.events.append(('after', group, transformer, ast, changed))

    def failed(self, group: str, transformer: type[Transformer]) -> None:
        self.events.append(('failed', group, transformer))


class _LedgerThatRaisesInFailed(_EventLedger):

    def failed(self, group: str, transformer: type[Transformer]) -> None:
        super().failed(group, transformer)
        raise RuntimeError('the observer itself is broken')


class TestPipelineObserverWhenATransformerRaises(unittest.TestCase):

    def test_the_group_caller_receives_the_raised_exception_itself(self):
        failure = _TransformerFailure()
        group = TransformerGroup('g', _RaiseWith(failure))
        with self.assertRaises(_TransformerFailure) as context:
            group.run(_MockNode(), observer=_EventLedger())
        self.assertIs(context.exception, failure)

    def test_the_pipeline_caller_receives_the_raised_exception_itself(self):
        failure = _TransformerFailure()
        raising = _RaiseWith(failure)
        ledger = _EventLedger()
        pipeline = DeobfuscationPipeline([
            TransformerGroup('quiet', _ChangeN(1, 'quiet')),
            TransformerGroup('loud', raising),
        ])
        with self.assertRaises(_TransformerFailure) as context:
            pipeline.run(_MockNode(), observer=ledger)
        self.assertIs(context.exception, failure)
        self.assertEqual(ledger.events[-1], ('failed', 'loud', raising))

    def test_every_before_is_answered_exactly_once_and_failed_is_told_no_tree(self):
        node = _MockNode()
        ledger = _EventLedger()
        settling = _ChangeN(1, 'settling')
        raising = _RaiseWith(_TransformerFailure())
        group = TransformerGroup('g', settling, raising)
        with self.assertRaises(_TransformerFailure):
            group.run(node, observer=ledger)
        self.assertEqual(ledger.events, [
            ('before', 'g', settling, node),
            ('after', 'g', settling, node, True),
            ('before', 'g', raising, node),
            ('failed', 'g', raising),
        ])

    def test_a_failed_hook_that_raises_does_not_replace_the_transformers_exception(self):
        failure = _TransformerFailure()
        raising = _RaiseWith(failure)
        ledger = _LedgerThatRaisesInFailed()
        group = TransformerGroup('g', raising)
        with self.assertRaises(_TransformerFailure) as context:
            group.run(_MockNode(), observer=ledger)
        self.assertIs(context.exception, failure)
        self.assertEqual(ledger.events[-1], ('failed', 'g', raising))

    def test_failed_answers_a_raise_that_is_no_exception_subclass(self):
        node = _MockNode()
        ledger = _EventLedger()
        raising = _RaiseWith(KeyboardInterrupt())
        group = TransformerGroup('g', raising)
        with self.assertRaises(KeyboardInterrupt):
            group.run(node, observer=ledger)
        self.assertEqual(ledger.events, [
            ('before', 'g', raising, node),
            ('failed', 'g', raising),
        ])

    def test_a_step_budget_timeout_is_answered_by_after_and_never_by_failed(self):
        node = _MockNode()
        ledger = _EventLedger()
        group = TransformerGroup('g', _NeverSettle)
        with self.assertRaises(DeobfuscationTimeout):
            group.run(node, max_steps=1, observer=ledger)
        self.assertEqual(ledger.events, [
            ('before', 'g', _NeverSettle, node),
            ('after', 'g', _NeverSettle, node, True),
            ('before', 'g', _NeverSettle, node),
            ('after', 'g', _NeverSettle, node, True),
        ])


def _ChangeOnceAfter(key: str, trigger: str):
    class _ChangeOnceAfter(Transformer):
        def visit__MockNode(self, node: _MockNode):
            if node.counters.get(trigger, 0) and not node.counters.get(key, 0):
                node.counters[key] = 1
                self.mark_changed()
    return _ChangeOnceAfter


class TestInvalidationSetsCoverDependents(unittest.TestCase):

    def _groups(self):
        return [
            TransformerGroup('a', _ChangeN(1, 'a')),
            TransformerGroup('b', _ChangeN(1, 'b')),
            TransformerGroup('c', _ChangeN(1, 'c')),
        ]

    def test_a_set_omitting_a_direct_dependent_is_refused(self):
        with self.assertRaises(ValueError):
            DeobfuscationPipeline(
                self._groups(),
                dependencies={'b': {'a'}},
                invalidators={'a': set()},
            )

    def test_a_set_omitting_a_transitive_dependent_is_refused(self):
        with self.assertRaises(ValueError):
            DeobfuscationPipeline(
                self._groups(),
                dependencies={'b': {'a'}, 'c': {'b'}},
                invalidators={'a': {'b'}},
            )

    def test_a_set_listing_every_dependent_is_accepted(self):
        DeobfuscationPipeline(
            self._groups(),
            dependencies={'b': {'a'}, 'c': {'b'}},
            invalidators={'a': {'b', 'c'}, 'b': {'a', 'c'}, 'c': set()},
        )

    def test_a_dependent_sees_the_tree_the_group_it_depends_on_went_on_to_change(self):
        node = _MockNode()
        ledger = _EventLedger()
        pipeline = DeobfuscationPipeline(
            [
                TransformerGroup('a', _ChangeOnceAfter('a', 'b')),
                TransformerGroup('b', _ChangeN(1, 'b')),
            ],
            dependencies={'b': {'a'}},
            invalidators={'a': {'b'}},
        )
        pipeline.run(node, observer=ledger)
        self.assertEqual(
            [(event[1], event[4]) for event in ledger.events if event[0] == 'after'],
            [
                ('a', False),
                ('b', True),
                ('b', False),
                ('a', True),
                ('a', False),
                ('b', False),
            ],
        )


class _Records(PassRecords):

    def __init__(self, *idle: type[Transformer]):
        self._idle = set(idle)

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
        return changed


class _Making(_Records):

    def __init__(self, options: object | None = None):
        super().__init__()
        self.made: list[Transformer] = []
        self._options = options

    def run(
        self,
        transformer: type[Transformer],
        make: Callable[[], Transformer],
        visit: Callable[[Transformer], bool],
    ) -> bool:
        spare = make()
        handed = make()
        if self._options is not None:
            handed.options = self._options
        self.made.extend((spare, handed))
        changed = visit(handed)
        if not changed:
            self._idle.add(transformer)
        return changed


class _ObservedInABlock(_Records):

    def __init__(self):
        super().__init__()
        self.inside = False

    @contextlib.contextmanager
    def observing(self) -> Generator[None, None, None]:
        self.inside = True
        try:
            yield
        finally:
            self.inside = False


class _NotingWhereItIsCalled(PipelineObserver):

    def __init__(self, records: _ObservedInABlock):
        self.records = records
        self.calls: list[tuple[str, bool]] = []

    def before(self, group: str, transformer: type[Transformer], ast: Node) -> None:
        self.calls.append(('before', self.records.inside))

    def after(self, group: str, transformer: type[Transformer], ast: Node, changed: bool) -> None:
        self.calls.append(('after', self.records.inside))


class _Cache:

    def invalidate(self) -> None:
        pass


class _StampOptions(Transformer):

    def visit__MockNode(self, node: _MockNode):
        key = str(self.options)
        if key not in node.counters:
            node.counters[key] = 1
            self.mark_changed()


class TestPassRecords(unittest.TestCase):

    def test_the_records_make_objects_of_a_pass_that_hold_the_cache_and_the_options_of_the_run(self):
        cache = _Cache()
        records = _Making()
        TransformerGroup('g', _ChangeN(1)).run(_MockNode(), models=cache, options='run', records=records)
        self.assertEqual(len({id(made) for made in records.made}), len(records.made))
        self.assertEqual({(id(made.models), made.options) for made in records.made}, {(id(cache), 'run')})

    def test_a_run_is_made_with_the_object_the_records_hand_back(self):
        node = _MockNode()
        ledger = _EventLedger()
        TransformerGroup('g', _StampOptions).run(node, options='run', observer=ledger, records=_Making('handed'))
        self.assertEqual(node.counters, {'handed': 1})
        self.assertEqual([event[4] for event in ledger.events if event[0] == 'after'], [True, False])

    def test_the_observer_is_called_in_the_block_the_records_give_it_and_the_pass_runs_outside_that_block(self):
        records = _ObservedInABlock()
        observer = _NotingWhereItIsCalled(records)
        ran: list[bool] = []

        class _NotingWhereItRuns(Transformer):
            def visit__MockNode(self, node: _MockNode):
                ran.append(records.inside)

        TransformerGroup('g', _NotingWhereItRuns).run(_MockNode(), observer=observer, records=records)
        self.assertEqual(observer.calls, [('before', True), ('after', True)])
        self.assertEqual(ran, [False])

    def test_a_pass_the_records_call_idle_is_not_run_and_not_observed(self):
        node = _MockNode()
        ledger = _EventLedger()
        idle = _ChangeN(1, 'idle')
        busy = _ChangeN(1, 'busy')
        TransformerGroup('g', idle, busy).run(node, observer=ledger, records=_Records(idle))
        self.assertEqual(node.counters, {'busy': 1})
        self.assertEqual({event[2] for event in ledger.events}, {busy})

    def test_a_group_whose_passes_all_have_nothing_to_do_reports_no_change(self):
        first = _ChangeN(1, 'first')
        second = _ChangeN(1, 'second')
        self.assertEqual(TransformerGroup('g', first, second).run(_MockNode(), records=_Records(first, second)), (False, 0))

    def test_the_pipeline_hands_its_records_to_every_group(self):
        node = _MockNode()
        first = _ChangeN(1, 'first')
        second = _ChangeN(1, 'second')
        pipeline = DeobfuscationPipeline([TransformerGroup('a', first), TransformerGroup('b', second)])
        self.assertEqual(pipeline.run(node, initial_steps=3, records=_Records(first, second)), 3)
        self.assertEqual(node.counters, {})

    def test_records_kept_across_two_pipeline_runs_run_no_pass_in_the_second(self):
        node = _MockNode()
        ledger = _EventLedger()
        records = _Records()
        pipeline = DeobfuscationPipeline([TransformerGroup('a', _ChangeN(2, 'a')), TransformerGroup('b', _ChangeN(1, 'b'))])
        self.assertEqual(pipeline.run(node, records=records), 3)
        self.assertEqual(pipeline.run(node, observer=ledger, records=records), 0)
        self.assertEqual(ledger.events, [])
