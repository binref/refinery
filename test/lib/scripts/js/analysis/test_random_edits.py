from __future__ import annotations

from typing import Callable
from unittest import mock

from test.lib.scripts.js import readguard
from test.lib.scripts.js.analysis.editgen import (
    BINDINGS_AND_THE_GLOBAL_OBJECT,
    BLOCK_FUNCTIONS_IN_WITH_AND_EVAL,
    BUILT_INS_HANDED_AND_RETURNED,
    CALLS_WRITES_AND_CLOSURES,
    CLASSES_TABLES_AND_THE_HOST,
    EditRun,
    Vocabulary,
    summaries_settle_by_round_robin,
)
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts.js.analysis.cache import ModelCache

_STEPS = 8


def _agree(vocabulary: Vocabulary, first: int, check: Callable[[ModelCache], None] | None = None) -> None:
    for seed in range(first, first + 100):
        run = EditRun(vocabulary, seed, check=check)
        try:
            run.play(_STEPS)
        except Exception as error:
            raise AssertionError(run.report()) from error


class TestAnalysesKeptAcrossRandomEditsOfBindingsAndTheGlobalObject(KeptAnalysisTest):

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 0)

    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 100)

    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 200)

    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 300)

    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 400)

    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 500)


class TestAnalysesKeptAcrossRandomEditsOfBuiltInsHandedAndReturned(KeptAnalysisTest):

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 0)

    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 100)

    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 200)

    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 300)

    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 400)

    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 500)


class TestAnalysesKeptAcrossRandomEditsOfClassesTablesAndTheHost(KeptAnalysisTest):

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 0, summaries_settle_by_round_robin)

    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 100, summaries_settle_by_round_robin)

    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 200, summaries_settle_by_round_robin)

    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 300, summaries_settle_by_round_robin)

    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 400, summaries_settle_by_round_robin)

    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 500, summaries_settle_by_round_robin)


class TestAnalysesKeptAcrossRandomEditsOfBlockFunctionsInWithAndEval(KeptAnalysisTest):

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 0)

    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 100)

    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 200)

    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 300)

    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 400)

    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 500)


class TestAnalysesKeptAcrossRandomEditsOfCallsWritesAndClosures(KeptAnalysisTest):

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 0, summaries_settle_by_round_robin)

    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 100, summaries_settle_by_round_robin)

    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 200, summaries_settle_by_round_robin)

    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 300, summaries_settle_by_round_robin)

    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 400, summaries_settle_by_round_robin)

    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 500, summaries_settle_by_round_robin)


class TestAnalysesKeptAcrossRandomEditsWhileTheModelsKeepTheAnswersTheirUnitsShare(KeptAnalysisTest):

    def test_seeds_0_to_99_of_calls_writes_and_closures_agree_with_analyses_built_from_scratch(self):
        with mock.patch.object(readguard, 'checking', [False]):
            _agree(CALLS_WRITES_AND_CLOSURES, 0)


class TestAnalysesKeptAcrossTheRandomEditsThatFoundADefect(KeptAnalysisTest):

    def test_removing_a_function_reported_before_the_static_block_it_holds_agrees_with_analyses_built_from_scratch(self):
        EditRun(CLASSES_TABLES_AND_THE_HOST, 1282).play(_STEPS)
