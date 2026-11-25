from __future__ import annotations

from test.lib.scripts.js.analysis.editgen import BINDINGS_AND_THE_GLOBAL_OBJECT, EditRun, Vocabulary
from test.lib.scripts.keptcheck import KeptAnalysisTest

_STEPS = 8


class TestAnalysesKeptAcrossRandomEditsOfBindingsAndTheGlobalObject(KeptAnalysisTest):

    def _agree(self, vocabulary: Vocabulary, first: int) -> None:
        for seed in range(first, first + 100):
            run = EditRun(vocabulary, seed)
            try:
                run.play(_STEPS)
            except Exception as error:
                raise AssertionError(run.report()) from error

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch(self):
        self._agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 0)

    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch(self):
        self._agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 100)

    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch(self):
        self._agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 200)

    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch(self):
        self._agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 300)

    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch(self):
        self._agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 400)

    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch(self):
        self._agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 500)
