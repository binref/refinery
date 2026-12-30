from __future__ import annotations

import contextlib
import random

from typing import Callable, Generator
from unittest import mock

import pytest

from test import skipped_without_kept_looks
from test.lib.scripts.js import readguard
from test.lib.scripts.js.analysis.editgen import (
    BINDINGS_AND_THE_GLOBAL_OBJECT,
    BLOCK_FUNCTIONS_IN_WITH_AND_EVAL,
    BUILT_INS_HANDED_AND_RETURNED,
    CALLS_WRITES_AND_CLOSURES,
    CLASSES_TABLES_AND_THE_HOST,
    EditRun,
    Vocabulary,
    edit,
    program,
    summaries_settle_by_round_robin,
)
from test.lib.scripts.js.run import deobfuscate_with_only
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import Node, tree_root
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.model import is_unread_source, opaque_global_write
from refinery.lib.scripts.js.analysis.tampering import TamperingModel
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    JsCallExpression,
    JsImportDeclaration,
    JsMemberExpression,
    JsScript,
    JsWithStatement,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser

_STEPS = 8


def _the_facts_the_built_ins_check_reads_are_what_a_walk_of_the_tree_finds(cache: ModelCache) -> None:
    model = cache.model
    nodes = list(cache.root.walk())
    unorderable = any(
        isinstance(node, (JsImportDeclaration, JsWithStatement)) or is_unread_source(node)
        for node in nodes
    )
    if model.has_unorderable_construct() != unorderable:
        raise AssertionError('the model and a walk of the tree disagree on what no ordering places')
    stores = model.opaque_global_write_sites()
    if stores is None:
        return

    def may_be_the_global_object(node: Node | None) -> bool:
        return node is not None and (model.scope_of(node) is None or model.may_be_the_global_object(node))

    walked = {
        id(node) for node in nodes
        if isinstance(node, JsMemberExpression) and opaque_global_write(node, may_be_the_global_object)
    }
    if walked != {id(store) for store in stores}:
        raise AssertionError('the model and a walk of the tree disagree on the stores under unknown keys')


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

    @pytest.mark.exhaustive
    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 100)

    @pytest.mark.exhaustive
    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 200)

    @pytest.mark.exhaustive
    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 300)

    @pytest.mark.exhaustive
    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 400)

    @pytest.mark.exhaustive
    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 500)


class TestAnalysesKeptAcrossRandomEditsOfBuiltInsHandedAndReturned(KeptAnalysisTest):

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 0)

    @pytest.mark.exhaustive
    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 100)

    @pytest.mark.exhaustive
    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 200)

    @pytest.mark.exhaustive
    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 300)

    @pytest.mark.exhaustive
    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 400)

    @pytest.mark.exhaustive
    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch(self):
        _agree(BUILT_INS_HANDED_AND_RETURNED, 500)


class TestAnalysesKeptAcrossRandomEditsOfClassesTablesAndTheHost(KeptAnalysisTest):

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 0, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 100, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 200, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 300, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 400, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CLASSES_TABLES_AND_THE_HOST, 500, summaries_settle_by_round_robin)


class TestAnalysesKeptAcrossRandomEditsOfBlockFunctionsInWithAndEval(KeptAnalysisTest):

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 0)

    @pytest.mark.exhaustive
    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 100)

    @pytest.mark.exhaustive
    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 200)

    @pytest.mark.exhaustive
    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 300)

    @pytest.mark.exhaustive
    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 400)

    @pytest.mark.exhaustive
    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 500)


class TestAnalysesKeptAcrossRandomEditsOfCallsWritesAndClosures(KeptAnalysisTest):

    def test_seeds_0_to_99_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 0, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_100_to_199_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 100, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_200_to_299_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 200, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_300_to_399_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 300, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_400_to_499_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 400, summaries_settle_by_round_robin)

    @pytest.mark.exhaustive
    def test_seeds_500_to_599_agree_with_analyses_built_from_scratch_and_with_a_round_robin(self):
        _agree(CALLS_WRITES_AND_CLOSURES, 500, summaries_settle_by_round_robin)


class TestAnalysesKeptAcrossRandomEditsWhileTheModelsKeepTheAnswersTheirUnitsShare(KeptAnalysisTest):

    def test_seeds_0_to_99_of_calls_writes_and_closures_agree_with_analyses_built_from_scratch(self):
        with mock.patch.object(readguard, 'checking', [False]):
            _agree(CALLS_WRITES_AND_CLOSURES, 0)


class TestTheFactsTheBuiltInsCheckReadsAreWhatAWalkOfTheTreeFindsAcrossRandomEdits(KeptAnalysisTest):

    def test_seeds_0_to_99_of_bindings_and_the_global_object(self):
        _agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 0, _the_facts_the_built_ins_check_reads_are_what_a_walk_of_the_tree_finds)

    def test_seeds_0_to_99_of_block_functions_in_with_and_eval(self):
        _agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 0, _the_facts_the_built_ins_check_reads_are_what_a_walk_of_the_tree_finds)


_SUSPECTING = DeobfuscationOptions()

_ANSWERED: dict[Node, list[tuple[Node, bool]]] = {}
_LOOKED: list[Node] = []


class _AskingTheBuiltInsCheckAtEveryCall(UnitTransformer):
    asks = True

    def look(self, program: Node, unit: Node) -> None:
        _LOOKED.append(unit)
        _ANSWERED[unit] = []
        self._looked_at = unit
        super().look(program, unit)

    def visit_JsCallExpression(self, node: JsCallExpression):
        root = tree_root(node)
        assert isinstance(root, JsScript)
        _ANSWERED[self._looked_at].append((node, model_cache(self, root).builtins_intact_at(node)))
        return self.generic_visit(node)


def _no_look_is_spared_whose_answers_changed(ast: JsScript) -> int:
    cache = ModelCache(ast, _SUSPECTING)
    scratch = TamperingModel(cache.model, cache.effects, cache.dominance, cache.cycles, cache.described)
    looked = set(_LOOKED)
    units = cache.model.pieces
    compared = 0
    for unit, answers in _ANSWERED.items():
        if unit in looked or unit not in units:
            continue
        for anchor, answer in answers:
            if tree_root(anchor) is not ast:
                continue
            compared += 1
            if scratch.builtins_intact_at(anchor) != answer:
                raise AssertionError(F'a look at a {type(unit).__name__} was spared whose answer at a call changed')
    return compared


@contextlib.contextmanager
def _trials_leaving_the_looks_as_they_were() -> Generator[None, None, None]:
    trial = ModelCache.trial

    @contextlib.contextmanager
    def leaving_the_looks(cache: ModelCache) -> Generator[None, None, None]:
        looked = list(_LOOKED)
        answered = dict(_ANSWERED)
        try:
            with trial(cache):
                yield
        finally:
            _LOOKED[:] = looked
            _ANSWERED.clear()
            _ANSWERED.update(answered)

    with mock.patch.object(ModelCache, 'trial', leaving_the_looks):
        yield


def _looks_asking_the_check_agree(vocabulary: Vocabulary, first: int, count: int) -> None:
    compared = 0
    with _trials_leaving_the_looks_as_they_were():
        for seed in range(first, first + count):
            rng = random.Random(seed)
            source = program(vocabulary, rng)
            ast = JsParser(source).parse()
            steps: list[str] = []
            _ANSWERED.clear()
            try:
                for _ in range(_STEPS):
                    _LOOKED.clear()
                    deobfuscate_with_only(ast, _AskingTheBuiltInsCheckAtEveryCall, options=_SUSPECTING)
                    compared += _no_look_is_spared_whose_answers_changed(ast)
                    steps.append(edit(ast, vocabulary, rng))
            except Exception as error:
                raise AssertionError(F'seed {seed}: {source!r}, edits {steps}') from error
    if not compared:
        raise AssertionError('no answer a look the records spared got was compared with a check built from scratch')


class TestLooksAskingTheBuiltInsCheckAcrossRandomEdits(KeptAnalysisTest):

    @skipped_without_kept_looks
    def test_seeds_0_to_99_of_bindings_and_the_global_object_spare_no_look_whose_answers_changed(self):
        _looks_asking_the_check_agree(BINDINGS_AND_THE_GLOBAL_OBJECT, 0, 100)

    @skipped_without_kept_looks
    def test_seeds_0_to_99_of_block_functions_in_with_and_eval_spare_no_look_whose_answers_changed(self):
        _looks_asking_the_check_agree(BLOCK_FUNCTIONS_IN_WITH_AND_EVAL, 0, 100)


class TestAnalysesKeptAcrossTheRandomEditsThatFoundADefect(KeptAnalysisTest):

    def test_removing_a_function_reported_before_the_static_block_it_holds_agrees_with_analyses_built_from_scratch(self):
        EditRun(CLASSES_TABLES_AND_THE_HOST, 1282).play(_STEPS)
