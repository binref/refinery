from __future__ import annotations

import importlib
import inspect
import pkgutil
import types
import weakref

from typing import AbstractSet, Callable

from test import TestBase, lines_executed, opportunity, skipped_without_kept_looks, skipped_without_pin
from test.lib.scripts.js.deobfuscation.selfcheck_programs import DOUBLE, DOUBLE_42, guarded
from test.lib.scripts.js.deobfuscation.test_a_refuted_speculation import A_WRAPPER_ONLY_THE_SPECULATION_UNWRAPS
from test.lib.scripts.js.deobfuscation.test_array_machines import A_MACHINE_WHOSE_HELPER_CONVERTS_A_FUNCTION_HANDED_ON
from test.lib.scripts.js.deobfuscation.test_lzstrings import STRINGS_COMPRESSED
from test.lib.scripts.js.run import deobfuscate_source
from test.lib.scripts.keptcheck import KeptAnalysisTest, checks

from refinery.lib.scripts import Node, Transformer, _clone_node, set_body, tree_version
from refinery.lib.scripts.js import deobfuscation
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.changes import RunFact
from refinery.lib.scripts.js.analysis.conversions import ConversionSettlement
from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.analysis.intrinsics import UnfollowedWriteRefusals
from refinery.lib.scripts.js.analysis.reads import ReadNotes, noting_the_run
from refinery.lib.scripts.js.deobfuscation import _Run, deobfuscate, lzstrings
from refinery.lib.scripts.js.deobfuscation.passrecords import PassRecordDisagrees
from refinery.lib.scripts.js.model import JsBlockStatement, JsCallExpression, JsExpressionStatement, JsIdentifier, JsScript
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.pipeline import DeobfuscationPipeline, PipelineObserver, TransformerGroup

_SMALL_PROGRAMS = (
    'var a = 1; console.log(2);',
    'function f() { return 1; } console.log(2);',
    'console.log(1), console.log(2);',
    'if (x) console.log(1);',
    'console.log(2);',
)

_A_HASH_GUARD_OVER_A_FUNCTION_KEPT_IN_AN_ARRAY = guarded(DOUBLE, 'double', 42, DOUBLE_42, inspect.cleandoc('''
    var keep = [double];
    console.log(guarded(21), keep.length);
'''))

_A_FUNCTION_HANDED_ON_BESIDE_A_BUILT_IN_HANDED_ON = inspect.cleandoc('''
    var f = function () { return 1; };
    var keep = [f];
    var k = Math.random() < 2 ? 'a' : String(Math.random());
    h([][k]);
    markA(f);
    markB();
    console.log(keep.length);
''')


def _parsed(source: str) -> JsScript:
    return JsParser(source).parse()


def _printed(ast: JsScript) -> str:
    return JsSynthesizer().convert(ast)


class _Runs(PipelineObserver):

    def __init__(self):
        self.started: list[type[Transformer]] = []
        self.ended: list[tuple[type[Transformer], bool]] = []
        self.forks: list[_Runs] = []

    def before(self, group: str, transformer: type[Transformer], ast: Node) -> None:
        self.started.append(transformer)

    def after(self, group: str, transformer: type[Transformer], ast: Node, changed: bool) -> None:
        self.ended.append((transformer, changed))

    def fork(self) -> PipelineObserver:
        fork = _Runs()
        self.forks.append(fork)
        return fork

    @property
    def passes(self) -> list[type[Transformer]]:
        return [*self.started, *(transformer for fork in self.forks for transformer in fork.passes)]

    def until_the_first_change(self) -> list[type[Transformer]]:
        passes: list[type[Transformer]] = []
        for transformer, changed in self.ended:
            passes.append(transformer)
            if changed:
                break
        return passes


def _driven(ast: JsScript, *transformers: type[Transformer], observer: PipelineObserver | None = None) -> int:
    pipeline = DeobfuscationPipeline([TransformerGroup('probe', *transformers)])
    return _Run.over(ast, DeobfuscationOptions(trust_eval=True), pipeline=pipeline).deobfuscated(observer)


def _call_of(statement: Node, name: str) -> JsCallExpression | None:
    if not isinstance(statement, JsExpressionStatement):
        return None
    call = statement.expression
    if not isinstance(call, JsCallExpression) or not isinstance(call.callee, JsIdentifier):
        return None
    return call if call.callee.name == name else None


def _calls_of(script: JsScript, name: str) -> list[JsCallExpression]:
    return [call for statement in script.body if (call := _call_of(statement, name)) is not None]


def _without(transformer: Transformer, script: JsScript, *names: str) -> None:
    set_body(script, [statement for statement in script.body if not any(_call_of(statement, name) for name in names)])
    transformer.mark_changed()


def _conversion_untouched(transformer: Transformer, script: JsScript, call: JsCallExpression) -> bool:
    models = model_cache(transformer, script)
    name = call.arguments[0]
    if not isinstance(name, JsIdentifier):
        return False
    function = models.model.singular_value(models.model.resolve(name))
    return function is not None and models.effects.function_conversion_untouched(function, (name,))


class _ReadingTheModel(Transformer):

    def visit_JsScript(self, node: JsScript):
        model_cache(self, node).model
        return None


class _FoldingWhereTheTreeIsSettledAndTheWritesFollowed(Transformer):

    def visit_JsScript(self, node: JsScript):
        for call in _calls_of(node, 'markA'):
            if _conversion_untouched(self, node, call) and model_cache(self, node).effects.builtin_writes_followed():
                _without(self, node, 'markA', 'h')
        return None


class _FoldingWhereTheWritesAreFollowed(Transformer):

    def visit_JsScript(self, node: JsScript):
        if _calls_of(node, 'markB') and model_cache(self, node).effects.builtin_writes_followed():
            _without(self, node, 'markB', 'h')
        return None


class _KeepingTwoVerdicts(Transformer):

    def visit_JsScript(self, node: JsScript):
        models = model_cache(self, node)
        kept = models.beside('_effects', _KeepingTwoVerdicts, dict)
        for call in _calls_of(node, 'markA'):
            if 'A' not in kept:
                kept['A'] = _conversion_untouched(self, node, call)
            if kept['A']:
                _without(self, node, 'markA')
                return None
        if _calls_of(node, 'markB'):
            if 'B' not in kept:
                kept['B'] = models.effects.builtin_writes_followed()
            if kept['B']:
                _without(self, node, 'markB', 'h')
        return None


class _FillingAStore(Transformer):

    def visit_JsScript(self, node: JsScript):
        models = model_cache(self, node)
        kept = models.beside('_effects', _FillingAStore, dict)
        if 'followed' not in kept:
            kept['followed'] = models.effects.builtin_writes_followed()
        return None


class _FoldingFromTheStore(Transformer):

    def visit_JsScript(self, node: JsScript):
        models = model_cache(self, node)
        kept = models.beside('_effects', _FillingAStore, dict)
        if 'followed' not in kept:
            kept['followed'] = models.effects.builtin_writes_followed()
        if _calls_of(node, 'markB') and kept['followed']:
            _without(self, node, 'markB', 'h')
        return None


class _FoldingFromAStoreItNeverFills(Transformer):

    def visit_JsScript(self, node: JsScript):
        kept = model_cache(self, node).beside('_effects', _FillingAStore, dict)
        if _calls_of(node, 'markB') and kept.get('followed'):
            _without(self, node, 'markB', 'h')
        return None


class _PassFailure(Exception):
    pass


class TestASecondCallOverTheTreeTheFirstCallLeft(TestBase):

    @skipped_without_kept_looks
    def test_runs_no_pass(self):
        sources = (
            *_SMALL_PROGRAMS,
            _A_HASH_GUARD_OVER_A_FUNCTION_KEPT_IN_AN_ARRAY,
            A_MACHINE_WHOSE_HELPER_CONVERTS_A_FUNCTION_HANDED_ON,
            _A_FUNCTION_HANDED_ON_BESIDE_A_BUILT_IN_HANDED_ON,
        )
        for source in sources:
            with self.subTest(source=source), checks(on=False):
                ast = _parsed(source)
                deobfuscate(ast)
                runs = _Runs()
                deobfuscate(ast, observer=runs)
                self.assertEqual(runs.passes, [])

    @opportunity
    def test_runs_no_pass_where_the_first_call_undid_its_speculation(self):
        ast = _parsed(A_WRAPPER_ONLY_THE_SPECULATION_UNWRAPS)
        with checks(on=False):
            deobfuscate(ast)
            runs = _Runs()
            deobfuscate(ast, observer=runs)
        self.assertEqual(runs.passes, [])

    @skipped_without_kept_looks
    @skipped_without_pin
    def test_does_work_that_does_not_grow_with_the_program(self):
        def work(count: int) -> int:
            functions = ''.join(F'function u{index}() {{ return {index}; }}\n' for index in range(count))
            statements = ''.join(F'console.log({index});\n' for index in range(count))
            ast = _parsed(functions + statements)
            deobfuscate(ast)
            return lines_executed(lambda: deobfuscate(ast))
        with checks(on=False):
            self.assertWorkDoesNotGrow(work, 20)

    def test_changes_nothing_after_a_fold_that_waits_for_the_settled_tree(self):
        for source in (_A_HASH_GUARD_OVER_A_FUNCTION_KEPT_IN_AN_ARRAY, A_MACHINE_WHOSE_HELPER_CONVERTS_A_FUNCTION_HANDED_ON):
            with self.subTest(source=source):
                ast = _parsed(source)
                deobfuscate(ast, trust_eval=True)
                printed = _printed(ast)
                self.assertEqual(deobfuscate(ast, trust_eval=True), 0)
                self.assertEqual(_printed(ast), printed)

    def test_under_other_options_runs_every_pass_the_first_call_ran(self):
        ast = _parsed(_A_HASH_GUARD_OVER_A_FUNCTION_KEPT_IN_AN_ARRAY)
        first = _Runs()
        deobfuscate(ast, observer=first)
        again = _Runs()
        deobfuscate(ast, trust_eval=True, observer=again)
        self.assertEqual(set(again.passes), set(first.passes))


class TestASecondCallAfterAnEdit(TestBase):

    def test_makes_the_fold_the_edit_allows(self):
        ast = _parsed('console.log(1);')
        deobfuscate(ast)
        added = _parsed('var s = "a" + "b"; console.log(s);')
        set_body(ast, [*ast.body, *added.body])
        deobfuscate(ast)
        self.assertEqual(_printed(ast), deobfuscate_source('console.log(1); var s = "a" + "b"; console.log(s);'))


class TestACopyOfADeobfuscatedTree(TestBase):

    def test_is_looked_at_by_every_pass_the_first_call_ran(self):
        ast = _parsed(_A_HASH_GUARD_OVER_A_FUNCTION_KEPT_IN_AN_ARRAY)
        first = _Runs()
        deobfuscate(ast, observer=first)
        again = _Runs()
        deobfuscate(_clone_node(ast), observer=again)
        self.assertEqual(set(again.passes), set(first.passes))


class TestAPassThatRaised(TestBase):

    def test_is_run_again_on_the_same_tree(self):
        failures = [_PassFailure()]

        class _RaisingOnce(Transformer):
            def visit_JsScript(self, node: JsScript):
                if failures:
                    raise failures.pop()
                return None

        ast = _parsed('console.log(1);')
        with self.assertRaises(_PassFailure):
            _driven(ast, _ReadingTheModel, _RaisingOnce)
        runs = _Runs()
        _driven(ast, _ReadingTheModel, _RaisingOnce, observer=runs)
        self.assertIn(_RaisingOnce, runs.passes)


class TestAPassThatEditsTheTreeWithoutReportingIt(TestBase):

    def test_is_run_by_a_later_call_on_the_tree_it_left(self):
        removed: list[str] = []

        class _ReportingEveryRemovalButTheFirst(Transformer):
            def visit_JsScript(self, node: JsScript):
                for name in ('a', 'b'):
                    if _calls_of(node, name):
                        set_body(node, [statement for statement in node.body if _call_of(statement, name) is None])
                        if removed:
                            self.mark_changed()
                        removed.append(name)
                        return None
                return None

        ast = _parsed('a(); b(); c();')
        with checks(on=False):
            _driven(ast, _ReportingEveryRemovalButTheFirst)
            _driven(ast, _ReportingEveryRemovalButTheFirst)
        self.assertEqual(_printed(ast), 'c();')


class TestAPassThatAsksThroughAModelMadeOutsideTheRun(TestBase):

    def test_makes_no_call_run_again_assuming_the_writes_are_followed(self):
        class _AskingThroughAModelMadeOutsideTheRun(Transformer):
            def visit_JsScript(self, node: JsScript):
                ModelCache(node, self.options).effects.builtin_writes_followed()
                return None

        ast = _parsed(_A_FUNCTION_HANDED_ON_BESIDE_A_BUILT_IN_HANDED_ON)
        first = _Runs()
        again = _Runs()
        with checks(on=False):
            _driven(ast, _AskingThroughAModelMadeOutsideTheRun, observer=first)
            _driven(ast, _AskingThroughAModelMadeOutsideTheRun, observer=again)
        self.assertEqual((len(first.forks), len(again.forks)), (0, 0))


class TestAFoldThatNeedsTheSettledTreeAndTheWritesFollowed(TestBase):

    def test_is_made(self):
        ast = _parsed(_A_FUNCTION_HANDED_ON_BESIDE_A_BUILT_IN_HANDED_ON)
        _driven(ast, _FoldingWhereTheTreeIsSettledAndTheWritesFollowed)
        self.assertNotIn('markA', _printed(ast))


class TestTheRunAssumingTheWritesAreFollowed(TestBase):

    def test_runs_only_the_passes_that_read_about_the_run_until_one_changes_the_tree(self):
        ast = _parsed(_A_FUNCTION_HANDED_ON_BESIDE_A_BUILT_IN_HANDED_ON)
        runs = _Runs()
        with checks(on=False):
            _driven(ast, _ReadingTheModel, _FoldingWhereTheWritesAreFollowed, observer=runs)
        self.assertEqual(len(runs.forks), 1)
        self.assertEqual(runs.forks[0].until_the_first_change(), [_FoldingWhereTheWritesAreFollowed])
        self.assertNotIn('markB', _printed(ast))


def _run_facts(ask: Callable[[], object]) -> tuple[object, AbstractSet[RunFact]]:
    notes = ReadNotes()
    with noting_the_run(notes):
        answer = ask()
    return answer, {fact for fact in notes.flattened().facts if isinstance(fact, RunFact)}


class TestTheQuestionsAboutTheRun(TestBase):

    def test_a_run_asking_whether_the_scan_follows_every_write_notes_the_answer_it_got(self):
        for source, followed in (
            ('console.log([1, 2].join());', True),
            ('function tamper(f) { [].constructor.prototype[k()] = f; } console.log([1, 2].join());', False),
        ):
            with self.subTest(source=source):
                cache = ModelCache(_parsed(source), refusals=UnfollowedWriteRefusals())
                answer, facts = _run_facts(cache.effects.builtin_writes_followed)
                self.assertEqual(answer, followed)
                self.assertEqual(facts & {RunFact.FOLLOWED, RunFact.UNFOLLOWED}, {RunFact.FOLLOWED if followed else RunFact.UNFOLLOWED})

    def test_a_run_asking_whether_the_tree_is_the_settled_one_notes_the_answer_it_got(self):
        for settled in (True, False):
            with self.subTest(settled=settled):
                script = _parsed('console.log(1);')
                settlement = ConversionSettlement()
                if settled:
                    settlement.settle(tree_version(script))
                cache = ModelCache(script, settlement=settlement)
                answer, facts = _run_facts(lambda: cache.records.settled(tree_version(script)))
                self.assertEqual(answer, settled)
                self.assertEqual(facts, {RunFact.SETTLED if settled else RunFact.UNSETTLED})

    def test_a_run_told_that_a_fold_waits_for_the_settled_tree_notes_whether_the_tree_was_the_settled_one(self):
        for settled in (True, False):
            with self.subTest(settled=settled):
                script = _parsed('console.log(1);')
                settlement = ConversionSettlement()
                if settled:
                    settlement.settle(tree_version(script))
                cache = ModelCache(script, settlement=settlement)
                _, facts = _run_facts(lambda: cache.records.defer(tree_version(script)))
                self.assertEqual(facts, {RunFact.SETTLED if settled else RunFact.UNSETTLED, RunFact.DEFERRED})


class TestAStoreBesideAModel(TestBase):

    def test_does_not_outlive_the_state_of_the_run_it_was_filled_under(self):
        ast = _parsed(_A_FUNCTION_HANDED_ON_BESIDE_A_BUILT_IN_HANDED_ON)
        _driven(ast, _KeepingTwoVerdicts)
        printed = _printed(ast)
        self.assertNotIn('markA', printed)
        self.assertNotIn('markB', printed)

    def test_hands_a_question_about_the_run_another_pass_asked_filling_it_to_the_pass_taking_it(self):
        ast = _parsed(_A_FUNCTION_HANDED_ON_BESIDE_A_BUILT_IN_HANDED_ON)
        _driven(ast, _FillingAStore, _FoldingFromTheStore)
        self.assertNotIn('markB', _printed(ast))


class TestAProgramHoldingTheLzStringLibrary(TestBase):

    @staticmethod
    def _deobfuscated(ast: JsScript) -> str:
        deobfuscate(ast, execution=ExecutionModel.module, environment=HostEnvironment.node, trust_eval=True)
        return _printed(ast)

    def test_prints_after_a_second_call_what_it_printed_after_the_first(self):
        ast = _parsed(STRINGS_COMPRESSED)
        printed = self._deobfuscated(ast)
        self.assertNotIn('.decompressFromUTF16("', printed)
        self.assertEqual(self._deobfuscated(ast), printed)


class TestAnEditThatAChangeElsewhereMadePossible(TestBase):

    def test_a_call_whose_function_reads_a_table_another_pass_simplified_is_replaced_by_its_value(self):
        self.assertEqual(
            deobfuscate_source(inspect.cleandoc('''
                var head = 'be';
                var table = ['alpha', head + 'ta', 'gamma'];
                function accessor(i) { return table[i]; }
                function show(x) { console.log(x, accessor(1)); }
                show(document.title);
            ''')),
            inspect.cleandoc('''
                function show(x) {
                  console.log(x, 'beta');
                }
                show(document.title);
            '''),
        )

    def test_a_constant_read_in_a_function_is_put_in_place_once_the_call_of_it_before_the_constant_is_set_went(self):
        self.assertEqual(
            deobfuscate_source(inspect.cleandoc('''
                function reader(k) { console.log(k); return table[1] + k; }
                function early() { console.log('start'); var flag = 0; if (flag) { var alias = reader; alias(0); } }
                early();
                var table = [5, 6, 7];
                console.log(reader(1), reader(2));
            ''')),
            inspect.cleandoc('''
                function reader(k) {
                  console.log(k);
                  return 6 + k;
                }
                console.log('start');
                console.log(reader(1), reader(2));
            '''),
        )

    def test_a_rest_array_is_unpacked_once_the_function_a_slot_holds_no_longer_reads_this(self):
        self.assertEqual(
            deobfuscate_source(inspect.cleandoc('''
                var c = false;
                var f = function (...s) {
                  s.length = 1;
                  s[1] = function () { if (c) { return this.length; } return 7; };
                  return s[1]() + s[0];
                };
                console.log(f(5));
            ''')),
            'console.log(12);',
        )

    def test_a_namespace_is_flattened_once_the_binding_of_the_same_name_in_a_function_reading_it_went(self):
        self.assertEqual(
            deobfuscate_source(inspect.cleandoc('''
                var NS = {};
                NS.p = 2;
                function f() { var p = 1; return NS.p; }
                console.log(f());
            ''')),
            'console.log(2);',
        )


def _what_the_modules_of_the_passes_hold() -> dict[str, object]:
    held: dict[str, object] = {}
    for info in pkgutil.walk_packages(deobfuscation.__path__, F'{deobfuscation.__name__}.'):
        module = importlib.import_module(info.name)
        for name, value in vars(module).items():
            if value is lzstrings._WRITTEN or isinstance(value, types.ModuleType):
                continue
            if isinstance(value, (weakref.WeakKeyDictionary, weakref.WeakValueDictionary, weakref.WeakSet)):
                held[F'{info.name}.{name}'] = len(value)
            elif type(value) in (dict, list, set):
                held[F'{info.name}.{name}'] = type(value)(value)
    return held


class TestADeobfuscation(TestBase):

    def test_leaves_the_modules_of_the_passes_holding_what_they_held_the_library_list_of_the_lz_pass_aside(self):
        before = _what_the_modules_of_the_passes_hold()
        sources = (
            _A_HASH_GUARD_OVER_A_FUNCTION_KEPT_IN_AN_ARRAY,
            A_MACHINE_WHOSE_HELPER_CONVERTS_A_FUNCTION_HANDED_ON,
            _A_FUNCTION_HANDED_ON_BESIDE_A_BUILT_IN_HANDED_ON,
        )
        for source in sources:
            deobfuscate(_parsed(source), trust_eval=True)
        self.assertEqual(_what_the_modules_of_the_passes_hold(), before)


class TestThePassCheck(KeptAnalysisTest):

    def test_passes_the_passes_that_keep_to_their_records(self):
        pipelines = (
            (_FoldingWhereTheTreeIsSettledAndTheWritesFollowed,),
            (_ReadingTheModel, _FoldingWhereTheWritesAreFollowed),
            (_KeepingTwoVerdicts,),
            (_FillingAStore, _FoldingFromTheStore),
        )
        for transformers in pipelines:
            with self.subTest(transformers=[transformer.__name__ for transformer in transformers]):
                ast = _parsed(_A_FUNCTION_HANDED_ON_BESIDE_A_BUILT_IN_HANDED_ON)
                _driven(ast, *transformers)
                _driven(ast, *transformers)

    def test_refuses_a_pass_that_changes_the_tree_on_its_second_look(self):
        looks: list[None] = []

        class _ChangingOnItsSecondLook(Transformer):
            def visit_JsScript(self, node: JsScript):
                looks.append(None)
                if len(looks) == 2:
                    _without(self, node, 'markB')
                return None

        ast = _parsed('console.log(1); markB();')
        _driven(ast, _ChangingOnItsSecondLook)
        with self.assertRaises(PassRecordDisagrees):
            _driven(ast, _ChangingOnItsSecondLook)

    def test_refuses_a_pass_that_keeps_its_answer_about_the_run_in_its_module(self):
        answers: list[bool] = []

        class _AskingOnItsFirstLookOnly(Transformer):
            def visit_JsScript(self, node: JsScript):
                if not answers:
                    answers.append(model_cache(self, node).effects.builtin_writes_followed())
                return None

        ast = _parsed('console.log(1);')
        _driven(ast, _AskingOnItsFirstLookOnly)
        with self.assertRaises(PassRecordDisagrees):
            _driven(ast, _AskingOnItsFirstLookOnly)

    def test_refuses_a_pass_that_reads_a_store_it_never_fills(self):
        ast = _parsed('console.log(1); markB();')
        _driven(ast, _FillingAStore, _FoldingFromAStoreItNeverFills)
        with self.assertRaises(PassRecordDisagrees):
            _driven(ast, _FillingAStore, _FoldingFromAStoreItNeverFills)

    def test_refuses_a_pass_that_adds_a_statement_to_a_list_in_place(self):
        class _AddingInPlace(Transformer):
            def visit_JsScript(self, node: JsScript):
                if not _calls_of(node, 'extra'):
                    node.body.append(_parsed('extra();').body[0])
                return None

        with self.assertRaises(PassRecordDisagrees):
            _driven(_parsed('console.log(1);'), _AddingInPlace)

    def test_refuses_a_pass_that_moves_a_statement_out_of_its_block_in_place(self):
        class _MovingOutOfABlockInPlace(Transformer):
            def visit_JsScript(self, node: JsScript):
                block = node.body[0]
                if isinstance(block, JsBlockStatement) and block.body:
                    node.body.insert(0, block.body.pop(0))
                return None

        with self.assertRaises(PassRecordDisagrees):
            _driven(_parsed('{ a(); } b();'), _MovingOutOfABlockInPlace)

    def test_refuses_a_pass_that_breaks_its_promise_to_need_no_second_run(self):
        class _RemovingOneCallPerRun(Transformer):
            self_converging = True

            def visit_JsScript(self, node: JsScript):
                calls = _calls_of(node, 'markB')
                if calls:
                    set_body(node, [statement for statement in node.body if _call_of(statement, 'markB') is not calls[0]])
                    self.mark_changed()
                return None

        with self.assertRaises(PassRecordDisagrees):
            _driven(_parsed('markB(); markB(); console.log(1);'), _RemovingOneCallPerRun)
