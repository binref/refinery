from __future__ import annotations

import gc
import inspect
import weakref

from unittest import mock

from test import TestBase, a_property_of_the_kept_looks_themselves, lines_executed
from test.lib.scripts.keptcheck import checks

from refinery.lib import scripts
from refinery.lib.scripts import Node, Transformer, _clone_node, _replace_in_parent, set_child_list, set_value
from refinery.lib.scripts import unitpass as neutral_unitpass
from refinery.lib.scripts.analysis import units as units_module
from refinery.lib.scripts.js.analysis import assembly
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.conversions import ConversionSettlement
from refinery.lib.scripts.js.analysis.reads import ReadKind
from refinery.lib.scripts.js.deobfuscation import _Run, passrecords
from refinery.lib.scripts.js.deobfuscation.helpers import make_numeric_literal, make_string_literal
from refinery.lib.scripts.js.deobfuscation import unitpass as js_unitpass
from refinery.lib.scripts.js.deobfuscation.passrecords import JsPassRecords, PassRecordDisagrees, UnitPassRefused
from refinery.lib.scripts.js.deobfuscation.unitpass import UnitTransformer
from refinery.lib.scripts.js.model import (
    JsBinaryExpression,
    JsCallExpression,
    JsFunctionDeclaration,
    JsIdentifier,
    JsNumericLiteral,
    JsReturnStatement,
    JsScript,
    JsStringLiteral,
    JsVariableDeclaration,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.pipeline import DeobfuscationPipeline, TransformerGroup
from refinery.lib.scripts.unitpass import Reach

_LOOKS: list[str] = []

_THREE_FUNCTIONS = 'function f() { return 1; } function g() { return 2; } function h() { return 3; }'

_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING = (
    "function tamper(f) { [].constructor.prototype.join = f; }"
    " function waits() { return 'later'; }"
    " function plain() { return 1; }"
    " console.log(waits(), plain());"
)


def _parsed(source: str) -> JsScript:
    return JsParser(inspect.cleandoc(source)).parse()


def _printed(ast: Node) -> str:
    return ' '.join(JsSynthesizer().convert(ast).split())


def _driven(ast: JsScript, *transformers: type[Transformer], options: DeobfuscationOptions | None = None) -> JsScript:
    pipeline = DeobfuscationPipeline([TransformerGroup('probe', *transformers)])
    _Run.over(ast, options or DeobfuscationOptions(trust_eval=True), pipeline=pipeline).deobfuscated(None)
    return ast


def _looks_of(ast: JsScript, *transformers: type[Transformer], options: DeobfuscationOptions | None = None) -> list[str]:
    _LOOKS.clear()
    with checks(on=False):
        _driven(ast, *transformers, options=options)
    return list(_LOOKS)


def _named(root: Node, name: str) -> JsFunctionDeclaration:
    return next(node for node in root.walk() if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name)


def _name(unit: Node) -> str:
    if isinstance(unit, JsFunctionDeclaration) and unit.id is not None:
        return unit.id.name
    if unit.parent is None:
        return 'program'
    return type(unit).__name__


def _literal_in(root: Node, name: str) -> JsNumericLiteral:
    return next(node for node in _named(root, name).walk() if isinstance(node, JsNumericLiteral))


def _models(transformer: Transformer, node: Node) -> ModelCache:
    root = scripts.tree_root(node)
    assert isinstance(root, JsScript)
    return model_cache(transformer, root)


def _string_returned(node: JsReturnStatement, value: str) -> bool:
    argument = node.argument
    return isinstance(argument, JsStringLiteral) and argument.value == value


def _now() -> JsReturnStatement:
    return JsReturnStatement(argument=make_string_literal('now'))


def _number(value: float) -> JsNumericLiteral:
    literal = make_numeric_literal(value)
    assert literal is not None
    return literal


class _Recording(UnitTransformer):

    def look(self, program: Node, unit: Node) -> None:
        _LOOKS.append(_name(unit))
        super().look(program, unit)


class _LookingAtEveryUnit(_Recording):
    pass


class _ReadingNestedUnits(_Recording):
    reach = Reach.NESTED


class _ReadingUnitsAround(_Recording):
    reach = Reach.AROUND


class _ReadingTheValuesOfItsNames(_Recording):
    asks = True
    kinds = frozenset({ReadKind.VALUES})


class _AskingInFWhetherCounterIsRead(_Recording):
    asks = True

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        if node.id is not None and node.id.name == 'f':
            model = _models(self, node).model
            if (binding := model.lookup('counter', model.root_scope)) is not None:
                binding.is_read
        return self.generic_visit(node)


class _FoldingWhereWritesAreFollowed(_Recording):
    asks = True

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'later') and _models(self, node).effects.builtin_writes_followed():
            return _now()
        return None


class _AskingWhetherWritesAreFollowedOutsideItsLooks(_Recording):
    asks = True

    def run(self, program: Node) -> None:
        self._followed = _models(self, program).effects.builtin_writes_followed()
        self.sweep(program)

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        if _string_returned(node, 'later') and self._followed:
            return _now()
        return None


class _FoldsOnTheSettledTree(Transformer):

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if not isinstance(argument, JsStringLiteral) or not str(argument.value).startswith('later'):
            return None
        records = _models(self, node).records
        version = scripts.tree_version(scripts.tree_root(node))
        if not records.settled(version):
            records.defer(version)
            return None
        if argument.value == 'later-keep':
            return None
        return _now()


class _FoldingOnTheSettledTree(_FoldsOnTheSettledTree, _Recording):
    asks = True


class _FoldingOnTheSettledTreeInOneWalk(_FoldsOnTheSettledTree, Transformer):
    pass


class _DroppingTheTamper(Transformer):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        body = node.body
        if node.id is not None and node.id.name == 'tamper' and body is not None and body.body:
            set_child_list(body, 'body', [])
            self.mark_changed()
        return None


class _DroppingTheTamperOnceAFoldIsMade(_DroppingTheTamper):

    def visit_JsScript(self, node: JsScript):
        if "'now'" in _printed(node):
            self.generic_visit(node)
        return None


class _FoldingOnePlusOne(Transformer):

    def visit_JsBinaryExpression(self, node: JsBinaryExpression):
        left, right = node.left, node.right
        if node.operator == '+' and isinstance(left, JsNumericLiteral) and isinstance(right, JsNumericLiteral):
            return _number(left.value + right.value)
        return None


class _RaisingTwoToTwenty(Transformer):

    def visit_JsNumericLiteral(self, node: JsNumericLiteral):
        if node.value == 2:
            set_value(node, 'value', 20.0)
            self.mark_changed()
        return None


class _CountingDown(_Recording):

    sweeps: list[list[str]] = []

    def run(self, program: Node) -> None:
        while True:
            before = len(_LOOKS)
            self.changed, changed = False, self.changed
            self.sweep(program)
            _CountingDown.sweeps.append(_LOOKS[before:])
            swept = self.changed
            self.changed = changed or swept
            if not swept:
                break

    def visit_JsNumericLiteral(self, node: JsNumericLiteral):
        if node.value > 0:
            return _number(node.value - 1)
        return None


class _HoldingItsModelsAcrossItsSweeps(_Recording):

    def run(self, program: Node) -> None:
        with _models(self, program).pinned():
            self.sweep(program)
            self.sweep(program)


class _SayingItAsksNothingAndAsking(_Recording):

    def visit_JsFunctionDeclaration(self, node: JsFunctionDeclaration):
        model = _models(self, node).model
        if (binding := model.lookup('counter', model.root_scope)) is not None:
            binding.is_read
        return self.generic_visit(node)


class _TakingKeptAnswers(_Recording):
    asks = True

    def _answer(self, root: Node, name: str) -> bool:
        models = _models(self, root)

        def unread(notes: object = None) -> bool:
            model = models.model
            binding = model.lookup(name, model.root_scope)
            return binding is not None and not binding.is_read

        return models.answers_beside('_model', 'taken by the looks').answer(name, unread)

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if isinstance(argument, JsStringLiteral) and self._answer(node, str(argument.value)):
            return JsReturnStatement(argument=_number(0))
        return None


class _TakingFromAStoreEveryTakerShares(_TakingKeptAnswers):

    def _answer(self, root: Node, name: str) -> bool:
        models = _models(self, root)
        answers = models.beside('_model', 'taken by every taker', dict)
        if name not in answers:
            model = models.model
            binding = model.lookup(name, model.root_scope)
            answers[name] = binding is not None and not binding.is_read
        return answers[name]


class _Failure(Exception):
    pass


class _RaisingOnItsFirstRun(_Recording):

    raised: list[None] = []

    def run(self, program: Node) -> None:
        self.sweep(program)
        if not _RaisingOnItsFirstRun.raised:
            _RaisingOnItsFirstRun.raised.append(None)
            raise _Failure


class _ReadingTheModel(Transformer):

    def visit_JsScript(self, node: JsScript):
        _models(self, node).model
        return None


class _RecordingTheWholeProgram(Transformer):

    def visit_JsScript(self, node: JsScript):
        _LOOKS.append('the whole program')
        return None


class TestTheLooksOfAUnitPass(TestBase):

    def test_after_an_edit_inside_one_function_the_next_run_looks_at_that_function_and_at_no_other(self):
        ast = _parsed(_THREE_FUNCTIONS)
        self.assertEqual(_looks_of(ast, _LookingAtEveryUnit, _RaisingTwoToTwenty), ['f', 'g', 'h', 'program', 'g'])

    @a_property_of_the_kept_looks_themselves
    def test_a_second_call_after_an_edit_in_between_looks_at_the_units_the_edit_reached_and_no_others(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _LookingAtEveryUnit)
        set_value(_literal_in(ast, 'h'), 'value', 30.0)
        self.assertEqual(_looks_of(ast, _LookingAtEveryUnit), ['h'])

    @a_property_of_the_kept_looks_themselves
    def test_after_an_edit_in_the_name_of_a_function_declared_in_another_the_next_run_looks_at_the_function_whose_name_it_is(self):
        ast = _parsed('function outer() { function inner() { return 1; } return inner(); } function other() { return 3; }')
        _looks_of(ast, _LookingAtEveryUnit)
        inner = _named(ast, 'inner')
        assert inner.id is not None
        set_value(inner.id, 'name', 'renamed')
        looks = _looks_of(ast, _LookingAtEveryUnit)
        self.assertIn('renamed', looks)
        self.assertNotIn('other', looks)

    @a_property_of_the_kept_looks_themselves
    def test_a_pass_reading_nested_units_also_looks_at_the_units_around_the_edit(self):
        ast = _parsed('function outer() { function inner() { return 1; } return 2; } function other() { return 3; }')
        _looks_of(ast, _ReadingNestedUnits)
        set_value(_literal_in(ast, 'inner'), 'value', 10.0)
        self.assertEqual(_looks_of(ast, _ReadingNestedUnits), ['inner', 'outer', 'program'])

    @a_property_of_the_kept_looks_themselves
    def test_a_pass_reading_the_units_around_also_looks_at_the_units_nested_in_the_edited_one(self):
        ast = _parsed('function outer() { function inner() { return 1; } return 2; } function other() { return 3; }')
        _looks_of(ast, _ReadingUnitsAround)
        literal = next(node for node in ast.body[0].walk() if isinstance(node, JsNumericLiteral) and node.value == 2)
        set_value(literal, 'value', 20.0)
        self.assertEqual(_looks_of(ast, _ReadingUnitsAround), ['inner', 'outer'])

    @a_property_of_the_kept_looks_themselves
    def test_a_pass_reading_the_values_of_the_names_its_code_uses_looks_again_at_a_function_naming_a_name_an_edit_gave_another_value(self):
        ast = _parsed('var x = 1; function f() { return x; } function g() { return 2; }')
        _looks_of(ast, _ReadingTheValuesOfItsNames)
        declaration = ast.body[0]
        assert isinstance(declaration, JsVariableDeclaration)
        set_value(next(node for node in declaration.walk() if isinstance(node, JsNumericLiteral)), 'value', 5.0)
        looks = _looks_of(ast, _ReadingTheValuesOfItsNames)
        self.assertIn('f', looks)
        self.assertNotIn('g', looks)

    @a_property_of_the_kept_looks_themselves
    def test_a_look_that_asked_about_a_binding_its_unit_does_not_name_is_taken_again_when_that_binding_changes(self):
        ast = _parsed('var counter = 0; function f() { return 1; } function g() { return 2; } console.log(counter);')
        _looks_of(ast, _AskingInFWhetherCounterIsRead)
        call = next(node for node in ast.walk() if isinstance(node, JsCallExpression))
        set_child_list(call, 'arguments', [])
        looks = _looks_of(ast, _AskingInFWhetherCounterIsRead)
        self.assertIn('f', looks)
        self.assertNotIn('g', looks)

    def test_a_look_that_got_no_to_whether_the_scan_follows_every_write_is_taken_again_when_an_edit_elsewhere_makes_it_yes(self):
        ast = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING)
        looks = _looks_of(ast, _FoldingWhereWritesAreFollowed, _DroppingTheTamper)
        self.assertIn("return 'now'", _printed(ast))
        self.assertEqual(looks.count('plain'), 1)

    def test_a_look_that_got_the_settled_tree_before_another_look_of_the_run_unsettled_it_settles_as_many_trees_as_one_walk(self):
        source = "function keeps() { return 'later-keep'; } function folds() { return 'later-fold'; } console.log(keeps(), folds());"
        settle = ConversionSettlement.settle
        outcomes = []
        for pass_type in (_FoldingOnTheSettledTree, _FoldingOnTheSettledTreeInOneWalk):
            ast = _parsed(source)
            with mock.patch.object(ConversionSettlement, 'settle', autospec=True, side_effect=settle) as settling:
                _looks_of(ast, pass_type)
            outcomes.append((_printed(ast), settling.call_count))
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertIn("return 'now'", outcomes[0][0])

    def test_what_a_look_told_the_run_is_told_again_by_a_run_that_spares_its_unit(self):
        ast = _parsed("function waits() { return 'later'; } var x = 1 + 1; console.log(waits(), x);")
        _looks_of(ast, _FoldingOnTheSettledTree, _FoldingOnePlusOne)
        self.assertEqual(_printed(ast), _printed(_parsed("function waits() { return 'now'; } var x = 2; console.log(waits(), x);")))

    def test_a_question_a_run_asks_outside_its_looks_makes_every_unit_due_when_its_answer_changes(self):
        ast = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING)
        looks = _looks_of(ast, _AskingWhetherWritesAreFollowedOutsideItsLooks, _DroppingTheTamper)
        self.assertIn("return 'now'", _printed(ast))
        self.assertEqual(looks.count('plain'), 2)

    @a_property_of_the_kept_looks_themselves
    def test_two_looks_taking_one_kept_answer_are_taken_again_when_what_computing_it_read_changes_and_a_look_taking_another_is_not(self):
        source = (
            'var counter = 0, other = 0;'
            " function f() { return 'counter'; } function g() { return 'other'; } function again() { return 'counter'; }"
            ' console.log(counter, other, f(), g(), again());'
        )
        for pass_type, again in ((_TakingKeptAnswers, {'f', 'again'}), (_TakingFromAStoreEveryTakerShares, {'f', 'g', 'again'})):
            with self.subTest(pass_type.__name__):
                ast = _parsed(source)
                _looks_of(ast, pass_type)
                call = next(node for node in ast.walk() if isinstance(node, JsCallExpression) and len(node.arguments) == 5)
                set_child_list(call, 'arguments', list(call.arguments[1:]))
                self.assertEqual(set(_looks_of(ast, pass_type)) & {'f', 'g', 'again'}, again)

    def test_the_first_run_on_a_tree_looks_at_every_unit(self):
        self.assertEqual(_looks_of(_parsed(_THREE_FUNCTIONS), _LookingAtEveryUnit), ['f', 'g', 'h', 'program'])

    def test_a_run_on_a_copy_of_the_tree_or_under_other_options_looks_at_every_unit(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _LookingAtEveryUnit)
        copy = _clone_node(ast)
        assert isinstance(copy, JsScript)
        with self.subTest('a copy'):
            self.assertEqual(_looks_of(copy, _LookingAtEveryUnit), ['f', 'g', 'h', 'program'])
        with self.subTest('other options'):
            self.assertEqual(_looks_of(ast, _LookingAtEveryUnit, options=DeobfuscationOptions()), ['f', 'g', 'h', 'program'])

    def test_the_run_after_the_pass_raised_looks_at_every_unit(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _RaisingOnItsFirstRun.raised.clear()
        with self.assertRaises(_Failure):
            _looks_of(ast, _RaisingOnItsFirstRun)
        self.assertEqual(_looks_of(ast, _RaisingOnItsFirstRun), ['f', 'g', 'h', 'program'])

    def test_the_run_after_an_update_of_the_kept_model_raised_looks_at_every_unit(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _LookingAtEveryUnit)
        set_value(_literal_in(ast, 'h'), 'value', 30.0)
        with mock.patch.object(assembly.ModelAssembler, 'assemble', side_effect=_Failure):
            with self.assertRaises(_Failure):
                _looks_of(ast, _ReadingTheModel)
        self.assertEqual(_looks_of(ast, _LookingAtEveryUnit), ['f', 'g', 'h', 'program'])

    def test_after_an_undone_speculation_the_next_run_looks_at_the_units_the_speculation_edited_and_no_others(self):
        ast = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING)
        looks = _looks_of(ast, _FoldingWhereWritesAreFollowed)
        self.assertIn("return 'later'", _printed(ast))
        self.assertEqual(looks, ['tamper', 'waits', 'plain', 'JsExpressionStatement', 'program', 'waits', 'waits'])

    def test_a_pass_sweeping_until_nothing_changes_looks_in_each_later_sweep_at_the_units_the_sweep_before_edited(self):
        ast = _parsed('function a() { return 2; } function b() { return 0; } function c() { return 1; }')
        _CountingDown.sweeps = []
        _looks_of(ast, _CountingDown)
        self.assertEqual(_CountingDown.sweeps[:4], [['a', 'b', 'c', 'program'], ['a', 'c'], ['a'], []])

    def test_a_pass_asking_for_its_due_units_while_it_holds_its_models_is_refused(self):
        with self.assertRaises(UnitPassRefused):
            _looks_of(_parsed(_THREE_FUNCTIONS), _HoldingItsModelsAcrossItsSweeps)

    def test_a_pass_saying_it_asks_no_analysis_and_asking_one_is_refused_in_the_run(self):
        with self.assertRaises(UnitPassRefused):
            _looks_of(_parsed('var counter = 0; function f() { return 1; }'), _SayingItAsksNothingAndAsking)

    @a_property_of_the_kept_looks_themselves
    def test_a_later_run_costs_the_pass_and_its_records_work_that_does_not_grow_with_the_functions_the_edit_did_not_reach(self):
        modules = (neutral_unitpass, js_unitpass, passrecords, units_module)

        def work(count: int) -> int:
            functions = ' '.join(F'function u{index}() {{ return {index + 10}; }}' for index in range(count))
            ast = _parsed(F'{functions} function edited() {{ return 1; }}')
            _looks_of(ast, _LookingAtEveryUnit)
            set_value(_literal_in(ast, 'edited'), 'value', 5.0)
            with checks(on=False):
                return lines_executed(lambda: _driven(ast, _LookingAtEveryUnit), *modules)

        self.assertWorkDoesNotGrow(work, 20)

    def test_a_unit_that_is_gone_is_held_by_no_note(self):
        ast = _parsed('var counter = 0; function f() { return 1; } function g() { return 2; } console.log(counter);')
        _looks_of(ast, _AskingInFWhetherCounterIsRead)
        gone = weakref.ref(_named(ast, 'f'))
        set_child_list(ast, 'body', [statement for statement in ast.body if statement is not gone()])
        _looks_of(ast, _AskingInFWhetherCounterIsRead)
        call = next(node for node in ast.walk() if isinstance(node, JsCallExpression))
        set_child_list(call, 'arguments', [])
        _looks_of(ast, _AskingInFWhetherCounterIsRead)
        gc.collect()
        self.assertIsNone(gone())


class _RemovingFunctionsNoCallWasMetOf(_Recording):
    reach = Reach.NESTED

    def __init__(self):
        super().__init__()
        self._called: set[str] = set()

    def visit_JsCallExpression(self, node: JsCallExpression):
        if isinstance(node.callee, JsIdentifier):
            self._called.add(node.callee.name)
        return self.generic_visit(node)

    def look_at_program(self, program: Node) -> None:
        assert isinstance(program, JsScript)
        kept = [
            statement for statement in program.body
            if not isinstance(statement, JsFunctionDeclaration) or statement.id is None or statement.id.name in self._called
        ]
        if len(kept) != len(program.body):
            set_child_list(program, 'body', kept)
            self.mark_changed()


class _FoldingWhereTheFlagAboveIsSet(_Recording):

    def visit_JsReturnStatement(self, node: JsReturnStatement):
        argument = node.argument
        if not isinstance(argument, JsIdentifier) or argument.name != 'flag':
            return None
        if "var flag = 1" in _printed(scripts.tree_root(node)):
            return JsReturnStatement(argument=_number(1))
        return None


class _SettingTheFlag(Transformer):

    def visit_JsVariableDeclaration(self, node: JsVariableDeclaration):
        literal = next((item for item in node.walk() if isinstance(item, JsNumericLiteral) and item.value == 0), None)
        if literal is not None and _replace_in_parent(literal, _number(1)):
            self.mark_changed()
        return None


class TestTheCheckOfAUnitPass(TestBase):

    def _checked(self, ast: JsScript, *transformers: type[Transformer]) -> JsScript:
        with checks(on=False), mock.patch.object(JsPassRecords, 'check', True):
            return _driven(ast, *transformers)

    def test_fails_a_pass_whose_spared_unit_has_work_once_an_edit_elsewhere_gives_it_some(self):
        ast = _parsed('var flag = 0; function f() { return flag; } console.log(f());')
        with self.assertRaises(PassRecordDisagrees):
            self._checked(ast, _FoldingWhereTheFlagAboveIsSet, _SettingTheFlag)

    def test_fails_a_pass_that_decides_at_the_end_of_its_run_from_what_its_looks_counted(self):
        source = 'function used() { return 1; } function caller() { return used(); } var x = 1 + 1; console.log(caller());'
        with self.subTest('without the check'):
            ast = _parsed(source)
            _looks_of(ast, _RemovingFunctionsNoCallWasMetOf, _FoldingOnePlusOne)
            self.assertEqual(_printed(ast), _printed(_parsed('var x = 2; console.log(caller());')))
        with self.subTest('with the check'), self.assertRaises(PassRecordDisagrees):
            self._checked(_parsed(source), _RemovingFunctionsNoCallWasMetOf, _FoldingOnePlusOne)

    def test_fails_records_that_do_not_tell_the_run_again_what_a_spared_unit_told_it(self):
        ast = _parsed("function waits() { return 'later'; } var x = 1 + 1; console.log(waits(), x);")
        with mock.patch.object(passrecords._Looks, 'tell_again', lambda self: None):
            with self.assertRaises(PassRecordDisagrees):
                self._checked(ast, _FoldingOnTheSettledTree, _FoldingOnePlusOne)

    def test_keeps_a_fold_made_under_the_write_speculation_where_it_is_discharged_and_undoes_it_where_it_is_not(self):
        for others, printed in (
            ((), "function tamper(f) { [].constructor.prototype.join = f; } function waits() { return 'later'; }"),
            ((_DroppingTheTamperOnceAFoldIsMade,), "function tamper(f) {} function waits() { return 'now'; }"),
        ):
            with self.subTest(others=[other.__name__ for other in others]):
                ast = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING)
                with checks():
                    _driven(ast, _FoldingWhereWritesAreFollowed, *others)
                self.assertTrue(_printed(ast).startswith(printed))

    def test_passes_a_unit_pass_that_keeps_to_its_records(self):
        for transformers in (
            (_LookingAtEveryUnit, _RaisingTwoToTwenty),
            (_FoldingOnTheSettledTree, _FoldingOnePlusOne),
            (_FoldingWhereWritesAreFollowed, _DroppingTheTamper),
            (_TakingKeptAnswers,),
            (_CountingDown,),
        ):
            with self.subTest(transformers=[transformer.__name__ for transformer in transformers]):
                ast = _parsed(_A_TAMPER_A_FOLD_THAT_WAITS_FOR_IT_AND_A_FUNCTION_THAT_ASKS_NOTHING + " var y = 1 + 1; f(2);")
                with checks():
                    _driven(ast, *transformers)
                    _replace_in_parent(ast.body[-1], _parsed('f(3);').body[0])
                    _driven(ast, *transformers)


class TestACallKeepingNoLooks(TestBase):

    def _looks_of_a_call_keeping_none(self, ast: JsScript, *transformers: type[Transformer]) -> list[str]:
        with mock.patch.object(JsPassRecords, 'keeping_looks', False):
            return _looks_of(ast, *transformers)

    def test_looks_at_every_unit_of_a_tree_the_call_before_left_unchanged(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _LookingAtEveryUnit)
        self.assertEqual(self._looks_of_a_call_keeping_none(ast, _LookingAtEveryUnit), ['f', 'g', 'h', 'program'])

    def test_makes_the_edit_the_call_before_missed_in_a_unit_it_spared(self):
        ast = _parsed('var flag = 0; function f() { return flag; } console.log(f());')
        _looks_of(ast, _FoldingWhereTheFlagAboveIsSet, _SettingTheFlag)
        self._looks_of_a_call_keeping_none(ast, _FoldingWhereTheFlagAboveIsSet, _SettingTheFlag)
        self.assertEqual(_printed(ast), _printed(_parsed('var flag = 1; function f() { return 1; } console.log(f());')))

    def test_spares_in_its_later_runs_the_units_no_edit_reached(self):
        looks = self._looks_of_a_call_keeping_none(_parsed(_THREE_FUNCTIONS), _LookingAtEveryUnit, _RaisingTwoToTwenty)
        self.assertEqual(looks, ['f', 'g', 'h', 'program', 'g'])

    def test_runs_no_pass_again_that_looks_at_the_whole_program_over_a_tree_the_call_before_left_unchanged(self):
        ast = _parsed(_THREE_FUNCTIONS)
        _looks_of(ast, _RecordingTheWholeProgram)
        self.assertEqual(self._looks_of_a_call_keeping_none(ast, _RecordingTheWholeProgram), [])
