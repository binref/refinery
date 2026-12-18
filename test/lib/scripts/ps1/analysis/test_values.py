from __future__ import annotations

import gc
import itertools
import weakref

from test import TestBase

from refinery.lib.scripts.ps1.analysis.cache import Ps1ModelCache
from refinery.lib.scripts.ps1.analysis.calls import call_reader
from refinery.lib.scripts.ps1.analysis.values import (
    NULL,
    UNKNOWN,
    Ps1Constant,
    Ps1Outcome,
    Ps1Throws,
    Ps1Typed,
    apply,
    apply_by_the_grid,
    candidate_types,
    convert,
    convert_by_the_grid,
    evaluate,
    resolve_expression_type,
)
from refinery.lib.scripts.ps1.analysis.world import Ps1TypeWorld
from refinery.lib.scripts.ps1.analysis.worldflow import Ps1WorldReach
from refinery.lib.scripts.ps1.data import CallKind, call_facts, named_type, resolve_type
from refinery.lib.scripts.ps1.model import Ps1CommandInvocation, Ps1ExpressionStatement, Ps1Variable
from refinery.lib.scripts.ps1.parser import Ps1Parser


class Ps1ExpressionTypeTest(TestBase):

    CLOSED = Ps1WorldReach(Ps1TypeWorld(True, frozenset()))

    @staticmethod
    def _expr(source: str):
        statement = Ps1Parser(source).parse().body[0]
        assert isinstance(statement, Ps1ExpressionStatement)
        assert statement.expression is not None
        return statement.expression


class TestPs1CandidateTypes(Ps1ExpressionTypeTest):

    def _candidates(self, source: str, world: Ps1WorldReach | None = None):
        return candidate_types(self._expr(source), self.CLOSED if world is None else world)

    def test_a_cmdlet_contributes_every_output_type_it_declares(self):
        self.assertEqual(
            self._candidates('(Get-Date @p)'),
            frozenset({resolve_type('System.DateTime'), resolve_type('System.String')}),
        )

    def test_an_untrusted_cmdlet_contributes_no_candidates(self):
        self.assertEqual(self._candidates('Get-Random -InputObject $x'), frozenset())
        self.assertEqual(self._candidates('Get-Command'), frozenset())

    def test_a_static_call_takes_the_return_its_overloads_agree_on(self):
        self.assertEqual(
            self._candidates('[Diagnostics.Process]::GetCurrentProcess()'),
            frozenset({resolve_type('System.Diagnostics.Process')}),
        )

    def test_a_static_call_with_disagreeing_overloads_is_empty(self):
        self.assertEqual(self._candidates('[Math]::Max($a, $b)'), frozenset())

    def test_a_static_call_surfaces_an_imprecise_supertype_return(self):
        self.assertEqual(
            self._candidates('[Convert]::ChangeType($x, $t)'),
            frozenset({resolve_type('System.Object')}),
        )

    def test_an_instance_method_call_is_not_resolved(self):
        self.assertEqual(self._candidates('$s.Substring(0, 2)'), frozenset())

    def test_a_command_without_a_declared_output_is_empty(self):
        self.assertEqual(self._candidates('Write-Host x'), frozenset())

    def test_single_type_forms_are_delegated_to_the_free_function(self):
        for source in ("'abc'", '42', 'New-Object Net.WebClient', '[int]', '[datetime]$t'):
            with self.subTest(source):
                single = resolve_expression_type(self._expr(source))
                self.assertIsNotNone(single)
                self.assertEqual(self._candidates(source), frozenset({single}))

    def test_an_untyped_variable_is_empty_without_a_model(self):
        self.assertEqual(self._candidates('$notavariabletype'), frozenset())

    def test_supplied_variable_typing_resolves_a_typed_variable(self):
        webclient = resolve_type('System.Net.WebClient')
        assert webclient is not None
        self.assertEqual(
            candidate_types(self._expr('$client'), self.CLOSED, lambda var: webclient),
            frozenset({webclient}),
        )
        self.assertEqual(self._candidates('$client'), frozenset())

    def test_an_open_world_contributes_no_command_candidates(self):
        self.assertEqual(
            self._candidates('(Get-Date)', Ps1WorldReach(Ps1TypeWorld(False, frozenset()))),
            frozenset())


if __name__ == '__main__':
    import unittest
    unittest.main()


class TestPs1TheCurrentPipelineObjectIsTypedByWhatFeedsIt(Ps1ExpressionTypeTest):

    def _current_object(self, source: str):
        script = Ps1Parser(source).parse()
        node = next(
            node for node in script.walk()
            if isinstance(node, Ps1Variable) and node.name == '_'
        )
        return candidate_types(node, self.CLOSED)

    def test_a_cmdlet_upstream_types_the_current_object(self):
        self.assertEqual(
            self._current_object("'a' | Measure-Object @p | ForEach-Object { $_ }"),
            frozenset({
                resolve_type('Microsoft.PowerShell.Commands.GenericMeasureInfo'),
                resolve_type('Microsoft.PowerShell.Commands.GenericObjectMeasureInfo'),
                resolve_type('Microsoft.PowerShell.Commands.TextMeasureInfo'),
            }),
        )

    def test_an_enumerated_value_upstream_types_nothing(self):
        self.assertEqual(self._current_object('[object[]]$x | ForEach-Object { $_ }'), frozenset())

    def test_the_first_element_of_a_pipeline_has_nothing_upstream(self):
        self.assertEqual(self._current_object("ForEach-Object { $_ }"), frozenset())

    def test_a_begin_body_reads_a_current_object_nothing_here_bound(self):
        self.assertEqual(
            self._current_object("'a' | Measure-Object | ForEach-Object -Begin { $_ }"),
            frozenset(),
        )

    def test_a_stored_body_is_not_bound_by_the_pipeline_it_is_written_in(self):
        self.assertEqual(
            self._current_object("'a' | Measure-Object | Out-Null; $b = { $_ }"),
            frozenset(),
        )

    def test_a_command_the_script_takes_over_types_nothing(self):
        world = Ps1WorldReach(Ps1TypeWorld(True, frozenset({'measure-object'})))
        script = Ps1Parser("'a' | Measure-Object | ForEach-Object { $_ }").parse()
        node = next(
            node for node in script.walk()
            if isinstance(node, Ps1Variable) and node.name == '_'
        )
        self.assertEqual(candidate_types(node, world), frozenset())


class TestPs1ACallTheFactsDescribe(TestBase):

    def _called(self, source: str):
        script = Ps1Parser(source).parse()
        statement = script.body[-1]
        assert isinstance(statement, Ps1ExpressionStatement)
        world = Ps1ModelCache(script).world_reach
        return evaluate(statement.expression, calls=call_reader(world))

    def _assertCannotFail(self, source: str, value):
        outcome = self._called(source)
        self.assertIs(outcome.throws, Ps1Throws.NEVER)
        self.assertEqual(outcome.value, value)

    def _assertNotCovered(self, source: str):
        self.assertTrue(self._called(source).may_throw)

    def test_the_square_root_of_a_number_is_a_double(self):
        for argument in ('36', '-1.5', '9223372036854775807', '79228162514264337593543950335d', '[byte]5', '6 * 7'):
            with self.subTest(argument):
                self._assertCannotFail(F'[Math]::Sqrt({argument})', Ps1Typed(named_type('System.Double')))

    def test_reversing_a_list_written_out_hands_back_nothing(self):
        for argument in ('(1, 2, 3, 4)', '@()', '@($null)', "(1, 'a', $null, @(2, 3))"):
            with self.subTest(argument):
                self._assertCannotFail(F'[array]::Reverse({argument})', NULL)

    def test_the_hash_code_of_an_integer_is_an_integer(self):
        self._assertCannotFail('(5).GetHashCode()', Ps1Typed(named_type('System.Int32')))

    def test_a_random_number_is_an_integer_with_a_hash_code(self):
        self._assertCannotFail('Get-Random', Ps1Typed(named_type('System.Int32')))
        self._assertCannotFail('(Get-Random).GetHashCode()', Ps1Typed(named_type('System.Int32')))

    def test_an_argument_of_a_type_no_fact_names_is_not_covered(self):
        for source in (
            "[Math]::Sqrt('abc')",
            '[Math]::Sqrt($x)',
            '[array]::Reverse($null)',
            '[array]::Reverse($x)',
            '[array]::Reverse([int[,]]::new(2, 2))',
        ):
            with self.subTest(source):
                self._assertNotCovered(source)

    def test_an_argument_list_no_fact_names_is_not_covered(self):
        for source in (
            '[Math]::Sqrt()',
            '[Math]::Sqrt(1, 2)',
            '(5).GetHashCode(1)',
            'Get-Random -Maximum 0',
        ):
            with self.subTest(source):
                self._assertNotCovered(source)

    def test_an_argument_that_may_fail_makes_the_call_one_that_may_fail(self):
        self._assertNotCovered("[Math]::Sqrt([int]'a')")

    def test_a_value_that_may_be_null_has_no_method_a_fact_covers(self):
        self._assertNotCovered('$x.GetHashCode()')

    def test_a_reader_whose_world_is_gone_reads_no_fact(self):
        script = Ps1Parser('[Math]::Sqrt(36)').parse()
        statement = script.body[-1]
        assert isinstance(statement, Ps1ExpressionStatement)
        world = Ps1ModelCache(script).world_reach
        reader, gone = call_reader(world), weakref.ref(world)
        del world
        gc.collect()
        self.assertIsNone(gone())
        self.assertEqual(evaluate(statement.expression, calls=reader), evaluate(statement.expression))

    def test_a_command_handed_pipeline_input_or_writing_to_a_redirection_is_not_covered(self):
        for source in ('$x | Get-Random', 'Get-Random > $f'):
            with self.subTest(source):
                self._assertNotCovered(F'({source}).GetHashCode()')

    def test_a_command_is_not_covered_where_default_parameter_values_may_be_bound(self):
        for binding in (
            "$PSDefaultParameterValues['Get-Random:Maximum'] = 0",
            "$PSDefaultParameterValues = @{ 'Get-Random:Maximum' = 0 }",
            "$ExecutionContext.SessionState.PSVariable.Set('PSDefaultParameterValues', @{ 'Get-Random:Maximum' = 0 })",
        ):
            with self.subTest(binding):
                self._assertNotCovered(F'{binding}; Get-Random')

    def test_a_call_answers_wherever_it_stands_in_an_expression(self):
        for source in ('[Math]::Sqrt(36) + 1', '[double][Math]::Sqrt(36)', '[Math]::Sqrt(36) * [Math]::Sqrt(4)'):
            with self.subTest(source):
                self.assertIs(self._called(source).throws, Ps1Throws.NEVER)

    def test_a_piped_command_asked_on_its_own_names_what_it_is_handed_or_nothing(self):
        script = Ps1Parser("'a' | Get-Random").parse()
        command = next(node for node in script.walk() if isinstance(node, Ps1CommandInvocation))
        world = Ps1ModelCache(script).world_reach
        string = named_type('System.String')
        self.assertIn(
            call_reader(world).outcome(command).value,
            (UNKNOWN, Ps1Typed(string), Ps1Constant(string, 'a')),
        )

    def test_a_fact_that_may_fail_answers_that_the_call_may_fail(self):
        fact, = call_facts(CallKind.INSTANCE, named_type('System.Text.StringBuilder'), 'tostring')
        script = Ps1Parser("$sb = [Text.StringBuilder]::new('ab')").parse()
        world = Ps1ModelCache(script).world_reach
        outcome = call_reader(world).recorded(fact, Ps1Outcome(Ps1Throws.NEVER, UNKNOWN), [])
        self.assertTrue(outcome.may_throw)

    def test_a_command_lookup_hook_takes_every_command_over(self):
        self._assertNotCovered(
            "$ExecutionContext.InvokeCommand.PreCommandLookupAction = { throw 'x' }; Get-Random")

    def test_a_command_the_script_takes_over_is_not_covered(self):
        self._assertNotCovered("function Get-Random { throw 'x' }; (Get-Random).GetHashCode()")

    def test_a_type_the_script_defines_is_not_covered(self):
        self._assertNotCovered("class Math { static [double] Sqrt([double]$x) { throw 'x' } }; [Math]::Sqrt(36)")

    def test_a_method_named_by_a_value_is_not_covered(self):
        self._assertNotCovered('[Math]::$m(36)')


class TestPs1TwoInt32OperandsAnswerAsTheGridAnswers(TestBase):

    _VALUES = (0, 1, -1, 2, -2, 7, 90, 255, 46340, 46341, 65536, 2 ** 30, 2 ** 31 - 1, -2 ** 31)

    _OPERATORS = (
        '+',
        '-',
        '*',
        '/',
        '%',
        '-band',
        '-bor',
        '-bxor',
        '-shl',
        '-shr',
        '-eq',
        '-ne',
        '-lt',
        '-le',
        '-gt',
        '-ge',
        '-ceq',
        '-ilt',
        '-and',
        '-xor',
        '-BXOR',
    )

    def test_every_pair_answers_what_the_grid_and_its_kernel_answer(self):
        int32 = named_type('System.Int32')
        assert int32 is not None
        for operator, a, b in itertools.product(self._OPERATORS, self._VALUES, self._VALUES):
            left, right = Ps1Constant(int32, a), Ps1Constant(int32, b)
            with self.subTest(operator=operator, left=a, right=b):
                self.assertEqual(apply(operator, left, right), apply_by_the_grid(operator, left, right))


class TestPs1AnIntegerConvertedAnswersAsTheGridAnswers(TestBase):

    _INTEGERS = {
        'System.SByte': (-2 ** 7, 2 ** 7 - 1),
        'System.Byte': (0, 2 ** 8 - 1),
        'System.Int16': (-2 ** 15, 2 ** 15 - 1),
        'System.UInt16': (0, 2 ** 16 - 1),
        'System.Int32': (-2 ** 31, 2 ** 31 - 1),
        'System.UInt32': (0, 2 ** 32 - 1),
        'System.Int64': (-2 ** 63, 2 ** 63 - 1),
        'System.UInt64': (0, 2 ** 64 - 1),
    }

    _TARGETS = (*_INTEGERS, 'System.Char', 'System.Boolean', 'System.Double', 'System.Decimal', 'System.String')

    def test_every_value_of_every_integer_type_converts_as_the_grid_converts_it(self):
        values = sorted({bound + step for bounds in self._INTEGERS.values() for bound in bounds for step in (-1, 0, 1)})
        for source, name in itertools.product(self._INTEGERS, self._TARGETS):
            low, high = self._INTEGERS[source]
            source_type, target = named_type(source), named_type(name)
            assert source_type is not None and target is not None
            for value in values:
                if not low <= value <= high:
                    continue
                fact = Ps1Constant(source_type, value)
                with self.subTest(source=source, target=name, value=str(value)):
                    self.assertEqual(convert(fact, target), convert_by_the_grid(fact, target))
