from __future__ import annotations

from inspect import cleandoc

from test import backlog, blocker, lines_executed, todo, wontfix
from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts.ps1.ast import argument_text, get_command_name
from refinery.lib.scripts.ps1.deobfuscation import deobfuscate
from refinery.lib.scripts.ps1.model import Ps1CommandArgument, Ps1CommandInvocation
from refinery.lib.scripts.ps1.parser import Ps1Parser
from refinery.lib.scripts.ps1.synth import Ps1Synthesizer


class TestPs1AnAttributeArgumentWithoutAValueIsPrintedAsWritten(TestPs1):

    def test_a_named_attribute_argument_without_a_value_stays_a_name(self):
        source = 'param([Parameter(Mandatory)] $x)'
        self.assertIn('Parameter(Mandatory)', Ps1Synthesizer().convert(Ps1Parser(source).parse()))

    def test_a_named_attribute_argument_without_a_value_on_a_line_of_its_own_stays_a_name(self):
        source = cleandoc("""
            param([Parameter(
              Position = 0,
              Mandatory
            )] $x)
        """)
        self.assertIn(
            'Parameter(Position=0, Mandatory)', Ps1Synthesizer().convert(Ps1Parser(source).parse()))


class TestPs1ATypeInASlotThatReadsAWordKeepsItsBrackets(TestPs1):

    def test_a_type_naming_the_target_of_a_redirection(self):
        self._assertKept('Write-Output 1 > ([string])')

    def test_a_type_naming_the_file_a_switch_reads(self):
        self._assertKept("switch -File ([string]) { default { Write-Host 'line' } }")

    def test_a_type_as_the_condition_of_a_clause(self):
        self._assertKept("""
            $f = Read-Host
            switch ($f) { ([string]) { Write-Host 'type' } }
        """)


class TestPs1AJumpABlockLetsOutReachesTheLoopAroundIt(TestPs1):

    @todo
    def test_a_continue_a_pipeline_block_lets_out_runs_the_iterator_of_the_for_loop(self):
        output = self._deobfuscate_iterative(cleandoc("""
            for ($j = 0; $j -lt 1; $j++) {
              1 | ForEach-Object { continue }
              break
            }
        """))
        self.assertNotIn('$True', output)


class TestPs1ABlockHeldByAPropertyIsInvokedAsABlock(TestPs1):

    def test_invoking_a_block_a_property_holds_is_not_rewritten_into_a_method_call(self):
        source = cleandoc("""
            $o = [pscustomobject]@{ B = { Write-Host 'm1' } }
            $o.B.Invoke()
        """)
        self.assertIn(self._deobfuscate_iterative(source), (self._apply(source), "Write-Host 'm1'"))

    def test_invoking_a_block_a_table_key_holds_is_not_rewritten_into_a_method_call(self):
        source = cleandoc("""
            $h = @{ B = { Write-Host 'k' } }
            $h.B.Invoke()
        """)
        self.assertIn(self._deobfuscate_iterative(source), (self._apply(source), "Write-Host 'k'"))

    def test_invoking_a_member_of_a_value_of_unknown_type_is_left_alone(self):
        source = cleandoc("""
            param($o)
            $o.B.Invoke()
        """)
        self.assertEqual(self._deobfuscate_iterative(source), self._apply(source))


class TestPs1ADefaultParameterValueMayChangeWhatAVariableCommandDoes(TestPs1):

    @wontfix(
        'no obfuscator or script makes Set-Variable read-only by default through '
        'PSDefaultParameterValues and then stores into the variable it protected'
    )
    def test_a_variable_command_a_default_may_extend_is_not_read_as_a_plain_store(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $PSDefaultParameterValues = @{ 'Set-Variable:Option' = 'ReadOnly' }
            Set-Variable x 1
            $x = 2
            Write-Host $x
        """))
        self.assertNotIn('Write-Host 2', output)


class TestPs1AStoreBehindADispatchThatMayConstrainItIsNotFolded(TestPs1):

    @wontfix(
        'no script receives the command that makes its own variable read-only as its first '
        'argument and then stores into that variable'
    )
    def test_a_store_behind_a_dispatch_nobody_can_read_is_not_folded_where_code_is_suspected(self):
        output = self._deobfuscate_iterative(cleandoc("""
            & $args[0] -Name x -Value 1 -Option ReadOnly
            $x = 2
            Write-Host $x
        """), trust_eval=False)
        self.assertIn('Write-Host $x', output)


class TestPs1InliningEveryPayloadCostsLinearWork(TestPs1):

    @todo
    def test_functions_each_called_through_a_payload_under_a_try(self):
        def work(size: int) -> int:
            lines = [
                F'function f{index} {{ trap {{ continue }}; $null = [int]$args[0]; Write-Host "t{index}" }}'
                for index in range(size)
            ]
            for index in range(size):
                lines.append(F'f{index} $args[0]')
                lines.append(F"try {{ iex 'f{index} $args[0]' }} catch {{ Write-Host 'c{index}' }}")
            tree = Ps1Parser('\n'.join(lines)).parse()
            return lines_executed(lambda: deobfuscate(tree, trust_eval=True))

        self.assertWorkGrowsLinearly(work, 16)


class TestPs1AFunctionRunThroughAComputedItemPathIsRun(TestPs1):

    @wontfix(
        'a path computed into an item command may name the function drive; refusing on it would '
        'refuse every script that copies or deletes a file by a variable path'
    )
    def test_a_trap_in_a_function_run_through_a_computed_item_path_stays(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $p = $args
            function f1 { trap { continue }; $null = [int]$p[0]; Write-Host 'm1' }
            try { Get-ChildItem $p[1] | ForEach-Object { & $_.ScriptBlock } } catch { Write-Host 'c' }
        """))
        if '[int]$p[0]' in output:
            self.assertIn('trap', output)


class TestPs1AStoreAVariableRefusesIsNotFoldedIntoItsReads(TestPs1):

    def test_a_store_a_validation_attribute_refuses_is_not_folded(self):
        output = self._deobfuscate(cleandoc("""
            [ValidateRange(1,5)][int]$x = 1
            try { $x = 9; Write-Host $x } catch { Write-Host 'caught' }
        """))
        self.assertNotIn('Write-Host 9', output)

    def test_the_declaring_store_a_validation_attribute_refuses_is_not_folded(self):
        output = self._deobfuscate(cleandoc("""
            [ValidateRange(1,5)][int]$x = 9
            Write-Host "[$x]"
        """))
        self.assertNotIn("Write-Host '[9]'", output)

    @todo
    def test_a_store_into_a_read_only_variable_is_not_folded(self):
        output = self._deobfuscate(cleandoc("""
            Set-Variable -Name y -Value 1 -Option ReadOnly
            try { $y = 'a'; Write-Host $y } catch { Write-Host 'caught' }
        """))
        self.assertNotIn("Write-Host 'a'", output)

    @backlog
    def test_a_store_into_a_read_only_variable_outside_any_handler_is_not_folded(self):
        output = self._deobfuscate_iterative(cleandoc("""
            Set-Variable x 'a' -Option ReadOnly
            $x = 'b'
            Write-Host $x
        """))
        self.assertNotIn("Write-Host 'b'", output)


class TestPs1APayloadThatDoesNotParseIsNotInlined(TestPs1):

    @todo
    def test_a_payload_missing_its_closing_parenthesis_stays_a_payload(self):
        self.assertIn("'$x = ('", self._deobfuscate("iex '$x = ('"))


class TestPs1AFoldedStringNeverBecomesCode(TestPs1):

    def _commands_and_arguments(self, output: str) -> list[tuple[str | None, list[str | None]]]:
        return [
            (get_command_name(node), [
                argument_text(argument.value if isinstance(argument, Ps1CommandArgument) else argument)
                for argument in node.arguments
            ])
            for node in Ps1Parser(output).parse().walk()
            if isinstance(node, Ps1CommandInvocation)
        ]

    def test_a_string_holding_typographic_quotes_runs_no_command_spelled_inside_it(self):
        output = self._deobfuscate_iterative(
            "$c = 'a' + [char]0x2019 + '; Remove-Item C:\\x; ' + [char]0x2019; Write-Host $c")
        commands = [name for name, _ in self._commands_and_arguments(output)]
        self.assertNotIn('Remove-Item', commands)

    def test_a_string_over_several_lines_holding_a_typographic_double_quote_reads_back_whole(self):
        output = self._deobfuscate_iterative('$c = "x`n" + [char]0x201C + "`ny"; Write-Output $c')
        self.assertEqual(self._commands_and_arguments(output), [('Write-Output', ['x\n\u201C\ny'])])

    def test_a_command_name_holding_a_typographic_quote_is_called_by_that_name(self):
        output = self._deobfuscate_iterative("& ('Write-Outpu' + [char]0x2019) 1")
        self.assertEqual(self._commands_and_arguments(output), [('Write-Outpu\u2019', ['1'])])

    def test_a_string_holding_the_escape_character_reads_back_as_that_character(self):
        output = self._deobfuscate_iterative("$s = [char]27 + 'x'; Write-Output $s")
        self.assertEqual(self._commands_and_arguments(output), [('Write-Output', ['\x1bx'])])


class TestPs1ANumeralMovedIntoACommandArgumentPassesTheValueItHeld(TestPs1):

    def test_a_hexadecimal_value_inlined_into_a_native_argument_is_not_passed_as_its_spelling(self):
        output = self._deobfuscate_iterative('$n = 0x10; & notepad.exe $n')
        self.assertNotIn('notepad.exe 0x10', output)

    def test_a_numeral_written_as_an_argument_keeps_its_spelling(self):
        output = self._deobfuscate_iterative('Write-Host 0x10 1.10 16L')
        self.assertEqual(output, 'Write-Host 0x10 1.10 16L')

    def test_a_decimal_integer_inlined_into_an_argument_stays_bare(self):
        output = self._deobfuscate_iterative('$n = 16; Write-Host $n')
        self.assertEqual(output, 'Write-Host 16')


class TestPs1ABlockACommandBindsPerInputRuns(TestPs1):

    @backlog
    def test_a_block_bound_to_a_pipeline_parameter_of_a_reading_cmdlet_is_kept(self):
        output = self._deobfuscate_iterative(
            "'x' | Get-Item -Path { Start-Process calc; 'C:\\Windows' } | Out-Null")
        self.assertIn('Start-Process', output)


class TestPs1AProgramTheScriptStartsInheritsTheEnvironment(TestPs1):

    def test_a_store_into_the_environment_stays_before_a_program_that_reads_it(self):
        output = self._deobfuscate_iterative(
            "$env:QQ = 'v'; cmd.exe /c echo %QQ%",
            preserve_environment=True,
        )
        self.assertIn("$env:QQ = 'v'", output)

    def test_a_store_into_the_environment_stays_before_a_program_handed_text_after_the_token(self):
        output = self._deobfuscate_iterative(
            "$env:QQ = 'v'; cmd.exe /c --% echo %QQ%",
            preserve_environment=True,
        )
        self.assertIn("$env:QQ = 'v'", output)


class TestPs1TheTextAfterTheStopParsingTokenIsHandedOnAsWritten(TestPs1):

    def test_the_rest_of_the_line_stays_one_argument_of_the_native_command(self):
        source = 'cmd.exe /c --% echo (x) & echo $y; Write-Host done'
        self.assertEqual(self._deobfuscate_iterative(source), source)

    def test_a_variable_after_the_token_is_text_and_not_its_value(self):
        output = self._deobfuscate_iterative(
            "$y = 'q'; icacls.exe C:\\x /grant --% Users:(CI)(OI)F $y")
        self.assertIn('icacls.exe C:\\x /grant --% Users:(CI)(OI)F $y', output.splitlines())
