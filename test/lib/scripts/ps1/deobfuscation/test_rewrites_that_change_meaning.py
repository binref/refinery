from __future__ import annotations

from inspect import cleandoc

from test import backlog, lines_executed, todo, wontfix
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

    def test_a_store_into_a_read_only_variable_outside_any_handler_is_not_folded(self):
        output = self._deobfuscate_iterative(cleandoc("""
            Set-Variable x 'a' -Option ReadOnly
            $x = 'b'
            Write-Host $x
        """))
        self.assertNotIn("Write-Host 'b'", output)


class TestPs1APayloadThatDoesNotParseIsNotInlined(TestPs1):

    def test_a_payload_missing_its_closing_parenthesis_stays_a_payload(self):
        self.assertIn("'$x = ('", self._deobfuscate("iex '$x = ('"))

    def test_a_payload_whose_string_is_not_closed_stays_a_payload(self):
        self._assertKept("""
            Invoke-Expression "Write-Host 'abc"
            Write-Host 'after'
        """)

    def test_a_payload_whose_call_is_not_closed_stays_a_payload(self):
        self._assertKept("""
            Invoke-Expression 'Write-Host (1'
            Write-Host 'after'
        """)

    def test_a_payload_whose_comment_is_not_closed_stays_a_payload(self):
        self._assertKept("""
            Invoke-Expression '<# x'
            Write-Host 'after'
        """)

    def test_a_payload_whose_here_string_is_not_closed_stays_a_payload(self):
        self._assertKept("""
            Invoke-Expression "@'`nabc"
            Write-Host 'after'
        """)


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


class TestPs1AFunctionAPayloadCallsIsKept(TestPs1):

    @todo
    def test_a_decoder_the_decoded_payload_calls_again_is_kept_or_run_for_it(self):
        self._assertDeobfuscatesToOneOf("""
            function dec($b) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) }
            iex (dec 'V3JpdGUtSG9zdCAoZGVjICdhR2s9Jyk=')
        """, """
            Write-Host 'hi'
        """, """
            function dec($b) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) }
            Write-Host (dec 'aGk=')
        """)

    @todo
    def test_a_script_that_only_defines_and_stores_keeps_the_functions_a_caller_runs(self):
        self._assertDeobfuscatesToOneOf("""
            function Get-Key { 'k' + 'ey' }
            $Key = Get-Key
        """, """
            function Get-Key { 'key' }
            $Key = Get-Key
        """, """
            function Get-Key { 'key' }
            $Key = 'key'
        """)


class TestPs1ATypedParameterConvertsEveryStore(TestPs1):

    @backlog
    def test_a_division_stored_into_an_integer_parameter_is_an_integer(self):
        self._assertDeobfuscatesToOneOf(
            'function f([int]$n) { $n = $n / 2; $n }; Write-Host (f 5)',
            'function f([int]$n) { $n = $n / 2; $n }; Write-Host (f 5)',
            'Write-Host 2',
        )


class TestPs1ACallUnderAForeachOrAReturnHandsOnTheArrayItWrites(TestPs1):

    @backlog
    def test_foreach_over_a_call_writing_one_array_runs_once(self):
        self._assertDeobfuscatesToOneOf(
            'function f { ,(1, 2) }; $n = 0; foreach ($x in f) { $n++ }; Write-Host $n',
            'function f { ,(1, 2) }; $n = 0; foreach ($x in f) { $n++ }; Write-Host $n',
            'Write-Host 1',
        )

    @wontfix('no script collects the output of a block that returns a call writing one array')
    def test_a_block_returning_a_call_writing_one_array_writes_that_array(self):
        self._assertDeobfuscatesToOneOf(
            'function g { ,(1, 2) }; $t = @(& { return g }); Write-Host $t.Count',
            'function g { ,(1, 2) }; $t = @(& { return g }); Write-Host $t.Count',
            'Write-Host 1',
        )


class TestPs1AFunctionDefinedAnotherWayRebindsTheName(TestPs1):

    @backlog
    def test_set_item_onto_the_function_drive_rebinds_the_name(self):
        self._assertKept("function K { 'a' }; Set-Item function:K { 'b' }; Write-Host (K)")

    @backlog
    def test_a_definition_a_payload_makes_rebinds_the_name(self):
        self._assertDeobfuscatesToOneOf(
            "function f { 1 }; iex 'function f { 2 }'; $a = f; Write-Host $a",
            "function f { 1 }; iex 'function f { 2 }'; $a = f; Write-Host $a",
            'Write-Host 2',
        )

    @wontfix('no script takes over ForEach-Object in a payload and then pipes into it')
    def test_a_payload_taking_over_a_pipeline_command_is_read_before_the_pipeline_folds(self):
        source = cleandoc("""
            iex 'function ForEach-Object { "hijack" }'
            iex ('V3JpdGUtSG9zdCAx' | % { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) })
        """)
        self.assertNotEqual(self._deobfuscate(source), 'Write-Host 1')


class TestPs1APipedPayloadHandsOnWhatItWrites(TestPs1):

    @backlog
    def test_a_piped_assignment_payload_hands_on_nothing(self):
        self._assertDeobfuscatesToOneOf(
            "$x = '$y = 5' | iex; Write-Host \"[$x]\" $y",
            "$x = '$y = 5' | iex; Write-Host \"[$x]\" $y",
            "Write-Host '[]' 5",
        )

    @wontfix('only the count of error records differs, and no script reads it after a nested call')
    def test_the_payload_of_a_payload_keeps_the_error_the_outer_call_raises(self):
        self._assertKept("Invoke-Expression (Invoke-Expression '[int]''a'''); Write-Host $Error.Count")


class TestPs1AnAliasIsRebound(TestPs1):

    @wontfix('no script rebinds an alias inside a pipeline block after calling it there')
    def test_a_block_rebinding_the_alias_it_called_changes_the_next_object(self):
        self._assertKept(
            'Set-Alias step Write-Host; 1..3 | ForEach-Object { step $_; Set-Alias step Write-Output }')

    def test_a_child_block_rebinding_the_alias_of_its_caller(self):
        self._assertKept('Set-Alias zzq Write-Output; & { Set-Alias zzq Write-Host -Scope 1 }; zzq 1')

    @wontfix('no script binds icm or Invoke-Command to a command of its own')
    def test_a_block_handed_to_an_alias_named_like_invoke_command_may_run_later(self):
        self._assertKept("""
            function zzk { param($ScriptBlock) $script:b = $ScriptBlock }
            Set-Alias -Force icm zzk
            $x = 'a'
            icm -ScriptBlock { $z = 1; Write-Host $x }
            $x = 'c'
            & $b
        """)

    @wontfix('no script rebinds a built-in alias through the alias drive')
    def test_a_built_in_alias_rebound_through_the_alias_drive_is_not_the_cmdlet(self):
        self._assertKept("Set-Item alias:gci zzk; gci 'x'")

    @wontfix('no script reads the success flag by name through Get-Variable')
    def test_a_read_of_the_success_flag_by_name_keeps_the_alias_definition_that_sets_it(self):
        self._assertKept(
            "Write-Error 'e' -ErrorAction SilentlyContinue; Set-Alias zzq Write-Host; "
            "$s = Get-Variable '?' -ValueOnly; zzq $s"
        )

    @wontfix('no script splats NoNewScope into Invoke-Command')
    def test_a_splatted_switch_runs_the_block_in_the_scope_of_its_caller(self):
        self._assertKept(
            'Set-Alias zzq Write-Host; $p = @{ NoNewScope = $true }; '
            "Invoke-Command @p -ScriptBlock { Set-Alias zzq Write-Output }; zzq 'x'"
        )


class TestPs1AStoreThatFailsOrDoesNotRunLeavesTheValue(TestPs1):

    @wontfix('no script makes a variable constant under a computed name and then assigns it')
    def test_a_constant_named_by_a_computed_name_refuses_the_store(self):
        self._assertKept(
            "Set-Variable -Name ('{1}{0}' -f 'b', 'a') -Value 'x' -Option Constant; $ab = 'y'; Write-Host $ab")

    @wontfix('no script makes the separator variable read-only and then assigns it')
    def test_a_read_only_separator_keeps_its_value(self):
        self._assertKept("Set-Variable OFS '-' -Option ReadOnly; $OFS = '+'; Write-Output ([string]@(1, 2))")

    @wontfix('no script assigns the separator variable in an operand that does not run')
    def test_a_separator_stored_in_an_operand_that_does_not_run_is_not_read(self):
        self._assertKept("$OFS = '-'; $false -and ($OFS = '+'); Write-Output ([string]@(1, 2))")


class TestPs1AStringIsCountedInUtf16CodeUnits(TestPs1):

    @backlog
    def test_a_character_beyond_the_basic_plane_counts_two(self):
        self._assertDeobfuscatesToOneOf(
            "Write-Host ('\U0001F600').Length",
            "Write-Host ('\U0001F600').Length",
            'Write-Host 2',
        )


class TestPs1AFormatItemWithABraceInItsSpecifierRaises(TestPs1):

    @wontfix('no script writes a single brace inside the format specifier of an item')
    def test_a_specifier_holding_an_opening_brace_is_not_folded(self):
        self._assertKept("Write-Host ('{0:a{b}' -f 'x')")


class TestPs1ARoundingKeepsTheSignOfZero(TestPs1):

    @wontfix('no script tells negative zero from zero, which only a division by it shows')
    def test_rounding_a_small_negative_number_is_negative_zero(self):
        self._assertKept('Write-Host (1 / [Math]::Round(-0.4))')


class TestPs1AReplacementReadsTheLastGroupOfThePattern(TestPs1):

    @wontfix('no script or obfuscator writes the last-group token into a replacement')
    def test_the_last_group_token_names_the_last_group_whether_or_not_it_took_part(self):
        self._assertDeobfuscatesToOneOf(
            "Write-Host ('ab' -replace '(a)|(b)', '[$+]')",
            "Write-Host ('ab' -replace '(a)|(b)', '[$+]')",
            "Write-Host '[][b]'",
        )
