from __future__ import annotations

import inspect

from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts.ps1.deobfuscation import Ps1ExpandableStringHoist


class TestPs1ExpandableStringFolding(TestPs1):

    def test_expandable_constant_subexpr(self):
        result = self._deobfuscate("\"\"\"$('hello')\"\"\"")
        self.assertIn('"hello"', result)
        self.assertNotIn('$(', result)

    def test_expandable_pipeline_chain(self):
        result = self._deobfuscate_iterative(
            "\"\"\"$($((312,348,348)|%{[char]($_/3)})-join'')\"\"\"")
        self.assertIn('"htt"', result)
        self.assertNotIn('$(', result)

    def test_expandable_variable_nothing_assigns_folds_to_null(self):
        result = self._deobfuscate("\"\"\"$($x)\"\"\"", remove_junk=False)
        self.assertEqual(result, "'\"\"'")

    def test_expandable_full_chain_with_iex(self):
        result = self._deobfuscate_iterative(
            "$(\"\"\"$($((312,348,348)|%{[char]($_/3)})-join'')\"\"\")"
            " | Invoke-Expression")
        self.assertIn('htt', result)
        self.assertNotIn('Invoke-Expression', result)
        self.assertNotIn('$(', result)


class TestPs1ExpandableExtra(TestPs1):

    def test_variable_string_concat_becomes_expandable(self):
        result = self._deobfuscate("$env:temp + '\\foo.exe'")
        self.assertIn('"${env:Temp}\\foo.exe"', result)

    def test_a_value_producing_subexpression_is_written_into_the_string_and_not_dropped(self):
        self.assertEqual(
            self._deobfuscate('''"prefix$( 1 + 2 )suffix"''', remove_junk=False),
            "'prefix3suffix'")

    def test_expandable_command_subexpr_not_dropped(self):
        result = self._apply(
            '$result = "Value: $(Write-Output 42)"', Ps1ExpandableStringHoist)
        self.assertEqual(result, '$result = "Value: $(Write-Output 42)"')

    def test_expandable_hoist_preserves_assignment_order(self):
        result = self._apply(
            '$z = 1 + "$($a = 1)" + "$($b = $a)"', Ps1ExpandableStringHoist)
        self.assertLess(result.index('$a = 1'), result.index('$b = $a'))

    def test_a_hoisted_subexpression_takes_its_redirection_with_it(self):
        self.assertEqual(
            self._apply('$m = "a$($z = Get-Date > C:\\o.txt)b"', Ps1ExpandableStringHoist),
            inspect.cleandoc("""
                $z = Get-Date > C:\\o.txt
                $m = 'ab'
            """))


class TestPs1ASubexpressionOfThePipelineInputRunsBeforeTheCommand(TestPs1):

    def test_a_separator_the_payload_text_restores_is_in_place_when_the_payload_runs(self):
        source = (
            '''"$( Set-Variable 'OFS' '' )" + 'Write-Host "$(1,2)"' + '''
            '''"$( Set-Variable 'OFS' ' ' )" | Invoke-Expression'''
        )
        self._assertDeobfuscatesToOneOf(source, source, inspect.cleandoc("""
            $OFS = ''
            $OFS = ' '
            Write-Host '1 2'
        """))

    def test_a_payload_reads_what_a_subexpression_after_its_text_assigns(self):
        source = '''\'Write-Host $x\' + "$( $x = 'b' )" | Invoke-Expression'''
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host 'b'")

    def test_a_pipeline_body_reads_what_a_subexpression_after_a_variable_assigns(self):
        source = '''$x = 'a'; $x + "$( $x = 'b' )" | ForEach-Object { Write-Host $x }'''
        self._assertDeobfuscatesToOneOf(
            source,
            source,
            inspect.cleandoc("""
                'a' | ForEach-Object {
                  Write-Host 'b'
                }
            """),
            "Write-Host 'b'",
        )


class TestPs1ASubexpressionAStatementMayNotEvaluateStaysWhereItRuns(TestPs1):

    def test_an_operand_a_false_and_skips_assigns_nothing(self):
        source = """
            $x = 'a'
            $Null = $False -and "$($x = 'b')"
            Write-Host $x
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host 'a'")

    def test_an_operand_a_true_or_skips_assigns_nothing(self):
        source = """
            $x = 'a'
            $Null = $True -or "$($x = 'b')"
            Write-Host $x
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host 'a'")

    def test_a_branch_that_is_not_taken_assigns_nothing(self):
        source = """
            $x = 'a'
            $c = Read-Host
            if ($c) { Write-Host "$($x = 'b')" }
            Write-Host $x
        """
        self._assertDeobfuscatesToOneOf(source, source, """
            $x = 'a'
            $c = Read-Host
            if ($c) {
              $x = 'b'
              Write-Host ''
            }
            Write-Host $x
        """)

    def test_a_block_that_never_runs_assigns_nothing(self):
        source = """
            $x = 'a'
            $Null = { Write-Host "$($x = 'b')" }
            Write-Host $x
        """
        self._assertDeobfuscatesToOneOf(source, source, """
            $x = 'a'
            $Null = {
              $x = 'b'
              Write-Host ''
            }
            Write-Host $x
        """, "Write-Host 'a'")

    def test_an_argument_ahead_of_the_string_reads_the_value_before_the_assignment(self):
        source = """
            $x = Read-Host
            Write-Host $x "$($x = 'b')"
        """
        self._assertDeobfuscatesToOneOf(source, source, """
            $x = Read-Host
            Write-Host $x ''
        """)


class TestPs1AnAssignmentInsideAStringRunsBeforeTheReadsAfterIt(TestPs1):

    def test_a_read_later_in_the_same_expression_sees_the_value_the_string_assigned(self):
        output = self._deobfuscate_iterative(inspect.cleandoc("""
            param($b)
            $a = 0
            $x = $b + "$($a = 1)" + $a
            Write-Host $x
        """))
        self.assertNotIn('+ 0', output)


class TestPs1AnAssignmentInsideAStringIsNeverDropped(TestPs1):

    def test_an_assignment_the_hoist_cannot_move_out_of_the_string_still_runs(self):
        output = self._deobfuscate_iterative(inspect.cleandoc("""
            param($s)
            trap { continue }
            $y = "a$($x = [int]$s)b"
            Write-Host $x $y
        """))
        self.assertRegex(output, r'\$x\s*=')

    def test_an_assignment_in_a_string_inside_the_subexpression_of_another_is_hoisted_too(self):
        self.assertEqual(self._apply(inspect.cleandoc("""
            $y = Read-Host
            $z = "$($a = "$($b = $y)in")out"
            Write-Host $a $b $z
        """), Ps1ExpandableStringHoist, Ps1ExpandableStringHoist), inspect.cleandoc("""
            $y = Read-Host
            $b = $y
            $a = 'in'
            $z = 'out'
            Write-Host $a $b $z
        """))
