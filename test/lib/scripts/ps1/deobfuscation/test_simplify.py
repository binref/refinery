from __future__ import annotations

import inspect

from test import backlog
from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts.ps1.deobfuscation import Ps1AliasInlining, Ps1Simplifications, Ps1WildcardResolution


class TestPS1BracketRemoval(TestPs1):

    def test_string_literal_01(self):
        result = self._deobfuscate('("{0}{2}{1}")')
        self.assertIn(result.strip(), ('"{0}{2}{1}"', "'{0}{2}{1}'"))

    def test_string_literal_02(self):
        result = self._deobfuscate('( ((    \n( "Test"))))')
        self.assertIn(result.strip(), ('"Test"', "'Test'"))

    def test_string_literal_03(self):
        result = self._deobfuscate(inspect.cleandoc("""
            (((
            ( "Tes""t")
            )) )
        """))
        self.assertIn(result.strip(), ('"Tes""t"', '\'Tes"t\''))

    def test_numeric_literal_01(self):
        result = self._deobfuscate('(0x12)')
        self.assertEqual(result.strip(), '0x12')

    def test_numeric_literal_02(self):
        result = self._deobfuscate('( ((    \n( 0x12)  )))')
        self.assertEqual(result.strip(), '0x12')

    def test_numeric_literal_03(self):
        result = self._deobfuscate('((31337) )')
        self.assertEqual(result.strip(), '31337')


class TestPs1NameNormalization(TestPs1):

    def test_wmi_class_name_normalized(self):
        result = self._deobfuscate(
            'Get-WmiObject wIn32_oPErATinGsYsteM'
        )
        self.assertIn('Win32_OperatingSystem', result)
        self.assertNotIn('wIn32_oPErATinGsYsteM', result)

    def test_env_variable_name_normalized(self):
        result = self._deobfuscate('${env:aPpdatA}')
        self.assertIn('AppData', result)
        self.assertNotIn('aPpdatA', result)


class TestPs1SubExpressionSimplification(TestPs1):

    def test_a_subexpression_around_a_cast_that_may_fail_stays(self):
        # With `$s` holding `a`, 5.1 leaves `$y` empty after `$y = $([int]$s)` but unchanged after
        # `$y = [int]$s`.
        self._assertKept("foreach ($s in '5', 'a') { $y = $([int]$s); Write-Host $y }")

    def test_a_subexpression_around_a_cast_that_cannot_fail_goes(self):
        result = self._deobfuscate('$y = $([char]65); Write-Host $y')
        self.assertNotIn('$(', result)

    def test_subexpression_scalar_simplified(self):
        result = self._deobfuscate("$('hello')")
        self.assertEqual(result.strip(), "'hello'")

    def test_replace_on_subexpression(self):
        result = self._deobfuscate("$('hello world').Replace('world', 'there')")
        self.assertIn('hello there', result)
        self.assertNotIn('$(', result)

    def test_subexpression_member_access(self):
        result = self._deobfuscate('$K[$i % $K.$($p) * $f]')
        self.assertIn('$K.$p', result)
        self.assertNotIn('\n*\n', result)

    def test_chained_replace_across_subexpression(self):
        result = self._deobfuscate(
            "$('aXb'.Replace('X', 'Y')).Replace('Y', 'Z')"
        )
        self.assertNotIn('aXb', result)
        self.assertIn('aZb', result)


class TestPs1SimplifyExtra(TestPs1):

    def test_bracket_removal_string(self):
        data = '("hello")'
        result = self._deobfuscate(data)
        self.assertNotIn('(', result)
        self.assertIn('hello', result)

    def test_bracket_removal_integer(self):
        data = '(42)'
        result = self._deobfuscate(data)
        self.assertEqual(result.strip(), '42')

    def test_uncurly_variable(self):
        data = '${variable}'
        result = self._deobfuscate(data)
        self.assertEqual(result.strip(), '$variable')

    def test_case_normalize_invoke_expression(self):
        data = "iNVokE-exPreSSion"
        result = self._deobfuscate(data)
        self.assertIn('Invoke-Expression', result)

    def test_case_normalize_get_variable(self):
        data = 'gEt-VaRIAblE'
        result = self._deobfuscate(data)
        self.assertIn('Get-Variable', result)

    def test_case_normalize_set_variable(self):
        data = 'sEt-VarIAbLE'
        result = self._deobfuscate(data)
        self.assertIn('Set-Variable', result)

    def test_invoke_simplification_member(self):
        data = '[string]$x = $args[0]; $x.Trim.Invoke()'
        result = self._deobfuscate(data)
        self.assertEqual(result, inspect.cleandoc("""
            [string]$x = $args[0]
            $x.Trim()
        """))

    def test_invoke_simplification_quoted_member(self):
        data = '$x."ToString"()'
        result = self._deobfuscate(data)
        self.assertIn('$x.ToString()', result)

    def test_command_invocation_ampersand(self):
        data = '& ("Invoke-Expression")'
        result = self._deobfuscate(data)
        self.assertIn('Invoke-Expression', result)
        self.assertNotIn('&', result)

    def test_command_invocation_dot(self):
        data = ". ('Set-Variable') foo 42"
        result = self._deobfuscate(data)
        self.assertIn('$foo', result)
        self.assertIn('42', result)

    def test_param_block(self):
        result = self._deobfuscate('param($qu, $sec=0, $iv=0)')
        self.assertIn('Param($qu, $sec = 0, $iv = 0)', result)

    def test_backtick_removal_in_variable(self):
        result = self._deobfuscate('${ex`ecu`tion}')
        self.assertNotIn('`', result)
        self.assertNotIn('{', result)
        self.assertEqual(result.strip(), '$execution')

    def test_backtick_variable_with_known_name(self):
        result = self._deobfuscate('${eXeC`uTi`oNCon`tEXt}')
        self.assertNotIn('`', result)
        self.assertNotIn('{', result)
        self.assertEqual(result.strip(), '$ExecutionContext')

    def test_normalize_true_false(self):
        result = self._deobfuscate('$tRUe, $fAlSE')
        self.assertIn('$True', result)
        self.assertIn('$False', result)

    def test_backtick_member_access(self):
        result = self._deobfuscate('$x."me`Th`od"')
        self.assertNotIn('`', result)
        self.assertIn('.meThod', result)

    def test_backtick_function_name_stripped(self):
        result = self._deobfuscate("function tR`iomE { Param($x); return $x }")
        self.assertNotIn('`', result)
        self.assertIn('function tRiomE', result)

    def test_backtick_in_command_name(self):
        result = self._deobfuscate("i`EX 'Write-Host hello'")
        self.assertNotIn('`', result)
        self.assertIn('Write-Host', result)

    def test_backtick_in_parameter_name(self):
        result = self._deobfuscate("Get-WmiObject -w`mI`InS`tAnCe foo")
        self.assertNotIn('`', result)

    def test_gcm_wildcard_not_substituted_as_name(self):
        result = self._apply("& (gcm i*e-e*) 'hi'", Ps1Simplifications, Ps1AliasInlining)
        self.assertEqual(result, "& (Get-Command i*e-e*) 'hi'")

    def test_gcm_concrete_name_resolved(self):
        result = self._apply("& (gcm Write-Output) 'hi'", Ps1WildcardResolution, Ps1Simplifications)
        self.assertEqual(result, "Write-Output 'hi'")


class TestPs1AnInvokeOfAMethodTheReceiverCarriesIsTheCallItself(TestPs1):

    def test_a_method_of_what_a_method_call_hands_back_is_called_directly(self):
        self._assertDeobfuscatesTo(
            "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')"
            ".GetField.Invoke('amsiInitFailed', 'NonPublic,Static')",
            "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')"
            ".GetField('amsiInitFailed', 'NonPublic,Static')",
        )

    def test_a_static_method_of_a_type_is_called_directly(self):
        self._assertDeobfuscatesTo(
            '[Convert]::FromBase64String.Invoke($s)',
            '[Convert]::FromBase64String($s)',
        )

    def test_a_method_of_a_type_read_with_a_dot_is_a_method_of_the_type_object(self):
        self._assertDeobfuscatesTo(
            "[Convert].GetMethod.Invoke('FromBase64String')",
            "[Convert].GetMethod('FromBase64String')",
        )


class TestPs1AParameterNameIsCompletedOnlyForACommandThatBindsByName(TestPs1):

    def test_a_cmdlet_parameter_is_completed_to_its_canonical_spelling(self):
        self.assertEqual(
            self._apply('Get-ChildItem -recurse', Ps1Simplifications),
            'Get-ChildItem -Recurse',
        )

    def test_an_alias_parameter_is_completed_to_its_canonical_spelling(self):
        self.assertEqual(
            self._apply('gci -recurse', Ps1Simplifications),
            'gci -Recurse',
        )

    @backlog
    def test_a_parameter_a_function_does_not_declare_keeps_the_spelling_it_was_written_with(self):
        self.assertEqual(
            self._apply('function f { Write-Host $args } ; f -recurse', Ps1Simplifications),
            inspect.cleandoc("""
                function f {
                  Write-Host $args
                }
                f -recurse
            """),
        )

    def test_a_native_program_argument_keeps_the_spelling_it_was_written_with(self):
        self.assertEqual(
            self._apply('foo.exe -recurse', Ps1Simplifications),
            'foo.exe -recurse',
        )

    def test_an_unresolved_bareword_command_keeps_the_argument_spelling(self):
        self.assertEqual(
            self._apply('zqcmd -recurse', Ps1Simplifications),
            'zqcmd -recurse',
        )


class TestPs1SimplifyRedirections(TestPs1):

    def test_a_redirected_gcm_is_not_resolved_into_the_command_name(self):
        self._assertUnchanged(
            "& (Get-Command 'Write-Host' > C:\\o.txt) 'hi'", Ps1WildcardResolution, Ps1Simplifications)

    def test_an_unredirected_gcm_is_still_resolved(self):
        self.assertEqual(
            self._apply("& (Get-Command 'Write-Host') 'hi'", Ps1WildcardResolution, Ps1Simplifications),
            "Write-Host 'hi'")

    def test_a_refused_resolution_leaves_every_parent_pointer_true(self):
        source = "& (Get-Command 'Write-Host' > C:\\o.txt) 'hi'"
        self._assertTreeIsIntact(source, source, Ps1WildcardResolution, Ps1Simplifications)


class TestPs1CallOperatorRemoval(TestPs1):

    def test_a_leading_dot_is_dropped_from_a_plain_cmdlet(self):
        self.assertEqual(
            self._apply('. Get-ChildItem', Ps1Simplifications),
            'Get-ChildItem')

    def test_a_leading_ampersand_is_dropped_from_a_plain_cmdlet(self):
        self.assertEqual(
            self._apply('& Get-ChildItem', Ps1Simplifications),
            'Get-ChildItem')

    def test_a_dot_is_preserved_when_a_function_redefines_the_cmdlet_name(self):
        source = inspect.cleandoc("""
            function Get-ChildItem {
              'x'
            }
            . Get-ChildItem
        """)
        self._assertUnchanged(source, Ps1Simplifications)

    def test_a_dot_is_preserved_when_the_function_namespace_redefines_the_cmdlet_name(self):
        source = inspect.cleandoc("""
            ${function:Get-ChildItem} = {
              'x'
            }
            . Get-ChildItem
        """)
        self._assertUnchanged(source, Ps1Simplifications)


class TestPs1AParameterWrittenWithATypographicDash(TestPs1):

    def test_a_native_program_is_handed_the_parameter_as_written(self):
        self._assertKept('cmd.exe /c echo –x')

    def test_a_cmdlet_parameter_is_written_with_the_dash_it_binds_by(self):
        self._assertDeobfuscatesTo('Get-Item –Path x', 'Get-Item -Path x')


class TestPs1ABacktickInAQuotedCommandNameIsPartOfTheName(TestPs1):

    def test_a_single_quoted_name_holding_a_backtick_is_not_another_command(self):
        self._assertKept("& 'Wri`te-Host' 'x'")


class TestPs1ACommandNameNestedTooDeepToParseStaysQuoted(TestPs1):

    def test_a_folded_name_of_four_hundred_brackets_is_written_behind_the_call_operator(self):
        self._assertDeobfuscatesTo("& ('(' * 400) 'x'", F"& '{'(' * 400}' 'x'")


class TestPs1SimplifyModuleDependencies(TestPs1):

    def test_the_simplify_module_does_not_reference_builtin_command_tables(self):
        from refinery.lib.scripts.ps1.deobfuscation import simplify
        source = inspect.getsource(simplify)
        for identifier in ('KNOWN_CMDLETS', 'KNOWN_ALIAS'):
            with self.subTest(identifier=identifier):
                self.assertNotRegex(source, RF'\b{identifier}\b')
