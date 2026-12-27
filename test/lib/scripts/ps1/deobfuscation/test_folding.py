from __future__ import annotations

import inspect

from test import backlog, opportunity
from test.lib.scripts import a_program
from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts.ps1.deobfuscation import Ps1ConstantFolding, Ps1ConstantInlining


class TestPS1StringConcatenations(TestPs1):

    def test_concat_basic(self):
        data = "'foo' + 'bar'"
        result = self._deobfuscate(data)
        self.assertIn('foobar', result)

    def test_concat_double_quotes(self):
        data = '"hel" + "lo"'
        result = self._deobfuscate(data)
        self.assertIn('hello', result)

    def test_uneven(self):
        result = self._deobfuscate("'T'+'b'+'c'")
        self.assertIn('Tbc', result)

    def test_concatenation(self):
        result = self._deobfuscate('"bla" + "foo" +"bar"')
        self.assertIn('blafoobar', result)

    def test_uneven_special_chars(self):
        result = self._deobfuscate('$t = "bla " + "\\foo" + "bar baz"')
        self.assertIn('bla \\foobar baz', result)

    def test_not_inside_string(self):
        result = self._deobfuscate('''$t="'bla ' + '\\foo'"; $t = $t + 'bar' + "baz"''')
        self.assertIn("'bla ' + '\\foo'", result)
        self.assertIn('barbaz', result)

    def test_variable_substitution(self):
        result = self._deobfuscate('''$y = "$y"+'$z'; Write-Output $y''')
        self.assertIn('$z', result)

    def test_a_format_string_around_an_unset_variable_formats_as_if_it_were_empty(self):
        source = '"{0}${SEP}{1}" -f \'Hello\', \'World\''
        self._assertDeobfuscatesToOneOf(source, source, "'HelloWorld'")

    @opportunity
    def test_a_format_string_around_an_unset_variable_folds_to_the_text_without_it(self):
        self.assertEqual(
            self._deobfuscate('"{0}${SEP}{1}" -f \'Hello\', \'World\''), "'HelloWorld'"
        )

    def test_a_format_naming_an_argument_it_lacks_is_kept_or_removed_as_a_failing_line(self):
        source = "'{0}{2}{1}' -f 'Hello', 'World'"
        self._assertDeobfuscatesToOneOf(source, source, '')

    @opportunity
    def test_a_format_naming_an_argument_it_lacks_is_removed_as_a_failing_line(self):
        self.assertEqual(self._deobfuscate("'{0}{2}{1}' -f 'Hello', 'World'"), '')

    def test_all_single_quotes(self):
        result = self._deobfuscate(R"""'{0}{2}{1}'-f 'signa','ures','t'""")
        self.assertIn('signatures', result)

    def test_mixed_quotes(self):
        result = self._deobfuscate(R'''"{0}{2}{1}"-f 'signa','ures',"t"''')
        self.assertIn('signatures', result)

    def test_format_string_with_chars(self):
        result = self._deobfuscate('("{0}na{2}{1}"-f \'sig\',\'ures\',\'t\')')
        self.assertIn('signatures', result)

    def test_multiple_occurrences(self):
        result = self._deobfuscate(
            '"{10}{1}{0}{5}{9}{7}{8}{7}{3}{6}{2}{7}{4}{4}{10}{5}{1}"'
            "-f'v','n','r','x','s','o','p','e','-','k','i'"
        )
        self.assertIn('invoke-expression', result)

    def test_format_string_escaped_braces(self):
        result = self._deobfuscate('"{0} {{literal}}" -f "test"')
        self.assertIn('test {literal}', result)

    def test_format_string_only_escaped_braces(self):
        result = self._deobfuscate('"{{hello}}" -f "unused"')
        self.assertEqual(result, "'{hello}'")

    def test_string_concat_static_method(self):
        result = self._deobfuscate("[String]::Concat('a', 'b', 'c')")
        self.assertEqual(result, "'abc'")

    def test_join_single_string(self):
        result = self._deobfuscate("-Join @('hello')")
        self.assertEqual(result, "'hello'")

    def test_string_join_variadic_empty_separator(self):
        data = "[String]::Join('', 'Nam', 'e')"
        result = self._deobfuscate(data)
        self.assertIn("'Name'", result)

    def test_string_join_variadic_with_separator(self):
        data = "[String]::Join('-', 'a', 'b', 'c')"
        result = self._deobfuscate(data)
        self.assertIn("'a-b-c'", result)

    def test_replace_after_concat(self):
        result = self._deobfuscate("$([String]::Concat('h_llo')).Replace('_', 'e')")
        self.assertEqual(result, "'hello'")

    def test_string_join_static_with_separator(self):
        data = "[String]::Join(',', @('a','b','c'))"
        result = self._deobfuscate(data)
        self.assertIn('a,b,c', result)


class TestPS1StringReplace(TestPs1):

    def test_real_world_01(self):
        data = '''-RepLaCe"UVL",""""-CrePLAcE "MQo","``" -RepLaCe ("0"+"N"+"R"),"'"-CrePLAcE'eV5',"`$"-CrePLAcE  '31V',"|")'''
        result = self._deobfuscate(data, remove_junk=False)
        self.assertIn('0NR', result)

    def test_a_chain_of_replacements_writing_quote_characters_folds_to_its_text(self):
        result = self._deobfuscate(
            '''"UVL0NR"-RepLaCe"UVL",""""-RepLaCe "0NR","'"-CrePLAcE  '31V',"|"''',
            remove_junk=False,
        )
        self.assertEqual(result, "'\"'''")

    def test_string_replace_method(self):
        data = '"haystack".Replace("hay","needle")'
        result = self._deobfuscate(data)
        self.assertIn('needlestack', result)

    def test_string_replace_operator(self):
        data = '"Hello World" -replace "World","Earth"'
        result = self._deobfuscate(data)
        self.assertIn('Hello Earth', result)

    def test_chained_replace_operator(self):
        data = '"ABCDEF" -replace \'AB\',\'ab\' -replace \'CD\',\'cd\' -replace \'EF\',\'ef\''
        result = self._deobfuscate(data)
        self.assertIn('abcdef', result)

    def test_replace_with_backslash_replacement(self):
        data = "'MarkXPath' -Replace 'X', '\\'"
        result = self._deobfuscate(data)
        self.assertIn('Mark\\Path', result)
        self.assertNotIn('-Replace', result)

    def test_chained_replace_on_herestring(self):
        data = inspect.cleandoc("""
            (@'
            aXb cYd
            '@ -Replace 'X', '1' -Replace 'Y', '2')
        """)
        result = self._deobfuscate_iterative(data)
        self.assertIn('a1b', result)
        self.assertIn('c2d', result)
        self.assertNotIn('-Replace', result)

    def test_trivial(self):
        result = self._deobfuscate('''"Hello World".replace('l', "FOO")''')
        self.assertIn('HeFOOFOOo WorFOOd', result)

    @backlog
    def test_a_replace_in_a_command_argument_reaches_the_command_as_the_text_it_spells(self):
        result = self._deobfuscate(
            '''Write-Output "The $product costs `$100 for the average person." -replace '$', "\u20ac";''')
        self.assertIn(' -replace ', result)


class TestPs1AByteArrayDecodedFromBase64KeepsItsElementType(TestPs1):

    def test_a_decoded_byte_shifted_by_seven_wraps_at_eight_bits(self):
        output = self._deobfuscate_iterative(
            "$b = [Convert]::FromBase64String('QQ=='); Write-Host ($b[0] -shl 7)"
        )
        self.assertIn(output, ('Write-Host 128', 'Write-Host ([byte]128)'))


class TestPs1ComparisonFolding(TestPs1):

    def test_eq_true(self):
        result = self._deobfuscate('(3 -eq 3)')
        self.assertIn('$True', result)

    def test_eq_false(self):
        result = self._deobfuscate('(3 -eq 4)')
        self.assertIn('$False', result)

    def test_lt_true(self):
        result = self._deobfuscate('(1 -lt 2)')
        self.assertIn('$True', result)

    def test_ge_false(self):
        result = self._deobfuscate('(-296 -ge 44)')
        self.assertIn('$False', result)

    def test_le_negative(self):
        result = self._deobfuscate('(81 -le -230)')
        self.assertIn('$False', result)

    def test_parenthesized_operands(self):
        result = self._deobfuscate('((5) -gt (3))')
        self.assertIn('$True', result)

    def test_non_constant_unchanged(self):
        result = self._deobfuscate(inspect.cleandoc("""
            $x = $env:V
            ($x -eq 3)
        """), remove_junk=False)
        self.assertIn('-Eq', result)


class TestPs1StringEqualityFolding(TestPs1):

    def test_eq_false(self):
        self.assertEqual(self._apply("'m' -eq 'z'", Ps1ConstantFolding), '$False')

    def test_eq_true(self):
        self.assertEqual(self._apply("'abc' -eq 'abc'", Ps1ConstantFolding), '$True')

    def test_ne_true(self):
        self.assertEqual(self._apply("'a' -ne 'b'", Ps1ConstantFolding), '$True')

    def test_ne_false(self):
        self.assertEqual(self._apply("'a' -ne 'a'", Ps1ConstantFolding), '$False')

    def test_eq_case_insensitive_by_default(self):
        self.assertEqual(self._apply("'M' -eq 'm'", Ps1ConstantFolding), '$True')

    def test_ieq_case_insensitive(self):
        self.assertEqual(self._apply("'M' -ieq 'm'", Ps1ConstantFolding), '$True')

    def test_ceq_case_sensitive(self):
        self.assertEqual(self._apply("'M' -ceq 'm'", Ps1ConstantFolding), '$False')

    def test_cne_case_sensitive(self):
        self.assertEqual(self._apply("'M' -cne 'm'", Ps1ConstantFolding), '$True')

    def test_ordering_not_folded(self):
        self.assertEqual(self._apply("'a' -lt 'b'", Ps1ConstantFolding), "'a' -lt 'b'")

    def test_the_sharp_s_equals_a_double_s_under_the_invariant_culture(self):
        self.assertIn(self._apply("'ß' -eq 'SS'", Ps1ConstantFolding), ("'ß' -eq 'SS'", '$True'))
        self.assertIn(self._apply("'ß' -ieq 'ss'", Ps1ConstantFolding), ("'ß' -ieq 'ss'", '$True'))


class TestPs1LogicalFolding(TestPs1):

    def test_and_true_false(self):
        self.assertEqual(self._apply('$true -and $false', Ps1ConstantFolding), '$False')

    def test_or_true_false(self):
        self.assertEqual(self._apply('$true -or $false', Ps1ConstantFolding), '$True')

    def test_xor_true_true(self):
        self.assertEqual(self._apply('$true -xor $true', Ps1ConstantFolding), '$False')

    def test_xor_true_false(self):
        self.assertEqual(self._apply('$true -xor $false', Ps1ConstantFolding), '$True')

    def test_null_operand_is_false(self):
        self.assertEqual(self._apply('$null -and $true', Ps1ConstantFolding), '$False')

    def test_unknown_operand_not_folded(self):
        self.assertEqual(self._apply('$x -and $false', Ps1ConstantFolding), '$x -and $false')


class TestPs1RegexFolding(TestPs1):

    def test_regex_matches_simple(self):
        result = self._deobfuscate("[Regex]::Matches('abc123def', '\\d+').Groups.Captures.Groups.Value")
        self.assertIn("'123'", result)

    def test_regex_without_value_access_not_inlined(self):
        result = self._deobfuscate(
            """
            [Regex]::Matches('REFINERY', '[RF]') | Write-Output;
            """
        )
        self.assertIn('REFINERY', result)

    def test_regex_matches_dot_righttoleft(self):
        result = self._deobfuscate_iterative(
            "(-Join [Regex]::Matches('dlroW olleH', '.', 'RightToLeft'))")
        self.assertIn('Hello World', result)

    def test_regex_matches_dot_righttoleft_mapped(self):
        result = self._deobfuscate_iterative(
            "-Join([Regex]::Matches('dlroW olleH', '.', 'RightToLeft')|%{$_.Groups.Value})")
        self.assertIn('Hello World', result)

    def test_regex_matches_integer_option(self):
        result = self._deobfuscate_iterative(
            "(-Join [Regex]::Matches('olleH', '.', 64))")
        self.assertIn('Hello', result)

    def test_regression_props_of_constant_are_null(self):
        self.assertEqual(self._deobfuscate("'a'.Value"), '$Null')
        self.assertEqual(self._deobfuscate("'a'.fLaBu"), '$Null')

    def test_regex_matches_combined_options(self):
        result = self._deobfuscate(
            "[Regex]::Matches('aAbBcC', '[a-c]', 'IgnoreCase, RightToLeft').Value")
        self.assertIn("'C'", result)
        self.assertIn("'c'", result)
        self.assertNotIn('Value', result)

    def test_regex_match_single(self):
        result = self._deobfuscate("[Regex]::Match('abc123def456', '\\d+').Value")
        self.assertIn("'123'", result)
        self.assertNotIn('456', result)

    def test_regex_match_no_match(self):
        result = self._deobfuscate("[Regex]::Match('hello', '\\d+')|%{$_.Value}")
        self.assertIn("''", result)
        self.assertNotIn("Value", result)

    def test_regex_replace_static(self):
        result = self._deobfuscate("[Regex]::Replace('Hello World', 'World', 'Earth')")
        self.assertIn('Hello Earth', result)

    def test_regex_replace_with_pattern(self):
        result = self._deobfuscate("[Regex]::Replace('abc123def456', '\\d+', 'X')")
        self.assertIn('abcXdefX', result)

    def test_regex_matches_fully_qualified_type(self):
        result = self._deobfuscate(
            "[Text.RegularExpressions.Regex]::Matches('abc', '.')|%{$_.Value}")
        self.assertIn("'a'", result)
        self.assertIn("'b'", result)
        self.assertIn("'c'", result)
        self.assertNotIn("Value", result)

    def test_regex_join_chain(self):
        result = self._deobfuscate_iterative(
            "-Join [Regex]::Matches('!o!l!l!e!H', '[^!]', 'RightToLeft')")
        self.assertIn('Hello', result)


class TestPs1SubstringFolding(TestPs1):

    def test_substring_one_arg(self):
        result = self._deobfuscate("'Hello World'.Substring(6)")
        self.assertIn("'World'", result)
        self.assertNotIn('Substring', result)

    def test_substring_two_args(self):
        result = self._deobfuscate("'Hello World'.Substring(0, 5)")
        self.assertIn("'Hello'", result)
        self.assertNotIn('Substring', result)

    def test_a_substring_out_of_bounds_is_kept_or_removed_as_a_failing_line(self):
        source = "'abc'.Substring(0, 10)"
        self._assertDeobfuscatesToOneOf(source, source, '')

    @opportunity
    def test_a_substring_out_of_bounds_is_removed_as_a_failing_line(self):
        self.assertEqual(self._deobfuscate("'abc'.Substring(0, 10)"), '')


class TestPs1StringInsertRemoveFolding(TestPs1):

    def test_string_insert(self):
        result = self._deobfuscate("'hello'.Insert(0, 'X')")
        self.assertEqual(result, "'Xhello'")

    def test_string_insert_middle(self):
        result = self._deobfuscate("'hello'.Insert(2, 'XY')")
        self.assertEqual(result, "'heXYllo'")

    def test_string_insert_end(self):
        result = self._deobfuscate("'hello'.Insert(5, '!')")
        self.assertEqual(result, "'hello!'")

    def test_string_remove_one_arg(self):
        result = self._deobfuscate("'hello'.Remove(3)")
        self.assertEqual(result, "'hel'")

    def test_string_remove_two_args(self):
        result = self._deobfuscate("'hello'.Remove(1, 2)")
        self.assertEqual(result, "'hlo'")

    def test_string_insert_remove_chain(self):
        result = self._deobfuscate("'abcdef'.Remove(2, 1).Insert(0, 'X')")
        self.assertEqual(result, "'Xabdef'")


class TestPs1LengthFolding(TestPs1):

    def test_string_length(self):
        self.assertEqual(self._deobfuscate("'Hello'.Length"), '5')

    def test_array_length(self):
        self.assertEqual(self._deobfuscate('@(1, 2, 3).Length'), '3')

    def test_array_count(self):
        self.assertEqual(self._deobfuscate('@(1, 2, 3).Count'), '3')

    def test_string_length_via_variable(self):
        result = self._deobfuscate("$x = 'Hello'; Write-Host $x.Length")
        self.assertIn('5', result)


class TestPs1ControlCharStringLiteral(TestPs1):

    def test_a_format_with_only_a_newline_folds_only_to_a_literal_that_escapes_the_line_break(self):
        code = '"{0}`n{1}" -f "hello","world"'
        self._assertDeobfuscatesToOneOf(code, code, '"hello`nworld"')

    def test_tab_in_format_produces_backtick_escape(self):
        code = '"{0}`t{1}" -f "a","b"'
        self.assertEqual(self._deobfuscate(code), '"a`tb"')

    def test_mixed_newline_and_control_chars_produces_dq_string(self):
        code = '"{0}`n`t{1}" -f "a","b"'
        self.assertEqual(self._deobfuscate(code), '"a`n`tb"')

    def test_concat_with_control_chars_no_raw_embedding(self):
        code = "'hello' + \"`tworld\""
        self.assertEqual(self._deobfuscate(code), '"hello`tworld"')


class TestPs1StringMultiplicationFolding(TestPs1):

    def test_string_times_int(self):
        result = self._deobfuscate("'x' * 5")
        self.assertIn('xxxxx', result)
        self.assertNotIn('*', result)

    def test_int_times_string(self):
        result = self._deobfuscate("3 * 'ab'")
        self.assertNotIn('ababab', result)

    def test_string_multiply_in_expression(self):
        result = self._deobfuscate("$x = 'A' * 3 + 'B'")
        self.assertIn('AAAB', result)

    def test_string_multiply_zero(self):
        result = self._deobfuscate("'hello' * 0")
        self.assertNotIn('hello', result)
        self.assertNotIn('*', result)


class TestPs1RangeExpressionFolding(TestPs1):

    def test_ascending_range(self):
        result = self._deobfuscate('1..3')
        self.assertIn('1', result)
        self.assertIn('2', result)
        self.assertIn('3', result)

    def test_descending_range(self):
        result = self._deobfuscate('3..1')
        self.assertIn('3', result)
        self.assertIn('2', result)
        self.assertIn('1', result)

    def test_char_array_cast_on_range(self):
        result = self._deobfuscate("[char[]](65..67) -Join ''")
        self.assertIn('ABC', result)

    def test_single_element_range(self):
        result = self._deobfuscate('5..5')
        self.assertIn('5', result)
        self.assertNotIn('..', result)

    def test_range_used_as_index(self):
        result = self._deobfuscate("'ABCDEFG'[1..3] -Join ''")
        self.assertIn('BCD', result)
        self.assertNotIn('..', result)


class TestPs1UnaryOperatorFolding(TestPs1):

    def test_bnot_integer(self):
        self.assertEqual(self._apply('$x = -bnot 0', Ps1ConstantFolding), '$x = -1')

    def test_bnot_hex(self):
        self.assertEqual(self._apply('$x = -bnot 0xFF00', Ps1ConstantFolding), '$x = -65281')

    def test_not_zero(self):
        result = self._deobfuscate('-not 0')
        self.assertIn('$True', result)

    def test_not_nonzero(self):
        result = self._deobfuscate('-not 1')
        self.assertIn('$False', result)

    def test_not_true(self):
        result = self._deobfuscate('-not $True')
        self.assertIn('$False', result)

    def test_bang_false(self):
        result = self._deobfuscate('!$False')
        self.assertIn('$True', result)


class TestPs1ComplementIsFoldedAtTheWidthItsOperandTakes(TestPs1):

    def test_a_narrow_integer_operand_widens_to_an_int32(self):
        self.assertEqual(self._apply('$x = -bnot [byte]5', Ps1ConstantFolding), '$x = -6')

    def test_a_long_operand_stays_a_long(self):
        self.assertEqual(self._apply('$x = -bnot 1L', Ps1ConstantFolding), '$x = -2L')

    def test_an_unsigned_operand_keeps_its_unsigned_width(self):
        self.assertEqual(
            self._apply('$x = -bnot [uint32]7', Ps1ConstantFolding), '$x = [uint32]4294967288')

    def test_an_operand_5_1_converts_to_a_number_is_complemented_at_the_number(self):
        self.assertEqual(self._apply('$x = -bnot $null', Ps1ConstantFolding), '$x = -1')
        self.assertEqual(self._apply('$x = -bnot $true', Ps1ConstantFolding), '$x = -2')
        self.assertEqual(self._apply("$x = -bnot '5'", Ps1ConstantFolding), '$x = -6')
        self.assertEqual(self._apply('$x = -bnot [char]65', Ps1ConstantFolding), '$x = -66')
        self.assertEqual(self._apply('$x = -bnot 1.5', Ps1ConstantFolding), '$x = -3')
        self.assertEqual(self._apply('$x = -bnot 10d', Ps1ConstantFolding), '$x = -11')

    def test_a_complement_folded_to_a_negative_number_in_an_argument_is_parenthesized(self):
        self.assertEqual(
            self._deobfuscate('$t = -bnot 0xFF00; Write-Output $t'), 'Write-Output (-65281)')

    def test_a_string_that_spells_no_number_is_left_where_it_stands(self):
        self._assertUnchanged("$x = -bnot 'abc'", Ps1ConstantFolding)

    def test_a_real_whose_width_no_measurement_covers_is_left_where_it_stands(self):
        self._assertUnchanged('$x = -bnot 3000000000.0', Ps1ConstantFolding)


class TestPs1AHexadecimalLiteralIsNegativeWhereverItsNumberIsRead(TestPs1):

    def test_a_range_counts_from_the_negative_number_the_bound_names(self):
        self.assertEqual(self._apply('$x = 0xFFFFFFFF..1', Ps1ConstantFolding), '$x = -1, 0, 1')

    def test_an_index_into_an_array_counts_from_the_end(self):
        self.assertEqual(
            self._apply('$x = @(10, 20, 30)[0xFFFFFFFF]', Ps1ConstantFolding), '$x = 30')

    def test_an_index_into_a_string_counts_from_the_end(self):
        self.assertEqual(
            self._apply("$x = 'ABCDE'[0xFFFFFFFF]", Ps1ConstantFolding), '$x = [char]69')

    def test_a_conversion_reads_its_argument_as_the_negative_number(self):
        self.assertEqual(
            self._apply('$x = [Convert]::ToInt32(0xFFFFFFFF)', Ps1ConstantFolding), '$x = -1')

    def test_a_conversion_reads_its_base_as_the_number_the_literal_names(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToInt32('7f', 0x10)", Ps1ConstantFolding), '$x = 127')

    def test_a_byte_offset_is_read_as_the_number_the_literal_names(self):
        self.assertEqual(
            self._apply(
                '$x = [BitConverter]::ToString(@(0x41, 0x42, 0x43, 0x44), 0x1, 2)',
                Ps1ConstantFolding),
            "$x = '42-43'",
        )

    def test_a_repeat_count_is_read_as_the_number_the_literal_names(self):
        self.assertEqual(self._apply("$x = 'ab' * 0x3", Ps1ConstantFolding), "$x = 'ababab'")

    def test_a_format_argument_is_formatted_as_the_negative_number_it_is(self):
        self.assertEqual(
            self._apply("$x = '{0:D3}' -f 0xFFFFFFFF", Ps1ConstantFolding), "$x = '-001'")
        self.assertEqual(
            self._apply("$x = '{0:D3}' -f 4294967295", Ps1ConstantFolding), "$x = '4294967295'")

    def test_a_loop_whose_bound_is_the_negative_number_never_runs(self):
        self.assertEqual(
            self._deobfuscate('for ($i = 0; $i -lt 0xFFFFFFFF; $i++) { Write-Output 1 }'),
            '$i = 0',
        )
        self.assertEqual(
            self._deobfuscate('for ($i = 0; $i -lt 4294967295; $i++) { Write-Output 1 }'),
            inspect.cleandoc("""
                for ($i = 0; $i -LT 4294967295; $i++) {
                  Write-Output 1
                }
            """),
        )


class TestPs1AnIntegerSiteDeclinesWhereFivePointOneThrows(TestPs1):

    def test_a_character_code_no_char_holds_is_not_folded(self):
        self._assertUnchanged('$x = [Convert]::ToChar(0xFFFFFFFF)', Ps1ConstantFolding)

    def test_a_conversion_base_no_conversion_accepts_is_not_folded(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('11', 0xFFFFFFF0)", Ps1ConstantFolding)

    def test_a_number_no_byte_holds_is_not_folded_into_a_byte_array(self):
        self._assertUnchanged('$x = [BitConverter]::ToString(@(0xFFFFFFFF))', Ps1ConstantFolding)

    def test_an_offset_outside_the_array_is_not_folded(self):
        self._assertUnchanged(
            '$x = [BitConverter]::ToString(@(0x41, 0x42, 0x43, 0x44), 0xFFFFFFFF, 2)',
            Ps1ConstantFolding,
        )


class TestPs1AValueThatIsNoIntegerIsNotReadAsOne(TestPs1):

    def test_a_real_repeat_count_is_rounded_and_not_truncated(self):
        source = "$x = 'ab' * 1.5"
        self.assertIn(self._apply(source, Ps1ConstantFolding), (source, "$x = 'abab'"))

    def test_a_real_repeat_count_folds_to_the_rounded_repetition(self):
        self.assertEqual(self._apply("$x = 'ab' * 1.5", Ps1ConstantFolding), "$x = 'abab'")

    def test_a_real_index_is_rounded_and_not_truncated(self):
        source = '$x = @(10, 20, 30)[1.5]'
        self.assertIn(self._apply(source, Ps1ConstantFolding), (source, '$x = 30'))

    @opportunity
    def test_a_real_index_folds_to_the_rounded_element(self):
        self.assertEqual(self._apply('$x = @(10, 20, 30)[1.5]', Ps1ConstantFolding), '$x = 30')

    def test_a_real_byte_is_the_whole_one_it_rounds_to(self):
        self.assertEqual(
            self._apply('$x = [BitConverter]::ToString(@(1.5))', Ps1ConstantFolding), "$x = '02'")

    def test_a_real_conversion_base_is_not_truncated_to_a_whole_one(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('41', 16.0)", Ps1ConstantFolding)

    def test_a_repeat_count_of_a_type_that_holds_no_width_is_the_number_it_converts_to(self):
        for source, repeated in [
            ("$x = 'ab' * $null", "$x = ''"),
            ("$x = 'ab' * $true", "$x = 'ab'"),
            ("$x = 'ab' * '3'", "$x = 'ababab'"),
        ]:
            with self.subTest(source):
                self.assertIn(self._apply(source, Ps1ConstantFolding), (source, repeated))

    @opportunity
    def test_a_repeat_count_of_a_type_that_holds_no_width_folds_to_the_repetition(self):
        self.assertEqual(self._apply("$x = 'ab' * $null", Ps1ConstantFolding), "$x = ''")
        self.assertEqual(self._apply("$x = 'ab' * $true", Ps1ConstantFolding), "$x = 'ab'")
        self.assertEqual(self._apply("$x = 'ab' * '3'", Ps1ConstantFolding), "$x = 'ababab'")


class TestPs1ReplicatingAStringANegativeNumberOfTimes(TestPs1):

    def test_a_negative_repeat_count_leaves_the_replication_where_it_stands(self):
        self._assertUnchanged("$x = 'ab' * 0xFFFFFFFF", Ps1ConstantFolding)

    def test_a_negative_repeat_count_written_in_decimal_is_no_different(self):
        self._assertUnchanged("$x = 'ab' * -1", Ps1ConstantFolding)

    def test_a_zero_repeat_count_is_the_empty_string_and_not_a_refusal(self):
        self.assertEqual(self._apply("$x = 'ab' * 0", Ps1ConstantFolding), "$x = ''")


class TestPs1ConvertFolding(TestPs1):

    def test_toint32_hex_base(self):
        result = self._deobfuscate("[Convert]::ToInt32('41', 16)")
        self.assertIn('65', result)
        self.assertNotIn('Convert', result)

    def test_toint32_binary_base(self):
        result = self._deobfuscate("[Convert]::ToInt32('01000001', 2)")
        self.assertIn('65', result)

    def test_toint32_decimal_string(self):
        result = self._deobfuscate("[Convert]::ToInt32('123')")
        self.assertIn('123', result)
        self.assertNotIn('Convert', result)

    def test_tobyte(self):
        result = self._deobfuscate("[Convert]::ToByte('FF', 16)")
        self.assertIn('255', result)

    def test_tochar(self):
        self.assertEqual(self._deobfuscate('[Convert]::ToChar(65)'), '[char]65')

    def test_toint32_octal_base(self):
        result = self._deobfuscate("[Convert]::ToInt32('77', 8)")
        self.assertIn('63', result)


class TestPs1NegativeIndexFolding(TestPs1):

    def test_string_negative_one(self):
        self.assertEqual(self._deobfuscate("'hello'[-1]"), '[char]111')

    def test_string_negative_two(self):
        self.assertEqual(self._deobfuscate("'ABCDE'[-2]"), '[char]68')

    def test_array_negative_one(self):
        result = self._deobfuscate('@(10, 20, 30)[-1]')
        self.assertIn('30', result)
        self.assertNotIn('-1', result)

    def test_string_multi_negative_index(self):
        result = self._deobfuscate("'ABCDE'[-1, -3] -Join ''")
        self.assertIn('EC', result)


class TestPs1FormatStringSpecifiers(TestPs1):

    def test_hex_uppercase(self):
        result = self._deobfuscate("'{0:X2}' -f 65")
        self.assertIn('41', result)

    def test_hex_lowercase(self):
        result = self._deobfuscate("'{0:x4}' -f 255")
        self.assertIn('00ff', result)

    def test_decimal_padding(self):
        result = self._deobfuscate("'{0:D3}' -f 7")
        self.assertIn('007', result)

    def test_alignment_right(self):
        result = self._deobfuscate("'{0,5}' -f 'hi'")
        self.assertIn('   hi', result)

    def test_alignment_left(self):
        result = self._deobfuscate("'{0,-5}' -f 'hi'")
        self.assertIn('hi   ', result)

    def test_alignment_with_format(self):
        result = self._deobfuscate("'{0,6:X2}' -f 255")
        self.assertIn('    FF', result)

    def test_hex_multi_arg(self):
        result = self._deobfuscate("'{0:X2}{1:X2}' -f 72, 105")
        self.assertIn('4869', result)


class TestPs1AFormatItemTheFrameworkReadsDifferentlyIsNotFolded(TestPs1):

    def test_a_precision_written_with_a_superscript_digit_is_kept(self):
        self._assertKept("Write-Host ('{0:X²}' -f 255)")

    def test_a_precision_of_three_digits_is_kept(self):
        self._assertKept("Write-Host ('{0:D100}' -f 5)")

    def test_an_alignment_of_eight_digits_is_kept(self):
        self._assertKept("Write-Host ('{0,10000000}' -f 'x').Length")

    def test_an_index_written_with_a_digit_from_another_script_is_kept(self):
        self._assertKept("Write-Host ('{٣}' -f 1, 2, 3, 4)")

    def test_an_index_of_more_digits_than_python_converts_is_kept(self):
        self._assertKept(F"Write-Host ('{{{'1' * 4301}}}' -f 'x')")


class TestPs1OnlyAnArrayOfReferencesIsTheListOfFormatArguments(TestPs1):

    def test_an_integer_array_is_one_format_argument(self):
        self._assertKept("Write-Host ('{0}|{1}' -f [int[]](1, 2))")

    def test_a_character_array_is_one_format_argument(self):
        self._assertKept("Write-Host ('{0}' -f [char[]]'ab')")

    def test_an_integer_array_handed_to_string_format_is_one_argument(self):
        self._assertKept("""
            function f {
              [string]::Format('{0}', [int[]](1, 2))
            }
            Write-Host (f)
        """)

    def test_a_string_array_is_the_list_of_format_arguments(self):
        self._assertDeobfuscatesTo(
            "Write-Host ('{0}|{1}' -f [string[]]('a', 'b'))",
            "Write-Host 'a|b'",
        )


class TestPs1BitConverterFolding(TestPs1):

    def test_tostring_basic(self):
        result = self._deobfuscate('[BitConverter]::ToString(@(0x41, 0x42, 0x43))')
        self.assertIn('41-42-43', result)

    def test_tostring_single_byte(self):
        result = self._deobfuscate('[BitConverter]::ToString(@(0xFF))')
        self.assertNotIn('BitConverter', result)
        self.assertIn('FF', result)

    def test_tostring_with_offset_and_length(self):
        result = self._deobfuscate('[BitConverter]::ToString(@(0x41, 0x42, 0x43, 0x44), 1, 2)')
        self.assertIn('42-43', result)


class TestPs1EnvironmentVariableFolding(TestPs1):

    def test_comspec(self):
        result = self._deobfuscate("[Environment]::GetEnvironmentVariable('ComSpec')")
        self.assertIn('cmd.exe', result)
        self.assertNotIn('GetEnvironmentVariable', result)

    def test_os(self):
        result = self._deobfuscate("[Environment]::GetEnvironmentVariable('OS')")
        self.assertIn('Windows_NT', result)

    def test_unknown_variable_not_folded(self):
        result = self._deobfuscate("[Environment]::GetEnvironmentVariable('CUSTOM_VAR')")
        self.assertIn('GetEnvironmentVariable', result)

    def test_the_preserving_model_keeps_a_dot_net_spelled_read_of_a_stored_name(self):
        self._assertKept(
            """
                $env:ComSpec = 'x'
                Write-Output ([Environment]::GetEnvironmentVariable('ComSpec'))
            """,
            preserve_environment=True,
        )

    def test_set_content_onto_a_name_the_engine_supplied_keeps_the_read(self):
        """
        A `Set-Content` onto the drive rewrites the name, so the default the engine gave it before
        the script ran is not what the read observes: the read keeps the name in either model,
        where a store nothing reads used to leave the ambient default answering it.
        """
        self._assertKept(
            """
                Set-Content env:ComSpec 'x'
                Write-Output $env:ComSpec
            """,
            preserve_environment=True,
        )
        self._assertKept(
            """
                Set-Content env:ComSpec 'x'
                Write-Output $env:ComSpec
            """,
        )

    def test_a_stored_value_does_not_answer_a_read_below_a_set_content(self):
        """
        The same command between the store and the read: what the read observes is what the
        command wrote, so folding it to the stored value above would miscompile in the folding
        model too.
        """
        self._assertKept(
            """
                $env:zq = 'ab'
                Set-Content env:zq 'cd'
                Write-Output $env:zq
            """,
            preserve_environment=True,
        )
        self._assertKept(
            """
                $env:zq = 'ab'
                Set-Content env:zq 'cd'
                Write-Output $env:zq
            """,
        )

    def test_a_stored_value_does_not_answer_a_read_below_an_add_content(self):
        """
        The appending spelling of the same command, which rewrites the name by appending to what
        it held: the value the read observes is neither the stored value above nor anything this
        can compute, so the read keeps the name.
        """
        self._assertKept(
            """
                $env:zq = 'ab'
                Add-Content env:zq 'cd'
                Write-Output $env:zq
            """,
            preserve_environment=True,
        )
        self._assertKept(
            """
                $env:zq = 'ab'
                Add-Content env:zq 'cd'
                Write-Output $env:zq
            """,
        )

    def test_a_default_the_script_overwrote_is_not_read_back_by_name(self):
        self._assertDeobfuscatesToOneOf(
            """
                $env:ComSpec = 'x'
                Write-Output ([Environment]::GetEnvironmentVariable('ComSpec'))
            """,
            """
                $env:ComSpec = 'x'
                Write-Output ([Environment]::GetEnvironmentVariable('ComSpec'))
            """,
            """
                $env:ComSpec = 'x'
                Write-Output $env:ComSpec
            """,
        )

    def test_a_default_the_script_overwrote_by_method_is_not_read_back(self):
        self._assertDeobfuscatesToOneOf(
            """
                [Environment]::SetEnvironmentVariable('ComSpec', 'x')
                Write-Output $env:ComSpec
            """,
            """
                [Environment]::SetEnvironmentVariable('ComSpec', 'x')
                Write-Output $env:ComSpec
            """,
            """
                $env:ComSpec = 'x'
                Write-Output $env:ComSpec
            """,
        )

    def test_a_stored_value_does_not_answer_a_read_below_a_write_that_may_reach_the_name(self):
        for write in (
            'Remove-Item env:*',
            'Remove-Item env:z*',
            'Remove-Item env:zp, env:zq',
            'Set-Item "env:$(Read-Host)" cd',
            "[Environment]::SetEnvironmentVariable('zq', 'cd')",
            "[System.Environment]::SetEnvironmentVariable('ZQ', 'cd', 'Process')",
            "[Environment]::SetEnvironmentVariable('zq', 'cd', (Read-Host))",
            "[Environment]::SetEnvironmentVariable((Read-Host), 'cd')",
        ):
            with self.subTest(write):
                self._assertKept(inspect.cleandoc(F"""
                    $env:zq = 'ab'
                    {write}
                    Write-Output $env:zq
                """))

    def test_a_stored_value_answers_a_read_below_a_write_that_cannot_reach_the_name(self):
        for write in (
            'Remove-Item env:p*',
            'Remove-Item env:zp, env:zr',
            "[Environment]::SetEnvironmentVariable('zp', 'cd')",
            "[Environment]::SetEnvironmentVariable('zq', 'cd', 'User')",
            "[Environment]::SetEnvironmentVariable('zq', 'cd', [EnvironmentVariableTarget]::Machine)",
        ):
            with self.subTest(write):
                self.assertIn(
                    "Write-Output 'ab'",
                    self._deobfuscate(inspect.cleandoc(F"""
                        $env:zq = 'ab'
                        {write}
                        Write-Output $env:zq
                    """)),
                )

    def test_a_default_does_not_answer_a_read_below_a_removal_of_every_name(self):
        for read in ('$env:ComSpec', "([Environment]::GetEnvironmentVariable('ComSpec'))"):
            with self.subTest(read):
                self._assertKept(inspect.cleandoc(F"""
                    Remove-Item env:*
                    Write-Output {read}
                """))

    def test_a_default_answers_a_read_above_every_write_that_may_reach_the_name(self):
        for write in (
            'Remove-Item env:*',
            'Set-Item "env:$(Read-Host)" cd',
            "[Environment]::SetEnvironmentVariable((Read-Host), 'cd')",
        ):
            with self.subTest(write):
                self._assertDeobfuscatesTo(
                    inspect.cleandoc(F"""
                        Write-Output $env:OS
                        {write}
                    """),
                    inspect.cleandoc(F"""
                        Write-Output 'Windows_NT'
                        {write}
                    """),
                )

    def test_a_default_does_not_answer_a_read_that_a_loop_repeats_below_a_write(self):
        self._assertKept("""
            foreach ($i in 1, 2) {
                Write-Output $env:OS
                Remove-Item env:*
            }
        """)

    def test_a_default_does_not_answer_a_read_below_a_call_of_a_function_that_removes_it(self):
        self._assertKept("""
            function f {
                Remove-Item env:*
            }
            f
            Write-Output $env:OS
        """)

    def test_a_default_does_not_answer_a_call_that_assembles_a_name_a_write_may_reach(self):
        for write, settled in (
            (
                'Remove-Item env:*',
                'Remove-Item env:*',
            ),
            (
                "[Environment]::SetEnvironmentVariable('Com' + 'Spec', 'x')",
                "[Environment]::SetEnvironmentVariable('ComSpec', 'x')",
            ),
            (
                "Set-Item ('env:Com' + 'Spec') x",
                "Set-Item 'env:ComSpec' x",
            ),
        ):
            with self.subTest(write):
                self._assertDeobfuscatesTo(
                    inspect.cleandoc(F"""
                        {write}
                        Write-Output ([Environment]::GetEnvironmentVariable('Com' + 'Spec'))
                    """),
                    inspect.cleandoc(F"""
                        {settled}
                        Write-Output ([Environment]::GetEnvironmentVariable('ComSpec'))
                    """),
                )

    def test_a_default_answers_a_call_that_assembles_a_name_no_write_reaches(self):
        for write in (
            'Remove-Item env:z*',
            "[Environment]::SetEnvironmentVariable('zq', 'x')",
        ):
            with self.subTest(write):
                self._assertDeobfuscatesTo(
                    inspect.cleandoc(F"""
                        {write}
                        Write-Output ([Environment]::GetEnvironmentVariable('O' + 'S'))
                    """),
                    inspect.cleandoc(F"""
                        {write}
                        Write-Output 'Windows_NT'
                    """),
                )

    def test_a_write_under_a_name_computed_from_its_beginning_leaves_other_names_alone(self):
        for write in (
            'Set-Item "env:z$(Read-Host)" x',
            'Remove-Item "env:z$(Read-Host)"',
            "Set-Item ('env:z{0}' -f (Read-Host)) x",
            'Copy-Item env:zp "env:z$(Read-Host)"',
            "[Environment]::SetEnvironmentVariable(\"z$(Read-Host)\", 'x')",
        ):
            for read in ('$env:OS', "([Environment]::GetEnvironmentVariable('OS'))"):
                with self.subTest(write, read=read):
                    self._assertDeobfuscatesTo(
                        inspect.cleandoc(F"""
                            {write}
                            Write-Output {read}
                        """),
                        inspect.cleandoc(F"""
                            {write}
                            Write-Output 'Windows_NT'
                        """),
                    )

    def test_a_write_under_a_name_computed_from_its_beginning_may_reach_every_name_that_has_it(self):
        for write in (
            'Set-Item "env:z$(Read-Host)" cd',
            'Set-Item "env:Z$(Read-Host)" cd',
            'Set-Item "env:\\z$(Read-Host)" cd',
            'Set-Item "env:[yz]$(Read-Host)" cd',
            'Set-Item "env:?$(Read-Host)" cd',
            "Set-Item ('env:z{0}' -f (Read-Host)) cd",
            'Copy-Item env:zp "env:z$(Read-Host)"',
            "[Environment]::SetEnvironmentVariable(\"z$(Read-Host)\", 'cd')",
        ):
            with self.subTest(write):
                self._assertKept(inspect.cleandoc(F"""
                    $env:zq = 'ab'
                    {write}
                    Write-Output $env:zq
                """))

    def test_a_stored_value_does_not_answer_a_read_below_an_item_put_under_a_computed_name(self):
        for write in (
            'Copy-Item env:zp "env:$(Read-Host)"',
            'Copy-Item env:zp -Destination "env:$(Read-Host)"',
            'Move-Item env:zp "env:$(Read-Host)"',
            'Rename-Item env:zp (Read-Host)',
            'Rename-Item env:zp -NewName (Read-Host)',
        ):
            with self.subTest(write):
                self._assertKept(inspect.cleandoc(F"""
                    $env:zq = 'ab'
                    {write}
                    Write-Output $env:zq
                """))

    def test_a_stored_value_does_not_answer_a_read_below_a_write_whose_target_a_property_holds(self):
        self._assertKept("""
            $env:zq = 'ab'
            [Environment]::SetEnvironmentVariable('zq', 'cd', (Get-Content x | ConvertFrom-Json).User)
            Write-Output $env:zq
        """)

    def test_a_stored_value_does_not_answer_a_read_below_a_write_through_a_type_a_variable_holds(self):
        self._assertDeobfuscatesTo(
            """
                $env:zq = 'ab'
                $e = [Environment]
                $e::SetEnvironmentVariable('zq', 'cd')
                Write-Output $env:zq
            """,
            """
                $env:zq = 'ab'
                [Environment]::SetEnvironmentVariable('zq', 'cd')
                Write-Output $env:zq
            """,
        )

    def test_a_stored_value_does_not_answer_a_read_below_a_removal_that_names_the_provider(self):
        for path in (
            'Environment::zq',
            'Environment::*',
            'Microsoft.PowerShell.Core\\Environment::zq',
        ):
            with self.subTest(path):
                self.assertNotIn(
                    "'ab'",
                    self._deobfuscate(inspect.cleandoc(F"""
                        $env:zq = 'ab'
                        Remove-Item {path}
                        Write-Output $env:zq
                    """)).splitlines()[-1],
                )

    def test_a_stored_value_does_not_answer_a_read_below_a_removal_of_the_items_piped_to_it(self):
        for removal in (
            'Get-ChildItem env: | Remove-Item',
            'Get-ChildItem env:z* | Remove-Item',
            'Get-Item env:zq | Remove-Item',
            "Get-ChildItem env: | Where-Object Name -Like 'z*' | Remove-Item",
        ):
            with self.subTest(removal):
                self._assertKept(inspect.cleandoc(F"""
                    $env:zq = 'ab'
                    {removal}
                    Write-Output $env:zq
                """))

    def test_a_stored_value_answers_a_read_below_a_removal_of_other_items_piped_to_it(self):
        self._assertDeobfuscatesTo(
            """
                $env:zq = 'ab'
                Get-ChildItem env:p* | Remove-Item
                Write-Output $env:zq
            """,
            """
                Get-ChildItem env:p* | Remove-Item
                Write-Output 'ab'
            """,
        )

    @opportunity
    def test_a_default_answers_a_read_in_a_block_that_runs_above_every_write(self):
        self._assertDeobfuscatesTo(
            """
                1..2 | ForEach-Object { Write-Output $env:OS }
                Remove-Item env:*
            """,
            """
                1, 2 | ForEach-Object { Write-Output 'Windows_NT' }
                Remove-Item env:*
            """,
        )


class TestPs1HashtableLookup(TestPs1):

    def test_basic_string_lookup(self):
        result = self._deobfuscate("@{'a'='hello'}['a']")
        self.assertIn('hello', result)
        self.assertNotIn('@{', result)

    def test_integer_value_lookup(self):
        self.assertEqual(self._deobfuscate("@{'x'=42}['x']"), '42')

    def test_a_missing_key_looks_up_null(self):
        source = inspect.cleandoc("""
            @{
              a = 'hello'
            }['b']
        """)
        self._assertDeobfuscatesToOneOf(source, source, '$Null')

    @opportunity
    def test_a_missing_key_folds_to_null(self):
        self.assertEqual(self._deobfuscate("@{'a'='hello'}['b']"), '$Null')


class TestPs1FoldingExtra(TestPs1):

    def test_format_string_basic(self):
        data = '"{0}{2}{1}" -f "signa","ures","t"'
        result = self._deobfuscate(data)
        self.assertIn('signatures', result)

    def test_format_string_in_parens(self):
        data = '("{0}{2}{1}"-f "signa","ures","t")'
        result = self._deobfuscate(data)
        self.assertIn('signatures', result)

    def test_format_string_single_quotes(self):
        data = "('{2}{0}{1}'-f'c','m','g')"
        result = self._deobfuscate(data)
        self.assertIn('gcm', result)

    def test_b64convert(self):
        self.assertEqual(
            self._deobfuscate('[System.Convert]::FromBase64String("AQID")'), '[byte[]](0x01, 0x02, 0x03)')

    def test_b64convert_parenthesized_type(self):
        self.assertEqual(
            self._deobfuscate('([Convert])::FromBase64String("AQID")'), '[byte[]](0x01, 0x02, 0x03)')

    def test_encoding_utf8(self):
        data = '[System.Text.Encoding]::UTF8.GetString(@(72, 101, 108, 108, 111))'
        result = self._deobfuscate(data)
        self.assertIn('Hello', result)

    def test_arithmetic_constant_folding(self):
        result = self._deobfuscate(
            a_program("""
                $foo=36665-36663
                $bar=345-BXor21
                $baz=744-BAND(3254-1221)*99-BXor743
            """)
        ).lower()
        self.assertNotIn('36665', result)
        self.assertIn('$foo = 2', result)
        self.assertNotIn('bxor', result)
        self.assertIn('$bar = 332', result)
        self.assertNotIn('band', result)
        self.assertIn('$baz = 199', result)

    def test_split_constant_string(self):
        result = self._deobfuscate("'aXbYcZd'.Split('XYZ')")
        self.assertIn("'a'", result)
        self.assertIn("'b'", result)
        self.assertIn("'c'", result)
        self.assertIn("'d'", result)

    def test_join_scalar_string_is_noop(self):
        result = self._deobfuscate("-Join 'hello'")
        self.assertNotIn('-Join', result)
        self.assertNotIn('-join', result)
        self.assertIn('hello', result)

    def test_binary_split_single(self):
        result = self._deobfuscate("'aXbXc' -Split 'X'")
        self.assertIn("'a'", result)
        self.assertIn("'b'", result)
        self.assertIn("'c'", result)

    def test_binary_split_chained(self):
        result = self._deobfuscate("'aXbYc' -Split 'X' -Split 'Y'")
        self.assertIn("'a'", result)
        self.assertIn("'b'", result)
        self.assertIn("'c'", result)

    def test_shift_operations(self):
        result = self._deobfuscate("$x = 1 -Shl 4; $y = 256 -Shr 3")
        self.assertIn('16', result)
        self.assertIn('32', result)

    def test_format_expression_chained(self):
        result = self._deobfuscate('$x = "{0}" -f "a" -f "b"')
        self.assertIn("'a'", result)

    def test_shift_operators_use_int32_semantics(self):
        self.assertEqual('-2147483648', self._apply('1 -shl 31', Ps1ConstantFolding))
        self.assertEqual('1', self._apply('1 -shl 32', Ps1ConstantFolding))

    def test_integer_division_yields_double(self):
        self.assertEqual(self._apply('7 / 2', Ps1ConstantFolding), '3.5')

    def test_integer_modulo_keeps_dividend_sign(self):
        self.assertEqual(self._apply('-7 % 3', Ps1ConstantFolding), '-1')

    def test_replace_expands_group_reference(self):
        result = self._apply("'aXb' -replace '(a)X','$1Y'", Ps1ConstantFolding)
        self.assertEqual(result, "'aYb'")

    def test_replace_treats_backslash_literally(self):
        result = self._apply(r"'aXb' -replace '(a)X','Q\1Z'", Ps1ConstantFolding)
        self.assertEqual(result, r"'Q\1Zb'")

    def test_replace_leaves_a_pattern_mixing_a_named_and_an_unnamed_group_unfolded(self):
        self.assertEqual(
            self._apply("'ab' -replace '(?<n>a)(b)', '$1'", Ps1ConstantFolding),
            "'ab' -replace '(?<n>a)(b)', '$1'",
        )

    def test_replace_folds_a_pattern_whose_groups_are_all_named(self):
        self.assertEqual(
            self._apply("'ab' -replace '(?<n>a)(?<m>b)', '${m}'", Ps1ConstantFolding), "'b'")

    def test_format_hex_negative_twos_complement(self):
        result = self._apply("'{0:X}' -f -1", Ps1ConstantFolding)
        self.assertEqual(result, "'FFFFFFFF'")

    def test_leading_zero_integer_is_decimal(self):
        self.assertEqual(self._apply('007 + 1', Ps1ConstantFolding), '8')


class TestPs1SelectionKeepsWhatBuildingTheContainerDid(TestPs1):

    def test_an_array_element_that_runs_a_command_is_not_dropped(self):
        self._assertUnchanged('$r = @(1, (Start-Process calc))[0]', Ps1ConstantFolding)

    def test_an_array_element_that_writes_a_variable_is_not_dropped(self):
        self._assertUnchanged('$r = @(1, $x++)[0]', Ps1ConstantFolding)

    def test_an_array_element_that_can_raise_is_not_dropped(self):
        self.assertEqual(
            self._apply(
                "try { $r = @(1, [Int]'abc')[0] } catch { Start-Process calc }",
                Ps1ConstantFolding),
            inspect.cleandoc("""
                try {
                  $r = @(1, [Int]'abc')[0]
                } catch {
                  Start-Process calc
                }
            """))

    def test_a_hashtable_value_that_runs_a_command_is_not_dropped(self):
        self.assertEqual(
            self._apply("$r = @{ a = 1; b = (Start-Process calc) }['a']", Ps1ConstantFolding),
            inspect.cleandoc("""
                $r = @{
                  a = 1
                  b = (Start-Process calc)
                }['a']
            """))

    def test_a_hashtable_key_that_runs_a_command_is_not_dropped(self):
        self.assertEqual(
            self._apply(
                '$r = @{ "$(Start-Process calc)" = 1; a = 2 }[\'a\']', Ps1ConstantFolding),
            inspect.cleandoc("""
                $r = @{
                  "$(Start-Process calc)" = 1
                  a = 2
                }['a']
            """))

    def test_an_array_of_literals_is_still_selected_from(self):
        self.assertEqual(self._apply('$r = @(1, 2)[0]', Ps1ConstantFolding), '$r = 1')

    def test_several_indices_into_an_array_of_literals_still_select(self):
        self.assertEqual(self._apply('$r = @(1, 2, 3)[0, 2]', Ps1ConstantFolding), '$r = 1, 3')

    def test_a_hashtable_of_literals_is_still_looked_up(self):
        self.assertEqual(
            self._apply("$r = @{ a = 1; b = 2 }['a']", Ps1ConstantFolding), '$r = 1')

    def test_a_character_of_a_string_leaves_no_evaluation_behind(self):
        self.assertEqual(self._apply("$r = 'abc'[0]", Ps1ConstantFolding), '$r = [char]97')


class TestPs1ConstantInliningSelectsOnlyFromConstants(TestPs1):

    def test_an_array_holding_a_command_is_not_a_constant_to_inline_from(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $a = @(1, (Start-Process calc))
                $r = $a[0]
            """), Ps1ConstantInlining)

    def test_an_array_holding_an_increment_is_not_a_constant_to_inline_from(self):
        self._assertUnchanged(inspect.cleandoc("""
            $a = @(1, $x++)
            $r = $a[0]
        """), Ps1ConstantInlining)

    def test_an_array_holding_a_raising_cast_is_not_a_constant_to_inline_from(self):
        self._assertUnchanged(inspect.cleandoc("""
            $a = @(1, [Int]'abc')
            $r = $a[0]
        """), Ps1ConstantInlining)

    def test_an_array_of_literals_is_still_inlined_from(self):
        self.assertEqual(
            self._apply(inspect.cleandoc("""
                $a = @(1, 2)
                $r = $a[0]
            """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $a = @(1, 2)
                $r = 1
            """)
        )

    def test_a_string_is_still_indexed_when_inlined(self):
        self.assertEqual(
            self._apply(inspect.cleandoc("""
                $a = 'abc'
                $r = $a[0]
            """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $a = 'abc'
                $r = [char]97
            """)
        )


class TestPs1FoldingRedirections(TestPs1):

    def test_a_redirected_regex_pipeline_is_not_folded_into_its_value(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $m = [regex]::Matches('abc', 'b') | ForEach-Object {
                  $_.Value
                } > C:\\o.txt
            """),
            Ps1ConstantFolding)

    def test_an_unredirected_regex_pipeline_is_still_folded(self):
        self.assertEqual(
            self._apply(
                "$m = [regex]::Matches('abc', 'b') | %{ $_.Value }", Ps1ConstantFolding),
            "$m = 'b'")


class TestPs1CountingAnArrayKeepsWhatBuildingItDid(TestPs1):

    def test_the_length_of_an_array_holding_a_command_is_not_folded(self):
        self.assertEqual(
            self._apply('$x = @(1, (Start-Process calc)).Length', Ps1ConstantFolding),
            '$x = @(1, (Start-Process calc)).Length')

    def test_the_count_of_an_array_holding_an_increment_is_not_folded(self):
        self._assertUnchanged('$x = @(1, $y++).Count', Ps1ConstantFolding)

    def test_the_length_of_an_array_holding_a_raising_cast_is_not_folded(self):
        self._assertUnchanged("$x = @(1, [Int]'abc').Length", Ps1ConstantFolding)

    def test_the_length_of_an_array_of_literals_is_still_folded(self):
        self.assertEqual(self._apply('$x = @(1, 2).Length', Ps1ConstantFolding), '$x = 2')

    def test_the_length_of_a_string_is_still_folded(self):
        self.assertEqual(self._apply("$x = 'abc'.Length", Ps1ConstantFolding), '$x = 3')

    def test_a_refused_selection_leaves_every_parent_pointer_true(self):
        source = '$r = @(1, 2, (Start-Process calc))[0, 1]'
        self._assertTreeIsIntact(source, source, Ps1ConstantFolding)

    def test_a_refused_count_leaves_every_parent_pointer_true(self):
        source = '$x = @(1, (Start-Process calc)).Length'
        self._assertTreeIsIntact(source, source, Ps1ConstantFolding)

    def test_a_repeated_index_into_an_array_of_literals_selects_that_element_twice(self):
        source = '$r = @(1, 2, 3)[0, 0]'
        result = self._apply(source, Ps1ConstantFolding)
        self.assertIn(result, (source, '$r = 1, 1'))
        self._assertTreeIsIntact(source, result, Ps1ConstantFolding)

    @opportunity
    def test_a_repeated_index_into_an_array_of_literals_folds_to_that_element_twice(self):
        self._assertTreeIsIntact('$r = @(1, 2, 3)[0, 0]', '$r = 1, 1', Ps1ConstantFolding)

    def test_a_repeated_index_reached_through_a_negative_one_selects_that_element_twice(self):
        source = '$r = @(1, 2, 3)[0, -3]'
        result = self._apply(source, Ps1ConstantFolding)
        self.assertIn(result, (source, '$r = 1, 1'))
        self._assertTreeIsIntact(source, result, Ps1ConstantFolding)

    @opportunity
    def test_a_repeated_index_reached_through_a_negative_one_folds_to_that_element_twice(self):
        self._assertTreeIsIntact('$r = @(1, 2, 3)[0, -3]', '$r = 1, 1', Ps1ConstantFolding)

    def test_distinct_indices_into_the_same_array_still_select(self):
        self.assertEqual(self._apply('$r = @(1, 2, 3)[2, 0]', Ps1ConstantFolding), '$r = 3, 1')

    def test_a_repeated_index_into_a_string_still_folds(self):
        self.assertEqual(
            self._apply("$r = 'abc'[0, 0, 1]", Ps1ConstantFolding),
            '$r = [char]97, [char]97, [char]98')


class TestPs1ACallWritingThroughAnArgumentIsAWriteOfThatVariable(TestPs1):

    def test_the_written_argument_still_names_the_variable_below_a_folded_read(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    [Array]::Reverse($x)
                    Write-Output $x[0]
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x)
                Write-Output 3
            """))

    def test_a_read_above_the_reversal_sees_the_order_the_assignment_built(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    Write-Output $x[0]
                    [Array]::Reverse($x)
                    Write-Output $x[0]
                """),
                Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                Write-Output 1
                [Array]::Reverse($x)
                Write-Output 3
            """))

    def test_a_second_reversal_returns_the_array_to_the_order_it_started_in(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    [Array]::Reverse($x)
                    Write-Output $x
                    [Array]::Reverse($x)
                    Write-Output $x
                """),
                Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x)
                Write-Output (3, 2, 1)
                [Array]::Reverse($x)
                Write-Output (1, 2, 3)
            """))

    def test_binding_the_void_result_of_the_reversal_changes_nothing(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    $r = [Array]::Reverse($x)
                    Write-Output $x
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                $r = [Array]::Reverse($x)
                Write-Output (3, 2, 1)
            """))

    def test_the_deobfuscator_answers_the_read_below_the_reversal_with_the_reversed_order(self):
        self.assertIn(
            'Write-Output (3, 2, 1)',
            self._deobfuscate(inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x)
                Write-Output $x
            """)),
        )

    def test_a_reversal_of_a_variable_nothing_assigned_is_not_answered(self):
        self._assertUnchanged(inspect.cleandoc("""
            [Array]::Reverse($x)
            Write-Output $x
        """), Ps1ConstantInlining)

    def test_an_element_written_before_the_reversal_moves_to_the_far_end(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $x[0] = 9
            [Array]::Reverse($x)
            Write-Output $x
        """)
        self.assertIn(
            self._apply(source, Ps1ConstantInlining),
            (source, inspect.cleandoc("""
                $x = 1, 2, 3
                $x[0] = 9
                [Array]::Reverse($x)
                Write-Output (3, 2, 9)
            """)),
        )

    def test_a_reversal_through_an_array_element_turns_that_element_around(self):
        source = inspect.cleandoc("""
            $p = @(@(1, 2), @(3, 4))
            [Array]::Reverse($p[0])
            Write-Output $p[0]
        """)
        self.assertIn(
            self._apply(source, Ps1ConstantInlining),
            (source, inspect.cleandoc("""
                $p = @(@(1, 2), @(3, 4))
                [Array]::Reverse($p[0])
                Write-Output (2, 1)
            """)),
        )

    def test_a_read_below_a_sort_sees_the_order_the_call_left(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 3, 1, 2
                    [Array]::Sort($x)
                    Write-Output $x[0]
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 3, 1, 2
                [Array]::Sort($x)
                Write-Output 1
            """))

    def test_a_reversal_under_a_condition_that_is_not_known_is_not_answered(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $x = 1, 2, 3
                if ($env:C) {
                  [Array]::Reverse($x)
                }
                Write-Output $x
            """),
            Ps1ConstantInlining)

    def test_a_reversal_inside_a_called_function_turns_the_callers_array_around(self):
        source = inspect.cleandoc("""
            function f {
              [Array]::Reverse($x)
            }
            $x = 1, 2, 3
            f
            Write-Output $x
        """)
        self.assertIn(
            self._apply(source, Ps1ConstantInlining),
            (
                source,
                inspect.cleandoc("""
                    function f {
                      [Array]::Reverse($x)
                    }
                    $x = 1, 2, 3
                    f
                    Write-Output (3, 2, 1)
                """),
            ),
        )


class TestPs1AReverseIsComputedWhereItsEffectIsKnownAndTotal(TestPs1):

    def test_a_whole_array_is_reversed(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    [Array]::Reverse($x)
                    Write-Output $x
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x)
                Write-Output (3, 2, 1)
            """))

    def test_a_range_inside_the_array_reverses_only_that_range(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    [Array]::Reverse($x, 0, 2)
                    Write-Output $x
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x, 0, 2)
                Write-Output (2, 1, 3)
            """))

    def test_a_range_spanning_the_whole_array_reverses_all_of_it(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    [Array]::Reverse($x, 0, 3)
                    Write-Output $x
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x, 0, 3)
                Write-Output (3, 2, 1)
            """))

    def test_a_range_of_one_element_leaves_the_order_alone(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    [Array]::Reverse($x, 1, 1)
                    Write-Output $x
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x, 1, 1)
                Write-Output (1, 2, 3)
            """))

    def test_an_empty_range_at_the_far_end_of_the_array_still_fits_inside_it(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    [Array]::Reverse($x, 3, 0)
                    Write-Output $x
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x, 3, 0)
                Write-Output (1, 2, 3)
            """))

    def test_a_range_that_does_not_fit_inside_the_array_leaves_the_order_alone(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Reverse($x, 0, 99)
            Write-Output $x
        """)
        self.assertIn(
            self._apply(source, Ps1ConstantInlining),
            (source, inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x, 0, 99)
                Write-Output (1, 2, 3)
            """)),
        )

    def test_a_range_whose_length_is_not_a_known_number_is_not_answered(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x, 0, $n)
                Write-Output $x
            """), Ps1ConstantInlining)

    def test_reversing_a_string_does_not_reverse_the_string(self):
        source = inspect.cleandoc("""
            $s = 'abc'
            [Array]::Reverse($s)
            Write-Output $s
        """)
        self.assertIn(
            self._apply(source, Ps1ConstantInlining),
            (source, inspect.cleandoc("""
                $s = 'abc'
                [Array]::Reverse($s)
                Write-Output 'abc'
            """)),
        )


class TestPs1AnArrayReachedByTwoNamesIsWrittenThroughEither(TestPs1):

    def test_a_reversal_through_one_name_is_seen_by_a_read_of_the_other(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    $y = $x
                    [Array]::Reverse($x)
                    Write-Output $y
                """),
                Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, 2, 3
                $y = $x
                [Array]::Reverse($x)
                Write-Output (3, 2, 1)
            """))

    def test_the_share_survives_a_read_of_it_that_cannot_be_answered(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $x = 1, 2, 3
                $y = $x
                [Array]::Reverse($x)
                Write-Output $y[$env:I]
            """),
            Ps1ConstantInlining)

    def test_a_reversal_through_the_second_name_is_seen_by_a_read_of_the_first(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = $x
            [Array]::Reverse($y)
            Write-Output $x
        """)
        self.assertIn(
            self._apply(source, Ps1ConstantInlining),
            (source, inspect.cleandoc("""
                $x = 1, 2, 3
                $y = $x
                [Array]::Reverse($y)
                Write-Output (3, 2, 1)
            """)),
        )

    def test_an_element_written_through_the_second_name_is_seen_by_a_read_of_the_first(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = $x
            $y[0] = 9
            Write-Output $x
        """)
        self.assertIn(
            self._apply(source, Ps1ConstantInlining),
            (source, inspect.cleandoc("""
                $x = 1, 2, 3
                $y = $x
                $y[0] = 9
                Write-Output (9, 2, 3)
            """)),
        )

    def test_rebinding_one_name_does_not_change_the_array_the_other_holds(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, 2, 3
                    $y = $x
                    $x = 9, 9, 9
                    Write-Output $y
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $y = (1, 2, 3)
                Write-Output $y
            """))


class TestPs1AMethodFoldsOnlyWhereItsReceiverCarriesTheOverload(TestPs1):

    def test_upper_casing_a_char_is_not_folded(self):
        self._assertUnchanged('$x = ([char]65).ToUpper()', Ps1ConstantFolding)

    def test_lower_casing_a_char_is_not_folded(self):
        self._assertUnchanged('$x = ([char]97).ToLower()', Ps1ConstantFolding)

    def test_a_substring_of_a_char_is_not_folded(self):
        self._assertUnchanged('$x = ([char]65).Substring(0)', Ps1ConstantFolding)

    def test_a_call_with_no_overload_of_that_arity_is_not_folded(self):
        self._assertUnchanged("$x = 'abc'.Substring(0, 1, 2)", Ps1ConstantFolding)

    def test_a_char_written_by_its_own_to_string_is_the_one_character_string(self):
        self.assertEqual(self._apply('$x = ([char]65).ToString()', Ps1ConstantFolding), "$x = 'A'")

    def test_upper_casing_a_string_is_still_folded(self):
        self.assertEqual(self._apply("$x = 'abc'.ToUpper()", Ps1ConstantFolding), "$x = 'ABC'")


class TestPs1WritingAValueWithItsOwnToStringIsNotTheStringCast(TestPs1):

    def test_a_decimal_written_by_its_own_to_string_is_not_folded(self):
        source = '$x = 1.50d.ToString()'
        self.assertEqual(self._deobfuscate(source), source)

    def test_a_double_written_by_its_own_to_string_is_not_folded(self):
        source = '$x = 1.5.ToString()'
        self.assertEqual(self._deobfuscate(source), source)

    def test_a_string_cast_of_the_same_decimal_keeps_the_digits_it_was_written_with(self):
        self.assertEqual(self._deobfuscate('$x = [string]1.50d'), "$x = '1.50'")

    def test_an_integer_written_by_its_own_to_string_is_the_digits_it_spells(self):
        self.assertEqual(self._apply('$x = (5).ToString()', Ps1ConstantFolding), "$x = '5'")

    def test_a_long_written_by_its_own_to_string_is_the_digits_it_spells(self):
        self.assertEqual(self._apply('$x = (5L).ToString()', Ps1ConstantFolding), "$x = '5'")

    def test_a_byte_written_by_its_own_to_string_is_the_digits_it_spells(self):
        self.assertEqual(self._apply('$x = ([byte]5).ToString()', Ps1ConstantFolding), "$x = '5'")

    def test_a_boolean_written_by_its_own_to_string_is_the_word_it_renders_as(self):
        self.assertEqual(self._apply('$x = $true.ToString()', Ps1ConstantFolding), "$x = 'True'")

    def test_a_string_written_by_its_own_to_string_is_that_string(self):
        self.assertEqual(self._apply("$x = 'abc'.ToString()", Ps1ConstantFolding), "$x = 'abc'")


class TestPs1AMethodConvertsItsArgumentToTheParameterItBinds(TestPs1):

    def test_a_char_argument_bound_to_an_offset_arrives_as_its_code_point(self):
        self.assertEqual(
            self._apply("$x = 'abc'.Substring([char]1)", Ps1ConstantFolding), "$x = 'bc'")

    def test_a_string_argument_bound_to_a_character_array_arrives_as_its_characters(self):
        self.assertEqual(
            self._apply("$x = 'a,b;c'.Split(',;')", Ps1ConstantFolding), "$x = 'a', 'b', 'c'")

    def test_a_char_argument_bound_to_a_character_array_arrives_as_one_separator(self):
        self.assertEqual(
            self._apply("$x = 'abc'.Split([char]98)", Ps1ConstantFolding), "$x = 'a', 'c'")


class TestPs1AnOperatorConvertsEveryOperandToText(TestPs1):

    def test_a_char_replacement_contributes_its_character(self):
        self.assertEqual(
            self._apply("$x = 'x' -replace 'x', [char]65", Ps1ConstantFolding), "$x = 'A'")

    def test_a_number_between_two_strings_is_joined_as_its_digits(self):
        self.assertEqual(
            self._apply("$x = ('a', 'b') -join 5", Ps1ConstantFolding), "$x = 'a5b'")

    def test_joining_numbers_writes_the_digits_of_each_of_them(self):
        self.assertEqual(self._apply('$x = -join (72, 105)', Ps1ConstantFolding), "$x = '72105'")

    def test_a_char_separator_splits_at_the_character_it_holds(self):
        self.assertEqual(
            self._apply("$x = 'a,b' -split [char]44", Ps1ConstantFolding), "$x = [string[]]('a', 'b')")

    def test_a_char_on_the_left_of_a_replacement_is_the_text_it_writes(self):
        self.assertEqual(
            self._apply("$x = [char]65 -replace 'A', 'B'", Ps1ConstantFolding), "$x = 'B'")

    def test_a_boolean_on_the_left_of_a_replacement_is_the_word_it_renders_as(self):
        self.assertEqual(
            self._apply("$x = $true -replace 'T', 'X'", Ps1ConstantFolding), "$x = 'Xrue'")


class TestPs1ATextOnlyOperandIsWrittenAsTheTextItContributes(TestPs1):

    def test_a_char_pattern_is_written_as_the_character_it_matches(self):
        self.assertEqual(
            self._apply('$x -match [char]12499', Ps1ConstantFolding), "$x -match 'ビ'")

    def test_a_char_wildcard_is_written_as_the_character_it_matches(self):
        self.assertEqual(self._apply('$x -like [char]65', Ps1ConstantFolding), "$x -like 'A'")

    def test_a_char_replacement_pair_is_written_as_the_characters_it_replaces(self):
        self.assertEqual(
            self._apply('$x -replace [char]65, [char]66', Ps1ConstantFolding),
            "$x -replace 'A', 'B'",
        )

    def test_a_char_separator_is_written_as_the_character_it_splits_at(self):
        self.assertEqual(self._apply('$x -split [char]44', Ps1ConstantFolding), "$x -split ','")

    def test_a_char_separator_is_written_as_the_character_it_joins_with(self):
        self.assertEqual(self._apply('$x -join [char]44', Ps1ConstantFolding), "$x -join ','")

    def test_a_boolean_pattern_is_written_as_the_word_it_renders_as(self):
        self.assertEqual(self._apply('$x -match $true', Ps1ConstantFolding), "$x -match 'True'")

    def test_the_case_sensitive_and_negated_spellings_are_written_the_same_way(self):
        self.assertEqual(self._apply('$x -cmatch [char]65', Ps1ConstantFolding), "$x -cmatch 'A'")
        self.assertEqual(
            self._apply('$x -notmatch [char]65', Ps1ConstantFolding), "$x -notmatch 'A'")
        self.assertEqual(
            self._apply("$x -ireplace [char]65, 'B'", Ps1ConstantFolding), "$x -ireplace 'A', 'B'")

    def test_a_char_compared_for_equality_is_left_the_char_it_is(self):
        self._assertUnchanged('$x -eq [char]65', Ps1ConstantFolding)

    def test_a_number_handed_to_a_format_is_left_the_number_it_is(self):
        self._assertUnchanged('$fmt -f 65', Ps1ConstantFolding)


class TestPs1AHashTableKeyIsFoundByItsValueAndItsType(TestPs1):

    def test_a_string_key_is_found_by_a_string_of_another_case(self):
        self.assertEqual(self._apply("$x = @{ a = 1 }['A']", Ps1ConstantFolding), '$x = 1')

    def test_a_string_key_is_not_found_by_a_char(self):
        expected = inspect.cleandoc("""
            $x = @{
              a = 1
            }[[char]97]
        """)
        self.assertEqual(self._apply('$x = @{ a = 1 }[[char]97]', Ps1ConstantFolding), expected)

    def test_a_number_key_is_found_by_the_same_number(self):
        self.assertEqual(self._apply("$x = @{ 1 = 'x' }[1]", Ps1ConstantFolding), "$x = 'x'")

    def test_a_number_key_is_not_found_by_the_text_of_its_digits(self):
        expected = inspect.cleandoc("""
            $x = @{
              1 = 'x'
            }['1']
        """)
        self.assertEqual(self._apply("$x = @{ 1 = 'x' }['1']", Ps1ConstantFolding), expected)

    def test_a_number_key_is_not_found_by_the_same_number_of_another_width(self):
        expected = inspect.cleandoc("""
            $x = @{
              1 = 'x'
            }[1L]
        """)
        self.assertEqual(self._apply("$x = @{ 1 = 'x' }[1L]", Ps1ConstantFolding), expected)


class TestPs1ConvertReadsAStringByRulesOfItsOwn(TestPs1):

    def test_a_hexadecimal_prefix_is_no_decimal_number(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('0x10')", Ps1ConstantFolding)

    def test_the_cast_of_that_same_text_is_the_number_its_digits_denote(self):
        self.assertEqual(self._deobfuscate("$x = [int]'0x10'"), '$x = 16')

    def test_a_digit_separator_is_no_decimal_number(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('1_0')", Ps1ConstantFolding)

    def test_a_binary_prefix_is_no_decimal_number(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('0b1010')", Ps1ConstantFolding)

    def test_a_fraction_is_no_whole_number(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('7.5')", Ps1ConstantFolding)

    def test_an_exponent_is_no_whole_number(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('1e3')", Ps1ConstantFolding)

    def test_a_group_separator_is_no_decimal_number(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('1,000')", Ps1ConstantFolding)

    def test_the_empty_string_is_no_number_at_all(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('')", Ps1ConstantFolding)

    def test_whitespace_around_the_digits_is_read_over(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToInt32(' 5 ')", Ps1ConstantFolding), '$x = 5')

    def test_a_leading_plus_is_a_sign(self):
        self.assertEqual(self._apply("$x = [Convert]::ToInt32('+7')", Ps1ConstantFolding), '$x = 7')

    def test_a_leading_minus_is_a_sign(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToInt32('-5')", Ps1ConstantFolding), '$x = -5')

    def test_leading_zeroes_are_read_over(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToInt32('007')", Ps1ConstantFolding), '$x = 7')


class TestPs1ConvertWithABaseReadsABitPatternAtTheTargetsWidth(TestPs1):

    def test_digits_filling_the_int32_width_are_the_negative_number_they_denote(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToInt32('FFFFFFFF', 16)", Ps1ConstantFolding), '$x = -1')

    def test_digits_filling_the_sign_bit_are_the_smallest_int32(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToInt32('80000000', 16)", Ps1ConstantFolding),
            '$x = -2147483648',
        )

    def test_the_target_the_method_names_is_the_type_of_the_answer(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToByte('FF', 16)", Ps1ConstantFolding), '$x = [byte]255')

    def test_an_octal_base_reads_the_digits_as_powers_of_eight(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToInt32('017', 8)", Ps1ConstantFolding), '$x = 15')

    def test_a_binary_base_reads_the_digits_as_powers_of_two(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToInt32('1010', 2)", Ps1ConstantFolding), '$x = 10')

    def test_a_sign_is_no_part_of_a_bit_pattern(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('-10', 16)", Ps1ConstantFolding)

    def test_whitespace_is_no_part_of_a_bit_pattern(self):
        self._assertUnchanged("$x = [Convert]::ToInt32(' 5 ', 16)", Ps1ConstantFolding)

    def test_a_hexadecimal_prefix_is_read_by_the_base_that_spells_it(self):
        self.assertEqual(
            self._apply("$x = [Convert]::ToInt32('0x10', 16)", Ps1ConstantFolding), '$x = 16')

    def test_a_hexadecimal_prefix_is_no_part_of_an_octal_number(self):
        self._assertUnchanged("$x = [Convert]::ToInt32('0x10', 8)", Ps1ConstantFolding)


class TestPs1ConvertOfEverythingButAStringIsTheCast(TestPs1):

    def test_a_real_reaches_an_integer_target_by_rounding_half_to_even(self):
        self.assertEqual(self._apply('$x = [Convert]::ToInt32(1.5)', Ps1ConstantFolding), '$x = 2')
        self.assertEqual(self._apply('$x = [Convert]::ToInt32(2.5)', Ps1ConstantFolding), '$x = 2')

    def test_the_absent_value_reaches_an_integer_target_as_zero(self):
        self.assertEqual(
            self._apply('$x = [Convert]::ToInt32($null)', Ps1ConstantFolding), '$x = 0')

    def test_a_number_reaches_a_wider_target_as_a_value_of_that_width(self):
        self.assertEqual(self._apply('$x = [Convert]::ToInt64(5)', Ps1ConstantFolding), '$x = 5L')


class TestPs1AChainOfAppendsIsNotReassociated(TestPs1):

    def test_a_chain_of_appends_to_an_unknown_left_operand_is_left_alone(self):
        self._assertUnchanged("$y = $x + 'a' + 'b'", Ps1ConstantFolding)

    def test_a_chain_of_appends_to_a_literal_collection_keeps_every_element(self):
        self.assertEqual(self._apply("$y = ,1 + 'a' + 'b'", Ps1ConstantFolding), "$y = 1, 'a', 'b'")

    def test_a_chain_of_appends_to_a_literal_string_is_the_text_of_all_three(self):
        self.assertEqual(self._apply("$y = 'a' + 'b' + 'c'", Ps1ConstantFolding), "$y = 'abc'")


class TestPs1AppendingToALiteralCollectionKeepsWhatWasAppended(TestPs1):

    def test_a_char_appended_to_a_literal_collection_is_still_a_char(self):
        self.assertEqual(
            self._apply('$x = 1, 2 + [char]65', Ps1ConstantFolding), '$x = 1, 2, [char]65')

    def test_a_string_appended_to_a_literal_collection_is_still_a_string(self):
        self.assertEqual(self._apply("$x = 1, 2 + 'A'", Ps1ConstantFolding), "$x = 1, 2, 'A'")

    def test_a_char_appended_through_the_array_operator_is_still_a_char(self):
        self.assertEqual(
            self._apply('$x = @(1, 2) + [char]65', Ps1ConstantFolding), '$x = 1, 2, [char]65')


class TestPs1RepeatingACollectionByACountNoInt32Holds(TestPs1):

    def test_a_count_no_int32_holds_leaves_the_repetition_where_it_stands(self):
        self._assertUnchanged('$x = @() * [uint64]18446744073709551615', Ps1ConstantFolding)
        self._assertUnchanged('$x = @(1, 2) * [uint64]18446744073709551615', Ps1ConstantFolding)

    def test_the_largest_count_an_int32_holds_is_the_last_one_that_folds(self):
        self.assertEqual(self._apply('$x = @() * 2147483647', Ps1ConstantFolding), '$x = @()')
        self._assertUnchanged('$x = @() * 2147483648', Ps1ConstantFolding)

    def test_a_count_an_int32_holds_repeats_the_collection_it_counts(self):
        self.assertEqual(self._apply('$x = @() * 5000', Ps1ConstantFolding), '$x = @()')
        self.assertEqual(self._apply('$x = @(1, 2) * 2', Ps1ConstantFolding), '$x = 1, 2, 1, 2')


class TestPs1AJoinIsFoldedOnlyWhereTheTextItAppendsIsWritten(TestPs1):

    def test_a_string_that_spells_a_number_joined_with_a_double_is_the_text_of_both(self):
        self.assertEqual(self._apply("$x = '5' + 1.5", Ps1ConstantFolding), "$x = '51.5'")

    def test_the_empty_string_joined_with_a_double_is_the_text_of_the_double(self):
        self.assertEqual(self._apply("$x = '' + 1.5", Ps1ConstantFolding), "$x = '1.5'")

    def test_a_char_joined_with_a_double_is_the_text_of_both(self):
        self.assertEqual(self._apply('$x = [char]65 + 1.5', Ps1ConstantFolding), "$x = 'A1.5'")

    def test_a_string_joined_with_a_number_written_here_is_the_text_of_both(self):
        self.assertEqual(self._apply("$x = '5' + 5", Ps1ConstantFolding), "$x = '55'")

    def test_a_char_joined_with_a_number_written_here_is_the_text_of_both(self):
        self.assertEqual(self._apply('$x = [char]65 + 1', Ps1ConstantFolding), "$x = 'A1'")

    def test_the_pipeline_folds_a_join_with_a_double_as_it_folds_one_with_an_integer(self):
        self.assertEqual(self._deobfuscate("$x = '5' + 1.5; Write-Output $x"), "Write-Output '51.5'")
        self.assertEqual(self._deobfuscate("$x = '5' + 5; Write-Output $x"), "Write-Output '55'")


class TestPs1AnArrayACallWritesThroughIsComputedWhereverItsEffectIsDetermined(TestPs1):

    @opportunity
    def test_a_reversal_reached_through_an_array_element_is_computed_for_that_element(self):
        source = inspect.cleandoc("""
            $p = @(@(1, 2), @(3, 4))
            [Array]::Reverse($p[0])
            Write-Output $p[0]
        """)
        expected = inspect.cleandoc("""
            $p = @(@(1, 2), @(3, 4))
            [Array]::Reverse($p[0])
            Write-Output (2, 1)
        """)
        self.assertEqual(self._apply(source, Ps1ConstantInlining), expected)

    def test_a_sort_of_elements_that_share_a_type_orders_the_array_it_is_handed(self):
        source = inspect.cleandoc("""
            $x = @([char]98, [char]97)
            [Array]::Sort($x)
            Write-Output $x[0]
        """)
        expected = inspect.cleandoc("""
            $x = @([char]98, [char]97)
            [Array]::Sort($x)
            Write-Output ([char]97)
        """)
        self.assertEqual(self._apply(source, Ps1ConstantInlining), expected)

    def test_a_clear_over_a_range_that_fits_empties_the_elements_it_covers(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Clear($x, 0, 1)
            Write-Output $x
        """)
        expected = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Clear($x, 0, 1)
            Write-Output ($Null, 2, 3)
        """)
        self.assertEqual(self._apply(source, Ps1ConstantInlining), expected)


class TestPs1ASortOrdersAnArrayOfOneComparableType(TestPs1):

    def test_numbers_order_by_magnitude_and_not_by_spelling(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 10, 2, 1
                    [Array]::Sort($x)
                    Write-Output $x
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 10, 2, 1
                [Array]::Sort($x)
                Write-Output (1, 2, 10)
            """))

    def test_negative_integers_order_by_magnitude(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = 1, -2, -1
                    [Array]::Sort($x)
                    Write-Output $x
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = 1, -2, -1
                [Array]::Sort($x)
                Write-Output (-2, -1, 1)
            """))

    def test_chars_order_by_code_point(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = @([char]66, [char]65, [char]67)
                    [Array]::Sort($x)
                    Write-Output $x
                """),
                Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = @([char]66, [char]65, [char]67)
                [Array]::Sort($x)
                Write-Output ([char]65, [char]66, [char]67)
            """))

    def test_booleans_order_false_before_true(self):
        self.assertEqual(
            self._apply(
                inspect.cleandoc("""
                    $x = @($true, $false)
                    [Array]::Sort($x)
                    Write-Output $x
                """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = @($true, $false)
                [Array]::Sort($x)
                Write-Output ($false, $true)
            """))

    def test_a_string_array_is_not_ordered_because_its_order_is_cultural(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $x = @('b', 'a')
                [Array]::Sort($x)
                Write-Output $x
            """), Ps1ConstantInlining)

    def test_a_cross_type_array_is_not_ordered(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $x = @('b', 5)
                [Array]::Sort($x)
                Write-Output $x
            """), Ps1ConstantInlining)

    def test_an_unreadable_element_leaves_the_order_unknown(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $x = @($a, 'b')
                [Array]::Sort($x)
                Write-Output $x
            """), Ps1ConstantInlining)

    def test_a_comparer_form_has_no_rule(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Sort($x, $c)
                Write-Output $x
            """), Ps1ConstantInlining)

    def test_an_empty_array_sorts_to_the_empty_array(self):
        source = inspect.cleandoc("""
            $x = @()
            [Array]::Sort($x)
            Write-Output $x
        """)
        self.assertIn(
            self._apply(source, Ps1ConstantInlining),
            (source, inspect.cleandoc("""
                $x = @()
                [Array]::Sort($x)
                Write-Output @()
            """)),
        )

    @opportunity
    def test_a_read_below_the_sort_of_an_empty_array_is_answered_with_the_empty_array(self):
        self.assertEqual(
            self._apply(inspect.cleandoc("""
                $x = @()
                [Array]::Sort($x)
                Write-Output $x
            """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = @()
                [Array]::Sort($x)
                Write-Output @()
            """),
        )

    def test_decimals_of_one_value_and_different_scale_are_not_ordered(self):
        self._assertUnchanged(
            inspect.cleandoc("""
                $x = @(1.0d, 1.00d)
                [Array]::Sort($x)
                Write-Output $x
            """), Ps1ConstantInlining)

    def test_a_repeated_value_sorts_to_itself(self):
        source = inspect.cleandoc("""
            $x = @(1, 1)
            [Array]::Sort($x)
            Write-Output $x
        """)
        self.assertIn(
            self._apply(source, Ps1ConstantInlining),
            (source, inspect.cleandoc("""
                $x = @(1, 1)
                [Array]::Sort($x)
                Write-Output (1, 1)
            """)),
        )

    @opportunity
    def test_a_read_below_the_sort_of_a_repeated_value_is_answered_with_that_array(self):
        self.assertEqual(
            self._apply(inspect.cleandoc("""
                $x = @(1, 1)
                [Array]::Sort($x)
                Write-Output $x
            """), Ps1ConstantInlining),
            inspect.cleandoc("""
                $x = @(1, 1)
                [Array]::Sort($x)
                Write-Output (1, 1)
            """),
        )


class TestPs1AMutatingCallAndItsStoreGoWhereNoReadObservesThem(TestPs1):

    @opportunity
    def test_a_store_and_the_reversal_of_it_are_dropped_below_a_folded_read(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Reverse($x)
            Write-Output $x
        """)
        self.assertEqual(self._deobfuscate(source), 'Write-Output (3, 2, 1)')


class TestPs1AConstraintOnAVariableConvertsWhatIsWrittenToIt(TestPs1):

    def test_a_declaring_write_stores_the_converted_scalar(self):
        self.assertEqual(
            self._deobfuscate(inspect.cleandoc("""
                [string]$q = 5
                Write-Output $q
            """)), "Write-Output '5'")

    def test_a_declaring_write_parses_a_string_to_its_constrained_number(self):
        self.assertEqual(
            self._deobfuscate(inspect.cleandoc("""
                [int]$n = '5'
                Write-Output ($n + 1)
            """)), 'Write-Output 6')

    def test_a_compound_write_to_a_constrained_variable_arrives_as_the_constrained_type(self):
        source = inspect.cleandoc("""
            [string]$q = 5
            $q += 'a'
            Write-Output (,$q)
        """)
        self.assertEqual(self._deobfuscate(source), "Write-Output (,'5a')")

    @opportunity
    def test_a_later_write_to_a_constrained_variable_arrives_as_the_constrained_type(self):
        source = inspect.cleandoc("""
            [string]$q = 5
            $q = 1, 2, 3
            Write-Output $q.Length
        """)
        self.assertEqual(self._deobfuscate(source), 'Write-Output 5')


class TestPs1AScopeQualifierNamesTheBindingItsBareSpellingNames(TestPs1):

    def test_an_environment_variable_is_folded_through_its_qualifier(self):
        self.assertEqual(
            self._deobfuscate("$env:z = 'v'; Write-Output $env:z"), "Write-Output 'v'")

    def test_a_bare_read_observes_what_the_qualified_spelling_wrote(self):
        self.assertEqual(
            self._deobfuscate("$script:s = 'x'; Write-Output $s"), "Write-Output 'x'")

    def test_a_read_of_a_script_qualified_name_is_the_value_written_under_it(self):
        self.assertEqual(
            self._deobfuscate("$script:y = 'b'; Write-Output $script:y"), "Write-Output 'b'")

    def test_a_read_of_a_global_qualified_name_is_the_value_written_under_it(self):
        self.assertEqual(
            self._deobfuscate("$global:y = 'b'; Write-Output $global:y"), "Write-Output 'b'")

    def test_a_qualified_read_observes_what_the_bare_spelling_wrote(self):
        self.assertEqual(
            self._deobfuscate("$s = 'x'; Write-Output $script:s"), "Write-Output 'x'")

    def test_a_read_naming_the_other_scope_of_a_write_is_not_folded(self):
        for source, read in [
            ("$x = 'a'; Write-Output $global:x", 'Write-Output $global:x'),
            ("$global:x = 'b'; Write-Output $script:x", 'Write-Output $script:x'),
        ]:
            with self.subTest(source):
                self.assertIn(read, self._deobfuscate(source))


class TestPs1AnOperatorOverANameWrittenUnderAQualifierFoldsAsIfItWereNull(TestPs1):

    def test_a_bare_read_of_a_qualified_written_name_is_not_folded_as_null(self):
        for source, expected in [
            ('$script:q = 5; Write-Output ($q + 1)', 'Write-Output 6'),
            ('$script:k = 0x5A; Write-Output (0xFF -bxor $k)', 'Write-Output 165'),
            ('$global:n = 3; Write-Output ($n * 4)', 'Write-Output 12'),
        ]:
            with self.subTest(source):
                self.assertEqual(self._deobfuscate(source), expected)

    def test_a_qualified_write_that_never_runs_leaves_the_bare_read_null(self):
        self.assertEqual(
            self._deobfuscate(inspect.cleandoc("""
                function f { $script:q = 5 }
                Write-Output ($q + 1)
            """)),
            'Write-Output 1')


class TestPs1ACompoundAssignmentLeavesTheValueItsLongSpellingLeaves(TestPs1):

    def test_the_long_spelling_of_an_accumulation_is_folded(self):
        source = inspect.cleandoc("""
            $s = 'a'
            $s = $s + 'b'
            $s = $s + 'c'
            Write-Output $s
        """)
        self.assertEqual(self._deobfuscate(source), "Write-Output 'abc'")

    def test_an_added_number_is_the_sum(self):
        self.assertEqual(
            self._deobfuscate('$n = 1; $n += 2; Write-Output $n'), 'Write-Output 3')

    def test_a_subtracted_number_is_the_difference(self):
        self.assertEqual(
            self._deobfuscate('$n = 5; $n -= 2; Write-Output $n'), 'Write-Output 3')

    def test_an_incremented_number_is_the_next_one(self):
        self.assertEqual(
            self._deobfuscate('$n = 1; $n++; Write-Output $n'), 'Write-Output 2')

    def test_appended_text_is_the_text_of_every_append(self):
        source = inspect.cleandoc("""
            $s = 'a'
            $s += 'b'
            $s += 'c'
            Write-Output $s
        """)
        self.assertEqual(self._deobfuscate(source), "Write-Output 'abc'")

    def test_a_command_accumulated_by_appending_is_run_where_it_was_built(self):
        source = inspect.cleandoc("""
            $c = 'Write-Out'
            $c += 'put 5'
            Invoke-Expression $c
        """)
        self.assertEqual(self._deobfuscate(source), 'Write-Output 5')


class TestPs1AnIncrementNeedsANumberAndIsNotTheBinarySum(TestPs1):

    def test_decrementing_a_number_is_the_previous_one(self):
        self.assertEqual(self._deobfuscate('$x = 5; $x--; Write-Output $x'), 'Write-Output 4')

    def test_incrementing_null_is_one(self):
        self.assertEqual(self._deobfuscate('$x = $null; $x++; Write-Output $x'), 'Write-Output 1')

    def test_incrementing_a_string_fails_and_leaves_the_string(self):
        source = inspect.cleandoc("""
            $x = "5"
            $x++
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(source, source, "Write-Output '5'")

    @opportunity
    def test_a_read_after_a_failing_increment_of_a_string_folds_to_the_string(self):
        self.assertEqual(self._deobfuscate('$x = "5"; $x++; Write-Output $x'), "Write-Output '5'")

    def test_incrementing_a_char_fails_and_leaves_the_char(self):
        source = inspect.cleandoc("""
            $x = [char]65
            $x++
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output ([char]65)')

    @opportunity
    def test_a_read_after_a_failing_increment_of_a_char_folds_to_the_char(self):
        self.assertEqual(
            self._deobfuscate('$x = [char]65; $x++; Write-Output $x'), 'Write-Output ([char]65)'
        )

    def test_incrementing_a_boolean_fails_and_leaves_the_boolean(self):
        source = inspect.cleandoc("""
            $x = $True
            $x++
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output $True')

    @opportunity
    def test_a_read_after_a_failing_increment_of_a_boolean_folds_to_the_boolean(self):
        self.assertEqual(
            self._deobfuscate('$x = $true; $x++; Write-Output $x'), 'Write-Output $True'
        )


class TestPs1ASharedArrayIsOneOnlyBetweenTheAliasAndTheNextRebinding(TestPs1):

    def test_a_name_taken_before_the_reversal_observes_it(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = $x
            [Array]::Reverse($x)
            Write-Output $y
        """)
        self.assertIn('Write-Output (3, 2, 1)', self._deobfuscate(source))

    def test_a_name_rebound_between_the_alias_and_the_reversal_holds_what_rebound_it(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = $x
            $y = 9, 9, 9
            [Array]::Reverse($x)
            Write-Output $y
        """)
        self.assertIn('Write-Output (9, 9, 9)', self._deobfuscate(source))

    def test_a_name_aliased_only_on_a_branch_that_may_not_run_is_not_answered(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = 7, 7, 7
            if ($env:A) {
              $y = $x
            }
            [Array]::Reverse($x)
            Write-Output $y
        """)
        self.assertEqual(self._deobfuscate(source), source)

    def test_a_name_aliased_after_the_reversal_keeps_the_order_it_was_handed(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = 4, 5, 6
            [Array]::Reverse($y)
            $y = $x
            Write-Output $x
        """)
        self.assertIn('Write-Output (1, 2, 3)', self._deobfuscate(source))

    def test_a_name_whose_source_was_rebound_before_the_reversal_keeps_its_array(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = $x
            $x = 9, 9, 9
            [Array]::Reverse($x)
            Write-Output $y
        """)
        self.assertIn('Write-Output (1, 2, 3)', self._deobfuscate(source))

    def test_a_reversal_through_a_third_name_is_seen_by_a_read_of_the_first(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = $x
            $z = $y
            [Array]::Reverse($z)
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output (3, 2, 1)')


class TestPs1AConversionThatAllocatesIsNotTheArrayItWasBuiltFrom(TestPs1):

    def test_a_reversal_through_an_int_array_cast_does_not_turn_the_variable_around(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Reverse([int[]]$x)
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output (1, 2, 3)')

    def test_a_reversal_through_a_string_array_cast_does_not_turn_the_variable_around(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Reverse([string[]]$x)
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output (1, 2, 3)')

    def test_a_reversal_through_a_char_array_cast_does_not_turn_the_variable_around(self):
        source = inspect.cleandoc("""
            $x = 'a', 'b', 'c'
            [Array]::Reverse([char[]]$x)
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(source, source, "Write-Output ('a', 'b', 'c')")

    def test_a_reversal_through_an_as_conversion_turns_the_variable_around(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Reverse($x -As [array])
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output (3, 2, 1)')

    def test_a_name_taken_through_an_as_conversion_is_not_handed_the_arrays_value(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = $x -as [array]
            $x[0] = 9
            Write-Output $y[0]
        """)
        answered = inspect.cleandoc("""
            $x = 1, 2, 3
            $y = $x -as [array]
            $x[0] = 9
            Write-Output 9
        """)
        self.assertIn(self._apply(source, Ps1ConstantInlining), (source, answered))

    def test_a_constrained_target_takes_a_copy_the_reversal_does_not_reach(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            [int[]]$y = $x
            [Array]::Reverse($x)
            Write-Output $y
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output (1, 2, 3)')


class TestPs1AConversionBetweenTwoNamesSharesInBothDirections(TestPs1):

    _SHARING = (
        '$y = [array]$x',
        '$y = $x -As [array]',
        '[array]$y = $x',
    )

    _COPYING = (
        '[int[]]$y = $x',
        '$y = [int[]]$x',
    )

    _COPY_READ = (
        'Write-Output (1, 2, 3)',
        'Write-Output ([int[]](1, 2, 3))',
    )

    def _assertEachConversionLeavesTheReadOrAnswersItsOwnCase(self, tail: str, stored: str) -> None:
        for definition in self._SHARING:
            with self.subTest(definition):
                source = F'$x = 1, 2, 3\n{definition}\n{tail}'
                self._assertDeobfuscatesToOneOf(source, source, F'Write-Output ({stored})')
        for definition in self._COPYING:
            with self.subTest(definition):
                source = F'$x = 1, 2, 3\n{definition}\n{tail}'
                output = self._deobfuscate(source)
                self.assertTrue(
                    output == self._untouched(source) or output.splitlines()[-1] in self._COPY_READ,
                    output,
                )

    def test_a_store_through_the_second_name_reaches_the_first_only_where_the_two_share(self):
        self._assertEachConversionLeavesTheReadOrAnswersItsOwnCase(
            inspect.cleandoc("""
                $y[0] = 9
                Write-Output $x
            """), '9, 2, 3'
        )

    def test_a_reversal_through_the_second_name_reaches_the_first_only_where_the_two_share(self):
        self._assertEachConversionLeavesTheReadOrAnswersItsOwnCase(
            inspect.cleandoc("""
                [Array]::Reverse($y)
                Write-Output $x
            """), '3, 2, 1'
        )

    def test_a_store_through_the_first_name_reaches_the_second_only_where_the_two_share(self):
        self._assertEachConversionLeavesTheReadOrAnswersItsOwnCase(
            inspect.cleandoc("""
                $x[0] = 9
                Write-Output $y
            """), '9, 2, 3'
        )

    def test_a_reversal_through_the_first_name_reaches_the_second_only_where_the_two_share(self):
        self._assertEachConversionLeavesTheReadOrAnswersItsOwnCase(
            inspect.cleandoc("""
                [Array]::Reverse($x)
                Write-Output $y
            """), '3, 2, 1'
        )


class TestPs1ACallWhoseMemberCannotBeNamedWritesEverySlotItIsHanded(TestPs1):

    def test_a_read_below_a_call_spelled_through_a_variable_is_not_answered_from_above(self):
        source = inspect.cleandoc("""
            $m = 'Reverse'
            $x = 1, 2, 3
            [Array]::$m($x)
            Write-Output $x[0]
        """)
        expected = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::'Reverse'($x)
            Write-Output $x[0]
        """)
        self.assertEqual(self._apply(source, Ps1ConstantInlining), expected)

    def test_the_read_is_answered_by_the_reversal_once_the_member_is_spelled_out(self):
        source = inspect.cleandoc("""
            $m = 'Reverse'
            $x = 1, 2, 3
            [Array]::$m($x)
            Write-Output $x[0]
        """)
        self.assertIn('Write-Output 3', self._deobfuscate(source))


class TestPs1APositionThatStoresTheObjectIsNotHandedACopyOfIt(TestPs1):

    def test_an_array_stored_under_a_hashtable_key_is_the_one_the_write_reaches(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $h = @{}
            $h['k'] = $x
            $x[0] = 9
            Write-Output $h['k'][0]
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output 9')

    def test_an_array_stored_in_a_property_is_the_one_the_write_reaches(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $o = [pscustomobject]@{
              P = 0
            }
            $o.P = $x
            $x[0] = 9
            Write-Output $o.P[0]
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output 9')

    def test_an_array_stored_in_an_element_of_another_array_is_the_one_the_write_reaches(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $a = 0, 0
            $a[0] = $x
            $x[0] = 9
            Write-Output $a[0][0]
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output 9')

    def test_an_array_written_into_a_hashtable_literal_is_the_one_the_write_reaches(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $h = @{
              k = $x
            }
            $x[0] = 9
            Write-Output $h['k'][0]
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output 9')

    def test_an_array_a_collection_retains_is_the_one_the_write_reaches(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $list = New-Object Collections.ArrayList
            [void]$list.Add($x)
            $x[0] = 9
            Write-Output $list[0][0]
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output 9')

    def test_an_array_taken_by_one_target_of_a_multi_assignment_is_the_one_the_write_reaches(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $a, $b = $x, 9
            $x[0] = 9
            Write-Output $a[0]
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output 9')

    def test_an_array_given_to_a_name_by_a_command_is_the_one_the_write_reaches(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            New-Variable y $x
            $x[0] = 9
            Write-Output $y[0]
        """)
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output 9')


class TestPs1ACallFillingABufferArgumentDoesNotGetTheBuffersValue(TestPs1):

    def test_the_destination_of_a_block_copy_keeps_its_name_while_the_source_folds(self):
        source = inspect.cleandoc("""
            $s = 1, 2, 3
            $d = 0, 0, 0
            [Buffer]::BlockCopy($s, 0, $d, 0, 3)
            Write-Output $d
        """)
        expected = inspect.cleandoc("""
            $d = 0, 0, 0
            [Buffer]::BlockCopy((1, 2, 3), 0, $d, 0, 3)
            Write-Output $d
        """)
        self.assertEqual(self._apply(source, Ps1ConstantInlining), expected)

    def test_the_output_of_a_transform_keeps_its_name_while_the_input_folds(self):
        source = inspect.cleandoc("""
            $s = 1, 2, 3
            $o = 0, 0, 0
            $transform.TransformBlock($s, 0, 3, $o, 0)
            Write-Output $o
        """)
        expected = inspect.cleandoc("""
            $o = 0, 0, 0
            $transform.TransformBlock((1, 2, 3), 0, 3, $o, 0)
            Write-Output $o
        """)
        self.assertEqual(self._apply(source, Ps1ConstantInlining), expected)

    def test_the_output_of_an_encoding_at_five_arguments_keeps_its_name(self):
        source = inspect.cleandoc("""
            $c = 'a', 'b'
            $o = 0, 0
            [Text.Encoding]::ASCII.GetBytes($c, 0, 2, $o, 0)
            Write-Output $o
        """)
        expected = inspect.cleandoc("""
            $o = 0, 0
            [Text.Encoding]::ASCII.GetBytes(('a', 'b'), 0, 2, $o, 0)
            Write-Output $o
        """)
        self.assertEqual(self._apply(source, Ps1ConstantInlining), expected)

    def test_an_encoding_at_one_argument_fills_nothing_and_still_folds_what_it_is_handed(self):
        source = inspect.cleandoc("""
            $s = 'ab'
            Write-Output ([Text.Encoding]::ASCII.GetBytes($s))
        """)
        self.assertEqual(
            self._deobfuscate(source), "Write-Output ([Text.Encoding]::ASCII.GetBytes('ab'))")

    def test_the_buffer_a_reader_fills_is_not_folded_to_what_it_held_before(self):
        self._assertKept(inspect.cleandoc("""
            $c = [char[]]'xy'
            $sr = [IO.StringReader]::new('ab')
            $Null = $sr.ReadBlock($c, 0, 2)
            Write-Output ($c -Join '')
        """))

    def test_the_buffer_a_random_generator_fills_is_not_folded_to_what_it_held_before(self):
        self._assertKept(inspect.cleandoc("""
            $b = [byte[]](0x00, 0x00)
            $r = [Security.Cryptography.RNGCryptoServiceProvider]::new()
            $r.GetNonZeroBytes($b)
            Write-Output $b
        """))

    def test_the_buffer_a_socket_receives_into_is_not_folded_to_what_it_held_before(self):
        self._assertKept(inspect.cleandoc("""
            $len = [byte[]](0x00, 0x00, 0x00, 0x00)
            $c = New-Object Net.Sockets.TcpClient ('10.0.0.1', 4444)
            $Null = $c.Client.Receive($len)
            Write-Host ([BitConverter]::ToInt32($len, 0))
        """))

    def test_an_allocated_buffer_a_socket_receives_into_is_not_folded_to_zeros(self):
        output = self._deobfuscate(inspect.cleandoc("""
            $len = New-Object byte[] 4
            $c = New-Object Net.Sockets.TcpClient ('10.0.0.1', 4444)
            $Null = $c.Client.Receive($len)
            Write-Host ([BitConverter]::ToInt32($len, 0))
        """))
        self.assertTrue(output.endswith(inspect.cleandoc("""
            $Null = $c.Client.Receive($len)
            Write-Host ([BitConverter]::ToInt32($len, 0))
        """)), output)

    def test_an_array_a_collection_keeps_folds_across_calls_that_store_into_no_argument(self):
        for setup, between, also in (
            ((), "$t = $q.Replace('a', 'b')", ' $t'),
            (('$sb = New-Object Text.StringBuilder',), "[void]$sb.Append('x')", ' $sb'),
            (('$h = @{}',), "$h.Add('a', 1)", ' $h.Count'),
            ((), '$t = $e.GetString($u)', ' $t'),
            ((), '$t = (Read-Host).ToUpper()', ' $t'),
        ):
            with self.subTest(between):
                source = '\n'.join((
                    *setup,
                    '$k = [byte[]](72, 105)',
                    '$l = New-Object Collections.ArrayList',
                    '[void]$l.Add($k)',
                    between,
                    F'Write-Host ([Text.Encoding]::ASCII.GetString($k)){also}',
                ))
                expected = '\n'.join((
                    *setup,
                    '$l = New-Object Collections.ArrayList',
                    '[void]$l.Add([byte[]](0x48, 0x69))',
                    between,
                    F"Write-Host 'Hi'{also}",
                ))
                self._assertDeobfuscatesTo(source, expected)

    def test_the_buffer_a_random_generator_spelled_by_its_type_fills_is_not_folded(self):
        self._assertDeobfuscatesTo("""
            $k = New-Object byte[] 4
            (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($k)
            Write-Host ([BitConverter]::ToString($k))
        """, """
            $k = [byte[]](0x00, 0x00, 0x00, 0x00)
            (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($k)
            Write-Host ([BitConverter]::ToString($k))
        """)

    @backlog
    def test_the_buffer_a_random_generator_held_in_a_variable_fills_is_not_folded(self):
        self._assertDeobfuscatesTo("""
            $k = New-Object byte[] 4
            $r = [Security.Cryptography.RNGCryptoServiceProvider]::new()
            $r.GetBytes($k)
            Write-Host ([BitConverter]::ToString($k))
        """, """
            $k = [byte[]](0x00, 0x00, 0x00, 0x00)
            $r = [Security.Cryptography.RNGCryptoServiceProvider]::new()
            $r.GetBytes($k)
            Write-Host ([BitConverter]::ToString($k))
        """)

    def test_a_buffer_handed_to_a_method_no_table_describes_keeps_its_name(self):
        self._assertKept(inspect.cleandoc("""
            $b = [byte[]](0x00, 0x00)
            $q.Fill($b)
            Write-Host $b
        """))


class TestPs1AnArrayAddedToAnArrayAddsItsElements(TestPs1):

    def test_an_array_added_to_a_slice_adds_its_elements_one_by_one(self):
        self._assertDeobfuscatesTo(inspect.cleandoc("""
            $x = $args.Count
            Write-Host ((1, $x, 3)[0, 1] + (5, 6)).Count
        """), inspect.cleandoc("""
            $x = $args.Count
            Write-Host (1, $x, 5, 6).Count
        """))


class TestPs1AnEncodingIsReadOnlyWhereItsTextIsFixed(TestPs1):

    def test_a_name_the_encoding_class_lacks_reads_null(self):
        self._assertKept(inspect.cleandoc("""
            Write-Host ([Text.Encoding]::UTF16.GetString([byte[]](0x41, 0x00)))
            Write-Host 'after'
        """))

    def test_an_encoding_newer_than_the_dotnet_framework_reads_null(self):
        self._assertKept(inspect.cleandoc("""
            Write-Host ([Text.Encoding]::Latin1.GetString([byte[]](0x48, 0x69)))
            Write-Host 'after'
        """))

    def test_the_default_encoding_decodes_a_byte_above_ascii_by_the_host_code_page(self):
        self._assertKept('Write-Host ([Text.Encoding]::Default.GetString([byte[]](0x80)))')


class TestPs1AByteArrayIsWrittenInHex(TestPs1):

    def test_a_byte_array_of_one_element(self):
        self._assertDeobfuscatesTo('Write-Host ([byte[]](,128))', 'Write-Host ([byte[]](0x80))')

    def test_the_bytes_of_a_base64_string(self):
        self._assertDeobfuscatesTo(
            "Write-Host ([Convert]::FromBase64String('gIE='))",
            'Write-Host ([byte[]](0x80, 0x81))')


class TestPs1AMissingMemberRaisesUnderStrictModeTwo(TestPs1):

    def test_a_missing_member_is_not_folded_to_null(self):
        self._assertKept(inspect.cleandoc("""
            Set-StrictMode -Version 2
            try { Write-Host 'abc'.Foo } catch { Write-Host 'caught' }
        """))


class TestPs1AFormatFoldsAsDotNetFormatsTheArgument(TestPs1):

    def test_a_numeric_specifier_leaves_a_string_argument_as_it_is(self):
        self._assertDeobfuscatesTo("Write-Host ('{0:X}' -f '255')", "Write-Host '255'")

    def test_a_hex_specifier_writes_an_int64_at_its_own_width(self):
        self._assertDeobfuscatesTo("Write-Host ('{0:X}' -f -1L)", "Write-Host 'FFFFFFFFFFFFFFFF'")

    def test_a_brace_outside_an_item_raises(self):
        self._assertKept(inspect.cleandoc("""
            Write-Host ('a{b' -f 1)
            Write-Host 'after'
        """))


class TestPs1AStringMethodFoldsAsDotNetRunsIt(TestPs1):

    def test_a_culture_dependent_case_change_of_text_outside_ascii_is_not_folded(self):
        self._assertKept("Write-Host 'straße'.ToUpper().Length")

    def test_trim_removes_only_what_dotnet_counts_as_white_space(self):
        self._assertDeobfuscatesTo("Write-Host ([char]0x1C + 'abc').Trim().Length", 'Write-Host 4')

    def test_a_replace_of_the_empty_string_raises(self):
        self._assertKept(inspect.cleandoc("""
            Write-Host 'abc'.Replace('', 'x')
            Write-Host 'after'
        """))

    def test_a_substring_of_negative_length_raises(self):
        self._assertKept(inspect.cleandoc("""
            Write-Host 'abc'.Substring(1, -1)
            Write-Host 'after'
        """))

    def test_a_remove_from_the_end_of_the_text_raises(self):
        self._assertKept(inspect.cleandoc("""
            Write-Host 'abc'.Remove(3)
            Write-Host 'after'
        """))

    def test_a_split_on_no_separator_splits_on_white_space(self):
        self._assertDeobfuscatesTo("Write-Host 'a b'.Split('').Count", 'Write-Host 2')


class TestPs1ARegexFoldRefusesWhatPythonReadsDifferently(TestPs1):

    def test_an_option_bit_the_fold_does_not_know_is_not_ignored(self):
        self._assertKept("Write-Host ([regex]::Replace('abc', '(b)', '[$1]', 4))")

    def test_right_to_left_matching_of_an_alternation_is_not_reversed_left_to_right_matching(self):
        self._assertKept("Write-Host ([regex]::Replace('ab', 'a|ab', 'x', 'RightToLeft'))")

    def test_a_class_subtraction_is_not_read_as_a_class(self):
        self._assertKept("Write-Host ('abc' -replace '[a-z-[aeiou]]', 'x')")

    def test_a_brace_without_a_lower_bound_is_not_read_as_a_quantifier(self):
        self._assertDeobfuscatesTo("Write-Host ('a{,3}' -replace 'a{,3}', 'x')", "Write-Host 'x'")


class TestPs1ARegexPythonCannotCompileIsNotFolded(TestPs1):

    def test_a_repeat_count_past_what_python_holds_is_kept(self):
        for source in (
            "Write-Host ('aaa' -split 'a{4294967295}')",
            "Write-Host ('aaa' -replace 'a{4294967295}', 'b')",
            "Write-Host ('aaa' -match 'a{4294967295}')",
        ):
            with self.subTest(source):
                self._assertKept(source)

    def test_groups_nested_deeper_than_python_reads_are_kept(self):
        pattern = '(' * 1000 + 'a' + ')' * 1000
        self._assertKept(F"Write-Host ('aaa' -replace '{pattern}', 'b')")


class TestPs1AHexDumpFoldsAsBitConverterRunsIt(TestPs1):

    def test_a_hex_dump_starting_at_the_end_of_the_bytes_raises(self):
        self._assertKept(inspect.cleandoc("""
            Write-Host ([BitConverter]::ToString([byte[]](0x01, 0x02), 2, 0))
            Write-Host 'after'
        """))


class TestPs1ACallBindingNoOverloadRaisesRatherThanRunning(TestPs1):

    def test_a_reversal_at_an_arity_no_overload_takes_leaves_the_array_in_the_order_it_had(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Reverse($x, 0)
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(
            source,
            source,
            inspect.cleandoc("""
                [Array]::Reverse((1, 2, 3), 0)
                Write-Output (1, 2, 3)
            """),
            'Write-Output (1, 2, 3)',
        )

    @opportunity
    def test_a_reversal_at_an_arity_no_overload_takes_is_removed_and_the_read_answered(self):
        self.assertEqual(
            self._deobfuscate(inspect.cleandoc("""
                $x = 1, 2, 3
                [Array]::Reverse($x, 0)
                Write-Output $x
            """)),
            'Write-Output (1, 2, 3)',
        )

    def test_a_sort_at_an_arity_no_overload_takes_leaves_the_array_in_the_order_it_had(self):
        source = inspect.cleandoc("""
            $x = 3, 1, 2
            [Array]::Sort($x, 0, 1, 2, 3, 4)
            Write-Output $x
        """)
        self._assertDeobfuscatesToOneOf(
            source,
            source,
            inspect.cleandoc("""
                [Array]::Sort((3, 1, 2), 0, 1, 2, 3, 4)
                Write-Output (3, 1, 2)
            """),
            'Write-Output (3, 1, 2)',
        )

    @opportunity
    def test_a_sort_at_an_arity_no_overload_takes_is_removed_and_the_read_answered(self):
        self.assertEqual(
            self._deobfuscate(inspect.cleandoc("""
                $x = 3, 1, 2
                [Array]::Sort($x, 0, 1, 2, 3, 4)
                Write-Output $x
            """)),
            'Write-Output (3, 1, 2)',
        )


class TestPs1ComputingAReversalLeavesTheTreeItReadTheArrayFrom(TestPs1):

    def test_every_child_still_names_its_parent_where_a_reversal_answers_a_read(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Reverse($x)
            Write-Output $x[0]
        """)
        expected = inspect.cleandoc("""
            $x = 1, 2, 3
            [Array]::Reverse($x)
            Write-Output 3
        """)
        self._assertTreeIsIntact(source, expected, Ps1ConstantInlining)


class TestPs1ATypeSpelledTwoWaysIsOneConstraintOnTheVariable(TestPs1):

    def test_a_constraint_spelled_by_an_accelerator_and_by_its_full_name_is_one_constraint(self):
        source = inspect.cleandoc("""
            [string]$q = 5
            [System.String]$q = 'ab'
            Write-Output $q
        """)
        self.assertEqual(self._deobfuscate(source), "Write-Output 'ab'")

    def test_the_same_script_spelling_the_constraint_one_way_folds_to_the_same_value(self):
        source = inspect.cleandoc("""
            [string]$q = 5
            [string]$q = 'ab'
            Write-Output $q
        """)
        self.assertEqual(self._deobfuscate(source), "Write-Output 'ab'")


class TestPs1AValueNoStoreCanReachFoldsBesideAnObjectAStoreDoes(TestPs1):

    def test_a_string_folds_into_an_accumulation_beside_an_array_that_is_reversed(self):
        source = inspect.cleandoc("""
            $b = 1, 2, 3
            [Array]::Reverse($b)
            $s = 'abc'
            $t = ''
            $t += $s
            Write-Output $t
        """)
        self.assertIn("Write-Output 'abc'", self._deobfuscate(source))

    def test_a_string_folds_into_a_hashtable_key_beside_an_array_that_is_reversed(self):
        source = inspect.cleandoc("""
            $b = 1, 2, 3
            [Array]::Reverse($b)
            $s = 'abc'
            $h = @{ k = $s }
            Write-Output $h['k']
        """)
        result = self._deobfuscate(source)
        self.assertNotIn('$s', result)
        self.assertIn("'abc'", result)

    def test_a_string_folds_into_a_multi_assignment_slot_beside_an_array_that_is_reversed(self):
        source = inspect.cleandoc("""
            $b = 1, 2, 3
            [Array]::Reverse($b)
            $s = 'abc'
            $u, $v = $s, 9
            Write-Output $u
        """)
        result = self._deobfuscate(source)
        self.assertNotIn('$s', result)
        self.assertIn("'abc'", result)

    def test_a_string_folds_into_a_hashtable_key_beside_an_array_an_element_is_written_of(self):
        source = inspect.cleandoc("""
            $x = 1, 2, 3
            $x[0] = 9
            $h = @{ p = $PSHome }
            Write-Output $h
        """)
        self.assertIn(
            R"p = 'C:\Windows\System32\WindowsPowerShell\v1.0'", self._deobfuscate(source)
        )


class TestPs1AConstraintOnTheNameBeingReadLeavesTheArrayItHandsOver(TestPs1):

    def test_a_constraint_on_the_name_handing_the_array_over_leaves_the_reversal_answered(self):
        source = inspect.cleandoc("""
            [Object[]]$x = 1, 2, 3
            $y = $x
            [Array]::Reverse($x)
            Write-Output $y
        """)
        self.assertIn('Write-Output (3, 2, 1)', self._deobfuscate(source))

    def test_a_constraint_on_the_name_taking_the_array_still_refuses_the_reversal(self):
        source = inspect.cleandoc("""
            [string]$y = 0
            $x = 1, 2, 3
            $y = $x
            [Array]::Reverse($x)
            Write-Output $y
        """)
        self.assertEqual(self._deobfuscate(source), source)


class TestPs1DigitsNoReaderHolds(TestPs1):

    def test_a_numeral_longer_than_python_reads_leaves_the_expression_alone(self):
        source = '9' * 5000 + ' + 0'
        self.assertEqual(self._apply(source, Ps1ConstantFolding), source)

    def test_a_convert_call_reading_more_digits_than_python_does_leaves_the_call_alone(self):
        source = "[Convert]::ToInt32('" + '9' * 5000 + "')"
        self.assertEqual(self._apply(source, Ps1ConstantFolding), source)

    def test_a_replace_whose_template_number_is_longer_than_the_host_parses_leaves_it_alone(self):
        source = "'a' -replace 'a', '$" + '9' * 5000 + "'"
        self.assertEqual(self._apply(source, Ps1ConstantFolding), source)

    def test_a_replace_whose_template_number_is_above_what_the_host_parses_leaves_it_alone(self):
        source = "'a' -replace 'a', '$2147483648'"
        self.assertEqual(self._apply(source, Ps1ConstantFolding), source)

    def test_a_replace_template_braced_number_above_what_the_host_parses_leaves_it_alone(self):
        source = "'a' -replace 'a', '${" + '9' * 50 + "}'"
        self.assertEqual(self._apply(source, Ps1ConstantFolding), source)


class TestPs1AReplacementTemplateNumberIsReadWhole(TestPs1):

    def test_a_number_the_pattern_has_no_group_of_stays_the_literal_it_is_written_as(self):
        self.assertEqual(self._apply("'a' -replace 'a', '$9'", Ps1ConstantFolding), "'$9'")
        self.assertEqual(
            self._apply("'a' -replace 'a', '$2147483647'", Ps1ConstantFolding),
            "'$2147483647'",
        )

    def test_a_number_is_never_read_shorter_than_the_way_it_is_written(self):
        self.assertEqual(
            self._apply("'ab' -replace '(a)', '$11'", Ps1ConstantFolding), "'$11b'")
        self.assertEqual(
            self._apply("'ab' -replace '(a)', '$1$11'", Ps1ConstantFolding), "'a$11b'")

    def test_a_leading_zero_number_the_pattern_has_no_group_of_stays_the_literal(self):
        self.assertEqual(self._apply("'a' -replace '(a)', '$09'", Ps1ConstantFolding), "'$09'")

    def test_a_braced_reference_the_pattern_never_bound_stays_the_literal(self):
        self.assertEqual(self._apply("'a' -replace 'a', '${xyz}'", Ps1ConstantFolding), "'${xyz}'")
        self.assertEqual(self._apply("'a' -replace 'a', '${9}'", Ps1ConstantFolding), "'${9}'")

    def test_an_unbraced_name_is_never_a_group_reference_and_stays_the_literal(self):
        self.assertEqual(
            self._apply("'ab' -replace '(?<g>a)', '$g'", Ps1ConstantFolding), "'$gb'")


class TestPs1ARegexFoldCompletesWhereAGroupOrAMatchIsMissing(TestPs1):

    def _assertCompletes(self, source: str):
        try:
            self._deobfuscate_iterative(source)
        except Exception as error:
            self.fail(F'deobfuscation raised {type(error).__name__}: {error}')

    def test_a_split_on_a_pattern_whose_group_takes_no_part_completes(self):
        self._assertCompletes("Write-Host ('ab' -split '(x)?b')")

    def test_the_value_of_a_search_with_no_match_completes(self):
        self._assertCompletes("Write-Host ([regex]::Matches('abc', 'z').Value)")

    def test_a_split_leaves_out_a_group_that_takes_no_part(self):
        self.assertEqual(
            self._deobfuscate_iterative("Write-Output ('a1b' -split '(1)|(2)')"),
            "Write-Output ([string[]]('a', '1', 'b'))")

    def test_the_value_of_a_search_with_no_match_is_null(self):
        self.assertEqual(
            self._deobfuscate_iterative("$v = [regex]::Matches('abc', 'z').Value; Write-Output @($v).Count"),
            'Write-Output 1')

    def test_the_value_of_a_search_with_one_match_is_that_text(self):
        self.assertEqual(
            self._deobfuscate_iterative("$v = [regex]::Matches('abc', 'b').Value; Write-Output $v"),
            "Write-Output 'b'")
