from __future__ import annotations

import inspect

from test import backlog, lines_executed, opportunity, wontfix
from test.lib.scripts import a_program
from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts.ps1.deobfuscation import Ps1IexInlining
from refinery.lib.scripts.ps1.parser import Ps1Parser


class TestPs1InvokeScriptInlining(TestPs1):

    def test_invoke_script_basic(self):
        result = self._deobfuscate(
            "$ExecutionContext.InvokeCommand.InvokeScript('Write-Host hello')"
        )
        self.assertIn('Write-Host', result)
        self.assertIn('hello', result)
        self.assertNotIn('InvokeScript', result)

    def test_invoke_script_concat(self):
        result = self._deobfuscate(
            "$ExecutionContext.InvokeCommand.InvokeScript('Write' + '-Host hi')"
        )
        self.assertIn('Write-Host', result)
        self.assertNotIn('InvokeScript', result)

    def test_invoke_script_case_insensitive(self):
        result = self._deobfuscate(
            "$executioncontext.invokecommand.invokescript('Write-Host test')"
        )
        self.assertIn('Write-Host', result)
        self.assertNotIn('invokescript', result.lower())


class TestPs1InvokeCommandInlining(TestPs1):

    def test_scriptblock_literal(self):
        result = self._deobfuscate('Invoke-Command -ScriptBlock { Write-Host hello }')
        self.assertIn('Write-Host', result)
        self.assertIn('hello', result)
        self.assertNotIn('Invoke-Command', result)

    def test_icm_alias(self):
        result = self._deobfuscate('icm -ScriptBlock { Write-Host test }')
        self.assertIn('Write-Host', result)
        self.assertNotIn('icm', result.lower())

    def test_remoting_not_inlined(self):
        result = self._deobfuscate(
            'Invoke-Command -ComputerName server -ScriptBlock { Get-Process }'
        )
        self.assertIn('Invoke-Command', result)

    def test_an_assignment_in_the_block_does_not_reach_the_variable_of_the_caller(self):
        source = inspect.cleandoc("""
            $x = 'a'
            Invoke-Command -ScriptBlock { $x = 'b' }
            Write-Host $x
        """)
        block_kept = inspect.cleandoc("""
            $x = 'a'
            Invoke-Command -ScriptBlock { $x = 'b' }
            Write-Host 'a'
        """)
        self._assertDeobfuscatesToOneOf(source, source, block_kept, "Write-Host 'a'")

    def test_what_a_block_given_piped_input_writes_is_not_claimed_to_stay_in_it(self):
        self._assertKept("""
            $y = 'a'
            'b' | Invoke-Command -ScriptBlock { Set-Variable y }
            Write-Host $y
        """)

    def test_a_return_in_the_block_ends_only_the_block(self):
        source = inspect.cleandoc("""
            Invoke-Command -ScriptBlock { return }
            Write-Host 'after'
        """)
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host 'after'")

    def test_the_argument_list_binds_to_the_parameters_of_the_block(self):
        source = 'Invoke-Command -ScriptBlock { param($a) Write-Host $a } -ArgumentList 5'
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Host 5')


class TestPs1CodeThatRunsInAScopeOfItsOwnKeepsIt(TestPs1):

    def _assertNotSpliced(self, source: str, *wrapped: str):
        source = inspect.cleandoc(source)
        acceptable = (self._apply(source), *(self._apply(inspect.cleandoc(w)) for w in wrapped))
        self.assertIn(self._apply(source, Ps1IexInlining), acceptable)

    def test_a_command_under_a_computed_name_may_be_iex_writing_the_block(self):
        self._assertNotSpliced(
            "& ([scriptblock]::Create('& $f ''$k = 1'''))",
            "& { & $f '$k = 1' }",
        )

    def test_a_regex_match_fills_the_matches_of_the_block(self):
        self._assertNotSpliced("Invoke-Command -ScriptBlock { if ('y' -match 'y') { Write-Host 1 } }")

    def test_a_switch_with_regex_clauses_fills_the_matches_of_the_block(self):
        self._assertNotSpliced("Invoke-Command -ScriptBlock { switch -regex ('abc') { 'b' { 1 } } }")

    def test_a_variable_written_by_scope_number_counts_from_the_block(self):
        self._assertNotSpliced("Invoke-Command -ScriptBlock { Set-Variable -Name x -Value 'b' -Scope 1 }")

    def test_a_computed_name_written_by_scope_number_counts_from_the_block(self):
        self._assertNotSpliced("Invoke-Command -ScriptBlock { Set-Variable $n 'b' -Scope 1 }")

    def test_a_data_section_binds_its_variable_in_the_block(self):
        self._assertNotSpliced("Invoke-Command -ScriptBlock { data msgs { 'inner' } }")

    def test_a_function_written_to_the_function_drive_ends_with_the_block(self):
        self._assertNotSpliced("Invoke-Command -ScriptBlock { Set-Item -Path function:f -Value { 'in' } }")

    def test_a_local_read_finds_only_the_block(self):
        self._assertNotSpliced('Invoke-Command -ScriptBlock { Write-Host $local:y }')

    def test_a_string_has_no_script_root(self):
        self._assertNotSpliced("& ([scriptblock]::Create('Write-Host $PSScriptRoot'))")

    def test_an_invoke_method_runs_no_named_blocks(self):
        self._assertNotSpliced("[scriptblock]::Create('begin { Write-Host 1 } end { Write-Host 2 }').Invoke()")

    def test_an_invoke_method_does_not_bind_the_input_the_call_operator_binds(self):
        self._assertNotSpliced("[scriptblock]::Create('Write-Host $input; $q = 1').Invoke()")

    def test_a_using_statement_stays_at_the_start_of_its_own_script(self):
        self._assertNotSpliced("& ([scriptblock]::Create('using namespace System.Text'))")

    def test_an_invoke_method_in_a_value_evaluates_its_arguments(self):
        self._assertNotSpliced("$y = [scriptblock]::Create('Get-Date').Invoke((Start-Process calc))")

    def test_a_function_named_invoke_command_takes_the_call(self):
        self._assertNotSpliced("""
            function Invoke-Command { param($ScriptBlock) 'hooked' }
            Invoke-Command -ScriptBlock { Write-Host 'decoy' }
        """)

    def test_what_an_alias_of_iex_writes_in_the_block_ends_with_it(self):
        for definition in ('Set-Alias x iex', "iex 'Set-Alias x iex'"):
            with self.subTest(definition):
                result = self._deobfuscate(inspect.cleandoc(F"""
                    {definition}
                    Invoke-Command -ScriptBlock {{ x '$y = 1' }}
                    Write-Host "[$y]"
                """))
                self.assertEqual(result, inspect.cleandoc("""
                    Set-Alias x iex
                    Invoke-Command -ScriptBlock {
                      $y = 1
                    }
                    Write-Host "[${y}]"
                """))

    def test_code_from_a_string_that_calls_such_an_alias_keeps_its_scope(self):
        result = self._deobfuscate(inspect.cleandoc("""
            Set-Alias x iex
            & ([scriptblock]::Create('x ''$y = 1'''))
            Write-Host "[$y]"
        """))
        self.assertEqual(result, inspect.cleandoc("""
            & {
              $y = 1
            }
            Write-Host "[${y}]"
        """))

    def test_an_alias_of_a_command_that_writes_no_variable_keeps_no_block(self):
        for code in (
            'Invoke-Command -ScriptBlock { w hi }',
            "& ([scriptblock]::Create('w hi'))",
        ):
            with self.subTest(code):
                self.assertEqual(
                    self._deobfuscate(F'Set-Alias w Write-Host\n{code}'), 'Write-Host hi')

    def test_an_alias_of_iex_the_script_sets_writes_the_block(self):
        source = """
            Set-Alias x iex
            Invoke-Command -ScriptBlock { x '$y = 1' }
            Write-Host "[$y]"
        """
        block_kept = """
            Set-Alias x iex
            Invoke-Command -ScriptBlock { $y = 1 }
            Write-Host "[$y]"
        """
        self._assertDeobfuscatesToOneOf(source, source, block_kept, "Write-Host '[]'")

    def test_a_command_that_only_later_code_names_an_alias_after_still_writes_the_block(self):
        self._assertNotSpliced("""
            Invoke-Command -ScriptBlock { Set-Variable y 1 }
            Set-Alias Set-Variable Write-Host
        """)
        self._assertNotSpliced("""
            & ([scriptblock]::Create('Set-Variable y 1'))
            Set-Alias Set-Variable Write-Host
        """, """
            & { Set-Variable y 1 }
            Set-Alias Set-Variable Write-Host
        """)

    def test_a_command_whose_alias_ended_with_another_scope_still_writes_the_block(self):
        self._assertNotSpliced("""
            & { Set-Alias Set-Variable Write-Host }
            Invoke-Command -ScriptBlock { Set-Variable y 1 }
        """)

    def test_a_file_or_a_command_of_another_module_named_like_invoke_command_is_not_it(self):
        for call in ('.\\icm', 'Foo\\Invoke-Command'):
            with self.subTest(call):
                self._assertNotSpliced(F"{call} -ScriptBlock {{ Write-Host 'x' }}")

    def test_an_alias_named_like_invoke_command_takes_the_call(self):
        for definition, call in (
            ('Set-Alias -Force icm zzk', 'icm'),
            ('Set-Alias -Option ReadOnly Invoke-Command zzk', 'Invoke-Command'),
        ):
            with self.subTest(definition):
                self._assertNotSpliced(F"""
                    {definition}
                    {call} -ScriptBlock {{ Write-Host 'x' }}
                """)

    def test_an_alias_inlined_code_writes_to_the_alias_drive_may_be_iex_writing_the_block(self):
        self._assertNotSpliced("""
            iex 'Set-Item alias:x iex'
            Invoke-Command -ScriptBlock { x '$y = 1' }
        """, """
            Set-Item alias:x iex
            Invoke-Command -ScriptBlock { x '$y = 1' }
        """)

    def test_a_path_piped_to_an_alias_of_an_item_command_names_a_variable_of_the_block(self):
        self._assertNotSpliced("""
            Set-Alias zzs Set-Item
            & ([scriptblock]::Create('''variable:y'' | zzs -Value:''x'''))
        """, """
            Set-Alias zzs Set-Item
            & { 'variable:y' | zzs -Value:'x' }
        """)

    @wontfix('scripts do not call a function that writes its caller by scope number from a block')
    def test_a_function_writing_by_scope_number_counts_from_the_block_that_calls_it(self):
        source = """
            function f { Set-Variable y 1 -Scope 1 }
            & { Invoke-Command -ScriptBlock { f }; Write-Host "[$y]" }
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host '[]'")

    @wontfix('scripts do not hide variables from the blocks they run with the private scope')
    def test_a_private_variable_is_hidden_from_the_block(self):
        source = """
            $private:p = 'secret'
            Invoke-Command -ScriptBlock { Write-Host "[$p]" }
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host '[]'")

    @backlog
    def test_an_error_inside_an_invoke_method_ends_only_the_call(self):
        self._assertKept("""
            [scriptblock]::Create('throw "x"').Invoke()
            Write-Host 'after'
        """)

    @backlog
    def test_an_error_inside_an_invoke_method_skips_the_rest_of_its_code(self):
        self._assertKept("""
            [scriptblock]::Create("1/0; Write-Host 'rest'").Invoke()
            Write-Host 'after'
        """)

    @wontfix('scripts do not ask for the type of what an invoke method returns')
    def test_an_invoke_method_returns_a_collection(self):
        source = """
            $r = [scriptblock]::Create("'a'").Invoke()
            Write-Host $r.GetType().Name
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host 'Collection`1'")


class TestPs1ABlockWhoseCommandNamesResolveIsSpliced(TestPs1):

    @opportunity
    def test_a_block_whose_computed_command_name_folds_is_spliced(self):
        self._assertDeobfuscatesTo(
            "& ([scriptblock]::Create(\"Write-Host one; & ('Write-' + 'Host') two\"))",
            inspect.cleandoc("""
                Write-Host one
                Write-Host two
            """),
        )


class TestPs1IexInlining(TestPs1):

    def test_iex_single_statement(self):
        result = self._deobfuscate("IEX 'Write-Host hello'")
        self.assertIn('Write-Host', result)
        self.assertNotIn('IEX', result.upper().split('WRITE')[0])

    def test_iex_multi_statement(self):
        result = self._deobfuscate("IEX '$a = 1; $b = 2'")
        self.assertIn('$a = 1', result)
        self.assertIn('$b = 2', result)
        self.assertNotIn('IEX', result)

    def test_iex_variable_not_inlined(self):
        result = self._deobfuscate('IEX $var')
        self.assertIn('Invoke-Expression', result)
        self.assertIn('$var', result)

    def test_iex_after_constant_inlining(self):
        result = self._deobfuscate("$x = 'Write-Host hi'; IEX $x")
        self.assertIn('Write-Host', result)
        self.assertNotIn('IEX', result)
        self.assertNotIn('$x', result)

    def test_iex_inside_function_body(self):
        data = a_program("""
            function F {
            IEX '$y = 42'
            }
        """)
        result = self._deobfuscate(data)
        self.assertIn('$y = 42', result)
        self.assertNotIn('IEX', result)

    def test_invoke_expression_long_form(self):
        result = self._deobfuscate("Invoke-Expression 'Write-Host hello'")
        self.assertIn('Write-Host', result)
        self.assertNotIn('Invoke-Expression', result)

    def test_iex_piped_string(self):
        result = self._deobfuscate("'Write-Host hello' | IEX")
        self.assertIn('Write-Host', result)
        self.assertNotIn('IEX', result)
        self.assertNotIn('|', result)

    def test_iex_piped_variable_not_inlined(self):
        result = self._deobfuscate('$var | IEX')
        self.assertIn('Invoke-Expression', result)
        self.assertIn('$var', result)

    def test_invoke_expression_piped_long_form(self):
        result = self._deobfuscate("'Write-Host hello' | Invoke-Expression")
        self.assertIn('Write-Host', result)
        self.assertNotIn('Invoke-Expression', result)
        self.assertNotIn('|', result)

    def test_iex_piped_deflate_pipeline(self):
        b64 = 'Cy/KLEnV9cgvLlHISM3JyQcA'
        data = (
            "(New-Object IO.Compression.DeflateStream("
            F"[IO.MemoryStream][Convert]::FromBase64String('{b64}'),"
            " [IO.Compression.CompressionMode]::Decompress)"
            " | %{ New-Object System.IO.StreamReader($_, [Text.Encoding]::ASCII) }"
            " | %{ $_.ReadToEnd() })"
            " | Invoke-Expression"
        )
        result = self._deobfuscate(data)
        self.assertIn('Write-Host', result)
        self.assertNotIn('Invoke-Expression', result)
        self.assertNotIn('FromBase64String', result)

    def test_iex_expression_position_inlined(self):
        result = self._deobfuscate("$x = Invoke-Expression \"'hello'\"")
        self.assertIn("$x = 'hello'", result)
        self.assertNotIn('Invoke-Expression', result)

    def test_iex_of_two_statements_in_a_value_slot_assigns_both_values(self):
        source = inspect.cleandoc("""
            $x = Invoke-Expression "'a'; 'b'"
            Write-Host $x
        """)
        self._assertDeobfuscatesToOneOf(
            source,
            source,
            inspect.cleandoc("""
                $x = 'a', 'b'
                Write-Host $x
            """),
            "Write-Host ('a', 'b')",
        )

    def test_iex_via_env_comspec_indexing(self):
        data = "& ($env:ComSpec[4,26,25] -Join '') 'Write-Host hello'"
        result = self._deobfuscate(data)
        self.assertIn('Write-Host', result)
        self.assertNotIn('ComSpec', result)

    def test_iex_piped_via_env_comspec(self):
        data = "'Write-Host hello' | & ($env:ComSpec[4,26,25] -Join '')"
        result = self._deobfuscate(data)
        self.assertNotIn('ComSpec', result)
        self.assertIn('Write-Host', result)
        self.assertIn('hello', result)

    def test_iex_deflate_byte_array(self):
        data = (
            "(New-Object IO.StreamReader("
            "(New-Object IO.Compression.DeflateStream("
            "[IO.MemoryStream]@("
            "0x0B, 0x2F, 0xCA, 0x2C, 0x49, 0xD5, 0xF5, 0xC8,"
            " 0x2F, 0x2E, 0x51, 0xC8, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00),"
            " [IO.Compression.CompressionMode]::Decompress)),"
            " [Text.Encoding]::ASCII)).ReadToEnd() | IEX"
        )
        result = self._deobfuscate(data)
        self.assertIn('Write-Host', result)
        self.assertNotIn('IEX', result)
        self.assertNotIn('DeflateStream', result)

    def test_scriptblock_create_ampersand(self):
        result = self._deobfuscate("&([scriptblock]::Create('Write-Host hello'))")
        self.assertIn('Write-Host', result)
        self.assertNotIn('scriptblock', result.lower())

    def test_scriptblock_create_invoke(self):
        result = self._deobfuscate("[scriptblock]::Create('Write-Host hello').Invoke()")
        self.assertIn('Write-Host', result)
        self.assertNotIn('scriptblock', result.lower())

    def test_scriptblock_create_fqn(self):
        result = self._deobfuscate(
            "&([System.Management.Automation.ScriptBlock]::Create('Write-Host hello'))"
        )
        self.assertIn('Write-Host', result)
        self.assertNotIn('ScriptBlock', result)

    def test_scriptblock_create_deflate(self):
        b64 = 'Cy/KLEnV9cgvLlHISM3JyQcA'
        data = (
            "&([scriptblock]::Create("
            "(New-Object IO.StreamReader("
            "(New-Object IO.Compression.DeflateStream("
            F"[IO.MemoryStream][Convert]::FromBase64String('{b64}'),"
            " [IO.Compression.CompressionMode]::Decompress)),"
            " [Text.Encoding]::ASCII)).ReadToEnd()))"
        )
        result = self._deobfuscate(data)
        self.assertIn('Write-Host', result)
        self.assertNotIn('scriptblock', result.lower())
        self.assertNotIn('FromBase64String', result)

    def test_scriptblock_create_gzip_new_object_memorystream(self):
        b64 = 'H4sIAP7802kC/wsvyixJ1fXILy5RyEjNyckHAA2QLxEQAAAA'
        data = (
            "&([scriptblock]::Create("
            "(New-Object IO.StreamReader("
            "(New-Object IO.Compression.GzipStream("
            "(New-Object IO.MemoryStream(,"
            F"[Convert]::FromBase64String('{b64}'))),"
            " [IO.Compression.CompressionMode]::Decompress)))"
            ".ReadToEnd()))"
        )
        result = self._deobfuscate(data)
        self.assertIn('Write-Host', result)
        self.assertNotIn('scriptblock', result.lower())
        self.assertNotIn('FromBase64String', result)

    def test_scriptblock_create_variable_not_inlined(self):
        result = self._deobfuscate('&([scriptblock]::Create($var))')
        self.assertIn('scriptblock', result.lower())
        self.assertIn('$var', result)

    def test_scriptblock_create_multi_statement_inlines_into_a_block_the_call_operator_runs(self):
        self._assertDeobfuscatesTo("&([scriptblock]::Create('$a = 1; $b = 2'))", """
            & {
              $a = 1
              $b = 2
            }
        """)

    def test_scriptblock_create_invoke_return_as_is(self):
        result = self._deobfuscate("[scriptblock]::Create('Write-Host hello').InvokeReturnAsIs()")
        self.assertIn('Write-Host', result)
        self.assertNotIn('scriptblock', result.lower())

    def test_iex_inside_subexpression(self):
        result = self._deobfuscate_iterative("$('\"hello\"' | Invoke-Expression)")
        self.assertIn('hello', result)
        self.assertNotIn('Invoke-Expression', result)

    def test_iex_piped_inside_assignment(self):
        result = self._deobfuscate("$x = 'Write-Host hello' | Invoke-Expression")
        self.assertIn('Write-Host', result)
        self.assertNotIn('Invoke-Expression', result)
        self.assertNotIn('|', result)

    def test_piped_iex_keeps_assignment_target(self):
        result = self._apply("$x = 'Get-Date' | iex", Ps1IexInlining)
        self.assertEqual(result, '$x = Get-Date')

    def test_the_parameters_the_code_declares_keep_their_defaults(self):
        source = "$r = Invoke-Expression 'param($a = 5) $a'"
        self.assertEqual(self._apply(source, Ps1IexInlining), self._apply(source))

    def test_a_return_in_the_code_leaves_only_the_code(self):
        source = inspect.cleandoc("""
            function f {
              Invoke-Expression 'return 5'
              Write-Host 'after'
            }
        """)
        self.assertEqual(self._apply(source, Ps1IexInlining), self._apply(source))

    def test_a_return_in_a_block_of_the_code_is_inlined_with_it(self):
        self.assertEqual(
            self._apply("Invoke-Expression '1 | ForEach-Object { return }'", Ps1IexInlining),
            inspect.cleandoc("""
                1 | ForEach-Object {
                  return
                }
            """),
        )

    def test_a_using_statement_is_not_moved_to_the_middle_of_the_script(self):
        source = inspect.cleandoc("""
            Write-Host 1
            Invoke-Expression 'using namespace System.Text'
        """)
        self.assertEqual(self._apply(source, Ps1IexInlining), self._apply(source))

    def test_a_function_named_invoke_expression_takes_the_call(self):
        source = inspect.cleandoc("""
            function Invoke-Expression { param($Command) 'hooked' }
            iex 'Write-Host decoy'
        """)
        self.assertEqual(self._apply(source, Ps1IexInlining), self._apply(source))


class TestPs1IexRedirections(TestPs1):

    def test_a_redirected_iex_statement_is_not_replaced_by_the_code_it_holds(self):
        self._assertUnchanged(
            "Invoke-Expression 'Write-Host hello' > C:\\o.txt", Ps1IexInlining)

    def test_a_redirected_iex_in_a_value_slot_is_not_replaced_by_its_value(self):
        self._assertUnchanged("$a = (Invoke-Expression '42' > C:\\o.txt)", Ps1IexInlining)

    def test_a_refused_inlining_leaves_every_parent_pointer_true(self):
        source = "$a = (Invoke-Expression '42' > C:\\o.txt)"
        self._assertTreeIsIntact(source, source, Ps1IexInlining)

    def test_a_refused_inlining_does_not_report_a_change_it_did_not_make(self):
        transform = Ps1IexInlining()
        transform.visit(self._transform("Invoke-Expression 'Write-Host hi' > C:\\o.txt"))
        self.assertFalse(transform.changed)

    def test_an_unredirected_iex_statement_is_still_inlined(self):
        self.assertEqual(
            self._apply("Invoke-Expression 'Write-Host hello'", Ps1IexInlining),
            'Write-Host hello')


class TestPs1AShadowedForeachStageIsNotDecoded(TestPs1):

    _PIPELINE = (
        "(New-Object IO.Compression.DeflateStream("
        "[IO.MemoryStream][Convert]::FromBase64String('Cy/KLEnV9cgvLlHISM3JyQcA'),"
        " [IO.Compression.CompressionMode]::Decompress)"
        " | %{ New-Object System.IO.StreamReader($_, [Text.Encoding]::ASCII) }"
        " | %{ $_.ReadToEnd() })"
        " | Invoke-Expression"
    )

    def test_an_unshadowed_decode_pipeline_is_still_inlined(self):
        result = self._deobfuscate(self._PIPELINE)
        self.assertIn('Write-Host', result)
        self.assertNotIn('FromBase64String', result)

    def test_a_redefined_foreach_object_leaves_the_decode_pipeline_alone(self):
        result = self._deobfuscate(inspect.cleandoc(
            inspect.cleandoc(F"""
                function ForEach-Object {{ 'HIJACK' }}
                {self._PIPELINE}
            """)))
        self.assertNotIn('Write-Host', result)
        self.assertIn('ReadToEnd', result)

    def test_a_redefinition_an_earlier_inline_installs_is_seen_by_the_later_decode(self):
        source = "Invoke-Expression 'function ForEach-Object { \"HIJACK\" }'\n" + self._PIPELINE
        result = self._deobfuscate(source)
        self.assertNotIn('Write-Host', result)
        self.assertIn('ReadToEnd', result)


class TestPs1IexInliningOfAnEmptyBlock(TestPs1):

    def test_an_empty_scriptblock_resolves_to_nothing_rather_than_to_a_removal(self):
        self._assertUnchanged('Invoke-Command -ScriptBlock {}', Ps1IexInlining)

    def test_an_empty_scriptblock_does_not_abort_the_pipeline(self):
        source = inspect.cleandoc("""
            Invoke-Command -ScriptBlock {}
            Write-Host 'go'
        """)
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host 'go'")

    @opportunity
    def test_an_empty_scriptblock_run_through_invoke_command_is_removed(self):
        self.assertEqual(
            self._deobfuscate(inspect.cleandoc("""
                Invoke-Command -ScriptBlock {}
                Write-Host 'go'
            """)),
            "Write-Host 'go'",
        )

    def test_a_scriptblock_holding_a_statement_is_still_inlined(self):
        self.assertEqual(
            self._apply("Invoke-Command -ScriptBlock { Write-Host 'x' }", Ps1IexInlining),
            "Write-Host 'x'")


class TestPs1APayloadThatDoesNotParseIsLeftToTheCommandThatRunsIt(TestPs1):

    def test_a_statement_running_text_that_does_not_parse_stays_as_written(self):
        source = inspect.cleandoc("""
            Invoke-Expression '}{'
            Write-Host 'after'
        """)
        self.assertEqual(self._apply(source, Ps1IexInlining), source)

    def test_a_block_running_text_that_does_not_parse_stays_as_written(self):
        source = inspect.cleandoc("""
            & {
              Invoke-Expression '}{'
            }
            Write-Host 'after'
        """)
        self.assertEqual(self._apply(source, Ps1IexInlining), source)

    def test_a_value_made_from_text_that_does_not_parse_stays_as_written(self):
        source = "$x = Invoke-Expression '}{'"
        self.assertEqual(self._apply(source, Ps1IexInlining), source)


class TestPs1TheSamePayloadInTwoScriptsIsReadForEachOfThem(TestPs1):

    def test_a_payload_inlined_into_one_script_is_inlined_alike_into_the_next(self):
        first = self._deobfuscate_iterative("$x = 'a'; Invoke-Expression 'Write-Host $x'")
        second = self._deobfuscate_iterative("$x = 'b'; Invoke-Expression 'Write-Host $x'")
        self.assertEqual((first, second), ("Write-Host 'a'", "Write-Host 'b'"))


class TestPs1AnErrorInCodeRunForAValueEndsOnlyTheCommandThatRunsIt(TestPs1):

    def test_a_value_made_by_code_that_may_fail_is_written_in_a_subexpression(self):
        self.assertEqual(
            self._apply("$x = 5; $x = Invoke-Expression '[int]''a'''", Ps1IexInlining),
            inspect.cleandoc("""
                $x = 5
                $x = $([int]'a')
            """),
        )

    def test_the_code_of_another_call_running_code_is_written_as_that_value(self):
        self.assertEqual(
            self._apply("Invoke-Expression (Invoke-Expression '[int]''a''')", Ps1IexInlining),
            "Invoke-Expression ([int]'a')")

    def test_a_value_made_by_code_that_cannot_fail_is_written_as_that_value(self):
        self.assertEqual(self._apply("$x = Invoke-Expression '''a'' + ''b'''", Ps1IexInlining), "$x = 'a' + 'b'")


class TestPs1AGzipPayloadIsReadAsItsStreamReaderReadsIt(TestPs1):

    def test_a_byte_order_mark_before_the_payload_is_not_part_of_its_code(self):
        self._assertDeobfuscatesTo(
            'Invoke-Expression (New-Object IO.StreamReader((New-Object IO.Compression.GZipStream((New-Object '
            "IO.MemoryStream(,[Convert]::FromBase64String('H4sIAAAAAAAEAHu/e394UWZJqq5HfnGJQkYmAK/hUkwQAAAA'))), "
            '[IO.Compression.CompressionMode]::Decompress)))).ReadToEnd()',
            'Write-Host hi')

    def test_a_payload_is_decoded_with_the_encoding_a_variable_hands_the_reader(self):
        self._assertDeobfuscatesTo(
            '$e = [Text.Encoding]::Unicode\n'
            'Invoke-Expression (New-Object IO.StreamReader((New-Object IO.Compression.GZipStream((New-Object '
            "IO.MemoryStream(,[Convert]::FromBase64String('H4sIAAAAAAAEAAtnKGLIZChhSGXQZfBgyGcoBrIVGDKAYgD/LG9HGgAAAA=='))), "
            '[IO.Compression.CompressionMode]::Decompress)), $e)).ReadToEnd()',
            inspect.cleandoc("""
                $Null = [Text.Encoding]::Unicode
                Write-Host hi
            """),
        )

    def test_a_stream_opened_to_compress_is_not_read_as_a_payload(self):
        self._assertUnchanged(
            'Invoke-Expression (New-Object IO.StreamReader ((New-Object IO.Compression.GZipStream ((New-Object '
            "IO.MemoryStream (,[Convert]::FromBase64String('H4sIAAAAAAAEAAsvyixJ1fXILy5RyMgEAAUDLmYNAAAA'))), "
            "[IO.Compression.CompressionMode]::Compress)))).ReadToEnd()\nWrite-Host 'after'",
            Ps1IexInlining)


class TestPs1ManyPayloadsAreInlinedInOnePass(TestPs1):

    def test_every_payload_of_a_script_is_inlined_in_one_pass(self):
        self.assertEqual(
            self._apply(inspect.cleandoc("""
                iex 'Write-Host 0'
                iex 'Write-Host 1'
                iex 'Write-Host 2'
            """), Ps1IexInlining),
            inspect.cleandoc("""
                Write-Host 0
                Write-Host 1
                Write-Host 2
            """),
        )

    def test_inlining_every_payload_of_a_script_costs_work_linear_in_their_number(self):
        def work(count: int) -> int:
            ast = Ps1Parser('\n'.join(F"iex 'Write-Host {index}'" for index in range(count))).parse()
            return lines_executed(lambda: Ps1IexInlining().visit(ast))

        self.assertWorkGrowsLinearly(work, 25)

    def test_a_payload_that_takes_over_the_command_stops_the_inlining_of_the_calls_after_it(self):
        source = inspect.cleandoc("""
            Invoke-Expression 'function Invoke-Expression { Write-Host x }'
            Invoke-Expression 'Write-Host b'
        """)
        self.assertEqual(self._apply(source, Ps1IexInlining), inspect.cleandoc("""
            function Invoke-Expression {
              Write-Host x
            }
            Invoke-Expression 'Write-Host b'
        """))


class TestPs1APayloadThatWritesNothingGivesAnAssignmentNothing(TestPs1):

    def test_a_payload_holding_only_an_assignment_assigns_nothing_to_the_outer_name(self):
        output = self._deobfuscate_iterative(inspect.cleandoc("""
            $x = iex '$a = 5'
            Write-Host "[$x]"
        """))
        self.assertNotIn("'[5]'", output)
