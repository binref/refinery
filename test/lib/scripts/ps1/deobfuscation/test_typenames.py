from __future__ import annotations

from inspect import cleandoc

from test import backlog, opportunity, wontfix
from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts.ps1.deobfuscation import Ps1TypeSystemSimplifications


class TestPs1TypeSystemSimplifications(TestPs1):

    def test_get_member_index_name_resolved(self):
        result = self._deobfuscate('($ExecutionContext | Get-Member)[6].Name')
        self.assertIn('InvokeCommand', result)
        self.assertNotIn('[6]', result)

    def test_get_member_index_unknown_type_preserved(self):
        result = self._deobfuscate('($unknown | Get-Member)[6].Name')
        self.assertIn('[6].Name', result)

    def test_get_member_index_out_of_range_names_no_member(self):
        source = '($ExecutionContext | Get-Member)[999].Name'
        self._assertDeobfuscatesToOneOf(source, source, '$Null')

    def test_get_member_over_an_enum_value_lists_the_enum_instance_members(self):
        source = "Write-Host ([System.ConsoleColor]'Red' | Get-Member)[0].Name"
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host 'CompareTo'")

    def test_get_member_filtered_by_a_wildcard_over_a_preference_variable_names_no_enum_value(self):
        result = self._deobfuscate(
            'Write-Host (($VerbosePreference | Get-Member | '
            "Where-Object { $_.Name -like 'Su*' }).Name)"
        )
        self.assertNotIn('Suspend', result)

    @opportunity
    def test_get_member_over_a_preference_variable_lists_the_enum_instance_members(self):
        self.assertEqual(
            self._deobfuscate('Write-Host ($VerbosePreference | Get-Member)[0].Name'),
            "Write-Host 'CompareTo'",
        )

    def test_get_member_over_a_preference_is_left_standing_or_lists_the_enum_instance_members(self):
        source = 'Write-Host ($VerbosePreference | Get-Member)[0].Name'
        self._assertDeobfuscatesToOneOf(
            source,
            source,
            "Write-Host ([System.Management.Automation.ActionPreference]'SilentlyContinue' | "
            'Get-Member)[0].Name',
            "Write-Host 'CompareTo'",
        )

    def test_get_member_filtered_to_properties_is_left_standing_or_indexes_the_properties(self):
        source = cleandoc("""
            $q = New-Object Net.WebClient
            ($q | Get-Member -MemberType Property)[0].Name
        """)
        self.assertIn(
            self._apply(source, Ps1TypeSystemSimplifications),
            (self._apply(source), cleandoc("""
                $q = New-Object Net.WebClient
                'AllowReadStreamBuffering'
            """)),
        )

    def test_a_redirected_get_member_index_name_is_left_standing(self):
        """
        The fold replaces the pipeline the redirection is written on, so taking it would leave the
        file the redirection opens uncreated: PowerShell opens the target as it sets the
        redirection up, so even a listing that writes nothing touches the file.
        """
        source = "Write-Output ('ab' | Get-Member > 'o.txt')[3].Name"
        self._assertUnchanged(source, Ps1TypeSystemSimplifications)
        self.assertEqual(
            self._apply("Write-Output ('ab' | Get-Member)[3].Name", Ps1TypeSystemSimplifications),
            "Write-Output 'CopyTo'",
        )

    def test_get_member_rebound_by_an_alias_is_not_listed(self):
        self.assertEqual(
            self._deobfuscate("Set-Alias Get-Member Write-Output; Write-Host ('ab' | Get-Member)[3].Name"),
            "Write-Host ('ab' | Write-Output)[3].Name",
        )

    @backlog
    def test_get_member_rebound_by_an_alias_with_a_computed_name_is_not_listed(self):
        self.assertEqual(
            self._deobfuscate("Set-Alias ('Get-'+'Member') Write-Output; Write-Host ('ab' | Get-Member)[3].Name"),
            "Write-Host ('ab' | Write-Output)[3].Name",
        )

    @wontfix('no script reads Name from a quoted method name, which always yields nothing on 5.1')
    def test_the_name_of_a_string_literal_names_no_method(self):
        source = "$x.('GetCmdlets'.Name)('*w-*ct')"
        self._assertDeobfuscatesToOneOf(source, source, '')


class TestPs1MemberFoldsFollowTheWriteAReadObserves(TestPs1):

    @wontfix('a script that names members by their index does not add members to the object first')
    def test_a_member_added_to_the_object_takes_its_place_in_the_listing(self):
        source = """
            $q = New-Object Net.WebClient
            $q | Add-Member -NotePropertyName Aaa -NotePropertyValue 1
            Write-Host ($q | Get-Member)[49].Name
        """
        self._assertDeobfuscatesToOneOf(source, source, """
            $q = New-Object Net.WebClient
            $q | Add-Member -NotePropertyName Aaa -NotePropertyValue 1
            Write-Host 'Aaa'
        """)

    @wontfix('a script that names members by their index does not cast the object to psobject first')
    def test_a_cast_to_psobject_keeps_the_members_of_the_object(self):
        source = """
            $q = [psobject](New-Object Net.WebClient)
            Write-Host ($q | Get-Member)[0].Name
        """
        self._assertDeobfuscatesToOneOf(source, source, """
            $Null = [psobject](New-Object Net.WebClient)
            Write-Host 'Disposed'
        """, "Write-Host 'Disposed'")

    def test_a_function_named_get_member_takes_the_call_the_fold_reads(self):
        self._assertUnchanged(cleandoc("""
            function Get-Member {
              'X'
            }
            $q = New-Object Net.WebClient
            ($q | Get-Member)[0].Name
        """), Ps1TypeSystemSimplifications)

    def test_a_function_bodys_write_does_not_fold_a_get_member_index_outside_it(self):
        self._assertUnchanged(cleandoc("""
            function f {
              $q = New-Object Net.WebClient
            }
            ($q | Get-Member)[0].Name
        """), Ps1TypeSystemSimplifications)

    def test_each_function_body_spells_its_members_from_its_own_write(self):
        result = self._apply(cleandoc("""
            function f {
              $q = New-Object Net.WebClient
              $q.downloadstring('u')
            }
            function g {
              $q = New-Object Text.StringBuilder
              $q.tostring()
            }
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            function f {
              $q = New-Object Net.WebClient
              $q.DownloadString('u')
            }
            function g {
              $q = New-Object Text.StringBuilder
              $q.ToString()
            }
        """))

    def test_a_store_through_a_member_leaves_the_member_spelling_resolvable(self):
        result = self._apply(cleandoc("""
            $q = New-Object Net.WebClient
            $q.Proxy = $null
            $q.downloadstring('u')
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            $q = New-Object Net.WebClient
            $q.Proxy = $null
            $q.DownloadString('u')
        """))

    def test_a_write_and_a_read_inside_one_subexpression_resolve(self):
        result = self._apply(
            "$($q = New-Object Net.WebClient; $q.downloadstring('u'))",
            Ps1TypeSystemSimplifications,
        )
        self.assertEqual(result, cleandoc("""
            $($q = New-Object Net.WebClient
            $q.DownloadString('u'))
        """))

    def test_a_get_member_index_before_every_write_of_the_name_is_left_alone(self):
        self._assertUnchanged(cleandoc("""
            ($q | Get-Member)[0].Name
            $q = New-Object Net.WebClient
        """), Ps1TypeSystemSimplifications)

    def test_a_read_at_the_top_of_a_loop_body_is_left_alone(self):
        self._assertUnchanged(cleandoc("""
            while ($c) {
              $q.downloadstring('u')
              $q = New-Object Net.WebClient
            }
        """), Ps1TypeSystemSimplifications)

    def test_a_loop_body_read_resolves_once_a_write_before_the_loop_reaches_it(self):
        result = self._apply(cleandoc("""
            $q = New-Object Net.WebClient
            while ($c) {
              $q.downloadstring('u')
              $q = New-Object Net.WebClient
            }
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            $q = New-Object Net.WebClient
            while ($c) {
              $q.DownloadString('u')
              $q = New-Object Net.WebClient
            }
        """))

    def test_a_write_on_one_branch_only_does_not_fold_the_read_after_the_branch(self):
        self._assertUnchanged(cleandoc("""
            if ($c) {
              $q = New-Object Net.WebClient
            }
            ($q | Get-Member)[0].Name
        """), Ps1TypeSystemSimplifications)

    def test_a_write_before_the_branch_folds_the_read_after_it(self):
        result = self._apply(cleandoc("""
            $q = New-Object Net.WebClient
            if ($c) {
              $q = New-Object Net.WebClient
            }
            ($q | Get-Member)[0].Name
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            $q = New-Object Net.WebClient
            if ($c) {
              $q = New-Object Net.WebClient
            }
            'Disposed'
        """))

    def test_a_write_before_the_branch_folds_a_method_lookup_after_it(self):
        result = self._apply(cleandoc("""
            $q = New-Object Net.WebClient
            if ($c) {
              $q = New-Object Net.WebClient
            }
            ($q | Get-Member -MemberType Method)[0].Name
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            $q = New-Object Net.WebClient
            if ($c) {
              $q = New-Object Net.WebClient
            }
            'CancelAsync'
        """))

    def test_a_qualified_write_inside_a_body_does_not_fold_a_top_level_read(self):
        self._assertUnchanged(cleandoc("""
            function f {
              $script:q = New-Object Net.WebClient
            }
            ($q | Get-Member)[0].Name
        """), Ps1TypeSystemSimplifications)

    def test_a_qualified_write_folds_the_reads_that_follow_it_in_its_own_body(self):
        result = self._apply(cleandoc("""
            function f {
              $script:q = New-Object Net.WebClient
              ($q | Get-Member)[0].Name
            }
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            function f {
              $script:q = New-Object Net.WebClient
              'Disposed'
            }
        """))

    def test_a_qualified_write_folds_a_method_lookup_that_follows_it_in_its_own_body(self):
        result = self._apply(cleandoc("""
            function f {
              $script:q = New-Object Net.WebClient
              ($q | Get-Member -MemberType Method)[0].Name
            }
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            function f {
              $script:q = New-Object Net.WebClient
              'CancelAsync'
            }
        """))

    def test_a_read_between_two_writes_of_different_types_reads_the_first(self):
        result = self._apply(cleandoc("""
            $q = New-Object Net.WebClient
            $q.downloadstring('u')
            $q = New-Object Text.StringBuilder
            $q.tostring()
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            $q = New-Object Net.WebClient
            $q.DownloadString('u')
            $q = New-Object Text.StringBuilder
            $q.ToString()
        """))

    def test_a_read_two_writes_of_different_types_reach_is_left_alone(self):
        self._assertUnchanged(cleandoc("""
            $q = New-Object Net.WebClient
            if ($c) {
              $q = New-Object Text.StringBuilder
            }
            $q.tostring()
        """), Ps1TypeSystemSimplifications)

    def test_an_unattributable_write_before_the_read_leaves_the_member_alone(self):
        self._assertUnchanged(cleandoc("""
            $q = New-Object Net.WebClient
            Invoke-Expression $code
            $q.downloadstring('u')
        """), Ps1TypeSystemSimplifications)

    def test_an_unattributable_write_after_the_read_leaves_the_member_resolvable(self):
        result = self._apply(cleandoc("""
            $q = New-Object Net.WebClient
            $q.downloadstring('u')
            Invoke-Expression $code
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            $q = New-Object Net.WebClient
            $q.DownloadString('u')
            Invoke-Expression $code
        """))

    def test_a_read_through_a_scope_qualifier_spells_the_member_of_the_write_it_names(self):
        result = self._apply(cleandoc("""
            $global:q = New-Object Net.WebClient
            $global:q.downloadstring('u')
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            $global:q = New-Object Net.WebClient
            $global:q.DownloadString('u')
        """))

    def test_a_global_read_of_a_name_written_bare_leaves_the_member_alone(self):
        self._assertUnchanged(cleandoc("""
            $q = New-Object Net.WebClient
            $global:q.downloadstring('u')
        """), Ps1TypeSystemSimplifications)

    def test_a_foreach_over_a_string_spells_a_string_member(self):
        result = self._apply(cleandoc("""
            foreach ($s in 'abc') {
              $s.substring(0, 1)
            }
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            foreach ($s in 'abc') {
              $s.Substring(0, 1)
            }
        """))


class TestPs1AMemberIsNotSpelledFromAStoreThatMayNotHaveCompleted(TestPs1):

    def test_a_handler_does_not_spell_a_member_from_its_try_bodys_write(self):
        self._assertUnchanged(cleandoc("""
            try {
              $q = New-Object Net.WebClient
            } catch {
              ($q | Get-Member)[0].Name
            }
        """), Ps1TypeSystemSimplifications)

    def test_a_read_after_the_whole_try_does_not_spell_a_member_from_the_write_inside_it(self):
        self._assertUnchanged(cleandoc("""
            try {
              $q = New-Object Net.WebClient
            } catch {}
            ($q | Get-Member)[0].Name
        """), Ps1TypeSystemSimplifications)

    def test_a_read_only_the_completing_body_reaches_still_resolves(self):
        result = self._apply(cleandoc("""
            try {
              $q = New-Object Net.WebClient
              $q.downloadstring('u')
            } catch {}
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            try {
              $q = New-Object Net.WebClient
              $q.DownloadString('u')
            } catch {}
        """))


class TestPs1AMemberInsideATrapBodyIsSpelledOnlyAfterACertainWrite(TestPs1):

    def test_a_write_standing_below_the_trap_does_not_spell_a_member_inside_it(self):
        self._assertUnchanged(cleandoc("""
            trap {
              ($q | Get-Member)[0].Name
            }
            $q = New-Object Net.WebClient
        """), Ps1TypeSystemSimplifications)

    def test_a_write_that_cannot_throw_spells_the_member_inside_the_trap_as_well(self):
        self.assertEqual(self._apply(cleandoc("""
            $q = 'abc'
            trap {
              $q.substring(0, 1)
            }
        """), Ps1TypeSystemSimplifications), cleandoc("""
            $q = 'abc'
            trap {
              $q.Substring(0, 1)
            }
        """))
        self.assertEqual(self._apply(cleandoc("""
            $q = 'abc'
            $q.substring(0, 1)
        """), Ps1TypeSystemSimplifications), cleandoc("""
            $q = 'abc'
            $q.Substring(0, 1)
        """))


class TestPs1AMemberIsNotSpelledPastABlockThatWritesItsCallersName(TestPs1):

    def test_a_write_a_caller_scope_block_replaces_does_not_spell_the_members(self):
        for source in [
            cleandoc("""
                $q = 'abc'
                . {
                  $q = New-Object Net.WebClient
                }
                ($q | Get-Member)[0].Name
            """),
            cleandoc("""
                $q = New-Object Net.WebClient
                . {
                  $q = 5
                }
                ($q | Get-Member)[0].Name
            """),
            cleandoc("""
                $q = New-Object Net.WebClient
                1..3 | ForEach-Object {
                  $q = 5
                }
                $q.downloadstring('u')
            """),
            cleandoc("""
                $q = New-Object Net.WebClient
                1..3 | Where-Object {
                  $q = 5
                }
                $q.downloadstring('u')
            """),
        ]:
            with self.subTest(source):
                self._assertUnchanged(source, Ps1TypeSystemSimplifications)

    def test_a_block_that_writes_no_such_name_leaves_the_members_resolvable(self):
        result = self._apply(cleandoc("""
            $q = 'abc'
            . { $z = 5 }
            ($q | Get-Member)[0].Name
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            $q = 'abc'
            . {
              $z = 5
            }
            'Clone'
        """))

    def test_a_block_opening_a_scope_of_its_own_leaves_the_members_resolvable(self):
        result = self._apply(cleandoc("""
            $q = New-Object Net.WebClient
            & { $q = 5 }
            $q.downloadstring('u')
        """), Ps1TypeSystemSimplifications)
        self.assertEqual(result, cleandoc("""
            $q = New-Object Net.WebClient
            & {
              $q = 5
            }
            $q.DownloadString('u')
        """))


class TestPs1AMemberIsNotSpelledAcrossACallThatMayHaveRewrittenTheName(TestPs1):

    def test_a_read_inside_a_block_the_call_precedes_leaves_the_member_alone(self):
        for source in [
            cleandoc("""
                $q = New-Object Net.WebClient
                Invoke-Expression $code
                1..3 | % {
                  $q.downloadstring('u')
                }
            """),
            cleandoc("""
                $q = New-Object Net.WebClient
                Invoke-Expression $code
                & {
                  $q.downloadstring('u')
                }
            """),
        ]:
            with self.subTest(source):
                self._assertUnchanged(source, Ps1TypeSystemSimplifications)

    def test_a_read_inside_a_block_the_call_follows_still_resolves(self):
        for source, expected in [
            (
                cleandoc("""
                    $q = New-Object Net.WebClient
                    1..3 | % {
                      $q.downloadstring('u')
                    }
                    Invoke-Expression $code
                """),
                cleandoc("""
                    $q = New-Object Net.WebClient
                    1..3 | % {
                      $q.DownloadString('u')
                    }
                    Invoke-Expression $code
                """),
            ),
            (
                cleandoc("""
                    $q = New-Object Net.WebClient
                    & {
                      $q.downloadstring('u')
                    }
                    Invoke-Expression $code
                """),
                cleandoc("""
                    $q = New-Object Net.WebClient
                    & {
                      $q.DownloadString('u')
                    }
                    Invoke-Expression $code
                """),
            ),
        ]:
            with self.subTest(source):
                self.assertEqual(self._apply(source, Ps1TypeSystemSimplifications), expected)


class TestPs1AMemberListingIsTheOneOfTheValuesOwnType(TestPs1):

    def test_an_automatic_variable_the_script_stores_another_value_in_holds_that_value(self):
        self._assertKept(cleandoc("""
            $ErrorView = Get-Item .
            Write-Host ($ErrorView | Get-Member)[0].Name
        """))

    def test_a_constraint_to_a_base_type_keeps_the_values_own_type(self):
        self._assertDeobfuscatesTo(cleandoc("""
            [object]$q = 'abc'
            Write-Host ($q | Get-Member)[0].Name
        """), "Write-Host 'Clone'")

    def test_an_environment_name_is_not_the_automatic_variable_of_that_name(self):
        self._assertKept('Write-Host ($env:PID | Get-Member)[0].Name')

    def test_a_constraint_that_converts_the_value_does_not_leave_the_type_of_the_value(self):
        for constraint in ('regex', 'uri', 'xml', 'type'):
            with self.subTest(constraint):
                self._assertKept(cleandoc(F"""
                    [{constraint}]$q = 'a'
                    Write-Host ($q | Get-Member)[0].Name
                """))


class TestPs1AnInvokeOfAMemberIsCalledOnlyWhereTheMemberIsAMethod(TestPs1):

    def test_a_dictionary_key_named_like_a_method_is_not_called(self):
        self._assertKept(cleandoc("""
            $h = @{ToString = 'x'}
            try { Write-Host $h.ToString.Invoke() } catch { Write-Host 'caught' }
        """))
