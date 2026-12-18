from __future__ import annotations

from inspect import cleandoc

from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts.ps1.deobfuscation import Ps1VariableRenaming


class TestPs1VariableRenaming(TestPs1):

    def test_all_obfuscated_variables_are_renamed(self):
        long_a = 'a' * 100
        long_b = 'b' * 100
        source = cleandoc(F"""
            ${long_a} = New-Object Net.WebClient
            ${long_b} = ${long_a}.DownloadData("http://x")
            Write-Host ${long_b}
        """)
        result = self._deobfuscate(source)
        self.assertNotIn(long_a, result)
        self.assertNotIn(long_b, result)
        self.assertIn('$var1', result)
        self.assertIn('$var2', result)

    def test_short_variable_prevents_renaming(self):
        long_a = 'a' * 100
        source = cleandoc(F"""
            ${long_a} = New-Object Net.WebClient
            $short = ${long_a}.DownloadData("http://x")
            Write-Host $short
        """)
        result = self._deobfuscate(source)
        self.assertIn(long_a, result)

    def test_assignment_order_numbering(self):
        long_x = 'x' * 100
        long_y = 'y' * 100
        long_z = 'z' * 100
        source = cleandoc(F"""
            ${long_x} = New-Object Net.WebClient
            ${long_y} = ${long_x}.DownloadData("http://x")
            ${long_z} = ${long_x}.DownloadData("http://y")
            Write-Host ${long_y} ${long_z}
        """)
        result = self._deobfuscate(source)
        lines = [ln.strip() for ln in result.strip().splitlines()]
        self.assertTrue(lines[0].startswith('$var1'))
        self.assertTrue(lines[1].startswith('$var2'))
        self.assertTrue(lines[2].startswith('$var3'))


class TestPs1RenameExtra(TestPs1):

    def test_rename_read_only_variables_are_sorted(self):
        a, b, c = 'a' * 100, 'b' * 100, 'c' * 100
        result = self._apply(cleandoc(F"""
            ${a} = ${c} + ${b}
            Write-Output ${a}
        """), Ps1VariableRenaming)
        self.assertEqual(result, cleandoc("""
            $var1 = $var3 + $var2
            Write-Output $var1
        """))


class TestPs1ARenamedVariableIsRenamedWhereverItIsNamed(TestPs1):

    def test_a_read_qualified_by_its_scope_is_renamed_with_the_variable(self):
        q = 'q' * 85
        self._assertDeobfuscatesTo(cleandoc(F"""
            ${q} = $args.Count
            function f {{ Write-Host $script:{q} }}
            f
        """), cleandoc("""
            $var1 = $args.Count
            function f {
              Write-Host $script:var1
            }
            f
        """))

    def test_a_parameter_is_renamed_where_a_call_names_it(self):
        q = 'q' * 85
        self._assertDeobfuscatesTo(cleandoc(F"""
            function f {{ param(${q}) Write-Host "[${q}]" }}
            f -{q} 5
        """), cleandoc("""
            function f {
              Param($var1)
              Write-Host "[${var1}]"
            }
            f -var1 5
        """))


class TestPs1AVariableNamedWhereTheRenameCannotFollowKeepsItsName(TestPs1):

    def test_a_variable_a_string_names_keeps_its_name(self):
        q = 'q' * 85
        self._assertUnchanged(cleandoc(F"""
            ${q} = $args.Count
            Set-Variable -Name '{q}' -Value 2
            Write-Host ${q}
        """), Ps1VariableRenaming)

    def test_a_parameter_a_call_of_a_computed_command_names_keeps_its_name(self):
        q = 'q' * 85
        self._assertUnchanged(cleandoc(F"""
            function f {{
              Param(${q})
              Write-Host ${q}
            }}
            & $args[0] -{q} 5
        """), Ps1VariableRenaming)

    def test_a_parameter_read_back_by_its_name_keeps_its_name(self):
        q = 'q' * 85
        self._assertUnchanged(cleandoc(F"""
            function f {{
              Param(${q})
              Write-Host $PSBoundParameters.{q}
            }}
            f -{q} 5
        """), Ps1VariableRenaming)
