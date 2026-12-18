from __future__ import annotations

import functools

from inspect import cleandoc

from test import backlog, opportunity, wontfix
from test.lib.scripts import a_program
from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts import set_value
from refinery.lib.scripts.ps1 import data
from refinery.lib.scripts.ps1.deobfuscation import (
    Ps1ForEachPipeline,
    Ps1FunctionEvaluator,
)
from refinery.lib.scripts.ps1.analysis.values import elements_of, fact_of, frozen, Ps1Constant
from refinery.lib.scripts.ps1.deobfuscation.emulator import (
    _Ps1Interpreter,
    evaluate_truthy,
)
from refinery.lib.scripts.ps1.ast import get_command_name
from refinery.lib.scripts.ps1.model import (
    Ps1CommandInvocation,
    Ps1FunctionDefinition,
    Ps1IntegerLiteral,
    Ps1RealLiteral,
    Ps1ScriptBlock,
)
from refinery.lib.scripts.ps1.parser import Ps1Parser
from refinery.lib.scripts.ps1.synth import Ps1Synthesizer
from refinery.units.scripting.dps1 import dps1

INT32 = 'System.Int32'


def _boolean_cell(operator: str, right: str) -> data.OperatorOutcome:
    cell = data.binary_outcome(operator, 'System.Boolean', right)
    if cell is None:
        raise KeyError(F'the grid has no cell for a Boolean {operator} {right}')
    return cell


def _plain(value):
    """
    A value the interpreter holds, as the Python value it carries, for comparing with one written
    out by hand: an array is the list of its elements and a scalar its payload.
    """
    elements = elements_of(value)
    if elements is not None:
        return [_plain(one) for one in elements]
    fixed = frozen(value)
    return fixed.payload if isinstance(fixed, Ps1Constant) else None


class TestPs1FunctionEvaluator(TestPs1):

    def test_a_result_two_slots_share_one_container_of_is_not_spelled_as_two(self):
        source = cleandoc("""
            function f { $x = 1, 2; ($x, $x) }
            $a = f
            $a[0][0] = 9
            Write-Output $a[1][0]
        """)
        self._assertKept(source)

    def test_a_switch_binds_the_pipeline_variable_its_clauses_read(self):
        data = cleandoc("""
            function F { foreach ($_ in 'a') { }; switch ('zz') { default { $_ } } }
            F
        """)
        result = self._deobfuscate(data)
        self.assertEqual(result, "'zz'")

    def test_a_switch_restores_the_pipeline_variable_once_its_scan_ends(self):
        data = cleandoc("""
            function F { foreach ($_ in 'a') { }; switch ('zz') { 'qq' { $_ } }; $_ }
            F
        """)
        result = self._deobfuscate(data)
        self.assertEqual(result, "'a'")

    def test_stride_extraction(self):
        data = cleandoc("""
            Function F ([String]$s){For($i=1; $i -lt $s.Length-1; $i+=2){$r=$r+$s.Substring($i, 1)};$r;}$x = F 'HaEbLcLdOeX'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('abcde', result)
        self.assertNotIn('function', result.lower())

    def test_multiple_call_sites(self):
        data = cleandoc("""
            Function D ([String]$s){For($i=1; $i -lt $s.Length-1; $i+=2){$r=$r+$s.Substring($i, 1)};$r;}$a = D 'XaYbZcX'
            $b = D 'P1Q2R3X'
            Write-Output $a
            Write-Output $b
        """)
        result = self._deobfuscate(data)
        self.assertIn('abc', result)
        self.assertIn('123', result)
        self.assertNotIn('function', result.lower())

    def test_nonconstant_arg_preserved(self):
        data = (
            "Function D ([String]$s){"
            "For($i=1; $i -lt $s.Length-1; $i+=2)"
            "{$r=$r+$s.Substring($i, 1)};$r;}"
            "$y = D $input"
        )
        result = self._deobfuscate(data)
        self.assertIn('$Input', result)
        self.assertIn('function', result.lower())

    def test_while_loop_variant(self):
        data = cleandoc("""
            Function W ([String]$s){$i=0; $r=''; While($i -lt $s.Length){$r=$r+$s.Substring($i, 1); $i+=2};$r;}$x = W 'HEeLlLlOo'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('Hello', result)

    def test_foreach_tochararray(self):
        data = cleandoc("""
            Function Rev ([String]$s){$a = $s.ToCharArray(); $r = '';ForEach($c in $a){$r = $c + $r};$r;}$x = Rev 'olleH'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('Hello', result)

    def test_if_inside_function(self):
        data = (
            "Function C ([String]$s){"
            "$r = '';"
            "For($i=0; $i -lt $s.Length; $i+=1){"
            "If ($i % 2 -eq 0){$r = $r + $s.Substring($i, 1)}"
            "}; $r;}"
            "$x = C 'HxExLxLxO'\nWrite-Output $x"
        )
        result = self._deobfuscate(data)
        self.assertIn('HELLO', result)

    def test_a_call_of_a_function_defined_alone_in_a_guarded_body_is_folded(self):
        source = """
            try {
              function f { 'a' }
            } catch {
              Write-Host 'caught'
            }
            Write-Host (f)
        """
        definition_kept = """
            try {
              function f { 'a' }
            } catch {
              Write-Host 'caught'
            }
            Write-Host 'a'
        """
        self._assertDeobfuscatesToOneOf(source, definition_kept, "Write-Host 'a'")

    def test_function_definition_kept_when_not_all_resolved(self):
        data = cleandoc("""
            Function D ([String]$s){For($i=1; $i -lt $s.Length-1; $i+=2){$r=$r+$s.Substring($i, 1)};$r;}$a = D 'XaYbX'
            $b = D $var
        """)
        result = self._deobfuscate(data)
        self.assertIn('ab', result)
        self.assertIn('function', result.lower())

    def test_return_statement(self):
        data = (
            "Function Dec ([String]$s){"
            "$r = '';"
            "For($i=0; $i -lt $s.Length; $i+=2){"
            "$r = $r + $s.Substring($i, 1)"
            "}; return $r;}"
            "$x = Dec 'HxExLxLxOx'\nWrite-Output $x"
        )
        result = self._deobfuscate(data)
        self.assertIn('HELLO', result)

    def test_do_while_loop(self):
        data = (
            "Function D ([String]$s){"
            "$i = 0; $r = '';"
            "Do{$r = $r + $s.Substring($i, 1); $i += 2}"
            "While($i -lt $s.Length);"
            "$r;}"
            "$x = D 'HxExLxLxOx'\nWrite-Output $x"
        )
        result = self._deobfuscate(data)
        self.assertIn('HELLO', result)

    def test_new_object_byte_array(self):
        data = cleandoc("""
            Function F ([Int]$n){$a = New-Object byte[] $n;$r = '';For($i=0; $i -lt $n; $i+=1){$r = $r + $a[$i]};$r;}$x = F 3
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('000', result)

    def test_convert_tobyte_static(self):
        data = cleandoc("""
            Function F ([String]$s){$r = [convert]::ToByte($s, 16);$r;}$x = F 'FF'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('255', result)

    def test_a_based_convert_wider_than_its_width_refuses_the_call(self):
        data = cleandoc("""
            Function F ([String]$s){$r = [Convert]::ToByte($s, 16);$r;}$x = F '1FF'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('function', result.lower())

    def test_a_based_convert_of_a_signed_base_ten_numeral_out_of_range_refuses_the_call(self):
        data = cleandoc("""
            Function F ([String]$s){$r = [Convert]::ToInt16($s, 10);$r;}$x = F '-40000'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('function', result.lower())

    def test_a_based_convert_of_a_numeral_only_python_reads_refuses_the_call(self):
        data = cleandoc("""
            Function F ([String]$s){$r = [Convert]::ToInt32($s, 10);$r;}$x = F '1_0'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('function', result.lower())

    def test_a_based_convert_folds_the_pattern_of_the_widest_width(self):
        data = cleandoc("""
            Function F ([String]$s){$r = [Convert]::ToInt64($s, 16);$r;}$x = F 'FFFFFFFFFFFFFFFF'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('-1', result)

    def test_a_continue_in_a_switch_clause_runs_the_tail_of_its_loop(self):
        data = cleandoc("""
            Function F {$o = '';Foreach($i in 1, 2){Switch(1){default{continue}};$o = $o + 'x'};$o;}$x = F
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertEqual(result, "Write-Output 'xx'")

    def test_a_label_spelled_with_its_colon_ends_the_switch_it_is_written_in(self):
        data = cleandoc("""
            Function F {$o = '';:outer Foreach($i in 1, 2){Switch(1){default{break :outer}};$o = $o + 'x'};$o;}$x = F
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertEqual(result, "Write-Output 'xx'")

    def test_a_label_spelled_with_its_colon_leaves_the_innermost_loop(self):
        data = (
            "Function F {"
            "$o = '';"
            ":outer Foreach($i in 1, 2){"
            "Switch(1){default{Foreach($j in 1, 2){break :outer};$o = $o + 'y'}};"
            "$o = $o + 'x'};"
            "$o;}"
            "$x = F\n"
            "Write-Output $x"
        )
        result = self._deobfuscate(data)
        self.assertEqual(result, "Write-Output 'yxyx'")

    def test_a_labelled_break_out_of_a_switch_leaves_the_whole_loop(self):
        data = cleandoc("""
            Function F {$o = '';:outer Foreach($i in 1, 2){Switch(1){default{break outer}};$o = $o + 'x'};$o;}$x = F
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertEqual(result, "Write-Output ''")

    def test_a_switch_over_a_collection_refuses_the_call(self):
        data = cleandoc("""
            Function F {$t = '';Switch(1, 2){1{$t = $t + 'a'}2{$t = $t + 'b'}};$t;}$x = F
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('function', result.lower())

    def test_encoding_getstring(self):
        data = cleandoc("""
            Function F {$a = New-Object byte[] 3;$a[0] = 72; $a[1] = 105; $a[2] = 33;[System.Text.Encoding]::ASCII.GetString($a);}$x = F
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('Hi!', result)

    def test_hex_xor_decode_function(self):
        data = a_program("""
            Function F ([String]$s){
            $a = New-Object byte[] ($s.Length / 2)
            For($i=0; $i -lt $s.Length; $i+=2){
            $a[$i/2] = [convert]::ToByte($s.Substring($i, 2), 16)
            $a[$i/2] = ($a[$i/2] -bxor 128)
            }
            [String][System.Text.Encoding]::ASCII.GetString($a)
            }
            $x = F 'C8E5ECECEF'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('Hello', result)
        self.assertNotIn('function', result.lower())

    def test_base64_xor_decode_function(self):
        data = a_program("""
            Function F ([String]$s, [Byte]$k) {
            $a = [System.Convert]::FromBase64String($s)
            For ($i = 0; $i -lt $a.Length; $i++) {
            $a[$i] = $a[$i] -bxor $k
            }
            return [System.Text.Encoding]::ASCII.GetString($a)
            }
            $x = F 'aEVMTE8=' 0x20
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('Hello', result)
        self.assertNotIn('function', result.lower())

    def test_named_parameters(self):
        data = cleandoc("""
            function F { Param([string]$a, [string]$b); $a + $b }
            $x = F -a 'Hel' -b 'lo'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('Hello', result)
        self.assertNotIn('function', result.lower())

    def test_named_parameters_unordered(self):
        data = cleandoc("""
            function G { Param([string]$first, [string]$second); $second + $first }
            $x = G -second 'World' -first 'Hello'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn('WorldHello', result)
        self.assertNotIn('function', result.lower())

    def test_constant_inlining_respects_function_scope(self):
        data = cleandoc("""
            $a = 'INLINED'
            function F { Param([string]$a); $a }
            $x = F -a 'Hello'
            Write-Output $x
        """)
        result = self._deobfuscate(data)
        self.assertIn("Write-Output 'Hello'", result)

    def test_iex_trampoline_function(self):
        data = cleandoc("""
            function Wrapper { Param([string]$code); Invoke-Expression $code > $Null 2> $Null }
            function Builder { Param([string]$a, [string]$b); $r = $a + $b; Wrapper "$r" }
            Builder -a "Write-Host " -b "Hello"
        """)
        self.assertEqual(self._deobfuscate(data), 'Write-Host Hello')

    def test_iex_of_a_variable_the_caller_holds_yields_its_text_and_runs_nothing(self):
        source = cleandoc("""
            function W { Invoke-Expression '$r' }
            function B { $r = 'Write-Host Hello'; W }
            B
        """)
        self._assertDeobfuscatesToOneOf(source, source, "'Write-Host Hello'")

    def test_iex_of_a_local_variable_is_not_moved_out_of_its_function(self):
        source = """
            function B { $r = 'x'; Invoke-Expression '$r' }
            Write-Host (B)
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host 'x'", 'Write-Host x')

    def test_iex_of_a_local_variable_read_by_name_is_not_moved_out_of_its_function(self):
        source = """
            function B { $r = 'x'; Invoke-Expression '(Get-Variable r).Value' }
            $r = 'caller'
            Write-Host (B)
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host 'x'")

    def test_iex_calling_a_function_that_reads_a_local_is_not_moved_out_of_its_function(self):
        source = """
            function show { Write-Host $r }
            function W { $r = 'inner'; Invoke-Expression 'show' }
            $r = 'outer'
            W
        """
        self._assertDeobfuscatesToOneOf(source, source, """
            function show { Write-Host $r }
            function W { $r = 'inner'; show }
            $r = 'outer'
            W
        """)

    def test_iex_joining_an_array_is_not_moved_away_from_the_separator_its_function_sets(self):
        source = """
            function B { $OFS = '-'; Invoke-Expression 'Write-Host ([string](1, 2))' }
            B
        """
        self._assertDeobfuscatesToOneOf(source, source, """
            function B { $OFS = '-'; Write-Host ([string](1, 2)) }
            B
        """, "Write-Host '1-2'")

    def test_iex_trampoline_that_returns_what_the_iex_writes(self):
        self._assertDeobfuscatesTo("""
            function W { Param([string]$c); return Invoke-Expression $c }
            W 'Write-Host hi'
        """, 'Write-Host hi')

    def test_iex_trampoline_that_discards_a_value_first(self):
        self._assertDeobfuscatesTo("""
            function W { Param([string]$c); $null = $c.Length; Invoke-Expression $c }
            W 'Write-Host hi'
        """, 'Write-Host hi')

    @backlog
    def test_iex_trampoline_that_discards_the_output_keeps_discarding_it(self):
        source = """
            function W { Param([string]$c); Invoke-Expression $c > $Null }
            W 'Write-Output 1'
        """
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Output 1 > $Null', '$Null = Write-Output 1', '')

    def test_iex_whose_result_its_function_goes_on_to_use_is_not_the_value_of_the_call(self):
        source = """
            function f { $r = Invoke-Expression '1 + 1'; $r * 2 }
            Write-Host (f)
        """
        self._assertDeobfuscatesToOneOf(source, source, 'Write-Host 4')

    def test_iex_trampoline_whose_payload_assigns_keeps_the_payload_in_a_scope_of_its_own(self):
        result = self._deobfuscate(cleandoc("""
            function W { Param([string]$c); Invoke-Expression $c }
            $u = 'caller'
            W '$u = "http://x/y"; Write-Host $u'
            Write-Host $u
        """))
        self.assertIn('http://x/y', result)
        self.assertNotIn("W '", result)
        self.assertIn("Write-Host 'caller'", result)

    def test_a_dot_sourced_call_writes_the_scope_of_its_caller(self):
        source = """
            function C { $q = 'x' }
            function B { . C; "[$q]" }
            Write-Host (B)
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host '[x]'")

    def test_a_dot_sourced_call_keeps_what_the_function_writes(self):
        source = """
            function f { $q = 'x'; 'r' }
            . f
            Write-Host "[$q]"
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host '[x]'")

    def test_a_dot_sourced_trampoline_keeps_the_parameter_it_binds(self):
        source = """
            function W { Param([string]$c); Invoke-Expression $c }
            . W 'Write-Host hi'
            Write-Host "[$c]"
        """
        self._assertDeobfuscatesToOneOf(source, source, """
            Write-Host hi
            Write-Host '[Write-Host hi]'
        """)

    def test_iex_reading_a_local_through_a_session_state_it_keeps_is_not_moved_out(self):
        source = """
            function B { Param($c); $r = 'x'; Invoke-Expression $c }
            $r = 'caller'
            B '$v = $ExecutionContext.SessionState.PSVariable; Write-Host $v.GetValue(''r'')'
        """
        self._assertDeobfuscatesToOneOf(source, source)

    @wontfix('a working script does not call a function from outside the block that defines it')
    def test_a_function_defined_in_a_block_is_not_known_outside_it(self):
        source = """
            & { function g { 'in' } }
            Write-Host (g)
        """
        self._assertDeobfuscatesToOneOf(source, source)

    def test_decoy_function_producing_garbage_is_pruned(self):
        data = cleandoc("""
            function IexWrap { Param([string]$c); Invoke-Expression $c }
            function Decoy { Param([string]$a); IexWrap ($a + '!!!###@@@') }
            function Real { Param([string]$a, [string]$b); IexWrap ($a + $b) }
            Decoy -a '!!!###@@@'
            Real -a 'Write-Host ' -b 'OK'
        """)
        result = self._deobfuscate(data)
        self.assertNotIn('function Decoy', result)
        self.assertNotIn('Decoy', result.split('Write-Host')[0])
        self.assertIn('Write-Host', result)
        self.assertIn('OK', result)

    def test_helper_only_called_from_function_bodies_is_pruned(self):
        data = cleandoc("""
            function Helper { Param([string]$x); Invoke-Expression $x }
            function Caller { Param([string]$s); Helper $s }
            Caller -s 'Write-Host Done'
        """)
        result = self._deobfuscate(data)
        self.assertNotIn('function Helper', result)
        self.assertNotIn('function Caller', result)
        self.assertIn('Write-Host', result)
        self.assertIn('Done', result)


class TestPs1ForEachPipeline(TestPs1):

    def test_foreach_pipeline_char_convert(self):
        data = "'72z101z108z108z111'.Split('z') | %{ ([Char]([Convert]::ToInt16(($_.ToString()), 10))) }"
        result = self._deobfuscate(data)
        self.assertEqual(result, '[char]72, [char]101, [char]108, [char]108, [char]111')

    def test_foreach_pipeline_negative_integers(self):
        data = "((-83,-71,-65,-75,-107,-70,-75,-64,-110,-83,-75,-72,-79,-80) | %{ [char]($_ + 180) }) -join ''"
        result = self._deobfuscate(data)
        self.assertEqual(result, "'amsiInitFailed'")

    def test_foreach_pipeline_mixed_sign_integers(self):
        data = "(-4, 1, -17) | %{ [char]($_ + 104) }"
        result = self._deobfuscate(data)
        self.assertEqual(result, '[char]100, [char]105, [char]87')

    def test_foreach_pipeline_expandable_string_hex_decode(self):
        data = "'46 75 6E' -split ' ' | %{[char][byte]\"0x$_\"}"
        result = self._deobfuscate(data)
        self.assertEqual(result, '[char]70, [char]117, [char]110')

    def test_foreach_pipeline_expandable_string_with_subexpr(self):
        data = "@('A','B','C') | %{\"item: $( $_ )\"}"
        result = self._deobfuscate(data)
        self.assertIn('item: A', result)

    def test_foreach_pipeline_split_join_chain(self):
        data = cleandoc("""
            $s = '48 65 6C 6C 6F'
            $r = $s -split ' ' | ForEach-Object {[char][byte]"0x$_"}
            $r -join ''
        """)
        result = self._deobfuscate_iterative(data)
        self.assertIn('Hello', result)

    def test_foreach_pipeline_replace_operator(self):
        data = "@('Hello','World') | %{$_ -replace 'o','0'}"
        result = self._deobfuscate(data)
        self.assertIn('Hell0', result)
        self.assertIn('W0rld', result)

    def test_foreach_pipeline_array_expression(self):
        data = "@(65,66,67) | %{[char]$_}"
        result = self._deobfuscate(data)
        self.assertEqual(result, '[char]65, [char]66, [char]67')

    def test_foreach_pipeline_switch_binds_the_pipeline_variable(self):
        data = "@('x','y') | %{ switch ('zz') { default { $_ } } }"
        result = self._deobfuscate(data)
        self.assertEqual(result, "'zz', 'zz'")


class TestPs1EmulatorExtra(TestPs1):

    def test_a_string_cast_over_an_identity_xor_pipeline_joins_on_the_default_ofs(self):
        result = self._deobfuscate(
            "[String]([Char[]] (72,101,108,108,111) | "
            "ForEach-Object { [Char]($_ -BXor 0) })")
        self.assertEqual(result, "'H e l l o'")

    def test_a_string_cast_over_an_xor_pipeline_joins_on_the_default_ofs(self):
        result = self._deobfuscate("[String]([Char[]] (127,78,88,95) | % { [Char]($_ -BXor 0x2B) })")
        self.assertEqual(result, "'T e s t'")

    def test_function_multiple_outputs_form_array(self):
        result = self._apply("function f { 'a'; 'b' }; $x = f", Ps1FunctionEvaluator)
        self.assertEqual(result, "$x = 'a', 'b'")

    def test_an_array_expression_counts_the_null_a_statement_handed_it(self):
        result = self._apply(
            'function f { $b = [byte[]]@($null); $b.Count }; $x = f', Ps1FunctionEvaluator)
        self.assertEqual(result, '$x = 1')

    def test_the_null_an_array_expression_collects_converts_to_the_null_character(self):
        result = self._apply(
            'function f { $c = [char[]]@($null); $c.Count }; $x = f', Ps1FunctionEvaluator)
        self.assertEqual(result, '$x = 1')

    def test_a_null_a_function_body_writes_is_an_element_of_the_value_its_call_folds_to(self):
        source = cleandoc("""
            function f {
              $null
              1
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = $Null, 1')

    def test_function_trailing_assignment_emits_nothing(self):
        result = self._apply("function g { $r = 'hidden' }; $y = g", Ps1FunctionEvaluator)
        self.assertEqual(result, cleandoc("""
            function g {
              $r = 'hidden'
            }
            $y = g
        """))

    def test_emulated_shift_uses_int32_semantics(self):
        result = self._apply(
            cleandoc("""
                function f ($n) { $n -shl 32 }
                $x = f 1
            """), Ps1FunctionEvaluator)
        self.assertIn('$x = 1', result)
        self.assertNotIn('4294967296', result)

    def test_foreach_pipeline_yields_array_not_joined_string(self):
        result = self._apply("('foo','bar' | %{ $_ })[1]", Ps1ForEachPipeline)
        self.assertEqual(result, "('foo', 'bar')[1]")

    def test_nested_function_reads_enclosing_scope(self):
        result = self._apply(
            "function A { $g = 'X'; B } function B { C } function C { return $g }; $o = A",
            Ps1FunctionEvaluator)
        self.assertIn("$o = 'X'", result)

    def test_compound_assignment_does_not_read_enclosing_scope(self):
        # On 5.1, `$acc += 'C'` reads only the local scope, so it starts from `$null` and not from
        # the caller's `'AB'`.
        result = self._apply(
            "function A { $acc = 'AB'; B } function B { $acc += 'C'; return $acc }; $o = A",
            Ps1FunctionEvaluator)
        self.assertEqual(result, "$o = 'C'")

    def test_psitem_is_pipeline_item(self):
        result = self._apply('(97,98,99) | % { [char]$PSItem }', Ps1ForEachPipeline)
        self.assertEqual(result, '[char]97, [char]98, [char]99')

    def test_foreach_over_string_is_scalar(self):
        result = self._apply(
            "function f($s){ $n = 0; foreach($c in $s){ $n = $n + 1 }; return $n }; $r = f 'abc'",
            Ps1FunctionEvaluator)
        self.assertEqual(result, '$r = 1')

    def test_iex_in_foreach_pipeline_does_not_crash(self):
        result = self._deobfuscate("('calc','notepad') | % { iex $_ }")
        self.assertEqual(result, cleandoc("""
            ('calc', 'notepad') | ForEach-Object {
              Invoke-Expression $_
            }
        """))

    def test_recursive_function_does_not_crash(self):
        result = self._deobfuscate("function f($x){ f $x }; f 1")
        self.assertEqual(result, cleandoc("""
            function f {
              Param($x)
              f $x
            }
            f 1
        """))

    def test_a_loop_exit_with_no_loop_around_it_is_refused_rather_than_raised(self):
        for exit_name in ('break', 'continue'):
            with self.subTest(exit_name):
                source = cleandoc(F"""
                    function f {{
                      1
                      {exit_name}
                      2
                    }}
                    $x = f
                """)
                self.assertEqual(self._apply(source, Ps1FunctionEvaluator), source)

    def test_a_loop_exit_inside_a_nested_subexpression_still_exits_the_loop_it_sits_in(self):
        source = cleandoc("""
            function f {
              for($i = 0; $i -lt 5; $i++) {
                if($i -eq 1) {
                  $(break)
                }
                'x'
              }
              'y'
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), "$x = 'x', 'y'")

    def test_a_loop_exit_in_an_unfolded_condition_is_refused_rather_than_raised(self):
        parsed = Ps1Parser('$(if(1){break})').parse()
        condition = parsed.body[0].expression
        self.assertIsNone(evaluate_truthy(condition, {}))

    def test_a_redirected_call_is_not_folded_into_its_value(self):
        for redirection in (r'> C:\log.txt', r'>> C:\log.txt', '1>&2', '2>&1', r'*> C:\log.txt'):
            with self.subTest(redirection):
                source = cleandoc(F"""
                    function f {{ 'FOLDED' }}
                    $x = f {redirection}
                """)
                self.assertEqual(self._apply(source, Ps1FunctionEvaluator), cleandoc(F"""
                    function f {{
                      'FOLDED'
                    }}
                    $x = f {redirection}
                """))

    def test_a_body_that_opens_a_file_is_not_folded_into_the_value_it_returns(self):
        source = cleandoc("""
            function F {
              $a = New-Object byte[] 4 > C:\\o.txt
              'V'
            }
            $x = F
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), source)

    def test_a_body_discarding_to_null_is_still_folded(self):
        source = cleandoc("""
            function F {
              $a = New-Object byte[] 4 > $Null
              'V'
            }
            $x = F
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), "$x = 'V'")

    def test_a_call_to_a_function_that_emitted_nothing_goes_with_its_definition(self):
        source = cleandoc("""
            function Silent {
              Invoke-Expression ' '
            }
            Silent
            Write-Host 'after'
        """)
        self.assertEqual(self._deobfuscate(source), "Write-Host 'after'")

    def test_an_exported_definition_is_not_removed_after_its_calls_are_folded(self):
        for export in (
            'Export-ModuleMember -Function f',
            "& 'Microsoft.PowerShell.Core\\Export-ModuleMember' -Function f",
        ):
            with self.subTest(export):
                result = self._apply(
                    cleandoc(F"""
                        {export}
                        function f {{ 'FOLDED' }}
                        $x = f
                    """), Ps1FunctionEvaluator)
                self.assertIn('function f', result)
                self.assertIn('FOLDED', result)

    def test_a_definition_no_export_names_is_still_removed_after_folding(self):
        self.assertEqual(
            self._apply(cleandoc("""
                function f { 'FOLDED' }
                $x = f
            """), Ps1FunctionEvaluator),
            "$x = 'FOLDED'",
        )


class TestPs1ACallBelowCodeNobodyCanReadIsFoldedOnlyWhereThatCodeIsTrusted(TestPs1):

    _OPENERS = ('Invoke-Expression $code', '& $dispatch')

    @backlog
    def test_a_call_below_an_unreadable_payload_leaves_the_script_as_written(self):
        for opener in self._OPENERS:
            with self.subTest(opener):
                self._assertKept(F"""
                    {opener}
                    function f {{ 'FOLDED' }}
                    Write-Host (f)
                """)

    def test_a_call_below_a_trusted_payload_is_folded_and_its_definition_removed(self):
        for opener in self._OPENERS:
            with self.subTest(opener):
                self._assertDeobfuscatesTo(
                    F"""
                        {opener}
                        function f {{ 'FOLDED' }}
                        Write-Host (f)
                    """,
                    F"""
                        {opener}
                        Write-Host 'FOLDED'
                    """,
                    trust_eval=True,
                )


class TestPs1AnArgumentIsFoldedOnlyWhereItsTypeSurvivesTheInterpreter(TestPs1):

    def _identity_call(self, argument: str) -> str:
        return cleandoc(F"""
            function f {{
              Param($n)
              $n
            }}
            $x = f {argument}
        """)

    def test_a_numeral_written_wider_than_its_magnitude_is_not_bound_as_a_narrower_one(self):
        source = self._identity_call('1L')
        self.assertIn(self._apply(source, Ps1FunctionEvaluator), (source, '$x = 1L'))
        self.assertEqual(self._apply(self._identity_call('1'), Ps1FunctionEvaluator), '$x = 1')

    def test_a_numeral_written_at_the_width_its_magnitude_takes_is_bound(self):
        self.assertEqual(
            self._apply(self._identity_call('2147483648L'), Ps1FunctionEvaluator),
            '$x = 2147483648L',
        )

    def test_a_width_cast_is_not_bound_as_the_numeral_written_inside_it(self):
        for argument, folded in [
            ('([byte]5)', '$x = [byte]5'),
            ('([uint32]7)', '$x = [uint32]7'),
        ]:
            with self.subTest(argument):
                source = self._identity_call(argument)
                self.assertIn(self._apply(source, Ps1FunctionEvaluator), (source, folded))
        self.assertEqual(self._apply(self._identity_call('(5)'), Ps1FunctionEvaluator), '$x = 5')

    def test_a_char_is_not_bound_as_the_string_that_carries_the_same_character(self):
        source = self._identity_call('([char]65)')
        self.assertIn(self._apply(source, Ps1FunctionEvaluator), (source, '$x = [char]65'))
        self.assertEqual(self._apply(self._identity_call("'A'"), Ps1FunctionEvaluator), "$x = 'A'")

    def test_a_boolean_is_bound_and_handed_back_as_the_boolean_it_is(self):
        self.assertEqual(
            self._apply(self._identity_call('$true'), Ps1FunctionEvaluator), '$x = $True')
        self.assertEqual(self._apply('$true | % { $_ }', Ps1ForEachPipeline), '$True')

    def test_a_pipeline_source_keeps_the_type_a_parameter_keeps(self):
        for source, folded in [
            (
                cleandoc("""
                    [byte]5 | % {
                      $_
                    }
                """),
                '[byte]5',
            ),
            (
                cleandoc("""
                    ([char]65) | % {
                      $_
                    }
                """),
                '[char]65',
            ),
        ]:
            with self.subTest(source):
                self.assertIn(self._apply(source, Ps1ForEachPipeline), (source, folded))
        self.assertEqual(self._apply('5 | % { $_ }', Ps1ForEachPipeline), '5')


class TestPs1AHexadecimalArgumentDenotesThePatternItFills(TestPs1):

    def _call(self, argument: str, body: str = '$n') -> str:
        return cleandoc(F"""
            function f ($n) {{ {body} }}
            $x = f {argument}
        """)

    def test_a_pattern_that_fills_an_int32_binds_the_negative_it_denotes(self):
        self.assertEqual(self._apply(self._call('0xFFFFFFFF'), Ps1FunctionEvaluator), '$x = -1')
        self.assertEqual(
            self._apply(self._call('0xFFFFFFFF', '$n + 1'), Ps1FunctionEvaluator), '$x = 0')

    def test_a_pattern_narrower_than_the_width_it_fills_binds_its_magnitude(self):
        self.assertEqual(self._apply(self._call('0xFF'), Ps1FunctionEvaluator), '$x = 255')
        self.assertEqual(
            self._apply(self._call('0x7FFFFFFF', '$n + 1'), Ps1FunctionEvaluator),
            '$x = 2147483648.0',
        )

    def test_the_long_suffix_binds_the_digits_read_as_a_number(self):
        self.assertEqual(
            self._apply(self._call('0xFFFFFFFFL'), Ps1FunctionEvaluator), '$x = 4294967295L')

    def test_a_pipeline_reads_a_pattern_the_same_way_a_parameter_does(self):
        self.assertEqual(self._apply('0xFFFFFFFF | % { $_ + 1 }', Ps1ForEachPipeline), '0')


class TestPs1AProducedValueIsWrittenAsTheExpressionThatSpellsIt(TestPs1):

    def _folded(self, body: str, arguments: str) -> str:
        return self._apply(cleandoc(F"""
            function f ($a, $b) {{ {body} }}
            $x = f {arguments}
        """), Ps1FunctionEvaluator)

    def test_a_body_that_compares_folds_to_the_boolean_it_produced(self):
        self.assertEqual(self._folded('$a -eq $b', '1 1'), '$x = $True')
        self.assertEqual(self._folded('$a -eq $b', '1 2'), '$x = $False')

    def test_a_body_that_divides_folds_to_the_fraction_it_produced(self):
        self.assertEqual(self._folded('$a / $b', '3 2'), '$x = 1.5')
        self.assertEqual(self._folded('$a / $b', '4 2'), '$x = 2')

    def test_a_block_writes_each_item_under_the_type_it_produced(self):
        self.assertEqual(
            self._apply('(1, 2) | % { $_ -eq 1 }', Ps1ForEachPipeline), '$True, $False')
        self.assertEqual(self._apply('(3, 2) | % { $_ / 2 }', Ps1ForEachPipeline), '1.5, 1')


class TestPs1AnEmissionThatDidNotHappenIsNotFoldedIntoOne(TestPs1):

    def test_a_body_that_emits_nothing_leaves_its_call_alone(self):
        self._assertUnchanged(cleandoc("""
            function f {}
            $x = f
        """), Ps1FunctionEvaluator)
        self.assertEqual(self._apply(cleandoc("""
            function f { 'v' }
            $x = f
        """), Ps1FunctionEvaluator), "$x = 'v'")

    def test_a_block_that_emits_nothing_for_every_item_leaves_its_pipeline_alone(self):
        self._assertUnchanged('(1, 2) | % {}', Ps1ForEachPipeline)

    def test_an_item_that_emitted_nothing_contributes_nothing_to_the_stream(self):
        self.assertEqual(
            self._apply('@(1, 2) | % { if ($_ -eq 1) { $_ } }', Ps1ForEachPipeline), '1')


class TestPs1APipelineOverAScalarRunsItsBlockOverThatOneItem(TestPs1):

    def test_a_number_is_one_item(self):
        self.assertEqual(self._apply('5 | % { $_ + 1 }', Ps1ForEachPipeline), '6')

    def test_a_string_is_one_item_and_not_a_run_of_its_characters(self):
        self.assertEqual(self._apply("'abc' | % { $_.Length }", Ps1ForEachPipeline), '3')
        self.assertEqual(self._apply("'abc' | % { $_ }", Ps1ForEachPipeline), "'abc'")

    def test_the_one_item_still_contributes_everything_its_block_emits(self):
        self.assertEqual(self._apply('5 | % { $_, $_ }', Ps1ForEachPipeline), '5, 5')

    def test_an_array_source_runs_the_block_over_each_of_its_items(self):
        self.assertEqual(self._apply('@(5, 6) | % { $_ + 1 }', Ps1ForEachPipeline), '6, 7')

    @opportunity
    def test_a_block_that_runs_a_command_over_one_item_becomes_the_block(self):
        self._assertDeobfuscatesTo("'a' | ForEach-Object { Write-Host 'b' }", "Write-Host 'b'")


class TestPs1AnArrayABlockHandsOutWholeIsNotTheValuesInsideIt(TestPs1):

    def test_a_block_handing_out_an_array_per_item_is_not_one_handing_out_two_values(self):
        self.assertEqual(self._apply('@(1, 2) | % { $_, $_ }', Ps1ForEachPipeline), '1, 1, 2, 2')
        self.assertEqual(
            self._apply('@(1, 2) | % { ,($_, $_) }', Ps1ForEachPipeline), '(1, 1), (2, 2)')

    def test_a_source_of_one_item_whose_block_hands_out_one_value_folds_to_that_value(self):
        self.assertEqual(self._apply("@('a') | % { $_ }", Ps1ForEachPipeline), "'a'")


class TestPs1AReturnWritesTheStreamTheExpressionAloneWrites(TestPs1):

    def _both(self, body: str) -> tuple[str, str]:
        return (
            self._apply(F'@(1, 2) | % {{ {body} }}', Ps1ForEachPipeline),
            self._apply(F'@(1, 2) | % {{ return {body} }}', Ps1ForEachPipeline),
        )

    def _both_values(self, body: str) -> tuple[str, str]:
        return (
            self._apply(cleandoc(F"""
                function f {{ {body} }}
                $x = f
            """), Ps1FunctionEvaluator),
            self._apply(cleandoc(F"""
                function f {{ return {body} }}
                $x = f
            """), Ps1FunctionEvaluator),
        )

    def test_an_array_handed_out_is_one_object_whichever_spelling_writes_it(self):
        self.assertEqual(self._both(',($_, $_)'), ('(1, 1), (2, 2)', '(1, 1), (2, 2)'))

    def test_values_handed_out_stay_as_many_as_they_were_whichever_spelling_writes_them(self):
        self.assertEqual(self._both('$_, $_'), ('1, 1, 2, 2', '1, 1, 2, 2'))
        self.assertEqual(self._both('$_'), ('1, 2', '1, 2'))

    def test_a_return_from_a_nested_block_hands_out_what_that_block_wrote(self):
        self.assertEqual(
            self._apply('@(1, 2) | % { if ($_ -eq 1) { return $_ } }', Ps1ForEachPipeline), '1')

    def test_a_bare_return_hands_out_nothing_and_leaves_the_pipeline_alone(self):
        self._assertUnchanged(cleandoc("""
            @(1, 2) | % {
              return
            }
        """), Ps1ForEachPipeline)

    def test_a_call_folds_to_the_same_value_whichever_spelling_produced_it(self):
        self.assertEqual(self._both_values('5'), ('$x = 5', '$x = 5'))
        self.assertEqual(self._both_values("'a', 'b'"), ("$x = 'a', 'b'", "$x = 'a', 'b'"))


class TestPs1TheStreamABlockWritesIsAskedForBesideTheValueItCollapsesTo(TestPs1):

    @staticmethod
    def _block(body: str) -> Ps1ScriptBlock:
        block, = (
            node
            for node in Ps1Parser(F'& {{ {body} }}').parse().walk()
            if isinstance(node, Ps1ScriptBlock)
        )
        return block

    def _emit(self, body: str) -> list:
        return [_plain(one) for one in _Ps1Interpreter().emit(self._block(body), {'_': fact_of(1)})]

    def _emitted(self, body: str) -> tuple[list, list]:
        return self._emit(body), self._emit(F'return {body}')

    def _execute(self, body: str):
        return _plain(_Ps1Interpreter().execute(self._block(body), {'_': fact_of(1)}))

    def test_an_array_handed_out_whole_is_one_entry_where_its_values_are_two(self):
        self.assertEqual(self._emit(',($_, $_)'), [[1, 1]])
        self.assertEqual(self._emit('$_, $_'), [1, 1])

    def test_the_value_both_blocks_produce_is_the_one_the_collapse_cannot_tell_apart(self):
        self.assertEqual(self._execute(',($_, $_)'), [1, 1])
        self.assertEqual(self._execute('$_, $_'), [1, 1])

    def test_one_object_handed_out_is_one_entry_and_that_object_is_the_value(self):
        self.assertEqual(self._emit('$_'), [1])
        self.assertEqual(self._execute('$_'), 1)

    def test_a_block_handing_out_nothing_has_an_empty_stream_and_no_value(self):
        self.assertEqual(self._emit('$x = 5'), [])
        self.assertIsNone(self._execute('$x = 5'))

    def test_a_return_writes_the_stream_the_expression_alone_writes(self):
        self.assertEqual(self._emitted(',($_, $_)'), ([[1, 1]], [[1, 1]]))
        self.assertEqual(self._emitted('$_, $_'), ([1, 1], [1, 1]))
        self.assertEqual(self._emitted('$_'), ([1], [1]))

    def test_a_return_keeps_what_the_block_wrote_before_it(self):
        self.assertEqual(self._emit("'a'; return $_"), ['a', 1])
        self.assertEqual(self._emit("'a'; return ,($_, $_)"), ['a', [1, 1]])


class TestPs1EmulatorRedirections(TestPs1):

    def test_a_redirected_foreach_pipeline_is_not_folded_into_its_value(self):
        self._assertUnchanged(
            cleandoc("""
                @('a', 'b') | ForEach-Object {
                  $_
                } > C:\\o.txt
            """), Ps1ForEachPipeline)

    def test_a_merge_on_a_foreach_pipeline_is_refused_too(self):
        self._assertUnchanged(
            cleandoc("""
                @('a', 'b') | ForEach-Object {
                  $_
                } 2>&1
            """), Ps1ForEachPipeline)

    def test_an_unredirected_foreach_pipeline_is_still_folded(self):
        self.assertEqual(
            self._apply("@('a', 'b') | ForEach-Object { $_ }", Ps1ForEachPipeline), "'a', 'b'")

    def test_a_definition_a_redirected_call_still_names_is_kept(self):
        result = self._apply(
            cleandoc("""
                function F { 'V' }
                $x = F
                F > C:\\o.txt
            """), Ps1FunctionEvaluator)
        self.assertIn('function F', result)
        self.assertIn("$x = 'V'", result)

    def test_a_redirecting_call_to_a_function_that_emitted_nothing_is_kept(self):
        for redirection in (r'> C:\o.txt', r'>> C:\o.txt', '2>&1', '1>&2', r'*> C:\o.txt'):
            with self.subTest(redirection):
                self._assertUnchanged(cleandoc(F"""
                    function Silent {{
                      Invoke-Expression ''
                    }}
                    Silent {redirection}
                    Write-Host 'after'
                """), Ps1FunctionEvaluator)

    def test_a_value_a_discard_took_away_is_not_read_back(self):
        source = cleandoc("""
            function F {
              $a = New-Object byte[] 4 > $Null
              $a.Length
            }
            $x = F
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), source)

    def test_a_body_whose_expression_opens_a_file_is_not_folded_into_its_value(self):
        source = cleandoc("""
            function G {
              Param([int]$n)
              $v = ($n + 1) > C:\\o.txt
              'V'
            }
            $x = G 5
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), source)

    def test_a_discard_behind_an_expression_stores_the_zero_a_byte_slot_makes_of_null(self):
        source = cleandoc("""
            function F {
              $a = New-Object byte[] 2
              $a[0] = 65
              $a[1] = 66
              $a[1] = ($a[1] -bxor 1) > $Null
              [String][System.Text.Encoding]::ASCII.GetString($a)
            }
            $x = F
        """)
        self.assertIn(self._apply(source, Ps1FunctionEvaluator), (source, '$x = "A`0"'))

    def test_a_merge_on_the_value_an_assignment_takes_leaves_the_value_in_it(self):
        self.assertEqual(
            self._apply(cleandoc("""
                function G {
                  $v = (5 + 1) 2>&1
                  "v=$v"
                }
                $x = G
            """), Ps1FunctionEvaluator),
            "$x = 'v=6'",
        )


class TestPs1APipelineSourceIsWhatTheCastAroundItMakesOfIt(TestPs1):

    def test_a_cast_that_decides_how_many_items_there_are_is_not_read_past(self):
        source = cleandoc("""
            [char[]]'ab' | % {
              $_
            }
        """)
        self.assertIn(self._apply(source, Ps1ForEachPipeline), (source, '[char]97, [char]98'))

    def test_a_cast_that_decides_what_the_items_are_worth_is_not_read_past(self):
        for source, folded in [
            (
                cleandoc("""
                    [int[]]('1', '2') | % {
                      $_ + 1
                    }
                """),
                '2, 3',
            ),
            (
                cleandoc("""
                    [string[]](1, 2) | % {
                      $_ + 1
                    }
                """),
                "'11', '21'",
            ),
        ]:
            with self.subTest(source):
                self.assertIn(self._apply(source, Ps1ForEachPipeline), (source, folded))

    def test_a_cast_the_numbers_written_inside_it_already_answer_is_still_folded(self):
        self.assertEqual(
            self._apply('[Char[]](72, 73) | % { [char]($_ -bxor 0) }', Ps1ForEachPipeline),
            '[char]72, [char]73',
        )


class TestPs1AnArrayCastAnElementDoesNotFitIsAThrowAndNotARename(TestPs1):

    def test_a_pipeline_over_a_cast_no_element_of_which_fits_is_left_alone(self):
        for source in [
            cleandoc("""
                [byte[]](300, 1) | % {
                  $_
                }
            """),
            cleandoc("""
                [byte[]](-1, 1) | % {
                  $_
                }
            """),
            cleandoc("""
                [char[]](-1) | % {
                  $_
                }
            """),
            cleandoc("""
                [int[]](2147483648) | % {
                  $_
                }
            """),
        ]:
            with self.subTest(source):
                self._assertUnchanged(source, Ps1ForEachPipeline)

    def test_a_pipeline_over_a_cast_every_element_fits_hands_on_the_element_type(self):
        for source, folded in [
            ('[byte[]](5, 6) | % { $_ }', '[byte]5, [byte]6'),
            ('[byte[]](255, 1) | % { $_ }', '[byte]255, [byte]1'),
        ]:
            with self.subTest(source):
                self.assertIn(
                    self._apply(source, Ps1ForEachPipeline), (self._apply(source), folded)
                )


class TestPs1AnArrayCastToATypeThatDoesNotResolveRunsNoBlock(TestPs1):

    def test_a_pipeline_over_a_cast_5_1_has_no_type_for_is_left_alone(self):
        for spelling in ['short', 'ushort', 'uint', 'ulong']:
            with self.subTest(spelling):
                self._assertUnchanged(cleandoc(F"""
                    [{spelling}[]](1, 2) | % {{
                      $_ + 1
                    }}
                """), Ps1ForEachPipeline)

    def test_a_pipeline_over_a_width_5_1_resolves_is_still_folded(self):
        for spelling in [
            'byte',
            'sbyte',
            'int',
            'int16',
            'int32',
            'uint16',
        ]:
            with self.subTest(spelling):
                self.assertEqual(
                    self._apply(F'[{spelling}[]](1, 2) | % {{ $_ + 1 }}', Ps1ForEachPipeline),
                    '2, 3',
                )

    def test_a_sum_over_a_64_bit_element_is_an_int64(self):
        for spelling in ['int64', 'long']:
            with self.subTest(spelling):
                self.assertEqual(
                    self._apply(F'[{spelling}[]](1, 2) | % {{ $_ + 1 }}', Ps1ForEachPipeline),
                    '2L, 3L',
                )

    def test_a_sum_over_an_unsigned_32_or_64_bit_element_keeps_the_element_type(self):
        for spelling in ['uint32', 'uint64']:
            with self.subTest(spelling):
                source = F'[{spelling}[]](1, 2) | % {{ $_ + 1 }}'
                self.assertIn(
                    self._apply(source, Ps1ForEachPipeline),
                    (self._apply(source), F'[{spelling}]2, [{spelling}]3'),
                )

    def test_a_sum_over_a_char_element_appends_the_number_as_text(self):
        source = '[char[]](1, 2) | % { $_ + 1 }'
        self.assertIn(
            self._apply(source, Ps1ForEachPipeline), (self._apply(source), "'\x011', '\x021'")
        )


class TestPs1ANullWrittenAmongThePipelineSourceIsOneOfItsItems(TestPs1):

    def test_a_null_between_two_numbers_is_not_dropped_from_the_source(self):
        source = '1, $null, 2 | % { $_ }'
        self.assertIn(
            self._apply(source, Ps1ForEachPipeline),
            (self._apply(source), '1, $Null, 2'),
        )

    def test_a_source_of_numbers_alone_is_still_folded(self):
        self.assertEqual(self._apply('1, 2 | % { $_ }', Ps1ForEachPipeline), '1, 2')


class TestPs1WhichSideOfWhichOperatorABooleanMayStandOn(TestPs1):

    def _call(self, expression: str, argument: str) -> str:
        return cleandoc(F"""
            function f {{
              Param($n)
              {expression}
            }}
            $x = f {argument}
        """)

    def test_the_operators_a_boolean_left_operand_has_no_method_for_leave_their_call_alone(self):
        for operator in ['*', '-shl', '-shr']:
            for argument in ['$true', '$false']:
                with self.subTest(F'{argument} {operator} 2'):
                    self._assertUnchanged(
                        self._call(F'$n {operator} 2', argument), Ps1FunctionEvaluator)

    def test_the_operators_a_boolean_left_operand_has_a_method_for_fold_to_their_number(self):
        for operator, from_true, from_false in [
            ('+', '3', '2'),
            ('-', '-1', '-2'),
            ('/', '0.5', '0'),
            ('%', '1', '0'),
            ('-band', '0', '0'),
            ('-bor', '3', '2'),
            ('-bxor', '3', '2'),
        ]:
            for argument, expected in [('$true', from_true), ('$false', from_false)]:
                with self.subTest(F'{argument} {operator} 2'):
                    self.assertEqual(
                        self._apply(self._call(F'$n {operator} 2', argument), Ps1FunctionEvaluator),
                        F'$x = {expected}',
                    )

    def test_the_ones_complement_of_a_boolean_folds_to_the_number_it_converts_to(self):
        for argument, expected in [('$true', '-2'), ('$false', '-1')]:
            with self.subTest(F'-bnot {argument}'):
                self.assertEqual(
                    self._apply(self._call('-bnot $n', argument), Ps1FunctionEvaluator),
                    F'$x = {expected}',
                )

    def test_a_boolean_right_operand_folds_for_every_one_of_the_ten_operators(self):
        for operator, expected in [
            ('+', '3'),
            ('-', '1'),
            ('*', '2'),
            ('/', '2'),
            ('%', '0'),
            ('-band', '0'),
            ('-bor', '3'),
            ('-bxor', '3'),
            ('-shl', '4'),
            ('-shr', '1'),
        ]:
            with self.subTest(operator):
                self.assertEqual(
                    self._apply(self._call(F'2 {operator} $n', '$true'), Ps1FunctionEvaluator),
                    F'$x = {expected}',
                )

    def test_a_false_right_operand_folds_for_every_operator_it_is_not_the_divisor_of(self):
        for operator, expected in [
            ('+', '2'),
            ('-', '2'),
            ('*', '0'),
            ('-band', '0'),
            ('-bor', '2'),
            ('-bxor', '2'),
            ('-shl', '2'),
            ('-shr', '2'),
        ]:
            with self.subTest(F'2 {operator} $false'):
                self.assertEqual(
                    self._apply(self._call(F'2 {operator} $n', '$false'), Ps1FunctionEvaluator),
                    F'$x = {expected}',
                )

    def test_the_false_standing_right_of_a_division_is_the_divisor_zero(self):
        for operator in ['/', '%']:
            with self.subTest(F'2 {operator} $false'):
                self._assertUnchanged(
                    self._call(F'2 {operator} $n', '$false'), Ps1FunctionEvaluator)

    def test_a_block_reads_a_boolean_operand_exactly_as_a_function_body_does(self):
        self.assertEqual(self._apply('$true | % { $_ -bor 2 }', Ps1ForEachPipeline), '3')
        self.assertEqual(self._apply('$false | % { $_ -bor 2 }', Ps1ForEachPipeline), '2')
        self.assertEqual(self._apply('$true | % { $_ / 2 }', Ps1ForEachPipeline), '0.5')
        self.assertEqual(self._apply('$false | % { $_ / 2 }', Ps1ForEachPipeline), '0')
        self.assertEqual(self._apply('$true | % { 2 -shl $_ }', Ps1ForEachPipeline), '4')
        for source in [
            cleandoc("""
                $true | % {
                  $_ -shr 2
                }
            """),
            cleandoc("""
                $false | % {
                  $_ -shr 2
                }
            """),
            cleandoc("""
                $false | % {
                  2 % $_
                }
            """),
        ]:
            with self.subTest(source):
                self._assertUnchanged(source, Ps1ForEachPipeline)

    def test_the_boolean_row_reaches_past_the_int32_the_refusal_is_pinned_to(self):
        operators = list(data._OPERATORS['binary'])
        types = list(data._OPERATORS['witnesses'])
        self.assertEqual((len(operators), len(types)), (63, 16))
        disagreeing = {}
        for operator in operators:
            measured = _boolean_cell(operator, INT32).always_throws
            found = [one for one in types if _boolean_cell(operator, one).always_throws != measured]
            if found:
                disagreeing[operator] = found
        self.assertEqual(disagreeing, {
            '+': ['System.Decimal', 'System.Object[]'],
            '-': ['System.Decimal', 'System.Object[]'],
            '*': ['System.Decimal'],
            '/': ['System.Decimal', 'System.Object[]', 'System.Void'],
            '%': ['System.Decimal', 'System.Object[]', 'System.Void'],
            '-band': ['System.Object[]'],
            '-bor': ['System.Object[]'],
            '-bxor': ['System.Object[]'],
        })


class TestPs1WhichSideOfWhichOperatorACharMayStandOn(TestPs1):

    def _body(self, expression: str) -> str:
        return cleandoc(F"""
            function f {{
              {expression}
            }}
            $x = f
        """)

    def test_the_operators_a_char_left_operand_has_no_method_for_leave_their_call_alone(self):
        for operator in ['*', '-shl', '-shr']:
            with self.subTest(F'[char]65 {operator} 2'):
                self._assertUnchanged(self._body(F'[char]65 {operator} 2'), Ps1FunctionEvaluator)

    def test_the_bitwise_operators_a_char_left_operand_has_fold_to_its_code_point(self):
        for expression, expected in [
            ('[char]65 -band 15', '1'),
            ('[char]65 -bor 2', '67'),
            ('[char]65 -bxor 1', '64'),
        ]:
            with self.subTest(expression):
                self.assertEqual(
                    self._apply(self._body(expression), Ps1FunctionEvaluator), F'$x = {expected}')

    def test_a_char_right_operand_is_the_code_point_the_reading_operators_fold_against(self):
        for expression, expected in [
            ('1 -shl [char]65', '2'),
            ('256 -shr [char]66', '64'),
            ('3 -band [char]65', '1'),
        ]:
            with self.subTest(expression):
                self.assertEqual(
                    self._apply(self._body(expression), Ps1FunctionEvaluator), F'$x = {expected}')


class TestPs1AHexadecimalNumeralInsideABodyDenotesThePatternItFills(TestPs1):

    def _call(self, body: str) -> str:
        return cleandoc(F"""
            function f {{ {body} }}
            $x = f
        """)

    def test_a_function_body_reads_a_pattern_that_fills_an_int32_as_the_negative_it_names(self):
        self.assertEqual(self._apply(self._call('0xFFFFFFFF'), Ps1FunctionEvaluator), '$x = -1')
        self.assertEqual(self._apply(self._call('0xFFFFFFFF + 1'), Ps1FunctionEvaluator), '$x = 0')

    def test_a_function_body_reads_a_pattern_narrower_than_its_width_as_its_magnitude(self):
        self.assertEqual(self._apply(self._call('0xFF'), Ps1FunctionEvaluator), '$x = 255')

    def test_a_function_body_reads_the_long_suffix_as_the_digits_read_as_a_number(self):
        self.assertEqual(
            self._apply(self._call('0xFFFFFFFFL'), Ps1FunctionEvaluator), '$x = 4294967295L')

    def test_a_block_reads_a_numeral_exactly_as_a_function_body_does(self):
        self.assertEqual(self._apply('1 | % { 0xFFFFFFFF }', Ps1ForEachPipeline), '-1')
        self.assertEqual(self._apply('1 | % { 0xFFFFFFFF + 1 }', Ps1ForEachPipeline), '0')
        self.assertEqual(self._apply('1 | % { 0xFF }', Ps1ForEachPipeline), '255')
        self.assertEqual(self._apply('1 | % { 0xFFFFFFFFL }', Ps1ForEachPipeline), '4294967295L')


class TestPs1ANumeralWithAMultiplierSuffixIsAnIntegerAndNotAFraction(TestPs1):

    def _call(self, body: str) -> str:
        return cleandoc(F"""
            function f {{ {body} }}
            $x = f
        """)

    def test_a_multiplier_suffix_is_written_back_as_the_integer_numeral_it_names(self):
        self.assertEqual(self._apply(self._call('1kb'), Ps1FunctionEvaluator), '$x = 1024')
        self.assertEqual(self._apply(self._call('2gb'), Ps1FunctionEvaluator), '$x = 2147483648L')
        self.assertEqual(self._apply(self._call('1kb + 1'), Ps1FunctionEvaluator), '$x = 1025')

    def test_a_numeral_5_1_reads_as_a_double_is_written_back_as_a_real_numeral(self):
        self.assertEqual(self._apply(self._call('1.5'), Ps1FunctionEvaluator), '$x = 1.5')
        self.assertEqual(self._apply(self._call('1e3'), Ps1FunctionEvaluator), '$x = 1000.0')
        self.assertEqual(self._apply(self._call('2.5kb'), Ps1FunctionEvaluator), '$x = 2560.0')

    def test_a_decimal_is_not_handed_back_as_a_double(self):
        body = cleandoc("""
            function f {
              1.5d
            }
            $x = f
        """)
        self.assertIn(self._apply(body, Ps1FunctionEvaluator), (body, '$x = 1.5d'))
        block = cleandoc("""
            1 | % {
              1.5d
            }
        """)
        self.assertIn(self._apply(block, Ps1ForEachPipeline), (block, '1.5d'))

    def test_a_block_reads_a_real_literal_exactly_as_a_function_body_does(self):
        self.assertEqual(self._apply('1 | % { 1kb }', Ps1ForEachPipeline), '1024')
        self.assertEqual(self._apply('1 | % { 2gb }', Ps1ForEachPipeline), '2147483648L')
        self.assertEqual(self._apply('1 | % { 1kb + 1 }', Ps1ForEachPipeline), '1025')
        self.assertEqual(self._apply('1 | % { 1.5 }', Ps1ForEachPipeline), '1.5')
        self.assertEqual(self._apply('1 | % { 1e3 }', Ps1ForEachPipeline), '1000.0')


class TestPs1AnEmulatedBodyAnswersWithTheHostsRulesAndNotWithPythons(TestPs1):

    def test_a_new_object_size_that_cannot_convert_folds_to_a_null_count_of_zero(self):
        # On 5.1, a size `New-Object` cannot convert is a non-terminating error: `$a` is `$null` and
        # the body runs on.
        for size in ['0b10', '0o10']:
            source = cleandoc(F"""
                function f {{
                  $a = New-Object byte[] '{size}'
                  $a.Count
                }}
                Write-Output (f)
            """)
            with self.subTest(size):
                self.assertEqual(self._deobfuscate(source), 'Write-Output 0')

    def test_the_null_count_a_bad_size_folds_to_is_withheld_under_strict_mode_version_two(self):
        source = cleandoc("""
            Set-StrictMode -Version 2
            function f {
              $a = New-Object byte[] '0b10'
              $a.Count
            }
            Write-Output (f)
        """)
        self._assertKept(source)

    def test_a_read_of_an_unset_name_in_a_body_is_withheld_under_strict_mode(self):
        source = cleandoc("""
            Set-StrictMode -Version 1
            function f {
              $q + 1
            }
            Write-Output (f)
        """)
        self._assertKept(source)

    def test_an_array_size_5_1_can_convert_is_folded_to_the_count_it_names(self):
        source = cleandoc("""
            function f {
              $a = New-Object byte[] 2
              $a.Count
            }
            Write-Output (f)
        """)
        self.assertEqual(self._deobfuscate(source), 'Write-Output 2')

    def test_a_char_new_object_size_is_read_as_its_code_point_element_count(self):
        source = cleandoc("""
            function f {
              $a = New-Object byte[] ([char]65)
              $a.Count
            }
            Write-Output (f)
        """)
        self._assertDeobfuscatesTo(source, 'Write-Output 65')

    def test_a_double_becomes_the_text_5_1_writes_it_as(self):
        for numeral, text in [
            ('1E20', '1E+20'),
            ('0.0000001', '1E-07'),
            ('1.5E-7', '1.5E-07'),
        ]:
            source = cleandoc(F"""
                function f {{
                  $a = {numeral}
                  [string]$a
                }}
                Write-Output (f)
            """)
            with self.subTest(numeral):
                self.assertEqual(self._deobfuscate(source), F"Write-Output '{text}'")

    def test_a_double_rendered_by_its_own_to_string_is_kept_not_folded(self):
        self._assertKept("""
            function f {
              $a = 1E20
              $a.ToString()
            }
            Write-Output (f)
        """)

    def test_a_double_interpolated_into_a_string_is_the_text_the_cast_writes(self):
        source = cleandoc("""
            function f {
              $a = 1E20
              "$a"
            }
            Write-Output (f)
        """)
        self._assertDeobfuscatesToOneOf(source, source, "Write-Output '1E+20'")

    def test_an_expression_over_a_caller_value_no_fold_can_know_is_not_folded(self):
        source = cleandoc("""
            $q = $env:Temp
            function f {
              $q + 1
            }
            Write-Output (f)
        """)
        self.assertEqual(self._deobfuscate(source), source)

    def test_an_expression_over_a_name_the_body_does_not_bind_reads_the_callers_value(self):
        for source, folded in [
            (
                cleandoc("""
                    $q = 5
                    function f {
                      $q + 1
                    }
                    Write-Output (f)
                """),
                'Write-Output 6',
            ),
            (
                cleandoc("""
                    $q = 5
                    function f {
                      $y = $q
                      $q = 1
                      $y
                    }
                    Write-Output (f)
                """),
                'Write-Output 5',
            ),
            (
                cleandoc("""
                    $variable:q = 5
                    function f {
                      $q + 1
                    }
                    Write-Output (f)
                """),
                'Write-Output 6',
            ),
        ]:
            with self.subTest(source):
                self._assertDeobfuscatesToOneOf(source, source, folded)

    def test_an_expression_over_a_name_the_body_binds_itself_is_folded(self):
        source = cleandoc("""
            $q = $env:Temp
            function f {
              $q = 1
              $q + 1
            }
            Write-Output (f)
        """)
        self.assertEqual(self._deobfuscate(source), 'Write-Output 2')


class TestPs1RuntimeSurfacesThatAnswerTheSameInEverySession(TestPs1):

    def test_new_object_builds_a_byte_array_whose_elements_start_at_zero(self):
        source = cleandoc("""
            function f {
              $a = New-Object byte[] 1
              $a[0]
            }
            $x = f
        """)
        self.assertEqual(self._deobfuscate(source), '$x = [byte]0')

    def test_the_args_a_call_fills_count_the_arguments_it_was_given(self):
        source = cleandoc("""
            function f {
              ,$args
            }
            $t = f 1 2
            $x = $t.Count
        """)
        self.assertEqual(
            self._deobfuscate(source),
            cleandoc("""
                $t = 1, 2
                $x = 2
            """)
        )

    def test_a_named_group_is_substituted_under_the_name_it_was_captured_with(self):
        source = cleandoc("""
            function f {
              'abc' -replace '(?<x>b)', '[${x}]'
            }
            $x = f
        """)
        self.assertEqual(self._deobfuscate(source), "$x = 'a[b]c'")

    def test_the_quoted_spelling_of_a_named_group_is_substituted_the_same_way(self):
        source = cleandoc("""
            function f {
              'abc' -replace "(?'x'b)", '[${x}]'
            }
            $x = f
        """)
        self.assertEqual(self._deobfuscate(source), "$x = 'a[b]c'")

    def test_a_lookbehind_is_not_read_as_a_named_group(self):
        source = cleandoc("""
            function f {
              'aXb' -replace '(?<=a)X', 'Y'
            }
            $x = f
        """)
        self.assertEqual(self._deobfuscate(source), "$x = 'aYb'")

    def test_a_named_backreference_matches_what_its_group_captured(self):
        source = cleandoc(r"""
            function f {
              'abab' -replace '(?<c>a)b\k<c>', 'Z'
            }
            $x = f
        """)
        self.assertEqual(self._deobfuscate(source), "$x = 'Zb'")

    def test_a_match_leaves_the_group_it_captured_in_the_matches_variable(self):
        source = cleandoc("""
            function f {
              $null = 'abc' -match '(b)'
              $Matches[1]
            }
            $x = f
        """)
        self.assertEqual(self._deobfuscate(source), "$x = 'b'")

    def test_the_zero_key_of_the_matches_variable_is_the_whole_match(self):
        source = cleandoc("""
            function f {
              $null = 'abc' -match 'a(b)c'
              $Matches[0]
            }
            $x = f
        """)
        self.assertEqual(self._deobfuscate(source), "$x = 'abc'")

    def test_a_notmatch_that_finds_the_pattern_fills_the_matches_variable(self):
        source = cleandoc("""
            function f {
              $null = 'abc' -notmatch 'a(b)c'
              $Matches[1]
            }
            $x = f
        """)
        self.assertEqual(self._deobfuscate(source), "$x = 'b'")

    def test_a_group_after_a_skipped_one_keeps_its_own_number_in_the_matches_variable(self):
        source = cleandoc("""
            function f {
              $null = 'ac' -match 'a(b)?(c)'
              $Matches[2]
            }
            $x = f
        """)
        self.assertEqual(self._deobfuscate(source), "$x = 'c'")

    def test_a_split_limit_leaves_the_rest_of_the_string_in_the_final_element(self):
        for split, tail, expected in [
            ("'a,b,c' -split ',', 2", '$a.Count', '$x = 2'),
            ("'a,b,c' -split ',', 2", '$a[1]', "$x = 'b,c'"),
            ("'a,b,c,d' -split ',', 2", '$a[1]', "$x = 'b,c,d'"),
            ("'a,b,c' -split ',', 5", '$a.Count', '$x = 3'),
        ]:
            source = cleandoc(F"""
                function f {{
                  $a = {split}
                  {tail}
                }}
                $x = f
            """)
            with self.subTest(F'{split} {tail}'):
                self.assertEqual(self._deobfuscate(source), expected)

    def test_a_case_prefix_on_a_string_comparison_compares_the_way_it_names(self):
        for comparison, expected in [
            ("'A' -ceq 'a'", '$False'),
            ("'A' -ieq 'a'", '$True'),
        ]:
            source = cleandoc(F"""
                function f {{
                  {comparison}
                }}
                $x = f
            """)
            with self.subTest(comparison):
                self.assertEqual(self._deobfuscate(source), F'$x = {expected}')

    def test_a_case_prefix_on_a_comparison_of_numbers_compares_them_all_the_same(self):
        for comparison, expected in [
            ('1 -ceq 1', '$True'),
            ('1 -ine 1', '$False'),
            ('2 -cgt 1', '$True'),
            ('1 -ilt 2', '$True'),
            # 5.1 orders two Chars by their code points and not as text.
            ('[char]97 -clt [char]66', '$False'),
            ('[char]65 -ilt [char]97', '$True'),
        ]:
            source = cleandoc(F"""
                function f {{
                  {comparison}
                }}
                $x = f
            """)
            with self.subTest(comparison):
                self.assertEqual(self._deobfuscate(source), F'$x = {expected}')


class TestPs1WhatAnOperatorInAnEmulatedBodyEvaluatesConvertsAndMatches(TestPs1):

    def test_an_increment_the_short_circuit_skips_never_happens(self):
        for condition in ['$false -and ($i++)', '$true -or ($i++)']:
            source = cleandoc(F"""
                function f {{
                  $i = 0
                  if ({condition}) {{ }}
                  $i
                }}
                $x = f
            """)
            with self.subTest(condition):
                self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = 0')

    def test_a_collection_of_one_is_as_true_as_the_single_element_it_holds(self):
        for element, expected in [
            ('0', 'no'),
            ('1', 'yes'),
            ("''", 'no'),
            ("'x'", 'yes'),
        ]:
            source = cleandoc(F"""
                function f {{
                  $a = @({element})
                  if ($a) {{ 'yes' }} else {{ 'no' }}
                }}
                $x = f
            """)
            with self.subTest(element):
                self.assertEqual(self._apply(source, Ps1FunctionEvaluator), F"$x = '{expected}'")

    def test_a_collection_of_two_is_true_however_its_elements_read(self):
        source = cleandoc("""
            function f {
              $a = @(0, 0)
              if ($a) { 'yes' } else { 'no' }
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), "$x = 'yes'")

    def test_contains_converts_the_value_it_is_given_to_the_elements_type(self):
        for comparison, expected in [
            ("@('1') -contains 1", '$x = $True'),
            ("@(1) -contains '1'", '$x = $True'),
            ("@('1') -contains 2", '$x = $False'),
            ("1 -in @('1')", '$x = $True'),
            ("@('1') -notcontains 1", '$x = $False'),
            ("@(1) -contains 'abc'", '$x = $False'),
        ]:
            source = cleandoc(F"""
                function f {{
                  {comparison}
                }}
                $x = f
            """)
            with self.subTest(comparison):
                self.assertEqual(self._apply(source, Ps1FunctionEvaluator), expected)

    def test_a_backticked_asterisk_matches_the_one_character_it_spells(self):
        source = cleandoc("""
            function f {
              'a*' -like 'a`*'
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = $True')

    def test_a_backticked_asterisk_matches_nothing_a_bare_one_would(self):
        source = cleandoc("""
            function f {
              'ab' -like 'a`*'
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = $False')

    def test_a_wildcard_set_reads_an_exclamation_mark_as_no_negation(self):
        source = cleandoc("""
            function f {
              'b' -like '[!a]'
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = $False')

    def test_a_string_band_cannot_convert_is_a_throw_and_not_a_number(self):
        self._assertUnchanged(cleandoc("""
            function f {
              '1_0' -band 15
            }
            $x = f
        """), Ps1FunctionEvaluator)

    def test_a_string_band_can_convert_is_the_number_the_digits_spell(self):
        source = cleandoc("""
            function f {
              '10' -band 15
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = 10')


class TestPs1AFoldedBodyAnswersWhereTheHostAnswersAndNowhereElse(TestPs1):

    @staticmethod
    def _sum_of_ones(terms: int) -> str:
        chain = ' +\n  '.join(['1'] * terms)
        return F'function f {{\n  {chain}\n}}\n$x = f'

    def test_a_toupper_call_on_a_char_is_a_throw_and_not_the_char_it_was_called_on(self):
        self._assertUnchanged(cleandoc("""
            function f {
              ([char]65).ToUpper()
            }
            $x = f
        """), Ps1FunctionEvaluator)

    def test_a_tostring_call_on_a_char_is_the_string_that_char_spells(self):
        source = cleandoc("""
            function f {
              ([char]65).ToString()
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), "$x = 'A'")

    def test_a_char_times_a_number_is_a_throw_and_not_a_repeated_string(self):
        self._assertUnchanged(cleandoc("""
            function f {
              [char]65 * 2
            }
            $x = f
        """), Ps1FunctionEvaluator)

    def test_a_char_plus_a_string_is_the_text_the_two_concatenate_to(self):
        source = cleandoc("""
            function f {
              [char]65 + 'B'
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), "$x = 'AB'")

    def test_a_char_coerced_to_an_integer_in_a_body_is_its_code_point(self):
        source = cleandoc("""
            function f($n) {
              [int][char]$n
            }
            $x = f 53
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = 53')

    def test_a_byte_cast_the_value_does_not_fit_is_a_throw_and_not_a_masked_number(self):
        for cast in ['[byte]400', '[byte](200 * 2)']:
            source = cleandoc(F"""
                function f {{
                  {cast}
                }}
                $x = f
            """)
            with self.subTest(cast):
                self._assertUnchanged(source, Ps1FunctionEvaluator)

    def test_a_byte_cast_the_value_fits_folds_at_its_own_width(self):
        source = cleandoc("""
            function f {
              [byte]200
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = [byte]200')

    @wontfix(
        'neither an obfuscator nor a script author matches a letter like the long s or the Kelvin '
        'sign against its ASCII look-alike'
    )
    def test_a_long_s_matches_no_s_under_the_culture_casing_ignorecase_means(self):
        for operator in ['-match', '-cmatch']:
            source = cleandoc(F"""
                function f {{
                  'ſ' {operator} 's'
                }}
                $x = f
            """)
            with self.subTest(operator):
                self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = $False')

    def test_the_unit_folds_a_sum_of_two_thousand_ones_to_the_number_they_add_up_to(self):
        self.assertEqual(self._sum_of_ones(2000).encode('utf8') | dps1() | str, '$x = 2000')

    def test_the_unit_answers_a_sum_too_long_to_fold_rather_than_crashing_on_it(self):
        try:
            bytes(self._sum_of_ones(5000).encode('utf8') | dps1())
        except RecursionError:
            self.fail('a RecursionError escaped the unit, which has to decline a fold instead')

    def test_an_index_written_as_a_string_is_the_element_that_number_names(self):
        source = cleandoc("""
            function f {
              $a = 10, 20, 30
              $a['1']
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = 20')

    def test_a_null_index_is_a_throw_and_not_the_element_a_zero_would_name(self):
        self._assertUnchanged(cleandoc("""
            function f {
              $a = 10, 20, 30
              $a[$null]
            }
            $x = f
        """), Ps1FunctionEvaluator)

    def test_an_index_written_as_a_number_is_the_element_that_number_names(self):
        source = cleandoc("""
            function f {
              $a = 10, 20, 30
              $a[1]
            }
            $x = f
        """)
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), '$x = 20')


class TestPs1AFunctionBodyReadsWhatTheScriptScopeHolds(TestPs1):

    def test_a_call_is_not_folded_as_if_the_script_variable_were_unset(self):
        result = self._deobfuscate(cleandoc(
            """
            $g = Get-Random -Minimum 5 -Maximum 6
            function zzqf { $g + 1 }
            Write-Host ('v=' + (zzqf))
            """
        ))
        self.assertEqual(result, cleandoc(
            """
            $g = Get-Random -Minimum 5 -Maximum 6
            function zzqf {
              $g + 1
            }
            Write-Host ('v=' + (zzqf))
            """
        ))


class TestPs1AFoldedCallKeepsItsPipelinePosition(TestPs1):

    def test_a_function_in_a_later_pipeline_element_is_not_replaced_by_its_value(self):
        result = self._deobfuscate(cleandoc(
            """
            function zzqf { 'H' }
            $r = 'x' | zzqf
            Write-Host ('r=' + $r)
            """
        ))
        self.assertNotIn("| 'H'", result)


class TestPs1AStoreIntoATypedArrayConvertsTheValueToItsElementType(TestPs1):

    def test_a_number_stored_into_a_char_array_is_a_char(self):
        output = self._deobfuscate_iterative(cleandoc("""
            function f {
              $b = New-Object char[] 2
              $b[0] = 72
              $b[1] = 105
              -join $b
            }
            Write-Host (f)
        """))
        self.assertNotIn('72105', output)

    def test_a_number_stored_into_the_result_of_a_split_is_text(self):
        output = self._deobfuscate_iterative(
            "function f { $p = 'a,b' -split ','; $p[0] = 5; $p[0] + 1 }; Write-Host (f)"
        )
        self.assertEqual(output, "Write-Host '51'")

    def test_a_string_stored_into_an_object_array_stays_a_string(self):
        output = self._deobfuscate_iterative(
            "function f { $a = @(1, 2); $a[0] = '5'; $a[0] + 1 }; Write-Host (f)"
        )
        self.assertEqual(output, "Write-Host '51'")


class TestPs1AnAccumulatorNothingAssignsStartsFromNull(TestPs1):

    _DECODER = (
        'Function F ([String]$s){For($i=1; $i -lt $s.Length-1; $i+=2)'
        '{$r=$r+$s.Substring($i, 1)};$r;}'
    )

    def test_a_decoder_whose_accumulator_nothing_assigns_folds_where_no_unreadable_code_runs(self):
        for trust_eval in (False, True):
            with self.subTest(trust_eval=trust_eval):
                output = self._deobfuscate(
                    F"{self._DECODER}\n$x = F 'HaEbLcLdOeX'\nWrite-Output $x", trust_eval=trust_eval)
                self.assertIn('abcde', output)

    def test_a_decoder_whose_accumulator_nothing_assigns_is_kept_under_strict_beside_unreadable_code(self):
        output = self._deobfuscate(
            F"iex $c\n{self._DECODER}\n$x = F 'HaEbLcLdOeX'\nWrite-Output $x", trust_eval=False)
        self.assertNotIn('abcde', output)

    def test_a_decoder_whose_accumulator_nothing_assigns_folds_beside_unreadable_code_where_eval_is_trusted(self):
        output = self._deobfuscate(
            F"iex $c\n{self._DECODER}\n$x = F 'HaEbLcLdOeX'\nWrite-Output $x", trust_eval=True)
        self.assertIn('abcde', output)

    def test_an_accumulator_a_literal_payload_assigns_is_not_read_as_null_where_eval_is_trusted(self):
        output = self._deobfuscate(
            F"iex '$r = 9'\n{self._DECODER}\n$x = F 'HaEbLcLdOeX'\nWrite-Output $x", trust_eval=True)
        self.assertNotIn("'abcde'", output)


class TestPs1AnArrayBuiltFromAnotherSharesItsElements(TestPs1):

    def test_a_store_through_an_array_added_to_null_reaches_the_array_added(self):
        output = self._deobfuscate_iterative(
            'function f { $k = 1, 2; $b = $null; $b += $k; $b[0] = 9; $k[0] }; Write-Host (f)'
        )
        self.assertTrue('function f' in output or output == 'Write-Host 9', output)

    def test_a_store_through_an_inner_array_of_a_concatenation_reaches_the_inner_array(self):
        output = self._deobfuscate_iterative(
            'function f { $i = 1, 2; $o = @(0) + (,$i); $o[1][0] = 9; $i[0] }; Write-Host (f)'
        )
        self.assertTrue('function f' in output or output == 'Write-Host 9', output)

    def test_a_store_into_the_array_one_call_returned_leaves_the_array_of_another_call_unchanged(self):
        output = self._deobfuscate_iterative(
            'function f { ,(New-Object int[] 2) }; $x = f; $y = f; $x[0] = 5; Write-Host $y[0]'
        )
        self.assertEqual(output, 'Write-Host 0')


class TestPs1AnArrayOfOneElementTypeIsWrittenAsTheCastThatBuildsIt(TestPs1):

    def test_an_array_a_call_returned_is_written_with_its_element_type(self):
        output = self._deobfuscate_iterative(
            'function f { ,(New-Object byte[] 2) }; $x = f; $x[1] = Get-Random; Write-Host $x'
        )
        self.assertEqual(output, cleandoc("""
            $x = [byte[]](0x00, 0x00)
            $x[1] = Get-Random
            Write-Host $x
        """))

    def test_a_store_into_an_array_a_call_returned_converts_to_its_element_type(self):
        output = self._deobfuscate_iterative(
            "function f { ,(New-Object byte[] 2) }; $x = f; $x[0] = '7'; Write-Host ($x[0] + 1)"
        )
        self.assertEqual(output, 'Write-Host 8')

    def test_an_array_larger_than_any_pass_writes_stays_the_code_that_builds_it(self):
        self._assertKept(cleandoc("""
            $out = New-Object byte[] 5000
            $out[0] = Get-Random
            Write-Host $out
        """))


class TestPs1AShiftOfAByteComputesInTheByte(TestPs1):

    def test_an_element_of_a_decoded_byte_array_shifted_by_seven_wraps_at_eight_bits(self):
        output = self._deobfuscate_iterative(
            "function f { $b = [Convert]::FromBase64String('QQ=='); $b[0] -shl 7 }; Write-Host (f)"
        )
        self.assertIn(output, ('Write-Host 128', 'Write-Host ([byte]128)'))


class TestPs1AnIncrementWrittenAsAStatementWritesNothing(TestPs1):

    def test_a_decoder_loop_counting_with_an_increment_statement_folds_to_its_text(self):
        output = self._deobfuscate_iterative(
            "function d { $k = 104, 105; $o = ''; $i = 0; while ($i -lt $k.Count) { $o += [char]$k[$i]; $i++ }; $o }; "
            'Write-Host (d)'
        )
        self.assertEqual(output, "Write-Host 'hi'")

    def test_a_body_ending_in_its_counter_after_two_increments_writes_only_the_counter(self):
        output = self._deobfuscate_iterative('function f { $i = 0; $i++; $i++; $i }; Write-Host (f)')
        self.assertEqual(output, 'Write-Host 2')


class TestPs1AnArrayWrittenWithAUnaryCommaIsUnrolledOnce(TestPs1):

    def test_a_function_writing_one_array_hands_one_element_to_an_array_subexpression(self):
        output = self._deobfuscate_iterative('function g { ,(1, 2) }; $t = @(g); Write-Host $t.Count')
        self.assertEqual(output, 'Write-Host 1')


class TestPs1ACallThatWritesNothingAssignsNothing(TestPs1):

    def test_an_array_subexpression_of_a_variable_assigned_nothing_is_empty(self):
        output = self._deobfuscate_iterative(
            'function g { }; function f { $x = g; @($x).Count }; Write-Host (f)'
        )
        self.assertEqual(output, 'Write-Host 0')


class TestPs1ADecimalLeavesAnEmulatedBodyWithItsDecimalPlaces(TestPs1):

    def test_a_decimal_with_a_trailing_zero_added_to_text_keeps_its_zero(self):
        output = self._deobfuscate_iterative("function f { 1.0d }; Write-Host ('x' + (f))")
        self.assertTrue(
            'function f' in output or output in ("Write-Host 'x1.0'", "Write-Host ('x' + 1.0d)"),
            output,
        )


class TestPs1AnEmulatedBodyBuildsNoValueTheHostCouldNotHold(TestPs1):

    def test_a_string_doubled_sixty_four_times_is_not_folded(self):
        output = self._deobfuscate_iterative(
            "function f { $s = 'a'; for ($i = 0; $i -lt 64; $i++) { $s += $s }; $s.Length }; Write-Host (f)"
        )
        self.assertIn('Write-Host (f)', output)

    def test_five_thousand_appends_to_a_string_fold_to_its_length(self):
        output = self._deobfuscate_iterative(
            "function f { $s = ''; for ($i = 0; $i -lt 5000; $i++) { $s += 'a' }; $s.Length }; Write-Host (f)"
        )
        self.assertEqual(output, 'Write-Host 5000')


class TestPs1AnArgumentIsConvertedToTheTypeOfItsParameter(TestPs1):

    def test_a_string_bound_to_an_int_parameter_is_added_as_a_number(self):
        output = self._deobfuscate_iterative("function g([int]$k) { $k + 1 }; Write-Host (g '41')")
        self.assertNotIn("'411'", output)


class TestPs1AnArgumentBindsTheParameterTheHostBindsItTo(TestPs1):

    def test_a_named_argument_written_first_leaves_the_first_parameter_to_the_positional_one(self):
        output = self._deobfuscate_iterative("function g($a, $b) { $a + $b }; Write-Host (g -b:'x' 'y')")
        self.assertEqual(output, "Write-Host 'yx'")

    def test_a_prefix_of_a_parameter_name_binds_that_parameter(self):
        output = self._deobfuscate_iterative("function g($bar) { \"v$bar\" }; Write-Host (g -b 'x')")
        self.assertEqual(output, "Write-Host 'vx'")

    def test_a_prefix_of_two_parameter_names_is_not_folded(self):
        output = self._deobfuscate_iterative(
            "function g($bar, $baz) { \"v$bar\" }; Write-Host (g -ba 'x')"
        )
        self.assertIn("g -ba 'x'", output)

    def test_an_advanced_function_handed_a_positional_argument_no_parameter_takes_is_not_folded(self):
        output = self._deobfuscate_iterative(
            "function g { [CmdletBinding()] param($a) \"a$a\" }; Write-Host (g 'x' 'y')"
        )
        self.assertIn("g 'x' 'y'", output)

    def test_a_prefix_of_a_declared_parameter_binds_it_before_a_common_parameter(self):
        output = self._deobfuscate_iterative(
            "function g { [CmdletBinding()] param($eval) \"[$eval]\" }; Write-Host (g -e 'x')"
        )
        self.assertEqual(output, "Write-Host '[x]'")

    def test_a_positional_argument_no_parameter_takes_is_handed_to_args(self):
        output = self._deobfuscate_iterative("function g($a) { \"a$a|$args\" }; Write-Host (g 'x' 'y')")
        self.assertEqual(output, "Write-Host 'ax|y'")

    def test_a_numeral_written_as_an_argument_binds_its_spelling_to_a_string_parameter(self):
        output = self._deobfuscate_iterative('function g([string]$s) { $s }; Write-Host (g 0x10)')
        self.assertEqual(output, "Write-Host '0x10'")

    def test_a_numeral_written_as_an_argument_binds_its_value_to_an_untyped_parameter(self):
        output = self._deobfuscate_iterative('function g($a) { "[$a]" }; Write-Host (g 0x10)')
        self.assertEqual(output, "Write-Host '[16]'")

    def test_a_parameter_name_binds_whatever_its_case(self):
        output = self._deobfuscate_iterative('function g($a, $b) { "$a|$b" }; Write-Host (g -A 1 2)')
        self.assertEqual(output, "Write-Host '1|2'")


class TestPs1AnInt64InAnEmulatedBodyKeepsItsWidth(TestPs1):

    def test_a_long_shifted_left_by_forty_is_not_shifted_at_thirty_two_bits(self):
        output = self._deobfuscate_iterative('function f { $a = 1L; $a -shl 40 }; Write-Host (f)')
        self.assertNotIn('Write-Host 256', output)


class TestPs1AFunctionStaysWhileACallToItStays(TestPs1):

    def _assertKeptOrGone(self, source: str, name: str):
        output = self._deobfuscate_iterative(source)
        nodes = list(Ps1Parser(output).parse().walk())
        name = name.lower()
        defined = any(
            isinstance(node, Ps1FunctionDefinition) and node.name.lower() == name
            for node in nodes
        )
        called = any(
            isinstance(node, Ps1CommandInvocation)
            and (get_command_name(node) or '').lower() == name
            for node in nodes
        )
        self.assertTrue(
            defined or not called,
            F'a call to {name} stands without its function, so another command of that name runs:'
            F'\n{output}',
        )

    def test_a_function_whose_payload_does_not_parse_is_kept_beside_its_call(self):
        self._assertKeptOrGone("function whoami { iex '}{' }; & { whoami }", 'whoami')

    def test_a_function_whose_payload_does_not_parse_is_kept_beside_a_call_whose_value_is_stored(self):
        self._assertKeptOrGone("function whoami { iex '}{' }; $x = whoami", 'whoami')

    def test_a_folded_function_is_kept_while_a_function_that_stays_calls_it(self):
        self._assertKeptOrGone(
            'function F($a) { "x$a" }; function G { F (Get-Random) }; F 1; G',
            'F',
        )

    def test_a_folded_function_is_kept_while_a_piped_call_to_it_stays(self):
        self._assertKeptOrGone("function F { 'H' }; $y = F; 'x' | F", 'F')


class TestPs1ACallHandingInvokeExpressionTextThatRunsNothingRaisesWhatTheFunctionRaised(TestPs1):

    def test_a_call_handing_text_that_does_not_parse_becomes_the_command_in_a_block_of_its_own(self):
        output = self._deobfuscate_iterative(
            "function g { Invoke-Expression '}{' }; $x = 5; $x = g"
        )
        self.assertEqual(output, cleandoc("""
            $x = 5
            $x = & {
              Invoke-Expression '}{'
            }
        """))

    def test_a_call_handing_the_empty_text_becomes_the_command_in_a_block_of_its_own(self):
        output = self._deobfuscate_iterative(
            "function g { Invoke-Expression '' }; g; Write-Host 'after'"
        )
        self.assertEqual(output, cleandoc("""
            & {
              Invoke-Expression ''
            }
            Write-Host 'after'
        """))


class TestPs1TextWithoutAStatementRunsAsNothing(TestPs1):

    def test_a_call_handing_only_a_comment_goes_with_its_function(self):
        output = self._deobfuscate_iterative(
            "function g { Invoke-Expression '# c' }; g; Write-Host 'after'"
        )
        self.assertEqual(output, "Write-Host 'after'")

    def test_the_body_goes_on_past_a_blank_it_hands_to_invoke_expression(self):
        output = self._deobfuscate_iterative(
            "function g { Invoke-Expression ' '; 'rest' }; Write-Host (g)"
        )
        self.assertEqual(output, "Write-Host 'rest'")

    @opportunity
    def test_a_call_handing_a_blank_writes_nothing_into_the_variable_it_assigns(self):
        output = self._deobfuscate_iterative(
            "function g { Invoke-Expression ' ' }; $x = 5; $x = g; Write-Host \"[$x]\""
        )
        self.assertEqual(output, "Write-Host '[]'")


class TestPs1AnEmulatedCallCountsAgainstTheStepBudget(TestPs1):

    _RECURSION = 'function f($n) { if ($n -lt 2) { $n } else { (f ($n - 1)) + (f ($n - 2)) } }'

    def test_a_recursion_making_more_calls_than_the_budget_allows_is_not_folded(self):
        output = self._apply(
            F'{self._RECURSION}; $r = f 15',
            functools.partial(Ps1FunctionEvaluator, max_iterations=1000),
        )
        self.assertIn('f 15', output)

    def test_a_recursion_within_the_budget_is_folded(self):
        output = self._apply(
            F'{self._RECURSION}; $r = f 10',
            functools.partial(Ps1FunctionEvaluator, max_iterations=1000),
        )
        self.assertIn('$r = 55', output)


class TestPs1BuildingALargeValueCountsAgainstTheStepBudget(TestPs1):

    _APPEND = 'function f($n) { $a = @(); for ($i = 0; $i -lt $n; $i++) { $a += 1 }; $a.Count }'

    def _evaluated(self, source: str) -> str:
        return self._apply(source, functools.partial(Ps1FunctionEvaluator, max_iterations=1000))

    def test_an_append_loop_whose_copies_outrun_the_budget_is_not_folded(self):
        self.assertIn('$r = f 900', self._evaluated(F'{self._APPEND}; $r = f 900'))

    def test_an_append_loop_whose_copies_fit_the_budget_is_folded(self):
        self.assertIn('$r = 200', self._evaluated(F'{self._APPEND}; $r = f 200'))


class TestPs1EachEmulatedCallHasABudgetOfItsOwn(TestPs1):

    _DELAY = 'function w { $i = 0; while ($i -lt 2000) { $i++ }; 1 }'
    _DECODE = "function d { $o = ''; foreach ($c in 104, 105) { $o += [char]$c }; $o }"

    def _evaluated(self, source: str) -> str:
        return self._apply(source, functools.partial(Ps1FunctionEvaluator, max_iterations=1000))

    def test_a_decoding_call_after_a_call_that_runs_out_of_budget_is_still_folded(self):
        output = self._evaluated(F'{self._DELAY}; {self._DECODE}; $a = w; $b = d')
        self.assertIn("$b = 'hi'", output)

    def test_a_call_that_runs_out_of_budget_keeps_its_function_beside_it(self):
        output = self._evaluated(F'{self._DELAY}; $a = w; $b = w')
        self.assertIn('function w', output)
        self.assertIn('$a = w', output)
        self.assertIn('$b = w', output)


class TestPs1ACallIsAnsweredForTheDefinitionAsItStandsAfterAnEdit(TestPs1):

    def _evaluated_before_and_after(self, source: str, before: str, after: str) -> str:
        tree = Ps1Parser(source).parse()
        evaluator = functools.partial(Ps1FunctionEvaluator, max_iterations=1000)
        evaluator().visit(tree)
        numeral, = [
            node for node in tree.walk()
            if isinstance(node, (Ps1IntegerLiteral, Ps1RealLiteral)) and node.raw == before
        ]
        set_value(numeral, 'raw', after)
        evaluator().visit(tree)
        return Ps1Synthesizer().convert(tree)

    def test_a_call_that_ran_out_of_budget_is_folded_once_its_loop_is_edited_to_fit(self):
        output = self._evaluated_before_and_after(
            'function w { $i = 0; while ($i -lt 2000) { $i++ }; 1 }; $a = w', '2000', '20')
        self.assertIn('$a = 1', output)

    def test_a_call_whose_value_had_no_spelling_is_folded_once_its_body_is_edited_to_have_one(self):
        output = self._evaluated_before_and_after(
            'function f { $d = 1.0d; $d * 1 }; $a = f', '1.0d', '1.5d')
        self.assertIn('$a = 1.5d', output)

    def test_a_call_handed_zero_is_answered_alike_after_a_call_handed_a_negative_zero(self):
        def stored(source: str) -> list[str]:
            output = self._apply(source, Ps1FunctionEvaluator)
            return [line for line in output.splitlines() if line.startswith('$b = ')]
        function = 'function f($x) { $x * -1 }'
        self.assertEqual(
            stored(F'{function}; $a = f (-0.0); $b = f 0.0'),
            stored(F'{function}; $b = f 0.0'),
        )


class TestPs1AnEmulatedCallAnswersForTheArgumentsAndTheDefinitionItIsGiven(TestPs1):

    def test_two_calls_with_different_arguments_fold_to_different_values(self):
        output = self._deobfuscate_iterative('function f($a) { $a + 1 }; Write-Host (f 1); Write-Host (f 2)')
        self.assertEqual(output, cleandoc("""
            Write-Host 2
            Write-Host 3
        """))

    def test_a_call_after_its_function_is_redefined_answers_for_the_new_definition(self):
        output = self._deobfuscate_iterative('function f { 1 }; Write-Host (f); function f { 2 }; Write-Host (f)')
        first, second = [line for line in output.splitlines() if line.startswith('Write-Host')]
        self.assertIn(first, ('Write-Host 1', 'Write-Host (f)'))
        self.assertIn(second, ('Write-Host 2', 'Write-Host (f)'))


class TestPs1AFunctionTheFunctionDriveRedefinesIsNotFolded(TestPs1):

    def test_a_call_runs_the_body_the_function_drive_bound_last(self):
        self._assertUnchanged(cleandoc("""
            function q {
              'a'
            }
            ${function:q} = {
              'P'
            }
            Write-Host (q)
        """), Ps1FunctionEvaluator)


class TestPs1AFunctionTheScriptLooksUpByNameStays(TestPs1):

    def test_a_folded_function_stays_where_the_script_reads_it_from_the_function_drive(self):
        source = "function K { 'x' }; Write-Host (K); Write-Host ($function:K -ne $Null)"
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), cleandoc("""
            function K {
              'x'
            }
            Write-Host ('x')
            Write-Host ($function:K -ne $Null)
        """))

    def test_a_folded_function_stays_where_the_script_looks_it_up_by_its_name(self):
        source = "function K { 'x' }; Write-Host (K); Write-Host (Get-Command K).Name"
        self.assertEqual(self._apply(source, Ps1FunctionEvaluator), cleandoc("""
            function K {
              'x'
            }
            Write-Host ('x')
            Write-Host (Get-Command K).Name
        """))


class TestPs1ACommandAnEmulatedBodyRunsIsTheOneItsNameDenotesAtTheCall(TestPs1):

    def test_a_function_redefined_before_the_call_runs_its_later_body(self):
        self._assertDeobfuscatesTo(cleandoc("""
            function g { 'one' }
            function f { g }
            function g { 'two' }
            $r = f
            Write-Host $r
        """), "Write-Host 'two'")

    @opportunity
    def test_an_alias_outranks_a_function_of_the_same_name(self):
        self._assertDeobfuscatesTo(cleandoc("""
            Set-Alias g Write-Output
            function g { 'x' }
            function b { g 'y' }
            Write-Host (b)
        """), "Write-Host 'y'")

    def test_a_script_function_named_like_a_cmdlet_runs_in_its_place(self):
        self._assertDeobfuscatesTo(cleandoc("""
            function New-Object { 'mine' }
            function f { New-Object byte[] 2 }
            Write-Host (f)
        """), "Write-Host 'mine'")


class TestPs1AQuotedMemberNameIsTheMemberItSpells(TestPs1):

    def test_a_member_spelled_like_a_length_minus_a_number_is_not_that_difference(self):
        self._assertKept("""
            function f {
              $a = 'abc'
              $a.'Length-1'
            }
            $x = f
            Write-Host $x
        """)

    def test_a_member_spelled_with_a_superscript_digit_is_read_without_failing(self):
        self._assertKept("""
            function f {
              $a = 'abc'
              $a.'Length-²'
            }
            $x = f
            Write-Host $x
        """)


class TestPs1AnArrayContainsAnElementItsEqualsAccepts(TestPs1):

    def test_negative_zero_is_contained_in_an_array_holding_zero(self):
        self._assertDeobfuscatesTo("""
            function f { @(0.0).Contains(-0.0) }
            Write-Host (f)
        """, """
            Write-Host ($True)
        """)


class TestPs1ASwitchDoesNotDecideADecimalAgainstADouble(TestPs1):

    def test_a_decimal_switch_value_against_a_double_clause_is_not_decided(self):
        self._assertKept("switch (0.1d) { 0.1 { Write-Host 'A' } default { Write-Host 'B' } }")


class TestPs1ATrapBodyRunsAtTheErrorAndNotWhereItIsWritten(TestPs1):

    def test_a_trap_body_calls_the_definition_standing_when_the_error_is_raised(self):
        self._assertKept("""
            function Get-Key { 'old' }
            trap { $k = Get-Key; Write-Host $k; continue }
            function Get-Key { 'new' }
            throw 'boom'
        """)


class TestPs1AnEmptySubexpressionIsNullWhereOneThatWritesNothingIsNothing(TestPs1):

    def test_an_empty_subexpression_a_function_writes_is_one_more_object(self):
        self._assertDeobfuscatesTo("""
            function g { 'abc'; $() }
            function f { $r = g; $r.Length }
            Write-Host (f)
        """, """
            Write-Host 2
        """)

    def test_an_empty_subexpression_collected_into_an_array_is_one_element(self):
        self._assertDeobfuscatesTo("""
            function f { @($()).Count }
            Write-Host (f)
        """, """
            Write-Host 1
        """)

    def test_a_subexpression_whose_statements_write_nothing_is_no_element(self):
        self._assertDeobfuscatesTo("""
            function f { @($($x = 1)).Count }
            Write-Host (f)
        """, """
            Write-Host 0
        """)


class TestPs1AnEmulatedCallRunsTheCmdletItsNameDenotes(TestPs1):

    def test_a_function_named_like_a_cmdlet_runs_inside_a_pipeline_block(self):
        self._assertDeobfuscatesToOneOf("""
            function New-Object { 'mine' }
            $r = 1 | ForEach-Object { New-Object byte[] 2 }
            Write-Host $r.Count
        """, """
            function New-Object { 'mine' }
            $r = 1 | ForEach-Object { New-Object byte[] 2 }
            Write-Host $r.Count
        """, """
            Write-Host 1
        """)

    def test_a_name_that_only_looks_like_a_cmdlet_once_its_dashes_are_dropped_is_no_cmdlet(self):
        for name in ('New-Obj-ect', 'NewObject'):
            with self.subTest(name):
                self._assertKept(F"""
                    $b = {name} byte[] 3
                    Write-Host $b.Count
                """)

    def test_an_alias_the_script_rebinds_runs_what_it_is_bound_to(self):
        self._assertKept("""
            Set-Alias iex Write-Output -Force
            function f { iex $args[0] }
            f 'Write-Host 1'
        """)

    @wontfix('no script rebinds iex to a command that writes its text; an analyst does that')
    def test_a_literal_payload_an_alias_the_script_rebinds_is_handed_is_not_inlined(self):
        self._assertKept("""
            Set-Alias iex Write-Output -Force
            function f { iex 'Write-Host 1' }
            f
        """)


class TestPs1AFunctionWhoseNameIsWrittenWithQuotesIsCalledByThatName(TestPs1):

    def test_a_call_by_the_plain_name_runs_the_function(self):
        self._assertDeobfuscatesTo("""
            function Inv'oke-Th'ing { 'x' }
            Write-Host (Invoke-Thing)
        """, """
            Write-Host 'x'
        """)

    def test_a_call_written_with_the_same_quotes_runs_the_function(self):
        self._assertDeobfuscatesTo("""
            function Inv'oke-Th'ing { 'x' }
            Write-Host (Inv'oke-Th'ing)
        """, """
            Write-Host 'x'
        """)

    def test_a_function_the_script_calls_by_the_plain_name_is_kept(self):
        self._assertDeobfuscatesTo("""
            function Inv'oke-Th'ing { Write-Host 'x' }
            Invoke-Thing
        """, """
            function Invoke-Thing { Write-Host 'x' }
            Invoke-Thing
        """)


class TestPs1AReturnInsideASubexpressionIsNotEmulated(TestPs1):

    def test_a_function_returning_from_inside_a_subexpression_is_not_folded(self):
        self._assertKept("""
            function fq { 'a'; $x = $(return 'b'); 'c' }
            $v = fq
            Write-Host $v
        """)

    def test_a_function_returning_from_inside_an_array_expression_is_not_folded(self):
        self._assertKept("""
            function fq { 'a'; $x = @(return 'b'); 'c' }
            $v = fq
            Write-Host $v
        """)

    def test_a_loop_condition_returning_from_inside_a_subexpression_is_not_decided(self):
        self._assertKept("""
            $s = 1
            while ($s -ne $(return 0)) {
              switch ($s) {
                1 { Write-Host 'a'; $s = 2 }
                2 { Write-Host 'b'; $s = 0 }
              }
            }
        """)


class TestPs1ASwitchOverNothingWrittenRunsNoClause(TestPs1):

    def test_a_switch_over_a_call_that_writes_nothing_runs_not_even_its_default(self):
        source = """
            function g { }
            function f { switch (g) { default { 'd' } } }
            $r = f
            Write-Host "[$r]"
        """
        self._assertDeobfuscatesToOneOf(source, source, "Write-Host '[]'")


class TestPs1AnElementStoreEvaluatesItsValueFirst(TestPs1):

    def test_an_index_the_stored_value_changes_is_read_after_the_value(self):
        self._assertDeobfuscatesTo("""
            function f { $a = @(0, 0, 0); $i = 0; $a[$i] = ($i = 2); $a -join ',' }
            Write-Host (f)
        """, """
            Write-Host '0,0,2'
        """)


class TestPs1AStoreToPSItemIsAStoreToThePipelineVariable(TestPs1):

    def test_a_block_storing_into_psitem_reads_that_value_back_through_the_underscore(self):
        source = '1, 2 | % { $PSItem = 9; $_ }'
        self._assertDeobfuscatesToOneOf(source, source, '9, 9')

    def test_a_foreach_over_psitem_inside_a_block_reads_its_own_elements(self):
        source = "'x', 'y' | % { foreach ($PSItem in 'a', 'b') { $PSItem } }"
        self._assertDeobfuscatesToOneOf(source, source, "'a', 'b', 'a', 'b'")


class TestPs1ACompoundAssignmentReadsWhatAPlainReadWould(TestPs1):

    def test_a_script_parameter_added_to_is_not_read_as_null(self):
        self._assertKept("""
            param($x)
            $x += 1
            Write-Host $x
        """)

    def test_an_accumulator_the_script_never_set_still_starts_from_null(self):
        self._assertDeobfuscatesTo("""
            function f { foreach ($c in 'a', 'b') { $r += $c }; $r }
            Write-Host (f)
        """, """
            Write-Host 'ab'
        """)


class TestPs1ATextOperationFollowsTheFramework(TestPs1):

    def test_the_unary_split_of_empty_text_is_one_empty_text(self):
        self._assertDeobfuscatesTo("""
            function f { (-split '').Count }
            Write-Host (f)
        """, """
            Write-Host 1
        """)

    def test_the_unary_split_drops_the_white_space_around_the_text(self):
        self._assertDeobfuscatesTo("""
            function f { (-split '  a  b ') -join '|' }
            Write-Host (f)
        """, """
            Write-Host 'a|b'
        """)

    def test_a_join_of_objects_whose_first_is_null_is_empty(self):
        self._assertDeobfuscatesTo("""
            $s = [string]::Join('-', @($null, 'b', 'c'))
            Write-Host "[$s]"
        """, """
            Write-Host '[]'
        """)

    def test_a_prefix_test_beyond_ascii_is_not_decided(self):
        self._assertDeobfuscatesTo(
            "Write-Host ('Stra' + [char]0xDF + 'e').StartsWith('Strasse')",
            "Write-Host 'Straße'.StartsWith('Strasse')",
        )

    def test_a_prefix_test_of_printable_ascii_is_decided(self):
        self._assertDeobfuscatesTo("Write-Host 'Strasse'.StartsWith('Stra')", 'Write-Host $True')

    def test_a_static_join_longer_than_the_run_allows_is_not_built(self):
        self._assertKept("""
            function f { ([string]::Join(('x' * 600000), @(1, 2, 3))).Length }
            Write-Host (f)
        """)

    def test_a_join_of_strings_whose_first_is_null_joins_the_rest(self):
        self._assertDeobfuscatesTo("""
            $s = [string]::Join('-', [string[]]@($null, 'b', 'c'))
            Write-Host "[$s]"
        """, """
            Write-Host '[-b-c]'
        """)

    def test_a_join_of_an_empty_array_is_empty(self):
        for array in ('@()', '[string[]]@()'):
            with self.subTest(array):
                self._assertDeobfuscatesTo(F"""
                    $s = [string]::Join('-', {array})
                    Write-Host "[$s]"
                """, """
                    Write-Host '[]'
                """)

    def test_a_join_of_an_empty_array_a_function_returns_is_empty(self):
        self._assertDeobfuscatesTo("""
            function f { [string]::Join('-', @()) }
            Write-Host "[$(f)]"
        """, """
            Write-Host '[]'
        """)


class TestPs1ASessionDefaultIsNotReadAsNull(TestPs1):

    def test_the_default_error_view_is_not_read_as_null_before_the_script_sets_it(self):
        self._assertDeobfuscatesTo("""
            $s = 'x' + $ErrorView
            Write-Host $s
            $ErrorView = 'CategoryView'
            Write-Host $ErrorView
        """, """
            $s = "x${ErrorView}"
            Write-Host $s
            $ErrorView = 'CategoryView'
            Write-Host $ErrorView
        """)

    def test_the_default_error_view_is_not_read_as_null_in_a_function(self):
        self._assertDeobfuscatesTo("""
            function f { 'x' + $ErrorView }
            Write-Host (f)
        """, """
            function f { "x${ErrorView}" }
            Write-Host (f)
        """)
