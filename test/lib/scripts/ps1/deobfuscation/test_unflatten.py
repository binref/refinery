from __future__ import annotations

import unittest
import unittest.mock

from inspect import cleandoc

from test import lines_executed
from test.lib.scripts.ps1.deobfuscation import TestPs1

from refinery.lib.scripts.ps1.analysis import cache
from refinery.lib.scripts.ps1.deobfuscation import Ps1ControlFlowDeflattening
from refinery.lib.scripts.ps1.parser import Ps1Parser


class TestPs1ControlFlowDeflattening(TestPs1):

    def test_linear_chain_shuffled(self):
        code = cleandoc("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                3 { Write-Host $script:c; $s = -1 }
                1 { Write-Host $script:a; $s = 2 }
                0 { $s = 1 }
                2 { Write-Host $script:b; $s = 3 }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertNotIn('while', result)
        lines = [ln.strip() for ln in result.strip().splitlines() if ln.strip()]
        a_idx = next(i for i, ln in enumerate(lines) if '$script:a' in ln)
        b_idx = next(i for i, ln in enumerate(lines) if '$script:b' in ln)
        c_idx = next(i for i, ln in enumerate(lines) if '$script:c' in ln)
        self.assertLess(a_idx, b_idx)
        self.assertLess(b_idx, c_idx)

    def test_statements_between_init_and_loop_preserved(self):
        code = cleandoc("""
            $s = 0
            $keep = Get-Stuff
            while ($s -NE -1) {
              switch ($s) {
                0 { $s = 1 }
                1 { Write-Host $keep; $s = -1 }
                default { break }
              }
            }
        """)
        result = self._apply(code, Ps1ControlFlowDeflattening)
        self.assertEqual(result, cleandoc("""
            $keep = Get-Stuff
            Write-Host $keep
        """))

    def test_data_variable_not_dropped_as_internal(self):
        code = cleandoc("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                0 { $key = 42; $s = 1 }
                1 { Write-Host $key; $s = -1 }
                default { break }
              }
            }
        """)
        result = self._apply(code, Ps1ControlFlowDeflattening)
        self.assertEqual(result, cleandoc("""
            $key = 42
            Write-Host $key
        """))

    def test_conditional_branch_with_join(self):
        code = cleandoc("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                0 { if ($env:OS -Eq $script:val) { $s = 1 } else { $s = 2 } }
                1 { $path = $script:win; $s = 3 }
                2 { $path = $script:nix; $s = 3 }
                3 { Write-Host $path; $s = -1 }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertNotIn('while', result)
        self.assertIn('if', result)
        self.assertIn('Write-Host', result)
        self.assertIn('$script:win', result)
        self.assertIn('$script:nix', result)

    def test_a_branch_whose_arms_only_move_the_state_keeps_its_test(self):
        code = cleandoc("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                0 { if ((Write-Host 'cond') -Eq $null) { $s = 1 } else { $s = 2 } }
                1 { $s = 3 }
                2 { $s = 3 }
                3 { Write-Host 'c'; $s = -1 }
                default { break }
              }
            }
        """)
        self.assertIn("Write-Host 'cond'", self._deobfuscate(code))

    def test_conditional_one_exit_arm(self):
        code = cleandoc("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                0 { if ($script:cond) { $s = 1 } else { $s = -1 } }
                1 { Write-Host $script:msg; $s = -1 }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertIn('if', result)
        self.assertIn('$script:msg', result)

    def test_conditional_with_side_effects_in_branches(self):
        code = cleandoc("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                0 {
                  if ($script:cond) { $script:a = $script:x; $s = 1 }
                  else { $script:b = $script:y; $s = 1 }
                }
                1 { Write-Host $script:result; $s = -1 }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertIn('$script:a = $script:x', result)
        self.assertIn('$script:b = $script:y', result)
        self.assertIn('Write-Host', result)

    def test_loop_with_back_edge(self):
        code = cleandoc("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                0 { $script:i = $script:start; $s = 1 }
                1 { if ($script:i -LT $script:limit) { $s = 2 } else { $s = -1 } }
                2 { Write-Host $script:i; $script:i = $script:i + 1; $s = 1 }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertIn('while', result)
        self.assertIn('$script:i -LT $script:limit', result)

    def test_bailout_nonconstant_state(self):
        code = cleandoc("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                0 { $s = $script:dynamic }
                1 { Write-Host $script:msg; $s = -1 }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertIn('switch', result)
        self.assertIn('while', result)

    def test_nested_conditional_chain(self):
        code = cleandoc("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                0 { if ($script:c1) { $s = 1 } else { $s = 2 } }
                1 { $script:r = $script:a; $s = 3 }
                2 { if ($script:c2) { $s = 4 } else { $s = 5 } }
                4 { $script:r = $script:b; $s = 3 }
                5 { $script:r = $script:c; $s = 3 }
                3 { Write-Host $script:r; $s = -1 }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertIn('$script:c1', result)
        self.assertIn('$script:c2', result)
        self.assertIn('Write-Host', result)

    def test_string_state_ids_ne(self):
        code = cleandoc("""
            $s = "a"
            while ($s -NE "done") {
              switch ($s) {
                "a" { Write-Host $script:x; $s = "b" }
                "b" { Write-Host $script:y; $s = "done" }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertNotIn('while', result)
        lines = [ln.strip() for ln in result.strip().splitlines() if ln.strip()]
        x_idx = next(i for i, ln in enumerate(lines) if '$script:x' in ln)
        y_idx = next(i for i, ln in enumerate(lines) if '$script:y' in ln)
        self.assertLess(x_idx, y_idx)

    def test_string_state_ids_like(self):
        code = cleandoc("""
            $s = "goTo1"
            while ($s -like "goTo*") {
              switch -wildcard ($s) {
                "goTo1" { Write-Host $script:a; $s = "goTo2" }
                "goTo2" { Write-Host $script:b; $s = "halt" }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertNotIn('while', result)
        lines = [ln.strip() for ln in result.strip().splitlines() if ln.strip()]
        a_idx = next(i for i, ln in enumerate(lines) if '$script:a' in ln)
        b_idx = next(i for i, ln in enumerate(lines) if '$script:b' in ln)
        self.assertLess(a_idx, b_idx)

    def test_float_state_ids(self):
        code = cleandoc("""
            $s = 1.5
            while ($s -NE 0.0) {
              switch ($s) {
                1.5 { Write-Host $script:first; $s = 2.5 }
                2.5 { Write-Host $script:second; $s = 0.0 }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertNotIn('while', result)
        lines = [ln.strip() for ln in result.strip().splitlines() if ln.strip()]
        f_idx = next(i for i, ln in enumerate(lines) if '$script:first' in ln)
        s_idx = next(i for i, ln in enumerate(lines) if '$script:second' in ln)
        self.assertLess(f_idx, s_idx)

    def test_a_hexadecimal_state_constant_is_the_value_powershell_gives_it(self):
        # In 5.1, `0xFFFFFFFF` is the Int32 -1: this assignment ends the machine and the case
        # `4294967295` never runs.
        code = cleandoc("""
            $s = 0
            while ($s -ne -1) {
              switch ($s) {
                0 { Write-Host $script:reached; $s = 0xFFFFFFFF }
                4294967295 { Write-Host $script:unreachable; $s = -1 }
                default { break }
              }
            }
        """)
        result = self._apply(code, Ps1ControlFlowDeflattening)
        self.assertEqual(result, 'Write-Host $script:reached')

    def test_a_state_id_too_wide_for_an_integer_is_followed_to_the_case_that_spells_it(self):
        code = cleandoc("""
            $s = 0
            while ($s -ne -1) {
              switch ($s) {
                0 { Write-Host $script:reached; $s = 99999999999999999999 }
                99999999999999999999 { Write-Host $script:x; $s = -1 }
                default { break }
              }
            }
        """)
        self.assertEqual(
            self._apply(code, Ps1ControlFlowDeflattening),
            cleandoc("""
                Write-Host $script:reached
                Write-Host $script:x
            """),
        )

    def test_a_too_wide_state_id_is_left_flattened_or_followed_to_the_case_that_spells_it(self):
        code = cleandoc("""
            $s = 0
            while ($s -ne -1) {
              switch ($s) {
                0 { Write-Host $script:reached; $s = 99999999999999999999 }
                99999999999999999999 { Write-Host $script:x; $s = -1 }
                default { break }
              }
            }
        """)
        followed = cleandoc("""
            Write-Host $script:reached
            Write-Host $script:x
        """)
        self.assertIn(self._apply(code, Ps1ControlFlowDeflattening), (self._apply(code), followed))

    def test_a_loop_whose_exit_condition_is_unevaluable_is_left_flattened(self):
        self._assertUnchanged(cleandoc("""
            $s = 0
            while ($s -ne (Get-Random)) {
              switch ($s) {
                0 {
                  Write-Host $script:first
                  $s = 1
                }
                1 {
                  Write-Host $script:second
                  $s = 0
                }
                default {
                  break
                }
              }
            }
        """), Ps1ControlFlowDeflattening)

    def test_string_state_ids_match(self):
        code = cleandoc("""
            $s = "state_1"
            while ($s -match "^state_") {
              switch -regex ($s) {
                "state_1" { Write-Host $script:msg; $s = "exit" }
                default { break }
              }
            }
        """)
        result = self._deobfuscate(code)
        self.assertNotIn('switch', result)
        self.assertNotIn('while', result)
        self.assertIn('$script:msg', result)


class TestPs1DeflatteningDoesNotRebuildTheModelPerMachine(TestPs1):

    _FEW = 2
    _MANY = 8

    _MACHINE = """
        $s{index} = 0
        while ($s{index} -NE -1) {{
          switch ($s{index}) {{
            0 {{ Write-Host 'a{index}'; $s{index} = 1 }}
            1 {{ Write-Host 'b{index}'; $s{index} = -1 }}
            default {{ break }}
          }}
        }}
    """

    @classmethod
    def _machines(cls, count: int) -> str:
        machine = cleandoc(cls._MACHINE)
        return '\n'.join(machine.format(index=index) for index in range(count))

    @staticmethod
    def _dissolved(count: int) -> str:
        lines = []
        for index in range(count):
            lines.append(F"Write-Host 'a{index}'")
            lines.append(F"Write-Host 'b{index}'")
        return '\n'.join(lines)

    def _models_built(self, count: int) -> int:
        built = 0
        build = cache.build_control_flow_model

        def counted(root, **kwargs):
            nonlocal built
            built += 1
            return build(root, **kwargs)

        script = Ps1Parser(self._machines(count)).parse()
        with unittest.mock.patch.object(cache, 'build_control_flow_model', counted):
            Ps1ControlFlowDeflattening().visit(script)
        return built

    def test_every_machine_in_the_body_is_dissolved(self):
        for count in (self._FEW, self._MANY):
            with self.subTest(machines=count):
                self.assertEqual(
                    self._apply(self._machines(count), Ps1ControlFlowDeflattening),
                    self._dissolved(count),
                )

    def test_the_models_built_are_the_same_for_two_machines_and_for_eight(self):
        self.assertEqual(self._models_built(self._MANY), self._models_built(self._FEW))

    def test_the_work_of_dissolving_every_machine_of_a_body_grows_linearly(self):
        def work(count: int) -> int:
            script = Ps1Parser(self._machines(count)).parse()
            return lines_executed(lambda: Ps1ControlFlowDeflattening().visit(script))

        self.assertWorkGrowsLinearly(work, 10)


class TestPs1DeflatteningStartsFromTheValueTheLoopReads(TestPs1):

    def _assertLeftFlattened(self, code: str):
        code = cleandoc(code)
        self.assertEqual(self._apply(code, Ps1ControlFlowDeflattening), self._apply(code))

    def test_a_seed_a_loop_in_between_overwrites_is_not_the_one_the_machine_starts_from(self):
        self._assertLeftFlattened("""
            $b = 0
            foreach ($i in 1) { $b = 1 }
            while ($b -ne 2) {
              switch ($b) {
                0 { Write-Host 'zero'; $b = 2 }
                1 { Write-Host 'one'; $b = 2 }
              }
            }
        """)

    def test_a_seed_a_counting_loop_in_between_advances_is_not_the_one_the_machine_starts_from(self):
        self._assertLeftFlattened("""
            $s = 1
            while ($s -lt 3) { $s++ }
            while ($s -ne 0) {
              switch ($s) {
                1 { Write-Host 'one'; $s = 0 }
                3 { Write-Host 'three'; $s = 0 }
              }
            }
        """)

    def test_a_later_machine_does_not_start_from_the_seed_of_an_earlier_one(self):
        for exit_test, entry, last, second_test in (
            ('$s -ne 0', '1', '0', '$s -ne 0'),
            ('$s -gt 0', '1', '0', '$s -gt 0'),
            ('$s -ne -1', '1', '-1', '$s -gt 0'),
            ('$s -ne 9', '1', '9', '$s -ne 0'),
        ):
            with self.subTest(exit_test=exit_test, second_test=second_test):
                self._assertLeftFlattened(F"""
                    $s = {entry}
                    while ({exit_test}) {{
                      switch ($s) {{
                        1 {{ Write-Host 'a'; $s = 2 }}
                        2 {{ Write-Host 'b'; $s = {last} }}
                      }}
                    }}
                    while ({second_test}) {{
                      switch ($s) {{
                        1 {{ Write-Host 'c'; $s = 0 }}
                      }}
                    }}
                    Write-Host 'end'
                """)

    def test_a_machine_whose_state_a_later_statement_reads_is_left_flattened(self):
        self._assertLeftFlattened("""
            $s = 0
            while ($s -NE -1) {
              switch ($s) {
                0 { Write-Host 'a'; $s = -1 }
                default { break }
              }
            }
            Write-Host $s
        """)

    def test_a_machine_whose_state_a_function_called_after_it_reads_is_left_flattened(self):
        self._assertLeftFlattened("""
            function show { Write-Host $s }
            $s = 0
            while ($s -ne 2) {
              switch ($s) {
                0 { Write-Host 'a'; $s = 1 }
                1 { Write-Host 'b'; $s = 2 }
              }
            }
            show
        """)

    def test_a_machine_whose_state_name_holds_a_colon_is_left_flattened_where_a_called_function_reads_it(self):
        self._assertLeftFlattened("""
            function show { Write-Host ${variable:a:b} }
            ${local:a:b} = 0
            while (${local:a:b} -ne 2) {
              switch (${local:a:b}) {
                0 { Write-Host 'a'; ${local:a:b} = 1 }
                1 { Write-Host 'b'; ${local:a:b} = 2 }
              }
            }
            show
        """)

    def test_a_machine_whose_state_name_holds_a_colon_is_left_flattened_where_a_later_statement_reads_it(self):
        self._assertLeftFlattened("""
            ${local:a:b} = 0
            while (${local:a:b} -ne 2) {
              switch (${local:a:b}) {
                0 { Write-Host 'a'; ${local:a:b} = 1 }
                1 { Write-Host 'b'; ${local:a:b} = 2 }
              }
            }
            Write-Host ${local:a:b}
        """)

    def test_a_machine_whose_state_name_holds_a_colon_is_left_flattened_where_its_own_statements_read_it(self):
        self._assertLeftFlattened("""
            ${local:a:b} = 0
            while (${local:a:b} -ne 2) {
              switch (${local:a:b}) {
                0 { Write-Host ${variable:a:b}; ${local:a:b} = 1 }
                1 { Write-Host 'b'; ${local:a:b} = 2 }
              }
            }
        """)

    def test_a_seed_of_a_name_holding_a_colon_a_store_in_between_overwrites_is_not_where_the_machine_starts(self):
        self._assertLeftFlattened("""
            ${local:a:b} = 0
            ${local:a:b} = Get-Random -Maximum 2
            while (${local:a:b} -ne 2) {
              switch (${local:a:b}) {
                0 { Write-Host 'a'; ${local:a:b} = 1 }
                1 { Write-Host 'b'; ${local:a:b} = 2 }
              }
            }
        """)

    def test_a_machine_whose_state_name_holds_a_colon_is_dissolved_where_nothing_else_reads_it(self):
        self.assertEqual(self._apply(cleandoc("""
            ${local:a:b} = 0
            while (${local:a:b} -ne 2) {
              switch (${local:a:b}) {
                0 { Write-Host 'a'; ${local:a:b} = 1 }
                1 { Write-Host 'b'; ${local:a:b} = 2 }
              }
            }
            Write-Host 'end'
        """), Ps1ControlFlowDeflattening), cleandoc("""
            Write-Host 'a'
            Write-Host 'b'
            Write-Host 'end'
        """))

    def test_a_seed_a_function_called_in_between_may_overwrite_is_not_the_one_the_machine_starts_from(self):
        self._assertLeftFlattened("""
            function bump { $script:s = 1 }
            $s = 0
            bump
            while ($s -ne 2) {
              switch ($s) {
                0 { Write-Host 'a'; $s = 1 }
                1 { Write-Host 'b'; $s = 2 }
              }
            }
        """)

    def test_a_machine_whose_state_the_next_pass_of_a_loop_reads_before_the_seed_is_left_flattened(self):
        self._assertLeftFlattened("""
            foreach ($k in 1, 2) {
              Write-Host $s
              $s = 0
              while ($s -ne 2) {
                switch ($s) {
                  0 { Write-Host 'a'; $s = 1 }
                  1 { Write-Host 'b'; $s = 2 }
                }
              }
            }
        """)

    def test_two_machines_sharing_their_state_in_the_body_of_a_loop_are_both_dissolved(self):
        output = self._deobfuscate(cleandoc("""
            foreach ($k in 1, 2) {
              $s = 1
              while ($s -ne 0) {
                switch ($s) {
                  1 { Write-Host 'a'; $s = 0 }
                }
              }
              $s = 1
              while ($s -ne 0) {
                switch ($s) {
                  1 { Write-Host 'b'; $s = 0 }
                }
              }
            }
        """))
        self.assertNotIn('switch', output)

    def test_two_machines_with_seeds_of_their_own_are_both_dissolved(self):
        self.assertEqual(self._deobfuscate(cleandoc("""
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { Write-Host 'a'; $s = 2 }
                2 { Write-Host 'b'; $s = 0 }
              }
            }
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { Write-Host 'c'; $s = 0 }
              }
            }
            Write-Host 'end'
        """)), cleandoc("""
            Write-Host 'a'
            Write-Host 'b'
            Write-Host 'c'
            Write-Host 'end'
        """))


class TestPs1DeflatteningKeepsWhatTheMachineDoesAfterALoop(TestPs1):

    def test_the_state_a_flag_loop_exits_to_still_runs(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { $ok = 0; $s = 2 }
                2 { if ($ok -eq 0) { $s = 3 } else { $s = 4 } }
                3 { Write-Host 'download'; $ok = 1; $s = 2 }
                4 { Write-Host 'run payload'; $s = 0 }
              }
            }
        """))
        self.assertIn("'run payload'", output)


class TestPs1DeflatteningRunsWhatFollowsALoopOnlyOnTheWaysThatReachIt(TestPs1):

    def test_a_loop_body_that_may_leave_through_the_state_after_the_loop_is_kept(self):
        self._assertKept("""
            $x = Read-Host
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { $c = 1; $s = 2 }
                2 { if ($c -eq 1) { $s = 3 } else { $s = 5 } }
                3 { Write-Host 'body'; if ($x -eq 5) { $s = 4 } else { $c = 0; $s = 5 } }
                4 { $c = 0; $s = 2 }
                5 { Write-Host 'after'; $s = 0 }
              }
            }
        """)

    def test_a_branch_that_leaves_the_machine_does_not_run_what_the_other_branch_reaches(self):
        self._assertKept("""
            $x = Read-Host
            $y = Read-Host
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { if ($x -eq 5) { $s = 2 } else { $s = 3 } }
                2 { Write-Host 'two'; $s = 4 }
                3 { Write-Host 'three'; if ($y -eq 1) { $s = 4 } else { $s = 0 } }
                4 { Write-Host 'four'; $s = 0 }
              }
            }
        """)


class TestPs1DeflatteningDecidesOnlyAConditionWhoseValueItHolds(TestPs1):

    def test_a_condition_reading_a_local_name_the_machine_does_not_hold_is_not_decided(self):
        self._assertDeobfuscatesTo("""
            $i = [int]$args[0]
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { if ($local:i -lt 3) { $s = 2 } else { $s = 0 } }
                2 { Write-Host body; $i = 5; $s = 1 }
              }
            }
        """, """
            $i = [int]$args[0]
            while ($local:i -lt 3) {
              Write-Host body
              $i = 5
            }
        """)

    def test_a_condition_that_stores_is_not_decided_without_its_store(self):
        self._assertKept("""
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { $f = 1; $s = 2 }
                2 { if ($f -eq 1) { $s = 6 } else { $s = 0 } }
                6 { $k = 0; $s = 3 }
                3 { if ($k++ -ge 0) { $s = 5 } else { $s = 5 } }
                5 { if ($k -eq 1) { Write-Host 'one'; $f = 0; $s = 4 } else { Write-Host 'zero'; $f = 0; $s = 4 } }
                4 { $s = 2 }
              }
            }
        """)


class TestPs1DeflatteningComparesValuesAsTheHostDoes(TestPs1):

    def test_a_string_is_equal_to_its_spelling_in_another_case(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { $k = 0; $s = 2 }
                2 { if ($k -lt 1) { $t = 'a'; $s = 3 } else { $s = 0 } }
                3 { if ($t -eq 'A') { $s = 4 } else { $s = 5 } }
                4 { Write-Host 'upper'; $k = 1; $s = 6 }
                5 { Write-Host 'lower'; $k = 1; $s = 6 }
                6 { $s = 2 }
              }
            }
        """))
        self.assertIn("'upper'", output)


class TestPs1DeflatteningMovesAClauseOutOfTheSwitchOnlyWhereItMeansTheSameThere(TestPs1):

    def test_a_switch_that_matches_by_regex_is_not_read_as_matching_by_value(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 'x'
            while ($s -ne 'z') {
              switch -regex ($s) {
                'x' { Write-Host X; $s = 'ab'; break }
                'a' { Write-Host A; $s = 'z'; break }
                'ab' { Write-Host AB; $s = 'z'; break }
              }
            }
        """))
        self.assertTrue('switch' in output.lower() or 'AB' not in output)

    def test_a_switch_that_matches_by_wildcard_is_not_read_as_matching_by_value(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 'x'
            while ($s -ne 'z') {
              switch -wildcard ($s) {
                'x' { Write-Host X; $s = 'ab'; break }
                'a*' { Write-Host A; $s = 'z'; break }
                'ab' { Write-Host AB; $s = 'z'; break }
              }
            }
        """))
        self.assertTrue('switch' in output.lower() or 'AB' not in output)

    def test_a_clause_reading_the_value_the_switch_binds_stays_in_the_switch(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { Write-Host "item $_"; $s = 2 }
                2 { Write-Host "item $PSItem"; $s = 0 }
              }
            }
        """))
        self.assertTrue('switch' in output.lower() or ('item 1' in output and 'item 2' in output))

    def test_a_break_inside_a_clause_does_not_become_a_break_of_the_script(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $n = 0
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { Write-Host a; $s = 2 }
                2 { $n++; if ($n -lt 3) { break }; Write-Host "n=$n"; $s = 0 }
              }
            }
            Write-Host done
        """))
        self.assertTrue('switch' in output.lower() or 'break' not in output.lower())

    def test_two_clauses_for_one_state_both_run(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { Write-Host A; $s = 2 }
                1 { Write-Host B; $s = 0 }
                2 { Write-Host C; $s = 0 }
              }
            }
        """))
        self.assertTrue('switch' in output.lower() or ('Write-Host A' in output and 'Write-Host B' in output))

    def test_a_state_set_to_null_is_not_the_clause_for_zero(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 1
            while ($s -ne 5) {
              switch ($s) {
                1 { Write-Host a; $s = $null }
                0 { Write-Host zero; $s = 5 }
                default { Write-Host none; $s = 5 }
              }
            }
        """))
        self.assertTrue('switch' in output.lower() or 'zero' not in output)


class TestPs1DeflatteningKeepsWhatTheRecoveredCodeReads(TestPs1):

    def test_a_block_reading_the_state_variable_keeps_its_value(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { Write-Host "state $s"; $s = 2 }
                2 { Write-Host "state $s"; $s = 0 }
              }
            }
        """))
        self.assertTrue('while' in output.lower() or ('state 1' in output and 'state 2' in output))

    def test_a_variable_the_loop_counts_with_keeps_its_value_after_the_machine(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { $k = 0; $s = 2 }
                2 { if ($k -lt 2) { $s = 3 } else { $s = 4 } }
                3 { Write-Host 'x'; $s = 5 }
                5 { if ($k -eq 0) { $k = 1; $s = 6 } else { $k = 2; $s = 6 } }
                6 { $s = 2 }
                4 { Write-Host "k=$k"; $s = 0 }
              }
            }
            Write-Host "after k=$k"
        """))
        self.assertRegex(output, r'after k=2|\$k\s*=')

    def test_a_flag_read_after_the_machine_keeps_its_value(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { $f = $false; $s = 2 }
                2 { if ($f) { $s = 0 } else { $s = 3 } }
                3 { Write-Host 'body'; $f = $true; $s = 2 }
              }
            }
            Write-Host "f=$f"
        """))
        self.assertRegex(output, r'f=True|\$f\s*=')

    def test_a_statement_an_unrolled_loop_repeats_keeps_its_last_store(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $y = Read-Host
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { $k = 0; $s = 2 }
                2 { if ($k -lt 3) { $s = 3 } else { $s = 0 } }
                3 { $x = $y; Write-Host "x"; $s = 4 }
                4 { if ($k -eq 0) { $k = 1; $s = 6 } else { $s = 5 } }
                5 { if ($k -eq 1) { $k = 2; $s = 6 } else { $k = 3; $s = 6 } }
                6 { $s = 2 }
              }
            }
            Write-Host "x=$x"
        """))
        self.assertRegex(output, r'\$x\s*=')

    def test_a_loop_whose_first_test_is_unknown_is_not_entered_unconditionally(self):
        output = self._deobfuscate_iterative(cleandoc("""
            $i = [int]$args[0]
            $s = 1
            while ($s -ne 0) {
              switch ($s) {
                1 { if ($i -lt 3) { $s = 2 } else { $s = 0 } }
                2 { Write-Host body; $i = 5; $s = 1 }
              }
            }
        """))
        self.assertIn('-lt', output.lower())
