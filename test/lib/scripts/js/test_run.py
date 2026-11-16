from __future__ import annotations

import unittest.mock

from test import TestBase, backlog
from test.lib.scripts.js.run import folded

from refinery.units.scripting.djs import djs


class TestTheUnitReportsADeobfuscationThatRaises(TestBase):

    def test_an_error_the_deobfuscation_raises_reaches_the_test(self):
        with unittest.mock.patch.object(djs, 'transform', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                folded('console.log(1);')

    def test_an_error_the_trusting_deobfuscation_of_a_node_file_raises_reaches_the_test(self):
        with unittest.mock.patch.object(djs, 'transform', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                folded('console.log(1);', strict=False, commonjs=True, environment='node')

    @backlog
    def test_a_deobfuscation_that_runs_out_of_stack_reaches_the_test(self):
        with unittest.mock.patch.object(djs, 'transform', side_effect=RecursionError):
            with self.assertRaises(RecursionError):
                folded('console.log(1);')
