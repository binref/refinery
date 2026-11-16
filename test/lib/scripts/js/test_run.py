from __future__ import annotations

import unittest.mock

from test import TestBase, todo
from test.lib.scripts.js.deobfuscation.test_a_table_read_through_an_accessor import (
    deobfuscated_by_the_unit,
)
from test.lib.scripts.js.run import folded

from refinery.units.scripting.djs import djs


class TestTheUnitReportsADeobfuscationThatRaises(TestBase):

    def test_an_error_the_deobfuscation_raises_reaches_the_test_through_the_fold(self):
        with unittest.mock.patch.object(djs, 'transform', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                folded('console.log(1);')

    @todo
    def test_an_error_the_deobfuscation_raises_reaches_the_test_through_the_unit_built_from_switches(self):
        with unittest.mock.patch.object(djs, 'transform', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                deobfuscated_by_the_unit('console.log(1);')
