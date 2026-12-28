from __future__ import annotations

from test import TestBase

from refinery.lib.scripts.win32const import make_win32_environment


class TestWin32Environment(TestBase):

    def test_the_default_environment_names_its_variables_in_alphabetical_order(self):
        names = list(make_win32_environment())
        self.assertEqual(names, sorted(names, key=str.upper))
