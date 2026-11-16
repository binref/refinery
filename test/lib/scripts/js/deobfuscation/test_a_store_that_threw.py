"""
SECURITY: every program here is hand-authored in this file and benign. No sample and no stored
obfuscator fixture may be fed to this.
"""
from __future__ import annotations

from test import TestBase
from test.lib.scripts.js.differential import each_program_still_prints
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.text import a_program


A_STORE_WHOSE_STATEMENT_THREW = {
    a_program("""
        function f() {
          var r;
          try { r = window; } catch (e) {}
          return r || this;
        }
        console.log(f() === globalThis);
        """): 'true\n',
    a_program("""
        try { var a = window, w = 5; } catch (e) {}
        function g() { return w; }
        console.log(g());
        """): 'undefined\n',
    a_program("""
        function f() {
          var g;
          try { g = window; } catch (e) {}
          try { return g.String; } catch (e) { return e.name; }
        }
        console.log(f());
        """): 'TypeError\n',
}


@requires_node
class TestNodePrintsTheSameAboutAStoreWhoseStatementThrew(TestBase):

    def test_a_read_after_the_handler_sees_the_value_from_before_the_store(self):
        each_program_still_prints(self, A_STORE_WHOSE_STATEMENT_THREW)
