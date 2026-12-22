"""
SECURITY: every program here is written out by the module itself and Node runs only those. Nothing
from `samples` may ever be handed to the engine.
"""
from __future__ import annotations

import inspect

from test import TestBase, backlog
from test.lib.scripts.js.run import deobfuscate_source

from refinery.lib.scripts.js.deobfuscation import deobfuscate
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

_A_CONSTRUCTION_UNDER_A_KEY_A_NAME_HOLDS = inspect.cleandoc("""
    var k = "constructor"; ""[k][k]("Array.prototype.join = function () { return 7; }")();
    console.log([1, 2].join());
""")

_A_CONSTRUCTION_UNDER_A_KEY_A_HELPER_IS_HANDED = inspect.cleandoc("""
    function get(o, k) { return o[k]; }
    function inner() { return ' a '.trim(); }
    get(get('', 'constructor'), 'constructor')('String.prototype.trim = function () { return 1; }')();
    console.log(inner());
""")


class TestAKeyALaterPassReveals(TestBase):

    def test_a_later_call_over_the_deobfuscation_changes_nothing(self):
        ast = JsParser(_A_CONSTRUCTION_UNDER_A_KEY_A_NAME_HOLDS).parse()
        deobfuscate(ast)
        printed = JsSynthesizer().convert(ast)
        self.assertEqual((deobfuscate(ast), JsSynthesizer().convert(ast)), (0, printed))

    @backlog
    def test_a_key_a_helper_reads_off_its_parameter_keeps_the_call_of_the_builtin_standing(self):
        self.assertIn("' a '.trim()", deobfuscate_source(_A_CONSTRUCTION_UNDER_A_KEY_A_HELPER_IS_HANDED))
