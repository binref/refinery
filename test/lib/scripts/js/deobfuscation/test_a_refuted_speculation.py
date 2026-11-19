from __future__ import annotations

from test import TestBase
from test.lib.scripts import tree_state

from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.conversions import ConversionSettlement
from refinery.lib.scripts.js.analysis.intrinsics import UnfollowedWriteRefusals
from refinery.lib.scripts.js.deobfuscation import _Run
from refinery.lib.scripts.js.deobfuscation.lzstrings import JsLZStringDecoder
from refinery.lib.scripts.js.model import JsFunctionExpression, JsScript
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

_A_WRITE_UNDER_A_KEY_THE_SPECULATION_DECODES = (
    "var parts = ['fl', 'oor']; Math[parts.join('')] = function () { return 3; };"
    " console.log(Math.floor(1.5), 'a'.toUpperCase());"
)


class TestARefutedSpeculation(TestBase):

    def _settled(self) -> tuple[JsScript, _Run, int]:
        ast = JsParser(_A_WRITE_UNDER_A_KEY_THE_SPECULATION_DECODES).parse()
        options = DeobfuscationOptions()
        settlement = ConversionSettlement()
        refusals = UnfollowedWriteRefusals()
        models = ModelCache(ast, options, settlement, refusals)
        JsLZStringDecoder.read_input(models)
        run = _Run(ast, 5000, models, options, settlement)
        steps = run.to_settlement(0, None)
        self.assertTrue(refusals.refused)
        return ast, run, steps

    def test_leaves_every_node_of_the_tree_as_it_found_it(self):
        ast, run, steps = self._settled()
        before = tree_state(ast)
        printed = JsSynthesizer().convert(ast)
        self.assertEqual(run.assuming_followed_writes(steps, None), steps)
        self.assertEqual(JsSynthesizer().convert(ast), printed)
        self.assertEqual(tree_state(ast), before)

    def test_keeps_the_graph_of_a_function_it_did_not_edit(self):
        ast, run, steps = self._settled()
        function = next(node for node in ast.walk() if isinstance(node, JsFunctionExpression))
        before = run.models.control_flow.graph_of(function)
        self.assertIsNotNone(before)
        self.assertEqual(run.assuming_followed_writes(steps, None), steps)
        self.assertIs(run.models.control_flow.graph_of(function), before)
