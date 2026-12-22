from __future__ import annotations

import inspect

from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.node.oracle import behavior, requires_node
from test.lib.scripts.js.printing import printed

from refinery.lib.scripts.js.deobfuscation.evaluator import JsFunctionEvaluator
from refinery.lib.scripts.js.deobfuscation.unpassed import JsUnpassedParameters

_A_STORED_FUNCTION_WHOSE_TEXT_THE_PROGRAM_PRINTS = inspect.cleandoc(
    """
    function f(p) { if (!p) { p = function () { return 1; }; } return String(p); }
    console.log(f());
    """
)


class TestAParameterNoCallPassesThatAStoreGivesAFunction(TestJsDeobfuscator):

    def test_the_function_the_parameter_is_given_becomes_a_declaration(self):
        self.assertEqual(
            printed(
                """
                function f() {
                  function p() {
                    return 1;
                  }
                  return String(p);
                }
                console.log(f());
                """
            ),
            self._run_transformer(_A_STORED_FUNCTION_WHOSE_TEXT_THE_PROGRAM_PRINTS, JsUnpassedParameters),
        )

    @requires_node
    def test_a_fold_after_the_declaration_prints_the_text_the_program_prints(self):
        source = _A_STORED_FUNCTION_WHOSE_TEXT_THE_PROGRAM_PRINTS
        declared_and_folded = self._run_transformers(source, JsUnpassedParameters, JsFunctionEvaluator)
        self.assertEqual(behavior(source), behavior(declared_and_folded))
