from __future__ import annotations

from typing import Any

from test import TestBase
from test.lib.scripts.js.run import deobfuscate_source

from refinery.lib.scripts import Transformer
from refinery.lib.scripts.js.deobfuscation import deobfuscate
from refinery.lib.scripts.js.deobfuscation.argwrap import JsAssignmentsAsFunctionArgs
from refinery.lib.scripts.js.deobfuscation.constants import JsConstantInlining
from refinery.lib.scripts.js.deobfuscation.deadcode import JsDeadCodeElimination
from refinery.lib.scripts.js.deobfuscation.evaluator import JsFunctionEvaluator
from refinery.lib.scripts.js.deobfuscation.objectfold import JsObjectFold
from refinery.lib.scripts.js.deobfuscation.sequences import JsSequenceStatementSplitting
from refinery.lib.scripts.js.deobfuscation.simplify import JsSimplifications
from refinery.lib.scripts.js.model import JsScript
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer


def parsed_in_normal_form(source: str) -> JsScript:
    ast = JsParser(source).parse()
    JsSequenceStatementSplitting().visit(ast)
    return ast


class TestJsDeobfuscator(TestBase):

    reads_the_normal_form = False

    def _parse(self, source: str) -> JsScript:
        if self.reads_the_normal_form:
            return parsed_in_normal_form(source)
        return JsParser(source).parse()

    def _deobfuscate(self, source: str, **options: Any) -> str:
        return deobfuscate_source(source, **options)

    def _deobfuscate_iterative(self, source: str) -> str:
        ast = JsParser(source).parse()
        for _ in range(100):
            if not deobfuscate(ast):
                break
        return JsSynthesizer().convert(ast)

    def _run_transformer(self, source: str, t: type[Transformer], options: object | None = None):
        ast = self._parse(source)
        instance = t()
        instance.options = options
        instance.visit(ast)
        return JsSynthesizer().convert(ast)

    def _run_transformers(self, source: str, *transformers: type[Transformer]):
        ast = self._parse(source)
        for t in transformers:
            t().visit(ast)
        return JsSynthesizer().convert(ast)

    def _inline(self, source: str) -> str:
        return self._run_transformer(source, JsConstantInlining)

    def _simplify(self, source: str) -> str:
        return self._run_transformer(source, JsSimplifications)

    def _deadcode(self, source: str) -> str:
        return self._run_transformer(source, JsDeadCodeElimination)

    def _objectfold(self, source: str) -> str:
        return self._run_transformer(source, JsObjectFold)

    def _unwrap(self, source: str) -> str:
        return self._run_transformer(source, JsAssignmentsAsFunctionArgs)

    def _evaluate(self, source: str) -> str:
        return self._run_transformer(source, JsFunctionEvaluator)

    def _fold(self, expr: str) -> str:
        return self._evaluate(F'function f() {{ return {expr}; }} var x = f();')
