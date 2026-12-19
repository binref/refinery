"""
Run the deobfuscator over a hand-written program and return the text it writes:
`deobfuscate_source` calls the library once, `folded` runs the unit `refinery.djs`, which
repeats that call until nothing changes, and `deobfuscate_within` calls the library in a
process of its own that is stopped after a deadline. `deobfuscate_with_only` makes one call of the
library over a tree with a pipeline of nothing but the passes it is given, among which
`editing_once` makes one edit; `lines_of_a_first_run` counts the work of one such call,
`lines_of_a_later_run` the work of the run after such an edit, such as `making_small_return_zero`
makes in `A_SMALL_FUNCTION`, and `a_later_run_and_one_from_scratch` gives what that run writes
beside what a call on the edited text writes.
"""
from __future__ import annotations

import subprocess
import sys

from pathlib import Path
from types import ModuleType
from typing import Any, Callable

from test import lines_executed
from test.lib.scripts.js.printing import body_replaced, declarator_named
from test.lib.scripts.keptcheck import checks

from refinery.lib.scripts import Transformer
from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.deobfuscation import _Run, deobfuscate
from refinery.lib.scripts.js.model import JsFunctionExpression, JsScript
from refinery.lib.scripts.js.options import DeobfuscationOptions, ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
from refinery.lib.scripts.pipeline import DeobfuscationPipeline, TransformerGroup
from refinery.units.scripting.djs import djs


def deobfuscate_source(source: str, **options: Any) -> str:
    """
    The text one call of `refinery.lib.scripts.js.deobfuscation.deobfuscate` writes for *source*,
    with *options* passed on to it. `test.lib.scripts.js.node.oracle.behavior` runs a snippet as
    a CommonJS file, where a top-level declaration stays inside the file, so a snippet whose
    output depends on that compares with its deobfuscation only under the *execution* `commonjs`
    or `module`.
    """
    ast = JsParser(source).parse()
    deobfuscate(ast, **options)
    return JsSynthesizer().convert(ast)


def deobfuscate_with_only(
    ast: JsScript,
    *transformers: type[Transformer],
    options: DeobfuscationOptions | None = None,
) -> JsScript:
    """
    Make one call of the deobfuscator over *ast* whose pipeline is the one group of *transformers*,
    under *options*, the trusting ones by default, and return *ast*.
    """
    pipeline = DeobfuscationPipeline([TransformerGroup('probe', *transformers)])
    _Run.over(ast, options or DeobfuscationOptions(trust_eval=True), pipeline=pipeline).deobfuscated(None)
    return ast


def editing_once(edit: Callable[[JsScript], None] | None) -> type[Transformer]:
    """
    A pass for `deobfuscate_with_only` that makes *edit* to the program the first time it runs and
    nothing afterwards, or nothing at all where *edit* is `None`.
    """
    class EditingOnce(Transformer):
        done = edit is None

        def visit_JsScript(self, node: JsScript):
            if not EditingOnce.done:
                EditingOnce.done = True
                assert edit is not None
                edit(node)
                self.mark_changed()
            return None

    return EditingOnce


def a_later_run_and_one_from_scratch(
    source: str,
    edit: Callable[[JsScript], None],
    *transformers: type[Transformer],
) -> tuple[str, str, str]:
    """
    Three texts for *source* and a pipeline of *transformers* (`deobfuscate_with_only`): the text a
    call leaves once *edit* is made to what it wrote, what a second call on that tree writes, and
    what a call on the edited text, parsed anew, writes.
    """
    synthesizer = JsSynthesizer()
    ast = deobfuscate_with_only(JsParser(source).parse(), *transformers)
    edit(ast)
    edited = synthesizer.convert(ast)
    later = synthesizer.convert(deobfuscate_with_only(ast, *transformers))
    fresh = synthesizer.convert(deobfuscate_with_only(JsParser(edited).parse(), *transformers))
    return edited, later, fresh


def deobfuscate_for_node(source: str) -> str:
    """
    The text `deobfuscate_source` writes for *source* as a CommonJS file that Node runs.
    """
    return deobfuscate_source(source, execution=ExecutionModel.commonjs, environment=HostEnvironment.node)


def folded(
    source: str | bytes,
    *,
    strict: bool = True,
    module: bool = False,
    commonjs: bool = False,
    environment: HostEnvironment | str = HostEnvironment.universal,
    entrypoints: tuple[str, ...] = (),
    loaded: bool = False,
) -> str:
    """
    The text the unit `refinery.djs` writes for *source* under the switches of the same names.
    """
    unit = djs(
        *entrypoints,
        module=module,
        commonjs=commonjs,
        environment=environment,
        loaded=loaded,
        strict=strict,
    )
    data = source.encode('utf8') if isinstance(source, str) else source
    return data | unit | str


def folded_expression(expression: str, environment: HostEnvironment | str = HostEnvironment.universal) -> str:
    """
    The text `folded` writes for *expression* where the program only prints it.
    """
    printed = folded(F'console.log({expression});', environment=environment)
    return printed.removeprefix('console.log(').removesuffix(');')


_DEOBFUSCATE_IN_CHILD = R'''
import sys
sys.path.insert(0, sys.argv[1])
from test.lib.scripts.js.run import deobfuscate_source
source = sys.stdin.buffer.read().decode('utf-8')
sys.stdout.buffer.write(deobfuscate_source(source).encode('utf-8'))
'''


class DeobfuscationFailed(Exception):
    pass


def deobfuscate_within(source: str, seconds: float, *, without_asserts: bool = False) -> str | None:
    root = Path(__file__).resolve().parents[4]
    flags = ['-O'] if without_asserts else []
    with subprocess.Popen(
        [sys.executable, *flags, '-c', _DEOBFUSCATE_IN_CHILD, str(root)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        try:
            out, err = child.communicate(source.encode('utf-8'), timeout=seconds)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            return None
        except BaseException:
            child.kill()
            raise
    if child.returncode != 0:
        raise DeobfuscationFailed(err.decode('utf-8', 'replace'))
    return out.decode('utf-8')


def lines_of_a_first_run(source: str, transformer: type[Transformer], *modules: ModuleType) -> int:
    """
    How many lines of *modules*, of every module of refinery where none is given, one call of the
    library with a pipeline of *transformer* alone runs on *source*, with no check of the test suite
    on (`test.lines_executed`), after a call on another parse of it imported what the call needs.
    """
    def call() -> int:
        ast = JsParser(source).parse()
        return lines_executed(lambda: deobfuscate_with_only(ast, transformer), *modules)

    with checks(on=False):
        call()
        return call()


def lines_of_a_later_run(
    source: str,
    located: Callable[[JsScript], Callable[[], None]],
    transformer: type[Transformer],
    *modules: ModuleType,
) -> int:
    """
    How many lines of *modules*, of every module of refinery where none is given, one call of the
    library with a pipeline of *transformer* alone runs on *source* beyond the lines the same call
    runs without the edit *located* gives for the tree, made once between two runs of the pass
    (`editing_once`, `test.lines_executed`), with no check of the test suite on: the work the runs
    after the edit spend on what it touched and on whatever else they look at again.
    """
    def call(editing: bool) -> int:
        ast = JsParser(source).parse()
        edit = located(ast)
        passes = (transformer, editing_once((lambda _: edit()) if editing else None))
        return lines_executed(lambda: deobfuscate_with_only(ast, *passes), *modules)

    with checks(on=False):
        call(True)
        return call(True) - call(False)


A_SMALL_FUNCTION = 'var small = function () { var y = 1; y = y + 1; return y; };'


def making_small_return_zero(ast: JsScript) -> Callable[[], None]:
    """
    The edit of the function `A_SMALL_FUNCTION` declares in *ast*, for `lines_of_a_later_run`: its
    body made to return zero.
    """
    small = declarator_named(ast, 'small').init
    assert isinstance(small, JsFunctionExpression)
    return lambda: body_replaced(small, 'var y = 1; return 0;')
