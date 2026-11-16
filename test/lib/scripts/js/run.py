"""
Run the deobfuscator over a hand-written program and return the text it writes:
`deobfuscate_source` calls the library once, `folded` runs the unit `refinery.djs`, which
repeats that call until nothing changes, and `deobfuscate_within` calls the library in a
process of its own that is stopped after a deadline.
"""
from __future__ import annotations

import subprocess
import sys

from pathlib import Path
from typing import Any

from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.deobfuscation import deobfuscate
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer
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


def folded(
    source: str,
    *,
    strict: bool = True,
    module: bool = False,
    commonjs: bool = False,
    environment: HostEnvironment = HostEnvironment.universal,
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
        environment=environment.name,
        loaded=loaded,
        strict=strict,
    )
    return source.encode('utf8') | unit | str


_DEOBFUSCATE_IN_CHILD = R'''
import sys
sys.path.insert(0, sys.argv[1])
from test.lib.scripts.js.run import deobfuscate_source
source = sys.stdin.buffer.read().decode('utf-8')
sys.stdout.buffer.write(deobfuscate_source(source).encode('utf-8'))
'''


class DeobfuscationFailed(Exception):
    pass


def deobfuscate_within(source: str, seconds: float) -> str | None:
    root = Path(__file__).resolve().parents[4]
    with subprocess.Popen(
        [sys.executable, '-c', _DEOBFUSCATE_IN_CHILD, str(root)],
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
