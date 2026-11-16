"""
Run hand-written JavaScript in Node.js and report what it prints, throws or evaluates to, so that
the engine decides whether a snippet and its deobfuscation behave alike.

SECURITY: this executes JavaScript in Node.js. It must only ever be given benign, hand-authored
snippets. Never point it at the repository's malware test corpus or any untrusted sample — executing
those is forbidden.
"""
from __future__ import annotations

import functools
import json
import os
import subprocess
import tempfile
import unittest

from enum import Enum
from pathlib import Path
from typing import Mapping, Sequence

from samples import refuse_script_host_near_a_sample
from test.lib.scripts.js.node.answers import ask
from test.lib.scripts.js.node.process import (
    NODE_TIMEOUT,
    node_environment,
    node_executable,
)
from test.lib.scripts.js.text import a_program


Behavior = tuple[str, str | None]

requires_node = unittest.skipIf(node_executable() is None, 'node.js is not available')


def node_reads_as_a_program(source: str) -> bool:
    """
    Whether `node --check` accepts the syntax of *source*; Node does not run it. A test that decoded
    a sample is refused, even for a snippet Node checked before.
    """
    refuse_script_host_near_a_sample('node')
    return _node_checks(source)


@functools.lru_cache(maxsize=None)
def _node_checks(source: str) -> bool:
    executable = node_executable()
    if executable is None:
        raise RuntimeError('node.js is not available')
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'snippet.js'
        path.write_text(source, encoding='utf8', newline='')
        completed = subprocess.run(
            [executable, '--check', str(path)],
            capture_output=True,
            env=node_environment(),
        )
    return completed.returncode == 0


def _as_global_script(
    source: str,
    calls: tuple[str, ...],
    handlers: tuple[str, ...],
    prelude: str = '',
) -> str:
    """
    Node's `vm` runs *source* as a classic script: a top-level `var` or function declaration becomes
    a property of `globalThis`, and a top-level `let`, `const` or `class` a binding of the global
    scope that every later script sees, which may load a module with `import()` where Node has the
    loader for it; without one the script still runs and only its `import()` throws. Each name in
    *calls* is then called by a script of its own, which finds it as a page's event handler
    attribute or a later script does, and called once more as the property of `globalThis` where
    that property holds something else, as it does for a top-level `let`. Each name in *handlers*
    is called as that property only, as a window calls its `onload`. Run directly, the file is a
    CommonJS file, whose top-level declarations stay inside it.
    """
    lines = [prelude] if prelude else []
    lines.append(
        'const runAsAScript = (vm => code => vm.runInThisContext(code, vm.constants === undefined'
        ' ? {} : {importModuleDynamically: vm.constants.USE_MAIN_CONTEXT_DEFAULT_LOADER}))'
        '(require("vm"));'
    )
    lines.append(F'runAsAScript({json.dumps(source)});')
    for name in calls:
        call = json.dumps(F'typeof {name} === "function" ? {name}() : undefined')
        value = json.dumps(F'typeof {name} === "undefined" ? undefined : {name}')
        lines.append(F'console.log({json.dumps(name)} + "=" + JSON.stringify(runAsAScript({call})));')
        lines.append(F'if (runAsAScript({value}) !== globalThis[{json.dumps(name)}])')
        lines.append(F'  {_property_call(name, F"globalThis.{name}")}')
    for name in handlers:
        lines.append(_property_call(name, name))
    return '\n'.join(lines)


def _property_call(name: str, label: str) -> str:
    key = json.dumps(name)
    return (
        F'console.log({json.dumps(label)} + "=" + JSON.stringify('
        F'typeof globalThis[{key}] === "function" ? globalThis[{key}]() : undefined));'
    )


def host_behavior(
    source: str,
    *,
    calls: tuple[str, ...] = (),
    handlers: tuple[str, ...] = (),
    prelude: str = '',
    timeout: float = NODE_TIMEOUT,
) -> Behavior:
    """
    The observable behavior of *source* run as a classic global script, including the results of the
    host calling each name in *calls* and each handler in *handlers* once loading finishes. The host
    code *prelude* runs before the script. Same return shape as `behavior`.
    """
    return behavior(_as_global_script(source, calls, handlers, prelude), timeout=timeout)


def behavior(
    source: str,
    *,
    module: bool = False,
    timeout: float = NODE_TIMEOUT,
    fresh: bool = False,
) -> Behavior:
    """
    Run *source* in Node.js as a CommonJS file, or as an ES module with *module*, and return what it
    prints and the type of the error it ended in, or `None` when it ended without one. The message
    of the error is dropped, since a rewrite that keeps the meaning may still change it.

    Node's answer for a snippet is remembered; *fresh* asks Node again.
    """
    return module_graph_behavior(
        {'snippet.mjs' if module else 'snippet.js': source},
        'snippet.mjs' if module else 'snippet.js',
        timeout=timeout,
        fresh=fresh,
    )


def module_graph_behavior(
    files: Mapping[str, str],
    entry: str,
    *,
    timeout: float = NODE_TIMEOUT,
    fresh: bool = False,
) -> Behavior:
    """
    What running *entry* prints and the type of the error it ended in, as `behavior` reports them,
    with every file of *files* written beside it under its key. The extension of a key decides
    whether Node reads that file as a CommonJS file or as an ES module.

    Node's answers are remembered and may be kept for later runs. A test asking whether two runs of
    one program agree passes *fresh*, which asks Node again and keeps nothing.
    """
    return ask(tuple(sorted(files.items())), entry, timeout, fresh=fresh)


_CODE_UNIT_ENCODER = R'''
function enc(x) {
  if (x === undefined) return 'undefined';
  if (x === null) return 'null';
  if (typeof x === 'number') return Object.is(x, -0) ? '-0' : String(x);
  if (typeof x === 'boolean') return String(x);
  if (typeof x === 'function') return 'function';
  if (typeof x === 'symbol') return 'symbol';
  if (typeof x === 'string')
    return 'S[' + Array.from({length: x.length}, function (_, i) {
      return x.charCodeAt(i);
    }).join(',') + ']';
  if (Array.isArray(x)) return 'A[' + x.map(enc).join(',') + ']';
  return 'O' + Object.prototype.toString.call(x);
}
'''


def code_units(expressions: Sequence[str], *, timeout: float = NODE_TIMEOUT) -> list[str]:
    """
    Node's value for each of *expressions*, as `_CODE_UNIT_ENCODER` spells it: a string as the list
    of its UTF-16 code units, so that two spellings of one string give the same answer.

    All of *expressions* run in one scope and in order, so each must be free of effects.
    """
    probes = '\n'.join(F'console.log(enc({expression}));' for expression in expressions)
    stdout, error = behavior(F'{_CODE_UNIT_ENCODER}\n{probes}\n', timeout=timeout)
    if error is not None:
        raise RuntimeError(F'node refused one of {len(expressions)} expressions: {error}')
    return stdout.splitlines()


class JsEvaluation(str, Enum):
    """
    How `completion_values` hands a program to Node: `EVAL` as the argument of an indirect `eval`,
    `SCRIPT` as a whole script.
    """
    EVAL = 'eval'
    SCRIPT = 'script'


_COMPLETION_DRIVER = R'''
const fs = require('fs');
const vm = require('vm');

function named(x) {
  if (x === undefined) return 'undefined';
  if (x === null) return 'null';
  if (typeof x === 'number') return Object.is(x, -0) ? '-0' : String(x);
  if (typeof x === 'bigint') return String(x) + 'n';
  if (typeof x === 'boolean') return String(x);
  if (typeof x === 'string') return JSON.stringify(x);
  if (typeof x === 'function') return 'function';
  if (typeof x === 'symbol') return 'symbol';
  if (Object.prototype.toString.call(x) === '[object Error]') return x.name;
  return Object.prototype.toString.call(x);
}

function evaluated(source, host) {
  const context = vm.createContext({});
  try {
    if (host === 'eval') {
      return named(vm.runInContext('(0, eval)(' + JSON.stringify(source) + ')', context));
    }
    return named(vm.runInContext(source, context));
  } catch (error) {
    return 'throw ' + named(error);
  }
}

function report(request) {
  const values = request.programs.map(function (source) {
    return evaluated(source, request.host);
  });
  fs.writeFileSync(request.report, JSON.stringify(values), 'utf8');
}
'''


def completion_values(
    programs: Sequence[str],
    evaluation: JsEvaluation = JsEvaluation.EVAL,
    *,
    timeout: float = NODE_TIMEOUT,
) -> list[str]:
    """
    The value each of *programs* evaluates to under *evaluation*, each in a context of its own, as
    `_COMPLETION_DRIVER` names it; a program that throws gives `throw` and the name of what it
    threw.
    """
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, 'values.json')
        request = json.dumps({
            'programs': list(programs),
            'host': evaluation.value,
            'report': path,
        })
        _, error = behavior(F'{_COMPLETION_DRIVER}\nreport({request});\n', timeout=timeout, fresh=True)
        if error is not None:
            raise RuntimeError(F'node refused a table of {len(programs)} programs: {error}')
        with open(path, 'r', encoding='utf-8') as stream:
            return json.load(stream)


#: The string form of the `setTimeout` of a browser, which Node refuses: the HTML standard runs the
#: string as a classic script of the global scope when the timer fires. A function is scheduled
#: with every argument the call passes.
STRING_TIMERS = a_program("""
    (function () {
      var setTimeoutOfNode = setTimeout;
      globalThis.setTimeout = function (code, ...rest) {
        return setTimeoutOfNode(typeof code === 'string' ? function () {
          require('vm').runInThisContext(code);
        } : code, ...rest);
      };
    })();
    """)


#: The attributes of a browser window the entries observe, installed on the global object with the
#: behavior the HTML standard gives each.
WINDOW_ATTRIBUTES = a_program("""
    (function () {
      Object.setPrototypeOf(globalThis, Object.create(Object.getPrototypeOf(globalThis), {
        TEMPORARY: { value: 0, enumerable: true }
      }));
      Object.defineProperty(globalThis, 'window', {
        get: function () { return globalThis; }
      });
      Object.defineProperty(globalThis, 'top', {
        get: function () { return globalThis; }
      });
      var history = { length: 1 };
      Object.defineProperty(globalThis, 'history', {
        get: function () { return history; },
        configurable: true
      });
      var name = '';
      var status = '';
      var onload = null;
      Object.defineProperty(globalThis, 'name', {
        get: function () { return name; },
        set: function (v) { name = String(v); },
        configurable: true
      });
      Object.defineProperty(globalThis, 'status', {
        get: function () { return status; },
        set: function (v) { status = String(v); },
        configurable: true
      });
      Object.defineProperty(globalThis, 'location', {
        get: function () {
          return { href: 'https://example.test/', toString: function () { return this.href; } };
        },
        set: function (v) { console.log('navigate ' + String(v)); }
      });
      Object.defineProperty(globalThis, 'onload', {
        get: function () { return onload; },
        set: function (v) { onload = typeof v === 'function' ? v : null; },
        configurable: true
      });
    })();
    """)


def window_behavior(source: str) -> Behavior:
    return host_behavior(source, handlers=('onload',), prelude=WINDOW_ATTRIBUTES)


NOT_A_PROGRAM = 'throw SyntaxError'


def refused(programs: Sequence[str]) -> dict[str, bool]:
    """
    Whether Node refuses to read each of *programs* at all. Each is compiled in a context of its
    own, so one refusal says nothing about the others.
    """
    return {
        program: value == NOT_A_PROGRAM
        for program, value in zip(programs, completion_values(programs, JsEvaluation.SCRIPT))
    }
