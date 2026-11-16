"""
Programs and helpers that several test files of the grammar share. Node runs some of these programs,
so each is written by hand.
"""
from __future__ import annotations

import inspect
import re

from typing import Iterable

from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.strict import collect_strict_violations


#: `class yield {}` is refused even here, because a class name is strict code and strict code
#: reserves `yield`, but not `await`.
THE_SAME_BINDING_INSIDE_A_PLAIN_FUNCTION = {
    'function g() { function yield() {} }' : False,
    'function g() { class yield {} }'      : True,
    'function h() { function await() {} }' : False,
    'function h() { class await {} }'      : False,
}


A_FUNCTION_EXPRESSION_NAME_ITS_OWN_KIND_LEAVES_ALONE = [
    'var x = function yield() {};',
    'var x = function await() {};',
    'var x = async function yield() {};',
    'var x = function* await() {};',
]


A_FUNCTION_EXPRESSION_NAME_ONLY_THE_ENCLOSING_KIND_RESERVES = [
    'function* g() { var f = function yield() { return 1; }; }',
    'async function h() { var f = function await() { return 1; }; }',
    'var o = { *m() { var f = function yield() { return 1; }; } };',
    'var o = { async m() { var f = function await() { return 1; }; } };',
    'function* g() { (function yield() { return 1; })(); }',
    "'use strict'; async function h() { var f = function await() { return 1; }; }",
]


def reported(programs: Iterable[str], *, strict: bool) -> dict[str, bool]:
    return {
        program: bool(collect_strict_violations(JsParser(program).parse(), strict=strict))
        for program in programs
    }


def every_one_of(programs: Iterable[str], answer: bool) -> dict[str, bool]:
    return {program: answer for program in programs}


A_PARAMETER_LIST = {
    ''          : True,
    'a'         : True,
    'a, b'      : True,
    'a, b, c'   : True,
    'a,'        : True,
    'a = 1'     : False,
    'a, b = 2'  : False,
    '...a'      : False,
    'a, ...b'   : False,
    '[a]'       : False,
    '[a, b]'    : False,
    '{a}'       : False,
    '{a: b}'    : False,
    '{a} = {}'  : False,
    'a, [b]'    : False,
}

A_FUNCTION_WRITTEN_AS = {
    'a function declaration' : 'function f({params}) {{ {body} }}',
    'a function expression'  : 'var f = function ({params}) {{ {body} }};',
    'an arrow'               : 'var f = ({params}) => {{ {body} }};',
    'a method'               : 'var o = {{ m({params}) {{ {body} }} }};',
    'a generator'            : 'function* g({params}) {{ {body} }}',
    'an async function'      : 'async function h({params}) {{ {body} }}',
}

THE_MODE_IT_STANDS_IN = '(function () { return this; })() === undefined'

REPORTS_THE_MODE_IT_STANDS_IN = F'console.log({THE_MODE_IT_STANDS_IN});'

A_PROGRAM_REPORTING_ITS_MODE = {
    inspect.cleandoc(F"""
        'use strict';
        {REPORTS_THE_MODE_IT_STANDS_IN}
    """):
        'true\n',
    inspect.cleandoc(F"""
        'use strict';
        function f() {{ {REPORTS_THE_MODE_IT_STANDS_IN} }}
        f();
    """):
        'true\n',
    inspect.cleandoc(F"""
        function f() {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }}
        f();
    """):
        'true\n',
    inspect.cleandoc(F"""
        var o = {{ m() {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }} }};
        o.m();
    """):
        'true\n',
    inspect.cleandoc(F"""
        var f = () => {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }};
        f();
    """):
        'true\n',
    inspect.cleandoc(F"""
        function* g() {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }}
        g().next();
    """):
        'true\n',
    inspect.cleandoc(F"""
        var o = {{ get p() {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }} }};
        o.p;
    """):
        'true\n',
    inspect.cleandoc(F"""
        class C {{ m() {{ {REPORTS_THE_MODE_IT_STANDS_IN} }} }}
        new C().m();
    """):
        'true\n',
    F'class C {{ static {{ {REPORTS_THE_MODE_IT_STANDS_IN} }} }}':
        'true\n',
    inspect.cleandoc(F"""
        class C {{ p = (function () {{ {REPORTS_THE_MODE_IT_STANDS_IN} }})(); }}
        new C();
    """):
        'true\n',
    inspect.cleandoc(F"""
        function f() {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }}
        function g() {{ {REPORTS_THE_MODE_IT_STANDS_IN} }}
        f();
        g();
    """):
        'true\nfalse\n',
    inspect.cleandoc(F"""
        {REPORTS_THE_MODE_IT_STANDS_IN}
        (function () {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }})();
    """):
        'false\ntrue\n',
    F"switch (1) {{ case 1: 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }}":
        'false\n',
    F"try {{ throw 1; }} catch (e) {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }}":
        'false\n',
    F"for (var i = 0; i < 1; i++) {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }}":
        'false\n',
    F"L: {{ 'use strict'; {REPORTS_THE_MODE_IT_STANDS_IN} }}":
        'false\n',
    inspect.cleandoc(F"""
        console.log('x');
        'use strict';
        {REPORTS_THE_MODE_IT_STANDS_IN}
    """):
        'x\nfalse\n',
    inspect.cleandoc(F"""
        'note';
        'use strict';
        {REPORTS_THE_MODE_IT_STANDS_IN}
    """):
        'true\n',
    inspect.cleandoc("""
        function f(a) { 'use strict'; a = 2; return arguments[0]; }
        console.log(f(1));
    """):
        '1\n',
    "'use strict';\nvar s = ['con', 'sole'];\nconsole.log(s[0] + s[1]);\n"
    + REPORTS_THE_MODE_IT_STANDS_IN:
        'console\ntrue\n',
}


#: Module code is strict, so besides the reserved words it refuses to bind `await`, the words only
#: strict code reserves, `eval` and `arguments`.
A_WORD_NO_MODULE_MAY_BIND = (
    'default',
    'class',
    'new',
    'function',
    'var',
    'if',
    'in',
    'this',
    'typeof',
    'void',
    'return',
    'super',
    'import',
    'export',
    'null',
    'true',
    'enum',
    'await',
    'yield',
    'let',
    'static',
    'implements',
    'interface',
    'package',
    'private',
    'protected',
    'public',
    'eval',
    'arguments',
)

A_POSITION_NAMING_A_BINDING_THE_FILE_CREATES = {
    'a default import'     : 'import {name} from "m";',
    'a namespace import'   : 'import * as {name} from "m";',
    'a renamed import'     : 'import {{ remote as {name} }} from "m";',
    'a plain import'       : 'import {{ {name} }} from "m";',
    'an export of a local' : inspect.cleandoc("""
        var {name};
        export {{ {name} }};
    """),
}


A_CONSTRUCT_NESTED = {
    'parentheses': lambda n: '(' * n + '1' + ')' * n + ';',
    'arrays': lambda n: '[' * n + ']' * n + ';',
    'calls': lambda n: 'f(' * n + 'x' + ')' * n + ';',
    'blocks': lambda n: '{' * n + '}' * n,
    'objects': lambda n: 'a = ' + '{b:' * n + '1' + '}' * n + ';',
    'ifs': lambda n: 'if (a) ' * n + 'x;',
    'functions': lambda n: 'function f() {' * n + '}' * n,
    'conditionals': lambda n: 'a ? ' * n + '1' + ' : 2' * n + ';',
    'array patterns': lambda n: 'var ' + '[' * n + 'a' + ']' * n + ' = 1;',
    'object patterns': lambda n: 'var ' + '{a:' * n + 'a' + '}' * n + ' = 1;',
    'parameter patterns': lambda n: 'function f(' + '[' * n + 'a' + ']' * n + ') {}',
    'prefix operators': lambda n: 'x = ' + '!' * n + 'y;',
    'new': lambda n: 'z = ' + 'new ' * n + 'y;',
    'exponentiations': lambda n: 'z = ' + 'a ** ' * n + '1;',
}


A_SPELLING = re.compile(r'(ESCAPED|LITERAL)\[([0-9A-F]+)\]')


def an_escape(code: int) -> str:
    if code > 0xFFFF:
        return F'{chr(92)}u{{{code:X}}}'
    return F'{chr(92)}u{code:04X}'


def spelled_with_escapes(source: str) -> str:
    def spelling(match: re.Match[str]) -> str:
        code = int(match.group(2), 16)
        return an_escape(code) if match.group(1) == 'ESCAPED' else chr(code)
    return A_SPELLING.sub(spelling, source)


#: A program spelling `get` or `set` with an escape where an accessor's name follows it. A terminal
#: word of the grammar is matched by the characters typed, never by an escape, so no engine reads
#: these files.
AN_ESCAPED_ACCESSOR_TERMINAL = tuple(
    spelled_with_escapes(source) for source in (
        'var o = { ESCAPED[0067]et x(){ return 1; } }; console.log(o.x);',
        'var o = { ESCAPED[0073]et x(v){ this.q = v; } }; o.x = 1; console.log(o.q);',
        'class C { ESCAPED[0067]et x(){ return 1; } } console.log(new C().x);',
    )
)

AN_ESCAPED_STATIC_TERMINAL = tuple(
    spelled_with_escapes(source) for source in (
        'class C { ESCAPED[0073]tatic m(){ return 1; } } console.log(C.m());',
        'class C { ESCAPED[0073]tatic { console.log(1); } } console.log(2);',
    )
)

AN_ESCAPED_ASYNC_TERMINAL = tuple(
    spelled_with_escapes(source) for source in (
        'ESCAPED[0061]sync function f(){ return 1; } console.log(typeof f);',
    )
)


AN_ESCAPED_KEYWORD_OPERATOR = tuple(
    spelled_with_escapes(source) for source in (
        'console.log([] ESCAPED[0069]nstanceof Array);',
        "console.log('a' ESCAPED[0069]n { a: 1 });",
        'console.log(ESCAPED[0074]ypeof 1);',
        'var o = { a: 1 }; console.log(ESCAPED[0064]elete o.a);',
        'console.log(ESCAPED[0076]oid 0);',
    )
)
