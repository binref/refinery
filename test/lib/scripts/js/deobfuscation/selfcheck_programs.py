"""
Programs that check a hash of their own text, shared by the tests of the self-check fold and the
ledger of unfixed defects. Every program here is written by hand, because Node runs each of them.

Each hash constant is what the program's own helper computes in Node for the guarded function; a
wrong constant makes the program print `tampered`, which fails the tests that compare what it
prints.
"""
from __future__ import annotations

import inspect
import textwrap

#: One line long, so the check finds no line break in the function that holds it.
LINE_BREAK_CHECK = (
    r'var n = function () { const t = function () { const r = new RegExp("\n"); return r["test"](n); }; '
    r'if (t()) { console.log("tampered"); } }; return n();'
)


NEW_HELPERS = inspect.cleandoc(r'''
    function MathImulPolyfill(opA, opB) {
        opB |= 0;
        var result = (opA & 0x003fffff) * opB;
        if (opA & 0xffc00000) result += (opA & 0xffc00000) * opB | 0;
        return result | 0;
    }
    var imul = Math["imul"] || MathImulPolyfill;
    function hashText(str, seed) {
        var h1 = 0xdeadbeef ^ seed;
        var h2 = 0x41c6ce57 ^ seed;
        for (var i = 0, ch; i < str.length; i++) {
            ch = str.charCodeAt(i);
            h1 = imul(h1 ^ ch, 2654435761);
            h2 = imul(h2 ^ ch, 1597334677);
        }
        h1 = imul(h1 ^ (h1 >>> 16), 2246822507) ^ imul(h2 ^ (h2 >>> 13), 3266489909);
        h2 = imul(h2 ^ (h2 >>> 16), 2246822507) ^ imul(h1 ^ (h1 >>> 13), 3266489909);
        return 4294967296 * (2097151 & h2) + (h1 >>> 0);
    }
    function hashOf(fnObject, seed, regex = new RegExp(" |\\n|;|,|\\{|\\}|\\(|\\)|\\.|\\[|\\]", "g")) {
        var fnStringed = fnObject["toString"]()["replace"](regex, "");
        return hashText(fnStringed, seed);
    }
''')


OLD_HELPERS = inspect.cleandoc(r'''
    var imul = Math.imul || function (opA, opB) {
        opB |= 0;
        var result = (opA & 4194303) * opB;
        if (opA & 4290772992) result += (opA & 4290772992) * opB | 0;
        return result | 0;
    };
    function hashText(str, seed) {
        var h1 = 0xdeadbeef ^ seed;
        var h2 = 0x41c6ce57 ^ seed;
        for (var i = 0, ch; i < str.length; i++) {
            ch = str.charCodeAt(i);
            h1 = imul(h1 ^ ch, 2654435761);
            h2 = imul(h2 ^ ch, 1597334677);
        }
        h1 = imul(h1 ^ (h1 >>> 16), 2246822507) ^ imul(h2 ^ (h2 >>> 13), 3266489909);
        h2 = imul(h2 ^ (h2 >>> 16), 2246822507) ^ imul(h1 ^ (h1 >>> 13), 3266489909);
        return 4294967296 * (2097151 & h2) + (h1 >>> 0);
    }
    function textOf(x) { return x.toString().replace(/ |\n|;|,|\{|\}|\(|\)|\.|\[|\]/g, ""); }
''')


def joined(*lines: str) -> str:
    return ''.join(F'{line}\n' for line in lines if line)


def inserted_at_the_start_of_the_hash_loop(statement: str, helpers: str = OLD_HELPERS) -> str:
    start = 'i < str.length; i++) {\n'
    return helpers.replace(start, F'{start}{textwrap.indent(statement, " " * 8)}\n')


DOUBLE = 'function double(x) { return x * 2; }'


NAME_OF = 'function nameOf(x) { return x["name"]; }'


DOUBLE_42 = 8332086338560561


NAME_OF_5 = 6806156106331032


def guarded(
    subject: str,
    name: str,
    seed: int,
    constant: int,
    tail: str,
    helpers: str = NEW_HELPERS,
    before: str = '',
) -> str:
    guard = inspect.cleandoc(F'''
        function guarded() {{
            var h = guarded.memo || (guarded.memo = hashOf({name}, {seed}));
            if (h === {constant}) {{ return {name}(...arguments); }} else {{ console.log("tampered"); }}
        }}
    ''')
    return joined(before, helpers, subject, guard, tail)


def checked(statement: str = LINE_BREAK_CHECK, tail: str = 'console.log("ran");', before: str = '') -> str:
    return joined(before, F'(function () {{ {statement} }})();', tail)


SET_A_LINE_BREAK = r'function () { return "a\nb"; }'


def checked_by_name(route: str, prefix: str = '') -> str:
    return (
        '(function () { var N = function () { '
        + prefix
        + r'const T = function () { const R = new RegExp("\n"); return R["test"](N); }; '
        'if (T()) { console.log("tampered"); } else { console.log("fine"); } }; '
        + route
        + 'return N(); })();\n'
    )
