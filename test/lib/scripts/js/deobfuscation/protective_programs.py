"""
The protective code an obfuscator adds to a program: the factory `F` of the guards that run once,
the guards of its versions, and the debugger trap `D`. The code is the obfuscator's own, with
shorter names; the programs around it are written by hand, because Node runs those that end.
"""
from __future__ import annotations

FACTORY = (
    'var F = (function () { var t = true; return function (c, p) { var x = t ? function () {'
    ' if (p) { var q = p.apply(c, arguments); p = null; return q; } } : function () {}; t = false; return x; }; }());\n'
)

_TESTS_THE_TEXT_OF_TWO_FUNCTIONS = (
    R"function(){var a=function(){return'dev';},b=function(){return'\x77\x69\x6e\x64\x6f\x77';};"
    R"""var c=function(){var r=new RegExp('\\w+ *\\(\\) *{\\w+ *[\'|"].+[\'|"];? *}');return!r.test(a.toString());};"""
    R"var d=function(){var r=new RegExp('(\\\\[x|u](\\w){2,4})+');return r.test(b.toString());};"
    R"var e=function(p){var q=~-0x1>>0x1+0xff%0x0;if(p.indexOf('i'===q)){f(p);}};"
    R"var f=function(p){var q=~-0x4>>0x1+0xff%0x0;if(p.indexOf((true+'')[0x3])!==q){e(p);}};"
    R"if(!c()){if(!d()){e('indеxOf');}else{e('indexOf');}}else{e('indеxOf');}}"
)

_TESTS_ITS_OWN_TEXT = (
    'function(){var a=function(){'
    """var r=a.constructor('return /" + this + "/')().constructor('^([^ ]+( +[^ ]+)+)+[^ ]}');"""
    'return!r.test(g);};return a();}'
)

_SEARCHES_ITS_OWN_TEXT = (
    "function () { return g.toString().search('(((.+)+)+)+$').toString().constructor(g).search('(((.+)+)+)+$'); }"
)

#: The payload of a guard in each of the ways it finds out that its code was formatted. The names it
#: reads are its own and `g`, the guard.
PAYLOADS = {
    'the text of two functions': _TESTS_THE_TEXT_OF_TWO_FUNCTIONS,
    'its own text against a pattern of words': _TESTS_ITS_OWN_TEXT,
    'its own text against a slow pattern': _SEARCHES_ITS_OWN_TEXT,
}


def a_guard(payload: str, name: str = 'g') -> str:
    """
    A guard under *name* that runs *payload*, one of `PAYLOADS`, once.
    """
    if name != 'g':
        payload = payload.replace('(g)', F'({name})').replace('g.toString', F'{name}.toString')
    return F'var {name} = F(this, {payload});\n{name}();\n'


def a_trap(body: str) -> str:
    """
    The debugger trap whose counting function runs *body* before it calls itself.
    """
    return (
        F'function D(r) {{ function P(c) {{ {body} P(++c); }}'
        ' try { if (r) { return P; } else { P(0); } } catch (y) {} }\n'
    )


TRAPS = {
    'code made from a text': a_trap(
        "if (typeof c === 'string') { return (function (a) {}.constructor('while (true) {}').apply('counter')); } else {"
        " if (('' + c / c)['length'] !== 1 || c % 20 === 0) {"
        " (function () { return true; }.constructor('debu' + 'gger').call('action')); } else {"
        " (function () { return false; }.constructor('debu' + 'gger').apply('stateObject')); } }"
    ),
    'code written out': a_trap(
        "if (typeof c === 'string') { var f = function () { while (true) {} }; return f(); } else {"
        " if (('' + c / c)['length'] !== 1 || c % 20 === 0) { debugger; } else { debugger; } }"
    ),
}

TRAP = TRAPS['code made from a text']

GUARD_OF_THE_TRAP = (
    "(function () { F(this, function () { var a = new RegExp('function *\\\\( *\\\\)');"
    " var b = new RegExp('\\\\+\\\\+ *(?:[a-zA-Z_$][0-9a-zA-Z_$]*)', 'i'); var q = D('init');"
    " if (!a.test(q + 'chain') || !b.test(q + 'input')) { q('0'); } else { D(); } })(); }());\n"
)

_GETS_THE_GLOBAL_OBJECT = (
    "const g = function () { let r; try { r = Function('return (function() ' + '{}.constructor(\"return this\")( )' + ');')(); }"
    ' catch (e) { r = window; } return r; }; const h = g();'
)

_TAKES_THE_GLOBAL_OBJECT_IN_PLACE = (
    'let h; try { const g = Function(\'return (function() \' + \'{}.constructor("return this")( )\' + \');\'); h = g(); }'
    ' catch (e) { h = window; }'
)

_TAKES_THE_GLOBAL_OBJECT_OF_THE_FIRST_HOST = (
    "const h = (typeof window !== 'undefined' ? window : (typeof process === 'object' &&"
    " typeof require === 'function' && typeof global === 'object') ? global : this);"
)

_TAKES_THE_GLOBAL_OBJECT_OF_A_WORKER = "const h = typeof global === 'object' ? global : this;"

#: The statements that start the trap.
STARTS = {
    'a call': 'D();\n',
    'an interval calling it from a function': 'setInterval(function () { D(); }, 4000);\n',
    'an interval handed the trap': 'setInterval(D, 4000);\n',
    'an interval on the global object': 'globalThis.setInterval(D, 4000);\n',
    'an interval on the global object a function finds': (
        F'(function () {{ {_GETS_THE_GLOBAL_OBJECT} h.setInterval(D, 4000); }}());\n'
    ),
    'an interval on the global object found in place': (
        F'(function () {{ {_TAKES_THE_GLOBAL_OBJECT_IN_PLACE} h.setInterval(D, 4000); }}());\n'
    ),
    'an interval on the global object of the first host': (
        F'(function () {{ {_TAKES_THE_GLOBAL_OBJECT_OF_THE_FIRST_HOST} h.setInterval(D, 4000); }}());\n'
    ),
    'an interval on the global object of a worker': (
        F'(function () {{ {_TAKES_THE_GLOBAL_OBJECT_OF_A_WORKER} h.setInterval(D, 4000); }}());\n'
    ),
}
