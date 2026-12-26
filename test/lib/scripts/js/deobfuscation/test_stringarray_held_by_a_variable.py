from __future__ import annotations

import re

from typing import Callable

from test import TestBase, wontfix
from test.lib.scripts.js.deobfuscation.string_array_programs import (
    BASE64,
    BASE64_CACHING_IN_AN_OBJECT,
    BASE64_DEFENDING_ITSELF,
    BASE64_THROUGH_ITS_OWN_ATOB,
    BASE64_THROUGH_THE_HOST,
    PLAIN,
    PLAIN_READING_A_VARIABLE,
    PLAIN_REPLACING_ITSELF,
    RC4,
    RC4_DEFENDING_ITSELF,
    RC4_THROUGH_ITS_OWN_ATOB,
    RC4_THROUGH_THE_HOST,
    a_counted_rotation,
    a_rotation,
    a_rotation_behind_a_cookie_check,
    a_rotation_of_a_variable,
    a_table,
    a_variable,
    reading_a_variable,
)
from test.lib.scripts.js.differential import (
    BOTH_MODELS,
    each_program_still_prints,
    folded,
    prints,
    what_each_deobfuscated_script_pins,
    what_each_deobfuscated_script_prints,
    what_each_script_pins,
    what_each_script_prints,
)
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.run import lines_of_a_first_run

from refinery.lib.scripts.js.deobfuscation.stringarray import JsStringArrayResolver

_WORDS = a_variable('hello', 'world', 'foo')

_TURNED_ONCE = _WORDS + a_counted_rotation(1) + PLAIN_READING_A_VARIABLE

_BASE64_WORDS = a_variable('D29YBgq', 'AgvSBg8', 'nW') + a_counted_rotation(1)

_BASE64_WORDS_OF_THE_HOST = a_variable('d29ybGQ=', 'aGVsbG8=', 'Nw==') + a_counted_rotation(1)

_RC4_WORDS = a_variable('W5NdJvRdOSoQ', 'W4pcUMBdQ8oi', 'W4a') + a_counted_rotation(1)

_RC4_WORDS_OF_THE_HOST = a_variable('w5nDjVrDosOq', 'w4PCumbDq8OI', 'w4A=') + a_counted_rotation(1)

_SAYS_TWO_WORDS = "console.log(D('0x0'), D('0x2'));\n"

_SAYS_TWO_WORDS_WITH_KEYS = "console.log(D('0x0', 'k1'), D('0x2', 'k2'));\n"

_HELLO_WORLD = ("console.log('hello', 'world');", 'hello world')

_DECODED = {
    **{
        F'turned {turns} times': (
            _WORDS + a_counted_rotation(turns) + PLAIN_READING_A_VARIABLE + "console.log(D('0x0'), D('0x1'));\n",
            F"console.log('{first}', '{second}');",
            F'{first} {second}',
        )
        for turns, first, second in (
            (0, 'hello', 'world'),
            (1, 'world', 'foo'),
            (3, 'hello', 'world'),
            (4, 'world', 'foo'),
            ('0x1e1', 'world', 'foo'),
        )
    },
    'turned behind a cookie check': (
        _WORDS + a_rotation_behind_a_cookie_check(1) + PLAIN_READING_A_VARIABLE + "console.log(D('0x0'), D('0x1'));\n",
        "console.log('world', 'foo');",
        'world foo',
    ),
    'turned until a checksum fits': (
        a_variable('5', 'x', '7', 'y') + a_rotation_of_a_variable('parseInt(D(0x0))', 7)
        + 'console.log(D(0x1));\n' + PLAIN_READING_A_VARIABLE.replace('var D = function', 'function D').replace('};', '}'),
        "console.log('y');",
        'y',
    ),
    'the accessor replaces itself': (
        a_variable('5', 'x', '7', 'y') + a_rotation_of_a_variable('parseInt(D(0x0))', 7)
        + PLAIN_REPLACING_ITSELF + 'console.log(D(0x1));\n',
        "console.log('y');",
        'y',
    ),
    'two accessors': (
        _TURNED_ONCE + PLAIN_READING_A_VARIABLE.replace('D', 'E').replace('0x0', '0x5')
        + "console.log(D('0x0'), E('0x6'));\n",
        "console.log('world', 'foo');",
        'world foo',
    ),
    'an alias': (
        _TURNED_ONCE + "var d = D;\nconsole.log(d('0x0'));\n",
        "console.log('world');",
        'world',
    ),
    'known by its hexadecimal indexes': (
        _WORDS + PLAIN_READING_A_VARIABLE + _SAYS_TWO_WORDS,
        "console.log('hello', 'foo');",
        'hello foo',
    ),
    'in a function': (
        F"(function () {{\n{_TURNED_ONCE}console.log(D('0x0'));\n}}());\n",
        "(function() {\n  console.log('world');\n}());",
        'world',
    ),
    'a function handing the index on that nothing calls': (
        _TURNED_ONCE + "function w(a, b) { return D(a - 0x1, b); }\nconsole.log(D('0x0'));\n",
        "console.log('world');",
        'world',
    ),
    'two functions handing the index on that only call each other': (
        _TURNED_ONCE + 'function w(a, b) { return D(a - 0x1, b); }\nfunction q(a, b) { return w(b - 0x1, a); }\n'
        + "console.log(D('0x0'));\n",
        "console.log('world');",
        'world',
    ),
    'a function handing the index on': (
        _TURNED_ONCE + 'function w(a, b) { return D(b - 0x1, a); }\nconsole.log(w(0x5, 0x1), w(0x5, 0x2));\n',
        "console.log('world', 'foo');",
        'world foo',
    ),
    'an accessor nothing calls': (
        _TURNED_ONCE + "console.log('done');\n",
        "console.log('done');",
        'done',
    ),
    'an accessor nothing calls, in a function': (
        F"(function () {{\n{_TURNED_ONCE}console.log('done');\n}}());\n",
        "(function() {\n  console.log('done');\n}());",
        'done',
    ),
    'a rotation without an accessor': (
        _WORDS + a_counted_rotation(1) + "console.log('done');\n",
        "console.log('done');",
        'done',
    ),
    'only a function nothing calls reads it': (
        _TURNED_ONCE + "function unused(a) { return D('0x0') + a; }\nconsole.log('done');\n",
        "console.log('done');",
        'done',
    ),
    **{
        F'{label}, held by a variable': (_BASE64_WORDS + reading_a_variable(accessor) + _SAYS_TWO_WORDS, *_HELLO_WORLD)
        for label, accessor in {**BASE64, 'base64 defending itself': BASE64_DEFENDING_ITSELF}.items()
    },
    **{
        F'{label}, held by a variable': (_RC4_WORDS + reading_a_variable(accessor) + _SAYS_TWO_WORDS_WITH_KEYS, *_HELLO_WORLD)
        for label, accessor in {**RC4, 'rc4 defending itself': RC4_DEFENDING_ITSELF}.items()
    },
    **{
        F'base64 {way}': (_BASE64_WORDS_OF_THE_HOST + accessor + _SAYS_TWO_WORDS, *_HELLO_WORLD)
        for way, accessor in BASE64_THROUGH_THE_HOST.items()
    },
    **{
        F'rc4 {way}': (_RC4_WORDS_OF_THE_HOST + accessor + _SAYS_TWO_WORDS_WITH_KEYS, *_HELLO_WORLD)
        for way, accessor in RC4_THROUGH_THE_HOST.items()
    },
    'base64 through its own atob': (_BASE64_WORDS + BASE64_THROUGH_ITS_OWN_ATOB + _SAYS_TWO_WORDS, *_HELLO_WORLD),
    'rc4 through its own atob': (_RC4_WORDS + RC4_THROUGH_ITS_OWN_ATOB + _SAYS_TWO_WORDS_WITH_KEYS, *_HELLO_WORLD),
    'a string that is not ascii': (
        a_variable('aMOpbGxv') + next(iter(BASE64_THROUGH_THE_HOST.values())) + "console.log(D('0x0').length);\n",
        'console.log(5);',
        '5',
    ),
}

_HANDS_ON_THE_GLOBAL_OBJECT = '(function (w) { w.library = 1; }(globalThis));\n'

_READS_AND_WRITES_COMPUTED_KEYS = (
    "(function (w, k) { w['x' + k] = w['y' + k]; }(globalThis, Math.random()));\n"
)

_BESIDE_OTHER_CODE = {
    F'{kit}, {beside}': (code + strings + "console.log(D('0x1'));\n", 'y')
    for kit, strings in {
        'a counted rotation': a_variable('5', 'x', 'y') + a_counted_rotation(1) + PLAIN_READING_A_VARIABLE,
        'hexadecimal indexes': a_variable('x', 'y') + PLAIN_READING_A_VARIABLE,
        'a checksum': a_table('5', 'x', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7),
        'an encoding': a_table('Ea', 'Eq') + BASE64_CACHING_IN_AN_OBJECT,
    }.items()
    for beside, code in {
        'after code handed the global object': _HANDS_ON_THE_GLOBAL_OBJECT,
        'after code using the global object under computed keys': _READS_AND_WRITES_COMPUTED_KEYS,
    }.items()
}

_BESIDE_OTHER_CODE.update({
    'in a block': (
        F"if (typeof ready === 'undefined') {{\nvar ready = true;\n{_TURNED_ONCE.replace('foo', 'y')}console.log(D('0x1'));\n}}\n",
        'y',
    ),
    'in a block, after code handed the global object': (
        F"{_HANDS_ON_THE_GLOBAL_OBJECT}if (typeof ready === 'undefined') {{\nvar ready = true;\n"
        F"{_TURNED_ONCE.replace('foo', 'y')}console.log(D('0x1'));\n}}\n",
        'y',
    ),
    'beside a parseInt of the program that a counted rotation does not call': (
        'function parseInt() { return Math.random() < 2 ? 5 : 0; }\n' + _TURNED_ONCE.replace('foo', 'y')
        + "console.log(parseInt('7'));\nconsole.log(D('0x1'));\n",
        '5\ny',
    ),
    'after a call handed parseInt': (
        'console.log(typeof [].concat(parseInt));\n' + _TURNED_ONCE.replace('foo', 'y') + "console.log(D('0x1'));\n",
        'object\ny',
    ),
})

_EVIL = "function () { return 'evil'; }"

_STORES_ON_THE_GLOBAL_OBJECT = {
    'a member': 'globalThis.NAME = VALUE;',
    'a member of a parameter': '(function (w) { w.NAME = VALUE; }(globalThis));',
    'a member of a parameter handed on': '(function (w) { (function (v) { v.NAME = VALUE; }(w)); }(globalThis));',
    'a member of a copy of a parameter': '(function (w) { var v = w; v.NAME = VALUE; }(globalThis));',
    'a member of this handed to a function': '(function (w) { w.NAME = VALUE; }(this));',
    'a pattern': '(function (w) { [w.NAME] = [VALUE]; }(globalThis));',
    'a loop': '(function (w) { for (w.NAME of [VALUE]); }(globalThis));',
    'defineProperty': "Object.defineProperty(globalThis, 'NAME', {value: VALUE});",
    'defineProperty read off the global object': "globalThis.Object.defineProperty(globalThis, 'NAME', {value: VALUE});",
    'defineProperty called through call': "Object.defineProperty.call(Object, globalThis, 'NAME', {value: VALUE});",
    'defineProperty of parameters': "(function (w, o) { o.defineProperty(w, 'NAME', {value: VALUE}); }(globalThis, Object));",
    'Reflect.set': "Reflect.set(globalThis, 'NAME', VALUE);",
    'Object.assign': 'Object.assign(globalThis, {NAME: VALUE});',
    'Object.assign from a variable': 'var from = {NAME: VALUE};\nObject.assign(globalThis, from);',
    'a function copying an object': (
        'function extend(t, s) { for (var k in s) t[k] = s[k]; return t; }\nextend(globalThis, {NAME: VALUE});'
    ),
    'a function copying an object onto a parameter': (
        '(function (w) { function extend(t, s) { for (var k in s) t[k] = s[k]; } extend(w, {NAME: VALUE}); }(globalThis));'
    ),
    'a function given the name': "function put(t, k, v) { t[k] = v; }\nput(globalThis, 'NAME', VALUE);",
}

_KITS_OF_THE_SCRIPT = {
    'held by a variable': (_TURNED_ONCE, "['evil', 'evil']"),
    'held by a function': (
        a_table('5', 'x', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7),
        "function () { return ['evil', 'evil']; }",
    ),
}

_STORED_OVER = {
    F'the {part} of a string array {kit} stored through {way}': (
        F"{strings}{store.replace('NAME', name).replace('VALUE', value)}\nconsole.log(D(0x1));\n", 'evil'
    )
    for kit, (strings, table) in _KITS_OF_THE_SCRIPT.items()
    for part, name, value in (('accessor', 'D', _EVIL), ('table', 'A', table))
    for way, store in _STORES_ON_THE_GLOBAL_OBJECT.items()
}

_PRINTS_THE_SAME = {
    **_STORED_OVER,
    'an element of the table is stored later': (_TURNED_ONCE + "A[0x0] = 'evil';\nconsole.log(D('0x0'));\n", 'evil'),
    'an element of the table is defined later': (
        _TURNED_ONCE + "Object.defineProperty(A, '0', {value: 'evil'});\nconsole.log(D('0x0'));\n", 'evil'
    ),
    'an element of the table is deleted later': (_TURNED_ONCE + "delete A[0x0];\nconsole.log(D('0x0'));\n", 'undefined'),
    'the table is handed on': (
        _TURNED_ONCE + "(function (t) { t[0x0] = 'evil'; }(A));\nconsole.log(D('0x0'));\n", 'evil'
    ),
    'the table is assigned again': (_TURNED_ONCE + "A = ['evil'];\nconsole.log(D('0x0'));\n", 'evil'),
    'the table is declared again': (_TURNED_ONCE + "var A = ['evil'];\nconsole.log(D('0x0'));\n", 'evil'),
    'the accessor is assigned again': (_TURNED_ONCE + F"D = {_EVIL};\nconsole.log(D('0x0'));\n", 'evil'),
    'the accessor is declared again': (
        _TURNED_ONCE + F"console.log(D('0x0'));\nvar D = {_EVIL};\nconsole.log(D('0x0'));\n", 'world\nevil'
    ),
    'the accessor is deleted from the global object': (
        _TURNED_ONCE + "console.log(delete globalThis.D, D('0x0'));\n", 'false world'
    ),
    'the accessor is asked for by its name': (
        _TURNED_ONCE + "console.log(D('0x0'), typeof globalThis.D, 'A' in globalThis);\n", 'world function true'
    ),
    'two rotations': (_TURNED_ONCE + a_counted_rotation(1) + "console.log(D('0x0'));\n", 'foo'),
    'a rotation that turns twice': (
        _TURNED_ONCE.replace('f(++n);', 'f(++n); f(++n);') + "console.log(D('0x0'));\n", 'hello'
    ),
    'a rotation that changes its count': (
        _TURNED_ONCE.replace('f(++n);', 'n = 0x2; f(++n);') + "console.log(D('0x0'));\n", 'foo'
    ),
    'a rotation that turns under a condition': (
        _TURNED_ONCE.replace('f(++n);', 'if (n > 0x5) f(++n);') + "console.log(D('0x0'));\n", 'hello'
    ),
    'a rotation that writes a line': (
        _TURNED_ONCE.replace('f(++n);', "f(++n); console.log('turned');") + "console.log(D('0x0'));\n", 'turned\nworld'
    ),
    'a rotation that writes a line for each turn': (
        _TURNED_ONCE.replace('while (--k) {', "while (--k) { console.log('turn');") + "console.log(D('0x0'));\n",
        'turn\nworld',
    ),
    'a rotation that turns the other way': (
        _TURNED_ONCE.replace("a['push'](a['shift']())", "a['unshift'](a['pop']())") + "console.log(D('0x0'));\n", 'foo'
    ),
    'a rotation in a function called twice': (
        F"{_WORDS}function turn() {{\n{a_counted_rotation(1)}}}\nturn();\nturn();\n"
        F"{PLAIN_READING_A_VARIABLE}console.log(D('0x0'));\n",
        'foo',
    ),
    'push replaced before a counted rotation': (
        'Array.prototype.push = Array.prototype.unshift;\n' + _TURNED_ONCE + "console.log(D('0x0'));\n", 'hello'
    ),
    'a string past the end of the table': (_TURNED_ONCE + "console.log(D('0x9'), D('0x0'));\n", 'undefined world'),
    'a string array in a function called twice': (
        F"function f() {{\n{_TURNED_ONCE}return D(Math.random() < 0x2 ? '0x0' : '0x1');\n}}\nconsole.log(f(), f());\n",
        'world world',
    ),
    'a call before the string array': (
        "try { console.log(D('0x0')); } catch (e) { console.log(e.constructor.name); }\n" + _TURNED_ONCE
        + "console.log(D('0x0'));\n",
        'TypeError\nworld',
    ),
    'a call before the rotation': (
        _WORDS + PLAIN_READING_A_VARIABLE + "console.log(D('0x0'));\n" + a_counted_rotation(1) + "console.log(D('0x0'));\n",
        'hello\nworld',
    ),
    'a lookup asked in hexadecimal before its table': (
        PLAIN_READING_A_VARIABLE.replace('var D = function', 'function D').replace('};', '}')
        + "try { console.log(D('0x0')); } catch (e) { console.log(e.constructor.name); }\n" + _WORDS + "console.log(D('0x0'));\n",
        'TypeError\nhello',
    ),
    'one table declared twice, each read by an accessor of its own': (
        _WORDS + PLAIN_READING_A_VARIABLE + "console.log(D('0x0'));\n" + a_variable('a', 'b')
        + PLAIN_READING_A_VARIABLE.replace('D', 'E') + "console.log(D('0x0'), E('0x1'));\n",
        'hello\na b',
    ),
    'a function handing the index on, called with an effect': (
        _TURNED_ONCE + 'var n = 0x1;\nfunction w(a, b) { return D(a - 0x1, b); }\nconsole.log(w(n++), n);\n', 'world 2'
    ),
    'a function handing the index on to another function': (
        _TURNED_ONCE + 'function w(a, b) { return e(a - 0x1, b); }\nfunction e(a) { return a; }\n'
        + "console.log(w(0x2), D('0x0'));\n",
        '1 world',
    ),
    'a function handing the index on, asked for by its name': (
        _TURNED_ONCE + "function w(a, b) { return D(a - 0x1, b); }\nconsole.log(D('0x0'), typeof globalThis.w);\n",
        'world function',
    ),
    'an rc4 call passing an empty key': (
        _RC4_WORDS_OF_THE_HOST + next(iter(RC4_THROUGH_THE_HOST.values()))
        + "console.log(D('0x0', '').length, D('0x2', 'k2'));\n",
        '5 world',
    ),
    'decodeURIComponent assigned beside a table held by a variable': (
        F'decodeURIComponent = {_EVIL};\n' + _BASE64_WORDS_OF_THE_HOST + next(iter(BASE64_THROUGH_THE_HOST.values()))
        + "console.log(D('0x0'));\n",
        'evil',
    ),
    'decodeURIComponent declared in the function of the string array': (
        F'(function () {{\nvar decodeURIComponent = {_EVIL};\n{_BASE64_WORDS_OF_THE_HOST}'
        F"{next(iter(BASE64_THROUGH_THE_HOST.values()))}console.log(D('0x0'));\n}}());\n",
        'evil',
    ),
}

_COLORS = "var colors = ['red', 'green', 'blue'];\n"

_READS_BASE64_BY_HAND = """
    var c = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
    var o = '', b = 0, u, e, p = 0, s = words[i].replace(/=+$/, '');
    for (; e = s.charAt(p++); ~e && (u = b % 4 ? u * 64 + e : e, b++ % 4) ? o += String.fromCharCode(255 & u >> (-2 * b & 6)) : 0)
      e = c.indexOf(e);
"""

_WRITTEN_BY_HAND = {
    'a lookup that changes what it reads': (
        _COLORS + "function pick(i, suffix) { i = i - 1; return colors[i].toUpperCase() + suffix; }\n"
        "console.log(pick(1, '!'), pick(2, '?'));\n",
        'RED! GREEN?',
    ),
    'a lookup that changes what it reads through a function of its own': (
        _COLORS + 'function pick(i, s) { i = i - 1; var up = function (x) { return x.toUpperCase(); }; return up(colors[i]) + s; }\n'
        "console.log(pick(1, '!'), pick(2, '?'));\n",
        'RED! GREEN?',
    ),
    'a lookup that counts': (
        _COLORS + 'var asked = 0;\nvar pick = function (i, by) { i = i - 1; asked += by; var c = colors[i]; return c; };\n'
        'console.log(pick(1, 1), pick(2, 1), asked);\n',
        'red green 2',
    ),
    'a lookup called with an effect': (
        _COLORS + 'var n = 0;\nvar pick = function (i, by) { i = i - 1; var c = colors[i]; return c; };\n'
        'console.log(pick(1, n++), pick(2, n++), n);\n',
        'red green 2',
    ),
    'a lookup with a default': (
        _COLORS + 'function pick(i, d) { i = i - 1; if (i > 1) return d; var c = colors[i]; return c; }\n'
        "console.log(pick(1, 'none'), pick(3, 'none'));\n",
        'red none',
    ),
    'a lookup called before its table': (
        'function pick(i, d) { i = i - 1; var c = colors[i]; return c; }\n'
        "try { console.log(pick(1)); } catch (e) { console.log('early'); }\n" + _COLORS + 'console.log(pick(1));\n',
        'early\nred',
    ),
    'a lookup called before its table through a function': (
        'function pick(i, d) { i = i - 1; var c = colors[i]; return c; }\nfunction first() { return pick(1); }\n'
        "try { console.log(first()); } catch (e) { console.log('early'); }\n" + _COLORS + 'console.log(first());\n',
        'early\nred',
    ),
    'a lookup beside code handed the global object that changes its table': (
        _COLORS + 'var pick = function (i, d) { i = i - 1; var c = colors[i]; return c; };\n'
        "(function (w, k) { for (var n in w) if (n.length === k) w[n] = ['evil', 'evil']; }(globalThis, 6));\n"
        'console.log(pick(1));\n',
        'evil',
    ),
    'a base64 lookup that turns the text around': (
        F"var words = ['b2xsZWg=', 'ZGxyb3c='];\nfunction word(i, k) {{ i = i - 1;{_READS_BASE64_BY_HAND}"
        "return o.split('').reverse().join(''); }\nconsole.log(word(1), word(2));\n",
        'hello world',
    ),
    'a base64 lookup that enciphers the text with a key': (
        F"var words = ['AwQHDQQ=','HA4ZDQ8='];\nfunction word(i, k) {{ i = i - 1;{_READS_BASE64_BY_HAND}"
        "var r = ''; for (var q = 0; q < o.length; q++) r += String.fromCharCode(o.charCodeAt(q) ^ k.charCodeAt(q % k.length));\n"
        "return r; }\nconsole.log(word(1, 'ka'), word(2, 'ka'));\n",
        'hello world',
    ),
    'a base64 lookup that puts a text before what it read': (
        F"var words = ['aGVsbG8=', 'd29ybGQ='];\nfunction word(i, k) {{ i = i - 1;{_READS_BASE64_BY_HAND}"
        "return k + o; }\nconsole.log(word(1, '/'), word(2, '#'));\n",
        '/hello #world',
    ),
    'a lookup that says its words backwards': (
        "var parts = ['llehs', 'nur'];\nfunction part(i, sep) { i = i - 0; var r = '';"
        " parts[i].split('').forEach(function (c) { r = c + r; }); return r + sep; }\n"
        "console.log(part(0, '.') + part(1, ''));\n",
        'shell.run',
    ),
}


def _repeated(one: Callable[[int], str]) -> Callable[[int], str]:
    return lambda count: ''.join(one(k) for k in range(count))


def _numbered(kit: str, k: int) -> str:
    return re.sub(r'\b([AD])\b', rF'\g<1>{k}', kit)


def _a_lookup_by_hand(table: str, k: int) -> str:
    return F"function pick{k}(i, s) {{ i = i - 1; var v = {table}[i]; return v.concat(s); }}\nconsole.log(pick{k}(1, 'x'));\n"


_GROWING = {
    'tables held by variables side by side': _repeated(
        lambda k: _numbered(_TURNED_ONCE + "console.log(D('0x0'));\n", k)
    ),
    'tables held by functions side by side': _repeated(
        lambda k: _numbered(a_table('5', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7) + 'console.log(D(0x1));\n', k)
    ),
    'accessors of one table': lambda count: _WORDS + a_counted_rotation(1) + ''.join(
        PLAIN_READING_A_VARIABLE.replace('var D ', F'var D{k} ') + F"console.log(D{k}('0x0'));\n" for k in range(count)
    ),
    'lookups written by hand, each over a table of its own': _repeated(
        lambda k: F"var words{k} = ['a', 'b'];\n" + _a_lookup_by_hand(F'words{k}', k)
    ),
    'lookups written by hand over one table': lambda count: "var words = ['a', 'b'];\n" + ''.join(
        _a_lookup_by_hand('words', k) for k in range(count)
    ),
    'calls in one list': lambda count: _TURNED_ONCE + F"console.log([{', '.join(['D(0x0)'] * 8 * count)}].length);\n",
    'functions handing the index on in a chain': lambda count: _TURNED_ONCE + ''.join(
        F"function w{k}(a, b) {{ return {F'w{k - 1}' if k else 'D'}(a - 0x1, b); }}\n" for k in range(count)
    ) + F'console.log(typeof w{count - 1}(Math.random(), 0x1));\n',
}


def _as_scripts(rows):
    return {label: (source, prints(*printed.splitlines())) for label, (source, *_, printed) in rows.items()}


class TestAStringArrayHeldByAVariable(TestBase):

    maxDiff = None

    @requires_node
    def test_what_node_prints(self):
        for rows in (_DECODED, _BESIDE_OTHER_CODE, _PRINTS_THE_SAME, _WRITTEN_BY_HAND):
            rows = _as_scripts(rows)
            self.assertEqual(what_each_script_prints(rows), what_each_script_pins(rows))

    def test_the_strings_replace_the_calls_and_nothing_of_the_string_array_is_left(self):
        for label, (source, expected, _) in _DECODED.items():
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertEqual(folded(source, strict=strict), expected)

    def test_the_strings_replace_the_calls_beside_other_code(self):
        for label, (source, _) in _BESIDE_OTHER_CODE.items():
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertIn("console.log('y');", [line.strip() for line in folded(source, strict=strict).splitlines()])

    @requires_node
    def test_every_script_still_prints_what_it_printed(self):
        for rows in (_DECODED, _BESIDE_OTHER_CODE, _PRINTS_THE_SAME, _WRITTEN_BY_HAND):
            for label, row in _as_scripts(rows).items():
                with self.subTest(label=label):
                    self.assertEqual(
                        what_each_deobfuscated_script_prints({label: row}),
                        what_each_deobfuscated_script_pins({label: row}),
                    )

    def test_the_work_grows_linearly(self):
        for label, program in _GROWING.items():
            with self.subTest(label=label):
                self.assertWorkGrowsLinearly(
                    lambda count, program=program: lines_of_a_first_run(program(count), JsStringArrayResolver), 8)

    def test_a_rotation_behind_a_cookie_check_that_does_more_keeps_what_it_does(self):
        rotation = a_rotation_behind_a_cookie_check(1).replace("var b = '';", "var b = ''; console.log('checked');")
        for strict in BOTH_MODELS:
            with self.subTest(strict=strict):
                result = folded(_WORDS + rotation + PLAIN_READING_A_VARIABLE + "console.log(D('0x0'));\n", strict=strict)
                self.assertIn("console.log('checked');", result)

    @wontfix('a program that brings an atob brings one that decodes base64')
    def test_an_atob_of_the_program_that_decodes_no_base64(self):
        source = _BASE64_WORDS_OF_THE_HOST + next(iter(BASE64_THROUGH_THE_HOST.values())) + "console.log(D('0x0'));\n"
        each_program_still_prints(self, {
            "globalThis.atob = function () { return 'evil'; };\n" + source: 'evil\n',
            "function atob() { return 'evil'; }\n" + source: 'evil\n',
        })

    @wontfix('the obfuscation puts its string array before the statements of the program that call it')
    def test_a_function_calling_the_accessor_before_the_string_array_is_in_place(self):
        each_program_still_prints(self, {
            'function f() { return D(0x0); }\ntry { console.log(f()); } catch (e) { console.log(e.constructor.name); }\n'
            + _TURNED_ONCE + 'console.log(f());\n': 'TypeError\nworld\n',
        })

    @wontfix('the program was written before the obfuscation added an atob to it, so it brings its own where the host has none')
    def test_the_atob_the_string_array_installs_is_used_by_the_program(self):
        source = _BASE64_WORDS_OF_THE_HOST + BASE64_THROUGH_THE_HOST['through the atob of a global object told by its type']
        each_program_still_prints(self, {
            'delete globalThis.atob;\n' + source + "console.log(D('0x0'));\nconsole.log(atob('aGk='));\n": 'hello\nhi\n',
        })
