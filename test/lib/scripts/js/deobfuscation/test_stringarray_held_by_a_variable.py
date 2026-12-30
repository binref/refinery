from __future__ import annotations

import inspect
import re

from typing import Callable

import pytest

from test import TestBase, opportunity, wontfix
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation.string_array_programs import (
    BASE64,
    BASE64_CACHING_IN_AN_OBJECT,
    BASE64_DEFENDING_ITSELF,
    BASE64_THROUGH_ITS_OWN_ATOB,
    BASE64_THROUGH_THE_HOST,
    BASE64_THROUGH_THE_HOST_DEFENDING_ITSELF,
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
from test.lib.scripts.js.node.oracle import host_behavior, requires_node
from test.lib.scripts.js.run import a_later_run_and_one_from_scratch, lines_of_a_first_run
from test.lib.scripts.keptcheck import KeptAnalysisTest

from refinery.lib.scripts import set_child_list
from refinery.lib.scripts.js.deobfuscation.stringarray import JsStringArrayResolver
from refinery.lib.scripts.js.model import JsCallExpression, JsIdentifier, JsScript

_WORDS = a_variable('hello', 'world', 'foo')

_TURNED_ONCE = _WORDS + a_counted_rotation(1) + PLAIN_READING_A_VARIABLE

_STANDS_IN_THE_SCRIPT_TWICE = (_TURNED_ONCE + "console.log(D('0x0'));\n") * 2

#: A string array of each kind, and what `D(0x1)` reads out of it.
_STRING_ARRAYS = {
    'a variable': (_TURNED_ONCE, 'foo'),
    'a function': (a_table('5', 'x', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7), 'y'),
}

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
    'asked with numbers through an accessor that replaces itself': (
        _WORDS + PLAIN_REPLACING_ITSELF + 'console.log(D(0x0), D(0x2));\n',
        "console.log('hello', 'foo');",
        'hello foo',
    ),
    'a function declared above the string array': (
        "function f() { return D('0x0'); }\n" + _TURNED_ONCE + 'console.log(f());\n',
        "console.log('world');",
        'world',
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
    'base64 through an atob declaring its output before its loop': (
        _BASE64_WORDS_OF_THE_HOST
        + next(iter(BASE64_THROUGH_THE_HOST.values()))
        .replace("p = 0x0, o = '';", 'p = 0x0;')
        .replace("(/=+$/, '');", "(/=+$/, ''); var o = '';")
        + _SAYS_TWO_WORDS,
        *_HELLO_WORLD,
    ),
    'base64 through the atob of the host, defending itself': (
        _BASE64_WORDS_OF_THE_HOST + BASE64_THROUGH_THE_HOST_DEFENDING_ITSELF + _SAYS_TWO_WORDS,
        *_HELLO_WORLD,
    ),
    'base64 through its own atob': (_BASE64_WORDS + BASE64_THROUGH_ITS_OWN_ATOB + _SAYS_TWO_WORDS, *_HELLO_WORLD),
    'rc4 through its own atob': (_RC4_WORDS + RC4_THROUGH_ITS_OWN_ATOB + _SAYS_TWO_WORDS_WITH_KEYS, *_HELLO_WORLD),
    'rc4 kept under the position and the key': (
        _RC4_WORDS_OF_THE_HOST
        + next(iter(RC4_THROUGH_THE_HOST.values()))
        .replace("var y = D['kept'][i];", 'i += k;')
        .replace('y === undefined', "D['kept'][i] === undefined")
        .replace('v = y;', "v = D['kept'][i];")
        + _SAYS_TWO_WORDS_WITH_KEYS,
        *_HELLO_WORLD,
    ),
    'a string that is not ascii': (
        a_variable('aMOpbGxv') + next(iter(BASE64_THROUGH_THE_HOST.values())) + "console.log(D('0x0').length);\n",
        'console.log(5);',
        '5',
    ),
}

_HANDS_ON_THE_GLOBAL_OBJECT = '(function (w) { w.library = 1; }(globalThis));\n'

_HANDS_ON_THE_GLOBAL_OBJECT_AS_PRINTED = '(function(w) {\n  w.library = 1;\n}(globalThis));'

_READS_AND_WRITES_COMPUTED_KEYS = (
    "(function (w, k) { w['x' + k] = w['y' + k]; }(globalThis, Math.random()));\n"
)

_BESIDE_OTHER_CODE = {
    F'{kit}, {beside}': (code + strings + "console.log(D('0x1'));\n", F"{kept}\nconsole.log('y');", 'y')
    for kit, strings in {
        'a counted rotation': a_variable('5', 'x', 'y') + a_counted_rotation(1) + PLAIN_READING_A_VARIABLE,
        'hexadecimal indexes': a_variable('x', 'y') + PLAIN_READING_A_VARIABLE,
        'hexadecimal indexes passed to an alias': (
            a_variable('x', 'y') + PLAIN_READING_A_VARIABLE.replace('var D', 'var E') + 'var D = E;\n'
        ),
        'hexadecimal indexes of an accessor that replaces itself': a_variable('x', 'y') + PLAIN_REPLACING_ITSELF,
        'a checksum': a_table('5', 'x', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7),
        'an encoding': a_table('Ea', 'Eq') + BASE64_CACHING_IN_AN_OBJECT,
    }.items()
    for beside, (code, kept) in {
        'after code handed the global object': (
            _HANDS_ON_THE_GLOBAL_OBJECT,
            _HANDS_ON_THE_GLOBAL_OBJECT_AS_PRINTED,
        ),
        'after code using the global object under computed keys': (
            _READS_AND_WRITES_COMPUTED_KEYS,
            "(function(w, k) {\n  w['x' + k] = w['y' + k];\n}(globalThis, Math.random()));",
        ),
    }.items()
}

_BESIDE_OTHER_CODE.update({
    'in a block': (
        F"if (typeof ready === 'undefined') {{\nvar ready = true;\n{_TURNED_ONCE.replace('foo', 'y')}console.log(D('0x1'));\n}}\n",
        "if (typeof ready === 'undefined') {\n  var ready = true;\n  console.log('y');\n}",
        'y',
    ),
    'in a block, after code handed the global object': (
        F"{_HANDS_ON_THE_GLOBAL_OBJECT}if (typeof ready === 'undefined') {{\nvar ready = true;\n"
        F"{_TURNED_ONCE.replace('foo', 'y')}console.log(D('0x1'));\n}}\n",
        F"{_HANDS_ON_THE_GLOBAL_OBJECT_AS_PRINTED}\nif (typeof ready === 'undefined') {{\n  var ready = true;\n"
        "  console.log('y');\n}",
        'y',
    ),
    'after a constructor giving its instances a property named like the accessor': (
        'function P() { var self = this; Object.assign(this, {D: 1}); extend(self, {D: 2}); }\n'
        'function extend(t, s) { for (var k in s) t[k] = s[k]; }\nnew P();\n'
        + _TURNED_ONCE.replace('foo', 'y') + "console.log(D('0x1'));\n",
        'function P() {\n  Object.assign(this, { D: 1 });\n  extend(this, { D: 2 });\n}\n'
        'function extend(t, s) {\n  for (var k in s) {\n    t[k] = s[k];\n  }\n}\nnew P();\n'
        "console.log('y');",
        'y',
    ),
    'after an atob the program brings for a host that has none': (
        "globalThis.atob = globalThis.atob || function (s) { return Buffer.from(s, 'base64').toString('binary'); };\n"
        + a_variable('eA==', 'eQ==') + next(iter(BASE64_THROUGH_THE_HOST.values())) + "console.log(D('0x1'));\n",
        "globalThis.atob = globalThis.atob || function(s) {\n  return Buffer.from(s, 'base64').toString('binary');\n};\n"
        "console.log('y');",
        'y',
    ),
    'beside a parseInt of the program that a counted rotation does not call': (
        'function parseInt() { return Math.random() < 2 ? 5 : 0; }\n' + _TURNED_ONCE.replace('foo', 'y')
        + "console.log(parseInt('7'));\nconsole.log(D('0x1'));\n",
        "function parseInt() {\n  return Math.random() < 2 ? 5 : 0;\n}\nconsole.log(parseInt('7'));\nconsole.log('y');",
        '5\ny',
    ),
    'after a call handed parseInt': (
        'console.log(typeof [].concat(parseInt));\n' + _TURNED_ONCE.replace('foo', 'y') + "console.log(D('0x1'));\n",
        "console.log(typeof [].concat(parseInt));\nconsole.log('y');",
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
    'the this of a function called where it is written': '(function () { Object.assign(this, {NAME: VALUE}); }());',
    'a parameter handed the this of a function called where it is written': (
        '(function () { (function (w) { w.NAME = VALUE; }(this)); }());'
    ),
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
    'a method of the program named like the accessor is called': (
        _TURNED_ONCE + a_program("""
            function Stack() { this.items = ['p', 'q', 'r']; }
            Stack.prototype.D = function (n) { return this.items[n]; };
            Stack.prototype.second = function () { return this.D(0x1); };
            console.log(D('0x0'), new Stack().second());
        """),
        'world q',
    ),
    'a method of the program named like the accessor is given another name': (
        _TURNED_ONCE + a_program("""
            var stack = {D: function (n) { return 'pqr'[n]; }, second: function () { var d = this.D; return d(0x1); }};
            console.log(D('0x0'), stack.second());
        """),
        'world q',
    ),
    'a text run as code asks the accessor': (
        _TURNED_ONCE + a_program("""
            function f(p) { 'use strict'; return eval('var z = p + D(\\'0x0\\'); z'); }
            console.log(f('q'), eval('let z = D(\\'0x1\\'); z'));
        """),
        'qworld foo',
    ),
    'a text run as code calls a function that hands on to the accessor': (
        _TURNED_ONCE + a_program("""
            function w(a, b) { return D(a - 0x1, b); }
            function f(p) { 'use strict'; return eval('var z = p + w(0x1); z'); }
            console.log(f('q'));
        """),
        'qworld',
    ),
    'an alias stored on the global object by a function that was handed it': (
        F'{_TURNED_ONCE}var d = D;\n(function (w) {{ (function (v) {{ v.d = {_EVIL}; }}(w)); }}(globalThis));\n'
        "console.log(d('0x0'));\n",
        'evil',
    ),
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
    'a rotation that puts the last string back where it was': (
        _TURNED_ONCE.replace("a['shift']()", "a['pop']()") + "console.log(D('0x0'));\n", 'hello'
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
    'a call before the rotation of an accessor that keeps its strings by their position': (
        a_variable('d29ybGQ=', 'aGVsbG8=', 'Nw==') + next(iter(BASE64_THROUGH_THE_HOST.values()))
        + "console.log(D('0x0'));\n" + a_counted_rotation(1) + "console.log(D('0x0'));\n",
        'world\nworld',
    ),
    'a call after the rotation and before the accessor': (
        _WORDS + a_counted_rotation(1) + "try { console.log(D('0x0')); } catch (e) { console.log(e.constructor.name); }\n"
        + PLAIN_READING_A_VARIABLE + "console.log(D('0x0'));\n",
        'TypeError\nworld',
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
    'a string array that stands in the script twice': (_STANDS_IN_THE_SCRIPT_TWICE, 'world\nworld'),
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
    **{
        F'a string with {odd} the atob of the host refuses': (
            a_variable(refused, 'aGVsbG8=') + next(iter(BASE64_THROUGH_THE_HOST.values()))
            + "try { console.log(D('0x0')); } catch (e) { console.log(e.constructor.name); }\nconsole.log(D('0x1'));\n",
            'DOMException\nhello',
        )
        for odd, refused in {'padding': 'YQ=', 'letters': 'aGVs-bG8'}.items()
    },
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
    'a lookup in a table held by a function, called before a variable gives the lookup': (
        "function colors() { var c = ['red', 'green']; colors = function () { return c; }; return colors(); }\n"
        "try { console.log(pick(1)); } catch (e) { console.log('early'); }\n"
        'var pick = function (i, d) { i = i - 1; var c = colors(); return c[i]; };\nconsole.log(pick(1));\n',
        'early\nred',
    ),
    'a lookup asked in hexadecimal beside one asked before its table with a number': (
        "function first() { return pick(1); }\ntry { console.log(first()); } catch (e) { console.log('early'); }\n"
        + _COLORS + 'function pick(i, d) { i = i - 1; var c = colors[i]; return c; }\n'
        "function find(i, d) { i = i - 0; var c = colors[i]; return c; }\nconsole.log(first(), find('0x1'));\n",
        'early\nred green',
    ),
    'a lookup beside code handed the global object that changes its table': (
        _COLORS + 'var pick = function (i, d) { i = i - 1; var c = colors[i]; return c; };\n'
        "(function (w, k) { for (var n in w) if (n.length === k) w[n] = ['evil', 'evil']; }(globalThis, 6));\n"
        'console.log(pick(1));\n',
        'evil',
    ),
    'a table read off the global object under a computed key': (
        _COLORS + 'function pick(i, d) { i = i - 1; var c = colors[i]; return c; }\nconsole.log(pick(1));\n'
        "var key = ['colors', 'pick'][Math.floor(Math.random())];\nconsole.log(globalThis[key].length);\n",
        'red\n3',
    ),
    'a table stored on the global object under a computed key': (
        _COLORS + 'function pick(i, d) { i = i - 1; var c = colors[i]; return c; }\n'
        "globalThis[['colors', 'pick'][Math.floor(Math.random())]] = ['evil'];\nconsole.log(pick(1));\n",
        'evil',
    ),
    'a lookup in a constant table stored on the global object under a computed key': (
        "const colors = ['red', 'green', 'blue'];\nfunction pick(i, d) { i = i - 1; var c = colors[i]; return c; }\n"
        F"globalThis[['pick', 'colors'][Math.floor(Math.random())]] = {_EVIL};\nconsole.log(pick(1));\n",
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


_A_ROTATION_BEHIND_A_COOKIE_CHECK_THAT_DOES_MORE = (
    _WORDS
    + a_rotation_behind_a_cookie_check(1).replace("var b = '';", "var b = ''; console.log('checked');")
    + PLAIN_READING_A_VARIABLE
    + "console.log(D('0x0'));\n"
)

_A_ROTATION_BEHIND_A_COOKIE_CHECK_THAT_DOES_MORE_AS_PRINTED = inspect.cleandoc(r"""
    var A = ['hello', 'world', 'foo'];
    (function(a, n) {
      var f = function(k) {
        while (--k) {
          a.push(a.shift());
        }
      };
      var g = function() {
        var h = { 'data': { 'key': 'cookie', 'value': 'timeout' }, 'setCookie': function(r, s, v, o) {
          o = o || {};
          var u = s + '=' + v;
          var w;
          for (var w = 0x0, l = r.length; w < l; w++) {
            var x = r[w];
            u += '; ' + x;
            var y = r[x];
            r.push(y);
            l = r.length;
            if (y !== true) {
              u += '=' + y;
            }
          }
          o.cookie = u;
        }, 'removeCookie': function() {
          return 'dev';
        }, 'getCookie': function(p, q) {
          p = p || function(z) {
            return z;
          };
          var m = p(new RegExp('(?:^|; )' + q.replace(/([.$?*|{}()[]\/+^])/g, '$1') + '=([^;]*)'));
          var c = function(e, t) {
            e(++t);
          };
          c(f, n);
          return m ? decodeURIComponent(m[0x1]) : undefined;
        } };
        var i = function() {
          var j = new RegExp('\\w+ *\\(\\) *{\\w+ *[\'|"].+[\'|"];? *}');
          return j.test(h.removeCookie.toString());
        };
        h.updateCookie = i;
        console.log('checked');
        var d = h.updateCookie();
        if (!d) {
          h.setCookie(['*'], 'counter', 0x1);
        } else {
          if (d) {
            h.getCookie(null, 'counter');
          } else {
            h.removeCookie();
          }
        }
      };
      g();
    }(A, 1));
    var D = function(i, k) {
      i = i - 0x0;
      var v = A[i];
      return v;
    };
    console.log(D('0x0'));
""")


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
        for label, (source, expected, _) in _BESIDE_OTHER_CODE.items():
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertEqual(folded(source, strict=strict), expected)

    @opportunity
    def test_the_strings_of_a_string_array_that_stands_in_the_script_twice_replace_the_calls(self):
        self.assertEqual(
            [folded(_STANDS_IN_THE_SCRIPT_TWICE, strict=strict) for strict in BOTH_MODELS],
            ["console.log('world');\nconsole.log('world');"] * 2,
        )

    @requires_node
    def test_every_script_still_prints_what_it_printed(self):
        for rows in (_DECODED, _BESIDE_OTHER_CODE, _PRINTS_THE_SAME, _WRITTEN_BY_HAND):
            for label, row in _as_scripts(rows).items():
                with self.subTest(label=label):
                    self.assertEqual(
                        what_each_deobfuscated_script_prints({label: row}),
                        what_each_deobfuscated_script_pins({label: row}),
                    )

    @pytest.mark.exhaustive
    def test_the_work_grows_linearly(self):
        for label, program in _GROWING.items():
            with self.subTest(label=label):
                self.assertWorkGrowsLinearly(
                    lambda count, program=program: lines_of_a_first_run(program(count), JsStringArrayResolver),
                    8,
                )

    @requires_node
    def test_a_function_the_host_calls_by_name_answers_it(self):
        for name, source in {
            'w': _TURNED_ONCE + "function w(a, b) { return D(a - 0x1, b); }\nconsole.log(D('0x0'));\n",
            'pick': _COLORS + 'function pick(i, d) { i = i - 1; var c = colors[i]; return c; }\nconsole.log(pick(1));\n',
        }.items():
            called = F'\nconsole.log({name}(0x1));\n'
            for strict in BOTH_MODELS:
                with self.subTest(name=name, strict=strict):
                    self.assertEqual(
                        host_behavior(folded(source, strict=strict, entrypoints=(name,)) + called),
                        host_behavior(source + called),
                    )

    @requires_node
    def test_a_rotation_written_for_the_other_kind_of_table_still_throws(self):
        for label, source in {
            'a count for a table held by a function': (
                a_table('hello', 'world') + PLAIN + a_counted_rotation(1) + 'console.log(D(0x0));\n'
            ),
            'a checksum for a table held by a function, over one held by a variable': (
                a_variable('5', 'x', '7', 'y') + a_rotation('parseInt(D(0x0))', 7)
                + PLAIN_REPLACING_ITSELF + 'console.log(D(0x1));\n'
            ),
        }.items():
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertEqual(host_behavior(folded(source, strict=strict)), host_behavior(source))

    def test_a_text_run_as_code_that_says_other_names_keeps_nothing_of_the_string_array(self):
        runs_a_text = "function f(p) { 'use strict'; return eval('var Data = p + 1; Data'); }\n"
        for held, (strings, word) in {
            'a variable': (_TURNED_ONCE, 'foo'),
            'a function': (a_table('5', 'x', '7', 'y') + PLAIN + a_rotation('parseInt(D(0x0))', 7), 'y'),
        }.items():
            for strict in BOTH_MODELS:
                with self.subTest(held=held, strict=strict):
                    self.assertEqual(
                        folded(F'{strings}{runs_a_text}console.log(D(0x1), f(1));\n', strict=strict),
                        folded(F"{runs_a_text}console.log('{word}', f(1));\n", strict=strict),
                    )

    def test_a_text_run_as_code_whose_parameters_have_its_names_keeps_nothing_of_the_string_array(self):
        runs_a_text = "var f = new Function('A', 'D', 'return A + D');\n"
        for held, (strings, word) in _STRING_ARRAYS.items():
            for strict in BOTH_MODELS:
                with self.subTest(held=held, strict=strict):
                    self.assertEqual(
                        folded(F'{strings}{runs_a_text}console.log(D(0x1), f(1, process.argv.length));\n', strict=strict),
                        folded(F"{runs_a_text}console.log('{word}', f(1, process.argv.length));\n", strict=strict),
                    )

    def test_a_pattern_for_what_the_host_calls_keeps_nothing_of_the_string_array(self):
        for held, (strings, word) in _STRING_ARRAYS.items():
            for strict in BOTH_MODELS:
                with self.subTest(held=held, strict=strict):
                    self.assertEqual(
                        folded(F'{strings}console.log(D(0x1));\n', strict=strict, entrypoints=('*',)),
                        F"console.log('{word}');",
                    )

    @requires_node
    def test_a_lookup_of_the_program_whose_name_a_pattern_matches_answers_the_host(self):
        source = _COLORS + 'function pick(i, d) { i = i - 1; var c = colors[i]; return c; }\nconsole.log(pick(1));\n'
        called = '\nconsole.log(pick(2));\n'
        for pattern in ('*', 'pi*'):
            for strict in BOTH_MODELS:
                with self.subTest(pattern=pattern, strict=strict):
                    self.assertEqual(
                        host_behavior(folded(source, strict=strict, entrypoints=(pattern,)) + called),
                        host_behavior(source + called),
                    )

    def test_the_string_array_stays_for_source_that_cannot_be_read_only_where_that_says_its_accessor(self):
        strings = a_variable('x', 'y') + PLAIN_READING_A_VARIABLE
        printed = "var A = ['x', 'y'];\nvar D = function(i, k) {\n  i = i - 0x0;\n  var v = A[i];\n  return v;\n};\n"
        for label, (unread, kept) in {
            'a function of an old engine': ("function document.onclick() { alert(D('0x0')); }", printed),
            'code compiled under a condition': ("@if (@_jscript) alert(D('0x0'));", printed),
            'a function of an old engine with names of its own': ('function document.onclick() { alert(Data); }', ''),
        }.items():
            with self.subTest(label=label):
                self.assertEqual(
                    folded(F"{strings}{unread}\nconsole.log(D('0x1'));\n", strict=False),
                    F"{kept}{unread}\nconsole.log('y');",
                )

    def test_a_rotation_behind_a_cookie_check_that_does_more_keeps_what_it_does(self):
        for strict in BOTH_MODELS:
            with self.subTest(strict=strict):
                self.assertEqual(
                    folded(_A_ROTATION_BEHIND_A_COOKIE_CHECK_THAT_DOES_MORE, strict=strict),
                    _A_ROTATION_BEHIND_A_COOKIE_CHECK_THAT_DOES_MORE_AS_PRINTED,
                )

    @wontfix('a program that brings an atob brings one that decodes base64')
    def test_an_atob_of_the_program_that_decodes_no_base64(self):
        source = _BASE64_WORDS_OF_THE_HOST + next(iter(BASE64_THROUGH_THE_HOST.values())) + "console.log(D('0x0'));\n"
        each_program_still_prints(self, {
            "globalThis.atob = function () { return 'evil'; };\n" + source: 'evil\n',
            "function atob() { return 'evil'; }\n" + source: 'evil\n',
        })

    @wontfix('the obfuscation chooses the names of its string array, so no code handed the global object reads them')
    def test_code_handed_the_global_object_that_reads_the_accessor_by_its_name(self):
        rows = _as_scripts({
            'a call': (F'{_TURNED_ONCE}(function (w) {{ console.log(w.D(0x0)); }}(globalThis));\n', 'world'),
            'a test': (F"{_TURNED_ONCE}(function (w) {{ console.log('D' in w); }}(globalThis));\n", 'true'),
        })
        self.assertEqual(what_each_deobfuscated_script_prints(rows), what_each_deobfuscated_script_pins(rows))

    @wontfix('the obfuscation chooses the names of its string array, so no string of the program is one of them')
    def test_the_accessor_stored_on_the_global_object_under_a_string_of_the_table(self):
        each_program_still_prints(self, {
            a_variable('text', 'defineProperty', 'D') + a_counted_rotation(1) + PLAIN_READING_A_VARIABLE
            + F"Object[D('0x0')](globalThis, D('0x1'), {{value: {_EVIL}}});\nconsole.log(D('0x2'));\n": 'evil\n',
        })

    @wontfix('the obfuscation chooses the names of its string array, so no code of the program stores one of them')
    def test_a_store_of_the_accessor_where_the_way_of_the_global_object_is_not_followed(self):
        rows = _as_scripts({
            label: (F'{_TURNED_ONCE}{store}\nconsole.log(D(0x0));\n', 'evil') for label, store in {
                'through call': F'(function (w) {{ w.D = {_EVIL}; }}.call(null, globalThis));',
                'through a method': F'var lib = {{install: function (w) {{ w.D = {_EVIL}; }}}};\nlib.install(globalThis);',
                'through the default of a parameter': F'(function (w = globalThis) {{ w.D = {_EVIL}; }}());',
                'an object a call gives': F'function make() {{ return {{D: {_EVIL}}}; }}\nObject.assign(globalThis, make());',
                'the object given by a call': (
                    F'function get() {{ return globalThis; }}\nvar w = get();\nObject.assign(w, {{D: {_EVIL}}});'
                ),
            }.items()
        })
        self.assertEqual(what_each_deobfuscated_script_prints(rows), what_each_deobfuscated_script_pins(rows))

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


class TestTheLooksAtARotationOfAVariable(KeptAnalysisTest):

    def test_the_string_array_goes_where_every_read_of_a_look_is_checked(self):
        for label in ('turned behind a cookie check', 'turned until a checksum fits', 'a rotation without an accessor'):
            source, expected, _ = _DECODED[label]
            with self.subTest(label=label):
                self.assertEqual(folded(source, strict=False), expected)

    def test_a_rotation_goes_once_the_wrapper_around_it_is_passed_undefined(self):
        def passing_undefined(ast: JsScript):
            call = next(
                node for node in ast.walk()
                if isinstance(node, JsCallExpression)
                and node.arguments
                and isinstance(node.arguments[0], JsIdentifier)
                and node.arguments[0].name == 'globalThis'
            )
            set_child_list(call, 'arguments', [call.arguments[0], JsIdentifier(name='undefined')])
        edited, later, fresh = a_later_run_and_one_from_scratch(
            '(function (w, undefined) {\n'
            'var fill = function (p, q) { while (q--) { p.push(undefined); } };\nfill([], 1);\n'
            F"{_WORDS}{a_rotation_behind_a_cookie_check(1)}w.console.log('done');\n}}(globalThis, 0));\n",
            passing_undefined,
            JsStringArrayResolver,
        )
        self.assertNotEqual(later, edited)
        self.assertEqual(later, fresh)
