from __future__ import annotations

from typing import NamedTuple

from test import TestBase
from test.lib.scripts import a_program
from test.lib.scripts.js.differential import (
    BOTH_MODELS,
    folded,
    prints,
    what_each_deobfuscated_script_pins,
    what_each_deobfuscated_script_prints,
    what_each_script_pins,
    what_each_script_prints,
)
from test.lib.scripts.js.node.oracle import Behavior, requires_node

_SAYS = a_program("""
    var n = +process.argv.length;
    n = n - n + 1;
    var say = function (x, y) { console.log('say', typeof x, x - n, y); return say; };
    var tell = function (x) { console.log('tell', n); return x; };
    var gone = n > 9 ? tell : undefined;
""") + '\n'


class _Wrapped(NamedTuple):
    through_a_wrapper: str
    written_directly: str
    output: Behavior


_COMES_OUT_AS_THE_CALL_WRITTEN_DIRECTLY = {
    'the argument has an effect': _Wrapped(
        '(function (f, x) { return f(x); }(say, ++n));',
        'say(++n);',
        prints('say number 0 undefined'),
    ),
    'the last of two arguments has an effect': _Wrapped(
        '(function (f, a, b) { return f(a, b); }(say, n, ++n));',
        'say(n, ++n);',
        prints('say number -1 2'),
    ),
    'both arguments have an effect': _Wrapped(
        '(function (f, a, b) { return f(a, b); }(say, n++, ++n));',
        'say(n++, ++n);',
        prints('say number -2 3'),
    ),
    'the wrapper nests two calls': _Wrapped(
        '(function (f, g, a) { return f(g(a)); }(say, tell, ++n));',
        'say(tell(++n));',
        prints('tell 2', 'say number 0 undefined'),
    ),
    'the wrapper calls what the call answers': _Wrapped(
        '(function (f, a, b) { return f(a)(b); }(say, 4, 5));',
        'say(4)(5);',
        prints('say number 3 undefined', 'say number 4 undefined'),
    ),
    'an argument gives the name of the callee another value': _Wrapped(
        '(function (f, a) { return f(a); }(say, (say = tell, 5)));',
        'say((say = tell, 5));',
        prints('say number 4 undefined'),
    ),
    'an argument is what another function answers': _Wrapped(
        '(function (f, a) { return f(a); }(say, tell(3)));',
        'say(tell(3));',
        prints('tell 1', 'say number 2 undefined'),
    ),
}

_PRINTS_THE_SAME = {
    'the wrapper swaps the arguments': (
        '(function (f, a, b) { return f(b, a); }(say, ++n, n++));',
        prints('say number -1 2'),
    ),
    'a call of the wrapper runs before the argument is used': (
        '(function (f, g, a) { return f(g(n), a); }(say, tell, ++n));',
        prints('tell 2', 'say number 0 2'),
    ),
    'a call of the wrapper reads nothing of the argument': (
        "(function (f, g, a) { return f(g(1), a); }(say, tell, console.log('argument')));",
        prints('argument', 'tell 1', 'say number 0 undefined'),
    ),
    'the callee is read off an object after the argument': (
        "var o = {get m() { console.log('get', n); return say; }};\n"
        "(function (o, k, v) { return o[k](v); }(o, 'm', ++n));",
        prints('get 2', 'say number 0 undefined'),
    ),
    'the callee is a method called without its object': (
        'var o = {m: function (x) { console.log(this === o, x); }};\n'
        '(function (f, a) { return f(a); }(o.m, ++n));',
        prints('false 2'),
    ),
    'the argument is used before the call': (
        '(function (f, a) { return a + f(1); }(function () { n = 7; return 1; }, ++n));\nconsole.log(n);',
        prints('7'),
    ),
    'the callee gets this as an argument': (
        'function T() {\n'
        '(function (f, a, b) { return f(a, b); }(function (t, g) { g.call(t); }, this, function () { console.log(this.q); }));\n'
        '}\nnew T();\nT.call({q: 3});',
        prints('undefined', '3'),
    ),
    'the call depends on a condition': (
        '(function (f, a) { return f && f(a); }(null, ++n));\nconsole.log(n);',
        prints('2'),
    ),
    'an optional call is cut short': (
        '(function (f, a) { return f?.(a); }(null, ++n));\nconsole.log(n);',
        prints('2'),
    ),
    'the callee is a name nothing declares': (
        'try { (function (f, a) { return f(a); }(missing, ++n)); } catch (e) { console.log(n); }',
        prints('1'),
    ),
    'the callee is no function': (
        'try { (function (f, a) { return f(a); }(null, ++n)); } catch (e) { console.log(n); }',
        prints('2'),
    ),
    'the callee is what a call of a function that may be missing answers': (
        'try { (function (f, a) { return f(a); }(gone?.(), ++n)); } catch (e) { console.log(e.name, n); }',
        prints('TypeError 2'),
    ),
    'the object read by key is what a function that may be missing answers': (
        "try { (function (o, k) { return o[k]; }(gone?.(), 'x')); } catch (e) { console.log(e.name, n); }",
        prints('TypeError 1'),
    ),
    'a key is read off what a wrapper answers of an object that may be missing': (
        "try { (function (o, k) { return o?.[k]; })(gone, 'x').y; } catch (e) { console.log(e.name, n); }",
        prints('TypeError 1'),
    ),
    'a key is read off what a declared wrapper answers of a function that may be missing': (
        'function w(f, a) { return f?.(a); }\ntry { w(gone, 5).y; } catch (e) { console.log(e.name, n); }',
        prints('TypeError 1'),
    ),
    'the wrapper constructs what it is passed': (
        "function K(a, b) { console.log('made', a, b, n); }\n(function (f, a) { return new f(a, n); }(K, ++n));",
        prints('made 2 2 2'),
    ),
    'the callee is eval, which reads other names where it is called by name': (
        "var x = 'global';\nfunction t(g) { var x = 'local'; return (function (f, a) { return f(a); }(eval, g())); }\n"
        "console.log(t(function () { console.log('text'); return 'x'; }));",
        prints('text', 'global'),
    ),
    'the arguments are spread': (
        '(function (f, a) { return f(...a); }(say, [++n, n]));',
        prints('say number 0 2'),
    ),
    'the callee is a name the object of a with statement has': (
        'var o = {own: function (x) { console.log(this === o, x); }};\n'
        'with (o) { (function (f, a) { return f(a); }(own, ++n)); }',
        prints('false 2'),
    ),
    'the callee is a name the object of a with statement has, beside a function of the wrapper': (
        'var o = {own: function (g) { console.log(this === o, g(3)); }};\n'
        'with (o) { (function (f, a) { return f(function (a) { return a; }, a); }(own, 5)); }',
        prints('false 3'),
    ),
    'code the wrapper runs on a condition changes what the argument reads': (
        "String.prototype.run = function () { n = 7; return 1; };\n"
        "(function (f, c, o, k, a) { return f(c && o[k](), a); }(say, n, 'text', 'run', ++n));",
        prints('say number -6 2'),
    ),
    'code the wrapper runs for one of two values changes what the argument reads': (
        "String.prototype.run = function () { n = 7; return 1; };\n"
        "(function (f, c, o, k, a) { return f(c ? o[k]() : 2, a); }(say, n, 'text', 'run', ++n));",
        prints('say number -6 2'),
    ),
    'code the wrapper runs to count a property up changes what the argument reads': (
        "Object.defineProperty(String.prototype, 'count', {get: function () { n = 7; return 1; }, set: function () {}});\n"
        "(function (f, o, k, a) { return f(o[k]++, a); }(say, 'text', 'count', ++n));",
        prints('say number -6 2'),
    ),
    'a function the wrapper calls on a condition changes the name it is passed': (
        'var set = function (x) { n = 7; return x; };\n'
        '(function (f, c, g, a) { return f(c && g(1), a); }(say, n, set, n));',
        prints('say number -6 1'),
    ),
}


class TestACallHandedToAOneLineWrapper(TestBase):

    def test_it_comes_out_as_the_call_written_directly(self):
        for label, (wrapped, direct, _) in _COMES_OUT_AS_THE_CALL_WRITTEN_DIRECTLY.items():
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertEqual(
                        folded(F'{_SAYS}{wrapped}\n', strict=strict),
                        folded(F'{_SAYS}{direct}\n', strict=strict),
                    )

    @requires_node
    def test_every_program_still_prints_what_it_printed(self):
        rows = {
            label: (F'{_SAYS}{code}\n', output)
            for label, code, output in (
                *((label, row.through_a_wrapper, row.output) for label, row in _COMES_OUT_AS_THE_CALL_WRITTEN_DIRECTLY.items()),
                *((label, code, output) for label, (code, output) in _PRINTS_THE_SAME.items()),
            )
        }
        self.assertEqual(what_each_script_prints(rows), what_each_script_pins(rows))
        self.assertEqual(what_each_deobfuscated_script_prints(rows), what_each_deobfuscated_script_pins(rows))
