from __future__ import annotations

from test import TestBase
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation.protective_programs import (
    FACTORY,
    GUARD_OF_THE_TRAP,
    PAYLOADS,
    STARTS,
    TRAP,
    TRAPS,
    a_guard,
    a_trap,
)
from test.lib.scripts.js.differential import (
    BOTH_MODELS,
    folded,
    prints,
    what_each_deobfuscated_script_pins,
    what_each_deobfuscated_script_prints,
    what_each_script_pins,
    what_each_script_prints,
)
from test.lib.scripts.js.node.oracle import host_behavior, requires_node

_MAIN = "console.log('main');\n"

_GUARD = a_guard(PAYLOADS['its own text against a slow pattern'])

_GUARDED = {
    **{F'a guard testing {way}': FACTORY + a_guard(payload) + _MAIN for way, payload in PAYLOADS.items()},
    'two guards': (
        FACTORY + a_guard(PAYLOADS['the text of two functions'])
        + a_guard(PAYLOADS['its own text against a slow pattern'], 'h') + _MAIN
    ),
    'a guard called through a wrapper': (
        FACTORY + "(function () { (function (f, a, b) { return f(a, b); }(F, this, function () {"
        " var a = new RegExp('function *\\\\( *\\\\)'); return a.test('x'); }))(); }());\n" + _MAIN
    ),
}

_TRAPPED = {
    **{
        F'{start}, for a trap of {kind}': trap + call + _MAIN
        for kind, trap in TRAPS.items()
        for start, call in STARTS.items()
    },
    'a trap and its guard': FACTORY + GUARD_OF_THE_TRAP + TRAP + STARTS['an interval handed the trap'] + _MAIN,
}

#: Programs with nothing but protective code before what they print. Node ends the ones it runs
#: (`_PRINTS_THE_SAME`); an interval never ends.
_PROTECTED = {**_GUARDED, **_TRAPPED}

_EVIL = "function () { console.log('evil'); }"

_STORES = {
    'defined on the global object': F"Object.defineProperty(globalThis, 'NAME', {{value: {_EVIL}}});\n",
    'assigned to the global object': F'Object.assign(globalThis, {{NAME: {_EVIL}}});\n',
    'stored by a function that is handed the global object': F'(function (w) {{ w.NAME = {_EVIL}; }}(globalThis));\n',
}

_GUARD_WITHOUT_ITS_CALL = _GUARD.replace('g();\n', '')

_PRINTS_THE_SAME = {
    **{label: (source, prints('main')) for label, source in _GUARDED.items()},
    'a trap that is called': (TRAP + STARTS['a call'] + _MAIN, prints('main')),
    'the answers of a trap are read': (TRAP + 'console.log(typeof D(1), D());\n', prints('function undefined')),
    'a trap is handed to the program': (
        TRAP + "function count(f) { return f.length; }\nconsole.log(count(D));\nD();\n", prints('1')
    ),
    'a trap is a value of the program': (TRAP + 'var o = {D: D};\nD();\nconsole.log(typeof o.D);\n', prints('function')),
    'a timer that does more than start the trap': (
        TRAP + "setTimeout(function () { D(); console.log('late'); }, 1);\n" + _MAIN, prints('main', 'late')
    ),
    'a timer whose handle is kept': (TRAP + 'var t = setTimeout(D, 1);\nconsole.log(typeof t);\n', prints('object')),
    'a timer whose delay has an effect': (TRAP + "setTimeout(D, (console.log('delay'), 1));\n", prints('delay')),
    'a timer that passes the trap an argument of the program': (
        TRAP + "setTimeout(D, 1, {get x() { return 1; }}, console.log('argument'));\n", prints('argument')
    ),
    'a timer of the program': (
        TRAP + "function setInterval(f, t) { console.log('mine', t); }\nsetInterval(D, 4000);\n", prints('mine 4000')
    ),
    'a method named like a timer': (
        TRAP + a_program("""
            var o = {setInterval: function (f, t) { console.log('mine', t); }, go: function () { this.setInterval(D, 4000); }};
            o.go();
        """),
        prints('mine 4000'),
    ),
    'a trap started on a condition': (
        TRAP + "if (process.argv.length > 99) D(); else console.log('other');\n", prints('other')
    ),
    'a trap started in a loop': (TRAP + 'for (var i = 0; i < 2; i++) D();\nconsole.log(i);\n', prints('2')),
    'a parameter of the name of the trap': (
        TRAP + "function h(D) { D(); }\nh(function () { console.log('own'); });\nD();\n", prints('own')
    ),
    'a function that counts and prints': (
        a_trap("if (c > 2) throw 1; console.log(c); if (c < 0) debugger;") + 'D();\n', prints('0', '1', '2')
    ),
    'a function that counts for the program': (
        'var n = 0;\n' + a_trap('n = Math.max(n, c > 9 ? 9 : c); if (c < 0) debugger;') + 'D();\nconsole.log(n);\n', prints('9')
    ),
    'a function that repeats what it is passed': (
        a_program("""
            function T(cb) { function g(k) { if (k > 1) return; cb.call(null, k); g(++k); } try { g(0); } catch (e) {} }
            setTimeout(T, 1, function (k) { console.log('work', k); });
        """),
        prints('work 0', 'work 1'),
    ),
    'a trap that tells what stopped it': (
        TRAP.replace('catch (y) {}', "catch (y) { console.log('stopped'); }") + 'D();\n', prints('stopped')
    ),
    'a guard whose payload prints a text about functions': (
        FACTORY + "var g = F(this, function () { console.log('function (x) {}'); });\ng();\n" + _MAIN,
        prints('function (x) {}', 'main'),
    ),
    **{
        F'a guard {store}': (
            FACTORY + _GUARD_WITHOUT_ITS_CALL + code.replace('NAME', 'g') + 'g();\n' + _MAIN, prints('evil', 'main')
        )
        for store, code in _STORES.items()
    },
    **{
        F'a trap {store}': (TRAP + code.replace('NAME', 'D') + 'D();\n' + _MAIN, prints('evil', 'main'))
        for store, code in _STORES.items()
    },
}


class TestProtectiveCode(TestBase):

    def test_it_is_removed(self):
        for label, source in _PROTECTED.items():
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertEqual(folded(source, strict=strict), _MAIN.strip())

    def test_it_is_removed_from_a_function(self):
        for label in (
            'a guard testing its own text against a slow pattern',
            'a call, for a trap of code made from a text',
            'a trap and its guard',
        ):
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertEqual(
                        folded(F'function main() {{\n{_PROTECTED[label]}}}\nmain();\nmain();\n', strict=strict),
                        folded(F'function main() {{\n{_MAIN}}}\nmain();\nmain();\n', strict=strict),
                    )

    @requires_node
    def test_every_program_still_prints_what_it_printed(self):
        self.assertEqual(what_each_script_prints(_PRINTS_THE_SAME), what_each_script_pins(_PRINTS_THE_SAME))
        self.assertEqual(
            what_each_deobfuscated_script_prints(_PRINTS_THE_SAME),
            what_each_deobfuscated_script_pins(_PRINTS_THE_SAME),
        )

    @requires_node
    def test_a_trap_the_host_calls_by_name_answers_it(self):
        source = F'{TRAP}D();\n{_MAIN}'
        called = '\nconsole.log(typeof D(1));\n'
        self.assertEqual(host_behavior(source + called), prints('main', 'function'))
        for strict in BOTH_MODELS:
            with self.subTest(strict=strict):
                self.assertEqual(
                    host_behavior(folded(source, strict=strict, entrypoints=('D',)) + called),
                    prints('main', 'function'),
                )
