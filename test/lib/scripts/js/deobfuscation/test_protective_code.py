from __future__ import annotations

from test import TestBase, opportunity, wontfix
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
    each_completion_value_still_holds,
    folded,
    prints,
    what_each_deobfuscated_script_pins,
    what_each_deobfuscated_script_prints,
    what_each_script_pins,
    what_each_script_prints,
)
from test.lib.scripts.js.node.oracle import behavior, host_behavior, requires_node

_MAIN = "console.log('main');\n"

_GUARD = a_guard(PAYLOADS['its own text against a slow pattern'])

#: The payload of a guard that finds nothing, so that a program Node runs with it still ends.
_FINDS_NOTHING = "function () { return new RegExp('function *\\\\( *\\\\)').test('x'); }"

_GUARDED = {
    **{F'a guard testing {way}': FACTORY + a_guard(payload) + _MAIN for way, payload in PAYLOADS.items()},
    'two guards': (
        FACTORY + a_guard(PAYLOADS['the text of two functions'])
        + a_guard(PAYLOADS['its own text against a slow pattern'], 'h') + _MAIN
    ),
    'a guard called through a wrapper': (
        FACTORY + '(function () { (function (f, a, b) { return f(a, b); }(F, this, function () {'
        " var a = new RegExp('function *\\\\( *\\\\)'); return a.test('x'); }))(); }());\n" + _MAIN
    ),
    'a guard in a function an operator calls': FACTORY + F'!function () {{ F(this, {_FINDS_NOTHING})(); }}();\n' + _MAIN,
    'a guard whose name is declared once more, with no value': 'var g;\n' + FACTORY + _GUARD + _MAIN,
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
        TRAP + 'function count(f) { return f.length; }\nconsole.log(count(D));\nD();\n', prints('1')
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
    'a timer on an object of the program chosen in place': (
        TRAP + a_program("""
            var o = {setInterval: function (f, t) { console.log('mine', t); }};
            (process.argv.length > 99 ? globalThis : o).setInterval(D, 4000);
        """),
        prints('mine 4000'),
    ),
    'a timer on the global object chosen with an effect': (
        TRAP + "(console.log('choice') ? globalThis : global).setTimeout(D, 1);\n", prints('choice')
    ),
    'a timer on a name that holds the global object or an object of the program': (
        TRAP + a_program("""
            var h = globalThis;
            if (process.argv.length < 99) h = {setInterval: function (f, t) { console.log('mine', t); }};
            h.setInterval(D, 4000);
        """),
        prints('mine 4000'),
    ),
    'a timer the program replaced through the object it runs on': (
        TRAP + a_program("""
            (function () { this.setTimeout = function (f, t) { console.log('mine', t); }; }).call(this);
            setTimeout(D, 1);
        """),
        prints('mine 1'),
    ),
    'a timer on an object the host may not have': (
        TRAP + 'try { window.setTimeout(D, 1); } catch (e) { console.log(e.name); }\n', prints('ReferenceError')
    ),
    'a timer on a name that has no value yet': (
        TRAP + 'var w;\ntry { w.setTimeout(D, 1); } catch (e) { console.log(e.name); }\nw = globalThis;\n', prints('TypeError')
    ),
    'a timer on what strict code in a function runs on': (
        TRAP + "(function () { 'use strict'; try { this.setTimeout(D, 1); } catch (e) { console.log(e.name); } }());\n",
        prints('TypeError'),
    ),
    'a trap started in a function that does more': (TRAP + "(function () { D(); console.log('more'); }());\n", prints('more')),
    'a trap started in a function that reads a name the host may not have': (
        TRAP + 'try { (function () { var h = window; D(); }()); } catch (e) { console.log(e.name); }\n', prints('ReferenceError')
    ),
    'a trap started in a function that stores into a variable of the program': (
        TRAP + 'var n = 0;\n(function () { n = 1; D(); }());\nconsole.log(n);\n', prints('1')
    ),
    'a trap started in a function that is passed what has an effect': (
        TRAP + "(function () { D(); }(console.log('argument')));\n", prints('argument')
    ),
    'a trap started on a condition': (
        TRAP + "if (process.argv.length > 99) D(); else console.log('other');\n", prints('other')
    ),
    'a trap started in a loop': (TRAP + 'for (var i = 0; i < 2; i++) D();\nconsole.log(i);\n', prints('2')),
    'a trap started under a label': (TRAP + 'x: D();\n' + _MAIN, prints('main')),
    'a guard called under a label': (FACTORY + _GUARD.replace('g();', 'x: g();') + _MAIN, prints('main')),
    'a guard without a name called under a label': (FACTORY + F'x: F(this, {_FINDS_NOTHING})();\n' + _MAIN, prints('main')),
    'a guard is made in a function of the program': (
        FACTORY + a_program("""
            var app = (function () {
              var g;
              g = F(this, function () { return 'x'.search('(((.+)+)+)+$'); });
              g();
              return function () { console.log('user'); };
            }());
            app();
        """),
        prints('user'),
    ),
    'a guard is passed what has an effect': (
        FACTORY + F"var g = F(this, {_FINDS_NOTHING});\ng(console.log('argument'));\n", prints('argument')
    ),
    'the factory is passed what has an effect': (
        FACTORY + F"var g = F(this, {_FINDS_NOTHING}, console.log('argument'));\ng();\n", prints('argument')
    ),
    'the function around a guard is passed what has an effect': (
        FACTORY + F"(function () {{ F(this, {_FINDS_NOTHING})(); }}(console.log('argument')));\n", prints('argument')
    ),
    'a text names a guard': (
        FACTORY + a_guard(_FINDS_NOTHING) + "console.log(eval('var z = typeof g; z'));\n", prints('function')
    ),
    'a text names a trap': (TRAP + "D();\nconsole.log(eval('var z = typeof D; z'));\n", prints('function')),
    'a text run in the global scope names a trap': (
        TRAP + "D();\nconsole.log((0, eval)('var z = typeof D; z'));\n", prints('function')
    ),
    'a text declares a function under the name of a trap': (
        TRAP + F'eval("function D() {{ ({_EVIL})(); }}");\nD();\n' + _MAIN, prints('evil', 'main')
    ),
    'a text stores a function under the name of a trap': (
        TRAP + F'console.log(eval("D = {_EVIL}; 1"));\nD();\n', prints('1', 'evil')
    ),
    'a parameter of the name of the trap': (
        TRAP + "function h(D) { D(); }\nh(function () { console.log('own'); });\nD();\n", prints('own')
    ),
    'a function that counts and prints': (
        a_trap('if (c > 2) throw 1; console.log(c); if (c < 0) debugger;') + 'D();\n', prints('0', '1', '2')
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

#: Programs that run code from a text, which their deobfuscation leaves a text and in which the name
#: `b` means something of the code itself or of the function around it.
_TEXTS = {
    'a parameter of a function made from texts': (
        "var f = new Function('a', 'b', 'return a + b');\nconsole.log(f(1, process.argv.length));\n"
    ),
    'a variable of a function made from texts': (
        "var f = new Function('a', 'var b = a + 1; return b');\nconsole.log(f(process.argv.length));\n"
    ),
    'a property': "var f = new Function('o', 'return {b: o.b}');\nconsole.log(f({b: process.argv.length}).b);\n",
    'a word of a string in code that runs a text': (
        "var f = new Function('x', 'eval(x); return \"plan b\"');\nconsole.log(f(process.argv.length));\n"
    ),
    'a parameter of a function in the text of an eval': (
        "function h(p) { 'use strict'; return eval('var q = function (b) { return b + 1; }; q(p)'); }\nconsole.log(h(1));\n"
    ),
    'a variable of the text of an eval in strict code': (
        "function h(p) { 'use strict'; return eval('var b = p + 1; b'); }\nconsole.log(h(1));\n"
    ),
    'a parameter of the function around an eval': (
        "function h(b) { 'use strict'; return eval('var q = b + 1; q'); }\nconsole.log(h(1));\n"
    ),
}


class TestProtectiveCode(TestBase):

    def test_it_is_removed(self):
        for label, source in _PROTECTED.items():
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertEqual(folded(source, strict=strict), _MAIN.strip())

    @opportunity
    def test_a_guard_called_through_a_wrapper_that_is_declared_is_removed(self):
        source = (
            'function w(f, a, b) { return f(a, b); }\n' + FACTORY
            + F'(function () {{ w(F, this, {_FINDS_NOTHING})(); }}());\n' + _MAIN
        )
        self.assertEqual([folded(source, strict=strict) for strict in BOTH_MODELS], [_MAIN.strip()] * 2)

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

    def test_a_file_of_nothing_but_functions_keeps_them_without_it(self):
        program = "function greet(name) { return 'hello ' + name; }\n"
        for label, protection in {
            **{start: TRAP + call for start, call in STARTS.items()},
            'a call in a function of its own': TRAP + '(function () { D(); }());\n',
            'an interval behind an object of small functions': (
                TRAP + '(function () { const s = {a: function (f) { return f(); }};'
                ' s.a(function () { setInterval(D, 4000); }); }());\n'
            ),
            'a guard': FACTORY + _GUARD,
            'a trap and its guard': FACTORY + GUARD_OF_THE_TRAP + TRAP,
        }.items():
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertEqual(folded(protection + program, strict=strict), folded(program, strict=strict))

    def test_a_pattern_for_what_the_host_calls_keeps_none_of_it(self):
        for label in (
            'a guard testing its own text against a slow pattern',
            'a call, for a trap of code made from a text',
        ):
            for strict in BOTH_MODELS:
                with self.subTest(label=label, strict=strict):
                    self.assertEqual(folded(_PROTECTED[label], strict=strict, entrypoints=('*',)), _MAIN.strip())

    def test_a_text_that_uses_its_name_for_something_else_keeps_none_of_it(self):
        for part, protected in {
            'a guard': FACTORY + a_guard(_FINDS_NOTHING, 'b'),
            'a trap': TRAP.replace('function D(', 'function b(') + 'b();\n',
        }.items():
            for label, program in _TEXTS.items():
                for strict in BOTH_MODELS:
                    with self.subTest(part=part, label=label, strict=strict):
                        self.assertEqual(folded(protected + program, strict=strict), folded(program, strict=strict))

    def test_a_text_run_outside_the_function_that_holds_it_keeps_none_of_it(self):
        program = "var f = new Function('x', 'return x + typeof g');\nconsole.log(f(process.argv.length));\n"
        for strict in BOTH_MODELS:
            with self.subTest(strict=strict):
                self.assertEqual(
                    folded(F'function main() {{\n{FACTORY}{_GUARD}{_MAIN}}}\nmain();\nmain();\n{program}', strict=strict),
                    folded(F'function main() {{\n{_MAIN}}}\nmain();\nmain();\n{program}', strict=strict),
                )

    @requires_node
    def test_every_program_still_prints_what_it_printed(self):
        self.assertEqual(what_each_script_prints(_PRINTS_THE_SAME), what_each_script_pins(_PRINTS_THE_SAME))
        self.assertEqual(
            what_each_deobfuscated_script_prints(_PRINTS_THE_SAME),
            what_each_deobfuscated_script_pins(_PRINTS_THE_SAME),
        )

    @requires_node
    def test_a_script_ending_in_the_start_of_a_trap_still_completes_with_what_that_answers(self):
        each_completion_value_still_holds(self, [
            F'{TRAP}5;\nD();\n',
            F'{TRAP}5;\nx: D();\n',
            F'{TRAP}5;\n(function () {{ D(); }}());\n',
            F'{TRAP}D();\n5;\n',
        ])

    @requires_node
    def test_a_timer_that_a_module_exports_still_runs(self):
        source = TRAP + "exports.setTimeout = function (f, t) { console.log('mine', t); };\nthis.setTimeout(D, 1);\n"
        self.assertEqual(behavior(source), prints('mine 1'))
        for strict in BOTH_MODELS:
            with self.subTest(strict=strict):
                self.assertEqual(behavior(folded(source, strict=strict, commonjs=True)), prints('mine 1'))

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

    @wontfix('an obfuscator writes a factory for each kind of guard and hands it no payload of the program')
    @requires_node
    def test_a_payload_of_the_program_that_a_guard_keeps_from_running_still_does_not_run(self):
        source = FACTORY + a_guard(_FINDS_NOTHING) + "F(this, function () { console.log('second'); })();\n" + _MAIN
        self.assertEqual(host_behavior(source), prints('main'))
        self.assertEqual(host_behavior(folded(source)), prints('main'))

    @wontfix('an obfuscator writes a factory that does nothing but make the function it answers')
    @requires_node
    def test_what_a_factory_prints_while_it_is_made_is_still_printed(self):
        source = FACTORY.replace('var t = true;', "var t = true; console.log('made');") + a_guard(_FINDS_NOTHING) + _MAIN
        self.assertEqual(host_behavior(source), prints('made', 'main'))
        self.assertEqual(host_behavior(folded(source)), prints('made', 'main'))

    @wontfix('an obfuscator writes the names it chose into the text of a direct eval alone')
    @requires_node
    def test_a_text_that_no_call_of_a_code_runner_shows_still_finds_what_it_names(self):
        rows = {
            label: (F'{TRAP}D();\n{program}', prints('function')) for label, program in {
                'eval under another name': "var e = eval;\nconsole.log(e('typeof D'));\n",
                'eval called by a method of it': "console.log(eval.call(null, 'typeof D'));\n",
                'a text with a part that is not known': "console.log(eval('typeof D //' + process.argv.length));\n",
            }.items()
        }
        self.assertEqual(what_each_script_prints(rows), what_each_script_pins(rows))
        self.assertEqual(what_each_deobfuscated_script_prints(rows), what_each_deobfuscated_script_pins(rows))

    @wontfix('a key the program reads off a parameter was written before the obfuscator chose the name')
    @requires_node
    def test_what_a_program_calls_through_a_parameter_that_holds_the_global_object_is_still_there(self):
        rows = {
            'a guard': (
                F'{FACTORY}{a_guard(_FINDS_NOTHING)}(function (w) {{ console.log(typeof w.g); }}(this));\n', prints('function')
            ),
            'a trap': (F'{TRAP}D();\n(function (w) {{ console.log(typeof w.D); }}(this));\n', prints('function')),
        }
        self.assertEqual(what_each_script_prints(rows), what_each_script_pins(rows))
        self.assertEqual(what_each_deobfuscated_script_prints(rows), what_each_deobfuscated_script_pins(rows))
