"""
SECURITY: every program here is hand-authored in this file and benign. No sample and no stored
obfuscator fixture may be fed to this.
"""
from __future__ import annotations

import inspect

from test import TestBase, backlog, todo, wontfix
from test.lib.scripts import a_program
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    before_and_after,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import host_behavior, requires_node
from test.lib.scripts.js.run import folded

_A_WRITE_NO_LONGER_BLOCKS_A_METHOD_CALL = {
    'a string method on a literal receiver': (
        a_program("""
            var k = process.env.KEY;
            globalThis[k] = 0;
            console.log('abc'.charAt(1));
            """),
        a_program("""
            var k = process.env.KEY;
            globalThis[k] = 0;
            console.log('b');
            """).rstrip(chr(10)),
    ),
}
"""
Each program stores a property on the global object under a key the analysis cannot read, and each
must still fold across it: a write cannot run code or read a value, so the call sitting behind it
folds as it would without the write. The write and its key are what stay — the recall cost of a
sound design, pinned here so it is a cost and not a regression.
"""

#: A top-level `const` is no property of the global object, so a store under a runtime key cannot
#: replace the decoder.
_A_DECODER_A_CONST_HOLDS_CALLED_ACROSS_THE_WRITE = a_program("""
    var k = process.env.KEY;
    globalThis[k] = 0;
    const d = function (s) {
      return s.charAt(1);
    };
    console.log(d('abc'));
    """)

_THE_DECODER_CALL_FOLDED = a_program("""
    var k = process.env.KEY;
    globalThis[k] = 0;
    const d = function(s) {
      return s.charAt(1);
    };
    console.log('b');
    """).rstrip(chr(10))

_THE_DECODER_CALL_FOLDED_AND_THE_DECODER_REMOVED = a_program("""
    var k = process.env.KEY;
    globalThis[k] = 0;
    console.log('b');
    """).rstrip(chr(10))

_A_GLOBAL_WRITTEN_UNDER_A_RUNTIME_KEY = {
    'the written name is the intrinsic a call spells': a_program("""
        var k = process.env.KEY || 'Math';
        globalThis[k] = { floor: function () { return 999; } };
        console.log(Math.floor(1.7));
        """),
    'the written name is a top-level var': a_program("""
        var q = 1;
        var k = process.env.KEY || 'q';
        globalThis[k] = 2;
        console.log(q);
        """),
    'the written name is reached through a name holding the object': a_program("""
        var g = globalThis;
        var k = process.env.KEY || 'String';
        g[k] = {};
        console.log(String.fromCharCode(65));
        """),
    'the written name is reached through that name in parentheses': a_program("""
        var g = globalThis;
        var k = process.env.KEY || 'String';
        (g)[k] = {};
        console.log(String.fromCharCode(65));
        """),
    'the written name holds a construction': a_program("""
        var h = Function('return 1;');
        var k = process.env.KEY || 'h';
        globalThis[k] = Function('return 2;');
        console.log(h());
        """),
}
"""
Each program resolves its key at runtime to a name the deobfuscator cannot see, so what the host
does is what decides: the write replaces that name, and the text the fold keeps must run the
replacement exactly as the original does. A read-naming surface answered none of these — a write
that names nothing withdraws nothing — and an unfettered exemption would have folded across the
replacement: these rows are what keeps the write fact routed.
"""

_A_DECODER_A_FUNCTION_DECLARATION_BINDS_REPLACED_BY_THE_WRITE = a_program("""
    var k = process.env.KEY || 'd';
    globalThis[k] = 0;
    function d(s) {
      return s.charAt(1);
    }
    console.log(d('abc'));
    """)


class TestAWriteThatNamesNothingStillFolds(TestBase):

    def test_each_program_folds_to_the_pinned_text(self):
        for label, (source, expected) in _A_WRITE_NO_LONGER_BLOCKS_A_METHOD_CALL.items():
            with self.subTest(label):
                self.assertEqual(folded(source), expected)

    def test_a_decoder_a_const_holds_folds_across_the_write(self):
        self.assertIn(folded(_A_DECODER_A_CONST_HOLDS_CALLED_ACROSS_THE_WRITE), (
            _THE_DECODER_CALL_FOLDED,
            _THE_DECODER_CALL_FOLDED_AND_THE_DECODER_REMOVED,
        ))

    def test_a_decoder_a_const_holds_is_removed_once_its_call_folds_across_the_write(self):
        self.assertEqual(
            folded(_A_DECODER_A_CONST_HOLDS_CALLED_ACROSS_THE_WRITE),
            _THE_DECODER_CALL_FOLDED_AND_THE_DECODER_REMOVED,
        )


@requires_node
class TestAGlobalWrittenUnderARuntimeKeyStillBinds(TestBase):

    def test_every_program_behaves_the_way_the_host_does(self):
        for label, source in _A_GLOBAL_WRITTEN_UNDER_A_RUNTIME_KEY.items():
            with self.subTest(label):
                before, after = before_and_after(source, Reading.SCRIPT)
                self.assertEqual(after, before)

    def test_a_host_throws_where_a_write_replaced_a_decoder_a_function_declaration_binds(self):
        source = _A_DECODER_A_FUNCTION_DECLARATION_BINDS_REPLACED_BY_THE_WRITE
        self.assertEqual(host_behavior(source), ('', 'TypeError'))

    def test_a_decoder_a_function_declaration_binds_is_not_folded_across_a_write_replacing_it(self):
        source = _A_DECODER_A_FUNCTION_DECLARATION_BINDS_REPLACED_BY_THE_WRITE
        self.assertEqual(Reading.SCRIPT.deobfuscated(source), ('', 'TypeError'))

_A_READ_THE_WRITE_HAS_NOT_REACHED = {
    'a read before the write': (
        a_program("""
            var s = 'abcdef';
            var k = process.env.KEY || 's';
            var t = s.charAt(2);
            globalThis[k] = 0;
            console.log(t);
            """),
        inspect.cleandoc("""
            var k = process.env.KEY || 's';
            var t = 'c';
            globalThis[k] = 0;
            console.log(t);
        """),
    ),
    'a read inside the write key': (
        a_program("""
            var s = 'abcdef';
            globalThis[s.charAt(0)] = 0;
            console.log(1);
            """),
        "console.log(1);",
    ),
    'a read behind a key that folds': (
        a_program("""
            var k = ['s'].join('');
            var q = 'abcdef';
            globalThis[k] = 0;
            var t = q.charAt(2);
            console.log(t);
            """),
        "console.log('c');",
    ),
}
"""
A read the write may replace, standing where the write has not run yet. The first reads before the
store; the second reads inside the store's own key, which the assignment evaluates before it stores
(§13.15.5); the third reads after the store, but behind a key that folds to a literal first — which
takes the write out of the runtime-key class entirely, so nothing volatile remains for the read to
be killed by. Each folds to the text pinned beside it.

The first row's `console.log(t)` is the located kill's own half: the key resolves at runtime to any
name, `t` among them, so the read after the store is not folded and a host whose `KEY` is `'t'` is
handed a program that still prints the written value. The second and third lose the store outright —
a literal key nothing reads names no binding the sweep must keep.
"""

_A_READ_BEFORE_THE_WRITE = a_program("""
    var s = 'abcdef';
    var k = process.env.KEY || 's';
    var t = s.charAt(2);
    globalThis[k] = 0;
    console.log(t);
    """)

_A_READ_THE_WRITE_HAS_REACHED = a_program("""
    var s = 'abcdef';
    var k = process.env.KEY || 's';
    globalThis[k] = 0;
    var t = s.charAt(2);
    console.log(t);
    """)


class TestAReadTheWriteHasNotReachedYetFolds(TestBase):

    def test_each_program_folds_to_the_pinned_text(self):
        for label, (source, expected) in _A_READ_THE_WRITE_HAS_NOT_REACHED.items():
            with self.subTest(label):
                self.assertEqual(folded(source), expected)


@requires_node
class TestAReadTheWriteHasReachedStaysStanding(TestBase):

    def test_each_program_still_prints_and_throws_what_the_host_does(self):
        self.assertEqual(
            before_and_after(_A_READ_BEFORE_THE_WRITE, Reading.SCRIPT),
            (prints('c'), prints('c')),
        )
        self.assertEqual(
            before_and_after(_A_READ_THE_WRITE_HAS_REACHED, Reading.SCRIPT),
            (('', 'TypeError'), ('', 'TypeError')),
        )


_A_CONSTRUCTION_INVOKED_UNDER_A_RUNTIME_KEY_WRITE = {
    'the write follows the invocation': (
        a_program("""
            var k, v;
            var f = Function("return 42;");
            var r = f();
            globalThis[k] = v;
            """),
        inspect.cleandoc("""
            var k, v;
            var r = 42;
            globalThis[k] = v;
        """),
    ),
    'the write precedes the invocation': (
        a_program("""
            var k, v;
            globalThis[k] = v;
            var f = Function("return 42;");
            var r = f();
            """),
        inspect.cleandoc("""
            var k, v;
            globalThis[k] = v;
            var f = Function("return 42;");
            var r = f();
        """),
    ),
}
"""
A script-scope name holding a construction is a property of the global object under the script
execution model, so a store under a runtime key may rebind it — the question the construction
resolver used to refuse on the presence of the write alone. The tampering oracle answers it with
the point supplied: a write guaranteed to follow the invocation does not reach the value the call
runs, so the construction resolves and its body folds; a write that may precede it keeps the call
standing exactly as before.
"""


class TestAConstructionUnderARuntimeKeyWrite(TestBase):

    def test_each_program_folds_to_the_pinned_text(self):
        for label, (source, expected) in _A_CONSTRUCTION_INVOKED_UNDER_A_RUNTIME_KEY_WRITE.items():
            with self.subTest(label):
                self.assertEqual(folded(source), expected)


_A_STORE_THROUGH_A_BASE_A_FOLD_TURNS_INTO_THE_GLOBAL_OBJECT = {
    'a typeof of the name the store may replace': (
        a_program("""
            var k = 'String', f = {};
            (1 && globalThis)[k] = f;
            console.log(typeof String);
            eval(k);
            """),
        'console.log(\'function\')',
    ),
    'a comparison of the clock the store may replace': (
        a_program("""
            var k = 'Date', f = { now: function () { return 0; } };
            (0, globalThis)[k] = f;
            console.log(Date.now() > 946684800000);
            eval(k);
            """),
        'console.log(true)',
    ),
}

_A_STORE_THROUGH_A_SPELLING_OF_THE_GLOBAL_OBJECT_NO_FOLD_REMOVES = {
    'a conditional between two of its names': a_program("""
        var k = location.hash.slice(1);
        (typeof window !== 'undefined' ? window : global)[k] = 5;
        console.log(Date.now() > 1000, typeof String);
        """),
    'the root a library finds': a_program("""
        var k = location.hash.slice(1);
        var root = typeof self == 'object' && self.self === self && self
          || typeof global == 'object' && global.global === global && global
          || this;
        root[k] = 5;
        console.log(Date.now() > 1000, typeof String);
        """),
    'the conditional an obfuscator writes for an update': a_program("""
        var map = {}, state = location.hash.length - 49, key = location.hash.slice(1);
        (state == -49 ? map : globalThis)[key]--;
        console.log(Date.now() > 1000, typeof String);
        """),
}

_A_STORE_THROUGH_THE_THIS_A_FUNCTION_CALLED_WITHOUT_A_RECEIVER_RETURNS = a_program("""
    var k = location.hash.slice(1);
    var g = (function () { return this; })();
    g[k] = 5;
    console.log(Date.now() > 1000, typeof String);
    """)

_A_STORE_THROUGH_A_PROPERTY_OF_THE_GLOBAL_OBJECT_NAMING_IT_AGAIN = a_program("""
    var k = location.hash.slice(1);
    globalThis.globalThis[k] = 5;
    console.log(Date.now() > 1000, typeof String);
    """)

_A_DECLARED_NAME_REACHED_THROUGH_A_BASE_SPELLED_ANOTHER_WAY = {
    'a read through a conditional': a_program("""
        var foo = 'kept';
        console.log((typeof window !== 'undefined' ? window : globalThis).foo);
        """),
    'a read under a run-time key through a conditional': a_program("""
        var secret = 'kept';
        var k = process.env.KEY || 'secret';
        console.log((typeof window !== 'undefined' ? window : globalThis)[k]);
        """),
    'a store through a conditional before a read': a_program("""
        var foo = 1;
        (process.env.KEY ? {} : globalThis).foo = 2;
        console.log(foo);
        """),
    'a global one function uses read through a conditional': a_program("""
        var foo;
        function f() { foo = 1; return foo; }
        console.log(f(), (typeof window !== 'undefined' ? window : globalThis).foo);
        """),
    'a function replaced through a conditional before its call': a_program("""
        function d() { return 'original'; }
        (process.env.KEY ? {} : globalThis).d = function () { return 'replaced'; };
        console.log(d());
        """),
    'a built-in replaced under a run-time key through a name given a conditional': a_program("""
        var g = typeof window !== 'undefined' ? window : globalThis;
        var k = process.env.KEY || 'String';
        g[k] = 5;
        console.log(typeof String);
        """),
    'a store through a conditional choosing another object before a read': a_program("""
        var foo = 1;
        (typeof window === 'undefined' ? {} : globalThis).foo = 2;
        console.log(foo);
        """),
    'a read through a conditional choosing another object': a_program("""
        var foo = 'global';
        var m = { foo: 'own' };
        console.log((typeof window === 'undefined' ? m : globalThis).foo);
        """),
    'a function replaced through a conditional choosing another object before its call': a_program("""
        function d() { return 'original'; }
        (typeof window === 'undefined' ? {} : globalThis).d = function () { return 'replaced'; };
        console.log(d());
        """),
    'a store through a name given the object before a read in one function': a_program("""
        var foo = 1;
        var g = globalThis;
        function f() { g.foo = 2; return foo; }
        console.log(f());
        """),
    'a store through a name given a conditional before a read in one function': a_program("""
        var foo = 1;
        var g = typeof window !== 'undefined' ? window : globalThis;
        function f() { g.foo = 2; return foo; }
        console.log(f());
        """),
    'a store through a conditional naming a name given the object before a read in one function': a_program("""
        var foo = 1;
        var g = globalThis;
        function f(c) { (c ? {} : g).foo = 2; return foo; }
        console.log(f(process.env.KEY));
        """),
}

_A_STORE_THROUGH_A_LOGICAL_ASSIGNMENT_TO_A_NAME_GIVEN_THE_GLOBAL_OBJECT = {
    'an or assignment': a_program("""
        var g = globalThis;
        var k = location.hash.slice(1);
        (g ||= {})[k] = 5;
        console.log(Date.now() > 1000, typeof String);
        """),
    'a nullish assignment': a_program("""
        var g = globalThis;
        var k = location.hash.slice(1);
        (g ??= {})[k] = 5;
        console.log(Date.now() > 1000, typeof String);
        """),
}

_THE_GLOBAL_OBJECT_HANDED_TO_A_FUNCTION_INSIDE_A_LITERAL = {
    'an array': a_program("""
        var k = location.hash.slice(1), v = { fromCharCode: function () { return 'X'; } };
        function f(a) { a[0][k] = v; }
        f([globalThis]);
        console.log(String.fromCharCode(65));
        """),
    'an object': a_program("""
        var k = location.hash.slice(1), v = { fromCharCode: function () { return 'X'; } };
        function f(a) { a.g[k] = v; }
        f({ g: globalThis });
        console.log(String.fromCharCode(65));
        """),
}


class TestAStoreUnderARuntimeKeyOnTheGlobalObjectSpelledAnotherWay(TestBase):

    def test_a_fold_that_turns_the_base_into_the_global_object_clears_no_fold_after_the_store(self):
        for label, (source, trusting_the_replaced_global) in _A_STORE_THROUGH_A_BASE_A_FOLD_TURNS_INTO_THE_GLOBAL_OBJECT.items():
            with self.subTest(label):
                self.assertNotIn(trusting_the_replaced_global, folded(source))

    def test_the_builtins_read_after_the_store_stay_standing(self):
        for label, source in _A_STORE_THROUGH_A_SPELLING_OF_THE_GLOBAL_OBJECT_NO_FOLD_REMOVES.items():
            with self.subTest(label):
                text = folded(source)
                self.assertIn('Date.now() > 1000', text)
                self.assertIn('typeof String', text)

    @todo
    def test_the_builtins_read_after_a_store_through_the_this_a_function_called_without_a_receiver_returns_stay_standing(self):
        text = folded(_A_STORE_THROUGH_THE_THIS_A_FUNCTION_CALLED_WITHOUT_A_RECEIVER_RETURNS)
        self.assertIn('Date.now() > 1000', text)
        self.assertIn('typeof String', text)

    @wontfix('a store under a run-time key through a property of the global object naming it again is a shape made up for a review')
    def test_the_builtins_read_after_a_store_through_a_property_of_the_global_object_naming_it_again_stay_standing(self):
        text = folded(_A_STORE_THROUGH_A_PROPERTY_OF_THE_GLOBAL_OBJECT_NAMING_IT_AGAIN)
        self.assertIn('Date.now() > 1000', text)
        self.assertIn('typeof String', text)

    @wontfix('a store through a logical assignment to a name holding the global object is a shape made up for a review')
    def test_the_builtins_read_after_a_store_through_a_logical_assignment_to_a_name_given_the_global_object_stay_standing(self):
        for label, source in _A_STORE_THROUGH_A_LOGICAL_ASSIGNMENT_TO_A_NAME_GIVEN_THE_GLOBAL_OBJECT.items():
            with self.subTest(label):
                text = folded(source)
                self.assertIn('Date.now() > 1000', text)
                self.assertIn('typeof String', text)

    @backlog
    def test_a_call_of_a_builtin_after_a_callee_stores_through_the_global_object_it_was_handed_stays_standing(self):
        for label, source in _THE_GLOBAL_OBJECT_HANDED_TO_A_FUNCTION_INSIDE_A_LITERAL.items():
            with self.subTest(label):
                self.assertIn('String.fromCharCode(65)', folded(source))


@requires_node
class TestADeclaredNameReachedThroughABaseSpelledAnotherWay(TestBase):

    def test_every_program_behaves_the_way_the_host_does(self):
        for label, source in _A_DECLARED_NAME_REACHED_THROUGH_A_BASE_SPELLED_ANOTHER_WAY.items():
            with self.subTest(label):
                before, after = before_and_after(source, Reading.SCRIPT)
                self.assertEqual(after, before)


A_NAME_A_GLOBAL_WRITE_UNDER_A_RUNTIME_KEY_REPLACES = {
    'a call': Program(
        inspect.cleandoc('''
            function W(a) { return a + 1; }
            function setGlobal(name, value) { globalThis[name] = value; }
            setGlobal("W", function () { return 9; });
            function f() { return W(1); }
            console.log(f());
        '''),
        prints('9'),
        Reading.SCRIPT,
    ),
    'a conversion': Program(
        inspect.cleandoc('''
            function W(a) { return a + 1; }
            function setGlobal(name, value) { globalThis[name] = value; }
            setGlobal("W", 5);
            function f() { return String(W); }
            console.log(f());
        '''),
        prints('5'),
        Reading.SCRIPT,
    ),
    'a constant': Program(
        inspect.cleandoc('''
            var k = 1;
            var x = "k";
            function g() { globalThis[x] = 2; }
            function f() { return k; }
            g();
            console.log(f());
        '''),
        prints('2'),
        Reading.SCRIPT,
    ),
}


A_FUNCTION_A_STORE_UNDER_A_RUNTIME_KEY_REPLACES_BEFORE_ITS_CALL = {
    'a function declared in a block, called through another function': (
        "{ function g(a) { return a.split('').reverse().join(''); } }"
        " globalThis[process.argv.length > 99 ? 'z' : 'g'] = function () { return 2; };"
        " function f() { return g('olleh'); } console.log(f());"
    ),
}


@requires_node
class TestAFunctionAStoreUnderARuntimeKeyReplacesIsNotRunInItsPlace(TestBase):

    def test_each_program_prints_what_it_printed_under_either_model(self):
        rows = A_FUNCTION_A_STORE_UNDER_A_RUNTIME_KEY_REPLACES_BEFORE_ITS_CALL
        self.assertEqual(
            {
                (label, strict): host_behavior(folded(source, strict=strict))
                for label, source in rows.items()
                for strict in (False, True)
            },
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


@requires_node
class TestANameAGlobalWriteUnderARuntimeKeyReplacesIsNotReadAsItsDeclaration(TestBase):

    def test_a_host_prints_what_each_program_pins(self):
        node_prints_what_each_program_pins(self, A_NAME_A_GLOBAL_WRITE_UNDER_A_RUNTIME_KEY_REPLACES)

    def test_each_program_still_prints_what_it_pins(self):
        each_program_still_prints_what_it_pins(self, A_NAME_A_GLOBAL_WRITE_UNDER_A_RUNTIME_KEY_REPLACES)
