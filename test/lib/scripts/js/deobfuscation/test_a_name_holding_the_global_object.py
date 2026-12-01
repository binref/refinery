"""
SECURITY: the programs here run in Node, and every one is hand-authored in this file and benign. No
sample and no stored obfuscator fixture may ever be added here.
"""
from __future__ import annotations

from test import TestBase, opportunity
from test.lib.scripts import a_program
from test.lib.scripts.js.differential import Reading, before_and_after
from test.lib.scripts.js.node.oracle import host_behavior, requires_node
from test.lib.scripts.js.run import folded


A_NAME_HOLDS_THE_GLOBAL_OBJECT = {
    'a read through the name': a_program("""
        var q = 1;
        var w = globalThis;
        console.log(w.q);
        """),
    'a write through the name': a_program("""
        var q = 1;
        var w = globalThis;
        w.q = 2;
        console.log(q);
        """),
    'a guard names it once': a_program("""
        var q = 1;
        var w = globalThis || {};
        w.q = 2;
        console.log(q);
        """),
    'a call through the name': a_program("""
        var q = function (a) { console.log('q', a); };
        var w = globalThis;
        w.q(1);
        """),
    'a chain of two names': a_program("""
        var q = 1;
        var w = globalThis;
        var v = w;
        console.log(v.q);
        v.q = 2;
        console.log(q);
        """),
    'the name is handed to a call': a_program("""
        var q = 1;
        var w = globalThis;
        function a(g, k) { g[k] = 2; }
        a(w, 'q');
        console.log(q);
        """),
    'the name is given the object after its declaration': a_program("""
        var q = 1;
        var w;
        w = globalThis;
        w.q = 2;
        console.log(q);
        """),
    'the name is rebound to the object': a_program("""
        var secret = 'S';
        var g = {};
        g = globalThis;
        console.log(g.secret);
        """),
    'a chain of five names': a_program("""
        var q = 1;
        var a = globalThis;
        var b = a;
        var c = b;
        var d = c;
        var e = d;
        e.q = 2;
        console.log(q);
        """),
    'two names copying each other': a_program("""
        var q = 1;
        var a, b;
        a = globalThis;
        if (q > 5) { a = b; }
        b = a;
        b.q = 2;
        console.log(q);
        """),
    'a conditional chooses the spelling': a_program("""
        var q = 1;
        var w = typeof window !== 'undefined' ? window : globalThis;
        w.q = 2;
        console.log(q);
        """),
    'a test guards the spelling': a_program("""
        var q = 1;
        var w = typeof globalThis === 'object' && globalThis || {};
        w.q = 2;
        console.log(q);
        """),
    'a read through a name a conditional gives the object': a_program("""
        var q = 'kept';
        var w = typeof window !== 'undefined' ? window : globalThis;
        console.log(w.q);
        """),
    'a read through the root a library finds': a_program("""
        var q = 'kept';
        var root = typeof self == 'object' && self.self === self && self
          || typeof global == 'object' && global.global === global && global
          || this;
        console.log(root.q);
        """),
    'a write through the name inside a called function': a_program("""
        var g = 1;
        var w = globalThis;
        function f() { w.g = 2; }
        f();
        console.log(g);
        """),
    'a write through the name inside a callback': a_program("""
        var g = 1;
        var w = globalThis;
        [0].forEach(function () { w.g = 2; });
        console.log(g);
        """),
    'a write through a global object a body answers, read by a function': a_program("""
        function A(i) { return K + i; }
        var K = 'x';
        var g = Function('return this')();
        g.K = 'y';
        console.log(A(0));
        """),
    'a write through a local name in a function expression called with an argument': a_program("""
        var x = 1;
        (function (w) {
          var g = globalThis;
          g.x = 2;
          return w;
        })({});
        console.log(x);
        """),
}


@requires_node
class TestANameHoldingTheGlobalObjectReachesTheGlobals(TestBase):

    def test_every_program_behaves_the_way_the_host_does(self):
        for label, source in A_NAME_HOLDS_THE_GLOBAL_OBJECT.items():
            with self.subTest(label):
                before, after = before_and_after(source, Reading.SCRIPT)
                self.assertEqual(after, before)

    def test_a_write_through_a_name_holding_it_in_a_function_behaves_the_way_the_host_does_under_either_model(self):
        rows = {
            'a name holding globalThis': (
                'var k = 5; var G = globalThis; function f() { G.k = 1; } f(); console.log(k);'
            ),
            'a name holding the global object a body answers': (
                "var k = 5; function f() { var g = Function('return this')(); g.k = 7; } f(); console.log(k);"
            ),
        }
        self.assertEqual(
            {
                (label, strict): host_behavior(folded(source, strict=strict))
                for label, source in rows.items()
                for strict in (False, True)
            },
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


A_NAME_THAT_MAY_HOLD_THE_GLOBAL_OBJECT = {
    'a call through the name': a_program("""
        function f() { console.log('global'); }
        var w = { f: function () { console.log('own'); } };
        if (Math.random() > 2) { w = globalThis; }
        w.f();
        """),
    'a store through the name': a_program("""
        var o = {};
        var w = { o: {} };
        if (Math.random() > 2) { w = globalThis; }
        w.o.k = 1;
        console.log('k' in o);
        """),
    'a line-break check called through the name': a_program(r"""
        function subject() { return 1; }
        var check = function () { return new RegExp('\n').test(subject); };
        var w = { check: function () { return 'own'; } };
        if (Math.random() > 2) { w = globalThis; }
        console.log(w.check());
        console.log(check());
        """),
}


@requires_node
class TestANameThatMayHoldTheGlobalObjectIsNotTakenForIt(TestBase):

    def test_every_program_behaves_the_way_the_host_does(self):
        for label, source in A_NAME_THAT_MAY_HOLD_THE_GLOBAL_OBJECT.items():
            with self.subTest(label):
                before, after = before_and_after(source, Reading.SCRIPT)
                self.assertEqual(after, before)


_BOTH_READS_FOLDED = a_program("""
    console.log(9);
    console.log(1);
    """).rstrip(chr(10))

_A_NAME_THAT_IS_NOT_THE_GLOBAL_OBJECT = {
    'a parameter spelled like the object is not it': (
        a_program("""
            var q = 1;
            function f(window) { console.log(window.q); }
            f({ q: 9 });
            console.log(q);
            """),
        (
            a_program("""
                function f(window) {
                  console.log(window.q);
                }
                f({ q: 9 });
                console.log(1);
                """).rstrip(chr(10)),
        ),
    ),
    'a name bound to an object literal is not it': (
        a_program("""
            var q = 1;
            var w = { q: 9 };
            console.log(w.q);
            console.log(q);
            """),
        (_BOTH_READS_FOLDED,),
    ),
    'the right of an and is what the name holds': (
        a_program("""
            var q = 1;
            var w = globalThis && { q: 9 };
            console.log(w.q);
            console.log(q);
            """),
        (
            a_program("""
                var w = globalThis && { q: 9 };
                console.log(w.q);
                console.log(1);
                """).rstrip(chr(10)),
            _BOTH_READS_FOLDED,
        ),
    ),
}

_A_NAME_WRITTEN_OVER_AFTER_IT_HELD_THE_OBJECT = (
    a_program("""
        var q = 1;
        var w = globalThis;
        w = { q: 9 };
        console.log(w.q);
        console.log(q);
        """),
    (
        a_program("""
            var w = globalThis;
            w = { q: 9 };
            console.log(w.q);
            console.log(1);
            """).rstrip(chr(10)),
        _BOTH_READS_FOLDED,
    ),
)


class TestANameThatIsNotTheGlobalObjectStillFolds(TestBase):

    def test_each_cost_row_folds_to_one_of_the_pinned_texts(self):
        for label, (source, expected) in _A_NAME_THAT_IS_NOT_THE_GLOBAL_OBJECT.items():
            with self.subTest(label):
                self.assertIn(folded(source), expected)

    def test_a_name_written_over_after_it_held_the_object_lets_the_read_of_q_fold(self):
        source, cleaner = _A_NAME_WRITTEN_OVER_AFTER_IT_HELD_THE_OBJECT
        only_the_plain_read_folded = a_program("""
            var q = 1;
            var w = globalThis;
            w = { q: 9 };
            console.log(w.q);
            console.log(1);
            """).rstrip(chr(10))
        self.assertIn(folded(source), (only_the_plain_read_folded, *cleaner))

    @opportunity
    def test_a_name_written_over_after_it_held_the_object_folds_to_one_of_the_pinned_texts(self):
        source, expected = _A_NAME_WRITTEN_OVER_AFTER_IT_HELD_THE_OBJECT
        self.assertIn(folded(source), expected)

    @opportunity
    def test_a_read_through_a_name_holding_an_object_literal_folds_to_its_value(self):
        right_of_an_and = 'the right of an and is what the name holds'
        sources = {
            'a name written over after it held the object': _A_NAME_WRITTEN_OVER_AFTER_IT_HELD_THE_OBJECT[0],
            right_of_an_and: _A_NAME_THAT_IS_NOT_THE_GLOBAL_OBJECT[right_of_an_and][0],
        }
        for label, source in sources.items():
            with self.subTest(label):
                self.assertEqual(folded(source), _BOTH_READS_FOLDED)


@requires_node
class TestANameThatIsNotTheGlobalObjectFoldsWithoutChangingBehaviour(TestBase):

    def test_each_cost_row_behaves_the_way_the_host_does(self):
        for label, (source, _) in {
            **_A_NAME_THAT_IS_NOT_THE_GLOBAL_OBJECT,
            'a name written over after it held the object': _A_NAME_WRITTEN_OVER_AFTER_IT_HELD_THE_OBJECT,
        }.items():
            with self.subTest(label):
                before, after = before_and_after(source, Reading.SCRIPT)
                self.assertEqual(after, before)
