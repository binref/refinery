"""
A wrapper is a function that disables itself when called:

    function W() { W = function () {}; }

A call `W(a, b)` runs `a` and `b` and answers `undefined`, so the deobfuscation writes it as the
statements `a; b;`, which is right only where the call reaches this declaration of `W`.

SECURITY: every program here is hand-authored in this file and benign. No sample and no stored
obfuscator fixture may be fed to this.
"""
from __future__ import annotations

import inspect

from typing import NamedTuple

from test import TestBase, opportunity
from test.lib.scripts.js.differential import Reading, before_and_after, prints
from test.lib.scripts.js.node.oracle import Behavior, requires_node
from test.lib.scripts.js.printing import printed
from test.lib.scripts.js.run import folded
from test.lib.scripts.js.text import a_program


def _throws(error: str) -> tuple[str, str]:
    return ('', error)


class Row(NamedTuple):
    """
    `text` is the text the deobfuscation has to answer with, `None` for the program printed back
    unchanged, and `cleaner` is a better answer that is accepted as well.
    """
    prints: Behavior
    text: str | None = None
    module: bool = False
    cleaner: str | None = None


A_WRAPPER_THE_EXPANSION_IS_WRONG_FOR = {
    a_program("""
        function W() { W = function () {}; }
        function outer() {
          function W(a) { console.log('real', a); }
          W(1);
        }
        outer();
        W(2);
        """): Row(
        prints('real 1'),
        inspect.cleandoc("""
            function W(a) {
              console.log('real', a);
            }
            W(1);
            2;
            """),
        cleaner=inspect.cleandoc("""
            function W(a) {
              console.log('real', a);
            }
            W(1);
            """),
    ),
    a_program("""
        function W(a) { console.log('outer', a); }
        function outer() {
          function W() { W = function () {}; }
          W(console.log(1));
        }
        outer();
        W(2);
        """): Row(
        prints('1', 'outer 2'),
        inspect.cleandoc("""
            function W(a) {
              console.log('outer', a);
            }
            console.log(1);
            W(2);
            """),
    ),
    a_program("""
        function W() { W = function () {}; }
        function W(a) { console.log('real', a); }
        W(1);
        """): Row(
        prints('real 1'),
        cleaner=inspect.cleandoc("""
            function W(a) {
              console.log('real', a);
            }
            W(1);
            """),
    ),
    a_program("""
        function W() { W = function () {}; }
        W = function (a) { console.log('real', a); };
        W(1);
        """): Row(prints('real 1')),
    a_program("""
        function W() { W = function () {}; }
        function g(a) { console.log('real', a); }
        W = g;
        W(1);
        """): Row(prints('real 1')),
    a_program("""
        function W() { W = function () {}; }
        var W = function (a) { console.log('real', a); };
        W(1);
        """): Row(
        prints('real 1'),
        cleaner=inspect.cleandoc("""
            var W = function(a) {
              console.log('real', a);
            };
            W(1);
            """),
    ),
    a_program("""
        function W() { W = function () {}; }
        for (var W of [function (a) { console.log('real', a); }]) { W(1); }
        """): Row(prints('real 1')),
    a_program("""
        function W() { W = function () {}; }
        for (var W in { a: 1 }) { }
        try { W(console.log(1)); } catch (e) { console.log('threw'); }
        console.log('end');
        """): Row(prints('1', 'threw', 'end')),
    a_program("""
        function W() { W = function () {}; }
        var g = W;
        W(0);
        console.log(g === W);
        """): Row(prints('false')),
    a_program("""
        var o = {};
        function W() { W = function () {}; }
        with (o) { W = function (a) { console.log('real', a); }; }
        W(1);
        """): Row(prints('real 1')),
    a_program("""
        var o = {};
        function W() { W = function () {}; }
        var g;
        with (o) { g = W; }
        W(0);
        console.log(g === W);
        """): Row(prints('false')),
    a_program("""
        W(1);
        { function W() { W = function () {}; } }
        console.log('after');
        """): Row(_throws('TypeError')),
    a_program("""
        function W() { W = function () {}; }
        eval("W = function (a) { console.log(2, a); }");
        W(1);
        """): Row(
        prints('2 1'),
        inspect.cleandoc("""
            function W() {
              W = function() {};
            }
            W = function(a) {
              console.log(2, a);
            };
            W(1);
            """),
    ),
    a_program("""
        function W(a) { console.log('real', a); }
        function outer() {
          { function W() { W = function () {}; } }
          W(console.log(1));
        }
        outer();
        W(2);
        """): Row(prints('1', 'real 2')),
    a_program("""
        function W(a) { console.log('real', a); }
        function outer() {
          L: function W() { W = function () {}; }
          W(console.log(1));
        }
        outer();
        W(2);
        """): Row(prints('1', 'real 2')),
    a_program("""
        function W() { W = function () {}; }
        W(console.log(1));
        export { W };
        console.log(2);
        """): Row(prints('1', '2'), module=True),
}


A_WRAPPER_THE_EXPANSION_IS_RIGHT_FOR = {
    a_program("""
        function W() { W = function () {}; }
        W(a = 1, b = 2, c = 3);
        console.log(a, b, c);
        """): Row(
        prints('1 2 3'),
        inspect.cleandoc("""
            a = 1;
            b = 2;
            c = 3;
            console.log(a, b, c);
            """),
    ),
    a_program("""
        W(console.log(1));
        function W() { W = function () {}; }
        console.log(2);
        """): Row(
        prints('1', '2'),
        inspect.cleandoc("""
            console.log(1);
            console.log(2);
            """),
    ),
    a_program("""
        function W() { W = function () {}; }
        var arr = [1];
        W(...arr);
        W(console.log(3));
        console.log(4);
        """): Row(
        prints('3', '4'),
        inspect.cleandoc("""
            function W() {
              W = function() {};
            }
            var arr = [1];
            W(...arr);
            console.log(3);
            console.log(4);
            """),
        cleaner=inspect.cleandoc("""
            var arr = [1];
            console.log(3);
            console.log(4);
            """),
    ),
    a_program("""
        function W() { W = function () {}; }
        var W;
        W(console.log(5));
        console.log(6);
        """): Row(
        prints('5', '6'),
        inspect.cleandoc("""
            console.log(5);
            console.log(6);
            """),
    ),
    a_program("""
        var o = {};
        function W() { W = function () {}; }
        with (o) { W(console.log(7)); }
        console.log(8);
        """): Row(
        prints('7', '8'),
        inspect.cleandoc("""
            var o = {};
            with (o) {
              console.log(7);
            }
            console.log(8);
            """),
    ),
    a_program("""
        function W() { W = function () {}; }
        W(console.log(9));
        export { readFile } from 'node:fs';
        console.log(10);
        """): Row(
        prints('9', '10'),
        inspect.cleandoc("""
            console.log(9);
            export { readFile } from 'node:fs';
            console.log(10);
            """),
        module=True,
    ),
    a_program("""
        function W() { W = function () {}; }
        W(console.log(11));
        export {};
        console.log(12);
        """): Row(
        prints('11', '12'),
        inspect.cleandoc("""
            console.log(11);
            export {};
            console.log(12);
            """),
        module=True,
    ),
}


AN_APPLICATION_THE_EXPANSION_IS_NOT_WRITTEN_FOR = {
    a_program("""
        function W() { W = function () {}; }
        console.log(typeof W`x`);
        """): Row(prints('undefined'), cleaner="console.log('undefined');"),
    a_program("""
        function W() { W = function () {}; }
        var y = new W();
        console.log(typeof y);
        """): Row(prints('object')),
}


A_REDUCTION_THE_ADMISSION_GIVES_UP = {
    a_program("""
        function W() { W = function () {}; }
        W(console.log(0));
        console.log(typeof W);
        """): Row(
        prints('0', 'function'),
        cleaner=inspect.cleandoc("""
            console.log(0);
            console.log('function');
            """),
    ),
    a_program("""
        function W() { W = function () {}; }
        W(console.log(0));
        console.log(W.name);
        """): Row(
        prints('0', 'W'),
        cleaner=inspect.cleandoc("""
            console.log(0);
            console.log('W');
            """),
    ),
    a_program("""
        export function W() { W = function () {}; }
        W(console.log(1));
        console.log(2);
        """): Row(prints('1', '2'), module=True),
}


def _the_text_each_program_has_to_come_back_as(rows: dict[str, Row]) -> dict[str, str]:
    return {
        source: printed(source) if row.text is None else row.text
        for source, row in rows.items()
    }


def _the_texts_each_program_may_come_back_as(rows: dict[str, Row]) -> dict[str, tuple[str, ...]]:
    required = _the_text_each_program_has_to_come_back_as(rows)
    return {
        source: (required[source],) if row.cleaner is None else (required[source], row.cleaner)
        for source, row in rows.items()
    }


def _what_each_program_prints(rows: dict[str, Row]):
    return {source: before_and_after(source, Reading.ES_MODULE if row.module else Reading.MODULE) for source, row in rows.items()}


def _what_each_program_printed(rows: dict[str, Row]):
    return {source: (row.prints, row.prints) for source, row in rows.items()}


class TestOnlyACallThatReachesTheWrapperIsExpanded(TestBase):

    def _assert_each_program_comes_back_as_one_of_its_texts(self, rows: dict[str, Row]):
        for source, texts in _the_texts_each_program_may_come_back_as(rows).items():
            with self.subTest(source=source):
                self.assertIn(folded(source), texts)

    def test_a_call_the_expansion_is_wrong_for_is_left_standing(self):
        self._assert_each_program_comes_back_as_one_of_its_texts(
            A_WRAPPER_THE_EXPANSION_IS_WRONG_FOR
        )

    def test_a_wrapper_the_expansion_is_right_for_is_still_expanded(self):
        self._assert_each_program_comes_back_as_one_of_its_texts(
            A_WRAPPER_THE_EXPANSION_IS_RIGHT_FOR
        )

    def test_an_application_the_expansion_is_not_written_for_is_left_standing_or_answered(self):
        self._assert_each_program_comes_back_as_one_of_its_texts(
            AN_APPLICATION_THE_EXPANSION_IS_NOT_WRITTEN_FOR
        )

    def test_a_reduction_the_admission_gives_up_is_given_up_or_made_in_full(self):
        self._assert_each_program_comes_back_as_one_of_its_texts(
            A_REDUCTION_THE_ADMISSION_GIVES_UP
        )

    @opportunity
    def test_a_program_a_row_names_a_cleaner_text_for_comes_back_as_that_text(self):
        rows = {
            source: row
            for group in (
                A_WRAPPER_THE_EXPANSION_IS_WRONG_FOR,
                A_WRAPPER_THE_EXPANSION_IS_RIGHT_FOR,
                AN_APPLICATION_THE_EXPANSION_IS_NOT_WRITTEN_FOR,
                A_REDUCTION_THE_ADMISSION_GIVES_UP,
            )
            for source, row in group.items()
            if row.cleaner is not None
        }
        for source, row in rows.items():
            with self.subTest(source=source):
                self.assertEqual(folded(source), row.cleaner)


@requires_node
class TestTheProgramPrintsWhatItPrinted(TestBase):

    def test_a_wrapper_the_expansion_is_wrong_for_prints_what_it_printed(self):
        rows = A_WRAPPER_THE_EXPANSION_IS_WRONG_FOR
        self.assertEqual(_what_each_program_prints(rows), _what_each_program_printed(rows))

    def test_a_wrapper_the_expansion_is_right_for_prints_what_it_printed(self):
        rows = A_WRAPPER_THE_EXPANSION_IS_RIGHT_FOR
        self.assertEqual(_what_each_program_prints(rows), _what_each_program_printed(rows))

    def test_an_application_the_expansion_is_not_written_for_prints_what_it_printed(self):
        rows = AN_APPLICATION_THE_EXPANSION_IS_NOT_WRITTEN_FOR
        self.assertEqual(_what_each_program_prints(rows), _what_each_program_printed(rows))

    def test_a_reduction_the_admission_gives_up_was_never_a_wrong_answer(self):
        rows = A_REDUCTION_THE_ADMISSION_GIVES_UP
        self.assertEqual(_what_each_program_prints(rows), _what_each_program_printed(rows))
