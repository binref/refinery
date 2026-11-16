"""
SECURITY: every snippet here is hand-authored and benign, and Node only reads each one as a script,
running none of them. Nothing from `samples` may ever be fed to this.
"""
from __future__ import annotations

import inspect

from test import TestBase
from test.lib.scripts.js.comment_programs import (
    A_SLASH_THAT_OPENS_NO_COMMENT,
    every_program_holding_a_comment,
)
from test.lib.scripts.js.node.oracle import node_reads_as_a_program, requires_node
from test.lib.scripts.js.printing import dropped_source_characters, printed, well_formed
from test.lib.scripts.js.run import deobfuscate_source

from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer


#: Unread text opening with `-->` is written on the line of what precedes it, together with the
#: comments leading it, because at the head of a line `-->` opens a comment.
A_COMMENT_LEADING_UNREAD_TEXT = {
    'var a = 1; /* c */ --> note': (
        'var a = 1; /* c */ --> note',
        'var a = 1; --> note',
    ),
    'var a = 1; /* c */ /* d */ --> note': (
        'var a = 1; /* c */ /* d */ --> note',
        'var a = 1; --> note',
    ),
    '@@@ /* c */ x = 1;': (
        '@@@ /* c */ x = 1;',
        '@@@ /* c */ x = 1;',
    ),
    'x = 1; @@@ /* c */': (
        inspect.cleandoc("""
            x = 1;
            @@@
            /* c */
        """),
        inspect.cleandoc("""
            x = 1;
            @@@
        """),
    ),
    'async /*c*/ function f a b {}': (
        'async /*c*/ function f a b {}',
        'async /*c*/ function f a b {}',
    ),
    'switch (a) { case 1: async /*c*/ function f a {} }': (
        inspect.cleandoc("""
            switch (a) {
              case 1:
                async /*c*/ function f a {}
            }
        """),
        inspect.cleandoc("""
            switch (a) {
              case 1:
                async /*c*/ function f a {}
            }
        """),
    ),
    'x = /* c */ { b() {} d };': (
        inspect.cleandoc("""
            x = { b() {} d };
            /* c */
        """),
        'x = { b() {} d };',
    ),
    inspect.cleandoc("""
        /*c*/ #!x
        var y = 1;
    """): (
        inspect.cleandoc("""
            /*c*/
            #!x
            var y = 1;
        """),
        '\n#!x\nvar y = 1;',
    ),
}

#: The unclosed comment comes back even with comments stripped: without it the print would be a
#: program, and the file is not one.
A_COMMENT_THE_FILE_ENDS_INSIDE = {
    'x = 1; /* a': (
        inspect.cleandoc("""
            x = 1;
            /* a
        """),
        inspect.cleandoc("""
            x = 1;
            /* a
        """),
    ),
    '/* a': (
        '/* a',
        '/* a',
    ),
    'function f() { x; /* a': (
        inspect.cleandoc("""
            function f() {
              x;
            /* a
        """),
        inspect.cleandoc("""
            function f() {
              x;
            /* a
        """),
    ),
    'x = y[a /* c': (
        inspect.cleandoc("""
            x = y[a
            /* c
        """),
        inspect.cleandoc("""
            x = y[a
            /* c
        """),
    ),
}

A_COMMENT_BEFORE_THE_END_OF_A_LIST_THE_FILE_ENDS_INSIDE = {
    'function f() { x; /* a */': (
        inspect.cleandoc("""
            function f() {
              x;
            /* a */
        """),
        inspect.cleandoc("""
            function f() {
              x;
        """),
    ),
    'function f() { x; // a': (
        inspect.cleandoc("""
            function f() {
              x;
            // a
        """),
        inspect.cleandoc("""
            function f() {
              x;
        """),
    ),
    'class C { m() {} /* a */': (
        inspect.cleandoc("""
            class C {
              m() {}
            /* a */
        """),
        inspect.cleandoc("""
            class C {
              m() {}
        """),
    ),
    'switch (x) { case 1: y; /* a */': (
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
            /* a */
        """),
        inspect.cleandoc("""
            switch (x) {
              case 1:
                y;
        """),
    ),
    'class C { static { x; /* a */': (
        inspect.cleandoc("""
            class C {
              static {
                x;
            /* a */
        """),
        inspect.cleandoc("""
            class C {
              static {
                x;
        """),
    ),
    '{ x; /* a */': (
        inspect.cleandoc("""
            {
              x;
            /* a */
        """),
        inspect.cleandoc("""
            {
              x;
        """),
    ),
    'x = `abc${a /* c */': (
        inspect.cleandoc("""
            x = `abc${a
            /* c */
        """),
        'x = `abc${a',
    ),
    'x = `abc${ /* c */': (
        inspect.cleandoc("""
            x = `abc${
            /* c */
        """),
        'x = `abc${',
    ),
}

A_FILE_ALREADY_IN_THE_PRINTERS_FORM = (
    inspect.cleandoc("""
        x = 1;
        /* note */
    """),
    inspect.cleandoc("""
        x = 1;
        // note
    """),
    inspect.cleandoc("""
        x = 1;
        /* note
    """),
)


def every_file_holding_a_comment_that_is_no_program() -> dict[str, tuple[str, str]]:
    return {
        **A_COMMENT_LEADING_UNREAD_TEXT,
        **A_COMMENT_THE_FILE_ENDS_INSIDE,
        **A_COMMENT_BEFORE_THE_END_OF_A_LIST_THE_FILE_ENDS_INSIDE,
        'x = / /* c */': A_SLASH_THAT_OPENS_NO_COMMENT['x = / /* c */'],
    }


def every_file_holding_a_comment() -> dict[str, tuple[str, str]]:
    return {**every_program_holding_a_comment(), **every_file_holding_a_comment_that_is_no_program()}


def _stripped(source: str) -> str:
    return JsSynthesizer(strip_comments=True).convert(JsParser(source).parse())


def _kept_and_stripped(source: str) -> tuple[str, str]:
    return printed(source), _stripped(source)


class TestEveryCommentHasACarrier(TestBase):

    def test_the_printer_writes_each_file_as_recorded(self):
        rows = every_file_holding_a_comment()
        self.assertEqual({source: _kept_and_stripped(source) for source in rows}, rows)

    def test_printing_the_printed_text_again_changes_nothing(self):
        rows = every_file_holding_a_comment()
        self.assertEqual(
            {source: (printed(kept), _stripped(stripped)) for source, (kept, stripped) in rows.items()},
            rows,
        )

    def test_no_character_of_a_file_goes_missing_with_comments_kept(self):
        rows = every_file_holding_a_comment()
        self.assertEqual(
            {source: dropped_source_characters(source, kept) for source, (kept, _) in rows.items()},
            {source: '' for source in rows},
        )

    def test_a_file_already_in_the_printers_form_prints_back_as_written(self):
        rows = A_FILE_ALREADY_IN_THE_PRINTERS_FORM
        self.assertEqual({source: printed(source) for source in rows}, {source: source for source in rows})


class TestAFileIsAProgramWhereNodeReadsOne(TestBase):

    @staticmethod
    def _by_group() -> dict[str, bool]:
        return {
            **{source: True for source in every_program_holding_a_comment()},
            **{source: False for source in every_file_holding_a_comment_that_is_no_program()},
        }

    def test_the_verdict_answers_by_group(self):
        self.assertEqual(
            {source: well_formed(source) for source in every_file_holding_a_comment()},
            self._by_group(),
        )

    def test_the_file_says_whether_it_ended_inside_a_construct(self):
        rows = every_file_holding_a_comment()
        ended_inside = {
            *A_COMMENT_THE_FILE_ENDS_INSIDE,
            *A_COMMENT_BEFORE_THE_END_OF_A_LIST_THE_FILE_ENDS_INSIDE,
        }
        self.assertEqual(
            {source: JsParser(source).parse().terminated for source in rows},
            {source: source not in ended_inside for source in rows},
        )

    @requires_node
    def test_node_reads_a_program_exactly_where_the_verdict_says(self):
        self.assertEqual(
            {source: node_reads_as_a_program(source) for source in every_file_holding_a_comment()},
            self._by_group(),
        )


class TestTheDeobfuscatorKeepsTheCarriers(TestBase):

    def test_each_carried_comment_comes_back_where_it_stood(self):
        rows = {
            'console.log(1); /* a */': inspect.cleandoc("""
                console.log(1);
                /* a */
            """),
            'console.log(1); /* a': inspect.cleandoc("""
                console.log(1);
                /* a
            """),
            inspect.cleandoc("""
                #!/usr/bin/env node
                console.log(1);
            """): inspect.cleandoc("""
                #!/usr/bin/env node
                console.log(1);
            """),
            'function f() { console.log(1); /* a */ } f();': inspect.cleandoc("""
                console.log(1);
                /* a */
            """),
        }
        self.assertEqual({source: deobfuscate_source(source) for source in rows}, rows)
