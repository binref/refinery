from __future__ import annotations

import inspect
import os
import unittest
import unittest.mock

from test import TestBase
from test.lib.scripts.js.node.oracle import (
    STRING_TIMERS,
    behavior,
    code_units,
    host_behavior,
    node_reads_as_a_program,
    requires_node,
)
from test.lib.scripts.js.text import a_program


@requires_node
class TestNodePrintsTheSameWhateverTheShellSaysAboutColors(TestBase):

    def test_a_number_is_printed_without_colors_when_the_shell_forces_them(self):
        with unittest.mock.patch.dict(os.environ, {'FORCE_COLOR': '3'}):
            self.assertEqual(behavior('console.log(1);', fresh=True), ('1\n', None))


@requires_node
class TestTheLineBreaksNodePrintsAreTheLineBreaksTheTestReads(TestBase):

    def test_a_carriage_return_alone_or_before_a_line_feed_is_read_as_node_printed_it(self):
        program = 'console.log("a" + String.fromCharCode(13) + "b" + String.fromCharCode(13, 10) + "c");'
        self.assertEqual(behavior(program, fresh=True), ('a\rb\r\nc\n', None))


@requires_node
class TestTheErrorAProgramEndsInIsTheOneNodeNames(TestBase):

    def test_each_uncaught_error_is_named_by_its_type_and_a_thrown_string_by_none(self):
        for program, error in [
            ('throw new Error("x");', 'Error'),
            ('throw new TypeError();', 'TypeError'),
            ('console.error("RangeError: printed first"); throw new TypeError("x");', 'TypeError'),
            ('throw "x";', 'ERROR'),
        ]:
            with self.subTest(program=program):
                self.assertEqual(behavior(program, fresh=True), ('', error))


@requires_node
class TestTheLineBreaksOfASnippetAreTheLineBreaksNodeChecks(TestBase):

    def test_a_backslash_before_a_carriage_return_and_line_feed_continues_a_string(self):
        self.assertTrue(node_reads_as_a_program('var s = "a\\\r\nb";'))


@requires_node
class TestAQuestionNodeCannotAnswerIsAnErrorAndNotAFailedAssertion(TestBase):

    def test_an_expression_that_throws_is_reported_as_an_error(self):
        with self.assertRaises(RuntimeError):
            code_units(['(function () { throw new Error(); })()'])


@requires_node
class TestTheHostRunsAClassicScript(TestBase):

    def test_code_run_from_a_string_finds_a_top_level_let(self):
        self.assertEqual(host_behavior('let k = 5; Function("console.log(k)")();'), ('5\n', None))

    def test_a_host_calls_a_top_level_const_by_name(self):
        self.assertEqual(
            host_behavior("const run = function () { return 'r'; };", calls=('run',)),
            (a_program("""
                run="r"
                globalThis.run=undefined
            """), None),
        )

    def test_a_host_tells_a_declared_function_from_a_let_holding_one(self):
        self.assertNotEqual(
            host_behavior('function run() { return 1; }', calls=('run',)),
            host_behavior('let run = function () { return 1; };', calls=('run',)),
        )

    def test_a_top_level_var_cannot_be_deleted(self):
        self.assertEqual(
            host_behavior('var k = 1; console.log(delete globalThis.k, typeof k);'),
            ('false number\n', None),
        )

    def test_the_script_may_load_a_module(self):
        self.assertEqual(
            host_behavior("import('node:path').then(m => console.log(typeof m.join));"),
            ('function\n', None),
        )

    def test_an_error_ends_the_run_with_its_type(self):
        self.assertEqual(host_behavior(inspect.cleandoc("""
            let k = 5;
            null.x;
        """)), ('', 'TypeError'))
        self.assertEqual(host_behavior('let = ;'), ('', 'SyntaxError'))

    def test_a_string_timer_runs_its_string_as_a_classic_script(self):
        source = inspect.cleandoc("""
            setTimeout('let k = 1;', 0);
            setTimeout('console.log(k)', 10);
        """)
        self.assertEqual(host_behavior(source, prelude=STRING_TIMERS), ('1\n', None))

    def test_a_timer_hands_its_function_every_argument_the_call_passes(self):
        source = "setTimeout(function (a) { console.log(a); }, 0, 'x');"
        self.assertEqual(host_behavior(source, prelude=STRING_TIMERS), ('x\n', None))
