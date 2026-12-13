"""
SECURITY: Node runs every program here. Each is written by hand; never add one taken from a sample.
"""
from __future__ import annotations

import inspect

from test import TestBase, lines_executed, opportunity, skipped_without_kept_looks
from test.lib.scripts import a_program
from test.lib.scripts.js.printing import printed
from test.lib.scripts.js.run import deobfuscate_source, deobfuscate_with_only
from test.lib.scripts.keptcheck import checks

from refinery.lib.scripts import canonical, set_child, set_child_list, unitpass
from refinery.lib.scripts.analysis import units
from refinery.lib.scripts.js.deobfuscation import bodies, passrecords
from refinery.lib.scripts.js.deobfuscation import unitpass as js_unitpass
from refinery.lib.scripts.js.deobfuscation.bodies import JsBareBodyBlocking
from refinery.lib.scripts.js.model import (
    JsBlockStatement,
    JsDoWhileStatement,
    JsForInStatement,
    JsForOfStatement,
    JsForStatement,
    JsFunctionDeclaration,
    JsFunctionExpression,
    JsIfStatement,
    JsScript,
    JsWhileStatement,
    JsWithStatement,
)
from refinery.lib.scripts.js.options import ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

_BODIES = (
    'if (c) f();',
    'if (c) f(); else g();',
    'if (a) f(); else if (b) g(); else h();',
    'for (var i = 0; i < 3; i++) f();',
    'for (var k in o) f();',
    'for (var k of o) f();',
    'while (c) f();',
    'do f(); while (c);',
    'with (o) f();',
)

_SHAPES = (
    'with (o) if (c) f();',
    'L: for (;;) if (c) break L; else g();',
    'switch (x) { case 1: if (c) f(); break; default: while (c) g(); }',
    'class C { x = () => { if (c) f(); }; static { if (c) g(); } m() { for (;;) h(); } }',
    'function a() { if (c) f(); function b() { while (c) g(); function d() { do h(); while (c); } } }',
    'if (c) (function () { @ })();',
    'L: f();',
    'while (c) @;',
)

_MODULES = (bodies, unitpass, js_unitpass, passrecords, units)


def _branch_in(ast: JsScript, name: str) -> JsIfStatement:
    function = next(node for node in ast.walk() if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name)
    return next(node for node in function.walk() if isinstance(node, JsIfStatement))


def blocked(source: str) -> str:
    ast = JsParser(source).parse()
    JsBareBodyBlocking().visit(ast)
    return JsSynthesizer().convert(ast)


class TestABodyOfOneStatementIsHeldAsABlock(TestBase):

    def test_each_body_of_one_statement_is_given_the_block_the_printer_writes(self):
        for source in _BODIES:
            with self.subTest(source):
                ast = JsParser(source).parse()
                JsBareBodyBlocking().visit(ast)
                for node in ast.walk():
                    if isinstance(node, JsIfStatement):
                        self.assertIsInstance(node.consequent, JsBlockStatement)
                        if node.alternate is not None:
                            self.assertIsInstance(node.alternate, JsBlockStatement)
                    elif isinstance(node, (
                        JsForStatement,
                        JsForInStatement,
                        JsForOfStatement,
                        JsWhileStatement,
                        JsDoWhileStatement,
                        JsWithStatement,
                    )):
                        self.assertIsInstance(node.body, JsBlockStatement)

    def test_the_written_file_stays_as_it_was(self):
        for source in _BODIES + ('L: f();',):
            with self.subTest(source):
                self.assertEqual(blocked(source), printed(source))

    def test_the_body_of_a_label_stays_the_statement_it_is(self):
        ast = JsParser('L: f();').parse()
        JsBareBodyBlocking().visit(ast)
        self.assertNotIsInstance(
            next(node for node in ast.walk() if hasattr(node, 'label')).body,
            JsBlockStatement,
        )

    def test_a_body_the_parser_could_not_read_stays_as_it_was(self):
        source = 'while (c) @;'
        self.assertEqual(blocked(source), printed(source))


class TestAStatementStandingAsAWholeBodyIsSeenByTheSweeps(TestBase):

    def test_a_dead_declaration_standing_as_a_loop_body_goes_in_the_first_run(self):
        self.assertEqual(
            deobfuscate_source(a_program("""
                for (var i = 0; i < 3; i++) var q;
                console.log(1);
                """)),
            inspect.cleandoc("""
                for (var i = 0; i < 3; i++) {}
                console.log(1);
                """),
        )

    def test_an_empty_statement_standing_as_a_loop_body_goes_in_the_first_run(self):
        self.assertEqual(
            deobfuscate_source(a_program("""
                for (var i = 0; i < 3; i++) ;
                console.log(1);
                """)),
            inspect.cleandoc("""
                for (var i = 0; i < 3; i++) {}
                console.log(1);
                """),
        )


class TestRunningTheDeobfuscatorTwiceDoesNotChangeTheOutput(TestBase):

    def test_each_program_with_a_body_of_one_statement_is_written_as_it_reads_back(self):
        for source in _BODIES + (
            'for (var i = 0; i < 3; i++) var q;\nconsole.log(1);\n',
            'for (var i = 0; i < 3; i++) ;\nconsole.log(1);\n',
            'if (c) var q;\n',
        ):
            with self.subTest(source):
                once = deobfuscate_source(source, execution=ExecutionModel.script)
                self.assertEqual(deobfuscate_source(once, execution=ExecutionModel.script), once)


class TestBodiesAreHeldAsBlocksOneUnitAtATime(TestBase):

    @skipped_without_kept_looks
    def test_a_bare_body_an_edit_makes_in_one_function_is_wrapped_by_the_next_run_whose_work_does_not_grow_with_the_other_functions(self):
        def work(count: int) -> int:
            functions = ' '.join(F'function u{index}(c) {{ if (c) {{ f({index}); }} }}' for index in range(count))
            ast = JsParser(F'{functions} function edited(c) {{ if (c) {{ f(); }} }}').parse()
            deobfuscate_with_only(ast, JsBareBodyBlocking)
            branch = _branch_in(ast, 'edited')
            set_child(branch, 'consequent', JsParser('g();').parse().body[0])
            lines = lines_executed(lambda: deobfuscate_with_only(ast, JsBareBodyBlocking), *_MODULES)
            self.assertIsInstance(branch.consequent, JsBlockStatement)
            return lines

        with checks(on=False):
            self.assertWorkDoesNotGrow(work, 20)

    @skipped_without_kept_looks
    @opportunity
    def test_a_bare_body_an_edit_makes_in_a_nested_function_is_wrapped_by_a_next_run_whose_work_does_not_grow_with_the_code_around(self):
        def work(count: int) -> int:
            statements = ' '.join(F'if (c{index}) {{ f({index}); }}' for index in range(count))
            ast = JsParser(F'function w() {{ {statements} function edited(c) {{ if (c) {{ f(); }} }} use(edited); }} use(w);').parse()
            deobfuscate_with_only(ast, JsBareBodyBlocking)
            branch = _branch_in(ast, 'edited')
            set_child(branch, 'consequent', JsParser('g();').parse().body[0])
            lines = lines_executed(lambda: deobfuscate_with_only(ast, JsBareBodyBlocking), *_MODULES)
            self.assertIsInstance(branch.consequent, JsBlockStatement)
            return lines

        with checks(on=False):
            self.assertWorkDoesNotGrow(work, 20)

    def test_a_bare_body_whose_nested_function_held_unread_text_is_wrapped_once_an_edit_removed_the_text(self):
        ast = JsParser('if (c) (function () { @ })();').parse()
        deobfuscate_with_only(ast, JsBareBodyBlocking)
        function = next(node for node in ast.walk() if isinstance(node, JsFunctionExpression))
        assert function.body is not None
        set_child_list(function.body, 'body', [])
        deobfuscate_with_only(ast, JsBareBodyBlocking)
        branch = ast.body[0]
        assert isinstance(branch, JsIfStatement)
        self.assertIsInstance(branch.consequent, JsBlockStatement)

    def test_one_unit_at_a_time_leaves_the_tree_one_walk_of_its_handlers_leaves(self):
        for source in _BODIES + _SHAPES:
            with self.subTest(source):
                walked = JsParser(source).parse()
                JsBareBodyBlocking().generic_visit(walked)
                looked = JsParser(source).parse()
                JsBareBodyBlocking().visit(looked)
                self.assertEqual(canonical(looked), canonical(walked))
