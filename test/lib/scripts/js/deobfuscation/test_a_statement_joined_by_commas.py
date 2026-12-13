"""
SECURITY: every program here is hand-authored and benign, and Node runs each of them. Nothing from
`samples` may ever be fed to this.
"""
from __future__ import annotations

import inspect

from test import TestBase, lines_executed, opportunity, skipped_without_kept_looks
from test.lib.scripts import a_program
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.run import deobfuscate_source, deobfuscate_with_only
from test.lib.scripts.keptcheck import checks

from refinery.lib.scripts import canonical, set_child, unitpass
from refinery.lib.scripts.analysis import units
from refinery.lib.scripts.js.deobfuscation import passrecords, sequences
from refinery.lib.scripts.js.deobfuscation import unitpass as js_unitpass
from refinery.lib.scripts.js.deobfuscation.sequences import JsSequenceStatementSplitting
from refinery.lib.scripts.js.model import JsExpressionStatement, JsFunctionDeclaration
from refinery.lib.scripts.js.options import ExecutionModel
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer


def split(source: str) -> str:
    ast = JsParser(source).parse()
    JsSequenceStatementSplitting().visit(ast)
    return JsSynthesizer().convert(ast)


_SHAPES = (
    'with (o) a(), b();',
    'L: a(), b();',
    'switch (x) { case 1: a(), b(); break; default: c(), d(); }',
    'class C { x = () => { a(), b(); }; static { a(), b(); } m() { return a(), b(); } }',
    'function a() { x(), y(); function b() { if (c) x(), y(); function d() { throw x(), y(); } } }',
    '(a(), b()), c();',
)

_MODULES = (sequences, unitpass, js_unitpass, passrecords, units)


STATEMENTS_JOINED_BY_COMMAS: dict[str, Program] = {
    'stores in the body of a function': Program(
        a_program("""
            function f(p) { var a, b; a = p.x, b = a + 1; return b; }
            console.log(f({ x: 1 }));
            """),
        prints('2'),
        Reading.COMMONJS,
    ),
    'in a case': Program(
        a_program("""
            var log = [];
            switch (1) { case 1: log.push(1), log.push(2); }
            console.log(log.join());
            """),
        prints('1,2'),
        Reading.COMMONJS,
    ),
    'in a static block': Program(
        a_program("""
            var log = [];
            class C { static { log.push(1), log.push(2); } }
            console.log(log.join());
            """),
        prints('1,2'),
        Reading.COMMONJS,
    ),
    'the body of a branch': Program(
        a_program("""
            var log = [];
            if (log) log.push(1), log.push(2); else log.push(3), log.push(4);
            console.log(log.join());
            """),
        prints('1,2'),
        Reading.COMMONJS,
    ),
    'the body of a label': Program(
        a_program("""
            var log = [];
            L: log.push(1), log.push(2);
            console.log(log.join());
            """),
        prints('1,2'),
        Reading.COMMONJS,
    ),
    'a part that throws': Program(
        a_program("""
            var log = [];
            try { log.push(1), null.x, log.push(2); } catch (e) { log.push(e.name); }
            console.log(log.join());
            """),
        prints('1,TypeError'),
        Reading.COMMONJS,
    ),
    'a function written after the comma': Program(
        a_program("""
            var n = 0;
            n++, function () { n += 10; }();
            console.log(n);
            """),
        prints('11'),
        Reading.COMMONJS,
    ),
    'an async function written after the comma': Program(
        a_program("""
            var log = [];
            log.push(1), async function () { log.push(2); }();
            console.log(log.join());
            """),
        prints('1,2'),
        Reading.COMMONJS,
    ),
    'a class written after the comma': Program(
        a_program("""
            var log = [];
            log.push(1), class { static x = log.push(2); };
            console.log(log.join());
            """),
        prints('1,2'),
        Reading.COMMONJS,
    ),
    'an object pattern written after the comma': Program(
        a_program("""
            var r, o = { k: 3 };
            r = 0, { k: r } = o;
            console.log(r);
            """),
        prints('3'),
        Reading.COMMONJS,
    ),
    'a member of a var named let written after the comma': Program(
        a_program("""
            var let = [0];
            let.length, let[0] = 5;
            console.log(let[0]);
            """),
        prints('5'),
        Reading.COMMONJS,
    ),
    'the text use strict written first in the body of a function': Program(
        a_program("""
            function f() { 'use strict', u = 1; return typeof u; }
            console.log(f(), typeof u);
            """),
        prints('number number'),
        Reading.COMMONJS,
    ),
    'a return in the body of a function': Program(
        a_program("""
            function f(log) { return log.push(1), log.push(2), log.join(); }
            console.log(f([]));
            """),
        prints('1,2'),
        Reading.COMMONJS,
    ),
    'a throw in the body of a function': Program(
        a_program("""
            function f(log) { throw log.push(1), new Error(log.join()); }
            try { f([]); } catch (e) { console.log(e.message); }
            """),
        prints('1'),
        Reading.COMMONJS,
    ),
    'a return and a throw as the bodies of a branch': Program(
        a_program("""
            function f(log, c) { if (c) return log.push(1), log.join(); else throw log.push(2), log.join(); }
            try { console.log(f([], true)); f([], false); } catch (e) { console.log(e); }
            """),
        prints('1', '2'),
        Reading.COMMONJS,
    ),
    'a return as the body of a label': Program(
        a_program("""
            function f(log) { L: return log.push(1), log.join(); }
            console.log(f([]));
            """),
        prints('1'),
        Reading.COMMONJS,
    ),
    'a return in a case': Program(
        a_program("""
            function f(log, k) { switch (k) { case 1: return log.push(1), log.join(); } return 'none'; }
            console.log(f([], 1), f([], 2));
            """),
        prints('1 none'),
        Reading.COMMONJS,
    ),
    'a return with a part that throws in a try with a finally': Program(
        a_program("""
            function f(log) {
              try { return log.push(1), null.x, log.push(2); } catch (e) { log.push(e.name); } finally { log.push('f'); }
              return log.join();
            }
            console.log(f([]));
            """),
        prints('1,TypeError,f'),
        Reading.COMMONJS,
    ),
    'a return of a yield and a value': Program(
        a_program("""
            function* g() { return yield 1, 2; }
            var it = g();
            console.log(it.next().value, it.next().value);
            """),
        prints('1 2'),
        Reading.COMMONJS,
    ),
    'the text use strict written first in a return': Program(
        a_program("""
            function f() { return 'use strict', u = 1, typeof u; }
            console.log(f(), typeof u);
            """),
        prints('number number'),
        Reading.COMMONJS,
    ),
    'a return of parts in a function called where it is written': Program(
        a_program("""
            var log = [];
            console.log(function (a, b) { return a.push(1), b; }(log, 2), log.join());
            """),
        prints('2 1'),
        Reading.COMMONJS,
    ),
    'a return of parts in a method called through its object': Program(
        a_program("""
            var log = [];
            var o = { m: function (a, b) { return a.push(b), b; } };
            console.log(o.m(log, 3), log.join());
            """),
        prints('3 3'),
        Reading.COMMONJS,
    ),
}


@requires_node
class TestAStatementJoinedByCommasBehavesAsItDid(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, STATEMENTS_JOINED_BY_COMMAS)

    def test_each_program_still_prints_it_once_its_parts_are_statements(self):
        for label, row in STATEMENTS_JOINED_BY_COMMAS.items():
            with self.subTest(label=label):
                self.assertEqual(row.reading.behaves(split(row.text)), row.prints)

    def test_each_program_still_prints_it_after_the_deobfuscation(self):
        each_program_still_prints_what_it_pins(self, STATEMENTS_JOINED_BY_COMMAS)


class TestAStatementJoinedByCommasIsWrittenAsOneStatementPerPart(TestBase):

    def test_the_parts_in_a_list_take_the_place_of_the_statement(self):
        self.assertEqual(
            split('f(), a = 1, b = 2;'),
            inspect.cleandoc(
                """
                f();
                a = 1;
                b = 2;
                """
            ),
        )

    def test_a_sequence_in_parentheses_among_the_parts_is_split_with_them(self):
        self.assertEqual(
            split('(f(), (a = 1, b = 2)), g();'),
            inspect.cleandoc(
                """
                f();
                a = 1;
                b = 2;
                g();
                """
            ),
        )

    def test_the_parts_in_the_body_of_a_loop_make_a_block(self):
        self.assertEqual(
            split('while (c()) a = 1, b = 2;'),
            inspect.cleandoc(
                """
                while (c()) {
                  a = 1;
                  b = 2;
                }
                """
            ),
        )

    def test_the_comments_stay_before_the_first_part_and_after_the_last(self):
        self.assertEqual(
            split(inspect.cleandoc("""
                f();
                /* before */
                a = 1, b = 2; // after
                g();
            """)),
            inspect.cleandoc(
                """
                f();
                /* before */
                a = 1;
                b = 2;
                // after
                g();
                """
            ),
        )

    def test_a_statement_written_inside_an_expression_is_split(self):
        self.assertEqual(
            split('x = function () { a = 1, b = 2; };'),
            inspect.cleandoc(
                """
                x = function() {
                  a = 1;
                  b = 2;
                };
                """
            ),
        )

    def test_the_parts_of_a_return_take_its_place_and_the_last_is_returned(self):
        self.assertEqual(
            split('function f() { return a(), b(), c(); }'),
            inspect.cleandoc(
                """
                function f() {
                  a();
                  b();
                  return c();
                }
                """
            ),
        )

    def test_the_parts_of_a_throw_take_its_place_and_the_last_is_thrown(self):
        self.assertEqual(
            split('function f() { throw a(), b(); }'),
            inspect.cleandoc(
                """
                function f() {
                  a();
                  throw b();
                }
                """
            ),
        )

    def test_a_sequence_in_parentheses_among_the_parts_of_a_return_is_split_with_them(self):
        self.assertEqual(
            split('function f() { return ((a(), b()), (c(), d())); }'),
            inspect.cleandoc(
                """
                function f() {
                  a();
                  b();
                  c();
                  return d();
                }
                """
            ),
        )

    def test_the_parts_of_a_return_in_the_body_of_a_branch_make_a_block(self):
        self.assertEqual(
            split('function f() { if (x) return a(), b(); }'),
            inspect.cleandoc(
                """
                function f() {
                  if (x) {
                    a();
                    return b();
                  }
                }
                """
            ),
        )

    def test_the_comments_stay_before_the_first_part_of_a_return_and_after_the_return(self):
        self.assertEqual(
            split(inspect.cleandoc("""
                function f() {
                  /* before */
                  return a(), b(); // after
                }
            """)),
            inspect.cleandoc(
                """
                function f() {
                  /* before */
                  a();
                  return b();
                  // after
                }
                """
            ),
        )


class TestDeadStoresJoinedByCommasGoAsSeparateOnesDo(TestBase):

    READS_KEPT = inspect.cleandoc(
        """
        function f(p, q) {
          p.x;
          q.y;
          return p.z;
        }
        console.log(f(o1, o2), f(o3, o4));
        """
    )

    @staticmethod
    def _deobfuscated(body: str) -> str:
        return deobfuscate_source(
            F'function f(p, q) {{ var a, b; {body} }} console.log(f(o1, o2), f(o3, o4));',
            execution=ExecutionModel.commonjs,
        )

    def test_dead_stores_in_one_comma_sequence_are_removed_as_separate_ones_are(self):
        joined = self._deobfuscated('a = p.x, b = q.y; return p.z;')
        separate = self._deobfuscated('a = p.x; b = q.y; return p.z;')
        self.assertEqual((joined, separate), (self.READS_KEPT, self.READS_KEPT))

    def test_dead_stores_joined_to_a_return_are_removed_as_separate_ones_are(self):
        joined = self._deobfuscated('return a = p.x, b = q.y, p.z;')
        separate = self._deobfuscated('a = p.x; b = q.y; return p.z;')
        self.assertEqual((joined, separate), (self.READS_KEPT, self.READS_KEPT))


class TestACallOfAFunctionReturningPartsJoinedByCommasIsInlined(TestBase):

    def test_a_call_of_a_function_returning_parts_joined_by_commas_is_replaced_by_the_parts(self):
        rows = {
            'console.log(function (a, b) { return a(), b; }(x, 2));': 'console.log((x(), 2));',
            inspect.cleandoc(
                """
                var o = { abc: function (a, b) { return a(b), b; }, xyz: function (a, b) { return a + b; } };
                console.log(o.abc(f, 1), o.xyz(2, 3));
                """
            ): 'console.log((f(1), 1), 5);',
        }
        self.assertEqual(
            {source: deobfuscate_source(source) for source in rows},
            rows,
        )


class TestStatementsJoinedByCommasAreSplitOneUnitAtATime(TestBase):

    @skipped_without_kept_looks
    def test_a_top_level_sequence_an_edit_makes_is_split_by_the_next_run_whose_work_does_not_grow_with_the_body_of_another_function(self):
        def work(count: int) -> int:
            statements = ' '.join(F'f({index});' for index in range(count))
            ast = JsParser(F'function big() {{ {statements} }} g();').parse()
            deobfuscate_with_only(ast, JsSequenceStatementSplitting)
            statement, edit = ast.body[-1], JsParser('(a(), b());').parse().body[0]
            assert isinstance(statement, JsExpressionStatement)
            assert isinstance(edit, JsExpressionStatement)
            set_child(statement, 'expression', edit.expression)
            lines = lines_executed(lambda: deobfuscate_with_only(ast, JsSequenceStatementSplitting), *_MODULES)
            self.assertEqual(JsSynthesizer().convert(ast).splitlines()[-2:], ['a();', 'b();'])
            return lines

        with checks(on=False):
            self.assertWorkDoesNotGrow(work, 20)

    @skipped_without_kept_looks
    @opportunity
    def test_a_sequence_an_edit_makes_in_a_function_is_split_by_the_next_run_whose_work_does_not_grow_with_the_top_level_statements(self):
        def work(count: int) -> int:
            statements = ' '.join(F'f({index});' for index in range(count))
            ast = JsParser(F'{statements} function edited() {{ g(); }}').parse()
            deobfuscate_with_only(ast, JsSequenceStatementSplitting)
            function = ast.body[-1]
            assert isinstance(function, JsFunctionDeclaration) and function.body is not None
            statement, edit = function.body.body[0], JsParser('(a(), b());').parse().body[0]
            assert isinstance(statement, JsExpressionStatement)
            assert isinstance(edit, JsExpressionStatement)
            set_child(statement, 'expression', edit.expression)
            lines = lines_executed(lambda: deobfuscate_with_only(ast, JsSequenceStatementSplitting), *_MODULES)
            self.assertEqual(JsSynthesizer().convert(ast).splitlines()[-3:-1], ['  a();', '  b();'])
            return lines

        with checks(on=False):
            self.assertWorkDoesNotGrow(work, 20)

    @skipped_without_kept_looks
    @opportunity
    def test_a_sequence_an_edit_makes_in_a_nested_function_is_split_by_a_next_run_whose_work_does_not_grow_with_the_code_around(self):
        def work(count: int) -> int:
            statements = ' '.join(F'if (c{index}) {{ f({index}); }}' for index in range(count))
            ast = JsParser(F'function w() {{ {statements} function edited() {{ g(); }} use(edited); }} use(w);').parse()
            deobfuscate_with_only(ast, JsSequenceStatementSplitting)
            function = next(
                node for node in ast.walk()
                if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == 'edited'
            )
            assert function.body is not None
            statement, edit = function.body.body[0], JsParser('(a(), b());').parse().body[0]
            assert isinstance(statement, JsExpressionStatement)
            assert isinstance(edit, JsExpressionStatement)
            set_child(statement, 'expression', edit.expression)
            lines = lines_executed(lambda: deobfuscate_with_only(ast, JsSequenceStatementSplitting), *_MODULES)
            self.assertEqual([JsSynthesizer().convert(statement) for statement in function.body.body], ['a();', 'b();'])
            return lines

        with checks(on=False):
            self.assertWorkDoesNotGrow(work, 20)

    def test_one_unit_at_a_time_leaves_the_tree_one_walk_of_its_handlers_leaves(self):
        sources = [row.text for row in STATEMENTS_JOINED_BY_COMMAS.values()]
        for source in (*sources, *_SHAPES):
            with self.subTest(source):
                walked = JsParser(source).parse()
                JsSequenceStatementSplitting().generic_visit(walked)
                looked = JsParser(source).parse()
                JsSequenceStatementSplitting().visit(looked)
                self.assertEqual(canonical(looked), canonical(walked))
