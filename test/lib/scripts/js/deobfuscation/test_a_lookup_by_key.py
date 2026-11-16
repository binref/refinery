"""
SECURITY: Node runs every program here. Each is written by hand; never add one taken from a sample.
"""
from __future__ import annotations

import inspect

from test import TestBase, wontfix
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.text import a_program

LOOKUPS_BY_KEY: dict[str, Program] = {
    'a return of undefined after the switch': Program(
        a_program("""
            function lookup(key) {
              switch (key) {
                case 'm':
                  return Math;
                case 'j':
                  return JSON;
              }
              return undefined;
            }
            console.log(lookup('m').abs(-2), lookup('j').stringify([1]), lookup('x'));
            """),
        prints('2 [1] undefined'),
    ),
    'a return of a parameter named undefined after the switch': Program(
        a_program("""
            function make(undefined) {
              function lookup(key) {
                switch (key) {
                  case 'm':
                    return Math;
                }
                return undefined;
              }
              return lookup('x');
            }
            console.log(make(7));
            """),
        prints('7'),
    ),
    'a return of an undefined a with body supplies after the switch': Program(
        a_program("""
            var scope = { undefined: 5 };
            var result;
            with (scope) {
              result = (function () {
                function lookup(key) {
                  switch (key) {
                    case 'm':
                      return Math;
                  }
                  return undefined;
                }
                return lookup('x');
              })();
            }
            console.log(result);
            """),
        prints('5'),
        Reading.COMMONJS,
    ),
    'a case returning a local the statements after the switch assign': Program(
        a_program("""
            function lookup(key) {
              switch (key) {
                case 'a':
                  return later;
              }
              var later = 5;
              return later;
            }
            console.log(lookup('a'), lookup('b'));
            """),
        prints('undefined 5'),
    ),
    'a return of a name the program changes after the switch': Program(
        a_program("""
            var fallback = 1;
            function lookup(key) {
              switch (key) {
                case 'm':
                  return Math;
              }
              return fallback;
            }
            fallback = 2;
            console.log(lookup('x'));
            """),
        prints('2'),
    ),
    'a store after the switch': Program(
        a_program("""
            var misses = 0;
            function lookup(key) {
              switch (key) {
                case 'm':
                  return Math;
              }
              misses = misses + 1;
              return undefined;
            }
            lookup('x');
            lookup('y');
            console.log(misses);
            """),
        prints('2'),
    ),
    'a discriminant reading a name the program changes': Program(
        a_program("""
            var suffix = '';
            function lookup(key) {
              switch (key + suffix) {
                case 'm':
                  return Math;
                case 'mx':
                  return JSON;
              }
              return undefined;
            }
            suffix = 'x';
            console.log(lookup('m') === JSON);
            """),
        prints('true'),
    ),
    'a case test reading a name the program changes': Program(
        a_program("""
            var wanted = 'a';
            function lookup(key) {
              switch (key) {
                case wanted:
                  return Math;
              }
              return undefined;
            }
            wanted = 'b';
            console.log(lookup('a'), lookup('b') === Math);
            """),
        prints('undefined true'),
    ),
    'a case that calls a function ahead of its return': Program(
        a_program("""
            var calls = 0;
            function count() { calls = calls + 1; }
            function lookup(key) {
              switch (key) {
                case 'm':
                  return count(), Math;
                case 'j':
                  return JSON;
              }
            }
            console.log(lookup('m').abs(-2), lookup('j').stringify([1]), calls);
            """),
        prints('2 [1] 1'),
    ),
    'a case that calls a function in a statement ahead of its return': Program(
        a_program("""
            var calls = 0;
            function count() { calls = calls + 1; }
            function lookup(key) {
              switch (key) {
                case 'm':
                  count();
                  return Math;
                case 'j':
                  return JSON;
              }
            }
            console.log(lookup('m').abs(-2), lookup('j').stringify([1]), calls);
            """),
        prints('2 [1] 1'),
    ),
}


@requires_node
class TestALookupByKeyBehavesAsItDid(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, LOOKUPS_BY_KEY)

    def test_each_program_still_prints_it_after_the_deobfuscation(self):
        each_program_still_prints_what_it_pins(self, LOOKUPS_BY_KEY)


class TestALookupByKeyIsFoldedWhereTheStatementsAfterItResolve(TestJsDeobfuscator):

    reads_the_normal_form = True

    def test_each_call_of_a_lookup_ending_in_a_return_of_undefined_is_folded(self):
        source = inspect.cleandoc("""
            function lookup(key) {
              switch (key) {
                case 'm':
                  return Math;
                case 'p':
                  return globalThis.process;
              }
              return undefined;
            }
            SINK(lookup('m'), lookup('p'), lookup('x'));
            """)
        self.assertEqual('SINK(Math, globalThis.process, void 0);', self._evaluate(source))

    def test_a_lookup_ending_in_a_return_of_a_parameter_named_undefined_is_kept(self):
        source = inspect.cleandoc("""
            function make(undefined) {
              function lookup(key) {
                switch (key) {
                  case 'm':
                    return Math;
                }
                return undefined;
              }
              return lookup('x');
            }
            SINK(make(7));
            """)
        self.assertEqual(source, self._evaluate(source))

    def test_a_lookup_ending_in_a_return_of_a_name_the_program_changes_is_kept(self):
        source = inspect.cleandoc("""
            var fallback = 1;
            function lookup(key) {
              switch (key) {
                case 'm':
                  return Math;
              }
              return fallback;
            }
            fallback = 2;
            SINK(lookup('x'));
            """)
        self.assertEqual(source, self._evaluate(source))

    def test_a_lookup_whose_case_test_reads_a_constant_is_folded(self):
        source = inspect.cleandoc("""
            const wanted = 'a';
            function lookup(key) {
              switch (key) {
                case wanted:
                  return globalThis.process;
              }
            }
            SINK(lookup('a'), lookup('b'));
            """)
        expected = inspect.cleandoc("""
            const wanted = 'a';
            SINK(globalThis.process, void 0);
            """)
        self.assertEqual(expected, self._evaluate(source))

    def test_a_lookup_whose_case_test_reads_a_name_the_program_changes_is_kept(self):
        source = inspect.cleandoc("""
            var wanted = 'a';
            function lookup(key) {
              switch (key) {
                case wanted:
                  return Math;
              }
            }
            wanted = 'b';
            SINK(lookup('a'));
            """)
        self.assertEqual(source, self._evaluate(source))

    def test_a_lookup_whose_case_calls_a_function_ahead_of_its_return_folds_its_other_cases(self):
        expected = inspect.cleandoc("""
            function lookup(key) {
              switch (key) {
                case 1:
                  g();
                  return 'one';
                case 2:
                  return 'two';
              }
            }
            SINK(lookup(1), 'two');
            """)
        for case in ("return g(), 'one';", "g(); return 'one';"):
            with self.subTest(case):
                lookup = F"function lookup(key) {{ switch (key) {{ case 1: {case} case 2: return 'two'; }} }}"
                self.assertEqual(expected, self._evaluate(F'{lookup} SINK(lookup(1), lookup(2));'))

    @wontfix('no obfuscation writes a lookup by key whose case reads a name ahead of its return')
    def test_a_lookup_case_reading_an_undeclared_name_ahead_of_its_return_is_spliced_into_the_call(self):
        source = inspect.cleandoc("""
            function lookup(key) {
              switch (key) {
                case 1:
                  return x, 'one';
                case 2:
                  return 'two';
              }
            }
            SINK(lookup(1), lookup(2));
            """)
        self.assertEqual("SINK((x, 'one'), 'two');", self._evaluate(source))
