from __future__ import annotations

import inspect

from test import TestBase, opportunity
from test.lib.scripts.js.differential import (
    FileProgram,
    Reading,
    each_reading_still_prints,
    node_prints_what_each_row_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.printing import printed
from test.lib.scripts.js.run import deobfuscate_source
from test.lib.scripts.js.text import a_program

from refinery.lib.scripts.js.analysis.environment import HostEnvironment
from refinery.lib.scripts.js.options import ExecutionModel


A_NAME_AT_THE_TOP_OF_A_FILE_WITH_A_SURFACE = {
    'a dead name at the top of a file with a runtime-keyed global write': FileProgram(
        a_program("""
            var dead = 1; function unused() { return 2; } globalThis[process.argv.length > 99 ? "a" : "b"] = 2; console.log(3);
            """),
        prints('3'),
        prints('3'),
        HostEnvironment.node,
    ),
    'a name a direct eval reads': FileProgram(
        a_program("""
            var keep = 1; eval(process.argv.length > 99 ? "" : "console.log(keep)");
            """),
        prints('1'),
        prints('1'),
        HostEnvironment.node,
    ),
    'a name global code asks about': FileProgram(
        a_program("""
            var x = 1; globalThis[process.argv.length > 99 ? "a" : "b"] = 2; console.log(Function("return typeof x")());
            """),
        prints('undefined'),
        prints('undefined'),
        HostEnvironment.node,
    ),
    'a global property read by a runtime key': FileProgram(
        a_program("""
            globalThis.secret = 1; var k = process.argv.length > 99 ? "x" : "secret"; console.log(globalThis[k]);
            """),
        prints('1'),
        prints('1'),
        HostEnvironment.node,
    ),
    'a global property read by Function': FileProgram(
        a_program("""
            globalThis.secret = 1;globalThis[process.argv.length > 99 ? "a" : "b"] = 2;console.log(Function("return secret")());
            """),
        prints('1'),
        prints('1'),
        HostEnvironment.node,
    ),
    'a global property read by vm': FileProgram(
        a_program("""
            globalThis.secret = 1;globalThis[process.argv.length > 99 ? "a" : "b"] = 2;console.log(require("vm").runInThisContext("secret"));
            """),
        prints('1'),
        ('', 'ReferenceError'),
        HostEnvironment.node,
    ),
    'a dead-looking function a nested direct eval calls': FileProgram(
        a_program("""
            function hidden() { return "h"; } function g(s) { return eval(s); }globalThis[process.argv.length > 99 ? "a" : "b"] = 2;console.log(g(process.argv.length > 99 ? "" : "hidden()"));
            """),
        prints('h'),
        prints('h'),
        HostEnvironment.node,
    ),
    'a global property read through Object.keys': FileProgram(
        a_program("""
            globalThis.secret = 1;globalThis[process.argv.length > 99 ? "a" : "b"] = 2;console.log(Object.keys(globalThis).includes("secret"));
            """),
        prints('true'),
        prints('true'),
        HostEnvironment.node,
    ),
    'a global property a runtime Function reads': FileProgram(
        a_program("""
            globalThis.x = 1; console.log(Function(process.argv.length > 99 ? "" : "return x")());
            """),
        prints('1'),
        prints('1'),
        HostEnvironment.node,
    ),
    'a bare var a direct eval reads': FileProgram(
        a_program("""
            var keep; eval(process.argv.length > 99 ? "" : "console.log(keep)");
            """),
        prints('undefined'),
        prints('undefined'),
        HostEnvironment.node,
    ),
}


@requires_node
class TestANameAtTheTopOfAFileWithASurfaceStillPrintsWhatItPrints(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_row_pins(self, A_NAME_AT_THE_TOP_OF_A_FILE_WITH_A_SURFACE)

    def test_each_program_still_prints_what_it_prints(self):
        each_reading_still_prints(
            self,
            A_NAME_AT_THE_TOP_OF_A_FILE_WITH_A_SURFACE,
            (Reading.COMMONJS, Reading.MODULE, Reading.ES_MODULE),
        )


class TestANameNothingReadsGoesFromTheTopOfAModuleFile(TestBase):

    SOURCE = a_program("""
        var dead = 1;
        function unused() {
          return 2;
        }
        globalThis[process.argv.length > 99 ? "a" : "b"] = 2;
        console.log(3);
        """)

    def test_a_name_nothing_reads_goes_from_a_module_of_either_kind(self):
        for execution in (ExecutionModel.commonjs, ExecutionModel.module):
            with self.subTest(execution.name):
                self.assertEqual(
                    deobfuscate_source(self.SOURCE, execution=execution),
                    inspect.cleandoc("""
                        globalThis[process.argv.length > 99 ? "a" : "b"] = 2;
                        console.log(3);
                        """),
                )

    def test_a_global_of_a_script_stays_where_global_code_may_read_it(self):
        source = a_program("""
            var v = 1;
            function f() {
              return 2;
            }
            console.log(globalThis[process.argv[2]]);
            """)
        self.assertEqual(deobfuscate_source(source, execution=ExecutionModel.script), printed(source))

    @opportunity
    def test_a_global_of_a_script_nothing_reads_goes_beside_a_write_under_a_runtime_key(self):
        self.assertEqual(
            deobfuscate_source(self.SOURCE, execution=ExecutionModel.script),
            inspect.cleandoc("""
                globalThis[process.argv.length > 99 ? "a" : "b"] = 2;
                console.log(3);
                """),
        )
