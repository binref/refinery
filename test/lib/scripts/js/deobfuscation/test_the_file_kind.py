from __future__ import annotations

import inspect

from test import TestBase, backlog, opportunity
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation.file_kind_programs import (
    A_DIRECT_EVAL_IN_A_BODY_DECLARING_A_NAME,
    A_DIRECT_EVAL_IN_A_DEFAULT_DECLARING_A_NAME,
    A_NAMESPACE_AN_UNREADABLE_EVAL_CHANGES,
    A_VARIABLE_AN_UNREADABLE_EVAL_ASSIGNS_READ_BY_A_FUNCTION,
)
from test.lib.scripts.js.differential import (
    EVERY_MODULE_READING,
    FileProgram,
    Program,
    Reading,
    as_classic_scripts,
    each_program_still_prints_what_it_pins,
    each_reading_still_prints,
    node_prints_what_each_program_pins,
    node_prints_what_each_row_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.printing import printed
from test.lib.scripts.js.run import deobfuscate_source, folded

from refinery.lib.scripts.js.options import ExecutionModel


A_BARE_WRITE = {
    'a bare write read back through globalThis': FileProgram(
        a_program("""
            leak = 5;
            console.log(globalThis.leak);
            """),
        prints('5'),
        ('', 'ReferenceError'),
    ),
    'a bare write in a strict file': FileProgram(
        a_program("""
            'use strict';
            try { leak = 5; } catch (e) { console.log(e.name); }
            console.log(typeof globalThis.leak);
            """),
        prints('ReferenceError', 'undefined'),
        prints('ReferenceError', 'undefined'),
    ),
}

A_THIS_THAT_MAY_BE_THE_GLOBAL_OBJECT = {
    'a top-level this written through': FileProgram(
        a_program("""
            this.g = 1;
            console.log(typeof globalThis.g);
            """),
        prints('undefined'),
        ('', 'TypeError'),
    ),
    'a global read through the this of a function called bare': FileProgram(
        a_program("""
            globalThis.g = 1;
            function f() { return this.g; }
            console.log(f());
            """),
        prints('1'),
        ('', 'TypeError'),
    ),
    'a global written through the this of a function called bare': FileProgram(
        a_program("""
            globalThis.g = 1;
            function f() { this.g = 5; }
            f();
            console.log(globalThis.g);
            """),
        prints('5'),
        ('', 'TypeError'),
    ),
    'a function returning this': FileProgram(
        a_program("""
            function g() { var p = typeof window; return this; }
            console.log(typeof g());
            """),
        prints('object'),
        prints('undefined'),
    ),
    'a function falling back on this': FileProgram(
        a_program("""
            function g() { try { return window; } catch (e) { return this; } }
            console.log(typeof g());
            """),
        prints('object'),
        prints('undefined'),
    ),
}

A_TOP_LEVEL_THIS_IN_A_SCRIPT = {
    'a top-level this written through': Program(
        a_program("""
            this.g = 1;
            console.log(typeof globalThis.g);
            """),
        prints('number'),
        Reading.SCRIPT,
    ),
}


A_TOP_LEVEL_VARIABLE_A_DIRECT_EVAL_REACHES = {
    **A_DIRECT_EVAL_IN_A_DEFAULT_DECLARING_A_NAME,
    **A_DIRECT_EVAL_IN_A_BODY_DECLARING_A_NAME,
    **A_VARIABLE_AN_UNREADABLE_EVAL_ASSIGNS_READ_BY_A_FUNCTION,
    **A_NAMESPACE_AN_UNREADABLE_EVAL_CHANGES,
}

A_TOP_LEVEL_VARIABLE_A_DIRECT_EVAL_REACHES_IN_A_SCRIPT = as_classic_scripts({
    **A_DIRECT_EVAL_IN_A_BODY_DECLARING_A_NAME,
    **{
        label: row
        for label, row in A_VARIABLE_AN_UNREADABLE_EVAL_ASSIGNS_READ_BY_A_FUNCTION.items()
        if label != 'the long string of a slicing accessor'
    },
    **A_NAMESPACE_AN_UNREADABLE_EVAL_CHANGES,
})

A_NAME_THE_WRAPPER_BINDS = {
    'a top-level var of a wrapper name holds what the host passed': FileProgram(
        a_program("""
            var module;
            console.log(typeof module);
            """),
        prints('object'),
        prints('undefined'),
    ),
    'a top-level function of a wrapper name replaces it': FileProgram(
        a_program("""
            console.log(typeof exports);
            function exports() {}
            """),
        prints('function'),
        prints('function'),
    ),
    'a function declared in a block under a wrapper name': FileProgram(
        a_program("""
            { function module() {} }
            console.log(typeof module);
            """),
        prints('object'),
        prints('undefined'),
    ),
    'a dropped branch declaring a function under a wrapper name': FileProgram(
        a_program("""
            if (false) { function module() {} }
            console.log(typeof module);
            """),
        prints('object'),
        prints('undefined'),
    ),
    'a typeof of each wrapper name': FileProgram(
        a_program("""
            console.log(typeof require, typeof module, typeof exports);
            console.log(typeof __filename, typeof __dirname);
            """),
        prints('function object object', 'string string'),
        prints('undefined undefined undefined', 'undefined undefined'),
    ),
    'a test for module as a UMD wrapper writes it': FileProgram(
        a_program("""
            if (typeof module === 'object' && module.exports) {
              module.exports = { a: 1 };
              console.log('cjs');
            } else {
              console.log('global');
            }
            """),
        prints('cjs'),
        prints('global'),
    ),
    'a var require holding a function of the file': FileProgram(
        a_program("""
            var require = function (x) { return x + 1; };
            console.log(require(1));
            """),
        prints('2'),
        prints('2'),
    ),
    'a function module called once': FileProgram(
        a_program("""
            function module() { return 3; }
            console.log(module());
            """),
        prints('3'),
        prints('3'),
    ),
    'writes through exports and module.exports': FileProgram(
        a_program("""
            exports.a = 1;
            module.exports.b = 2;
            console.log(JSON.stringify(module.exports));
            """),
        prints('{"a":1,"b":2}'),
        ('', 'ReferenceError'),
    ),
    'a constant read across a write of module.exports': FileProgram(
        a_program("""
            var k = 'a' + 'b';
            module.exports = function () { return k; };
            console.log(module.exports());
            """),
        prints('ab'),
        ('', 'ReferenceError'),
    ),
    'a require call between a constant and its read': FileProgram(
        a_program("""
            var k = [Date.now()];
            require('path');
            console.log(k.length);
            """),
        prints('1'),
        ('', 'ReferenceError'),
    ),
    'a dead read of require': FileProgram(
        a_program("""
            try { require; } catch (e) { console.log(e.name); }
            console.log(1);
            """),
        prints('1'),
        prints('ReferenceError', '1'),
    ),
    'a property of globalThis named exports': FileProgram(
        a_program("""
            globalThis.exports = 5;
            console.log(globalThis.exports, typeof exports);
            """),
        prints('5 object'),
        prints('5 number'),
    ),
}

#: Node runs each of these files as an ES module, since CommonJS refuses a top-level `let`, `const`
#: or `class` of a name its wrapper binds. In an ES module the read of another such name throws.
A_READ_IN_A_FILE_A_LEXICAL_WRAPPER_NAME_MAKES_AN_ES_MODULE = {
    inspect.cleandoc("""
        const exports = 0;
        require;
        console.log(1);
    """): 'require;',
    inspect.cleandoc("""
        class module {}
        __dirname;
        console.log(1);
    """): '__dirname;',
    inspect.cleandoc("""
        let require = 0;
        exports;
        console.log(require);
    """): 'exports;',
}

THE_ARGUMENTS_OF_THE_WRAPPER = {
    'the top-level arguments': FileProgram(
        a_program("""
            console.log(arguments.length, arguments[1] === require);
            """),
        prints('5 true'),
        ('', 'ReferenceError'),
    ),
    'a store to exports read back through arguments': FileProgram(
        a_program("""
            exports = 1;
            console.log(arguments[0]);
            """),
        prints('1'),
        ('', 'ReferenceError'),
    ),
}

THE_ARGUMENTS_OF_THE_WRAPPER_UNDER_A_DECLARATION_OF_ITS_NAME = {
    'a store to exports past a block function named arguments': FileProgram(
        a_program("""
            exports = 1;
            { function arguments() {} }
            console.log(arguments[0]);
            """),
        prints('undefined'),
        ('', 'SyntaxError'),
    ),
    'a store to exports past a branch declaring a function named arguments': FileProgram(
        a_program("""
            exports = 1;
            if (true) { function arguments() {} }
            console.log(arguments[0]);
            """),
        prints('undefined'),
        ('', 'SyntaxError'),
    ),
    'a store to exports read back through arguments past a var of its name': FileProgram(
        a_program("""
            exports = 1;
            var arguments;
            console.log(arguments[0]);
            """),
        prints('1'),
        ('', 'SyntaxError'),
    ),
    'a dropped branch declaring a function named arguments': FileProgram(
        a_program("""
            if (false) { function arguments() {} }
            console.log(arguments.length);
            """),
        prints('5'),
        ('', 'SyntaxError'),
    ),
    'a read of arguments before a let of its name': FileProgram(
        a_program("""
            try { arguments; console.log('read'); } catch (e) { console.log(e.name); }
            let arguments = 1;
            console.log(arguments);
            """),
        prints('ReferenceError', '1'),
        ('', 'SyntaxError'),
    ),
}


@requires_node
class TestABareWriteInSloppyCodeOfACommonJsFileCreatesTheGlobal(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_row_pins(self, A_BARE_WRITE)

    def test_each_program_still_prints_what_it_prints(self):
        each_reading_still_prints(self, A_BARE_WRITE, EVERY_MODULE_READING)


@requires_node
class TestAThisIsTheGlobalObjectOnlyWhereTheCodeIsSloppy(TestBase):
    """
    A top-level `this` is the global object only in a classic script: in a CommonJS file it is the
    file's `exports`, and in an ES module it is `undefined`.
    """

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_row_pins(self, A_THIS_THAT_MAY_BE_THE_GLOBAL_OBJECT)

    def test_each_program_still_prints_what_it_prints(self):
        each_reading_still_prints(self, A_THIS_THAT_MAY_BE_THE_GLOBAL_OBJECT, EVERY_MODULE_READING)

    def test_a_host_prints_what_each_script_pins(self):
        node_prints_what_each_program_pins(self, A_TOP_LEVEL_THIS_IN_A_SCRIPT)

    def test_each_script_still_prints_what_it_prints(self):
        each_program_still_prints_what_it_pins(self, A_TOP_LEVEL_THIS_IN_A_SCRIPT)


@requires_node
class TestADirectEvalReachesTheTopLevelVariablesOfAModule(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_row_pins(self, A_TOP_LEVEL_VARIABLE_A_DIRECT_EVAL_REACHES)

    def test_each_program_still_prints_what_it_prints(self):
        each_reading_still_prints(
            self,
            A_TOP_LEVEL_VARIABLE_A_DIRECT_EVAL_REACHES,
            EVERY_MODULE_READING,
        )


@requires_node
class TestADirectEvalReachesTheTopLevelVariablesOfAScript(TestBase):

    def test_a_host_prints_what_each_script_pins(self):
        node_prints_what_each_program_pins(self, A_TOP_LEVEL_VARIABLE_A_DIRECT_EVAL_REACHES_IN_A_SCRIPT)

    def test_each_script_still_prints_what_it_prints(self):
        each_program_still_prints_what_it_pins(self, A_TOP_LEVEL_VARIABLE_A_DIRECT_EVAL_REACHES_IN_A_SCRIPT)


@requires_node
class TestTheTopOfACommonJsFileIsTheBodyOfTheWrapper(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_row_pins(self, A_NAME_THE_WRAPPER_BINDS)

    def test_each_program_still_prints_what_it_prints(self):
        each_reading_still_prints(self, A_NAME_THE_WRAPPER_BINDS, EVERY_MODULE_READING)

    def test_a_read_of_a_wrapper_name_stays_where_the_file_is_an_es_module_by_declaring_one(self):
        rows = A_READ_IN_A_FILE_A_LEXICAL_WRAPPER_NAME_MAKES_AN_ES_MODULE
        for execution in (ExecutionModel.commonjs, ExecutionModel.module):
            with self.subTest(execution.name):
                self.assertEqual(
                    {
                        source: read in deobfuscate_source(source, execution=execution)
                        for source, read in rows.items()
                    },
                    {source: True for source in rows},
                )

    @backlog
    def test_the_unit_keeps_the_read_of_a_wrapper_name_in_such_a_file(self):
        rows = A_READ_IN_A_FILE_A_LEXICAL_WRAPPER_NAME_MAKES_AN_ES_MODULE
        for commonjs, module in ((True, False), (False, True)):
            with self.subTest(commonjs=commonjs, module=module):
                self.assertEqual(
                    {
                        source: read in folded(source, commonjs=commonjs, module=module)
                        for source, read in rows.items()
                    },
                    {source: True for source in rows},
                )

    A_TEST_FOR_MODULE = 'if (typeof module === "object") console.log("cjs"); else console.log("global");'

    def _a_commonjs_file_in_a_browser(self, source: str) -> str:
        return folded(source, strict=False, commonjs=True, environment='browser')

    def test_a_commonjs_file_in_a_browser_keeps_its_test_for_module_or_decides_it_true(self):
        self.assertIn(
            self._a_commonjs_file_in_a_browser(self.A_TEST_FOR_MODULE),
            (printed(self.A_TEST_FOR_MODULE), 'console.log("cjs");'),
        )

    @opportunity
    def test_a_commonjs_file_in_a_browser_decides_its_test_for_module_true(self):
        self.assertEqual(self._a_commonjs_file_in_a_browser(self.A_TEST_FOR_MODULE), 'console.log("cjs");')


@requires_node
class TestTheArgumentsOfTheWrapperAliasItsParameters(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_row_pins(self, THE_ARGUMENTS_OF_THE_WRAPPER)

    def test_each_program_still_prints_what_it_prints(self):
        each_reading_still_prints(self, THE_ARGUMENTS_OF_THE_WRAPPER, EVERY_MODULE_READING)

    def test_node_prints_what_each_row_declaring_its_name_pins(self):
        node_prints_what_each_row_pins(
            self,
            THE_ARGUMENTS_OF_THE_WRAPPER_UNDER_A_DECLARATION_OF_ITS_NAME,
        )

    def test_each_program_declaring_its_name_still_prints_what_it_prints_as_commonjs(self):
        each_reading_still_prints(
            self,
            THE_ARGUMENTS_OF_THE_WRAPPER_UNDER_A_DECLARATION_OF_ITS_NAME,
            (Reading.COMMONJS, Reading.MODULE),
        )
