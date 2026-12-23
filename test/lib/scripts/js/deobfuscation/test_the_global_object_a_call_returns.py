"""
SECURITY: Node runs every program here. Each is written by hand; never add one taken from a sample.
"""
from __future__ import annotations

from test import TestBase
from test.lib.scripts import a_program
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import host_behavior, requires_node
from test.lib.scripts.js.run import folded

from refinery.lib.scripts.js.analysis.environment import HostEnvironment

A_STORE_THROUGH_THE_GLOBAL_OBJECT_A_CALL_GIVES = {
    'a function written in place returning the object': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; var g = (function () { return globalThis; })();'
        ' g[k] = 5; console.log(typeof String);'
    ),
    'a declared function returning the object': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function G() { return globalThis; }'
        ' G()[k] = 5; console.log(typeof String);'
    ),
    'a name given what a declared function returns': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function G() { return globalThis; }'
        ' var g = G(); g[k] = 5; console.log(typeof String);'
    ),
    'a function written in place returning its receiver': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; var g = (function () { return this; })();'
        ' g[k] = 5; console.log(typeof String);'
    ),
    'a declared function returning its receiver': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function G() { return this; }'
        ' var g = G(); g[k] = 5; console.log(typeof String);'
    ),
    'an arrow returning the object': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; var g = (() => globalThis)();'
        ' g[k] = 5; console.log(typeof String);'
    ),
    'a name given the receiver of a function written in place': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' (function () { var r = this; r[k] = 5; })(); console.log(typeof String);'
    ),
    'a call through call handing void 0': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' var g = (function () { return this; }).call(void 0); g[k] = 5; console.log(typeof String);'
    ),
    'a call through apply handing null': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function G() { return this; }'
        ' var g = G.apply(null, []); g[k] = 5; console.log(typeof String);'
    ),
    'a sequence as the callee': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function G() { return this; }'
        ' var g = (0, G)(); g[k] = 5; console.log(typeof String);'
    ),
    'a callback forEach runs storing its receiver': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' [0].forEach(function () { var r = this; r[k] = 5; }); console.log(typeof String);'
    ),
    'a bound function': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' var b = (function () { return this; }).bind(null); var g = b(); g[k] = 5; console.log(typeof String);'
    ),
    'a function Reflect.apply runs': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function G() { return this; }'
        ' var g = Reflect.apply(G, undefined, []); g[k] = 5; console.log(typeof String);'
    ),
    'a function stored through the global object': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' globalThis.G = function () { return this; }; G()[k] = 5; console.log(typeof String);'
    ),
    'a name copied from a function': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function a() { return this; }'
        ' var b = a; b()[k] = 5; console.log(typeof String);'
    ),
    'a function stored through the global object bound': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' globalThis.G = (function () { return this; }).bind(null); G()[k] = 5; console.log(typeof String);'
    ),
    'a function stored through the global object after a comma': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' globalThis.G = (0, function () { return this; }); G()[k] = 5; console.log(typeof String);'
    ),
    'a function stored through the global object on one branch': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; globalThis.G = process.argv.length > 99 ? null'
        ' : function () { return this; }; G()[k] = 5; console.log(typeof String);'
    ),
    'the object read off a name holding it': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' var a = globalThis; var b = a.globalThis; b[k] = 5; console.log(typeof String);'
    ),
    'the object read off what a function returns': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function G() { return globalThis; }'
        ' var g = G().globalThis; g[k] = 5; console.log(typeof String);'
    ),
    'the object read off the receiver a function returns': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' var g = (function () { return this.globalThis; })(); g[k] = 5; console.log(typeof String);'
    ),
    'a function bound and called at once': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function G() { return this; }'
        ' var g = G.bind(null)(); g[k] = 5; console.log(typeof String);'
    ),
    'a function replaced through the receiver a function written in place returns': (
        'function g() { return 1; } var G = (function () { return this; })();'
        ' G[process.argv.length > 99 ? \'z\' : \'g\'] = function () { return 2; }; console.log(g());'
    ),
    'an arrow returning the receiver of the script': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\';'
        ' var g = (() => this)(); g[k] = 5; console.log(typeof String);'
    ),
}


@requires_node
class TestAStoreThroughTheGlobalObjectACallGivesKeepsWhatItMayReplace(TestBase):

    def test_either_model_prints_what_the_program_prints(self):
        rows = A_STORE_THROUGH_THE_GLOBAL_OBJECT_A_CALL_GIVES
        self.assertEqual(
            {
                (label, strict): host_behavior(folded(source, strict=strict))
                for label, source in rows.items() for strict in (False, True)
            },
            {
                (label, strict): host_behavior(source)
                for label, source in rows.items() for strict in (False, True)
            },
        )


THE_GLOBAL_OBJECT_A_CALL_GIVES_OR_SUPPLIES = {
    'a namespace read through the object a sloppy function gets as its receiver': Program(
        a_program("""
            var App = {};
            App.name = 'x';
            var root = (function () { return this; })();
            console.log(App.name);
            console.log(root.App.name);
            """),
        prints('x', 'x'),
        Reading.SCRIPT,
    ),
    'a name given the receiver': Program(
        a_program("""
            var lib = 1;
            (function () {
              var root = this;
              function set() { root.lib = 2; }
              set();
            })();
            console.log(lib);
            """),
        prints('2'),
        Reading.SCRIPT,
    ),
    'a global read back through the receiver a function written in place returns': Program(
        a_program("""
            globalThis.x = 1;
            var g = (function () { return this; })();
            console.log(g.x);
            """),
        prints('1'),
        Reading.SCRIPT,
    ),
    'a global read back through the receiver a declared function returns': Program(
        a_program("""
            globalThis.x = 1;
            function f() { return this; }
            console.log(f().x);
            """),
        prints('1'),
        Reading.SCRIPT,
    ),
    'a write through a function returning it': Program(
        a_program("""
            var q = 1;
            function get() { return globalThis; }
            get().q = 2;
            console.log(q);
            """),
        prints('2'),
        Reading.SCRIPT,
    ),
    'a read through a function returning it': Program(
        a_program("""
            var q = 1;
            function get() { return globalThis; }
            console.log(get().q, q + 1);
            """),
        prints('1 2'),
        Reading.SCRIPT,
    ),
    'an accessor installed on the receiver a function returns': Program(
        a_program("""
            var G = (function () { return this; })();
            G.__defineGetter__('escape', function () { return function () { return 'X'; }; });
            console.log(escape('a b'));
            """),
        prints('X'),
        Reading.COMMONJS,
        HostEnvironment.node,
    ),
}


@requires_node
class TestTheGlobalObjectACallGivesOrSuppliesIsTheGlobalObject(TestBase):

    def test_node_prints_what_each_program_pins(self):
        node_prints_what_each_program_pins(self, THE_GLOBAL_OBJECT_A_CALL_GIVES_OR_SUPPLIES)

    def test_each_program_still_prints_what_it_pins(self):
        each_program_still_prints_what_it_pins(self, THE_GLOBAL_OBJECT_A_CALL_GIVES_OR_SUPPLIES)


class TestAStoreThroughAnObjectNoCallGivesTheGlobalObjectStillFolds(TestBase):

    def test_a_store_through_what_a_method_returns_leaves_the_built_ins_folded(self):
        source = (
            'var k = location.hash; var o = { m: function () { return this; } };'
            ' o.m()[k] = 5; console.log(typeof String);'
        )
        self.assertEqual(
            {strict: folded(source, strict=strict).splitlines()[-1] for strict in (False, True)},
            {False: 'console.log(\'function\');', True: 'console.log(\'function\');'},
        )

    def test_a_receiver_only_a_construction_supplies_handed_to_a_writer_leaves_the_built_ins_folded(self):
        source = (
            'var k = location.hash; function C() { var self = this; use(self); }'
            ' function use(o) { o[k] = 5; } new C(); console.log(typeof String);'
        )
        self.assertEqual(
            {strict: folded(source, strict=strict).splitlines()[-1] for strict in (False, True)},
            {False: 'console.log(\'function\');', True: 'console.log(\'function\');'},
        )

    def test_a_store_through_what_a_function_returning_a_fresh_object_returns_leaves_the_built_ins_folded(self):
        source = (
            'var k = location.hash; function G() { return {}; } var g = G();'
            ' g[k] = 5; console.log(typeof String);'
        )
        self.assertEqual(
            {strict: folded(source, strict=strict).splitlines()[-1] for strict in (False, True)},
            {False: 'console.log(\'function\');', True: 'console.log(\'function\');'},
        )
