"""
SECURITY: Node runs every program here. Each is written by hand; never add one taken from a sample.
"""
from __future__ import annotations

from test import TestBase, todo
from test.lib.scripts.js.node.oracle import host_behavior, requires_node
from test.lib.scripts.js.run import folded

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
    'the receiver of a function written in place handed to a writer': (
        'var k = process.argv.length > 99 ? \'z\' : \'String\'; function w(o) { o[k] = 5; }'
        ' (function () { w(this); })(); console.log(typeof String);'
    ),
}


@requires_node
class TestAStoreThroughTheGlobalObjectACallGivesKeepsWhatItMayReplace(TestBase):

    @todo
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

    def test_a_store_through_what_a_function_returning_a_fresh_object_returns_leaves_the_built_ins_folded(self):
        source = (
            'var k = location.hash; function G() { return {}; } var g = G();'
            ' g[k] = 5; console.log(typeof String);'
        )
        self.assertEqual(
            {strict: folded(source, strict=strict).splitlines()[-1] for strict in (False, True)},
            {False: 'console.log(\'function\');', True: 'console.log(\'function\');'},
        )
