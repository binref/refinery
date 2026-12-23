"""
SECURITY: Node runs every program here. Each is written by hand; never add one taken from a sample.
"""
from __future__ import annotations

from test import TestBase, todo
from test.lib.scripts.js.node.oracle import host_behavior, requires_node
from test.lib.scripts.js.run import folded

_A_PROTOTYPE_NO_NAME_LEADS_TO = '[][(\'constr\' + ([] + []) + \'uctor\')].prototype'

A_CONVERSION_AFTER_A_WRITE_THROUGH_A_PROTOTYPE_NO_NAME_LEADS_TO = {
    'a key the scan cannot read': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}[(\'jo\' + ([] + []) + \'in\')] = function () {{ return \'console.log(2)\'; }};'
        ' eval([] + \';console.log(1)\');'
    ),
    'a symbol key': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.__proto__[Symbol.toPrimitive] = function () {{ return \'console.log(2)\'; }};'
        ' eval([] + \';console.log(1)\');'
    ),
    'a converting unary operator': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.valueOf = function () {{ return 7; }}; console.log(+[]);'
    ),
    'a converting unary operator under a key the scan cannot read': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}[(\'value\' + ([] + []) + \'Of\')] = function () {{ return 7; }};'
        ' console.log(+[]);'
    ),
    'a built-in handed the array': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.join = function () {{ return \'X\'; }}; console.log(String([]));'
    ),
    'a method called on a literal': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.join = function () {{ return \'X\'; }}; console.log([\'a\', \'b\'].join(\'\'));'
    ),
    'a tag the conversion of an object reads': (
        F'Object.getPrototypeOf({_A_PROTOTYPE_NO_NAME_LEADS_TO})[Symbol.toStringTag] = \'X\'; console.log(({{}}) + \'\');'
    ),
}


@requires_node
class TestAConversionAfterAWriteThroughAPrototypeNoNameLeadsToPrintsWhatTheProgramPrints(TestBase):

    @todo
    def test_under_either_model(self):
        rows = A_CONVERSION_AFTER_A_WRITE_THROUGH_A_PROTOTYPE_NO_NAME_LEADS_TO
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


class TestAConversionWhereEveryWriteToABuiltInIsFollowedStillFolds(TestBase):

    def test_under_either_model(self):
        source = 'console.log([] + \'y\', String([1, 2]), +[]);'
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: 'console.log(\'y\', \'1,2\', 0);', True: 'console.log(\'y\', \'1,2\', 0);'},
        )
