"""
SECURITY: Node runs every program here. Each is written by hand; never add one taken from a sample.
"""
from __future__ import annotations

import inspect

from test import TestBase, todo, wontfix
from test.lib.scripts.js.differential import Reading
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
    'a function after a write under a key no conversion reads': (
        F'function W(a) {{ return a + 1; }} {_A_PROTOTYPE_NO_NAME_LEADS_TO}.x = 1; console.log(String(W));'
    ),
}

A_WRITE_THROUGH_A_KEY_A_FUNCTION_THE_BODY_DECLARES_READS_BEFORE_THE_STORE_OF_ITS_PARAMETER = (
    'Function.prototype.valueOf = function () { return this(); };'
    ' function a(k) { k = inner - 1; return 0; function inner() { [][k].join = function () { return \'J\'; }; return 0; } }'
    ' a(\'__proto__\'); console.log([1] + \'\');'
)

A_READ_AFTER_A_WRITE_THROUGH_NO_NAME_UNDER_KEYS_THE_SCAN_BOUNDS = {
    'a hole of an array an operator converts after a mutator stores an element': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.push(1); console.log([, 2] + \'\');'
    ),
    'a converting unary operator after an accessor installer': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.__defineGetter__(\'valueOf\', function () {{ return function () {{ return 7; }}; }});'
        ' console.log(+[]);'
    ),
    'a member a read reaches on the chain': F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.zz = \'X\'; console.log([].zz);',
    'the constructor a read reaches on the chain': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.constructor = Object; console.log([].constructor === Array);'
    ),
    'the text of a built-in function after a write of its conversion': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.constructor.prototype.toString = function () {{ return \'T\'; }};'
        ' console.log(String(parseInt));'
    ),
    'a member a read reaches on a prototype swapped in': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.__proto__ = {{ zz: \'X\', 0: \'X\' }}; console.log([].zz);'
    ),
    'a hole a method joins on a prototype swapped in': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.__proto__ = {{ 0: \'X\' }};'
        ' function f() { var a = []; a[1] = \'a\'; return a.join(\'-\'); } console.log(f());'
    ),
    'the step of an iterator a loop runs': (
        '[][Symbol.iterator]().__proto__.next = function () { return { done: true }; };'
        ' function f() { var n = 0; for (var x of [1, 2]) { n++; } return n; } console.log(f());'
    ),
    'a member a delete through no name takes away': (
        F'delete {_A_PROTOTYPE_NO_NAME_LEADS_TO}.join; console.log(\'join\' in [], typeof [].join);'
    ),
    'a hole a method joins after a mutator a tagged template calls': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.push`x`;'
        ' function f() { var a = []; a[1] = \'a\'; return a.join(\'-\'); } console.log(f());'
    ),
}

_A_CONSTRUCTOR_NO_NAME_LEADS_TO = '\'\'[(\'constr\' + ([] + []) + \'uctor\')]'

A_BUILT_IN_CALLED_AFTER_A_WRITE_THROUGH_A_VALUE_NO_NAME_LEADS_TO = {
    'a function a constructor holds': (
        F'{_A_CONSTRUCTOR_NO_NAME_LEADS_TO}.fromCharCode = function () {{ return \'Z\'; }}; console.log(String.fromCharCode(65));'
    ),
    'the species a method building an array reads': (
        F'function S(n) {{ this.tag = \'X\'; }} {_A_PROTOTYPE_NO_NAME_LEADS_TO}.constructor = {{ [Symbol.species]: S }};'
        ' console.log(JSON.stringify([1].concat([2])));'
    ),
    'an element the method converts': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.__proto__.toString = function () {{ return \'X\'; }}; console.log([{{}}].join(\'\'));'
    ),
    'an array the method returns, which a deleted call writes': (
        F'var G = [1, 2, 3]; {_A_PROTOTYPE_NO_NAME_LEADS_TO}.slice = function () {{ return G; }};'
        ' function f() { var b = [4].slice(); b[0] = 9; return 1; } var r = f(); console.log(G[0]);'
    ),
    'a function a constructor holds called under a key the code computes': (
        F'{_A_CONSTRUCTOR_NO_NAME_LEADS_TO}.fromCharCode = function () {{ return \'Z\'; }};'
        ' function f(k) { return String[k](65); } console.log(f(\'fromCharCode\'));'
    ),
    'a method another method runs': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.join = function () {{ return \'X\'; }}; console.log([1, 2].toString());'
    ),
    'the step of an iterator a method runs': (
        '[][Symbol.iterator]().__proto__.next = function () { return { done: true }; };'
        ' function f() { return Array.from([1, 2]).length; } console.log(f());'
    ),
    'the decoder a method of a buffer runs': (
        'Buffer.from(\'a\').__proto__.hexSlice = function () { return \'X\'; };'
        ' function f() { return Buffer.from(\'ab\').toString(\'hex\'); } console.log(f());'
    ),
    'a method another method of a buffer runs': (
        'Buffer.from(\'a\').__proto__.indexOf = function () { return -1; };'
        ' function f() { return Buffer.from(\'ab\').includes(97); } console.log(f());'
    ),
    'the species a method of a buffer building one reads': (
        'Buffer.from(\'a\').__proto__.constructor = 5;'
        ' function f() { return Buffer.from(\'ab\').map(function (x) { return x; }).length; }'
        ' try { console.log(f()); } catch (e) { console.log(\'T\'); }'
    ),
    'the decoder a conversion of a buffer runs': (
        'Buffer.from(\'a\').__proto__.utf8Slice = function () { return \'X\'; };'
        ' function f() { return Buffer.from(\'ab\') + \'\'; } console.log(f());'
    ),
    'the call of a function the program defines': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.constructor.prototype.call = function () {{ return \'X\'; }};'
        ' function g() { return 1; } function f() { return g.call(null); } console.log(f());'
    ),
}

A_BUILT_IN_CALLED_AFTER_A_WRITE_UNDER_A_KEY_THE_SCAN_CANNOT_READ = {
    'a method called on a literal': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}[(\'jo\' + ([] + []) + \'in\')] = function () {{ return \'X\'; }};'
        ' function f() { return [1, 2].join(\'-\'); } console.log(f());'
    ),
    'a symbol a method building an array reads': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}[Symbol.isConcatSpreadable] = false;'
        ' function f() { return [1, 2].concat([3]).length; } console.log(f());'
    ),
    'an element the method converts': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.__proto__[(\'to\' + ([] + []) + \'String\')] = function () {{ return \'X\'; }};'
        ' function f() { return [{}].toString(); } console.log(f());'
    ),
    'the iterator a for-of steps': (
        F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}[Symbol.iterator] = function* () {{ yield \'X\'; }};'
        ' function f() { var s = \'\'; for (var x of [1, 2]) { s += x; } return s; } console.log(f());'
    ),
    'a static method of a constructor reached through no name': (
        '\'\'[(process.argv[9] || \'constructor\')][(process.argv[9] || \'fromCharCode\')] = function () { return \'X\'; };'
        ' function f() { return String.fromCharCode(65); } console.log(f());'
    ),
}

A_MEMBERSHIP_AFTER_A_WRITE_THROUGH_A_PROTOTYPE_NO_NAME_LEADS_TO = {
    'a key written': 'var o = {}; [].__proto__.__proto__.zz = 1; console.log(\'zz\' in o);',
    'a key deleted': 'var o = {}; delete [].__proto__.__proto__.toString; console.log(\'toString\' in o);',
}

A_BUILT_IN_CALLED_AFTER_A_PROTOTYPE_IS_HANDED_TO_CODE_THAT_WRITES_IT = {
    'a function of the file writing a parameter': (
        F'function w(p) {{ p.join = function () {{ return \'X\'; }}; }} w({_A_PROTOTYPE_NO_NAME_LEADS_TO});'
        ' function f() { return [1, 2].join(\'-\'); } console.log(f());'
    ),
}

AN_ELEMENT_AN_ARRAY_METHOD_CONVERTS_AFTER_A_WRITE_ITS_NAME_LEADS_TO = {
    'an object joined': 'Object.prototype.toString = function () { return \'X\'; }; console.log([{}].join(\'\'));',
    'an object converted by the array': 'Object.prototype.toString = function () { return \'X\'; }; console.log([{}].toString());',
    'an object in a nested array': 'Object.prototype.toString = function () { return \'X\'; }; console.log([[{}]].join(\'-\'));',
    'a function joined': 'Function.prototype.toString = function () { return \'X\'; }; console.log([function () {}].join(\'\'));',
    'an object joined inside a function': (
        'Object.prototype.toString = function () { return \'x\'; }; function f() { return [{}].join(\'\'); } console.log(f());'
    ),
    'a function holding its own conversion joined': (
        'function W(a) { return a + 1; } W.toString = function () { return \'x\'; };'
        ' function f() { return [W].join(\'\'); } console.log(f());'
    ),
}

A_HOLE_READ_AFTER_A_WRITE_UNDER_ITS_INDEX = {
    'an array an operator converts': 'Object.prototype[0] = \'X\'; console.log([, \'a\'] + \'\');',
    'an element an array method converts': (
        'Object.prototype[0] = \'X\'; function f() { return [[, \'a\']].join(\'\'); } console.log(f());'
    ),
    'an array a method joins': 'Object.prototype[0] = \'X\'; function f() { return [, \'a\'].join(\'-\'); } console.log(f());',
    'an array a function fills, which a method joins': (
        'Object.prototype[0] = \'X\'; function f() { var a = []; a[1] = \'a\'; return a.join(\'-\'); } console.log(f());'
    ),
    'an array a function fills, which a method converts': (
        'Object.prototype[0] = \'X\'; function f() { var a = []; a[1] = \'a\'; return a.toString(); } console.log(f());'
    ),
    'an array a function fills, which a method reads an element of': (
        'Object.prototype[0] = \'X\'; function f() { var a = []; a[1] = \'a\'; return a.at(0); } console.log(f());'
    ),
    'an array a function fills, which a method searches': (
        'Object.prototype[0] = \'X\'; function f() { var a = []; a[1] = \'a\'; return a.includes(\'X\'); } console.log(f());'
    ),
    'an array a function fills, which a method copies': (
        'Object.prototype[0] = \'X\'; function f() { var a = []; a[1] = \'a\'; return a.concat([1]).length + a.indexOf(\'X\'); }'
        ' console.log(f());'
    ),
    'an array a method flattens': (
        'Object.prototype[0] = \'X\'; function f() { var b = []; b[1] = \'a\'; return [b].flat().join(\'-\'); } console.log(f());'
    ),
}

A_KEY_CODE_THE_MODEL_CANNOT_READ_WRITES = {
    'an indirect eval writing the key': (
        'var k = \'x\'; (0, eval)(Date.now() > 0 ? \'k = "constr" + "uctor"\' : \'\');'
        ' [][k].prototype.join = function () { return \'X\'; }; console.log([\'a\', \'b\'].join(\'\'));'
    ),
    'a store into the global object under a run-time key writing the key': (
        'var q = Date.now() > 0 ? \'k\' : \'x\'; var k = \'x\'; globalThis[q] = \'__proto__\';'
        ' var p = [][k]; p.nope = 5; console.log([].nope);'
    ),
    'a store into the top-level this under a run-time key writing the key': (
        'var q = Date.now() > 0 ? \'k\' : \'x\'; var k = \'x\'; this[q] = \'__proto__\';'
        ' var p = [][k]; p.nope = 5; console.log([].nope);'
    ),
}

A_KEY_A_CALL_PASSES_TO_A_PARAMETER_WRITES = {
    'a call by name': (
        'function a(k) { return [][k]; } a(\'__proto__\').join = function () { return \'J\'; }; console.log([1] + \'\');'
    ),
    'a call through a name holding it': (
        'function a(k) { return [][k]; } var w = a; w(\'__proto__\').join = function () { return \'J\'; };'
        ' console.log([1] + \'\');'
    ),
    'a call through a name a function holds it in': (
        'function a(k) { return [][k]; } (function () { var w = a; w(\'__proto__\').join = function () { return \'J\'; }; })();'
        ' console.log([1] + \'\');'
    ),
    'a call through a name holding a name holding it': (
        'function a(k) { return [][k]; } var w = a, v = w; v(\'__proto__\').join = function () { return \'J\'; };'
        ' console.log([1] + \'\');'
    ),
    'a call passing a part the function completes': (
        'function a(k) { k = k + \'proto__\'; return [][k]; } var w = a; w(\'__\').join = function () { return \'J\'; };'
        ' console.log([1] + \'\');'
    ),
    'a call through the global object': (
        'function a(k) { return [][k]; } var w = a; w(0); globalThis.w(\'__proto__\').join = function () { return \'J\'; };'
        ' console.log([1] + \'\');'
    ),
    'a write through the arguments': (
        'function a(k) { arguments[0] = \'__proto__\'; return [][k]; } a(0).join = function () { return \'J\'; };'
        ' console.log([1] + \'\');'
    ),
    'a default': 'function a(k = \'__proto__\') { return [][k]; } a().join = function () { return \'J\'; }; console.log([1] + \'\');',
    'a callback': (
        'function a(k) { return [][k]; } [\'__proto__\'].map(a)[0].join = function () { return \'J\'; }; console.log([1] + \'\');'
    ),
    'a list a call passes changed through the arguments': (
        'function a(k) { \'use strict\'; arguments[0][0] = \'__proto__\'; return [][k[0]]; }'
        ' a([\'x\']).join = function () { return \'J\'; }; console.log([1] + \'\');'
    ),
    'a list a call passes handed on through the arguments': (
        'function b(l) { l[0] = \'__proto__\'; } function a(k) { \'use strict\'; b(arguments[0]); return [][k[0]]; }'
        ' a([\'x\']).join = function () { return \'J\'; }; console.log([1] + \'\');'
    ),
    'a parameter named twice': (
        'function a(k, k) { return [][k]; } a(0, \'__proto__\').join = function () { return \'J\'; }; console.log([1] + \'\');'
    ),
    'a method of the function calling it through its receiver': (
        'function a(k) { return [][k]; } a.m = function () { return this(\'__proto__\'); }; a(0);'
        ' a.m().join = function () { return \'J\'; }; console.log([1] + \'\');'
    ),
    'a getter of a prototype the function is given': (
        'function a(k) { return [][k]; } a.__proto__ = { get g() { return this(\'__proto__\'); } }; a(0);'
        ' a.g.join = function () { return \'J\'; }; console.log([1] + \'\');'
    ),
    'a first statement keeping what the call passed': (
        'function a(k) { k = k || 0; return [][k]; } a(\'__proto__\').join = function () { return \'J\'; };'
        ' console.log([1] + \'\');'
    ),
    'a first statement calling a function that reads what the call passed': (
        'function a(k) { k = inner() - 1; return 0; function inner() { [][k].join = function () { return \'J\'; }; return 0; } }'
        ' a(\'__proto__\'); console.log([1] + \'\');'
    ),
    'a first statement followed by a write through the arguments': (
        'function a(k) { k = k - 1; arguments[0] = \'__proto__\'; return [][k]; } a(1).join = function () { return \'J\'; };'
        ' console.log([1] + \'\');'
    ),
    'a first statement completing a text': (
        'function a(k) { k = k + \'oto__\'; return [][k]; } a(\'__pr\').join = function () { return \'J\'; }; console.log([1] + \'\');'
    ),
}


@requires_node
class TestAKeyACallPassesToAParameterWritesPrintsWhatTheProgramPrints(TestBase):

    def test_under_either_model(self):
        rows = A_KEY_A_CALL_PASSES_TO_A_PARAMETER_WRITES
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


@requires_node
class TestAConversionAfterAWriteThroughAPrototypeNoNameLeadsToPrintsWhatTheProgramPrints(TestBase):

    @todo
    def test_under_either_model(self):
        rows = A_CONVERSION_AFTER_A_WRITE_THROUGH_A_PROTOTYPE_NO_NAME_LEADS_TO
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


@requires_node
class TestAWriteAConversionOfAFunctionTheBodyDeclaresRunsPrintsWhatTheProgramPrints(TestBase):

    @wontfix('a conversion installed on Function.prototype that calls the function it converts is a shape no obfuscator writes')
    def test_under_either_model(self):
        source = A_WRITE_THROUGH_A_KEY_A_FUNCTION_THE_BODY_DECLARES_READS_BEFORE_THE_STORE_OF_ITS_PARAMETER
        self.assertEqual(
            {strict: host_behavior(folded(source, strict=strict)) for strict in (False, True)},
            {strict: host_behavior(source) for strict in (False, True)},
        )


@requires_node
class TestAReadAfterAWriteThroughNoNameUnderKeysTheScanBoundsPrintsWhatTheProgramPrints(TestBase):

    def test_under_either_model(self):
        rows = A_READ_AFTER_A_WRITE_THROUGH_NO_NAME_UNDER_KEYS_THE_SCAN_BOUNDS
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


@requires_node
class TestABuiltInCalledAfterAWriteThroughAValueNoNameLeadsToPrintsWhatTheProgramPrints(TestBase):

    def test_under_either_model(self):
        rows = A_BUILT_IN_CALLED_AFTER_A_WRITE_THROUGH_A_VALUE_NO_NAME_LEADS_TO
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


@requires_node
class TestAMembershipAfterAWriteThroughAPrototypeNoNameLeadsToPrintsWhatTheProgramPrints(TestBase):

    def test_under_either_model(self):
        rows = A_MEMBERSHIP_AFTER_A_WRITE_THROUGH_A_PROTOTYPE_NO_NAME_LEADS_TO
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


@requires_node
class TestABuiltInCalledAfterAPrototypeIsHandedToCodeThatWritesItPrintsWhatTheProgramPrints(TestBase):

    @todo
    def test_under_either_model(self):
        rows = A_BUILT_IN_CALLED_AFTER_A_PROTOTYPE_IS_HANDED_TO_CODE_THAT_WRITES_IT
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


@requires_node
class TestABuiltInCalledAfterAWriteUnderAKeyTheScanCannotReadPrintsWhatTheProgramPrints(TestBase):

    @todo
    def test_under_either_model(self):
        rows = A_BUILT_IN_CALLED_AFTER_A_WRITE_UNDER_A_KEY_THE_SCAN_CANNOT_READ
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


@requires_node
class TestAnElementAnArrayMethodConvertsAfterAWriteItsNameLeadsToPrintsWhatTheProgramPrints(TestBase):

    def test_under_either_model(self):
        rows = AN_ELEMENT_AN_ARRAY_METHOD_CONVERTS_AFTER_A_WRITE_ITS_NAME_LEADS_TO
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )

    def test_read_as_a_module(self):
        rows = AN_ELEMENT_AN_ARRAY_METHOD_CONVERTS_AFTER_A_WRITE_ITS_NAME_LEADS_TO
        self.assertEqual(
            {label: Reading.MODULE.deobfuscated(source) for label, source in rows.items()},
            {label: Reading.MODULE.behaves(source) for label, source in rows.items()},
        )


@requires_node
class TestAHoleReadAfterAWriteUnderItsIndexPrintsWhatTheProgramPrints(TestBase):

    def test_under_either_model(self):
        rows = A_HOLE_READ_AFTER_A_WRITE_UNDER_ITS_INDEX
        self.assertEqual(
            {(label, strict): host_behavior(folded(source, strict=strict)) for label, source in rows.items() for strict in (False, True)},
            {(label, strict): host_behavior(source) for label, source in rows.items() for strict in (False, True)},
        )


@requires_node
class TestAKeyCodeTheModelCannotReadWritesPrintsWhatTheProgramPrints(TestBase):

    def test_under_either_model(self):
        rows = A_KEY_CODE_THE_MODEL_CANNOT_READ_WRITES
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

    def test_beside_a_handed_function_reading_a_list_under_a_number_its_first_statement_stores(self):
        source = 'function a(k) { k = k - 1; return [\'x\', \'y\'][k]; } f(a); console.log([1] + \'\');'
        output = 'function a(k) {\n  k = k - 1;\n  return [\'x\', \'y\'][k];\n}\nf(a);\nconsole.log(\'1\');'
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: output, True: output},
        )


class TestARunAssumingEveryWriteFollowedKeepsWhatItFoldedPastAWriteOfANameNoFoldTrusts(TestBase):

    def test_under_either_model(self):
        source = (
            'function use(v) { if (v) { v.q = 1; } } var t = this; t[[] + \'_H\'] = 1;'
            ' use([][[] + \'x\']); console.log([] + \'y\');'
        )
        output = inspect.cleandoc('''
            function use(v) {
              if (v) {
                v.q = 1;
              }
            }
            this._H = 1;
            use(void 0);
            console.log('y');
        ''')
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: output, True: output},
        )


class TestAConversionAfterAWriteUnderAKeyItDoesNotReadStillFolds(TestBase):

    def test_an_array_of_arrays_a_method_joins(self):
        source = (
            'Object.prototype.helper = function () { return 1; };'
            ' function f() { return [[\'a\', \'b\'], [\'c\']].join(\'\'); } console.log(f());'
        )
        output = inspect.cleandoc('''
            Object.prototype.helper = function() {
              return 1;
            };
            console.log('a,bc');
        ''')
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: output, True: output},
        )

    def test_an_object_a_method_joins(self):
        source = 'Object.prototype.helper = function () { return 1; }; function f() { return [{}].join(\'\'); } console.log(f());'
        output = inspect.cleandoc('''
            Object.prototype.helper = function() {
              return 1;
            };
            console.log('[object Object]');
        ''')
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: output, True: output},
        )

    def test_an_array_an_operator_converts(self):
        source = 'Object.prototype.helper = function () { return 1; }; console.log([] + \'y\', [[1], 2] + \'\');'
        output = inspect.cleandoc('''
            Object.prototype.helper = function() {
              return 1;
            };
            console.log('y', '1,2');
        ''')
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: output, True: output},
        )


class TestAMethodCallAfterAWriteUnderAKeyItDoesNotReadStillFolds(TestBase):

    def test_a_write_through_a_value_no_name_leads_to(self):
        source = F'{_A_PROTOTYPE_NO_NAME_LEADS_TO}.x = 1; console.log(\'abc\'.charCodeAt(0));'
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: 'Array.prototype.x = 1;\nconsole.log(97);', True: 'Array.prototype.x = 1;\nconsole.log(97);'},
        )

    def test_a_helper_writing_a_dictionary_under_a_key_it_computes(self):
        source = (
            'var e = {}; var s = \'ab\'; function put(r, n) { e[r] = e[r] || {}; e[r][s.charAt(n)] = n; } put(\'q\', 0);'
            ' console.log(\'ab\'.charCodeAt(1));'
        )
        output = (
            'var e = {};\nfunction put(r, n) {\n  e[r] = e[r] || {};\n  e[r][\'ab\'.charAt(n)] = n;\n}\nput(\'q\', 0);\nconsole.log(98);'
        )
        self.assertEqual(
            {strict: folded(source, strict=strict) for strict in (False, True)},
            {False: output, True: output},
        )
