"""
Operators and reads that only the built-in objects answer, which fold only where the program leaves
those objects alone.

SECURITY: every program here is written out by the module itself and Node runs only those. Nothing
from `samples` may ever be handed to the engine.
"""
from __future__ import annotations

import inspect

from test import TestBase, opportunity, wontfix
from test.lib.scripts.js.node.oracle import behavior, code_units, requires_node
from test.lib.scripts.js.run import folded, folded_expression

from refinery.lib.scripts.js.analysis.effects import build_effects
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.parser import JsParser

_FOLDED: dict[str, str] = {
    'false + []'     : "'false'",
    '[] + []'        : "''",
    '1 + [0]'        : "'10'",
    '[1] * [2]'      : '2',
    '[] == []'       : 'false',
    '[] != []'       : 'true',
    "[] == ''"       : 'true',
    '[] == null'     : 'false',
    "[][[]] + ''"         : "'undefined'",
    "'abc'.nope"          : 'void 0',
    "'abc'[[] + 3] + ''"  : "'undefined'",
    "'abc'[[1]] + ''"     : "'b'",
}

_A_WRITE_NO_NAME_SHOWS: dict[str, str] = {
    "([] + [])['constructor']['prototype']['nope'] = 5; console.log('abc'.nope);": '5\n',
    "var s = 'x'; s.constructor.prototype.nope = 5; console.log('abc'.nope);": '5\n',
    "Array.prototype.__proto__.nope = 5; console.log([].nope, 'abc'.nope);": '5 5\n',
    "Object.getPrototypeOf('').nope = 5; console.log('abc'.nope);": '5\n',
    "Math.__proto__.nope = 5; console.log('abc'.nope);": '5\n',
    "var {constructor: S} = ''; S.prototype.nope = 5; console.log('abc'.nope);": '5\n',
    "var {constructor: S = 0} = ''; S.prototype.nope = 5; console.log('abc'.nope);": '5\n',
    "var {constructor: {prototype: P}} = ''; P.nope = 5; console.log('abc'.nope);": '5\n',
    "var P; ({constructor: P} = ''); P.prototype.nope = 5; console.log('abc'.nope);": '5\n',
    "(class {}).__proto__.__proto__.nope = 5; console.log('abc'.nope);": '5\n',
    "(new Date).__proto__.__proto__.nope = 5; console.log('abc'.nope);": '5\n',
    "(function () { arguments.__proto__.nope = 5; })(); console.log('abc'.nope);": '5\n',
    "function g(o) { o.__proto__.nope = 5; } g(''); console.log('abc'.nope);": '5\n',
    "''.__proto__.__defineGetter__('nope', function () { return 5; }); console.log('abc'.nope);": '5\n',
    "(1 + '').constructor.prototype.nope = 5; console.log('abc'.nope);": '5\n',
    "var o = {s: ''}; o.s.constructor.prototype.nope = 5; console.log('abc'.nope);": '5\n',
    "var e = ''; e.constructor.prototype.xyz = function () {}; console.log(typeof 'abc'.xyz);": 'function\n',
    '[].__proto__.push(5); console.log([][0]);': '5\n',
    'var p = [].__proto__; p.push(5); console.log([][0]);': '5\n',
    "[].__proto__[[] + 'push'](5); console.log([][0]);": '5\n',
    '[].__proto__[String.fromCharCode(112, 117, 115, 104)](5); console.log([][0]);': '5\n',
    "[].__proto__[(0, 'push')](5); console.log([][0]);": '5\n',
    "[].constructor.prototype.join = function () { return 'J'; }; console.log([] + []);": 'JJ\n',
    inspect.cleandoc("""
        var k1 = process.argv.length > 99 ? '' : 'constructor';
        var k2 = process.argv.length > 99 ? '' : 'prototype';
        function g(o) { o.nope = 5; }
        g(''[k1][k2]);
        console.log('abc'.nope);
    """): '5\n',
    inspect.cleandoc("""
        var h = {};
        var k = Math.random() < 2 ? 'a' : 'b';
        h[k] = function (o) { o.nope = 5; };
        h[k](Object.prototype);
        console.log('abc'.nope + '');
    """): '5\n',
    "String.prototype.nope = 5; console.log('abc'.nope + '', [][[]] + '');": '5 undefined\n',
    "Array.prototype.join = function () { return 'J'; }; console.log(false + [], [] + []);": 'falseJ JJ\n',
}

_A_WRITE_IN_A_STRING_OF_CODE: dict[str, str] = {
    inspect.cleandoc("""
        var x = process.argv.length > 99 ? '' : 'Array.prototype.join = function () { return "J"; }; String.prototype.nope = 5;';
        [].constructor.constructor(x)();
        console.log([] + [], 'abc'.nope, [][[]]);
    """): 'JJ 5 undefined\n',
}

_A_WRITE_A_FOLD_SPELLS: dict[str, str] = {
    inspect.cleandoc("""
        var done = false;
        function getM() { if (!done) { done = true; evil(); } return Math; }
        function evil() { var g = evil[a[0]]; g().floor = function () { return 42; }; }
        var a = [['cal', 'ler'].join(''), [].nope];
        getM().PI;
        console.log(Math.floor(1.5));
    """): '42\n',
    inspect.cleandoc("""
        function getGlobal() { return globalThis; }
        var g = getGlobal();
        g[String.fromCharCode(68, 97, 116, 101)].now = function () { return 5e12; };
        console.log(Date.now() > 4102444800000);
    """): 'true\n',
}

_A_BUILTIN_FUNCTION_READ: dict[str, tuple[str, str]] = {
    inspect.cleandoc("""
        console.log([].at === [].at, [].at === [].map, ''.trimLeft === ''.trimStart, [].at == ''.at);
    """): (
        'true false true false\n',
        'console.log(true, false, true, false);',
    ),
    inspect.cleandoc("""
        console.log(''.trimLeft.name, [].at.name, String.name, ''.constructor === String, typeof [].at);
    """): (
        'trimStart at String true function\n',
        "console.log('trimStart', 'at', 'String', true, 'function');",
    ),
}

_A_CONSTRUCTOR_CALLED: dict[str, tuple[str, str]] = {
    inspect.cleandoc("""
        console.log(typeof new (''.constructor)(5), true.constructor.name);
    """): (
        'object Boolean\n',
        "console.log(typeof new String(5), 'Boolean');",
    ),
    inspect.cleandoc("""
        console.log([].at.constructor('return 7')());
    """): (
        '7\n',
        'console.log(7);',
    ),
    inspect.cleandoc("""
        console.log([].constructor.constructor('return 7')(), ''.constructor.constructor('return 8')());
    """): (
        '7 8\n',
        'console.log(7, 8);',
    ),
}

_A_CONSTRUCTED_OBJECT_TYPED: dict[str, str] = {
    "console.log(typeof new (''.constructor)(5), true.constructor.name);": (
        "console.log('object', 'Boolean');"
    ),
}

#: A function the language installs converts to a text each engine writes its own way, so these fold
#: only where the host is pinned to Node.
_A_BUILTIN_FUNCTION_CONVERTED: dict[str, tuple[str, str]] = {
    inspect.cleandoc("""
        console.log((Number + [])[11], ([].at + '')[3], (''.trimLeft + '')[13], +[].at);
    """): (
        'm c S NaN\n',
        "console.log('m', 'c', 'S', 0 / 0);",
    ),
}

_A_BUILTIN_FUNCTION_CHANGED: dict[str, str] = {
    "function g(o) { o.__proto__.__proto__.nope = 5; } g([].at); console.log('abc'.nope);": '5\n',
    inspect.cleandoc("""
        function g(o) { o.constructor = function () { return function () { return 'X'; }; }; }
        g([].at);
        console.log([].at.constructor('return 1')());
    """): 'X\n',
    'function g(o) { o.constructor = 5; } g([].at); console.log([].at.constructor === Function);': 'false\n',
    inspect.cleandoc("""
        function g(o) { o.constructor = function () { return function () { return 'X'; }; }; }
        g(Object);
        console.log(Object.constructor('return 1')());
    """): 'X\n',
    inspect.cleandoc("""
        function g(o) { Object.setPrototypeOf(o, null); }
        g([].at);
        console.log([].at.constructor === Function);
    """): 'false\n',
    "var {at: m} = []; Object.defineProperty(m, 'name', {value: 'q'}); console.log([].at.name);": 'q\n',
    inspect.cleandoc("""
        var h = {};
        var k = Math.random() < 2 ? 'a' : 'b';
        h[k] = function (o) { o.toString = function () { return 'XYZ'; }; };
        h[k](Function);
        console.log((Function + '')[0]);
    """): 'X\n',
    inspect.cleandoc("""
        var h = {};
        var k = Math.random() < 2 ? 'a' : 'b';
        h[k] = function (o) { Object.defineProperty(o, 'name', {value: 'Q'}); };
        h[k](Boolean);
        h[k](Object);
        console.log(Boolean.name, Object.name, true.constructor.name);
    """): 'Q Q Q\n',
    inspect.cleandoc("""
        var h = {};
        var k = Math.random() < 2 ? 'a' : 'b';
        h[k] = function (o) { o.toString = function () { return 'XYZ'; }; };
        var f = Function.prototype.call;
        h[k](f);
        console.log(([].at.call + '')[0]);
    """): 'X\n',
    inspect.cleandoc("""
        Object[[] + 'defineProperty'](Function.prototype, 'toString', {value: function () { return 'XYZ'; }});
        console.log(([].at + '')[0]);
    """): 'X\n',
    inspect.cleandoc("""
        var h = {};
        var k = Math.random() < 2 ? 'a' : 'b';
        h[k] = function (o) { o.__proto__.__proto__.zz = 7; };
        h[k]([].at);
        console.log([].zz, 'abc'.zz);
    """): '7 7\n',
    inspect.cleandoc("""
        var h = {};
        var k = Math.random() < 2 ? 'a' : 'b';
        h[k] = function (o) { o.toString = function () { return 'T'; }; };
        h[k](Function.prototype);
        console.log(([].at + '')[0]);
    """): 'T\n',
    "Function.prototype.toString = function () { return 'T'; }; console.log((Number + [])[0], String.name);": 'T String\n',
    "Object.defineProperty(String, 'name', {value: 'q'}); console.log(String.name, ''.constructor.name);": 'q q\n',
    "globalThis[typeof process == 'object' ? 'String' : 'x'] = 5; console.log(typeof ''.constructor);": 'function\n',
    "Reflect.set(globalThis, 'String', 5); console.log(typeof ''.constructor);": 'function\n',
    "Reflect.set(globalThis, 'Function', 5); console.log(typeof [].at.constructor);": 'function\n',
    "String = 5; console.log(typeof ''.constructor);": 'function\n',
    "globalThis.String = 5; console.log(typeof ''.constructor);": 'function\n',
}

_ARRAY_CALLED: dict[str, str] = {
    'Array()'             : '[]',
    'Array(false)'        : '[false]',
    'Array(false)[0]'     : 'false',
    'Array(true)'         : '[true]',
    "Array('3')"          : "['3']",
    'Array(null)'         : '[null]',
    'Array(undefined)'    : '[void 0]',
    'Array(1, 2)'         : '[1, 2]',
    "Array(3, 'a')"       : "[3, 'a']",
    'Array([1])'          : '[[1]]',
    'Array(0)'            : '[]',
    'Array(-0)'           : '[]',
    "Array(3).join('-')"  : "'--'",
}

_ARRAY_OF_HOLES_READ: dict[str, str] = {
    'Array(3).length'     : '3',
    'Array(3)[0]'         : 'void 0',
}

_ARRAY_OF_INVALID_LENGTH = [
    'Array(3.5)',
    'Array(-1)',
    'Array(-0.5)',
    'Array(NaN)',
    'Array(Infinity)',
    'Array(2 ** 32)',
    'Array(2 ** 53)',
]

_ARRAY_CALL_PRINTS: dict[str, str] = {
    'console.log(Array(3));': '[ <3 empty items> ]\n',
    'console.log(Array(2 ** 32 - 1).length);': '4294967295\n',
    'console.log(Array(...[3]), Array(...[1, 2]));': '[ <3 empty items> ] [ 1, 2 ]\n',
    'var o = {}; console.log(Array(o)[0] === o);': 'true\n',
    'try { Array(-1); } catch (e) { console.log(e.name); }': 'RangeError\n',
    'console.log(new Array(false)[0]);': 'false\n',
}

_ARRAY_REPLACED: dict[str, str] = {
    'var Array = function () { return [7]; }; console.log(Array(false)[0]);': '7\n',
    'Array = function () { return [7]; }; console.log(Array(false)[0]);': '7\n',
    'globalThis.Array = function () { return [7]; }; console.log(Array(false)[0]);': '7\n',
    "globalThis['Arr' + 'ay'] = function () { return [7]; }; console.log(Array(false)[0]);": '7\n',
    'function f(Array) { return Array(false)[0]; } console.log(f(function () { return [9]; }));': '9\n',
    inspect.cleandoc("""
        globalThis.Array = function () { return [7]; };
        function g() { return Array(false)[0]; }
        console.log(g());
    """): '7\n',
}

_FOLDED_PROGRAM = "var a = false + [], b = [] + [], c = 1 + [0], d = [][[]] + '', e = 'abc'.nope + ''; console.log(a, b, c, d, e);"


_EVERY_MODE = [
    (strict, environment)
    for strict in (True, False)
    for environment in ('universal', 'node')
]


class TestAnOperatorOrAReadOnlyTheBuiltinsAnswer(TestBase):

    def test_each_expression_folds_to_the_value_the_builtins_give(self):
        for expression, folded_text in _FOLDED.items():
            with self.subTest(expression=expression):
                self.assertEqual(folded_expression(expression), folded_text)

    def test_a_program_of_them_prints_its_values_as_constants(self):
        for strict in (True, False):
            with self.subTest(strict=strict):
                self.assertEqual(
                    folded(_FOLDED_PROGRAM, strict=strict),
                    "console.log('false', '', '10', 'undefined', 'undefined');",
                )

    @requires_node
    def test_node_answers_each_expression_with_the_value_it_folds_to(self):
        expressions = list(_FOLDED)
        self.assertEqual(code_units(expressions), code_units(list(_FOLDED.values())))


@requires_node
class TestAWriteThroughABuiltinNoNameShows(TestBase):

    def test_node_prints_what_the_row_records(self):
        for source, prints in (_A_WRITE_NO_NAME_SHOWS | _A_WRITE_IN_A_STRING_OF_CODE).items():
            with self.subTest(source=source):
                self.assertEqual(behavior(source), (prints, None))

    def test_each_deobfuscation_prints_it_too(self):
        for source, prints in _A_WRITE_NO_NAME_SHOWS.items():
            for strict in (True, False):
                with self.subTest(source=source, strict=strict):
                    self.assertEqual(behavior(folded(source, strict=strict)), (prints, None))

    def test_the_suspecting_deobfuscation_prints_what_a_string_of_code_changed(self):
        for source, prints in _A_WRITE_IN_A_STRING_OF_CODE.items():
            with self.subTest(source=source):
                self.assertEqual(behavior(folded(source)), (prints, None))


@requires_node
class TestAWriteAFoldSpells(TestBase):

    def test_node_prints_what_the_row_records(self):
        for source, prints in _A_WRITE_A_FOLD_SPELLS.items():
            with self.subTest(source=source):
                self.assertEqual(behavior(source), (prints, None))

    def test_each_deobfuscation_prints_it_too(self):
        for source, prints in _A_WRITE_A_FOLD_SPELLS.items():
            for strict in (True, False):
                with self.subTest(source=source, strict=strict):
                    self.assertEqual(behavior(folded(source, strict=strict)), (prints, None))


class TestAFunctionTheLanguageInstalls(TestBase):

    def test_a_read_of_one_folds_in_every_host(self):
        for source, (_, folded_text) in _A_BUILTIN_FUNCTION_READ.items():
            for strict, environment in _EVERY_MODE:
                with self.subTest(source=source, strict=strict, environment=environment):
                    self.assertEqual(folded(source, strict=strict, environment=environment), folded_text)

    def test_a_constructor_called_off_a_value_folds_under_the_default_model_in_every_host(self):
        typed = _A_CONSTRUCTED_OBJECT_TYPED
        for source, (_, folded_text) in _A_CONSTRUCTOR_CALLED.items():
            for environment in ('universal', 'node'):
                with self.subTest(source=source, environment=environment):
                    self.assertIn(
                        folded(source, strict=False, environment=environment),
                        (folded_text, typed.get(source, folded_text)),
                    )

    @opportunity
    def test_the_type_of_an_object_constructed_off_a_value_folds_under_the_default_model(self):
        for source, typed in _A_CONSTRUCTED_OBJECT_TYPED.items():
            for environment in ('universal', 'node'):
                with self.subTest(source=source, environment=environment):
                    self.assertEqual(folded(source, strict=False, environment=environment), typed)

    def test_a_conversion_of_one_folds_where_the_host_is_node(self):
        for source, (_, folded_text) in _A_BUILTIN_FUNCTION_CONVERTED.items():
            with self.subTest(source=source):
                self.assertEqual(folded(source, strict=False, environment='node'), folded_text)

    def test_a_conversion_of_one_is_kept_where_the_host_is_not_settled(self):
        for source in _A_BUILTIN_FUNCTION_CONVERTED:
            deobfuscated = folded(source, strict=False)
            for function in ('Number', '[].at', "''.trimLeft"):
                with self.subTest(source=source, function=function):
                    self.assertIn(function, deobfuscated)

    @requires_node
    def test_node_prints_the_same_for_each_object_type_folded_too(self):
        for source, typed in _A_CONSTRUCTED_OBJECT_TYPED.items():
            with self.subTest(source=source):
                self.assertEqual(behavior(typed), behavior(source))

    @requires_node
    def test_node_prints_what_each_row_records(self):
        rows = _A_BUILTIN_FUNCTION_READ | _A_CONSTRUCTOR_CALLED | _A_BUILTIN_FUNCTION_CONVERTED
        printed = {source: prints for source, (prints, _) in rows.items()}
        for source, prints in (printed | _A_BUILTIN_FUNCTION_CHANGED).items():
            with self.subTest(source=source):
                self.assertEqual(behavior(source), (prints, None))

    @requires_node
    def test_each_deobfuscation_of_a_program_reading_one_prints_what_it_printed(self):
        rows = _A_BUILTIN_FUNCTION_READ | _A_CONSTRUCTOR_CALLED | _A_BUILTIN_FUNCTION_CONVERTED
        for source, (prints, _) in rows.items():
            for strict, environment in _EVERY_MODE:
                with self.subTest(source=source, strict=strict, environment=environment):
                    self.assertEqual(behavior(folded(source, strict=strict, environment=environment)), (prints, None))

    @requires_node
    def test_each_deobfuscation_of_a_program_changing_one_prints_what_it_printed(self):
        for source, prints in _A_BUILTIN_FUNCTION_CHANGED.items():
            for strict, environment in _EVERY_MODE:
                with self.subTest(source=source, strict=strict, environment=environment):
                    self.assertEqual(behavior(folded(source, strict=strict, environment=environment)), (prints, None))


class TestTheArrayConstructorCalledAsAFunction(TestBase):

    def test_each_call_folds_to_the_array_it_builds(self):
        for expression, folded_text in _ARRAY_CALLED.items():
            for strict in (True, False):
                with self.subTest(expression=expression, strict=strict):
                    printed = folded(F'console.log({expression});', strict=strict)
                    self.assertEqual(printed, F'console.log({folded_text});')

    @requires_node
    def test_node_answers_each_call_with_the_array_it_folds_to(self):
        rows = _ARRAY_CALLED | _ARRAY_OF_HOLES_READ
        self.assertEqual(code_units(list(rows)), code_units(list(rows.values())))

    @opportunity
    def test_a_read_off_an_array_of_holes_folds_to_the_value_it_reads(self):
        for expression, folded_text in _ARRAY_OF_HOLES_READ.items():
            with self.subTest(expression=expression):
                self.assertEqual(folded_expression(expression), folded_text)

    @requires_node
    def test_node_throws_a_range_error_for_each_invalid_length(self):
        for expression in _ARRAY_OF_INVALID_LENGTH:
            with self.subTest(expression=expression):
                self.assertEqual(behavior(F'console.log({expression});'), ('', 'RangeError'))

    @requires_node
    def test_each_deobfuscation_of_a_call_with_an_invalid_length_still_throws_it(self):
        for expression in _ARRAY_OF_INVALID_LENGTH:
            for strict in (True, False):
                with self.subTest(expression=expression, strict=strict):
                    deobfuscated = folded(F'console.log({expression});', strict=strict)
                    self.assertEqual(behavior(deobfuscated), ('', 'RangeError'))

    @requires_node
    def test_node_prints_what_each_row_records(self):
        for source, prints in (_ARRAY_CALL_PRINTS | _ARRAY_REPLACED).items():
            with self.subTest(source=source):
                self.assertEqual(behavior(source), (prints, None))

    @requires_node
    def test_each_deobfuscation_prints_it_too(self):
        for source, prints in (_ARRAY_CALL_PRINTS | _ARRAY_REPLACED).items():
            for strict in (True, False):
                with self.subTest(source=source, strict=strict):
                    self.assertEqual(behavior(folded(source, strict=strict)), (prints, None))


class TestTheGuardOfTheFolds(TestBase):

    @staticmethod
    def _followed(source: str) -> bool:
        model = build_semantic_model(JsParser(source).parse())
        return build_effects(model).builtin_writes_followed()

    def test_a_read_under_an_unknown_key_stored_into_a_name_hands_nothing_off(self):
        self.assertTrue(self._followed('var a = [1, 2, 3], i = q, k; k = a[i];'))

    def test_the_name_holding_it_is_handed_off_where_it_is_read(self):
        self.assertFalse(self._followed('var a = [1, 2, 3], i = q, k; k = a[i]; f(k);'))

    def test_a_read_under_a_key_that_is_a_number_hands_nothing_off(self):
        for source in (
            'var c = [1, 2]; for (var k = 0; k < 2; k++) { f(c[k]); }',
            'var c = [1, 2]; for (var k = 0; k < 2; k -= -1) { f(c[k]); }',
            'var c = [1, 2]; for (var k = 0; k < 2; k += 1) { f(c[k]); }',
            'var c = [1, 2], m = q % 2, n = -q; f(c[m], c[n], c[m * n]);',
        ):
            with self.subTest(source=source):
                self.assertTrue(self._followed(source))

    def test_a_read_under_an_element_of_a_list_of_texts_that_is_only_read_hands_nothing_off(self):
        self.assertTrue(self._followed('var l = [\'log\', \'warn\']; for (var i = 0; i < l.length; i++) { f(console[l[i]]); }'))

    def test_a_read_under_a_key_that_may_name_a_prototype_is_handed_off(self):
        for source in (
            'var l = [\'__proto__\']; for (var i = 0; i < l.length; i++) { f([][l[i]]); }',
            'var l = [\'log\']; l[0] = q; for (var i = 0; i < l.length; i++) { f([][l[i]]); }',
            'var l = [\'log\']; l.push(q); for (var i = 0; i < l.length; i++) { f([][l[i]]); }',
            'var l = [\'log\']; h(l); for (var i = 0; i < l.length; i++) { f([][l[i]]); }',
            'var l = [\'log\']; f([][l[q]]);',
            'for (var k in o) { f([][k]); }',
            'var k = \'proto\'; k = \'__\' + k + \'__\'; f([][k]);',
            'var k = q ? \'__proto__\' : 0; f([][k]);',
            'var k = \'x\'; (0, eval)(s); f([][k]);',
            'function g() { var k = \'x\'; eval(s); f([][k]); }',
            'var k = \'x\'; globalThis[q] = \'__proto__\'; f([][k]);',
            'var k = \'x\'; this[q] = \'__proto__\'; f([][k]);',
            (
                'Object.defineProperty(Array.prototype, \'foo\', { get: function () { this[0] = \'__proto__\'; } });'
                ' var l = [\'log\']; l.foo; var i = 0; f([][l[i]]);'
            ),
        ):
            with self.subTest(source=source):
                self.assertFalse(self._followed(source))

    @wontfix('a program storing a key text at an index of Array.prototype that a read of a list past its end reaches')
    def test_a_read_past_the_end_of_a_list_under_an_index_a_prototype_holds_is_handed_off(self):
        self.assertFalse(self._followed('Array.prototype[1] = \'__proto__\'; var l = [\'log\']; var i = 1; f([][l[i]]);'))

    def test_a_read_under_a_parameter_every_call_passes_a_number_hands_nothing_off(self):
        for source in (
            'function a(k) { return [1, 2][k]; } f(a(0), a(1));',
            'function a(k) { k = k - 1; return [1, 2][k]; } f(a(1), a(2));',
            'function a(k) { return [1, 2][k]; } var w = a; f(w(0), w(1));',
            'function a(k) { return [1, 2][k]; } (function () { var w = a; f(w(0)); })(); f(a(1));',
            'function a(k) { return [1, 2][k]; } var w = a, v = w; f(v(0), w(1));',
        ):
            with self.subTest(source=source):
                self.assertTrue(self._followed(source))

    def test_a_read_under_a_parameter_a_call_may_pass_a_key_naming_a_prototype_is_handed_off(self):
        for source in (
            'function a(k) { return [1, 2][k]; } f(a(0), a(\'__proto__\'));',
            'function a(k) { return [1, 2][k]; } var w = a; f(w(0), w(\'__proto__\'));',
            'function a(k) { return [1, 2][k]; } var w = a; w = g; f(w(\'__proto__\'), a(0));',
            'function a(k) { return [1, 2][k]; } var w = a; f(w(0)); h(w);',
            'function a(k) { return [1, 2][k]; } f(a(0)); a(q);',
            'function a(k) { return [1, 2][k]; } f(a(0)); a(...q);',
            'function a(k) { return [1, 2][k]; } f(a(0)); [1].map(a);',
            'function a(k = \'__proto__\') { return [1, 2][k]; } f(a(0), a());',
            'function a(k) { arguments[0] = \'__proto__\'; return [1, 2][k]; } f(a(0));',
            'function a(k) { k += \'oto__\'; return [1, 2][k]; } f(a(\'__pr\'));',
            'function a(k, k) { return [1, 2][k]; } f(a(0, \'__proto__\'));',
        ):
            with self.subTest(source=source):
                self.assertFalse(self._followed(source))

    def test_a_read_under_an_element_of_a_list_a_call_passes_that_the_arguments_reach_is_handed_off(self):
        for source in (
            'function a(k) { \'use strict\'; arguments[0][0] = \'__proto__\'; return [1][k[0]]; } f(a([\'x\']));',
            'function b(l) { l[0] = \'__proto__\'; } function a(k) { \'use strict\'; b(arguments[0]); return [1][k[0]]; } f(a([\'x\']));',
            'function a(k, j = 0) { arguments[0][0] = \'__proto__\'; return [1][k[0]]; } f(a([\'x\']));',
        ):
            with self.subTest(source=source):
                self.assertFalse(self._followed(source))

    def test_a_read_under_a_parameter_its_first_statement_overwrites_with_a_number_hands_nothing_off(self):
        for source in (
            'function a(k) { k = k - 1; return [1, 2][k]; } f(a); a(q);',
            'function a(k) { k = +k; return [1, 2][k]; } f(a);',
            'function a(k) { \'use strict\'; k = k - 0xa0; return [1, 2][k]; } f(a);',
            'function a(k) { k = k - 1; return [1, 2][k]; } a(q);',
            'function a(k, j) { k = k - j; return [1, 2][k]; } f(a);',
            'function a(k, x) { k = k - 0xa0; var l = [\'x\', \'y\'], v = l[k]; a.c = a.c || {}; a.c[k] = v; return v; } f(a);',
            (
                'function a(k) { k = k - 0xa0; var l = [\'x\', \'y\'], s = l[0], m = k + s, v = a.c[m];'
                ' if (!v) { v = l[k]; a.c[m] = v; } return v; } a.c = {}; f(a);'
            ),
        ):
            with self.subTest(source=source):
                self.assertTrue(self._followed(source))

    def test_a_read_under_a_parameter_whose_value_on_entry_may_reach_it_is_handed_off(self):
        for source in (
            'function a(k) { k = k || 0; return [1, 2][k]; } f(a);',
            'function a(k) { k = k + \'\'; return [1, 2][k]; } f(a);',
            'function a(k) { k = inner() - 1; return 0; function inner() { f([][k]); return 0; } } f(a);',
            'function a(k) { if (q) { k = k - 1; } return [1, 2][k]; } f(a);',
            'function a(k) { f([][k]); k = k - 1; } f(a);',
            'function a(k) { k = k - 1; arguments[0] = \'__proto__\'; return [1, 2][k]; } f(a);',
            'function a(k) { k = k - 1; eval(s); return [1, 2][k]; } f(a);',
            'function a(k) { k = inner - 1; return [1, 2][k]; function inner() { f([][k]); return 0; } } f(a);',
            'function a(k) { k = k - 1; g(); return [1, 2][k]; } function g() { a.arguments[0] = \'__proto__\'; } f(a);',
            'function a(k) { k = k - 1; g(); return [1, 2][k]; } function g() { f(a[\'argu\' + \'ments\']); } f(a);',
        ):
            with self.subTest(source=source):
                self.assertFalse(self._followed(source))

    def test_a_read_under_a_number_followed_by_any_text_hands_nothing_off(self):
        for source in (
            'var c = {}, n = q - 1, s = g(); f(c[n + s]);',
            'var c = {}, n = q - 1; f(c[n + g()]);',
            'var c = {}, n = q - 1, s = g(); f(c[n + s + g()]);',
            'var c = {}, s = g(); f(c[void 0 + s]);',
            'var c = {}, n, s = g(); f(c[n + s]);',
            'var l = [\'log\', \'warn\']; f(console[l[\'1x\']]);',
        ):
            with self.subTest(source=source):
                self.assertTrue(self._followed(source))

    def test_a_read_under_a_text_that_may_not_begin_with_a_number_is_handed_off(self):
        for source in (
            'var c = {}, s = g(); f(c[s + 1]);',
            'var c = {}, n = q ? 1 : g(), s = g(); f(c[n + s]);',
            'var c = {}, s = g(); f(c[null + s]);',
        ):
            with self.subTest(source=source):
                self.assertFalse(self._followed(source))

    def test_a_read_under_an_element_of_a_list_every_call_passes_hands_nothing_off(self):
        self.assertTrue(self._followed('function a(k) { return [1][k[0]]; } f(a([\'x\']), a([0]));'))

    def test_a_logical_assignment_hands_off_the_value_the_name_held(self):
        self.assertFalse(self._followed('var k = [].at; f(k ||= 1);'))

    def test_object_function_and_boolean_read_as_properties_and_written_through_or_handed_off(self):
        for source in (
            'globalThis.Object.prototype.nope = 5;',
            "window['Function'].prototype.nope = 5;",
            'f(global.Boolean);',
        ):
            with self.subTest(source=source):
                self.assertFalse(self._followed(source))
