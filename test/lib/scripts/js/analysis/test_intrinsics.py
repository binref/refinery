from __future__ import annotations

import inspect

from test import TestBase, lines_executed, opportunity
from test.lib.scripts import a_program
from test.lib.scripts.js.differential import (
    Program,
    Reading,
    each_program_still_prints,
    each_program_still_prints_what_it_pins,
    node_prints_what_each_program_pins,
    prints,
)
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.run import deobfuscate_source

from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.intrinsics import build_intrinsic_writes, written_parts
from refinery.lib.scripts.js.analysis.reads import ReadKind, ReadNotes
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.model import (
    JsAssignmentExpression,
    JsExpressionStatement,
    JsFunctionDeclaration,
    JsIdentifier,
    JsMemberExpression,
)
from refinery.lib.scripts.js.options import ExecutionModel
from refinery.lib.scripts.js.parser import JsParser


class TestValuesAWriteThroughIsRecordedOnlyOnceABindingHoldsThem(TestBase):

    @staticmethod
    def _stored(value: str) -> bool:
        script = JsParser(F'var alias = Object; var self = this; var local = 1; s.v = {value};').parse()
        statement = script.body[-1]
        assert isinstance(statement, JsExpressionStatement)
        store = statement.expression
        assert isinstance(store, JsAssignmentExpression) and store.right is not None
        return ModelCache(script).intrinsic_writes.follows_only_through_bindings(store.right)

    def test_an_intrinsic_the_scan_watches_or_the_global_object(self):
        for value in (
            'Object',
            'Object.prototype',
            'Object.keys',
            'alias',
            'alias.prototype',
            'Math',
            'globalThis',
            'this',
            'self',
            'local || Object',
            '(0, Object)',
            'local ? 1 : Object',
            '(local = Object)',
        ):
            with self.subTest(value=value):
                self.assertTrue(self._stored(value))

    def test_a_value_that_is_neither(self):
        for value in (
            '1',
            '"Object"',
            'local',
            'local.prototype',
            'String.fromCharCode(1)',
            'typeof Object',
            'Object ? 1 : local',
            '(Object, local)',
        ):
            with self.subTest(value=value):
                self.assertFalse(self._stored(value))

    def test_a_property_of_the_global_object(self):
        for value in (
            'window.document',
            'globalThis.location.href',
            'this.x',
            'self.navigator',
        ):
            with self.subTest(value=value):
                self.assertFalse(self._stored(value))

    def test_a_value_the_model_was_not_built_over(self):
        cache = ModelCache(JsParser('var local = 1; s.v = local;').parse())
        self.assertTrue(cache.intrinsic_writes.follows_only_through_bindings(JsIdentifier(name='local')))


def _denotes(source: str) -> bool:
    cache = ModelCache(JsParser(source).parse())
    binding = cache.model.root_scope.bindings['P']
    return cache.intrinsic_writes.denotes_a_watched_root(binding)


def _written(source: str) -> frozenset[str]:
    return ModelCache(JsParser(source).parse()).intrinsic_writes.names


class TestBindingsWhoseValuesDenoteARootTheScanWatches(TestBase):

    def test_a_binding_holding_an_intrinsic_directly_or_through_another_name(self):
        for source in (
            'var P = Object.prototype;',
            'var P; P = Object;',
            'var Q = Math; var P = Q;',
            'var P = local || Array;',
        ):
            with self.subTest(source=source):
                self.assertTrue(_denotes(source))

    def test_a_binding_holding_something_else(self):
        for source in (
            'var P = 1;',
            'var P = {};',
            'var P = String.fromCharCode(1);',
            'var P = window;',
        ):
            with self.subTest(source=source):
                self.assertFalse(_denotes(source))


class TestAVarWhoseDeclaratorStoresIntoAnotherBindingDenotesNoWatchedRoot(TestBase):

    def test_a_var_whose_only_declarator_stores_into_a_catch_parameter(self):
        self.assertFalse(_denotes('try { throw 0; } catch (P) { var P = Object; }'))

    def test_a_var_whose_only_declarator_stores_into_the_object_of_a_with(self):
        self.assertFalse(_denotes('with ({}) { var P = Object; }'))

    def test_a_var_the_program_stores_itself(self):
        self.assertTrue(_denotes('var P = Object;'))

    def test_a_write_through_the_parameter_the_declarator_stores_into_writes_the_root(self):
        written = _written('try { throw 0; } catch (P) { var P = Object; P.keys = f; }')
        self.assertEqual(frozenset({'Object', 'P'}), written)


class TestAWriteThroughAFormThatForwardsItsValueWritesTheRoot(TestBase):

    def test_a_key_written_through_a_comma_a_logical_or_a_conditional_writes_each_root(self):
        for source, roots in (
            ('(0, Math).floor = f;', {'Math'}),
            ('(Math || null).floor = f;', {'Math'}),
            ('(c ? Math : JSON).floor = f;', {'Math', 'JSON'}),
            ('(0, Date).now = f;', {'Date'}),
            ('(Date || null).now = f;', {'Date'}),
            ('(c ? Date : Math).now = f;', {'Date', 'Math'}),
        ):
            with self.subTest(source=source):
                self.assertEqual(_written(source) & roots, roots)

    def test_a_root_handed_to_a_function_writing_through_such_a_form_is_written(self):
        for source in (
            'function patch(m) { (0, m).floor = f; } patch(Math);',
            'function patch(m) { (m || 0).floor = f; } patch(Math);',
        ):
            with self.subTest(source=source):
                self.assertIn('Math', _written(source))


class TestAFunctionStoringThroughItsParameterInAPatternWritesTheRoot(TestBase):

    def test_a_root_handed_to_a_function_storing_through_a_pattern_or_a_loop_head_is_written(self):
        for source in (
            'function patch(m) { [m.floor] = [f]; } patch(Math);',
            'function patch(m) { ({ k: m.floor } = { k: f }); } patch(Math);',
            'function patch(m) { for (m.floor of [f]); } patch(Math);',
            'function patch(m) { for (m.floor in o); } patch(Math);',
        ):
            with self.subTest(source=source):
                self.assertIn('Math', ModelCache(JsParser(source).parse()).intrinsic_writes.names)


class TestAPatternWritesNoMemberAFunctionGivenAsItsDefaultReads(TestBase):

    def test_a_root_a_default_function_only_reads_is_not_written(self):
        for source in (
            '[a = function () { return Math.floor; }] = [];',
            '({k: a = () => Math.floor} = {});',
            'for ([a = function () { return Math.floor; }] of [[]]);',
        ):
            with self.subTest(source=source):
                self.assertNotIn('Math', ModelCache(JsParser(source).parse()).intrinsic_writes.names)

    def test_a_root_a_default_function_writes_is_written(self):
        source = '[a = function () { Math.floor = f; }] = [];'
        self.assertIn('Math', ModelCache(JsParser(source).parse()).intrinsic_writes.names)


A_METHOD_REPLACED_THROUGH_A_FORM_THAT_FORWARDS_ITS_VALUE = {
    inspect.cleandoc("""
        (0, Math).floor = function () { return 42; };
        console.log(Math.floor(1.5));
    """): '42\n',
    inspect.cleandoc("""
        (Math || null).floor = function () { return 42; };
        console.log(Math.floor(1.5));
    """): '42\n',
    inspect.cleandoc("""
        (process.argv.length ? Math : JSON).floor = function () { return 42; };
        console.log(Math.floor(1.5));
    """): '42\n',
}


@requires_node
class TestNodePrintsTheSameAboutAMethodReplacedThroughAFormThatForwardsItsValue(TestBase):

    def test_each_program_still_prints_what_the_replaced_method_returns(self):
        each_program_still_prints(self, A_METHOD_REPLACED_THROUGH_A_FORM_THAT_FORWARDS_ITS_VALUE)


class TestTheTestOfABranchOrALoopHandsItsValueToNothing(TestBase):
    """
    A test converts its value to a boolean, which calls no method of an object, so the value it
    reads reaches no code that could write a property on it.
    """

    def test_an_intrinsic_read_as_a_test_is_not_written(self):
        for source in (
            'if (String.prototype) { f(); }',
            'var t = String.prototype ? 1 : 2;',
            'while (String.prototype && i) { i--; }',
            'for (; String.prototype; ) { break; }',
            'do {} while (String.prototype);',
            'if ((0, String.prototype)) {}',
            'var S = String; if (S[k]) {}',
        ):
            with self.subTest(source=source):
                self.assertNotIn('String', _written(source))

    def test_an_intrinsic_a_test_reads_and_a_call_is_handed_is_written(self):
        for source in (
            'var v = String.prototype; if (v) { g(v); }',
            'if (g(String.prototype)) {}',
        ):
            with self.subTest(source=source):
                self.assertIn('String', _written(source))


AN_INTRINSIC_READ_AS_A_TEST: dict[str, Program] = {
    'an if test of String.prototype': Program(
        a_program("""
            function f() { if (String.prototype) { return 'ab'.toUpperCase(); } return 'none'; }
            console.log(f());
            """),
        prints('AB'),
        Reading.COMMONJS,
    ),
    'a handed prototype still counts': Program(
        a_program("""
            function patch(p) { p.toUpperCase = function () { return 'P'; }; return true; }
            if (patch(String.prototype)) { console.log('a'.toUpperCase()); }
            """),
        prints('P'),
        Reading.COMMONJS,
    ),
    'conditional test': Program(
        a_program("""
            function f() { var t = String.prototype ? 'y' : 'n'; return t + 'q'.toUpperCase(); }
            console.log(f());
            """),
        prints('yQ'),
        Reading.COMMONJS,
    ),
    'conditional branch forwards the prototype': Program(
        a_program("""
            var p = (1 ? String.prototype : 0);
            p.toUpperCase = function () { return 'P'; };
            console.log('a'.toUpperCase());
            """),
        prints('P'),
        Reading.COMMONJS,
    ),
    'assignment in a test': Program(
        a_program("""
            var q;
            if (q = String.prototype) { q.toUpperCase = function () { return 'P'; }; }
            console.log('a'.toUpperCase());
            """),
        prints('P'),
        Reading.COMMONJS,
    ),
    'comma in a test hands nothing': Program(
        a_program("""
            function f() { if ((String.prototype, true)) { return 'c'.toUpperCase(); } }
            console.log(f());
            """),
        prints('C'),
        Reading.COMMONJS,
    ),
    'logical in a while test': Program(
        a_program("""
            function f() { var i = 0, r = ''; while (String.prototype && i < 2) { r += 'w'.toUpperCase(); i++; } return r; }
            console.log(f());
            """),
        prints('WW'),
        Reading.COMMONJS,
    ),
    'a computed key in a test': Program(
        a_program("""
            var S = String;
            function f(k) { if (S[k]) { return 'ab'.split('').join('-'); } return 'no'; }
            console.log(f('prototype'), f('fromCodePoint'));
            """),
        prints('a-b a-b'),
        Reading.COMMONJS,
    ),
    'a test then a call hands it on': Program(
        a_program("""
            function patch(p) { p.toUpperCase = function () { return 'P'; }; }
            var v = String.prototype;
            if (v) { patch(v); }
            console.log('a'.toUpperCase());
            """),
        prints('P'),
        Reading.COMMONJS,
    ),
    'test then member write through same key': Program(
        a_program("""
            var S = String;
            function f(k) {
              if (S[k]) { S[k].toUpperCase = function () { return 'P'; }; }
              return 'ab'.toUpperCase();
            }
            console.log(f('prototype'));
            """),
        prints('P'),
        Reading.COMMONJS,
    ),
    'test then assign through same key': Program(
        a_program("""
            var S = String;
            function f(k) {
              if (S[k]) { Object.assign(S[k], { toUpperCase: function () { return 'Q'; } }); }
              return 'ab'.toUpperCase();
            }
            console.log(f('prototype'));
            """),
        prints('Q'),
        Reading.COMMONJS,
    ),
    'while test and assignment': Program(
        a_program("""
            var q;
            function f() {
              var n = 0;
              while (String.prototype && (q = String.prototype) && n < 1) {
                q.toUpperCase = function () { return 'W'; };
                n++;
              }
              return 'a'.toUpperCase();
            }
            console.log(f());
            """),
        prints('W'),
        Reading.COMMONJS,
    ),
    'for test alias': Program(
        a_program("""
            function f() {
              for (var p = String.prototype; p; p = null) { p.toUpperCase = function () { return 'F'; }; }
              return 'a'.toUpperCase();
            }
            console.log(f());
            """),
        prints('F'),
        Reading.COMMONJS,
    ),
    'conditional test and branch same value': Program(
        a_program("""
            function f(k) {
              var S = String;
              var p = S[k] ? S[k] : {};
              p.toUpperCase = function () { return 'C'; };
              return 'a'.toUpperCase();
            }
            console.log(f('prototype'));
            """),
        prints('C'),
        Reading.COMMONJS,
    ),
    'test value stored by logical assignment': Program(
        a_program("""
            var keep = null;
            function f(k) {
              var S = String;
              if (keep ??= S[k]) { keep.toUpperCase = function () { return 'L'; }; }
              return 'a'.toUpperCase();
            }
            console.log(f('prototype'));
            """),
        prints('L'),
        Reading.COMMONJS,
    ),
}

FOLDED_PAST_A_TEST: dict[str, str] = {
    'an if test of String.prototype': inspect.cleandoc(
        """
            function f() {
              if (String.prototype) {
                return 'AB';
              }
              return 'none';
            }
            console.log(f());
        """
    ),
    'conditional test': inspect.cleandoc(
        """
            function f() {
              var t = String.prototype ? 'y' : 'n';
              return t + 'Q';
            }
            console.log(f());
        """
    ),
    'comma in a test hands nothing': inspect.cleandoc(
        """
            function f() {
              if ((String.prototype, true)) {
                return 'C';
              }
            }
            console.log(f());
        """
    ),
    'logical in a while test': inspect.cleandoc(
        """
            function f() {
              var i = 0, r = '';
              while (String.prototype && i < 2) {
                r += 'W';
                i++;
              }
              return r;
            }
            console.log(f());
        """
    ),
    'a computed key in a test': inspect.cleandoc(
        """
            var S = String;
            function f(k) {
              if (S[k]) {
                return 'a-b';
              }
              return 'no';
            }
            console.log(f('prototype'), f('fromCodePoint'));
        """
    ),
}

CLEANED_PAST_A_TEST: dict[str, str] = {
    'an if test of String.prototype': "console.log('AB');",
    'conditional test': "console.log('yQ');",
    'comma in a test hands nothing': "console.log('C');",
    'logical in a while test': "console.log('WW');",
    'a computed key in a test': "console.log('a-b', 'a-b');",
}


@requires_node
class TestNodePrintsTheSameAboutAnIntrinsicReadAsATest(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, AN_INTRINSIC_READ_AS_A_TEST)

    def test_each_program_still_prints_it_after_the_deobfuscation(self):
        each_program_still_prints_what_it_pins(self, AN_INTRINSIC_READ_AS_A_TEST)


class TestAMethodOfAStringFoldsPastATestOfItsPrototype(TestBase):

    @staticmethod
    def _deobfuscated(label: str) -> str:
        text = AN_INTRINSIC_READ_AS_A_TEST[label].text
        return deobfuscate_source(text, execution=ExecutionModel.commonjs)

    def test_each_method_folds_and_the_program_reads_as_pinned_or_clean(self):
        for label, folded in FOLDED_PAST_A_TEST.items():
            with self.subTest(label=label):
                self.assertIn(self._deobfuscated(label), (folded, CLEANED_PAST_A_TEST[label]))

    @opportunity
    def test_each_program_reads_as_the_clean_program(self):
        self.assertEqual(
            {label: self._deobfuscated(label) for label in CLEANED_PAST_A_TEST},
            CLEANED_PAST_A_TEST,
        )


class TestABuiltInReadAsAPropertyIsJudgedWhereTheAccessStands(TestBase):

    def test_a_built_in_read_off_the_global_object_and_called_or_read_from_is_not_written(self):
        for source in (
            'globalThis.String(1);',
            'globalThis.String.fromCharCode(65);',
            "globalThis['String'](1);",
            'var g = globalThis; g.Array.isArray(x);',
            'new globalThis.Array(3);',
        ):
            with self.subTest(source=source):
                self.assertFalse(_written(source) & {'String', 'Array'})

    def test_a_built_in_read_as_a_property_and_handed_on_is_written(self):
        for source in (
            "var s = {}; s.x = globalThis['String']; s.x.fromCharCode = f;",
            'var s = {}; s.x = globalThis.String; s.x.fromCharCode = f;',
            'f(globalThis.String);',
            'var s = {}; s.x = o.String; s.x.fromCharCode = f;',
            'globalThis.String.prototype.x = 1;',
        ):
            with self.subTest(source=source):
                self.assertIn('String', _written(source))

    @opportunity
    def test_a_built_in_read_as_a_property_and_stored_where_nothing_writes_it_is_not_written(self):
        for source in (
            "var s = {}; s.x = globalThis['String'];",
            'var s = {}; s.x = globalThis.String;',
            'var s = {}; s.x = o.String;',
        ):
            with self.subTest(source=source):
                self.assertNotIn('String', _written(source))


class TestABuiltInReplacedThroughAKeyedMemberOfTheGlobalObjectIsWritten(TestBase):

    def test_a_write_through_a_keyed_member_of_the_global_object_writes_the_built_in(self):
        written = {
            source: name in ModelCache(JsParser(source).parse()).intrinsic_writes.names
            for source, name in (
                ("globalThis['Date'].now = function () { return 5e12; };", 'Date'),
                ("globalThis['Math'].floor = function () { return 42; };", 'Math'),
            )
        }
        self.assertEqual(written, {source: True for source in written})


class TestABuiltInReturnedIsJudgedWhereEachCallStands(TestBase):

    def test_a_built_in_returned_to_calls_that_read_from_it_is_not_written(self):
        for source in (
            "function g(k) { switch (k) { case 'a': return String; } } g('a').fromCharCode(65);",
            'function g() { return String; } g()(1);',
            'var g = () => String; g().fromCharCode(65);',
            'function g() { return globalThis.String; } new (g())(1);',
            'function g() { return String; } if (g()) { f(); }',
            'function g() { return String; } function h() { return g(); } h().fromCharCode(65);',
        ):
            with self.subTest(source=source):
                self.assertNotIn('String', _written(source))

    def test_a_built_in_returned_to_a_call_handing_it_on_or_writing_through_it_is_written(self):
        for source in (
            'function g() { return String; } var s = g(); s.fromCharCode = f;',
            'function g() { return String; } g().prototype.x = 1;',
            'function g() { return String; } g().fromCharCode = f;',
            'function g() { return String; } (0, g()).fromCharCode = f;',
            'function g() { return String; } delete g().fromCharCode;',
            "function g() { return String; } g().__defineGetter__('x', f);",
            'function g() { return String; } h(g());',
            'function g() { return String; } function h() { return g(); } h().prototype.x = 1;',
            'var g = () => String; g().prototype.x = 1;',
        ):
            with self.subTest(source=source):
                self.assertIn('String', _written(source))

    def test_a_built_in_returned_where_a_call_may_come_another_way_is_written(self):
        for source in (
            'function g() { return String; } h(g);',
            'var o = { g() { return String; } }; o.g().fromCharCode(65); h(o);',
            'async function g() { return String; } g().then(function (S) { S.fromCharCode = f; });',
            'function* g() { return String; } g().next().value.fromCharCode = f;',
        ):
            with self.subTest(source=source):
                self.assertIn('String', _written(source))

    @opportunity
    def test_a_built_in_returned_where_nothing_writes_through_it_is_not_written(self):
        for source in (
            'function g() { return String; } var s = g();',
            'var o = { g() { return String; } }; o.g().fromCharCode(65);',
            'async function g() { return String; } g();',
            'function* g() { return String; } g().next();',
        ):
            with self.subTest(source=source):
                self.assertNotIn('String', _written(source))


A_BUILT_IN_REACHED_THROUGH_A_PROPERTY_OR_A_RETURN: dict[str, Program] = {
    'read off the global object and stored': Program(
        a_program("""
            var s = {};
            s.x = globalThis['String'];
            s.x.fromCharCode = function () { return 'B'; };
            console.log(String.fromCharCode(65));
            """),
        prints('B'),
        Reading.COMMONJS,
    ),
    'returned and written through by the caller': Program(
        a_program("""
            function g(k) { switch (k) { case 'a': return String; } return undefined; }
            g('a').fromCharCode = function () { return 'B'; };
            console.log(String.fromCharCode(65));
            """),
        prints('B'),
        Reading.COMMONJS,
    ),
    'returned through a second function and written through': Program(
        a_program("""
            function g() { return String; }
            function h() { return g(); }
            h().fromCharCode = function () { return 'B'; };
            console.log(String.fromCharCode(65));
            """),
        prints('B'),
        Reading.COMMONJS,
    ),
    'returned and read from by the caller': Program(
        a_program("""
            function g(k) { switch (k) { case 'a': return String; } return undefined; }
            console.log(g('a').fromCharCode(65), String.fromCharCode(66));
            """),
        prints('A B'),
        Reading.COMMONJS,
    ),
    'read off the global object and called': Program(
        a_program("""
            console.log(globalThis.String(1) + globalThis.String.fromCharCode(65));
            """),
        prints('1A'),
        Reading.COMMONJS,
    ),
}


@requires_node
class TestNodePrintsTheSameAboutABuiltInReachedThroughAPropertyOrAReturn(TestBase):

    def test_node_prints_what_each_row_pins(self):
        node_prints_what_each_program_pins(self, A_BUILT_IN_REACHED_THROUGH_A_PROPERTY_OR_A_RETURN)

    def test_each_program_still_prints_it_after_the_deobfuscation(self):
        each_program_still_prints_what_it_pins(self, A_BUILT_IN_REACHED_THROUGH_A_PROPERTY_OR_A_RETURN)


class TestABuiltInReturnedToACallThatReadsFromItStillFolds(TestBase):

    def test_the_method_of_the_built_in_folds_beside_it(self):
        row = A_BUILT_IN_REACHED_THROUGH_A_PROPERTY_OR_A_RETURN['returned and read from by the caller']
        self.assertIn("'B'", deobfuscate_source(row.text, execution=ExecutionModel.commonjs))


#: Each call stores `5` at index 0 of `Array.prototype`, which every array inherits, so `[][0]` then
#: reads `5`.
A_PROTOTYPE_WRITTEN_BY_ITS_OWN_METHOD = (
    'globalThis.Array.prototype.push(5);',
    "globalThis['Array'].prototype.unshift(5);",
    'var g = globalThis; g.Array.prototype.splice(0, 0, 5);',
    '(globalThis.Array.prototype.push)(5);',
    'function g() { return Array; } g().prototype.push(5);',
    'function g() { return Array.prototype; } g().push(5);',
    'function id(o) { return o; } id(Array.prototype).push(5);',
)


class TestAMethodWritingItsReceiverCalledThroughAChainWritesTheBuiltIn(TestBase):

    def test_the_scan_records_the_built_in_the_chain_holds_as_written(self):
        for source in A_PROTOTYPE_WRITTEN_BY_ITS_OWN_METHOD:
            with self.subTest(source=source):
                self.assertIn('Array', ModelCache(JsParser(source).parse()).intrinsic_writes.names)

    def test_a_read_of_the_element_it_stores_is_kept_or_folded_to_it(self):
        for source in A_PROTOTYPE_WRITTEN_BY_ITS_OWN_METHOD:
            with self.subTest(source=source):
                self.assertRegex(
                    deobfuscate_source(F'{source} console.log([][0]);'),
                    r'console\.log\((\[\]\[0\]|5)\);',
                )

    @opportunity
    def test_a_read_of_the_element_it_stores_folds_to_it(self):
        for source in A_PROTOTYPE_WRITTEN_BY_ITS_OWN_METHOD:
            with self.subTest(source=source):
                deobfuscated = deobfuscate_source(F'{source} console.log([][0]);')
                self.assertIn('console.log(5);', deobfuscated)


class TestAPropertyNamedLikeAParameterIsNoReadOfIt(TestBase):

    def test_a_built_in_handed_to_a_function_reading_only_such_a_property_is_not_written(self):
        source = 'function get(data) { return data.data; } get(Math);'
        self.assertNotIn('Math', ModelCache(JsParser(source).parse()).intrinsic_writes.names)


A_METHOD_REPLACED_THROUGH_A_VALUE_TWENTY_FORMS_DEEP = (
    inspect.cleandoc("""
        var a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19;
        a0 = a1 = a2 = a3 = a4 = a5 = a6 = a7 = a8 = a9 = a10 = a11 = a12 = a13 = a14 = a15 = a16 = a17 = a18 = a19 = Math;
        a0.floor = function () { return 7; };
        console.log(Math.floor(1.5));
    """),
    inspect.cleandoc("""
        var a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19;
        Object.defineProperty(
            a0 = a1 = a2 = a3 = a4 = a5 = a6 = a7 = a8 = a9 = a10 = a11 = a12 = a13 = a14 = a15 = a16 = a17 = a18 = a19 = Math,
            "floor",
            { value: function () { return 7; } }
        );
        console.log(Math.floor(1.5));
    """),
    inspect.cleandoc("""
        (0 || (0 || (0 || (0 || (0 || (0 || (0 || (0 || (0 || (0 ||
        (0 || (0 || (0 || (0 || (0 || (0 || (0 || (0 || (0 || (0 || Math
        )))))))))))))))))))).floor = function () { return 7; };
        console.log(Math.floor(1.5));
    """),
)


class TestAWriteThroughAValueManyFormsDeepWritesTheRoot(TestBase):

    def test_a_method_replaced_through_a_value_twenty_forms_deep_is_still_called(self):
        for source in A_METHOD_REPLACED_THROUGH_A_VALUE_TWENTY_FORMS_DEEP:
            with self.subTest(source=source):
                self.assertIn('console.log(Math.floor(1.5));', deobfuscate_source(source))


class TestTheScanDecidesEachCalleeOnce(TestBase):

    @staticmethod
    def _work(argument: str):
        def work(count: int) -> int:
            calls = '\n'.join(F's += id({argument}) | 0;' for _ in range(count))
            source = F'function id(x) {{ return x; }}\nvar a = [1], s = 0, i = 0;\n{calls}'
            model = build_semantic_model(JsParser(source).parse())
            return lines_executed(lambda: build_intrinsic_writes(model))
        return work

    def test_the_work_for_a_built_in_handed_to_each_call_grows_linearly(self):
        self.assertWorkGrowsLinearly(self._work('Math'), 100)

    def test_the_work_for_a_value_read_under_a_key_not_known_handed_to_each_call_grows_linearly(self):
        self.assertWorkGrowsLinearly(self._work('a[i]'), 100)


class TestANumberKeyIsReadAsItsText(TestBase):

    def test_an_element_handed_to_a_call_keeps_the_dispatch_of_call_and_apply_trusted(self):
        model = build_semantic_model(JsParser('var a = [1, 2]; f(a[0]);').parse())
        self.assertTrue(model.intrinsic_dispatch_trusted())

    def test_an_element_read_under_a_key_not_known_does_not(self):
        model = build_semantic_model(JsParser('var a = [1, 2]; f(a[g()]);').parse())
        self.assertFalse(model.intrinsic_dispatch_trusted())


def _parts(source: str):
    model = build_semantic_model(JsParser(inspect.cleandoc(source)).parse())
    return model, written_parts(model)


def _declared_function(model, name: str) -> JsFunctionDeclaration:
    for node in model.root.walk():
        if isinstance(node, JsFunctionDeclaration) and node.id is not None and node.id.name == name:
            return node
    raise LookupError(name)


def _notes(parts, unit) -> ReadNotes:
    notes = parts[unit].notes
    assert notes is not None
    return notes.flattened()


class TestWhatEachPartOfTheScanNotesItReadOutsideItsUnit(TestBase):

    def test_two_functions_handing_a_built_in_to_one_callee_both_note_the_body_of_the_callee(self):
        model, parts = _parts('''
            function g(o) { return o.x; }
            function a() { g(Math); }
            function b() { g(Math); }
        ''')
        g = _declared_function(model, 'g')
        for name in 'ab':
            with self.subTest(name=name):
                self.assertIn(g, _notes(parts, _declared_function(model, name)).bodies)

    def test_a_part_following_the_calls_of_a_function_notes_its_name_and_the_units_its_calls_stand_in(self):
        model, parts = _parts('''
            function id(x) { return x; }
            var m = id(Math);
            function k() { id(1); }
        ''')
        notes = _notes(parts, model.root.body[1])
        name = model.root_scope.bindings['id']
        self.assertTrue({ReadKind.VALUES, ReadKind.REFERENCES} <= notes.bindings.get(name, set()))
        self.assertIn(_declared_function(model, 'k'), notes.units)

    def test_two_parts_following_the_calls_of_one_function_both_note_the_units_its_calls_stand_in(self):
        model, parts = _parts('''
            function id(x) { return x; }
            var m = id(Math);
            var n = id(Math);
            function k() { id(1); }
        ''')
        k = _declared_function(model, 'k')
        for index in (1, 2):
            with self.subTest(statement=index):
                self.assertIn(k, _notes(parts, model.root.body[index]).units)


class TestTheModelRecordsTheKeysTheScanAssumed(TestBase):

    def test_a_key_of_a_member_written_through_is_recorded_as_naming_no_watched_built_in(self):
        model = build_semantic_model(JsParser('function f(k) { var o = {}; o[k].x = 1; }').parse())
        build_intrinsic_writes(model)
        key = next(node.property for node in model.root.walk() if isinstance(node, JsMemberExpression) and node.computed)
        assert key is not None
        self.assertTrue(model.assumed_keys.revealed_by(key, 'Math'))


A_WRITE_THROUGH_A_SPELLING_OF_A_BUILT_IN_AND_THROUGH_ITS_NAME = {
    '({}).__proto__.constructor = C;':
        'Object.prototype.constructor = C;',
    '[].__proto__.z = 9;':
        'Array.prototype.z = 9;',
    'Object.getPrototypeOf([]).z = 9;':
        'Array.prototype.z = 9;',
    '[].constructor.prototype.z = 9;':
        'Array.prototype.z = 9;',
    "''.constructor.prototype.trim = f;":
        'String.prototype.trim = f;',
    'var p = [].__proto__; p.constructor = C;':
        'var p = Array.prototype; p.constructor = C;',
    'patch([].__proto__);':
        'patch(Array.prototype);',
    "Reflect.set([].__proto__, 'constructor', C);":
        "Reflect.set(Array.prototype, 'constructor', C);",
    "Object.defineProperty(({}).__proto__, 'constructor', {value: C});":
        "Object.defineProperty(Object.prototype, 'constructor', {value: C});",
    'delete [].__proto__.constructor;':
        'delete Array.prototype.constructor;',
    "var k = 'constructor'; ({}).__proto__[k] = C;":
        "var k = 'constructor'; Object.prototype[k] = C;",
    '({}).constructor.create = f;':
        'Object.create = f;',
    '(() => 0).__proto__.constructor = f;':
        'Function.prototype.constructor = f;',
    '(0, {}).__proto__.constructor = C;':
        '(0, Object).prototype.constructor = C;',
    'function w(c) { (c ? [] : {}).__proto__.z = 9; }':
        'function w(c) { (c ? Array : Object).prototype.z = 9; }',
    'var p = (0, {}).constructor; p.create = f;':
        'var p = (0, Object); p.create = f;',
}


A_WRITE_THAT_REACHES_NO_BUILT_IN_THROUGH_A_LITERAL = [
    '[].__proto__ = null;',
    '({}).constructor = 1;',
    '({a: 1}).z = 1;',
    '[1, 2].z = 1;',
]


def _recorded(source: str) -> tuple[frozenset[str], dict[str, frozenset[str] | None]]:
    writes = ModelCache(JsParser(source).parse()).intrinsic_writes
    return writes.names, writes.keys


class TestAWriteThroughASpellingOfABuiltInIsRecordedAsOneThroughItsName(TestBase):

    def test_a_write_through_a_spelling_records_the_names_and_keys_a_write_through_the_name_records(self):
        rows = A_WRITE_THROUGH_A_SPELLING_OF_A_BUILT_IN_AND_THROUGH_ITS_NAME
        self.assertEqual(
            {spelled: _recorded(spelled) for spelled in rows},
            {spelled: _recorded(named) for spelled, named in rows.items()},
        )

    def test_a_write_to_a_new_value_spelled_with_a_literal_records_no_built_in(self):
        self.assertEqual(
            {source: _recorded(source)[0] & {'Array', 'Object'} for source in A_WRITE_THAT_REACHES_NO_BUILT_IN_THROUGH_A_LITERAL},
            {source: frozenset() for source in A_WRITE_THAT_REACHES_NO_BUILT_IN_THROUGH_A_LITERAL},
        )


A_WRITE_THROUGH_A_VALUE_NO_NAME_OWNS = {
    '[].__proto__.__proto__.constructor = C;': 'constructor',
    'Array.prototype.__proto__.constructor = C;': 'constructor',
    'var o = {}; o.__proto__.getPrototypeOf = f;': 'getPrototypeOf',
    "var k = '__proto__'; [][k].create = f;": 'create',
    "Object.defineProperty(Object.getPrototypeOf([].__proto__), 'constructor', {value: C});": 'constructor',
    'delete [].__proto__.__proto__.__proto__;': '__proto__',
}


def _keys_written_on_every_owner(source: str, key: str) -> dict[str, bool]:
    writes = ModelCache(JsParser(source).parse()).intrinsic_writes
    return {name: writes.key_written(name, key) for name in ('Object', 'Array', 'Function', 'String')}


class TestAWriteThroughAValueNoNameOwnsIsAWriteOfItsKeyOnEveryOwner(TestBase):

    def test_a_certain_key_written_through_a_value_no_name_owns_is_written_on_every_owner(self):
        rows = A_WRITE_THROUGH_A_VALUE_NO_NAME_OWNS
        self.assertEqual(
            {source: _keys_written_on_every_owner(source, key) for source, key in rows.items()},
            {source: dict.fromkeys(('Object', 'Array', 'Function', 'String'), True) for source in rows},
        )

    def test_a_key_not_known_written_through_a_value_no_name_owns_is_no_write_of_another_key(self):
        source = 'var a = g(); a[i][j] = v;'
        self.assertEqual(
            _keys_written_on_every_owner(source, 'constructor'),
            dict.fromkeys(('Object', 'Array', 'Function', 'String'), False),
        )


THE_TEXT_STORES_PUSH_ON_AN_ARRAY = {
    'Array.prototype.push = f;': True,
    'Array.prototype[k()] = f;': True,
    '[].__proto__.push = f;': True,
    'Object.getPrototypeOf(o).push = f;': True,
    "Object.defineProperty(Array.prototype, 'push', {value: f});": True,
    'Object.defineProperties(Array.prototype, d);': True,
    'var Array = g();': True,
    'globalThis.Array = f;': True,
    'Array.prototype.indexOf = f;': False,
    'p(Array);': False,
    'Array.prototype.indexOf = f; p(Array);': False,
    'Array.prototype.push = f; p(Array);': True,
    'Array[k()](Array, d);': False,
    'window.Array.prototype.push = f;': True,
    'this.Array.prototype.push = f;': True,
    'window.Array.prototype[k()] = f;': True,
    'window.Array.prototype.last = f;': False,
    'delete window.Array.prototype.push;': True,
    'var P = window.Array.prototype; P.push = f;': True,
    'var {prototype: P} = Array; P.push = f;': True,
    'with (Array.prototype) push = f;': True,
    '(function (p) { p.push = f; })(Array.prototype);': True,
    '(function (p) { p.last = f; })(Array.prototype);': False,
    'function g(a) { var p = a.prototype; h(p); } function h(p) { p.push = f; } g(Array);': True,
    'function g(t, s) { for (var k in s) t[k] = s[k]; } g(Array.prototype, {push: f});': False,
    'function g(t, s) { for (var k in s) t[k] = s[k]; } g({}, Array.prototype);': False,
    "Reflect.set(Array.prototype, 'push', f);": True,
    "Reflect.set(Array.prototype, 'last', f);": False,
    'Object.assign(Array.prototype, {push: f});': True,
    'Object.assign(Array.prototype, {last: f});': False,
    'Object.assign(Array.prototype, o);': True,
    '(function (p) { Object.assign(p, {push: f}); })(Array.prototype);': True,
    'Object.defineProperty(Array.prototype, k, {value: f});': True,
    "Object.defineProperty(window.Array.prototype, 'push', {value: f});": True,
    'Object.defineProperties(Array.prototype, {push: {value: f}});': True,
    'Object.defineProperties(Array.prototype, {last: {value: f}});': False,
    'Array.prototype[Symbol.unscopables].push = true;': False,
    'var p = Array.prototype; p[k][i] = true;': False,
    'function g(o) { var p = Object.getPrototypeOf(o); p.push = f; }': True,
    'queues[i].push = f;': False,
    'var q = o[k] = o[k] || []; q.push = f;': False,
    '(function () { var Array = o.Array; return new Array(1); }());': False,
    '(function () { this.Array = f; }());': True,
}


THE_TEXT_GIVES_PARSE_INT_A_VALUE = {
    'parseInt = f;': True,
    'function parseInt() {}': True,
    'globalThis.parseInt = f;': True,
    "Object.defineProperty(globalThis, 'parseInt', {value: f});": True,
    'p(parseInt);': False,
    'o.f(parseInt, 1);': False,
    'q(globalThis);': False,
}

THE_TEXT_GIVES_A_FUNCTION_OF_THE_HOST_A_VALUE = {
    '{0} = f;': True,
    'function {0}() {{}}': True,
    'globalThis.{0} = f;': True,
    '(function () {{ this.{0} = f; }}());': True,
    "Object.defineProperty(globalThis, '{0}', {{value: f}});": True,
    'Object.defineProperties(globalThis, {{{0}: {{value: f}}}});': True,
    'Object.defineProperties(globalThis, {{another: {{value: f}}}});': False,
    "globalThis.__defineGetter__('{0}', f);": True,
    'Object.assign(globalThis, {{{0}: f}});': True,
    "Reflect.set(globalThis, '{0}', f);": True,
    'with (globalThis) {0} = f;': True,
    'with (globalThis) g = {0}(s);': False,
    'var o = {{another: f}}; for (var k in o) globalThis[k] = o[k];': False,
    'sort.parsers = {{{0}: function (s) {{ return {0}(s, 10); }}}}; for (var k in o) globalThis[k] = o[k];': False,
    '(function ({0}) {{ return {0}(s); }}(f));': False,
    '(function () {{ var {0} = f; return {0}(s); }}());': False,
    'p({0});': False,
}


THE_TEXT_STORES_A_NAME_ON_THE_GLOBAL_OBJECT = {
    'globalThis.D = f;': True,
    '(function (w) { w.D = f; }(globalThis));': True,
    '(function (w) { w.D = f; }(this));': True,
    '(function () { var w = this; w.D = f; }());': True,
    '(function () { (function (w) { w.D = f; }(this)); }());': True,
    'extend(globalThis, {D: f});': True,
    "put(globalThis, 'D');": True,
    'Object.assign(this, {D: f});': True,
    '(function () { Object.assign(this, {D: f}); }());': True,
    "(function () { put(this, 'D'); })();": True,
    'var self = this; extend(self, {D: f});': True,
    'new (function () { Object.assign(this, {D: f}); })();': False,
    'function P() { extend(this, {D: f}); } new P();': False,
    'function P() { Object.assign(this, {D: f}); } new P();': False,
    "function P() { put(this, 'D'); } new P();": False,
    'function P() { var self = this; extend(self, {D: f}); } new P();': False,
    'function P() { init(this); } function init(o) { extend(o, {D: f}); } new P();': False,
    'extend({}, {D: f});': False,
}


class TestWhatTheTextStoresIsToldFromWhatItHandsOff(TestBase):

    def test_a_key_of_a_built_in_is_stored_only_where_the_text_may_write_it(self):
        self.assertEqual(
            {
                source: ModelCache(JsParser(source).parse()).intrinsic_writes.key_stored('Array', 'push')
                for source in THE_TEXT_STORES_PUSH_ON_AN_ARRAY
            },
            THE_TEXT_STORES_PUSH_ON_AN_ARRAY,
        )

    def test_a_global_name_is_stored_only_where_the_text_gives_it_a_value(self):
        self.assertEqual(
            {
                source: ModelCache(JsParser(source).parse()).intrinsic_writes.name_stored('parseInt')
                for source in THE_TEXT_GIVES_PARSE_INT_A_VALUE
            },
            THE_TEXT_GIVES_PARSE_INT_A_VALUE,
        )

    def test_a_function_of_the_host_is_stored_wherever_the_global_object_is_given_another(self):
        for name in ('parseInt', 'decodeURIComponent'):
            sources = {source.format(name): stored for source, stored in THE_TEXT_GIVES_A_FUNCTION_OF_THE_HOST_A_VALUE.items()}
            self.assertEqual(
                {source: ModelCache(JsParser(source).parse()).intrinsic_writes.name_stored(name) for source in sources},
                sources,
            )

    def test_a_name_is_stored_on_the_global_object_but_not_by_an_object_that_extends_itself(self):
        self.assertEqual(
            {
                source: ModelCache(JsParser(source).parse()).intrinsic_writes.name_placed('D')
                for source in THE_TEXT_STORES_A_NAME_ON_THE_GLOBAL_OBJECT
            },
            THE_TEXT_STORES_A_NAME_ON_THE_GLOBAL_OBJECT,
        )

    def test_a_key_without_a_text_is_the_one_a_reader_says_it_is(self):
        writes = ModelCache(JsParser('String.prototype[k()] = f;').parse()).intrinsic_writes
        self.assertTrue(writes.key_stored('String', 'charAt', lambda key: 'charAt'))
        self.assertTrue(writes.key_stored('String', 'charAt', lambda key: None))
        self.assertFalse(writes.key_stored('String', 'charAt', lambda key: 'last'))


A_BINDING_STORED_INTO_INSIDE_A_SPELLING_AND_WRITTEN_THROUGH = [
    'var p; var q = Object.getPrototypeOf(p = []); p.x = 1;',
    'var p; var q = (p = []).__proto__; p.x = 1;',
    'var p; var q = (p = {}).constructor; p.x = 1;',
]


class TestABindingStoredIntoInsideASpellingHoldsTheLiteralItIsGiven(TestBase):

    def test_a_write_through_the_binding_records_no_built_in(self):
        rows = A_BINDING_STORED_INTO_INSIDE_A_SPELLING_AND_WRITTEN_THROUGH
        self.assertEqual(
            {source: _recorded(source)[0] & {'Array', 'Object'} for source in rows},
            {source: frozenset() for source in rows},
        )

    def test_a_method_writing_its_receiver_called_through_the_binding_writes_no_built_in(self):
        source = 'var p; var q = Object.getPrototypeOf(p = []); p.push(1);'
        self.assertTrue(ModelCache(JsParser(source).parse()).intrinsic_writes.followable)


class TestACompoundAssignmentEvaluatesToNoLiteralOnItsRight(TestBase):

    def test_a_write_through_the_prototype_of_its_value_names_no_owner_of_that_literal_and_writes_its_key_on_every_owner(self):
        source = 'var s = ""; (s += []).__proto__.z = 9;'
        self.assertNotIn('Array', _recorded(source)[0])
        self.assertEqual(
            _keys_written_on_every_owner(source, 'z'),
            dict.fromkeys(('Object', 'Array', 'Function', 'String'), True),
        )


class TestTheScanCostsEachValueOfABindingOnce(TestBase):

    def test_the_work_for_a_binding_that_may_hold_any_of_many_values_grows_linearly(self):
        def work(count: int) -> int:
            alternatives = ' || '.join(F't === {k}' for k in range(count))
            model = build_semantic_model(JsParser(F'var t = g(), v; v = {alternatives};').parse())
            return lines_executed(lambda: build_intrinsic_writes(model))

        self.assertWorkGrowsLinearly(work, 100)

    def test_the_work_for_constructors_extending_themselves_with_one_table_grows_linearly(self):
        def work(count: int) -> int:
            keys = ', '.join(F'k{k}: {k}' for k in range(count))
            constructors = ' '.join(F'function C{k}() {{ extend(this, defaults); }}' for k in range(count))
            model = build_semantic_model(JsParser(F'var defaults = {{{keys}}}; {constructors}').parse())
            return lines_executed(lambda: build_intrinsic_writes(model))

        self.assertWorkGrowsLinearly(work, 50)
