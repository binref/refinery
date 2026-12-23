from __future__ import annotations

import inspect

from test import TestBase, backlog, lines_executed, opportunity, skipped_without_batching, skipped_without_pin
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import Reading, before_and_after, each_program_still_prints
from test.lib.scripts.js.node.oracle import requires_node
from test.lib.scripts.js.printing import body_replaced, function_named, top_statement_replaced
from test.lib.scripts.js.run import (
    A_SMALL_FUNCTION,
    a_later_run_and_one_from_scratch,
    deobfuscate_with_only,
    lines_of_a_later_run,
    making_small_return_zero,
)

from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.deobfuscation.protospelling import JsPrototypeSpellingNormalization
from refinery.lib.scripts.js.keys import KeyKind
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

A_PROTOTYPE_SPELLING_AND_WHAT_NAMES_IT = {
    '({}).__proto__.z = 9;':
        'Object.prototype.z = 9;',
    'Object.getPrototypeOf({}).z = 9;':
        'Object.prototype.z = 9;',
    '({}).constructor.prototype.z = 9;':
        'Object.prototype.z = 9;',
    '[].__proto__.z = 9;':
        'Array.prototype.z = 9;',
    'Object.getPrototypeOf([]).z = 9;':
        'Array.prototype.z = 9;',
    '[].constructor.prototype.z = 9;':
        'Array.prototype.z = 9;',
}

A_SPELLING_THAT_REACHES_SOMETHING_ELSE = {
    'Object.getPrototypeOf = function () { return {q: 5}; };'
    ' console.log(Object.getPrototypeOf({}).q);':
        '5\n',
    "Object.defineProperty(Object.prototype, '__proto__', {get: function () { return {q: 5}; }});"
    ' console.log(({}).__proto__.q);':
        '5\n',
    'var Object = {prototype: {q: 1}, getPrototypeOf: function () { return {q: 5}; }};'
    ' console.log(Object.getPrototypeOf({}).q);':
        '5\n',
    'console.log(({__proto__: {q: 5}}).__proto__.q);':
        '5\n',
    "console.log(({'__proto__': {q: 5}}).__proto__.q);":
        '5\n',
    "console.log(({['__proto__']: {q: 5}}).__proto__.q);":
        '5\n',
    'var __proto__ = {q: 5}; console.log(({__proto__}).__proto__.q);':
        '5\n',
    'console.log(({...{a: 1}}).__proto__ === Object.prototype);':
        'true\n',
}


class TestAPrototypeSpellingIsWrittenAsTheNameItReaches(TestJsDeobfuscator):

    def test_each_spelling_is_written_as_the_prototype_it_names(self):
        self.assertEqual(
            {
                source: self._run_transformer(source, JsPrototypeSpellingNormalization)
                for source in A_PROTOTYPE_SPELLING_AND_WHAT_NAMES_IT
            },
            A_PROTOTYPE_SPELLING_AND_WHAT_NAMES_IT,
        )

    def test_a_receiver_the_syntax_does_not_decide_is_left_alone(self):
        source = inspect.cleandoc("""
            var a = {};
            a.__proto__.z = 9;
        """)
        self.assertEqual(self._run_transformer(source, JsPrototypeSpellingNormalization), source)

    def test_a_name_the_file_binds_is_not_the_intrinsic(self):
        source = inspect.cleandoc("""
            var Object = { prototype: {} };
            Object.getPrototypeOf({}).z = 9;
        """)
        self.assertEqual(self._run_transformer(source, JsPrototypeSpellingNormalization), source)

    def test_a_spelling_whose_literal_holds_another_spelling_is_written_by_the_runs_of_the_pass(self):
        ast = JsParser('var p = Object.getPrototypeOf([[].__proto__ === 1]);').parse()
        deobfuscate_with_only(ast, JsPrototypeSpellingNormalization)
        self.assertEqual(JsSynthesizer().convert(ast), 'var p = Array.prototype;')


@requires_node
class TestASpellingThatReachesSomethingElseIsNotRewritten(TestJsDeobfuscator):

    def test_a_spelling_that_reaches_something_else_still_answers_it(self):
        each_program_still_prints(self, A_SPELLING_THAT_REACHES_SOMETHING_ELSE)

    def test_a_reassigned_constructor_is_not_the_intrinsic(self):
        source = (
            'function C() { }'
            ' C.prototype.q = 5;'
            ' Object.prototype.constructor = C;'
            ' console.log(({}).constructor.prototype.q);'
        )
        self.assertEqual(before_and_after(source), (('5\n', None), ('5\n', None)))


#: Spellings an assignment or a `delete` reads as a reference. `Object.prototype` and
#: `Array.prototype` are neither writable nor configurable, so writing either out here makes strict
#: code throw a `TypeError` where the original went on.
A_SPELLING_STANDING_WHERE_A_REFERENCE_GOES = {
    inspect.cleandoc("""
        ({}).__proto__ = {q: 1};
        console.log(1);
    """):
        '1\n',
    inspect.cleandoc("""
        [].__proto__ = null;
        console.log("ok");
    """):
        'ok\n',
    'console.log(delete ({}).__proto__);':
        'true\n',
}


A_RECEIVER_THE_REWRITE_MAY_NOT_DROP = {
    inspect.cleandoc("""
        var n = 0;
        function f() { n++; return 1; }
        var p = [f()].__proto__;
        console.log(n);
    """):
        '1\n',
    'try { var p = [...null].__proto__; console.log("none"); }'
    ' catch (e) { console.log(e.constructor.name); }':
        'TypeError\n',
}


A_MECHANISM_WRITTEN_UNDER_ANOTHER_NAME = {
    inspect.cleandoc("""
        Object.defineProperty(Array.prototype, "__proto__", {get: function () { return {q: 5}; }});
        console.log([].__proto__.q);
    """):
        '5\n',
    inspect.cleandoc("""
        Object.setPrototypeOf(Array.prototype, null);
        console.log([].__proto__);
    """):
        'undefined\n',
    inspect.cleandoc("""
        function patch(A) { A.prototype.constructor = function C() {}; }
        patch(Array);
        [].constructor.prototype.q = 5;
        console.log([].q);
    """):
        'undefined\n',
    inspect.cleandoc("""
        var G = Object;
        function patch(o) { o.getPrototypeOf = function () { return {q: 7}; }; }
        patch(G);
        console.log(Object.getPrototypeOf({}).q);
    """):
        '7\n',
    inspect.cleandoc("""
        (function (Object) { Object.prototype.constructor = function C() {}; })(Object);
        console.log(({}).constructor.prototype === Object.prototype);
    """):
        'false\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        [Object.prototype.constructor] = [C];
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        globalThis.Object.prototype.constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        globalThis.Object.getPrototypeOf = function () { return {q: 5}; };
        console.log(Object.getPrototypeOf({}).q);
    """):
        '5\n',
}


A_NAME_A_SCOPE_CAN_ANSWER = {
    inspect.cleandoc("""
        var o = {Object: {prototype: {q: 3}}};
        with (o) { console.log(({}).__proto__.q); }
    """):
        'undefined\n',
    inspect.cleandoc("""
        var o = {Object: {prototype: {q: 3}, getPrototypeOf: function () { return {q: 7}; }}};
        with (o) { console.log(Object.getPrototypeOf({}).q); }
    """):
        '7\n',
}


@requires_node
class TestASpellingIsOnlyRewrittenWhereItIsRead(TestJsDeobfuscator):

    def test_a_spelling_standing_where_a_reference_goes_behaves_the_same_in_an_es_module(self):
        each_program_still_prints(self, A_SPELLING_STANDING_WHERE_A_REFERENCE_GOES, Reading.ES_MODULE.read)


@requires_node
class TestAReceiverTheRewriteDropsIsFirstAskedWhatItRuns(TestJsDeobfuscator):

    def test_a_receiver_that_runs_something_is_left_alone(self):
        each_program_still_prints(self, A_RECEIVER_THE_REWRITE_MAY_NOT_DROP)


A_RECEIVER_WHOSE_ELEMENT_THROWS = {
    a_program("""
        [zzz].__proto__;
        console.log(1);
    """): ('', 'ReferenceError'),
    a_program("""
        [q].__proto__;
        let q = 1;
        console.log(1);
    """): ('', 'ReferenceError'),
    a_program("""
        [q].__proto__.foo = function () {};
        let q = 1;
    """): ('', 'ReferenceError'),
}


@requires_node
class TestAReceiverWhoseElementThrowsIsLeftAlone(TestJsDeobfuscator):

    def test_a_receiver_whose_element_throws_is_left_alone(self):
        rows = A_RECEIVER_WHOSE_ELEMENT_THROWS
        self.assertEqual(
            {source: before_and_after(source) for source in rows},
            {source: (answer, answer) for source, answer in rows.items()},
        )


@requires_node
class TestAMechanismWrittenUnderAnotherNameStillRefusesTheRewrite(TestJsDeobfuscator):

    def test_a_mechanism_written_under_another_name_is_still_written(self):
        each_program_still_prints(self, A_MECHANISM_WRITTEN_UNDER_ANOTHER_NAME)


@requires_node
class TestANameAScopeCanAnswerIsNotTheIntrinsic(TestJsDeobfuscator):

    def test_a_name_a_scope_can_answer_is_left_alone(self):
        each_program_still_prints(self, A_NAME_A_SCOPE_CAN_ANSWER)


A_MECHANISM_THIS_PASS_ITSELF_MAKES_VISIBLE = {
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        function r() { return ({}).constructor.prototype.q; }
        ({}).__proto__.constructor = C;
        console.log(r());
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        function r() { return [].constructor.prototype.q; }
        [].__proto__.constructor = C;
        console.log(r());
    """):
        '5\n',
}


@requires_node
class TestAWriteThisPassSpellsOutIsAskedAboutByTheNextGate(TestJsDeobfuscator):

    def test_a_write_this_pass_spells_out_refuses_the_next_rewrite(self):
        each_program_still_prints(self, A_MECHANISM_THIS_PASS_ITSELF_MAKES_VISIBLE)


A_MECHANISM_THIS_PASS_ITSELF_MAKES_VISIBLE_BEFORE_THE_READ = {
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        ({}).__proto__.constructor = C;
        function r() { return ({}).constructor.prototype.q; }
        console.log(r());
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        ({}).__proto__.constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
}


@requires_node
class TestAWriteThisPassSpellsOutBeforeTheReadIsAskedAboutByTheNextGate(TestJsDeobfuscator):

    def test_a_write_this_pass_spells_out_refuses_the_rewrite_of_a_read_after_it(self):
        each_program_still_prints(self, A_MECHANISM_THIS_PASS_ITSELF_MAKES_VISIBLE_BEFORE_THE_READ)


A_MECHANISM_REPLACED_THROUGH_A_SPELLING_BEFORE_THE_READ = {
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        [].__proto__.constructor = C;
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        Object.getPrototypeOf({}).constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        ({}).constructor.prototype.constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        var p = ({}).__proto__;
        p.constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        Object.defineProperty(({}).__proto__, 'constructor', {value: C});
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        Reflect.set([].__proto__, 'constructor', C);
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        Reflect.defineProperty([].__proto__, 'constructor', {value: C});
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        ({}).__proto__['constr' + 'uctor'] = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        var k = 'constructor';
        ({}).__proto__[k] = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        function patch(p) { p.constructor = C; }
        patch([].__proto__);
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        Object.assign([].__proto__, {constructor: C});
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        []['__pro' + 'to__'].constructor = C;
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        delete [].__proto__.constructor;
        console.log([].constructor.prototype === Object.prototype);
    """):
        'true\n',
    inspect.cleandoc("""
        Object.defineProperty(({}).__proto__, '__proto__', {get: function () { return {q: 5}; }});
        console.log([].__proto__.q);
    """):
        '5\n',
    inspect.cleandoc("""
        Object.defineProperty([].__proto__, '__proto__', {value: {q: 5}});
        console.log([].__proto__.q);
    """):
        '5\n',
    inspect.cleandoc("""
        delete ({}).__proto__.__proto__;
        console.log([].__proto__);
    """):
        'undefined\n',
    inspect.cleandoc("""
        var P = ({}).__proto__;
        Object.defineProperty(P, '__proto__', {get: function () { return {q: 5}; }});
        console.log([].__proto__.q);
    """):
        '5\n',
}


A_MECHANISM_REPLACED_THROUGH_A_KEY_READ_ONLY_AFTER_A_FOLD = {
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        var k = '__proto__';
        [][k].constructor = C;
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        var k = '__pro' + 'to__';
        [][k].constructor = C;
        console.log([].constructor.prototype.q);
    """):
        '5\n',
}


A_MECHANISM_REPLACED_UNDER_A_WRITTEN_KEY_READ_ONLY_AFTER_A_FOLD = {
    inspect.cleandoc("""
        var t = ['__proto__', 'constructor'];
        function g(i) { return t[i]; }
        function C() {}
        C.prototype.q = 5;
        [][g(0)][g(1)] = C;
        console.log([]['constructor']['prototype']['q']);
    """):
        '5\n',
}


A_MECHANISM_REPLACED_THROUGH_A_LITERAL_A_FORM_HANDS_ON = {
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        (0, {}).__proto__.constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        ({} || 0).__proto__.constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        function w(c) { (c ? [] : [0]).__proto__.constructor = C; }
        w(1);
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        var p = (0, []).__proto__;
        p.constructor = C;
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        function patch(p) { p.constructor = C; }
        patch((0, []).__proto__);
        console.log([].constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        (0, {}).constructor.getPrototypeOf = function () { return {q: 5}; };
        console.log(Object.getPrototypeOf({}).q);
    """):
        '5\n',
}


A_MECHANISM_REPLACED_THROUGH_A_VALUE_NO_NAME_OWNS = {
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        [].__proto__.__proto__.constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        Array.prototype.__proto__.constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        Object.getPrototypeOf([].__proto__).constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        delete [].__proto__.__proto__.__proto__;
        console.log(({}).__proto__ === undefined);
    """):
        'true\n',
    inspect.cleandoc("""
        function C() {}
        C.prototype.q = 5;
        var o = {};
        o.__proto__.constructor = C;
        console.log(({}).constructor.prototype.q);
    """):
        '5\n',
    inspect.cleandoc("""
        var o = {};
        o.constructor.getPrototypeOf = function () { return {q: 5}; };
        console.log(Object.getPrototypeOf({}).q);
    """):
        '5\n',
}


@requires_node
class TestAMechanismReplacedThroughAKeyReadOnlyAfterAFoldIsAskedAbout(TestJsDeobfuscator):

    def test_a_mechanism_replaced_through_a_key_read_only_after_a_fold_still_answers_it(self):
        each_program_still_prints(self, A_MECHANISM_REPLACED_THROUGH_A_KEY_READ_ONLY_AFTER_A_FOLD)

    @backlog
    def test_a_mechanism_replaced_under_a_written_key_read_only_after_a_fold_still_answers_it(self):
        each_program_still_prints(self, A_MECHANISM_REPLACED_UNDER_A_WRITTEN_KEY_READ_ONLY_AFTER_A_FOLD)


@requires_node
class TestAMechanismReplacedThroughAValueAnotherFormGivesIsAskedAbout(TestJsDeobfuscator):

    def test_a_mechanism_replaced_through_a_literal_a_form_hands_on_still_answers_it(self):
        each_program_still_prints(self, A_MECHANISM_REPLACED_THROUGH_A_LITERAL_A_FORM_HANDS_ON)

    def test_a_mechanism_replaced_through_a_value_no_name_owns_still_answers_it(self):
        each_program_still_prints(self, A_MECHANISM_REPLACED_THROUGH_A_VALUE_NO_NAME_OWNS)


A_METHOD_OF_OBJECT_REPLACED_THROUGH_A_CONSTRUCTOR_READ_OFF_A_LITERAL = {
    inspect.cleandoc("""
        ({}).constructor.getPrototypeOf = function () { return {q: 5}; };
        console.log(Object.getPrototypeOf({}).q);
    """):
        '5\n',
    inspect.cleandoc("""
        function r() { return Object.getPrototypeOf({}).q; }
        ({}).constructor.getPrototypeOf = function () { return {q: 5}; };
        console.log(r());
    """):
        '5\n',
    inspect.cleandoc("""
        ({}).__proto__.constructor.getPrototypeOf = function () { return {q: 5}; };
        console.log(Object.getPrototypeOf({}).q);
    """):
        '5\n',
    inspect.cleandoc("""
        var O = ({}).constructor;
        O.getPrototypeOf = function () { return {q: 5}; };
        console.log(Object.getPrototypeOf({}).q);
    """):
        '5\n',
}


@requires_node
class TestAMechanismReplacedThroughASpellingIsAskedAboutWhereverTheReadStands(TestJsDeobfuscator):

    def test_a_mechanism_replaced_through_a_spelling_before_the_read_still_answers_it(self):
        each_program_still_prints(self, A_MECHANISM_REPLACED_THROUGH_A_SPELLING_BEFORE_THE_READ)

    def test_a_method_of_object_replaced_through_a_constructor_read_off_a_literal_still_answers_it(self):
        each_program_still_prints(self, A_METHOD_OF_OBJECT_REPLACED_THROUGH_A_CONSTRUCTOR_READ_OFF_A_LITERAL)


A_SPELLING_HANDED_TO_CODE_THAT_WRITES_NOTHING_ON_IT = {
    'console.log([].__proto__);':
        'console.log(Array.prototype);',
    "Object.defineProperty([].__proto__, 'x', {value: 1});":
        "Object.defineProperty(Array.prototype, 'x', { value: 1 });",
}


A_WRITE_UNDER_A_KEY_OF_THE_CHAIN_THROUGH_A_SPELLING = {
    inspect.cleandoc("""
        function C() {}
        [].__proto__.constructor = C;
    """):
        inspect.cleandoc("""
            function C() {}
            Array.prototype.constructor = C;
        """),
}


class TestASpellingHandedToCodeThatWritesNothingOnIt(TestJsDeobfuscator):

    @opportunity
    def test_a_spelling_written_through_under_a_key_of_the_chain_is_written_as_the_prototype_it_names(self):
        rows = A_WRITE_UNDER_A_KEY_OF_THE_CHAIN_THROUGH_A_SPELLING
        self.assertEqual(
            {source: self._run_transformer(source, JsPrototypeSpellingNormalization) for source in rows},
            rows,
        )

    @opportunity
    def test_a_spelling_handed_to_code_that_writes_nothing_on_it_is_written_as_the_prototype_it_names(self):
        rows = A_SPELLING_HANDED_TO_CODE_THAT_WRITES_NOTHING_ON_IT
        self.assertEqual(
            {source: self._run_transformer(source, JsPrototypeSpellingNormalization) for source in rows},
            rows,
        )


class TestThePassWalksTheTreeOnce(TestBase):

    @staticmethod
    def _work(depth: int) -> int:
        ast = JsParser('f(' * depth + '[].__proto__' + ')' * depth + ';').parse()
        transformer = JsPrototypeSpellingNormalization()
        models = model_cache(transformer, ast)
        models.effects
        return lines_executed(lambda: transformer.visit(ast))

    def test_the_work_grows_linearly_with_the_depth_of_nesting(self):
        self.assertWorkGrowsLinearly(self._work, 50)

    @staticmethod
    def _work_on(source: str) -> int:
        ast = JsParser(source).parse()
        transformer = JsPrototypeSpellingNormalization()
        models = model_cache(transformer, ast)
        models.effects
        return lines_executed(lambda: transformer.visit(ast))

    def test_the_work_grows_linearly_with_the_spellings_written_in_one_function(self):
        def work(size: int) -> int:
            writes = ' '.join(F'[].__proto__.x{k} = {k};' for k in range(size))
            return self._work_on(F'function f() {{ {writes} }} f();')

        self.assertWorkGrowsLinearly(work, 20)

    @skipped_without_batching
    def test_the_work_grows_linearly_with_the_spellings_written_at_the_top(self):
        def work(size: int) -> int:
            return self._work_on(' '.join(F'[].__proto__.x{k} = {k};' for k in range(size)))

        self.assertWorkGrowsLinearly(work, 20)

    def test_the_work_grows_linearly_with_the_spellings_nested_in_one_literal(self):
        def work(size: int) -> int:
            nested = '[].__proto__'
            for _ in range(size):
                nested = F'Object.getPrototypeOf([{nested} === 1])'
            return self._work_on(F'var p = {nested};')

        self.assertWorkGrowsLinearly(work, 20)


def _written(source: str) -> tuple[frozenset[str], dict[str, frozenset[str] | None], KeyKind]:
    writes = ModelCache(JsParser(source).parse()).intrinsic_writes
    return writes.names, writes.keys, writes.ownerless


class TestARewriteOfThePassRecordsWhatItsSpellingRecorded(TestBase):

    def test_a_rewrite_records_the_names_and_keys_of_its_spelling_and_no_more_keys_for_no_owner(self):
        rows = A_PROTOTYPE_SPELLING_AND_WHAT_NAMES_IT
        before = {source: _written(source) for source in rows}
        after = {source: _written(rewritten) for source, rewritten in rows.items()}
        self.assertEqual(
            {source: (names, keys) for source, (names, keys, _) in after.items()},
            {source: (names, keys) for source, (names, keys, _) in before.items()},
        )
        self.assertEqual(
            {source: after[source][2].within(before[source][2]) for source in rows},
            {source: True for source in rows},
        )


def _spellings_a_gate_refuses(size: int) -> str:
    return ' '.join(F'use([g({k})].__proto__);' for k in range(size))


class TestALaterRunOfPrototypeSpellingAfterAnEdit(TestBase):

    def test_a_spelling_is_written_once_another_function_stops_replacing_the_constructor_it_reads(self):
        edited, later, fresh = a_later_run_and_one_from_scratch(
            'function C() {} function g() { ({}).__proto__.constructor = C; }'
            ' function f() { return ({}).constructor.prototype.q; } g(); f();',
            lambda ast: body_replaced(function_named(ast, 'g'), 'use(0);'),
            JsPrototypeSpellingNormalization,
        )
        self.assertNotEqual(later, edited)
        self.assertEqual(later, fresh)


class TestTheWorkOfALaterRunOfPrototypeSpelling(TestBase):

    @skipped_without_pin
    def test_an_edit_in_one_function_costs_a_later_run_nothing_for_another_function_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_spellings_a_gate_refuses(size)} }}; big();'
                F' {A_SMALL_FUNCTION} console.log(small());',
                making_small_return_zero,
                JsPrototypeSpellingNormalization,
            )

        self.assertWorkDoesNotGrow(work, 10)

    @skipped_without_pin
    def test_an_edit_at_the_top_costs_a_later_run_nothing_for_a_function_no_edit_touched_however_large(self):
        def work(size: int) -> int:
            return lines_of_a_later_run(
                F'var big = function () {{ {_spellings_a_gate_refuses(size)} }}; big(); use(0);',
                lambda ast: lambda: top_statement_replaced(ast, 2, 'use(1);'),
                JsPrototypeSpellingNormalization,
            )

        self.assertWorkDoesNotGrow(work, 10)
