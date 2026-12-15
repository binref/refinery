from __future__ import annotations

import inspect

from test import TestBase, lines_executed, todo
from test.lib.scripts import a_program
from test.lib.scripts.js.deobfuscation import TestJsDeobfuscator
from test.lib.scripts.js.differential import Reading, before_and_after, each_program_still_prints
from test.lib.scripts.js.node.oracle import requires_node

from refinery.lib.scripts.js.analysis.cache import model_cache
from refinery.lib.scripts.js.deobfuscation.protospelling import JsPrototypeSpellingNormalization
from refinery.lib.scripts.js.parser import JsParser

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

    def test_a_spelling_whose_literal_holds_another_spelling_is_written_in_the_same_run(self):
        source = 'console.log(Object.getPrototypeOf([[].__proto__]));'
        self.assertEqual(self._run_transformer(source, JsPrototypeSpellingNormalization), 'console.log(Array.prototype);')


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

    @todo
    def test_a_write_this_pass_spells_out_refuses_the_rewrite_of_a_read_after_it(self):
        each_program_still_prints(self, A_MECHANISM_THIS_PASS_ITSELF_MAKES_VISIBLE_BEFORE_THE_READ)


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
