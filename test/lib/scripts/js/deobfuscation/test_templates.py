from __future__ import annotations

import itertools

from typing import Callable

import pytest

from test import TestBase, backlog

from refinery.lib.scripts.js.analysis.cache import ModelCache
from refinery.lib.scripts.js.analysis.assembly import build_semantic_model
from refinery.lib.scripts.js.deobfuscation import _pipeline, b91strings, lzstrings, selfchecks, wordcodes
from refinery.lib.scripts.js.deobfuscation.sequences import JsSequenceStatementSplitting
from refinery.lib.scripts.js.deobfuscation.simplify import JsSimplifications
from refinery.lib.scripts.js.deobfuscation.templates import (
    Shuffle,
    Template,
    match,
    matches,
    template_form,
)
from refinery.lib.scripts.js.model import (
    JsFunctionDeclaration,
    JsMemberExpression,
    JsNumericLiteral,
    JsScript,
    JsStringLiteral,
    static_property_key,
)
from refinery.lib.scripts.js.options import DeobfuscationOptions
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.synth import JsSynthesizer

INDEX_IN_ALPHABET = Template('function F(s) { return ALPHABET.indexOf(s); }', frozenset({'ALPHABET'}))

EVERY_TEMPLATE: dict[str, Template] = {
    **{F'LZString decoder {index}': template for index, template in enumerate(lzstrings._TEMPLATES)},
    **{F'base91 decoder {index}': template for index, template in enumerate(b91strings._DECODER_TEMPLATES)},
    'base91 accessor with decoys': b91strings._DECOYED_ACCESSOR,
    'self check hash': selfchecks._HASH_TEMPLATE,
    'self check text hash': selfchecks._TEXT_HASH_TEMPLATE,
    'self check text': selfchecks._TEXT_TEMPLATE,
    'self check polyfill': selfchecks._POLYFILL_TEMPLATE,
    **{F'word code decoder {index}': template for index, template in enumerate(wordcodes._TEMPLATES)},
}


def _matches(script: JsScript, template: Template, nodes: dict[int, str] | None = None) -> bool:
    function = script.body[0]
    assert isinstance(function, JsFunctionDeclaration)
    return matches(build_semantic_model(script), function, [template], {}, nodes)


def _alphabet(script: JsScript) -> dict[int, str]:
    return {id(node): 'ALPHABET' for node in script.walk() if isinstance(node, JsStringLiteral)}


def _receiver_of_index_of(script: JsScript) -> dict[int, str]:
    for node in script.walk():
        if isinstance(node, JsMemberExpression) and static_property_key(node) == 'indexOf' and node.object:
            return {id(node.object): 'ALPHABET'}
    raise AssertionError('no call of indexOf')


class TestTemplates(TestBase):

    def test_a_node_standing_for_a_placeholder_matches_whatever_it_spells(self):
        for literal in ('"abc"', '"xyz"', '[1, 2]'):
            script = JsParser(F'function g(t) {{ return {literal}.indexOf(t); }}').parse()
            self.assertTrue(_matches(script, INDEX_IN_ALPHABET, _receiver_of_index_of(script)), literal)

    def test_a_node_standing_for_no_placeholder_is_compared_as_written(self):
        script = JsParser('function g(t) { return "abc".indexOf(t); }').parse()
        self.assertFalse(_matches(script, INDEX_IN_ALPHABET))

    def test_a_node_standing_for_a_placeholder_elsewhere_does_not_match(self):
        script = JsParser('function g(t) { return t.indexOf("abc"); }').parse()
        self.assertFalse(_matches(script, INDEX_IN_ALPHABET, _alphabet(script)))

    def test_a_negative_number_constant_folding_leaves_matches_its_negation(self):
        script = JsParser('function g(t) { return t.indexOf("x") === -1; }').parse()
        JsSimplifications().visit(script)
        self.assertIn(-1, [node.value for node in script.walk() if isinstance(node, JsNumericLiteral)])
        self.assertTrue(_matches(script, Template('function F(s) { return s.indexOf("x") === -1; }')))

    def test_a_negated_zero_does_not_match_zero(self):
        script = JsParser('function g(t) { return t * -0; }').parse()
        self.assertFalse(_matches(script, Template('function F(s) { return s * 0; }')))

    def test_undefined_matches_void_0_where_it_names_the_global_value(self):
        template = Template('function F(s) { return s === undefined; }')
        for source, matched in {
            'function g(t) { return t === void 0; }': True,
            'function g(t) { return t === undefined; }': True,
            'function g(t) { return t === void t(); }': False,
        }.items():
            with self.subTest(source):
                self.assertEqual(_matches(JsParser(source).parse(), template), matched)

    def test_undefined_a_program_declares_is_no_global_value(self):
        script = JsParser('function g(t) { return t === undefined; } var undefined = 5;').parse()
        self.assertFalse(_matches(script, Template('function F(s) { return s === undefined; }')))

    def test_a_call_of_a_self_disabling_wrapper_matches_its_arguments_written_as_statements(self):
        template = Template('function F(s, u) { switch (s) { case 1: u++; s = u; break; } return s; }')
        wrapper = 'function W() { W = function () {}; }'
        called = 'function g(t, w) { switch (t) { case 1: W(w++, t = w); break; } return t; }'
        for source, matched in {
            F'{wrapper} {called} g(1, 2);': True,
            F'{wrapper} {called.replace("W(w++, t = w)", "W(t = w, w++)")} g(1, 2);': False,
            F'{wrapper} {called} var v = W; g(1, 2);': False,
            F'{wrapper} {called} W = 1; g(1, 2);': False,
            F'{wrapper} {called}': False,
        }.items():
            with self.subTest(source):
                script = JsParser(source).parse()
                function = script.body[1]
                assert isinstance(function, JsFunctionDeclaration)
                self.assertEqual(
                    matches(build_semantic_model(script), function, [template], {}),
                    matched,
                )

    def test_an_empty_statement_is_no_part_of_the_form(self):
        template = Template('function F(s) { if (s) { s++; } while (s--) { s += 2; } switch (s) { case 1: s++; } return s; }')
        for source, matched in {
            'function g(t) { if (t) { t++; } while (t--) { t += 2; } switch (t) { case 1: t++; } return t; }': True,
            'function g(t) { if (t) { t++; }; while (t--) { t += 2; } switch (t) { case 1: t++; } return t; }': True,
            'function g(t) { if (t) { t++;; } while (t--) { ; t += 2; }; switch (t) { case 1: ; t++; } return t;; }': True,
            'function g(t) { ; if (t) { t++; } while (t--) { t += 2; } switch (t) { case 1: t++; } return t; }': True,
            'function g(t) { if (t); { t++; } while (t--) { t += 2; } switch (t) { case 1: t++; } return t; }': False,
            'function g(t) { if (t) { t++; } while (t--); { t += 2; } switch (t) { case 1: t++; } return t; }': False,
        }.items():
            with self.subTest(source):
                self.assertEqual(_matches(JsParser(source).parse(), template), matched)

    def test_an_empty_statement_matches_an_empty_body(self):
        template = Template('function F(s) { while (s--) {} return s; }')
        self.assertTrue(_matches(JsParser('function g(t) { while (t--); return t; }').parse(), template))

    def test_an_empty_statement_that_keeps_a_string_from_being_a_directive_is_part_of_the_form(self):
        strict = 'function F(s) { "use strict"; return this === s; }'
        sloppy = 'function F(s) { ; "use strict"; return this === s; }'
        behind = 'function F(s) { "a"; ; "use strict"; return this === s; }'
        for template, source, matched in (
            (strict, 'function g(t) { "use strict"; return this === t; }', True),
            (strict, 'function g(t) { "use strict"; ; return this === t; }', True),
            (strict, 'function g(t) { ; "use strict"; return this === t; }', False),
            (strict, 'function g(t) { ; ; "use strict"; return this === t; }', False),
            (sloppy, 'function g(t) { ; "use strict"; return this === t; }', True),
            (sloppy, 'function g(t) { ; ; "use strict"; return this === t; }', True),
            (sloppy, 'function g(t) { "use strict"; return this === t; }', False),
            (behind, 'function g(t) { "a"; ; "use strict"; return this === t; }', True),
            (behind, 'function g(t) { "a"; "use strict"; return this === t; }', False),
        ):
            with self.subTest(template=template, source=source):
                self.assertEqual(_matches(JsParser(source).parse(), Template(template)), matched)

    def test_an_empty_statement_ahead_of_a_string_no_directive_could_stand_at_is_no_part_of_the_form(self):
        template = Template('function F(s) { s++; "use strict"; { "use strict"; } return s; }')
        self.assertTrue(_matches(
            JsParser('function g(t) { t++; ; "use strict"; { ; "use strict"; } return t; }').parse(),
            template,
        ))

    def test_an_empty_statement_keeps_a_string_from_being_a_directive_of_an_inner_function(self):
        template = Template('function F(s) { return function () { "use strict"; return this === s; }; }')
        for source, matched in {
            'function g(t) { return function () { "use strict"; return this === t; }; }': True,
            'function g(t) { return function () { ; "use strict"; return this === t; }; }': False,
        }.items():
            with self.subTest(source):
                self.assertEqual(_matches(JsParser(source).parse(), template), matched)

    def test_a_string_that_is_no_directive_of_a_function_does_not_make_it_equal_a_strict_template(self):
        strict = Template('function F(s) { "use strict"; return this === s; }')
        sloppy = Template('function F(s) { ; "use strict"; return this === s; }')
        wrapper = 'function W() { W = function () {}; } g(1);'
        for source in (
            'function g(t) { ("use strict"); return this === t; }',
            'function g(t) { var q; "use strict"; return this === t; }',
            'function g(t) { ; var q; "use strict"; return this === t; }',
            'function g(t) { ; let q; "use strict"; return this === t; }',
            F'function g(t) {{ W(); "use strict"; return this === t; }} {wrapper}',
            F'function g(t) {{ ; W(); "use strict"; return this === t; }} {wrapper}',
        ):
            with self.subTest(source):
                self.assertFalse(_matches(JsParser(source).parse(), strict))
                self.assertTrue(_matches(JsParser(source).parse(), sloppy))

    def test_a_string_spelling_use_strict_with_an_escape_does_not_make_a_function_equal_a_strict_template(self):
        escaped = F'function g(t) {{ "use{chr(92)}x20strict"; return this === t; }}'
        self.assertFalse(_matches(
            JsParser(escaped).parse(),
            Template('function F(s) { "use strict"; return this === s; }'),
        ))

    def test_a_sequence_matches_its_parts_written_as_statements_wherever_a_list_holds_it(self):
        template = Template(
            'function F(s, u) { switch (s) { case 1: u++, s = u; break; } { u++, s = u; } return s; }'
        )
        for source, matched in {
            'function g(t, w) { switch (t) { case 1: w++; t = w; break; } { w++; t = w; } return t; }': True,
            'function g(t, w) { switch (t) { case 1: w++, t = w; break; } { w++, t = w; } return t; }': True,
            'function g(t, w) { switch (t) { case 1: t = w; w++; break; } { w++; t = w; } return t; }': False,
        }.items():
            with self.subTest(source):
                self.assertEqual(_matches(JsParser(source).parse(), template), matched)


SHUFFLED = Template(
    'function F(s, u) { s = s | 0; if (s === 1) { return "a"; } if (u === 2) { return "b"; }'
    ' if (s === u) { return "c"; } }',
    shuffled=Shuffle(1, 1),
)

SHUFFLED_STATEMENTS = {
    1: 'if (t === 1) { return "a"; }',
    2: 'if (w === 2) { return "b"; }',
    3: 'if (t === w) { return "c"; }',
}


REPEATED = Template(
    'function F(s, u) { s = s | 0; if (s === 1) { return "a"; } if (s === 1) { return "a"; }'
    ' if (u === 2) { return "b"; } }',
    shuffled=Shuffle(1, 1),
)


def _fit(body: str, template: Template = SHUFFLED) -> tuple[int, ...] | None:
    script = JsParser(F'function g(t, w) {{ {body} }}').parse()
    function = script.body[0]
    assert isinstance(function, JsFunctionDeclaration)
    found = match(build_semantic_model(script), function, [template], {})
    return None if found is None else found[1]


class TestTemplatesWithShuffledStatements(TestBase):

    def test_every_order_of_every_choice_holding_the_statement_always_written_matches(self):
        for count in range(1, 4):
            for positions in itertools.permutations(SHUFFLED_STATEMENTS, count):
                if 1 not in positions:
                    continue
                body = ' '.join(['t = t | 0;', *(SHUFFLED_STATEMENTS[p] for p in positions)])
                with self.subTest(positions):
                    self.assertEqual(_fit(body), (0, *positions))

    def test_a_choice_without_the_statement_always_written_does_not_match(self):
        self.assertIsNone(_fit(F't = t | 0; {SHUFFLED_STATEMENTS[2]} {SHUFFLED_STATEMENTS[3]}'))

    def test_a_statement_written_twice_does_not_match(self):
        self.assertIsNone(_fit(F't = t | 0; {SHUFFLED_STATEMENTS[1]} {SHUFFLED_STATEMENTS[1]}'))

    def test_a_statement_the_template_lacks_does_not_match(self):
        self.assertIsNone(_fit(F't = t | 0; {SHUFFLED_STATEMENTS[1]} if (t === 4) {{ return "d"; }}'))

    def test_the_statements_before_the_shuffled_ones_keep_their_place(self):
        self.assertIsNone(_fit(F'{SHUFFLED_STATEMENTS[1]} t = t | 0;'))

    def test_a_statement_the_template_holds_twice_matches_as_often_as_it_holds_it(self):
        once = SHUFFLED_STATEMENTS[1]
        other = SHUFFLED_STATEMENTS[2]
        self.assertEqual(_fit(F't = t | 0; {once}', REPEATED), (0, 1))
        self.assertEqual(_fit(F't = t | 0; {other} {once} {once}', REPEATED), (0, 3, 1, 2))
        self.assertIsNone(_fit(F't = t | 0; {once} {once} {once}', REPEATED))

    def test_a_template_whose_shuffled_statement_first_names_a_local_is_refused(self):
        template = Template(
            'function F(s) { var r; s = s | 0; if (s) { r = 1; } if (!s) { r = 2; } }',
            shuffled=Shuffle(1, 1),
        )
        with self.assertRaises(ValueError):
            template_form(template)

    def test_a_template_whose_shuffled_statement_declares_a_name_is_refused(self):
        template = Template(
            'function F(s) { s = s | 0; if (s) { var r = 1; return r; } }',
            shuffled=Shuffle(1, 1),
        )
        with self.assertRaises(ValueError):
            template_form(template)

    def test_a_minified_boolean_matches_the_literal_it_spells(self):
        for template, source, matched in (
            ('function F(s) { s.k = !0; }', 'function g(t) { t.k = true; }', True),
            ('function F(s) { s.k = true; }', 'function g(t) { t.k = !0; }', True),
            ('function F(s) { s.k = !1; }', 'function g(t) { t.k = false; }', True),
            ('function F(s) { s.k = !0; }', 'function g(t) { t.k = false; }', False),
            ('function F(s) { s.k = !2; }', 'function g(t) { t.k = true; }', False),
        ):
            with self.subTest(template=template, source=source):
                self.assertEqual(_matches(JsParser(source).parse(), Template(template)), matched)


def _rewritten(template: Template, rewrite: Callable[[JsScript], None]) -> Template:
    ast = JsParser(template.text).parse()
    rewrite(ast)
    return template._replace(text=JsSynthesizer().convert(ast))


def _split(ast: JsScript) -> None:
    JsSequenceStatementSplitting().visit(ast)


def _normalized(ast: JsScript) -> None:
    options = DeobfuscationOptions()
    _pipeline._groups['normalize'].run(ast, models=ModelCache(ast, options), options=options)


class TestEveryTemplateHasTheNormalFormItsTextIsRewrittenTo(TestBase):

    def test_every_template_has_the_normal_form_of_its_text_once_its_statements_are_split(self):
        self.assertEqual(
            {label: template_form(_rewritten(template, _split)) for label, template in EVERY_TEMPLATE.items()},
            {label: template_form(template) for label, template in EVERY_TEMPLATE.items()},
        )

    @pytest.mark.exhaustive
    @backlog
    def test_every_template_has_the_normal_form_of_its_text_once_the_normalize_group_ran(self):
        self.assertEqual(
            {label: template_form(_rewritten(template, _normalized)) for label, template in EVERY_TEMPLATE.items()},
            {label: template_form(template) for label, template in EVERY_TEMPLATE.items()},
        )
