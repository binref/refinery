import inspect

from .. import TestUnitBase
from ... import backlog, fastest_processor_time

from refinery.lib.frame import Chunk


class TestHTMLExtractor(TestUnitBase):

    _TEST_DOCUMENT = inspect.cleandoc(
        """
        <html>
            <head>
                <title>Test &nbsp;</title>
                <script>alert(9)</script>
                <woober oink=9 />
            </head>
            <body>
                <p>Paragraph 1 &#62; &#x3E;</p>
                <p>Paragraph 2</p>
                <p>Paragraph 3</p>
                <div><div>Half-Open
            </body>
            </div>
        </html>
        """
    ).encode('utf8')

    _TEST_TABLES = inspect.cleandoc(
        """
        <html>
            <body>
                <table>
                    <tr><td>A</td><td>B</td></tr>
                    <tr><td><b>C</b></td><td>D</td></tr>
                </table>
                <table>
                    <tr><td>E</td><td>F</td></tr>
                </table>
            </body>
        </html>
        """
    ).encode('utf8')

    def test_id(self):
        from refinery.lib.id import get_text_format, is_likely_htm, Fmt
        self.assertEqual(get_text_format(self._TEST_DOCUMENT), Fmt.HTM)
        self.assertTrue(is_likely_htm(self._TEST_DOCUMENT))

    def test_listing(self):
        listing = str(self._TEST_DOCUMENT | self.load('-l', '??*'))
        self.assertEqual(
            listing,
            '\n'.join((
                'html',
                'html/head',
                'html/head/title',
                'html/head/script',
                'html/head/woober',
                'html/body',
                'html/body/p/1',
                'html/body/p/2',
                'html/body/p/3',
                'html/body/div',
                'html/body/div/div',
            ))
        )

    def test_extraction(self):
        self.assertEqual(
            str(self._TEST_DOCUMENT | self.load('p/1')),
            'Paragraph 1 &#62; &#x3E;'
        )

    def test_extraction_outer(self):
        result = str(self._TEST_DOCUMENT | self.load('head', outer=True))
        self.assertEqual(
            result,
            '\n'.join((
                '    <head>',
                '        <title>Test &nbsp;</title>',
                '        <script>alert(9)</script>',
                '        <woober oink=9 />',
                '    </head>',
            ))
        )

    def test_javascript_regression(self):
        data = self.download_sample('5775dd79d6529e77182ceccb5f0a1d9d22d4884017df41dade409caf6471e48f')
        pipe = self.load_pipeline('loop 8 xthtml[script]:csd[string]:url | cmdarg | dps1 | xtp url')
        self.assertEqual(
            data | pipe | str,
            'http'':/''/198.46.178''.''151/65/seethebesthtingswithmewhichgivegreatoutputofmegood.tIF'
        )

    def test_html_esque_file(self):
        data = self.download_sample('6c2d7ceefc1d5518e2807525a815be7b1798552792ec9649bf10d8fb1c0d9e8e')
        test = data | self.load() | {'path': ...}
        path = max(test, key=len)
        self.assertEqual(str(path),
            'html/alertset/20/alertdisplay/daid/html/body/a/form/1/select/option/option/option/option/option/option')
        self.assertEqual(len(test), 1127)

    def test_paths_do_not_depend_on_whitespace_in_front_of_the_html_element(self):
        for document in (
            B'<!DOCTYPE html><html><head></head><body></body></html>',
            B'<!DOCTYPE html>\n<html><head></head><body></body></html>',
            B'\n<html><head></head><body></body></html>',
            B'  <html><head></head><body></body></html>',
        ):
            self.assertEqual(document | self.load(list=True) | [str], ['html', 'html/head', 'html/body'])

    def test_text_in_front_of_the_first_tag_is_not_part_of_its_outer_html(self):
        self.assertEqual(B'hello <b>x</b>' | self.load('b', outer=True) | str, '<b>x</b>')

    def test_void_elements_are_not_given_an_end_tag(self):
        self.assertEqual(B'<p>a<br>b</p>' | self.load('p') | str, 'a<br>b')

    def test_wbr_is_a_void_element(self):
        self.assertEqual(B'a<wbr>b<i>c</i>' | self.load(list=True) | [str], ['html', 'html/wbr', 'html/i'])

    def test_repeated_elements_are_numbered_on_every_level(self):
        self.assertEqual(self._TEST_TABLES | self.load(list=True) | [str], [
            'html',
            'html/body',
            'html/body/table/1',
            'html/body/table/1/tr/1',
            'html/body/table/1/tr/1/td/1',
            'html/body/table/1/tr/1/td/2',
            'html/body/table/1/tr/2',
            'html/body/table/1/tr/2/td/1',
            'html/body/table/1/tr/2/td/1/b',
            'html/body/table/1/tr/2/td/2',
            'html/body/table/2',
            'html/body/table/2/tr',
            'html/body/table/2/tr/td/1',
            'html/body/table/2/tr/td/2',
        ])

    def test_elements_of_a_damaged_document_are_numbered_like_those_of_an_intact_one(self):
        for ending in ('<div>x</div></body></html>', '<div>x', '<div>x</body>'):
            with self.subTest(ending=ending):
                document = F'<html><body><p>a<i>1</i><i>2</i></p><p>b</p>{ending}'.encode('utf8')
                self.assertEqual(document | self.load(list=True) | [str], [
                    'html',
                    'html/body',
                    'html/body/p/1',
                    'html/body/p/1/i/1',
                    'html/body/p/1/i/2',
                    'html/body/p/2',
                    'html/body/div',
                ])

    def test_a_pattern_selects_every_element_whose_numbers_it_leaves_out(self):
        for pattern, goal in {
            'td'             : ['A', 'B', '<b>C</b>', 'D', 'E', 'F'],
            'tr/td'          : ['A', 'B', '<b>C</b>', 'D', 'E', 'F'],
            'table/1/tr/td'  : ['A', 'B', '<b>C</b>', 'D'],
            'tr/2/td'        : ['<b>C</b>', 'D'],
            'tr/2/td/1'      : ['<b>C</b>'],
            'table/2/tr/td'  : ['E', 'F'],
            '*/td/2'         : ['B', 'D', 'F'],
        }.items():
            with self.subTest(pattern=pattern):
                self.assertEqual(self._TEST_TABLES | self.load(pattern) | [str], goal)

    def test_numbers_can_be_left_out_of_an_exact_pattern(self):
        for pattern, goal in {
            'html/body/table/tr/td'     : ['A', 'B', '<b>C</b>', 'D', 'E', 'F'],
            'html/body/table/1/tr/2/td' : ['<b>C</b>', 'D'],
        }.items():
            with self.subTest(pattern=pattern):
                self.assertEqual(self._TEST_TABLES | self.load(pattern, exact=True) | [str], goal)

    def test_an_exclusion_without_numbers_excludes_every_numbered_element(self):
        document = B'<html><p>a</p><p>b</p><i>c</i></html>'
        self.assertEqual(document | self.load(exclude=['p'], list=True) | [str], ['html', 'html/i'])

    def test_numbers_can_be_left_out_when_paths_are_joined(self):
        document = Chunk(B'<html><p>a</p><p>b</p><i>c</i></html>', meta={'path': 'pages/1'})
        unit = self.load('pages/1/html/p', join_path=True, exact=True, list=True)
        self.assertEqual(document | unit | [str], ['pages/1/html/p/1', 'pages/1/html/p/2'])

    def test_patterns_are_answered_within_a_second_for_deeply_nested_repeated_elements(self):
        document = B'<html>' + B'<p></p><p>x' * 400 + B'<i></i></html>'
        for pattern, count in {
            'nothing'       : 0,
            'p/2/p/2/p/3'   : 0,
            'p/*/i'         : 1,
            'p/2/p/2/p/2/p' : 794,
        }.items():
            with self.subTest(pattern=pattern):
                unit = self.load(pattern, list=True)
                self.assertEqual(len(document | unit | []), count)
                self.assertLess(fastest_processor_time([lambda: document | unit | []]), 1)

    @backlog
    def test_regular_expressions_are_answered_within_a_second_for_deeply_nested_repeated_elements(self):
        document = B'<html>' + B'<p></p><p>x' * 400 + B'</html>'
        unit = self.load('nothing', list=True, regex=True)
        self.assertLess(fastest_processor_time([lambda: document | unit | []]), 1)

    def test_an_attribute_named_tag_does_not_name_the_element(self):
        document = B'<html><p tag="x">a</p></html>'
        self.assertEqual(document | self.load(list=True) | [str], ['html', 'html/p'])
