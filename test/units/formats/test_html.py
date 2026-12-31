import inspect

from .. import TestUnitBase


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
                'html/body/1.p',
                'html/body/2.p',
                'html/body/3.p',
                'html/body/div',
                'html/body/div/div',
            ))
        )

    def test_extraction(self):
        self.assertEqual(
            str(self._TEST_DOCUMENT | self.load('1.p')),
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
            'html/20.alertset/alertdisplay/daid/html/body/a/1.form/select/option/option/option/option/option/option')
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
