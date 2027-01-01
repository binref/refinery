import time

from .. import TestUnitBase
from . import RTF_DOCUMENT


class TestCarveRTF(TestUnitBase):

    def test_carve_simple_rtf(self):
        unit = self.load()
        rtf = b'{\\rtf1\\ansi Hello World}'
        data = b'GARBAGE' + rtf + b'MORE GARBAGE'
        results = data | unit | []
        self.assertEqual(len(results), 1)
        self.assertEqual(bytes(results[0]), rtf)

    def test_carve_nested_rtf(self):
        unit = self.load()
        rtf = b'{\\rtf1\\ansi {\\b Bold} text}'
        data = b'PREFIX' + rtf + b'SUFFIX'
        results = data | unit | []
        self.assertEqual(len(results), 1)
        self.assertEqual(bytes(results[0]), rtf)

    def test_no_rtf_found(self):
        unit = self.load()
        data = b'This is just plain text with no RTF content.'
        results = data | unit | []
        self.assertEqual(len(results), 0)

    def test_multiple_rtf_documents(self):
        unit = self.load()
        rtf1 = b'{\\rtf1 first}'
        rtf2 = b'{\\rtf1 second}'
        data = rtf1 + b'BETWEEN' + rtf2
        results = data | unit | []
        self.assertEqual(len(results), 2)

    def test_reports_the_span_of_the_carved_document(self):
        for padding in (1, 3, 37, 200):
            with self.subTest(padding=padding):
                data = bytes(padding) + RTF_DOCUMENT
                result, = data | self.load() | []
                start, end = result['start'], result['end']
                self.assertEqual((start, end), (padding, padding + len(RTF_DOCUMENT)))
                self.assertEqual(bytes(data[start:end]), bytes(result))

    def test_reports_the_position_of_each_of_two_documents(self):
        data = bytes(10) + RTF_DOCUMENT + bytes(5) + RTF_DOCUMENT
        results = data | self.load() | []
        self.assertEqual(len(results), 2)
        self.assertListEqual(
            [result['start'] for result in results],
            [10, 10 + len(RTF_DOCUMENT) + 5])

    def test_document_behind_one_that_is_not_closed_is_carved(self):
        data = BR'{\rtf1 cut off ... {\rtf1 complete}'
        self.assertListEqual(data | self.load() | [bytes], [BR'{\rtf1 complete}'])

    def test_escaped_braces_are_not_counted(self):
        data = BR'{\rtf1 a brace \} in the text} tail'
        self.assertListEqual(data | self.load() | [bytes], [BR'{\rtf1 a brace \} in the text}'])

    def test_escaped_backslash_before_brace_does_not_escape_the_brace(self):
        data = BR'{\rtf1 a backslash \\} tail'
        self.assertListEqual(data | self.load() | [bytes], [BR'{\rtf1 a backslash \\}'])

    def test_document_directly_behind_a_backslash_is_carved(self):
        data = BR'C:\temp\{\rtf1 complete} tail'
        self.assertListEqual(data | self.load() | [bytes], [BR'{\rtf1 complete}'])

    def test_many_documents_that_are_not_closed_do_not_stall_the_search(self):
        data = BR'{\rtf1 cut off ' * 4_000 +BR'{\rtf1 complete}'
        start = time.perf_counter()
        self.assertListEqual(data | self.load() | [bytes], [BR'{\rtf1 complete}'])
        self.assertLess(time.perf_counter() - start, 5)
