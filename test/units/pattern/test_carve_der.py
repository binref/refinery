import base64

from refinery.lib.asn1 import reader, tree
from refinery.lib.asn1.tree import parse
from refinery.units.pattern import carve_der

from ... import lines_executed
from .. import TestUnitBase
from ..formats import test_pkcs7
from . import DER_SEQUENCE


class TestCarveDER(TestUnitBase):

    def test_carve_simple_sequence(self):
        unit = self.load()
        # DER-encoded SEQUENCE containing two INTEGERs: 1 and 2
        der = DER_SEQUENCE
        data = b'\x00\x00' + der + b'\x00\x00'
        results = data | unit | []
        self.assertListEqual(results, [der])

    def test_no_der_found(self):
        unit = self.load()
        data = b'Just plain text without any DER sequences'
        results = data | unit | []
        self.assertEqual(len(results), 0)

    def test_skip_null_length(self):
        unit = self.load()
        # 0x30 followed by 0x00 should be skipped
        data = b'\x30\x00rest of data'
        results = data | unit | []
        self.assertEqual(len(results), 0)

    def test_reports_the_span_of_the_carved_sequence(self):
        for padding in (1, 3, 37, 200):
            with self.subTest(padding=padding):
                data = bytes(padding) + DER_SEQUENCE
                result, = data | self.load() | []
                start, end = result['start'], result['end']
                self.assertEqual((start, end), (padding, padding + len(DER_SEQUENCE)))
                self.assertEqual(data[start:end], result)

    def test_reports_the_position_of_each_of_two_sequences(self):
        data = bytes(10) + DER_SEQUENCE + bytes(5) + DER_SEQUENCE
        results = data | self.load() | []
        self.assertEqual(len(results), 2)
        self.assertListEqual(
            [result['start'] for result in results],
            [10, 10 + len(DER_SEQUENCE) + 5])

    def test_a_streamed_cms_message_is_carved_whole(self):
        data = bytes(10) + self.STREAMED_CMS + bytes(10)
        self.assertListEqual(data | self.load() | [], [self.STREAMED_CMS])

    def test_a_sequence_holding_an_end_of_contents_marker_is_not_carved(self):
        data = bytes(3) + bytes.fromhex('30050201010000') + bytes(3)
        self.assertListEqual(data | self.load() | [], [])

    def test_a_sequence_whose_child_runs_past_its_end_is_not_carved(self):
        data = bytes(3) + bytes.fromhex('3006020101020405') + bytes(3)
        self.assertListEqual(data | self.load() | [], [])

    def test_a_sequence_holding_several_elements_below_a_tagged_wrapper_is_carved_whole(self):
        rows = [
            '300a a008 3006020101020102',
            '3008 a006020101020102',
            '3008 6106020101020102',
        ]
        for encoded in rows:
            with self.subTest(encoded):
                sequence = bytes.fromhex(encoded)
                data = bytes(4) + sequence + bytes(4)
                self.assertListEqual(data | self.load() | [], [sequence])

    def test_a_sequence_holding_one_element_below_a_tagged_wrapper_is_not_carved(self):
        data = bytes(4) + bytes.fromhex('3005 a003020101') + bytes(4)
        self.assertListEqual(data | self.load() | [], [])

    def test_a_signature_longer_than_ten_kilobytes_is_carved_whole(self):
        data = bytes(test_pkcs7.TestPKCS7.SIGNATURE1)
        root = parse(memoryview(data))
        assert root is not None
        signature = data[:root.end]
        self.assertGreater(len(signature), 10_000)
        data = bytes(5) + signature + bytes(5)
        self.assertEqual((data | self.load() | [])[0], signature)

    def test_the_work_of_carving_grows_linearly_with_the_input(self):
        def work(count: int) -> int:
            data = bytes.fromhex('0406308227000500') * count
            return lines_executed(lambda: data | self.load() | [], carve_der, tree, reader)
        self.assertWorkGrowsLinearly(work, 50)

    def test_the_work_of_carving_grows_linearly_on_chains_of_elements_that_merge(self):
        def work(count: int) -> int:
            end = 9 * count - 1
            data = b''.join(
                bytes.fromhex('04073083') + (end - 9 * index - 7).to_bytes(3, 'big') + bytes.fromhex('0500')
                for index in range(count)
            )
            return lines_executed(lambda: data | self.load() | [], carve_der, tree, reader)
        self.assertWorkGrowsLinearly(work, 100)

    STREAMED_CMS = base64.b64decode(
        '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'
    )
