from __future__ import annotations

from Cryptodome.Util.asn1 import DerObject

from refinery.lib.asn1 import tree
from refinery.lib.asn1.tree import Budget, Node, Problem, parse

from ... import TestBase, lines_executed
from ...units.formats import test_pkcs7


def _read(hex_input: str) -> Node:
    node = parse(memoryview(bytes.fromhex(hex_input)))
    assert node is not None
    return node


def _layout(node: Node) -> tuple[int, int, int, int]:
    return node.start, node.head, node.size, node.tail


def _children(node: Node) -> list[Node]:
    assert node.children is not None
    return node.children


def _nodes(root: Node):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(node.children or ())


class TestTree(TestBase):

    def test_definite_lengths_give_each_element_its_offsets(self):
        root = _read('3006020101020102')
        self.assertEqual((root.tag_class, root.constructed, root.number), (0, True, 16))
        self.assertEqual(_layout(root), (0, 2, 6, 0))
        self.assertEqual([_layout(child) for child in _children(root)], [(2, 2, 1, 0), (5, 2, 1, 0)])
        self.assertEqual(root.end, 8)

    def test_a_high_tag_number_is_read(self):
        node = _read('df210142')
        self.assertEqual((node.tag_class, node.constructed, node.number), (3, False, 33))
        self.assertEqual(_layout(node), (0, 3, 1, 0))

    def test_a_tag_number_of_four_continuation_bytes_is_read(self):
        node = _read('9f87ffffff7f00')
        self.assertEqual((node.tag_class, node.number, node.head), (2, 0x7FFFFFFF, 7))
        self.assertIsNone(node.problem)

    def test_a_tag_number_of_five_continuation_bytes_is_marked(self):
        self.assertIs(_read('9f81808080800100').problem, Problem.TAG_TOO_LONG)

    def test_a_length_of_eight_bytes_is_read(self):
        node = _read('0488000000000000000141')
        self.assertEqual(_layout(node), (0, 10, 1, 0))
        self.assertIsNone(node.problem)

    def test_a_length_of_nine_bytes_is_marked(self):
        self.assertIs(_read('048900000000000000000141').problem, Problem.LENGTH_TOO_LONG)

    def test_indefinite_lengths_end_at_their_end_of_contents(self):
        root = _read('3080308002010100000000')
        inner, = _children(root)
        integer, = _children(inner)
        self.assertEqual(_layout(root), (0, 2, 7, 2))
        self.assertEqual(_layout(inner), (2, 2, 3, 2))
        self.assertEqual(_layout(integer), (4, 2, 1, 0))
        self.assertEqual(root.end, 11)

    def test_a_child_longer_than_its_parent_is_cut_at_the_parent_end_and_marked(self):
        root = _read('3006020101020405')
        first, second = _children(root)
        self.assertIsNone(root.problem)
        self.assertIsNone(first.problem)
        self.assertIs(second.problem, Problem.CUT)
        self.assertEqual(_layout(second), (5, 2, 1, 0))
        self.assertEqual(root.end, 8)

    def test_a_header_cut_at_the_end_of_its_parent_is_marked_after_what_came_before(self):
        root = _read('30040201011f')
        first, second = _children(root)
        self.assertIsNone(root.problem)
        self.assertIsNone(first.problem)
        self.assertIs(second.problem, Problem.TRUNCATED_TAG)

    def test_headers_cut_at_the_end_of_the_input_are_marked(self):
        rows = {
            '1f'     : Problem.TRUNCATED_TAG,
            '1f81'   : Problem.TRUNCATED_TAG,
            '30'     : Problem.TRUNCATED_LENGTH,
            '3082'   : Problem.TRUNCATED_LENGTH,
            '308201' : Problem.TRUNCATED_LENGTH,
        }
        for hex_input, problem in rows.items():
            with self.subTest(hex_input):
                self.assertIs(_read(hex_input).problem, problem)

    def test_an_end_of_contents_marker_inside_definite_contents_is_marked(self):
        root = _read('300400000200')
        self.assertIs(_children(root)[0].problem, Problem.EOC_IN_DEFINITE)

    def test_elements_after_an_end_of_contents_marker_inside_definite_contents_are_read(self):
        children = _children(_read('300a 0000 0c0448494445 0500'))
        self.assertEqual([_layout(child) for child in children], [(2, 2, 0, 0), (4, 2, 4, 0), (10, 2, 0, 0)])
        self.assertEqual([child.problem for child in children], [Problem.EOC_IN_DEFINITE, None, None])

    def test_an_indefinite_length_on_a_primitive_is_marked(self):
        self.assertIs(_read('048041420000').problem, Problem.INDEFINITE_PRIMITIVE)

    def test_indefinite_contents_without_their_end_are_marked_and_keep_what_was_read(self):
        root = _read('3080020101')
        self.assertIs(root.problem, Problem.MISSING_EOC)
        self.assertEqual([_layout(child) for child in _children(root)], [(2, 2, 1, 0)])

    def test_a_zero_tag_with_a_zero_length_in_long_form_does_not_end_indefinite_contents(self):
        root = _read('3080 020101 020102 008100')
        self.assertIs(root.problem, Problem.MISSING_EOC)
        self.assertEqual([_layout(child) for child in _children(root)], [(2, 2, 1, 0), (5, 2, 1, 0), (8, 3, 0, 0)])

    def test_indefinite_contents_holding_a_zero_tag_with_a_zero_length_in_long_form_close_at_their_marker(self):
        root = _read('3080 020101 020102 008100 0000')
        self.assertIsNone(root.problem)
        self.assertEqual(_layout(root), (0, 2, 9, 2))
        self.assertEqual([_layout(child) for child in _children(root)], [(2, 2, 1, 0), (5, 2, 1, 0), (8, 3, 0, 0)])
        self.assertEqual([child.problem for child in _children(root)], [None, None, None])

    def test_a_zero_tag_number_in_high_tag_form_does_not_end_indefinite_contents(self):
        root = _read('3080 1f0000 0000')
        self.assertIsNone(root.problem)
        self.assertEqual(_layout(root), (0, 2, 3, 2))
        self.assertEqual([_layout(child) for child in _children(root)], [(2, 3, 0, 0)])

    def test_the_tree_reads_every_header_starting_with_any_two_bytes_as_the_header_rule_reads_it(self):
        disagreements = []
        for first in range(0x100):
            for second in range(0x100):
                view = memoryview(bytes((first, second)) + bytes(0x80))
                tag, head, size, marker, problem = tree._header(view, 0, len(view))
                node = parse(view)
                assert node is not None
                if marker:
                    problem = Problem.EOC_IN_DEFINITE
                if size < 0 or problem is not None:
                    size = node.size
                if (node.tag, node.head, node.size, node.problem) != (tag, head, size, problem):
                    disagreements.append(F'{first:02x}{second:02x}')
        self.assertEqual(disagreements, [])

    def test_the_header_rule_takes_exactly_two_zero_bytes_as_an_end_of_contents_marker(self):
        markers = []
        for header in ('0000', '008100', '00820000', '1f0000', '2000', '0080', '00'):
            view = memoryview(bytes.fromhex(header))
            if tree._header(view, 0, len(view))[3]:
                markers.append(header)
        self.assertEqual(markers, ['0000'])

    def test_nesting_beyond_one_hundred_levels_is_marked_without_exhausting_the_stack(self):
        node = parse(memoryview(bytes.fromhex('3080') * 500 + bytes(1000)))
        assert node is not None
        while node.children:
            node = node.children[0]
        self.assertEqual(node.depth, 100)
        self.assertIs(node.problem, Problem.TOO_DEEP)

    def test_reading_stops_at_the_node_budget_and_marks_the_rest(self):
        root = parse(memoryview(bytes.fromhex('3014' + '0500' * 10)), budget=Budget(6))
        assert root is not None
        *read, marker = _children(root)
        self.assertEqual(1 + len(read), 6)
        self.assertIs(marker.problem, Problem.BUDGET)
        self.assertEqual(marker.end, root.end)

    def test_offsets_agree_with_an_independent_der_decoder(self):
        data = bytes(test_pkcs7.TestPKCS7.SIGNATURE1)
        root = parse(memoryview(data))
        assert root is not None
        count = 0
        for node in _nodes(root):
            element = data[node.start:node.end]
            decoded = DerObject().decode(element)
            self.assertIsNone(node.problem)
            self.assertEqual(decoded.encode(), element)
            self.assertEqual(decoded.payload, data[node.body:node.stop])
            count += 1
        self.assertGreater(count, 500)

    def test_damaged_copies_of_a_signature_read_without_error_and_children_stay_inside_their_parent(self):
        data = bytes(test_pkcs7.TestPKCS7.SIGNATURE1)
        copies = [data[:cut] for cut in range(1, len(data), 37)]
        for offset in range(0, len(data), len(data) // 16):
            for byte in (0x00, 0xFF, 0x80):
                damaged = bytearray(data)
                damaged[offset] = byte
                copies.append(bytes(damaged))
        for copy in copies:
            root = parse(memoryview(copy))
            assert root is not None
            self.assertLessEqual(root.end, len(copy))
            for node in _nodes(root):
                for child in node.children or ():
                    self.assertGreaterEqual(child.start, node.body)
                    self.assertLessEqual(child.end, node.stop)

    def test_the_work_of_reading_grows_linearly_with_the_input(self):
        def work(count: int) -> int:
            view = memoryview(bytes.fromhex('3083') + (3 * count).to_bytes(3, 'big') + bytes.fromhex('020101') * count)
            return lines_executed(lambda: parse(view), tree)
        self.assertWorkGrowsLinearly(work, 1000)

    def test_the_work_of_reading_a_long_tag_number_does_not_grow_with_its_length(self):
        def work(count: int) -> int:
            view = memoryview(bytes.fromhex('1f') + bytes.fromhex('81') * count + bytes.fromhex('0100'))
            return lines_executed(lambda: parse(view), tree)
        self.assertWorkDoesNotGrow(work, 100)
