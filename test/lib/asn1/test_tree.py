from __future__ import annotations

import tracemalloc

from Cryptodome.Util.asn1 import DerInteger, DerObject, DerSequence

from refinery.lib.asn1 import tree
from refinery.lib.asn1.tree import MAX_NODES, Budget, Extent, Extents, Node, Problem, damaged, parse

from ... import TestBase, lines_executed, opportunity
from ...units.formats import test_pkcs7
from ...units.pattern import test_carve_der

_Layout = tuple[int, int, int, int, int]


def _whole_by_tree(data: bytes, budget: int = MAX_NODES) -> dict[int, _Layout | None]:
    view = memoryview(data)
    rows: dict[int, _Layout | None] = {}
    for pos in range(len(data) + 1):
        node = parse(view, pos, budget=Budget(budget))
        rows[pos] = None if node is None or damaged(node) else (node.start, node.end, node.tag, node.body, node.stop)
    return rows


def _whole_by_extents(data: bytes, offsets: range | None = None, budget: int = MAX_NODES) -> dict[int, _Layout | None]:
    extents = Extents(memoryview(data), budget)
    rows: dict[int, _Layout | None] = {}
    for pos in range(len(data) + 1) if offsets is None else offsets:
        extent = extents.whole(pos)
        rows[pos] = None if extent is None else (extent.start, extent.end, extent.tag, extent.body, extent.stop)
    return dict(sorted(rows.items()))


def _work_asking_every_offset(data: bytes) -> int:
    def ask():
        extents = Extents(memoryview(data))
        for pos in range(len(data)):
            extents.whole(pos)
    return lines_executed(ask, tree)


def _nested(levels: int, indefinite: bool) -> bytes:
    if indefinite:
        return bytes.fromhex('3080') * levels + bytes.fromhex('0201ff') + bytes(2 * levels)
    element: DerObject = DerInteger(-1)
    for _ in range(levels):
        element = DerSequence([element])
    return element.encode()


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

    def test_extents_find_whole_elements_where_the_tree_reader_does_at_every_offset_of_real_messages(self):
        messages = {
            'signature': bytes(test_pkcs7.TestPKCS7.SIGNATURE1),
            'token': bytes(test_pkcs7.TestPKCS7.TIMESTAMP_TOKEN_BER),
            'streamed': bytes(test_carve_der.TestCarveDER.STREAMED_CMS),
        }
        for name, data in messages.items():
            with self.subTest(name):
                self.assertEqual(_whole_by_extents(data), _whole_by_tree(data))

    def test_extents_find_whole_elements_where_the_tree_reader_does_at_every_offset_of_damaged_messages(self):
        for name, data in (
            ('signature', bytes(test_pkcs7.TestPKCS7.SIGNATURE1)),
            ('token', bytes(test_pkcs7.TestPKCS7.TIMESTAMP_TOKEN_BER)),
        ):
            copies = {F'cut at {cut}': data[:cut] for cut in range(len(data) // 5, len(data), len(data) // 5)}
            for offset in range(len(data) // 7, len(data), len(data) // 3):
                for byte in (0x00, 0xFF, 0x80):
                    damaged_copy = bytearray(data)
                    damaged_copy[offset] = byte
                    copies[F'{byte:02x} at {offset}'] = bytes(damaged_copy)
            for label, copy in copies.items():
                with self.subTest(F'{name}, {label}'):
                    self.assertEqual(_whole_by_extents(copy), _whole_by_tree(copy))

    def test_extents_asked_at_decreasing_offsets_find_whole_elements_where_the_tree_reader_does(self):
        data = bytes(test_pkcs7.TestPKCS7.SIGNATURE1)
        self.assertEqual(_whole_by_extents(data, range(len(data), -1, -1)), _whole_by_tree(data))

    def test_extents_find_whole_elements_where_the_tree_reader_does_around_end_of_contents_markers(self):
        rows = [
            '3080 020101 020102 008100',
            '3080 020101 020102 008100 0000',
            '3080 020101 020102 00820000 00',
            '3080 3080 020101 020102 008100 0000',
            '300d 3080 020101 020102 008100',
            '3080 1f0000 0000',
            '000000 3080 020101 020101 008100 000000',
            '3080 3080 0000 0000 0000',
            '3004 0000 0500',
        ]
        for row in rows:
            with self.subTest(row):
                data = bytes.fromhex(row)
                self.assertEqual(_whole_by_extents(data), _whole_by_tree(data))

    def test_extents_find_one_hundred_levels_of_nesting_whole_and_one_hundred_and_one_levels_not(self):
        for indefinite in (False, True):
            for levels, whole in ((100, True), (101, False)):
                with self.subTest(indefinite=indefinite, levels=levels):
                    data = _nested(levels, indefinite)
                    found = _whole_by_extents(data)
                    self.assertEqual(found[0] is not None, whole)
                    self.assertEqual(found, _whole_by_tree(data))

    def test_extents_find_whole_elements_where_the_tree_reader_does_inside_nesting_too_deep_to_be_whole(self):
        for indefinite in (False, True):
            for levels in (102, 150):
                with self.subTest(indefinite=indefinite, levels=levels):
                    data = _nested(levels, indefinite)
                    self.assertEqual(_whole_by_extents(data), _whole_by_tree(data))

    def test_extents_asked_at_the_start_again_keep_little_memory_once_asked_at_the_end_again(self):
        data = bytes.fromhex('3080') + bytes.fromhex('020101') * 30_000 + bytes(2)
        last = len(data) - 1
        tracemalloc.start()
        try:
            extents = Extents(memoryview(data))
            for pos in (0, last, 0, last):
                extents.whole(pos)
            kept, _ = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(kept, 1 << 20)

    def test_extents_refuse_the_children_of_a_record_that_is_not_a_whole_element_of_their_input(self):
        record = Extents(memoryview(bytes.fromhex('3006 020101 020102'))).whole(0)
        assert record is not None
        extents = Extents(memoryview(bytes.fromhex('3007 020101 020102 ff')))
        with self.assertRaises(ValueError):
            list(extents.children(record))

    def test_extents_read_one_hundred_thousand_levels_of_nesting_in_little_memory(self):
        data = bytes.fromhex('3080') * 100_000 + bytes(200_000)
        tracemalloc.start()
        try:
            extents = Extents(memoryview(data))
            self.assertIsNone(extents.whole(0))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 16 << 20)

    def test_extents_asked_at_every_offset_of_many_small_elements_keep_little_memory(self):
        data = bytes.fromhex('3006020101020102') * 10_000
        tracemalloc.start()
        try:
            extents = Extents(memoryview(data))
            for pos in range(len(data)):
                extents.whole(pos)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 1 << 20)

    def test_the_work_of_extents_at_an_element_whose_first_child_claims_to_run_past_it_does_not_grow_with_the_input(self):
        def work(count: int) -> int:
            extents = Extents(memoryview(b'0' + b' ' * count))
            return lines_executed(lambda: extents.whole(0), tree)
        self.assertWorkDoesNotGrow(work, 100)

    @opportunity
    def test_the_work_of_extents_at_an_element_whose_child_of_indefinite_length_runs_past_it_does_not_grow_with_the_input(self):
        def work(count: int) -> int:
            extents = Extents(memoryview(bytes.fromhex('3004a0800500') + bytes.fromhex('0500') * count))
            return lines_executed(lambda: extents.whole(0), tree)
        self.assertWorkDoesNotGrow(work, 100)

    def test_extents_with_a_budget_of_elements_find_whole_elements_where_the_tree_reader_does(self):
        rows = [
            '3014' + '0500' * 10,
            '3080' + '0500' * 10 + '0000',
            '3080 3006 0500 0500 0500 0000',
            '3008 3006 0500 0500 0500',
        ]
        for row in rows:
            data = bytes.fromhex(row)
            for budget in range(14):
                with self.subTest(row, budget=budget):
                    self.assertEqual(_whole_by_extents(data, budget=budget), _whole_by_tree(data, budget))

    def test_extents_find_a_whole_element_after_one_with_more_elements_than_the_budget(self):
        data = bytes.fromhex('3014' + '0500' * 10 + '3006020101020102')
        extents = Extents(memoryview(data), 6)
        self.assertIsNone(extents.whole(0))
        self.assertEqual(extents.whole(22), Extent(22, 30, tree.packed_tag(0, True, 16), 24, 30))

    def test_extents_refuse_a_budget_above_the_most_elements_the_tree_reader_reads(self):
        with self.assertRaises(ValueError):
            Extents(memoryview(bytes(2)), MAX_NODES + 1)

    def test_the_children_of_a_whole_element_are_the_children_that_the_tree_reader_reads(self):
        def layout(element: Node | Extent) -> _Layout:
            return element.start, element.end, element.tag, element.body, element.stop
        data = bytes(test_pkcs7.TestPKCS7.SIGNATURE1)
        root = parse(memoryview(data))
        assert root is not None
        extents = Extents(memoryview(data))
        whole = extents.whole(0)
        assert whole is not None
        pairs: list[tuple[Node, Extent]] = [(root, whole)]
        count = 0
        while pairs:
            node, extent = pairs.pop()
            children = list(extents.children(extent))
            self.assertEqual([layout(child) for child in children], [layout(child) for child in node.children or ()])
            pairs.extend(zip(node.children or (), children))
            count += 1
        self.assertGreater(count, 500)

    def test_the_work_of_extents_grows_linearly_on_chains_of_elements_that_merge(self):
        def work(count: int) -> int:
            end = 9 * count - 1
            return _work_asking_every_offset(b''.join(
                bytes.fromhex('04073083') + (end - 9 * index - 7).to_bytes(3, 'big') + bytes.fromhex('0500')
                for index in range(count)
            ))
        self.assertWorkGrowsLinearly(work, 100)

    def test_the_work_of_extents_grows_linearly_on_sequences_claiming_more_than_the_input(self):
        def work(count: int) -> int:
            return _work_asking_every_offset(bytes.fromhex('0406308227000500') * count)
        self.assertWorkGrowsLinearly(work, 50)

    def test_the_work_of_extents_grows_linearly_on_a_list_of_elements(self):
        def work(count: int) -> int:
            return _work_asking_every_offset(bytes.fromhex('3083') + (3 * count).to_bytes(3, 'big') + bytes.fromhex('020101') * count)
        self.assertWorkGrowsLinearly(work, 300)

    def test_the_work_of_extents_grows_linearly_on_hex_text(self):
        text = bytes(test_pkcs7.TestPKCS7.SIGNATURE1).hex().encode()

        def work(count: int) -> int:
            return _work_asking_every_offset(text[:count])
        self.assertWorkGrowsLinearly(work, 1000)

    def test_the_work_of_extents_grows_linearly_on_nesting(self):
        def work(count: int) -> int:
            return _work_asking_every_offset(bytes.fromhex('3080') * count + bytes(2 * count))
        self.assertWorkGrowsLinearly(work, 250)
