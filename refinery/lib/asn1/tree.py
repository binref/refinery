"""
Reads BER and DER encoded bytes into a tree of `Node` objects that record where each element sits in
the input. Reading never raises: an element whose bytes are damaged is kept and carries a `Problem`,
and reading continues wherever the bytes allow. Bounds on tag numbers, lengths, depth and the number
of elements keep the cost linear in the size of the input.
"""
from __future__ import annotations

import enum

from typing import NamedTuple

MAX_TAG_BYTES = 4
"""
The most continuation bytes that a tag number may have after its first byte.
"""
MAX_LENGTH_BYTES = 8
"""
The most bytes that a length in long form may have.
"""
MAX_DEPTH = 100
"""
The depth below which no constructed element is read.
"""
MAX_NODES = 1_000_000
"""
The most elements that are read from one input, including declared contents.
"""

TAG_CLASS_NAMES = ('universal', 'application', 'context', 'private')


class Problem(enum.Enum):
    """
    What can be wrong with an element: with its header or its place in the input, with the value
    its contents encode, or with its place in a schema.
    """
    TRUNCATED_TAG = 'truncated tag'
    TAG_TOO_LONG = 'tag number too long'
    TRUNCATED_LENGTH = 'truncated length'
    LENGTH_TOO_LONG = 'length too long'
    CUT = 'contents cut at the end of the parent'
    EOC_IN_DEFINITE = 'end of contents inside definite contents'
    INDEFINITE_PRIMITIVE = 'indefinite length on a primitive'
    MISSING_EOC = 'missing end of contents'
    TOO_DEEP = 'too deep'
    BUDGET = 'node budget exhausted'
    LENGTH_CONFLICT = 'length disagrees with contents'
    BOOLEAN_SIZE = 'BOOLEAN not one byte'
    EMPTY_INTEGER = 'empty INTEGER'
    NULL_CONTENTS = 'NULL with contents'
    BAD_OID = 'malformed OBJECT IDENTIFIER'
    BAD_BIT_STRING = 'malformed BIT STRING'
    UNDECODABLE = 'string its encoding cannot decode'
    MALFORMED_TIME = 'malformed time'
    BAD_PIECE = 'piece of a constructed string of another type'
    CONSTRUCTED_PRIMITIVE = 'constructed encoding of a primitive type'
    PRIMITIVE_CONSTRUCTED = 'primitive encoding of a constructed type'
    FIELD_MISSING = 'field missing'
    UNEXPECTED_ELEMENT = 'element that fits no field'
    ELEMENT_OF_ANOTHER_TYPE = 'element of another type'
    NO_ALTERNATIVE = 'element that fits no alternative'
    EXPLICIT_COUNT = 'explicit tag around other than one element'
    NOT_ONE_ELEMENT = 'declared contents that are not one element'


CUT_PROBLEMS = frozenset({
    Problem.TRUNCATED_TAG,
    Problem.TRUNCATED_LENGTH,
    Problem.CUT,
})
"""
The problems of an element that runs past the end of its parent.
"""


def packed_tag(tag_class: int, constructed: bool, number: int) -> int:
    """
    The tag of an element as `Node.tag` stores it.
    """
    return number << 3 | tag_class << 1 | int(constructed)


class Budget:
    """
    The number of elements that may still be read from one input.
    """
    __slots__ = 'left',

    def __init__(self, left: int = MAX_NODES):
        self.left = left


class Node:
    """
    One element of the input: its tag, where it starts, the length of its header, the length of
    its contents, and the length of its end-of-contents marker (2 for an indefinite length that
    was closed, 0 otherwise). Constructed elements that were read have their children; primitive
    elements have none. The `depth` of the outermost element is zero. An element whose bytes are
    damaged has a `problem`. The flag `conflict` is set when the last child of one of the children
    runs past the end of that child, so that its length disagrees with its contents. What was read
    from contents that a schema declares to hold an encoding is kept in `declared`.
    """
    __slots__ = (
        'tag',
        'start',
        'head',
        'size',
        'tail',
        'children',
        'problem',
        'depth',
        'conflict',
        'declared',
    )

    def __init__(
        self,
        tag: int,
        start: int,
        head: int,
        size: int,
        tail: int,
        children: list[Node] | None,
        problem: Problem | None,
        depth: int,
    ):
        self.tag = tag
        self.start = start
        self.head = head
        self.size = size
        self.tail = tail
        self.children = children
        self.problem = problem
        self.depth = depth
        self.conflict = False
        self.declared: Contents | None = None

    @property
    def tag_class(self) -> int:
        return self.tag >> 1 & 3

    @property
    def constructed(self) -> bool:
        return bool(self.tag & 1)

    @property
    def number(self) -> int:
        return self.tag >> 3

    @property
    def body(self) -> int:
        """
        The offset where the contents start.
        """
        return self.start + self.head

    @property
    def stop(self) -> int:
        """
        The offset where the contents end.
        """
        return self.start + self.head + self.size

    @property
    def end(self) -> int:
        """
        The offset where the element ends.
        """
        return self.start + self.head + self.size + self.tail

    def __repr__(self):
        return (
            F'<{TAG_CLASS_NAMES[self.tag_class]}-{self.number} at {self.start}: '
            F'{self.head}+{self.size}+{self.tail}{F" {self.problem.value}" if self.problem else ""}>'
        )


class Contents(NamedTuple):
    """
    The element that the contents of a string element hold after `skip` leading bytes, or `None`
    unless they hold exactly one whole element, and the buffer that its offsets refer to. The
    contents of a constructed string are its pieces joined in a buffer of their own; `pieces` then
    gives where each piece starts in that buffer and in the buffer of the string.
    """
    skip: int
    buffer: memoryview
    element: Node | None
    pieces: tuple[list[int], list[int]] | None


def _header(view: memoryview, pos: int, end: int) -> tuple[int, int, int, bool, Problem | None]:
    """
    Reads the header of the element at `pos` within the input up to `end`. Returns the tag as
    `Node.tag` stores it, the length of the header, the length of the contents (-1 for an
    indefinite length), whether the header is an end-of-contents marker, which it is exactly when
    it is the two bytes `00 00`, and the problem that the header alone decides. The tag is zero
    when the tag itself is damaged.
    """
    start = pos
    first = view[pos]
    pos += 1
    number = first & 0x1F
    if number == 0x1F:
        number = 0
        for _ in range(MAX_TAG_BYTES + 1):
            if pos >= end:
                return 0, pos - start, 0, False, Problem.TRUNCATED_TAG
            byte = view[pos]
            pos += 1
            number = number << 7 | byte & 0x7F
            if not byte & 0x80:
                break
        else:
            return 0, pos - start, 0, False, Problem.TAG_TOO_LONG
    tag = number << 3 | first >> 5
    if pos >= end:
        return tag, pos - start, 0, False, Problem.TRUNCATED_LENGTH
    size = view[pos]
    pos += 1
    if size & 0x80:
        count = size & 0x7F
        if count == 0:
            if not first & 0x20:
                return tag, pos - start, -1, False, Problem.INDEFINITE_PRIMITIVE
            size = -1
        elif count > MAX_LENGTH_BYTES:
            return tag, pos - start, 0, False, Problem.LENGTH_TOO_LONG
        elif pos + count > end:
            return tag, pos - start, 0, False, Problem.TRUNCATED_LENGTH
        else:
            size = int.from_bytes(view[pos:pos + count], 'big')
            pos += count
    head = pos - start
    return tag, head, size, head == 2 and first == 0 and size == 0, None


def _read(
    view: memoryview,
    pos: int,
    end: int,
    depth: int,
    out: list[Node],
    budget: Budget,
    indefinite: bool = False,
    once: bool = False,
    headers: Headers | None = None,
) -> tuple[int, bool, bool]:
    """
    Reads elements from `pos` up to `end` into `out`, one if `once` is set. When `headers` are
    given, elements are read without their children, and the end of an element of indefinite
    length is found from them. Returns the offset where reading stopped, whether it stopped at an
    end-of-contents marker, and whether one of the elements read has a last child that runs past
    its end.
    """
    conflict = False
    while pos < end:
        start = pos
        if budget.left <= 0:
            out.append(Node(0, start, 0, end - start, 0, None, Problem.BUDGET, depth))
            return end, False, conflict
        budget.left -= 1
        first = view[pos]
        if first & 0x1F != 0x1F and pos + 1 < end and (size := view[pos + 1]) < 0x80:
            tag = (first & 0x1F) << 3 | first >> 5
            head = 2
            marker = not first and not size
        else:
            tag, head, size, marker, problem = _header(view, pos, end)
            if problem is not None:
                rest = end - pos - head if size < 0 else 0
                out.append(Node(tag, start, head, rest, 0, None, problem, depth))
                return end, False, conflict
        pos += head
        if marker:
            if indefinite:
                return pos, True, conflict
            out.append(Node(tag, start, head, 0, 0, None, Problem.EOC_IN_DEFINITE, depth))
            if once:
                return pos, False, conflict
            continue
        constructed = first & 0x20
        if size < 0:
            if depth >= MAX_DEPTH:
                out.append(Node(tag, start, head, end - pos, 0, None, Problem.TOO_DEEP, depth))
                return end, False, conflict
            if headers is None:
                children = []
                stop, closed, inner = _read(view, pos, end, depth + 1, children, budget, True)
            else:
                children = None
                stop, closed = headers.run(pos, depth + 1)
                inner = False
            if closed:
                node = Node(tag, start, head, stop - 2 - pos, 2, children, None, depth)
            else:
                node = Node(tag, start, head, stop - pos, 0, children, Problem.MISSING_EOC, depth)
            node.conflict = inner
            out.append(node)
            if not closed:
                return end, False, conflict
            pos = stop
            if once:
                return pos, False, conflict
            continue
        stop = pos + size
        problem = None
        if stop > end:
            stop, problem = end, Problem.CUT
        if constructed:
            if depth >= MAX_DEPTH:
                out.append(Node(tag, start, head, stop - pos, 0, None, Problem.TOO_DEEP, depth))
                return end, False, conflict
            if headers is not None:
                out.append(Node(tag, start, head, stop - pos, 0, None, problem, depth))
                return stop, False, conflict
            children = []
            inner = _read(view, pos, stop, depth + 1, children, budget)[2]
            node = Node(tag, start, head, stop - pos, 0, children, problem, depth)
            node.conflict = inner
            if problem is None and children and children[-1].problem in CUT_PROBLEMS:
                conflict = True
            out.append(node)
        else:
            out.append(Node(tag, start, head, stop - pos, 0, None, problem, depth))
        if problem is not None:
            return end, False, conflict
        pos = stop
        if once:
            return pos, False, conflict
    return pos, False, conflict


def parse(
    view: memoryview,
    start: int = 0,
    end: int | None = None,
    depth: int = 0,
    budget: Budget | None = None,
) -> Node | None:
    """
    Reads the element at `start`, within the input up to `end`; returns `None` when there are no
    bytes to read. The depth of the element and the budget of elements may be given to continue
    the bounds of an enclosing input.
    """
    if end is None:
        end = len(view)
    if start >= end:
        return None
    out: list[Node] = []
    _read(view, start, end, depth, out, Budget() if budget is None else budget, once=True)
    return out[0]


class Headers:
    """
    Elements of an input read from their headers within its first `end` bytes. An element has no
    children; where one of indefinite length ends is found from the headers of the elements in its
    contents. Each offset is read once at each depth, so that the elements of the same contents
    are read once however many of them are looked at.
    """
    __slots__ = 'view', 'end', 'budget', 'nodes', 'runs'

    def __init__(self, view: memoryview, end: int, budget: Budget):
        self.view = view
        self.end = end
        self.budget = budget
        self.nodes: dict[tuple[int, int], Node] = {}
        self.runs: dict[tuple[int, int], tuple[int, bool]] = {}

    def at(self, start: int, depth: int) -> Node:
        """
        The element at `start` of the given depth.
        """
        if (node := self.nodes.get((start, depth))) is None:
            out: list[Node] = []
            _read(self.view, start, self.end, depth, out, self.budget, once=True, headers=self)
            node = self.nodes[start, depth] = out[0]
        return node

    def run(self, start: int, depth: int) -> tuple[int, bool]:
        """
        Where the contents of an element of indefinite length that start at `start` stop, with
        elements of the given depth, and whether an end-of-contents marker closes them.
        """
        runs = self.runs
        nodes = self.nodes
        path: list[int] = []
        position = start
        while (result := runs.get((position, depth))) is None:
            if position >= self.end:
                result = position, False
                break
            path.append(position)
            out: list[Node] = []
            stop, closed, _ = _read(self.view, position, self.end, depth, out, self.budget, True, True, self)
            if closed:
                result = stop, True
                break
            nodes[position, depth] = out[0]
            position = stop
        for position in path:
            runs[position, depth] = result
        return result


def damaged(node: Node) -> bool:
    """
    Whether the element or any element inside it has a problem.
    """
    stack = [node]
    while stack:
        node = stack.pop()
        if node.problem is not None:
            return True
        if node.children:
            stack.extend(node.children)
    return False
