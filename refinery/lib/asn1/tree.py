"""
Reads BER and DER encoded bytes into a tree of `Node` objects that record where each element sits in
the input. Reading never raises: an element whose bytes are damaged is kept and carries a `Problem`,
and reading continues wherever the bytes allow. Bounds on tag numbers, lengths, depth and the number
of elements keep the cost linear in the size of the input. `Extents` says at every offset of an
input whether one whole element starts there, at a cost linear in the size of the input up to a
logarithmic factor.
"""
from __future__ import annotations

import enum

from typing import Generator, Iterator, NamedTuple, TypeAlias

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


_Header: TypeAlias = 'tuple[int, int, int, bool, Problem | None]'


def _header(view: memoryview, pos: int, end: int) -> _Header:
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


def first_problem(node: Node) -> Problem | None:
    """
    The problem of the element, or else of the first element inside it that has one.
    """
    stack = [node]
    while stack:
        node = stack.pop()
        if (problem := node.problem) is not None:
            return problem
        if node.children:
            stack.extend(reversed(node.children))
    return None


def damaged(node: Node) -> bool:
    """
    Whether the element or any element inside it has a problem.
    """
    return first_problem(node) is not None


class Extent(NamedTuple):
    """
    Where a whole element sits in the input: where it starts and ends, its tag as `Node.tag` stores
    it, and where its contents start and stop.
    """
    start: int
    end: int
    tag: int
    body: int
    stop: int

    @property
    def tag_class(self) -> int:
        return self.tag >> 1 & 3

    @property
    def constructed(self) -> bool:
        return bool(self.tag & 1)

    @property
    def number(self) -> int:
        return self.tag >> 3


class _Reached(NamedTuple):
    target: int
    height: int
    elements: int


class _Blocked(NamedTuple):
    frontier: int


_BLOCK_BITS = 12
_BLOCK_MASK = (1 << _BLOCK_BITS) - 1

_KIND_MASK = 3
_WHOLE = 1
_BROKEN = 2
_MARKER = 3
_REACHED = 1
_BLOCKED = 2

_HEIGHT_SHIFT = 2
_HEIGHT_MASK = 0x7F
_COUNT_SHIFT = 9
_COUNT_MASK = 0x1FFFFF
_DISTANCE_SHIFT = 30


def _packed(kind: int, height: int, count: int, distance: int) -> int:
    return kind | height << _HEIGHT_SHIFT | count << _COUNT_SHIFT | distance << _DISTANCE_SHIFT


def _claimed_end(pos: int, header: _Header) -> int | None:
    _, head, size, marker, problem = header
    if problem is not None or marker or size < 0:
        return None
    return pos + head + size


_Contents: TypeAlias = 'Generator[tuple[int, _Contents], None, None]'


class Extents:
    """
    Says at any offset of an input whether one whole element starts there: an element that `parse`
    reads from that offset, within the whole input and with the given budget of elements, without
    a problem in it or in any element inside it. Each offset is judged at most once and on its own
    terms, and what it holds is remembered: whether a whole element starts there, where it
    ends, how many constructed levels it nests and how many elements it counts. Elements that
    follow each other form chains, and skip pointers along the chains check the contents of an
    element without walking elements again, so that asking at every offset costs time linear in
    the size of the input, up to a logarithmic factor. Questions are expected at increasing
    offsets: what is remembered about offsets well below a question is dropped, and asking below
    it again reads those offsets again.
    """
    __slots__ = 'view', 'budget', '_size', '_blocks', '_floor', '_width', '_lane', '_top'

    def __init__(self, data: bytes | bytearray | memoryview, budget: int = MAX_NODES):
        if not 0 <= budget <= MAX_NODES:
            raise ValueError(F'The budget of elements must lie between 0 and {MAX_NODES}.')
        self.view = view = memoryview(data)
        self.budget = budget
        self._size = size = len(view)
        self._blocks: dict[int, dict[int, int]] = {}
        self._floor = 0
        self._width = width = _DISTANCE_SHIFT + (size + 2).bit_length()
        self._lane = (1 << width) - 1
        self._top = size.bit_length()

    def whole(self, pos: int) -> Extent | None:
        """
        The whole element at `pos`, or `None` when none starts there.
        """
        if not 0 <= pos < self._size:
            return None
        self._forget(pos)
        entry = self._read(pos)
        if entry & _KIND_MASK != _WHOLE:
            return None
        return self._extent(pos, entry)

    def children(self, extent: Extent) -> Iterator[Extent]:
        """
        The elements in the contents of a whole element that `whole` gave; none for a primitive
        element. A record that is not a whole element of this input is refused.
        """
        start = extent.start
        entry = self._read(start) if 0 <= start < self._size else _BROKEN
        if entry & _KIND_MASK != _WHOLE or self._extent(start, entry) != extent:
            raise ValueError(F'The element at {start} is not a whole element of this input.')
        if not extent.constructed:
            return
        pos = extent.body
        while pos < extent.stop:
            entry = self._read(pos)
            if entry & _KIND_MASK != _WHOLE:
                raise ValueError(F'The element at {extent.start} is not a whole element of this input.')
            child = self._extent(pos, entry)
            yield child
            pos = child.end

    def _extent(self, pos: int, entry: int) -> Extent:
        end = pos + (entry >> _DISTANCE_SHIFT)
        tag, head, size, _, _ = _header(self.view, pos, self._size)
        return Extent(pos, end, tag, pos + head, end if size >= 0 else end - 2)

    def _entry(self, pos: int) -> int:
        if pos >= self._size:
            return _BROKEN
        block = self._blocks.get(pos >> _BLOCK_BITS)
        if block is None:
            return 0
        return block.get(pos & _BLOCK_MASK, 0) & self._lane

    def _store(self, pos: int, entry: int):
        blocks = self._blocks
        key = pos >> _BLOCK_BITS
        if (block := blocks.get(key)) is None:
            block = blocks[key] = {}
            if key < self._floor:
                self._floor = key
        block[pos & _BLOCK_MASK] = entry

    def _store_whole(self, pos: int, end: int, height: int, count: int):
        if height > MAX_DEPTH or count > self.budget:
            self._store(pos, _BROKEN)
        else:
            self._store(pos, _packed(_WHOLE, height, count, end - pos))

    def _level(self, pos: int, entry: int) -> int:
        if entry & _KIND_MASK != _WHOLE:
            return self._top
        return (pos ^ (pos + (entry >> _DISTANCE_SHIFT))).bit_length() - 1

    def _forget(self, pos: int):
        floor = pos >> _BLOCK_BITS
        if floor <= self._floor:
            return
        blocks = self._blocks
        if floor - self._floor > len(blocks):
            for key in [key for key in blocks if key < floor]:
                del blocks[key]
        else:
            for key in range(self._floor, floor):
                blocks.pop(key, None)
        self._floor = floor

    def _read(self, pos: int) -> int:
        """
        Judges the element at `pos` and every element that its judgement needs, and returns what
        is known about it. Each element waits for the one it needs, which lies inside it; when
        more than `MAX_DEPTH` elements wait, the one that waits longest nests too deep to be whole.
        """
        if entry := self._entry(pos):
            return entry
        contents = self._judge(pos, _header(self.view, pos, self._size))
        if contents is not None:
            waiting = [(pos, contents)]
            while waiting:
                need = next(waiting[-1][1], None)
                if need is None:
                    waiting.pop()
                    continue
                if len(waiting) > MAX_DEPTH:
                    bottom, judge = waiting.pop(0)
                    judge.close()
                    self._store(bottom, _BROKEN)
                waiting.append(need)
        return self._entry(pos)

    def _judge(self, pos: int, header: _Header) -> _Contents | None:
        """
        Judges the element at `pos` from its header when the header decides; otherwise returns
        the judge of its contents, which decides it once it has run.
        """
        tag, head, length, marker, problem = header
        if problem is not None:
            self._store(pos, _BROKEN)
        elif marker:
            self._store(pos, _MARKER)
        elif length < 0:
            return self._contents(pos, pos + head, None)
        elif (end := pos + head + length) > self._size:
            self._store(pos, _BROKEN)
        elif tag & 1:
            return self._contents(pos, pos + head, end)
        else:
            self._store_whole(pos, end, 0, 1)
        return None

    def _contents(self, pos: int, body: int, end: int | None) -> _Contents:
        if end is None:
            stop, height, count = yield from self._search(body, self._size + 1)
            if self._entry(stop) & _KIND_MASK == _MARKER:
                self._store_whole(pos, stop + 2, height + 1, count + 2)
                return
        else:
            stop, height, count = yield from self._search(body, end)
            if stop == end:
                self._store_whole(pos, end, height + 1, count + 1)
                return
        self._store(pos, _BROKEN)

    def _search(self, start: int, limit: int) -> Generator[tuple[int, _Contents], None, tuple[int, int, int]]:
        """
        Follows the chain of elements from `start`. Returns the first offset on it at or past
        `limit`, or the first one before it where no whole element starts, with the greatest
        height and the count of the elements passed. An element whose header claims an end past
        `limit` is not read; its claimed end is returned.
        """
        budget = self.budget
        cap = budget + 1
        here = start
        height = count = level = 0
        while here < limit:
            entry = self._entry(here)
            if not entry:
                header = _header(self.view, here, self._size)
                claimed = _claimed_end(here, header)
                if claimed is not None and claimed > limit:
                    return claimed, height, count
                if (contents := self._judge(here, header)) is not None:
                    yield here, contents
                entry = self._entry(here)
            if entry & _KIND_MASK != _WHOLE or count > budget:
                return here, height, count
            level = min(self._level(here, entry), level + 1)
            reached = None
            while level > 0:
                pointer = yield from self._pointer(here, entry, level, limit)
                if isinstance(pointer, _Reached) and pointer.target <= limit:
                    reached = pointer
                    break
                level -= 1
            if reached is not None:
                height = max(height, reached.height)
                count = min(cap, count + reached.elements)
                here = reached.target
            else:
                height = max(height, entry >> _HEIGHT_SHIFT & _HEIGHT_MASK)
                count = min(cap, count + (entry >> _COUNT_SHIFT & _COUNT_MASK))
                here += entry >> _DISTANCE_SHIFT
        return here, height, count

    def _pointer(
        self,
        pos: int,
        entry: int,
        level: int,
        limit: int,
    ) -> Generator[tuple[int, _Contents], None, _Reached | _Blocked]:
        """
        Finds the first element after the whole element at `pos` on its chain whose level is at
        least `level`, where the level of an element is the highest bit in which the offsets of
        its start and end differ, and a root, where no whole element starts, has every level. The
        result carries the greatest height and the count of the elements from `pos` up to it. It
        is blocked when that element lies at or past `limit`, or past an element whose header
        claims an end past `limit`. Between two elements of a level above `level` on a chain lies
        at most one of `level`, so the pointer is found from at most two of the level below. A
        reached pointer is kept in the slot of its level unless it leads to the next element; a
        blocked one keeps its frontier, the greatest limit for which it stays blocked, and is found
        again when a later search reaches past it.
        """
        lane = self._lane
        shift = self._width * level
        block = self._blocks[pos >> _BLOCK_BITS]
        offset = pos & _BLOCK_MASK
        slot = block[offset] >> shift & lane
        kind = slot & _KIND_MASK
        if kind == _REACHED:
            return _Reached(
                pos + (slot >> _DISTANCE_SHIFT),
                slot >> _HEIGHT_SHIFT & _HEIGHT_MASK,
                slot >> _COUNT_SHIFT & _COUNT_MASK,
            )
        if kind == _BLOCKED and limit <= pos + (slot >> _DISTANCE_SHIFT):
            return _Blocked(pos + (slot >> _DISTANCE_SHIFT))
        height = entry >> _HEIGHT_SHIFT & _HEIGHT_MASK
        count = entry >> _COUNT_SHIFT & _COUNT_MASK
        following = pos + (entry >> _DISTANCE_SHIFT)
        if following < limit and (known := self._entry(following)) and self._level(following, known) >= level:
            return _Reached(following, height, count)
        if level == 1:
            here = following
        else:
            lower = yield from self._pointer(pos, entry, level - 1, limit)
            if isinstance(lower, _Blocked):
                return self._block(pos, level, lower.frontier)
            here, height, count = lower
        cap = self.budget + 1
        while True:
            if here >= limit:
                return self._block(pos, level, here)
            here_entry = self._entry(here)
            if not here_entry:
                header = _header(self.view, here, self._size)
                claimed = _claimed_end(here, header)
                if claimed is not None and claimed > limit:
                    return self._block(pos, level, claimed - 1)
                if (contents := self._judge(here, header)) is not None:
                    yield here, contents
                here_entry = self._entry(here)
            if self._level(here, here_entry) >= level:
                if here != following:
                    slots = block[offset] & ~(lane << shift)
                    block[offset] = slots | _packed(_REACHED, height, count, here - pos) << shift
                return _Reached(here, height, count)
            if level == 1:
                height = max(height, here_entry >> _HEIGHT_SHIFT & _HEIGHT_MASK)
                count = min(cap, count + (here_entry >> _COUNT_SHIFT & _COUNT_MASK))
                here += here_entry >> _DISTANCE_SHIFT
                continue
            lower = yield from self._pointer(here, here_entry, level - 1, limit)
            if isinstance(lower, _Blocked):
                return self._block(pos, level, lower.frontier)
            height = max(height, lower.height)
            count = min(cap, count + lower.elements)
            here = lower.target

    def _block(self, pos: int, level: int, frontier: int) -> _Blocked:
        frontier = min(frontier, self._size + 1)
        shift = self._width * level
        block = self._blocks[pos >> _BLOCK_BITS]
        offset = pos & _BLOCK_MASK
        slots = block[offset] & ~(self._lane << shift)
        block[offset] = slots | _packed(_BLOCKED, 0, 0, frontier - pos) << shift
        return _Blocked(frontier)
