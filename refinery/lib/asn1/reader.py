"""
Decodes the elements that `refinery.lib.asn1.tree` reads by the schemas of
`refinery.lib.asn1.schema`. Decoding is strict or tolerant. Strict decoding raises
`refinery.lib.asn1.schema.ASN1SchemaMismatch` at the first problem outside declared contents.
Tolerant decoding keeps what it can and records each problem on the record or list it concerns: a
field holds a value of its type or is absent, and an element that fits no field is kept in its raw
form under the key `...`. An element whose length disagrees with its contents is ended where the
schema lets the elements after it fit best. Contents are decoded as an encoding only where a
schema declares them to hold one.
"""
from __future__ import annotations

from bisect import bisect_right
from typing import NamedTuple

from refinery.lib.asn1.schema import (
    _MISSING,
    ANY,
    BIT_STRING,
    OCTET_STRING,
    SEQUENCE,
    SET,
    STRING_TYPES,
    ASN1SchemaMismatch,
    Choice,
    Contains,
    Declared,
    F,
    Fit,
    SchemaType,
    Seq,
    SeqOf,
    Set,
    SetOf,
    Tagged,
    expected_tag,
)
from refinery.lib.asn1.tree import (
    CUT_PROBLEMS,
    TAG_CLASS_NAMES,
    Budget,
    Contents,
    Headers,
    Node,
    Problem,
    first_problem,
    parse,
)
from refinery.lib.asn1.values import BitString, Invalid, ObjectId, Time
from refinery.lib.asn1.values import decode as decode_value
from refinery.lib.asn1.values import joined, pieces, problem_of, value


class Issue(NamedTuple):
    """
    A problem found at an offset of the input, and the name of the field it concerns, if any.
    """
    offset: int
    problem: Problem
    detail: str = ''


class Record(dict):
    """
    The value of a record: its fields by name. The value of a CHOICE is a record that holds the
    alternative under its name when a tag of its own tells that alternative apart, since the tag
    does not show in the value; an alternative that its universal type tells apart is its value.
    A record carries the element it was decoded from, the buffer that the offsets of that element
    refer to, its schema, the elements that its fields were decoded from in the order of the
    fields of its schema or of the alternatives of its CHOICE (`None` for a field without one),
    the problems of the record itself, and whether it or anything in it is damaged.
    """
    __slots__ = 'node', 'view', 'schema', 'elements', 'problems', 'damaged'

    def __init__(self, node: Node, view: memoryview, schema: Seq | Set | Choice):
        super().__init__()
        self.node = node
        self.view = view
        self.schema = schema
        self.elements: tuple[Node | None, ...] = ()
        self.problems: list[Issue] = []
        self.damaged = False

    def _located(self, name: str) -> tuple[F, Node]:
        schema = self.schema
        fields = schema.alternatives if isinstance(schema, Choice) else schema.fields
        for field, node in zip(fields, self.elements):
            if node is not None and field.name == name:
                return field, node
        raise KeyError(name)

    def element(self, name: str) -> Node | None:
        """
        The element that the field was decoded from, or `None` when the field has none.
        """
        try:
            _, node = self._located(name)
        except KeyError:
            return None
        return node

    def octets(self, name: str) -> memoryview | Invalid:
        """
        The bytes that the value of the field encodes: the contents of its element, inside its
        explicit tag, with the pieces of a constructed string joined; `Invalid` when the element
        is damaged. Raises `KeyError` when the field has no element.
        """
        field, node = self._located(name)
        view = self.view
        if (problem := first_problem(node)) is not None:
            return Invalid(view[node.body:node.stop], problem)
        if field.explicit is not None:
            children = node.children or ()
            if len(children) != 1:
                return Invalid(view[node.body:node.stop], Problem.EXPLICIT_COUNT)
            node, = children
        kind = field.type
        if not isinstance(kind, int):
            kind = node.number if node.tag_class == 0 else None
        if node.children is not None and kind in STRING_TYPES:
            return joined(view, node, kind)
        return view[node.body:node.stop]


class Items(list):
    """
    The value of a list, or the raw form of a constructed element: its elements in order. It
    carries what a `Record` carries, and the raw forms of elements whose type is not that of the
    list, which a record that holds the list keeps under the key `...`.
    """
    __slots__ = 'node', 'view', 'schema', 'problems', 'damaged', 'excluded'

    def __init__(self, node: Node, view: memoryview, schema: SchemaType):
        super().__init__()
        self.node = node
        self.view = view
        self.schema = schema
        self.problems: list[Issue] = []
        self.damaged = False
        self.excluded: list[object] = []


class Element(dict):
    """
    The raw form of an element with a tag of a class other than universal: its tag as text and its
    value, the contents of a primitive element or the raw forms of the children of a constructed
    one.
    """
    __slots__ = 'node', 'problems', 'damaged'

    def __init__(self, node: Node, tag: str, inner: object):
        super().__init__(tag=tag, value=inner)
        self.node = node
        self.problems: list[Issue] = []
        self.damaged = False


class Decoding(NamedTuple):
    """
    The result of decoding one element: the buffer, the element, its value, and the problems
    found at the outermost level.
    """
    view: memoryview
    node: Node | None
    value: object
    issues: list[Issue]

    def problems(self) -> list[Issue]:
        """
        Every problem found while decoding, in the order of their offsets; a value that is held in
        more than one place counts once.
        """
        found = list(self.issues)
        stack = [self.value]
        seen: set[int] = set()
        while stack:
            item = stack.pop()
            if isinstance(item, (dict, list)):
                if id(item) in seen:
                    continue
                seen.add(id(item))
            if isinstance(item, Record):
                found.extend(item.problems)
                stack.extend(item.values())
            elif isinstance(item, Items):
                found.extend(item.problems)
                stack.extend(item)
                stack.extend(item.excluded)
            elif isinstance(item, Element):
                found.extend(item.problems)
                stack.append(item['value'])
            elif isinstance(item, dict):
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
        found.sort(key=lambda issue: issue.offset)
        return found


class _Mismatch(Exception):
    pass


class _Misfit(Exception):
    def __init__(self, problem: Problem):
        super().__init__(problem.value)
        self.problem = problem


_FAILED = object()

_READ_PAST = frozenset({
    Problem.EOC_IN_DEFINITE,
    Problem.LENGTH_CONFLICT,
})
"""
The problems of an element after which the elements that follow it in its parent are still read.
"""


def _tag_test(schema: SchemaType) -> tuple[int | None, bool]:
    """
    The tag that elements of the type carry, and whether it is compared regardless of whether the
    element is constructed; no tag for types whose elements the tag alone does not decide.
    """
    if schema is ANY or isinstance(schema, Choice) or (tag := expected_tag(schema)) is None:
        return None, False
    return tag, isinstance(schema, int) and schema in STRING_TYPES or isinstance(schema, Tagged) and not schema.explicit


def fits_schema(schema: SchemaType, node: Node) -> bool:
    """
    Whether the tag of the element fits the type.
    """
    tag, masked = _tag_test(schema)
    if tag is None:
        if isinstance(schema, Choice):
            return choice_alternative(schema, node) is not None
        return True
    if masked:
        return node.tag | 1 == tag | 1
    return node.tag == tag


def fits(field: F, node: Node) -> bool:
    """
    Whether the tag of the element fits the field.
    """
    kind, tag = field.fit
    if kind is Fit.EXACT:
        return node.tag == tag
    if kind is Fit.MASKED:
        return node.tag | 1 == tag | 1
    if kind is Fit.ANY:
        return True
    schema = field.type
    assert isinstance(schema, Choice)
    return choice_alternative(schema, node) is not None


def choice_alternative(choice: Choice, node: Node) -> F | None:
    """
    The first alternative of the CHOICE whose tag the element carries.
    """
    for alternative in choice.alternatives:
        if fits(alternative, node):
            return alternative
    return None


def is_damaged(item: object) -> bool:
    """
    Whether a decoded value is damaged or holds anything damaged.
    """
    if type(item) is Record or type(item) is Items or type(item) is Element:
        return item.damaged
    if type(item) is Invalid:
        return True
    if type(item) is Time:
        return item.moment is None
    return False


def _by_tag(fields: tuple[F, ...], children: list[Node]) -> list[int | None]:
    placement: list[int | None] = []
    index = 0
    for child in children:
        slot = index
        while slot < len(fields) and not fits(fields[slot], child):
            slot += 1
        if slot == len(fields):
            placement.append(None)
            continue
        placement.append(slot)
        index = slot + 1
    return placement


def _record_schema_of(schema: SchemaType, node: Node) -> Seq | Set | None:
    if isinstance(schema, Choice):
        alternative = choice_alternative(schema, node)
        if alternative is None or alternative.explicit is not None:
            return None
        schema = alternative.type
    if isinstance(schema, Tagged) and not schema.explicit:
        schema = schema.inner
    return schema if isinstance(schema, (Seq, Set)) else None


class _Shape(NamedTuple):
    kind: str
    schema: SchemaType | None


class _Expectation:
    """
    What the parts of a record or list are expected to be, for the comparison of endings of an
    element whose length disagrees with its contents.
    """
    __slots__ = 'element', 'fields'

    def __init__(self, schema: Seq | Set | None, element: SchemaType | None):
        self.element = element
        self.fields = schema.fields if schema is not None else None

    def slot(self, node: Node, index: int) -> int | None:
        if (fields := self.fields) is None:
            return 0 if fits_schema(self.element, node) else None
        for slot in range(index, len(fields)):
            if fits(fields[slot], node):
                return slot
        return None

    def after(self, slot: int | None, index: int) -> int:
        if self.fields is None:
            return 0
        return index if slot is None else slot + 1

    def shape(self, slot: int | None, node: Node) -> _Shape:
        if (fields := self.fields) is None:
            placed = self.element
        elif slot is None:
            return _Shape('list', None)
        else:
            field = fields[slot]
            if field.explicit is not None:
                return _Shape('explicit', None)
            placed = field.type
        if (record := _record_schema_of(placed, node)) is not None:
            return _Shape('record', record)
        if isinstance(placed, Tagged) and not placed.explicit:
            placed = placed.inner
        if isinstance(placed, (SeqOf, SetOf)):
            return _Shape('list', placed.element)
        return _Shape('list', None)


def _conflicted(node: Node) -> bool:
    children = node.children
    return node.problem is None and bool(children) and children[-1].problem in CUT_PROBLEMS


def _joined_pieces(node: Node, skip: int) -> tuple[list[int], list[int]]:
    """
    Where the contents of each piece of a constructed string start when the pieces are joined, and
    where they start in the buffer of the string, without the first `skip` bytes of each piece.
    """
    joined: list[int] = []
    source: list[int] = []
    size = 0
    for piece in pieces(node):
        if piece.children is None:
            joined.append(size)
            source.append(piece.body + skip)
            size += piece.size - skip
    return joined, source


class _Decoder:
    """
    One decoding of one input. Strict checks, results and the endings chosen for elements whose
    length disagrees with their contents are kept for the decoding, so that each element is
    checked and decoded at most once per type. A decoder of declared contents that were joined
    from the pieces of a constructed string reads their buffer and reports at offsets of the input.
    The raw forms of elements found inside an explicit tag after its first one are collected for
    the record whose fields are being decoded, one list per record on `strays`.
    """
    __slots__ = (
        'view',
        'budget',
        'strict',
        'origin',
        'strays',
        'strict_records',
        'tolerant_records',
        'strict_fields',
        'endings',
    )

    def __init__(
        self,
        view: memoryview,
        strict: bool,
        budget: Budget,
        parent: _Decoder | None = None,
        pieces: tuple[list[int], list[int]] | None = None,
    ):
        self.view = view
        self.strict = strict
        self.budget = budget
        if parent is None:
            self.origin: tuple[_Decoder, list[int], list[int]] | None = None
            self.strays: list[list[object]] = []
            self.strict_records: dict[tuple[object, Node], object] = {}
            self.tolerant_records: dict[tuple[object, Node], Record] = {}
            self.strict_fields: dict[tuple[F, Node], bool] = {}
            self.endings: dict[tuple[bool, object, Node], list[Node]] = {}
        else:
            self.origin = (parent, *(pieces or ([0], [0])))
            self.strays = parent.strays
            self.strict_records = parent.strict_records
            self.tolerant_records = parent.tolerant_records
            self.strict_fields = parent.strict_fields
            self.endings = parent.endings

    def at(self, offset: int) -> int:
        """
        The offset in the input of an offset in the buffer that the decoder reads.
        """
        if (origin := self.origin) is None:
            return offset
        parent, joined, source = origin
        index = bisect_right(joined, offset) - 1
        return parent.at(source[index] + offset - joined[index])

    def report(self, issues: list[Issue] | None, offset: int, problem: Problem, detail: str = ''):
        offset = self.at(offset)
        if self.strict:
            raise _Mismatch(F'{problem.value} at offset {offset}')
        if issues is not None:
            issues.append(Issue(offset, problem, detail))

    def root(self, node: Node, schema: SchemaType) -> Decoding:
        issues: list[Issue] = []
        try:
            if not fits_schema(schema, node):
                raise _Misfit(Problem.NO_ALTERNATIVE if isinstance(schema, Choice) else Problem.ELEMENT_OF_ANOTHER_TYPE)
            result = self.match(node, schema, issues)
        except _Misfit as misfit:
            if self.strict:
                raise ASN1SchemaMismatch(F'{misfit.problem.value} at offset {self.at(node.start)}')
            issues.append(Issue(self.at(node.start), misfit.problem))
            result = self.any(node, issues)
        except _Mismatch as mismatch:
            raise ASN1SchemaMismatch(str(mismatch)) from mismatch
        return Decoding(self.view, node, result, issues)

    def match(self, node: Node, schema: SchemaType, issues: list[Issue] | None) -> object:
        if type(schema) is Seq or type(schema) is Set:
            return self.record(node, schema)
        if type(schema) is int:
            return self.primitive(node, schema, issues)
        if type(schema) is SeqOf or type(schema) is SetOf:
            return self.items(node, schema.element)
        if schema is ANY:
            return self.any(node, issues)
        if type(schema) is Choice:
            if (alternative := choice_alternative(schema, node)) is None:
                raise _Misfit(Problem.NO_ALTERNATIVE)
            result = self.field_value(alternative, node, None, issues)
            if alternative.implicit is None and alternative.explicit is None:
                return result
            chosen = Record(node, self.view, schema)
            chosen[alternative.name] = result
            chosen.elements = tuple(node if option is alternative else None for option in schema.alternatives)
            chosen.damaged = is_damaged(result)
            return chosen
        if isinstance(schema, Tagged):
            if schema.explicit:
                return self.explicit(node, schema.inner, issues)
            return self.implicit(node, schema.inner, issues)
        return self.any(node, issues)

    def any(self, node: Node, issues: list[Issue] | None) -> object:
        result = self.raw(node)
        if self.strict and is_damaged(result):
            raise _Mismatch(F'damaged element at offset {self.at(node.start)}')
        if (problem := problem_of(result)) is not None:
            self.report(issues, node.start, problem)
        return result

    def unconstructed(self, node: Node, issues: list[Issue] | None) -> Invalid:
        """
        The value of an element of a constructed type that has no children: its contents and what
        is wrong with them.
        """
        problem = node.problem or Problem.PRIMITIVE_CONSTRUCTED
        self.report(issues, node.start, problem)
        return Invalid(self.view[node.body:node.stop], problem)

    def primitive(self, node: Node, number: int, issues: list[Issue] | None) -> object:
        if number == SEQUENCE or number == SET:
            if node.children is None:
                return self.unconstructed(node, issues)
            return self.any(node, issues)
        if node.problem is None and node.children is None:
            result = decode_value(number, self.view[node.body:node.stop])
        else:
            result = value(self.view, node, number)
        if (problem := problem_of(result)) is not None:
            self.report(issues, node.start, problem)
        return result

    def explicit(self, node: Node, schema: SchemaType, issues: list[Issue] | None) -> object:
        children = self.wrapped(node, schema)
        if not fits_schema(schema, children[0]):
            raise _Misfit(Problem.ELEMENT_OF_ANOTHER_TYPE)
        return self.match(self.unwrap(node, children, issues), schema, issues)

    def wrapped(self, node: Node, schema: SchemaType) -> list[Node]:
        """
        The elements inside an explicit tag around an element of the type, at least one. In
        tolerant mode, one whose length disagrees with its contents ends where the type fits best.
        """
        children = node.children or [] if self.strict else self.resolved(node, None, schema)
        if not children:
            raise _Misfit(Problem.EXPLICIT_COUNT)
        return children

    def unwrap(self, node: Node, children: list[Node], issues: list[Issue] | None) -> Node:
        """
        The first element inside an explicit tag, which holds its value. The problems of the tag
        are reported, and the raw forms of the elements after the first go to the record whose
        fields are being decoded.
        """
        if node.problem is not None:
            self.report(issues, node.start, node.problem)
        if len(children) > 1:
            self.report(issues, node.start, Problem.EXPLICIT_COUNT)
            if self.strays:
                self.strays[-1].extend(self.any(extra, issues) for extra in children[1:])
        return children[0]

    def implicit(self, node: Node, schema: SchemaType, issues: list[Issue] | None) -> object:
        if isinstance(schema, int):
            return self.primitive(node, schema, issues)
        if isinstance(schema, (Seq, Set, SeqOf, SetOf)) and node.children is None:
            return self.unconstructed(node, issues)
        if isinstance(schema, (Seq, Set)):
            return self.record(node, schema)
        if isinstance(schema, (SeqOf, SetOf)):
            return self.items(node, schema.element)
        if isinstance(schema, Tagged):
            if schema.explicit:
                return self.explicit(node, schema.inner, issues)
            return self.implicit(node, schema.inner, issues)
        if isinstance(schema, Choice):
            return self.match(node, schema, issues)
        if node.children is not None:
            result = self.raw_items(node)
            if self.strict and result.damaged:
                raise _Mismatch(F'damaged element at offset {self.at(node.start)}')
            return result
        if node.problem is not None:
            self.report(issues, node.start, node.problem)
            return Invalid(self.view[node.body:node.stop], node.problem)
        return self.view[node.body:node.stop]

    def field_value(self, field: F, node: Node, record: Record | None, issues: list[Issue] | None) -> object:
        if (declared := field.declared) is not None:
            return self.declared(field, declared, record, node, issues)
        if field.explicit is not None:
            return self.explicit(node, field.type, issues)
        if field.implicit is not None:
            return self.implicit(node, field.type, issues)
        return self.match(node, field.type, issues)

    def record(self, node: Node, schema: Seq | Set) -> Record:
        key = (schema, node)
        if self.strict:
            hit = self.strict_records.get(key)
            if hit is _FAILED:
                raise _Mismatch(F'record at offset {self.at(node.start)}')
            if isinstance(hit, Record):
                return hit
            try:
                result = self._record(node, schema)
            except (_Mismatch, _Misfit):
                self.strict_records[key] = _FAILED
                raise
            self.strict_records[key] = result
            return result
        if (hit := self.tolerant_records.get(key)) is not None:
            return hit
        if isinstance(hit := self.strict_records.get(key), Record):
            return hit
        result = self.tolerant_records[key] = self._record(node, schema)
        return result

    def _record(self, node: Node, schema: Seq | Set) -> Record:
        fields = schema.fields
        if self.strict:
            children = node.children or []
            if node.problem is not None or len(children) > len(fields):
                raise _Mismatch(F'elements of the record at offset {self.at(node.start)} do not line up')
            placement = _by_tag(fields, children)
            if None in placement:
                raise _Mismatch(F'elements of the record at offset {self.at(node.start)} do not line up')
            placed = set(placement)
            for index, field in enumerate(fields):
                if index not in placed and not field.optional:
                    raise _Mismatch(F'field {field.name} missing at offset {self.at(node.start)}')
            return self._build(node, schema, placement, children)
        children = self.resolved(node, schema, None)
        placement = _by_tag(fields, children)
        result = self._build(node, schema, placement, children)
        if result.damaged and children:
            better = self._by_strict_match(fields, children)
            if better != placement:
                result = self._build(node, schema, better, children)
        return result

    def _by_strict_match(self, fields: tuple[F, ...], children: list[Node]) -> list[int | None]:
        placement: list[int | None] = []
        index = 0
        for child in children:
            chosen = None
            first = None
            for slot in range(index, len(fields)):
                field = fields[slot]
                if not fits(field, child):
                    continue
                if field.declared is not None or self.fits_strictly(field, child):
                    chosen = slot
                    break
                if first is None:
                    first = slot
            if chosen is None:
                chosen = first
            placement.append(chosen)
            if chosen is not None:
                index = chosen + 1
        return placement

    def fits_strictly(self, field: F, node: Node) -> bool:
        key = (field, node)
        if (hit := self.strict_fields.get(key)) is not None:
            return hit
        strict = self.strict
        self.strict = True
        try:
            self.field_value(field, node, None, None)
        except (_Mismatch, _Misfit):
            hit = False
        else:
            hit = True
        finally:
            self.strict = strict
        self.strict_fields[key] = hit
        return hit

    def _build(self, node: Node, schema: Seq | Set, placement: list[int | None], children: list[Node]) -> Record:
        result = Record(node, self.view, schema)
        problems = result.problems
        if node.problem is not None:
            self.report(problems, node.start, node.problem)
        fields = schema.fields
        elements: list[Node | None] = [None] * len(fields)
        extras: list[tuple[Node, bool]] = []
        strays: list[object] = []
        damaged = False
        filled = 0
        self.strays.append(strays)
        try:
            for child, index in zip(children, placement):
                if index is None:
                    extras.append((child, False))
                    continue
                for field in fields[filled:index]:
                    self._absent(result, field)
                filled = index + 1
                field = fields[index]
                try:
                    item = self.field_value(field, child, result, problems)
                except _Misfit as misfit:
                    self.report(problems, child.start, misfit.problem)
                    extras.append((child, True))
                    if not field.optional:
                        self.report(problems, node.start, Problem.FIELD_MISSING, field.name)
                    continue
                result[field.name] = item
                elements[index] = child
                if type(item) is Record or type(item) is Element:
                    damaged = damaged or item.damaged
                elif type(item) is Items:
                    damaged = damaged or item.damaged
                    if item.excluded:
                        result.setdefault('...', []).extend(item.excluded)
        finally:
            self.strays.pop()
        for field in fields[filled:]:
            self._absent(result, field)
        if extras or strays:
            raw = result.setdefault('...', [])
            for child, misfit in extras:
                if not misfit:
                    self.report(problems, child.start, Problem.UNEXPECTED_ELEMENT)
                raw.append(self.any(child, problems))
            raw.extend(strays)
        result.elements = tuple(elements)
        result.damaged = damaged or bool(problems)
        return result

    def _absent(self, result: Record, field: F):
        if field.default is not _MISSING:
            result[field.name] = field.default
        elif not field.optional:
            self.report(result.problems, result.node.start, Problem.FIELD_MISSING, field.name)

    def items(self, node: Node, element: SchemaType) -> Items:
        result = Items(node, self.view, element)
        problems = result.problems
        if node.problem is not None:
            self.report(problems, node.start, node.problem)
        children = node.children or [] if self.strict else self.resolved(node, None, element)
        nested = isinstance(element, (SeqOf, SetOf))
        tag, masked = _tag_test(element)
        for child in children:
            try:
                if tag is None:
                    fitting = fits_schema(element, child)
                elif masked:
                    fitting = child.tag | 1 == tag | 1
                else:
                    fitting = child.tag == tag
                if not fitting:
                    raise _Misfit(Problem.ELEMENT_OF_ANOTHER_TYPE)
                item = self.match(child, element, problems)
            except _Misfit as misfit:
                self.report(problems, child.start, misfit.problem)
                result.excluded.append(self.any(child, problems))
                continue
            if nested and isinstance(item, Items):
                result.extend(item)
                problems.extend(item.problems)
                result.excluded.extend(item.excluded)
                if item.damaged:
                    result.damaged = True
                continue
            result.append(item)
            if is_damaged(item):
                result.damaged = True
        if problems:
            result.damaged = True
        return result

    def raw(self, node: Node) -> object:
        """
        The raw form of an element: what its bytes hold, read without a schema.
        """
        view = self.view
        if node.tag_class == 0:
            if node.children is None or node.number in STRING_TYPES:
                return value(view, node)
            return self.raw_items(node)
        tag = F'{TAG_CLASS_NAMES[node.tag_class]}-{node.number}'
        if node.children is not None:
            inner = self.raw_items(node)
            element = Element(node, tag, inner)
            element.damaged = inner.damaged
            return element
        if node.problem is not None:
            element = Element(node, tag, Invalid(view[node.body:node.stop], node.problem))
            element.problems.append(Issue(self.at(node.start), node.problem))
            element.damaged = True
            return element
        return Element(node, tag, view[node.body:node.stop])

    def raw_items(self, node: Node) -> Items:
        result = Items(node, self.view, ANY)
        if node.problem is not None:
            result.problems.append(Issue(self.at(node.start), node.problem))
        for child in node.children or ():
            item = self.raw(child)
            result.append(item)
            if (problem := problem_of(item)) is not None:
                result.problems.append(Issue(self.at(child.start), problem))
            elif is_damaged(item):
                result.damaged = True
        if result.problems:
            result.damaged = True
        return result

    def declared(
        self,
        field: F,
        declared: Declared,
        record: Record | None,
        node: Node,
        issues: list[Issue] | None,
    ) -> object:
        schema = self._declared_schema(declared, record)
        if field.explicit is not None:
            inner = OCTET_STRING if isinstance(schema, Contains) else ANY if schema is None else schema
            node = self.unwrap(node, self.wrapped(node, inner), issues)
        elif self.strict and node.problem is not None:
            raise _Mismatch(F'{node.problem.value} at offset {self.at(node.start)}')
        strict = self.strict
        self.strict = False
        try:
            return self._declared(field, schema, node, issues)
        finally:
            self.strict = strict

    @staticmethod
    def _declared_schema(declared: Declared, record: Record | None) -> SchemaType | None:
        table = declared.table
        if not declared.key:
            return table
        if not isinstance(table, dict):
            return None
        item: object = record
        for part in declared.key:
            if not isinstance(item, dict):
                return None
            item = item.get(part)
        if isinstance(item, ObjectId):
            return table.get(item)
        if isinstance(item, memoryview):
            return table.get(bytes(item))
        return None

    def _declared(self, field: F, schema: SchemaType | None, node: Node, issues: list[Issue] | None) -> object:
        """
        The value of a declared field from its element, or from the element inside it where the
        field is explicitly tagged.
        """
        kind = field.type
        if field.explicit is not None:
            if isinstance(schema, Contains):
                if node.tag_class == 0 and node.number == OCTET_STRING:
                    if (result := self.contained(node, schema.schema, issues, 0)) is not None:
                        return result
                else:
                    self.report(issues, node.start, Problem.ELEMENT_OF_ANOTHER_TYPE)
                return self.any(node, issues)
            if schema is None:
                return self.any(node, issues)
            if not fits_schema(schema, node):
                self.report(issues, node.start, Problem.ELEMENT_OF_ANOTHER_TYPE)
                return self.any(node, issues)
            return self.match(node, schema, issues)
        if isinstance(kind, int) and kind in (OCTET_STRING, BIT_STRING):
            if schema is not None:
                skip = 1 if kind == BIT_STRING else 0
                if (result := self.contained(node, schema, issues, skip)) is not None:
                    return result
            return self.primitive(node, kind, issues)
        if isinstance(kind, (SeqOf, SetOf)):
            if node.children is None:
                return self.unconstructed(node, issues)
            if schema is None:
                return self.items(node, kind.element)
            result = Items(node, self.view, kind)
            problems = result.problems
            if node.problem is not None:
                self.report(problems, node.start, node.problem)
            for child in self.resolved(node, None, schema):
                if fits_schema(schema, child):
                    try:
                        item = self.match(child, schema, problems)
                    except _Misfit as misfit:
                        self.report(problems, child.start, misfit.problem)
                        item = self.any(child, problems)
                else:
                    self.report(problems, child.start, Problem.ELEMENT_OF_ANOTHER_TYPE)
                    item = self.any(child, problems)
                if type(item) is Items:
                    result.excluded.extend(item.excluded)
                result.append(item)
                if is_damaged(item):
                    result.damaged = True
            if problems:
                result.damaged = True
            return result
        if schema is None or not fits_schema(schema, node):
            if schema is not None:
                self.report(issues, node.start, Problem.ELEMENT_OF_ANOTHER_TYPE)
            return self.any(node, issues)
        return self.match(node, schema, issues)

    def contained(self, node: Node, schema: SchemaType, issues: list[Issue] | None, skip: int) -> object | None:
        """
        Decodes the contents of a string element as the encoding of one element of the type; the
        contents are read once, and `None` is returned when they do not hold one whole element.
        """
        if (contents := node.declared) is None or contents.skip != skip:
            contents = node.declared = self._read_contents(node, skip)
        if (child := contents.element) is None:
            self.report(issues, node.start, Problem.NOT_ONE_ELEMENT)
            return None
        if contents.buffer is self.view:
            decoder = self
        else:
            decoder = _Decoder(contents.buffer, self.strict, self.budget, self, contents.pieces)
        if not fits_schema(schema, child):
            decoder.report(issues, child.start, Problem.ELEMENT_OF_ANOTHER_TYPE)
            return None
        try:
            return decoder.match(child, schema, issues)
        except _Misfit as misfit:
            decoder.report(issues, child.start, misfit.problem)
            return None

    def _read_contents(self, node: Node, skip: int) -> Contents:
        if node.problem is not None:
            return Contents(skip, self.view, None, None)
        if node.children is None:
            buffer = self.view
            start = node.body + skip
            stop = node.stop
            joined = None
            if skip and (start > stop or self.view[node.body] != 0):
                return Contents(skip, buffer, None, None)
        else:
            contents = value(self.view, node, BIT_STRING if skip else OCTET_STRING)
            if isinstance(contents, BitString):
                if contents.unused:
                    return Contents(skip, self.view, None, None)
                contents = contents.data
            if not isinstance(contents, memoryview):
                return Contents(skip, self.view, None, None)
            buffer = contents
            start = 0
            stop = len(contents)
            joined = _joined_pieces(node, skip)
        child = parse(buffer, start, stop, node.depth + 1, self.budget)
        if child is None or child.end != stop or child.problem is not None:
            child = None
        return Contents(skip, buffer, child, joined)

    def resolved(self, node: Node, schema: Seq | Set | None, element: SchemaType | None) -> list[Node]:
        """
        The children of the element, with an element whose length disagrees with its contents
        ended where the parts after it fit their expected types farthest.
        """
        if not node.conflict:
            return node.children or []
        key = (element is None, schema if element is None else element, node)
        if (hit := self.endings.get(key)) is None:
            hit = self.endings[key] = self._resolve(node, _Expectation(schema, element))
        return hit

    def _resolve(self, node: Node, expectation: _Expectation) -> list[Node]:
        view = self.view
        budget = self.budget
        end = node.stop
        depth = node.depth + 1
        known = {child.start: child for child in node.children or ()}
        headers = Headers(view, end, budget)
        reached: dict[tuple[int, int], int] = {}

        def node_at(position: int) -> Node:
            if (found := known.get(position)) is None:
                found = parse(view, position, end, depth, budget)
                assert found is not None
                known[position] = found
            return found

        def head_at(position: int) -> Node:
            return known.get(position) or headers.at(position, depth)

        def reach(position: int, index: int) -> int:
            path: list[tuple[int, int]] = []
            while True:
                key = (position, index)
                if (result := reached.get(key)) is not None:
                    break
                if position >= end:
                    result = position
                    break
                path.append(key)
                current = head_at(position)
                slot = expectation.slot(current, index)
                if slot is None or current.problem is not None:
                    result = position
                    break
                position, index = current.end, expectation.after(slot, index)
            for key in path:
                reached[key] = result
            return result

        out: list[Node] = []
        position = node.body
        index = 0
        while position < end:
            child = node_at(position)
            slot = expectation.slot(child, index)
            if _conflicted(child):
                plans = self._endings(child, expectation.shape(slot, child), headers)
                if plans:
                    following = expectation.after(slot, index)
                    best = reach(child.end, following)
                    chosen = None
                    for plan in plans:
                        if (distance := reach(plan[0], following)) > best:
                            best, chosen = distance, plan
                    if chosen is not None:
                        child = self._ended(child, chosen, end)
            out.append(child)
            index = expectation.after(slot, index)
            if child.problem is not None and child.problem not in _READ_PAST:
                break
            position = child.end
        return out

    def _endings(self, node: Node, shape: _Shape, headers: Headers) -> list[tuple[int, list[int]]]:
        end = headers.end
        depth = node.depth + 1
        children = node.children
        assert children
        whole = children[:-1]
        cut = children[-1].start
        plans: list[tuple[int, list[int]]] = []
        if whole or shape.kind != 'explicit':
            plans.append((cut, []))
        if shape.kind == 'explicit':
            if not whole:
                inner = headers.at(node.body, depth)
                plans.append((inner.end, [node.body]))
        elif shape.kind == 'list':
            if shape.schema is not None:
                part = headers.at(cut, depth)
                if part.problem is None and fits_schema(shape.schema, part):
                    plans.append((part.end, [cut]))
        elif isinstance(record := shape.schema, (Seq, Set)):
            fields = record.fields
            placement = _by_tag(fields, whole)
            index = max((slot for slot in placement if slot is not None), default=-1) + 1
            resume = cut
            planned: list[int] = []
            while index < len(fields) and resume < end:
                part = headers.at(resume, depth)
                slot = index
                while slot < len(fields) and not fits(fields[slot], part):
                    slot += 1
                if slot == len(fields):
                    break
                planned.append(resume)
                index = slot + 1
                resume = part.end
                if part.problem is not None:
                    break
            if planned:
                plans.append((resume, planned))
        return [plan for plan in plans if plan[0] != node.stop]

    def _ended(self, node: Node, plan: tuple[int, list[int]], end: int) -> Node:
        stop, planned = plan
        children = node.children or []
        parts = [] if planned and planned[0] == node.body else list(children[:-1])
        for position in planned:
            part = parse(self.view, position, end, node.depth + 1, self.budget)
            assert part is not None
            parts.append(part)
        result = Node(node.tag, node.start, node.head, stop - node.body, 0, parts, Problem.LENGTH_CONFLICT, node.depth)
        result.conflict = any(_conflicted(part) for part in parts)
        return result


def decode(data: bytes | bytearray | memoryview, schema: SchemaType, strict: bool = False, start: int = 0) -> Decoding:
    """
    Decodes the element at `start` by the schema. Strict decoding raises
    `refinery.lib.asn1.schema.ASN1SchemaMismatch` unless the element fits the schema without a
    problem outside declared contents.
    """
    view = memoryview(data)
    budget = Budget()
    node = parse(view, start, budget=budget)
    if node is None:
        if strict:
            raise ASN1SchemaMismatch('no element to decode')
        return Decoding(view, None, None, [])
    return _Decoder(view, strict, budget).root(node, schema)


def decode_element(
    view: memoryview,
    node: Node,
    schema: SchemaType,
    strict: bool = False,
    budget: Budget | None = None,
) -> Decoding:
    """
    Decodes an element that `refinery.lib.asn1.tree.parse` read from the buffer by the schema, as
    `decode` does; one element can be decoded by several schemas in turn. The elements read while
    decoding count toward `budget`; given the budget that the element was read with, one budget
    bounds the whole input.
    """
    return _Decoder(view, strict, Budget() if budget is None else budget).root(node, schema)


def plain(item: object) -> object:
    """
    A decoded value as plain Python data: records become dictionaries, lists become lists, an
    OBJECT IDENTIFIER becomes its name, a time its text, a BIT STRING with unused bits the text of
    its bits, and the contents of strings and malformed values become bytes.
    """
    if isinstance(item, Element):
        return {'tag': item['tag'], 'value': plain(item['value'])}
    if isinstance(item, dict):
        return {key: plain(entry) for key, entry in item.items()}
    if isinstance(item, list):
        return [plain(entry) for entry in item]
    if isinstance(item, ObjectId):
        return item.name
    if isinstance(item, Time):
        return str(item)
    if isinstance(item, BitString):
        return item.bits if item.unused else bytes(item.data)
    if isinstance(item, Invalid):
        return bytes(item.data)
    if isinstance(item, memoryview):
        return bytes(item)
    return item


class ASN1Reader:
    """
    Reads one element after another from the input: `read_tlv` gives the raw form of the next
    element, and `decode_with_schema` decodes it strictly by a schema, both as plain Python data.
    ASN.1 encodings are big-endian; the argument `bigendian` is accepted for that value only.
    """
    def __init__(self, data: bytes | bytearray | memoryview, bigendian: bool = True):
        if not bigendian:
            raise ValueError('ASN.1 encodings are big-endian.')
        self.view = memoryview(data)
        self.offset = 0
        self.budget = Budget()

    def tell(self) -> int:
        return self.offset

    @property
    def remaining_bytes(self) -> int:
        return len(self.view) - self.offset

    def _next(self) -> Node:
        if (node := parse(self.view, self.offset, budget=self.budget)) is None:
            raise EOFError('no element left to read')
        self.offset = node.end
        return node

    def read_tlv(self) -> object:
        return plain(_Decoder(self.view, False, self.budget).raw(self._next()))

    def decode_with_schema(self, schema: SchemaType) -> object:
        return plain(_Decoder(self.view, True, self.budget).root(self._next(), schema).value)
