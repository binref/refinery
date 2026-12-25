"""
Deserialization of .NET data which was serialized using BinaryFormatter.

This deserialization is based on the code in [2] and Microsoft's documentation
in [1], but it was only tested against configuration files of HawkEye Reborn.

References:
  [1] https://msdn.microsoft.com/en-us/library/cc236844.aspx
  [2] https://github.com/agix/NetBinaryFormatterParser/blob/master/JSON2dotnetBinaryFormatter.py
"""
from __future__ import annotations

import enum

from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import partial
from itertools import compress, count, repeat
from math import prod
from typing import Any, NamedTuple, TypeVar, overload

from refinery.lib.dotnet.header import DotNetStruct, DotNetStructReader
from refinery.lib.structures import EOF

R = TypeVar('R', bound='Record')
E = TypeVar('E', list, memoryview)

Assignment = Callable[[Any], None]

MaximumObjectSize = 2 ** 31
"""
The .NET Framework cannot allocate an object larger than 2 GB, so it cannot deserialize an array
whose elements take up more space than this.
"""

ReferenceSize = 8
"""
The memory size of an array element that is not a primitive value, i.e. that of a reference.
"""

MaximumRank = 32
"""
The largest number of dimensions that the .NET Framework allows for a rectangular array.
"""

NullRunBudget = 2 ** 24
"""
The number of nulls that the null run records in one stream may expand to in total. A null run
record of a few bytes can stand for billions of nulls; arrays are cut once the budget is spent.
"""

OutputBudget = 2 ** 24
"""
The number of values that references may add to the parsed data by showing an object again in
full. A few bytes can refer to one object many times over; past this budget, an object shows as a
reference after its first appearance.
"""

NestingLimit = 100
"""
The number of containers that one entry of the parsed data may nest. An object nested deeper shows
as a reference and becomes an entry of its own, so that converting the data to JSON cannot exceed
the recursion limit.
"""


def _ignore_warning(_: str):
    pass


@dataclass
class Context:
    object_catalogue: dict[int, Record]
    unresolved_references: defaultdict[int, dict[Assignment, None]]
    log_warn: Callable[[str], Any]
    null_run_budget: int = NullRunBudget
    unfinished: set[int] = field(default_factory=set)
    completed: list[Record] = field(default_factory=list)
    subscriptions: list[tuple[int, Assignment]] = field(default_factory=list)
    libraries: list[BinaryLibrary] = field(default_factory=list)
    class_layouts: dict[int, ClassWithTypes] = field(default_factory=dict)

    def expand_null_run(self, nulls: int) -> int:
        expanded = min(nulls, self.null_run_budget)
        self.null_run_budget -= expanded
        return expanded

    def subscribe(self, object_id: int, assign: Assignment):
        self.unresolved_references[object_id][assign] = None
        self.subscriptions.append((object_id, assign))

    def begin_record(self):
        self.subscriptions.clear()
        self.libraries.clear()

    def abandon_record(self):
        """
        Withdraws the references to later objects that the record being read, or any record
        within it, still waits for: its values are discarded, so they must not take in those
        objects.
        """
        for object_id, assign in self.subscriptions:
            if (waiting := self.unresolved_references.get(object_id)) is None:
                continue
            waiting.pop(assign, None)
            if not waiting:
                del self.unresolved_references[object_id]
        self.subscriptions.clear()


class BinaryTypeCode(enum.IntEnum):
    Primitive = 0
    String = 1
    Object = 2
    SystemClass = 3
    Class = 4
    ObjectArray = 5
    StringArray = 6
    PrimitiveArray = 7


class PrimitiveTypeCode(enum.IntEnum):
    Boolean = 0x01
    Byte = 0x02
    Char = 0x03
    Decimal = 0x05
    Double = 0x06
    Int16 = 0x07
    Int32 = 0x08
    Int64 = 0x09
    SByte = 0x0A
    Single = 0x0B
    TimeSpan = 0x0C
    DateTime = 0x0D
    UInt16 = 0x0E
    UInt32 = 0x0F
    UInt64 = 0x10
    Null = 0x11
    LengthPrefixedString = 0x12


PrimitiveTypeSize = {
    PrimitiveTypeCode.Boolean  : 1,
    PrimitiveTypeCode.Byte     : 1,
    PrimitiveTypeCode.Char     : 2,
    PrimitiveTypeCode.Decimal  : 16,
    PrimitiveTypeCode.Double   : 8,
    PrimitiveTypeCode.Int16    : 2,
    PrimitiveTypeCode.Int32    : 4,
    PrimitiveTypeCode.Int64    : 8,
    PrimitiveTypeCode.SByte    : 1,
    PrimitiveTypeCode.Single   : 4,
    PrimitiveTypeCode.TimeSpan : 8,
    PrimitiveTypeCode.DateTime : 8,
    PrimitiveTypeCode.UInt16   : 2,
    PrimitiveTypeCode.UInt32   : 4,
    PrimitiveTypeCode.UInt64   : 8,
}


PrimitiveTypeCodeDispatch = {
    PrimitiveTypeCode.Null                 : DotNetStructReader.read_dn_null,
    PrimitiveTypeCode.Boolean              : DotNetStructReader.read_bool_byte,
    PrimitiveTypeCode.Byte                 : DotNetStructReader.read_byte,
    PrimitiveTypeCode.Char                 : DotNetStructReader.read_char,
    PrimitiveTypeCode.Decimal              : DotNetStructReader.read_dn_length_prefixed_string,
    PrimitiveTypeCode.Single               : DotNetStructReader.f32,
    PrimitiveTypeCode.Double               : DotNetStructReader.f64,
    PrimitiveTypeCode.Int16                : DotNetStructReader.i16,
    PrimitiveTypeCode.Int32                : DotNetStructReader.i32,
    PrimitiveTypeCode.Int64                : DotNetStructReader.i64,
    PrimitiveTypeCode.SByte                : DotNetStructReader.i8,
    PrimitiveTypeCode.TimeSpan             : DotNetStructReader.read_dn_time_span,
    PrimitiveTypeCode.DateTime             : DotNetStructReader.read_dn_date_time,
    PrimitiveTypeCode.UInt16               : DotNetStructReader.u16,
    PrimitiveTypeCode.UInt32               : DotNetStructReader.u32,
    PrimitiveTypeCode.UInt64               : DotNetStructReader.u64,
    PrimitiveTypeCode.LengthPrefixedString : DotNetStructReader.read_dn_length_prefixed_string,
}


class DotNetRsrcReader(DotNetStructReader):

    def read_dn_string_value_with_code(self):
        if (t := self.u8fast()) != 18:
            self._dn_raise(F'Invalid type {t} for string value with code.')
        return self.read_dn_length_prefixed_string()

    def read_dn_primitive_value_type(self):
        tc = PrimitiveTypeCode(self.u8())
        if tc in (PrimitiveTypeCode.Null, PrimitiveTypeCode.LengthPrefixedString):
            self._dn_raise(F'Invalid type {tc.name} for a primitive value.')
        return tc

    def read_dn_count(self, name: str):
        if (count := self.i32()) < 0:
            self._dn_raise(F'Invalid negative {name} {count}.')
        return count

    def read_dn_primitive_type(self, tc: PrimitiveTypeCode | None = None):
        if tc is None:
            tc = PrimitiveTypeCode(self.u8())
        if handler := PrimitiveTypeCodeDispatch.get(tc):
            return handler(self)


class Record(DotNetStruct):

    Value: Record | Any

    def unpack(self):
        try:
            value = self.Value
        except AttributeError:
            return self
        if isinstance(value, Record):
            return value.unpack()
        return value

    def __init__(self, reader: DotNetRsrcReader, context: Context, *args, **kwargs):
        self._context = context
        self._refcount = 0

        try:
            self._parse(reader, *args, **kwargs)
        finally:
            if (object_id := self.ObjectId) is not None:
                context.unfinished.discard(object_id)

        if object_id is not None:
            context.object_catalogue[object_id] = self
            context.completed.append(self)
            for assign in context.unresolved_references.pop(object_id, ()):
                self._refcount += 1
                assign(self.unpack())

        del self._context

    @overload
    def _subrecord(self, reader: DotNetRsrcReader, record: type[R], *args, **kwargs) -> R:
        pass

    @overload
    def _subrecord(self, reader: DotNetRsrcReader, record: None, *args, **kwargs) -> Record:
        pass

    @overload
    def _subrecord(self, reader: DotNetRsrcReader, *args, **kwargs) -> Record:
        pass

    def _subrecord(self, reader: DotNetRsrcReader, record: type[Record] | None = None, *args, **kwargs):
        if record is None:
            return self._next_record(reader).unpack()
        return record(reader, self._context, *args, **kwargs).unpack()

    def _next_record(self, reader: DotNetRsrcReader) -> Record:
        """
        Reads the record that stands for the next value. The libraries that a value's type needs
        may be declared right before it; they are kept in the context and are no value.
        """
        context = self._context
        while isinstance(record := RecordsByTypeCode[reader.u8()](reader, context), BinaryLibrary):
            context.libraries.append(record)
        return record

    def _binary_type(self, reader: DotNetRsrcReader, tc: BinaryTypeCode):
        if tc == BinaryTypeCode.Primitive:
            return reader.read_dn_primitive_value_type()
        if tc == BinaryTypeCode.SystemClass:
            return reader.read_dn_length_prefixed_string()
        if tc == BinaryTypeCode.Class:
            return self._subrecord(reader, ClassTypeInfo)
        if tc == BinaryTypeCode.PrimitiveArray:
            return PrimitiveTypeCode(reader.u8())

    @property
    def ObjectId(self):
        try:
            return self._object_id
        except AttributeError:
            return None

    @ObjectId.setter
    def ObjectId(self, value: int):
        self._object_id = value
        self._context.unfinished.add(value)

    def _deref(self, value, store: Callable[[Any, Any], None], key: str | int):
        if not isinstance(value, MemberReference) or value.IdRef in self._context.unfinished:
            return value
        if target := self._context.object_catalogue.get(value.IdRef, None):
            return target.unpack()
        self._context.subscribe(value.IdRef, partial(store, key))
        return value

    def __setattr__(self, name: str, value):
        if not name.startswith('_'):
            value = self._deref(value, super().__setattr__, name)
        return super().__setattr__(name, value)

    def _parse(self, reader: DotNetRsrcReader, *args, **kwargs):
        pass


class Null(Record):
    NullCount = 1

    def unpack(self):
        return None


class NullRun(Null):
    pass


class MethodReturn(Record):
    pass


class MessageEnd(Record):
    pass


class ClassTypeInfo(Record):
    def _parse(self, reader: DotNetRsrcReader):
        self.TypeName = reader.read_dn_length_prefixed_string()
        self.LibraryId = reader.u32()


class ClassInfo(Record):
    def _parse(self, reader: DotNetRsrcReader):
        self.ClassName = reader.read_dn_length_prefixed_string()
        self.Members = [reader.read_dn_length_prefixed_string()
            for _ in range(reader.u32())]


class ClassRecord(Record):
    def _parse_values(self, reader: DotNetRsrcReader, layout: ClassWithTypes):
        members = {}
        typeinfo = layout.MemberTypeInfo
        for name, tc, info in zip(
            layout.ClassInfo.Members,
            typeinfo.TypeCodes,
            typeinfo.TypeInfos,
        ):
            if tc == BinaryTypeCode.Primitive:
                assert isinstance(info, PrimitiveTypeCode)
                value = reader.read_dn_primitive_type(info)
            else:
                value = self._deref(self._subrecord(reader), members.__setitem__, name)
            members[name] = value
        self.Members = members


class MemberTypeInfo(Record):
    def _parse(self, reader: DotNetRsrcReader, count: int):
        self.TypeCodes = [BinaryTypeCode(reader.u8fast()) for _ in range(count)]
        self.TypeInfos = [self._binary_type(reader, tc) for tc in self.TypeCodes]


class ClassWithTypes(ClassRecord):
    """
    A class record that states the types of its members. Records of the same class that carry only
    their values refer to it by its id for their layout, which a value of this record may already
    do.
    """
    def _parse_class(self, reader: DotNetRsrcReader, library: bool):
        self.ObjectId = reader.u32()
        self.ClassInfo = self._subrecord(reader, ClassInfo)
        self.MemberTypeInfo = self._subrecord(reader, MemberTypeInfo, len(self.ClassInfo.Members))
        if library:
            self.LibraryId = reader.u32()
        self._context.class_layouts[self._object_id] = self
        self._parse_values(reader, self)


class ClassWithMembersAndTypes(ClassWithTypes):
    def _parse(self, reader: DotNetRsrcReader):
        self._parse_class(reader, library=True)


class SystemClassWithMembersAndTypes(ClassWithTypes):
    def _parse(self, reader: DotNetRsrcReader):
        self._parse_class(reader, library=False)


class ClassWithMembers(ClassRecord):
    def _parse(self, reader: DotNetRsrcReader):
        self.ObjectId = reader.u32()
        self.ClassInfo = self._subrecord(reader, ClassInfo)
        self.LibraryId = reader.u32()


class SystemClassWithMembers(ClassRecord):
    def _parse(self, reader: DotNetRsrcReader):
        self.ObjectId = reader.u32()
        self.ClassInfo = self._subrecord(reader, ClassInfo)


class ClassWithId(ClassRecord):
    def _parse(self, reader: DotNetRsrcReader):
        self.ObjectId = reader.u32()
        self.MetadataId = layout_id = reader.u32()
        if (layout := self._context.class_layouts.get(layout_id)) is None:
            reader._dn_raise(F'The class layout {layout_id} is unknown; no class record with member types has this id.')
        self._parse_values(reader, layout)


class SerializedStreamHeader(Record):
    def _parse(self, reader: DotNetRsrcReader):
        self.RootId = reader.u32()
        self.HeadId = reader.u32()
        self.MajorVersion = reader.u32()
        self.MinorVersion = reader.u32()


class BinaryLibrary(Record):
    def _parse(self, reader: DotNetRsrcReader):
        self.LibraryId = reader.u32()
        self.LibraryName = reader.read_dn_length_prefixed_string()


class BinaryObjectString(Record):
    def _parse(self, reader: DotNetRsrcReader):
        self.ObjectId = reader.u32()
        self.Value = reader.read_dn_length_prefixed_string()


class MemberReference(Record):
    def _parse(self, reader: DotNetRsrcReader):
        self.IdRef = reader.u32()


class BinaryArrayType(enum.IntEnum):
    Single = 0
    Jagged = 1
    Rectangular = 2
    SingleOffset = 3
    JaggedOffset = 4
    RectangularOffset = 5


def _nested(elements: E, lengths: list[int]) -> E | list:
    if not elements or len(lengths) < 2:
        return elements
    width = lengths[-1]
    rows: list = [elements[k:k + width] for k in range(0, len(elements), width)]
    for length in reversed(lengths[1:-1]):
        rows = [rows[k:k + length] for k in range(0, len(rows), length)]
    return rows


class ArrayRecord(Record):
    def _parse_elements(
        self,
        reader: DotNetRsrcReader,
        lengths: list[int],
        primitive: PrimitiveTypeCode | None = None,
    ):
        count = prod(lengths)
        size = ReferenceSize if primitive is None else PrimitiveTypeSize[primitive]
        if count * size > MaximumObjectSize:
            reader._dn_raise(
                F'{self!r} of {count} elements with {size} bytes each exceeds the .NET object size '
                F'limit of {MaximumObjectSize} bytes.'
            )
        if primitive is None:
            elements, references = self._read_element_records(reader, count)
            self.Value = values = _nested(elements, lengths)
            self._resolve_references(values, references, lengths)
        elif primitive == PrimitiveTypeCode.Byte:
            self.Value = _nested(reader.read(count), lengths)
        else:
            elements = [reader.read_dn_primitive_type(primitive) for _ in range(count)]
            self.Value = _nested(elements, lengths)

    def _element_records(self, reader: DotNetRsrcReader, count: int) -> Iterator[tuple[Record, int]]:
        position = 0
        while position < count:
            record = self._next_record(reader)
            slots = min(record.NullCount, count - position) if isinstance(record, Null) else 1
            yield record, slots
            position += slots

    def _read_element_records(self, reader: DotNetRsrcReader, count: int):
        elements: list[Any] = []
        references: list[int] = []
        cut = False
        for record, slots in self._element_records(reader, count):
            if cut:
                continue
            if not isinstance(record, Null):
                if isinstance(record, MemberReference):
                    references.append(len(elements))
                elements.append(record.unpack())
                continue
            nulls = self._context.expand_null_run(slots) if isinstance(record, NullRun) else slots
            elements.extend(repeat(None, nulls))
            if nulls < slots:
                cut = True
                self._context.log_warn(
                    F'{self!r} with ObjectId {self.ObjectId} declares {count} elements; cut at index '
                    F'{len(elements)} because null runs in this stream exceed {NullRunBudget} nulls'
                )
        return elements, references

    def _resolve_references(self, values: list, references: list[int], lengths: list[int]):
        strides = [prod(lengths[k:]) for k in range(1, len(lengths))]
        for reference in references:
            row, index = values, reference
            for stride in strides:
                outer, index = divmod(index, stride)
                row = row[outer]
            row[index] = self._deref(row[index], row.__setitem__, index)


class BinaryArray(ArrayRecord):
    def _parse(self, reader: DotNetRsrcReader):
        self.ObjectId = reader.u32()
        self.BinaryArrayTypeEnum = kind = BinaryArrayType(reader.u8())
        self.Rank = rank = reader.read_dn_count('array rank')
        rectangular = kind.name.startswith('Rectangular')
        if rank == 0:
            reader._dn_raise('Invalid array rank 0.')
        if rectangular and rank > MaximumRank:
            reader._dn_raise(F'Invalid rank {rank} of a rectangular array; .NET allows at most {MaximumRank}.')
        self.Lengths = [reader.read_dn_count('array length') for _ in range(rank)]
        self.LowerBounds = []

        if kind.name.endswith('Offset'):
            for _ in range(rank):
                self.LowerBounds.append(reader.i32())

        self.TypeEnum = tc = BinaryTypeCode(reader.u8())
        self.AdditionalTypeInfo = info = self._binary_type(reader, tc)

        if rectangular:
            lengths = self.Lengths
        else:
            lengths = self.Lengths[:1]

        if tc == BinaryTypeCode.Primitive:
            assert isinstance(info, PrimitiveTypeCode)
            self._parse_elements(reader, lengths, info)
        else:
            self._parse_elements(reader, lengths)


class ObjectNullMultiple256(NullRun):
    def _parse(self, reader: DotNetRsrcReader):
        self.NullCount = reader.u8()


class ObjectNullMultiple(NullRun):
    def _parse(self, reader: DotNetRsrcReader):
        self.NullCount = reader.u32()


class MemberPrimitiveTyped(Record):
    def _parse(self, reader: DotNetRsrcReader):
        self.Type = tc = PrimitiveTypeCode(reader.u8())
        self.Value = reader.read_dn_primitive_type(tc)


class ArraySingleObject(ArrayRecord):
    def _parse(self, reader: DotNetRsrcReader):
        self.ObjectId = reader.u32()
        self.Length = reader.read_dn_count('array length')
        self._parse_elements(reader, [self.Length])


class ArraySingleString(ArraySingleObject):
    pass


class ArraySinglePrimitive(ArrayRecord):
    def _parse(self, reader: DotNetRsrcReader):
        self.ObjectId = reader.u32()
        self.Length = reader.read_dn_count('array length')
        self.PrimitiveType = tc = reader.read_dn_primitive_value_type()
        self._parse_elements(reader, [self.Length], tc)


class MsgFlags(enum.IntFlag):
    NoArgs                 = 0x00000001 # noqa
    ArgsInline             = 0x00000002 # noqa
    ArgsIsArray            = 0x00000004 # noqa
    ArgsInArray            = 0x00000008 # noqa
    NoContext              = 0x00000010 # noqa
    ContextInline          = 0x00000020 # noqa
    ContextInArray         = 0x00000040 # noqa
    MethodSignatureInArray = 0x00000080 # noqa
    PropertiesInArray      = 0x00000100 # noqa
    NoReturnValue          = 0x00000200 # noqa
    ReturnValueVoid        = 0x00000400 # noqa
    ReturnValueInline      = 0x00000800 # noqa
    ReturnValueInArray     = 0x00001000 # noqa
    ExceptionInArray       = 0x00002000 # noqa
    GenericMethod          = 0x00008000 # noqa


class MethodCall(Record):
    def _parse(self, reader: DotNetRsrcReader):
        self.MessageEnum = MsgFlags(reader.u32())
        self.MethodName = reader.read_dn_string_value_with_code()
        self.TypeName = reader.read_dn_string_value_with_code()
        self.CallContext = None if (
            self.MessageEnum & MsgFlags.NoContext
        ) else (
            reader.read_dn_string_value_with_code()
        )
        self.Args = None if (
            self.MessageEnum & MsgFlags.NoArgs
        ) else self._subrecord(reader, ArrayOfValueWithCode)


class ArrayOfValueWithCode(Record):
    def _parse(self, reader: DotNetRsrcReader):
        self.Length = reader.u32()
        self.ListOfValues = av = []
        self.ListOfTypes = at = []
        for _ in range(self.Length):
            at.append(tc := PrimitiveTypeCode(reader.u8()))
            av.append(reader.read_dn_primitive_type(tc))


class Overflow(DotNetStruct):
    def __init__(self, reader: DotNetStructReader, eof: EOF):
        self.Info = 'The following remaining data could not be processed.'
        self.Data = eof.rest


class Reference(NamedTuple):
    """
    Stands in for an object that is shown elsewhere: one that encloses the reference, one that was
    shown before, or one that is nested too deep and becomes an entry of its own.
    """
    IdRef: int


def _is_container(kind: type) -> bool:
    return issubclass(kind, (list, dict, DotNetStruct))


def _is_text(kind: type) -> bool:
    return issubclass(kind, (str, bytes, bytearray, memoryview))


def _is_container_or_text(kind: type) -> bool:
    return _is_container(kind) or _is_text(kind)


def _is_referable(value) -> bool:
    """
    Decides whether a value is a distinct object of the record that it belongs to. Strings of one
    character or none can be one object for several records.
    """
    kind = type(value)
    return _is_container(kind) or _is_text(kind) and len(value) > 1


def _member_count(node: list | dict | DotNetStruct) -> int:
    if isinstance(node, (list, dict)):
        return len(node)
    return sum(1 for key in vars(node) if not key.startswith('_'))


def _members(
    node: list | dict | DotNetStruct,
    select: Callable[[type], bool],
) -> Iterator[tuple[list | dict, Any, Any]]:
    """
    Yields the place and the value of every member of the node whose type is selected.
    """
    if isinstance(node, list):
        if kinds := {kind for kind in set(map(type, node)) if select(kind)}:
            for index in compress(count(), map(kinds.__contains__, map(type, node))):
                yield node, index, node[index]
        return
    if isinstance(node, dict):
        fields = node.items()
        slots = node
    else:
        slots = vars(node)
        fields = ((key, value) for key, value in slots.items() if not key.startswith('_'))
    for key, value in fields:
        if select(type(value)):
            yield slots, key, value


def _cut_cycles(roots: list, owners: dict[int, Record]) -> list:
    """
    Replaces every reference to an enclosing object by a `Reference`. The return value lists every
    container that the roots hold, each after all containers in it.
    """
    path: set[int] = set()
    done: set[int] = set()
    order = []
    for root in roots:
        if not _is_container(type(root)) or id(root) in done:
            continue
        path.add(id(root))
        stack = [(root, _members(root, _is_container))]
        while stack:
            node, children = stack[-1]
            for container, key, child in children:
                if id(child) in done:
                    continue
                if id(child) in path:
                    container[key] = Reference(owners[id(child)]._object_id)
                    continue
                path.add(id(child))
                stack.append((child, _members(child, _is_container)))
                break
            else:
                stack.pop()
                path.discard(id(node))
                done.add(id(node))
                order.append(node)
    return order


def _top_level_size(entry) -> int:
    return len(entry) if _is_text(type(entry)) else 1


def _shared_size(entries: list, order: list) -> int:
    """
    Counts the values that the entries hold when every object shows in full where it first appears
    and as a reference wherever else, where a string counts as many values as it has characters.
    The order lists every container in the entries, each after all containers in it.
    """
    listed = {id(entry) for entry in entries}
    counted: set[int] = set()
    size = sum(map(_top_level_size, entries))
    for node in order:
        size += _member_count(node)
        for _, _, text in _members(node, _is_text):
            if _is_referable(text):
                if id(text) in listed or id(text) in counted:
                    continue
                counted.add(id(text))
            size += len(text) - 1
    return size


def _expanded_size(entries: list, order: list, limit: int) -> int:
    """
    Counts the values that the entries hold when every reference shows its object in full, where a
    string counts as many values as it has characters. The count stops at the given limit. The
    order lists every container in the entries, each after all containers in it.
    """
    sizes: dict[int, int] = {}
    for node in order:
        size = 1 + _member_count(node)
        for _, _, value in _members(node, _is_container_or_text):
            size += (sizes[id(value)] if _is_container(type(value)) else len(value)) - 1
        sizes[id(node)] = min(size, limit)
    total = 0
    for entry in entries:
        total += sizes[id(entry)] if _is_container(type(entry)) else _top_level_size(entry)
        if total >= limit:
            return limit
    return total


def _bound_output(
    entries: list,
    order: list,
    owners: dict[int, Record],
    keep_meta: bool,
    log_warn: Callable[[str], Any],
):
    """
    Bounds the size and the nesting depth of the entries. When showing every reference in full
    adds more values than the output budget, an object shows as a reference after its first
    appearance. An object nested deeper than the nesting limit shows as a reference, and its record
    becomes an entry of its own.
    """
    shared = _shared_size(entries, order)
    share = _expanded_size(entries, order, shared + OutputBudget + 1) - shared > OutputBudget
    select = _is_container_or_text if share else _is_container
    listed = {id(entry) for entry in entries}
    shown: set[int] = set()
    walked: set[int] = set()
    repeats = 0
    nested = 0
    for entry in entries:
        if not _is_container(type(entry)) or share and id(entry) in walked:
            continue
        walked.add(id(entry))
        shown.add(id(entry))
        stack = [(entry, _members(entry, select), 0)]
        while stack:
            node, children, depth = stack[-1]
            for container, key, child in children:
                if (owner := owners.get(id(child))) is not None:
                    if owner is not node:
                        if share and id(child) in shown:
                            container[key] = Reference(owner._object_id)
                            repeats += 1
                            continue
                        if depth >= NestingLimit and _is_container(type(child)):
                            container[key] = Reference(owner._object_id)
                            shown.add(id(child))
                            nested += 1
                            separate = owner if keep_meta else child
                            if id(separate) not in listed:
                                listed.add(id(separate))
                                entries.append(separate)
                            continue
                    shown.add(id(child))
                if not _is_container(type(child)) or share and id(child) in walked:
                    continue
                walked.add(id(child))
                stack.append((child, _members(child, select), depth + 1))
                break
            else:
                stack.pop()
    if repeats:
        log_warn(
            F'Showing every reference in full would take more than {OutputBudget} values; '
            F'an object shows as a reference after its first appearance.'
        )
    if nested:
        log_warn(F'Objects nested more than {NestingLimit} levels deep show as a reference and as an entry of their own.')


class BinaryFormatterParser(list):
    def __init__(
        self,
        data,
        keep_meta=False,
        dereference=True,
        ignore_errors=False,
        log_warn: Callable[[str], Any] = _ignore_warning,
    ):
        context = Context({}, defaultdict(dict), log_warn)

        def refcount(obj: Record):
            try:
                return obj._refcount
            except AttributeError:
                return 0

        reader = DotNetRsrcReader(memoryview(data))
        header_found = False

        while True:
            context.begin_record()
            try:
                RecordType = RecordsByTypeCode[reader.u8()]
                if RecordType is MessageEnd:
                    break
                if not header_found and not ignore_errors:
                    if RecordType is not SerializedStreamHeader:
                        raise ValueError('The stream did not begin with a header.')
                    header_found = True
                record = RecordType.Parse(reader, context)
            except EOF as eof:
                context.abandon_record()
                if eof.rest:
                    self.append(Overflow(reader, eof))
                break
            except Exception:
                context.abandon_record()
                if ignore_errors:
                    continue
                raise
            self.extend(context.libraries)
            if dereference and refcount(record):
                continue
            if not keep_meta:
                record = record.unpack()
            self.append(record)

        owners = {
            id(value): record for record in context.completed if _is_referable(value := record.unpack())
        }
        order = _cut_cycles(self, owners)
        _bound_output(self, order, owners, keep_meta, log_warn)


RecordsByTypeCode: dict[int, type[Record]] = {
    0x00: SerializedStreamHeader,
    0x01: ClassWithId,
    0x02: SystemClassWithMembers,
    0x03: ClassWithMembers,
    0x04: SystemClassWithMembersAndTypes,
    0x05: ClassWithMembersAndTypes,
    0x06: BinaryObjectString,
    0x07: BinaryArray,
    0x08: MemberPrimitiveTyped,
    0x09: MemberReference,
    0x0A: Null,
    0x0B: MessageEnd,
    0x0C: BinaryLibrary,
    0x0D: ObjectNullMultiple256,
    0x0E: ObjectNullMultiple,
    0x0F: ArraySinglePrimitive,
    0x10: ArraySingleObject,
    0x11: ArraySingleString,
    0x14: ArraySingleString,
    0x15: MethodCall,
    0x16: MethodReturn,
}
