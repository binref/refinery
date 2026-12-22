"""
The schema language that `refinery.lib.asn1.reader` decodes by: records (`Seq`, `Set`) of fields
(`F`), lists (`SeqOf`, `SetOf`), alternatives (`Choice`), inner tags (`Tagged`) and universal type
numbers. A field may be declared to hold an encoding of another type, chosen by the value of an
earlier field (`declare`).
"""
from __future__ import annotations

import enum

from typing import Any

from refinery.lib.asn1.tree import packed_tag

_MISSING = object()

BOOLEAN = 1
INTEGER = 2
BIT_STRING = 3
OCTET_STRING = 4
NULL = 5
OID = 6
ENUMERATED = 10
UTF8_STRING = 12
SEQUENCE = 16
SET = 17
PRINTABLE_STRING = 19
IA5_STRING = 22
UTC_TIME = 23
GEN_TIME = 24
ANY = object()

CLASS_UNIVERSAL = 0
CLASS_APPLICATION = 1
CLASS_CONTEXT = 2

STRING_TYPES = frozenset({3, 4, 7, 12, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30})
"""
The universal types that BER may encode as constructed strings.
"""


class Seq:
    def __init__(self, *fields: F):
        self.fields = fields


class Set:
    def __init__(self, *fields: F):
        self.fields = fields


class SeqOf:
    def __init__(self, element: SchemaType):
        self.element = element


class SetOf:
    def __init__(self, element: SchemaType):
        self.element = element


class Choice:
    def __init__(self, *alternatives: F):
        self.alternatives = alternatives


class Tagged:
    """
    A type wrapped in a single context/application tag, used to represent an inner tag layer that
    survives an outer EXPLICIT tag (e.g. the [1] in `[0] EXPLICIT [1] IMPLICIT INTEGER`). The
    field's own outermost tag is carried on `F`; this wraps the remaining inner tag.
    """
    def __init__(self, inner: SchemaType, tag_num: int, explicit: bool, tag_class: int = CLASS_CONTEXT):
        self.inner = inner
        self.tag_num = tag_num
        self.explicit = explicit
        self.tag_class = tag_class


class Contains:
    """
    An OCTET STRING whose contents are the encoding of one element of the given type.
    """
    def __init__(self, schema: SchemaType):
        self.schema = schema


class Declared:
    """
    The type of the encoding that a field holds: one type, or a table of types by the value of
    an earlier field, given as the path of field names that leads to it. A table is keyed by the
    dotted form of an OBJECT IDENTIFIER or by the bytes of an OCTET STRING.
    """
    def __init__(self, table: SchemaType | dict[str | bytes, SchemaType], key: tuple[str, ...] = ()):
        self.table = table
        self.key = key


class Fit(enum.Enum):
    """
    How the tag of an element decides whether it fits a field: by the exact tag, by the tag
    whether constructed or not, by any tag, or by the alternatives of a CHOICE.
    """
    EXACT = 'exact'
    MASKED = 'masked'
    ANY = 'any'
    CHOICE = 'choice'


def expected_tag(schema: SchemaType) -> int | None:
    """
    The tag, as `refinery.lib.asn1.tree.Node.tag` stores it, that an element of the type has
    when it is not tagged by its field; `None` for types that do not decide the tag.
    """
    if isinstance(schema, int):
        return packed_tag(CLASS_UNIVERSAL, schema in (SEQUENCE, SET), schema)
    if isinstance(schema, (Seq, SeqOf)):
        return packed_tag(CLASS_UNIVERSAL, True, SEQUENCE)
    if isinstance(schema, (Set, SetOf)):
        return packed_tag(CLASS_UNIVERSAL, True, SET)
    if isinstance(schema, Tagged):
        return packed_tag(schema.tag_class, schema.explicit, schema.tag_num)
    return None


class F:
    """
    A field of a record or an alternative of a CHOICE. The tag that its elements carry is worked
    out from its tagging and its type when it is first needed, and again whenever either changes.
    """
    def __init__(
        self,
        name: str,
        type: SchemaType,
        implicit: int | None = None,
        explicit: int | None = None,
        optional: bool = False,
        default: Any = _MISSING,
        tag_class: int = CLASS_CONTEXT,
        transform: str | None = None,
    ):
        self.name = name
        self._type = type
        self._implicit = implicit
        self._explicit = explicit
        self._tag_class = tag_class
        self._fit: tuple[Fit, int] | None = None
        self.optional = optional or default is not _MISSING
        self.default = default
        self.transform = transform
        self.declared: Declared | None = None

    @property
    def type(self) -> SchemaType:
        return self._type

    @type.setter
    def type(self, value: SchemaType):
        self._type = value
        self._fit = None

    @property
    def implicit(self) -> int | None:
        return self._implicit

    @implicit.setter
    def implicit(self, value: int | None):
        self._implicit = value
        self._fit = None

    @property
    def explicit(self) -> int | None:
        return self._explicit

    @explicit.setter
    def explicit(self, value: int | None):
        self._explicit = value
        self._fit = None

    @property
    def tag_class(self) -> int:
        return self._tag_class

    @tag_class.setter
    def tag_class(self, value: int):
        self._tag_class = value
        self._fit = None

    @property
    def fit(self) -> tuple[Fit, int]:
        """
        How an element fits the field, and the tag it is compared with.
        """
        if (fit := self._fit) is None:
            fit = self._fit = self._work_out_fit()
        return fit

    def _work_out_fit(self) -> tuple[Fit, int]:
        if self._explicit is not None:
            return Fit.EXACT, packed_tag(self._tag_class, True, self._explicit)
        if self._implicit is not None:
            return Fit.MASKED, packed_tag(self._tag_class, False, self._implicit)
        schema = self._type
        if (tag := expected_tag(schema)) is None:
            return (Fit.CHOICE if isinstance(schema, Choice) else Fit.ANY), 0
        if isinstance(schema, int) and schema in STRING_TYPES or isinstance(schema, Tagged) and not schema.explicit:
            return Fit.MASKED, tag
        return Fit.EXACT, tag


def declare(record: SchemaType, name: str, table: SchemaType | dict[str | bytes, SchemaType], key: str | None = None):
    """
    Declares that the field `name` of the record holds an encoding of the given type, or of the
    type that the table gives for the value at `key`: a path of field names, separated by dots,
    whose first part names an earlier field of the record.
    """
    if not isinstance(record, (Seq, Set)):
        raise TypeError('only the fields of a record can be declared')
    names = [field.name for field in record.fields]
    path = () if key is None else tuple(key.split('.'))
    if name not in names:
        raise LookupError(F'the record has no field {name}')
    if path and path[0] not in names[:names.index(name)]:
        raise LookupError(F'the key {key} of {name} does not start at an earlier field')
    record.fields[names.index(name)].declared = Declared(table, path)


class ASN1SchemaMismatch(Exception):
    pass


SchemaType = int | Seq | Set | SeqOf | SetOf | Choice | Tagged | object
