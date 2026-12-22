from __future__ import annotations

import codecs

from collections import OrderedDict
from typing import TYPE_CHECKING, Any

from refinery.lib.asn1.schema import (
    _MISSING,
    ANY,
    CLASS_UNIVERSAL,
    SEQUENCE,
    SET,
    ASN1SchemaMismatch,
    Choice,
    SchemaType,
    Seq,
    SeqOf,
    Set,
    SetOf,
    Tagged,
)
from refinery.lib.asn1.values import OID_NAMES, STRING_ENCODINGS
from refinery.lib.structures import StructReader

if TYPE_CHECKING:
    ASN1Value = (
        None
        | bool
        | int
        | float
        | str
        | bytes
        | list
        | dict[str, Any]
        | OrderedDict[str, Any]
        | object
    )


class ASN1Reader(StructReader[memoryview]):

    _EOC = object()

    _STRING_ENCODINGS = STRING_ENCODINGS

    _TAG_CLASS_NAMES = ('universal', 'application', 'context', 'private')

    _OID_NAMES = OID_NAMES

    def __init__(
        self,
        data: memoryview | StructReader[memoryview],
        bigendian: bool | None = None,
        span_schema: SchemaType | None = None,
    ):
        super().__init__(data, bigendian)
        self._span_schema = span_schema
        self.spans: dict[int, tuple[int, int]] = {}

    def _read_tag(self) -> tuple[int, bool, int]:
        b = self.u8()
        tag_class = (b >> 6) & 3
        constructed = bool(b & 0x20)
        tag_number = b & 0x1F
        if tag_number == 0x1F:
            tag_number = 0
            while True:
                b = self.u8()
                tag_number = (tag_number << 7) | (b & 0x7F)
                if not (b & 0x80):
                    break
        return tag_class, constructed, tag_number

    def _read_length(self) -> int:
        b = self.u8()
        if b < 0x80:
            return b
        if b == 0x80:
            return -1
        n = b & 0x7F
        length = 0
        for _ in range(n):
            length = (length << 8) | self.u8()
        return length

    def _read_children(self, length: int) -> list[ASN1Value]:
        if length < 0:
            children: list[ASN1Value] = []
            while True:
                item = self.read_tlv()
                if item is self._EOC:
                    break
                children.append(item)
            return children
        end = self.tell() + length
        children = []
        while self.tell() < end:
            children.append(self.read_tlv())
        return children

    @staticmethod
    def _try_decode_nested(data: bytes) -> ASN1Value | None:
        n = len(data)
        if n < 2:
            return None
        i = 1
        if (data[0] & 0x1F) == 0x1F:
            while i < n and (data[i] & 0x80):
                i += 1
            i += 1
        if i >= n:
            return None
        lb = data[i]
        i += 1
        if lb < 0x80:
            total = i + lb
        elif lb == 0x80:
            total = -1
        else:
            nlen = lb & 0x7F
            if i + nlen > n:
                return None
            total = i + nlen + int.from_bytes(data[i:i + nlen], 'big')
        if total >= 0 and total != n:
            # A definite-length TLV that does not frame the whole buffer can never
            # satisfy the full-consumption check below, so skip the speculative parse.
            return None
        try:
            reader = ASN1Reader(memoryview(data), bigendian=True)
            result = reader.read_tlv()
            if result is not reader._EOC and reader.remaining_bytes == 0:
                return result
        except Exception:
            pass
        return None

    @classmethod
    def _decode_oid(cls, data: bytes | memoryview) -> str:
        subids: list[int] = []
        value = 0
        for b in data:
            value = (value << 7) | (b & 0x7F)
            if not (b & 0x80):
                subids.append(value)
                value = 0
        if not subids:
            return ''
        first = subids[0]
        if first < 40:
            components = [0, first]
        elif first < 80:
            components = [1, first - 40]
        else:
            components = [2, first - 80]
        components.extend(subids[1:])
        dotted = '.'.join(str(c) for c in components)
        return cls._OID_NAMES.get(dotted, dotted)

    @staticmethod
    def _decode_relative_oid(data: bytes | memoryview) -> str:
        subids: list[int] = []
        value = 0
        for b in data:
            value = (value << 7) | (b & 0x7F)
            if not (b & 0x80):
                subids.append(value)
                value = 0
        return '.'.join(str(c) for c in subids)

    @staticmethod
    def _decode_real(content: bytes | memoryview) -> float:
        if not content:
            return 0.0
        fb = content[0]
        if fb == 0x40:
            return float('inf')
        if fb == 0x41:
            return float('-inf')
        if fb == 0x42:
            return float('nan')
        if fb == 0x43:
            return -0.0
        if fb & 0x80:
            sign = -1 if (fb & 0x40) else 1
            base = [2, 8, 16, 2][(fb >> 4) & 3]
            scale = (fb >> 2) & 3
            ef = fb & 3
            idx = 1
            if ef < 3:
                elen = ef + 1
            elif idx < len(content):
                elen = content[idx]
                idx += 1
            else:
                return 0.0
            exp = int.from_bytes(content[idx:idx + elen], 'big', signed=True)
            idx += elen
            n = int.from_bytes(content[idx:], 'big', signed=False)
            if n == 0:
                return sign * 0.0
            magnitude = exp * (base.bit_length() - 1)
            if magnitude > 1100:
                return sign * float('inf')
            if magnitude < -1100:
                return sign * 0.0
            try:
                return float(sign * n * (2 ** scale) * (base ** exp))
            except OverflowError:
                return sign * float('inf')
        try:
            return float(codecs.decode(content[1:], 'ascii').replace(',', '.'))
        except (ValueError, UnicodeDecodeError):
            return 0.0

    def _decode_universal_primitive(self, tag_number: int, content: bytes | memoryview) -> ASN1Value:
        if tag_number == 1:  # BOOLEAN
            return any(content)
        if tag_number == 2:  # INTEGER
            return int.from_bytes(content, 'big', signed=True) if content else 0
        if tag_number == 3:  # BIT STRING
            if not content:
                return b''
            unused = content[0]
            payload = bytes(content[1:])
            if unused == 0:
                nested = self._try_decode_nested(payload)
                if nested is not None:
                    return nested
            return payload
        if tag_number == 4:  # OCTET STRING
            content = bytes(content)
            nested = self._try_decode_nested(content)
            return nested if nested is not None else content
        if tag_number == 5:  # NULL
            return None
        if tag_number == 6:  # OBJECT IDENTIFIER
            return self._decode_oid(content)
        if tag_number == 9:  # REAL
            return self._decode_real(content)
        if tag_number == 10:  # ENUMERATED
            return int.from_bytes(content, 'big', signed=True) if content else 0
        if tag_number == 13:  # RELATIVE-OID
            return self._decode_relative_oid(content)
        enc = self._STRING_ENCODINGS.get(tag_number)
        if enc is not None:
            try:
                return bytes(content).decode(enc)
            except UnicodeDecodeError:
                return bytes(content)
        return bytes(content)

    @staticmethod
    def _unwrap_single(children: list) -> ASN1Value:
        if len(children) == 1 and isinstance(children[0], (list, dict)):
            return children[0]
        return children

    def read_tlv(self) -> ASN1Value:
        tag_class, constructed, tag_number = self._read_tag()

        if tag_class == 0 and not constructed and tag_number == 0:
            self._read_length()
            return self._EOC

        length = self._read_length()

        if tag_class == 0:
            if constructed:
                return self._unwrap_single(self._read_children(length))
            content = bytes(self.read_exactly(length)) if length > 0 else b''
            return self._decode_universal_primitive(tag_number, content)

        if constructed:
            value = self._unwrap_single(self._read_children(length))
        else:
            content = bytes(self.read_exactly(length)) if length > 0 else b''
            nested = self._try_decode_nested(content)
            value = nested if nested is not None else content

        return {'tag': F'{self._TAG_CLASS_NAMES[tag_class]}-{tag_number}', 'value': value}

    def _expected_tag(self, schema_type: SchemaType) -> tuple[int, bool, int] | None:
        if schema_type is ANY:
            return None
        if isinstance(schema_type, int):
            constructed = schema_type in (SEQUENCE, SET)
            return (CLASS_UNIVERSAL, constructed, schema_type)
        if isinstance(schema_type, Seq):
            return (CLASS_UNIVERSAL, True, SEQUENCE)
        if isinstance(schema_type, Set):
            return (CLASS_UNIVERSAL, True, SET)
        if isinstance(schema_type, SeqOf):
            return (CLASS_UNIVERSAL, True, SEQUENCE)
        if isinstance(schema_type, SetOf):
            return (CLASS_UNIVERSAL, True, SET)
        if isinstance(schema_type, Tagged):
            return (schema_type.tag_class, schema_type.explicit, schema_type.tag_num)
        if isinstance(schema_type, Choice):
            return None
        return None

    def _decode_schema_primitive(self, tag_number: int, length: int) -> ASN1Value:
        content = bytes(self.read_exactly(length)) if length > 0 else b''
        return self._decode_universal_primitive(tag_number, content)

    def _skip_u16_padding(self):
        if (zero := self.peek(2) == B'\0\0'):
            self.skip(2)
        return zero

    def _decode_constructed_children(self, length: int, element_schema: SchemaType) -> list[ASN1Value]:
        children: list[ASN1Value] = []
        if length < 0:
            while True:
                if self.remaining_bytes >= 2 and self._skip_u16_padding():
                    break
                child = self.decode_with_schema(element_schema)
                if child is self._EOC:
                    break
                children.append(child)
        else:
            end = self.tell() + length
            while self.tell() < end:
                children.append(self.decode_with_schema(element_schema))
        if isinstance(element_schema, (SetOf, SeqOf)):
            return [item for child in children for item in child]
        return children

    def _decode_seq(self, schema: Seq | Set, length: int) -> OrderedDict[str, ASN1Value]:
        indefinite = length < 0
        if indefinite:
            end = self.tell() + self.remaining_bytes
        else:
            end = self.tell() + length
        result: OrderedDict[str, ASN1Value] = OrderedDict()

        eoc = False
        for index, field in enumerate(schema.fields):
            exhausted = self.tell() >= end
            if not exhausted and indefinite and self.remaining_bytes >= 2:
                exhausted = eoc = self._skip_u16_padding()
            if exhausted:
                for missing in schema.fields[index:]:
                    if missing.default is not _MISSING:
                        result[missing.name] = missing.default
                    elif not missing.optional:
                        raise ASN1SchemaMismatch(
                            F'required field {missing.name!r} missing: no more data')
                break

            pos = self.tell()
            tag_class, constructed, tag_number = self._read_tag()
            fld_length = self._read_length()

            matched = False
            value: ASN1Value = None

            if field.explicit is not None:
                if tag_class == field.tag_class and tag_number == field.explicit and constructed:
                    value = self.decode_with_schema(field.type)
                    if fld_length < 0 and self.remaining_bytes >= 2:
                        self._skip_u16_padding()
                    matched = True
            elif field.implicit is not None:
                if tag_class == field.tag_class and tag_number == field.implicit:
                    value = self._decode_implicit(field.type, fld_length, constructed)
                    matched = True
            else:
                expected = self._expected_tag(field.type)
                if expected is None:
                    self.seekset(pos)
                    if isinstance(field.type, Choice):
                        value = self._decode_choice(field.type, end)
                    else:
                        value = self.read_tlv()
                    matched = True
                elif (tag_class, constructed, tag_number) == expected:
                    value = self._decode_typed_body(field.type, fld_length, constructed)
                    matched = True

            if not matched:
                self.seekset(pos)
                if field.optional:
                    if field.default is not _MISSING:
                        result[field.name] = field.default
                    continue
                raise ASN1SchemaMismatch(
                    F'required field {field.name!r}: expected tag mismatch')

            result[field.name] = value

        if indefinite and not eoc and self.remaining_bytes >= 2:
            self._skip_u16_padding()

        return result

    def _decode_implicit(self, schema_type: SchemaType, length: int, constructed: bool) -> ASN1Value:
        if isinstance(schema_type, int):
            if schema_type in (SEQUENCE, SET):
                return self._decode_constructed_children(length, ANY)
            return self._decode_schema_primitive(schema_type, length)
        if isinstance(schema_type, (Seq, Set)):
            return self._decode_seq(schema_type, length)
        if isinstance(schema_type, SeqOf):
            return self._decode_constructed_children(length, schema_type.element)
        if isinstance(schema_type, SetOf):
            return self._decode_constructed_children(length, schema_type.element)
        if length < 0:
            return self._read_children(length)
        content = bytes(self.read_exactly(length)) if length > 0 else b''
        nested = self._try_decode_nested(content)
        return nested if nested is not None else content

    def _decode_typed_body(self, schema_type: SchemaType, length: int, constructed: bool) -> ASN1Value:
        if isinstance(schema_type, int):
            if constructed:
                return self._read_children(length)
            return self._decode_schema_primitive(schema_type, length)
        if isinstance(schema_type, (Seq, Set)):
            return self._decode_seq(schema_type, length)
        if isinstance(schema_type, SeqOf):
            return self._decode_constructed_children(length, schema_type.element)
        if isinstance(schema_type, SetOf):
            return self._decode_constructed_children(length, schema_type.element)
        if constructed:
            return self._read_children(length)
        content = bytes(self.read_exactly(length)) if length > 0 else b''
        return self._decode_universal_primitive(0, content)

    def _decode_choice(self, schema: Choice, end: int | None = None) -> ASN1Value:
        pos = self.tell()
        tag_class, constructed, tag_number = self._read_tag()
        fld_length = self._read_length()

        has_untagged = False
        for alt in schema.alternatives:
            if alt.explicit is not None:
                if tag_class == alt.tag_class and tag_number == alt.explicit and constructed:
                    return self.decode_with_schema(alt.type)
            elif alt.implicit is not None:
                if tag_class == alt.tag_class and tag_number == alt.implicit:
                    return self._decode_implicit(alt.type, fld_length, constructed)
            else:
                has_untagged = True
                expected = self._expected_tag(alt.type)
                if expected is None or (tag_class, constructed, tag_number) == expected:
                    return self._decode_typed_body(alt.type, fld_length, constructed)

        if not has_untagged:
            raise ASN1SchemaMismatch(
                F'no CHOICE alternative matched: class={tag_class} number={tag_number}')

        self.seekset(pos)
        return self.read_tlv()

    def decode_with_schema(self, schema: SchemaType) -> ASN1Value:
        if schema is not self._span_schema:
            return self._decode_with_schema(schema)
        start = self.tell()
        value = self._decode_with_schema(schema)
        if isinstance(value, (dict, list)):
            self.spans[id(value)] = (start, self.tell())
        return value

    def _decode_with_schema(self, schema: SchemaType) -> ASN1Value:
        if schema is ANY:
            return self.read_tlv()

        if isinstance(schema, int):
            tag_class, constructed, tag_number = self._read_tag()
            length = self._read_length()
            if tag_class != CLASS_UNIVERSAL or tag_number != schema:
                raise ASN1SchemaMismatch(
                    F'expected universal tag {schema}, got class={tag_class} number={tag_number}')
            return self._decode_typed_body(schema, length, constructed)

        if isinstance(schema, Seq):
            tag_class, constructed, tag_number = self._read_tag()
            length = self._read_length()
            if tag_class != CLASS_UNIVERSAL or tag_number != SEQUENCE or not constructed:
                raise ASN1SchemaMismatch(
                    F'expected SEQUENCE, got class={tag_class} constructed={constructed} number={tag_number}')
            return self._decode_seq(schema, length)

        if isinstance(schema, Set):
            tag_class, constructed, tag_number = self._read_tag()
            length = self._read_length()
            if tag_class != CLASS_UNIVERSAL or tag_number != SET or not constructed:
                raise ASN1SchemaMismatch(
                    F'expected SET, got class={tag_class} constructed={constructed} number={tag_number}')
            return self._decode_seq(schema, length)

        if isinstance(schema, SeqOf):
            tag_class, constructed, tag_number = self._read_tag()
            length = self._read_length()
            if tag_class != CLASS_UNIVERSAL or tag_number != SEQUENCE or not constructed:
                raise ASN1SchemaMismatch('expected SEQUENCE OF')
            return self._decode_constructed_children(length, schema.element)

        if isinstance(schema, SetOf):
            tag_class, constructed, tag_number = self._read_tag()
            length = self._read_length()
            if tag_class != CLASS_UNIVERSAL or tag_number != SET or not constructed:
                raise ASN1SchemaMismatch('expected SET OF')
            return self._decode_constructed_children(length, schema.element)

        if isinstance(schema, Tagged):
            tag_class, constructed, tag_number = self._read_tag()
            length = self._read_length()
            if tag_class != schema.tag_class or tag_number != schema.tag_num:
                raise ASN1SchemaMismatch(
                    F'expected tag [{schema.tag_num}], got class={tag_class} number={tag_number}')
            if schema.explicit:
                return self.decode_with_schema(schema.inner)
            return self._decode_implicit(schema.inner, length, constructed)

        if isinstance(schema, Choice):
            return self._decode_choice(schema)

        raise ASN1SchemaMismatch(F'unknown schema type: {type(schema)}')
