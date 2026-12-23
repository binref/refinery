"""
Converts a PKCS#7/CMS ContentInfo to data that serializes as JSON: names flattened, times in ISO
8601 form, attribute values decoded by their types, OBJECT IDENTIFIERs by name, and every
certificate that is not damaged annotated with the SHA-1 hash of its encoding.
"""
from __future__ import annotations

import hashlib

from refinery.lib.asn1.defs import Certificate, ContentInfo, SignedContentInfo
from refinery.lib.asn1.reader import Element, Items, Record, decode
from refinery.lib.asn1.schema import Seq, Set
from refinery.lib.asn1.tree import damaged
from refinery.lib.asn1.values import BitString, Invalid, ObjectId, Time


def _unsign(data):
    if isinstance(data, bool):
        return data
    if isinstance(data, int):
        if data < 0:
            nbytes = ((~data).bit_length() + 8) // 8
            data += 1 << (8 * nbytes)
        if data > 0xFFFFFFFF_FFFFFFFF:
            nbytes = (data.bit_length() + 7) // 8
            data = data.to_bytes(nbytes, 'big').hex().upper()
        return data
    elif isinstance(data, dict):
        for key in list(data):
            data[key] = _unsign(data[key])
    elif isinstance(data, list):
        return [_unsign(x) for x in data]
    return data


def _name(item: object) -> dict:
    result = {}
    kept = []
    if isinstance(item, Items):
        for attribute in item:
            if isinstance(attribute, Record) and isinstance(oid := attribute.get('type'), ObjectId):
                result[oid.name] = json_data(attribute.get('value'))
                if isinstance(extra := attribute.get('...'), list):
                    kept.extend(json_data(entry) for entry in extra)
            else:
                kept.append(json_data(attribute))
    if kept:
        result['...'] = kept
    return result


def _attributes(item: object) -> object:
    if not isinstance(item, list):
        return json_data(item)
    result = []
    for attribute in item:
        if not isinstance(attribute, Record):
            result.append(json_data(attribute))
            continue
        oid = attribute.get('attrType')
        values = attribute.get('attrValues', [])
        values = [json_data(entry) for entry in values] if isinstance(values, list) else [json_data(values)]
        entry: dict[str, object] = {'type': json_data(oid)}
        if len(values) == 1:
            entry['value'] = values[0]
        else:
            entry['values'] = values
        if isinstance(extra := attribute.get('...'), list):
            entry['...'] = [json_data(kept) for kept in extra]
        result.append(entry)
    return result


def json_data(item: object) -> object:
    """
    A decoded value as data ready for JSON serialization, converted as `parse_content_info`
    converts a ContentInfo.
    """
    if type(item) is Record:
        schema = item.schema
        transforms = {field.name: field.transform for field in schema.fields} if isinstance(schema, (Seq, Set)) else {}
        result = {}
        for key, entry in item.items():
            transform = transforms.get(key)
            if transform == 'name':
                result[key] = _name(entry)
            elif transform == 'attributes':
                result[key] = _attributes(entry)
            else:
                result[key] = json_data(entry)
        if schema is Certificate and not damaged(item.node):
            node = item.node
            result['fingerprint'] = hashlib.sha1(item.view[node.start:node.end]).hexdigest()
        return result
    if type(item) is int:
        return _unsign(item)
    if type(item) is ObjectId:
        return item.name
    if type(item) is Items or type(item) is list:
        return [json_data(entry) for entry in item]
    if type(item) is memoryview or type(item) is bytes or type(item) is bytearray:
        return item.hex().upper()
    if type(item) is Element or type(item) is dict:
        return {key: json_data(entry) for key, entry in item.items()}
    if type(item) is Time:
        return item.isoformat()
    if type(item) is BitString:
        return item.bits if item.unused else item.data.hex().upper()
    if type(item) is Invalid:
        return item.data.hex().upper()
    return item


def parse_content_info(data: bytes | bytearray | memoryview, signed: bool = False) -> dict:
    """
    Decode a PKCS#7/CMS ContentInfo and return it as data ready for JSON serialization. Damaged
    parts are kept as far as their bytes allow. A certificate is annotated with the SHA-1 of its
    bytes as its fingerprint, unless they are not one well-formed element: when it is cut or its
    lengths disagree with its contents, which bytes are the certificate is not known. Negative
    integers are converted to their unsigned representation and integers beyond 64 bits to
    hexadecimal text. When `signed` is set, the content is decoded as SignedData, whatever content
    type the ContentInfo names.
    """
    result = decode(data, SignedContentInfo if signed else ContentInfo).value
    if not isinstance(result, Record):
        raise RuntimeError('The ContentInfo data did not parse as a dictionary.')
    converted = json_data(result)
    assert isinstance(converted, dict)
    return converted
