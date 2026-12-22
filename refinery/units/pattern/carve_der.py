from __future__ import annotations

from refinery.lib.asn1.schema import STRING_TYPES
from refinery.lib.asn1.tree import Node, damaged, parse
from refinery.units import Unit

WINDOW = 10_000
"""
The number of bytes after an offset within which an element at that offset is read.
"""


def _holds_several_elements(node: Node) -> bool:
    while True:
        children = node.children
        if children is None or (node.tag_class == 0 and node.number in STRING_TYPES):
            return False
        if len(children) != 1:
            return len(children) >= 2
        child = children[0]
        if child.tag_class == 0 and (child.children is None or child.number in STRING_TYPES):
            return False
        node = child


class carve_der(Unit):
    """
    Extracts anything from the input data that is a well-formed DER or BER sequence.

    The unit reads an element at every offset where a byte with value 0x30 is found, since this
    can indicate the start of an ASN.1 SEQUENCE, within the next 10,000 bytes. The element is
    carved at its own length when it and every element inside it is well-formed, lengths of
    indefinite form included, and when it holds at least two elements below any wrappers that
    hold only one. An element longer than 10,000 bytes is therefore not carved whole, and the
    carving can be slow on input that holds many long candidates.
    """
    def process(self, data: bytearray):
        view = memoryview(data)
        cursor = 0
        while (pos := data.find(0x30, cursor)) >= 0:
            cursor = pos + 1
            if pos + 1 < len(data) and data[pos + 1] == 0:
                continue
            node = parse(view, pos, min(pos + WINDOW, len(data)))
            if node is None or damaged(node) or not _holds_several_elements(node):
                self.log_debug(F'0x{pos:08X}: not a well-formed DER sequence')
                continue
            cursor = node.end
            yield self.carved(bytes(view[pos:cursor]), pos, cursor)
