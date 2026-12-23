from __future__ import annotations

from itertools import islice

from refinery.lib.asn1.schema import STRING_TYPES
from refinery.lib.asn1.tree import Extent, Extents
from refinery.units import Unit


def _holds_several_elements(extents: Extents, element: Extent) -> bool:
    while True:
        if not element.constructed or (element.tag_class == 0 and element.number in STRING_TYPES):
            return False
        children = list(islice(extents.children(element), 2))
        if len(children) != 1:
            return len(children) >= 2
        child, = children
        if child.tag_class == 0 and (not child.constructed or child.number in STRING_TYPES):
            return False
        element = child


class carve_der(Unit):
    """
    Extracts anything from the input data that is a well-formed DER or BER sequence.

    The unit reads an element at every offset where a byte with value 0x30 is found, since this
    can indicate the start of an ASN.1 SEQUENCE. The element is carved at its own length, which
    has no limit, when it and every element inside it is well-formed, lengths of indefinite form
    included, and when it holds at least two elements below any wrappers that hold only one. What
    is read at each offset of the input is remembered, so that the time it takes to carve grows
    linearly with the size of the input, up to a logarithmic factor. A structure of more than
    1,000,000 elements is not carved, since it is too large to be read whole.
    """
    def process(self, data: bytearray):
        view = memoryview(data)
        extents = Extents(view)
        cursor = 0
        while (pos := data.find(0x30, cursor)) >= 0:
            cursor = pos + 1
            if pos + 1 < len(data) and data[pos + 1] == 0:
                continue
            element = extents.whole(pos)
            if element is None or not _holds_several_elements(extents, element):
                self.log_debug(F'0x{pos:08X}: not a well-formed DER sequence')
                continue
            cursor = element.end
            yield self.carved(bytes(view[pos:cursor]), pos, cursor)
