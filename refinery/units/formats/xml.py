from __future__ import annotations

from refinery.lib import xml
from refinery.lib.id import is_likely_xml
from refinery.lib.meta import is_valid_variable_name, metavars
from refinery.lib.structures import MemoryFile
from refinery.units.formats import UnpackResult, XMLToPathExtractorUnit
from refinery.units.sinks.ppxml import ppxml


class xtxml(XMLToPathExtractorUnit):
    """
    Extract values from an XML document.

    Elements that have the same parent are named by an attribute if it has a different value for
    each of them, and by their tag otherwise. Elements with the same name are numbered: The fields
    in the second of several rows have the paths `row/2/field/1`, `row/2/field/2`, and so on. A
    pattern can leave out numbers, starting with the last one: The pattern `row/2/field` selects
    every field in the second row, and `row/field` selects every field in every row.
    """
    def unpack(self, data):
        if (root := xml.parse(data.strip())) is None:
            raise ValueError('The XML document has no root element.')
        for node, path, base in self._elements(metavars(data), root):
            def extract(node: xml.XMLNode = node):
                if not node.children:
                    return node.content.encode(self.codec)
                with MemoryFile() as stream:
                    node.write(stream)
                    return bytes(stream.getvalue() | ppxml)

            attributes = {
                self._normalize_key(k): self._normalize_val(v)
                for k, v in node.attributes.items()
            }

            if not all(
                is_valid_variable_name(k, allow_derivations=False) for k in attributes
            ):
                attributes = {F'_{k}': v for k, v in attributes.items()}

            yield UnpackResult(path, extract, base, **attributes)

    @classmethod
    def handles(cls, data):
        return is_likely_xml(data)
