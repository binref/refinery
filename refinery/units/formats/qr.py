from __future__ import annotations

from refinery.lib.structures import MemoryFile
from refinery.units import Unit


class qr(Unit):
    """
    Decode QR codes from images.

    This unit uses a pure-Python QR decoder that supports standard QR codes (versions 1-40,
    all error correction levels and encoding modes). The only external dependency is Pillow
    for image loading. Text in Kanji is returned as Shift-JIS, and Chinese text as GB2312.

    A message can be split across a series of QR codes, which the specification calls structured
    append. Each code of a series is a separate output with the meta variables `part`, which
    counts from 1, `parts`, and `series`, a number that all codes of the same series share.

    Codes that hold product data are marked with a symbol called FNC1, as in GS1 QR codes. Their
    alphanumeric text separates fields by a percent sign, which is returned as the byte 1D, and
    two percent signs in a row stand for a single one. If such a code names the industry that
    defines its format, then the payload begins with this indicator, a letter or two digits.
    """
    @classmethod
    def handles(cls, data) -> bool | None:
        from refinery.lib.id import get_image_format
        if get_image_format(data) is not None:
            return True

    @Unit.Requires('Pillow', 1)
    def _image():
        from PIL import Image
        return Image

    def process(self, data):
        from refinery.lib.qr.reader import codes
        try:
            img = self._image.open(MemoryFile(data, output=bytes))
        except ImportError:
            raise
        except Exception:
            raise ValueError('the input data is not recognized as an image')
        for code in codes(img):
            if code.unknown is not None:
                self.log_warn(F'the payload is incomplete: it continues with text of unknown kind {code.unknown}')
            if code.missing:
                self.log_warn(F'the payload is incomplete: {code.missing} of its characters could not be read')
            if not code.payload:
                continue
            if (series := code.series) is None:
                yield code.payload
            else:
                yield self.labelled(
                    code.payload,
                    part=series.part,
                    parts=series.parts,
                    series=series.identifier,
                )
