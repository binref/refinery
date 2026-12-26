"""
A reader for QR codes. The main entry point is `load`; `refinery.lib.qr.reader.codes` tells more
about each code than its payload.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from PIL.Image import Image


def load(image: Image) -> list[bytes]:
    """
    The payloads of all QR codes in a picture.
    """
    from refinery.lib.qr.reader import codes
    return [code.payload for code in codes(image) if code.payload]
