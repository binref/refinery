from __future__ import annotations

import re

from email.errors import HeaderParseError
from email.header import decode_header

from refinery.lib.decorators import unicoded
from refinery.units import Unit


class mimewords(Unit):
    """
    Implements the decoding of MIME encoded-word syntax from RFC-2047. Words that cannot be decoded,
    for example because they name an unknown charset, are left unchanged.
    """
    @classmethod
    def convert(cls, text: str) -> str:
        """
        Decodes all MIME words in the given text, except for those that cannot be decoded.
        """
        def replacer(match: re.Match[str]) -> str:
            word = match[0]
            try:
                (raw, charset), = decode_header(word)
                if charset is None:
                    return word
                codec = charset.partition('*')[0]
                return raw.decode(codec, 'surrogateescape')
            except (HeaderParseError, LookupError, ValueError):
                return word
        return re.sub(R"=(?:\?[^\?]*){3}\?=", replacer, text)

    @unicoded
    def process(self, data):
        return self.convert(data)
