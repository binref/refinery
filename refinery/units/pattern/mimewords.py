from __future__ import annotations

import codecs
import itertools
import re

from email.errors import HeaderParseError
from email.header import decode_header
from typing import Iterable, NamedTuple

from refinery.lib.decorators import unicoded
from refinery.units import Unit

_ENCODED_WORD = re.compile(R'=(?:\?[^\?]*){3}\?=')
_FOLDED_SPACE = re.compile(R'(?:[ \t]|\r?\n(?=[ \t]))*')

_CODEC_BY_CHARSET = {
    'iso-8859-8-e' : 'iso-8859-8',
    'iso-8859-8-i' : 'iso-8859-8',
    'windows-874'  : 'cp874',
}


class _DecodableWord(NamedTuple):
    data: bytes
    codec: str

    @classmethod
    def parse(cls, word: str) -> _DecodableWord | None:
        """
        Parses a single MIME word; the result is `None` if the word cannot be decoded.
        """
        try:
            (data, charset), = decode_header(word)
            if charset is None:
                return None
            codec: str = charset.partition('*')[0]
            codec = _CODEC_BY_CHARSET.get(codec, codec)
            codecs.lookup(codec)
            data.decode(codec, 'surrogateescape')
        except (HeaderParseError, LookupError, ValueError):
            return None
        else:
            return cls(data, codec)


def _decode_adjacent(words: Iterable[_DecodableWord]) -> str:
    """
    Decodes words that have nothing but space between them. Each word should be complete by itself,
    but some mail programs split a character between two words. If a word is not complete, all
    adjacent words with the same codec are therefore decoded as one.
    """
    def decode(codec: str, parts: list[bytes]) -> str:
        for complete in (parts, [B''.join(parts)]):
            try:
                return ''.join(part.decode(codec) for part in complete)
            except ValueError:
                continue
        return ''.join(part.decode(codec, 'surrogateescape') for part in parts)

    return ''.join(
        decode(codec, [word.data for word in group])
        for codec, group in itertools.groupby(words, lambda word: word.codec)
    )


class mimewords(Unit):
    """
    Implements the decoding of MIME encoded-word syntax from RFC-2047. Words that cannot be decoded,
    for example because they name an unknown charset, are left unchanged.
    """
    @classmethod
    def convert(cls, text: str) -> str:
        """
        Decodes all MIME words in the given text, except for those that cannot be decoded. The space
        between two adjacent decoded words is not part of the text and is removed.
        """
        output: list[str] = []
        adjacent: list[_DecodableWord] = []
        cursor = 0

        for match in _ENCODED_WORD.finditer(text):
            space = text[cursor:match.start()]
            cursor = match.end()
            word = _DecodableWord.parse(match[0])
            if word is None or not _FOLDED_SPACE.fullmatch(space):
                output.append(_decode_adjacent(adjacent))
                output.append(space)
                adjacent.clear()
            elif not adjacent:
                output.append(space)
            if word is None:
                output.append(match[0])
            else:
                adjacent.append(word)

        output.append(_decode_adjacent(adjacent))
        output.append(text[cursor:])
        return ''.join(output)

    @unicoded
    def process(self, data):
        return self.convert(data)
