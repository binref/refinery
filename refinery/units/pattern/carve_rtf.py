from __future__ import annotations

import re

from typing import NamedTuple

from refinery.units import Unit


class _OpenDocument(NamedTuple):
    start: int
    depth: int


class carve_rtf(Unit):
    """
    Extracts anything from the input data that looks like an RTF document.
    """

    def process(self, data: bytearray):
        view = memoryview(data)
        depth = 0
        opened: list[_OpenDocument] = []
        closed: list[tuple[int, int]] = []

        for token in re.finditer(BR'\\?(\{\\rtf|[{}])|\\.', view, re.DOTALL | re.IGNORECASE):
            brace = token[1]
            if brace is None:
                continue
            start, end = token.span(1)
            escaped = start > token.start()
            if brace == B'}':
                if escaped:
                    continue
                while opened and opened[-1].depth == depth:
                    start = opened.pop().start
                    while closed and closed[-1][0] > start:
                        closed.pop()
                    closed.append((start, end))
                depth -= 1
            else:
                if not escaped:
                    depth += 1
                if brace != B'{':
                    opened.append(_OpenDocument(start, depth))

        for start, end in closed:
            yield self.carved(view[start:end], start, end)
