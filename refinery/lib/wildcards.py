"""
Wildcard patterns for paths that contain numbers which a pattern can leave out.
"""
from __future__ import annotations

import fnmatch
import re

from refinery.lib.types import NamedTuple


class _Progress(NamedTuple):
    """
    The positions in a pattern that can be reached by reading the beginning of a path: once with all
    its numbers, and once for all the shorter paths, where at least the last number is left out.
    """
    complete: int
    shortened: int


class NumberedPathMatcher:
    """
    Tells whether a wildcard pattern matches a path or one of the shorter paths that are left when
    the numbers are removed from it one after the other, starting with the last one. It reads the
    path once for all of them. Paths that are checked one after the other often begin with the same
    parts, and these are not read again. The syntax of the patterns is that of `fnmatch`.

    A set of positions in the pattern is represented by an integer: The bit at index `k` is set if
    the first `k` tokens of the pattern match the text that was read.
    """
    def __init__(self, pattern: str, separator: str, ignorecase: bool = False):
        flags = re.IGNORECASE if ignorecase else re.NOFLAG
        tokens: list[str] = re.findall(R'\*+|\[!?+\]?+[^\]]*\]|.', pattern, re.DOTALL)
        self._separator = separator
        self._characters: list[tuple[int, re.Pattern[str]]] = []
        self._repeats = 0
        for index, token in enumerate(tokens):
            if token.startswith('*'):
                self._repeats |= 1 << index
            else:
                self._characters.append((1 << index, re.compile(fnmatch.translate(token), flags)))
        self._end = 1 << len(tokens)
        self._accepting: dict[str, int] = {}
        self._parts: list[str | int] = []
        self._progress = [_Progress(self._skip_repeats(1), 0)]

    def _skip_repeats(self, positions: int) -> int:
        return positions | (positions & self._repeats) << 1

    def _tokens_accepting(self, character: str) -> int:
        try:
            return self._accepting[character]
        except KeyError:
            accepting = sum(bit for bit, token in self._characters if token.match(character))
            self._accepting[character] = accepting
            return accepting

    def _read(self, positions: int, text: str) -> int:
        for character in text:
            if not positions:
                break
            advanced = (positions & self._tokens_accepting(character)) << 1
            positions = self._skip_repeats(advanced | positions & self._repeats)
        return positions

    def matches(self, parts: list[str | int]) -> bool:
        """
        Whether the pattern matches the path with the given parts or one of its shorter forms. The
        parts that are integers are the numbers that can be left out.
        """
        known = 0
        for old, new in zip(self._parts, parts):
            if old != new:
                break
            known += 1
        del self._progress[known + 1:]
        complete, shortened = self._progress[known]
        for index, part in enumerate(parts[known:], known):
            text = F'{self._separator}{part}' if index else F'{part}'
            if isinstance(part, int):
                shortened |= complete
            else:
                shortened = self._read(shortened, text)
            complete = self._read(complete, text)
            self._progress.append(_Progress(complete, shortened))
        self._parts = parts
        return bool(self._end & (complete | shortened))
