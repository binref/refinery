from __future__ import annotations


class DuplicateKey(str):
    """
    A dictionary key that equals only itself, so that a dictionary can hold the same text twice.
    """
    __slots__ = ()
    __hash__ = object.__hash__

    def __eq__(self, other):
        return self is other

    def __ne__(self, other):
        return self is not other
