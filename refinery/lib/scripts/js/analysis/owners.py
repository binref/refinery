"""
The built-in objects a value no name leads to may be, by the roots that own them (`Owners`). A root
stands for every object a property read reaches from it, as the write scan attributes a write
through `Object.prototype.hasOwnProperty` to `Object`: `[][k]` may be `Array.prototype`, `Array`
or a function either holds, and so is owned by `Array`, while what reading a key the run decides off
one of those gives may also be owned by `Object` or `Function`, whose prototypes stand behind them.
"""
from __future__ import annotations

from typing import Iterable, NamedTuple


class Owners(NamedTuple):
    """
    The roots whose objects a value may be (*roots*), or every root (*everywhere*), where nothing
    bounds which built-in object the value is.
    """
    roots: frozenset[str] = frozenset()
    everywhere: bool = False

    @classmethod
    def of(cls, roots: Iterable[str]) -> Owners:
        """
        The owners *roots* name.
        """
        return cls(frozenset(roots))

    @property
    def empty(self) -> bool:
        """
        Whether the value may be no built-in object at all.
        """
        return not self.everywhere and not self.roots

    def reaches(self, root: str) -> bool:
        """
        Whether the value may be an object *root* owns.
        """
        return self.everywhere or root in self.roots

    def united(self, other: Owners) -> Owners:
        """
        The owners of a value that may be what either of the two may be.
        """
        if self.everywhere or other.empty:
            return self
        if other.everywhere or self.empty:
            return other
        return Owners(self.roots | other.roots)


NO_OWNERS = Owners()
"""
The owners of a value that is no built-in object.
"""

EVERY_OWNER = Owners(everywhere=True)
"""
The owners of a value that may be any built-in object.
"""


def united_owners(owners: Iterable[Owners]) -> Owners:
    """
    The owners of a value that may be what any of *owners* may be.
    """
    result = NO_OWNERS
    for each in owners:
        result = result.united(each)
        if result.everywhere:
            break
    return result
