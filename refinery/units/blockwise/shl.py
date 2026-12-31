from __future__ import annotations

from refinery.units.blockwise import BinaryOperation


class shl(BinaryOperation):
    """
    Shift the bits of each block left, filling with zero bits.
    """
    def operate(self, a, b):
        return a << b if b < self.fbits else 0

    @staticmethod
    def inplace(a, b):
        a <<= b
