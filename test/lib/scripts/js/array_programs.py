from __future__ import annotations

from typing import NamedTuple


class Shape(NamedTuple):
    literal: str
    pattern: str
    length: int
    holes: tuple[int, ...]
    printed_literal: str
    printed_pattern: str


SHAPES = (
    Shape('[]', '[]', 0, (), '[]', '[]'),
    Shape('[1, 2, 3]', '[a, b, c]', 3, (), '[1, 2, 3]', '[a, b, c]'),
    Shape('[, 1]', '[, a]', 2, (0,), '[, 1]', '[, a]'),
    Shape('[, , 1]', '[, , a]', 3, (0, 1), '[, , 1]', '[, , a]'),
    Shape('[1, , 2]', '[a, , b]', 3, (1,), '[1, , 2]', '[a, , b]'),
    Shape('[1, , , 2]', '[a, , , b]', 4, (1, 2), '[1, , , 2]', '[a, , , b]'),
    Shape('[1, 2, ,]', '[a, b, ,]', 3, (2,), '[1, 2, ,]', '[a, b, ,]'),
    Shape('[1, 2, ]', '[a, b, ]', 2, (), '[1, 2]', '[a, b]'),
    Shape('[,]', '[,]', 1, (0,), '[,]', '[,]'),
    Shape('[,,,]', '[,,,]', 3, (0, 1, 2), '[, , ,]', '[, , ,]'),
    Shape('[1, , ]', '[a, , ]', 2, (1,), '[1, ,]', '[a, ,]'),
    Shape('[, 1, ,]', '[, a, ,]', 3, (0, 2), '[, 1, ,]', '[, a, ,]'),
)


A_COUNT_THE_FOLD_DOES_NOT_REACH: dict[str, str] = {
    '[Math, Date, JSON].length'        : '3',
    '[function () {}, {}].length'      : '2',
    '[{get x() { return 1; }}].length' : '1',
    '[[1, 2], [3]].length'             : '2',
}


"""
A read the literal decides that the fold declines, mapped to the count Node answers it with. Nothing
in any of these elements runs while the array is built — a global value name, a function expression,
an object or an array literal, and a getter that is defined rather than called — so each count is
the number of commas and each read could be replaced by it. No element of any of them is written as
a literal, which is what the fold asks for, so every read is left standing.
`test.lib.scripts.js.test_unfixed_defects` pins what a fold that reached them would answer, and a
row rejoins `_DECIDED` the day it does.
"""
