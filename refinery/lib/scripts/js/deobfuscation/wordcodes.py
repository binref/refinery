"""
Unpack a program that is kept as a text in which every word is replaced by a short code, beside the
list of the words. A decoder function, written where it is called, puts the words back, and `eval`
runs the text it returns:

    eval(function(p,a,c,k,e,d){...}('2 0="1";3.4(0)',62,5,'x|hi|var|console|log'.split('|'),0,{}))

A call of the decoder with literal arguments becomes the string it returns, which the pass reading
the text handed to `eval` then turns into code. That pass runs first and to its end, in a group
this one depends on, so that a text handed to `eval`, however many such texts it stands in, is code
when a call is decided.

The decoder is recognized by its normal form (`refinery.lib.scripts.js.deobfuscation.templates`),
in which a name it reads as a global is one that resolves to no binding, and the string is computed
from the arguments: the code of a word is its number in the list, written in one of three ways
(`Codes`), and a decoder either puts every word back in one pass over the text or one word after
the other (`Form`).

The call stays as written where the text does not settle what the decoder returns: an argument
is not the literal a call of the decoder is written with, a word of the text is no code of the
list, the decoder would not finish counting or would throw on the radix, a word put in one after
the other holds a `$`, which a replacement reads as a pattern, the text returned is longer than a
fold builds, the call stands in the body of a `with` statement, or the text of the program stores
one of the built-ins the decoder calls (`_built_ins_as_written`). Code the text does not show is
taken to leave those built-ins alone: a file that holds a packed program holds libraries around it
that hand built-in objects to code no analysis reads. The text asked is the code the program holds
when the call is decided, so a store made by a text that becomes code only later, as an earlier
packed program unpacks to, is not seen.
"""
from __future__ import annotations

import enum
import functools
import re
import sys

from functools import partial
from typing import Callable, Iterable, Iterator, NamedTuple, Sequence

from refinery.lib.scripts import Node
from refinery.lib.scripts.js.analysis.cache import ModelCache, model_cache
from refinery.lib.scripts.js.analysis.model import SemanticModel
from refinery.lib.scripts.js.analysis.reads import apart
from refinery.lib.scripts.js.deobfuscation.helpers import (
    Replacement,
    ReplacingUnitTransformer,
    access_key,
    make_string_literal,
)
from refinery.lib.scripts.js.deobfuscation.templates import Template, match
from refinery.lib.scripts.js.model import (
    JsArrayExpression,
    JsCallExpression,
    JsFunctionExpression,
    JsMemberExpression,
    JsNumericLiteral,
    JsObjectExpression,
    JsScript,
    JsStringLiteral,
    strip_parens,
)
from refinery.lib.scripts.js.parser import JsParser
from refinery.lib.scripts.js.values import longer_than_a_fold_builds


class Codes(enum.Enum):
    """
    How a decoder writes the number of a word as its code, each valued by the largest radix it
    writes one in: with the digits, the small and the capital letters in a radix up to 62, with the
    digits and the small letters in a radix up to 36 as `Number.prototype.toString` does, or in
    decimal whatever radix the call names.
    """
    BASE_62 = 62
    RADIX = 36
    DECIMAL = 10


class Form(NamedTuple):
    """
    A decoder: whether it puts every word back in one pass over the text, through a table from each
    code to its word that the call hands it empty, or one word after the other, each by a
    replacement of its code in the text the replacements before it left; and how it writes a code.
    """
    one_pass: bool
    codes: Codes


_BASE_62 = (
    'function(c){return(c<a?"":e(parseInt(c/a)))+((c=c%a)>35?String.fromCharCode(c+29):c.toString(36))}'
)


def _one_by_one(encoder: str) -> Template:
    return Template(
        RF'function D(p,a,c,k,e,d){{e={encoder};while(c--)if(k[c])p=p.replace('
        RF'new RegExp("\\b"+e(c)+"\\b","g"),k[c]);return p}}'
    )


def _one_pass(encoder: str, key: str) -> Template:
    return Template(
        RF'function D(p,a,c,k,e,d){{e={encoder};if(!"".replace(/^/,String)){{while(c--)d[{key}]=k[c]||{key};'
        RF'k=[function(e){{return d[e]}}];e=function(){{return"\\w+"}};c=1}}while(c--)if(k[c])p=p.replace('
        RF'new RegExp("\\b"+e(c)+"\\b","g"),k[c]);return p}}'
    )


_FORMS: dict[Template, Form] = {
    _one_pass(_BASE_62, 'e(c)')                                        : Form(True, Codes.BASE_62),
    _one_pass('function(c){return c.toString(36)}', 'c.toString(a)')   : Form(True, Codes.RADIX),
    _one_pass('function(c){return c.toString(a)}', 'e(c)')             : Form(True, Codes.RADIX),
    _one_pass('String', 'c')                                           : Form(True, Codes.DECIMAL),
    _one_pass('function(c){return c}', 'c')                            : Form(True, Codes.DECIMAL),
    _one_by_one(_BASE_62)                                              : Form(False, Codes.BASE_62),
}
"""
The decoders, each as the text it is written from and what it does. One that puts the words back in
one pass keys its table by the code of each number, which the function the decoder starts with
writes, or `toString` in the radix in one of them. It first asks whether `replace` takes a function
for what it puts in, and holds the loop of the decoder without a table for an engine where it does
not: the pass computes what an engine where it does returns, as every engine since the third
edition of the language is.
"""

_TEMPLATES = tuple(_FORMS)

_DIGITS = {
    digit: value for value, digit in enumerate('0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ')
}

_WORD = re.compile('[0-9A-Za-z_]+')
"""
A word of a text as the decoder finds it, with `\\w+` between two `\\b`: a longest run of ASCII
letters, digits and underscores, which is what both mean in a pattern without the flags `u` and `i`.
"""

_COUNTS = 1 << 31
"""
A count of words from which on a decoder is not followed: it counts down from it one by one, which
no engine finishes while anyone waits, and no program lists as many words.
"""

_READ_OF_A_PATTERN = (
    'exec',
    'flags',
    'global',
    'ignoreCase',
    'multiline',
    'dotAll',
    'unicode',
    'unicodeSets',
    'sticky',
    'hasIndices',
)
"""
The properties of a regular expression a replacement by it reads off the prototype they share.
"""


class _Arguments(NamedTuple):
    """
    The arguments a call of a decoder is written with: the text, the radix, the count of words and
    the words; whether the words are split off one string; and whether the call hands on the two
    arguments behind them, a zero and an empty table.
    """
    text: str
    radix: float
    counted: float
    words: Sequence[str]
    split: bool
    table: bool


def _words(node: Node | None) -> tuple[Sequence[str], bool] | None:
    """
    The words *node* lists, and whether it splits them off one string: an array of string literals,
    or `'...'.split('|')` with any separator that is not empty.
    """
    if isinstance(node, JsArrayExpression):
        words: list[str] = []
        for element in node.elements:
            if not isinstance(element, JsStringLiteral) or element.value is None:
                return None
            words.append(element.value)
        return (words, False) if node.terminated else None
    if not isinstance(node, JsCallExpression) or node.optional or len(node.arguments) != 1:
        return None
    callee = strip_parens(node.callee)
    if not isinstance(callee, JsMemberExpression) or callee.optional or access_key(callee) != 'split':
        return None
    joined = strip_parens(callee.object)
    separator = strip_parens(node.arguments[0])
    if not isinstance(joined, JsStringLiteral) or not isinstance(separator, JsStringLiteral):
        return None
    if joined.value is None or not separator.value:
        return None
    return joined.value.split(separator.value), True


def _arguments(call: JsCallExpression) -> _Arguments | None:
    """
    The arguments *call* is written with where they are those of a call of a decoder (`_Arguments`),
    each a literal: four of them, or six. An argument that computes anything, a call or a spread
    among them, is one the string the call returns would lose.
    """
    if call.optional or len(call.arguments) not in (4, 6):
        return None
    text, radix, count, listed, *behind = (strip_parens(argument) for argument in call.arguments)
    if not isinstance(text, JsStringLiteral) or text.value is None:
        return None
    if not isinstance(radix, JsNumericLiteral) or not isinstance(count, JsNumericLiteral):
        return None
    if behind:
        zero, table = behind
        if not isinstance(zero, JsNumericLiteral) or zero.value != 0:
            return None
        if not isinstance(table, JsObjectExpression) or table.properties or not table.terminated:
            return None
    if (words := _words(listed)) is None:
        return None
    return _Arguments(text.value, radix.value, count.value, *words, bool(behind))


@functools.lru_cache(maxsize=None)
def _largest_decoder() -> int:
    """
    Twice the number of nodes of the largest decoder: a function of more is none of them, and is
    not copied to be compared with them. The parentheses, the blocks and the empty statements a
    decoder is written with beyond its template are less than the template itself. The templates
    are read apart from every computation in progress
    (`refinery.lib.scripts.js.analysis.reads.apart`).
    """
    with apart():
        return 2 * max(sum(1 for _ in JsParser(template.text).parse().walk()) for template in _TEMPLATES)


def _form(model: SemanticModel, function: JsFunctionExpression) -> Form | None:
    """
    The decoder *function* is, or `None`: one whose normal form it has, where it is no larger than
    any of them is written (`_largest_decoder`).
    """
    limit = _largest_decoder()
    if any(size > limit for size, _ in enumerate(function.walk())):
        return None
    if (found := match(model, function, _TEMPLATES, {})) is None:
        return None
    return _FORMS[found[0]]


def _decoder(model: SemanticModel, call: JsCallExpression) -> Form | None:
    """
    The decoder *call* calls where one is written in the place of the callee (`_form`), or `None`.
    """
    function = strip_parens(call.callee)
    if not isinstance(function, JsFunctionExpression) or len(function.params) != 6:
        return None
    return model.reading_the_code_below(function, partial(_form, model, function))


def _number(token: str, radix: int, count: int) -> int | None:
    """
    The number below *count* whose code in *radix* is *token*, or `None`. A number has one code,
    written without a zero in front of it.
    """
    if token[0] == '0' and len(token) > 1:
        return None
    number = 0
    for digit in token:
        value = _DIGITS.get(digit, radix)
        if value >= radix:
            return None
        number = number * radix + value
        if number >= count:
            return None
    return number


class _Returned(NamedTuple):
    """
    The text a call of a decoder returns, before it is built: its length, counted no further than
    `sys.maxsize`, and the pieces it is joined from, each of them a piece of an argument of the
    call.
    """
    length: int
    pieces: Iterable[str]


def _put_back_in_one_pass(text: str, words: Sequence[str], number: Callable[[str], int | None]) -> _Returned | None:
    """
    What a decoder with a table returns for *text*: each word of it is the code of a number, which
    *number* gives, and becomes the word listed for that number, or stays where none is. `None`
    where a word of the text is no code: the decoder reads the table at it and finds nothing, or
    what every object holds under that name.
    """
    pieces: list[str] = []
    length = 0
    cursor = 0
    for found in _WORD.finditer(text):
        token = found[0]
        if (index := number(token)) is None:
            return None
        word = words[index] if index < len(words) and words[index] else token
        pieces.append(text[cursor:found.start()])
        pieces.append(word)
        length += found.start() - cursor + len(word)
        cursor = found.end()
    pieces.append(text[cursor:])
    return _Returned(min(length + len(text) - cursor, sys.maxsize), pieces)


def _parts(text: str, below: int, words: Sequence[str], number: Callable[[str], int | None]) -> list[str | int]:
    """
    *text* cut at each word of it that is the code of a number less than *below* with a word listed
    for it: the pieces between them, and in the place of each such word its number.
    """
    parts: list[str | int] = []
    cursor = 0
    for found in _WORD.finditer(text):
        if (index := number(found[0])) is None or index >= below or not words[index]:
            continue
        if cursor < found.start():
            parts.append(text[cursor:found.start()])
        parts.append(index)
        cursor = found.end()
    if cursor < len(text):
        parts.append(text[cursor:])
    return parts


def _length(parts: Sequence[str | int], lengths: Sequence[int | None]) -> int | None:
    """
    The length of the text *parts* come to, where *lengths* holds that of the text each listed word
    comes to, counted no further than `sys.maxsize`; `None` where one of them comes to none.
    """
    length = 0
    for part in parts:
        if isinstance(part, str):
            length += len(part)
        elif (put_in := lengths[part]) is None:
            return None
        else:
            length += put_in
    return min(length, sys.maxsize)


def _pieces(parts: Sequence[str | int], entries: Sequence[Sequence[str | int]]) -> Iterator[str]:
    """
    The pieces of the text *parts* come to, in their order, where *entries* holds the parts of each
    listed word: a number among the parts stands for the pieces of the word listed for it. The
    parts of every word put in hold a piece of their own (`_put_back_one_by_one`), so the work is
    that of writing the text.
    """
    pending = [iter(parts)]
    while pending:
        for part in pending[-1]:
            if isinstance(part, int):
                pending.append(iter(entries[part]))
                break
            yield part
        else:
            pending.pop()


def _put_back_one_by_one(
    text: str,
    words: Sequence[str],
    count: int,
    number: Callable[[str], int | None],
) -> _Returned | None:
    """
    What a decoder without a table returns for *text*. It counts down from *count*, and replaces
    every word of the text that is the code of the number it is at by the word listed for it. A
    word put in holds words of its own, and those that are codes of lower numbers are replaced in
    turn, so a listed word comes to one text wherever it is put in. `None` where a word put in
    holds a `$`, which the replacement reads as a pattern. Every listed word is read once. A listed
    word that is nothing but the code of another one comes to the text of that one and is given
    its parts: a chain of such words would otherwise be followed again from end to end for every
    place its last word is put in.
    """
    listed = min(count, len(words))
    entries: list[list[str | int]] = []
    lengths: list[int | None] = []
    for index in range(listed):
        word = words[index]
        entry = _parts(word, index, words, number)
        lengths.append(None if '$' in word else _length(entry, lengths))
        alone = entry[0] if len(entry) == 1 else None
        entries.append(entries[alone] if isinstance(alone, int) else entry)
    parts = _parts(text, listed, words, number)
    if (length := _length(parts, lengths)) is None:
        return None
    return _Returned(length, _pieces(parts, entries))


def _returned(form: Form, arguments: _Arguments) -> _Returned | None:
    """
    The text a call of the decoder *form* with *arguments* returns, or `None` where the arguments
    do not settle it: the decoder is handed no table it fills, counts down from what is no whole
    number below `_COUNTS`, or writes codes in a radix that is no whole number from two to the
    largest it writes one in, and otherwise as the way it puts words back says
    (`_put_back_in_one_pass`, `_put_back_one_by_one`).
    """
    if form.one_pass and not arguments.table:
        return None
    if not arguments.counted.is_integer() or not 0 <= arguments.counted < _COUNTS:
        return None
    count = int(arguments.counted)
    if form.codes is Codes.DECIMAL:
        radix = 10
    elif arguments.radix.is_integer() and 2 <= arguments.radix <= form.codes.value:
        radix = int(arguments.radix)
    else:
        return None
    number = partial(_number, radix=radix, count=count)
    if form.one_pass:
        return _put_back_in_one_pass(arguments.text, arguments.words, number)
    return _put_back_one_by_one(arguments.text, arguments.words, count, number)


def _built_ins_as_written(cache: ModelCache, form: Form, split: bool) -> bool:
    """
    Whether the built-ins a call of the decoder *form* runs on are those of the language as far as
    the text of the program says: it gives none of their names another value and stores none of the
    methods called, under its name or under a key without a text
    (`refinery.lib.scripts.js.analysis.intrinsics.IntrinsicWrites.key_stored`). Every decoder
    replaces by a regular expression; one with a table hands `String` to a replacement; the codes
    are written with `parseInt`, `String.fromCharCode` and the `toString` of numbers as *form* says;
    and the words are split off a string where *split* says so.
    """
    names = ['RegExp']
    keys = [('String', 'replace'), *(('RegExp', key) for key in _READ_OF_A_PATTERN)]
    if split:
        keys.append(('String', 'split'))
    if form.one_pass:
        names.append('String')
    if form.codes is Codes.BASE_62:
        names.extend(('String', 'parseInt'))
        keys.extend((('String', 'fromCharCode'), ('Number', 'toString')))
    elif form.codes is Codes.RADIX:
        keys.append(('Number', 'toString'))
    writes = cache.intrinsic_writes
    return not (
        any(writes.name_stored(name) for name in names)
        or any(writes.key_stored(owner, key) for owner, key in keys)
    )


def _unpacked(cache: ModelCache, call: JsCallExpression) -> str | None:
    """
    The string *call* returns where it calls a decoder with literal arguments and the text of the
    program settles what that returns, or `None`. The arguments and the function called are asked
    first, which read the call alone. What reads the whole program follows, and is asked again
    wherever the program changes: whether the built-ins are those of the language
    (`_built_ins_as_written`) is asked ahead of the text returned, so that a call left for a
    built-in the program replaces is not unpacked again for every such change, and whether the
    text is one a fold builds in this program
    (`refinery.lib.scripts.js.values.longer_than_a_fold_builds`) is asked behind it, of its length.
    The text is built only then.
    """
    model = cache.model
    if (arguments := _arguments(call)) is None or (form := _decoder(model, call)) is None:
        return None
    if model.stands_in_a_with_body(call):
        return None
    if not model.reading_the_whole_program(partial(_built_ins_as_written, cache, form, arguments.split)):
        return None
    if (returned := _returned(form, arguments)) is None:
        return None
    if model.reading_the_whole_program(partial(longer_than_a_fold_builds, returned.length)):
        return None
    return ''.join(returned.pieces)


class JsWordCodeDecoder(ReplacingUnitTransformer):
    """
    Replace every call of a decoder this module describes by the string it returns.

    The pass looks at one unit of the semantic model at a time and decides in a batch
    (`refinery.lib.scripts.js.deobfuscation.helpers.BatchedUnitTransformer`): the look at a unit
    decides about every call of its code (`_unpacked`), every decision of a sweep reads the tree the
    sweep started on, and the calls are replaced once its last look ends. A replacement puts a
    literal in the place of one call, which writes nothing and reads nothing, so no decision of the
    sweep about another call is changed by it, with one exception: the text put in counts as text
    the program spells, so a call left only because its text is longer than a fold builds
    (`refinery.lib.scripts.js.values.longest_text`) may be unpacked by the sweep after, which the
    group runs before any other pass takes that text away.
    """

    asks = True

    def look(self, program: Node, unit: Node) -> None:
        if not isinstance(program, JsScript):
            return
        cache = model_cache(self, program)
        for call in self.code_of(unit):
            if isinstance(call, JsCallExpression) and (text := _unpacked(cache, call)) is not None:
                self._submit(Replacement(call, make_string_literal(text)))
