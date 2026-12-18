"""
The .NET library operations PowerShell reaches beyond its arithmetic: the string operators, the
`System.String` instance methods, and the static methods of `System.Convert`, `System.String`,
`System.Text.Encoding` and `System.Math`.

They come in two layers. The lower one computes over Python strings: a regular expression rewritten
into the dialect Python's `re` reads and replaced with .NET's substitution tokens, the bytes
`[Convert]::FromBase64String` decodes, the string methods and the composite format `-f` applies;
each answers what the host answers or raises where the host raises. The upper one is the same
operations over values of `refinery.lib.scripts.ps1.analysis.values`, typed as the host types their
results: an operand is read the way the host converts it, and an answer is a fact, with `UNKNOWN`
where this module names none. Neither layer decides whether a caller may fold an answer; that is
the caller's question.
"""
from __future__ import annotations

import base64
import codecs
import decimal
import math
import re

from typing import Callable, Sequence

from refinery.lib.scripts.ps1.analysis.values import (
    CONVERT_PATTERN,
    CONVERT_SIGNED,
    DEFAULT_SETTINGS,
    NULL,
    UNKNOWN,
    Ps1Constant,
    Ps1Fact,
    Ps1ValueSettings,
    array_element,
    coerced_text,
    convert,
    elements_of,
    integer_at,
    integer_of,
    integer_of_digits,
    invariant_text,
    pattern_at,
    text_of,
    type_of,
)
from refinery.lib.scripts.ps1.data import (
    DOTNET_ENCODINGS,
    FORMAT_PATTERN,
    named_type,
    resolve_type,
    static_overloads,
)
from refinery.lib.scripts.ps1.dotnet import Ps1TypeName
from refinery.lib.scripts.ps1.patterns import wildcard_regex


class DotnetRegexError(Exception):
    """
    Raised by a .NET regex helper where the host raises rather than answers: a replacement
    template whose `$number` names a number .NET's own parse cannot hold is an `ArgumentException`
    there, and the throw is the behaviour of the call, which a caller that folds refuses rather
    than spells.
    """
    pass


#: The largest group number a .NET replacement template parses, past which the host raises the
#: `ArgumentException` `DotnetRegexError` carries: measured, `$2147483647` over no group at all is
#: the literal and `$2147483648` is the throw.
_DOTNET_GROUP_MAX = 2147483647


def _dotnet_replacement(template: str, text: str) -> Callable[[re.Match], str]:
    """
    Build an `re.sub` replacement function that expands .NET substitution tokens (`$1`, `${name}`,
    `$&`, `` $` ``, `$'`, `$+`, `$_`, `$$`) in `template`. Backslashes are literal, matching .NET.

    A `$number` is read whole and never shorter, and a number that names no group is the literal it
    is written as: measured, `$11` over one group is the literal `$11` and not the group a shorter
    reading of it names, and `$9` over none is `$9`. A number past what .NET parses is the throw
    `DotnetRegexError` carries, and only a braced `${name}` is a reference by name — `$g` is the
    literal, measured, where the group `g` exists.
    """
    def repl(m: re.Match) -> str:
        out: list[str] = []
        i = 0
        n = len(template)
        while i < n:
            c = template[i]
            if c != '$' or i + 1 >= n:
                out.append(c)
                i += 1
                continue
            tok = template[i + 1]
            if tok == '$':
                out.append('$')
                i += 2
            elif tok == '&':
                out.append(m.group(0))
                i += 2
            elif tok == '`':
                out.append(text[:m.start()])
                i += 2
            elif tok == "'":
                out.append(text[m.end():])
                i += 2
            elif tok == '_':
                out.append(text)
                i += 2
            elif tok == '+':
                last = ''
                for g in range(m.re.groups, 0, -1):
                    if m.group(g) is not None:
                        last = m.group(g)
                        break
                out.append(last)
                i += 2
            elif tok == '{':
                end = template.find('}', i + 2)
                if end < 0:
                    out.append('$')
                    i += 1
                    continue
                name = template[i + 2:end]
                number = integer_of_digits(name) if name.isdigit() else None
                if number is not None and number > _DOTNET_GROUP_MAX:
                    raise DotnetRegexError
                reference = name if number is None else number
                try:
                    out.append(m.group(reference) or '')
                except (IndexError, re.error):
                    out.append(template[i:end + 1])
                i = end + 1
            elif tok.isdigit():
                j = i + 1
                while j < n and template[j].isdigit():
                    j += 1
                number = integer_of_digits(template[i + 1:j])
                if number is None or number > _DOTNET_GROUP_MAX:
                    raise DotnetRegexError
                if number <= m.re.groups:
                    out.append(m.group(number) or '')
                else:
                    out.append(template[i:j])
                i = j
            else:
                out.append('$')
                i += 1
        return ''.join(out)
    return repl


_REGEX_GROUP_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')


def _character_class_end(pattern: str, start: int) -> int:
    """
    The index one past the character class that opens at `start`, where `pattern[start]` is `[`. A
    `]` at the front of a class (after an optional `^`) is a literal, a backslash carries the
    character behind it across, and a class that never closes runs to the end — where Python's own
    engine then refuses it, the same refusal an untranslated pattern already earns.
    """
    j = start + 1
    n = len(pattern)
    if j < n and pattern[j] == '^':
        j += 1
    if j < n and pattern[j] == ']':
        j += 1
    while j < n and pattern[j] != ']':
        j += 2 if pattern[j] == '\\' else 1
    return min(j + 1, n)


def _subtracts_a_class(pattern: str, start: int, end: int) -> bool:
    """
    Whether the character class `pattern[start:end]` holds a `-[`, which .NET reads as the start of
    a class it subtracts — `[a-z-[aeiou]]` is the consonants — and Python as two literal characters.
    """
    j = start + 1
    while j < end - 1:
        if pattern[j] == '\\':
            j += 2
            continue
        if pattern.startswith('-[', j):
            return True
        j += 1
    return False


#: A brace .NET reads as a quantifier. Every other brace is a literal character to .NET, where
#: Python reads `{,3}` as a quantifier as well.
_DOTNET_QUANTIFIER = re.compile(r'\{\d+(?:,\d*)?\}')


def dotnet_regex_pattern(pattern: str) -> str:
    """
    Rewrite a .NET regular expression into the one Python's `re` compiles, in the single place the
    two dialects name one construct differently: a *named* group. .NET writes it `(?<name>...)` or
    `(?'name'...)`, and refers back to it as `\\k<name>` or `\\k'name'`; Python writes these
    `(?P<name>...)` and `(?P=name)`. Every other piece the two spell alike, so a pattern that names
    no group is returned unchanged, and one Python already rejects is left for its own engine to
    reject.

    Three things share the `(?<` opening but are not a named group and must not be rewritten: a
    look-behind `(?<=...)`/`(?<!...)`, a `(?<` a backslash makes literal, and one inside a character
    class `[...]`, where every metacharacter is text.

    A pattern that mixes a named group with an *unnamed* one is left untranslated, because the two
    dialects disagree about what number the named one takes: .NET numbers every unnamed group first
    and the named ones after, while Python numbers strictly by position. A numeric token — a `\1`
    backreference or a `$1` in the replacement — would then resolve to a different group than 5.1
    reads, so `'ab' -replace '(?<n>a)(b)', '$1'` is `b` on the host and would fold to `a`. Returning
    the pattern unchanged leaves the `(?<name>` for Python's engine to reject. A pattern whose
    groups are all named, or all unnamed, numbers alike in both and is translated.

    Two more constructs read differently and are handled: a brace that is no .NET quantifier is
    escaped, since .NET matches `{,3}` as text, and a class that subtracts another raises
    `DotnetRegexError`, which Python has no spelling of. So does a pattern Python's engine cannot
    hold, which it reports as no `re.error`: a repeat count past its bound, `a{4294967295}`, and
    groups nested deeper than its parser recurses.
    """
    out: list[str] = []
    i = 0
    n = len(pattern)
    named = False
    unnamed = False
    while i < n:
        c = pattern[i]
        if c == '\\':
            if pattern.startswith((r'\k<', r"\k'"), i):
                close = '>' if pattern[i + 2] == '<' else "'"
                end = pattern.find(close, i + 3)
                name = pattern[i + 3:end] if end > 0 else ''
                if _REGEX_GROUP_NAME.fullmatch(name):
                    out.append(F'(?P={name})')
                    i = end + 1
                    continue
            out.append(pattern[i:i + 2])
            i += 2
            continue
        if c == '[':
            end = _character_class_end(pattern, i)
            if _subtracts_a_class(pattern, i, end):
                raise DotnetRegexError
            out.append(pattern[i:end])
            i = end
            continue
        if c == '{' and not _DOTNET_QUANTIFIER.match(pattern, i):
            out.append('\\{')
            i += 1
            continue
        if pattern.startswith('(?<', i) and i + 3 < n and pattern[i + 3] not in '=!':
            end = pattern.find('>', i + 3)
            name = pattern[i + 3:end] if end > 0 else ''
            if _REGEX_GROUP_NAME.fullmatch(name):
                out.append(F'(?P<{name}>')
                named = True
                i = end + 1
                continue
        elif pattern.startswith("(?'", i):
            end = pattern.find("'", i + 3)
            name = pattern[i + 3:end] if end > 0 else ''
            if _REGEX_GROUP_NAME.fullmatch(name):
                out.append(F'(?P<{name}>')
                named = True
                i = end + 1
                continue
        if c == '(' and not pattern.startswith('(?', i):
            unnamed = True
        out.append(c)
        i += 1
    translated = pattern if named and unnamed else ''.join(out)
    try:
        re.compile(translated)
    except (OverflowError, RecursionError) as error:
        raise DotnetRegexError from error
    return translated


def dotnet_regex_replace(pattern: str, replacement: str, text: str, *, flags: int = 0) -> str:
    """
    Replace every match of `pattern` in `text` with the .NET-style `replacement`, honoring .NET
    substitution tokens and .NET's spelling of a named group (see `dotnet_regex_pattern`). The
    matches are found from the left; a caller handed `RightToLeft` asks `reads_alike_from_the_right`
    first, since `[regex]::Replace('ab', 'a|ab', 'x', 'RightToLeft')` finds `ab` and writes `x`.
    """
    return re.sub(
        dotnet_regex_pattern(pattern),
        _dotnet_replacement(replacement, text),
        text,
        flags=flags,
    )


#: A pattern that matches exactly one character wherever it matches: the dot, one character class,
#: one escape, or one character that is no metacharacter.
_ONE_CHARACTER = re.compile(r'\.|\[(?:\\.|[^\]\\])+\]|\\[^\dbBAzZGkpP]|[^\\^$.|?*+()\[\]{}]', re.DOTALL)


def reads_alike_from_the_right(pattern: str) -> bool:
    """
    Whether matching the .NET pattern *pattern* with `RightToLeft` finds the matches it finds from
    the left, in reverse order: so where it matches one character wherever it matches, as `.` does
    when a script reverses a text with `[regex]::Matches($s, '.', 'RightToLeft')`. Any other
    pattern may match other text from the right — `a|ab` matches `ab` in `ab` from the right and
    `a` from the left.
    """
    return _ONE_CHARACTER.fullmatch(pattern) is not None


def dotnet_from_base64(text: str) -> bytes | None:
    """
    The bytes `[Convert]::FromBase64String` decodes from `text`, or `None` where it raises. It skips
    a space, a tab, a carriage return and a line feed wherever one stands, and refuses any other
    character outside the alphabet, a length that is not a multiple of four and a padding that does
    not close the text.
    """
    try:
        return base64.b64decode(re.sub('[ \\t\\r\\n]', '', text), validate=True)
    except ValueError:
        return None


class StringMethodError(Exception):
    """
    Raised by apply_string_method when a method is unknown or arguments are invalid.
    """
    pass


#: The characters `Char.IsWhiteSpace` answers for on .NET Framework, which is what `Trim` removes
#: and what `Split` separates at when it is handed no separator. Python's own notion of white space
#: adds the four information separators U+001C to U+001F, which .NET keeps.
DOTNET_WHITE_SPACE = (
    '\t\n\v\f\r \x85\xa0            '
    '    　'
)


#: The searches .NET Framework runs by the culture of the host where they are handed a string.
_COMPARED_BY_THE_CULTURE = frozenset({'startswith', 'endswith', 'indexof'})


def _is_printable_ascii(text: str) -> bool:
    """
    Whether every character of *text* is printable ASCII, among which a comparison by the culture
    agrees with one by code point: none of them is ignored and none is spelled by two others.
    """
    return all(' ' <= character <= '~' for character in text)


def apply_string_method(
    s: str,
    method: str,
    args: list,
) -> str | int | bool | list[str]:
    """
    Apply a .NET System.String instance method to a Python string with already-coerced
    arguments. Raises StringMethodError for unknown methods, for invalid arguments, where .NET
    raises, and where the answer depends on the culture of the host: a case change of text outside
    ASCII, which .NET maps one character to one and by the rules of that culture, and a search
    by `StartsWith`, `EndsWith` or `IndexOf` among anything but printable ASCII, which .NET
    Framework compares by the culture: measured, `'Straße'.StartsWith('Strasse')` is true.
    """
    def _offset(k: int):
        offset = args[k]
        if not isinstance(offset, int) or offset < 0 or offset > len(s):
            raise StringMethodError
        return offset
    if (nargs := len(args)) == 0:
        if method == 'tostring':
            return s
        if method in ('tolower', 'toupper'):
            if not s.isascii():
                raise StringMethodError
            return s.lower() if method == 'tolower' else s.upper()
        if method == 'trim':
            return s.strip(DOTNET_WHITE_SPACE)
        if method == 'trimstart':
            return s.lstrip(DOTNET_WHITE_SPACE)
        if method == 'trimend':
            return s.rstrip(DOTNET_WHITE_SPACE)
    elif nargs == 1:
        if method == 'contains':
            return args[0] in s
        if (
            method in _COMPARED_BY_THE_CULTURE
            and not (
                _is_printable_ascii(s)
                and isinstance(args[0], str)
                and _is_printable_ascii(args[0])
            )
        ):
            raise StringMethodError
        if method == 'startswith':
            return s.startswith(args[0])
        if method == 'endswith':
            return s.endswith(args[0])
        if method == 'indexof':
            return s.find(args[0])
        if method == 'split':
            separators = args[0] or DOTNET_WHITE_SPACE
            return re.split(F'[{re.escape(separators)}]', s)
        if method == 'substring':
            return s[_offset(0):]
        if method == 'remove':
            offset = _offset(0)
            if offset == len(s):
                raise StringMethodError
            return s[:offset]
    elif nargs == 2:
        if method == 'replace':
            if args[0] == '':
                raise StringMethodError
            return s.replace(*args)
        if method == 'substring':
            offset, length = args
            if (
                not isinstance(offset, int)
                or not isinstance(length, int)
                or offset < 0
                or length < 0
                or offset + length > len(s)
            ):
                raise StringMethodError
            return s[offset:offset + length]
        if method == 'insert':
            offset = _offset(0)
            return s[:offset] + args[1] + s[offset:]
        if method == 'remove':
            offset, count = args
            if (
                not isinstance(offset, int)
                or not isinstance(count, int)
                or offset < 0
                or count < 0
                or offset + count > len(s)
            ):
                raise StringMethodError
            return s[:offset] + s[offset + count:]
    raise StringMethodError


#: The width in bits of each integer type a numeric format specifier writes, which is where `X`
#: wraps a negative value: `'{0:X}' -f -1` is `FFFFFFFF` and `'{0:X}' -f -1L` is sixteen digits.
_INTEGER_FORMAT_WIDTHS: dict[Ps1TypeName, int] = {
    named_type('System.Byte')  : 8,
    named_type('System.SByte') : 8,
    named_type('System.Int16') : 16,
    named_type('System.UInt16'): 16,
    named_type('System.Int32') : 32,
    named_type('System.UInt32'): 32,
    named_type('System.Int64') : 64,
    named_type('System.UInt64'): 64,
}

#: The types whose values ignore a format specifier: they do not implement `IFormattable`, so .NET
#: writes their text whatever the item asks for, and `'{0:X}' -f '255'` is `255`.
_UNFORMATTABLE = frozenset({
    named_type('System.String'),
    named_type('System.Char'),
    named_type('System.Boolean'),
})

#: Where .NET Framework's composite format reader stops reading the digits of an index or an
#: alignment: a digit written after the number has reached it is a `FormatException`.
_COMPOSITE_NUMBER_STOP = 1_000_000


def _composite_number(digits: str) -> int | None:
    """
    The index or alignment *digits* write in a format item, read the way .NET Framework's composite
    format reader reads them, or `None` where it raises: it stops at `_COMPOSITE_NUMBER_STOP`, so a
    digit after that point is no part of the item, while leading zeros only keep the number at zero.
    """
    value = 0
    for digit in digits:
        if value >= _COMPOSITE_NUMBER_STOP:
            return None
        value = value * 10 + ord(digit) - 0x30
    return value


def _standard_precision(written: str) -> int | None:
    """
    The precision .NET Framework reads off what follows the letter of a standard numeric format
    specifier, or `None` where it reads the specifier as a custom format: a precision is ASCII
    digits, and reading them stops once the number reaches ten, so `D100` and `X²` are no standard
    specifiers while `D99` and `D0010` are.
    """
    value = 0
    for position, digit in enumerate(written):
        if not '0' <= digit <= '9':
            return None
        value = value * 10 + ord(digit) - 0x30
        if value >= 10:
            return value if position == len(written) - 1 else None
    return value


def _formatted_item(fact: Ps1Fact, spec: str | None) -> str | None:
    """
    The text one format item writes for *fact* under the specifier *spec*, or `None` where .NET
    raises or the text depends on the culture of the host. An integer is written in decimal, and
    under `X` in hexadecimal at the width of its type or under `D` with its sign, each padded with
    zeros to the precision the specifier gives. A String, a Char and a Boolean ignore the
    specifier, and `$null` is the empty text. Any other value — a Double, whose text follows the
    culture of the host — and any other specifier are not answered.
    """
    if fact is NULL:
        return ''
    kind = type_of(fact)
    if kind in _UNFORMATTABLE:
        return coerced_text(fact)
    width = _INTEGER_FORMAT_WIDTHS.get(kind) if kind is not None else None
    number = integer_of(fact) if width is not None else None
    if number is None or width is None:
        return None
    if not spec:
        return str(number)
    code = spec[0]
    digits = _standard_precision(spec[1:])
    if digits is None:
        return None
    if code in 'Xx':
        return format(number & ((1 << width) - 1), code).zfill(digits)
    if code in 'Dd':
        text = str(abs(number)).zfill(digits)
        return F'-{text}' if number < 0 else text
    return None


#: The element types of the arrays .NET hands composite formatting as its `object[]` of arguments:
#: an array of references is one by array covariance, where an array of a value type is not.
_FORMAT_ARGUMENT_LISTS = frozenset({
    named_type('System.Object'),
    named_type('System.String'),
})


def format_arguments(fact: Ps1Fact) -> list[Ps1Fact] | None:
    """
    The arguments composite formatting reads where the one value *fact* is given for them, as the
    right operand of `-f` or the second argument of `[string]::Format`: the elements of an array of
    references, which is the `object[]` the formatter takes, and otherwise *fact* itself as the one
    argument, an `Int32[]` or a `Char[]` included. `None` where nothing is known of the value.
    """
    if fact is UNKNOWN:
        return None
    elements = elements_of(fact)
    kind = type_of(fact)
    if elements is None or kind is None or array_element(kind) not in _FORMAT_ARGUMENT_LISTS:
        return [fact]
    return list(elements)


def format_text(template: str, arguments: Sequence[Ps1Fact]) -> str | None:
    """
    What .NET's composite formatting writes for *template* over *arguments*, as the `-f` operator
    and `[string]::Format` apply it, or `None` where it raises or where this does not answer an
    item (see `_formatted_item`). A brace outside a format item that is not doubled raises a
    `FormatException`, and so does an item whose index names no argument. An index or an alignment
    is read as `_composite_number` reads it, and a padding of `_COMPOSITE_NUMBER_STOP` or more
    characters is not built.
    """
    out: list[str] = []
    cursor = 0
    for match in FORMAT_PATTERN.finditer(template):
        between = template[cursor:match.start()]
        if '{' in between or '}' in between:
            return None
        out.append(between)
        cursor = match.end()
        whole = match.group(0)
        if whole in ('{{', '}}'):
            out.append(whole[0])
            continue
        index = _composite_number(match.group(1))
        if index is None or index >= len(arguments):
            return None
        text = _formatted_item(arguments[index], match.group(3))
        if text is None:
            return None
        if alignment := match.group(2):
            width = _composite_number(alignment.lstrip('-'))
            if width is None or width >= _COMPOSITE_NUMBER_STOP:
                return None
            text = text.ljust(width) if alignment.startswith('-') else text.rjust(width)
        out.append(text)
    rest = template[cursor:]
    if '{' in rest or '}' in rest:
        return None
    out.append(rest)
    return ''.join(out)


_STRING = named_type('System.String')
_CHAR = named_type('System.Char')
_BOOLEAN = named_type('System.Boolean')
_BYTE = named_type('System.Byte')
_INT16 = named_type('System.Int16')
_INT32 = named_type('System.Int32')
_INT64 = named_type('System.Int64')
_DOUBLE = named_type('System.Double')
_DECIMAL = named_type('System.Decimal')
_STRING_ARRAY = named_type('System.String[]')
_CHAR_ARRAY = named_type('System.Char[]')
_BYTE_ARRAY = named_type('System.Byte[]')


class _Oversized(Exception):
    """
    Raised while a text is being built once it has grown past what the caller allows.
    """


def _string(text: str) -> Ps1Fact:
    return Ps1Constant(_STRING, text)


def _boolean(truth: bool) -> Ps1Fact:
    return Ps1Constant(_BOOLEAN, truth)


def _strings(texts: Sequence[str | None]) -> Ps1Fact:
    """
    The `String[]` holding *texts*, which is what splitting a text builds: measured, `-split` and
    `.Split()` each hand back a `String[]`. A part the split names no text for refuses the array.
    """
    gathered: list[Ps1Fact] = []
    for text in texts:
        if text is None:
            return UNKNOWN
        gathered.append(_string(text))
    return Ps1Constant(_STRING_ARRAY, tuple(gathered))


def _int32(fact: Ps1Fact) -> int | None:
    """
    The `Int32` a count or an argument converts to, as a cast converts it, or `None` where it
    converts to none.
    """
    outcome = convert(fact, _INT32)
    return None if outcome.may_throw else integer_of(outcome.value)


def _written_text(fact: Ps1Fact) -> str | None:
    """
    The text a String or a Char is, and `None` for every other value.
    """
    return coerced_text(fact) if type_of(fact) in (_STRING, _CHAR) else None


def _split_arguments(right: Ps1Fact) -> tuple[Ps1Fact, int] | None:
    """
    The delimiter and the Python `maxsplit` a `-split` right operand names.

    5.1 reads a right operand that is a collection as `<delimiter>, <max-substrings>, <options>` in
    that order. A max-substrings of `n` caps the result at `n` elements, which .NET's
    `Regex.Split(input, n)` reaches with `n - 1` splits; a zero caps nothing and is the unlimited
    default the bare operator also passes. Python's `maxsplit` is `n - 1` for `n` at least two, and
    its zero is that same unlimited, so both map across.

    Three cases are refused rather than answered with a value 5.1 does not produce: a
    max-substrings of one, which caps at a single unsplit element that `maxsplit` cannot express
    because its zero already means unlimited; a negative one, which splits a right-to-left regex
    Python's `re` has no equivalent for; and any explicit split option.
    """
    elements = elements_of(right)
    if elements is None:
        return right, 0
    if len(elements) == 1:
        return elements[0], 0
    if len(elements) != 2:
        return None
    limit = _int32(elements[1])
    if limit is None or limit == 1 or limit < 0:
        return None
    return elements[0], max(limit - 1, 0)


def split_operator(subject: Ps1Fact, right: Ps1Fact, case_sensitive: bool) -> Ps1Fact:
    """
    What `subject -split right` produces: the `String[]` of the parts the delimiter pattern
    separates, and the text of each group the pattern captures between them; a group that takes no
    part in a match is left out, measured: `'ab' -split '(x)?b'` is `a` and the empty String. A
    collection on the left splits each of its elements in turn, and the parts of all of them make
    the one array.
    """
    elements = elements_of(subject)
    texts: list[str] = []
    for one in (subject,) if elements is None else elements:
        text = coerced_text(one)
        if text is None:
            return UNKNOWN
        texts.append(text)
    arguments = _split_arguments(right)
    if arguments is None:
        return UNKNOWN
    delimiter, count = arguments
    pattern = coerced_text(delimiter)
    if pattern is None:
        return UNKNOWN
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        compiled = re.compile(dotnet_regex_pattern(pattern), flags)
    except (re.error, DotnetRegexError):
        return UNKNOWN
    parts: list[str | None] = []
    for text in texts:
        parts.extend(part for part in compiled.split(text, maxsplit=count) if part is not None)
    return _strings(parts)


#: A run of what `Char.IsWhiteSpace` answers for, which is what the `\s+` of a .NET pattern matches.
_DOTNET_WHITE_SPACE_RUN = re.compile(F'[{re.escape(DOTNET_WHITE_SPACE)}]+')


def split_unary(subject: Ps1Fact) -> Ps1Fact:
    """
    What `-split subject` produces: the `String[]` of the runs of text between whitespace. 5.1
    trims the text and splits what is left at every run of white space, so a text that is empty or
    white space alone is one empty part, measured: `(-split '').Count` is 1.
    """
    text = coerced_text(subject)
    if text is None:
        return UNKNOWN
    return _strings(_DOTNET_WHITE_SPACE_RUN.split(text.strip(DOTNET_WHITE_SPACE)))


def join_operator(
    items: Ps1Fact,
    separator: Ps1Fact,
    settings: Ps1ValueSettings = DEFAULT_SETTINGS,
) -> Ps1Fact:
    """
    What `items -join separator` produces: the text of each element with the separator between
    two of them, each element written as a string operator writes it — measured, `-join (72, 105)`
    is `72105` and `-join [char[]](72, 105)` is `Hi`. A value that is not a collection is its own
    text, and a text longer than the caller allows is declined before it is built.
    """
    glue = coerced_text(separator)
    elements = elements_of(items)
    parts = [coerced_text(items)] if elements is None else [coerced_text(one) for one in elements]
    texts = [one for one in parts if one is not None]
    if glue is None or len(texts) != len(parts):
        return UNKNOWN
    if sum(map(len, texts)) + len(glue) * max(len(texts) - 1, 0) > settings.max_size:
        return UNKNOWN
    return _string(glue.join(texts))


def replace_operator(
    subject: Ps1Fact,
    right: Ps1Fact,
    case_sensitive: bool,
    settings: Ps1ValueSettings = DEFAULT_SETTINGS,
) -> Ps1Fact:
    """
    What `subject -replace pattern, replacement` produces, with the right operand the two-element
    collection that names both. A text longer than the caller allows is declined while it is built.
    """
    text = coerced_text(subject)
    elements = elements_of(right)
    if text is None or elements is None or len(elements) != 2:
        return UNKNOWN
    pattern, template = (coerced_text(one) for one in elements)
    if pattern is None or template is None:
        return UNKNOWN
    produce = _dotnet_replacement(template, text)
    budget = settings.max_size - len(text)

    def bounded(match: re.Match) -> str:
        nonlocal budget
        piece = produce(match)
        budget -= len(piece)
        if budget < 0:
            raise _Oversized
        return piece

    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        return _string(re.sub(dotnet_regex_pattern(pattern), bounded, text, flags=flags))
    except (re.error, DotnetRegexError, _Oversized):
        return UNKNOWN


def match_operator(
    subject: Ps1Fact,
    pattern: Ps1Fact,
    case_sensitive: bool,
) -> tuple[bool, dict[int, str]] | None:
    """
    What `subject -match pattern` finds, or `None` where this cannot say: whether the pattern
    occurs, and where it does, the `$Matches` table the find leaves. The table holds the whole match
    under the key `0` and each group that took part under its own number; a group an optional
    quantifier skipped is no key at all, which is how 5.1 fills it — `'ac' -match '(a)(b)?(c)'`
    leaves keys `0`, `1` and `3`. A pattern that names a group is refused, because 5.1 keys that
    group by its name and numbers the others first.
    """
    text = coerced_text(subject)
    expression = coerced_text(pattern)
    if text is None or expression is None:
        return None
    try:
        found = re.search(
            dotnet_regex_pattern(expression),
            text,
            flags=0 if case_sensitive else re.IGNORECASE,
        )
    except (re.error, DotnetRegexError):
        return None
    if found is None:
        return False, {}
    if found.re.groupindex:
        return None
    table = {0: found.group(0)}
    for index in range(1, found.re.groups + 1):
        captured = found.group(index)
        if captured is not None:
            table[index] = captured
    return True, table


def like_operator(subject: Ps1Fact, pattern: Ps1Fact, case_sensitive: bool) -> Ps1Fact:
    """
    What `subject -like pattern` produces for a text on both sides.
    """
    text = _written_text(subject)
    wildcard = _written_text(pattern)
    if text is None or wildcard is None:
        return UNKNOWN
    compiled = wildcard_regex(wildcard, case_sensitive=case_sensitive)
    if compiled is None:
        return UNKNOWN
    return _boolean(compiled.match(text) is not None)


def _method_argument(fact: Ps1Fact) -> int | str | None:
    """
    What a `System.String` method is handed for an argument: a number converted to the `Int32` its
    offsets and counts take, and a text as it stands. `$null` is refused, because what a method
    makes of it depends on the method: `Replace` reads it as the empty text where `Contains`
    throws.
    """
    if type_of(fact) in (_STRING, _CHAR):
        return coerced_text(fact)
    if isinstance(fact, Ps1Constant) and type_of(fact) != _DECIMAL:
        return _int32(fact)
    return None


def _method_result(value: str | int | bool | list[str]) -> Ps1Fact:
    if isinstance(value, bool):
        return _boolean(value)
    if isinstance(value, int):
        return integer_at(_INT32, value)
    if isinstance(value, list):
        return _strings(value)
    return _string(value)


def _replaced_size(text: str, old: str, new: str) -> int:
    return len(text) + text.count(old) * max(len(new) - len(old), 0)


def string_method(
    subject: Ps1Fact,
    method: str,
    args: Sequence[Ps1Fact],
    settings: Ps1ValueSettings = DEFAULT_SETTINGS,
) -> Ps1Fact:
    """
    What calling the instance method *method* on *subject* produces. A `System.Char` carries none
    of a String's text methods, so 5.1 throws for `([char]65).ToUpper()` and `.Trim()` where it
    answers the same call on a String; its `ToString` is the one-character String it spells. A text
    longer than the caller allows is declined before it is built.
    """
    method = method.lower()
    if type_of(subject) == _CHAR:
        written = coerced_text(subject)
        if written is None or method != 'tostring' or args:
            return UNKNOWN
        return _string(written)
    text = text_of(subject)
    coerced = [_method_argument(one) for one in args]
    arguments = [one for one in coerced if one is not None]
    if text is None or len(arguments) != len(coerced):
        return UNKNOWN
    if method == 'tochararray' and not arguments:
        return Ps1Constant(_CHAR_ARRAY, tuple(Ps1Constant(_CHAR, one) for one in text))
    if method in ('padleft', 'padright') and 1 <= len(arguments) <= 2:
        return _padded(text, method == 'padleft', arguments, settings)
    if method == 'replace' and len(arguments) == 2:
        old, new = arguments
        if not isinstance(old, str) or not isinstance(new, str) or not old:
            return UNKNOWN
        if _replaced_size(text, old, new) > settings.max_size:
            return UNKNOWN
    try:
        return _method_result(apply_string_method(text, method, arguments))
    except (StringMethodError, IndexError, ValueError, TypeError, OverflowError):
        return UNKNOWN


def _padded(text: str, left: bool, arguments: list[int | str], settings: Ps1ValueSettings) -> Ps1Fact:
    width, *fill = arguments
    character = fill[0] if fill else ' '
    if not isinstance(width, int) or width < 0 or width > settings.max_size:
        return UNKNOWN
    if not isinstance(character, str) or len(character) != 1:
        return UNKNOWN
    return _string(text.rjust(width, character) if left else text.ljust(width, character))


_BASED_TARGETS = {
    'tobyte'  : _BYTE,
    'toint16' : _INT16,
    'toint32' : _INT32,
    'toint64' : _INT64,
}


def _based_number(source: Ps1Fact, base: Ps1Fact, target: Ps1TypeName) -> Ps1Fact:
    """
    The numeral a based `Convert` method reads as a value of the width *target* names, refused
    where 5.1 refuses it: the bases it accepts are two, eight, ten and sixteen, and a sign it takes
    at ten alone, so `'-10'` at sixteen is the `ArgumentException` the host raises rather than the
    minus sixteen Python's `int` reads. Whitespace is not read either. Off base ten the digits are
    the bit pattern `pattern_at` reads, so `'FFFFFFFF'` at sixteen is the Int32 -1 and a `'1FF'` a
    Byte refuses rather than masks; at ten they are a magnitude against the range the width holds,
    so `'-40000'` an Int16 refuses rather than wraps.
    """
    text = invariant_text(source)
    radix = _int32(base)
    if text is None or radix not in (2, 8, 10, 16):
        return UNKNOWN
    if radix == 10:
        if CONVERT_SIGNED.match(text) is None:
            return UNKNOWN
        return integer_at(target, int(text))
    if CONVERT_PATTERN[radix].match(text) is None:
        return UNKNOWN
    return pattern_at(target, int(text, radix))


def convert_method(method: str, args: Sequence[Ps1Fact]) -> Ps1Fact:
    """
    What the static method *method* of `System.Convert` produces for *args*.
    """
    method = method.lower()
    target = _BASED_TARGETS.get(method)
    if target is not None and len(args) == 2:
        return _based_number(args[0], args[1], target)
    if len(args) != 1:
        return UNKNOWN
    argument, = args
    if method == 'tochar':
        if type_of(argument) == _CHAR:
            return argument
        code = integer_of(argument)
        return UNKNOWN if code is None or not 0 <= code <= 0xFFFF else Ps1Constant(_CHAR, chr(code))
    if method == 'tostring':
        text = '' if argument is NULL else invariant_text(argument)
        return UNKNOWN if text is None else _string(text)
    if method == 'frombase64string':
        text = text_of(argument)
        decoded = None if text is None else dotnet_from_base64(text)
        if decoded is None:
            return UNKNOWN
        return Ps1Constant(_BYTE_ARRAY, tuple(Ps1Constant(_BYTE, one) for one in decoded))
    if method == 'tobase64string':
        octets = _octets(argument)
        return UNKNOWN if octets is None else _string(base64.b64encode(octets).decode('ascii'))
    return UNKNOWN


def _octets(fact: Ps1Fact) -> bytes | None:
    """
    The bytes a collection converts to where a method takes a `Byte[]`, as a `[byte[]]` cast
    converts it, or `None` for a value that is not a collection or an element that does not convert.
    """
    if elements_of(fact) is None:
        return None
    outcome = convert(fact, _BYTE_ARRAY)
    converted = None if outcome.may_throw else elements_of(outcome.value)
    if converted is None:
        return None
    octets = bytearray()
    for one in converted:
        number = integer_of(one)
        if number is None:
            return None
        octets.append(number)
    return bytes(octets)


def dotnet_decoded(encoding: str, octets: bytes) -> str | None:
    """
    The text `GetString` of the encoding `[Text.Encoding]::<encoding>` makes of *octets*, or `None`
    where that is not known here: a name `refinery.lib.scripts.ps1.data.DOTNET_ENCODINGS` does not
    hold is no encoding at all on the host, and a byte sequence the encoding does not decode is
    refused, because .NET writes a replacement character there where Python raises, and which one
    it writes is not something this computes.
    """
    codec = DOTNET_ENCODINGS.get(encoding.lower())
    if codec is None:
        return None
    try:
        return octets.decode(codec)
    except UnicodeDecodeError:
        return None


#: The byte order marks a `System.IO.StreamReader` looks for at the start of a stream it was not
#: told to take as written, each with the codec it then reads the rest in. The UTF-32 mark is tested
#: before the UTF-16 one it begins with, as the reader does.
_BYTE_ORDER_MARKS = (
    (codecs.BOM_UTF32_LE, 'utf-32-le'),
    (codecs.BOM_UTF32_BE, 'utf-32-be'),
    (codecs.BOM_UTF8, 'utf-8'),
    (codecs.BOM_UTF16_LE, 'utf-16-le'),
    (codecs.BOM_UTF16_BE, 'utf-16-be'),
)


def stream_reader_text(octets: bytes, encoding: str = 'utf8') -> str | None:
    """
    What `ReadToEnd` of a `System.IO.StreamReader` built over a stream of *octets* returns, where
    the reader was handed the encoding `[Text.Encoding]::<encoding>` or none (UTF-8). Both
    constructors detect a byte order mark: a stream that opens with one is read in the encoding it
    marks, whatever the reader was handed, and the mark is not part of the text. Measured, a gzip
    payload holding `Write-Host hi` behind a UTF-8 mark runs as `Write-Host hi`.
    """
    for mark, codec in _BYTE_ORDER_MARKS:
        if octets.startswith(mark):
            try:
                return octets[len(mark):].decode(codec)
            except UnicodeDecodeError:
                return None
    return dotnet_decoded(encoding, octets)


def decoded_text(items: Ps1Fact, encoding: str) -> Ps1Fact:
    """
    What `GetString` of the named .NET encoding produces from a collection of bytes, through
    `dotnet_decoded`.
    """
    octets = _octets(items)
    if octets is None:
        return UNKNOWN
    text = dotnet_decoded(encoding, octets)
    return UNKNOWN if text is None else _string(text)


def _culture_free_text(fact: Ps1Fact) -> str | None:
    """
    The text a .NET method writes a value as by calling its `ToString`, which is the current
    culture's for a number with a fraction and so named only for the values no culture writes
    differently; `$null` writes nothing.
    """
    return '' if fact is NULL else invariant_text(fact)


def _culture_free_texts(facts: Sequence[Ps1Fact]) -> list[str] | None:
    texts: list[str] = []
    for fact in facts:
        text = _culture_free_text(fact)
        if text is None:
            return None
        texts.append(text)
    return texts


def string_static(
    method: str,
    args: Sequence[Ps1Fact],
    settings: Ps1ValueSettings = DEFAULT_SETTINGS,
) -> Ps1Fact:
    """
    What the static method *method* of `System.String` produces for *args*, where the text it
    builds is no longer than *settings* allows. The `Join` of objects joins nothing where its first
    object is `$null`, a .NET Framework rule its `Join` of strings does not share: measured,
    `[string]::Join('-', @($null, 'b', 'c'))` is the empty text, where the same values as a
    `String[]` join to `-b-c`.
    """
    method = method.lower()
    if method == 'isnullorempty' and len(args) == 1:
        argument, = args
        if argument is NULL:
            return _boolean(True)
        if not isinstance(argument, Ps1Constant) or elements_of(argument) is not None:
            return UNKNOWN
        return _boolean(text_of(argument) == '')
    if method == 'join' and len(args) >= 2:
        separator = _culture_free_text(args[0])
        elements = elements_of(args[1]) if len(args) == 2 else None
        values = args[1:] if elements is None else elements
        texts = _culture_free_texts(values)
        if separator is None or texts is None:
            return UNKNOWN
        if values and values[0] is NULL:
            if elements is None:
                return UNKNOWN if len(args) == 2 else _string('')
            kind = type_of(args[1])
            if kind is None or array_element(kind) != named_type('System.String'):
                return _string('')
        if sum(map(len, texts)) + len(separator) * max(len(texts) - 1, 0) > settings.max_size:
            return UNKNOWN
        return _string(separator.join(texts))
    if method == 'format' and args:
        template = text_of(args[0])
        values: Sequence[Ps1Fact] | None = args[1:]
        if len(args) == 2:
            values = format_arguments(args[1])
        formatted = None if template is None or values is None else format_text(template, values)
        if formatted is None or len(formatted) > settings.max_size:
            return UNKNOWN
        return _string(formatted)
    texts = _culture_free_texts(args)
    if not texts:
        return UNKNOWN
    if method == 'concat':
        if sum(map(len, texts)) > settings.max_size:
            return UNKNOWN
        return _string(''.join(texts))
    return UNKNOWN


def _bound_overload(
    overloads: list[dict],
    args: Sequence[Ps1Fact],
) -> tuple[Ps1TypeName, list[Ps1Constant]] | None:
    """
    The overload a static method call binds to and the arguments as that overload receives them, or
    `None` where this cannot say which one the host picks. An overload whose parameter types are the
    arguments' own types is the one every binder picks; where there is none, a method with one
    overload of that arity is handed each argument converted to its parameter type, as a cast
    converts it. Anything else is a choice between overloads that was never measured.
    """
    signatures = [
        signature for overload in overloads
        if (signature := _signature(overload)) is not None and len(signature[1]) == len(args)
    ]
    given = [type_of(one) for one in args]
    chosen = next((signature for signature in signatures if signature[1] == given), None)
    if chosen is None and len(signatures) == 1:
        chosen = signatures[0]
    if chosen is None:
        return None
    returns, parameters = chosen
    bound: list[Ps1Constant] = []
    for argument, parameter in zip(args, parameters):
        outcome = convert(argument, parameter)
        if outcome.may_throw or not isinstance(outcome.value, Ps1Constant):
            return None
        bound.append(outcome.value)
    return returns, bound


def _signature(overload: dict) -> tuple[Ps1TypeName, list[Ps1TypeName]] | None:
    """
    The return type and the parameter types of a collected overload, in the order the parameters
    are written, or `None` for an overload naming a type the table does not resolve.
    """
    returns = resolve_type(overload['returns'])
    parameters: list[Ps1TypeName] = []
    for parameter in sorted(overload['parameters'], key=lambda one: one['position']):
        resolved = resolve_type(parameter['type'])
        if resolved is None:
            return None
        parameters.append(resolved)
    return None if returns is None else (returns, parameters)


def _rounded(number, rounding: str):
    if isinstance(number, decimal.Decimal):
        return number.to_integral_value(rounding=rounding)
    if rounding == decimal.ROUND_FLOOR:
        return float(math.floor(number))
    if rounding == decimal.ROUND_CEILING:
        return float(math.ceil(number))
    return float(round(number))


def _square_root(number):
    if not isinstance(number, float) or number < 0:
        raise ValueError
    return math.sqrt(number)


def _power(base, exponent):
    if not isinstance(base, float) or not isinstance(exponent, float):
        raise ValueError
    return math.pow(base, exponent)


_MATH: dict[str, Callable] = {
    'abs'     : abs,
    'floor'   : lambda number: _rounded(number, decimal.ROUND_FLOOR),
    'ceiling' : lambda number: _rounded(number, decimal.ROUND_CEILING),
    'round'   : lambda number: _rounded(number, decimal.ROUND_HALF_EVEN),
    'pow'     : _power,
    'sqrt'    : _square_root,
    'min'     : min,
    'max'     : max,
}


def math_method(method: str, args: Sequence[Ps1Fact]) -> Ps1Fact:
    """
    What the static method *method* of `System.Math` produces for *args*, typed by the overload
    the call binds to: measured, `[Math]::Sqrt(36)` is the Double 6, and `[Math]::Abs(-3)` binds
    the `Int32` overload and is the Int32 3. `Round` is computed for one argument only, which rounds
    half to even; the overload with a digit count rounds by a rule nothing here measured.
    """
    compute = _MATH.get(method.lower())
    bound = None if compute is None else _bound_overload(static_overloads('System.Math', method), args)
    if compute is None or bound is None:
        return UNKNOWN
    returns, arguments = bound
    try:
        number = compute(*(one.payload for one in arguments))
    except (ValueError, OverflowError, TypeError, ArithmeticError):
        return UNKNOWN
    if returns == _DOUBLE:
        valid = isinstance(number, float) and math.isfinite(number)
        return Ps1Constant(_DOUBLE, number) if valid else UNKNOWN
    if returns == _DECIMAL:
        return Ps1Constant(_DECIMAL, number) if isinstance(number, decimal.Decimal) else UNKNOWN
    if isinstance(number, bool) or not isinstance(number, int):
        return UNKNOWN
    return integer_at(returns, number)
