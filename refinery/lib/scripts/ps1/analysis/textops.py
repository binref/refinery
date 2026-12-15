"""
The .NET text operations PowerShell reaches, computed over Python strings: a regular expression
rewritten into the dialect Python's `re` reads and replaced with .NET's substitution tokens, the
bytes `[Convert]::FromBase64String` decodes, the `System.String` instance methods and the composite
format `-f` applies. Each answers what the host answers or raises where the host raises, and none
of them decides whether a caller may fold the answer; that is the caller's question.
"""
from __future__ import annotations

import base64
import re

from typing import Callable

from refinery.lib.scripts.ps1.analysis.values import integer_of_digits
from refinery.lib.scripts.ps1.data import FORMAT_PATTERN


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
    the pattern unchanged leaves the `(?<name>` for Python's engine to reject. A pattern whose groups
    are all named, or all unnamed, numbers alike in both and is translated.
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
            out.append(pattern[i:end])
            i = end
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
    return pattern if named and unnamed else ''.join(out)


def dotnet_regex_replace(pattern: str, replacement: str, text: str, *, flags: int = 0) -> str:
    """
    Replace every match of `pattern` in `text` with the .NET-style `replacement`, honoring .NET
    substitution tokens and .NET's spelling of a named group (see `dotnet_regex_pattern`).
    Replace-all is direction independent, so the regex `RightToLeft` option does not change the
    result here.
    """
    return re.sub(
        dotnet_regex_pattern(pattern),
        _dotnet_replacement(replacement, text),
        text,
        flags=flags,
    )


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


def apply_string_method(
    s: str,
    method: str,
    args: list,
) -> str | int | bool | list[str]:
    """
    Apply a .NET System.String instance method to a Python string with already-coerced
    arguments. Raises StringMethodError for unknown methods or invalid arguments.
    """
    def _offset(k: int):
        offset = args[k]
        if not isinstance(offset, int) or offset < 0 or offset > len(s):
            raise StringMethodError
        return offset
    if (nargs := len(args)) == 0:
        if method == 'tostring':
            return s
        if method == 'tolower':
            return s.lower()
        if method == 'toupper':
            return s.upper()
        if method == 'trim':
            return s.strip()
        if method == 'trimstart':
            return s.lstrip()
        if method == 'trimend':
            return s.rstrip()
    elif nargs == 1:
        if method == 'contains':
            return args[0] in s
        if method == 'startswith':
            return s.startswith(args[0])
        if method == 'endswith':
            return s.endswith(args[0])
        if method == 'indexof':
            return s.find(args[0])
        if method == 'split':
            if not (sep := args[0]):
                return [s]
            return re.split(F'[{re.escape(sep)}]', s)
        if method == 'substring':
            return s[_offset(0):]
        if method == 'remove':
            return s[:_offset(0)]
    elif nargs == 2:
        if method == 'replace':
            return s.replace(*args)
        if method == 'substring':
            offset, length = args
            if (
                not isinstance(offset, int)
                or not isinstance(length, int)
                or offset < 0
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
                or offset + count > len(s)
            ):
                raise StringMethodError
            return s[:offset] + s[offset + count:]
    raise StringMethodError


def _apply_dotnet_format(value: str | int, spec: str) -> str | None:
    """
    Apply a .NET composite format specifier to a single value. Supports `X`/`x` (hex), `D`/`d`
    (decimal), and `N`/`n` (number). Precision width is honored for zero-padding or digit count.
    Returns `None` when the specifier is not recognized or inapplicable.
    """
    if not spec:
        return str(value)
    code = spec[0]
    width_str = spec[1:]
    width = int(width_str) if width_str.isdigit() else 0
    code_upper = code.upper()
    if code_upper not in ('X', 'D', 'N'):
        return None
    try:
        number = int(value)
    except (ValueError, TypeError):
        return None
    if code_upper == 'X':
        if number < 0:
            number &= 0xFFFFFFFF
        raw = format(number, 'X' if code.isupper() else 'x')
        return raw.zfill(width) if width else raw
    if code_upper == 'D':
        negative = number < 0
        digits = str(abs(number))
        if width:
            digits = digits.zfill(width)
        return F'-{digits}' if negative else digits
    decimal_places = width if width else 2
    return format(number, F',.{decimal_places}f')


def apply_format_string(fmt: str, args: list[str | int]) -> str | None:
    """
    Apply a PowerShell-style format string to a list of arguments. Each argument can be a string
    or an integer. Format specifiers like `{0:X2}` and alignment like `{0,10}` are supported.
    Returns the formatted string, or `None` on index/value errors.
    """
    try:
        def replacer(m: re.Match) -> str:
            full = m.group(0)
            if full == '{{':
                return '{'
            if full == '}}':
                return '}'
            idx = int(m.group(1))
            value = args[idx]
            spec = m.group(3)
            if spec:
                formatted = _apply_dotnet_format(value, spec)
                if formatted is None:
                    raise ValueError(F'unsupported format specifier: {spec}')
                result = formatted
            else:
                result = str(value)
            align_str = m.group(2)
            if align_str:
                align_width = int(align_str)
                if align_width < 0:
                    result = result.ljust(-align_width)
                else:
                    result = result.rjust(align_width)
            return result
        return FORMAT_PATTERN.sub(replacer, fmt)
    except (IndexError, ValueError):
        return None
