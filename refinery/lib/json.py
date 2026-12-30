"""
This module provides JSON encoding and decoding. All refinery units should use this interface
rather than the standard library JSON module. It uses the external library jiter, which is much
faster, and the standard library if jiter is not available or refuses the input.

What a value looks like in JSON is decided before either library sees it: The function
`refinery.lib.fast.jsonable.jsonable` converts everything that is not a basic type. The output is
therefore the same for both libraries, except for the spelling of very small decimals: The standard
library writes `1e-07` and `1e-05` where jiter writes `1e-7` and `0.00001`.
"""
from __future__ import annotations

import codecs
import json as pyjson

from datetime import date, datetime, time
from enum import Enum
from uuid import UUID

from refinery.lib.fast.jsonable import jsonable
from refinery.lib.shared.jiter import jiter
from refinery.lib.types import Any, Callable, Generator, buf, isbuffer


def flattened(data: dict, prefix: str = '', separator: str = '.'):
    """
    Yield the rows of a flattened view for the input JSON dictionary. This is used by several
    refinery units to display a tabular view of what would otherwise be output as JSON.
    """
    yield from _flatten(data, prefix, separator)


def _flatten(
    cursor: dict | list | str | int | float | bool, prefix: str, separator: str
) -> Generator[tuple[str, int | float | bool | str]]:
    if isinstance(cursor, dict):
        for key, value in cursor.items():
            new_prefix = key if not prefix else F'{prefix}{separator}{key}'
            yield from _flatten(value, new_prefix, separator)
    elif isinstance(cursor, list):
        width = len(F'{len(cursor) - 1:X}')
        for key, value in enumerate(cursor):
            yield from _flatten(value, F'{prefix}[0x{key:0{width}X}]', separator)
    else:
        yield (prefix, cursor)


def _common_conversions(o):
    if isinstance(o, Enum):
        return o.name
    if isinstance(o, datetime):
        return o.isoformat(' ', 'seconds')
    if isinstance(o, time):
        return o.isoformat('seconds')
    if isinstance(o, date):
        return o.isoformat()


def convert_key(k: Enum | datetime | date | time | int | float | bool | str) -> str:
    """
    Conversions of several non-string types for dictionary keys to enable JSON serialization.
    """
    return str(k) if (t := _common_conversions(k)) is None else t


def standard_conversions(o):
    """
    Converts `datetime` and `UUID` objects to their canonical string representations, and also
    converts `set`. `tuple`. and `frozenset` objects to `list`s for JSON serialization. Other
    serialization of standard object types should be added here.
    """
    if (t := _common_conversions(o)) is not None:
        return t
    if isinstance(o, UUID):
        return str(o)
    if isinstance(o, (set, tuple, frozenset)):
        return list(o)
    raise TypeError


def bytes_as_array(o):
    """
    A default handler that will convert byte strings to lists of integers.
    """
    if isbuffer(o):
        return list(bytes(o))
    return standard_conversions(o)


def bytes_as_string(o):
    """
    A default handler that will convert byte strings to 8-bit ASCII encoded strings.
    """
    if isbuffer(o):
        return codecs.decode(o, 'latin1')
    return standard_conversions(o)


def _prepare(object: Any, tojson: Callable[[Any], Any] | None) -> Any:
    return jsonable(object, tojson or standard_conversions, convert_key)


def _builtin_write(value: Any, pretty: bool) -> bytes:
    if pretty:
        out = pyjson.dumps(value, ensure_ascii=False, indent=2)
    else:
        out = pyjson.dumps(value, ensure_ascii=False, separators=(',', ':'))
    return out.encode('utf8', 'backslashreplace')


def _is_jiter_panic(error: BaseException) -> bool:
    """
    When jiter runs out of memory, it raises an error that is not an `Exception` and whose type
    cannot be imported.
    """
    return type(error).__module__ == 'pyo3_runtime'


def builtin_dumps(
    object: Any,
    pretty: bool = True,
    tojson: Callable[[Any], Any] | None = None,
) -> bytes:
    """
    The variant of `dumps` that uses only the standard library.
    """
    return _builtin_write(_prepare(object, tojson), pretty)


def builtin_loads(data: str | buf) -> Any:
    """
    The variant of `loads` that uses only the standard library.
    """
    if isinstance(data, str):
        return pyjson.loads(data)
    return pyjson.loads(bytes(memoryview(data)))


def _jiter_dumps(
    object: Any,
    pretty: bool = True,
    tojson: Callable[[Any], Any] | None = None,
) -> bytes:
    value = _prepare(object, tojson)
    try:
        return jiter.to_json(value, indent=2 if pretty else None)
    except (RecursionError, UnicodeEncodeError):
        pass
    except BaseException as error:
        if not _is_jiter_panic(error):
            raise
    return _builtin_write(value, pretty)


def _jiter_loads(data: str | buf) -> Any:
    if isinstance(data, str):
        return pyjson.loads(data)
    data = bytes(memoryview(data))
    try:
        return jiter.from_json(data)
    except ValueError:
        pass
    except BaseException as error:
        if not _is_jiter_panic(error):
            raise
    return pyjson.loads(data)


try:
    jiter.to_json
except ImportError:
    dumps = builtin_dumps
    loads = builtin_loads
else:
    dumps = _jiter_dumps
    loads = _jiter_loads


__pdoc__ = {
    'dumps': (
        'Writes the given object as UTF-8 encoded JSON, using jiter or the standard library as '
        'backend, depending on what is available. The `pretty` option controls whether the output '
        'is indented or minified. The optional conversion handler `tojson` is called for every '
        'value that is not of a basic type, and its result is converted in turn; the default is '
        '`standard_conversions`. Integers of more than 64 bits are written as hexadecimal strings '
        'with prefix, and dictionary keys that are not strings are passed to `convert_key`. The '
        'given object is never changed.'
    ),
    'loads': (
        'Reads JSON data as a Python object, using jiter or the standard library as backend, '
        'depending on what is available. Everything that jiter refuses is read by the standard '
        'library, which also raises the errors for damaged documents.'
    ),
}
