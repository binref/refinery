from __future__ import annotations

from typing import Any, Callable

from refinery.lib.fast.jsonable_key import DuplicateKey

_PLAIN = frozenset((str, float, bool, type(None)))
_INTEGER = frozenset((int,))
_BOUND = 1 << 64
_LONG_LIST = 16
_MAX_DEPTH = 1000
_UNCHECKED_DEPTH = 8


def jsonable(value: Any, convert: Callable[[Any], Any], convert_key: Callable[[Any], str]) -> Any:
    """
    Turns the given value into one that every JSON library writes in the same way: It consists only
    of dictionaries with string keys, lists, tuples, strings, floats, booleans, `None`, and integers
    of up to 64 bits. Larger integers become hexadecimal strings with prefix. A dictionary key that
    is not a string is passed to `convert_key`, and any value of another type to `convert`, whose
    result is converted in turn. The input is never changed, and what needs no conversion is not
    copied. Data that contains itself raises a `ValueError`, and data that is nested too deeply a
    `RecursionError`.
    """
    kind = type(value)
    if kind in _PLAIN or kind is int and -_BOUND < value < _BOUND:
        return value
    if kind is dict:
        return _mapping(value, convert, convert_key, set(), 0)
    if kind is list or kind is tuple:
        return _sequence(value, convert, convert_key, set(), 0)
    return _other(value, convert, convert_key, set(), 0)


def _enter(value: Any, path: set[int], depth: int):
    if depth >= _MAX_DEPTH:
        raise RecursionError(F'The data is nested more than {_MAX_DEPTH} levels deep.')
    if id(value) in path:
        raise ValueError('Circular reference detected')
    path.add(id(value))


def _mapping(value: dict, convert, convert_key, path: set[int], depth: int) -> dict:
    if depth >= _UNCHECKED_DEPTH:
        _enter(value, path, depth)
    result = value
    rename = False
    for key, item in value.items():
        if type(key) is not str:
            rename = True
        kind = type(item)
        if kind in _PLAIN or kind is int and -_BOUND < item < _BOUND:
            continue
        if kind is dict:
            converted = item and _mapping(item, convert, convert_key, path, depth + 1)
        elif kind is list or kind is tuple:
            converted = item and _sequence(item, convert, convert_key, path, depth + 1)
        else:
            converted = _other(item, convert, convert_key, path, depth + 1)
        if converted is not item:
            if result is value:
                result = value.copy()
            result[key] = converted
    if rename:
        result = _renamed(result, convert_key)
    if depth >= _UNCHECKED_DEPTH:
        path.discard(id(value))
    return result


def _renamed(value: dict, convert_key) -> dict[str, Any]:
    renamed = {}
    for key, item in value.items():
        if type(key) is not str:
            key = str.__str__(key) if isinstance(key, str) else convert_key(key)
        renamed[DuplicateKey(key) if key in renamed else key] = item
    return renamed


def _sequence(value: list | tuple, convert, convert_key, path: set[int], depth: int) -> list | tuple:
    if len(value) >= _LONG_LIST and (
        _PLAIN.issuperset(map(type, value))
        or _INTEGER.issuperset(map(type, value)) and -_BOUND < min(value) and max(value) < _BOUND
    ):
        return value
    if depth >= _UNCHECKED_DEPTH:
        _enter(value, path, depth)
    result = None
    for index, item in enumerate(value):
        kind = type(item)
        if kind in _PLAIN or kind is int and -_BOUND < item < _BOUND:
            continue
        if kind is dict:
            converted = item and _mapping(item, convert, convert_key, path, depth + 1)
        elif kind is list or kind is tuple:
            converted = item and _sequence(item, convert, convert_key, path, depth + 1)
        else:
            converted = _other(item, convert, convert_key, path, depth + 1)
        if converted is not item:
            if result is None:
                result = list(value)
            result[index] = converted
    if depth >= _UNCHECKED_DEPTH:
        path.discard(id(value))
    return value if result is None else result


def _other(value: Any, convert, convert_key, path: set[int], depth: int) -> Any:
    if isinstance(value, int):
        return int.__index__(value) if -_BOUND < value < _BOUND else hex(value)
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, float):
        return float.__float__(value)
    if isinstance(value, dict):
        converted = dict(value.items())
    elif isinstance(value, (list, tuple)):
        converted = list(value)
    else:
        converted = convert(value)
        if type(converted) in _PLAIN:
            return converted
    if depth >= _UNCHECKED_DEPTH:
        _enter(value, path, depth)
    if type(converted) is dict:
        result = _mapping(converted, convert, convert_key, path, depth + 1)
    elif type(converted) is list or type(converted) is tuple:
        result = _sequence(converted, convert, convert_key, path, depth + 1)
    else:
        result = _other(converted, convert, convert_key, path, depth + 1)
    if depth >= _UNCHECKED_DEPTH:
        path.discard(id(value))
    return result
