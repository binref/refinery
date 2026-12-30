# cython: language_level=3
from cpython.exc cimport PyErr_CheckSignals
from cpython.object cimport PyObject

from refinery.lib.fast.jsonable_key import DuplicateKey


cdef extern from "Python.h":
    long long PyLong_AsLongLongAndOverflow(object, int*) except? -1
    Py_ssize_t PySequence_Fast_GET_SIZE(object)
    PyObject* PySequence_Fast_GET_ITEM(object, Py_ssize_t)

cdef enum:
    _MAX_DEPTH = 1000

cdef object _UPPER = 1 << 64
cdef object _LOWER = -_UPPER


cdef struct Path:
    PyObject* open[_MAX_DEPTH]
    int depth


cdef inline bint _fits(object item) except -1:
    cdef int overflow = 0
    PyLong_AsLongLongAndOverflow(item, &overflow)
    return overflow == 0 or _LOWER < item < _UPPER


cdef inline bint _is_plain(object item) except -1:
    cdef type kind = type(item)
    if kind is str or item is None or kind is float or kind is bool:
        return True
    return kind is int and _fits(item)


cdef int _enter(object value, Path* path) except -1:
    cdef int k
    if path.depth >= _MAX_DEPTH:
        raise RecursionError(F'The data is nested more than {_MAX_DEPTH} levels deep.')
    for k in range(path.depth):
        if path.open[k] == <PyObject*>value:
            raise ValueError('Circular reference detected')
    PyErr_CheckSignals()
    path.open[path.depth] = <PyObject*>value
    path.depth += 1
    return 0


def jsonable(object value, object convert, object convert_key):
    cdef Path path
    path.depth = 0
    return _jsonable(value, convert, convert_key, &path)


cdef object _jsonable(object value, object convert, object convert_key, Path* path):
    cdef object result
    if _is_plain(value):
        return value
    if isinstance(value, dict):
        _enter(value, path)
        if type(value) is not dict:
            value = dict(value.items())
        result = _mapping(value, convert, convert_key, path)
    elif isinstance(value, (list, tuple)):
        _enter(value, path)
        if type(value) is not list and type(value) is not tuple:
            value = list(value)
        result = _sequence(value, convert, convert_key, path)
    elif isinstance(value, int):
        return int.__index__(value) if _LOWER < value < _UPPER else hex(value)
    elif isinstance(value, str):
        return str.__str__(value)
    elif isinstance(value, float):
        return float.__float__(value)
    else:
        result = convert(value)
        if _is_plain(result):
            return result
        _enter(value, path)
        result = _jsonable(result, convert, convert_key, path)
    path.depth -= 1
    return result


cdef object _mapping(dict value, object convert, object convert_key, Path* path):
    cdef dict copy = None
    cdef object key
    cdef object item
    cdef object result
    cdef bint rename = False
    for key, item in value.items():
        if type(key) is not str:
            rename = True
        if _is_plain(item):
            continue
        result = _jsonable(item, convert, convert_key, path)
        if result is not item:
            if copy is None:
                copy = value.copy()
            copy[key] = result
    if copy is None:
        copy = value
    return _renamed(copy, convert_key) if rename else copy


cdef dict _renamed(dict value, object convert_key):
    cdef dict renamed = {}
    cdef object key
    cdef object item
    for key, item in value.items():
        if type(key) is not str:
            key = str.__str__(key) if isinstance(key, str) else convert_key(key)
        renamed[DuplicateKey(key) if key in renamed else key] = item
    return renamed


cdef object _sequence(object value, object convert, object convert_key, Path* path):
    cdef list copy = None
    cdef object item
    cdef object result
    cdef Py_ssize_t index = 0
    while index < PySequence_Fast_GET_SIZE(value):
        item = <object>PySequence_Fast_GET_ITEM(value, index)
        if not _is_plain(item):
            result = _jsonable(item, convert, convert_key, path)
            if result is not item:
                if copy is None:
                    copy = list(value)
                copy[index] = result
        index += 1
    return value if copy is None else copy
