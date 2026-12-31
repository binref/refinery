"""
## Multibin Syntax

Many refinery units receive arguments which represent binary data, and usually these arguments can
be given in **multibin** format, which is a special syntax which allows to preprocess data with a
number of **handlers**. For example, the multibin expression `md5:password` preprocesses the
argument `password` (which is understood as its UTF8 encoding by default) using the `md5` handler,
which returns the MD5 hash of the input data. Consequently, the output of

    emit md5:password | hex -R

would be the string `5F4DCC3B5AA765D61D8327DEB882CF99`. The most important basic handlers to know
are:

- `s:string` disables all further preprocessing and interprets `string` as an UTF8 encoded string
- `u:string` same, but as an UTF16-LE encoded string
- `h:string` assumes that `string` is a hexadecimal string and returns the decoded byte sequence.
- any unit's name can be prefixed to the string, i.e. `esc:\\n` corresponds to the line break character.

If a multibin argument does not use any handler, refinery first interprets the string as the path
of an existing file on disk and attempts to return the contents of this file. If this fails, the
UTF8 encoding of the string is returned.

The handlers `copy` and `cut` as well as their shortcuts `c` and `x` are **final** handlers like
the above example `s`, i.e. the string that follows `copy:` will not be interpreted as a multibin
expression. Indeed, `copy` and `cut` expect the remaining string to be in Python slice syntax,
where the second part of the slice specifies the length rather than the end of the buffer. For
example, `copy:5:4` would copy four bytes from the input data at offset 5. When `cut` us used instead,
these four bytes are also removed from the input data after copying them. All `cut` operations are
performed in the order in which the arguments are specified on the command line. For example:
```
emit 1234 | cca x::1 x::1
```
will output the string `3412`.

The modifiers `s`, `u`, `h`, `copy` (or `c`), and `cut` (or `x`) along with using unit modifiers
should cover most use cases. To learn about other existing modifiers, refer to the rest of this
documentation.

## Arguments For Handlers

Neither `refinery.lib.argformats.DelayedArgument.s`, `refinery.lib.argformats.DelayedArgument.u`,
nor `refinery.lib.argformats.DelayedArgument.h` require any additional arguments except for the
input string that they are applied to. However, if a refinery unit is used as a handler, there is
an option to add arguments to the handler that will be passed to the unit as command-line
arguments. For example, the following will output the hexadecimal text representation of the MD5
hash of the string "password":

    emit md5[-t]:password

Inside the square brackets that follow the handler name, arguments are separated by commas. This
also means that arguments passed to handlers in this way cannot contain any commas. There is no
escape sequence, but it is possible to use nested multibin expressions to work around this. For
example, the multibin expression `q:1%2c2%2c3` corresponds to the string `1,2,3` and the output
of the following command will be `2,4,5`:

    emit repl[q:1%2c2%2c3,2]:1,2,3,4,5

The first argument to the `refinery.repl` unit is the multibin argument `q:1%2c2%2c3`, which uses
the `refinery.lib.argformats.DelayedArgument.q` handler to return `1,2,3`. The second argument to
this unit-based handler is `2`, separated from the previous one by a comma. Hence, `refinery.repl`
will replace all occurrences of `1,2,3` in the input with just `2`.

Some of the more complex non-unit handlers also have optional arguments.

## Technical Details

This module implements all argument parser types for the binary refinery. Notable classes for the
command line use are the following:

- `refinery.lib.argformats.DelayedBinaryArgument` (used almost everywhere)
- `refinery.lib.argformats.DelayedNumSeqArgument` (used by children of `refinery.units.blockwise.ArithmeticUnit`)
- `refinery.lib.argformats.DelayedRegexpArgument` (used by `refinery.rex`, `refinery.resub`)

All of the above classes inherit from `refinery.lib.argformats.DelayedArgument`. The following
mainly applies to `refinery.lib.argformats.DelayedBinaryArgument`, but the other two parsers work
similar. The classes implement the various modifiers which are available to multibin expressions.

The reason why these parsers have **"delayed"** in their name is that they allow the implementation
of handlers which require input data to be present, like the handlers `copy` and `cut`, which are
implemented in `refinery.lib.argformats.DelayedBinaryArgument.copy` and
`refinery.lib.argformats.DelayedBinaryArgument.cut`, respectively. These expressions can not be
evaluated immediately after the command line is parsed, but only as soon as input data becomes
available for processing.

As explained above, each refinery unit defines a (non-final) modifier. The expression `b64:Zm9v`,
for example, corresponds to the binary string `foo` - the unit `refinery.b64` is used to decode the
string `Zm9v` to `foo`. Arguments can be passed to units in square brackets and separated by commas,
but there is no support for escaping comma characters (see the previous section for more details).

## Examples

1. The multibin expression `xor[0xAA]:b64:2c/J2M/e` will return the binary string `secret`; the
   string `2c/J2M/e` is base64-decoded using `refinery.b64` and then each byte is xor'ed with the
   key `0xAA` by the unit `refinery.xor`.
2. The expression `hex[-R]:sha256:read:foobar.txt` is the hexadecimal representation of the SHA256
   hash of the contents of the file `foobar.txt` on disk.
"""
from __future__ import annotations

import ast
import builtins
import codecs
import inspect
import itertools
import re

from abc import ABC, abstractmethod
from argparse import ArgumentTypeError
from contextlib import suppress
from functools import cache, reduce, update_wrapper
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    ClassVar,
    Iterable,
    Mapping,
    MutableMapping,
    NamedTuple,
    TypeVar,
    get_type_hints,
    overload,
)

from refinery.lib.decorators import ArithmeticReducer
from refinery.lib.frame import Chunk
from refinery.lib.meta import Percentage, is_valid_variable_name, metavars
from refinery.lib.patterns import formats
from refinery.lib.tools import (
    exception_to_string,
    infinitize,
    normalize_to_identifier,
    one,
)
from refinery.lib.types import InfiniteIterable, RepeatedInteger, asbuffer, bounds, buf, isbuffer

if TYPE_CHECKING:
    from refinery import Unit

FinalType = TypeVar('FinalType')
DelayedType = Callable[[buf], FinalType]
MaybeDelayedType = DelayedType[FinalType] | FinalType

_DEFAULT_BITS = 64
_REVERSE_SIGN = '!'


class ParserError(ArgumentTypeError):
    """
    An exception raised by the `refinery.lib.argformats.PythonExpression` parser.
    """


class ParserVariableMissing(ParserError):
    """
    Raised when the `refinery.lib.argformats.PythonExpression` parser fails to evaluate an
    expression because of a missing variable.
    """


class LazyEvaluation:
    """
    Empty parent class for any parse result that throws `refinery.lib.argformats.TooLazy`.
    """


class _ExpressionPostprocessor(ArithmeticReducer):
    """
    Rewrites an expression for `refinery.lib.argformats.PythonExpression`: string constants become
    bytes, the matrix product becomes exclusive or, and the result of each arithmetic operation is
    reduced by the given modulus or mask.
    """
    def __init__(self, modulus: int | None, mask: int):
        self.modulus = modulus
        self.mask = mask

    def reduced(self, node: ast.expr) -> ast.expr:
        if (modulus := self.modulus) is not None:
            return ast.BinOp(node, ast.Mod(), ast.Constant(modulus))
        if (mask := self.mask) > 0:
            return ast.BinOp(node, ast.BitAnd(), ast.Constant(mask))
        return node

    def visit_Constant(self, node: ast.Constant):
        if not isinstance(node.value, str):
            return node
        return ast.Constant(value=node.value.encode('utf8'))

    def visit_MatMult(self, node: ast.MatMult) -> Any:
        return ast.BitXor()


class PythonExpression:
    """
    Implements a parser for any Python expression with a prescribed set of variable names permitted
    to occur in the expression. The resulting object is a callable which can be given the string
    representation of such an expression. In turn, the result of this operation is either the value
    of the expression if no variables were present, or a callable which expects keyword arguments
    corresponding to the permitted variable names.
    """
    def __init__(self, definition: str | buf, *variables, constants=None, all_variables_allowed=False, modulus=None, mask=-1):
        if not isinstance(definition, str):
            definition = codecs.decode(definition, 'utf8')
        self.definition = definition = definition.strip()
        constants = constants or {}
        variables = set(variables) | set(constants)
        try:
            expression = ast.parse(definition, mode='eval')
        except Exception as error:
            raise ParserError(F'The provided expression could not be parsed: {definition!s}; {exception_to_string(error)}')

        if mask > 0 and modulus is not None:
            raise ValueError('Cannot specify both modulus and mask.')

        expression = ast.fix_missing_locations(_ExpressionPostprocessor(modulus, mask).visit(expression))
        nodes = ast.walk(expression)

        try:
            if type(next(nodes)) != ast.Expression:
                raise ParserError(F'Unknown error parsing the expression: {definition!s}')
        except StopIteration:
            raise ParserError('The input string is not a Python expression.')

        names = {node for node in nodes if isinstance(node, ast.Name)}
        names = {node.id for node in names} - {node.id for node in names if isinstance(node.ctx, ast.Store)}
        names.difference_update(dir(builtins))
        if not all_variables_allowed and not names <= variables:
            raise ParserVariableMissing(
                'the following variable names are unknown: {}'.format(', '.join(names - variables)))

        self.variables = names
        self.constants = constants
        self.expression = compile(expression, '<string>', 'eval')

    def __str__(self):
        return self.definition

    def __call__(self, mapping: MutableMapping[str, Any] | None = None, **values):
        if mapping is not None:
            values, tmp = mapping, values
            values.update(tmp)
        variables = dict(values)
        for v in self.variables.difference(variables):
            try:
                variables[v] = values[v]
            except KeyError:
                raise ParserVariableMissing(v)
        variables.update(self.constants)
        return eval(self.expression, {'__builtins__': builtins}, variables)

    @classmethod
    def Lazy(cls, definition: str):
        return cls(definition, all_variables_allowed=True)

    @classmethod
    def Evaluate(cls, definition: str, values: MutableMapping[str, Any]):
        """
        Creates a new `refinery.lib.argformats.PythonExpression` object based on `definition` and
        evaluates it based on the variable mapping `values`. If a variable used in the expression
        is missing, a `refinery.lib.argformats.ParserVariableMissing` exception is raised.
        """
        expression = cls(definition, all_variables_allowed=True)
        for name in expression.variables:
            if name not in values:
                raise ParserVariableMissing(name)
        return expression(values)


class SliceAgain(LazyEvaluation):
    """
    Raised by `refinery.lib.argformats.sliceobj` to indicate that meta variables are required to
    compute this slice.
    """
    def __init__(self, expr: DelayedBinaryArgument | str, intok: bool = False):
        self.expr = expr
        self.intok = intok

    def __call__(self, data):
        expression = self.expr
        if pending(expression):
            expression = expression(data).decode('utf8')
        return sliceobj(expression, data, intok=self.intok)


def percent(expression: str):
    """
    Allows specification of percentages.
    """
    if expression.endswith('%'):
        return float(expression[:-1].strip()) / 100
    return float(expression)


@overload
def relslice(expression: int | str | slice, data: Chunk) -> slice:
    ...


@overload
def relslice(expression: int | str | slice) -> slice | SliceAgain:
    ...


def relslice(expression: int | str | slice, data: Chunk | None = None) -> slice | SliceAgain:
    """
    Uses `refinery.lib.argformats.sliceobj` to parse a slice from the input, but
    interprets the second part of the slice as a relative length (which can also
    be negative).
    """
    s = sliceobj(expression, data)
    if isinstance(s, slice) and (stop := s.stop) is not None:
        start = s.start or 0
        stop += start
        if (step := s.step) is None and stop < start:
            step = -1
        s = slice(start, stop, step)
    return s


@overload
def sliceobj(
    expression: int | str | slice,
    data: Chunk,
    intok: bool = False,
    final: bool = False,
) -> slice | int:
    ...


@overload
def sliceobj(
    expression: int | str | slice,
    data: Chunk | None = None,
    intok: bool = False,
    final: bool = False,
) -> slice | int | SliceAgain:
    ...


def sliceobj(
    expression: int | str | slice,
    data: Chunk | None = None,
    intok: bool = False,
    final: bool = False,
) -> slice | int | SliceAgain:
    """
    Uses `refinery.lib.argformats.PythonExpression` to parse slice expressions
    where the bounds can be given as arithmetic expressions. For example, this
    argument format type will process the string `0x11:0x11+4*0x34` as the slice
    object `slice(17, 225, None)`.
    """
    if isinstance(expression, (slice, SliceAgain)):
        return expression
    if isinstance(expression, int):
        if intok:
            return expression
        return slice(expression, expression + 1, 1)
    if isinstance(expression, (bytes, bytearray)):
        expression = expression.decode('utf8')

    if data is None:
        variables = {}
    else:
        variables = metavars(data)
        if is_valid_variable_name(expression):
            try:
                return sliceobj(variables[expression], data, intok=intok, final=True)
            except Exception:
                pass

    sliced = expression and expression.split(':') or ['', '']

    if not sliced or len(sliced) > 3:
        raise ArgumentTypeError(F'The expression "{expression}" is not a valid slice.')
    try:
        sliced = [None if not t else LazyPythonExpression(t, variables) for t in sliced]
    except ParserVariableMissing:
        if final:
            raise
        elif data is not None:
            parser = DelayedNumSeqArgument(expression)
            return sliceobj(parser(data), data, intok=intok, final=True)
        else:
            return SliceAgain(expression, intok)
    if len(sliced) == 1:
        k = sliced[0]
        if intok:
            return k
        return slice(k, k + 1) if k + 1 else slice(k, None, None)
    for k, item in enumerate(sliced):
        if item is None:
            continue
        if isinstance(item, int):
            continue
        if isbuffer(item) and len(item) in (1, 2, 4, 8, 16):
            sliced[k] = int.from_bytes(item, 'little')
            continue
        raise TypeError(F'The value {item!r} of type {type(item).__name__} cannot be used as a slice index.')
    return slice(*sliced)


def utf8(x: str):
    """
    Returns the UTF8 encoding of the given string.
    """
    return x.encode('UTF8')


class IncompatibleHandler(ArgumentTypeError):
    """
    This exception is generated when `refinery.lib.argformats.DelayedArgument` handlers
    are chained in an incompatible way.
    """
    def __init__(self, type_expected, type_observed, modifier):
        self.type_expected = type_expected
        self.type_observed = type_observed
        self.modifier = modifier
        modifier_name = F'handler {modifier}' if modifier else 'default handler'
        super().__init__('{} received {} but expected {}'.format(
            modifier_name,
            type_observed.__name__,
            type_expected.__name__
        ))


class TooLazy(Exception):
    """
    Exception which indicates that an argument parser requires input data before it can be
    evaluated.
    """


class VariableMissing(ArgumentTypeError):
    """
    Exception which indicates that a `refinery.lib.meta` variable was missing during evaluation
    of a Python expression.
    """
    def __init__(self, name):
        super().__init__(F'The variable {name} is not defined.')
        self.name = name


class _UnitReference(NamedTuple):
    """
    The unit that a modifier refers to by name, and whether the modifier asks for its reverse.
    """
    name: str
    reverse: bool


class DelayedArgumentDispatch:
    """
    This class is used as a decorator for the default handler of classes that inherit from
    `refinery.lib.argformats.DelayedArgument`. After decorating the routine `handler` with
    `refinery.lib.argformats.DelayedArgumentDispatch`, `handler.register` can be used to
    register additional handlers.
    """
    class Wrapper:
        def can_handle(self, *a):
            return self.ego.can_handle(*a)

        def knows(self, *a):
            return self.ego.knows(*a)

        def terminates(self, *a):
            return self.ego.terminates(*a)

        def __init__(self, ego: DelayedArgumentDispatch, arg):
            self.ego = ego
            self.arg = arg

        def __call__(self, *args, **kwargs):
            return self.ego(self.arg, *args, **kwargs)

        def __getattr__(self, key):
            return getattr(self.ego, key)

    @classmethod
    def Inherit(cls, parent: DelayedArgument):
        def wrap(method):
            dispatcher = cls(method)
            parent_dispatcher = parent.handler
            dispatcher.handlers.update(parent_dispatcher.handlers)
            dispatcher.final.update(parent_dispatcher.final)
            dispatcher.units = parent_dispatcher.units
            return dispatcher
        return wrap

    def __init__(self, method):
        update_wrapper(self, method)
        self.default = method
        self.handlers = {}
        self.final = {}
        self.units: dict[tuple[_UnitReference, tuple[str, ...]], Unit] = {}

    @staticmethod
    def _unit_reference(modifier: str) -> _UnitReference | None:
        prefix, sign, name = normalize_to_identifier(modifier).rpartition(_REVERSE_SIGN)
        if prefix:
            return None
        return _UnitReference(name, bool(sign))

    def _get_unit(self, modifier: str, *args: str) -> Unit | None:
        if (reference := self._unit_reference(modifier)) is None:
            return None
        key = (reference, args)
        if (unit := self.units.get(key)) is not None:
            return unit
        from refinery import load
        if (unit_type := load(reference.name)) is None:
            return None
        unit = unit_type.assemble(*args).log_detach()
        if reference.reverse:
            unit = -unit
        unit.args.squeeze = True
        self.units[key] = unit
        return unit

    def knows(self, modifier: str) -> bool:
        """
        Indicates whether the given modifier names a registered handler or a unit. A unit is looked
        up by name in the static map of all units: It is neither loaded nor built, and none of its
        arguments are evaluated.
        """
        if modifier in self.handlers:
            return True
        if (reference := self._unit_reference(modifier)) is None:
            return False
        from refinery.__unit__ import UNITS
        return reference.name in UNITS

    def __get__(self, instance, t=None):
        return self.Wrapper(self, instance)

    def __call__(self, instance: DelayedArgument, data, modifier=None, *args):
        try:
            handler = self.default if modifier is None else self.handlers[modifier]
        except KeyError:
            unit = self._get_unit(modifier, *args)
            if not unit:
                raise ArgumentTypeError(F'failed to build unit {modifier}')
            result = list(unit.act(data))
            if not result:
                return B''
            return B''.join(result) if len(result) > 1 else result[0]
        else:
            name = next(itertools.islice(inspect.signature(handler).parameters.values(), 1, None)).name
            hint = get_type_hints(handler).get(name, None)
            if hint == Iterable[type(data)]:
                data = (data,)
            if hint == str and isbuffer(data):
                if not isinstance(data, (bytes, bytearray)):
                    data = bytes(data)
                data = data.decode('utf8')
            return handler(instance, data, *args)

    def can_handle(self, modifier, *args):
        return modifier in self.handlers or bool(self._get_unit(modifier, *args))

    def terminates(self, modifier):
        """
        Indicates whether the given registered modifier is final.
        """
        return self.final.get(modifier, False)

    def register(self, *modifiers, final=False):
        """
        Registers a new modifier handler.
        """
        def _register(method):
            for modifier in modifiers:
                self.handlers[modifier] = method
                self.final[modifier] = final
            return method
        return _register


def LazyPythonExpression(expression: str, variables: MutableMapping[str, Any] | None = None) -> MaybeDelayedType[Any]:
    """
    Wraps the given expression for use as a `refinery.lib.argformats.multibin` expression. If it
    contains no variables, the expression is evaluated immediately, otherwise the function returns
    a callable that will evaluate the given expression on an incoming `refinery.lib.frame.Chunk`.
    """
    expression = expression.strip()
    if match := re.fullmatch(R'([1-9][0-9]?)%', expression):
        return Percentage(int(match[1]) / 100)
    if match := re.fullmatch(RF'''(?ix)
        (?: (?P<flt>{formats.float!s})
          | (?P<int>{formats.integer!s})
        ) (?P<unit>[KMGTPE]i?B?)
    ''', expression):
        unit = match['unit'].upper()
        step = 'KMGTPE'.index(unit[0]) + 1
        kilo = 1024 if 'I' in unit else 1000
        if n := match['flt']:
            base = float(n)
        if n := match['int']:
            base = int(n, 0)
        return int(base * (kilo ** step))
    if variables is not None:
        return PythonExpression.Evaluate(expression, variables)
    if (parser := PythonExpression.Lazy(expression)).variables:
        def evaluate(data: Chunk):
            try:
                result = parser(metavars(data))
            except ParserVariableMissing:
                # It is possible that a byte string can accidentally look like a valid Python
                # expression, e.g.: B0fGtH*9/HKlwT:
                definition = parser.definition
                if isinstance(definition, str):
                    definition = definition.encode('utf8')
                return definition
            else:
                return result
        return evaluate
    else:
        return parser()


class DelayedArgument(LazyEvaluation):
    """
    This base class for delayed argument parsers implements parsing expressions into supported modifiers.
    When `reverse` is set to `True`, the multibin expression is expected to have suffixes for handlers
    rather than prefixes. If the `seed` value is specified, the expression is expected to only contain
    a chain of handlers, and the given seed will be used as the initial value to be passed to them.
    A seed is a value and not an expression: It is never passed to the default handler, which means
    that it is neither evaluated nor used as the name of a file. A seed that is a string is passed
    to the handlers as its UTF-8 encoding.
    """
    _ARG_BEGIN_TOKEN = '['
    _ARG_CLOSE_TOKEN = ']'
    _ARG_SPLIT_TOKEN = ','
    _CMD_SPLIT_TOKEN = ':'

    def __init__(self, expression: str, reverse: bool = False, seed=None):
        requires_seed = seed is None
        if isinstance(seed, str):
            seed = utf8(seed)
        self.expression = expression
        self.modifiers = []
        finalized = False
        while not finalized:
            name, arguments, newexpr = self._split_modifier(
                expression,
                reverse,
                requires_seed,
            )
            if not name or not self.handler.can_handle(name, *arguments):
                break
            self.modifiers.append((name, arguments))
            expression = newexpr
            if self.handler.terminates(name):
                finalized = True
        if finalized:
            if not expression and seed is not None:
                self.seed = seed
            else:
                self.seed = expression
        elif not requires_seed:
            if expression:
                rt = 'reverse ' if reverse else ''
                raise ValueError(F'{rt}expression {self.expression} with seed {seed} was not fully parsed.')
            self.seed = seed
        else:
            self.seed = expression
            self.modifiers.append((None, ()))
        self.modifiers.reverse()

    @classmethod
    def _split_expression(cls, expression: str, reverse: bool = False) -> tuple[str, str | None]:
        argument_list_visited = False
        brackets = 0
        inc = cls._ARG_BEGIN_TOKEN
        dec = cls._ARG_CLOSE_TOKEN
        itx = enumerate(expression)
        if reverse:
            inc, dec = dec, inc
            itx = reversed(list(itx))
        for k, character in itx:
            if character == inc:
                if not brackets:
                    if argument_list_visited:
                        # This is the second time we encounter what appears to be an
                        # argument list, before the modifier has ended. This is not
                        # possible, and we decide to assume that no modifier was used.
                        break
                    argument_list_visited = True
                brackets += 1
                continue
            if character == dec:
                if not brackets:
                    break
                brackets -= 1
                continue
            if not brackets and character == cls._CMD_SPLIT_TOKEN:
                head = expression[:k]
                tail = expression[k + 1:]
                return (head, tail) if reverse else (tail, head)
        return expression, None

    @classmethod
    def _split_modifier(
        cls,
        sequence: str,
        reverse: bool = False,
        requires_seed: bool = True,
    ) -> tuple[str | None, tuple[str, ...], str]:
        brackets = 0
        name = None
        argoffset = 0
        arguments = ()

        rest, expression = cls._split_expression(sequence, reverse)

        if expression is None:
            if requires_seed:
                return name, arguments, rest
            expression, rest = rest, ''

        name = expression

        for k, character in enumerate(expression):
            if character == cls._ARG_BEGIN_TOKEN:
                if not brackets:
                    if argoffset:
                        raise ArgumentTypeError(F'Unexpected error parsing "{expression}": Double argument list.')
                    name = expression[:k]
                    argoffset = k + 1
                brackets += 1
                continue
            if character == cls._ARG_CLOSE_TOKEN:
                if brackets == 1:
                    arguments += expression[argoffset:k],
                elif not brackets:
                    if argoffset:
                        raise ArgumentTypeError(F'Unable to parse "{expression}": Too many closing brackets.')
                    else:
                        break
                brackets -= 1
                continue
            if character == cls._ARG_SPLIT_TOKEN:
                if brackets == 1:
                    arguments += expression[argoffset:k],
                    argoffset = k + 1
            if character == cls._CMD_SPLIT_TOKEN and not brackets:
                raise ArgumentTypeError(F'Unexpected error parsing "{expression}".')
        return name, arguments, rest

    @classmethod
    def starts_with_handler(cls, expression: str) -> bool:
        """
        Indicates whether the parser reads the given expression as a handler that is applied to the
        rest of it, rather than passing all of it to the default handler. The answer is decided from
        the name of the first handler alone, by `DelayedArgumentDispatch.knows`: No unit is built
        and no part of the expression is evaluated, so the check is safe to run on any data.
        """
        name, _, _ = cls._split_modifier(expression)
        if not name:
            return False
        return cls.handler.knows(name)

    @classmethod
    def Apply(cls, handlers: str, value, meta: Mapping[str, Any], **options):
        """
        Applies a chain of handlers, given in reverse notation, to a value that belongs to a chunk,
        for example one of its variables. The handlers can use the variables in `meta`, which are
        the variables of that chunk. The data that a handler reads from is the value itself if it
        is a buffer; for any other value, that data is empty. All `options` are passed on to the
        constructor.
        """
        chain = cls(handlers, reverse=True, seed=value, **options)
        return chain(Chunk(asbuffer(chain.seed), meta=meta))

    def __call__(self, data: buf | None = None) -> bytes:
        arg = self.seed
        for name, arguments in self.modifiers:
            if isbuffer(arg):
                arg = Chunk(arg)
                with suppress(AttributeError):
                    arg.meta.update(data.meta)
            try:
                arg = self.handler(arg, name, *arguments)
            except VariableMissing as v:
                if data is not None:
                    raise
                raise TooLazy from v
            except AttributeError as AE:
                raise ArgumentTypeError(F'failed to apply modifier {name} to incoming data: {AE}') from AE
            if callable(arg):
                if data is None:
                    raise TooLazy
                arg = arg(data)
        return arg

    def __eq__(self, other):
        if isinstance(other, DelayedArgument):
            return other.expression == self.expression
        try:
            # Try to realize on a completely empty chunk of data. If the result equals the
            # other object, we are likely identical and we were too cautious when delaying.
            value = self(B'')
        except Exception:
            return False
        else:
            return value == other

    def default_handler(self, expression: str) -> bytes:
        try:
            return open(expression, 'rb').read()
        except Exception:
            pass
        try:
            return utf8(expression)
        except Exception:
            return expression

    @DelayedArgumentDispatch
    def handler(self, expression) -> bytes:
        return self.default_handler(expression)

    @handler.register('s', 'S', final=True)
    def s(self, string: str) -> bytes:
        """
        The final modifier `s:string` returns the UTF-8 encoded representation of `string`.
        """
        return string.encode('UTF8')

    @handler.register('u', 'U', final=True)
    def u(self, string: str) -> bytes:
        """
        The final modifier `u:string` returns the UTF16 (little endian without BOM) encoded
        representation of `string`.
        """
        return string.encode('UTF-16LE')

    @handler.register('a', 'A', final=True)
    def a(self, string: str) -> bytes:
        """
        The final modifier `a:string` returns the latin-1 encoded representation of `string`.
        """
        return string.encode('LATIN-1')

    @handler.register(F'{_REVERSE_SIGN}h', F'{_REVERSE_SIGN}H')
    def bang_h(self, string: bytes) -> bytes:
        F"""
        The modifier `{_REVERSE_SIGN}h` (or `{_REVERSE_SIGN}H`) encodes the input as hexadecimal.
        """
        import base64
        return base64.b16encode(string)

    @handler.register('h', 'H', final=True)
    def h(self, string: str) -> bytes:
        """
        The final modifier `h:string` (or `H:string`) returns the hex decoding of `string`.
        """
        import base64
        return base64.b16decode(string, casefold=True)

    @handler.register('n')
    def n(self, string: bytes) -> bytes:
        """
        The final modifier `n:string` returns the un-escaped version of a string containing
        backslash escape sequences.
        """
        from refinery.units.encoding.esc import esc
        return esc().process(string)

    @handler.register(F'{_REVERSE_SIGN}n')
    def bang_n(self, string: bytes) -> bytes:
        F"""
        The modifier `{_REVERSE_SIGN}n:string` returns an escaped and quoted version of the
        input string.
        """
        from refinery.units.encoding.esc import esc
        return esc(quoted=True).reverse(string)

    @handler.register('q', 'Q', final=True)
    def q(self, string: str) -> bytes:
        """
        The final modifier `q:string` (or `Q:string`) returns the url-quote decoding of `string`.
        """
        import urllib.parse
        return urllib.parse.unquote_to_bytes(string)

    @handler.register('read', final=True)
    def read(self, path: str, region: str = '') -> bytes:
        """
        Returns the contents of the file located at the given path. This path may contain
        wildcard characters, but this pattern has to match a single file. It is also possible
        to use the handler as `read[count]` or as `read[offset:count]` to read `count` many
        bytes from the file at the given offset.
        """
        return self._file(path, region)

    @handler.register('readfrom')
    def readfrom(self, path: bytes, region: str = '') -> bytes:
        """
        A non-final variant of the `refinery.lib.argformats.DelayedArgument.read` handler. This
        handler should only be used to read from path names that were the result of a previous
        handler. Using `readfrom:sample.bin` will cause an error: Since `readfrom` is not final,
        the default handler will be applied to `sample.bin`, feeding the binary contents of the
        file into `readfrom`, but the handler is expecting a path name.
        """
        try:
            path = path.decode('utf8')
        except UnicodeDecodeError:
            raise ArgumentTypeError(
                'The input for the readfrom handler was not a path. Consider using the read '
                'handler instead, which is final.')
        else:
            return self._file(path, region)

    def _file(self, pattern: str, region: str) -> bytes | None:
        def read(data: Chunk | None = None):
            if not region:
                k = slice(0, None)
            else:
                k = sliceobj(region, data, intok=True)
            if isinstance(k, SliceAgain):
                raise TooLazy
            if isinstance(k, int):
                offset = 0
                length = k
            else:
                if k.step and k.step != 1:
                    raise ValueError('Step size is not supported for file slices.')
                offset = k.start or 0
                length = k.stop
            if length and length < 0:
                raise ValueError('The count for a read operation must be non-negative.')
            with open(path, 'rb') as stream:
                stream.seek(offset)
                return stream.read(length)
        try:
            path: Path = one(Path.cwd().glob(pattern))
        except (NotImplementedError, LookupError):
            path: Path = Path(pattern)
        try:
            return read()
        except FileNotFoundError:
            raise ArgumentTypeError(F'File not found: {pattern}')
        except Exception:
            return read

    @handler.register('range', final=True)
    def range(self, region: str):
        """
        Implements the final modifier `range:bounds` to generate a sequence of bytes, where
        `bounds` is parsed as a `refinery.lib.argformats.sliceobj` with one exception: If
        `bounds` is just a single integer, it is interpreted as the upper bound for a sequence
        of bytes starting at zero.
        """
        def compute_range(data: Chunk | None = None):
            try:
                s = sliceobj(region, data, intok=True)
            except ParserVariableMissing:
                raise TooLazy
            if isinstance(s, SliceAgain):
                raise TooLazy
            if isinstance(s, int):
                s = slice(None, s, None)
            result = bounds[s]
            if result.infinite:
                return InfiniteIterable(result)
            result.max -= 1
            if 0 <= result.min and result.max <= 0x100:
                result = bytearray(result)
            return result
        try:
            return compute_range()
        except TooLazy:
            return compute_range

    @handler.register('env', final=True)
    def env(self, name: str) -> str:
        """
        The final modifier `env:name` returns the value of the environment variable with the
        given name.
        """
        import os
        return os.environ[name]

    @handler.register('pos')
    def pos(self, regex: buf, occurrence: int = 0) -> int:
        """
        The handler pos[k=0]:[regex] returns the position of the k-th occurrence of the regular
        expression [regex]. The value `k` can be set to `-1` to return the position of the last
        match. If `k` is a negative value, then the handler returns the offset at the end of the
        match rather than the one at the beginning. If no match is found, the handler returns
        the value `-1`.
        """
        if isinstance(occurrence, str):
            occurrence = int(occurrence, 0)

        def _pos(data: bytearray) -> int:
            it: Iterable[re.Match] = re.finditer(bytes(regex), data, flags=re.DOTALL)

            if occurrence < 0:
                from collections import deque
                matches: deque[re.Match] = deque()
                while len(matches) < -occurrence:
                    try:
                        matches.append(next(it))
                    except StopIteration:
                        return -1
                for match in it:
                    matches.append(match)
                    matches.popleft()
                return matches[0].end()
            else:
                for k, match in enumerate(it):
                    if k == occurrence:
                        return match.start()
                else:
                    return -1

        return _pos

    @handler.register('rx')
    def rx(self, string: bytes) -> bytes:
        """
        The handler `rx:str` returns a regular expression which matches the exact string
        sequence given by `str`, with special regular expression control characters escaped.
        """
        return re.escape(string)

    @handler.register('c', 'copy', final=True)
    def copy(self, region: str) -> bytes:
        """
        Implements the final modifier `copy:start[:length[:step]]`. It copies `length` bytes
        from the input using step size `step` at offset `start`. If length is not given, it
        defaults to the input length. If step is not given, it defaults to 1.
        """
        def _copy(data: bytearray):
            bounds = relslice(region, data)
            return data[bounds]
        return _copy

    @handler.register('x', 'cut', final=True)
    def cut(self, region: str) -> bytes:
        """
        The handler `cut:region` work like `refinery.lib.argformats.DelayedBinaryArgument.copy`,
        but the bytes are removed from the input data after copying them.
        """
        def _cut(data: bytearray | Chunk):
            bounds = relslice(region, data)
            result = bytearray(data[bounds])
            del data[bounds]
            return result
        return _cut

    @handler.register('pd')
    def pd(self, input: bytes, region: slice | str = slice(1, None, 1)) -> bytes:
        """
        The handler `pd[region=1:,sep=/]:input` splits the input at the given string `sep`
        and reverses the sequence. Parts are then selected according to the `region` parameter,
        which can be any expression in Python slice syntax. Afterwards, the resulting sequence
        is reversed again and joined at the `sep` parameter. For example, the expression

            pd[2:]:/path/to/some/item/and/more

        will return the string `/path/to/some/item`.
        """
        def _pd(data: Chunk | None = None):
            b = sliceobj(region, data=data, final=True)
            assert isinstance(b, slice)
            pd = re.split(rB'[\\/]', input)
            pd.reverse()
            pd = pd[b]
            pd.reverse()
            return b'/'.join(pd)
        try:
            return _pd()
        except TooLazy:
            return _pd

    @handler.register('pb')
    def pb(self, input: bytes) -> bytes:
        """
        The handler `pb:input` is equivalent to `pd[:1]:input` and corresponds to "basename".
        """
        return self.pd(input, slice(0, 1, 1))

    @handler.register('pn')
    def pn(self, path: str | bytes) -> bytes:
        """
        The handler `pn:/path/to/file.ext` returns `/path/to/file`, i.e. the path without its
        extension. The handler name is short for "path name". If the last part does not have
        any extension, the input path is returned unchanged.
        """
        if not isinstance(path, str):
            path = path.decode('utf8')
        return Path(path).with_suffix('').as_posix().encode()

    @handler.register('px')
    def px(self, path: str | bytes) -> bytes:
        """
        The handler `px:/path/to/file.ext` returns `ext`, i.e. the extension extension. The
        handler name is short for "path eXtension".
        """
        if not isinstance(path, str):
            path = path.decode('utf8')
        return Path(path).suffix[1:].encode()

    def _interpret_variable(self, name: str, obj: Any):
        if isbuffer(obj) or isinstance(obj, int) or obj is None:
            return obj
        if isinstance(obj, str):
            return utf8(obj)
        if isinstance(obj, (tuple, set, frozenset)):
            obj = list(obj)
        if isinstance(obj, list):
            return obj
        raise ArgumentTypeError(F'The meta variable {name} is of type {type(obj).__name__} and no conversion is known.')

    def _var(self, name: str, eat: bool) -> bytes:
        if not is_valid_variable_name(name, allow_wildcards=True):
            name = multibin(name)

        def extract(data: Chunk):
            var = name(data) if callable(name) else name
            if not isinstance(var, str):
                if not isinstance(var, bytes):
                    var = bytes(var)
                var = var.decode()
            meta = metavars(data)
            if var not in meta:
                from fnmatch import fnmatch as matches
                options = [name for name in meta.keys() if matches(name, var)]
                if len(options) == 1:
                    var = options[0]
            try:
                if eat:
                    result = meta.pop(var)
                else:
                    result = meta[var]
            except KeyError as KE:
                raise VariableMissing(var) from KE
            return self._interpret_variable(name, result)

        return extract

    @handler.register('v', 'var', final=True)
    def var(self, name: str) -> bytes:
        """
        The handler `var:name` contains the value of the meta variable `name`. This handler is semi-final;
        if the provided argument is an identifier pattern, it is read directly as a variable name. Otherwise,
        it will be interpreted as a multibin expression to compute the name. An identifier pattern here is
        a unix file name pattern including the wildcards `?`, `*`, and letter options in `[` brackets `]`.
        """
        return self._var(name, eat=False)

    @handler.register('eat', final=True)
    def eat(self, name: str) -> bytes:
        """
        The handler `eat:name` works exactly like `var:name` with the exception that the variable is removed
        from the chunk after evaluation.
        """
        return self._var(name, eat=True)

    @handler.register('e', 'E', 'eval')
    def eval(self, expression) -> Any:
        """
        Final modifier `e:expression` or `eval:expression`; uses a `refinery.lib.argformats.PythonExpression`
        parser to process expressions. The expression can contain any meta variable that is attached to the
        chunk. The `refinery.cm` unit can be used to attach information such as chunk size and the chunk
        index within the current frame (see `refinery.lib.frame`).
        """
        if isbuffer(expression):
            expression = expression.decode('utf8')
        if not isinstance(expression, str):
            return expression
        return LazyPythonExpression(expression)

    @handler.register('btoi')
    def btoi(self, binary: buf, size=None, step=None) -> Iterable[int]:
        """
        The modifier `btoi[size=0,step=0]:data` uses `refinery.lib.chunks.unpack` to convert a
        sequence of bytes into a sequence of integers.

        The optional parameter `size` has to be an integer expression whose absolute value gives
        the size of each encoded number in bytes. Its default value is `0`, which corresponds to
        choosing the size automatically in the following manner: If the length of the buffer is
        uneven, the value 1 is chosen. If the length modulo 4 is nonzero, the value 2 is chosen. If
        the length is divisible by 4, then 4 is chosen. To unpack as big endian as opposed to the
        default little endian, a negative value for `size` has to be specified. The absolute value
        of `size` will be used.

        By default, integers are parsed from the input buffer at offsets that are integer multiples
        of the block size. The optional parameter `step` can be used to override this behavior. For
        example, `btoi[2,1]` can be used to read 16-bit values at each byte offset.
        """
        from refinery.lib import chunks
        size = int(size, 0) if size else 0
        step = int(step, 0) if step else 0
        bigE = size < 0
        size = abs(size)
        if not size:
            n = len(binary)
            if n % 2:
                size = 1
            elif n % 4:
                size = 2
            else:
                size = 4
        return list(chunks.unpack(binary, size, bigE, step))

    @handler.register('itob')
    def itob(self, integers: Iterable[int], size=None) -> buf:
        """
        The modifier `itob[size=0]:integers` is the inverse of `btoi` and works in the same way,
        except that the case `size=0` is handled in the following way: The handler inspects all
        integers in the input and determines the minimum block size required to pack all of them.
        """
        from refinery.lib import chunks
        size = int(size, 0) if size else 0
        bigE = size < 0
        size = abs(size)
        if not size:
            def byte_length(n: int):
                width, overflow = divmod(n.bit_length(), 8)
                width += bool(overflow)
                return width
            if not isinstance(integers, list):
                integers = list(integers)
            size = max((byte_length(n) for n in integers), default=1)
            size = max(size, 1)
        else:
            mask = (1 << (size * 8)) - 1
            integers = (integer & mask for integer in integers)
        return chunks.pack(integers, size, bigE)

    @handler.register('inc')
    def inc(self, it: Iterable[int], precision=None) -> InfiniteIterable:
        """
        The modifier `inc:it` or `inc[N=64]:it` expects a sequence `it` of integers (a binary
        string is interpreted as the sequence of its byte values), iterates it cyclically and
        perpetually adds an increasing counter to the result. If the number `N` is nonzero, then
        the counter is limited to `N` bits.
        """
        precision = precision and int(precision, 0) or _DEFAULT_BITS
        it = infinitize(it)
        if precision:
            def delay(_):
                mask = (1 << precision) - 1
                return InfiniteIterable(
                    a + b & mask
                    for a, b in zip(it, itertools.cycle(range(mask + 1))))
        else:
            def delay(_):
                return InfiniteIterable(
                    a + b for a, b in zip(it, itertools.count()))
        return delay

    @handler.register('dec')
    def dec(self, it: Iterable[int], precision=None) -> InfiniteIterable:
        """
        Identical to `refinery.lib.argformats.DelayedNumSeqArgument.inc`, but decreasing the counter
        rather than increasing it.
        """
        precision = precision and int(precision, 0) or _DEFAULT_BITS
        it = infinitize(it)
        if precision:
            def delay(_):
                mask = (1 << precision) - 1
                return InfiniteIterable(
                    a - b & mask
                    for a, b in zip(it, itertools.cycle(range(mask + 1))))
        else:
            def delay(_):
                return InfiniteIterable(
                    a - b for a, b in zip(it, itertools.count()))
        return delay

    @handler.register('take')
    def take(self, it: Iterable[int], _bounds: str | None = None):
        """
        The handler `take[start:stop:step]` expects an integer sequence as input and applies a slice
        to it. Slices are given in Python syntax, so `take[::2]` will extract every second item from
        the incoming data. The default sequence is `1:`, i.e. skipping the first element.
        """
        def sliced(bounds):
            if isinstance(it, (bytes, bytearray, memoryview, list, tuple)):
                return it[bounds]
            subsequence = itertools.islice(it, bounds.start, bounds.stop, bounds.step)
            if bounds.stop is None:
                if isinstance(it, InfiniteIterable):
                    return InfiniteIterable(subsequence)
                return subsequence
            subsequence = list(subsequence)
            if all(t in range(0x100) for t in subsequence):
                subsequence = bytearray(subsequence)
            return subsequence
        bounds = _bounds and sliceobj(_bounds) or slice(1, None)
        assert not isinstance(bounds, int)
        if isinstance(bounds, slice):
            return sliced(bounds)
        return lambda d: sliced(bounds(d))

    @handler.register('cycle')
    def cycle(self, it: Iterable[int]) -> Iterable[int]:
        """
        The `cycle` handler turns a finite integer sequence into an infinitely repeating integer sequence.
        """
        if isinstance(it, InfiniteIterable):
            return it
        return itertools.cycle(it)

    @handler.register('rng', final=True)
    def rng(
        self,
        size: str,
    ) -> bytes:
        """
        The `rng:count` handler generates `count` secure random bytes using the Python standard
        library module function `secrets.token_bytes`.
        """
        import secrets
        size = PythonExpression.Lazy(size)
        try:
            _size = size()
        except ParserVariableMissing:
            def finalize(data):
                meta = dict(metavars(data))
                return secrets.token_bytes(size(meta))
            return finalize
        else:
            return secrets.token_bytes(_size)

    @handler.register('prng', final=True)
    def prng(
        self,
        size: str,
        seed: str | None = None
    ) -> bytes:
        """
        The `prng[seed]:count` handler generates `count` random bytes using Python's built-in random
        number generator. The `seed` argument can be omitted, in which case the PRNG will be seeded
        with the current timestamp in nanoseconds.
        """
        import random
        import time

        try:
            randbytes = random.randbytes
        except AttributeError:
            def randbytes(n):
                return bytearray(random.randint(0, 0xFF) for _ in range(n))

        seed = time.time_ns if seed is None else PythonExpression.Lazy(seed)
        size = PythonExpression.Lazy(size)
        try:
            _size = size()
            _seed = seed()
        except ParserVariableMissing:
            def finalize(data):
                meta = dict(metavars(data))
                random.seed(seed(meta))
                return randbytes(size(meta))
            return finalize
        else:
            random.seed(_seed)
            return randbytes(_size)

    @handler.register('rand', final=True)
    def rand(
        self,
        type: str,
        seed: str | None = None,
        skip: str | None = None,
    ) -> InfiniteIterable:
        """
        The final handler

            rand[seed=0,skip=1]:type

        expects `type` to be one of the following names of common random number genertors:

        - `ansi`: `S * 0x041C64E6D + 0x003039`, yield `S >> 16`
        - `msvc`: `S * 0x0000343FD + 0x269EC3`, yield `S >> 16`
        - `libc`: `S * 0x041C64E6D + 0x003039`, yield `S`
        - `msvb`: `S * 0x043FD43FD + 0xC39EC3`, yield `S`
        - `java`: `S * 0x5DEECE66D + 0x00000B`, yield `S`

        The optional parameters `seed` and `skip` are Python expressions. It generates the infinite
        integer sequence maintaining an internal state `S` that would be generated by one of these
        random number generators. The internal state is initialized to `seed` and is updated `skip`
        times before output is produced.
        """
        try:
            precision, rand, feed = {
                'ansi': (32, 'S * 0x041C64E6D + 0x003039', 'S >> 16'),
                'msvc': (32, 'S * 0x0000343FD + 0x269EC3', 'S >> 16'),
                'libc': (32, 'S * 0x041C64E6D + 0x003039', 'S'),
                'msvb': (32, 'S * 0x043FD43FD + 0xC39EC3', 'S'),
                'java': (64, 'S * 0x5DEECE66D + 0x00000B', 'S'),
            }[type]
        except KeyError:
            raise ArgumentTypeError(F'The generator type {type} is unknown.')
        _rand = PythonExpression.Lazy(rand)
        _seed = PythonExpression.Lazy(seed or '0')
        _feed = PythonExpression.Lazy(feed)
        _skip = 1 if skip is None else int(skip, 0)
        _mask = (1 << precision) - 1

        def sequence(data: Chunk | None = None):
            meta = {} if data is None else dict(metavars(data))
            S: int = _seed(meta)
            F: int = _feed(meta, S=S)
            K: int = _skip
            while True:
                if not K:
                    yield F
                else:
                    K = K - 1
                S = _rand(meta, S=S) & _mask
                F = _feed(meta, S=S)

        def finalize(data: Chunk | None = None):
            return InfiniteIterable(sequence(data))

        try:
            _rand(S=_seed())
        except ParserVariableMissing:
            return finalize
        else:
            return finalize()

    @handler.register('be')
    def be(self, arg: int | buf, size: str | None = None) -> int:
        """
        The handler `be[size=0]:data` converts a binary input into the integer that it encodes in
        big endian format, and vice versa. The optional parameter `size` can be used to specify
        the number of bytes used for encoding integers. For byte string inputs, this parameter is
        used to truncate the input before conversion.
        """
        if size is not None:
            size = int(size, 0)
        if isinstance(arg, int):
            if size is None:
                size, r = divmod(arg.bit_length(), 8)
                size += int(bool(r))
            return arg.to_bytes(max(size, 1), 'big')
        else:
            return int.from_bytes(arg[:size], 'big')

    @handler.register('le')
    def le(self, arg: int | buf, size: str | None = None) -> int:
        """
        The handler `le[size=0]:data` converts a binary input into the integer that it encodes in
        little endian format, and vice versa. The optional parameter `size` can be used to specify
        the number of bytes used for encoding integers. For byte string inputs, this parameter is
        used to truncate the input before conversion.
        """
        if size is not None:
            size = int(size, 0)
        if isinstance(arg, int):
            if size is None:
                size, r = divmod(arg.bit_length(), 8)
                size += int(bool(r))
            return arg.to_bytes(max(size, 1), 'little')
        else:
            return int.from_bytes(arg[:size], 'little')

    @handler.register('reduce')
    def reduce(self, it: Iterable[int], reduction: str, seed: str | None = None) -> int:
        """
        The handler `reduce[reduction, seed=0]` has two parameters. The string `reduction` is a
        Python expression that involves the two special variables `S` (the state) and `B`
        (the current block value). This expression is evaluated for every `B` in the incoming
        integer sequence and assigned back to `S`. The starting value of `S` is given by `seed`,
        which has a default value of `0` and must also be given as a Python expression.
        """
        _seed = PythonExpression.Lazy(seed or '0')
        _fold = PythonExpression.Lazy(reduction)

        def finalize(data: Chunk | None = None):
            def _reduction(S, B):
                return _fold(args, S=S, B=B)
            args = {} if data is None else dict(metavars(data))
            return reduce(_reduction, it, _seed(args))

        try:
            return finalize()
        except ParserVariableMissing:
            return finalize


class DelayedBinaryArgument(DelayedArgument):
    """
    A parser for binary arguments. It does not implement any handlers beyond the default handlers that
    are implemented in `refinery.lib.argformats.DelayedArgument`.
    """

    def __call__(self, data: buf | None = None) -> bytes:
        value = super().__call__(data=data)
        if not isbuffer(value):
            if isinstance(value, str):
                return value.encode('utf8')
            if not value:
                return B''
            raise ArgumentTypeError(
                F'The expression {self.expression} returned a value of type {type(value).__name__}, '
                R'which could not be converted to a byte string.'
            )
        return value


class DelayedPathArgument(DelayedBinaryArgument):
    """
    A parser for binary arguments like `refinery.lib.argformats.DelayedBinaryArgument` which does not
    read files from disk as the default. This makes it more suitable for parsing path patterns that
    are passed to path extractor units: It avoids the problem that a provided file name is confused
    with the contents of an equally named file on disk.
    """
    def default_handler(self, expression: str) -> bytes:
        return utf8(expression)

    def __call__(self, data: buf | None = None) -> str:
        return super().__call__(data).decode('utf8')


class DelayedNumSeqArgument(DelayedArgument):
    """
    A parser for sequences of numeric arguments. It does not implement any handlers beyond the default
    handlers that are implemented in `refinery.lib.argformats.DelayedArgument`, but the default handler
    attempts to evalue the input as a Python expression.
    """

    def __init__(self, expression: str, reverse=False, seed=None, typecheck=True, additional_types=None):
        super().__init__(expression, reverse, seed)
        self.typecheck = typecheck
        self.additional_types = additional_types or []

    def default_handler(self, expression: str) -> Iterable[int]:
        """
        Attempts to parse the input expression as a sequence of integers. If this fails, the handler defaults
        to the parent `refinery.lib.argformats.DelayedArgument.default_handler`.
        """
        try:
            with open(expression, 'rb') as stream:
                return stream.read()
        except Exception:
            pass
        try:
            return LazyPythonExpression(expression)
        except Exception:
            if isinstance(expression, str):
                return super().default_handler(expression)
            return expression

    def __call__(self, data: buf | Chunk | None = None) -> Iterable[int]:
        value = super().__call__(data)
        if isbuffer(value):
            return value
        if isinstance(value, str):
            return value.encode()
        if isinstance(value, InfiniteIterable):
            return value
        if hasattr(value, '__iter__'):
            try:
                if len(value) == 1:
                    return RepeatedInteger(next(iter(value)))
            except TypeError:
                def rewind():
                    yield top
                    yield from it
                it = iter(value)
                top = next(it)
                if not isinstance(top, int):
                    raise ArgumentTypeError(
                        F'The first item {top!r} of the iterable computed from {self.expression} was not an integer.')
                return rewind()
            else:
                return value
        if isinstance(value, float):
            tmp = int(value)
            if float(tmp) == value:
                value = tmp
        if isinstance(value, int):
            return RepeatedInteger(value)
        if not self.typecheck:
            return value
        if self.additional_types:
            typecheck = self.additional_types
            try:
                typecheck = tuple(typecheck)
            except Exception:
                pass
            try:
                if isinstance(value, typecheck):
                    return value
            except Exception:
                pass
        raise ArgumentTypeError(
            F'The value computed from {self.expression} is of type {type(value).__name__} but the unit requested an '
            R'integer or a sequence of integers.'
        )


class DelayedRegexpArgument(DelayedArgument):
    """
    A parser for regular expressions arguments. It implements two additional handlers beyond the ones
    inherited from `refinery.lib.argformats.DelayedArgument`.
    """

    def __call__(self, data: buf | None = None) -> bytes | str:
        value = super().__call__(data=data)
        if not isbuffer(value) and not isinstance(value, str):
            raise ArgumentTypeError(
                F'The expression {self.expression} returned a value of type {type(value).__name__}, '
                R'which could not be converted to a byte string.'
            )
        return value

    @DelayedArgumentDispatch.Inherit(DelayedArgument)
    def handler(self, expression: str) -> bytes:
        """
        The default handler encodes the input expression as latin-1 to return a binary string regular
        expression. Two additional syntax features have been added:

        - The use of named patterns from `refinery.lib.patterns.formats` and `refinery.lib.patterns.indicators`
          is possible by means of the extension format `(??name)`. For example, the pattern `((??url)\\x00){4}`
          will match a sequence of four URL strings which are all terminated with a null character.
        - The syntax `(?/var=PATTERN)` is equivalent to `(?P<var>PATTERN)`.
        """
        if '(?' in expression:
            from refinery.lib.patterns import formats, indicators
            tick = 0

            def replace_known_pattern(match: re.Match[str]):
                nonlocal tick
                name = match[1]
                if (pattern := formats.get(name)) is None:
                    if (pattern := indicators.get(name)) is None:
                        return match[0]
                tick += 1
                pattern = re.sub(
                    R'(?<=\(\?P[<=])__(\w+)__', F'__\\1_{tick}__', str(pattern))
                return F'(?:{pattern})'

            def replace_variable_assignment(match):
                return F'(?P<{match[1]}>'

            expression = re.sub(R'\(\?/(\w+)=',
                replace_variable_assignment, expression)
            expression = re.sub(
                R'\(\?\?([-\w]+)\)',
                replace_known_pattern,
                expression
            )

        return expression.encode('latin-1')

    @handler.register('f', final=True)
    def format(self, name: str) -> bytes:
        """
        The handler `f:[name]` returns a regular expression for to one of the format types
        supported by `refinery.carve` unit.
        """
        from refinery.lib.patterns import formats
        try:
            return formats[name].value.bin_pattern
        except LookupError:
            raise ArgumentTypeError(
                F'Based on the prefix "f:", the parser looked for a carve format named "{name}".'
                ' No such format is known; prefix the entire expression with "s:" if this was '
                'unintended, otherwise correct the format name spelling.')

    @handler.register('yara', 'y', 'Y')
    def yara(self, pattern: bytes) -> bytes:
        """
        The handler `yara:pattern` or `Y:pattern` converts YARA syntax wildcard hexadecimal
        expressions into standard regular expressions. For example, the string `D?` is
        translated to `[\\xD0-\\xDF]`, the expression `[2-6]` becomes `.{2,6}`, and `?D`
        becomes the following substring:
        ```
        [\\x0D\\x1D\\x2D\\x3D\\x4D\\x5D\\x6D\\x7D\\x8D\\x9D\\xAD\\xBD\\xCD\\xDD\\xED\\xFD]
        ```
        Only two-letter hexadecimal sequences with optional `?` wildcards and wildcard
        ranges such as `[2-6]` are substituted, all other characters in the pattern are
        left unchanged.
        """
        def y2r(match: re.Match[bytes]):
            mask = match[2]
            _not = bool(match[1])
            if mask == B'??':
                if _not:
                    raise ArgumentTypeError('Found ~?? in YARA pattern; cannot negate arbitrary wildcard.')
                return B'.'
            if B'?' not in mask:
                pattern = BR'\x%s' % mask
                if not _not:
                    return pattern
            elif mask.endswith(B'?'):
                pattern = BR'\x%c0-\x%cF' % (mask[0], mask[0])
            else:
                pattern = BR'%s' % BR''.join(BR'\x%x%c' % (k, mask[1]) for k in range(0x10))
            return B'[%s%s]' % (_not * B'^', pattern)

        def yara_range(rng: bytes, last: bool):
            bounds = [t.strip() for t in rng[1:-1].split(B'-')]
            if len(bounds) > 2:
                raise ArgumentTypeError(F'Invalid YARA range: {rng}')
            if not any(bounds):
                return B'.*' if last else B'.*?'
            if not bounds[0]:
                bounds[0] = B'0'
            return B'.{%s}' % B','.join(bounds)

        pattern = re.split(BR'(\[\s*\d*(?:\s*-\s*\d*)?\s*\])', pattern)
        length = (len(pattern) // 2) - int(not pattern[~0])
        pattern[0::2] = [re.sub(BR'(~?)([A-Fa-f0-9?]{2})', y2r, c) for c in pattern[::2]]
        pattern[1::2] = [yara_range(b, k == length) for k, b in enumerate(pattern[1::2])]
        pattern = B''.join(pattern)
        return pattern


class DelayedNumberArgument(DelayedArgument):
    """
    A parser for numeric arguments. Implements no handlers beyond the ones inherited from its parent
    `refinery.lib.argformats.DelayedArgument`. The final handler output is expected to be an integer.
    The class can be initialized with numerical bounds and checks the validity of the input after
    having evaluated all handlers.
    """
    def __init__(self, expression: str, min: int | None, max: int | None):
        self.min = min
        self.max = max
        super().__init__(expression)

    def __call__(self, data: buf | Chunk | None = None) -> int:
        value = super().__call__(data)
        if not isinstance(value, int):
            tv = type(value).__name__
            raise ArgumentTypeError(F'The value computed from {self.expression} is of type {tv}, it should be an integer.')
        if self.min is not None and value < self.min or self.max is not None and value > self.max:
            a = '-∞' if self.min is None else self.min
            b = '∞' if self.max is None else self.max
            raise ArgumentTypeError(F'value {value} is out of bounds [{a},{b}]')
        return value

    def default_handler(self, expression: str) -> int:
        """
        The default handler: Attempts to parse the input expression as an integer.
        """
        return LazyPythonExpression(expression)


class ___number:
    __name__ = 'number'

    def __init__(self, min: int | None = None, max: int | None = None):
        self.min = min
        self.max = max

    def __getitem__(self, k: slice):
        return self.__class__(k.start, k.stop)

    def __call__(self, value):
        if isinstance(value, int):
            return value
        try:
            delay = DelayedNumberArgument(value, self.min, self.max)
            try:
                return delay()
            except TooLazy:
                return delay
        except ParserError:
            import re
            match = re.fullmatch('(?:0x)?([A-F0-9]+)H?', value, flags=re.IGNORECASE)
            if not match:
                raise
            return number(F'0x{match[1]}')


number = ___number()
"""
The singleton instance of a class that uses `refinery.lib.argformats.PythonExpression`
to parse expressions with integer value. This singleton can be slice accessed to
create new number parsers, e.g. `number[0:]` will refuse to parse negative integer
expressions.
"""


def numseq(expression: int | str, reverse=False, seed=None, typecheck=True) -> Iterable[int] | DelayedNumSeqArgument:
    """
    This is the argument parser type that uses `refinery.lib.argformats.DelayedNumSeqArgument`.
    """
    if isinstance(expression, int):
        return RepeatedInteger(expression)
    arg = DelayedNumSeqArgument(expression, reverse=reverse, seed=seed, typecheck=typecheck)
    with suppress(TooLazy):
        return arg()
    return arg


def pathvar(expression: str) -> str | DelayedArgument:
    """
    This is the argument parser type that uses `refinery.lib.argformats.DelayedPathArgument`.
    """
    arg = DelayedPathArgument(expression)
    with suppress(TooLazy):
        return arg()
    return arg


def multibin(expression: str | bytes | bytearray, reverse=False, seed=None) -> bytes | DelayedArgument:
    """
    This is the argument parser type that uses `refinery.lib.argformats.DelayedBinaryArgument`.
    """
    if not isinstance(expression, str):
        return bytes(expression)
    arg = DelayedBinaryArgument(expression, reverse, seed)
    with suppress(TooLazy):
        return arg()
    return arg


def regexp(expression: str) -> bytes | str | DelayedRegexpArgument:
    """
    This is the argument parser type that uses `refinery.lib.argformats.DelayedRegexpArgument`.
    """
    arg = DelayedRegexpArgument(expression)
    with suppress(TooLazy):
        return arg()
    return arg


class Option(ABC):
    name: str
    mode: Any

    @abstractmethod
    def __init__(self, name: str):
        raise NotImplementedError

    def __eq__(self, other):
        return str(other) == self.name

    def __hash__(self):
        return hash(self.name)

    def __str__(self):
        return self.name

    def __repr__(self):
        return self.name

    @property
    def value(self):
        return self.mode


class _FactoryOption(Option):
    """
    The base of the option types that `refinery.lib.argformats.OptionFactory` makes: each type
    accepts the names in its class attribute `options` and takes the value of the given name.
    """
    options: ClassVar[Mapping[str, Any]]
    ignorecase: ClassVar[bool]

    def __init__(self, name: str):
        options = self.options
        if self.ignorecase and name not in options:
            needle = name.upper()
            for key in options:
                if needle == key.upper():
                    name = key
                    break
        if name not in options:
            raise ValueError('The option {} is not one of these: {}'.format(name, list(options)))
        self.mode = options[name]
        self.name = name


def OptionFactory(options: Mapping[str, Any], ignorecase: bool = False):
    """
    The factory produces an argument parser type that accepts the keys of `options`
    as possible values and causes the parsed argument to contain the corresponding
    value from the `options` dictionary.
    """
    return _option_type(tuple(options.items()), ignorecase)


@cache
def _option_type(options: tuple[tuple[str, Any], ...], ignorecase: bool) -> type[_FactoryOption]:
    """
    The option type of `refinery.lib.argformats.OptionFactory` for the given names and values; one
    type for each set of options.
    """
    description = ','.join(sorted(name for name, _ in options))
    namespace = dict(options=dict(options), ignorecase=ignorecase, __module__=__name__)
    option_type = type('TheOption', (_FactoryOption,), namespace)
    option_type.__qualname__ = F'OptionFactory.Option[{description}]'
    return option_type


def extract_options(symbols, prefix: str, *exceptions: str):
    """
    A helper function to extract all numeric constants from modules that have a certain
    prefix. `refinery.units.crypto.cipher.StandardCipherUnit` uses this to extract the
    block cipher modes of operation from block cipher modules of the `pycryptodome` library.
    """
    candidates = {
        k[len(prefix):]: getattr(symbols, k, None)
        for k in dir(symbols) if k.startswith(prefix) and all(
            e not in k for e in exceptions
        )
    }
    return {k: v for k, v in candidates.items() if isinstance(v, int)}


def pending(argument: Any | Iterable[Any]) -> bool:
    """
    This function returns a boolean value which indicates whether the given
    argument is a `refinery.lib.argformats.LazyEvaluation`.
    """
    if isinstance(argument, (list, tuple)):
        return any(pending(x) for x in argument)
    return isinstance(argument, LazyEvaluation)


def manifest(argument: Any | list[Any], data: bytearray) -> Any | list[Any]:
    """
    Returns the manifestation of a `refinery.lib.argformats.LazyEvaluation`
    on the given data. This function can change the data.
    """
    if isinstance(argument, (list, tuple)):
        return [manifest(x, data) for x in argument]
    return argument(data) if isinstance(argument, LazyEvaluation) else argument
