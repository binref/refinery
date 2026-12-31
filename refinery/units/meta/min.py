from __future__ import annotations

from typing import Iterable

from refinery.lib.argformats import ParserVariableMissing, PythonExpression
from refinery.lib.meta import metavars
from refinery.lib.types import Param
from refinery.units import Arg, Chunk, Unit


class min(Unit):
    """
    Picks the minimum of all chunks in the current `refinery.lib.frame` with respect to its content
    or a meta variable.
    """

    def __init__(
        self,
        key: Param[str | None, Arg.String('key',
            help='A meta variable expression to sort by instead of sorting the content.')] = None,
    ):
        super().__init__(key=key)

    def filter(self, chunks: Iterable[Chunk]):
        def get_value(chunk: Chunk):
            if expression is None:
                return chunk
            try:
                return expression(metavars(chunk))
            except ParserVariableMissing:
                return None

        key = self.args.key
        expression = None if key is None else PythonExpression(key, all_variables_allowed=True)
        it = iter(chunks)

        for min_chunk in it:
            if not min_chunk.visible:
                yield min_chunk
            else:
                min_index = 0
                min_value = get_value(min_chunk)
                break
        else:
            return

        for index, chunk in enumerate(chunks, 1):
            if not chunk.visible:
                yield chunk
                continue
            value = get_value(chunk)
            try:
                is_min = value < min_value
            except TypeError:
                if min_value is None:
                    self.log_info(
                        F'Discarding chunk {min_index} in favor of {index} because {key} was not '
                        F'set on the former; new minimum is {value!r}.')
                    is_min = True
                else:
                    self.log_info(
                        F'Discarding chunk {index} because {key} had value {value!r}; it could not '
                        F'be compared to the current minimum {min_value!r} on chunk {min_index}.')
                    is_min = False
            if is_min:
                min_value = value
                min_chunk = chunk
                min_index = index

        yield min_chunk
