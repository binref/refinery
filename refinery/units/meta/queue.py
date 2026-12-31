"""
A simple tool to queue binary data as one or more chunks in the current frame.
"""
from __future__ import annotations

from refinery.lib.types import Generator, Iterable, Param, buf
from refinery.units import Arg, Chunk, Unit


class QueueUnit(Unit, abstract=True):
    def __init__(self, *data: Param[buf, Arg(help=(
        'The arguments are inserted into the current frame in the given order. These arguments '
        'are multibin expressions; If the expression depends on the input data, it will always '
        'refer to the first chunk in the current frame. If no argument is given, a single empty'
        ' chunk is inserted.'
    ))]):
        super().__init__(data=data)

    def act(self, data: Chunk):
        yield data

    def _queue(self, chunks: Iterable[Chunk], front: bool) -> Generator[Chunk]:
        it = iter(chunks)
        lead: list[Chunk] = []

        for chunk in it:
            lead.append(chunk)
            if chunk.visible:
                break

        if not lead:
            raise RuntimeError('unexpected empty frame: cannot determine depth')

        head = lead[0]

        def queue():
            data = self.args.data or [B'']
            for bin in data:
                chunk = head.copy(meta=True, data=False)
                chunk.visible = True
                chunk[:] = bin
                yield chunk

        def frame():
            yield from lead
            yield from it

        a, b = frame(), queue()
        if front:
            a, b = b, a
        yield from a
        yield from b


class qf(QueueUnit):
    """
    Insert new chunks at the beginning of the current frame.
    """
    def filter(self, chunks: Iterable[Chunk]):
        yield from self._queue(chunks, True)


class qb(QueueUnit):
    """
    Insert new chunks at the end of the current frame.
    """
    def filter(self, chunks: Iterable[Chunk]):
        yield from self._queue(chunks, False)
