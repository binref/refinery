"""
Low-level 7z format header parsing using StructReader.
"""
from __future__ import annotations

import dataclasses
import enum
import itertools
import re
import zlib

from collections.abc import Sequence
from datetime import datetime
from typing import TYPE_CHECKING, Callable, Iterable, Iterator, TypeVar, overload

from refinery.lib.dt import filetime
from refinery.lib.structures import EOF, StructReader

if TYPE_CHECKING:
    from refinery.lib.types import buf

_T = TypeVar('_T')

SIGNATURE = B'7z\xBC\xAF\x27\x1C'
SIGNATURE_HEADER_SIZE = 32

MAX_COUNT = 0x7FFFFFFF
"""
The largest count or index that a header may hold; larger values are not supported.
"""


class SzException(Exception):
    pass


class SzCannotUnpack(SzException):
    pass


class SzPasswordRequired(SzCannotUnpack):
    pass


class SzInvalidPassword(SzCannotUnpack):
    pass


class SzCorruptArchive(SzCannotUnpack):
    pass


class SzChecksumMismatch(SzCorruptArchive):
    """
    Raised when the data of a file does not match its CRC. The data is available as the attribute
    `data` of the exception.
    """
    def __init__(self, message: str, data: buf):
        super().__init__(message)
        self.data = data


class SzUnsupportedMethod(SzException):
    pass


class PropertyID(int, enum.Enum):
    END = 0x00
    HEADER = 0x01
    ARCHIVE_PROPS = 0x02
    ADDITIONAL_STREAM = 0x03
    MAIN_STREAM = 0x04
    FILES_INFO = 0x05
    PACK_INFO = 0x06
    UNPACK_INFO = 0x07
    SUBSTREAMS_INFO = 0x08
    SIZE = 0x09
    CRC = 0x0A
    FOLDER = 0x0B
    CODER_UNPACK_SIZE = 0x0C
    NUM_UNPACK_STREAM = 0x0D
    EMPTY_STREAM = 0x0E
    EMPTY_FILE = 0x0F
    ANTI = 0x10
    NAME = 0x11
    CTIME = 0x12
    ATIME = 0x13
    MTIME = 0x14
    WIN_ATTRIBUTES = 0x15
    COMMENT = 0x16
    ENCODED_HEADER = 0x17
    START_POS = 0x18
    DUMMY = 0x19


@dataclasses.dataclass
class SignatureHeader:
    major_version: int
    minor_version: int
    start_header_crc: int
    next_header_offset: int
    next_header_size: int
    next_header_crc: int

    @property
    def archive_size(self) -> int:
        return SIGNATURE_HEADER_SIZE + self.next_header_offset + self.next_header_size


@dataclasses.dataclass
class Coder:
    codec_id: bytes
    num_in_streams: int
    num_out_streams: int
    properties: bytes


@dataclasses.dataclass
class BindPair:
    in_index: int
    out_index: int


@dataclasses.dataclass
class Folder:
    coders: list[Coder]
    bind_pairs: list[BindPair]
    packed_indices: list[int]
    unpack_sizes: list[int]
    crc: int | None = None

    @property
    def total_in_streams(self) -> int:
        return sum(c.num_in_streams for c in self.coders)

    @property
    def total_out_streams(self) -> int:
        return sum(c.num_out_streams for c in self.coders)

    @property
    def main_unpack_size(self) -> int:
        return self.unpack_sizes[self.main_out_stream]

    @property
    def main_out_stream(self) -> int:
        bound_out = {bp.out_index for bp in self.bind_pairs}
        for i in range(self.total_out_streams):
            if i not in bound_out:
                return i
        return 0

    def coder_of_out_stream(self, out_index: int) -> int:
        end = 0
        for coder_index, coder in enumerate(self.coders):
            end += coder.num_out_streams
            if out_index < end:
                return coder_index
        raise SzCorruptArchive(F'Output stream {out_index} does not exist.')

    def in_streams_of(self, coder_index: int) -> range:
        start = sum(coder.num_in_streams for coder in self.coders[:coder_index])
        return range(start, start + self.coders[coder_index].num_in_streams)

    def bound_out_stream(self, in_index: int) -> int | None:
        """
        The output stream that the given input stream is bound to, or `None` if the input stream
        is fed by a packed stream.
        """
        for bp in self.bind_pairs:
            if bp.in_index == in_index:
                return bp.out_index
        return None

    def packed_stream(self, in_index: int) -> int:
        """
        The position, among the packed streams of this folder, of the packed stream that feeds the
        given input stream. The k-th packed stream of the folder feeds input stream number
        `packed_indices[k]`.
        """
        try:
            return self.packed_indices.index(in_index)
        except ValueError:
            raise SzCorruptArchive(F'Input stream {in_index} is neither bound nor packed.') from None


@dataclasses.dataclass
class PackInfo:
    pack_pos: int
    num_pack_streams: int
    sizes: list[int]
    crcs: list[int | None]


@dataclasses.dataclass
class SubstreamsInfo:
    num_unpack_streams: list[int]
    """
    The number of substreams of each folder.
    """
    sizes: list[list[int]] | None
    """
    For each folder, the sizes of all of its substreams except the last, or `None` when the header
    stores no substream sizes.
    """
    digests: list[int | None]
    """
    The stored checksums, in order, of all substreams that do not take the checksum of their folder.
    """


@dataclasses.dataclass
class UnpackStream:
    """
    A stream of data that a folder holds for one file. Its offset in the output of the folder and
    its size are `None` when the header stores no sizes for the substreams of the folder. Only its
    size is `None` when the stored sizes of the other substreams exceed the size of the folder.
    """
    folder_index: int
    index: int
    offset: int | None
    size: int | None
    crc: int | None


@dataclasses.dataclass
class FileEntry:
    name: str = ''
    size: int | None = 0
    crc: int | None = None
    has_stream: bool = True
    is_dir: bool = False
    is_anti: bool = False
    ctime: datetime | None = None
    atime: datetime | None = None
    mtime: datetime | None = None
    attributes: int = 0


@dataclasses.dataclass
class ArchiveHeader:
    pack_info: PackInfo | None = None
    folders: list[Folder] = dataclasses.field(default_factory=list)
    substreams: SubstreamsInfo | None = None
    files: list[FileEntry] = dataclasses.field(default_factory=list)

    @property
    def unpack_stream_count(self) -> int:
        """
        The number of streams of data that the header backs with stored data: every substream of a
        folder whose substream sizes it stores, and at most one substream of any other folder.
        """
        if (substreams := self.substreams) is None:
            return len(self.folders)
        if substreams.sizes is None:
            return sum(min(count, 1) for count in substreams.num_unpack_streams)
        return sum(substreams.num_unpack_streams)

    def unpack_streams(self) -> Iterator[UnpackStream]:
        """
        The streams of data of all folders, in the order in which the files take them. The streams
        are produced on demand, so that a consumer pays only for the streams it takes.
        """
        digest_index = 0
        for folder_index in range(len(self.folders)):
            yield from self._folder_streams(folder_index, digest_index)
            digest_index += self._folder_digest_count(folder_index)

    def folder_streams(self, folder_index: int) -> Iterator[UnpackStream]:
        """
        The streams of data of one folder, produced on demand.
        """
        digest_index = sum(self._folder_digest_count(index) for index in range(folder_index))
        return self._folder_streams(folder_index, digest_index)

    def _folder_substream_count(self, folder_index: int) -> int:
        if (substreams := self.substreams) is None:
            return 1
        return _item(substreams.num_unpack_streams, folder_index, 1)

    def _folder_digests(self, folder_index: int) -> list[int | None] | None:
        """
        The stored checksums from which the substreams of the folder take theirs, or `None` when its
        only substream takes the checksum of the folder.
        """
        if (substreams := self.substreams) is None:
            return None
        if self._folder_substream_count(folder_index) == 1 and self.folders[folder_index].crc is not None:
            return None
        return substreams.digests

    def _folder_digest_count(self, folder_index: int) -> int:
        if self._folder_digests(folder_index) is None:
            return 0
        return self._folder_substream_count(folder_index)

    def _folder_sizes(self, folder_index: int) -> list[int | None] | None:
        """
        The sizes of all substreams of the folder, or `None` when the folder has several substreams
        and the header stores no sizes for them. The size of the last substream is `None` when the
        stored sizes of the others exceed the size of the folder.
        """
        folder = self.folders[folder_index]
        count = self._folder_substream_count(folder_index)
        if (substreams := self.substreams) is None or substreams.sizes is None:
            if count > 1:
                return None
            stored: list[int] = []
        else:
            stored = _item(substreams.sizes, folder_index, [])
        if count == 0:
            return []
        rest = folder.main_unpack_size - sum(stored)
        return [*stored, rest if rest >= 0 else None]

    def _folder_streams(self, folder_index: int, digest_index: int) -> Iterator[UnpackStream]:
        count = self._folder_substream_count(folder_index)
        digests = self._folder_digests(folder_index)

        def crc(index: int) -> int | None:
            if digests is None:
                return self.folders[folder_index].crc
            return _item(digests, digest_index + index, None)

        if (sizes := self._folder_sizes(folder_index)) is None:
            for index in range(count):
                yield UnpackStream(folder_index, index, None, None, crc(index))
            return
        offset = 0
        for index, size in enumerate(sizes):
            yield UnpackStream(folder_index, index, offset, size, crc(index))
            if size is not None:
                offset += size

    def packed_streams(self, archive: memoryview) -> list[list[memoryview]]:
        """
        For each folder, the views into the archive of the packed streams that feed it. The folders
        take the packed streams of the archive in order. A packed stream whose size the header does
        not store is empty.
        """
        if (pack_info := self.pack_info) is None:
            raise SzCorruptArchive('No pack info in header.')
        sizes = pack_info.sizes
        offsets = list(itertools.accumulate(sizes, initial=SIGNATURE_HEADER_SIZE + pack_info.pack_pos))
        table: list[list[memoryview]] = []
        start = 0
        for folder in self.folders:
            streams: list[memoryview] = []
            for index in range(start, start + len(folder.packed_indices)):
                if index < len(sizes):
                    streams.append(archive[offsets[index]:offsets[index] + sizes[index]])
                else:
                    streams.append(memoryview(b''))
            table.append(streams)
            start = min(start + len(folder.packed_indices), len(sizes))
        return table


def read_7z_uint64(reader: StructReader) -> int:
    first = reader.u8()
    mask = 0x80
    value = 0
    for i in range(8):
        if first & mask == 0:
            value |= ((first & (mask - 1)) << (8 * i))
            return value
        value |= reader.u8() << (8 * i)
        mask >>= 1
    return value


def read_7z_count(reader: StructReader) -> int:
    """
    Read a count or an index; values above `MAX_COUNT` are not supported.
    """
    if (count := read_7z_uint64(reader)) > MAX_COUNT:
        raise SzUnsupportedMethod(F'The count {count} exceeds the largest supported count {MAX_COUNT}.')
    return count


def read_bit_vector(reader: StructReader, count: int) -> Iterator[bool]:
    """
    Read a vector of `count` bits. The bits are produced as they are read.
    """
    byte = 0
    mask = 0
    for _ in range(count):
        if mask == 0:
            byte = reader.u8()
            mask = 0x80
        yield bool(byte & mask)
        mask >>= 1


class _BitVector(Sequence[bool]):
    """
    A vector of bits that the header stores, read on demand from the bytes that hold it. It holds
    at most `count` bits, and fewer when its data ends; without a count, it holds all of them.
    """
    _BYTE_WITH_A_CLEAR_BIT = re.compile(B'[^\xFF]')

    def __init__(self, data: buf = B'', count: int | None = None):
        view = memoryview(data)
        if count is None:
            count = 8 * len(view)
        view = view[:(count + 7) // 8]
        self._view = view
        self._count = min(count, 8 * len(view))

    def __len__(self) -> int:
        return self._count

    @overload
    def __getitem__(self, index: int) -> bool:
        ...

    @overload
    def __getitem__(self, index: slice) -> Sequence[bool]:
        ...

    def __getitem__(self, index: int | slice) -> bool | Sequence[bool]:
        if isinstance(index, slice):
            return [self[k] for k in range(*index.indices(self._count))]
        if not 0 <= index < self._count:
            raise IndexError(index)
        return bool(self._view[index >> 3] & (0x80 >> (index & 7)))

    def clear_bits(self, start: int = 0) -> Iterator[int]:
        """
        The indices of the clear bits from the given index on, in order. Bytes without a clear bit
        are skipped without being read one by one.
        """
        view = self._view
        for match in self._BYTE_WITH_A_CLEAR_BIT.finditer(view, start >> 3):
            offset = 8 * match.start()
            byte = view[match.start()]
            for index in range(max(offset, start), min(offset + 8, self._count)):
                if not byte & (0x80 >> (index - offset)):
                    yield index


def read_defined_vector(reader: StructReader, count: int) -> Iterable[bool]:
    """
    Read which of `count` entries are defined. When all of them are, the header stores no bits for
    them, and the result is produced lazily, so that nothing is allocated before the value of each
    entry is read.
    """
    if reader.u8():
        return itertools.repeat(True, count)
    return list(read_bit_vector(reader, count))


def read_crcs(reader: StructReader, count: int) -> list[int | None]:
    return [reader.u32() if defined else None for defined in read_defined_vector(reader, count)]


def _read_available(items: Iterable[_T]) -> list[_T]:
    """
    Collect the given items until the data they are read from ends.
    """
    collected: list[_T] = []
    try:
        for item in items:
            collected.append(item)
    except EOF:
        pass
    return collected


def parse_signature_header(data: bytes | bytearray | memoryview) -> SignatureHeader:
    view = memoryview(data)
    if view[:6] != SIGNATURE:
        raise SzCorruptArchive('Invalid 7z signature.')
    reader = StructReader(view)
    reader.seekset(6)
    major = reader.u8()
    minor = reader.u8()
    start_crc = reader.u32()
    computed_crc = zlib.crc32(view[12:32]) & 0xFFFFFFFF
    if computed_crc != start_crc:
        raise SzCorruptArchive(
            F'Start header CRC mismatch: expected {start_crc:#010x},'
            F' computed {computed_crc:#010x}.'
        )
    next_header_offset = reader.u64()
    next_header_size = reader.u64()
    next_header_crc = reader.u32()
    return SignatureHeader(
        major_version=major,
        minor_version=minor,
        start_header_crc=start_crc,
        next_header_offset=next_header_offset,
        next_header_size=next_header_size,
        next_header_crc=next_header_crc,
    )


def _parse_pack_info(reader: StructReader) -> PackInfo:
    pack_pos = read_7z_uint64(reader)
    num_pack_streams = read_7z_count(reader)
    sizes: list[int] = []
    crcs: list[int | None] = []
    while True:
        prop_id = reader.u8()
        if prop_id == PropertyID.END:
            break
        if prop_id == PropertyID.SIZE:
            for _ in range(num_pack_streams):
                sizes.append(read_7z_uint64(reader))
        elif prop_id == PropertyID.CRC:
            crcs = read_crcs(reader, num_pack_streams)
        else:
            skip = read_7z_uint64(reader)
            reader.seekrel(skip)
    return PackInfo(
        pack_pos=pack_pos,
        num_pack_streams=num_pack_streams,
        sizes=sizes,
        crcs=crcs,
    )


def _parse_folder(reader: StructReader) -> Folder:
    num_coders = read_7z_count(reader)
    coders: list[Coder] = []
    total_in = 0
    total_out = 0
    for _ in range(num_coders):
        flags = reader.u8()
        codec_size = flags & 0x0F
        is_complex = bool(flags & 0x10)
        has_attrs = bool(flags & 0x20)
        codec_id = bytes(reader.read_exactly(codec_size))
        if is_complex:
            num_in = read_7z_count(reader)
            num_out = read_7z_count(reader)
        else:
            num_in = 1
            num_out = 1
        props = b''
        if has_attrs:
            props_size = read_7z_count(reader)
            props = reader.read_bytes(props_size)
        coders.append(Coder(
            codec_id=codec_id,
            num_in_streams=num_in,
            num_out_streams=num_out,
            properties=props,
        ))
        total_in += num_in
        total_out += num_out
    if total_out == 0:
        raise SzCorruptArchive('A folder has no output stream.')
    bind_pairs: list[BindPair] = []
    for _ in range(total_out - 1):
        bind_pairs.append(BindPair(
            in_index=read_7z_count(reader),
            out_index=read_7z_count(reader),
        ))
    num_packed = total_in - (total_out - 1)
    packed_indices: list[int] = []
    if num_packed == 1:
        bound_in = {bp.in_index for bp in bind_pairs}
        for i in range(total_in):
            if i not in bound_in:
                packed_indices.append(i)
                break
    else:
        for _ in range(num_packed):
            packed_indices.append(read_7z_count(reader))
    return Folder(
        coders=coders,
        bind_pairs=bind_pairs,
        packed_indices=packed_indices,
        unpack_sizes=[],
    )


def _parse_unpack_info(reader: StructReader) -> list[Folder]:
    prop_id = reader.u8()
    if prop_id != PropertyID.FOLDER:
        raise SzCorruptArchive(F'Expected FOLDER property, got {prop_id:#x}.')
    num_folders = read_7z_count(reader)
    external = reader.u8()
    if external:
        raise SzUnsupportedMethod('External folder references are not supported.')
    folders: list[Folder] = []
    for _ in range(num_folders):
        folders.append(_parse_folder(reader))
    prop_id = reader.u8()
    if prop_id != PropertyID.CODER_UNPACK_SIZE:
        raise SzCorruptArchive(F'Expected CODER_UNPACK_SIZE, got {prop_id:#x}.')
    for folder in folders:
        folder.unpack_sizes = []
        for _ in range(folder.total_out_streams):
            folder.unpack_sizes.append(read_7z_uint64(reader))
    while True:
        prop_id = reader.u8()
        if prop_id == PropertyID.END:
            break
        if prop_id == PropertyID.CRC:
            crcs = read_crcs(reader, num_folders)
            for i, folder in enumerate(folders):
                folder.crc = crcs[i]
        else:
            skip = read_7z_uint64(reader)
            reader.seekrel(skip)
    return folders


def _parse_substreams_info(
    reader: StructReader,
    folders: list[Folder],
) -> SubstreamsInfo:
    num_unpack_streams = [1] * len(folders)
    sizes: list[list[int]] | None = None
    digests: list[int | None] = []
    while True:
        prop_id = reader.u8()
        if prop_id == PropertyID.END:
            break
        if prop_id == PropertyID.NUM_UNPACK_STREAM:
            num_unpack_streams = [read_7z_count(reader) for _ in folders]
        elif prop_id == PropertyID.SIZE:
            sizes = [[read_7z_uint64(reader) for _ in range(count - 1)] for count in num_unpack_streams]
        elif prop_id == PropertyID.CRC:
            num_digests = sum(
                ns for ns, folder in zip(num_unpack_streams, folders) if ns != 1 or folder.crc is None
            )
            digests = read_crcs(reader, num_digests)
        else:
            skip = read_7z_uint64(reader)
            reader.seekrel(skip)
    if sizes is not None:
        for stored, count in zip(sizes, num_unpack_streams):
            if len(stored) != max(count - 1, 0):
                raise SzCorruptArchive(F'The header holds {len(stored)} sizes for a folder of {count} substreams.')
    return SubstreamsInfo(
        num_unpack_streams=num_unpack_streams,
        sizes=sizes,
        digests=digests,
    )


def _item(vector: Sequence[_T], index: int, default: _T) -> _T:
    return vector[index] if index < len(vector) else default


@dataclasses.dataclass
class _FileProperties:
    """
    The properties that the header stores for its files, in the order of the files. The vectors
    `empty_files` and `anti_items` follow the files without data. Each one holds the entries that
    the header stores, which can be fewer than there are files.
    """
    names: list[str] = dataclasses.field(default_factory=list)
    empty_streams: _BitVector = dataclasses.field(default_factory=_BitVector)
    empty_files: _BitVector | None = None
    anti_items: _BitVector = dataclasses.field(default_factory=_BitVector)
    ctimes: list[datetime | None] = dataclasses.field(default_factory=list)
    atimes: list[datetime | None] = dataclasses.field(default_factory=list)
    mtimes: list[datetime | None] = dataclasses.field(default_factory=list)
    attributes: list[int | None] = dataclasses.field(default_factory=list)

    def vector_over_files_without_data(self, data: buf) -> _BitVector:
        """
        A vector that follows the files without data, as read from the given data. It holds no bits
        when the header has not yet stored which files are without data.
        """
        return _BitVector(data, None if self.empty_streams else 0)

    @property
    def num_described_files(self) -> int:
        """
        The number of files for which the header stores a name, a time, or attributes.
        """
        return max(
            len(self.names),
            len(self.ctimes),
            len(self.atimes),
            len(self.mtimes),
            len(self.attributes),
        )

    def entries(self, num_files: int, num_streams: int) -> list[FileEntry]:
        """
        One entry for every file that the header names, dates, or gives attributes, followed by one
        for every later file that takes a stream of data, as long as one of the `num_streams` streams
        of the folders is left that no earlier file takes. The later files without data have nothing
        to show and are left out.
        """
        entries: list[FileEntry] = []
        empty_index = 0
        described = min(num_files, self.num_described_files)
        for index in range(described):
            entry = FileEntry(
                name=_item(self.names, index, ''),
                ctime=_item(self.ctimes, index, None),
                atime=_item(self.atimes, index, None),
                mtime=_item(self.mtimes, index, None),
                attributes=_item(self.attributes, index, None) or 0,
            )
            if _item(self.empty_streams, index, False):
                entry.has_stream = False
                if self.empty_files is not None:
                    entry.is_dir = not _item(self.empty_files, empty_index, False)
                entry.is_anti = _item(self.anti_items, empty_index, False)
                empty_index += 1
            if entry.attributes & 0x10:
                entry.is_dir = True
            if not entry.has_stream and entry.name.endswith('/'):
                entry.is_dir = True
            entries.append(entry)
        untaken = num_streams - sum(entry.has_stream for entry in entries)
        vector = self.empty_streams
        later_files_with_a_stream = itertools.chain(
            vector.clear_bits(described),
            range(max(described, len(vector)), num_files),
        )
        entries.extend(FileEntry() for _ in itertools.islice(later_files_with_a_stream, max(untaken, 0)))
        return entries


def _read_name(reader: StructReader) -> str:
    name = bytearray()
    while (character := reader.read_exactly(2)) != B'\0\0':
        name.extend(character)
    return name.decode('utf-16-le', 'replace')


def _read_names(reader: StructReader, count: int) -> Iterator[str]:
    if reader.u8():
        return
    for _ in range(count):
        yield _read_name(reader)


def _read_file_values(reader: StructReader, count: int, read: Callable[[], _T]) -> Iterator[_T | None]:
    defined = read_defined_vector(reader, count)
    if reader.u8():
        return
    for is_defined in defined:
        yield read() if is_defined else None


def _parse_files_info(reader: StructReader, num_files: int, num_streams: int) -> list[FileEntry]:
    """
    Parse the properties of at most `num_files` files, of which all but those marked as empty take
    their data from the `num_streams` streams that the folders hold. Every property is read within
    its declared size and as far as its data lasts. The result has one entry for every file that
    the header names, dates, or gives attributes, and one for every later file that a stream of
    data backs.
    """
    properties = _FileProperties()
    while True:
        try:
            prop_id = reader.u8()
            if prop_id == PropertyID.END:
                break
            size = read_7z_uint64(reader)
        except EOF:
            break
        data = reader.read(size)
        body = StructReader(data)
        if prop_id == PropertyID.NAME:
            properties.names = _read_available(_read_names(body, num_files))
        elif prop_id == PropertyID.EMPTY_STREAM:
            properties.empty_streams = _BitVector(data, num_files)
        elif prop_id == PropertyID.EMPTY_FILE:
            properties.empty_files = properties.vector_over_files_without_data(data)
        elif prop_id == PropertyID.ANTI:
            properties.anti_items = properties.vector_over_files_without_data(data)
        elif prop_id in (PropertyID.CTIME, PropertyID.ATIME, PropertyID.MTIME):
            times = _read_available(_read_file_values(body, num_files, lambda: filetime(body.u64())))
            if prop_id == PropertyID.CTIME:
                properties.ctimes = times
            elif prop_id == PropertyID.ATIME:
                properties.atimes = times
            else:
                properties.mtimes = times
        elif prop_id == PropertyID.WIN_ATTRIBUTES:
            properties.attributes = _read_available(_read_file_values(body, num_files, body.u32))
    return properties.entries(num_files, num_streams)


def parse_header(reader: StructReader) -> ArchiveHeader:
    return _read_header(_parse_header, reader)


def parse_encoded_header(reader: StructReader) -> ArchiveHeader:
    return _read_header(_parse_main_streams_info, reader)


def _read_header(
    parse: Callable[[StructReader], ArchiveHeader],
    reader: StructReader,
) -> ArchiveHeader:
    try:
        return parse(reader)
    except EOF as eof:
        raise SzCorruptArchive(F'The header ends inside a record: {eof}') from eof


def _parse_header(reader: StructReader) -> ArchiveHeader:
    header = ArchiveHeader()
    while True:
        try:
            prop_id = reader.u8()
        except EOF:
            break
        if prop_id == PropertyID.END:
            break
        if prop_id == PropertyID.ARCHIVE_PROPS:
            while True:
                p = reader.u8()
                if p == PropertyID.END:
                    break
                skip = read_7z_uint64(reader)
                reader.seekrel(skip)
        elif prop_id == PropertyID.ADDITIONAL_STREAM:
            skip = read_7z_uint64(reader)
            reader.seekrel(skip)
        elif prop_id == PropertyID.MAIN_STREAM:
            inner = _parse_main_streams_info(reader)
            header.pack_info = inner.pack_info
            header.folders = inner.folders
            header.substreams = inner.substreams
        elif prop_id == PropertyID.FILES_INFO:
            num_files = read_7z_count(reader)
            header.files = _parse_files_info(reader, num_files, header.unpack_stream_count)
        else:
            skip = read_7z_uint64(reader)
            reader.seekrel(skip)
    return header


def _parse_main_streams_info(reader: StructReader) -> ArchiveHeader:
    header = ArchiveHeader()
    while True:
        prop_id = reader.u8()
        if prop_id == PropertyID.END:
            break
        if prop_id == PropertyID.PACK_INFO:
            header.pack_info = _parse_pack_info(reader)
        elif prop_id == PropertyID.UNPACK_INFO:
            header.folders = _parse_unpack_info(reader)
        elif prop_id == PropertyID.SUBSTREAMS_INFO:
            header.substreams = _parse_substreams_info(reader, header.folders)
        else:
            skip = read_7z_uint64(reader)
            reader.seekrel(skip)
    return header
