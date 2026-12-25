"""
Pure-Python 7z archive parser and extractor.
"""
from __future__ import annotations

import weakref
import zlib

from datetime import datetime
from typing import TYPE_CHECKING, Callable, Iterator

from refinery.lib.solid import SolidStream, SolidStreamTruncated
from refinery.lib.structures import StructReader
from refinery.lib.un7z.coders import (
    CODEC_AES256SHA256,
    decompress_folder,
)
from refinery.lib.un7z.headers import (
    SIGNATURE,
    SIGNATURE_HEADER_SIZE,
    ArchiveHeader,
    FileEntry,
    Folder,
    PropertyID,
    SignatureHeader,
    SzCannotUnpack,
    SzChecksumMismatch,
    SzCorruptArchive,
    SzException,
    SzInvalidPassword,
    SzPasswordRequired,
    SzUnsupportedMethod,
    parse_encoded_header,
    parse_header,
    parse_signature_header,
)

if TYPE_CHECKING:
    from refinery.lib.types import buf

__all__ = [
    'SIGNATURE',
    'SIGNATURE_HEADER_SIZE',
    'SzArchive',
    'SzChecksumMismatch',
    'SzCorruptArchive',
    'SzException',
    'SzFile',
    'SzInvalidPassword',
    'SzPasswordRequired',
    'SzUnsupportedMethod',
    'SzCannotUnpack',
]


def _encrypted(folder: Folder) -> bool:
    return any(coder.codec_id == CODEC_AES256SHA256 for coder in folder.coders)


def _decoding_failure(folder: Folder, password: str | bytes | None, message: str) -> SzCannotUnpack:
    """
    The exception for data of the folder that does not decode. As in 7-Zip, the likely cause is a
    wrong password when the folder is encrypted and a password was given, and damage otherwise.
    """
    if password is not None and _encrypted(folder):
        return SzInvalidPassword(message)
    return SzCorruptArchive(message)


class SzFile:
    def __init__(
        self,
        entry: FileEntry,
        archive: SzArchive,
        folder_index: int | None,
        stream_index: int | None,
        offset: int | None = 0,
    ):
        self._entry = entry
        self._archive = archive
        self._folder_index = folder_index
        self._stream_index = stream_index
        self._offset = offset

    @property
    def name(self) -> str:
        return self._entry.name

    @property
    def size(self) -> int | None:
        return self._entry.size

    @property
    def crc(self) -> int | None:
        return self._entry.crc

    @property
    def is_dir(self) -> bool:
        return self._entry.is_dir

    @property
    def mtime(self) -> datetime | None:
        return self._entry.mtime

    @property
    def ctime(self) -> datetime | None:
        return self._entry.ctime

    @property
    def atime(self) -> datetime | None:
        return self._entry.atime

    @property
    def attributes(self) -> int:
        return self._entry.attributes

    @property
    def encrypted(self) -> bool:
        return (fi := self._folder_index) is not None and self._archive._folder_encrypted(fi)

    def extractor(self, password: str | bytes | None = None) -> Callable[[], buf]:
        """
        Return a function that returns the data of this file. The data is decompressed with the
        rest of its folder when the function is first called; the folder keeps the data of other
        files only while a function returned for them is alive.
        """
        if self.is_dir or not self._entry.has_stream:
            return bytes
        if (fi := self._folder_index) is None:
            def missing():
                raise SzCorruptArchive(F'The header holds no data stream for {self.name}.')
            return missing
        if (offset := self._offset) is None:
            def unlocated():
                raise SzCorruptArchive(
                    F'The header stores no sizes for the substreams of folder {fi}, so the data of'
                    F' {self.name} cannot be located.'
                )
            return unlocated
        if (size := self.size) is None:
            def unsized():
                raise SzCorruptArchive(
                    F'The stored sizes of the other substreams of folder {fi} exceed the folder, so'
                    F' no data is left for {self.name}.'
                )
            return unsized
        archive = self._archive
        pw = password or archive._password
        claim = archive._folder_stream(fi, pw).claim(offset, size)
        crc = self.crc

        def extract():
            try:
                data = claim()
            except SolidStreamTruncated as truncated:
                data = truncated.partial
            if crc is not None and (computed := zlib.crc32(data) & 0xFFFFFFFF) != crc:
                raise SzChecksumMismatch(
                    F'CRC mismatch for stream {self._stream_index} in folder {fi}:'
                    F' expected {crc:#010x}, computed {computed:#010x}.',
                    data,
                )
            return data

        return extract

    def decompress(self, password: str | bytes | None = None) -> buf:
        return self.extractor(password)()


class SzArchive:
    def __init__(
        self,
        data: bytes | bytearray | memoryview,
        password: str | bytes | None = None,
    ):
        self._view = memoryview(data)
        self._password = password
        self._folder_streams: weakref.WeakValueDictionary[tuple[int, str | bytes | None], SolidStream]
        self._folder_streams = weakref.WeakValueDictionary()
        self._packed: list[list[memoryview]] | None = None
        self.warnings: list[str] = []
        self._sig_header = parse_signature_header(self._view)
        self._header = self._read_header()
        self._files = self._build_file_list()

    @property
    def signature_header(self) -> SignatureHeader:
        return self._sig_header

    @property
    def files(self) -> list[SzFile]:
        return list(self._files)

    def _read_header(self) -> ArchiveHeader:
        sh = self._sig_header
        header_offset = SIGNATURE_HEADER_SIZE + sh.next_header_offset
        header_end = header_offset + sh.next_header_size
        header_view = self._view[header_offset:header_end]
        crc = zlib.crc32(header_view) & 0xFFFFFFFF
        if crc != sh.next_header_crc:
            raise SzCorruptArchive(
                F'Next header CRC mismatch: expected {sh.next_header_crc:#010x},'
                F' computed {crc:#010x}.'
            )
        if sh.next_header_size == 0:
            if sh.next_header_offset != 0:
                raise SzCorruptArchive(F'An empty next header is stored at offset {sh.next_header_offset:#x}.')
            return ArchiveHeader()
        reader = StructReader(header_view)
        prop_id = reader.u8()
        if prop_id == PropertyID.HEADER:
            return parse_header(reader)
        if prop_id == PropertyID.ENCODED_HEADER:
            return self._decode_encoded_header(reader)
        raise SzCorruptArchive(F'Unexpected top-level property: {prop_id:#x}')

    def _decode_encoded_header(self, reader: StructReader) -> ArchiveHeader:
        enc_header = parse_encoded_header(reader)
        if enc_header.pack_info is None or not enc_header.folders:
            raise SzCorruptArchive('Encoded header has no pack info or folders.')
        packed_streams = enc_header.packed_streams(self._view)[0]
        folder = enc_header.folders[0]
        password = self._password
        try:
            header_data = decompress_folder(folder, packed_streams, password)
        except SzException:
            raise
        except Exception as error:
            raise _decoding_failure(folder, password, F'The encoded header cannot be decoded: {error}') from error
        if (stored := folder.crc) is not None and (computed := zlib.crc32(header_data)) != stored:
            self.warnings.append(
                F'The checksum of the decoded header is {computed:#010x}, but the archive stores'
                F' {stored:#010x}; the file list may be damaged.'
            )
        decoded = memoryview(header_data)
        if decoded[:1] != bytes([PropertyID.HEADER]):
            raise _decoding_failure(folder, password, 'The encoded header does not decode to a plain header.')
        try:
            return parse_header(StructReader(decoded[1:]))
        except SzCorruptArchive as error:
            raise _decoding_failure(folder, password, str(error)) from error

    def _build_file_list(self) -> list[SzFile]:
        header = self._header
        streams = header.unpack_streams()
        files: list[SzFile] = []
        for entry in header.files:
            if not entry.has_stream or (stream := next(streams, None)) is None:
                files.append(SzFile(entry, self, None, None))
                continue
            entry.size = stream.size
            entry.crc = stream.crc
            files.append(SzFile(entry, self, stream.folder_index, stream.index, stream.offset))
        return files

    def _folder_stream(self, folder_index: int, password: str | bytes | None) -> SolidStream:
        key = folder_index, password
        if (stream := self._folder_streams.get(key)) is None:
            def pieces(offset: int) -> Iterator[tuple[int, buf]]:
                yield 0, self._decompress_folder(folder_index, password)
            stream = self._folder_streams[key] = SolidStream(pieces)
        return stream

    def _packed_streams(self, folder_index: int) -> list[memoryview]:
        """
        The packed streams of the given folder. The folders take the packed streams of the archive
        in order, and the table of the streams of every folder is computed once.
        """
        if (table := self._packed) is None:
            table = self._packed = self._header.packed_streams(self._view)
        return table[folder_index]

    def _folder_encrypted(self, folder_index: int) -> bool:
        return _encrypted(self._header.folders[folder_index])

    def _decompress_folder(
        self,
        folder_index: int,
        password: str | bytes | None = None,
    ) -> buf:
        folder = self._header.folders[folder_index]
        if password is None and _encrypted(folder):
            raise SzPasswordRequired('Password required for encrypted archive.')
        packed_streams = self._packed_streams(folder_index)
        try:
            return decompress_folder(folder, packed_streams, password)
        except SzException:
            raise
        except Exception as error:
            raise _decoding_failure(folder, password, str(error)) from error
