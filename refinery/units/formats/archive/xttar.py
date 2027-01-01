from __future__ import annotations

import tarfile

from refinery.lib.dt import date_from_timestamp
from refinery.lib.structures import MemoryFile
from refinery.units.formats.archive import ArchiveUnit


class xttar(ArchiveUnit, docs='{0}{p}{PathExtractorUnit}'):
    """
    Extract files from a Tar archive.
    """
    def unpack(self, data: bytearray):
        try:
            archive = tarfile.open(fileobj=MemoryFile(data))
        except Exception:
            ustar = data.find(B'ustar')
            if ustar < 257:
                raise
            archive = tarfile.open(fileobj=MemoryFile(memoryview(data)[ustar - 257:], output=bytes))
        for info in archive.getmembers():
            if not info.isfile() and not info.islnk():
                continue
            try:
                extractor = archive.extractfile(info)
            except KeyError:
                self.log_warn(F'link target of {info.name} is not in the archive: {info.linkname}')
                continue
            except RecursionError:
                self.log_warn(F'link target of {info.name} is a link that leads to itself: {info.linkname}')
                continue
            if extractor is None:
                continue
            try:
                date = date_from_timestamp(info.mtime)
            except (OSError, OverflowError, ValueError):
                date = None
            yield self._pack(info.name, date, lambda e=extractor: e.read())

    @classmethod
    def handles(cls, data) -> bool:
        return data[257:262] == B'ustar'
