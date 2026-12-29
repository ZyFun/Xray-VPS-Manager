"""Чтение диапазона исходных байтов из gzip с индексом независимых блоков."""

from dataclasses import dataclass
import gzip
import hashlib
import os
from pathlib import Path
from struct import Struct
import zlib


BLOCK_SIZE = 64 * 1024
_HEADER = Struct("!QQ")  # inode gzip и длина исходного файла
_OFFSET = Struct("!Q")


def write_indexed_gzip(source: Path, compressed: Path, index: Path, *, size: int) -> None:
    """Записать во временные файлы gzip и смещения его блоков."""
    with source.open("rb") as raw:
        copy_indexed_gzip(raw, compressed, index, size=size)


def copy_indexed_gzip(
    raw, compressed: Path | str, index: Path | str, *, size: int | None = None, opener=None,
) -> bytes:
    """Для живого дескриптора дочитать дописанное до EOF, сохраняя шаг индекса."""
    checksum = hashlib.sha256()

    def write_offset():
        value = _OFFSET.pack(target.tell())
        checksum.update(value)
        offsets.write(value)

    with open(compressed, "xb", opener=opener) as target, open(index, "xb", opener=opener) as offsets:
        offsets.write(bytes(_HEADER.size))
        copied = 0
        while size is None or copied < size:
            wanted = BLOCK_SIZE if size is None else min(size - copied, BLOCK_SIZE)
            data = bytearray()
            while len(data) < wanted:
                part = raw.read(wanted - len(data))
                if not part:
                    if size is not None:
                        raise OSError("Log size changed while compressing")
                    break
                data.extend(part)
            if not data:
                break
            write_offset()
            target.write(gzip.compress(data, compresslevel=6, mtime=0))
            copied += len(data)
            if len(data) < wanted:
                break
        write_offset()
        offsets.seek(0)
        offsets.write(_HEADER.pack(os.fstat(target.fileno()).st_ino, copied))
        for handle in (target, offsets):
            handle.flush()
            os.fsync(handle.fileno())
    return checksum.digest()


def publish_indexed_gzip(
    staged_archive: Path, staged_index: Path, archive: Path, index: Path, *, source_mtime_ns: int,
) -> None:
    try:
        original = archive.stat()
    except FileNotFoundError:
        atime_ns = staged_archive.stat().st_atime_ns
        mtime_ns = source_mtime_ns
    else:
        staged_archive.chmod(original.st_mode & 0o777)
        atime_ns = original.st_atime_ns
        mtime_ns = max(original.st_mtime_ns, source_mtime_ns)
    os.utime(staged_archive, ns=(atime_ns, mtime_ns))
    staged_archive.replace(archive)
    staged_index.replace(index)
    # Сначала закрепляем обе ссылки в каталоге. После сбоя до этого момента
    # исходный inode по-прежнему содержит необработанные данные.
    directory = os.open(archive.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def release_raw_contents(reference: Path) -> None:
    """Освободить блоки, сохраняя inode для байтового курсора в SQLite."""
    with reference.open("r+b") as handle:
        handle.truncate(0)


@dataclass(frozen=True)
class IndexedGzip:
    archive: Path
    index: Path
    inode: int
    size: int

    @classmethod
    def from_index(cls, archive: Path, index: Path):
        with index.open("rb") as handle:
            header = handle.read(_HEADER.size)
        if len(header) != _HEADER.size:
            raise OSError(f"Invalid gzip index header: {index}")
        inode, size = _HEADER.unpack(header)
        return cls(archive, index, inode, size)

    def validate_layout(self, expected_digest: bytes) -> None:
        checksum = hashlib.sha256()
        blocks = (self.size + BLOCK_SIZE - 1) // BLOCK_SIZE
        with self.index.open("rb") as offsets:
            offsets.seek(_HEADER.size)
            if self._read_offset(offsets) != 0:
                raise OSError(f"Invalid first gzip offset: {self.index}")
            previous = 0
            checksum.update(_OFFSET.pack(previous))
            for _ in range(blocks):
                current = self._read_offset(offsets)
                if not 0 < current - previous <= BLOCK_SIZE + 256:
                    raise OSError(f"Invalid gzip block size: {self.index}")
                checksum.update(_OFFSET.pack(current))
                previous = current
            if previous != self.archive.stat().st_size or offsets.read(1):
                raise OSError(f"Invalid final gzip offset: {self.index}")
            if checksum.digest() != expected_digest:
                raise OSError(f"Changed gzip block offsets: {self.index}")

    def read_window(self, start: int, limit: int) -> tuple[bytes, int]:
        """Учитывает в лимите распаковку начала блока до запрошенной позиции."""
        block, prefix = divmod(start, BLOCK_SIZE)
        budget = limit - prefix
        if budget <= 0:
            raise ValueError("Archive read limit must leave room after the gzip block prefix")
        base = block * BLOCK_SIZE
        size = min(limit, self.size - base)
        if start >= self.size:
            return b"", budget
        raw = bytearray()
        with self.archive.open("rb") as archive, self.index.open("rb") as offsets:
            if os.fstat(archive.fileno()).st_ino != self.inode:
                raise OSError(f"Gzip archive changed since indexing: {self.archive}")
            offsets.seek(_HEADER.size + block * _OFFSET.size)
            first = self._read_offset(offsets)
            while len(raw) < size:
                last = self._read_offset(offsets)
                length = last - first
                if not 0 < length <= BLOCK_SIZE + 256:
                    raise OSError(f"Invalid gzip block size: {self.archive}")
                archive.seek(first)
                compressed = archive.read(length)
                expected = min(self.size - base - len(raw), BLOCK_SIZE)
                wanted = min(size - len(raw), expected)
                decoder = zlib.decompressobj(wbits=31)
                try:
                    data = decoder.decompress(compressed, wanted)
                except zlib.error as exc:
                    raise OSError(f"Cannot decompress indexed block: {self.archive}") from exc
                if len(data) != wanted or (wanted == expected and not decoder.eof):
                    raise OSError(f"Invalid gzip block contents: {self.archive}")
                raw.extend(data)
                first = last
        return bytes(memoryview(raw)[prefix:]), budget

    def _read_offset(self, source) -> int:
        data = source.read(_OFFSET.size)
        if len(data) != _OFFSET.size:
            raise OSError(f"Missing gzip block offset: {self.index}")
        return _OFFSET.unpack(data)[0]
