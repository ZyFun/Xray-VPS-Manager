"""Filesystem helpers (target architecture, section 3): atomic directory and file replacement, modes, removal and backup rotation."""

from __future__ import annotations

from contextlib import nullcontext
import hashlib
import os
import pwd
import re
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Callable, Iterable, Optional


@dataclass(frozen=True)
class LineBatch:
    data: bytes
    inode: int
    start: int
    offset: int
    more: bool
    truncated: bool = False
    partial_through: int | None = None


def set_owner_mode(path: Path, *, uid: int, gid: int, mode: int) -> None:
    """Назначить владельца и права уже созданному приватному runtime-файлу/каталогу."""
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def read_line_batch(
    path: Path, *, inode: int | None, offset: int, limit: int, sealed: bool = False,
    previous_extent: tuple[int, int] | None = None, identify: Callable | None = None,
) -> LineBatch:
    """Вернуть полные строки LF и позицию чтения в открытом файле."""
    with path.open("rb", buffering=0) as source:
        stat_info = os.fstat(source.fileno())
        generation = identify(path, stat_info) if identify else stat_info.st_ino
        same_inode = inode == generation
        known_size = offset if same_inode else 0
        if previous_extent is not None and previous_extent[0] == generation:
            known_size = max(known_size, previous_extent[1])
        truncated = stat_info.st_size < known_size
        if not same_inode or truncated or offset < 0:
            offset = 0
        starts_at_line = True
        if offset:
            source.seek(offset - 1)
            previous = source.read(1)
            if not previous:
                # Файл обрезали между fstat и чтением. Следующий прогон сверит позицию заново.
                return LineBatch(b"", generation, offset, offset, True)
            starts_at_line = previous == b"\n"
        budget = limit - bool(offset)
        data = source.read(budget)
        end_of_file = os.fstat(source.fileno()).st_size

    return complete_line_batch(
        data, inode=generation, offset=offset, budget=budget, end_of_file=end_of_file,
        starts_at_line=starts_at_line, sealed=sealed, truncated=truncated,
    )


def complete_line_batch(
    data: bytes, *, inode: int, offset: int, budget: int, end_of_file: int,
    starts_at_line: bool, sealed: bool, truncated: bool = False,
) -> LineBatch:
    # После пропуска слишком длинной строки продолжаем отбрасывать её до LF.
    start = 0
    if not starts_at_line:
        newline = data.find(b"\n")
        start = len(data) if newline == -1 else newline + 1
    end = data.rfind(b"\n", start) + 1
    consumed = end or start
    if not consumed and len(data) == budget:
        # Целая порция без LF: иначе эта строка заблокирует чтение следующих.
        consumed = len(data)
    if sealed and offset + len(data) >= end_of_file:
        # Закрытый архив больше не дополнит последнюю незавершённую запись.
        consumed = len(data)
    read_end = offset + len(data)
    file_end = max(end_of_file, read_end)
    cursor = offset + consumed
    # Курсор остаётся перед частичной строкой, но все доступные полные строки
    # уже прочитаны, если буфер дошёл до фактического конца файла.
    partial_through = file_end if not sealed and read_end == file_end and cursor < file_end else None
    return LineBatch(data[start:end] if end else b"", inode, offset + start, cursor,
                     cursor < file_end, truncated, partial_through)


def tree_digest(stage: Path) -> str:
    """Отпечаток имён, типов и содержимого файлов в частном снимке каталога."""
    digest = hashlib.sha256()
    for item in sorted(stage.rglob("*")):
        name = item.relative_to(stage).as_posix().encode()
        digest.update(len(name).to_bytes(8, "big") + name)
        if item.is_dir():
            digest.update(b"D")
        else:
            with item.open("rb") as handle:
                digest.update(b"F" + hashlib.file_digest(handle, "sha256").digest())
    return digest.hexdigest()


def recover_directory_swap(destination: Path, *, validate_old: Callable[[Path], None] | None = None) -> None:
    """Вернуть ранее установленный каталог, если процесс прервался между переименованиями."""
    old_dir = destination.with_name(destination.name + ".old")
    if not _exists(destination) and _exists(old_dir):
        if validate_old is not None:
            validate_old(old_dir)
        _remove_tree(destination.with_name(destination.name + ".new"))
        os.rename(old_dir, destination)


def replace_directory(source: Path, destination: Path, prepare: Optional[Callable[[Path], None]] = None) -> None:
    """Replace ``destination`` with a copy of ``source`` using two renames.

    The copy is built next to the destination as ``<destination>.new``; ``prepare`` (permissions,
    owner, cleanup) runs on that copy before it goes live. Then ``destination`` is renamed to
    ``<destination>.old`` and ``<destination>.new`` to ``destination``. ``destination`` never holds a
    partially copied tree: it is the complete old or the complete new one, except for the instant
    between the two renames when it is absent and the complete old tree is in ``.old``. ``.old`` is
    removed after a successful swap. Any error before the first rename leaves ``destination`` untouched;
    an error on the second rename puts the old tree back. Leftovers of an interrupted run are
    handled first: if ``destination`` is missing but ``.old`` exists (the run stopped between the
    two renames), ``.old`` is the complete previous tree and is renamed back; otherwise a stale
    ``.old`` is removed. A stale ``.new`` is always removed. Errors propagate as ``OSError``.
    """
    new_dir = destination.with_name(destination.name + ".new")
    old_dir = destination.with_name(destination.name + ".old")
    destination.parent.mkdir(parents=True, exist_ok=True)
    recover_directory_swap(destination)
    _remove_tree(new_dir)
    _remove_tree(old_dir)

    try:
        shutil.copytree(source, new_dir, symlinks=False)
        if prepare is not None:
            prepare(new_dir)
    except BaseException:
        _remove_tree(new_dir)
        raise

    had_destination = _exists(destination)
    if had_destination:
        os.rename(destination, old_dir)
    try:
        os.rename(new_dir, destination)
    except BaseException:
        if had_destination:
            os.rename(old_dir, destination)
        _remove_tree(new_dir)
        raise
    if had_destination:
        _remove_tree(old_dir)


def sync_path(path: Path) -> None:
    """Дождаться записи данных файла или изменений имён в каталоге."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def replace_file(
    destination: Path, data: bytes, prepare: Optional[Callable[[Path], None]] = None, *, staging_mode: int = 0o666,
    unique_staging: bool = False,
) -> None:
    """Replace ``destination`` with ``data`` using one rename.

    The data is written next to the destination as hidden ``.<name>.new``; ``prepare`` (mode, owner)
    runs on that copy before ``os.replace`` makes it live, so ``destination`` is always the complete
    old or the complete new file. Any error leaves ``destination`` untouched and removes the copy;
    a stale copy from an interrupted run is overwritten. Errors propagate as ``OSError``.
    The staging mode applies at creation, subject to umask. Callers without a common lock can use
    a per-call staging directory on the same filesystem.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = (TemporaryDirectory(prefix=f".{destination.name}.", dir=destination.parent)
                   if unique_staging else nullcontext(destination.parent))
    with staging_dir as directory:
        new_file = Path(directory) / f".{destination.name}.new"
        _remove_tree(new_file)
        staging = open(new_file, "xb", opener=lambda name, flags: os.open(name, flags, staging_mode))
        try:
            with staging:
                staging.write(data)
            if prepare is not None:
                prepare(new_file)
            os.replace(new_file, destination)
        except BaseException:
            _remove_tree(new_file)
            raise


def create_file(destination: Path, data: bytes, prepare: Optional[Callable[[Path], None]] = None) -> None:
    """Опубликовать готовый файл атомарно. Если имя уже занято, вернуть FileExistsError."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=f".{destination.name}.", dir=destination.parent) as directory:
        candidate = Path(directory) / destination.name
        candidate.write_bytes(data)
        if prepare is not None:
            prepare(candidate)
        os.link(candidate, destination)


def set_root_executable(path: Path) -> None:
    """Mode 0755 and owner root:root (only when running as root) for a command in /usr/local/sbin."""
    os.chmod(path, 0o755)
    if os.geteuid() == 0:
        shutil.chown(path, user="root", group="root")


def remove_path(path: Path) -> None:
    """Remove a file, a symlink or a directory tree; a missing path is ignored."""
    _remove_tree(path)


def prune_backups(path: Path, *, keep: int, protect: Iterable[Optional[Path]] = (),
                  legacy_tags: tuple[str, ...] = (),
                  timestamp_key: Callable[[str, str | None], str | None] | None = None) -> list[Path]:
    """Keep the ``keep`` newest ``<name>.bak.<digits>`` copies of ``path`` and remove the older ones.

    Only regular files in ``path.parent`` whose name is exactly ``<path.name>.bak.<digits>`` count
    by default; ``legacy_tags`` also accepts ``<name>.bak.<tag>.<digits>`` for the given literal tags.
    Other names, symlinks and directories are left alone. Copies are ordered by the numeric
    timestamp; ``timestamp_key(stamp, tag)`` can normalize the timestamp or return ``None`` to
    leave the file alone. The tag is ``None`` for the standard name.
    Copies in ``protect`` (the ones the caller has just made; ``None`` is ignored) are never
    removed and count towards ``keep``, so they survive even when the clock went back.
    Rotation is best effort: a missing directory or a copy that cannot be removed is skipped.
    Returns the removed copies, oldest first. ``keep`` must be at least 1.
    """
    if keep < 1:
        raise ValueError("keep must be at least 1")
    protected = {Path(item).name for item in protect if item is not None}
    tags = "|".join(map(re.escape, legacy_tags))
    legacy = rf"(?:(?P<tag>{tags})\.)?" if tags else ""
    pattern = re.compile(re.escape(path.name) + r"\.bak\." + legacy + r"(?P<stamp>[0-9]+)")
    try:
        entries = list(path.parent.iterdir())
    except OSError:
        return []
    copies = []
    for entry in entries:
        match = pattern.fullmatch(entry.name)
        if not match:
            continue
        stamp = match["stamp"]
        tag = match["tag"] if tags else None
        key = timestamp_key(stamp, tag) if timestamp_key is not None else stamp
        if key is None:
            continue
        try:
            if not stat.S_ISREG(entry.lstat().st_mode):
                continue
        except OSError:
            continue
        copies.append((len(key), key, entry))
    copies.sort()
    kept_protected = sum(1 for _, _, entry in copies if entry.name in protected)
    candidates = [entry for _, _, entry in copies if entry.name not in protected]
    keep_others = max(keep - kept_protected, 0)
    to_remove = max(len(candidates) - keep_others, 0)
    removed = []
    for entry in candidates[:to_remove]:
        try:
            entry.unlink()
        except OSError:
            continue
        removed.append(entry)
    return removed


def _exists(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def _remove_tree(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def chown_xray(path: Path) -> None:
    try:
        user = pwd.getpwnam("xray")
    except KeyError:
        return
    try:
        os.chown(path, 0, user.pw_gid)
    except PermissionError:
        return
