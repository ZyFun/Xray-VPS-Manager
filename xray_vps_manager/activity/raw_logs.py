"""Файлы журналов Xray и синхронизация error.log."""

from __future__ import annotations

import gzip
import os
import re
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, nullcontext
from datetime import datetime, timezone
from functools import partial
from io import BytesIO
from pathlib import Path
from typing import BinaryIO, Callable

from xray_vps_manager.core import clock, copytruncate, fs, indexed_gzip
from xray_vps_manager.core.access_log_files import (
    discard_unrenamed_references, indexed_archive, prepare_traffic_archive_removal,
)
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.core.locks import traffic_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.xray.accesslog import RAW_LOG_TIME_RE

ACCESS_LOG_CHUNK_SIZE = 64 * 1024
XRAY_ERROR_RE = re.compile(
    r"^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?(?:\s+\[(?P<level>[^\]]+)\])?\s*(?P<body>.*)$"
)


class AccessLogReadError(StateError):
    """Ошибка открытия, чтения или закрытия журнала."""


class AccessLogTruncated(AccessLogReadError):
    """Размер открытого журнала при преждевременном конце файла."""

    def __init__(self, size: int):
        super().__init__("access log truncated during read")
        self.size = size


def _split_lines(chunks: Iterator[bytes]) -> Iterator[bytes]:
    """До границы прогона сохраняем между порциями только незавершённую строку."""
    pending = bytearray()
    for chunk in chunks:
        for part in BytesIO(chunk):
            if not part.endswith(b"\n"):
                pending.extend(part)
            elif pending:
                pending.extend(part)
                yield bytes(pending)
                pending.clear()
            else:
                yield part


def _complete_lines(handle: BinaryIO, remaining: int) -> Iterator[bytes]:
    def chunks(left):
        while left:
            try:
                chunk = handle.read(min(ACCESS_LOG_CHUNK_SIZE, left))
                if not chunk:
                    raise AccessLogTruncated(os.fstat(handle.fileno()).st_size)
            except OSError as exc:
                raise AccessLogReadError(str(exc)) from exc
            left -= len(chunk)
            yield chunk

    return _split_lines(chunks(remaining))


def activity_archives(path: Path) -> Iterator[copytruncate.Generation]:
    """Только явно опубликованные для активности поколения, от старых к новым."""
    pattern = re.compile(rf"\.{re.escape(path.name)}\.activity-\d{{8}}-\d{{12}}Z\.indexed")
    try:
        copytruncate.require_stable(path)
        try:
            references = sorted(item for item in path.parent.iterdir() if pattern.fullmatch(item.name))
        except FileNotFoundError:
            return
        for reference in references:
            record = copytruncate.Generation.read(reference)
            if (reference != copytruncate.activity_reference_path(path, record.stamp) or not record.index
                    or (record.previous != record.inode and record.previous >= record.current)):
                raise OSError(f"Invalid activity log generation: {reference}")
            yield record
    except OSError as exc:
        raise AccessLogReadError(str(exc)) from exc


def archived_lines(path: Path, record: copytruncate.Generation, offset: int) -> Iterator[bytes]:
    """Распаковать только блоки хвоста. Обрывок в конце не переносится в следующее поколение."""
    reference = copytruncate.activity_reference_path(path, record.stamp)

    def chunks(start):
        try:
            archive = indexed_archive(path, reference, record)
            while start < record.size:
                data, _ = archive.read_window(start, indexed_gzip.BLOCK_SIZE)
                start += len(data)
                yield data
        except OSError as exc:
            raise AccessLogReadError(str(exc)) from exc

    return _split_lines(chunks(offset))


def release_activity_archive(path: Path, record: copytruncate.Generation) -> None:
    """Только после фиксации следующего поколения в SQLite."""
    reference = copytruncate.activity_reference_path(path, record.stamp)
    try:
        reference.unlink()
        fs.sync_path(path.parent)
        if not copytruncate.link_exists(copytruncate.reference_path(path, record.stamp)):
            reference.with_suffix(".index").unlink(missing_ok=True)
    except OSError as exc:
        raise AccessLogReadError(str(exc)) from exc


def _close_access_log(handle: BinaryIO, exc_type, _exc, _traceback) -> None:
    """Обработчик ExitStack сохраняет исходную ошибку чтения или записи батча."""
    try:
        handle.close()
    except OSError as error:
        if exc_type is None:
            raise AccessLogReadError(str(error)) from error


@contextmanager
def read_access_tail(path: Path, state: dict) -> Iterator[tuple[int, int, Iterator[bytes]] | None]:
    """Читать один открытый inode до исходного размера. Дописанное останется следующему запуску."""
    with ExitStack() as stack:
        try:
            # Не читать наперёд за пределами порции, в том числе перед усечением файла.
            handle = path.open("rb", buffering=0)
            stack.push(partial(_close_access_log, handle))
            stat = os.fstat(handle.fileno())
            offset = int(state.get("offset") or 0)
            generation = copytruncate.active_generation(path, stat)
            if state.get("inode") != generation or not 0 <= offset <= stat.st_size:
                offset = 0
            handle.seek(offset)
        except FileNotFoundError:
            yield None
            return
        except OSError as exc:
            raise AccessLogReadError(str(exc)) from exc
        yield generation, offset, _complete_lines(handle, stat.st_size - offset)


def read_access_log_lines_since(offset: int, path: Path | None = None) -> list[str]:
    """Прочитать текущий access.log с байтового смещения временной пробы."""
    try:
        with (path or paths().access_log).open("rb") as handle:
            handle.seek(offset)
            return handle.read().decode("utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return []


def parse_xray_error_line(line: str) -> dict | None:
    match = XRAY_ERROR_RE.match(line.strip())
    if not match:
        return None
    body = (match.group("body") or "").strip()
    if not body:
        return None
    raw_level = (match.group("level") or "").strip().lower()
    level = raw_level or ("error" if "error" in body.lower() else "info")
    component = ""
    message = body
    if ":" in body:
        possible_component, rest = body.split(":", 1)
        if possible_component and len(possible_component) <= 120:
            component = possible_component.strip()
            message = rest.strip() or body
    return {
        "event_time": clock.xray_access_time_to_iso(match.group("time")),
        "level": level,
        "source": "xray-error-log",
        "component": component,
        "message": message,
        "raw_line": line,
    }


def sync_error_log(log: Callable[[str], None] | None = None, *, connection=None) -> int:
    error_log = paths().error_log
    emit = log or (lambda _message: None)
    if not error_log.exists():
        emit(f"Xray error log not found: {error_log}")
        return 0
    if not database.database_file_exists():
        emit("SQLite manager database is missing; Xray error log sync skipped.")
        return 0

    try:
        stat = error_log.stat()
    except OSError as exc:
        emit(f"Cannot stat Xray error log: {exc}")
        return 1

    try:
        session = nullcontext(connection) if connection is not None else database.session(database.database_path())
        with session as connection:
            state = sqlite_activity.get_error_log_state(connection)
            generation = copytruncate.active_generation(error_log, stat)
            previous_inode = state.get("inode")
            previous_offset = int(state.get("offset") or 0)
            offset = previous_offset if previous_inode == generation and stat.st_size >= previous_offset else 0
            with error_log.open("rb") as handle:
                handle.seek(offset)
                data = handle.read()
                new_offset = handle.tell()
            parsed = 0
            skipped = 0
            with database.write_transaction(connection):
                for raw_line in data.decode("utf-8", errors="replace").splitlines():
                    item = parse_xray_error_line(raw_line)
                    if not item:
                        skipped += 1
                        continue
                    sqlite_activity.upsert_xray_error_event(connection, item)
                    parsed += 1
                sqlite_activity.upsert_error_log_state(
                    connection,
                    {
                        "path": str(error_log),
                        "inode": generation,
                        "offset": new_offset,
                        "updated": clock.utc_stamp(),
                    },
                )
            emit(f"Xray error log sync saved: {parsed} events, {skipped} skipped.")
            return 0
    except OSError as exc:
        emit(f"Cannot read Xray error log: {exc}")
        return 1


def _ensure_log_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return
    owner = path.parent.stat()
    with path.open("xb") as handle:
        os.fchown(handle.fileno(), owner.st_uid, owner.st_gid)
        os.fchmod(handle.fileno(), 0o644)


def rotate_file(path: Path, stamp: str) -> Path | None:
    access = path == paths().access_log
    _ensure_log_file(path)
    if access:
        with traffic_lock(purpose="rotate-access-log"):
            discard_unrenamed_references(path)
    return copytruncate.rotate(path, stamp, indexed=access)


def _rotated_files(path: Path) -> list[Path]:
    if not path.parent.exists():
        return []
    return sorted(path.parent.glob(f"{path.name}.*"))


def raw_log_archive_rows() -> list[dict[str, str]]:
    tzinfo = clock.manager_timezone().tz
    rows = []
    archives = [(paths().access_log, "access"), (paths().error_log, "error")]
    for log_path, kind in archives:
        for item in _rotated_files(log_path):
            try:
                stat = item.stat()
            except OSError:
                continue
            modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).astimezone(tzinfo)
            rows.append(
                {
                    "type": kind,
                    "file": item.name,
                    "path": str(item),
                    "modified": modified.strftime("%Y-%m-%d %H:%M:%S %Z"),
                    "size": _format_size(stat.st_size),
                }
            )
    rows.sort(key=lambda row: row["modified"], reverse=True)
    return rows


def _open_raw_text(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("rt", encoding="utf-8", errors="replace")


def raw_log_timestamp_range(path: Path | None = None) -> tuple[str, str] | None:
    path = path or paths().access_log
    earliest = ""
    latest = ""
    for item in [path, *_rotated_files(path)]:
        if not item.exists() or not item.is_file():
            continue
        try:
            with _open_raw_text(item) as handle:
                for line in handle:
                    match = RAW_LOG_TIME_RE.match(line)
                    if not match:
                        continue
                    stamp = clock.xray_access_time_to_iso(match.group("time"))
                    if not earliest or stamp < earliest:
                        earliest = stamp
                    if not latest or stamp > latest:
                        latest = stamp
        except OSError:
            continue
    if not earliest or not latest:
        return None
    return earliest, latest


def raw_log_timestamp_range_label(path: Path | None = None) -> str:
    value = raw_log_timestamp_range(path)
    if value is None:
        return "no timestamps found"
    return f"{value[0]} - {value[1]}"


def prune_rotated_logs(path: Path, retention_days: int, now: datetime | None = None) -> int:
    current = now or clock.now()
    cutoff = current.timestamp() - max(1, int(retention_days)) * 86400
    removed = 0
    access = path == paths().access_log
    guard = traffic_lock(purpose="prune-access-archives") if access else nullcontext()
    with guard:
        copytruncate.require_stable(path)
        for item in _rotated_files(path):
            try:
                if not item.is_file() or item.stat().st_mtime >= cutoff:
                    continue
                if access and not prepare_traffic_archive_removal(path, item, cutoff):
                    continue
                item.unlink()
                removed += 1
            except OSError:
                continue
    return removed


def size_label(path: Path) -> str:
    if not path.exists():
        return "missing"
    return _format_size(path.stat().st_size)


def _format_size(size: int) -> str:
    if size < 1024:
        return f"{size}B"
    for suffix, unit in (("KB", 1024), ("MB", 1024**2), ("GB", 1024**3)):
        if size < unit * 1024 or suffix == "GB":
            return f"{size / unit:.2f}{suffix}"
    return f"{size}B"
