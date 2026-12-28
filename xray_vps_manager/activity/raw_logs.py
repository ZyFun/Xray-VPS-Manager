"""Файлы журналов Xray и синхронизация error.log."""

from __future__ import annotations

import gzip
import os
import re
import shutil
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, nullcontext
from datetime import datetime, timezone
from functools import partial
from io import BytesIO
from pathlib import Path
from typing import BinaryIO, Callable

from xray_vps_manager.core import clock
from xray_vps_manager.core.access_log_files import prepare_traffic_archive_removal, retain_traffic_archive
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.core.locks import traffic_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.xray.accesslog import RAW_LOG_TIME_RE

ACCESS_LOG_CHUNK_SIZE = 64 * 1024
ERROR_LOG_OFFSET_NAME = "xray-error-log"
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


def _complete_lines(handle: BinaryIO, remaining: int) -> Iterator[bytes]:
    """До границы прогона сохраняем между порциями только незавершённую строку."""
    pending = bytearray()
    while remaining:
        try:
            chunk = handle.read(min(ACCESS_LOG_CHUNK_SIZE, remaining))
            if not chunk:
                raise AccessLogTruncated(os.fstat(handle.fileno()).st_size)
        except OSError as exc:
            raise AccessLogReadError(str(exc)) from exc
        remaining -= len(chunk)
        for part in BytesIO(chunk):
            if not part.endswith(b"\n"):
                pending.extend(part)
            elif pending:
                pending.extend(part)
                yield bytes(pending)
                pending.clear()
            else:
                yield part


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
            if state.get("inode") != stat.st_ino or not 0 <= offset <= stat.st_size:
                offset = 0
            handle.seek(offset)
        except FileNotFoundError:
            yield None
            return
        except OSError as exc:
            raise AccessLogReadError(str(exc)) from exc
        yield stat.st_ino, offset, _complete_lines(handle, stat.st_size - offset)


def read_access_log_lines_since(offset: int, path: Path | None = None) -> list[str]:
    """Прочитать текущий access.log с байтового смещения временной пробы."""
    try:
        with (path or paths().access_log).open("rb") as handle:
            handle.seek(offset)
            return handle.read().decode("utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return []


def _load_error_offset(connection) -> dict:
    row = connection.execute(
        "SELECT path, inode, offset, updated_at FROM file_offsets WHERE name = ?",
        (ERROR_LOG_OFFSET_NAME,),
    ).fetchone()
    if row is None:
        return {}
    return {
        "path": row["path"] or "",
        "inode": int(row["inode"]) if row["inode"] is not None else None,
        "offset": int(row["offset"] or 0),
        "updated": row["updated_at"] or "",
    }


def _save_error_offset(connection, state: dict) -> None:
    connection.execute(
        """
        INSERT INTO file_offsets(name, path, inode, offset, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(name) DO UPDATE SET
            path = excluded.path,
            inode = excluded.inode,
            offset = excluded.offset,
            updated_at = excluded.updated_at
        """,
        (
            ERROR_LOG_OFFSET_NAME,
            state.get("path") or "",
            state.get("inode"),
            int(state.get("offset") or 0),
            state.get("updated") or "",
        ),
    )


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
            state = _load_error_offset(connection)
            previous_inode = state.get("inode")
            previous_offset = int(state.get("offset") or 0)
            offset = previous_offset if previous_inode == stat.st_ino and stat.st_size >= previous_offset else 0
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
                _save_error_offset(
                    connection,
                    {
                        "path": str(error_log),
                        "inode": stat.st_ino,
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
    path.touch(exist_ok=True)
    try:
        shutil.chown(path, user="xray", group="xray")
    except (LookupError, PermissionError):
        pass
    path.chmod(0o644)


def _compress(path: Path) -> Path:
    gz_path = path.with_suffix(path.suffix + ".gz")
    with path.open("rb") as source, gzip.open(gz_path, "wb") as target:
        shutil.copyfileobj(source, target)
    path.unlink()
    return gz_path


def rotate_file(path: Path, stamp: str) -> Path | None:
    access = path == paths().access_log
    guard = traffic_lock(purpose="rotate-access-log") if access else nullcontext()
    with guard:
        _ensure_log_file(path)
        if path.stat().st_size == 0:
            return None
        rotated = path.with_name(f"{path.name}.{stamp}")
        retained = retain_traffic_archive(path, stamp) if access else None
        try:
            path.rename(rotated)
        except OSError:
            if retained is not None:
                retained.unlink()
            raise
        _ensure_log_file(path)
    return _compress(rotated)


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
