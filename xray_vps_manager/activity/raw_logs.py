"""Raw Xray log rotation managed by Xray VPS Manager."""

from __future__ import annotations

import gzip
import os
import re
import shutil
import subprocess
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from xray_vps_manager.activity import repository
from xray_vps_manager.activity import settings
from xray_vps_manager.activity import time as activity_time
from xray_vps_manager.activity.constants import ACCESS_LOG_PATH, ERROR_LOG_PATH
from xray_vps_manager.core import systemd
from xray_vps_manager.core.access_log_files import (
    compact_traffic_archives, next_traffic_archive_stamp, prepare_traffic_archive_removal, retain_traffic_archive,
    seal_traffic_archives,
)
from xray_vps_manager.core.errors import LockTimeout
from xray_vps_manager.core.locks import activity_lock, manager_lock, traffic_lock
from xray_vps_manager.core.time import manager_timezone
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity

RAW_LOG_ROTATION_STATE_KEY = "xrayRawLogRotation.state"
MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES = 64 * 1024 * 1024
ERROR_LOG_OFFSET_NAME = "xray-error-log"
XRAY_ERROR_RE = re.compile(
    r"^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?(?:\s+\[(?P<level>[^\]]+)\])?\s*(?P<body>.*)$"
)
RAW_LOG_TIME_RE = re.compile(r"^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")


def read_access_tail(path: Path, state: dict) -> tuple[int, int, bytes]:
    """Вернуть inode, начальное смещение и завершённые строки того же открытого файла."""
    with path.open("rb") as handle:
        stat = os.fstat(handle.fileno())
        offset = int(state.get("offset") or 0)
        if state.get("inode") != stat.st_ino or not 0 <= offset <= stat.st_size:
            offset = 0
        handle.seek(offset)
        data = handle.read()
    return stat.st_ino, offset, data[:data.rfind(b"\n") + 1]


def read_access_log_lines_since(offset: int, path: Path | None = None) -> list[str]:
    """Прочитать текущий access.log с байтового смещения временной пробы."""
    try:
        with (path or paths().access_log).open("rb") as handle:
            handle.seek(offset)
            return handle.read().decode("utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return []


def _rotate_time_parts(value: str) -> tuple[int, int]:
    hour, minute = value.split(":", 1)
    return int(hour), int(minute)


def raw_log_on_calendar(env: dict[str, str] | None = None, *,
                        on_warning: Callable[[str], None] | None = None) -> str:
    values = env or settings.server_env_values()
    suffix = systemd.calendar_timezone_suffix(values, on_warning)
    return rotation_calendar(values, suffix)


def rotation_calendar(env: dict[str, str], timezone_suffix: str) -> str:
    return f"*-*-* {settings.raw_log_rotate_time(env)}:00{timezone_suffix}"


def next_rotation_label(now: datetime | None = None) -> str:
    tzinfo, timezone_label = manager_timezone()
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    local = current.astimezone(tzinfo)
    rotate_hour, rotate_minute = _rotate_time_parts(settings.raw_log_rotate_time())
    next_run = local.replace(hour=rotate_hour, minute=rotate_minute, second=0, microsecond=0)
    if local >= next_run:
        next_run = next_run + timedelta(days=1)
    return f"{next_run.strftime('%Y-%m-%d %H:%M:%S')} {timezone_label}"


def _load_state() -> dict:
    if not database.database_file_exists():
        return {}
    try:
        with database.session(database.database_path()) as connection:
            return sqlite_activity.get_metadata_json(connection, RAW_LOG_ROTATION_STATE_KEY)
    except Exception:
        return {}


def _save_state(state: dict) -> None:
    if not database.database_file_exists():
        return
    with database.write_session(database.database_path()) as connection:
        sqlite_activity.set_metadata_json(connection, RAW_LOG_ROTATION_STATE_KEY, state)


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
        "event_time": activity_time.access_time_to_iso(match.group("time")),
        "level": level,
        "source": "xray-error-log",
        "component": component,
        "message": message,
        "raw_line": line,
    }


def sync_error_log(log: Callable[[str], None] | None = None, *, connection=None) -> int:
    emit = log or (lambda _message: None)
    if not ERROR_LOG_PATH.exists():
        emit(f"Xray error log not found: {ERROR_LOG_PATH}")
        return 0
    if not database.database_file_exists():
        emit("SQLite manager database is missing; Xray error log sync skipped.")
        return 0

    try:
        stat = ERROR_LOG_PATH.stat()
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
            with ERROR_LOG_PATH.open("rb") as handle:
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
                        "path": str(ERROR_LOG_PATH),
                        "inode": stat.st_ino,
                        "offset": new_offset,
                        "updated": activity_time.utc_stamp(),
                    },
                )
            emit(f"Xray error log sync saved: {parsed} events, {skipped} skipped.")
            return 0
    except OSError as exc:
        emit(f"Cannot read Xray error log: {exc}")
        return 1


def rotation_due(now: datetime | None = None, state: dict | None = None) -> tuple[bool, str, str]:
    tzinfo, timezone_label = manager_timezone()
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    local = current.astimezone(tzinfo)
    rotate_hour, rotate_minute = _rotate_time_parts(settings.raw_log_rotate_time())
    rotate_at = local.replace(hour=rotate_hour, minute=rotate_minute, second=0, microsecond=0)
    local_date = local.date().isoformat()
    state = state if state is not None else _load_state()
    if state.get("lastRunDate") == local_date:
        return False, local_date, timezone_label
    return local >= rotate_at, local_date, timezone_label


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
    access = path == ACCESS_LOG_PATH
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
    tzinfo, _timezone_label = manager_timezone()
    rows = []
    archives = [(ACCESS_LOG_PATH, "access"), (ERROR_LOG_PATH, "error")]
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
    path = path or ACCESS_LOG_PATH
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
                    stamp = activity_time.access_time_to_iso(match.group("time"))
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
    current = now or datetime.now(timezone.utc)
    cutoff = current.timestamp() - max(1, int(retention_days)) * 86400
    removed = 0
    access = path == ACCESS_LOG_PATH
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


def restart_xray() -> subprocess.CompletedProcess:
    return subprocess.run(
        ["systemctl", "try-restart", "xray.service"],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def record_rotation_error(message: str, *, raw_line: str = "") -> None:
    repository.record_xray_error_for_write(
        {
            "event_time": activity_time.utc_stamp(),
            "level": "error",
            "source": "manager",
            "component": "xray-logrotate",
            "message": message,
            "raw_line": raw_line or message,
        }
    )


def drain_logs_before_rotation(log: Callable[[str], None] | None = None) -> int:
    emit = log or (lambda _message: None)
    try:
        from xray_vps_manager.activity import sync as activity_sync

        activity_result = activity_sync.sync_activity(emit)
        error_result = sync_error_log(emit)
    except Exception as exc:
        record_rotation_error("raw log rotation pre-sync failed", raw_line=f"{exc}; rotation continues")
        emit(f"ERROR: raw log rotation pre-sync failed: {exc}")
        return 1
    if activity_result or error_result:
        detail = f"activity sync={activity_result}, error sync={error_result}"
        record_rotation_error("raw log rotation pre-sync failed", raw_line=f"{detail}; rotation continues")
        emit(f"ERROR: raw log rotation pre-sync failed: {detail}")
        return 1
    return 0


def rotate_raw_logs(
    *,
    only_if_due: bool = False,
    log: Callable[[str], None] | None = None,
) -> int:
    emit = log or (lambda _message: None)
    purpose = "rotate-raw-logs"
    due, local_date, timezone_label = rotation_due()
    if only_if_due and not due:
        emit(f"Raw log rotation is not due yet for {local_date} ({timezone_label}).")
        return 0
    try:
        # Удаление клиента берёт эти блокировки в том же порядке.
        # Читаем хвост после ожидания, чтобы новые строки не остались только в архиве.
        with manager_lock(purpose=purpose), activity_lock(purpose=purpose):
            state = _load_state()
            due, local_date, timezone_label = rotation_due(state=state)
            if only_if_due and not due:
                emit(f"Raw log rotation is not due yet for {local_date} ({timezone_label}).")
                return 0
            pre_sync_failed = bool(drain_logs_before_rotation(emit))
            if pre_sync_failed:
                emit(
                    "WARN: rotating anyway; unread log lines stay only in the rotated archives "
                    "(backfill restores detailed events from them, but not counters or alerts)."
                )
            stamp = next_traffic_archive_stamp(ACCESS_LOG_PATH, datetime.now(timezone.utc))
            rotated = []
            for path in (ACCESS_LOG_PATH, ERROR_LOG_PATH):
                result = rotate_file(path, stamp)
                if result:
                    rotated.append(result)
            restart = restart_xray()
            restart_ok = restart.returncode == 0
            with traffic_lock(purpose=purpose):
                seal_traffic_archives(ACCESS_LOG_PATH, include_latest=restart_ok)
            removed_access = prune_rotated_logs(ACCESS_LOG_PATH, settings.xray_access_log_retention_days())
            removed_error = prune_rotated_logs(ERROR_LOG_PATH, settings.xray_error_log_retention_days())
            compact_problem = None
            try:
                compact_traffic_archives(ACCESS_LOG_PATH, MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES)
            except OSError as exc:
                compact_problem = str(exc)
                record_rotation_error("access log compaction failed", raw_line=compact_problem)
            state.update(
                {
                    "lastRunDate": local_date,
                    "lastRunAt": activity_time.utc_stamp(),
                    "lastTimezone": timezone_label,
                    "lastRotatedFiles": [str(path) for path in rotated],
                    "lastRemovedAccessArchives": removed_access,
                    "lastRemovedErrorArchives": removed_error,
                    "lastRestartOk": restart_ok,
                }
            )
            if not restart_ok:
                raw = (restart.stdout or "") + (restart.stderr or "")
                state["lastError"] = raw.strip() or "systemctl try-restart xray.service failed"
                record_rotation_error("systemctl try-restart xray.service failed", raw_line=state["lastError"])
            elif compact_problem:
                state["lastError"] = compact_problem
            else:
                state.pop("lastError", None)
            _save_state(state)
    except LockTimeout as exc:
        emit(f"ERROR: raw log rotation postponed: {exc}")
        return exc.exit_code
    except OSError as exc:
        record_rotation_error(f"raw log rotation failed: {exc}", raw_line=str(exc))
        emit(f"ERROR: raw log rotation failed: {exc}")
        return 1

    emit(f"Rotated raw logs: {len(rotated)} files.")
    emit(f"Pruned access archives: {removed_access}")
    emit(f"Pruned error archives: {removed_error}")
    if compact_problem:
        emit(f"ERROR: access log compaction failed: {compact_problem}")
    if restart_ok:
        emit("Xray try-restart completed.")
        if pre_sync_failed:
            emit("ERROR: raw logs were rotated, but pre-sync failed (see the pre-sync error above).")
            return 1
        return int(bool(compact_problem))
    emit("ERROR: Xray try-restart failed. Details were written to xray_error_events.")
    return 1


def raw_log_rows() -> list[list[object]]:
    state = _load_state()
    return [
        ["access.log", f"{ACCESS_LOG_PATH} ({_size_label(ACCESS_LOG_PATH)})"],
        ["error.log", f"{ERROR_LOG_PATH} ({_size_label(ERROR_LOG_PATH)})"],
        ["Access retention", f"{settings.xray_access_log_retention_days()} days"],
        ["Error retention", f"{settings.xray_error_log_retention_days()} days"],
        ["Rotate time", settings.raw_log_rotate_time()],
        ["Timezone", settings.server_env_values().get("MANAGER_TIMEZONE") or "server local time"],
        ["Timer OnCalendar", raw_log_on_calendar()],
        ["Next rotation", next_rotation_label()],
        ["Last rotation", state.get("lastRunAt") or "never"],
        ["Last restart", "ok" if state.get("lastRestartOk") else state.get("lastError", "unknown")],
        ["Backfill access range", raw_log_timestamp_range_label()],
    ]


def _size_label(path: Path) -> str:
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
