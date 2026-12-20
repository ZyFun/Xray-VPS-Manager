"""Расписание, состояние и ротация журналов Xray."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from xray_vps_manager.activity import raw_logs, repository, settings, sync
from xray_vps_manager.activity import time as activity_time
from xray_vps_manager.core import systemd
from xray_vps_manager.core.access_log_files import (
    compact_traffic_archives, next_traffic_archive_stamp, seal_traffic_archives,
)
from xray_vps_manager.core.errors import LockTimeout
from xray_vps_manager.core.locks import activity_lock, manager_lock, traffic_lock
from xray_vps_manager.core.process import ProcessCommandError
from xray_vps_manager.core.time import manager_timezone
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity

RAW_LOG_ROTATION_STATE_KEY = "xrayRawLogRotation.state"
MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES = 64 * 1024 * 1024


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


def restart_xray() -> str | None:
    """Вернуть причину отказа. Ротация сохраняет оба потока и не ограничивает время ExecStop."""
    try:
        systemd.try_restart("xray.service", timeout=None)
    except ProcessCommandError as exc:
        output = (exc.stdout or "") + (exc.stderr or "")
        return output.strip() or "systemctl try-restart xray.service failed"
    return None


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
        activity_result = sync.sync_activity(emit)
        error_result = raw_logs.sync_error_log(emit)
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
            access_log, error_log = raw_logs.ACCESS_LOG_PATH, raw_logs.ERROR_LOG_PATH
            stamp = next_traffic_archive_stamp(access_log, datetime.now(timezone.utc))
            rotated = []
            for path in (access_log, error_log):
                result = raw_logs.rotate_file(path, stamp)
                if result:
                    rotated.append(result)
            restart_error = restart_xray()
            restart_ok = restart_error is None
            with traffic_lock(purpose=purpose):
                seal_traffic_archives(access_log, include_latest=restart_ok)
            removed_access = raw_logs.prune_rotated_logs(access_log, settings.xray_access_log_retention_days())
            removed_error = raw_logs.prune_rotated_logs(error_log, settings.xray_error_log_retention_days())
            compact_problem = None
            try:
                compact_traffic_archives(access_log, MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES)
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
            if restart_error is not None:
                state["lastError"] = restart_error
                record_rotation_error("systemctl try-restart xray.service failed", raw_line=restart_error)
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
    access_log, error_log = raw_logs.ACCESS_LOG_PATH, raw_logs.ERROR_LOG_PATH
    state = _load_state()
    return [
        ["access.log", f"{access_log} ({raw_logs.size_label(access_log)})"],
        ["error.log", f"{error_log} ({raw_logs.size_label(error_log)})"],
        ["Access retention", f"{settings.xray_access_log_retention_days()} days"],
        ["Error retention", f"{settings.xray_error_log_retention_days()} days"],
        ["Rotate time", settings.raw_log_rotate_time()],
        ["Timezone", settings.server_env_values().get("MANAGER_TIMEZONE") or "server local time"],
        ["Timer OnCalendar", raw_log_on_calendar()],
        ["Next rotation", next_rotation_label()],
        ["Last rotation", state.get("lastRunAt") or "never"],
        ["Last restart", "ok" if state.get("lastRestartOk") else state.get("lastError", "unknown")],
        ["Backfill access range", raw_logs.raw_log_timestamp_range_label()],
    ]
