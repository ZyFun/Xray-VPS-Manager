"""Расписание, состояние и ротация журналов Xray."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from xray_vps_manager.activity import raw_logs, repository, settings, sync
from xray_vps_manager.core import clock, copytruncate, systemd
from xray_vps_manager.core.access_log_files import (
    compact_traffic_archives, next_traffic_archive_stamp, seal_traffic_archives,
)
from xray_vps_manager.core.errors import LockTimeout, StateError
from xray_vps_manager.core.locks import activity_lock, manager_lock, traffic_lock
from xray_vps_manager.core.paths import paths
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
    zone = clock.manager_timezone()
    current = now or clock.now()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    local = current.astimezone(zone.tz)
    rotate_hour, rotate_minute = _rotate_time_parts(settings.raw_log_rotate_time())
    next_run = local.replace(hour=rotate_hour, minute=rotate_minute, second=0, microsecond=0)
    if local >= next_run:
        next_run = next_run + timedelta(days=1)
    return f"{next_run.strftime('%Y-%m-%d %H:%M:%S')} {zone.label}"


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
    with database.report_errors(), database.write_session(database.database_path()) as connection:
        sqlite_activity.set_metadata_json(connection, RAW_LOG_ROTATION_STATE_KEY, state)


def rotation_due(now: datetime | None = None, state: dict | None = None) -> tuple[bool, str, str]:
    zone = clock.manager_timezone()
    current = now or clock.now()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    local = current.astimezone(zone.tz)
    rotate_hour, rotate_minute = _rotate_time_parts(settings.raw_log_rotate_time())
    rotate_at = local.replace(hour=rotate_hour, minute=rotate_minute, second=0, microsecond=0)
    local_date = local.date().isoformat()
    state = state if state is not None else _load_state()
    if state.get("lastRunDate") == local_date:
        return False, local_date, zone.label
    return local >= rotate_at, local_date, zone.label


def record_rotation_error(message: str, *, raw_line: str = "") -> None:
    repository.record_xray_error_for_write(
        {
            "event_time": clock.utc_stamp(),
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
    except Exception as exc:
        activity_result = str(exc) or type(exc).__name__
    try:
        error_result = raw_logs.sync_error_log(emit)
    except Exception as exc:
        error_result = str(exc) or type(exc).__name__
    if activity_result or error_result:
        detail = (activity_result if isinstance(activity_result, str) and not error_result
                  else f"activity sync={activity_result}, error sync={error_result}")
        record_rotation_error("raw log rotation pre-sync failed", raw_line=f"{detail}; rotation continues")
        emit(f"ERROR: raw log rotation pre-sync failed: {detail}")
        return 1
    return 0


def _pre_sync_failed(emit) -> bool:
    if not drain_logs_before_rotation(emit):
        return False
    emit(
        "WARN: rotating anyway; unread activity and error lines stay in the archives. "
        "Backfill restores detailed activity only, not counters, alerts or blocklist hits."
    )
    return True


def _recover_rotation(access, error, state):
    with traffic_lock(purpose="recover-log-rotation"):
        copytruncate.recover(access)
        copytruncate.recover(error)
        run = copytruncate.unfinished_run(access)
        if run:
            first = copytruncate.last_rotation(access)
            second = copytruncate.last_rotation(error)
            access_done = first and first.stamp == run.stamp
            error_done = second and second.stamp == run.error_stamp
            if (access_done or error_done) and state.get("lastStamp") != run.stamp:
                target = copytruncate.archive_path(error, run.error_stamp)
                if not error_done and (target.exists() or target.is_symlink()):
                    # Первое усечение уже состоялось. Меняется только имя второго архива.
                    stamp = next_traffic_archive_stamp(access, clock.now(), error)
                    run = copytruncate.RotationRun(run.stamp, stamp, run.local_date)
                    run.save(access, create=False)
                return run
            copytruncate.finish_run(access)
    return None


def _rotate_pair(access, error, run, local_date):
    if run is None:
        with traffic_lock(purpose="start-log-rotation"):
            stamp = next_traffic_archive_stamp(access, clock.now(), error)
            run = copytruncate.RotationRun(stamp, stamp, local_date)
            run.save(access, create=True)
    rotated = []
    for path, stamp in ((access, run.stamp), (error, run.error_stamp)):
        result = raw_logs.rotate_file(path, stamp)
        if result:
            rotated.append(str(result))
    return run.stamp, rotated


def _report_problem(exc, emit):
    detail = str(exc)
    record_rotation_error("raw log rotation failed", raw_line=detail)
    emit(f"ERROR: raw log rotation failed: {detail}")


def _save_problem(exc, emit):
    _report_problem(exc, emit)
    if not database.database_file_exists():
        return
    try:
        # Ошибка финальной очистки возможна уже после фиксации успешной пары.
        # Не затираем дату и метку завершённой ротации старым снимком.
        with database.report_errors(), database.write_session(database.database_path()) as connection:
            state = sqlite_activity.get_metadata_json(connection, RAW_LOG_ROTATION_STATE_KEY)
            state["lastError"] = str(exc)
            sqlite_activity.set_metadata_json(connection, RAW_LOG_ROTATION_STATE_KEY, state)
    except (OSError, StateError) as error:
        emit(f"ERROR: Cannot save log rotation status: {error}")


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
            access, error = paths().access_log, paths().error_log
            try:
                access.parent.mkdir(parents=True, exist_ok=True)
                for path in (access, error):
                    copytruncate.check_log_path(path)
                run = _recover_rotation(access, error, state)
                pre_sync_failed = _pre_sync_failed(emit)
                stamp, rotated = _rotate_pair(access, error, run, local_date)
                if run and run.local_date != local_date:
                    # Под блокировками уже проверено, что сегодня ротация запрошена.
                    # Завершение прошлой пары не заменяет новый запуск.
                    copytruncate.finish_run(access)
                    pre_sync_failed |= _pre_sync_failed(emit)
                    stamp, current = _rotate_pair(access, error, None, local_date)
                    rotated.extend(current)
                with traffic_lock(purpose="seal-access-archives"):
                    # Пустой активный журнал без нового архива допускает позднюю допись
                    # в последний .open после прежней ротации через rename.
                    seal_traffic_archives(access, include_latest=access.stat().st_size > 0)
                removed_access = raw_logs.prune_rotated_logs(access, settings.xray_access_log_retention_days())
                removed_error = raw_logs.prune_rotated_logs(error, settings.xray_error_log_retention_days())
                compact_problem = None
                try:
                    compact_traffic_archives(access, MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES)
                except OSError as exc:
                    compact_problem = str(exc)
                    record_rotation_error("access log compaction failed", raw_line=compact_problem)
                result = {
                    "lastRunDate": local_date, "lastRunAt": clock.utc_stamp(), "lastTimezone": timezone_label,
                    "lastRotatedFiles": rotated, "lastStamp": stamp,
                    "lastRemovedAccessArchives": removed_access, "lastRemovedErrorArchives": removed_error,
                }
                if compact_problem or pre_sync_failed:
                    result["lastError"] = compact_problem or "raw log rotation pre-sync failed"
                # Недоступность SQLite не должна бессрочно удерживать завершённую пару.
                try:
                    _save_state(result)
                finally:
                    copytruncate.finish_run(access)
            except (OSError, StateError) as exc:
                _save_problem(exc, emit)
                return 1
    except LockTimeout as exc:
        emit(f"ERROR: raw log rotation postponed: {exc}")
        return exc.exit_code
    except OSError as exc:
        # Вход в блокировку мог не состояться. Состояние ротации не меняем.
        _report_problem(exc, emit)
        return 1

    emit(f"Rotated raw logs: {len(rotated)} files.")
    emit(f"Pruned access archives: {removed_access}")
    emit(f"Pruned error archives: {removed_error}")
    if compact_problem:
        emit(f"ERROR: access log compaction failed: {compact_problem}")
    if pre_sync_failed:
        emit("ERROR: raw logs were rotated, but pre-sync failed (see the pre-sync error above).")
    return int(bool(compact_problem or pre_sync_failed))


def raw_log_rows() -> list[list[object]]:
    access_log, error_log = paths().access_log, paths().error_log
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
        ["Last error", state.get("lastError") or "none"],
        ["Backfill access range", raw_logs.raw_log_timestamp_range_label()],
    ]
