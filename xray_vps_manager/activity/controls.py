"""Activity control operations for parser state and limits."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import threading

from xray_vps_manager.activity import repository
from xray_vps_manager.activity import settings
from xray_vps_manager.activity import sync
from xray_vps_manager.activity.constants import DETAIL_MODE_ALL, DETAIL_MODE_OFF, DETAIL_MODES
from xray_vps_manager.core import clock, process, settings as core_settings
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import ConflictError, StateError, ValidationError
from xray_vps_manager.core.locks import activity_lock, manager_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity


def access_log_setting() -> str:
    config = repository.load_json(paths().config, {})
    return config.get("log", {}).get("access", "")


def access_log_available_for_parsing() -> bool:
    setting = access_log_setting()
    return bool(setting and setting != "none")


@contextmanager
def _settings_change(key: str, value: int | str, *, message: str = "Activity retention update failed"):
    """Блокировки уже взяты сценарием. Сбой замены файла откатывает изменения БД."""
    def restore():
        if core_settings.env_bytes() != original:
            core_settings.replace_env_if_unchanged(original, expected=updated)

    with database.report_errors(message=message), ExitStack() as commit:
        original = core_settings.env_bytes()
        env = settings.with_activity_defaults(settings.server_env_values())
        env[key] = str(value)
        updated = core_settings.env_text(env).encode()
        replacing = False
        try:
            with database.write_session() as connection:
                yield connection, env
                if threading.current_thread() is threading.main_thread():
                    commit.enter_context(process.cancellation_signals())
                replacing = True
                core_settings.replace_env_if_unchanged(updated, expected=original)
                # После успешного COMMIT отмена уже не должна возвращать старый файл.
                # Доставляем сигнал за пределами обработчика компенсации.
                commit.enter_context(process.defer_cancellation())
        except ConflictError:
            # Файл уже изменён другим писателем. Наша замена не начиналась.
            raise
        except BaseException as exc:
            if replacing:  # Возможен поздний отказ после rename или при COMMIT SQLite.
                compensate(exc, [("server.env", restore)])
            raise


@activity_lock(purpose="retention")
def change_retention(days: int, *, progress) -> tuple[int, int]:
    progress(f"Activity retention will be set to {days} days. Pruning old activity events...")
    return set_retention_days(str(days))


def set_retention_days(value: str) -> tuple[int, int]:
    """Сохраняет постоянный срок под блокировкой change_retention."""
    days = settings.parse_retention_days(value)
    with _settings_change("ACTIVITY_RETENTION_DAYS", days) as (connection, env):
        metadata = sqlite_activity.get_source_metadata(connection)
        metadata.update(retentionDays=days, enabled=settings.activity_enabled(env))
        display_tz = clock.manager_timezone(env).tz
        removed = repository.prune_activity(
            metadata, days, clock.today(display_tz), clock.utc_now_seconds(), force=True,
            connection=connection, display_tz=display_tz,
        )
        repository.save_source_metadata(connection, metadata)
    return days, removed


def set_counter_retention_days(value: str) -> tuple[int, int]:
    try:
        days = settings.parse_retention_days(value)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc
    with (
        manager_lock(purpose="counter-retention"),
        activity_lock(purpose="counter-retention"),
        _settings_change("ACTIVITY_COUNTER_RETENTION_DAYS", days) as (connection, env),
    ):
        removed = repository.prune_client_counters(
            connection, clock.utc_now_seconds(), days, clock.manager_timezone(env).tz,
        )
    return days, removed


def _set_env_value(key: str, value: str) -> None:
    env = settings.with_activity_defaults(settings.server_env_values())
    env[key] = value
    settings.write_server_env(env)


@activity_lock(purpose="alert-retention")
def set_alert_retention_days(value: str) -> tuple[int, int]:
    days = settings.parse_retention_days(value)
    with _settings_change("ACTIVITY_ALERT_RETENTION_DAYS", days) as (connection, env):
        cutoff = repository.retention_cutoff(days, clock.manager_timezone(env).tz)
        removed = repository.prune_alerts_for_write(cutoff, strict=True, connection=connection)
    return days, removed


@activity_lock(purpose="alert-detection")
def set_alert_detection_enabled(value: bool) -> bool:
    _set_env_value("ACTIVITY_ALERTS_ENABLED", "true" if value else "false")
    return value


@activity_lock(purpose="error-retention")
def set_xray_error_event_retention_days(value: str) -> tuple[int, int]:
    days = settings.parse_retention_days(value)
    with _settings_change("XRAY_ERROR_EVENT_RETENTION_DAYS", days) as (connection, env):
        cutoff = repository.retention_cutoff(days, clock.manager_timezone(env).tz)
        removed = repository.prune_xray_errors_for_write(cutoff, strict=True, connection=connection)
    return days, removed


@activity_lock(purpose="raw-log-retention")
def set_raw_log_retention_days(kind: str, value: str) -> int:
    days = settings.parse_retention_days(value)
    if kind == "access":
        _set_env_value("XRAY_ACCESS_LOG_RETENTION_DAYS", str(days))
        return days
    if kind == "error":
        _set_env_value("XRAY_ERROR_LOG_RETENTION_DAYS", str(days))
        return days
    raise ValueError("Raw log kind must be access or error.")


def set_raw_log_rotate_time(value: str) -> str:
    parsed = str(value or "").strip()
    if settings.raw_log_rotate_time({"XRAY_RAW_LOG_ROTATE_TIME": parsed}) != parsed:
        raise ValueError("Rotate time must be in HH:MM format.")
    _set_env_value("XRAY_RAW_LOG_ROTATE_TIME", parsed)
    return parsed


@activity_lock(purpose="risk-limits")
def risk_limits(*values, progress=None):
    if values:
        try:
            set_risk_limits(*values)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        if progress:
            progress("Activity suspicious limits updated.")
    return risk_limit_rows()


def set_risk_limits(
    burst_events: str,
    burst_window_minutes: str,
    unique_hosts: str,
    unique_ports: str,
) -> dict[str, int]:
    values = settings.risk_limit_env_values(burst_events, burst_window_minutes, unique_hosts, unique_ports)
    env = settings.with_activity_defaults(settings.server_env_values())
    for key, value in values.items():
        env[key] = str(value)
    settings.write_server_env(env)
    return settings.risk_limits(env)


def risk_limit_rows() -> list[list[object]]:
    limits = settings.risk_limits()
    return [
        ["Burst events", limits["burstEvents"]],
        ["Burst window", f"{limits['burstWindowMinutes']} minutes"],
        ["Unique hosts", limits["uniqueHosts"]],
        ["Unique ports", limits["uniquePorts"]],
    ]


def set_detail_mode_locked(mode: str) -> bool:
    """Под manager.lock → activity.lock меняет режим и возвращает признак инициализации позиции."""
    if mode not in DETAIL_MODES:
        raise ValidationError("Detail mode must be one of: off, all, selected.")
    enabled = mode != DETAIL_MODE_OFF
    message = "Activity enable failed" if mode == DETAIL_MODE_ALL else "Activity detail mode update failed"
    initialized = False
    start_at_end = mode == DETAIL_MODE_ALL and sync.drain_before_replacement()
    with _settings_change(
        "ACTIVITY_LOGGING_ENABLED", "true" if enabled else "false", message=message,
    ) as (connection, env):
        sqlite_activity.set_detail_mode(connection, mode)
        if mode == DETAIL_MODE_ALL:
            try:
                initialized = sync.initialize_access_offset(connection, start_at_end=start_at_end)
            except OSError as exc:
                raise StateError(f"Cannot read access log position: {exc}") from exc
        metadata = sqlite_activity.get_source_metadata(connection)
        metadata.update(enabled=enabled, retentionDays=settings.retention_days(env))
        repository.save_source_metadata(connection, metadata)
    return initialized


@manager_lock(purpose="enable")
@activity_lock(purpose="enable")
def enable_activity() -> list[str]:
    repository.ensure_dirs()
    initialized = set_detail_mode_locked(DETAIL_MODE_ALL)
    messages = ["Activity log parsing enabled."]
    if initialized:
        messages.append("Collection starts from the current access.log position; older access log lines are not imported.")
    else:
        messages.append("Collection continues from the saved access.log position.")
    if not access_log_available_for_parsing():
        messages.append("WARN: Xray access log is not configured. Parser is enabled, but no events will be collected until access log exists.")
    return messages


@manager_lock(purpose="disable")
@activity_lock(purpose="disable")
def disable_activity() -> list[str]:
    set_detail_mode_locked(DETAIL_MODE_OFF)
    return [
        "Detailed activity logging disabled.",
        "Alert-log, lightweight counters, and Xray access log config were not changed. Existing activity logs were kept.",
    ]
