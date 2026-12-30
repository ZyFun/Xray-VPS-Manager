"""Сценарии активности, которым нужна одна блокировка на всю операцию.

Общие функции чтения и записи остаются без блокировки. Они нужны также
внутри sync, ротации и других сценариев, уже владеющих activity.lock.
"""

from datetime import timedelta

from xray_vps_manager.activity import (
    backfill, blocklist, bypass, client_reports, controls, exception_reports, geoip,
    raw_logs, repository, rotation, settings, status, sync,
)
from xray_vps_manager.activity.constants import DETAIL_MODE_ALL, DETAIL_MODE_OFF
from xray_vps_manager.core import clock
from xray_vps_manager.core.errors import StateError, ValidationError
from xray_vps_manager.core.locks import activity_lock


# Отдельные точки входа для готовых отчётов. Декоратор создаёт новый
# контекст при каждом вызове и освобождает его до вывода результата.
status_rows = activity_lock(purpose="status")(status.status_rows)
client_report = activity_lock(purpose="client")(client_reports.client_report)
suspicious_report = activity_lock(purpose="suspicious")(client_reports.suspicious_report)
geoip_risk_details = activity_lock(purpose="geoip-risks")(client_reports.geoip_risk_details)
available_geoip_codes = activity_lock(purpose="geo-list")(geoip.available_geoip_codes)
bypass_status = activity_lock(purpose="bypass-status")(bypass.status_rows)
bypass_events = activity_lock(purpose="bypass-events")(bypass.event_rows)
alert_events = activity_lock(purpose="alerts")(repository.alert_events_for_read)
error_event = activity_lock(purpose="error-detail")(repository.xray_error_event_for_read)
raw_log_rows = activity_lock(purpose="raw-logs")(rotation.raw_log_rows)
raw_log_archive_rows = activity_lock(purpose="raw-log-archives")(raw_logs.raw_log_archive_rows)
list_block_rows = activity_lock(purpose="blocklist")(blocklist.list_block_rows)
block_stats_rows = activity_lock(purpose="block-stats")(blocklist.block_stats_rows)
list_exception_rows = activity_lock(purpose="exceptions")(exception_reports.list_exception_rows)
exception_candidate_rows = activity_lock(purpose="exception-candidates")(exception_reports.exception_candidate_rows)
add_exception = activity_lock(purpose="exception-add")(exception_reports.add_exception)
delete_exception = activity_lock(purpose="exception-delete")(exception_reports.delete_exception)
delete_all_exceptions = activity_lock(purpose="exception-delete-all")(exception_reports.delete_all_exceptions)

alerts_enabled = activity_lock(purpose="alert-detection")(settings.alerts_enabled)
retention_days = activity_lock(purpose="retention")(settings.retention_days)
alert_retention_days = activity_lock(purpose="alert-retention")(settings.alert_retention_days)
counter_retention_days = activity_lock(purpose="counter-retention")(settings.counter_retention_days)
error_retention_days = activity_lock(purpose="error-retention")(settings.xray_error_event_retention_days)
raw_log_rotate_time = activity_lock(purpose="raw-log-rotate-time")(settings.raw_log_rotate_time)


@activity_lock(purpose="raw-log-retention")
def raw_log_retention(kind):
    if kind == "access":
        return settings.xray_access_log_retention_days()
    return settings.xray_error_log_retention_days()


@activity_lock(purpose="retention-overview")
def retention_overview():
    return (
        settings.retention_days(), settings.alert_retention_days(), settings.counter_retention_days(),
        settings.xray_error_event_retention_days(),
        settings.xray_access_log_retention_days(), settings.xray_error_log_retention_days(),
    )


@activity_lock(purpose="block-candidates")
def block_candidate_report(client_name: str, days_value: str = "7", region: str = ""):
    region = blocklist.candidate_region(region)
    return region, blocklist.block_candidate_rows(client_name, days_value, region)


def block_candidate_rows(client_name: str, days_value: str = "7", region: str = "") -> list[dict]:
    return block_candidate_report(client_name, days_value, region)[1]


@activity_lock(purpose="geoip-status")
def geoip_status():
    return settings.xray_geoip_warning_code(), settings.alerts_enabled()


@activity_lock(purpose="backfill")
def backfill_activity(client_name, start, end, *, apply):
    clients = sync.known_clients()
    if client_name != "all" and not any(item.get("client") == client_name for item in clients.values()):
        raise ValidationError(f"Unknown client in active config/client db: {client_name}")
    return backfill.run_backfill(clients, client_name=client_name, start=start, end=end, apply=apply)


def _detail_status():
    try:
        return repository.detail_capture_status_for_read(legacy_enabled=settings.activity_enabled())
    except Exception as exc:
        raise StateError(str(exc)) from exc


@activity_lock(purpose="detail-mode")
def detail_status():
    return _detail_status(), settings.activity_enabled(), settings.alerts_enabled()


@activity_lock(purpose="detail-mode")
def change_detail_mode(normalized):
    if normalized == DETAIL_MODE_ALL:
        controls.enable_all_locked()
        return DETAIL_MODE_ALL
    try:
        mode = repository.set_detail_mode_for_write(normalized)
    except Exception as exc:
        raise StateError(str(exc)) from exc
    controls.set_enabled(mode != DETAIL_MODE_OFF)
    return mode


@activity_lock(purpose="detail-clients")
def selected_clients():
    return _detail_status().get("selectedClients") or []


@activity_lock(purpose="detail-clients")
def set_detail_clients(names):
    try:
        repository.set_detail_clients_for_write(names)
    except Exception as exc:
        raise StateError(str(exc)) from exc


@activity_lock(purpose="counters")
def counters(bucket_type, limit, client_name=None, days=None):
    start = end = None
    if days:
        today = clock.today(clock.manager_timezone().tz)
        start = (today - timedelta(days=max(1, days) - 1)).isoformat()
        end = (today + timedelta(days=1)).isoformat()
    return repository.client_counters_for_read(
        bucket_type=bucket_type, client_name=client_name or None, start=start, end=end, limit=limit,
    )


@activity_lock(purpose="errors")
def error_events(limit, level=None, days=None):
    if days is None:
        return repository.xray_error_events_for_read(level=level or None, limit=limit)
    display_tz = clock.manager_timezone().tz
    start, end = clock.date_range_from_days(days, display_tz)
    start_iso, end_iso = repository.sqlite_date_bounds(start, end, display_tz)
    return repository.xray_error_events_for_read(
        level=level or None, start=start_iso, end=end_iso, limit=limit,
    )
