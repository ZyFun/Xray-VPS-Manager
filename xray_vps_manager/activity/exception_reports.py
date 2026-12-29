"""Activity exception management and exception candidate reports."""

from __future__ import annotations

from xray_vps_manager.activity import exceptions as activity_exceptions
from xray_vps_manager.activity import repository as activity_repository
from xray_vps_manager.activity import reports as activity_reports
from xray_vps_manager.core import clock


def iter_events(name, start, end, display_tz=None):
    yield from activity_repository.iter_events_for_read(name, start, end, clock.parse_time, display_tz=display_tz)


# Прежние точки входа команд. Транзакциями владеет фасад исключений.
add_exception = activity_exceptions.add_exception
delete_exception = activity_exceptions.delete_exception
delete_all_exceptions = activity_exceptions.delete_all_exceptions


def list_exception_rows() -> list[dict]:
    db = activity_exceptions.load_activity_exceptions_for_read()
    return sorted(db.get("items", []), key=lambda item: item.get("value", ""))


def exception_candidate_rows(days_value: str = "7") -> list[dict]:
    days = int(days_value or "7", 10)
    display_tz = clock.manager_timezone().tz
    start, end = clock.date_range_from_days(days, display_tz)
    clients = activity_client_names_for_reports(start, end, display_tz)
    exceptions = activity_exceptions.exception_items_for_read()
    candidates = {}
    for name in sorted(clients):
        for event in iter_events(name, start, end, display_tz):
            if activity_exceptions.event_exception(event, exceptions):
                continue
            risks = activity_reports.risk_names_for_event(event)
            if not risks:
                continue
            host = event.get("host") or ""
            if not host:
                continue
            try:
                value, kind = activity_exceptions.classify_exception_value(host, fatal=False)
            except ValueError:
                continue
            row = candidates.setdefault(
                value,
                {
                    "value": value,
                    "kind": kind,
                    "events": 0,
                    "clients": {},
                    "risks": {},
                    "ports": {},
                    "lastSeen": "",
                    "sampleTarget": event.get("target") or host,
                },
            )
            row["events"] += 1
            row["clients"][name] = row["clients"].get(name, 0) + 1
            for risk in risks:
                row["risks"][risk] = row["risks"].get(risk, 0) + 1
            if event.get("port"):
                port = str(event.get("port"))
                row["ports"][port] = row["ports"].get(port, 0) + 1
            if event.get("time", "") > row["lastSeen"]:
                row["lastSeen"] = event.get("time", "")
                row["sampleTarget"] = event.get("target") or host
    return sorted(candidates.values(), key=lambda row: (row["events"], row["value"]), reverse=True)


def activity_client_names_for_reports(start=None, end=None, display_tz=None):
    return {name: {} for name in activity_repository.event_client_names_for_read(start, end, display_tz=display_tz)}
