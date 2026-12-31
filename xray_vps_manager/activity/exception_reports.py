"""Activity exception management and exception candidate reports."""

from __future__ import annotations

from xray_vps_manager.activity import exceptions as activity_exceptions
from xray_vps_manager.activity import repository as activity_repository


# Прежние точки входа команд. Транзакциями владеет фасад исключений.
add_exception = activity_exceptions.add_exception
delete_exception = activity_exceptions.delete_exception
delete_all_exceptions = activity_exceptions.delete_all_exceptions


def list_exception_rows() -> list[dict]:
    db = activity_exceptions.load_activity_exceptions_for_read()
    return sorted(db.get("items", []), key=lambda item: item.get("value", ""))


def exception_candidate_rows(days_value: str = "7") -> list[dict]:
    exceptions = activity_exceptions.exception_items_for_read()
    candidates = {}
    for event, risks in activity_repository.candidate_events_for_read(days_value):
        if activity_exceptions.event_exception(event, exceptions):
            continue
        name = event["client"]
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
        # Например, SMTP и GeoIP описывают одни и те же обращения.
        count = max(risks.values())
        row["events"] += count
        row["clients"][name] = row["clients"].get(name, 0) + count
        for risk, hits in risks.items():
            row["risks"][risk] = row["risks"].get(risk, 0) + hits
        if event.get("port"):
            port = str(event.get("port"))
            row["ports"][port] = row["ports"].get(port, 0) + count
        if event.get("time", "") > row["lastSeen"]:
            row["lastSeen"] = event.get("time", "")
            row["sampleTarget"] = event.get("target") or host
    return sorted(candidates.values(), key=lambda row: (row["events"], row["value"]), reverse=True)
