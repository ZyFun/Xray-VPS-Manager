"""Чтение снимка трафика SQLite и расчёт пропусков сохранённой истории."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any

HISTORY_RETENTION_MONTHS = 6


def traffic_clients(db: dict | None) -> dict:
    if not isinstance(db, dict):
        return {}
    clients = db.get("clients", {})
    return clients if isinstance(clients, dict) else {}


def traffic_entry(db: dict | None, name: str) -> dict:
    entry = traffic_clients(db).get(name, {})
    return entry if isinstance(entry, dict) else {}


def traffic_credentials(db: dict | None) -> dict:
    if not isinstance(db, dict):
        return {}
    credentials = db.get("credentials", {})
    return credentials if isinstance(credentials, dict) else {}


def credential_traffic_entries(db: dict | None, name: str) -> dict:
    entries = traffic_credentials(db).get(name, {})
    return entries if isinstance(entries, dict) else {}


def credential_traffic_entry(db: dict | None, name: str, connection_tag: str) -> dict:
    entry = credential_traffic_entries(db, name).get(connection_tag, {})
    return entry if isinstance(entry, dict) else {}


def traffic_bucket_totals(bucket: dict | None) -> tuple[int, int]:
    if not isinstance(bucket, dict):
        return 0, 0
    return int(bucket.get("incoming", 0) or 0), int(bucket.get("outgoing", 0) or 0)


@dataclass(frozen=True)
class RetainedHistoryGap:
    name: str
    missing_incoming: int
    missing_outgoing: int
    total_incoming: int
    total_outgoing: int
    history_incoming: int
    history_outgoing: int

    @property
    def missing_total(self) -> int:
        return self.missing_incoming + self.missing_outgoing


def parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def client_created_date(entry: dict[str, Any]) -> date | None:
    parsed = parse_timestamp(entry.get("created") or entry.get("created_at"))
    return parsed.date() if parsed else None


def history_totals(entry: dict[str, Any], cutoff_date: date | None = None) -> tuple[int, int]:
    history = entry.get("history", {})
    if not isinstance(history, dict):
        return 0, 0
    incoming = 0
    outgoing = 0
    for day_key, hours in history.items():
        if cutoff_date is not None:
            try:
                if date.fromisoformat(str(day_key)) < cutoff_date:
                    continue
            except ValueError:
                continue
        if not isinstance(hours, dict):
            continue
        for bucket in hours.values():
            bucket_in, bucket_out = traffic_bucket_totals(bucket)
            incoming += bucket_in
            outgoing += bucket_out
    return incoming, outgoing


def retained_history_gap(
    name: str,
    traffic_entry: dict[str, Any],
    client_entry: dict[str, Any],
    cutoff_date: date,
) -> RetainedHistoryGap | None:
    created = client_created_date(client_entry)
    if created is None or created < cutoff_date:
        return None

    total_in = int(traffic_entry.get("incoming") or 0)
    total_out = int(traffic_entry.get("outgoing") or 0)
    history_in, history_out = history_totals(traffic_entry, cutoff_date=cutoff_date)
    missing_in = max(0, total_in - history_in)
    missing_out = max(0, total_out - history_out)
    if missing_in <= 0 and missing_out <= 0:
        return None
    return RetainedHistoryGap(
        name=name,
        missing_incoming=missing_in,
        missing_outgoing=missing_out,
        total_incoming=total_in,
        total_outgoing=total_out,
        history_incoming=history_in,
        history_outgoing=history_out,
    )


def repair_bucket_time(entry: dict[str, Any], bucket_time: datetime) -> datetime:
    parsed = parse_timestamp(entry.get("updated") or entry.get("lastOnline") or entry.get("lastAccepted"))
    if parsed is None:
        return bucket_time
    return parsed.astimezone(bucket_time.tzinfo)
