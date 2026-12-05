"""Traffic total/history consistency helpers."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from xray_vps_manager.db.traffic_snapshot import (
    RetainedHistoryGap, client_created_date, history_totals, parse_timestamp, repair_bucket_time, retained_history_gap,
)
from xray_vps_manager.traffic.history import HistoryChanges, add_history_delta


def retained_history_gaps(
    traffic_db: dict[str, Any],
    client_entries: dict[str, Any],
    cutoff_date: date,
) -> list[RetainedHistoryGap]:
    traffic_clients = traffic_db.get("clients", {})
    if not isinstance(traffic_clients, dict):
        return []
    gaps = []
    for name, entry in traffic_clients.items():
        if not isinstance(entry, dict):
            continue
        client_entry = client_entries.get(name, {})
        if not isinstance(client_entry, dict):
            continue
        gap = retained_history_gap(str(name), entry, client_entry, cutoff_date)
        if gap:
            gaps.append(gap)
    return gaps


def repair_retained_history_gaps(
    traffic_db: dict[str, Any],
    client_entries: dict[str, Any],
    cutoff_date: date,
    bucket_time: datetime,
    history_changes: HistoryChanges | None = None,
) -> list[RetainedHistoryGap]:
    repaired = retained_history_gaps(traffic_db, client_entries, cutoff_date)
    traffic_clients = traffic_db.get("clients", {})
    if not isinstance(traffic_clients, dict):
        return []
    for gap in repaired:
        entry = traffic_clients.get(gap.name, {})
        if not isinstance(entry, dict):
            continue
        repair_time = repair_bucket_time(entry, bucket_time)
        add_history_delta(entry, repair_time, gap.missing_incoming, gap.missing_outgoing, repair=True)
        if history_changes is not None:
            history_changes.add_client(gap.name, repair_time, gap.missing_incoming, gap.missing_outgoing)
    return repaired
