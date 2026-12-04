"""Traffic history aggregation helpers."""

from __future__ import annotations

from calendar import monthrange
from collections.abc import Container
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Callable

from xray_vps_manager.core.clock import iter_dates

HISTORY_RETENTION_MONTHS = 6
TrafficFormatter = Callable[[int], str]


@dataclass
class HistoryChanges:
    """Изменения часовых бакетов истории за один прогон `xray-traffic-sync` (VIREI-247).

    В базу прогон пишет только эти дельты и обрезку истории старше `cutoff`, а не всю историю заново.
    Ключи — `(клиент, дата, час)` и `(клиент, connection, дата, час)`, значения — `[incoming, outgoing]`.
    """

    cutoff: date
    clients: dict[tuple[str, str, int], list[int]] = field(default_factory=dict)
    credentials: dict[tuple[str, str, str, int], list[int]] = field(default_factory=dict)

    def add_client(self, name: str, bucket_time: datetime, incoming: int, outgoing: int) -> None:
        add_bucket_delta(self.clients, (name, *history_bucket_key(bucket_time)), incoming, outgoing)

    def add_credential(
        self,
        name: str,
        connection_tag: str,
        bucket_time: datetime,
        incoming: int,
        outgoing: int,
    ) -> None:
        add_bucket_delta(
            self.credentials,
            (name, connection_tag, *history_bucket_key(bucket_time)),
            incoming,
            outgoing,
        )

    def for_owners(self, clients: Container[str], credentials: Container[tuple[str, str]]) -> HistoryChanges:
        """Оставить дельты записей, присутствующих в итогах прогона."""
        return HistoryChanges(
            self.cutoff,
            {key: value for key, value in self.clients.items() if key[0] in clients},
            {key: value for key, value in self.credentials.items() if key[:2] in credentials},
        )


def history_bucket_key(bucket_time: datetime) -> tuple[str, int]:
    return bucket_time.strftime("%Y-%m-%d"), int(bucket_time.strftime("%H"))


def add_bucket_delta(deltas: dict, key: tuple, incoming: int, outgoing: int) -> None:
    incoming = int(incoming or 0)
    outgoing = int(outgoing or 0)
    if incoming <= 0 and outgoing <= 0:
        return
    totals = deltas.setdefault(key, [0, 0])
    totals[0] += incoming
    totals[1] += outgoing


def add_history_delta(
    entry: dict,
    bucket_time: datetime,
    incoming: int,
    outgoing: int,
    *,
    repair: bool = False,
) -> None:
    """Добавить дельту в снимок истории. При восстановлении допустимы пустые значения."""
    if not repair and incoming <= 0 and outgoing <= 0:
        return
    history = entry.setdefault("history", {})
    if repair and not isinstance(history, dict):
        history = entry["history"] = {}
    day_key, hour = history_bucket_key(bucket_time)
    bucket = history.setdefault(day_key, {}).setdefault(f"{hour:02d}", {"incoming": 0, "outgoing": 0})
    for direction, delta in (("incoming", incoming), ("outgoing", outgoing)):
        previous = bucket.get(direction, 0)
        if repair:
            bucket[direction] = int(previous or 0) + int(delta or 0)
        else:
            bucket[direction] = int(previous) + delta


def month_bounds(month_key: str, today: date | None = None) -> tuple[date, date]:
    year, month = (int(part, 10) for part in month_key.split("-", 1))
    start = date(year, month, 1)
    end = date(year, month, monthrange(year, month)[1])
    if today and start <= today <= end:
        end = today
    return start, end


def traffic_bucket_totals(bucket: dict | None) -> tuple[int, int]:
    if not isinstance(bucket, dict):
        return 0, 0
    return int(bucket.get("incoming", 0) or 0), int(bucket.get("outgoing", 0) or 0)


def history_for_entry(entry: dict | None) -> dict:
    if not isinstance(entry, dict):
        return {}
    history = entry.get("history", {})
    return history if isinstance(history, dict) else {}


def day_total(entry: dict | None, day: date) -> tuple[int, int]:
    return traffic_day_total(entry, day.isoformat())


def traffic_day_total(entry: dict | None, day_key: str) -> tuple[int, int]:
    hours = history_for_entry(entry).get(day_key, {})
    if not isinstance(hours, dict):
        return 0, 0
    incoming = 0
    outgoing = 0
    for bucket in hours.values():
        bucket_in, bucket_out = traffic_bucket_totals(bucket)
        incoming += bucket_in
        outgoing += bucket_out
    return incoming, outgoing


def day_hour_totals(entry: dict | None, day: date, formatter: TrafficFormatter) -> list[list[str]]:
    hours = history_for_entry(entry).get(day.isoformat(), {})
    if not isinstance(hours, dict):
        hours = {}
    rows = []
    total_in = 0
    total_out = 0
    for hour in range(24):
        incoming, outgoing = traffic_bucket_totals(hours.get(f"{hour:02d}", {}))
        total_in += incoming
        total_out += outgoing
        rows.append([f"{hour:02d}:00", formatter(incoming), formatter(outgoing), formatter(incoming + outgoing)])
    rows.append(["TOTAL", formatter(total_in), formatter(total_out), formatter(total_in + total_out)])
    return rows


def period_day_rows(entry: dict | None, start: date, end: date, formatter: TrafficFormatter) -> list[list[str]]:
    rows = []
    total_in = 0
    total_out = 0
    for day in iter_dates(start, end):
        incoming, outgoing = day_total(entry, day)
        total_in += incoming
        total_out += outgoing
        rows.append([day.isoformat(), formatter(incoming), formatter(outgoing), formatter(incoming + outgoing)])
    rows.append(["TOTAL", formatter(total_in), formatter(total_out), formatter(total_in + total_out)])
    return rows


def period_total(entry: dict | None, start: date, end: date) -> tuple[int, int]:
    incoming = 0
    outgoing = 0
    for day in iter_dates(start, end):
        day_in, day_out = day_total(entry, day)
        incoming += day_in
        outgoing += day_out
    return incoming, outgoing


def month_total(entry: dict | None, month_key: str, today: date | None = None) -> tuple[int, int]:
    start, end = month_bounds(month_key, today=today)
    return period_total(entry, start, end)


def all_time_total(entry: dict | None) -> tuple[int, int]:
    if not isinstance(entry, dict):
        return 0, 0
    return int(entry.get("incoming", 0) or 0), int(entry.get("outgoing", 0) or 0)
