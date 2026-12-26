"""Manual detailed activity backfill from raw Xray access logs."""

from __future__ import annotations

import gzip
from collections.abc import Iterable
from datetime import date
from pathlib import Path
from typing import Any

from xray_vps_manager.activity import bypass as activity_bypass
from xray_vps_manager.activity import clients as activity_clients
from xray_vps_manager.activity import settings
from xray_vps_manager.core import clock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.db.repositories import bypass as sqlite_bypass
from xray_vps_manager.db.repositories import clients as sqlite_clients
from xray_vps_manager.xray.accesslog import parse_access_line


def access_log_files(path: Path | None = None) -> list[Path]:
    path = path or paths().access_log
    files = []
    if path.exists():
        files.append(path)
    if path.parent.exists():
        files.extend(sorted(item for item in path.parent.glob(f"{path.name}.*") if item.is_file()))
    return files


def _open_text(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("rt", encoding="utf-8", errors="replace")


def _event_in_range(event: dict[str, Any], start: date, end: date) -> bool:
    event_day = str(event.get("time") or "")[:10]
    try:
        parsed = date.fromisoformat(event_day)
    except ValueError:
        return False
    return start <= parsed <= end


def _retention_start(today: date | None = None) -> date:
    from datetime import timedelta

    current = today or clock.today_utc_date()
    return current - timedelta(days=settings.retention_days() - 1)


def _event_before_retention(event: dict[str, Any], retention_start: date) -> bool:
    event_day = str(event.get("time") or "")[:10]
    try:
        parsed = date.fromisoformat(event_day)
    except ValueError:
        return True
    return parsed < retention_start


def iter_backfill_events(
    files: Iterable[Path],
    clients: dict,
    *,
    client_name: str,
    start: date,
    end: date,
    scan_stats: list[dict[str, Any]] | None = None,
):
    for path in files:
        file_stats: dict[str, Any] = {
            "file": str(path),
            "rawLines": 0,
            "parsedEvents": 0,
            "matchedEvents": 0,
        }
        if scan_stats is not None:
            scan_stats.append(file_stats)
        try:
            with _open_text(path) as handle:
                for line in handle:
                    file_stats["rawLines"] += 1
                    record = parse_access_line(line, preserve_format=True)
                    event = activity_clients.activity_event(record, clients)
                    if not event:
                        continue
                    file_stats["parsedEvents"] += 1
                    if client_name != "all" and event.get("client") != client_name:
                        continue
                    if not _event_in_range(event, start, end):
                        continue
                    file_stats["matchedEvents"] += 1
                    yield path, event
        except OSError as exc:
            file_stats["error"] = str(exc)
            continue


def run_backfill(
    clients: dict,
    *,
    client_name: str,
    start: date,
    end: date,
    apply: bool = False,
) -> dict[str, Any]:
    files = access_log_files()
    stats: dict[str, Any] = {
        "target": client_name,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "files": [str(path) for path in files],
        "rawLines": 0,
        "parsedEvents": 0,
        "matched": 0,
        "inserted": 0,
        "duplicates": 0,
        "unknownClients": 0,
        "retentionSkipped": 0,
        "risks": {},
        "clients": {},
        "fileStats": [],
    }
    if not files:
        return stats

    with database.session(database.database_path()) as connection:
        known_client_names = set(sqlite_clients.list_clients(connection))
        retention_start = _retention_start()
        file_stats: list[dict[str, Any]] = []
        config = activity_bypass.load_config()
        enabled_bypass_routes = sqlite_bypass.list_enabled_routes(connection)
        if apply:
            # Начинаем запись при первом подходящем событии, после чтения архива.
            database.enable_wal(connection)
        with database.transaction(connection):
            for _path, event in iter_backfill_events(
                files,
                clients,
                client_name=client_name,
                start=start,
                end=end,
                scan_stats=file_stats,
            ):
                activity_bypass.append_bypass_risk(event, config=config, enabled_routes=enabled_bypass_routes, record_tag=False)
                stats["matched"] += 1
                stats["clients"][event.get("client") or ""] = stats["clients"].get(event.get("client") or "", 0) + 1
                for risk in event.get("risks", []):
                    stats["risks"][risk] = stats["risks"].get(risk, 0) + 1
                if _event_before_retention(event, retention_start):
                    stats["retentionSkipped"] += 1
                    continue
                if event.get("client") not in known_client_names:
                    stats["unknownClients"] += 1
                    continue
                if sqlite_activity.event_exists(connection, event):
                    stats["duplicates"] += 1
                    continue
                if apply:
                    sqlite_activity.add_event(connection, event)
                    stats["inserted"] += 1
        stats["fileStats"] = file_stats
        stats["rawLines"] = sum(int(item.get("rawLines") or 0) for item in file_stats)
        stats["parsedEvents"] = sum(int(item.get("parsedEvents") or 0) for item in file_stats)
    return stats
