"""Manual detailed activity backfill from raw Xray access logs."""

from __future__ import annotations

import gzip
from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from datetime import date, tzinfo
from pathlib import Path
from typing import Any

from xray_vps_manager.activity import bypass as activity_bypass
from xray_vps_manager.activity import clients as activity_clients
from xray_vps_manager.activity import raw_logs
from xray_vps_manager.activity import settings
from xray_vps_manager.core import clock
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.db.repositories import bypass as sqlite_bypass
from xray_vps_manager.db.repositories import clients as sqlite_clients
from xray_vps_manager.xray.accesslog import AccessEvent, parse_access_line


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


def _event_day(event: dict[str, Any], display_tz: tzinfo) -> date | None:
    moment = clock.parse_time(event.get("time"))
    return moment.astimezone(display_tz).date() if moment else None


def _event_before_retention(event: dict[str, Any], retention_start: date, display_tz: tzinfo) -> bool:
    day = _event_day(event, display_tz)
    return day is None or day < retention_start


def iter_backfill_events(
    files: Iterable[Path],
    clients: dict,
    *,
    client_name: str,
    start: date,
    end: date,
    display_tz: tzinfo | None = None,
    scan_stats: list[dict[str, Any]] | None = None,
    with_record: bool = False,
):
    display_tz = display_tz or clock.manager_timezone().tz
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
                    day = _event_day(event, display_tz)
                    if day is None or not start <= day <= end:
                        continue
                    file_stats["matchedEvents"] += 1
                    yield (path, event, record) if with_record else (path, event)
        except OSError as exc:
            file_stats["error"] = str(exc)
            continue


type _Key = tuple[str, str, str]  # цель, источник, выход
type _History = tuple[str, str, str, str, str]  # ключ, статус и вход


def _previous_key(record: AccessEvent) -> _History | None:
    """Исключение только для формы, которую мог породить прежний парсер."""
    previous = record.previous_route
    if previous is None:
        return None
    # Вход и статус уточняют старый ключ, чтобы не принять
    # обычное обращение к этому адресу за дубль.
    return previous.target, previous.source, previous.outbound, record.status, previous.inbound


def _history_source(source: str) -> str:
    # До B7.2 в БД попадало всё до первого буквального пробела,
    # в том числе from и следующие за адресом поля через табуляцию.
    parts = source.split(maxsplit=2)
    if len(parts) > 1:
        if parts[0] == "from" and ":" in parts[1]:
            return parts[1]
        # Адрес заканчивается на любом пробельном символе. Следующим
        # мог быть даже фрагмент тега, когда статуса и цели нет.
        if " " not in source and ":" in parts[0]:
            return parts[0]
    return source


def _missing_positions(
    candidates: dict[int, _Key], history: list[_History], aliases: dict[int, list[_History]],
) -> list[int]:
    """Одна группа (секунда, клиент). Порядок кандидатов — порядок чтения."""
    if not history:
        return list(candidates)

    free = Counter((target, _history_source(source), out, status, inbound)
                   for target, source, out, status, inbound in history)
    by_key = defaultdict(list)
    for row in free:
        by_key[row[:3]].append(row)

    # Точные совпадения закрепляем до рассмотрения неполных записей
    # и старых ключей. Они могут относиться даже к другой цели.
    options = {}
    pending = []
    for seq, key in candidates.items():
        if key in by_key:
            options[seq] = by_key[key]
            continue
        target, source, outbound = key
        choices = [row for row in aliases.get(seq, ()) if row in free]
        for partial in ((target, source, ""), (target, "", outbound), (target, "", "")):
            choices.extend(by_key.get(partial, ()))
        pending.append((seq, choices))
    options.update(pending)

    # Можно сменить назначение старой строки, но нельзя вытеснить
    # более раннее событие или отдать его единственную точную пару.
    assigned: dict[_History, set[int]] = defaultdict(set)
    owners: dict[int, _History] = {}
    missing = []
    for seq in options:
        queue = deque([seq])
        previous = {}
        while queue:
            current = queue.popleft()
            for slot in options[current]:
                if slot in previous:
                    continue
                previous[slot] = current
                if free[slot]:
                    break
                queue.extend(assigned.get(slot, ()))
            else:
                continue
            free[slot] -= 1
            while True:
                current = previous[slot]
                if len(options[current]) > 1:
                    assigned[slot].add(current)
                old = owners.get(current)
                owners[current] = slot
                if old is None:
                    break
                slot = old
                assigned[slot].remove(current)
            break
        else:
            missing.append(seq)
    return missing


def run_backfill(
    clients: dict,
    *,
    client_name: str,
    start: date,
    end: date,
    apply: bool = False,
) -> dict[str, Any]:
    # Проверка стабильности ротации и очереди едина для просмотра и импорта.
    if next(raw_logs.activity_archives(paths().access_log), None) is not None:
        raise StateError("Pending activity archives. Run xray-activity sync before backfill.")
    files = access_log_files()
    display_tz, label = clock.activity_display_timezone(period=(start, end))
    stats: dict[str, Any] = {
        "target": client_name,
        "timezoneLabel": label,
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

    with (
        database.report_errors(message="Activity backfill failed"),
        database.session(database.database_path()) as connection,
    ):
        known_client_names = set(sqlite_clients.list_clients(connection))
        retention_start, _ = clock.date_range_from_days(settings.retention_days(), display_tz)
        file_stats: list[dict[str, Any]] = []
        config = activity_bypass.load_config()
        enabled_bypass_routes = sqlite_bypass.list_enabled_routes(connection)
        with database.transaction(connection):
            # Временные данные живут только до закрытия этого соединения.
            sqlite_activity.prepare_backfill(connection)
            for _path, event, record in iter_backfill_events(
                files,
                clients,
                client_name=client_name,
                start=start,
                end=end,
                display_tz=display_tz,
                scan_stats=file_stats,
                with_record=True,
            ):
                activity_bypass.append_bypass_risk(event, config=config, enabled_routes=enabled_bypass_routes, record_tag=False)
                stats["matched"] += 1
                stats["clients"][event.get("client") or ""] = stats["clients"].get(event.get("client") or "", 0) + 1
                for risk in event.get("risks", []):
                    stats["risks"][risk] = stats["risks"].get(risk, 0) + 1
                if _event_before_retention(event, retention_start, display_tz):
                    stats["retentionSkipped"] += 1
                    continue
                if event.get("client") not in known_client_names:
                    stats["unknownClients"] += 1
                    continue
                if not sqlite_activity.stage_backfill_event(
                    connection, event, apply=apply, previous_key=_previous_key(record),
                ):
                    stats["duplicates"] += 1

        # Чтение архивов не удерживает блокировку записи основной базы.
        # Сравнение и вставка опираются на один снимок даже при других писателях.
        transaction = database.write_transaction if apply else database.transaction
        with transaction(connection):
            for candidates, history, aliases in sqlite_activity.backfill_groups(connection):
                missing = _missing_positions(candidates, history, aliases)
                stats["duplicates"] += len(candidates) - len(missing)
                if apply and missing:
                    sqlite_activity.mark_missing_events(connection, missing)
            if apply:
                for event in sqlite_activity.missing_events(connection):
                    sqlite_activity.add_event(connection, event)
                    stats["inserted"] += 1
        stats["fileStats"] = file_stats
        stats["rawLines"] = sum(int(item.get("rawLines") or 0) for item in file_stats)
        stats["parsedEvents"] = sum(int(item.get("parsedEvents") or 0) for item in file_stats)
    return stats
