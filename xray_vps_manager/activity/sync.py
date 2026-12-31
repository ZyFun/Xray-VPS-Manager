"""Runtime activity synchronization from Xray access.log."""

from __future__ import annotations

from dataclasses import dataclass, field
from itertools import batched
from typing import Callable

from xray_vps_manager.activity import bypass as activity_bypass
from xray_vps_manager.activity import clients as activity_clients
from xray_vps_manager.activity import raw_logs
from xray_vps_manager.activity import repository
from xray_vps_manager.activity import settings
from xray_vps_manager.activity.constants import DETAIL_MODE_OFF
from xray_vps_manager.clients import repository as client_repository
from xray_vps_manager.core import clock, copytruncate
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.db.storage import SQLiteReadUnavailable
from xray_vps_manager.xray.accesslog import parse_access_line

LogFunc = Callable[[str], None]
BATCH_SIZE = 500


def known_clients(connection=None, *, config=None) -> dict:
    if config is None:
        config = repository.load_json(paths().config, {})
    if connection is None:
        db = client_repository.load_db_sql()
    else:
        # Имена и email всех подключений без чтения лимитов и истории для каждого клиента.
        with database.report_errors(message="SQLite clients cannot be read"), database.transaction(connection):
            db = {"clients": client_repository.list_client_route_entries(connection)}
    sqlite_names = set(db.get("clients", {}))
    return {
        key: record
        for key, record in activity_clients.config_clients(config, db).items()
        if record.get("client") in sqlite_names
    }


def config_only_clients(config: dict, clients: dict) -> dict:
    known_names = {record.get("client") for record in clients.values()}
    return {
        key: record
        for key, record in activity_clients.config_clients(config, {}).items()
        if record.get("client") not in known_names
    }


def initialize_access_offset(connection) -> bool:
    """Начать с конца только для первого файла или при замене физического inode."""
    access_log = paths().access_log
    state = sqlite_activity.get_access_log_state(connection)
    saved = state.get("inode")
    # При первом включении без файла уже сохранён путь. Пустая запись
    # после disable не имеет пути и по-прежнему требует инициализации.
    waiting = saved is None and state.get("path") == str(access_log) and state["offset"] == 0
    try:
        stat = access_log.stat()
    except FileNotFoundError:
        if saved is not None or waiting:
            return False
        position = _progress(None, 0)
    else:
        rotation = copytruncate.active_rotation(access_log, stat)
        if waiting:
            return False
        generation = rotation.current if rotation else stat.st_ino
        if saved == generation:
            # До следующего sync усечённый файл может вырасти до прежнего размера.
            if state["offset"] > stat.st_size:
                sqlite_activity.upsert_access_log_state(connection, _progress(generation, 0))
            return False
        # Позиция из другого поколения несопоставима с размером текущего.
        if rotation and saved is not None and rotation.same_file(access_log, saved):
            return False
        position = _progress(generation, stat.st_size)
    sqlite_activity.upsert_access_log_state(connection, position)
    return True


def run_independent_maintenance(log: LogFunc, connection=None, *, display_tz=None) -> dict[str, int]:
    display_tz = display_tz or clock.manager_timezone().tz
    today = clock.today(display_tz)
    removed_alerts = repository.prune_alerts_for_write(
        repository.retention_cutoff(settings.alert_retention_days(), display_tz, today), connection=connection
    )
    error_sync_result = raw_logs.sync_error_log(log, connection=connection)
    removed_errors = repository.prune_xray_errors_for_write(
        repository.retention_cutoff(settings.xray_error_event_retention_days(), display_tz, today), connection=connection
    )
    return {
        "removed_alerts": removed_alerts,
        "error_sync_result": error_sync_result,
        "removed_errors": removed_errors,
    }


def maintenance_exit_code(result: dict[str, int]) -> int:
    return 1 if result.get("error_sync_result") else 0


def log_maintenance_result(log: LogFunc, result: dict[str, int]) -> None:
    log(
        "Activity maintenance saved: "
        f"{result.get('removed_alerts', 0)} alerts pruned, "
        f"{result.get('removed_errors', 0)} errors pruned."
    )


@dataclass
class _Counts:
    processed: int = 0
    detailed: int = 0
    alerts: int = 0
    skipped: int = 0
    foreign_lines: int = 0
    foreign_names: set[str] = field(default_factory=set)

    def skip(self, event):
        self.skipped += 1
        if event:
            self.foreign_names.add(event["client"])
            self.foreign_lines += 1

    def include(self, batch: _Counts):
        self.processed += batch.processed
        self.detailed += batch.detailed
        self.alerts += batch.alerts
        self.skipped += batch.skipped
        self.foreign_lines += batch.foreign_lines
        self.foreign_names.update(batch.foreign_names)

    def warn_skipped_clients(self, log):
        if self.foreign_lines:
            log(
                f"WARN: skipped {self.foreign_lines} access log line(s) of client(s) missing from SQLite: "
                f"{', '.join(sorted(self.foreign_names))}; their activity is not recorded."
            )


def _skip_access_log(connection, log, reason, *, failed=False):
    log(reason)
    display_tz = clock.manager_timezone().tz
    maintenance = run_independent_maintenance(log, connection, display_tz=display_tz)
    log_maintenance_result(log, maintenance)
    with database.write_transaction(connection):
        metadata = sqlite_activity.get_source_metadata(connection)
        previous = metadata.get("lastCounterPrune")
        repository.prune_activity(
            metadata, settings.retention_days(), clock.today(display_tz), clock.utc_now_seconds(),
            counters_only=True, connection=connection, display_tz=display_tz,
        )
        if metadata.get("lastCounterPrune") != previous:
            sqlite_activity.set_source_metadata(connection, metadata)
    return 1 if failed else maintenance_exit_code(maintenance)


def _progress(inode, offset):
    return {
        "path": str(paths().access_log), "inode": inode, "offset": offset,
        "updated": clock.utc_stamp(),
    }


def _parse_batch(lines, clients, foreign_clients, config, routes, counts):
    events = []
    for raw in lines:
        line = raw.decode("utf-8", errors="replace")
        record = parse_access_line(line, preserve_format=True)
        event = activity_clients.activity_event(record, clients)
        if not event:
            counts.skip(activity_clients.activity_event(record, foreign_clients) if foreign_clients else None)
            continue
        activity_bypass.append_bypass_risk(event, config=config, enabled_routes=routes)
        events.append(event)
    return events


def _write_events(connection, events, options, counts):
    for event in events:
        result = repository.record_pipeline_event(connection, event, **options)
        if not result["storedCounters"]:
            # Клиента успели удалить после чтения списка.
            counts.skip(event)
            continue
        counts.detailed += int(result["storedDetail"])
        counts.alerts += result["storedAlerts"]
        counts.processed += 1


def _reset_access_position(connection, inode):
    with database.write_transaction(connection):
        sqlite_activity.upsert_access_log_state(connection, _progress(inode, 0))


def _next_batch(batches, connection, inode, offset):
    try:
        return next(batches, ())
    except raw_logs.AccessLogTruncated as exc:
        # Сбрасываем только утраченную позицию, пока файл не успел вырасти к следующему запуску.
        if exc.size < offset:
            _reset_access_position(connection, inode)
        raise


def _write_batches(connection, tail, state, clients, foreign_clients, config, capture_status, log, counts, display_tz) -> bool:
    inode, offset, stream = tail
    same_file = state.get("inode") == inode
    if same_file and state.get("offset") != offset:
        _reset_access_position(connection, inode)
    batches = batched(stream, BATCH_SIZE)
    lines = _next_batch(batches, connection, inode, offset)
    if not lines:
        if not same_file:
            _reset_access_position(connection, inode)
        return True

    routes = activity_bypass.load_enabled_routes(connection)
    with database.report_errors(message="SQLite activity state cannot be read"):
        windows = repository.load_alert_windows(connection)
    options = {
        "detail_mode": capture_status["mode"],
        "selected_clients": capture_status["selectedClients"],
        "alerts_enabled": settings.alerts_enabled(),
        "window_state": windows,
        "risk_limits": settings.risk_limits(),
        "display_tz": display_tz,
    }
    number = 0
    while lines:
        number += 1
        start = offset
        offset += sum(map(len, lines))
        batch = _Counts()
        events = _parse_batch(lines, clients, foreign_clients, config, routes, batch)
        saving_progress = False
        try:
            with database.write_transaction(connection):
                _write_events(connection, events, options, batch)
                saving_progress = True
                repository.save_batch_progress(connection, windows, _progress(inode, offset))
        except Exception as exc:
            previous = "previous batches committed, " if number > 1 else ""
            position = f"in batch {number}; {previous}access log offset remains at byte {start}"
            # Сбой сохранения состояния или COMMIT доходит до CLI и при --quiet.
            if saving_progress:
                raise StateError(f"Activity state write failed {position}: {exc}") from exc
            if number == 1:
                log(f"Activity pipeline write failed; access log offset was not advanced: {exc}")
            else:
                log(f"Activity pipeline write failed {position}: {exc}")
            return False
        counts.include(batch)
        lines = _next_batch(batches, connection, inode, offset)
    return True


def _finish_sync(connection, detail_mode, display_tz):
    """Обслуживание и отметка успешного прогона не меняют уже зафиксированный offset."""
    retention_days = settings.retention_days()
    with database.write_transaction(connection):
        metadata = sqlite_activity.get_source_metadata(connection)
        removed = repository.prune_activity(
            metadata, retention_days, clock.today(display_tz), clock.utc_now_seconds(),
            connection=connection, display_tz=display_tz,
        )
        metadata.update(enabled=detail_mode != DETAIL_MODE_OFF, retentionDays=retention_days,
                        lastSync=clock.utc_stamp())
        repository.save_source_metadata(connection, metadata)
    return removed


def _capture_status(connection):
    legacy_enabled = settings.activity_enabled()
    try:
        return repository.detail_capture_status_for_read(connection=connection, legacy_enabled=legacy_enabled)
    except SQLiteReadUnavailable:
        return {"mode": "all" if legacy_enabled else DETAIL_MODE_OFF, "selectedClients": []}


def _sync(connection, log):
    access_log = paths().access_log
    config = repository.load_json(paths().config, {})
    clients = known_clients(connection, config=config)
    foreign_clients = config_only_clients(config, clients)
    if not clients and not foreign_clients:
        return _skip_access_log(connection, log, "No clients found; skipping access log parsing.")

    with database.report_errors(message="SQLite activity state cannot be read"):
        state = sqlite_activity.get_access_log_state(connection)
    counts = _Counts()
    try:
        with raw_logs.read_access_tail(access_log, state) as tail:
            if tail is None:
                reason = f"Access log not found: {access_log}; skipping access log parsing."
                return _skip_access_log(connection, log, reason)
            capture_status = _capture_status(connection)
            display_tz = clock.manager_timezone().tz
            if not _write_batches(
                connection, tail, state, clients, foreign_clients, config, capture_status, log, counts, display_tz,
            ):
                return 1
    except raw_logs.AccessLogReadError as exc:
        return _skip_access_log(connection, log, f"Cannot read access log: {exc}", failed=True)
    finally:
        # Повтор уже не прочитает пропущенные строки из зафиксированных батчей.
        counts.warn_skipped_clients(log)

    with database.report_errors(message="Activity maintenance failed after access log sync"):
        removed = _finish_sync(connection, capture_status["mode"], display_tz)
        maintenance = run_independent_maintenance(log, connection, display_tz=display_tz)
    log(
        "Activity sync saved: "
        f"{counts.processed} parsed, {counts.detailed} detailed, {counts.processed} counter updates, "
        f"{counts.alerts} alerts, {counts.skipped} skipped, {removed} detailed pruned, "
        f"{maintenance.get('removed_alerts', 0)} alerts pruned, "
        f"{maintenance.get('removed_errors', 0)} errors pruned."
    )
    return maintenance_exit_code(maintenance)


def sync_activity(log: LogFunc) -> int:
    """Сценарий под activity.lock. На одном соединении каждый батч фиксирует свой offset.

    При сбое откатывается только текущий батч. Его окна и счётчики не используются
    повторно, следующий запуск читает БД с конца последнего успешного батча.
    """
    repository.ensure_dirs()
    with database.report_errors(), database.session(database.database_path()) as connection:
        return _sync(connection, log)
