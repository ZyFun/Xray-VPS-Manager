"""Activity data cleanup and SQLite compaction helpers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, tzinfo
from pathlib import Path
import time
from typing import Callable

from xray_vps_manager.activity import repository
from xray_vps_manager.activity import settings
from xray_vps_manager.core import clock
from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.core.locks import activity_lock
from xray_vps_manager.core.paths import MANAGER_DB_PATH
from xray_vps_manager.core.systemd import (
    WRITER_STOP_UNITS,
    Runner,
    writers_paused,
    # Сохранённые имена общего API очистки и restore.
    WRITER_RESTART_UNITS,
    active_units,
    restart_units,
    stop_writer_units,
)
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity

# Pre-cleanup бэкап (1×) и VACUUM в WAL: временная копия и копия в `-wal` (2×).
CLEANUP_FREE_SPACE_FACTOR = 3
# Сколько VACUUM и checkpoint ждут читателей, которые не входят в остановленные writer units.
VACUUM_BUSY_TIMEOUT_SECONDS = 300


@dataclass(frozen=True)
class CleanupStats:
    file_bytes: int
    page_size: int
    page_count: int
    freelist_count: int
    activity_events: int
    old_activity_events: int

    @property
    def freelist_bytes(self) -> int:
        return self.page_size * self.freelist_count


@dataclass(frozen=True)
class CleanupResult:
    retention_days: int
    configured_retention_days: int
    removed_events: int
    backup_path: Path | None
    quick_check: str
    vacuum_seconds: float
    before: CleanupStats
    after: CleanupStats
    stopped_units: tuple[str, ...]
    restarted_units: tuple[str, ...]


Logger = Callable[[str], None]


def database_stats(
    db_path: str | Path = MANAGER_DB_PATH, *, retention_days: int | None = None,
    today: date | None = None, display_tz: tzinfo | None = None,
) -> CleanupStats:
    path = Path(db_path)
    days = retention_days or settings.retention_days()
    cutoff_dt = repository.retention_cutoff(days, display_tz or clock.manager_timezone().tz, today)
    cutoff = cutoff_dt.isoformat().replace("+00:00", "Z")
    connection = database.open_database(path, initialize=False, timeout=5.0)
    try:
        page_size = int(connection.execute("PRAGMA page_size").fetchone()[0])
        page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
        freelist_count = int(connection.execute("PRAGMA freelist_count").fetchone()[0])
        activity_events = int(connection.execute("SELECT COUNT(*) FROM activity_events").fetchone()[0])
        old_activity_events = int(
            connection.execute("SELECT COUNT(*) FROM activity_events WHERE event_time < ?", (cutoff,)).fetchone()[0]
        )
    finally:
        connection.close()
    return CleanupStats(
        file_bytes=path.stat().st_size,
        page_size=page_size,
        page_count=page_count,
        freelist_count=freelist_count,
        activity_events=activity_events,
        old_activity_events=old_activity_events,
    )


def quick_check(db_path: str | Path = MANAGER_DB_PATH) -> str:
    connection = database.open_database(db_path, initialize=False, timeout=5.0)
    try:
        row = connection.execute("PRAGMA quick_check").fetchone()
        return str(row[0] if row else "")
    finally:
        connection.close()


def vacuum_database(db_path: str | Path = MANAGER_DB_PATH) -> float:
    start = time.monotonic()
    connection = database.open_database(db_path, initialize=False, timeout=VACUUM_BUSY_TIMEOUT_SECONDS)
    try:
        connection.execute("VACUUM")
        # В WAL VACUUM пишет копию базы в `-wal`: переносим её в файл базы и усекаем `-wal` до нуля.
        # Занятость читателем checkpoint возвращает строкой (busy=1), а не исключением.
        busy, _wal_frames, _checkpointed = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    finally:
        connection.close()
    if busy:
        raise RuntimeError(
            "VACUUM finished, but manager.db-wal was not truncated: another connection is still reading "
            "manager.db; close it and run cleanup again."
        )
    return time.monotonic() - start


def _apply_retention(
    days: int, *, configured_days: int, db_path: str | Path,
    today: date | None = None, display_tz: tzinfo | None = None,
) -> int:
    """Разовый срок определяет только границу удаления. В метаданных остаётся настройка."""
    with database.report_errors(), database.write_session(db_path) as connection:
        metadata = sqlite_activity.get_source_metadata(connection)
        metadata["retentionDays"] = configured_days
        if "enabled" not in metadata:
            metadata["enabled"] = settings.activity_enabled()
        # Более длинный срок не заменяет плановую очистку. Оставляем её lastPrune прежним.
        display_tz = display_tz or clock.manager_timezone().tz
        removed = repository.prune_activity(
            metadata.copy() if days > configured_days else metadata,
            retention_days=days,
            today=today or clock.today(display_tz),
            display_tz=display_tz,
            now=clock.utc_now_seconds(),
            force=True,
            connection=connection,
        )
        repository.save_source_metadata(connection, metadata)
        return removed


@activity_lock(purpose="cleanup")
def cleanup_activity_data(
    *,
    retention_days: int | None = None,
    db_path: str | Path = MANAGER_DB_PATH,
    backup_dir: str | Path | None = None,
    run_systemctl: bool = True,
    runner: Runner | None = None,
    log: Logger | None = None,
) -> CleanupResult:
    try:
        configured_days = settings.retention_days()
        days = settings.parse_retention_days(str(configured_days if retention_days is None else retention_days))
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc
    # Бэкап и VACUUM могут пересечь полночь. Весь отчёт относится к одной границе.
    display_tz = clock.manager_timezone().tz
    today = clock.today(display_tz)
    before = database_stats(db_path, retention_days=days, today=today, display_tz=display_tz)
    # До остановки units, бэкапа и retention: при нехватке места база не меняется.
    database.ensure_free_space(
        db_path,
        CLEANUP_FREE_SPACE_FACTOR * database.database_disk_bytes(db_path),
        purpose="activity cleanup",
    )
    log = log or (lambda _message: None)
    stopped_units = WRITER_STOP_UNITS if run_systemctl else ()
    with writers_paused(
        stopped_units, timers_and_poller_only=True, progress=log, runner=runner,
    ) as units_to_restart:
        log("Creating SQLite backup before cleanup...")
        backup_path = database.backup_database(db_path, backup_dir=backup_dir, label="pre-cleanup")

        log(f"Applying one-time detailed activity retention: {days} days...")
        removed = _apply_retention(
            days, configured_days=configured_days, db_path=db_path, today=today, display_tz=display_tz,
        )

        log("Running SQLite quick_check before VACUUM...")
        check = quick_check(db_path)
        if check != "ok":
            raise RuntimeError(f"PRAGMA quick_check returned: {check}")

        log("Compacting manager.db with VACUUM and truncating manager.db-wal...")
        vacuum_seconds = vacuum_database(db_path)
        after = database_stats(db_path, retention_days=days, today=today, display_tz=display_tz)
        return CleanupResult(
            retention_days=days,
            configured_retention_days=configured_days,
            removed_events=removed,
            backup_path=backup_path,
            quick_check=check,
            vacuum_seconds=vacuum_seconds,
            before=before,
            after=after,
            stopped_units=stopped_units,
            restarted_units=units_to_restart,
        )
