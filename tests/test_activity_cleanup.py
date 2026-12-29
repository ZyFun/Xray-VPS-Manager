from contextlib import closing
from datetime import timedelta
import errno
from pathlib import Path
import sqlite3
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from xray_vps_manager.activity import cleanup, settings
from xray_vps_manager.core import clock, paths
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.db.repositories import clients as sqlite_clients
from xray_vps_manager.db.repositories import connections as sqlite_connections


def activity_event(moment: str) -> dict:
    return {
        "time": moment,
        "client": "alice",
        "email": "alice|created=2026-06-12T07:00:00Z",
        "connection": "vless-reality",
        "host": "example.com",
        "port": "443",
        "outbound": "direct",
        "risks": ["xray-geoip:RU"],
    }


class ActivityCleanupTests(unittest.TestCase):
    def make_sqlite_db(self, path: Path) -> None:
        connection = database.initialize(path)
        try:
            sqlite_connections.upsert_connection(
                connection,
                "vless-reality",
                {
                    "tag": "vless-reality",
                    "name": "default",
                    "created": "2026-06-12T07:00:00Z",
                    "port": 443,
                    "sni": "example.com",
                    "dest": "example.com:443",
                    "fingerprint": "chrome",
                },
            )
            sqlite_clients.upsert_client(
                connection,
                "alice",
                {
                    "id": "00000000-0000-0000-0000-000000000001",
                    "created": "2026-06-12T07:01:00Z",
                    "enabled": True,
                    "connection": "vless-reality",
                    "client": {
                        "id": "00000000-0000-0000-0000-000000000001",
                        "email": "alice|created=2026-06-12T07:01:00Z",
                    },
                },
            )
            sqlite_activity.add_event(connection, activity_event("2026-06-01T08:00:00Z"))
            sqlite_activity.add_event(connection, activity_event("2026-06-12T08:00:00Z"))
        finally:
            connection.close()

    def setUp(self) -> None:
        self.box = self.enterContext(Sandbox(now="2026-06-12T12:00:00Z", tz="UTC", db=None))
        self.processes = self.box.processes
        # Отдельная БД сохраняет проверку cleanup с явно заданным путём.
        self.db_path = self.box.root / "manager.db"
        self.backup_dir = self.box.root / "backups"
        self.make_sqlite_db(self.db_path)

    def script_writers(self, *, stop=None, start=None):
        active = ("xray-traffic-sync.timer", "xray-telegram-poller.service")
        checks = [("systemctl", "is-active", "--quiet", unit) for unit in cleanup.WRITER_RESTART_UNITS]
        stop_command = ("systemctl", "stop", *cleanup.WRITER_STOP_UNITS)
        start_command = ("systemctl", "start", *active)
        self.processes.script({
            **{cmd: self.processes.result(0 if cmd[-1] in active else 3) for cmd in checks},
            stop_command: stop or self.processes.ok(),
            start_command: start or self.processes.ok(),
        })
        return [*checks, stop_command, start_command]

    def run_cleanup(self, **kwargs):
        return cleanup.cleanup_activity_data(
            retention_days=7, db_path=self.db_path, backup_dir=self.backup_dir, **kwargs,
        )

    def test_cleanup_prunes_old_events_backs_up_vacuums_and_restarts_active_units(self) -> None:
        expected = self.script_writers()
        result = self.run_cleanup()
        self.assertEqual((result.retention_days, result.configured_retention_days), (7, 365))
        with database.session(self.db_path) as db:
            self.assertEqual(sqlite_activity.get_source_metadata(db)["retentionDays"], 365)
        self.assertEqual(result.removed_events, 1)
        self.assertEqual(result.after.activity_events, 1)
        self.assertEqual(result.after.old_activity_events, 0)
        self.assertEqual(result.quick_check, "ok")
        self.assertTrue(result.backup_path and result.backup_path.exists())
        with closing(sqlite3.connect(result.backup_path)) as backup:
            self.assertEqual(backup.execute("SELECT COUNT(*) FROM activity_events").fetchone(), (2,))
        self.assertEqual(result.stopped_units, cleanup.WRITER_STOP_UNITS)
        self.assertEqual(result.restarted_units, ("xray-traffic-sync.timer", "xray-telegram-poller.service"))
        self.assertEqual(self.processes.calls, expected)

    def test_cli_cleanup_is_one_off_even_after_recent_prune_and_on_retry(self) -> None:
        """XR-REV-061. Штатный путь CLI в Sandbox и разовый срок короче постоянного."""
        db_path = self.box.paths.manager_db
        env = self.box.paths.server_env
        self.assertEqual(cleanup.MANAGER_DB_PATH, db_path)
        self.assertEqual(paths.SERVER_ENV_PATH, env)
        before = b"# preserved\r\nACTIVITY_RETENTION_DAYS=30\r\n"
        env.write_bytes(before)
        self.make_sqlite_db(db_path)
        boundary = "2026-06-06T00:00:00Z"
        with database.write_session(db_path) as db:
            sqlite_activity.add_event(db, activity_event("2026-06-05T23:59:59Z"))
            sqlite_activity.add_event(db, activity_event(boundary))
            sqlite_activity.set_source_metadata(db, {
                "retentionDays": 30, "lastPrune": "2026-06-12T11:59:59Z", "lastSync": "2026-06-12T10:00:00Z",
            })
        calls = self.script_writers()
        with mock.patch.object(settings, "write_server_env", wraps=settings.write_server_env) as write:
            for removed in (2, 0):
                result = self.box.run_cli("activity", "cleanup", "7", "--yes")
                self.assertEqual((result.exit_code, result.stderr), (0, ""))
                write.assert_not_called()
                self.assertEqual(env.read_bytes(), before)
                self.assertIn("Retention setting unchanged (30 days)", result.stdout)
                self.assertIn(f"Pruned old activity events | {removed} ", " ".join(result.stdout.split()))
                with database.session(db_path) as db:
                    events = db.execute("SELECT event_time FROM activity_events ORDER BY event_time")
                    self.assertEqual([row[0] for row in events], [boundary, "2026-06-12T08:00:00Z"])
                    metadata = sqlite_activity.get_source_metadata(db)
                    self.assertEqual(metadata["retentionDays"], 30)
                    self.assertEqual(metadata["lastSync"], "2026-06-12T10:00:00Z")
        self.assertEqual(self.processes.calls, calls * 2)
        counts = []
        for path in self.box.paths.db_backup_dir.glob("manager-pre-cleanup-*.db"):
            with closing(sqlite3.connect(path)) as backup:
                self.assertEqual(backup.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                counts.append(backup.execute("SELECT COUNT(*) FROM activity_events").fetchone()[0])
        self.assertCountEqual(counts, [4, 2])

    def test_longer_one_off_cleanup_does_not_postpone_scheduled_pruning(self) -> None:
        """Разовые 30 дней не отодвигают плановую очистку по постоянным 7 дням."""
        self.box.paths.server_env.write_text("ACTIVITY_RETENTION_DAYS=7\n")
        self.make_sqlite_db(self.box.paths.manager_db)
        self.script_writers()
        with database.write_session() as db:
            sqlite_activity.set_source_metadata(db, {
                "retentionDays": 7, "lastPrune": "2026-06-11T16:01:00Z",
            })
            sqlite_activity.add_event(db, activity_event("2026-05-01T08:00:00Z"))

        def event_times():
            with database.session() as db:
                return [row[0] for row in db.execute("SELECT event_time FROM activity_events ORDER BY event_time")]

        result = self.box.run_cli("activity", "cleanup", "30", "--yes")
        self.assertEqual((result.exit_code, result.stderr), (0, ""))
        self.assertIn("Retention setting unchanged (7 days)", result.stdout)
        remaining = ["2026-06-01T08:00:00Z", "2026-06-12T08:00:00Z"]
        self.assertEqual(event_times(), remaining)
        self.assertEqual(self.box.run_cli("activity", "sync").exit_code, 0)
        self.assertEqual(event_times(), remaining)
        with clock.frozen(self.box.now + timedelta(minutes=1)):
            self.assertEqual(self.box.run_cli("activity", "sync").exit_code, 0)
        self.assertEqual(event_times(), remaining[1:])

    def test_cli_cleanup_without_days_uses_setting_or_default_without_writing_it(self) -> None:
        self.make_sqlite_db(self.box.paths.manager_db)
        self.script_writers()
        for before, days, count in ((b"# no key\n", 365, 2), (b"ACTIVITY_RETENTION_DAYS=7\n", 7, 1)):
            with self.subTest(days=days):
                self.box.paths.server_env.write_bytes(before)
                result = self.box.run_cli("activity", "cleanup", "--yes")
                self.assertEqual((result.exit_code, result.stderr), (0, ""))
                self.assertIn(f"Retention setting unchanged ({days} days)", result.stdout)
                self.assertEqual(self.box.paths.server_env.read_bytes(), before)
                with database.session() as db:
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM activity_events").fetchone()[0], count)
                    self.assertEqual(sqlite_activity.get_source_metadata(db)["retentionDays"], days)

    def test_cli_cleanup_rejects_invalid_days_before_maintenance(self) -> None:
        before = self.box.paths.server_env.read_bytes()
        for value in ("0", "3651", "bad"):
            with self.subTest(value=value):
                result = self.box.run_cli("activity", "cleanup", value, "--yes")
                self.assertEqual((result.exit_code, result.stdout), (1, ""))
                self.assertIn("Retention days must be a number from 1 to 3650.", result.stderr)
        self.assertEqual(self.processes.calls, [])
        self.assertFalse(self.box.paths.db_backup_dir.exists())
        self.assertEqual(self.box.paths.server_env.read_bytes(), before)

    def test_cli_cleanup_rolls_back_pruning_if_metadata_write_fails(self) -> None:
        calls = self.script_writers()
        self.make_sqlite_db(self.box.paths.manager_db)
        with database.write_session() as db:
            db.execute("""
                CREATE TRIGGER fail_prune BEFORE INSERT ON manager_metadata
                WHEN NEW.key='activity.sourceMetadata'
                BEGIN SELECT RAISE(ABORT, 'metadata unavailable'); END
            """)
        before = self.box.paths.server_env.read_bytes()
        result = self.box.run_cli("activity", "cleanup", "7", "--yes")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("metadata unavailable", result.stderr)
        self.assertNotIn("Retention setting unchanged", result.stdout)
        self.assertEqual(self.box.paths.server_env.read_bytes(), before)
        self.assertEqual(self.processes.calls, calls)
        self.assertEqual(cleanup.database_stats().activity_events, 2)
        self.assertEqual(len(list(self.box.paths.db_backup_dir.glob("manager-pre-cleanup-*.db"))), 1)

    def test_cleanup_truncates_wal_after_vacuum(self) -> None:
        """VIREI-245: в WAL VACUUM пишет копию базы в `-wal`; после cleanup он нулевого размера."""
        # Открытое соединение другого процесса: без него последний close сам удалил бы `-wal`.
        with closing(sqlite3.connect(self.db_path)) as reader:
            reader.execute("PRAGMA journal_mode = WAL")
            reader.execute("SELECT COUNT(*) FROM activity_events").fetchall()
            result = self.run_cleanup(run_systemctl=False)
            self.assertEqual((result.stopped_units, result.restarted_units), ((), ()))
            self.assertEqual(self.processes.calls, [])
            wal_path = Path(f"{self.db_path}-wal")
            self.assertTrue(wal_path.exists())
            self.assertEqual(wal_path.stat().st_size, 0)
            self.assertEqual(reader.execute("SELECT COUNT(*) FROM activity_events").fetchone()[0], 1)

    def test_cleanup_fails_when_reader_blocks_wal_truncate_and_restarts_units(self) -> None:
        """245-R01: занятый checkpoint возвращает busy=1 без исключения; cleanup не должен сообщать успех."""
        expected = self.script_writers()
        # Читатель вне writer units (ручной sqlite3, xray-test) держит снимок чтения.
        with closing(sqlite3.connect(self.db_path)) as reader:
            reader.execute("PRAGMA journal_mode = WAL")
            reader.execute("BEGIN")
            reader.execute("SELECT COUNT(*) FROM activity_events").fetchall()
            with mock.patch.object(cleanup, "VACUUM_BUSY_TIMEOUT_SECONDS", 0.1):
                with self.assertRaisesRegex(RuntimeError, "manager.db-wal was not truncated"):
                    self.run_cleanup()
        self.assertEqual(self.processes.calls, expected)

    def test_cleanup_without_free_space_fails_before_any_change(self) -> None:
        required = 3 * database.database_disk_bytes(self.db_path)
        with mock.patch("shutil.disk_usage", return_value=mock.Mock(free=required - 1)):
            with self.assertRaises(StateError) as caught:
                self.run_cleanup()
        self.assertIn("Not enough free disk space", caught.exception.message)
        self.assertEqual(self.processes.calls, [])
        self.assertFalse(self.backup_dir.exists())
        self.assertEqual(cleanup.database_stats(self.db_path, retention_days=7).activity_events, 2)

    def test_failed_stop_restores_active_units_without_backup_or_pruning(self) -> None:
        expected = self.script_writers(stop=self.processes.result(1, "partial ", "stop failed"))
        messages = []
        with self.assertRaisesRegex(RuntimeError, "^partial stop failed$"):
            self.run_cleanup(log=messages.append)
        self.assertEqual(messages, [
            "Stopping manager writer services and timers...",
            "Starting manager writer services and timers...",
        ])
        self.assertEqual(self.processes.calls, expected)
        self.assertFalse(self.backup_dir.exists())
        self.assertEqual(cleanup.database_stats(self.db_path, retention_days=7).activity_events, 2)

    def test_failed_backup_restores_active_units_before_retention(self) -> None:
        expected = self.script_writers()
        self.backup_dir.touch()
        with self.assertRaises(FileExistsError):
            self.run_cleanup()
        self.assertEqual(self.processes.calls, expected)
        self.assertEqual(cleanup.database_stats(self.db_path, retention_days=7).activity_events, 2)

    def test_failed_progress_before_start_still_restores_only_active_units(self) -> None:
        expected = self.script_writers()
        output_error = OSError(errno.ENOSPC, "No space left on device")

        def log(message: str) -> None:
            if message == "Starting manager writer services and timers...":
                raise output_error

        with self.assertRaises(OSError) as caught:
            self.run_cleanup(log=log)
        self.assertIs(caught.exception, output_error)
        self.assertEqual(self.processes.calls, expected)

    def test_failed_start_keeps_cleanup_failure_as_context(self) -> None:
        expected = self.script_writers(start=self.processes.result(1, "partial ", "start failed"))
        self.backup_dir.touch()
        with self.assertRaisesRegex(RuntimeError, "^partial start failed$") as caught:
            self.run_cleanup()
        self.assertIsInstance(caught.exception.__context__, FileExistsError)
        self.assertEqual(self.processes.calls, expected)

    def test_failed_start_after_cleanup_is_reported_by_cli(self) -> None:
        expected = self.script_writers(start=self.processes.result(1))
        result = self.box.run_cli("activity", "cleanup", "7", "--yes")
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.stderr, "ERROR: Activity cleanup failed: systemctl start "
                         "xray-traffic-sync.timer xray-telegram-poller.service failed\n")
        self.assertEqual(self.processes.calls, expected)
        self.assertIn("Starting manager writer services and timers...", result.stdout)
        self.assertNotIn("Quick check before VACUUM", result.stdout)
        self.assertEqual(len(list(self.box.paths.db_backup_dir.glob("manager-pre-cleanup-*.db"))), 1)


if __name__ == "__main__":
    unittest.main()
