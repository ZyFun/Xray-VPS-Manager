from contextlib import closing
import errno
from pathlib import Path
import sqlite3
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from xray_vps_manager.activity import cleanup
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
