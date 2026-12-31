from datetime import date, datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from xray_vps_manager.activity import exceptions as activity_exceptions
from xray_vps_manager.activity import repository as activity_repository
from xray_vps_manager.activity import settings as activity_settings
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.db.repositories import clients as sqlite_clients
from xray_vps_manager.db.repositories import connections as sqlite_connections


def activity_event(client: str = "alice") -> dict:
    return {
        "time": "2026-06-12T08:00:00Z",
        "client": client,
        "email": f"{client}|created=2026-06-12T07:00:00Z",
        "connection": "vless-reality",
        "host": "example.com",
        "port": "443",
        "outbound": "cascade-upstream",
        "risks": ["xray-geoip:RU"],
    }


def exception_db() -> dict:
    return {
        "version": 1,
        "items": [
            {
                "value": "*.example.com",
                "kind": "mask",
                "source": "manual",
                "createdAt": "2026-06-12T08:01:00Z",
            }
        ],
    }


class AlertWindowTests(unittest.TestCase):
    def test_flush_compares_all_touched_clients_with_the_last_saved_values(self):
        windows = sqlite_activity.AlertWindows({"clients": {"alice": {"extra": 1}}})
        windows.edit("alice")
        windows.edit("bob")
        self.assertTrue(windows.flush())
        clients = windows.state["clients"]
        self.assertEqual(clients["alice"], {**clients["bob"], "extra": 1})
        for field, value in (
            ("last_alerts", {"burst": "2026-06-12T08:00:00+00:00"}),
            ("times", [datetime(2026, 6, 12, 8, tzinfo=timezone.utc)]),
            ("day", "2026-06-12"),
            ("hosts", {"host"}),
            ("ports", {"port"}),
        ):
            with self.subTest(field=field):
                windows.edit("alice")
                setattr(windows.edit("bob"), field, value)
                self.assertTrue(windows.flush())
                windows.edit("bob")
                self.assertFalse(windows.flush())

        windows.edit("bob").last_alerts.clear()
        self.assertIn("burst", clients["bob"]["lastAlerts"])
        moment = "2026-06-12T09:00:00+00:00"
        windows.edit("alice").last_alerts["burst"] = moment
        self.assertTrue(windows.flush())
        self.assertEqual(clients["bob"]["lastAlerts"], {})
        self.assertEqual(clients["alice"]["lastAlerts"], {"burst": moment})


class ActivityRepositoryWriteTests(unittest.TestCase):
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
            sqlite_activity.upsert_exception(
                connection,
                {
                    "value": "old.example.com",
                    "kind": "domain",
                    "source": "manual",
                    "createdAt": "2026-06-12T07:30:00Z",
                },
            )
            # Устаревшая сводка, которую менеджер больше не ведёт (VIREI-248): load её игнорирует, save удаляет.
            sqlite_activity.set_metadata_json(
                connection, sqlite_activity.ACTIVITY_SUMMARY_KEY, {"alice": {"totalEvents": 1}}
            )
            sqlite_activity.set_source_metadata(
                connection,
                {
                    "version": 1,
                    "enabled": True,
                    "retentionDays": 365,
                    "lastSync": "2026-06-12T07:40:00Z",
                    "lastPrune": "2026-06-12T07:40:00Z",
                },
            )
            sqlite_activity.upsert_access_log_state(
                connection,
                {
                    "path": "/var/log/xray/access.log",
                    "inode": 10,
                    "offset": 1000,
                    "updated": "2026-06-12T07:40:00Z",
                },
            )
        finally:
            connection.close()

    def test_restored_database_switches_to_wal_on_activity_write(self):
        """116-SR-001: чтение снимка из backup оставляет DELETE, первая запись активности возвращает WAL."""
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "manager.db"
            self.make_sqlite_db(source)
            restored = database.backup_database(source)
            activity_repository.detail_capture_status_for_read(db_path=restored)
            with database.session(restored) as connection:
                self.assertEqual(database.journal_mode(connection), "delete")
            activity_repository.set_detail_mode_for_write("all", db_path=restored)
            with database.session(restored) as connection:
                self.assertEqual(database.journal_mode(connection), "wal")
                self.assertEqual(sqlite_activity.get_detail_mode(connection), "all")

    def test_append_event_writes_to_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            self.make_sqlite_db(db_path)

            activity_repository.append_event(activity_event(), db_path=db_path)

            connection = database.open_database(db_path)
            try:
                events = list(sqlite_activity.iter_events(connection, client_name="alice"))
            finally:
                connection.close()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["host"], "example.com")
            self.assertEqual(events[0]["risks"], ["xray-geoip:RU"])

    def test_append_event_fails_when_client_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            self.make_sqlite_db(db_path)

            with self.assertRaisesRegex(RuntimeError, "client is missing"):
                activity_repository.append_event(activity_event("missing_client"), db_path=db_path)

            connection = database.open_database(db_path)
            try:
                self.assertEqual(list(sqlite_activity.iter_events(connection)), [])
            finally:
                connection.close()

    def test_strict_pipeline_write_skips_client_missing_from_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            self.make_sqlite_db(db_path)

            result = activity_repository.record_pipeline_event_for_write(
                activity_event("missing_client"),
                detail_mode="all",
                selected_clients=[],
                alerts_enabled=True,
                db_path=db_path,
                strict=True,
            )

            self.assertEqual(result, {"storedDetail": False, "storedAlerts": 0, "storedCounters": False})
            connection = database.open_database(db_path)
            try:
                self.assertEqual(list(sqlite_activity.iter_events(connection)), [])
                for table in ("activity_client_counters", "activity_alert_events"):
                    self.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)
            finally:
                connection.close()

    def test_event_writers_check_one_client_inside_the_write_transaction(self):
        statements = []
        original_connect = database.connect

        def traced_connect(*args, **kwargs):
            connection = original_connect(*args, **kwargs)
            connection.set_trace_callback(statements.append)
            return connection

        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "manager.db"
            self.make_sqlite_db(db_path)
            writers = (
                (activity_repository.write_event_to_sqlite_for_write, {}),
                (activity_repository.record_pipeline_event_for_write,
                 {"detail_mode": "off", "selected_clients": [], "alerts_enabled": False}),
            )
            for writer, options in writers:
                for name in ("alice", "unknown"):
                    with self.subTest(writer=writer.__name__, client=name):
                        statements.clear()
                        with mock.patch.object(database, "connect", traced_connect):
                            writer(activity_event(name), db_path=db_path, **options)
                        start = statements.index("BEGIN IMMEDIATE")
                        end = statements.index("COMMIT", start)
                        lookups = [sql for sql in statements[start:end] if "FROM CLIENTS " in sql.upper()]
                        self.assertEqual(len(lookups), 1)
                        self.assertIn("WHERE NAME =", lookups[0].upper())

    def test_strict_pipeline_write_fails_for_missing_or_uninitialized_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing_db_path = Path(tmp_dir) / "missing.db"
            uninitialized_db_path = Path(tmp_dir) / "uninitialized.db"
            uninitialized_db_path.touch()

            for db_path, error in (
                (missing_db_path, "manager database is missing"),
                (uninitialized_db_path, "database is not initialized"),
            ):
                with self.subTest(db_path=db_path.name), self.assertRaisesRegex(StateError, error):
                    activity_repository.record_pipeline_event_for_write(
                        activity_event(),
                        detail_mode="all",
                        selected_clients=[],
                        alerts_enabled=True,
                        db_path=db_path,
                        strict=True,
                    )

            self.assertFalse(missing_db_path.exists())

    def test_pipeline_write_uses_window_state_limits_and_timezone_from_caller(self) -> None:
        """VIREI-246: sync передаёт состояние окон, лимиты и часовой пояс, прочитанные один раз за прогон."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            self.make_sqlite_db(db_path)
            window_state: dict = {}
            limits = {"burstEvents": 1, "burstWindowMinutes": 15, "uniqueHosts": 100, "uniquePorts": 100}

            with mock.patch.object(activity_repository, "manager_timezone", side_effect=AssertionError("timezone read per event")), \
                    mock.patch.object(activity_settings, "risk_limits", side_effect=AssertionError("limits read per event")):
                result = activity_repository.record_pipeline_event_for_write(
                    activity_event(),
                    detail_mode="off",
                    selected_clients=[],
                    alerts_enabled=True,
                    window_state=window_state,
                    risk_limits=limits,
                    display_tz=timezone.utc,
                    db_path=db_path,
                    strict=True,
                )

            self.assertEqual(result, {"storedDetail": False, "storedAlerts": 2, "storedCounters": True})
            self.assertEqual(window_state["clients"]["alice"]["eventTimes"], ["2026-06-12T08:00:00Z"])
            connection = database.open_database(db_path)
            try:
                self.assertEqual(
                    {row["risk"] for row in sqlite_activity.list_alert_events(connection, limit=10)},
                    {"xray-geoip:RU", "burst"},
                )
                self.assertEqual(
                    sqlite_activity.get_metadata_json(connection, sqlite_activity.ACTIVITY_ALERT_WINDOW_STATE_KEY),
                    {},
                )
            finally:
                connection.close()

    def test_batch_writes_only_changed_alert_windows_together_with_offset(self) -> None:
        """VIREI-246. Повторное сохранение позиции без изменений окна не затирает его."""
        key = sqlite_activity.ACTIVITY_ALERT_WINDOW_STATE_KEY
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            self.make_sqlite_db(db_path)
            initial = {"clients": {"alice": {"eventTimes": ["2026-06-12T07:30:00Z"]}}}
            with database.write_session(db_path) as connection:
                sqlite_activity.set_metadata_json(connection, key, initial)
                windows = activity_repository.load_alert_windows(connection)
                self.assertEqual(windows.state, initial)
                windows.edit("alice").times.append(datetime(2026, 6, 12, 8, tzinfo=timezone.utc))
                activity_repository.save_batch_progress(connection, windows, {"offset": 2000})
            with database.write_session(db_path) as connection:
                self.assertEqual(sqlite_activity.get_access_log_state(connection)["offset"], 2000)
                connection.execute("""
                    CREATE TRIGGER reject_second_window_write BEFORE INSERT ON manager_metadata
                    WHEN NEW.key='activity.alertWindows'
                    BEGIN SELECT RAISE(ABORT, 'unchanged window'); END
                """)
                activity_repository.save_batch_progress(connection, windows, {"offset": 3000})
            with database.session(db_path) as connection:
                self.assertEqual(
                    sqlite_activity.get_metadata_json(connection, key)["clients"]["alice"]["eventTimes"],
                    ["2026-06-12T07:30:00Z", "2026-06-12T08:00:00Z"],
                )
                self.assertEqual(sqlite_activity.get_access_log_state(connection)["offset"], 3000)

    def test_save_and_load_exceptions_use_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            self.make_sqlite_db(db_path)

            activity_exceptions.save_activity_exceptions(
                {"items": [{"value": "old.example.org", "kind": "domain"}]}, db_path=db_path,
            )
            self.assertEqual(activity_exceptions.exception_items(db_path=db_path)[0]["value"], "old.example.org")
            activity_exceptions.save_activity_exceptions(exception_db(), db_path=db_path)
            loaded = activity_exceptions.load_activity_exceptions(db_path=db_path)

            self.assertEqual(
                loaded["items"],
                [{"value": "*.example.com", "kind": "mask", "source": "manual", "createdAt": "2026-06-12T08:01:00Z"}],
            )

    def test_status_reads_last_sync_and_live_settings_without_a_snapshot(self) -> None:
        with Sandbox(db=None) as box:
            self.make_sqlite_db(box.paths.manager_db)
            box.paths.server_env.write_text("ACTIVITY_LOGGING_ENABLED=true\nACTIVITY_RETENTION_DAYS=30\n")
            with database.session() as connection:
                self.assertEqual(sqlite_activity.get_access_log_state(connection)["offset"], 1000)
            result = box.run_cli("activity", "status")
            self.assertEqual(result.exit_code, 0, result.stderr)
            output = " ".join(result.stdout.split())
            self.assertIn("Detailed retention | 30 days", output)
            self.assertIn("Detailed mode | all", output)
            self.assertIn("Last sync | 2026-06-12T07:40:00Z", output)

    def test_saving_source_metadata_removes_summary_and_preserves_offset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            self.make_sqlite_db(db_path)
            db = {
                "version": 1,
                "enabled": True,
                "retentionDays": 90,
                "lastSync": "2026-06-12T08:10:00Z",
                "lastPrune": "2026-06-12T08:11:00Z",
                "accessLog": {
                    "path": "/var/log/xray/access.log",
                    "inode": 20,
                    "offset": 2000,
                    "updated": "2026-06-12T08:10:00Z",
                },
                "clients": {"alice": {"totalEvents": 2}},
            }

            with database.write_session(db_path) as connection:
                sqlite_activity.upsert_access_log_state(connection, db["accessLog"])
                activity_repository.save_source_metadata(connection, db)

            connection = database.open_database(db_path)
            try:
                # Изменённое ожидание VIREI-248: вместо записи сводки сохранение удаляет накопленную.
                self.assertIsNone(
                    connection.execute(
                        "SELECT 1 FROM manager_metadata WHERE key = ?", (sqlite_activity.ACTIVITY_SUMMARY_KEY,)
                    ).fetchone()
                )
                self.assertEqual(sqlite_activity.get_access_log_state(connection)["offset"], 2000)
                self.assertEqual(sqlite_activity.get_source_metadata(connection)["lastSync"], "2026-06-12T08:10:00Z")
            finally:
                connection.close()

    def test_prune_activity_removes_old_sqlite_events(self) -> None:
        with Sandbox(now="2026-06-12T08:00:00Z") as box:
            self.assertEqual(paths().server_env, box.paths.server_env)
            self.assertTrue(paths().server_env.is_relative_to(box.root))
            box.paths.server_env.write_text("MANAGER_TIMEZONE=UTC\nACTIVITY_COUNTER_RETENTION_DAYS=90\n")
            # Проверяем и явный db_path, отличный от основной базы песочницы.
            db_path = box.root / "prune.db"
            self.make_sqlite_db(db_path)
            connection = database.open_database(db_path)
            try:
                sqlite_activity.add_event(connection, {**activity_event(), "time": "2026-06-01T08:00:00Z"})
                sqlite_activity.add_event(connection, {**activity_event(), "time": "2026-06-12T08:00:00Z"})
            finally:
                connection.close()
            db = {}

            removed = activity_repository.prune_activity(
                db,
                7,
                date(2026, 6, 12),
                datetime(2026, 6, 12, 8, 0, tzinfo=timezone.utc),
                force=True,
                db_path=db_path,
            )

            connection = database.open_database(db_path)
            try:
                events = list(sqlite_activity.iter_events(connection, client_name="alice"))
            finally:
                connection.close()
            self.assertEqual(removed, 1)
            self.assertEqual([event["time"] for event in events], ["2026-06-12T08:00:00Z"])
            # Изменённое ожидание VIREI-248: обрезки сводки в памяти больше нет, только lastPrune.
            self.assertIn("lastPrune", db)

    def test_activity_write_fails_for_missing_or_uninitialized_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing_db_path = Path(tmp_dir) / "missing.db"
            uninitialized_db_path = Path(tmp_dir) / "uninitialized.db"
            uninitialized_db_path.touch()

            with self.assertRaisesRegex(StateError, "manager database is missing"):
                activity_repository.append_event(activity_event(), db_path=missing_db_path)
            with self.assertRaisesRegex(StateError, "database is not initialized"):
                activity_exceptions.save_activity_exceptions(exception_db(), db_path=uninitialized_db_path)

            self.assertFalse(missing_db_path.exists())


if __name__ == "__main__":
    unittest.main()
