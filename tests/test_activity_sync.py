import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from xray_vps_manager.activity import sync as activity_sync
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.system import activity_sync as pipeline


class ActivitySyncTests(unittest.TestCase):
    def test_known_clients_uses_client_read_switch(self) -> None:
        client_db = {
            "clients": {
                "sqlite_client": {
                    "connection": "sqlite-connection",
                    "client": {"email": "sqlite_client|created=2026-06-12T07:01:00Z"},
                }
            }
        }

        with mock.patch.object(activity_sync.repository, "load_json", return_value={}), \
            mock.patch.object(activity_sync.client_repository, "load_db_sql", return_value=client_db) as load_db:
            clients = activity_sync.known_clients()

        load_db.assert_called_once_with()
        self.assertEqual(
            clients,
            {
                "sqlite_client|created=2026-06-12T07:01:00Z": {
                    "client": "sqlite_client",
                    "email": "sqlite_client|created=2026-06-12T07:01:00Z",
                    "connection": "sqlite-connection",
                },
                "sqlite_client": {
                    "client": "sqlite_client",
                    "email": "sqlite_client|created=2026-06-12T07:01:00Z",
                    "connection": "sqlite-connection",
                }
            },
        )

    def test_known_clients_ignores_config_clients_missing_from_sqlite(self) -> None:
        config = {
            "inbounds": [
                {
                    "tag": "vless-reality",
                    "protocol": "vless",
                    "settings": {
                        "clients": [
                            {"email": "alice|created=2026-06-12T07:01:00Z"},
                            {"email": "bob|created=2026-06-12T07:02:00Z"},
                        ]
                    },
                }
            ]
        }
        client_db = {
            "clients": {
                "alice": {
                    "connection": "vless-reality",
                    "client": {"email": "alice|created=2026-06-12T07:01:00Z"},
                }
            }
        }

        with mock.patch.object(activity_sync.repository, "load_json", return_value=config), \
            mock.patch.object(activity_sync.client_repository, "load_db_sql", return_value=client_db):
            clients = activity_sync.known_clients()

        self.assertEqual(set(clients), {"alice|created=2026-06-12T07:01:00Z", "alice"})
        self.assertEqual({record["client"] for record in clients.values()}, {"alice"})

    def test_sync_records_counters_and_alerts_when_detailed_mode_is_off(self) -> None:
        with Sandbox() as box:
            box.paths.access_log.write_text(
                "2026/10/06 08:00:00 accepted tcp:example.ru:443 [vless-reality -> geoip-warning-RU] email: alice\n"
            )
            with database.write_session() as conn:
                sqlite_activity.set_detail_mode(conn, "off")
            messages = []
            self.assertEqual(activity_sync.sync_activity(messages.append), 0)
            self.assertIn("1 parsed, 0 detailed, 1 counter updates, 1 alerts", messages[-1])
            with database.session() as conn:
                self.assertEqual(list(sqlite_activity.iter_events(conn)), [])
                alerts = sqlite_activity.list_alert_events(conn, limit=10)
                self.assertEqual([(row["client"], row["risk"]) for row in alerts], [("alice", "xray-geoip:RU")])
                self.assertEqual(sqlite_activity.get_access_log_state(conn)["offset"], box.paths.access_log.stat().st_size)
                self.assertFalse(sqlite_activity.get_source_metadata(conn)["enabled"])

    def check_maintenance(self, expected_message, alerts, errors):
        messages = []
        with (
            mock.patch.object(activity_sync.repository, "prune_alerts_for_write", return_value=alerts) as prune_alerts,
            mock.patch.object(activity_sync.raw_logs, "sync_error_log", return_value=0) as sync_error_log,
            mock.patch.object(activity_sync.repository, "prune_xray_errors_for_write", return_value=errors) as prune_errors,
        ):
            self.assertEqual(activity_sync.sync_activity(messages.append), 0)
        prune_alerts.assert_called_once()
        sync_error_log.assert_called_once_with(messages.append, connection=prune_alerts.call_args.kwargs["connection"])
        prune_errors.assert_called_once()
        self.assertIn(expected_message, messages[0])
        self.assertIn(f"{alerts} alerts pruned, {errors} errors pruned", messages[-1])

    def test_sync_runs_maintenance_when_no_clients_are_known(self) -> None:
        with Sandbox(db=None) as box:
            box.paths.config.write_text("{}")
            self.check_maintenance("No clients found", 2, 3)

    def test_sync_runs_maintenance_when_access_log_is_missing(self) -> None:
        with Sandbox() as box:
            box.paths.access_log.unlink()
            self.check_maintenance("Access log not found", 0, 0)

    def test_sync_does_not_advance_offset_when_pipeline_write_fails(self) -> None:
        with Sandbox() as box:
            box.paths.access_log.write_text(
                "2026/10/06 08:00:00 accepted tcp:example.ru:443 [vless-reality -> geoip-warning-RU] email: alice\n"
            )
            with database.write_session() as conn:
                sqlite_activity.upsert_access_log_state(conn, {"inode": box.paths.access_log.stat().st_ino, "offset": 0})
                conn.execute("""
                    CREATE TRIGGER fail_write BEFORE INSERT ON activity_client_counters
                    BEGIN SELECT RAISE(ABORT, 'sqlite write failed'); END
                """)
            messages = []
            before = box.db_rows("file_offsets", "manager_metadata")
            self.assertEqual(activity_sync.sync_activity(messages.append), 1)
            self.assertEqual(box.db_rows("file_offsets", "manager_metadata"), before)
            self.assertIn("offset was not advanced: sqlite write failed", messages[-1])

    def test_sync_keeps_offset_when_sqlite_is_missing_or_uninitialized_for_pipeline_write(self) -> None:
        with Sandbox() as box:
            box.paths.access_log.write_text(
                "2026/10/06 08:00:00 accepted tcp:example.com:443 [vless-reality -> direct] email: alice\n"
            )
            for filename, error in (
                ("missing.db", "manager database is missing"),
                ("uninitialized.db", "database is not initialized"),
            ):
                db_path = box.paths.config_dir / filename
                if filename == "uninitialized.db":
                    db_path.touch()
                with self.subTest(filename=filename):
                    with mock.patch.object(database, "MANAGER_DB_PATH", db_path), \
                            mock.patch.object(pipeline, "reconcile_xray_config") as reconcile:
                        failed = box.run_cli("activity", "sync", "--quiet")
                    self.assertEqual((failed.exit_code, failed.stdout), (1, ""))
                    self.assertIn(error, failed.stderr)
                    self.assertIn(database.DATABASE_RECOVERY_HINT, failed.stderr)
                    reconcile.assert_not_called()

                    # Как в исходном тесте, чтение уже удалось и ошибка возникла только при записи.
                    messages = []
                    before = box.db_rows("manager_metadata", "file_offsets")
                    with mock.patch.object(database, "write_transaction",
                                           side_effect=lambda _: database.write_session(db_path)):
                        self.assertEqual(activity_sync.sync_activity(messages.append), 1)
                    self.assertEqual(box.db_rows("manager_metadata", "file_offsets"), before)
                    self.assertIn(error, messages[-1])
                    self.assertIn("offset was not advanced", messages[-1])
                    if filename == "missing.db":
                        self.assertFalse(db_path.exists())
                    else:
                        self.assertEqual(db_path.read_bytes(), b"")


if __name__ == "__main__":
    unittest.main()
