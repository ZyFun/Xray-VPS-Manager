"""B7.3, XR-REV-007. Срок счётчиков не зависит от detailed и alert-log."""

from contextlib import closing
from datetime import timedelta
import signal
import sqlite3
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_activity_cleanup import activity_event
from tests.test_activity_menu_t7 import VERSION
from tests.test_activity_settings_locking import occupied_manager_lock
from tests.test_routing_apply_compensation import free_lock
from xray_vps_manager.activity import cleanup, raw_logs, settings, sync
from xray_vps_manager.core import clock, locks, paths
from xray_vps_manager.core import settings as core_settings
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity


COUNTERS = ("activity_client_counters", "activity_client_counter_uniques")
OTHER = ("activity_events", "activity_alert_events", "file_offsets", "manager_metadata")
KEY = "ACTIVITY_COUNTER_RETENTION_DAYS"
# В Москве уже 7 октября. При сроке 2 дня сохраняется весь день 5 октября.
OLD = "2026-10-04T20:59:59Z"
BOUNDARY = "2026-10-04T21:00:00Z"
FRESH = "2026-10-06T12:00:00Z"


class CounterRetentionTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox(now="2026-10-06T21:10:00Z"))
        self.env = self.box.paths.server_env
        self.assertEqual(paths.SERVER_ENV_PATH, self.env)
        self.assertEqual(cleanup.MANAGER_DB_PATH, self.box.paths.manager_db)
        self.env.write_bytes(
            b"# preserved\r\nMANAGER_TIMEZONE=Europe/Moscow\r\nCUSTOM=keep\r\n"
            b"ACTIVITY_RETENTION_DAYS=1\r\nACTIVITY_ALERT_RETENTION_DAYS=30\r\n"
        )
        self.box.paths.access_log.touch()
        with database.write_session() as db:
            for stamp in (OLD, BOUNDARY, FRESH):
                event = activity_event(stamp)
                activity.upsert_client_counters(db, event, clock.manager_timezone().tz)
                activity.add_event(db, event)
                activity.add_alert_event(db, event, "burst")
        self.old = ["2026-10-04", "2026-10-04T23:00:00+03:00"]
        self.kept = ["2026-10-05", "2026-10-05T00:00:00+03:00", "2026-10-06", "2026-10-06T15:00:00+03:00"]
        self.check_buckets(self.old + self.kept)

    def cli(self, *args):
        result = self.box.run_cli("activity", *args)
        self.assertEqual((result.exit_code, result.stderr), (0, ""), args)
        return result.stdout

    def check_buckets(self, expected, *, path=None):
        with closing(sqlite3.connect(path or self.box.paths.manager_db)) as db:
            for table, copies in zip(COUNTERS, (1, 2)):  # В uniques отдельно учитываются host и port.
                rows = db.execute(f"SELECT bucket_start FROM {table} ORDER BY bucket_start")
                self.assertEqual([row[0] for row in rows], sorted(expected * copies), table)

    def test_read_and_invalid_input_do_not_change_env_or_sqlite(self):
        self.assertEqual(settings.with_activity_defaults({})[KEY], "90")
        self.assertEqual(settings.with_activity_defaults({KEY: "45"})[KEY], "45")
        for invalid in ("", "bad", "-1", "0", "3651"):
            self.assertEqual(settings.counter_retention_days({KEY: invalid}), 90)
        before = self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)
        self.assertIn("counter-retention [DAYS]", self.cli("--help"))
        self.assertEqual(self.cli("counter-retention"), "Activity counter retention: 90 days\n")
        self.assertIn("Activity counters | 90 days", " ".join(self.cli("retention-overview").split()))
        self.assertIn("Counter retention | 90 days", " ".join(self.cli("status").split()))
        for value in ("", "word", "-1", "0", "3651", "1.5"):
            result = self.box.run_cli("activity", "counter-retention", value)
            self.assertEqual(result.exit_code, 1)
            self.assertIn("1 to 3650", result.stderr)
        self.assertEqual(self.box.run_cli("activity", "counter-retention", "2", "3").exit_code, 2)
        self.assertEqual((self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)), before)

    def test_change_only_prunes_counters_and_preserves_boundary_after_zone_change(self):
        before = self.box.db_rows(*OTHER)
        self.env.write_text(self.env.read_text().replace("Europe/Moscow", "UTC"))
        self.assertIn("Pruned old activity counters: 0", self.cli("counter-retention", "2"))
        self.check_buckets(self.old + self.kept)
        self.env.write_text(self.env.read_text().replace("UTC", "Europe/Moscow"))
        self.assertIn("Pruned old activity counters: 2", self.cli("counter-retention", "2"))
        self.check_buckets(self.kept)
        self.assertIn("Pruned old activity counters: 0", self.cli("counter-retention", "2"))
        self.assertEqual(self.cli("counter-retention"), "Activity counter retention: 2 days\n")
        self.assertIn("Activity counters | 2 days", " ".join(self.cli("retention-overview").split()))
        self.assertIn("Counter retention | 2 days", " ".join(self.cli("status").split()))
        self.assertEqual(self.box.env()["CUSTOM"], "keep")
        self.assertEqual((settings.retention_days(), settings.alert_retention_days()), (1, 30))
        self.cli("counter-retention", "3650")
        self.check_buckets(self.kept)
        self.cli("counter-retention", "1")
        self.check_buckets(self.kept[-2:])
        self.assertEqual(self.box.db_rows(*OTHER), before)

    def test_sync_checks_twenty_hours_before_scanning_counters(self):
        self.env.write_text(self.env.read_text() + f"{KEY}=2\n")
        with database.write_session() as db:
            activity.set_source_metadata(db, {"lastPrune": "2026-10-06T01:10:01Z"})
        with mock.patch.object(activity, "delete_client_counters_before", wraps=activity.delete_client_counters_before) as prune:
            self.cli("sync")
            prune.assert_not_called()
            self.check_buckets(self.old + self.kept)
            with clock.frozen(self.box.now + timedelta(seconds=1)):
                self.cli("sync")
                self.cli("sync")
            self.assertEqual(prune.call_count, 1)
            self.assertEqual(prune.call_args.args[1], "2026-10-05")
        self.check_buckets(self.kept)

    def access_state(self):
        with database.session() as db:
            return self.box.db_rows("activity_events"), activity.get_access_log_state(db)

    def test_missing_log_does_not_delay_pruning_or_advance_access_state(self):
        """169-R02. Сроки независимы. По XR-REV-040 в Москве уже 7 октября, все три события старше дня."""
        self.env.write_text(self.env.read_text() + f"{KEY}=2\n")
        self.box.paths.access_log.unlink()
        initial = {"lastSync": "2026-10-05T00:00:00Z", "lastPrune": "2026-10-05T00:00:00Z"}
        with database.write_session() as db:
            activity.set_source_metadata(db, initial)
            activity.upsert_access_log_state(db, {"inode": 17, "offset": 41, "updated": initial["lastSync"]})
        before = self.access_state()
        with mock.patch.object(activity, "delete_client_counters_before", wraps=activity.delete_client_counters_before) as prune:
            self.assertIn("Access log not found", self.cli("sync"))
            self.check_buckets(self.kept)
            self.cli("sync")
            self.assertEqual(self.access_state(), before)
            with database.session() as db:
                metadata = activity.get_source_metadata(db)
                self.assertEqual({key: metadata[key] for key in initial}, initial)
            self.box.paths.access_log.touch()
            with clock.frozen(self.box.now + timedelta(hours=1)):
                self.assertIn("3 detailed pruned", self.cli("sync"))
            with clock.frozen(self.box.now + timedelta(hours=20, seconds=-1)):
                self.cli("sync")
                self.assertEqual(prune.call_count, 1)
            with clock.frozen(self.box.now + timedelta(hours=20)):
                self.cli("sync")
                self.assertEqual(prune.call_count, 2)

    def test_unreadable_log_or_no_clients_still_prunes_counters(self):
        self.env.write_text(self.env.read_text() + f"{KEY}=2\n")
        before = self.access_state()
        with mock.patch.object(raw_logs, "read_access_tail", side_effect=raw_logs.AccessLogReadError("test")):
            result = self.box.run_cli("activity", "sync")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("Cannot read access log", result.stdout)
        self.check_buckets(self.kept)
        with (
            clock.frozen(self.box.now + timedelta(days=1)),
            mock.patch.object(sync, "known_clients", return_value={}),
            mock.patch.object(sync, "config_only_clients", return_value={}),
        ):
            self.assertIn("No clients found", self.cli("sync"))
        self.check_buckets(self.kept[-2:])
        self.assertEqual(self.access_state(), before)

    def test_missing_log_prune_and_its_timestamp_roll_back_together(self):
        self.env.write_text(self.env.read_text() + f"{KEY}=2\n")
        self.box.paths.access_log.unlink()
        with database.write_session() as db:
            db.execute("""
                CREATE TRIGGER reject_prune_time BEFORE INSERT ON manager_metadata
                WHEN NEW.key='activity.sourceMetadata'
                BEGIN SELECT RAISE(ABORT, 'timestamp failure'); END
            """)
        result = self.box.run_cli("activity", "sync", "--quiet")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("timestamp failure", result.stderr)
        self.check_buckets(self.old + self.kept)
        with database.write_session() as db:
            self.assertNotIn("lastCounterPrune", activity.get_source_metadata(db))
            db.execute("DROP TRIGGER reject_prune_time")
        self.cli("sync")
        self.check_buckets(self.kept)

    def test_detail_retention_forces_configured_counter_window_but_alert_retention_does_not(self):
        self.env.write_text(self.env.read_text() + f"{KEY}=2\n")
        with database.write_session() as db:
            activity.set_source_metadata(db, {"lastPrune": clock.utc_stamp()})
        self.cli("alert-retention", "1")
        self.check_buckets(self.old + self.kept)
        other = self.box.db_rows("activity_events", "activity_alert_events", "file_offsets")
        self.assertIn("Pruned old activity events: 0", self.cli("retention", "30"))
        self.check_buckets(self.kept)
        self.assertEqual(self.box.db_rows("activity_events", "activity_alert_events", "file_offsets"), other)
        self.assertEqual(settings.counter_retention_days(), 2)

    def test_longer_one_off_cleanup_uses_counter_setting_and_does_not_defer_sync(self):
        """XR-REV-040. Плановый срок в один день уже не включает 6 октября по Москве."""
        self.env.write_text(self.env.read_text() + f"{KEY}=2\n")
        before = self.env.read_bytes()
        self.box.processes.script_program("systemctl", lambda *args, **kw: self.box.processes.ok())
        result = self.cli("cleanup", "30", "--yes")
        self.assertIn("Retention setting unchanged (1 days)", result)
        self.assertIn("Pruned old activity events | 0", " ".join(result.split()))
        backup, = self.box.paths.db_backup_dir.glob("manager-pre-cleanup-*.db")
        self.check_buckets(self.old + self.kept, path=backup)
        self.check_buckets(self.kept)
        self.assertIn("3 detailed pruned", self.cli("sync"))
        self.check_buckets(self.kept)
        self.assertEqual(self.env.read_bytes(), before)

    def test_second_delete_failure_rolls_back_uniques_events_and_metadata(self):
        self.env.write_text(self.env.read_text() + f"{KEY}=2\n")
        self.box.processes.script_program("systemctl", lambda *args, **kw: self.box.processes.ok())
        with database.write_session() as db:
            activity.upsert_access_log_state(db, {
                "path": str(self.box.paths.access_log), "inode": self.box.paths.access_log.stat().st_ino,
                "offset": 0, "updated": clock.utc_stamp(),
            })
            db.execute("""
                CREATE TRIGGER reject_counter BEFORE DELETE ON activity_client_counters
                BEGIN SELECT RAISE(ABORT, 'counter failure'); END
            """)
        before = self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)
        for args in (("counter-retention", "1"), ("retention", "1"), ("cleanup", "--yes"), ("sync",)):
            with self.subTest(args=args):
                result = self.box.run_cli("activity", *args)
                self.assertEqual(result.exit_code, 1)
                self.assertIn("counter failure", result.stderr)
                self.assertEqual((self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)), before)
        with database.write_session() as db:
            db.execute("DROP TRIGGER reject_counter")
        self.cli("sync")
        self.check_buckets(self.kept)

    def test_busy_manager_allows_read_but_stops_counter_change_before_pruning(self):
        before = self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)
        with occupied_manager_lock(self.box):
            self.assertIn("90 days", self.cli("counter-retention"))
            result = self.box.run_cli("activity", "counter-retention", "2")
            self.assertEqual((result.exit_code, result.stdout), (1, ""))
            self.assertIn(locks.LOCK_TIMEOUT_MESSAGE, result.stderr)
            self.assertTrue(free_lock(self.box.paths.activity_lock))
        self.assertEqual((self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)), before)
        self.cli("counter-retention", "2")
        self.check_buckets(self.kept)

    def test_busy_activity_releases_manager_without_changing_data(self):
        before = self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)
        acquire = locks.acquire_flock
        with locks.activity_lock(), mock.patch.object(locks, "acquire_flock", lambda fd, timeout: acquire(fd, 0)):
            result = self.box.run_cli("activity", "counter-retention", "2")
            self.assertEqual((result.exit_code, result.stdout), (1, ""))
            self.assertIn(locks.LOCK_TIMEOUT_MESSAGE, result.stderr)
            self.assertTrue(free_lock(self.box.paths.manager_lock))
        self.assertEqual((self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)), before)

    def test_other_writers_temporary_file_cannot_be_published_by_retention(self):
        """169-SR-001. Второй писатель подготовил свой файл между записью и переименованием."""
        pending = self.env.with_suffix(".env.tmp")
        other = b"CUSTOM=other\nACTIVITY_COUNTER_RETENTION_DAYS=90\n"
        with mock.patch.object(core_settings, "chown_server_env", side_effect=lambda _: pending.write_bytes(other)):
            self.assertIn("Pruned old activity counters: 2", self.cli("counter-retention", "2"))
        self.assertEqual(settings.counter_retention_days(), 2)
        self.assertEqual(self.box.env()["CUSTOM"], "keep")
        self.assertEqual(pending.read_bytes(), other)
        self.check_buckets(self.kept)

    def test_external_env_edit_during_prune_is_preserved_and_sql_rolls_back(self):
        self.env.write_text(self.env.read_text() + f"{KEY}=2\n")
        edited = self.env.read_bytes() + b"OTHER=keep\n"
        before = self.box.db_rows(*COUNTERS, *OTHER)
        with mock.patch.object(core_settings, "chown_server_env", side_effect=lambda _: self.env.write_bytes(edited)):
            result = self.box.run_cli("activity", "retention", "2")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("server.env", result.stderr)
        self.assertEqual(self.env.read_bytes(), edited)
        self.assertEqual(self.box.db_rows(*COUNTERS, *OTHER), before)

    def test_env_failure_and_deferred_commit_failure_do_not_lose_data(self):
        before = self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)
        with mock.patch.object(core_settings, "chown_server_env", side_effect=OSError("env unavailable")):
            result = self.box.run_cli("activity", "counter-retention", "2")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("env unavailable", result.stderr)
        self.assertEqual((self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)), before)
        replace = core_settings.replace_env_if_unchanged

        def fail_after_rename(data, *, expected):
            replace(data, expected=expected)
            if expected == before[0]:
                raise OSError("late failure")

        with mock.patch.object(core_settings, "replace_env_if_unchanged", side_effect=fail_after_rename):
            result = self.box.run_cli("activity", "counter-retention", "2")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("late failure", result.stderr)
        self.assertEqual((self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)), before)
        with database.write_session() as db:
            db.execute("CREATE TABLE parent(id INTEGER PRIMARY KEY)")
            db.execute("CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)")
            db.execute("""
                CREATE TRIGGER reject_commit AFTER DELETE ON activity_client_counters
                BEGIN INSERT INTO child VALUES (1); END
            """)
        result = self.box.run_cli("activity", "counter-retention", "2")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("FOREIGN KEY", result.stderr)
        self.assertEqual((self.env.read_bytes(), self.box.db_rows(*COUNTERS, *OTHER)), before)

    def test_interrupt_after_commit_keeps_confirmed_retention(self):
        """169-R01. Поздняя отмена не восстанавливает файл поверх уже применённой очистки."""
        execute = database._wait_if_busy

        def interrupt_after_commit(operation, *args, **kwargs):
            result = execute(operation, *args, **kwargs)
            if args == ("COMMIT",):
                signal.raise_signal(signal.SIGINT)
            return result

        handler = signal.getsignal(signal.SIGINT)
        for command in ("counter-retention", "retention"):
            with self.subTest(command=command):
                with mock.patch.object(database, "_wait_if_busy", interrupt_after_commit):
                    result = self.box.run_cli("activity", command, "2")
                self.assertEqual(result.exit_code, 130)
                self.assertNotIn("изменения отменены", result.stderr)
                self.assertIs(signal.getsignal(signal.SIGINT), handler)
                self.check_buckets(self.kept)
                self.assertEqual(settings.counter_retention_days(), 2)
                if command == "retention":
                    self.assertEqual(settings.retention_days(), 2)
                    with database.session() as db:
                        self.assertEqual(activity.get_source_metadata(db)["retentionDays"], 2)
                        self.assertEqual(len(list(activity.iter_events(db))), 1)

    def test_menu_rejects_invalid_input_and_applies_valid_days(self):
        self.box.processes.script({VERSION: self.box.processes.ok("Xray 26.1.1\n")})
        result = self.box.run_menu(["4", "4", "6", "0", "6", "2", "0", "0", "0"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("1 to 3650", result.stderr)
        self.assertIn("Pruned old activity counters: 2", result.stdout)
        self.check_buckets(self.kept)
        self.assertEqual(settings.counter_retention_days(), 2)
