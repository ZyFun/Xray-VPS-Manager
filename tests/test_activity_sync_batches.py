"""R7.1. Границы транзакций журнала активности и возобновление после ошибок."""

from contextlib import closing
import json
import sqlite3
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_activity_t7 import ERROR, LINES, PIPELINE
from xray_vps_manager.activity import blocklist, sync
from xray_vps_manager.db import database
from xray_vps_manager.system import activity_sync


class ActivityBatchTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.path = self.box.paths.access_log
        for args in (("detail-mode", "all"), ("risk-limits", "set", "3", "5", "50", "20")):
            result = self.box.run_cli("activity", *args)
            self.assertEqual(result.exit_code, 0, result)

    def sql(self, statement):
        with closing(sqlite3.connect(self.box.paths.manager_db)) as conn, conn:
            return conn.execute(statement).fetchall()

    def run_sync(self, expected=0):
        messages = []
        self.assertEqual(sync.sync_activity(messages.append), expected, messages)
        return "\n".join(messages)

    def offset(self):
        return self.sql("SELECT offset FROM file_offsets WHERE name='activity-access-log'")[0][0]

    def check_state_failure(self, message, *, retry_message=None):
        for options, expected in ((("--quiet",), message), ((), retry_message or message)):
            with self.subTest(options=options), mock.patch.object(activity_sync, "reconcile_xray_config") as reconcile:
                failed = self.box.run_cli("activity", "sync", *options)
                self.assertEqual((failed.exit_code, failed.stdout), (1, ""))
                self.assertIn("ERROR: ", failed.stderr)
                self.assertIn(expected, failed.stderr)
                self.assertNotIn("Traceback", failed.stderr)
                reconcile.assert_not_called()

    def test_second_offset_failure_restores_first_batch_and_burst_then_resumes_once(self):
        # В первый батч попадают и пропущенные строки. Порог burst пересекается в следующем.
        prefix = "пропуск\r\n".encode() * (sync.BATCH_SIZE - 3) + b"".join(LINES[:3])
        data = prefix + b"".join(LINES[3:])
        self.path.write_bytes(data)
        self.sql("""
            CREATE TRIGGER fail_offset BEFORE UPDATE ON file_offsets
            WHEN NEW.name='activity-access-log' AND OLD.offset > 0
            BEGIN SELECT RAISE(ABORT, 'second offset'); END
        """)
        self.check_state_failure(
            f"failed in batch 2; previous batches committed, access log offset remains at byte {len(prefix)}: second offset",
            retry_message=f"failed in batch 1; access log offset remains at byte {len(prefix)}: second offset",
        )
        self.assertEqual(self.offset(), len(prefix))
        hosts = "SELECT host FROM activity_events ORDER BY id"
        totals = "SELECT total_events, unique_hosts, unique_ports FROM activity_client_counters WHERE bucket_type='day'"
        alerts = "SELECT risk, event_count FROM activity_alert_events ORDER BY id"
        first = [("one.example",), ("203.0.113.7",), ("dns.example",)]
        self.assertEqual(self.sql(hosts), first)
        self.assertEqual(self.sql(totals), [(3, 3, 2)])
        self.assertEqual(self.sql(alerts), [("xray-geoip:RU", 1)] * 2)
        (state,) = self.sql("SELECT value FROM manager_metadata WHERE key='activity.alertWindows'")
        self.assertEqual(json.loads(state[0])["clients"]["alice"]["eventTimes"],
                         ["2026-10-06T10:58:00Z", "2026-10-06T10:59:00Z"])

        self.sql("DROP TRIGGER fail_offset")
        self.assertIn("2 parsed, 2 detailed, 2 counter updates, 2 alerts", self.run_sync())
        self.assertEqual(self.offset(), len(data))
        self.assertEqual(self.sql(hosts), first + [("other.example",), ("one.example",)])
        self.assertEqual(self.sql(totals), [(5, 4, 3)])
        self.assertEqual(self.sql(alerts), [("xray-geoip:RU", 1)] * 2 + [("xray-geoip:DE", 1), ("burst", 3)])
        before = self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata")
        self.assertIn("0 parsed", self.run_sync())
        self.assertEqual(self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata"), before)

    def test_only_committed_batches_warn_about_config_only_clients(self):
        config = self.box.config()
        clients = config["inbounds"][1]["settings"]["clients"]
        clients.append(dict(clients[0], email="guest", id="00000000-0000-4000-8000-000000000002"))
        self.box.paths.config.write_text(json.dumps(config))
        guest = LINES[0].split(b"email:")[0] + b"email: guest\n"
        prefix = guest + b"skip\n" * (sync.BATCH_SIZE - 1)
        self.path.write_bytes(prefix + guest * 2 + LINES[1])
        self.sql("""
            CREATE TRIGGER fail_after_guest BEFORE UPDATE ON file_offsets
            WHEN NEW.name='activity-access-log' AND OLD.offset > 0
            BEGIN SELECT RAISE(ABORT, 'offset unavailable'); END
        """)
        failed = self.box.run_cli("activity", "sync")
        self.assertEqual(failed.exit_code, 1)
        self.assertIn("offset unavailable", failed.stderr)
        self.assertEqual(self.offset(), len(prefix))
        self.assertEqual(failed.stdout.count("WARN:"), 1)
        self.assertIn("skipped 1 access log line(s) of client(s) missing from SQLite: guest", failed.stdout)
        self.sql("DROP TRIGGER fail_after_guest")
        resumed = self.run_sync()
        self.assertEqual(resumed.count("WARN:"), 1)
        self.assertIn("skipped 2 access log line(s) of client(s) missing from SQLite: guest", resumed)
        self.assertIn("1 parsed", resumed)
        self.assertNotIn("WARN:", self.run_sync())

    def test_single_connection_including_maintenance_and_no_client_lookup_per_event(self):
        self.assertLessEqual(500, sync.BATCH_SIZE)
        self.assertLessEqual(sync.BATCH_SIZE, 1000)
        # При пороге 3 окно вмещает 1 000 меток. Дальше вытесняется такая же метка.
        self.check_three_batches(LINES[2] * (2 * sync.BATCH_SIZE + 1),
                                 window_writes=2 if sync.BATCH_SIZE < 1000 else 1)

    def test_each_changed_batch_saves_its_window(self):
        self.check_three_batches(LINES[2] * sync.BATCH_SIZE + LINES[3] * sync.BATCH_SIZE + LINES[4],
                                 window_writes=3)

    def check_three_batches(self, data, *, window_writes):
        self.box.paths.error_log.write_bytes(ERROR)
        self.path.write_bytes(data)
        queries = []
        connect = database.connect

        def traced(*args, **kwargs):
            conn = connect(*args, **kwargs)
            conn.set_trace_callback(lambda sql: queries.append(" ".join(sql.upper().split())))
            return conn

        for offsets, windows in ((3, window_writes), (0, 0)):
            queries.clear()
            with mock.patch.object(database, "connect", side_effect=traced) as connections:
                self.run_sync()
            self.assertEqual(connections.call_count, 1)
            self.assertEqual(sum("FROM CLIENTS " in sql for sql in queries), 1)
            self.assertEqual(sum("FROM CLIENT_CREDENTIALS " in sql for sql in queries), 1)
            self.assertEqual(sum("INSERT INTO FILE_OFFSETS" in sql and "'ACTIVITY-ACCESS-LOG'" in sql
                                 for sql in queries), offsets)
            self.assertEqual(sum("INSERT INTO MANAGER_METADATA" in sql and "'ACTIVITY.ALERTWINDOWS'" in sql
                                 for sql in queries), windows)
            self.assertEqual(sum("INSERT INTO MANAGER_METADATA" in sql and "'ACTIVITY.SOURCEMETADATA'" in sql
                                 for sql in queries), 1)
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(2 * sync.BATCH_SIZE + 1,)])
        self.assertEqual(self.sql("SELECT count(*) FROM xray_error_events"), [(1,)])
        self.assertEqual(self.offset(), self.path.stat().st_size)

    def test_skipped_batch_advances_offset_without_rewriting_unchanged_window(self):
        self.path.write_bytes(LINES[2] * sync.BATCH_SIZE + b"skip\n")
        self.reject_duplicate_windows()
        self.assertIn(f"{sync.BATCH_SIZE} parsed", self.run_sync())
        self.assertEqual(self.offset(), self.path.stat().st_size)
        self.assertIn("0 parsed", self.run_sync())

    def test_reloaded_full_window_advances_offset_without_rewriting_identical_json(self):
        self.path.write_bytes(LINES[2] * 1000)
        self.run_sync()
        self.reject_duplicate_windows()
        with self.path.open("ab") as stream:
            stream.write(LINES[2])
        self.assertIn("1 parsed", self.run_sync())
        self.assertEqual(self.offset(), self.path.stat().st_size)
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(1001,)])
        self.assertIn("0 parsed", self.run_sync())

    def reject_duplicate_windows(self):
        self.sql("""
            CREATE TRIGGER reject_duplicate BEFORE INSERT ON manager_metadata
            WHEN NEW.key='activity.alertWindows' AND EXISTS (
                SELECT 1 FROM manager_metadata WHERE key=NEW.key AND value=NEW.value
            )
            BEGIN SELECT RAISE(ABORT, 'unchanged window'); END
        """)

    def test_burst_across_batches_and_unfinished_line_with_multibyte_host(self):
        prefix = b"skip\n" * (sync.BATCH_SIZE - 2) + b"".join(LINES[1:4])
        last = LINES[4].replace(b"one.example", "тест.example".encode())
        split = last.index("т".encode()) + 1
        self.path.write_bytes(prefix + last[:split])
        self.assertIn("3 parsed", self.run_sync())
        self.assertEqual(self.sql("SELECT event_count FROM activity_alert_events WHERE risk='burst'"), [(3,)])
        self.assertEqual(self.offset(), len(prefix))
        with self.path.open("ab") as handle:
            handle.write(last[split:-1])
        self.assertIn("0 parsed", self.run_sync())
        self.assertEqual(self.offset(), len(prefix))
        with self.path.open("ab") as handle:
            handle.write(b"\n")
        self.assertIn("1 parsed", self.run_sync())
        self.assertEqual(self.sql("SELECT host FROM activity_events WHERE id=4"), [("тест.example",)])
        self.assertEqual(self.offset(), len(prefix + last))

    def test_truncated_file_with_incomplete_first_line_resumes_at_zero(self):
        self.path.write_bytes(b"skipped\n")
        self.run_sync()
        self.path.write_bytes(LINES[0][:3])
        self.assertIn("0 parsed", self.run_sync())
        self.assertEqual(self.offset(), 0)
        with self.path.open("ab") as handle:
            handle.write(LINES[0][3:])
        self.assertIn("1 parsed", self.run_sync())
        self.assertEqual(self.offset(), len(LINES[0]))

    def test_truncated_file_resumes_at_zero_after_first_batch_fails_and_file_grows(self):
        prefix = b"".join(LINES[:2])
        self.path.write_bytes(b"x" * len(prefix) + b"\n")
        self.run_sync()
        self.assertEqual(self.offset(), len(prefix) + 1)
        self.path.write_bytes(prefix)
        self.sql("""
            CREATE TRIGGER fail_second BEFORE INSERT ON activity_events
            WHEN (SELECT COUNT(*) FROM activity_events) = 1
            BEGIN SELECT RAISE(ABORT, 'second event'); END
        """)
        self.assertIn("second event", self.run_sync(expected=1))
        self.assertEqual(self.offset(), 0)
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(0,)])

        self.sql("DROP TRIGGER fail_second")
        with self.path.open("ab") as handle:
            handle.write(LINES[2])
        self.assertIn("3 parsed", self.run_sync())
        self.assertEqual(self.offset(), len(prefix + LINES[2]))
        self.assertIn("0 parsed", self.run_sync())
        self.assertEqual(self.sql("SELECT host FROM activity_events ORDER BY id"),
                         [("one.example",), ("203.0.113.7",), ("dns.example",)])
        self.assertEqual(self.sql("SELECT total_events FROM activity_client_counters WHERE bucket_type='day'"), [(3,)])

    def test_blocklist_hit_rolls_back_when_window_write_fails(self):
        blocklist.add_block("one.example")
        self.path.write_bytes(LINES[0].replace(b"geoip-warning-RU", b"blocked"))
        self.sql("""
            CREATE TRIGGER fail_windows BEFORE INSERT ON manager_metadata
            WHEN NEW.key='activity.alertWindows'
            BEGIN SELECT RAISE(ABORT, 'windows unavailable'); END
        """)
        tables = (*PIPELINE, "activity_blocklist_hits", "file_offsets", "manager_metadata")
        before = self.box.db_rows(*tables)
        self.check_state_failure("failed in batch 1; access log offset remains at byte 0: windows unavailable")
        self.assertEqual(self.box.db_rows(*tables), before)
        self.sql("DROP TRIGGER fail_windows")
        self.run_sync()
        self.run_sync()
        self.assertEqual(self.sql("SELECT client_name, hits FROM activity_blocklist_hits"), [("alice", 1)])

    def test_maintenance_failure_does_not_repeat_committed_events(self):
        self.path.write_bytes(LINES[0])
        self.sql("""
            CREATE TRIGGER fail_finish BEFORE INSERT ON manager_metadata
            WHEN NEW.key='activity.sourceMetadata'
            BEGIN SELECT RAISE(ABORT, 'maintenance failed'); END
        """)
        failed = self.box.run_cli("activity", "sync", "--quiet")
        self.assertEqual((failed.exit_code, failed.stdout), (1, ""))
        self.assertIn("maintenance failed after access log sync", failed.stderr)
        self.assertEqual(self.offset(), len(LINES[0]))
        before = self.box.db_rows(*PIPELINE)
        self.sql("DROP TRIGGER fail_finish")
        self.assertIn("0 parsed", self.run_sync())
        self.assertEqual(self.box.db_rows(*PIPELINE), before)

    def test_quiet_read_failure_reaches_cli_without_reconcile(self):
        self.sql("ALTER TABLE file_offsets RENAME TO file_offsets_unavailable")
        with mock.patch.object(activity_sync, "reconcile_xray_config") as reconcile:
            failed = self.box.run_cli("activity", "sync", "--quiet")
        self.assertEqual((failed.exit_code, failed.stdout), (1, ""))
        self.assertIn("ERROR: SQLite activity state cannot be read: no such table: file_offsets", failed.stderr)
        reconcile.assert_not_called()

    def test_corrupt_access_position_stops_before_import_without_overwriting_state(self):
        self.path.write_bytes(LINES[0])
        self.run_sync()
        self.path.write_bytes(LINES[0] + LINES[1])
        for column in ("offset", "inode"):
            with self.subTest(column=column):
                self.sql(f"UPDATE file_offsets SET offset={len(LINES[0])}, inode={self.path.stat().st_ino} "
                         "WHERE name='activity-access-log'")
                self.sql(f"UPDATE file_offsets SET {column}='broken' WHERE name='activity-access-log'")
                tables = (*PIPELINE, "file_offsets", "manager_metadata")
                before = self.box.db_rows(*tables)
                self.check_state_failure(f"invalid access log {column} in file_offsets")
                self.assertEqual(self.box.db_rows(*tables), before)
