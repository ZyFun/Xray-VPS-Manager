"""VIREI-269, корзина B. До нового access.log дочитываем подтверждённый архив."""

from contextlib import closing
import fcntl
import gzip
import os
import sqlite3
import unittest
from unittest.mock import patch

from tests.support.sandbox import Sandbox
from tests.test_activity_t7 import ACCESS, DAY, LINES, PIPELINE
from xray_vps_manager.activity import blocklist, raw_logs, sync
from xray_vps_manager.core import access_log_files, clock, copytruncate, indexed_gzip, settings
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import clients as sqlite_clients


class ActivityGenerationsTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.path = self.box.paths.access_log
        self.cli("detail-mode", "all")
        self.cli("risk-limits", "set", "3", "5", "50", "20")

    def cli(self, *args, expected=0):
        result = self.box.run_cli("activity", *args)
        self.assertEqual(result.exit_code, expected, result)
        return result.stdout + result.stderr

    def sql(self, statement):
        with closing(sqlite3.connect(self.box.paths.manager_db)) as db, db:
            return db.execute(statement).fetchall()

    def position(self):
        return self.sql("SELECT inode, offset FROM file_offsets WHERE name='activity-access-log'")[0]

    def totals(self, count, *, detailed=None):
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(count if detailed is None else detailed,)])
        self.assertEqual(self.sql("SELECT bucket_type, sum(total_events) FROM activity_client_counters "
                                  "GROUP BY bucket_type ORDER BY bucket_type"), [("day", count), ("hour", count)])

    def rotate(self, prefix, late, suffix=b"", *, during="read"):
        self.path.write_bytes(prefix)
        owner, name = {
            "read": (raw_logs, "_complete_lines"),
            "compress": (gzip, "compress"),
            "publish": (copytruncate, "_publish_and_truncate"),
        }[during]
        original = getattr(owner, name)
        inode = self.path.stat().st_ino
        with self.path.open("ab", buffering=0) as writer:
            self.assertTrue(fcntl.fcntl(writer.fileno(), fcntl.F_GETFL) & os.O_APPEND)
            calls = 0

            def append_once(*args, **kwargs):
                nonlocal calls
                calls += 1
                if calls == 1:
                    self.assertEqual(writer.write(late), len(late))
                return original(*args, **kwargs)

            with patch.object(owner, name, append_once):
                self.cli("rotate-raw-logs")
            self.assertGreaterEqual(calls, 2 if during == "publish" else 1)
            self.assertEqual(self.position(), (inode, prefix.rfind(b"\n") + 1))
            self.assertEqual(os.fstat(writer.fileno()).st_ino, self.path.stat().st_ino)
            writer.write(suffix)
        record = copytruncate.last_rotation(self.path)
        archive = copytruncate.archive_path(self.path, record.stamp)
        self.assertEqual(gzip.decompress(archive.read_bytes()), prefix + late)
        self.assertEqual(self.path.read_bytes(), suffix)
        self.assertEqual(self.box.processes.calls, [])
        return record

    def consume_traffic(self, record, offset, expected):
        batch = access_log_files.read_traffic_batch(self.path, {"inode": record.previous, "offset": offset})
        self.assertTrue(batch.sealed)
        self.assertFalse(batch.lines.more)
        self.assertEqual(batch.lines.data, expected)
        access_log_files.remove_traffic_archive(batch.path)
        self.assertFalse(batch.path.with_suffix(".index").exists())

    def check_repeat(self, record):
        self.assertEqual(self.position(), (record.current, self.path.stat().st_size))
        tables = (*PIPELINE, "activity_blocklist_hits", "file_offsets", "manager_metadata")
        before = self.box.db_rows(*tables)
        messages = []
        self.assertEqual(sync.sync_activity(messages.append), 0, messages)
        self.assertIn("0 parsed", messages[-1])
        self.assertEqual(self.box.db_rows(*tables), before)
        self.assertEqual(self.box.processes.calls, [])

    def test_append_after_fstat_traffic_first_and_expiry(self):
        record = self.rotate(LINES[0], LINES[1], LINES[2])
        active = copytruncate.activity_reference_path(self.path, record.stamp)
        traffic = copytruncate.reference_path(self.path, record.stamp)
        self.assertTrue(active.samefile(traffic))
        self.assertTrue(active.with_suffix(".index").samefile(traffic.with_suffix(".index")))
        self.consume_traffic(record, len(LINES[0]), LINES[1])
        archive = copytruncate.archive_path(self.path, record.stamp)
        os.utime(archive, (0, 0))
        self.assertEqual(raw_logs.prune_rotated_logs(self.path, 1), 0)
        self.assertIn("2 parsed, 2 detailed", self.cli("sync"))
        self.totals(3)
        self.check_repeat(record)
        self.assertFalse(active.exists())
        self.assertEqual(raw_logs.prune_rotated_logs(self.path, 1), 1)
        self.assertFalse(archive.exists())

    def test_backfill_waits_for_activity_but_not_traffic(self):
        record = self.rotate(LINES[0], LINES[1])
        modes = (("--dry-run",), ("--apply", "--yes"))
        before = self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata")
        for mode in modes:
            with self.subTest(mode=mode):
                result = self.cli("backfill", "all", DAY, DAY, *mode, expected=1)
                self.assertIn("xray-activity sync", result)
                self.assertEqual(self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata"), before)
        self.cli("sync")
        self.totals(2)
        self.assertTrue(copytruncate.reference_path(self.path, record.stamp).exists())
        for mode in modes:
            self.assertIn("Duplicates: 2", self.cli("backfill", "all", DAY, DAY, *mode))
        self.check_repeat(record)
        self.totals(2)

    def test_archived_detail_respects_shorter_retention_at_manager_midnight(self):
        blocklist.add_block("one.example")
        with clock.frozen(self.box.now, local_timezone=clock.timezone_named("UTC")):
            prefix = LINES[0].replace(b"13:40:00", b"20:59:58")
            before = LINES[4].replace(b"14:02:00", b"20:59:59").replace(b"direct", b"blocked")
            boundary = LINES[2].replace(b"13:59:00", b"21:00:00")
            record = self.rotate(prefix, before + boundary)
        with clock.frozen(clock.parse_time("2026-10-06T21:01:00Z"), local_timezone=clock.timezone_named("UTC")):
            self.cli("retention", "1")
            self.totals(1, detailed=0)
            self.assertEqual(sync.sync_activity(self.fail_if_error), 0)
            self.assertEqual(self.sql("SELECT event_time FROM activity_events"), [("2026-10-06T21:00:00Z",)])
            self.totals(3, detailed=1)
            self.assertEqual(self.sql("SELECT hits FROM activity_blocklist_hits"), [(1,)])
            self.assertEqual(self.sql("SELECT event_count FROM activity_alert_events WHERE risk='burst'"), [(3,)])
            self.check_repeat(record)

    def test_three_lines_during_compression_match_unrotated_pipeline(self):
        # Сравниваем все поля, порядок событий, риски, окна и итоги с непрерывным чтением.
        with Sandbox() as control:
            for args in (("detail-mode", "all"), ("risk-limits", "set", "3", "5", "50", "20")):
                self.assertEqual(control.run_cli("activity", *args).exit_code, 0)
            control.paths.access_log.write_bytes(ACCESS)
            self.assertEqual(control.run_cli("activity", "sync").exit_code, 0)
            expected = control.db_rows(*PIPELINE)
            with database.session() as connection:
                windows = connection.execute("SELECT value FROM manager_metadata WHERE key='activity.alertWindows'").fetchone()[0]
        prefix = b"x" * (indexed_gzip.BLOCK_SIZE - 1) + b"\n" + LINES[0]
        late = b"".join(LINES[1:4])
        record = self.rotate(prefix, late, LINES[4], during="compress")
        with patch.object(database, "connect", wraps=database.connect) as connections:
            self.assertEqual(sync.sync_activity(self.fail_if_error), 0)
        self.assertEqual(connections.call_count, 1)
        self.totals(5)
        self.assertEqual(self.box.db_rows(*PIPELINE), expected)
        self.assertEqual(self.sql("SELECT value FROM manager_metadata WHERE key='activity.alertWindows'"), [(windows,)])
        self.assertEqual(self.sql("SELECT event_count FROM activity_alert_events WHERE risk='burst'"), [(3,)])
        self.consume_traffic(record, len(prefix), late)
        self.check_repeat(record)

    def fail_if_error(self, message):
        if message.startswith("ERROR"):
            self.fail(message)

    def test_second_copy_empty_new_generation_and_incomplete_line(self):
        late = LINES[1] + LINES[2][:-1]
        record = self.rotate(LINES[0], late, during="publish")
        self.cli("sync")
        self.totals(2)
        self.assertEqual(self.position(), (record.current, 0))
        self.path.write_bytes(b"\n" + LINES[3])
        self.cli("sync")
        self.totals(3)
        self.assertEqual(self.sql("SELECT host FROM activity_events ORDER BY id")[-1], ("other.example",))
        self.check_repeat(record)

    def test_second_archive_batch_failure_restores_offset_windows_and_blocklist_hit(self):
        blocklist.add_block("one.example")
        first = b"skip\n" * (sync.BATCH_SIZE - 2) + LINES[1] + LINES[2]
        last = LINES[3] + LINES[4].replace(b"direct", b"blocked")
        record = self.rotate(LINES[0], first + last, LINES[4])
        self.consume_traffic(record, len(LINES[0]), first + last)
        boundary = len(LINES[0] + first)
        self.sql(f"""
            CREATE TRIGGER fail_offset BEFORE UPDATE ON file_offsets
            WHEN NEW.name='activity-access-log' AND OLD.offset={boundary}
            BEGIN SELECT RAISE(ABORT, 'second offset'); END
        """)
        self.assertIn("failed in batch 2", self.cli("sync", expected=1))
        self.assertEqual(self.position(), (record.previous, boundary))
        self.totals(3)
        self.assertEqual(self.sql("SELECT hits FROM activity_blocklist_hits"), [])
        self.assertEqual(self.sql("SELECT event_count FROM activity_alert_events WHERE risk='burst'"), [])
        self.sql("DROP TRIGGER fail_offset")
        self.assertEqual(sync.sync_activity(self.fail_if_error), 0)
        self.totals(6)
        self.assertEqual(self.sql("SELECT hits FROM activity_blocklist_hits"), [(1,)])
        self.assertEqual(self.sql("SELECT event_count FROM activity_alert_events WHERE risk='burst'"), [(3,)])
        self.check_repeat(record)

    def test_shortened_archive_after_failed_pre_sync_reset(self):
        self.path.write_bytes(ACCESS)
        self.cli("sync")
        self.path.write_bytes(LINES[1])
        self.sql("""
            CREATE TRIGGER reject_reset BEFORE UPDATE ON file_offsets
            WHEN NEW.name='activity-access-log' AND NEW.offset=0
            BEGIN SELECT RAISE(ABORT, 'cannot reset'); END
        """)
        self.assertIn("WARN: rotating anyway", self.cli("rotate-raw-logs", expected=1))
        record = copytruncate.last_rotation(self.path)
        self.assertEqual(self.position(), (record.previous, len(ACCESS)))
        self.sql("DROP TRIGGER reject_reset")
        self.path.write_bytes(LINES[2])
        self.cli("sync")
        self.totals(7)
        self.assertEqual(self.sql("SELECT host FROM activity_events ORDER BY id")[-2:],
                         [("203.0.113.7",), ("dns.example",)])
        self.check_repeat(record)

    def test_no_clients_releases_shortened_archive_without_reading_live_file(self):
        self.path.write_bytes(ACCESS)
        self.cli("sync")
        self.path.write_bytes(LINES[1])
        self.box.paths.config.write_text("{}")
        with database.write_session() as connection:
            sqlite_clients.delete_client(connection, "alice")
        with patch.object(raw_logs, "read_access_tail", side_effect=AssertionError("read live file")):
            self.cli("rotate-raw-logs")
            record = copytruncate.last_rotation(self.path)
            self.assertEqual(self.position(), (record.previous, len(ACCESS)))
            self.path.write_bytes(LINES[2])
            for _ in range(2):
                self.assertEqual(sync.sync_activity(self.fail_if_error), 0)
        self.assertEqual(self.position(), (record.current, 0))
        self.assertFalse(list(raw_logs.activity_archives(self.path)))

    def test_failed_pre_sync_during_second_rotation_keeps_both_generations(self):
        first = self.rotate(LINES[0], LINES[1], LINES[2])
        self.sql("""
            CREATE TRIGGER fail_event BEFORE INSERT ON activity_events
            BEGIN SELECT RAISE(ABORT, 'no insert'); END
        """)
        self.assertIn("WARN: rotating anyway", self.cli("rotate-raw-logs", expected=1))
        second = copytruncate.last_rotation(self.path)
        self.assertEqual(first.current, second.previous)
        self.assertEqual(self.position(), (first.previous, len(LINES[0])))
        self.consume_traffic(first, len(LINES[0]), LINES[1])
        self.consume_traffic(second, 0, LINES[2])
        self.path.write_bytes(LINES[3] + LINES[4])
        self.assertIn("no insert", self.cli("sync", expected=1))
        self.totals(1)
        self.sql("DROP TRIGGER fail_event")
        self.cli("enable")
        self.cli("sync")
        self.totals(5)
        self.assertEqual(self.sql("SELECT host FROM activity_events ORDER BY id"),
                         [("one.example",), ("203.0.113.7",), ("dns.example",), ("other.example",), ("one.example",)])
        self.check_repeat(second)

    def test_interrupt_after_generation_commit_before_unlink(self):
        record = self.rotate(LINES[0], LINES[1], LINES[2])
        with patch.object(raw_logs, "release_activity_archive", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            sync.sync_activity(self.fail_if_error)
        self.assertEqual(self.position(), (record.current, 0))
        self.totals(2)
        self.cli("sync")
        self.totals(3)
        self.check_repeat(record)
        self.assertEqual(list(raw_logs.activity_archives(self.path)), [])

    def test_unavailable_index_blocks_new_file_and_retry_resumes_in_selected_mode(self):
        self.cli("detail-mode", "off")
        record = self.rotate(LINES[0], LINES[1], ACCESS)
        self.consume_traffic(record, len(LINES[0]), LINES[1])
        index = copytruncate.activity_reference_path(self.path, record.stamp).with_suffix(".index")
        offline = index.rename(index.with_suffix(".offline"))
        self.assertIn("Incomplete indexed", self.cli("sync", expected=1))
        self.totals(1, detailed=0)
        self.assertEqual(self.position(), (record.previous, len(LINES[0])))
        offline.rename(index)
        self.cli("detail-clients", "set", "alice")
        self.cli("detail-mode", "selected")
        self.cli("sync")
        self.totals(7, detailed=6)
        self.check_repeat(record)

    def test_partial_line_completed_across_blocks_and_fast_regrowth(self):
        padding = b"x" * (indexed_gzip.BLOCK_SIZE - len(LINES[0]) - 12) + b"\n"
        prefix = padding + LINES[0] + LINES[1][:30]
        record = self.rotate(prefix, LINES[1][30:], b"skip\n" * 14000 + LINES[2])
        self.assertGreater(self.path.stat().st_size, record.size)
        self.cli("sync")
        self.totals(3)
        self.check_repeat(record)

    def test_generation_boundary_restores_connection_mode_on_commit_and_rollback(self):
        with database.session() as connection:
            for fail in (False, True):
                try:
                    with database.durable_write_transaction(connection):
                        self.assertEqual(connection.execute("PRAGMA synchronous").fetchone()[0], 3)
                        if fail:
                            raise InterruptedError
                except InterruptedError:
                    self.assertTrue(fail)
                self.assertEqual(connection.execute("PRAGMA synchronous").fetchone()[0], 1)

    def test_transition_failure_retries_only_the_uncommitted_generation_boundary(self):
        record = self.rotate(LINES[0], LINES[1], LINES[2])
        self.sql(f"""
            CREATE TRIGGER fail_transition BEFORE UPDATE ON file_offsets
            WHEN NEW.name='activity-access-log' AND NEW.inode={record.current}
            BEGIN SELECT RAISE(ABORT, 'cannot advance generation'); END
        """)
        self.assertIn("cannot advance generation", self.cli("sync", expected=1))
        self.totals(2)
        self.assertEqual(self.position(), (record.previous, record.size))
        self.assertEqual(list(raw_logs.activity_archives(self.path)), [record])
        self.sql("DROP TRIGGER fail_transition")
        self.cli("sync")
        self.totals(3)
        self.check_repeat(record)

    def test_unpublished_activity_link_failure_rolls_back_both_queues(self):
        self.path.write_bytes(ACCESS)
        link = os.link

        def fail_activity_record(src, dst, **kwargs):
            if ".activity-" in str(dst) and str(dst).endswith(".indexed"):
                raise OSError("cannot publish activity")
            return link(src, dst, **kwargs)

        with patch.object(os, "link", fail_activity_record):
            self.assertIn("cannot publish activity", self.cli("rotate-raw-logs", expected=1))
        self.assertEqual(self.path.read_bytes(), ACCESS)
        self.assertFalse(list(self.path.parent.glob(".access.log.*-*.index*")))
        self.assertFalse(list(self.path.parent.glob("access.log.*.gz")))
        self.cli("rotate-raw-logs")
        self.cli("sync")
        self.totals(5)

    def test_legacy_traffic_only_archive_is_not_automatically_imported(self):
        record = self.rotate(LINES[0], LINES[1], LINES[2])
        # На диске 3.4.1 была только пара ссылок для трафика.
        reference = copytruncate.activity_reference_path(self.path, record.stamp)
        reference.unlink()
        reference.with_suffix(".index").unlink()
        self.cli("sync")
        self.totals(2)
        self.check_repeat(record)
        self.consume_traffic(record, len(LINES[0]), LINES[1])

    def test_enable_on_replaced_file_does_not_replay_committed_archive(self):
        """269-SR-001. Новый физический inode не является курсором старого поколения."""
        self.rotate(LINES[0], b"")
        self.path.rename(self.path.with_suffix(".old"))
        self.path.write_bytes(LINES[1])
        self.cli("enable")
        self.assertEqual(self.position(), (self.path.stat().st_ino, len(LINES[1])))
        with self.path.open("ab") as writer:
            writer.write(LINES[2])
        self.assertIn("1 parsed, 1 detailed", self.cli("sync"))
        self.totals(2)
        self.assertEqual(self.sql("SELECT host FROM activity_events ORDER BY id"), [("one.example",), ("dns.example",)])

    def test_replacement_drains_old_mode_before_enable_and_preserves_it_on_failure(self):
        self.cli("disable")
        record = self.rotate(LINES[0], LINES[1])
        self.consume_traffic(record, len(LINES[0]), LINES[1])
        self.path.rename(self.path.with_suffix(".old"))
        self.path.write_bytes(LINES[2])
        env = self.box.paths.server_env.read_bytes()
        self.sql("""
            CREATE TRIGGER reject_archive BEFORE UPDATE ON file_offsets
            WHEN NEW.name='activity-access-log' BEGIN SELECT RAISE(ABORT, 'archive unavailable'); END
        """)
        self.assertIn("archive unavailable", self.cli("enable", expected=1))
        self.assertEqual(self.position(), (record.previous, len(LINES[0])))
        self.assertEqual(list(raw_logs.activity_archives(self.path)), [record])
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)
        self.totals(1, detailed=0)
        self.sql("DROP TRIGGER reject_archive")
        self.cli("detail-mode", "all")
        self.assertEqual(self.position(), (self.path.stat().st_ino, len(LINES[2])))
        self.totals(2, detailed=0)
        self.assertEqual(list(raw_logs.activity_archives(self.path)), [])
        with self.path.open("ab") as writer:
            writer.write(LINES[3])
        self.cli("sync")
        self.totals(3, detailed=1)
        self.assertEqual(self.sql("SELECT host FROM activity_events"), [("other.example",)])

    def replaced_before_rotation(self):
        self.path.write_bytes(LINES[0])
        self.cli("sync")
        self.cli("disable")
        self.path.rename(self.path.with_suffix(".old"))
        first = LINES[1] + b"skip\n" * (sync.BATCH_SIZE - 1)
        self.path.write_bytes(first + LINES[2])
        self.sql("""
            CREATE TRIGGER fail_pre_sync BEFORE UPDATE ON file_offsets
            WHEN NEW.name='activity-access-log' BEGIN SELECT RAISE(ABORT, 'pre-sync'); END
        """)
        self.assertIn("WARN: rotating anyway", self.cli("rotate-raw-logs", expected=1))
        self.sql("DROP TRIGGER fail_pre_sync")
        self.path.write_bytes(LINES[3])
        return copytruncate.last_rotation(self.path), len(first)

    def check_retried_enable(self, record, count):
        self.assertEqual(self.sql("SELECT value FROM manager_metadata WHERE key='activity.pendingEnable'"),
                         [(str(self.path),)])
        self.cli("enable")
        self.assertFalse(list(raw_logs.activity_archives(self.path)))
        self.assertEqual(self.position(), (record.current, self.path.stat().st_size))
        self.assertFalse(self.sql("SELECT value FROM manager_metadata WHERE key='activity.pendingEnable'"))
        self.cli("sync")
        self.totals(count, detailed=1)
        with self.path.open("ab") as stream:
            stream.write(LINES[4])
        self.cli("sync")
        self.totals(count + 1, detailed=2)
        self.check_repeat(record)

    def test_retry_enable_after_second_archive_batch_failure(self):
        record, boundary = self.replaced_before_rotation()
        self.sql(f"""
            CREATE TRIGGER fail_second BEFORE UPDATE ON file_offsets
            WHEN NEW.name='activity-access-log' AND OLD.offset={boundary}
            BEGIN SELECT RAISE(ABORT, 'second offset'); END
        """)
        self.assertIn("second offset", self.cli("enable", expected=1))
        self.assertEqual(self.position(), (record.previous, boundary))
        self.totals(2, detailed=1)
        self.sql("DROP TRIGGER fail_second")
        self.check_retried_enable(record, 3)

    def fail_enable_env(self):
        record, _ = self.replaced_before_rotation()
        with patch.object(settings, "replace_env_if_unchanged", side_effect=OSError("env failure")):
            self.assertIn("env failure", self.cli("enable", expected=1))
        self.assertEqual(self.position(), (record.current, 0))
        self.totals(3, detailed=1)
        return record

    def test_retry_enable_after_env_failure(self):
        record = self.fail_enable_env()
        hidden = self.path.rename(self.path.with_suffix(".hidden"))
        self.cli("enable", expected=1)
        hidden.rename(self.path)
        self.check_retried_enable(record, 3)

    def test_retry_enable_after_env_failure_and_intervening_sync(self):
        record = self.fail_enable_env()
        self.cli("sync")
        self.totals(4, detailed=1)
        with self.path.open("ab") as stream:
            stream.write(LINES[1])
        self.check_retried_enable(record, 4)

    def check_no_clients(self, *, traffic_first, late):
        record = self.rotate(LINES[0], late, LINES[2])
        archive = copytruncate.archive_path(self.path, record.stamp)
        os.utime(archive, (0, 0))
        if traffic_first:
            self.consume_traffic(record, len(LINES[0]), late)
        self.box.paths.config.write_text("{}")
        with database.write_session() as connection:
            sqlite_clients.delete_client(connection, "alice")
        messages = []
        with patch.object(raw_logs, "read_access_tail", side_effect=AssertionError("read live file")):
            self.assertEqual(sync.sync_activity(messages.append), 0)
        self.assertIn("No clients found", messages[0])
        self.assertEqual(self.position(), (record.current, 0))
        self.assertFalse(list(raw_logs.activity_archives(self.path)))
        if not traffic_first:
            self.assertEqual(raw_logs.prune_rotated_logs(self.path, 1), 0)
            self.consume_traffic(record, len(LINES[0]), late)
        self.assertEqual(raw_logs.prune_rotated_logs(self.path, 1), 1)
        self.assertFalse(archive.exists())

    def test_no_clients_releases_completed_archive_after_traffic(self):
        """269-SR-002. Отсутствие клиентов не удерживает дочитанное поколение."""
        self.check_no_clients(traffic_first=True, late=b"")

    def test_no_clients_skips_unknown_archived_lines_before_traffic(self):
        self.check_no_clients(traffic_first=False, late=LINES[1])
