"""B7.1. Порции чтения access.log не задают границы транзакций."""

from contextlib import closing
from pathlib import Path
import sqlite3
import tracemalloc
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_activity_t7 import LINES, PIPELINE
from xray_vps_manager.activity import raw_logs, repository, sync
from xray_vps_manager.system import activity_sync


class ActivityChunkTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.path = self.box.paths.access_log
        self.assertEqual(self.box.run_cli("activity", "detail-mode", "all").exit_code, 0)

    def sql(self, statement):
        with closing(sqlite3.connect(self.box.paths.manager_db)) as conn, conn:
            return conn.execute(statement).fetchall()

    def run_sync(self, expected=0):
        messages = []
        self.assertEqual(sync.sync_activity(messages.append), expected, messages)
        return "\n".join(messages)

    def assert_saved(self, count, offset, inode=None):
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(count,)])
        self.assertEqual(self.sql("SELECT coalesce(sum(total_events), 0) FROM activity_client_counters "
                                  "WHERE bucket_type='day'"), [(count,)])
        self.assertEqual(self.sql("SELECT inode, offset FROM file_offsets WHERE name='activity-access-log'"),
                         [(inode if inode is not None else self.path.stat().st_ino, offset)])

    def test_large_tail_peak_does_not_scale_with_unread_bytes(self):
        """XR-REV-039. Раньше весь хвост жил в памяти до записи последнего батча."""
        mib = 1024 * 1024
        block = (b"x" * 1023 + b"\n") * 63 + LINES[2].rstrip().ljust(1023) + b"\n"
        peaks = []
        total = 0
        for size in (mib, 12 * mib):
            start = self.path.stat().st_size
            with self.path.open("ab") as handle:
                for _ in range(size // len(block)):
                    handle.write(block)
            tracemalloc.start()
            try:
                self.run_sync()
                peaks.append(tracemalloc.get_traced_memory()[1])
            finally:
                tracemalloc.stop()
            total += size // len(block)
            self.assert_saved(total, start + size)
            self.assertIn("0 parsed", self.run_sync())
            self.assert_saved(total, start + size)
        self.assertLess(peaks[1] - peaks[0], 2 * mib, peaks)

    def test_lf_around_chunk_boundary_and_split_utf8_in_long_line(self):
        chunk = 256
        long_host = "я".encode() + b"a" * (4 * chunk) + b".example"
        long_line = LINES[0].replace(b"one.example", long_host)
        with mock.patch.object(raw_logs, "ACCESS_LOG_CHUNK_SIZE", chunk):
            for delta in (-1, 0, 1):
                with self.subTest(delta=delta):
                    first = LINES[1].rstrip().ljust(chunk + delta - 2) + b"\r\n"
                    padding = chunk - delta - long_line.index(long_host) - 2
                    data = first + b"x" * padding + b"\n" + long_line + LINES[2]
                    self.assertEqual(data[2 * chunk - 1:2 * chunk + 1], "я".encode())
                    self.path.write_bytes(data)
                    with raw_logs.read_access_tail(self.path, {}) as (_, offset, lines):
                        self.assertEqual(offset, 0)
                        self.assertEqual(list(lines), [first, b"x" * padding + b"\n", long_line, LINES[2]])

    def test_partial_line_through_several_chunks_waits_for_lf(self):
        chunk = 32
        last = LINES[0].replace(b"one.example", "хост.example".encode())
        split = last.index("х".encode()) + 1
        self.path.write_bytes(LINES[1] + last[:split])
        with mock.patch.object(raw_logs, "ACCESS_LOG_CHUNK_SIZE", chunk):
            self.run_sync()
            self.assert_saved(1, len(LINES[1]))
            for part in (last[split:-1], b"\n"):
                with self.path.open("ab") as handle:
                    handle.write(part)
                self.run_sync()
                if part != b"\n":
                    self.assert_saved(1, len(LINES[1]))
            self.assertIn("0 parsed", self.run_sync())
            self.assert_saved(2, len(LINES[1] + last))
            self.assertEqual(self.sql("SELECT host FROM activity_events ORDER BY id DESC LIMIT 1"),
                             [("хост.example",)])

    def test_empty_log_and_replaced_path_during_sync_keep_open_inode(self):
        self.path.write_bytes(b"")
        self.run_sync()
        self.assert_saved(0, 0)
        prefix = b"skip\n" * (sync.BATCH_SIZE - 1) + LINES[0]
        data = prefix + LINES[1]
        self.path.write_bytes(data)
        old = self.path.with_suffix(".old")
        save = repository.save_batch_progress

        def replace_after_first_batch(connection, windows, state):
            save(connection, windows, state)
            if state["offset"] == len(prefix):
                self.path.rename(old)
                self.path.write_bytes(LINES[3])

        with mock.patch.object(raw_logs, "ACCESS_LOG_CHUNK_SIZE", len(prefix)), \
                mock.patch.object(repository, "save_batch_progress", side_effect=replace_after_first_batch):
            self.run_sync()
        self.assert_saved(2, len(data), old.stat().st_ino)
        self.run_sync()
        self.assert_saved(3, len(LINES[3]))
        self.assertIn("0 parsed", self.run_sync())

    def test_append_after_first_batch_is_read_on_next_run(self):
        prefix = b"skip\n" * (sync.BATCH_SIZE - 1) + LINES[0]
        self.path.write_bytes(prefix + LINES[1][:-1])
        save = repository.save_batch_progress

        def append(connection, windows, state):
            save(connection, windows, state)
            if state["offset"] == len(prefix):
                with self.path.open("ab") as handle:
                    handle.write(b"\n" + LINES[2])

        with mock.patch.object(raw_logs, "ACCESS_LOG_CHUNK_SIZE", len(prefix)), \
                mock.patch.object(repository, "save_batch_progress", side_effect=append):
            self.run_sync()
        self.assert_saved(1, len(prefix))
        self.run_sync()
        self.assert_saved(3, self.path.stat().st_size)
        self.assertIn("0 parsed", self.run_sync())

    def truncate_after_first_batch(self, *, keep_prefix):
        prefix = b"skip\n" * (sync.BATCH_SIZE - 1) + LINES[0]
        self.path.write_bytes(prefix + LINES[1])
        save = repository.save_batch_progress

        def truncate(connection, windows, state):
            save(connection, windows, state)
            if state["offset"] == len(prefix):
                with self.path.open("r+b") as handle:
                    handle.truncate(len(prefix) if keep_prefix else 0)

        with mock.patch.object(raw_logs, "ACCESS_LOG_CHUNK_SIZE", len(prefix)), \
                mock.patch.object(repository, "save_batch_progress", side_effect=truncate):
            self.assertIn("access log truncated during read", self.run_sync(expected=1))
        return len(prefix)

    def test_truncated_during_read_resets_offset_before_file_grows_back(self):
        """167-R01. Прежняя позиция пропускала начало выросшего заново журнала."""
        previous = self.truncate_after_first_batch(keep_prefix=False)
        self.assert_saved(1, 0)
        count = previous // len(LINES[2]) + 2
        self.path.write_bytes(LINES[2] * count)
        self.run_sync()
        self.assert_saved(1 + count, self.path.stat().st_size)
        self.assertIn("0 parsed", self.run_sync())

    def test_truncated_during_read_keeps_offset_when_committed_prefix_survives(self):
        previous = self.truncate_after_first_batch(keep_prefix=True)
        self.assert_saved(1, previous)
        with self.path.open("ab") as handle:
            handle.write(LINES[2])
        self.run_sync()
        self.assert_saved(2, previous + len(LINES[2]))
        self.assertIn("0 parsed", self.run_sync())

    def watch_access_log(self, fail_at=None, *, fail_close=False):
        opened = []
        original = Path.open

        def watch(path, *args, **kwargs):
            handle = original(path, *args, **kwargs)
            if path == self.path and handle.mode == "rb":
                opened.append(handle)
                read = handle.read

                def checked(size):
                    self.assertGreater(size, 0)
                    self.assertLessEqual(size, raw_logs.ACCESS_LOG_CHUNK_SIZE)
                    if handle.tell() == fail_at:
                        raise OSError("read interrupted")
                    return read(size)

                self.enterContext(mock.patch.object(handle, "read", checked))
                if fail_close:
                    close = handle.close

                    def interrupted_close():
                        close()
                        raise OSError("close interrupted")

                    self.enterContext(mock.patch.object(handle, "close", interrupted_close))
            return handle

        self.enterContext(mock.patch.object(Path, "open", watch))
        return opened

    def test_close_error_keeps_commits_and_runs_maintenance_and_reconcile(self):
        self.path.write_bytes(LINES[0])
        opened = self.watch_access_log(fail_close=True)
        for options in ((), ("--quiet",)):
            with (
                self.subTest(options=options),
                mock.patch.object(activity_sync, "reconcile_xray_config", return_value=None) as reconcile,
                mock.patch.object(sync, "run_independent_maintenance", wraps=sync.run_independent_maintenance) as maintenance,
            ):
                result = self.box.run_cli("activity", "sync", *options)
                self.assertEqual((result.exit_code, result.stderr), (1, ""))
                if options:
                    self.assertEqual(result.stdout, "")
                else:
                    self.assertIn("Cannot read access log: close interrupted", result.stdout)
                    self.assertIn("Activity maintenance saved", result.stdout)
                self.assertTrue(opened[-1].closed)
                self.assert_saved(1, len(LINES[0]))
                maintenance.assert_called_once()
                reconcile.assert_called_once_with(periodic=True)

    def test_close_error_does_not_hide_read_error(self):
        self.path.write_bytes(LINES[0])
        opened = self.watch_access_log(fail_at=0, fail_close=True)
        with mock.patch.object(activity_sync, "reconcile_xray_config", return_value=None) as reconcile:
            result = self.box.run_cli("activity", "sync")
        self.assertEqual((result.exit_code, result.stderr), (1, ""))
        self.assertIn("Cannot read access log: read interrupted", result.stdout)
        self.assertNotIn("close interrupted", result.stdout)
        self.assertIn("Activity maintenance saved", result.stdout)
        reconcile.assert_called_once_with(periodic=True)
        self.assertTrue(opened[0].closed)

    def test_close_error_does_not_hide_offset_failure(self):
        self.path.write_bytes(LINES[0])
        opened = self.watch_access_log(fail_close=True)
        with mock.patch.object(repository, "save_batch_progress", side_effect=sqlite3.OperationalError("offset failed")), \
                mock.patch.object(activity_sync, "reconcile_xray_config") as reconcile:
            result = self.box.run_cli("activity", "sync", "--quiet")
        self.assertEqual((result.exit_code, result.stdout), (1, ""))
        self.assertIn("offset failed", result.stderr)
        self.assertNotIn("close interrupted", result.stderr)
        reconcile.assert_not_called()
        self.assertTrue(opened[0].closed)
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(0,)])

    def test_quiet_read_error_before_first_batch_preserves_position(self):
        self.path.write_bytes(LINES[0])
        self.run_sync()
        self.path.write_bytes(LINES[0] + LINES[1])
        opened = self.watch_access_log(fail_at=len(LINES[0]))
        with mock.patch.object(activity_sync, "reconcile_xray_config", return_value=None) as reconcile:
            failed = self.box.run_cli("activity", "sync", "--quiet")
            self.assertEqual((failed.exit_code, failed.stdout, failed.stderr), (1, "", ""))
            reconcile.assert_called_once_with(periodic=True)
        self.assertTrue(opened[0].closed)
        self.assert_saved(1, len(LINES[0]))

    def test_read_error_discards_incomplete_batch_and_closes_log(self):
        prefix = b"skip\n" * (sync.BATCH_SIZE - 1) + LINES[0]
        data = prefix + b"".join(LINES[1:])
        self.path.write_bytes(data)
        chunk = len(prefix + LINES[1]) + 1
        opened = self.watch_access_log(fail_at=chunk)
        with mock.patch.object(raw_logs, "ACCESS_LOG_CHUNK_SIZE", chunk), \
                mock.patch.object(activity_sync, "reconcile_xray_config", return_value=None) as reconcile:
            result = self.box.run_cli("activity", "sync")
            self.assertEqual(result.exit_code, 1)
            self.assertIn("Cannot read access log: read interrupted", result.stdout)
            self.assertIn("Activity maintenance saved", result.stdout)
            reconcile.assert_called_once_with(periodic=True)
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].closed)
        self.assert_saved(1, len(prefix))
        self.run_sync()
        self.assert_saved(len(LINES), len(data))
        self.assertIn("0 parsed", self.run_sync())

    def test_event_failure_in_second_batch_closes_before_reading_third(self):
        prefix = b"skip\n" * (sync.BATCH_SIZE - 1) + LINES[0]
        second = LINES[1] + LINES[2] + b"skip\n" * (sync.BATCH_SIZE - 2)
        data = prefix + second + LINES[3]
        self.path.write_bytes(data)
        self.sql("""
            CREATE TRIGGER fail_event BEFORE INSERT ON activity_events
            WHEN (SELECT count(*) FROM activity_events) = 2
            BEGIN SELECT RAISE(ABORT, 'event interrupted'); END
        """)
        opened = self.watch_access_log(fail_at=len(prefix + second))
        with mock.patch.object(raw_logs, "ACCESS_LOG_CHUNK_SIZE", len(prefix + second)):
            self.assertIn("event interrupted", self.run_sync(expected=1))
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].closed)
        self.assert_saved(1, len(prefix))
        self.sql("DROP TRIGGER fail_event")
        self.run_sync()
        self.assert_saved(4, len(data))
        self.assertIn("0 parsed", self.run_sync())

    def test_first_offset_failure_rolls_back_everything_and_closes_log(self):
        data = b"".join(LINES)
        self.path.write_bytes(data)
        self.sql("""
            CREATE TRIGGER fail_first BEFORE INSERT ON file_offsets
            WHEN NEW.name='activity-access-log'
            BEGIN SELECT RAISE(ABORT, 'first offset'); END
        """)
        tables = (*PIPELINE, "manager_metadata", "file_offsets")
        before = self.box.db_rows(*tables)
        opened = self.watch_access_log()
        with mock.patch.object(raw_logs, "ACCESS_LOG_CHUNK_SIZE", 31):
            failed = self.box.run_cli("activity", "sync", "--quiet")
        self.assertEqual((failed.exit_code, failed.stdout), (1, ""))
        self.assertIn("first offset", failed.stderr)
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].closed)
        self.assertEqual(self.box.db_rows(*tables), before)
        self.sql("DROP TRIGGER fail_first")
        self.run_sync()
        self.assert_saved(len(LINES), len(data))
        self.assertIn("0 parsed", self.run_sync())
