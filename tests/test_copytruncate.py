"""VIREI-170. Ротация двух открытых журналов и восстановление файловой очереди."""

from contextlib import ExitStack
from dataclasses import replace
import errno
import gzip
import os
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_activity_t7 import ACCESS, ERROR, LINES
from tests.test_client_manager_lock import lock_is_free
from xray_vps_manager.activity import raw_logs, rotation, sync
from xray_vps_manager.core import access_log_files, clock, copytruncate, fs, indexed_gzip
from xray_vps_manager.core.errors import LockTimeout
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity


class CopytruncateTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.access = self.box.paths.access_log
        self.error = self.box.paths.error_log
        self.assertEqual(self.box.run_cli("activity", "detail-mode", "all").exit_code, 0)
        self.access.write_bytes(LINES[0])
        self.error.write_bytes(ERROR)

    def rotate(self, expected=0):
        messages = []
        result = rotation.rotate_raw_logs(only_if_due=True, log=messages.append)
        self.assertEqual(result, expected, messages)
        self.assertEqual(self.box.processes.calls, [])
        return "\n".join(messages)

    def archives(self, path):
        return [gzip.decompress(item.read_bytes()) for item in sorted(path.parent.glob(path.name + ".*.gz"))]

    def test_neither_log_can_redirect_truncate_to_another_file(self):
        for path in (self.access, self.error):
            with self.subTest(path=path.name):
                target = path.rename(path.with_suffix(".original"))
                data = target.read_bytes()
                path.symlink_to(target)
                self.assertIn("Unexpected log type", self.rotate(1))
                with self.assertRaises(OSError):
                    copytruncate.rotate(path, "20261229-010203000000Z", indexed=path == self.access)
                self.assertEqual(target.read_bytes(), data)
                self.assertEqual(self.archives(path), [])
                path.unlink()
                target.rename(path)

    def test_replaced_staging_directory_cannot_redirect_record_or_truncate_source(self):
        publish = copytruncate._publish
        stage = self.access.with_name(".access.log.copy")
        other = self.access.with_name("other")
        other.mkdir(mode=0o700)
        target = self.access.with_name("untouched")
        target.write_bytes(b"original")
        (other / "record").symlink_to(target)
        (other / "armed").write_bytes(b"unrelated")

        def substitute(path, record, opened):
            stage.rename(stage.with_suffix(".moved"))
            stage.symlink_to(other, target_is_directory=True)
            publish(path, record, opened)

        with mock.patch.object(copytruncate, "_publish", side_effect=substitute):
            self.assertIn("replaced", self.rotate(1))
        self.rotate(1)  # Восстановление тоже не должно перейти по ссылке.
        self.assertEqual(target.read_bytes(), b"original")
        self.assertEqual((other / "armed").read_bytes(), b"unrelated")
        self.assertEqual(self.access.read_bytes(), LINES[0])
        self.assertFalse(self.archives(self.access))

    def test_replaced_stage_after_publish_cancels_only_own_files(self):
        publish = copytruncate._publish
        stage = self.access.with_name(".access.log.copy")

        def substitute(path, record, opened):
            publish(path, record, opened)
            stage.rename(stage.with_suffix(".moved"))
            stage.mkdir(mode=0o700)
            (stage / "prepared").write_bytes(b"unrelated")

        with mock.patch.object(copytruncate, "_publish", side_effect=substitute):
            self.assertIn("replaced", self.rotate(1))
        self.assertEqual((stage / "prepared").read_bytes(), b"unrelated")
        self.assertFalse((stage / "armed").exists())
        self.assertEqual(self.access.read_bytes(), LINES[0])
        self.assertFalse(self.archives(self.access))

    def test_replacing_path_with_symlink_to_open_inode_aborts_truncate(self):
        publish = copytruncate._publish

        def replace_path(path, record, stage):
            publish(path, record, stage)
            path.symlink_to(path.rename(path.with_suffix(".original")))

        with mock.patch.object(copytruncate, "_publish", side_effect=replace_path):
            self.rotate(1)
        self.assertEqual(self.access.read_bytes(), LINES[0])
        self.assertEqual(self.archives(self.access), [])

    def test_traffic_lock_entry_failure_discards_only_unpublished_copy(self):
        stage = self.access.with_name(".access.log.copy")
        for error in (LockTimeout("busy"), OSError(errno.ENOSPC, "full")):
            def fail_entry(*_args):
                self.assertTrue((stage / "archive.gz").is_file())
                self.assertTrue((stage / "index").is_file())
                raise error

            guard = mock.MagicMock()
            guard.__enter__.side_effect = fail_entry
            with self.subTest(error=error), mock.patch.object(copytruncate, "traffic_lock", return_value=guard):
                self.assertIn(str(error), self.rotate(1))
                guard.__enter__.assert_called_once()
                self.assertFalse(stage.exists())
                self.assertEqual(self.access.read_bytes(), LINES[0])
                self.assertFalse(self.archives(self.access))
        self.rotate()
        self.assertEqual(self.archives(self.access), [LINES[0]])

    def test_lock_io_failure_is_reported_without_changing_rotation_state(self):
        for lock in ("manager_lock", "activity_lock"):
            with self.subTest(lock=lock), mock.patch.object(rotation, lock, side_effect=OSError(errno.ENOSPC, lock)):
                result = self.box.run_cli("activity", "rotate-raw-logs", "--due")
                self.assertEqual(result.exit_code, 1)
                self.assertIn("raw log rotation failed", result.stdout)
                self.assertIn(lock, result.stdout)
                self.assertEqual(result.stderr, "")
                self.assertEqual(rotation._load_state(), {})
                self.assertEqual(self.access.read_bytes(), LINES[0])
                self.assertEqual(self.error.read_bytes(), ERROR)
        with database.session() as conn:
            self.assertEqual(conn.execute(
                "SELECT sum(event_count) FROM xray_error_events WHERE component='xray-logrotate'"
            ).fetchone()[0], 2)

    def test_final_directory_sync_failure_preserves_committed_due_date(self):
        finish = copytruncate.finish_run

        def fail_final_sync(path):
            with mock.patch.object(fs, "sync_path", side_effect=OSError("directory sync failed")):
                finish(path)

        with mock.patch.object(copytruncate, "finish_run", side_effect=fail_final_sync):
            self.assertIn("directory sync failed", self.rotate(1))
        state = rotation._load_state()
        self.assertIn("lastRunDate", state)
        self.assertEqual(state["lastError"], "directory sync failed")
        self.access.write_bytes(ACCESS)
        self.assertIn("not due", self.rotate())
        self.assertEqual(self.access.read_bytes(), ACCESS)
        self.assertEqual(self.archives(self.access), [LINES[0]])

    def test_previous_file_at_staging_path_is_not_removed(self):
        existing = self.access.with_name(".access.log.copy")
        existing.write_bytes(b"previous copy")
        self.rotate(1)
        self.assertEqual(existing.read_bytes(), b"previous copy")
        self.assertEqual(self.access.read_bytes(), LINES[0])

    def test_open_append_writers_and_fast_regrowth_reset_activity_and_errors_once(self):
        with ExitStack() as stack:
            logs = (self.access, self.error)
            writers = [stack.enter_context(path.open("ab", buffering=0)) for path in logs]
            for path in logs:
                path.chmod(0o640)
            self.rotate()
            for path, writer in zip(logs, writers):
                self.assertEqual(path.stat().st_ino, os.fstat(writer.fileno()).st_ino)
                self.assertEqual(path.stat().st_mode & 0o777, 0o640)
                self.assertEqual(path.read_bytes(), b"")
            self.assertEqual(self.archives(self.access), [LINES[0]])
            self.assertEqual(self.archives(self.error), [ERROR])
            writers[0].write(ACCESS)
            writers[1].write(ERROR.replace(b"fixture", b"first") + ERROR.replace(b"fixture", b"second"))
        self.assertEqual(self.access.read_bytes(), ACCESS)
        for _ in range(2):
            self.assertEqual(sync.sync_activity(self.fail_on_error), 0)
        with database.session() as conn:
            self.assertEqual(conn.execute("SELECT sum(total_events) FROM activity_client_counters "
                                          "WHERE bucket_type='day'").fetchone()[0], 6)
            self.assertEqual([tuple(row) for row in conn.execute(
                "SELECT message,event_count FROM xray_error_events ORDER BY message"
            )], [("first warning", 1), ("fixture warning", 1), ("second warning", 1)])
            for path in logs:
                row, = conn.execute("SELECT inode,offset FROM file_offsets WHERE path=?", (str(path),))
                self.assertNotEqual(row[0], path.stat().st_ino)
                self.assertEqual(row[1], path.stat().st_size)
        self.assertIn("not due", self.rotate())

    def fail_on_error(self, text):
        if text.startswith("ERROR"):
            self.fail(text)

    def test_renumbered_volume_keeps_committed_offsets_and_unread_queue(self):
        self.rotate()
        self.access.write_bytes(LINES[1])
        self.error.write_bytes(ERROR.replace(b"fixture", b"next"))
        self.assertEqual(sync.sync_activity(self.fail_on_error), 0)
        for path in (self.access, self.error):
            record = copytruncate.last_rotation(path)
            # Моделируем запись старого номера тома до перезагрузки.
            marker = path.with_name(f".{path.name}.generation")
            marker.write_bytes(replace(record, device=record.device + 1).encode())
            self.assertEqual(copytruncate.active_generation(path, path.stat()), record.current)
        self.assertEqual(sync.sync_activity(self.fail_on_error), 0)
        batch = access_log_files.read_traffic_batch(self.access, {})
        self.assertEqual(batch.lines.data, LINES[0])
        self.assertEqual(len(batch.generations), 2)
        with database.session() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM activity_events").fetchone()[0], 2)
            self.assertEqual(conn.execute("SELECT sum(total_events) FROM activity_client_counters "
                                          "WHERE bucket_type='day'").fetchone()[0], 2)
            self.assertEqual(conn.execute("SELECT sum(event_count) FROM xray_error_events").fetchone()[0], 2)
        self.access.rename(self.access.with_suffix(".previous"))
        self.access.write_bytes(LINES[1])
        info = self.access.stat()
        self.assertEqual(copytruncate.active_generation(self.access, info), info.st_ino)

    def test_continuous_append_stops_copy_and_releases_locks_for_both_logs(self):
        read = copytruncate._LiveLog.read
        block = b"x" * indexed_gzip.BLOCK_SIZE

        def growing_read(stream, size):
            nonlocal written
            self.assertLess(written, 20)
            writer.write(block)
            written += 1
            return read(stream, size)

        for path in (self.access, self.error):
            with self.subTest(path=path.name):
                self.access.write_bytes(b"")
                path.write_bytes(block)
                written = 0
                with path.open("ab", buffering=0) as writer, \
                        mock.patch.object(copytruncate._LiveLog, "read", growing_read):
                    self.assertIn("grew too fast", self.rotate(1))
                self.assertEqual(path.read_bytes(), block * (written + 1))
                self.assertFalse(self.archives(path))
                self.assertFalse(path.with_name(f".{path.name}.copy").exists())
                self.assertTrue(lock_is_free(self.box.paths.manager_lock))
                self.assertTrue(lock_is_free(self.box.paths.activity_lock))

    def test_copy_follows_append_and_retries_growth_during_close(self):
        data = b"x" * indexed_gzip.BLOCK_SIZE + b"\n"
        self.access.write_bytes(data)
        compress = gzip.compress
        written = False

        def append_during_copy(*args, **kwargs):
            nonlocal written
            self.assertTrue(lock_is_free(self.box.paths.traffic_lock))
            if not written:
                written = True
                with self.access.open("ab") as writer:
                    writer.write(LINES[1])
            return compress(*args, **kwargs)

        close = copytruncate._write_gzip

        def append_after_copy(source, target):
            close(source, target)
            if self.error.stat().st_size == len(ERROR):
                with self.error.open("ab") as writer:
                    writer.write(b"late\n")

        with mock.patch.object(gzip, "compress", side_effect=append_during_copy), \
                mock.patch.object(copytruncate, "_write_gzip", side_effect=append_after_copy):
            self.rotate()
        self.assertEqual(self.archives(self.access), [data + LINES[1]])
        self.assertEqual(self.archives(self.error), [ERROR + b"late\n"])
        self.assertEqual(access_log_files.read_traffic_batch(self.access, {}).lines.data, data + LINES[1])

    def test_invalid_middle_offset_preserves_original_before_truncate(self):
        data = b"x" * (3 * indexed_gzip.BLOCK_SIZE)
        self.access.write_bytes(data)
        copy = indexed_gzip.copy_indexed_gzip

        def damage(raw, archive, index, **options):
            result = copy(raw, archive, index, **options)
            # Первое и конечное смещения верны, порядок при сдвиге на байт тоже.
            with open(index, "r+b", opener=options["opener"]) as handle:
                position = indexed_gzip._HEADER.size + indexed_gzip._OFFSET.size
                handle.seek(position)
                offset, = indexed_gzip._OFFSET.unpack(handle.read(indexed_gzip._OFFSET.size))
                handle.seek(position)
                handle.write(indexed_gzip._OFFSET.pack(offset + 1))
            return result

        with mock.patch.object(indexed_gzip, "copy_indexed_gzip", side_effect=damage):
            self.assertIn("Changed gzip block offsets", self.rotate(1))
        self.assertEqual(self.access.read_bytes(), data)
        self.assertEqual(self.archives(self.access), [])
        self.assertFalse(access_log_files.traffic_archives(self.access))
        self.rotate()
        self.assertEqual(self.archives(self.access), [data])

    def test_copy_index_publish_and_fsync_fail_before_truncate(self):
        full = OSError(errno.ENOSPC, "disk full")
        for owner, name in ((indexed_gzip, "copy_indexed_gzip"), (indexed_gzip.IndexedGzip, "validate_layout"),
                            (copytruncate, "_publish"), (fs, "sync_path")):
            with self.subTest(name=name), mock.patch.object(owner, name, side_effect=full):
                self.rotate(1)
                self.assertEqual(self.access.read_bytes(), LINES[0])
                self.assertEqual(self.error.read_bytes(), ERROR)
                self.assertFalse(self.archives(self.access))
                self.assertFalse(access_log_files.traffic_archives(self.access))
                self.assertTrue(rotation.rotation_due()[0])
        self.rotate()
        self.assertEqual(self.archives(self.access), [LINES[0]])

    def test_error_gzip_close_failure_retries_only_second_log_even_after_queue_drains(self):
        close = gzip.GzipFile.close

        def fail_close(handle):
            close(handle)
            raise OSError("gzip close failed")

        with mock.patch.object(gzip.GzipFile, "close", fail_close):
            self.assertIn("gzip close failed", self.rotate(1))
        self.assertTrue(rotation.rotation_due()[0])
        self.assertEqual(self.error.read_bytes(), ERROR)
        self.assertFalse(self.archives(self.error))
        self.assertEqual(self.archives(self.access), [LINES[0]])
        ref, = access_log_files.traffic_archives(self.access)
        access_log_files.remove_traffic_archive(ref)
        self.access.write_bytes(ACCESS)
        self.rotate()
        self.assertEqual(self.access.read_bytes(), ACCESS)
        self.assertEqual(self.archives(self.access), [LINES[0]])
        self.assertEqual(self.archives(self.error), [ERROR])
        self.assertEqual(len(rotation._load_state()["lastRotatedFiles"]), 2)
        self.assertFalse(rotation.rotation_due()[0])

    def test_existing_archives_and_concurrent_publication_are_never_replaced(self):
        stamp = access_log_files.next_traffic_archive_stamp(self.access, clock.now())
        existing = copytruncate.archive_path(self.error, stamp)
        existing.write_bytes(gzip.compress(b"earlier"))
        publish = copytruncate._publish

        def collide(path, record, stage):
            self.assertNotEqual(record.stamp, stamp)
            copytruncate.archive_path(path, record.stamp).write_bytes(gzip.compress(b"concurrent"))
            publish(path, record, stage)

        with mock.patch.object(copytruncate, "_publish", side_effect=collide):
            self.rotate(1)
        self.assertEqual(self.archives(self.access), [b"concurrent"])
        self.assertEqual(self.access.read_bytes(), LINES[0])
        self.rotate()
        self.assertEqual(self.archives(self.access), [b"concurrent", LINES[0]])
        self.assertEqual(self.archives(self.error), [b"earlier", ERROR])

    def test_yesterdays_retry_does_not_suppress_todays_scheduled_rotation(self):
        with mock.patch.object(rotation.settings, "raw_log_rotate_time", return_value="00:00"):
            with mock.patch.object(copytruncate, "_write_gzip", side_effect=OSError("full")):
                self.rotate(1)
            yesterday = copytruncate.unfinished_run(self.access)
            self.assertEqual(yesterday.local_date, "2026-10-06")
            self.access.write_bytes(ACCESS)
            # В Москве уже новый день, в UTC дата ещё не сменилась.
            with clock.frozen(clock.now().replace(hour=22)):
                self.rotate()
                self.assertEqual(self.archives(self.access), [LINES[0], ACCESS])
                self.assertEqual(self.archives(self.error), [ERROR])
                state = rotation._load_state()
                self.assertNotEqual(state["lastStamp"], yesterday.stamp)
                self.assertEqual(state["lastRunDate"], "2026-10-07")
                self.access.write_bytes(LINES[0])
                self.assertIn("not due", self.rotate())
                self.assertEqual(self.access.read_bytes(), LINES[0])

    def test_conflict_on_second_archive_resumes_with_another_name(self):
        publish = copytruncate._publish

        def collide(path, record, stage):
            if path == self.error:
                copytruncate.archive_path(path, record.stamp).write_bytes(gzip.compress(b"existing"))
            publish(path, record, stage)

        with mock.patch.object(copytruncate, "_publish", side_effect=collide):
            self.rotate(1)
        self.access.write_bytes(ACCESS)
        self.assertEqual(self.error.read_bytes(), ERROR)
        self.rotate()
        self.assertEqual(self.archives(self.error), [b"existing", ERROR])
        self.assertEqual(self.archives(self.access), [LINES[0]])
        self.assertEqual(self.access.read_bytes(), ACCESS)
        self.assertIsNone(copytruncate.unfinished_run(self.access))
        self.assertFalse(rotation.rotation_due()[0])

    def test_failed_enable_preserves_disabled_settings_and_offset(self):
        self.assertEqual(self.box.run_cli("activity", "disable").exit_code, 0)
        original = self.box.paths.server_env.read_bytes()
        with database.session() as conn:
            offset = sqlite_activity.get_access_log_state(conn)
        self.access.with_name(".access.log.generation").write_bytes(b"invalid")
        result = self.box.run_cli("activity", "enable")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("Cannot read access log position", result.stderr + result.stdout)
        self.assertEqual(self.box.paths.server_env.read_bytes(), original)
        with database.session() as conn:
            self.assertEqual(sqlite_activity.get_detail_mode(conn), "off")
            self.assertEqual(sqlite_activity.get_access_log_state(conn), offset)

    def test_backfill_waits_for_stable_generation_in_preview_and_apply(self):
        stage = self.access.with_name(".access.log.copy")
        stage.mkdir(mode=0o700)
        for phase in ("prepared", "armed"):
            marker = stage / phase
            marker.touch()
            for mode in (("--dry-run",), ("--apply", "--yes")):
                with self.subTest(phase=phase, mode=mode):
                    result = self.box.run_cli("activity", "backfill", "all", "2026-10-06", "2026-10-06", *mode)
                    self.assertEqual(result.exit_code, 1)
                    self.assertIn("Retry rotate-raw-logs", result.stderr + result.stdout)
            marker.unlink()
        with database.session() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM activity_events").fetchone()[0], 0)

    def test_interruption_after_publication_before_arming_rolls_back_own_links(self):
        publish = copytruncate._publish

        def interrupted(*args):
            publish(*args)
            raise KeyboardInterrupt

        with mock.patch.object(copytruncate, "_publish", side_effect=interrupted), \
                mock.patch.object(copytruncate, "_cancel"), self.assertRaises(KeyboardInterrupt):
            self.rotate()
        self.assertEqual(self.access.read_bytes(), LINES[0])
        with self.assertRaisesRegex(OSError, "Unfinished"):
            access_log_files.read_traffic_batch(self.access, {})
        with self.access.open("ab") as writer:
            writer.write(LINES[1])
        self.rotate()
        self.assertEqual(self.archives(self.access), [LINES[0] + LINES[1]])
        self.assertEqual(len(access_log_files.traffic_archives(self.access)), 1)

    def test_denied_truncate_cancels_publication_and_allows_retry(self):
        truncate = os.ftruncate
        source = self.access.stat()
        stage = self.access.with_name(".access.log.copy")
        denied = []

        def deny_log_only(fd, length):
            if not os.path.samestat(source, os.fstat(fd)):
                return truncate(fd, length)
            self.assertTrue((stage / "armed").is_file())
            self.assertEqual(self.archives(self.access), [LINES[0]])
            reference, = access_log_files.traffic_archives(self.access)
            self.assertTrue(reference.with_suffix(".index").is_file())
            denied.append(length)
            raise PermissionError(errno.EPERM, "denied")

        with mock.patch.object(os, "ftruncate", side_effect=deny_log_only):
            self.assertIn("denied", self.rotate(1))
        self.assertEqual(denied, [0])
        self.assertFalse(stage.exists())
        self.assertFalse(access_log_files.traffic_archives(self.access))
        self.assertFalse(self.archives(self.access))
        self.assertEqual(self.access.read_bytes(), LINES[0])
        self.assertEqual(access_log_files.read_traffic_batch(self.access, {}).lines.data, LINES[0])
        self.rotate()
        self.assertEqual(self.archives(self.access), [LINES[0]])

    def test_failed_sync_after_truncate_keeps_armed_and_preserves_late_append(self):
        sync_file = os.fsync
        inode = self.access.stat().st_ino

        def fail_after_truncate(fd):
            if os.fstat(fd).st_ino == inode:
                raise PermissionError(errno.EPERM, "sync denied")
            sync_file(fd)

        with mock.patch.object(os, "fsync", side_effect=fail_after_truncate):
            self.assertIn("sync denied", self.rotate(1))
        self.assertEqual(self.access.read_bytes(), b"")
        with self.assertRaisesRegex(OSError, "Unfinished"):
            copytruncate.require_stable(self.access)
        self.access.write_bytes(b"new\n")
        self.rotate()
        self.assertEqual(self.access.read_bytes(), b"new\n")
        self.assertEqual(self.archives(self.access), [LINES[0]])

    def test_interrupted_after_truncate_finishes_without_truncating_new_bytes(self):
        with mock.patch.object(copytruncate, "_commit", side_effect=OSError("interrupted")):
            self.rotate(1)
        self.assertEqual(self.access.read_bytes(), b"")
        self.access.write_bytes(b"new\n")
        self.rotate()
        self.assertEqual(self.access.read_bytes(), b"new\n")
        self.assertEqual(self.archives(self.access), [LINES[0]])
        self.assertEqual(self.archives(self.error), [ERROR])
        self.assertEqual(access_log_files.read_traffic_batch(self.access, {}).lines.data, LINES[0])

    def test_ambiguous_same_size_after_crash_stops_both_readers_and_retry(self):
        with mock.patch.object(copytruncate, "_truncate", side_effect=OSError("uncertain")):
            self.rotate(1)
        for payload in (LINES[0], ACCESS):
            self.access.write_bytes(payload)
            with mock.patch.object(copytruncate, "_truncate") as truncate:
                self.assertIn("Ambiguous", self.rotate(1))
                truncate.assert_not_called()
            self.assertEqual(self.access.read_bytes(), payload)
            self.assertEqual(self.archives(self.access), [LINES[0]])
            self.assertEqual(self.error.read_bytes(), ERROR)
            self.assertTrue(rotation.rotation_due()[0])
            self.assertEqual(sync.sync_activity(lambda _: None), 1)
            with self.assertRaisesRegex(OSError, "Unfinished"):
                access_log_files.traffic_log_horizon(self.access)
            with self.assertRaisesRegex(OSError, "Unfinished"):
                raw_logs.prune_rotated_logs(self.access, 1)

    def test_commit_before_crash_skips_access_even_after_fast_regrowth(self):
        commit = copytruncate._commit

        def interrupted(path, stage):
            commit(path, stage)
            raise KeyboardInterrupt

        with mock.patch.object(copytruncate, "_commit", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
            self.rotate()
        self.access.write_bytes(ACCESS)
        self.rotate()
        self.assertEqual(self.access.read_bytes(), ACCESS)
        self.assertEqual(self.archives(self.access), [LINES[0]])
        self.assertEqual(self.archives(self.error), [ERROR])

    def test_expiry_collects_orphan_index_after_interrupted_queue_cleanup(self):
        """VIREI-269. Осиротевший индекс убирается только после дочитывания активностью."""
        self.rotate()
        ref, = access_log_files.traffic_archives(self.access)
        archive, = self.access.parent.glob("access.log.*.gz")
        index = ref.with_suffix(".index")
        os.utime(archive, (clock.now().timestamp(),) * 2)
        ref.unlink()  # Прерывание перед вторым unlink в remove_traffic_archive.
        self.assertEqual(raw_logs.prune_rotated_logs(self.access, 1), 0)
        self.assertTrue(index.exists())
        os.utime(archive, (0, 0))
        self.assertEqual(raw_logs.prune_rotated_logs(self.access, 1), 0)
        self.assertEqual(sync.sync_activity(self.fail_on_error), 0)
        self.assertEqual(raw_logs.prune_rotated_logs(self.access, 1), 1)
        self.assertFalse(archive.exists())
        self.assertFalse(index.exists())

    def test_invalid_index_does_not_consume_or_drop_generation(self):
        self.rotate()
        ref, = access_log_files.traffic_archives(self.access)
        index = ref.with_suffix(".index")
        saved = index.read_bytes()
        offline = index.rename(index.with_suffix(".offline"))
        with self.assertRaisesRegex(OSError, "Incomplete") as failure:
            access_log_files.read_traffic_batch(self.access, {})
        self.assertNotIsInstance(failure.exception, FileNotFoundError)
        offline.rename(index)
        index.write_bytes(b"short")
        with self.assertRaisesRegex(OSError, "index"):
            access_log_files.read_traffic_batch(self.access, {})
        self.assertTrue(ref.exists())
        index.write_bytes(saved)
        self.assertEqual(access_log_files.read_traffic_batch(self.access, {}).lines.data, LINES[0])
