"""B7.7, XR-REV-060. Общая позиция чтения при включении подробного журнала."""

from dataclasses import replace
import unittest
from unittest.mock import patch

from tests.support.sandbox import Sandbox
from tests.test_activity_menu_t7 import VERSION
from tests.test_activity_t7 import ACCESS, LINES, PIPELINE
from xray_vps_manager.core import access_log_files, copytruncate, settings
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity


class ActivityEnableTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.path = self.box.paths.access_log

    def cli(self, *args):
        result = self.box.run_cli("activity", *args)
        self.assertEqual((result.exit_code, result.stderr), (0, ""))
        return result.stdout

    def position(self):
        with database.session() as connection:
            state = activity.get_access_log_state(connection)
        return state.get("inode"), state.get("offset")

    def append(self, data):
        with self.path.open("ab") as stream:
            stream.write(data)

    def menu_all(self):
        def run_activity(argv, **kwargs):
            self.assertEqual(argv, ["xray-activity", "detail-mode", "all"])
            return self.box.processes.ok(self.cli(*argv[1:]))

        processes = self.box.processes
        processes.script({VERSION: processes.ok("Xray 26.1.1\n")})
        processes.script_program("xray-activity", run_activity)
        result = self.box.run_menu(["4", "2", "2", "2", "0", "0", "0"])
        self.assertEqual((result.exit_code, result.stderr), (0, ""))
        self.assertIn("Detailed activity mode: all", result.stdout)

    def test_menu_starts_at_byte_size_and_preserves_unread_tail(self):
        config = self.box.paths.config.read_bytes()
        prefix = "пропуск\n".encode() + LINES[0]
        self.path.write_bytes(prefix)
        self.menu_all()
        start = (self.path.stat().st_ino, len(prefix))
        self.assertEqual(self.position(), start)
        self.assertIn("0 parsed", self.cli("sync"))
        self.append(LINES[1])
        self.menu_all()
        self.assertEqual(self.position(), start)
        self.assertIn("1 parsed, 1 detailed, 1 counter updates, 1 alerts", self.cli("sync"))
        saved = self.box.db_rows(*PIPELINE, "file_offsets")
        self.assertIn("0 parsed", self.cli("sync"))
        self.assertEqual(self.box.db_rows(*PIPELINE, "file_offsets"), saved)
        self.assertEqual(self.box.paths.config.read_bytes(), config)

    def test_enable_initializes_once_then_reinitializes_for_replacement(self):
        self.path.write_bytes("начало\n".encode() + ACCESS)
        self.assertIn("current access.log position", self.cli("enable"))
        self.assertEqual(self.position(), (self.path.stat().st_ino, self.path.stat().st_size))
        self.assertIn("0 parsed", self.cli("sync"))
        self.path.rename(self.path.with_suffix(".old"))
        self.path.write_bytes(LINES[0])
        self.cli("detail-mode", "all")
        self.assertEqual(self.position(), (self.path.stat().st_ino, len(LINES[0])))
        self.append(LINES[1])
        self.assertIn("1 parsed, 1 detailed", self.cli("sync"))

    def assert_access_synced_once(self):
        self.assertIn("5 parsed, 5 detailed, 5 counter updates, 3 alerts", self.cli("sync"))
        saved = self.box.db_rows(*PIPELINE, "file_offsets")
        self.assertIn("0 parsed", self.cli("sync"))
        self.assertEqual(self.box.db_rows(*PIPELINE, "file_offsets"), saved)

    def check_first_events(self, enable):
        self.path.unlink(missing_ok=True)
        enable()
        self.assertEqual(self.position(), (None, 0))
        self.path.write_bytes(ACCESS)
        enable()
        self.assertEqual(self.position(), (None, 0))
        self.assert_access_synced_once()

    def test_enable_before_log_creation_preserves_the_first_events(self):
        self.check_first_events(lambda: self.cli("enable"))

    def test_menu_before_log_creation_preserves_the_first_events(self):
        self.check_first_events(self.menu_all)

    def queue_before_first_sync(self):
        self.path.unlink()
        self.cli("enable")
        self.cli("disable")
        self.append(LINES[0])
        with database.write_session() as db:
            db.execute("""
                CREATE TRIGGER reject_offset BEFORE UPDATE ON file_offsets
                WHEN NEW.name='activity-access-log' BEGIN SELECT RAISE(ABORT, 'pre-sync'); END
            """)
        result = self.box.run_cli("activity", "rotate-raw-logs")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("rotating anyway", result.stdout)
        with database.write_session() as db:
            db.execute("DROP TRIGGER reject_offset")
        self.assertEqual(self.position(), (None, 0))

    def test_waiting_before_first_sync_keeps_zero_for_same_file(self):
        self.queue_before_first_sync()
        self.append(LINES[1])
        self.cli("enable")
        self.assertEqual(self.position(), (None, 0))
        self.assertIn("2 parsed, 2 detailed", self.cli("sync"))
        self.assertIn("0 parsed", self.cli("sync"))

    def test_waiting_before_first_sync_after_volume_renumbering(self):
        self.queue_before_first_sync()
        self.append(LINES[1])
        record = copytruncate.last_rotation(self.path)
        # У файла и всех жёстких ссылок тот же том, в записи остался старый номер.
        marker = copytruncate.activity_reference_path(self.path, record.stamp)
        marker.write_bytes(replace(record, device=record.device + 1).encode())
        self.assertEqual(copytruncate.active_generation(self.path, self.path.stat()), record.current)
        self.cli("enable")
        self.assertEqual(self.position(), (None, 0))
        self.assertIn("2 parsed, 2 detailed, 2 counter updates", self.cli("sync"))
        self.assertEqual(self.position(), (record.current, len(LINES[1])))
        before = self.box.db_rows(*PIPELINE, "file_offsets")
        self.assertIn("0 parsed", self.cli("sync"))
        self.assertEqual(self.box.db_rows(*PIPELINE, "file_offsets"), before)

    def test_waiting_before_first_sync_drains_old_file_after_replacement(self):
        self.queue_before_first_sync()
        self.path.rename(self.path.with_suffix(".old"))
        self.append(LINES[1])
        self.cli("enable")
        self.assertEqual(self.position(), (self.path.stat().st_ino, len(LINES[1])))
        with database.session() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM activity_events").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT sum(total_events) FROM activity_client_counters "
                                        "WHERE bucket_type='hour'").fetchone()[0], 1)
        self.append(LINES[2])
        self.assertIn("1 parsed, 1 detailed", self.cli("sync"))
        self.assertIn("0 parsed", self.cli("sync"))

    def test_disable_without_a_saved_position_does_not_enable_import(self):
        self.cli("disable")
        self.path.write_bytes(ACCESS)
        self.menu_all()
        self.assertEqual(self.position(), (self.path.stat().st_ino, len(ACCESS)))
        self.assertIn("0 parsed", self.cli("sync"))

    def mode_state(self):
        return self.box.paths.server_env.read_bytes(), self.box.db_rows(
            "manager_metadata", "file_offsets", "activity_capture_clients",
        )

    def test_disable_rolls_back_on_sql_error_then_retry_preserves_unread_events(self):
        """177-A01. Отказ записи режима не должен выключать только флаг server.env."""
        self.cli("enable")
        self.append(LINES[0])
        before = self.mode_state()
        with database.write_session() as db:
            db.execute("""
                CREATE TRIGGER reject_mode BEFORE INSERT ON manager_metadata
                WHEN NEW.key='activity.detailMode' AND NEW.value='off'
                BEGIN SELECT RAISE(ABORT, 'mode failed'); END
            """)
        result = self.box.run_cli("activity", "disable")
        self.assertEqual((result.exit_code, result.stdout), (1, ""))
        self.assertIn("mode failed", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(self.mode_state(), before)
        self.assertIn("1 parsed, 1 detailed, 1 counter updates", self.cli("sync"))
        with database.write_session() as db:
            db.execute("DROP TRIGGER reject_mode")
        self.append(LINES[1])
        self.cli("disable")
        self.assertIn("1 parsed, 0 detailed, 1 counter updates", self.cli("sync"))
        self.assertIn("0 parsed", self.cli("sync"))

    def test_mode_switch_rolls_back_if_source_metadata_cannot_be_saved(self):
        self.cli("enable")
        before = self.mode_state()
        with database.write_session() as db:
            db.execute("""
                CREATE TRIGGER reject_metadata BEFORE INSERT ON manager_metadata
                WHEN NEW.key='activity.sourceMetadata'
                BEGIN SELECT RAISE(ABORT, 'metadata failed'); END
            """)
        for args in (("disable",), ("detail-mode", "off"), ("detail-mode", "selected")):
            with self.subTest(args=args):
                result = self.box.run_cli("activity", *args)
                self.assertEqual(result.exit_code, 1)
                self.assertIn("metadata failed", result.stderr)
                self.assertEqual(self.mode_state(), before)

    def test_mode_switch_rolls_back_on_late_env_error(self):
        self.cli("enable")
        self.cli("detail-clients", "set", "alice")
        replace = settings.replace_env_if_unchanged

        def fail_after_rename(data, *, expected):
            replace(data, expected=expected)
            if expected == before[0]:
                raise OSError("late env failure")

        for args in (("disable",), ("detail-mode", "off"), ("detail-mode", "selected")):
            with self.subTest(args=args):
                self.cli("detail-mode", "off" if args[-1] == "selected" else "all")
                before = self.mode_state()
                with patch.object(settings, "replace_env_if_unchanged", side_effect=fail_after_rename):
                    result = self.box.run_cli("activity", *args)
                self.assertEqual(result.exit_code, 1)
                self.assertIn("late env failure", result.stderr)
                self.assertEqual(self.mode_state(), before)

    def test_disable_restores_env_if_commit_is_rejected(self):
        self.cli("enable")
        before = self.mode_state()
        with database.write_session() as db:
            db.execute("CREATE TABLE parent(id INTEGER PRIMARY KEY)")
            db.execute("CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)")
            db.execute("""
                CREATE TRIGGER reject_commit AFTER UPDATE ON manager_metadata
                WHEN NEW.key='activity.detailMode'
                BEGIN INSERT INTO child VALUES (1); END
            """)
        result = self.box.run_cli("activity", "disable")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("FOREIGN KEY", result.stderr)
        self.assertEqual(self.mode_state(), before)

    def test_off_and_selected_never_rewrite_saved_offset_or_windows(self):
        self.cli("enable")
        self.append(LINES[0])
        self.cli("sync")
        self.cli("detail-clients", "set", "alice")
        config = self.box.paths.config.read_bytes()
        with database.write_session() as db:
            metadata = activity.get_source_metadata(db)
            db.execute("""
                CREATE TRIGGER reject_position BEFORE INSERT ON file_offsets
                BEGIN SELECT RAISE(ABORT, 'unexpected offset write'); END
            """)
            db.execute("""
                CREATE TRIGGER reject_windows BEFORE INSERT ON manager_metadata
                WHEN NEW.key='activity.alertWindows'
                BEGIN SELECT RAISE(ABORT, 'unexpected window write'); END
            """)
        for args, mode in (
            (("disable",), "off"), (("detail-mode", "selected"), "selected"), (("detail-mode", "off"), "off"),
        ):
            with self.subTest(args=args):
                self.cli(*args)
                enabled = mode != "off"
                self.assertEqual(self.box.env()["ACTIVITY_LOGGING_ENABLED"], str(enabled).lower())
                with database.session() as db:
                    self.assertEqual(activity.get_detail_mode(db), mode)
                    self.assertEqual(activity.get_source_metadata(db), {**metadata, "enabled": enabled})
                    self.assertEqual(activity.list_detail_clients(db), ["alice"])
                self.assertEqual(self.box.paths.config.read_bytes(), config)

    def test_zero_offset_survives_mode_switches_and_temporarily_missing_log(self):
        self.cli("sync")
        start = (self.path.stat().st_ino, 0)
        self.assertEqual(self.position(), start)
        self.append(LINES[0])
        self.cli("detail-clients", "set", "alice")
        for mode in ("selected", "off"):
            self.cli("detail-mode", mode)
            self.assertEqual(self.position(), start)
        moved = self.path.rename(self.path.with_suffix(".away"))
        self.cli("enable")
        moved.rename(self.path)
        self.cli("enable")
        self.cli("detail-mode", "all")
        self.assertEqual(self.position(), start)
        self.assertIn("alice", self.cli("detail-clients"))
        self.assertIn("1 parsed, 1 detailed, 1 counter updates, 1 alerts", self.cli("sync"))

    def test_enable_after_truncation_keeps_the_shorter_file_readable(self):
        self.path.write_bytes(ACCESS)
        self.cli("sync")
        old = self.position()
        self.path.write_bytes(LINES[0])
        self.cli("enable")
        self.assertEqual(self.position(), (old[0], 0))
        self.assertIn("1 parsed, 1 detailed", self.cli("sync"))
        self.assertEqual(self.position(), (old[0], len(LINES[0])))
        self.assertIn("0 parsed", self.cli("sync"))

    def check_regrowth(self, initial, enable):
        self.path.write_bytes(initial)
        self.cli("sync")
        generation, offset = self.position()
        self.assertEqual(offset, len(initial))
        self.path.write_bytes(b"")
        enable()
        self.assertEqual(self.position(), (generation, 0))
        self.append(ACCESS)
        self.assert_access_synced_once()

    def test_enable_before_regrowth_to_the_same_size(self):
        self.check_regrowth(ACCESS, lambda: self.cli("enable"))

    def test_menu_before_regrowth_past_offset_in_current_generation(self):
        self.path.write_bytes(LINES[0])
        self.cli("rotate-raw-logs")
        self.check_regrowth(LINES[0], self.menu_all)

    def test_copytruncate_preserves_previous_and_current_generation_offsets(self):
        physical = self.path.stat().st_ino
        self.path.write_bytes(LINES[0])
        for _ in range(2):
            self.cli("rotate-raw-logs")
            record = copytruncate.last_rotation(self.path)
            self.assertEqual(self.path.stat().st_ino, physical)
            self.assertNotEqual(record.current, physical)
            self.assertEqual(self.position(), (record.previous, record.size))
            self.cli("enable")
            self.assertEqual(self.position(), (record.previous, record.size))
            self.append(ACCESS)
            self.cli("enable")
            self.assertEqual(self.position(), (record.previous, record.size))
            self.assertIn("5 parsed, 5 detailed, 5 counter updates", self.cli("sync"))
            self.append(LINES[1])
            self.cli("detail-mode", "all")
            self.assertEqual(self.position(), (record.current, len(ACCESS)))
            self.assertIn("1 parsed, 1 detailed, 1 counter updates", self.cli("sync"))
            self.assertIn("0 parsed", self.cli("sync"))
        self.assertEqual(access_log_files.read_traffic_batch(self.path, {}).lines.data, LINES[0])
        self.path.rename(self.path.with_suffix(".old"))
        self.path.write_bytes(ACCESS)
        self.cli("enable")
        self.assertEqual(self.position(), (self.path.stat().st_ino, len(ACCESS)))

    def test_replacement_before_failed_pre_sync_is_still_a_new_file(self):
        """173-SR-001. Ротация после отказа pre-sync оставляет в БД позицию другого inode."""
        self.cli("enable")
        self.path.write_bytes(LINES[0])
        self.cli("sync")
        old = self.position()
        self.path.rename(self.path.with_suffix(".old"))
        self.path.write_bytes(LINES[1])
        with database.write_session() as conn:
            conn.execute("""
                CREATE TRIGGER reject_event BEFORE INSERT ON activity_events
                BEGIN SELECT RAISE(ABORT, 'pre-sync failed'); END
            """)
        result = self.box.run_cli("activity", "rotate-raw-logs")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("rotating anyway", result.stdout)
        with database.write_session() as conn:
            conn.execute("DROP TRIGGER reject_event")
        self.assertEqual(self.position(), old)
        self.append(ACCESS)
        self.cli("enable")
        self.assertEqual(self.position(), (copytruncate.last_rotation(self.path).current, len(ACCESS)))
        self.assertIn("0 parsed", self.cli("sync"))
        self.append(LINES[2])
        self.assertIn("1 parsed, 1 detailed", self.cli("sync"))

    def test_older_generation_after_several_rotations_without_sync(self):
        """VIREI-269. Две строки из архивов учитываются перед пятью новыми даже без очереди трафика."""
        def rotate(n):
            self.append(LINES[0])
            copytruncate.rotate(self.path, f"20261006-12000{n}000000Z", indexed=True)

        rotate(1)
        self.cli("enable")
        old = self.position()
        rotate(2)
        rotate(3)
        self.append(ACCESS)
        self.cli("detail-mode", "all")
        self.assertEqual(self.position(), old)
        # Если очередь трафика уже дочитана, отсутствие метки не доказывает смену файла.
        for reference in access_log_files.traffic_archives(self.path):
            access_log_files.remove_traffic_archive(reference)
        self.cli("enable")
        self.assertEqual(self.position(), old)
        self.assertIn("7 parsed, 7 detailed", self.cli("sync"))
        self.assertIn("0 parsed", self.cli("sync"))
        self.path.rename(self.path.with_suffix(".old"))
        rotate(4)
        rotate(5)
        self.append(ACCESS)
        self.cli("detail-mode", "all")
        self.assertEqual(self.position(), (copytruncate.last_rotation(self.path).current, len(ACCESS)))
        self.assertIn("0 parsed", self.cli("sync"))

    def test_interrupted_settings_write_keeps_exit_code_and_rolls_back(self):
        self.cli("detail-mode", "off")
        before = self.box.db_rows("manager_metadata", "file_offsets")
        env = self.box.paths.server_env.read_bytes()
        with patch.object(settings, "replace_env_if_unchanged", side_effect=KeyboardInterrupt("interrupted")):
            for args in (("enable",), ("detail-mode", "all")):
                result = self.box.run_cli("activity", *args)
                self.assertEqual(result.exit_code, 130)
                self.assertIn("interrupted", result.stderr)
                self.assertEqual(self.box.db_rows("manager_metadata", "file_offsets"), before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def test_offset_failure_rolls_back_mode_and_settings(self):
        self.cli("detail-mode", "off")
        before = self.box.db_rows("manager_metadata", "file_offsets")
        env = self.box.paths.server_env.read_bytes()
        with database.write_session() as conn:
            conn.execute("""
                CREATE TRIGGER fail_offset BEFORE INSERT ON file_offsets
                WHEN NEW.name='activity-access-log'
                BEGIN SELECT RAISE(ABORT, 'offset failed'); END
            """)
        for args in (("enable",), ("detail-mode", "all")):
            result = self.box.run_cli("activity", *args)
            self.assertEqual(result.exit_code, 1)
            self.assertIn("offset failed", result.stderr)
            self.assertEqual(self.box.db_rows("manager_metadata", "file_offsets"), before)
            self.assertEqual(self.box.paths.server_env.read_bytes(), env)
