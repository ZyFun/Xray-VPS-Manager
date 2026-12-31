"""B7.10. Отказы CLI, согласованность сроков и границы экспорта активности."""

from contextlib import closing, redirect_stderr, redirect_stdout
import errno
import io
import os
from pathlib import Path
import runpy
import shlex
import sqlite3
import sys
import tarfile
import unittest
from unittest.mock import patch

from tests.support.sandbox import Sandbox
from tests.test_activity_cleanup import activity_event
from tests.test_activity_settings_locking import occupied_manager_lock
from tests.test_routing_apply_compensation import free_lock
from xray_vps_manager.activity import exports
from xray_vps_manager.commands import menu_local_transfer
from xray_vps_manager.core import settings
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity


WRAPPER = Path(__file__).resolve().parents[1] / "xray-activity"
RETENTIONS = (("alert-retention", "activity_alert_events"), ("error-retention", "xray_error_events"))


class ActivityErrorTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.paths = self.box.paths
        self.env = self.paths.server_env
        self.assertEqual(database.MANAGER_DB_PATH, self.paths.manager_db)

    def test_wrapper_rejects_unknown_block_sources_without_side_effects(self):
        def state():
            with closing(sqlite3.connect(self.paths.manager_db)) as db:
                return tuple(db.iterdump()), self.paths.config.read_bytes(), self.env.read_bytes()

        before = state()
        for args, error in (
            (["ghost", "forever", ""], "Unknown client: ghost"),
            (["alice", "forever", "", "999"], "Unknown activity event id: 999"),
        ):
            with self.subTest(error=error):
                out, err = io.StringIO(), io.StringIO()
                with (
                    patch.object(sys, "argv", [str(WRAPPER), "block-add", "example.com", *args]),
                    patch.object(sys, "path", sys.path.copy()),
                    redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as exit,
                ):
                    runpy.run_path(str(WRAPPER), run_name="__main__")
                self.assertEqual((exit.exception.code, out.getvalue(), err.getvalue()), (1, "", f"ERROR: {error}\n"))
                self.assertEqual(before, state())
                self.assertEqual(self.box.processes.calls, [])

    def test_sqlite_failure_at_dispatch_and_missing_database_hint(self):
        with database.write_session() as db:
            db.execute("DROP TABLE activity_blocklist")
        result = self.box.run_cli("activity", "blocklist", "--quiet")
        self.assertEqual((result.exit_code, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "ERROR: xray-activity blocklist: no such table: activity_blocklist\n")
        self.paths.manager_db.rename(self.box.root / "offline.db")
        before = self.env.read_bytes()
        for command in ("retention", "counter-retention", "alert-retention", "error-retention"):
            with self.subTest(command=command):
                result = self.box.run_cli("activity", command, "7")
                self.assertEqual(result.exit_code, 1)
                self.assertEqual(result.stderr, f"ERROR: SQLite manager database is missing: {self.paths.manager_db}\n"
                                 f"{database.DATABASE_RECOVERY_HINT}\n")
                self.assertFalse(self.paths.manager_db.exists())
                self.assertEqual(self.env.read_bytes(), before)
        # Сроки сырых логов по-прежнему не требуют подключения и не запускают очистку.
        for kind in ("access", "error"):
            result = self.box.run_cli("activity", "raw-log-retention", kind, "7")
            self.assertEqual((result.exit_code, result.stderr), (0, ""))
            self.assertFalse(self.paths.manager_db.exists())

    def seed_events(self):
        with database.write_session() as db:
            old = "2026-09-01T00:00:00Z"
            activity.add_alert_event(db, activity_event(old), "burst")
            activity.upsert_xray_error_event(db, {"time": old, "message": "fixture"})

    def retention_state(self):
        return self.env.read_bytes(), self.box.db_rows("activity_alert_events", "xray_error_events", "manager_metadata")

    def check_failed_retention(self, command, reason):
        before = self.retention_state()
        result = self.box.run_cli("activity", command, "7")
        self.assertEqual((result.exit_code, result.stdout), (1, ""))
        self.assertIn(reason, result.stderr)
        self.assertTrue(result.stderr.startswith("ERROR: "))
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(self.retention_state(), before)
        self.assertTrue(free_lock(self.paths.activity_lock))

    def test_prune_failure_precedes_env_write(self):
        self.seed_events()
        with database.write_session() as db:
            for _, table in RETENTIONS:
                db.execute(f"""CREATE TRIGGER fail_{table} AFTER DELETE ON {table}
                               BEGIN SELECT RAISE(ABORT, 'prune failed'); END""")
        for command, _ in RETENTIONS:
            with self.subTest(command=command), patch.object(settings, "replace_env_if_unchanged") as write:
                self.check_failed_retention(command, "prune failed")
                write.assert_not_called()

    def test_env_failure_after_rename_and_commit_failure_restore_both_stores(self):
        self.seed_events()
        replace = settings.replace_env_if_unchanged
        original = self.env.read_bytes()

        def late_failure(data, *, expected):
            replace(data, expected=expected)
            if expected == original:
                raise OSError("env failure after rename")

        for command, _ in RETENTIONS:
            with self.subTest(command=command), patch.object(settings, "replace_env_if_unchanged", late_failure):
                self.check_failed_retention(command, "env failure after rename")

        with database.write_session() as db:
            db.execute("CREATE TABLE parent(id INTEGER PRIMARY KEY)")
            db.execute("CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)")
            for _, table in RETENTIONS:
                db.execute(f"""CREATE TRIGGER reject_{table} AFTER DELETE ON {table}
                               BEGIN INSERT INTO child VALUES (1); END""")
        for command, _ in RETENTIONS:
            with self.subTest(command=command), occupied_manager_lock(self.box):
                self.check_failed_retention(command, "FOREIGN KEY")


class ActivityExportTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.folder = self.box.paths.export_dir
        self.folder.mkdir(parents=True)
        self.archive = self.folder / "report.tar.gz"
        self.archive.write_bytes(b"fixture")

    def test_delete_failure_and_bulk_warning(self):
        other = self.folder / "other.tar.gz"
        other.touch()
        unlink = Path.unlink

        def deny_one(path, *args, **kwargs):
            if path == self.archive:
                raise PermissionError("archive is read-only")
            return unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", deny_one):
            result = self.box.run_cli("activity", "export-delete", self.archive.name)
            self.assertEqual((result.exit_code, result.stdout, result.stderr),
                             (1, "", "ERROR: xray-activity export-delete: archive is read-only\n"))
            self.assertTrue(free_lock(self.box.paths.activity_lock))
            bulk = self.box.run_cli("activity", "export-delete-all", "--yes")
        self.assertEqual((bulk.exit_code, bulk.stderr), (0, ""))
        self.assertIn(f"WARN: failed to delete {self.archive}: archive is read-only", bulk.stdout)
        self.assertIn("Deleted activity exports: 1", bulk.stdout)
        self.assertTrue(self.archive.is_file())
        self.assertFalse(other.exists())

    def test_broken_link_with_trailing_slash_cannot_select_a_real_archive(self):
        """176-R01. Нормализация не должна превращать битую ссылку в доступный архив."""
        link = self.folder / "missing.tar.gz"
        link.symlink_to(self.archive.name + "/")
        self.assertFalse(link.exists())
        listing = self.box.run_cli("activity", "export-list", "--plain")
        self.assertEqual((listing.exit_code, listing.stderr), (0, ""))
        self.assertEqual([row.split("\t")[0] for row in listing.stdout.splitlines()], [str(self.archive)])
        for command in ("download-command", "export-delete"):
            with self.subTest(command=command):
                result = self.box.run_cli("activity", command, link.name)
                self.assertEqual((result.exit_code, result.stdout), (1, ""))
                self.assertTrue(result.stderr.startswith("ERROR: "))
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(self.archive.read_bytes(), b"fixture")
                self.assertTrue(link.is_symlink())

    def test_missing_export_root_and_symlink_loop_are_distinct(self):
        """176-R02. Только отсутствующий каталог означает пустой список."""
        original = self.folder.with_name("original")
        self.folder.rename(original)
        for args in (("export-list",), ("export-delete-all", "--yes")):
            result = self.box.run_cli("activity", *args)
            self.assertEqual((result.exit_code, result.stderr), (0, ""))
            self.assertIn("No activity export archives found.", result.stdout)
        for command in ("download-command", "export-delete"):
            result = self.box.run_cli("activity", command, self.archive.name)
            self.assertEqual(result.exit_code, 1)
            self.assertIn("ERROR: Activity export archive not found", result.stderr)

        self.folder.symlink_to(self.folder.name)
        for args in (("export-list",), ("download-command", self.archive.name),
                     ("export-delete", self.archive.name), ("export-delete-all", "--yes")):
            with self.subTest(command=args[0]):
                result = self.box.run_cli("activity", *args)
                self.assertEqual((result.exit_code, result.stdout), (1, ""))
                self.assertTrue(result.stderr.startswith(f"ERROR: xray-activity {args[0]}: "))
                self.assertNotIn("Traceback", result.stderr)
                self.assertTrue(free_lock(self.box.paths.activity_lock))
        self.assertTrue(self.folder.is_symlink())
        self.assertEqual((original / self.archive.name).read_bytes(), b"fixture")

    def test_archive_check_io_error_is_reported_even_when_no_files_can_be_removed(self):
        """176-R03. Отказ при обходе не должен выглядеть как отсутствие архивов."""
        lstat = os.lstat

        def fail_one(path, *args, **kwargs):
            if os.fspath(path) == str(self.archive):
                raise OSError(errno.EIO, "fixture failure")
            return lstat(path, *args, **kwargs)

        other = self.folder / "other.tar.gz"
        for available in (1, 0):
            with self.subTest(available=available):
                if available:
                    other.touch()
                with patch.object(os, "lstat", fail_one):
                    listing = self.box.run_cli("activity", "export-list", "--plain")
                    bulk = self.box.run_cli("activity", "export-delete-all", "--yes")
                self.assertEqual((listing.exit_code, listing.stdout), (1, ""))
                self.assertIn("ERROR: xray-activity export-list:", listing.stderr)
                self.assertIn("fixture failure", listing.stderr)
                self.assertEqual((bulk.exit_code, bulk.stderr), (0, ""))
                self.assertIn(f"WARN: failed to check {self.archive}:", bulk.stdout)
                self.assertIn("fixture failure", bulk.stdout)
                self.assertIn(f"Deleted activity exports: {available}", bulk.stdout)
                self.assertNotIn("No activity export archives found", bulk.stdout)
                self.assertEqual(self.archive.read_bytes(), b"fixture")
                self.assertFalse(other.exists())
                self.assertTrue(free_lock(self.box.paths.activity_lock))

    def test_summary_io_error_is_not_treated_as_bad_archive_format(self):
        for wrapped in (False, True):
            error = OSError(errno.EIO, "summary failure")
            if wrapped:
                failure = tarfile.ReadError("not a gzip file")
                failure.__cause__ = error
            else:
                failure = error
            with self.subTest(wrapped=wrapped), patch.object(tarfile, "open", side_effect=failure):
                result = self.box.run_cli("activity", "export-list")
                self.assertEqual((result.exit_code, result.stdout), (1, ""))
                self.assertIn("summary failure", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_only_resolved_archives_in_export_directory_are_used(self):
        outside = self.folder.parent / "outside.tar.gz"
        plain = self.folder / "keep.txt"
        outside.touch()
        plain.touch()
        invalid = [str(outside), "../outside.tar.gz"]
        for name, target in (("external", outside), ("plain", plain), ("missing", "gone"), ("loop", "loop.tar.gz")):
            link = self.folder / f"{name}.tar.gz"
            link.symlink_to(target)
            invalid.append(link.name)
        alias = self.folder / "alias.tar.gz"
        alias.symlink_to(self.archive.name)
        listing = self.box.run_cli("activity", "export-list", "--plain")
        self.assertEqual((listing.exit_code, listing.stderr), (0, ""))
        self.assertCountEqual([line.split("\t")[0] for line in listing.stdout.splitlines()],
                              [str(alias), str(self.archive)])
        for value in invalid:
            for command in ("download-command", "export-delete"):
                with self.subTest(command=command, value=value):
                    result = self.box.run_cli("activity", command, value)
                    self.assertEqual((result.exit_code, result.stdout), (1, ""))
                    self.assertTrue(result.stderr.startswith("ERROR: "))
                    self.assertNotIn("Traceback", result.stderr)
        bulk = self.box.run_cli("activity", "export-delete-all", "--yes")
        self.assertEqual((bulk.exit_code, bulk.stderr), (0, ""))
        self.assertIn("Deleted activity exports: 1", bulk.stdout)
        self.assertNotIn("WARN", bulk.stdout)
        self.assertFalse(self.archive.exists())
        self.assertTrue(alias.is_symlink())
        self.assertTrue(plain.exists() and outside.exists())

    def test_shared_default_target_and_explicit_download_target(self):
        for address, expected in (
            ("", "root@SERVER_HOST"), ("alias", "root@alias"), ("192.0.2.1", "root@192.0.2.1"),
            ("user@server.example", "user@server.example"), ("2a02::1", "root@[2a02::1]"),
            ("[2001:db8::1]", "root@[2001:db8::1]"), ("user@2001:db8::1", "user@[2001:db8::1]"),
            ("user@[2001:db8::1]", "user@[2001:db8::1]"),
        ):
            with self.subTest(address=address):
                self.assertEqual(exports.default_ssh_target(address), expected)
                self.box.paths.server_env.write_text(f'SERVER_ADDR="{address}"\n')
                self.assertEqual(menu_local_transfer.default_ssh_target(), expected)
        for target, expected in (("alias", "alias"), ("user@2001:db8::1", "user@[2001:db8::1]")):
            result = self.box.run_cli("activity", "download-command", self.archive.name, target, "~bob/x y")
            self.assertEqual((result.exit_code, result.stderr), (0, ""))
            self.assertIn(f"scp {shlex.quote(f'{expected}:{self.archive}')} ~bob/'x y/'", result.stdout)
        self.assertEqual(self.box.processes.calls, [])

    def test_only_home_prefix_is_unquoted(self):
        for path, quoted in (
            ("~", "~"), ("~/", "~/"), ("~/x y", "~/'x y'"), ("~bob/", "~bob/"),
            ("~bob/x y", "~bob/'x y'"), ("~a-b_2.3/a'b", "~a-b_2.3/" + shlex.quote("a'b")),
            ("/x y", "'/x y'"), ("~a b/x", "'~a b/x'"), ("~a;b/x", "'~a;b/x'"),
            ("%USERPROFILE%/Downloads/", "%USERPROFILE%/Downloads/"),
        ):
            with self.subTest(path=path):
                self.assertEqual(exports.quote_local_path(path), quoted)
