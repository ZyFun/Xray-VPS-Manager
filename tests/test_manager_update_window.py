"""Предварительная проверка исходной версии и окно служб для каждой исходной версии."""
from contextlib import nullcontext
import errno
import fcntl
import importlib.util
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, mock


file = Path(__file__).resolve().parents[1] / "maintenance/update-to-3.3.5.py"
spec = importlib.util.spec_from_file_location("update_window_335", file)
window = importlib.util.module_from_spec(spec)
spec.loader.exec_module(window)
control = window.window


class UpdateWindowTests(TestCase):
    def test_standalone_parent_downloads_checked_module_once_and_child_reuses_it(self):
        import io
        with mock.patch.object(window, "__file__", "/standalone/maintenance/update.py"), \
             mock.patch.dict(window.os.environ, clear=True), \
             mock.patch.object(window, "urlopen", return_value=io.BytesIO(window.window_bytes)) as fetch:
            loaded, data = window.read_window_module()
            self.assertEqual(loaded.WINDOW_JOBS, control.WINDOW_JOBS)
            with mock.patch.object(window, "manager_python", return_value="/python"), \
                 mock.patch.object(window.subprocess, "run") as launch:
                window.launch_stock(Path("/package"), "3.3.4", 9)
            with mock.patch.dict(window.os.environ, launch.call_args.kwargs["env"]):
                self.assertEqual(window.read_window_module()[1], data)
                window.os.environ[window.WINDOW_ENV] = "eA=="
                with self.assertRaisesRegex(RuntimeError, "Контрольная сумма"):
                    window.read_window_module()
            fetch.assert_called_once()

    def test_native_preflight_rejection_precedes_backup_and_first_replacement(self):
        for version in ("3.3.3", "3.3.4"):
            with self.subTest(version=version), TemporaryDirectory() as tmp:
                root = Path(tmp)
                package = root / "package"
                package.write_text(f'__version__ = "{version}"\n')
                config = root / "config.json"
                config.write_text("{}")
                update = mock.Mock()
                update.update_lock.return_value = nullcontext()
                update.safe_extract_archive.return_value = root
                with mock.patch.object(window, "verify_source", side_effect=RuntimeError("неоднозначный запрет")), \
                     mock.patch.object(window, "verified_backup") as backup:
                    with self.assertRaisesRegex(RuntimeError, "неоднозначный"):
                        window.run_stock_update(update, version, package, config, root / "manager.db")
                backup.assert_not_called()
                update.install_release_source.assert_not_called()
                update.restore_backup.assert_not_called()
                self.assertEqual(config.read_text(), "{}")

    def test_due_jobs_wait_through_install_and_rollback_and_resume_after_either(self):
        for success in (True, False):
            with self.subTest(success=success), TemporaryDirectory() as tmp:
                root = Path(tmp)
                runs = []
                def permitted():
                    with control.window_lock(root, "3.3.3").open() as handle:
                        try:
                            fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
                        except BlockingIOError:
                            return False
                    return True

                def condition(job, argv):
                    guard = root / "systemd/system" / (job + ".service.d") / "95-virei-update-335-from-3.3.3.conf"
                    self.assertIn("ExecCondition=" + " ".join(argv), guard.read_text())
                    return True

                def systemctl(args, *, check):
                    if args[1] == "start":
                        self.assertTrue(permitted())
                        runs.extend(args[2:])

                with mock.patch.object(control, "loaded_condition", side_effect=condition), \
                     mock.patch.object(control, "wait_idle"), \
                     mock.patch.object(window.subprocess, "run", side_effect=systemctl):
                    try:
                        with control.defer_jobs(root, "3.3.3"):
                            self.assertFalse(permitted())
                            if not success:
                                raise subprocess.CalledProcessError(1, "update")
                    except subprocess.CalledProcessError:
                        self.assertFalse(success)
                self.assertEqual(runs, [job + ".service" for job in control.WINDOW_JOBS["3.3.3"]])
                self.assertEqual(list(root.rglob("*.conf")), [])

    def test_source_rejects_native_changes_even_if_old_function_reports_false(self):
        from tests.support.sandbox import Sandbox
        from xray_vps_manager.xray import blocklist, config as xray_config
        for transformation in (blocklist, xray_config):
            with self.subTest(module=transformation.__name__), Sandbox() as box:
                original = box.paths.config.read_bytes()
                def change(candidate, *args, **kwargs):
                    candidate["routing"]["domainStrategy"] = "IPIfNonMatch"
                    return False
                method = "sync_blocklist_rules" if transformation is blocklist else "ensure_api_rule_first"
                with mock.patch.object(transformation, method, side_effect=change):
                    with self.assertRaisesRegex(RuntimeError, "исходной версии"):
                        window.verify_source(box.paths.config, box.paths.manager_db)
                self.assertEqual(box.paths.config.read_bytes(), original)

    def test_child_refuses_version_outside_the_preflight_window(self):
        with TemporaryDirectory() as tmp:
            package = Path(tmp) / "version"
            package.write_text('__version__ = "3.3.3"\n')
            with mock.patch.object(window, "run_stock_update") as run:
                with self.assertRaisesRegex(RuntimeError, "Версия изменилась"):
                    window.stock_entry(package, "3.3.4")
                with self.assertRaisesRegex(RuntimeError, "окно"):
                    window.stock_entry(package, "3.3.3")
                run.assert_not_called()

    def test_334_drains_and_restarts_only_traffic_sync(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / "version"
            package.write_text('__version__ = "3.3.4"\n')
            traffic = "xray-traffic-sync"
            def installed(job, argv):
                self.assertEqual(job, traffic)
                return True
            def during_update(path, version, fd):
                self.assertEqual((path, version), (package, "3.3.4"))
                self.assertTrue(window.os.path.samestat(window.os.fstat(fd), control.window_lock(root, version).stat()))
                self.assertEqual([p.parent.name for p in root.rglob("*.conf")], [traffic + ".service.d"])
                self.assertEqual(command.call_args.args[0], ["systemctl", "daemon-reload"])
                waited.assert_called_once_with((traffic,))
            with mock.patch.object(window, "PACKAGE", package), mock.patch.object(window, "RUNTIME", root), \
                 mock.patch.object(window.os, "geteuid", return_value=0), \
                 mock.patch.object(control, "show", side_effect=["loaded", "active"]) as show, \
                 mock.patch.object(control, "loaded_condition", side_effect=installed), \
                 mock.patch.object(control, "wait_idle") as waited, \
                 mock.patch.object(window.subprocess, "run") as command, \
                 mock.patch.object(window, "launch_stock", side_effect=during_update):
                window.main()
            self.assertEqual(show.call_args_list, [mock.call(traffic + ".service", "LoadState"),
                                                   mock.call(traffic + ".timer", "ActiveState")])
            self.assertEqual(command.call_args.args[0], ["systemctl", "start", traffic + ".service"])
            self.assertFalse(list(root.rglob("*.conf")))

    def test_334_waits_for_running_and_queued_traffic_job(self):
        service = "xray-traffic-sync.service"
        with TemporaryDirectory() as tmp:
            runtime = Path(tmp)
            with mock.patch.object(control, "loaded_condition", return_value=True), \
                 mock.patch.object(control, "show", side_effect=["active", "inactive", "inactive"]) as states, \
                 mock.patch.object(control, "output", side_effect=["42 xray-traffic-sync.service start waiting", ""]) as queue, \
                 mock.patch.object(control.time, "sleep"), mock.patch.object(window.subprocess, "run") as command:
                with control.defer_jobs(runtime, "3.3.4"):
                    self.assertEqual(states.call_args_list, [mock.call(service, "ActiveState")] * 3)
                    self.assertEqual(queue.call_count, 2)
                    self.assertTrue(all(call.args[-1] == service for call in queue.call_args_list))
                    self.assertEqual(command.call_count, 1)
            self.assertEqual(command.call_args.args[0], ["systemctl", "start", "xray-traffic-sync.service"])

    def test_skipped_diagnostics_preserve_inactive_timers_and_still_guard_their_services(self):
        jobs = control.WINDOW_JOBS["3.3.3"]
        def state(unit, field):
            if field == "LoadState":
                return "loaded"
            return "active" if unit == jobs[1] + ".timer" else "inactive"
        with TemporaryDirectory() as tmp, mock.patch.object(control, "show", side_effect=state), \
             mock.patch.object(control, "loaded_condition", return_value=True), mock.patch.object(control, "wait_idle"), \
             mock.patch.object(control.subprocess, "run") as command:
            resume = control.check_units("3.3.3", require_active=False)
            with control.defer_jobs(Path(tmp), "3.3.3", resume=resume):
                self.assertEqual(len(list(Path(tmp).rglob("*.conf"))), 3)
            self.assertEqual(command.call_args.args[0], ["systemctl", "start", jobs[1] + ".service"])

    def test_failed_catchup_keeps_initial_diagnostic_and_names_the_service(self):
        def systemctl(argv, **kwargs):
            if argv[1] == "start":
                raise subprocess.CalledProcessError(1, argv)
        for original in ("отказ диагностики", None):
            with self.subTest(original=original), TemporaryDirectory() as tmp, \
                 mock.patch.object(control, "loaded_condition", return_value=True), \
                 mock.patch.object(control, "wait_idle"), mock.patch.object(control.subprocess, "run", side_effect=systemctl):
                with self.assertRaises(control.WindowCleanupError) as failure:
                    with control.defer_jobs(Path(tmp), "3.3.4"):
                        if original:
                            raise RuntimeError(original)
                self.assertIn("xray-traffic-sync.service", str(failure.exception))
                if original:
                    self.assertIn(original, str(failure.exception))
                self.assertFalse(list(Path(tmp).rglob("*.conf")))

    def test_standalone_prints_success_only_after_catchup(self):
        for fails in (False, True):
            events = []
            def command(argv, **kwargs):
                if argv[1] == "start":
                    events.append("start")
                    if fails:
                        raise subprocess.CalledProcessError(1, argv)
            with self.subTest(fails=fails), TemporaryDirectory() as tmp, \
                 mock.patch.object(window, "RUNTIME", Path(tmp)), mock.patch.object(window, "preflight", return_value="3.3.4"), \
                 mock.patch.object(window.os, "geteuid", return_value=0), mock.patch.object(control, "wait_idle"), \
                 mock.patch.object(control, "loaded_condition", return_value=True), mock.patch.object(window, "launch_stock"), \
                 mock.patch.object(control.subprocess, "run", side_effect=command), \
                 mock.patch("builtins.print", side_effect=lambda message: events.append(message)):
                if fails:
                    with self.assertRaises(control.WindowCleanupError):
                        window.main()
                    self.assertEqual(events, ["start"])
                else:
                    window.main()
                    self.assertEqual(events, ["start", "Xray VPS Manager обновлён до v3.3.5."])

    def test_cross_mount_staging_stays_outside_legacy_backup_list(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "backups"
            old = root / "previous"
            old.mkdir(parents=True)
            for name in ("source", "sbin", "package"):
                (old / name).mkdir()
            (old / "manifest.json").write_text("{}")
            update = mock.Mock(BACKUP_DIR=root)
            parents = []
            def backup(_):
                parents.append(update.BACKUP_DIR.parent)
                if update.BACKUP_DIR.parent.resolve() == root.parent.resolve():
                    raise OSError(errno.ENOSPC, "insufficient space for package on source volume")
                self.assertEqual(list(root.iterdir()), [old])
                saved = update.BACKUP_DIR / "complete"
                saved.mkdir()
                return saved
            rename = Path.rename
            def bind_mount(path, target):
                if path.parent.parent.resolve() == root.parent.resolve():
                    raise OSError(errno.EXDEV, "cross-device")
                return rename(path, target)
            update.create_backup.side_effect = backup
            with mock.patch.object(Path, "rename", bind_mount), mock.patch.object(window.subprocess, "run"):
                saved = window.verified_backup(update, "v3.3.5", [], "3.3.4")
            self.assertEqual(parents, [old])
            self.assertEqual(saved, root / "complete")
            self.assertTrue(saved.is_dir())

    def test_first_backup_uses_sibling_of_symlink_target(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / "volume/backups"
            destination.mkdir(parents=True)
            alias = root / "backups"
            alias.symlink_to(destination, target_is_directory=True)
            update = mock.Mock(BACKUP_DIR=alias)
            def backup(_):
                self.assertEqual(update.BACKUP_DIR.parent, destination.parent.resolve())
                saved = update.BACKUP_DIR / "complete"
                saved.mkdir()
                return saved
            update.create_backup.side_effect = backup
            with mock.patch.object(window.subprocess, "run"):
                saved = window.verified_backup(update, "v3.3.5", [], "3.3.4")
            self.assertEqual(list(destination.iterdir()), [destination / "complete"])
            self.assertEqual(saved, alias / "complete")

    def test_empty_mount_root_refuses_before_creating_backup(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "backups"
            update = mock.Mock(BACKUP_DIR=root)
            with mock.patch.object(Path, "rename", side_effect=OSError(errno.EXDEV, "cross-device")):
                with self.assertRaisesRegex(RuntimeError, "границу монтирования"):
                    window.verified_backup(update, "v3.3.5", [], "3.3.3")
            update.create_backup.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_failed_backup_is_invisible_to_old_rollback(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "backups"
            update = mock.Mock(BACKUP_DIR=root)
            def incomplete(tag):
                saved = update.BACKUP_DIR / "incomplete"
                saved.mkdir()
                raise OSError("Прервано копирование")
            update.create_backup.side_effect = incomplete
            with self.assertRaises(OSError):
                window.verified_backup(update, "v3.3.5", [], "3.3.4")
            self.assertEqual(update.BACKUP_DIR, root)
            self.assertEqual(list(root.iterdir()), [])

    def test_inactive_timer_refuses_before_any_change(self):
        with TemporaryDirectory() as tmp:
            package = Path(tmp) / "version"
            package.write_text('__version__ = "3.3.3"\n')
            def show(unit, field):
                if field == "LoadState":
                    return "loaded"
                return "inactive" if unit.startswith("xray-client-expire") else "active"
            with mock.patch.object(window, "PACKAGE", package), mock.patch.object(window.os, "geteuid", return_value=0), \
                 mock.patch.object(control, "show", side_effect=show), mock.patch.object(control, "defer_jobs") as defer, \
                 mock.patch.object(window.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
                with self.assertRaisesRegex(RuntimeError, "client-expire"):
                    window.main()
                defer.assert_not_called()

    def test_timeout_queues_due_jobs_without_waiting_again_for_stuck_job(self):
        with TemporaryDirectory() as tmp, mock.patch.object(control, "loaded_condition", return_value=True), \
             mock.patch.object(control, "wait_idle", side_effect=RuntimeError("таймаут")), \
             mock.patch.object(window.subprocess, "run") as command:
            with self.assertRaisesRegex(RuntimeError, "таймаут"):
                with control.defer_jobs(Path(tmp), "3.3.3"):
                    self.fail("обновлятор запущен при незавершённой службе")
            self.assertEqual(command.call_args.args[0], ["systemctl", "--no-block", "start",
                                                         *(job + ".service" for job in control.WINDOW_JOBS["3.3.3"])])

    def test_existing_operator_dropin_is_preserved(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "systemd/system/xray-traffic-sync.service.d"
            directory.mkdir(parents=True)
            guard = directory / "95-virei-update-335-from-3.3.3.conf"
            guard.write_text("[Service]\nNice=5\n")
            with self.assertRaisesRegex(RuntimeError, "проверки"):
                with control.defer_jobs(root, "3.3.3"):
                    self.fail("чужой файл был принят за собственное условие")
            self.assertEqual(guard.read_text(), "[Service]\nNice=5\n")

    def test_kill_before_publishing_condition_permits_retry(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            script = """
import os, sys, runpy
from pathlib import Path
from unittest.mock import patch
defer = runpy.run_path(sys.argv[1])['window'].defer_jobs
with patch('os.link', side_effect=lambda *args: os._exit(64)), patch('subprocess.run'):
    with defer(Path(sys.argv[2]), '3.3.4'):
        sys.exit(2)
"""
            result = subprocess.run([sys.executable, "-c", script, str(file), str(root)])
            self.assertEqual(result.returncode, 64)
            self.assertFalse(list(root.rglob("*.conf")))
            with mock.patch.object(control, "loaded_condition", return_value=True), mock.patch.object(control, "wait_idle"), \
                 mock.patch.object(window.subprocess, "run"):
                with control.defer_jobs(root, "3.3.4"):
                    guard, = root.rglob("*.conf")
                    self.assertIn("ExecCondition=/usr/bin/flock", guard.read_text())
            self.assertFalse(list(root.rglob("*.conf")))
