"""Диспетчер xray-activity и границы блокировок сценариев R7.4."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import errno
import io
import os
import subprocess
import sys
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_activity_menu_t7 import DAY, START, VERSION
from tests.test_routing_apply_compensation import free_lock, runtime
from xray_vps_manager.commands import activity
from xray_vps_manager.commands.arguments import ACTIVITY
from xray_vps_manager.core import locks
from xray_vps_manager.core.errors import LockTimeout, StateError
from xray_vps_manager.routing import blocklist
from xray_vps_manager.runner import run_command
from xray_vps_manager.system import activity_sync


# Держатель получает только временный путь после входа в Sandbox.
HOLDER = """
import fcntl, sys
with open(input(), 'w') as stream:
    fcntl.flock(stream, fcntl.LOCK_EX)
    print('ready', flush=True)
    sys.stdin.read()
"""


@contextmanager
def trace_locks():
    events = []
    held = []
    hold = locks.hold_file_lock

    @contextmanager
    def checked(path, timeout, purpose="", *args, **kwargs):
        if path in held:
            raise AssertionError(f"Повторная блокировка {path.name}")
        with hold(path, timeout, purpose, *args, **kwargs):
            held.append(path)
            events.append(("enter", path.name))
            try:
                yield
            finally:
                held.pop()
                events.append(("exit", path.name))

    with mock.patch.object(locks, "hold_file_lock", checked):
        yield events


class ActivityMenuTimeoutTests(unittest.TestCase):
    def check_timeout(self, answers, expected, *prompts):
        with Sandbox() as box:
            processes = box.processes
            processes.script({VERSION: processes.ok("Xray 26.1.1\n")})
            calls = []

            def launch(argv, **kwargs):
                calls.append(argv[1:])
                if len(calls) > 1:
                    return processes.ok()
                timeout = LockTimeout(locks.LOCK_TIMEOUT_MESSAGE + ": busy", hint=locks.LOCK_TIMEOUT_HINT)
                with mock.patch.object(locks, "acquire_flock", side_effect=timeout):
                    result = box.run_cli("activity", *argv[1:])
                return processes.result(result.exit_code, result.stdout, result.stderr)

            processes.script_program("xray-activity", launch)
            result = box.run_menu(["4", *answers, "0", "0", "0"])
            self.assertEqual(calls, [expected])
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.stderr, f"ERROR: {locks.LOCK_TIMEOUT_MESSAGE}: busy\n{locks.LOCK_TIMEOUT_HINT}\n")
            for prompt in prompts:
                self.assertNotIn(prompt, result.stdout)
            self.assertIn("Раздел: Главное меню", result.stdout)
            self.assertTrue(free_lock(box.paths.activity_lock))

    def test_retention_timeout_stops_edit_and_cleanup_before_input(self):
        for action in ("7", "8"):
            with self.subTest(action=action):
                self.check_timeout(["2", action], ["retention"], "ACTIVITY_RETENTION_DAYS [",
                                   "Сколько дней оставить при этой очистке", "Запустить очистку")

    def test_timeout_setting_clients_stops_before_switching_mode(self):
        self.check_timeout(["2", "3", "1", "n"], ["detail-clients", "set", "alice"])

    def test_timeout_in_backfill_preview_stops_before_confirmation(self):
        self.check_timeout(["2", "5", "1", START, DAY], ["backfill", "alice", START, DAY, "--dry-run"],
                           "Импортировать найденные события")

    def test_risk_limits_timeout_stops_before_input(self):
        self.check_timeout(["9", "6"], ["risk-limits"], "BURST_EVENTS [", "UNIQUE_HOSTS [")


class ActivityDispatchTests(unittest.TestCase):
    def test_full_disk_allows_listing_and_deleting_exports_under_lock(self):
        with Sandbox() as box:
            folder = box.paths.export_dir
            folder.mkdir(parents=True, exist_ok=True)
            first, second = folder / "first.tar.gz", folder / "second.tar.gz"
            first.touch()
            second.touch()
            lock = box.paths.activity_lock
            lock.touch()

            def no_space(fd, line):
                self.assertFalse(free_lock(lock))
                raise OSError(errno.ENOSPC, "No space left on device")

            def run(*args):
                with mock.patch.object(locks, "write_lock_holder", side_effect=no_space) as write:
                    result = box.run_cli("activity", *args)
                write.assert_called_once()
                self.assertEqual((result.exit_code, result.stderr), (0, ""))
                self.assertTrue(free_lock(lock))
                return result.stdout

            self.assertIn(str(first), run("export-list", "--plain"))
            self.assertIn(str(first), run("export-delete", first.name))
            self.assertFalse(first.exists())
            self.assertTrue(second.exists())
            self.assertIn("Deleted activity exports: 1", run("export-delete-all", "--yes"))
            self.assertFalse(second.exists())

    def test_full_disk_exception_applies_only_to_export_holder_diagnostics(self):
        """XR-REV-034 исправлен. Ошибки блокировки доходят до CLI с кодом 1 и текстом ОС."""
        with Sandbox() as box:
            archive = box.paths.export_dir / "keep.tar.gz"
            archive.parent.mkdir(parents=True, exist_ok=True)
            archive.touch()
            for operation, code, args in (
                ("acquire_flock", errno.ENOSPC, ["export-delete", archive.name]),
                ("write_lock_holder", errno.EIO, ["export-delete-all", "--yes"]),
                ("write_lock_holder", errno.ENOSPC, ["status"]),
            ):
                with self.subTest(operation=operation, command=args[0]):
                    with mock.patch.object(locks, operation, side_effect=OSError(code, "failure")):
                        result = box.run_cli("activity", *args)
                    self.assertEqual((result.exit_code, result.stdout), (1, ""))
                    self.assertEqual(result.stderr, f"ERROR: xray-activity {args[0]}: [Errno {code}] failure\n")
                    self.assertTrue(archive.exists())
                    self.assertTrue(free_lock(box.paths.activity_lock))

    def test_detail_clients_stdout_failure_keeps_changes_and_reports_cli_error(self):
        class FullOutput:
            def write(self, text):
                raise OSError(errno.ENOSPC, "No space left on device")

        with Sandbox() as box:
            for args, expected in (
                (["set", "alice"], "alice\n"),
                (["list"], "alice\n"),
                (["clear"], "No selected clients for detailed activity mode.\n"),
            ):
                with self.subTest(action=args[0]):
                    stderr = io.StringIO()
                    with redirect_stdout(FullOutput()), redirect_stderr(stderr), self.assertRaises(SystemExit) as exit:
                        run_command("activity", argv=["detail-clients", *args])
                    self.assertEqual(exit.exception.code, 1)
                    self.assertEqual(stderr.getvalue(), "ERROR: [Errno 28] No space left on device\n")
                    self.assertTrue(free_lock(box.paths.activity_lock))
                    self.assertEqual(box.run_cli("activity", "detail-clients").stdout, expected)

    def test_all_commands_have_handlers_and_forms_are_checked_before_locking(self):
        self.assertEqual(set(ACTIVITY), set(activity.ACTIONS))
        with Sandbox() as box, trace_locks() as events:
            for args, reason in (
                ("status extra", "Invalid number of arguments."),
                ("sync --quiet --quiet", "Repeated option: --quiet"),
                ("sync extra", "Invalid number of arguments."),
                ("cleanup 7", "--yes is required."),
                ("cleanup --yes 7", "Positional arguments must precede options."),
                ("block-add value client forever", "Invalid number of arguments."),
                ("detail-clients clear extra", "Invalid arguments for detail-clients."),
                ("backfill all start end --apply", "Invalid arguments for backfill."),
                ("risk-limits set 1", "Invalid arguments for risk-limits."),
                ("rotate-raw-logs --bad", "Unknown option: --bad"),
                ("export-list --plain --plain", "Repeated option: --plain"),
                ("unknown", "Unknown command: unknown"),
            ):
                with self.subTest(args=args):
                    result = box.run_cli("activity", *args.split())
                    self.assertEqual((result.exit_code, result.stdout), (2, ""))
                    self.assertEqual(result.stderr, f"ERROR: {reason}\nUsage: xray-vps-manager activity [ARGS...] (use --help)\n")
            self.assertIn("Usage:", box.run_cli("activity", "--help").stdout)
            self.assertEqual(events, [])

    def test_defaults_flags_and_aliases(self):
        with Sandbox() as box:
            def run(*args):
                return box.run_cli("activity", *args)

            status = run("status")
            self.assertEqual(status.exit_code, 0)
            self.assertIn("SETTING", status.stdout)
            self.assertEqual(run(), status)
            self.assertEqual(run("--quiet"), status)
            self.assertEqual(run("exception-candidates", "--plain", "1"), run("exception-candidates", "1", "--plain"))
            self.assertEqual(run("block-candidates", "--plain", "alice"), run("block-candidates", "alice", "--plain"))
            self.assertEqual(run("delete-export", "missing"), run("export-delete", "missing"))
            self.assertEqual(run("delete-all-exports", "--yes"), run("export-delete-all", "--yes"))

    def test_legacy_errors_keep_their_output_and_release_the_lock(self):
        with Sandbox() as box, mock.patch.dict(os.environ, {"XRAY_MANAGER_DEBUG": "1"}):
            for args, message in (
                ("download-command missing", "Activity export archive not found: missing"),
                ("export-delete missing", "Activity export archive not found: missing"),
                ("raw-log-rotate-time bad", "Rotate time must be in HH:MM format."),
                ("exception-delete-all", "Refusing to delete all activity exceptions without --yes."),
                ("delete-all-exports", "Refusing to delete all activity exports without --yes."),
            ):
                with self.subTest(args=args):
                    result = box.run_cli("activity", *args.split())
                    self.assertEqual((result.exit_code, result.stdout, result.stderr), (1, "", f"ERROR: {message}\n"))
                    self.assertTrue(free_lock(box.paths.activity_lock))

    def test_busy_activity_lock_times_out_before_reads_writes_and_progress(self):
        special = {"sync", "block-add", "block-delete", "block-sync", "rotate-raw-logs"}
        examples = {
            "detail-mode": "selected", "detail-clients": "set alice", "alert-detection": "off",
            "backfill": "all 2026-10-06 2026-10-06 --apply --yes",
            "exception-delete-all": "--yes", "export-delete-all": "--yes", "delete-all-exports": "--yes",
            "export": "alice 2026-10-06 2026-10-06", "raw-log-retention": "access 14",
            "retention": "7", "cleanup": "7 --yes", "alert-retention": "30", "error-retention": "30",
            "raw-log-rotate-time": "04:00", "risk-limits": "set 3 5 50 20",
        }
        with subprocess.Popen(
            [sys.executable, "-I", "-c", HOLDER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        ) as holder, Sandbox() as box:
            print(box.paths.activity_lock, file=holder.stdin, flush=True)
            self.assertEqual(holder.stdout.readline(), "ready\n")
            box.paths.manager_lock.touch()

            def snapshot():
                return {p.relative_to(box.root): p.read_bytes() for p in box.root.rglob("*") if p.is_file()}

            before = snapshot()
            with mock.patch.object(locks, "time") as timer:
                for name, form in ACTIVITY.items():
                    if name in special:
                        continue
                    args = examples.get(name, " ".join(["1"] * form.minimum)).split()
                    with self.subTest(name=name):
                        # Настоящий flock в другом процессе. Подменяем только ход времени.
                        ticks = [0, 59.9, 60]
                        if name in {"enable", "disable", "detail-mode"}:
                            ticks.insert(0, 0)  # Сначала свободная manager.lock.
                        timer.monotonic.side_effect = ticks
                        timer.sleep.reset_mock()
                        result = box.run_cli("activity", name, *args, "--quiet")
                        self.assertEqual((result.exit_code, result.stdout), (1, ""))
                        self.assertEqual(result.stderr, f"ERROR: {locks.LOCK_TIMEOUT_MESSAGE}\n{locks.LOCK_TIMEOUT_HINT}\n")
                        timer.sleep.assert_called_once()
                        self.assertAlmostEqual(timer.sleep.call_args.args[0], 0.1)
            self.assertEqual(snapshot(), before)
            self.assertEqual(box.processes.calls, [])
            holder.stdin.close()
            self.assertEqual(holder.wait(timeout=10), 0)
            self.assertEqual(box.run_cli("activity", "status").exit_code, 0)

    def test_busy_sync_does_not_parse_or_reconcile(self):
        with (
            Sandbox() as box,
            mock.patch.object(locks, "acquire_flock", side_effect=LockTimeout("busy", hint="retry")),
            mock.patch.object(activity_sync, "sync_activity") as sync,
            mock.patch.object(activity_sync, "reconcile_xray_config") as routing,
        ):
            result = box.run_cli("activity", "sync", "--quiet")
            self.assertEqual((result.exit_code, result.stdout, result.stderr), (1, "", "ERROR: busy\nretry\n"))
            sync.assert_not_called()
            routing.assert_not_called()

    def test_compound_operations_early_returns_and_errors_release_one_lock(self):
        with Sandbox() as box, trace_locks() as events:
            def systemctl(*args, **kwargs):
                self.assertFalse(free_lock(box.paths.activity_lock))
                return box.processes.ok()

            box.processes.script_program("systemctl", systemctl)
            for command, code in (
                ("detail-clients", 0), ("detail-mode", 0),
                ("retention 14", 0), ("cleanup 7 --yes", 0), ("raw-log-rotate-time 04:00", 0),
                ("counter-retention", 0),
                ("risk-limits set 10 5 50 20", 0), ("export-delete-all --yes", 0),
                ("exception-delete absent.example", 1), ("raw-log-rotate-time invalid", 1),
                ("backfill missing 2026-10-06 2026-10-06 --dry-run", 1),
            ):
                with self.subTest(command=command):
                    events.clear()
                    result = box.run_cli("activity", *command.split())
                    self.assertEqual(result.exit_code, code, result.stderr)
                    self.assertEqual(events, [("enter", "activity.lock"), ("exit", "activity.lock")])
                    self.assertTrue(free_lock(box.paths.activity_lock))

    def test_settings_writers_lock_manager_before_activity(self):
        """169-SR-002, 177-R01. Оба ресурса удерживаются до завершения записи."""
        with Sandbox() as box, trace_locks() as events:
            for command in ("counter-retention 7", "detail-mode all", "detail-mode selected",
                            "detail-mode off", "enable", "disable"):
                with self.subTest(command=command):
                    events.clear()
                    result = box.run_cli("activity", *command.split())
                    self.assertEqual((result.exit_code, result.stderr), (0, ""))
                    self.assertEqual(events, [
                        ("enter", "manager.lock"), ("enter", "activity.lock"),
                        ("exit", "activity.lock"), ("exit", "manager.lock"),
                    ])

    def test_sync_reconciles_once_after_unlock_even_for_nonzero_return(self):
        with Sandbox() as box:
            for code, quiet in ((0, False), (1, False), (1, True)):
                with self.subTest(code=code, quiet=quiet):
                    def parse(log):
                        self.assertFalse(free_lock(box.paths.activity_lock))
                        log("parsed")
                        return code

                    def reconcile(*, periodic):
                        self.assertTrue(periodic)
                        self.assertTrue(free_lock(box.paths.activity_lock))
                        return "backup"

                    with (
                        mock.patch.object(activity_sync, "sync_activity", side_effect=parse) as sync,
                        mock.patch.object(activity_sync, "reconcile_xray_config", side_effect=reconcile) as routing,
                    ):
                        result = box.run_cli("activity", "sync", *(["--quiet"] if quiet else []))
                    sync.assert_called_once()
                    routing.assert_called_once_with(periodic=True)
                    self.assertEqual((result.exit_code, result.stderr), (code, ""))
                    self.assertEqual(result.stdout, "" if quiet else "parsed\nActivity blocklist routing synced. Backup: backup\n")

    def test_sync_exception_releases_lock_without_reconcile(self):
        with Sandbox() as box, mock.patch.object(activity_sync, "reconcile_xray_config") as routing:
            for args in (["sync"], ["--quiet", "sync"]):
                with self.subTest(args=args), mock.patch.object(activity_sync, "sync_activity", side_effect=StateError("failed")):
                    result = box.run_cli("activity", *args)
                    self.assertEqual((result.exit_code, result.stdout, result.stderr), (1, "", "ERROR: failed\n"))
                    self.assertTrue(free_lock(box.paths.activity_lock))
            routing.assert_not_called()

    def test_sync_preserves_reconcile_errors(self):
        with Sandbox() as box, mock.patch.object(activity_sync, "sync_activity", return_value=0):
            for error, quiet, out, err in (
                (RuntimeError("bad"), False, "Activity blocklist routing sync failed: bad\n", ""),
                (RuntimeError("bad"), True, "", ""),
                (LockTimeout("busy", hint="retry"), True, "", "ERROR: busy\nretry\n"),
            ):
                with self.subTest(error=error, quiet=quiet), mock.patch.object(
                    activity_sync, "reconcile_xray_config", side_effect=error,
                ) as routing:
                    result = box.run_cli("activity", "sync", *(["--quiet"] if quiet else []))
                    routing.assert_called_once_with(periodic=True)
                    self.assertEqual((result.exit_code, result.stdout, result.stderr), (1, out, err))

    def test_blocklist_and_rotation_keep_manager_first_and_apply_outside_activity(self):
        apply_config = blocklist.apply_xray_config
        with Sandbox() as box, runtime(box), trace_locks() as events:
            def apply(*args, **kwargs):
                self.assertFalse(free_lock(box.paths.manager_lock))
                self.assertTrue(free_lock(box.paths.activity_lock))
                return apply_config(*args, **kwargs)

            with mock.patch.object(blocklist, "apply_xray_config", side_effect=apply) as applied:
                for command in ("block-add sample.example alice forever test", "block-sync", "block-delete 1", "rotate-raw-logs"):
                    with self.subTest(command=command):
                        events.clear()
                        result = box.run_cli("activity", *command.split())
                        self.assertEqual(result.exit_code, 0, result)
                        self.assertEqual(events[:2], [("enter", "manager.lock"), ("enter", "activity.lock")])
                        self.assertEqual(events[-1], ("exit", "manager.lock"))
                        self.assertTrue(free_lock(box.paths.manager_lock))
                        self.assertTrue(free_lock(box.paths.activity_lock))
                self.assertEqual(applied.call_count, 2)
