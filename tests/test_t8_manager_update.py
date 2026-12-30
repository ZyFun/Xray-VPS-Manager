"""Публичные команды обновления менеджера на двух синтетических выпусках."""

import io
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile

from tests.support.sandbox import TESTS
from tests.support.system_sandbox import SystemCase
from xray_vps_manager import __version__
from xray_vps_manager.core.interpreter import PROBE_SCRIPT
from xray_vps_manager.core.settings import update_env
from xray_vps_manager.core.systemd import MANAGER_UNITS


REPO = "ZyFun/Xray-VPS-Manager"
LATEST = f"https://api.github.com/repos/{REPO}/releases/latest"
ARCHIVE = f"https://github.com/{REPO}/archive/refs/tags/v99.0.0.tar.gz"
WRAPPERS = ("xray-client", "xray-set-cascade", "xray-set-bypass", "xray-menu", "xray-activity",
            "xray-traffic-sync", "xray-update", "xray-backup", "xray-test", "xray-warp",
            "xray-telegram", "xray-vps-manager", "xray-manager-update")
REQUIRED = (*WRAPPERS, "bootstrap.sh", "install.sh", "xray_vps_manager")
EXTRAS = ("docs/updates.md", "install-caddy-download-proxy.sh", "caddy-menu")


def bundle(root, version, marker):
    package = root / "xray_vps_manager"
    (package / "system").mkdir(parents=True)
    (package / "system/units.py").write_text("# units\n")
    (package / "__init__.py").write_text(f'__version__ = "{version}"\n')
    (package / "runner.py").write_text(f"# {marker}\n")
    for name in WRAPPERS:
        # Валидатор проверяет структуру штатных обёрток. Они не исполняются.
        (root / name).write_bytes((TESTS.parent / name).read_bytes() + f"# {marker}\n".encode())
    (root / "docs").mkdir()
    for name in ("bootstrap.sh", "install.sh", "README.md", *EXTRAS):
        (root / name).write_text(f"# {marker}\n")
        if name.endswith(".sh") or name == "caddy-menu":
            (root / name).chmod(0o755)


class ManagerUpdateCliTests(SystemCase):
    def setUp(self):
        super().setUp()
        self.backup_version = __version__
        self.package = self.p.lib_dir / "xray_vps_manager"
        self.backups = self.p.lib_dir.parent / "xray-vps-manager-backups"
        self.backup = self.backups / f"20261006120000-v{__version__}-to-v99.0.0"
        self.check = self.p.sbin_dir / "xray-test"
        self.python = self.box.root / "python"
        self.python.touch(mode=0o755)
        update_env({"MANAGER_PYTHON": str(self.python)})
        self.env = self.box.env()
        self.config = self.p.config.read_bytes()
        bundle(self.p.bundle_dir, __version__, "old")
        shutil.copytree(self.p.bundle_dir / "xray_vps_manager", self.package)
        self.p.sbin_dir.mkdir(parents=True)
        for name in WRAPPERS:
            shutil.copy2(self.p.bundle_dir / name, self.p.sbin_dir / name)
        release = self.box.root / "release"
        bundle(release, "99.0.0", "new")
        content = io.BytesIO()
        with tarfile.open(fileobj=content, mode="w:gz") as archive:
            archive.add(release, arcname="release")
        self.box.http.script({LATEST: self.box.http.json({"tag_name": "v99.0.0"}), ARCHIVE: content.getvalue()})
        self.proc.executables["systemctl"] = "/bin/systemctl"
        self.proc.script_program(sys.executable, self.inspect_package)
        self.proc.script({
            (self.python, "-I", "-c", PROBE_SCRIPT): self.proc.ok("3.12.8\n"),
            (self.p.xray_bin, "run", "-test", "-config", self.p.config): self.proc.ok(),
            (self.p.sbin_dir / "xray-vps-manager", "units", "sync"): self.proc.ok(),
            (self.p.sbin_dir / "xray-vps-manager", "--help"): self.proc.ok(),
            (self.p.sbin_dir / "xray-manager-update", "--help"): self.proc.ok(),
            (self.check,): self.proc.ok(),
            "/bin/systemctl daemon-reload": self.proc.ok(),
            **{("/bin/systemctl", "try-restart", unit): self.proc.ok() for unit in MANAGER_UNITS},
            ("/bin/systemctl", "reset-failed", *MANAGER_UNITS): self.proc.ok(),
        })

    def inspect_package(self, argv, **kwargs):
        # Замена запуска отдельного Python из backup. Саму проверку файлов,
        # манифеста и обёрток выполняет штатная команда.
        self.assertEqual(argv[1:4], ["-I", "-B", "-c"])
        self.assertIn("command_main", argv[4])
        directory = Path(argv[5])
        self.assertTrue(directory.resolve().is_relative_to(self.box.root))
        self.assertIn(directory.name, ("source", "package"))
        self.assertEqual(argv[6], self.backup_version)
        self.assertTrue((directory / "xray_vps_manager/runner.py").is_file())
        return self.proc.ok(json.dumps([WRAPPERS, REQUIRED]))

    def format_call(self, argv):
        if argv[0] == sys.executable:
            return f"<PYTHON> -I -B -c <CHECK_BACKUP> {Path(argv[5]).name} {argv[6]}"
        if argv[0] == str(self.python):
            return "<ROOT>/python -I -c <PROBE>"
        return shlex.join(argv)

    def snapshot(self, name, result, *, calls=True):
        self.golden("manager-update/" + name, result, calls=calls, format_call=self.format_call,
                    normalize=lambda text: text.replace(__version__, "<CURRENT>").replace("\x1b", "<ESC>"))

    def assert_generation(self, marker):
        for directory in (self.package, self.p.bundle_dir / "xray_vps_manager"):
            self.assertEqual((directory / "runner.py").read_text(), f"# {marker}\n")
        self.assertEqual((self.p.bundle_dir / "README.md").read_text(), f"# {marker}\n")
        for name in WRAPPERS:
            wrapper = self.p.sbin_dir / name
            self.assertTrue(wrapper.read_text().endswith(f"# {marker}\n"))
            self.assertEqual(wrapper.read_text().splitlines()[0], "#!" + str(self.python))
            self.assertEqual(wrapper.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.box.env(), self.env)
        self.assertEqual(self.p.config.read_bytes(), self.config)
        for suffix in (".new", ".old"):
            self.assertFalse(self.package.with_suffix(suffix).exists())

    def test_check(self):
        self.snapshot("check", self.box.run_cli("manager-update", "--check"), calls=False)
        self.assertEqual([request[0] for request in self.box.http.calls], [LATEST])
        self.assertFalse(self.backups.exists())

    def test_update_and_named_rollback(self):
        result = self.box.run_cli("manager-update", "--update")
        self.snapshot("update", result)
        self.assert_generation("new")
        self.assertEqual([request[0] for request in self.box.http.calls], [LATEST, ARCHIVE])
        manifest = json.loads((self.backup / "manifest.json").read_text())
        self.assertEqual(manifest["currentVersion"], "v" + __version__)
        self.assertEqual(manifest["targetTag"], "v99.0.0")
        self.assertEqual((self.backup / "package/xray_vps_manager/runner.py").read_text(), "# old\n")
        self.proc.calls.clear()
        self.box.http.calls.clear()
        # Здесь продолжает работать исходная версия CLI, возврат явно именованный.
        result = self.box.run_cli("manager-update", "--rollback", self.backup.name)
        self.snapshot("rollback", result)
        self.assertEqual(self.box.http.calls, [])
        self.assert_generation("old")

    def test_rollback_without_name_restores_latest_backup(self):
        # Команда из меню запускается из установленного выпуска. Новая копия
        # создаётся первой, чтобы порядок создания отличался от порядка имён.
        self.backup_version = "3.3.6"
        for stamp, version, marker in (("20261005120000", self.backup_version, "latest"),
                                       ("20261004120000", "3.3.5", "earlier")):
            backup = self.backups / f"{stamp}-v{version}-to-v{__version__}"
            source = backup / "source"
            bundle(source, version, marker)
            shutil.copytree(source / "xray_vps_manager", backup / "package/xray_vps_manager")
            (backup / "sbin").mkdir()
            for name in WRAPPERS:
                shutil.copy2(source / name, backup / "sbin" / name)
            (backup / "manifest.json").write_text(json.dumps({
                "createdUtc": stamp, "currentVersion": f"v{version}", "targetTag": f"v{__version__}",
                "sourceDir": str(self.p.bundle_dir), "managerLibDir": str(self.p.lib_dir),
            }))

        result = self.box.run_cli("manager-update", "--rollback")
        self.snapshot("rollback-latest", result)
        self.assertEqual(self.box.http.calls, [])
        self.assert_generation("latest")
        for package in (self.package, self.p.bundle_dir / "xray_vps_manager"):
            self.assertEqual((package / "__init__.py").read_text(), f'__version__ = "{self.backup_version}"\n')

    def test_incomplete_backup_is_rejected_before_copy(self):
        self.assertEqual(self.box.run_cli("manager-update", "--update").exit_code, 0)
        (self.backup / "package/xray_vps_manager/runner.py").unlink()
        self.proc.calls.clear()
        result = self.box.run_cli("manager-update", "--rollback", self.backup.name)
        self.assertEqual(result.exit_code, 1)
        self.assertIn("В backup нет Python-пакета", result.stderr)
        self.assertEqual(self.proc.calls, [])
        self.assert_generation("new")

    def test_keyboard_interrupt_restores_original(self):
        self.proc.script({(self.check,): KeyboardInterrupt()})
        result = self.box.run_cli("manager-update", "--update")
        self.assertEqual(result.exit_code, 130)
        self.assertIn("восстанавливаю предыдущую версию", result.stdout)
        self.assert_generation("old")

    def test_failed_post_update_diagnostics_reverts_manager(self):
        """Текущее поведение, баг XR-REV-011"""
        self.proc.script({(self.check,): self.proc.result(1, "FAIL: Telegram poller service: inactive")})
        result = self.box.run_cli("manager-update", "--update")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("FAIL: Telegram poller service: inactive", result.stderr)
        self.assert_generation("old")

    def test_unhandled_timeout_after_automatic_restore(self):
        """Текущее поведение, баг XR-REV-032"""
        error = subprocess.TimeoutExpired([str(self.check)], 180)
        self.proc.script({(self.check,): error})
        result = self.box.run_cli("manager-update", "--update", capture_exceptions=(subprocess.TimeoutExpired,))
        self.assertIs(result.exception, error)
        self.assertIsNone(result.exit_code)
        self.assertIn("восстанавливаю предыдущую версию", result.stdout)
        self.assert_generation("old")

    def test_missing_test_process_after_automatic_restore(self):
        """Текущее поведение, баг XR-REV-032"""
        error = OSError("fixture: unavailable")
        self.proc.script({(self.check,): error})
        result = self.box.run_cli("manager-update", "--update", capture_exceptions=(OSError,))
        self.assertIs(result.exception, error)
        self.assert_generation("old")

    def test_bad_release_archive_escapes_cli(self):
        """Текущее поведение, баг XR-REV-032"""
        self.box.http.script({ARCHIVE: b"fixture: invalid gzip"})
        result = self.box.run_cli("manager-update", "--update", capture_exceptions=(tarfile.ReadError,))
        self.assertIsInstance(result.exception, tarfile.ReadError)
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.proc.calls, [])

    def test_stale_docs_and_permissions_of_unmanaged_files(self):
        """Текущее поведение, баг XR-REV-032"""
        local = self.p.bundle_dir / "local.sh"
        local.write_text("# local\n")
        local.chmod(0o755)
        result = self.box.run_cli("manager-update", "--update")
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assert_generation("new")
        for name in EXTRAS:
            self.assertFalse((self.backup / "source" / name).exists())
            self.assertEqual((self.p.bundle_dir / name).read_text(), "# old\n")
        for name in ("install-caddy-download-proxy.sh", "caddy-menu", "local.sh"):
            self.assertEqual((self.p.bundle_dir / name).stat().st_mode & 0o777, 0o644)

    def test_manager_backups_accumulate(self):
        """Текущее поведение, баг XR-REV-020"""
        result = self.box.run_cli("manager-update", "--update")
        self.assertEqual(result.exit_code, 0, result.stderr)
        for day in (1, 2, 3):
            copy = self.backups / self.backup.name.replace("20261006", f"2026100{day}")
            shutil.copytree(self.backup, copy)
            manifest = copy / "manifest.json"
            manifest.write_text(manifest.read_text().replace("20261006", f"2026100{day}"))
        self.assertEqual(self.box.run_cli("manager-update", "--rollback", self.backup.name).exit_code, 0)
        self.backup.rename(self.box.root / "previous")
        self.assertEqual(self.box.run_cli("manager-update", "--update").exit_code, 0)
        self.assertEqual(len(list(self.backups.glob("*/manifest.json"))), 4)
