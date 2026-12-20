import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import warnings
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tests.support.sandbox import Sandbox, ProcessResult

import xray_vps_manager
from xray_vps_manager import runner
from xray_vps_manager.commands import manager_update
from xray_vps_manager.core import errors as core_errors
from xray_vps_manager.core import locks as core_locks
from xray_vps_manager.core import paths as core_paths
from xray_vps_manager.routing import geoip_warning
from xray_vps_manager.xray import geoip


class ManagerUpdateTests(unittest.TestCase):
    def test_client_marker_probe_uses_actual_package_including_old_directory(self):
        marker = geoip.client_warning_tag("RU", "cascade-north")
        config = {"routing": {"rules": [{"outboundTag": marker}]}}
        target = Path(self.enterContext(tempfile.TemporaryDirectory())) / "xray_vps_manager.old"
        shutil.copytree(Path(xray_vps_manager.__file__).parent, target, ignore=shutil.ignore_patterns("__pycache__"))

        geoip_warning.require_compatible_markers(target, config)
        (target / "xray" / "bypass.py").write_text(
            "def warning_tags(config):\n    return sorted(item['tag'] for item in config['outbounds'])\n"
        )
        with self.assertRaisesRegex(core_errors.ConflictError, "GeoIP"):
            geoip_warning.require_compatible_markers(target, config)

    def test_rollback_rejects_packages_that_copy_the_live_shared_warp_profile(self):
        config = {"outbounds": [{
            "tag": "geoip-warning-RU", "protocol": "freedom", "proxySettings": {"tag": "warp-out"},
        }]}
        target = Path(self.enterContext(tempfile.TemporaryDirectory())) / "xray_vps_manager.old"
        shutil.copytree(Path(xray_vps_manager.__file__).parent, target, ignore=shutil.ignore_patterns("__pycache__"))

        geoip_warning.require_compatible_markers(target, config)

        with (target / "xray" / "bypass.py").open("a") as stream:
            stream.write("\n\ndef ensure_geoip_warning_outbound(config, region, source):\n"
                         "    config['outbounds'].append(clone_outbound_with_tag(source, geoip_warning_tag(region)))\n")
        with self.assertRaisesRegex(core_errors.ConflictError, "GeoIP"):
            geoip_warning.require_compatible_markers(target, config)


    def test_cold_manager_update_loads_its_config_validator_before_switch(self):
        code = (
            "import sys, inspect; sys.path.insert(0, sys.argv[1]); "
            "from xray_vps_manager.runner import command_main; command_main('manager-update'); "
            "validator = sys.modules['xray_vps_manager.xray.invariants'].validate; "
            "inspect.signature(validator).bind({}, previous_config={})"
        )
        subprocess.run([sys.executable, "-IB", "-c", code, str(Path(__file__).resolve().parents[1])], check=True)

    def test_exec_stop_recovery_loads_the_old_command_before_restoring_it(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            package = root / "lib/xray_vps_manager"
            previous = package.with_suffix(".old")
            previous.mkdir(parents=True)
            (previous / "__init__.py").touch()
            dispatch = previous / "runner.py"
            wrapper = root / "xray-traffic-sync"
            source = Path(__file__).resolve().parents[1] / wrapper.name
            wrapper.write_bytes(b"#!" + os.fsencode(sys.executable) + b"\n" + source.read_bytes().split(b"\n", 1)[1])
            wrapper.chmod(0o755)
            with mock.patch.multiple(manager_update, MANAGER_PACKAGE_DIR=package, SBIN_DIR=root):
                dispatch.write_text("def command_main(name):\n    return print\n")
                with self.assertRaisesRegex(manager_update.ManagerUpdateError, "ExecStop"):
                    manager_update.recover_traffic_sync_package()
                self.assertFalse(package.exists())
                dispatch.write_text("def command_main(name):\n    return print if name == 'traffic-sync' else None\n"
                                    "def run_command(name):\n    return command_main(name)()\n")
                manager_update.recover_traffic_sync_package()
                self.assertTrue((package / "runner.py").is_file())
                self.assertFalse(previous.exists())

    def test_usage_shows_current_release_tag(self) -> None:
        """XR-REV-026: пример обновления использует версию установленного пакета."""
        example = f"  xray-manager-update --update v{xray_vps_manager.__version__}"
        self.assertIn(example, manager_update.usage().splitlines())

    def test_safe_extract_archive_keeps_release_wrapper_executable(self) -> None:
        """XR-REV-047: распаковка релиза сохраняет исполняемый скрипт и убирает запись для группы и остальных."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            wrapper = root / "xray-menu"
            wrapper.write_bytes(b"#!/bin/sh\nexit 0\n")
            wrapper.chmod(0o777)
            archive = root / "release.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(wrapper, arcname="release/xray-menu")
            with warnings.catch_warnings(action="error", category=DeprecationWarning):
                release = manager_update.safe_extract_archive(archive, root / "extract")

            self.assertEqual(release, root / "extract/release")
            extracted = release / "xray-menu"
            self.assertEqual(extracted.read_bytes(), wrapper.read_bytes())
            self.assertEqual(extracted.stat().st_mode & 0o777, 0o755)

    def test_restore_checks_actual_modules_even_when_version_and_runner_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp)
            package = backup / "package/xray_vps_manager"
            package.mkdir(parents=True)
            (package / "__init__.py").write_text('__version__ = "3.3.4"\n')
            (package / "runner.py").write_text("from xray_vps_manager.core.errors import ManagerError\n")
            (backup / "manifest.json").write_text('{"currentVersion": "3.3.4"}')
            with mock.patch.object(manager_update, "replace_directory") as swap, \
                 mock.patch.object(manager_update, "copy_known_items") as copy_files:
                with self.assertRaisesRegex(manager_update.ManagerUpdateError, "загрузить команды"):
                    manager_update.restore_backup(backup)
                swap.assert_not_called()
                copy_files.assert_not_called()

    def test_normalize_tag_adds_v_for_plain_version(self) -> None:
        self.assertEqual(manager_update.normalize_tag("1.0.1"), "v1.0.1")
        self.assertEqual(manager_update.normalize_tag("v1.0.1"), "v1.0.1")

    def test_backup_without_required_test_wrapper_refuses_before_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp)
            package = backup / "package/xray_vps_manager"
            package.parent.mkdir()
            package.symlink_to(Path(manager_update.__file__).resolve().parents[1], target_is_directory=True)
            wrappers = backup / "sbin"
            wrappers.mkdir()
            for name in manager_update.MANAGER_WRAPPERS:
                if name != "xray-test":
                    (wrappers / name).touch()
            with mock.patch.object(manager_update, "replace_directory") as swap, \
                 mock.patch.object(manager_update, "copy_known_items") as copy_files:
                with self.assertRaisesRegex(manager_update.ManagerUpdateError, "sbin/xray-test"):
                    manager_update.restore_backup(backup)
                swap.assert_not_called()
                copy_files.assert_not_called()

    def test_release_archive_url_uses_tag_archive(self) -> None:
        self.assertEqual(
            manager_update.release_archive_url("v1.0.1"),
            "https://github.com/ZyFun/Xray-VPS-Manager/archive/refs/tags/v1.0.1.tar.gz",
        )

    def test_archived_wrappers_and_recovery_package_are_checked_independently(self):
        project = Path(manager_update.__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp)
            package = backup / "package/xray_vps_manager"
            package.parent.mkdir()
            package.symlink_to(project / "xray_vps_manager", target_is_directory=True)
            for group, names in (("source", manager_update.REQUIRED_RELEASE_ITEMS), ("sbin", manager_update.MANAGER_WRAPPERS)):
                (backup / group).mkdir()
                for name in names:
                    file = backup / group / name
                    if name == "xray_vps_manager":
                        file.symlink_to(project / name, target_is_directory=True)
                    else:
                        file.write_bytes((project / name).read_bytes())
            wrapper = backup / "sbin/xray-test"
            source = backup / "source/xray-test"
            good = source.read_bytes()
            wrapper.write_bytes(b"#!/obsolete/python\n" + good.split(b"\n", 1)[1])
            manager_update.check_backup(backup)
            for damaged in (b"", good.split(b"if __name__")[0], (project / "xray-menu").read_bytes()):
                with self.subTest(length=len(damaged)):
                    source.write_bytes(damaged)
                    wrapper.write_bytes(damaged)
                    with self.assertRaises(manager_update.ManagerUpdateError):
                        manager_update.check_backup(backup)
            for header in (b"", b"#!/obsolete/python\n"):
                source.write_bytes(header + good.split(b"\n", 1)[1])
                wrapper.write_bytes(good)
                with self.assertRaisesRegex(manager_update.ManagerUpdateError, "source/xray-test"):
                    manager_update.check_backup(backup)
            source.write_bytes(good)
            wrapper.write_bytes(good)
            for file, ending in ((source, b"\r\n"), (source, b"\r"), (wrapper, b"\r")):
                with self.subTest(group=file.parent.name, ending=ending):
                    data = file.read_bytes()
                    file.write_bytes(data.replace(b"\n", ending))
                    with self.assertRaisesRegex(manager_update.ManagerUpdateError, "xray-test"):
                        manager_update.check_backup(backup)
                    file.write_bytes(data)
            recovery = backup / "source/xray_vps_manager"
            recovery.unlink()
            recovery.mkdir()
            with self.assertRaisesRegex(manager_update.ManagerUpdateError, "source"):
                manager_update.check_backup(backup)
            shutil.copytree(project / "xray_vps_manager", recovery, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__"))
            runner = recovery / "runner.py"
            original = runner.read_text()
            for name in ("test", "units"):
                runner.write_text(original + f'\nCOMMAND_MODULES.pop("{name}")\n')
                with self.assertRaisesRegex(manager_update.ManagerUpdateError, name):
                    manager_update.check_backup(backup)

    def test_incomplete_data_prevents_update_before_first_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = Path(manager_update.__file__).resolve().parents[2]
            source = root / "source"
            source.mkdir()
            for name in manager_update.REQUIRED_RELEASE_ITEMS:
                if name != "bootstrap.sh":
                    (source / name).symlink_to(project / name)
            backups = root / "backups"
            previous = backups / "previous"
            previous.mkdir(parents=True)
            with mock.patch.multiple(manager_update, SOURCE_DIR=source, SBIN_DIR=project,
                                     BACKUP_DIR=backups, SOURCE_ITEMS=manager_update.REQUIRED_RELEASE_ITEMS,
                                     MANAGER_PACKAGE_DIR=project / "xray_vps_manager"), \
                 mock.patch.object(manager_update, "chown_tree"), \
                 mock.patch.object(manager_update, "download_release_archive"), \
                 mock.patch.object(manager_update, "safe_extract_archive", return_value=project), \
                 mock.patch.object(manager_update, "install_release_source") as install:
                with self.assertRaisesRegex(manager_update.ManagerUpdateError, "bootstrap.sh"):
                    manager_update.install_tag(xray_vps_manager.__version__, True, True)
                install.assert_not_called()
                self.assertEqual(list(backups.iterdir()), [previous])

    def test_release_source_requires_bootstrap(self) -> None:
        self.assertIn("bootstrap.sh", manager_update.SOURCE_ITEMS)
        self.assertIn("bootstrap.sh", manager_update.REQUIRED_RELEASE_ITEMS)
        self.assertIn("xray-raw-log-rotate.timer", manager_update.MANAGER_SYSTEMD_UNITS)
        self.assertIn("xray-raw-log-rotate.service", manager_update.MANAGER_SYSTEMD_UNITS)

    def test_safe_extract_archive_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            archive = root / "bad.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                data = b"bad"
                info = tarfile.TarInfo("../outside")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

            with self.assertRaises(manager_update.ManagerUpdateError):
                manager_update.safe_extract_archive(archive, root / "extract")

    def test_install_release_source_copies_source_wrappers_and_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            release = root / "release"
            source_dir = root / "source"
            sbin_dir = root / "sbin"
            lib_dir = root / "lib"
            package_dir = lib_dir / "xray_vps_manager"
            release.mkdir()

            wrappers = ("xray-menu", "xray-manager-update")
            items = (*wrappers, "bootstrap.sh", "install.sh", "README.md", "xray_vps_manager")
            for wrapper in wrappers:
                (release / wrapper).write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            (release / "bootstrap.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            (release / "install.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            (release / "README.md").write_text("README\n", encoding="utf-8")
            (release / "xray_vps_manager").mkdir()
            (release / "xray_vps_manager" / "runner.py").write_text("value = 1\n", encoding="utf-8")

            with mock.patch.multiple(
                manager_update,
                SOURCE_DIR=source_dir,
                SBIN_DIR=sbin_dir,
                MANAGER_LIB_DIR=lib_dir,
                MANAGER_PACKAGE_DIR=package_dir,
                MANAGER_WRAPPERS=wrappers,
                SOURCE_ITEMS=items,
                REQUIRED_RELEASE_ITEMS=items,
                SERVER_ENV_PATH=root / "missing-server.env",
            ), redirect_stdout(io.StringIO()):
                manager_update.install_release_source(release)

            self.assertTrue((source_dir / "README.md").exists())
            self.assertTrue(os.access(source_dir / "bootstrap.sh", os.X_OK))
            self.assertTrue((sbin_dir / "xray-manager-update").exists())
            self.assertTrue((package_dir / "runner.py").exists())
            self.assertTrue(os.access(sbin_dir / "xray-manager-update", os.X_OK))

    def test_restart_manager_services_reloads_systemd_and_try_restarts_units(self) -> None:
        calls = []

        def fake_run(command: list[str], timeout: int = 60):
            calls.append(command)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(manager_update.shutil, "which", return_value="/bin/systemctl"):
            with mock.patch.object(manager_update, "run", side_effect=fake_run):
                with redirect_stdout(io.StringIO()):
                    manager_update.restart_manager_services()

        self.assertEqual(calls[0], ["/bin/systemctl", "daemon-reload"])
        self.assertIn(
            ["/bin/systemctl", "try-restart", "xray-telegram-poller.service"],
            calls,
        )
        self.assertIn(
            ["/bin/systemctl", "try-restart", "xray-raw-log-rotate.timer"],
            calls,
        )
        self.assertEqual(calls[-1], ["/bin/systemctl", "reset-failed", *manager_update.MANAGER_SYSTEMD_UNITS])

    def test_sync_raw_log_units_calls_installed_activity_wrapper_with_systemctl(self) -> None:
        # Откат к пакету до units sync сохраняет прежний CLI.
        with Sandbox() as server:
            sbin_dir = server.paths.sbin_dir
            sbin_dir.mkdir(parents=True)
            (sbin_dir / "xray-activity").write_text("#!/usr/bin/env python3\n")
            command = (str(sbin_dir / "xray-activity"), "raw-log-timer-sync")
            server.processes.script({command: ProcessResult()})
            with redirect_stdout(io.StringIO()):
                manager_update.sync_raw_log_units()
            self.assertEqual(server.processes.calls, [command])

    def test_restore_wrappers_does_not_rewrite_unrelated_sbin_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            backup_sbin = root / "backup-sbin"
            target_sbin = root / "target-sbin"
            backup_sbin.mkdir()
            target_sbin.mkdir()
            (backup_sbin / "xray-menu").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            unrelated = target_sbin / "unrelated-command"
            unrelated.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            os.chmod(unrelated, 0o700)

            with mock.patch.multiple(
                manager_update,
                SBIN_DIR=target_sbin,
                MANAGER_WRAPPERS=("xray-menu",),
                SERVER_ENV_PATH=root / "missing-server.env",
            ), redirect_stdout(io.StringIO()):
                manager_update.restore_wrappers(backup_sbin)

            self.assertTrue((target_sbin / "xray-menu").exists())
            self.assertTrue(os.access(target_sbin / "xray-menu", os.X_OK))
            self.assertEqual(unrelated.stat().st_mode & 0o777, 0o700)


class ManagerUpdateUnitsRollbackTests(unittest.TestCase):
    """105-R02: реальный локальный update/restore с подменой только HTTP и процессов."""

    def setUp(self):
        self.server = Sandbox().__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        # В этих тестах runner.py содержит только маркер установленного поколения.
        self.enterContext(mock.patch.object(manager_update, "check_backup_package"))
        self.package = self.server.paths.lib_dir / "xray_vps_manager"
        self.sync = (str(self.server.paths.sbin_dir / "xray-vps-manager"), "units", "sync")
        self.check = (str(self.server.paths.sbin_dir / "xray-test"),)
        self.poller = ("/bin/systemctl", "try-restart", "xray-telegram-poller.service")
        self.restarted_versions = []
        old = self.make_release("old")
        with redirect_stdout(io.StringIO()):
            manager_update.install_release_source(old)
        self.server.processes.executables["systemctl"] = "/bin/systemctl"
        responses = {
            (str(self.server.paths.xray_bin), "run", "-test", "-config", str(self.server.paths.config)): ProcessResult(),
            ("/bin/systemctl", "daemon-reload"): ProcessResult(),
            ("/bin/systemctl", "reset-failed", *manager_update.MANAGER_SYSTEMD_UNITS): ProcessResult(),
            (str(self.server.paths.sbin_dir / "xray-vps-manager"), "--help"): ProcessResult(),
            (str(self.server.paths.sbin_dir / "xray-manager-update"), "--help"): ProcessResult(),
            self.sync: ProcessResult(), self.check: ProcessResult(),
        }
        for name in manager_update.MANAGER_SYSTEMD_UNITS:
            responses[("/bin/systemctl", "try-restart", name)] = ProcessResult()
        def restarted(command, **kwargs):
            self.restarted_versions.append((self.package / "runner.py").read_text())
            return ProcessResult()
        responses[self.poller] = restarted
        self.server.processes.script(responses)

    def make_release(self, version):
        root = self.server.root / ("release-" + version)
        root.mkdir()
        for name in manager_update.REQUIRED_RELEASE_ITEMS:
            if name != "xray_vps_manager":
                (root / name).write_text("#!/usr/bin/env python3\n")
        package = root / "xray_vps_manager"
        (package / "system").mkdir(parents=True)
        (package / "system" / "units.py").write_text("# generator\n")
        (package / "runner.py").write_text(version)
        (package / "__init__.py").write_text(f'__version__ = "{xray_vps_manager.__version__}"\n')
        return root

    def test_unfinished_backup_is_invisible_and_failed_copy_keeps_previous_backup(self):
        previous = manager_update.create_backup("v80.0.0")

        def fail_copy(*args, **kwargs):
            self.assertEqual(manager_update.choose_backup(None), previous)
            self.assertEqual([row[0] for row in manager_update.backup_rows()], [previous.name])
            raise OSError("disk full")

        with mock.patch.object(manager_update, "copy_known_items", side_effect=fail_copy):
            with self.assertRaises(OSError):
                manager_update.create_backup("v81.0.0")
        self.assertEqual(list(manager_update.BACKUP_DIR.iterdir()), [previous])

    def test_incomplete_or_mislabeled_backup_refuses_before_copy(self):
        backup = manager_update.create_backup("v99.0.0")
        package = backup / "package" / "xray_vps_manager"
        with mock.patch.object(manager_update, "copy_known_items") as copy_files:
            (package / "__init__.py").write_text('__version__ = "3.3.3"\n')
            with self.assertRaises(manager_update.ManagerUpdateError):
                manager_update.restore_backup(backup)
            (backup / "manifest.json").unlink()
            (package / "__init__.py").write_text("# partial")
            with self.assertRaises(manager_update.ManagerUpdateError):
                manager_update.restore_backup(backup)
            copy_files.assert_not_called()

    def test_private_335_snapshot_requires_manifest_of_named_manager_backup(self):
        backup = manager_update.create_backup("v3.3.3")
        (backup / "manifest.json").unlink()
        (backup / "package/xray_vps_manager/__init__.py").write_text('__version__ = "3.3.5"\n')
        with mock.patch.object(manager_update, "restore_files_from") as copy_files:
            with self.assertRaisesRegex(manager_update.ManagerUpdateError, "manifest.json"):
                manager_update.restore_backup(backup)
        copy_files.assert_not_called()

    def run_update(self, tag="v99.0.0", *options, version_line=None):
        release = self.make_release("new")
        (release / "xray_vps_manager/__init__.py").write_text(version_line or f'__version__ = "{tag.removeprefix("v")}"\n')
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as archive:
            archive.add(release, arcname="release")
        self.server.http.script({manager_update.release_archive_url(tag): data.getvalue()})
        return self.server.run_cli("manager-update", "--update", tag, *options)

    def install_client_marker(self):
        config = self.server.config()
        marker = geoip.client_warning_tag("RU", "cascade-north")
        for tag in ("geoip-warning-RU", marker):
            config["outbounds"].append({"tag": tag, "protocol": "freedom"})
            rule = {"type": "field", "outboundTag": tag, "ip": ["geoip:ru"]}
            if tag == marker:
                rule.update(user=["alice"], ruleTag="manager-" + marker)
            config["routing"]["rules"].insert(2, rule)
        config["routing"]["domainStrategy"] = "IPOnDemand"
        self.server.paths.config.write_text(json.dumps(config))
        return config

    def test_ordinary_geoip_marker_allows_335_rollback(self):
        backup = manager_update.create_backup("v3.3.6")
        config = self.install_client_marker()
        config["outbounds"].pop()
        config["routing"]["rules"].pop(2)
        self.server.paths.config.write_text(json.dumps(config))
        result = self.server.run_cli("manager-update", "--rollback", backup.name, "--no-test")
        self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
        self.assertEqual(self.server.config(), config)

    def test_incompatible_335_rollback_refuses_client_marker_before_copy(self):
        backup = manager_update.create_backup("v3.3.6")
        self.install_client_marker()
        original = self.server.paths.config.read_bytes()
        with mock.patch.object(manager_update, "restore_files_from") as restore:
            result = self.server.run_cli("manager-update", "--rollback", backup.name, "--no-test")
        self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
        self.assertIn("GeoIP", result.stderr)
        restore.assert_not_called()
        self.assertEqual(self.server.paths.config.read_bytes(), original)
        self.assertEqual(self.restarted_versions, [])

    def test_incompatible_335_forced_install_refuses_client_marker_before_copy(self):
        self.install_client_marker()
        original = self.server.paths.config.read_bytes()
        with mock.patch.object(manager_update, "install_release_source") as install:
            result = self.run_update("v3.3.5", "--force", "--no-test")
        self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
        self.assertIn("GeoIP", result.stderr)
        install.assert_not_called()
        self.assertEqual(self.server.paths.config.read_bytes(), original)
        self.assertEqual(self.restarted_versions, [])

    def test_failed_diagnostics_on_next_release_restore_the_original_package_and_bundle(self):
        def reject(command, **kwargs):
            self.assertEqual(manager_update.package_version(self.package), "3.3.6")
            return ProcessResult(returncode=1, stderr="отказ диагностики следующего выпуска")
        self.server.processes.script({self.check: reject})
        result = self.run_update("v3.3.6", version_line='__version__: str = "3.3.6"\n')
        self.assertEqual(result.exit_code, 1)
        self.assertIn("отказ диагностики следующего выпуска", result.stderr)
        for package in (self.package, manager_update.SOURCE_DIR / "xray_vps_manager"):
            self.assertEqual(manager_update.package_version(package), "3.3.5")
            self.assertEqual((package / "runner.py").read_text(), "old")

    def test_unconfirmed_release_version_stops_before_backup_and_install(self):
        declarations = ('__version__ = get_version()\n', '__version__: str = "3.3.6"\n__version__ += ".1"\n')
        for declaration in declarations:
            with self.subTest(declaration=declaration), mock.patch.object(manager_update, "create_backup") as backup, \
                 mock.patch.object(manager_update, "install_release_source") as install:
                result = self.run_update("v3.3.6", version_line=declaration)
                self.assertIn("не подтверждена версия", result.stderr)
                self.assertEqual(result.exit_code, 1)
                backup.assert_not_called()
                install.assert_not_called()
            shutil.rmtree(self.server.root / "release-new")

    def test_automatic_return_refuses_modified_original_before_copy(self):
        def reject(command, **kwargs):
            backup = manager_update.choose_backup(None)
            (backup / "source/README.md").write_text("изменено во время диагностики")
            return ProcessResult(returncode=1, stderr="отказ диагностики")
        self.server.processes.script({self.check: reject})
        with mock.patch.object(manager_update, "restore_files_from") as restore:
            result = self.run_update("v3.3.6")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("изменилась после создания", result.stderr)
        self.assertEqual(manager_update.package_version(self.package), "3.3.6")
        restore.assert_not_called()

    def test_recovery_version_conflict_reports_diagnostics_and_named_backup(self):
        def reject(command, **kwargs):
            (self.package / "__init__.py").write_text('__version__ = "3.3.7"\n')
            return ProcessResult(returncode=1, stderr="отказ xray-test")
        self.server.processes.script({self.check: reject})
        result = self.run_update("v3.3.6")
        self.assertEqual(result.exit_code, 1)
        for detail in ("отказ xray-test", "3.3.6", "3.3.7", manager_update.choose_backup(None).name):
            self.assertIn(detail, result.stderr)
        self.assertEqual(manager_update.package_version(self.package), "3.3.7")

    def test_modified_installed_declaration_stops_automatic_restore(self):
        declaration = '__version__: str = "3.3.6"\n__version__ += ".1"\n'
        def reject(command, **kwargs):
            (self.package / "__init__.py").write_text(declaration)
            return ProcessResult(returncode=1, stderr="отказ xray-test")
        self.server.processes.script({self.check: reject})
        result = self.run_update("v3.3.6")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("обнаружен неизвестный", result.stderr)
        self.assertEqual((self.package / "__init__.py").read_text(), declaration)

    def test_force_reinstall_after_interrupted_swap_backs_up_previous_package(self):
        self.package.rename(self.package.with_suffix(".old"))
        pending = self.package.with_suffix(".new")
        pending.mkdir()
        (pending / "runner.py").write_text("interrupted")
        result = self.run_update("v" + xray_vps_manager.__version__, "--force")
        self.assertEqual(result.exit_code, 0, result.stderr)
        backup = manager_update.choose_backup(None)
        self.assertEqual((backup / "package/xray_vps_manager/runner.py").read_text(), "old")
        self.assertEqual((self.package / "runner.py").read_text(), "new")
        self.assertFalse(pending.exists())

    def test_same_tag_restores_interrupted_package_before_already_installed_message(self):
        previous = self.package.with_suffix(".old")
        self.package.rename(previous)
        pending = self.package.with_suffix(".new")
        pending.mkdir()
        with mock.patch("xray_vps_manager.core.fs._remove_tree", side_effect=OSError("busy")):
            failed = self.server.run_cli("manager-update", "--update", "v" + xray_vps_manager.__version__)
        self.assertNotEqual(failed.exit_code, 0)
        self.assertTrue(previous.is_dir())
        self.assertFalse(self.package.exists())
        result = self.server.run_cli("manager-update", "--update", "v" + xray_vps_manager.__version__)
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual((self.package / "runner.py").read_text(), "old")
        self.assertFalse(pending.exists())
        self.assertFalse(manager_update.BACKUP_DIR.exists())

    def test_interrupted_cross_version_swap_requires_original_backup(self):
        old = self.package.with_suffix(".old")
        self.package.rename(old)
        (manager_update.SOURCE_DIR / "xray_vps_manager/__init__.py").write_text('__version__ = "3.3.4"\n')
        result = self.server.run_cli("manager-update", "--update", "v" + xray_vps_manager.__version__, "--force")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("--rollback", result.stderr)
        self.assertFalse(self.package.exists())
        self.assertEqual((old / "runner.py").read_text(), "old")
        self.assertFalse(manager_update.BACKUP_DIR.exists())

    def test_restored_bundle_does_not_erase_pending_downgrade_evidence(self):
        previous = self.package.with_suffix(".old")
        self.package.rename(previous)
        pending = self.package.with_suffix(".new")
        pending.mkdir()
        (pending / "__init__.py").write_text('__version__ = "3.3.4"\n')
        with self.assertRaisesRegex(manager_update.ManagerUpdateError, "--rollback"):
            manager_update.install_tag("3.3.5", force=False, run_xray_test=False)
        self.assertEqual(manager_update.package_version(previous), "3.3.5")
        self.assertEqual(manager_update.package_version(pending), "3.3.4")
        self.assertFalse(self.package.exists())

    def test_partial_new_and_handoff_without_proof_refuse_before_same_tag_message(self):
        from xray_vps_manager.db import database
        from xray_vps_manager.db.repositories import settings
        from xray_vps_manager.routing import blocklist_history
        previous = self.package.with_suffix(".old")
        self.package.rename(previous)
        pending = self.package.with_suffix(".new")
        pending.mkdir()
        with database.write_session() as db:
            settings.set_metadata(db, blocklist_history.KEY, json.dumps({"version": 1, "rules": [], "handoff": "3.3.4"}))
        result = self.server.run_cli("manager-update", "--update", "v3.3.5")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("--rollback", result.stderr)
        self.assertTrue(previous.is_dir() and pending.is_dir())
        self.assertFalse(self.package.exists())

    def test_diagnostic_failure_on_installed_old_version_returns_335_inside_window(self):
        from tests.test_routing_apply_compensation import free_lock, runtime
        from xray_vps_manager.routing import blocklist_rollback as rollback
        for version, script in (("3.3.3", rollback._CHECK_333), ("3.3.4", rollback._CHECK_334)):
            release = self.make_release(version)
            (release / "xray_vps_manager/__init__.py").write_text(f'__version__ = "{version}"\n')
            self.server.processes.script({(sys.executable, "-I", "-B", "-c", script, str(release)): ProcessResult()})
            observed = []
            @contextmanager
            def window(runtime_path, target, *, resume):
                self.assertEqual(target, version)
                try:
                    yield 42
                finally:
                    self.assertTrue(free_lock(self.server.paths.manager_update_lock))
                    observed.append(manager_update.package_version(self.package))
            def diagnose(_):
                observed.append(manager_update.package_version(self.package))
                raise manager_update.ManagerUpdateError("отказ после установки")
            with self.subTest(version=version), runtime(self.server), \
                 mock.patch.object(manager_update, "require_root"), \
                 mock.patch.object(manager_update, "download_release_archive"), \
                 mock.patch.object(manager_update, "safe_extract_archive", return_value=release), \
                 mock.patch.object(manager_update.transition_window, "check_units"), \
                 mock.patch.object(manager_update.transition_window, "defer_jobs", side_effect=window), \
                 mock.patch.object(manager_update.transition_window, "verify_window") as verify, \
                 mock.patch.object(manager_update, "validate_installed_manager", side_effect=diagnose):
                with self.assertRaisesRegex(manager_update.ManagerUpdateError, "^отказ после установки$"):
                    manager_update.update_to_tag(version, force=True, run_xray_test=True)
                self.assertEqual(observed, [version, "3.3.5"])
                verify.assert_called_with(self.server.paths.run_dir, version, 42)

    def test_failed_rollback_sync_still_restarts_restored_package_and_keeps_original_failure(self):
        self.server.processes.script({
            self.sync: [ProcessResult(), ProcessResult(returncode=1, stderr="rollback sync failed")],
            self.check: ProcessResult(returncode=1, stderr="original xray-test failure"),
        })
        result = self.run_update()
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(self.restarted_versions, ["new", "old"])
        self.assertEqual((self.package / "runner.py").read_text(), "old")
        self.assertIn("WARN:", result.stdout)
        self.assertIn("rollback sync failed", result.stdout)
        self.assertIn("ERROR: xray-test", result.stderr)
        self.assertIn("original xray-test failure", result.stderr)

    def test_failed_initial_and_rollback_sync_preserve_initial_reason_and_restart_old_package(self):
        self.server.processes.script({self.sync: [
            ProcessResult(returncode=1, stderr="initial sync failed"),
            ProcessResult(returncode=1, stderr="rollback sync failed"),
        ]})
        result = self.run_update()
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(self.restarted_versions, ["old"])
        failure = result.stderr
        self.assertIn("initial sync failed", failure)
        self.assertNotIn("rollback sync failed", failure)

    def test_explicit_rollback_sync_failure_still_restarts_and_checks_but_exits_one(self):
        with redirect_stdout(io.StringIO()):
            backup = manager_update.create_backup("v99.0.0")
        (self.package / "runner.py").write_text("new")
        self.server.processes.script({self.sync: ProcessResult(returncode=1, stderr="rollback sync failed")})
        result = self.server.run_cli("manager-update", "--rollback", backup.name)
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(self.restarted_versions, ["old"])
        calls = self.server.processes.calls
        self.assertLess(calls.index(self.sync), calls.index(self.poller))
        self.assertLess(calls.index(self.poller), calls.index(self.check))
        self.assertIn("ERROR: Systemd units", result.stderr)
        self.assertIn("rollback sync failed", result.stdout)
        self.assertNotIn("восстановлен из backup", result.stdout)

    def test_sync_process_errors_are_reported_without_traceback_and_rollback_continues(self):
        with redirect_stdout(io.StringIO()):
            backup = manager_update.create_backup("v99.0.0")
        for error in (FileNotFoundError("wrapper missing"), subprocess.TimeoutExpired(self.sync, 60)):
            with self.subTest(error=type(error).__name__):
                self.restarted_versions.clear()
                self.server.processes.script({self.sync: error})
                result = self.server.run_cli("manager-update", "--rollback", backup.name)
                self.assertEqual(result.exit_code, 1)
                self.assertEqual(self.restarted_versions, ["old"])
                self.assertIn("ERROR:", result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_full_sync_has_no_outer_deadline_that_can_kill_unit_file_rollback(self):
        with redirect_stdout(io.StringIO()):
            manager_update.sync_raw_log_units()
        request = next(kwargs for command, kwargs in self.server.processes.requests if command == self.sync)
        self.assertIsNone(request["timeout"])

    def test_legacy_rollback_sync_process_errors_also_allow_restart_and_checks(self):
        with redirect_stdout(io.StringIO()):
            backup = manager_update.create_backup("v99.0.0")
        (backup / "package" / "xray_vps_manager" / "system" / "units.py").unlink()
        legacy = (str(self.server.paths.sbin_dir / "xray-activity"), "raw-log-timer-sync")
        self.server.processes.script({legacy: subprocess.TimeoutExpired(legacy, 30)})
        result = self.server.run_cli("manager-update", "--rollback", backup.name)
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(self.restarted_versions, ["old"])
        self.assertIn(self.check, self.server.processes.calls)
        self.assertIn("ERROR: raw-log rotation units", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


WRAPPER_BODY = "import sys\nfrom xray_vps_manager.runner import run_command\n"
ENV_WRAPPER = "#!/usr/bin/env python3\n" + WRAPPER_BODY


def write_fake_python(path: Path, version: str, missing: str = "") -> Path:
    """Исполняемая подмена интерпретатора: на пробу `-c` печатает версию и недостающие модули."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "#!/bin/sh\n"
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "-c" ]; then\n'
        f'    echo "{version} {missing}"\n'
        "    exit 0\n"
        "  fi\n"
        "done\n"
        "exit 0\n",
        encoding="utf-8",
    )
    os.chmod(path, 0o755)
    return path


def env_values(path: Path) -> dict:
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line)


class WrapperInterpreterTests(unittest.TestCase):
    """VIREI-81: обёртки получают абсолютный shebang Python >= 3.12, MANAGER_PYTHON следует за ним.

    Порядок выбора (решение пользователя 2026-10-21): MANAGER_PYTHON → python3.13 → python3.12 → python3 >= 3.12.
    Откат выставляет shebang заново тем же выбором, а не копирует его из бэкапа.
    """

    WRAPPERS = ("xray-menu", "xray-manager-update")

    def setUp(self) -> None:
        self.enterContext(mock.patch.object(manager_update, "check_backup_package"))
        # Набор проверяет shebang на отдельном дереве без установленных Xray и SQLite.
        self.enterContext(mock.patch.object(manager_update, "recover_interrupted_writer",
                                           side_effect=lambda target, restore, **kwargs: restore()))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.sbin = self.root / "sbin"
        self.server_env = self.root / "etc" / "server.env"
        self.server_env.parent.mkdir()
        self.release = self.root / "release"
        for wrapper in self.WRAPPERS:
            make_tree(self.release, {wrapper: ENV_WRAPPER})
        patches = (
            mock.patch.multiple(
                manager_update,
                SOURCE_DIR=self.root / "source",
                SBIN_DIR=self.sbin,
                MANAGER_LIB_DIR=self.root / "lib",
                MANAGER_PACKAGE_DIR=self.root / "lib" / "xray_vps_manager",
                BACKUP_DIR=self.root / "manager-backups",
                MANAGER_WRAPPERS=self.WRAPPERS,
                SOURCE_ITEMS=(*self.WRAPPERS, "xray_vps_manager"),
                REQUIRED_RELEASE_ITEMS=(*self.WRAPPERS, "xray_vps_manager"),
                SERVER_ENV_PATH=self.server_env,
            ),
            mock.patch.dict(os.environ, {"PATH": str(self.bin)}),
            mock.patch.object(core_paths, "MANAGER_LOCK_PATH", self.root / "etc" / "manager.lock"),
        )
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def first_lines(self) -> dict:
        return {wrapper: (self.sbin / wrapper).read_text(encoding="utf-8").splitlines()[0] for wrapper in self.WRAPPERS}

    def assert_wrappers_use(self, shebang: str) -> None:
        self.assertEqual(self.first_lines(), {wrapper: shebang for wrapper in self.WRAPPERS})
        for wrapper in self.WRAPPERS:
            path = self.sbin / wrapper
            self.assertEqual(path.read_text(encoding="utf-8"), shebang + "\n" + WRAPPER_BODY)
            self.assertEqual(path.stat().st_mode & 0o777, 0o755)
        self.assertEqual(sorted(path.name for path in self.sbin.iterdir()), sorted(self.WRAPPERS))

    def install_wrappers(self) -> str:
        output = io.StringIO()
        with redirect_stdout(output):
            manager_update.install_wrappers(self.release)
        return output.getvalue()

    def test_install_wrappers_writes_shebang_from_manager_python(self) -> None:
        configured = write_fake_python(self.root / "opt" / "python3.12", "3.12.7")
        write_fake_python(self.bin / "python3.13", "3.13.1")
        self.server_env.write_text(f"SERVER_NAME=Virei\nMANAGER_PYTHON={configured}\n", encoding="utf-8")
        before = self.server_env.read_text(encoding="utf-8")

        output = self.install_wrappers()

        self.assert_wrappers_use(f"#!{configured}")
        self.assertEqual(self.server_env.read_text(encoding="utf-8"), before)
        self.assertIn(f"OK: Обёртки менеджера используют {configured} (Python 3.12.7)", output)
        self.assertNotIn("WARN", output)

    def test_install_wrappers_prefers_python313_and_records_manager_python(self) -> None:
        write_fake_python(self.bin / "python3.12", "3.12.3")
        write_fake_python(self.bin / "python3.13", "3.13.1")
        self.server_env.write_text("SERVER_ADDR=203.0.113.10\nSERVER_NAME=Virei\nMANAGER_TIMEZONE=Europe/Moscow\n", encoding="utf-8")

        output = self.install_wrappers()

        self.assert_wrappers_use(f"#!{self.bin / 'python3.13'}")
        self.assertEqual(
            env_values(self.server_env),
            {
                "SERVER_ADDR": "203.0.113.10",
                "SERVER_NAME": "Virei",
                "MANAGER_TIMEZONE": "Europe/Moscow",
                "MANAGER_PYTHON": str(self.bin / "python3.13"),
            },
        )
        self.assertIn(f"MANAGER_PYTHON={self.bin / 'python3.13'}", output)

    def test_install_wrappers_uses_python3_real_path_when_it_is_new_enough(self) -> None:
        target = write_fake_python(self.bin / "python3.14", "3.14.0")
        os.symlink(target.name, self.bin / "python3")
        self.server_env.write_text("SERVER_NAME=Virei\n", encoding="utf-8")

        self.install_wrappers()

        self.assert_wrappers_use(f"#!{target}")
        self.assertEqual(env_values(self.server_env)["MANAGER_PYTHON"], str(target))

    def test_install_wrappers_skips_manager_python_longer_than_shebang_limit(self) -> None:
        # 81-R05: иначе обёртки и автооткат получили бы `#!<путь>`, который ядро не запускает.
        long_dir = self.root / ("d" * (130 - len(str(self.root))))
        too_long = write_fake_python(long_dir / "python3.12", "3.12.7")
        python312 = write_fake_python(self.bin / "python3.12", "3.12.3")
        self.server_env.write_text(f"MANAGER_PYTHON={too_long}\n", encoding="utf-8")

        output = self.install_wrappers()

        self.assert_wrappers_use(f"#!{python312}")
        self.assertIn(f"WARN: MANAGER_PYTHON={too_long} пропущен: строка shebang длиннее 127 байт.", output)
        self.assertEqual(env_values(self.server_env)["MANAGER_PYTHON"], str(python312))

    def test_install_wrappers_replaces_stale_manager_python_with_warning(self) -> None:
        write_fake_python(self.bin / "python3.12", "3.12.3")
        stale = self.root / "removed" / "python3.13"
        self.server_env.write_text(f"SERVER_NAME=Virei\nMANAGER_PYTHON={stale}\n", encoding="utf-8")

        output = self.install_wrappers()

        self.assert_wrappers_use(f"#!{self.bin / 'python3.12'}")
        self.assertIn(f"WARN: MANAGER_PYTHON={stale}", output)
        self.assertEqual(env_values(self.server_env)["MANAGER_PYTHON"], str(self.bin / "python3.12"))

    def test_update_without_python312_keeps_env_shebang_and_warns(self) -> None:
        # Существующая установка на старой ОС: обновление не падает, код по-прежнему совместим с 3.9.
        write_fake_python(self.bin / "python3", "3.9.18")
        make_tree(self.release / "xray_vps_manager", {"runner.py": "value = 1\n", "__init__.py": f'__version__ = "{xray_vps_manager.__version__}"\n'})
        self.server_env.write_text("SERVER_NAME=Virei\n", encoding="utf-8")

        output = io.StringIO()
        with redirect_stdout(output):
            manager_update.install_release_source(self.release)

        self.assert_wrappers_use("#!/usr/bin/env python3")
        self.assertIn(f"WARN: {self.bin / 'python3'} пропущен: Python 3.9.18 старше 3.12.", output.getvalue())
        self.assertIn("WARN: Python >= 3.12 с модулями sqlite3, ssl, zlib, lzma, zoneinfo не найден", output.getvalue())
        self.assertEqual(env_values(self.server_env), {"SERVER_NAME": "Virei"})
        self.assertTrue((self.root / "lib" / "xray_vps_manager" / "runner.py").exists())

    def test_unreadable_server_env_does_not_break_restore_of_wrappers(self) -> None:
        # Автооткат неудачного обновления вызывает restore_wrappers: битый server.env не должен его прерывать.
        python312 = write_fake_python(self.bin / "python3.12", "3.12.3")
        broken = b"SERVER_NAME=Virei\nMANAGER_PYTHON=\xff\xfe\n"
        self.server_env.write_bytes(broken)
        backup_sbin = self.root / "backup" / "sbin"
        make_tree(backup_sbin, {wrapper: ENV_WRAPPER for wrapper in self.WRAPPERS})

        output = io.StringIO()
        with redirect_stdout(output):
            manager_update.restore_wrappers(backup_sbin)

        self.assert_wrappers_use(f"#!{python312}")
        self.assertIn(f"WARN: {self.server_env} не прочитан", output.getvalue())
        self.assertEqual(self.server_env.read_bytes(), broken)

    def test_busy_manager_lock_skips_manager_python_with_warning(self) -> None:
        # 81-R02: MANAGER_PYTHON пишется под manager_lock; занятая другим процессом блокировка
        # не прерывает обновление — обёртки записаны, ключ допишет следующее обновление.
        python312 = write_fake_python(self.bin / "python3.12", "3.12.3")
        self.server_env.write_text("SERVER_NAME=Virei\n", encoding="utf-8")
        lock_path = self.root / "etc" / "manager.lock"
        release = self.root / "release-lock"
        holder = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import fcntl, os, sys, time\n"
                "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
                "fcntl.flock(fd, fcntl.LOCK_EX)\n"
                "open(sys.argv[2] + '.held', 'w').close()\n"
                "deadline = time.monotonic() + 30\n"
                "while time.monotonic() < deadline and not os.path.exists(sys.argv[2]):\n"
                "    time.sleep(0.02)\n",
                str(lock_path),
                str(release),
            ]
        )
        self.addCleanup(holder.wait, 30)
        self.addCleanup(release.touch)
        deadline = time.monotonic() + 30
        while not Path(str(release) + ".held").exists():
            self.assertIsNone(holder.poll(), "lock holder exited early")
            self.assertLess(time.monotonic(), deadline, "lock holder did not take manager.lock")
            time.sleep(0.02)

        output = io.StringIO()
        with mock.patch.object(manager_update, "MANAGER_PYTHON_LOCK_TIMEOUT", 0.2), redirect_stdout(output):
            manager_update.install_wrappers(self.release)

        self.assert_wrappers_use(f"#!{python312}")
        self.assertIn(f"WARN: MANAGER_PYTHON не записан в {self.server_env}: ", output.getvalue())
        self.assertEqual(env_values(self.server_env), {"SERVER_NAME": "Virei"})

    def test_install_wrappers_does_not_create_missing_server_env(self) -> None:
        write_fake_python(self.bin / "python3.12", "3.12.3")

        self.install_wrappers()

        self.assert_wrappers_use(f"#!{self.bin / 'python3.12'}")
        self.assertFalse(self.server_env.exists())

    def test_restore_wrappers_reapplies_selected_interpreter_to_backup_wrappers(self) -> None:
        configured = write_fake_python(self.root / "opt" / "python3.12", "3.12.7")
        self.server_env.write_text(f"MANAGER_PYTHON={configured}\n", encoding="utf-8")
        backup_sbin = self.root / "backup" / "sbin"
        make_tree(
            backup_sbin,
            {
                # бэкап до переключения (первое обновление выполнял старый код) и бэкап с удалённым интерпретатором
                "xray-menu": ENV_WRAPPER,
                "xray-manager-update": "#!/removed/python3.13\n" + WRAPPER_BODY,
            },
        )

        with redirect_stdout(io.StringIO()):
            manager_update.restore_wrappers(backup_sbin)

        self.assert_wrappers_use(f"#!{configured}")

    def test_update_and_rollback_skip_interpreter_without_required_modules(self) -> None:
        # 81-R01: Python 3.13 без _sqlite3 не попадает ни в обёртки, ни в MANAGER_PYTHON, поэтому
        # автооткат неудачного обновления не закрепляет интерпретатор, на котором менеджер не запускается.
        write_fake_python(self.bin / "python3.13", "3.13.1", "sqlite3")
        python312 = write_fake_python(self.bin / "python3.12", "3.12.3")
        self.server_env.write_text("SERVER_NAME=Virei\n", encoding="utf-8")
        make_tree(self.sbin, {wrapper: ENV_WRAPPER for wrapper in self.WRAPPERS})
        make_tree(self.root / "lib" / "xray_vps_manager", {"runner.py": "value = 1\n", "__init__.py": f'__version__ = "{xray_vps_manager.__version__}"\n'})
        make_tree(self.release / "xray_vps_manager", {"runner.py": "value = 2\n", "__init__.py": f'__version__ = "{xray_vps_manager.__version__}"\n'})

        output = io.StringIO()
        with redirect_stdout(output):
            backup = manager_update.create_backup("v2.2.0")
            manager_update.install_release_source(self.release)
            self.assert_wrappers_use(f"#!{python312}")
            manager_update.restore_backup(backup)

        self.assert_wrappers_use(f"#!{python312}")
        self.assertEqual(env_values(self.server_env)["MANAGER_PYTHON"], str(python312))
        self.assertIn(f"WARN: {self.bin / 'python3.13'} пропущен: у Python 3.13.1 нет модулей sqlite3.", output.getvalue())

    def test_only_interpreters_without_required_modules_keep_env_shebang(self) -> None:
        write_fake_python(self.bin / "python3.12", "3.12.7", "sqlite3 ssl")
        configured = write_fake_python(self.root / "opt" / "python3.13", "3.13.1", "zlib")
        self.server_env.write_text(f"SERVER_NAME=Virei\nMANAGER_PYTHON={configured}\n", encoding="utf-8")
        backup_sbin = self.root / "backup" / "sbin"
        make_tree(backup_sbin, {wrapper: ENV_WRAPPER for wrapper in self.WRAPPERS})

        output = io.StringIO()
        with redirect_stdout(output):
            manager_update.restore_wrappers(backup_sbin)

        self.assert_wrappers_use("#!/usr/bin/env python3")
        self.assertIn(f"WARN: MANAGER_PYTHON={configured} пропущен: у Python 3.13.1 нет модулей zlib.", output.getvalue())
        self.assertIn(f"WARN: {self.bin / 'python3.12'} пропущен: у Python 3.12.7 нет модулей sqlite3, ssl.", output.getvalue())
        self.assertEqual(env_values(self.server_env)["MANAGER_PYTHON"], str(configured))

    def test_rollback_replaces_shebang_of_removed_interpreter_without_python_in_name(self) -> None:
        # 81-R04: MANAGER_PYTHON=/opt/runtime/bin/py попал в обёртки и в бэкап, затем интерпретатор удалён.
        runtime = write_fake_python(self.root / "opt" / "runtime" / "bin" / "py", "3.12.5")
        python312 = write_fake_python(self.bin / "python3.12", "3.12.3")
        self.server_env.write_text(f"MANAGER_PYTHON={runtime}\n", encoding="utf-8")
        make_tree(self.sbin, {wrapper: ENV_WRAPPER for wrapper in self.WRAPPERS})
        make_tree(self.root / "lib" / "xray_vps_manager", {"runner.py": "value = 1\n", "__init__.py": f'__version__ = "{xray_vps_manager.__version__}"\n'})

        with redirect_stdout(io.StringIO()):
            manager_update.install_wrappers(self.release)
            self.assert_wrappers_use(f"#!{runtime}")
            backup = manager_update.create_backup("v2.2.1")
            runtime.unlink()
            manager_update.restore_backup(backup)

        self.assertEqual((backup / "sbin" / "xray-menu").read_text(encoding="utf-8").splitlines()[0], f"#!{runtime}")
        self.assert_wrappers_use(f"#!{python312}")
        self.assertEqual(env_values(self.server_env)["MANAGER_PYTHON"], str(python312))

    def test_update_then_rollback_keep_absolute_shebang(self) -> None:
        python312 = write_fake_python(self.bin / "python3.12", "3.12.3")
        self.server_env.write_text("SERVER_NAME=Virei\n", encoding="utf-8")
        make_tree(self.sbin, {wrapper: ENV_WRAPPER for wrapper in self.WRAPPERS})
        make_tree(self.root / "lib" / "xray_vps_manager", {"runner.py": "value = 1\n", "__init__.py": f'__version__ = "{xray_vps_manager.__version__}"\n'})
        make_tree(self.release / "xray_vps_manager", {"runner.py": "value = 2\n", "__init__.py": f'__version__ = "{xray_vps_manager.__version__}"\n'})

        with redirect_stdout(io.StringIO()):
            before_switch = manager_update.create_backup("v2.2.0")
            manager_update.install_release_source(self.release)
            self.assert_wrappers_use(f"#!{python312}")
            after_switch = manager_update.create_backup("v2.2.1")
            self.assertEqual(
                (after_switch / "sbin" / "xray-menu").read_text(encoding="utf-8").splitlines()[0],
                f"#!{python312}",
            )

            manager_update.restore_backup(after_switch)
            self.assert_wrappers_use(f"#!{python312}")
            manager_update.restore_backup(before_switch)

        self.assert_wrappers_use(f"#!{python312}")
        self.assertEqual((before_switch / "sbin" / "xray-menu").read_text(encoding="utf-8"), ENV_WRAPPER)
        self.assertEqual(env_values(self.server_env)["MANAGER_PYTHON"], str(python312))


def snapshot(root: Path):
    if not root.exists():
        return None
    return {
        str(path.relative_to(root)): path.read_text(encoding="utf-8")
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def make_tree(root: Path, files: dict) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


OLD_PACKAGE = {"runner.py": "value = 1\n", "cli.py": "cli = 1\n", "legacy.py": "old = 1\n"}
NEW_PACKAGE = {"__init__.py": '__version__ = "3.3.4"\n', "runner.py": "value = 2\n", "cli.py": "cli = 2\n", "core/fs.py": "fs = 2\n"}


class PackageReplacementTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.release = self.root / "release"
        self.lib_dir = self.root / "lib"
        self.package_dir = self.lib_dir / "xray_vps_manager"
        self.new_dir = self.lib_dir / "xray_vps_manager.new"
        self.old_dir = self.lib_dir / "xray_vps_manager.old"
        make_tree(self.release / "xray_vps_manager", NEW_PACKAGE)
        make_tree(self.package_dir, OLD_PACKAGE)
        patcher = mock.patch.multiple(
            manager_update,
            SOURCE_DIR=self.root / "source",
            SBIN_DIR=self.root / "sbin",
            MANAGER_LIB_DIR=self.lib_dir,
            MANAGER_PACKAGE_DIR=self.package_dir,
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    def observe_package_operations(self):
        observed = []
        real_copytree = shutil.copytree
        real_rename = os.rename

        def observe(operation: str, target: str) -> None:
            observed.append((operation, target, snapshot(self.package_dir), snapshot(self.old_dir)))

        def observing_copytree(src, dst, *args, **kwargs):
            if Path(dst).parent == self.lib_dir:  # copytree рекурсивно вызывает себя для подкаталогов
                observe("copytree", Path(dst).name)
            return real_copytree(src, dst, *args, **kwargs)

        def observing_rename(src, dst, *args, **kwargs):
            observe("rename", f"{Path(src).name} -> {Path(dst).name}")
            return real_rename(src, dst, *args, **kwargs)

        copytree_patch = mock.patch.object(shutil, "copytree", observing_copytree)
        rename_patch = mock.patch.object(os, "rename", observing_rename)
        return observed, copytree_patch, rename_patch

    def assert_live_package_always_complete(self, observed) -> None:
        # Решение VIREI-74: замена двумя rename. Единственный момент без живого каталога —
        # между rename(live -> .old) и rename(.new -> live); тогда полный старый пакет лежит в .old.
        self.assertTrue(observed)
        for operation, target, live, old_copy in observed:
            if target == "xray_vps_manager.new -> xray_vps_manager":
                self.assertIsNone(live, f"{operation} {target}: до второго rename живой каталог уже занят: {live}")
                self.assertEqual(old_copy, OLD_PACKAGE, f"{operation} {target}: в .old не полный старый пакет")
                continue
            self.assertIn(
                live,
                (OLD_PACKAGE, NEW_PACKAGE),
                f"{operation} {target}: живой каталог пакета не полный старый и не полный новый: {live}",
            )

    def test_install_python_package_keeps_live_package_complete_at_every_step(self) -> None:
        observed, copytree_patch, rename_patch = self.observe_package_operations()
        with copytree_patch, rename_patch:
            manager_update.install_python_package(self.release)

        self.assert_live_package_always_complete(observed)
        self.assertEqual(
            [(operation, target) for operation, target, _, _ in observed],
            [
                ("copytree", "xray_vps_manager.new"),
                ("rename", "xray_vps_manager -> xray_vps_manager.old"),
                ("rename", "xray_vps_manager.new -> xray_vps_manager"),
            ],
        )
        self.assertEqual(snapshot(self.package_dir), NEW_PACKAGE)

    def test_install_python_package_prepares_new_tree_before_it_goes_live(self) -> None:
        (self.release / "xray_vps_manager" / "._runner.py").write_text("junk", encoding="utf-8")
        os.chmod(self.release / "xray_vps_manager" / "runner.py", 0o600)
        prepare_calls = []

        def recorder(name):
            real = getattr(manager_update, name)

            def wrapper(path: Path) -> None:
                prepare_calls.append((name, Path(path).name, snapshot(self.package_dir)))
                real(path)

            return wrapper

        with mock.patch.object(manager_update, "cleanup_appledouble", recorder("cleanup_appledouble")),             mock.patch.object(manager_update, "set_tree_permissions", recorder("set_tree_permissions")),             mock.patch.object(manager_update, "chown_tree", recorder("chown_tree")):
            manager_update.install_python_package(self.release)

        self.assertEqual(
            prepare_calls,
            [
                ("cleanup_appledouble", "xray_vps_manager.new", OLD_PACKAGE),
                ("set_tree_permissions", "xray_vps_manager.new", OLD_PACKAGE),
                ("chown_tree", "xray_vps_manager.new", OLD_PACKAGE),
            ],
        )
        self.assertEqual(snapshot(self.package_dir), NEW_PACKAGE)
        self.assertFalse((self.package_dir / "._runner.py").exists())
        self.assertEqual((self.package_dir / "runner.py").stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.package_dir / "core").stat().st_mode & 0o777, 0o755)

    def test_install_python_package_removes_new_and_old_after_success(self) -> None:
        manager_update.install_python_package(self.release)

        self.assertEqual(snapshot(self.package_dir), NEW_PACKAGE)
        self.assertEqual(sorted(path.name for path in self.lib_dir.iterdir()), ["xray_vps_manager"])

    def test_install_python_package_copy_failure_leaves_old_package_untouched(self) -> None:
        def failing_copytree(src, dst, *args, **kwargs):
            Path(dst).mkdir(parents=True)
            (Path(dst) / "runner.py").write_text("partial", encoding="utf-8")
            raise OSError("disk full")

        with mock.patch.object(shutil, "copytree", failing_copytree):
            with self.assertRaises(OSError):
                manager_update.install_python_package(self.release)

        self.assertEqual(snapshot(self.package_dir), OLD_PACKAGE)
        self.assertEqual(sorted(path.name for path in self.lib_dir.iterdir()), ["xray_vps_manager"])

    def test_install_python_package_second_rename_failure_restores_old_package(self) -> None:
        renames = []
        real_rename = os.rename

        def flaky_rename(src, dst, *args, **kwargs):
            renames.append((Path(src).name, Path(dst).name))
            if len(renames) == 2:
                raise OSError("rename failed")
            return real_rename(src, dst, *args, **kwargs)

        with mock.patch.object(os, "rename", flaky_rename):
            with self.assertRaises(OSError):
                manager_update.install_python_package(self.release)

        self.assertEqual(renames[1], ("xray_vps_manager.new", "xray_vps_manager"))
        self.assertEqual(snapshot(self.package_dir), OLD_PACKAGE)
        self.assertEqual(sorted(path.name for path in self.lib_dir.iterdir()), ["xray_vps_manager"])

    def test_install_python_package_ignores_stale_new_and_old_directories(self) -> None:
        make_tree(self.new_dir, {"runner.py": "stale new\n"})
        make_tree(self.old_dir, {"runner.py": "stale old\n"})

        manager_update.install_python_package(self.release)

        self.assertEqual(snapshot(self.package_dir), NEW_PACKAGE)
        self.assertEqual(sorted(path.name for path in self.lib_dir.iterdir()), ["xray_vps_manager"])

    def test_install_python_package_recovers_old_package_left_between_renames(self) -> None:
        # 74-R01: прошлый запуск прерван между двумя rename — рабочего каталога нет, старый пакет в .old.
        self.package_dir.rename(self.old_dir)
        make_tree(self.new_dir, NEW_PACKAGE)

        def failing_copytree(src, dst, *args, **kwargs):
            raise OSError("disk full")

        with mock.patch.object(shutil, "copytree", failing_copytree):
            with self.assertRaises(OSError):
                manager_update.install_python_package(self.release)

        self.assertEqual(snapshot(self.package_dir), OLD_PACKAGE)
        self.assertEqual(sorted(path.name for path in self.lib_dir.iterdir()), ["xray_vps_manager"])

        manager_update.install_python_package(self.release)

        self.assertEqual(snapshot(self.package_dir), NEW_PACKAGE)
        self.assertEqual(sorted(path.name for path in self.lib_dir.iterdir()), ["xray_vps_manager"])

    def test_restore_backup_keeps_live_package_complete_at_every_step(self) -> None:
        backup = self.root / "backup"
        make_tree(backup / "package" / "xray_vps_manager", NEW_PACKAGE)
        observed, copytree_patch, rename_patch = self.observe_package_operations()

        with copytree_patch, rename_patch, mock.patch.object(manager_update, "check_backup_package"), \
             mock.patch.object(manager_update, "compatible_rollback"):
            manager_update.restore_backup(backup)

        self.assert_live_package_always_complete(observed)
        self.assertEqual(
            [(operation, target) for operation, target, _, _ in observed],
            [
                ("copytree", "xray_vps_manager.new"),
                ("rename", "xray_vps_manager -> xray_vps_manager.old"),
                ("rename", "xray_vps_manager.new -> xray_vps_manager"),
            ],
        )
        self.assertEqual(snapshot(self.package_dir), NEW_PACKAGE)
        self.assertEqual(sorted(path.name for path in self.lib_dir.iterdir()), ["xray_vps_manager"])


class ManagerUpdateLockingTests(unittest.TestCase):
    """74-R03: два одновременных --update/--rollback не должны заменять пакет параллельно."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        patches = (
            mock.patch.object(core_paths, "MANAGER_UPDATE_LOCK_PATH", self.root / "manager-update.lock"),
            mock.patch.object(manager_update, "require_root", lambda: None),
            mock.patch.object(manager_update, "current_manager_version", lambda: "2.1.0"),
        )
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_update_fails_without_changes_when_another_update_holds_lock(self) -> None:
        download = mock.Mock()
        with mock.patch.object(manager_update, "download_release_archive", download):
            with core_locks.manager_update_lock(purpose="--rollback"):
                with self.assertRaises(manager_update.ManagerUpdateError) as ctx:
                    manager_update.update_to_tag("v2.1.1", force=True, run_xray_test=False)

        download.assert_not_called()
        self.assertIn(core_locks.MANAGER_UPDATE_LOCK_MESSAGE, str(ctx.exception))

    def test_rollback_fails_without_changes_when_another_update_holds_lock(self) -> None:
        restore = mock.Mock()
        with mock.patch.object(manager_update, "choose_backup", lambda name: self.root / "backup"), \
            mock.patch.object(manager_update, "restore_backup", restore):
            with core_locks.manager_update_lock(purpose="--update"):
                with self.assertRaises(manager_update.ManagerUpdateError):
                    manager_update.rollback(None, run_xray_test=False)

        restore.assert_not_called()

    def test_update_and_auto_rollback_run_under_lock(self) -> None:
        held = []

        def lock_is_held(*args, **kwargs):
            try:
                with core_locks.manager_update_lock():
                    held.append(False)
            except core_errors.LockTimeout:
                held.append(True)
            return self.root

        def failing_install(source):
            lock_is_held()
            raise OSError("disk full")

        with mock.patch.multiple(
            manager_update,
            download_release_archive=mock.Mock(return_value=self.root / "a.tar.gz"),
            safe_extract_archive=mock.Mock(return_value=self.root),
            validate_release_source=mock.Mock(),
            package_version=mock.Mock(return_value="2.1.1"),
            create_backup=mock.Mock(return_value=self.root / "backup"),
            install_release_source=failing_install,
            restore_backup=lock_is_held,
            sync_raw_log_units=mock.Mock(),
            restart_manager_services=mock.Mock(),
        ), redirect_stdout(io.StringIO()):
            with self.assertRaises(OSError):
                manager_update.update_to_tag("v2.1.1", force=True, run_xray_test=False)

        self.assertEqual(held, [True, True])
        with core_locks.manager_update_lock():
            pass

class ManagerUpdateCheckTests(unittest.TestCase):
    """VIREI-84 (T1): `xray-manager-update --check` с фейковым GitHub до шага 1 (`core/http.py`); сеть не используется."""

    CURRENT = f"v{xray_vps_manager.__version__}"
    RELEASE_PAGE = "https://github.com/ZyFun/Xray-VPS-Manager/releases/tag/"

    def run_check(self, response, *, error=False) -> tuple:
        from tests.support.sandbox import Sandbox
        with Sandbox() as box:
            box.http.script({manager_update.GITHUB_API_LATEST:
                             response if isinstance(response, Exception) else box.http.json(response)})
            with mock.patch("os.geteuid", return_value=1000):
                result = box.run_cli('manager-update', '--check')
            self.assertEqual(box.http.calls, [(manager_update.GITHUB_API_LATEST,
                                               {'User-agent': 'xray-manager-update'}, 20)])
        self.assertEqual(result.stdout if error else result.stderr, "")
        return result.exit_code, result.stderr if error else result.stdout

    def release(self, tag: str) -> dict:
        return {"tag_name": tag, "html_url": self.RELEASE_PAGE + tag}

    def header(self, tag: str, page: bool = True) -> str:
        lines = f"Current manager version: {self.CURRENT}\nLatest GitHub release: {tag}\n"
        if page:
            lines += f"Release page: {self.RELEASE_PAGE}{tag}\n"
        return lines

    def test_check_asks_latest_release_of_manager_repository(self) -> None:
        self.assertEqual(
            manager_update.GITHUB_API_LATEST,
            "https://api.github.com/repos/ZyFun/Xray-VPS-Manager/releases/latest",
        )
        self.assertEqual(manager_update.current_manager_version(), self.CURRENT)

    def test_check_reports_newer_equal_and_older_release_with_exit_0_without_root(self) -> None:
        cases = {
            "v99.0.0": f"\033[32mOK: Доступно обновление менеджера: {self.CURRENT} -> v99.0.0\033[0m\n",
            self.CURRENT: "\033[32mOK: Установлена версия latest release.\033[0m\n",
            "v0.0.1": f"\033[33mWARN: Локальная версия новее latest release: {self.CURRENT} > v0.0.1\033[0m\n",
        }

        for tag, verdict in cases.items():
            with self.subTest(tag=tag):
                self.assertEqual(self.run_check(self.release(tag)), (0, self.header(tag) + verdict))

    def test_check_with_non_semver_tag_and_without_release_page_warns_and_exits_0(self) -> None:
        self.assertEqual(
            self.run_check({"tag_name": "nightly"}),
            (
                0,
                self.header("nightly", page=False)
                + "\033[33mWARN: Не удалось сравнить версии как semver; сравни теги вручную.\033[0m\n",
            ),
        )

    def test_check_errors_print_error_to_stderr_and_exit_1(self) -> None:
        url = manager_update.GITHUB_API_LATEST
        cases = {
            "404": (
                urllib.error.HTTPError(url, 404, "Not Found", {}, None),
                "В репозитории ZyFun/Xray-VPS-Manager пока нет опубликованных релизов.",
            ),
            "500": (
                urllib.error.HTTPError(url, 500, "Server Error", {}, None),
                "Не удалось получить latest release: HTTP 500",
            ),
            "network": (urllib.error.URLError("timed out"), "Не удалось подключиться к GitHub: timed out"),
            "no tag": ({"html_url": self.RELEASE_PAGE}, "GitHub latest release не содержит tag_name."),
        }

        for name, (response, message) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.run_check(response, error=True), (1, f"ERROR: {message}\n"))


if __name__ == "__main__":
    unittest.main()
