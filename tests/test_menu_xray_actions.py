import base64
import codecs
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_default_outbound import CASCADE_LINK
from tests.test_routing_apply_characterization import curl
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.commands import menu_xray_actions
from xray_vps_manager.runner import run_command


def run_menu_pipe_fixture(*, restarted=False):
    real_execv = os.execv
    with Sandbox() as box:
        box.processes.script({"/usr/local/bin/xray version": box.processes.ok("Xray 26.1.1\n")})
        if restarted:
            box.processes.script({
                ("xray-manager-update", "--backups"): box.processes.ok("Бэкапы после перезапуска\n"),
            })
            # Имитируем меню версии до появления keep_scripted_input.
            sys.__stdin__ = None
            run_command("menu", argv=[])
            return

        package = box.paths.lib_dir / "xray_vps_manager"
        package.mkdir(parents=True, exist_ok=True)
        wrapper = box.paths.sbin_dir / "xray-menu"
        wrapper.parent.mkdir(parents=True, exist_ok=True)
        repo = str(Path(__file__).resolve().parents[1])
        uses_env_shebang = sys.stdin.encoding in {"utf-8-sig", "utf-7"}
        interpreter = "/usr/bin/env python3" if uses_env_shebang else sys.executable
        wrapper.write_text(
            f"#!{interpreter}\nimport sys\nsys.path.insert(0, {repo!r})\n"
            "from tests.test_menu_xray_actions import run_menu_pipe_fixture\n"
            "run_menu_pipe_fixture(restarted=True)\n"
        )
        wrapper.chmod(0o755)
        bin_dir = box.root / "legacy-bin"
        bin_dir.mkdir()
        python3 = bin_dir / "python3"
        python3.write_text(
            f"#!{sys.executable}\nimport os, sys\n"
            "if '-P' in sys.argv[1:]:\n    raise SystemExit('Unknown option: -P')\n"
            f"os.execv({sys.executable!r}, [{sys.executable!r}, *sys.argv[1:]])\n"
        )
        python3.chmod(0o755)

        def update(_argv, **_kwargs):
            package.rename(package.with_name("previous"))
            package.mkdir()
            return box.processes.ok("Пакет заменён\n")

        def exec_installed(path, argv):
            assert path in (str(wrapper), sys.executable, "/usr/bin/env")
            real_execv(path, argv)

        box.processes.script({("xray-manager-update", "--update"): update})
        path = os.pathsep.join([str(bin_dir), os.environ.get("PATH", os.defpath)])
        with mock.patch("os.execv", side_effect=exec_installed), mock.patch.dict(os.environ, {"PATH": path}):
            run_command("menu", argv=[])


class MenuInputWithOneEof(StringIO):
    def isatty(self):
        return True

    def readline(self, *args):
        line = super().readline(*args)
        return "" if line == "EOF\n" else line


class MenuXrayActionsTests(unittest.TestCase):
    def test_torrent_status_preserves_missing_config_errors(self) -> None:
        with Sandbox() as box:
            config = box.paths.config
            read_text = Path.read_text

            def remove_before_read(path, *args, **kwargs):
                if path == config:
                    config.unlink()
                return read_text(path, *args, **kwargs)

            with mock.patch.object(Path, "read_text", remove_before_read):
                with self.assertRaises(FileNotFoundError) as missing_during_read:
                    menu_xray_actions.print_torrent_status()
            self.assertEqual(missing_during_read.exception.filename, str(config))

            with self.assertRaises(SystemExit) as missing_before_read:
                menu_xray_actions.print_torrent_status()
            self.assertEqual(missing_before_read.exception.code, f"Config not found: {config}")

    def test_sqlite_status_calls_manager_command(self) -> None:
        calls = []

        menu_xray_actions.sqlite_status(calls.append)

        self.assertEqual(calls, [["xray-vps-manager", "sqlite", "status"]])

    def test_manager_update_actions_call_manager_update_command(self) -> None:
        calls = []

        menu_xray_actions.check_manager_update(calls.append)
        menu_xray_actions.update_manager(calls.append)
        menu_xray_actions.show_manager_update_backups(calls.append)
        menu_xray_actions.rollback_manager(calls.append, lambda _message: True)

        self.assertEqual(
            calls,
            [
                ["xray-manager-update", "--check"],
                ["xray-manager-update", "--update"],
                ["xray-manager-update", "--backups"],
                ["xray-manager-update", "--rollback"],
            ],
        )

    def test_manager_menu_reloads_after_package_replacement(self) -> None:
        scenarios = (
            (("2",), ("--update",), True, 0),
            (("3", "v3.3.3"), ("--update", "v3.3.3"), True, 0),
            (("5", "y"), ("--rollback",), True, 0),
            (("2",), ("--update",), False, 0),
            (("5", "y"), ("--rollback",), False, 1),
            (("5", "y"), ("--rollback",), True, 1),
        )
        for answers, arguments, replace_package, status in scenarios:
            with self.subTest(arguments=arguments, replaced=replace_package, status=status), Sandbox() as box:
                package = box.paths.lib_dir / "xray_vps_manager"
                package.mkdir(parents=True, exist_ok=True)
                replacement = box.paths.lib_dir / "replacement"
                replacement.mkdir()

                error = "ERROR: MANAGER CHANGE FAILED\n" if status else ""

                def update(_argv, **_kwargs):
                    if replace_package:
                        package.rename(package.with_name("previous"))
                        replacement.rename(package)
                    return box.processes.result(status, stdout="MANAGER UPDATE\n", stderr=error)

                box.processes.script({
                    "/usr/local/bin/xray version": box.processes.ok("Xray 26.1.1\n"),
                    ("xray-manager-update", *arguments): update,
                    ("xray-manager-update", "--backups"): box.processes.ok("MANAGER BACKUPS\n"),
                })
                with mock.patch("os.execv", side_effect=SystemExit(0)) as exec_menu:
                    result = box.run_menu(("9", "3", *answers, "4", "0", "0", "0"))

                self.assertEqual(result.exit_code, 0)
                self.assertEqual(result.stderr, error)
                self.assertIn("MANAGER UPDATE\n\n======", result.stdout)
                if replace_package:
                    executable = str(box.paths.sbin_dir / "xray-menu")
                    exec_menu.assert_called_once_with(executable, [executable])
                    self.assertNotIn("MANAGER BACKUPS", result.stdout)
                else:
                    exec_menu.assert_not_called()
                    self.assertIn("MANAGER BACKUPS", result.stdout)

    def test_cascade_menu_lists_selects_tests_and_removes_without_child_cli(self) -> None:
        """VIREI-230: main остаётся №1 после выбора backup, видимый номер используется для теста и удаления."""
        with Sandbox() as box, runtime(box):
            for name in ("main", "backup"):
                added = box.run_cli("cascade", "add", name, stdin=CASCADE_LINK)
                self.assertEqual(added.exit_code, 0, added.stderr)

            for url in ("https://ifconfig.me/ip", "https://icanhazip.com", "https://checkip.amazonaws.com"):
                box.processes.script({curl(10808, url): box.processes.ok("192.0.2.10")})
            box.processes.script({"/usr/local/bin/xray version": box.processes.ok("Xray 26.1.1\n")})

            # Маршрутизация → Каскад: список, выбор backup, проба main, удаление main.
            result = box.run_menu(("3", "1", "1", "3", "2", "5", "y", "1", "6", "1", "0", "0", "0"))
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertIn("Current catch-all route: cascade-main", result.stdout)
            self.assertIn("Active cascade: backup (cascade-backup)", result.stdout)
            after_selection = result.stdout.split("Active cascade: backup (cascade-backup)", 1)[1]
            self.assertRegex(after_selection, r"\| 1 \| main\s+\| main\s+\| cascade-main\s+\| -\s+\|")
            self.assertRegex(after_selection, r"\| 2 \| backup\s+\| backup\s+\| cascade-backup\s+\| active \|")
            self.assertIn("Testing outbound through Xray cascade: cascade-main", result.stdout)
            self.assertIn("Cascade removed: main (cascade-main)", result.stdout)
            self.assertFalse(any(argv[0] == "xray-set-cascade" for argv in box.processes.calls))
            box.assert_restarted(4)

    def test_manager_menu_reads_remaining_pipe_commands_after_exec(self) -> None:
        answers = "9\n3\n2\n9\n3\n4\n0\n0\n0\n"
        # Блок содержит несколько строк и заканчивается в середине команды.
        prefix, suffix = answers.split("4", 1)
        utf7_block = base64.b64encode((prefix + "4").encode("utf-16-be")).rstrip(b"=")
        streams = {
            "utf-8": answers.encode("utf-8"),
            "utf-8-sig": answers.encode("utf-8-sig"),
            "utf-16": codecs.BOM_UTF16_BE + answers.encode("utf-16-be"),
            "utf-32": codecs.BOM_UTF32_BE + answers.encode("utf-32-be"),
            "utf-7": b"+" + utf7_block + b"-" + suffix.encode("ascii"),
        }
        for encoding, data in streams.items():
            with self.subTest(encoding=encoding), TemporaryDirectory() as scratch:
                result = subprocess.run(
                    [sys.executable, "-B", "-c", "from tests.test_menu_xray_actions import run_menu_pipe_fixture; "
                     "run_menu_pipe_fixture()"],
                    input=data,
                    cwd=Path(__file__).resolve().parents[1],
                    env={**os.environ, "TMPDIR": scratch, "PYTHONIOENCODING": encoding, "PYTHONDONTWRITEBYTECODE": "1"},
                    capture_output=True,
                    timeout=15,
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr.decode(encoding), "")
                output = result.stdout.decode(encoding)
                self.assertIn("Пакет заменён", output)
                self.assertIn("Бэкапы после перезапуска", output)
                self.assertNotIn("Ввод закрыт", output)

    def test_cascade_menu_continues_after_eof_in_add_prompt(self) -> None:
        with Sandbox() as box, runtime(box):
            box.processes.script({"/usr/local/bin/xray version": box.processes.ok("Xray 26.1.1\n")})
            original = box.paths.config.read_bytes()
            answers = MenuInputWithOneEof("3\n1\n2\nEOF\n1\n0\n0\n0\n")

            result = box.run_cli("menu", stdin=answers)

            self.assertEqual(result.exit_code, 0)
            self.assertIn("EOFError: EOF when reading a line", result.stderr)
            self.assertIn("Cascade outbounds are not configured.", result.stdout)
            self.assertNotIn("Ввод закрыт", result.stdout)
            self.assertEqual(box.paths.config.read_bytes(), original)
            box.assert_restarted(0)


if __name__ == "__main__":
    unittest.main()
