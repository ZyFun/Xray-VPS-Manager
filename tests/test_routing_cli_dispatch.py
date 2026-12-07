"""Регрессии диспетчеров каскада и GeoIP bypass (VIREI-157)."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import sys
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_default_outbound import VLESS_LINK
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.runner import command_main


class UnreadableInput(StringIO):
    def __init__(self, *, interactive):
        super().__init__()
        self.interactive = interactive

    def isatty(self):
        return self.interactive

    def readline(self, *_args, **_kwargs):
        raise AssertionError("Неизвестная подкоманда не должна читать ссылку")


class InteractiveInput(StringIO):
    def isatty(self):
        return True


class RoutingCliDispatchTests(TestCase):
    def test_unknown_subcommand_exits_with_usage_without_side_effects(self):
        """XR-REV-035 исправлен: main с argv=[lst] не вызывает ввод или сценарий add."""
        for family in ("cascade", "bypass"):
            for interactive in (False, True):
                with self.subTest(family=family, interactive=interactive), Sandbox() as box:
                    usage = box.run_cli(family, "--help").stdout
                    original = {p.relative_to(box.root): p.read_bytes()
                                for p in box.root.rglob("*") if p.is_file()}
                    stdout, stderr = StringIO(), StringIO()
                    with (mock.patch.object(sys, "argv", [f"xray-set-{family}", "lst"]),
                          mock.patch.object(sys, "stdin", UnreadableInput(interactive=interactive)),
                          mock.patch("builtins.input", side_effect=AssertionError("Ввод запрещён")) as ask,
                          redirect_stdout(stdout), redirect_stderr(stderr)):
                        with self.assertRaises(SystemExit) as error:
                            command_main(family)()
                    self.assertEqual(error.exception.code, 1)
                    self.assertTrue(usage.startswith("Usage:\n"))
                    self.assertEqual(stdout.getvalue(), usage)
                    self.assertEqual(stderr.getvalue(), "")
                    ask.assert_not_called()
                    self.assertEqual(box.processes.calls, [])
                    self.assertEqual(box.http.calls, [])
                    self.assertEqual({p.relative_to(box.root): p.read_bytes()
                                      for p in box.root.rglob("*") if p.is_file()}, original)

    def test_no_arguments_and_explicit_add_aliases_keep_noninteractive_behavior(self):
        for family in ("cascade", "bypass"):
            for args in ((), ("add",), ("set",), ("replace",)):
                with self.subTest(family=family, args=args), Sandbox() as box:
                    result = box.run_cli(family, *args, stdin="\n")
                    self.assertEqual(result.exit_code, 1)
                    expected = ("ERROR: Empty link.\n" if family == "cascade"
                                else "ERROR: Usage: xray-set-bypass add NAME --region CODE\n")
                    self.assertEqual(result.stderr, expected)
                    self.assertNotIn("Usage:", result.stdout)
                    self.assertEqual(box.processes.calls, [])

    def test_named_add_aliases_still_read_link(self):
        for family in ("cascade", "bypass"):
            for action in ("add", "set", "replace"):
                with self.subTest(family=family, action=action), Sandbox() as box:
                    options = ("--region", "RU") if family == "bypass" else ()
                    result = box.run_cli(family, action, "edge", *options, stdin="\n")
                    self.assertEqual(result.exit_code, 1)
                    self.assertEqual(result.stderr, "ERROR: Empty link.\n")
                    self.assertEqual(box.processes.calls, [])

    def test_status_and_help_aliases_remain_available(self):
        for family in ("cascade", "bypass"):
            with self.subTest(family=family), Sandbox() as box:
                for aliases in (("help", "-h", "--help"), ("list", "status", "--list", "--status")):
                    results = [box.run_cli(family, alias) for alias in aliases]
                    for result in results:
                        self.assertEqual(result.exit_code, 0, result.stderr)
                        self.assertEqual(result.stderr, "")
                        self.assertEqual(result.stdout, results[0].stdout)
                self.assertEqual(box.processes.calls, [])

    def test_leading_add_options_still_create_named_route(self):
        """157-SR-001: известные ведущие опции add сохраняют сокращённую форму."""
        cases = (
            ("cascade", ("--country", "FI", "edge")),
            ("bypass", ("--region", "RU", "edge")),
            ("bypass", ("--test-target", "target.example", "--region", "RU", "edge")),
            ("bypass", ("--target", "target.example", "--region", "RU", "edge")),
            ("bypass", ("--replace", "--region", "RU", "edge")),
        )
        for family, args in cases:
            with self.subTest(family=family, args=args), Sandbox() as box, runtime(box):
                result = box.run_cli(family, *args, stdin=f"{VLESS_LINK}\n")
                self.assertEqual(result.exit_code, 0, result.stderr)
                self.assertIn(f"{family}-edge", {item["tag"] for item in box.config()["outbounds"]})
                box.assert_restarted(1)

    def test_no_arguments_and_leading_options_keep_interactive_add(self):
        cases = (
            ("cascade", ()), ("bypass", ()),
            ("cascade", ("--country", "FI")),
            ("bypass", ("--region", "RU")),
            ("bypass", ("--test-target", "target.example")),
            ("bypass", ("--target", "target.example")),
            ("bypass", ("--replace",)),
        )
        for family, args in cases:
            with self.subTest(family=family, args=args), Sandbox() as box:
                with mock.patch("builtins.input", return_value="edge") as ask:
                    result = box.run_cli(family, *args, stdin=InteractiveInput("\n"))
                self.assertTrue(ask.called)
                self.assertEqual(result.exit_code, 1)
                self.assertEqual(result.stderr, "ERROR: Empty link.\n")
                self.assertIn("VLESS link", result.stdout)
                self.assertNotIn("Usage:", result.stdout)
                self.assertEqual(box.processes.calls, [])
