"""VIREI-156 / XR-REV-027: страна каскада задаётся только администратором."""

from contextlib import contextmanager
from copy import deepcopy
from io import StringIO
import json
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_default_outbound import CASCADE_LINK
from tests.test_routing_apply_compensation import free_lock, runtime
from xray_vps_manager.clients import repository, routes
from xray_vps_manager.routing import cascade
from xray_vps_manager.xray import cascade as cascade_config, outbound_links
from xray_vps_manager.xray.invariants import validate


class InteractiveInput(StringIO):
    def isatty(self):
        return True


@contextmanager
def prepared_cascades():
    with Sandbox() as box:
        config = box.config()
        for name in ("north", "west", "south"):
            outbound, _ = outbound_links.parse_vless_outbound(CASCADE_LINK, f"cascade-{name}")
            cascade.configure_cascade(config, outbound)
        db = repository.load_db_sql()
        routes.ensure_all_client_route_config(config, db)
        routes.upsert_route_country(db, "cascade-west", "Нидерланды")
        repository.save_db(db)
        box.paths.config.write_text(json.dumps(config))
        box.processes.script({"/usr/local/bin/xray version": box.processes.ok("Xray 26.1.1\n")})
        yield box


class CascadeCountryTests(unittest.TestCase):
    def assert_config_unchanged(self, box, before):
        self.assertEqual(box.paths.config.read_bytes(), before)
        validate(box.config())
        box.assert_restarted(0)
        self.assertFalse(any(argv[0] == "xray-set-cascade" for argv in box.processes.calls))

    def test_interactive_add_blank_country_uses_name_in_prompt_and_label(self):
        """VIREI-235: в авто без страны видим имя каскада, как и в VIREI-156."""
        with Sandbox() as box, runtime(box):
            result = box.run_cli("cascade", "add", "north", stdin=InteractiveInput(f"\n{CASCADE_LINK}\n"))

            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertIn("Cascade country [north]: ", result.stdout)
            self.assertIn("Country: not specified", result.stdout)
            db = repository.load_db_sql()
            self.assertEqual(db["cascadeRoutes"]["cascade-north"]["country"], "")
            self.assertEqual(routes.selected_route_label(db, db["clients"]["alice"]), "Авто (north)")
            self.assertEqual(cascade_config.active_cascade_tag(box.config()), "cascade-north")
            validate(box.config())

    def test_menu_changes_and_clears_country_before_lock_without_config_change(self):
        with prepared_cascades() as box:
            original = box.paths.config.read_bytes()
            before = repository.load_db_sql()
            real_input = input

            def checked_input(prompt):
                self.assertTrue(free_lock(box.paths.manager_lock), prompt)
                return real_input(prompt)

            for value in ("Новая страна", ""):
                with self.subTest(value=value), mock.patch("builtins.input", checked_input):
                    result = box.run_menu(("3", "1", "8", "2", value, "1", "0", "0", "0"))

                self.assertEqual(result.exit_code, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                self.assertIn("Изменить страну каскада", result.stdout)
                self.assertIn("Cascade country [west]: ", result.stdout)
                self.assertIn(f"Country: {value or 'not specified'}", result.stdout)
                after = repository.load_db_sql()
                self.assertEqual(after["cascadeRoutes"]["cascade-west"]["country"], value)
                self.assertEqual(after["clients"], before["clients"])
                self.assertEqual(after["cascadeRoutes"]["cascade-north"], before["cascadeRoutes"]["cascade-north"])
                self.assertEqual(after["cascadeRoutes"]["cascade-south"], before["cascadeRoutes"]["cascade-south"])
                options = {item["tag"]: item["display"] for item in routes.route_options(after, box.config())}
                self.assertEqual(options["cascade-west"], value or "west")
                self.assert_config_unchanged(box, original)

    def test_existing_cli_changes_and_clears_country(self):
        with prepared_cascades() as box:
            original = box.paths.config.read_bytes()
            for command, name, words, expected in (
                ("country", "west", ("  Новая", "страна  "), "Новая страна"),
                ("set-country", "cascade-west", ("",), ""),
            ):
                with self.subTest(command=command):
                    result = box.run_cli("cascade", command, name, *words)
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    self.assertEqual(repository.load_db_sql()["cascadeRoutes"]["cascade-west"]["country"], expected)
                    self.assert_config_unchanged(box, original)

    def test_cli_and_menu_invalid_country_leave_state_unchanged(self):
        with prepared_cascades() as box:
            original = box.paths.config.read_bytes()
            before = deepcopy(repository.load_db_sql())
            # Существующий CLI поднимает ValueError; новый интерактив перехватывает
            # его до сценария. Обе ветки обязаны оставить данные неизменными.
            with self.assertRaisesRegex(ValueError, "Cascade country must be 64 characters or shorter."):
                box.run_cli("cascade", "country", "west", "x" * 65)
            menu = box.run_menu(("3", "1", "8", "2", "x" * 65, "0", "0", "0"))

            self.assertEqual(menu.exit_code, 0)
            self.assertIn("Cascade country must be 64 characters or shorter.", menu.stderr)
            self.assertEqual(repository.load_db_sql(), before)
            self.assert_config_unchanged(box, original)

    def test_cli_missing_cascade_or_country_preserves_state(self):
        with prepared_cascades() as box:
            original = box.paths.config.read_bytes()
            before = repository.load_db_sql()
            for args, code in ((("country", "missing", "Finland"), 1), (("country", "west"), 2)):
                with self.subTest(args=args):
                    result = box.run_cli("cascade", *args)
                    self.assertEqual(result.exit_code, code)
                    self.assertEqual(repository.load_db_sql(), before)
                    self.assert_config_unchanged(box, original)

    def test_status_fills_missing_metadata_only_in_memory(self):
        with Sandbox() as box:
            config = box.config()
            for name in ("north", "west", "south"):
                config["outbounds"].append({"tag": f"cascade-{name}", "protocol": "freedom"})
            box.paths.config.write_text(json.dumps(config))
            before = box.paths.manager_db.read_bytes()

            result = box.run_cli("cascade", "status")

            self.assertEqual(result.exit_code, 0, result.stderr)
            for name in ("north", "west", "south"):
                row = next(line for line in result.stdout.splitlines() if f"cascade-{name}" in line)
                self.assertEqual([part.strip() for part in row.split("|")][2:5], [name, name, f"cascade-{name}"])
            self.assertEqual(box.paths.manager_db.read_bytes(), before)
            self.assertEqual(repository.load_db_sql()["cascadeRoutes"], {})
            box.assert_restarted(0)
