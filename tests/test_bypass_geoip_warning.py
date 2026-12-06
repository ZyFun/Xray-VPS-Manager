"""VIREI-155 / XR-REV-009: самостоятельное предупреждение переживает изменения bypass."""

import copy
from contextlib import redirect_stdout
from io import StringIO
import json
from types import SimpleNamespace
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_default_outbound import vless_outbound
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.commands import test as diagnostics
from xray_vps_manager.core import settings
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import bypass as bypass_db
from xray_vps_manager.routing import geoip_warning
from xray_vps_manager.xray import bypass, cascade
from xray_vps_manager.xray.invariants import validate


WARNING_CODE = "ACTIVITY_XRAY_GEOIP_WARNING_CODE"
PREVIOUS_STRATEGY = bypass.GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV
OPERATIONS = (("disable",), ("remove",), ("region", "DE"))


def configured_warning(box, source="direct"):
    config = box.config()
    values = box.env()
    # Неактивный каскад стоит раньше активного: источник определяется правилом.
    inactive = vless_outbound("cascade-unused")
    inactive["settings"]["vnext"][0]["address"] = "inactive.example.com"
    config["outbounds"].extend([
        inactive, vless_outbound("cascade-active"),
        {"tag": "warp-out", "protocol": "wireguard", "settings": {"secretKey": "fixture"}},
    ])
    if source != "direct":
        cascade.append_catchall_route(config, source)
    geoip_warning.configure_warning(config, "RU", values)
    bypass.upsert_bypass_outbound(config, vless_outbound("bypass-edge"))
    bypass.apply_bypass_route(config, "bypass-edge", "RU")
    return config, values


class BypassGeoipWarningTests(TestCase):
    def assert_warning(self, config, source):
        self.assertTrue(bypass.outbounds_equivalent(
            bypass.outbound_by_tag(config, "geoip-warning-RU"),
            bypass.outbound_by_tag(config, source),
        ))
        self.assertEqual(
            [rule for rule in config["routing"]["rules"] if rule.get("outboundTag") == "geoip-warning-RU"],
            [{"type": "field", "ip": ["geoip:ru"], "outboundTag": "geoip-warning-RU"}],
        )
        self.assertEqual(config["routing"]["domainStrategy"], "IPOnDemand")
        self.assertEqual(config["outbounds"][0]["tag"], "direct")
        validate(config)

    def prepare(self, box, source="direct"):
        config, values = configured_warning(box, source)
        box.paths.config.write_text(json.dumps(config))
        settings.write_env(values)
        with database.write_session() as connection:
            bypass_db.upsert_route(connection, "bypass-edge", {
                "tag": "bypass-edge", "name": "edge", "enabled": True,
                "regionCode": "RU", "regionLabel": "Россия",
            })
        return config, values

    def test_disable_and_remove_retarget_warning_to_current_catchall(self):
        for source in ("direct", "cascade-active", "warp-out"):
            for remove in (False, True):
                with self.subTest(source=source, remove=remove), Sandbox() as box:
                    config, values = configured_warning(box, source)
                    self.assertFalse(bypass.outbounds_equivalent(
                        bypass.outbound_by_tag(config, "cascade-unused"),
                        bypass.outbound_by_tag(config, "cascade-active"),
                    ))
                    before_rules = copy.deepcopy(config["routing"]["rules"])
                    before_values = dict(values)
                    bypass.disable_bypass_route(config, "bypass-edge", "RU", remove_outbound=remove, env_values=values)
                    self.assert_warning(config, source)
                    self.assertEqual(config["routing"]["rules"], before_rules)
                    self.assertEqual(values, before_values)
                    self.assertEqual(bypass.bypass_outbound(config, "bypass-edge") is None, remove)

    def test_legacy_outbound_order_does_not_select_bypass_or_inactive_cascade(self):
        with Sandbox() as box:
            config, values = configured_warning(box)
            config["outbounds"].reverse()
            values[WARNING_CODE] = " ru "
            bypass.disable_bypass_route(config, "bypass-edge", "ru", env_values=values)
            self.assert_warning(config, "direct")

    def test_known_bypass_state_overrides_identical_outbound_settings(self):
        states = (
            ({}, False),
            ({"bypass-edge": {"tag": "bypass-edge", "regionCode": "RU", "enabled": False}}, False),
            ({"bypass-edge": {"tag": "bypass-edge", "regionCode": "DE", "enabled": True}}, False),
            ({"bypass-edge": {"tag": "bypass-edge", "regionCode": "RU", "enabled": True}}, True),
        )
        for routes, active in states:
            with self.subTest(routes=routes), Sandbox() as box:
                config, _values = configured_warning(box)
                source = bypass.warning_source_outbound(config, "RU", enabled_routes=routes)
                self.assertEqual(source["tag"], "bypass-edge" if active else "direct")
                self.assertEqual(
                    bypass.configured_bypass_for_warning(config, "RU", enabled_routes=routes),
                    "bypass-edge" if active else "",
                )

    def test_identical_cascade_and_bypass_do_not_pin_old_region_warning(self):
        """155-R01: после disable/region совпадение upstream не означает включённый bypass старого региона."""
        for operation in (("disable",), ("region", "DE")):
            for next_action in ("cascade-off", "warning-off"):
                with self.subTest(operation=operation, next_action=next_action), Sandbox() as box, runtime(box):
                    config, _values = self.prepare(box, "cascade-active")
                    source = bypass.outbound_by_tag(config, "cascade-active")
                    for tag in ("bypass-edge", "geoip-warning-RU"):
                        bypass.remove_tagged_outbounds(config, tag)
                        config["outbounds"].append(bypass.clone_outbound_with_tag(source, tag))
                    box.paths.config.write_text(json.dumps(config))
                    result = box.run_cli("bypass", operation[0], "edge", *operation[1:])
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    self.assert_warning(box.config(), "cascade-active")
                    if next_action == "cascade-off":
                        result = box.run_cli("cascade", "--disable")
                        self.assertEqual(result.exit_code, 0, result.stderr)
                        self.assert_warning(box.config(), "direct")
                    geoip_warning.disable_region()
                    self.assertEqual(box.env()[WARNING_CODE], "")
                    self.assertIsNone(bypass.outbound_by_tag(box.config(), "geoip-warning-RU"))
                    self.assertFalse(any(rule.get("outboundTag") == "geoip-warning-RU"
                                         for rule in box.config()["routing"]["rules"]))
                    if operation[0] == "region":
                        self.assertTrue(bypass.outbounds_equivalent(
                            bypass.outbound_by_tag(box.config(), "geoip-warning-DE"),
                            bypass.bypass_outbound(box.config(), "bypass-edge"),
                        ))
                    validate(box.config())

    def test_other_region_warning_and_unrelated_routes_are_preserved(self):
        for warning_code in ("", "CN"):
            with self.subTest(warning_code=warning_code), Sandbox() as box:
                config, values = configured_warning(box)
                geoip_warning.configure_warning(config, warning_code, values)
                other_warning = copy.deepcopy(bypass.outbound_by_tag(config, "geoip-warning-CN"))
                bypass.disable_bypass_route(config, "bypass-edge", "RU", env_values=values)
                self.assertIsNone(bypass.outbound_by_tag(config, "geoip-warning-RU"))
                self.assertEqual(bypass.outbound_by_tag(config, "geoip-warning-CN"), other_warning)
                self.assertEqual(config["routing"]["domainStrategy"], "IPOnDemand" if warning_code else "AsIs")
                validate(config)

    def test_cli_disable_remove_and_region_preserve_old_warning(self):
        for source in ("direct", "cascade-active", "warp-out"):
            for operation in OPERATIONS:
                with self.subTest(source=source, operation=operation), Sandbox() as box, runtime(box):
                    _config, values = self.prepare(box, source)
                    result = box.run_cli("bypass", operation[0], "edge", *operation[1:])
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    self.assert_warning(box.config(), source)
                    self.assertEqual(box.env(), values)
                    with database.session() as connection:
                        record = bypass_db.get_route(connection, "bypass-edge")
                    if operation[0] == "remove":
                        self.assertIsNone(record)
                        self.assertIsNone(bypass.bypass_outbound(box.config(), "bypass-edge"))
                    else:
                        self.assertEqual(record["enabled"], operation[0] == "region")
                        self.assertEqual(record["regionCode"], "DE" if operation[0] == "region" else "RU")
                    if operation[0] == "region":
                        self.assertTrue(bypass.outbounds_equivalent(
                            bypass.outbound_by_tag(box.config(), "geoip-warning-DE"),
                            bypass.bypass_outbound(box.config(), "bypass-edge"),
                        ))
                    self.assertEqual(diagnostics.check_geoip_warning_routing(SimpleNamespace(context={
                        "config": box.config(), "server_env": box.env(),
                    })), "GeoIP routing warnings enabled for RU")
                    box.assert_restarted(1)

    def test_failed_operations_restore_warning_config_env_and_bypass_record(self):
        for operation in OPERATIONS:
            for failure in ("candidate", "env"):
                with self.subTest(operation=operation, failure=failure), Sandbox() as box, runtime(box):
                    self.prepare(box)
                    original = box.paths.config.read_bytes()
                    original_env = box.paths.server_env.read_bytes()
                    original_rows = box.db_rows("bypass_routes")
                    if failure == "candidate":
                        box.processes.script({
                            (str(box.paths.xray_bin), "run", "-test", "-format", "json", "-config",
                             str(box.paths.config.with_suffix(".json.tmp"))): box.processes.result(1, stderr="invalid route"),
                        })
                        result = box.run_cli("bypass", operation[0], "edge", *operation[1:])
                    else:
                        write = settings.write_env
                        def fail_env(*args, **kwargs):
                            write(*args, **kwargs)
                            raise OSError("env write failed")
                        with mock.patch.object(settings, "write_env", side_effect=fail_env):
                            result = box.run_cli("bypass", operation[0], "edge", *operation[1:])
                    self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                    self.assertEqual(box.paths.config.read_bytes(), original)
                    self.assertEqual(box.paths.server_env.read_bytes(), original_env)
                    self.assertEqual(box.db_rows("bypass_routes"), original_rows)
                    box.assert_restarted(0 if failure == "candidate" else 2)

    def test_missing_warning_warns_about_env_config_mismatch_before_strategy(self):
        for missing in ("outbound", "rule", "both"):
            with self.subTest(missing=missing), Sandbox() as box:
                config, values = configured_warning(box)
                if missing in ("outbound", "both"):
                    bypass.remove_tagged_outbounds(config, "geoip-warning-RU")
                if missing in ("rule", "both"):
                    config["routing"]["rules"] = [rule for rule in config["routing"]["rules"]
                                                    if rule.get("outboundTag") != "geoip-warning-RU"]
                config["routing"]["domainStrategy"] = "AsIs"
                diag = diagnostics.Diagnostics()
                diag.context.update(config=config, server_env=values)
                output = StringIO()
                with redirect_stdout(output):
                    diag.check("GeoIP warning routing", lambda: diagnostics.check_geoip_warning_routing(diag), fatal=False)
                    self.assertEqual(diag.summary(), 0)
                self.assertIn(
                    "WARN: GeoIP warning routing: ACTIVITY_XRAY_GEOIP_WARNING_CODE=RU, но маршрут/outbound отсутствует — включите GeoIP routing заново",
                    output.getvalue(),
                )
                self.assertNotIn("requires routing.domainStrategy", output.getvalue())
