"""VIREI-155 / XR-REV-009: самостоятельное предупреждение переживает изменения bypass."""

import copy
from contextlib import redirect_stdout
from io import StringIO
import json
import sqlite3
from types import SimpleNamespace
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_default_outbound import VLESS_LINK, vless_outbound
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
        {"tag": "warp-out", "protocol": "wireguard",
         "settings": {"secretKey": "fixture", "peers": [{"publicKey": "test-peer"}]}},
    ])
    if source != "direct":
        cascade.append_catchall_route(config, source)
    geoip_warning.configure_warning(config, "RU", values)
    bypass.upsert_bypass_outbound(config, vless_outbound("bypass-edge"))
    bypass.apply_bypass_route(config, "bypass-edge", "RU")
    return config, values


class BypassGeoipWarningTests(TestCase):
    def assert_warning(self, config, source):
        warning = bypass.outbound_by_tag(config, "geoip-warning-RU")
        if source == "warp-out":
            self.assertEqual(warning, {
                "tag": "geoip-warning-RU", "protocol": "freedom", "proxySettings": {"tag": "warp-out"},
            })
        else:
            self.assertTrue(bypass.outbounds_equivalent(warning, bypass.outbound_by_tag(config, source)))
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

    def test_decommissioning_replaced_bypass_preserves_new_region_owner(self):
        for operation in ("disable", "remove"):
            for standalone in (False, True):
                with self.subTest(operation=operation, standalone=standalone), Sandbox() as box, runtime(box):
                    self.prepare(box)
                    if not standalone:
                        values = box.env()
                        values.pop(WARNING_CODE, None)
                        settings.write_env(values)
                    result = box.run_cli(
                        "bypass", "add", "replacement", "--region", "RU", "--replace", stdin=VLESS_LINK,
                    )
                    self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
                    self.assert_warning(box.config(), "bypass-replacement")
                    config = box.config()
                    config["routing"]["rules"].append({
                        "type": "field", "ip": ["geoip:ru"], "outboundTag": "bypass-edge",
                    })
                    box.paths.config.write_text(json.dumps(config))
                    with database.session() as connection:
                        owner = bypass_db.get_route(connection, "bypass-replacement")
                    original_env = box.env()

                    result = box.run_cli("bypass", operation, "edge")

                    self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
                    config = box.config()
                    self.assert_warning(config, "bypass-replacement")
                    self.assertFalse(any(rule.get("outboundTag") == "bypass-edge" for rule in config["routing"]["rules"]))
                    self.assertEqual(box.env(), original_env)
                    with database.session() as connection:
                        self.assertTrue(owner["enabled"])
                        self.assertEqual(bypass_db.get_route(connection, "bypass-replacement"), owner)
                        old = bypass_db.get_route(connection, "bypass-edge")
                    self.assertEqual(old is None, operation == "remove")
                    self.assertEqual(bypass.bypass_outbound(config, "bypass-edge") is None, operation == "remove")

    def test_fixed_balancer_warning_follows_concrete_send_through(self):
        with Sandbox() as box:
            config = box.config()
            source = bypass.outbound_by_tag(config, "direct")
            source["sendThrough"] = "192.0.2.10"
            config["routing"]["balancers"] = [{"tag": "office", "selector": ["direct"]}]
            config["routing"]["rules"].append({"network": "tcp,udp", "balancerTag": "office"})
            bypass.ensure_geoip_warning_outbound(config, "RU", {**source, "sendThrough": "192.0.2.11"})
            bypass.ensure_geoip_warning_rule(config, "RU")
            previous = bypass.effective_balancer_sources(config)

            self.assertTrue(bypass.sync_geoip_warning_outbounds(
                config, enabled_routes={}, previous_balancer=previous, check_wireguard_source=True,
            ))

            self.assertEqual(bypass.outbound_by_tag(config, "geoip-warning-RU")["sendThrough"], "192.0.2.10")

    def test_repeated_disable_ignores_unselected_untagged_outbound(self):
        with Sandbox() as box, runtime(box):
            config, _ = self.prepare(box)
            source = bypass.bypass_outbound(config, "bypass-edge")
            config["outbounds"].append(bypass.clone_outbound_with_tag(source, "cascade-office"))
            config["routing"]["balancers"] = [{"tag": "office", "selector": ["cascade-office"]}]
            config["routing"]["rules"].append({"network": "tcp,udp", "balancerTag": "office"})
            box.paths.config.write_text(json.dumps(config))
            first = box.run_cli("bypass", "disable", "edge")
            self.assertEqual(first.exit_code, 0, first.stdout + first.stderr)
            self.assert_warning(box.config(), "cascade-office")

            config = box.config()
            config["outbounds"].insert(-1, {"tag": "", "protocol": "blackhole"})
            box.paths.config.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n")
            original = box.paths.config.read_bytes()
            routes = box.db_rows("bypass_routes")
            diag = SimpleNamespace(context={"config": config, "server_env": box.env()})
            self.assertIn("config present but disabled", diagnostics.check_bypass_config(diag))

            repeated = box.run_cli("bypass", "disable", "edge")

            self.assertEqual(repeated.exit_code, 0, repeated.stdout + repeated.stderr)
            self.assertEqual(box.paths.config.read_bytes(), original)
            self.assertEqual(box.db_rows("bypass_routes"), routes)
            self.assert_warning(box.config(), "cascade-office")

    def test_decommissioning_bypass_rejects_ambiguous_balancer_before_persisting(self):
        for operation in OPERATIONS:
            with self.subTest(operation=operation), Sandbox() as box, runtime(box):
                config, _ = self.prepare(box)
                source = bypass.bypass_outbound(config, "bypass-edge")
                config["outbounds"].append(bypass.clone_outbound_with_tag(source, "cascade-office"))
                balancer = {"tag": "office", "selector": ["cascade-office"], "strategy": {"type": "leastPing"}}
                config["routing"]["balancers"] = [balancer]
                config["routing"]["rules"].append({"network": "tcp,udp", "balancerTag": "office"})
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes()
                original_env = box.paths.server_env.read_bytes()
                rows = box.db_rows("bypass_routes")

                result = box.run_cli("bypass", operation[0], "edge", *operation[1:])

                self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                self.assertIn("Cannot choose a fixed outbound for geoip-warning-RU from balancer office", result.stderr)
                self.assertEqual(box.paths.config.read_bytes(), original)
                self.assertEqual(box.paths.server_env.read_bytes(), original_env)
                self.assertEqual(box.db_rows("bypass_routes"), rows)
                self.assertEqual(box.processes.calls, [])

                if operation[0] == "disable":
                    balancer["strategy"]["type"] = "random"
                else:
                    balancer["fallbackTag"] = "cascade-office"
                box.paths.config.write_text(json.dumps(config))
                result = box.run_cli("bypass", operation[0], "edge", *operation[1:])

                self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
                self.assert_warning(box.config(), "cascade-office")
                diag = SimpleNamespace(context={"config": box.config(), "server_env": box.env()})
                expected = {
                    "disable": "GeoIP bypass config present but disabled: outbounds=1, routes=1",
                    "remove": "GeoIP bypass is not configured",
                    "region": "GeoIP bypass config OK: active regions=DE",
                }
                self.assertEqual(diagnostics.check_bypass_config(diag), expected[operation[0]])

    def test_disable_preserves_effective_imported_balancer_route(self):
        for selectors, expected_tag in (
            ({"Selector": ["cascade-office"]}, "cascade-office"),
            ({"selector": ["cascade-office"], "Selector": ["direct"]}, "direct"),
        ):
            with self.subTest(selectors=selectors), Sandbox() as box, runtime(box):
                config, _ = self.prepare(box)
                source = bypass.bypass_outbound(config, "bypass-edge")
                imported_outbound = {**source, "tag": "ignored-cascade", "Tag": "cascade-office"}
                config["outbounds"].append(imported_outbound)
                balancer = {"tag": "ignored-office", "Tag": "office", **selectors, "Strategy": {"Type": "random"}}
                config["routing"]["balancers"] = [balancer]
                catchall = {"Type": "field", "Network": "tcp,udp", "BalancerTag": "office"}
                config["routing"]["rules"].append(catchall)
                box.paths.config.write_text(json.dumps(config))

                result = box.run_cli("bypass", "disable", "edge")

                self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
                saved = box.config()
                marker = bypass.diagnostic_outbound_by_tag(saved, "geoip-warning-RU")
                expected = bypass.diagnostic_outbound_by_tag(saved, expected_tag)
                self.assertTrue(bypass.diagnostic_outbounds_equivalent(marker, expected))
                self.assertEqual([key for key in marker if key.casefold() == "tag"], ["tag"])
                self.assertEqual(bypass.diagnostic_outbound_by_tag(saved, "cascade-office"), imported_outbound)
                self.assertEqual(saved["routing"]["balancers"], [balancer])
                self.assertIn(catchall, saved["routing"]["rules"])
                with database.session() as connection:
                    self.assertFalse(bypass_db.get_route(connection, "bypass-edge")["enabled"])
                diag = SimpleNamespace(context={"config": saved, "server_env": box.env()})
                self.assertEqual(
                    diagnostics.check_bypass_config(diag),
                    "GeoIP bypass config present but disabled: outbounds=1, routes=1",
                )

    def test_warp_remove_keeps_effective_imported_warning_source(self):
        marker_tag = "geoip-warning-RU"
        for target in ({"outboundTag": "office"}, {"balancerTag": "ordinary"}):
            with self.subTest(target=target), Sandbox() as box, runtime(box):
                config = box.config()
                values = box.env()
                geoip_warning.configure_warning(config, "RU", values, enabled_routes={})
                marker = bypass.outbound_by_tag(config, marker_tag)
                marker["Tag"] = marker.pop("tag")
                selected = {
                    "tag": "ignored-office", "Tag": "office", "Protocol": "freedom",
                    "StreamSettings": {"Sockopt": {"DialerProxy": "relay"}},
                }
                blocked = {"tag": "office", "Tag": "unrelated", "protocol": "blackhole"}
                relay = {"Tag": "relay", "Protocol": "freedom"}
                config["outbounds"].extend([
                    selected, blocked, relay,
                    {"tag": "warp-out", "protocol": "wireguard", "settings": {"secretKey": "fixture"}},
                ])
                config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", **target})
                if "balancerTag" in target:
                    config["routing"]["balancers"] = [{"tag": "ordinary", "Selector": ["office"]}]
                box.paths.config.write_text(json.dumps(config))
                settings.write_env(values)
                rows = box.db_rows("bypass_routes")

                result = box.run_cli("warp", "remove")

                self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
                saved = box.config()
                expected = {
                    "tag": marker_tag, "Protocol": "freedom", "StreamSettings": selected["StreamSettings"],
                }
                self.assertEqual(saved["outbounds"], [
                    expected if item is marker else item
                    for item in config["outbounds"] if item.get("tag") != "warp-out"
                ])
                # Штатное восстановление клиентских маршрутов материализует пустой список.
                self.assertEqual(saved["routing"], {"balancers": [], **config["routing"]})
                self.assertEqual(box.db_rows("bypass_routes"), rows)

    def test_warp_remove_preserves_imported_bypass_for_its_active_region(self):
        marker_tag = "geoip-warning-RU"
        for active_region in ("RU", "DE", None):
            with self.subTest(active_region=active_region), Sandbox() as box, runtime(box):
                config, _ = self.prepare(box)
                source = bypass.bypass_outbound(config, "bypass-edge")
                marker = bypass.outbound_by_tag(config, marker_tag)
                for outbound in (source, marker):
                    outbound["Tag"] = outbound.pop("tag")
                    outbound["Protocol"] = outbound.pop("protocol")
                rule = next(rule for rule in config["routing"]["rules"] if rule.get("outboundTag") == marker_tag)
                rule["OutboundTag"] = rule.pop("outboundTag")
                box.paths.config.write_text(json.dumps(config))
                with database.write_session() as connection:
                    if active_region is None:
                        bypass_db.delete_route(connection, "bypass-edge")
                    else:
                        route = bypass_db.get_route(connection, "bypass-edge")
                        bypass_db.upsert_route(connection, "bypass-edge", {**route, "regionCode": active_region})
                rows = box.db_rows("bypass_routes")

                result = box.run_cli("warp", "remove")

                self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
                saved = box.config()
                expected_source = source if active_region == "RU" else bypass.outbound_by_tag(config, "direct")
                self.assertEqual(
                    bypass.diagnostic_outbound_by_tag(saved, marker_tag),
                    bypass.clone_outbound_with_tag(expected_source, marker_tag),
                )
                self.assertEqual(bypass.diagnostic_outbound_by_tag(saved, "bypass-edge"), source)
                self.assertIsNone(bypass.outbound_by_tag(saved, "warp-out"))
                self.assertEqual(saved["routing"], {"balancers": [], **config["routing"]})
                self.assertEqual(box.db_rows("bypass_routes"), rows)

    def test_warp_remove_leaves_saved_state_when_active_bypass_cannot_be_resolved(self):
        for failure, message in (
            ("missing", "Cannot find outbound 'bypass-edge' for enabled GeoIP bypass region RU"),
            ("wrong protocol", "must use protocol=vless"),
            ("sqlite", "Cannot read enabled GeoIP bypass routes from SQLite"),
        ):
            with self.subTest(failure=failure), Sandbox() as box, runtime(box):
                config, _ = self.prepare(box)
                source = bypass.bypass_outbound(config, "bypass-edge")
                if failure == "wrong protocol":
                    source["Tag"] = source.pop("tag")
                    source["Protocol"] = "blackhole"
                else:
                    config["outbounds"].remove(source)
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes()
                original_env = box.paths.server_env.read_bytes()
                tables = ("bypass_routes", "manager_metadata", "clients", "cascade_routes")
                rows = box.db_rows(*tables)
                error = sqlite3.OperationalError("failed to read bypass_routes") if failure == "sqlite" else None

                with mock.patch.object(bypass_db, "list_enabled_routes", wraps=bypass_db.list_enabled_routes,
                                       side_effect=error) as read:
                    result = box.run_cli("warp", "remove")

                read.assert_called_once()
                self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
                self.assertEqual(box.paths.config.read_bytes(), original)
                self.assertEqual(box.paths.server_env.read_bytes(), original_env)
                self.assertEqual(box.db_rows(*tables), rows)
                self.assertEqual(box.processes.calls, [])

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
                             str(box.paths.config.with_suffix(".tmp.json"))): box.processes.result(1, stderr="invalid route"),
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
