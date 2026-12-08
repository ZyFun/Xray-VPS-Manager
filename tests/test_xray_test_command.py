import inspect
import io
import json
import os
import tempfile
import sqlite3
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from xray_vps_manager.commands import test as test_command
from xray_vps_manager.db import database, schema
from tests.support.sandbox import Sandbox
from tests.test_connection_menu_characterization import script_menu_processes
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.caddy import service as caddy_service, sites
from xray_vps_manager.clients.connections import make_tls_xhttp_inbound
from xray_vps_manager.routing import geoip_warning
from xray_vps_manager.xray import bypass as bypass_config
from xray_vps_manager.xray import outbound_links


VLESS_LINK = "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&security=none&type=tcp#Example"


class XrayTestCommandTests(unittest.TestCase):
    def test_caddy_version_mismatch_is_a_warning(self) -> None:
        with Sandbox() as box:
            unit = "systemctl show --property=LoadState,ExecStart,User caddy.service"
            service_version = "runuser -u caddy -- /usr/bin/caddy version"
            box.processes.executables["caddy"] = "/usr/local/bin/caddy"
            box.processes.script({
                ("bash", caddy_service.PACKAGE_INSTALLER, "package-version"): box.processes.ok("2.11.9\n"),
                unit: box.processes.ok(
                    "LoadState=loaded\n"
                    "ExecStart={ path=/usr/bin/caddy ; argv[]=/usr/bin/caddy run ; ignore_errors=no }\n"
                    "User=caddy\n"
                ),
                service_version: box.processes.ok("v2.11.9 h1:fixture\n"),
                "/usr/local/bin/caddy version": box.processes.ok("2.11.9\n"),
            })
            self.assertEqual(caddy_service.check_installed_version(), "Caddy 2.11.9")

            box.processes.script({service_version: box.processes.ok("2.6.2\n")})
            output = io.StringIO()
            with redirect_stdout(output):
                diag = test_command.Diagnostics()
                diag.check("Caddy version", caddy_service.check_installed_version, fatal=False)
                self.assertEqual(diag.summary(), 0)
            self.assertIn("WARN: Caddy version", output.getvalue())
            self.assertIn("2.6.2, ожидается 2.11.9", output.getvalue())
            self.assertIn("после проверки на стенде", output.getvalue())
            self.assertNotIn(("/usr/local/bin/caddy", "version"), box.processes.calls)

            box.processes.script({unit: box.processes.ok(
                "LoadState=loaded\nExecStart={ path=/bin/sh ; argv[]=/bin/sh /opt/caddy.sh ; ignore_errors=no }\n"
            )})
            with self.assertRaisesRegex(caddy_service.StateError, "ExecStart запускает /bin/sh"):
                caddy_service.check_installed_version()

            box.processes.script({unit: box.processes.ok("LoadState=not-found\n")})
            self.assertEqual(caddy_service.check_installed_version(), "Caddy 2.11.9")
            del box.processes.executables["caddy"]
            self.assertEqual(caddy_service.check_installed_version(), "Caddy не установлен")

    def bypass_config(self) -> dict:
        outbound, _label = outbound_links.parse_vless_outbound(VLESS_LINK, "bypass-ru")
        config = {
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "blocked", "protocol": "blackhole"},
            ],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": []},
        }
        bypass_config.upsert_bypass_outbound(config, outbound)
        bypass_config.apply_bypass_route(config, "bypass-ru", "RU")
        return config

    def test_bypass_diagnostics_accept_flat_vless_peer(self):
        config = self.bypass_config()
        for item in config["outbounds"]:
            if item.get("protocol") == "vless":
                peer, = item["settings"]["vnext"]
                item["settings"] = {"address": peer["address"], "port": peer["port"], **peer["users"][0]}
        result = SimpleNamespace(context={"config": config})
        with mock.patch.object(test_command, "sqlite_connection", return_value=self.bypass_db()):
            self.assertEqual(test_command.check_bypass_config(result), "GeoIP bypass config OK: active regions=RU")

    def bypass_db(self) -> sqlite3.Connection:
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        schema.ensure_schema(connection)
        test_command.sqlite_bypass.upsert_route(
            connection,
            "bypass-ru",
            {
                "tag": "bypass-ru",
                "name": "ru",
                "regionCode": "RU",
                "regionLabel": "Россия",
                "label": "Example",
                "enabled": True,
            },
        )
        return connection

    def valid_cert(self, domain: str = "vpn.example.com") -> dict:
        return {
            "notAfter": "Jun 23 12:00:00 2030 GMT",
            "subjectAltName": (("DNS", domain),),
        }

    def run_geoip_diagnostics(self, box):
        check = test_command.Diagnostics.check

        def check_geoip_sections(diag, label, func, fatal=True):
            if label in {"Config JSON", "server.env", "GeoIP warning routing", "GeoIP bypass config"}:
                check(diag, label, func, fatal=fatal)

        with mock.patch.object(test_command.Diagnostics, "check", check_geoip_sections):
            return box.run_cli("test")

    def test_geoip_warning_routing_accepts_bypass_marker_without_regular_warning_env(self) -> None:
        diag = SimpleNamespace(context={"config": self.bypass_config(), "server_env": {}})

        with mock.patch.object(test_command, "sqlite_connection", return_value=self.bypass_db()):
            result = test_command.check_geoip_warning_routing(diag)

        self.assertIn("bypass marker", result)
        self.assertIn("RU", result)

    def test_bypass_diagnostics_accept_valid_enabled_route(self) -> None:
        diag = SimpleNamespace(context={"config": self.bypass_config()})
        connection = self.bypass_db()

        with mock.patch.object(test_command, "sqlite_connection", return_value=connection):
            result = test_command.check_bypass_config(diag)

        self.assertIn("active regions=RU", result)

    def test_geoip_diagnostics_use_strategy_spelling_preserved_by_bypass_add(self) -> None:
        for section, strategy in (("routing", "domainStrategy"), ("Routing", "DomainStrategy")):
            with self.subTest(section=section, strategy=strategy), Sandbox() as box, runtime(box):
                config = box.config()
                config["routing"].pop("domainStrategy", None)
                config.setdefault(section, {})[strategy] = "IPIfNonMatch"
                config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "outboundTag": "direct"})
                box.paths.config.write_text(json.dumps(config))

                added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

                self.assertEqual(added.exit_code, 0, added.stdout + added.stderr)
                saved = box.config()
                self.assertEqual(saved[section][strategy], "IPOnDemand")
                route_tags = [rule.get("outboundTag") for rule in saved["routing"]["rules"]]
                self.assertLess(route_tags.index("geoip-warning-RU"), route_tags.index("direct"))
                diag = test_command.Diagnostics()
                test_command.check_config_json(diag)
                test_command.check_server_env(diag)
                self.assertEqual(
                    test_command.check_geoip_warning_routing(diag),
                    "GeoIP routing warnings disabled; bypass marker route(s): RU",
                )
                self.assertEqual(test_command.check_bypass_config(diag), "GeoIP bypass config OK: active regions=RU")

                diag.context["config"][section][strategy] = "AsIs"
                for check in (test_command.check_geoip_warning_routing, test_command.check_bypass_config):
                    with self.assertRaisesRegex(RuntimeError, "routing.domainStrategy=IPOnDemand"):
                        check(diag)

    def test_xray_test_agrees_on_active_owner_of_imported_geoip_marker(self) -> None:
        with Sandbox() as box, runtime(box):
            added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)
            self.assertEqual(added.exit_code, 0, added.stdout + added.stderr)
            config = box.config()
            marker_tag = "geoip-warning-RU"
            for tag in ("bypass-edge", marker_tag):
                outbound = bypass_config.outbound_by_tag(config, tag)
                outbound["Tag"] = outbound.pop("tag")
                outbound["Protocol"] = outbound.pop("protocol")
            rule = next(rule for rule in config["routing"]["rules"] if rule.get("outboundTag") == marker_tag)
            rule["OutboundTag"] = rule.pop("outboundTag")
            rule["IP"] = rule.pop("ip")
            marker_peer = bypass_config.diagnostic_outbound_by_tag(config, marker_tag)["settings"]["vnext"][0]
            original_host = marker_peer["address"]
            with database.session() as connection:
                owner = test_command.sqlite_bypass.get_route(connection, "bypass-edge")

            for address, enabled, region, failure in (
                (original_host, True, "RU", ""),
                ("different.example.com", True, "RU", "does not duplicate bypass outbound"),
                (original_host, False, "RU", "no enabled SQLite bypass_routes row"),
                (original_host, True, "DE", "no enabled SQLite bypass_routes row"),
            ):
                with self.subTest(address=address, enabled=enabled, region=region):
                    with database.write_session() as connection:
                        test_command.sqlite_bypass.upsert_route(
                            connection, "bypass-edge", {**owner, "enabled": enabled, "regionCode": region},
                        )
                    marker_peer["address"] = address
                    box.paths.config.write_text(json.dumps(config))
                    before = box.paths.config.read_bytes()
                    rows = box.db_rows("bypass_routes")

                    result = self.run_geoip_diagnostics(box)

                    self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
                    if failure:
                        self.assertIn("WARN: GeoIP warning routing:", result.stdout)
                        self.assertIn("WARN: GeoIP bypass config:", result.stdout)
                        self.assertIn(failure, result.stdout)
                    else:
                        self.assertIn("OK: GeoIP routing warnings disabled; bypass marker route(s): RU", result.stdout)
                        self.assertIn("OK: GeoIP bypass config OK: active regions=RU", result.stdout)
                    self.assertEqual(box.paths.config.read_bytes(), before)
                    self.assertEqual(box.db_rows("bypass_routes"), rows)

    def test_xray_test_resolves_only_balancers_before_reachable_geoip_markers(self) -> None:
        with Sandbox() as box, runtime(box):
            regions = ("DE", "NL", "RU", "US")
            for region in regions:
                name = region.lower()
                link = VLESS_LINK.replace("example.com", f"{name}.example.com")
                added = box.run_cli("bypass", "add", name, "--region", region, stdin=link)
                self.assertEqual(added.exit_code, 0, added.stdout + added.stderr)

            config = box.config()
            cascade, _ = outbound_links.parse_vless_outbound(VLESS_LINK, "cascade-office")
            config["outbounds"].append(cascade)
            routing = config["routing"]
            rules = routing["rules"]
            early_tag = "client-route-early"
            first_marker = next(
                index for index, rule in enumerate(rules) if (rule.get("outboundTag") or "").startswith("geoip-warning-")
            )
            rules.insert(first_marker, {"type": "field", "user": ["early"], "balancerTag": early_tag})
            routing["balancers"] = [{"tag": early_tag, "selector": ["cascade-office"]}]
            for number in range(3200):
                tag = f"client-route-{number}"
                routing["balancers"].append({"tag": tag, "selector": ["cascade-office"]})
                rules.append({"type": "field", "user": [f"client-{number}"], "balancerTag": tag})
            rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "cascade-office"})
            box.paths.config.write_text(json.dumps(config))
            before = box.paths.config.read_bytes()
            rows = box.db_rows("bypass_routes")

            resolve_balancer = bypass_config.RoutingTargetIndex.balancer_sources
            with mock.patch.object(bypass_config.RoutingTargetIndex, "balancer_sources",
                                   autospec=True, side_effect=resolve_balancer) as resolve:
                result = self.run_geoip_diagnostics(box)

            self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
            self.assertIn("OK: GeoIP routing warnings disabled; bypass marker route(s): DE, NL, RU, US", result.stdout)
            self.assertIn("OK: GeoIP bypass config OK: active regions=DE, NL, RU, US", result.stdout)
            self.assertEqual(resolve.call_count, 1)
            self.assertEqual(resolve.call_args.args[1], early_tag)
            self.assertEqual(box.paths.config.read_bytes(), before)
            self.assertEqual(box.db_rows("bypass_routes"), rows)

    def test_bypass_diagnostics_reject_config_route_without_enabled_sqlite_row(self) -> None:
        diag = SimpleNamespace(context={"config": self.bypass_config()})
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        schema.ensure_schema(connection)

        with mock.patch.object(test_command, "sqlite_connection", return_value=connection):
            with self.assertRaisesRegex(RuntimeError, "no enabled SQLite bypass_routes row"):
                test_command.check_bypass_config(diag)

    def test_bypass_diagnostics_accept_independent_warning_equal_to_disabled_bypass(self) -> None:
        config = self.bypass_config()
        ordinary = bypass_config.clone_outbound_with_tag(
            bypass_config.bypass_outbound(config, "bypass-ru"), "cascade-office",
        )
        config["outbounds"].append(ordinary)
        config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "outboundTag": "cascade-office"})
        connection = self.bypass_db()
        test_command.sqlite_bypass.set_enabled(connection, "bypass-ru", False)
        diag = SimpleNamespace(context={
            "config": config, "server_env": {"ACTIVITY_XRAY_GEOIP_WARNING_CODE": "RU"},
        })

        with mock.patch.object(test_command, "sqlite_connection", return_value=connection):
            result = test_command.check_bypass_config(diag)

        self.assertEqual(result, "GeoIP bypass config present but disabled: outbounds=1, routes=1")

    def test_bypass_diagnostics_proves_balancer_warning_only_with_known_ordinary_sources(self) -> None:
        for selector, fallback, ordinary_warning in (
            (["cascade-office"], "", True),
            (["cascade-office"], "cascade-peer", True),
            (["cascade-office"], "direct", False),
            (["cascade-office"], "missing", False),
            (["cascade-office", "direct"], "", False),
        ):
            with self.subTest(selector=selector, fallback=fallback):
                config = self.bypass_config()
                source = bypass_config.bypass_outbound(config, "bypass-ru")
                config["outbounds"].extend(
                    bypass_config.clone_outbound_with_tag(source, tag) for tag in ("cascade-office", "cascade-peer")
                )
                config["routing"]["balancers"] = [{"tag": "office", "selector": selector, "fallbackTag": fallback}]
                config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "balancerTag": "office"})
                connection = self.bypass_db()
                test_command.sqlite_bypass.set_enabled(connection, "bypass-ru", False)
                diag = SimpleNamespace(context={
                    "config": config, "server_env": {"ACTIVITY_XRAY_GEOIP_WARNING_CODE": "RU"},
                })

                with mock.patch.object(test_command, "sqlite_connection", return_value=connection):
                    if ordinary_warning:
                        result = test_command.check_bypass_config(diag)
                        self.assertEqual(result, "GeoIP bypass config present but disabled: outbounds=1, routes=1")
                    else:
                        with self.assertRaisesRegex(RuntimeError, "no enabled SQLite bypass_routes row"):
                            test_command.check_bypass_config(diag)

    def test_bypass_diagnostics_uses_last_imported_balancer_field(self) -> None:
        for selector, fallback, warning_expected in (
            ("cascade-only", "cascade-only", False),
            ("cascade-only", "direct", True),
            ("cascade-only,direct", "cascade-only", True),
        ):
            with self.subTest(selector=selector, fallback=fallback):
                config = self.bypass_config()
                source = bypass_config.bypass_outbound(config, "bypass-ru")
                config["outbounds"].append({**source, "Tag": "cascade-only", "TAG": None})
                config["routing"]["balancers"] = [{
                    "Tag": "office", "TAG": None, "selector": ["unknown"], "Selector": selector,
                    "fallbackTag": "cascade-only", "FallbackTag": fallback,
                }]
                config["routing"]["rules"].append({
                    "type": "field", "network": "tcp,udp", "balancerTag": "other", "BalancerTag": "office",
                    "BALANCERTAG": None,
                })
                connection = self.bypass_db()
                test_command.sqlite_bypass.set_enabled(connection, "bypass-ru", False)
                diag = SimpleNamespace(context={
                    "config": config, "server_env": {"ACTIVITY_XRAY_GEOIP_WARNING_CODE": "RU"},
                })

                with mock.patch.object(test_command, "sqlite_connection", return_value=connection):
                    if warning_expected:
                        with self.assertRaisesRegex(RuntimeError, "no enabled SQLite bypass_routes row"):
                            test_command.check_bypass_config(diag)
                    else:
                        result = test_command.check_bypass_config(diag)
                        self.assertEqual(result, "GeoIP bypass config present but disabled: outbounds=1, routes=1")

    def test_bypass_diagnostics_checks_dynamic_balancer_physical_default(self) -> None:
        for strategy, fallback, default_kind, expected_ordinary in (
            ("random", "", "untagged different", True),
            ("leastPing", "", "direct", False),
            ("leastPing", "", "untagged different", False),
            ("leastPing", "", "untagged identical", True),
            ("leastPing", "cascade-office", "direct", True),
            ("leastPing", "missing", "direct", False),
        ):
            with self.subTest(strategy=strategy, fallback=fallback, default=default_kind):
                config = self.bypass_config()
                source = bypass_config.bypass_outbound(config, "bypass-ru")
                config["outbounds"].append(bypass_config.clone_outbound_with_tag(source, "cascade-office"))
                if default_kind == "untagged identical":
                    config["outbounds"].insert(0, bypass_config.outbound_without_tag(source))
                elif default_kind == "untagged different":
                    config["outbounds"].insert(0, {"tag": "", "protocol": "blackhole"})
                config["routing"]["balancers"] = [{
                    "tag": "office", "selector": ["cascade-office"], "fallbackTag": fallback, "strategy": {"type": strategy},
                }]
                config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "balancerTag": "office"})
                connection = self.bypass_db()
                test_command.sqlite_bypass.set_enabled(connection, "bypass-ru", False)
                routes = test_command.sqlite_bypass.list_routes(connection)
                diag = SimpleNamespace(context={
                    "config": config, "server_env": {"ACTIVITY_XRAY_GEOIP_WARNING_CODE": "RU"},
                })

                verdict = bypass_config.classify_foreign_route(
                    config, routes, "geoip-warning-RU", "geoip-warning-DE", "RU", ("example.com", 443),
                )
                expected = bypass_config.ForeignRoute.ORDINARY if expected_ordinary else bypass_config.ForeignRoute.UNVERIFIED_WARNING
                self.assertIs(verdict, expected)
                with mock.patch.object(test_command, "sqlite_connection", return_value=connection):
                    if expected_ordinary:
                        self.assertIn("config present but disabled", test_command.check_bypass_config(diag))
                    else:
                        with self.assertRaisesRegex(RuntimeError, "no enabled SQLite bypass_routes row"):
                            test_command.check_bypass_config(diag)

    def test_disable_and_diagnostics_recognize_same_least_ping_source_with_repeated_stream(self) -> None:
        for selector in ("direct", "office-other"):
            with self.subTest(selector=selector), Sandbox() as box, runtime(box):
                geoip_warning.enable_region("RU")
                added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)
                self.assertEqual(added.exit_code, 0, added.stderr)
                config = box.config()
                direct = config["outbounds"][0]
                self.assertEqual(direct["tag"], "direct")
                direct.update(streamSettings={"network": "tcp"}, StreamSettings={"network": "tcp"})
                if selector != "direct":
                    direct["StreamSettings"]["network"] = "ws"
                    config["outbounds"].append({
                        "tag": selector, "protocol": "freedom",
                        "StreamSettings": {"network": "ws"}, "streamSettings": {"network": "tcp"},
                    })
                config["routing"]["balancers"] = [{"tag": "office", "selector": [selector], "strategy": {"type": "leastPing"}}]
                config["routing"]["rules"].append({"network": "tcp,udp", "balancerTag": "office"})
                box.paths.config.write_text(json.dumps(config))
                before = box.paths.config.read_bytes()
                rows = box.db_rows("bypass_routes")

                result = box.run_cli("bypass", "disable", "edge")

                if selector != "direct":
                    self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                    self.assertIn("Cannot choose a fixed outbound for geoip-warning-RU", result.stderr)
                    self.assertEqual(box.paths.config.read_bytes(), before)
                    self.assertEqual(box.db_rows("bypass_routes"), rows)
                    continue
                self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
                saved = box.config()
                marker = bypass_config.outbound_by_tag(saved, "geoip-warning-RU")
                self.assertEqual(json.dumps(marker), json.dumps({**direct, "tag": "geoip-warning-RU"}))
                self.assertTrue(bypass_config.warning_matches_active_ordinary_outbound(saved, marker))
                diag = SimpleNamespace(context={"config": saved, "server_env": box.env()})
                self.assertIn("config present but disabled", test_command.check_bypass_config(diag))

    def test_bypass_diagnostics_reject_direct_geoip_to_bypass_rule(self) -> None:
        config = self.bypass_config()
        config["routing"]["rules"].insert(
            0,
            {"type": "field", "ip": ["geoip:ru"], "outboundTag": "bypass-ru"},
        )
        diag = SimpleNamespace(context={"config": config})
        connection = self.bypass_db()

        with mock.patch.object(test_command, "sqlite_connection", return_value=connection):
            with self.assertRaisesRegex(RuntimeError, "direct geoip:ru"):
                test_command.check_bypass_config(diag)

    def test_bypass_diagnostics_detect_shadowing_only_before_full_marker_in_effective_rules(self) -> None:
        with Sandbox() as box, runtime(box):
            added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)
            self.assertEqual(added.exit_code, 0, added.stdout + added.stderr)
            config = box.config()
            office, _ = outbound_links.parse_vless_outbound(
                VLESS_LINK.replace("example.com", "office.example.com"), "bypass-office",
            )
            config["outbounds"].append(office)
            rules = config["routing"]["rules"]
            marker = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-RU")
            imported_marker = {"Type": "field", "IP": ["geoip:ru"], "OutboundTag": "geoip-warning-RU"}
            operator = {"Type": "field", "IP": ["geoip:ru", "geoip:de"], "OutboundTag": "bypass-office"}
            tcp = {**operator, "Network": "tcp"}
            udp = {"Type": "field", "IP": ["geoip:ru"], "Network": "udp", "BalancerTag": "office-udp"}
            blocked_udp = {"Type": "field", "IP": ["geoip:ru"], "Network": "udp", "OutboundTag": "blocked"}
            low_ports = {**operator, "Port": "0-1023"}
            high_ports = {"Type": "field", "IP": ["geoip:ru"], "Port": "1024-65535", "BalancerTag": "office-udp"}
            config["routing"]["balancers"] = [{"tag": "office-udp", "selector": ["direct"]}]
            other_rules = [rule for rule in rules if rule is not marker]
            config["Routing"] = {"Rules": [*other_rules, imported_marker, operator]}
            box.paths.config.write_text(json.dumps(config))

            diag = test_command.Diagnostics()
            test_command.check_config_json(diag)
            diag.context["server_env"] = {"ACTIVITY_XRAY_GEOIP_WARNING_CODE": "RU"}
            self.assertEqual(test_command.check_geoip_warning_routing(diag), "GeoIP routing warnings enabled for RU")
            self.assertEqual(test_command.check_bypass_config(diag), "GeoIP bypass config OK: active regions=RU")

            for effective_rules, issue in (
                ([imported_marker, tcp, udp], ""),
                ([tcp, imported_marker], ""),
                ([operator, imported_marker], "direct geoip:ru -> bypass-office rule shadows geoip-warning-RU"),
                ([tcp, {**operator, "Network": "udp"}, imported_marker],
                 "direct geoip:ru -> bypass-office rule shadows geoip-warning-RU"),
                ([tcp, udp, imported_marker], "geoip:ru rules shadow geoip-warning-RU "
                 "(TCP -> outbound bypass-office, UDP -> balancer office-udp)"),
                ([tcp, blocked_udp, imported_marker], "geoip:ru rules shadow geoip-warning-RU "
                 "(TCP -> outbound bypass-office, UDP -> outbound blocked)"),
                ([low_ports, high_ports, imported_marker], "geoip:ru rules shadow geoip-warning-RU "
                 "(TCP -> outbound bypass-office / balancer office-udp, UDP -> outbound bypass-office / balancer office-udp)"),
                ([low_ports, {**high_ports, "Port": "1025-65535"}, imported_marker], ""),
                ([{**imported_marker, "Port": 443}, low_ports, high_ports, imported_marker], ""),
                ([{**imported_marker, "Network": "tcp"}, operator],
                 "missing routing rule geoip:ru -> geoip-warning-RU"),
            ):
                with self.subTest(rules=effective_rules):
                    config["Routing"]["Rules"] = [*other_rules, *effective_rules]
                    box.paths.config.write_text(json.dumps(config))
                    test_command.check_config_json(diag)
                    if issue:
                        with self.assertRaises(RuntimeError) as error:
                            test_command.check_bypass_config(diag)
                        self.assertEqual(str(error.exception), f"bypass-edge: {issue}")
                    else:
                        self.assertEqual(test_command.check_bypass_config(diag), "GeoIP bypass config OK: active regions=RU")

    def test_bypass_diagnostics_follow_user_rule_precedence(self) -> None:
        with Sandbox() as box, runtime(box):
            added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)
            self.assertEqual(added.exit_code, 0, added.stdout + added.stderr)
            config = box.config()
            inbound = next(item for item in config["inbounds"] if item.get("tag") == "vless-reality")
            clients = inbound["settings"]["clients"]
            clients[0]["email"] = "office"
            clients.append({**clients[0], "id": "00000000-0000-4000-8000-000000000002", "email": "staff"})
            office, _ = outbound_links.parse_vless_outbound(
                VLESS_LINK.replace("example.com", "office.example.com"), "bypass-office",
            )
            config["outbounds"].append(office)
            rules = config["routing"]["rules"]
            marker = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-RU")
            block = {"type": "field", "User": ["office"], "outboundTag": "blocked"}
            operator = {"type": "field", "ip": ["geoip:ru", "geoip:de"], "outboundTag": "bypass-office"}
            office_marker = {**marker, "User": ["office"], "port": 443}
            staff_marker = {**office_marker, "User": ["staff"]}
            allow_office = {**block, "outboundTag": "bypass-office"}
            block_region = {**operator, "outboundTag": "blocked"}
            earlier_rules = rules[:rules.index(marker)]
            rows = box.db_rows("bypass_routes")
            env = box.paths.server_env.read_bytes()

            for case, regional_rules, targets in (
                ("blocked office cannot reach marker", [block, office_marker, operator],
                 "outbound blocked / outbound bypass-office"),
                ("staff can reach marker", [block, staff_marker, operator], ""),
                ("office reaches another outbound before regional block", [allow_office, block_region],
                 "outbound bypass-office / outbound blocked"),
                ("office marker is unreachable before regional block", [allow_office, office_marker, block_region],
                 "outbound bypass-office / outbound blocked"),
                ("entire region is blocked", [block_region], ""),
                ("regional block precedes office's outbound", [block_region, allow_office], ""),
            ):
                with self.subTest(case=case):
                    config["routing"]["rules"] = [*earlier_rules, *regional_rules, marker]
                    box.paths.config.write_text(json.dumps(config))
                    before = box.paths.config.read_bytes()
                    diag = test_command.Diagnostics()
                    test_command.check_config_json(diag)
                    test_command.check_server_env(diag)
                    self.assertEqual(
                        test_command.check_geoip_warning_routing(diag),
                        "GeoIP routing warnings disabled; bypass marker route(s): RU",
                    )
                    if targets:
                        with self.assertRaisesRegex(RuntimeError, "geoip:ru rules shadow geoip-warning-RU") as error:
                            test_command.check_bypass_config(diag)
                        self.assertIn(f"TCP -> {targets}", str(error.exception))
                        self.assertIn(f"UDP -> {targets}", str(error.exception))
                    else:
                        self.assertEqual(test_command.check_bypass_config(diag), "GeoIP bypass config OK: active regions=RU")
                    self.assertEqual(box.paths.config.read_bytes(), before)
                    self.assertEqual(box.paths.server_env.read_bytes(), env)
                    self.assertEqual(box.db_rows("bypass_routes"), rows)

    def test_bypass_diagnostics_use_effective_protocol_for_user_and_region_blocks(self) -> None:
        with Sandbox() as box, runtime(box):
            config = box.config()
            inbound = next(item for item in config["inbounds"] if item.get("tag") == "vless-reality")
            inbound["settings"]["clients"][0]["email"] = "office"
            config["outbounds"].append({"Tag": "office-drop", "protocol": "freedom", "Protocol": "blackhole"})
            user_route = {"type": "field", "User": ["office"], "OutboundTag": "office-drop"}
            region_block = {"type": "field", "ip": ["geoip:ru", "geoip:de"], "outboundTag": "blocked"}
            config["routing"]["rules"].extend([user_route, region_block])
            box.paths.config.write_text(json.dumps(config))

            added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

            self.assertEqual(added.exit_code, 0, added.stdout + added.stderr)
            rules = box.config()["routing"]["rules"]
            marker = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-RU")
            self.assertLess(rules.index(user_route), rules.index(region_block))
            self.assertLess(rules.index(region_block), rules.index(marker))
            accepted = box.paths.config.read_bytes()
            env = box.paths.server_env.read_bytes()
            rows = box.db_rows("bypass_routes")

            singleton = {"Selector": ["office-drop"]}
            blocked_fallback = {"FallbackTag": "blocked"}
            for balancer_fields, freedom, shadows in (
                (None, None, False),
                (None, "office-drop", True),
                (None, "blocked", True),
                (singleton, None, False),
                (singleton, "office-drop", True),
                ({**singleton, "FallbackTag": "direct", "Strategy": {"Type": "leastPing"}}, None, True),
                ({**blocked_fallback, "Selector": ""}, None, True),
                ({**blocked_fallback, "Selector": [""]}, None, True),
                (blocked_fallback, None, False),
                ({**blocked_fallback, "Selector": []}, None, False),
            ):
                with self.subTest(balancer=balancer_fields, freedom=freedom):
                    config = json.loads(accepted)
                    balanced = balancer_fields is not None
                    if balanced:
                        routing = config["routing"]
                        index = routing["rules"].index(user_route)
                        routing["rules"][index] = {"type": "field", "User": ["office"], "BalancerTag": "office-policy"}
                        routing["balancers"] = [{"Tag": "office-policy", "Strategy": {"Type": "random"}, **balancer_fields}]
                    if freedom:
                        outbound = bypass_config.diagnostic_outbound_by_tag(config, freedom)
                        outbound["Protocol"] = "freedom"
                    if balanced or freedom:
                        box.paths.config.write_text(json.dumps(config))
                    before = box.paths.config.read_bytes()
                    diag = test_command.Diagnostics()
                    test_command.check_config_json(diag)
                    test_command.check_server_env(diag)
                    self.assertEqual(
                        test_command.check_geoip_warning_routing(diag),
                        "GeoIP routing warnings disabled; bypass marker route(s): RU",
                    )
                    if shadows:
                        with self.assertRaisesRegex(RuntimeError, "geoip:ru rules shadow geoip-warning-RU") as error:
                            test_command.check_bypass_config(diag)
                        user_target = "balancer office-policy" if balanced else "outbound office-drop"
                        targets = f"{user_target} / outbound blocked"
                        self.assertIn(f"TCP -> {targets}", str(error.exception))
                        self.assertIn(f"UDP -> {targets}", str(error.exception))
                    else:
                        self.assertEqual(test_command.check_bypass_config(diag), "GeoIP bypass config OK: active regions=RU")
                    self.assertEqual(box.paths.config.read_bytes(), before)
                    self.assertEqual(box.paths.server_env.read_bytes(), env)
                    self.assertEqual(box.db_rows("bypass_routes"), rows)

    def test_xray_test_follows_freedom_proxy_chain_before_geoip_marker(self) -> None:
        for user_rule in (False, True):
            with self.subTest(user_rule=user_rule), Sandbox() as box, runtime(box):
                config = box.config()
                config["outbounds"].extend([
                    {"tag": "office-egress", "protocol": "freedom", "ProxySettings": {"Tag": "office-policy"}},
                    {"Tag": "office-policy", "Protocol": "blackhole"},
                ])
                office_rule = {"type": "field", "outboundTag": "office-egress"}
                if user_rule:
                    inbound = next(item for item in config["inbounds"] if item.get("tag") == "vless-reality")
                    inbound["settings"]["clients"][0]["email"] = "office"
                    office_rule["user"] = ["office"]
                else:
                    office_rule["network"] = "tcp,udp"
                region_block = {"type": "field", "ip": ["geoip:ru", "geoip:de"], "outboundTag": "blocked"}
                config["routing"]["rules"].extend([office_rule, region_block])
                box.paths.config.write_text(json.dumps(config))

                added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

                self.assertEqual(added.exit_code, 0, added.stdout + added.stderr)
                saved = box.config()
                rules = saved["routing"]["rules"]
                marker = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-RU")
                self.assertLess(rules.index(office_rule), rules.index(marker))
                self.assertLess(rules.index(region_block), rules.index(marker))
                env = box.paths.server_env.read_bytes()
                rows = box.db_rows("bypass_routes")

                for protocol in ("blackhole", "freedom"):
                    with self.subTest(terminal=protocol):
                        if protocol == "freedom":
                            terminal = bypass_config.diagnostic_outbound_by_tag(saved, "office-policy")
                            terminal["Protocol"] = protocol
                            box.paths.config.write_text(json.dumps(saved))
                        before = box.paths.config.read_bytes()

                        result = self.run_geoip_diagnostics(box)

                        self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
                        self.assertIn("OK: GeoIP routing warnings disabled; bypass marker route(s): RU", result.stdout)
                        if protocol == "blackhole":
                            self.assertIn("OK: GeoIP bypass config OK: active regions=RU", result.stdout)
                        elif user_rule:
                            self.assertIn("TCP -> outbound office-egress / outbound blocked", result.stdout)
                            self.assertIn("UDP -> outbound office-egress / outbound blocked", result.stdout)
                        else:
                            self.assertIn("direct geoip:ru -> office-egress rule shadows geoip-warning-RU", result.stdout)
                        self.assertEqual(box.paths.config.read_bytes(), before)
                        self.assertEqual(box.paths.server_env.read_bytes(), env)
                        self.assertEqual(box.db_rows("bypass_routes"), rows)

    def test_certificate_domain_match_fallback_without_ssl_match_hostname(self) -> None:
        with mock.patch.object(test_command.ssl, "match_hostname", new=None, create=True):
            test_command.certificate_domain_matches(self.valid_cert("*.example.com"), "vpn.example.com")
            with self.assertRaisesRegex(RuntimeError, "certificate does not match"):
                test_command.certificate_domain_matches(self.valid_cert("*.example.com"), "vpn.other.com")

    def test_client_db_alignment_accepts_tls_vless_connections(self) -> None:
        diag = SimpleNamespace(
            context={
                "client_db_source": "SQLite",
                "client_db": {
                    "clients": {
                        "alice": {"connection": "vless-reality", "enabled": True},
                        "bob": {"connection": "vless-tls", "enabled": True},
                    }
                },
                "config": {
                    "inbounds": [
                        {
                            "tag": "vless-reality",
                            "protocol": "vless",
                            "settings": {"clients": [{"email": "alice|created=2026-06-20T00:00:00Z"}]},
                            "streamSettings": {"security": "reality"},
                        },
                        {
                            "tag": "vless-tls",
                            "protocol": "vless",
                            "settings": {"clients": [{"email": "bob|created=2026-06-20T00:00:00Z"}]},
                            "streamSettings": {"security": "tls"},
                        },
                    ]
                },
            }
        )

        self.assertEqual(test_command.check_client_db_alignment(diag), "SQLite matches active managed connections")

    def test_client_db_alignment_accepts_trojan_connections(self) -> None:
        diag = SimpleNamespace(
            context={
                "client_db_source": "SQLite",
                "client_db": {
                    "clients": {
                        "alice": {"connection": "trojan-tls", "enabled": True},
                    }
                },
                "config": {
                    "inbounds": [
                        {
                            "tag": "vless-reality",
                            "protocol": "vless",
                            "settings": {"clients": []},
                            "streamSettings": {"security": "reality"},
                        },
                        {
                            "tag": "trojan-tls",
                            "protocol": "trojan",
                            "settings": {"clients": [{"email": "alice|created=2026-06-20T00:00:00Z"}]},
                            "streamSettings": {"security": "tls"},
                        },
                    ]
                },
            }
        )

        self.assertEqual(test_command.check_client_db_alignment(diag), "SQLite matches active managed connections")

    def test_tls_diagnostics_accepts_direct_tls_cert_key_and_sni(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            cert = root / "fullchain.pem"
            key = root / "privkey.pem"
            cert.write_text("cert", encoding="utf-8")
            key.write_text("key", encoding="utf-8")
            cert.chmod(0o644)
            key.chmod(0o600)
            diag = SimpleNamespace(
                context={
                    "client_db": {
                        "connections": {
                            "trojan-tls": {
                                "sni": "vpn.example.com",
                            }
                        }
                    },
                    "config": {
                        "inbounds": [
                            {
                                "tag": "trojan-tls",
                                "protocol": "trojan",
                                "streamSettings": {
                                    "security": "tls",
                                    "tlsSettings": {
                                        "certificates": [
                                            {
                                                "certificateFile": str(cert),
                                                "keyFile": str(key),
                                            }
                                        ]
                                    },
                                },
                            }
                        ]
                    },
                }
            )

            with Sandbox(), mock.patch.object(test_command, "decode_certificate_file", return_value=self.valid_cert()):
                result = test_command.check_tls_diagnostics(
                    diag,
                    now=datetime(2026, 6, 23, tzinfo=timezone.utc),
                )

        self.assertEqual(result, "TLS certificate diagnostics OK: direct=1, caddy=0")

    def test_tls_diagnostics_rejects_world_readable_private_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            key = Path(tmp_dir) / "privkey.pem"
            key.write_text("key", encoding="utf-8")
            key.chmod(0o604)

            with self.assertRaisesRegex(RuntimeError, "world-readable"):
                test_command.check_tls_file_path(key, "keyFile", private=True)

    def test_tls_diagnostics_accepts_managed_caddy_trojan_site(self) -> None:
        diag = SimpleNamespace(
            context={
                "client_db": {
                    "connections": {
                        "trojan-tls": {
                            "protocol": "trojan",
                            "security": "tls",
                            "transport": "ws",
                            "caddy": True,
                            "publicHost": "vpn.example.com",
                            "localPort": 10100,
                            "wsPath": "/trojan",
                        }
                    }
                },
                "config": {"inbounds": []},
            }
        )
        self.enterContext(Sandbox())
        sites.write_site_config(
            "vpn.example.com", 10100, tls_min_version="tls1.2", tls_max_version="tls1.3",
            upstream_transport="http", route_path="/trojan",
        )

        with mock.patch.object(test_command, "fetch_remote_tls_certificate", return_value=self.valid_cert()):
            result = test_command.check_tls_diagnostics(
                diag,
                now=datetime(2026, 6, 23, tzinfo=timezone.utc),
            )

        self.assertEqual(result, "TLS certificate diagnostics OK: direct=0, caddy=1")

    def test_tls_diagnostics_deep_checks_caddy_endpoint_and_public_port(self) -> None:
        diag = SimpleNamespace(
            context={
                "client_db": {
                    "connections": {
                        "trojan-tls": {
                            "protocol": "trojan",
                            "security": "tls",
                            "transport": "ws",
                            "caddy": True,
                            "publicHost": "vpn.example.com",
                            "publicPort": 8443,
                            "localPort": 10100,
                            "wsPath": "/trojan",
                        }
                    }
                },
                "config": {"inbounds": []},
            }
        )
        self.enterContext(Sandbox())
        sites.write_site_config(
            "vpn.example.com", 10100, tls_min_version="tls1.2", tls_max_version="tls1.3",
            upstream_transport="http", route_path="/trojan",
        )

        with mock.patch.object(
            test_command, "fetch_remote_tls_certificate", return_value=self.valid_cert()
        ) as fetch_cert, mock.patch.object(
            test_command, "probe_caddy_endpoint", return_value="vpn.example.com:8443/trojan WebSocket endpoint responded 101"
        ) as probe_endpoint:
            result = test_command.check_tls_diagnostics(
                diag,
                now=datetime(2026, 6, 23, tzinfo=timezone.utc),
                deep=True,
            )

        self.assertEqual(result, "TLS certificate diagnostics OK: direct=0, caddy=1, endpoint=1")
        fetch_cert.assert_called_once_with("vpn.example.com", port=8443)
        probe_endpoint.assert_called_once()
        self.assertEqual(probe_endpoint.call_args.args[0]["publicPort"], 8443)
        self.assertEqual(probe_endpoint.call_args.args[0]["protocol"], "trojan")

    def test_caddy_endpoint_probe_accepts_empty_xhttp_404_from_xray(self) -> None:
        item = {
            "protocol": "vless",
            "transport": "xhttp",
            "domain": "api.example.com",
            "publicPort": 443,
            "path": "/api/v1/sync",
        }

        result = test_command.describe_caddy_endpoint_response(
            item,
            404,
            "HTTP/1.1 404 Not Found",
            {"server": "Caddy", "content-length": "0"},
            "",
        )

        self.assertIn("route reached Xray", result)

    def test_xhttp_endpoint_probe_encodes_path_and_query_separately(self) -> None:
        cases = (
            ("/путь", b"GET /%D0%BF%D1%83%D1%82%D1%8C/ HTTP/1.1"),
            ("/путь/%2F?next=%2f&tag=имя+foo",
             b"GET /%D0%BF%D1%83%D1%82%D1%8C/%252F/?next=%2f&tag=%D0%B8%D0%BC%D1%8F+foo HTTP/1.1"),
            ("/percent%?q=%25", b"GET /percent%25/?q=%25 HTTP/1.1"),
            ("/a[b]!@,;=?q=a[b]!", b"GET /a%5Bb%5D%21@,;=/?q=a[b]! HTTP/1.1"),
        )
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.recv.return_value = b"HTTP/1.1 400 Bad Request\r\n\r\n"
            for path, request_line in cases:
                with self.subTest(path=path):
                    test_command.probe_caddy_endpoint({
                        "protocol": "vless", "transport": "xhttp", "domain": "api.example.com", "path": path,
                    })
                    request, = tls.sendall.call_args.args
                    self.assertEqual(request.splitlines()[0], request_line)

    def test_caddy_endpoint_probe_rejects_json_or_html_fallback(self) -> None:
        item = {
            "protocol": "vless",
            "transport": "xhttp",
            "domain": "api.example.com",
            "publicPort": 443,
            "path": "/api/v1/sync",
        }

        with self.assertRaisesRegex(RuntimeError, "fallback-looking 404"):
            test_command.describe_caddy_endpoint_response(
                item,
                404,
                "HTTP/1.1 404 Not Found",
                {"content-type": "application/json"},
                '{"error":"not_found"}',
            )

        with self.assertRaisesRegex(RuntimeError, "HTML fallback"):
            test_command.describe_caddy_endpoint_response(
                item,
                200,
                "HTTP/1.1 200 OK",
                {"content-type": "text/html; charset=utf-8"},
                "<!doctype html><html>",
            )

    def test_tls_diagnostics_reports_caddy_route_mismatch(self) -> None:
        diag = SimpleNamespace(
            context={
                "client_db": {
                    "connections": {
                        "trojan-tls": {
                            "protocol": "trojan",
                            "security": "tls",
                            "transport": "ws",
                            "caddy": True,
                            "publicHost": "vpn.example.com",
                            "localPort": 10100,
                            "wsPath": "/trojan",
                        }
                    }
                },
                "config": {"inbounds": []},
            }
        )
        self.enterContext(Sandbox())
        sites.write_site_config(
            "vpn.example.com", 10100, tls_min_version="tls1.2", tls_max_version="tls1.3",
            upstream_transport="http", route_path="/other",
        )

        with mock.patch.object(test_command, "fetch_remote_tls_certificate", return_value=self.valid_cert()):
            with self.assertRaisesRegex(RuntimeError, "route path mismatch"):
                test_command.check_tls_diagnostics(
                    diag,
                    now=datetime(2026, 6, 23, tzinfo=timezone.utc),
                )

    def test_tls_diagnostics_checks_xhttp_proxy_route_and_session_paths(self) -> None:
        domain = "api.example.com"
        local_port = 10100
        inbound = make_tls_xhttp_inbound("vless-tls", local_port, xhttp_path="/secure")
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "localPort": local_port, "xhttpPath": "/secure",
            }}},
            "config": {"inbounds": [inbound]},
        })
        box = self.enterContext(Sandbox())
        script_menu_processes(box)
        site = sites.write_site_config(domain, local_port, route_path="/secure")
        legacy = site.read_text()
        flat = f"{domain} {{\n    reverse_proxy h2c://127.0.0.1:{local_port}\n}}\n"
        with_trojan = legacy.replace(
            "    handle {",
            '    @ws {\n        path /ws\n        header Connection *Upgrade*\n        header Upgrade websocket\n    }\n'
            "    handle @ws {\n        reverse_proxy 127.0.0.1:10101\n    }\n"
            "    handle {",
        )

        cases = (
            ("legacy prefix with fallback", legacy, ()),
            ("session prefix", legacy.replace("/secure*", "/secure/*"), ()),
            ("inline prefix", flat.replace("reverse_proxy ", "reverse_proxy /secure/* "), ()),
            ("separate named reverse proxy", flat.replace(
                "    reverse_proxy ", "    @xhttp path /secure*\n    reverse_proxy @xhttp ",
            ), ()),
            ("disjoint Trojan WebSocket", with_trojan, ()),
            ("Trojan WebSocket under xHTTP prefix", with_trojan.replace("path /ws", "path /secure/ws"), ()),
            ("competing path-only handle", legacy.replace(
                "    @xray_path path", '    handle /secure/* {\n        respond "other" 200\n    }\n    @xray_path path',
            ), ("route path mismatch",)),
            ("streaming proxy option", legacy.replace(
                "h2c://127.0.0.1:10100\n",
                "h2c://127.0.0.1:10100 {\n            flush_interval -1\n        }\n",
            ), ()),
            ("exact path", legacy.replace("/secure*", "/secure"), ("route path mismatch",)),
            ("different prefix", legacy.replace("/secure*", "/other*"), ("route path mismatch",)),
            ("single session", legacy.replace("/secure*", "/secure/session/*"), ("route path mismatch",)),
            ("different upstream", legacy.replace(":10100", ":10101"), ("upstream mismatch",)),
            ("different transport", legacy.replace("h2c://", ""), ("upstream transport mismatch",)),
            ("different matcher", legacy.replace(
                "    handle @xray_path", "    @other path /other*\n    handle @other",
            ), ("route path mismatch",)),
            ("named method restriction", legacy.replace(
                "@xray_path path /secure*", "@xray_path {\n        path /secure*\n        method GET\n    }",
            ), ("route path mismatch",)),
            ("fallback shadows proxy", legacy.replace(
                "    @xray_path path /secure*\n    handle @xray_path {\n"
                "        reverse_proxy h2c://127.0.0.1:10100\n    }",
                "    reverse_proxy h2c://127.0.0.1:10100",
            ), ("route path mismatch",)),
        )
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            for name, content, warnings in cases:
                with self.subTest(name=name):
                    site.write_text(content)
                    if warnings:
                        with self.assertRaises(RuntimeError) as raised:
                            test_command.check_tls_diagnostics(diag, now=now)
                        for warning in warnings:
                            self.assertIn(warning, str(raised.exception))
                    else:
                        result = test_command.check_tls_diagnostics(diag, now=now)
                        self.assertEqual(result, "TLS certificate diagnostics OK: direct=0, caddy=1")

            site.write_text(flat)
            inbound["streamSettings"]["xhttpSettings"]["path"] = "/different"
            with self.assertRaisesRegex(RuntimeError, "Xray xHTTP inbound path mismatch"):
                test_command.check_tls_diagnostics(diag, now=now)
            inbound["streamSettings"]["xhttpSettings"]["path"] = "/secure"
            for listen in ("127.0.0.2", "::1"):
                with self.subTest(listen=listen):
                    inbound["listen"] = listen
                    with self.assertRaisesRegex(RuntimeError, "Xray xHTTP inbound listen mismatch"):
                        test_command.check_tls_diagnostics(diag, now=now)
            inbound["listen"] = "0.0.0.0"
            self.assertEqual(test_command.check_tls_diagnostics(diag, now=now),
                             "TLS certificate diagnostics OK: direct=0, caddy=1")
            del diag.context["client_db"]["connections"]["vless-tls"]["localPort"]
            inbound["port"] = local_port + 1
            with self.assertRaisesRegex(RuntimeError, "Xray xHTTP inbound port mismatch"):
                test_command.check_tls_diagnostics(diag, now=now)

    def test_deep_tls_diagnostics_probes_normalized_xhttp_path_with_query(self) -> None:
        domain = "api.example.com"
        local_port = 10100
        box = self.enterContext(Sandbox())
        script_menu_processes(box)
        site = sites.write_site_config(domain, local_port, route_path="/secure/")
        self.assertIn("/secure/*", site.read_text())
        inbound = make_tls_xhttp_inbound("vless-tls", local_port, xhttp_path="/secure/")
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "localPort": local_port, "xhttpPath": "/secure?probe=1",
            }}},
            "config": {"inbounds": [inbound]},
        })
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            tls.recv.return_value = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
            result = test_command.check_tls_diagnostics(
                diag, now=datetime(2026, 6, 23, tzinfo=timezone.utc), deep=True,
            )

        self.assertEqual(result, "TLS certificate diagnostics OK: direct=0, caddy=1, endpoint=1")
        request, = tls.sendall.call_args.args
        self.assertEqual(request.splitlines()[0], b"GET /secure/?probe=1 HTTP/1.1")

    def test_tls_diagnostics_rejects_unimported_xhttp_site(self) -> None:
        domain = "api.example.com"
        local_port = 10100
        box = self.enterContext(Sandbox())
        sites.write_site_config(domain, local_port)
        box.paths.caddyfile.write_text(f"{domain} {{\n    respond 204\n}}\n")
        adapt = ("caddy", "adapt", "--config", str(box.paths.caddyfile))
        adapted = {"apps": {"http": {"servers": {"srv0": {
            "listen": [":443"],
            "routes": [{
                "match": [{"host": [domain]}],
                "handle": [{"handler": "subroute", "routes": [
                    {"handle": [{"handler": "static_response", "status_code": 204}]},
                ]}],
                "terminal": True,
            }],
        }}}}}
        box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "localPort": local_port, "xhttpPath": "/secure",
            }}},
            "config": {"inbounds": [make_tls_xhttp_inbound("vless-tls", local_port, xhttp_path="/secure")]},
        })
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            tls.recv.return_value = b"HTTP/1.1 204 No Content\r\n\r\n"
            for deep in (False, True):
                with self.subTest(deep=deep), self.assertRaisesRegex(RuntimeError, "upstream.*main Caddyfile"):
                    test_command.check_tls_diagnostics(
                        diag, now=datetime(2026, 6, 23, tzinfo=timezone.utc), deep=deep,
                    )
        self.assertEqual(box.processes.calls, [adapt, adapt])

    def test_xhttp_diagnostics_confirms_path_and_upstream_in_the_effective_route(self) -> None:
        domain = "api.example.com"
        port = 10100
        box = self.enterContext(Sandbox())
        sites.write_site_config(domain, port)
        box.paths.caddyfile.write_text(f"{domain} {{\n    reverse_proxy /wrong/* h2c://127.0.0.1:{port}\n}}\n")
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "localPort": port, "xhttpPath": "/secure",
            }}},
            "config": {"inbounds": [make_tls_xhttp_inbound("vless-tls", port, xhttp_path="/secure")]},
        })
        proxy = {
            "handler": "reverse_proxy",
            "transport": {"protocol": "http", "versions": ["h2c", "2"]},
            "upstreams": [{"dial": f"127.0.0.1:{port}"}],
        }
        respond = {"handler": "static_response", "status_code": 204}
        host_match = {"host": [domain]}

        def site(*branches):
            return {
                "match": [host_match], "terminal": True,
                "handle": [{"handler": "subroute", "routes": list(branches)}],
            }

        catch_all = site({"handle": [proxy]})
        cases = (
            ("upstream for a different path", [
                site({"match": [{"path": ["/wrong/*"]}], "handle": [proxy]}),
            ]),
            ("earlier terminal host and path", [
                {"match": [dict(host_match, path=["/secure/*"])], "terminal": True, "handle": [respond]},
                catch_all,
            ]),
            ("earlier response inside a subroute", [
                site({"handle": [{"handler": "subroute", "routes": [
                    {"handle": [respond]}, {"handle": [proxy]},
                ]}]}),
            ]),
        )
        adapt = ("caddy", "adapt", "--config", str(box.paths.caddyfile))
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            tls.recv.return_value = b"HTTP/1.1 204 No Content\r\n\r\n"
            for name, routes in cases:
                adapted = {"apps": {"http": {"servers": {"srv0": {"listen": [":443"], "routes": routes}}}}}
                box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
                for deep in (False, True):
                    with self.subTest(case=name, deep=deep), self.assertRaisesRegex(RuntimeError, "Caddy route path mismatch"):
                        test_command.check_tls_diagnostics(diag, now=now, deep=deep)

    def test_xhttp_diagnostics_accepts_earlier_handle_to_same_upstream(self) -> None:
        domain = "api.example.com"
        port = 10100
        box = self.enterContext(Sandbox())
        sites.write_site_config(domain, port)
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "localPort": port, "xhttpPath": "/secure",
            }}},
            "config": {"inbounds": [make_tls_xhttp_inbound("vless-tls", port, xhttp_path="/secure")]},
        })
        proxy = {
            "handler": "reverse_proxy",
            "transport": {"protocol": "http", "versions": ["h2c", "2"]},
            "upstreams": [{"dial": f"127.0.0.1:{port}"}],
        }

        def handle(handler, pattern):
            route = {"group": "group0", "handle": [{"handler": "subroute", "routes": [{"handle": [handler]}]}]}
            if pattern:
                route["match"] = [{"path": [pattern]}]
            return route

        cases = (
            ("same upstream and prefix", proxy, "/secure/*", False),
            ("same upstream and catch-all", proxy, None, False),
            ("only exact path", proxy, "/elsewhere/*", True),
            ("static response", {"handler": "static_response", "status_code": 404}, "/secure/*", True),
            ("another upstream", {**proxy, "upstreams": [{"dial": "127.0.0.1:10101"}]}, "/secure/*", True),
            ("rewritten path", {**proxy, "rewrite": {"uri": "/wrong/"}}, "/secure/*", True),
        )
        adapt = ("caddy", "adapt", "--config", str(box.paths.caddyfile))
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            tls.recv.return_value = b"HTTP/1.1 400 Bad Request\r\n\r\n"
            for name, first, second_path, warning in cases:
                site = {
                    "match": [{"host": [domain]}], "terminal": True,
                    "handle": [{"handler": "subroute", "routes": [handle(first, "/secure/"), handle(proxy, second_path)]}],
                }
                adapted = {"apps": {"http": {"servers": {"srv0": {"listen": [":443"], "routes": [site]}}}}}
                box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
                for deep in (False, True):
                    with self.subTest(case=name, deep=deep):
                        if warning:
                            with self.assertRaisesRegex(RuntimeError, "Caddy route path mismatch"):
                                test_command.check_tls_diagnostics(diag, now=now, deep=deep)
                        else:
                            result = test_command.check_tls_diagnostics(diag, now=now, deep=deep)
                            self.assertIn("TLS certificate diagnostics OK: direct=0, caddy=1", result)

    def test_xhttp_diagnostics_uses_internal_https_listener_with_public_443(self) -> None:
        domain = "api.example.com"
        port = 10100
        box = self.enterContext(Sandbox())
        sites.write_site_config(domain, port)
        box.paths.caddyfile.write_text("{\n    https_port 1443\n}\nimport conf.d/*.caddy\n")
        connections = {"vless-tls": {
            "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
            "publicHost": domain, "publicPort": 443, "localPort": port, "xhttpPath": "/secure",
        }}
        diag = SimpleNamespace(context={
            "client_db": {"connections": connections},
            "config": {"inbounds": [make_tls_xhttp_inbound("vless-tls", port, xhttp_path="/secure")]},
        })
        server = {"listen": [":1443"], "routes": [{
            "match": [{"host": [domain]}],
            "handle": [{
                "handler": "reverse_proxy",
                "transport": {"protocol": "http", "versions": ["h2c", "2"]},
                "upstreams": [{"dial": f"127.0.0.1:{port}"}],
            }],
        }]}
        http = {"https_port": 1443, "servers": {"srv0": server}}
        adapted = {"apps": {"http": http}}
        adapt = ("caddy", "adapt", "--config", str(box.paths.caddyfile))
        box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection") as connect, mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            tls.recv.return_value = b"HTTP/1.1 400 Bad Request\r\n\r\n"
            normal = test_command.check_tls_diagnostics(diag, now=now)
            deep = test_command.check_tls_diagnostics(diag, now=now, deep=True)
            self.assertEqual(connect.call_args_list, [mock.call((domain, 443), timeout=6)] * 3)

            connections["vless-tls"]["publicPort"] = 8443
            with self.assertRaisesRegex(RuntimeError, "h2c upstream.*8443"):
                test_command.check_tls_diagnostics(diag, now=now)

            connections["vless-tls"]["publicPort"] = 443
            route = server["routes"][0]
            http["servers"]["srv1"] = {"listen": [":443"], "routes": [
                {**route, "match": [{"host": [domain], "path": ["/wrong/*"]}]},
            ]}
            box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
            with self.assertRaisesRegex(RuntimeError, "Caddy route path mismatch"):
                test_command.check_tls_diagnostics(diag, now=now)

            http["servers"]["srv1"]["listen"] = ["127.0.0.1:443"]
            box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
            self.assertEqual(test_command.check_tls_diagnostics(diag, now=now, deep=True), deep)

            server["listen"] = ["127.0.0.1:1443"]
            box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
            self.assertEqual(test_command.check_tls_diagnostics(diag, now=now, deep=True), deep)

            server["protocols"] = ["h3"]
            box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
            with self.assertRaisesRegex(RuntimeError, "h2c upstream.*1443"):
                test_command.check_tls_diagnostics(diag, now=now)

        self.assertEqual(normal, "TLS certificate diagnostics OK: direct=0, caddy=1")
        self.assertEqual(deep, "TLS certificate diagnostics OK: direct=0, caddy=1, endpoint=1")

    def test_xhttp_diagnostics_checks_public_bind_when_loopback_shares_port(self) -> None:
        domain = "api.example.com"
        port = 10100
        box = self.enterContext(Sandbox())
        sites.write_site_config(domain, port)
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "localPort": port, "xhttpPath": "/secure",
            }}},
            "config": {"inbounds": [make_tls_xhttp_inbound("vless-tls", port, xhttp_path="/secure")]},
        })
        proxy = {
            "handler": "reverse_proxy",
            "transport": {"protocol": "http", "versions": ["h2c", "2"]},
            "upstreams": [{"dial": f"127.0.0.1:{port}"}],
        }
        respond = {"handler": "static_response", "status_code": 204}

        def server(address, handler):
            return {"listen": [address], "routes": [{"match": [{"host": [domain]}], "handle": [handler]}]}

        cases = (
            ("IPv4 loopback route only", {
                "srv0": server("127.0.0.1:443", proxy), "srv1": server("192.0.2.10:443", respond),
            }, True),
            ("IPv6 loopback route only", {
                "srv0": server("[::1]:443", proxy), "srv1": server("192.0.2.10:443", respond),
            }, True),
            ("public route", {
                "srv0": server("127.0.0.1:443", respond), "srv1": server("192.0.2.10:443", proxy),
            }, False),
            ("different routes on two possible public binds", {
                "srv0": server("192.0.2.10:443", proxy), "srv1": server("192.0.2.20:443", respond),
            }, True),
            ("same route on two possible public binds", {
                "srv0": server("192.0.2.10:443", proxy), "srv1": server("192.0.2.20:443", proxy),
            }, False),
        )
        adapt = ("caddy", "adapt", "--config", str(box.paths.caddyfile))
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            tls.recv.return_value = b"HTTP/1.1 204 No Content\r\n\r\n"
            for name, servers, warning in cases:
                box.processes.script({adapt: box.processes.ok(json.dumps({"apps": {"http": {"servers": servers}}}))})
                for deep in (False, True):
                    with self.subTest(case=name, deep=deep):
                        if warning:
                            with self.assertRaisesRegex(RuntimeError, "Caddy route path mismatch"):
                                test_command.check_tls_diagnostics(diag, now=now, deep=deep)
                        else:
                            result = test_command.check_tls_diagnostics(diag, now=now, deep=deep)
                            self.assertIn("TLS certificate diagnostics OK: direct=0, caddy=1", result)

    def test_xhttp_diagnostics_requires_local_tls_over_tcp_on_the_selected_port(self) -> None:
        domain = "api.example.com"
        port = 10100
        box = self.enterContext(Sandbox())
        sites.write_site_config(domain, port)
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "publicPort": 443, "localPort": port, "xhttpPath": "/secure",
            }}},
            "config": {"inbounds": [make_tls_xhttp_inbound("vless-tls", port, xhttp_path="/secure")]},
        })
        proxy = {
            "handler": "reverse_proxy",
            "transport": {"protocol": "http", "versions": ["h2c", "2"]},
            "upstreams": [{"dial": f"127.0.0.1:{port}"}],
        }
        respond = {"handler": "static_response", "status_code": 204}

        def server(listener_port, handler, **settings):
            return {
                "listen": [f":{listener_port}"],
                "routes": [{"match": [{"host": [domain]}], "handle": [handler]}],
                **settings,
            }

        cases = (
            ("configured HTTP port", {"http_port": 443}, {}, False),
            ("explicit HTTP site", {}, {"automatic_https": {"skip": [domain]}}, False),
            ("automatic HTTPS disabled", {}, {"automatic_https": {"disable": True}}, False),
            ("automatic HTTPS enabled", {}, {}, True),
            ("manual TLS policy", {}, {"automatic_https": {"disable": True}, "tls_connection_policies": [{}]}, True),
            ("HTTP/3 only", {}, {"protocols": ["h3"]}, False),
            ("HTTP/1 and HTTP/3", {}, {"protocols": ["h1", "h3"]}, True),
            ("HTTP/3 only on one address", {}, {
                "listen": [":443", ":5443"], "protocols": ["h1", "h3"], "listen_protocols": [["h3"], None],
            }, False),
            ("HTTP/2 enabled by address override", {}, {"protocols": ["h3"], "listen_protocols": [["h2"]]}, True),
            ("HTTP/1 inherited by address override", {}, {"protocols": ["h1"], "listen_protocols": [["", "h3"]]}, True),
        )
        adapt = ("caddy", "adapt", "--config", str(box.paths.caddyfile))
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection") as connect, mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            tls.recv.return_value = b"HTTP/1.1 400 Bad Request\r\n\r\n"
            for name, http_settings, public_settings, warning in cases:
                http = {"https_port": 1443, **http_settings, "servers": {
                    "plain_or_tls": server(443, respond, **public_settings),
                    "internal_tls": server(1443, proxy),
                }}
                raw = json.dumps({"apps": {"http": http}})
                box.processes.script({adapt: box.processes.ok(raw)})
                for deep in (False, True):
                    with self.subTest(case=name, deep=deep):
                        if warning:
                            with self.assertRaisesRegex(RuntimeError, "Caddy route path mismatch"):
                                test_command.check_tls_diagnostics(diag, now=now, deep=deep)
                        else:
                            result = test_command.check_tls_diagnostics(diag, now=now, deep=deep)
                            self.assertIn("TLS certificate diagnostics OK: direct=0, caddy=1", result)
            self.assertEqual(connect.call_args_list, [mock.call((domain, 443), timeout=6)] * (3 * len(cases)))

    def test_tls_diagnostics_uses_effective_competing_xhttp_paths(self) -> None:
        domain = "api.example.com"
        port = 10100
        box = self.enterContext(Sandbox())
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "localPort": port, "xhttpPath": "/secure",
            }}},
            "config": {"inbounds": [make_tls_xhttp_inbound("vless-tls", port, xhttp_path="/secure")]},
        })
        site_template = """api.example.com {{
    @maintenance path {matcher}
    handle @maintenance {{
        respond 204
    }}
    @xhttp path /secure*
    handle @xhttp {{
        reverse_proxy h2c://127.0.0.1:10100
    }}
}}
"""
        cases = (
            ('"/secure/"', ["/secure/"], True),
            ("{$MAINTENANCE_PATH}", ["/secure/*"], True),
            ("{$MAINTENANCE_PATH}", [], True),
            ("{$MAINTENANCE_PATH}", ["/maintenance/*"], False),
        )
        adapt = ("caddy", "adapt", "--config", str(box.paths.caddyfile))
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            for raw_path, effective_paths, warning in cases:
                with self.subTest(raw_path=raw_path, effective_paths=effective_paths):
                    sites.write_site_text(domain, site_template.format(matcher=raw_path))
                    branches = [
                        {
                            "group": "group0",
                            "match": [{"path": effective_paths}],
                            "handle": [{"handler": "static_response", "status_code": 204}],
                        },
                        {
                            "group": "group0",
                            "match": [{"path": ["/secure*"]}],
                            "handle": [{
                                "handler": "reverse_proxy",
                                "transport": {"protocol": "http", "versions": ["h2c", "2"]},
                                "upstreams": [{"dial": f"127.0.0.1:{port}"}],
                            }],
                        },
                    ]
                    adapted = {"apps": {"http": {"servers": {"srv0": {
                        "listen": [":443"],
                        "routes": [{
                            "match": [{"host": [domain]}],
                            "handle": [{"handler": "subroute", "routes": branches}],
                        }],
                    }}}}}
                    box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
                    if warning:
                        with self.assertRaisesRegex(RuntimeError, "Caddy route path mismatch"):
                            test_command.check_tls_diagnostics(diag, now=now)
                    else:
                        result = test_command.check_tls_diagnostics(diag, now=now)
                        self.assertEqual(result, "TLS certificate diagnostics OK: direct=0, caddy=1")

    def test_tls_diagnostics_selects_each_proxy_on_shared_site(self) -> None:
        domain = "api.example.com"
        box = self.enterContext(Sandbox())
        script_menu_processes(box)
        xhttp = """    handle /secure/* {
        reverse_proxy h2c://127.0.0.1:10100
    }
"""
        trojan = """    @ws {
        path /ws
        header Connection *Upgrade*
        header Upgrade websocket
    }
    handle @ws {
        reverse_proxy 127.0.0.1:10101
    }
"""
        connections = {
            "vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "localPort": 10100, "xhttpPath": "/secure",
            },
            "trojan-tls": {
                "protocol": "trojan", "security": "tls", "transport": "ws", "caddy": True,
                "publicHost": domain, "localPort": 10101, "wsPath": "/ws",
            },
        }
        diag = SimpleNamespace(context={
            "client_db": {"connections": connections},
            "config": {"inbounds": [make_tls_xhttp_inbound("vless-tls", 10100, xhttp_path="/secure")]},
        })
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            for first, second in ((xhttp, trojan), (trojan, xhttp)):
                with self.subTest(first=first.splitlines()[0]):
                    sites.write_site_text(domain, f"{domain} {{\n{first}{second}}}\n")
                    result = test_command.check_tls_diagnostics(diag, now=now)
                    self.assertEqual(result, "TLS certificate diagnostics OK: direct=0, caddy=2")

            connections["trojan-tls"]["wsPath"] = "/other"
            with self.assertRaisesRegex(RuntimeError, "trojan-tls: Caddy route path mismatch"):
                test_command.check_tls_diagnostics(diag, now=now)

    def test_tls_diagnostics_respects_adapted_handle_order(self) -> None:
        domain = "api.example.com"
        port = 10100
        box = self.enterContext(Sandbox())
        diagnose = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain, "localPort": port, "xhttpPath": "/secure",
            }}},
            "config": {"inbounds": [make_tls_xhttp_inbound("vless-tls", port, xhttp_path="/secure")]},
        })
        proxy = {
            "handler": "reverse_proxy",
            "transport": {"protocol": "http", "versions": ["h2c", "2"]},
            "upstreams": [{"dial": f"127.0.0.1:{port}"}],
        }
        respond = {"handler": "static_response", "status_code": 204}
        cases = (
            ("/*", "/secure/*", False, False),
            ("/ws", "", True, False),
            ("/secure/", "/secure/*", True, True),
        )
        adapt = ("caddy", "adapt", "--config", str(box.paths.caddyfile))
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            for fallback_path, proxy_path, fallback_first, warning in cases:
                with self.subTest(fallback_path=fallback_path, proxy_path=proxy_path):
                    matcher = f" {proxy_path}" if proxy_path else ""
                    sites.write_site_text(domain, (
                        f"{domain} {{\n"
                        f"    handle {fallback_path} {{\n        respond 204\n    }}\n"
                        f"    handle{matcher} {{\n        reverse_proxy h2c://127.0.0.1:{port}\n    }}\n"
                        "}\n"
                    ))
                    fallback = {"group": "group0", "match": [{"path": [fallback_path]}], "handle": [respond]}
                    upstream = {"group": "group0", "handle": [proxy]}
                    if proxy_path:
                        upstream["match"] = [{"path": [proxy_path]}]
                    branches = [fallback, upstream] if fallback_first else [upstream, fallback]
                    adapted = {"apps": {"http": {"servers": {"srv0": {
                        "listen": [":443"],
                        "routes": [{
                            "match": [{"host": [domain]}],
                            "handle": [{"handler": "subroute", "routes": branches}],
                        }],
                    }}}}}
                    box.processes.script({adapt: box.processes.ok(json.dumps(adapted))})
                    if warning:
                        with self.assertRaisesRegex(RuntimeError, "Caddy route path mismatch"):
                            test_command.check_tls_diagnostics(diagnose, now=now)
                    else:
                        result = test_command.check_tls_diagnostics(diagnose, now=now)
                        self.assertEqual(result, "TLS certificate diagnostics OK: direct=0, caddy=1")

    def test_tls_diagnostics_uses_inbound_when_xhttp_path_is_missing_in_sqlite(self) -> None:
        domain = "api.example.com"
        port = 10100
        inbound = make_tls_xhttp_inbound("vless-tls", port, xhttp_path="/secure?probe=1")
        box = self.enterContext(Sandbox())
        script_menu_processes(box)
        sites.write_site_config(domain, port)
        config = {"inbounds": []}
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": {
                "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
                "publicHost": domain,
            }}},
            "config": config,
        })
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            tls.recv.return_value = b"HTTP/1.1 400 Bad Request\r\n\r\n"
            with self.assertRaisesRegex(RuntimeError, "Xray xHTTP inbound not found"):
                test_command.check_tls_diagnostics(diag, now=now)

            config["inbounds"] = [dict(inbound, listen="::1")]
            with self.assertRaisesRegex(RuntimeError, "Xray xHTTP inbound listen mismatch"):
                test_command.check_tls_diagnostics(diag, now=now)
            config["inbounds"] = [dict(inbound, port=port + 1)]
            with self.assertRaisesRegex(RuntimeError, "Xray xHTTP inbound port mismatch"):
                test_command.check_tls_diagnostics(diag, now=now)

            config["inbounds"] = [inbound]
            sites.write_site_config(domain, port, route_path="/wrong")
            with self.assertRaisesRegex(RuntimeError, "Caddy route path mismatch.*secure"):
                test_command.check_tls_diagnostics(diag, now=now)

            sites.write_site_config(domain, port, route_path="/secure/")
            result = test_command.check_tls_diagnostics(diag, now=now, deep=True)

        self.assertEqual(result, "TLS certificate diagnostics OK: direct=0, caddy=1, endpoint=1")
        request, = tls.sendall.call_args.args
        self.assertEqual(request.splitlines()[0], b"GET /secure/?probe=1 HTTP/1.1")

    def test_tls_diagnostics_uses_xray_root_when_inbound_xhttp_path_is_unset(self) -> None:
        domain = "api.example.com"
        port = 10100
        inbound = make_tls_xhttp_inbound("vless-tls", port)
        entry = {
            "protocol": "vless", "security": "tls", "transport": "xhttp", "caddy": True,
            "publicHost": domain, "localPort": port,
        }
        diag = SimpleNamespace(context={
            "client_db": {"connections": {"vless-tls": entry}},
            "config": {"inbounds": [inbound]},
        })
        box = self.enterContext(Sandbox())
        script_menu_processes(box)
        sites.write_site_config(domain, port)
        now = datetime(2026, 6, 23, tzinfo=timezone.utc)
        with mock.patch("socket.create_connection"), mock.patch("ssl.create_default_context") as ssl_context:
            tls = ssl_context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = self.valid_cert(domain)
            tls.recv.return_value = b"HTTP/1.1 400 Bad Request\r\n\r\n"
            for xhttp_settings in ({}, {"path": ""}):
                inbound["streamSettings"]["xhttpSettings"] = xhttp_settings
                entry.pop("xhttpPath", None)
                for stored_path in (None, "/vless-xhttp"):
                    if stored_path is not None:
                        entry["xhttpPath"] = stored_path
                    for deep in (False, True):
                        with self.subTest(xhttp_settings=xhttp_settings, stored_path=stored_path, deep=deep):
                            with self.assertRaisesRegex(
                                RuntimeError, "Xray xHTTP inbound path mismatch: / != /vless-xhttp/",
                            ):
                                test_command.check_tls_diagnostics(diag, now=now, deep=deep)

                entry["xhttpPath"] = "/"
                with self.subTest(xhttp_settings=xhttp_settings, stored_path="/"):
                    with self.assertRaisesRegex(
                        RuntimeError, "Xray xHTTP inbound path mismatch for generated link: / != /vless-xhttp/",
                    ):
                        test_command.check_tls_diagnostics(diag, now=now, deep=True)
                    request, = tls.sendall.call_args.args
                    self.assertEqual(request.splitlines()[0], b"GET / HTTP/1.1")

            inbound["streamSettings"]["xhttpSettings"]["path"] = "/"
            result = test_command.check_tls_diagnostics(diag, now=now, deep=True)
            self.assertEqual(result, "TLS certificate diagnostics OK: direct=0, caddy=1, endpoint=1")

    def test_deprecated_trojan_websocket_warning_is_clear(self) -> None:
        diag = SimpleNamespace(
            context={
                "config": {
                    "inbounds": [
                        {
                            "tag": "trojan-tls",
                            "protocol": "trojan",
                            "streamSettings": {"network": "ws", "security": "none"},
                        }
                    ]
                }
            }
        )

        with self.assertRaises(RuntimeError) as raised:
            test_command.check_deprecated_trojan_websocket_usage(diag)

        message = str(raised.exception)
        self.assertIn("Trojan (with no Flow, etc.) is deprecated", message)
        self.assertIn("compatibility/DPI-bypass mode", message)
        self.assertIn("WebSocket transport (with ALPN http/1.1, etc.) is deprecated", message)

    def test_client_db_alignment_warns_for_legacy_trojan_users_section(self) -> None:
        diag = SimpleNamespace(
            context={
                "client_db": {
                    "clients": {
                        "alice": {"connection": "trojan-tls", "enabled": True},
                    }
                },
                "config": {
                    "inbounds": [
                        {
                            "tag": "trojan-tls",
                            "protocol": "trojan",
                            "settings": {"users": [{"email": "alice|created=2026-06-20T00:00:00Z"}]},
                            "streamSettings": {"security": "tls"},
                        },
                    ]
                },
            }
        )

        with self.assertRaisesRegex(RuntimeError, "alice: enabled in SQLite but absent from config"):
            test_command.check_client_db_alignment(diag)

    def test_reality_inbounds_allow_same_client_on_different_connections(self) -> None:
        client_id = "00000000-0000-0000-0000-000000000001"
        diag = SimpleNamespace(
            context={
                "config": {
                    "inbounds": [
                        {
                            "tag": "vless-reality",
                            "port": 443,
                            "protocol": "vless",
                            "settings": {
                                "clients": [
                                    {
                                        "id": client_id,
                                        "email": "alice|created=2026-06-20T00:00:00Z|connection=vless-reality",
                                        "flow": "xtls-rprx-vision",
                                    }
                                ]
                            },
                            "streamSettings": {
                                "security": "reality",
                                "realitySettings": {
                                    "serverNames": ["example.com"],
                                    "dest": "example.com:443",
                                    "privateKey": "private",
                                    "shortIds": ["abcd"],
                                },
                            },
                        },
                        {
                            "tag": "vless-reality-2",
                            "port": 8443,
                            "protocol": "vless",
                            "settings": {
                                "clients": [
                                    {
                                        "id": client_id,
                                        "email": "alice|created=2026-06-20T00:00:00Z|connection=vless-reality-2",
                                        "flow": "xtls-rprx-vision",
                                    }
                                ]
                            },
                            "streamSettings": {
                                "security": "reality",
                                "realitySettings": {
                                    "serverNames": ["mirror.example.com"],
                                    "dest": "mirror.example.com:443",
                                    "privateKey": "private",
                                    "shortIds": ["ef01"],
                                },
                            },
                        },
                    ]
                },
            }
        )

        result = test_command.check_reality_inbounds(diag)

        self.assertIn("vless-reality:443", result)
        self.assertIn("vless-reality-2:8443", result)

    def test_duplicate_active_client_names_accepts_vless_and_trojan_credentials(self) -> None:
        vless_email = "alice|created=2026-06-20T00:00:00Z|connection=vless-reality"
        trojan_email = "alice|created=2026-06-21T00:00:00Z|connection=trojan-tls"
        diag = SimpleNamespace(
            context={
                "client_db": {
                    "clients": {
                        "alice": {
                            "id": "00000000-0000-0000-0000-000000000001",
                            "created": "2026-06-20T00:00:00Z",
                            "connection": "vless-reality",
                            "client": {"id": "00000000-0000-0000-0000-000000000001", "email": vless_email},
                            "credentials": {
                                "vless-reality": {
                                    "connection": "vless-reality",
                                    "protocol": "vless",
                                    "client": {"id": "00000000-0000-0000-0000-000000000001", "email": vless_email},
                                },
                                "trojan-tls": {
                                    "connection": "trojan-tls",
                                    "protocol": "trojan",
                                    "client": {"password": "secret", "email": trojan_email},
                                },
                            },
                        }
                    }
                },
                "config": {
                    "inbounds": [
                        {
                            "tag": "vless-reality",
                            "protocol": "vless",
                            "settings": {"clients": [{"email": vless_email}]},
                            "streamSettings": {"security": "reality"},
                        },
                        {
                            "tag": "trojan-tls",
                            "protocol": "trojan",
                            "settings": {"clients": [{"email": trojan_email}]},
                            "streamSettings": {"security": "tls"},
                        },
                    ]
                },
            }
        )

        result = test_command.check_duplicate_active_client_names(diag)

        self.assertIn("alice", result)
        self.assertIn("vless-reality:vless", result)
        self.assertIn("trojan-tls:trojan", result)

    def test_duplicate_active_client_names_reports_missing_sqlite_credential(self) -> None:
        vless_email = "alice|created=2026-06-20T00:00:00Z|connection=vless-reality"
        trojan_email = "alice|created=2026-06-21T00:00:00Z|connection=trojan-tls"
        diag = SimpleNamespace(
            context={
                "client_db": {
                    "clients": {
                        "alice": {
                            "id": "00000000-0000-0000-0000-000000000001",
                            "created": "2026-06-20T00:00:00Z",
                            "connection": "vless-reality",
                            "client": {"id": "00000000-0000-0000-0000-000000000001", "email": vless_email},
                            "credentials": {
                                "vless-reality": {
                                    "connection": "vless-reality",
                                    "protocol": "vless",
                                    "client": {"id": "00000000-0000-0000-0000-000000000001", "email": vless_email},
                                },
                            },
                        }
                    }
                },
                "config": {
                    "inbounds": [
                        {
                            "tag": "vless-reality",
                            "protocol": "vless",
                            "settings": {"clients": [{"email": vless_email}]},
                            "streamSettings": {"security": "reality"},
                        },
                        {
                            "tag": "trojan-tls",
                            "protocol": "trojan",
                            "settings": {"clients": [{"email": trojan_email}]},
                            "streamSettings": {"security": "tls"},
                        },
                    ]
                },
            }
        )

        with self.assertRaisesRegex(RuntimeError, "trojan-tls"):
            test_command.check_duplicate_active_client_names(diag)

    def test_client_db_alignment_still_warns_for_enabled_client_absent_from_config(self) -> None:
        diag = SimpleNamespace(
            context={
                "client_db": {"clients": {"alice": {"connection": "vless-reality", "enabled": True}}},
                "config": {
                    "inbounds": [
                        {
                            "tag": "vless-reality",
                            "protocol": "vless",
                            "settings": {"clients": []},
                            "streamSettings": {"security": "reality"},
                        }
                    ]
                },
            }
        )

        with self.assertRaisesRegex(RuntimeError, "alice: enabled in SQLite but absent from config"):
            test_command.check_client_db_alignment(diag)

    def test_manager_package_python_files_ignores_appledouble_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            package = root / "xray_vps_manager"
            package.mkdir()
            (package / "__init__.py").write_text("", encoding="utf-8")
            (package / "client.py").write_text("value = 1\n", encoding="utf-8")
            (package / "._client.py").write_bytes(b"\0appledouble")
            (package / ".___init__.py").write_bytes(b"\0appledouble")

            with mock.patch.object(test_command, "MANAGER_PACKAGE_DIR", package):
                files = test_command.manager_package_python_files()

            self.assertEqual(
                files,
                [
                    str(package / "__init__.py"),
                    str(package / "client.py"),
                ],
            )


def write_logging_python(path: Path, version: str, log: Path, missing: str = "") -> Path:
    """Подмена интерпретатора: на пробу `-c` печатает версию и недостающие модули, остальные вызовы
    (`-m py_compile …`) пишет в журнал."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "#!/bin/sh\n"
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "-c" ]; then\n'
        f'    echo "{version} {missing}"\n'
        "    exit 0\n"
        "  fi\n"
        "done\n"
        f'echo "{path.name} $*" >> "{log}"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    os.chmod(path, 0o755)
    return path


class HelperInterpreterTests(unittest.TestCase):
    """VIREI-81: xray-test проверяет shebang обёрток (WARN) и компилирует их и пакет тем же интерпретатором."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.bin = self.root / "bin"
        self.log = self.root / "calls.log"
        self.sbin = self.root / "sbin"
        self.sbin.mkdir()
        self.helpers = [str(self.sbin / "xray-menu"), str(self.sbin / "xray-test")]
        self.package = self.root / "lib" / "xray_vps_manager"
        self.package.mkdir(parents=True)
        (self.package / "__init__.py").write_text("", encoding="utf-8")
        # `#!/usr/bin/env python3` находит python3 через PATH — здесь это подмена с журналом.
        write_logging_python(self.bin / "python3", "3.12.3", self.log)
        patches = (
            mock.patch.object(test_command, "HELPER_SCRIPTS", self.helpers),
            mock.patch.object(test_command, "MANAGER_PACKAGE_DIR", self.package),
            mock.patch.dict(os.environ, {"PATH": str(self.bin)}),
        )
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def write_helpers(self, *shebangs: str) -> None:
        for helper, shebang in zip(self.helpers, shebangs):
            Path(helper).write_text(f"{shebang}\nimport sys\n", encoding="utf-8")
            os.chmod(helper, 0o755)

    def compile_calls(self) -> list:
        test_command.check_helper_syntax()
        test_command.check_manager_package()
        return self.log.read_text(encoding="utf-8").splitlines()

    def run_interpreter_check(self):
        diag = test_command.Diagnostics()
        with redirect_stdout(io.StringIO()) as output:
            diag.check("Helper interpreter", test_command.check_helper_interpreter, fatal=False)
        return diag, output.getvalue()

    def test_env_shebang_warns_and_compiles_with_python3_from_path(self) -> None:
        self.write_helpers("#!/usr/bin/env python3", "#!/usr/bin/env python3")

        diag, output = self.run_interpreter_check()

        self.assertEqual(diag.failures, [])
        self.assertEqual(len(diag.warnings), 1)
        self.assertIn("'#!/usr/bin/env python3' (Python 3.12.3)", diag.warnings[0])
        self.assertIn("WARN: Helper interpreter:", output)
        self.assertEqual(
            self.compile_calls(),
            [
                f"python3 -m py_compile {' '.join(self.helpers)}",
                f"python3 -m py_compile {self.package / '__init__.py'}",
            ],
        )

    def test_absolute_shebang_to_old_python_warns_and_compiles_with_it(self) -> None:
        old = write_logging_python(self.root / "opt" / "python3.9", "3.9.18", self.log)
        self.write_helpers(f"#!{old}", f"#!{old}")

        diag, _output = self.run_interpreter_check()

        self.assertEqual(diag.failures, [])
        self.assertEqual(len(diag.warnings), 1)
        self.assertIn(f"{old} is Python 3.9.18", diag.warnings[0])
        self.assertIn(">= 3.12", diag.warnings[0])
        self.assertEqual(
            self.compile_calls(),
            [
                f"python3.9 -m py_compile {' '.join(self.helpers)}",
                f"python3.9 -m py_compile {self.package / '__init__.py'}",
            ],
        )

    def test_absolute_shebang_to_supported_python_passes(self) -> None:
        python312 = write_logging_python(self.root / "opt" / "python3.12", "3.12.7", self.log)
        self.write_helpers(f"#!{python312}", f"#!{python312}")

        self.assertEqual(test_command.check_helper_interpreter(), f"helper scripts use {python312} (Python 3.12.7)")
        self.assertEqual(
            self.compile_calls(),
            [
                f"python3.12 -m py_compile {' '.join(self.helpers)}",
                f"python3.12 -m py_compile {self.package / '__init__.py'}",
            ],
        )

    def test_absolute_shebang_to_python_without_required_modules_warns(self) -> None:
        # 81-R01: версия подходит, но без sqlite3 менеджер на этом интерпретаторе не запускается.
        broken = write_logging_python(self.root / "opt" / "python3.12", "3.12.7", self.log, "sqlite3 lzma")
        self.write_helpers(f"#!{broken}", f"#!{broken}")

        diag, _output = self.run_interpreter_check()

        self.assertEqual(diag.failures, [])
        self.assertEqual(len(diag.warnings), 1)
        self.assertIn(f"{broken} (Python 3.12.7) lacks modules: sqlite3, lzma", diag.warnings[0])

    def test_missing_interpreter_and_mixed_shebangs_warn(self) -> None:
        python312 = write_logging_python(self.root / "opt" / "python3.12", "3.12.7", self.log)

        self.write_helpers(f"#!{self.root / 'removed' / 'python3.12'}", f"#!{self.root / 'removed' / 'python3.12'}")
        with self.assertRaisesRegex(RuntimeError, "does not run"):
            test_command.check_helper_interpreter()

        self.write_helpers(f"#!{python312}", "#!/usr/bin/env python3")
        with self.assertRaisesRegex(RuntimeError, "different interpreters"):
            test_command.check_helper_interpreter()

    def test_helper_interpreter_check_is_a_warning_in_diagnostics(self) -> None:
        source = inspect.getsource(test_command.run_diagnostics)

        self.assertIn('diag.check("Helper interpreter", check_helper_interpreter, fatal=False)', source)
        self.assertLess(source.index('"Helper interpreter"'), source.index('"Helper script syntax"'))


if __name__ == "__main__":
    unittest.main()
