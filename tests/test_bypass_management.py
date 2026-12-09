import io
import json
import unittest
from contextlib import closing
from unittest import mock

from tests.support.route_probe import access_log
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.core import settings
from xray_vps_manager.core.paths import Paths, use
from xray_vps_manager.db import database
from tests.support.sandbox import Sandbox
from tests.test_apply_characterization import running_xray
from xray_vps_manager.db.repositories import bypass as sqlite_bypass
from xray_vps_manager.routing import bypass
from xray_vps_manager.telegram import api as telegram_api, settings as telegram_settings
from xray_vps_manager.xray import bypass as bypass_config
from xray_vps_manager.xray import cascade, outbound_links


VLESS_LINK = "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&security=none&type=tcp#Example"


class InteractiveInput(io.StringIO):
    def isatty(self):
        return True


def base_config() -> dict:
    return {
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blocked", "protocol": "blackhole"},
            {"tag": "cascade-main", "protocol": "vless", "settings": {"vnext": [{"address": "cascade.example", "port": 443}]}},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"},
                {"type": "field", "user": ["alice|created=2026-06-12T08:00:00Z"], "balancerTag": "client-route-alice"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "cascade-main"},
            ],
        },
    }


def bypass_outbound(name: str) -> dict:
    outbound, _label = outbound_links.parse_vless_outbound(VLESS_LINK, bypass_config.bypass_tag(name))
    return outbound


def config_with_office_clients(box) -> dict:
    config = box.config()
    clients = next(inbound["settings"]["clients"] for inbound in config["inbounds"] if inbound.get("protocol") == "vless")
    for suffix, user in ((2, "office"), (3, "staff")):
        clients.append({**clients[0], "id": f"00000000-0000-4000-8000-{suffix:012d}", "email": user})
    bypass_config.upsert_bypass_outbound(config, bypass_outbound("office"))
    bypass_config.ensure_geoip_warning_outbound(config, "RU", bypass_config.outbound_by_tag(config, "direct"))
    bypass_config.ensure_geoip_warning_rule(config, "RU")
    return config


class BypassManagementTests(unittest.TestCase):
    def test_apply_bypass_uses_notification_marker_before_client_routes(self) -> None:
        config = base_config()
        outbound = bypass_outbound("ru")
        bypass_config.upsert_bypass_outbound(config, outbound)

        bypass_config.apply_bypass_route(config, "bypass-ru", "RU")

        rules = config["routing"]["rules"]
        marker_index = next(index for index, rule in enumerate(rules) if rule.get("outboundTag") == "geoip-warning-RU")
        client_index = next(index for index, rule in enumerate(rules) if rule.get("balancerTag") == "client-route-alice")
        torrent_index = next(index for index, rule in enumerate(rules) if "bittorrent" in rule.get("protocol", []))
        self.assertLess(torrent_index, marker_index)
        self.assertLess(marker_index, client_index)
        self.assertEqual(rules[marker_index]["ip"], ["geoip:ru"])
        self.assertEqual(config["routing"]["domainStrategy"], "IPOnDemand")
        self.assertTrue(
            bypass_config.outbounds_equivalent(
                bypass_config.outbound_by_tag(config, "geoip-warning-RU"),
                bypass_config.outbound_by_tag(config, "bypass-ru"),
            )
        )
        self.assertFalse(any(rule.get("outboundTag") == "bypass-ru" for rule in rules))

    def test_disable_restores_previous_domain_strategy_when_no_geoip_rules_remain(self) -> None:
        config = base_config()
        outbound = bypass_outbound("ru")
        env = {}
        bypass_config.upsert_bypass_outbound(config, outbound)
        bypass_config.ensure_geoip_domain_strategy(config, env)
        bypass_config.apply_bypass_route(config, "bypass-ru", "RU")

        bypass_config.disable_bypass_route(config, "bypass-ru", "RU", env_values=env)

        self.assertEqual(config["routing"]["domainStrategy"], "IPIfNonMatch")
        self.assertFalse(any(rule.get("outboundTag") == "geoip-warning-RU" for rule in config["routing"]["rules"]))
        self.assertIsNone(bypass_config.outbound_by_tag(config, "geoip-warning-RU"))
        self.assertIsNotNone(bypass_config.outbound_by_tag(config, "bypass-ru"))

    def test_disable_removes_effective_geoip_rule_and_restores_strategy_after_last_region(self) -> None:
        other_policy = {"Domain": ["full:office.example"], "OutboundTag": "direct", "attrs": {"UserKey": "MiXeD"}}
        for imported, other_region in ((False, False), (True, False), (True, True)):
            with self.subTest(imported=imported, other_region=other_region), Sandbox() as box, runtime(box):
                config = box.config()
                routing = config["routing"]
                strategy_key = "DomainStrategy" if imported else "domainStrategy"
                routing[strategy_key] = routing.pop("domainStrategy")
                self.assertEqual(routing[strategy_key], "AsIs")
                routing["rules"].append(other_policy)
                box.paths.config.write_text(json.dumps(config))
                for name in (("ru", "de") if other_region else ("ru",)):
                    added = box.run_cli("bypass", "add", name, "--region", name.upper(), stdin=VLESS_LINK)
                    self.assertEqual(added.exit_code, 0, added.stderr)
                config = box.config()
                routing = config["routing"]
                self.assertEqual([key for key in routing if key.lower() == "domainstrategy"], [strategy_key])
                self.assertEqual(routing[strategy_key], "IPOnDemand")
                if imported:
                    marker = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
                    marker["Tag"] = marker.pop("tag")
                    rule = next(rule for rule in routing["rules"] if rule.get("outboundTag") == marker["Tag"])
                    rule.update(ip=["geoip:fr"], IP="geoip:RU,geoip:ru", outboundTag="direct",
                                OutboundTag=marker["Tag"], OUTBOUNDTAG=None, Network=["tcp", "udp"])
                    box.paths.config.write_text(json.dumps(config))
                other_marker = bypass_config.outbound_by_tag(config, "geoip-warning-DE")

                result = box.run_cli("bypass", "disable", "ru")

                self.assertEqual(result.exit_code, 0, result.stderr)
                saved = box.config()
                self.assertIsNone(bypass_config.diagnostic_outbound_by_tag(saved, "geoip-warning-RU"))
                self.assertFalse(any("geoip-warning-RU" in rule.values() for rule in saved["routing"]["rules"]))
                self.assertIn(other_policy, saved["routing"]["rules"])
                self.assertEqual(bypass_config.outbound_by_tag(saved, "geoip-warning-DE"), other_marker)
                self.assertEqual(saved["routing"][strategy_key], "IPOnDemand" if other_region else "AsIs")
                if other_region:
                    self.assertTrue(any(bypass_config.is_geoip_warning_rule_for_region(rule, "DE")
                                        for rule in saved["routing"]["rules"]))
                    result = box.run_cli("bypass", "disable", "de")
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    self.assertEqual(box.config()["routing"][strategy_key], "AsIs")

    def test_disable_keeps_operator_rules_that_still_reference_geoip_marker(self) -> None:
        for operation, target, conditions in (
            ("disable", "geoip-warning-RU", {"IP": "geoip:ru,geoip:de"}),
            ("disable", "geoip-warning-RU", {"IP": ["geoip:ru"], "User": ["office"]}),
            ("disable", "geoip-warning-RU", {"Domain": ["full:office.example"]}),
            ("remove", "bypass-ru", {"IP": ["geoip:ru"], "User": ["office"]}),
        ):
            with self.subTest(operation=operation, conditions=conditions), Sandbox() as box, runtime(box):
                added = box.run_cli("bypass", "add", "ru", "--region", "RU", stdin=VLESS_LINK)
                self.assertEqual(added.exit_code, 0, added.stderr)
                config = box.config()
                config["routing"]["rules"].append({"OutboundTag": target, **conditions})
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                calls = list(box.processes.calls)

                result = box.run_cli("bypass", operation, "ru")

                self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                self.assertIn("a custom routing rule still uses this outbound", result.stderr)
                self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                  box.db_rows("bypass_routes")), original)
                self.assertEqual(box.processes.calls, calls)

    def test_region_ip_string_list_splits_only_the_scalar_form(self) -> None:
        self.assertTrue(bypass_config.rule_targets_region({"ip": ["geoip:fr"], "IP": "geoip:de,geoip:RU"}, "RU"))
        self.assertFalse(bypass_config.rule_targets_region({"ip": ["geoip:ru"], "IP": ["geoip:de,geoip:ru"]}, "RU"))
        self.assertFalse(bypass_config.rule_targets_region({"ip": ["geoip:ru"], "IP": None}, "RU"))

    def test_activation_rejects_an_earlier_rule_covering_the_entire_region_before_writing(self) -> None:
        for operation, destination, expected in (
            ("add", {"OutboundTag": "bypass-office"}, "outbound bypass-office"),
            ("enable", {"outboundTag": "direct"}, "outbound direct"),
            ("region", {"balancerTag": "office"}, "balancer office"),
        ):
            with self.subTest(operation=operation), Sandbox() as box, runtime(box):
                if operation != "add":
                    initial = "DE" if operation == "region" else "RU"
                    added = box.run_cli("bypass", "add", "edge", "--region", initial, stdin=VLESS_LINK)
                    self.assertEqual(added.exit_code, 0, added.stderr)
                    if operation == "enable":
                        disabled = box.run_cli("bypass", "disable", "edge")
                        self.assertEqual(disabled.exit_code, 0, disabled.stderr)
                config = box.config()
                bypass_config.upsert_bypass_outbound(config, bypass_outbound("office"))
                routing = config["routing"]
                routing["balancers"] = [{"tag": "office", "selector": ["direct"]}]
                routing["rules"].insert(1, {
                    "IP": "geoip:RU,geoip:de", "User": [], "Network": ["tcp", "udp"],
                    "port": "0-32767", "Port": "32768-65535", **destination,
                })
                routing["rules"].append({"type": "field", "network": "tcp,udp", "outboundTag": "direct"})
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                calls = list(box.processes.calls)
                args = {"add": ("--region", "RU"), "enable": (), "region": ("RU",)}[operation]

                result = box.run_cli("bypass", operation, "edge", *args, stdin=VLESS_LINK if operation == "add" else "")

                self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                self.assertIn(f"entire region to {expected}", result.stderr)
                self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                  box.db_rows("bypass_routes")), original)
                self.assertEqual(box.processes.calls, calls)

    def test_bypass_checks_combined_tcp_udp_coverage_in_original_rule_order(self) -> None:
        tcp = {"ip": ["geoip:ru", "geoip:de"], "network": "tcp", "outboundTag": "bypass-office"}
        udp = {"IP": "geoip:DE,geoip:RU", "Network": ["UDP"], "OutboundTag": "bypass-office"}
        for description, policies, late, expected in (
            ("same outbound", [tcp, udp], False, "TCP -> outbound bypass-office, UDP -> outbound bypass-office"),
            ("different targets", [tcp, {**udp, "OutboundTag": "direct"}], False,
             "TCP -> outbound bypass-office, UDP -> outbound direct"),
            ("pair after marker", [udp, tcp], True, ""),
            ("only tcp", [tcp], False, ""),
            ("udp limited to user", [tcp, {**udp, "User": ["office"]}], False, ""),
        ):
            with self.subTest(description=description), Sandbox() as box, runtime(box):
                if late:
                    added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)
                    self.assertEqual(added.exit_code, 0, added.stderr)
                config = box.config()
                bypass_config.upsert_bypass_outbound(config, bypass_outbound("office"))
                rules = config["routing"]["rules"]
                rules.extend(policies)
                rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "direct"})
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                calls = list(box.processes.calls)

                if late:
                    result = box.run_cli("bypass", "enable", "edge")
                else:
                    result = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

                if expected:
                    self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                    self.assertIn(expected, result.stderr)
                    self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                      box.db_rows("bypass_routes")), original)
                    self.assertEqual(box.processes.calls, calls)
                else:
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    saved = box.config()["routing"]["rules"]
                    marker = next(i for i, rule in enumerate(saved) if rule.get("outboundTag") == "geoip-warning-RU")
                    self.assertEqual([rule for rule in saved if rule in policies], policies)
                    for policy in policies:
                        self.assertEqual(marker < saved.index(policy), late)

    def test_region_activation_accounts_for_destination_port_ranges_and_blocked_traffic(self) -> None:
        office = {"ip": ["geoip:ru", "geoip:de"], "outboundTag": "bypass-office"}
        low = {**office, "port": "0-1023"}
        rest = {**office, "Port": "1024-65535"}
        tcp = {**office, "network": "tcp"}
        blocked_udp = {**office, "network": "udp", "outboundTag": "blocked"}
        for label, policies, conflict in (
            ("all ports", [low, rest], "TCP -> outbound bypass-office, UDP -> outbound bypass-office"),
            ("one free port", [low, {**office, "Port": "1025-65535"}], ""),
            ("user-limited ports", [low, {**rest, "user": ["office"]}], ""),
            ("TCP intercepted before UDP block", [tcp, blocked_udp], "TCP -> outbound bypass-office, UDP -> outbound blocked"),
            ("UDP block first", [blocked_udp, tcp], "TCP -> outbound bypass-office, UDP -> outbound blocked"),
            ("only UDP blocked", [blocked_udp], ""),
            ("all blocked", [blocked_udp, {**tcp, "outboundTag": "blocked"}], ""),
            ("global block", [{"network": "tcp,udp", "outboundTag": "blocked"}], ""),
        ):
            with self.subTest(label=label), Sandbox() as box, runtime(box):
                config = box.config()
                bypass_config.upsert_bypass_outbound(config, bypass_outbound("office"))
                config["routing"]["rules"].extend(policies)
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                calls = list(box.processes.calls)

                result = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

                if conflict:
                    self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                    self.assertIn(conflict, result.stderr)
                    self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                      box.db_rows("bypass_routes")), original)
                    self.assertEqual(box.processes.calls, calls)
                else:
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    rules = box.config()["routing"]["rules"]
                    marker = next(i for i, rule in enumerate(rules) if rule.get("outboundTag") == "geoip-warning-RU")
                    self.assertEqual([rule for rule in rules[:marker] if rule in policies], policies)
                    with database.session() as connection:
                        self.assertTrue(sqlite_bypass.get_route(connection, "bypass-edge")["enabled"])

    def test_early_marker_exception_requires_a_still_reachable_port(self) -> None:
        office = {"ip": ["geoip:ru", "geoip:de"], "outboundTag": "bypass-office"}
        for limited_to_user, occupied in ((False, False), (True, False), (True, True)):
            with self.subTest(limited_to_user=limited_to_user, occupied=occupied), Sandbox() as box, runtime(box):
                added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)
                self.assertEqual(added.exit_code, 0, added.stderr)
                config = box.config()
                bypass_config.upsert_bypass_outbound(config, bypass_outbound("office"))
                rules = config["routing"]["rules"]
                marker = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-RU")
                exception = {**marker, "Port": "443"}
                if limited_to_user:
                    exception["User"] = ["office"]
                before = [{**office, "Port": "443"}] if occupied else []
                index = rules.index(marker)
                rules[index:index] = [*before, exception, office]
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                calls = list(box.processes.calls)

                result = box.run_cli("bypass", "enable", "edge")

                if occupied:
                    self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                    self.assertIn("TCP -> outbound bypass-office, UDP -> outbound bypass-office", result.stderr)
                    self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                      box.db_rows("bypass_routes")), original)
                    self.assertEqual(box.processes.calls, calls)
                else:
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    self.assertEqual(box.config()["routing"]["rules"], rules)

    def test_earlier_matching_filters_can_close_a_scoped_marker_exception(self) -> None:
        office = {"IP": "geoip:de,geoip:ru", "outboundTag": "bypass-office"}
        first = {"ip": ["geoip:ru", "geoip:de"], "outboundTag": "direct", "Port": "443",
                 "user": ["old"], "User": "office", "Domain": [], "ruleTag": "first"}
        exception = {"ip": ["geoip:ru"], "outboundTag": "geoip-warning-RU", "port": 443, "USER": ["office"]}
        for label, earlier, marker_exception, intercepted in (
            ("same effective user", [first], exception, True),
            ("both networks together", [{**first, "network": "tcp"}, {**first, "network": "udp"}], exception, True),
            ("user list includes office", [{**first, "User": ["staff", "office"]}], exception, True),
            ("user list covered jointly", [first, {**first, "User": "staff"}], {**exception, "USER": "staff,office"}, True),
            ("one unclaimed user", [first], {**exception, "USER": ["staff", "office"]}, False),
            ("same regexp", [{**first, "User": "regexp:^office$"}], {**exception, "USER": "regexp:^office$"}, True),
            ("unproved regexp overlap", [{**first, "User": "regexp:^office$"}], exception, False),
            ("case-sensitive user", [{**first, "User": "OFFICE"}], exception, False),
            ("all ports blocked for office", [{"user": ["office"], "outboundTag": "blocked"}], exception, True),
            ("all office destinations blocked", [{"user": ["office"], "outboundTag": "blocked"}],
             {**exception, "domain": ["full:office.example"]}, True),
            ("block for other user", [{"user": ["staff"], "outboundTag": "blocked"}], exception, False),
            ("different user", [{**first, "User": "staff"}], exception, False),
            ("only TCP covered", [{**first, "network": "tcp"}], exception, False),
            ("different port", [{**first, "Port": "440-442,444-450"}], exception, False),
            ("merged attrs", [{**first, "attrs": {"A": "x"}, "Attrs": {"b": "Y"}}],
             {**exception, "attrs": {"b": "Y", "A": "x"}}, True),
            ("different attrs keys", [{**first, "attrs": {"A": "x"}}], {**exception, "attrs": {"a": "x"}}, False),
            ("same source ports", [{**first, "SourcePort": "100-101"}], {**exception, "sourcePort": "100,101"}, True),
            ("different source ports", [{**first, "SourcePort": "100"}], {**exception, "sourcePort": "101"}, False),
        ):
            with self.subTest(label=label), Sandbox() as box, runtime(box):
                config = config_with_office_clients(box)
                rules = config["routing"]["rules"]
                index = next(i for i, rule in enumerate(rules) if rule.get("outboundTag") == "geoip-warning-RU")
                rules[index:index] = [*earlier, marker_exception, office]
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                calls = list(box.processes.calls)

                result = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

                if intercepted:
                    self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                    target = earlier[0]["outboundTag"]
                    self.assertIn(f"TCP -> outbound {target} / outbound bypass-office, "
                                  f"UDP -> outbound {target} / outbound bypass-office", result.stderr)
                    self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                      box.db_rows("bypass_routes")), original)
                    self.assertEqual(box.processes.calls, calls)
                else:
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    saved = box.config()["routing"]["rules"]
                    self.assertEqual([rule for rule in saved if rule in rules], rules)
                    with database.session() as connection:
                        self.assertTrue(sqlite_bypass.get_route(connection, "bypass-edge")["enabled"])

    def test_effective_user_grant_precedes_a_regional_block_with_or_without_a_shadowed_marker(self) -> None:
        grant = {"User": ["office"], "outboundTag": "bypass-office"}
        block = {"ip": ["geoip:ru", "geoip:de"], "outboundTag": "blocked"}
        exception = {"ip": ["geoip:ru"], "user": ["office"], "port": 443, "outboundTag": "geoip-warning-RU"}
        port_block = {"USER": "office", "network": "tcp", "port": "443", "outboundTag": "blocked"}
        both = "TCP -> outbound bypass-office / outbound blocked, UDP -> outbound bypass-office / outbound blocked"
        for label, policies, conflict in (
            ("grant first", [grant, block], both),
            ("unreachable exception", [grant, exception, block], both),
            ("block only", [block], ""),
            ("regional block first", [block, grant], ""),
            ("same user blocked first", [{"user": "office", "outboundTag": "blocked"}, grant, block], ""),
            ("same ports already closed", [port_block, {**grant, "Network": "tcp", "Port": 443}, block], ""),
            ("one TCP port still granted", [port_block, {**grant, "Network": "tcp", "Port": "443-444"}, block],
             "TCP -> outbound blocked / outbound bypass-office, UDP -> outbound blocked"),
            ("same port open on UDP", [port_block, {**grant, "Port": 443}, block],
             "TCP -> outbound blocked, UDP -> outbound bypass-office / outbound blocked"),
            ("grant limited to other countries", [{**grant, "ip": ["geoip:de", "geoip:fr"]}, block], ""),
            ("unverified destination", [{**grant, "domain": ["full:office.example"]}, block], ""),
            ("unverified user pattern", [{**grant, "User": "regexp:^office$"}, block], ""),
            ("possibly blocked user", [{"user": "regexp:^office$", "outboundTag": "blocked"}, grant, block], ""),
        ):
            with self.subTest(label=label), Sandbox() as box, runtime(box):
                config = config_with_office_clients(box)
                rules = config["routing"]["rules"]
                index = next(i for i, rule in enumerate(rules) if rule.get("outboundTag") == "geoip-warning-RU")
                rules[index:index] = policies
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                calls = list(box.processes.calls)

                result = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

                if conflict:
                    self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                    self.assertIn(conflict, result.stderr)
                    self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                      box.db_rows("bypass_routes")), original)
                    self.assertEqual(box.processes.calls, calls)
                else:
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    saved = box.config()["routing"]["rules"]
                    self.assertEqual([rule for rule in saved if rule in rules], rules)
                    with database.session() as connection:
                        self.assertTrue(sqlite_bypass.get_route(connection, "bypass-edge")["enabled"])

    def test_bypass_uses_the_named_outbound_protocol_for_regional_blocks(self) -> None:
        for label, fields, global_rule, reject in (
            ("explicit blackhole", {"protocol": "blackhole"}, False, False),
            ("imported protocol", {"protocol": "freedom", "Protocol": "BlackHole", "PROTOCOL": None}, False, False),
            ("block alias", {"Protocol": "block"}, False, False),
            ("global blackhole", {"Protocol": "blackhole"}, True, False),
            ("same tag serves traffic", {"protocol": "blackhole", "Protocol": "freedom"}, False, True),
        ):
            with self.subTest(label=label), Sandbox() as box, runtime(box):
                config = config_with_office_clients(box)
                drop = {"tag": "office-drop", **fields}
                config["outbounds"].append(drop)
                rules = config["routing"]["rules"]
                marker = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-RU")
                office = {"network": "tcp,udp"} if global_rule else {"User": ["office"]}
                office["outboundTag"] = drop["tag"]
                blocked = {"ip": ["geoip:ru", "geoip:de"], "outboundTag": "blocked"}
                index = rules.index(marker)
                rules[index:index] = [office, blocked]
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                calls = list(box.processes.calls)

                result = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

                if reject:
                    self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                    self.assertIn("TCP -> outbound office-drop / outbound blocked, "
                                  "UDP -> outbound office-drop / outbound blocked", result.stderr)
                    self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                      box.db_rows("bypass_routes")), original)
                    self.assertEqual(box.processes.calls, calls)
                else:
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    saved = box.config()
                    self.assertIn(drop, saved["outbounds"])
                    self.assertEqual([rule for rule in saved["routing"]["rules"] if rule in rules], rules)
                    with database.session() as connection:
                        self.assertTrue(sqlite_bypass.get_route(connection, "bypass-edge")["enabled"])

    def test_bypass_checks_every_possible_balancer_outbound_before_classifying_a_block(self) -> None:
        for label, selectors, strategy, fallback, global_rule, reject in (
            ("only blackhole", ["office-drop"], "random", "", False, False),
            ("only freedom", ["direct"], "random", "", False, True),
            ("mixed selector", ["office-"], "random", "", False, True),
            ("explicit freedom fallback", ["office-drop"], "leastPing", "direct", False, True),
            ("physical freedom default", ["office-drop"], "leastPing", "", False, True),
            ("explicit blackhole fallback", ["office-drop"], "leastPing", "office-drop", False, False),
            ("only fallback resolves", ["absent"], "random", "office-drop", False, False),
            ("operator's full block", ["office-drop"], "random", "", True, False),
        ):
            with self.subTest(label=label), Sandbox() as box, runtime(box):
                config = config_with_office_clients(box)
                config["outbounds"].extend([{"tag": "office-drop", "Protocol": "blackhole"},
                                            {"tag": "office-policy", "protocol": "freedom"}])
                balancer = {"tag": "office-policy", "Selector": selectors, "strategy": {"type": strategy}}
                if fallback:
                    balancer["FallbackTag"] = fallback
                config["routing"]["balancers"] = [balancer]
                rules = config["routing"]["rules"]
                marker = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-RU")
                office = {"network": "tcp,udp"} if global_rule else {"user": ["office"]}
                office["balancerTag"] = "office-policy"
                blocked = {"ip": ["geoip:ru", "geoip:de"], "outboundTag": "blocked"}
                index = rules.index(marker)
                rules[index:index] = [office, blocked]
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                calls = list(box.processes.calls)

                result = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

                if reject:
                    self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                    self.assertIn("TCP -> balancer office-policy / outbound blocked, "
                                  "UDP -> balancer office-policy / outbound blocked", result.stderr)
                    self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                      box.db_rows("bypass_routes")), original)
                    self.assertEqual(box.processes.calls, calls)
                else:
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    saved = box.config()["routing"]
                    self.assertEqual(saved["balancers"], [balancer])
                    self.assertEqual([rule for rule in saved["rules"] if rule in rules], rules)
                    with database.session() as connection:
                        self.assertTrue(sqlite_bypass.get_route(connection, "bypass-edge")["enabled"])

    def test_empty_selector_prefix_keeps_all_outbounds_when_enabling_bypass(self) -> None:
        for selector, conflict in (("", True), ([""], True), (None, False), ([], False)):
            with self.subTest(selector=selector), Sandbox() as box, runtime(box):
                config = config_with_office_clients(box)
                bypass_config.upsert_bypass_outbound(config, bypass_outbound("edge"))
                config["routing"]["balancers"] = [{"tag": "office", "selector": selector, "fallbackTag": "blocked"}]
                rules = config["routing"]["rules"]
                slot = next(i for i, rule in enumerate(rules) if rule.get("outboundTag") == "geoip-warning-RU")
                office = {"user": ["office"], "balancerTag": "office"}
                blocked = {"ip": ["geoip:ru", "geoip:de"], "outboundTag": "blocked"}
                rules[slot:slot] = [office, blocked]
                box.paths.config.write_text(json.dumps(config))
                files = box.paths.config.read_bytes(), box.paths.server_env.read_bytes()
                rows = box.db_rows("bypass_routes")
                calls = list(box.processes.calls)

                for action in ("add", "enable"):
                    with self.subTest(action=action):
                        result = box.run_cli("bypass", action, "edge", "--region", "RU",
                                             stdin=VLESS_LINK if action == "add" else "")
                        if conflict:
                            self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                            self.assertIn("TCP -> balancer office / outbound blocked, "
                                          "UDP -> balancer office / outbound blocked", result.stderr)
                            self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes()), files)
                            self.assertEqual(box.db_rows("bypass_routes"), rows)
                            self.assertEqual(box.processes.calls, calls)
                        else:
                            self.assertEqual(result.exit_code, 0, result.stderr)
                            self.assertEqual([r for r in box.config()["routing"]["rules"] if r in rules], rules)

    def test_restoring_ordinary_warning_distinguishes_empty_prefix_from_no_selector(self) -> None:
        for fields, ambiguous in (({"selector": ""}, True), ({"selector": [""]}, True),
                                  ({"selector": []}, False), ({"selector": None}, False), ({}, False)):
            with self.subTest(fields=fields):
                config = base_config()
                config["routing"]["rules"][-1] = {"network": "tcp,udp", "balancerTag": "office"}
                config["routing"]["balancers"] = [{"tag": "office", **fields}]
                bypass_config.upsert_bypass_outbound(config, bypass_outbound("edge"))
                bypass_config.apply_bypass_route(config, "bypass-edge", "RU")
                env = {"ACTIVITY_XRAY_GEOIP_WARNING_CODE": "RU"}

                if ambiguous:
                    with self.assertRaisesRegex(ValueError, "Cannot choose a fixed outbound for geoip-warning-RU"):
                        bypass_config.disable_bypass_route(config, "bypass-edge", "RU", env_values=env)
                else:
                    bypass_config.disable_bypass_route(config, "bypass-edge", "RU", env_values=env)
                marker = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
                expected = bypass_config.outbound_by_tag(config, "bypass-edge" if ambiguous else "direct")
                self.assertTrue(bypass_config.outbounds_equivalent(marker, expected))

    def test_bypass_add_and_enable_follow_terminal_policy_of_freedom_chain(self) -> None:
        for label, scope, terminal_protocol, first_link in (
            ("all traffic, proxy", {"network": "tcp,udp"}, "blackhole", {"proxySettings": {"tag": "office-relay"}}),
            ("one user, dialer", {"User": ["office"]}, "blackhole",
             {"StreamSettings": {"Sockopt": {"DialerProxy": "office-relay", "dialerProxy": None}}}),
            ("all traffic, open", {"network": "tcp,udp"}, "freedom", {"proxySettings": {"tag": "office-relay"}}),
            ("one user, open", {"User": ["office"]}, "freedom", {"proxySettings": {"tag": "office-relay"}}),
        ):
            for action in ("add", "enable"):
                with self.subTest(label=label, action=action), Sandbox() as box, runtime(box):
                    config = config_with_office_clients(box)
                    if action == "enable":
                        bypass_config.upsert_bypass_outbound(config, bypass_outbound("edge"))
                    chain = [
                        {"tag": "office-egress", "protocol": "freedom", **first_link},
                        {"tag": "office-relay", "Protocol": "direct", "settings": {"Redirect": "192.0.2.5:8443"},
                         "proxySettings": {"Tag": "office-policy"}, "ProxySettings": {"Tag": None}},
                        {"tag": "office-policy", "Protocol": terminal_protocol},
                    ]
                    config["outbounds"].extend(chain)
                    rules = config["routing"]["rules"]
                    marker = next(item for item in rules if item.get("outboundTag") == "geoip-warning-RU")
                    policy = {**scope, "outboundTag": "office-egress"}
                    blocked = {"ip": ["geoip:ru", "geoip:de"], "outboundTag": "blocked"}
                    slot = rules.index(marker)
                    if action == "add":
                        rules.remove(marker)
                    rules[slot:slot] = [policy, blocked]
                    box.paths.config.write_text(json.dumps(config))
                    original = box.paths.config.read_bytes(), box.paths.server_env.read_bytes(), box.db_rows("bypass_routes")
                    calls = list(box.processes.calls)

                    result = box.run_cli("bypass", action, "edge", "--region", "RU",
                                         stdin=VLESS_LINK if action == "add" else "")

                    if terminal_protocol == "freedom" and "User" in scope:
                        self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
                        self.assertIn("TCP -> outbound office-egress / outbound blocked, "
                                      "UDP -> outbound office-egress / outbound blocked", result.stderr)
                        self.assertEqual((box.paths.config.read_bytes(), box.paths.server_env.read_bytes(),
                                          box.db_rows("bypass_routes")), original)
                        self.assertEqual(box.processes.calls, calls)
                    else:
                        self.assertEqual(result.exit_code, 0, result.stderr)
                        saved = box.config()
                        self.assertTrue(all(node in saved["outbounds"] for node in chain))
                        order = [item for item in saved["routing"]["rules"] if item in (policy, blocked, marker)]
                        self.assertEqual(order, [policy, blocked, marker] if terminal_protocol == "blackhole"
                                         else [marker, policy, blocked])
                        with database.session() as connection:
                            self.assertTrue(sqlite_bypass.get_route(connection, "bypass-edge")["enabled"])

    def test_global_client_balancer_block_has_priority_over_new_marker(self) -> None:
        config = base_config()
        balancer = {"tag": "client-route-policy", "selector": ["office-egress"]}
        config["routing"]["balancers"] = [balancer]
        config["outbounds"].append({"tag": "office-egress", "protocol": "freedom", "proxySettings": {"tag": "blocked"}})
        user = {"user": ["office"], "balancerTag": "client-route-office"}
        policy = {"network": "tcp,udp", "balancerTag": balancer["tag"]}
        config["routing"]["rules"] = [user, policy]

        bypass_config.ensure_geoip_warning_rule(config, "RU")
        bypass_config.ensure_geoip_warning_rule(config, "RU")

        self.assertEqual(config["routing"]["rules"], [
            user, policy, {"type": "field", "ip": ["geoip:ru"], "outboundTag": "geoip-warning-RU"},
        ])

    def test_only_an_unambiguous_request_path_confirms_a_terminal_block(self) -> None:
        entries = [
            {"tag": "drop", "protocol": "blackhole"},
            {"tag": "reset", "protocol": "freedom", "proxySettings": {"tag": "drop"}, "ProxySettings": None},
            {"tag": "missing", "protocol": "freedom", "proxySettings": {"tag": "absent"}},
            {"tag": "loop", "protocol": "freedom", "proxySettings": {"tag": "loop"}},
            {"tag": "split", "protocol": "direct", "proxySettings": {"tag": "drop"},
             "streamSettings": {"sockopt": {"dialerProxy": "direct"}}},
            {"tag": "download", "protocol": "direct", "streamSettings": {"network": "xhttp", "xhttpSettings": {
                "downloadSettings": {"sockopt": {"dialerProxy": "drop"}},
            }}},
            {"tag": "upstream", "protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "drop"}}},
            {"tag": "invalid", "protocol": "direct", "settings": {"redirect": 1}, "proxySettings": {"tag": "drop"}},
        ]
        relay = {"tag": "relay", "protocol": "freedom", "proxySettings": {"tag": "drop"}}
        hops = [{"tag": f"hop-{i}", "protocol": "freedom", "proxySettings": {"tag": f"hop-{i + 1}"}}
                for i in range(1200)]
        hops[-1]["proxySettings"]["tag"] = "relay"
        index = bypass_config.RoutingTargetIndex({"outbounds": [*entries, relay, *hops]})
        for node in entries[1:]:
            with self.subTest(tag=node["tag"]):
                self.assertFalse(index.blocks(("outbound", node["tag"])))
        self.assertTrue(index.blocks(("outbound", "relay")))
        self.assertTrue(index.blocks(("outbound", "hop-0")))

    def test_split_routing_inserts_before_direct_and_retains_a_later_multiregion_rule(self) -> None:
        with Sandbox() as box, runtime(box):
            config = box.config()
            bypass_config.upsert_bypass_outbound(config, bypass_outbound("office"))
            config["Routing"] = {"DomainStrategy": "AsIs"}
            rules = config["routing"]["rules"]
            original = rules.copy()
            blocklist = {"domain": ["full:denied.example"], "outboundTag": "blocked"}
            partial = {"ip": ["geoip:ru", "geoip:de"], "User": ["office"], "outboundTag": "bypass-office"}
            direct = {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
            rules.extend([blocklist, partial, direct])
            box.paths.config.write_text(json.dumps(config))

            added = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=VLESS_LINK)

            self.assertEqual(added.exit_code, 0, added.stderr)
            saved = box.config()
            rules = saved["routing"]["rules"]
            self.assertEqual(saved["Routing"], {"DomainStrategy": "IPOnDemand"})
            marker = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-RU")
            self.assertEqual(marker["ip"], ["geoip:ru"])
            self.assertEqual([rule for rule in rules if rule in original], original)
            for earlier in [*original, blocklist, partial]:
                self.assertLess(rules.index(earlier), rules.index(marker))
            self.assertLess(rules.index(marker), rules.index(direct))
            office = {"IP": ["geoip:ru", "geoip:de"], "OutboundTag": "bypass-office"}
            rules.insert(rules.index(marker) + 1, office)
            box.paths.config.write_text(json.dumps(saved))

            enabled = box.run_cli("bypass", "enable", "edge")

            self.assertEqual(enabled.exit_code, 0, enabled.stderr)
            self.assertEqual(box.config()["routing"]["rules"], rules)
            self.assertLess(rules.index(office), rules.index(direct))
            with database.session() as connection:
                self.assertTrue(sqlite_bypass.get_route(connection, "bypass-edge")["enabled"])

    def test_sync_geoip_warning_outbounds_preserves_bypass_marker(self) -> None:
        config = base_config()
        bypass_config.upsert_bypass_outbound(config, bypass_outbound("ru"))
        bypass_config.apply_bypass_route(config, "bypass-ru", "RU")
        config["routing"]["rules"][-1]["outboundTag"] = "direct"

        bypass_config.sync_geoip_warning_outbounds(config)

        self.assertTrue(
            bypass_config.outbounds_equivalent(
                bypass_config.outbound_by_tag(config, "geoip-warning-RU"),
                bypass_config.outbound_by_tag(config, "bypass-ru"),
            )
        )

    def test_test_inbounds_include_forced_and_routing_checks(self) -> None:
        config = base_config()

        bypass.add_test_inbounds(config, "bypass-ru")

        inbounds = {item["tag"]: item for item in config["inbounds"]}
        self.assertEqual(inbounds[bypass.TEST_INBOUND_TAG]["port"], bypass.TEST_SOCKS_PORT)
        self.assertEqual(inbounds[bypass.ROUTE_TEST_INBOUND_TAG]["port"], bypass.ROUTE_TEST_SOCKS_PORT)
        forced_rules = [
            rule
            for rule in config["routing"]["rules"]
            if bypass.TEST_INBOUND_TAG in bypass_config.rule_values(rule, "inboundTag")
        ]
        route_rules = [
            rule
            for rule in config["routing"]["rules"]
            if bypass.ROUTE_TEST_INBOUND_TAG in bypass_config.rule_values(rule, "inboundTag")
        ]
        self.assertEqual(forced_rules[0]["outboundTag"], "bypass-ru")
        self.assertEqual(route_rules, [])

    def test_test_inbounds_reject_existing_port_conflict(self) -> None:
        with Sandbox() as box:
            config = box.config()
            bypass_config.upsert_bypass_outbound(config, bypass_outbound("ru"))
            config["inbounds"].append({
                "tag": "existing-socks",
                "listen": "127.0.0.1",
                "port": bypass.ROUTE_TEST_SOCKS_PORT,
                "protocol": "socks",
            })
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            result = box.run_cli("bypass", "test", "ru")

            self.assertEqual(result.exit_code, 1)
            self.assertIn("Temporary SOCKS port conflict: existing-socks:18109", result.stderr)
            self.assertEqual(box.paths.config.read_bytes(), original)
            self.assertEqual(box.processes.calls, [])

    def test_route_split_matches_configured_target_and_test_inbound(self) -> None:
        with Sandbox() as box:
            box.paths.access_log.write_text(
                "2026/06/26 14:22:32 accepted tcp:bank.kz:443 [bypass-route-test-socks -> blocked]\n"
            )

            def fake_curl(argv, **_kwargs):
                url = argv[-1]
                destinations = {
                    "https://bank.kz/": ("BANK.KZ", "geoip-warning-KZ"),
                    "https://example.com/": ("example.com", "cascade-main"),
                }
                host, outbound = destinations[url]
                source = "2026/06/26 14:22:33 from tcp:127.0.0.1:35454"
                with box.paths.access_log.open("a") as log:
                    log.write(
                        f"{source} accepted tcp:{host}:4430 [bypass-route-test-socks -> blocked]\n"
                        f"{source} accepted tcp:other.example:443 [bypass-route-test-socks -> blocked]\n"
                        f"{source} accepted tcp:{host}:443 [other-bypass-route-test-socks -> blocked]\n"
                        f"{source} rejected tcp:{host}:443 [bypass-route-test-socks -> blocked]\n"
                        f"{source} accepted udp:{host}:443 [bypass-route-test-socks -> blocked]\n"
                        f"{source} accepted tcp:{host}:443 [bypass-route-test-socks -> {outbound}]\n"
                    )
                return box.processes.ok("200")

            box.processes.script_program("curl", fake_curl)
            config = box.config()
            bypass_config.upsert_bypass_outbound(config, bypass_outbound("kz"))
            bypass_config.apply_bypass_route(config, "bypass-kz", "KZ")
            self.assertTrue(bypass.test_route_split(
                "KZ", "https://bank.kz/", io.StringIO().write, config=config, routes={}, tag="bypass-kz",
            ))

        calls = [argv[-1] for argv in box.processes.calls if argv[0] == "curl"]
        self.assertIn("https://bank.kz/", calls)
        self.assertIn(bypass.DEFAULT_FOREIGN_ROUTE_TEST_URL, calls)
        self.assertNotIn("https://ya.ru/", calls)

    def test_route_split_checks_default_foreign_outbound(self) -> None:
        ipv6_url = "https://[2001:db8::1]/"
        expanded_url = "https://[2001:0db8:0000:0000:0000:0000:0000:0001]/"
        for target_url, foreign_outbound, ok, expected in (
            (ipv6_url, "direct", True, "OK route FOREIGN https://example.com/ -> direct; HTTP 200"),
            (expanded_url, "direct", True, "OK route FOREIGN https://example.com/ -> direct; HTTP 200"),
            (ipv6_url, "bypass-ru", False, "FAIL route FOREIGN https://example.com/ -> unexpected bypass route: bypass-ru; 200"),
            (ipv6_url, "geoip-warning-RU", False,
             "FAIL route FOREIGN https://example.com/ -> unexpected bypass route: geoip-warning-RU; 200"),
            (ipv6_url, "", False, "FAIL route FOREIGN https://example.com/ -> no access.log route; 200"),
        ):
            with self.subTest(target_url=target_url, foreign_outbound=foreign_outbound), Sandbox() as box:
                def fake_curl(argv, **_kwargs):
                    if argv[-1] == bypass.DEFAULT_FOREIGN_ROUTE_TEST_URL:
                        host, outbound = "example.com", foreign_outbound
                    else:
                        host, outbound = "[2001:db8::1]", "geoip-warning-RU"
                    if outbound:
                        with box.paths.access_log.open("a") as log:
                            log.write(
                                f"2026/06/26 14:22:33 accepted tcp:{host}:443 "
                                f"[bypass-route-test-socks >> {outbound}]\n"
                            )
                    return box.processes.ok("200")

                box.processes.script_program("curl", fake_curl)
                messages = []
                config = box.config()
                bypass_config.upsert_bypass_outbound(config, bypass_outbound("ru"))
                bypass_config.apply_bypass_route(config, "bypass-ru", "RU")
                with (
                    mock.patch.object(bypass.time, "monotonic", side_effect=range(100)),
                    mock.patch.object(bypass.time, "sleep"),
                ):
                    result = bypass.test_route_split(
                        "RU", target_url, messages.append, config=config, routes={}, tag="bypass-ru",
                    )
                self.assertIs(result, ok)
                self.assertIn(f"OK route TARGET {target_url} -> geoip-warning-RU; HTTP 200", messages)
                self.assertIn(expected, messages)

    def test_target_distinguishes_legacy_bypass_from_ordinary_warning_and_other_owner(self) -> None:
        for state, checks_split, code in (
            ("missing", True, 0),
            ("incomplete", True, 0),
            ("restored", True, 0),
            ("ordinary", False, 0),
            ("ordinary VNext", False, 0),
            ("ordinary flat", False, 0),
            ("ordinary opaque", False, 0),
            ("ordinary repeated array", False, 0),
            ("same region owner", False, 0),
            ("different region owner", False, 0),
            ("two tags, selected disabled", False, 0),
            ("two tags, missing rows", False, 0),
            ("two tags, region missing", False, 0),
            ("two tags, selected owner", True, 0),
            ("imported alias, selected disabled", False, 0),
            ("imported alias, nested fields", False, 0),
            ("imported alias, environment address", False, 0),
            ("imported alias, different server", True, 0),
            ("legacy same UUID", False, 0),
            ("legacy different UUID", True, 0),
            ("legacy flat same UUID", False, 0),
            ("legacy flat different UUID", True, 0),
            ("enabled drift", True, 1),
        ):
            with self.subTest(state=state), Sandbox() as box, runtime(box):
                config = box.config()
                selected = bypass_outbound("ru")
                if state.startswith(("ordinary ", "legacy ")):
                    selected["settings"]["vnext"][0]["users"][0]["id"] = "abcdef01-abcd-4321-afe1-abcdef012345"
                bypass_config.upsert_bypass_outbound(config, selected)
                bypass_config.apply_bypass_route(config, "bypass-ru", "RU")
                if state.startswith("ordinary"):
                    ordinary = bypass_config.clone_outbound_with_tag(selected, "cascade-main")
                    config["outbounds"].append(ordinary)
                    cascade.append_catchall_route(config, "cascade-main")
                    bypass_config.ensure_geoip_warning_outbound(config, "RU", ordinary)
                    server = ordinary["settings"]["vnext"][0]
                    user = server["users"][0]
                    if state.endswith("VNext"):
                        ordinary["Settings"] = {"VNext": [{"Address": server["address"], "Port": server["port"],
                                                           "Users": [{"Id": user["id"].upper(), "Encryption": "none"}]}]}
                        del ordinary["settings"]
                    elif state.endswith("flat"):
                        ordinary["settings"] = {"Address": server["address"], "Port": server["port"], **user}
                    elif state.endswith("opaque"):
                        ordinary["streamSettings"]["Security"] = ordinary["streamSettings"].pop("security")
                    elif state.endswith("repeated array"):
                        ordinary["settings"]["VNext"] = [{"Port": server["port"]}]
                    values = box.env()
                    values["ACTIVITY_XRAY_GEOIP_WARNING_CODE"] = "RU"
                    settings.write_env(values)
                owner_region = {"same region owner": "RU", "different region owner": "FR"}.get(state)
                if owner_region:
                    bypass_config.upsert_bypass_outbound(config, bypass_outbound("owner"))
                    if owner_region != "RU":
                        bypass_config.remove_geoip_warning_route(config, "RU")
                    bypass_config.apply_bypass_route(config, "bypass-owner", owner_region)
                if state == "enabled drift":
                    bypass_config.ensure_geoip_warning_outbound(config, "RU", bypass_config.outbound_by_tag(config, "direct"))
                if state.startswith(("two tags", "imported alias", "legacy ")):
                    other = bypass_config.clone_outbound_with_tag(selected, "bypass-unrecorded")
                    bypass_config.upsert_bypass_outbound(config, other)
                    if state.startswith("legacy "):
                        server = other["settings"]["vnext"][0]
                        user = server["users"][0]
                        new_id = "fedcba98-abcd-4321-afe1-abcdef012345" if "different" in state else user["id"]
                        if "flat" in state:
                            # При явном Address Xray берёт плоскую учётную запись вместо VNext.
                            other["settings"].update(Address=server["address"], Port=server["port"],
                                                     Id=new_id.upper(), Encryption="none")
                        else:
                            user.update(Id=new_id.upper().replace("-", ""), ID=None)
                        if state == "legacy different UUID":
                            marker = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
                            source = selected["settings"]["vnext"][0]
                            marker["settings"] = {"VNext": [{"Address": source["address"], "Port": 443, "PORT": None,
                                                              "Users": [{"Id": source["users"][0]["id"].upper(),
                                                                         "Encryption": "none", "Flow": ""}]}]}
                    else:
                        bypass_config.apply_bypass_route(config, "bypass-unrecorded", "RU")
                    if state.startswith("imported alias"):
                        other = bypass_config.bypass_outbound(config, "bypass-unrecorded")
                        other["Tag"] = other.pop("tag")
                        other["Protocol"] = other.pop("protocol")
                        server = other["settings"]["vnext"][0]
                        if state.endswith("nested fields"):
                            other.pop("settings")
                            other["Settings"] = {"VNext": [{key.capitalize(): value for key, value in server.items()}]}
                        elif state.endswith("environment address"):
                            server["address"] = "env:OFFICE_PEER"
                        elif state.endswith("different server"):
                            server["port"] = 8443
                box.paths.config.write_text(json.dumps(config))
                with database.write_session() as connection:
                    if state not in ("missing", "two tags, missing rows") and not state.startswith("legacy "):
                        sqlite_bypass.upsert_route(connection, "bypass-ru", {
                            "regionCode": "" if state in ("incomplete", "two tags, region missing") else "RU",
                            "enabled": state in ("enabled drift", "two tags, selected owner"),
                        })
                    if owner_region:
                        sqlite_bypass.upsert_route(connection, "bypass-owner", {"regionCode": owner_region, "enabled": True})

                def fake_curl(argv, **_kwargs):
                    url = argv[-1]
                    if url in bypass.FORCED_TEST_URLS:
                        return box.processes.ok("192.0.2.10")
                    host, tag = ("target.example", "geoip-warning-RU") if "target" in url else ("example.com", "direct")
                    with access_log(box).open("a") as log:
                        log.write(f"2026/06/26 14:22:33 accepted tcp:{host}:443 [bypass-route-test-socks -> {tag}]\n")
                    return box.processes.ok("200")

                box.processes.script_program("curl", fake_curl)
                original = box.paths.config.read_bytes()
                routes = box.db_rows("bypass_routes")
                result = box.run_cli("bypass", "test", "ru", "--test-target", "https://target.example/")
                self.assertEqual(result.exit_code, code, result.stdout + result.stderr)
                if not checks_split:
                    self.assertIn("Route split test skipped", result.stdout)
                    self.assertNotIn("route TARGET", result.stdout)
                    self.assertEqual([argv[-1] for argv in box.processes.calls if argv[0] == "curl"], bypass.FORCED_TEST_URLS)
                elif code:
                    self.assertIn(
                        "FAIL route TARGET https://target.example/ -> unverified bypass route: geoip-warning-RU",
                        result.stdout,
                    )
                else:
                    self.assertIn("OK route TARGET https://target.example/ -> geoip-warning-RU", result.stdout)
                self.assertEqual(box.paths.config.read_bytes(), original)
                self.assertEqual(box.db_rows("bypass_routes"), routes)

    def test_diagnostic_clone_preserves_user_map_keys_and_nested_settings(self) -> None:
        selected = bypass_outbound("ru")
        selected["streamSettings"] = {"network": "ws", "wsSettings": {"headers": {"X-Office": "north"}}}
        marker = {"Tag": "geoip-warning-RU", "Protocol": "vless",
                  "Settings": selected["settings"], "StreamSettings": selected["streamSettings"]}
        self.assertTrue(bypass_config.diagnostic_outbounds_equivalent(selected, marker))
        for headers in ({"x-office": "north"}, {"X-Office": "south"}):
            with self.subTest(headers=headers):
                changed = {**marker, "StreamSettings": {"network": "ws", "wsSettings": {"headers": headers}}}
                self.assertFalse(bypass_config.diagnostic_outbounds_equivalent(selected, changed))
        server = selected["settings"]["vnext"][0]
        changed = {**marker, "Settings": {"vnext": [{**server, "port": 8443}]}}
        self.assertFalse(bypass_config.diagnostic_outbounds_equivalent(selected, changed))

    def test_foreign_imported_vless_marker_uses_confirmed_owner_before_ordinary_copy(self) -> None:
        config = base_config()
        source = bypass_outbound("office")
        ordinary = bypass_config.clone_outbound_with_tag(source, "cascade-main")
        marker = bypass_config.clone_outbound_with_tag(source, "geoip-warning-US")
        marker["settings"]["VNext"] = marker["settings"].pop("vnext")
        config["outbounds"] = [ordinary, source, marker]
        record = {"tag": "bypass-office", "regionCode": "US", "enabled": True}
        for routes, expected in (({"bypass-office": record}, bypass_config.ForeignRoute.BYPASS),
                                 ({}, bypass_config.ForeignRoute.ORDINARY)):
            with self.subTest(routes=routes):
                self.assertIs(bypass_config.classify_foreign_route(
                    config, routes, "geoip-warning-US", "geoip-warning-RU", "US", ("example.com", 443),
                ), expected)

    def test_normalize_test_target_accepts_domain_ip_and_url(self) -> None:
        self.assertEqual(bypass.normalize_test_target("ya.ru"), "https://ya.ru/")
        self.assertEqual(bypass.normalize_test_target("http://192.0.2.10:8080/check"), "http://192.0.2.10:8080/check")
        with self.assertRaises(ValueError):
            bypass.normalize_test_target("example.com:bad")

    def test_unresolved_foreign_marker_proxy_path_is_unverified(self) -> None:
        """159-R07: разрывы, циклы и транспорт VLESS не подтверждают прямой выход запроса."""
        config = base_config()
        marker_tag = "geoip-warning-US"
        destination = ("example.com", 443)
        upstream, _ = outbound_links.parse_vless_outbound(VLESS_LINK, "office-upstream")
        upstream["settings"]["vnext"][0]["address"] = "office.example"
        upstream["streamSettings"]["sockopt"] = {"dialerProxy": "direct"}
        config["outbounds"].extend([
            bypass_outbound("edge"),
            {"tag": "loop", "protocol": "freedom", "proxySettings": {"tag": marker_tag}},
        ])
        for options in (
            {"proxySettings": {"tag": "bypass-missing"}},
            {"proxySettings": {"tag": "loop"}},
            {"proxySettings": {"tag": "bypass-edge"}, "streamSettings": {"sockopt": {"dialerProxy": "direct"}}},
            {"settings": {"redirect": "192.0.2.1:443"}, "streamSettings": {"sockopt": {"dialerProxy": "direct"}}},
        ):
            with self.subTest(options=options):
                candidate = {**config, "outbounds": [
                    *config["outbounds"], {"tag": marker_tag, "protocol": "freedom", **options},
                ]}
                self.assertEqual(
                    bypass_config.classify_foreign_route(candidate, {}, marker_tag, "geoip-warning-RU", "", destination),
                    bypass_config.ForeignRoute.UNVERIFIED_WARNING,
                )
        # У неатрибутированной копии VLESS dialerProxy соединяется с peer, а не с исходной целью.
        config["outbounds"].append({**upstream, "tag": marker_tag})
        self.assertEqual(
            bypass_config.classify_foreign_route(config, {}, marker_tag, "geoip-warning-RU", "", destination),
            bypass_config.ForeignRoute.UNVERIFIED_WARNING,
        )
        config["outbounds"].append({
            "tag": "regional-relay", "protocol": "freedom", "proxySettings": {"tag": "bypass-missing"},
        })
        self.assertEqual(
            bypass_config.classify_foreign_route(config, {}, "regional-relay", "geoip-warning-RU", "", destination),
            bypass_config.ForeignRoute.UNVERIFIED_OUTBOUND,
        )

    def test_foreign_route_cannot_confirm_loopback_dispatch(self) -> None:
        config = base_config()
        config["outbounds"].extend([
            {"Tag": "relay", "protocol": "freedom", "ProxySettings": {"tag": "other", "Tag": "feed", "TAG": None}},
            bypass_outbound("edge"),
        ])
        config["routing"]["rules"].insert(1, {
            "type": "field", "inboundTag": ["regional"], "outboundTag": "bypass-edge",
        })
        for fields in (
            {"tag": "feed", "protocol": "loopback"},
            {"Tag": "feed", "Protocol": "loopback"},
            {"tag": "other", "Tag": "feed", "protocol": "freedom", "Protocol": "loopback"},
            {"tag": "feed", "Tag": None, "protocol": "Loopback", "Protocol": None},
            {"tag": "feed", "protocol": None},
            {"tag": "feed", "protocol": "unknown-protocol"},
        ):
            candidate = {**config, "outbounds": [
                *config["outbounds"], {**fields, "settings": {"inboundTag": "regional"}},
            ]}
            for outbound in ("feed", "relay"):
                with self.subTest(fields=fields, outbound=outbound):
                    self.assertIs(
                        bypass_config.classify_foreign_route(
                            candidate, {}, outbound, "geoip-warning-RU", "", ("example.com", 443),
                        ),
                        bypass_config.ForeignRoute.UNVERIFIED_OUTBOUND,
                    )
        self.assertIs(
            bypass_config.classify_foreign_route(config, {}, "old-log-tag", "geoip-warning-RU", "", ("example.com", 443)),
            bypass_config.ForeignRoute.ORDINARY,
        )

    def test_enable_does_not_treat_diagnostic_tag_lookup_as_managed_outbound(self) -> None:
        with Sandbox() as box:
            config = box.config()
            imported = bypass_outbound("imported")
            imported["Tag"] = imported.pop("tag")
            config["outbounds"].append(imported)
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            routes = box.db_rows("bypass_routes")

            result = box.run_cli("bypass", "enable", "imported", "--region", "RU")

            self.assertEqual(result.exit_code, 1, result.stdout + result.stderr)
            self.assertIn("Bypass outbound is not configured in Xray config: bypass-imported", result.stderr)
            self.assertEqual(box.paths.config.read_bytes(), original)
            self.assertEqual(box.db_rows("bypass_routes"), routes)
            self.assertEqual(box.processes.calls, [])

    def test_foreign_route_compares_effective_redirect_destination(self) -> None:
        verdict = bypass_config.ForeignRoute
        marker = "geoip-warning-US"
        for original, redirects, expected in (
            (("example.com", 443), [":0"], verdict.ORDINARY),
            (("example.com", 443), ["0.0.0.0:0", "[::]:443"], verdict.ORDINARY),
            (("example.com.", 443), ["EXAMPLE.COM:0"], verdict.ORDINARY),
            (("example.com", 443), [" example.com :443"], verdict.ORDINARY),
            (("example.com", 443), ["   :443"], verdict.UNVERIFIED_WARNING),
            (("example.com", 443), ["example.com: 443"], verdict.UNVERIFIED_WARNING),
            (("2001:db8::1", 443), ["[2001:0DB8:0000:0:0:0:0:1]:0"], verdict.ORDINARY),
            (("example.com", 443), ["other.example:8443", "EXAMPLE.COM.:0", ":443"], verdict.ORDINARY),
            (("example.com", 443), ["other.example:443", ":443"], verdict.UNVERIFIED_WARNING),
            (("example.com", 443), ["example.com:8443", "example.com:0"], verdict.UNVERIFIED_WARNING),
            (("example.com", 443), ["bad:port", "example.com:443"], verdict.UNVERIFIED_WARNING),
            (("example.com", 443), ["::1:443"], verdict.UNVERIFIED_WARNING),
            (("example.com", 443), ["example.com:65536"], verdict.UNVERIFIED_WARNING),
        ):
            with self.subTest(original=original, redirects=redirects):
                nodes = []
                for i, redirect in enumerate(redirects):
                    node = {
                        "tag": marker if i == 0 else f"relay-{i}", "protocol": "freedom", "settings": {"redirect": redirect},
                    }
                    if i + 1 < len(redirects):
                        node["proxySettings"] = {"tag": f"relay-{i + 1}"}
                    nodes.append(node)
                config = {"outbounds": nodes}
                self.assertEqual(
                    bypass_config.classify_foreign_route(config, {}, marker, "geoip-warning-RU", "", original), expected,
                )

    def test_foreign_direct_rejects_invalid_freedom_setting_types(self) -> None:
        for settings in (False, [], "", {"redirect": False}, {"redirect": 0}, {"redirect": []}):
            with self.subTest(settings=settings):
                config = {"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": settings}]}
                self.assertEqual(
                    bypass_config.classify_foreign_route(config, {}, "direct", "geoip-warning-RU", "", ("example.com", 443)),
                    bypass_config.ForeignRoute.UNVERIFIED_OUTBOUND,
                )

    def test_foreign_freedom_redirect_uses_effective_imported_field(self) -> None:
        verdict = bypass_config.ForeignRoute

        def classify(fields):
            config = {"outbounds": [{"Tag": "exit", "Protocol": "freedom", "Settings": fields}]}
            return bypass_config.classify_foreign_route(config, {}, "exit", "geoip-warning-RU", "", ("example.com", 443))

        for key in ("redirect", "Redirect", "REDIRECT"):
            for value, expected in (
                (":0", verdict.ORDINARY),
                ("example.com:0", verdict.ORDINARY),
                (":443", verdict.ORDINARY),
                ("other.example:0", verdict.UNVERIFIED_OUTBOUND),
                (":8443", verdict.UNVERIFIED_OUTBOUND),
            ):
                with self.subTest(key=key, value=value):
                    self.assertIs(classify({key: value}), expected)
        for fields, expected in (
            ({"redirect": ":443", "Redirect": ":8443"}, verdict.UNVERIFIED_OUTBOUND),
            ({"Redirect": ":8443", "redirect": ":443"}, verdict.ORDINARY),
            ({"redirect": "other.example:0", "Redirect": None}, verdict.UNVERIFIED_OUTBOUND),
            ({"Redirect": "other.example:0", "redirect": ""}, verdict.ORDINARY),
        ):
            with self.subTest(fields=fields):
                self.assertIs(classify(fields), expected)

    def configure_sandbox(self, box, config):
        config["api"] = box.config()["api"]
        config["inbounds"] = box.config()["inbounds"]
        config["routing"]["balancers"] = [{"tag": "client-route-alice", "selector": ["cascade-main"]}]
        box.paths.config.write_text(json.dumps(config))
        self.enterContext(running_xray(box))
        box.processes.script({
            (str(box.paths.xray_bin), "run", "-test", "-format", "json", "-config", str(box.paths.config.with_suffix(".tmp.json"))): box.processes.ok(),
            "systemctl stop xray": box.processes.ok(),
            "systemctl reset-failed xray": box.processes.ok(),
            "systemctl restart xray": box.processes.ok(),
            "systemctl show --property=ActiveState,SubState,NRestarts xray": box.processes.ok(
                "ActiveState=active\nSubState=running\nNRestarts=0\n"
            ),
        })

    def test_add_reads_vless_link_before_interactive_region_selection(self) -> None:
        events = []

        class Terminal(InteractiveInput):
            def readline(self, *args):
                events.append("link")
                return super().readline(*args)

        def answer(prompt):
            if prompt == "GeoIP region: ":
                events.append("region")
                return "1"
            self.assertIn("test target", prompt)
            events.append("target")
            return "ya.ru"

        with Sandbox() as box:
            self.configure_sandbox(box, base_config())
            with mock.patch("builtins.input", side_effect=answer):
                result = box.run_cli("bypass", "add", "ru", stdin=Terminal(VLESS_LINK))
            self.assertEqual(result.exit_code, 0, result.stderr)
            with database.session() as connection:
                record = sqlite_bypass.get_route(connection, "bypass-ru")
        self.assertEqual(events, ["link", "region", "target"])
        self.assertEqual(record["testTarget"], "https://ya.ru/")

    def test_enable_outbound_only_repairs_missing_metadata(self) -> None:
        with Sandbox() as box:
            config = base_config()
            bypass_config.upsert_bypass_outbound(config, bypass_outbound("ru"))
            self.configure_sandbox(box, config)
            result = box.run_cli("bypass", "enable", "ru", "--region", "RU", "--test-target", "ya.ru")
            self.assertEqual(result.exit_code, 0, result.stderr)
            config = json.loads(box.paths.config.read_text())
            with database.session() as connection:
                record = sqlite_bypass.get_route(connection, "bypass-ru")
        self.assertIsNotNone(record)
        self.assertEqual(record["regionCode"], "RU")
        self.assertEqual(record["regionLabel"], "Россия")
        self.assertEqual(record["testTarget"], "https://ya.ru/")
        self.assertTrue(record["enabled"])
        self.assertTrue(
            bypass_config.outbounds_equivalent(
                bypass_config.outbound_by_tag(config, "geoip-warning-RU"),
                bypass_config.outbound_by_tag(config, "bypass-ru"),
            )
        )
        self.assertTrue(
            any(
                rule.get("outboundTag") == "geoip-warning-RU" and rule.get("ip") == ["geoip:ru"]
                for rule in config["routing"]["rules"]
            )
        )

    def test_expected_bypass_error_stays_on_one_line_in_debug_mode(self) -> None:
        with Sandbox() as box, mock.patch.dict("os.environ", {"XRAY_MANAGER_DEBUG": "1"}):
            result = box.run_cli("bypass", "disable", "missing")

        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.stderr, "ERROR: GeoIP bypass route metadata not found: bypass-missing\n")

    def test_target_keeps_both_prompts_when_repairing_missing_metadata(self) -> None:
        for answers in ("\nexample.org\n", "example.org\n\n"):
            with self.subTest(answers=answers), Sandbox() as box:
                config = box.config()
                bypass_config.upsert_bypass_outbound(config, bypass_outbound("ru"))
                box.paths.config.write_text(json.dumps(config))
                terminal = InteractiveInput(answers)

                result = box.run_cli("bypass", "target", "ru", "--region", "RU", stdin=terminal)

                self.assertEqual(result.exit_code, 0, result.stderr)
                self.assertEqual(result.stdout.count("Expected bypass test target"), 2)
                self.assertEqual(terminal.read(), "")
                with database.session() as connection:
                    self.assertEqual(
                        sqlite_bypass.get_route(connection, "bypass-ru")["testTarget"], "https://example.org/",
                    )

    def test_status_and_target_use_database_from_active_paths(self) -> None:
        with Sandbox() as box:
            alternate = Paths.under(box.root / "alternate")
            config = box.config()
            bypass_config.upsert_bypass_outbound(config, bypass_outbound("ru"))
            with closing(database.initialize(alternate.manager_db)):
                alternate.config.write_text(json.dumps(config))
            record = {"name": "ru", "regionCode": "RU"}
            with database.write_session() as connection:
                sqlite_bypass.upsert_route(connection, "bypass-ru", dict(record, testTarget="https://first.example/"))
            with database.write_session(alternate.manager_db) as connection:
                sqlite_bypass.upsert_route(connection, "bypass-ru", dict(record, testTarget="https://second.example/"))

            with use(alternate):
                loaded_config, routes = bypass.status()
                result = box.run_cli("bypass", "target", "ru", "updated.example")
                with database.session() as connection:
                    updated = sqlite_bypass.get_route(connection, "bypass-ru")
            with database.session() as connection:
                original = sqlite_bypass.get_route(connection, "bypass-ru")

            self.assertEqual(loaded_config, config)
            self.assertEqual(routes["bypass-ru"]["testTarget"], "https://second.example/")
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(updated["testTarget"], "https://updated.example/")
            self.assertEqual(original["testTarget"], "https://first.example/")

    def test_region_notification_uses_chat_from_active_paths(self) -> None:
        with Sandbox() as box:
            alternate = Paths.under(box.root / "alternate")
            config = box.config()
            bypass_config.upsert_bypass_outbound(config, bypass_outbound("ru"))
            with closing(database.initialize(alternate.manager_db)):
                alternate.config.write_text(json.dumps(config))
            alternate.server_env.write_bytes(box.paths.server_env.read_bytes())
            for db_path, chat_id in ((box.paths.manager_db, "101"), (alternate.manager_db, "202")):
                telegram_settings.save_db(
                    {"enabled": True, "token": "fixture-token", "chatId": chat_id}, db_path=db_path,
                )

            with use(alternate), mock.patch.object(telegram_api, "send_message") as send:
                result = box.run_cli("bypass", "region", "ru", "DE")
                with database.session() as connection:
                    record = sqlite_bypass.get_route(connection, "bypass-ru")

            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertEqual(record["regionCode"], "DE")
            send.assert_called_once()
            telegram_config, message = send.call_args.args
            self.assertEqual(telegram_config["chatId"], "202")
            self.assertIn("Outbound: bypass-ru", message)

    def test_menu_uses_bypass_scenarios_and_keeps_menu_open_after_cancel(self) -> None:
        with Sandbox() as box:
            self.configure_sandbox(box, base_config())
            box.processes.script({"/usr/local/bin/xray version": box.processes.ok("Xray 26.1.1\n")})
            result = box.run_cli("menu", stdin=InteractiveInput(
                f"3\n5\n2\nedge\n{VLESS_LINK}\n1\n\n8\n1\nn\n1\n0\n0\n0\n"
            ))
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertIn("GeoIP bypass configured: edge (bypass-edge)", result.stdout)
            self.assertIn("Remove cancelled.", result.stdout)
            self.assertIn("bypass-edge", result.stdout.split("Remove cancelled.")[-1])
            self.assertEqual(box.processes.calls.count(("systemctl", "restart", "xray")), 1)
            with database.session() as connection:
                self.assertTrue(sqlite_bypass.get_route(connection, "bypass-edge")["enabled"])

    def test_menu_interrupt_during_bypass_restart_restores_state_and_exits(self) -> None:
        with Sandbox() as box:
            config = base_config()
            bypass_config.upsert_bypass_outbound(config, bypass_outbound("ru"))
            bypass_config.apply_bypass_route(config, "bypass-ru", "RU")
            self.configure_sandbox(box, config)
            with database.write_session() as connection:
                sqlite_bypass.upsert_route(connection, "bypass-ru", {
                    "name": "ru", "regionCode": "RU", "enabled": True,
                })
            original_config = box.paths.config.read_bytes()
            original_env = box.paths.server_env.read_bytes()
            original_routes = box.db_rows("bypass_routes")
            box.processes.script({
                "/usr/local/bin/xray version": box.processes.ok("Xray 26.1.1\n"),
                "systemctl restart xray": [KeyboardInterrupt(), box.processes.ok()],
            })

            result = box.run_cli("menu", stdin=InteractiveInput("3\n5\n6\n1\n0\n0\n0\n"))

            box.assert_restarted(times=2)
            self.assertEqual(box.paths.config.read_bytes(), original_config)
            self.assertEqual(box.paths.server_env.read_bytes(), original_env)
            self.assertEqual(box.db_rows("bypass_routes"), original_routes)
            self.assertEqual(result.exit_code, 130, result.stderr)
            self.assertEqual(result.stdout.count("Отменено"), 1)
            self.assertEqual(result.stderr, "")

    def test_menu_bypass_search_reads_replaced_geoip_asset(self) -> None:
        with Sandbox() as box:
            config = box.config()
            bypass_config.upsert_bypass_outbound(config, bypass_outbound("edge"))
            box.paths.config.write_text(json.dumps(config))
            with database.write_session() as connection:
                sqlite_bypass.upsert_route(connection, "bypass-edge", {"name": "edge", "enabled": False})
            box.processes.script({"/usr/local/bin/xray version": box.processes.ok("Xray 26.1.1\n")})
            asset = box.paths.asset_dir / "geoip.dat"
            asset.parent.mkdir(parents=True, exist_ok=True)
            asset.write_bytes(b"\x0a\x04\x0a\x02NZ")

            class ReplacingInput(InteractiveInput):
                def readline(self, *args):
                    line = super().readline(*args)
                    if line == "AU\n":
                        candidate = asset.with_suffix(".tmp")
                        candidate.write_bytes(b"\x0a\x04\x0a\x02AU")
                        candidate.replace(asset)
                    return line

            result = box.run_cli("menu", stdin=ReplacingInput(
                "3\n5\n3\n1\ns\nNZ\n1\n3\n1\ns\nAU\n1\n0\n0\n0\n"
            ))
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertIn("Region: NZ / geoip.dat", result.stdout)
            self.assertIn("Region: AU / geoip.dat", result.stdout)


if __name__ == "__main__":
    unittest.main()


class BypassDiagnosticReadOnlyTests(unittest.TestCase):
    """158-R03: диагностика читает старую поддерживаемую схему, не мигрируя её."""

    def setUp(self):
        import sqlite3
        from xray_vps_manager.db import schema
        from tests.test_default_outbound import legacy_config
        self.box = self.enterContext(Sandbox(db=None))
        self.path = self.box.paths.manager_db
        self.path.unlink()  # Sandbox создал пустую актуальную БД; нужна настоящая схема7.
        with closing(sqlite3.connect(self.path, autocommit=True)) as connection:
            schema.configure_connection(connection)
            for migration in schema.MIGRATIONS:
                if migration.version <= 7:
                    schema.apply_migration(connection, migration)
            sqlite_bypass.upsert_route(connection, 'bypass-ru', {
                'tag': 'bypass-ru', 'name': 'ru', 'regionCode': 'RU', 'enabled': True,
            })
        self.box.paths.config.write_text(json.dumps(legacy_config()))
        self.before = self.path.read_bytes()
        self.neighbours = sorted(p.name for p in self.path.parent.iterdir() if p.name != "manager.lock")

    def assert_unchanged(self):
        import sqlite3
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute('PRAGMA user_version').fetchone()[0], 7)
            self.assertIsNone(connection.execute('SELECT version FROM schema_migrations WHERE version=8').fetchone())
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(sorted(p.name for p in self.path.parent.iterdir() if p.name != "manager.lock"), self.neighbours)
        self.box.assert_restarted(0)

    def test_cancel_before_selecting_route_keeps_schema_and_bytes(self):
        from xray_vps_manager.core.errors import Cancelled
        def cancel(_config, routes):
            self.assertIn('bypass-ru', routes)
            raise Cancelled('Выбор отменён.')
        with self.assertRaises(Cancelled):
            bypass.test(cancel, lambda _: '', progress=lambda _: None, report_error=lambda _: None)
        self.assert_unchanged()
        self.assertEqual(self.box.processes.calls, [])

    def test_both_reads_of_successful_probe_are_read_only_without_migration(self):
        from tests.test_routing_apply_compensation import runtime
        from tests.test_routing_apply_characterization import curl
        with runtime(self.box):
            for url in bypass.FORCED_TEST_URLS:
                self.box.processes.script({curl(10809, url, bypass=True): self.box.processes.ok('192.0.2.1')})
            with mock.patch.object(database, 'connect', wraps=database.connect) as opened:
                bypass.test(lambda _config, _routes: 'bypass-ru', lambda _: '',
                            progress=lambda _: None, report_error=self.fail)
            self.assertEqual(opened.call_count, 2)
            self.assertTrue(all(call.kwargs.get('read_only') for call in opened.call_args_list))
        self.assert_unchanged()
