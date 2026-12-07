import io
import json
import unittest
from contextlib import closing
from unittest import mock

from xray_vps_manager.core.paths import Paths, use
from xray_vps_manager.db import database
from tests.support.sandbox import Sandbox
from tests.test_apply_characterization import running_xray
from xray_vps_manager.db.repositories import bypass as sqlite_bypass
from xray_vps_manager.routing import bypass
from xray_vps_manager.telegram import api as telegram_api, settings as telegram_settings
from xray_vps_manager.xray import bypass as bypass_config
from xray_vps_manager.xray import outbound_links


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
            self.assertTrue(bypass.test_route_split(
                "KZ", "https://bank.kz/", io.StringIO().write, config=box.config(), routes={},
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
                with (
                    mock.patch.object(bypass.time, "monotonic", side_effect=range(100)),
                    mock.patch.object(bypass.time, "sleep"),
                ):
                    result = bypass.test_route_split(
                        "RU", target_url, messages.append, config=box.config(), routes={},
                    )
                self.assertIs(result, ok)
                self.assertIn(f"OK route TARGET {target_url} -> geoip-warning-RU; HTTP 200", messages)
                self.assertIn(expected, messages)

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

    def configure_sandbox(self, box, config):
        config["api"] = box.config()["api"]
        config["inbounds"] = box.config()["inbounds"]
        config["routing"]["balancers"] = [{"tag": "client-route-alice", "selector": ["cascade-main"]}]
        box.paths.config.write_text(json.dumps(config))
        self.enterContext(running_xray(box))
        box.processes.script({
            (str(box.paths.xray_bin), "run", "-test", "-format", "json", "-config", str(box.paths.config.with_suffix(".json.tmp"))): box.processes.ok(),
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
