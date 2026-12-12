import json
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from xray_vps_manager.xray import warp
from xray_vps_manager.routing import cascade as cascade_routing
from xray_vps_manager.telegram import setup as telegram_setup
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray import outbound_links


VLESS_LINK = "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&security=none&type=tcp#Example"


def base_config() -> dict:
    return {
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blocked", "protocol": "blackhole"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
            ]
        },
    }


def cascade_outbound(name: str) -> dict:
    outbound, _label = outbound_links.parse_vless_outbound(VLESS_LINK, cascade_config.cascade_tag(name))
    return outbound


def add_client_route(config: dict, selector: str = "cascade-main") -> None:
    config.setdefault("routing", {}).setdefault("rules", []).insert(
        0,
        {"type": "field", "user": ["alice|created=2026-06-12T08:00:00Z"], "balancerTag": "client-route-alice"},
    )
    config.setdefault("routing", {}).setdefault("balancers", []).append(
        {"tag": "client-route-alice", "selector": [selector]},
    )


class CascadeManagementTests(unittest.TestCase):
    def test_imported_cascade_uses_effective_tag_without_reordering_or_mutating_on_read(self):
        config = base_config()
        imported = {**cascade_outbound("old"), "Tag": "cascade-main", "TAG": None}
        config["outbounds"].extend([imported, cascade_outbound("backup")])
        original = json.dumps(config)
        self.assertEqual(cascade_config.cascade_tags(config), ["cascade-main", "cascade-backup"])
        self.assertIsNone(cascade_config.cascade_outbound(config, "cascade-MAIN"))
        self.assertIsNone(cascade_config.cascade_outbound(config, "cascade-old"))
        split = {**config, "Outbounds": [None, None, {"Tag": None}, {"TAG": "cascade-other"}]}
        self.assertEqual(cascade_config.cascade_tags(split), ["cascade-main", "cascade-other"])
        self.assertEqual(json.dumps(config), original)
        cascade_routing.configure_cascade(config, cascade_outbound("main"))
        self.assertEqual(cascade_config.cascade_tags(config), ["cascade-main", "cascade-backup"])
        self.assertEqual(config["outbounds"][2], cascade_outbound("main"))

    def test_use_and_remove_keep_cli_error_for_invalid_geoip_region(self):
        for command in ("use", "remove"):
            with self.subTest(command=command), Sandbox() as box:
                config = box.config()
                config["outbounds"].extend([
                    cascade_outbound("main"),
                    {"tag": "geoip-warning-X", "protocol": "freedom"},
                ])
                original = json.dumps(config).encode()
                box.paths.config.write_bytes(original)

                result = box.run_cli("cascade", command, "main")

                self.assertEqual(result.exit_code, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "ERROR: GeoIP region code must use 2-64 chars: A-Z, 0-9, dash, underscore.\n")
                self.assertEqual(box.paths.config.read_bytes(), original)
                box.assert_restarted(0)

    def test_configure_named_cascade_uses_cascade_name_tag(self) -> None:
        config = base_config()

        cascade_routing.configure_cascade(config, cascade_outbound("upstream"))

        self.assertIn("cascade-upstream", cascade_config.cascade_tags(config))
        self.assertEqual(cascade_config.active_cascade_tag(config), "cascade-upstream")
        catchalls = [
            rule.get("outboundTag")
            for rule in cascade_config.routing_rules(config)
            if cascade_config.is_catchall_rule(rule)
        ]
        self.assertEqual(catchalls, ["cascade-upstream"])

    def test_multiple_cascades_are_kept_and_active_can_switch(self) -> None:
        """VIREI-230: use переключает catch-all и сохраняет порядок каскадов."""
        config = base_config()
        cascade_routing.configure_cascade(config, cascade_outbound("main"))
        cascade_routing.configure_cascade(config, cascade_outbound("backup"))

        self.assertEqual(set(cascade_config.cascade_tags(config)), {"cascade-main", "cascade-backup"})
        self.assertEqual(cascade_config.active_cascade_tag(config), "cascade-main")
        self.assertEqual(cascade_config.cascade_tags(config), ["cascade-main", "cascade-backup"])

        cascade_routing.set_active_cascade(config, "cascade-backup")

        self.assertEqual(cascade_config.active_cascade_tag(config), "cascade-backup")
        self.assertEqual(cascade_config.cascade_tags(config), ["cascade-main", "cascade-backup"])

    def test_adding_later_cascade_keeps_disabled_cascade_route_disabled(self) -> None:
        config = base_config()
        cascade_routing.configure_cascade(config, cascade_outbound("main"))
        cascade_routing.disable_cascade(config)

        cascade_routing.configure_cascade(config, cascade_outbound("backup"))

        self.assertEqual(set(cascade_config.cascade_tags(config)), {"cascade-main", "cascade-backup"})
        self.assertEqual(cascade_config.active_cascade_tag(config), "")
        self.assertEqual(cascade_config.current_catchall_tag(config), "")

    def test_selecting_cascade_updates_telegram_cascade_route(self) -> None:
        config = base_config()
        cascade_routing.configure_cascade(config, cascade_outbound("main"))
        cascade_routing.configure_cascade(config, cascade_outbound("backup"))
        telegram_setup.ensure_telegram_proxy_config(config)

        cascade_routing.set_active_cascade(config, "cascade-main")

        telegram_rules = [
            rule
            for rule in cascade_config.routing_rules(config)
            if cascade_config.TELEGRAM_SOCKS_TAG in cascade_config.rule_values(rule, "inboundTag")
        ]
        self.assertEqual(len(telegram_rules), 1)
        self.assertEqual(telegram_rules[0]["outboundTag"], "cascade-main")

    def test_warp_disable_restores_first_named_cascade(self) -> None:
        config = base_config()
        cascade_routing.configure_cascade(config, cascade_outbound("main"))
        config["outbounds"].append({"tag": "warp-out", "protocol": "wireguard", "settings": {}})
        cascade_config.remove_managed_catchall_routes(config)
        cascade_config.append_catchall_route(config, "warp-out")

        warp.disable_warp_route(config)

        self.assertEqual(cascade_config.active_cascade_tag(config), "cascade-main")

    def test_warp_enable_removes_per_client_cascade_routes(self) -> None:
        config = base_config()
        cascade_routing.configure_cascade(config, cascade_outbound("main"))
        add_client_route(config)

        warp.enable_warp_route(config, outbound={"tag": "warp-out", "protocol": "wireguard", "settings": {}})

        self.assertEqual(cascade_config.current_catchall_tag(config), "warp-out")
        self.assertFalse(any(rule.get("balancerTag") == "client-route-alice" for rule in config["routing"]["rules"]))
        self.assertEqual(config["routing"].get("balancers", []), [])

    def test_warp_enable_removes_stale_warp_test_routes(self) -> None:
        config = base_config()
        config["inbounds"] = [{"tag": "warp-test-socks", "protocol": "socks"}]
        config["routing"]["rules"].insert(
            0,
            {"type": "field", "inboundTag": ["warp-test-socks"], "outboundTag": "warp-out"},
        )

        warp.enable_warp_route(config, outbound={"tag": "warp-out", "protocol": "wireguard", "settings": {}})

        self.assertFalse(any(inbound.get("tag") == "warp-test-socks" for inbound in config.get("inbounds", [])))
        self.assertFalse(any("warp-test-socks" in cascade_config.rule_values(rule, "inboundTag") for rule in config["routing"]["rules"]))

    def test_disable_cascade_removes_per_client_cascade_routes(self) -> None:
        config = base_config()
        cascade_routing.configure_cascade(config, cascade_outbound("main"))
        add_client_route(config)

        cascade_routing.disable_cascade(config)

        self.assertEqual(cascade_config.current_catchall_tag(config), "")
        self.assertFalse(any(rule.get("balancerTag") == "client-route-alice" for rule in config["routing"]["rules"]))
        self.assertEqual(config["routing"].get("balancers", []), [])

    def test_remove_cascade_removes_stale_client_balancer(self) -> None:
        config = base_config()
        cascade_routing.configure_cascade(config, cascade_outbound("main"))
        add_client_route(config)

        cascade_routing.remove_cascade(config, "cascade-main")

        self.assertFalse(cascade_config.cascade_tags(config))
        self.assertFalse(any(rule.get("balancerTag") == "client-route-alice" for rule in config["routing"]["rules"]))
        self.assertEqual(config["routing"].get("balancers", []), [])


if __name__ == "__main__":
    unittest.main()
