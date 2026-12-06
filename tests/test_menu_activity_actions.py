import json
import unittest

from tests.support.sandbox import Sandbox
from tests.test_routing_apply_compensation import runtime


class MenuActivityActionsTests(unittest.TestCase):
    def test_geoip_warning_is_inserted_before_client_route_rules(self) -> None:
        with Sandbox() as box, runtime(box):
            box.processes.script({"/usr/local/bin/xray version": box.processes.ok("Xray 26.1.1\n")})
            config = box.config()
            config["outbounds"].append({"tag": "cascade-de", "protocol": "vless"})
            config["routing"]["balancers"] = [{"tag": "client-route-alice", "selector": ["cascade-de"]}]
            config["routing"]["rules"].extend([
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"},
                {"type": "field", "user": ["alice|created=2026-06-12T08:00:00Z"], "balancerTag": "client-route-alice"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "cascade-de"},
            ])
            box.paths.config.write_text(json.dumps(config))

            result = box.run_menu(("3", "4", "1", "1", "0", "0", "0"))
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            rules = box.config()["routing"]["rules"]

        warning_index = next(index for index, rule in enumerate(rules) if rule.get("outboundTag") == "geoip-warning-RU")
        client_index = next(index for index, rule in enumerate(rules) if rule.get("balancerTag") == "client-route-alice")
        self.assertLess(warning_index, client_index)
        self.assertEqual(rules[warning_index]["ip"], ["geoip:ru"])


if __name__ == "__main__":
    unittest.main()
