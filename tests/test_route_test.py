"""XR-REV-028: отказ пробы каскада не требует возврата рабочего конфига."""

import json
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_routing_apply_characterization import curl
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.routing import route_test


class RouteTestTests(TestCase):
    def test_cascade_reports_failed_probes_without_restart_or_restore(self):
        urls = ("https://ifconfig.me/ip", "https://icanhazip.com", "https://checkip.amazonaws.com")
        for rollback_failed in (False, True):
            with self.subTest(rollback_failed=rollback_failed), Sandbox() as box, runtime(box):
                config = box.config()
                config["outbounds"].append({"tag": "cascade-main", "protocol": "freedom"})
                original = ("  " + json.dumps(config) + "\n\n").encode()
                box.paths.config.write_bytes(original)
                processes = box.processes
                for url in urls:
                    processes.script({curl(10808, url): processes.result(7, stderr="connection failed")})
                if rollback_failed:
                    processes.script({"systemctl restart xray": [processes.ok(), processes.result(1), processes.result(1)]})

                result = box.run_cli("cascade", "test", "main")

                self.assertEqual(result.exit_code, 1)
                self.assertEqual(box.paths.config.read_bytes(), original)
                self.assertEqual(
                    result.stdout.splitlines(),
                    ["Temporary SOCKS inbound: 127.0.0.1:10808", "Testing outbound through Xray cascade: cascade-main",
                     *(f"FAIL {url} -> connection failed" for url in urls)],
                )
                error = "ERROR: No test endpoint succeeded through cascade.\n"
                self.assertEqual(result.stderr, error)
                box.assert_restarted(0)
