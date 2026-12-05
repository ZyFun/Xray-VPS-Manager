"""Контракт временной SOCKS-пробы и восстановления конфигурации каскада."""

import json
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_routing_apply_characterization import curl
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.routing import route_test


class RouteTestTests(TestCase):
    def test_wait_reports_last_tcp_error_with_default_interval(self):
        report = mock.Mock()
        with mock.patch("time.monotonic", side_effect=(10.0, 10.0, 10.2, 20.0)), \
                mock.patch("socket.create_connection", side_effect=(OSError("first"), OSError("last"))) as connect, \
                mock.patch("time.sleep") as pause:
            self.assertFalse(route_test.wait_for_tcp("127.0.0.1", 10808, report_error=report))

        self.assertEqual(connect.call_args_list, [mock.call(("127.0.0.1", 10808), timeout=0.5)] * 2)
        self.assertEqual(pause.call_args_list, [mock.call(0.25)] * 2)
        report.assert_called_once_with("ERROR: 127.0.0.1:10808 did not open in time: last")

    def test_cascade_reports_failed_probes_and_restores_original_bytes(self):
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
                if rollback_failed:
                    self.assertTrue(result.stderr.startswith(
                        error + "ERROR: Не удалось восстановить Xray после временной пробы\nПроба: 1\nВозврат:"
                    ), result.stderr)
                else:
                    self.assertEqual(result.stderr, error)
                box.assert_restarted(3 if rollback_failed else 2)
