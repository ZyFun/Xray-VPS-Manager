import json
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_apply_characterization import running_xray
from tests.test_client_characterization import (
    ALICE_KEY, free_https_port, script_connection_caddy_checks, script_processes, write_config,
)
from xray_vps_manager.clients import links, repository
from xray_vps_manager.commands import client_arguments
from xray_vps_manager.core import access_log_files
from xray_vps_manager.db import database
from xray_vps_manager.caddy import sites
from xray_vps_manager.traffic import sync as traffic_sync


def script_caddy(box):
    script_connection_caddy_checks(box)
    box.processes.executables["caddy"] = "/usr/bin/caddy"
    ok = box.processes.ok()
    box.processes.script({
        ("caddy", "validate", "--config", box.paths.caddyfile): ok,
        "systemctl enable --now caddy": ok,
        "systemctl reload caddy": ok,
    })


class ClientCommandReadTests(unittest.TestCase):
    def run_client(self, box, *args, code=0):
        result = box.run_cli("client", *args)
        self.assertEqual(result.exit_code, code, result.stderr)
        return result

    def test_list_previews_each_counter_without_saving_or_double_counting(self):
        with Sandbox() as box, running_xray(box):
            script_processes(box)
            self.run_client(box, "add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
            self.run_client(box, "add", "bob", "0", "--connection", "vless-reality")
            self.run_client(box, "add", "bob", "--connection", "vless-reality-2")
            credentials = repository.load_db()["clients"]["bob"]["credentials"]
            emails = [credentials[tag]["client"]["email"] for tag in sorted(credentials)]
            helper = box.paths.sbin_dir / "xray-traffic-sync"
            helper.parent.mkdir(parents=True, exist_ok=True)
            helper.touch()
            query = (box.paths.xray_bin, "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")

            def installed_sync(*args, **kwargs):
                self.assertTrue(traffic_sync.run(lambda message: None))
                return box.processes.ok()

            def snapshot():
                with database.session(read_snapshot=True) as conn:
                    return tuple(conn.iterdump())

            def check_preview(counters, expected):
                stats = [{"name": f"user>>>{email}>>>traffic>>>downlink", "value": mb * 1024**2}
                         for email, mb in zip(emails, counters, strict=True)]
                box.processes.script({query: box.processes.ok(json.dumps({"stat": stats}))})
                before = snapshot()
                for _ in range(2):
                    output = self.run_client(box, "list").stdout
                    rows = [line for line in output.splitlines() if line.startswith("| bob ")]
                    for row, mb in zip(rows, [sum(expected), *expected], strict=True):
                        self.assertIn(f"{mb}.00MB", row)
                        self.assertIn("online", row)
                    self.assertEqual(snapshot(), before)
                self.assertNotIn((str(helper), "--quiet"), box.processes.calls)

            box.processes.script({(helper, "--quiet"): installed_sync})
            log = box.paths.access_log
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text(f"2026/10/06 14:59:00 from 192.0.2.1:1234 accepted tcp:example.org:443 email: {emails[0]}\n")
            access_log_files.retain_traffic_archive(log, "20261006-115930000000Z")
            log.unlink()
            log.touch()
            access_log_files.seal_traffic_archives(log)
            archive, = access_log_files.traffic_archives(log)
            check_preview([2, 3], [2, 3])
            self.assertTrue(archive.exists())
            self.assertTrue(traffic_sync.run(lambda message: None))
            self.assertFalse(archive.exists())
            # Первый счётчик вырос, второй начал отсчёт заново после перезапуска.
            check_preview([5, 1], [5, 4])
            self.assertTrue(traffic_sync.run(lambda message: None))
            check_preview([5, 1], [5, 4])

    def test_list_uses_live_stats_for_a_new_key_without_presync(self):
        with Sandbox() as box, running_xray(box):
            script_processes(box)
            self.run_client(box, "add", "bob", "0")
            email = repository.load_db()["clients"]["bob"]["client"]["email"]
            counter = f"user>>>{email}>>>traffic>>>downlink"
            query = (box.paths.xray_bin, "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")
            sync = box.paths.sbin_dir / "xray-traffic-sync"
            sync.parent.mkdir(parents=True, exist_ok=True)
            sync.touch()
            failed = box.processes.result(1, stderr="unavailable")
            box.processes.script({(sync, "--quiet"): failed})

            def rows(response):
                box.processes.script({query: response})
                output = self.run_client(box, "list").stdout
                return [line for line in output.splitlines() if line.startswith("| bob ")]

            def sample(value):
                return box.processes.ok(json.dumps({"stat": [{"name": counter, "value": str(value)}]}))

            tables = ("traffic_totals", "credential_traffic_totals", "traffic_history", "credential_traffic_history")
            before = box.db_rows(*tables)
            for response in (sample(2097152), box.processes.ok(f'name: "{counter}" value: 2097152')):
                client, key = rows(response)
                self.assertIn("2.00MB", client)
                self.assertIn("2.00MB", key)
            _, key = rows(failed)
            self.assertIn("0.00KB", key)
            self.assertEqual(box.db_rows(*tables), before)

            box.processes.script({query: sample(2097152)})
            self.assertEqual(box.run_cli("traffic-sync", "--quiet").exit_code, 0)
            client, key = rows(sample(1024))
            self.assertIn("2.00MB", client)
            self.assertIn("2.00MB", key)

    def add_trojan(self, box, *options):
        script_processes(box)
        script_caddy(box)
        public_port = "1443" if "--no-caddy" in options else "443"
        if public_port == "443":
            free_https_port(box)
        return self.run_client(
            box, "add-trojan-connection", "Trojan", "9443", "vpn.example.com", "--public-port", public_port, *options,
        )

    def test_parse_add_args_supports_protocol_sugar(self) -> None:
        parsed = client_arguments.parse_add_args(["alice", "30", "--protocol", "trojan", "--payment", "paid"])

        self.assertEqual(parsed, ("alice", 30, False, None, "trojan", "paid"))

    def test_parse_add_args_rejects_connection_and_protocol_together(self) -> None:
        with self.assertRaises(SystemExit), redirect_stderr(StringIO()):
            client_arguments.parse_add_args(["alice", "--connection", "trojan-tls", "--protocol", "trojan"])

    def test_add_warns_only_when_access_days_are_passed_for_an_existing_client(self):
        tag = "vless-reality-2"
        for days in ((), ("+5",), ("0",), ("без срока",), ("",)):
            with self.subTest(days=days), Sandbox() as box, running_xray(box):
                script_processes(box)
                self.run_client(box, "add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
                self.run_client(box, "set-days", "alice", "3")
                before = repository.load_db()["clients"]["alice"]

                result = self.run_client(box, "add", "alice", *days, "--connection", tag)

                self.assertIn("Added credential for client: alice", result.stdout)
                self.assertIn("vless://", result.stdout)
                if days:
                    self.assertIn("Access period is unchanged.", result.stdout)
                    self.assertIn("xray-client set-days", result.stdout)
                    self.assertIn("xray-client extend-days", result.stdout)
                else:
                    self.assertNotIn("WARN:", result.stdout + result.stderr)
                after = repository.load_db()["clients"]["alice"]
                self.assertIn(tag, after["credentials"])
                self.assertEqual(after["expiresAt"], before["expiresAt"])
                self.assertEqual(after["accessDays"], 3)

    def test_add_and_set_days_accept_positive_days_with_plus(self):
        with Sandbox() as box, running_xray(box):
            script_processes(box)
            result = self.run_client(box, "add", "bob", "+5")
            self.assertIn("Added client: bob", result.stdout)
            self.assertNotIn("WARN:", result.stdout + result.stderr)
            self.assertEqual(repository.load_db()["clients"]["bob"]["accessDays"], 5)

            self.run_client(box, "set-days", "bob", "+7")
            self.assertEqual(repository.load_db()["clients"]["bob"]["accessDays"], 7)
            self.run_client(box, "extend-days", "bob", "+5")
            self.assertEqual(repository.load_db()["clients"]["bob"]["accessDays"], 12)

    def test_enable_and_disable_report_the_selected_credential_status(self):
        primary, secondary = "vless-reality", "vless-reality-2"
        with Sandbox() as box, running_xray(box):
            script_processes(box)
            self.run_client(box, "add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
            self.run_client(box, "add", "alice", "--connection", secondary)
            self.run_client(box, "disable", "alice", "--connection", secondary)

            for command, tag, message in (
                ("disable", secondary, f"Client credential already disabled: alice ({secondary})"),
                ("enable", primary, f"Client credential already enabled: alice ({primary})"),
                ("disable", "missing", "Client credential not found for connection: missing"),
                ("enable", "missing", "Client credential not found for connection: missing"),
            ):
                with self.subTest(command=command, tag=tag):
                    result = self.run_client(box, command, "alice", "--connection", tag, code=1)
                    self.assertEqual(result.stderr.strip(), f"ERROR: {message}")
            credentials = repository.load_db()["clients"]["alice"]["credentials"]
            self.assertTrue(credentials[primary]["enabled"])
            self.assertFalse(credentials[secondary]["enabled"])

            self.run_client(box, "enable", "alice", "--connection", secondary)
            result = self.run_client(box, "enable", "alice", code=1)
            self.assertEqual(result.stderr.strip(), "ERROR: Client already enabled: alice")
            self.run_client(box, "disable", "alice")
            result = self.run_client(box, "disable", "alice", code=1)
            self.assertEqual(result.stderr.strip(), "ERROR: Client already disabled: alice")

    def test_link_reports_missing_reality_server_names(self):
        tag = "vless-reality"
        with Sandbox() as box:
            script_processes(box)
            valid = self.run_client(box, "link", "alice", "--connection", tag)
            self.assertTrue(valid.stdout.startswith(f"vless://{ALICE_KEY}@"))
            config = box.config()
            inbound = next(inbound for inbound in config["inbounds"] if inbound["tag"] == tag)
            inbound["streamSettings"]["realitySettings"]["serverNames"] = []
            write_config(box, config)

            with self.assertRaisesRegex(ValueError, "serverNames not found"):
                links.link_for(config, ALICE_KEY, "alice", tag, repository.load_db())
            result = self.run_client(box, "link", "alice", "--connection", tag, code=1)
            self.assertEqual(result.stderr.strip(), "ERROR: Reality privateKey/serverNames not found in inbound.")
            self.assertEqual(result.stdout, "")

    def test_cmd_add_prints_access_key_with_connection_link(self) -> None:
        with Sandbox() as box, running_xray(box):
            script_processes(box)
            setup = box.run_cli("client", "add-trojan-connection", "Trojan", "9443", "vpn.example.com", "--no-caddy")
            self.assertEqual(setup.exit_code, 0, setup.stderr)
            result = box.run_cli("client", "add", "alice", "30", "--connection", "trojan-tls")

        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertIn(f"Access key: vpn-key:{ALICE_KEY}", result.stdout)
        self.assertRegex(result.stdout, r"trojan://[^@]+@vpn\.example\.com:443\?")
        self.assertNotIn("vpn-key:00000000-0000-4000-8000-000000000002", result.stdout)

    def test_trojan_password_check_prints_policy_rows(self) -> None:
        with Sandbox() as box, running_xray(box):
            self.add_trojan(box, "--no-caddy")
            self.run_client(box, "add", "alice", "--connection", "trojan-tls")
            output = self.run_client(box, "trojan-password-check").stdout

        self.assertIn("alice", output)
        self.assertIn("trojan-tls", output)
        self.assertIn("OK", output)

    def test_traffic_period_prints_credential_breakdown_for_multi_credential_client(self) -> None:
        with Sandbox() as box, running_xray(box):
            self.add_trojan(box, "--no-caddy")
            self.run_client(box, "add", "alice", "--connection", "trojan-tls")
            with database.write_session() as conn:
                conn.execute(
                    "INSERT INTO credential_traffic_totals(client_name,connection_tag) VALUES ('alice','vless-reality')"
                )
                conn.execute("INSERT INTO traffic_totals(client_name) VALUES ('alice')")
                conn.executemany(
                    "INSERT INTO credential_traffic_history"
                    "(client_name,connection_tag,bucket_date,bucket_hour,incoming_bytes,outgoing_bytes)"
                    " VALUES ('alice',?,'2026-06-12',?,?,?)",
                    [("vless-reality", 8, 1024, 2048), ("trojan-tls", 9, 4096, 8192)],
                )
                conn.execute(
                    "INSERT INTO traffic_history(client_name,bucket_date,bucket_hour,incoming_bytes,outgoing_bytes)"
                    " VALUES ('alice','2026-06-12',8,5120,10240)"
                )
            output = self.run_client(box, "traffic-period", "alice", "2026-06-12", "2026-06-12").stdout

        self.assertIn("Credentials", output)
        self.assertIn("vless-reality", output)
        self.assertIn("trojan-tls", output)
        self.assertIn("15.00KB", output)

    def test_rotate_trojan_password_prints_reissued_link(self) -> None:
        with Sandbox() as box, running_xray(box):
            script_processes(box)
            setup = box.run_cli("client", "add-trojan-connection", "Trojan", "9443", "vpn.example.com", "--no-caddy")
            self.assertEqual(setup.exit_code, 0, setup.stderr)
            added = box.run_cli("client", "add", "alice", "--connection", "trojan-tls")
            self.assertEqual(added.exit_code, 0, added.stderr)
            before = box.run_cli("client", "link", "alice", "--connection", "trojan-tls")
            result = box.run_cli("client", "rotate-trojan-password", "alice", "--connection", "trojan-tls")
            after = box.run_cli("client", "link", "alice", "--connection", "trojan-tls")

        self.assertEqual(before.exit_code, 0, before.stderr)
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(after.exit_code, 0, after.stderr)
        self.assertIn("Trojan password rotated.", result.stdout)
        self.assertIn("Client must reimport this Trojan link:", result.stdout)
        self.assertRegex(after.stdout, r"trojan://[^@]+@vpn\.example\.com:443\?")
        self.assertIn(after.stdout.strip(), result.stdout)
        self.assertNotEqual(before.stdout, after.stdout)

    def test_connection_list_shows_protocol_column(self) -> None:
        with Sandbox() as box, running_xray(box):
            self.add_trojan(box, "--no-caddy")
            output = self.run_client(box, "connection-list").stdout

        self.assertIn("PROTOCOL", output)
        self.assertIn("SECURITY", output)
        self.assertIn("vless", output)
        self.assertIn("trojan", output)
        self.assertIn("tls", output)

    def test_parse_trojan_caddy_connection_args(self) -> None:
        parsed = client_arguments.parse_trojan_connection_add_args(
            [
                "trojan-main",
                "10100",
                "vpn.example.com",
                "chrome",
                "--transport",
                "ws",
                "--ws-path",
                "/private-trojan",
                "--public-port",
                "443",
                "--install-caddy",
                "--tls-min-version",
                "tls1.2",
                "--tls-max-version",
                "tls1.3",
            ]
        )

        self.assertEqual(
            parsed,
            (
                "trojan-main",
                "10100",
                "vpn.example.com",
                "",
                "",
                "chrome",
                "ws",
                "/private-trojan",
                "443",
                True,
                "tls1.2",
                "tls1.3",
            ),
        )

    def test_parse_trojan_connection_defaults_to_caddy_websocket(self) -> None:
        parsed = client_arguments.parse_trojan_connection_add_args(
            [
                "trojan-main",
                "10100",
                "vpn.example.com",
            ]
        )

        self.assertEqual(
            parsed,
            (
                "trojan-main",
                "10100",
                "vpn.example.com",
                "",
                "",
                "chrome",
                "ws",
                "/trojan",
                "",
                True,
                "tls1.2",
                "tls1.3",
            ),
        )

    def test_parse_trojan_connection_can_disable_caddy_setup(self) -> None:
        parsed = client_arguments.parse_trojan_connection_add_args(
            [
                "trojan-main",
                "10100",
                "vpn.example.com",
                "--no-caddy",
            ]
        )

        self.assertEqual(parsed[6], "ws")
        self.assertFalse(parsed[9])

    def test_parse_trojan_legacy_direct_tls_args(self) -> None:
        parsed = client_arguments.parse_trojan_connection_add_args(
            [
                "trojan-direct",
                "8443",
                "vpn.example.com",
                "/etc/ssl/vpn/fullchain.pem",
                "/etc/ssl/vpn/privkey.pem",
                "firefox",
            ]
        )

        self.assertEqual(parsed[3], "/etc/ssl/vpn/fullchain.pem")
        self.assertEqual(parsed[4], "/etc/ssl/vpn/privkey.pem")
        self.assertEqual(parsed[5], "firefox")
        self.assertEqual(parsed[6], "tcp")
        self.assertFalse(parsed[9])

    def test_parse_trojan_connection_update_args(self) -> None:
        parsed = client_arguments.parse_trojan_connection_update_args(
            [
                "trojan-tls",
                "--domain",
                "vpn.example.com",
                "--local-port",
                "10101",
                "--public-port",
                "443",
                "--ws-path",
                "/trojan2",
                "--fingerprint",
                "firefox",
                "--tls-min-version",
                "tls1.2",
                "--tls-max-version",
                "tls1.3",
            ]
        )

        self.assertEqual(
            parsed,
            (
                "trojan-tls",
                "vpn.example.com",
                "10101",
                "443",
                "/trojan2",
                "firefox",
                "tls1.2",
                "tls1.3",
            ),
        )

    def test_cmd_trojan_connection_update_refreshes_caddy_site(self) -> None:
        with Sandbox() as box, running_xray(box):
            self.add_trojan(box)
            # Проверка bind через системный шов, подменённый в Sandbox.
            with mock.patch("socket.socket", return_value=mock.MagicMock()):
                result = self.run_client(
                    box, "update-trojan-connection", "trojan-tls",
                    "--domain", "vpn.example.com", "--local-port", "10101",
                    "--public-port", "443", "--ws-path", "/trojan2", "--fingerprint", "firefox",
                    "--tls-min-version", "tls1.2", "--tls-max-version", "tls1.3",
                )
            site = box.paths.caddy_conf_dir / "vpn.example.com.caddy"
            self.assertIn("127.0.0.1:10101", site.read_text())
            self.assertIn("/trojan2", site.read_text())
            self.assertEqual(box.processes.calls.count(("systemctl", "reload", "caddy")), 2)

        self.assertIn("Trojan connection updated: Trojan", result.stdout)
        self.assertIn("Выведи клиентам новые Trojan-ссылки", result.stdout)

    def test_trojan_caddy_site_conflict_stops_before_config_save(self) -> None:
        with Sandbox() as box, running_xray(box):
            self.add_trojan(box)
            before = box.paths.config.read_bytes()
            db_before = box.db_rows("reality_connections")
            calls = len(box.processes.calls)
            result = box.run_cli("client", "add-trojan-connection", "New", "10100", "vpn.example.com")
            self.assertEqual(result.exit_code, 1)
            self.assertIn("already exists", result.stderr)
            self.assertEqual(box.paths.config.read_bytes(), before)
            self.assertEqual(box.db_rows("reality_connections"), db_before)
            self.assertEqual(len(box.processes.calls), calls)


class TrojanCaddySiteBackupRotationTests(unittest.TestCase):
    """Смена домена сайта Caddy в `xray-client` оставляет не больше N копий (VIREI-241)."""

    def test_update_trojan_caddy_site_domain_change_prunes_copies(self) -> None:
        with Sandbox() as box, running_xray(box):
            free_https_port(box)
            script_processes(box)
            script_caddy(box)
            setup = box.run_cli(
                "client", "add-trojan-connection", "Trojan", "10100", "old.example.com",
            )
            self.assertEqual((setup.exit_code, setup.stderr), (0, ""))
            conf_dir = box.paths.caddy_conf_dir
            old_path = conf_dir / "old.example.com.caddy"
            new_path = conf_dir / "new.example.com.caddy"
            old_site = old_path.read_text()
            for path in (old_path, new_path):
                for index in range(7):
                    path.with_name(f"{path.name}.bak.2026010100000000{index:04d}").write_text("old\n")
            update = box.run_cli("client", "update-trojan-connection", "Trojan", "--domain", "new.example.com")
            self.assertEqual((update.exit_code, update.stderr), (0, ""))

            old_copies = sorted(conf_dir.glob("old.example.com.caddy.bak.*"))
            new_copies = sorted(conf_dir.glob("new.example.com.caddy.bak.*"))
            self.assertFalse(old_path.exists())
            self.assertTrue(new_path.exists())
            self.assertEqual(len(old_copies), sites.SITE_BACKUP_KEEP)
            self.assertEqual(old_copies[-1].read_text(), old_site)
            self.assertEqual(len(new_copies), sites.SITE_BACKUP_KEEP)

if __name__ == "__main__":
    unittest.main()
