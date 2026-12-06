"""Регрессия XR-REV-019 (b): `xray-warp` правит `/etc/hosts` только с согласия и умеет снимать пин.

При сбое TLS к `api.cloudflareclient.com` менеджер раньше молча пинил найденный IPv4 в `/etc/hosts`
и удалял все строки с этим именем, включая чужие. Теперь: вопрос в интерактиве, `--pin-hosts` /
`--no-pin-hosts` для неинтерактивного вызова, без TTY и флага — только `WARN`; правится только строка с
управляемым комментарием, чужая строка блокирует пин; `xray-warp remove` снимает управляемую строку.
"""

from contextlib import contextmanager, nullcontext
from io import StringIO
import json
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.commands import warp as warp_cli
from xray_vps_manager.routing import warp

WORKING_IP = "8.47.69.1"
MANAGED_LINE = f"{WORKING_IP} {warp.API_HOST} {warp.HOSTS_PIN_COMMENT}"
BASE_HOSTS = "127.0.0.1 localhost\n::1 localhost ip6-localhost\n"


class HostsFileTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.box = self.enterContext(Sandbox())
        self.hosts = self.box.paths.hosts
        self.dir = self.hosts.parent
        self.dir.mkdir(parents=True, exist_ok=True)

    def write_hosts(self, text: str) -> None:
        self.hosts.write_text(text)

    def backups(self) -> list:
        return sorted(self.dir.glob("hosts.bak.xray-warp.*"))

    def run_tls_check(self, pin_hosts=None, tty=False, answer="n", *, before_answer=None, dns_works=False):
        """Сбой TLS через DNS и успешное соединение с запасным IPv4."""
        output = StringIO()

        def connect(address, *, timeout):
            self.assertEqual((address[1], timeout), (443, 6))
            if address[0] == WORKING_IP or dns_works and address[0] == warp.API_HOST:
                return nullcontext(object())
            raise OSError("TLS unavailable")

        def reply(prompt):
            if before_answer:
                before_answer()
            if answer is EOFError:
                raise EOFError
            return answer

        with (
            mock.patch("socket.create_connection", side_effect=connect),
            mock.patch("socket.getaddrinfo", return_value=[(None, None, None, None, ("8.6.112.1", 443))]),
            mock.patch("ssl.SSLContext.wrap_socket", return_value=nullcontext()) as tls,
            mock.patch("builtins.input", side_effect=reply) as prompt,
            mock.patch("sys.stdin.isatty", return_value=tty),
            mock.patch("sys.stdout", output),
        ):
            warp.ensure_cloudflare_api_tls(
                pin_hosts=pin_hosts, confirm_pin=warp_cli._interactive_pin(), progress=print,
            )
        tls.assert_called_once()
        self.assertEqual(tls.call_args.kwargs["server_hostname"], warp.API_HOST)
        return output.getvalue(), prompt


class PinWithoutConsentTests(HostsFileTestCase):
    def test_interactive_no_answer_keeps_hosts_and_shows_line(self) -> None:
        self.write_hosts(BASE_HOSTS)

        output, prompt = self.run_tls_check(tty=True, answer="n")

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS)
        self.assertEqual(self.backups(), [])
        prompt.assert_called_once()
        self.assertIn(MANAGED_LINE, output + prompt.call_args[0][0])

    def test_interactive_eof_keeps_hosts(self) -> None:
        self.write_hosts(BASE_HOSTS)
        self.run_tls_check(tty=True, answer=EOFError)

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS)
        self.assertEqual(self.backups(), [])

    def test_no_tty_without_flag_warns_and_keeps_hosts(self) -> None:
        self.write_hosts(BASE_HOSTS)

        output, prompt = self.run_tls_check(tty=False)

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS)
        self.assertEqual(self.backups(), [])
        prompt.assert_not_called()
        self.assertIn("WARN", output)
        self.assertIn("--pin-hosts", output)

    def test_no_pin_hosts_flag_keeps_hosts_even_in_tty(self) -> None:
        self.write_hosts(BASE_HOSTS)

        output, prompt = self.run_tls_check(pin_hosts=False, tty=True)

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS)
        self.assertEqual(self.backups(), [])
        prompt.assert_not_called()
        self.assertIn("WARN", output)


class PinWithConsentTests(HostsFileTestCase):
    def test_failed_replace_keeps_original_hosts_and_removes_staging(self) -> None:
        self.write_hosts(BASE_HOSTS)
        with mock.patch("os.replace", side_effect=OSError("cannot replace hosts")):
            with self.assertRaisesRegex(OSError, "cannot replace hosts"):
                self.run_tls_check(pin_hosts=True)

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS)
        backups = self.backups()
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), BASE_HOSTS)
        self.assertEqual(list(self.dir.glob(".hosts.*")), [])

    def test_interactive_yes_adds_one_managed_line_with_backup(self) -> None:
        self.write_hosts(BASE_HOSTS)

        self.run_tls_check(tty=True, answer="y")

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS + MANAGED_LINE + "\n")
        backups = self.backups()
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), BASE_HOSTS)

    def test_pin_hosts_flag_without_tty_adds_line(self) -> None:
        self.write_hosts(BASE_HOSTS)

        _, prompt = self.run_tls_check(pin_hosts=True, tty=False)

        prompt.assert_not_called()
        self.assertEqual(self.hosts.read_text(), BASE_HOSTS + MANAGED_LINE + "\n")

    def test_previous_managed_line_is_replaced(self) -> None:
        self.write_hosts(BASE_HOSTS + f"8.6.112.9 {warp.API_HOST} {warp.HOSTS_PIN_COMMENT}\n")

        self.run_tls_check(pin_hosts=True)

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS + MANAGED_LINE + "\n")

    def test_foreign_line_for_same_host_is_kept_and_blocks_pin(self) -> None:
        foreign = f"1.2.3.4 {warp.API_HOST} # manual\n"
        self.write_hosts(BASE_HOSTS + foreign)

        output, _ = self.run_tls_check(pin_hosts=True, tty=True, answer="y")

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS + foreign)
        self.assertEqual(self.backups(), [])
        self.assertIn("WARN", output)
        self.assertIn("1.2.3.4", output)

    def test_changes_made_during_question_are_kept(self) -> None:
        self.write_hosts(BASE_HOSTS)
        edited = BASE_HOSTS + "10.0.0.5 added.example\n"

        self.run_tls_check(tty=True, answer="y", before_answer=lambda: self.write_hosts(edited))

        self.assertEqual(self.hosts.read_text(), edited + MANAGED_LINE + "\n")

    def test_foreign_line_added_during_question_blocks_pin(self) -> None:
        self.write_hosts(BASE_HOSTS)
        edited = BASE_HOSTS + f"1.2.3.4 {warp.API_HOST}\n"

        output, _ = self.run_tls_check(tty=True, answer="y", before_answer=lambda: self.write_hosts(edited))

        self.assertEqual(self.hosts.read_text(), edited)
        self.assertEqual(self.backups(), [])
        self.assertIn("1.2.3.4", output)

    def test_foreign_line_in_other_case_blocks_pin(self) -> None:
        foreign = "1.2.3.4 API.CloudflareClient.COM\n"
        self.write_hosts(BASE_HOSTS + foreign)

        output, _ = self.run_tls_check(pin_hosts=True)

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS + foreign)
        self.assertEqual(self.backups(), [])
        self.assertIn("WARN", output)

    def test_working_dns_does_not_touch_hosts(self) -> None:
        self.write_hosts(BASE_HOSTS)
        _, prompt = self.run_tls_check(pin_hosts=True, dns_works=True)

        prompt.assert_not_called()
        self.assertEqual(self.hosts.read_text(), BASE_HOSTS)


class RemoveUnpinTests(HostsFileTestCase):
    def setUp(self):
        super().setUp()
        self.enterContext(runtime(self.box))

    @contextmanager
    def remove_env(self, changed: bool):
        if changed:
            config = self.box.config()
            config["outbounds"].append({"tag": "warp-out", "protocol": "wireguard", "settings": {}})
            self.box.paths.config.write_text(json.dumps(config))
        yield

    def test_remove_drops_only_managed_line(self) -> None:
        foreign = f"1.2.3.4 {warp.API_HOST}\n"
        original = BASE_HOSTS + foreign + MANAGED_LINE + "\n" + "10.0.0.1 other.example\n"
        self.write_hosts(original)

        with self.remove_env(changed=True):
            result = self.box.run_cli("warp", "remove")
        self.assertEqual(result.exit_code, 0, result.stderr)

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS + foreign + "10.0.0.1 other.example\n")
        backups = self.backups()
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), original)

    def test_remove_unpins_when_warp_config_already_removed(self) -> None:
        self.write_hosts(BASE_HOSTS + MANAGED_LINE + "\n")

        with self.remove_env(changed=False):
            result = self.box.run_cli("warp", "remove")
        self.assertEqual(result.exit_code, 0, result.stderr)

        self.assertEqual(self.hosts.read_text(), BASE_HOSTS)
        self.assertEqual(len(self.backups()), 1)

    def test_remove_without_managed_line_changes_nothing(self) -> None:
        original = BASE_HOSTS + f"1.2.3.4 {warp.API_HOST}\n"
        self.write_hosts(original)

        with self.remove_env(changed=True):
            result = self.box.run_cli("warp", "remove")
        self.assertEqual(result.exit_code, 0, result.stderr)

        self.assertEqual(self.hosts.read_text(), original)
        self.assertEqual(self.backups(), [])


class HostsLinesTests(unittest.TestCase):
    def test_pin_lines_replaces_managed_and_keeps_others(self) -> None:
        lines = ["127.0.0.1 localhost", f"9.9.9.9 {warp.API_HOST} {warp.HOSTS_PIN_COMMENT}", "# comment"]

        result = warp.pin_hosts_lines(lines, WORKING_IP, warp.API_HOST, warp.HOSTS_PIN_COMMENT)

        self.assertEqual(result, ["127.0.0.1 localhost", "# comment", MANAGED_LINE])

    def test_unpin_lines_keeps_foreign_lines(self) -> None:
        lines = [f"1.2.3.4 {warp.API_HOST}", MANAGED_LINE]

        self.assertEqual(warp.unpin_hosts_lines(lines, warp.HOSTS_PIN_COMMENT), [f"1.2.3.4 {warp.API_HOST}"])

    def test_foreign_lines_ignore_comments_and_managed_line(self) -> None:
        lines = [f"# 1.2.3.4 {warp.API_HOST}", MANAGED_LINE, f"5.6.7.8 alias {warp.API_HOST}"]

        self.assertEqual(
            warp.foreign_hosts_lines(lines, warp.API_HOST, warp.HOSTS_PIN_COMMENT),
            [f"5.6.7.8 alias {warp.API_HOST}"],
        )

    def test_foreign_lines_match_names_case_insensitively(self) -> None:
        lines = ["1.2.3.4 Api.CloudflareClient.Com"]

        self.assertEqual(warp.foreign_hosts_lines(lines, warp.API_HOST, warp.HOSTS_PIN_COMMENT), lines)


class MainArgsTests(unittest.TestCase):
    def test_expected_profile_errors_keep_their_messages_in_debug_mode(self):
        import os

        with Sandbox() as box, mock.patch.dict(os.environ, {"XRAY_MANAGER_DEBUG": "1"}):
            missing = box.run_cli("warp", "test")
            self.assertEqual(missing.exit_code, 1)
            self.assertEqual(missing.stderr, "ERROR: WARP profile is missing. Run: xray-warp create\n")

            profile = box.paths.wgcf_profile
            profile.parent.mkdir()
            profile.write_text("[Interface]\nAddress=192.0.2.1/32\n")
            invalid = box.run_cli("warp", "status")
            self.assertEqual(invalid.exit_code, 0)
            self.assertEqual(invalid.stderr, f"ERROR: Invalid WireGuard profile: {profile}\n")
            self.assertIn("invalid profile", invalid.stdout)
            self.assertEqual(box.processes.calls, [])

    def test_create_and_enable_options_are_accepted_before_root(self) -> None:
        from tests.support.sandbox import Sandbox
        import os
        for command, options in (
            ('create', ()), ('create', ('--force',)), ('create', ('--pin-hosts',)),
            ('create', ('--no-pin-hosts', '--force')),
            ('enable', ()), ('enable', ('--pin-hosts',)), ('enable', ('--no-pin-hosts',)),
        ):
            with self.subTest(command=command, options=options), Sandbox() as box:
                with mock.patch.object(os, 'geteuid', return_value=1000):
                    result = box.run_cli('warp', command, *options)
                self.assertEqual((result.exit_code, result.stdout, result.stderr),
                                 (1, '', 'ERROR: Run this script as root.\n'))
                self.assertFalse(box.processes.calls or box.http.calls)

    def test_pin_choice_preserves_three_states(self) -> None:
        for args, expected in (((), None), (('--pin-hosts',), True), (('--no-pin-hosts',), False)):
            with self.subTest(args=args):
                self.assertIs(warp_cli.pin_hosts_choice(warp_cli.parse_flags(args, warp_cli.PIN_HOSTS_FLAGS)), expected)

    def test_bad_flags_print_usage_to_stderr_and_exit_2(self) -> None:
        from tests.support.sandbox import Sandbox
        cases = [
            ('create', '--unknown'),
            ('create', '--pin-hosts', '--no-pin-hosts'),
            ('create', '--force', '--force'),
            ('enable', '--force'),
            ('enable', '--unknown'),
            ('remove', '--pin-hosts'),
        ]
        for args in cases:
            with self.subTest(args=args), Sandbox() as box:
                before = box.config()
                result = box.run_cli('warp', *args)
                self.assertEqual((result.exit_code, result.stdout), (2, ''))
                self.assertIn('Usage:', result.stderr)
                self.assertFalse(box.processes.calls or box.http.calls)
                self.assertEqual(box.config(), before)


if __name__ == "__main__":
    unittest.main()
