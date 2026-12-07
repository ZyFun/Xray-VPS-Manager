"""VIREI-90 (T6). Контракты CLI, меню и уведомлений перед переносом маршрутизации."""

from configparser import ConfigParser
import hashlib
from io import StringIO
import json
from pathlib import Path
import re
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.support.route_probe import access_log, script_xray_state
from tests.test_connection_menu_characterization import ACTION_END, ACTION_START, normalize_output
from tests.test_default_outbound import CASCADE_LINK, VLESS_LINK
from tests.test_routing_apply_characterization import TRACE, curl
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.clients import repository as clients
from xray_vps_manager.clients import routes as client_routes
from xray_vps_manager.core import settings
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import bypass as bypass_db
from xray_vps_manager.telegram import settings as telegram_settings
from xray_vps_manager.xray.invariants import validate


FIXTURES = Path(__file__).parent / "fixtures/routing"
WARNING_CODE = "ACTIVITY_XRAY_GEOIP_WARNING_CODE"
PREVIOUS_STRATEGY = "ACTIVITY_XRAY_GEOIP_PREVIOUS_DOMAIN_STRATEGY"
DIRECT = ("direct", "blocked")
RESTART = ("systemctl", "restart", "xray")
ANSI_COLOR = re.compile(r"\x1b\[[0-9;]*m")
IP_URLS = ("https://ifconfig.me/ip", "https://icanhazip.com", "https://checkip.amazonaws.com")
TARGET_URL = "https://target.example/"
FOREIGN_URL = "https://example.com/"
TELEGRAM_URL = "https://api.telegram.org/botfixture-token/sendMessage"


class InteractiveInput(StringIO):
    def isatty(self):
        return True


class RoutingT6Tests(TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.enterContext(runtime(self.box))
        self.enterContext(mock.patch("socket.getaddrinfo", return_value=[]))
        self.enterContext(mock.patch("ssl.SSLContext.wrap_socket"))
        self.enterContext(mock.patch.dict("os.environ", {"NO_COLOR": "1", "XRAY_MANAGER_DEBUG": "0"}))
        self.path = self.box.paths.config
        self.profile = self.box.paths.warp_dir / "wgcf-profile.conf"
        self.processes = self.box.processes
        self.candidate = self.path.with_suffix(".json.tmp")
        self.validate_candidate = (
            str(self.box.paths.xray_bin), "run", "-test", "-format", "json",
            "-config", str(self.candidate),
        )
        self.restarts = []
        self.processes.script({
            RESTART: self.record_restart,
            "/usr/local/bin/xray version": self.processes.ok("Xray 26.1.1\n"),
        })
        for url in IP_URLS:
            self.processes.script({
                curl(10808, url): self.processes.ok("192.0.2.10"),
                curl(10809, url): self.processes.ok("192.0.2.20"),
                curl(10809, url, bypass=True): self.processes.ok("192.0.2.30"),
            })
        self.processes.script({
            curl(10809, TRACE): self.processes.ok("ip=192.0.2.20\nwarp=on\n"),
            curl(10819, TRACE): self.processes.ok("ip=192.0.2.10\nwarp=off\n"),
        })
        self.transcript = []

    def record_restart(self, *_args, **_kwargs):
        self.restarts.append(self.path.read_bytes())
        return self.processes.ok()

    def assert_processes(self, offset, validations, restarts):
        calls = self.processes.calls[offset:]
        self.assertEqual(calls.count(self.validate_candidate), validations)
        self.assertEqual(calls.count(RESTART), restarts)

    def config_backups(self):
        return set(self.path.parent.glob("config.json.bak.*"))

    def cli(self, family, *args, stdin="", code=0, processes=(0, 0), backups=0):
        previous_backups = self.config_backups()
        offset = len(self.processes.calls)
        result = self.box.run_cli(family, *args, stdin=stdin)
        self.assertEqual(result.exit_code, code, result.stdout + result.stderr)
        self.assert_processes(offset, *processes)
        self.assertEqual(len(self.config_backups() - previous_backups), backups)
        command = {"cascade": "set-cascade", "bypass": "set-bypass"}.get(family, family)
        self.record_output(f"xray-{command} {' '.join(args)}", result)
        return result

    def menu(self, submenu, *answers, processes=(0, 0), backups=0, error=False):
        previous_backups = self.config_backups()
        offset = len(self.processes.calls)
        result = self.box.run_menu(("3", submenu, *answers, "0", "0", "0"))
        self.assertEqual(result.exit_code, 0, result.stdout + result.stderr)
        self.assertNotIn("Ввод закрыт", result.stdout)
        self.assertNotIn("Неизвестный пункт", result.stdout)
        self.assertEqual(bool(result.stderr), error, result.stderr)
        self.assert_processes(offset, *processes)
        self.assertEqual(len(self.config_backups() - previous_backups), backups)
        actions = list(ACTION_START.finditer(result.stdout))
        self.assertEqual(len(actions), 2, result.stdout)
        end = ACTION_END.search(result.stdout, actions[-1].end())
        self.assertIsNotNone(end, result.stdout)
        self.record_output(f"xray-menu 3 {submenu} {' '.join(answers)}", result,
                           stdout=result.stdout[actions[-1].start():end.end()])
        return result

    def record_output(self, label, result, *, stdout=None):
        stdout = result.stdout if stdout is None else stdout
        output = normalize_output(self.box, ANSI_COLOR.sub("", stdout)) if stdout else ""
        error = normalize_output(self.box, ANSI_COLOR.sub("", result.stderr)) if result.stderr else ""
        self.transcript.append(f"$ {label}\nexit: {result.exit_code}\nstdout:\n{output}stderr:\n{error}")

    def golden(self, scenario, **files):
        self.box.assert_golden(f"routing/t6/{scenario}", {
            "transcript.txt": "\n".join(self.transcript), **files,
        })

    def assert_routes(self, tags, catchall=None, *, config=None):
        config = self.box.config() if config is None else config
        validate(config)
        self.assertEqual([outbound["tag"] for outbound in config["outbounds"]], list(tags))
        rules = config["routing"]["rules"]
        expected = [] if catchall is None else [
            {"type": "field", "network": "tcp,udp", "outboundTag": catchall},
        ]
        self.assertEqual([rule for rule in rules if rule.get("network") == "tcp,udp"], expected)
        if expected:
            self.assertEqual(rules[-1], expected[0])

    def assert_warning(self, region, source):
        config = self.box.config()
        tag = f"geoip-warning-{region}"
        outbounds = {outbound["tag"]: outbound for outbound in config["outbounds"]}
        self.assertEqual(outbounds[tag], {**outbounds[source], "tag": tag})
        self.assertEqual(
            [rule for rule in config["routing"]["rules"] if rule.get("outboundTag") == tag],
            [{"type": "field", "ip": [f"geoip:{region.lower()}"], "outboundTag": tag}],
        )
        self.assertEqual(config["routing"]["domainStrategy"], "IPOnDemand")

    def assert_probe(self, tag, port, target):
        temporary = self.processes.probes[-1]
        self.assertEqual(
            [(entry["protocol"], entry["listen"], entry["port"])
             for entry in temporary["inbounds"] if entry.get("tag") == tag],
            [("socks", "127.0.0.1", port)],
        )
        self.assertEqual(
            [rule.get("outboundTag") for rule in temporary["routing"]["rules"]
             if tag in rule.get("inboundTag", [])],
            [] if target is None else [target],
        )

    def assert_restored(self, original):
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse(self.candidate.exists())

    def assert_bypass_probe(self, original):
        self.assert_probe("bypass-test-socks", 10809, "bypass-edge")
        self.assert_probe("bypass-route-test-socks", 18109, None)
        working = json.loads(original)
        temporary = self.processes.probes[-1]
        forced_rule = {"type": "field", "inboundTag": ["bypass-test-socks"], "outboundTag": "bypass-edge"}
        self.assertEqual(temporary["outbounds"], working["outbounds"])
        self.assertEqual(temporary["routing"], {
            **working["routing"], "rules": [forced_rule, *[r for r in working["routing"]["rules"] if r.get("outboundTag") != "api"]],
        })

    def assert_warp_normal_route_probe(self, working):
        self.assert_probe("warp-verify-disabled-socks", 10819, None)
        temporary = self.processes.probes[-1]
        self.assertEqual(temporary["outbounds"], working["outbounds"])
        self.assertEqual(temporary["routing"], {**working["routing"], "rules": [r for r in working["routing"]["rules"] if r.get("outboundTag") != "api"]})

    def add_cascade(self, name, link=CASCADE_LINK, *options):
        return self.cli("cascade", "add", name, *options, stdin=f"{link}\n", processes=(1, 1), backups=1)

    def add_bypass(self, region="RU"):
        return self.cli("bypass", "add", "edge", "--region", region,
                        stdin=f"{VLESS_LINK}\n", processes=(1, 1), backups=1)

    def bypass_record(self):
        with database.session() as connection:
            return bypass_db.get_route(connection, "bypass-edge")

    def test_cascade_lifecycle(self):
        self.cli("cascade", "status")
        self.assert_routes(DIRECT)
        self.add_cascade("north", CASCADE_LINK, "--country", "Финляндия")
        self.assert_routes(("direct", "cascade-north", "blocked"), "cascade-north")
        self.add_cascade("west", VLESS_LINK, "--country", "Нидерланды")
        initial_tags = ("direct", "cascade-north", "cascade-west", "blocked")
        self.assert_routes(initial_tags, "cascade-north")

        original = self.path.read_bytes()
        self.cli("cascade", "country", "west", "Другая страна")
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(clients.load_db_sql()["cascadeRoutes"]["cascade-west"]["country"], "Другая страна")
        self.assert_routes(initial_tags, "cascade-north")

        self.cli("cascade", "use", "west", processes=(1, 1), backups=1)
        active_tags = ("direct", "cascade-west", "cascade-north", "blocked")
        self.assert_routes(active_tags, "cascade-west")
        self.cli("cascade", "status")
        self.assert_routes(active_tags, "cascade-west")
        original = self.path.read_bytes()
        probe_offset = len(self.processes.calls)
        self.cli("cascade", "test", "north", processes=(0, 0))
        probe_calls = [
            call for call in self.processes.calls[probe_offset:]
            if call == RESTART or call[0] == "curl"
        ]
        self.assertEqual(probe_calls, [curl(10808, url) for url in IP_URLS])
        self.assert_probe("cascade-test-socks", 10808, "cascade-north")
        temporary_rules = self.processes.probes[-1]["routing"]["rules"]
        self.assertEqual(temporary_rules, [
            {"type": "field", "inboundTag": ["cascade-test-socks"], "outboundTag": "cascade-north"},
            *[r for r in json.loads(original)["routing"]["rules"] if r.get("outboundTag") != "api"],
        ])
        self.assert_restored(original)
        self.assert_routes(active_tags, "cascade-west")

        self.cli("cascade", "remove", "west", processes=(1, 1), backups=1)
        self.assert_routes(("direct", "cascade-north", "blocked"), "cascade-north")
        self.assertNotIn("cascade-west", clients.load_db_sql()["cascadeRoutes"])
        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        self.assert_routes(("direct", "cascade-north", "blocked"))
        self.golden("cascade")

    def test_missing_country_stays_empty_and_uses_cascade_name(self):
        """XR-REV-027 исправлен в VIREI-156: вместо выдуманной страны — пустое значение и имя.

        Явно изменённое ожидание T6 после R6.4; остальные контракты маршрутов сохранены.
        """
        for name, link in (("north", CASCADE_LINK), ("west", VLESS_LINK), ("south", VLESS_LINK)):
            self.add_cascade(name, link)
        self.cli("cascade", "status")
        self.assert_routes(("direct", "cascade-north", "cascade-west", "cascade-south", "blocked"),
                           "cascade-north")
        routes = clients.load_db_sql()["cascadeRoutes"]
        self.assertEqual({tag: record["country"] for tag, record in routes.items()}, {
            "cascade-north": "", "cascade-west": "", "cascade-south": "",
        })
        self.assertEqual({item["tag"]: item["display"] for item in client_routes.route_options(
            {"cascadeRoutes": routes}, self.box.config(),
        )}, {"cascade-north": "north", "cascade-west": "west", "cascade-south": "south"})
        self.golden("cascade-country-defaults")

    def test_unknown_cascade_and_bypass_subcommands_show_usage(self):
        """Исправлено в VIREI-157, XR-REV-035: опечатка печатает usage с кодом 1 вместо add."""
        original = self.path.read_bytes()
        cascade = self.cli("cascade", "lst", code=1)
        bypass = self.cli("bypass", "lst", code=1)
        for result in (cascade, bypass):
            self.assertEqual(result.stderr, "")
            self.assertTrue(result.stdout.startswith("Usage:\n"))
        self.cli("cascade", "--help")
        self.cli("bypass", "--help")
        self.assertEqual(self.path.read_bytes(), original)
        self.golden("unknown-subcommand")

    def configure_telegram(self):
        telegram_settings.save_db({
            "enabled": True, "token": "fixture-token", "chatId": "101", "routeMode": "direct",
        })
        self.processes.script({
            ("curl", "-fsS", "--connect-timeout", "10", "--max-time", "30", "-H",
             "Content-Type: application/json", "-d", json.dumps(
                 {"chat_id": "101", "text": self.telegram_text(title, region, label),
                  "disable_web_page_preview": True}, ensure_ascii=False), TELEGRAM_URL):
                self.processes.ok('{"ok":true,"result":{"message_id":1}}')
            for title, region, label in (
                ("включён", "RU", "Россия"), ("изменён", "DE", "Германия"),
                ("отключён", "DE", "Германия"), ("включён", "DE", "Германия"),
                ("удалён", "DE", "Германия"),
            )
        })

    @staticmethod
    def telegram_text(title, region, label):
        text = f"Xray VPS Manager: GeoIP bypass {title}\nRegion: {region} / {label}\nOutbound: bypass-edge"
        if title != "удалён":
            text += f"\nRoute: geoip:{region.lower()} -> geoip-warning-{region} -> bypass-edge"
        return text

    def telegram_messages(self):
        return [json.loads(call[call.index("-d") + 1])
                for call in self.processes.calls if call[-1] == TELEGRAM_URL]

    def script_bypass_split(self, *, default_separator=False):
        target, explicit_foreign, default_foreign = (FIXTURES / "bypass-access.log").read_text().splitlines()
        foreign = default_foreign if default_separator else explicit_foreign
        log = self.box.paths.access_log
        log.parent.mkdir(parents=True, exist_ok=True)

        def reply(line):
            def probe(*_args, **_kwargs):
                with access_log(self.box).open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
                return self.processes.ok("200")
            return probe

        for url, line in ((TARGET_URL, target), (FOREIGN_URL, foreign)):
            command = curl(18109, url, bypass=True)
            self.processes.script({(*command[:-1], "-o", "/dev/null", "-w", "%{http_code}", url): reply(line)})

    def test_bypass_lifecycle_and_telegram_notifications(self):
        self.configure_telegram()
        self.cli("bypass", "status")
        self.assert_routes(DIRECT)
        self.add_cascade("north")
        base_tags = ("direct", "cascade-north", "blocked")
        self.assert_routes(base_tags, "cascade-north")
        self.add_bypass()
        disabled_tags = ("direct", "bypass-edge", "cascade-north", "blocked")
        self.assert_routes((*disabled_tags, "geoip-warning-RU"), "cascade-north")
        self.assert_warning("RU", "bypass-edge")
        self.assertTrue(self.bypass_record()["enabled"])
        self.cli("bypass", "region", "edge", "DE", processes=(1, 1), backups=1)
        enabled_tags = (*disabled_tags, "geoip-warning-DE")
        self.assert_routes(enabled_tags, "cascade-north")
        self.assert_warning("DE", "bypass-edge")
        self.assertEqual(self.bypass_record()["regionCode"], "DE")

        original = self.path.read_bytes()
        self.cli("bypass", "target", "edge", TARGET_URL)
        self.assertEqual(self.bypass_record()["testTarget"], TARGET_URL)
        self.assertEqual(self.path.read_bytes(), original)
        self.assert_routes(enabled_tags, "cascade-north")
        self.cli("bypass", "status")
        self.assert_routes(enabled_tags, "cascade-north")
        self.script_bypass_split()
        self.cli("bypass", "test", "edge", processes=(0, 0))
        self.assert_bypass_probe(original)
        self.assert_restored(original)
        self.assert_routes(enabled_tags, "cascade-north")

        self.cli("bypass", "disable", "edge", processes=(1, 1), backups=1)
        self.assert_routes(disabled_tags, "cascade-north")
        self.assertFalse(self.bypass_record()["enabled"])
        self.cli("bypass", "enable", "edge", processes=(1, 1), backups=1)
        self.assert_routes(enabled_tags, "cascade-north")
        self.assert_warning("DE", "bypass-edge")
        self.assertTrue(self.bypass_record()["enabled"])
        self.cli("bypass", "remove", "edge", processes=(1, 1), backups=1)
        self.assert_routes(base_tags, "cascade-north")
        self.assertIsNone(self.bypass_record())

        messages = self.telegram_messages()
        self.assertEqual(len(messages), 5)
        self.assertEqual({message["chat_id"] for message in messages}, {"101"})
        self.assertTrue(all(message["disable_web_page_preview"] for message in messages))
        self.golden("bypass", **{"telegram.json": json.dumps(messages, ensure_ascii=False, indent=2) + "\n"})

    def test_bypass_foreign_route_with_default_separator_fails(self):
        """Текущее поведение, баг XR-REV-004: bypass test не читает маршрут с разделителем >>."""
        self.add_bypass("DE")
        self.cli("bypass", "target", "edge", TARGET_URL)
        self.script_bypass_split(default_separator=True)
        original = self.path.read_bytes()
        result = self.cli("bypass", "test", "edge", code=1, processes=(0, 0))
        self.assertIn("OK route TARGET", result.stdout)
        self.assertIn("FAIL route FOREIGN https://example.com/ -> no access.log route; 200", result.stdout)
        self.assertIn("GeoIP bypass test failed.", result.stderr)
        self.assertIn("no access.log route", result.stdout)
        self.assert_bypass_probe(original)
        self.assert_restored(original)
        self.assert_routes(("direct", "bypass-edge", "blocked", "geoip-warning-DE"))
        self.golden("bypass-default-access-separator")

    def test_bypass_changes_preserve_independent_warning_for_same_region(self):
        """VIREI-155 исправляет XR-REV-009: disable/remove/region сохраняют warning прежнего региона на catch-all."""
        for action, args, expected_tags in (
            ("disable", (), ("direct", "bypass-edge", "blocked", "geoip-warning-RU")),
            ("remove", (), (*DIRECT, "geoip-warning-RU")),
            ("region", ("DE",), ("direct", "bypass-edge", "blocked", "geoip-warning-RU", "geoip-warning-DE")),
        ):
            with self.subTest(action=action):
                # После исправления повторный выбор сохранённого warning — no-op без рестарта/бэкапа.
                changed = int(action == "disable")
                self.menu("4", "1", "1", processes=(1, changed), backups=changed)
                self.assert_warning("RU", "direct")
                self.add_bypass()
                self.assert_warning("RU", "bypass-edge")
                self.cli("bypass", action, "edge", *args, processes=(1, 1), backups=1)
                self.assert_routes(expected_tags)
                self.assertEqual(self.box.env()[WARNING_CODE], "RU")
                self.assert_warning("RU", "direct")
                if action == "region":
                    self.assert_warning("DE", "bypass-edge")
        self.assertEqual(self.telegram_messages(), [])
        self.golden("bypass-warning-conflict")

    def test_bypass_candidate_rejection_compensates_and_sends_no_telegram(self):
        self.configure_telegram()
        self.add_bypass("DE")
        config = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        rows = self.box.db_rows("bypass_routes")
        self.processes.script({self.validate_candidate: self.processes.result(1, stderr="invalid route")})
        self.cli("bypass", "region", "edge", "RU", code=1, processes=(1, 0))
        self.assertEqual(self.path.read_bytes(), config)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)
        self.assertEqual(self.box.db_rows("bypass_routes"), rows)
        self.assertEqual(len(self.telegram_messages()), 1)
        self.assert_routes(("direct", "bypass-edge", "blocked", "geoip-warning-DE"))
        self.golden("bypass-rejected-candidate")

    def script_wgcf_download(self):
        binary = self.box.root / "usr/local/bin/wgcf"
        binary.parent.mkdir(parents=True, exist_ok=True)
        asset_url = "https://downloads.example/wgcf_linux_amd64"
        advertised = hashlib.sha256(b"expected release asset").hexdigest()
        downloaded = b"fixture with mismatching digest\n"
        self.enterContext(mock.patch("platform.machine", return_value="x86_64"))
        self.box.http.script({
            "https://api.github.com/repos/ViRb3/wgcf/releases/latest": self.box.http.json({
                "assets": [{"name": "wgcf_linux_amd64", "browser_download_url": asset_url,
                            "digest": f"sha256:{advertised}"}],
            }),
            asset_url: downloaded,
        })

        def register(_command, **kwargs):
            self.assertEqual(Path(kwargs["cwd"]), self.profile.parent)
            self.assertEqual(binary.read_bytes(), downloaded)
            self.assertNotEqual(hashlib.sha256(binary.read_bytes()).hexdigest(), advertised)
            self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
            (self.profile.parent / "wgcf-account.toml").write_text('device_id = "fixture-device"\n')
            return self.processes.ok("Fixture account registered.")

        def generate(_command, **kwargs):
            self.assertEqual(Path(kwargs["cwd"]), self.profile.parent)
            self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
            return self.processes.ok("Fixture profile generated.")

        self.processes.script({
            (str(binary), "register", "--accept-tos"): register,
            (str(binary), "generate"): generate,
        })
        return asset_url

    def test_warp_lifecycle_accepts_wgcf_with_wrong_digest(self):
        """Текущее поведение, баг XR-REV-019: пункт c, бинарник wgcf используется без сверки SHA256."""
        asset_url = self.script_wgcf_download()
        self.cli("warp", "status")
        self.assert_routes(DIRECT)
        self.cli("warp", "create", processes=(1, 1), backups=1)
        self.assertEqual([url for url, *_ in self.box.http.calls], [
            "https://api.github.com/repos/ViRb3/wgcf/releases/latest", asset_url,
        ])
        profile = (FIXTURES / "wgcf-profile.conf").read_bytes()
        self.assertEqual(self.profile.read_bytes(), profile)
        self.assertEqual(self.profile.stat().st_mode & 0o777, 0o640)
        self.assertEqual((self.profile.parent / "wgcf-account.toml").stat().st_mode & 0o777, 0o640)
        warp_tags = (*DIRECT, "warp-out")
        self.assert_routes(warp_tags)
        outbound = self.box.config()["outbounds"][-1]
        self.assertEqual(outbound["protocol"], "wireguard")
        expected_profile = ConfigParser()
        expected_profile.read_string(profile.decode("utf-8"))
        wireguard = outbound["settings"]
        self.assertEqual(wireguard["secretKey"], expected_profile["Interface"]["PrivateKey"])
        self.assertEqual(wireguard["peers"][0]["publicKey"], expected_profile["Peer"]["PublicKey"])
        self.assertEqual(wireguard["peers"][0]["endpoint"], "profile.example:2408")
        self.cli("warp", "status")
        self.assert_routes(warp_tags)

        original = self.path.read_bytes()
        self.cli("warp", "test", processes=(0, 0))
        self.assert_probe("warp-test-socks", 10809, "warp-out")
        self.assert_restored(original)
        self.assert_routes(warp_tags)

        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.assert_routes(warp_tags, "warp-out")
        self.cli("warp", "status")
        self.assert_routes(warp_tags, "warp-out")

        original = self.path.read_bytes()
        normal_trace = curl(10819, TRACE)
        self.processes.script({normal_trace: self.processes.ok("ip=192.0.2.20\nwarp=on\n")})
        script_xray_state(self.box, ActiveState='active', SubState='running', MainPID='4321')
        probes = len(self.processes.probes)
        result = self.cli("warp", "verify-disabled", code=1, processes=(0, 0))
        self.assertIn("requires xray.service to be confirmed stopped", result.stderr)
        self.assertEqual(len(self.processes.probes), probes)
        self.assert_restored(original)
        self.assert_routes(warp_tags, "warp-out")

        self.processes.script({normal_trace: self.processes.ok("ip=192.0.2.10\nwarp=off\n")})
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        self.assert_warp_normal_route_probe(self.box.config())
        self.assert_routes(warp_tags)

        original = self.path.read_bytes()
        result = self.cli("warp", "verify-disabled", processes=(0, 0))
        self.assertIn("OK configured route in temporary Xray does not use WARP -> ip=192.0.2.10 warp=off", result.stdout)
        self.assert_warp_normal_route_probe(json.loads(original))
        self.assert_restored(original)
        self.assert_routes(warp_tags)

        self.cli("warp", "remove", processes=(1, 1), backups=1)
        self.assert_routes(DIRECT)
        self.assertEqual(self.profile.read_bytes(), profile)
        self.golden("warp")

    def test_warp_disable_uses_first_cascade_instead_of_previous_active_cascade(self):
        """Текущее поведение, баг XR-REV-019: остаток пункта a, предыдущий catch-all теряется."""
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        tags = ("direct", "cascade-north", "cascade-west", "blocked")
        config = self.box.config()
        # Порядок outbounds и активный catch-all независимы в импортированном конфиге.
        config["routing"]["rules"][-1]["outboundTag"] = "cascade-west"
        self.path.write_text(json.dumps(config) + "\n")
        self.assert_routes(tags, "cascade-west")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.assert_routes((*tags, "warp-out"), "warp-out")
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        self.assert_routes((*tags, "warp-out"), "cascade-north")
        self.golden("warp-previous-cascade")

    def test_geoip_menu_clones_active_catchall_and_restores_env(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        tags = ("direct", "cascade-north", "cascade-west", "blocked")
        config = self.box.config()
        # Допустимый импортированный конфиг, где catch-all указывает на второй каскад.
        config["routing"]["rules"][-1]["outboundTag"] = "cascade-west"
        config["routing"]["domainStrategy"] = "IPIfNonMatch"
        self.path.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n")
        env = self.box.env()
        self.assert_routes(tags, "cascade-west")
        self.menu("4", "1", "1", processes=(1, 1), backups=1)
        self.assert_routes((*tags, "geoip-warning-RU"), "cascade-west")
        self.assert_warning("RU", "cascade-west")
        self.assertEqual(self.box.env()[WARNING_CODE], "RU")
        self.assertEqual(self.box.env()[PREVIOUS_STRATEGY], "IPIfNonMatch")
        self.menu("4", "2", processes=(1, 1), backups=1)
        self.assert_routes(tags, "cascade-west")
        self.assertEqual(self.box.config()["routing"]["domainStrategy"], "IPIfNonMatch")
        self.assertEqual(self.box.env()[WARNING_CODE], "")
        self.assertNotIn(PREVIOUS_STRATEGY, self.box.env())
        for key, value in env.items():
            self.assertEqual(self.box.env()[key], value)
        self.golden("geoip-menu")

    def test_geoip_menu_clones_warp_when_a_cascade_is_configured(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        tags = ("direct", "cascade-north", "blocked", "warp-out")
        self.assert_routes(tags, "warp-out")

        self.menu("4", "1", "1", processes=(1, 1), backups=1)
        self.assert_routes((*tags, "geoip-warning-RU"), "warp-out")
        self.assert_warning("RU", "warp-out")
        self.menu("4", "2", processes=(1, 1), backups=1)
        self.assert_routes(tags, "warp-out")
        self.golden("geoip-menu-warp")

    def test_geoip_menu_rolls_back_when_env_cannot_be_written(self):
        original = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        with mock.patch.object(settings, "write_env", side_effect=OSError("env denied")):
            self.menu("4", "1", "1", processes=(1, 2), backups=1, error=True)
        self.assert_restored(original)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)
        self.assert_routes(DIRECT)
        self.golden("geoip-menu-env-failure")

    def test_torrent_menu_status_allow_block_and_noop(self):
        self.add_cascade("north")
        tags = ("direct", "cascade-north", "blocked")
        self.assert_routes(tags, "cascade-north")
        blocked = {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"}
        blocked_rules = self.box.config()["routing"]["rules"]
        self.assertIn(blocked, blocked_rules)
        allowed_rules = [rule for rule in blocked_rules if rule != blocked]
        reblocked_rules = [allowed_rules[0], blocked, *allowed_rules[1:]]
        for action, expected, changed in (
            ("1", blocked_rules, False),
            ("3", allowed_rules, True),
            ("1", allowed_rules, False),
            ("2", reblocked_rules, True),
            ("2", reblocked_rules, False),
        ):
            with self.subTest(action=action):
                self.menu("3", action, processes=(int(changed), int(changed)), backups=int(changed))
                self.assert_routes(tags, "cascade-north")
                self.assertEqual(self.box.config()["routing"]["rules"], expected)
        self.golden("torrent-menu")
