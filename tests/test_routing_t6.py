"""VIREI-90 (T6). Контракты CLI, меню и уведомлений перед переносом маршрутизации."""

from configparser import ConfigParser
from base64 import b64decode, b64encode
from contextlib import closing, contextmanager
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
from types import SimpleNamespace
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.support.route_probe import access_log, script_xray_state
from tests.test_client_characterization import XRAY, script_processes as script_client_processes
from tests.test_connection_menu_characterization import ACTION_END, ACTION_START, normalize_output
from tests.test_default_outbound import CASCADE_LINK, VLESS_LINK
from tests.test_routing_apply_characterization import TRACE, curl
from tests.test_routing_apply_compensation import free_lock, runtime
from xray_vps_manager.clients import repository as clients
from xray_vps_manager.clients import routes as client_routes
from xray_vps_manager.clients import service as client_service
from xray_vps_manager.commands import test as xray_test_command
from xray_vps_manager.core import fs, locks, settings, systemd
from xray_vps_manager.core.errors import ApplyConfigError, Cancelled, ConflictError, ValidationError
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import bypass as bypass_db
from xray_vps_manager.db.repositories import cascades as cascade_db
from xray_vps_manager.db.repositories import settings as sqlite_settings
from xray_vps_manager.routing import blocklist, cascade, geoip_warning, torrent, warp
from xray_vps_manager.xray import apply as xray_apply
from xray_vps_manager.xray import client_route_runtime, geoip
from xray_vps_manager.telegram import settings as telegram_settings
from xray_vps_manager.xray import bypass as bypass_config
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray import client_routes as client_route_config
from xray_vps_manager.xray.config import json_field, literal_port_ranges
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
ROUTING_CHILD_POPEN = subprocess.Popen


def routing_history_worker(config_dir, family, stop_at, *args):
    case = RoutingT6Tests()
    try:
        case.configure_sandbox(Sandbox(existing_config_dir=config_dir))
        if family == "warp":
            case.warp_until_boundary(args[0], stop_at)
        else:
            restart = systemd.restart_unit

            def after_restart(*argv, **kwargs):
                result = restart(*argv, **kwargs)
                if stop_at == "after restart":
                    os._exit(86)
                return result

            with mock.patch.object(systemd, "restart_unit", after_restart):
                result = case.box.run_cli(family, *args, stdin=CASCADE_LINK + "\n" if args[0] == "add" else "")
            case.assertEqual(result.exit_code, 0, result.stderr)
    finally:
        case.doCleanups()


class InteractiveInput(StringIO):
    def isatty(self):
        return True


class RoutingT6Tests(TestCase):
    @staticmethod
    def tcp_outbound(config, domain, *, inbound="vless-reality", email="", ip="203.0.113.1", port=443, network="tcp"):
        # Публичный TLS-адрес вне private/GeoIP. В этих фикстурах каждый клиентский балансер выбирает один тег.
        fields = {"inboundTag": inbound, "protocol": "tls", "ip": ip, "domain": "domain:" + domain}
        for rule in config["routing"]["rules"]:
            if any(rule.get(key) and value not in cascade_config.rule_values(rule, key) for key, value in fields.items()):
                continue
            if rule.get("network") and network not in rule["network"]:
                continue
            target_ports = rule.get("port")
            if target_ports is not None and (target_ports == 0 or not any(
                pair is not None and pair[0] <= port <= pair[1] for pair in literal_port_ranges(target_ports)
            )):
                continue
            users = cascade_config.rule_values(rule, "user")
            if users and not (email and any(
                re.search(user[7:], email) if user.startswith("regexp:") else user == email for user in users
            )):
                continue
            if "outboundTag" in rule:
                return rule["outboundTag"]
            return next(item["selector"][0] for item in config["routing"]["balancers"] if item["tag"] == rule["balancerTag"])
        return config["outbounds"][0]["tag"]

    def setUp(self):
        self.configure_sandbox(Sandbox())

    def configure_sandbox(self, sandbox):
        self.box = self.enterContext(sandbox)
        self.enterContext(runtime(self.box))
        self.enterContext(mock.patch("socket.getaddrinfo", return_value=[]))
        self.enterContext(mock.patch("ssl.SSLContext.wrap_socket"))
        self.enterContext(mock.patch.dict("os.environ", {"NO_COLOR": "1", "XRAY_MANAGER_DEBUG": "0"}))
        self.path = self.box.paths.config
        self.profile = self.box.paths.warp_dir / "wgcf-profile.conf"
        self.processes = self.box.processes
        self.candidate = self.path.with_suffix(".tmp.json")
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
        expected = (
            {"tag": tag, "protocol": "freedom", "proxySettings": {"tag": "warp-out"}}
            if source == "warp-out" else {**outbounds[source], "tag": tag}
        )
        self.assertEqual(outbounds[tag], expected)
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

    def add_bypass(self, region="RU", *, name="edge", link=VLESS_LINK):
        return self.cli("bypass", "add", name, "--region", region,
                        stdin=f"{link}\n", processes=(1, 1), backups=1)

    def bypass_record(self):
        with database.session() as connection:
            return bypass_db.get_route(connection, "bypass-edge")

    def use_legacy_default_with_warning(self):
        config = self.box.config()
        self.assertIsNone(cascade_config.effective_catchall_rule(config))
        old_default = bypass_config.outbound_by_tag(config, "cascade-old")
        config["outbounds"].remove(old_default)
        config["outbounds"].insert(0, old_default)
        env = self.box.env()
        geoip_warning.configure_warning(config, "CN", env)
        self.path.write_text(json.dumps(config))
        settings.write_env(env)
        self.assert_warning("CN", "cascade-old")

    def assert_normalized_warning(self):
        config = self.box.config()
        self.assertIsNone(cascade_config.effective_catchall_rule(config))
        self.assertEqual(config["outbounds"][0]["tag"], "direct")
        self.assert_warning("CN", "direct")

    def test_warp_create_syncs_warning_after_normalizing_legacy_default(self):
        self.add_cascade("old", CASCADE_LINK.replace("cascade.example.com", "old.example.com"))
        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        self.add_bypass("RU")
        self.use_legacy_default_with_warning()
        self.script_wgcf_download()

        self.cli("warp", "create", processes=(1, 1), backups=1)

        self.assert_normalized_warning()
        self.assert_warning("RU", "bypass-edge")
        self.assertEqual(self.box.env()[WARNING_CODE], "CN")

    def test_warp_create_syncs_warning_when_balancer_falls_back_to_reordered_default(self):
        self.add_cascade("old")
        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        self.use_legacy_default_with_warning()
        config = self.box.config()
        balancers = [{"tag": "office", "selector": ["unavailable-outbound"]}]
        catchall = {"network": "tcp,udp", "balancerTag": "office"}
        config["routing"]["balancers"] = balancers
        config["routing"]["rules"].append(catchall)
        self.path.write_text(json.dumps(config))
        self.script_wgcf_download()

        self.cli("warp", "create", processes=(1, 1), backups=1)

        applied = self.box.config()
        self.assertEqual(cascade_config.effective_catchall_rule(applied), catchall)
        self.assertEqual(applied["routing"]["balancers"], balancers)
        self.assertEqual(applied["outbounds"][0]["tag"], "direct")
        self.assert_warning("CN", "direct")

    def test_warp_and_bypass_reject_a_warning_cycle_before_apply(self):
        """231-R01: общий relay через действующий warning не должен зациклить этот warning при пересчёте."""
        geoip_warning.enable_region("US")
        config = self.box.config()
        config["outbounds"].append({
            "tag": "relay", "protocol": "freedom", "proxySettings": {"tag": "geoip-warning-US"},
        })
        cascade_config.append_catchall_route(config, "relay")
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        records = self.box.db_rows("bypass_routes", "manager_metadata")
        self.script_wgcf_download()

        for family, args, stdin in (
            ("warp", ("create",), ""),
            ("bypass", ("add", "edge", "--region", "RU"), f"{VLESS_LINK}\n"),
        ):
            with self.subTest(family=family):
                self.path.write_bytes(original)
                result = self.cli(family, *args, stdin=stdin, code=1)
                self.assertIn("Cannot resolve outbound dependencies for geoip-warning-US", result.stderr)
                self.assert_restored(original)
                self.assert_warning("US", "direct")
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)
                self.assertEqual(self.box.db_rows("bypass_routes", "manager_metadata"), records)

    def test_bypass_rejects_region_shadowed_after_warning_sync(self):
        """231-R02: ранний маршрут через CN перестаёт блокировать RU после пересчёта CN на direct."""
        config = self.box.config()
        blocked = bypass_config.outbound_by_tag(config, "blocked")
        config["outbounds"].remove(blocked)
        config["outbounds"].insert(0, blocked)
        values = self.box.env()
        geoip_warning.configure_warning(config, "CN", values)
        self.assertTrue(bypass_config.outbounds_equivalent(
            bypass_config.outbound_by_tag(config, "geoip-warning-CN"), blocked,
        ))
        config["routing"]["rules"].insert(-1, {
            "type": "field", "ip": ["geoip:ru"], "outboundTag": "geoip-warning-CN",
        })
        self.path.write_text(json.dumps(config))
        settings.write_env(values)
        original = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        result = self.cli("bypass", "add", "edge", "--region", "RU", stdin=f"{VLESS_LINK}\n", code=1)

        self.assertIn("an earlier routing rule sends the entire region to outbound geoip-warning-CN", result.stderr)
        self.assert_restored(original)
        self.assertIsNone(self.bypass_record())
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def insert_early_ru_rule_via_blocked_cn(self, network=""):
        config = self.box.config()
        blocked = bypass_config.outbound_by_tag(config, "blocked")
        bypass_config.ensure_geoip_warning_outbound(config, "CN", blocked)
        bypass_config.ensure_geoip_warning_rule(config, "CN")
        rules = config["routing"]["rules"]
        marker_index = next(i for i, rule in enumerate(rules) if rule.get("outboundTag") == "geoip-warning-RU")
        rule = {"type": "field", "ip": ["geoip:ru"], "outboundTag": "geoip-warning-CN"}
        if network:
            rule["network"] = network
        rules.insert(marker_index, rule)
        self.path.write_text(json.dumps(config))
        self.assertIsNone(bypass_config.shadowing_region_rule(config, "RU"))
        return config

    def test_warp_rejects_new_shadow_for_enabled_bypass(self):
        """231-R02: ни одна операция WARP не должна перекрыть RU после пересчёта маркера CN."""
        self.add_bypass("RU")
        self.script_wgcf_download()
        for action in ("create", "enable", "disable", "remove"):
            with self.subTest(action=action):
                before_rule = self.path.read_bytes()
                self.insert_early_ru_rule_via_blocked_cn()
                original = self.path.read_bytes()
                env = self.box.paths.server_env.read_bytes()
                records = self.box.db_rows("bypass_routes", "manager_metadata", "clients")

                result = self.cli("warp", action, code=1)

                self.assertIn("Cannot keep bypass-edge reachable for RU", result.stderr)
                self.assertIn("outbound geoip-warning-CN", result.stderr)
                self.assert_restored(original)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)
                self.assertEqual(self.box.db_rows("bypass_routes", "manager_metadata", "clients"), records)
                self.path.write_bytes(before_rule)
                if action in ("create", "enable"):
                    self.cli("warp", action, processes=(1, 1), backups=1)

    def test_bypass_add_rejects_new_shadow_for_another_enabled_region(self):
        """231-R02: итоговая синхронизация не должна перекрыть уже включённый RU при добавлении DE."""
        self.add_bypass("RU")
        config = self.insert_early_ru_rule_via_blocked_cn()
        original = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        records = self.box.db_rows("bypass_routes")

        result = self.cli("bypass", "add", "other", "--region", "DE", stdin=f"{VLESS_LINK}\n", code=1)

        self.assertIn("Cannot keep bypass-edge reachable for RU", result.stderr)
        self.assertIn("outbound geoip-warning-CN", result.stderr)
        self.assert_restored(original)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)
        self.assertEqual(self.box.db_rows("bypass_routes"), records)

        bypass_config.ensure_geoip_warning_outbound(config, "CN", bypass_config.outbound_by_tag(config, "direct"))
        self.path.write_text(json.dumps(config))
        self.assertIsNotNone(bypass_config.shadowing_region_rule(config, "RU"))
        self.add_bypass("DE", name="other")
        self.assert_warning("DE", "bypass-other")

    def test_moving_bypass_with_add_reselects_standalone_warning_on_unchanged_balancer(self):
        """231-R03: копию старого bypass нельзя использовать как самостоятельный warning US."""
        config = self.box.config()
        config["routing"]["balancers"] = [{"tag": "pool", "selector": ["direct"]}]
        config["routing"]["rules"].append({"network": "tcp,udp", "balancerTag": "pool"})
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("US")
        self.add_bypass("US")
        self.assert_warning("US", "bypass-edge")

        self.add_bypass("RU")

        self.assert_warning("US", "direct")
        self.assert_warning("RU", "bypass-edge")
        self.assertEqual(self.box.env()[WARNING_CODE], "US")
        self.assertEqual(self.bypass_record()["regionCode"], "RU")

    def test_bypass_region_replace_reselects_warning_from_final_balancer_candidates(self):
        """231-R04: общий pool становится однозначным после назначения нового владельца RU."""
        geoip_warning.enable_region("US")
        self.add_bypass("US")
        self.add_bypass("RU", name="previous", link=CASCADE_LINK)
        config = self.box.config()
        balancers = [{"tag": "pool", "selector": ["bypass-edge", "geoip-warning-RU"]}]
        config["routing"]["balancers"] = balancers
        config["routing"]["rules"].append({"network": "tcp,udp", "balancerTag": "pool"})
        self.path.write_text(json.dumps(config))

        self.cli("bypass", "region", "edge", "RU", "--replace", processes=(1, 1), backups=1)

        self.assert_warning("US", "bypass-edge")
        self.assert_warning("RU", "bypass-edge")
        self.assertEqual(self.box.config()["routing"]["balancers"], balancers)
        self.assertEqual(self.box.env()[WARNING_CODE], "US")
        with database.session() as connection:
            self.assertIsNone(bypass_db.active_route_for_region(connection, "US"))
            self.assertEqual(bypass_db.active_route_for_region(connection, "RU")["tag"], "bypass-edge")
            self.assertFalse(bypass_db.get_route(connection, "bypass-previous")["enabled"])

    def test_bypass_readd_removes_previous_marker_and_restores_domain_strategy_after_remove(self):
        """231-R05: после переноса обхода без отдельного warning его старый маркер не нужен."""
        config = self.box.config()
        config["routing"]["domainStrategy"] = "AsIs"
        self.path.write_text(json.dumps(config))
        self.add_bypass("US")
        self.assert_warning("US", "bypass-edge")
        self.assertFalse(self.box.env().get(WARNING_CODE))

        self.add_bypass("RU")

        config = self.box.config()
        self.assert_routes(("direct", "bypass-edge", "blocked", "geoip-warning-RU"), config=config)
        self.assertNotIn("geoip-warning-US", bypass_config.warning_tags(config))
        self.assert_warning("RU", "bypass-edge")
        self.assertEqual(self.box.env()[PREVIOUS_STRATEGY], "AsIs")
        self.cli("bypass", "remove", "edge", processes=(1, 1), backups=1)
        self.assert_routes(DIRECT)
        self.assertEqual(self.box.config()["routing"]["domainStrategy"], "AsIs")
        self.assertNotIn(PREVIOUS_STRATEGY, self.box.env())
        self.assertIsNone(self.bypass_record())

    def test_bypass_readd_keeps_marker_used_by_outbound_or_balancer(self):
        """231-R06: перенос bypass не должен оставлять пользовательский маршрут без выхода."""
        self.add_bypass("US")
        marker = "geoip-warning-US"
        original_config = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        records = self.box.db_rows("bypass_routes")
        for dependency in ("proxySettings", "selector", "fallbackTag"):
            with self.subTest(dependency=dependency):
                config = json.loads(original_config)
                rule = {"type": "field", "domain": ["full:example.net"]}
                if dependency == "proxySettings":
                    config["outbounds"].append({
                        "tag": "relay", "protocol": "freedom", "proxySettings": {"tag": marker},
                    })
                    rule["outboundTag"] = "relay"
                else:
                    pool = {"tag": "pool", "selector": ["direct"]}
                    pool[dependency] = ["geoip-warning-"] if dependency == "selector" else marker
                    config["routing"]["balancers"] = [pool]
                    rule["balancerTag"] = "pool"
                config["routing"]["rules"].insert(1, rule)
                self.path.write_text(json.dumps(config))
                before = self.path.read_bytes()

                result = self.cli("bypass", "add", "edge", "--region", "RU", stdin=f"{VLESS_LINK}\n", code=1)

                self.assertIn(f"Cannot remove {marker}", result.stderr)
                self.assert_restored(before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)
                self.assertEqual(self.box.db_rows("bypass_routes"), records)

    def test_bypass_writes_sync_legacy_default_warning_and_use_final_region_owner(self):
        self.add_cascade("old", CASCADE_LINK.replace("cascade.example.com", "old.example.com"))
        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        self.add_bypass("DE", name="other")
        self.add_bypass("US", name="previous", link=CASCADE_LINK)
        for action, args, region in (
            ("add", ("--region", "RU"), "RU"),
            ("disable", (), ""),
            ("enable", (), "RU"),
            ("region", ("US", "--replace"), "US"),
            ("remove", (), ""),
        ):
            with self.subTest(action=action):
                self.use_legacy_default_with_warning()
                self.cli("bypass", action, "edge", *args, stdin=f"{VLESS_LINK}\n" if action == "add" else "",
                         processes=(1, 1), backups=1)

                expected_previous = action in ("add", "disable", "enable")
                self.assert_warning("DE", "bypass-other")
                if region:
                    self.assert_warning(region, "bypass-edge")
                if expected_previous:
                    self.assert_warning("US", "bypass-previous")
                else:
                    with database.session() as connection:
                        self.assertFalse(bypass_db.get_route(connection, "bypass-previous")["enabled"])
                if not region:
                    self.assertIsNone(bypass_config.outbound_by_tag(
                        self.box.config(), "geoip-warning-RU" if action == "disable" else "geoip-warning-US",
                    ))
                self.assert_normalized_warning()

    def test_cascade_lifecycle(self):
        """VIREI-230: после use прежний порядок сохраняется и в config, и в таблице status."""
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
        self.assert_routes(initial_tags, "cascade-west")
        self.cli("cascade", "status")
        self.assert_routes(initial_tags, "cascade-west")
        original = self.path.read_bytes()
        probe_offset = len(self.processes.calls)
        self.cli("cascade", "test", "north", processes=(0, 0))
        probe_calls = [
            call for call in self.processes.calls[probe_offset:]
            if call == RESTART or call[0] == "curl"
        ]
        self.assertEqual(probe_calls, [curl(10808, url) for url in IP_URLS])
        self.assert_probe("cascade-test-socks", 10808, "cascade-north")
        inbound = next(item for item in self.processes.probes[-1]["inbounds"] if item["tag"] == "cascade-test-socks")
        self.assertFalse(inbound["settings"]["udp"])
        temporary_rules = self.processes.probes[-1]["routing"]["rules"]
        self.assertEqual(temporary_rules, [
            {"type": "field", "inboundTag": ["cascade-test-socks"], "outboundTag": "cascade-north"},
            *[r for r in json.loads(original)["routing"]["rules"] if r.get("outboundTag") != "api"],
        ])
        self.assert_restored(original)
        self.assert_routes(initial_tags, "cascade-west")

        self.cli("cascade", "remove", "west", processes=(1, 1), backups=1)
        self.assert_routes(("direct", "cascade-north", "blocked"), "cascade-north")
        self.assertNotIn("cascade-west", clients.load_db_sql()["cascadeRoutes"])
        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        self.assert_routes(("direct", "cascade-north", "blocked"))
        self.golden("cascade")

    def cascade_history_record(self):
        with database.session() as connection:
            return cascade_db.activation_history_record(connection)

    def test_ambiguous_client_selector_refuses_use_and_manual_choice_before_write(self):
        self.add_cascade("de2")
        self.add_cascade("de")
        before = self.path.read_bytes()
        history = self.cascade_history_record()
        rows = self.box.db_rows("clients", "cascade_routes")
        for command in (("cascade", "use", "de"), ("client", "route", "alice", "cascade-de")):
            result = self.cli(*command, code=1)
            self.assertIn("cascade-de2", result.stderr)
            self.assertIn("cascade-de ", result.stderr)
            self.assertEqual(self.path.read_bytes(), before)
            self.assertEqual(self.cascade_history_record(), history)
            self.assertEqual(self.box.db_rows("clients", "cascade_routes"), rows)
        self.cli("client", "sync-routes")
        config = self.box.config()
        balancer = config["routing"]["balancers"][0]["tag"]
        sources = bypass_config.RoutingTargetIndex(config).balancer_sources(balancer)
        self.assertEqual(list(sources.outbounds), ["cascade-de2"])
        self.cli("cascade", "remove", "de2", processes=(1, 1), backups=1)
        self.cli("client", "sync-routes")
        sources = bypass_config.RoutingTargetIndex(self.box.config()).balancer_sources(balancer)
        self.assertEqual(list(sources.outbounds), ["cascade-de"])

    def test_add_cannot_widen_an_existing_client_selector(self):
        self.add_cascade("de")
        before = self.path.read_bytes()
        rows = self.box.db_rows("clients", "cascade_routes")
        result = self.cli("cascade", "add", "de-backup", stdin=CASCADE_LINK + "\n", code=1)
        self.assertIn("cascade-de-backup", result.stderr)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.box.db_rows("clients", "cascade_routes"), rows)

    def test_imported_selector_conflict_blocks_sync_and_mode_change_but_allows_disabling_client(self):
        self.add_cascade("de")
        config = self.box.config()
        original = next(out for out in config["outbounds"] if out["tag"] == "cascade-de")
        config["outbounds"].append({**original, "tag": "cascade-de2"})
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        rows = self.box.db_rows("clients", "cascade_routes")
        for command in (("sync-routes",), ("route", "alice", "auto"), ("route", "alice", "de")):
            result = self.cli("client", *command, code=1)
            self.assertIn("cascade-de2", result.stderr)
            self.assertEqual(self.path.read_bytes(), before)
            self.assertEqual(self.box.db_rows("clients", "cascade_routes"), rows)
        self.cli("client", "disable", "alice", processes=(1, 1), backups=1)
        self.assertFalse(clients.load_db_sql()["clients"]["alice"]["enabled"])

    def test_cascade_remove_restores_recent_selection_and_forgets_removed_tags(self):
        for name in ("main", "backup", "nl"):
            self.add_cascade(name)
        original_order = self.box.config()["outbounds"]
        self.cli("cascade", "use", "nl", processes=(1, 1), backups=1)
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        history = self.cascade_history_record()
        self.cli("cascade", "use", "backup", processes=(1, 0))
        self.assertEqual(self.cascade_history_record(), history)
        self.assertEqual(self.box.config()["outbounds"], original_order)

        self.cli("cascade", "remove", "backup", processes=(1, 1), backups=1)
        self.assert_routes(("direct", "cascade-main", "cascade-nl", "blocked"), "cascade-nl")
        self.assertEqual(self.box.config()["routing"]["balancers"][0]["selector"], ["cascade-nl"])
        self.assertEqual(clients.load_db_sql()["clients"]["alice"]["cascadeSelectionMode"], "auto")
        self.add_cascade("backup")
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        self.cli("cascade", "remove", "nl", processes=(1, 1), backups=1)
        self.add_cascade("nl")
        self.assert_routes(("direct", "cascade-main", "cascade-backup", "cascade-nl", "blocked"), "cascade-backup")
        self.assertEqual(cascade_db.activation_history_tags(self.cascade_history_record()), ("cascade-backup", "cascade-main"))
        self.cli("cascade", "remove", "backup", processes=(1, 1), backups=1)
        self.assert_routes(("direct", "cascade-main", "cascade-nl", "blocked"), "cascade-main")

    def test_cascade_failed_use_preserves_history(self):
        self.add_cascade("main")
        self.add_cascade("backup")
        original = self.path.read_bytes()
        history = self.cascade_history_record()
        self.processes.script({self.validate_candidate: self.processes.result(1, stderr="rejected cascade")})

        self.cli("cascade", "use", "backup", code=1, processes=(1, 0))

        self.assert_restored(original)
        self.assertEqual(self.cascade_history_record(), history)

        self.processes.script({
            self.validate_candidate: self.processes.ok(),
            RESTART: [self.processes.result(1), self.processes.result(1), self.processes.ok()],
        })
        self.cli("cascade", "use", "backup", code=1, processes=(1, 3), backups=1)
        self.assert_restored(original)
        self.assertEqual(self.cascade_history_record(), history)

    def test_cascade_recovers_installed_backup_before_disable_or_warp_hides_it(self):
        self.add_cascade("main")
        self.add_cascade("backup")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        for family, action in (("cascade", "disable"), ("warp", "enable")):
            with self.subTest(family=family):
                self.run_routing_child("cascade", "use", "main")
                self.run_routing_child("cascade", "use", "backup", stop_at="after restart")
                self.assertEqual(cascade_config.effective_cascade_tag(self.box.config()), "cascade-backup")
                self.assertEqual(cascade_db.activation_history_tags(self.cascade_history_record())[0], "cascade-main")
                self.run_routing_child(family, action, stop_at="after restart")
                self.assertFalse(cascade_config.effective_cascade_tag(self.box.config()))
                self.assertEqual(cascade_db.activation_history_tags(self.cascade_history_record()),
                                 ("cascade-backup", "cascade-main"))
                self.run_routing_child("telegram", "mode", "cascade")
                self.assertEqual(self.tcp_outbound(self.box.config(), "api.telegram.org", inbound=cascade_config.TELEGRAM_SOCKS_TAG),
                                 "cascade-backup")
                self.run_routing_child("telegram", "mode", "direct")

    def test_cascade_preserves_actual_imported_or_newly_unshadowed_route_before_use(self):
        for name in ("main", "backup", "nl"):
            self.add_cascade(name)
        for source, target, shadowed in (("backup", "nl", False), ("nl", "backup", True)):
            with self.subTest(source=source):
                if shadowed:
                    self.add_cascade("nl")
                    config = self.box.config()
                    config["outbounds"].append({"protocol": "freedom", "tag": "office"})
                    office = {"type": "field", "network": "tcp,udp", "outboundTag": "office"}
                    config["routing"]["rules"].insert(-1, office)
                    self.path.write_text(json.dumps(config))
                    self.cli("cascade", "use", source, processes=(1, 1), backups=1)
                    config = self.box.config()
                    config["routing"]["rules"].remove(office)
                else:
                    config = self.box.config()
                    config["routing"]["rules"][-1]["outboundTag"] = "cascade-" + source
                    with database.write_session() as connection:
                        sqlite_settings.delete_metadata(connection, cascade_db.ACTIVATION_HISTORY_KEY)
                self.path.write_text(json.dumps(config))
                old_history = self.cascade_history_record()
                self.processes.script({self.validate_candidate: self.processes.result(1, stderr="rejected")})
                self.cli("cascade", "use", target, code=1, processes=(1, 0))
                self.assertEqual(self.cascade_history_record(), old_history)
                self.processes.script({
                    self.validate_candidate: self.processes.ok(),
                    RESTART: [self.processes.result(1), self.processes.result(1), self.processes.ok()],
                })
                original = self.path.read_bytes()
                self.cli("cascade", "use", target, code=1, processes=(1, 3), backups=1)
                self.assert_restored(original)
                self.assertEqual(cascade_db.activation_history_tags(self.cascade_history_record())[0], "cascade-" + source)
                self.processes.script({RESTART: self.record_restart})
                self.cli("cascade", "use", target, processes=(1, 1), backups=1)
                self.assertEqual(cascade_db.activation_history_tags(self.cascade_history_record())[:2],
                                 ("cascade-" + target, "cascade-" + source))
                self.cli("cascade", "remove", target, processes=(1, 1), backups=1)
                self.assertEqual(cascade_config.effective_cascade_tag(self.box.config()), "cascade-" + source)

    def test_interrupted_cascade_remove_does_not_revive_history_on_readd(self):
        for name in ("main", "backup"):
            self.add_cascade(name)
        self.run_routing_child("cascade", "use", "backup")
        self.run_routing_child("cascade", "remove", "backup", stop_at="after restart")
        self.assertNotIn("cascade-backup", cascade_config.cascade_tags(self.box.config()))
        self.run_routing_child("cascade", "add", "backup", stop_at="after restart")
        self.assertIn("cascade-backup", cascade_config.cascade_tags(self.box.config()))
        self.assertEqual(cascade_db.activation_history_tags(self.cascade_history_record()), ("cascade-main",))

    def test_cascade_remove_compensates_after_actual_commit(self):
        """VIREI-235: удаление ручного выбора переводит в авто, отмена возвращает и тег, и режим."""
        for name in ("main", "backup", "nl"):
            self.add_cascade(name)
        self.cli("cascade", "use", "nl", processes=(1, 1), backups=1)
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        db = clients.load_db_sql()
        db["clients"]["alice"].update(selectedCascadeTag="cascade-backup", cascadeSelectionMode="manual")
        clients.save_db(db)
        original = self.path.read_bytes()
        history = self.cascade_history_record()
        tables = ("cascade_routes", "clients", "client_credentials")
        before = self.box.db_rows(*tables)
        write_session = database.write_session
        failed = False

        @contextmanager
        def fail_after_commit(*args, **kwargs):
            nonlocal failed
            with write_session(*args, **kwargs) as connection:
                self.assertFalse(free_lock(self.box.paths.manager_lock))
                yield connection
            if not failed:
                failed = True
                with write_session() as connection:
                    self.assertIsNone(cascade_db.get_route(connection, "cascade-backup"))
                    client = clients.get_client(connection, "alice")
                    self.assertEqual((client["selectedCascadeTag"], client["cascadeSelectionMode"]), ("cascade-nl", "auto"))
                    self.assertEqual(cascade_db.activation_history_tags(cascade_db.activation_history_record(connection)),
                                     ("cascade-nl", "cascade-main"))
                    sqlite_settings.set_metadata(connection, "test.independentWrite", "committed")
                raise OSError("cascade late commit")

        with mock.patch.object(database, "write_session", fail_after_commit):
            result = self.cli("cascade", "remove", "backup", code=1, processes=(1, 2), backups=1)
        self.assertIn("cascade late commit", result.stderr)
        self.assert_restored(original)
        self.assertEqual(self.box.db_rows(*tables), before)
        self.assertEqual(self.cascade_history_record(), history)
        with database.session() as connection:
            self.assertEqual(sqlite_settings.get_metadata(connection, "test.independentWrite"), "committed")
        self.cli("cascade", "remove", "backup", processes=(1, 1), backups=1)
        self.assert_routes(("direct", "cascade-main", "cascade-nl", "blocked"), "cascade-nl")

    def test_cascade_double_failure_attempts_both_rollbacks_and_reports_uncertain_state(self):
        for sqlite_restore_fails in (True, False):
            with self.subTest(sqlite_restore_fails=sqlite_restore_fails):
                if not sqlite_restore_fails:
                    self.configure_sandbox(Sandbox())
                self.add_cascade("main")
                self.add_cascade("backup")
                self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
                db = clients.load_db_sql()
                db["clients"]["alice"].update(selectedCascadeTag="cascade-backup", cascadeSelectionMode="manual")
                clients.save_db(db)
                tables = ("cascade_routes", "clients", "client_credentials")
                original = self.path.read_bytes(), self.box.db_rows(*tables), self.cascade_history_record()
                committed = None
                attempts = []
                write_session = database.write_session
                restore_sqlite = clients.ClientUndo.restore
                restore_config = cascade.restore_config_backup

                @contextmanager
                def fail_after_commit(*args, **kwargs):
                    nonlocal committed
                    with write_session(*args, **kwargs) as connection:
                        yield connection
                    if committed is None:
                        with write_session() as connection:
                            sqlite_settings.set_metadata(connection, "test.independentWrite", "committed")
                        committed = self.path.read_bytes(), self.box.db_rows(*tables), self.cascade_history_record()
                        raise OSError("cascade late commit")

                def restore_records(undo, connection):
                    attempts.append("sqlite")
                    if sqlite_restore_fails:
                        raise OSError("cascade SQLite rollback failed")
                    restore_sqlite(undo, connection)

                def restore_backup(*args, **kwargs):
                    attempts.append("config")
                    if not sqlite_restore_fails:
                        raise OSError("cascade config rollback failed")
                    restore_config(*args, **kwargs)

                with (
                    mock.patch.object(database, "write_session", fail_after_commit),
                    mock.patch.object(clients.ClientUndo, "restore", restore_records),
                    mock.patch.object(cascade, "restore_config_backup", restore_backup),
                ):
                    result = self.cli("cascade", "remove", "backup", code=1,
                                      processes=(1, 2 if sqlite_restore_fails else 1), backups=1)
                self.assertEqual(attempts, ["sqlite", "config"])
                self.assertIn("состояние не подтверждено", result.stderr)
                self.assertIn("cascade late commit", result.stderr)
                self.assertIn(
                    "cascade SQLite rollback failed" if sqlite_restore_fails else "cascade config rollback failed",
                    result.stderr,
                )
                self.assertIsNotNone(committed)
                self.assertTrue(all(before != after for before, after in zip(original, committed, strict=True)))
                current = self.path.read_bytes(), self.box.db_rows(*tables), self.cascade_history_record()
                expected = (original[0], *committed[1:]) if sqlite_restore_fails else (committed[0], *original[1:])
                self.assertEqual(current, expected)
                with database.session() as connection:
                    self.assertEqual(sqlite_settings.get_metadata(connection, "test.independentWrite"), "committed")

    def test_cascade_cancels_after_config_apply_or_commit_on_signals(self):
        self.add_cascade("main")
        self.add_cascade("backup")
        original = self.path.read_bytes()
        tables = ("manager_metadata", "cascade_routes", "clients")
        before = self.box.db_rows(*tables)
        write_session = database.write_session
        for sig, after_commit in ((signal.SIGTERM, False), (signal.SIGHUP, True)):
            with self.subTest(signal=sig, after_commit=after_commit):
                handler = signal.getsignal(sig)
                interrupted = False

                def interrupt():
                    nonlocal interrupted
                    interrupted = True
                    self.assertNotEqual(signal.getsignal(sig), handler)
                    self.assertEqual(cascade_config.effective_cascade_tag(self.box.config()), "cascade-backup")
                    signal.raise_signal(sig)

                @contextmanager
                def interrupt_write(*args, **kwargs):
                    with write_session(*args, **kwargs) as connection:
                        if not after_commit and not interrupted:
                            interrupt()
                        yield connection
                    if after_commit and not interrupted:
                        interrupt()

                with mock.patch.object(database, "write_session", interrupt_write):
                    self.cli("cascade", "use", "backup", code=128 + int(sig), processes=(1, 2), backups=1)
                self.assertTrue(interrupted)
                self.assertEqual(signal.getsignal(sig), handler)
                self.assert_restored(original)
                self.assertEqual(self.box.db_rows(*tables), before)

    def test_cascade_remove_recovers_hot_sqlite_journal_before_reading_history(self):
        for name in ("main", "backup", "nl"):
            self.add_cascade(name)
        self.cli("cascade", "use", "nl", processes=(1, 1), backups=1)
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        journal = self.box.leave_hot_rollback_journal()

        self.cli("cascade", "remove", "backup", processes=(1, 1), backups=1)

        self.assert_routes(("direct", "cascade-main", "cascade-nl", "blocked"), "cascade-nl")
        self.assertFalse(journal.exists())

    def test_cascade_legacy_fallback_follows_physical_order(self):
        for name in ("nl", "main", "backup"):
            self.add_cascade(name)
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        with database.write_session() as connection:
            sqlite_settings.delete_metadata(connection, cascade_db.ACTIVATION_HISTORY_KEY)

        self.cli("cascade", "remove", "backup", processes=(1, 1), backups=1)
        self.assert_routes(("direct", "cascade-nl", "cascade-main", "blocked"), "cascade-nl")
        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        with database.write_session() as connection:
            sqlite_settings.set_metadata(connection, cascade_db.ACTIVATION_HISTORY_KEY, '["cascade-deleted"]')
        stale = self.cascade_history_record()
        result = self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        self.assertIn("use cascade-nl", result.stdout)
        self.assertEqual(self.cascade_history_record(), stale)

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

    def script_bypass_split(self, *, default_separator=False, target_region="DE", foreign_outbound=None):
        target, explicit_foreign, default_foreign = (FIXTURES / "bypass-access.log").read_text().splitlines()
        target = target.replace("geoip-warning-DE]", f"geoip-warning-{target_region}]")
        foreign, fixture_outbound = (default_foreign, "direct") if default_separator else (explicit_foreign, "cascade-north")
        if foreign_outbound is not None:
            foreign = foreign.replace(f" {fixture_outbound}]", f" {foreign_outbound}]")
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

    def test_bypass_foreign_route_with_default_separator_passes(self):
        """VIREI-159 исправляет XR-REV-004: T6 теперь ожидает успех для FOREIGN через `>> direct`."""
        self.add_bypass("DE")
        self.cli("bypass", "target", "edge", TARGET_URL)
        self.script_bypass_split(default_separator=True)
        original = self.path.read_bytes()
        result = self.cli("bypass", "test", "edge", processes=(0, 0))
        self.assertIn("OK route TARGET", result.stdout)
        self.assertIn("OK route FOREIGN https://example.com/ -> direct; HTTP 200", result.stdout)
        self.assertEqual(result.stderr, "")
        self.assert_bypass_probe(original)
        self.assert_restored(original)
        self.assert_routes(("direct", "bypass-edge", "blocked", "geoip-warning-DE"))
        self.golden("bypass-default-access-separator")

    def test_bypass_foreign_marker_uses_config_and_active_routes(self):
        """159-SR-001/002: после disable исход проверки зависит от различимости обычного выхода и bypass."""
        self.add_cascade("north", VLESS_LINK)
        self.add_bypass("RU")
        self.add_bypass("DE", name="de")
        self.cli("bypass", "target", "edge", TARGET_URL)
        geoip_warning.enable_region("DE")
        self.assert_warning("DE", "bypass-de")
        self.script_bypass_split(target_region="RU", foreign_outbound="geoip-warning-DE")
        original = self.path.read_bytes()

        failed = self.cli("bypass", "test", "edge", code=1)
        self.assertIn("OK route TARGET", failed.stdout)
        self.assertIn(
            "FAIL route FOREIGN https://example.com/ -> unexpected bypass route: geoip-warning-DE; 200", failed.stdout,
        )
        self.assertIn("GeoIP bypass test failed.", failed.stderr)

        # Каскад использует ту же ссылку, поэтому настройки маркера не изменились.
        self.cli("bypass", "disable", "de", processes=(1, 0))
        self.assertEqual(self.path.read_bytes(), original)
        self.assert_warning("DE", "cascade-north")
        passed = self.cli("bypass", "test", "edge")
        self.assertIn("OK route TARGET", passed.stdout)
        self.assertIn("OK route FOREIGN https://example.com/ -> geoip-warning-DE; HTTP 200", passed.stdout)
        self.assertEqual(passed.stderr, "")

        # При другом catch-all настройки маркера подходят и к сохранённому каскаду, и к bypass.
        # Отключённая запись DE не хранит, из какого выхода был скопирован этот маркер.
        config = self.box.config()
        cascade_config.remove_managed_catchall_routes(config)
        cascade_config.append_catchall_route(config, "direct")
        config["outbounds"].append(bypass_config.clone_outbound_with_tag(
            bypass_config.bypass_outbound(config, "bypass-de"), "bypass-legacy",
        ))
        self.path.write_text(json.dumps(config))
        self.assert_warning("DE", "cascade-north")
        ambiguous = self.cli("bypass", "test", "edge", code=1)
        self.assertIn(
            "FAIL route FOREIGN https://example.com/ -> unverified GeoIP warning route: geoip-warning-DE; 200",
            ambiguous.stdout,
        )

        # Если настройки прежнего обычного выхода отличаются от всех bypass, копия различима.
        cascade = bypass_config.outbound_by_tag(config, "cascade-north")
        cascade["settings"]["vnext"][0]["address"] = "ordinary.example"
        bypass_config.ensure_geoip_warning_outbound(config, "DE", cascade)
        self.path.write_text(json.dumps(config))
        passed = self.cli("bypass", "test", "edge")
        self.assertIn("OK route FOREIGN https://example.com/ -> geoip-warning-DE; HTTP 200", passed.stdout)
        self.assertEqual(passed.stderr, "")

    def test_bypass_foreign_marker_fails_before_and_after_restoring_sqlite_route(self):
        """159-R01: сохранение цели старого bypass не меняет фактический маршрут."""
        self.add_bypass("RU")
        self.add_bypass("US", name="us")
        self.cli("bypass", "target", "edge", TARGET_URL)
        config = self.box.config()
        config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "outboundTag": "direct"})
        self.path.write_text(json.dumps(config))
        self.assert_warning("US", "bypass-us")
        with database.write_session() as connection:
            self.assertTrue(bypass_db.delete_route(connection, "bypass-us"))
        original = self.path.read_bytes()
        self.script_bypass_split(default_separator=True, target_region="RU", foreign_outbound="geoip-warning-US")

        for metadata_restored in (False, True):
            with self.subTest(metadata_restored=metadata_restored):
                if metadata_restored:
                    self.cli("bypass", "target", "us", FOREIGN_URL, "--region", "US")
                    with database.session() as connection:
                        record = bypass_db.get_route(connection, "bypass-us")
                    self.assertEqual(record["regionCode"], "US")
                    self.assertEqual(record["testTarget"], FOREIGN_URL)
                    self.assertFalse(record["enabled"])
                    self.assert_restored(original)
                original_routes = self.box.db_rows("bypass_routes")

                failed = self.cli("bypass", "test", "edge", code=1)

                self.assertIn("OK route TARGET", failed.stdout)
                self.assertIn(
                    "FAIL route FOREIGN https://example.com/ -> unexpected bypass route: geoip-warning-US; 200",
                    failed.stdout,
                )
                self.assertIn("GeoIP bypass test failed.", failed.stderr)
                self.assert_restored(original)
                self.assertEqual(self.box.db_rows("bypass_routes"), original_routes)

    def test_bypass_foreign_marker_still_fails_with_imported_copy_for_another_region(self):
        """231-R05 убирает прежний маркер US. Для 159-R03 импортируем старую копию bypass вместе с правилом."""
        self.add_bypass("US")
        self.add_bypass("RU")
        self.cli("bypass", "target", "edge", TARGET_URL)
        self.assertEqual(self.bypass_record()["regionCode"], "RU")
        self.assert_warning("RU", "bypass-edge")
        config = self.box.config()
        self.assertNotIn("geoip-warning-US", bypass_config.warning_tags(config))
        bypass_config.ensure_geoip_warning_outbound(config, "US", bypass_config.bypass_outbound(config, "bypass-edge"))
        bypass_config.ensure_geoip_warning_rule(config, "US")
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        self.script_bypass_split(target_region="RU", foreign_outbound="geoip-warning-US")

        failed = self.cli("bypass", "test", "edge", code=1)

        self.assertIn("OK route TARGET", failed.stdout)
        self.assertIn(
            "FAIL route FOREIGN https://example.com/ -> unexpected bypass route: geoip-warning-US; 200", failed.stdout,
        )
        self.assertIn("GeoIP bypass test failed.", failed.stderr)
        self.assert_restored(original)

    def test_bypass_foreign_marker_matching_inactive_cascade_still_uses_bypass(self):
        """231-R05 убирает прежний маркер US. Для 159-R04 импортируем старую копию каскада вместе с правилом."""
        self.add_cascade("north", VLESS_LINK)
        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        self.add_bypass("US")
        self.add_bypass("RU")
        self.cli("bypass", "target", "edge", TARGET_URL)
        config = self.box.config()
        self.assertNotIn("geoip-warning-US", bypass_config.warning_tags(config))
        bypass_config.ensure_geoip_warning_outbound(config, "US", bypass_config.outbound_by_tag(config, "cascade-north"))
        bypass_config.ensure_geoip_warning_rule(config, "US")
        self.path.write_text(json.dumps(config))
        self.assertFalse(cascade_config.current_catchall_tag(config))
        self.assertEqual(cascade_config.default_outbound(config)["tag"], "direct")
        self.assertFalse(self.box.env().get(WARNING_CODE))
        original = self.path.read_bytes()
        self.script_bypass_split(target_region="RU", foreign_outbound="geoip-warning-US")

        failed = self.cli("bypass", "test", "edge", code=1)

        self.assertIn("OK route TARGET", failed.stdout)
        self.assertIn(
            "FAIL route FOREIGN https://example.com/ -> unexpected bypass route: geoip-warning-US; 200", failed.stdout,
        )
        self.assert_restored(original)

    def test_standalone_foreign_warning_is_ambiguous_with_imported_outbound(self):
        """VIREI-231 восстанавливает warning US на direct. Для 159-R04 импортируем совпадающий клон."""
        self.add_cascade("north", VLESS_LINK)
        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("US")
        self.assert_warning("US", "direct")

        self.add_bypass("US")
        self.add_bypass("RU")
        self.cli("bypass", "target", "edge", TARGET_URL)
        self.assertEqual(self.box.env()[WARNING_CODE], "US")
        self.assert_warning("US", "direct")
        config = self.box.config()
        bypass_config.ensure_geoip_warning_outbound(config, "US", bypass_config.outbound_by_tag(config, "cascade-north"))
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        self.script_bypass_split(target_region="RU", foreign_outbound="geoip-warning-US")

        failed = self.cli("bypass", "test", "edge", code=1)

        self.assertIn("OK route TARGET", failed.stdout)
        self.assertIn(
            "FAIL route FOREIGN https://example.com/ -> unverified GeoIP warning route: geoip-warning-US; 200",
            failed.stdout,
        )
        self.assert_restored(original)

    def test_standalone_foreign_warning_keeps_previous_custom_egress(self):
        """159-R04: самостоятельное предупреждение сохранило прежний пользовательский выход."""
        self.add_bypass("RU")
        self.cli("bypass", "target", "edge", TARGET_URL)
        config = self.box.config()
        config["outbounds"].append({
            "tag": "office-egress", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"},
        })
        cascade_config.append_catchall_route(config, "office-egress")
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("US")
        self.assertEqual(self.box.env()[WARNING_CODE], "US")
        self.assert_warning("US", "office-egress")

        config = self.box.config()
        config["routing"]["rules"] = [
            rule for rule in config["routing"]["rules"] if not cascade_config.is_catchall_rule(rule, "office-egress")
        ]
        cascade_config.append_catchall_route(config, "direct")
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        self.script_bypass_split(target_region="RU", foreign_outbound="geoip-warning-US")

        passed = self.cli("bypass", "test", "edge")

        self.assertIn("OK route TARGET", passed.stdout)
        self.assertIn("OK route FOREIGN https://example.com/ -> geoip-warning-US; HTTP 200", passed.stdout)
        self.assert_restored(original)

    def test_imported_foreign_warning_uses_outbound_selected_by_domain(self):
        """159-R05–R07: доменное правило может выбрать bypass, цепочку freedom или неподтверждённый выход."""
        self.add_bypass("RU")
        self.cli("bypass", "target", "edge", TARGET_URL)
        config = self.box.config()
        bypass_config.ensure_geoip_warning_outbound(config, "US", bypass_config.bypass_outbound(config, "bypass-edge"))
        config["routing"]["rules"].append({
            "type": "field", "domain": ["full:example.com"], "outboundTag": "geoip-warning-US",
        })
        self.path.write_text(json.dumps(config))
        self.script_bypass_split(target_region="RU", foreign_outbound="geoip-warning-US")
        original = self.path.read_bytes()

        failed = self.cli("bypass", "test", "edge", code=1)

        self.assertIn("OK route TARGET", failed.stdout)
        self.assertIn(
            "FAIL route FOREIGN https://example.com/ -> unexpected bypass route: geoip-warning-US; 200", failed.stdout,
        )
        self.assert_restored(original)

        marker = bypass_config.outbound_by_tag(config, "geoip-warning-US")
        marker["settings"]["vnext"][0]["address"] = "unknown.example"
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()

        unverified = self.cli("bypass", "test", "edge", code=1)

        self.assertIn(
            "FAIL route FOREIGN https://example.com/ -> unverified GeoIP warning route: geoip-warning-US; 200",
            unverified.stdout,
        )
        self.assert_restored(original)

        config["outbounds"].extend([
            {"tag": "office", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
            {"tag": "office-relay", "protocol": "freedom", "proxySettings": {"tag": "office"}},
            {"tag": "regional-relay", "protocol": "freedom", "streamSettings": {"sockopt": {"dialerProxy": "bypass-edge"}}},
        ])
        for options, expected in (
            ({"settings": {"domainStrategy": "UseIPv4"}}, ""),
            ({"settings": {"redirect": "EXAMPLE.COM.:0"}}, ""),
            ({"settings": {"redirect": "192.0.2.1:443"}}, "unverified GeoIP warning route"),
            ({"streamSettings": {"sockopt": {"dialerProxy": "direct"}}}, ""),
            ({"streamSettings": {"sockopt": {"dialerProxy": "office-relay"}}}, ""),
            ({"proxySettings": {"tag": "bypass-edge"}}, "unexpected bypass route"),
            ({"streamSettings": {"sockopt": {"dialerProxy": "bypass-edge"}}}, "unexpected bypass route"),
            ({"proxySettings": {"tag": "regional-relay"}}, "unexpected bypass route"),
        ):
            with self.subTest(freedom=options):
                marker.clear()
                marker.update({"tag": "geoip-warning-US", "protocol": "freedom", **options})
                self.path.write_text(json.dumps(config))
                original = self.path.read_bytes()

                result = self.cli("bypass", "test", "edge", code=1 if expected else 0)

                if expected:
                    self.assertIn(
                        f"FAIL route FOREIGN {FOREIGN_URL} -> {expected}: geoip-warning-US; 200", result.stdout,
                    )
                else:
                    self.assertIn(f"OK route FOREIGN {FOREIGN_URL} -> geoip-warning-US; HTTP 200", result.stdout)
                self.assert_restored(original)

    def test_foreign_direct_accepts_null_freedom_settings(self):
        """159-SR-005: настройки freedom и его redirect допускают JSON null для обычного >> direct."""
        self.add_bypass("RU")
        self.cli("bypass", "target", "edge", TARGET_URL)
        self.script_bypass_split(default_separator=True, target_region="RU")
        config = self.box.config()
        direct = bypass_config.outbound_by_tag(config, "direct")
        for settings in (None, {"redirect": None}):
            with self.subTest(settings=settings):
                direct["settings"] = settings
                self.path.write_text(json.dumps(config))
                original = self.path.read_bytes()

                result = self.cli("bypass", "test", "edge")

                self.assertIn(f"OK route FOREIGN {FOREIGN_URL} -> direct; HTTP 200", result.stdout)
                self.assert_restored(original)

    def test_foreign_marker_checks_redirect_in_intermediate_outbound(self):
        """159-QA-003: обычный выход после redirect не подтверждает маршрут к исходной цели FOREIGN."""
        self.add_bypass("RU")
        self.cli("bypass", "target", "edge", TARGET_URL)
        config = self.box.config()
        marker_tag = "geoip-warning-US"
        relay = {"tag": "office-relay", "protocol": "freedom"}
        marker = {"tag": marker_tag, "protocol": "freedom", "proxySettings": {"tag": "office-relay"}}
        config["outbounds"].extend([relay, marker])
        rule = {"type": "field", "domain": ["full:example.com"]}
        config["routing"]["rules"].insert(1, rule)
        for tag, first, second, next_tag, problem in (
            (marker_tag, "", "", "direct", ""),
            (marker_tag, "", "192.0.2.1:443", "direct", "unverified GeoIP warning route"),
            (marker_tag, "", "192.0.2.1:443", "bypass-edge", "unexpected bypass route"),
            (marker_tag, "192.0.2.1:8443", "example.com:443", "direct", ""),
            ("office-relay", "", "example.com:443", "direct", ""),
            ("office-relay", "", "example.net:443", "direct", "unverified outbound route"),
            ("office-relay", "", "example.com:8443", "direct", "unverified outbound route"),
        ):
            with self.subTest(tag=tag, first=first, second=second, next_tag=next_tag):
                rule["outboundTag"] = tag
                marker["settings"] = {"redirect": first}
                relay["settings"] = {"redirect": second}
                relay["streamSettings"] = {"sockopt": {"dialerProxy": next_tag}}
                self.path.write_text(json.dumps(config))
                original = self.path.read_bytes()
                self.script_bypass_split(target_region="RU", foreign_outbound=tag)

                result = self.cli("bypass", "test", "edge", code=1 if problem else 0)

                self.assertIn("OK route TARGET", result.stdout)
                if problem:
                    self.assertIn(f"FAIL route FOREIGN {FOREIGN_URL} -> {problem}: {tag}; 200", result.stdout)
                else:
                    self.assertIn(f"OK route FOREIGN {FOREIGN_URL} -> {tag}; HTTP 200", result.stdout)
                self.assert_restored(original)

    def test_foreign_route_checks_outbound_selected_by_domain(self):
        """159-SR-004: явный relay ведёт в обычный или управляемый выход при любом исходном теге."""
        self.add_bypass("RU")
        self.add_bypass("US", name="us")
        self.add_bypass("DE", name="old", link=CASCADE_LINK)
        self.cli("bypass", "disable", "old", processes=(1, 1), backups=1)
        self.cli("bypass", "target", "edge", TARGET_URL)
        config = self.box.config()
        # Прямо выбранный office-upstream имеет те же настройки, что и отключённый bypass.
        old = bypass_config.bypass_outbound(config, "bypass-old")
        old["streamSettings"]["sockopt"] = {"dialerProxy": "direct"}
        config["outbounds"].extend([
            bypass_config.clone_outbound_with_tag(old, "office-upstream"),
            {"tag": "office-relay", "protocol": "freedom", "proxySettings": {"tag": "direct"}},
            {"tag": "regional-relay", "protocol": "freedom", "streamSettings": {"sockopt": {"dialerProxy": "bypass-edge"}}},
            {"tag": "marker-relay", "protocol": "freedom", "proxySettings": {"tag": "geoip-warning-US"}},
            {"tag": "geoip-warning-CA", "protocol": "freedom", "proxySettings": {"tag": "office-upstream"}},
        ])
        domain_rule = {"type": "field", "domain": ["full:example.com"]}
        config["routing"]["rules"].insert(1, domain_rule)
        for tag, ok in (
            ("office-relay", True), ("regional-relay", False), ("marker-relay", False),
            ("office-upstream", True), ("geoip-warning-CA", True),
        ):
            with self.subTest(tag=tag):
                domain_rule["outboundTag"] = tag
                self.path.write_text(json.dumps(config))
                original = self.path.read_bytes()
                self.script_bypass_split(target_region="RU", foreign_outbound=tag)

                result = self.cli("bypass", "test", "edge", code=0 if ok else 1)

                self.assertIn("OK route TARGET", result.stdout)
                if ok:
                    self.assertIn(f"OK route FOREIGN {FOREIGN_URL} -> {tag}; HTTP 200", result.stdout)
                else:
                    self.assertIn(f"FAIL route FOREIGN {FOREIGN_URL} -> unexpected bypass route: {tag}; 200", result.stdout)
                self.assert_restored(original)

    def test_bypass_foreign_marker_remains_unverified_with_imported_previous_link(self):
        """231-R05 убирает прежний маркер US. Для проверки дрейфа импортируем старую копию вместе с правилом."""
        self.add_bypass("US")
        self.assert_warning("US", "bypass-edge")
        old_marker = bypass_config.outbound_by_tag(self.box.config(), "geoip-warning-US")

        self.add_bypass("RU", link=CASCADE_LINK)
        self.cli("bypass", "target", "edge", TARGET_URL)
        self.assert_warning("RU", "bypass-edge")
        config = self.box.config()
        self.assertNotIn("geoip-warning-US", bypass_config.warning_tags(config))
        bypass_config.ensure_geoip_warning_outbound(config, "US", old_marker)
        bypass_config.ensure_geoip_warning_rule(config, "US")
        self.path.write_text(json.dumps(config))
        with database.session() as connection:
            self.assertIsNone(bypass_db.active_route_for_region(connection, "US"))
        original = self.path.read_bytes()
        self.script_bypass_split(target_region="RU", foreign_outbound="geoip-warning-US")

        failed = self.cli("bypass", "test", "edge", code=1)

        self.assertIn("OK route TARGET", failed.stdout)
        self.assertIn(
            "FAIL route FOREIGN https://example.com/ -> unverified GeoIP warning route: geoip-warning-US; 200",
            failed.stdout,
        )
        self.assertIn("GeoIP bypass test failed.", failed.stderr)
        self.assert_restored(original)

        config["outbounds"].append(bypass_config.clone_outbound_with_tag(old_marker, "custom-egress"))
        cascade_config.append_catchall_route(config, "custom-egress")
        self.path.write_text(json.dumps(config))
        self.assert_warning("US", "custom-egress")

        passed = self.cli("bypass", "test", "edge")

        self.assertIn("OK route FOREIGN https://example.com/ -> geoip-warning-US; HTTP 200", passed.stdout)
        self.assertEqual(passed.stderr, "")

    def test_bypass_foreign_marker_with_enabled_route_drift_requires_matching_outbound(self):
        self.add_bypass("RU")
        self.add_bypass("US", name="us", link=CASCADE_LINK)
        self.cli("bypass", "target", "edge", TARGET_URL)
        self.assert_warning("US", "bypass-us")
        config = self.box.config()
        source = bypass_config.bypass_outbound(config, "bypass-us")
        source["settings"]["vnext"][0]["address"] = "updated.example.com"
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        self.script_bypass_split(target_region="RU", foreign_outbound="geoip-warning-US")

        failed = self.cli("bypass", "test", "edge", code=1)

        self.assertIn("OK route TARGET", failed.stdout)
        self.assertIn(
            "FAIL route FOREIGN https://example.com/ -> unverified GeoIP warning route: geoip-warning-US; 200",
            failed.stdout,
        )
        self.assertIn("GeoIP bypass test failed.", failed.stderr)
        self.assert_restored(original)

        bypass_config.ensure_geoip_warning_outbound(config, "US", cascade_config.default_outbound(config))
        self.path.write_text(json.dumps(config))
        self.assert_warning("US", "direct")

        passed = self.cli("bypass", "test", "edge")

        self.assertIn("OK route FOREIGN https://example.com/ -> geoip-warning-US; HTTP 200", passed.stdout)
        self.assertEqual(passed.stderr, "")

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

    def test_replacing_same_region_bypass_under_dynamic_balancer_uses_new_source_and_rolls_back_failure(self):
        geoip_warning.enable_region("RU")
        self.add_bypass(name="old")
        config = self.box.config()
        config["routing"]["balancers"] = [{"tag": "main", "selector": ["direct", "bypass-old"]}]
        config["routing"]["rules"].append({"network": "tcp,udp", "balancerTag": "main"})
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        rows = self.box.db_rows("bypass_routes")
        env = self.box.paths.server_env.read_bytes()
        with database.write_session() as connection:
            connection.execute("""CREATE TRIGGER reject_new BEFORE INSERT ON bypass_routes
                                  WHEN NEW.tag = 'bypass-new' BEGIN SELECT RAISE(ABORT, 'replacement rejected'); END""")
        args = ("bypass", "add", "new", "--region", "RU", "--replace")

        failure = self.cli(*args, stdin=CASCADE_LINK + "\n", code=1, processes=(1, 2), backups=1)

        self.assertIn("replacement rejected", failure.stderr)
        self.assert_restored(before)
        self.assertEqual(self.box.db_rows("bypass_routes"), rows)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)
        with database.write_session() as connection:
            connection.execute("DROP TRIGGER reject_new")

        self.cli(*args, stdin=CASCADE_LINK + "\n", processes=(1, 1), backups=1)

        self.assert_warning("RU", "bypass-new")
        self.assertEqual(self.box.env()[WARNING_CODE], "RU")
        with database.session() as connection:
            self.assertTrue(bypass_db.get_route(connection, "bypass-new")["enabled"])
            self.assertFalse(bypass_db.get_route(connection, "bypass-old")["enabled"])

    def script_wgcf_download(self):
        binary = self.box.paths.wgcf_bin
        binary.parent.mkdir(parents=True, exist_ok=True)
        asset_url = "https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_linux_amd64"
        downloaded = b"fixture with expected digest\n"
        self.enterContext(mock.patch.dict(warp.WGCF_ASSETS, {
            "amd64": (len(downloaded), hashlib.sha256(downloaded).hexdigest()),
        }))
        self.enterContext(mock.patch("platform.machine", return_value="x86_64"))
        self.box.http.script({asset_url: downloaded})

        def register(_command, **kwargs):
            self.assertEqual(Path(kwargs["cwd"]), self.profile.parent)
            self.assertEqual(binary.read_bytes(), downloaded)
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

    def test_warp_create_rejects_wgcf_with_wrong_digest(self):
        """VIREI-160 исправляет XR-REV-019 (c): несовпадение SHA-256 блокирует установку и запуск."""
        asset_url = self.script_wgcf_download()
        size, _ = warp.WGCF_ASSETS["amd64"]
        self.box.http.script({asset_url: b"x" * size})
        before = self.path.read_bytes()
        binary = self.box.paths.wgcf_bin
        binary.write_bytes(b"local non-executable file")
        binary.chmod(0o600)

        result = self.cli("warp", "create", code=1)

        self.assertIn("wgcf SHA-256 verification failed: wgcf_2.3.1_linux_amd64", result.stderr)
        self.assertEqual(binary.read_bytes(), b"local non-executable file")
        self.assertEqual(binary.stat().st_mode & 0o777, 0o600)
        self.assertFalse(any(argv[0] == str(binary) for argv in self.processes.calls))
        self.assertFalse(self.profile.exists())
        self.assert_restored(before)

    def test_warp_lifecycle_with_verified_wgcf(self):
        asset_url = self.script_wgcf_download()
        self.cli("warp", "status")
        self.assert_routes(DIRECT)
        self.cli("warp", "create", processes=(1, 1), backups=1)
        self.assertEqual([url for url, *_ in self.box.http.calls], [asset_url])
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

    def test_warp_disable_restores_previous_active_cascade(self):
        """VIREI-160 исправляет XR-REV-019 (a): возвращается прежний catch-all из SQLite."""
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
        self.assertEqual(self.warp_history(), '"cascade-west"')
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        self.assert_routes((*tags, "warp-out"), "cascade-west")
        self.assertEqual(self.warp_history(), "")
        self.golden("warp-previous-cascade")

    def warp_history(self):
        with database.session() as connection:
            return sqlite_settings.get_metadata(connection, warp.PREVIOUS_CATCHALL_KEY)

    def test_warp_enable_compensates_prepared_history_only_for_unrelated_log_edit(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        baseline = self.path.read_bytes()
        for log_only in (True, False):
            with self.subTest(log_only=log_only):
                self.path.write_bytes(baseline)
                external = self.box.config()
                external["log"] = {"loglevel": "none"}
                if not log_only:
                    external["routing"]["rules"][-1]["outboundTag"] = "direct"
                edited = json.dumps(external).encode()

                def edit(*args, **kwargs):
                    self.assertEqual(self.warp_history(), '"cascade-north"')
                    self.path.write_bytes(edited)

                with mock.patch.object(fs, "prune_backups", side_effect=edit) as rotate:
                    result = self.box.run_cli("warp", "enable")
                self.assertEqual(result.exit_code, 1, result.stderr)
                rotate.assert_called_once()
                self.assertEqual(self.path.read_bytes(), edited)
                self.assertEqual(self.warp_history(), "" if log_only else '"cascade-north"')

    def test_warp_keeps_return_route_when_external_edit_precedes_history_write(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        external = self.box.config()
        warp.warp_config.enable_warp_route(external, warp.read_profile_outbound())
        edited = json.dumps(external).encode()
        check = xray_apply.check_current_config
        offset = len(self.processes.calls)
        changed = False

        def edit_before_history(path, expected):
            nonlocal changed
            check(path, expected)
            if not changed and self.validate_candidate in self.processes.calls[offset:]:
                self.path.write_bytes(edited)
                changed = True

        with mock.patch.object(xray_apply, "check_current_config", edit_before_history):
            result = self.box.run_cli("warp", "enable")
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(changed)
        self.assertEqual(self.path.read_bytes(), edited)
        self.assertEqual(self.warp_history(), '"cascade-north"')

    def test_warp_enable_undoes_prepared_history_after_backup_io_failure_and_log_edit(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        config["log"] = {"loglevel": "none"}
        edited = json.dumps(config).encode()
        replace = fs.replace_file

        def fail_backup(path, *args, **kwargs):
            if path.name.startswith("config.json.bak."):
                self.assertEqual(self.warp_history(), '"cascade-north"')
                self.path.write_bytes(edited)
                raise OSError("ENOSPC")
            return replace(path, *args, **kwargs)

        with mock.patch.object(fs, "replace_file", side_effect=fail_backup):
            result = self.box.run_cli("warp", "enable")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("ENOSPC", result.stderr)
        self.assertEqual(self.path.read_bytes(), edited)
        self.assertEqual(self.warp_history(), "")

    def test_cascade_history_rejects_reordered_aliases_before_persisting_route(self):
        self.add_cascade("north")
        self.add_cascade("south", VLESS_LINK)
        config = self.box.config()
        rule = config["routing"]["rules"][-1]
        rule["outboundTag"] = "cascade-north"
        rule["OutboundTag"] = "cascade-south"
        old = json.loads(json.dumps(config))
        rule["outboundTag"] = rule.pop("outboundTag")
        self.path.write_text(json.dumps(config))
        with database.write_session() as connection:
            sqlite_settings.delete_metadata(connection, cascade_db.ACTIVATION_HISTORY_KEY)
        with self.assertRaisesRegex(ConflictError, "configuration changed"):
            cascade.load_cascade_history(old)

    def test_first_telegram_socks_uses_last_activated_cascade_under_warp(self):
        self.add_cascade("main")
        self.add_cascade("backup")
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        tags = ("direct", "cascade-main", "cascade-backup", "blocked", "warp-out")
        self.assert_routes(tags, "warp-out")
        self.assertEqual(self.warp_history(), '"cascade-backup"')
        original = self.path.read_bytes()
        history = self.cascade_history_record()
        self.assertNotIn(cascade_config.TELEGRAM_SOCKS_TAG, {item.get("tag") for item in self.box.config()["inbounds"]})

        self.processes.script({self.validate_candidate: self.processes.result(1, stderr="rejected Telegram route")})
        self.cli("telegram", "mode", "cascade", code=1, processes=(1, 0))
        self.assert_restored(original)
        self.assertEqual(telegram_settings.load_db_sql()["routeMode"], "direct")
        self.assertEqual(self.cascade_history_record(), history)
        self.assertEqual(self.warp_history(), '"cascade-backup"')

        self.processes.script({self.validate_candidate: self.processes.ok()})
        result = self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        self.assertIn("use cascade-backup", result.stdout)
        self.assertEqual(self.tcp_outbound(self.box.config(), "api.telegram.org", inbound=cascade_config.TELEGRAM_SOCKS_TAG),
                         "cascade-backup")
        self.assertEqual(self.warp_history(), '"cascade-backup"')
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        self.assert_routes(tags, "cascade-backup")
        self.assertEqual(self.warp_history(), "")

        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        self.cli("telegram", "mode", "direct", processes=(1, 1), backups=1)
        result = self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        self.assertIn("use cascade-backup", result.stdout)
        self.assertEqual(self.cascade_history_record(), history)

    def test_warp_restore_records_readded_cascade_before_next_telegram_setup(self):
        self.add_cascade("main")
        self.add_cascade("backup")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        for restore in ("disable", "remove"):
            with self.subTest(restore=restore):
                self.run_routing_child("cascade", "use", "backup")
                self.run_warp_child("enable")
                self.run_routing_child("cascade", "remove", "backup")
                self.run_routing_child("cascade", "add", "backup")
                history = self.cascade_history_record()
                self.assertEqual(cascade_db.activation_history_tags(history), ("cascade-main",))
                if restore == "disable":
                    original = self.path.read_bytes()
                    write_session = database.write_session
                    committed = False

                    @contextmanager
                    def fail_after_commit(*args, **kwargs):
                        nonlocal committed
                        with write_session(*args, **kwargs) as connection:
                            yield connection
                        if not committed:
                            committed = True
                            self.assertEqual(self.warp_history(), "")
                            self.assertEqual(cascade_db.activation_history_tags(self.cascade_history_record())[0], "cascade-backup")
                            raise OSError("after WARP and cascade commit")

                    with mock.patch.object(database, "write_session", fail_after_commit):
                        result = self.cli("warp", restore, code=1, processes=(1, 2), backups=1)
                    self.assertIn("after WARP and cascade commit", result.stderr)
                    self.assert_restored(original)
                    self.assertEqual(self.cascade_history_record(), history)
                    self.assertEqual(self.warp_history(), '"cascade-backup"')
                self.run_warp_child(restore)
                self.assertEqual(cascade_config.effective_cascade_tag(self.box.config()), "cascade-backup")
                self.assertEqual(cascade_db.activation_history_tags(self.cascade_history_record()),
                                 ("cascade-backup", "cascade-main"))
                self.assertEqual(self.warp_history(), "")
                self.run_warp_child("enable")
                self.run_routing_child("telegram", "mode", "cascade")
                self.assertEqual(self.tcp_outbound(self.box.config(), "api.telegram.org", inbound=cascade_config.TELEGRAM_SOCKS_TAG),
                                 "cascade-backup")
                self.run_routing_child("telegram", "mode", "direct")
                self.run_warp_child("disable")

    def test_warp_restore_updates_existing_telegram_route_and_keeps_user_rules(self):
        self.assert_warp_restore_updates_existing_telegram_route("disable")

    def test_warp_remove_updates_existing_telegram_route_and_keeps_user_rules(self):
        self.assert_warp_restore_updates_existing_telegram_route("remove")

    def assert_warp_restore_updates_existing_telegram_route(self, restore):
        self.add_cascade("main")
        self.add_cascade("backup")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        service = cascade_config.TELEGRAM_SOCKS_TAG
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.cli("cascade", "remove", "backup", processes=(1, 1), backups=1)
        self.add_cascade("backup")
        config = self.box.config()
        user = next(item["tag"] for item in config["inbounds"] if item["protocol"] == "vless")
        rules = config["routing"]["rules"]
        original_rule = {"type": "field", "inboundTag": [service], "outboundTag": "cascade-main"}
        index = rules.index(original_rule)
        mixed = {**original_rule, "inboundTag": [service, user], "domain": ["domain:office.example"]}
        scoped = {**original_rule, "RuleTag": "status", "domain": [], "Domain": ["domain:status.example"]}
        foreign = {**original_rule, "inboundTag": [config["api"]["tag"]], "RuleTag": "internal"}
        managed = {**original_rule, "ruleTag": "telegram", "user": [], "attrs": {}}
        if restore == "remove":
            managed["network"] = ["tcp", "udp"]
        shared = {**original_rule, "inboundTag": [service, user]}
        later = {**original_rule, "ruleTag": "reserve"}
        rules[index:index + 1] = [foreign, mixed, scoped, managed, shared, later]
        validate(config)
        self.path.write_text(json.dumps(config))

        self.cli("warp", restore, processes=(1, 1), backups=1)
        restored = self.box.config()
        telegram_rules = [r for r in restored["routing"]["rules"] if service in cascade_config.rule_values(r, "inboundTag")]
        self.assertEqual(telegram_rules, [mixed, scoped, {**managed, "outboundTag": "cascade-backup"}, shared, later])
        self.assertIn(foreign, restored["routing"]["rules"])
        self.assertEqual(restored["inbounds"], config["inbounds"])
        self.assertEqual(cascade_config.effective_cascade_tag(restored), "cascade-backup")
        # Для вычислителя этой фикстуры явно задаём результат декодирования StringList в Xray.
        routes = self.box.config()
        status = next(rule for rule in routes["routing"]["rules"] if rule == scoped)
        status["domain"] = status.pop("Domain")
        self.assertEqual(self.tcp_outbound(routes, "api.telegram.org", inbound=service), "cascade-backup")
        self.assertEqual(self.tcp_outbound(routes, "api.telegram.org", inbound=user), "cascade-main")
        self.assertEqual(self.tcp_outbound(routes, "status.example", inbound=service), "cascade-main")
        for inbound in (service, user):
            self.assertEqual(self.tcp_outbound(routes, "office.example", inbound=inbound), "cascade-main")

        telegram_rules[2]["outboundTag"] = "cascade-main"
        self.path.write_text(json.dumps(restored))
        original = self.path.read_bytes()
        self.cli("warp", restore)
        self.assert_restored(original)

    def test_warp_restore_preserves_explicit_telegram_direct_and_its_shadowed_rule(self):
        self.assert_warp_restore_preserves_first_telegram_route(shared=False)

    def test_warp_restore_preserves_shared_telegram_route_and_its_shadowed_rule(self):
        self.assert_warp_restore_preserves_first_telegram_route(shared=True)

    def test_warp_disable_preserves_telegram_rule_shadowed_by_imported_direct(self):
        self.assert_warp_restore_preserves_first_telegram_route(shared=False, imported=True, restore="disable")

    def test_warp_remove_preserves_telegram_rule_shadowed_by_imported_direct(self):
        self.assert_warp_restore_preserves_first_telegram_route(shared=False, imported=True, restore="remove")

    def assert_warp_restore_preserves_first_telegram_route(self, *, shared, imported=False, restore="remove"):
        self.add_cascade("main")
        self.add_cascade("backup")
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        service = cascade_config.TELEGRAM_SOCKS_TAG
        config = self.box.config()
        rules = config["routing"]["rules"]
        dedicated = next(rule for rule in rules if rule.get("inboundTag") == [service])
        user = next(item["tag"] for item in config["inbounds"] if item["protocol"] == "vless")
        route = {**dedicated, "ruleTag": "bot", "webhook": {"url": "https://fixture.invalid/routing"},
                 "outboundTag": "direct"}
        if imported:
            route["RuleTag"] = route.pop("ruleTag")
            route["Webhook"] = route.pop("webhook")
        if shared:
            route.update(inboundTag=[user, service], outboundTag="cascade-main")
        udp = {**dedicated, "ruleTag": "udp", "network": "udp", "outboundTag": "cascade-main"}
        later = {**dedicated, "outboundTag": "cascade-main"}
        index = rules.index(dedicated)
        rules[index:index + 1] = [udp, route, later]
        self.path.write_text(json.dumps(config))
        self.cli("warp", restore, processes=(1, 1), backups=1)
        restored = self.box.config()
        self.assertEqual(cascade_config.effective_cascade_tag(restored), "cascade-backup")
        self.assertEqual([rule for rule in restored["routing"]["rules"] if service in rule.get("inboundTag", [])],
                         [udp, route, later])
        self.assertEqual(self.tcp_outbound(restored, "api.telegram.org", inbound=service), route["outboundTag"])
        self.assertEqual(self.tcp_outbound(restored, "api.telegram.org", inbound=user), "cascade-main" if shared else "cascade-backup")
        restored["routing"]["rules"].remove(route)
        self.assertEqual(self.tcp_outbound(restored, "api.telegram.org", inbound=service), later["outboundTag"])

    def test_warp_restore_respects_foreign_socks_with_telegram_tag(self):
        self.assert_warp_restore_recognizes_local_telegram_socks("disable")

    def test_warp_remove_respects_foreign_socks_with_telegram_tag(self):
        self.assert_warp_restore_recognizes_local_telegram_socks("remove")

    def assert_warp_restore_recognizes_local_telegram_socks(self, restore):
        self.add_cascade("main")
        self.add_cascade("backup")
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        service = cascade_config.TELEGRAM_SOCKS_TAG
        plain = {"protocol": "socks", "tag": service, "listen": cascade_config.TELEGRAM_SOCKS_HOST,
                 "port": cascade_config.TELEGRAM_SOCKS_PORT}
        self.enterContext(mock.patch.dict(os.environ, {"XRAY_TEST_SECOND_PORT": "10900"}))
        endpoints = (
            ({"port": "10810", "streamSettings": {"network": "tcp"}}, "cascade-backup"),
            ({"port": "10810-10810", "streamSettings": {
                "network": "RAW", "security": "None", "rawSettings": {"header": {"type": "none"}},
                "sockopt": {"acceptProxyProtocol": False, "tcpKeepAliveIdle": 60, "domainStrategy": "AsIs",
                            "addressPortStrategy": "None", "tproxy": "off"},
            }}, "cascade-backup"),
            ({"streamSettings": {"tcpSettings": {"header": {"type": "http"}}, "rawSettings": {}}}, "cascade-backup"),
            ({"listen": "127.0.0.2"}, "cascade-main"),
            ({"port": 10900}, "cascade-main"),
            ({"port": "10810-10811"}, "cascade-main"),
            ({"port": "10810,env:XRAY_TEST_SECOND_PORT"}, "cascade-main"),
            ({"settings": {"auth": "password", "accounts": [{"user": "fixture", "pass": "fixture"}]}}, "cascade-main"),
            ({"streamSettings": {"network": "ws", "wsSettings": {"path": "/office"}}}, "cascade-main"),
            ({"streamSettings": {"security": "tls"}}, "cascade-main"),
            ({"streamSettings": {"rawSettings": {"header": {"type": "http"}}}}, "cascade-main"),
            ({"streamSettings": {"tcpSettings": {"acceptProxyProtocol": True}}}, "cascade-main"),
            ({"streamSettings": {"sockopt": {"acceptProxyProtocol": True}}}, "cascade-main"),
            ({"streamSettings": {"Network": "ws", "wsSettings": {"path": "/office"}}}, "cascade-main"),
            ({"streamSettings": {"network": "tcp", "Network": "ws"}}, "cascade-main"),
            ({"streamSettings": {"Security": "tls"}}, "cascade-main"),
            ({"streamSettings": {"tcpSettings": {"AcceptProxyProtocol": True}}}, "cascade-main"),
            ({"streamSettings": {"rawSettings": {"Header": {"type": "http"}}}}, "cascade-main"),
            ({"streamSettings": {"rawSettings": {"header": {"type": "none", "Type": "http"}}}}, "cascade-main"),
            ({"streamSettings": {"sockopt": {"AcceptProxyProtocol": True}}}, "cascade-main"),
            ({"streamSettings": {"finalmask": {"TCP": [{"type": "header-custom"}]}}}, "cascade-main"),
            ({"StreamSettings": {"network": "ws"}}, "cascade-main"),
            ({"Listen": "127.0.0.2"}, "cascade-main"),
            ({"settings": {"auth": "noauth", "Auth": "password"}}, "cascade-main"),
            ({"settings": {"udp": True}}, "cascade-main"),
            ({"sniffing": {"enabled": True, "destOverride": ["fakedns"]}}, "cascade-main"),
            ({"sniffing": {"enabled": True, "DestOverride": ["http", "tls"]}}, "cascade-main"),
        )
        cases = [(override, {}, expected, "cascade-main") for override, expected in endpoints]
        cases.extend(({}, fields, fields.get("outboundTag", "cascade-main"), reserve) for fields, reserve in (
            ({"Domain": ["domain:api.telegram.org"]}, "cascade-backup"),
            ({"domain": [], "Domain": ["domain:api.telegram.org"]}, "cascade-backup"),
            ({"Domain": ["domain:status.example"], "domain": []}, "cascade-main"),
            ({"network": "tcp,udp", "Network": "tcp"}, "cascade-main"),
            ({"network": "tcp", "outboundTag": "direct"}, "cascade-main"),
            ({"network": ["tcp", "unix"]}, "cascade-main"),
            ({"Network": "unix,TCP"}, "cascade-main"),
            ({"Network": ["tcp,udp"]}, "cascade-backup"),
            ({"InboundTag": f"vless-reality,{service}"}, "cascade-main"),
            ({"InboundTag": [f"vless-reality,{service}"]}, "cascade-backup"),
            ({"attrs": {"key": "value"}, "Attrs": {}}, "cascade-backup"),
            ({"attrs": {"key": "value"}, "Attrs": None}, "cascade-main"),
        ))
        for override, fields, expected, reserve in cases:
            with self.subTest(override=override, fields=fields):
                rule = {"type": "field", "inboundTag": [service], "outboundTag": "cascade-main", **fields}
                later = {"type": "field", "inboundTag": [service], "outboundTag": "cascade-main", "ruleTag": "reserve"}
                restored = self.restore_warp_with_telegram_rules(restore, {**plain, **override}, [rule, later])
                self.assertEqual([item for item in restored["routing"]["rules"] if item.get("inboundTag") == [service]],
                                 [{**rule, "outboundTag": expected}, {**later, "outboundTag": reserve}])
                if not fields or "domain:api.telegram.org" in fields.get("Domain", []) or fields.get("network"):
                    self.assertEqual(self.tcp_outbound(restored, "api.telegram.org", inbound=service), expected)
                restored["routing"]["rules"].remove({**rule, "outboundTag": expected})
                self.assertEqual(self.tcp_outbound(restored, "api.telegram.org", inbound=service), reserve)

        main, backup = "cascade-main", "cascade-backup"
        base = {"type": "field", "inboundTag": [service], "outboundTag": "direct"}
        later = {**base, "outboundTag": main}
        for fields, reserve, samples in (
            ([{"port": 443}], backup, [(443, "direct"), (8443, backup)]),
            ([{"port": "0-65535"}], main, [(0, "direct"), (65535, "direct")]),
            ([{"port": "60000-65535,30000-59999,0-30005"}], main, [(60000, "direct")]),
            ([{"port": "0-65533,65535"}], backup, [(65534, backup), (65535, "direct")]),
            ([{"port": "1-65535"}], backup, [(0, backup), (1, "direct")]),
            ([{"port": "0-32767"}, {"port": "32768-65535"}], main, [(32768, "direct")]),
            ([{"port": "0-32767"}, {"port": "32769-65535"}], backup, [(32768, backup)]),
            ([{"port": "0-32767", "Port": "32768-65535"}], main, []),
            ([{"port": "0-65535", "PORT": None, "Port": 443}], backup, []),
            ([{"port": "0-32767", "domain": ["domain:status.example"]}, {"port": "32768-65535"}],
             backup, [(443, backup)]),
            ([{"localPort": "10809-10810"}], main, []),
            ([{"localPort": "10809,10811"}], backup, []),
            ([{"sourcePort": "1-65535"}], main, []),
            ([{"sourcePort": "1-65534"}], backup, []),
            ([{"port": "0-32767", "sourcePort": 49152}, {"port": "32768-65535"}], backup, []),
            ([{"vlessRoute": "0"}], main, []),
            ([{"vlessRoute": 0}], backup, []),
        ):
            with self.subTest(port_rules=fields):
                early = [{**base, **part} for part in fields]
                restored = self.restore_warp_with_telegram_rules(restore, plain, [*early, later])
                actual = [r for r in restored["routing"]["rules"] if r.get("inboundTag") == [service]]
                self.assertEqual(actual, [*early, {**later, "outboundTag": reserve}])
                for port, expected in samples:
                    self.assertEqual(self.tcp_outbound(restored, "api.telegram.org", inbound=service, port=port), expected)
                for rule in early:
                    restored["routing"]["rules"].remove(rule)
                self.assertEqual(self.tcp_outbound(restored, "api.telegram.org", inbound=service), reserve)

    def restore_warp_with_telegram_rules(self, restore, inbound, telegram_rules):
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        config = self.box.config()
        service = cascade_config.TELEGRAM_SOCKS_TAG
        config["inbounds"] = [item for item in config["inbounds"] if item.get("tag") != service] + [inbound]
        rules = config["routing"]["rules"]
        rules[:] = [rule for rule in rules if rule.get("inboundTag") != [service]]
        rules[1:1] = telegram_rules
        self.path.write_text(json.dumps(config))

        self.cli("warp", restore, processes=(1, 1), backups=1)

        restored = self.box.config()
        self.assertEqual(restored["inbounds"], config["inbounds"])
        self.assertEqual(cascade_config.effective_cascade_tag(restored), "cascade-backup")
        return restored

    def test_first_telegram_socks_uses_history_when_warp_will_restore_direct(self):
        self.add_cascade("main")
        self.add_cascade("backup")
        self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
        self.cli("cascade", "disable", processes=(1, 1), backups=1)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.assertEqual(self.warp_history(), '""')
        history = self.cascade_history_record()
        journal = self.box.leave_hot_rollback_journal()

        result = self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)

        self.assertIn("use cascade-backup", result.stdout)
        self.assertEqual(self.warp_history(), '""')
        self.assertEqual(self.cascade_history_record(), history)
        self.assertFalse(journal.exists())
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        config = self.box.config()
        self.assertIsNone(cascade_config.effective_catchall_rule(config))
        self.assertEqual(self.tcp_outbound(config, "example.com"), "direct")
        self.assertEqual(self.tcp_outbound(config, "api.telegram.org", inbound=cascade_config.TELEGRAM_SOCKS_TAG),
                         "cascade-backup")

    def test_warp_restores_last_remaining_cascade_when_saved_cascade_was_removed(self):
        for name in ("main", "nl", "backup"):
            self.add_cascade(name)
        self.cli("cascade", "use", "nl", processes=(1, 1), backups=1)
        self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        for action in ("disable", "remove"):
            with self.subTest(action=action):
                self.cli("cascade", "use", "backup", processes=(1, 1), backups=1)
                self.cli("warp", "enable", processes=(1, 1), backups=1)
                self.cli("cascade", "remove", "backup", processes=(1, 1), backups=1)
                self.assertEqual(self.warp_history(), '"cascade-backup"')
                self.assertEqual(self.tcp_outbound(self.box.config(), "api.telegram.org", inbound=cascade_config.TELEGRAM_SOCKS_TAG),
                                 "cascade-nl")

                self.cli("warp", action, processes=(1, 1), backups=1)

                config = self.box.config()
                self.assertEqual(cascade_config.effective_cascade_tag(config), "cascade-nl")
                self.assertEqual(self.tcp_outbound(config, "api.telegram.org", inbound=cascade_config.TELEGRAM_SOCKS_TAG),
                                 "cascade-nl")
                self.assertEqual(self.warp_history(), "")
                if action == "disable":
                    self.add_cascade("backup")

    def test_warp_repeated_enable_and_disable_keep_direct_or_no_catchall(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        for previous in ("direct", "", "default"):
            with self.subTest(previous=previous):
                config = self.box.config()
                if previous == "default":
                    # В этом импорте проверяем сохранение чужого правила, а не путь трафика через WARP.
                    config["outbounds"].append({"tag": "default", "protocol": "freedom"})
                cascade_config.remove_managed_catchall_routes(config)
                if previous:
                    cascade_config.append_catchall_route(config, previous)
                client_route_config.remove_all_client_route_config(config)
                previous_rules = config["routing"]["rules"].copy()
                self.path.write_text(json.dumps(config))

                enabled = self.cli("warp", "enable", processes=(1, 1), backups=1)
                if previous == "default":
                    self.assertEqual(self.box.config()["routing"]["rules"][:-1], previous_rules)
                    self.assertIn("WARP rule configured. Effective catch-all remains default.", enabled.stdout)
                    self.assertRegex(self.cli("warp", "status").stdout, r"route\s+: disabled \(catch-all: default\)")
                self.assertEqual(self.warp_history(), json.dumps(previous))
                metadata = self.box.db_rows("manager_metadata")
                self.cli("warp", "enable", processes=(1, 0))
                self.assertEqual(self.box.db_rows("manager_metadata"), metadata)

                self.cli("warp", "disable", processes=(1, 1), backups=1)
                self.assertEqual(cascade_config.current_catchall_tag(self.box.config()), previous)
                self.assertEqual(self.box.config()["routing"]["rules"], previous_rules)
                if not previous:
                    self.assertRegex(self.cli("warp", "status").stdout, r"route\s+: disabled \(catch-all: default direct\)")
                self.assertEqual(self.warp_history(), "")
                restored = self.path.read_bytes()
                self.cli("warp", "disable")
                self.assert_restored(restored)

    def test_warp_replaces_managed_catchall_in_place_next_to_user_rule(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        config["outbounds"].append({"tag": "office-egress", "protocol": "freedom"})
        config["routing"]["rules"].pop()
        client_route_config.remove_all_client_route_config(config)
        base_rules = config["routing"]["rules"][:]
        annotation = {"ruleTag": "office-default", "webhook": {"url": "https://fixture.invalid/routing"}}

        for tags in (("cascade-west", "office-egress"), ("office-egress", "cascade-west")):
            with self.subTest(tags=tags):
                config["routing"]["rules"] = base_rules[:]
                for tag in tags:
                    cascade_config.append_catchall_route(config, tag)
                    if tag == "cascade-west":
                        config["routing"]["rules"][-1].update(annotation)
                client_routes.ensure_all_client_route_config(config, clients.load_db_sql())
                original_rules = config["routing"]["rules"][:]
                self.path.write_text(json.dumps(config))

                enabled = self.cli("warp", "enable", processes=(1, 1), backups=1)

                expected_rules = [
                    dict(rule, outboundTag="warp-out") if rule.get("outboundTag") == "cascade-west" else rule
                    for rule in original_rules if not client_route_config.is_client_balancer_tag(rule.get("balancerTag"))
                ]
                self.assertEqual(self.box.config()["routing"]["rules"], expected_rules)
                status = self.cli("warp", "status").stdout
                diagnostics = SimpleNamespace(context={"config": self.box.config()})
                if tags[0] == "cascade-west":
                    self.assertIn("WARP is enabled for Xray outbound traffic.", enabled.stdout)
                    self.assertRegex(status, r"route\s+: enabled\n")
                    self.assertEqual(xray_test_command.check_warp_config(diagnostics),
                                     "WARP config is present and enabled as catch-all")
                else:
                    self.assertIn("WARP rule configured. Effective catch-all remains office-egress.", enabled.stdout)
                    self.assertNotIn("WARP is enabled for Xray outbound traffic.", enabled.stdout)
                    self.assertRegex(status, r"route\s+: disabled \(catch-all: office-egress\)")
                    self.assertEqual(xray_test_command.check_warp_config(diagnostics),
                                     "WARP config is present but disabled")
                    diagnostic_config = diagnostics.context["config"]
                    diagnostic_config["outbounds"] = [item for item in diagnostic_config["outbounds"]
                                                      if item.get("tag") != "warp-out"]
                    with self.assertRaisesRegex(RuntimeError, "missing outbound: warp-out"):
                        xray_test_command.check_warp_config(diagnostics)
                self.assertEqual(self.warp_history(), '"cascade-west"')

                self.cli("warp", "disable", processes=(1, 1), backups=1)

                config = self.box.config()
                self.assertEqual(config["routing"]["rules"], original_rules)
                effective = next(rule["outboundTag"] for rule in config["routing"]["rules"]
                                 if cascade_config.is_xray_catchall_rule(rule))
                self.assertEqual(effective, tags[0])
                self.assertEqual(self.warp_history(), "")

    def test_warp_restores_catchall_with_equivalent_network_forms(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        base_config = self.path.read_bytes()
        partial = {"type": "field", "network": ["UDP"], "outboundTag": "direct", "ruleTag": "udp-direct"}
        for network in ("tcp", ["UDP"], "tcp, udp", ["tcp,udp"], ["tcp", "udp", "unknown"]):
            with self.subTest(non_global=network):
                self.assertFalse(cascade_config.is_xray_catchall_rule({**partial, "network": network}))

        for network_key, network in (("network", "udp,tcp"), ("Network", ["udp", "tcp"]),
                                     ("NETWORK", "TCP,Udp"), ("network", ["UDP", "TCP", "tcp"])):
            with self.subTest(network_key=network_key, network=network):
                config = json.loads(base_config)
                client_route_config.remove_all_client_route_config(config)
                cascade_config.remove_managed_catchall_routes(config)
                catchall = {"type": "field", network_key: network, "outboundTag": "cascade-west"}
                config["routing"]["rules"].extend([partial, catchall])
                client_routes.ensure_all_client_route_config(config, clients.load_db_sql())
                rules_before = config["routing"]["rules"]
                self.path.write_text(json.dumps(config))

                self.cli("warp", "enable", processes=(1, 1), backups=1)

                enabled = self.box.config()
                self.assertEqual(enabled["routing"]["rules"][-2:], [partial, {**catchall, "outboundTag": "warp-out"}])
                self.assertEqual(self.warp_history(), '"cascade-west"')

                self.cli("warp", "disable", processes=(1, 1), backups=1)

                self.assertEqual(self.box.config()["routing"]["rules"], rules_before)
                self.assertEqual(self.warp_history(), "")

    def test_warp_refuses_balancer_slots_with_overlapping_definitions(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        config["routing"].update(balancers=[{"selector": ["cascade-west"]}, {"selector": ["cascade-north"]}],
                                 Balancers=[{"tag": "client-route-old"}, {"tag": "operator-pool"}])
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        result = self.cli("warp", "enable", code=1)
        self.assertIn("overlapping routing balancers", result.stderr + result.stdout)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.warp_history(), "")

    def test_reset_balancer_array_does_not_give_old_settings_to_a_new_client(self):
        from xray_vps_manager.core.errors import ValidationError
        from xray_vps_manager.xray.config import probe_balancers

        for reset in (None, []):
            with self.subTest(reset=reset):
                config = {"routing": {"balancers": [{"tag": "retired", "strategy": {"type": "leastPing"},
                                                     "fallbackTag": "direct"}], "Balancers": reset}}
                before = json.dumps(config)
                for _ in range(2):
                    with self.assertRaisesRegex(ValidationError, "overlapping routing balancers"):
                        client_route_config.upsert_balancer(config, "client-route-alice", "cascade-west")
                    self.assertEqual(json.dumps(config), before)
                    self.assertEqual(probe_balancers(config), [])

    def test_warp_keeps_effective_operator_balancer_rule(self):
        self.add_cascade("north")
        config = self.box.config()
        operator = {"type": "field", "domain": ["domain:operator.example"],
                    "balancerTag": "client-route-old", "BalancerTag": "operator-pool"}
        managed = {"type": "field", "domain": ["domain:old.example"], "BalancerTag": "client-route-old"}
        config["routing"]["rules"][1:1] = [operator, managed]
        config["routing"]["balancers"] = [
            {"tag": "operator-pool", "selector": ["direct"]},
            {"Tag": "client-route-old", "selector": ["cascade-north"]},
        ]
        client_route_config.remove_all_client_route_config(config)
        self.assertIn(operator, config["routing"]["rules"])
        self.assertNotIn(managed, config["routing"]["rules"])
        self.assertEqual([b["tag"] for b in config["routing"]["balancers"]], ["operator-pool"])
        validate(config)

    def test_warp_changes_only_effective_rule_array_and_restores_second_cascade(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        inactive = config["routing"]["rules"]
        inactive[-1]["outboundTag"] = "cascade-north"
        config["routing"]["Rules"] = [*inactive[:-1], {**inactive[-1], "outboundTag": "cascade-west"}]
        self.path.write_text(json.dumps(config))
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        enabled = self.box.config()["routing"]
        self.assertEqual(enabled["rules"], inactive)
        self.assertEqual(enabled["Rules"][-1]["outboundTag"], "warp-out")
        self.assertEqual(self.warp_history(), '"cascade-west"')
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        restored = self.box.config()["routing"]
        self.assertEqual(restored["rules"], inactive)
        self.assertEqual(restored["Rules"][-1]["outboundTag"], "cascade-west")

    def test_cascade_removal_replaces_the_effective_outbound_field(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        config = self.box.config()
        rule = config["routing"]["rules"][-1]
        rule.update(outboundTag="cascade-north", OutboundTag="cascade-west")
        self.path.write_text(json.dumps(config))
        self.cli("cascade", "remove", "west", processes=(1, 1), backups=1)
        replaced = self.box.config()["routing"]["rules"][-1]
        self.assertEqual(replaced["outboundTag"], "cascade-north")
        self.assertNotIn("OutboundTag", replaced)

    def test_cascade_commands_after_warp_restores_imported_catchall(self):
        self.add_cascade("west", VLESS_LINK)
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        scoped = {"type": "field", "network": "tcp,udp", "user": ["office"], "outboundTag": "cascade-north"}
        imported = {"network": ["tcp", "udp"], "outboundTag": "cascade-west"}
        config["routing"]["rules"][-1:] = [scoped, imported]
        north = {"type": "field", "network": "tcp,udp", "outboundTag": "cascade-north"}

        for command, expected in (
            (("use", "north"), [scoped, north]),
            (("disable",), [scoped]),
            (("remove", "west"), [scoped, north]),
        ):
            with self.subTest(command=command):
                self.path.write_text(json.dumps(config))
                self.cli("warp", "enable", processes=(1, 1), backups=1)
                self.cli("warp", "disable", processes=(1, 1), backups=1)
                self.assertIn(imported, self.box.config()["routing"]["rules"])

                result = self.cli("cascade", *command, processes=(1, 1), backups=1)

                rules = self.box.config()["routing"]["rules"]
                self.assertEqual([rule for rule in rules if "network" in rule], expected)
                if command == ("disable",):
                    self.assertIn("Current catch-all route: default direct", result.stdout)
                    status = self.cli("cascade", "status")
                    self.assertIn("Current catch-all route: default direct", status.stdout)
                    self.assertNotIn("active", status.stdout)

    def check_cascade_removal_next_to_user_catchall(self, *, office_first):
        self.add_cascade("west", VLESS_LINK)
        self.add_cascade("north")
        self.add_bypass("DE")
        geoip_warning.enable_region("RU")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        config["outbounds"].append({"tag": "office-egress", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}})
        west = {"type": "field", "network": ["tcp", "udp"], "outboundTag": "cascade-west", "ruleTag": "main-egress"}
        scoped = {"type": "field", "network": "tcp,udp", "user": ["office"], "outboundTag": "direct"}
        office = {"type": "field", "network": "tcp,udp", "outboundTag": "office-egress"}
        config["routing"]["rules"][-1:] = [office, scoped, west] if office_first else [west, scoped, office]
        self.path.write_text(json.dumps(config))
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.cli("warp", "disable", processes=(1, 1), backups=1)

        result = self.cli("cascade", "remove", "west", processes=(1, 1), backups=1)

        north = {**west, "network": "tcp,udp", "outboundTag": "cascade-north"}
        expected = [office, scoped] if office_first else [north, scoped, office]
        rules = self.box.config()["routing"]["rules"]
        self.assertEqual([rule for rule in rules if "network" in rule], expected)
        source = expected[0]["outboundTag"]
        self.assert_warning("RU", source)
        self.assert_warning("DE", "bypass-edge")
        self.assertIn(f"Current catch-all route: {source}", result.stdout)
        status = self.cli("cascade", "status")
        self.assertIn(f"Current catch-all route: {source}", status.stdout)
        self.assertEqual("active" in status.stdout, not office_first)

    def test_removing_active_cascade_after_warp_keeps_priority_over_user_catchall(self):
        self.check_cascade_removal_next_to_user_catchall(office_first=False)

    def test_removing_shadowed_cascade_after_warp_keeps_user_catchall_and_warning(self):
        self.check_cascade_removal_next_to_user_catchall(office_first=True)

    def test_removing_shadowed_cascade_after_warp_keeps_warning_for_unchanged_balancer(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        self.add_bypass("DE")
        geoip_warning.enable_region("RU")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        client_route_config.remove_all_client_route_config(config)
        office = {"type": "field", "network": "tcp,udp", "balancerTag": "office"}
        config["routing"]["balancers"].append({"tag": "office", "selector": ["cascade-north"]})
        config["routing"]["rules"][-1:] = [office, {"type": "field", "network": "tcp,udp", "outboundTag": "cascade-west"}]
        self.path.write_text(json.dumps(config))
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        self.assert_warning("RU", "cascade-north")

        result = self.cli("cascade", "remove", "west", processes=(1, 1), backups=1)

        self.assertIn("Current catch-all route: balancer office", result.stdout)
        rules = self.box.config()["routing"]["rules"]
        marker = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-RU")
        self.assertLess(rules.index(marker), rules.index(office))
        self.assert_warning("RU", "cascade-north")
        self.assert_warning("DE", "bypass-edge")

    def test_removing_inactive_cascade_reconciles_legacy_client_rule_and_keeps_country(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        config = self.box.config()
        self.assertGreater(client_route_config.client_route_rule_count(config), 0)
        self.assertEqual(clients.load_db_sql()["clients"]["alice"]["selectedCascadeTag"], "cascade-north")
        office = {"network": ["tcp", "udp"], "outboundTag": "office"}
        config["outbounds"].append({"protocol": "freedom", "tag": "office"})
        config["routing"]["rules"].insert(-1, office)
        self.path.write_text(json.dumps(config))

        self.cli("cascade", "remove", "west", processes=(1, 1), backups=1)

        config = self.box.config()
        self.assertEqual(cascade_config.effective_catchall_rule(config), office)
        self.assertEqual(client_route_config.client_route_rule_count(config), 0)
        self.assertEqual(config["routing"]["balancers"], [])
        self.assertEqual(clients.load_db_sql()["clients"]["alice"]["selectedCascadeTag"], "cascade-north")
        config["routing"]["rules"].remove(office)
        self.path.write_text(json.dumps(config))
        self.cli("cascade", "use", "north", processes=(1, 1), backups=1)
        self.assertEqual(self.box.config()["routing"]["balancers"][0]["selector"], ["cascade-north"])

    def test_removing_unrelated_cascades_keeps_reachable_client_rule_and_repairs_shadowed_one(self):
        for name in ("main", "west", "spare", "extra"):
            self.add_cascade(name)
        db = clients.load_db_sql()
        db["clients"]["alice"].update(selectedCascadeTag="cascade-west", cascadeSelectionMode="manual")
        clients.save_db(db)
        config = self.box.config()
        rules = config["routing"]["rules"]
        client_rule = next(rule for rule in rules if client_route_config.is_client_balancer_tag(rule.get("balancerTag")))
        email = client_rule["user"][0]
        config["routing"]["balancers"][0]["selector"] = ["cascade-west"]
        common = rules[-1]
        prefix = [rule for rule in rules if rule not in (client_rule, common)]
        domain = {"type": "field", "domain": ["domain:office.example"], "outboundTag": "direct"}
        for imported, expected in (
            ([client_rule, domain, client_rule, common], "cascade-west"),
            ([{**client_rule, "user": ["retired"]}, domain, client_rule, common], "direct"),
            ([domain, common, client_rule], "direct"),
            ([domain, common], "direct"),
        ):
            with self.subTest(imported=imported):
                config["routing"]["rules"] = [*prefix, *imported]
                self.path.write_text(json.dumps(config))
                self.assertEqual(self.tcp_outbound(config, "office.example", email=email), expected)
                for obsolete in ("spare", "extra"):
                    self.cli("cascade", "remove", obsolete, processes=(1, 1), backups=1)
                    applied = self.box.config()
                    self.assertEqual(self.tcp_outbound(applied, "office.example", email=email), expected)
                    self.assertEqual(self.tcp_outbound(applied, "other.example", email=email), "cascade-west")
                    self.assertEqual(applied["routing"]["rules"].count(client_rule), 1)
                    self.assertEqual(clients.load_db_sql()["clients"]["alice"]["selectedCascadeTag"], "cascade-west")

    def test_cascade_removal_preserves_separate_credentials_and_custom_balancer_rule(self):
        config = self.box.config()
        second = json.loads(json.dumps(next(item for item in config["inbounds"] if item["tag"] == "vless-reality")))
        second.update(tag="vless-second", port=444)
        credential = second["settings"]["clients"][0]
        credential.update(id="00000000-0000-4000-8000-000000000002", email="alice|connection=vless-second")
        config["inbounds"].append(second)
        self.path.write_text(json.dumps(config))
        with database.write_session() as connection:
            connection.execute("""INSERT INTO reality_connections(tag,name,port,sni,dest,fingerprint,public_key,short_id,created_at)
                                  SELECT 'vless-second','Second',444,sni,dest,fingerprint,public_key,short_id,created_at
                                  FROM reality_connections WHERE tag='vless-reality'""")
            connection.execute("""INSERT INTO client_credentials(client_name,connection_tag,credential_uuid,protocol,security,
                                      transport,enabled,created_at,xray_client_json)
                                  SELECT 'alice','vless-second',?,protocol,security,transport,enabled,created_at,?
                                  FROM client_credentials WHERE client_name='alice' AND connection_tag='vless-reality'""",
                               (credential["id"], json.dumps(credential)))
        for name in ("main", "west", "spare", "extra"):
            self.add_cascade(name)
        db = clients.load_db_sql()
        db["clients"]["alice"].update(selectedCascadeTag="cascade-west", cascadeSelectionMode="manual")
        clients.save_db(db)
        config = self.box.config()
        client_rule = next(rule for rule in config["routing"]["rules"] if rule.get("balancerTag"))
        a, b = client_rule["user"]
        tag = client_rule["balancerTag"]
        config["routing"]["balancers"][0]["selector"] = ["cascade-west"]
        direct = {"type": "field", "domain": ["domain:office.example"], "outboundTag": "direct"}
        custom = {"type": "field", "domain": ["domain:special.example"], "balancerTag": tag, "ruleTag": "custom"}
        rules = config["routing"]["rules"]
        index = rules.index(client_rule)
        rules[index:index + 1] = [{**client_rule, "user": [a]}, direct, {**client_rule, "user": [b]}, custom]
        self.path.write_text(json.dumps(config))
        for obsolete in (None, "spare", "extra"):
            if obsolete:
                self.cli("cascade", "remove", obsolete, processes=(1, 1), backups=1)
            applied = self.box.config()
            self.assertEqual(applied["routing"]["rules"], rules)
            self.assertEqual(self.tcp_outbound(applied, "office.example", email=a), "cascade-west")
            self.assertEqual(self.tcp_outbound(applied, "office.example", email=b), "direct")
            self.assertEqual(self.tcp_outbound(applied, "special.example", email="other"), "cascade-west")

    def test_removing_last_active_cascade_requires_a_known_source_for_new_balancer_warning(self):
        self.add_cascade("west", VLESS_LINK)
        self.add_bypass("DE")
        geoip_warning.enable_region("RU")
        config = self.box.config()
        config["outbounds"].extend([
            {"tag": "office-a", "protocol": "freedom"},
            {"tag": "office-b", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
        ])
        config["routing"]["balancers"].append({"tag": "office", "selector": ["office-"]})
        config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "balancerTag": "office"})
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        tables = ("clients", "cascade_routes", "bypass_routes", "manager_metadata")
        before_rows = self.box.db_rows(*tables)

        failed = self.cli("cascade", "remove", "west", code=1)

        self.assertIn("Cannot choose a fixed outbound for geoip-warning-RU from balancer office", failed.stderr)
        self.assert_restored(original)
        self.assertEqual(self.box.db_rows(*tables), before_rows)
        self.assert_warning("DE", "bypass-edge")

        config["routing"]["balancers"][-1]["selector"] = ["office-b"]
        config["outbounds"].append({"tag": "relay", "protocol": "freedom", "proxySettings": {"tag": "cascade-west"}})
        office_b = bypass_config.outbound_by_tag(config, "office-b")
        office_b["proxySettings"] = {"tag": "relay"}
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        failed = self.cli("cascade", "remove", "west", code=1)
        self.assertIn("Cannot choose a fixed outbound for geoip-warning-RU from balancer office", failed.stderr)
        self.assert_restored(original)
        self.assertEqual(self.box.db_rows(*tables), before_rows)

        config["outbounds"][-1]["proxySettings"]["tag"] = "direct"
        self.path.write_text(json.dumps(config))
        self.cli("cascade", "remove", "west", processes=(1, 1), backups=1)
        self.assert_warning("RU", "office-b")
        self.assert_warning("DE", "bypass-edge")

    def test_adding_cascade_keeps_geoip_warning_source_with_user_balancer(self):
        self.add_cascade("north")
        geoip_warning.enable_region("RU")
        base_config = self.path.read_bytes()
        for name, network, office_first in (
            ("backup", "tcp,udp", True), ("backup-later", "udp,tcp", False), ("backup-earlier", "udp,tcp", True),
        ):
            with self.subTest(network=network, office_first=office_first):
                config = json.loads(base_config)
                config["routing"]["balancers"].append({"tag": "office", "selector": ["cascade-north"]})
                office_rule = {"type": "field", "network": network, "balancerTag": "office"}
                rules = config["routing"]["rules"]
                rules.insert(-1 if office_first else len(rules), office_rule)
                expected_first = office_rule if office_first else rules[-2]
                self.path.write_text(json.dumps(config))
                self.assert_warning("RU", "cascade-north")

                self.add_cascade(name, VLESS_LINK)

                self.assert_warning("RU", "cascade-north")
                applied = self.box.config()
                self.assertEqual(cascade_config.current_catchall_tag(applied), expected_first.get("outboundTag", ""))
                self.assertEqual(cascade_config.effective_catchall_rule(applied), expected_first)

    def test_replacing_named_cascade_updates_its_balancer_warning_and_preserves_region_bypass(self):
        self.add_cascade("west", CASCADE_LINK)
        self.add_cascade("north", VLESS_LINK.replace("example.com", "north.example.net"))
        self.add_bypass("DE", link=CASCADE_LINK)
        geoip_warning.enable_region("RU")
        imported = self.box.config()
        client_route_config.remove_all_client_route_config(imported)
        rule = {"network": ["tcp", "udp"], "balancerTag": "main"}
        imported["routing"]["rules"].insert(-1, rule)
        for selector, fallback in ((["cascade-west"], None), (["cascade-"], None), (["cascade-north"], "cascade-west")):
            with self.subTest(selector=selector, fallback=fallback):
                balancer = {"tag": "main", "selector": selector}
                if fallback:
                    balancer["fallbackTag"] = fallback
                imported["routing"]["balancers"] = [balancer]
                self.path.write_text(json.dumps(imported))
                self.assert_warning("RU", "cascade-west")
                self.assert_warning("DE", "bypass-edge")

                self.add_cascade("west", VLESS_LINK)

                applied = self.box.config()
                self.assertEqual(cascade_config.effective_catchall_rule(applied), rule)
                self.assertNotEqual(
                    bypass_config.outbound_by_tag(imported, "cascade-west"), bypass_config.outbound_by_tag(applied, "cascade-west"),
                )
                self.assert_warning("RU", "cascade-west")
                self.assert_warning("DE", "bypass-edge")

    def test_replacing_unselected_cascade_keeps_existing_dynamic_balancer_warning(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        geoip_warning.enable_region("RU")
        config = self.box.config()
        client_route_config.remove_all_client_route_config(config)
        config["routing"]["rules"].insert(-1, {"network": "tcp,udp", "balancerTag": "main"})
        # Импортированный маркер имеет собственные настройки сокета, но тот же адрес выхода.
        previous = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
        previous["sendThrough"] = "0.0.0.0"
        for selector in (["cascade-north"], ["cascade-north", "direct"]):
            with self.subTest(selector=selector):
                config["routing"]["balancers"] = [{"tag": "main", "selector": selector}]
                self.path.write_text(json.dumps(config))

                self.add_cascade("west", CASCADE_LINK)
                self.assertEqual(bypass_config.outbound_by_tag(self.box.config(), "geoip-warning-RU"), previous)

                self.cli("cascade", "remove", "west", processes=(1, 1), backups=1)
                self.assertEqual(bypass_config.outbound_by_tag(self.box.config(), "geoip-warning-RU"), previous)

    def test_regenerating_warp_profile_updates_warning_for_balancer_using_warp(self):
        self.script_wgcf_download()
        self.cli("warp", "create", processes=(1, 1), backups=1)
        config = self.box.config()
        outbound = bypass_config.outbound_by_tag(config, "warp-out")
        outbound["settings"]["peers"][0]["endpoint"] = "old.example:2408"
        config["routing"]["balancers"] = [{"tag": "main", "selector": ["warp-out"]}]
        rule = {"network": "tcp,udp", "balancerTag": "main"}
        config["routing"]["rules"].append(rule)
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("RU")
        self.assert_warning("RU", "warp-out")
        original = self.path.read_bytes()

        for split in (False, True):
            with self.subTest(split=split):
                config = json.loads(original)
                if split:
                    config["Routing"] = {"Balancers": [{"Strategy": {"Type": "random"}}]}
                else:
                    config["routing"]["balancers"][0]["strategy"] = {"type": "random"}
                self.path.write_text(json.dumps(config))

                self.cli("warp", "create", processes=(1, 1), backups=1)

                applied = self.box.config()
                outbound = bypass_config.outbound_by_tag(applied, "warp-out")
                self.assertEqual(outbound["settings"]["peers"][0]["endpoint"], "profile.example:2408")
                self.assertEqual(cascade_config.effective_catchall_rule(applied), rule)
                self.assertEqual(applied["routing"]["balancers"], config["routing"]["balancers"])
                self.assertEqual(applied.get("Routing"), config.get("Routing"))
                self.assert_warning("RU", "warp-out")

    def test_warp_sync_migrates_multiple_legacy_markers_without_rewriting_user_outbounds(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        config = self.box.config()
        source = bypass_config.outbound_by_tag(config, "warp-out")
        bypass_config.remove_tagged_outbounds(config, "geoip-warning-RU")
        for region in ("RU", "US"):
            tag = bypass_config.geoip_warning_tag(region)
            config["outbounds"].append(bypass_config.clone_outbound_with_tag(source, tag))
            bypass_config.ensure_geoip_warning_rule(config, region)
        foreign = bypass_config.clone_outbound_with_tag(source, "operator-peer")
        relay = {"tag": "operator-relay", "protocol": "freedom", "proxySettings": {"tag": "operator-peer"}}
        config["outbounds"].extend([foreign, relay])
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        self.cli("warp", "status")
        self.assert_restored(original)

        for action in ("warp enable", "geoip enable"):
            with self.subTest(action=action):
                self.path.write_bytes(original)
                if action == "warp enable":
                    self.cli("warp", "enable", processes=(1, 1), backups=1)
                else:
                    geoip_warning.enable_region("RU")
                applied = self.box.config()
                for region in ("RU", "US"):
                    self.assert_warning(region, "warp-out")
                    self.assertEqual(geoip.event_region(bypass_config.geoip_warning_tag(region)), region)
                for outbound in (foreign, relay):
                    self.assertEqual(bypass_config.outbound_by_tag(applied, outbound["tag"]), outbound)
                self.assertFalse(geoip_warning.sync_geoip_warning_outbounds(applied))
                self.assertEqual(applied, self.box.config())
                diag = SimpleNamespace(context={"config": applied, "server_env": self.box.env()})
                self.assertIn("enabled for RU", xray_test_command.check_geoip_warning_routing(diag))

    def test_geoip_uses_warp_as_legacy_default_and_retargets_on_disable(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        config["outbounds"].insert(0, warp.read_profile_outbound())
        self.path.write_text(json.dumps(config))

        geoip_warning.enable_region("RU")
        self.assert_warning("RU", "warp-out")
        self.assertEqual(cascade_config.effective_catchall_tag(self.box.config()), "warp-out")
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        self.assert_warning("RU", "direct")

    def use_implicit_warp_route(self):
        config = self.box.config()
        source = bypass_config.outbound_by_tag(config, "warp-out")
        config["outbounds"].remove(source)
        config["outbounds"].insert(0, source)
        rule = cascade_config.effective_catchall_rule(config)
        config["routing"]["rules"].remove(rule)
        self.path.write_text(json.dumps(config))
        return self.path.read_bytes()

    def test_legacy_warp_keeps_its_previous_cascade_on_enable_disable_and_remove(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        original = self.use_implicit_warp_route()

        for action in ("enable", "disable", "remove"):
            with self.subTest(action=action):
                self.path.write_bytes(original)
                with database.write_session() as connection:
                    sqlite_settings.set_metadata(connection, warp.PREVIOUS_CATCHALL_KEY, '"cascade-north"')
                self.cli("warp", action, processes=(1, 1), backups=1)
                if action == "enable":
                    self.assertEqual(self.warp_history(), '"cascade-north"')
                    self.assert_warning("RU", "warp-out")
                else:
                    self.assertEqual(cascade_config.effective_catchall_tag(self.box.config()), "cascade-north")
                    self.assert_warning("RU", "cascade-north")

    def test_cascade_edits_preserve_implicit_warp_and_its_warning(self):
        self.add_cascade("north")
        self.add_cascade("south")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        original = self.use_implicit_warp_route()

        for action in ("add", "--disable", "remove"):
            with self.subTest(action=action):
                self.path.write_bytes(original)
                if action == "add":
                    self.add_cascade("west", VLESS_LINK)
                else:
                    args = ["south"] if action == "remove" else []
                    self.cli("cascade", action, *args, processes=(1, 1), backups=1)
                self.assertEqual(cascade_config.effective_catchall_tag(self.box.config()), "warp-out")
                self.assert_warning("RU", "warp-out")

    def test_geoip_does_not_move_legacy_warp_when_a_balancer_uses_the_default(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        config["outbounds"].insert(0, warp.read_profile_outbound())
        config["routing"]["balancers"] = [{"tag": "office", "selector": ["absent"]}]
        config["routing"]["rules"].append({"network": "tcp,udp", "balancerTag": "office"})
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()

        with self.assertRaisesRegex(ValidationError, "balancer office can use it"):
            geoip_warning.enable_region("RU")
        self.assert_restored(original)

    def test_warp_remove_protects_custom_balancer_with_only_warp_candidate(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        config = self.box.config()
        balancer = {"tag": "office", "selector": ["warp-out"]}
        config["routing"]["balancers"] = [balancer]
        config["routing"]["rules"].insert(-1, {"domain": ["office.example"], "balancerTag": "office"})
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()

        failed = self.cli("warp", "remove", code=1)
        self.assertIn("balancer office would lose its route", failed.stderr)
        self.assert_restored(original)

        balancer["fallbackTag"] = "direct"
        self.path.write_text(json.dumps(config))
        self.cli("warp", "remove", processes=(1, 1), backups=1)
        self.assertEqual(self.box.config()["routing"]["balancers"], [balancer])

    def test_diagnostics_refuses_direct_warning_while_warp_is_the_common_exit(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        config = self.box.config()
        bypass_config.outbound_by_tag(config, "geoip-warning-RU").pop("proxySettings")
        before = json.dumps(config)
        diag = SimpleNamespace(context={"config": config, "server_env": self.box.env()})

        with self.assertRaisesRegex(RuntimeError, "Cannot confirm the shared warp-out route"):
            xray_test_command.check_geoip_warning_routing(diag)
        self.assertEqual(json.dumps(config), before)

    def test_geoip_refuses_missing_duplicate_or_cyclic_warp_without_writes(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        original = self.path.read_bytes()
        for problem in ("missing", "duplicate", "wrong protocol", "cycle", "ambiguous balancer"):
            with self.subTest(problem=problem):
                config = json.loads(original)
                source = bypass_config.outbound_by_tag(config, "warp-out")
                if problem == "missing":
                    config["outbounds"].remove(source)
                elif problem == "duplicate":
                    config["outbounds"].append({**source, "tag": "operator-peer", "Tag": "warp-out"})
                elif problem == "wrong protocol":
                    source["protocol"] = "freedom"
                elif problem == "cycle":
                    source["proxySettings"] = {"tag": "geoip-warning-RU"}
                else:
                    config["routing"]["balancers"] = [{"tag": "office", "selector": ["direct", "warp-out"]}]
                    config["routing"]["rules"][-1] = {"network": "tcp,udp", "balancerTag": "office"}
                self.path.write_text(json.dumps(config))
                before = self.path.read_bytes()
                env = self.box.paths.server_env.read_bytes()
                diag = SimpleNamespace(context={"config": config, "server_env": self.box.env()})
                with self.assertRaisesRegex(RuntimeError, "Cannot confirm the shared warp-out route"):
                    xray_test_command.check_geoip_warning_routing(diag)
                with self.assertRaises(ValidationError):
                    geoip_warning.enable_region("RU")
                self.assert_restored(before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def test_warp_fallback_probes_each_endpoint_with_one_wireguard_profile(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        config = self.box.config()
        source = bypass_config.outbound_by_tag(config, "warp-out")
        warning = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
        warning.update(protocol="wireguard", settings=source["settings"])
        warning.pop("proxySettings")
        self.path.write_text(json.dumps(config))
        start = len(self.processes.probes)

        with (
            mock.patch.object(warp, "ipv4_endpoint_candidates", return_value=["192.0.2.9:2408"]),
            mock.patch.object(warp, "_trace", side_effect=[("off", ""), ("off", ""), ("on", "warp=on")]),
            mock.patch.object(warp.time, "sleep"),
        ):
            self.cli("warp", "enable", processes=(1, 1), backups=1)

        probed = []
        for probe in self.processes.probes[start:]:
            candidates = [item for item in probe["outbounds"] if item["protocol"] == "wireguard"]
            self.assertEqual(len(candidates), 1)
            probed.append(candidates[0]["settings"]["peers"][0]["endpoint"])
        self.assertEqual(probed, ["profile.example:2408", "192.0.2.9:2408"])
        self.assert_warning("RU", "warp-out")
        self.assertEqual(warp.status().config_endpoint, "192.0.2.9:2408")

    def test_verify_disabled_refuses_duplicate_profiles_reachable_by_observatory(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        config = self.box.config()
        source = bypass_config.outbound_by_tag(config, "warp-out")
        bypass_config.remove_tagged_outbounds(config, "geoip-warning-RU")
        config["outbounds"].append(bypass_config.clone_outbound_with_tag(source, "geoip-warning-RU"))
        config["observatory"] = {"subjectSelector": ["warp-out", "geoip-warning-RU"]}
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        probes = len(self.processes.probes)

        failed = self.cli("warp", "verify-disabled", code=1)

        self.assertIn("multiple outbounds using the same WireGuard peer", failed.stderr)
        self.assertEqual(len(self.processes.probes), probes)
        self.assert_restored(before)

    def test_warp_rotation_refuses_two_reachable_old_peers_even_with_a_new_key(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        config = self.box.config()
        installed = bypass_config.outbound_by_tag(config, "warp-out")
        bypass_config.remove_tagged_outbounds(config, "geoip-warning-RU")
        config["outbounds"].append(bypass_config.clone_outbound_with_tag(installed, "geoip-warning-RU"))
        config["observatory"] = {"subjectSelector": ["warp-out", "geoip-warning-RU"]}
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        profile = self.profile.read_bytes()
        probes = len(self.processes.probes)
        replacement = warp.read_profile_outbound()
        replacement["settings"]["secretKey"] = b64encode(bytes([7]) * 32).decode("ascii")
        configure, publish = mock.Mock(), mock.Mock()

        with self.assertRaisesRegex(ValidationError, "multiple outbounds using the same WireGuard peer"):
            warp.apply_endpoint_route(config, replacement, configure, required=False, progress=mock.Mock(),
                                      before_install=publish, expected_original=original)

        self.assertEqual(len(self.processes.probes), probes)
        configure.assert_not_called()
        publish.assert_not_called()
        self.assert_restored(original)
        self.assertEqual(self.profile.read_bytes(), profile)

    def test_warp_create_does_not_replace_a_routed_profile_after_failed_probes(self):
        self.script_wgcf_download()
        self.cli("warp", "create", processes=(1, 1), backups=1)
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        config = self.box.config()
        installed = bypass_config.outbound_by_tag(config, "warp-out")
        installed["settings"]["peers"][0]["endpoint"] = "192.0.2.9:2408"
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        profile = self.profile.read_bytes()

        with (
            mock.patch.object(warp, "ipv4_endpoint_candidates", return_value=[]),
            mock.patch.object(warp, "_trace", return_value=("off", "")),
            mock.patch.object(warp.time, "sleep"),
        ):
            failed = self.cli("warp", "create", code=1)
        self.assertIn("Current WARP configuration was kept", failed.stderr)
        self.assert_restored(original)
        self.assertEqual(self.profile.read_bytes(), profile)

    def test_warp_warning_follows_relay_settings_and_replaces_both_legacy_formats(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        original = self.path.read_bytes()
        relay = {"tag": "relay", "protocol": "freedom", "settings": {"userLevel": 2},
                 "proxySettings": {"tag": "warp-out"}}
        for via_balancer in (False, True):
            for legacy in ("direct", "warp-out"):
                with self.subTest(via_balancer=via_balancer, legacy=legacy):
                    config = json.loads(original)
                    config["outbounds"].append(relay)
                    marker = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
                    marker.clear()
                    marker.update(bypass_config.clone_outbound_with_tag(
                        bypass_config.outbound_by_tag(config, legacy), "geoip-warning-RU",
                    ))
                    if via_balancer:
                        config["routing"]["balancers"] = [{"tag": "office", "selector": ["relay"]}]
                        config["routing"]["rules"][-1] = {"network": "tcp,udp", "balancerTag": "office"}
                    else:
                        config["routing"]["rules"][-1]["outboundTag"] = "relay"
                    self.path.write_text(json.dumps(config))
                    diag = SimpleNamespace(context={"config": config, "server_env": self.box.env()})
                    with self.assertRaisesRegex(RuntimeError, "Cannot confirm the shared warp-out route"):
                        xray_test_command.check_geoip_warning_routing(diag)

                    self.cli("warp", "enable", processes=(1, 1), backups=1)
                    self.assert_warning("RU", "relay")
                    geoip_warning.enable_region("RU")
                    self.assert_warning("RU", "relay")
                    diag.context["config"] = self.box.config()
                    self.assertIn("enabled for RU", xray_test_command.check_geoip_warning_routing(diag))

    def test_warp_rejects_reachable_operator_peer_and_keeps_unreachable_copy(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        config = self.box.config()
        installed = bypass_config.outbound_by_tag(config, "warp-out")
        peer = bypass_config.clone_outbound_with_tag(installed, "office-peer")
        relay = {"tag": "office-relay", "protocol": "freedom", "proxySettings": {"tag": "office-peer"}}
        config["outbounds"].extend([peer, relay])
        rule = {"type": "field", "domain": ["office.example"], "outboundTag": "office-relay"}
        config["routing"]["rules"].insert(-1, rule)
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()

        failure = self.cli("warp", "enable", code=1)
        self.assertIn("working configuration would reach multiple outbounds", failure.stderr)
        self.assert_restored(before)

        config["routing"]["rules"].remove(rule)
        config["routing"]["rules"].append(rule)
        self.path.write_text(json.dumps(config))
        resumed = self.box.run_cli("warp", "enable")
        self.assertEqual(resumed.exit_code, 0, resumed.stderr)
        self.assertEqual(bypass_config.outbound_by_tag(self.box.config(), "office-peer"), peer)
        self.assertEqual(bypass_config.outbound_by_tag(self.box.config(), "office-relay"), relay)

    def test_warp_enable_rejects_duplicate_peer_reached_by_effective_reverse_bridge(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        original = self.path.read_bytes()
        for representation in ("canonical", "hex", "unpadded", "wrapped", "wrapped-padded-64", "wrapped-raw-64"):
            with self.subTest(representation=representation):
                config = json.loads(original)
                installed = bypass_config.outbound_by_tag(config, "warp-out")
                operator = bypass_config.clone_outbound_with_tag(installed, "office-peer")
                if representation != "canonical":
                    operator["protocol"] = "WireGuard"
                    settings = operator["settings"]
                    peer = settings["peers"][0]
                    if representation == "hex":
                        settings["secretKey"] = b64decode(settings["secretKey"]).hex()
                        peer["publicKey"] = b64decode(peer["publicKey"]).hex()
                    elif representation == "unpadded":
                        settings["secretKey"] = settings["secretKey"].removesuffix("=")
                        peer["publicKey"] = peer["publicKey"].removesuffix("=")
                    else:
                        key = peer["publicKey"]
                        if representation != "wrapped-padded-64":
                            key = key.removesuffix("=")
                        count = 2 if representation == "wrapped" else 64 - len(key)
                        line_breaks = ("\r\n" * count)[:count]
                        peer["publicKey"] = key[:20] + line_breaks + key[20:]
                config["outbounds"].append(operator)
                config["reverse"] = {"bridges": [{"tag": "office-bridge"}]}
                config["Reverse"] = {"Bridges": [{"Domain": "office.example"}]}
                config["routing"]["rules"].insert(-1, {
                    "type": "field", "inboundTag": ["office-bridge"], "outboundTag": "office-peer",
                })
                self.path.write_text(json.dumps(config))
                before = self.path.read_bytes()

                failure = self.cli("warp", "enable", code=1)

                self.assertIn("working configuration would reach multiple outbounds", failure.stderr)
                self.assert_restored(before)

    def test_warp_create_cannot_activate_new_balancer_candidate_with_or_without_trace(self):
        self.script_wgcf_download()
        geoip_warning.enable_region("RU")
        original = self.path.read_bytes()
        for reverse_bridge in (False, True):
            config = json.loads(original)
            balancer = {"tag": "office", "selector": ["warp-out"]}
            config["routing"]["balancers"] = [balancer]
            rule = {"network": "tcp,udp", "balancerTag": "office"}
            if reverse_bridge:
                config["reverse"] = {"bridges": [{"tag": "office-bridge", "domain": "office.example"}]}
                rule["inboundTag"] = ["office-bridge"]
                balancer["fallbackTag"] = "direct"
            config["routing"]["rules"].append(rule)
            self.path.write_text(json.dumps(config))
            before = self.path.read_bytes()
            for state in ("on", "off"):
                with (
                    self.subTest(reverse_bridge=reverse_bridge, trace=state),
                    mock.patch.object(warp, "_trace", return_value=(state, f"warp={state}")) as trace,
                    mock.patch.object(warp.time, "sleep"),
                ):
                    failed = self.cli("warp", "create", code=1)
                    self.assertIn("would activate warp-out", failed.stderr)
                    self.assert_restored(before)
                    self.assertTrue(trace.called)

    def test_geoip_rejects_new_markers_selected_by_custom_balancers(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        original = self.path.read_bytes()
        for common in (False, True):
            with self.subTest(common=common):
                config = json.loads(original)
                if common:
                    balancer = {"tag": "office", "selector": ["warp-out", "geoip-"]}
                    config["routing"]["rules"][-1] = {"network": "tcp,udp", "balancerTag": "office"}
                else:
                    balancer = {"tag": "office", "selector": ["geoip-warning-"], "fallbackTag": "blocked"}
                    config["routing"]["rules"].insert(-1, {"domain": ["office.example"], "balancerTag": "office"})
                config["routing"]["balancers"] = [balancer]
                self.path.write_text(json.dumps(config))
                before = self.path.read_bytes()
                env = self.box.paths.server_env.read_bytes()
                with self.assertRaisesRegex(ValidationError, "change the candidates of balancer office"):
                    geoip_warning.enable_region("RU")
                self.assert_restored(before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def test_geoip_region_change_preserves_previously_reachable_bypass(self):
        self.script_wgcf_download()
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.add_bypass("RU")
        env = self.box.paths.server_env.read_bytes()
        records = self.box.db_rows("bypass_routes")
        original = self.path.read_bytes()
        for network in ("", "tcp", "udp"):
            with self.subTest(network=network):
                self.path.write_bytes(original)
                self.insert_early_ru_rule_via_blocked_cn(network)
                before = self.path.read_bytes()
                message = "Cannot keep bypass-edge reachable for RU"
                if network:
                    message += f".*all {network.upper()} traffic"
                with self.assertRaisesRegex(ValidationError, message):
                    geoip_warning.enable_region("US")
                self.assert_restored(before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)
                self.assertEqual(self.box.db_rows("bypass_routes"), records)

    def test_geoip_region_change_accepts_previously_shadowed_protocol(self):
        self.script_wgcf_download()
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.add_bypass("RU")
        config = self.insert_early_ru_rule_via_blocked_cn("tcp")
        marker = bypass_config.outbound_by_tag(config, "geoip-warning-CN")
        marker["protocol"] = "freedom"
        self.path.write_text(json.dumps(config))

        geoip_warning.enable_region("US")

        self.assert_warning("RU", "bypass-edge")
        self.assert_warning("US", "warp-out")

    def test_geoip_region_change_does_not_open_previously_blocked_tcp_port(self):
        self.script_wgcf_download()
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.add_bypass("RU")
        original = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        for other_tcp_goes_direct, scoped in ((False, False), (True, False), (False, True)):
            with self.subTest(other_tcp_goes_direct=other_tcp_goes_direct, scoped=scoped):
                self.path.write_bytes(original)
                config = self.insert_early_ru_rule_via_blocked_cn("tcp")
                rules = config["routing"]["rules"]
                early = next(rule for rule in rules if rule.get("ip") == ["geoip:ru"]
                             and rule.get("outboundTag") == "geoip-warning-CN")
                early["port"] = "443"
                if scoped:
                    early["inboundTag"] = [config["inbounds"][-1]["tag"]]
                if other_tcp_goes_direct:
                    rules.insert(rules.index(early) + 1, {
                        "type": "field", "ip": ["geoip:ru"], "network": "tcp", "outboundTag": "direct",
                    })
                self.path.write_text(json.dumps(config))
                before = self.path.read_bytes()

                with self.assertRaisesRegex(ValidationError, "previously blocked TCP traffic"):
                    geoip_warning.enable_region("US")

                self.assert_restored(before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def test_geoip_region_change_preserves_block_for_destination_ip_filter(self):
        self.script_wgcf_download()
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.add_bypass("RU")
        original = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        routes = self.box.db_rows("bypass_routes")
        for network, addresses in (("tcp", ["geoip:!private"]), ("udp", ["203.0.113.0/24"])):
            with self.subTest(network=network, addresses=addresses):
                self.path.write_bytes(original)
                config = self.insert_early_ru_rule_via_blocked_cn(network)
                rules = config["routing"]["rules"]
                early = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-CN")
                early.update(ip=addresses, port="443")
                self.path.write_text(json.dumps(config))
                before = self.path.read_bytes()

                with self.assertRaisesRegex(ValidationError, f"previously blocked {network.upper()} traffic"):
                    geoip_warning.enable_region("US")

                self.assert_restored(before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)
                self.assertEqual(self.box.db_rows("bypass_routes"), routes)

    def test_geoip_region_change_accepts_ip_rule_already_covered_by_earlier_block(self):
        self.script_wgcf_download()
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.add_bypass("RU")
        original = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        for covering, covered in (
            (["geoip:!private"], ["geoip:!private"]),
            (["203.0.113.0/24"], ["203.0.113.0/25"]),
            (["2001:db8::/48"], ["2001:db8:0:1::1", "2001:db8:0:2::/64"]),
            (["203.0.113.0/25", "203.0.113.128/25", "2001:db8::/32"], ["2001:0db8::abcd", "203.0.113.0/24"]),
            (["203.0.113.33/24"], ["203.0.113.128/25"]),
            (["192.0.2.17"], ["::ffff:192.0.2.17"]),
            ([" 203.0.113.33 /24"], ["203.0.113.128/25"]),
            (["[2001:db8::]/48"], ["[ 2001:db8:0:1::1 ]"]),
            (["[::ffff:203.0.113.33]/24"], ["203.0.113.128/25"]),
            (["192.0.2.17/"], ["192.0.2.17"]),
        ):
            with self.subTest(covering=covering, covered=covered):
                self.path.write_bytes(original)
                self.box.paths.server_env.write_bytes(env)
                config = self.insert_early_ru_rule_via_blocked_cn("tcp")
                rules = config["routing"]["rules"]
                early = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-CN")
                early.update(ip=covered, port="443")
                block = {**early, "ip": covering, "outboundTag": "blocked"}
                rules.insert(rules.index(early), block)
                self.path.write_text(json.dumps(config))

                geoip_warning.enable_region("US")

                after = self.box.config()["routing"]["rules"]
                self.assertLess(after.index(block), after.index(early))
                self.assert_warning("RU", "bypass-edge")
                self.assert_warning("US", "warp-out")

    def test_geoip_region_change_rejects_when_earlier_ip_rule_only_partly_covers_block(self):
        self.script_wgcf_download()
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.add_bypass("RU")
        original = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        routes = self.box.db_rows("bypass_routes")
        for covering, covered, extra in (
            (["203.0.113.0/25"], ["203.0.113.0/24"], {}),
            (["203.0.113.0/24", "2001:db8::/64"], ["203.0.113.1", "2001:db8:0:1::/64"], {}),
            (["203.0.113.0/24"], ["203.0.113.0/25", "geoip:!private"], {}),
            (["geoip:private", "203.0.113.0/24"], ["203.0.113.0/25"], {}),
            (["::/0"], ["::ffff:203.0.113.5"], {}),
            (["203.0.113.0/24"], ["203.0.113.0/25"], {"port": "443"}),
            (["203.0.113.0/24"], ["203.0.113.0/25"], {"inboundTag": ["office"]}),
        ):
            with self.subTest(covering=covering, covered=covered, extra=extra):
                self.path.write_bytes(original)
                config = self.insert_early_ru_rule_via_blocked_cn("tcp")
                rules = config["routing"]["rules"]
                early = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-CN")
                early.update(ip=covered, port="443-444")
                block = {**early, **extra, "ip": covering, "outboundTag": "blocked"}
                rules.insert(rules.index(early), block)
                self.path.write_text(json.dumps(config))
                before = self.path.read_bytes()

                with self.assertRaisesRegex(ValidationError, "previously blocked TCP traffic"):
                    geoip_warning.enable_region("US")

                self.assert_restored(before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)
                self.assertEqual(self.box.db_rows("bypass_routes"), routes)

    def test_geoip_region_change_checks_ip_rule_after_conditional_bypass_marker(self):
        self.script_wgcf_download()
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.add_bypass("RU")
        config = self.insert_early_ru_rule_via_blocked_cn("tcp")
        rules = config["routing"]["rules"]
        early = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-CN")
        early.update(ip=["geoip:!private"], port="443")
        earlier_bypass = {**early, "port": "80", "outboundTag": "geoip-warning-RU"}
        rules.insert(rules.index(early), earlier_bypass)
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()

        with self.assertRaisesRegex(ValidationError, "previously blocked TCP traffic"):
            geoip_warning.enable_region("US")

        self.assert_restored(before)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)

        earlier_bypass["port"] = "443"
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("US")
        applied = self.box.config()
        after = applied["routing"]["rules"]
        self.assertLess(after.index(earlier_bypass), after.index(early))
        self.assertEqual(bypass_config.outbound_by_tag(applied, "geoip-warning-RU"),
                         {**bypass_config.outbound_by_tag(applied, "bypass-edge"), "tag": "geoip-warning-RU"})

    def test_geoip_region_change_preserves_block_through_balancer_without_effective_fallback(self):
        self.script_wgcf_download()
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.add_bypass("RU")
        config = self.insert_early_ru_rule_via_blocked_cn("tcp")
        rules = config["routing"]["rules"]
        early = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-CN")
        early.pop("outboundTag")
        early.update(ip=["geoip:!private"], port="443", balancerTag="office-policy")
        config["observatory"] = {"subjectSelector": ["direct"]}
        policy = {"tag": "office-policy", "selector": ["geoip-warning-CN"], "fallbackTag": "direct"}
        config["routing"]["balancers"] = [policy]
        env = self.box.paths.server_env.read_bytes()
        for strategy in ("random", "roundRobin"):
            with self.subTest(strategy=strategy):
                policy["strategy"] = {"type": strategy}
                self.path.write_text(json.dumps(config))
                before = self.path.read_bytes()

                with self.assertRaisesRegex(ValidationError, "previously blocked TCP traffic"):
                    geoip_warning.enable_region("US")

                self.assert_restored(before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)

        policy["selector"] = ["no-matching-outbound"]
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("US")
        self.assert_warning("RU", "bypass-edge")
        self.assert_warning("US", "warp-out")

    def test_warp_probe_requires_wireguard_and_positive_cloudflare_trace(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        config["outbounds"].append({"tag": "warp-out", "protocol": "freedom"})
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        start = len(self.processes.probes)
        failed = self.cli("warp", "test", code=1)
        self.assertIn("requires a WireGuard peer", failed.stderr)
        self.assertEqual(len(self.processes.probes), start)
        self.assert_restored(before)

        self.cli("warp", "remove", processes=(1, 1), backups=1)
        self.processes.script({curl(10809, TRACE): self.processes.ok("ip=192.0.2.10\nwarp=off\n")})
        before = self.path.read_bytes()
        failed = self.cli("warp", "test", code=1)
        self.assertIn("Cloudflare trace did not confirm WARP", failed.stderr)
        self.assert_restored(before)

    def test_warp_test_and_enable_accept_imported_wireguard_peers_field(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        config = self.box.config()
        installed = bypass_config.outbound_by_tag(config, "warp-out")
        installed["settings"]["Peers"] = installed["settings"].pop("peers")
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()

        self.cli("warp", "test")
        self.assert_restored(before)
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.assertIn("peers", bypass_config.outbound_by_tag(self.box.config(), "warp-out")["settings"])

    def test_multiple_regions_survive_warp_changes_and_disable_in_one_operation(self):
        self.add_cascade("north")
        self.add_bypass("DE")
        geoip_warning.enable_region("RU")
        config = self.box.config()
        bypass_config.ensure_geoip_warning_outbound(config, "US", bypass_config.outbound_by_tag(config, "cascade-north"))
        bypass_config.ensure_geoip_warning_rule(config, "US")
        self.path.write_text(json.dumps(config))
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        for action, source in (("enable", "warp-out"), ("disable", "cascade-north"), ("remove", "cascade-north")):
            with self.subTest(action=action):
                self.cli("warp", action, processes=(1, 1), backups=1)
                for region in ("RU", "US"):
                    self.assert_warning(region, source)
                diag = SimpleNamespace(context={"config": self.box.config(), "server_env": self.box.env()})
                self.assertIn("enabled for RU", xray_test_command.check_geoip_warning_routing(diag))
                diag.context["server_env"] = {**self.box.env(), WARNING_CODE: ""}
                self.assertIn("enabled for RU, US", xray_test_command.check_geoip_warning_routing(diag))
        self.cli("cascade", "--disable", processes=(1, 1), backups=1)
        diag.context["config"] = self.box.config()
        self.assert_warning("US", "direct")
        self.assertIn("enabled for RU", xray_test_command.check_geoip_warning_routing(diag))

        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.disable_region()
        self.assertEqual(bypass_config.warning_tags(self.box.config()), ["geoip-warning-DE"])
        self.assert_warning("DE", "bypass-edge")
        self.assertEqual(self.box.env()[WARNING_CODE], "")
        geoip_warning.require_compatible_markers(None, self.box.config())
        self.cli("bypass", "disable", "edge", processes=(1, 1), backups=1)
        self.assertEqual(self.box.config()["routing"]["domainStrategy"], "AsIs")

    def test_geoip_disable_refuses_effective_operator_link_to_second_region(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        bypass_config.ensure_geoip_warning_outbound(config, "US", bypass_config.outbound_by_tag(config, "direct"))
        bypass_config.ensure_geoip_warning_rule(config, "US")
        config["outbounds"].append({
            "tag": "office-relay", "protocol": "freedom",
            "proxySettings": {"tag": "geoip-warning-US"}, "ProxySettings": {},
        })
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()

        with self.assertRaisesRegex(ValidationError, "Cannot remove geoip-warning-US"):
            geoip_warning.disable_region()
        self.assert_restored(before)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def test_geoip_disable_removes_selected_orphan_and_preserves_bypass(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        config["routing"]["rules"] = [
            rule for rule in config["routing"]["rules"] if rule.get("outboundTag") != "geoip-warning-RU"
        ]
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        config["outbounds"].append({
            "tag": "office-relay", "protocol": "freedom",
            "proxySettings": {"tag": "geoip-warning-RU"}, "ProxySettings": {},
        })
        self.path.write_text(json.dumps(config))
        conflicted = self.path.read_bytes()

        with self.assertRaisesRegex(ValidationError, "Cannot remove geoip-warning-RU"):
            geoip_warning.disable_region()
        self.assert_restored(conflicted)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)

        self.path.write_bytes(before)
        self.add_bypass("DE")
        geoip_warning.disable_region()
        self.assertEqual(bypass_config.warning_tags(self.box.config()), ["geoip-warning-DE"])
        self.assert_warning("DE", "bypass-edge")
        self.assertEqual(self.box.env()[WARNING_CODE], "")

    def test_geoip_disable_restores_strategy_after_removing_last_selected_orphan(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        config["routing"]["rules"] = [
            rule for rule in config["routing"]["rules"] if rule.get("outboundTag") != "geoip-warning-RU"
        ]
        self.path.write_text(json.dumps(config))

        geoip_warning.disable_region()

        self.assertEqual(bypass_config.warning_tags(self.box.config()), [])
        self.assertEqual(self.box.config()["routing"]["domainStrategy"], "AsIs")
        self.assertEqual(self.box.env()[WARNING_CODE], "")

    def test_geoip_disable_preserves_orphan_used_by_effective_observer_prefix(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        tag = "geoip-warning-RU"
        config["routing"]["rules"] = [rule for rule in config["routing"]["rules"] if rule.get("outboundTag") != tag]
        env = self.box.paths.server_env.read_bytes()
        for name, alias, settings in (
            ("observatory", "Observatory", {}),
            ("burstObservatory", "BurstObservatory", {"pingConfig": {"interval": "1m"}}),
        ):
            for first, last in (([tag], {}), (["geoip-warning-"], {"SubjectSelector": [None]}), ([""], {})):
                with self.subTest(observer=name, first=first, last=last):
                    candidate = {**config, name: {**settings, "subjectSelector": first}, alias: last}
                    self.path.write_text(json.dumps(candidate))
                    before = self.path.read_bytes()

                    with self.assertRaisesRegex(ValidationError, f"Cannot remove {tag}.*subjectSelector"):
                        geoip_warning.disable_region()

                    self.assert_restored(before)
                    self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def test_geoip_disable_removes_orphan_when_effective_observer_prefix_uses_other_outbound(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        config["routing"]["rules"] = [
            rule for rule in config["routing"]["rules"] if rule.get("outboundTag") != "geoip-warning-RU"
        ]
        observers = {
            "burstObservatory": {"subjectSelector": ["geoip-warning-"], "pingConfig": {"interval": "1m"}},
            "BurstObservatory": {"SubjectSelector": ["direct"]},
        }
        self.path.write_text(json.dumps({**config, **observers}))

        geoip_warning.disable_region()

        after = self.box.config()
        self.assertEqual({key: after[key] for key in observers}, observers)
        self.assertEqual(bypass_config.warning_tags(after), [])
        self.assertEqual(self.box.env()[WARNING_CODE], "")

    def test_geoip_disable_refuses_selected_orphan_with_ambiguous_outbound_array(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        config["routing"]["rules"] = [
            rule for rule in config["routing"]["rules"] if rule.get("outboundTag") != "geoip-warning-RU"
        ]
        config["Outbounds"] = [None] * len(config["outbounds"])
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()

        with self.assertRaisesRegex(ValidationError, "Cannot confirm ownership of GeoIP outbound geoip-warning-RU"):
            geoip_warning.disable_region()
        self.assert_restored(before)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def test_geoip_disable_does_not_claim_custom_orphan_by_region_alone(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        config["routing"]["rules"] = [
            rule for rule in config["routing"]["rules"] if rule.get("outboundTag") != "geoip-warning-RU"
        ]
        bypass_config.outbound_by_tag(config, "geoip-warning-RU")["settings"] = {
            "redirect": "192.0.2.5:8443",
        }
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()

        with self.assertRaisesRegex(ValidationError, "Cannot confirm ownership of GeoIP outbound geoip-warning-RU"):
            geoip_warning.disable_region()

        self.assert_restored(before)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def test_legacy_warp_restoration_refuses_unsafe_catchall_and_preserves_implicit_asis(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        config = json.loads(self.use_implicit_warp_route())
        config["routing"]["domainStrategy"] = "IPIfNonMatch"
        config["routing"]["rules"].append({"type": "field", "ip": ["203.0.113.7"], "outboundTag": "blocked"})
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        for action in ("disable", "remove"):
            with self.subTest(action=action):
                failed = self.cli("warp", action, code=1)
                self.assertIn("IPIfNonMatch must retain IP routing rules", failed.stderr)
                self.assert_restored(before)
                self.assertEqual(self.warp_history(), '"cascade-north"')

        config["routing"].pop("domainStrategy")
        implicit = json.dumps(config)
        self.path.write_text(implicit)
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.assertNotIn("domainStrategy", self.box.config()["routing"])
        self.path.write_text(implicit)
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        self.assertNotIn("domainStrategy", self.box.config()["routing"])
        self.assertEqual(cascade_config.effective_catchall_tag(self.box.config()), "cascade-north")

    def test_geoip_preserves_legacy_default_strategy_and_refuses_unsafe_catchall(self):
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        original = self.use_implicit_warp_route()
        config = json.loads(original)
        config["routing"].pop("domainStrategy")
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("RU")
        self.assertEqual(self.box.env()[PREVIOUS_STRATEGY], "AsIs")
        geoip_warning.disable_region()
        self.assertEqual(self.box.config()["routing"]["domainStrategy"], "AsIs")

        config = json.loads(original)
        config["routing"]["domainStrategy"] = "IPIfNonMatch"
        config["routing"]["rules"].append({"type": "field", "ip": ["10.0.0.7"], "outboundTag": "blocked"})
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        env = self.box.paths.server_env.read_bytes()
        with self.assertRaisesRegex(ValidationError, "IPIfNonMatch must retain IP routing rules"):
            geoip_warning.enable_region("RU")
        self.assert_restored(before)
        self.assertEqual(self.box.paths.server_env.read_bytes(), env)

    def test_legacy_route_writes_check_strategy_saved_before_active_geoip(self):
        self.add_cascade("north")
        self.add_cascade("south")
        self.add_bypass("DE")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        config = json.loads(self.use_implicit_warp_route())
        config["routing"]["rules"].insert(1, {"type": "field", "ip": ["203.0.113.7"], "outboundTag": "blocked"})
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        values = self.box.env()
        values[PREVIOUS_STRATEGY] = "IPIfNonMatch"
        settings.write_env(values)
        env = self.box.paths.server_env.read_bytes()
        records = self.box.db_rows("manager_metadata", "cascade_routes", "bypass_routes")

        for family, args in (
            ("warp", ("enable",)), ("warp", ("disable",)), ("warp", ("remove",)),
            ("cascade", ("use", "north")), ("cascade", ("remove", "south")), ("cascade", ("--disable",)),
            ("bypass", ("disable", "edge")),
        ):
            with self.subTest(family=family, args=args):
                failed = self.cli(family, *args, code=1)
                self.assertIn("IPIfNonMatch must retain IP routing rules", failed.stderr)
                self.assert_restored(before)
                self.assertEqual(self.box.paths.server_env.read_bytes(), env)
                self.assertEqual(self.box.db_rows("manager_metadata", "cascade_routes", "bypass_routes"), records)

        values[PREVIOUS_STRATEGY] = "AsIs"
        settings.write_env(values)
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.assert_warning("RU", "warp-out")

    def legacy_warp_warning_config(self):
        self.add_bypass("DE")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        self.assert_warning("RU", "warp-out")
        config = self.box.config()
        stale = bypass_config.clone_outbound_with_tag(
            bypass_config.outbound_by_tag(config, "warp-out"), "geoip-warning-RU",
        )
        config["outbounds"][-1] = stale
        stale["settings"]["peers"][0]["endpoint"] = "previous.example:2408"
        custom = {**bypass_config.outbound_by_tag(config, "direct"), "sendThrough": "0.0.0.0"}
        bypass_config.ensure_geoip_warning_outbound(config, "US", custom)
        bypass_config.ensure_geoip_warning_rule(config, "US")
        office = {"network": "tcp,udp", "balancerTag": "office"}
        config["routing"]["balancers"] = [{"tag": "office", "selector": ["direct"]}]
        config["routing"]["rules"].insert(-1, office)
        return config

    def test_disabling_or_removing_warp_replaces_old_wireguard_marker_under_unchanged_balancer(self):
        config = self.legacy_warp_warning_config()
        direct_marker = bypass_config.outbound_by_tag(config, "geoip-warning-US")
        direct_marker["streamSettings"] = {"sockopt": {"tcpKeepAliveInterval": 15, "tcpKeepAliveIdle": 60}}
        foreign = bypass_config.outbound_by_tag(config, "bypass-edge")
        self.assertEqual(foreign["protocol"], "vless")
        for region, source in (
            ("FR", foreign),
            ("FI", {"protocol": "freedom", "streamSettings": {"sockopt": {"dialerProxy": "bypass-edge"}}}),
        ):
            bypass_config.ensure_geoip_warning_outbound(config, region, source)
            bypass_config.ensure_geoip_warning_rule(config, region)
        for rotated in (False, True):
            if rotated:
                # Старая версия при create --force обновляла только warp-out и оставляла ключи A в RU.
                settings = bypass_config.outbound_by_tag(config, "warp-out")["settings"]
                settings["secretKey"] = b64encode(bytes([5]) * 32).decode("ascii")
                settings["peers"][0]["publicKey"] = b64encode(bytes([6]) * 32).decode("ascii")
            for action in ("disable", "remove"):
                with self.subTest(action=action, rotated=rotated):
                    self.path.write_text(json.dumps(config))
                    self.cli("warp", action, processes=(1, 1), backups=1)
                    applied = self.box.config()
                    self.assertEqual(cascade_config.effective_balancer_tag(applied), "office")
                    self.assert_warning("RU", "direct")
                    self.assert_warning("DE", "bypass-edge")
                    self.assert_warning("FR", "direct")
                    self.assert_warning("FI", "direct")
                    self.assertEqual(bypass_config.outbound_by_tag(applied, "geoip-warning-US"), direct_marker)
                    self.assertEqual(bypass_config.outbound_by_tag(applied, "warp-out") is None, action == "remove")

    def test_removing_warp_under_dynamic_balancer_preserves_wireguard_marker_only_for_a_surviving_peer(self):
        config = self.legacy_warp_warning_config()
        selectors = config["routing"]["balancers"][0]["selector"]
        selectors.append("bypass-edge")
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        tables = ("manager_metadata", "clients", "bypass_routes")
        rows = self.box.db_rows(*tables)

        failed = self.cli("warp", "remove", code=1)

        self.assertIn("Cannot choose a fixed outbound for geoip-warning-RU from balancer office", failed.stderr)
        self.assert_restored(before)
        self.assertEqual(self.box.db_rows(*tables), rows)

        peer = bypass_config.clone_outbound_with_tag(bypass_config.outbound_by_tag(config, "warp-out"), "office-peer")
        config["outbounds"].append(peer)
        selectors.append("office-peer")
        marker = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
        marker["sendThrough"] = "0.0.0.0"
        self.path.write_text(json.dumps(config))
        self.cli("warp", "remove", processes=(1, 1), backups=1)

        applied = self.box.config()
        self.assertIsNone(bypass_config.outbound_by_tag(applied, "warp-out"))
        self.assertEqual(bypass_config.outbound_by_tag(applied, "geoip-warning-RU"), marker)
        self.assert_warning("DE", "bypass-edge")

    def test_warp_restores_direct_when_a_freedom_warning_reaches_an_old_wireguard_profile(self):
        config = self.legacy_warp_warning_config()
        old_peer = bypass_config.clone_outbound_with_tag(bypass_config.outbound_by_tag(config, "geoip-warning-RU"), "old-peer")
        config["outbounds"].append(old_peer)
        for outer_proxy in (True, False):
            relay = {"tag": "relay", "protocol": "freedom"}
            marker = {"protocol": "freedom", "sendThrough": "0.0.0.0"}
            if outer_proxy:
                marker["proxySettings"] = {"tag": "relay"}
                relay["streamSettings"] = {"sockopt": {"dialerProxy": "old-peer"}}
            else:
                marker["streamSettings"] = {"sockopt": {"dialerProxy": "relay"}}
                relay["proxySettings"] = {"tag": "old-peer"}
            config["outbounds"].append(relay)
            bypass_config.ensure_geoip_warning_outbound(config, "RU", marker)
            for action in ("disable", "remove"):
                with self.subTest(outer_proxy=outer_proxy, action=action):
                    self.path.write_text(json.dumps(config))
                    self.cli("warp", action, processes=(1, 1), backups=1)
                    self.assert_warning("RU", "direct")
                    self.assert_warning("DE", "bypass-edge")
                    repaired = self.path.read_bytes()
                    self.cli("warp", action)
                    self.assert_restored(repaired)
            config["outbounds"].remove(relay)

    def test_dynamic_balancer_confirms_wireguard_through_its_own_transport_chain(self):
        config = self.legacy_warp_warning_config()
        peer = bypass_config.clone_outbound_with_tag(bypass_config.outbound_by_tag(config, "geoip-warning-RU"), "marker-peer")
        selected_peer = bypass_config.clone_outbound_with_tag(peer, "selected-peer")
        selected_peer["settings"]["secretKey"] = b64encode(bytes([8]) * 32).decode("ascii")
        config["outbounds"].extend([
            peer, selected_peer, {"tag": "office-relay", "protocol": "freedom", "proxySettings": {"tag": "selected-peer"}},
        ])
        config["routing"]["balancers"][0]["selector"] = ["direct", "office-relay"]
        bypass_config.ensure_geoip_warning_outbound(config, "RU", {
            "protocol": "freedom", "sendThrough": "0.0.0.0", "streamSettings": {"sockopt": {"dialerProxy": "marker-peer"}},
        })
        marker = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        rows = self.box.db_rows("bypass_routes", "manager_metadata", "clients")
        failed = self.cli("warp", "remove", code=1)
        self.assertIn("Cannot choose a fixed outbound for geoip-warning-RU from balancer office", failed.stderr)
        self.assert_restored(before)
        self.assertEqual(self.box.db_rows("bypass_routes", "manager_metadata", "clients"), rows)

        selected_peer["settings"]["secretKey"] = peer["settings"]["secretKey"]
        self.path.write_text(json.dumps(config))
        self.cli("warp", "remove", processes=(1, 1), backups=1)
        self.assertEqual(bypass_config.outbound_by_tag(self.box.config(), "geoip-warning-RU"), marker)
        self.assert_warning("DE", "bypass-edge")
        repaired = self.path.read_bytes()
        self.cli("warp", "remove")
        self.assert_restored(repaired)

    def test_removing_warp_refuses_a_balancer_whose_only_remaining_source_is_its_warning(self):
        config = self.legacy_warp_warning_config()
        config["routing"]["balancers"][0]["selector"] = ["warp-out", "geoip-warning-RU"]
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        rows = self.box.db_rows("manager_metadata", "clients", "bypass_routes")

        failed = self.cli("warp", "remove", code=1)

        self.assertIn("Cannot choose a fixed outbound for geoip-warning-RU from balancer office", failed.stderr)
        self.assert_restored(before)
        self.assertEqual(self.box.db_rows("manager_metadata", "clients", "bypass_routes"), rows)

    def test_repeated_warp_remove_requires_sources_independent_of_both_regional_profiles(self):
        """После VIREI-231 bypass синхронизирует warning. Для восстановления готовим его до импорта балансера."""
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        before_balancer = self.path.read_bytes()
        config = self.box.config()
        other = bypass_config.clone_outbound_with_tag(bypass_config.outbound_by_tag(config, "warp-out"), "geoip-warning-US")
        other["settings"]["secretKey"] = b64encode(bytes([5]) * 32).decode("ascii")
        other["settings"]["peers"][0]["publicKey"] = b64encode(bytes([6]) * 32).decode("ascii")
        config["outbounds"].append(other)
        bypass_config.ensure_geoip_warning_rule(config, "US")
        config["outbounds"].append({"tag": "relay", "protocol": "freedom", "proxySettings": {"tag": "geoip-warning-US"}})
        config["routing"]["balancers"] = [{"tag": "office", "selector": ["warp-out", "geoip-warning-", "relay"]}]
        config["routing"]["rules"].insert(-1, {"network": "tcp,udp", "balancerTag": "office"})
        self.path.write_text(json.dumps(config))
        before = self.path.read_bytes()
        rows = self.box.db_rows("manager_metadata", "bypass_routes", "clients")
        for _ in range(2):
            failure = self.cli("warp", "remove", code=1)
            self.assertIn("Cannot choose a fixed outbound for geoip-warning-RU from balancer office", failure.stderr)
            self.assert_restored(before)
            self.assertEqual(self.box.db_rows("manager_metadata", "bypass_routes", "clients"), rows)

        # За выбранным маркером DE теперь стоит подтверждённый региональный bypass.
        self.path.write_bytes(before_balancer)
        self.add_bypass("DE")
        with_bypass = self.box.config()
        for tag in ("bypass-edge", "geoip-warning-DE"):
            config["outbounds"].append(bypass_config.outbound_by_tag(with_bypass, tag))
        bypass_config.ensure_geoip_warning_rule(config, "DE")
        self.path.write_text(json.dumps(config))
        self.cli("warp", "remove", processes=(1, 1), backups=1)
        for region in ("RU", "US", "DE"):
            self.assert_warning(region, "bypass-edge")
        repaired = self.path.read_bytes()
        self.cli("warp", "remove")
        self.assert_restored(repaired)

    def test_warp_remove_checks_direct_route_dependencies_with_final_bypass_bindings(self):
        config = self.legacy_warp_warning_config()
        common = cascade_config.effective_catchall_rule(config)
        common.pop("balancerTag")
        config["outbounds"].append({"tag": "relay", "protocol": "freedom", "proxySettings": {"tag": "geoip-warning-DE"}})
        bypass = bypass_config.outbound_by_tag(config, "bypass-edge")
        for target in ("geoip-warning-US", "relay"):
            with self.subTest(target=target):
                common["outboundTag"] = target
                if target == "relay":
                    # Копия DE на диске независима, но её подтверждённый источник в итоговом графе ссылается на RU.
                    bypass["proxySettings"] = {"tag": "geoip-warning-RU"}
                self.path.write_text(json.dumps(config))
                before = self.path.read_bytes()
                rows = self.box.db_rows("manager_metadata", "bypass_routes", "clients")
                for _ in range(2):
                    failure = self.cli("warp", "remove", code=1)
                    self.assertIn(f"Cannot choose an independent outbound for geoip-warning-RU from {target}", failure.stderr)
                    self.assert_restored(before)
                    self.assertEqual(self.box.db_rows("manager_metadata", "bypass_routes", "clients"), rows)

        bypass["proxySettings"] = {"tag": "direct"}
        self.path.write_text(json.dumps(config))
        self.cli("warp", "remove", processes=(1, 1), backups=1)
        self.assert_warning("RU", "relay")
        self.assert_warning("US", "relay")
        self.assert_warning("DE", "bypass-edge")
        self.cli("warp", "remove")

    def test_warp_requires_current_bypass_state_before_permanent_apply(self):
        self.add_cascade("north")
        self.add_bypass("DE", link=CASCADE_LINK)
        self.cli("bypass", "disable", "edge", processes=(1, 1), backups=1)
        geoip_warning.enable_region("RU")
        self.assert_warning("RU", "bypass-edge")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        tables = ("manager_metadata", "cascade_routes", "bypass_routes", "clients")
        for action in ("enable", "disable", "remove"):
            before, rows = self.path.read_bytes(), self.box.db_rows(*tables)
            for error, code in ((Cancelled("cancel bypass read"), 130), (sqlite3.OperationalError("bypass read failed"), 1)):
                with self.subTest(action=action, error=type(error).__name__), mock.patch.object(
                    bypass_db, "list_enabled_routes", side_effect=error,
                ):
                    failed = self.cli("warp", action, code=code)
                    self.assertIn(str(error), failed.stderr)
                    self.assert_restored(before)
                    self.assertEqual(self.box.db_rows(*tables), rows)
            if action == "enable":
                self.cli("warp", "enable", processes=(1, 1), backups=1)
                self.assert_warning("RU", "warp-out")

    def test_warp_reads_bypass_table_only_when_config_has_marker(self):
        """R21: активная строка может сохраниться в SQLite после утраты её outbound."""
        geoip_warning.enable_region("RU")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        with mock.patch.object(bypass_db, "list_enabled_routes", wraps=bypass_db.list_enabled_routes) as read:
            self.cli("warp", "enable", processes=(1, 1), backups=1)
            read.assert_called_once()
        self.assert_warning("RU", "warp-out")
        geoip_warning.disable_region()
        self.add_bypass("DE")
        self.cli("bypass", "disable", "edge", processes=(1, 1), backups=1)
        with mock.patch.object(bypass_db, "list_enabled_routes") as read:
            self.cli("warp", "disable", processes=(1, 1), backups=1)
            read.assert_not_called()

    def test_warp_restore_accepts_empty_dialer_and_refuses_a_missing_outbound(self):
        config = self.box.config()
        config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "outboundTag": "direct"})
        bypass_config.outbound_by_tag(config, "direct")["streamSettings"] = {"sockopt": {"dialerProxy": ""}}
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("RU")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        for action in ("disable", "remove"):
            self.cli("warp", "enable", processes=(1, 1), backups=1)
            self.assert_warning("RU", "warp-out")
            config = self.box.config()
            sockopt = bypass_config.outbound_by_tag(config, "direct")["streamSettings"]["sockopt"]
            sockopt["dialerProxy"] = "missing-peer"
            self.path.write_text(json.dumps(config))
            original = self.path.read_bytes()
            rows = self.box.db_rows("manager_metadata", "clients", "bypass_routes")
            failed = self.cli("warp", action, code=1)
            self.assertIn("Cannot choose an independent outbound for geoip-warning-RU from direct", failed.stderr)
            self.assert_restored(original)
            self.assertEqual(self.box.db_rows("manager_metadata", "clients", "bypass_routes"), rows)

            sockopt["dialerProxy"] = ""
            self.path.write_text(json.dumps(config))
            self.cli("warp", action, processes=(1, 1), backups=1)
            self.assert_warning("RU", "direct")
            self.assertEqual(cascade_config.effective_catchall_tag(self.box.config()), "direct")

    def test_repeated_warp_remove_preserves_direct_warning_with_default_freedom_settings(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        config["routing"]["balancers"] = [{"tag": "office", "selector": ["direct"]}]
        config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "balancerTag": "office"})
        direct = bypass_config.outbound_by_tag(config, "direct")
        marker = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
        marker["sendThrough"] = "0.0.0.0"
        for explicit, implicit in ((marker, direct), (direct, marker)):
            implicit.pop("settings", None)
            for transport in ({}, {"network": "tcp"}, {"security": "none"}, {"network": "RAW", "security": "None"},
                              {"network": "raw", "rawSettings": {"header": {"type": "none"}}},
                              {"sockopt": {"domainStrategy": ""}}, {"sockopt": {"domainStrategy": "AsIs"}},
                              {"sockopt": {"domainStrategy": "aSiS", "addressPortStrategy": "None",
                                           "mark": 0, "tcpMptcp": False, "happyEyeballs": {"interleave": 1}}}):
                explicit["settings"] = {"domainStrategy": "AsIs", "redirect": "", "userLevel": 0} if transport else {}
                direct.pop("streamSettings", None)
                marker.pop("streamSettings", None)
                explicit["streamSettings"] = transport
                marker.setdefault("streamSettings", {}).setdefault("sockopt", {})["tcpKeepAliveIdle"] = 60
                self.path.write_text(json.dumps(config))
                original = self.path.read_bytes()
                for _ in range(2):
                    self.cli("warp", "remove")
                    self.assert_restored(original)
                    self.assertEqual(bypass_config.outbound_by_tag(self.box.config(), "geoip-warning-RU"), marker)

        for options, key, value in (
            (marker["streamSettings"]["sockopt"], "domainStrategy", "UseIPv4"),
            (marker, "settings", {"redirect": "192.0.2.20:443"}),
        ):
            options[key] = value
            self.path.write_text(json.dumps(config))
            self.cli("warp", "remove", processes=(1, 1), backups=1)
            self.assert_warning("RU", "direct")
            self.cli("warp", "remove")
            options.pop(key)

    def test_repeated_warp_remove_preserves_warning_with_equivalent_freedom_redirect(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        config["routing"]["balancers"] = [{"tag": "office", "selector": ["direct"]}]
        config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "balancerTag": "office"})
        direct = bypass_config.outbound_by_tag(config, "direct")
        marker = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
        marker["sendThrough"] = "0.0.0.0"
        marker["streamSettings"] = {"sockopt": {"tcpKeepAliveIdle": 60}}

        def write_redirects(direct_redirect, marker_redirect):
            for outbound, redirect in ((direct, direct_redirect), (marker, marker_redirect)):
                if redirect is None:
                    outbound.pop("settings", None)
                else:
                    outbound["settings"] = {"redirect": redirect}
            self.path.write_text(json.dumps(config))

        for left, right in (
            (None, ":0"), (None, "0.0.0.0:0"), (None, "[::]:0"),
            (":443", "[::]:443"), (":443", "0.0.0.0:0443"),
            ("[2001:0DB8:0000:0:0:0:0:1]:0", "[2001:db8::1]:000"),
            ("[::ffff:192.0.2.20]:00443", "192.0.2.20:443"),
            (" EXAMPLE.COM. :00053", "example.com.:53"), ("OFFICE:443", "office:443"),
        ):
            for direct_redirect, marker_redirect in ((left, right), (right, left)):
                with self.subTest(direct=direct_redirect, marker=marker_redirect):
                    write_redirects(direct_redirect, marker_redirect)
                    original = self.path.read_bytes()
                    for _ in range(2):
                        self.cli("warp", "remove")
                        self.assert_restored(original)

        for direct_redirect, marker_redirect in (
            (None, "192.0.2.20:0"), (None, "[::]:443"), (None, "bad:port"),
            (":443", "[::]:8443"), ("office.example:443", "other.example:443"),
            ("office:443", "office.:443"), ("office.:443", "office:443"),
            (":443", "0.0.0.0:65536"),
        ):
            with self.subTest(direct=direct_redirect, marker=marker_redirect):
                write_redirects(direct_redirect, marker_redirect)
                self.cli("warp", "remove", processes=(1, 1), backups=1)
                self.assert_warning("RU", "direct")
                repaired = self.path.read_bytes()
                self.cli("warp", "remove")
                self.assert_restored(repaired)

    def test_warp_remove_distinguishes_zero_from_default_happy_eyeballs_concurrency(self):
        geoip_warning.enable_region("RU")
        config = self.box.config()
        config["routing"]["balancers"] = [{"tag": "office", "selector": ["direct"]}]
        config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "balancerTag": "office"})
        direct = bypass_config.outbound_by_tag(config, "direct")
        marker = bypass_config.outbound_by_tag(config, "geoip-warning-RU")
        direct["streamSettings"] = {"sockopt": {
            "domainStrategy": "UseIP", "happyEyeballs": {"tryDelayMs": 250, "maxConcurrentTry": 4},
        }}
        marker["streamSettings"] = {"sockopt": {
            "domainStrategy": "UseIP", "happyEyeballs": {"tryDelayMs": 250}, "tcpKeepAliveIdle": 60,
        }}
        marker["sendThrough"] = "0.0.0.0"
        self.path.write_text(json.dumps(config))
        original = self.path.read_bytes()
        self.cli("warp", "remove")
        self.assert_restored(original)

        marker["streamSettings"]["sockopt"]["happyEyeballs"]["maxConcurrentTry"] = 0
        self.path.write_text(json.dumps(config))
        self.cli("warp", "remove", processes=(1, 1), backups=1)
        self.assert_warning("RU", "direct")
        repaired = self.path.read_bytes()
        self.cli("warp", "remove")
        self.assert_restored(repaired)

    def test_blocklist_and_bypass_precede_warp_and_restored_catchall_without_client_rules(self):
        config = self.box.config()
        imported = {"network": ["tcp", "udp"], "outboundTag": "direct", "user": []}
        scoped = {"type": "field", "network": "tcp,udp", "user": ["office"], "outboundTag": "direct"}
        config["routing"]["rules"].extend([scoped, imported])
        self.path.write_text(json.dumps(config))
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())

        for action, tag in (("enable", "warp-out"), ("disable", "direct")):
            with self.subTest(action=action):
                self.cli("warp", action, processes=(1, 1), backups=1)
                global_rule = {**imported, "outboundTag": tag}
                self.assertEqual(self.box.config()["routing"]["rules"][-2:], [scoped, global_rule])
                self.cli("activity", "block-add", "blocked.example", "", "forever", "", processes=(1, 1), backups=1)
                applied = self.box.config()
                self.assertEqual(applied["routing"]["rules"][0]["outboundTag"], "api")
                for domain, expected in (("blocked.example", "blocked"), ("allowed.example", "direct")):
                    self.assertEqual(self.tcp_outbound(applied, domain, email="office"), expected)
                self.cli("activity", "block-delete", "blocked.example", processes=(1, 1), backups=1)
                self.add_bypass("DE")
                rules = self.box.config()["routing"]["rules"]
                bypass = next(rule for rule in rules if rule.get("outboundTag") == "geoip-warning-DE")
                self.assertLess(rules.index(bypass), rules.index(global_rule))
                self.cli("bypass", "remove", "edge", processes=(1, 1), backups=1)

    def test_blocklist_keeps_interleaved_telegram_routes_and_removes_only_its_own_rules(self):
        self.add_cascade("main")
        self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        config = self.box.config()
        rules = config["routing"]["rules"]
        service = cascade_config.TELEGRAM_SOCKS_TAG
        telegram = next(rule for rule in rules if rule.get("inboundTag") == [service])
        rules.remove(telegram)
        config["outbounds"].append({"tag": "office", "protocol": "freedom"})
        office = {"type": "field", "user": ["office"], "outboundTag": "office"}
        guest = {"type": "field", "inboundTag": ["vless-reality"], "domain": ["domain:blocked.example"], "outboundTag": "direct"}
        exception = {"type": "field", "domain": ["domain:exception.example", "domain:allowed.example"], "outboundTag": "direct"}
        policy = {"type": "field", "user": ["denied"], "domain": ["domain:blocked.example"], "outboundTag": "blocked"}
        restricted = {"type": "field", "domain": ["domain:blocked.example"], "ip": ["192.0.2.1"], "outboundTag": "blocked"}
        rules[1:1] = [policy, restricted, office, guest, exception, telegram]
        self.path.write_text(json.dumps(config))
        for domain in ("blocked.example", "exception.example"):
            self.cli("activity", "block-add", domain, "", "forever", "", processes=(1, 1), backups=1)
        self.cli("activity", "block-sync")

        applied = self.box.config()
        for domain, bot in (("blocked.example", "cascade-main"), ("exception.example", "direct")):
            self.assertEqual(self.tcp_outbound(applied, domain, email="office"), "blocked")
            self.assertEqual(self.tcp_outbound(applied, domain, inbound=service), bot)
            self.assertEqual(self.tcp_outbound(applied, domain, inbound="api"), "api")
        self.assertEqual(self.tcp_outbound(applied, "blocked.example"), "blocked")
        self.assertEqual(self.tcp_outbound(applied, "allowed.example", email="office"), "office")
        self.assertEqual(self.tcp_outbound(applied, "allowed.example", inbound=service), "direct")
        self.assertEqual([rule for rule in applied["routing"]["rules"] if rule in rules], rules)

        for domain in ("blocked.example", "exception.example"):
            self.cli("activity", "block-delete", domain, processes=(1, 1), backups=1)
        self.cli("activity", "block-sync")
        applied = self.box.config()
        self.assertEqual(applied["routing"]["rules"], rules)
        self.assertEqual(self.tcp_outbound(applied, "blocked.example", email="office"), "office")
        self.assertEqual(self.tcp_outbound(applied, "blocked.example", email="denied"), "blocked")

    def test_blocklist_separates_clients_and_telegram_on_a_shared_inbound_rule(self):
        self.add_cascade("main")
        self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        config = self.box.config()
        service = cascade_config.TELEGRAM_SOCKS_TAG
        rules = config["routing"]["rules"]
        telegram = next(rule for rule in rules if rule.get("inboundTag") == [service])
        telegram["inboundTag"].append("vless-reality")
        self.path.write_text(json.dumps(config))
        self.cli("activity", "block-add", "blocked.example", "", "forever", "", processes=(1, 1), backups=1)
        self.cli("activity", "block-sync")
        applied = self.box.config()
        self.assertEqual([rule for rule in applied["routing"]["rules"] if rule in rules], rules)
        for domain in ("blocked.example", "allowed.example"):
            self.assertEqual(self.tcp_outbound(applied, domain, inbound=service), "cascade-main")
            self.assertEqual(self.tcp_outbound(applied, domain, inbound="api"), "api")
            expected = "blocked" if domain == "blocked.example" else "cascade-main"
            self.assertEqual(self.tcp_outbound(applied, domain, email="office"), expected)
            self.assertEqual(self.tcp_outbound(applied, domain), expected)
        self.cli("activity", "block-delete", "blocked.example", processes=(1, 1), backups=1)
        self.cli("activity", "block-sync")
        self.assertEqual(self.box.config()["routing"]["rules"], rules)
        self.assertEqual(self.tcp_outbound(self.box.config(), "blocked.example", email="office"), "cascade-main")

    def test_ordinary_warp_and_bypass_probes_inherit_only_managed_global_blocks(self):
        self.add_cascade("main")
        self.add_bypass("DE")
        self.cli("bypass", "target", "edge", TARGET_URL)
        self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        config = self.box.config()
        service = cascade_config.TELEGRAM_SOCKS_TAG
        telegram = next(rule for rule in config["routing"]["rules"] if rule.get("inboundTag") == [service])
        telegram["domain"] = ["domain:example.com"]
        client_only = {"type": "field", "domain": ["domain:office.example"], "user": ["regexp:.+"], "outboundTag": "blocked"}
        config["routing"]["rules"].insert(1, client_only)
        self.path.write_text(json.dumps(config))
        for value in ("www.cloudflare.com", "example.com", "203.0.113.9"):
            self.cli("activity", "block-add", value, "", "forever", "", processes=(1, 1), backups=1)
        working = self.box.config()
        original = self.path.read_bytes()
        self.assertEqual(self.tcp_outbound(working, "example.com", email="alice"), "blocked")
        self.assertEqual(self.tcp_outbound(working, "example.com", inbound=service), "cascade-main")

        def trace(*_args, **_kwargs):
            probe = self.processes.probes[-1]
            if self.tcp_outbound(probe, "www.cloudflare.com", inbound="warp-verify-disabled-socks") == "blocked":
                return self.processes.result(7, stderr="blocked trace")
            return self.processes.ok("ip=192.0.2.10\nwarp=off\n")

        self.processes.script({curl(10819, TRACE): trace})
        failed = self.cli("warp", "verify-disabled", code=1)
        self.assertIn("blocked trace", failed.stderr)
        normal = self.processes.probes[-1]
        self.assertEqual(self.tcp_outbound(normal, "office.example", inbound="warp-verify-disabled-socks"), "cascade-main")
        self.assertEqual(self.tcp_outbound(normal, "allowed.example", inbound="warp-verify-disabled-socks", ip="203.0.113.9"), "blocked")
        self.assert_restored(original)

        def foreign(*_args, **_kwargs):
            tag = "bypass-route-test-socks"
            outbound = self.tcp_outbound(self.processes.probes[-1], "example.com", inbound=tag)
            with access_log(self.box).open("a") as handle:
                handle.write(f"2026/06/26 14:22:33 accepted tcp:example.com:443 [{tag} -> {outbound}]\n")
            return self.processes.result(7, stderr="blocked foreign") if outbound == "blocked" else self.processes.ok("200")

        self.script_bypass_split()
        command = curl(18109, FOREIGN_URL, bypass=True)
        self.processes.script({(*command[:-1], "-o", "/dev/null", "-w", "%{http_code}", FOREIGN_URL): foreign})
        failed = self.cli("bypass", "test", "edge", code=1)
        self.assertIn("blocked foreign", failed.stdout)
        probe = self.processes.probes[-1]
        self.assertEqual(self.tcp_outbound(probe, "example.com", inbound="bypass-test-socks"), "bypass-edge")
        self.assertEqual(self.tcp_outbound(probe, "office.example", inbound="bypass-route-test-socks"), "cascade-main")
        self.assert_restored(original)

    def test_warp_removes_only_stale_inbound_tags_from_guest_block_and_policy(self):
        self.add_cascade("main")
        self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        config = self.box.config()
        service = cascade_config.TELEGRAM_SOCKS_TAG
        telegram = next(rule for rule in config["routing"]["rules"] if rule.get("inboundTag") == [service])
        telegram["domain"] = ["domain:bot.example"]
        old, verify = "warp-test-socks", "warp-verify-disabled-socks"
        for tag, port in (("guest", 11080), (old, 10809), (verify, 10819)):
            config["inbounds"].append({"tag": tag, "listen": "127.0.0.1", "port": port,
                                       "protocol": "socks", "settings": {"auth": "noauth"}})
        self.path.write_text(json.dumps(config))
        self.cli("activity", "block-add", "blocked.example", "", "forever", "", processes=(1, 1), backups=1)
        config = self.box.config()
        rules = config["routing"]["rules"]
        block = next(rule for rule in rules if rule.get("ruleTag") == "manager-blocklist-inbound-domain")
        self.assertEqual(set(block["inboundTag"]), {"guest", old, verify})
        policy = {"type": "field", "inboundTag": [old, "guest", verify], "domain": ["domain:office.example"],
                  "outboundTag": "direct", "ruleTag": "guest-office"}
        only_stale = {"type": "field", "inboundTag": old, "outboundTag": "cascade-main"}
        rules[1:1] = [policy, only_stale]
        self.path.write_text(json.dumps(config))
        self.assertEqual(self.tcp_outbound(config, "blocked.example", inbound="guest"), "blocked")
        rows = self.box.db_rows("activity_blocklist")

        self.cli("warp", "remove", processes=(1, 1), backups=1)
        applied = self.box.config()
        self.assertEqual(self.tcp_outbound(applied, "blocked.example", inbound="guest"), "blocked")
        self.assertEqual(self.tcp_outbound(applied, "office.example", inbound="guest"), "direct")
        self.assertEqual(self.tcp_outbound(applied, "allowed.example", inbound="guest"), "cascade-main")
        self.assertIn({**block, "inboundTag": ["guest"]}, applied["routing"]["rules"])
        self.assertIn({**policy, "inboundTag": ["guest"]}, applied["routing"]["rules"])
        self.assertNotIn(only_stale, applied["routing"]["rules"])
        self.assertTrue(all(item.get("tag") not in (old, verify) for item in applied["inbounds"]))
        self.assertEqual(self.box.db_rows("activity_blocklist"), rows)
        repaired = self.path.read_bytes()
        self.cli("warp", "remove")
        self.assert_restored(repaired)

    def test_blocklist_preserves_service_fallthrough_to_domain_catchall_and_default(self):
        self.add_cascade("main")
        self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        base = self.box.config()
        client_route_config.remove_all_client_route_config(base)
        service = cascade_config.TELEGRAM_SOCKS_TAG
        base["inbounds"].append({"tag": "guest", "listen": "127.0.0.1", "port": 11080,
                                 "protocol": "socks", "settings": {"auth": "noauth"}})
        domains = ("api.telegram.org", "service.example", "fallthrough.example")
        for use_catchall in (True, False):
            config = json.loads(json.dumps(base))
            rules = config["routing"]["rules"]
            shared = next(rule for rule in rules if rule.get("inboundTag") == [service])
            shared.update(inboundTag=[service, "vless-reality"], domain=["domain:service.example"])
            rules.insert(rules.index(shared) + 1, {"type": "field", "domain": ["domain:api.telegram.org"], "outboundTag": "direct"})
            if not use_catchall:
                rules.remove(cascade_config.effective_catchall_rule(config))
                rules[0]["domain"] = ["domain:allowed.example"]
            self.path.write_text(json.dumps(config))
            self.assertEqual(self.tcp_outbound(config, domains[0], inbound=service), "direct")
            self.assertEqual(self.tcp_outbound(config, domains[1], inbound=service), "cascade-main")
            self.assertEqual(self.tcp_outbound(config, domains[2], inbound=service), "cascade-main" if use_catchall else "direct")
            for domain in domains:
                self.cli("activity", "block-add", domain, "", "forever", "", processes=(1, 1), backups=1)
            self.cli("activity", "block-sync")
            applied = self.box.config()
            for domain in (*domains, "allowed.example"):
                for inbound in (service, "api"):
                    self.assertEqual(self.tcp_outbound(applied, domain, inbound=inbound),
                                     self.tcp_outbound(config, domain, inbound=inbound))
                for inbound, email in (("vless-reality", "office"), ("guest", "")):
                    expected = "blocked" if domain in domains else self.tcp_outbound(config, domain, inbound=inbound, email=email)
                    self.assertEqual(self.tcp_outbound(applied, domain, inbound=inbound, email=email), expected)
            for domain in domains:
                self.cli("activity", "block-delete", domain, processes=(1, 1), backups=1)
            self.cli("activity", "block-sync")
            self.assertEqual(self.box.config()["routing"]["rules"], rules)

    def test_warp_cycle_synchronizes_geoip_and_reports_restored_cascade_across_commands(self):
        """VIREI-235: клиент в авто следует за восстановленным каскадом вместе с обычными GeoIP-маркерами."""
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        self.add_bypass("DE", link=CASCADE_LINK)
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        office = {"network": "tcp,udp", "outboundTag": "office-egress"}
        scoped = {"network": "tcp,udp", "user": ["office"], "outboundTag": "direct"}
        west = {"network": ["udp", "tcp"], "outboundTag": "cascade-west", "ruleTag": "main"}
        config["outbounds"].append({"tag": "office-egress", "protocol": "freedom"})
        config["routing"]["rules"][-1:] = [scoped, west, office]
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("RU")
        self.assert_warning("RU", "cascade-west")

        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.assert_warning("RU", "warp-out")
        geoip_warning.enable_region("US")
        self.assert_warning("US", "warp-out")
        self.assert_warning("DE", "bypass-edge")
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        self.assert_warning("US", "cascade-west")
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.assert_warning("US", "warp-out")
        self.cli("warp", "remove", processes=(1, 1), backups=1)
        self.assert_warning("US", "cascade-west")
        self.assert_warning("DE", "bypass-edge")

        restored = self.box.config()
        self.assertEqual([rule for rule in restored["routing"]["rules"] if "network" in rule], [scoped, west, office])
        self.assertTrue(client_route_config.client_route_rule_count(restored))
        self.assertEqual(restored["routing"]["balancers"][0]["selector"], ["cascade-west"])
        self.assertIn("active route: cascade-west", xray_test_command.check_cascade_config(SimpleNamespace(context={"config": restored})))
        self.assertIn("Testing outbound through Xray cascade: cascade-west", self.cli("cascade", "test").stdout)
        self.assertIn("use cascade-west", self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1).stdout)

        result = self.cli("cascade", "use", "north", processes=(1, 1), backups=1)
        self.assertIn("Active cascade: north", result.stdout)
        north = {**west, "type": "field", "network": "tcp,udp", "outboundTag": "cascade-north"}
        rules = self.box.config()["routing"]["rules"]
        self.assertEqual([rule for rule in rules if "network" in rule], [scoped, north, office])
        self.assert_warning("US", "cascade-north")
        self.assert_warning("DE", "bypass-edge")
        self.assertEqual(self.box.config()["routing"]["balancers"][0]["selector"], ["cascade-north"])

    def test_cascade_use_reports_first_user_egress_and_preserves_its_priority(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        self.cli("telegram", "mode", "cascade", processes=(1, 1), backups=1)
        history = self.cascade_history_record()
        config = self.box.config()
        office = {"network": ["tcp", "udp"], "outboundTag": "office-egress"}
        config["outbounds"].append({"tag": "office-egress", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}})
        config["routing"]["rules"].insert(-1, office)
        client_route_config.remove_all_client_route_config(config)
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("RU")

        result = self.cli("cascade", "use", "west", processes=(1, 1), backups=1)

        self.assertIn("Current catch-all route: office-egress", result.stdout)
        self.assertNotIn("Active cascade:", result.stdout)
        self.assert_warning("RU", "office-egress")
        config = self.box.config()
        self.assertEqual(self.tcp_outbound(config, "api.telegram.org", inbound=cascade_config.TELEGRAM_SOCKS_TAG),
                         "cascade-north")
        self.assertEqual(self.cascade_history_record(), history)
        result = self.cli("telegram", "mode", "cascade", processes=(1, 0))
        self.assertIn("use cascade-north", result.stdout)
        rules = self.box.config()["routing"]["rules"]
        self.assertEqual(rules[-2:], [office, {"type": "field", "network": "tcp,udp", "outboundTag": "cascade-west"}])

    def test_warp_keeps_first_user_balancer_as_effective_catchall(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        config = self.box.config()
        client_route_config.remove_all_client_route_config(config)
        balancing_rule = {"network": "tcp,udp", "balancerTag": "office", "ruleTag": "office-all"}
        config["routing"]["balancers"].append({"tag": "office", "selector": ["direct"]})
        config["routing"]["rules"].insert(-1, balancing_rule)
        original_rules = config["routing"]["rules"][:]
        self.path.write_text(json.dumps(config))

        result = self.cli("warp", "enable", processes=(1, 1), backups=1)

        self.assertIn("WARP rule configured. Effective catch-all remains balancer office.", result.stdout)
        self.assertRegex(self.cli("warp", "status").stdout, r"route\s+: disabled \(catch-all: balancer office\)")
        routing = self.box.config()["routing"]
        self.assertEqual(routing["rules"][-2:], [balancing_rule, {**original_rules[-1], "outboundTag": "warp-out"}])
        self.assertEqual(routing["balancers"], [{"tag": "office", "selector": ["direct"]}])
        self.assertEqual(self.warp_history(), '"cascade-north"')

        result = self.cli("warp", "disable", processes=(1, 1), backups=1)

        self.assertIn("Catch-all traffic restored to balancer office.", result.stdout)
        self.assertEqual(self.box.config()["routing"]["rules"], original_rules)
        self.assertEqual(self.warp_history(), "")

    def test_warp_remove_falls_back_when_saved_cascade_was_removed(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        config = self.box.config()
        config["routing"]["rules"][-1]["outboundTag"] = "cascade-west"
        self.path.write_text(json.dumps(config))
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.cli("cascade", "remove", "west", processes=(1, 1), backups=1)
        self.assertEqual(self.warp_history(), '"cascade-west"')

        self.cli("warp", "remove", processes=(1, 1), backups=1)

        self.assert_routes(("direct", "cascade-north", "blocked"), "cascade-north")
        self.assertEqual(self.warp_history(), "")

    def test_warp_legacy_enable_keeps_history_absent(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        with database.write_session() as connection:
            sqlite_settings.delete_metadata(connection, warp.PREVIOUS_CATCHALL_KEY)

        self.cli("warp", "enable", processes=(1, 0))
        self.assertEqual(self.warp_history(), "")
        self.cli("warp", "disable", processes=(1, 1), backups=1)

        self.assert_routes(("direct", "cascade-north", "blocked", "warp-out"), "cascade-north")
        self.assertEqual(self.warp_history(), "")

    def test_warp_failed_metadata_write_restores_config_and_sqlite(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        for action, sql, reference in (("enable", "INSERT", "NEW"), ("disable", "DELETE", "OLD")):
            with self.subTest(action=action):
                with database.write_session() as connection:
                    connection.execute(f"""
                        CREATE TRIGGER fail_warp_history BEFORE {sql} ON manager_metadata
                        WHEN {reference}.key = '{warp.PREVIOUS_CATCHALL_KEY}'
                        BEGIN SELECT RAISE(ABORT, 'history write failed'); END
                    """)
                original = self.path.read_bytes()
                rows = self.box.db_rows("manager_metadata", "cascade_routes", "clients")

                failure = self.cli("warp", action, code=1, processes=(1, 0 if action == "enable" else 2),
                                   backups=0 if action == "enable" else 1)

                self.assertIn("history write failed", failure.stderr)
                self.assert_restored(original)
                self.assertEqual(self.box.db_rows("manager_metadata", "cascade_routes", "clients"), rows)
                with database.write_session() as connection:
                    connection.execute("DROP TRIGGER fail_warp_history")
                self.cli("warp", action, processes=(1, 1), backups=1)

    def test_warp_failed_apply_keeps_history_from_previous_state(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        before = self.path.read_bytes()
        self.processes.script({self.validate_candidate: self.processes.result(1, stderr="rejected enable")})

        result = self.cli("warp", "enable", code=1, processes=(1, 0))

        self.assertIn("rejected enable", result.stderr)
        self.assertEqual(self.warp_history(), "")
        self.assert_restored(before)

        self.processes.script({self.validate_candidate: self.processes.ok()})
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        enabled = self.path.read_bytes()
        with mock.patch.object(warp, "trace_normal_route", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                warp.disable(progress=lambda _message: None)
        self.assertEqual(self.warp_history(), '"cascade-north"')
        self.assert_restored(enabled)

        self.processes.script({self.validate_candidate: self.processes.result(1, stderr="rejected disable")})
        result = self.cli("warp", "disable", code=1, processes=(1, 0))

        self.assertIn("rejected disable", result.stderr)
        self.assertEqual(self.warp_history(), '"cascade-north"')
        self.assert_restored(enabled)

    def run_warp_child(self, action, *, stop_at=""):
        self.run_routing_child("warp", action, stop_at=stop_at)

    def run_routing_child(self, family, *args, stop_at=""):
        """Запустить новый интерпретатор с собственными соединениями к файлам песочницы."""
        code = "import sys; from tests.test_routing_t6 import routing_history_worker; routing_history_worker(*sys.argv[1:])"
        with ROUTING_CHILD_POPEN(
            [sys.executable, "-B", "-c", code, str(self.box.paths.config_dir), family, stop_at, *args],
            cwd=Path(__file__).resolve().parents[1], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as child:
            try:
                stdout, stderr = child.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                child.kill()
                stdout, stderr = child.communicate()
                self.fail(f"{family} child timed out: {stdout}{stderr}")
            self.assertEqual(child.returncode, 86 if stop_at else 0, stdout + stderr)

    def warp_until_boundary(self, action, stop_at):
        write_session = database.write_session
        replace = os.replace
        restart = systemd.restart_unit
        sync = fs.sync_path
        events = []
        staged = self.path.with_name("." + self.path.name + ".new")
        installed = [("sync", staged), ("rename", self.path), ("sync", self.path.parent)]

        def stop(stage):
            if stage == stop_at:
                os._exit(86)

        @contextmanager
        def observe_write(*args, **kwargs):
            with write_session(*args, **kwargs) as connection:
                yield connection
                if kwargs.get("durable"):
                    self.assertIn(self.validate_candidate, self.processes.calls)
                    self.assertEqual(connection.execute("PRAGMA synchronous").fetchone()[0], 3)
                    if stop_at and action in ("remove", "disable"):
                        self.assertEqual(events, [*installed, ("restart", self.path)])
                    stop("before commit")
            if kwargs.get("durable"):
                stop("after commit")
                if action == "enable" and events:
                    self.assertEqual(events, [("sync", self.path), ("sync", self.path.parent)])
                    events.clear()

        def observe_replace(source, destination):
            if destination == self.path:
                if stop_at:
                    self.assertEqual(events, [("sync", source)])
                stop("before rename")
            replace(source, destination)
            if destination == self.path:
                events.append(("rename", destination))
                stop("after rename")

        def observe_sync(path):
            sync(path)
            events.append(("sync", path))

        def observe_restart(*args, **kwargs):
            if stop_at:
                self.assertEqual(events, installed)
            # ExecStop может писать независимые данные с другого соединения.
            with closing(database.connect(timeout=0.1)) as writer, database.write_transaction(writer):
                sqlite_settings.set_metadata(writer, "fixture.concurrent", "kept")
            stop("before restart")
            result = restart(*args, **kwargs)
            events.append(("restart", self.path))
            stop("after restart")
            return result

        with mock.patch.object(database, "write_session", observe_write), \
                mock.patch.object(os, "replace", observe_replace), \
                mock.patch.object(fs, "sync_path", observe_sync), \
                mock.patch.object(systemd, "restart_unit", observe_restart):
            result = self.box.run_cli("warp", action)
            self.assertEqual(result.exit_code, 0, result.stderr)

    def test_warp_history_survives_process_exit_at_database_install_and_restart_boundaries(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        base = self.box.config()
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        for stage, previous in (
            ("before commit", "cascade-west"), ("after commit", "direct"), ("before rename", ""),
            ("after rename", "cascade-west"), ("before restart", "direct"), ("after restart", ""),
        ):
            with self.subTest(stage=stage, previous=previous):
                config = json.loads(json.dumps(base))
                if previous:
                    config["routing"]["rules"][-1]["outboundTag"] = previous
                else:
                    config["routing"]["rules"].pop()
                client_routes.ensure_all_client_route_config(config, warp.load_route_db())
                self.path.write_text(json.dumps(config))
                self.run_warp_child("enable", stop_at=stage)
                installed = stage in ("after rename", "before restart", "after restart")
                self.assertEqual(warp.warp_config.catchall_to_restore(self.box.config()),
                                 "warp-out" if installed else previous)
                self.assertEqual(self.warp_history(), "" if stage == "before commit" else json.dumps(previous))

                if stage == "after commit":
                    # Между командами импорт изменил обычный маршрут, пока WARP ещё не установлен.
                    previous = "cascade-west"
                    config["routing"]["rules"][-1]["outboundTag"] = previous
                    client_routes.ensure_all_client_route_config(config, warp.load_route_db())
                    self.path.write_text(json.dumps(config))
                self.run_warp_child("enable")
                self.assertEqual(self.warp_history(), json.dumps(previous))
                self.run_warp_child("remove")
                self.assertEqual(self.box.config()["routing"]["rules"], config["routing"]["rules"])
                self.assertEqual(self.warp_history(), "")
                with database.session() as connection:
                    self.assertEqual(sqlite_settings.get_metadata(connection, "fixture.concurrent"), "kept")

    def test_warp_restore_keeps_history_until_durable_config_survives_process_exit(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        config = self.box.config()
        config["routing"]["rules"][-1]["outboundTag"] = "cascade-west"
        self.path.write_text(json.dumps(config))
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        for action in ("disable", "remove"):
            for stage in ("before rename", "after rename", "after restart", "before commit", "after commit"):
                with self.subTest(action=action, stage=stage):
                    self.run_warp_child("enable")
                    self.run_warp_child(action, stop_at=stage)
                    self.assertEqual(warp.warp_config.catchall_to_restore(self.box.config()),
                                     "warp-out" if stage == "before rename" else "cascade-west")
                    self.assertEqual(self.warp_history(), "" if stage == "after commit" else '"cascade-west"')
                    self.run_warp_child(action)
                    self.assertEqual(self.box.config()["routing"]["rules"], config["routing"]["rules"])
                    self.assertEqual(self.warp_history(), "")

    def test_warp_enable_restores_exact_metadata_only_when_config_rollback_succeeds(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        original = self.path.read_bytes()
        replace = fs.replace_file
        restart = systemd.restart_unit
        key = warp.PREVIOUS_CATCHALL_KEY
        stale = (' "direct" ', "2000-01-01T00:00:00Z")
        for record, fail_restore in ((None, False), (stale, False), (stale, True)):
            with self.subTest(record=record, fail_restore=fail_restore):
                with database.write_session() as connection:
                    sqlite_settings.restore_metadata_record(connection, key, record)

                def write(path, data, **kwargs):
                    if fail_restore and path == self.path and data == original:
                        raise OSError("rollback write failed")
                    return replace(path, data, **kwargs)

                def reject_warp(*args, **kwargs):
                    if warp.warp_config.catchall_to_restore(self.box.config()) == "warp-out":
                        self.assertEqual(self.warp_history(), '"cascade-north"')
                        with closing(database.connect(timeout=0.1)) as writer, database.write_transaction(writer):
                            sqlite_settings.set_metadata(writer, "fixture.unrelated", "survived")
                        raise OSError("restart failed")
                    return restart(*args, **kwargs)

                with mock.patch.object(fs, "replace_file", write), mock.patch.object(systemd, "restart_unit", reject_warp):
                    result = self.box.run_cli("warp", "enable")
                self.assertEqual(result.exit_code, 1, result.stderr)
                self.assertIn("restart failed", result.stderr)
                with database.session() as connection:
                    self.assertEqual(sqlite_settings.get_metadata(connection, "fixture.unrelated"), "survived")
                    current = sqlite_settings.get_metadata_record(connection, key)
                if fail_restore:
                    self.assertIn("rollback write failed", result.stderr)
                    self.assertEqual(current[0], '"cascade-north"')
                    self.assertEqual(warp.warp_config.catchall_to_restore(self.box.config()), "warp-out")
                    self.run_warp_child("remove")
                    self.assertEqual(self.box.config()["routing"]["rules"], json.loads(original)["routing"]["rules"])
                else:
                    self.assertEqual(current, record)
                    self.assert_restored(original)

    def test_interrupted_enable_after_history_commit_respects_another_metadata_writer(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        original = self.path.read_bytes()
        key = warp.PREVIOUS_CATCHALL_KEY
        stale = (' "direct" ', "2000-01-01T00:00:00Z")
        concurrent = ('""', "2023-01-02T00:00:00Z")
        write_session = database.write_session
        for changed in (False, True):
            with self.subTest(changed=changed):
                with write_session() as connection:
                    sqlite_settings.restore_metadata_record(connection, key, stale)
                interrupted = False

                @contextmanager
                def interrupt(*args, **kwargs):
                    nonlocal interrupted
                    with write_session(*args, **kwargs) as connection:
                        yield connection
                    if not interrupted:
                        interrupted = True
                        self.assertEqual(self.warp_history(), '"cascade-north"')
                        if changed:
                            with write_session() as writer:
                                sqlite_settings.restore_metadata_record(writer, key, concurrent)
                        raise KeyboardInterrupt

                with mock.patch.object(database, "write_session", interrupt):
                    result = self.cli("warp", "enable", code=1 if changed else 130, processes=(1, 0))
                if changed:
                    self.assertIn("Saved catch-all changed before WARP rollback", result.stderr)
                self.assert_restored(original)
                with database.session() as connection:
                    self.assertEqual(sqlite_settings.get_metadata_record(connection, key), concurrent if changed else stale)

    def test_warp_noop_remove_syncs_file_and_directory_before_clearing_stale_history(self):
        self.add_cascade("north")
        original = self.path.read_bytes()
        with database.write_session() as connection:
            sqlite_settings.set_metadata(connection, warp.PREVIOUS_CATCHALL_KEY, '"direct"')
        sync = fs.sync_path
        for fail_directory in (True, False):
            synced = []

            def observe(path):
                synced.append(path)
                self.assertEqual(self.warp_history(), '"direct"')
                if fail_directory and path == self.path.parent:
                    raise OSError("directory sync failed")
                return sync(path)

            with mock.patch.object(fs, "sync_path", observe):
                result = self.cli("warp", "remove", code=int(fail_directory), processes=(1, 0))
            self.assertEqual(synced, [self.path, self.path.parent])
            self.assert_restored(original)
            self.assertEqual(self.warp_history(), '"direct"' if fail_directory else "")
            if fail_directory:
                self.assertIn("directory sync failed", result.stderr)

    def test_warp_never_reinstalls_enabled_config_if_history_compensation_fails(self):
        self.add_cascade("north")
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        with database.write_session() as connection:
            connection.execute(f"""
                CREATE TRIGGER refuse_history_restore BEFORE INSERT ON manager_metadata
                WHEN NEW.key = '{warp.PREVIOUS_CATCHALL_KEY}'
                BEGIN SELECT RAISE(ABORT, 'history restore failed'); END
            """)
        write_session = database.write_session

        @contextmanager
        def fail_after_commit(*args, **kwargs):
            with write_session(*args, **kwargs) as connection:
                yield connection
            raise OSError("after commit")

        with mock.patch.object(database, "write_session", fail_after_commit):
            result = self.cli("warp", "disable", code=1, processes=(1, 1), backups=1)
        self.assertIn("after commit", result.stderr)
        self.assertIn("history restore failed", result.stderr)
        self.assertEqual(warp.warp_config.catchall_to_restore(self.box.config()), "cascade-north")
        self.assertEqual(self.warp_history(), "")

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
        # 161-R02. Селектор импортированного клиента всё ещё указывает на north.
        marker = geoip.client_warning_tag("RU", "cascade-north")
        west = geoip.client_warning_tag("RU", "cascade-west")
        self.assert_routes((*tags, "geoip-warning-RU", marker, west), "cascade-west")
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

    def pin_warning(self):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        self.cli("client", "route", "alice", "north")
        self.cli("cascade", "use", "west", processes=(1, 1), backups=1)
        self.menu("4", "1", "1", processes=(1, 1), backups=1)
        return geoip.client_warning_tag("RU", "cascade-north")

    def assert_marker_repair_conflict(self, owner, *args):
        marker = self.pin_warning()
        script_client_processes(self.box)
        self.processes.script({
            (XRAY, "uuid"): self.processes.ok("12345678-1234-4000-8000-000000000002\n"),
        })
        config = self.box.config()
        config["outbounds"] = [item for item in config["outbounds"] if item["tag"] != marker]
        rules = config["routing"]["rules"]
        rules[:] = [rule for rule in rules if rule.get("outboundTag") != marker]
        config.setdefault("log", {})["loglevel"] = "warning"
        self.path.write_text(json.dumps(config))
        config["log"]["loglevel"] = "error"
        external = json.dumps(config).encode()
        previous = clients.load_db_sql()
        env = self.box.env()
        apply = owner.apply_config

        def change_before_apply(candidate, **kwargs):
            self.assertIn(marker, {item["tag"] for item in candidate["outbounds"]})
            self.path.write_bytes(external)
            return apply(candidate, **kwargs)

        with mock.patch.object(owner, "apply_config", change_before_apply), mock.patch("socket.socket"):
            result = self.cli("client", *args, code=1)
        self.assertIn("конфиг изменился", result.stderr)
        self.assertEqual(self.path.read_bytes(), external)
        self.assertEqual(clients.load_db_sql(), previous)
        self.assertEqual(self.box.env(), env)

    def test_sync_routes_rejects_changed_config_during_marker_repair(self):
        self.assert_marker_repair_conflict(client_service, "sync-routes")

    def test_add_client_rejects_changed_config_during_marker_repair(self):
        self.assert_marker_repair_conflict(client_service, "add", "bob", "0")

    def test_add_connection_rejects_changed_config_during_marker_repair(self):
        self.assert_marker_repair_conflict(xray_apply, "add-connection", "second", "8443", "secondary.example")

    def test_transport_rejects_changed_config_during_marker_repair(self):
        self.assert_marker_repair_conflict(
            xray_apply, "connection-transport", "vless-reality", "grpc", "--grpc-service-name", "fixture",
        )

    def assert_imported_bypass_priority(self, *, duplicate):
        self.add_cascade("north")
        self.add_cascade("west", VLESS_LINK)
        self.cli("cascade", "use", "west", processes=(1, 1), backups=1)
        self.add_bypass()
        config = self.box.config()
        edge = bypass_config.outbound_by_tag(config, "bypass-edge")
        tag = edge.pop("tag")
        if duplicate:
            edge["tag"] = "old-edge"
        edge["Tag"] = tag
        self.path.write_text(json.dumps(config))
        with database.session() as conn:
            rows = bypass_db.list_enabled_routes(conn)
        self.assertIn(tag, rows)
        with mock.patch.object(client_route_runtime, "read_balancer"), \
             mock.patch.object(client_route_runtime, "set_override") as switch:
            self.cli("client", "route", "alice", "north", processes=(1, 0), backups=1)
        switch.assert_called_once()
        config = self.box.config()
        email = next(i for i in config["inbounds"] if i["tag"] == "vless-reality")["settings"]["clients"][0]["email"]
        self.assertEqual(self.tcp_outbound(config, "test.example", ip="geoip:ru", email=email), "geoip-warning-RU")
        self.assertEqual(self.tcp_outbound(config, "test.example", email=email), "cascade-north")
        diag = SimpleNamespace(context={"config": config, "server_env": self.box.env(), "bypass_routes": rows})
        self.assertIn("bypass marker route(s): RU", xray_test_command.check_geoip_warning_routing(diag))
        self.assertTrue(bypass_config.sync_client_warnings(config, enabled_routes={}))
        with self.assertRaisesRegex(RuntimeError, "client warning markers"):
            xray_test_command.check_geoip_warning_routing(diag)

    def test_imported_bypass_priority_with_uppercase_tag(self):
        self.assert_imported_bypass_priority(duplicate=False)

    def test_imported_bypass_priority_with_last_tag(self):
        self.assert_imported_bypass_priority(duplicate=True)

    def test_geoip_warning_preserves_client_route_and_yields_to_explicit_bypass(self):
        marker = self.pin_warning()
        config = self.box.config()
        email = next(i for i in config["inbounds"] if i["tag"] == "vless-reality")["settings"]["clients"][0]["email"]
        outbounds = {item["tag"]: item for item in config["outbounds"]}
        self.assertEqual(outbounds[marker], {**outbounds["cascade-north"], "tag": marker})
        self.assert_warning("RU", "cascade-west")
        self.assertEqual(self.tcp_outbound(config, "test.example", ip="geoip:ru", email=email), marker)
        self.assertEqual(self.tcp_outbound(config, "test.example", email=email), "cascade-north")
        self.assertEqual(self.tcp_outbound(config, "test.example", ip="geoip:ru"), "geoip-warning-RU")
        self.assertFalse(geoip_warning.sync_geoip_warning_outbounds(config))
        diag = SimpleNamespace(context={"config": config, "server_env": self.box.env()})
        self.assertIn("enabled for RU", xray_test_command.check_geoip_warning_routing(diag))
        self.assertEqual(config, self.box.config())
        outbounds[marker]["protocol"] = "blackhole"
        with self.assertRaisesRegex(RuntimeError, "client warning markers"):
            xray_test_command.check_geoip_warning_routing(diag)
        self.add_bypass(link=CASCADE_LINK)
        self.assert_warning("RU", "bypass-edge")
        self.assertNotIn(marker, self.path.read_text())
        self.assertEqual(self.tcp_outbound(self.box.config(), "test.example", ip="geoip:ru", email=email),
                         "geoip-warning-RU")
        self.cli("bypass", "disable", "edge", processes=(1, 1), backups=1)
        self.assertEqual(self.tcp_outbound(self.box.config(), "test.example", ip="geoip:ru", email=email), marker)
        self.cli("cascade", "use", "north", processes=(1, 1), backups=1)
        self.assertEqual(self.tcp_outbound(self.box.config(), "test.example", ip="geoip:ru", email=email), marker)
        self.cli("cascade", "use", "west", processes=(1, 1), backups=1)
        self.assertIn(marker, self.path.read_text())
        self.profile.parent.mkdir(exist_ok=True)
        self.profile.write_bytes((FIXTURES / "wgcf-profile.conf").read_bytes())
        self.cli("warp", "enable", processes=(1, 1), backups=1)
        self.assertNotIn(marker, self.path.read_text())
        self.cli("warp", "disable", processes=(1, 1), backups=1)
        self.assertIn(marker, self.path.read_text())
        self.menu("4", "2", processes=(1, 1), backups=1)
        self.assertNotIn(marker, self.path.read_text())

    def test_geoip_client_route_uses_regional_source_before_managed_catchall(self):
        self.add_cascade("west")
        self.cli("client", "route", "alice", "west")
        config = self.box.config()
        email = next(i for i in config["inbounds"] if i["tag"] == "vless-reality")["settings"]["clients"][0]["email"]
        config["routing"]["rules"].insert(-1, {"type": "field", "port": "0-65535", "outboundTag": "direct"})
        self.path.write_text(json.dumps(config))
        self.assertEqual(self.tcp_outbound(config, "test.example", email=email, ip="geoip:ru"), "cascade-west")
        self.menu("4", "1", "1", processes=(1, 1), backups=1)
        self.assert_warning("RU", "direct")
        marker = geoip.client_warning_tag("RU", "cascade-west")
        candidate = self.box.config()
        self.assertEqual(self.tcp_outbound(candidate, "test.example", email=email, ip="geoip:ru"), marker)
        self.assertEqual(self.tcp_outbound(candidate, "test.example", ip="geoip:ru"), "geoip-warning-RU")
        outbounds = {o["tag"]: o for o in candidate["outbounds"]}
        self.assertEqual(outbounds[marker], {**outbounds["cascade-west"], "tag": marker})
        self.assertFalse(geoip_warning.sync_geoip_warning_outbounds(candidate))
        diag = SimpleNamespace(context={"config": candidate, "server_env": self.box.env()})
        self.assertIn("enabled for RU", xray_test_command.check_geoip_warning_routing(diag))
        candidate["routing"]["rules"] = [
            r for r in candidate["routing"]["rules"] if r.get("outboundTag") != marker
        ]
        candidate["outbounds"].remove(outbounds[marker])
        with self.assertRaisesRegex(RuntimeError, "client warning markers"):
            xray_test_command.check_geoip_warning_routing(diag)
        self.add_bypass()
        self.assertNotIn(marker, self.path.read_text())
        self.assert_warning("RU", "bypass-edge")
        self.cli("bypass", "disable", "edge", processes=(1, 1), backups=1)
        self.assertEqual(self.tcp_outbound(self.box.config(), "test.example", email=email, ip="geoip:ru"), marker)

    def assert_warning_priority(self, choices, probes):
        self.add_cascade("north")
        self.add_cascade("east")
        self.add_cascade("west", VLESS_LINK)
        self.cli("cascade", "use", "west", processes=(1, 1), backups=1)
        config = self.box.config()
        routing = config["routing"]
        rules = routing["rules"]
        index = next(i for i, rule in enumerate(rules) if rule.get("balancerTag"))
        rules[:] = [rule for rule in rules if not rule.get("balancerTag")]
        routing["balancers"] = []
        for i, (target, user, network) in enumerate(choices):
            tag = f"client-route-{i}"
            routing["balancers"].append({"tag": tag, "selector": ["cascade-" + target]})
            rule = {"type": "field", "user": [user], "balancerTag": tag}
            if network:
                rule["network"] = network
            rules.insert(index + i, rule)
        self.path.write_text(json.dumps(config))
        geoip_warning.enable_region("RU")
        candidate = self.box.config()
        for user, network, expected in probes:
            with self.subTest(user=user, network=network):
                def route(current, ip):
                    return self.tcp_outbound(current, "test.example", ip=ip, email=user, network=network)

                source = "cascade-" + expected
                self.assertEqual(route(config, "geoip:ru"), source)
                self.assertEqual(route(candidate, "geoip:de"), source)
                marker = route(candidate, "geoip:ru")
                self.assertEqual(marker, geoip.client_warning_tag("RU", source))
                self.assertEqual(bypass_config.outbound_by_tag(candidate, marker),
                                 {**bypass_config.outbound_by_tag(config, source), "tag": marker})
        self.assertFalse(geoip_warning.sync_geoip_warning_outbounds(candidate))
        diag = SimpleNamespace(context={"config": candidate, "server_env": self.box.env()})
        self.assertIn("enabled for RU", xray_test_command.check_geoip_warning_routing(diag))
        geoip_warning.disable_region()
        self.assertEqual(self.box.config()["routing"]["rules"], rules)
        self.assertEqual(self.box.config()["outbounds"], config["outbounds"])

    def test_geoip_priority_keeps_regexp_before_exact_and_repeated_target(self):
        self.assert_warning_priority(
            [("north", "regexp:^ali", ""), ("east", "alice", ""), ("east", "regexp:^bo", ""),
             ("north", "bob", ""), ("north", "carol", "")],
            [("alice", "tcp", "north"), ("bob", "tcp", "east"), ("carol", "udp", "north")],
        )

    def test_geoip_priority_keeps_regexp_selecting_the_common_route(self):
        self.assert_warning_priority(
            [("west", "regexp:^ali", ""), ("east", "alice", "")], [("alice", "tcp", "west")],
        )

    def test_geoip_priority_separates_tcp_and_udp_for_the_same_user(self):
        self.assert_warning_priority(
            [("north", "alice", "tcp"), ("east", "alice", "udp")],
            [("alice", "tcp", "north"), ("alice", "udp", "east")],
        )

    def test_geoip_warning_keeps_client_network_scope_and_rejects_incompatible_filters(self):
        marker = self.pin_warning()
        self.menu("4", "2", processes=(1, 1), backups=1)
        config = self.box.config()
        client = next(rule for rule in config["routing"]["rules"] if rule.get("balancerTag") and rule.get("user"))
        client["Network"] = "tcp"
        self.path.write_text(json.dumps(config))
        self.menu("4", "1", "1", processes=(1, 1), backups=1)
        candidate = self.box.config()
        owner = next(b["tag"] for b in candidate["routing"]["balancers"] if b["selector"] == [marker])
        individual = next(rule for rule in candidate["routing"]["rules"] if rule.get("balancerTag") == owner)
        self.assertEqual(individual["network"], "tcp")
        self.assertEqual(individual["user"], client["user"])
        self.assertEqual(self.tcp_outbound(candidate, "test.example", email=client["user"][0], ip="geoip:ru"), marker)
        self.assertFalse(geoip_warning.sync_geoip_warning_outbounds(candidate))
        self.menu("4", "2", processes=(1, 1), backups=1)
        client["ip"] = ["192.0.2.1"]
        original = json.dumps(config).encode()
        self.path.write_bytes(original)
        env = self.box.env()
        self.menu("4", "1", "1", error=True)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(self.box.env(), env)

    def test_geoip_warning_refuses_ambiguous_client_prefix_or_fallback(self):
        self.pin_warning()
        self.menu("4", "2", processes=(1, 1), backups=1)
        base = self.path.read_bytes()
        env = self.box.env()
        for ambiguity in ("prefix", "fallback", "strategy"):
            with self.subTest(ambiguity=ambiguity):
                config = json.loads(base)
                balancer = config["routing"]["balancers"][0]
                if ambiguity == "prefix":
                    west = next(item for item in config["outbounds"] if item["tag"] == "cascade-west")
                    config["outbounds"].append({**west, "tag": "cascade-north-extra"})
                elif ambiguity == "fallback":
                    balancer["fallbackTag"] = "direct"
                else:
                    balancer["strategy"] = {"type": "leastPing"}
                original = json.dumps(config).encode()
                self.path.write_bytes(original)
                self.menu("4", "1", "1", error=True)
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(self.box.env(), env)

    def assert_reordered_marker_fields(self, key, first, last):
        marker = self.pin_warning()
        config = self.box.config()

        def fields(current, tag):
            outbound = bypass_config.outbound_by_tag(current, tag)
            return outbound if key == "protocol" else outbound["settings"]["vnext"][0]

        for tag in ("cascade-north", marker):
            item = fields(config, tag)
            item[key] = first
            item[key.title()] = last
        source = fields(config, "cascade-north")
        source[key] = source.pop(key)
        self.path.write_text(json.dumps(config))
        diag = SimpleNamespace(context={"config": self.box.config(), "server_env": self.box.env()})
        self.assertEqual(json_field(fields(diag.context["config"], marker), key), last)
        with self.assertRaisesRegex(RuntimeError, "client warning markers"):
            xray_test_command.check_geoip_warning_routing(diag)
        self.cli("client", "sync-routes", processes=(1, 1), backups=1)
        repaired = self.box.config()
        self.assertEqual(json_field(fields(repaired, marker), key), first)
        expected = {**bypass_config.outbound_by_tag(config, "cascade-north"), "tag": marker}
        self.assertEqual(json.dumps(bypass_config.outbound_by_tag(repaired, marker)), json.dumps(expected))
        diag.context["config"] = repaired
        self.assertIn("enabled for RU", xray_test_command.check_geoip_warning_routing(diag))
        self.cli("client", "sync-routes")

    def test_reordered_marker_fields_nested_port(self):
        self.assert_reordered_marker_fields("port", 443, 8443)

    def test_reordered_marker_fields_protocol(self):
        self.assert_reordered_marker_fields("protocol", "freedom", "blackhole")

    def test_reordered_marker_fields_without_repeats_do_not_restart(self):
        self.pin_warning()
        config = self.box.config()
        source = bypass_config.outbound_by_tag(config, "cascade-north")
        source["protocol"] = source.pop("protocol")
        self.path.write_text(json.dumps(config))
        self.cli("client", "sync-routes")

    def schedule_existing_geoip(self):
        marker = self.pin_warning()
        config = self.box.config()
        geoip.sync_client_markers(config, {}, None)
        self.path.write_text(json.dumps(config))
        with mock.patch("xray_vps_manager.commands.units.sync_units", return_value=[]):
            self.cli("units", "sync")
            with database.session() as conn:
                self.assertFalse(geoip_warning.pending_update(conn))
            with locks.manager_update_lock(purpose="--update v3.3.6"), mock.patch.object(os, "getppid", return_value=os.getpid()):
                self.cli("units", "sync", "--check")
                self.cli("units", "sync", "--no-systemctl")
                with database.session() as conn:
                    self.assertFalse(geoip_warning.pending_update(conn))
                result = self.cli("units", "sync")
                self.assertIn("автоматически", result.stdout)
                self.assertIsNone(blocklist.reconcile_xray_config(periodic=True))
                self.assertEqual(self.box.config(), config)
        return marker

    def test_update_prepares_geoip_once_after_updater_then_route_is_live(self):
        marker = self.schedule_existing_geoip()
        offset = len(self.processes.calls)
        self.assertIsNotNone(blocklist.reconcile_xray_config(periodic=True))
        self.assertIn(marker, self.path.read_text())
        self.assertIsNone(blocklist.reconcile_xray_config(periodic=True))
        with locks.manager_update_lock(purpose="--update v3.3.6"), mock.patch.object(os, "getppid", return_value=os.getpid()):
            self.assertFalse(geoip_warning.schedule_updated_routes())
        self.assert_processes(offset, 1, 1)
        self.live_client_balancers()
        self.cli("client", "route", "alice", "auto", processes=(1, 0), backups=1)

    def test_update_rechecks_geoip_after_torrent_change_before_timer(self):
        marker = self.schedule_existing_geoip()
        blocked = not torrent.is_blocked()
        self.assertTrue(torrent.set_blocked(blocked).changed)
        offset = len(self.processes.calls)
        self.assertIsNotNone(blocklist.reconcile_xray_config(periodic=True))
        self.assertIn(marker, self.path.read_text())
        self.assertEqual(torrent.is_blocked(), blocked)
        self.assertIsNone(blocklist.reconcile_xray_config(periodic=True))
        self.assert_processes(offset, 1, 1)
        self.live_client_balancers()
        self.cli("client", "route", "alice", "auto", processes=(1, 0), backups=1)

    def test_update_respects_geoip_disabled_before_timer(self):
        self.schedule_existing_geoip()
        geoip_warning.disable_region()
        changed = self.path.read_bytes()
        offset = len(self.processes.calls)
        self.assertIsNone(blocklist.reconcile_xray_config(periodic=True))
        self.assertEqual(self.path.read_bytes(), changed)
        self.assertFalse(bypass_config.warning_tags(self.box.config()))
        with database.session() as conn:
            self.assertFalse(geoip_warning.pending_update(conn))
        self.assert_processes(offset, 0, 0)

    def test_update_rejects_config_changed_during_geoip_preparation(self):
        self.schedule_existing_geoip()
        changed = self.path.read_bytes() + b" "
        apply = blocklist.apply_xray_config

        def edit_during_preparation(candidate, **kwargs):
            self.path.write_bytes(changed)
            return apply(candidate, **kwargs)

        offset = len(self.processes.calls)
        with mock.patch.object(blocklist, "apply_xray_config", edit_during_preparation):
            with self.assertRaises(ApplyConfigError):
                blocklist.reconcile_xray_config(periodic=True)
        self.assertEqual(self.path.read_bytes(), changed)
        self.assert_processes(offset, 0, 0)

    def test_update_does_not_loop_restarts_after_geoip_failure(self):
        self.schedule_existing_geoip()
        before = self.path.read_bytes()
        self.processes.script({self.validate_candidate: self.processes.result(1, stderr="invalid")})
        offset = len(self.processes.calls)
        with self.assertRaises(ApplyConfigError):
            blocklist.reconcile_xray_config(periodic=True)
        self.assertIsNone(blocklist.reconcile_xray_config(periodic=True))
        self.assertEqual(self.path.read_bytes(), before)
        self.assert_processes(offset, 1, 0)

    def live_client_balancers(self):
        config = self.box.config()
        aliases = [item["tag"] for item in config["outbounds"]]
        states = {
            b["tag"]: client_route_runtime.BalancerState(
                None, tuple(sorted(tag for tag in aliases if any(tag.startswith(s) for s in b["selector"])))
            ) for b in config["routing"]["balancers"]
        }
        self.enterContext(mock.patch.object(client_route_runtime, "read_balancer", side_effect=states.__getitem__))

        def change(owner, target):
            states[owner] = client_route_runtime.BalancerState(target, states[owner].candidates)
        switch = self.enterContext(mock.patch.object(client_route_runtime, "set_override", side_effect=change))
        return states, switch

    def test_client_route_switches_prepared_geoip_markers_without_restart(self):
        marker = self.pin_warning()
        original = self.box.config()
        states, switch = self.live_client_balancers()
        owner = next(b for b in states if b.startswith("client-route-"))
        regional = next(b for b in states if geoip.client_balancer_region(b))
        self.cli("client", "route", "alice", "north")
        switch.assert_not_called()
        for value, route in (("auto", "cascade-west"), ("north", "cascade-north")):
            with self.subTest(value=value):
                result = self.cli("client", "route", "alice", value, processes=(1, 0), backups=1)
                self.assertIn("without Xray restart", result.stdout)
                expected = geoip.client_warning_tag("RU", route)
                self.assertEqual(states[owner].override, route)
                self.assertEqual(states[regional].override, expected)
                config = self.box.config()
                self.assertEqual(config["outbounds"], original["outbounds"])
                self.assertEqual(config["routing"]["rules"], original["routing"]["rules"])
                self.assertEqual({b["tag"]: b["selector"] for b in config["routing"]["balancers"]
                                  if b["tag"] in (owner, regional)}, {owner: [route], regional: [expected]})
                self.assertFalse(geoip_warning.sync_geoip_warning_outbounds(config))
        self.assertEqual(switch.call_count, 4)
        self.add_bypass()
        self.assertNotIn(marker, self.path.read_text())
        self.cli("client", "route", "alice", "auto", processes=(1, 0), backups=1)
        self.assertEqual(switch.call_count, 5)

    def test_client_marker_partial_api_failure_restores_both_routes_without_restart(self):
        self.pin_warning()
        original = self.path.read_bytes()
        db = clients.load_db_sql()
        states, switch = self.live_client_balancers()
        previous = states.copy()
        change = switch.side_effect

        def fail_second(key, target):
            change(key, target)
            if switch.call_count == 2:
                raise OSError("override failed after RPC")

        switch.side_effect = fail_second
        self.cli("client", "route", "alice", "auto", code=1, processes=(1, 0), backups=1)
        self.assertEqual(switch.call_count, 4)
        self.assertEqual(states, previous)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(clients.load_db_sql(), db)

    def test_client_marker_absent_refuses_without_restart_or_selection(self):
        marker = self.pin_warning()
        config = self.box.config()
        states, switch = self.live_client_balancers()
        db = clients.load_db_sql()
        pool = next(b for b in states if b.startswith("geoip-pool-"))
        states[pool] = client_route_runtime.BalancerState(None, ("cascade-west",))
        original = self.path.read_bytes()
        self.cli("client", "route", "alice", "auto", code=1, processes=(1, 0))
        self.assertEqual(self.path.read_bytes(), original)
        config["outbounds"] = [item for item in config["outbounds"] if item["tag"] != marker]
        self.path.write_text(json.dumps(config))
        for value in ("auto", "north"):
            self.cli("client", "route", "alice", value, code=1)
            self.assertEqual(self.box.config(), config)
        self.assertEqual(clients.load_db_sql(), db)
        switch.assert_not_called()

    def test_geoip_menu_uses_shared_warp_when_a_cascade_is_configured(self):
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

    def test_torrent_menu_and_diagnostics_share_operator_policy(self):
        config = self.box.config()
        rules = config["routing"]["rules"]
        managed = rules.pop(1)
        mixed = {**managed, "protocol": ["bittorrent", "tls"]}
        for filters, menu_text, diagnostic in (
            ({}, "запрещены пользовательским правилом", "blocked by custom"),
            ({"user": ["alice"]}, "есть выборочные ограничения", "selective restrictions"),
            ({"network": "udp"}, "есть выборочные ограничения", "selective restrictions"),
            ({"port": 443}, "есть выборочные ограничения", "selective restrictions"),
        ):
            with self.subTest(filters=filters):
                config["routing"]["rules"] = [*rules, {**mixed, **filters}]
                self.path.write_text(json.dumps(config))
                for action, changes in (("1", 0), ("3", 0), ("2", 1), ("3", 1)):
                    self.menu("3", action, processes=(changes, changes), backups=changes)
                    status = xray_test_command.check_torrent_policy(SimpleNamespace(context={"config": self.box.config()}))
                    if action == "2":
                        self.assertIn("Торренты: запрещены", self.transcript[-1])
                        self.assertEqual(status, "BitTorrent traffic is blocked")
                    else:
                        self.assertEqual(self.box.config(), config)
                        self.assertIn(menu_text, self.transcript[-1])
                        self.assertIn(diagnostic, status)
                        if action == "3":
                            self.assertIn("Пользовательские правила сохранены", self.transcript[-1])
                            self.assertNotIn("Изменения не требуются", self.transcript[-1])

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
