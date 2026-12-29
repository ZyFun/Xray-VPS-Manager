"""Повторные проверки границ маршрутизации, выявленных при сверке шага 6."""

from copy import deepcopy
import json
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_cascade_management import cascade_outbound
from tests.test_routing_apply_compensation import runtime
from tests.test_routing_t6 import CASCADE_LINK, RESTART
from xray_vps_manager.activity import bypass as event_bypass, clients as activity_clients
from xray_vps_manager.xray.accesslog import parse_access_line
from xray_vps_manager.commands import set_bypass, set_cascade
from xray_vps_manager.core import settings
from xray_vps_manager.core.errors import ConfigInvariantError, ManagerError, ValidationError
from xray_vps_manager.routing import bypass, cascade, geoip_warning, torrent
from xray_vps_manager.telegram import notifications
from xray_vps_manager.xray import geoip, invariants
from xray_vps_manager.xray import bypass as markers
from xray_vps_manager.xray import config as xray_config
from xray_vps_manager.xray import torrent as torrent_rules


def add_bypass(box):
    return box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=CASCADE_LINK + "\n")


class RoutingReviewTests(TestCase):
    def test_missing_values_raise_validation_error_before_cli_boundary(self):
        for parse, flag in ((set_bypass.parse_options, "--region"), (set_cascade.parse_add_args, "--country")):
            with self.subTest(flag=flag), self.assertRaisesRegex(ValidationError, flag + " requires value"):
                parse([flag])

    def test_disable_rejects_overlapping_outbounds_before_writing(self):
        with Sandbox() as box, runtime(box):
            config = box.config()
            cascade.configure_cascade(config, cascade_outbound("blue"))
            direct, blue, blocked = config["outbounds"]
            config["outbounds"] = [direct, blocked, blue]
            config["Outbounds"] = [blocked, direct, blue]
            original = json.dumps(config).encode()
            box.paths.config.write_bytes(original)
            self.assertEqual(xray_config.probe_outbounds(config)[0]["tag"], "blocked")
            result = box.run_cli("cascade", "disable")
            self.assertEqual(result.exit_code, 1)
            self.assertNotIn("default direct", result.stdout)
            self.assertIn("outbounds", result.stderr)
            self.assertEqual(box.paths.config.read_bytes(), original)
            box.assert_restarted(0)

    def test_restore_all_initial_strategies_for_warning_and_bypass(self):
        for strategy in ("AsIs", "IPIfNonMatch", "IPOnDemand"):
            for mode in ("warning", "bypass"):
                with self.subTest(strategy=strategy, mode=mode), Sandbox() as box, runtime(box):
                    config = box.config()
                    config["routing"]["domainStrategy"] = strategy
                    box.paths.config.write_text(json.dumps(config))
                    if mode == "warning":
                        geoip_warning.enable_region("RU")
                    else:
                        self.assertEqual(add_bypass(box).exit_code, 0)
                    self.assertEqual(box.env()[markers.GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV], strategy)
                    self.assertEqual(box.config()["routing"]["domainStrategy"], "IPOnDemand")
                    if mode == "warning":
                        geoip_warning.disable_region()
                    else:
                        self.assertEqual(box.run_cli("bypass", "remove", "edge").exit_code, 0)
                    self.assertEqual(box.config()["routing"]["domainStrategy"], strategy)
                    self.assertNotIn(markers.GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV, box.env())

    def test_second_disable_and_disabled_bypass_removal_keep_original_ip_on_demand(self):
        for mode in ("warning", "bypass"):
            with self.subTest(mode=mode), Sandbox() as box, runtime(box):
                config = box.config()
                config["routing"]["domainStrategy"] = "IPOnDemand"
                box.paths.config.write_text(json.dumps(config))
                if mode == "warning":
                    geoip_warning.enable_region("RU")
                    geoip_warning.disable_region()
                else:
                    self.assertEqual(add_bypass(box).exit_code, 0)
                    self.assertEqual(box.run_cli("bypass", "disable", "edge").exit_code, 0)
                self.assertEqual(box.config()["routing"]["domainStrategy"], "IPOnDemand")
                self.assertNotIn(markers.GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV, box.env())
                before = box.paths.config.read_bytes()
                if mode == "warning":
                    geoip_warning.disable_region()
                    self.assertEqual(box.paths.config.read_bytes(), before)
                    box.assert_restarted(2)
                else:
                    self.assertEqual(box.run_cli("bypass", "remove", "edge").exit_code, 0)
                    self.assertNotIn("bypass-edge", [item["tag"] for item in box.config()["outbounds"]])
                self.assertEqual(box.config()["routing"]["domainStrategy"], "IPOnDemand")
                self.assertNotIn(markers.GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV, box.env())

    def test_existing_warning_without_history_keeps_legacy_fallback(self):
        with Sandbox() as box, runtime(box):
            geoip_warning.enable_region("RU")
            settings.update_env({}, remove=[markers.GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV])
            geoip_warning.enable_region("RU")
            geoip_warning.enable_region("DE")
            self.assertNotIn(markers.GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV, box.env())
            geoip_warning.disable_region()
            self.assertEqual(box.config()["routing"]["domainStrategy"], "IPIfNonMatch")

    def test_torrent_preserves_restricted_api_only_without_unconditional_route(self):
        for field, value in (("port", "443"), ("domain", ["domain:operator.example"])):
            for full in (False, True):
                with self.subTest(field=field, full=full), Sandbox() as box, runtime(box):
                    original = box.config()
                    rules = original["routing"]["rules"]
                    rules.remove(torrent_rules.torrent_block_rule())
                    api = rules[0]
                    restricted = {**api, field: value}
                    rules[0] = restricted
                    if full:
                        rules.append(api)
                    box.paths.config.write_text(json.dumps(original))
                    self.assertTrue(torrent.set_blocked(True).changed)
                    installed = box.config()
                    invariants.validate(installed, previous_config=original)
                    expected = [api if full else restricted, torrent_rules.torrent_block_rule()]
                    if full:
                        expected.append(restricted)
                    self.assertEqual(json.dumps(installed["routing"]["rules"][:len(expected)]), json.dumps(expected))
                    self.assertFalse(torrent.set_blocked(True).changed)
                    self.assertEqual(installed, box.config())
                    box.assert_restarted(1)

    def test_torrent_policy_uses_effective_fields_first_match_and_networks(self):
        custom = {"Protocol": ["bittorrent", "tls"], "outboundTag": "direct", "OutboundTag": "blocked"}
        direct = {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
        policy = torrent_rules.TorrentPolicy
        for rules, expected in (
            ([direct, custom], policy.ALLOWED),
            ([{**direct, "user": ["alice"]}, custom], policy.PARTIAL),
            ([custom, direct], policy.CUSTOM),
            ([{**custom, "network": "tcp"}, {**custom, "network": "udp"}], policy.CUSTOM),
            ([{**custom, "protocol": ["tls"]}], policy.ALLOWED),
            ([{**custom, "port": "0-65535"}], policy.CUSTOM),
        ):
            with self.subTest(rules=rules):
                self.assertIs(torrent_rules.policy({"routing": {"rules": rules}}), expected)

    def test_torrent_toggle_preserves_operator_rules_and_order(self):
        for blocked in (True, False):
            with self.subTest(blocked=blocked), Sandbox() as box, runtime(box):
                config = box.config()
                rules = config["routing"]["rules"]
                rules.remove(torrent_rules.torrent_block_rule())
                custom = [
                    {"type": "field", "protocol": ["bittorrent", "tls"], "user": ["alice"], "outboundTag": "blocked"},
                    {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
                    {"type": "field", "protocol": ["bittorrent"], "inboundTag": ["vless-reality"], "outboundTag": "blocked"},
                ]
                rules.extend(deepcopy(custom))
                box.paths.config.write_text(json.dumps(config))
                self.assertFalse(torrent.is_blocked())
                torrent.set_blocked(blocked)
                self.assertEqual(torrent.is_blocked(), blocked)
                self.assertEqual(box.config()["routing"]["rules"][-len(custom):], custom)
                box.assert_restarted(int(blocked))

    def test_warning_must_follow_protection_for_effective_tags_and_fields(self):
        for key, value in (("Protocol", "bittorrent"), ("IP", "geoip:private")):
            for target in (0, 1):
                for repeated in (True, False):
                    with self.subTest(key=key, target=target, repeated=repeated), Sandbox() as box:
                        config = box.config()
                        config["outbounds"].append({"tag": "geoip-warning-RU", "protocol": "freedom"})
                        pair = [{"ip": ["geoip:ru"], "outboundTag": "geoip-warning-RU"},
                                {key: [value], "outboundTag": "blocked"}]
                        rule = pair[target]
                        tag = rule.pop("outboundTag")
                        if repeated:
                            rule["outboundTag"] = "direct"
                        rule["OutboundTag"] = tag
                        rules = config["routing"]["rules"]
                        rules[1:] = pair
                        with self.assertRaisesRegex(ConfigInvariantError, "BitTorrent/private"):
                            invariants.validate(config)
                        rules[1:] = reversed(pair)
                        invariants.validate(config)

    def test_client_marker_keeps_the_region_and_never_becomes_a_bypass_event(self):
        tag = geoip.client_warning_tag("RU", "cascade-blocked-torrent")
        self.assertEqual(markers.region_from_geoip_warning_tag(tag), "RU")
        record = parse_access_line(
            f"2026/10/06 13:00:00 accepted tcp:example.com:443 [vless-reality -> {tag}] email: alice",
            preserve_format=True,
        )
        inbound, outbound = record.inbound, record.outbound
        self.assertEqual((inbound, outbound), ("vless-reality", tag))
        event = {"outbound": outbound}
        self.assertEqual(activity_clients.event_risks(event), ["xray-geoip:RU"])
        self.assertEqual(notifications.geoip_regions(event), ["RU"])
        event["risks"] = activity_clients.event_risks(event)
        source = {"protocol": "vless", "tag": "bypass-edge"}
        config = {"outbounds": [source, {**source, "tag": "geoip-warning-RU"}]}
        routes = {"bypass-edge": {"tag": "bypass-edge", "regionCode": "RU", "enabled": True}}
        self.assertEqual(markers.bypass_event_risk(config, tag, enabled_routes=routes), "")
        self.assertEqual(event_bypass.bypass_tag_for_event(event, config, enabled_routes=routes), "")
        self.assertEqual(event_bypass.append_bypass_risk(event, config, enabled_routes=routes)["risks"],
                         ["xray-geoip:RU"])

    def test_external_write_before_apply_is_preserved(self):
        for module in (geoip_warning, bypass, torrent, cascade):
            with self.subTest(module=module.__name__), Sandbox() as box, runtime(box):
                apply = module.apply_config
                records = box.db_rows("bypass_routes")
                env = box.paths.server_env.read_bytes()

                def interleave(candidate, **kwargs):
                    current = box.config()
                    current["log"]["loglevel"] = "error"
                    box.paths.config.write_text(json.dumps(current))
                    return apply(candidate, **kwargs)

                with mock.patch.object(module, "apply_config", side_effect=interleave) as attempted:
                    if module is cascade:
                        result = box.run_cli("cascade", "add", "blue", stdin=CASCADE_LINK + "\n")
                        self.assertEqual(result.exit_code, 1)
                    elif module is bypass:
                        self.assertEqual(add_bypass(box).exit_code, 1)
                    else:
                        with self.assertRaises(ManagerError):
                            if module is torrent:
                                torrent.set_blocked(False)
                            else:
                                geoip_warning.enable_region("RU")
                    attempted.assert_called_once()
                self.assertEqual(box.config()["log"]["loglevel"], "error")
                self.assertEqual(box.db_rows("bypass_routes"), records)
                self.assertEqual(box.paths.server_env.read_bytes(), env)
                self.assertFalse(list(box.paths.config.parent.glob("config.json.bak.*")))
                box.assert_restarted(0)

    def test_env_conflict_before_install_keeps_external_values(self):
        for when in ("after read", "before rename", "same desired value"):
            with self.subTest(when=when), Sandbox() as box, runtime(box):
                path = box.paths.server_env
                path.write_text("EXTERNAL=before\nOWN=old\n")
                external = "EXTERNAL=during\nOWN=" + ("new" if when == "same desired value" else "old") + "\n"
                capture = settings.env_bytes
                write = settings.write_env
                changed = False

                def interleave():
                    nonlocal changed
                    if not changed:
                        path.write_text(external)
                        changed = True

                def read(*args, **kwargs):
                    data = capture(*args, **kwargs)
                    if when == "after read":
                        interleave()
                    return data

                def prepare(_tmp):
                    if when != "after read":
                        interleave()

                def fail_late(*args, **kwargs):
                    write(*args, **kwargs)
                    if when == "after read":
                        raise OSError("late error")

                with mock.patch.object(settings, "env_bytes", read), \
                     mock.patch.object(settings, "chown_server_env", prepare), \
                     mock.patch.object(settings, "write_env", fail_late):
                    with self.assertRaisesRegex(ManagerError, "server.env"):
                        settings.apply_env_delta({"OWN": "old"}, {"OWN": "new"})
                self.assertEqual(path.read_text(), external)
                self.assertFalse(path.with_suffix(".env.tmp").exists())

    def test_env_restore_refuses_intervening_external_write(self):
        with Sandbox() as box, runtime(box):
            path = box.paths.server_env
            path.write_text("EXTERNAL=before\nOWN=old\n")
            external = "EXTERNAL=later\nOWN=external\n"
            write = settings.write_env

            def fail_late(*args, **kwargs):
                write(*args, **kwargs)
                raise OSError("late error")

            def change_during_restore(tmp):
                if tmp != path.with_suffix(".env.tmp"):
                    path.write_text(external)

            with mock.patch.object(settings, "write_env", fail_late), \
                 mock.patch.object(settings, "chown_server_env", change_during_restore):
                with self.assertRaises(ManagerError):
                    settings.apply_env_delta({"OWN": "old"}, {"OWN": "new"})
            self.assertEqual(path.read_text(), external)

    def test_external_env_change_survives_success_and_late_rollback(self):
        for operation in ("warning", "bypass"):
            for fail in (False, True):
                with self.subTest(operation=operation, fail=fail), Sandbox() as box, runtime(box):
                    path = box.paths.server_env
                    settings.update_env({"EXTERNAL_MARKER": "before"})
                    old = box.env()
                    original = box.paths.config.read_bytes()
                    initial_db = box.db_rows("bypass_routes")
                    write = settings.write_env

                    def restart(*args, **kwargs):
                        path.write_text(path.read_text().replace("EXTERNAL_MARKER=before", "EXTERNAL_MARKER=during"))
                        return box.processes.ok()

                    def after_rename(*args, **kwargs):
                        write(*args, **kwargs)
                        if fail and "SECOND_MARKER" not in box.env():
                            with path.open("a") as stream:
                                stream.write("SECOND_MARKER=later\n")
                            raise OSError("post-rename failure")

                    box.processes.script({RESTART: restart})
                    with mock.patch.object(settings, "write_env", side_effect=after_rename):
                        if operation == "bypass":
                            self.assertEqual(add_bypass(box).exit_code, int(fail))
                        elif fail:
                            with self.assertRaises(ManagerError):
                                geoip_warning.enable_region("RU")
                        else:
                            geoip_warning.enable_region("RU")
                    self.assertEqual(box.env()["EXTERNAL_MARKER"], "during")
                    if fail:
                        self.assertEqual(box.env(), {**old, "EXTERNAL_MARKER": "during", "SECOND_MARKER": "later"})
                        self.assertEqual(box.paths.config.read_bytes(), original)
                        self.assertEqual(box.db_rows("bypass_routes"), initial_db)
                    box.assert_restarted(2 if fail else 1)
