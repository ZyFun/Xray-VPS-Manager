"""Совокупные регрессии диагностики маршрутов и восстановления WARP для 3.3.4."""

import json
from contextlib import closing, nullcontext
from copy import deepcopy
from pathlib import Path
from unittest import TestCase, mock

from tests.support.route_probe import script_probe, script_xray_state
from tests.support.sandbox import Sandbox
from tests.test_default_outbound import vless_outbound
from tests.test_routing_apply_characterization import curl
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.core import process
from xray_vps_manager.core.errors import ConflictError, ValidationError
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import cascades, settings
from xray_vps_manager.routing import route_test, warp
from xray_vps_manager.xray import bypass as bypass_config, socks, warp as warp_config
from xray_vps_manager.xray.config import probe_balancers, probe_outbounds


PROFILE = Path(__file__).parent / "fixtures/routing/wgcf-profile.conf"
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
STOPPED_REQUIRED = "WireGuard probe requires xray.service to be confirmed stopped"
UNCERTAIN_SERVICE_STATES = (
    {"ActiveState": "active", "SubState": "running", "MainPID": "4321"},
    {"LoadState": "not-found"},
)


def warp_outbound():
    profile = warp_config.parse_wgcf_profile(PROFILE.read_text(), source=PROFILE.name)
    return warp_config.warp_outbound_from_profile(profile)


def route(tag, **conditions):
    return {"type": "field", "outboundTag": tag, **conditions}


def script_direct_trace(box):
    box.processes.script({
        curl(warp_config.VERIFY_SOCKS_PORT, TRACE): box.processes.ok("ip=192.0.2.1\nwarp=off\n"),
    })


class SplitRoutingProbeTests(TestCase):
    def test_warp_upsert_and_remove_use_the_effective_tag(self):
        managed = {**warp_outbound(), "tag": "imported", "Tag": "warp-out"}
        foreign = {"tag": "warp-out", "Tag": "operator-egress", "protocol": "freedom"}
        config = {"outbounds": [{"tag": "direct", "protocol": "freedom"}, foreign, managed]}
        duplicate = {"outbounds": [*config["outbounds"], warp_outbound()]}
        for change in (warp_config.remove_warp_outbound, lambda candidate: warp_config.upsert_warp_outbound(
            candidate, warp_outbound(), keep_order=True,
        )):
            with self.subTest(change=change), self.assertRaisesRegex(ConflictError, "unique outbound"):
                change(duplicate)
        self.assertEqual(len(duplicate["outbounds"]), 4)

        warp_config.upsert_warp_outbound(config, warp_outbound(), keep_order=True)
        self.assertEqual(config["outbounds"][1:], [foreign, warp_outbound()])
        config["outbounds"][2] = managed
        self.assertTrue(warp_config.remove_warp_outbound(config))
        self.assertEqual(config["outbounds"][1:], [foreign])

    def test_warp_remove_refuses_effective_proxy_socket_and_xhttp_links(self):
        for fields in (
            {"proxySettings": {"tag": "warp-out"}, "ProxySettings": {"TransportLayer": True}},
            {"streamSettings": {"sockopt": {"dialerProxy": "warp-out"}}, "StreamSettings": {"Sockopt": {}}},
            {"streamSettings": {"network": "xhttp", "xhttpSettings": {
                "downloadSettings": {"sockopt": {"dialerProxy": "warp-out"}}}},
             "StreamSettings": {"XhttpSettings": {"DownloadSettings": {"Sockopt": {}}}}},
        ):
            with self.subTest(fields=fields):
                config = {
                    "outbounds": [{"tag": "direct", "protocol": "freedom"}, warp_outbound(),
                                  {"tag": "office", "protocol": "freedom", **fields}],
                    "routing": {"rules": [route("office", domain=["office.example"])]},
                }
                with self.assertRaisesRegex(ValidationError, "custom outbound or routing rule"):
                    warp.remove_warp(config, None)

    def test_endpoint_probe_preserves_dns_through_the_single_tested_peer(self):
        for imported in (False, True):
            with self.subTest(imported=imported):
                installed = warp_outbound()
                if imported:
                    settings = installed.pop("settings")
                    peers = settings.pop("peers")
                    settings["Peers"] = [
                        {("Endpoint" if key == "endpoint" else key): value for key, value in peer.items()}
                        for peer in peers
                    ]
                    installed["Settings"] = settings
                original = {
                    "dns": {"tag": "fixture-dns", "servers": ["192.0.2.53"]},
                    "outbounds": [{"tag": "direct", "protocol": "freedom"}, installed],
                    "routing": {
                        "rules": [route("warp-out", inboundTag=["fixture-dns"]), route("warp-out", network="tcp,udp")],
                    },
                }
                before = deepcopy(original)
                candidate = warp_config.endpoint_probe_config(original, warp_outbound(), ["192.0.2.9:2408"], [18081])
                target = candidate["outbounds"][-1]["tag"]
                warp_config.isolate_wireguard_probe(candidate, target)
                self.assertEqual(list(warp_config.routed_wireguard_outbounds(candidate, set())),
                                 [candidate["outbounds"][-1]])
                self.assertEqual(candidate["outbounds"][1], {
                    "tag": "warp-out", "protocol": "freedom", "proxySettings": {"tag": target},
                })
                self.assertEqual(original, before)

    def test_endpoint_probe_leaves_unconfirmed_peer_visible_to_duplicate_guard(self):
        for repeated_fields in (False, True):
            with self.subTest(repeated_fields=repeated_fields):
                installed = warp_outbound()
                if repeated_fields:
                    installed["settings"]["Peers"] = [{"Endpoint": "imported.example:2408"}]
                else:
                    installed["settings"]["peers"][0].pop("endpoint")
                config = {
                    "outbounds": [{"tag": "direct", "protocol": "freedom"}, installed],
                    "dns": {"tag": "fixture-dns", "servers": ["192.0.2.53"]},
                    "routing": {"rules": [route("warp-out", inboundTag=["fixture-dns"])]},
                }
                probe = warp_config.endpoint_probe_config(config, warp_outbound(), ["192.0.2.9:2408"], [18081])
                target = probe["outbounds"][-1]["tag"]
                warp_config.isolate_wireguard_probe(probe, target)
                self.assertEqual(probe["outbounds"][1], installed)
                with Sandbox() as box, mock.patch.object(process, "tcp_port_in_use", return_value=False):
                    script_probe(box)
                    with self.assertRaisesRegex(ValidationError, "multiple outbounds using the same WireGuard peer"):
                        with route_test.probe_config(probe, [f"{target}-socks"], require_unique_wireguard=True):
                            self.fail("An unconfirmed duplicate peer reached the probe.")
                    self.assertEqual(box.processes.probes, [])

    def test_probe_guard_reads_effective_outbound_slots_from_repeated_lists(self):
        direct = {"tag": "direct", "protocol": "freedom"}
        settings = {"secretKey": "synthetic-secret", "peers": [{"publicKey": "synthetic-peer"}]}
        wg = {"tag": "old-warp", "protocol": "wireguard", "settings": settings}
        renamed = {**wg, "tag": "warp-out"}
        freedom = {"tag": "warp-out", "protocol": "freedom", "settings": {"domainStrategy": "AsIs"}}
        base = {"routing": {"rules": [route("warp-out", inboundTag=["fixture-probe"], network="tcp,udp")]}}
        self.assertEqual(probe_outbounds({"outbounds": [direct]}), [direct])
        for last, trailing, expected, guarded in (
            ([{}, {"Tag": "warp-out", "Protocol": None}], {}, [direct, renamed], True),
            ([None, freedom], {}, [direct, freedom], False),
            (None, {}, [], False),
            ([], {}, [], False),
            ([{}], {}, [direct], False),
            ([{}], {"OUTBOUNDS": [None, {"Tag": "warp-out"}]}, [direct, renamed], True),
            ([], {"OUTBOUNDS": [direct, freedom]}, [direct, freedom], False),
        ):
            normalized = {**base, "outbounds": expected}
            wanted = {("synthetic-secret", "synthetic-peer")} if guarded else set()
            self.assertEqual(warp_config.routed_wireguard_identities(normalized, {"fixture-probe"}), wanted)
            for early_key, late_key in (("outbounds", "Outbounds"), ("Outbounds", "outbounds")):
                with self.subTest(early=early_key, last=last, trailing=trailing):
                    split = {**base, early_key: [direct, wg], late_key: last, **trailing}
                    original = deepcopy(split)
                    self.assertEqual(probe_outbounds(split), expected)
                    self.assertEqual(warp_config.routed_wireguard_identities(split, {"fixture-probe"}), wanted)
                    self.assertEqual(split, original)

    def test_probe_guard_preserves_nested_outbound_references_from_repeated_lists(self):
        direct = {"tag": "direct", "protocol": "freedom"}
        wg = {"tag": "warp-out", "protocol": "wireguard", "settings": {
            "secretKey": "synthetic-secret", "peers": [{"publicKey": "synthetic-peer"}],
        }}
        entry = {"tag": "probe-egress", "protocol": "freedom"}
        proxy = {"proxySettings": {"tag": "warp-out"}}
        dialer = {"streamSettings": {"sockopt": {"dialerProxy": "warp-out"}}}
        xhttp = {"streamSettings": {"network": "xhttp", "xhttpSettings": {
            "downloadSettings": {"sockopt": {"dialerProxy": "warp-out"}},
        }}}
        extra_download = {"downloadSettings": {"sockopt": {"dialerProxy": "warp-out"}}}
        extra_with_alias = {"streamSettings": {"network": "xhttp", "xhttpSettings": {
            "extra": {**extra_download, "DownloadSettings": {"Sockopt": {"Mark": 0}}},
        }}}
        base = {"routing": {"rules": [route("probe-egress", inboundTag=["fixture-probe"], network="tcp,udp")]}}
        for first, last, effective, guarded in (
            (proxy, {"ProxySettings": {"TransportLayer": True}}, proxy, True),
            (proxy, {"ProxySettings": None}, {}, False),
            (dialer, {"StreamSettings": {"Sockopt": {"DialerProxy": None}}}, dialer, True),
            (xhttp, {"StreamSettings": {"XhttpSettings": {"Mode": "packet-up"}}}, xhttp, True),
            (xhttp, {"StreamSettings": {"XhttpSettings": {"Extra": {"mode": "packet-up"}}}},
             {"streamSettings": {"network": "xhttp", "xhttpSettings": {"extra": {"mode": "packet-up"}}}}, False),
            (xhttp, {"StreamSettings": {"XhttpSettings": {"Extra": None}}},
             {"streamSettings": {"network": "xhttp", "xhttpSettings": {"extra": {}}}}, False),
            (extra_with_alias, {"Tag": None},
             {"streamSettings": {"network": "xhttp", "xhttpSettings": {"extra": extra_download}}}, True),
        ):
            with self.subTest(first=first, last=last):
                normalized = {**base, "outbounds": [direct, {**entry, **effective}, wg]}
                split = {**base, "outbounds": [direct, {**entry, **first}, wg], "Outbounds": [None, last, None]}
                single = {**base, "outbounds": [direct, {**entry, **first, **last}, wg]}
                wanted = {("synthetic-secret", "synthetic-peer")} if guarded else set()
                self.assertEqual(warp_config.routed_wireguard_identities(normalized, {"fixture-probe"}), wanted)
                for imported in (split, single):
                    original = deepcopy(imported)
                    self.assertEqual(warp_config.routed_wireguard_identities(imported, {"fixture-probe"}), wanted)
                    self.assertEqual(imported, original)

    def assert_background_guard_matches(self, normalized, split, guarded):
        base = {
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "warp-out", "protocol": "wireguard", "settings": {
                    "secretKey": "synthetic-secret", "peers": [{"publicKey": "synthetic-peer"}],
                }},
            ],
            "routing": {"rules": [
                route("warp-out", network="tcp,udp", inboundTag=["fixture-dns", "fixture-server"]),
                route("direct", network="tcp,udp"),
            ]},
        }
        canonical, imported = ({**deepcopy(base), **deepcopy(sections)} for sections in (normalized, split))
        originals = deepcopy((canonical, imported))
        tags = {"fixture-probe"}
        canonical_identities = warp_config.routed_wireguard_identities(canonical, tags)
        self.assertEqual(canonical_identities, {("synthetic-secret", "synthetic-peer")} if guarded else set())
        self.assertEqual(warp_config.routed_wireguard_identities(imported, tags), canonical_identities)
        self.assertEqual((canonical, imported), originals)

    def test_background_guard_reads_dns_tags_and_servers_from_effective_sections(self):
        dns_tag = {"tag": "fixture-dns"}
        servers = [{"address": "https://dns.fixture.invalid/query"}]
        tagged_servers = [{**servers[0], "tag": "fixture-server"}]
        other_servers = [{**servers[0], "tag": "unmatched-server"}]
        replacement_address = "https://replacement.fixture.invalid/query"
        for first, last, dns, guarded in (
            (dns_tag, {"Servers": servers}, {**dns_tag, "servers": servers}, True),
            ({"Servers": servers}, {"Tag": "fixture-dns"}, {**dns_tag, "servers": servers}, True),
            ({**dns_tag, "servers": servers}, {"Tag": None}, {**dns_tag, "servers": servers}, True),
            ({**dns_tag, "servers": servers}, {"Tag": "unused"}, {"tag": "unused", "servers": servers}, False),
            ({**dns_tag, "servers": servers}, {"Tag": ""}, {"tag": "", "servers": servers}, False),
            ({"servers": tagged_servers}, {"Tag": "unmatched-dns"},
             {"tag": "unmatched-dns", "servers": tagged_servers}, True),
            ({"servers": tagged_servers}, {"Servers": other_servers}, {"servers": other_servers}, False),
            ({"servers": tagged_servers}, {"Servers": servers}, {"servers": servers}, False),
            ({"servers": tagged_servers}, {"Servers": [replacement_address]},
             {"servers": [{"address": replacement_address, "tag": "fixture-server"}]}, True),
            ({**dns_tag, "servers": other_servers}, {"Servers": [{**servers[0], "Tag": None}]},
             {**dns_tag, "servers": servers}, True),
            ({"servers": tagged_servers}, {"Servers": None}, {"servers": None}, False),
            ({"servers": tagged_servers}, {"Servers": []}, {"servers": []}, False),
            ({**dns_tag, "servers": servers}, None, None, False),
        ):
            for early, late in (("dns", "DNS"), ("DNS", "dns")):
                with self.subTest(early=early, first=first, last=last):
                    self.assert_background_guard_matches({"dns": dns}, {early: first, late: last}, guarded)

    def test_background_guard_reads_observer_selectors_from_effective_sections(self):
        for name, alias, settings in (
            ("observatory", "Observatory", {"probeURL": "https://probe.fixture.invalid/204"}),
            ("burstObservatory", "BurstObservatory", {
                "pingConfig": {"destination": "https://probe.fixture.invalid/204", "interval": "1m"},
            }),
        ):
            guarded_selector = {"subjectSelector": ["warp-"]}
            for first, last, observer, guarded in (
                (guarded_selector, settings, {**guarded_selector, **settings}, True),
                (settings, guarded_selector, {**settings, **guarded_selector}, True),
                (guarded_selector, {"SubjectSelector": ["direct"]}, {"subjectSelector": ["direct"]}, False),
                (guarded_selector, {"SubjectSelector": [None]}, guarded_selector, True),
                ({"subjectSelector": ["direct"]}, {"SubjectSelector": [None, None]},
                 {"subjectSelector": ["direct", ""]}, True),
                (guarded_selector, {"SubjectSelector": []}, {"subjectSelector": []}, False),
                (guarded_selector, {"SubjectSelector": None}, {"subjectSelector": None}, False),
                (guarded_selector, None, None, False),
            ):
                if name == "burstObservatory" and observer is not None:
                    observer = {**settings, **observer}
                    if "pingConfig" not in first and "pingConfig" not in (last or {}):
                        first = {**settings, **first}
                for early, late in ((name, alias), (alias, name)):
                    with self.subTest(early=early, first=first, last=last):
                        self.assert_background_guard_matches({name: observer}, {early: first, late: last}, guarded)

    def test_ordinary_and_forced_probe_writes_preserve_a_final_routing_reset(self):
        discarded = {"Rules": [route("old-egress", network="tcp,udp")],
                     "Balancers": [{"tag": "old-pool", "selector": ["old-egress"]}],
                     "DomainStrategy": "IPOnDemand", "operatorField": {"value": "old"}}
        base = {"outbounds": [{"tag": "direct", "protocol": "freedom"}], "operator": {"keep": True}}
        for early, last in (("routing", "Routing"), ("Routing", "routing")):
            original = {**base, early: discarded, last: None}
            before = deepcopy(original)
            for mode in ("ordinary", "forced"):
                with self.subTest(early=early, mode=mode):
                    split, normalized = deepcopy(original), {**deepcopy(base), last: None}
                    if mode == "forced":
                        for candidate in (split, normalized):
                            route_test.add_forced_inbound(candidate, "fixture-probe", 18081, "direct")
                        expected_rules = [route("direct", inboundTag=["fixture-probe"])]
                    else:
                        split = warp_config.disabled_probe_config(split)
                        normalized = warp_config.disabled_probe_config(normalized)
                        expected_rules = []
                    self.assertEqual(split, normalized)
                    self.assertEqual(bypass_config.effective_routing_field(split, "rules"), expected_rules)
                    self.assertEqual(split["operator"], base["operator"])
                    self.assertEqual(original, before)

    def test_probe_guard_reads_rules_and_balancers_from_their_effective_sections(self):
        wireguard = {"tag": "warp-out", "protocol": "wireguard", "settings": {
            "secretKey": "fixture", "peers": [{"publicKey": "peer"}],
        }}
        outbounds = [{"tag": "direct", "protocol": "freedom"}, wireguard]
        pool = [{"type": "field", "network": "tcp,udp", "balancerTag": "pool"}]
        direct = [route("direct", network="tcp,udp")]
        wg_pool = [{"tag": "pool", "selector": ["warp-out"]}]
        direct_pool = [{"tag": "pool", "selector": ["direct"]}]

        def inspect_candidate(candidate, tags, *, ready_timeout, check_route):
            check_route(candidate)
            return nullcontext()

        for first, last, rules, balancers, guarded in (
            ({"rules": pool, "balancers": wg_pool}, {"domainStrategy": "AsIs"}, pool, wg_pool, True),
            ({"rules": pool}, {"Balancers": wg_pool}, pool, wg_pool, True),
            ({"balancers": wg_pool}, {"Rules": pool}, pool, wg_pool, True),
            ({"rules": pool, "balancers": wg_pool}, {"Rules": direct}, direct, wg_pool, False),
            ({"rules": pool, "balancers": wg_pool}, {"Balancers": direct_pool}, pool, direct_pool, False),
            ({"rules": pool, "balancers": wg_pool}, {"RULES": []}, [], wg_pool, False),
            ({"rules": pool, "balancers": wg_pool}, {"Balancers": None}, pool, None, False),
            ({"rules": pool, "balancers": wg_pool}, None, None, None, False),
        ):
            normalized = {"outbounds": outbounds, "routing": {"rules": rules, "balancers": balancers}}
            tags = {"fixture-probe"}
            for early_key, late_key in (("routing", "Routing"), ("Routing", "routing")):
                with self.subTest(early_key=early_key, first=first, last=last):
                    split = {"outbounds": outbounds, early_key: first, late_key: last}
                    for field in ("rules", "balancers"):
                        self.assertEqual(bypass_config.effective_routing_field(split, field),
                                         bypass_config.effective_routing_field(normalized, field))
                    self.assertEqual(warp_config.routed_wireguard_identities(split, tags),
                                     warp_config.routed_wireguard_identities(normalized, tags))
                    with (
                        mock.patch.object(route_test, "manager_lock", return_value=nullcontext()),
                        mock.patch.object(route_test, "isolated_probe", side_effect=inspect_candidate),
                        mock.patch.object(route_test, "require_stopped_xray_for_wireguard") as require_stopped,
                    ):
                        with route_test.probe_config(split, tags):
                            pass
                        self.assertEqual(require_stopped.call_count, int(guarded))

    def test_balancer_slots_preserve_only_effective_probe_routes(self):
        pool = {"tag": "pool", "selector": ["warp-out"], "fallbackTag": "direct", "strategy": {"type": "random"}}
        direct = {"tag": "direct", "protocol": "freedom"}
        wg = {"tag": "warp-out", "protocol": "wireguard", "settings": {
            "secretKey": "fixture", "peers": [{"publicKey": "peer"}],
        }}
        rule = {"type": "field", "network": "tcp,udp", "balancerTag": "pool"}
        new_pool = {"tag": "pool", "selector": ["direct"]}
        for early, late, final, expected, wg_first, guarded in (
            ([pool], [{}], {}, [pool], False, True),
            ([pool], [{"Tag": None, "Selector": "direct,unused", "Strategy": None}], {},
             [{**pool, "selector": ["direct", "unused"]}], False, False),
            ([pool], [{"Selector": ["direct", None]}], {}, [{**pool, "selector": ["direct", ""]}], False, True),
            ([pool], [{"Selector": ["direct,warp-out"]}], {}, [{**pool, "selector": ["direct,warp-out"]}], False, False),
            ([pool], [{"selector": "direct", "fallbackTag": "warp-out"}], {"balancers": [{"FallbackTag": None}]},
             [{**pool, "selector": ["direct"], "fallbackTag": "warp-out"}], False, True),
            ([pool], [{"selector": "direct", "FallbackTag": "", "strategy": {"TYPE": "leastPing"}}],
             {"balancers": [{"Strategy": {"Type": None}}]},
             [{**new_pool, "strategy": {"type": "leastPing"}}], True, True),
            ([pool], [{"selector": "direct", "FallbackTag": "", "Strategy": {}}], {},
             [{**new_pool, "strategy": {"type": "random"}}], True, False),
            ([pool], [{"Selector": None}], {}, [{**pool, "selector": []}], False, False),
            ([pool], [None], {"balancers": [new_pool]}, [new_pool], False, False),
            ([pool], [], {"balancers": [new_pool]}, [new_pool], False, False),
            ([pool], None, {"balancers": [new_pool]}, [new_pool], False, False),
            ([new_pool, pool], [{}], {"balancers": [{"Tag": "unused"}, {}]},
             [{**new_pool, "tag": "unused"}, pool], False, True),
        ):
            outbounds = [wg, direct] if wg_first else [direct, wg]
            normal = {"outbounds": outbounds, "routing": {"rules": [rule], "balancers": expected}}
            identities = {("fixture", "peer")} if guarded else set()
            self.assertEqual(warp_config.routed_wireguard_identities(normal, {"probe"}), identities)
            for first, second in (("routing", "Routing"), ("Routing", "routing")):
                with self.subTest(first=first, early=early, late=late, final=final):
                    split = {"outbounds": outbounds, first: {"rules": [rule], "balancers": early},
                             second: {"Balancers": late}, "ROUTING": final}
                    original = deepcopy(split)
                    self.assertEqual(probe_balancers(split), probe_balancers(normal))
                    self.assertEqual(warp_config.routed_wireguard_identities(split, {"probe"}), identities)
                    self.assertEqual(split, original)

        old = {"rules": [rule], "balancers": [pool]}
        reset = {"routing": old, "Routing": None, "ROUTING": {"balancers": [new_pool]}}
        self.assertEqual(probe_balancers(reset), probe_balancers({"routing": {"balancers": [new_pool]}}))
        for final in ({"routing": {"balancers": [None]}}, {"routing": old, "Routing": {"Balancers": [None]}}):
            with self.subTest(final=final), self.assertRaisesRegex(ValidationError, "null balancer"):
                warp_config.routed_wireguard_identities(final, {"probe"})

    def test_endpoint_probe_reserves_effective_selectors_and_fallback_and_edits_effective_rules(self):
        pool = {"tag": "pool", "Selector": ["warp-test-1"], "FallbackTag": "warp-test-2"}
        original = [route("direct", network="tcp,udp")]
        config = {"outbounds": [{"tag": "direct", "protocol": "freedom"}],
                  "routing": {"rules": [route("direct", port=443)], "balancers": [pool]},
                  "Routing": {"Rules": original, "Balancers": [{"Strategy": {"Type": "random"}}]}}
        outbound = {"protocol": "wireguard", "settings": {"peers": [{}]}}

        probe = warp_config.endpoint_probe_config(config, outbound, ["fixture.invalid:443"], [18081])

        self.assertEqual(probe["outbounds"][-1]["tag"], "warp-test-3")
        self.assertEqual(probe["Routing"]["Rules"], [
            route("warp-test-3", inboundTag=["warp-test-3-socks"]), *original,
        ])
        self.assertEqual(probe["routing"], config["routing"])
        self.assertTrue(warp_config.remove_endpoint_probe_artifacts(probe))
        self.assertEqual(probe["Routing"]["Rules"], original)
        self.assertEqual(probe["routing"], config["routing"])
        self.assertFalse(warp_config.remove_endpoint_probe_artifacts(probe))

        for dependency in ({"selector": ["warp-test-1"]}, {"selector": ["direct"], "fallbackTag": "warp-test-1"}):
            with self.subTest(dependency=dependency):
                allocated = warp_config.endpoint_probe_config(
                    {"outbounds": config["outbounds"]}, outbound, ["fixture.invalid:443"], [18081],
                )
                allocated["routing"]["balancers"] = [{"tag": "pool", **dependency}]
                allocated["Routing"] = {"Balancers": [{}]}
                before = deepcopy(allocated)
                self.assertFalse(warp_config.remove_endpoint_probe_artifacts(allocated))
                self.assertEqual(allocated, before)

    def test_endpoint_probe_names_and_cleanup_follow_effective_outbound_references(self):
        direct = {"tag": "direct", "protocol": "freedom"}
        base = {"outbounds": [direct], "inbounds": [], "routing": {"rules": [route("direct", network="tcp,udp")]}}
        outbound = {"protocol": "wireguard", "settings": {"peers": [{}]}}
        args = (outbound, ["fixture.invalid:443"], [18081])
        orphan = warp_config.endpoint_probe_config(base, *args)
        tag = "warp-test-1"
        proxy = {"proxySettings": {"tag": tag}}
        dialer = {"streamSettings": {"sockopt": {"dialerProxy": tag}}}
        xhttp = {"streamSettings": {"network": "xhttp", "xhttpSettings": {
            "downloadSettings": {"sockopt": {"dialerProxy": tag}},
        }}}
        for early, later, normalized, uses_tag in (
            (proxy, {"ProxySettings": {"TransportLayer": True}}, proxy, True),
            (proxy, {"ProxySettings": {"Tag": "direct"}}, {"proxySettings": {"tag": "direct"}}, False),
            (proxy, {"ProxySettings": None}, {}, False),
            (dialer, {"StreamSettings": {"Sockopt": {"DialerProxy": None}}}, dialer, True),
            (dialer, {"StreamSettings": {"Sockopt": {"DialerProxy": ""}}}, {}, False),
            (xhttp, {"StreamSettings": {"XhttpSettings": {"Mode": "packet-up"}}}, xhttp, True),
            (xhttp, {"StreamSettings": {"XhttpSettings": {"Extra": {}}}}, {}, False),
        ):
            for settings in (normalized, {**early, **later}):
                with self.subTest(settings=settings):
                    user = {"tag": "office", "protocol": "freedom", **settings}
                    start = deepcopy(base)
                    start["outbounds"].append(user)
                    before = deepcopy(start)
                    candidate = warp_config.endpoint_probe_config(start, *args)
                    self.assertEqual(candidate["outbounds"][-1]["tag"], "warp-test-2" if uses_tag else tag)
                    self.assertEqual(start, before)

                    installed = deepcopy(orphan)
                    installed["outbounds"].insert(1, deepcopy(user))
                    expected = deepcopy(installed) if uses_tag else before
                    self.assertEqual(warp_config.remove_endpoint_probe_artifacts(installed), not uses_tag)
                    self.assertEqual(installed, expected)
                    self.assertFalse(warp_config.remove_endpoint_probe_artifacts(installed))

    def test_endpoint_probe_keeps_user_objects_with_replaced_tags(self):
        tag = "warp-test-1"
        port = 18081
        endpoint = "fixture.invalid:443"
        outbound = {"protocol": "wireguard", "settings": {
            "secretKey": "synthetic-secret", "peers": [{"publicKey": "synthetic-peer", "endpoint": endpoint}],
        }}
        for fields in (
            {"tag": "office-socks"},
            {"tag": f"{tag}-socks", "Tag": "office-socks"},
            {"tag": f"{tag}-socks", "Tag": "office-socks", "port": port, "Port": 18080},
        ):
            with self.subTest(fields=fields), Sandbox() as box:
                script_probe(box)
                base = {"outbounds": [{"tag": "direct", "protocol": "freedom"},
                                      {"tag": tag, "Tag": "office", "protocol": "freedom"}],
                        "inbounds": [{"port": 18080, "protocol": "socks", **fields}],
                        "routing": {"rules": []}}
                original = deepcopy(base)
                installed = box.paths.config.read_bytes()
                candidate = warp_config.endpoint_probe_config(base, outbound, [endpoint], [port])
                self.assertEqual(candidate["outbounds"][-1]["tag"], tag)
                self.assertEqual(candidate["inbounds"][:-1], base["inbounds"])
                self.assertTrue(warp_config.remove_endpoint_probe_artifacts(candidate))
                self.assertEqual(candidate, base)

                with (
                    mock.patch.object(warp, "ipv4_endpoint_candidates", return_value=[]),
                    mock.patch.object(warp, "endpoint_probe_ports", return_value=iter((port,))),
                    mock.patch.object(warp, "_trace", return_value=("on", "fixture")),
                    mock.patch.object(warp, "_apply_warp_route"),
                    mock.patch.object(process, "tcp_port_in_use", return_value=False),
                    mock.patch.object(process, "tcp_endpoint_open", return_value=True),
                    mock.patch.object(route_test, "require_stopped_xray_for_wireguard") as require_stopped,
                ):
                    selected, _ = warp.apply_endpoint_route(base, outbound, mock.Mock(), required=True, progress=mock.Mock())

                self.assertEqual(selected, endpoint)
                self.assertEqual(box.processes.probes[0]["inbounds"], [socks.inbound(f"{tag}-socks", port, udp=False)])
                require_stopped.assert_called_once_with()
                self.assertEqual(base, original)
                self.assertEqual(box.paths.config.read_bytes(), installed)

    def test_isolated_probe_rejects_duplicate_effective_inbound_tags(self):
        config = {"inbounds": [socks.inbound("probe", 18081), {**socks.inbound("office", 18080), "Tag": "probe"}]}
        original = deepcopy(config)
        with self.assertRaisesRegex(ConflictError, "Temporary SOCKS inbound tag is ambiguous: probe"):
            socks.isolated_config(config, {"probe"}, "/tmp/test-probe-access.log")
        self.assertEqual(config, original)

    def test_endpoint_probe_preserves_noncanonical_inbound_and_outbound_arrays(self):
        base = {"outbounds": [{"tag": "direct", "protocol": "freedom"}]}
        args = ({"protocol": "wireguard", "settings": {"peers": [{}]}}, ["fixture.invalid:443"], [18081])
        orphan = warp_config.endpoint_probe_config(base, *args)
        for field in ("inbounds", "outbounds"):
            alias = field.capitalize()
            for members in ({alias: orphan[field]}, {field: orphan[field], alias: [{}]},
                            {alias: [{}], field: orphan[field]}):
                with self.subTest(field=field, keys=list(members)):
                    imported = {key: deepcopy(value) for key, value in orphan.items() if key != field}
                    imported.update(deepcopy(members))
                    before = deepcopy(imported)
                    self.assertFalse(warp_config.remove_endpoint_probe_artifacts(imported))
                    self.assertEqual(imported, before)
                    with self.assertRaisesRegex(ConflictError, f"single lowercase {field} array"):
                        warp_config.endpoint_probe_config(imported, *args)
                    self.assertEqual(imported, before)


class ReleaseRouteProbeTests(TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        script_probe(self.box)
        script_direct_trace(self.box)
        self.enterContext(mock.patch.object(process, "tcp_port_in_use", return_value=False))
        self.enterContext(mock.patch.object(process, "tcp_endpoint_open", return_value=True))
        self.enterContext(mock.patch("time.sleep"))
        self.baseline = self.box.config()
        self.baseline["outbounds"].append(warp_outbound())

    def assert_probe_result(self, config, *, guard_required):
        self.box.paths.config.write_text(json.dumps(config))
        originals = {
            path: path.read_bytes() for path in (
                self.box.paths.config, self.box.paths.manager_db, self.box.paths.server_env,
            )
        }
        start = len(self.box.processes.calls)
        children = len(self.box.processes.children)

        result = self.box.run_cli("warp", "verify-disabled")

        calls = self.box.processes.calls[start:]
        if guard_required:
            self.assertEqual(result.exit_code, 1)
            self.assertIn(STOPPED_REQUIRED, result.stderr)
            self.assertFalse(any(call[0] == "curl" for call in calls))
        else:
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertIn("OK configured route in temporary Xray does not use WARP", result.stdout)
            self.assertTrue(any(call[0] == "curl" for call in calls))
            self.assertFalse(self.box.processes.probe_paths[-1].parent.exists())
        self.assertEqual(len(self.box.processes.children), children + (0 if guard_required else 1))
        self.assertEqual({path: path.read_bytes() for path in originals}, originals)
        self.box.assert_restarted(0)

    def test_xhttp_download_proxy_requires_stopped_service_in_both_supported_forms(self):
        """SPRINT-16-R02: зависимость WireGuard из загрузочного транспорта xHTTP."""
        config = self.baseline
        cascade = vless_outbound("cascade-download")
        config["outbounds"].append(cascade)
        config["routing"]["rules"].append(route("cascade-download", network="tcp,udp"))
        download = {
            "address": "download.fixture.invalid", "port": 443, "network": "xhttp", "security": "tls",
            "xhttpSettings": {"path": "/download"},
            "sockopt": {"dialerProxy": "warp-out", "DialerProxy": None},
        }
        for nested in (False, True):
            settings = {"mode": "packet-up", "path": "/upload"}
            location = settings.setdefault("extra", {}) if nested else settings
            location["downloadSettings"] = download
            cascade["streamSettings"] = {"network": "xhttp", "xhttpSettings": settings}
            for state in UNCERTAIN_SERVICE_STATES:
                with self.subTest(nested=nested, service=state):
                    script_xray_state(self.box, **state)
                    self.assert_probe_result(config, guard_required=True)

        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        # При наличии extra Xray берёт настройки загрузки из него.
        cascade["streamSettings"]["xhttpSettings"] = {
            "mode": "packet-up", "path": "/upload", "downloadSettings": download,
            "extra": {"downloadSettings": {**download, "sockopt": {"dialerProxy": "direct"}}},
        }
        self.assert_probe_result(config, guard_required=False)

        # Network — указатель Go: null сбрасывает его и выбирается обычный TCP.
        cascade["streamSettings"] = {
            "network": "xhttp", "Network": None,
            "xhttpSettings": {"mode": "packet-up", "path": "/upload", "downloadSettings": download},
        }
        self.assert_probe_result(config, guard_required=False)

    def test_unrelated_inbound_and_rules_after_catchall_leave_probe_available(self):
        """SPRINT-16-R07: чужой вход и затенённое правило не достигают WireGuard."""
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        rules = config["routing"]["rules"]
        rules.extend((
            route("warp-out", inboundTag=["vless-reality"]),
            route("direct", network=["tcp", "udp"], RuleTag="normal-route"),
            route("warp-out", domain=["domain:fixture.invalid"]),
        ))
        self.assert_probe_result(config, guard_required=False)

    def test_tcp_and_udp_rules_consume_only_their_proven_coverage(self):
        """SPRINT-16-R07: отдельные правила могут совместно затенить WireGuard."""
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        baseline_rules = list(config["routing"]["rules"])
        for udp_conditions, guard_required in (
            ({"NeTwOrK": ["UDP"]}, False),
            ({"network": "udp", "Domain": ["domain:conditional.fixture.invalid"]}, True),
            ({"network": "udp", "InboundTag": ["vless-reality"]}, True),
        ):
            with self.subTest(udp_conditions=udp_conditions):
                config["routing"]["rules"] = [
                    *baseline_rules,
                    route("direct", network="tcp"),
                    route("warp-out", network="tcp"),
                    {"Type": "field", "outboundTag": "direct", **udp_conditions},
                    route("warp-out", network="tcp,udp"),
                ]
                self.assert_probe_result(config, guard_required=guard_required)

    def test_full_port_range_hides_wireguard_but_partial_or_unknown_ports_do_not(self):
        """SPRINT-16-R07: только доказанное покрытие портов завершает поиск."""
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        baseline_rules = list(config["routing"]["rules"])
        for filters, guard_required in (
            ({"port": "0-65535"}, False),
            ({"port": "0-65535", "network": None}, False),
            ({"port": "40000-65535,0-39999"}, False),
            ({"Port": "0-32767", "port": "32768-65535"}, False),
            ({"port": "0-32767,32769-65535"}, True),
            ({"port": 443}, True),
            ({"Port": "0-65535", "PORT": None, "port": 443}, True),
            ({"port": "0-65535,env:XRAY_TEST_PROBE_PORT"}, True),
            ({"port": "0-65535", "sourcePort": "0-65535", "LocalPort": "0-65535"}, False),
            ({"port": "0-65535", "SourcePort": "1-65535"}, True),
            ({"port": "0-65535", "localPort": 443}, True),
            ({"port": "0-65535", "Domain": ["domain:conditional.fixture.invalid"]}, True),
        ):
            with self.subTest(filters=filters):
                config["routing"]["rules"] = [
                    *baseline_rules,
                    {"type": "field", "outboundTag": "direct", "network": "tcp,udp", **filters},
                    route("warp-out", network="tcp,udp"),
                ]
                self.assert_probe_result(config, guard_required=guard_required)

    def test_balancer_requires_wireguard_only_when_it_can_use_that_exit(self):
        """SPRINT-16-R07: стабильный выбор скрывает позднее правило и физический default."""
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        wireguard = config["outbounds"].pop()
        wireguard["tag"] = "relay-warp"
        config["outbounds"].insert(0, wireguard)
        config["observatory"] = {"subjectSelector": ["direct"], "probeURL": "https://probe.fixture.invalid/204"}
        routing = config["routing"]
        routing["rules"].extend((
            {"type": "field", "network": "tcp,udp", "balancerTag": "pool"},
            route("relay-warp", network="tcp,udp"),
        ))
        for options, guard_required in (
            ({"selector": ["direct"]}, False),
            ({"Selector": "direct"}, False),
            ({"selector": "direct,unused-", "Strategy": {"Type": "random"}}, False),
            ({"selector": ["direct"], "strategy": {"type": "roundRobin"}}, False),
            ({"selector": ["direct"], "strategy": {"type": "leastPing", "Type": "random"}}, False),
            ({"selector": ["direct"], "strategy": {"type": "random", "Type": "leastPing"}}, True),
            ({"selector": "unused-"}, True),
        ):
            with self.subTest(options=options):
                routing["balancers"] = [{"tag": "pool", **options}]
                self.assert_probe_result(config, guard_required=guard_required)

    def test_balancer_empty_prefix_reaches_wireguard_with_direct_default(self):
        """SPRINT-16-R07: пустой префикс выбирает WireGuard даже при default direct."""
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        config["outbounds"].insert(1, config["outbounds"].pop())
        routing = config["routing"]
        routing["rules"] = [{"type": "field", "network": "tcp,udp", "balancerTag": "pool"}]
        for selector, guard_required in (
            ("direct", False), (["direct"], False),
            ("direct,", True), ("", True), (["direct", ""], True), ([""], True),
        ):
            with self.subTest(selector=selector):
                routing["balancers"] = [{"tag": "pool", "selector": selector}]
                self.assert_probe_result(config, guard_required=guard_required)

    def test_dynamic_balancer_uses_physical_default_without_trying_later_rules(self):
        """SPRINT-16-R07: ошибка выбора не продолжает поиск после совпавшего правила."""
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        routing = config["routing"]
        baseline_rules = list(routing["rules"])
        direct, *named = config["outbounds"]
        named.append(vless_outbound("cascade-probe"))
        config["observatory"] = {"subjectSelector": ["cascade-probe"], "probeURL": "https://probe.fixture.invalid/204"}
        untagged_wireguard = warp_outbound()
        untagged_wireguard.pop("tag")
        for physical, selector, conditions, guard_required in (
            (direct, "cascade-probe", {}, False),
            ({"protocol": "freedom"}, "cascade-probe", {}, False),
            (direct, "unused", {}, False),
            (untagged_wireguard, "cascade-probe", {}, True),
            (direct, "cascade-probe", {"domain": ["domain:fixture.invalid"]}, True),
        ):
            with self.subTest(physical=physical["protocol"], selector=selector, conditions=conditions):
                config["outbounds"] = [physical, *named]
                routing["balancers"] = [{"tag": "pool", "selector": [selector], "strategy": {"type": "leastPing"}}]
                routing["rules"] = [
                    *baseline_rules,
                    {"type": "field", "network": "tcp,udp", "balancerTag": "pool", **conditions},
                    route("warp-out", network="tcp,udp"),
                ]
                self.assert_probe_result(config, guard_required=guard_required)

    def test_unknown_named_outbound_does_not_continue_past_matched_rule(self):
        config = self.baseline
        wireguard = config["outbounds"].pop()
        config["outbounds"].insert(0, wireguard)
        routing = config["routing"]
        routing["rules"] = [
            route("missing", network="tcp,udp"),
            route("warp-out", network="tcp,udp"),
        ]
        self.assertEqual(warp_config.routed_wireguard_identities(config, {warp_config.VERIFY_INBOUND_TAG}), set())
        routing["rules"][0] = {"type": "field", "network": "tcp,udp", "balancerTag": "missing"}
        self.assertEqual(
            warp_config.routed_wireguard_identities(config, {warp_config.VERIFY_INBOUND_TAG}),
            warp_config.wireguard_identities(wireguard),
        )

    def test_null_preserves_strings_without_overriding_the_last_outbound_tag(self):
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        baseline_rules = list(config["routing"]["rules"])
        for fields, guard_required in (
            ({"outboundTag": "warp-out", "OutboundTag": None}, True),
            ({"OutboundTag": None, "outboundTag": "warp-out"}, True),
            ({"outboundTag": "warp-out", "OUTBOUNDTAG": "direct", "OutboundTag": None}, False),
            ({"outboundTag": "direct", "OUTBOUNDTAG": "warp-out", "OutboundTag": None}, True),
            ({
                "outboundTag": "warp-out", "OutboundTag": None,
                "inboundTag": ["vless-reality"], "InboundTag": None,
            }, True),
        ):
            with self.subTest(fields=fields):
                config["routing"]["rules"] = [
                    *baseline_rules, {"type": "field", "network": "tcp,udp", **fields},
                ]
                self.assert_probe_result(config, guard_required=guard_required)

    def test_null_after_wireguard_balancer_and_outbound_strings_keeps_the_route(self):
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        wireguard = config["outbounds"][-1]
        wireguard.update(Tag=None, Protocol=None)
        wireguard["settings"]["SecretKey"] = None
        wireguard["settings"]["peers"][0]["PublicKey"] = None
        config["observatory"] = {"subjectSelector": ["direct"], "probeURL": "https://probe.fixture.invalid/204"}
        config["routing"]["balancers"] = [{
            "tag": "pool", "Tag": None, "selector": ["direct"], "fallbackTag": "warp-out", "FallbackTag": None,
        }]
        config["routing"]["rules"].append({
            "type": "field", "network": "tcp,udp", "balancerTag": "pool", "BalancerTag": None,
        })

        self.assert_probe_result(config, guard_required=True)

    def test_observatory_empty_selector_prefix_includes_wireguard(self):
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        config["routing"]["rules"].append(route("direct", network="tcp,udp"))
        for observer in ("observatory", "burstObservatory"):
            for prefixes, guard_required in ((["direct"], False), (["direct", ""], True)):
                with self.subTest(observer=observer, prefixes=prefixes):
                    settings = {"subjectSelector": prefixes}
                    if observer == "burstObservatory":
                        settings["pingConfig"] = {"destination": "https://probe.fixture.invalid/204", "interval": "1m"}
                    self.assert_probe_result(
                        {**config, observer: settings},
                        guard_required=guard_required,
                    )

    def test_probe_uses_physical_first_outbound_even_when_untagged(self):
        """SPRINT-16-R13: последующий безымянный outbound не подменяет первый."""
        script_xray_state(self.box, **UNCERTAIN_SERVICE_STATES[0])
        config = self.baseline
        named = [item for item in config["outbounds"] if item["tag"] != "warp-out"]
        for tag_fields in ({}, {"tag": ""}):
            wireguard = warp_outbound()
            wireguard.pop("tag")
            wireguard.update(tag_fields)
            freedom = {"protocol": "freedom", **tag_fields}
            for first, last in ((wireguard, freedom), (freedom, wireguard)):
                with self.subTest(tag_fields=tag_fields, first=first["protocol"]):
                    config["outbounds"] = [first, *named, last]
                    self.assert_probe_result(config, guard_required=first is wireguard)

    def test_reentered_loopback_falls_back_to_first_untagged_outbound(self):
        """SPRINT-16-R13: повторный вход использует тот же физический fallback."""
        config = self.baseline
        wireguard = config["outbounds"].pop()
        wireguard.pop("tag")
        config["outbounds"] = [
            wireguard, *config["outbounds"],
            {"tag": "reroute", "protocol": "loopback", "settings": {"inboundTag": "reentered"}},
            {"protocol": "freedom"},
        ]
        config["routing"]["rules"].insert(0, route("reroute", inboundTag=["probe"]))

        self.assertEqual(
            warp_config.routed_wireguard_identities(config, {"probe"}),
            warp_config.wireguard_identities(wireguard),
        )

    def test_reachable_rules_and_background_paths_require_stopped_service(self):
        """SPRINT-16-R07: отсечение чужих входов сохраняет защиту фоновых и транзитивных путей."""
        for source in (
            "rule", "without-api", "balancer", "fallback", "loopback", "imported-loopback",
            "dns", "observatory", "burstObservatory",
        ):
            config = {
                **self.baseline,
                "outbounds": list(self.baseline["outbounds"]),
                "routing": {"rules": [*self.baseline["routing"]["rules"]]},
            }
            routing = config["routing"]
            if source == "rule":
                routing["rules"].append(route("warp-out", domain=["domain:fixture.invalid"]))
            elif source == "without-api":
                routing["rules"].extend((
                    route(config["api"]["tag"], network="tcp,udp"),
                    route("warp-out", network="tcp,udp"),
                ))
            elif source in ("balancer", "fallback"):
                routing["rules"].append({"type": "field", "network": "tcp,udp", "balancerTag": "pool"})
                routing["balancers"] = [{
                    "tag": "pool", "selector": ["warp-"] if source == "balancer" else ["direct"],
                    **({"fallbackTag": "warp-out"} if source == "fallback" else {}),
                }]
            elif source in ("loopback", "imported-loopback"):
                if source == "loopback":
                    transport = {"protocol": "loopback", "settings": {"inboundTag": "reentered"}}
                else:
                    transport = {
                        "Protocol": "loopback", "protocol": None,
                        "Settings": {"InboundTag": "reentered", "inboundTag": None},
                    }
                config["outbounds"].append({"tag": "reroute", **transport})
                routing["rules"].extend((
                    route("warp-out", inboundTag=["reentered"]),
                    route("reroute", network="tcp,udp"),
                ))
            elif source == "dns":
                config["dns"] = {
                    "servers": [{"address": "https://dns.fixture.invalid/query", "tag": "probe-dns", "Tag": None}],
                }
                routing["rules"].append(route("warp-out", inboundTag=["probe-dns"]))
            else:
                config[source] = {"subjectSelector": ["warp-"]}
            routing["rules"].append(route("direct", network="tcp,udp"))

            for state in UNCERTAIN_SERVICE_STATES:
                with self.subTest(source=source, service=state):
                    script_xray_state(self.box, **state)
                    self.assert_probe_result(config, guard_required=True)


class ReleaseWarpRestoreTests(TestCase):
    def test_cli_restores_annotated_global_rule_and_preserves_real_filter(self):
        """SPRINT-16-R05: аннотации Xray не мешают распознать импортированный catch-all."""
        for command in ("disable", "remove"):
            for rule_tag, webhook in (("RuleTag", "Webhook"), ("ruLETAG", "WEBHOOK")):
                with self.subTest(command=command, rule_tag=rule_tag, webhook=webhook), Sandbox() as box, runtime(box):
                    script_direct_trace(box)
                    config = box.config()
                    config["outbounds"].extend((
                        vless_outbound("cascade-main"), vless_outbound("cascade-backup"), warp_outbound(),
                    ))
                    filtered = route(
                        "warp-out" if command == "disable" else "cascade-main",
                        DoMaIn=["domain:private.fixture.invalid"], **{rule_tag: "user-filter"},
                    )
                    managed = route("warp-out", network="tcp,udp", **{
                        rule_tag: "operator-default", webhook: {"url": "https://hook.fixture.invalid/event"},
                    })
                    config["routing"]["rules"].extend((filtered, managed))
                    box.paths.config.write_text(json.dumps(config))
                    with database.write_session() as connection:
                        settings.set_metadata(connection, warp.PREVIOUS_CATCHALL_KEY, json.dumps("cascade-backup"))
                        settings.set_metadata(connection, "release.untouched", "fixture")
                        cascades.save_activation_history(connection, ("cascade-backup", "cascade-main"))
                    before_status = box.db_rows("manager_metadata", "clients")

                    status = box.run_cli("warp", "status")
                    self.assertEqual(status.exit_code, 0, status.stderr)
                    self.assertRegex(status.stdout, r"(?m)^route\s+: enabled$")
                    self.assertEqual(box.db_rows("manager_metadata", "clients"), before_status)

                    result = box.run_cli("warp", command)
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    restored = box.config()
                    operator_rules = [
                        rule for rule in restored["routing"]["rules"]
                        if any(key.casefold() == "ruletag" and value in ("user-filter", "operator-default")
                               for key, value in rule.items())
                    ]
                    self.assertEqual(operator_rules, [
                        filtered, {**managed, "outboundTag": "cascade-backup"},
                    ])
                    self.assertEqual(
                        any(outbound["tag"] == "warp-out" for outbound in restored["outbounds"]),
                        command == "disable",
                    )
                    status = box.run_cli("warp", "status")
                    self.assertEqual(status.exit_code, 0, status.stderr)
                    self.assertIn("disabled (catch-all: cascade-backup)", status.stdout)
                    with closing(database.connect(read_only=True)) as connection:
                        self.assertIsNone(settings.get_metadata_record(connection, warp.PREVIOUS_CATCHALL_KEY))
                        self.assertEqual(cascades.activation_history_tags(cascades.activation_history_record(connection)),
                                         ("cascade-backup", "cascade-main"))
                        self.assertEqual(settings.get_metadata(connection, "release.untouched"), "fixture")
                    box.assert_restarted(1)
