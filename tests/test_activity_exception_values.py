"""B7.9. Разбор адресов и совместимость с ранее сохранёнными исключениями."""

import unittest
from unittest.mock import patch

from tests.support.sandbox import Sandbox
from tests.test_activity_menu_t7 import VERSION
from tests.test_activity_t7 import LINES, PIPELINE
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.activity import blocklist, exceptions
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity


class DestinationTests(unittest.TestCase):
    def test_invalid_exceptions(self):
        for value in ("*", "?", "*.*", "?_*--.", "example.com:abc", "203.0.113.5:abc", "example.com.",
                      ".example", "a..example", "-a.example", "a-.example", "a_b.example", "a" * 64,
                      ".".join(["a" * 63] * 4), "bad::ip", "[2001:db8::1]:abc", "tcp:example.com:abc",
                      "https://example.com:abc/path", "https://*:abc/path", "https://*.example.com:/path",
                      "tcp:example.com:80:443", "example.com]", "203.0.113.5/33"):
            for fatal in (True, False):
                with self.subTest(value=value, fatal=fatal), self.assertRaises(ValueError):
                    exceptions.classify_exception_value(value, fatal=fatal)

    def test_common_input_forms(self):
        longest = ".".join(["a" * 63] * 3 + ["b" * 61])
        for value, expected, kind in (
            ("[2a02::1]:443", "2a02::1", "ip"),
            ("[2001:DB8::1]", "2001:db8::1", "ip"),
            ("2001:db8::1:443", "2001:db8::1:443", "ip"),
            ("tcp:[2001:db8::1]:443", "2001:db8::1", "ip"),
            ("https://[2001:db8::1]:443/path", "2001:db8::1", "ip"),
            ("203.0.113.5:443", "203.0.113.5", "ip"),
            ("[203.0.113.5]:443", "203.0.113.5", "ip"),
            ("tcp:[203.0.113.5]:443", "203.0.113.5", "ip"),
            ("udp:203.0.113.5:53", "203.0.113.5", "ip"),
            ("tcp:Example.COM:443", "example.com", "domain"),
            (" https://ExAmPle.com:443/path ", "example.com", "domain"),
            (" ExAmPle.COM:443 ", "example.com", "domain"),
            ("a-b.2.example", "a-b.2.example", "domain"),
            ("localhost", "localhost", "domain"),
            (longest, longest, "domain"),
            ("*.Example.COM", "*.example.com", "mask"),
            ("https://*.Example.com:443/path", "*.example.com", "mask"),
            ("?1*", "?1*", "mask"),
        ):
            with self.subTest(value=value):
                self.assertEqual(exceptions.classify_exception_value(value), (expected, kind))
                self.assertEqual(blocklist.classify_block_value(value), (expected, kind))

    def test_ipv6_mask_with_transport_and_port(self):
        for value in ("[2001:*]:443", "tcp:[2001:*]:443", "udp:[2001:*]:53", "tcp:2001:*:443", "udp:2001:*:53"):
            with self.subTest(value=value):
                mask, kind = exceptions.classify_exception_value(value)
                self.assertEqual((mask, kind), ("2001:*", "mask"))
                self.assertTrue(exceptions.exception_matches_host({"kind": kind, "value": mask}, "2001:db8::1"))
        for value in ("tcp:[2001:*]:xyz", "udp:[2001:*]:", "tcp:[2001:*]:80:443",
                      "tcp:*.example.com:80:443", "udp:abc:80:53"):
            with self.assertRaises(ValueError):
                exceptions.classify_exception_value(value)

    def test_blocklist_prefixes_and_address_keys(self):
        for prefix in ("domain:", "FULL:"):
            self.assertEqual(blocklist.classify_block_value(prefix + "Example.com:443"), ("example.com", "domain"))
            with self.assertRaises(ValueError):
                exceptions.classify_exception_value(prefix + "example.com")
        self.assertEqual(blocklist.classify_block_value("203.0.113.5/24"), ("203.0.113.5/24", "cidr"))
        with self.assertRaises(ValueError):
            blocklist.classify_block_value("example.com:abc")

    def test_exact_domain_subdomains_and_masks(self):
        domain = {"kind": "domain", "value": "example.com"}
        mask = {"kind": "mask", "value": "*.example.com"}
        for host, exact, suffix, wildcard in (
            ("EXAMPLE.com:443", True, True, False),
            ("a.example.com", False, True, True),
            ("otherexample.com", False, False, False),
        ):
            with self.subTest(host=host):
                self.assertEqual(exceptions.exception_matches_host(domain, host), exact)
                self.assertEqual(blocklist.block_matches_host(domain, host), suffix)
                self.assertEqual(exceptions.exception_matches_host(mask, host), wildcard)

    def test_networks_and_import(self):
        self.assertEqual(exceptions.classify_exception_value("203.0.113.5/24"), ("203.0.113.0/24", "cidr"))
        self.assertEqual(exceptions.classify_exception_value("2001:DB8::1/64"), ("2001:db8::/64", "cidr"))
        rows = exceptions.load_activity_exceptions_from_dict({"items": [
            "*", "example.com.", "203.0.113.5/24", "203.0.113.128/24", "2001:db8::1/64", "2001:db8::/64",
        ]})["items"]
        self.assertEqual([r["value"] for r in rows], ["203.0.113.0/24", "2001:db8::/64"])
        self.assertTrue(exceptions.exception_matches_host(rows[1], "[2001:db8::2]:443"))


class StoredExceptionTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())

    def cli(self, *args):
        result = self.box.run_cli("activity", *args)
        self.assertEqual((result.exit_code, result.stderr), (0, ""))
        return result.stdout

    def test_equivalent_ipv6_in_reports_candidates_and_block_hits(self):
        long = "2001:0db8:0000:0000:0000:0000:0000:0001"
        short = "2001:db8::1"
        self.cli("detail-mode", "all")
        self.box.paths.access_log.write_bytes(LINES[0].replace(b"one.example", b"[2001:db8::1]"))
        self.cli("sync")
        before = self.box.db_rows(*PIPELINE)
        self.assertIn(short, self.cli("geoip-risks", "7"))
        self.assertIn(short, self.cli("exception-candidates", "7", "--plain"))
        self.cli("exception-add", f"[{long}]:443")
        self.assertIn("No GeoIP risk events", self.cli("geoip-risks", "7"))
        self.assertEqual(self.cli("exception-candidates", "7", "--plain"), "")
        self.assertFalse(exceptions.add_exception(short)["added"])
        self.assertEqual([item["value"] for item in exceptions.exception_items()], [short])
        self.assertEqual(self.box.db_rows(*PIPELINE), before)
        self.assertIn(short, self.cli("block-candidates", "alice", "7", "RU", "--plain"))
        with database.write_session() as connection:
            blocklist.add_block(long, connection=connection)
            hit = blocklist.record_blocked_event_hit(connection, {
                "outbound": "blocked", "client": "alice", "host": short,
            })
        self.assertEqual(hit["value"], long)
        self.assertEqual(blocklist.block_stats_rows()[0]["totalHits"], 1)
        self.assertEqual(self.cli("block-candidates", "alice", "7", "RU", "--plain"), "")

    def test_legacy_ipv6_keys_survive_add_and_snapshot(self):
        for key in ("2001:0db8::1", "2001:db8::1"):
            with database.write_session() as connection:
                activity.upsert_exception(connection, {"value": key, "kind": "ip", "createdAt": "old"})
            before = self.box.db_rows("activity_exceptions")
            self.assertTrue(exceptions.event_exception({"host": "2001:db8::1"}))
            self.assertFalse(exceptions.add_exception("2001:db8::1")["added"])
            exceptions.save_activity_exceptions(exceptions.load_activity_exceptions())
            self.assertEqual(self.box.db_rows("activity_exceptions"), before)

    def test_legacy_lookup_reads_only_values_of_the_requested_kind(self):
        with database.write_session() as connection:
            for key, kind in (("example.com", "domain"), ("203.0.113.5/24", "cidr"), ("2001:0db8::1", "ip")):
                activity.upsert_exception(connection, {"value": key, "kind": kind, "createdAt": "old"})
            self.assertEqual(list(activity.exception_values_for_kind(connection, "cidr")), ["203.0.113.5/24"])
            self.assertEqual(list(activity.exception_values_for_kind(connection, "ip")), ["2001:0db8::1"])
        with patch.object(activity, "list_exceptions", side_effect=AssertionError("Полный список не нужен")):
            self.assertFalse(exceptions.add_exception("203.0.113.0/24")["added"])
            self.assertFalse(exceptions.add_exception("2001:db8::1")["added"])
            self.assertTrue(exceptions.add_exception("203.0.114.5/24")["added"])

    def assert_rejected_without_writes(self, value):
        before = self.box.db_rows("activity_exceptions", "activity_blocklist", "manager_metadata")
        config = self.box.paths.config.read_bytes()
        for args in (("exception-add", value), ("block-add", value, "", "forever", "")):
            with self.subTest(args=args):
                result = self.box.run_cli("activity", *args)
                self.assertEqual((result.exit_code, result.stdout), (1, ""))
                self.assertTrue(result.stderr.startswith("ERROR: "))
                self.assertEqual(self.box.db_rows("activity_exceptions", "activity_blocklist", "manager_metadata"), before)
                self.assertEqual(self.box.paths.config.read_bytes(), config)
                self.assertEqual(self.box.processes.calls, [])

    def test_invalid_url_port_cannot_create_a_global_block(self):
        for value in ("tcp://*:abc", "udp://*:65536", "tcp://*:", "https://*.example.com:abc/"):
            self.assert_rejected_without_writes(value)

    def test_bracketed_ip_with_port_cannot_expand_to_a_network(self):
        for prefix in ("", "tcp:", "udp:"):
            for network in ("203.0.113.5/24", "2001:db8::1/64"):
                value = f"{prefix}[{network}]:443"
                for classify in (exceptions.classify_exception_value, blocklist.classify_block_value):
                    with self.subTest(value=value, classify=classify), self.assertRaises(ValueError):
                        classify(value)
                self.assert_rejected_without_writes(value)
        with runtime(self.box):
            self.cli("exception-add", "[203.0.113.5]:443")
            self.cli("block-add", "[203.0.113.5]:443", "", "forever", "")
        for item in (exceptions.exception_items()[0], blocklist.active_block_items()[0]):
            self.assertEqual((item["value"], item["kind"]), ("203.0.113.5", "ip"))

    def test_invalid_port_on_domain_mask(self):
        for value in ("*.*:xyz", "*.*:abc", "*.example.com:xyz", "*.example.com:", "*.example.com:80:443",
                      "*:a.b", "*:dead.beef", "*:1.2", "*:10.a.*", "*:a.1.2.3", "*:1..2.*"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                exceptions.classify_exception_value(value)
            self.assert_rejected_without_writes(value)
        for value, expected in (("*.example.com:443", "*.example.com"), ("2001:*", "2001:*"),
                                ("::ffff:192.0.2.*", "::ffff:192.0.2.*")):
            self.assertEqual(exceptions.classify_exception_value(value), (expected, "mask"))

    def test_ipv6_mask_can_span_multiple_ipv4_octets(self):
        self.cli("detail-mode", "all")
        self.box.paths.access_log.write_bytes(LINES[0].replace(b"one.example", b"[::ffff:192.0.2.1]"))
        self.cli("sync")
        before = self.box.db_rows(*PIPELINE)
        for mask in ("::ffff:192.0.*", "::ffff:192.*", "::ffff:*.*", "::f*.0.*", "::ffff:192.0.2.?",
                     "::ffff?192.0.2.1", "::ffff:192.0?2.1", ":*192.0.2.1"):
            for value in (mask, f"tcp:[{mask}]:443", f"udp:[{mask}]:53", f"tcp:{mask}:443"):
                with self.subTest(value=value):
                    self.assertEqual(exceptions.classify_exception_value(value), (mask, "mask"))
                    self.assertIn("::ffff:192.0.2.1", self.cli("geoip-risks", "7"))
                    self.cli("exception-add", value)
                    self.assertIn("No GeoIP risk events", self.cli("geoip-risks", "7"))
                    self.cli("exception-delete", mask)
        self.assertEqual(self.box.db_rows(*PIPELINE), before)

    def test_url_port_cannot_supply_mask_literal(self):
        for value in ("https://*.example.com:abc/path", "https://*:abc/path", "https://*:443/path"):
            result = self.box.run_cli("activity", "exception-add", value)
            self.assertEqual((result.exit_code, result.stdout), (1, ""), value)
            self.assertTrue(result.stderr.startswith("ERROR: "))
        self.assertEqual(exceptions.exception_items(), [])
        for value, host in (("https://*.example.com:443/path", "a.example.com"), ("2001:db8::*", "2001:db8::1")):
            result = self.box.run_cli("activity", "exception-add", value)
            self.assertEqual((result.exit_code, result.stderr), (0, ""))
            self.assertEqual(exceptions.event_exception({"host": host})["kind"], "mask")

    def test_legacy_rows_survive_read_add_and_snapshot(self):
        with database.write_session() as connection:
            for value, kind in (("*", "mask"), ("example.com.", "domain"), ("203.0.113.5/24", "cidr")):
                activity.upsert_exception(connection, {
                    "value": value, "kind": kind, "source": "legacy", "createdAt": "original",
                })
        before = self.box.db_rows("activity_exceptions")
        snapshot = exceptions.load_activity_exceptions()
        self.assertTrue(exceptions.event_exception({"host": "other.example"}, snapshot["items"]))
        self.assertFalse(exceptions.add_exception("203.0.113.7/24")["added"])
        exceptions.save_activity_exceptions(snapshot)
        self.assertEqual(self.box.db_rows("activity_exceptions"), before)
        for item in snapshot["items"]:
            self.assertEqual(exceptions.delete_exception(item["value"]), item["value"])
        self.assertEqual(exceptions.exception_items(), [])

    def test_delete_prefers_exact_legacy_key_then_canonical_network(self):
        exceptions.add_exception("203.0.113.0/24")
        with database.write_session() as connection:
            activity.upsert_exception(connection, {"value": "203.0.113.5/24", "kind": "cidr", "createdAt": "old"})
        before = self.box.db_rows("activity_exceptions")
        exceptions.save_activity_exceptions(exceptions.load_activity_exceptions())
        self.assertEqual(self.box.db_rows("activity_exceptions"), before)
        self.assertEqual(exceptions.delete_exception("203.0.113.5/24"), "203.0.113.5/24")
        self.assertEqual(exceptions.delete_exception("203.0.113.9/24"), "203.0.113.0/24")

    def test_delete_requires_unambiguous_legacy_network_or_ipv6(self):
        for kind, first, second, canonical in (
            ("cidr", "203.0.113.5/24", "203.0.113.9/24", "203.0.113.0/24"),
            ("ip", "2001:0db8::1", "2001:db8::01", "2001:db8::1"),
        ):
            with self.subTest(kind=kind):
                with database.write_session() as connection:
                    for key in (first, second):
                        activity.upsert_exception(connection, {"value": key, "kind": kind, "createdAt": "old"})
                before = self.box.db_rows("activity_exceptions")
                result = self.box.run_cli("activity", "exception-delete", canonical)
                self.assertEqual((result.exit_code, result.stdout), (1, ""))
                self.assertIn("exact value", result.stderr)
                self.assertEqual(self.box.db_rows("activity_exceptions"), before)
                self.assertEqual(self.cli("exception-delete", first), f"Deleted activity exception: {first}\n")
                self.assertEqual(self.cli("exception-delete", canonical), f"Deleted activity exception: {second}\n")
                self.assertEqual(exceptions.exception_items(), [])

    def test_canonical_ipv6_takes_precedence_over_legacy_equivalent(self):
        with database.write_session() as connection:
            for key in ("2001:db8::1", "2001:0db8::1"):
                activity.upsert_exception(connection, {"value": key, "kind": "ip", "createdAt": "old"})
        self.assertEqual(exceptions.delete_exception("[2001:db8::01]:443"), "2001:db8::1")
        self.assertEqual([item["value"] for item in exceptions.exception_items()], ["2001:0db8::1"])

    def test_manual_menu_uses_cli_and_recovers_after_rejection(self):
        processes = self.box.processes
        config = self.box.paths.config.read_bytes()

        def launch(argv, **kwargs):
            result = self.box.run_cli("activity", *argv[1:])
            return processes.result(result.exit_code, result.stdout, result.stderr)

        processes.script({VERSION: processes.ok("Xray 26.1.1\n")})
        processes.script_program("xray-activity", launch)
        result = self.box.run_menu(["4", "3", "4", "3", "*", "3", "[2001:db8::1]:443", "0", "0", "0", "0"])
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stderr, "ERROR: Exception mask must contain at least one letter or digit.\n")
        self.assertIn("Added activity exception: 2001:db8::1", result.stdout)
        item, = exceptions.exception_items()
        self.assertEqual((item["value"], item["kind"], item["source"]), ("2001:db8::1", "ip", "manual-menu"))
        self.assertEqual(self.box.paths.config.read_bytes(), config)
        self.assertEqual(blocklist.block_items(), [])
