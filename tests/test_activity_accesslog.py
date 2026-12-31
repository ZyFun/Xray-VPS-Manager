"""R7.3 и B7.2. Общие поля Xray при разном отборе строк активности и трафика."""

from datetime import date
import json
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_activity_t7 import PIPELINE
from xray_vps_manager.activity import backfill, geoip as activity_geoip, sync
from xray_vps_manager.activity.clients import activity_event, config_clients
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.traffic import sync as traffic
from xray_vps_manager.xray import accesslog, geoip


TIME = "2026/10/06 14:01:02.345"
CLIENTS = {"alice": {"client": "alice", "connection": "main"}}


class ActivityAccessLogTests(TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())

    def event_for(self, email, clients):
        record = accesslog.parse_access_line(f"{TIME} unknown email: {email}", preserve_format=True)
        return activity_event(record, clients)

    def test_email_precedence_and_legacy_name_boundary(self):
        first = "alice|created=then"
        second = "alice|created=then|connection=other"
        only_tag = "alice|connection=other"
        config = {"inbounds": [
            {"protocol": "vless", "tag": "main", "settings": {"clients": [{"email": first}]}},
            {"protocol": "trojan", "tag": "other", "settings": {"users": [{"email": second}]}},
        ]}
        clients = config_clients(config, {})
        for email, connection in ((first, "main"), (second, "other"), ("alice", "main"),
                                  ("alice|created=later", "main")):
            with self.subTest(email=email):
                event = self.event_for(email, clients)
                self.assertEqual((event["client"], event["connection"]), ("alice", connection))
        self.assertIsNone(self.event_for(only_tag, clients))
        db = {"clients": {"alice": {"connection": "third", "client": {"email": only_tag}}}}
        clients = config_clients(config, db)
        event = self.event_for(only_tag, clients)
        self.assertEqual((event["client"], event["connection"]), ("alice", "third"))
        self.assertIsNone(self.event_for("missing", clients))

    def test_source_with_and_without_from(self):
        """B7.2 исправляет XR-REV-005. Префикс from больше не скрывает адрес."""
        address = "192.0.2.1:1000"
        tag = geoip.client_warning_tag("DE", "direct")
        for prefix in ("from ", ""):
            line = f"{TIME} {prefix}{address} accepted tcp:host.example:25 [in -> {tag}] email: alice"
            self.assertEqual(accesslog.parse_access_line(line).source, address)
            self.assertEqual(activity_event(accesslog.parse_access_line(line, preserve_format=True), CLIENTS), {
                "time": "2026-10-06T11:01:02Z", "email": "alice", "client": "alice", "connection": "main",
                "source": address, "status": "accepted", "network": "tcp", "target": "tcp:host.example:25",
                "host": "host.example", "port": "25", "inbound": "in", "outbound": tag,
                "risks": ["smtp", "xray-geoip:DE"],
            })

    def test_activity_fields_and_traffic_filter(self):
        """B7.2 исправляет теги и источник, сохраняя расширенный формат активности."""
        for text, email, source, status, target, inbound, outbound in (
            (" unknown email: alice", "alice", "", "", "", "", ""),
            ("  udp:x:53 [solo] email: alice", "alice", "", "", "udp:x:53", "", "solo"),
            ("\taccepted tcp:x:1 email: alice", "", "", "accepted", "tcp:x:1", "", ""),
            (" accepted tcp:x:1\temail: alice", "", "", "accepted", "tcp:x:1", "", ""),
            (" accepted tcp:x:1 email:\talice", "", "", "accepted", "tcp:x:1", "", ""),
            (" from tcp:[2001:db8::1]:1 rejected  udp:x:2 [in -> blocked] reason email: alice",
             "alice", "tcp:[2001:db8::1]:1", "rejected", "udp:x:2", "in", "blocked"),
            ("\tfrom\tudp:[2001:db8::1]:1 accepted\tudp:x:2 [in ==> blocked]\temail:\talice",
             "", "udp:[2001:db8::1]:1", "accepted", "udp:x:2", "in", "blocked"),
            (" accepted tcp:x:1 [in >> direct] read tcp [2001:db8::2]:443: timeout email: alice",
             "alice", "", "accepted", "tcp:x:1", "in", "direct"),
            (" from\tx:1 rejected\tudp:x:2 [a->blocked] email:  alice",
             "alice", "x:1", "rejected", "udp:x:2", "a", "blocked"),
            (" tcp:s:1 accepted   udp:x:2 [a  >>   b] email: alice",
             "alice", "tcp:s:1", "accepted", "udp:x:2", "a", "b"),
            (" accepted tcp:x:1 [a ==> b] [c -> d] email: alice",
             "alice", "", "accepted", "tcp:x:1", "c", "d"),
            (" accepted tcp:x:1 [a->b->blocked] email: alice",
             "alice", "", "accepted", "tcp:x:1", "a", "blocked"),
        ):
            with self.subTest(text=text):
                line = TIME + text
                event = activity_event(accesslog.parse_access_line(line, preserve_format=True), CLIENTS)
                self.assertEqual([ev.email for _, ev in accesslog.iter_traffic_events(line.encode())],
                                 [email] if email else [])
                self.assertEqual((event["source"], event["status"], event["target"],
                                  event["inbound"], event["outbound"]),
                                 (source, status, target, inbound, outbound))
                self.assertEqual(event.get("risks", []), ["blocked"] if outbound == "blocked" else [])
        for email in ("", " ", "  ", "guest email: alice"):
            line = f"{TIME} accepted tcp:x:1 email: {email}"
            self.assertIsNone(activity_event(accesslog.parse_access_line(line, preserve_format=True), CLIENTS))
            self.assertEqual([ev.email for _, ev in accesslog.iter_traffic_events(line.encode())],
                             ["alice"] if "guest" in email else [])

    def test_email_marker_at_start_of_body(self):
        record = accesslog.parse_access_line(f"{TIME}  email: unknown email: alice", preserve_format=True)
        self.assertEqual(activity_event(record, CLIENTS)["source"], "email:")
        self.assertEqual(record.email, "alice")

    def test_geoip_search_order(self):
        files = self.box.paths.geoip_files
        self.assertEqual([str(path.relative_to(self.box.root)) for path in files], [
            "usr/local/share/xray/geoip.dat", "usr/share/xray/geoip.dat",
            "usr/local/share/v2ray/geoip.dat", "usr/share/v2ray/geoip.dat",
        ])
        self.assertIsNone(activity_geoip.geoip_path())
        for path in reversed(files):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            self.assertEqual(activity_geoip.geoip_path(), path)

    def test_sync_parses_each_complete_line_once_even_for_unknown_clients(self):
        config = self.box.config()
        items = config["inbounds"][1]["settings"]["clients"]
        items.append({"email": "guest"})
        self.box.paths.config.write_text(json.dumps(config))
        lines = [f"{TIME} unknown email: {name}\n" for name in ("guest", "missing", "alice")]
        self.box.paths.access_log.write_text("".join(lines) + "начало")
        messages = []
        with mock.patch.object(sync, "parse_access_line", wraps=accesslog.parse_access_line) as parse:
            self.assertEqual(sync.sync_activity(messages.append), 0)
        self.assertEqual(parse.call_count, len(lines))
        self.assertIn("1 parsed", messages[-1])
        self.assertIn("2 skipped", messages[-1])
        self.assertEqual(sum("missing from SQLite: guest" in msg for msg in messages), 1)

    def test_sync_backfill_and_traffic_share_input_and_byte_offsets(self):
        path = self.box.paths.access_log
        self.assertEqual(self.box.run_cli("activity", "detail-mode", "all").exit_code, 0)
        prefix = (
            f"{TIME} accepted tcp:пример.example:443 [in -> blocked] email: alice\r\n"
            f"{TIME} udp:x:53 [solo] email:\talice\n"
            f"{TIME} unknown email: guest\n"
        ).encode()
        tail = f"{TIME} unknown email: alice".encode()
        path.write_bytes(prefix + tail)
        db = {}
        before = None
        for append, expected, new in ((b"", len(prefix), 2), (b"", len(prefix), 0),
                                      (b"\n", len(prefix + tail) + 1, 1), (b"", len(prefix + tail) + 1, 0)):
            with path.open("ab") as stream:
                stream.write(append)
            messages = []
            self.assertEqual(sync.sync_activity(messages.append), 0)
            self.assertIn(f"{new} parsed, {new} detailed, {new} counter updates", messages[-1])
            result = traffic.sync_access_log(db, {("alice", "main"): "alice"}, "2026-10-06T12:00:00Z")
            self.assertEqual(result.seen, {("alice", "main")} if new else set())
            self.assertEqual(db["accessLog"]["offset"], expected)
            with database.session() as connection:
                self.assertEqual(sqlite_activity.get_access_log_state(connection)["offset"], expected)
            state = self.box.db_rows(*PIPELINE)
            if not new:
                self.assertEqual(state, before)
            before = state
        day = date(2026, 10, 6)
        stats = backfill.run_backfill(sync.known_clients(), client_name="all", start=day, end=day)
        self.assertEqual((stats["parsedEvents"], stats["matched"], stats["duplicates"]), (3, 3, 3))
