from pathlib import Path
import unittest

from xray_vps_manager.xray import accesslog
from xray_vps_manager.xray.accesslog import AccessEvent, parse_access_line


FIXTURE = Path(__file__).parent / "fixtures" / "access_log" / "xray.log"


class AccessLogTests(unittest.TestCase):
    def test_parser_exposes_parsing_without_access_log_file_operations(self) -> None:
        record = b"2026/10/20 22:21:20 accepted tcp:one.example:443 email: alice\n"
        (offset, event), = accesslog.iter_traffic_events(record, start=10)
        self.assertEqual((offset, event.email), (10 + len(record), "alice"))
        for operation in ("read_traffic_batch", "traffic_archives", "retain_traffic_archive", "seal_traffic_archives"):
            with self.subTest(operation=operation):
                self.assertFalse(hasattr(accesslog, operation))

    def test_parses_xray_access_log(self) -> None:
        contents = FIXTURE.read_text(encoding="utf-8")
        self.assertFalse(contents.endswith("\n"))
        lines = contents.splitlines(keepends=True)
        expected = (
            AccessEvent(
                time="2026/10/20 22:21:20",
                email="alice|created=2025-12-01T10:00:00Z",
                source="203.0.113.10:51000",
                target="tcp:one.example:443",
                status="accepted",
                inbound="vless-reality",
                outbound="direct",
                route_separator="->",
            ),
            AccessEvent(
                time="2026/10/20 22:36:24",
                email="alice|created=2026-03-01T10:00:00Z|connection=trojan-tls",
                source="tcp:[2001:db8::10]:51003",
                target="udp:[2001:db8::53]:53",
                status="accepted",
                inbound="trojan-tls",
                outbound="direct",
                route_separator=">>",
            ),
            AccessEvent(
                time="2026/10/20 22:37:00",
                source="tcp:192.0.2.14:52001",
                target="tcp:two.example:443",
                status="accepted",
                inbound="local",
                outbound="proxy",
                route_separator="==>",
            ),
            AccessEvent(time="2026/10/20 22:38:00", source="tcp:192.0.2.15:52002", status="rejected"),
            AccessEvent(
                time="2026/10/20 22:39:00",
                source="tcp:[2001:db8::11]:52003",
                target="tcp:[2001:db8::44]:443",
                status="accepted",
            ),
            AccessEvent(
                time="2026/10/20 22:40:00",
                source="udp:198.51.100.20:52004",
                target="udp:three.example:53",
                status="accepted",
                outbound="direct",
            ),
            None,
        )
        for line, event in zip(lines, expected, strict=True):
            with self.subTest(line=line):
                self.assertEqual(parse_access_line(line), event)

    def test_accepts_complete_last_line_without_newline(self) -> None:
        line = "2026/10/20 22:21:20 from 192.0.2.14:52001 accepted tcp:one.example:443 email: alice"
        self.assertEqual(parse_access_line(line), parse_access_line(line + "\r\n"))
        self.assertEqual(parse_access_line(line).email, "alice")

    def test_uses_last_bracket_pair_before_email(self) -> None:
        line = (
            "2026/10/20 22:21:20 from 192.0.2.14:52001 accepted tcp:[2001:db8::1]:443 "
            "[old -> other] [local ==> direct] email: alice[dev]"
        )
        event = parse_access_line(line)
        self.assertEqual((event.inbound, event.route_separator, event.outbound), ("local", "==>", "direct"))
        self.assertEqual(event.email, "alice[dev]")

    def test_ignores_ipv6_brackets_in_rejection_reason(self) -> None:
        prefix = "2026/10/20 22:38:00 from tcp:192.0.2.15:52002 rejected tcp:one.example:443"
        reason = "read tcp [2001:db8::2]:443: i/o timeout"
        for route, expected in (
            ("", ("", "", "")),
            (" [local -> blocked]", ("local", "->", "blocked")),
        ):
            with self.subTest(route=route):
                event = parse_access_line(f"{prefix}{route} {reason}")
                self.assertEqual((event.inbound, event.route_separator, event.outbound), expected)

    def test_skips_truncated_transport_prefixes(self) -> None:
        tcp_line, udp_line = FIXTURE.read_text(encoding="utf-8").splitlines()[:2]
        for line, transport in ((tcp_line, "tcp:"), (udp_line, "udp:")):
            target_offset = line.index(" accepted ") + len(" accepted ")
            for length in range(len(transport) + 1):
                with self.subTest(transport=transport, length=length):
                    self.assertIsNone(parse_access_line(line[:target_offset + length]))

    def test_parses_access_line_without_source(self) -> None:
        line = "2026/06/12 08:00:00 accepted tcp:one.example:443 [vless-reality -> geoip-warning-RU]"
        for email in ("", "alice|created=2026-06-12T07:01:00Z"):
            with self.subTest(email=email):
                text = f"{line} email: {email}" if email else line
                self.assertEqual(
                    parse_access_line(text),
                    AccessEvent(
                        time="2026/06/12 08:00:00",
                        email=email,
                        target="tcp:one.example:443",
                        status="accepted",
                        inbound="vless-reality",
                        outbound="geoip-warning-RU",
                        route_separator="->",
                    ),
                )

    def test_keeps_traffic_email_when_body_uses_an_unknown_format(self) -> None:
        line = "2026/10/20 22:21:20.123456 old format email: old email:  alice|connection=example  "
        self.assertEqual(
            parse_access_line(line),
            AccessEvent(time="2026/10/20 22:21:20", email="alice|connection=example"),
        )

    def test_skips_incomplete_and_non_access_lines(self) -> None:
        for line in (
            "",
            "unrelated log message email: alice",
            "2026/10/20 22:21:20 from 192.0.2.14:52001 accep",
            "2026/10/20 22:21:20 from 192.0.2.14:52001 accepted",
            "2026/10/20 22:21:20 from 192.0.2.14:52001 accepted tcp:one.example:",
            "2026/10/20 22:21:20 from 192.0.2.14:52001 accepted udp:[2001:db8::",
            "2026/10/20 22:21:20 from 192.0.2.14:52001 accepted udp:[2001:db8::53",
            "2026/10/20 22:21:20 from 192.0.2.14:52001 accepted tcp:one.example:443 email:",
            "2026/10/20 22:21:20 from 192.0.2.14:52001 accepted tcp:one.example:443 [in -> out] email: ",
        ):
            with self.subTest(line=line):
                self.assertIsNone(parse_access_line(line))
