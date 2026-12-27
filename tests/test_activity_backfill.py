"""B7.2. Сопоставление событий при повторном чтении архива разных версий."""

import gzip
import json
import sqlite3
from datetime import date
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_activity_t7 import DAY, LOGS, PIPELINE
from xray_vps_manager.activity import backfill, blocklist, reports, sync
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity, activity_blocklist
from xray_vps_manager.xray import accesslog


A = "tcp:192.0.2.10:51001"
B = "tcp:192.0.2.10:51002"
C = "tcp:192.0.2.10:51003"
TARGET = "tcp:site.example:443"


def line(source, outbound, target=TARGET):
    prefix = f"from {source} " if source else ""
    route = f" [in >> {outbound}]" if outbound else ""
    return f"2026/10/06 14:01:02.123456 {prefix}accepted {target}{route} email: alice\n"


class ActivityBackfillTests(TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.path = self.box.paths.access_log

    def archive(self, *lines):
        with gzip.open(self.path.with_suffix(".log.1.gz"), "wt", encoding="utf-8") as handle:
            handle.writelines(lines)

    def seed(self, *pairs):
        with database.write_session() as conn:
            conn.executemany("""
                INSERT INTO activity_events(event_time, client_name, target, source, outbound, inbound)
                VALUES ('2026-10-06T11:01:02Z', 'alice', ?, ?, ?, 'old')
            """, [(TARGET, *pair) for pair in pairs])

    def rows(self):
        with database.session() as conn:
            return [tuple(row) for row in conn.execute(
                "SELECT source, outbound, inbound, raw_json FROM activity_events ORDER BY id"
            )]

    def run_cli(self, *, apply, inserted, duplicates):
        mode = ("--apply", "--yes") if apply else ("--dry-run",)
        result = self.box.run_cli("activity", "backfill", "all", DAY, DAY, *mode)
        self.assertEqual(result.exit_code, 0, result)
        self.assertIn(f"Inserted events: {inserted}\n", result.stdout)
        self.assertIn(f"Duplicates: {duplicates}\n", result.stdout)

    def check_import(self, duplicates, added):
        old = self.rows()
        pipeline = self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata")
        self.run_cli(apply=False, inserted=0, duplicates=duplicates)
        self.assertEqual(self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata"), pipeline)
        self.run_cli(apply=True, inserted=len(added), duplicates=duplicates)
        actual = self.rows()
        self.assertEqual(actual[:len(old)], old)
        self.assertEqual([pair[:2] for pair in actual[len(old):]], added)
        self.run_cli(apply=True, inserted=0, duplicates=duplicates + len(added))
        self.assertEqual(self.rows(), actual)

    def test_one_legacy_row_covers_only_first_compatible_archive_event(self):
        self.seed((None, ""))
        self.archive(line(A, "direct"), line(B, "direct"), line(B, "blocked"))
        self.check_import(1, [(B, "direct"), (B, "blocked")])

    def test_legacy_tab_after_from_does_not_duplicate_event_or_risk(self):
        # До B7.2 первым словом считалось всё до буквального пробела.
        with database.write_session() as conn:
            activity.add_event(conn, {
                "time": "2026-10-06T11:01:02Z", "client": "alice", "target": TARGET,
                "source": f"from\t{A}", "outbound": "blocked", "risks": ["blocked"],
            })
        self.archive(line(B, "blocked"), line(A, "blocked").replace("from ", "from\t"))
        self.check_import(1, [(B, "blocked")])
        with database.session() as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM activity_event_risks WHERE risk = 'blocked'"
            ).fetchone()[0], 2)

    def test_legacy_tab_separated_source_includes_following_fields(self):
        plain = "192.0.2.10:51002"
        self.seed((f"from\t{A}\taccepted\t{TARGET}", "blocked"), (f"{plain}\trejected", "blocked"))
        self.archive(
            f"2026/10/06 14:01:02 from\t{A}\taccepted\t{TARGET} [in -> blocked] email: alice\n",
            f"2026/10/06 14:01:02 {plain}\trejected {TARGET} [in -> blocked] email: alice\n",
            line(C, "blocked"),
        )
        self.check_import(2, [(C, "blocked")])

    def test_legacy_source_includes_start_of_route_without_status_or_target(self):
        source = "192.0.2.10:51001"
        other = "192.0.2.10:51002"
        with database.write_session() as conn:
            # Поля строки, сохранённой до B7.2, включая начало тега в source.
            activity.add_event(conn, {
                "time": "2026-10-06T11:01:02Z", "client": "alice", "target": "",
                "source": f"{source}\t[in", "status": "", "inbound": "in", "outbound": "blocked",
                "risks": ["blocked"],
            })
        original = f"2026/10/06 14:01:02 {source}\t[in -> blocked] email: alice\n"
        self.archive(original)
        before = self.box.db_rows("activity_event_risks")
        self.check_import(1, [])
        self.assertEqual(self.box.db_rows("activity_event_risks"), before)
        self.path.write_text(original.replace(source, other))
        self.check_import(1, [(other, "blocked")])
        with database.session() as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM activity_event_risks WHERE risk = 'blocked'"
            ).fetchone()[0], 2)

    def test_lone_network_address_after_from_is_source_even_with_tabs(self):
        with database.write_session() as conn:
            activity.add_event(conn, {
                "time": "2026-10-06T11:01:02Z", "client": "alice", "target": A,
                "source": f"from\t{A}\t[in", "inbound": "in", "outbound": "blocked", "risks": ["blocked"],
            })
        original = f"2026/10/06 14:01:02 from\t{A}\t[in -> blocked] email: alice\n"
        self.archive(original, original.replace(A, B))
        self.check_import(1, [(B, "blocked")])
        self.assertEqual(json.loads(self.rows()[-1][-1])["target"], "")

    def test_old_source_with_tab_and_target_without_status(self):
        plain = "192.0.2.10:51001"
        other = "192.0.2.10:51002"
        self.seed((f"{plain}\t{TARGET}", "blocked"))
        self.archive(*(f"2026/10/06 14:01:02 {src}\t{TARGET} [in -> blocked] email: alice\n"
                       for src in (other, plain)))
        self.check_import(1, [(other, "blocked")])

    def test_exact_match_in_later_file_reserves_partial_row(self):
        self.seed(("", "direct"), (B, None), (C, "direct"))
        self.path.write_text(line(A, "direct") + line(B, "blocked"))
        self.archive(line("", "direct"), line(B, ""), line(C, "direct"))
        self.check_import(3, [(A, "direct"), (B, "blocked")])

    def test_from_without_status_preserves_both_addresses_and_route(self):
        addresses = [(A, "udp:dst.example:53"), ("tcp:[2001:db8::1]:1", "udp:[2001:db8::2]:53")]
        lines = [f"2026/10/06 14:01:02 from {src} {dst} [in -> blocked] email: alice\n"
                 for src, dst in addresses]
        self.archive(*lines)
        self.check_import(0, [(src, "blocked") for src, _ in addresses])
        self.path.write_text("".join(lines))
        with database.write_session() as conn:
            activity.set_detail_mode(conn, "all")
        self.assertEqual(sync.sync_activity(lambda _: None), 0)
        events = [json.loads(row[-1]) for row in self.rows()]
        self.assertEqual([(e["source"], e["target"], e["status"], e["inbound"], e["outbound"], e["risks"])
                          for e in events], [(src, dst, "", "in", "blocked", ["blocked"]) for src, dst in addresses] * 2)

    def test_old_source_as_target_is_not_reused_for_two_events(self):
        ipv6 = "tcp:[2001:db8::1]:1"
        with database.write_session() as conn:
            for target, inbound, outbound in ((A, "in", "blocked"), (B, "in", "blocked"), (ipv6, "2001:db8::1", "")):
                activity.add_event(conn, {
                    "time": "2026-10-06T11:01:02Z", "client": "alice", "target": target,
                    "source": "", "status": "", "inbound": inbound, "outbound": outbound,
                })
        self.archive(*(f"2026/10/06 14:01:02 from {src} udp:[2001:db8::2]:53 [in -> blocked] email: alice\n"
                       if src == ipv6 else f"2026/10/06 14:01:02 from {src} {TARGET} [in -> blocked] email: alice\n"
                       for src in (A, B, ipv6)),
                     line("", "blocked", target=B))
        # B зарезервирован как точная цель последней строки.
        self.check_import(3, [(B, "blocked")])
        self.assertEqual(json.loads(self.rows()[-1][-1])["target"], TARGET)

    def test_previous_target_keeps_raw_whitespace_inside_route(self):
        # До B7.2 при отсутствии статуса целью становился первый адрес,
        # а целый блок без -> сохранялся во входном теге вместе с табуляцией.
        cases = ((A, "in\t>>\tblocked"), (B, "in\t==>\tblocked"), (C, "in >> blocked"))
        with database.write_session() as conn:
            for target, inbound in cases:
                activity.add_event(conn, {
                    "time": "2026-10-06T11:01:02Z", "client": "alice", "target": target,
                    "source": "", "status": "", "inbound": inbound, "outbound": "",
                })
        self.archive(
            f"2026/10/06 14:01:02 from {A} {TARGET} [in\t>>\tblocked] email: alice\n",
            f"2026/10/06 14:01:02 from  {B}\t{TARGET} [in\t==>\tblocked]\treason email: alice\n",
            f"2026/10/06 14:01:02 from {C} {TARGET} [in\t>>\tblocked] email: alice\n",
        )
        # У C старый вход со стандартными пробелами относится к другой строке.
        self.check_import(2, [(C, "blocked")])
        self.assertEqual(json.loads(self.rows()[-1][-1])["risks"], ["blocked"])

    def test_two_network_addresses_without_from_or_status_keep_geoip(self):
        text = f"2026/10/06 14:01:02 {A} {TARGET} [in -> geoip-warning-DE] email: alice\n"
        with database.write_session() as conn:
            activity.add_event(conn, {
                "time": "2026-10-06T11:01:02Z", "client": "alice", "target": A, "source": "",
                "status": "", "inbound": "in", "outbound": "geoip-warning-DE", "risks": ["xray-geoip:DE"],
            })
            activity.set_detail_mode(conn, "all")
        self.archive(text)
        self.check_import(1, [])
        self.path.write_text(text)
        self.assertEqual(sync.sync_activity(lambda _: None), 0)
        event = json.loads(self.rows()[-1][-1])
        self.assertEqual((event["source"], event["target"], event["inbound"], event["outbound"], event["risks"]),
                         (A, TARGET, "in", "geoip-warning-DE", ["xray-geoip:DE"]))

    def test_known_fields_must_agree_and_archive_copies_do_not_multiply_events(self):
        self.seed((None, "blocked"), (A, ""), (C, "direct"))
        self.path.write_text(line(B, "direct"))
        self.archive(line(B, "direct"), line(B, "blocked"), line(A, "direct"), line(C, "blocked"))
        self.check_import(3, [(B, "direct"), (C, "blocked")])

    def test_only_actual_first_route_matches_old_history(self):
        with database.write_session() as conn:
            for source, inbound in (("", "old"), (B, "old"), ("", "different")):
                activity.add_event(conn, {
                    "time": "2026-10-06T11:01:02Z", "client": "alice", "target": TARGET,
                    "source": source, "status": "accepted", "inbound": inbound, "outbound": "other",
                })
        first = line(A, "direct").replace("[in >>", "[old -> other] [local ==>")
        # Точная копия первого события в другом формате прочитана раньше.
        self.path.write_text(line(A, "direct"))
        self.archive(first, first.replace(A, B), first.replace(A, C))
        self.check_import(2, [(B, "direct"), (C, "direct")])
        for row in self.rows()[3:]:
            self.assertEqual(row[2], "local")
            self.assertNotIn("previous", row[3])

    def test_first_route_cannot_take_a_later_exact_match(self):
        with database.write_session() as conn:
            activity.add_event(conn, {
                "time": "2026-10-06T11:01:02Z", "client": "alice", "target": TARGET,
                "source": "", "status": "accepted", "inbound": "old", "outbound": "other",
            })
        self.archive(line(A, "direct").replace("[in >>", "[old -> other] [local ==>"), line("", "other"))
        self.check_import(1, [(A, "direct")])

    def test_bare_ipv6_precedes_first_route_in_legacy_history(self):
        source = "192.0.2.10:51001"
        lines = []
        with database.write_session() as conn:
            for i, (old_in, old_out) in enumerate((("old", "other"), ("2001:db8::2", ""))):
                activity.add_event(conn, {
                    "time": f"2026-10-06T11:01:0{i}Z", "client": "alice", "target": "",
                    "source": source, "status": "", "inbound": old_in, "outbound": old_out,
                })
                lines.append(f"2026/10/06 14:01:0{i} {source} accepted [2001:db8::2]:443 "
                             "[old -> other] [in ==> direct] email: alice\n")
        self.archive(*lines)
        # Только вторая строка могла дать сохранённую запись на старой версии.
        self.check_import(1, [(source, "direct")])
        self.assertEqual(json.loads(self.rows()[-1][-1])["time"], "2026-10-06T11:01:00Z")

    def test_overlapping_partial_matches_do_not_create_a_duplicate(self):
        self.seed((A, None), ("", "direct"))
        self.archive(line(A, "direct"), line(A, "blocked"), line(B, "direct"))
        self.check_import(2, [(B, "direct")])

    def test_multiple_legacy_rows_can_cover_different_sources(self):
        self.seed((None, None), ("", ""), (C, "blocked"))
        self.archive(line(A, "direct"), line(B, "direct"), line(C, "blocked"))
        self.check_import(3, [])

    def test_new_empty_field_cannot_override_known_history(self):
        self.seed((A, "direct"))
        self.archive(line("", "direct"), line(A, ""), line(A, "direct"))
        self.check_import(1, [("", "direct"), (A, "")])

    def test_failed_apply_rolls_back_insertions_and_risks(self):
        self.seed((A, "direct"))
        self.archive(line(A, "direct"), line(B, "blocked"), line(C, "direct"))
        before = self.box.db_rows(*PIPELINE)
        with database.write_session() as conn:
            conn.execute("""
                CREATE TRIGGER fail_last BEFORE INSERT ON activity_events
                WHEN NEW.outbound = 'direct' BEGIN SELECT RAISE(ABORT, 'last event'); END
            """)
        day = date.fromisoformat(DAY)
        with self.assertRaisesRegex(StateError, "Activity backfill failed: last event") as error:
            backfill.run_backfill(sync.known_clients(), client_name="all", start=day, end=day, apply=True)
        self.assertIsInstance(error.exception.__cause__, sqlite3.IntegrityError)
        self.assertEqual(self.box.db_rows(*PIPELINE), before)
        with database.write_session() as conn:
            conn.execute("DROP TRIGGER fail_last")
        self.check_import(1, [(B, "blocked"), (C, "direct")])

    def test_full_temporary_database_reports_cli_error_and_keeps_history(self):
        self.seed((A, "direct"))
        self.archive(*(line(B, "blocked", f"tcp:site{i}.example:443") for i in range(200)))
        old = self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata")
        prepare = activity.prepare_backfill

        def limit_temp(conn):
            prepare(conn)
            pages = conn.execute("PRAGMA temp.page_count").fetchone()[0]
            conn.execute(f"PRAGMA temp.max_page_count={pages}")

        with mock.patch.object(activity, "prepare_backfill", limit_temp):
            for mode in (("--dry-run",), ("--apply", "--yes")):
                with self.subTest(mode=mode):
                    result = self.box.run_cli("activity", "backfill", "all", DAY, DAY, *mode)
                    self.assertEqual(result.exit_code, 1)
                    self.assertEqual(result.stderr, "ERROR: Activity backfill failed: database or disk is full\n")
                    self.assertEqual(self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata"), old)

    def test_different_targets_and_sources_remain_distinct_without_history(self):
        self.archive(line(A, "direct"), line(B, "direct"), line(A, "blocked"),
                     line(A, "direct", "tcp:other.example:443"))
        self.check_import(0, [(A, "direct"), (B, "direct"), (A, "blocked"), (A, "direct")])

    def test_route_whitespace_keeps_tags_and_risks_in_sync_and_backfill(self):
        lines = [
            f"2026/10/06 14:01:0{i} from {A} accepted {TARGET}{route} email: alice\n"
            for i, route in enumerate((
                "  [in -> geoip-warning-DE]", " [in -> geoip-warning-DE]\treason",
                " [in\t>>\tgeoip-warning-DE]", " [old]\t[in\t==>\tgeoip-warning-DE]",
            ))
        ]
        # Допуски для активности не расширяют строгий формат трафика.
        self.assertEqual(accesslog.parse_access_line(lines[0]).outbound, "")
        self.assertEqual(accesslog.parse_access_line(lines[1]).outbound, "")
        self.archive(*lines)
        self.run_cli(apply=True, inserted=4, duplicates=0)
        with database.write_session() as conn:
            activity.set_detail_mode(conn, "all")
        self.path.write_text("".join(lines))
        self.assertEqual(sync.sync_activity(lambda _: None), 0)
        with database.session() as conn:
            rows = conn.execute("""
                SELECT inbound, outbound, risk FROM activity_events
                JOIN activity_event_risks ON id = event_id ORDER BY id
            """)
            self.assertEqual([tuple(row) for row in rows], [("in", "geoip-warning-DE", "xray-geoip:DE")] * 8)

    def test_target_without_transport_retains_tags_and_risks(self):
        cases = (
            ("accepted site.example:443", "geoip-warning-DE", "xray-geoip:DE"),
            ("rejected [2001:db8::2]:443", "blocked", "blocked"),
            ("rejected", "blocked", "blocked"),
            (f"from  {A} accepted site.example:443", "blocked", "blocked"),
        )
        lines = [f"2026/10/06 14:01:0{i} {body} [in -> {out}] email: alice\n"
                 for i, (body, out, _) in enumerate(cases)]
        self.archive(*lines)
        self.check_import(0, [(A if body.startswith("from ") else "", out) for body, out, _ in cases])
        self.path.write_text("".join(lines))
        with database.write_session() as conn:
            activity.set_detail_mode(conn, "all")
        self.assertEqual(sync.sync_activity(lambda _: None), 0)
        events = [json.loads(row[-1]) for row in self.rows()]
        self.assertEqual([(e["target"], e["inbound"], e["outbound"], e["risks"]) for e in events],
                         [("", "in", out, [risk]) for _, out, risk in cases] * 2)

    def test_no_status_or_target_transport_preserves_source_and_previous_key(self):
        plain = "192.0.2.10:51002"
        lines = [
            f"2026/10/06 14:01:02 from {A} site.example:443 [in -> blocked] email: alice\n",
            f"2026/10/06 14:01:02 {plain}\tsite.example:443 [in -> geoip-warning-DE] email: alice\n",
        ]
        with database.write_session() as conn:
            for target, source, out in ((A, "", "blocked"), ("", f"{plain}\tsite.example:443", "geoip-warning-DE")):
                activity.add_event(conn, {
                    "time": "2026-10-06T11:01:02Z", "client": "alice", "target": target,
                    "source": source, "status": "", "inbound": "in", "outbound": out,
                })
            activity.set_detail_mode(conn, "all")
        self.archive(*lines)
        self.check_import(2, [])
        self.path.write_text("".join(lines))
        self.assertEqual(sync.sync_activity(lambda _: None), 0)
        events = [json.loads(row[-1]) for row in self.rows()[2:]]
        self.assertEqual([(e["source"], e["target"], e["risks"]) for e in events],
                         [(A, "", ["blocked"]), (plain, "", ["xray-geoip:DE"])])

    def test_sync_and_backfill_share_fields_risks_and_report_aggregates(self):
        fixture = (LOGS / "xray.log").read_text().replace("2026/10/20", "2026/10/06").splitlines()
        lines = [fixture[i].split(" email:")[0] + " email: alice\n" for i in (0, 1, 2, 4, 5)]
        lines[1] = lines[1].replace(">> direct", ">> geoip-warning-DE")
        lines[2] = lines[2].replace("==> proxy", "==> blocked")
        expected = [
            ("203.0.113.10:51000", "one.example", "443", "vless-reality", "direct", []),
            ("tcp:[2001:db8::10]:51003", "2001:db8::53", "53", "trojan-tls", "geoip-warning-DE", ["xray-geoip:DE"]),
            ("tcp:192.0.2.14:52001", "two.example", "443", "local", "blocked", ["blocked"]),
            ("tcp:[2001:db8::11]:52003", "2001:db8::44", "443", "", "", []),
            ("udp:198.51.100.20:52004", "three.example", "53", "", "direct", []),
        ]
        self.archive(*lines)
        day = date.fromisoformat(DAY)
        with mock.patch.object(backfill, "parse_access_line", wraps=accesslog.parse_access_line) as parse:
            result = backfill.run_backfill(sync.known_clients(), client_name="all", start=day, end=day, apply=True)
            self.assertEqual(parse.call_count, len(lines))
        self.assertEqual(result["risks"], {"blocked": 1, "xray-geoip:DE": 1})
        events = [json.loads(row[-1]) for row in self.rows()]
        self.assertEqual([(e["source"], e["host"], e["port"], e["inbound"], e["outbound"], e.get("risks", []))
                          for e in events], expected)
        summary = reports.aggregate_events(events, exceptions=[])
        self.assertEqual(summary["outbounds"], {"direct": 2, "geoip-warning-DE": 1, "blocked": 1})
        self.assertEqual(summary["sources"], {row[0]: 1 for row in expected})
        with Sandbox() as box:
            blocklist.add_block("two.example")
            with database.write_session() as conn:
                activity.set_detail_mode(conn, "all")
            box.paths.access_log.write_text("".join(lines))
            self.assertEqual(sync.sync_activity(lambda _: None), 0)
            with database.session() as conn:
                self.assertEqual(activity_blocklist.list_hit_stats(conn)[0]["clients"], {"alice": 1})
                synced = [json.loads(row[0]) for row in conn.execute("SELECT raw_json FROM activity_events ORDER BY id")]
            for event in synced:
                event.pop("bypassTag", None)
            self.assertEqual(synced, events)
