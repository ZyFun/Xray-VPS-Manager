"""B7.6. Выбор журнала, регион и счётчики кандидатов в настоящей SQLite."""

import unittest
from unittest.mock import patch

from tests.support.sandbox import Sandbox
from tests.test_activity_cleanup import activity_event
from tests.test_activity_timezone import AFTER, BEFORE, FIRST, LAST, NIGHT
from xray_vps_manager.activity import blocklist, repository, service
from xray_vps_manager.core import clock
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity, bypass, clients


class ActivityCandidateTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox(now="2026-10-06T23:40:00Z", tz="UTC"))
        self.box.paths.server_env.write_text("MANAGER_TIMEZONE=Europe/Moscow\nACTIVITY_XRAY_GEOIP_WARNING_CODE=de\n")
        self.tz = clock.manager_timezone().tz

    def cli(self, *args):
        result = self.box.run_cli("activity", *args)
        self.assertEqual((result.exit_code, result.stderr), (0, ""), args)
        return result.stdout

    def record(self, db, host, *, name="alice", mode="off", region="DE", stamp=NIGHT, port="443", **extra):
        risks = [f"xray-geoip:{region}", f"xray-bypass:{region}"]
        if port == "25":
            risks.append("smtp")
        event = dict(activity_event(stamp), client=name, email=name, host=host, port=port,
                     target=f"tcp:{host}:{port}", outbound=f"geoip-warning-{region}", risks=risks, **extra)
        return repository.record_pipeline_event(
            db, event, detail_mode=mode, selected_clients=["alice"], alerts_enabled=True, window_state={},
            risk_limits={"burstEvents": 100, "uniqueHosts": 100, "uniquePorts": 100}, display_tz=self.tz,
        )

    def test_selected_uses_one_source_per_client_and_no_foreign_detail_id(self):
        with database.write_session() as db:
            clients.upsert_client(db, "bob", {"id": "00000000-0000-0000-0000-000000000002",
                                              "connection": "vless-reality", "client": {"email": "bob"}})
            self.record(db, "old.example", name="bob", mode="all", stamp=BEFORE)
            for client in ("alice", "bob"):
                result = self.record(db, "both.example", mode="selected", name=client)
                self.assertEqual(result["storedDetail"], client == "alice")
                self.record(db, f"{client}.example", mode="selected", name=client)
        for name in ("alice", "bob"):
            rows = service.block_candidate_rows(name, "1")
            self.assertCountEqual([r["value"] for r in rows], ["both.example", f"{name}.example"])
            self.assertTrue(all(r["events"] == 1 for r in rows))
            self.assertTrue(all(bool(r["sourceEventId"]) == (name == "alice") for r in rows))
        candidates = {r["value"]: r for r in service.exception_candidate_rows("1")}
        self.assertEqual(set(candidates), {"both.example", "alice.example", "bob.example"})
        self.assertEqual(candidates["both.example"]["events"], 2)
        self.assertEqual(candidates["both.example"]["clients"], {"alice": 1, "bob": 1})
        self.assertEqual(candidates["both.example"]["risks"], {"xray-geoip:DE": 2})
        self.assertEqual(service.block_candidate_rows("", "1"), [])

    def test_local_calendar_days_utc_times_and_region_override(self):
        with database.write_session() as db:
            for stamp in (BEFORE, FIRST, NIGHT, LAST, AFTER):
                self.record(db, "calendar.example", stamp=stamp)
            self.record(db, "other.example", region="RU")
        row, = service.block_candidate_rows("alice", "1")
        self.assertEqual((row["value"], row["events"], row["lastSeen"]), ("calendar.example", 3, LAST))
        self.assertEqual(service.exception_candidate_rows("1")[0]["events"], 3)
        self.assertIn("calendar.example", self.cli("block-candidates", "alice", "--plain"))
        self.assertNotIn("other.example", self.cli("block-candidates", "alice", "1", "--plain"))
        explicit = self.cli("block-candidates", "alice", "1", "ru", "--plain")
        self.assertIn("other.example", explicit)
        self.assertNotIn("calendar.example", explicit)
        self.assertIn("No GeoIP DE candidates", self.cli("block-candidates", "unknown"))
        self.assertIn("No GeoIP CH candidates", self.cli("block-candidates", "unknown", "1", "ch"))

    def test_unset_warning_region_uses_single_enabled_route_or_legacy_default(self):
        self.box.paths.server_env.write_text("MANAGER_TIMEZONE=Europe/Moscow\n")
        with database.write_session() as db:
            self.record(db, "default.example", region="RU")
            self.record(db, "enabled.example")
            bypass.upsert_route(db, "inactive", {"regionCode": "FR", "enabled": False})
        self.assertIn("default.example", self.cli("block-candidates", "alice", "--plain"))
        with database.write_session() as db:
            bypass.upsert_route(db, "active", {"regionCode": "DE", "enabled": True})
        self.assertIn("enabled.example", self.cli("block-candidates", "alice", "--plain"))
        self.assertIn("default.example", self.cli("block-candidates", "alice", "1", "RU", "--plain"))

    def test_same_address_multiple_risks_and_repeated_events_in_both_modes(self):
        for mode in ("off", "all"):
            with self.subTest(mode=mode), database.write_session() as db:
                for stamp in (NIGHT, "2026-10-06T23:35:00Z"):
                    self.record(db, "mixed.example", mode=mode, port="25", stamp=stamp)
            block, = service.block_candidate_rows("alice", "1")
            exception, = service.exception_candidate_rows("1")
            for row in (block, exception):
                self.assertEqual(row["ports"], {"25": 2})
                self.assertEqual(row["events"], 2)
                self.assertEqual(row["lastSeen"], "2026-10-06T23:35:00Z")
                self.assertEqual(row["sampleTarget"], "tcp:mixed.example:25")
            self.assertEqual(exception["clients"], {"alice": 2})
            self.assertEqual(exception["risks"], {"smtp": 2, "xray-geoip:DE": 2})
            self.assertEqual(bool(block["sourceEventId"]), mode == "all")

    def test_geoip_split_by_bypass_tag_does_not_double_count_smtp(self):
        with database.write_session() as db:
            for stamp, tag in ((NIGHT, "first"), ("2026-10-06T23:35:00Z", "second")):
                self.record(db, "mixed.example", port="25", stamp=stamp, bypassTag=tag)
        block, = service.block_candidate_rows("alice", "1")
        exception, = service.exception_candidate_rows("1")
        self.assertEqual((block["events"], exception["events"]), (2, 2))
        self.assertEqual(exception["risks"], {"smtp": 2, "xray-geoip:DE": 2})

    def test_legacy_bypass_alone_with_warning_outbound_is_not_a_warning(self):
        event = dict(activity_event(NIGHT), outbound="geoip-warning-DE", risks=["xray-bypass:DE"])
        with database.write_session() as db:
            activity.add_alert_event(db, event, "xray-bypass:DE")
            for risk in ("burst", "unique-hosts", "unique-ports"):
                activity.add_alert_event(db, dict(event, event_count=200), risk)
        self.assertEqual(service.block_candidate_rows("alice"), [])
        self.assertEqual(service.exception_candidate_rows(), [])
        with database.write_session() as db:
            activity.add_alert_event(db, event, "xray-geoip:DE")
        self.assertEqual(service.block_candidate_rows("alice")[0]["events"], 1)
        self.assertEqual(service.exception_candidate_rows()[0]["risks"], {"xray-geoip:DE": 1})
        with database.write_session() as db:
            activity.add_event(db, event)
        self.assertEqual(service.block_candidate_rows("alice"), [])
        self.assertEqual(service.exception_candidate_rows(), [])

    def test_alert_candidates_are_not_limited_to_latest_hundred_rows(self):
        with database.write_session() as db:
            for index in range(101):
                self.record(db, f"host{index}.example")
        self.assertEqual(len(service.block_candidate_rows("alice")), 101)
        self.assertEqual(len(service.exception_candidate_rows()), 101)
        self.assertEqual(len(service.alert_events()), 100)

    def test_large_alert_log_filters_region_and_yields_before_reading_all_hours(self):
        # У всех записей часа одинаковая метка времени. Риски одного адреса
        # могут оказаться на разных страницах, но должны дать одно обращение.
        size = 301
        with database.write_session() as db:
            for stamp in (FIRST, NIGHT, LAST):
                for risk in ("xray-geoip:DE", "smtp"):
                    for index in range(size):
                        event = dict(activity_event(stamp), host=f"host{index}.example", port="25",
                                     outbound="geoip-warning-DE")
                        activity.add_alert_event(db, event, risk)
        with patch.object(activity, "_alert_from_row", wraps=activity._alert_from_row) as decode:
            self.assertEqual(service.block_candidate_rows("alice", "1", "CH"), [])
            self.assertEqual(decode.call_count, 0)
            events = repository.candidate_events_for_read("1")
            self.assertEqual(next(events)[0]["time"], LAST)
            self.assertLess(decode.call_count, 3 * size * 2)
            events.close()
        exceptions = service.exception_candidate_rows("1")
        for rows in (service.block_candidate_rows("alice", "1"), exceptions):
            self.assertEqual(len(rows), size)
            self.assertTrue(all(row["events"] == 3 and row["lastSeen"] == LAST for row in rows))
        self.assertTrue(all(row["risks"] == {"smtp": 3, "xray-geoip:DE": 3} for row in exceptions))

    def test_active_blocks_leave_uncovered_candidate_in_first_menu_page(self):
        with database.write_session() as db:
            for value in ("covered.example", "*.masked.example", "192.0.2.0/24"):
                blocklist.add_block(value, connection=db)
        # Сначала проверяем только alert-log, затем те же адреса с подробной записью.
        for mode in ("off", "all"):
            with self.subTest(mode=mode):
                with database.write_session() as db:
                    for index in range(50):
                        self.record(db, f"z{index}.covered.example", mode=mode)
                    self.record(db, "sub.masked.example", mode=mode)
                    self.record(db, "192.0.2.10", mode=mode)
                    self.record(db, "masked.example", mode=mode)
                rows = service.block_candidate_rows("alice", "1")
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["value"], "masked.example")
                self.assertEqual(bool(rows[0]["sourceEventId"]), mode == "all")
                self.assertIn("masked.example", self.cli("block-candidates", "alice", "1", "--plain"))
