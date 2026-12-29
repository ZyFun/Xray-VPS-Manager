"""B7.5, XR-REV-040. Календарь активности и неизменные UTC-моменты событий."""

from datetime import date
import json
import tarfile
import unittest

from tests.support.sandbox import Sandbox
from tests.test_activity_cleanup import activity_event
from tests.test_activity_t7 import COUNTERS, LINES
from xray_vps_manager.activity import cleanup, exports, repository, service
from xray_vps_manager.core import clock
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity


DAY = date(2026, 10, 7)
BEFORE = "2026-10-06T20:59:59Z"
FIRST = "2026-10-06T21:00:00Z"
NIGHT = "2026-10-06T23:30:00Z"
LAST = "2026-10-07T20:59:59Z"
AFTER = "2026-10-07T21:00:00Z"


class ActivityTimezoneTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox(now="2026-10-06T23:40:00Z", tz="UTC"))
        self.env = self.box.paths.server_env
        self.env.write_text("MANAGER_TIMEZONE=Europe/Moscow\n")

    def cli(self, *args):
        result = self.box.run_cli("activity", *args)
        self.assertEqual((result.exit_code, result.stderr), (0, ""), args)
        return result.stdout

    def seed(self, *stamps, alerts=True):
        with database.write_session() as db:
            for index, stamp in enumerate(stamps):
                event = activity_event(stamp)
                event.update(host=f"host{index}.example", outbound="geoip-warning-RU",
                             risks=["xray-geoip:RU", "xray-bypass:RU"])
                activity.add_event(db, event)
                if alerts:
                    activity.add_alert_event(db, event, "xray-geoip:RU")
                activity.upsert_xray_error_event(db, {"time": stamp, "message": f"fixture {index}"})

    def check_times(self, table, *expected):
        with database.session() as db:
            rows = db.execute(f"SELECT event_time FROM {table} ORDER BY event_time")
            self.assertEqual([row[0] for row in rows], list(expected), table)

    def check_export(self, day, label, *stamps):
        path = exports.export_client("alice", day, day)
        with tarfile.open(path) as archive:
            summary = json.load(archive.extractfile("summary.json"))
            times = [json.loads(line)["time"] for line in archive.extractfile("events.jsonl")]
        self.assertEqual(summary["period"], {"start": day.isoformat(), "end": day.isoformat(), "timezone": label})
        self.assertEqual(summary["eventCount"], len(stamps))
        self.assertCountEqual(times, stamps)

    def test_local_day_applies_before_queries_grouping_and_export(self):
        self.seed(BEFORE, FIRST, NIGHT, LAST, AFTER)
        report = service.client_report("alice", "1")
        self.assertEqual((report["start"], report["end"]), (DAY, DAY))
        self.assertEqual(report["rows"][0][:2], ["2026-10-07", 3])
        self.assertEqual(report["totalEvents"], 3)
        self.assertIn(["vless-reality", 3], [row[:2] for row in report["credentialRows"]])
        self.assertEqual(service.client_report("alice", "2")["rows"][0][:2], ["2026-10-06", 1])
        self.assertEqual(service.suspicious_report("1")["rows"][0][2], 3)
        rows = service.geoip_risk_details("1")["clients"][0]["rows"]
        self.assertEqual([row[0] for row in rows], [
            "2026-10-07 00:00:00", "2026-10-07 02:30:00", "2026-10-07 23:59:59",
        ])
        self.assertEqual([row["time"] for row in service.error_events(10, days=1)], [LAST, NIGHT, FIRST])
        self.assertEqual(sorted(row["last"] for row in service.bypass_events("1")["rows"]), [FIRST, NIGHT, LAST])
        for args in (("client", "alice"), ("suspicious",), ("geoip-risks",), ("bypass-events",)):
            output = self.cli(*args, "1")
            self.assertIn("Europe/Moscow", output)
            self.assertNotIn("2026-10-07 UTC", output)
        self.check_export(DAY, "Europe/Moscow", FIRST, NIGHT, LAST)
        self.check_times("activity_events", BEFORE, FIRST, NIGHT, LAST, AFTER)

    def test_alerts_split_at_local_midnight_inside_one_utc_hour(self):
        self.env.write_text("MANAGER_TIMEZONE=Asia/Kolkata\n")
        tz = clock.manager_timezone().tz
        with database.write_session() as db:
            for mode in ("all", "off"):
                for time in ("18:29:59", "18:30:00", "18:30:01"):
                    event = activity_event(f"2026-10-06T{time}Z")
                    event.update(host=f"{mode}.example", outbound="geoip-warning-RU", bypassTag="bypass-edge",
                                 risks=["xray-geoip:RU", "xray-bypass:RU"])
                    repository.record_pipeline_event(
                        db, event, detail_mode=mode, selected_clients=[], alerts_enabled=True, window_state={},
                        risk_limits={"burstEvents": 10, "uniqueHosts": 10, "uniquePorts": 10}, display_tz=tz,
                    )
            counts = db.execute("SELECT event_count FROM activity_alert_events ORDER BY event_time")
            self.assertEqual([row[0] for row in counts], [1, 1, 2, 2])
        self.assertEqual(service.client_report("alice", "1")["totalEvents"], 2)
        self.assertEqual(service.suspicious_report("1")["rows"][0][2], 4)
        rows = service.bypass_events("1")["rows"]
        self.assertCountEqual([(row["host"], row["alerts"], row["details"]) for row in rows],
                              [("all.example", 2, 2), ("off.example", 2, 0)])

    def test_legacy_bypass_uses_linked_time_on_both_sides_of_midnight(self):
        self.env.write_text("MANAGER_TIMEZONE=Asia/Kolkata\n")
        before, after = "2026-10-06T18:29:59Z", "2026-10-06T18:30:00Z"
        with database.write_session() as db:
            raw = dict(activity_event(before), outbound="geoip-warning-RU", risks=["xray-bypass:RU"])
            linked = activity.add_event(db, raw)
            # Историческая запись объединила обращения за час UTC без учёта даты менеджера.
            activity.add_alert_event(db, raw, "xray-geoip:RU", raw_ref_event_id=linked)
            activity.add_alert_event(db, dict(raw, time=after), "xray-geoip:RU")
            tagged = dict(raw, time=after, bypassTag="bypass-edge")
            activity.add_alert_event(db, tagged, "xray-geoip:RU", raw_ref_event_id=linked)
        row, = service.bypass_events("1")["rows"]
        self.assertEqual((row["last"], row["bypassTag"], row["alerts"], row["details"]), (after, "bypass-edge", 1, 0))
        with clock.frozen(clock.parse_time(before)):
            row, = service.bypass_events("1")["rows"]
            self.assertEqual((row["last"], row["bypassTag"], row["alerts"], row["details"]), (before, "-", 1, 1))

    def test_fallback_and_candidates_find_client_only_present_on_previous_utc_date(self):
        self.seed(BEFORE, NIGHT, alerts=False)
        rows = service.geoip_risk_details("1")["clients"][0]["rows"]
        self.assertEqual([row[0] for row in rows], ["2026-10-07 02:30:00"])
        for candidates in (service.exception_candidate_rows("1"), service.block_candidate_rows("alice", "1", "RU")):
            self.assertEqual([item["value"] for item in candidates], ["host1.example"])

    def test_backfill_filters_by_manager_day_and_checks_local_retention(self):
        self.env.write_text(self.env.read_text() + "ACTIVITY_RETENTION_DAYS=1\n")
        self.box.paths.access_log.write_bytes(b"".join(
            LINES[0].replace(b"13:40:00", time) for time in (b"20:59:59", b"21:00:00", b"23:30:00")
        ))
        for end, matched, skipped in (("2026-10-06", 1, 1), ("2026-10-07", 3, 1)):
            result = self.cli("backfill", "alice", "2026-10-06", end, "--dry-run")
            self.assertIn(f"Matched events: {matched}", result)
            self.assertIn(f"Retention skipped: {skipped}", result)
        self.check_times("activity_events")
        self.cli("backfill", "alice", "2026-10-07", "2026-10-07", "--apply", "--yes")
        self.check_times("activity_events", FIRST, NIGHT)

    def test_sync_keeps_burst_across_midnight_and_prunes_each_log(self):
        self.env.write_text(self.env.read_text() + "ACTIVITY_RETENTION_DAYS=1\n"
                            "ACTIVITY_ALERT_RETENTION_DAYS=1\nXRAY_ERROR_EVENT_RETENTION_DAYS=1\n")
        self.seed(BEFORE, FIRST, NIGHT)
        self.cli("detail-mode", "all")
        self.cli("risk-limits", "set", "3", "5", "50", "20")
        self.box.paths.access_log.write_bytes(b"".join(
            LINES[2].replace(b"13:59:00", time) for time in (b"20:58:00", b"20:59:00", b"21:01:00")
        ))
        self.cli("sync")
        burst = "2026-10-06T21:01:00Z"
        for table in ("activity_events", "activity_alert_events"):
            self.check_times(table, FIRST, burst, NIGHT)
        self.check_times("xray_error_events", FIRST, NIGHT)
        with database.session() as db:
            self.assertEqual(db.execute("SELECT event_count FROM activity_alert_events WHERE risk='burst'").fetchone()[0], 3)
        buckets = self.box.db_rows(*COUNTERS)
        self.env.write_text(self.env.read_text().replace("Europe/Moscow", "UTC"))
        self.cli("retention", "1")
        self.assertEqual(self.box.db_rows(*COUNTERS), buckets)

    def test_error_period_filters_last_occurrence_but_keeps_accumulated_count(self):
        with database.write_session() as db:
            for stamp in (BEFORE, FIRST):
                activity.upsert_xray_error_event(db, {"time": stamp, "message": "fixture retry"})
        row, = service.error_events(10, days=1)
        self.assertEqual((row["time"], row["eventCount"]), (FIRST, 2))
        self.assertRegex(self.cli("errors-days", "1"), r"\|\s*2\s*\| fixture retry")
        self.assertRegex(self.cli("errors-summary", "1"), r"xray-error-log\s*\|\s*1\s*\|\s*2\s*\|")
        with clock.frozen(clock.parse_time(BEFORE)):
            self.assertEqual(service.error_events(10, days=1), [])

    def test_change_retention_keeps_exact_local_midnight(self):
        self.seed(BEFORE, FIRST, NIGHT)
        for command, table in (("retention", "activity_events"), ("alert-retention", "activity_alert_events"),
                               ("error-retention", "xray_error_events")):
            self.cli(command, "1")
            self.check_times(table, FIRST, NIGHT)

    def test_one_off_cleanup_matches_preview_and_keeps_settings(self):
        self.seed(BEFORE, FIRST, NIGHT)
        original = self.env.read_bytes()
        result = cleanup.cleanup_activity_data(retention_days=1, db_path=self.box.paths.manager_db, run_systemctl=False)
        self.assertEqual((result.before.old_activity_events, result.removed_events, result.after.old_activity_events),
                         (1, 1, 0))
        self.check_times("activity_events", FIRST, NIGHT)
        self.check_times("activity_alert_events", BEFORE, FIRST, NIGHT)
        self.assertEqual(self.env.read_bytes(), original)

    def test_export_uses_both_local_midnights_on_short_and_long_days(self):
        self.env.write_text("MANAGER_TIMEZONE=Europe/Berlin\n")
        for day, before, first, last, after in (
            (date(2026, 3, 29), "2026-03-28T22:59:59Z", "2026-03-28T23:00:00Z",
             "2026-03-29T21:59:59Z", "2026-03-29T22:00:00Z"),
            (date(2026, 10, 25), "2026-10-24T21:59:59Z", "2026-10-24T22:00:00Z",
             "2026-10-25T22:59:59Z", "2026-10-25T23:00:00Z"),
        ):
            with self.subTest(day=day):
                self.seed(before, first, last, after)
                self.check_export(day, "Europe/Berlin", first, last)

    def test_server_zone_label_follows_exported_season_and_transitions(self):
        self.env.write_text("MANAGER_TIMEZONE=\n")
        summer = "2026-07-09T22:15:00Z"
        winter = "2026-01-09T23:15:00Z"
        self.seed(summer, winter)
        berlin = clock.timezone_named("Europe/Berlin")
        with clock.frozen(clock.parse_time(winter), local_timezone=berlin):
            self.check_export(date(2026, 7, 10), "server local time (CEST)", summer)
            self.check_export(date(2026, 3, 29), "server local time")
        with clock.frozen(clock.parse_time(summer), local_timezone=berlin):
            self.check_export(date(2026, 1, 10), "server local time (CET)", winter)
            self.assertEqual(service.client_report("alice", "120")["timezoneLabel"], "server local time")

    def test_empty_setting_uses_server_zone_without_changing_utc_default(self):
        self.env.write_text("MANAGER_TIMEZONE=\n")
        self.seed(BEFORE, NIGHT)
        with clock.frozen(self.box.now, local_timezone=clock.timezone_named("Asia/Tokyo")):
            self.assertEqual(clock.date_range_from_days(1), (date(2026, 10, 6),) * 2)
            self.check_export(DAY, "server local time (JST)", BEFORE, NIGHT)
