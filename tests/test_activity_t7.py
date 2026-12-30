"""VIREI-91. Наблюдаемое поведение xray-activity перед шагом 7."""

from contextlib import closing
import gzip
import json
import locale
from pathlib import Path
import shlex
import sqlite3
import tarfile
import unittest

from tests.support.sandbox import Sandbox
from tests.test_routing_apply_compensation import runtime


LOGS = Path(__file__).parent / "fixtures/access_log"
ACCESS = (LOGS / "activity-t7.log").read_bytes()
LINES = ACCESS.splitlines(keepends=True)
ERROR = b"2026/10/06 14:00:01.002345 [Warning] app/proxyman: fixture warning\n"
DAY = "2026-10-06"
COUNTERS = ("activity_client_counters", "activity_client_counter_uniques")
PIPELINE = ("activity_events", "activity_event_risks", *COUNTERS, "activity_alert_events")


class ActivityT7Tests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.paths = self.box.paths
        self.access = self.paths.access_log

    def cli(self, *args, error=None):
        result = self.box.run_cli("activity", *args)
        self.assertEqual(result.exit_code, 0 if error is None else 1, (args, result))
        self.assertEqual(result.stderr, "" if error is None else f"ERROR: {error}\n")
        return result.stdout

    def sql(self, query, *params):
        # Новое соединение видит только зафиксированные изменения завершившейся команды.
        with closing(sqlite3.connect(self.paths.manager_db)) as db, db:
            return db.execute(query, params).fetchall()

    def check_offset(self, length):
        self.assertEqual(self.sql(
            "SELECT path, inode, offset FROM file_offsets WHERE name = 'activity-access-log'"
        ), [(str(self.access), self.access.stat().st_ino, length)])

    def prepare(self):
        self.cli("detail-mode", "all")
        self.cli("risk-limits", "set", "3", "5", "50", "20")

    def sync(self, data=ACCESS):
        self.prepare()
        self.access.write_bytes(data)
        return self.cli("sync")

    def test_sync_golden_rolling_burst_and_summary(self):
        """B7.2 меняет source (XR-REV-005). B7.5 меняет только зону периода в сводке (XR-REV-040)."""
        self.prepare()
        # После VIREI-248 старый снимок удаляется, актуальная сводка строится по событиям.
        self.sql("INSERT INTO manager_metadata(key, value) VALUES ('activity.summary', '{}')")
        self.access.write_bytes(ACCESS)
        self.paths.error_log.write_bytes(ERROR)
        result = self.cli("sync")
        self.check_offset(len(ACCESS))
        self.assertEqual(self.sql("SELECT value FROM manager_metadata WHERE key='activity.summary'"), [])
        # 13:40 за пределами окна. В 14:01 срабатывают 13:58, 13:59 и 14:01 из двух часов.
        self.assertEqual(self.sql(
            "SELECT event_time, event_count FROM activity_alert_events WHERE risk='burst'"
        ), [("2026-10-06T11:01:00Z", 3)])
        offsets = self.sql("SELECT name, path, offset, updated_at FROM file_offsets ORDER BY name")
        self.box.assert_golden("activity/sync", {
            "stdout.txt": result,
            "db.txt": self.box.db_rows(*PIPELINE, "manager_metadata", "xray_error_events"),
            "offsets.txt": json.dumps(offsets, indent=2) + "\n",
            "summary.txt": self.cli("client", "alice", "1"),
        })
        before = self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata", "xray_error_events")
        self.assertIn("0 parsed, 0 detailed, 0 counter updates, 0 alerts", self.cli("sync"))
        self.assertEqual(self.box.db_rows(*PIPELINE, "file_offsets", "manager_metadata", "xray_error_events"), before)
        self.assertEqual(self.box.processes.calls, [])

    def test_burst_window_spans_two_successful_syncs(self):
        first = b"".join(LINES[:3])
        bursts = "SELECT event_time, event_count FROM activity_alert_events WHERE risk='burst'"
        self.assertIn("3 parsed, 3 detailed, 3 counter updates, 2 alerts", self.sync(first))
        self.check_offset(len(first))
        self.assertEqual(self.sql(bursts), [])

        # Порог достигается в 14:01 только с учётом 13:58 и 13:59 из прошлого запуска.
        with self.access.open("ab") as handle:
            handle.writelines(LINES[3:])
        self.assertIn("2 parsed, 2 detailed, 2 counter updates, 2 alerts", self.cli("sync"))
        self.check_offset(len(ACCESS))
        self.assertEqual(self.sql(bursts), [("2026-10-06T11:01:00Z", 3)])

    def test_third_write_fails_then_same_five_lines_are_read_again(self):
        """R7.1 исправляет XR-REV-006. Раньше первые две записи оставались и дублировались.
        Теперь откат батча оставляет прежний offset, повтор учитывает каждую строку один раз.
        """
        prefix = b"already skipped\n"
        self.sync(prefix)
        self.check_offset(len(prefix))
        initial = self.box.db_rows("manager_metadata", "file_offsets")
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(0,)])
        self.access.write_bytes(prefix + ACCESS)
        # Отказ внутри записи третьего события, после обновления его счётчиков.
        self.sql("""
            CREATE TRIGGER fail_third BEFORE INSERT ON activity_events
            WHEN NEW.host = 'dns.example'
            BEGIN SELECT RAISE(ABORT, 'third event'); END
        """)
        failed = self.box.run_cli("activity", "sync")
        self.assertEqual((failed.exit_code, failed.stderr), (1, ""))
        self.assertIn("offset was not advanced: third event", failed.stdout)
        self.assertEqual(self.box.db_rows("manager_metadata", "file_offsets"), initial)
        self.check_offset(len(prefix))
        events = "SELECT host FROM activity_events ORDER BY id"
        counters = """SELECT total_events, geoip_events, unique_hosts, unique_ports
                      FROM activity_client_counters WHERE bucket_type='day'"""
        uniques = """SELECT unique_kind, count(*) FROM activity_client_counter_uniques
                     WHERE bucket_type='day' GROUP BY unique_kind ORDER BY unique_kind"""
        alerts = "SELECT risk, event_count, raw_ref_event_id FROM activity_alert_events ORDER BY id"
        first = [("one.example",), ("203.0.113.7",)]
        for query in (events, counters, uniques, alerts):
            self.assertEqual(self.sql(query), [])

        self.sql("DROP TRIGGER fail_third")
        self.assertIn("5 parsed, 5 detailed, 5 counter updates, 4 alerts", self.cli("sync"))
        self.check_offset(len(prefix + ACCESS))
        self.assertEqual(self.sql(events), first + [("dns.example",), ("other.example",), ("one.example",)])
        self.assertEqual(self.sql(counters), [(5, 3, 4, 3)])
        self.assertEqual(self.sql(uniques), [("host", 4), ("port", 3)])
        self.assertEqual(self.sql(alerts), [
            ("xray-geoip:RU", 1, 1), ("xray-geoip:RU", 1, 2), ("xray-geoip:DE", 1, 4), ("burst", 3, None),
        ])
        (state,) = self.sql("SELECT value FROM manager_metadata WHERE key='activity.alertWindows'")
        self.assertEqual(json.loads(state[0])["clients"]["alice"]["eventTimes"], [
            "2026-10-06T10:58:00Z", "2026-10-06T10:59:00Z", "2026-10-06T11:01:00Z", "2026-10-06T11:02:00Z",
        ])
        self.assertIn("Total events: 5", self.cli("client", "alice", "1"))
        before = self.box.db_rows(*PIPELINE)
        self.assertIn("0 parsed", self.cli("sync"))
        self.assertEqual(self.box.db_rows(*PIPELINE), before)

    def test_config_only_client_skipped_between_known_clients(self):
        """XR-REV-056 после стабилизации. Чужие строки пропускаются с одним предупреждением."""
        config = self.box.config()
        clients = config["inbounds"][1]["settings"]["clients"]
        clients.append(dict(clients[0], email="guest", id="00000000-0000-4000-8000-000000000002"))
        self.paths.config.write_text(json.dumps(config))
        guest = LINES[0].split(b"email:")[0] + b"email: guest\n"
        data = LINES[0] + guest * 2 + LINES[1]
        output = self.sync(data)
        self.assertEqual(output.count("WARN:"), 1)
        self.assertIn("skipped 2 access log line(s) of client(s) missing from SQLite: guest", output)
        self.assertIn("2 parsed, 2 detailed, 2 counter updates, 2 alerts, 2 skipped", output)
        self.check_offset(len(data))
        self.assertEqual(self.sql("SELECT client_name, host FROM activity_events ORDER BY id"),
                         [("alice", "one.example"), ("alice", "203.0.113.7")])
        self.assertNotIn("guest", self.box.db_rows(*PIPELINE, "manager_metadata"))
        self.assertIn("0 parsed", self.cli("sync"))

    def test_route_separators(self):
        """B7.2 исправляет XR-REV-004. Правило, выход по умолчанию и принудительный тег разделяются."""
        self.sync(b"".join(LINES[0].replace(b" -> ", sep) for sep in (b" -> ", b" >> ", b" ==> ")))
        self.assertEqual(self.sql("SELECT inbound, outbound FROM activity_events ORDER BY id"), [
            ("vless-reality", "geoip-warning-RU"),
        ] * 3)
        self.assertIn("geoip-warning-RU(3)", self.cli("client", "alice", "1"))

    def test_source_after_from(self):
        """B7.2 исправляет XR-REV-005. После from сохраняется исходный адрес вместе с портом."""
        # Общая с парсером трафика фикстура. Дата нужна внутри текущего окна хранения.
        data = (LOGS / "xray.log").read_bytes().replace(b"2026/10/20", b"2026/10/05")
        self.sync(data)
        self.assertEqual(self.sql("SELECT source, host FROM activity_events ORDER BY id"),
                         [("203.0.113.10:51000", "one.example"), ("tcp:[2001:db8::10]:51003", "2001:db8::53")])
        # R7.1 оставляет незавершённый хвост до следующего sync.
        self.check_offset(data.rindex(b"\n") + 1)

    def test_ipv6_brackets_hide_geoip_and_blocked(self):
        """B7.2 исправляет XR-REV-066. Скобки IPv6 больше не скрывают маршрут и риски."""
        target = LINES[0].replace(b"one.example", b"[2001:db8::1]")
        source = LINES[1].replace(b"192.0.2.1", b"[2001:db8::2]").replace(b"geoip-warning-RU", b"blocked")
        self.sync(target + source)
        self.assertEqual(self.sql("SELECT inbound, outbound, host FROM activity_events ORDER BY id"),
                         [("vless-reality", "geoip-warning-RU", "2001:db8::1"),
                          ("vless-reality", "blocked", "203.0.113.7")])
        expected = [(1, "xray-geoip:RU"), (2, "blocked")]
        self.assertEqual(self.sql("SELECT event_id, risk FROM activity_event_risks ORDER BY event_id"), expected)
        self.assertEqual(self.sql("SELECT raw_ref_event_id, risk FROM activity_alert_events ORDER BY id"), expected)
        self.assertEqual(self.sql("SELECT geoip_events, blocked_events FROM activity_client_counters "
                                  "WHERE bucket_type='day'"), [(1, 1)])

    def test_enable_preserves_unread_tail(self):
        """B7.7 исправляет XR-REV-060. После off команда enable оставляет хвост следующему sync."""
        config = self.paths.config.read_bytes()
        self.cli("disable")
        self.access.write_bytes(LINES[0])
        self.cli("sync")
        self.check_offset(len(LINES[0]))
        with self.access.open("ab") as stream:
            stream.writelines(LINES[1:])
        self.assertIn("saved access.log position", self.cli("enable"))
        self.check_offset(len(LINES[0]))
        self.assertIn("4 parsed, 4 detailed, 4 counter updates, 2 alerts", self.cli("sync"))
        self.check_offset(len(ACCESS))
        self.assertEqual(self.sql("SELECT total_events FROM activity_client_counters WHERE bucket_type='day'"), [(5,)])
        self.assertEqual(self.sql("SELECT count(*) FROM activity_alert_events"), [(3,)])
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(4,)])
        before = self.box.db_rows(*PIPELINE, "file_offsets")
        self.assertIn("0 parsed, 0 detailed, 0 counter updates, 0 alerts", self.cli("sync"))
        self.assertEqual(self.box.db_rows(*PIPELINE, "file_offsets"), before)
        self.assertEqual(self.paths.config.read_bytes(), config)
        self.assertEqual(self.box.processes.calls, [])

    def test_rotation_drains_and_compresses_without_restarting(self):
        """XR-REV-018 исправлен. Оба открытых файла остаются у Xray без try-restart."""
        self.prepare()
        self.access.write_bytes(ACCESS)
        self.paths.error_log.write_bytes(ERROR)
        logs = [(path, path.stat().st_ino, path.read_bytes()) for path in (self.access, self.paths.error_log)]
        result = self.cli("rotate-raw-logs", "--due")
        self.assertLess(result.index("5 parsed"), result.index("Rotated raw logs: 2 files"))
        self.assertNotIn("restart", result.lower())
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(5,)])
        self.assertEqual(self.sql("SELECT message FROM xray_error_events"), [("fixture warning",)])
        for path, inode, raw in logs:
            self.assertIn((inode, len(raw)), self.sql("SELECT inode, offset FROM file_offsets WHERE path=?", str(path)))
            self.assertEqual(path.stat().st_ino, inode)
            self.assertEqual(path.read_bytes(), b"")
            archive, = path.parent.glob(f"{path.name}.*.gz")
            self.assertEqual(gzip.decompress(archive.read_bytes()), raw)
        reference, = self.access.parent.glob(".access.log.traffic-*.indexed")
        self.assertTrue(reference.with_suffix(".index").exists())
        self.assertFalse(list(self.access.parent.glob(".access.log.traffic-*.open")))
        self.assertIn("not due yet", self.cli("rotate-raw-logs", "--due"))
        self.assertEqual(self.box.processes.calls, [])
        self.assertIn("Duplicates: 5", self.cli("backfill", "all", DAY, DAY, "--apply", "--yes"))

    def test_backfill_and_report_use_manager_day(self):
        """B7.5 исправляет XR-REV-040. 01:40 МСК входит в местный день, в БД остаётся вчерашний момент UTC."""
        self.access.write_bytes(LINES[0].replace(b"13:40", b"01:40"))
        self.assertIn("Matched events: 0", self.cli("backfill", "alice", "2026-10-05", "2026-10-05", "--dry-run"))
        args = ("backfill", "alice", DAY, DAY)
        self.assertIn("Matched events: 1", self.cli(*args, "--dry-run"))
        self.assertEqual(self.sql("SELECT * FROM activity_events"), [])
        self.assertIn("Inserted events: 1", self.cli(*args, "--apply", "--yes"))
        self.assertIn("Duplicates: 1", self.cli(*args, "--apply", "--yes"))
        self.assertEqual(self.sql("SELECT event_time FROM activity_events"), [("2026-10-05T22:40:00Z",)])
        self.assertIn("Total events: 1", self.cli("client", "alice", "1"))
        report = self.cli("client", "alice", "2")
        self.assertIn("| 2026-10-05 | 0 ", report)
        self.assertIn("| 2026-10-06 | 1 ", report)
        for table in (*COUNTERS, "activity_alert_events", "file_offsets"):
            self.assertEqual(self.sql(f"SELECT * FROM {table}"), [])

    def test_retention_prunes_old_counters_and_uniques(self):
        """B7.3 исправляет XR-REV-007. Sync удаляет из обеих таблиц записи старше 90 дней.
        Изменение срока подробных событий не сокращает срок счётчиков.
        """
        old = LINES[0].replace(b"2026/10/06", b"2026/06/06")
        boundary = LINES[0].replace(b"2026/10/06", b"2026/07/08")
        self.sync(old + boundary + ACCESS)
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(7,)])
        for table in COUNTERS:
            self.assertEqual(self.sql(
                f"SELECT DISTINCT bucket_type, substr(bucket_start, 1, 10) FROM {table} ORDER BY 1, 2"
            ), [(kind, day) for kind in ("day", "hour") for day in ("2026-07-08", DAY)])
        before = self.box.db_rows(*COUNTERS)
        self.assertIn("Pruned old activity events: 2", self.cli("retention", "14"))
        self.assertEqual(self.cli("retention"), "Activity retention: 14 days\n")
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(5,)])
        self.cli("sync")
        self.assertEqual(self.box.db_rows(*COUNTERS), before)

    def test_cleanup_keeps_retention_and_backs_up_before_pruning(self):
        """B7.8 исправляет XR-REV-061. Срок 14 дней действует только для очистки, постоянный остаётся 365."""
        old = LINES[0].replace(b"2026/10/06", b"2026/06/06")
        self.sync(old + ACCESS)
        self.assertEqual(self.box.env()["ACTIVITY_RETENTION_DAYS"], "365")
        counters = self.box.db_rows(*COUNTERS)
        units = (
            "xray-traffic-sync.timer", "xray-raw-log-rotate.timer", "xray-client-expire.timer",
            "xray-traffic-sync.service", "xray-raw-log-rotate.service", "xray-client-expire.service",
            "xray-telegram-poller.service",
        )
        checks = [("systemctl", "is-active", "--quiet", unit) for unit in (*units[:3], units[-1])]
        stop = ("systemctl", "stop", *units)
        start = ("systemctl", "start", units[0])
        processes = self.box.processes
        processes.script({
            **{check: processes.result(0 if check == checks[0] else 3) for check in checks},
            stop: processes.ok(), start: processes.ok(),
        })
        out = " ".join(self.cli("cleanup", "14", "--yes").split())
        self.assertEqual(processes.calls, [*checks, stop, start])
        self.assertIn("Quick check before VACUUM | ok", out)
        self.assertIn("Pruned old activity events | 1 ", out)
        self.assertNotIn("server.env", out)
        self.assertIn("Retention setting unchanged (365 days)", out)
        self.assertEqual(self.box.env()["ACTIVITY_RETENTION_DAYS"], "365")
        backup, = self.paths.db_backup_dir.glob("manager-pre-cleanup-*.db")
        with closing(sqlite3.connect(backup)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM activity_events").fetchone(), (6,))
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(5,)])
        self.assertEqual(self.sql("PRAGMA integrity_check"), [("ok",)])
        self.assertEqual(self.sql("PRAGMA foreign_key_check"), [])
        self.assertEqual(self.cli("retention"), "Activity retention: 365 days\n")
        self.assertIn("Detailed retention | 365 days", " ".join(self.cli("status").split()))
        self.assertIn("0 parsed, 0 detailed, 0 counter updates", self.cli("sync"))
        self.check_offset(len(old + ACCESS))
        self.assertEqual(self.box.db_rows(*COUNTERS), counters)

    def test_status_limits_alerts_errors_and_counter_reports(self):
        """B7.3 добавляет срок счётчиков (XR-REV-007). B7.5 включает обе ошибки за 30 сентября
        по Москве и убирает неверную подпись UTC из периода GeoIP (XR-REV-040).
        """
        # Две строки по разные стороны полуночи UTC и повтор предупреждения (ID 4).
        self.paths.error_log.write_bytes(
            b"2026/09/30 02:59:59 [Warning] app/proxyman: old warning\n"
            b"2026/09/30 03:00:00 [Error] app/proxyman: fixture error\n"
            b"2026/10/06 14:00:00 [Info] app/proxyman: fixture info\n"
            + ERROR + ERROR.replace(b"14:00:01", b"14:00:09")
        )
        # Сегодня 6 октября. В недельное окно входит 30 сентября, за обеими границами
        # оставляем по записи, видимой только в отчётах без ограничения по датам.
        before_week = LINES[2].replace(b"10/06", b"09/29")
        week_start = (LINES[2] + LINES[4]).replace(b"10/06", b"09/30")
        tomorrow = LINES[4].replace(b"10/06", b"10/07")
        self.sync(before_week + week_start + ACCESS + tomorrow)
        status = self.cli("status")
        for label, value in (
            ("Detailed mode", "all"), ("Detailed retention", "365 days"), ("Alert-log", "enabled"),
            ("Counter retention", "90 days"),
            ("Suspicious burst", "3 events / 5 min"), ("Last sync", "2026-10-06T12:00:00Z"),
        ):
            self.assertIn(f"{label} | {value} ", " ".join(status.split()))
        reports = (
            "risk-limits", "alert-detection", "alerts", "alerts 50 geoip", "alert-retention",
            "errors 50 warning", "errors-summary 7", "errors-days 7 50 warning,error", "error-detail 4",
            "error-retention", "counters hour 50 alice", "counters day", "counters-today", "counters-week",
            "counters-growth", "geoip-risks 7", "geoip-status", "retention-overview",
        )
        before = self.box.db_rows(*PIPELINE, "xray_error_events", "file_offsets", "manager_metadata")
        transcript = "".join(f"$ xray-activity {args}\n{self.cli(*args.split())}" for args in reports)
        self.box.assert_golden("activity/reports", {"stdout.txt": transcript})
        self.cli("error-detail", "999", error="Xray error event not found: 999")
        self.assertEqual(self.box.db_rows(*PIPELINE, "xray_error_events", "file_offsets", "manager_metadata"), before)

    def test_alert_detection_and_retention_are_independent(self):
        self.paths.error_log.write_bytes(ERROR.replace(b"10/06", b"09/15"))
        self.sync(LINES[0].replace(b"10/06", b"09/15"))
        self.assertIn("Pruned old alert events: 1", self.cli("alert-retention", "7"))
        self.assertEqual(self.sql("SELECT count(*) FROM xray_error_events"), [(1,)])
        self.assertIn("Pruned old Xray error events: 1", self.cli("error-retention", "14"))
        self.assertEqual(self.sql("SELECT count(*) FROM xray_error_events"), [(0,)])
        self.assertEqual(self.box.env()["ACTIVITY_ALERT_RETENTION_DAYS"], "7")
        self.assertEqual(self.box.env()["XRAY_ERROR_EVENT_RETENTION_DAYS"], "14")
        self.cli("alert-detection", "off")
        with self.access.open("ab") as handle:
            handle.write(LINES[0])
        self.assertIn("1 detailed, 1 counter updates, 0 alerts", self.cli("sync"))
        self.assertEqual(self.sql("SELECT * FROM activity_alert_events"), [])
        self.cli("alert-detection", "on")
        with self.access.open("ab") as handle:
            handle.write(LINES[1])
        self.assertIn("1 detailed, 1 counter updates, 1 alerts", self.cli("sync"))
        self.assertEqual(self.sql("SELECT host FROM activity_alert_events"), [("203.0.113.7",)])
        self.assertEqual(self.sql("SELECT count(*) FROM activity_events"), [(3,)])

    def test_alert_only_geoip_supplies_block_and_exception_candidates(self):
        """B7.6 исправляет XR-REV-041. При выключенной детализации оба списка берутся из alert-log."""
        self.cli("detail-mode", "off")
        self.access.write_bytes(ACCESS)
        self.assertIn("0 detailed, 5 counter updates, 3 alerts", self.cli("sync"))
        report = self.cli("geoip-risks", "7")
        self.assertIn("one.example", report)
        self.assertIn("geoip-warning-DE", report)
        ru = self.cli("block-candidates", "alice", "7", "RU", "--plain").splitlines()
        self.assertCountEqual([line.split("\t")[0] for line in ru], ["one.example", "203.0.113.7"])
        de = self.cli("block-candidates", "alice", "7", "DE", "--plain").splitlines()
        self.assertEqual(len(de), 1)
        values = de[0].split("\t")
        self.assertEqual(values[:4], ["other.example", "domain", "1", "8443(1)"])
        self.assertEqual(values[6:], [""])  # ID предупреждения нельзя передать как ID подробной записи.
        candidates = self.cli("exception-candidates", "7", "--plain").splitlines()
        self.assertCountEqual([line.split("\t")[0] for line in candidates],
                              ["one.example", "203.0.113.7", "other.example"])
        self.cli("exception-add", "*.example")
        self.assertEqual(self.cli("exception-candidates", "7", "--plain").split("\t")[0], "203.0.113.7")
        with runtime(self.box):
            self.cli("block-add", values[0], "alice", "forever", "test", values[6])
            self.assertEqual(self.sql("SELECT source_client_name, source_event_id FROM activity_blocklist"),
                             [("alice", None)])
            self.assertEqual(self.cli("block-candidates", "alice", "7", "DE", "--plain"), "")

    def test_exceptions_filter_reports_without_deleting_events(self):
        self.sync()
        raw = self.box.db_rows(*PIPELINE)
        original = self.cli("geoip-risks", "7")
        self.cli("exception-add", "*.example", "manual-menu")
        self.assertIn("*.example\tmask\t2026-10-06T12:00:00Z\tmanual-menu", self.cli("exceptions", "--plain"))
        filtered = self.cli("geoip-risks", "7")
        self.assertNotIn("one.example", filtered)
        self.assertNotIn("other.example", filtered)
        self.assertIn("203.0.113.7", filtered)
        self.cli("exception-add", "203.0.113.0/24")
        self.assertIn("No GeoIP risk events", self.cli("geoip-risks", "7"))
        self.assertNotIn("xray-geoip:", self.cli("suspicious", "7"))
        self.assertEqual(self.cli("exception-candidates", "7", "--plain"), "")
        self.cli("exception-delete", "*.example")
        candidates = self.cli("exception-candidates", "7", "--plain")
        self.assertIn("one.example\tdomain", candidates)
        self.assertNotIn("203.0.113.7", candidates)
        self.cli("exception-delete-all", "--yes")
        self.assertEqual(self.cli("geoip-risks", "7"), original)
        self.assertEqual(self.box.db_rows(*PIPELINE), raw)

    def test_exception_star_suppresses_every_destination(self):
        """B7.9 исправляет XR-REV-068 a. Отказ для * сохраняет оба отчёта и исходные события."""
        self.sync()
        before = self.box.db_rows(*PIPELINE, "activity_exceptions")
        geoip = self.cli("geoip-risks", "7")
        suspicious = self.cli("suspicious", "7")
        self.assertIn("one.example", geoip)
        self.assertIn("xray-geoip:", suspicious)
        self.cli("exception-add", "*", error="Exception mask must contain at least one letter or digit.")
        self.assertEqual(self.cli("geoip-risks", "7"), geoip)
        self.assertEqual(self.cli("suspicious", "7"), suspicious)
        self.assertEqual(self.box.db_rows(*PIPELINE, "activity_exceptions"), before)

    def test_exception_validation_and_duplicate_networks(self):
        """B7.9 исправляет XR-REV-068 a–c. Проверяем маски и домены, снимаем порт IPv6 и храним сеть один раз."""
        for value in ("?", "*.*"):
            self.cli("exception-add", value, error="Exception mask must contain at least one letter or digit.")
        for value in ("example.com:abc", "example.com."):
            self.cli("exception-add", value, error="Exception domain must be a valid hostname.")
        self.assertEqual(self.cli("exceptions", "--plain"), "")
        self.assertIn("Kind: cidr", self.cli("exception-add", "203.0.113.5/24", "first"))
        for value in ("203.0.113.0/24", "203.0.113.254/24"):
            self.assertEqual(self.cli("exception-add", value), "Exception already exists: 203.0.113.0/24\n")
        self.assertIn("Kind: ip", self.cli("exception-add", "[2001:db8::1]:443"))
        self.assertEqual(self.cli("exceptions", "--plain").splitlines(), [
            "2001:db8::1\tip\t2026-10-06T12:00:00Z\tmanual",
            "203.0.113.0/24\tcidr\t2026-10-06T12:00:00Z\tfirst",
        ])

    def test_legacy_bypass_only_candidate(self):
        """B7.6 исправляет XR-REV-068 d. Одна метка bypass не повод для исключения или блокировки."""
        self.sync(LINES[2])
        # Формат старой записи без bypassTag. Современный sync сохраняет и GeoIP, и bypass.
        self.sql("""UPDATE activity_events SET raw_json=json_set(raw_json, '$.risks', json_array('xray-bypass:RU'))""")
        self.sql("INSERT INTO activity_event_risks(event_id, risk) VALUES (1, 'xray-bypass:RU')")
        candidates = self.cli("exception-candidates", "7", "--plain")
        self.assertEqual(candidates, "")
        self.assertEqual(self.cli("block-candidates", "alice", "7", "RU", "--plain"), "")
        self.sql("INSERT INTO activity_event_risks(event_id, risk) VALUES (1, 'blocked')")
        self.assertIn("dns.example\tdomain\t1\talice(1)\tblocked(1)\t",
                      self.cli("exception-candidates", "7", "--plain"))
        self.cli("exception-add", "dns.example")
        self.assertEqual(self.cli("exception-candidates", "7", "--plain"), "")

    def test_block_missing_source_rejected_without_writes(self):
        """XR-REV-070 исправлен. Обе ошибки ссылок возвращаются через CLI без traceback."""
        config = self.paths.config.read_bytes()
        self.cli("block-add", "one.example", "guest", "forever", "", error="Unknown client: guest")
        self.cli("block-add", "one.example", "alice", "forever", "", "999", error="Unknown activity event id: 999")
        self.assertEqual(self.sql("SELECT * FROM activity_blocklist"), [])
        self.assertEqual(self.paths.config.read_bytes(), config)
        self.assertEqual(self.box.processes.calls, [])

    def test_block_candidate_apply_hit_sync_and_delete(self):
        self.sync()
        original = self.box.config()["routing"]
        candidates = self.cli("block-candidates", "alice", "7", "RU", "--plain")
        self.assertIn("one.example\tdomain\t1\t443(1)\t2026-10-06T10:40:00Z\ttcp:one.example:443\t1", candidates)
        self.assertNotIn("other.example", candidates)
        with runtime(self.box):
            self.cli("block-add", "one.example", "alice", "forever", "test", "1")
            self.assertIn("1\tone.example\tdomain\talice", self.cli("blocklist", "--plain"))
            self.assertEqual(self.sql("SELECT source_event_id, enabled FROM activity_blocklist"), [(1, 1)])
            self.assertTrue(any(rule.get("outboundTag") == "blocked" and "domain:one.example" in rule.get("domain", [])
                                for rule in self.box.config()["routing"]["rules"]))
            self.assertNotIn("one.example", self.cli("block-candidates", "alice", "7", "RU", "--plain"))
            with self.access.open("ab") as handle:
                handle.write(LINES[4].replace(b"direct", b"blocked"))
            self.cli("sync")
            self.assertEqual(self.sql("SELECT client_name, hits FROM activity_blocklist_hits"), [("alice", 1)])
            self.assertIn("one.example\tdomain\t1\talice(1)", self.cli("block-stats", "--plain"))
            self.assertIn("already up to date", self.cli("block-sync"))
            self.box.assert_restarted(1)
            self.cli("block-delete", "1")
            self.box.assert_restarted(2)
        self.assertEqual(self.box.config()["routing"], original)
        self.assertEqual(self.cli("blocklist", "--plain"), "")

    def test_export_contents_download_and_delete(self):
        """B7.5 исправляет XR-REV-040. Зона периода совпадает с московскими датами выборки."""
        self.sync()
        raw = self.box.db_rows(*PIPELINE)
        path = Path(self.cli("export", "alice", DAY, DAY, "--path-only").strip())
        self.assertEqual(path.parent, self.paths.export_dir)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with tarfile.open(path, "r:gz") as archive:
            self.assertCountEqual(archive.getnames(), ["events.jsonl", "summary.json", "README.txt"])
            events = [json.loads(line) for line in archive.extractfile("events.jsonl")]
            summary = json.load(archive.extractfile("summary.json"))
        self.assertEqual([event["host"] for event in events], [
            "one.example", "203.0.113.7", "dns.example", "other.example", "one.example",
        ])
        self.assertEqual(summary["period"], {"start": DAY, "end": DAY, "timezone": "Europe/Moscow"})
        self.assertEqual((summary["client"], summary["eventCount"], summary["uniqueHosts"]), ("alice", 5, 4))
        row = self.cli("export-list", "--plain").strip().split("\t")
        self.assertEqual((row[0], row[3:]), (str(path), ["alice", f"{DAY}..{DAY}", "5"]))
        command = self.cli("download-command", path.name, "user@server.example", "~/My Reports")
        self.assertIn(f"scp {shlex.quote(f'user@server.example:{path}')} ~/'My Reports/'", command)
        self.assertIn("Deleted activity export:", self.cli("delete-export", str(path)))
        self.assertFalse(path.exists())
        self.assertEqual(self.cli("export-list", "--plain"), "")
        self.assertEqual(self.box.db_rows(*PIPELINE), raw)
        self.assertEqual(self.access.read_bytes(), ACCESS)
        self.assertEqual(self.box.processes.calls, [])

    def test_directory_with_archive_suffix(self):
        """Текущее поведение, баг XR-REV-072. Каталог виден в списке и ломает удаление одного архива."""
        directory = self.paths.export_dir / "directory.tar.gz"
        directory.mkdir(parents=True)
        self.assertIn(str(directory), self.cli("export-list", "--plain"))
        result = self.box.run_cli("activity", "export-delete", directory.name,
                                  capture_exceptions=(PermissionError, IsADirectoryError))
        self.assertIsNone(result.exit_code)
        self.assertEqual(result.exception.filename, str(directory))
        self.assertIn("No activity export archives", self.cli("export-delete-all", "--yes"))
        self.assertTrue(directory.is_dir())

    def test_scp_ipv6_and_named_home(self):
        """Текущее поведение, баг XR-REV-072. IPv6 без скобок и ~user внутри кавычек."""
        env = self.paths.server_env
        env.write_text(env.read_text().replace("server.example", "2001:db8::10"))
        path = Path(self.cli("export", "alice", DAY, DAY, "--path-only").strip())
        self.assertIn(shlex.quote(f"root@2001:db8::10:{path}"), self.cli("download-command", path.name))
        self.assertIn("'~bob/Downloads/'", self.cli("download-command", path.name, "host.example", "~bob/Downloads"))

    def test_export_non_ascii_event_in_c_locale(self):
        """Текущее поведение, баг XR-REV-072. Без режима UTF-8 локаль C ломает экспорт."""
        self.sync(LINES[0].replace(b"one.example", "пример.example".encode()))
        self.assertEqual(self.sql("SELECT host FROM activity_events"), [("пример.example",)])
        previous = locale.setlocale(locale.LC_CTYPE)
        try:
            locale.setlocale(locale.LC_CTYPE, "C")
            encoding = locale.getpreferredencoding(False)
            result = self.box.run_cli("activity", "export", "alice", DAY, DAY, "--path-only",
                                      capture_exceptions=(UnicodeEncodeError,))
        finally:
            locale.setlocale(locale.LC_CTYPE, previous)
        # Python с -X utf8 использует UTF-8 и в локали C.
        if encoding.lower().replace("-", "") == "utf8":
            self.assertEqual(result.exit_code, 0, result)
            with tarfile.open(result.stdout.strip(), "r:gz") as archive:
                self.assertEqual(json.loads(archive.extractfile("events.jsonl").read())["host"], "пример.example")
        else:
            self.assertIsNone(result.exit_code)
            self.assertIn("пример.example", result.exception.object)
            self.assertEqual(list(self.paths.export_dir.iterdir()), [])
