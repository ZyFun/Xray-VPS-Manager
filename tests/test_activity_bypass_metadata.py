"""155-R02: новые события классифицируются по включённым bypass, исторические метки сохраняются."""

import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import date
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_default_outbound import CASCADE_LINK, VLESS_LINK
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.activity import backfill, bypass, repository, sync
from xray_vps_manager.db import database, schema
from xray_vps_manager.db.repositories import activity as activity_db, bypass as bypass_db
from xray_vps_manager.routing import geoip_warning


class ActivityBypassMetadataTests(TestCase):
    def prepare(self, box, operation=(), *, bypass_link=CASCADE_LINK):
        result = box.run_cli("cascade", "add", "main", "--country", "Финляндия", stdin=CASCADE_LINK + "\n")
        self.assertEqual(result.exit_code, 0, result.stderr)
        geoip_warning.enable_region("RU")
        result = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=bypass_link + "\n")
        self.assertEqual(result.exit_code, 0, result.stderr)
        if operation:
            result = box.run_cli("bypass", operation[0], "edge", *operation[1:])
            self.assertEqual(result.exit_code, 0, result.stderr)
        repository.set_detail_mode_for_write("all")

    def write_log(self, box, regions=("RU", "RU")):
        email = box.config()["inbounds"][1]["settings"]["clients"][0]["email"]
        box.paths.access_log.write_text("".join(
            f"2026/10/06 12:00:0{index} from tcp:192.0.2.10:12345 accepted tcp:host{index}.example:443 "
            f"[vless-reality -> geoip-warning-{region}] email: {email}\n"
            for index, region in enumerate(regions)
        ))

    def events(self):
        with database.session() as connection:
            return list(activity_db.iter_events(connection))

    @contextmanager
    def legacy_database(self, path, version):
        with closing(sqlite3.connect(path, autocommit=True)) as connection:
            connection.row_factory = sqlite3.Row
            schema.configure_connection(connection)
            for migration in schema.MIGRATIONS:
                if migration.version <= version:
                    schema.apply_migration(connection, migration)
            yield connection

    def test_metadata_read_keeps_previous_schema_and_database_bytes(self):
        with Sandbox() as box:
            path = box.paths.manager_db.with_name("legacy-manager.db")
            with self.legacy_database(path, 7) as connection:
                bypass_db.upsert_route(connection, "bypass-edge", {
                    "tag": "bypass-edge", "name": "edge", "regionCode": "RU", "enabled": True,
                })
            before = path.read_bytes()
            neighbours = sorted(item.name for item in path.parent.iterdir())

            with (
                mock.patch.object(database, "database_path", return_value=path),
                mock.patch.object(database, "connect", wraps=database.connect) as opened,
            ):
                routes = bypass.load_enabled_routes()

            self.assertEqual(set(routes), {"bypass-edge"})
            self.assertEqual(routes["bypass-edge"]["regionCode"], "RU")
            opened.assert_called_once_with(path, read_only=True)
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
                self.assertEqual(schema.schema_version(connection), 7)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(sorted(item.name for item in path.parent.iterdir()), neighbours)

    def test_cascade_diagnostic_selection_only_reads_legacy_database(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            path = box.paths.manager_db.with_name("legacy-cascades.db")
            for version in (1, 7):
                with self.subTest(version=version):
                    with self.legacy_database(path, version):
                        pass
                    before = path.read_bytes()
                    with mock.patch.object(database, "database_path", return_value=path):
                        result = box.run_cli("cascade", "list")
                        self.assertEqual(result.exit_code, 0, result.stderr)
                        self.assertIn("cascade-main", result.stdout)
                        with mock.patch("builtins.input", side_effect=KeyboardInterrupt):
                            result = box.run_cli("cascade", "test-select")
                        self.assertEqual(result.exit_code, 130)
                    self.assertEqual(path.read_bytes(), before)
                    path.unlink()

    def test_bypass_cli_reads_legacy_activity_without_migration(self):
        for version in (5, 7):
            with self.subTest(version=version), Sandbox() as box, runtime(box):
                self.prepare(box)
                path = box.paths.manager_db.with_name("legacy-manager.db")
                with self.legacy_database(path, version) as connection:
                    connection.execute("INSERT INTO clients(name, uuid) VALUES ('alice', 'legacy-uuid')")
                    history = {
                        "time": "2026-10-06T12:00:00Z", "client": "alice", "host": "legacy.fixture.invalid",
                        "outbound": "geoip-warning-RU", "port": "443", "risks": ["xray-bypass:RU"],
                    }
                    activity_db.add_event(connection, history)
                    if version == 7:
                        bypass_db.upsert_route(connection, "bypass-edge", {
                            "tag": "bypass-edge", "name": "edge", "regionCode": "RU", "enabled": True,
                        })
                        activity_db.add_alert_event(connection, {
                            **history, "outbound": "geoip-warning-ZZ", "host": "ordinary.fixture.invalid",
                        }, "xray-geoip:ZZ")
                box.paths.activity_lock.touch(exist_ok=True)
                before = path.read_bytes()
                neighbours = sorted(item.name for item in path.parent.iterdir())

                with (
                    mock.patch.object(database, "database_path", return_value=path),
                    mock.patch.object(database, "connect", wraps=database.connect) as opened,
                ):
                    report = box.run_cli("activity", "bypass-events", "7")
                    status = box.run_cli("activity", "bypass-status")

                self.assertEqual(report.exit_code, 0, report.stderr)
                self.assertIn("legacy.fixture.invalid", report.stdout)
                self.assertRegex(report.stdout, r"legacy\.fixture\.invalid\s*\|\s*443\s*\|\s*RU\s*\|\s*-\s*\|")
                self.assertNotIn("ordinary.fixture.invalid", report.stdout)
                self.assertEqual(status.exit_code, 0, status.stderr)
                self.assertIn("bypass-edge", status.stdout)
                self.assertEqual(opened.call_args_list, [mock.call(path, read_only=True)] * 2)
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
                    self.assertEqual(schema.schema_version(connection), version)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(sorted(item.name for item in path.parent.iterdir()), neighbours)

    def test_bypass_cli_reports_hot_rollback_journal_without_recovering_it(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            self.write_log(box, ("RU",))
            self.assertEqual(sync.sync_activity(lambda _message: None), 0)
            journal = box.leave_hot_rollback_journal()
            before = box.paths.manager_db.read_bytes(), journal.read_bytes()

            for command in ("bypass-events", "bypass-status"):
                with self.subTest(command=command):
                    result = box.run_cli("activity", command)
                    self.assertEqual(result.exit_code, 1)
                    self.assertIn("SQLite manager database requires recovery", result.stderr)
                    self.assertIn("pending SQLite rollback journal", result.stderr)
                    self.assertEqual((box.paths.manager_db.read_bytes(), journal.read_bytes()), before)

    def test_new_warning_classification_uses_enabled_region_metadata(self):
        for operation in ((), ("disable",), ("region", "DE"), ("remove",)):
            with self.subTest(operation=operation), Sandbox() as box, runtime(box):
                self.prepare(box, operation)
                event = {"outbound": "geoip-warning-RU", "risks": ["xray-geoip:RU"]}
                expected = ["xray-bypass:RU"] if not operation else []
                annotated = bypass.append_bypass_risk(dict(event), config=box.config())
                self.assertEqual(annotated["risks"], ["xray-geoip:RU", *expected])
                self.assertEqual(bypass.bypass_risks_for_event(event, config=box.config()), expected)
                self.assertEqual(bypass.bypass_tag_for_event(event, config=box.config()),
                                 "bypass-edge" if not operation else "")
                rows = bypass.status_rows(config=box.config())
                if operation == ("disable",):
                    self.assertEqual(rows[0][3:], ["disabled", "-"])
                if operation == ("region", "DE"):
                    new_event = {"outbound": "geoip-warning-DE", "risks": ["xray-geoip:DE"]}
                    self.assertEqual(bypass.bypass_risks_for_event(new_event, config=box.config()), ["xray-bypass:DE"])

    def test_sync_and_backfill_read_metadata_once_and_store_correct_risks(self):
        for operation in ((), ("disable",), ("region", "DE")):
            for ingestion in ("sync", "backfill"):
                with self.subTest(operation=operation, ingestion=ingestion), Sandbox() as box, runtime(box):
                    self.prepare(box, operation)
                    regions = ("RU", "RU", "DE") if operation == ("region", "DE") else ("RU", "RU")
                    self.write_log(box, regions)
                    with mock.patch.object(bypass_db, "list_enabled_routes", wraps=bypass_db.list_enabled_routes) as reads:
                        if ingestion == "sync":
                            self.assertEqual(sync.sync_activity(lambda _message: None), 0)
                        else:
                            result = backfill.run_backfill(sync.known_clients(), client_name="all",
                                                           start=date(2026, 10, 6), end=date(2026, 10, 6), apply=True)
                            self.assertEqual(result["inserted"], len(regions))
                        self.assertEqual(reads.call_count, 1)
                    events = self.events()
                    self.assertEqual(len(events), len(regions))
                    for event in events:
                        region = event["outbound"].removeprefix("geoip-warning-")
                        expected = [f"xray-bypass:{region}"] if not operation or region == "DE" else []
                        self.assertEqual(sorted(risk for risk in event["risks"] if risk.startswith("xray-bypass:")), expected)
                        self.assertIn(f"xray-geoip:{region}", event["risks"])

    def test_historical_bypass_markers_survive_disable_without_marking_new_events(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            self.write_log(box, ("RU",))
            self.assertEqual(sync.sync_activity(lambda _message: None), 0)
            historical = self.events()[0]
            self.assertIn("xray-bypass:RU", historical["risks"])
            result = box.run_cli("bypass", "disable", "edge")
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(self.events()[0]["risks"], historical["risks"])
            self.assertEqual(bypass.bypass_risks_for_event(historical, config=box.config()), ["xray-bypass:RU"])
            self.assertEqual(bypass.bypass_tag_for_event(historical, config=box.config()), "bypass-edge")
            new_event = {"outbound": "geoip-warning-RU", "risks": ["xray-geoip:RU"]}
            self.assertEqual(bypass.bypass_tag_for_event(new_event, config=box.config()), "")
            self.assertEqual(bypass.bypass_risks_for_event(new_event, config=box.config()), [])

    def test_report_combines_new_region_alerts_with_marked_old_region_history(self):
        """155-SR-002: alert нового региона не скрывает подробную bypass-историю прежнего."""
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            self.write_log(box, ("RU",))
            self.assertEqual(sync.sync_activity(lambda _message: None), 0)
            historical = self.events()[0]
            result = box.run_cli("bypass", "region", "edge", "DE")
            self.assertEqual(result.exit_code, 0, result.stderr)
            email = box.config()["inbounds"][1]["settings"]["clients"][0]["email"]
            with box.paths.access_log.open("a") as log:
                for index, region in ((1, "RU"), (2, "DE")):
                    log.write(f"2026/10/06 12:01:0{index} accepted tcp:host{index}.example:443 "
                              f"[vless-reality -> geoip-warning-{region}] email: {email}\n")
            self.assertEqual(sync.sync_activity(lambda _message: None), 0)
            with database.write_session() as connection:
                activity_db.add_event(connection, historical)
                for outbound, risks in (
                    ("direct", []),
                    ("geoip-warning-RU", ["xray-geoip:RU", "xray-bypass:ZZ"]),
                    ("geoip-warning-ZZ", ["xray-geoip:ZZ"]),
                ):
                    activity_db.add_event(connection, {
                        "time": historical["time"], "client": historical["client"],
                        "host": "ordinary.example", "outbound": outbound, "risks": risks,
                    })
            queries = []
            open_connection = database.connect

            def trace_queries(*args, **kwargs):
                connection = open_connection(*args, **kwargs)
                connection.set_trace_callback(queries.append)
                return connection

            with (
                mock.patch.object(database, "connect", side_effect=trace_queries),
                mock.patch.object(bypass_db, "list_enabled_routes", wraps=bypass_db.list_enabled_routes) as reads,
                mock.patch.object(activity_db, "_event_from_row", wraps=activity_db._event_from_row) as decoded,
            ):
                rows = bypass.event_rows("7")["rows"]
            reads.assert_not_called()
            decoded_hosts = [call.args[1]["host"] for call in decoded.call_args_list]
            self.assertCountEqual(decoded_hosts, ["host0.example", "host0.example", "host2.example"])
            self.assertEqual(sum(query.lstrip().upper().startswith(("SELECT ", "WITH ")) for query in queries), 2)
            self.assertEqual({(row["host"], row["region"], row["events"]) for row in rows}, {
                ("host0.example", "RU", 2), ("host2.example", "DE", 1),
            })

    def test_history_survives_switch_to_a_different_upstream(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box, bypass_link=VLESS_LINK)
            self.write_log(box, ("RU",))
            self.assertEqual(sync.sync_activity(lambda _: None), 0)
            self.assertEqual(box.run_cli("bypass", "disable", "edge").exit_code, 0)
            rows = bypass.event_rows("7")["rows"]
            self.assertEqual([(r["region"], r["bypassTag"], r["events"]) for r in rows], [("RU", "bypass-edge", 1)])

    def test_same_region_alert_does_not_hide_detail_only_destination(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            self.write_log(box, ("RU",))
            self.assertEqual(sync.sync_activity(lambda _: None), 0)
            detail = dict(self.events()[0], host="backfilled.example")
            with database.write_session() as connection:
                activity_db.add_event(connection, detail)
            rows = bypass.event_rows("7")["rows"]
            self.assertEqual({(r["host"], r["events"]) for r in rows}, {("host0.example", 1), ("backfilled.example", 1)})

    def test_overlapping_alert_and_detail_counts_keep_each_source_in_both_orders(self):
        for times in (("10:05", "10:45"), ("10:45", "10:05")):
            with self.subTest(times=times), Sandbox() as box, runtime(box):
                self.prepare(box)
                event = {"client": "alice", "host": "test.example", "port": "443", "outbound": "geoip-warning-RU",
                         "risks": ["xray-geoip:RU", "xray-bypass:RU"], "bypassTag": "bypass-edge"}
                with database.write_session() as connection:
                    for minute in times:
                        live = {**event, "time": f"2026-10-06T{minute}:00Z"}
                        activity_db.add_alert_event(connection, live, "xray-geoip:RU")
                    activity_db.add_event(connection, {**event, "time": "2026-10-06T10:20:00Z"})
                row, = bypass.event_rows("7")["rows"]
                self.assertEqual((row["alerts"], row["details"]), (2, 1))
                report = box.run_cli("activity", "bypass-events", "7")
                self.assertRegex(report.stdout, r"bypass-edge\s*\|\s*2\s*\|\s*1\s*\|")

    def test_legacy_region_does_not_acquire_another_routes_name(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            legacy = {"outbound": "geoip-warning-RU", "risks": ["xray-bypass:RU"]}
            self.assertEqual(bypass.bypass_tag_for_event(legacy, config=box.config()), "-")
            recorded = {**legacy, "bypassTag": "bypass-retired"}
            self.assertEqual(bypass.bypass_tag_for_event(recorded, config=box.config()), "bypass-retired")

    def test_legacy_linked_alert_counts_only_the_identifiable_request(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            raw = {"time": "2026-10-06T12:00:00Z", "client": "alice", "host": "retired.example",
                   "outbound": "geoip-warning- RU", "port": "443", "risks": ["xray-bypass:RU"]}
            with database.write_session() as conn:
                linked = activity_db.add_event(conn, raw)
                activity_db.add_alert_event(conn, raw, "xray-geoip: RU", raw_ref_event_id=linked)
                activity_db.add_alert_event(conn, {**raw, "time": "2026-10-06T12:02:15Z"}, "xray-geoip: RU")
                activity_db.add_alert_event(conn, {**raw, "host": "ordinary.example"}, "xray-geoip: RU")
            row, = bypass.event_rows("7")["rows"]
            self.assertEqual((row["host"], row["bypassTag"], row["alerts"], row["details"]),
                             ("retired.example", "-", 1, 1))

    def test_later_geoip_alerts_do_not_hide_earlier_bypass(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            first = {"time": "2026-10-06T12:00:00Z", "client": "alice", "host": "actual.example",
                     "outbound": "geoip-warning-RU", "port": "443", "bypassTag": "bypass-edge"}
            with database.write_session() as conn:
                activity_db.add_alert_event(conn, first, "xray-geoip:RU")
                ordinary = {**first, "bypassTag": "", "time": "2026-10-06T12:02:00Z"}
                for index in range(10000):
                    activity_db.add_alert_event(conn, {**ordinary, "host": f"ordinary{index}.example"}, "xray-geoip:RU")
            row, = bypass.event_rows("7")["rows"]
            self.assertEqual((row["host"], row["alerts"], row["details"]), ("actual.example", 1, 0))

    def test_report_keeps_legacy_warning_tags_with_unicode_regions(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            config = box.config()
            marker = next(item for item in config["outbounds"] if item["tag"] == "geoip-warning-RU")
            config["outbounds"].append({**marker, "tag": "geoip-warning-US"})
            box.paths.config.write_text(json.dumps(config))
            with database.write_session() as connection:
                for outbound in ("geoip-warning-Uſ", "geoip-warning-\u2003US\u00a0"):
                    activity_db.add_event(connection, {
                        "time": "2026-10-06T12:00:00Z", "client": "alice", "host": "legacy.fixture.invalid",
                        "outbound": outbound, "port": "443", "risks": ["xray-bypass:US"],
                    })

            rows = bypass.event_rows("7")["rows"]

            self.assertEqual([(row["host"], row["region"], row["events"]) for row in rows], [
                ("legacy.fixture.invalid", "US", 2),
            ])

    def test_report_uses_current_marker_from_details_when_alerts_are_absent(self):
        with Sandbox() as box, runtime(box):
            self.prepare(box)
            self.write_log(box, ("RU",))
            self.assertEqual(sync.sync_activity(lambda _message: None), 0)
            with database.write_session() as connection:
                connection.execute("DELETE FROM activity_alert_events")
                connection.execute("DELETE FROM activity_event_risks WHERE risk = 'xray-bypass:RU'")

            rows = bypass.event_rows("7")["rows"]

            self.assertEqual([(row["host"], row["region"], row["events"]) for row in rows], [
                ("host0.example", "RU", 1),
            ])
