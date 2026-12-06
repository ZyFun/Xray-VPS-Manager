"""155-R02: новые события классифицируются по включённым bypass, исторические метки сохраняются."""

from datetime import date
from unittest import TestCase, mock

from tests.support.sandbox import Sandbox
from tests.test_default_outbound import CASCADE_LINK
from tests.test_routing_apply_compensation import runtime
from xray_vps_manager.activity import backfill, bypass, repository, sync
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as activity_db, bypass as bypass_db
from xray_vps_manager.routing import geoip_warning


class ActivityBypassMetadataTests(TestCase):
    def prepare(self, box, operation=()):
        result = box.run_cli("cascade", "add", "main", "--country", "Финляндия", stdin=CASCADE_LINK + "\n")
        self.assertEqual(result.exit_code, 0, result.stderr)
        geoip_warning.enable_region("RU")
        result = box.run_cli("bypass", "add", "edge", "--region", "RU", stdin=CASCADE_LINK + "\n")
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
            result = box.run_cli("bypass", "region", "edge", "DE")
            self.assertEqual(result.exit_code, 0, result.stderr)
            email = box.config()["inbounds"][1]["settings"]["clients"][0]["email"]
            with box.paths.access_log.open("a") as log:
                for index, region in ((1, "RU"), (2, "DE")):
                    log.write(f"2026/10/06 12:01:0{index} accepted tcp:host{index}.example:443 "
                              f"[vless-reality -> geoip-warning-{region}] email: {email}\n")
            self.assertEqual(sync.sync_activity(lambda _message: None), 0)
            with mock.patch.object(bypass_db, "list_enabled_routes", wraps=bypass_db.list_enabled_routes) as reads:
                rows = bypass.event_rows("7")["rows"]
                self.assertEqual(reads.call_count, 1)
            self.assertEqual({(row["host"], row["region"], row["events"]) for row in rows}, {
                ("host0.example", "RU", 1), ("host2.example", "DE", 1),
            })
