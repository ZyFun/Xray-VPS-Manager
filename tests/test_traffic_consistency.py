from datetime import date, datetime, timezone
import unittest

from xray_vps_manager.traffic import consistency, history


class TrafficConsistencyTests(unittest.TestCase):
    def test_retained_history_gap_detects_missing_history_for_recent_client(self) -> None:
        traffic_entry = {
            "incoming": 100,
            "outgoing": 200,
            "history": {"2026-06-12": {"08": {"incoming": 30, "outgoing": 40}}},
        }
        client_entry = {"created": "2026-06-01T00:00:00Z"}

        gap = consistency.retained_history_gap("alice", traffic_entry, client_entry, date(2026, 1, 1))

        self.assertIsNotNone(gap)
        self.assertEqual(gap.missing_incoming, 70)
        self.assertEqual(gap.missing_outgoing, 160)

    def test_retained_history_gap_ignores_clients_before_retention_cutoff(self) -> None:
        traffic_entry = {"incoming": 100, "outgoing": 200, "history": {}}
        client_entry = {"created": "2025-01-01T00:00:00Z"}

        gap = consistency.retained_history_gap("alice", traffic_entry, client_entry, date(2026, 1, 1))

        self.assertIsNone(gap)

    def test_repair_retained_history_gaps_adds_missing_delta_once(self) -> None:
        traffic_db = {
            "clients": {
                "alice": {
                    "incoming": 100,
                    "outgoing": 200,
                    "updated": "2026-06-12T05:30:00Z",
                    "history": {"2026-06-12": {"08": {"incoming": 30, "outgoing": 40}}},
                }
            }
        }
        clients = {"alice": {"created": "2026-06-01T00:00:00Z"}}
        bucket_time = datetime(2026, 6, 12, 9, 0, tzinfo=timezone.utc)

        repaired = consistency.repair_retained_history_gaps(traffic_db, clients, date(2026, 1, 1), bucket_time)
        repaired_again = consistency.repair_retained_history_gaps(traffic_db, clients, date(2026, 1, 1), bucket_time)

        self.assertEqual([gap.name for gap in repaired], ["alice"])
        self.assertEqual(repaired_again, [])
        entry = traffic_db["clients"]["alice"]
        self.assertEqual(consistency.history_totals(entry), (100, 200))
        self.assertEqual(entry["history"]["2026-06-12"]["05"], {"incoming": 70, "outgoing": 160})

    def test_zero_delta_only_creates_bucket_in_repair_mode(self) -> None:
        bucket_time = datetime(2026, 6, 12, 5, tzinfo=timezone.utc)
        entry = {}

        history.add_history_delta(entry, bucket_time, 0, 0)
        self.assertEqual(entry, {})
        history.add_history_delta(entry, bucket_time, 0, 0, repair=True)

        self.assertEqual(entry["history"]["2026-06-12"]["05"], {"incoming": 0, "outgoing": 0})

    def test_repair_retained_history_preserves_bucket_and_tracks_only_delta(self) -> None:
        day = "2026-06-12"
        bucket = {"incoming": None, "outgoing": "40"}
        entry = {"incoming": 60, "outgoing": 40, "history": {day: {"05": bucket}}}
        traffic_db = {"clients": {"alice": entry}}
        clients = {"alice": {"created": "2026-06-01T00:00:00Z"}}
        bucket_time = datetime(2026, 6, 12, 5, tzinfo=timezone.utc)
        cutoff = date(2026, 1, 1)
        changes = history.HistoryChanges(cutoff)

        consistency.repair_retained_history_gaps(traffic_db, clients, cutoff, bucket_time, changes)

        self.assertEqual(bucket, {"incoming": 60, "outgoing": 40})
        self.assertEqual(changes.clients, {("alice", day, 5): [60, 0]})

    def test_repair_retained_history_replaces_non_dict_history(self) -> None:
        entry = {"incoming": 60, "history": None}
        traffic_db = {"clients": {"alice": entry}}
        clients = {"alice": {"created": "2026-06-01T00:00:00Z"}}
        bucket_time = datetime(2026, 6, 12, 5, tzinfo=timezone.utc)

        consistency.repair_retained_history_gaps(traffic_db, clients, date(2026, 1, 1), bucket_time)

        self.assertEqual(entry["history"], {"2026-06-12": {"05": {"incoming": 60, "outgoing": 0}}})


if __name__ == "__main__":
    unittest.main()
