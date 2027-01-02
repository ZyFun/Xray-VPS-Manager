"""Характеризация трафика T5 и регрессии записи истории дельтами (VIREI-247)."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import gzip
import json
import os
from pathlib import Path
import sqlite3
import tracemalloc
import unittest
from unittest import mock

from xray_vps_manager.core import access_log_files, clock, copytruncate, indexed_gzip
from tests.support.sandbox import Sandbox
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import clients as sqlite_clients
from xray_vps_manager.db.repositories import connections as sqlite_connections
from xray_vps_manager.db.repositories import traffic as sqlite_traffic
from xray_vps_manager.traffic import sync as traffic_sync
from xray_vps_manager.activity import raw_logs, rotation, sync as activity_sync
from xray_vps_manager.xray import accesslog

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "traffic_sync"
MANAGER_TIMEZONE = "Europe/Moscow"

ALICE_VLESS = "alice|created=2025-12-01T10:00:00Z"
ALICE_TROJAN = "alice|created=2026-03-01T10:00:00Z|connection=trojan-tls"
BOB = "bob|created=2026-09-01T10:00:00Z"
CAROL = "carol|created=2025-01-01T10:00:00Z"
TROJAN_PASSWORD = "alice-trojan-password-0123456789abcdef"

# Прогоны заданы в UTC. В Europe/Moscow (UTC+3) это уже 2026-10-21, поэтому граница хранения
# 6 месяцев — 2026-04-21 по календарю менеджера, а не 2026-04-20 по календарю UTC.
RUN1 = datetime(2026, 10, 20, 22, 30, tzinfo=timezone.utc)
RUN2 = datetime(2026, 10, 20, 22, 45, tzinfo=timezone.utc)
RUN3 = datetime(2026, 10, 20, 23, 5, tzinfo=timezone.utc)
REPORT_TIME = datetime(2026, 10, 21, 21, 5, tzinfo=timezone.utc)
STAMP1 = "2026-10-20T22:30:00Z"
STAMP2 = "2026-10-20T22:45:00Z"
STAMP3 = "2026-10-20T23:05:00Z"

ALICE_SEEN = "2026-10-20T21:00:00Z"
TROJAN_SEEN = "2026-10-01T08:00:00Z"
BOB_SEEN = "2026-10-15T09:10:00Z"
CAROL_SEEN = "2025-03-01T10:00:00Z"

TOTALS_COLUMNS = (
    "client_name",
    "email",
    "incoming_bytes",
    "outgoing_bytes",
    "last_runtime_uplink",
    "last_runtime_downlink",
    "last_online_at",
    "last_online_source",
    "last_accepted_at",
    "updated_at",
)
CREDENTIAL_TOTALS_COLUMNS = ("client_name", "connection_tag") + TOTALS_COLUMNS[1:]
HISTORY_COLUMNS = ("client_name", "bucket_date", "bucket_hour", "incoming_bytes", "outgoing_bytes")
CREDENTIAL_HISTORY_COLUMNS = ("client_name", "connection_tag") + HISTORY_COLUMNS[1:]
TABLES = {
    "traffic_totals": (TOTALS_COLUMNS, "client_name"),
    "traffic_history": (HISTORY_COLUMNS, "client_name, bucket_date, bucket_hour"),
    "credential_traffic_totals": (CREDENTIAL_TOTALS_COLUMNS, "client_name, connection_tag"),
    "credential_traffic_history": (
        CREDENTIAL_HISTORY_COLUMNS,
        "client_name, connection_tag, bucket_date, bucket_hour",
    ),
}


def statsquery_output(stats: dict) -> str:
    items = []
    for email, (uplink, downlink) in stats.items():
        items.append({"name": f"user>>>{email}>>>traffic>>>uplink", "value": str(uplink)})
        items.append({"name": f"user>>>{email}>>>traffic>>>downlink", "value": str(downlink)})
    return json.dumps({"stat": items}, indent=4)


def bucket(incoming: int, outgoing: int) -> dict:
    return {"incoming": incoming, "outgoing": outgoing}


def traffic_entry(email: str, totals: tuple, last: tuple, seen: str, history=None) -> dict:
    return {
        "email": email,
        "incoming": totals[0],
        "outgoing": totals[1],
        "last": {"uplink": last[0], "downlink": last[1]},
        "lastOnline": seen,
        "lastOnlineSource": "traffic",
        "updated": seen,
        "history": history or {},
    }


def credential(connection_tag: str, uuid: str, email: str, created: str) -> dict:
    if connection_tag == "trojan-tls":
        return {
            "connection": connection_tag,
            "id": uuid,
            "protocol": "trojan",
            "created": created,
            "client": {"password": TROJAN_PASSWORD, "email": email},
        }
    return {
        "connection": connection_tag,
        "id": uuid,
        "protocol": "vless",
        "created": created,
        "client": {"id": uuid, "email": email},
    }


def client_record(uuid: str, created: str, credentials: dict) -> dict:
    return {
        "id": uuid,
        "created": created,
        "enabled": True,
        "connection": "vless-reality",
        "client": {"id": uuid, "email": credentials["vless-reality"]["client"]["email"]},
        "credentials": credentials,
    }


class TrafficSyncSandbox:
    """Временные manager.db, config.json и server.env для прогонов xray-traffic-sync."""

    def __init__(self, test: unittest.TestCase, *, now: datetime = RUN1) -> None:
        self.test = test
        self.box = test.enterContext(Sandbox(now=now.isoformat(), tz="UTC", db=None))
        self.root = self.box.root
        self.db_path = self.box.paths.manager_db
        self.box.paths.server_env.write_text(f'MANAGER_TIMEZONE="{MANAGER_TIMEZONE}"\n')

    def open(self):
        return database.open_database(self.db_path)

    def seed(self, clients: dict, config_inbounds: list, traffic: dict, credential_traffic: dict) -> None:
        self.box.paths.config.write_text(json.dumps({"inbounds": config_inbounds}))
        connection = self.open()
        try:
            for tag in ("vless-reality", "trojan-tls"):
                sqlite_connections.upsert_connection(
                    connection,
                    tag,
                    {
                        "tag": tag,
                        "name": tag,
                        "created": "2025-01-01T00:00:00Z",
                        "port": 443 if tag == "vless-reality" else 8443,
                        "sni": "example.com",
                        "dest": "example.com:443",
                        "fingerprint": "chrome",
                    },
                )
            for name, entry in clients.items():
                sqlite_clients.upsert_client(connection, name, entry)
            for name, entry in traffic.items():
                sqlite_traffic.upsert_traffic_entry(connection, name, entry)
            for (name, connection_tag), entry in credential_traffic.items():
                sqlite_traffic.upsert_credential_traffic_entry(connection, name, connection_tag, entry)
        finally:
            connection.close()

    def run(self, instant: datetime, stats) -> str:
        """Запускает CLI с файлом statsquery или счётчиками {email: (uplink, downlink)}."""
        if isinstance(stats, str):
            stdout = (FIXTURES / stats).read_text()
        else:
            stdout = statsquery_output(stats)
        command = (str(self.box.paths.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")
        self.box.processes.script({command: self.box.processes.ok(stdout)})
        calls_before = len(self.box.processes.calls)
        with clock.frozen(instant):
            result = self.box.run_cli("traffic-sync")
        self.test.assertEqual(result.exit_code, 0, (result.stdout, result.stderr))
        self.test.assertEqual(result.stderr, "")
        self.test.assertEqual(self.box.processes.calls[calls_before:], [command])
        return result.stdout

    def rows(self, table: str, *, with_rowid: bool = False) -> list:
        columns, order = TABLES[table]
        selected = ("rowid",) + columns if with_rowid else columns
        connection = database.open_database(self.db_path, initialize=False)
        try:
            return [
                tuple(row)
                for row in connection.execute(f"SELECT {', '.join(selected)} FROM {table} ORDER BY {order}")
            ]
        finally:
            connection.close()

    def state(self, *, with_rowid: bool = False) -> dict:
        return {table: self.rows(table, with_rowid=with_rowid) for table in TABLES}


def golden_clients() -> dict:
    return {
        "alice": client_record(
            "00000000-0000-0000-0000-000000000001",
            "2025-12-01T10:00:00Z",
            {
                "vless-reality": credential(
                    "vless-reality", "00000000-0000-0000-0000-000000000001", ALICE_VLESS, "2025-12-01T10:00:00Z"
                ),
                "trojan-tls": credential(
                    "trojan-tls", "00000000-0000-0000-0000-000000000011", ALICE_TROJAN, "2026-03-01T10:00:00Z"
                ),
            },
        ),
        "bob": client_record(
            "00000000-0000-0000-0000-000000000002",
            "2026-09-01T10:00:00Z",
            {
                "vless-reality": credential(
                    "vless-reality", "00000000-0000-0000-0000-000000000002", BOB, "2026-09-01T10:00:00Z"
                ),
            },
        ),
        "carol": client_record(
            "00000000-0000-0000-0000-000000000003",
            "2025-01-01T10:00:00Z",
            {
                "vless-reality": credential(
                    "vless-reality", "00000000-0000-0000-0000-000000000003", CAROL, "2025-01-01T10:00:00Z"
                ),
            },
        ),
    }


def golden_inbounds() -> list:
    return [
        {
            "tag": "vless-reality",
            "protocol": "vless",
            "settings": {
                "clients": [
                    {"id": "00000000-0000-0000-0000-000000000001", "email": ALICE_VLESS},
                    {"id": "00000000-0000-0000-0000-000000000002", "email": BOB},
                    {"id": "00000000-0000-0000-0000-000000000003", "email": CAROL},
                ],
                "decryption": "none",
            },
            "streamSettings": {"network": "tcp", "security": "reality"},
        },
        {
            "tag": "trojan-tls",
            "protocol": "trojan",
            "settings": {"clients": [{"password": TROJAN_PASSWORD, "email": ALICE_TROJAN}]},
            "streamSettings": {"network": "ws", "security": "none"},
        },
    ]


def golden_traffic() -> dict:
    return {
        "alice": traffic_entry(
            ALICE_TROJAN,
            (10_000, 20_000),
            (110, 220),
            ALICE_SEEN,
            {
                "2026-04-20": {"23": bucket(1000, 2000)},
                "2026-04-21": {"00": bucket(3000, 4000)},
                "2026-10-21": {"00": bucket(500, 600)},
            },
        ),
        # Создан в окне хранения, а история отстаёт от итогов на 900/1800: пропуск восстанавливается.
        "bob": traffic_entry(BOB, (1000, 2000), (40, 50), BOB_SEEN, {"2026-10-10": {"08": bucket(100, 200)}}),
        # Итоги без истории: клиент создан до окна хранения, восстанавливать нечего.
        "carol": traffic_entry(CAROL, (5000, 6000), (7, 8), CAROL_SEEN),
    }


def golden_credential_traffic() -> dict:
    return {
        ("alice", "vless-reality"): traffic_entry(
            ALICE_VLESS,
            (9000, 18_000),
            (100, 200),
            ALICE_SEEN,
            {
                "2026-04-20": {"23": bucket(1000, 2000)},
                "2026-04-21": {"00": bucket(2500, 3500)},
                "2026-10-21": {"00": bucket(500, 600)},
            },
        ),
        ("alice", "trojan-tls"): traffic_entry(
            ALICE_TROJAN,
            (1000, 2000),
            (10, 20),
            TROJAN_SEEN,
            {"2026-04-21": {"00": bucket(500, 500)}},
        ),
        ("bob", "vless-reality"): traffic_entry(
            BOB, (1000, 2000), (40, 50), BOB_SEEN, {"2026-10-10": {"08": bucket(100, 200)}}
        ),
        ("carol", "vless-reality"): traffic_entry(CAROL, (5000, 6000), (7, 8), CAROL_SEEN),
    }


def seed_golden(sandbox: TrafficSyncSandbox) -> None:
    sandbox.seed(golden_clients(), golden_inbounds(), golden_traffic(), golden_credential_traffic())


EXPECTED_AFTER_RUN1 = {
    "traffic_totals": [
        ("alice", ALICE_TROJAN, 10_050, 20_060, 160, 280, STAMP1, "traffic", None, STAMP1),
        ("bob", BOB, 1000, 2000, 40, 50, BOB_SEEN, "traffic", None, BOB_SEEN),
        ("carol", CAROL, 5000, 6000, 7, 8, CAROL_SEEN, "traffic", None, CAROL_SEEN),
    ],
    "traffic_history": [
        ("alice", "2026-04-21", 0, 3000, 4000),
        ("alice", "2026-10-21", 0, 500, 600),
        ("alice", "2026-10-21", 1, 50, 60),
        ("bob", "2026-10-10", 8, 100, 200),
        ("bob", "2026-10-15", 12, 900, 1800),
    ],
    "credential_traffic_totals": [
        ("alice", "trojan-tls", ALICE_TROJAN, 1000, 2000, 10, 20, TROJAN_SEEN, "traffic", None, TROJAN_SEEN),
        ("alice", "vless-reality", ALICE_VLESS, 9050, 18_060, 150, 260, STAMP1, "traffic", None, STAMP1),
        ("bob", "vless-reality", BOB, 1000, 2000, 40, 50, BOB_SEEN, "traffic", None, BOB_SEEN),
        ("carol", "vless-reality", CAROL, 5000, 6000, 7, 8, CAROL_SEEN, "traffic", None, CAROL_SEEN),
    ],
    "credential_traffic_history": [
        ("alice", "trojan-tls", "2026-04-21", 0, 500, 500),
        ("alice", "vless-reality", "2026-04-21", 0, 2500, 3500),
        ("alice", "vless-reality", "2026-10-21", 0, 500, 600),
        ("alice", "vless-reality", "2026-10-21", 1, 50, 60),
        ("bob", "vless-reality", "2026-10-10", 8, 100, 200),
    ],
}

EXPECTED_AFTER_RUN2 = {
    "traffic_totals": [
        ("alice", ALICE_TROJAN, 10_080, 20_100, 30, 40, STAMP2, "traffic", None, STAMP2),
        ("bob", BOB, 1005, 2030, 5, 30, STAMP2, "traffic", None, STAMP2),
        ("carol", CAROL, 5000, 6000, 0, 0, CAROL_SEEN, "traffic", None, CAROL_SEEN),
    ],
    "traffic_history": [
        ("alice", "2026-04-21", 0, 3000, 4000),
        ("alice", "2026-10-21", 0, 500, 600),
        ("alice", "2026-10-21", 1, 80, 100),
        ("bob", "2026-10-10", 8, 100, 200),
        ("bob", "2026-10-15", 12, 900, 1800),
        ("bob", "2026-10-21", 1, 5, 30),
    ],
    "credential_traffic_totals": [
        ("alice", "trojan-tls", ALICE_TROJAN, 1000, 2000, 0, 0, TROJAN_SEEN, "traffic", None, TROJAN_SEEN),
        ("alice", "vless-reality", ALICE_VLESS, 9080, 18_100, 30, 40, STAMP2, "traffic", None, STAMP2),
        ("bob", "vless-reality", BOB, 1005, 2030, 5, 30, STAMP2, "traffic", None, STAMP2),
        ("carol", "vless-reality", CAROL, 5000, 6000, 0, 0, CAROL_SEEN, "traffic", None, CAROL_SEEN),
    ],
    "credential_traffic_history": [
        ("alice", "trojan-tls", "2026-04-21", 0, 500, 500),
        ("alice", "vless-reality", "2026-04-21", 0, 2500, 3500),
        ("alice", "vless-reality", "2026-10-21", 0, 500, 600),
        ("alice", "vless-reality", "2026-10-21", 1, 80, 100),
        ("bob", "vless-reality", "2026-10-10", 8, 100, 200),
        ("bob", "vless-reality", "2026-10-21", 1, 5, 30),
    ],
}

EXPECTED_AFTER_RUN3 = {
    "traffic_totals": [
        ("alice", ALICE_TROJAN, 10_126, 20_157, 76, 97, STAMP3, "traffic", None, STAMP3),
        ("bob", BOB, 1005, 2030, 5, 30, STAMP2, "traffic", None, STAMP2),
        ("carol", CAROL, 5000, 6000, 0, 0, CAROL_SEEN, "traffic", None, CAROL_SEEN),
    ],
    "traffic_history": [
        ("alice", "2026-04-21", 0, 3000, 4000),
        ("alice", "2026-10-21", 0, 500, 600),
        ("alice", "2026-10-21", 1, 80, 100),
        ("alice", "2026-10-21", 2, 46, 57),
        ("bob", "2026-10-10", 8, 100, 200),
        ("bob", "2026-10-15", 12, 900, 1800),
        ("bob", "2026-10-21", 1, 5, 30),
    ],
    "credential_traffic_totals": [
        ("alice", "trojan-tls", ALICE_TROJAN, 1006, 2007, 6, 7, STAMP3, "traffic", None, STAMP3),
        ("alice", "vless-reality", ALICE_VLESS, 9120, 18_150, 70, 90, STAMP3, "traffic", None, STAMP3),
        ("bob", "vless-reality", BOB, 1005, 2030, 5, 30, STAMP2, "traffic", None, STAMP2),
        ("carol", "vless-reality", CAROL, 5000, 6000, 0, 0, CAROL_SEEN, "traffic", None, CAROL_SEEN),
    ],
    "credential_traffic_history": [
        ("alice", "trojan-tls", "2026-04-21", 0, 500, 500),
        ("alice", "trojan-tls", "2026-10-21", 2, 6, 7),
        ("alice", "vless-reality", "2026-04-21", 0, 2500, 3500),
        ("alice", "vless-reality", "2026-10-21", 0, 500, 600),
        ("alice", "vless-reality", "2026-10-21", 1, 80, 100),
        ("alice", "vless-reality", "2026-10-21", 2, 40, 50),
        ("bob", "vless-reality", "2026-10-10", 8, 100, 200),
        ("bob", "vless-reality", "2026-10-21", 1, 5, 30),
    ],
}


class TrafficSyncGoldenTests(unittest.TestCase):
    """Golden `xray-traffic-sync`: ожидания фиксируют поведение до VIREI-247 и после него не меняются.

    Три прогона по фикстурам `statsquery`: накопление через сброс счётчиков Xray, обрезка истории
    старше 6 месяцев по календарю часового пояса менеджера, восстановление пропусков
    `repair_retained_history_gaps` и клиент с ненулевыми итогами без истории (carol).
    """

    maxDiff = None

    def setUp(self) -> None:
        self.sandbox = TrafficSyncSandbox(self)
        seed_golden(self.sandbox)

    def test_three_runs_accumulate_totals_and_history(self) -> None:
        # Прогон 1 (01:30 по Москве): у alice/vless дельта 50/60, бакет 2026-04-20 обрезан,
        # bob получает 900/1800 в бакет своего последнего обновления (12:10 по Москве).
        output = self.sandbox.run(RUN1, "statsquery-run1.json")
        self.assertIn("Repaired retained traffic history gaps for clients: bob", output)
        self.assertEqual(self.sandbox.state(), EXPECTED_AFTER_RUN1)

        # Прогон 2 (01:45, после перезапуска Xray): счётчики меньше прежних и считаются заново
        # с нуля; дельта ложится в тот же часовой бакет, пропусков больше нет.
        output = self.sandbox.run(RUN2, "statsquery-run2.json")
        self.assertNotIn("Repaired", output)
        self.assertEqual(self.sandbox.state(), EXPECTED_AFTER_RUN2)

        # Прогон 3 (02:05): новый часовой бакет; у alice активны обе credentials.
        output = self.sandbox.run(RUN3, "statsquery-run3.json")
        self.assertNotIn("Repaired", output)
        self.assertEqual(self.sandbox.state(), EXPECTED_AFTER_RUN3)


def legacy_archive(path, *, sealed=False):
    """XR-REV-018. Собрать прежнюю очередь после rename без запуска устаревшей ротации."""
    stamp = access_log_files.next_traffic_archive_stamp(path, REPORT_TIME)
    ref = access_log_files.retain_traffic_archive(path, stamp)
    path.unlink()
    path.touch()
    copytruncate.archive_path(path, stamp).write_bytes(gzip.compress(ref.read_bytes()))
    if sealed:
        access_log_files.seal_traffic_archives(path)
        ref = ref.with_suffix(".sealed")
    return ref


class TrafficT5Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.sandbox = TrafficSyncSandbox(self, now=REPORT_TIME)
        self.box = self.sandbox.box
        seed_golden(self.sandbox)

    def access_log_state(self) -> dict:
        with closing(self.sandbox.open()) as connection:
            return sqlite_traffic.get_access_log_state(connection)

    def test_last_online_tracks_access_log_per_credential(self) -> None:
        access_log = self.box.paths.access_log
        access_log.write_bytes((FIXTURES / "access-prefix.log").read_bytes())
        self.sandbox.run(RUN1, "statsquery-run1.json")

        first_seen = ("2026-10-20T22:21:20Z", "access-log", "2026-10-20T22:21:20Z")
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:9], first_seen)
        self.assertEqual(self.sandbox.rows("credential_traffic_totals")[1][7:10], first_seen)

        with access_log.open("ab") as log:
            log.write((FIXTURES / "access-tail.log").read_bytes())
        # Повторяем счётчики: новое время берётся из журнала даже без дельты трафика.
        self.sandbox.run(RUN2, "statsquery-run1.json")

        latest_seen = ("2026-10-20T22:36:24Z", "access-log", "2026-10-20T22:36:24Z")
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:9], latest_seen)
        credentials = {row[:2]: row[7:10] for row in self.sandbox.rows("credential_traffic_totals")}
        self.assertEqual(credentials[("alice", "trojan-tls")], latest_seen)
        self.assertEqual(credentials[("alice", "vless-reality")], first_seen)

    def test_access_log_uses_known_email_independently_of_status(self) -> None:
        access_log = self.box.paths.access_log
        payload = (
            f"2026/10/20 22:21:20.1234 from tcp:[2001:db8::10]:51003 rejected tcp:one.example:443 email: {ALICE_VLESS}\n"
            "2026/10/20 22:22:20 from 192.0.2.14:52001 accepted tcp:one.example:443 email: alice|created=2025-11-01T10:00:00Z\n"
            "2026/10/20 22:23:20 from 192.0.2.14:52001 accepted tcp:one.example:443 [local ==> direct]\n"
            "2026/10/20 22:24:20 from 192.0.2.14:52001 accepted tcp:one.example:443 [local ==>"
        ).encode()
        access_log.write_bytes(payload)
        self.sandbox.run(RUN1, "statsquery-run1.json")

        seen = ("2026-10-20T22:21:20Z", "access-log", "2026-10-20T22:21:20Z")
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:9], seen)
        self.assertEqual(self.sandbox.rows("credential_traffic_totals")[1][7:10], seen)
        self.assertEqual(self.access_log_state()["offset"], payload.rfind(b"\n") + 1)

    def test_reads_unprocessed_access_log_tail_in_bounded_runs(self) -> None:
        """XR-REV-039 исправлен: чтение ограничено, граница неполной строки переносится на следующий прогон."""
        access_log = self.box.paths.access_log
        prefix = (FIXTURES / "access-prefix.log").read_bytes()
        tail = (FIXTURES / "access-tail.log").read_bytes()
        first_line, second_line = tail.splitlines(keepends=True)
        access_log.write_bytes(prefix)
        self.sandbox.run(RUN1, "statsquery-run1.json")
        with access_log.open("ab") as log:
            log.write(tail)

        reads = []
        original_open = Path.open

        def watch_access_log(path, *args, **kwargs):
            handle = original_open(path, *args, **kwargs)
            if path != access_log:
                return handle
            watched = mock.MagicMock(wraps=handle)
            watched.__enter__.return_value = watched
            watched.__exit__.side_effect = handle.__exit__

            def record_read(size=-1, /):
                offset = handle.tell()
                data = handle.read(size)
                reads.append((offset, size, len(data)))
                return data

            watched.read.side_effect = record_read
            return watched

        limit = 200
        first_offset = len(prefix) + len(first_line)
        final_offset = len(prefix) + len(tail)
        with (
            mock.patch.object(Path, "open", watch_access_log),
            mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", limit),
            mock.patch.object(accesslog, "parse_access_line", wraps=accesslog.parse_access_line) as parse,
        ):
            self.sandbox.run(RUN2, "statsquery-run1.json")
            self.assertEqual(self.access_log_state()["offset"], first_offset)
            self.sandbox.run(RUN3, "statsquery-run1.json")
            self.assertEqual(self.access_log_state()["offset"], final_offset)
            self.sandbox.run(RUN3, "statsquery-run1.json")
            self.assertEqual(self.access_log_state()["offset"], final_offset)

        self.assertEqual(parse.call_args_list, [mock.call(first_line.decode()), mock.call(second_line.decode())])
        self.assertEqual(reads, [
            (len(prefix) - 1, 1, 1), (len(prefix), limit - 1, limit - 1),
            (first_offset - 1, 1, 1), (first_offset, limit - 1, len(second_line)),
            (final_offset - 1, 1, 1), (final_offset, limit - 1, 0),
        ])
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6], "2026-10-20T22:36:24Z")

    def test_resumes_partial_utf8_record_when_xray_appends_its_end(self) -> None:
        access_log = self.box.paths.access_log
        prefix = (FIXTURES / "access-prefix.log").read_bytes()
        first_line = (FIXTURES / "access-tail.log").read_bytes().splitlines()[0]
        line = first_line.replace(b"three.example", "café.example".encode()) + b"\r\n"
        split = line.index("é".encode()) + 1
        access_log.write_bytes(prefix + line[:split])
        self.sandbox.run(RUN1, "statsquery-run1.json")
        self.assertEqual(self.access_log_state()["offset"], len(prefix))

        with access_log.open("ab") as log:
            log.write(line[split:])
        with mock.patch.object(accesslog, "parse_access_line", wraps=accesslog.parse_access_line) as parse:
            # С учётом байта перед смещением LF находится ровно на границе порции.
            with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", len(line) + 1):
                self.sandbox.run(RUN2, "statsquery-run1.json")
            self.sandbox.run(RUN3, "statsquery-run1.json")
        parse.assert_called_once_with(line.decode())
        self.assertEqual(self.access_log_state()["offset"], len(prefix) + len(line))
        self.assertEqual(self.sandbox.rows("credential_traffic_totals")[0][7], "2026-10-20T22:36:24Z")

    def test_restarts_at_file_beginning_after_truncation_or_rotation(self) -> None:
        access_log = self.box.paths.access_log
        prefix = (FIXTURES / "access-prefix.log").read_bytes()
        tail = (FIXTURES / "access-tail.log").read_bytes()
        access_log.write_bytes(prefix)
        self.sandbox.run(RUN1, "statsquery-run1.json")
        initial = self.access_log_state()

        shorter = tail.splitlines(keepends=True)[0]
        access_log.write_bytes(shorter)
        self.assertEqual(access_log.stat().st_ino, initial["inode"])
        self.sandbox.run(RUN2, "statsquery-run1.json")
        self.assertEqual(self.access_log_state()["offset"], len(shorter))
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6], "2026-10-20T22:36:24Z")

        access_log.rename(access_log.with_suffix(".log.1"))
        rotated = tail.replace(b"22:36:24", b"22:51:24")
        access_log.write_bytes(rotated)
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertNotEqual(initial["inode"], self.access_log_state()["inode"])
        self.assertEqual(self.access_log_state()["inode"], access_log.stat().st_ino)
        self.assertEqual(self.access_log_state()["offset"], len(rotated))
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6], "2026-10-20T22:51:24Z")

    def test_skips_oversized_record_through_its_newline(self) -> None:
        access_log = self.box.paths.access_log
        limit = 256
        skipped = b"x" * limit + (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[0]
        following = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        access_log.write_bytes(skipped + following)
        with (
            mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", limit),
            mock.patch.object(accesslog, "parse_access_line", wraps=accesslog.parse_access_line) as parse,
        ):
            self.sandbox.run(RUN1, "statsquery-run1.json")
            self.assertEqual(self.access_log_state()["offset"], limit)
            self.sandbox.run(RUN2, "statsquery-run1.json")
            self.assertEqual(self.access_log_state()["offset"], len(skipped))
            self.sandbox.run(RUN3, "statsquery-run1.json")
        parse.assert_called_once_with(following.decode())
        self.assertEqual(self.access_log_state()["offset"], len(skipped) + len(following))

    def test_truncation_ends_the_legacy_horizon_before_new_events(self) -> None:
        path = self.box.paths.access_log
        other = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        path.write_bytes(other * 4)
        inode = path.stat().st_ino
        stats = {ALICE_VLESS: (150, 260), ALICE_TROJAN: (125, 240)}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            self.sandbox.run(RUN2, stats)
            self.assertGreater(self.access_log_state()["offset"], len(accepted))
            path.write_bytes(accepted)
            self.assertEqual(path.stat().st_ino, inode)
            self.sandbox.run(RUN3, stats)

        self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_040, 20_040))
        trojan = self.sandbox.rows("credential_traffic_totals")[0]
        self.assertEqual(trojan[1], "trojan-tls")
        self.assertEqual(trojan[7:10], ("2026-10-20T22:36:24Z", "access-log", "2026-10-20T22:36:24Z"))

    def test_truncation_resolves_a_stats_sample_waiting_for_previous_contents(self) -> None:
        path = self.box.paths.access_log
        other = b"x" * 63 + b"\n"
        path.write_bytes(other * 10)
        inode = path.stat().st_ino
        stats = {ALICE_VLESS: (101, 201), ALICE_TROJAN: (10, 20)}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            self.sandbox.run(RUN2, stats)
            self.assertEqual(self.access_log_state()["offset"], 256)
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][6], ALICE_SEEN)
            path.write_bytes(other)
            self.assertEqual(path.stat().st_ino, inode)
            self.sandbox.run(RUN3, stats)

        self.assertEqual(self.access_log_state()["offset"], len(other))
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:9], (STAMP2, "traffic", None))
        with closing(self.sandbox.open()) as connection:
            self.assertEqual(sqlite_traffic.get_pending_access(connection), {})

    def _start_queued_truncation(self):
        path = self.box.paths.access_log
        filler = b"x" * 63 + b"\n"
        path.write_bytes(filler * 20)
        with mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0):
            self.assertEqual(rotation.rotate_raw_logs(log=lambda _: None), 0)
        archive, = access_log_files.traffic_archives(path)
        path.write_bytes(filler * 10)
        return path, archive

    def test_truncation_while_reading_archive_keeps_legacy_owner_from_old_contents(self) -> None:
        """XR-REV-018. Границы и курсор относятся к поколению, независимо от inode указателя."""
        path, archive = self._start_queued_truncation()
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        stats = {ALICE_VLESS: (150, 260), ALICE_TROJAN: (125, 240)}
        old = path.stat()
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            self.sandbox.run(RUN2, stats)
            with closing(self.sandbox.open()) as connection:
                pending = sqlite_traffic.get_pending_access(connection)
            self.assertEqual(pending["legacyHorizons"]["alice"], [copytruncate.active_generation(path, old), old.st_size])

            path.write_bytes(accepted)
            self.assertEqual(path.stat().st_ino, old.st_ino)
            self.sandbox.run(RUN3, stats)
            self.assertTrue(archive.exists())
            self.assertEqual(self.access_log_state()["inode"], copytruncate.Generation.read(archive).previous)
            for _ in range(6):
                self.sandbox.run(RUN3, stats)

        self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_040, 20_040))
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:36:24Z")
        self.assertEqual(self.access_log_state()["offset"], len(accepted))

    def test_truncation_while_reading_archive_resolves_old_online_sample_separately(self) -> None:
        path, archive = self._start_queued_truncation()
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        stats = {ALICE_VLESS: (100, 200), ALICE_TROJAN: (12, 22)}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            self.sandbox.run(RUN2, stats)
            path.write_bytes(accepted)
            self.sandbox.run(RUN3, stats)
            self.assertTrue(archive.exists())
            for _ in range(6):
                self.sandbox.run(RUN3, stats)

        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:9], (STAMP2, "traffic", "2026-10-20T22:36:24Z"))
        self.assertEqual(self.access_log_state()["offset"], len(accepted))
        with closing(self.sandbox.open()) as connection:
            self.assertEqual(sqlite_traffic.get_pending_access(connection), {})

    def test_peak_memory_stays_bounded_for_large_access_log_tails(self) -> None:
        access_log = self.box.paths.access_log
        line = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        block = line * (65536 // len(line))
        mib = 1024 * 1024
        limit = traffic_sync.ACCESS_LOG_READ_LIMIT
        peaks = []
        for size in (4 * mib, 32 * mib):
            with access_log.open("wb") as log:
                for _ in range((size + len(block) - 1) // len(block)):
                    log.write(block)
            with closing(self.sandbox.open()) as connection:
                sqlite_traffic.upsert_access_log_state(connection, {"path": str(access_log), "offset": 0})

            tracemalloc.start()
            try:
                self.sandbox.run(RUN2, "statsquery-run1.json")
                peaks.append(tracemalloc.get_traced_memory()[1])
            finally:
                tracemalloc.stop()
            self.assertEqual(self.access_log_state()["offset"], limit // len(line) * len(line))

        self.assertLess(max(peaks), 3 * mib, peaks)
        self.assertLess(abs(peaks[1] - peaks[0]), 256 * 1024, peaks)

    def test_legacy_counters_follow_first_credential_past_limit_across_reset(self) -> None:
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        unknown = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        self.box.paths.access_log.write_bytes(unknown * 5 + accepted)
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 400):
            self.sandbox.run(RUN1, {ALICE_VLESS: (150, 260), ALICE_TROJAN: (125, 240)})
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_000, 20_000))
            self.sandbox.run(RUN2, {ALICE_VLESS: (3, 4), ALICE_TROJAN: (5, 7)})
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_000, 20_000))
            self.sandbox.run(RUN3, {ALICE_VLESS: (3, 4), ALICE_TROJAN: (5, 7)})

        self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:6], (10_023, 20_031, 8, 11))
        credentials = {row[1]: row[3:5] for row in self.sandbox.rows("credential_traffic_totals") if row[0] == "alice"}
        self.assertEqual(credentials, {"trojan-tls": (10_020, 20_027), "vless-reality": (3, 4)})
        self.assertIn(("alice", "2026-10-21", 1, 23, 31), self.sandbox.rows("traffic_history"))
        with closing(self.sandbox.open()) as connection:
            self.assertEqual(sqlite_traffic.get_pending_access(connection), {})

    def test_catch_up_uses_access_time_or_keeps_the_actual_stats_sample_time(self) -> None:
        unknown = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        self.box.paths.access_log.write_bytes(unknown * 2 + accepted)
        stats = {ALICE_VLESS: (100, 200), ALICE_TROJAN: (11, 25), BOB: (45, 52)}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            self.sandbox.run(RUN2, stats)
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][6], ALICE_SEEN)
            self.sandbox.run(RUN3, stats)

        rows = {row[0]: row[6:9] for row in self.sandbox.rows("traffic_totals")}
        self.assertEqual(rows["alice"], ("2026-10-20T22:36:24Z", "access-log", "2026-10-20T22:36:24Z"))
        self.assertEqual(rows["bob"], (STAMP2, "traffic", None))

    def test_legacy_owner_is_resolved_at_first_sample_boundary_during_append(self) -> None:
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        unknown = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        later = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        path = self.box.paths.access_log
        path.write_bytes(unknown * 4)
        samples = {ALICE_VLESS: (150, 260), ALICE_TROJAN: (125, 240)}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 400):
            self.sandbox.run(RUN1, samples)
            with path.open("ab") as log:
                log.write(later)
            self.sandbox.run(RUN2, samples)
            self.assertEqual(self.access_log_state()["offset"], 4 * len(unknown))
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_040, 20_040))
            self.sandbox.run(RUN3, samples)
        credentials = {row[1]: row[3:5] for row in self.sandbox.rows("credential_traffic_totals") if row[0] == "alice"}
        self.assertEqual(credentials, {"vless-reality": (10_040, 20_040), "trojan-tls": (0, 0)})

    def test_partial_line_keeps_cursor_without_deferring_legacy_samples(self) -> None:
        path = self.box.paths.access_log
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        path.write_bytes(accepted[:10])
        for extra, instant in enumerate((RUN1, RUN2, RUN3)):
            stats = {ALICE_VLESS: (150 + extra, 260 + extra), ALICE_TROJAN: (125 + extra, 240 + extra)}
            self.sandbox.run(instant, stats)
            self.assertEqual(self.access_log_state()["offset"], 0)
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_040 + extra * 2, 20_040 + extra * 2))

        with path.open("ab") as log:
            log.write(accepted[10:])
        with mock.patch.object(accesslog, "parse_access_line", wraps=accesslog.parse_access_line) as parser:
            self.sandbox.run(RUN3, stats)
            self.sandbox.run(RUN3, stats)

        parser.assert_called_once_with(accepted.decode())
        self.assertEqual(self.access_log_state()["offset"], len(accepted))
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:36:24Z")

    def test_catch_up_at_partial_line_completes_legacy_sample_from_prior_batch(self) -> None:
        path = self.box.paths.access_log
        other = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        path.write_bytes(other * 4 + b"2026/10/20")
        samples = {ALICE_VLESS: (150, 260), ALICE_TROJAN: (125, 240)}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            self.sandbox.run(RUN2, samples)
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_000, 20_000))
            self.sandbox.run(RUN3, samples)

        self.assertEqual(self.access_log_state()["offset"], len(other) * 4)
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_040, 20_040))

    def test_partial_line_completed_after_initial_snapshot_cannot_choose_legacy_owner(self) -> None:
        path = self.box.paths.access_log
        other = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        path.write_bytes(other * 4 + accepted[:10])
        samples = {ALICE_VLESS: (150, 260), ALICE_TROJAN: (125, 240)}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            self.sandbox.run(RUN2, samples)
            with path.open("ab") as log:
                log.write(accepted[10:])
            self.sandbox.run(RUN3, samples)
            self.sandbox.run(RUN3, samples)

        self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_040, 20_040))
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:36:24Z")

    def test_old_access_event_does_not_hide_newer_stats_sample(self) -> None:
        unknown = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        self.box.paths.access_log.write_bytes(unknown * 2 + accepted)
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            self.sandbox.run(RUN2, {ALICE_VLESS: (100, 200), ALICE_TROJAN: (10, 20)})
            self.sandbox.run(RUN3, {ALICE_VLESS: (100, 200), ALICE_TROJAN: (11, 25)})

        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:9], (STAMP3, "traffic", "2026-10-20T22:36:24Z"))

    def test_old_access_event_does_not_hide_later_staged_legacy_delta(self) -> None:
        self._check_staged_legacy_online(append_matching_event=False)

    def test_later_access_event_overrides_stats_time_in_its_staged_legacy_interval(self) -> None:
        self._check_staged_legacy_online(append_matching_event=True)

    def _check_staged_legacy_online(self, *, append_matching_event: bool) -> None:
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        unknown = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        path = self.box.paths.access_log
        path.write_bytes(unknown * 4 + accepted.replace(b"22:36:24", b"22:20:00"))
        old = "2026-10-20T22:20:00Z"
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            self.sandbox.run(RUN1, {ALICE_VLESS: (0, 0), ALICE_TROJAN: (125, 240)})
            if append_matching_event:
                with path.open("ab") as log:
                    log.write(accepted.replace(b"22:36:24", b"22:41:00"))
            samples = {ALICE_VLESS: (0, 0), ALICE_TROJAN: (130, 245)}
            self.sandbox.run(RUN2, samples)
            self.sandbox.run(RUN3, samples)
            if append_matching_event:
                self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:10], (old, "access-log", old, STAMP2))
                self.assertLess(self.access_log_state()["offset"], path.stat().st_size)
                with closing(self.sandbox.open()) as connection:
                    pending = sqlite_traffic.get_pending_access(connection)["online"][ALICE_TROJAN]
                self.assertEqual(pending["observations"][0]["stamp"], STAMP2)
                self.sandbox.run(RUN3, samples)
                latest = "2026-10-20T22:41:00Z"
                expected = (latest, "access-log", latest, STAMP2)
            else:
                expected = (STAMP2, "traffic", old, STAMP2)

        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:10], expected)
        credentials = {row[:2]: row[7:11] for row in self.sandbox.rows("credential_traffic_totals")}
        self.assertEqual(credentials["alice", "trojan-tls"], expected)
        self.assertEqual(self.access_log_state()["offset"], path.stat().st_size)
        with closing(self.sandbox.open()) as connection:
            self.assertEqual(sqlite_traffic.get_pending_access(connection), {})

    def test_stats_online_advances_while_new_samples_and_unread_log_keep_growing(self) -> None:
        path = self.box.paths.access_log
        other = b"x" * 63 + b"\n"
        path.write_bytes(other * 8)
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            for step in range(7):
                if step:
                    with path.open("ab") as log:
                        log.write(other * 4)
                samples = {ALICE_VLESS: (101 + step, 201 + step), ALICE_TROJAN: (10, 20)}
                self.sandbox.run(RUN2 + timedelta(minutes=step), samples)
                if step == 2:
                    self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:8], (STAMP2, "traffic"))

            self.assertEqual(self.access_log_state()["offset"], 1408)
            self.assertGreater(path.stat().st_size, self.access_log_state()["offset"])
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][6], "2026-10-20T22:48:00Z")
            for _ in range(4):
                self.sandbox.run(RUN3, samples)

        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:8], ("2026-10-20T22:51:00Z", "traffic"))

    def test_access_event_resolves_only_the_pending_stats_interval_it_belongs_to(self) -> None:
        path = self.box.paths.access_log
        other = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        path.write_bytes(other * 4 + accepted)
        latest = RUN2 + timedelta(minutes=1)
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            self.sandbox.run(RUN2, {ALICE_VLESS: (100, 200), ALICE_TROJAN: (11, 21)})
            with path.open("ab") as log:
                log.write(other * 4)
            samples = {ALICE_VLESS: (100, 200), ALICE_TROJAN: (12, 22)}
            self.sandbox.run(latest, samples)
            self.sandbox.run(RUN3, samples)
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:8], ("2026-10-20T22:36:24Z", "access-log"))
            for _ in range(3):
                self.sandbox.run(RUN3, samples)

        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:9],
                         ("2026-10-20T22:46:00Z", "traffic", "2026-10-20T22:36:24Z"))

    def test_copytruncate_without_database_preserves_legacy_ownership_and_history(self):
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        path = self.box.paths.access_log
        filler = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        path.write_bytes(filler * 5 + accepted)
        stats = {ALICE_VLESS: (3, 4), ALICE_TROJAN: (5, 7)}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 400):
            self.sandbox.run(RUN1, {ALICE_VLESS: (150, 260), ALICE_TROJAN: (125, 240)})
            original = self.access_log_state()
            db = self.sandbox.db_path
            offline = db.rename(db.with_suffix(".offline"))
            try:
                for _ in range(2):
                    self.assertEqual(rotation.rotate_raw_logs(), 1)
                    self.assertFalse(db.exists())
                    path.write_bytes(filler * 7)
            finally:
                offline.rename(db)
            self.assertEqual(self.access_log_state(), original)
            self.assertEqual(len(access_log_files.traffic_archives(path)), 2)
            with mock.patch.object(accesslog, "parse_access_line", wraps=accesslog.parse_access_line) as parse:
                for _ in range(14):
                    self.sandbox.run(RUN3, stats)
                self.assertEqual(parse.call_count, 20 - original["offset"] // len(filler))
                self.assertEqual(parse.call_args_list.count(mock.call(accepted.decode())), 1)
        self.assertEqual(access_log_files.traffic_archives(path), [])
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:6], (10_023, 20_031, 8, 11))
        totals = {row[1]: row[3:5] for row in self.sandbox.rows("credential_traffic_totals") if row[0] == "alice"}
        self.assertEqual(totals, {"trojan-tls": (10_020, 20_027), "vless-reality": (3, 4)})
        # Первый замер и сброс Stats API попали в разные часы зоны менеджера.
        history = self.sandbox.rows("traffic_history")
        self.assertIn(("alice", "2026-10-21", 1, 15, 20), history)
        self.assertIn(("alice", "2026-10-21", 2, 8, 11), history)
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:36:24Z")
        with closing(self.sandbox.open()) as connection:
            self.assertEqual(sqlite_traffic.get_pending_access(connection), {})

    def test_pending_online_windows_remain_separate_across_rotations(self):
        path = self.box.paths.access_log
        filler = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        path.write_bytes(filler * 4 + accepted)
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            self.sandbox.run(RUN2, {ALICE_VLESS: (100, 200), ALICE_TROJAN: (11, 21)})
            self.assertEqual(rotation.rotate_raw_logs(), 0)
            path.write_bytes(filler * 6)
            stats = {ALICE_VLESS: (100, 200), ALICE_TROJAN: (12, 22)}
            self.sandbox.run(RUN2 + timedelta(minutes=1), stats)
            self.assertEqual(rotation.rotate_raw_logs(), 0)
            self.sandbox.run(RUN3, stats)
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:8], ("2026-10-20T22:36:24Z", "access-log"))
            for _ in range(6):
                self.sandbox.run(RUN3, stats)
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:9],
                         ("2026-10-20T22:46:00Z", "traffic", "2026-10-20T22:36:24Z"))

    def test_partial_tail_is_never_joined_to_new_generation_and_retry_skips_consumed_bytes(self):
        path = self.box.paths.access_log
        first, second = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)
        path.write_bytes(first + second[:-1])
        stats = "statsquery-run1.json"
        self.sandbox.run(RUN2, stats)
        self.assertEqual(self.access_log_state()["offset"], len(first))
        self.assertEqual(rotation.rotate_raw_logs(), 0)
        path.write_bytes(second + first * 3)
        with mock.patch.object(accesslog, "parse_access_line", wraps=accesslog.parse_access_line) as parse:
            with mock.patch.object(traffic_sync, "remove_traffic_archive", side_effect=OSError("interrupted")):
                self.sandbox.run(RUN3, stats)
            self.assertEqual(self.access_log_state()["offset"], len(first) + len(second) - 1)
            for _ in range(3):
                self.sandbox.run(RUN3, stats)
            self.assertEqual(parse.call_args_list, [mock.call(line.decode()) for line in (second, first, first, first)])
        self.assertEqual(self.access_log_state()["offset"], path.stat().st_size)

    def test_managed_rotation_preserves_unread_tail_and_late_append(self) -> None:
        """XR-REV-018. Поздняя запись через старый дескриптор уже в новом поколении."""
        path = self.box.paths.access_log
        unknown = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        first, second = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)
        current = first.replace(b"22:36:24", b"22:51:24")
        path.write_bytes(unknown * 2 + first)
        inode = path.stat().st_ino
        with (
            mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310),
            mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0),
            mock.patch.object(accesslog, "parse_access_line", wraps=accesslog.parse_access_line) as parse,
        ):
            self.sandbox.run(RUN1, "statsquery-run1.json")
            self.assertEqual(self.access_log_state()["offset"], len(unknown) * 2)

            with path.open("ab", buffering=0) as old_xray_log:
                self.assertEqual(rotation.rotate_raw_logs(), 0)
                old_xray_log.write(second)
                old_xray_log.write(current)
            self.assertEqual(path.stat().st_ino, inode)
            self.assertEqual(path.read_bytes(), second + current)
            archive, = access_log_files.traffic_archives(path)
            self.assertEqual(copytruncate.Generation.read(archive).previous, inode)
            self.sandbox.run(RUN2, "statsquery-run1.json")
            self.assertFalse(archive.exists())
            for _ in range(2):
                self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertEqual(parse.call_args_list, [
            mock.call(line.decode()) for line in (unknown, unknown, first, second, current)
        ])
        self.assertEqual(self.access_log_state()["inode"], copytruncate.active_generation(path, path.stat()))
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6], "2026-10-20T22:51:24Z")

    def test_retry_rotation_compacts_each_inode_once_after_interruption_before_rename(self) -> None:
        """XR-REV-018. Старая лишняя ссылка не должна войти в новую очередь."""
        path = self.box.paths.access_log
        earlier = b"earlier log record\n"
        later = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        path.write_bytes(earlier)
        messages = []
        with (
            mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0),
            mock.patch.object(rotation, "record_rotation_error"),
            mock.patch.object(rotation, "MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES", 0),
        ):
            previous = legacy_archive(path, sealed=True)
            path.write_bytes(later)
            old_inode = path.stat().st_ino
            stamp = access_log_files.next_traffic_archive_stamp(path, RUN3)
            dangling = access_log_files.retain_traffic_archive(path, stamp)
            self.assertEqual(dangling.stat().st_ino, old_inode)
            self.assertNotEqual(previous.stat().st_ino, old_inode)
            self.assertEqual(rotation.rotate_raw_logs(log=messages.append), 0, messages)

        self.assertFalse(dangling.exists())
        references = access_log_files.traffic_archives(path)
        self.assertEqual(len(references), 2)
        self.assertEqual(copytruncate.Generation.read(references[-1]).previous, old_inode)
        self.assertTrue(all(item.with_suffix(".index").exists() for item in references))
        payloads = [gzip.decompress(item.read_bytes()) for item in sorted(path.parent.glob(f"{path.name}.*.gz"))]
        self.assertEqual(payloads, [earlier, later])
        with mock.patch.object(accesslog, "parse_access_line", wraps=accesslog.parse_access_line) as parse:
            for _ in range(3):
                self.sandbox.run(RUN3, "statsquery-run1.json")

        self.assertEqual(parse.call_args_list, [mock.call(earlier.decode()), mock.call(later.decode())])
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:36:24Z")

    def test_unfinished_rotation_does_not_treat_the_current_log_as_closed(self) -> None:
        path = self.box.paths.access_log
        record = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        path.write_bytes(record[:-10])
        access_log_files.retain_traffic_archive(path, "20261020-223000000000Z")
        result = self.box.run_cli("traffic-sync", "--quiet", "--archive-catch-up")
        self.assertEqual((result.exit_code, result.stdout, result.stderr), (0, "", ""))
        self.assertEqual(self.access_log_state(), {})
        self.sandbox.run(RUN2, "statsquery-run1.json")
        self.assertEqual(self.access_log_state()["offset"], 0)
        self.assertIsNone(self.sandbox.rows("traffic_totals")[0][8])

        with path.open("ab") as writer:
            writer.write(record[-10:])
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertEqual(self.access_log_state()["offset"], len(record))
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:36:24Z")

    def test_open_archive_is_drained_after_xray_resumes_writing_active_log(self) -> None:
        """XR-REV-018. Проверяем совместимость со старым .open после неудачного рестарта."""
        path = self.box.paths.access_log
        first = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        path.write_bytes(first)
        legacy_archive(path)
        archive, = access_log_files.traffic_archives(path)
        self.sandbox.run(RUN2, "statsquery-run1.json")
        self.assertTrue(archive.exists())
        path.write_bytes(first.replace(b"22:36:24", b"22:51:24"))
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertFalse(archive.exists())
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6], "2026-10-20T22:51:24Z")

    def test_legacy_horizon_stays_in_archive_when_xray_is_still_writing_to_it(self) -> None:
        """XR-REV-018. Старый .open остаётся доступным для поздней записи."""
        path = self.box.paths.access_log
        other = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        later = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = 'alice'")
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = 'alice'")
        path.write_bytes(other * 4)
        before = path.stat()
        stats = {ALICE_VLESS: (150, 260), ALICE_TROJAN: (125, 240)}
        with path.open("ab") as old_log, mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            legacy_archive(path)
            self.sandbox.run(RUN2, stats)
            with closing(self.sandbox.open()) as connection:
                pending = sqlite_traffic.get_pending_access(connection)
            self.assertEqual(pending["legacyHorizons"]["alice"], [before.st_ino, before.st_size])
            old_log.write(later)
            old_log.flush()
            self.sandbox.run(RUN3, stats)
            self.sandbox.run(RUN3, stats)

        self.assertEqual(path.stat().st_size, 0)
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][2:4], (10_040, 20_040))
        trojan = self.sandbox.rows("credential_traffic_totals")[0]
        self.assertEqual(trojan[1], "trojan-tls")
        self.assertEqual(trojan[7:10], ("2026-10-20T22:36:24Z", "access-log", "2026-10-20T22:36:24Z"))

    def test_drained_open_archive_does_not_delay_stats_with_empty_active_log(self) -> None:
        """XR-REV-018. Старая очередь .open обрабатывается до нового журнала."""
        path = self.box.paths.access_log
        other = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        path.write_bytes(other * 4)
        legacy_archive(path)
        stats = {ALICE_VLESS: (101, 201), ALICE_TROJAN: (10, 20)}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310):
            self.sandbox.run(RUN2, stats)
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][6], ALICE_SEEN)
            self.sandbox.run(RUN3, stats)
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][6:9], (STAMP2, "traffic", None))
        self.assertEqual(path.read_bytes(), b"")
        self.assertEqual(len(access_log_files.traffic_archives(path)), 1)

    def test_two_rotations_at_same_time_keep_both_unread_logs(self) -> None:
        """XR-REV-018. Оба поколения доступны раздельно в gzip."""
        path = self.box.paths.access_log
        first, second = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)
        with (
            mock.patch.object(rotation, "datetime", wraps=datetime) as wall_time,
            mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0),
        ):
            wall_time.now.return_value = RUN2
            for line in (first, second):
                path.write_bytes(line)
                self.assertEqual(rotation.rotate_raw_logs(), 0)

        self.assertEqual([gzip.decompress(item.read_bytes()) for item in sorted(path.parent.glob("access.log.*.gz"))],
                         [first, second])
        self.assertEqual(len(access_log_files.traffic_archives(path)), 2)
        self.assertEqual(len(list(path.parent.glob(f"{path.name}.*.gz"))), 2)
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertEqual(access_log_files.traffic_archives(path), [])
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:36:24Z")

    def test_second_open_archive_allows_first_to_be_drained_with_empty_live_log(self) -> None:
        """XR-REV-018. Оба .open остались от прежних ротаций."""
        path = self.box.paths.access_log
        first = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        later = first.replace(b"22:36:24", b"22:51:24")
        for line in (first, later):
            path.write_bytes(line)
            legacy_archive(path)

        self.assertEqual(len(access_log_files.traffic_archives(path)), 2)
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertEqual(len(access_log_files.traffic_archives(path)), 1)
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:51:24Z")

    def test_scheduled_extra_runs_drain_archives_and_leave_active_log_for_regular_run(self) -> None:
        path = self.box.paths.access_log
        other = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        with (
            mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0),
            mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 310),
        ):
            for line in (accepted, accepted.replace(b"22:36:24", b"22:40:24")):
                path.write_bytes(other * 2 + line)
                self.assertEqual(rotation.rotate_raw_logs(), 0)
            path.write_bytes(accepted.replace(b"22:36:24", b"22:51:24"))

            self.sandbox.run(RUN3, "statsquery-run1.json")
            self.assertEqual(len(access_log_files.traffic_archives(path)), 2)
            for _ in range(3):
                result = self.box.run_cli("traffic-sync", "--archive-catch-up", "--quiet")
                self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(access_log_files.traffic_archives(path), [])
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:40:24Z")

            calls = len(self.box.processes.calls)
            result = self.box.run_cli("traffic-sync", "--archive-catch-up", "--quiet")
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(len(self.box.processes.calls), calls)
            self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:40:24Z")

        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:51:24Z")

    def test_compacted_archive_resumes_at_original_offset_under_read_limit(self) -> None:
        """XR-REV-018. Индекс хранит позицию прежнего поколения сразу после ротации."""
        path = self.box.paths.access_log
        limit = traffic_sync.ACCESS_LOG_READ_LIMIT
        filler = (FIXTURES / "access-prefix.log").read_bytes().splitlines(keepends=True)[1]
        first, second = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)
        middle = filler * (limit // len(filler) + 1)
        contents = first + middle + second + middle + first.replace(b"22:36:24", b"22:51:24")
        path.write_bytes(contents)
        inode = path.stat().st_ino

        seen = []
        iter_events = accesslog.iter_traffic_events

        def remember_events(data, start):
            for offset, event in iter_events(data, start):
                if event.email == ALICE_TROJAN:
                    seen.append(offset)
                yield offset, event

        inflated = []
        create_decoder = indexed_gzip.zlib.decompressobj

        def record_inflation(*args, **kwargs):
            decoder = create_decoder(*args, **kwargs)
            wrapped = mock.Mock(wraps=decoder)

            def decompress(payload, length):
                data = decoder.decompress(payload, length)
                inflated.append(len(data))
                wrapped.eof = decoder.eof
                return data

            wrapped.decompress.side_effect = decompress
            return wrapped

        with mock.patch.object(traffic_sync, "iter_traffic_events", remember_events):
            self.sandbox.run(RUN2, "statsquery-run1.json")
            offset = self.access_log_state()["offset"]
            self.assertGreater(offset, limit - len(filler))
            with (
                mock.patch.object(rotation, "MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES", limit),
                mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0),
            ):
                self.assertEqual(rotation.rotate_raw_logs(), 0)

            reference, = access_log_files.traffic_archives(path)
            compressed, = path.parent.glob(f"{path.name}.*.gz")
            index = reference.with_suffix(".index")
            self.assertEqual(copytruncate.Generation.read(reference).previous, inode)
            self.assertEqual(path.stat().st_ino, inode)
            self.assertNotEqual(reference.stat().st_ino, inode)
            self.assertEqual(gzip.decompress(compressed.read_bytes()), contents)
            self.assertTrue(index.exists())
            self.assertEqual(self.access_log_state()["offset"], offset)

            with mock.patch.object(indexed_gzip.zlib, "decompressobj", side_effect=record_inflation):
                for _ in range(3):
                    inflated.clear()
                    result = self.box.run_cli("traffic-sync", "--archive-catch-up", "--quiet")
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    self.assertLessEqual(sum(inflated), limit)
                    if not reference.exists():
                        break

        self.assertEqual(seen, [len(first), len(first) + len(middle) + len(second), len(contents)])
        self.assertEqual(self.access_log_state()["offset"], len(contents))
        self.assertFalse(reference.exists())
        self.assertFalse(index.exists())
        self.assertTrue(compressed.exists())

    def test_retention_waits_for_both_readers_of_expired_compressed_archive(self) -> None:
        """VIREI-269. Истечение срока больше не удаляет новое поколение из очереди трафика."""
        path = self.box.paths.access_log
        path.write_bytes((FIXTURES / "access-tail.log").read_bytes())
        with (
            mock.patch.object(rotation, "MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES", 0),
            mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0),
        ):
            self.assertEqual(rotation.rotate_raw_logs(), 0)
        reference, = access_log_files.traffic_archives(path)
        compressed, = path.parent.glob(f"{path.name}.*.gz")
        index = reference.with_suffix(".index")
        self.assertTrue(index.exists())
        expired = (RUN3 - timedelta(days=2)).timestamp()
        os.utime(compressed, (expired, expired))

        self.assertEqual(raw_logs.prune_rotated_logs(path, 1, now=RUN3), 0)
        self.assertEqual(activity_sync.sync_activity(lambda _: None), 0)
        self.assertEqual(raw_logs.prune_rotated_logs(path, 1, now=RUN3), 0)
        self.assertTrue(index.exists())
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertFalse(reference.exists())
        self.assertEqual(raw_logs.prune_rotated_logs(path, 1, now=RUN3), 1)
        self.assertFalse(compressed.exists())
        self.assertFalse(reference.exists())
        self.assertFalse(index.exists())

    def test_retention_keeps_recent_append_to_a_rotated_log_after_failed_restart(self) -> None:
        self._check_recent_append_retention(compact=False)

    def test_retention_age_follows_recent_append_when_the_queue_is_compressed(self) -> None:
        self._check_recent_append_retention(compact=True)

    def _check_recent_append_retention(self, *, compact: bool) -> None:
        """XR-REV-018. Старую .open закрывает сама ротация только после записи в новый журнал."""
        path = self.box.paths.access_log
        first = b"old log line\n"
        path.write_bytes(first)
        accepted = (FIXTURES / "access-tail.log").read_bytes().splitlines(keepends=True)[0]
        now = raw_logs.datetime.now(timezone.utc)
        expired = (now - timedelta(days=2)).timestamp()
        with (
            path.open("ab") as writer,
            mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0),
            mock.patch.object(rotation, "record_rotation_error"),
            mock.patch.object(rotation.settings, "xray_access_log_retention_days", return_value=1),
            mock.patch.object(
                rotation, "MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES", 0 if compact else rotation.MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES,
            ),
        ):
            oldest = legacy_archive(path)
            compressed, = path.parent.glob(f"{path.name}.*.gz")
            os.utime(compressed, (expired, expired))
            self.assertEqual(rotation.rotate_raw_logs(), 0)
            self.assertTrue(oldest.exists())
            self.assertTrue(compressed.exists())
            writer.write(accepted)
            writer.flush()
            os.utime(oldest, (now.timestamp(),) * 2)
            source_mtime = oldest.stat().st_mtime_ns
            path.write_bytes(b"new generation\n")
            self.assertEqual(rotation.rotate_raw_logs(), 0)

        sealed, current = access_log_files.traffic_archives(path)
        self.assertEqual(current.suffix, ".indexed")
        new_archive = next(item for item in path.parent.glob(f"{path.name}.*.gz") if item != compressed)
        os.utime(new_archive, ((now + timedelta(days=2)).timestamp(),) * 2)
        self.assertEqual(sealed.suffix, ".sealed")
        self.assertTrue(compressed.exists())
        if compact:
            self.assertEqual(sealed.stat().st_size, 0)
            self.assertTrue(sealed.with_suffix(".index").exists())
            self.assertEqual(compressed.stat().st_mtime_ns, source_mtime)
        else:
            self.assertEqual(sealed.read_bytes(), first + accepted)
        self.assertEqual(raw_logs.prune_rotated_logs(path, 1, now=now), 0)

        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:36:24Z")
        self.assertFalse(sealed.exists())
        self.assertEqual(raw_logs.prune_rotated_logs(path, 1, now=now + timedelta(days=2)), 1)
        self.assertFalse(compressed.exists())

    def test_compaction_releases_only_enough_closed_archives_to_meet_queue_limit(self) -> None:
        """XR-REV-018. Порог применим к старым закрытым файлам."""
        path = self.box.paths.access_log
        contents = (FIXTURES / "access-tail.log").read_bytes()
        with (
            mock.patch.object(rotation, "MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES", len(contents)),
            mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0),
        ):
            for _ in range(2):
                path.write_bytes(contents)
                legacy_archive(path, sealed=True)
            self.assertEqual(rotation.rotate_raw_logs(), 0)

        oldest, newest = access_log_files.traffic_archives(path)
        self.assertEqual(oldest.stat().st_size, 0)
        self.assertTrue(oldest.with_suffix(".index").exists())
        self.assertEqual(newest.read_bytes(), contents)
        self.assertFalse(newest.with_suffix(".index").exists())

    def test_compaction_failure_preserves_raw_queue_and_cleans_staging(self) -> None:
        """XR-REV-018. Несжатая очередь возможна только после старой ротации."""
        path = self.box.paths.access_log
        contents = (FIXTURES / "access-tail.log").read_bytes()
        path.write_bytes(contents)
        legacy_archive(path, sealed=True)
        messages = []
        with (
            mock.patch.object(rotation, "MAX_UNCOMPRESSED_TRAFFIC_ARCHIVES", 0),
            mock.patch.object(rotation, "drain_logs_before_rotation", return_value=0),
            mock.patch.object(rotation, "record_rotation_error"),
            mock.patch.object(access_log_files, "publish_indexed_gzip", side_effect=OSError("fixture failure")),
        ):
            self.assertEqual(rotation.rotate_raw_logs(log=messages.append), 1)

        reference, = access_log_files.traffic_archives(path)
        self.assertEqual(reference.read_bytes(), contents)
        self.assertFalse(path.with_name(f".{path.name}.traffic-staging").exists())
        self.assertIn("ERROR: access log compaction failed: fixture failure", messages)
        self.sandbox.run(RUN3, "statsquery-run1.json")
        self.assertEqual(self.sandbox.rows("traffic_totals")[0][8], "2026-10-20T22:36:24Z")
        self.assertFalse(reference.exists())

    def test_reports_and_limits_keep_raw_traffic_with_total_multiplier(self) -> None:
        env = self.box.paths.server_env
        multiplier_env = env.read_text() + "TRAFFIC_TOTAL_MULTIPLIER=1.5\n"
        env.write_text(multiplier_env + "TRAFFIC_TOTAL_MULTIPLIER_ENABLED=true\n")
        for instant, fixture in (
            (RUN1, "statsquery-run1.json"),
            (RUN2, "statsquery-run2.json"),
            (RUN3, "statsquery-run3.json"),
        ):
            self.sandbox.run(instant, fixture)
        self.assertEqual(self.sandbox.state(), EXPECTED_AFTER_RUN3)

        # Уже 22 октября по Москве. Обе credentials дают видимую в отчётах дельту.
        self.sandbox.run(REPORT_TIME, {
            ALICE_VLESS: (70 + 5 * 1024, 90 + 7 * 1024),
            ALICE_TROJAN: (6 + 2 * 1024, 7 + 3 * 1024),
            BOB: (5, 30),
        })
        raw_traffic = self.sandbox.state()
        self.assertIn(("alice", "2026-10-22", 0, 7 * 1024, 10 * 1024), raw_traffic["traffic_history"])
        with closing(self.sandbox.open()) as connection:
            sqlite_clients.set_traffic_limit(connection, "alice", "daily", 20 * 1024, STAMP1)
            sqlite_clients.set_traffic_limit(connection, "bob", "monthly", 4096, STAMP1)

        sync = self.box.paths.sbin_dir / "xray-traffic-sync"
        sync.parent.mkdir(parents=True)
        sync.touch()
        self.box.processes.script({
            (sync, "--quiet"): self.box.processes.ok(),
            ("/usr/local/bin/xray", "version"): self.box.processes.ok("Xray 26.1.0\n"),
        })
        reports = {}
        for setting in ("true", "false"):
            env.write_text(multiplier_env + f"TRAFFIC_TOTAL_MULTIPLIER_ENABLED={setting}\n")
            reports[setting] = self.client_reports(sync)
            menu = self.box.run_menu(["4", "1", "0", "0", "0"])
            self.assertEqual(menu.exit_code, 0, (menu.stdout, menu.stderr))
            self.assertEqual(menu.stderr, "")
            self.assertRegex(menu.stdout, r"\| TOTAL +\| 21\.31KB +\|")
            if setting == "true":
                self.assertRegex(menu.stdout, r"\| TOTAL x1\.5 +\| 31\.97KB +\|")
            else:
                self.assertNotRegex(menu.stdout, r"\| TOTAL x")
            self.assertEqual(self.sandbox.state(), raw_traffic)

        self.assertEqual(reports["true"], reports["false"])
        self.box.assert_golden("traffic/t5/reports", {"stdout.txt": reports["false"]})

    def client_reports(self, sync: Path) -> str:
        transcript = []
        for argv in (
            ("traffic-summary",),
            ("traffic-day", "alice"),
            ("traffic-week", "alice"),
            ("traffic-month", "alice"),
            ("traffic-period", "alice", "2026-10-21", "2026-10-21"),
            ("limit-list",),
        ):
            calls_before = len(self.box.processes.calls)
            result = self.box.run_cli("client", *argv)
            self.assertEqual(result.exit_code, 0, (argv, result.stdout, result.stderr))
            self.assertEqual(result.stderr, "", argv)
            self.assertEqual(self.box.processes.calls[calls_before:], [(str(sync), "--quiet")], argv)
            transcript.append(f"$ xray-client {' '.join(argv)}\n{result.stdout}")
        return "\n".join(transcript)


RUN1_COUNTERS = {
    ALICE_VLESS: (150, 260),
    ALICE_TROJAN: (10, 20),
    BOB: (40, 50),
    CAROL: (7, 8),
}


def history_statements(statements: list, verb: str) -> list:
    tables = ("traffic_history", "credential_traffic_history")
    return [
        statement
        for statement in statements
        if statement.lstrip().upper().startswith(verb)
        and any(f" {table}" in statement or f"\n{table}" in statement for table in tables)
    ]


def totals_upserts(statements: list[str], table: str) -> list[str]:
    return [statement for statement in statements if statement.lstrip().startswith(f"INSERT INTO {table}(")]


class TrafficSyncHistoryWriteTests(unittest.TestCase):
    """VIREI-247: прогон пишет в историю только изменившиеся бакеты, а не всю историю заново."""

    maxDiff = None

    def setUp(self) -> None:
        self.sandbox = TrafficSyncSandbox(self)
        seed_golden(self.sandbox)

    def test_sync_writes_only_traffic_and_log_offset(self) -> None:
        allowed = {*TABLES, "file_offsets"}
        mutations = {sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE}
        touched_tables = set()
        connect = database.connect

        def authorize(action, table, column, schema, origin):
            if action in mutations:
                touched_tables.add(table)
                if table not in allowed:
                    return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        def guarded_connect(*args, **kwargs):
            connection = connect(*args, **kwargs)
            connection.set_authorizer(authorize)
            return connection

        with mock.patch.object(database, "connect", side_effect=guarded_connect):
            self.sandbox.run(RUN1, "statsquery-run1.json")

        self.assertEqual(touched_tables, allowed)
        self.assertEqual(self.sandbox.state(), EXPECTED_AFTER_RUN1)

    def traced_run(self, instant: datetime, stats) -> list:
        statements = []
        real_open = database.connect

        def traced_open(*args, **kwargs):
            connection = real_open(*args, **kwargs)
            connection.set_trace_callback(statements.append)
            return connection

        with mock.patch.object(database, "connect", side_effect=traced_open):
            self.sandbox.run(instant, stats)
        return statements

    def test_repeated_sample_skips_unchanged_totals_and_keeps_log_state(self) -> None:
        self.sandbox.run(RUN1, "statsquery-run1.json")
        before = self.sandbox.state(with_rowid=True)

        statements = self.traced_run(RUN2, "statsquery-run1.json")

        self.assertEqual(totals_upserts(statements, "traffic_totals"), [])
        self.assertEqual(totals_upserts(statements, "credential_traffic_totals"), [])
        self.assertEqual(self.sandbox.state(with_rowid=True), before)
        with closing(self.sandbox.open()) as connection:
            log_state = sqlite_traffic.get_access_log_state(connection)
        self.assertEqual(log_state["updated"], STAMP2)

    def test_zero_byte_delta_can_change_runtime_counters_and_last_online(self) -> None:
        self.sandbox.run(RUN1, "statsquery-run1.json")
        self.sandbox.box.paths.access_log.write_bytes((FIXTURES / "access-tail.log").read_bytes())
        counters = RUN1_COUNTERS | {ALICE_VLESS: (0, 0)}
        before = self.sandbox.state(with_rowid=True)

        statements = self.traced_run(RUN2, counters)

        self.assertEqual(len(totals_upserts(statements, "traffic_totals")), 1)
        self.assertEqual(len(totals_upserts(statements, "credential_traffic_totals")), 2)
        after = self.sandbox.state(with_rowid=True)
        self.assertEqual(after["traffic_history"], before["traffic_history"])
        self.assertEqual(after["credential_traffic_history"], before["credential_traffic_history"])
        totals = {row[1]: row[3:9] for row in after["traffic_totals"]}
        self.assertEqual(totals["alice"], (10050, 20060, 10, 20, "2026-10-20T22:36:24Z", "access-log"))
        credentials = {row[1:3]: row[4:10] for row in after["credential_traffic_totals"]}
        self.assertEqual(credentials[("alice", "vless-reality")][2:4], (0, 0))
        self.assertEqual(credentials[("alice", "trojan-tls")][4:], ("2026-10-20T22:36:24Z", "access-log"))

    def test_repair_writes_missing_history_without_resaving_totals(self) -> None:
        self.sandbox.run(RUN1, "statsquery-run1.json")
        before = self.sandbox.state()
        with closing(self.sandbox.open()) as connection, connection:
            connection.execute(
                "DELETE FROM traffic_history WHERE client_name = 'bob' AND bucket_date = '2026-10-15'",
            )

        statements = self.traced_run(RUN2, "statsquery-run1.json")

        self.assertEqual(self.sandbox.state(), before)
        self.assertEqual(len(history_statements(statements, "INSERT")), 1)
        self.assertEqual(totals_upserts(statements, "traffic_totals"), [])
        self.assertEqual(totals_upserts(statements, "credential_traffic_totals"), [])

    def test_one_active_client_changes_only_its_current_buckets(self) -> None:
        # Первый прогон обрезает старые бакеты и восстанавливает пропуск bob: дальше этого нет.
        self.sandbox.run(RUN1, "statsquery-run1.json")
        before = self.sandbox.state(with_rowid=True)

        counters = dict(RUN1_COUNTERS)
        counters[ALICE_VLESS] = (175, 290)
        statements = self.traced_run(RUN2, counters)

        after = self.sandbox.state(with_rowid=True)
        expected = {
            "traffic_history": [
                row[:4] + (75, 90) if row[1:4] == ("alice", "2026-10-21", 1) else row
                for row in before["traffic_history"]
            ],
            "credential_traffic_history": [
                row[:5] + (75, 90) if row[1:5] == ("alice", "vless-reality", "2026-10-21", 1) else row
                for row in before["credential_traffic_history"]
            ],
        }
        self.assertNotEqual(expected["traffic_history"], before["traffic_history"])
        self.assertEqual(after["traffic_history"], expected["traffic_history"])
        self.assertEqual(after["credential_traffic_history"], expected["credential_traffic_history"])
        # Удаления в истории — только обрезка по границе хранения, без удаления истории клиента.
        for statement in history_statements(statements, "DELETE"):
            self.assertIn("bucket_date <", statement)
            self.assertNotIn("client_name", statement)
        self.assertEqual(len(history_statements(statements, "INSERT")), 2, statements)

    def test_failed_write_keeps_previous_state_and_next_run_counts_delta_once(self) -> None:
        before = self.sandbox.state(with_rowid=True)
        connection = self.sandbox.open()
        try:
            connection.execute(
                """
                CREATE TRIGGER fail_alice_credential_totals
                BEFORE UPDATE ON credential_traffic_totals
                WHEN NEW.client_name = 'alice' AND NEW.connection_tag = 'vless-reality'
                BEGIN
                    SELECT RAISE(ABORT, 'simulated write failure');
                END
                """
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(sqlite3.IntegrityError, "simulated write failure"):
            self.sandbox.run(RUN1, "statsquery-run1.json")

        self.assertEqual(self.sandbox.state(with_rowid=True), before)

        connection = self.sandbox.open()
        try:
            connection.execute("DROP TRIGGER fail_alice_credential_totals")
            connection.commit()
        finally:
            connection.close()
        self.sandbox.run(RUN1, "statsquery-run1.json")
        self.assertEqual(self.sandbox.state(), EXPECTED_AFTER_RUN1)

    def test_concurrent_commit_inside_run_does_not_fail_write(self) -> None:
        """247-R01: транзакция прогона захватывает право записи до первого чтения.

        В WAL отложенная транзакция, начатая чтением, не становится пишущей после чужого commit:
        `database is locked` сразу, без ожидания `busy_timeout`. Telegram poller пишет `manager.db`
        параллельно с `xray-traffic-sync`, в том числе в `ExecStop`.
        """
        real_client_names = sqlite_traffic.traffic_client_names
        concurrent_writes = []

        def client_names_with_concurrent_commit(connection):
            names = real_client_names(connection)
            if not concurrent_writes:
                other = sqlite3.connect(str(self.sandbox.db_path), timeout=0)
                try:
                    other.execute(
                        "INSERT INTO manager_metadata(key, value) VALUES ('test.concurrentWriter', '1') "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
                    )
                    other.commit()
                    concurrent_writes.append("committed")
                except sqlite3.OperationalError as exc:
                    concurrent_writes.append(f"blocked: {exc}")
                finally:
                    other.close()
            return names

        with mock.patch.object(sqlite_traffic, "traffic_client_names", side_effect=client_names_with_concurrent_commit):
            self.sandbox.run(RUN1, "statsquery-run1.json")

        self.assertEqual(self.sandbox.state(), EXPECTED_AFTER_RUN1)
        # С `timeout=0` конкурент получает отказ, пока прогон держит запись; poller ждал бы busy_timeout.
        self.assertEqual(len(concurrent_writes), 1)
        self.assertTrue(concurrent_writes[0].startswith("blocked"), concurrent_writes)

    def test_prune_removes_idle_history_older_than_retention(self) -> None:
        """Решение пользователя 2026-10-20: одна граница хранения для всех клиентов и credentials.

        До VIREI-247 у простаивающего клиента с ненулевыми итогами, вся история которого старше
        6 месяцев, строки оставались из-за защиты `sync_history` (история в памяти после обрезки пуста).
        """
        dave_email = "dave|created=2025-02-01T10:00:00Z"
        connection = self.sandbox.open()
        try:
            sqlite_clients.upsert_client(
                connection,
                "dave",
                client_record(
                    "00000000-0000-0000-0000-000000000004",
                    "2025-02-01T10:00:00Z",
                    {
                        "vless-reality": credential(
                            "vless-reality",
                            "00000000-0000-0000-0000-000000000004",
                            dave_email,
                            "2025-02-01T10:00:00Z",
                        ),
                    },
                ),
            )
            old_history = {"2026-01-10": {"10": bucket(300, 400)}, "2026-04-20": {"23": bucket(1, 2)}}
            sqlite_traffic.upsert_traffic_entry(
                connection, "dave", traffic_entry(dave_email, (301, 402), (3, 4), "2026-04-20T20:00:00Z", old_history)
            )
            sqlite_traffic.upsert_credential_traffic_entry(
                connection,
                "dave",
                "vless-reality",
                traffic_entry(dave_email, (301, 402), (3, 4), "2026-04-20T20:00:00Z", old_history),
            )
        finally:
            connection.close()
        counters = dict(RUN1_COUNTERS)
        counters[dave_email] = (3, 4)

        self.sandbox.run(RUN1, counters)

        self.assertEqual([row for row in self.sandbox.rows("traffic_history") if row[0] == "dave"], [])
        self.assertEqual([row for row in self.sandbox.rows("credential_traffic_history") if row[0] == "dave"], [])
        totals = {row[0]: row[2:4] for row in self.sandbox.rows("traffic_totals")}
        self.assertEqual(totals["dave"], (301, 402))
        # У остальных клиентов обрезка та же, что в golden-прогоне.
        self.assertEqual(
            [row for row in self.sandbox.rows("traffic_history") if row[0] != "dave"],
            EXPECTED_AFTER_RUN1["traffic_history"],
        )

    def test_new_entries_are_written_whole_once(self) -> None:
        """B5.2: новый ключ считает с нуля, старый наследует общую базу и историю клиента."""
        # erin — запись до учёта по credentials: итоги и история есть только у клиента, и первая
        # credential копирует их целиком вместе с базой счётчиков (copy_entry_state).
        erin_email = "erin|created=2026-05-01T10:00:00Z"
        frank_email = "frank|created=2026-10-20T20:00:00Z"
        connection = self.sandbox.open()
        try:
            for name, uuid, created, email in (
                ("erin", "00000000-0000-0000-0000-000000000005", "2026-05-01T10:00:00Z", erin_email),
                ("frank", "00000000-0000-0000-0000-000000000006", "2026-10-20T20:00:00Z", frank_email),
            ):
                sqlite_clients.upsert_client(
                    connection,
                    name,
                    client_record(uuid, created, {"vless-reality": credential("vless-reality", uuid, email, created)}),
                )
            sqlite_traffic.initialize_credential_counters(connection, "frank", "vless-reality", frank_email)
            sqlite_traffic.upsert_traffic_entry(
                connection,
                "erin",
                traffic_entry(
                    erin_email,
                    (700, 800),
                    (100, 200),
                    "2026-10-20T21:00:00Z",
                    {"2026-10-01": {"09": bucket(300, 300)}, "2026-10-21": {"00": bucket(400, 500)}},
                ),
            )
        finally:
            connection.close()
        counters = dict(RUN1_COUNTERS)
        counters[erin_email] = (150, 260)
        counters[frank_email] = (1000, 2000)

        self.sandbox.run(RUN1, counters)

        erin_history = [
            ("erin", "2026-10-01", 9, 300, 300),
            ("erin", "2026-10-21", 0, 400, 500),
            ("erin", "2026-10-21", 1, 50, 60),
        ]
        self.assertEqual([row for row in self.sandbox.rows("traffic_history") if row[0] == "erin"], erin_history)
        self.assertEqual(
            [row[:1] + row[2:] for row in self.sandbox.rows("credential_traffic_history") if row[0] == "erin"],
            erin_history,
        )
        credential_totals = {row[:2]: row[3:7] for row in self.sandbox.rows("credential_traffic_totals")}
        self.assertEqual(credential_totals[("erin", "vless-reality")], (750, 860, 150, 260))
        self.assertEqual(credential_totals[("frank", "vless-reality")], (1000, 2000, 1000, 2000))
        self.assertIn(("frank", "2026-10-21", 1, 1000, 2000), self.sandbox.rows("traffic_history"))

        counters[frank_email] = (1010, 2030)
        self.sandbox.run(RUN2, counters)

        self.assertEqual(
            [row for row in self.sandbox.rows("traffic_history") if row[0] == "frank"],
            [("frank", "2026-10-21", 1, 1010, 2030)],
        )
        self.assertEqual(
            [row for row in self.sandbox.rows("credential_traffic_history") if row[0] == "frank"],
            [("frank", "vless-reality", "2026-10-21", 1, 1010, 2030)],
        )
        self.assertEqual([row for row in self.sandbox.rows("traffic_history") if row[0] == "erin"], erin_history)


if __name__ == "__main__":
    unittest.main()
