from contextlib import closing, contextmanager
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID
from zoneinfo import ZoneInfo

from xray_vps_manager.core import paths as core_paths, process
from xray_vps_manager.core.clock import xray_access_time_to_iso
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import clients, connections
from xray_vps_manager.traffic import repository as traffic_repository
from xray_vps_manager.traffic import stats, sync as traffic_sync
from tests.support.sandbox import FakeProcesses, Sandbox


def stats_command(box):
    return (str(box.paths.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")


@contextmanager
def sync_environment(credentials, runtime, now, tz="UTC"):
    with Sandbox(now=now, tz=tz, db=None) as box:
        inbounds = []
        client_records = {}
        with database.write_session() as connection:
            for index, ((name, tag), email) in enumerate(credentials.items(), start=1):
                protocol = "trojan" if tag.startswith("trojan") else "vless"
                client_id = str(UUID(int=index))
                key = "password" if protocol == "trojan" else "id"
                xray_client = {key: client_id, "email": email}
                inbounds.append({"tag": tag, "protocol": protocol, "settings": {"clients": [xray_client]}})
                connections.upsert_connection(connection, tag, {"port": 442 + index})
                entry = client_records.setdefault(
                    name, {"id": client_id, "client": xray_client, "connection": tag, "credentials": {}},
                )
                entry["credentials"][tag] = {
                    "id": client_id, "connection": tag, "protocol": protocol, "client": xray_client,
                }
            for name, entry in client_records.items():
                clients.upsert_client(connection, name, entry)
        box.paths.config.write_text(json.dumps({"inbounds": inbounds}))
        box.paths.access_log.unlink()
        stats = {"stat": [{"name": name, "value": str(value)} for name, value in runtime.items()]}
        box.processes.script({stats_command(box): box.processes.ok(json.dumps(stats))})
        yield box


class TrafficSyncTests(unittest.TestCase):
    def test_access_log_time_uses_source_timezone(self) -> None:
        self.assertEqual(
            xray_access_time_to_iso(
                "2026/06/21 02:30:00",
                ZoneInfo("Europe/Moscow"),
            ),
            "2026-06-20T23:30:00Z",
        )

    def test_set_last_online_replaces_future_value_with_valid_event(self) -> None:
        entry = {
            "lastOnline": "2026-06-21T02:30:00Z",
            "lastOnlineSource": "access-log",
        }

        traffic_sync.set_last_online(
            entry,
            "2026-06-20T23:40:00Z",
            "access-log",
            "2026-06-20T23:41:00Z",
        )

        self.assertEqual(entry["lastOnline"], "2026-06-20T23:40:00Z")
        self.assertEqual(entry["lastOnlineSource"], "access-log")

    def test_known_credentials_include_config_only_and_database_only_clients(self) -> None:
        config_email = "config_user|created=2026-06-12T08:00:00Z"
        db_email = "db_user|created=2026-06-12T09:00:00Z"
        config = {
            "inbounds": [
                {
                    "protocol": "vless",
                    "streamSettings": {"security": "reality"},
                    "settings": {"clients": [{"email": config_email}]},
                }
            ]
        }

        with Sandbox(db=None) as box:
            box.paths.config.write_text(json.dumps(config))
            with database.write_session() as connection:
                clients.upsert_client(connection, "db_user", {
                    "id": str(UUID(int=1)),
                    "client": {"email": db_email},
                })
            self.assertEqual(
                traffic_sync.known_credentials(box.paths.manager_db),
                {
                    ("config_user", "vless-reality"): config_email,
                    ("db_user", "vless-reality"): db_email,
                },
            )

    def test_paths_context_redirects_all_sync_database_access(self) -> None:
        custom = core_paths.Paths.under(Path(self.enterContext(TemporaryDirectory())))
        custom.config_dir.mkdir(parents=True)
        custom.config.write_text("{}")
        custom.server_env.write_text("MANAGER_TIMEZONE=UTC\n")
        fixture = Path(__file__).parent / "fixtures/db/one-client.sql"
        with closing(database.initialize(custom.manager_db)) as connection:
            connection.executescript(fixture.read_text())

        fake_processes = FakeProcesses()
        command = (str(custom.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")
        email = "alice|created=2026-10-06T12:00:00Z|connection=vless-reality"
        fake_processes.script({command: fake_processes.ok(json.dumps({
            "stat": [{"name": f"user>>>{email}>>>traffic>>>uplink", "value": "7"}],
        }))})
        messages = []
        connect = database.connect

        def connect_in_custom_paths(db_path, *args, **kwargs):
            self.assertEqual(db_path, custom.manager_db)
            return connect(db_path, *args, **kwargs)

        with (
            core_paths.use(custom),
            process.fake(fake_processes),
            patch.object(database, "connect", side_effect=connect_in_custom_paths) as opened,
        ):
            self.assertTrue(traffic_sync.run(messages.append))

        # Список клиентов используется и для выбора ключей, и для восстановления истории.
        self.assertEqual(opened.call_count, 3)
        self.assertEqual(fake_processes.calls, [command])
        self.assertEqual(messages, [f"Traffic stats saved: {custom.manager_db}"])
        with database.session(custom.manager_db) as connection:
            self.assertEqual(
                tuple(connection.execute(
                    "SELECT client_name, last_runtime_uplink FROM credential_traffic_totals",
                ).fetchone()),
                ("alice", 7),
            )

    def test_sync_preserves_accumulated_traffic_when_seeding_first_credential(self) -> None:
        email = "alice|created=2026-06-12T08:00:00Z"
        db = {
            "clients": {
                "alice": {
                    "email": email,
                    "incoming": 100,
                    "outgoing": 200,
                    "last": {"uplink": 10, "downlink": 20},
                    "history": {},
                }
            }
        }
        runtime = {
            f"user>>>{email}>>>traffic>>>uplink": 15,
            f"user>>>{email}>>>traffic>>>downlink": 30,
        }

        with sync_environment({("alice", "vless-reality"): email}, runtime, "2026-06-12T05:00:00Z", "Europe/Moscow") as box:
            traffic_repository.save_traffic_db(db)
            result = box.run_cli("traffic-sync", "--quiet")
            self.assertEqual((result.exit_code, result.stdout, result.stderr), (0, "", ""))
            saved = traffic_repository.load_traffic_db_for_read()

        entry = saved["clients"]["alice"]
        self.assertEqual(entry["incoming"], 105)
        self.assertEqual(entry["outgoing"], 210)
        self.assertEqual(entry["history"]["2026-06-12"]["08"], {"incoming": 5, "outgoing": 10})
        credential = saved["credentials"]["alice"]["vless-reality"]
        self.assertEqual(credential["incoming"], 105)
        self.assertEqual(credential["outgoing"], 210)
        self.assertEqual(credential["history"]["2026-06-12"]["08"], {"incoming": 5, "outgoing": 10})

    def test_existing_credential_without_baseline_does_not_copy_old_traffic(self) -> None:
        """У восстановленного ключа без явной базы первый замер только фиксирует счётчики."""
        vless_email = "alice|created=2026-06-12T08:00:00Z|connection=vless-reality"
        trojan_email = "alice|created=2026-06-23T17:00:00Z|connection=trojan-tls"
        db = {
            "clients": {
                "alice": {
                    "email": vless_email,
                    "incoming": 1000,
                    "outgoing": 2000,
                    "last": {"uplink": 100, "downlink": 200},
                    "history": {},
                }
            },
            "credentials": {
                "alice": {
                    "vless-reality": {
                        "email": vless_email,
                        "incoming": 1000,
                        "outgoing": 2000,
                        "last": {"uplink": 100, "downlink": 200},
                        "history": {},
                    }
                }
            },
        }
        runtime = {
            f"user>>>{vless_email}>>>traffic>>>uplink": 100,
            f"user>>>{vless_email}>>>traffic>>>downlink": 200,
            f"user>>>{trojan_email}>>>traffic>>>uplink": 93_710,
            f"user>>>{trojan_email}>>>traffic>>>downlink": 120_000,
        }

        with sync_environment({("alice", "vless-reality"): vless_email, ("alice", "trojan-tls"): trojan_email}, runtime, "2026-06-23T17:05:00Z") as box:
            traffic_repository.save_traffic_db(db)
            result = box.run_cli("traffic-sync", "--quiet")
            self.assertEqual((result.exit_code, result.stdout, result.stderr), (0, "", ""))
            saved = traffic_repository.load_traffic_db_for_read()

        client = saved["clients"]["alice"]
        self.assertEqual(client["incoming"], 1000)
        self.assertEqual(client["outgoing"], 2000)
        self.assertNotIn("2026-06-23", client["history"])
        trojan = saved["credentials"]["alice"]["trojan-tls"]
        self.assertEqual(trojan["incoming"], 0)
        self.assertEqual(trojan["outgoing"], 0)
        self.assertEqual(trojan["last"], {"uplink": 93_710, "downlink": 120_000})
        self.assertEqual(trojan["history"], {})

    def test_sync_normalizes_future_last_online(self) -> None:
        email = "iphone|created=2026-06-20T20:00:00Z"
        db = {
            "clients": {
                "iphone": {
                    "email": email,
                    "incoming": 100,
                    "outgoing": 200,
                    "last": {"uplink": 100, "downlink": 200},
                    "lastOnline": "2026-06-21T02:30:00Z",
                    "lastOnlineSource": "access-log",
                    "updated": "2026-06-20T23:30:00Z",
                    "history": {},
                }
            }
        }
        runtime = {
            f"user>>>{email}>>>traffic>>>uplink": 100,
            f"user>>>{email}>>>traffic>>>downlink": 200,
        }

        with sync_environment({("iphone", "vless-reality"): email}, runtime, "2026-06-20T23:31:00Z") as box:
            traffic_repository.save_traffic_db(db)
            result = box.run_cli("traffic-sync", "--quiet")
            self.assertEqual((result.exit_code, result.stdout, result.stderr), (0, "", ""))
            saved = traffic_repository.load_traffic_db_for_read()

        entry = saved["clients"]["iphone"]
        self.assertEqual(entry["lastOnline"], "2026-06-20T23:30:00Z")
        self.assertEqual(entry["lastOnlineSource"], "traffic")

    def test_stats_api_text_reply_uses_five_second_timeout(self) -> None:
        with Sandbox() as box:
            key = "user>>>alice>>>traffic>>>uplink"
            box.processes.script({stats_command(box): box.processes.ok(f'name: "{key}" value: 42')})
            self.assertEqual(stats.query_runtime_stats(), {key: 42})
            self.assertEqual(box.processes.requests[0][1]["timeout"], 5)

    def test_stats_api_error_keeps_cli_exit_code_and_quiet_output(self) -> None:
        with Sandbox() as box:
            box.processes.script({stats_command(box): box.processes.result(1, stderr="stats unavailable\n")})
            before = box.db_rows("traffic_totals", "credential_traffic_totals", "file_offsets")

            normal = box.run_cli("traffic-sync")
            quiet = box.run_cli("traffic-sync", "--quiet")

            self.assertEqual((normal.exit_code, normal.stdout, normal.stderr),
                             (1, "Traffic sync skipped: stats unavailable\n", ""))
            self.assertEqual((quiet.exit_code, quiet.stdout, quiet.stderr), (1, "", ""))
            self.assertEqual(box.db_rows("traffic_totals", "credential_traffic_totals", "file_offsets"), before)


if __name__ == "__main__":
    unittest.main()
