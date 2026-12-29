"""VIREI-130: порядок записи и компенсация клиентских операций через CLI."""

from contextlib import closing, contextmanager
from datetime import timedelta
import errno
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from tests.support.sandbox import Sandbox
from tests.test_apply_characterization import running_xray
from tests.test_client_characterization import ALICE_KEY, TABLES, add_reality, script_processes, write_config
from tests.test_default_outbound import CASCADE_LINK, VLESS_LINK
from tests.test_traffic_sync_history import statsquery_output
from tests.test_client_manager_lock import XRAY_STOP_TIMEOUT_QUERY, lock_is_free
from xray_vps_manager.activity import rotation
from xray_vps_manager.clients import connections_service, credentials, repository, service
from xray_vps_manager.commands import backup
from xray_vps_manager.core import clock
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import client_policy_recovery, client_traffic_handoff
from xray_vps_manager.db.repositories import clients as sqlite_clients
from xray_vps_manager.db.repositories import traffic as sqlite_traffic
from xray_vps_manager.routing import geoip_warning
from xray_vps_manager.telegram import settings as telegram_settings
from xray_vps_manager.telegram import subscriptions
from xray_vps_manager.traffic import limits as traffic_limits, sync as traffic_sync
from xray_vps_manager.xray.email import email_metadata


RELATED_TABLES = (
    "activity_events", "activity_event_risks", "activity_blocklist",
    "activity_blocklist_hits", "activity_capture_clients", "activity_alert_events",
    "activity_client_counters", "activity_client_counter_uniques", "telegram_subscriptions",
)
RESTART = ("systemctl", "restart", "xray")
STOP = ("systemctl", "stop", "xray")
SECONDARY_CREDENTIAL = "11111111-1111-4111-8111-111111111111"
_START_WORKER = subprocess.Popen
_REPO_ROOT = Path(__file__).resolve().parents[1]


def crash_policy_worker(root, command, stage):
    with Sandbox(existing_config_dir=root) as box, running_xray(box):
        script_processes(box)

        def crash(*_args, **_kwargs):
            os.kill(os.getpid(), signal.SIGKILL)

        if stage == "after-commit":
            with mock.patch.object(service, "apply_config", side_effect=crash):
                result = box.run_cli("client", command)
        else:
            box.processes.script({RESTART: crash})
            result = box.run_cli("client", command)
        raise SystemExit(f"Expected SIGKILL: {result}")


class ClientServiceCompensationTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.enterContext(running_xray(self.box))
        script_processes(self.box)
        self.processes = self.box.processes
        self.processes.script({XRAY_STOP_TIMEOUT_QUERY: self.processes.ok("t 90000000\n")})
        path = self.box.paths.config
        self.candidate_test = (
            str(self.box.paths.xray_bin), "run", "-test", "-format", "json", "-config",
            str(path.with_suffix(".tmp.json")),
        )

    def cli(self, *argv):
        result = self.box.run_cli("client", *argv)
        self.assertEqual(result.exit_code, 0, (argv, result.stdout, result.stderr))
        return result.stdout

    def db_rows(self):
        return self.box.db_rows(*TABLES, *RELATED_TABLES)

    def query(self, statement, parameters=()):
        with database.session() as conn:
            return [tuple(row) for row in conn.execute(statement, parameters)]

    def write_during_apply(self, statement, parameters=()):
        # Timeout=0 сразу выявляет открытую пишущую транзакцию у сценария.
        with closing(sqlite3.connect(self.box.paths.manager_db, timeout=0)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(statement, parameters)

    def seed_credential_traffic(self, tag="vless-reality"):
        with database.write_session() as conn:
            conn.execute(
                "INSERT INTO credential_traffic_totals(client_name,connection_tag,incoming_bytes) "
                "VALUES ('alice',?,123) ON CONFLICT(client_name, connection_tag) DO UPDATE SET incoming_bytes=123",
                (tag,),
            )
            conn.execute(
                "INSERT INTO credential_traffic_history(client_name,connection_tag,bucket_date,bucket_hour,incoming_bytes) "
                "VALUES ('alice',?,'2026-10-06',12,123)",
                (tag,),
            )

    def prepare_move_of_secondary_credential(self):
        add_reality(self.cli)
        add_reality(self.cli, "Third", "8444")
        self.processes.script({
            ("/usr/local/bin/xray", "uuid"): self.processes.ok(f"{SECONDARY_CREDENTIAL}\n"),
        })
        self.cli("add", "alice", "--connection", "vless-reality-2")
        self.cli("remove-connection", "vless-reality")
        self.assert_move_ids("vless-reality-2")

    def assert_move_ids(self, tag, *, enabled=1):
        self.assertEqual(self.query(
            "SELECT uuid,connection_tag,enabled FROM clients WHERE name='alice'"
        ), [(ALICE_KEY, tag, enabled)])
        self.assertEqual(self.query(
            "SELECT credential_uuid,connection_tag,enabled FROM client_credentials WHERE client_name='alice'"
        ), [(SECONDARY_CREDENTIAL, tag, enabled)])

    def seed_active_traffic(self):
        email, = self.query("SELECT email FROM clients WHERE name='alice'")[0]
        with database.write_session() as conn:
            for statement in (
                "INSERT INTO traffic_totals(client_name,email,incoming_bytes,last_runtime_uplink,last_runtime_downlink) "
                "VALUES ('alice',?,100,100,0)",
                "INSERT INTO credential_traffic_totals("
                "client_name,connection_tag,email,incoming_bytes,last_runtime_uplink,last_runtime_downlink"
                ") VALUES ('alice','vless-reality',?,100,100,0)",
            ):
                conn.execute(statement, (email,))
            conn.execute(
                "INSERT INTO traffic_history(client_name,bucket_date,bucket_hour,incoming_bytes) "
                "VALUES ('alice','2026-10-06',15,100)"
            )
            conn.execute(
                "INSERT INTO credential_traffic_history(client_name,connection_tag,bucket_date,bucket_hour,incoming_bytes) "
                "VALUES ('alice','vless-reality','2026-10-06',15,100)"
            )
        return email

    @property
    def stats_command(self):
        return (str(self.box.paths.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")

    def script_execstop(self, email, value, *, activity_locked=False, observations=None, after_sync=None):
        stats = {"stat": [{"name": f"user>>>{email}>>>traffic>>>uplink", "value": value}]}

        def stop(_argv, **_kwargs):
            self.assertFalse(lock_is_free(self.box.paths.manager_lock))
            self.assertTrue(lock_is_free(self.box.paths.traffic_lock))
            if activity_locked:
                self.assertFalse(lock_is_free(self.box.paths.activity_lock))
            if observations is not None:
                observations.append(self.query("SELECT name FROM clients ORDER BY name"))
            result = self.box.run_cli("traffic-sync", "--quiet", "--exec-stop")
            self.assertEqual(result.exit_code, 0, result.stderr)
            if after_sync is not None:
                after_sync()
            return self.processes.ok()

        self.processes.script({STOP: stop, self.stats_command: self.processes.ok(json.dumps(stats))})

    def prepare_policy(self, command):
        with database.write_session() as conn:
            if command == "expire-due":
                conn.execute("UPDATE clients SET expires_at='2026-10-06T00:00:00+03:00' WHERE name='alice'")
            else:
                conn.execute("INSERT INTO client_traffic_limits(client_name,period,limit_bytes) VALUES ('alice','daily',50)")

    def crash_policy(self, command, stage):
        worker = (
            "import sys; from tests.test_client_service_compensation import crash_policy_worker; "
            "crash_policy_worker(*sys.argv[1:])"
        )
        with _START_WORKER(
            [sys.executable, "-c", worker, str(self.box.paths.config_dir), command, stage],
            cwd=_REPO_ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as child:
            try:
                stdout, stderr = child.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
                self.fail("Не дождались SIGKILL на контрольном шаге")
            self.assertEqual(child.returncode, -signal.SIGKILL, stdout + stderr)

    def pending_policy(self):
        with database.session() as conn:
            return client_policy_recovery.load(conn)

    def prepare_limit_reset(self):
        self.seed_active_traffic()
        self.prepare_policy("enforce-limits")
        self.cli("enforce-limits")
        with database.write_session() as conn:
            conn.execute("UPDATE client_traffic_limit_state SET exceeded_period='2026-10-05'")
            conn.execute("UPDATE traffic_history SET bucket_date='2026-10-05'")

    def test_limit_reset_retries_after_client_commit_and_sigkill(self):
        self.prepare_limit_reset()
        original = self.box.paths.config.read_bytes()
        self.crash_policy("enforce-limits", "after-commit")

        self.assertEqual(self.query("SELECT enabled FROM clients"), [(1,)])
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(set(self.pending_policy()), {"alice"})
        self.assertIn("Re-enabled clients after traffic limit reset: alice", self.cli("enforce-limits"))
        self.assertEqual(self.query("SELECT enabled FROM clients"), [(1,)])
        self.assertIn(b'alice|created=', self.box.paths.config.read_bytes())
        self.assertEqual(self.pending_policy(), {})
        calls = list(self.processes.calls)
        self.assertEqual(self.cli("enforce-limits"), "No traffic limits exceeded or reset.\n")
        self.assertEqual(self.processes.calls, calls)

    def test_limit_reset_after_sigkill_rechecks_fresh_traffic(self):
        self.prepare_limit_reset()
        original = self.box.paths.config.read_bytes()
        self.crash_policy("enforce-limits", "after-commit")
        self.write_during_apply(
            "INSERT INTO traffic_history(client_name,bucket_date,bucket_hour,incoming_bytes) "
            "VALUES ('alice','2026-10-06',15,150)"
        )

        self.assertIn("Disabled clients by traffic limit: alice", self.cli("enforce-limits"))
        self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, "traffic-limit")])
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_history ORDER BY bucket_date"), [(100,), (150,)])
        self.assertEqual(self.pending_policy(), {})

    def test_retry_after_config_replacement_keeps_other_changes_and_needs_no_backup(self):
        self.prepare_limit_reset()
        self.crash_policy("enforce-limits", "before-restart")
        self.assertIn(b'alice|created=', self.box.paths.config.read_bytes())
        for backup in self.box.paths.config_dir.glob("config.json.bak.*"):
            backup.unlink()
        self.cli("set-payment", "alice", "paid")
        config = self.box.config()
        config["log"]["loglevel"] = "debug"
        updated = json.dumps(config).encode()
        self.box.paths.config.write_bytes(updated)
        restarts_before = self.processes.calls.count(RESTART)

        self.assertIn("Re-enabled clients after traffic limit reset: alice", self.cli("enforce-limits"))
        self.assertEqual(self.query("SELECT payment_type FROM clients"), [("paid",)])
        self.assertEqual(self.box.paths.config.read_bytes(), updated)
        self.box.assert_restarted(times=restarts_before + 1)
        self.assertEqual(self.pending_policy(), {})

    def test_recovery_rejects_expired_access_before_restarting_candidate(self):
        self.prepare_limit_reset()
        self.crash_policy("enforce-limits", "before-restart")
        self.prepare_policy("expire-due")

        def check_restart(*_args, **_kwargs):
            self.assertNotIn(b'alice|created=', self.box.paths.config.read_bytes())
            return self.processes.ok()

        self.processes.script({RESTART: check_restart})
        self.cli("enforce-limits")
        self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, "expired")])
        self.assertEqual(self.pending_policy(), {})

    def test_failed_restart_keeps_config_that_denies_expired_reactivation(self):
        self.prepare_limit_reset()
        self.crash_policy("enforce-limits", "before-restart")
        self.prepare_policy("expire-due")
        restarted_configs = []

        def fail_restart(*_args, **_kwargs):
            restarted_configs.append(self.box.paths.config.read_bytes())
            return self.processes.result(1, stderr="fixture restart failure")

        self.processes.script({RESTART: fail_restart})
        result = self.box.run_cli("client", "enforce-limits")
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(len(restarted_configs), 2)
        self.assertTrue(all(b'alice|created=' not in config for config in restarted_configs))
        self.assertNotIn(b'alice|created=', self.box.paths.config.read_bytes())
        self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, "expired")])
        self.assertEqual(set(self.pending_policy()), {"alice"})

        self.processes.script({RESTART: self.processes.ok()})
        self.cli("enforce-limits")
        self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, "expired")])
        self.assertEqual(self.pending_policy(), {})

    def test_cancel_inside_apply_after_callback_compensates_expired_reactivation(self):
        self.prepare_limit_reset()
        self.crash_policy("enforce-limits", "before-restart")
        self.prepare_policy("expire-due")
        config_before = self.box.paths.config.read_bytes()
        db_before = self.db_rows()
        pending_before = self.pending_policy()
        apply_config = service.apply_config

        def interrupt_in_callback(config, *, on_applied, **kwargs):
            def cancel(result):
                on_applied(result)
                self.assertNotIn(b'alice|created=', self.box.paths.config.read_bytes())
                raise KeyboardInterrupt

            return apply_config(config, on_applied=cancel, **kwargs)

        with mock.patch.object(service, "apply_config", side_effect=interrupt_in_callback):
            result = self.box.run_cli("client", "enforce-limits")

        self.assertEqual(result.exit_code, 130, result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), config_before)
        self.assertEqual(self.db_rows(), db_before)
        self.assertEqual(self.pending_policy(), pending_before)
        self.cli("enforce-limits")
        self.assertNotIn(b'alice|created=', self.box.paths.config.read_bytes())
        self.assertEqual(self.pending_policy(), {})

    def test_pending_reactivation_does_not_override_later_disable(self):
        self.prepare_limit_reset()
        self.crash_policy("enforce-limits", "after-commit")
        self.cli("disable", "alice")
        self.cli("add", "bob", "0")
        self.write_during_apply("INSERT INTO traffic_totals(client_name) VALUES ('bob')")
        self.write_during_apply(
            "INSERT INTO traffic_history(client_name,bucket_date,bucket_hour,incoming_bytes) "
            "VALUES ('bob','2026-10-06',15,150)"
        )
        self.write_during_apply(
            "INSERT INTO client_traffic_limits(client_name,period,limit_bytes) VALUES ('bob','daily',50)"
        )

        self.assertIn("Disabled clients by traffic limit: bob", self.cli("enforce-limits"))
        self.assertEqual(self.query("SELECT name,enabled FROM clients ORDER BY name"), [("alice", 0), ("bob", 0)])
        self.assertNotIn(b'alice|created=', self.box.paths.config.read_bytes())
        self.assertEqual(self.pending_policy(), {})

    def test_pending_reactivation_preserves_targeted_disable_and_recovers_other_credential(self):
        self.cli("add-trojan-connection", "Trojan", "10443", "trojan.example", "--no-caddy")
        self.cli("add", "alice", "0", "--connection", "trojan-tls")
        self.prepare_limit_reset()
        self.crash_policy("enforce-limits", "after-commit")
        self.assertEqual(set(self.pending_policy()["alice"]), {"vless-reality", "trojan-tls"})

        self.cli("disable", "alice", "--connection", "vless-reality")
        self.assertIn("Re-enabled clients after traffic limit reset: alice", self.cli("enforce-limits"))

        self.assertEqual(
            self.query("SELECT connection_tag,enabled FROM client_credentials ORDER BY connection_tag"),
            [("trojan-tls", 1), ("vless-reality", 0)],
        )
        inbounds = {item["tag"]: item for item in self.box.config()["inbounds"]}
        self.assertEqual(inbounds["vless-reality"]["settings"]["clients"], [])
        self.assertEqual(len(inbounds["trojan-tls"]["settings"]["clients"]), 1)
        self.assertEqual(self.pending_policy(), {})

    def test_pending_reactivation_uses_password_rotated_while_credential_is_absent(self):
        self.cli("add-trojan-connection", "Trojan", "10443", "trojan.example", "--no-caddy")
        self.cli("add", "alice", "0", "--connection", "trojan-tls")
        self.prepare_limit_reset()
        self.crash_policy("enforce-limits", "after-commit")
        self.assertNotIn(b'alice|created=', self.box.paths.config.read_bytes())

        self.cli("rotate-trojan-password", "alice", "--connection", "trojan-tls")
        with database.session() as conn:
            row = conn.execute(
                "SELECT xray_client_json FROM client_credentials "
                "WHERE client_name='alice' AND connection_tag='trojan-tls'"
            ).fetchone()
            password = json.loads(row["xray_client_json"])["password"]

        self.assertIn("Re-enabled clients after traffic limit reset: alice", self.cli("enforce-limits"))
        inbounds = {item["tag"]: item for item in self.box.config()["inbounds"]}
        self.assertEqual(len(inbounds["vless-reality"]["settings"]["clients"]), 1)
        self.assertEqual(inbounds["trojan-tls"]["settings"]["clients"][0]["password"], password)
        self.assertEqual(self.pending_policy(), {})

    def test_retry_preserves_marker_after_restart_failure(self):
        self.prepare_limit_reset()
        self.crash_policy("enforce-limits", "before-restart")
        original = self.box.paths.config.read_bytes()
        failure = self.processes.result(1, stderr="fixture restart failure")
        self.processes.script({RESTART: [failure, failure]})

        result = self.box.run_cli("client", "enforce-limits")
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(set(self.pending_policy()), {"alice"})
        self.assertEqual(self.box.paths.config.read_bytes(), original)

        self.processes.script({RESTART: self.processes.ok()})
        self.assertIn("Re-enabled clients after traffic limit reset: alice", self.cli("enforce-limits"))
        self.assertEqual(self.pending_policy(), {})

    def test_limit_reset_uses_manager_calendar_day(self):
        self.seed_active_traffic()
        self.prepare_policy("enforce-limits")
        self.cli("enforce-limits")
        self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, "traffic-limit")])

        # 21:00 UTC — полночь следующего дня в зоне менеджера.
        for instant, enabled, output in (
            ("2026-10-06T20:59:59Z", 0, "No traffic limits exceeded or reset."),
            ("2026-10-06T21:00:00Z", 1, "Re-enabled clients after traffic limit reset: alice"),
        ):
            with self.subTest(instant=instant), Sandbox(
                existing_config_dir=self.box.paths.config_dir, now=instant,
            ) as next_box, running_xray(next_box):
                script_processes(next_box)
                result = next_box.run_cli("client", "enforce-limits")
                self.assertEqual(result.exit_code, 0, result.stderr)
                self.assertIn(output, result.stdout)
                self.assertEqual(self.query("SELECT enabled FROM clients"), [(enabled,)])
                next_box.assert_restarted(times=enabled)

    def test_set_exceeded_limit_syncs_after_commit_and_before_enforcement(self):
        self.seed_active_traffic()
        sync = self.box.paths.sbin_dir / "xray-traffic-sync"
        sync.parent.mkdir(parents=True)
        sync.touch()

        def observe_sync(_argv, **_kwargs):
            self.assertTrue(lock_is_free(self.box.paths.manager_lock))
            self.assertEqual(self.query("SELECT limit_bytes FROM client_traffic_limits"), [(53,)])
            self.assertEqual(self.query("SELECT enabled FROM clients"), [(1,)])
            return self.processes.ok()

        self.processes.script({(str(sync), "--quiet"): observe_sync})
        output = self.cli("set-limit", "alice", "daily", "0.00000005")

        self.assertEqual(self.processes.calls[:2], [(str(sync), "--quiet"), self.candidate_test])
        self.assertLess(output.index("Traffic limit is already exceeded"), output.index("Disabled clients by traffic limit"))
        self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, "traffic-limit")])

    def test_due_client_between_package_switch_and_block_sync_stays_disabled(self):
        import hashlib
        from xray_vps_manager.activity import blocklist as activity
        from xray_vps_manager.routing import blocklist_history as history
        from xray_vps_manager.xray import blocklist
        self.seed_active_traffic()
        self.prepare_policy("expire-due")
        item = activity.add_block("blocked.example")
        config = self.box.config()
        blocklist.sync_blocklist_rules(config, [item])
        for rule in config["routing"]["rules"]:
            if rule.get("ruleTag") in blocklist.CLIENT_BLOCK_TAGS and not ({"user", "inboundTag"} & rule.keys()):
                del rule["ruleTag"]
        path = self.box.paths.config
        path.write_text(json.dumps(config))
        history.certify_source(path, self.box.paths.manager_db, "3.3.4", hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertIn("Disabled expired clients: alice", self.cli("expire-due"))
        for args in (("block-sync",), ("block-delete", str(item["id"]))):
            result = self.box.run_cli("activity", *args)
            self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, "expired")])
        self.assertFalse(activity.active_block_items())

    def assert_geoip_conflict_allows_revocation(self, command, *, manual=False):
        for tag, link in (("de", CASCADE_LINK), ("west", VLESS_LINK)):
            added = self.box.run_cli("cascade", "add", tag, stdin=link + "\n")
            self.assertEqual(added.exit_code, 0, added.stderr)
        if manual:
            self.cli("route", "alice", "de")
            selected = self.box.run_cli("cascade", "use", "west")
            self.assertEqual(selected.exit_code, 0, selected.stderr)
        geoip_warning.enable_region("RU")
        config = self.box.config()
        self.assertEqual(sum(o["tag"].startswith("geoip-warning-RU@") for o in config["outbounds"]), 2)
        west = next(o for o in config["outbounds"] if o["tag"] == "cascade-west")
        config["outbounds"].append({**west, "tag": "cascade-de2"})
        write_config(self.box, config)
        if command != "disable":
            self.seed_active_traffic()
            self.prepare_policy(command)
        original = self.box.paths.config.read_bytes()
        for args in (("route", "alice", "de"), ("sync-routes",)):
            refused = self.box.run_cli("client", *args)
            self.assertEqual(refused.exit_code, 1)
            self.assertIn("cascade-de2", refused.stderr)
            self.assertEqual(self.box.paths.config.read_bytes(), original)
        offset = len(self.processes.calls)
        self.cli(command, *(["alice"] if command == "disable" else []))
        self.assertEqual(self.query("SELECT enabled FROM clients WHERE name='alice'"), [(0,)])
        self.assertEqual(self.query("SELECT enabled FROM client_credentials WHERE client_name='alice'"), [(0,)])
        applied = self.box.config()
        self.assertEqual(applied["routing"], config["routing"])
        self.assertEqual(applied["outbounds"], config["outbounds"])
        inbound = next(i for i in applied["inbounds"] if i["tag"] == "vless-reality")
        self.assertEqual(inbound["settings"]["clients"], [])
        calls = self.processes.calls[offset:]
        self.assertEqual(calls.count(self.candidate_test), 1)
        self.assertEqual(calls.count(("systemctl", "restart", "xray")), 1)

    def test_remove_does_not_rebuild_another_ambiguous_geoip_route(self):
        self.processes.script({
            ("/usr/local/bin/xray", "uuid"): self.processes.ok(SECONDARY_CREDENTIAL + "\n"),
        })
        self.cli("add", "bob", "0")
        for tag, link in (("de", CASCADE_LINK), ("west", VLESS_LINK)):
            added = self.box.run_cli("cascade", "add", tag, stdin=link + "\n")
            self.assertEqual(added.exit_code, 0, added.stderr)
        for name in ("alice", "bob"):
            self.cli("route", name, "de")
        self.assertEqual(self.box.run_cli("cascade", "use", "west").exit_code, 0)
        geoip_warning.enable_region("RU")
        config = self.box.config()
        west = next(o for o in config["outbounds"] if o["tag"] == "cascade-west")
        config["outbounds"].append({**west, "tag": "cascade-de2"})
        write_config(self.box, config)
        original = config["routing"]
        bob = next(rule for rule in original["rules"] if rule.get("balancerTag")
                   and any(user.startswith("bob") for user in rule.get("user", [])))
        owner = next(b for b in original["balancers"] if b["tag"] == bob["balancerTag"])
        self.cli("remove", "alice")
        self.assertEqual(self.query("SELECT name,enabled FROM clients"), [("bob", 1)])
        self.assertEqual(self.query("SELECT client_name FROM client_credentials"), [("bob",)])
        routing = self.box.config()["routing"]
        self.assertIn(bob, routing["rules"])
        self.assertIn(owner, routing["balancers"])
        self.assertFalse(any(user.startswith("alice") for rule in routing["rules"] for user in rule.get("user", [])))
        self.assertTrue(any(rule.get("ip") == ["geoip:ru"] and any(user.startswith("bob") for user in rule.get("user", []))
                            for rule in routing["rules"]))

    def test_disable_keeps_ambiguous_pinned_geoip_route(self):
        self.assert_geoip_conflict_allows_revocation("disable", manual=True)

    def test_expiry_keeps_ambiguous_geoip_route(self):
        self.assert_geoip_conflict_allows_revocation("expire-due")

    def test_limit_keeps_ambiguous_geoip_route(self):
        self.assert_geoip_conflict_allows_revocation("enforce-limits")

    def test_policy_execstop_persists_traffic_after_client_commit(self):
        email = self.seed_active_traffic()
        self.prepare_policy("expire-due")

        def observe_commit_and_traffic():
            self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, "expired")])
            self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals"), [(175,)])
            self.assertEqual(self.query("SELECT incoming_bytes FROM credential_traffic_history"), [(175,)])

        self.script_execstop(email, 175, after_sync=observe_commit_and_traffic)
        self.assertIn("Disabled expired clients: alice", self.cli("expire-due"))
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_history"), [(175,)])
        self.assertEqual(self.query("PRAGMA journal_mode"), [("wal",)])
        self.assertEqual(self.query("PRAGMA user_version"), [(8,)])

    def test_policy_failures_compensate_then_retry(self):
        email = self.seed_active_traffic()
        original = self.box.paths.config.read_bytes()
        failure = self.processes.result(1, stderr="fixture restart failure")
        value = 100
        for command, reason in (("expire-due", "expired"), ("enforce-limits", "traffic-limit")):
            self.prepare_policy(command)
            before = self.box.db_rows("clients", "client_credentials", "client_traffic_limit_state", "reality_connections")

            for exit_code, restarts in (
                (1, [failure, failure, self.processes.ok()]),
                (130, [KeyboardInterrupt(), self.processes.ok()]),
            ):
                with self.subTest(command=command, exit_code=exit_code):
                    value += 25

                    def observe_client():
                        self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, reason)])

                    self.script_execstop(email, value, after_sync=observe_client)
                    self.processes.script({RESTART: restarts})
                    result = self.box.run_cli("client", command, "--quiet")

                    self.assertEqual(result.exit_code, exit_code, result.stderr)
                    if exit_code == 1:
                        self.assertIn("Restored backup:", result.stderr)
                    else:
                        self.assertEqual(result.stderr, "")
                    self.assertEqual(self.box.paths.config.read_bytes(), original)
                    self.assertEqual(self.box.db_rows(
                        "clients", "client_credentials", "client_traffic_limit_state", "reality_connections",
                    ), before)
                    self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals"), [(value,)])

            self.processes.script({RESTART: self.processes.ok()})
            self.cli(command)
            self.assertEqual(self.query("SELECT enabled,disabled_reason FROM clients"), [(0, reason)])
            calls = list(self.processes.calls)
            before_retry = self.db_rows()
            self.cli(command, "--quiet")
            self.assertEqual(self.db_rows(), before_retry)
            self.assertEqual(self.processes.calls, calls)

            self.processes.script({STOP: self.processes.ok()})
            self.box.paths.config.write_bytes(original)
            with database.write_session() as conn:
                conn.execute("UPDATE clients SET expires_at=NULL, expired_at=NULL, disabled_at=NULL, disabled_reason=NULL, enabled=1")
                conn.execute("UPDATE client_credentials SET enabled=1")

    def test_policy_noop_does_not_persist_missing_connection(self):
        with database.write_session() as conn:
            conn.execute("DELETE FROM client_credentials")
            conn.execute("DELETE FROM clients")
            conn.execute("DELETE FROM reality_connections")
            conn.execute("CREATE TRIGGER reject_connection_insert BEFORE INSERT ON reality_connections "
                         "BEGIN SELECT RAISE(ABORT, 'Unexpected connection write'); END")
        before = self.box.paths.config.read_bytes()
        self.assertEqual(self.cli("enforce-limits"), "No traffic limits exceeded or reset.\n")
        self.assertEqual(self.cli("expire-due"), "No expired clients.\n")
        self.assertEqual(self.query("SELECT tag FROM reality_connections"), [])
        self.assertEqual(self.query("SELECT name FROM clients"), [])
        self.assertEqual(self.box.paths.config.read_bytes(), before)
        self.assertEqual(self.processes.calls, [])

    def test_policy_noop_preserves_restored_db_and_needs_no_writer(self):
        # Резервная копия SQLite хранится одним файлом в режиме DELETE.
        restored = database.backup_database(self.box.paths.manager_db)
        self.box.paths.manager_db.write_bytes(restored.read_bytes())
        before = self.box.paths.manager_db.read_bytes()
        for command in ("expire-due", "enforce-limits"):
            with self.subTest(command=command), database.session() as writer:
                with database.transaction(writer, immediate=True):
                    result = self.box.run_cli("client", command)
                    self.assertEqual(result.exit_code, 0, result.stderr)
                    self.assertIn("No ", result.stdout)
        self.assertEqual(self.box.paths.manager_db.read_bytes(), before)
        self.assertEqual(self.query("PRAGMA journal_mode"), [("delete",)])
        self.assertEqual(self.processes.calls, [])

    def seed_linked_state(self):
        self.seed_credential_traffic()
        with database.write_session() as conn:
            for statement in (
                "INSERT INTO traffic_totals(client_name,incoming_bytes) VALUES ('alice',123),('bob',456)",
                "INSERT INTO traffic_history(client_name,bucket_date,bucket_hour,incoming_bytes) "
                "VALUES ('alice','2026-10-06',12,123)",
                "INSERT INTO client_traffic_limits(client_name,period,limit_bytes) VALUES ('alice','daily',50)",
                "INSERT INTO client_traffic_limit_state(client_name,exceeded_bytes) VALUES ('alice',123)",
                "INSERT INTO activity_events(id,event_time,client_name) VALUES (10,'2026-10-06T12:00:00Z','alice')",
                "INSERT INTO activity_event_risks(event_id,risk) VALUES (10,'fixture')",
                "INSERT INTO activity_blocklist(id,value,kind,source_client_name,source_event_id,created_at) "
                "VALUES (11,'blocked.example','domain','alice',10,'2026-10-06T12:00:00Z')",
                "INSERT INTO activity_blocklist_hits(blocklist_id,client_name,hits) VALUES (11,'alice',8),(11,'bob',3)",
                "INSERT INTO activity_capture_clients(client_name) VALUES ('alice')",
                "INSERT INTO activity_alert_events("
                "id,event_time,client_name,risk,dedupe_key,first_seen_at,last_seen_at,raw_ref_event_id"
                ") VALUES (12,'now','alice','fixture','alice-alert','now','now',10),"
                "(13,'now','bob','fixture','bob-alert','now','now',10)",
                "INSERT INTO activity_client_counters(client_name,bucket_type,bucket_start,total_events) "
                "VALUES ('alice','hour','2026-10-06T12:00:00Z',1)",
                "INSERT INTO activity_client_counter_uniques(client_name,bucket_type,bucket_start,unique_kind,value_hash) "
                "VALUES ('alice','hour','2026-10-06T12:00:00Z','host','fixture')",
                "INSERT INTO telegram_subscriptions(chat_id,client_name,client_uuid) "
                "SELECT '100', name, uuid FROM clients WHERE name = 'alice'",
            ):
                conn.execute(statement)

    def sync_counters(self, counters, *options):
        self.processes.script({self.stats_command: self.processes.ok(statsquery_output(counters))})
        result = self.box.run_cli("traffic-sync", "--quiet", *options)
        self.assertEqual((result.exit_code, result.stderr), (0, ""))

    def test_first_samples_of_new_client_and_second_credential_reach_limits_once(self):
        add_reality(self.cli)
        self.cli("add", "bob", "0", "--connection", "vless-reality")
        self.cli("add", "alice", "--connection", "vless-reality-2")
        clients = repository.load_db()["clients"]
        keys = {"alice": "vless-reality-2", "bob": "vless-reality"}
        emails = {name: clients[name]["credentials"][tag]["client"]["email"] for name, tag in keys.items()}
        service.set_limit("bob", "monthly", 150)
        service.set_limit("alice", "daily", 150)

        def check_sample(runtime, totals, *options):
            self.sync_counters(dict.fromkeys(emails.values(), runtime), *options)
            with database.session() as conn:
                for name, tag in keys.items():
                    client = sqlite_traffic.get_traffic_entry(conn, name)
                    key = sqlite_traffic.get_credential_traffic_entry(conn, name, tag)
                    for entry in (client, key):
                        self.assertEqual((entry["incoming"], entry["outgoing"]), totals)
                        self.assertEqual(entry["history"], {"2026-10-06": {
                            "15": {"incoming": totals[0], "outgoing": totals[1]},
                        }})
                    limit = traffic_limits.traffic_limit_status(repository.get_client(conn, name), client)
                    self.assertEqual((limit["usedBytes"], limit["exceeded"]), (sum(totals), True))

        check_sample((60, 100), (60, 100))
        check_sample((60, 100), (60, 100))
        check_sample((80, 130), (80, 130), "--exec-stop")
        check_sample((3, 7), (83, 137))
        check_sample((3, 7), (83, 137))

    def test_restore_database_with_running_xray_preserves_missing_and_known_baselines(self):
        email = self.seed_active_traffic()
        self.cli("add", "bob", "0")
        bob, = self.query("SELECT email FROM clients WHERE name='bob'")[0]
        with database.write_session() as conn:
            # Старый архив: исходящий счётчик alice неизвестен, у bob нет строки итогов вообще.
            conn.execute("UPDATE credential_traffic_totals SET last_runtime_downlink=NULL WHERE client_name='alice'")
            conn.execute("DELETE FROM credential_traffic_totals WHERE client_name='bob'")
        archive = self.box.root / "restore"
        for member, source, required in backup.BACKUP_FILES:
            if required:
                target = archive / member
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(database.backup_database(source) if member == backup.MANAGER_DB_ARCNAME else source, target)

        counters = {email: (115, 70), bob: (20, 90)}
        self.sync_counters(counters)
        traffic_tables = ("traffic_totals", "traffic_history", "credential_traffic_totals", "credential_traffic_history")
        before = self.box.db_rows(*traffic_tables)
        self.assertIn(str(self.box.paths.manager_db), backup.apply_restore(archive))
        self.sync_counters(counters)
        self.sync_counters(counters)
        self.assertEqual(self.box.db_rows(*traffic_tables), before)
        self.assertEqual(self.query(
            "SELECT client_name,incoming_bytes,outgoing_bytes,last_runtime_uplink,last_runtime_downlink "
            "FROM credential_traffic_totals ORDER BY client_name"
        ), [("alice", 115, 0, 115, 70), ("bob", 0, 0, 20, 90)])

    def test_add_with_primary_credential_only_in_legacy_client_fields(self):
        add_reality(self.cli)
        primary = self.seed_active_traffic()
        with database.write_session() as conn:
            conn.execute("DELETE FROM client_credentials WHERE client_name='alice'")
        self.cli("add", "alice", "--connection", "vless-reality-2")
        old = repository.load_db()["clients"]["alice"]["credentials"]
        secondary = old["vless-reality-2"]["client"]["email"]
        self.sync_counters({primary: (120, 0), secondary: (20, 5)})
        self.assertEqual(self.query("PRAGMA foreign_key_check"), [])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes,outgoing_bytes FROM credential_traffic_totals ORDER BY connection_tag"
        ), [("vless-reality", 120, 0), ("vless-reality-2", 20, 5)])

    def prepare_legacy_pair(self, *, missing_history=False):
        add_reality(self.cli)
        add_reality(self.cli, "Third", "8444")
        self.cli("add", "alice", "--connection", "vless-reality-2")
        primary = self.seed_active_traffic()
        with database.write_session() as conn:
            conn.execute("DELETE FROM credential_traffic_totals WHERE client_name='alice'")
            conn.execute("DELETE FROM credential_traffic_history WHERE client_name='alice'")
            if missing_history:
                conn.execute("DELETE FROM traffic_history WHERE client_name='alice'")
        items = repository.load_db()["clients"]["alice"]["credentials"]
        return primary, items["vless-reality-2"]["client"]["email"]

    def write_legacy_event(self, email, filler_lines=0):
        event = f"2026/10/06 12:00:00 from tcp:192.0.2.1:5000 accepted tcp:example.com:443 [in -> out] email: {email}\n"
        self.box.paths.access_log.write_bytes((b"x" * 63 + b"\n") * filler_lines + event.encode())

    def test_legacy_owner_follows_first_event_after_add(self):
        first, second = self.prepare_legacy_pair()
        self.cli("add", "alice", "--connection", "vless-reality-3")
        self.write_legacy_event(second)
        self.sync_counters({first: (25, 0), second: (135, 0)}, "--exec-stop")
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_traffic_totals(conn, "alice")["incoming"], 135)
            self.assertEqual(sqlite_traffic.get_credential_traffic_totals(conn, "alice", "vless-reality-2")["incoming"], 135)

    def test_add_requires_repair_before_recording_incomplete_legacy_candidates(self):
        first, second = self.prepare_legacy_pair()
        with database.write_session() as conn:
            conn.execute("DELETE FROM client_credentials WHERE client_name='alice' AND connection_tag='vless-reality-2'")
        before = self.box.db_rows(*TABLES, "manager_metadata")
        config = self.box.paths.config.read_bytes()
        result = self.box.run_cli("client", "add", "alice", "--connection", "vless-reality-3")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("xray-client repair", result.stderr)
        self.assertEqual(self.box.db_rows(*TABLES, "manager_metadata"), before)
        self.assertEqual(self.box.paths.config.read_bytes(), config)

        repair = self.box.run_cli("client", "repair", stdin="yes\n")
        self.assertEqual(repair.exit_code, 0, repair.stderr)
        self.cli("add", "alice", "--connection", "vless-reality-3")
        self.write_legacy_event(second)
        for _ in range(2):
            self.sync_counters({first: (0, 0), second: (250, 0)})
            self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(250,)])
            self.assertEqual(self.query(
                "SELECT incoming_bytes FROM credential_traffic_totals WHERE client_name='alice' AND connection_tag='vless-reality-2'"
            ), [(250,)])

    def test_add_rejects_a_conflicting_email_on_an_existing_connection(self):
        self.prepare_legacy_pair()
        config = json.loads(self.box.paths.config.read_text())
        target = next(item for item in config["inbounds"] if item["tag"] == "vless-reality-2")
        target["settings"]["clients"][0]["email"] = "alice|created=other"
        self.box.paths.config.write_text(json.dumps(config))
        before = self.box.db_rows(*TABLES, "manager_metadata")
        result = self.box.run_cli("client", "add", "alice", "--connection", "vless-reality-3")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("email", result.stderr)
        self.assertNotIn("alice|created=other", result.stderr)
        self.assertEqual(self.box.db_rows(*TABLES, "manager_metadata"), before)

    def test_remove_new_connection_before_first_sync_keeps_legacy_owner(self):
        first, second = self.prepare_legacy_pair()
        self.cli("add", "alice", "--connection", "vless-reality-3")
        items = repository.load_db()["clients"]["alice"]["credentials"]
        new = items["vless-reality-3"]["client"]["email"]
        self.write_legacy_event(second)

        def stop(*args, **kwargs):
            self.sync_counters({first: (25, 0), second: (135, 0), new: (10, 3)}, "--exec-stop")
            return self.processes.ok()

        self.processes.script({STOP: stop})
        self.cli("remove-connection", "vless-reality-3")
        self.assertEqual(self.query("SELECT incoming_bytes,outgoing_bytes FROM traffic_totals"), [(145, 3)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes FROM credential_traffic_totals ORDER BY connection_tag"
        ), [("vless-reality", 0), ("vless-reality-2", 135)])
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_pending_access(conn), {})

    def test_rejected_add_leaves_legacy_owner_undecided(self):
        first, second = self.prepare_legacy_pair()
        before = self.box.db_rows(*TABLES, "manager_metadata")
        self.processes.script({self.candidate_test: self.processes.result(1, stderr="fixture rejection")})
        result = self.box.run_cli("client", "add", "alice", "--connection", "vless-reality-3")
        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertEqual(self.box.db_rows(*TABLES, "manager_metadata"), before)
        self.write_legacy_event(second)
        self.sync_counters({first: (25, 0), second: (135, 0)})
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_credential_traffic_totals(conn, "alice", "vless-reality-2")["incoming"], 135)

    def test_add_failure_keeps_first_sample_recorded_during_apply(self):
        first, second = self.prepare_legacy_pair()
        self.write_legacy_event(second)

        def reject(*args, **kwargs):
            self.assertTrue(lock_is_free(self.box.paths.traffic_lock))
            self.sync_counters({first: (25, 0), second: (135, 0)}, "--exec-stop")
            return self.processes.result(1, stderr="fixture rejection")

        self.processes.script({self.candidate_test: reject})
        result = self.box.run_cli("client", "add", "alice", "--connection", "vless-reality-3")
        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes FROM credential_traffic_totals ORDER BY connection_tag"
        ), [("vless-reality", 0), ("vless-reality-2", 135)])
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals"), [(135,)])
        self.assertEqual(self.query("PRAGMA foreign_key_check"), [])

    def test_legacy_owner_inherits_repaired_history_while_new_bytes_are_counted(self):
        first, second = self.prepare_legacy_pair(missing_history=True)
        self.cli("add", "alice", "--connection", "vless-reality-3")
        items = repository.load_db()["clients"]["alice"]["credentials"]
        new = items["vless-reality-3"]["client"]["email"]
        self.write_legacy_event(second, filler_lines=8)
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            for _ in range(5):
                self.sync_counters({first: (25, 0), second: (135, 0), new: (10, 5)})
        with database.session() as conn:
            for tag, amounts in (("vless-reality-2", (135, 0)), ("vless-reality-3", (10, 5))):
                entry = sqlite_traffic.get_credential_traffic_entry(conn, "alice", tag)
                self.assertEqual((entry["incoming"], entry["outgoing"]), amounts)
                self.assertEqual(entry["history"], {"2026-10-06": {"15": {"incoming": amounts[0], "outgoing": amounts[1]}}})

    def prepare_previous_days_missing_history(self):
        add_reality(self.cli)
        old = self.seed_active_traffic()
        with database.write_session() as conn:
            conn.execute("DELETE FROM credential_traffic_totals WHERE client_name='alice'")
            conn.execute("DELETE FROM credential_traffic_history WHERE client_name='alice'")
            conn.execute("DELETE FROM traffic_history WHERE client_name='alice'")
            conn.execute("UPDATE traffic_totals SET updated_at='2026-10-05T12:00:00Z' WHERE client_name='alice'")
            conn.execute("UPDATE clients SET created_at='2026-10-01T12:00:00Z' WHERE name='alice'")
        self.cli("add", "alice", "--connection", "vless-reality-2")
        service.set_limit("alice", "daily", 100)
        return old

    def test_previous_days_missing_history_reaches_the_owner_before_new_traffic(self):
        old = self.prepare_previous_days_missing_history()
        self.write_legacy_event(old, filler_lines=12)
        expected = {"2026-10-05": {"15": {"incoming": 100, "outgoing": 0}},
                    "2026-10-06": {"15": {"incoming": 35, "outgoing": 0}}}
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            for _ in range(5):
                self.sync_counters({old: (135, 0)})
                with database.session() as conn:
                    client = sqlite_traffic.get_traffic_entry(conn, "alice")
                    key = sqlite_traffic.get_credential_traffic_entry(conn, "alice", "vless-reality")
                    self.assertEqual(client["history"], expected)
                    self.assertEqual(key["history"], expected)
                    limit = traffic_limits.traffic_limit_status(repository.get_client(conn, "alice"), client)
                    self.assertEqual((limit["usedBytes"], limit["exceeded"]), (35, False))

    def test_removing_old_connection_before_first_sync_repairs_yesterdays_history(self):
        old = self.prepare_previous_days_missing_history()
        new = repository.load_db()["clients"]["alice"]["credentials"]["vless-reality-2"]["client"]["email"]
        counters = {old: (135, 0), new: (10, 0)}

        def stop(*_args, **_kwargs):
            self.sync_counters(counters, "--exec-stop")
            return self.processes.ok()

        self.processes.script({STOP: stop})
        self.cli("remove-connection", "vless-reality")
        for _ in range(2):
            self.sync_counters({new: (10, 0)})
            with database.session() as conn:
                aggregate = sqlite_traffic.get_traffic_entry(conn, "alice")
                self.assertEqual(aggregate["history"], {
                    "2026-10-05": {"15": {"incoming": 100, "outgoing": 0}},
                    "2026-10-06": {"15": {"incoming": 45, "outgoing": 0}},
                })
                limit = traffic_limits.traffic_limit_status(repository.get_client(conn, "alice"), aggregate)
                self.assertEqual((limit["usedBytes"], limit["exceeded"]), (45, False))
                key = sqlite_traffic.get_credential_traffic_entry(conn, "alice", "vless-reality-2")
                self.assertEqual(key["incoming"], 10)

    def test_add_while_legacy_sample_waits_keeps_owner_bucket_and_new_bytes(self):
        primary, secondary = self.prepare_legacy_pair()
        self.write_legacy_event(secondary, filler_lines=16)
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            self.sync_counters({primary: (25, 0), secondary: (135, 0)})
            with database.session() as conn:
                self.assertIn("alice", sqlite_traffic.get_pending_access(conn)["legacy"])
            self.cli("add", "alice", "--connection", "vless-reality-3")
            new = repository.load_db()["clients"]["alice"]["credentials"]["vless-reality-3"]["client"]["email"]
            with clock.frozen(self.box.now + timedelta(hours=1)):
                counters = {primary: (2, 0), secondary: (5, 0), new: (41, 23)}
                self.sync_counters(counters)
                self.assertEqual(self.query(
                    "SELECT incoming_bytes,outgoing_bytes FROM traffic_totals WHERE client_name='alice'"
                ), [(141, 23)])
                self.assertEqual(self.query(
                    "SELECT incoming_bytes,outgoing_bytes FROM credential_traffic_totals WHERE connection_tag='vless-reality-3'"
                ), [(41, 23)])
                for _ in range(6):
                    self.sync_counters(counters)
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes,outgoing_bytes FROM credential_traffic_totals ORDER BY connection_tag"
        ), [("vless-reality", 2, 0), ("vless-reality-2", 140, 0), ("vless-reality-3", 41, 23)])
        self.assertEqual(self.query(
            "SELECT bucket_hour,incoming_bytes,outgoing_bytes FROM traffic_history ORDER BY bucket_hour"
        ), [(15, 135, 0), (16, 48, 23)])

    def test_add_commits_before_check_and_releases_sqlite_before_restart(self):
        path = self.box.paths.config
        config = self.box.config()
        rules = config["routing"]["rules"]
        api = next(rule for rule in rules if rule.get("inboundTag") == ["api"])
        rules.remove(api)
        rules.insert(0, {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"})
        rules.append(api)
        path.write_text(json.dumps(config))
        original = path.read_bytes()

        def validate(argv, **_kwargs):
            self.assertFalse(lock_is_free(self.box.paths.manager_lock))
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(self.query("SELECT name FROM clients ORDER BY name"), [("alice",), ("bob",)])
            candidate = json.loads(path.with_suffix(".tmp.json").read_text())
            self.assertEqual(candidate["routing"]["rules"][0], api)
            return self.processes.ok()

        def restart(argv, **_kwargs):
            self.assertFalse(lock_is_free(self.box.paths.manager_lock))
            self.assertNotEqual(path.read_bytes(), original)
            self.write_during_apply("INSERT INTO traffic_totals(client_name,incoming_bytes) VALUES ('alice',42)")
            return self.processes.ok()

        self.processes.script({self.candidate_test: validate, RESTART: restart})
        self.cli("add", "bob", "0")
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(42,)])
        self.assertLess(self.processes.calls.index(self.candidate_test), self.processes.calls.index(RESTART))

    def test_add_restores_db_after_candidate_rejection_or_cancellation(self):
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        original = self.box.paths.config.read_bytes()
        before = self.db_rows()

        for error, exit_code in ((self.processes.result(1, stderr="fixture test failure"), 1), (KeyboardInterrupt(), 130)):
            with self.subTest(exit_code=exit_code):
                def reject(_argv, **_kwargs):
                    self.assertEqual(self.query(
                        "SELECT connection_tag FROM client_credentials WHERE client_name='alice' ORDER BY connection_tag"
                    ), [("vless-reality",), ("vless-reality-2",)])
                    if isinstance(error, KeyboardInterrupt):
                        raise error
                    return error

                self.processes.script({self.candidate_test: reject})
                offset = len(self.processes.calls)
                result = self.box.run_cli("client", "add", "alice", "0", "--connection", "vless-reality-2", "--payment", "paid")
                self.assertEqual(result.exit_code, exit_code, result.stderr)
                if exit_code == 130:
                    self.assertEqual(result.stderr, "")
                self.assertNotIn(RESTART, self.processes.calls[offset:])
                self.assertEqual(self.box.paths.config.read_bytes(), original)
                self.assertEqual(self.db_rows(), before)

    def test_remove_restores_linked_data_and_keeps_parallel_traffic_write(self):
        self.cli("add", "bob", "0")
        self.seed_linked_state()
        before = self.db_rows()
        original = self.box.paths.config.read_bytes()

        def fail_restart(_argv, **_kwargs):
            self.assertEqual(self.query("SELECT name FROM clients"), [("bob",)])
            self.assertEqual(self.query("SELECT source_client_name, source_event_id FROM activity_blocklist"), [(None, None)])
            self.assertEqual(self.query("SELECT raw_ref_event_id FROM activity_alert_events"), [(None,)])
            self.assertEqual(self.query("SELECT client_name FROM telegram_subscriptions"), [(None,)])
            self.write_during_apply("UPDATE traffic_totals SET incoming_bytes=999 WHERE client_name='bob'")
            return self.processes.result(1, stderr="fixture restart failure")

        self.processes.script({RESTART: [fail_restart, fail_restart, self.processes.ok()]})
        result = self.box.run_cli("client", "remove", "alice")

        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertIn("Restored backup:", result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='bob'"), [(999,)])
        self.write_during_apply("UPDATE traffic_totals SET incoming_bytes=456 WHERE client_name='bob'")
        self.assertEqual(self.db_rows(), before)
        self.assertEqual(self.query("PRAGMA foreign_key_check"), [])

    def test_move_restores_source_credential_and_history_on_apply_failure(self):
        self.prepare_move_of_secondary_credential()
        self.seed_credential_traffic("vless-reality-2")
        before = self.db_rows()
        original = self.box.paths.config.read_bytes()

        def reject(_argv, **_kwargs):
            self.assert_move_ids("vless-reality-3")
            self.assertEqual(self.query("SELECT * FROM credential_traffic_history"), [])
            return self.processes.result(1, stderr="fixture test failure")

        self.processes.script({self.candidate_test: reject})
        result = self.box.run_cli("client", "move-connection", "alice", "Third")

        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertIn("fixture test failure", result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.db_rows(), before)

    def test_active_move_keeps_client_identity_and_uses_secondary_credential(self):
        with database.write_session() as conn:
            telegram_settings.save_subscription(conn, "7", {"client": "alice", "clientId": ALICE_KEY})
        self.prepare_move_of_secondary_credential()
        config = self.box.config()
        config["outbounds"].append({
            "tag": "cascade-test", "protocol": "socks",
            "settings": {"servers": [{"address": "192.0.2.1", "port": 1080}]},
        })
        config["routing"]["rules"].append({
            "type": "field", "network": "tcp,udp", "outboundTag": "cascade-test",
        })
        write_config(self.box, config)
        self.cli("sync-routes")
        before = self.box.config()["routing"]["balancers"]
        self.assertEqual([item["tag"] for item in before], ["client-route-000000000000400080000000"])
        offset = len(self.processes.calls)

        output = self.cli("move-connection", "alice", "Third")

        self.assert_move_ids("vless-reality-3")
        config = self.box.config()
        inbounds = {inbound["tag"]: inbound for inbound in config["inbounds"]}
        self.assertEqual(inbounds["vless-reality-2"]["settings"]["clients"], [])
        self.assertEqual(
            [item["id"] for item in inbounds["vless-reality-3"]["settings"]["clients"]],
            [SECONDARY_CREDENTIAL],
        )
        self.assertEqual(config["routing"]["balancers"], before)
        self.assertEqual(self.processes.calls[offset:].count(RESTART), 1)
        link = urlsplit(next(line for line in output.splitlines() if line.startswith("vless://")))
        self.assertEqual((link.username, link.port), (SECONDARY_CREDENTIAL, 8444))
        self.assertEqual(parse_qs(link.query)["sni"], ["cdn.example"])
        self.assertEqual(self.cli("key", "alice").strip(), f"vpn-key:{ALICE_KEY}")
        with database.session() as conn:
            telegram_db = telegram_settings.load_db_from_sqlite(conn)
            client_db = repository.load_db_from_sqlite(conn)
        name, entry, error = subscriptions.subscription_entry_for_chat(telegram_db, "7", client_db)
        self.assertEqual((name, entry, error), ("alice", client_db["clients"]["alice"], ""))

    def test_move_reads_legacy_vless_credential_from_client_row(self):
        self.prepare_move_of_secondary_credential()
        self.write_during_apply("DELETE FROM client_credentials WHERE client_name='alice'")

        self.cli("move-connection", "alice", "Third")

        self.assert_move_ids("vless-reality-3")

    def set_up_vless_uuid_mismatch(self):
        self.prepare_move_of_secondary_credential()
        self.seed_credential_traffic("vless-reality-2")
        config = self.box.config()
        source = next(item for item in config["inbounds"] if item["tag"] == "vless-reality-2")
        source["settings"]["clients"][0]["id"] = "22222222-2222-4222-8222-222222222222"
        write_config(self.box, config)

    def assert_move_rejects_vless_uuid_mismatch(self, location):
        before = self.db_rows()
        original = self.box.paths.config.read_bytes()
        offset = len(self.processes.calls)

        result = self.box.run_cli("client", "move-connection", "alice", "Third")

        self.assertEqual(result.exit_code, 1, result)
        self.assertIn(f"VLESS credential UUID mismatch between SQLite and {location}", result.stderr)
        self.assertIn("alice", result.stderr)
        self.assertIn("vless-reality-2", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(self.db_rows(), before)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.processes.calls[offset:], [])

    def test_move_rejects_active_vless_uuid_mismatch_without_writes(self):
        self.set_up_vless_uuid_mismatch()
        self.assert_move_rejects_vless_uuid_mismatch("config.json")

    def test_move_rejects_disabled_vless_uuid_mismatch_without_writes(self):
        self.set_up_vless_uuid_mismatch()
        self.cli("disable", "alice")
        self.assert_move_rejects_vless_uuid_mismatch("saved Xray client data")

    def test_trojan_move_preserves_password_and_both_ids(self):
        add_reality(self.cli)
        self.cli("add-trojan-connection", "Trojan", "9443", "trojan.example", "--no-caddy")
        self.cli("add-trojan-connection", "Target", "10443", "target.example", "/fixture/cert.pem",
                 "/fixture/key.pem", "safari")
        self.processes.script({
            ("/usr/local/bin/xray", "uuid"): self.processes.ok(f"{SECONDARY_CREDENTIAL}\n"),
        })
        self.cli("add", "alice", "--connection", "trojan-tls")
        self.cli("remove-connection", "vless-reality")
        original_link = urlsplit(self.cli("link", "alice").strip())

        output = self.cli("move-connection", "alice", "Target")

        tag = "trojan-tls-2"
        self.assert_move_ids(tag)
        entry = repository.load_db_sql()["clients"]["alice"]
        stored = entry["credentials"][tag]["client"]
        self.assertEqual(entry["client"], stored)
        self.assertEqual((stored["id"], stored["protocol"], stored["password"]),
                         (SECONDARY_CREDENTIAL, "trojan", original_link.username))
        inbound = next(item for item in self.box.config()["inbounds"] if item["tag"] == tag)
        item, = inbound["settings"]["clients"]
        self.assertEqual(item["password"], stored["password"])
        self.assertNotIn("id", item)
        link = urlsplit(next(line for line in output.splitlines() if line.startswith("trojan://")))
        self.assertEqual((link.username, link.hostname, link.port), (original_link.username, "target.example", 10443))

    def test_active_move_keeps_execstop_delta_in_client_totals_only(self):
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        email = self.seed_active_traffic()
        saved_before_apply_finishes = []

        def observe_totals():
            saved_before_apply_finishes.extend(self.query("SELECT incoming_bytes FROM traffic_totals"))

        self.script_execstop(email, 175, after_sync=observe_totals)

        self.cli("move-connection", "alice", "Second")

        self.assertEqual(self.query("SELECT incoming_bytes,last_online_source FROM traffic_totals"), [(175, "traffic")])
        self.assertEqual(saved_before_apply_finishes, [(175,)])
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_history"), [(175,)])
        self.assertEqual(self.query("SELECT connection_tag FROM client_credentials"), [("vless-reality-2",)])
        self.assertEqual(self.query("SELECT connection_tag,incoming_bytes,last_runtime_uplink FROM credential_traffic_totals"),
                         [("vless-reality-2", 0, 0)])
        self.assertEqual(self.query("SELECT * FROM credential_traffic_history"), [])
        self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])
        self.assert_first_traffic_after_move(175)

    def assert_first_traffic_after_move(self, old_bytes):
        email = repository.load_db_sql()["clients"]["alice"]["client"]["email"]
        for value in (225, 225, 235):
            self.sync_counters({email: (value, 0)})
            self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals"), [(old_bytes + value,)])
            self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_history"), [(old_bytes + value,)])
            self.assertEqual(self.query("SELECT incoming_bytes FROM credential_traffic_totals"), [(value,)])
            self.assertEqual(self.query("SELECT incoming_bytes FROM credential_traffic_history"), [(value,)])

    def test_target_counts_from_zero_when_move_execstop_misses_the_last_sample(self):
        add_reality(self.cli)
        self.seed_active_traffic()

        def missed_sample(*_args, **_kwargs):
            result = self.box.run_cli("traffic-sync", "--quiet", "--exec-stop")
            self.assertEqual(result.exit_code, 1)
            return self.processes.ok()

        self.processes.script({STOP: missed_sample, self.stats_command: self.processes.result(1, stderr="offline")})
        self.cli("move-connection", "alice", "Second")
        self.assert_first_traffic_after_move(100)

    def test_move_of_restored_key_counts_shared_stats_email_once(self):
        add_reality(self.cli)
        with database.write_session() as conn:
            entry = repository.get_client(conn, "alice")
            tag = "vless-reality-2"
            email = f"alice|created={entry['created']}|connection={tag}"
            entry["credentials"]["vless-reality"]["client"]["email"] = email
            repository.save_client(conn, "alice", entry)
        config = self.box.config()
        source = next(inbound for inbound in config["inbounds"] if inbound["tag"] == "vless-reality")
        source["settings"]["clients"][0]["email"] = email
        write_config(self.box, config)
        self.seed_active_traffic()
        self.script_execstop(email, 175)
        observations = []

        def verify_start(*_args, **_kwargs):
            if not observations:
                target = next(inbound for inbound in self.box.config()["inbounds"] if inbound["tag"] == tag)
                new_email = target["settings"]["clients"][0]["email"]
                self.sync_counters({new_email: (25, 0)})
                observations.extend(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"))
            return self.processes.ok("ActiveState=active\nSubState=running\nNRestarts=0\n")

        self.processes.script({"systemctl show --property=ActiveState,SubState,NRestarts xray": verify_start})
        self.cli("move-connection", "alice", "Second")
        self.assertEqual(observations, [(200,)])
        new_email = repository.load_db_sql()["clients"]["alice"]["client"]["email"]
        self.sync_counters({new_email: (25, 0)})
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(200,)])
        self.assertEqual(self.query("SELECT incoming_bytes,last_runtime_uplink FROM credential_traffic_totals"),
                         [(25, 25)])
        self.assertNotEqual(new_email, email)
        name, metadata = email_metadata(new_email)
        self.assertEqual((name, metadata["created"], metadata["connection"]), ("alice", entry["created"], tag))
        self.assert_first_traffic_after_move(175)

    def test_move_preserves_deferred_stats_online_of_old_credential(self):
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        email = self.seed_active_traffic()
        path = self.box.paths.access_log
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"
        path.write_bytes(filler * (2 * 1024 * 1024 // len(filler) + 1))
        self.script_execstop(email, 175)

        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        self.assertEqual(self.query("SELECT incoming_bytes,last_online_at FROM traffic_totals"), [(175, None)])
        self.cli("move-connection", "alice", "Second")
        self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)

        self.assertEqual(self.query("SELECT incoming_bytes,last_online_at,last_online_source FROM traffic_totals"),
                         [(175, "2026-10-06T12:00:00Z", "traffic")])

    def test_move_preserves_unread_old_access_event_without_final_stats_delta(self):
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        old_email = self.seed_active_traffic()
        self.script_execstop(old_email, 100)
        path = self.box.paths.access_log
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"
        original_time = "2026/10/06 11:59:50"
        accepted = f"{original_time} accepted tcp:example.com:443 email: {old_email}\n".encode()
        path.write_bytes(filler * (3 * 1024 * 1024 // len(filler)) + accepted)

        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        self.cli("move-connection", "alice", "Second")
        with path.open("ab") as log:
            log.write(accepted.replace(b"11:59:50", b"12:00:00"))
        self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
        for _ in range(3):
            self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)

        expected = clock.xray_access_time_to_iso(original_time)
        self.assertEqual(self.query("SELECT offset FROM file_offsets WHERE name='traffic-access-log'"),
                         [(path.stat().st_size,)])
        self.assertEqual(self.query("SELECT incoming_bytes,last_accepted_at,last_online_at FROM traffic_totals"),
                         [(100, expected, expected)])
        self.assertEqual(self.query("SELECT connection_tag,last_accepted_at FROM credential_traffic_totals"),
                         [("vless-reality-2", None)])

    def test_disabled_move_captures_old_access_until_move_without_restarting_xray(self):
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        email = self.seed_active_traffic()
        self.script_execstop(email, 100)
        path = self.box.paths.access_log
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"
        event = f"2026/10/06 11:59:50 accepted tcp:example.com:443 email: {email}\n".encode()
        path.write_bytes(filler * 12 + event)
        before = path.stat()

        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            self.cli("disable", "alice")
            offset, = self.query("SELECT offset FROM file_offsets WHERE name='traffic-access-log'")[0]
            self.assertLess(offset, before.st_size)
            with mock.patch.object(repository, "write_client_change", side_effect=ValueError("fixture write failure")):
                failed = self.box.run_cli("client", "move-connection", "alice", "Second")
                self.assertIn("fixture write failure", failed.stderr)
            with database.session() as conn:
                self.assertNotIn(email, sqlite_traffic.get_pending_access(conn).get("retiredAccess", {}))

            calls = len(self.processes.calls)
            self.cli("move-connection", "alice", "Second")
            self.assertNotIn(RESTART, self.processes.calls[calls:])
            with database.write_session() as conn:
                pending = sqlite_traffic.get_pending_access(conn)
                alias = pending["retiredAccess"][email]
                self.assertEqual(alias["until"], [before.st_ino, before.st_size])
                # Сохранённая граница старого формата распознаётся по дате клиента.
                self.assertEqual(alias.pop("clientId"), ALICE_KEY)
                sqlite_traffic.save_pending_access(conn, pending)
            with path.open("ab") as log:
                log.write(event.replace(b"11:59:50", b"12:00:00"))
            self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
            for _ in range(5):
                self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)

        seen = clock.xray_access_time_to_iso("2026/10/06 11:59:50")
        self.assertEqual(self.query("SELECT incoming_bytes,last_accepted_at,last_online_at FROM traffic_totals"),
                         [(100, seen, seen)])
        self.assertEqual(self.query("SELECT connection_tag,last_accepted_at FROM credential_traffic_totals"),
                         [("vless-reality-2", None)])
        self.assertEqual(self.query("SELECT offset FROM file_offsets WHERE name='traffic-access-log'"),
                         [(path.stat().st_size,)])
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_pending_access(conn), {})

    def test_disabled_move_boundary_tracks_second_generation_with_previous_archive_queued(self):
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        email = self.seed_active_traffic()
        self.script_execstop(email, 100)
        path = self.box.paths.access_log
        filler = b"x" * 63 + b"\n"
        event = f"2026/10/06 11:59:50 accepted tcp:example.com:443 email: {email}\n".encode()
        path.write_bytes(filler * 10)
        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            self.cli("disable", "alice")
            self.assertEqual(rotation.rotate_raw_logs(), 0)
            path.write_bytes(filler * 5 + event)
            self.cli("move-connection", "alice", "Second")
            self.assertEqual(rotation.rotate_raw_logs(), 0)
            path.write_bytes(event.replace(b"11:59:50", b"11:59:59") + filler * 10)
            self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
            for _ in range(12):
                self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        seen = clock.xray_access_time_to_iso("2026/10/06 11:59:50")
        self.assertEqual(self.query("SELECT incoming_bytes,last_accepted_at,last_online_at FROM traffic_totals"),
                         [(100, seen, seen)])
        self.assertEqual(self.query("SELECT connection_tag,last_accepted_at FROM credential_traffic_totals"),
                         [("vless-reality-2", None)])
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_pending_access(conn), {})

    def test_truncation_checks_disabled_move_boundary_when_no_watermark_was_saved(self):
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        old_email = self.seed_active_traffic()
        self.script_execstop(old_email, 100)
        path = self.box.paths.access_log
        chunk = b"x" * 63 + b"\n"
        path.write_bytes(chunk)
        self.cli("disable", "alice")
        with path.open("ab") as log:
            log.write(chunk * 10)
        self.cli("move-connection", "alice", "Second")
        before = path.stat()
        with database.session() as conn:
            pending = sqlite_traffic.get_pending_access(conn)
            cursor = sqlite_traffic.get_access_log_state(conn)["offset"]
        self.assertNotIn("watermark", pending)
        self.assertEqual(pending["retiredAccess"][old_email]["until"], [before.st_ino, before.st_size])
        new_email, = self.query("SELECT email FROM clients WHERE name='alice'")[0]
        fresh = f"2026/10/06 11:59:45 accepted tcp:example.com:443 email: {new_email}\n".encode()
        later = f"2026/10/06 11:59:59 accepted tcp:example.com:443 email: {old_email}\n".encode()
        path.write_bytes(fresh + later)
        self.assertEqual(path.stat().st_ino, before.st_ino)
        self.assertLess(cursor, path.stat().st_size)
        self.assertLess(path.stat().st_size, before.st_size)
        self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)

        seen = clock.xray_access_time_to_iso("2026/10/06 11:59:45")
        self.assertEqual(self.query("SELECT last_accepted_at,last_online_at FROM traffic_totals"), [(seen, seen)])
        self.assertEqual(self.query("SELECT last_accepted_at FROM credential_traffic_totals"), [(seen,)])
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_access_log_state(conn)["offset"], path.stat().st_size)
            self.assertEqual(sqlite_traffic.get_pending_access(conn), {})

    def test_disabled_move_creates_client_online_from_old_event_without_inheriting_it_in_new_key(self):
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        previous_email, = self.query("SELECT email FROM clients WHERE name='alice'")[0]
        path = self.box.paths.access_log
        seen_time = "2026/10/06 11:59:50"
        path.write_text(f"{seen_time} accepted tcp:example.com:443 email: {previous_email}\n")

        def stop(_argv, **_kwargs):
            result = self.box.run_cli("traffic-sync", "--quiet", "--exec-stop")
            self.assertEqual(result.exit_code, 1, result.stderr)
            return self.processes.ok()

        self.processes.script({STOP: stop, self.stats_command: self.processes.result(1, stderr="Stats API unavailable")})
        self.cli("disable", "alice")
        self.cli("move-connection", "alice", "Second")
        with database.session() as conn:
            self.assertIn(previous_email, sqlite_traffic.get_pending_access(conn)["retiredAccess"])
            self.assertEqual(sqlite_traffic.get_traffic_totals(conn, "alice"), {})

        self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        seen = clock.xray_access_time_to_iso(seen_time)
        self.assertEqual(self.query("SELECT incoming_bytes,last_accepted_at,last_online_at FROM traffic_totals"),
                         [(0, seen, seen)])
        sql = "SELECT connection_tag,last_accepted_at,last_online_at FROM credential_traffic_totals"
        self.assertEqual(self.query(sql), [("vless-reality-2", None, None)])
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_access_log_state(conn)["offset"], path.stat().st_size)
            self.assertEqual(sqlite_traffic.get_pending_access(conn), {})

        new_email, = self.query("SELECT email FROM clients WHERE name='alice'")[0]
        new_time = "2026/10/06 11:59:55"
        with path.open("a") as log:
            log.write(f"{new_time} accepted tcp:example.com:443 email: {new_email}\n")
        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        latest = clock.xray_access_time_to_iso(new_time)
        self.assertEqual(self.query(sql), [("vless-reality-2", latest, latest)])

    def test_disabled_move_matches_a_repaired_client_by_uuid_with_no_creation_time(self):
        self._check_repaired_client_move(active=False, replace_client=False)

    def test_active_move_matches_a_repaired_client_by_uuid_with_no_creation_time(self):
        self._check_repaired_client_move(active=True, replace_client=False)

    def test_retired_email_is_ignored_for_a_different_client_uuid(self):
        self._check_repaired_client_move(active=False, replace_client=True)

    def test_repaired_client_retired_uuid_survives_remove_rollback(self):
        self._check_repaired_client_move(active=True, replace_client=False, rollback=True)

    def _check_repaired_client_move(self, *, active: bool, replace_client: bool, rollback: bool = False) -> None:
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        config = self.box.config()
        inbound = next(item for item in config["inbounds"] if item.get("tag") == "vless-reality")
        original, = inbound["settings"]["clients"]
        original["email"] = "alice"
        self.box.paths.config.write_text(json.dumps(config))
        with database.write_session() as conn:
            self.assertTrue(sqlite_clients.delete_client(conn, "alice"))
        repair = self.box.run_cli("client", "repair", stdin="yes\n")
        self.assertEqual(repair.exit_code, 0, repair.stderr)
        client_id, created, previous_email = self.query("SELECT uuid,created_at,email FROM clients")[0]
        self.assertFalse(created)
        self.script_execstop(previous_email, 0)
        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)

        path = self.box.paths.access_log
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"
        seen_time = "2026/10/06 11:59:50"
        accepted = f"{seen_time} accepted tcp:example.com:443 email: {previous_email}\n".encode()
        path.write_bytes(filler * (1024 * 1024 // len(filler) + 1) + accepted)
        if not active:
            self.cli("disable", "alice")
        self.cli("move-connection", "alice", "Second")
        with database.write_session() as conn:
            pending = sqlite_traffic.get_pending_access(conn)
            self.assertLess(sqlite_traffic.get_access_log_state(conn)["offset"], path.stat().st_size)
            if replace_client:
                conn.execute("UPDATE clients SET uuid=? WHERE name='alice'", (SECONDARY_CREDENTIAL,))
        if rollback:
            email, = self.query("SELECT email FROM clients WHERE name='alice'")[0]
            self.script_execstop(email, 0, activity_locked=True)
            failure = self.processes.result(1, stderr="fixture restart failure")
            self.processes.script({RESTART: [failure, failure, self.processes.ok()]})
            result = self.box.run_cli("client", "remove", "alice")
            self.assertEqual(result.exit_code, 1, result.stderr)

        self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        seen = None if replace_client else clock.xray_access_time_to_iso(seen_time)
        self.assertEqual(self.query("SELECT last_accepted_at,last_online_at FROM traffic_totals"), [(seen, seen)])
        alias = pending["retiredAccess"][previous_email]
        self.assertEqual(alias["clientId"], client_id)
        self.assertEqual(alias["until"], [path.stat().st_ino, path.stat().st_size])
        self.assertEqual(self.query("SELECT last_accepted_at FROM credential_traffic_totals"), [(None,)])
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_access_log_state(conn)["offset"], path.stat().st_size)
            self.assertEqual(sqlite_traffic.get_pending_access(conn), {})

    def test_failed_or_cancelled_remove_restores_execstop_delta_once(self):
        self.cli("add", "bob", "0")
        email = self.seed_active_traffic()
        original = self.box.paths.config.read_bytes()
        failure = self.processes.result(1, stderr="fixture restart failure")
        for exit_code, value, restarts in (
            (1, 175, [failure, failure, self.processes.ok()]),
            (130, 250, [KeyboardInterrupt(), self.processes.ok()]),
        ):
            with self.subTest(exit_code=exit_code):
                observations = []
                self.script_execstop(email, value, activity_locked=True, observations=observations)
                self.processes.script({RESTART: restarts})

                result = self.box.run_cli("client", "remove", "alice")

                self.assertEqual(result.exit_code, exit_code, result.stderr)
                self.assertGreaterEqual(len(observations), 2)
                self.assertEqual(observations, [[("bob",)]] * len(observations))
                self.assertEqual(self.box.paths.config.read_bytes(), original)
                for table in ("traffic_totals", "traffic_history", "credential_traffic_totals", "credential_traffic_history"):
                    self.assertEqual(self.query(f"SELECT incoming_bytes FROM {table} WHERE client_name='alice'"), [(value,)])
                self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])

    def test_remove_success_discards_only_removed_client_traffic(self):
        self.cli("add", "bob", "0")
        email = self.seed_active_traffic()
        self.write_during_apply("INSERT INTO traffic_totals(client_name,incoming_bytes) VALUES ('bob',456)")
        self.script_execstop(email, 175, activity_locked=True)

        self.cli("remove", "alice")

        self.assertEqual(self.query("SELECT client_name,incoming_bytes FROM traffic_totals"), [("bob", 456)])
        self.assertEqual(self.query("SELECT * FROM traffic_history WHERE client_name='alice'"), [])
        self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])

    def test_remove_rollback_resolves_execstop_online_after_reading_the_log(self):
        self.cli("add", "bob", "0")
        email = self.seed_active_traffic()
        path = self.box.paths.access_log
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"
        event = f"2026/10/06 11:59:50 accepted tcp:example.com:443 email: {email}\n".encode()
        path.write_bytes(filler * 12 + event)
        self.script_execstop(email, 175, activity_locked=True)
        failure = self.processes.result(1, stderr="fixture restart failure")
        self.processes.script({RESTART: [failure, failure, self.processes.ok()]})
        totals_sql = (
            "SELECT incoming_bytes,last_online_at,last_online_source,last_accepted_at FROM {} "
            "WHERE client_name='alice'"
        )
        tables = ("traffic_totals", "credential_traffic_totals")

        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 170):
            result = self.box.run_cli("client", "remove", "alice")
            self.assertEqual(result.exit_code, 1, result.stderr)
            for table in tables:
                self.assertEqual(self.query(totals_sql.format(table)), [(175, None, None, None)])
            with database.session() as conn:
                self.assertEqual(client_traffic_handoff.load(conn), {})
                observation, = sqlite_traffic.get_pending_access(conn)["online"][email]["observations"]
                self.assertEqual(observation["stamp"], "2026-10-06T12:00:00Z")
                self.assertEqual(observation["until"], [path.stat().st_ino, path.stat().st_size])
            for _ in range(8):
                self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)

        event_time = clock.xray_access_time_to_iso("2026/10/06 11:59:50")
        for table in tables:
            self.assertEqual(self.query(totals_sql.format(table)), [(175, event_time, "access-log", event_time)])
        self.assertEqual(self.query("SELECT offset FROM file_offsets WHERE name='traffic-access-log'"),
                         [(path.stat().st_size,)])
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_pending_access(conn), {})

    def test_remove_success_discards_pending_online_from_before_and_during_execstop(self):
        self.cli("add", "bob", "0")
        email = self.seed_active_traffic()
        path = self.box.paths.access_log
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"
        path.write_bytes(filler * 16)
        handoff_states = []

        def record_pending():
            with database.session() as conn:
                handoff = client_traffic_handoff.load(conn)
                stored = handoff["credentials"]["vless-reality"].get("pending_online")
                handoff_states.append(stored)

        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 170):
            self.script_execstop(email, 130)
            self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
            with database.session() as conn:
                first, = sqlite_traffic.get_pending_access(conn)["online"][email]["observations"]
            with path.open("ab") as log:
                log.write(filler * 8)
            self.script_execstop(email, 175, activity_locked=True, after_sync=record_pending)
            self.cli("remove", "alice")

        stored, = handoff_states
        self.assertEqual(stored["observations"][0], first)
        self.assertEqual(stored["observations"][-1]["until"], [path.stat().st_ino, path.stat().st_size])
        with database.session() as conn:
            self.assertEqual(client_traffic_handoff.load(conn), {})
            self.assertNotIn(email, sqlite_traffic.get_pending_access(conn).get("online", {}))

    def test_remove_rollback_uses_execstop_sample_time_when_no_access_event_exists(self):
        self.cli("add", "bob", "0")
        email = self.seed_active_traffic()
        self.box.paths.access_log.write_bytes(b"unmatched\n" * 12)
        self.script_execstop(email, 175, activity_locked=True)
        failure = self.processes.result(1, stderr="fixture restart failure")
        self.processes.script({RESTART: [failure, failure, self.processes.ok()]})

        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 30):
            result = self.box.run_cli("client", "remove", "alice")
            self.assertEqual(result.exit_code, 1, result.stderr)
            self.assertEqual(self.query("SELECT last_online_at FROM traffic_totals WHERE client_name='alice'"), [(None,)])
            for _ in range(4):
                self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)

        self.assertEqual(self.query(
            "SELECT incoming_bytes,last_online_at,last_online_source,last_accepted_at FROM traffic_totals "
            "WHERE client_name='alice'"
        ), [(175, "2026-10-06T12:00:00Z", "traffic", None)])

    def test_remove_after_move_rollback_restores_unread_alias(self):
        self._check_remove_after_move(restore=True, event_in_execstop=False)

    def test_remove_after_move_rollback_restores_access_seen_during_execstop(self):
        self._check_remove_after_move(restore=True, event_in_execstop=True)

    def test_remove_after_move_success_discards_old_alias(self):
        self._check_remove_after_move(restore=False, event_in_execstop=False)

    def _check_remove_after_move(self, *, restore: bool, event_in_execstop: bool) -> None:
        self.cli("add", "bob", "0")
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        previous_email = self.seed_active_traffic()
        self.script_execstop(previous_email, 100)
        path = self.box.paths.access_log
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"
        accepted = f"2026/10/06 11:59:50 accepted tcp:example.com:443 email: {previous_email}\n".encode()
        path.write_bytes(filler * (5 if event_in_execstop else 32) + accepted)
        expected_time = clock.xray_access_time_to_iso("2026/10/06 11:59:50")
        totals_sql = "SELECT incoming_bytes,last_accepted_at,last_online_at FROM traffic_totals WHERE client_name='alice'"

        with mock.patch.object(traffic_sync, "ACCESS_LOG_READ_LIMIT", 256):
            self.cli("move-connection", "alice", "Second")
            with database.session() as conn:
                alias = sqlite_traffic.get_pending_access(conn)["retiredAccess"][previous_email]
            self.assertEqual(alias["until"], [path.stat().st_ino, path.stat().st_size])
            new_email, = self.query("SELECT email FROM clients WHERE name='alice'")[0]
            self.script_execstop(new_email, 0, activity_locked=True)
            if restore:
                failure = self.processes.result(1, stderr="fixture restart failure")
                self.processes.script({RESTART: [failure, failure, self.processes.ok()]})
            result = self.box.run_cli("client", "remove", "alice")
            self.assertEqual(result.exit_code, 1 if restore else 0, result.stderr)
            with database.session() as conn:
                self.assertEqual(client_traffic_handoff.load(conn), {})
                remaining = sqlite_traffic.get_pending_access(conn).get("retiredAccess", {}).get(previous_email)
            if not restore:
                self.assertIsNone(remaining)
                self.assertEqual(self.query(totals_sql), [])
                return
            if event_in_execstop:
                self.assertIsNone(remaining)
                self.assertEqual(self.query(totals_sql), [(100, expected_time, expected_time)])
            else:
                self.assertEqual(remaining, alias)
                self.assertEqual(self.query(totals_sql), [(100, None, None)])
            self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
            for _ in range(12):
                self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)

        self.assertEqual(self.query(totals_sql), [(100, expected_time, expected_time)])
        self.assertEqual(self.query(
            "SELECT connection_tag,last_accepted_at FROM credential_traffic_totals WHERE client_name='alice'"
        ), [("vless-reality-2", None)])
        self.assertEqual(self.query("SELECT offset FROM file_offsets WHERE name='traffic-access-log'"),
                         [(path.stat().st_size,)])
        with database.session() as conn:
            self.assertNotIn(previous_email, sqlite_traffic.get_pending_access(conn).get("retiredAccess", {}))

    def configure_connection_delete_execstop(self):
        add_reality(self.cli)
        self.cli("add", "alice", "--connection", "vless-reality-2")
        self.cli("add", "bob", "0", "--connection", "vless-reality")
        alice = self.seed_active_traffic()
        entry = repository.load_db()["clients"]["alice"]
        secondary = credentials.credential_email("alice", entry, entry["credentials"]["vless-reality-2"])
        bob, = self.query("SELECT email FROM clients WHERE name='bob'")[0]
        with database.write_session() as conn:
            conn.execute(
                "INSERT INTO traffic_totals(client_name,email,incoming_bytes,last_runtime_uplink) VALUES ('bob',?,20,20)",
                (bob,),
            )
            conn.execute(
                "INSERT INTO credential_traffic_totals(client_name,connection_tag,email,incoming_bytes,last_runtime_uplink) "
                "VALUES ('bob','vless-reality',?,20,20) ON CONFLICT(client_name, connection_tag) DO UPDATE SET "
                "incoming_bytes=20, last_runtime_uplink=20", (bob,),
            )
        stats = {"stat": [
            {"name": f"user>>>{alice}>>>traffic>>>uplink", "value": 175},
            {"name": f"user>>>{secondary}>>>traffic>>>uplink", "value": 30},
            {"name": f"user>>>{bob}>>>traffic>>>uplink", "value": 55},
        ]}

        def stop(*args, **kwargs):
            self.assertFalse(lock_is_free(self.box.paths.manager_lock))
            self.assertTrue(lock_is_free(self.box.paths.traffic_lock))
            self.assertFalse(lock_is_free(self.box.paths.activity_lock))
            self.assertEqual(self.query("SELECT name FROM clients ORDER BY name"), [("alice",)])
            sync = self.box.run_cli("traffic-sync", "--quiet", "--exec-stop")
            self.assertEqual((sync.exit_code, sync.stderr), (0, ""))
            return self.processes.ok()

        self.processes.script({STOP: stop, self.stats_command: self.processes.ok(json.dumps(stats))})

    def test_remove_connection_keeps_execstop_delta_in_retained_client_total(self):
        self.configure_connection_delete_execstop()

        self.cli("remove-connection", "vless-reality")

        self.assertEqual(self.query("SELECT client_name,incoming_bytes FROM traffic_totals"), [("alice", 205)])
        self.assertEqual(self.query("SELECT SUM(incoming_bytes) FROM traffic_history WHERE client_name='alice'"), [(205,)])
        self.assertEqual(self.query(
            "SELECT client_name FROM credential_traffic_totals WHERE connection_tag='vless-reality'"
        ), [])
        self.assertEqual(self.query(
            "SELECT incoming_bytes,last_runtime_uplink FROM credential_traffic_totals "
            "WHERE connection_tag='vless-reality-2'"
        ), [(30, 30)])
        self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])

    def test_remove_connection_restart_failure_restores_old_credentials_with_execstop_delta(self):
        self.configure_connection_delete_execstop()
        original = self.box.paths.config.read_bytes()
        failure = self.processes.result(1, stderr="fixture restart failure")
        self.processes.script({RESTART: [failure, failure, self.processes.ok()]})
        result = self.box.run_cli("client", "remove-connection", "vless-reality")

        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertIn("Restored backup:", result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        expected = [("alice", 175), ("bob", 55)]
        self.assertEqual(self.query("SELECT client_name,incoming_bytes FROM traffic_totals ORDER BY client_name"),
                         [("alice", 205), ("bob", 55)])
        self.assertEqual(self.query(
            "SELECT client_name,incoming_bytes FROM credential_traffic_totals "
            "WHERE connection_tag='vless-reality' ORDER BY client_name"
        ), expected)
        self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])
        self.assertEqual(self.query("PRAGMA foreign_key_check"), [])

    def seed_connection_removal_with_aggregate_only(self, *, disable_alternate):
        add_reality(self.cli)
        self.cli("add", "alice", "--connection", "vless-reality-2")
        if disable_alternate:
            self.cli("disable", "alice", "--connection", "vless-reality-2")
        primary = self.seed_active_traffic()
        with database.write_session() as conn:
            conn.execute("DELETE FROM credential_traffic_totals WHERE client_name='alice'")
            conn.execute("DELETE FROM credential_traffic_history WHERE client_name='alice'")
        entry = repository.load_db()["clients"]["alice"]
        alternate = credentials.credential_email("alice", entry, entry["credentials"]["vless-reality-2"])
        self.script_execstop(primary if disable_alternate else alternate, 175)
        return primary, alternate

    def seed_connection_removal_access_log(self, *, retired_first, alternate_runtime=30):
        primary, alternate = self.seed_connection_removal_with_aggregate_only(disable_alternate=False)
        emails = (primary, alternate) if retired_first else (alternate, primary)
        path = self.box.paths.access_log
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(
            f"2026/10/06 11:59:50 from 127.0.0.1:4567 accepted tcp:example.com:443 email: {email}\n"
            for email in emails
        ))
        stats = {"stat": [
            {"name": f"user>>>{email}>>>traffic>>>uplink", "value": value}
            for email, value in ((primary, 175), (alternate, alternate_runtime))
        ]}
        self.processes.script({self.stats_command: self.processes.ok(json.dumps(stats))})
        return primary, alternate

    def test_remove_connection_assigns_legacy_baseline_to_first_logged_retired_credential(self):
        self.seed_connection_removal_access_log(retired_first=True, alternate_runtime=0)

        self.cli("remove-connection", "vless-reality")

        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes,last_runtime_uplink FROM credential_traffic_totals "
            "WHERE client_name='alice'"
        ), [("vless-reality-2", 0, 0)])

    def test_remove_connection_assigns_legacy_baseline_to_first_logged_remaining_credential(self):
        self.seed_connection_removal_access_log(retired_first=False)

        self.cli("remove-connection", "vless-reality")

        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(130,)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes,last_runtime_uplink FROM credential_traffic_totals "
            "WHERE client_name='alice'"
        ), [("vless-reality-2", 130, 30)])

    def test_remove_connection_keeps_legacy_counters_when_first_event_is_beyond_read_limit(self):
        self.seed_connection_removal_access_log(retired_first=True)
        path = self.box.paths.access_log
        accepted = path.read_bytes()
        filler = b"2026/10/06 11:59:45 from 192.0.2.10:4567 accepted tcp:example.com:443 email: other\n"
        path.write_bytes(filler * (1024 * 1024 // len(filler) + 1) + accepted)
        original = self.box.paths.config.read_bytes()

        result = self.box.run_cli("client", "remove-connection", "vless-reality")

        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Retry connection removal after log catch-up", result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(100,)])
        for _ in range(2):
            sync = self.box.run_cli("traffic-sync", "--quiet")
            self.assertEqual(sync.exit_code, 0, sync.stderr)

        self.cli("remove-connection", "vless-reality")

        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes,last_runtime_uplink FROM credential_traffic_totals "
            "WHERE client_name='alice'"
        ), [("vless-reality-2", 0, 30)])

    def test_unreadable_log_reports_the_cause_and_preserves_legacy_counters_for_retry(self):
        primary, alternate = self.seed_connection_removal_access_log(retired_first=True)
        path = self.box.paths.access_log
        denied = PermissionError(errno.EACCES, "Permission denied", path)

        with mock.patch.object(traffic_sync, "read_traffic_batch", side_effect=denied):
            for options in ((), ("--quiet",), ("--quiet", "--exec-stop")):
                with self.subTest(options=options):
                    result = self.box.run_cli("traffic-sync", *options)
                    self.assertEqual((result.exit_code, result.stdout), (1, ""))
                    self.assertIn("Permission denied", result.stderr)
                    self.assertIn(str(path), result.stderr)
            with database.session() as conn:
                samples = sqlite_traffic.get_pending_access(conn)["legacy"]["alice"]
                self.assertEqual(sqlite_traffic.get_access_log_state(conn), {})
            self.assertEqual({sample["email"]: sample["last"]["uplink"] for sample in samples.values()},
                             {primary: 175, alternate: 30})
            removal = self.box.run_cli("client", "remove-connection", "vless-reality")
            self.assertIn("Retry connection removal after log catch-up", removal.stderr)

        result = self.box.run_cli("traffic-sync", "--quiet")
        self.assertEqual((result.exit_code, result.stdout, result.stderr), (0, "", ""))
        self.assertEqual(self.query("SELECT offset FROM file_offsets WHERE name='traffic-access-log'"),
                         [(path.stat().st_size,)])
        self.cli("remove-connection", "vless-reality")
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])

    def test_unreadable_log_saves_runtime_delta_with_the_previous_offset(self):
        email = self.seed_active_traffic()
        path = self.box.paths.access_log
        path.write_bytes(b"unmatched\n")
        self.script_execstop(email, 100)
        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        with database.session() as conn:
            before = sqlite_traffic.get_access_log_state(conn)
        with path.open("ab") as log:
            log.write(f"2026/10/06 11:59:50 accepted tcp:example.com:443 email: {email}\n".encode())
        self.script_execstop(email, 175)

        with mock.patch.object(traffic_sync, "read_traffic_batch", side_effect=OSError("fixture read failure")):
            result = self.box.run_cli("traffic-sync", "--quiet")
        self.assertEqual((result.exit_code, result.stdout), (1, ""))
        self.assertIn(str(path), result.stderr)
        self.assertIn("fixture read failure", result.stderr)
        with database.session() as conn:
            self.assertEqual(sqlite_traffic.get_access_log_state(conn), before)
        self.assertEqual(self.query("SELECT incoming_bytes,last_online_at FROM traffic_totals"), [(175, None)])

        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        event_time = clock.xray_access_time_to_iso("2026/10/06 11:59:50")
        self.assertEqual(self.query("SELECT incoming_bytes,last_online_at FROM traffic_totals"), [(175, event_time)])
        self.assertEqual(self.query("SELECT offset FROM file_offsets WHERE name='traffic-access-log'"),
                         [(path.stat().st_size,)])

    def test_connection_removal_uses_first_access_written_during_execstop(self):
        self.seed_connection_removal_access_log(retired_first=True)
        path = self.box.paths.access_log
        accepted = path.read_bytes()
        path.write_bytes(b"")

        def stop(*_args, **_kwargs):
            path.write_bytes(accepted)
            sync = self.box.run_cli("traffic-sync", "--quiet", "--exec-stop")
            self.assertEqual(sync.exit_code, 0, sync.stderr)
            return self.processes.ok()

        self.processes.script({STOP: stop})
        self.cli("remove-connection", "vless-reality")
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])

    def test_legacy_traffic_keeps_original_default_when_connection_is_disabled_during_catch_up(self):
        primary, alternate = self.seed_connection_removal_with_aggregate_only(disable_alternate=False)
        stats = {"stat": [
            {"name": f"user>>>{email}>>>traffic>>>uplink", "value": value}
            for email, value in ((primary, 175), (alternate, 30))
        ]}
        self.processes.script({STOP: self.processes.ok(), self.stats_command: self.processes.ok(json.dumps(stats))})
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"
        self.box.paths.access_log.write_bytes(filler * (1024 * 1024 // len(filler) + 1))

        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(100,)])
        self.cli("disable", "alice", "--connection", "vless-reality")
        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)

        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes FROM credential_traffic_totals "
            "WHERE client_name='alice' ORDER BY connection_tag"
        ), [("vless-reality", 175), ("vless-reality-2", 0)])

    def script_connection_removal_backlog_in_execstop(self, *, include_retired_access=True):
        path = self.box.paths.access_log
        if include_retired_access:
            _, alternate = self.seed_connection_removal_access_log(retired_first=True)
            accepted = path.read_bytes()
        else:
            _, alternate = self.seed_connection_removal_with_aggregate_only(disable_alternate=True)
            accepted = b""
        path.write_bytes(b"")
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"

        def stop(*_args, **_kwargs):
            path.write_bytes(filler * (1024 * 1024 // len(filler) + 1) + accepted)
            sync = self.box.run_cli("traffic-sync", "--quiet", "--exec-stop")
            self.assertEqual(sync.exit_code, 0, sync.stderr)
            return self.processes.ok()

        self.processes.script({STOP: [stop, self.processes.ok()]})
        return alternate

    def test_connection_removal_rolls_back_if_a_new_backlog_hides_legacy_owner(self):
        self.script_connection_removal_backlog_in_execstop()
        original = self.box.paths.config.read_bytes()
        result = self.box.run_cli("client", "remove-connection", "vless-reality")
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Retry connection removal after log catch-up", result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(len(self.query("SELECT connection_tag FROM client_credentials WHERE client_name='alice'")), 2)

        self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
        for _ in range(2):
            sync = self.box.run_cli("traffic-sync", "--quiet")
            self.assertEqual(sync.exit_code, 0, sync.stderr)
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])

    def test_regular_sync_recovers_final_legacy_sample_after_interrupted_removal(self):
        self.script_connection_removal_backlog_in_execstop()
        with mock.patch.object(connections_service, "compensate", side_effect=SystemExit(77)):
            result = self.box.run_cli("client", "remove-connection", "vless-reality")
        self.assertEqual(result.exit_code, 77, result.stderr)
        self.assertEqual(self.query("SELECT connection_tag FROM client_credentials WHERE client_name='alice'"),
                         [("vless-reality-2",)])
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(100,)])

        self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
        for _ in range(2):
            sync = self.box.run_cli("traffic-sync", "--quiet")
            self.assertEqual(sync.exit_code, 0, sync.stderr)

        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])
        self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])

    def test_stale_handoff_uses_original_horizon_despite_later_access_and_unread_data(self):
        alternate = self.script_connection_removal_backlog_in_execstop(include_retired_access=False)
        with mock.patch.object(connections_service, "compensate", side_effect=SystemExit(77)):
            result = self.box.run_cli("client", "remove-connection", "vless-reality")
        self.assertEqual(result.exit_code, 77, result.stderr)
        self.processes.script({self.stats_command: self.processes.ok('{"stat": []}')})
        self.cli("enable", "alice")
        path = self.box.paths.access_log
        filler = b"2026/10/06 11:59:45 accepted tcp:example.com:443 email: other\n"
        with path.open("ab") as log:
            log.write(f"2026/10/06 11:59:50 accepted tcp:example.com:443 email: {alternate}\n".encode())
            log.write(filler * (2 * 1024 * 1024 // len(filler) + 1))

        self.assertEqual(self.box.run_cli("traffic-sync", "--quiet").exit_code, 0)
        self.assertEqual(self.query("SELECT incoming_bytes,last_online_at,last_online_source FROM traffic_totals"),
                         [(175, "2026-10-06T12:00:00Z", "traffic")])
        offset, = self.query("SELECT offset FROM file_offsets WHERE name='traffic-access-log'")[0]
        self.assertLess(offset, path.stat().st_size)
        self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])

    def test_remove_connection_rollback_restores_legacy_baseline_chosen_by_access_log(self):
        self.seed_connection_removal_access_log(retired_first=True)
        original = self.box.paths.config.read_bytes()
        failure = self.processes.result(1, stderr="fixture restart failure")
        self.processes.script({RESTART: [failure, failure, self.processes.ok()]})

        result = self.box.run_cli("client", "remove-connection", "vless-reality")

        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes FROM credential_traffic_totals "
            "WHERE client_name='alice' ORDER BY connection_tag"
        ), [("vless-reality", 175), ("vless-reality-2", 0)])
        self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])

    def test_remove_connection_rollback_does_not_assign_secondary_traffic_to_legacy_primary(self):
        primary, alternate = self.seed_connection_removal_access_log(retired_first=True)

        def stats(primary_value, alternate_value):
            return self.processes.ok(json.dumps({"stat": [
                {"name": f"user>>>{email}>>>traffic>>>uplink", "value": value}
                for email, value in ((primary, primary_value), (alternate, alternate_value))
            ]}))

        self.processes.script({
            self.stats_command: [stats(175, 30), stats(0, 20)],
            "systemctl show --property=ActiveState,SubState,NRestarts xray": [
                self.processes.ok("ActiveState=active\nSubState=running\nNRestarts=1\n"),
                self.processes.ok("ActiveState=active\nSubState=running\nNRestarts=0\n"),
            ],
        })
        result = self.box.run_cli("client", "remove-connection", "vless-reality")

        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertIn("Restored backup:", result.stderr)
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(195,)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes FROM credential_traffic_totals "
            "WHERE client_name='alice' ORDER BY connection_tag"
        ), [("vless-reality", 175), ("vless-reality-2", 20)])
        self.assertEqual(self.query(
            "SELECT connection_tag,SUM(incoming_bytes) FROM credential_traffic_history "
            "WHERE client_name='alice' GROUP BY connection_tag ORDER BY connection_tag"
        ), [("vless-reality", 175), ("vless-reality-2", 20)])
        self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])

    def test_remove_connection_keeps_legacy_delta_with_disabled_alternate(self):
        self.seed_connection_removal_with_aggregate_only(disable_alternate=True)

        self.cli("remove-connection", "vless-reality")

        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes FROM credential_traffic_totals WHERE client_name='alice'"
        ), [("vless-reality-2", 0)])
        self.assertEqual(self.query("SELECT SUM(incoming_bytes) FROM traffic_history WHERE client_name='alice'"), [(175,)])

    def test_remove_connection_keeps_legacy_baseline_on_active_alternate(self):
        self.seed_connection_removal_with_aggregate_only(disable_alternate=False)

        self.cli("remove-connection", "vless-reality")

        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes FROM credential_traffic_totals WHERE client_name='alice'"
        ), [("vless-reality-2", 175)])

    def test_remove_connection_rollback_restores_legacy_delta_to_primary_credential(self):
        self.seed_connection_removal_with_aggregate_only(disable_alternate=True)
        original = self.box.paths.config.read_bytes()
        failure = self.processes.result(1, stderr="fixture restart failure")
        self.processes.script({RESTART: [failure, failure, self.processes.ok()]})

        result = self.box.run_cli("client", "remove-connection", "vless-reality")

        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.query("SELECT incoming_bytes FROM traffic_totals WHERE client_name='alice'"), [(175,)])
        self.assertEqual(self.query(
            "SELECT connection_tag,incoming_bytes FROM credential_traffic_totals "
            "WHERE client_name='alice' ORDER BY connection_tag"
        ), [("vless-reality", 175), ("vless-reality-2", 0)])
        self.assertEqual(self.query("SELECT key FROM manager_metadata WHERE key='clients.trafficHandoff'"), [])

    def assert_restored_xray_counts_from_new_baseline(self, *command):
        self.cli("add", "bob", "0", "--connection", "vless-reality")
        email = self.seed_active_traffic()
        other_email, = self.query("SELECT email FROM clients WHERE name='bob'")[0]
        self.script_execstop(email, 175)

        def stats(email, value):
            return self.processes.ok(json.dumps({
                "stat": [{"name": f"user>>>{email}>>>traffic>>>uplink", "value": value}],
            }))

        self.processes.script({
            self.stats_command: [stats(email, 175), stats(other_email, 10), stats(email, 200)],
            "systemctl show --property=ActiveState,SubState,NRestarts xray": [
                self.processes.ok("ActiveState=failed\nSubState=failed\nNRestarts=0\n"),
                self.processes.ok("ActiveState=active\nSubState=running\nNRestarts=0\n"),
            ],
        })
        result = self.box.run_cli("client", *command)
        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertIn("Restored backup:", result.stderr)
        self.assertEqual(self.query(
            "SELECT incoming_bytes,last_runtime_uplink FROM traffic_totals WHERE client_name='alice'"
        ), [(175, 0)])

        sync = self.box.run_cli("traffic-sync", "--quiet")
        self.assertEqual(sync.exit_code, 0, sync.stderr)
        for table in ("traffic_totals", "traffic_history", "credential_traffic_totals", "credential_traffic_history"):
            self.assertEqual(self.query(f"SELECT incoming_bytes FROM {table} WHERE client_name='alice'"), [(375,)])

    def test_remove_rollback_resets_runtime_for_restored_xray(self):
        self.assert_restored_xray_counts_from_new_baseline("remove", "alice")

    def test_move_rollback_resets_runtime_for_restored_xray(self):
        self.cli("add-connection", "Second", "8443", "cdn.example", "firefox", "tcp")
        self.assert_restored_xray_counts_from_new_baseline("move-connection", "alice", "Second")

    def test_move_disabled_client_skips_apply_and_removes_old_credential_traffic(self):
        self.prepare_move_of_secondary_credential()
        self.cli("disable", "alice")
        self.seed_credential_traffic("vless-reality-2")
        original = self.box.paths.config.read_bytes()
        offset = len(self.processes.calls)

        output = self.cli("move-connection", "alice", "Third")

        self.assertIn("Status: disabled", output)
        self.assertIn("Xray restart is not required for disabled client.", output)
        self.assertIn(f"vless://{SECONDARY_CREDENTIAL}@", output)
        self.assertNotIn(RESTART, self.processes.calls[offset:])
        self.assertNotIn(self.candidate_test, self.processes.calls[offset:])
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assert_move_ids("vless-reality-3", enabled=0)
        self.assertEqual(self.query("SELECT connection_tag,incoming_bytes,last_runtime_uplink FROM credential_traffic_totals"),
                         [("vless-reality-3", 0, 0)])
        self.assertEqual(self.query("SELECT * FROM credential_traffic_history"), [])

    def test_enable_checks_traffic_written_by_presync(self):
        self.cli("disable", "alice")
        self.write_during_apply(
            "INSERT INTO client_traffic_limits(client_name,period,limit_bytes) VALUES ('alice','daily',100)"
        )
        sync = self.box.paths.sbin_dir / "xray-traffic-sync"
        sync.parent.mkdir(parents=True)
        sync.touch()

        def sync_traffic(_argv, **_kwargs):
            self.assertTrue(lock_is_free(self.box.paths.manager_lock))
            self.write_during_apply("INSERT INTO traffic_totals(client_name,incoming_bytes) VALUES ('alice',123)")
            self.write_during_apply(
                "INSERT INTO traffic_history(client_name,bucket_date,bucket_hour,incoming_bytes) "
                "VALUES ('alice','2026-10-06',12,123)"
            )
            return self.processes.ok()

        self.processes.script({(sync, "--quiet"): sync_traffic})
        offset = len(self.processes.calls)
        result = self.box.run_cli("client", "enable", "alice")

        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertIn("Traffic limit is exhausted for the current day", result.stderr)
        self.assertEqual(self.processes.calls[offset:], [(str(sync), "--quiet")])
        self.assertEqual(self.query("SELECT enabled FROM clients WHERE name='alice'"), [(0,)])

    def test_enable_checks_traffic_committed_immediately_before_write_session(self):
        self.cli("disable", "alice")
        self.write_during_apply(
            "INSERT INTO client_traffic_limits(client_name,period,limit_bytes) VALUES ('alice','daily',100)"
        )
        write_session = database.write_session

        @contextmanager
        def start_after_traffic_sync():
            self.write_during_apply("INSERT INTO traffic_totals(client_name,incoming_bytes) VALUES ('alice',123)")
            self.write_during_apply(
                "INSERT INTO traffic_history(client_name,bucket_date,bucket_hour,incoming_bytes) "
                "VALUES ('alice','2026-10-06',15,123)"
            )
            with write_session() as conn:
                yield conn

        with mock.patch.object(database, "write_session", start_after_traffic_sync):
            result = self.box.run_cli("client", "enable", "alice")

        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertIn("Traffic limit is exhausted", result.stderr)
        self.assertEqual(self.query("SELECT enabled FROM clients WHERE name='alice'"), [(0,)])

    def test_cancel_after_sqlite_commit_restores_db_before_apply(self):
        before = self.db_rows()
        original = self.box.paths.config.read_bytes()
        write_session = database.write_session
        interrupted = False

        @contextmanager
        def cancel_after_commit():
            nonlocal interrupted
            with write_session() as conn:
                yield conn
            if not interrupted:
                interrupted = True
                self.assertEqual(self.query("SELECT name FROM clients ORDER BY name"), [("alice",), ("bob",)])
                raise KeyboardInterrupt()

        with mock.patch.object(database, "write_session", cancel_after_commit):
            result = self.box.run_cli("client", "add", "bob", "0")

        self.assertEqual(result.exit_code, 130, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.db_rows(), before)
        self.assertNotIn(self.candidate_test, self.processes.calls)

    def test_cancel_after_apply_return_restores_both_sides(self):
        before = self.db_rows()
        original = self.box.paths.config.read_bytes()
        apply_config = service.apply_config

        def cancel_after_apply(config, **kwargs):
            apply_config(config, **kwargs)
            self.assertNotEqual(self.box.paths.config.read_bytes(), original)
            raise KeyboardInterrupt()

        with mock.patch.object(service, "apply_config", cancel_after_apply):
            result = self.box.run_cli("client", "add", "bob", "0")

        self.assertEqual(result.exit_code, 130, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.db_rows(), before)
        self.box.assert_restarted(times=2)

    def test_sqlite_read_error_uses_cli_error_boundary(self):
        self.write_during_apply("DROP TABLE client_traffic_limit_state")
        result = self.box.run_cli("client", "remove", "alice")

        self.assertEqual(result.exit_code, 1)
        self.assertEqual(
            result.stderr, "ERROR: SQLite clients cannot be read: no such table: client_traffic_limit_state\n",
        )
        self.assertNotIn(self.candidate_test, self.processes.calls)

    def test_reports_both_apply_and_compensation_failures(self):
        original = self.box.paths.config.read_bytes()

        def reject(_argv, **_kwargs):
            self.write_during_apply("""
                CREATE TRIGGER prevent_undo BEFORE DELETE ON clients WHEN OLD.name = 'bob'
                BEGIN SELECT RAISE(ABORT, 'fixture compensation failure'); END
            """)
            return self.processes.result(1, stderr="fixture test failure")

        self.processes.script({self.candidate_test: reject})
        result = self.box.run_cli("client", "add", "bob", "0")

        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertIn("состояние не подтверждено", result.stderr)
        self.assertIn("fixture test failure", result.stderr)
        self.assertIn("fixture compensation failure", result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.query("SELECT name FROM clients ORDER BY name"), [("alice",), ("bob",)])
