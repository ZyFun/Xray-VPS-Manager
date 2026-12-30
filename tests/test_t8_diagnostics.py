"""Полные отчёты CLI на изолированной установке, включая условную проверку --all."""

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

from tests.support.sandbox import TESTS
from tests.support.system_sandbox import SystemCase
from xray_vps_manager.core import clock
from xray_vps_manager.core.interpreter import PROBE_SCRIPT
from xray_vps_manager.db import database
from xray_vps_manager.system import unit_sync


HELPERS = ("client", "menu", "activity", "traffic-sync", "set-cascade", "set-bypass", "update",
           "backup", "test", "warp", "telegram", "vps-manager", "manager-update")
PYTHON = "/usr/local/bin/python3.12"
POLLER = "xray-telegram-poller.service"
TIMERS = ("xray-traffic-sync.timer", "xray-raw-log-rotate.timer", "xray-client-expire.timer")


class DiagnosticsTests(SystemCase):
    def setUp(self):
        super().setUp()
        self.p.config.chmod(0o640)
        self.p.server_env.chmod(0o640)
        self.p.xray_bin.parent.mkdir(parents=True)
        self.p.xray_bin.touch()
        self.p.asset_dir.mkdir(parents=True)
        for name in ("geoip.dat", "geosite.dat"):
            (self.p.asset_dir / name).touch()
        self.install_helpers()
        unit_sync.sync_units(systemctl=False)
        units = TESTS / "fixtures/units"
        steps = (units / "xray-traffic-sync.service").read_text().splitlines()
        commands = "".join(
            "ExecStart={ argv[]=" + line.removeprefix("ExecStart=-") + " ; ignore_errors=yes }\n"
            for line in steps if line.startswith("ExecStart=-")
        )
        self.proc.script({
            (self.p.xray_bin, "version"): self.proc.ok("Xray 26.1.1\n"),
            (self.p.xray_bin, "run", "-test", "-config", self.p.config): self.proc.ok(),
            (self.p.xray_bin, "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>"):
                self.proc.ok('{"stat":[]}'),
            **{("systemctl", "is-active", unit): self.proc.ok("active\n") for unit in ("xray", *TIMERS, POLLER)},
            "systemctl show --property=ExecStart xray-traffic-sync.service": self.proc.ok(commands),
            ("systemctl", "cat", POLLER): self.proc.ok((units / POLLER).read_text()),
            "systemctl show --property=LoadState,ExecStart,User caddy.service": self.proc.ok("LoadState=not-found\n"),
            "/usr/local/sbin/xray-traffic-sync --quiet": self.proc.ok(),
            "/usr/local/sbin/xray-activity status": self.proc.ok(),
            "/usr/local/sbin/xray-telegram status": self.proc.ok(),
            "/usr/local/sbin/xray-client list": self.proc.ok(),
        })
        self.connect = self.enterContext(patch("socket.create_connection"))

    def install_helpers(self):
        # HELPER_SCRIPTS пока содержит строковые литералы. И наличие, и шебанг
        # проверяются только на файлах временного сервера.
        self.p.sbin_dir.mkdir(parents=True)
        helpers = ["/usr/local/sbin/xray-" + name for name in HELPERS]
        for path in helpers:
            script = self.p.sbin_dir / Path(path).name
            script.write_text("#!" + PYTHON + "\n")
            script.chmod(0o755)
        self.redirect_exists(*helpers)
        access, open_path = os.access, Path.open

        def local(path):
            return self.p.sbin_dir / Path(path).name if str(path) in helpers else path

        self.enterContext(patch("os.access", lambda path, *a, **kw: access(local(path), *a, **kw)))
        self.enterContext(patch.object(Path, "open", lambda path, *a, **kw: open_path(local(path), *a, **kw)))
        init = self.p.lib_dir / "xray_vps_manager/__init__.py"
        init.parent.mkdir(parents=True)
        init.touch()
        self.proc.script({
            (PYTHON, "-I", "-c", PROBE_SCRIPT): self.proc.ok("3.12.8\n"),
            (PYTHON, "-m", "py_compile", *helpers): self.proc.ok(),
            (PYTHON, "-m", "py_compile", init): self.proc.ok(),
        })

    def report(self, name, *args, ok, warnings=0, failures=0):
        result = self.box.run_cli("test", *args)
        rows, summary = result.stdout.rstrip("\n").split("\n\n")
        lines = rows.splitlines()
        self.assertEqual(len(lines), 46 if "--all" in args else 45, rows)
        for prefix, expected in (("OK:", ok), ("WARN:", warnings), ("FAIL:", failures)):
            self.assertEqual(sum(line.startswith(prefix) for line in lines), expected, rows)
        self.assertTrue(summary.startswith("FAIL:" if failures else "WARN:" if warnings else "OK:"))
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.exit_code, int(bool(failures)))
        self.box.assert_golden("diagnostics/" + name, {"stdout.txt": result.stdout})
        return rows

    def test_default(self):
        rows = self.report("default", ok=45)
        self.assertNotIn("Deprecated Trojan", rows)
        self.connect.assert_called_once_with(("127.0.0.1", 443), timeout=2)

    def test_all(self):
        rows = self.report("all", "--all", ok=46)
        self.assertIn("quick_check=ok", rows)
        self.assertIn("Deprecated Trojan/WebSocket", rows)

    def test_unit_drift_warns_without_blocking(self):
        (self.p.systemd_dir / TIMERS[2]).unlink()
        self.report("warning", ok=44, warnings=1)

    def test_intentionally_inactive_services_are_fatal(self):
        """Текущее поведение, баг XR-REV-011"""
        for unit in (TIMERS[0], POLLER):
            self.proc.script({("systemctl", "is-active", unit): self.proc.result(3, "inactive\n"),
                              ("systemctl", "is-enabled", unit): self.proc.result(1, "disabled\n")})
        (self.p.systemd_dir / TIMERS[0]).unlink()
        self.report("inactive", ok=42, warnings=1, failures=2)
        self.assertFalse(any("is-enabled" in call for call in self.proc.calls))

    def test_trojan_only_is_fatal(self):
        """Текущее поведение, баг XR-REV-011"""
        config = self.box.config()
        config["inbounds"][1] = {
            "tag": "trojan-tls", "protocol": "trojan", "port": 443,
            "settings": {"clients": []}, "streamSettings": {"network": "tcp", "security": "tls"},
        }
        self.p.config.write_text(json.dumps(config))
        with closing(sqlite3.connect(self.p.manager_db)) as db, db:
            db.executescript("DELETE FROM client_credentials; DELETE FROM clients; DELETE FROM reality_connections;")
        result = self.box.run_cli("test", "--all")
        self.assertEqual((result.exit_code, result.stderr), (1, ""))
        self.assertIn("FAIL: Reality connections: VLESS Reality inbound not found", result.stdout)
        self.assertIn("WARN: Deprecated Trojan/WebSocket warnings:", result.stdout)

    def test_reset_before_next_minute_is_fatal(self):
        """Текущее поведение, баг XR-REV-011"""
        config = self.box.config()
        config["inbounds"][1]["settings"]["clients"] = []
        self.p.config.write_text(json.dumps(config))
        with closing(sqlite3.connect(self.p.manager_db)) as db, db:
            db.executescript((TESTS / "fixtures/system/reset.sql").read_text())
        with clock.frozen(clock.parse_time("2026-10-06T23:59:59+03:00")):
            before = self.box.run_cli("test")
        self.assertEqual((before.exit_code, before.stderr), (0, ""))
        self.assertIn("OK: traffic-limit reset state OK", before.stdout)
        with clock.frozen(clock.parse_time("2026-10-07T00:00:10+03:00")):
            result = self.box.run_cli("test")
        self.assertEqual((result.exit_code, result.stderr), (1, ""))
        self.assertIn("FAIL: Traffic limit reset state: traffic-limit clients are eligible for auto re-enable: "
                      "alice: current period 2026-10-07 uses 0 of 1024 bytes", result.stdout)
        self.assertIn("1 critical issue(s), 0 warning(s)", result.stdout)

    def test_group_readable_database_is_accepted(self):
        """Текущее поведение, баг XR-REV-030"""
        self.p.manager_db.chmod(0o600)
        with patch("pwd.getpwnam", return_value=SimpleNamespace(pw_gid=512)) as user, patch("os.chown") as chown:
            database.ensure_database_permissions(self.p.manager_db)
        user.assert_any_call("xray")
        chown.assert_any_call(self.p.manager_db, 0, 512)
        self.assertEqual(self.p.manager_db.stat().st_mode & 0o777, 0o640)
        result = self.box.run_cli("test")
        self.assertEqual((result.exit_code, result.stderr), (0, ""))
        self.assertIn("OK: sensitive file permissions OK: config.json=640, server.env=640, manager.db=640",
                      result.stdout)
