"""Команды меню «Безопасность» и смена зоны менеджера на временном сервере."""

from contextlib import closing
from dataclasses import replace
import re
import sqlite3

from tests.support.sandbox import TESTS
from tests.support.system_sandbox import SystemCase
from xray_vps_manager.system import unit_sync


class SecurityMenuTests(SystemCase):
    def setUp(self):
        super().setUp()
        self.redirect_exists("/usr/sbin/sshd", "/usr/local/sbin/sshd")
        sshd = self.box.root / "usr/sbin/sshd"
        sshd.parent.mkdir(parents=True)
        sshd.touch()
        self.config = self.p.sshd_config
        self.original = (TESTS / "fixtures/system/sshd_config").read_text()
        self.dropin = self.p.sshd_dropin_dir / "00-xray-vps-manager.conf"
        self.other = self.p.sshd_dropin_dir / "50-local.conf"
        self.other.parent.mkdir(parents=True)
        self.other.write_text("PermitRootLogin prohibit-password\n")
        self.config.write_text(self.original)
        self.keys = self.box.root / "root/.ssh/authorized_keys"
        self.keys.parent.mkdir(parents=True)
        self.keys.write_text("# Тестовая строка, содержимое ключа не используется.\n\nssh-ed25519 FIXTURE_ONLY\n")
        self.proc.script({
            "/usr/local/bin/xray version": self.proc.ok("Xray 26.1.1"),
            "/usr/sbin/sshd -T": self.effective,
            "/usr/sbin/sshd -t": self.proc.ok(),
            "systemctl reload ssh": self.proc.ok(),
        })

    def effective(self, argv, **kwargs):
        managed = self.config.read_text().startswith(f"# Added by Xray VPS Manager\nInclude {self.dropin}\n")
        off = managed and self.dropin.exists() and "PasswordAuthentication no" in self.dropin.read_text()
        return self.proc.ok("pubkeyauthentication yes\npermitrootlogin prohibit-password\n"
                            "kbdinteractiveauthentication no\nchallengeresponseauthentication no\n"
                            f"passwordauthentication {'no' if off else 'yes'}\n")

    def action(self, choice, *answers):
        self.proc.calls.clear()
        result = self.box.run_menu(["6", choice, *answers, "0", "0"])
        self.assertEqual((result.exit_code, result.stderr), (0, ""))
        self.assertNotIn("Ввод закрыт", result.stdout)
        self.assertNotIn("Неизвестный пункт", result.stdout)
        self.assertEqual(self.other.read_text(), "PermitRootLogin prohibit-password\n")
        self.assertRegex(result.stdout, r"\|\s*1\s*\|\s*Проверить безопасность сервера\s*\|")
        return result

    def snapshot(self, name, result, **files):
        # Общая шапка с текущей версией и повторные отрисовки меню не относятся к действию.
        action, = re.findall(r"^={2,} .+? ={2,}$.*?^={2,}$", result.stdout, flags=re.M | re.S)
        self.golden("security/" + name, replace(result, stdout=action + "\n"), **files)

    def test_audit_records_time_and_updates_header(self):
        before = self.box.env()
        result = self.action("1")
        self.assertEqual(self.box.env(), {**before, "SECURITY_AUDIT_LAST_RUN": "2026-10-06T12:00:00Z"})
        self.assertIn("FAIL SSH password login", result.stdout)
        initial, recorded, updated = result.stdout.partition("Последняя проверка безопасности записана:")
        self.assertTrue(recorded)
        self.assertIn("Рекомендуется запустить", initial)
        self.assertNotIn("Рекомендуется запустить", updated)
        headers = re.findall(r"^\| +Security Audit +\| +([^|\n]+?) +\|$", updated, flags=re.M)
        self.assertEqual(headers, ["2026-10-06 15:00 MSK"] * 2)
        self.snapshot("audit", result)

    def test_disable_audit_and_enable(self):
        result = self.action("3", "y")
        self.assertIn("Готово: вход по паролю SSH отключён", result.stdout)
        self.assertEqual(self.config.read_text(), f"# Added by Xray VPS Manager\nInclude {self.dropin}\n\n" + self.original)
        self.assertEqual(self.dropin.stat().st_mode & 0o777, 0o644)
        backup, = self.config.parent.glob("sshd_config.bak.*")
        self.assertEqual(backup.read_text(), self.original)
        self.snapshot("disable", result, **{"dropin.conf": self.dropin.read_text()})
        audit = self.action("1")
        self.assertIn("OK   SSH password login", audit.stdout)
        self.assertNotIn("Рекомендации по найденным проблемам", audit.stdout)
        result = self.action("4", "y")
        self.assertIn("Готово: вход по паролю SSH включён", result.stdout)
        self.assertEqual(self.config.read_text(), self.original)
        self.assertFalse(self.dropin.exists())
        self.snapshot("enable", result)

    def test_no_authorized_key_stops_before_change(self):
        self.keys.write_text("# только комментарий\n\n")
        result = self.action("3")
        self.assertIn("не найдено ни одного ключа", result.stdout)
        self.assertFalse(self.dropin.exists())
        self.assertEqual(self.config.read_text(), self.original)
        self.assertFalse(any(cmd[0] == "systemctl" or "-t" in cmd for cmd in self.proc.calls))

    def test_invalid_syntax_restores_config(self):
        self.proc.script({"/usr/sbin/sshd -t": [self.proc.result(1, stderr="invalid"), self.proc.ok()]})
        result = self.action("3", "y")
        self.assertIn("Изменения SSH отменены: sshd -t", result.stdout)
        self.assertFalse(self.dropin.exists())
        self.assertEqual(self.config.read_text(), self.original)
        self.assertEqual(self.proc.calls.count(("/usr/sbin/sshd", "-t")), 2)

    def check_apply_failure(self, choice):
        legacy = self.p.sshd_dropin_dir / "99-xray-vps-manager.conf"
        legacy.write_text("# legacy\n")

        def files():
            return tuple(p.read_bytes() if p.exists() else None for p in (self.config, self.dropin, legacy))

        before = files()
        observed = []

        def reload_ssh(argv, **kwargs):
            observed.append(files())
            return self.proc.ok() if len(observed) == 2 else self.proc.result(1, stderr="refused")

        attempts = [("systemctl", action, unit) for action in ("reload", "restart") for unit in ("ssh", "sshd")]
        self.proc.script({
            attempts[0]: reload_ssh,
            **{cmd: self.proc.result(1, stderr="refused") for cmd in attempts[1:]},
        })
        result = self.action(choice, "y")
        self.assertIn("Изменения SSH отменены: не удалось применить SSH config через systemctl", result.stdout)
        self.assertNotIn("Готово: вход по паролю SSH", result.stdout)
        check, effective = ("/usr/sbin/sshd", "-t"), ("/usr/sbin/sshd", "-T")
        self.assertEqual([cmd for cmd in self.proc.calls if cmd[0] in ("/usr/sbin/sshd", "systemctl")],
                         [effective, check, effective, *attempts, check, attempts[0]])
        applied, restored = observed
        self.assertNotEqual(applied[0], before[0])
        self.assertEqual(applied[1] is not None, choice == "3")
        self.assertIsNone(applied[2])
        self.assertEqual(restored, before)
        self.assertEqual(files(), before)

    def test_disable_apply_failure_restores_files_before_reload(self):
        self.check_apply_failure("3")

    def test_enable_apply_failure_restores_files_before_reload(self):
        self.action("3", "y")
        self.check_apply_failure("4")

    def test_enable_rejected_by_effective_config_restores_dropin(self):
        self.action("3", "y")
        disabled = self.config.read_bytes(), self.dropin.read_bytes()
        self.proc.script({"/usr/sbin/sshd -T": self.proc.ok("passwordauthentication no\n")})
        result = self.action("4", "y")
        self.assertIn("Изменения SSH отменены: sshd -T", result.stdout)
        self.assertEqual((self.config.read_bytes(), self.dropin.read_bytes()), disabled)


class TimezoneCliTests(SystemCase):
    def test_set_timezone_keeps_calendar_date_but_not_expiry_schedule(self):
        """Текущее поведение, баг XR-REV-050"""
        unit_sync.sync_units(systemctl=False)
        expire = self.p.systemd_dir / "xray-client-expire.timer"
        raw_log = self.p.systemd_dir / "xray-raw-log-rotate.timer"
        original = expire.read_text()
        self.assertIn("OnCalendar=*-*-* 00:00:00 Europe/Moscow", original)
        self.assertIn("Europe/Moscow", raw_log.read_text())
        before = self.box.env()
        self.proc.script({
            "systemctl daemon-reload": self.proc.ok(),
            "systemctl enable --now xray-raw-log-rotate.timer": self.proc.ok(),
            "systemctl restart xray-raw-log-rotate.timer": self.proc.ok(),
        })
        with closing(sqlite3.connect(self.p.manager_db)) as db, db:
            db.execute("UPDATE clients SET expires_at='2026-11-10T00:00+03:00' WHERE name='alice'")
        result = self.box.run_cli("client", "set-timezone", "Europe/Berlin")
        self.assertEqual(self.box.env(), {**before, "MANAGER_TIMEZONE": "Europe/Berlin",
                                         "GRPC_SERVICE_NAME": "", "XHTTP_PATH": "", "XHTTP_MODE": ""})
        with closing(sqlite3.connect(self.p.manager_db)) as db:
            self.assertEqual(db.execute("SELECT name, expires_at, enabled FROM clients").fetchall(),
                             [("alice", "2026-11-10T00:00+01:00", 1)])
        self.assertIn("Europe/Berlin", raw_log.read_text())
        self.assertEqual(expire.read_text(), original)
        self.assertEqual(unit_sync.sync_units(check=True), [expire.name])
        self.golden("timezone/west", result, **{raw_log.name: raw_log.read_text(), expire.name: expire.read_text()})
