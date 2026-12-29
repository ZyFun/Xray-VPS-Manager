"""VIREI-91. Все пункты «Трафик и активность» с вводом через настоящий xray-menu."""

import shlex
import unittest

from tests.support.sandbox import Sandbox
from xray_vps_manager.core import clock


VERSION = ("/usr/local/bin/xray", "version")
DAY = "2026-10-06"
START = "2026-09-30"
ARCHIVE = "/root/xray_activity_exports/report.tar.gz"
EXPORT = f"xray-activity export alice {START} {DAY} --path-only"
DOWNLOAD = f"xray-activity download-command {ARCHIVE} user@server.example ~/Downloads"
EXPORT_INPUT = ["1", "", "", "user@server.example", "2", ""]
STAMP = "2026-10-06T10:40:00Z"


class ActivityMenuT7Tests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        self.processes = self.box.processes

    def menu(self, section, answers, commands, replies=None):
        # Граница этих проверок — argv дочернего процесса. Его CLI проверен в test_activity_t7.
        replies = replies or {}
        self.processes.script({VERSION: self.processes.ok("Xray 26.1.1\n")})
        self.processes.script({cmd: self.processes.ok(replies.get(cmd, "")) for cmd in commands})
        result = self.box.run_menu(["4", *answers, "0", "0", "0"])
        self.assertEqual((result.exit_code, result.stderr), (0, ""))
        self.assertNotIn("Неизвестный пункт", result.stdout)
        self.assertIn(f"Раздел: {section}\n", result.stdout)
        screens = [s for s in result.stdout.splitlines() if s.startswith("Раздел: ")]
        self.assertEqual(screens[-2:], ["Раздел: Трафик и активность", "Раздел: Главное меню"])
        self.assertEqual([call for call in self.processes.calls if call != VERSION],
                         [tuple(shlex.split(cmd)) for cmd in commands])
        return result.stdout

    def test_traffic_reports_and_total_shortcut(self):
        output = self.menu("Просмотр трафика: alice", [
            "1", "1", "1", "", "2", "", "3", "", "4", START, DAY, "0", "s", "1", "2", "3", "4", "1.5", "0",
        ], [
            f"xray-client traffic-day alice {DAY}", f"xray-client traffic-week alice {START}",
            "xray-client traffic-month alice 2026-10", f"xray-client traffic-period alice {START} {DAY}",
        ])
        self.assertIn("Строка TOTAL x2 включена.", output)
        self.assertIn("Строка TOTAL x2 выключена.", output)
        self.assertIn("Множитель суммарного трафика: x1.5", output)
        self.assertEqual(self.box.env()["TRAFFIC_TOTAL_MULTIPLIER"], "1.5")
        self.assertEqual(self.box.env()["TRAFFIC_TOTAL_MULTIPLIER_ENABLED"], "false")

    def test_detail_clients_backfill_export_retention_and_cleanup(self):
        output = self.menu("Подробная активность", [
            "2", "1", "2", "2", "3", "1", "n", "4", "1", "7",
            "5", "1", START, DAY, "y", "6", *EXPORT_INPUT, "7", "30", "8", "14", "y",
        ], [
            "xray-activity detail-mode", "xray-activity detail-mode all",
            "xray-activity detail-clients set alice", "xray-activity detail-mode selected",
            "xray-activity client alice 7", f"xray-activity backfill alice {START} {DAY} --dry-run",
            f"xray-activity backfill alice {START} {DAY} --apply --yes", EXPORT, DOWNLOAD,
            "xray-activity retention", "xray-activity retention 30",
            "xray-activity retention", "xray-activity cleanup 14 --yes",
        ], {EXPORT: ARCHIVE + "\n", "xray-activity retention": "Activity retention: 365 days\n"})
        self.assertIn("Импортировать найденные события", output)
        self.assertIn("Постоянный срок хранения не изменится", output)
        self.assertIn("Запустить очистку и сжатие SQLite сейчас?", output)

    def test_cleanup_uses_current_days_on_enter_and_respects_cancellation(self):
        output = self.menu("Подробная активность", ["2", "8", "7", "n", "8", "", "y"], [
            "xray-activity retention", "xray-activity retention", "xray-activity cleanup 30 --yes",
        ], {"xray-activity retention": "Activity retention: 30 days\n"})
        self.assertIn("Действие отменено.", output)
        self.assertIn("Сколько дней оставить при этой очистке [30]", output)

    def test_cleanup_stops_before_input_if_retention_cannot_be_read(self):
        command = ("xray-activity", "retention")
        self.processes.script({VERSION: self.processes.ok("Xray 26.1.1\n")})
        for reply in (
            self.processes.result(1, "", "read failed\n"),
            self.processes.result(1, "Activity retention: 30 days\n", "read failed\n"),
            self.processes.ok("Unexpected value: 14 days\n"),
            self.processes.result(0, "", "Activity retention: 365 days\n"),
        ):
            with self.subTest(reply=reply):
                self.processes.script({command: reply})
                start = len(self.processes.calls)
                result = self.box.run_menu(["4", "2", "8", "0", "0", "0"])
                self.assertEqual(result.exit_code, 0)
                self.assertIn("Не удалось прочитать срок хранения", result.stderr)
                self.assertNotIn("Сколько дней оставить", result.stdout)
                self.assertNotIn("Запустить очистку", result.stdout)
                self.assertEqual([c for c in self.processes.calls[start:] if c != VERSION], [command])

    def test_alerts_and_exceptions(self):
        output = self.menu("Предупреждения активности", [
            "3", "1", "2", "3", "7", "4", "1", "2", "", "1", "3", "*.example", "4", "1",
            "5", "y", "0", "5", "45", "6",
        ], [
            "xray-activity alerts 50", "xray-activity alerts 50 geoip", "xray-activity suspicious 7",
            "xray-activity exceptions", "xray-activity exception-candidates 7 --plain",
            "xray-activity exception-add one.example suspicious-menu", "xray-activity exception-add *.example manual-menu",
            "xray-activity exceptions --plain", "xray-activity exception-delete one.example",
            "xray-activity exceptions --plain", "xray-activity exception-delete-all --yes",
            "xray-activity alert-retention 45", "xray-telegram notify-geoip",
        ], {
            "xray-activity exception-candidates 7 --plain":
                f"one.example\tdomain\t1\talice(1)\txray-geoip:RU(1)\t443(1)\t{STAMP}\ttcp:one.example:443\n",
            "xray-activity exceptions --plain": f"one.example\tdomain\t{STAMP}\tsuspicious-menu\n",
        })
        self.assertIn("Раздел: Настройки исключений", output)
        self.assertIn("Удалить все исключения suspicious", output)

    def test_counters(self):
        self.menu("Лёгкая статистика клиентов", ["4", "1", "2", "3", "1", "4", "1", "5"], [
            "xray-activity counters-today 50", "xray-activity counters-week 50",
            "xray-activity counters hour 50 alice", "xray-activity counters day 50 alice",
            "xray-activity counters-growth 50",
        ])

    def test_counter_retention_and_cancel(self):
        """B7.3 исправляет XR-REV-007. Пункт 6 читает и меняет срок напрямую через сценарий."""
        output = self.menu("Лёгкая статистика клиентов", ["4", "6", "45", "6", ""], [])
        self.assertIn("ACTIVITY_COUNTER_RETENTION_DAYS [90]", output)
        self.assertIn("ACTIVITY_COUNTER_RETENTION_DAYS [45]", output)
        self.assertIn("Изменение отменено.", output)
        self.assertEqual(self.box.env()["ACTIVITY_COUNTER_RETENTION_DAYS"], "45")

    def test_errors(self):
        self.menu("Ошибки Xray", ["5", "1", "2", "3", "4", "12", "5", "30"], [
            "xray-activity errors-summary 7", "xray-activity errors-days 7 50",
            "xray-activity errors-days 7 50 warning,error", "xray-activity error-detail 12",
            "xray-activity error-retention 30",
        ])

    def test_raw_logs(self):
        self.menu("Сырые Xray логи", ["6", "1", "2", "3", "4", "5", "15", "6", "21", "7", "04:15"], [
            "xray-activity raw-logs", "xray-activity rotate-raw-logs", "xray-activity raw-log-archives",
            "xray-activity raw-log-timer-sync", "xray-activity raw-log-retention access 15",
            "xray-activity raw-log-retention error 21", "xray-activity raw-log-rotate-time 04:15",
        ])

    def test_blocklist_uses_configured_warning_region(self):
        """B7.6 исправляет XR-REV-041. Пункт меню и запрос используют один настроенный регион."""
        with self.box.paths.server_env.open("a") as env:
            env.write("ACTIVITY_XRAY_GEOIP_WARNING_CODE=DE\n")
        output = self.menu("Блокировки IP/доменов", [
            "7", "1", "2", "1", "7", "1", "test", "2", "14",
            "3", "other.example", "manual", "1", "4", "1", "5", "6",
        ], [
            "xray-activity blocklist", "xray-activity block-candidates alice 7 DE --plain",
            "xray-activity block-add one.example alice 14 test 9",
            "xray-activity block-add other.example '' forever manual",
            "xray-activity blocklist --plain", "xray-activity block-delete 7",
            "xray-activity block-stats", "xray-activity block-sync",
        ], {
            "xray-activity block-candidates alice 7 DE --plain":
                f"one.example\tdomain\t1\t443(1)\t{STAMP}\ttcp:one.example:443\t9\n",
            "xray-activity blocklist --plain": f"7\tone.example\tdomain\talice\t{STAMP}\tforever\tactive\t\ttest\n",
        })
        self.assertIn("Добавить из GeoIP DE", output)
        self.assertIn("из GeoIP DE-событий", output)
        self.assertNotIn("GeoIP RU", output)

    def test_blocklist_alert_candidate_without_detail_id_and_empty_result(self):
        with self.box.paths.server_env.open("a") as env:
            env.write("ACTIVITY_XRAY_GEOIP_WARNING_CODE=de\n")
        command = "xray-activity block-candidates alice 7 DE --plain"
        output = self.menu("Блокировки IP/доменов", [
            "7", "2", "1", "", "1", "", "1", "2", "1", "1",
        ], [command, "xray-activity block-add one.example alice forever '' ''",
            "xray-activity block-candidates alice 1 DE --plain"], {
            command: f"one.example\tdomain\t2\t443(2)\t{STAMP}\ttcp:one.example:443\t\n",
        })
        self.assertIn("Кандидаты GeoIP DE для этого клиента не найдены.", output)
        self.assertNotIn("GeoIP RU", output)

    def test_export_defaults_to_seven_manager_days_after_local_midnight(self):
        command = "xray-activity export alice 2026-10-01 2026-10-07 --path-only"
        with clock.frozen(clock.parse_time("2026-10-06T23:30:00Z")):
            output = self.menu("Экспорт activity", ["8", "1", *EXPORT_INPUT], [command, DOWNLOAD],
                               {command: ARCHIVE + "\n"})
        self.assertIn("START_DATE [2026-10-01]", output)
        self.assertIn("END_DATE [2026-10-07]", output)

    def test_export_selection_confirmations_and_cancellation(self):
        output = self.menu("Экспорт activity", [
            "8", "1", *EXPORT_INPUT, "2", "3", "1", "n", "3", "1", "y", "4", "n", "4", "y",
        ], [
            EXPORT, DOWNLOAD, "xray-activity export-list", "xray-activity export-list --plain",
            "xray-activity export-list --plain", f"xray-activity export-delete {ARCHIVE}",
            "xray-activity export-list --plain", "xray-activity export-list --plain",
            "xray-activity export-delete-all --yes",
        ], {
            EXPORT: ARCHIVE + "\n",
            "xray-activity export-list --plain": f"{ARCHIVE}\t{STAMP}\t900B\talice\t{START}..{DAY}\t5\n",
        })
        self.assertIn("SSH target/user@host [root@server.example]", output)
        self.assertIn("Удалить выбранный архив экспорта", output)
        self.assertIn("Удалить все архивы экспорта активности", output)

    def test_settings_and_total_submenu(self):
        output = self.menu("Настройки activity pipeline", [
            "9", "1", "2", "off", "3", "4", "5", "6", "3", "5", "50", "20", "7", "1", "2", "0",
        ], [
            "xray-activity status", "xray-activity alert-detection off", "xray-activity geoip-status",
            "xray-activity retention-overview", "xray-activity sync", "xray-activity risk-limits",
            "xray-activity risk-limits set 3 5 50 20",
        ])
        self.assertIn("Раздел: Настройки суммарного трафика", output)
        self.assertEqual(self.box.env()["TRAFFIC_TOTAL_MULTIPLIER_ENABLED"], "true")
