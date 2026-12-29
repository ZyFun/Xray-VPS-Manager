import unittest

from tests.support.sandbox import Sandbox
from tests.test_cascade_country import prepared_cascades
from xray_vps_manager.commands import menu


class MenuStructureTests(unittest.TestCase):
    def test_warp_guidance_is_shown_only_before_cascade_and_warp_actions(self) -> None:
        with Sandbox() as box:
            box.processes.script({("/usr/local/bin/xray", "version"): box.processes.ok("Xray 26.3.27\n")})
            original = box.paths.config.read_bytes()
            # Зайти по очереди во все подменю «Маршрутизации» и вернуться в главное меню.
            result = box.run_menu(("3", "1", "0", "2", "0", "3", "0", "4", "0", "5", "0", "6", "0", "0", "0"))
            self.assertEqual(box.paths.config.read_bytes(), original)
        self.assertEqual((result.exit_code, result.stderr), (0, ""))
        self.assertNotIn("Неизвестный пункт", result.stdout)
        self.assertNotIn("Ввод закрыт", result.stdout)
        for title, first_action in (("Каскад", "Показать каскады"), ("WARP", "Статус WARP")):
            with self.subTest(title=title):
                screen = result.stdout.split(f"Раздел: {title}\n", 1)[1].split("Выбор:", 1)[0]
                hint, actions = screen.split("| № | Действие", 1)
                self.assertIn("Без каскада WARP можно включить на этом сервере", hint)
                self.assertIn("Чтобы сохранить выбор страны в каскаде, включайте WARP на исходящем сервере", hint)
                self.assertIn(f"| 1 | {first_action}", actions)
                if title == "WARP":
                    self.assertIn("Сайты, к которым трафик идёт через WARP, видят IP Cloudflare", hint)
                    self.assertIn("Внимание! На входящем сервере WARP заменит активный каскад для обычного трафика", hint)
                    self.assertIn("Клиенты не смогут выбирать страну до восстановления каскада", hint)
                    self.assertIn("| 4 | Включить WARP для Xray", actions)
        self.assertEqual(result.stdout.count("Без каскада WARP"), 2)
        self.assertEqual(result.stdout.count("включайте WARP на исходящем сервере"), 2)
        self.assertEqual(result.stdout.count("видят IP Cloudflare"), 1)
        self.assertEqual(result.stdout.count("WARP заменит активный каскад"), 1)
        self.assertEqual(result.stdout.count("до восстановления каскада"), 1)

    def test_opening_route_menus_preserves_active_cascade(self) -> None:
        with prepared_cascades() as box:
            original = box.paths.config.read_bytes()
            routes = box.db_rows("cascade_routes", "clients")
            for choice, title in (("1", "Каскад"), ("2", "WARP")):
                with self.subTest(title=title):
                    result = box.run_menu(("3", choice, "0", "0", "0"))
                    self.assertEqual((result.exit_code, result.stderr), (0, ""))
                    self.assertIn(f"Раздел: {title}\n", result.stdout)
                    self.assertIn("включайте WARP на исходящем сервере", result.stdout)
                    if title == "WARP":
                        self.assertLess(result.stdout.index("WARP заменит активный каскад"),
                                        result.stdout.index("Включить WARP для Xray"))
                    self.assertEqual(box.paths.config.read_bytes(), original)
                    self.assertEqual(box.db_rows("cascade_routes", "clients"), routes)
            box.assert_restarted(times=0)

    def test_cascade_country_action_is_available(self):
        self.assertIn(("8", "Изменить страну каскада"), menu.cascade_menu_actions())
        self.assertEqual(menu.cascade_menu_handlers()["8"][0], "Изменить страну каскада")

    def test_main_menu_uses_task_oriented_sections(self) -> None:
        self.assertIn(("2", "Подключения и TLS"), menu.main_menu_actions())
        self.assertIn(("3", "Маршрутизация"), menu.main_menu_actions())
        self.assertIn(("4", "Трафик и активность"), menu.main_menu_actions())
        self.assertIn(("5", "Сервис и диагностика"), menu.main_menu_actions())
        self.assertIn(("9", "Обновления"), menu.main_menu_actions())
        self.assertNotIn(("2", "Настройки Xray"), menu.main_menu_actions())
        self.assertIn("9", menu.main_menu_handlers())

    def test_caddy_and_connection_rename_actions_are_exposed(self) -> None:
        self.assertIn(("2", "Подключения Trojan"), menu.connection_tls_menu_actions())
        self.assertIn("2", menu.connection_tls_menu_handlers())
        self.assertIn(("4", "Caddy / TLS"), menu.connection_tls_menu_actions())
        self.assertIn("4", menu.connection_tls_menu_handlers())
        self.assertIn(("2", "Создать Trojan TLS подключение"), menu.trojan_menu_actions())
        self.assertIn(("3", "Удалить Trojan-подключение"), menu.trojan_menu_actions())
        self.assertIn("2", menu.trojan_menu_handlers())
        self.assertIn("3", menu.trojan_menu_handlers())
        self.assertIn(("4", "Бэкапы"), menu.caddy_menu_actions())
        self.assertIn("4", menu.caddy_menu_handlers())
        self.assertIn(("5", "TLS randomizer"), menu.caddy_menu_actions())
        self.assertIn("5", menu.caddy_menu_handlers())
        self.assertIn(("2", "Включить для site"), menu.caddy_random_tls_menu_actions())
        self.assertIn(("4", "Переключить сейчас"), menu.caddy_random_tls_menu_actions())
        self.assertIn("2", menu.caddy_random_tls_menu_handlers())
        self.assertIn("4", menu.caddy_random_tls_menu_handlers())
        self.assertIn(("1", "Показать TLS site configs"), menu.caddy_sites_menu_actions())
        self.assertIn(("9", "Убрать дефолтный site :80"), menu.caddy_sites_menu_actions())
        self.assertIn(("1", "Создать backup Caddy config"), menu.caddy_backup_menu_actions())
        self.assertIn(("5", "Создать backup сайта"), menu.caddy_backup_menu_actions())
        self.assertIn(("7", "Восстановить сайт из backup"), menu.caddy_backup_menu_actions())
        self.assertIn("1", menu.caddy_backup_menu_handlers())
        self.assertIn("5", menu.caddy_backup_menu_handlers())
        self.assertIn("7", menu.caddy_backup_menu_handlers())
        self.assertIn(("8", "Расширенные XHTTP настройки"), menu.reality_menu_actions())
        self.assertIn("8", menu.reality_menu_handlers())
        self.assertIn(("10", "Переименовать подключение"), menu.reality_menu_actions())
        self.assertIn("10", menu.reality_menu_handlers())

    def test_client_connection_actions_are_exposed(self) -> None:
        self.assertIn(("3", "Добавить подключение к клиенту"), menu.client_menu_actions())
        self.assertIn("3", menu.client_menu_handlers())
        self.assertIn(("9", "Перенести клиента в другое подключение"), menu.client_menu_actions())
        self.assertIn("9", menu.client_menu_handlers())
        self.assertIn(("12", "Лимиты трафика"), menu.client_menu_actions())
        self.assertIn("12", menu.client_menu_handlers())
        self.assertIn(("13", "Изменить страну подключения"), menu.client_menu_actions())
        self.assertIn("13", menu.client_menu_handlers())

    def test_routing_activity_service_and_update_actions_are_exposed(self) -> None:
        self.assertIn(("3", "Торренты"), menu.routing_menu_actions())
        self.assertIn(("4", "GeoIP routing"), menu.routing_menu_actions())
        self.assertIn(("5", "GeoIP bypass"), menu.routing_menu_actions())
        self.assertIn(("6", "Блокировки IP/доменов"), menu.routing_menu_actions())
        self.assertIn(("1", "Показать bypass routes"), menu.geoip_bypass_menu_actions())
        self.assertIn(("4", "Изменить тестовую цель"), menu.geoip_bypass_menu_actions())
        self.assertIn(("8", "Удалить bypass"), menu.geoip_bypass_menu_actions())
        self.assertIn(("6", "SQLite: статус базы"), menu.service_diagnostics_menu_actions())
        self.assertIn(("7", "Ошибки Xray"), menu.service_diagnostics_menu_actions())
        self.assertIn(("9", "Изменить часовой пояс"), menu.service_diagnostics_menu_actions())
        self.assertIn(("2", "Geo assets"), menu.updates_menu_actions())
        self.assertIn(("3", "Менеджер"), menu.updates_menu_actions())
        self.assertNotIn(("6", "Обновить geoip/geosite из Xray release"), menu.update_menu_actions())
        self.assertIn(("2", "Подробная активность"), menu.traffic_menu_actions())
        self.assertIn(("3", "Предупреждения активности"), menu.traffic_menu_actions())
        self.assertIn(("4", "Лёгкая статистика клиентов"), menu.traffic_menu_actions())
        self.assertIn(("5", "Ошибки Xray"), menu.traffic_menu_actions())
        self.assertIn(("6", "Сырые Xray логи"), menu.traffic_menu_actions())
        self.assertIn(("8", "Экспорт activity"), menu.traffic_menu_actions())
        self.assertIn(("9", "Настройки"), menu.traffic_menu_actions())
        self.assertIn(("2", "Режим: выключено / все / выбранные"), menu.detailed_activity_menu_actions())
        self.assertIn(("3", "Выбрать клиентов для подробной записи"), menu.detailed_activity_menu_actions())
        self.assertIn(("5", "Backfill из raw access.log"), menu.detailed_activity_menu_actions())
        self.assertIn(("6", "Экспорт подробной активности"), menu.detailed_activity_menu_actions())
        self.assertIn(("8", "Очистить и сжать activity DB"), menu.detailed_activity_menu_actions())
        self.assertIn(("5", "Retention alert-log"), menu.suspicious_menu_actions())
        self.assertIn(("1", "Сводка по клиентам за сегодня"), menu.activity_counters_menu_actions())
        self.assertIn(("5", "Клиенты с ростом total/unique hosts/unique ports"), menu.activity_counters_menu_actions())
        self.assertIn(("1", "Сводка ошибок"), menu.xray_errors_menu_actions())
        self.assertIn(("4", "Детали ошибки"), menu.xray_errors_menu_actions())
        self.assertIn(("5", "Срок хранения ошибок"), menu.xray_errors_menu_actions())
        self.assertIn(("3", "Архивы raw logs"), menu.raw_logs_menu_actions())
        self.assertIn(("4", "Синхронизировать timer"), menu.raw_logs_menu_actions())
        self.assertIn(("7", "Время ротации"), menu.raw_logs_menu_actions())
        self.assertIn(("2", "Alert detection"), menu.activity_settings_menu_actions())
        self.assertIn(("3", "GeoIP warnings status"), menu.activity_settings_menu_actions())
        self.assertIn(("4", "Retention overview"), menu.activity_settings_menu_actions())
        self.assertIn(("5", "Принудительно синхронизировать сейчас"), menu.activity_settings_menu_actions())
        self.assertIn(("6", "Настроить лимиты suspicious"), menu.activity_settings_menu_actions())
        self.assertIn(("7", "Настройки суммарного трафика"), menu.activity_settings_menu_actions())
        self.assertIn("6", menu.activity_settings_menu_handlers())
        self.assertIn("7", menu.activity_settings_menu_handlers())
        self.assertIn(("2", "Включить строку с множителем"), menu.total_traffic_settings_menu_actions())
        self.assertIn(("3", "Отключить строку с множителем"), menu.total_traffic_settings_menu_actions())


if __name__ == "__main__":
    unittest.main()
