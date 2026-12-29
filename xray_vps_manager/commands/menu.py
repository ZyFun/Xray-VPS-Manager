#!/usr/bin/env python3
import os
import subprocess
import sys
import traceback

from xray_vps_manager.activity.blocklist import candidate_region
from xray_vps_manager.commands import (
    menu_activity_actions,
    menu_activity_blocklist_actions,
    menu_activity_exception_actions,
    menu_activity_export_actions,
    menu_backup_actions,
    menu_caddy_actions,
    menu_client_actions,
    menu_reality_actions,
    menu_security_actions,
    menu_status,
    menu_telegram_actions,
    menu_timezone_actions,
    menu_traffic_actions,
    menu_xray_actions,
    set_bypass,
    set_cascade,
    warp,
)
from xray_vps_manager.commands.menu_io import exec_with_scripted_input, keep_scripted_input
from xray_vps_manager.commands.presenters import bypass_errors
from xray_vps_manager.core import clock
from xray_vps_manager.core.errors import ManagerError, StateError
from xray_vps_manager.core.paths import paths
from xray_vps_manager.core.terminal import red, table_border, table_row

from xray_vps_manager import __version__
from xray_vps_manager.routing import bypass
from xray_vps_manager.runner import command_entry, error_exit, fail as _fail

MENU_VERSION = f"v{__version__}"
MENU_UPDATED = "2026-12-08 21:14 UTC"
WARP_SERVER_HINT = (
    "Без каскада WARP можно включить на этом сервере.\n"
    "Чтобы сохранить выбор страны в каскаде, включайте WARP на исходящем сервере."
)


class RestartMenu(Exception):
    """Завершить все уровни меню перед запуском установленной версии."""


def die(message):
    _fail(message)


def print_menu_header():
    rows = [
        ("Xray Version", menu_status.current_xray_version()),
        ("Manager Version", MENU_VERSION),
        ("Manager Updated", menu_status.manager_updated_header_value(MENU_UPDATED)),
        ("Geo Assets", menu_status.geo_assets_header_value()),
        ("Security Audit", menu_status.security_audit_header_value()),
    ]
    label_width = max(len(row[0]) for row in rows)
    value_width = max(len(row[1]) for row in rows)
    total_width = label_width + value_width + 3
    title_border = "+" + "-" * (total_width + 2) + "+"
    row_border = table_border([label_width, value_width])

    print(title_border)
    print(f"| {'Xray VPS Manager'.ljust(total_width)} |")
    print(row_border)
    for row in rows:
        print(table_row(row, [label_width, value_width]))
    print(row_border)
    zone = clock.manager_timezone(menu_status.server_env())
    if not zone.valid:
        print(red(f"! {zone.label}"))
    warning = menu_status.security_audit_header_warning()
    if warning:
        print(red(f"! {warning}"))


def main_menu_actions():
    return [
        ("1", "Клиенты"),
        ("2", "Подключения и TLS"),
        ("3", "Маршрутизация"),
        ("4", "Трафик и активность"),
        ("5", "Сервис и диагностика"),
        ("6", "Безопасность"),
        ("7", "Резервные копии"),
        ("8", "Telegram бот"),
        ("9", "Обновления"),
        ("0", "Выход"),
    ]


def telegram_menu_actions():
    return [
        ("1", "Статус бота"),
        ("2", "Первичная настройка"),
        ("3", "Донастроить владельца/чат"),
        ("4", "Включить уведомления"),
        ("5", "Отключить уведомления"),
        ("6", "Изменить маршрут"),
        ("7", "Отправить тестовое сообщение"),
        ("8", "Проверить GeoIP-уведомления сейчас"),
        ("9", "Показать подписки клиентов"),
        ("10", "Обработать сообщения пользователей"),
        ("11", "Проверить напоминания об оплате"),
        ("12", "Настроить оплату и округление"),
        ("13", "Настроить реквизиты оплаты"),
        ("14", "Изменить имя бота"),
        ("15", "Уведомить о работах на сервере"),
        ("16", "Обновить меню команд Telegram"),
        ("0", "Назад"),
    ]


def client_menu_actions():
    return [
        ("1", "Показать клиентов"),
        ("2", "Добавить клиента"),
        ("3", "Добавить подключение к клиенту"),
        ("4", "Изменить срок доступа"),
        ("5", "Изменить статус оплаты"),
        ("6", "Отключить клиента"),
        ("7", "Включить клиента"),
        ("8", "Вывести ссылку клиента"),
        ("9", "Перенести клиента в другое подключение"),
        ("10", "Удалить клиента"),
        ("11", "Проверить просроченных клиентов"),
        ("12", "Лимиты трафика"),
        ("13", "Изменить страну подключения"),
        ("0", "Назад"),
    ]


def client_traffic_limit_menu_actions():
    return [
        ("1", "Показать лимиты трафика"),
        ("2", "Установить лимит трафика"),
        ("3", "Убрать лимит трафика"),
        ("4", "Проверить лимиты трафика"),
        ("0", "Назад"),
    ]


def connection_tls_menu_actions():
    return [
        ("1", "Подключения VLESS / Reality"),
        ("2", "Подключения Trojan"),
        ("3", "Стартовая ссылка"),
        ("4", "Caddy / TLS"),
        ("0", "Назад"),
    ]


def trojan_menu_actions():
    return [
        ("1", "Показать Trojan-подключения"),
        ("2", "Создать Trojan TLS подключение"),
        ("3", "Удалить Trojan-подключение"),
        ("4", "Переименовать Trojan-подключение"),
        ("5", "Обновить параметры Trojan-подключения"),
        ("0", "Назад"),
    ]


def reality_menu_actions():
    return [
        ("1", "Показать подключения"),
        ("2", "Создать Reality/TLS подключение"),
        ("3", "Обновить PORT"),
        ("4", "Обновить REALITY_SNI и REALITY_DEST"),
        ("5", "Обновить PORT, REALITY_SNI и REALITY_DEST"),
        ("6", "Обновить FINGERPRINT"),
        ("7", "Обновить TRANSPORT"),
        ("8", "Расширенные XHTTP настройки"),
        ("9", "Удалить подключение"),
        ("10", "Переименовать подключение"),
        ("0", "Назад"),
    ]


def cascade_menu_actions():
    return [
        ("1", "Показать каскады"),
        ("2", "Добавить/заменить каскад"),
        ("3", "Выбрать активный каскад"),
        ("4", "Проверить активный каскад"),
        ("5", "Проверить выбранный каскад"),
        ("6", "Удалить каскад"),
        ("7", "Отключить каскадный маршрут"),
        ("8", "Изменить страну каскада"),
        ("0", "Назад"),
    ]


def routing_menu_actions():
    return [
        ("1", "Каскад"),
        ("2", "WARP"),
        ("3", "Торренты"),
        ("4", "GeoIP routing"),
        ("5", "GeoIP bypass"),
        ("6", "Блокировки IP/доменов"),
        ("0", "Назад"),
    ]


def torrent_menu_actions():
    return [
        ("1", "Показать доступ к торрентам"),
        ("2", "Запретить торренты"),
        ("3", "Разрешить торренты"),
        ("0", "Назад"),
    ]


def geoip_routing_menu_actions():
    return [
        ("1", "GeoIP routing: выбрать регион"),
        ("2", "GeoIP routing: отключить"),
        ("0", "Назад"),
    ]


def geoip_bypass_menu_actions():
    return [
        ("1", "Показать bypass routes"),
        ("2", "Добавить/заменить bypass-сервер"),
        ("3", "Изменить GeoIP-регион"),
        ("4", "Изменить тестовую цель"),
        ("5", "Включить bypass"),
        ("6", "Отключить bypass"),
        ("7", "Проверить bypass"),
        ("8", "Удалить bypass"),
        ("0", "Назад"),
    ]


def caddy_menu_actions():
    return [
        ("1", "Состояние и проверка"),
        ("2", "Site configs"),
        ("3", "Управление сервисом"),
        ("4", "Бэкапы"),
        ("5", "TLS randomizer"),
        ("0", "Назад"),
    ]


def caddy_status_menu_actions():
    return [
        ("1", "Статус Caddy"),
        ("2", "Установить Caddy"),
        ("3", "Проверить Caddy config"),
        ("4", "Показать Caddyfile"),
        ("5", "Проверить TLS handshake"),
        ("6", "Показать логи Caddy"),
        ("0", "Назад"),
    ]


def caddy_sites_menu_actions():
    return [
        ("1", "Показать TLS site configs"),
        ("2", "Показать site config"),
        ("3", "Создать/обновить site из TLS-подключения"),
        ("4", "Создать/обновить site вручную"),
        ("5", "Изменить TLS version site"),
        ("6", "Изменить upstream local port"),
        ("7", "Изменить домен site"),
        ("8", "Удалить site config"),
        ("9", "Убрать дефолтный site :80"),
        ("0", "Назад"),
    ]


def caddy_service_menu_actions():
    return [
        ("1", "Reload Caddy"),
        ("2", "Restart Caddy"),
        ("0", "Назад"),
    ]


def caddy_backup_menu_actions():
    return [
        ("1", "Создать backup Caddy config"),
        ("2", "Показать backups Caddy config"),
        ("3", "Восстановить Caddy config из backup"),
        ("4", "Удалить backup Caddy config"),
        ("5", "Создать backup сайта"),
        ("6", "Показать backups сайта"),
        ("7", "Восстановить сайт из backup"),
        ("8", "Удалить backup сайта"),
        ("0", "Назад"),
    ]


def caddy_random_tls_menu_actions():
    return [
        ("1", "Статус TLS randomizer"),
        ("2", "Включить для site"),
        ("3", "Отключить для site"),
        ("4", "Переключить сейчас"),
        ("0", "Назад"),
    ]


def security_menu_actions():
    return [
        ("1", "Проверить безопасность сервера"),
        ("2", "Показать SSH-доступ"),
        ("3", "Отключить вход по паролю SSH"),
        ("4", "Включить вход по паролю SSH"),
        ("0", "Назад"),
    ]


def service_diagnostics_menu_actions():
    return [
        ("1", "Статус Xray"),
        ("2", "Перезапустить Xray"),
        ("3", "Проверить config.json"),
        ("4", "Проверить timers"),
        ("5", "Прогнать все тесты сервера"),
        ("6", "SQLite: статус базы"),
        ("7", "Ошибки Xray"),
        ("8", "Показать часовой пояс"),
        ("9", "Изменить часовой пояс"),
        ("0", "Назад"),
    ]


def updates_menu_actions():
    return [
        ("1", "Xray"),
        ("2", "Geo assets"),
        ("3", "Менеджер"),
        ("0", "Назад"),
    ]


def update_menu_actions():
    return [
        ("1", "Проверить доступность обновления"),
        ("2", "Проверить latest с текущим config.json"),
        ("3", "Обновить Xray"),
        ("4", "Показать бэкапы Xray"),
        ("5", "Откатить Xray к предыдущей версии"),
        ("0", "Назад"),
    ]


def geo_assets_menu_actions():
    return [
        ("1", "Обновить geoip/geosite из Xray release"),
        ("2", "Обновить geoip/geosite из Loyalsoldier"),
        ("3", "Обновить geoip.dat из v2fly"),
        ("0", "Назад"),
    ]


def manager_update_menu_actions():
    return [
        ("1", "Проверить обновление менеджера"),
        ("2", "Обновить менеджер до latest release"),
        ("3", "Обновить менеджер до конкретного тега"),
        ("4", "Показать бэкапы менеджера"),
        ("5", "Откатить менеджер к предыдущей версии"),
        ("0", "Назад"),
    ]


def warp_menu_actions():
    return [
        ("1", "Статус WARP"),
        ("2", "Создать WARP outbound"),
        ("3", "Пересоздать WARP профиль"),
        ("4", "Включить WARP для Xray"),
        ("5", "Отключить WARP"),
        ("6", "Проверить WARP"),
        ("7", "Удалить WARP из config.json"),
        ("8", "Проверить отключение WARP в конфигурации"),
        ("0", "Назад"),
    ]


def traffic_menu_actions():
    return [
        ("1", "Просмотр трафика"),
        ("2", "Подробная активность"),
        ("3", "Предупреждения активности"),
        ("4", "Лёгкая статистика клиентов"),
        ("5", "Ошибки Xray"),
        ("6", "Сырые Xray логи"),
        ("7", "Блокировки IP/доменов"),
        ("8", "Экспорт activity"),
        ("9", "Настройки"),
        ("0", "Назад"),
    ]


def total_traffic_settings_menu_actions():
    return [
        ("1", "Показать настройки"),
        ("2", "Включить строку с множителем"),
        ("3", "Отключить строку с множителем"),
        ("4", "Изменить множитель"),
        ("0", "Назад"),
    ]


def traffic_report_actions():
    return [
        ("1", "За день по часам"),
        ("2", "За неделю по дням"),
        ("3", "За месяц по дням"),
        ("4", "За период по дням"),
        ("0", "Назад"),
    ]


def suspicious_menu_actions():
    return [
        ("1", "Сводка alert-log"),
        ("2", "GeoIP/RU события"),
        ("3", "Suspicious события"),
        ("4", "Исключения"),
        ("5", "Retention alert-log"),
        ("6", "Проверить Telegram-уведомления сейчас"),
        ("0", "Назад"),
    ]


def detailed_activity_menu_actions():
    return [
        ("1", "Статус"),
        ("2", "Режим: выключено / все / выбранные"),
        ("3", "Выбрать клиентов для подробной записи"),
        ("4", "Отчёт по клиенту"),
        ("5", "Backfill из raw access.log"),
        ("6", "Экспорт подробной активности"),
        ("7", "Retention подробного журнала"),
        ("8", "Очистить и сжать activity DB"),
        ("0", "Назад"),
    ]


def activity_counters_menu_actions():
    return [
        ("1", "Сводка по клиентам за сегодня"),
        ("2", "Сводка по клиентам за 7 дней"),
        ("3", "Почасовая статистика клиента"),
        ("4", "Дневная статистика клиента"),
        ("5", "Клиенты с ростом total/unique hosts/unique ports"),
        ("6", "Срок хранения счётчиков"),
        ("0", "Назад"),
    ]


def xray_errors_menu_actions():
    return [
        ("1", "Сводка ошибок"),
        ("2", "Ошибки за 7 дней"),
        ("3", "Последние Error/Warning"),
        ("4", "Детали ошибки"),
        ("5", "Срок хранения ошибок"),
        ("0", "Назад"),
    ]


def raw_logs_menu_actions():
    return [
        ("1", "Статус raw logs"),
        ("2", "Ротировать сейчас"),
        ("3", "Архивы raw logs"),
        ("4", "Синхронизировать timer"),
        ("5", "Срок хранения access.log"),
        ("6", "Срок хранения error.log"),
        ("7", "Время ротации"),
        ("0", "Назад"),
    ]


def activity_exception_menu_actions():
    return [
        ("1", "Показать исключения"),
        ("2", "Добавить из suspicious"),
        ("3", "Добавить вручную"),
        ("4", "Удалить исключение"),
        ("5", "Удалить все исключения"),
        ("0", "Назад"),
    ]


def activity_blocklist_menu_actions(region=""):
    region = candidate_region(region)
    return [
        ("1", "Показать блокировки"),
        ("2", f"Добавить из GeoIP {region}"),
        ("3", "Добавить вручную"),
        ("4", "Удалить блокировку"),
        ("5", "Статистика срабатываний"),
        ("6", "Синхронизировать routing"),
        ("0", "Назад"),
    ]


def backup_menu_actions():
    return [
        ("1", "Создать бэкап на сервере"),
        ("2", "Создать бэкап и показать команду скачивания"),
        ("3", "Показать бэкапы на сервере"),
        ("4", "Восстановить из бэкапа на сервере"),
        ("5", "Показать команду загрузки бэкапа на сервер"),
        ("6", "Удалить бэкап"),
        ("0", "Назад"),
    ]


def activity_export_menu_actions():
    return [
        ("1", "Экспорт отчёта по клиенту"),
        ("2", "Показать архивы экспорта"),
        ("3", "Удалить архив экспорта"),
        ("4", "Удалить все архивы экспорта"),
        ("0", "Назад"),
    ]


def activity_settings_menu_actions():
    return [
        ("1", "Общий статус activity pipeline"),
        ("2", "Alert detection"),
        ("3", "GeoIP warnings status"),
        ("4", "Retention overview"),
        ("5", "Принудительно синхронизировать сейчас"),
        ("6", "Настроить лимиты suspicious"),
        ("7", "Настройки суммарного трафика"),
        ("0", "Назад"),
    ]


def print_menu_table(rows):
    headers = ("№", "Действие")
    widths = [
        max(len(headers[0]), *(len(row[0]) for row in rows)),
        max(len(headers[1]), *(len(row[1]) for row in rows)),
    ]
    border = table_border(widths)

    print(border)
    print(table_row(headers, widths))
    print(border)
    for row in rows:
        print(table_row(row, widths))
    print(border)


def action_separator(title):
    line_width = max(60, len(title) + 10)
    side = max(2, (line_width - len(title) - 2) // 2)
    line = "=" * side + f" {title} "
    line += "=" * max(2, line_width - len(line))
    return line


def begin_action(title):
    print()
    print(action_separator(title))
    print()
    sys.stdout.flush()


def end_action(title):
    print()
    print("=" * len(action_separator(title)))
    sys.stdout.flush()


def call(command):
    subprocess.run(command, check=False)


def _package_identity(path):
    try:
        metadata = path.stat()
    except FileNotFoundError:
        return None
    return metadata.st_dev, metadata.st_ino


def run_manager_change(command):
    package = paths().lib_dir / "xray_vps_manager"
    previous = _package_identity(package)
    # Откат может заменить пакет и вернуть ошибку на последующей проверке.
    call(command)
    installed = _package_identity(package)
    if installed is not None and installed != previous:
        raise RestartMenu


def confirm(message):
    answer = input(f"{message} [y/N]: ").strip().lower()
    return answer in ("y", "yes")


def execute_action(title, func):
    begin_action(title)
    try:
        func()
    except KeyboardInterrupt as exc:
        # Вложенное подменю — тоже действие: «Отменено» печатает только самый внутренний уровень.
        if not getattr(exc, "menu_cancel_reported", False):
            exc.menu_cancel_reported = True
            print()
            print(red("Отменено"))
        raise
    except (EOFError, RestartMenu):
        raise
    except SystemExit as exc:
        # menu.die() уже напечатал ERROR и вышел с кодом 1; None и 0 — штатное завершение.
        if exc.code not in (None, 0, 1):
            sys.stdout.flush()
            print(red(f"ERROR: {exc.code}"), file=sys.stderr)
    except Exception as exc:
        sys.stdout.flush()
        print(red(f"ERROR: {type(exc).__name__}: {exc}"), file=sys.stderr)
        if os.environ.get("XRAY_MENU_DEBUG") == "1":
            traceback.print_exc()
    finally:
        end_action(title)


def client_menu_handlers():
    return {
        "1": ("Показать клиентов", lambda: menu_client_actions.show_clients(call)),
        "2": ("Добавить клиента", lambda: menu_client_actions.add_client_from_menu(call)),
        "3": (
            "Добавить подключение к клиенту",
            lambda: menu_client_actions.add_connection_to_client_from_menu(call),
        ),
        "4": ("Изменить срок доступа", menu_client_actions.update_selected_client_days),
        "5": ("Изменить статус оплаты", menu_client_actions.update_selected_client_payment),
        "6": (
            "Отключить клиента",
            lambda: menu_client_actions.call_client_command(call, "disable", "отключения", "enabled"),
        ),
        "7": (
            "Включить клиента",
            lambda: menu_client_actions.call_client_command(call, "enable", "включения", "disabled"),
        ),
        "8": (
            "Вывести ссылку клиента",
            lambda: menu_client_actions.call_client_command(call, "link", "вывода ссылки", "all"),
        ),
        "9": ("Перенести клиента в другое подключение", lambda: menu_client_actions.move_selected_client(call)),
        "10": (
            "Удалить клиента",
            lambda: menu_client_actions.remove_client_from_menu(call, confirm),
        ),
        "11": ("Проверить просроченных клиентов", menu_client_actions.expire_due),
        "12": ("Лимиты трафика", open_client_traffic_limit_menu),
        "13": ("Изменить страну подключения", menu_client_actions.update_selected_client_route),
    }


def client_traffic_limit_menu_handlers():
    return {
        "1": ("Показать лимиты трафика", lambda: menu_client_actions.show_traffic_limits(call)),
        "2": ("Установить лимит трафика", menu_client_actions.update_selected_client_limit),
        "3": ("Убрать лимит трафика", menu_client_actions.clear_selected_client_limit),
        "4": ("Проверить лимиты трафика", menu_client_actions.enforce_traffic_limits),
    }


def connection_tls_menu_handlers():
    return {
        "1": ("Подключения VLESS / Reality", open_reality_menu),
        "2": ("Подключения Trojan", open_trojan_menu),
        "3": ("Вывести стартовую ссылку", menu_xray_actions.print_initial_link),
        "4": ("Caddy / TLS", open_caddy_menu),
    }


def trojan_menu_handlers():
    return {
        "1": ("Показать Trojan-подключения", lambda: menu_reality_actions.show_trojan_settings(call)),
        "2": ("Создать Trojan TLS подключение", menu_reality_actions.create_trojan_connection),
        "3": ("Удалить Trojan-подключение", lambda: menu_reality_actions.delete_trojan_connection(confirm)),
        "4": ("Переименовать Trojan-подключение", menu_reality_actions.rename_trojan_connection),
        "5": ("Обновить параметры Trojan-подключения", menu_reality_actions.update_trojan_connection),
    }


def reality_menu_handlers():
    return {
        "1": ("Показать подключения", lambda: menu_reality_actions.show_settings(call)),
        "2": ("Создать подключение", menu_reality_actions.create_connection),
        "3": ("Обновить PORT", menu_reality_actions.update_port),
        "4": ("Обновить REALITY_SNI и REALITY_DEST", menu_reality_actions.update_sni),
        "5": ("Обновить PORT, REALITY_SNI и REALITY_DEST", menu_reality_actions.update_port_and_sni),
        "6": ("Обновить FINGERPRINT", menu_reality_actions.update_fingerprint),
        "7": ("Обновить TRANSPORT", menu_reality_actions.update_transport),
        "8": ("Расширенные XHTTP настройки", menu_reality_actions.update_xhttp_advanced),
        "9": ("Удалить подключение", lambda: menu_reality_actions.delete_connection(confirm)),
        "10": ("Переименовать подключение", menu_reality_actions.rename_connection),
    }


def confirm_route_probe(action):
    print("Проверка запустит отдельный временный Xray и отправит сетевые запросы через выбранный маршрут.")
    print("Рабочий Xray и его настройки не изменяются.")
    if confirm("Запустить проверку?"):
        action()
    else:
        print("Действие отменено.")


def cascade_menu_handlers():
    return {
        "1": ("Показать каскады", lambda: set_cascade.run_menu_action(set_cascade.cmd_status)),
        "2": ("Добавить/заменить каскад", lambda: set_cascade.run_menu_action(set_cascade.cmd_add, [])),
        "3": ("Выбрать активный каскад", lambda: set_cascade.run_menu_action(set_cascade.cmd_use, [])),
        "4": ("Проверить активный каскад", lambda: confirm_route_probe(lambda: set_cascade.run_menu_action(set_cascade.cmd_test, []))),
        "5": ("Проверить выбранный каскад", lambda: confirm_route_probe(lambda: set_cascade.run_menu_action(set_cascade.cmd_test, [], choose=True))),
        "6": ("Удалить каскад", lambda: set_cascade.run_menu_action(set_cascade.cmd_remove, [])),
        "7": ("Отключить каскадный маршрут", lambda: set_cascade.run_menu_action(set_cascade.cmd_disable)),
        "8": ("Изменить страну каскада", lambda: set_cascade.run_menu_action(set_cascade.cmd_country, [], choose=True)),
    }


def warp_menu_handlers():
    return {
        "1": ("Статус WARP", lambda: warp.run_menu_action(warp.print_status)),
        "2": ("Создать WARP outbound", lambda: warp.run_menu_action(warp.cmd_create)),
        "3": ("Пересоздать WARP профиль", lambda: menu_xray_actions.recreate_warp_profile(confirm)),
        "4": ("Включить WARP для Xray", lambda: warp.run_menu_action(warp.cmd_enable)),
        "5": ("Отключить WARP", lambda: warp.run_menu_action(warp.cmd_disable)),
        "6": ("Проверить WARP", lambda: confirm_route_probe(lambda: warp.run_menu_action(warp.cmd_test))),
        "7": ("Удалить WARP из config.json", lambda: warp.run_menu_action(warp.cmd_remove)),
        "8": ("Проверить отключение WARP в конфигурации", lambda: confirm_route_probe(lambda: warp.run_menu_action(warp.cmd_verify_disabled))),
    }


def routing_menu_handlers():
    return {
        "1": ("Каскад", open_cascade_menu),
        "2": ("WARP", open_warp_menu),
        "3": ("Торренты", open_torrent_menu),
        "4": ("GeoIP routing", open_geoip_routing_menu),
        "5": ("GeoIP bypass", open_geoip_bypass_menu),
        "6": ("Блокировки IP/доменов", open_activity_blocklist_menu),
    }


def torrent_menu_handlers():
    return {
        "1": ("Показать доступ к торрентам", menu_xray_actions.print_torrent_status),
        "2": ("Запретить торренты", menu_xray_actions.block_torrents),
        "3": ("Разрешить торренты", menu_xray_actions.allow_torrents),
    }


def geoip_routing_menu_handlers():
    return {
        "1": ("GeoIP routing: выбрать регион", menu_activity_actions.set_xray_geoip_routing_region),
        "2": ("GeoIP routing: отключить", menu_activity_actions.disable_xray_geoip_routing_region),
    }


def run_bypass_menu_action(action, *args):
    try:
        try:
            with bypass_errors():
                bypass.check_config_exists()
                action(*args)
        except ManagerError as exc:
            if exc.exit_code == 130:
                raise KeyboardInterrupt from exc
            error_exit(exc)
    except SystemExit:
        # Ошибка внешней команды завершала действие, сохраняя меню.
        pass
    except Exception:
        traceback.print_exc()


def geoip_bypass_menu_handlers():
    return {
        "1": ("Показать bypass routes", lambda: run_bypass_menu_action(set_bypass.cmd_status)),
        "2": ("Добавить/заменить bypass-сервер", lambda: run_bypass_menu_action(set_bypass.cmd_add, [])),
        "3": ("Изменить GeoIP-регион", lambda: run_bypass_menu_action(set_bypass.cmd_region, [])),
        "4": ("Изменить тестовую цель", lambda: run_bypass_menu_action(set_bypass.cmd_target, [])),
        "5": ("Включить bypass", lambda: run_bypass_menu_action(set_bypass.cmd_enable, [])),
        "6": ("Отключить bypass", lambda: run_bypass_menu_action(set_bypass.cmd_disable, [])),
        "7": ("Проверить bypass", lambda: confirm_route_probe(lambda: run_bypass_menu_action(set_bypass.cmd_test, []))),
        "8": ("Удалить bypass", lambda: run_bypass_menu_action(set_bypass.cmd_remove, [])),
    }


def service_diagnostics_menu_handlers():
    return {
        "1": ("Статус Xray", lambda: menu_xray_actions.show_xray_status(call)),
        "2": ("Перезапустить Xray", lambda: menu_xray_actions.restart_xray(call)),
        "3": ("Проверить config.json", lambda: menu_xray_actions.check_config(call)),
        "4": ("Проверить timers", lambda: menu_xray_actions.check_timers(call)),
        "5": ("Прогнать все тесты сервера", lambda: menu_xray_actions.run_all_tests(call)),
        "6": ("SQLite: статус базы", lambda: menu_xray_actions.sqlite_status(call)),
        "7": ("Ошибки Xray", open_xray_errors_menu),
        "8": ("Показать часовой пояс", lambda: menu_timezone_actions.show_timezone(call)),
        "9": ("Изменить часовой пояс", lambda: menu_timezone_actions.update_timezone(call)),
    }


def caddy_menu_handlers():
    return {
        "1": ("Состояние и проверка", open_caddy_status_menu),
        "2": ("Site configs", open_caddy_sites_menu),
        "3": ("Управление сервисом", open_caddy_service_menu),
        "4": ("Бэкапы", open_caddy_backup_menu),
        "5": ("TLS randomizer", open_caddy_random_tls_menu),
    }


def caddy_status_menu_handlers():
    return {
        "1": ("Статус Caddy", menu_caddy_actions.caddy_status),
        "2": ("Установить Caddy", menu_caddy_actions.install_caddy),
        "3": ("Проверить Caddy config", menu_caddy_actions.validate_config),
        "4": ("Показать Caddyfile", menu_caddy_actions.show_caddyfile),
        "5": ("Проверить TLS handshake", menu_caddy_actions.tls_handshake_check),
        "6": ("Показать логи Caddy", menu_caddy_actions.show_logs),
    }


def caddy_sites_menu_handlers():
    return {
        "1": ("Показать TLS site configs", menu_caddy_actions.show_sites),
        "2": ("Показать site config", menu_caddy_actions.show_site_config),
        "3": ("Создать/обновить site из TLS-подключения", menu_caddy_actions.create_site_from_tls_connection),
        "4": ("Создать/обновить site вручную", menu_caddy_actions.create_site_manual),
        "5": ("Изменить TLS version site", menu_caddy_actions.update_site_tls),
        "6": ("Изменить upstream local port", menu_caddy_actions.update_site_upstream),
        "7": ("Изменить домен site", menu_caddy_actions.update_site_domain),
        "8": ("Удалить site config", lambda: menu_caddy_actions.delete_site(confirm)),
        "9": ("Убрать дефолтный site :80", lambda: menu_caddy_actions.remove_default_http_site(confirm)),
    }


def caddy_service_menu_handlers():
    return {
        "1": ("Reload Caddy", menu_caddy_actions.reload_caddy),
        "2": ("Restart Caddy", menu_caddy_actions.restart_caddy),
    }


def caddy_backup_menu_handlers():
    return {
        "1": ("Создать backup Caddy config", menu_caddy_actions.create_config_backup),
        "2": ("Показать backups Caddy config", menu_caddy_actions.list_config_backups),
        "3": ("Восстановить Caddy config из backup", lambda: menu_caddy_actions.restore_config_backup(confirm)),
        "4": ("Удалить backup Caddy config", lambda: menu_caddy_actions.delete_config_backup(confirm)),
        "5": ("Создать backup сайта", menu_caddy_actions.create_site_backup),
        "6": ("Показать backups сайта", menu_caddy_actions.list_site_backups),
        "7": ("Восстановить сайт из backup", lambda: menu_caddy_actions.restore_site_backup(confirm)),
        "8": ("Удалить backup сайта", lambda: menu_caddy_actions.delete_site_backup(confirm)),
    }


def caddy_random_tls_menu_handlers():
    return {
        "1": ("Статус TLS randomizer", menu_caddy_actions.random_tls_status),
        "2": ("Включить для site", lambda: menu_caddy_actions.enable_random_tls(confirm)),
        "3": ("Отключить для site", lambda: menu_caddy_actions.disable_random_tls(confirm)),
        "4": ("Переключить сейчас", menu_caddy_actions.random_tls_run_now),
    }


def security_menu_handlers():
    return {
        "1": (
            "Проверить безопасность сервера",
            lambda: menu_security_actions.run_security_audit(
                menu_status.record_security_audit_run,
                menu_status.format_manager_time,
            ),
        ),
        "2": ("Показать SSH-доступ", menu_security_actions.show_ssh_access),
        "3": ("Отключить вход по паролю SSH", lambda: menu_security_actions.disable_ssh_password_login(confirm)),
        "4": ("Включить вход по паролю SSH", lambda: menu_security_actions.enable_ssh_password_login(confirm)),
    }


def update_menu_handlers():
    return {
        "1": ("Проверить доступность обновления", lambda: menu_xray_actions.check_update(call)),
        "2": ("Проверить latest с текущим config.json", lambda: menu_xray_actions.test_latest(call)),
        "3": ("Обновить Xray", lambda: menu_xray_actions.update_xray(call)),
        "4": ("Показать бэкапы Xray", lambda: menu_xray_actions.show_update_backups(call)),
        "5": ("Откатить Xray к предыдущей версии", lambda: menu_xray_actions.rollback_xray(call, confirm)),
    }


def geo_assets_menu_handlers():
    return {
        "1": ("Обновить geoip/geosite из Xray release", lambda: menu_xray_actions.update_assets(call, "xray")),
        "2": ("Обновить geoip/geosite из Loyalsoldier", lambda: menu_xray_actions.update_assets(call, "loyalsoldier")),
        "3": ("Обновить geoip.dat из v2fly", lambda: menu_xray_actions.update_assets(call, "v2fly")),
    }


def manager_update_menu_handlers():
    return {
        "1": ("Проверить обновление менеджера", lambda: menu_xray_actions.check_manager_update(call)),
        "2": ("Обновить менеджер до latest release", lambda: menu_xray_actions.update_manager(run_manager_change)),
        "3": ("Обновить менеджер до конкретного тега", lambda: menu_xray_actions.update_manager_tag(run_manager_change)),
        "4": ("Показать бэкапы менеджера", lambda: menu_xray_actions.show_manager_update_backups(call)),
        "5": ("Откатить менеджер к предыдущей версии", lambda: menu_xray_actions.rollback_manager(run_manager_change, confirm)),
    }


def updates_menu_handlers():
    return {
        "1": ("Xray", open_update_menu),
        "2": ("Geo assets", open_geo_assets_menu),
        "3": ("Менеджер", open_manager_update_menu),
    }


def traffic_menu_handlers():
    return {
        "1": ("Просмотр трафика", open_traffic_menu),
        "2": ("Подробная активность", open_detailed_activity_menu),
        "3": ("Предупреждения активности", open_activity_suspicious_menu),
        "4": ("Лёгкая статистика клиентов", open_activity_counters_menu),
        "5": ("Ошибки Xray", open_xray_errors_menu),
        "6": ("Сырые Xray логи", open_raw_logs_menu),
        "7": ("Блокировки IP/доменов", open_activity_blocklist_menu),
        "8": ("Экспорт activity", open_activity_export_menu),
        "9": ("Настройки", open_activity_settings_menu),
    }


def total_traffic_settings_menu_handlers():
    return {
        "1": ("Показать настройки", menu_traffic_actions.show_total_traffic_settings),
        "2": ("Включить строку с множителем", menu_traffic_actions.enable_total_traffic_multiplier),
        "3": ("Отключить строку с множителем", menu_traffic_actions.disable_total_traffic_multiplier),
        "4": ("Изменить множитель", menu_traffic_actions.update_total_traffic_multiplier),
    }


def traffic_report_handlers(name):
    return {
        "1": ("Трафик за день по часам", lambda: menu_traffic_actions.show_traffic_day(call, name)),
        "2": ("Трафик за неделю по дням", lambda: menu_traffic_actions.show_traffic_week(call, name)),
        "3": ("Трафик за месяц по дням", lambda: menu_traffic_actions.show_traffic_month(call, name)),
        "4": ("Трафик за период по дням", lambda: menu_traffic_actions.show_traffic_period(call, name)),
    }


def backup_menu_handlers():
    return {
        "1": ("Создать бэкап на сервере", lambda: menu_backup_actions.create_backup_server(call)),
        "2": (
            "Создать бэкап и показать команду скачивания",
            lambda: menu_backup_actions.create_backup_download_command(call),
        ),
        "3": ("Показать бэкапы на сервере", lambda: menu_backup_actions.list_backups(call)),
        "4": ("Восстановить из бэкапа на сервере", lambda: menu_backup_actions.restore_backup_from_menu(call, confirm)),
        "5": (
            "Показать команду загрузки бэкапа на сервер",
            lambda: menu_backup_actions.show_backup_upload_command(call),
        ),
        "6": ("Удалить бэкап", lambda: menu_backup_actions.delete_backup_from_menu(call, confirm)),
    }


def telegram_menu_handlers():
    return {
        "1": ("Статус бота", lambda: menu_telegram_actions.show_status(call)),
        "2": ("Первичная настройка", lambda: menu_telegram_actions.setup_bot(call)),
        "3": ("Донастроить владельца/чат", lambda: menu_telegram_actions.configure_owner(call)),
        "4": ("Включить уведомления", lambda: menu_telegram_actions.enable_notifications(call)),
        "5": ("Отключить уведомления", lambda: menu_telegram_actions.disable_notifications(call)),
        "6": ("Изменить маршрут", lambda: menu_telegram_actions.update_route_mode(call)),
        "7": ("Отправить тестовое сообщение", lambda: menu_telegram_actions.send_test_message(call)),
        "8": ("Проверить GeoIP-уведомления сейчас", lambda: menu_telegram_actions.notify_geoip_now(call)),
        "9": ("Показать подписки клиентов", lambda: menu_telegram_actions.show_subscribers(call)),
        "10": ("Обработать сообщения пользователей", lambda: menu_telegram_actions.poll_users(call)),
        "11": ("Проверить напоминания об оплате", lambda: menu_telegram_actions.notify_expiry(call)),
        "12": ("Настроить оплату и округление", lambda: menu_telegram_actions.update_payment_amount(call)),
        "13": ("Настроить реквизиты оплаты", lambda: menu_telegram_actions.update_payment_details(call)),
        "14": ("Изменить имя бота", lambda: menu_telegram_actions.update_bot_name(call)),
        "15": ("Уведомить о работах на сервере", lambda: menu_telegram_actions.send_maintenance_notice(call, confirm)),
        "16": ("Обновить меню команд Telegram", lambda: menu_telegram_actions.update_commands_menu(call)),
    }


def suspicious_menu_handlers():
    return {
        "1": ("Сводка alert-log", lambda: menu_activity_actions.show_alert_log(call)),
        "2": ("GeoIP/RU события", lambda: menu_activity_actions.show_geoip_alert_log(call)),
        "3": ("Suspicious события", lambda: menu_activity_actions.activity_suspicious_report(call)),
        "4": ("Исключения", open_activity_exception_menu),
        "5": ("Retention alert-log", lambda: menu_activity_actions.update_activity_alert_retention(call)),
        "6": ("Проверить Telegram-уведомления сейчас", lambda: menu_telegram_actions.notify_geoip_now(call)),
    }


def detailed_activity_menu_handlers():
    return {
        "1": ("Статус", lambda: menu_activity_actions.show_detail_mode(call)),
        "2": ("Режим: выключено / все / выбранные", lambda: menu_activity_actions.update_detail_mode(call)),
        "3": (
            "Выбрать клиентов для подробной записи",
            lambda: menu_activity_actions.choose_detail_clients(menu_client_actions.choose_client, call),
        ),
        "4": (
            "Отчёт по клиенту",
            lambda: menu_activity_actions.activity_client_report(menu_client_actions.choose_client, call),
        ),
        "5": (
            "Backfill из raw access.log",
            lambda: menu_activity_actions.activity_backfill_from_menu(menu_client_actions.choose_client, call, confirm),
        ),
        "6": (
            "Экспорт подробной активности",
            lambda: menu_activity_export_actions.activity_export_report(menu_client_actions.choose_client, call),
        ),
        "7": ("Retention подробного журнала", lambda: menu_activity_actions.update_activity_retention(call)),
        "8": ("Очистить и сжать activity DB", lambda: menu_activity_actions.cleanup_activity_data(call, confirm)),
    }


def activity_counters_menu_handlers():
    return {
        "1": ("Сводка по клиентам за сегодня", lambda: menu_activity_actions.show_activity_counters_today(call)),
        "2": ("Сводка по клиентам за 7 дней", lambda: menu_activity_actions.show_activity_counters_week(call)),
        "3": (
            "Почасовая статистика клиента",
            lambda: menu_activity_actions.show_activity_counters_hour_client(menu_client_actions.choose_client, call),
        ),
        "4": (
            "Дневная статистика клиента",
            lambda: menu_activity_actions.show_activity_counters_day_client(menu_client_actions.choose_client, call),
        ),
        "5": (
            "Клиенты с ростом total/unique hosts/unique ports",
            lambda: menu_activity_actions.show_activity_counter_growth(call),
        ),
        "6": ("Срок хранения счётчиков", menu_activity_actions.update_activity_counter_retention),
    }


def xray_errors_menu_handlers():
    return {
        "1": ("Сводка ошибок", lambda: menu_activity_actions.show_xray_error_summary(call)),
        "2": ("Ошибки за 7 дней", lambda: menu_activity_actions.show_xray_errors_7_days(call)),
        "3": ("Последние Error/Warning", lambda: menu_activity_actions.show_xray_error_warning_errors(call)),
        "4": ("Детали ошибки", lambda: menu_activity_actions.show_xray_error_detail(call)),
        "5": ("Срок хранения ошибок", lambda: menu_activity_actions.update_xray_error_retention(call)),
    }


def raw_logs_menu_handlers():
    return {
        "1": ("Статус raw logs", lambda: menu_activity_actions.show_raw_logs(call)),
        "2": ("Ротировать сейчас", lambda: menu_activity_actions.rotate_raw_logs_now(call)),
        "3": ("Архивы raw logs", lambda: menu_activity_actions.show_raw_log_archives(call)),
        "4": ("Синхронизировать timer", lambda: menu_activity_actions.sync_raw_log_timer(call)),
        "5": ("Срок хранения access.log", lambda: menu_activity_actions.update_raw_access_log_retention(call)),
        "6": ("Срок хранения error.log", lambda: menu_activity_actions.update_raw_error_log_retention(call)),
        "7": ("Время ротации", lambda: menu_activity_actions.update_raw_log_rotate_time(call)),
    }


def activity_exception_menu_handlers():
    return {
        "1": ("Показать исключения", lambda: menu_activity_exception_actions.show_activity_exceptions(call)),
        "2": (
            "Добавить из suspicious",
            lambda: menu_activity_exception_actions.activity_exception_add_from_suspicious(
                call,
                menu_activity_actions.ask_activity_days,
            ),
        ),
        "3": ("Добавить вручную", lambda: menu_activity_exception_actions.activity_exception_add_manual(call)),
        "4": (
            "Удалить исключение",
            lambda: menu_activity_exception_actions.activity_exception_delete_from_menu(call),
        ),
        "5": (
            "Удалить все исключения",
            lambda: menu_activity_exception_actions.activity_exception_delete_all_from_menu(call, confirm),
        ),
    }


def activity_blocklist_menu_handlers(region=""):
    region = candidate_region(region)
    return {
        "1": ("Показать блокировки", lambda: menu_activity_blocklist_actions.show_activity_blocklist(call)),
        "2": (
            f"Добавить из GeoIP {region}",
            lambda: menu_activity_blocklist_actions.add_block_from_geoip(
                menu_client_actions.choose_client,
                call,
                menu_activity_actions.ask_activity_days,
                region,
            ),
        ),
        "3": ("Добавить вручную", lambda: menu_activity_blocklist_actions.add_block_manual(call)),
        "4": ("Удалить блокировку", lambda: menu_activity_blocklist_actions.delete_block_from_menu(call)),
        "5": ("Статистика срабатываний", lambda: menu_activity_blocklist_actions.show_activity_block_stats(call)),
        "6": ("Синхронизировать routing", lambda: menu_activity_blocklist_actions.sync_activity_blocklist(call)),
    }


def activity_export_menu_handlers():
    return {
        "1": (
            "Экспорт отчёта по клиенту",
            lambda: menu_activity_export_actions.activity_export_report(menu_client_actions.choose_client, call),
        ),
        "2": ("Показать архивы экспорта", lambda: menu_activity_export_actions.list_activity_exports(call)),
        "3": (
            "Удалить архив экспорта",
            lambda: menu_activity_export_actions.delete_activity_export_from_menu(call, confirm),
        ),
        "4": (
            "Удалить все архивы экспорта",
            lambda: menu_activity_export_actions.delete_all_activity_exports_from_menu(call, confirm),
        ),
    }


def activity_settings_menu_handlers():
    return {
        "1": ("Общий статус activity pipeline", lambda: menu_activity_actions.show_activity_status(call)),
        "2": ("Alert detection", lambda: menu_activity_actions.update_alert_detection(call)),
        "3": ("GeoIP warnings status", lambda: menu_activity_actions.show_geoip_status(call)),
        "4": ("Retention overview", lambda: menu_activity_actions.show_retention_overview(call)),
        "5": ("Принудительно синхронизировать сейчас", lambda: menu_activity_actions.sync_activity_now(call)),
        "6": ("Настроить лимиты suspicious", lambda: menu_activity_actions.update_activity_risk_limits(call)),
        "7": ("Настройки суммарного трафика", open_total_traffic_settings_menu),
    }


def print_section_title(title):
    print(f"Раздел: {title}")


def menu_loop(title, rows, handlers, back_label="Назад", *, hint=""):
    while True:
        print()
        print_menu_header()
        print()
        print_section_title(title)
        print()
        if hint:
            print(hint)
            print()
        print_menu_table(rows)
        choice = input("Выбор: ").strip()
        if not sys.stdin.isatty():
            print()

        if choice == "0":
            return
        if choice in handlers:
            action_title, handler = handlers[choice]
            execute_action(action_title, handler)
        else:
            print(f"Неизвестный пункт меню. 0 - {back_label}.")


def open_clients_menu():
    menu_loop("Клиенты", client_menu_actions(), client_menu_handlers())


def open_client_traffic_limit_menu():
    menu_loop("Клиенты -> Лимиты трафика", client_traffic_limit_menu_actions(), client_traffic_limit_menu_handlers())


def open_connection_tls_menu():
    menu_loop("Подключения и TLS", connection_tls_menu_actions(), connection_tls_menu_handlers())


def open_trojan_menu():
    menu_loop("Подключения Trojan", trojan_menu_actions(), trojan_menu_handlers())


def open_reality_menu():
    menu_loop("Подключения VLESS / Reality", reality_menu_actions(), reality_menu_handlers())


def open_cascade_menu():
    menu_loop("Каскад", cascade_menu_actions(), cascade_menu_handlers(), hint=WARP_SERVER_HINT)


def open_routing_menu():
    menu_loop("Маршрутизация", routing_menu_actions(), routing_menu_handlers())


def open_torrent_menu():
    menu_loop("Торренты", torrent_menu_actions(), torrent_menu_handlers())


def open_geoip_routing_menu():
    menu_loop("GeoIP routing", geoip_routing_menu_actions(), geoip_routing_menu_handlers())


def open_geoip_bypass_menu():
    menu_loop("GeoIP bypass", geoip_bypass_menu_actions(), geoip_bypass_menu_handlers())


def open_warp_menu():
    menu_loop(
        "WARP", warp_menu_actions(), warp_menu_handlers(),
        hint=(
            f"{WARP_SERVER_HINT}\n"
            "Сайты, к которым трафик идёт через WARP, видят IP Cloudflare.\n\n"
            "Внимание! На входящем сервере WARP заменит активный каскад для обычного трафика.\n"
            "Клиенты не смогут выбирать страну до восстановления каскада."
        ),
    )


def open_caddy_menu():
    menu_loop("Caddy / TLS", caddy_menu_actions(), caddy_menu_handlers())


def open_caddy_status_menu():
    menu_loop("Caddy / TLS -> Состояние и проверка", caddy_status_menu_actions(), caddy_status_menu_handlers())


def open_caddy_sites_menu():
    menu_loop("Caddy / TLS -> Site configs", caddy_sites_menu_actions(), caddy_sites_menu_handlers())


def open_caddy_service_menu():
    menu_loop("Caddy / TLS -> Управление сервисом", caddy_service_menu_actions(), caddy_service_menu_handlers())


def open_caddy_backup_menu():
    menu_loop("Caddy / TLS -> Бэкапы", caddy_backup_menu_actions(), caddy_backup_menu_handlers())


def open_caddy_random_tls_menu():
    menu_loop("Caddy / TLS -> TLS randomizer", caddy_random_tls_menu_actions(), caddy_random_tls_menu_handlers())


def open_service_diagnostics_menu():
    menu_loop("Сервис и диагностика", service_diagnostics_menu_actions(), service_diagnostics_menu_handlers())


def open_security_menu():
    menu_loop("Безопасность", security_menu_actions(), security_menu_handlers())


def open_updates_menu():
    menu_loop("Обновления", updates_menu_actions(), updates_menu_handlers())


def open_update_menu():
    menu_loop("Обновления -> Xray", update_menu_actions(), update_menu_handlers())


def open_geo_assets_menu():
    menu_loop("Обновления -> Geo assets", geo_assets_menu_actions(), geo_assets_menu_handlers())


def open_manager_update_menu():
    menu_loop("Обновления -> Менеджер", manager_update_menu_actions(), manager_update_menu_handlers())


def open_backup_menu():
    menu_loop("Резервные копии", backup_menu_actions(), backup_menu_handlers())


def open_telegram_menu():
    menu_loop("Telegram бот", telegram_menu_actions(), telegram_menu_handlers())


def open_activity_suspicious_menu():
    menu_loop("Предупреждения активности", suspicious_menu_actions(), suspicious_menu_handlers())


def open_detailed_activity_menu():
    menu_loop("Подробная активность", detailed_activity_menu_actions(), detailed_activity_menu_handlers())


def open_activity_counters_menu():
    menu_loop("Лёгкая статистика клиентов", activity_counters_menu_actions(), activity_counters_menu_handlers())


def open_xray_errors_menu():
    menu_loop("Ошибки Xray", xray_errors_menu_actions(), xray_errors_menu_handlers())


def open_raw_logs_menu():
    menu_loop("Сырые Xray логи", raw_logs_menu_actions(), raw_logs_menu_handlers())


def open_activity_exception_menu():
    menu_loop("Настройки исключений", activity_exception_menu_actions(), activity_exception_menu_handlers())


def open_activity_blocklist_menu():
    region = candidate_region()
    menu_loop("Блокировки IP/доменов", activity_blocklist_menu_actions(region), activity_blocklist_menu_handlers(region))


def open_activity_export_menu():
    menu_loop("Экспорт activity", activity_export_menu_actions(), activity_export_menu_handlers())


def open_activity_settings_menu():
    menu_loop(
        "Настройки activity pipeline",
        activity_settings_menu_actions(),
        activity_settings_menu_handlers(),
    )


def open_client_traffic_menu(name):
    menu_loop(f"Просмотр трафика: {name}", traffic_report_actions(), traffic_report_handlers(name))


def open_traffic_tools_menu():
    menu_loop("Трафик и активность", traffic_menu_actions(), traffic_menu_handlers())


def open_total_traffic_settings_menu():
    menu_loop(
        "Настройки суммарного трафика",
        total_traffic_settings_menu_actions(),
        total_traffic_settings_menu_handlers(),
    )


def open_traffic_menu():
    while True:
        print()
        print_menu_header()
        print()
        print_section_title("Просмотр трафика")
        print()
        name = menu_traffic_actions.choose_traffic_client()
        if not name:
            return
        if name == "__total_traffic_settings__":
            open_total_traffic_settings_menu()
            continue
        open_client_traffic_menu(name)


def main_menu_handlers():
    return {
        "1": ("Клиенты", open_clients_menu),
        "2": ("Подключения и TLS", open_connection_tls_menu),
        "3": ("Маршрутизация", open_routing_menu),
        "4": ("Трафик и активность", open_traffic_tools_menu),
        "5": ("Сервис и диагностика", open_service_diagnostics_menu),
        "6": ("Безопасность", open_security_menu),
        "7": ("Резервные копии", open_backup_menu),
        "8": ("Telegram бот", open_telegram_menu),
        "9": ("Обновления", open_updates_menu),
    }


def usage():
    print("Usage: xray-menu")


@command_entry('menu')
@keep_scripted_input()
def menu():
    handlers = main_menu_handlers()
    try:
        while True:
            print()
            print_menu_header()
            print()
            print_section_title("Главное меню")
            print()
            print_menu_table(main_menu_actions())
            choice = input("Выбор: ").strip()
            if not sys.stdin.isatty():
                print()

            if choice == "0":
                return
            if choice in handlers:
                _title, handler = handlers[choice]
                handler()
            else:
                print("Неизвестный пункт меню.")
    except RestartMenu:
        executable = str(paths().sbin_dir / "xray-menu")
        try:
            exec_with_scripted_input(executable, [executable, *sys.argv[1:]])
        except OSError as error:
            raise StateError(f"Не удалось запустить меню установленной версии: {error}") from error
    except EOFError:
        print()
        print("Ввод закрыт, выход из меню.")
    except KeyboardInterrupt:
        print()
        sys.exit(130)


if __name__ == "__main__":
    menu()
