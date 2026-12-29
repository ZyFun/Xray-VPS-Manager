"""Activity report and settings actions used by the interactive menu."""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Callable

from xray_vps_manager.activity import controls, service
from xray_vps_manager.commands.menu_io import ask
from xray_vps_manager.commands.presenters import menu_error_boundary, print_counter_retention
from xray_vps_manager.core import process
from xray_vps_manager.core.errors import LockTimeout
from xray_vps_manager.core.locks import LOCK_TIMEOUT_MESSAGE
from xray_vps_manager.core.terminal import table_border, table_row
from xray_vps_manager.routing import geoip_warning
from xray_vps_manager.xray.bypass import geoip_warning_tag

GEOIP_REGION_PRESETS = [
    ("RU", "Россия"),
    ("US", "США"),
    ("CN", "Китай"),
    ("KZ", "Казахстан"),
    ("BY", "Беларусь"),
    ("UA", "Украина"),
    ("TR", "Турция"),
    ("DE", "Германия"),
    ("NL", "Нидерланды"),
    ("FI", "Финляндия"),
    ("EE", "Эстония"),
    ("GB", "Великобритания"),
]

CommandRunner = Callable[[list[str]], None]
ClientChooser = Callable[[str, str], str]


def show_activity_status(call: CommandRunner) -> None:
    call(["xray-activity", "status"])


def enable_activity_parser(call: CommandRunner) -> None:
    call(["xray-activity", "enable"])


def disable_activity_parser(call: CommandRunner) -> None:
    call(["xray-activity", "disable"])


def sync_activity_now(call: CommandRunner) -> None:
    call(["xray-activity", "sync"])


def update_alert_detection(call: CommandRunner) -> None:
    print("ACTIVITY_ALERTS_ENABLED: отдельный alert-log и Telegram GeoIP/suspicious уведомления.")
    print("Значения: on/off. Подробный detailed log этим не меняется.")
    value = input("Alert detection [on/off] (Enter - отмена): ").strip().lower()
    if not value:
        print("Изменение отменено.")
        return
    call(["xray-activity", "alert-detection", value])


def show_geoip_status(call: CommandRunner) -> None:
    call(["xray-activity", "geoip-status"])


def show_retention_overview(call: CommandRunner) -> None:
    call(["xray-activity", "retention-overview"])


def show_detail_mode(call: CommandRunner) -> None:
    call(["xray-activity", "detail-mode"])


def update_detail_mode(call: CommandRunner) -> None:
    print("Режим detailed activity:")
    print("1 - выключено")
    print("2 - все клиенты")
    print("3 - выбранные клиенты")
    choice = input("Выбор режима (Enter - отмена): ").strip()
    mapping = {
        "1": "off",
        "2": "all",
        "3": "selected",
    }
    if not choice:
        print("Изменение отменено.")
        return
    mode = mapping.get(choice)
    if not mode:
        print("Неизвестный режим.")
        return
    call(["xray-activity", "detail-mode", mode])


def set_detail_mode_all(call: CommandRunner) -> None:
    call(["xray-activity", "detail-mode", "all"])


def set_detail_mode_off(call: CommandRunner) -> None:
    call(["xray-activity", "detail-mode", "off"])


def set_detail_mode_selected(call: CommandRunner) -> None:
    call(["xray-activity", "detail-mode", "selected"])


def _activity_lock_timed_out(result) -> bool:
    # До переноса меню на прямые вызовы сценариев код 1 общий у разных ошибок CLI.
    return result.returncode == LockTimeout.exit_code and result.stderr.startswith(f"ERROR: {LOCK_TIMEOUT_MESSAGE}")


def _first_step_timed_out(command: list[str]) -> bool:
    result = process.run(command, timeout=None)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return _activity_lock_timed_out(result)


def choose_detail_clients(choose_client: ClientChooser, call: CommandRunner) -> None:
    selected: list[str] = []
    while True:
        name = choose_client("подробной записи активности", "all")
        if not name:
            break
        if name not in selected:
            selected.append(name)
        answer = input("Добавить ещё клиента? [y/N]: ").strip().lower()
        if answer not in ("y", "yes"):
            break
    if not selected:
        print("Список выбранных клиентов не изменён.")
        return
    if _first_step_timed_out(["xray-activity", "detail-clients", "set", *selected]):
        return
    call(["xray-activity", "detail-mode", "selected"])


def clear_detail_clients(call: CommandRunner) -> None:
    call(["xray-activity", "detail-clients", "clear"])


def show_alert_log(call: CommandRunner) -> None:
    call(["xray-activity", "alerts", "50"])


def show_geoip_alert_log(call: CommandRunner) -> None:
    call(["xray-activity", "alerts", "50", "geoip"])


def show_activity_counters_day(call: CommandRunner) -> None:
    call(["xray-activity", "counters", "day", "50"])


def show_activity_counters_hour(call: CommandRunner) -> None:
    call(["xray-activity", "counters", "hour", "50"])


def show_activity_counters_today(call: CommandRunner) -> None:
    call(["xray-activity", "counters-today", "50"])


def show_activity_counters_week(call: CommandRunner) -> None:
    call(["xray-activity", "counters-week", "50"])


def show_activity_counters_hour_client(choose_client: ClientChooser, call: CommandRunner) -> None:
    name = choose_client("почасовой статистики activity", "all")
    if not name:
        return
    call(["xray-activity", "counters", "hour", "50", name])


def show_activity_counters_day_client(choose_client: ClientChooser, call: CommandRunner) -> None:
    name = choose_client("дневной статистики activity", "all")
    if not name:
        return
    call(["xray-activity", "counters", "day", "50", name])


def show_activity_counter_growth(call: CommandRunner) -> None:
    call(["xray-activity", "counters-growth", "50"])


def show_xray_errors(call: CommandRunner) -> None:
    call(["xray-activity", "errors", "50"])


def show_xray_error_warnings(call: CommandRunner) -> None:
    call(["xray-activity", "errors", "50", "warning"])


def show_xray_error_summary(call: CommandRunner) -> None:
    call(["xray-activity", "errors-summary", "7"])


def show_xray_errors_7_days(call: CommandRunner) -> None:
    call(["xray-activity", "errors-days", "7", "50"])


def show_xray_error_warning_errors(call: CommandRunner) -> None:
    call(["xray-activity", "errors-days", "7", "50", "warning,error"])


def show_xray_error_detail(call: CommandRunner) -> None:
    value = input("ID ошибки (Enter - отмена): ").strip()
    if not value:
        print("Действие отменено.")
        return
    call(["xray-activity", "error-detail", value])


def show_raw_logs(call: CommandRunner) -> None:
    call(["xray-activity", "raw-logs"])


def show_raw_log_archives(call: CommandRunner) -> None:
    call(["xray-activity", "raw-log-archives"])


def rotate_raw_logs_now(call: CommandRunner) -> None:
    call(["xray-activity", "rotate-raw-logs"])


def sync_raw_log_timer(call: CommandRunner) -> None:
    call(["xray-activity", "raw-log-timer-sync"])


def update_activity_alert_retention(call: CommandRunner) -> None:
    print("ACTIVITY_ALERT_RETENTION_DAYS: сколько дней хранить отдельный alert-log.")
    print("По умолчанию 90 дней.")
    value = input("ACTIVITY_ALERT_RETENTION_DAYS (Enter - отмена): ").strip()
    if not value:
        print("Изменение отменено.")
        return
    call(["xray-activity", "alert-retention", value])


def update_activity_counter_retention() -> None:
    with menu_error_boundary():
        current = service.counter_retention_days()
        print("Срок хранения часовых и дневных счётчиков от 1 до 3650 дней.")
        print("Старые счётчики и уникальные значения будут удалены сразу. Подробные события и оповещения сохранятся.")
        value = ask(f"ACTIVITY_COUNTER_RETENTION_DAYS [{current}] (Enter - оставить без изменений): ")
        if not value:
            print("Изменение отменено.")
            return
        print_counter_retention(*controls.set_counter_retention_days(value))


def update_xray_error_retention(call: CommandRunner) -> None:
    print("XRAY_ERROR_EVENT_RETENTION_DAYS: сколько дней хранить нормализованные ошибки Xray/manager.")
    print("По умолчанию 180 дней.")
    value = input("XRAY_ERROR_EVENT_RETENTION_DAYS (Enter - отмена): ").strip()
    if not value:
        print("Изменение отменено.")
        return
    call(["xray-activity", "error-retention", value])


def update_raw_access_log_retention(call: CommandRunner) -> None:
    print("XRAY_ACCESS_LOG_RETENTION_DAYS: сколько дней хранить сырой access.log и архивы.")
    print("По умолчанию 180 дней.")
    value = input("XRAY_ACCESS_LOG_RETENTION_DAYS (Enter - отмена): ").strip()
    if not value:
        print("Изменение отменено.")
        return
    call(["xray-activity", "raw-log-retention", "access", value])


def update_raw_error_log_retention(call: CommandRunner) -> None:
    print("XRAY_ERROR_LOG_RETENTION_DAYS: сколько дней хранить сырой error.log и архивы.")
    print("По умолчанию 180 дней.")
    value = input("XRAY_ERROR_LOG_RETENTION_DAYS (Enter - отмена): ").strip()
    if not value:
        print("Изменение отменено.")
        return
    call(["xray-activity", "raw-log-retention", "error", value])


def update_raw_log_rotate_time(call: CommandRunner) -> None:
    print("XRAY_RAW_LOG_ROTATE_TIME: время ротации в MANAGER_TIMEZONE, формат HH:MM.")
    print("По умолчанию 03:00.")
    value = input("XRAY_RAW_LOG_ROTATE_TIME (Enter - отмена): ").strip()
    if not value:
        print("Изменение отменено.")
        return
    call(["xray-activity", "raw-log-rotate-time", value])


def ask_activity_days(default: int = 7) -> str:
    value = input(f"Период в днях [{default}]: ").strip() or str(default)
    if not re.fullmatch(r"[0-9]+", value) or int(value, 10) < 1:
        print(f"Некорректный период, использую {default} дней.")
        return str(default)
    return value


def activity_client_report(choose_client: ClientChooser, call: CommandRunner) -> None:
    name = choose_client("просмотра журнала активности", "all")
    if not name:
        print("Действие отменено.")
        return
    call(["xray-activity", "client", name, ask_activity_days(7)])


def activity_backfill_from_menu(choose_client: ClientChooser, call: CommandRunner, confirm: Callable[[str], bool]) -> None:
    target = choose_client("backfill detailed activity", "all")
    if not target:
        print("Действие отменено.")
        return
    start = input("START_DATE YYYY-MM-DD: ").strip()
    end = input("END_DATE YYYY-MM-DD: ").strip()
    if not start or not end:
        print("Действие отменено.")
        return
    if _first_step_timed_out(["xray-activity", "backfill", target, start, end, "--dry-run"]):
        return
    if confirm("Импортировать найденные события в detailed activity?"):
        call(["xray-activity", "backfill", target, start, end, "--apply", "--yes"])


def activity_suspicious_report(call: CommandRunner) -> None:
    call(["xray-activity", "suspicious", ask_activity_days(7)])


def activity_geoip_risk_details(call: CommandRunner) -> None:
    call(["xray-activity", "geoip-risks", ask_activity_days(7)])


def _read_activity_setting(command: str) -> subprocess.CompletedProcess[str] | None:
    result = process.run(["xray-activity", command], timeout=None)
    if _activity_lock_timed_out(result):
        sys.stderr.write(result.stderr)
        return None
    return result


def activity_retention_value() -> str | None:
    result = _read_activity_setting("retention")
    if result is None:
        return None
    match = re.fullmatch(r"Activity retention: ([1-9][0-9]*) days", result.stdout.strip())
    if result.returncode or not match:
        print("Не удалось прочитать срок хранения подробных событий.", file=sys.stderr)
        if result.returncode and result.stderr:
            sys.stderr.write(result.stderr)
        return None
    return match.group(1)


def update_activity_retention(call: CommandRunner) -> None:
    current = activity_retention_value()
    if current is None:
        return
    print("ACTIVITY_RETENTION_DAYS: сколько дней хранить детальные события журнала активности.")
    print("По умолчанию 365 дней. Допустимый диапазон: 1-3650 дней.")
    print("Старые события старше нового срока будут удалены сразу после изменения.")
    print("Счётчики очищаются по собственному сроку хранения.")
    value = input(f"ACTIVITY_RETENTION_DAYS [{current}] (Enter - оставить без изменений): ").strip()
    if not value:
        print("Изменение отменено.")
        return
    call(["xray-activity", "retention", value])


def cleanup_activity_data(call: CommandRunner, confirm: Callable[[str], bool]) -> None:
    current = activity_retention_value()
    if current is None:
        return
    print("Разовая очистка удалит старые подробные события и сожмёт manager.db через VACUUM.")
    print("Введённый срок относится только к подробным событиям. Счётчики очищаются по собственному сроку.")
    print("Постоянный срок хранения не изменится. Допустимый диапазон от 1 до 3650 дней.")
    print("Перед удалением менеджер приостановит запись и создаст резервную копию SQLite.")
    print("Xray Core не перезапускается, VPN-соединения не должны прерываться.")
    value = input(f"Сколько дней оставить при этой очистке [{current}] (Enter - текущий срок): ").strip() or current
    if not re.fullmatch(r"[0-9]+", value):
        print("Срок хранения должен быть числом.")
        return
    if not confirm("Запустить очистку и сжатие SQLite сейчас?"):
        print("Действие отменено.")
        return
    call(["xray-activity", "cleanup", value, "--yes"])


def activity_risk_limit_values() -> dict[str, str] | None:
    result = _read_activity_setting("risk-limits")
    if result is None:
        return None
    output = result.stdout + result.stderr
    defaults = {
        "burst_events": "1000",
        "burst_window": "15",
        "unique_hosts": "500",
        "unique_ports": "20",
    }
    patterns = {
        "burst_events": r"\|\s*Burst events\s*\|\s*([0-9]+)\s*\|",
        "burst_window": r"\|\s*Burst window\s*\|\s*([0-9]+)\s+minutes\s*\|",
        "unique_hosts": r"\|\s*Unique hosts\s*\|\s*([0-9]+)\s*\|",
        "unique_ports": r"\|\s*Unique ports\s*\|\s*([0-9]+)\s*\|",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, output)
        if match:
            defaults[key] = match.group(1)
    return defaults


def update_activity_risk_limits(call: CommandRunner) -> None:
    current = activity_risk_limit_values()
    if current is None:
        return
    print("Лимиты suspicious определяют, когда клиент попадёт в отчёт подозрительной активности.")
    print("По умолчанию burst = 1000 событий за 15 минут, чтобы обычный стриминг не попадал в false positive.")
    print("Нажми Enter на любом пункте, чтобы оставить текущее значение.")
    burst_events = input(f"BURST_EVENTS [{current['burst_events']}]: ").strip() or current["burst_events"]
    burst_window = input(f"BURST_WINDOW_MINUTES [{current['burst_window']}]: ").strip() or current["burst_window"]
    unique_hosts = input(f"UNIQUE_HOSTS [{current['unique_hosts']}]: ").strip() or current["unique_hosts"]
    unique_ports = input(f"UNIQUE_PORTS [{current['unique_ports']}]: ").strip() or current["unique_ports"]
    call(["xray-activity", "risk-limits", "set", burst_events, burst_window, unique_hosts, unique_ports])


def geoip_codes(query: str = "") -> list[str]:
    command = ["xray-activity", "geo-list"]
    if query:
        command.append(query)
    result = subprocess.run(command, check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        print(result.stderr.strip() or "Не удалось получить список GeoIP-регионов.")
        return []
    return [line.strip().upper() for line in result.stdout.splitlines() if line.strip()]


def print_geoip_region_table(rows: list[tuple[str, str]], include_search: bool = False) -> None:
    headers = ("№", "CODE", "ОПИСАНИЕ")
    values = [(str(index), code, label) for index, (code, label) in enumerate(rows, start=1)]
    if include_search:
        values.append(("S", "Поиск", "найти другой код региона в geoip.dat"))
    values.append(("0", "Назад", ""))
    widths = [
        max(len(headers[column]), *(len(str(row[column])) for row in values))
        for column in range(len(headers))
    ]
    border = table_border(widths)
    print(border)
    print(table_row(headers, widths))
    print(border)
    for row in values:
        print(table_row(row, widths))
    print(border)


def choose_geoip_region_from_rows(rows: list[tuple[str, str]], prompt: str) -> str:
    while True:
        choice = input(prompt).strip().lower()
        if choice in ("", "0"):
            return ""
        if re.fullmatch(r"[0-9]+", choice):
            index = int(choice, 10)
            if 1 <= index <= len(rows):
                return rows[index - 1][0]
        print("Неизвестный регион. Выбери номер из списка или 0 для возврата.")


def search_geoip_region() -> str:
    while True:
        query = input("Фильтр региона или GeoIP code, например Россия, RU или U (Enter - назад): ").strip()
        if not query:
            return ""
        query_code = query.upper()
        query_text = query.lower()
        rows = []
        seen = set()
        for code, label in GEOIP_REGION_PRESETS:
            if query_code in code or query_text in label.lower():
                rows.append((code, label))
                seen.add(code)
        for code in geoip_codes(query_code):
            if code not in seen:
                rows.append((code, "geoip.dat"))
                seen.add(code)
        if not rows:
            print("По этому фильтру ничего не найдено.")
            continue
        displayed = rows[:30]
        print_geoip_region_table(displayed)
        selected = choose_geoip_region_from_rows(displayed, "GeoIP region: ")
        return selected


def choose_geoip_region() -> str:
    while True:
        print("Выбери GeoIP-регион. Если IP назначения попадает в этот регион, отчёты покажут предупреждение о split tunneling.")
        print_geoip_region_table(GEOIP_REGION_PRESETS, include_search=True)
        choice = input("GeoIP region: ").strip().lower()
        if choice in ("", "0"):
            return ""
        if choice in ("s", "search", "поиск"):
            selected = search_geoip_region()
            if selected:
                return selected
            continue
        if re.fullmatch(r"[0-9]+", choice):
            index = int(choice, 10)
            if 1 <= index <= len(GEOIP_REGION_PRESETS):
                return GEOIP_REGION_PRESETS[index - 1][0]
        print("Неизвестный регион. Выбери номер, S для поиска или 0 для возврата.")


def set_xray_geoip_routing_region() -> None:
    print("Эта настройка добавит Xray routing rule вида geoip:CODE -> отдельный outbound tag.")
    print("Обычное предупреждение следует общему маршруту. При WARP маркер ссылается на общий warp-out. В access log остаётся метка региона.")
    print("Для доменных целей routing будет временно переключён в IPOnDemand, иначе catch-all может сработать до GeoIP-проверки.")
    code = choose_geoip_region()
    if not code:
        print("Действие отменено.")
        return
    with menu_error_boundary():
        backup = geoip_warning.enable_region(code).backup
    print(f"Xray routing GeoIP-предупреждения включены для региона: {code}")
    print(f"Outbound tag: {geoip_warning_tag(code)}")
    print("Routing domainStrategy: IPOnDemand")
    print(f"Backup: {backup}")


def disable_xray_geoip_routing_region() -> None:
    with menu_error_boundary():
        backup = geoip_warning.disable_region().backup
    print("Xray routing GeoIP-предупреждения отключены.")
    print(f"Backup: {backup}")
