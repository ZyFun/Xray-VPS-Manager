"""Общее представление результатов применения конфигурации в адаптерах."""

from contextlib import contextmanager
import sys

from xray_vps_manager.core.errors import ApplyConfigError, ManagerError
from xray_vps_manager.core.terminal import print_table
from xray_vps_manager.routing import bypass
from xray_vps_manager.runner import fail
from xray_vps_manager.xray import bypass as bypass_config


def print_counter_retention(days: int, removed: int) -> None:
    print(f"Activity counter retention set to {days} days.")
    print(f"Pruned old activity counters: {removed}")


def apply_error_text(error: ApplyConfigError) -> str:
    text = f"New config failed: {error.detail or error.message}."
    if error.restored:
        text += f" Restored backup: {error.backup}"
    elif error.backup:
        text += f" Config backup: {error.backup}"
    return text


def backup_text(backup) -> str:
    return str(backup) if backup is not None else "not created; config is unchanged."


def print_initial_link_error(error: str | None) -> None:
    if error:
        print(f"WARN: {error}", file=sys.stderr)


def exception_text(error: BaseException) -> str:
    message = str(error) or type(error).__name__
    return "\n".join(part for part in (message, getattr(error, "detail", "")) if part)


@contextmanager
def menu_error_boundary():
    """Передать ошибку сценария и отмену штатному обработчику действия меню."""
    try:
        yield
    except ManagerError as error:
        if error.exit_code == 130:
            raise KeyboardInterrupt from error
        text = apply_error_text(error) if isinstance(error, ApplyConfigError) else exception_text(error)
        if error.hint:
            text += "\n" + error.hint
        raise SystemExit(text) from error


def print_bypass_table(config, routes):
    rows = []
    tags = sorted(set(routes) | {item.get("tag", "") for item in bypass_config.bypass_outbounds(config)})
    for index, tag in enumerate(tags, start=1):
        if not tag:
            continue
        record = routes.get(tag, {})
        rows.append([
            index, bypass_config.bypass_name_from_tag(tag) or record.get("name", ""),
            record.get("regionCode") or "-", record.get("regionLabel") or "-", tag,
            bypass.route_status(config, record) if record else "needs-region",
            bypass.record_test_target(record) or "-", bypass.outbound_address(bypass_config.outbound_by_tag(config, tag)),
        ])
    print_table(["#", "Name", "Region", "Label", "Tag", "Route", "Test target", "Address"], rows,
                empty_message="GeoIP bypass routes are not configured.")


def print_bypass_details(record):
    print(f"Region: {record.get('regionCode')} / {record.get('regionLabel') or '-'}")
    if target := bypass.record_test_target(record):
        print(f"Test target: {target}")


def print_bypass_conflict(change):
    if change.conflict:
        print(f"Replaced active route: {change.conflict.get('tag')}")


def print_added_bypass(change):
    record = change.record
    name = record["name"]
    print(f"GeoIP bypass configured: {name} ({record['tag']})")
    print(f"Region: {record['regionCode']} / {record['regionLabel']}")
    print(f"Upstream: {record['label']}")
    if saved_target := bypass.record_test_target(record):
        print(f"Test target: {saved_target}")
    print_bypass_conflict(change)
    print(f"Route: geoip:{record['regionCode'].lower()} -> "
          f"{bypass_config.geoip_warning_tag(record['regionCode'])} -> {record['tag']}")


def print_geoip_region_table(rows, *, search=False):
    values = [(index, code, label) for index, (code, label) in enumerate(rows, start=1)]
    if search:
        values.append(("S", "Search", "find another code in geoip.dat"))
    print_table(["#", "CODE", "DESCRIPTION"], values)
    print("0\tCancel")


@contextmanager
def bypass_errors():
    try:
        yield
    except bypass.BypassError as error:
        fail(error.message)
