"""Сценарии GeoIP bypass и проверка маршрута через временные SOCKS-входы."""

from collections.abc import Callable
from contextlib import closing
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
import time
from urllib.parse import urlsplit

from xray_vps_manager.activity.raw_logs import read_access_log_lines_since
from xray_vps_manager.activity.settings import xray_geoip_warning_code
from xray_vps_manager.core import clock, settings
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import ManagerError
from xray_vps_manager.core.locks import manager_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import bypass as sqlite_bypass
from xray_vps_manager.routing import route_test
from xray_vps_manager.telegram import bypass_notifications
from xray_vps_manager.xray import bypass as bypass_config
from xray_vps_manager.xray.bypass import ForeignRoute
from xray_vps_manager.xray import config as xray_config
from xray_vps_manager.xray import outbound_links, socks
from xray_vps_manager.xray.accesslog import parse_access_line
from xray_vps_manager.xray.apply import ApplyResult, apply_config, restore_config_backup
from xray_vps_manager.xray.config import ensure_api_rule_first


TEST_INBOUND_TAG = "bypass-test-socks"
ROUTE_TEST_INBOUND_TAG = "bypass-route-test-socks"
TEST_SOCKS_PORT = 10809
ROUTE_TEST_SOCKS_PORT = 18109
FORCED_TEST_URLS = [
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
    "https://checkip.amazonaws.com",
]
DEFAULT_FOREIGN_ROUTE_TEST_URL = "https://example.com/"
MANAGER_LOCK_TIMEOUT = 60

Report = Callable[[str], None]
SelectTag = Callable[[dict, dict[str, dict]], str]
ReadTarget = Callable[[str], str]
ReadRegion = Callable[[], tuple[str, str]]
RepairRegion = Callable[[str], tuple[str, str]]
ConfirmReplace = Callable[[dict, str], bool]


class BypassError(ManagerError):
    """Ожидаемый отказ сценария, который CLI показывает одной строкой."""


@dataclass(frozen=True)
class RouteChange:
    record: dict
    backup: Path | None = None
    conflict: dict | None = None


def check_config_exists() -> None:
    path = paths().config
    if not path.exists():
        raise BypassError(f"Config not found: {path}")


def _config_snapshot() -> tuple[bytes, dict]:
    try:
        return xray_config.read_config_snapshot(paths().config)
    except FileNotFoundError as exc:
        raise BypassError(str(exc)) from exc


def load_config() -> dict:
    return _config_snapshot()[1]


def status(*, read_only: bool = False) -> tuple[dict, dict[str, dict]]:
    config = load_config()
    if read_only:
        # Диагностика не инициализирует и не мигрирует рабочую базу.
        with database.report_errors(), closing(database.connect(read_only=True)) as connection:
            return config, sqlite_bypass.list_routes(connection)
    with database.session() as connection:
        return config, sqlite_bypass.list_routes(connection)


def route_tags(config: dict, routes: dict[str, dict]) -> list[str]:
    tags = set(routes) | {str(item.get("tag") or "") for item in bypass_config.bypass_outbounds(config)}
    return sorted(tags - {""})


def tag_for_input(name: str) -> str:
    return bypass_config.bypass_tag(normalize_name(name))


def normalize_name(name: str) -> str:
    try:
        return bypass_config.normalize_bypass_name(name)
    except ValueError as exc:
        raise BypassError(str(exc)) from exc


def normalize_test_target(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    if any(char.isspace() for char in text):
        raise ValueError("Bypass test target must be a domain, IP address, or http/https URL without spaces.")
    if "://" not in text:
        text = f"https://{text}"
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https"):
        raise ValueError("Bypass test target must use http or https.")
    if not parts.hostname:
        raise ValueError("Bypass test target must include a domain or IP address.")
    try:
        parts.port
    except ValueError as exc:
        raise ValueError("Bypass test target port must be a number between 1 and 65535.") from exc
    return parts._replace(path=parts.path or "/").geturl()


def is_clear_test_target(value: str) -> bool:
    return (value or "").strip().lower() in ("-", "none", "clear", "off", "нет")


def record_test_target(record: dict | None) -> str:
    return str((record or {}).get("testTarget") or "")


def set_record_test_target(record: dict, target: str) -> None:
    if target:
        record["testTarget"] = target
    else:
        record.pop("testTarget", None)


def outbound_address(outbound: dict | None) -> str:
    vnext = (outbound or {}).get("settings", {}).get("vnext", [])
    if not vnext:
        return "-"
    address = vnext[0].get("address", "")
    port = vnext[0].get("port", "")
    return f"{address}:{port}" if address and port else address or "-"


def route_status(config: dict, record: dict) -> str:
    region = record.get("regionCode", "")
    if not region:
        return "needs-region"
    if not record.get("enabled"):
        return "disabled"
    if bypass_config.configured_bypass_for_warning(config, region) == record.get("tag"):
        return "enabled"
    return "drift"


def _restore_records(records):
    with database.write_session() as connection:
        for tag, record in records.items():
            if record is None:
                sqlite_bypass.delete_route(connection, tag)
            else:
                sqlite_bypass.upsert_route(connection, tag, record)


def apply_route(config, record, env_values, *, conflict=None, delete=False, previous_balancer=None,
                original=None, before_env=None):
    with manager_lock(purpose="apply bypass"):
        tag = record["tag"]
        enabling = not delete and record.get("enabled") is True
        tags = [tag] + ([conflict["tag"]] if conflict else [])
        enabled_routes = {}
        with database.session() as connection:
            previous = {key: sqlite_bypass.get_route(connection, key) for key in tags}
            if config is not None and bypass_config.warning_tags(config):
                enabled_routes = sqlite_bypass.list_enabled_routes(connection)
                previous_region = (enabled_routes.get(tag) or {}).get("regionCode")
                warning_region = xray_geoip_warning_code(env_values)
                reselect_region = warning_region if (
                    enabling and previous_region == warning_region and record["regionCode"] != warning_region
                ) else ""
                # Выбираем источники для итогового состояния, пока SQLite хранит прежние маршруты.
                for key in tags:
                    enabled_routes.pop(key, None)
                if enabling:
                    enabled_routes[tag] = record
                bypass_config.sync_geoip_warning_outbounds(
                    config, enabled_routes=enabled_routes, previous_balancer=previous_balancer, check_dependencies=True,
                    reselect_region=reselect_region,
                )
        if before_env is None:
            before_env = {k: v for k, v in settings.read_env().items() if k in env_values}
        if config is not None:
            ensure_api_rule_first(config)
            routing_index = bypass_config.RoutingTargetIndex(config)
            if enabling:
                bypass_config.ensure_bypass_route_reachable(config, tag, record["regionCode"], index=routing_index)
            retained = [route for key, route in enabled_routes.items() if key != tag]
            if retained:
                bypass_config.ensure_retained_bypass_routes_reachable(config, load_config(), retained, index=routing_index)
        applied = apply_config(config, expected_original=original) if config is not None else ApplyResult(False)
        try:
            with database.write_session() as connection:
                if conflict:
                    sqlite_bypass.set_enabled(connection, conflict["tag"], False, clock.utc_stamp())
                if delete:
                    sqlite_bypass.delete_route(connection, tag)
                else:
                    sqlite_bypass.upsert_route(connection, tag, record)
            settings.apply_env_delta(before_env, env_values)
        except BaseException as error:
            actions = [("Метаданные bypass", lambda: _restore_records(previous)),
                       ("Конфигурация Xray", lambda: restore_config_backup(applied))]
            compensate(error, actions)
        return applied


def _region_conflict(conflict: dict, region: str) -> BypassError:
    return BypassError(f"GeoIP region {region} is already enabled on {conflict.get('tag')}. Use --replace to replace it.")


def _confirm_region_conflict(connection, tag, region, replace, confirm_replace) -> str:
    conflict = sqlite_bypass.active_route_for_region(connection, region)
    if replace or not conflict or conflict.get("tag") == tag:
        return ""
    if not confirm_replace(conflict, region):
        raise _region_conflict(conflict, region)
    return str(conflict.get("tag") or "")


def _check_unchanged(tag: str, current: dict | None, initial: dict | None) -> None:
    if current != initial:
        raise BypassError(f"GeoIP bypass route {tag} was changed by another operation. Run the command again.")


def _new_record(tag: str, name: str, region: str, label: str, upstream: str, enabled: bool) -> dict:
    stamp = clock.utc_stamp()
    return {
        "tag": tag,
        "name": name,
        "regionCode": region,
        "regionLabel": label,
        "label": upstream,
        "enabled": enabled,
        "created": stamp,
        "updated": stamp,
    }


def _route_record_for_outbound(
    record: dict | None, tag: str, outbound: dict | None, repair_region: RepairRegion, *, enabled: bool = False,
) -> dict:
    if record is None:
        if not outbound:
            raise BypassError(f"GeoIP bypass route metadata and Xray outbound not found: {tag}")
        region, label = repair_region(tag)
        return _new_record(tag, bypass_config.bypass_name_from_tag(tag), region, label, outbound_address(outbound), enabled)
    record = deepcopy(record)
    if not record.get("regionCode"):
        record["regionCode"], record["regionLabel"] = repair_region("")
    return record


def add(
    name: str, tag: str, uri: str, read_region: ReadRegion, read_target: ReadTarget, confirm_replace: ConfirmReplace, *,
    replace: bool = False,
) -> RouteChange:
    try:
        outbound, upstream = outbound_links.parse_vless_outbound(uri, tag)
    except ValueError as exc:
        raise BypassError(str(exc)) from exc
    region, label = read_region()
    load_config()
    with database.session() as connection:
        target = read_target(record_test_target(sqlite_bypass.get_route(connection, tag)))
        confirmed_tag = _confirm_region_conflict(connection, tag, region, replace, confirm_replace)
        with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="add"):
            original, config = _config_snapshot()
            previous_balancer = bypass_config.effective_balancer_sources(config)
            before_env = settings.read_env()
            env_values = before_env.copy()
            existing = sqlite_bypass.get_route(connection, tag) or {}
            _detach_previous_region(config, connection, existing, region, env_values)
            bypass_config.upsert_bypass_outbound(
                config, outbound, restored_strategy=bypass_config.geoip_restored_strategy(config, env_values),
            )
            record = _new_record(tag, name, region, label, upstream, True)
            record["created"] = existing.get("created") or record["created"]
            set_record_test_target(record, target)
            conflict = _apply_enable(
                connection, config, record, replace=replace, confirmed_tag=confirmed_tag, env_values=env_values,
            )
            result = apply_route(config, record, env_values, original=original, before_env=before_env,
                                 conflict=conflict, previous_balancer=previous_balancer)
    return RouteChange(record, result.backup, conflict)


def enable(
    select_tag: SelectTag, repair_region: RepairRegion, read_target: Callable[[str, bool], str | None],
    confirm_replace: ConfirmReplace,
    *, replace: bool = False,
) -> RouteChange:
    config = load_config()
    with database.session() as connection:
        tag = select_tag(config, sqlite_bypass.list_routes(connection))
        outbound = bypass_config.bypass_outbound(config, tag)
        if not outbound:
            raise BypassError(f"Bypass outbound is not configured in Xray config: {tag}")
        current = sqlite_bypass.get_route(connection, tag)
        record = _route_record_for_outbound(current, tag, outbound, repair_region, enabled=True)
        target = read_target(record_test_target(record), current is None)
        if target is not None:
            set_record_test_target(record, target)
        region = bypass_config.normalize_region_code(str(record.get("regionCode") or ""))
        confirmed_tag = _confirm_region_conflict(connection, tag, region, replace, confirm_replace)
        with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="enable"):
            _check_unchanged(tag, sqlite_bypass.get_route(connection, tag), current)
            original, config = _config_snapshot()
            previous_balancer = bypass_config.effective_balancer_sources(config)
            if not bypass_config.bypass_outbound(config, tag):
                raise BypassError(f"Bypass outbound is not configured in Xray config: {tag}")
            before_env = settings.read_env()
            env_values = before_env.copy()
            conflict = _apply_enable(
                connection, config, record, replace=replace, confirmed_tag=confirmed_tag, env_values=env_values,
            )
            record["enabled"] = True
            record["updated"] = clock.utc_stamp()
            result = apply_route(config, record, env_values, original=original, before_env=before_env,
                                 conflict=conflict, previous_balancer=previous_balancer)
    return RouteChange(record, result.backup, conflict)


def set_region(
    select_tag: SelectTag, read_region: ReadRegion, read_target: ReadTarget | None, confirm_replace: ConfirmReplace,
    *, replace: bool = False,
) -> RouteChange:
    config = load_config()
    with database.session() as connection:
        tag = select_tag(config, sqlite_bypass.list_routes(connection))
        region, label = read_region()
        initial = sqlite_bypass.get_route(connection, tag)
        confirmed_tag = ""
        if initial and initial.get("enabled"):
            confirmed_tag = _confirm_region_conflict(connection, tag, region, replace, confirm_replace)
        target = read_target(record_test_target(initial)) if read_target is not None else None
        with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="region"):
            original, config = _config_snapshot()
            previous_balancer = bypass_config.effective_balancer_sources(config)
            record = sqlite_bypass.get_route(connection, tag)
            _check_unchanged(tag, record, initial)
            if record is None:
                outbound = bypass_config.bypass_outbound(config, tag)
                if not outbound:
                    raise BypassError(f"GeoIP bypass route metadata and Xray outbound not found: {tag}")
                record = _new_record(tag, bypass_config.bypass_name_from_tag(tag), region, label, outbound_address(outbound), False)
            before_env = settings.read_env()
            env_values = before_env.copy()
            conflict = None
            enabled = record.get("enabled")
            _detach_previous_region(config, connection, record, region, env_values)
            record["regionCode"] = region
            record["regionLabel"] = label
            if enabled:
                conflict = _apply_enable(
                    connection, config, record, replace=replace, confirmed_tag=confirmed_tag, env_values=env_values,
                )
            if target is not None:
                set_record_test_target(record, target)
            record["updated"] = clock.utc_stamp()
            result = apply_route(config if enabled else None, record, env_values, original=original, before_env=before_env,
                                 conflict=conflict,
                                 previous_balancer=previous_balancer)
    return RouteChange(record, result.backup, conflict)


def set_target(
    select_tag: SelectTag, repair_region: RepairRegion, read_target: ReadTarget,
    *, read_repair_target: Callable[[], str],
) -> dict:
    config = load_config()
    with database.session() as connection:
        tag = select_tag(config, sqlite_bypass.list_routes(connection))
        outbound = bypass_config.bypass_outbound(config, tag)
        current = sqlite_bypass.get_route(connection, tag)
        record = _route_record_for_outbound(current, tag, outbound, repair_region)
        if current is None:
            set_record_test_target(record, read_repair_target())
        set_record_test_target(record, read_target(record_test_target(record)))
        record["updated"] = clock.utc_stamp()
        with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="target"):
            with database.write_session() as writer:
                _check_unchanged(tag, sqlite_bypass.get_route(writer, tag), current)
                sqlite_bypass.upsert_route(writer, tag, record)
    return record


def _route_record(connection, tag: str) -> dict:
    record = sqlite_bypass.get_route(connection, tag)
    if not record:
        raise BypassError(f"GeoIP bypass route metadata not found: {tag}")
    return record


def _disable_route_config(config, connection, record, env_values, *, remove_outbound=False, defer_warning_source=False):
    region = str(record.get("regionCode") or "")
    owner = sqlite_bypass.active_route_for_region(connection, region)
    bypass_config.disable_bypass_route(
        config, record["tag"], region, remove_outbound=remove_outbound, env_values=env_values,
        retained_owner=str((owner or {}).get("tag") or ""),
        defer_warning_source=defer_warning_source,
    )


def _detach_previous_region(config, connection, record, new_region, env_values):
    old_region = record.get("regionCode")
    if record.get("enabled") and old_region and old_region.upper() != new_region.upper():
        _disable_route_config(config, connection, record, env_values, defer_warning_source=True)


def disable(select_tag: SelectTag) -> RouteChange:
    config = load_config()
    with database.session() as connection:
        tag = select_tag(config, sqlite_bypass.list_routes(connection))
        with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="disable"):
            original, config = _config_snapshot()
            previous_balancer = bypass_config.effective_balancer_sources(config)
            record = _route_record(connection, tag)
            before_env = settings.read_env()
            env_values = before_env.copy()
            _disable_route_config(config, connection, record, env_values)
            record["enabled"] = False
            record["updated"] = clock.utc_stamp()
            result = apply_route(config, record, env_values, original=original, before_env=before_env,
                                 previous_balancer=previous_balancer)
    return RouteChange(record, result.backup)


def remove(select_tag: SelectTag, confirm: Callable[[str], bool]) -> RouteChange | None:
    config = load_config()
    with database.session() as connection:
        tag = select_tag(config, sqlite_bypass.list_routes(connection))
        _route_record(connection, tag)
        if not confirm(tag):
            return None
        with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="remove"):
            original, config = _config_snapshot()
            previous_balancer = bypass_config.effective_balancer_sources(config)
            record = _route_record(connection, tag)
            before_env = settings.read_env()
            env_values = before_env.copy()
            _disable_route_config(config, connection, record, env_values, remove_outbound=True)
            result = apply_route(config, record, env_values, original=original, before_env=before_env,
                                 delete=True, previous_balancer=previous_balancer)
    return RouteChange(record, result.backup)


def notify_config_event(event: str, record: dict, *, warn: Report) -> None:
    try:
        bypass_notifications.notify_config_event(event, record)
    except Exception as exc:
        warn(f"WARN: Telegram bypass config notification skipped: {exc}")


def _apply_enable(
    connection,
    config: dict,
    record: dict,
    *,
    replace: bool = False,
    confirmed_tag: str = "",
    env_values: dict[str, str],
) -> dict | None:
    region = bypass_config.normalize_region_code(str(record.get("regionCode") or ""))
    tag = str(record.get("tag") or "")
    conflict = sqlite_bypass.active_route_for_region(connection, region)
    if conflict and conflict.get("tag") == tag:
        conflict = None
    if conflict and not replace and not (confirmed_tag and conflict.get("tag") == confirmed_tag):
        raise _region_conflict(conflict, region)
    bypass_config.ensure_geoip_domain_strategy(config, env_values)
    bypass_config.apply_bypass_route(
        config, tag, region, replaced_tag=(conflict or {}).get("tag", ""), check_reachability=False,
        restored_strategy=bypass_config.geoip_restored_strategy(config, env_values),
    )
    return conflict


def _test_inbound_tags() -> set[str]:
    return {TEST_INBOUND_TAG, ROUTE_TEST_INBOUND_TAG}


def _ensure_test_ports_available(config: dict) -> None:
    ports = {TEST_SOCKS_PORT, ROUTE_TEST_SOCKS_PORT}
    tags = _test_inbound_tags()
    conflicts = []
    for inbound in config.get("inbounds", []):
        tag = str(inbound.get("tag") or "")
        if tag in tags:
            continue
        if inbound.get("port") in ports:
            conflicts.append(f"{tag or '-'}:{inbound.get('port')}")
    if conflicts:
        raise BypassError(f"Temporary SOCKS port conflict: {', '.join(conflicts)}")


def add_test_inbounds(config: dict, outbound_tag: str) -> None:
    _ensure_test_ports_available(config)
    route_test.add_forced_inbound(config, TEST_INBOUND_TAG, TEST_SOCKS_PORT, outbound_tag)
    socks.add_ordinary_inbound(config, ROUTE_TEST_INBOUND_TAG, ROUTE_TEST_SOCKS_PORT)


def _access_log_offset(log_path: Path | None = None) -> int:
    try:
        return (log_path or paths().access_log).stat().st_size
    except FileNotFoundError:
        return 0


def _access_log_outbound_for_host(
    offset: int, host: str, port: int, timeout: float = 2.0, *, log_path: Path | None = None,
) -> str:
    deadline = time.monotonic() + timeout
    while True:
        for line in read_access_log_lines_since(offset, log_path):
            event = parse_access_line(line)
            if (
                event is not None
                and event.status == "accepted"
                and event.inbound == ROUTE_TEST_INBOUND_TAG
                and bypass_config.matches_access_log_destination(event.target, host, port)
                and event.outbound
            ):
                return event.outbound
        if time.monotonic() >= deadline:
            return ""
        time.sleep(0.2)


def route_test_destination(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return host, port


def active_region_for_tag(config: dict, routes: dict[str, dict], tag: str, warning_region: str = "") -> str:
    record = routes.get(tag) or {}
    if saved_region := str(record.get("regionCode") or "").strip():
        region = bypass_config.normalize_region_code(saved_region)
        if record.get("enabled") or bypass_config.target_warning_matches_bypass(config, routes, tag, region, warning_region):
            return region
        return ""

    # Если регион не сохранён, подтверждаем фактический старый маршрут по конфигу.
    for warning_tag in bypass_config.warning_tags(config):
        try:
            region = bypass_config.region_from_geoip_warning_tag(warning_tag)
        except ValueError:
            continue
        if warning_tag == bypass_config.geoip_warning_tag(region) and bypass_config.target_warning_matches_bypass(
            config, routes, tag, region, warning_region,
        ):
            return region
    return ""


def _test_forced_bypass_outbound(tag: str, progress: Report) -> bool:
    proxy = f"socks5h://{socks.SOCKS_HOST}:{TEST_SOCKS_PORT}"
    progress(f"Testing forced outbound through Xray bypass: {tag}")
    ok = False
    for url in FORCED_TEST_URLS:
        result = route_test.curl_probe(proxy, url, bypass=True)
        output = result.stdout.strip()
        error = result.stderr.strip()
        if result.returncode == 0 and output:
            ok = True
            progress(f"OK forced {url} -> {output}")
        else:
            detail = error or output or f"curl exited with {result.returncode}"
            progress(f"FAIL forced {url} -> {detail}")
    return ok


def test_route_split(
    region: str, target_url: str, progress: Report, *,
    config: dict, routes: dict[str, dict], tag: str, warning_region: str = "", log_path: Path | None = None,
) -> bool:
    if not region:
        progress("WARN: Route split test skipped: bypass region is not configured.")
        return True
    if not target_url:
        progress("WARN: Route split test skipped: expected bypass test target is not configured.")
        return True
    proxy = f"socks5h://{socks.SOCKS_HOST}:{ROUTE_TEST_SOCKS_PORT}"
    expected_region_outbound = bypass_config.geoip_warning_tag(region)
    progress(
        "Testing route split through normal Xray rules: "
        f"{target_url} should use {expected_region_outbound}; "
        f"{DEFAULT_FOREIGN_ROUTE_TEST_URL} should not."
    )
    results = []
    for label, url in (("TARGET", target_url), ("FOREIGN", DEFAULT_FOREIGN_ROUTE_TEST_URL)):
        offset = _access_log_offset(log_path)
        result = route_test.curl_probe(proxy, url, bypass=True, capture_body=False)
        status = result.stdout.strip()
        error = result.stderr.strip()
        detail = status if result.returncode == 0 else error or status or f"curl exited with {result.returncode}"
        destination = route_test_destination(url)
        outbound = _access_log_outbound_for_host(offset, *destination, log_path=log_path)
        results.append((label, url, result.returncode, detail, outbound, destination))
    ok = True
    for label, url, returncode, detail, outbound, destination in results:
        if label == "TARGET":
            route_ok = outbound == expected_region_outbound and bypass_config.target_warning_matches_bypass(
                config, routes, tag, region, warning_region,
            )
            route_detail = outbound or "no access.log route"
            if outbound == expected_region_outbound and not route_ok:
                route_detail = f"unverified bypass route: {outbound}"
        else:
            verdict = bypass_config.classify_foreign_route(
                config, routes, outbound, expected_region_outbound, warning_region, destination,
            )
            route_ok = verdict is ForeignRoute.ORDINARY
            route_detail = {
                ForeignRoute.ORDINARY: outbound,
                ForeignRoute.MISSING: "no access.log route",
                ForeignRoute.BYPASS: f"unexpected bypass route: {outbound}",
                ForeignRoute.UNVERIFIED_WARNING: f"unverified GeoIP warning route: {outbound}",
                ForeignRoute.UNVERIFIED_OUTBOUND: f"unverified outbound route: {outbound}",
            }[verdict]
        curl_ok = returncode == 0 and detail not in ("000", "")
        if route_ok and curl_ok:
            progress(f"OK route {label} {url} -> {outbound}; HTTP {detail}")
        else:
            ok = False
            status_detail = detail or f"curl exited with {returncode}"
            progress(f"FAIL route {label} {url} -> {route_detail}; {status_detail}")
    return ok


def _probe(
    config: dict, routes: dict[str, dict], tag: str, test_target: str, progress: Report, report_error: Report,
) -> None:
    if not bypass_config.bypass_outbound(config, tag):
        raise BypassError(f"Bypass outbound is not configured: {tag}")
    warning_region = xray_geoip_warning_code(settings.read_env()) if test_target else ""
    region = active_region_for_tag(config, routes, tag, warning_region)
    test_config = deepcopy(config)
    add_test_inbounds(test_config, tag)
    with route_test.probe_config(test_config, _test_inbound_tags()) as log_path:
        progress(f"Temporary SOCKS inbound: {socks.SOCKS_HOST}:{TEST_SOCKS_PORT}")
        progress(f"Temporary route-test SOCKS inbound: {socks.SOCKS_HOST}:{ROUTE_TEST_SOCKS_PORT}")
        time.sleep(0.5)
        forced_ok = _test_forced_bypass_outbound(tag, progress)
        route_ok = test_route_split(
            region, test_target, progress, config=config, routes=routes, tag=tag, warning_region=warning_region, log_path=log_path,
        )
        if not forced_ok or not route_ok:
            report_error("ERROR: GeoIP bypass test failed.")
            raise route_test.ProbeFailed()

    progress("Test finished. Working Xray was not changed.")


def test(
    select_tag: SelectTag, read_target: Callable[[str], str | None], *, progress: Report, report_error: Report,
) -> None:
    config, routes = status(read_only=True)
    tag = select_tag(config, routes)
    target = read_target(record_test_target(routes.get(tag)))
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="test"):
        # Пока ждали блокировку, регион или сохранённая цель могли измениться.
        config, routes = status(read_only=True)
        if target is None:
            target = record_test_target(routes.get(tag))
        _probe(config, routes, tag, target, progress, report_error)
