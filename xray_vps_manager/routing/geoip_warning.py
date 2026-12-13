"""Настройка GeoIP-предупреждений с компенсацией server.env."""

import hashlib
import sys

from xray_vps_manager.core import process, settings
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import Cancelled, ConflictError, StateError
from xray_vps_manager.core.locks import launched_by_manager_update, manager_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import bypass as bypass_db, settings as metadata
from xray_vps_manager.xray import bypass, config as xray_config, geoip
from xray_vps_manager.xray.apply import apply_config, restore_config_backup
from xray_vps_manager.xray.config import ensure_api_rule_first, read_config_snapshot


_REQUIRED_ENV_KEYS = (
    "SERVER_ADDR",
    "SERVER_NAME",
    "PORT",
    "REALITY_SNI",
    "REALITY_DEST",
    "FINGERPRINT",
    "MANAGER_TIMEZONE",
)


# Проверяем фактический пакет по синтетическому маркеру. В том числе
# каталог .old после прерванной установки. Рабочие данные ему не передаются.
_CHECK_MARKERS = """
import importlib.util, sys
from pathlib import Path
root = Path(sys.argv[1]).resolve()
spec = importlib.util.spec_from_file_location("xray_vps_manager", root / "__init__.py")
package = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = package
spec.loader.exec_module(package)
from xray_vps_manager.xray import bypass, geoip
ordinary = "geoip-warning-RU"
marker = ordinary + "@0123456789abcdef"
config = {"outbounds": [{"tag": ordinary}, {"tag": marker}],
          "routing": {"rules": [{"outboundTag": marker}]}}
if (Path(bypass.__file__).resolve() != (root / "xray/bypass.py").resolve()
        or bypass.warning_tags(config) != [ordinary]
        or bypass.region_from_geoip_warning_tag(marker) != "RU"
        or not callable(bypass.sync_client_warnings)
        or not callable(geoip.select_client_markers)):
    sys.exit(1)
"""


def require_compatible_markers(package, config):
    """Под manager.lock исключить потерю поддержки клиентских маршрутов при смене пакета."""
    if not (
        any(bypass.client_warning_region(xray_config.json_string_field(item, "tag"))
            for item in xray_config.json_field(config, "outbounds") or ())
        or any(bypass.client_warning_region(xray_config.json_string_field(rule, "outboundTag"))
               or geoip.client_balancer_region(xray_config.json_string_field(rule, "balancerTag"))
               for rule in xray_config.effective_routing_field(config, "rules") or ())
    ):
        return
    if package is not None and (package / "xray" / "geoip.py").is_file():
        result = process.run([sys.executable, "-I", "-B", "-c", _CHECK_MARKERS, str(package)], timeout=20)
        if not result.returncode:
            return
    raise ConflictError(
        "Целевой пакет не подтвердил поддержку клиентских маркеров GeoIP. "
        "Выберите совместимую копию или выключите самостоятельные предупреждения GeoIP "
        "в текущем менеджере и повторите операцию."
    )


_PREPARE_MARKERS = "routing.geoip.prepare_client_markers"


def schedule_updated_routes() -> bool:
    """Старый обновлятор вызывает units sync из нового пакета до проверки и возможного отката."""
    if not launched_by_manager_update():
        return False
    with manager_lock(purpose="подготовка клиентских маршрутов после обновления"):
        original, config = read_config_snapshot(paths().config)
        if not bypass.warning_tags(config):
            return False
        with database.write_session() as conn:
            routes = bypass_db.list_enabled_routes(conn)
            if not bypass.sync_client_warnings(config, enabled_routes=routes):
                return False
            metadata.set_metadata(conn, _PREPARE_MARKERS, hashlib.sha256(original).hexdigest())
        return True


def pending_update(conn):
    return metadata.get_metadata(conn, _PREPARE_MARKERS)


def prepare_updated_routes(config, pending, db_path):
    """Первое штатное согласование после выхода обновлятора, под обеими блокировками."""
    installed = paths().lib_dir / "xray_vps_manager"
    if installed.is_dir() and not (installed / "xray" / "geoip.py").is_file():
        raise ConflictError("Пакет менеджера изменился после обновления. Подготовка GeoIP остановлена.")
    with database.write_session(database.database_path(db_path)) as conn:
        if pending_update(conn) != pending:
            raise ConflictError("Запрос подготовки маршрутов GeoIP изменился.")
        metadata.delete_metadata(conn, _PREPARE_MARKERS)
        if not bypass.warning_tags(config):
            return False
        routes = bypass_db.list_enabled_routes(conn)
    # Отпечаток идентифицирует запрос. После обновления могли измениться
    # другие правила, поэтому строим маркеры заново на снимке текущего цикла.
    # apply_config сверит именно этот снимок перед заменой файла.
    return bypass.sync_client_warnings(config, enabled_routes=routes)


def _enabled_bypass_routes(warn, *, required: bool):
    try:
        with database.session(database.database_path()) as connection:
            return bypass_db.list_enabled_routes(connection)
    except Cancelled:
        raise
    except Exception as error:
        if required:
            raise StateError(f"Cannot read enabled GeoIP bypass routes from SQLite: {error}") from error
        if warn is not None:
            warn(f"WARN: bypass route DB sync skipped: {error}")
        return None


def sync_geoip_warning_outbounds(config, warn=None, *, previous_balancer=None, removed_tag=None,
                                 check_wireguard_source=False, check_dependencies=False,
                                 previous_config=None) -> bool:
    if not bypass.warning_tags(config):
        return False
    routes = {}
    if previous_config is not None or any(
        bypass.is_bypass_tag(xray_config.json_string_field(outbound, "tag"))
        for outbound in xray_config.json_field(config, "outbounds") or ()
    ):
        routes = _enabled_bypass_routes(warn, required=previous_config is not None)
    changed = bypass.sync_geoip_warning_outbounds(
        config, enabled_routes=routes, previous_balancer=previous_balancer, removed_tag=removed_tag,
        check_wireguard_source=check_wireguard_source, check_dependencies=check_dependencies,
    )
    if previous_config is not None and routes:
        bypass.ensure_retained_bypass_routes_reachable(config, previous_config, routes.values())
    return changed


def configure_warning(
    config: dict, code: str, values: dict[str, str], *, enabled_routes: dict[str, dict] | None = None,
) -> None:
    """Обновить маршрут предупреждения и соответствующие значения server.env."""
    previous = values.get("ACTIVITY_XRAY_GEOIP_WARNING_CODE", "")
    had_geoip_rules = bypass.has_geoip_dependent_rules(config)
    if code:
        code = bypass.normalize_region_code(code)
        # До удаления прежнего правила отличаем старую установку без истории.
        bypass.ensure_geoip_domain_strategy(config, values)
    if previous and previous.upper() != code.upper() and not bypass.configured_bypass_for_warning(
        config, previous, enabled_routes=enabled_routes,
    ):
        bypass.remove_geoip_warning_route(config, previous)
    if code:
        source = bypass.warning_source_outbound(config, code, enabled_routes=enabled_routes)
        bypass.ensure_geoip_warning_outbound(config, code, source)
        bypass.ensure_geoip_warning_rule(config, code)
    else:
        if not previous:
            for tag in bypass.warning_tags(config):
                try:
                    region = bypass.region_from_geoip_warning_tag(tag)
                except ValueError:
                    continue
                if not bypass.configured_bypass_for_warning(config, region, enabled_routes=enabled_routes):
                    bypass.remove_geoip_warning_route(config, region)
        bypass.restore_geoip_domain_strategy_if_unused(config, values, had_geoip_rules=had_geoip_rules)
    bypass.sync_client_warnings(config, enabled_routes=enabled_routes)
    values["ACTIVITY_XRAY_GEOIP_WARNING_CODE"] = code


def _set_region(code: str):
    with manager_lock(purpose="GeoIP warning"):
        original, config = read_config_snapshot(paths().config)
        before = settings.read_env()
        values = before.copy()
        with database.session() as connection:
            enabled_routes = bypass_db.list_enabled_routes(connection)
        configure_warning(config, code, values, enabled_routes=enabled_routes)
        ensure_api_rule_first(config)
        applied = apply_config(config, expected_original=original)
        try:
            settings.apply_env_delta(before, values, defaults=dict.fromkeys(_REQUIRED_ENV_KEYS, ""))
        except BaseException as error:
            compensate(error, [
                ("Конфигурация Xray", lambda: restore_config_backup(applied)),
            ])
        return applied


def enable_region(code: str):
    return _set_region(code)


def disable_region():
    return _set_region("")
