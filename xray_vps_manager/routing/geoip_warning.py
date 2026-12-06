"""Настройка GeoIP-предупреждений с компенсацией server.env."""

from xray_vps_manager.core import settings
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.locks import manager_lock
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import bypass as bypass_db
from xray_vps_manager.xray import bypass
from xray_vps_manager.xray.apply import apply_config, restore_config_backup
from xray_vps_manager.xray.config import ensure_api_rule_first, load_config


_REQUIRED_ENV_KEYS = (
    "SERVER_ADDR",
    "SERVER_NAME",
    "PORT",
    "REALITY_SNI",
    "REALITY_DEST",
    "FINGERPRINT",
    "MANAGER_TIMEZONE",
)


def configure_warning(
    config: dict, code: str, values: dict[str, str], *, enabled_routes: dict[str, dict] | None = None,
) -> None:
    """Обновить маршрут предупреждения и соответствующие значения server.env."""
    previous = values.get("ACTIVITY_XRAY_GEOIP_WARNING_CODE", "")
    if previous and previous.upper() != code.upper() and not bypass.configured_bypass_for_warning(
        config, previous, enabled_routes=enabled_routes,
    ):
        bypass.remove_geoip_warning_route(config, previous)
    if code:
        code = bypass.normalize_region_code(code)
        bypass.ensure_geoip_domain_strategy(config, values)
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
        bypass.restore_geoip_domain_strategy_if_unused(config, values)
    values["ACTIVITY_XRAY_GEOIP_WARNING_CODE"] = code


def _set_region(code: str):
    with manager_lock(purpose="GeoIP warning"):
        config = load_config()
        original_env = settings.env_bytes()
        values = settings.read_env()
        with database.session() as connection:
            enabled_routes = bypass_db.list_enabled_routes(connection)
        configure_warning(config, code, values, enabled_routes=enabled_routes)
        for key in _REQUIRED_ENV_KEYS:
            values.setdefault(key, "")
        ensure_api_rule_first(config)
        applied = apply_config(config)
        try:
            settings.write_env(values)
        except BaseException as error:
            compensate(error, [
                ("Конфигурация Xray", lambda: restore_config_backup(applied.backup)),
                ("server.env", lambda: settings.restore_env(original_env)),
            ])
        return applied


def enable_region(code: str):
    return _set_region(code)


def disable_region():
    return _set_region("")
